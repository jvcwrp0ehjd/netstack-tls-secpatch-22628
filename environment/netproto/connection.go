package netproto

import (
	"fmt"
	"time"
)

// ConnectionState names the phase a connection is in.
type ConnectionState int

const (
	StateStart ConnectionState = iota
	StateHandshake
	StateEstablished
	StateClosing
	StateClosed
)

// String renders the state for logs and diagnostics.
func (s ConnectionState) String() string {
	names := []string{"start", "handshake", "established", "closing", "closed"}
	if int(s) < len(names) {
		return names[s]
	}
	return fmt.Sprintf("state_%d", int(s))
}

// Connection wires the record layer, handshake helpers, ticket
// store and HTTP/2 guard into one in-memory endpoint. It performs
// no network I/O; callers feed it decoded records and frames.
type Connection struct {
	config     Config
	state      ConnectionState
	records    *RecordLayer
	framer     *H2Framer
	tickets    *TicketStore
	transcript *Transcript
	sessions   *SessionCache
	flow       *FlowController
	headers    *HPACKTable
	settings   Settings
	peer       Settings
	metrics    *Metrics
	suite      CipherSuite
	protocol   string
	lastStream uint32
}

// NewConnection builds a connection from config, applying defaults
// and validating the result.
func NewConnection(config Config) (*Connection, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	merged := config.withDefaults()
	suite, _ := LookupCipherSuite(merged.CipherSuites[0])
	return &Connection{
		config:     merged,
		state:      StateStart,
		records:    NewRecordLayer(),
		framer:     NewH2Framer(),
		tickets:    NewTicketStore(),
		transcript: NewTranscriptForSuite(suite),
		sessions:   NewSessionCache(merged.SessionCacheCapacity),
		flow:       NewFlowController(merged.InitialWindowSize),
		headers:    NewHPACKTable(merged.HeaderTableSize),
		settings:   merged.SettingsFromConfig(),
		peer:       DefaultSettings(),
		metrics:    &Metrics{},
		suite:      suite,
	}, nil
}

// State reports the current connection phase.
func (c *Connection) State() ConnectionState { return c.state }

// Config returns the merged configuration in use.
func (c *Connection) Config() Config { return c.config }

// Metrics returns a snapshot of the connection counters.
func (c *Connection) Metrics() MetricsSnapshot { return c.metrics.Snapshot() }

// NegotiateSuite selects the cipher suite for this connection from
// the peer offer and records the choice.
func (c *Connection) NegotiateSuite(offered []uint16) (CipherSuite, error) {
	suite, err := SelectCipherSuite(offered, c.config.CipherSuites,
		c.config.PreferLocalSuites)
	if err != nil {
		return CipherSuite{}, err
	}
	c.suite = suite
	c.transcript = NewTranscriptForSuite(suite)
	return suite, nil
}

// Suite returns the negotiated cipher suite.
func (c *Connection) Suite() CipherSuite { return c.suite }

// NegotiateALPN picks the application protocol from the peer list
// and records it. An empty result means no overlap.
func (c *Connection) NegotiateALPN(offered []string) string {
	c.protocol = SelectALPN(offered, c.config.ALPNProtocols)
	return c.protocol
}

// Protocol returns the negotiated application protocol.
func (c *Connection) Protocol() string { return c.protocol }

// BeginHandshake moves the connection into the handshake phase and
// absorbs the first handshake message into the transcript.
func (c *Connection) BeginHandshake(kind HandshakeType, body []byte) error {
	if c.state != StateStart {
		return fmt.Errorf("handshake cannot begin from state %s", c.state)
	}
	if err := c.transcript.WriteMessage(kind, body); err != nil {
		return err
	}
	c.state = StateHandshake
	return nil
}

// AbsorbHandshakeMessage adds one handshake message to the
// transcript while the handshake is running.
func (c *Connection) AbsorbHandshakeMessage(kind HandshakeType, body []byte) error {
	if c.state != StateHandshake {
		return fmt.Errorf("handshake message arrived in state %s", c.state)
	}
	return c.transcript.WriteMessage(kind, body)
}

// TranscriptHashNow returns the running transcript hash.
func (c *Connection) TranscriptHashNow() []byte { return c.transcript.Sum() }

// CompleteHandshake verifies the peer Finished value against the
// transcript and, on success, enables record protection.
func (c *Connection) CompleteHandshake(finishedKey, provided []byte) bool {
	if c.state != StateHandshake {
		return false
	}
	expected := FinishedVerifyData(c.suite, finishedKey, c.transcript.Sum())
	if len(provided) != len(expected) {
		return false
	}
	match := true
	for i := range expected {
		if expected[i] != provided[i] {
			match = false
		}
	}
	if !match {
		return false
	}
	c.records.SetEncrypted(true)
	c.state = StateEstablished
	c.metrics.HandshakeCompleted()
	return true
}

// ProcessWireRecord decodes one raw TLS record and feeds its
// payload to the record layer, counting the outcome.
func (c *Connection) ProcessWireRecord(raw []byte) error {
	header, payload, err := DecodeRecordHeader(raw)
	if err != nil {
		c.metrics.RecordRejected()
		return err
	}
	if !KnownContentType(header.ContentType) {
		c.metrics.RecordRejected()
		return fmt.Errorf("%w: %s", ErrUnknownContent,
			ContentTypeName(header.ContentType))
	}
	if header.ContentType == ContentTypeAlert {
		if _, alertErr := DecodeAlert(payload); alertErr != nil {
			c.metrics.RecordRejected()
			return alertErr
		}
	}
	if err := c.records.ProcessRecord(header.ContentType, payload); err != nil {
		c.metrics.RecordRejected()
		c.metrics.AlertSent()
		_ = AlertForError(err)
		return err
	}
	c.metrics.RecordAccepted(len(payload))
	return nil
}

// BufferedPayload reports reassembled record payload bytes.
func (c *Connection) BufferedPayload() int { return c.records.Buffered() }

// RedeemTicket runs one ticket redemption through the store using
// the configured age window.
func (c *Connection) RedeemTicket(id string, issuedAt, now time.Time) error {
	err := c.tickets.Redeem(id, issuedAt, now,
		c.config.TicketMaxAge, c.config.TicketSkew)
	if err != nil {
		c.metrics.TicketRejected()
		return err
	}
	c.metrics.TicketRedeemed()
	return nil
}

// StoreSession keeps one resumable session in the cache.
func (c *Connection) StoreSession(entry SessionEntry) error {
	return c.sessions.Put(entry)
}

// ResumeSession looks one session up by identifier.
func (c *Connection) ResumeSession(id string, now time.Time) (SessionEntry, bool) {
	return c.sessions.Get(id, now)
}

// ApplyPeerSettings folds a peer SETTINGS payload into the peer
// parameter set and applies flow and header table side effects.
func (c *Connection) ApplyPeerSettings(payload []byte) error {
	updated, err := ParseSettingsPayload(c.peer, payload)
	if err != nil {
		return err
	}
	for _, id := range DiffSettings(c.peer, updated) {
		switch id {
		case SettingInitialWindowSize:
			if err := c.flow.SetInitialWindow(int(updated.InitialWindowSize)); err != nil {
				return err
			}
		case SettingHeaderTableSize:
			c.headers.SetMaxSize(int(updated.HeaderTableSize))
		}
	}
	c.peer = updated
	return nil
}

// PeerSettings returns the current peer parameter set.
func (c *Connection) PeerSettings() Settings { return c.peer }

// LocalSettings returns the parameter set offered to the peer.
func (c *Connection) LocalSettings() Settings { return c.settings }

// OpenStream registers a stream with the framer and flow control.
func (c *Connection) OpenStream(id uint32) {
	c.framer.OpenStream(id)
	c.flow.OpenStream(id)
	if id > c.lastStream {
		c.lastStream = id
	}
}

// ProcessFrame routes one decoded HTTP/2 frame to the guard that
// owns its type. Header fragments and resets go through the framer
// limits; data charges flow control; window updates replenish it.
func (c *Connection) ProcessFrame(header FrameHeader, payload []byte,
	now time.Time) error {
	c.metrics.FrameReceived()
	switch header.Type {
	case FrameContinuation, FrameHeaders:
		if err := c.framer.ProcessContinuation(header.StreamID, payload); err != nil {
			return err
		}
		if header.Flags&0x4 != 0 {
			c.framer.EndHeaders(header.StreamID)
			c.metrics.HeaderBlockCompleted()
		}
		return nil
	case FrameResetStream:
		if _, err := DecodeResetStream(payload); err != nil {
			return err
		}
		c.metrics.ResetReceived()
		return c.framer.ProcessReset(header.StreamID, now)
	case FrameData:
		return c.flow.Consume(header.StreamID, len(payload))
	case FrameWindowUpdate:
		increment, err := DecodeWindowUpdate(payload)
		if err != nil {
			return err
		}
		return c.flow.WindowUpdate(header.StreamID, increment)
	case FrameSettings:
		if header.Flags&0x1 != 0 {
			return nil
		}
		return c.ApplyPeerSettings(payload)
	case FramePing:
		_, err := DecodePing(payload)
		return err
	case FrameGoAway:
		_, err := DecodeGoAway(payload)
		if err == nil {
			c.state = StateClosing
		}
		return err
	default:
		return nil
	}
}

// AcceptHeaderFields validates a decoded header list, enforces the
// configured list size bound and stores fields in the table.
func (c *Connection) AcceptHeaderFields(fields []HeaderField) error {
	if err := ValidateHeaderFields(fields); err != nil {
		return err
	}
	if HeaderListSize(fields) > c.config.MaxHeaderListSize {
		return fmt.Errorf("header list size %d exceeds bound %d",
			HeaderListSize(fields), c.config.MaxHeaderListSize)
	}
	for _, field := range fields {
		c.headers.Add(field)
	}
	return nil
}

// HeaderFieldAt resolves one HPACK index for this connection.
func (c *Connection) HeaderFieldAt(index int) (HeaderField, bool) {
	return c.headers.Lookup(index)
}

// Close moves the connection to the closed state and returns the
// GOAWAY payload a peer should receive.
func (c *Connection) Close(code ErrorCode) []byte {
	c.state = StateClosed
	return GoAway{LastStreamID: c.lastStream, Code: code}.Encode()
}

// KeyScheduleFor returns a fresh key schedule bound to the
// negotiated suite and an optional pre-shared key.
func (c *Connection) KeyScheduleFor(psk []byte) *KeySchedule {
	return NewKeySchedule(c.suite, psk)
}
