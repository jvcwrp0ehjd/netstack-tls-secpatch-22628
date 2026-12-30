package netproto

import "sync/atomic"

// Metrics holds monotonic counters for one connection. Every field
// is updated with atomic operations so reader goroutines can sample
// a snapshot without taking the connection lock.
type Metrics struct {
	recordsIn       atomic.Int64
	recordsRejected atomic.Int64
	bytesIn         atomic.Int64
	handshakes      atomic.Int64
	ticketsRedeemed atomic.Int64
	ticketsRejected atomic.Int64
	framesIn        atomic.Int64
	resetsIn        atomic.Int64
	headerBlocks    atomic.Int64
	alertsSent      atomic.Int64
}

// MetricsSnapshot is a plain copy of every counter at one instant.
type MetricsSnapshot struct {
	RecordsIn       int64
	RecordsRejected int64
	BytesIn         int64
	Handshakes      int64
	TicketsRedeemed int64
	TicketsRejected int64
	FramesIn        int64
	ResetsIn        int64
	HeaderBlocks    int64
	AlertsSent      int64
}

// RecordAccepted notes one accepted record and its payload size.
func (m *Metrics) RecordAccepted(size int) {
	m.recordsIn.Add(1)
	m.bytesIn.Add(int64(size))
}

// RecordRejected notes one record turned away by the record layer.
func (m *Metrics) RecordRejected() { m.recordsRejected.Add(1) }

// HandshakeCompleted notes one finished handshake.
func (m *Metrics) HandshakeCompleted() { m.handshakes.Add(1) }

// TicketRedeemed notes one accepted ticket redemption.
func (m *Metrics) TicketRedeemed() { m.ticketsRedeemed.Add(1) }

// TicketRejected notes one refused ticket redemption.
func (m *Metrics) TicketRejected() { m.ticketsRejected.Add(1) }

// FrameReceived notes one inbound HTTP/2 frame.
func (m *Metrics) FrameReceived() { m.framesIn.Add(1) }

// ResetReceived notes one inbound RST_STREAM frame.
func (m *Metrics) ResetReceived() { m.resetsIn.Add(1) }

// HeaderBlockCompleted notes one finished header block.
func (m *Metrics) HeaderBlockCompleted() { m.headerBlocks.Add(1) }

// AlertSent notes one alert written to the peer.
func (m *Metrics) AlertSent() { m.alertsSent.Add(1) }

// Snapshot copies every counter into a plain struct.
func (m *Metrics) Snapshot() MetricsSnapshot {
	return MetricsSnapshot{
		RecordsIn:       m.recordsIn.Load(),
		RecordsRejected: m.recordsRejected.Load(),
		BytesIn:         m.bytesIn.Load(),
		Handshakes:      m.handshakes.Load(),
		TicketsRedeemed: m.ticketsRedeemed.Load(),
		TicketsRejected: m.ticketsRejected.Load(),
		FramesIn:        m.framesIn.Load(),
		ResetsIn:        m.resetsIn.Load(),
		HeaderBlocks:    m.headerBlocks.Load(),
		AlertsSent:      m.alertsSent.Load(),
	}
}

// MergeSnapshot folds another snapshot into the counters, for
// aggregating per connection figures into a process total.
func (m *Metrics) MergeSnapshot(other MetricsSnapshot) {
	m.recordsIn.Add(other.RecordsIn)
	m.recordsRejected.Add(other.RecordsRejected)
	m.bytesIn.Add(other.BytesIn)
	m.handshakes.Add(other.Handshakes)
	m.ticketsRedeemed.Add(other.TicketsRedeemed)
	m.ticketsRejected.Add(other.TicketsRejected)
	m.framesIn.Add(other.FramesIn)
	m.resetsIn.Add(other.ResetsIn)
	m.headerBlocks.Add(other.HeaderBlocks)
	m.alertsSent.Add(other.AlertsSent)
}

// RejectionRate returns rejected records as a share of all records
// seen, or zero when nothing arrived yet.
func (s MetricsSnapshot) RejectionRate() float64 {
	total := s.RecordsIn + s.RecordsRejected
	if total == 0 {
		return 0
	}
	return float64(s.RecordsRejected) / float64(total)
}
