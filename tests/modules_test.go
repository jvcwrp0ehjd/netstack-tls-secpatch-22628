package netproto_test

import (
	"bytes"
	"testing"
	"time"

	"example.com/netstack/environment/netproto"
)

func TestModuleWireHeadersRoundTrip(t *testing.T) {
	raw, err := netproto.EncodeRecordHeader(netproto.RecordHeader{
		ContentType: netproto.ContentTypeHandshake, Length: 4})
	if err != nil {
		t.Fatalf("encode record header: %v", err)
	}
	header, payload, err := netproto.DecodeRecordHeader(append(raw, 1, 2, 3, 4))
	if err != nil || header.Length != 4 || len(payload) != 4 {
		t.Fatalf("decode record header: %+v %v %v", header, payload, err)
	}
	if netproto.ContentTypeName(header.ContentType) != "handshake" {
		t.Fatal("content type name mismatch")
	}
	frameRaw, err := netproto.EncodeFrameHeader(netproto.FrameHeader{
		Length: 3, Type: netproto.FrameData, StreamID: 5})
	if err != nil {
		t.Fatalf("encode frame header: %v", err)
	}
	frame, body, err := netproto.DecodeFrameHeader(append(frameRaw, 9, 8, 7))
	if err != nil || frame.StreamID != 5 || len(body) != 3 {
		t.Fatalf("decode frame header: %+v %v %v", frame, body, err)
	}
	if netproto.FrameTypeName(frame.Type) != "DATA" ||
		!netproto.ClientStreamID(5) || netproto.ServerStreamID(5) {
		t.Fatal("frame helpers mismatch")
	}
}

func TestModuleAlertRoundTrip(t *testing.T) {
	alert := netproto.Alert{Level: netproto.AlertFatal,
		Description: netproto.AlertRecordOverflow}
	decoded, err := netproto.DecodeAlert(alert.Encode())
	if err != nil || decoded != alert || !decoded.Fatal() {
		t.Fatalf("alert round trip: %+v %v", decoded, err)
	}
	if got := netproto.AlertForError(netproto.ErrRecordOverflow); got != alert {
		t.Fatalf("alert mapping: %+v", got)
	}
	if _, err := netproto.DecodeAlert([]byte{2}); err == nil {
		t.Fatal("short alert accepted")
	}
}

func TestModuleCipherSuiteSelection(t *testing.T) {
	suite, err := netproto.SelectCipherSuite(
		[]uint16{netproto.TLSAES256GCMSHA384, netproto.TLSAES128GCMSHA256},
		netproto.SupportedCipherSuites(), true)
	if err != nil || suite.ID != netproto.TLSAES128GCMSHA256 {
		t.Fatalf("local preference selection: %+v %v", suite, err)
	}
	if !suite.UsesSHA384() == true && suite.HashLength != 32 {
		t.Fatal("hash length mismatch")
	}
	if suite.MaxCiphertextLength() != netproto.MaxFragmentLength+17 {
		t.Fatal("ciphertext bound mismatch")
	}
}

func TestModuleExtensionsRoundTrip(t *testing.T) {
	alpn, err := netproto.EncodeALPN([]string{"h2", "http/1.1"})
	if err != nil {
		t.Fatalf("encode alpn: %v", err)
	}
	name, err := netproto.EncodeServerName("example.test")
	if err != nil {
		t.Fatalf("encode server name: %v", err)
	}
	block, err := netproto.EncodeExtensions([]netproto.Extension{
		{Type: netproto.ExtALPN, Data: alpn},
		{Type: netproto.ExtServerName, Data: name},
	})
	if err != nil {
		t.Fatalf("encode extensions: %v", err)
	}
	list, err := netproto.ParseExtensions(block)
	if err != nil || len(list) != 2 {
		t.Fatalf("parse extensions: %v %v", list, err)
	}
	ext, ok := netproto.FindExtension(list, netproto.ExtALPN)
	if !ok {
		t.Fatal("alpn extension missing")
	}
	protocols, err := netproto.ParseALPN(ext.Data)
	if err != nil || netproto.SelectALPN(protocols, []string{"h2"}) != "h2" {
		t.Fatalf("alpn selection: %v %v", protocols, err)
	}
	host, err := netproto.ParseServerName(list[1].Data)
	if err != nil || host != "example.test" {
		t.Fatalf("server name: %q %v", host, err)
	}
}

func TestModuleKeyScheduleDerivation(t *testing.T) {
	suite, _ := netproto.LookupCipherSuite(netproto.TLSAES128GCMSHA256)
	schedule := netproto.NewKeySchedule(suite, nil)
	handshake, err := schedule.AdvanceToHandshake(seededBytes(32))
	if err != nil || len(handshake) != 32 {
		t.Fatalf("handshake secret: %d %v", len(handshake), err)
	}
	keys, err := netproto.DeriveTrafficKeys(suite, handshake)
	if err != nil || len(keys.Key) != 16 || len(keys.IV) != 12 {
		t.Fatalf("traffic keys: %+v %v", keys, err)
	}
	nonce := netproto.RecordNonce(keys.IV, 7)
	if bytes.Equal(nonce, keys.IV) || len(nonce) != 12 {
		t.Fatal("record nonce did not mix the sequence number")
	}
	if _, err := schedule.AdvanceToMaster(); err != nil {
		t.Fatalf("master secret: %v", err)
	}
	exporter, err := schedule.ExporterSecret(seededBytes(32))
	if err != nil || len(exporter) != 32 {
		t.Fatalf("exporter secret: %d %v", len(exporter), err)
	}
	again := netproto.HKDFExtract(suite, nil, seededBytes(32))
	if len(again) != 32 {
		t.Fatal("hkdf extract length mismatch")
	}
}

func TestModuleTranscriptClone(t *testing.T) {
	transcript := netproto.NewTranscript()
	if err := transcript.WriteMessage(netproto.HandshakeClientHello,
		[]byte("hello")); err != nil {
		t.Fatalf("write client hello: %v", err)
	}
	clone, err := transcript.Clone()
	if err != nil {
		t.Fatalf("clone transcript: %v", err)
	}
	if err := clone.WriteMessage(netproto.HandshakeServerHello,
		[]byte("world")); err != nil {
		t.Fatalf("write server hello: %v", err)
	}
	if bytes.Equal(transcript.Sum(), clone.Sum()) {
		t.Fatal("clone did not diverge")
	}
	if transcript.Messages() != 1 || clone.Messages() != 2 {
		t.Fatal("message counts mismatch")
	}
	synthetic, err := netproto.SyntheticTranscript(transcript.Sum())
	if err != nil || len(synthetic) != 36 {
		t.Fatalf("synthetic transcript: %d %v", len(synthetic), err)
	}
	kind, body, rest, err := netproto.DecodeHandshakeMessage(synthetic)
	if err != nil || kind != netproto.HandshakeMessageHash ||
		len(body) != 32 || len(rest) != 0 {
		t.Fatalf("decode synthetic: %v %d %v", kind, len(body), err)
	}
}

func TestModuleSessionCacheEviction(t *testing.T) {
	cache := netproto.NewSessionCache(2)
	now := time.Unix(1700000000, 0)
	for _, id := range []string{"a", "b", "c"} {
		entry := netproto.SessionEntry{ID: id, Secret: []byte(id),
			IssuedAt: now, ExpiresAt: now.Add(time.Hour)}
		if err := cache.Put(entry); err != nil {
			t.Fatalf("put %s: %v", id, err)
		}
	}
	if cache.Len() != 2 || cache.Evicted() != 1 {
		t.Fatalf("cache size %d evicted %d", cache.Len(), cache.Evicted())
	}
	if _, ok := cache.Get("a", now); ok {
		t.Fatal("oldest session was not evicted")
	}
	entry, ok := cache.Get("c", now)
	if !ok || entry.Uses != 1 {
		t.Fatalf("get c: %+v %v", entry, ok)
	}
	if removed := cache.Prune(now.Add(2 * time.Hour)); removed != 2 {
		t.Fatalf("prune removed %d", removed)
	}
}

func TestModuleFlowControlWindows(t *testing.T) {
	flow := netproto.NewFlowController(100)
	flow.OpenStream(1)
	if err := flow.Consume(1, 60); err != nil {
		t.Fatalf("consume: %v", err)
	}
	if flow.Available(1) != 40 {
		t.Fatalf("available %d, want 40", flow.Available(1))
	}
	if err := flow.Consume(1, 41); err == nil {
		t.Fatal("over-window consume accepted")
	}
	if err := flow.WindowUpdate(0, 100); err != nil {
		t.Fatalf("connection update: %v", err)
	}
	if err := flow.WindowUpdate(1, 100); err != nil {
		t.Fatalf("stream update: %v", err)
	}
	if err := flow.Consume(1, 41); err != nil {
		t.Fatalf("consume after update: %v", err)
	}
	if flow.ConsumedTotal() != 101 {
		t.Fatalf("consumed total %d", flow.ConsumedTotal())
	}
}

func TestModuleHPACKTableAndIntegers(t *testing.T) {
	encoded, err := netproto.EncodeHPACKInteger(5, 0, 1337)
	if err != nil {
		t.Fatalf("encode integer: %v", err)
	}
	value, used, err := netproto.DecodeHPACKInteger(5, encoded)
	if err != nil || value != 1337 || used != len(encoded) {
		t.Fatalf("integer round trip: %d %d %v", value, used, err)
	}
	text, err := netproto.EncodeHPACKString("example.test")
	if err != nil {
		t.Fatalf("encode string: %v", err)
	}
	decoded, _, err := netproto.DecodeHPACKString(text)
	if err != nil || decoded != "example.test" {
		t.Fatalf("string round trip: %q %v", decoded, err)
	}
	table := netproto.NewHPACKTable(128)
	table.Add(netproto.HeaderField{Name: "x-one", Value: "1"})
	table.Add(netproto.HeaderField{Name: "x-two", Value: "2"})
	field, ok := table.Lookup(62)
	if !ok || field.Name != "x-two" {
		t.Fatalf("dynamic lookup: %+v %v", field, ok)
	}
	static, ok := table.Lookup(2)
	if !ok || static.Value != "GET" {
		t.Fatalf("static lookup: %+v %v", static, ok)
	}
	fields := []netproto.HeaderField{{Name: ":method", Value: "GET"}}
	if err := netproto.ValidateHeaderFields(fields); err != nil {
		t.Fatalf("validate fields: %v", err)
	}
	if netproto.HeaderListSize(fields) != 42 {
		t.Fatal("header list size mismatch")
	}
}

func TestModuleSettingsRoundTrip(t *testing.T) {
	settings := netproto.DefaultSettings()
	settings.MaxConcurrentStreams = 100
	settings.EnablePush = false
	payload := settings.EncodeSettingsPayload()
	parsed, err := netproto.ParseSettingsPayload(
		netproto.DefaultSettings(), payload)
	if err != nil || parsed.MaxConcurrentStreams != 100 || parsed.EnablePush {
		t.Fatalf("settings round trip: %+v %v", parsed, err)
	}
	changed := netproto.DiffSettings(netproto.DefaultSettings(), parsed)
	if len(changed) != 2 {
		t.Fatalf("changed settings %v", changed)
	}
	if err := parsed.Validate(); err != nil {
		t.Fatalf("validate settings: %v", err)
	}
}

func TestModuleGoAwayAndPing(t *testing.T) {
	goaway := netproto.GoAway{LastStreamID: 9,
		Code: netproto.CodeEnhanceYourCalm, Debug: []byte("slow down")}
	decoded, err := netproto.DecodeGoAway(goaway.Encode())
	if err != nil || decoded.LastStreamID != 9 ||
		decoded.Code.Name() != "ENHANCE_YOUR_CALM" {
		t.Fatalf("goaway round trip: %+v %v", decoded, err)
	}
	code, err := netproto.DecodeResetStream(
		netproto.EncodeResetStream(netproto.CodeCancel))
	if err != nil || code != netproto.CodeCancel {
		t.Fatalf("reset round trip: %v %v", code, err)
	}
	ping, err := netproto.EncodePing([]byte{1, 2, 3})
	if err != nil || len(ping) != 8 {
		t.Fatalf("ping encode: %d %v", len(ping), err)
	}
	if _, err := netproto.DecodePing(ping); err != nil {
		t.Fatalf("ping decode: %v", err)
	}
	update, err := netproto.EncodeWindowUpdate(1024)
	if err != nil {
		t.Fatalf("window update encode: %v", err)
	}
	increment, err := netproto.DecodeWindowUpdate(update)
	if err != nil || increment != 1024 {
		t.Fatalf("window update round trip: %d %v", increment, err)
	}
}

func TestModuleConnectionFacade(t *testing.T) {
	conn, err := netproto.NewConnection(netproto.Config{
		ServerName: "example.test"})
	if err != nil {
		t.Fatalf("new connection: %v", err)
	}
	if conn.State() != netproto.StateStart {
		t.Fatal("initial state mismatch")
	}
	suite, err := conn.NegotiateSuite(
		[]uint16{netproto.TLSChaCha20Poly1305SHA256})
	if err != nil || suite.ID != netproto.TLSChaCha20Poly1305SHA256 {
		t.Fatalf("negotiate suite: %+v %v", suite, err)
	}
	if conn.NegotiateALPN([]string{"h2"}) != "h2" || conn.Protocol() != "h2" {
		t.Fatal("alpn negotiation mismatch")
	}
	if err := conn.BeginHandshake(netproto.HandshakeClientHello,
		[]byte("hello")); err != nil {
		t.Fatalf("begin handshake: %v", err)
	}
	key := seededBytes(32)
	suiteNow := conn.Suite()
	expected := netproto.FinishedVerifyData(suiteNow, key,
		conn.TranscriptHashNow())
	if !conn.CompleteHandshake(key, expected) {
		t.Fatal("handshake completion rejected")
	}
	if conn.State() != netproto.StateEstablished {
		t.Fatal("established state mismatch")
	}
	header, err := netproto.EncodeRecordHeader(netproto.RecordHeader{
		ContentType: netproto.ContentTypeApplicationData, Length: 3})
	if err != nil {
		t.Fatalf("record header: %v", err)
	}
	if err := conn.ProcessWireRecord(append(header, 1, 2, 3)); err != nil {
		t.Fatalf("wire record: %v", err)
	}
	if conn.BufferedPayload() != 3 {
		t.Fatal("buffered payload mismatch")
	}
	conn.OpenStream(1)
	now := time.Unix(1700000000, 0)
	frame := netproto.FrameHeader{Type: netproto.FrameHeaders,
		Flags: 0x4, StreamID: 1, Length: 4}
	if err := conn.ProcessFrame(frame, []byte{1, 2, 3, 4}, now); err != nil {
		t.Fatalf("headers frame: %v", err)
	}
	if err := conn.AcceptHeaderFields([]netproto.HeaderField{
		{Name: ":status", Value: "200"}}); err != nil {
		t.Fatalf("accept headers: %v", err)
	}
	if field, ok := conn.HeaderFieldAt(62); !ok || field.Value != "200" {
		t.Fatalf("stored header: %+v %v", field, ok)
	}
	snapshot := conn.Metrics()
	if snapshot.RecordsIn != 1 || snapshot.Handshakes != 1 ||
		snapshot.HeaderBlocks != 1 {
		t.Fatalf("metrics snapshot: %+v", snapshot)
	}
	if len(conn.Close(netproto.CodeNoError)) != 8 {
		t.Fatal("close payload mismatch")
	}
}
