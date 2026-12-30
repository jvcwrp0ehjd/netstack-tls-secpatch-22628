package netproto

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Wire format sizes for the two record and frame headers modelled by
// this package. TLS records carry a five byte header and HTTP/2
// frames carry a nine byte header, both in network byte order.
const (
	RecordHeaderLength  = 5
	FrameHeaderLength   = 9
	maxFramePayload     = 1<<24 - 1
	legacyRecordVersion = 0x0303
)

var (
	ErrShortRecordHeader = errors.New("record header shorter than five bytes")
	ErrShortFrameHeader  = errors.New("frame header shorter than nine bytes")
	ErrFrameTooLarge     = errors.New("frame payload exceeds the 24 bit length field")
	ErrUnknownContent    = errors.New("record content type is not recognised")
)

// RecordHeader is the decoded form of a TLSPlaintext header.
type RecordHeader struct {
	ContentType byte
	Version     uint16
	Length      int
}

// KnownContentType reports whether the byte names a content type the
// record layer understands.
func KnownContentType(contentType byte) bool {
	switch contentType {
	case ContentTypeChangeCipherSpec, ContentTypeAlert,
		ContentTypeHandshake, ContentTypeApplicationData:
		return true
	default:
		return false
	}
}

// ContentTypeName returns a stable printable name for diagnostics.
func ContentTypeName(contentType byte) string {
	switch contentType {
	case ContentTypeChangeCipherSpec:
		return "change_cipher_spec"
	case ContentTypeAlert:
		return "alert"
	case ContentTypeHandshake:
		return "handshake"
	case ContentTypeApplicationData:
		return "application_data"
	default:
		return fmt.Sprintf("unknown_%d", contentType)
	}
}

// EncodeRecordHeader serialises one record header into five bytes.
func EncodeRecordHeader(header RecordHeader) ([]byte, error) {
	if !KnownContentType(header.ContentType) {
		return nil, fmt.Errorf("%w: %d", ErrUnknownContent, header.ContentType)
	}
	if header.Length < 0 || header.Length > 0xffff {
		return nil, fmt.Errorf("record length %d does not fit two bytes", header.Length)
	}
	version := header.Version
	if version == 0 {
		version = legacyRecordVersion
	}
	out := make([]byte, RecordHeaderLength)
	out[0] = header.ContentType
	binary.BigEndian.PutUint16(out[1:3], version)
	binary.BigEndian.PutUint16(out[3:5], uint16(header.Length))
	return out, nil
}

// DecodeRecordHeader parses the first five bytes of a record and
// returns the header together with the remaining payload bytes.
func DecodeRecordHeader(raw []byte) (RecordHeader, []byte, error) {
	if len(raw) < RecordHeaderLength {
		return RecordHeader{}, nil, ErrShortRecordHeader
	}
	header := RecordHeader{
		ContentType: raw[0],
		Version:     binary.BigEndian.Uint16(raw[1:3]),
		Length:      int(binary.BigEndian.Uint16(raw[3:5])),
	}
	rest := raw[RecordHeaderLength:]
	if len(rest) < header.Length {
		return header, rest, fmt.Errorf(
			"record declares %d payload bytes, only %d present",
			header.Length, len(rest))
	}
	return header, rest[:header.Length], nil
}

// FrameType identifies an HTTP/2 frame kind by its wire code.
type FrameType byte

const (
	FrameData         FrameType = 0x0
	FrameHeaders      FrameType = 0x1
	FramePriority     FrameType = 0x2
	FrameResetStream  FrameType = 0x3
	FrameSettings     FrameType = 0x4
	FramePushPromise  FrameType = 0x5
	FramePing         FrameType = 0x6
	FrameGoAway       FrameType = 0x7
	FrameWindowUpdate FrameType = 0x8
	FrameContinuation FrameType = 0x9
)

// FrameHeader is the decoded form of an HTTP/2 frame header.
type FrameHeader struct {
	Length   int
	Type     FrameType
	Flags    byte
	StreamID uint32
}

// FrameTypeName returns a stable printable name for a frame type.
func FrameTypeName(kind FrameType) string {
	names := map[FrameType]string{
		FrameData: "DATA", FrameHeaders: "HEADERS",
		FramePriority: "PRIORITY", FrameResetStream: "RST_STREAM",
		FrameSettings: "SETTINGS", FramePushPromise: "PUSH_PROMISE",
		FramePing: "PING", FrameGoAway: "GOAWAY",
		FrameWindowUpdate: "WINDOW_UPDATE",
		FrameContinuation: "CONTINUATION",
	}
	if name, ok := names[kind]; ok {
		return name
	}
	return fmt.Sprintf("FRAME_%02x", byte(kind))
}

// EncodeFrameHeader serialises one frame header into nine bytes. The
// reserved top bit of the stream identifier is always cleared.
func EncodeFrameHeader(header FrameHeader) ([]byte, error) {
	if header.Length < 0 || header.Length > maxFramePayload {
		return nil, ErrFrameTooLarge
	}
	out := make([]byte, FrameHeaderLength)
	out[0] = byte(header.Length >> 16)
	out[1] = byte(header.Length >> 8)
	out[2] = byte(header.Length)
	out[3] = byte(header.Type)
	out[4] = header.Flags
	binary.BigEndian.PutUint32(out[5:9], header.StreamID&0x7fffffff)
	return out, nil
}

// DecodeFrameHeader parses the first nine bytes of a frame and
// returns the header together with the payload bytes it declares.
func DecodeFrameHeader(raw []byte) (FrameHeader, []byte, error) {
	if len(raw) < FrameHeaderLength {
		return FrameHeader{}, nil, ErrShortFrameHeader
	}
	header := FrameHeader{
		Length:   int(raw[0])<<16 | int(raw[1])<<8 | int(raw[2]),
		Type:     FrameType(raw[3]),
		Flags:    raw[4],
		StreamID: binary.BigEndian.Uint32(raw[5:9]) & 0x7fffffff,
	}
	rest := raw[FrameHeaderLength:]
	if len(rest) < header.Length {
		return header, rest, fmt.Errorf(
			"%s frame declares %d payload bytes, only %d present",
			FrameTypeName(header.Type), header.Length, len(rest))
	}
	return header, rest[:header.Length], nil
}

// ClientStreamID reports whether an identifier belongs to the client
// initiated odd numbered stream space.
func ClientStreamID(id uint32) bool { return id != 0 && id%2 == 1 }

// ServerStreamID reports whether an identifier belongs to the server
// initiated even numbered stream space.
func ServerStreamID(id uint32) bool { return id != 0 && id%2 == 0 }
