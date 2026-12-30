package netproto

import (
	"encoding/binary"
	"fmt"
)

// ErrorCode is an HTTP/2 error code from RFC 9113 section 7.
type ErrorCode uint32

const (
	CodeNoError            ErrorCode = 0x0
	CodeProtocolError      ErrorCode = 0x1
	CodeInternalError      ErrorCode = 0x2
	CodeFlowControlError   ErrorCode = 0x3
	CodeSettingsTimeout    ErrorCode = 0x4
	CodeStreamClosed       ErrorCode = 0x5
	CodeFrameSizeError     ErrorCode = 0x6
	CodeRefusedStream      ErrorCode = 0x7
	CodeCancel             ErrorCode = 0x8
	CodeCompressionError   ErrorCode = 0x9
	CodeConnectError       ErrorCode = 0xa
	CodeEnhanceYourCalm    ErrorCode = 0xb
	CodeInadequateSecurity ErrorCode = 0xc
	CodeHTTP11Required     ErrorCode = 0xd
)

// Name returns the registry name of the error code.
func (c ErrorCode) Name() string {
	names := map[ErrorCode]string{
		CodeNoError:            "NO_ERROR",
		CodeProtocolError:      "PROTOCOL_ERROR",
		CodeInternalError:      "INTERNAL_ERROR",
		CodeFlowControlError:   "FLOW_CONTROL_ERROR",
		CodeSettingsTimeout:    "SETTINGS_TIMEOUT",
		CodeStreamClosed:       "STREAM_CLOSED",
		CodeFrameSizeError:     "FRAME_SIZE_ERROR",
		CodeRefusedStream:      "REFUSED_STREAM",
		CodeCancel:             "CANCEL",
		CodeCompressionError:   "COMPRESSION_ERROR",
		CodeConnectError:       "CONNECT_ERROR",
		CodeEnhanceYourCalm:    "ENHANCE_YOUR_CALM",
		CodeInadequateSecurity: "INADEQUATE_SECURITY",
		CodeHTTP11Required:     "HTTP_1_1_REQUIRED",
	}
	if name, ok := names[c]; ok {
		return name
	}
	return fmt.Sprintf("ERROR_0x%x", uint32(c))
}

// GoAway is the decoded form of a GOAWAY frame payload.
type GoAway struct {
	LastStreamID uint32
	Code         ErrorCode
	Debug        []byte
}

// Encode serialises the GOAWAY payload.
func (g GoAway) Encode() []byte {
	out := make([]byte, 8, 8+len(g.Debug))
	binary.BigEndian.PutUint32(out[0:4], g.LastStreamID&0x7fffffff)
	binary.BigEndian.PutUint32(out[4:8], uint32(g.Code))
	return append(out, g.Debug...)
}

// DecodeGoAway parses a GOAWAY payload of at least eight bytes.
func DecodeGoAway(payload []byte) (GoAway, error) {
	if len(payload) < 8 {
		return GoAway{}, fmt.Errorf("goaway payload of %d bytes is too short", len(payload))
	}
	debug := make([]byte, len(payload)-8)
	copy(debug, payload[8:])
	return GoAway{
		LastStreamID: binary.BigEndian.Uint32(payload[0:4]) & 0x7fffffff,
		Code:         ErrorCode(binary.BigEndian.Uint32(payload[4:8])),
		Debug:        debug,
	}, nil
}

// EncodeResetStream serialises an RST_STREAM payload.
func EncodeResetStream(code ErrorCode) []byte {
	out := make([]byte, 4)
	binary.BigEndian.PutUint32(out, uint32(code))
	return out
}

// DecodeResetStream parses an RST_STREAM payload, which must hold
// exactly one error code.
func DecodeResetStream(payload []byte) (ErrorCode, error) {
	if len(payload) != 4 {
		return 0, fmt.Errorf("reset payload of %d bytes is not four", len(payload))
	}
	return ErrorCode(binary.BigEndian.Uint32(payload)), nil
}

// EncodePing builds a PING payload, padding short opaque data with
// zeros and rejecting data longer than eight bytes.
func EncodePing(opaque []byte) ([]byte, error) {
	if len(opaque) > 8 {
		return nil, fmt.Errorf("ping opaque data of %d bytes exceeds eight", len(opaque))
	}
	out := make([]byte, 8)
	copy(out, opaque)
	return out, nil
}

// DecodePing validates a PING payload length.
func DecodePing(payload []byte) ([]byte, error) {
	if len(payload) != 8 {
		return nil, fmt.Errorf("ping payload of %d bytes is not eight", len(payload))
	}
	out := make([]byte, 8)
	copy(out, payload)
	return out, nil
}

// EncodeWindowUpdate serialises a WINDOW_UPDATE payload.
func EncodeWindowUpdate(increment uint32) ([]byte, error) {
	if increment == 0 || increment > MaxFlowWindow {
		return nil, fmt.Errorf("window increment %d is outside the legal range", increment)
	}
	out := make([]byte, 4)
	binary.BigEndian.PutUint32(out, increment&0x7fffffff)
	return out, nil
}

// DecodeWindowUpdate parses a WINDOW_UPDATE payload and rejects a
// zero increment.
func DecodeWindowUpdate(payload []byte) (uint32, error) {
	if len(payload) != 4 {
		return 0, fmt.Errorf("window update payload of %d bytes is not four", len(payload))
	}
	increment := binary.BigEndian.Uint32(payload) & 0x7fffffff
	if increment == 0 {
		return 0, ErrZeroWindowUpdate
	}
	return increment, nil
}
