package netproto

import (
	"errors"
	"fmt"
)

// AlertLevel distinguishes warning alerts from fatal ones.
type AlertLevel byte

const (
	AlertWarning AlertLevel = 1
	AlertFatal   AlertLevel = 2
)

// AlertDescription carries the numeric reason code of an alert.
type AlertDescription byte

const (
	AlertCloseNotify            AlertDescription = 0
	AlertUnexpectedMessage      AlertDescription = 10
	AlertBadRecordMAC           AlertDescription = 20
	AlertRecordOverflow         AlertDescription = 22
	AlertHandshakeFailure       AlertDescription = 40
	AlertBadCertificate         AlertDescription = 42
	AlertUnsupportedCertificate AlertDescription = 43
	AlertCertificateRevoked     AlertDescription = 44
	AlertCertificateExpired     AlertDescription = 45
	AlertCertificateUnknown     AlertDescription = 46
	AlertIllegalParameter       AlertDescription = 47
	AlertUnknownCA              AlertDescription = 48
	AlertDecodeError            AlertDescription = 50
	AlertDecryptError           AlertDescription = 51
	AlertProtocolVersion        AlertDescription = 70
	AlertInternalError          AlertDescription = 80
	AlertMissingExtension       AlertDescription = 109
	AlertUnsupportedExtension   AlertDescription = 110
	AlertNoApplicationProtocol  AlertDescription = 120
)

var ErrShortAlert = errors.New("alert payload shorter than two bytes")

// Alert is one decoded alert record payload.
type Alert struct {
	Level       AlertLevel
	Description AlertDescription
}

// Fatal reports whether the alert terminates the connection. The
// close_notify alert is treated as a clean shutdown signal instead.
func (a Alert) Fatal() bool {
	return a.Level == AlertFatal && a.Description != AlertCloseNotify
}

// Encode serialises the alert into its two byte wire form.
func (a Alert) Encode() []byte {
	return []byte{byte(a.Level), byte(a.Description)}
}

// String renders the alert for logs without exposing payload bytes.
func (a Alert) String() string {
	level := "warning"
	if a.Level == AlertFatal {
		level = "fatal"
	}
	return fmt.Sprintf("alert %s %s", level, a.Description.Name())
}

// Name returns the registry name of the description code.
func (d AlertDescription) Name() string {
	names := map[AlertDescription]string{
		AlertCloseNotify:            "close_notify",
		AlertUnexpectedMessage:      "unexpected_message",
		AlertBadRecordMAC:           "bad_record_mac",
		AlertRecordOverflow:         "record_overflow",
		AlertHandshakeFailure:       "handshake_failure",
		AlertBadCertificate:         "bad_certificate",
		AlertUnsupportedCertificate: "unsupported_certificate",
		AlertCertificateRevoked:     "certificate_revoked",
		AlertCertificateExpired:     "certificate_expired",
		AlertCertificateUnknown:     "certificate_unknown",
		AlertIllegalParameter:       "illegal_parameter",
		AlertUnknownCA:              "unknown_ca",
		AlertDecodeError:            "decode_error",
		AlertDecryptError:           "decrypt_error",
		AlertProtocolVersion:        "protocol_version",
		AlertInternalError:          "internal_error",
		AlertMissingExtension:       "missing_extension",
		AlertUnsupportedExtension:   "unsupported_extension",
		AlertNoApplicationProtocol:  "no_application_protocol",
	}
	if name, ok := names[d]; ok {
		return name
	}
	return fmt.Sprintf("alert_%d", byte(d))
}

// DecodeAlert parses a two byte alert payload. Extra bytes are
// reported so callers can reject smuggled trailing data.
func DecodeAlert(payload []byte) (Alert, error) {
	if len(payload) < 2 {
		return Alert{}, ErrShortAlert
	}
	if len(payload) > 2 {
		return Alert{}, fmt.Errorf("alert payload has %d trailing bytes", len(payload)-2)
	}
	level := AlertLevel(payload[0])
	if level != AlertWarning && level != AlertFatal {
		return Alert{}, fmt.Errorf("alert level %d is not recognised", payload[0])
	}
	return Alert{Level: level, Description: AlertDescription(payload[1])}, nil
}

// AlertForError maps a record layer error onto the alert a peer
// should receive, defaulting to an internal error.
func AlertForError(err error) Alert {
	switch {
	case errors.Is(err, ErrRecordOverflow):
		return Alert{Level: AlertFatal, Description: AlertRecordOverflow}
	case errors.Is(err, ErrUnexpectedMessage):
		return Alert{Level: AlertFatal, Description: AlertUnexpectedMessage}
	case errors.Is(err, ErrDowngradeDetected):
		return Alert{Level: AlertFatal, Description: AlertIllegalParameter}
	case errors.Is(err, ErrEnhanceYourCalm):
		return Alert{Level: AlertFatal, Description: AlertInternalError}
	default:
		return Alert{Level: AlertFatal, Description: AlertInternalError}
	}
}
