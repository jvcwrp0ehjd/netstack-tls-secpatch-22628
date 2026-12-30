package netproto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// ExtensionType identifies one TLS handshake extension.
type ExtensionType uint16

const (
	ExtServerName          ExtensionType = 0
	ExtSupportedGroups     ExtensionType = 10
	ExtSignatureAlgorithms ExtensionType = 13
	ExtALPN                ExtensionType = 16
	ExtSupportedVersions   ExtensionType = 43
	ExtPSKKeyExchangeModes ExtensionType = 45
	ExtKeyShare            ExtensionType = 51
	ExtEarlyData           ExtensionType = 42
	ExtPreSharedKey        ExtensionType = 41
)

// Extension is one type and value pair from a handshake message.
type Extension struct {
	Type ExtensionType
	Data []byte
}

var (
	ErrDuplicateExtension = errors.New("extension type appears more than once")
	ErrTruncatedExtension = errors.New("extension block ends inside an entry")
)

// EncodeExtensions serialises a list into the two byte length
// prefixed block used by ClientHello and ServerHello messages.
func EncodeExtensions(list []Extension) ([]byte, error) {
	seen := make(map[ExtensionType]bool, len(list))
	body := make([]byte, 0, 64)
	for _, ext := range list {
		if seen[ext.Type] {
			return nil, fmt.Errorf("%w: %d", ErrDuplicateExtension, ext.Type)
		}
		seen[ext.Type] = true
		if len(ext.Data) > 0xffff {
			return nil, fmt.Errorf("extension %d value exceeds two byte length", ext.Type)
		}
		var head [4]byte
		binary.BigEndian.PutUint16(head[0:2], uint16(ext.Type))
		binary.BigEndian.PutUint16(head[2:4], uint16(len(ext.Data)))
		body = append(body, head[:]...)
		body = append(body, ext.Data...)
	}
	if len(body) > 0xffff {
		return nil, fmt.Errorf("extension block of %d bytes is too large", len(body))
	}
	out := make([]byte, 2, len(body)+2)
	binary.BigEndian.PutUint16(out, uint16(len(body)))
	return append(out, body...), nil
}

// ParseExtensions decodes a length prefixed extension block and
// rejects duplicates and truncated entries.
func ParseExtensions(raw []byte) ([]Extension, error) {
	if len(raw) < 2 {
		return nil, ErrTruncatedExtension
	}
	declared := int(binary.BigEndian.Uint16(raw[:2]))
	body := raw[2:]
	if len(body) < declared {
		return nil, fmt.Errorf(
			"extension block declares %d bytes, only %d present",
			declared, len(body))
	}
	body = body[:declared]
	var list []Extension
	seen := make(map[ExtensionType]bool)
	for len(body) > 0 {
		if len(body) < 4 {
			return nil, ErrTruncatedExtension
		}
		kind := ExtensionType(binary.BigEndian.Uint16(body[0:2]))
		size := int(binary.BigEndian.Uint16(body[2:4]))
		body = body[4:]
		if len(body) < size {
			return nil, fmt.Errorf(
				"extension %d declares %d bytes, only %d remain",
				kind, size, len(body))
		}
		if seen[kind] {
			return nil, fmt.Errorf("%w: %d", ErrDuplicateExtension, kind)
		}
		seen[kind] = true
		value := make([]byte, size)
		copy(value, body[:size])
		list = append(list, Extension{Type: kind, Data: value})
		body = body[size:]
	}
	return list, nil
}

// FindExtension returns the first entry of the given type.
func FindExtension(list []Extension, kind ExtensionType) (Extension, bool) {
	for _, ext := range list {
		if ext.Type == kind {
			return ext, true
		}
	}
	return Extension{}, false
}

// EncodeALPN builds an application protocol list value.
func EncodeALPN(protocols []string) ([]byte, error) {
	body := make([]byte, 0, 32)
	for _, proto := range protocols {
		if len(proto) == 0 || len(proto) > 255 {
			return nil, fmt.Errorf("protocol name %q has an invalid length", proto)
		}
		body = append(body, byte(len(proto)))
		body = append(body, proto...)
	}
	out := make([]byte, 2, len(body)+2)
	binary.BigEndian.PutUint16(out, uint16(len(body)))
	return append(out, body...), nil
}

// ParseALPN decodes an application protocol list value.
func ParseALPN(data []byte) ([]string, error) {
	if len(data) < 2 {
		return nil, errors.New("alpn value shorter than its length prefix")
	}
	declared := int(binary.BigEndian.Uint16(data[:2]))
	body := data[2:]
	if len(body) < declared {
		return nil, fmt.Errorf("alpn list declares %d bytes, only %d present",
			declared, len(body))
	}
	body = body[:declared]
	var protocols []string
	for len(body) > 0 {
		size := int(body[0])
		body = body[1:]
		if size == 0 || len(body) < size {
			return nil, errors.New("alpn entry length runs past the list")
		}
		protocols = append(protocols, string(body[:size]))
		body = body[size:]
	}
	return protocols, nil
}

// SelectALPN returns the first locally preferred protocol that the
// peer also offered, or an empty string when nothing overlaps.
func SelectALPN(offered, preferred []string) string {
	offeredSet := make(map[string]bool, len(offered))
	for _, proto := range offered {
		offeredSet[strings.ToLower(proto)] = true
	}
	for _, proto := range preferred {
		if offeredSet[strings.ToLower(proto)] {
			return proto
		}
	}
	return ""
}

// EncodeServerName builds a single host_name server_name value.
func EncodeServerName(host string) ([]byte, error) {
	if host == "" || len(host) > 0xfffd {
		return nil, fmt.Errorf("server name %q has an invalid length", host)
	}
	entry := make([]byte, 0, len(host)+3)
	entry = append(entry, 0)
	var size [2]byte
	binary.BigEndian.PutUint16(size[:], uint16(len(host)))
	entry = append(entry, size[:]...)
	entry = append(entry, host...)
	out := make([]byte, 2, len(entry)+2)
	binary.BigEndian.PutUint16(out, uint16(len(entry)))
	return append(out, entry...), nil
}

// ParseServerName extracts the first host_name from a server_name
// extension value.
func ParseServerName(data []byte) (string, error) {
	if len(data) < 2 {
		return "", errors.New("server_name value shorter than its length prefix")
	}
	declared := int(binary.BigEndian.Uint16(data[:2]))
	body := data[2:]
	if len(body) < declared {
		return "", fmt.Errorf("server_name list declares %d bytes, only %d present",
			declared, len(body))
	}
	body = body[:declared]
	for len(body) >= 3 {
		kind := body[0]
		size := int(binary.BigEndian.Uint16(body[1:3]))
		body = body[3:]
		if len(body) < size {
			return "", errors.New("server_name entry runs past the list")
		}
		if kind == 0 {
			return string(body[:size]), nil
		}
		body = body[size:]
	}
	return "", errors.New("server_name list holds no host_name entry")
}
