package netproto

import (
	"errors"
	"fmt"
	"strings"
)

// HeaderField is one name and value pair in a header list.
type HeaderField struct {
	Name  string
	Value string
}

// Size returns the HPACK accounting size of the field: name plus
// value plus the fixed 32 byte per entry overhead.
func (h HeaderField) Size() int { return len(h.Name) + len(h.Value) + 32 }

var (
	ErrHPACKInteger = errors.New("hpack integer encoding is truncated or too long")
	ErrHPACKString  = errors.New("hpack string encoding runs past the buffer")
)

// EncodeHPACKInteger writes value using the prefix integer encoding
// of RFC 7541 section 5.1. The returned bytes start with the prefix
// bits already merged into the first byte.
func EncodeHPACKInteger(prefixBits uint, prefixValue byte, value int) ([]byte, error) {
	if prefixBits == 0 || prefixBits > 8 {
		return nil, fmt.Errorf("prefix width %d is outside 1 to 8 bits", prefixBits)
	}
	if value < 0 {
		return nil, fmt.Errorf("hpack integer %d is negative", value)
	}
	limit := (1 << prefixBits) - 1
	if value < limit {
		return []byte{prefixValue | byte(value)}, nil
	}
	out := []byte{prefixValue | byte(limit)}
	rest := value - limit
	for rest >= 128 {
		out = append(out, byte(rest%128+128))
		rest /= 128
	}
	return append(out, byte(rest)), nil
}

// DecodeHPACKInteger reads one prefix integer and returns the value
// plus the number of bytes consumed.
func DecodeHPACKInteger(prefixBits uint, raw []byte) (int, int, error) {
	if len(raw) == 0 {
		return 0, 0, ErrHPACKInteger
	}
	limit := (1 << prefixBits) - 1
	value := int(raw[0]) & limit
	if value < limit {
		return value, 1, nil
	}
	shift := uint(0)
	consumed := 1
	for {
		if consumed >= len(raw) || consumed > 9 {
			return 0, 0, ErrHPACKInteger
		}
		octet := raw[consumed]
		consumed++
		value += int(octet&0x7f) << shift
		shift += 7
		if octet&0x80 == 0 {
			return value, consumed, nil
		}
	}
}

// EncodeHPACKString writes a raw, non Huffman coded string literal.
func EncodeHPACKString(value string) ([]byte, error) {
	head, err := EncodeHPACKInteger(7, 0, len(value))
	if err != nil {
		return nil, err
	}
	return append(head, value...), nil
}

// DecodeHPACKString reads one raw string literal. Huffman coded
// strings are reported so the caller can route them elsewhere.
func DecodeHPACKString(raw []byte) (string, int, error) {
	if len(raw) == 0 {
		return "", 0, ErrHPACKString
	}
	if raw[0]&0x80 != 0 {
		return "", 0, fmt.Errorf("huffman coded hpack strings are not decoded here")
	}
	length, used, err := DecodeHPACKInteger(7, raw)
	if err != nil {
		return "", 0, err
	}
	if len(raw)-used < length {
		return "", 0, ErrHPACKString
	}
	return string(raw[used : used+length]), used + length, nil
}

// staticTable holds the RFC 7541 appendix A entries this package
// resolves by index. Index zero is unused on the wire.
var staticTable = []HeaderField{
	{},
	{Name: ":authority"},
	{Name: ":method", Value: "GET"},
	{Name: ":method", Value: "POST"},
	{Name: ":path", Value: "/"},
	{Name: ":path", Value: "/index.html"},
	{Name: ":scheme", Value: "http"},
	{Name: ":scheme", Value: "https"},
	{Name: ":status", Value: "200"},
	{Name: ":status", Value: "204"},
	{Name: ":status", Value: "206"},
	{Name: ":status", Value: "304"},
	{Name: ":status", Value: "400"},
	{Name: ":status", Value: "404"},
	{Name: ":status", Value: "500"},
	{Name: "accept-charset"},
	{Name: "accept-encoding", Value: "gzip, deflate"},
	{Name: "accept-language"},
	{Name: "accept-ranges"},
	{Name: "accept"},
	{Name: "access-control-allow-origin"},
	{Name: "age"},
	{Name: "allow"},
	{Name: "authorization"},
	{Name: "cache-control"},
	{Name: "content-disposition"},
	{Name: "content-encoding"},
	{Name: "content-language"},
	{Name: "content-length"},
	{Name: "content-location"},
	{Name: "content-range"},
	{Name: "content-type"},
	{Name: "cookie"},
	{Name: "date"},
	{Name: "etag"},
	{Name: "expect"},
	{Name: "expires"},
	{Name: "from"},
	{Name: "host"},
	{Name: "if-match"},
	{Name: "if-modified-since"},
	{Name: "if-none-match"},
	{Name: "if-range"},
	{Name: "if-unmodified-since"},
	{Name: "last-modified"},
	{Name: "link"},
	{Name: "location"},
	{Name: "max-forwards"},
	{Name: "proxy-authenticate"},
	{Name: "proxy-authorization"},
	{Name: "range"},
	{Name: "referer"},
	{Name: "refresh"},
	{Name: "retry-after"},
	{Name: "server"},
	{Name: "set-cookie"},
	{Name: "strict-transport-security"},
	{Name: "transfer-encoding"},
	{Name: "user-agent"},
	{Name: "vary"},
	{Name: "via"},
	{Name: "www-authenticate"},
}

// HPACKTable is the dynamic table with size based eviction.
type HPACKTable struct {
	maxSize int
	size    int
	entries []HeaderField
}

// NewHPACKTable returns a dynamic table capped at maxSize bytes of
// accounting size. The RFC default is 4096.
func NewHPACKTable(maxSize int) *HPACKTable {
	if maxSize < 0 {
		maxSize = 0
	}
	return &HPACKTable{maxSize: maxSize}
}

// Add inserts a field at the front, evicting oldest entries until
// the table fits its cap. A field larger than the cap empties the
// table and is not stored.
func (t *HPACKTable) Add(field HeaderField) {
	field.Name = strings.ToLower(field.Name)
	for t.size+field.Size() > t.maxSize && len(t.entries) > 0 {
		last := t.entries[len(t.entries)-1]
		t.size -= last.Size()
		t.entries = t.entries[:len(t.entries)-1]
	}
	if field.Size() > t.maxSize {
		return
	}
	t.entries = append([]HeaderField{field}, t.entries...)
	t.size += field.Size()
}

// Lookup resolves a one based index across the static and dynamic
// tables.
func (t *HPACKTable) Lookup(index int) (HeaderField, bool) {
	if index <= 0 {
		return HeaderField{}, false
	}
	if index < len(staticTable) {
		return staticTable[index], true
	}
	dynamic := index - len(staticTable)
	if dynamic < len(t.entries) {
		return t.entries[dynamic], true
	}
	return HeaderField{}, false
}

// Size reports the current accounting size of the dynamic table.
func (t *HPACKTable) Size() int { return t.size }

// Len reports how many dynamic entries are stored.
func (t *HPACKTable) Len() int { return len(t.entries) }

// SetMaxSize shrinks or grows the cap, evicting as needed.
func (t *HPACKTable) SetMaxSize(maxSize int) {
	if maxSize < 0 {
		maxSize = 0
	}
	t.maxSize = maxSize
	for t.size > t.maxSize && len(t.entries) > 0 {
		last := t.entries[len(t.entries)-1]
		t.size -= last.Size()
		t.entries = t.entries[:len(t.entries)-1]
	}
}

// HeaderListSize totals the accounting size of a header list, the
// figure SETTINGS_MAX_HEADER_LIST_SIZE bounds.
func HeaderListSize(fields []HeaderField) int {
	total := 0
	for _, field := range fields {
		total += field.Size()
	}
	return total
}

// ValidateHeaderFields checks field names are lowercase tokens and
// values carry no control bytes, per RFC 9113 section 8.2.
func ValidateHeaderFields(fields []HeaderField) error {
	for _, field := range fields {
		if field.Name == "" {
			return fmt.Errorf("header field with an empty name")
		}
		for _, r := range field.Name {
			if r >= 'A' && r <= 'Z' {
				return fmt.Errorf("header name %q is not lowercase", field.Name)
			}
			if r <= ' ' || r == 0x7f {
				return fmt.Errorf("header name %q holds a control byte", field.Name)
			}
		}
		for i := 0; i < len(field.Value); i++ {
			if field.Value[i] < 0x20 && field.Value[i] != '\t' {
				return fmt.Errorf("header %q value holds a control byte", field.Name)
			}
		}
	}
	return nil
}
