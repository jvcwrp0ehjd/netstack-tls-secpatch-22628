package netproto

import "fmt"

// CipherSuite describes one TLS 1.3 cipher suite and the sizes its
// key schedule derives for record protection.
type CipherSuite struct {
	ID         uint16
	Name       string
	HashLength int
	KeyLength  int
	IVLength   int
	AEADTagLen int
}

const (
	TLSAES128GCMSHA256        uint16 = 0x1301
	TLSAES256GCMSHA384        uint16 = 0x1302
	TLSChaCha20Poly1305SHA256 uint16 = 0x1303
	TLSAES128CCMSHA256        uint16 = 0x1304
	TLSAES128CCM8SHA256       uint16 = 0x1305
)

var cipherSuiteRegistry = []CipherSuite{
	{ID: TLSAES128GCMSHA256, Name: "TLS_AES_128_GCM_SHA256",
		HashLength: 32, KeyLength: 16, IVLength: 12, AEADTagLen: 16},
	{ID: TLSAES256GCMSHA384, Name: "TLS_AES_256_GCM_SHA384",
		HashLength: 48, KeyLength: 32, IVLength: 12, AEADTagLen: 16},
	{ID: TLSChaCha20Poly1305SHA256, Name: "TLS_CHACHA20_POLY1305_SHA256",
		HashLength: 32, KeyLength: 32, IVLength: 12, AEADTagLen: 16},
	{ID: TLSAES128CCMSHA256, Name: "TLS_AES_128_CCM_SHA256",
		HashLength: 32, KeyLength: 16, IVLength: 12, AEADTagLen: 16},
	{ID: TLSAES128CCM8SHA256, Name: "TLS_AES_128_CCM_8_SHA256",
		HashLength: 32, KeyLength: 16, IVLength: 12, AEADTagLen: 8},
}

// LookupCipherSuite returns the registry entry for a suite code.
func LookupCipherSuite(id uint16) (CipherSuite, bool) {
	for _, suite := range cipherSuiteRegistry {
		if suite.ID == id {
			return suite, true
		}
	}
	return CipherSuite{}, false
}

// SupportedCipherSuites lists every suite code this build can
// negotiate, in registry order.
func SupportedCipherSuites() []uint16 {
	ids := make([]uint16, 0, len(cipherSuiteRegistry))
	for _, suite := range cipherSuiteRegistry {
		ids = append(ids, suite.ID)
	}
	return ids
}

// SelectCipherSuite picks the first suite from the peer offer that
// also appears in the local preference list. Local order wins when
// preferLocal is set, otherwise the peer order decides.
func SelectCipherSuite(offered, preferred []uint16, preferLocal bool) (CipherSuite, error) {
	order := offered
	allowed := preferred
	if preferLocal {
		order, allowed = preferred, offered
	}
	allowedSet := make(map[uint16]bool, len(allowed))
	for _, id := range allowed {
		allowedSet[id] = true
	}
	for _, id := range order {
		if !allowedSet[id] {
			continue
		}
		if suite, ok := LookupCipherSuite(id); ok {
			return suite, nil
		}
	}
	return CipherSuite{}, fmt.Errorf(
		"no common cipher suite among %d offered codes", len(offered))
}

// MaxCiphertextLength returns the largest protected record payload
// for the suite: one maximum fragment plus inner type and tag.
func (s CipherSuite) MaxCiphertextLength() int {
	return MaxFragmentLength + 1 + s.AEADTagLen
}

// UsesSHA384 reports whether the suite key schedule hashes with the
// wider SHA-384 transcript instead of SHA-256.
func (s CipherSuite) UsesSHA384() bool { return s.HashLength == 48 }

// String renders the suite for negotiation logs.
func (s CipherSuite) String() string {
	if s.Name == "" {
		return fmt.Sprintf("cipher_suite_0x%04x", s.ID)
	}
	return s.Name
}
