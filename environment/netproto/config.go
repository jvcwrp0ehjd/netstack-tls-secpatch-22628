package netproto

import (
	"fmt"
	"time"
)

// Config gathers the tunables a connection is built with. Zero
// fields fall back to the defaults in DefaultConfig when the
// connection is constructed.
type Config struct {
	ServerName           string
	ALPNProtocols        []string
	CipherSuites         []uint16
	PreferLocalSuites    bool
	SessionCacheCapacity int
	TicketMaxAge         time.Duration
	TicketSkew           time.Duration
	InitialWindowSize    int
	HeaderTableSize      int
	MaxHeaderListSize    int
	EnablePush           bool
}

// DefaultConfig returns the configuration used when a caller does
// not override anything.
func DefaultConfig() Config {
	return Config{
		ALPNProtocols:        []string{"h2", "http/1.1"},
		CipherSuites:         SupportedCipherSuites(),
		PreferLocalSuites:    true,
		SessionCacheCapacity: 128,
		TicketMaxAge:         7 * 24 * time.Hour,
		TicketSkew:           10 * time.Second,
		InitialWindowSize:    InitialFlowWindow,
		HeaderTableSize:      4096,
		MaxHeaderListSize:    65536,
		EnablePush:           false,
	}
}

// withDefaults fills zero fields from the defaults. Boolean fields
// keep the caller value because false is a meaningful choice.
func (c Config) withDefaults() Config {
	defaults := DefaultConfig()
	if len(c.ALPNProtocols) == 0 {
		c.ALPNProtocols = defaults.ALPNProtocols
	}
	if len(c.CipherSuites) == 0 {
		c.CipherSuites = defaults.CipherSuites
	}
	if c.SessionCacheCapacity <= 0 {
		c.SessionCacheCapacity = defaults.SessionCacheCapacity
	}
	if c.TicketMaxAge <= 0 {
		c.TicketMaxAge = defaults.TicketMaxAge
	}
	if c.TicketSkew < 0 {
		c.TicketSkew = defaults.TicketSkew
	}
	if c.InitialWindowSize == 0 {
		c.InitialWindowSize = defaults.InitialWindowSize
	}
	if c.HeaderTableSize == 0 {
		c.HeaderTableSize = defaults.HeaderTableSize
	}
	if c.MaxHeaderListSize == 0 {
		c.MaxHeaderListSize = defaults.MaxHeaderListSize
	}
	return c
}

// Validate checks the merged configuration for values the protocol
// layers cannot honour.
func (c Config) Validate() error {
	merged := c.withDefaults()
	for _, id := range merged.CipherSuites {
		if _, ok := LookupCipherSuite(id); !ok {
			return fmt.Errorf("cipher suite 0x%04x is not supported", id)
		}
	}
	if merged.InitialWindowSize < 0 || merged.InitialWindowSize > MaxFlowWindow {
		return fmt.Errorf("initial window %d is outside the legal range",
			merged.InitialWindowSize)
	}
	if merged.HeaderTableSize < 0 {
		return fmt.Errorf("header table size %d is negative", merged.HeaderTableSize)
	}
	if merged.MaxHeaderListSize < 0 {
		return fmt.Errorf("max header list size %d is negative",
			merged.MaxHeaderListSize)
	}
	if merged.TicketSkew > merged.TicketMaxAge {
		return fmt.Errorf("ticket skew %s exceeds max age %s",
			merged.TicketSkew, merged.TicketMaxAge)
	}
	for _, proto := range merged.ALPNProtocols {
		if proto == "" || len(proto) > 255 {
			return fmt.Errorf("alpn protocol %q has an invalid length", proto)
		}
	}
	return nil
}

// SettingsFromConfig projects the HTTP/2 facing fields into a
// Settings value ready to send to the peer.
func (c Config) SettingsFromConfig() Settings {
	merged := c.withDefaults()
	settings := DefaultSettings()
	settings.HeaderTableSize = uint32(merged.HeaderTableSize)
	settings.EnablePush = merged.EnablePush
	settings.InitialWindowSize = uint32(merged.InitialWindowSize)
	settings.MaxHeaderListSize = uint32(merged.MaxHeaderListSize)
	return settings
}
