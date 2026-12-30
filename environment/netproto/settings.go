package netproto

import (
	"encoding/binary"
	"fmt"
	"sort"
)

// SettingID identifies one HTTP/2 connection setting.
type SettingID uint16

const (
	SettingHeaderTableSize      SettingID = 0x1
	SettingEnablePush           SettingID = 0x2
	SettingMaxConcurrentStreams SettingID = 0x3
	SettingInitialWindowSize    SettingID = 0x4
	SettingMaxFrameSize         SettingID = 0x5
	SettingMaxHeaderListSize    SettingID = 0x6
)

// Frame size bounds from RFC 9113 section 6.5.2.
const (
	MinMaxFrameSize     = 16384
	DefaultMaxFrameSize = 16384
	LargestMaxFrameSize = 16777215
)

// Settings is a validated set of connection parameters with the RFC
// defaults filled in for anything the peer did not send.
type Settings struct {
	HeaderTableSize      uint32
	EnablePush           bool
	MaxConcurrentStreams uint32
	InitialWindowSize    uint32
	MaxFrameSize         uint32
	MaxHeaderListSize    uint32
}

// DefaultSettings returns the parameter set a connection starts
// with before any SETTINGS frame arrives.
func DefaultSettings() Settings {
	return Settings{
		HeaderTableSize:      4096,
		EnablePush:           true,
		MaxConcurrentStreams: 0xffffffff,
		InitialWindowSize:    InitialFlowWindow,
		MaxFrameSize:         DefaultMaxFrameSize,
		MaxHeaderListSize:    0xffffffff,
	}
}

// Validate checks every field against its legal range.
func (s Settings) Validate() error {
	if s.InitialWindowSize > MaxFlowWindow {
		return fmt.Errorf("initial window size %d exceeds the flow maximum",
			s.InitialWindowSize)
	}
	if s.MaxFrameSize < MinMaxFrameSize || s.MaxFrameSize > LargestMaxFrameSize {
		return fmt.Errorf("max frame size %d is outside %d to %d",
			s.MaxFrameSize, MinMaxFrameSize, LargestMaxFrameSize)
	}
	return nil
}

// Apply folds one identifier and value pair into the set. Unknown
// identifiers are ignored, as the specification requires.
func (s *Settings) Apply(id SettingID, value uint32) error {
	switch id {
	case SettingHeaderTableSize:
		s.HeaderTableSize = value
	case SettingEnablePush:
		if value > 1 {
			return fmt.Errorf("enable push value %d is not zero or one", value)
		}
		s.EnablePush = value == 1
	case SettingMaxConcurrentStreams:
		s.MaxConcurrentStreams = value
	case SettingInitialWindowSize:
		if value > MaxFlowWindow {
			return fmt.Errorf("initial window size %d exceeds the flow maximum", value)
		}
		s.InitialWindowSize = value
	case SettingMaxFrameSize:
		if value < MinMaxFrameSize || value > LargestMaxFrameSize {
			return fmt.Errorf("max frame size %d is outside the legal range", value)
		}
		s.MaxFrameSize = value
	case SettingMaxHeaderListSize:
		s.MaxHeaderListSize = value
	default:
		return nil
	}
	return nil
}

// ParseSettingsPayload decodes a SETTINGS frame body onto base and
// returns the updated set. The body must hold whole six byte pairs.
func ParseSettingsPayload(base Settings, payload []byte) (Settings, error) {
	if len(payload)%6 != 0 {
		return base, fmt.Errorf(
			"settings payload of %d bytes is not a multiple of six", len(payload))
	}
	out := base
	seen := make(map[SettingID]bool)
	for offset := 0; offset < len(payload); offset += 6 {
		id := SettingID(binary.BigEndian.Uint16(payload[offset : offset+2]))
		value := binary.BigEndian.Uint32(payload[offset+2 : offset+6])
		if seen[id] {
			return base, fmt.Errorf("setting %d appears twice in one frame", id)
		}
		seen[id] = true
		if err := out.Apply(id, value); err != nil {
			return base, err
		}
	}
	return out, nil
}

// EncodeSettingsPayload serialises the fields that differ from the
// RFC defaults, in identifier order for byte stable output.
func (s Settings) EncodeSettingsPayload() []byte {
	defaults := DefaultSettings()
	pairs := map[SettingID]uint32{}
	if s.HeaderTableSize != defaults.HeaderTableSize {
		pairs[SettingHeaderTableSize] = s.HeaderTableSize
	}
	if s.EnablePush != defaults.EnablePush {
		pairs[SettingEnablePush] = 0
	}
	if s.MaxConcurrentStreams != defaults.MaxConcurrentStreams {
		pairs[SettingMaxConcurrentStreams] = s.MaxConcurrentStreams
	}
	if s.InitialWindowSize != defaults.InitialWindowSize {
		pairs[SettingInitialWindowSize] = s.InitialWindowSize
	}
	if s.MaxFrameSize != defaults.MaxFrameSize {
		pairs[SettingMaxFrameSize] = s.MaxFrameSize
	}
	if s.MaxHeaderListSize != defaults.MaxHeaderListSize {
		pairs[SettingMaxHeaderListSize] = s.MaxHeaderListSize
	}
	ids := make([]int, 0, len(pairs))
	for id := range pairs {
		ids = append(ids, int(id))
	}
	sort.Ints(ids)
	out := make([]byte, 0, len(ids)*6)
	for _, raw := range ids {
		id := SettingID(raw)
		var pair [6]byte
		binary.BigEndian.PutUint16(pair[0:2], uint16(id))
		binary.BigEndian.PutUint32(pair[2:6], pairs[id])
		out = append(out, pair[:]...)
	}
	return out
}

// DiffSettings lists identifiers whose values changed between two
// sets, for applying side effects such as window resizing.
func DiffSettings(before, after Settings) []SettingID {
	var changed []SettingID
	if before.HeaderTableSize != after.HeaderTableSize {
		changed = append(changed, SettingHeaderTableSize)
	}
	if before.EnablePush != after.EnablePush {
		changed = append(changed, SettingEnablePush)
	}
	if before.MaxConcurrentStreams != after.MaxConcurrentStreams {
		changed = append(changed, SettingMaxConcurrentStreams)
	}
	if before.InitialWindowSize != after.InitialWindowSize {
		changed = append(changed, SettingInitialWindowSize)
	}
	if before.MaxFrameSize != after.MaxFrameSize {
		changed = append(changed, SettingMaxFrameSize)
	}
	if before.MaxHeaderListSize != after.MaxHeaderListSize {
		changed = append(changed, SettingMaxHeaderListSize)
	}
	return changed
}
