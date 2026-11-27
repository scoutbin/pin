//go:build linux && arm64

package engine

const (
	auditArch   = 0xC00000B7
	rejectNrBit = 0
)

func legacySyscalls() map[uint32]*spec { return nil }
