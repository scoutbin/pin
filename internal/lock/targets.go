package lock

import "slices"

// SensitiveFileTargets returns the built-in sensitive file targets in held
// form, so an engine can observe them without watching every read.
func SensitiveFileTargets() []string {
	return slices.Clone(sensitiveFileTargets)
}
