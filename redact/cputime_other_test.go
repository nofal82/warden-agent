//go:build !linux

package redact

import "time"

// runDelay is zero where the kernel's per-thread run delay is not
// available: the timing gates then measure plain wall time, as they did
// before issue #102 (redact/ is a public package; its tests build on
// every platform).
func runDelay() (time.Duration, error) { return 0, nil }
