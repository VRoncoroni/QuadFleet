//go:build !linux

package hostops

import "time"

// Monotonic is not supported outside Linux.
func Monotonic() time.Duration { return 0 }
