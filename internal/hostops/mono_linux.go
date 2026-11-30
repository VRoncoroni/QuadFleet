//go:build linux

package hostops

import (
	"time"

	"golang.org/x/sys/unix"
)

// Monotonic returns the current CLOCK_MONOTONIC value, the clock used by
// systemd for *TimestampMonotonic properties.
func Monotonic() time.Duration {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}
	return time.Duration(ts.Nano())
}
