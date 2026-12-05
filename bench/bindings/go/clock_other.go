//go:build !windows

package main

import "time"

var clockStart = time.Now()

// clockTicks reads the monotonic clock the runs are timed with, in nanoseconds.
func clockTicks() int64 {
	return time.Since(clockStart).Nanoseconds()
}

// ticksToMilliseconds converts a difference of clockTicks readings.
func ticksToMilliseconds(ticks int64) float64 {
	return float64(ticks) / float64(time.Millisecond)
}
