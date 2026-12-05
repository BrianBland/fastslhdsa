//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

// Go's monotonic clock on Windows advances in steps longer than one verification,
// so runs are timed with the performance counter.
var (
	kernel32                  = syscall.NewLazyDLL("kernel32.dll")
	queryPerformanceCounter   = kernel32.NewProc("QueryPerformanceCounter")
	queryPerformanceFrequency = kernel32.NewProc("QueryPerformanceFrequency")
	ticksPerSecond            = readCounter(queryPerformanceFrequency)
)

func readCounter(procedure *syscall.LazyProc) int64 {
	var value int64
	succeeded, _, err := procedure.Call(uintptr(unsafe.Pointer(&value)))
	if succeeded == 0 {
		fail("%s: %v", procedure.Name, err)
	}
	if value <= 0 {
		fail("%s returned %d", procedure.Name, value)
	}
	return value
}

// clockTicks reads the monotonic clock the runs are timed with.
func clockTicks() int64 {
	return readCounter(queryPerformanceCounter)
}

// ticksToMilliseconds converts a difference of clockTicks readings.
func ticksToMilliseconds(ticks int64) float64 {
	return float64(ticks) * millisecondsPerSecond / float64(ticksPerSecond)
}
