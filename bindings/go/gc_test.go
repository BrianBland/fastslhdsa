//go:build cgo && (linux || darwin || windows) && (amd64 || arm64)

package fastslhdsa

import (
	"runtime"
	"time"
)

func runtimeGC() {
	runtime.GC()
	time.Sleep(10 * time.Millisecond)
}
