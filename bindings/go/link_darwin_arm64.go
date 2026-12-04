//go:build cgo && darwin && arm64

package fastslhdsa

// The static native library for darwin_arm64. A release of this module ships it;
// in a source checkout, go generate builds it with zig.

/*
#cgo LDFLAGS: ${SRCDIR}/libfastslhdsa_darwin_arm64.a
*/
import "C"

// nativeLibraryKey names the static library this build links.
const nativeLibraryKey = "darwin_arm64"
