//go:build cgo && windows && amd64

package fastslhdsa

// The static native library for windows_amd64. A release of this module ships it;
// in a source checkout, go generate builds it with zig.

/*
#cgo LDFLAGS: ${SRCDIR}/libfastslhdsa_windows_amd64.a -lbcrypt -lntdll
*/
import "C"

// nativeLibraryKey names the static library this build links.
const nativeLibraryKey = "windows_amd64"
