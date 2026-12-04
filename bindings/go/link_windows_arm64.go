//go:build cgo && windows && arm64

package fastslhdsa

// The static native library for windows_arm64. A release of this module ships it;
// in a source checkout, go generate builds it with zig.

/*
#cgo LDFLAGS: ${SRCDIR}/libfastslhdsa_windows_arm64.a -lbcrypt -lntdll
*/
import "C"

// nativeLibraryKey names the static library this build links.
const nativeLibraryKey = "windows_arm64"
