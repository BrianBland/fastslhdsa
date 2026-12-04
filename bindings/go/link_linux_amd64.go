//go:build cgo && linux && amd64 && !fastslhdsa_musl

package fastslhdsa

// The static native library for linux_amd64. A release of this module ships it;
// in a source checkout, go generate builds it with zig.

/*
#cgo LDFLAGS: ${SRCDIR}/libfastslhdsa_linux_amd64.a -lpthread
#include <stdint.h>
#if !defined(__GLIBC__)
#error "fastslhdsa: this C compiler does not target glibc; for musl libc build with -tags fastslhdsa_musl"
#endif
*/
import "C"

// nativeLibraryKey names the static library this build links.
const nativeLibraryKey = "linux_amd64"
