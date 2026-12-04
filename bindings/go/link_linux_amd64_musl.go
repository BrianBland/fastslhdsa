//go:build cgo && linux && amd64 && fastslhdsa_musl

package fastslhdsa

// The static native library for linux_amd64_musl. A release of this module ships it;
// in a source checkout, go generate builds it with zig.

/*
#cgo LDFLAGS: ${SRCDIR}/libfastslhdsa_linux_amd64_musl.a
#include <stdint.h>
#if defined(__GLIBC__)
#error "fastslhdsa: -tags fastslhdsa_musl needs a C compiler that targets musl libc (this one targets glibc)"
#endif
*/
import "C"

// nativeLibraryKey names the static library this build links.
const nativeLibraryKey = "linux_amd64_musl"
