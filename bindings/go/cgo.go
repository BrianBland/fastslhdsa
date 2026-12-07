//go:build cgo && (linux || darwin || windows) && (amd64 || arm64)

package fastslhdsa

/*
#cgo windows CFLAGS: -DFASTSLHDSA_STATIC
#include <stdlib.h>
#include "fastslhdsa.h"
*/
import "C"

import (
	"fmt"
	"unsafe"
)

// abiVersion is the FASTSLHDSA_ABI_VERSION this package was written for.
const abiVersion = 1

const statusOK = C.FASTSLHDSA_OK

func init() {
	if C.FASTSLHDSA_ABI_VERSION != abiVersion {
		panic(fmt.Sprintf("fastslhdsa: fastslhdsa.h declares ABI version %d, this Go package needs %d: regenerate with go generate",
			int(C.FASTSLHDSA_ABI_VERSION), abiVersion))
	}
	if status := C.fastslhdsa_check_abi(abiVersion); status != statusOK {
		panic(fmt.Sprintf("fastslhdsa: the linked native library has ABI version %d, this Go package needs %d: "+
			"rebuild it with go generate or use the module version that ships it",
			int(C.fastslhdsa_abi_version()), abiVersion))
	}
}

// bytesPointer is the C pointer of b, or NULL for an empty slice (the ABI
// accepts NULL only with length 0).
func bytesPointer(b []byte) *C.uint8_t {
	if len(b) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(b)))
}

func sizeOf(b []byte) C.size_t {
	return C.size_t(len(b))
}

// LibraryVersion is the version string of the linked native library.
func LibraryVersion() string {
	return C.GoString(C.fastslhdsa_version())
}

// CPUVariant names the SHA-256 code path the native library picked for this
// CPU ("avx512_sha", "sha_ni", "avx2", "sha3", "sha2", "portable", ...).
func CPUVariant() string {
	return C.GoString(C.fastslhdsa_cpu_variant())
}

func statusString(status C.int32_t) string {
	return C.GoString(C.fastslhdsa_status_string(status))
}
