//go:build !cgo || !(linux || darwin || windows) || !(amd64 || arm64)

package fastslhdsa

// This package links the fastslhdsa native library through cgo. It needs
// CGO_ENABLED=1 with a C compiler, on linux, darwin or windows, amd64 or
// arm64. The undefined name below makes any other build fail with this hint.
var _ = fastslhdsa_requires_cgo_CGO_ENABLED_1_and_linux_darwin_windows_on_amd64_or_arm64
