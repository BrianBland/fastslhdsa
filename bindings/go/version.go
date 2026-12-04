//go:build cgo && (linux || darwin || windows) && (amd64 || arm64)

package fastslhdsa

// Version is the version of this Go package; it equals the native library's
// [LibraryVersion] for a consistent build.
const Version = "0.1.0"
