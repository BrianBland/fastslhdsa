/* The C ABI of fastslhdsa, found through pkg-config (fastslhdsa.pc). */
#if defined(__has_include)
#if !__has_include(<fastslhdsa.h>)
#error "fastslhdsa.h not found: run bindings/swift/scripts/build-native (needs Zig) and set PKG_CONFIG_PATH to the directory it prints; see bindings/swift/README.md"
#endif
#endif
/* The Swift package links the static library. */
#if defined(_WIN32) && !defined(FASTSLHDSA_STATIC)
#define FASTSLHDSA_STATIC
#endif
#include <fastslhdsa.h>
