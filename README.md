# fastslhdsa

Fast, zero-allocation SLH-DSA (FIPS 205) in Zig, starting with SLH-DSA-SHA2-128s.

Goals: byte-identical output to FIPS 205, signing under 10 ms for SHA2-128s with
the standard parameters, std-only, no allocator in the library.

Status: work in progress.
