/**
 * SLH-DSA (FIPS 205) signatures on top of the fastslhdsa native library.
 *
 * <p>Start with {@link io.github.gakonst.fastslhdsa.FastSlhDsa} for one-shot
 * key generation, signing and verification, and
 * {@link io.github.gakonst.fastslhdsa.Signer} for repeated signing with one
 * key. Every type in this package is non-null unless marked otherwise.
 */
@NullMarked
package io.github.gakonst.fastslhdsa;

import org.jspecify.annotations.NullMarked;
