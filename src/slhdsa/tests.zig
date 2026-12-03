//! API behaviour: context and length checks, key import, domain separation,
//! deterministic and hedged signing, verify-after-sign, digest splitting.

const std = @import("std");
const params = @import("params.zig");
const slhdsa = @import("slhdsa.zig");
const hash = @import("hash.zig");

const testing = std.testing;
const Fast = slhdsa.SlhDsa(params.sha2_128f);
const Small = slhdsa.SlhDsa(params.sha2_128s);

fn testKeyPair(comptime Scheme: type) Scheme.KeyPair {
    const sk_seed: Scheme.Seed = @splat(0x11);
    const sk_prf: Scheme.Seed = @splat(0x22);
    const pk_seed: Scheme.Seed = @splat(0x33);
    return Scheme.keyGenInternal(&sk_seed, &sk_prf, &pk_seed);
}

test "SHA2-128s pure sign verifies and rejects a changed message or context" {
    const key_pair = testKeyPair(Small);
    var signature: Small.Signature = undefined;
    try Small.sign(&key_pair.secret_key, "message", "context", null, .{ .verify_after_sign = true }, &signature);
    try testing.expect(try Small.verify(&key_pair.public_key, "message", "context", &signature));
    try testing.expect(!try Small.verify(&key_pair.public_key, "messagf", "context", &signature));
    try testing.expect(!try Small.verify(&key_pair.public_key, "message", "", &signature));
    signature[Small.signature_bytes - 1] ^= 1;
    try testing.expect(!try Small.verify(&key_pair.public_key, "message", "context", &signature));
}

test "deterministic signing equals opt_rand = PK.seed and hedged signing differs" {
    const key_pair = testKeyPair(Fast);
    var deterministic: Fast.Signature = undefined;
    try Fast.sign(&key_pair.secret_key, "m", "", null, .{}, &deterministic);
    var explicit: Fast.Signature = undefined;
    const pk_seed: Fast.Seed = key_pair.public_key[0..Fast.n].*;
    try Fast.sign(&key_pair.secret_key, "m", "", &pk_seed, .{}, &explicit);
    try testing.expectEqualSlices(u8, &deterministic, &explicit);
    var hedged: Fast.Signature = undefined;
    const opt_rand: Fast.Seed = @splat(0x99);
    try Fast.sign(&key_pair.secret_key, "m", "", &opt_rand, .{}, &hedged);
    try testing.expect(!std.mem.eql(u8, &deterministic, &hedged));
    try testing.expect(try Fast.verify(&key_pair.public_key, "m", "", &hedged));
}

test "context of 255 bytes is accepted and 256 bytes is ContextTooLong" {
    const key_pair = testKeyPair(Fast);
    const context_max: [slhdsa.context_bytes_max]u8 = @splat(7);
    const context_long: [slhdsa.context_bytes_max + 1]u8 = @splat(7);
    var signature: Fast.Signature = undefined;
    try Fast.sign(&key_pair.secret_key, "m", &context_max, null, .{}, &signature);
    try testing.expect(try Fast.verify(&key_pair.public_key, "m", &context_max, &signature));
    try testing.expectError(error.ContextTooLong, Fast.sign(&key_pair.secret_key, "m", &context_long, null, .{}, &signature));
    try testing.expectError(error.ContextTooLong, Fast.signPrehash(&key_pair.secret_key, "m", &context_long, .sha2_256, null, .{}, &signature));
    try testing.expectError(error.ContextTooLong, Fast.verify(&key_pair.public_key, "m", &context_long, &signature));
    try testing.expectError(error.ContextTooLong, Fast.verifyPrehash(&key_pair.public_key, "m", &context_long, .sha2_256, &signature));
}

test "signatures one byte short or long are SignatureLength" {
    const key_pair = testKeyPair(Fast);
    var signature: [Fast.signature_bytes + 1]u8 = @splat(0);
    try Fast.sign(&key_pair.secret_key, "m", "", null, .{}, signature[0..Fast.signature_bytes]);
    try testing.expectError(error.SignatureLength, Fast.verify(&key_pair.public_key, "m", "", signature[0 .. Fast.signature_bytes - 1]));
    try testing.expectError(error.SignatureLength, Fast.verify(&key_pair.public_key, "m", "", &signature));
    try testing.expectError(error.SignatureLength, Fast.verifyPrehash(&key_pair.public_key, "m", "", .sha2_512, &signature));
    try testing.expect(try Fast.verify(&key_pair.public_key, "m", "", signature[0..Fast.signature_bytes]));
}

test "pure, pre-hash and internal messages are domain separated by 0x00 and 0x01" {
    const key_pair = testKeyPair(Fast);
    var signature: Fast.Signature = undefined;
    try Fast.sign(&key_pair.secret_key, "m", "ab", null, .{}, &signature);
    try testing.expect(!Fast.verifyInternal("m", &signature, &key_pair.public_key));
    try testing.expect(Fast.verifyInternal(&.{ 0x00, 2, 'a', 'b', 'm' }, &signature, &key_pair.public_key));
    try testing.expect(!try Fast.verifyPrehash(&key_pair.public_key, "m", "ab", .sha2_256, &signature));

    try Fast.signPrehash(&key_pair.secret_key, "m", "ab", .sha2_256, null, .{}, &signature);
    try testing.expect(try Fast.verifyPrehash(&key_pair.public_key, "m", "ab", .sha2_256, &signature));
    try testing.expect(!try Fast.verifyPrehash(&key_pair.public_key, "m", "ab", .sha2_512, &signature));
    try testing.expect(!try Fast.verify(&key_pair.public_key, "m", "ab", &signature));
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("m", &digest, .{});
    const prefix = [_]u8{ 0x01, 2, 'a', 'b' } ++ slhdsa.PreHash.sha2_256.oid().*;
    try testing.expect(Fast.verifyInternal(&(prefix ++ digest), &signature, &key_pair.public_key));
}

test "secret key import checks length and recomputes PK.root" {
    const key_pair = testKeyPair(Fast);
    const imported = try Fast.secretKeyFromBytes(&key_pair.secret_key);
    try testing.expectEqualSlices(u8, &key_pair.secret_key, &imported);
    try testing.expectError(error.KeyLength, Fast.secretKeyFromBytes(key_pair.secret_key[1..]));
    for ([_]usize{ 0, 2 * Fast.n, 3 * Fast.n, Fast.secret_key_bytes - 1 }) |index| {
        var corrupted = key_pair.secret_key;
        corrupted[index] ^= 0x01;
        try testing.expectError(error.KeyInconsistent, Fast.secretKeyFromBytes(&corrupted));
    }
    try testing.expectError(error.KeyLength, Fast.publicKeyFromBytes(key_pair.public_key[1..]));
    const public_key = try Fast.publicKeyFromBytes(&key_pair.public_key);
    try testing.expectEqualSlices(u8, &key_pair.public_key, &public_key);
    try testing.expectEqualSlices(u8, &key_pair.public_key, &Fast.publicKeyFromSecretKey(&key_pair.secret_key));
}

test "verify-after-sign reports an inconsistent secret key as FaultDetected" {
    const key_pair = testKeyPair(Fast);
    var corrupted = key_pair.secret_key;
    corrupted[Fast.secret_key_bytes - 1] ^= 0x80;
    var signature: Fast.Signature = undefined;
    try testing.expectError(error.FaultDetected, Fast.sign(&corrupted, "m", "", null, .{ .verify_after_sign = true }, &signature));
    try Fast.sign(&key_pair.secret_key, "m", "", null, .{ .verify_after_sign = true }, &signature);
}

test "keyGen draws SK.seed, SK.prf, PK.seed in order from the random fill" {
    var prng_a: std.Random.DefaultPrng = .init(5);
    const key_pair = Fast.keyGen(prng_a.random());
    var prng_b: std.Random.DefaultPrng = .init(5);
    var seeds: [3]Fast.Seed = undefined;
    prng_b.random().bytes(std.mem.asBytes(&seeds));
    const expected = Fast.keyGenInternal(&seeds[0], &seeds[1], &seeds[2]);
    try testing.expectEqualSlices(u8, &expected.secret_key, &key_pair.secret_key);
}

test "H_msg digest splits into md, a 54-bit idx_tree and a 9-bit idx_leaf" {
    var digest: [params.sha2_128s.m]u8 = @splat(0xff);
    var indices = Small.splitDigest(&digest);
    try testing.expectEqual((@as(u64, 1) << 54) - 1, indices.tree_index);
    try testing.expectEqual(511, indices.leaf_index);
    for (&digest, 0..) |*byte, index| byte.* = @intCast(index);
    indices = Small.splitDigest(&digest);
    try testing.expectEqualSlices(u8, digest[0..21], &indices.md);
    // bytes 21..28 = 15 16 17 18 19 1a 1b, masked to 54 bits drops the top 2 bits.
    try testing.expectEqual(0x15161718191a1b & ((@as(u64, 1) << 54) - 1), indices.tree_index);
    // bytes 28..30 = 1c 1d, masked to 9 bits.
    try testing.expectEqual(0x1c1d & 0x1ff, indices.leaf_index);
    const Big = slhdsa.SlhDsa(params.sha2_256s);
    var big_digest: [params.sha2_256s.m]u8 = @splat(0xff);
    const big = Big.splitDigest(&big_digest);
    try testing.expectEqual((@as(u64, 1) << 56) - 1, big.tree_index);
    try testing.expectEqual(255, big.leaf_index);
    big_digest = @splat(0);
    try testing.expectEqual(0, Big.splitDigest(&big_digest).tree_index);
}

test "SHAKE and SHA2 category 3 and 5 round trips" {
    inline for (.{ params.shake_128f, params.sha2_192f, params.sha2_256f, params.shake_256f }) |p| {
        const Scheme = slhdsa.SlhDsa(p);
        const key_pair = testKeyPair(Scheme);
        var signature: Scheme.Signature = undefined;
        try Scheme.sign(&key_pair.secret_key, "m", "c", null, .{ .verify_after_sign = true }, &signature);
        try testing.expect(try Scheme.verify(&key_pair.public_key, "m", "c", &signature));
        try testing.expect(!try Scheme.verify(&key_pair.public_key, "n", "c", &signature));
    }
}

test "message parts hash like their concatenation" {
    const p = params.sha2_128s;
    const H = hash.Hash(p);
    const seed: [p.n]u8 = @splat(1);
    var joined: [p.m]u8 = undefined;
    var split: [p.m]u8 = undefined;
    H.hashMessage(&seed, &seed, &seed, &hash.Message.init(&.{"abcdef"}), &joined);
    H.hashMessage(&seed, &seed, &seed, &hash.Message.init(&.{ "ab", "", "cd", "ef" }), &split);
    try testing.expectEqualSlices(u8, &joined, &split);
}
