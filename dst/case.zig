//! Derives one simulation case from (seed, case index).

const std = @import("std");
const assert = std.debug.assert;
const params = @import("params.zig");

pub const sha256_block_bytes = 64;
/// Upper bound on generated messages, large enough to cross many SHA-256
/// blocks in every hash that absorbs M'.
pub const message_bytes_max = 4096;
/// Largest message any case may carry (campaign specs reach it); bounded by
/// what one reference request line holds.
pub const message_bytes_limit = @import("reference.zig").message_bytes_max;
const small_message_bytes_max = 200;
/// Bytes that precede the message in M' for pure signing: domain byte and
/// context length byte.
const pure_prefix_bytes = 2;

pub const Case = struct {
    seeds: params.Seeds,
    mode: params.Mode,
    pre_hash: params.PreHash,
    message: []u8,
    context: []u8,
    opt_rand_bytes: [params.n]u8,
    deterministic: bool,

    pub fn optRand(case: *const Case) ?*const [params.n]u8 {
        return if (case.deterministic) null else &case.opt_rand_bytes;
    }
};

/// SplitMix64 finalizer: turns (seed, index) into an independent stream seed.
pub fn caseSeed(seed: u64, case_index: u64) u64 {
    var x = seed +% (case_index +% 1) *% 0x9e3779b97f4a7c15;
    x = (x ^ (x >> 30)) *% 0xbf58476d1ce4e5b9;
    x = (x ^ (x >> 27)) *% 0x94d049bb133111eb;
    return x ^ (x >> 31);
}

pub fn generate(random: std.Random, arena: std.mem.Allocator) !Case {
    var case: Case = undefined;
    random.bytes(&case.seeds.sk_seed);
    random.bytes(&case.seeds.sk_prf);
    random.bytes(&case.seeds.pk_seed);
    random.bytes(&case.opt_rand_bytes);
    case.deterministic = random.boolean();
    case.mode = switch (random.uintLessThan(u8, 4)) {
        0 => .internal,
        1 => .prehash,
        else => .pure,
    };
    case.pre_hash = random.enumValue(params.PreHash);
    const context_bytes = if (case.mode == .internal) 0 else contextLength(random);
    case.context = try arena.alloc(u8, context_bytes);
    random.bytes(case.context);
    case.message = try arena.alloc(u8, messageLength(random, context_bytes));
    random.bytes(case.message);
    assert(case.context.len <= params.context_bytes_max);
    assert(case.message.len <= message_bytes_max);
    return case;
}

fn contextLength(random: std.Random) usize {
    return switch (random.uintLessThan(u8, 10)) {
        0, 1, 2 => 0,
        3 => params.context_bytes_max,
        else => random.uintAtMost(usize, params.context_bytes_max),
    };
}

/// Mixes short messages, messages whose M' ends within two bytes of a
/// SHA-256 block boundary, and long messages.
fn messageLength(random: std.Random, context_bytes: usize) usize {
    switch (random.uintLessThan(u8, 5)) {
        0, 1 => return random.uintAtMost(usize, small_message_bytes_max),
        2, 3 => {
            const blocks = random.uintAtMost(usize, message_bytes_max / sha256_block_bytes - 1);
            const offset = random.uintAtMost(usize, 4);
            const end = blocks * sha256_block_bytes + offset;
            const prefix = pure_prefix_bytes + context_bytes + 2;
            return if (end > prefix) end - prefix else offset;
        },
        else => return random.uintAtMost(usize, message_bytes_max),
    }
}

test "case streams differ per index and repeat per seed" {
    try std.testing.expect(caseSeed(1, 0) != caseSeed(1, 1));
    try std.testing.expect(caseSeed(1, 0) != caseSeed(2, 0));
    try std.testing.expectEqual(caseSeed(7, 3), caseSeed(7, 3));
}
