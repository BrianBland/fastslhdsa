//! Layout of a signer's core part inside caller memory. Compiled by the
//! entry layer for sizes and by every CPU variant of the core for the code.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const fastslhdsa = @import("fastslhdsa");
const interface = @import("interface.zig");
const slhdsa = fastslhdsa.slhdsa;
const Params = slhdsa.Params;

/// Single-threaded targets (wasm32) run every job on the calling thread.
pub const threaded = !builtin.single_threaded;
pub const Runner = if (threaded) slhdsa.Pool(interface.threads_max - 1) else slhdsa.Serial;

pub fn Body(comptime p: Params, comptime cache_layers: u32) type {
    comptime assert(cache_layers <= interface.cache_layers_max);
    comptime assert(cache_layers < p.d);
    const Scheme = slhdsa.SlhDsa(p);
    const Scheduled = Scheme.Scheduled(cache_layers);
    if (cache_layers > 0) comptime assert(Scheduled.Cache.trees_inline);
    return struct {
        pub const params = p;
        pub const layers = cache_layers;
        pub const Signing = Scheduled;
        pub const SlhDsa = Scheme;

        runner: Runner,
        state: Scheduled.State,
        cache: Scheduled.Cache,
        secret_key: Scheme.SecretKey,
        thread_count: u32,

        comptime {
            assert(@alignOf(@This()) <= interface.signer_alignment);
        }
    };
}

/// Bytes of the body of (param, cache_layers); an invalid pair is a caller bug.
pub fn bodyBytes(param: interface.Param, cache_layers: u32) usize {
    assert(cache_layers <= interface.cache_layers_max);
    switch (param) {
        inline else => |tag| {
            const p = slhdsa.params.all[comptime tag.index()];
            switch (cache_layers) {
                inline 0...interface.cache_layers_max => |layers| return @sizeOf(Body(p, layers)),
                else => unreachable,
            }
        },
    }
}
