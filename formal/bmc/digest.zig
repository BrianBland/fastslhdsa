//! The library's digest handling, exported with C linkage so the Zig C
//! backend emits it for CBMC (check_digest.c).
const slhdsa = @import("fastslhdsa").slhdsa;
const p = slhdsa.params;

fn Exports(comptime params: slhdsa.Params) type {
    const S = slhdsa.SlhDsa(params);
    return struct {
        fn split(digest: *const [params.m]u8, md: *[S.Fors.message_bytes]u8, tree: *u64, leaf: *u32) callconv(.c) void {
            const result = S.splitDigest(digest);
            md.* = result.md;
            tree.* = result.tree_index;
            leaf.* = result.leaf_index;
        }
        fn indices(md: *const [S.Fors.message_bytes]u8, out: *[params.k]u32) callconv(.c) void {
            S.Fors.indices(md, out);
        }
        fn lengths(message: *const [params.n]u8, out: *[params.len()]u32) callconv(.c) void {
            S.Hypertree.Xmss.Wots.chainLengths(message, out);
        }
    };
}

comptime {
    for (.{ p.sha2_128s, p.sha2_128f, p.sha2_192s, p.sha2_192f, p.sha2_256s, p.sha2_256f }, .{ "128s", "128f", "192s", "192f", "256s", "256f" }) |params, name| {
        const E = Exports(params);
        @export(&E.split, .{ .name = "fsl_split_" ++ name });
        @export(&E.indices, .{ .name = "fsl_indices_" ++ name });
        @export(&E.lengths, .{ .name = "fsl_lengths_" ++ name });
    }
}

/// Every safety check that fails (bounds, overflow, assert, unreachable)
/// calls fsl_panic, which the CBMC harness defines as a failing assertion:
/// CBMC then proves no safety check fails for any input.
extern fn fsl_panic() noreturn;

fn panicHandler(message: []const u8, return_address: ?usize) noreturn {
    _ = message;
    _ = return_address;
    fsl_panic();
}

pub const panic = @import("std").debug.FullPanic(panicHandler);
