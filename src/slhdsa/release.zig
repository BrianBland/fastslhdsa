//! The release check of job-decomposed signing: slh_verify_internal of the
//! finished signature (algorithm 20, the caller deriving md, idx_tree and
//! idx_leaf from the released R) as independent jobs on the signing runner.
//! One job recomputes the FORS public key from SIG_FORS; one job per
//! hypertree layer runs xmss_pkFromSig on that layer's signature, fed the
//! root the signer computed for the layer below (the FORS public key at
//! layer 0). accepts then compares every link of the chain: the recomputed
//! FORS public key with the input of layer 0, each layer's root with the
//! input of the layer above, and the top root with PK.root. All links hold
//! exactly when the sequential verification reaches PK.root from the same
//! inputs, so the check accepts the same signatures; a wrong input only makes
//! it reject.

const std = @import("std");
const assert = std.debug.assert;
const Params = @import("params.zig").Params;
const Address = @import("address.zig").Address;
const hash = @import("hash.zig");
const fors_mod = @import("fors.zig");
const hypertree_mod = @import("hypertree.zig");

pub fn Release(comptime p: Params) type {
    return struct {
        const Self = @This();
        pub const n = p.n;
        pub const Hash = hash.Hash(p);
        pub const Fors = fors_mod.Fors(p);
        pub const Hypertree = hypertree_mod.Hypertree(p);
        const Xmss = Hypertree.Xmss;
        const leaf_mask: u64 = Xmss.leaf_count - 1;
        /// The FORS job, then one job per hypertree layer.
        pub const fors_job = 0;
        pub const job_count: u32 = 1 + p.d;

        context: Hash,
        fors_signature: *const Fors.Signature,
        hypertree_signature: *const Hypertree.Signature,
        md: *const [Fors.message_bytes]u8,
        fors_address: Address,
        layer_tree: [p.d]u64,
        layer_leaf: [p.d]u32,
        /// inputs[0]: the FORS public key layer 0 signed; inputs[layer]: the
        /// root of layer - 1, which layer signed.
        inputs: *const [p.d][n]u8,
        /// outputs[0]: the FORS public key from SIG_FORS; outputs[1 + layer]:
        /// the root xmss_pkFromSig gives at layer.
        outputs: [job_count][n]u8,
        claimed: [job_count]std.atomic.Value(bool),

        pub fn init(
            self: *Self,
            pk_seed: *const [n]u8,
            fors_signature: *const Fors.Signature,
            hypertree_signature: *const Hypertree.Signature,
            md: *const [Fors.message_bytes]u8,
            fors_address: *const Address,
            tree_index: u64,
            leaf_index: u32,
            inputs: *const [p.d][n]u8,
        ) void {
            assert(Hypertree.tree_index_bits == 64 or tree_index >> @intCast(Hypertree.tree_index_bits) == 0);
            assert(leaf_index < Xmss.leaf_count);
            assert(fors_address.type == .fors_tree);
            self.* = .{
                .context = Hash.init(pk_seed),
                .fors_signature = fors_signature,
                .hypertree_signature = hypertree_signature,
                .md = md,
                .fors_address = fors_address.*,
                .layer_tree = undefined,
                .layer_leaf = undefined,
                .inputs = inputs,
                .outputs = undefined,
                .claimed = @splat(.init(false)),
            };
            var layer_tree = tree_index;
            var layer_leaf = leaf_index;
            for (&self.layer_tree, &self.layer_leaf) |*tree, *leaf| {
                tree.* = layer_tree;
                leaf.* = layer_leaf;
                layer_leaf = @intCast(layer_tree & leaf_mask);
                layer_tree >>= @intCast(p.hp);
            }
            assert(layer_tree == 0);
        }

        /// Runs one job; any thread, any order, each job once.
        pub fn runJob(self: *Self, job: u32) void {
            assert(job < job_count);
            const claimed_before = self.claimed[job].swap(true, .acq_rel);
            assert(!claimed_before);
            if (job == fors_job) {
                Fors.publicKeyFromSignature(&self.context, self.fors_signature, self.md, &self.fors_address, &self.outputs[job]);
                return;
            }
            const layer = job - 1;
            assert(layer < p.d);
            var address: Address = .{};
            address.setLayerAddress(layer);
            address.setTreeAddress(self.layer_tree[layer]);
            Xmss.publicKeyFromSignature(&self.context, self.layer_leaf[layer], &self.hypertree_signature[layer], &self.inputs[layer], &address, &self.outputs[job]);
        }

        /// After every job: whether each link of the chain holds, compared
        /// in constant time and all of them whatever the first result.
        pub fn accepts(self: *const Self, pk_root: *const [n]u8) bool {
            for (&self.claimed) |*claimed| assert(claimed.load(.acquire));
            var links_held: u32 = 0;
            for (0..p.d) |layer| {
                const expected = if (layer + 1 < p.d) &self.inputs[layer + 1] else pk_root;
                links_held += @intFromBool(std.crypto.timing_safe.eql([n]u8, self.outputs[1 + layer], expected.*));
            }
            links_held += @intFromBool(std.crypto.timing_safe.eql([n]u8, self.outputs[fors_job], self.inputs[0]));
            assert(links_held <= job_count);
            return links_held == job_count;
        }
    };
}

const testing = std.testing;
const params = @import("params.zig");
const slhdsa = @import("slhdsa.zig");
const pool = @import("pool.zig");

test "release jobs accept a valid signature and reject a wrong link or signature byte" {
    const p = params.sha2_128f;
    const Scheme = slhdsa.SlhDsa(p);
    const Check = Release(p);
    const n = p.n;
    const seeds: [3][n]u8 = .{ @splat(0x11), @splat(0x22), @splat(0x33) };
    const key_pair = Scheme.keyGenInternal(&seeds[0], &seeds[1], &seeds[2]);
    var signature: Scheme.Signature = undefined;
    try Scheme.signInternal("release jobs", &key_pair.secret_key, null, &signature);
    const layout: *Scheme.SignatureLayout = @ptrCast(&signature);
    const pk_seed = key_pair.public_key[0..n];
    const pk_root = key_pair.public_key[n..][0..n];
    var digest: [p.m]u8 = undefined;
    const parts = hash.Message.init(&.{"release jobs"});
    Scheme.Hash.hashMessage(&layout.randomizer, pk_seed, pk_root, &parts, &digest);
    const indices = Scheme.splitDigest(&digest);
    var fors_address: Address = .{};
    fors_address.setTreeAddress(indices.tree_index);
    fors_address.setTypeAndClear(.fors_tree);
    fors_address.setKeyPairAddress(indices.leaf_index);
    // The chain of roots the sequential verification passes through.
    var roots: [p.d][n]u8 = undefined;
    var check: Check = undefined;
    check.init(pk_seed, &layout.fors, &layout.hypertree, &indices.md, &fors_address, indices.tree_index, indices.leaf_index, &roots);
    Check.Fors.publicKeyFromSignature(&check.context, &layout.fors, &indices.md, &fors_address, &roots[0]);
    for (1..p.d) |layer| {
        var address: Address = .{};
        address.setLayerAddress(@intCast(layer - 1));
        address.setTreeAddress(check.layer_tree[layer - 1]);
        Check.Hypertree.Xmss.publicKeyFromSignature(&check.context, check.layer_leaf[layer - 1], &layout.hypertree[layer - 1], &roots[layer - 1], &address, &roots[layer]);
    }
    var serial: pool.Serial = .{};
    check.init(pk_seed, &layout.fors, &layout.hypertree, &indices.md, &fors_address, indices.tree_index, indices.leaf_index, &roots);
    serial.run(&check, Check.runJob, Check.job_count);
    try testing.expect(check.accepts(pk_root));
    var threads: pool.Pool(3) = undefined;
    try threads.init(testing.io, 3);
    defer threads.deinit();
    for (0..p.d) |layer| {
        roots[layer][layer % n] ^= 1;
        check.init(pk_seed, &layout.fors, &layout.hypertree, &indices.md, &fors_address, indices.tree_index, indices.leaf_index, &roots);
        threads.run(&check, Check.runJob, Check.job_count);
        try testing.expect(!check.accepts(pk_root));
        roots[layer][layer % n] ^= 1;
    }
    const signature_bytes_checked = [_]usize{ n, n + @sizeOf(Check.Fors.Signature) / 2, Scheme.signature_bytes - 1 };
    for (signature_bytes_checked) |offset| {
        signature[offset] ^= 0x80;
        check.init(pk_seed, &layout.fors, &layout.hypertree, &indices.md, &fors_address, indices.tree_index, indices.leaf_index, &roots);
        threads.run(&check, Check.runJob, Check.job_count);
        try testing.expect(!check.accepts(pk_root));
        signature[offset] ^= 0x80;
    }
    check.init(pk_seed, &layout.fors, &layout.hypertree, &indices.md, &fors_address, indices.tree_index, indices.leaf_index, &roots);
    threads.run(&check, Check.runJob, Check.job_count);
    try testing.expect(check.accepts(pk_root));
}
