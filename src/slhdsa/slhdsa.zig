//! SLH-DSA (FIPS 205 sections 9 and 10) for one parameter set.

const std = @import("std");
const assert = std.debug.assert;
const fault = @import("../fault.zig");
const params_mod = @import("params.zig");
const Params = params_mod.Params;
const Address = @import("address.zig").Address;
const encoding = @import("encoding.zig");
const hash = @import("hash.zig");
const fors_mod = @import("fors.zig");
const hypertree_mod = @import("hypertree.zig");
const prehash_mod = @import("prehash.zig");
const schedule_mod = @import("schedule.zig");

pub const PreHash = prehash_mod.PreHash;
pub const context_bytes_max = 255;

/// Domain separator byte of M' (algorithms 22 and 23).
const domain_pure = 0x00;
const domain_prehash = 0x01;

pub const SignOptions = struct {
    /// Before returning, sign a second time and compare, check the hypertree
    /// root against PK.root and verify, so a fault during signing never
    /// releases a signature. Costs one more signing and one verification.
    verify_after_sign: bool = false,
};

pub const SignError = error{ ContextTooLong, FaultDetected };
pub const VerifyError = error{ ContextTooLong, SignatureLength };
pub const KeyError = error{ KeyLength, KeyInconsistent };
/// Job-decomposed signing adds CacheMismatch (a cached layer failed its
/// check against PK.root) and CacheKeyMismatch (the cache belongs to another key).
pub const ScheduledSignError = SignError || schedule_mod.Error || error{CacheKeyMismatch};

pub const ScheduledOptions = struct {
    /// Second independent computation of every fresh tree root and the FORS
    /// public key, compared before the layer above signs it, then a
    /// verification of the signature.
    redundant_roots: bool = false,
    /// Climb from the top fresh root through the cached layers to PK.root
    /// before release.
    check_cache: bool = true,
    /// Permutes the order jobs are handed out in (simulation hook).
    order_seed: ?u64 = null,
    /// As SignOptions.verify_after_sign: sign twice, compare and verify.
    verify_after_sign: bool = false,
};

pub fn SlhDsa(comptime p: Params) type {
    comptime p.validate();
    return struct {
        pub const params = p;
        pub const n = p.n;
        pub const public_key_bytes = p.publicKeyBytes();
        pub const secret_key_bytes = p.secretKeyBytes();
        pub const signature_bytes = p.signatureBytes();
        pub const Seed = [n]u8;
        pub const PublicKey = [public_key_bytes]u8;
        pub const SecretKey = [secret_key_bytes]u8;
        pub const Signature = [signature_bytes]u8;
        pub const KeyPair = struct { secret_key: SecretKey, public_key: PublicKey };
        pub const Hash = hash.Hash(p);
        pub const Fors = fors_mod.Fors(p);
        pub const Hypertree = hypertree_mod.Hypertree(p);

        /// The signature as FIPS 205 lays it out: R || SIG_FORS || SIG_HT.
        pub const SignatureLayout = extern struct {
            randomizer: [n]u8,
            fors: Fors.Signature,
            hypertree: Hypertree.Signature,
        };

        comptime {
            assert(@sizeOf(SignatureLayout) == signature_bytes);
        }

        /// Fields of SK = SK.seed || SK.prf || PK.seed || PK.root.
        fn skSeed(secret_key: *const SecretKey) *const Seed {
            return secret_key[0..n];
        }
        fn skPrf(secret_key: *const SecretKey) *const Seed {
            return secret_key[n .. 2 * n];
        }
        fn pkSeed(key: anytype) *const Seed {
            const bytes: []const u8 = key;
            assert(bytes.len == secret_key_bytes or bytes.len == public_key_bytes);
            return bytes[bytes.len - 2 * n ..][0..n];
        }
        fn pkRoot(key: anytype) *const Seed {
            const bytes: []const u8 = key;
            assert(bytes.len == secret_key_bytes or bytes.len == public_key_bytes);
            return bytes[bytes.len - n ..][0..n];
        }

        /// The XMSS root of the top hypertree layer.
        fn computeRoot(sk_seed: *const Seed, pk_seed: *const Seed, root: *Seed) void {
            const context = Hash.init(pk_seed);
            var address: Address = .{};
            address.setLayerAddress(p.d - 1);
            var auth: Hypertree.Xmss.Tree.AuthPath = undefined;
            Hypertree.Xmss.rootAndAuth(&context, sk_seed, 0, &address, &auth, root);
        }

        /// slh_keygen_internal (algorithm 18).
        pub fn keyGenInternal(sk_seed: *const Seed, sk_prf: *const Seed, pk_seed: *const Seed) KeyPair {
            var root: Seed = undefined;
            computeRoot(sk_seed, pk_seed, &root);
            var key_pair: KeyPair = undefined;
            key_pair.secret_key = sk_seed.* ++ sk_prf.* ++ pk_seed.* ++ root;
            key_pair.public_key = pk_seed.* ++ root;
            assert(std.mem.eql(u8, pkSeed(&key_pair.secret_key), pkSeed(&key_pair.public_key)));
            assert(std.mem.eql(u8, pkRoot(&key_pair.secret_key), pkRoot(&key_pair.public_key)));
            return key_pair;
        }

        /// slh_keygen (algorithm 21): seeds drawn from the caller's random fill.
        pub fn keyGen(random: std.Random) KeyPair {
            var seeds: [3]Seed = undefined;
            random.bytes(std.mem.asBytes(&seeds));
            const key_pair = keyGenInternal(&seeds[0], &seeds[1], &seeds[2]);
            std.crypto.secureZero(u8, std.mem.asBytes(&seeds));
            return key_pair;
        }

        /// Imports a secret key, recomputing PK.root from SK.seed and PK.seed.
        pub fn secretKeyFromBytes(bytes: []const u8) KeyError!SecretKey {
            if (bytes.len != secret_key_bytes) return error.KeyLength;
            const secret_key: SecretKey = bytes[0..secret_key_bytes].*;
            var root: Seed = undefined;
            computeRoot(skSeed(&secret_key), pkSeed(&secret_key), &root);
            if (!std.crypto.timing_safe.eql(Seed, root, pkRoot(&secret_key).*)) return error.KeyInconsistent;
            return secret_key;
        }

        pub fn publicKeyFromBytes(bytes: []const u8) KeyError!PublicKey {
            if (bytes.len != public_key_bytes) return error.KeyLength;
            return bytes[0..public_key_bytes].*;
        }

        pub fn publicKeyFromSecretKey(secret_key: *const SecretKey) PublicKey {
            return secret_key[2 * n ..].*;
        }

        /// md, idx_tree and idx_leaf from the H_msg digest (algorithm 19, lines 7-12).
        pub const DigestIndices = struct { md: [Fors.message_bytes]u8, tree_index: u64, leaf_index: u32 };

        pub fn splitDigest(digest: *const [p.m]u8) DigestIndices {
            const tree_offset = Fors.message_bytes;
            const leaf_offset = tree_offset + p.treeIndexBytes();
            const tree_bits = p.treeIndexBits();
            const tree_value = encoding.toInt(digest[tree_offset..leaf_offset]);
            const tree_mask: u64 = if (tree_bits == 64) std.math.maxInt(u64) else (@as(u64, 1) << @intCast(tree_bits)) - 1;
            const leaf_value = encoding.toInt(digest[leaf_offset..p.m]);
            const leaf_mask: u64 = Hypertree.Xmss.leaf_count - 1;
            const result: DigestIndices = .{
                .md = digest[0..Fors.message_bytes].*,
                .tree_index = tree_value & tree_mask,
                .leaf_index = @intCast(leaf_value & leaf_mask),
            };
            assert(result.leaf_index < Hypertree.Xmss.leaf_count);
            return result;
        }

        fn forsAddress(indices: *const DigestIndices) Address {
            var address: Address = .{};
            address.setTreeAddress(indices.tree_index);
            address.setTypeAndClear(.fors_tree);
            address.setKeyPairAddress(indices.leaf_index);
            return address;
        }

        /// slh_sign_internal (algorithm 19) on M' given as parts. With
        /// verify_after_sign, a second independent signing must match byte
        /// for byte, the hypertree root must equal PK.root and the signature
        /// must verify; otherwise the signature is zeroed and FaultDetected.
        fn signMessage(message: *const hash.Message, secret_key: *const SecretKey, opt_rand: ?*const Seed, options: SignOptions, signature: *Signature) SignError!void {
            var top_root: Seed = undefined;
            signOnce(message, secret_key, opt_rand, signature, &top_root);
            if (!options.verify_after_sign) return;
            if (!signatureConsistent(message, secret_key, opt_rand, signature, &top_root)) {
                std.crypto.secureZero(u8, signature);
                return error.FaultDetected;
            }
        }

        fn signatureConsistent(message: *const hash.Message, secret_key: *const SecretKey, opt_rand: ?*const Seed, signature: *const Signature, top_root: *const Seed) bool {
            if (!std.crypto.timing_safe.eql(Seed, top_root.*, pkRoot(secret_key).*)) return false;
            var recomputed: Signature = undefined;
            var recomputed_root: Seed = undefined;
            signOnce(message, secret_key, opt_rand, &recomputed, &recomputed_root);
            const same = std.mem.eql(u8, signature, &recomputed) and std.mem.eql(u8, top_root, &recomputed_root);
            std.crypto.secureZero(u8, &recomputed);
            if (!same) return false;
            const public_key = publicKeyFromSecretKey(secret_key);
            return verifyMessage(message, signature, &public_key);
        }

        fn signOnce(message: *const hash.Message, secret_key: *const SecretKey, opt_rand: ?*const Seed, signature: *Signature, top_root: *Seed) void {
            const layout: *SignatureLayout = @ptrCast(signature);
            const pk_seed = pkSeed(secret_key);
            const randomness = opt_rand orelse pk_seed;
            Hash.prfMessage(skPrf(secret_key), randomness, message, &layout.randomizer);
            fault.inject(.randomizer, &layout.randomizer);
            var digest: [p.m]u8 = undefined;
            Hash.hashMessage(&layout.randomizer, pk_seed, pkRoot(secret_key), message, &digest);
            fault.inject(.message_digest, &digest);
            const indices = splitDigest(&digest);
            const context = Hash.init(pk_seed);
            const address = forsAddress(&indices);
            var fors_public_key: Seed = undefined;
            Fors.sign(&context, &indices.md, skSeed(secret_key), &address, &layout.fors, &fors_public_key);
            Hypertree.sign(&context, &fors_public_key, skSeed(secret_key), indices.tree_index, indices.leaf_index, &layout.hypertree, top_root);
        }

        /// slh_verify_internal (algorithm 20) on M' given as parts.
        fn verifyMessage(message: *const hash.Message, signature: *const Signature, public_key: *const PublicKey) bool {
            const layout: *const SignatureLayout = @ptrCast(signature);
            const pk_seed = pkSeed(public_key);
            var digest: [p.m]u8 = undefined;
            Hash.hashMessage(&layout.randomizer, pk_seed, pkRoot(public_key), message, &digest);
            const indices = splitDigest(&digest);
            const context = Hash.init(pk_seed);
            const address = forsAddress(&indices);
            var fors_public_key: Seed = undefined;
            Fors.publicKeyFromSignature(&context, &layout.fors, &indices.md, &address, &fors_public_key);
            return Hypertree.verify(&context, &fors_public_key, &layout.hypertree, indices.tree_index, indices.leaf_index, pkRoot(public_key));
        }

        /// slh_sign_internal: opt_rand null selects the deterministic variant (PK.seed).
        pub fn signInternal(message: []const u8, secret_key: *const SecretKey, opt_rand: ?*const Seed, options: SignOptions, signature: *Signature) SignError!void {
            const parts = hash.Message.init(&.{message});
            return signMessage(&parts, secret_key, opt_rand, options, signature);
        }

        pub fn verifyInternal(message: []const u8, signature: *const Signature, public_key: *const PublicKey) bool {
            const parts = hash.Message.init(&.{message});
            return verifyMessage(&parts, signature, public_key);
        }

        /// slh_sign (algorithm 22): M' = 0x00 || |ctx| || ctx || M.
        pub fn sign(secret_key: *const SecretKey, message: []const u8, context: []const u8, opt_rand: ?*const Seed, options: SignOptions, signature: *Signature) SignError!void {
            if (context.len > context_bytes_max) return error.ContextTooLong;
            const prefix = [2]u8{ domain_pure, @intCast(context.len) };
            const parts = hash.Message.init(&.{ &prefix, context, message });
            return signMessage(&parts, secret_key, opt_rand, options, signature);
        }

        /// hash_slh_sign (algorithm 23): M' = 0x01 || |ctx| || ctx || OID || PH(M).
        pub fn signPrehash(secret_key: *const SecretKey, message: []const u8, context: []const u8, pre_hash: PreHash, opt_rand: ?*const Seed, options: SignOptions, signature: *Signature) SignError!void {
            if (context.len > context_bytes_max) return error.ContextTooLong;
            const prefix = [2]u8{ domain_prehash, @intCast(context.len) };
            var digest: prehash_mod.Digest = undefined;
            const digest_bytes = pre_hash.digest(message, &digest);
            const parts = hash.Message.init(&.{ &prefix, context, pre_hash.oid(), digest_bytes });
            return signMessage(&parts, secret_key, opt_rand, options, signature);
        }

        /// Signing as independent jobs run by a caller-provided runner (a
        /// pool.Pool or pool.Serial), with the top cached_layers layers taken
        /// from a KeyCache when cached_layers > 0. The signature is
        /// byte-identical to sign for any runner, thread count and job order.
        pub fn Scheduled(comptime cached_layers: u32) type {
            return ScheduledShaped(cached_layers, .{});
        }

        /// Scheduled with an explicit split of trees into jobs.
        pub fn ScheduledShaped(comptime cached_layers: u32, comptime shape: schedule_mod.Shape) type {
            return struct {
                pub const State = schedule_mod.Schedule(p, cached_layers, shape);
                pub const Cache = State.Cache;
                pub const CachePointer = State.CachePointer;

                /// slh_sign (algorithm 22).
                pub fn sign(runner: anytype, state: *State, cache: CachePointer, secret_key: *const SecretKey, message: []const u8, context: []const u8, opt_rand: ?*const Seed, options: ScheduledOptions, signature: *Signature) ScheduledSignError!void {
                    if (context.len > context_bytes_max) return error.ContextTooLong;
                    const prefix = [2]u8{ domain_pure, @intCast(context.len) };
                    const parts = hash.Message.init(&.{ &prefix, context, message });
                    return signParts(runner, state, cache, &parts, secret_key, opt_rand, options, signature);
                }

                /// hash_slh_sign (algorithm 23).
                pub fn signPrehash(runner: anytype, state: *State, cache: CachePointer, secret_key: *const SecretKey, message: []const u8, context: []const u8, pre_hash: PreHash, opt_rand: ?*const Seed, options: ScheduledOptions, signature: *Signature) ScheduledSignError!void {
                    if (context.len > context_bytes_max) return error.ContextTooLong;
                    const prefix = [2]u8{ domain_prehash, @intCast(context.len) };
                    var digest: prehash_mod.Digest = undefined;
                    const digest_bytes = pre_hash.digest(message, &digest);
                    const parts = hash.Message.init(&.{ &prefix, context, pre_hash.oid(), digest_bytes });
                    return signParts(runner, state, cache, &parts, secret_key, opt_rand, options, signature);
                }

                /// slh_sign_internal (algorithm 19).
                pub fn signInternal(runner: anytype, state: *State, cache: CachePointer, message: []const u8, secret_key: *const SecretKey, opt_rand: ?*const Seed, options: ScheduledOptions, signature: *Signature) ScheduledSignError!void {
                    const parts = hash.Message.init(&.{message});
                    return signParts(runner, state, cache, &parts, secret_key, opt_rand, options, signature);
                }

                fn signParts(runner: anytype, state: *State, cache: CachePointer, message: *const hash.Message, secret_key: *const SecretKey, opt_rand: ?*const Seed, options: ScheduledOptions, signature: *Signature) ScheduledSignError!void {
                    errdefer std.crypto.secureZero(u8, signature);
                    try signOnceScheduled(runner, state, cache, message, secret_key, opt_rand, options, signature);
                    const public_key = publicKeyFromSecretKey(secret_key);
                    if (options.redundant_roots and !verifyMessage(message, signature, &public_key)) return error.FaultDetected;
                    if (!options.verify_after_sign) return;
                    var again: Signature = undefined;
                    defer std.crypto.secureZero(u8, &again);
                    try signOnceScheduled(runner, state, cache, message, secret_key, opt_rand, options, &again);
                    if (!std.mem.eql(u8, signature, &again)) return error.FaultDetected;
                    if (!verifyMessage(message, signature, &public_key)) return error.FaultDetected;
                }

                fn signOnceScheduled(runner: anytype, state: *State, cache: CachePointer, message: *const hash.Message, secret_key: *const SecretKey, opt_rand: ?*const Seed, options: ScheduledOptions, signature: *Signature) ScheduledSignError!void {
                    if (cached_layers > 0 and !cache.matches(pkSeed(secret_key), pkRoot(secret_key))) return error.CacheKeyMismatch;
                    const layout: *State.Layout = @ptrCast(signature);
                    const pk_seed = pkSeed(secret_key);
                    Hash.prfMessage(skPrf(secret_key), opt_rand orelse pk_seed, message, &layout.randomizer);
                    fault.inject(.randomizer, &layout.randomizer);
                    var digest: [p.m]u8 = undefined;
                    Hash.hashMessage(&layout.randomizer, pk_seed, pkRoot(secret_key), message, &digest);
                    fault.inject(.message_digest, &digest);
                    const indices = splitDigest(&digest);
                    const request: State.Request = .{
                        .sk_seed = skSeed(secret_key),
                        .pk_seed = pk_seed,
                        .pk_root = pkRoot(secret_key),
                        .md = &indices.md,
                        .tree_index = indices.tree_index,
                        .leaf_index = indices.leaf_index,
                    };
                    const schedule_options: schedule_mod.Options = .{
                        .redundant_roots = options.redundant_roots,
                        .check_cache = options.check_cache,
                        .order_seed = options.order_seed,
                    };
                    try state.sign(runner, &request, cache, schedule_options, layout);
                }
            };
        }

        /// slh_verify (algorithm 24).
        pub fn verify(public_key: *const PublicKey, message: []const u8, context: []const u8, signature: []const u8) VerifyError!bool {
            if (context.len > context_bytes_max) return error.ContextTooLong;
            if (signature.len != signature_bytes) return error.SignatureLength;
            const prefix = [2]u8{ domain_pure, @intCast(context.len) };
            const parts = hash.Message.init(&.{ &prefix, context, message });
            return verifyMessage(&parts, signature[0..signature_bytes], public_key);
        }

        /// hash_slh_verify (algorithm 25).
        pub fn verifyPrehash(public_key: *const PublicKey, message: []const u8, context: []const u8, pre_hash: PreHash, signature: []const u8) VerifyError!bool {
            if (context.len > context_bytes_max) return error.ContextTooLong;
            if (signature.len != signature_bytes) return error.SignatureLength;
            const prefix = [2]u8{ domain_prehash, @intCast(context.len) };
            var digest: prehash_mod.Digest = undefined;
            const digest_bytes = pre_hash.digest(message, &digest);
            const parts = hash.Message.init(&.{ &prefix, context, pre_hash.oid(), digest_bytes });
            return verifyMessage(&parts, signature[0..signature_bytes], public_key);
        }
    };
}
