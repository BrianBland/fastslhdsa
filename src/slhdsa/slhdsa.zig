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
const release_mod = @import("release.zig");
const hardening = @import("hardening.zig");

pub const PreHash = prehash_mod.PreHash;
pub const context_bytes_max = 255;

/// Domain separator byte of M' (algorithms 22 and 23).
const domain_pure = 0x00;
const domain_prehash = 0x01;

/// FaultDetected: a self-check failed (docs/HARDENING.md); the signature
/// buffer is zeroed and nothing is released.
pub const SignError = error{ ContextTooLong, FaultDetected };
pub const VerifyError = error{ ContextTooLong, SignatureLength };
pub const KeyError = error{ KeyLength, KeyInconsistent };
/// Job-decomposed signing adds CacheMismatch (a cached layer failed its
/// check against PK.root) and CacheKeyMismatch (the cache belongs to another key).
pub const ScheduledSignError = SignError || schedule_mod.Error || error{CacheKeyMismatch};
pub const unhardened_available = hardening.unhardened_available;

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

        /// R = PRF_msg(SK.prf, opt_rand, M'), opt_rand null being PK.seed.
        fn prfRandomizer(message: *const hash.Message, secret_key: *const SecretKey, opt_rand: ?*const Seed, randomizer: *Seed) void {
            const pk_seed = pkSeed(secret_key);
            const randomness = opt_rand orelse pk_seed;
            Hash.prfMessage(skPrf(secret_key), randomness, message, randomizer);
        }

        /// Algorithm 19, lines 2-12: R, then the H_msg digest split into
        /// md, idx_tree and idx_leaf.
        fn prepare(message: *const hash.Message, secret_key: *const SecretKey, opt_rand: ?*const Seed, randomizer: *Seed) DigestIndices {
            prfRandomizer(message, secret_key, opt_rand, randomizer);
            fault.inject(.randomizer, randomizer);
            var digest: [p.m]u8 = undefined;
            Hash.hashMessage(randomizer, pkSeed(secret_key), pkRoot(secret_key), message, &digest);
            fault.inject(.message_digest, &digest);
            return splitDigest(&digest);
        }

        /// slh_sign_internal (algorithm 19) on M' given as parts. Hardened:
        /// the FORS public key and every hypertree layer root are computed a
        /// second time and compared before they are signed (the top root
        /// against PK.root), then checkRelease; on any mismatch the
        /// signature is zeroed and FaultDetected.
        fn signMessage(message: *const hash.Message, secret_key: *const SecretKey, opt_rand: ?*const Seed, signature: *Signature, comptime mode: hardening.Mode) SignError!void {
            comptime hardening.require(mode);
            if (!hardening.checks(mode)) return signUnchecked(message, secret_key, opt_rand, signature);
            errdefer std.crypto.secureZero(u8, signature);
            const layout: *SignatureLayout = @ptrCast(signature);
            const indices = prepare(message, secret_key, opt_rand, &layout.randomizer);
            const context = Hash.init(pkSeed(secret_key));
            const address = forsAddress(&indices);
            var fors_public_key: Seed = undefined;
            Fors.sign(&context, &indices.md, skSeed(secret_key), &address, &layout.fors, &fors_public_key);
            var fors_public_key_twin: Seed = undefined;
            Fors.publicKey(&context, skSeed(secret_key), &address, &fors_public_key_twin);
            if (!std.crypto.timing_safe.eql(Seed, fors_public_key, fors_public_key_twin)) return error.FaultDetected;
            try Hypertree.signChecked(&context, &fors_public_key, skSeed(secret_key), indices.tree_index, indices.leaf_index, pkRoot(secret_key), &layout.hypertree);
            try checkRelease(message, secret_key, opt_rand, signature);
        }

        /// The last checks of every hardened signing: R recomputed equals the
        /// signature's R, and the signature verifies under the key's PK.
        fn checkRelease(message: *const hash.Message, secret_key: *const SecretKey, opt_rand: ?*const Seed, signature: *const Signature) SignError!void {
            const layout: *const SignatureLayout = @ptrCast(signature);
            var randomizer: Seed = undefined;
            prfRandomizer(message, secret_key, opt_rand, &randomizer);
            if (!std.crypto.timing_safe.eql(Seed, randomizer, layout.randomizer)) return error.FaultDetected;
            const public_key = publicKeyFromSecretKey(secret_key);
            if (!verifyMessage(message, signature, &public_key)) return error.FaultDetected;
        }

        /// checkRelease with the verification as jobs on runner
        /// (release.zig): R recomputed and compared, md, idx_tree and
        /// idx_leaf derived again from the released R, then every link of the
        /// chain from SIG_FORS to PK.root checked, with roots[0] the FORS
        /// public key and roots[layer] the root of layer - 1 as the signer
        /// computed them.
        fn checkReleaseJobs(runner: anytype, roots: *const [p.d]Seed, message: *const hash.Message, secret_key: *const SecretKey, opt_rand: ?*const Seed, signature: *const Signature) SignError!void {
            const layout: *const SignatureLayout = @ptrCast(signature);
            var randomizer: Seed = undefined;
            prfRandomizer(message, secret_key, opt_rand, &randomizer);
            if (!std.crypto.timing_safe.eql(Seed, randomizer, layout.randomizer)) return error.FaultDetected;
            const public_key = publicKeyFromSecretKey(secret_key);
            var digest: [p.m]u8 = undefined;
            Hash.hashMessage(&layout.randomizer, pkSeed(&public_key), pkRoot(&public_key), message, &digest);
            const indices = splitDigest(&digest);
            const address = forsAddress(&indices);
            const Check = release_mod.Release(p);
            var check: Check = undefined;
            check.init(pkSeed(&public_key), &layout.fors, &layout.hypertree, &indices.md, &address, indices.tree_index, indices.leaf_index, roots);
            runner.run(&check, Check.runJob, Check.job_count);
            if (!check.accepts(pkRoot(&public_key))) return error.FaultDetected;
        }

        /// Algorithm 19 without self-checks (hardening.Mode.unhardened).
        fn signUnchecked(message: *const hash.Message, secret_key: *const SecretKey, opt_rand: ?*const Seed, signature: *Signature) void {
            const layout: *SignatureLayout = @ptrCast(signature);
            const indices = prepare(message, secret_key, opt_rand, &layout.randomizer);
            const context = Hash.init(pkSeed(secret_key));
            const address = forsAddress(&indices);
            var fors_public_key: Seed = undefined;
            Fors.sign(&context, &indices.md, skSeed(secret_key), &address, &layout.fors, &fors_public_key);
            var top_root: Seed = undefined;
            Hypertree.sign(&context, &fors_public_key, skSeed(secret_key), indices.tree_index, indices.leaf_index, &layout.hypertree, &top_root);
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
        pub fn signInternal(message: []const u8, secret_key: *const SecretKey, opt_rand: ?*const Seed, signature: *Signature) SignError!void {
            return signInternalMode(message, secret_key, opt_rand, signature, .hardened);
        }

        pub fn verifyInternal(message: []const u8, signature: *const Signature, public_key: *const PublicKey) bool {
            const parts = hash.Message.init(&.{message});
            return verifyMessage(&parts, signature, public_key);
        }

        /// slh_sign (algorithm 22): M' = 0x00 || |ctx| || ctx || M.
        pub fn sign(secret_key: *const SecretKey, message: []const u8, context: []const u8, opt_rand: ?*const Seed, signature: *Signature) SignError!void {
            return signMode(secret_key, message, context, opt_rand, signature, .hardened);
        }

        /// hash_slh_sign (algorithm 23): M' = 0x01 || |ctx| || ctx || OID || PH(M).
        pub fn signPrehash(secret_key: *const SecretKey, message: []const u8, context: []const u8, pre_hash: PreHash, opt_rand: ?*const Seed, signature: *Signature) SignError!void {
            return signPrehashMode(secret_key, message, context, pre_hash, opt_rand, signature, .hardened);
        }

        fn signInternalMode(message: []const u8, secret_key: *const SecretKey, opt_rand: ?*const Seed, signature: *Signature, comptime mode: hardening.Mode) SignError!void {
            const parts = hash.Message.init(&.{message});
            return signMessage(&parts, secret_key, opt_rand, signature, mode);
        }

        fn signMode(secret_key: *const SecretKey, message: []const u8, context: []const u8, opt_rand: ?*const Seed, signature: *Signature, comptime mode: hardening.Mode) SignError!void {
            if (context.len > context_bytes_max) return error.ContextTooLong;
            const prefix = [2]u8{ domain_pure, @intCast(context.len) };
            const parts = hash.Message.init(&.{ &prefix, context, message });
            return signMessage(&parts, secret_key, opt_rand, signature, mode);
        }

        fn signPrehashMode(secret_key: *const SecretKey, message: []const u8, context: []const u8, pre_hash: PreHash, opt_rand: ?*const Seed, signature: *Signature, comptime mode: hardening.Mode) SignError!void {
            if (context.len > context_bytes_max) return error.ContextTooLong;
            const prefix = [2]u8{ domain_prehash, @intCast(context.len) };
            var digest: prehash_mod.Digest = undefined;
            const digest_bytes = pre_hash.digest(message, &digest);
            const parts = hash.Message.init(&.{ &prefix, context, pre_hash.oid(), digest_bytes });
            return signMessage(&parts, secret_key, opt_rand, signature, mode);
        }

        /// Signing without self-checks, only in builds with
        /// -Dunsafe_unhardened_bench=true (benchmarks, simulation); empty otherwise.
        pub const Unhardened = if (hardening.unhardened_available) struct {
            pub fn sign(secret_key: *const SecretKey, message: []const u8, context: []const u8, opt_rand: ?*const Seed, signature: *Signature) SignError!void {
                return signMode(secret_key, message, context, opt_rand, signature, .unhardened);
            }
            pub fn signPrehash(secret_key: *const SecretKey, message: []const u8, context: []const u8, pre_hash: PreHash, opt_rand: ?*const Seed, signature: *Signature) SignError!void {
                return signPrehashMode(secret_key, message, context, pre_hash, opt_rand, signature, .unhardened);
            }
            pub fn signInternal(message: []const u8, secret_key: *const SecretKey, opt_rand: ?*const Seed, signature: *Signature) SignError!void {
                return signInternalMode(message, secret_key, opt_rand, signature, .unhardened);
            }
        } else struct {};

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
                pub fn sign(runner: anytype, state: *State, cache: CachePointer, secret_key: *const SecretKey, message: []const u8, context: []const u8, opt_rand: ?*const Seed, signature: *Signature) ScheduledSignError!void {
                    return scheduledPure(runner, state, cache, secret_key, message, context, opt_rand, signature, .hardened);
                }

                /// hash_slh_sign (algorithm 23).
                pub fn signPrehash(runner: anytype, state: *State, cache: CachePointer, secret_key: *const SecretKey, message: []const u8, context: []const u8, pre_hash: PreHash, opt_rand: ?*const Seed, signature: *Signature) ScheduledSignError!void {
                    return scheduledPrehash(runner, state, cache, secret_key, message, context, pre_hash, opt_rand, signature, .hardened);
                }

                /// slh_sign_internal (algorithm 19).
                pub fn signInternal(runner: anytype, state: *State, cache: CachePointer, message: []const u8, secret_key: *const SecretKey, opt_rand: ?*const Seed, signature: *Signature) ScheduledSignError!void {
                    const parts = hash.Message.init(&.{message});
                    return signParts(runner, state, cache, &parts, secret_key, opt_rand, signature, .hardened);
                }

                /// Scheduled signing without self-checks, only in builds with
                /// -Dunsafe_unhardened_bench=true; empty otherwise.
                pub const Unhardened = if (hardening.unhardened_available) struct {
                    pub fn sign(runner: anytype, state: *State, cache: CachePointer, secret_key: *const SecretKey, message: []const u8, context: []const u8, opt_rand: ?*const Seed, signature: *Signature) ScheduledSignError!void {
                        return scheduledPure(runner, state, cache, secret_key, message, context, opt_rand, signature, .unhardened);
                    }
                    pub fn signPrehash(runner: anytype, state: *State, cache: CachePointer, secret_key: *const SecretKey, message: []const u8, context: []const u8, pre_hash: PreHash, opt_rand: ?*const Seed, signature: *Signature) ScheduledSignError!void {
                        return scheduledPrehash(runner, state, cache, secret_key, message, context, pre_hash, opt_rand, signature, .unhardened);
                    }
                    pub fn signInternal(runner: anytype, state: *State, cache: CachePointer, message: []const u8, secret_key: *const SecretKey, opt_rand: ?*const Seed, signature: *Signature) ScheduledSignError!void {
                        const parts = hash.Message.init(&.{message});
                        return signParts(runner, state, cache, &parts, secret_key, opt_rand, signature, .unhardened);
                    }
                } else struct {};

                fn scheduledPure(runner: anytype, state: *State, cache: CachePointer, secret_key: *const SecretKey, message: []const u8, context: []const u8, opt_rand: ?*const Seed, signature: *Signature, comptime mode: hardening.Mode) ScheduledSignError!void {
                    if (context.len > context_bytes_max) return error.ContextTooLong;
                    const prefix = [2]u8{ domain_pure, @intCast(context.len) };
                    const parts = hash.Message.init(&.{ &prefix, context, message });
                    return signParts(runner, state, cache, &parts, secret_key, opt_rand, signature, mode);
                }

                fn scheduledPrehash(runner: anytype, state: *State, cache: CachePointer, secret_key: *const SecretKey, message: []const u8, context: []const u8, pre_hash: PreHash, opt_rand: ?*const Seed, signature: *Signature, comptime mode: hardening.Mode) ScheduledSignError!void {
                    if (context.len > context_bytes_max) return error.ContextTooLong;
                    const prefix = [2]u8{ domain_prehash, @intCast(context.len) };
                    var digest: prehash_mod.Digest = undefined;
                    const digest_bytes = pre_hash.digest(message, &digest);
                    const parts = hash.Message.init(&.{ &prefix, context, pre_hash.oid(), digest_bytes });
                    return signParts(runner, state, cache, &parts, secret_key, opt_rand, signature, mode);
                }

                /// Algorithm 19 as jobs. Hardened, the schedule compares twin
                /// roots and checks the cached path; then checkReleaseJobs on
                /// the same runner. On any error the signature is zeroed.
                fn signParts(runner: anytype, state: *State, cache: CachePointer, message: *const hash.Message, secret_key: *const SecretKey, opt_rand: ?*const Seed, signature: *Signature, comptime mode: hardening.Mode) ScheduledSignError!void {
                    comptime hardening.require(mode);
                    errdefer std.crypto.secureZero(u8, signature);
                    if (cached_layers > 0 and !cache.matches(pkSeed(secret_key), pkRoot(secret_key))) return error.CacheKeyMismatch;
                    const layout: *State.Layout = @ptrCast(signature);
                    const indices = prepare(message, secret_key, opt_rand, &layout.randomizer);
                    const request: State.Request = .{
                        .sk_seed = skSeed(secret_key),
                        .pk_seed = pkSeed(secret_key),
                        .pk_root = pkRoot(secret_key),
                        .md = &indices.md,
                        .tree_index = indices.tree_index,
                        .leaf_index = indices.leaf_index,
                    };
                    try state.signMode(runner, &request, cache, layout, mode);
                    if (!hardening.checks(mode)) return;
                    var roots: [p.d]Seed = undefined;
                    roots[0] = state.fors_public_key;
                    for (roots[1..], state.layer_roots[0 .. p.d - 1]) |*root, *below| root.* = below.*;
                    try checkReleaseJobs(runner, &roots, message, secret_key, opt_rand, signature);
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
