//! WOTS+ signing and public key recovery (FIPS 205 algorithms 7 and 8) with the len chains
//! of one key pair spread over the lanes. Chains have different lengths, so each lane takes
//! the next unfinished chain as soon as its own ends: the work is the sum of the chain
//! lengths over the lane count, not the longest chain times the number of chain batches.

const std = @import("std");
const assert = std.debug.assert;
const fault = @import("../../fault.zig");
const Params = @import("../params.zig").Params;
const Address = @import("../address.zig").Address;
const hash_mod = @import("../hash.zig");
const sha256 = @import("../../sha256.zig");
const engine = @import("engine.zig");
const tweak = @import("tweak.zig");
const chain_mod = @import("chain.zig");
const half_bits = 16;
const word_bytes = 4;

pub fn Wots(comptime p: Params, comptime E: type) type {
    comptime assert(p.family == .sha2);
    return struct {
        const n = p.n;
        const len = p.len();
        const w = p.w();
        const T = tweak.Tweak(E, n);
        const Chains = chain_mod.Chains(E, n);
        const Word = T.Word;
        const Value = T.Value;
        const lanes = E.lanes;
        const Hash = hash_mod.Hash(p);
        /// Layer, tree, type and the shared key pair (with chain's high zero half) are
        /// uniform across all lanes of one key pair's WOTS+ chains.
        const rounds = 4;
        const idle = std.math.maxInt(u32);
        const zero: Word = @splat(0);

        const Packed = if (Chains.packed_streams) struct {
            const arch = E.arch;
            const Vector = arch.Vector;
            const has_high = T.value_words > 4;
            const final_block = T.singleBlock(T.value_words);
            const total_bits: u64 = @as(u64, final_block.prefix_bytes + final_block.data_bytes) * 8;
            const tail_bits_low: u32 = @truncate(total_bits);
            const tail_bits_high: u32 = @truncate(total_bits >> 32);

            inline fn digestLow(state: arch.Packed) Vector {
                if (comptime arch == sha256.aarch64) return state.abcd;
                return .{ state.abef[3], state.abef[2], state.cdgh[3], state.cdgh[2] };
            }

            inline fn digestHigh(state: arch.Packed) Vector {
                if (comptime arch == sha256.aarch64) return state.efgh;
                return .{ state.abef[1], state.abef[0], state.cdgh[1], state.cdgh[0] };
            }

            inline fn blockWords(w0: Vector, w4: u32, d0: Vector, d1: Vector, hash_word: u32) arch.BlockWords {
                if (comptime n == 16) {
                    const w1: Vector = .{ w4, hash_word | (d0[0] >> half_bits), (d0[0] << half_bits) | (d0[1] >> half_bits), (d0[1] << half_bits) | (d0[2] >> half_bits) };
                    const w2: Vector = .{ (d0[2] << half_bits) | (d0[3] >> half_bits), (d0[3] << half_bits) | 0x0000_8000, 0, 0 };
                    const w3: Vector = .{ 0, 0, tail_bits_high, tail_bits_low };
                    return .{ w0, w1, w2, w3 };
                } else if (comptime n == 24) {
                    const w1: Vector = .{ w4, hash_word | (d0[0] >> half_bits), (d0[0] << half_bits) | (d0[1] >> half_bits), (d0[1] << half_bits) | (d0[2] >> half_bits) };
                    const w2: Vector = .{ (d0[2] << half_bits) | (d0[3] >> half_bits), (d0[3] << half_bits) | (d1[0] >> half_bits), (d1[0] << half_bits) | (d1[1] >> half_bits), (d1[1] << half_bits) | 0x0000_8000 };
                    const w3: Vector = .{ 0, 0, tail_bits_high, tail_bits_low };
                    return .{ w0, w1, w2, w3 };
                } else if (comptime n == 32) {
                    const w1: Vector = .{ w4, hash_word | (d0[0] >> half_bits), (d0[0] << half_bits) | (d0[1] >> half_bits), (d0[1] << half_bits) | (d0[2] >> half_bits) };
                    const w2: Vector = .{ (d0[2] << half_bits) | (d0[3] >> half_bits), (d0[3] << half_bits) | (d1[0] >> half_bits), (d1[0] << half_bits) | (d1[1] >> half_bits), (d1[1] << half_bits) | (d1[2] >> half_bits) };
                    const w3: Vector = .{ (d1[2] << half_bits) | (d1[3] >> half_bits), (d1[3] << half_bits) | 0x0000_8000, tail_bits_high, tail_bits_low };
                    return .{ w0, w1, w2, w3 };
                } else {
                    @compileError("unsupported n for packed SHA-256 WOTS");
                }
            }

            fn readDigest(bytes: *const [n]u8, d0: *Vector, d1: *Vector) void {
                var lo: [4]u32 = undefined;
                inline for (0..4) |index| lo[index] = std.mem.readInt(u32, bytes[index * word_bytes ..][0..word_bytes], .big);
                d0.* = lo;
                if (has_high) {
                    var hi: [4]u32 = @splat(0);
                    inline for (4..T.value_words) |index| hi[index - 4] = std.mem.readInt(u32, bytes[index * word_bytes ..][0..word_bytes], .big);
                    d1.* = hi;
                }
            }

            fn writeDigest(d0: Vector, d1: Vector, out: *[n]u8) void {
                inline for (0..4) |index| std.mem.writeInt(u32, out[index * word_bytes ..][0..word_bytes], d0[index], .big);
                if (has_high) {
                    inline for (4..T.value_words) |index| std.mem.writeInt(u32, out[index * word_bytes ..][0..word_bytes], d1[index - 4], .big);
                }
            }

            fn runSecrets(context: *const Hash, sk_seed: *const [n]u8, address: *const Address, out: *[len][n]u8) void {
                comptime assert(len <= std.math.maxInt(u16));
                var uniform = T.uniformOf(address);
                uniform.type = .wots_prf;
                const key_pairs: Word = @splat(address.key_pair);
                const prefix_words = T.addressWords(uniform, key_pairs, zero, zero);
                const midstate = arch.pack(&context.midstate_sha256);
                const w0: Vector = .{ prefix_words[0][0], prefix_words[1][0], prefix_words[2][0], prefix_words[3][0] };
                const q0 = arch.quad0(midstate, w0);
                var sk_d0: Vector = undefined;
                var sk_d1: Vector = @splat(0);
                readDigest(sk_seed, &sk_d0, &sk_d1);
                var first: u32 = 0;
                while (first < len) : (first += lanes) {
                    var words: [lanes]arch.BlockWords = undefined;
                    inline for (0..lanes) |lane| {
                        words[lane] = blockWords(w0, (first + @as(u32, @intCast(lane))) << half_bits, sk_d0, sk_d1, 0);
                    }
                    var states: [lanes]arch.Packed = undefined;
                    arch.compressStreamsAfterQuad0UniformAll(lanes, midstate, q0, &words, &states);
                    const valid = @min(lanes, len - first);
                    for (0..valid) |lane| {
                        writeDigest(digestLow(states[lane]), if (has_high) digestHigh(states[lane]) else @splat(0), &out[first + lane]);
                    }
                }
            }

            fn runJobs(context: *const Hash, address: *const Address, jobs: *Jobs) void {
                if (Chains.packed_streams) {
                    Packed.runJobs(context, address, jobs);
                    return;
                }
                comptime assert(len <= std.math.maxInt(u16));
                const uniform = T.uniformOf(address);
                const key_pairs: Word = @splat(address.key_pair);
                const prefix_words = T.addressWords(uniform, key_pairs, zero, zero);
                const midstate = arch.pack(&context.midstate_sha256);
                const w0: Vector = .{ prefix_words[0][0], prefix_words[1][0], prefix_words[2][0], prefix_words[3][0] };
                const q0 = arch.quad0(midstate, w0);
                var job_slot: [lanes]u32 = @splat(idle);
                var chain_w4: [lanes]u32 = @splat(0);
                var hash_index: [lanes]u32 = @splat(0);
                var remaining: [lanes]u32 = @splat(0);
                var d0: [lanes]Vector = @splat(@splat(0));
                var d1: [lanes]Vector = @splat(@splat(0));
                var active_count: u32 = 0;
                inline for (0..lanes) |lane| {
                    const job = jobs.take();
                    job_slot[lane] = job;
                    if (job != idle) {
                        chain_w4[lane] = job << half_bits;
                        hash_index[lane] = jobs.starts[job];
                        remaining[lane] = jobs.steps[job];
                        readDigest(&jobs.values[job], &d0[lane], &d1[lane]);
                        active_count += 1;
                    }
                }
                var iterations: u32 = 0;
                while (active_count > 0) : (iterations += 1) {
                    assert(iterations <= len * (w - 1));
                    var words: [lanes]arch.BlockWords = undefined;
                    inline for (0..lanes) |lane| {
                        words[lane] = blockWords(w0, chain_w4[lane], d0[lane], d1[lane], hash_index[lane] << half_bits);
                    }
                    var states: [lanes]arch.Packed = undefined;
                    arch.compressStreamsAfterQuad0UniformAll(lanes, midstate, q0, &words, &states);
                    inline for (0..lanes) |lane| {
                        if (remaining[lane] > 0) {
                            d0[lane] = digestLow(states[lane]);
                            if (has_high) d1[lane] = digestHigh(states[lane]);
                            if (fault.enabled) {
                                var bytes: [n]u8 = undefined;
                                writeDigest(d0[lane], d1[lane], &bytes);
                                fault.inject(.wots_chain, &bytes);
                                readDigest(&bytes, &d0[lane], &d1[lane]);
                            }
                            hash_index[lane] += 1;
                            remaining[lane] -= 1;
                            if (remaining[lane] == 0) {
                                const finished_job = job_slot[lane];
                                assert(finished_job != idle);
                                writeDigest(d0[lane], d1[lane], &jobs.values[finished_job]);
                                const next_job = jobs.take();
                                job_slot[lane] = next_job;
                                if (next_job != idle) {
                                    chain_w4[lane] = next_job << half_bits;
                                    hash_index[lane] = jobs.starts[next_job];
                                    remaining[lane] = jobs.steps[next_job];
                                    readDigest(&jobs.values[next_job], &d0[lane], &d1[lane]);
                                } else {
                                    active_count -= 1;
                                }
                            }
                        }
                    }
                }
            }
        } else void;

        /// One chain per job: values[job] runs steps[job] applications of F from starts[job].
        /// Lanes take the jobs longest first, so the last jobs to start are the shortest and
        /// the lanes finish close together.
        const Jobs = struct {
            starts: *const [len]u32,
            steps: *const [len]u32,
            values: *[len][n]u8,
            order: [len]u32,
            next: u32 = 0,

            fn init(starts: *const [len]u32, steps: *const [len]u32, values: *[len][n]u8) Jobs {
                return .{ .starts = starts, .steps = steps, .values = values, .order = longestFirst(steps) };
            }

            /// The next job with work, or idle.
            fn take(jobs: *Jobs) u32 {
                while (jobs.next < len) {
                    const job = jobs.order[jobs.next];
                    jobs.next += 1;
                    if (jobs.steps[job] > 0) return job;
                }
                return idle;
            }
        };

        /// The job indices by step count, descending (a counting sort over the w step counts),
        /// ties in index order.
        fn longestFirst(steps: *const [len]u32) [len]u32 {
            var counts: [w]u32 = @splat(0);
            for (steps) |step| {
                assert(step < w);
                counts[step] += 1;
            }
            var offsets: [w]u32 = undefined;
            var offset: u32 = 0;
            for (0..w) |rank| {
                const step = w - 1 - rank;
                offsets[step] = offset;
                offset += counts[step];
            }
            assert(offset == len);
            var order: [len]u32 = undefined;
            for (steps, 0..) |step, job| {
                order[offsets[step]] = @intCast(job);
                offsets[step] += 1;
            }
            for (order[1..], order[0 .. len - 1]) |later, earlier| assert(steps[later] <= steps[earlier]);
            return order;
        }

        const LaneMask = @Int(.unsigned, lanes);

        /// Per-lane chain state as vectors; job and the scalar copies change only when a lane
        /// finishes its chain and takes the next.
        const Lanes = struct {
            job: [lanes]u32 = @splat(idle),
            chains: Word = zero,
            hash_index: Word = zero,
            remaining: Word = zero,
            value: Value = @splat(zero),

            /// The lane state as arrays, so a batch of lanes is read and written with one
            /// vector round trip per word instead of one per lane.
            const Columns = struct {
                chains: [lanes]u32,
                hash_index: [lanes]u32,
                remaining: [lanes]u32,
                value: [T.value_words][lanes]u32,

                fn load(columns: *Columns, state: *Lanes, jobs: *Jobs, lane: usize) void {
                    const job = jobs.take();
                    state.job[lane] = job;
                    if (job == idle) {
                        columns.remaining[lane] = 0;
                        return;
                    }
                    columns.chains[lane] = job;
                    columns.hash_index[lane] = jobs.starts[job];
                    columns.remaining[lane] = jobs.steps[job];
                    inline for (0..T.value_words) |index| {
                        columns.value[index][lane] = std.mem.readInt(u32, jobs.values[job][index * 4 ..][0..4], .big);
                    }
                }

                fn store(columns: *const Columns, lane: usize, out: *[n]u8) void {
                    inline for (0..T.value_words) |index| {
                        std.mem.writeInt(u32, out[index * 4 ..][0..4], columns.value[index][lane], .big);
                    }
                }
            };

            fn toColumns(state: *const Lanes) Columns {
                var out: Columns = .{
                    .chains = state.chains,
                    .hash_index = state.hash_index,
                    .remaining = state.remaining,
                    .value = undefined,
                };
                inline for (0..T.value_words) |index| out.value[index] = state.value[index];
                return out;
            }

            fn setColumns(state: *Lanes, from: *const Columns) void {
                state.chains = from.chains;
                state.hash_index = from.hash_index;
                state.remaining = from.remaining;
                inline for (0..T.value_words) |index| state.value[index] = from.value[index];
            }

            fn loadAll(state: *Lanes, jobs: *Jobs) void {
                var all = state.toColumns();
                for (0..lanes) |lane| all.load(state, jobs, lane);
                state.setColumns(&all);
            }

            /// Stores the chain end of every lane in finished and hands it the next job.
            fn refill(state: *Lanes, jobs: *Jobs, finished: LaneMask) void {
                var all = state.toColumns();
                var pending = finished;
                while (pending != 0) : (pending &= pending - 1) {
                    const lane: usize = @ctz(pending);
                    const job = state.job[lane];
                    assert(job != idle);
                    all.store(lane, &jobs.values[job]);
                    all.load(state, jobs, lane);
                }
                state.setColumns(&all);
            }
        };

        /// Runs every job on address (WOTS_HASH with the key pair set).
        fn runJobs(context: *const Hash, address: *const Address, jobs: *Jobs) void {
            const uniform = T.uniformOf(address);
            const key_pairs: Word = @splat(address.key_pair);
            const prefix_words = T.addressWords(uniform, key_pairs, zero, zero);
            const prefix = engine.RoundsPrefix.init(&context.midstate_sha256, &T.uniformWords(rounds, &prefix_words));
            var state: Lanes = .{};
            state.loadAll(jobs);
            const one: Word = @splat(1);
            var iterations: u32 = 0;
            while (@reduce(.Or, state.remaining != zero)) : (iterations += 1) {
                assert(iterations <= len * (w - 1));
                const words = T.addressWords(uniform, key_pairs, state.chains, state.hash_index);
                const next = if (comptime E.supports_vector_prefix)
                    T.singleAfterScalarStep(T.value_words, rounds, &prefix, &words, &state.value)
                else
                    T.single(T.value_words, rounds, &prefix, &words, &state.value);
                const active = state.remaining != zero;
                inline for (0..T.value_words) |index| state.value[index] = @select(u32, active, next[index], state.value[index]);
                if (fault.enabled) injectLanes(&state.value, active);
                const step = @select(u32, active, one, zero);
                state.hash_index +%= step;
                state.remaining -%= step;
                const finished: LaneMask = @bitCast(active & (state.remaining == zero));
                if (finished != 0) state.refill(jobs, finished);
            }
        }

        fn injectLanes(value: *Value, active: @Vector(lanes, bool)) void {
            const active_mask: LaneMask = @bitCast(active);
            for (0..lanes) |lane| {
                if ((active_mask >> @intCast(lane)) & 1 == 0) continue;
                var bytes: [n]u8 = undefined;
                T.laneBytes(value, lane, &bytes);
                fault.inject(.wots_chain, &bytes);
                T.setLaneBytes(value, lane, &bytes);
            }
        }

        /// PRF of every chain's secret value, lanes chains at a time.
        fn secrets(context: *const Hash, sk_seed: *const [n]u8, address: *const Address, out: *[len][n]u8) void {
            if (Chains.packed_streams) {
                Packed.runSecrets(context, sk_seed, address, out);
                return;
            }
            var uniform = T.uniformOf(address);
            uniform.type = .wots_prf;
            const key_pairs: Word = @splat(address.key_pair);
            const sk_value = T.splatBytes(sk_seed);
            const prefix_words = T.addressWords(uniform, key_pairs, zero, zero);
            const prefix = engine.RoundsPrefix.init(&context.midstate_sha256, &T.uniformWords(rounds, &prefix_words));
            var first: u32 = 0;
            while (first < len) : (first += lanes) {
                const words = T.addressWords(uniform, key_pairs, T.iota(first), zero);
                const value = if (comptime E.supports_vector_prefix)
                    T.singleAfterScalarStep(T.value_words, rounds, &prefix, &words, &sk_value)
                else
                    T.single(T.value_words, rounds, &prefix, &words, &sk_value);
                for (first..@min(len, first + lanes)) |chain| T.laneBytes(&value, chain - first, &out[chain]);
            }
        }

        /// wots_sign: chain i of the signature is lengths[i] steps from its secret value.
        pub fn sign(context: *const Hash, lengths: *const [len]u32, sk_seed: *const [n]u8, address: *const Address, signature: *[len][n]u8) void {
            assert(address.type == .wots_hash);
            secrets(context, sk_seed, address, signature);
            const starts: [len]u32 = @splat(0);
            var jobs: Jobs = .init(&starts, lengths, signature);
            runJobs(context, address, &jobs);
        }

        /// wots_pkFromSig up to T_len: the chain ends from the signature.
        pub fn ends(context: *const Hash, lengths: *const [len]u32, address: *const Address, values: *[len][n]u8) void {
            assert(address.type == .wots_hash);
            var steps: [len]u32 = undefined;
            for (&steps, lengths) |*step, length| {
                assert(length < w);
                step.* = w - 1 - length;
            }
            var jobs: Jobs = .init(lengths, &steps, values);
            runJobs(context, address, &jobs);
        }
    };
}
