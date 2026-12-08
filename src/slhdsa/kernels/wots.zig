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
const engine = @import("engine.zig");
const tweak = @import("tweak.zig");
const chain_mod = @import("chain.zig");

pub fn Wots(comptime p: Params, comptime E: type) type {
    comptime assert(p.family == .sha2);
    return struct {
        const n = p.n;
        const len = p.len();
        const w = p.w();
        const T = tweak.Tweak(E, n);
        const Word = T.Word;
        const Value = T.Value;
        const lanes = E.lanes;
        const Hash = hash_mod.Hash(p);
        /// Layer, tree, type and the shared key pair (with chain's high zero half) are
        /// uniform across all lanes of one key pair's WOTS+ chains.
        const rounds = 4;
        const idle = std.math.maxInt(u32);
        const zero: Word = @splat(0);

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
