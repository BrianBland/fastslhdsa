//! A fixed thread pool over caller-owned storage, and a serial runner with the
//! same interface.
//!
//! The core signing API never spawns threads. A caller that wants several
//! cores declares a Pool(workers_max) value, calls init once (which spawns the
//! worker threads), and hands the pool to the job-decomposed signer. Each run
//! opens one batch of job indices; workers and the calling thread claim
//! indices from one atomic counter, so there is no lock on the hot path.
//!
//! A run waits for its jobs, not for its workers: a worker that wakes late
//! (asleep, or its core taken by other work) finds the batch closed and
//! waits for the next one, so it delays nothing. One futex word, progress,
//! counts the jobs not yet finished and the workers inside the batch; the
//! batch fields change only while the batch is closed and no worker is
//! inside. Idle workers and the waiting caller spin for at most a time
//! budget (the caller's policy), then sleep on a futex; nobody calls
//! futexWake unless someone sleeps.

const std = @import("std");
const assert = std.debug.assert;
const Io = std.Io;

/// Low bits of progress: workers inside the open batch.
const inside_bits = 8;
const inside_mask: u32 = (1 << inside_bits) - 1;
/// High bits of progress: jobs of the open batch not yet finished.
pub const job_count_max: u32 = (1 << (32 - inside_bits)) - 1;
/// Default spin before sleeping: covers the gap between the batches of one
/// signature (the serial combine, about 10 us) so workers stay awake through
/// it, and bounds what an idle worker burns after the last batch.
pub const spin_nanoseconds_default = 50 * std.time.ns_per_us;
/// Spin-loop hints between two clock reads while spinning.
const spin_hints_per_clock_read = 32;
/// Stack of each worker thread: a job keeps at most two Merkle trees of nodes
/// on its stack.
const worker_stack_bytes = 4 * 1024 * 1024;

const JobFunction = *const fn (context: *anyopaque, job_index: u32) void;

/// Runs jobs on the calling thread in index order.
pub const Serial = struct {
    pub fn threadCount(self: *const Serial) u32 {
        _ = self;
        return 1;
    }

    pub fn run(self: *Serial, context: anytype, comptime function: fn (@TypeOf(context), u32) void, job_count: u32) void {
        _ = self;
        for (0..job_count) |job_index| function(context, @intCast(job_index));
    }
};

pub const Options = struct {
    /// How long an idle worker, or the caller waiting on the last jobs,
    /// spins before it sleeps on a futex. Longer keeps workers hot for the
    /// next signature at the cost of CPU while idle; 0 sleeps at once (for
    /// hosts with more runnable threads than cores).
    spin_nanoseconds: u64 = spin_nanoseconds_default,
};

pub fn Pool(comptime workers_max: u32) type {
    comptime assert(workers_max >= 1);
    comptime assert(workers_max < inside_mask);
    return struct {
        const Self = @This();
        pub const threads_max = workers_max + 1;

        io: Io,
        /// The address init ran at: workers keep this pointer, so the pool must not move.
        home: *Self,
        threads: [workers_max]std.Thread,
        worker_count: u32,
        spin_nanoseconds: u64,
        /// Futex word workers wait on: odd while a batch is open, bumped at
        /// every open, close and stop.
        epoch: std.atomic.Value(u32) align(std.atomic.cache_line),
        /// Workers asleep on epoch: the caller wakes them only when nonzero.
        sleepers: std.atomic.Value(u32),
        /// Futex word the caller waits on: unfinished jobs << inside_bits | workers inside.
        progress: std.atomic.Value(u32) align(std.atomic.cache_line),
        caller_sleeping: std.atomic.Value(bool),
        next_job: std.atomic.Value(u32) align(std.atomic.cache_line),
        /// Batch fields: written only while closed with nobody inside.
        job_count: u32 align(std.atomic.cache_line),
        job_context: *anyopaque,
        job_function: JobFunction,
        stopping: std.atomic.Value(bool),
        running: bool,

        /// Spawns worker_count threads; the calling thread is one more worker
        /// during run, so threadCount() is worker_count + 1.
        pub fn init(self: *Self, io: Io, worker_count: u32) std.Thread.SpawnError!void {
            return self.initOptions(io, worker_count, .{});
        }

        pub fn initOptions(self: *Self, io: Io, worker_count: u32, options: Options) std.Thread.SpawnError!void {
            assert(worker_count <= workers_max);
            self.* = .{
                .io = io,
                .home = self,
                .threads = undefined,
                .worker_count = 0,
                .spin_nanoseconds = options.spin_nanoseconds,
                .epoch = .init(0),
                .sleepers = .init(0),
                .progress = .init(0),
                .caller_sleeping = .init(false),
                .next_job = .init(0),
                .job_count = 0,
                .job_context = undefined,
                .job_function = undefined,
                .stopping = .init(false),
                .running = false,
            };
            errdefer self.deinit();
            for (self.threads[0..worker_count]) |*thread| {
                thread.* = try std.Thread.spawn(.{ .stack_size = worker_stack_bytes }, workerMain, .{self});
                self.worker_count += 1;
            }
            assert(self.worker_count == worker_count);
        }

        /// Stops and joins every worker.
        pub fn deinit(self: *Self) void {
            assert(self.home == self);
            assert(!self.running);
            assert(self.epoch.load(.monotonic) % 2 == 0);
            self.stopping.store(true, .seq_cst);
            _ = self.epoch.fetchAdd(2, .seq_cst);
            self.io.futexWake(u32, &self.epoch.raw, std.math.maxInt(u32));
            for (self.threads[0..self.worker_count]) |thread| thread.join();
            self.worker_count = 0;
            assert(self.progress.load(.acquire) == 0);
        }

        pub fn threadCount(self: *const Self) u32 {
            assert(self.worker_count <= workers_max);
            return self.worker_count + 1;
        }

        /// Calls function(context, index) once for every index below job_count,
        /// on any thread in any order, and returns when all calls returned.
        pub fn run(self: *Self, context: anytype, comptime function: fn (@TypeOf(context), u32) void, job_count: u32) void {
            const Context = @TypeOf(context);
            comptime assert(@typeInfo(Context) == .pointer);
            const Erased = struct {
                fn call(erased: *anyopaque, job_index: u32) void {
                    function(@ptrCast(@alignCast(erased)), job_index);
                }
            };
            self.runErased(@ptrCast(@constCast(context)), Erased.call, job_count);
        }

        fn runErased(self: *Self, context: *anyopaque, function: JobFunction, job_count: u32) void {
            assert(self.home == self);
            assert(!self.running);
            assert(!self.stopping.load(.monotonic));
            assert(job_count <= job_count_max);
            self.running = true;
            defer self.running = false;
            if (self.worker_count == 0 or job_count <= 1) {
                for (0..job_count) |job_index| function(context, @intCast(job_index));
                return;
            }
            self.open(context, function, job_count);
            const ran_here = self.drain();
            assert(ran_here <= job_count);
            const left = self.progress.fetchSub(ran_here << inside_bits, .acq_rel) - (ran_here << inside_bits);
            if (left >> inside_bits != 0) self.waitForJobs();
            self.close();
            assert(self.next_job.load(.monotonic) >= job_count);
        }

        /// Publishes a batch: the previous one is closed and nobody is inside it.
        fn open(self: *Self, context: *anyopaque, function: JobFunction, job_count: u32) void {
            assert(self.epoch.load(.monotonic) % 2 == 0);
            self.waitForEmpty();
            self.job_context = context;
            self.job_function = function;
            self.job_count = job_count;
            self.next_job.store(0, .monotonic);
            _ = self.progress.fetchAdd(job_count << inside_bits, .monotonic);
            const epoch = self.epoch.fetchAdd(1, .seq_cst) + 1;
            assert(epoch % 2 == 1);
            if (self.sleepers.load(.seq_cst) > 0) self.io.futexWake(u32, &self.epoch.raw, self.worker_count);
        }

        /// Every job finished: late workers now find the batch closed.
        fn close(self: *Self) void {
            assert(self.progress.load(.acquire) >> inside_bits == 0);
            const epoch = self.epoch.fetchAdd(1, .seq_cst) + 1;
            assert(epoch % 2 == 0);
        }

        /// Claims and runs jobs until none are left; returns how many ran here.
        fn drain(self: *Self) u32 {
            const job_count = self.job_count;
            var ran: u32 = 0;
            while (true) {
                const job_index = self.next_job.fetchAdd(1, .monotonic);
                if (job_index >= job_count) break;
                self.job_function(self.job_context, job_index);
                ran += 1;
            }
            assert(ran <= job_count);
            return ran;
        }

        /// Spins on word while it holds value, for at most the spin budget;
        /// returns whether it changed.
        fn spinWhileEqual(self: *const Self, word: *const std.atomic.Value(u32), value: u32) bool {
            if (self.spin_nanoseconds == 0) return word.load(.acquire) != value;
            const start = Io.Clock.awake.now(self.io);
            while (true) {
                for (0..spin_hints_per_clock_read) |_| {
                    if (word.load(.acquire) != value) return true;
                    std.atomic.spinLoopHint();
                }
                const elapsed = start.durationTo(Io.Clock.awake.now(self.io));
                if (elapsed.nanoseconds >= self.spin_nanoseconds) return word.load(.acquire) != value;
            }
        }

        /// The caller waits until every job of the open batch finished.
        fn waitForJobs(self: *Self) void {
            while (true) {
                const progress = self.progress.load(.acquire);
                if (progress >> inside_bits == 0) return;
                if (self.spinWhileEqual(&self.progress, progress)) continue;
                self.caller_sleeping.store(true, .seq_cst);
                if (self.progress.load(.seq_cst) == progress) self.io.futexWaitUncancelable(u32, &self.progress.raw, progress);
                self.caller_sleeping.store(false, .monotonic);
            }
        }

        /// The caller waits until no late worker is inside the closed batch.
        fn waitForEmpty(self: *Self) void {
            while (true) {
                const progress = self.progress.load(.acquire);
                assert(progress >> inside_bits == 0);
                if (progress == 0) return;
                if (self.spinWhileEqual(&self.progress, progress)) continue;
                self.caller_sleeping.store(true, .seq_cst);
                if (self.progress.load(.seq_cst) == progress) self.io.futexWaitUncancelable(u32, &self.progress.raw, progress);
                self.caller_sleeping.store(false, .monotonic);
            }
        }

        /// A worker leaves the batch it entered, finishing ran of its jobs.
        fn leave(self: *Self, ran: u32) void {
            const delta = (ran << inside_bits) + 1;
            const progress = self.progress.fetchSub(delta, .acq_rel) - delta;
            if (progress >> inside_bits == 0 and self.caller_sleeping.load(.seq_cst)) {
                self.io.futexWake(u32, &self.progress.raw, 1);
            }
        }

        /// Waits for an epoch other than seen and returns it.
        fn waitForEpoch(self: *Self, seen: u32) u32 {
            while (true) {
                if (self.spinWhileEqual(&self.epoch, seen)) return self.epoch.load(.acquire);
                _ = self.sleepers.fetchAdd(1, .seq_cst);
                if (self.epoch.load(.seq_cst) == seen) self.io.futexWaitUncancelable(u32, &self.epoch.raw, seen);
                _ = self.sleepers.fetchSub(1, .monotonic);
            }
        }

        fn workerMain(self: *Self) void {
            var seen: u32 = 0;
            while (true) {
                seen = self.waitForEpoch(seen);
                if (self.stopping.load(.acquire)) return;
                if (seen % 2 == 0) continue;
                _ = self.progress.fetchAdd(1, .seq_cst);
                const epoch = self.epoch.load(.seq_cst);
                const ran = if (epoch % 2 == 1) self.drain() else 0;
                self.leave(ran);
                seen = epoch;
            }
        }
    };
}

const testing = std.testing;

const CountingContext = struct {
    hits: [job_count_test]std.atomic.Value(u32),

    const job_count_test = 1000;

    fn job(self: *CountingContext, job_index: u32) void {
        _ = self.hits[job_index].fetchAdd(1, .monotonic);
    }
};

test "every job runs exactly once for any worker count, across repeated runs" {
    const TestPool = Pool(7);
    for (0..TestPool.threads_max) |worker_count| {
        var pool: TestPool = undefined;
        try pool.init(testing.io, @intCast(worker_count));
        defer pool.deinit();
        try testing.expectEqual(worker_count + 1, pool.threadCount());
        var context: CountingContext = .{ .hits = @splat(.init(0)) };
        const runs = 20;
        for (0..runs) |_| pool.run(&context, CountingContext.job, CountingContext.job_count_test);
        pool.run(&context, CountingContext.job, 0);
        for (&context.hits) |*hit| try testing.expectEqual(runs, hit.load(.monotonic));
    }
}

test "serial runner runs jobs in index order" {
    const Order = struct {
        seen: [8]u32 = undefined,
        count: u32 = 0,
        fn job(self: *@This(), job_index: u32) void {
            self.seen[self.count] = job_index;
            self.count += 1;
        }
    };
    var serial: Serial = .{};
    var order: Order = .{};
    serial.run(&order, Order.job, 8);
    try testing.expectEqualSlices(u32, &.{ 0, 1, 2, 3, 4, 5, 6, 7 }, &order.seen);
}

test "many short batches back to back: late workers never run a closed batch's job" {
    const TestPool = Pool(7);
    for ([_]u64{ 0, 1, spin_nanoseconds_default }) |spin_nanoseconds| {
        var pool: TestPool = undefined;
        try pool.initOptions(testing.io, 7, .{ .spin_nanoseconds = spin_nanoseconds });
        defer pool.deinit();
        var contexts: [2]CountingContext = .{ .{ .hits = @splat(.init(0)) }, .{ .hits = @splat(.init(0)) } };
        const runs = 2000;
        for (0..runs) |run| {
            const job_count: u32 = @intCast(run % 9);
            pool.run(&contexts[run % 2], CountingContext.job, job_count);
        }
        for (&contexts, 0..) |*context, parity| {
            for (&context.hits, 0..) |*hit, job_index| {
                var expected: u32 = 0;
                for (0..runs) |run| {
                    if (run % 2 == parity and job_index < run % 9) expected += 1;
                }
                try testing.expectEqual(expected, hit.load(.monotonic));
            }
        }
    }
}
