//! A fixed thread pool over caller-owned storage, and a serial runner with the
//! same interface.
//!
//! The core signing API never spawns threads. A caller that wants several
//! cores declares a Pool(workers_max) value, calls init once (which spawns the
//! worker threads), and hands the pool to the job-decomposed signer. Each run
//! publishes one batch of job indices; workers and the calling thread claim
//! indices from one atomic counter, so there is no lock on the hot path. Idle
//! workers spin briefly, then sleep on a futex until the next batch.

const std = @import("std");
const assert = std.debug.assert;
const Io = std.Io;

/// Spin iterations before an idle worker or the waiting caller sleeps on its futex.
const spin_iterations_max = 1 << 12;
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

pub fn Pool(comptime workers_max: u32) type {
    comptime assert(workers_max >= 1);
    return struct {
        const Self = @This();
        pub const threads_max = workers_max + 1;

        io: Io,
        /// The address init ran at: workers keep this pointer, so the pool must not move.
        home: *Self,
        threads: [workers_max]std.Thread,
        worker_count: u32,
        /// Futex word workers wait on: bumped once per published batch and at stop.
        epoch: std.atomic.Value(u32),
        /// Futex word the caller waits on: workers done with the current batch.
        finished: std.atomic.Value(u32),
        next_job: std.atomic.Value(u32),
        job_count: u32,
        job_context: *anyopaque,
        job_function: JobFunction,
        stopping: bool,
        running: bool,

        /// Spawns worker_count threads; the calling thread is one more worker
        /// during run, so threadCount() is worker_count + 1.
        pub fn init(self: *Self, io: Io, worker_count: u32) std.Thread.SpawnError!void {
            assert(worker_count <= workers_max);
            self.* = .{
                .io = io,
                .home = self,
                .threads = undefined,
                .worker_count = 0,
                .epoch = .init(0),
                .finished = .init(0),
                .next_job = .init(0),
                .job_count = 0,
                .job_context = undefined,
                .job_function = undefined,
                .stopping = false,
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
            self.stopping = true;
            _ = self.epoch.fetchAdd(1, .release);
            self.io.futexWake(u32, &self.epoch.raw, std.math.maxInt(u32));
            for (self.threads[0..self.worker_count]) |thread| thread.join();
            self.worker_count = 0;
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
            assert(!self.stopping);
            self.running = true;
            defer self.running = false;
            self.job_context = context;
            self.job_function = function;
            self.job_count = job_count;
            self.next_job.store(0, .monotonic);
            self.finished.store(0, .monotonic);
            if (self.worker_count > 0) {
                _ = self.epoch.fetchAdd(1, .release);
                self.io.futexWake(u32, &self.epoch.raw, self.worker_count);
            }
            const ran_here = self.drain();
            self.waitForWorkers();
            assert(ran_here <= job_count);
            assert(self.next_job.load(.acquire) >= job_count);
        }

        /// Claims and runs jobs until none are left; returns how many ran here.
        fn drain(self: *Self) u32 {
            var ran: u32 = 0;
            while (true) {
                const job_index = self.next_job.fetchAdd(1, .acq_rel);
                if (job_index >= self.job_count) break;
                self.job_function(self.job_context, job_index);
                ran += 1;
            }
            assert(ran <= self.job_count);
            return ran;
        }

        fn waitForWorkers(self: *Self) void {
            var spins: u32 = 0;
            while (true) {
                const finished = self.finished.load(.acquire);
                assert(finished <= self.worker_count);
                if (finished == self.worker_count) return;
                if (spins < spin_iterations_max) {
                    std.atomic.spinLoopHint();
                    spins += 1;
                } else {
                    self.io.futexWaitUncancelable(u32, &self.finished.raw, finished);
                }
            }
        }

        fn waitForEpoch(self: *Self, seen: u32) u32 {
            var spins: u32 = 0;
            while (true) {
                const epoch = self.epoch.load(.acquire);
                if (epoch != seen) return epoch;
                if (spins < spin_iterations_max) {
                    std.atomic.spinLoopHint();
                    spins += 1;
                } else {
                    self.io.futexWaitUncancelable(u32, &self.epoch.raw, seen);
                }
            }
        }

        fn workerMain(self: *Self) void {
            var seen: u32 = 0;
            while (true) {
                seen = self.waitForEpoch(seen);
                if (self.stopping) return;
                _ = self.drain();
                const finished = self.finished.fetchAdd(1, .acq_rel) + 1;
                assert(finished <= self.worker_count);
                if (finished == self.worker_count) self.io.futexWake(u32, &self.finished.raw, 1);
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
