const std = @import("std");
const sys = @import("../platform/sys.zig");

pub const DEFAULT_CAPACITY: usize = 64;

pub const EvictUserCmd = struct {
    user_id: u128,
    target_epoch: u64,
};

pub const WorkerCommand = union(enum) {
    evict_user: EvictUserCmd,
    reload_config: void,
    shutdown: void,
};

pub const QueueError = error{
    InvalidCapacity,
    QueueFull,
};

/// Bounded fixed-capacity thread-safe command queue paired with a platform `WakeupFd`.
/// Zero heap allocations occur after `init`.
pub fn CommandQueueType(comptime Sys: type) type {
    return struct {
        const Self = @This();

        buf: []WorkerCommand,
        head: usize = 0,
        count: usize = 0,
        mutex: std.Io.Mutex = .init,
        io: std.Io,
        wakeup: Sys.WakeupFd,

        pub fn init(allocator: std.mem.Allocator, capacity: usize) !Self {
            return initWithIo(allocator, capacity, std.Io.Threaded.global_single_threaded.io());
        }

        pub fn initWithIo(allocator: std.mem.Allocator, capacity: usize, io: std.Io) !Self {
            if (capacity == 0) return QueueError.InvalidCapacity;
            const buf = try allocator.alloc(WorkerCommand, capacity);
            errdefer allocator.free(buf);
            var wakeup = try Sys.WakeupFd.init();
            errdefer wakeup.deinit();

            return .{
                .buf = buf,
                .io = io,
                .wakeup = wakeup,
            };
        }

        pub fn deinit(self: *Self, allocator: std.mem.Allocator) void {
            self.wakeup.deinit();
            allocator.free(self.buf);
            self.* = undefined;
        }

        pub fn push(self: *Self, cmd: WorkerCommand) !void {
            {
                self.mutex.lockUncancelable(self.io);
                defer self.mutex.unlock(self.io);

                if (self.count == self.buf.len) return QueueError.QueueFull;
                const tail = (self.head + self.count) % self.buf.len;
                self.buf[tail] = cmd;
                self.count += 1;
            }
            try self.wakeup.notify();
        }

        pub fn pop(self: *Self) ?WorkerCommand {
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);

            if (self.count == 0) return null;
            const cmd = self.buf[self.head];
            self.head = (self.head + 1) % self.buf.len;
            self.count -= 1;
            return cmd;
        }

        pub fn drainWakeup(self: *const Self) void {
            self.wakeup.drain();
        }

        pub fn wakeupFd(self: *const Self) Sys.Fd {
            return self.wakeup.fd();
        }

        pub fn len(self: *Self) usize {
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);
            return self.count;
        }
    };
}

pub const CommandQueue = CommandQueueType(sys);

test "CommandQueue bounded FIFO, QueueFull, and WakeupFd" {
    const alloc = std.testing.allocator;
    var q = try CommandQueue.init(alloc, 3);
    defer q.deinit(alloc);

    try std.testing.expect(q.wakeupFd() != sys.invalid_fd);
    try std.testing.expectEqual(@as(usize, 0), q.len());

    try q.push(.{ .evict_user = .{ .user_id = 10, .target_epoch = 1 } });
    try q.push(.reload_config);
    try q.push(.shutdown);
    try std.testing.expectError(QueueError.QueueFull, q.push(.reload_config));
    try std.testing.expectEqual(@as(usize, 3), q.len());

    q.drainWakeup();

    const c1 = q.pop().?;
    try std.testing.expectEqual(@as(u128, 10), c1.evict_user.user_id);
    try std.testing.expectEqual(@as(u64, 1), c1.evict_user.target_epoch);
    try std.testing.expectEqual(WorkerCommand.reload_config, q.pop().?);
    try std.testing.expectEqual(WorkerCommand.shutdown, q.pop().?);
    try std.testing.expect(q.pop() == null);
}

test "CommandQueue init OOM safety via checkAllAllocationFailures" {
    const TestCtx = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var q = try CommandQueue.init(allocator, 8);
            defer q.deinit(allocator);
            try q.push(.reload_config);
            _ = q.pop();
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, TestCtx.run, .{});
}

test "CommandQueue concurrent producer and consumer with Poller wakeup" {
    const poller_mod = @import("poller.zig");
    const alloc = std.testing.allocator;

    var q = try CommandQueue.init(alloc, 16);
    defer q.deinit(alloc);

    var poller = try poller_mod.Poller.init();
    defer poller.deinit();

    const tok = poller_mod.EventToken{ .kind = .wakeup, .role = .none, .gen = 1, .slot = 0 };
    try poller.register(q.wakeupFd(), .{ .read = true }, tok);
    defer poller.unregister(q.wakeupFd(), .{ .read = true });

    const Producer = struct {
        q: *CommandQueue,
        fn run(self: *@This()) void {
            var i: u64 = 1;
            while (i <= 5) : (i += 1) {
                self.q.push(.{ .evict_user = .{ .user_id = 42, .target_epoch = i } }) catch {};
                sys.sleepMs(1);
            }
        }
    };

    var prod = Producer{ .q = &q };
    const t = try std.Thread.spawn(.{}, Producer.run, .{&prod});

    var received: usize = 0;
    var last_epoch: u64 = 0;
    var events: [8]poller_mod.ReadyEvent = undefined;
    var spins: usize = 0;
    while (received < 5 and spins < 100) : (spins += 1) {
        const n = try poller.poll(&events, 20);
        if (n > 0) {
            q.drainWakeup();
            while (q.pop()) |cmd| {
                try std.testing.expectEqual(@as(u128, 42), cmd.evict_user.user_id);
                last_epoch += 1;
                try std.testing.expectEqual(last_epoch, cmd.evict_user.target_epoch);
                received += 1;
            }
        }
    }

    t.join();
    try std.testing.expectEqual(@as(usize, 5), received);
}
