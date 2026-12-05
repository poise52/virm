const std = @import("std");
const poller = @import("poller.zig");
const EventRole = poller.EventRole;

pub const DEFAULT_BUFFER_WAIT_TIMEOUT_MS: i64 = 5_000;

pub const WaitQueueError = error{
    OutOfMemory,
    InvalidCapacity,
};

pub const WaitEntry = struct {
    slot: u32,
    gen: u24,
    role: EventRole,
    deadline_ms: i64,
};

/// Fixed-capacity ring queue (cap = 2 * max_sessions) for sessions waiting on a BufferPool slot.
/// Performs zero heap allocations after init and supports O(1) lazy (slot, gen) cancellation.
pub const WaitQueue = struct {
    entries: []WaitEntry,
    head: usize = 0,
    len: usize = 0,
    timeout_ms: i64,

    pub fn init(allocator: std.mem.Allocator, max_sessions: u32, timeout_ms: i64) WaitQueueError!WaitQueue {
        if (max_sessions == 0) return WaitQueueError.InvalidCapacity;
        const cap = std.math.mul(usize, max_sessions, 2) catch return WaitQueueError.OutOfMemory;
        const entries = allocator.alloc(WaitEntry, cap) catch return WaitQueueError.OutOfMemory;
        return .{
            .entries = entries,
            .timeout_ms = timeout_ms,
        };
    }

    pub fn deinit(self: *WaitQueue, allocator: std.mem.Allocator) void {
        allocator.free(self.entries);
        self.* = undefined;
    }

    pub fn push(self: *WaitQueue, slot: u32, gen: u24, role: EventRole, now_ms: i64) bool {
        if (self.len >= self.entries.len) return false;
        const tail = (self.head + self.len) % self.entries.len;
        self.entries[tail] = .{
            .slot = slot,
            .gen = gen,
            .role = role,
            .deadline_ms = now_ms + self.timeout_ms,
        };
        self.len += 1;
        return true;
    }

    pub fn peek(self: *const WaitQueue) ?WaitEntry {
        if (self.len == 0) return null;
        return self.entries[self.head];
    }

    pub fn pop(self: *WaitQueue) ?WaitEntry {
        if (self.len == 0) return null;
        const entry = self.entries[self.head];
        self.head = (self.head + 1) % self.entries.len;
        self.len -= 1;
        return entry;
    }

    /// Pops entries until one satisfies `isValid` (lazy cancellation of closed/stale sessions).
    pub fn popValid(self: *WaitQueue, ctx: anytype, comptime isValid: fn (@TypeOf(ctx), WaitEntry) bool) ?WaitEntry {
        while (self.pop()) |entry| {
            if (isValid(ctx, entry)) return entry;
        }
        return null;
    }

    pub fn nextDeadlineMs(self: *const WaitQueue) ?i64 {
        if (self.len == 0) return null;
        return self.entries[self.head].deadline_ms;
    }

    pub fn count(self: *const WaitQueue) usize {
        return self.len;
    }

    pub fn capacity(self: *const WaitQueue) usize {
        return self.entries.len;
    }

    pub fn isEmpty(self: *const WaitQueue) bool {
        return self.len == 0;
    }
};

test "WaitQueue O(1) push, popValid lazy cancel, and deadline tracking" {
    const allocator = std.testing.allocator;
    var wq = try WaitQueue.init(allocator, 4, DEFAULT_BUFFER_WAIT_TIMEOUT_MS);
    defer wq.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 8), wq.capacity());
    try std.testing.expect(wq.nextDeadlineMs() == null);

    try std.testing.expect(wq.push(0, 1, .client, 100));
    try std.testing.expect(wq.push(1, 2, .target, 200));
    try std.testing.expectEqual(@as(?i64, 5100), wq.nextDeadlineMs());

    const Ctx = struct {
        valid_slot: u32,
        valid_gen: u24,
        fn check(c: @This(), e: WaitEntry) bool {
            return e.slot == c.valid_slot and e.gen == c.valid_gen;
        }
    };

    // Slot 0 gen 1 is treated as cancelled; popValid skips it in O(1) and returns slot 1.
    const got = wq.popValid(Ctx{ .valid_slot = 1, .valid_gen = 2 }, Ctx.check).?;
    try std.testing.expectEqual(@as(u32, 1), got.slot);
    try std.testing.expectEqual(EventRole.target, got.role);
    try std.testing.expect(wq.isEmpty());
}

test "WaitQueue allocation failure safety" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(allocator: std.mem.Allocator) !void {
            var wq = try WaitQueue.init(allocator, 8, DEFAULT_BUFFER_WAIT_TIMEOUT_MS);
            defer wq.deinit(allocator);
            try std.testing.expect(wq.push(0, 1, .client, 0));
            try std.testing.expectEqual(@as(u32, 0), wq.pop().?.slot);
        }
    }.run, .{});
}
