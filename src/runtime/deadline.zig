const std = @import("std");

pub const DeadlineError = error{
    OutOfMemory,
    InvalidCapacity,
};

pub const DeadlineEntry = struct {
    deadline_ms: i64,
    id: u32,
};

const INVALID_POS: u32 = std.math.maxInt(u32);

/// Fixed-capacity indexed min-heap providing O(1) nextDeadlineMs() and O(log N) arm/cancel.
pub const DeadlineTracker = struct {
    heap: []DeadlineEntry,
    pos: []u32,
    len: u32 = 0,

    pub fn init(allocator: std.mem.Allocator, max_ids: u32) DeadlineError!DeadlineTracker {
        if (max_ids == 0 or max_ids == INVALID_POS) return DeadlineError.InvalidCapacity;
        const n: usize = max_ids;

        const heap = allocator.alloc(DeadlineEntry, n) catch return DeadlineError.OutOfMemory;
        errdefer allocator.free(heap);

        const pos = allocator.alloc(u32, n) catch return DeadlineError.OutOfMemory;
        errdefer allocator.free(pos);

        @memset(pos, INVALID_POS);
        return .{
            .heap = heap,
            .pos = pos,
        };
    }

    pub fn deinit(self: *DeadlineTracker, allocator: std.mem.Allocator) void {
        allocator.free(self.pos);
        allocator.free(self.heap);
        self.* = undefined;
    }

    pub fn nextDeadlineMs(self: *const DeadlineTracker) ?i64 {
        if (self.len == 0) return null;
        return self.heap[0].deadline_ms;
    }

    pub fn peekMin(self: *const DeadlineTracker) ?DeadlineEntry {
        if (self.len == 0) return null;
        return self.heap[0];
    }

    pub fn arm(self: *DeadlineTracker, id: u32, deadline_ms: i64) void {
        std.debug.assert(id < self.pos.len);
        const existing_pos = self.pos[id];
        if (existing_pos != INVALID_POS) {
            const old_ms = self.heap[existing_pos].deadline_ms;
            self.heap[existing_pos].deadline_ms = deadline_ms;
            if (deadline_ms < old_ms) {
                self.siftUp(existing_pos);
            } else if (deadline_ms > old_ms) {
                self.siftDown(existing_pos);
            }
            return;
        }

        const idx = self.len;
        self.heap[idx] = .{ .deadline_ms = deadline_ms, .id = id };
        self.pos[id] = idx;
        self.len += 1;
        self.siftUp(idx);
    }

    pub fn cancel(self: *DeadlineTracker, id: u32) void {
        std.debug.assert(id < self.pos.len);
        const idx = self.pos[id];
        if (idx == INVALID_POS) return;

        self.pos[id] = INVALID_POS;
        self.len -= 1;
        if (idx == self.len) return;

        const moved = self.heap[self.len];
        const removed_ms = self.heap[idx].deadline_ms;
        self.heap[idx] = moved;
        self.pos[moved.id] = idx;

        if (moved.deadline_ms < removed_ms) {
            self.siftUp(idx);
        } else if (moved.deadline_ms > removed_ms) {
            self.siftDown(idx);
        }
    }

    pub fn popExpired(self: *DeadlineTracker, now_ms: i64) ?u32 {
        if (self.len == 0 or self.heap[0].deadline_ms > now_ms) return null;
        const id = self.heap[0].id;
        self.cancel(id);
        return id;
    }

    pub fn isArmed(self: *const DeadlineTracker, id: u32) bool {
        if (id >= self.pos.len) return false;
        return self.pos[id] != INVALID_POS;
    }

    pub fn count(self: *const DeadlineTracker) u32 {
        return self.len;
    }

    fn siftUp(self: *DeadlineTracker, start_idx: u32) void {
        var idx = start_idx;
        const entry = self.heap[idx];
        while (idx > 0) {
            const parent = (idx - 1) / 2;
            if (self.heap[parent].deadline_ms <= entry.deadline_ms) break;
            self.heap[idx] = self.heap[parent];
            self.pos[self.heap[idx].id] = idx;
            idx = parent;
        }
        self.heap[idx] = entry;
        self.pos[entry.id] = idx;
    }

    fn siftDown(self: *DeadlineTracker, start_idx: u32) void {
        var idx = start_idx;
        const entry = self.heap[idx];
        while (true) {
            const left = idx * 2 + 1;
            if (left >= self.len) break;
            const right = left + 1;
            var smallest = left;
            if (right < self.len and self.heap[right].deadline_ms < self.heap[left].deadline_ms) {
                smallest = right;
            }
            if (entry.deadline_ms <= self.heap[smallest].deadline_ms) break;
            self.heap[idx] = self.heap[smallest];
            self.pos[self.heap[idx].id] = idx;
            idx = smallest;
        }
        self.heap[idx] = entry;
        self.pos[entry.id] = idx;
    }
};

test "DeadlineTracker arm, update, cancel, and popExpired order" {
    const allocator = std.testing.allocator;
    var dt = try DeadlineTracker.init(allocator, 8);
    defer dt.deinit(allocator);

    try std.testing.expect(dt.nextDeadlineMs() == null);

    dt.arm(0, 500);
    dt.arm(1, 200);
    dt.arm(2, 300);
    try std.testing.expectEqual(@as(?i64, 200), dt.nextDeadlineMs());

    // Update id 0 to be earliest
    dt.arm(0, 100);
    try std.testing.expectEqual(@as(?i64, 100), dt.nextDeadlineMs());

    // Cancel id 1
    dt.cancel(1);
    try std.testing.expect(!dt.isArmed(1));
    try std.testing.expectEqual(@as(u32, 2), dt.count());

    try std.testing.expectEqual(@as(?u32, 0), dt.popExpired(150));
    try std.testing.expect(dt.popExpired(250) == null);
    try std.testing.expectEqual(@as(?u32, 2), dt.popExpired(300));
    try std.testing.expect(dt.nextDeadlineMs() == null);
}

test "DeadlineTracker allocation failure safety" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(allocator: std.mem.Allocator) !void {
            var dt = try DeadlineTracker.init(allocator, 16);
            defer dt.deinit(allocator);
            dt.arm(3, 1000);
            try std.testing.expectEqual(@as(?i64, 1000), dt.nextDeadlineMs());
        }
    }.run, .{});
}
