const std = @import("std");
const config = @import("../core/config.zig");

pub const BUFFER_SIZE: usize = config.BUFFER_BLOCK_SIZE;

pub const BufferHandle = struct {
    idx: u16,
    gen: u16,
};

pub const BufferPoolError = error{
    OutOfMemory,
    InvalidCapacity,
    InvalidBufferIndex,
    DoubleRelease,
    StaleBufferGeneration,
};

/// Fixed-capacity 16 KiB slab allocator backed by a single contiguous allocation
/// for both buffer payloads and slot metadata.
pub const BufferPool = struct {
    backing: []align(64) u8,
    data: []u8,
    free_stack: []u16,
    generations: []u16,
    in_use: []bool,
    capacity: u16,
    free_count: u16,

    pub fn init(allocator: std.mem.Allocator, capacity: u32) BufferPoolError!BufferPool {
        if (capacity == 0 or capacity > std.math.maxInt(u16)) {
            return BufferPoolError.InvalidCapacity;
        }
        const cap: usize = capacity;
        const data_bytes = std.math.mul(usize, cap, BUFFER_SIZE) catch return BufferPoolError.OutOfMemory;
        const stack_offset = data_bytes;
        const stack_bytes = cap * @sizeOf(u16);
        const gen_offset = std.mem.alignForward(usize, stack_offset + stack_bytes, @alignOf(u16));
        const gen_bytes = cap * @sizeOf(u16);
        const in_use_offset = gen_offset + gen_bytes;
        const total_bytes = in_use_offset + cap * @sizeOf(bool);

        const backing = allocator.alignedAlloc(u8, .fromByteUnits(64), total_bytes) catch {
            return BufferPoolError.OutOfMemory;
        };

        const data = backing[0..data_bytes];
        const free_stack: []u16 = @as([*]u16, @ptrCast(@alignCast(backing.ptr + stack_offset)))[0..cap];
        const generations: []u16 = @as([*]u16, @ptrCast(@alignCast(backing.ptr + gen_offset)))[0..cap];
        const in_use: []bool = @as([*]bool, @ptrCast(backing.ptr + in_use_offset))[0..cap];

        for (0..cap) |i| {
            free_stack[i] = @intCast(i);
            generations[i] = 1;
            in_use[i] = false;
        }

        return .{
            .backing = backing,
            .data = data,
            .free_stack = free_stack,
            .generations = generations,
            .in_use = in_use,
            .capacity = @intCast(cap),
            .free_count = @intCast(cap),
        };
    }

    pub fn initFromBudgets(allocator: std.mem.Allocator, budgets: config.RuntimeBudgets) BufferPoolError!BufferPool {
        return init(allocator, budgets.pool_blocks);
    }

    pub fn deinit(self: *BufferPool, allocator: std.mem.Allocator) void {
        std.debug.assert(self.free_count == self.capacity);
        allocator.free(self.backing);
        self.* = undefined;
    }

    pub fn acquire(self: *BufferPool) ?BufferHandle {
        if (self.free_count == 0) return null;
        self.free_count -= 1;
        const idx = self.free_stack[self.free_count];
        std.debug.assert(!self.in_use[idx]);
        self.in_use[idx] = true;
        return .{
            .idx = idx,
            .gen = self.generations[idx],
        };
    }

    pub fn release(self: *BufferPool, handle: BufferHandle) BufferPoolError!void {
        if (handle.idx >= self.capacity) return BufferPoolError.InvalidBufferIndex;
        if (!self.in_use[handle.idx]) return BufferPoolError.DoubleRelease;
        if (handle.gen != self.generations[handle.idx]) return BufferPoolError.StaleBufferGeneration;

        // Skip 0 on wrap so 0 remains an invalid sentinel generation.
        var next_gen = self.generations[handle.idx] +% 1;
        if (next_gen == 0) next_gen = 1;
        self.generations[handle.idx] = next_gen;

        self.in_use[handle.idx] = false;
        self.free_stack[self.free_count] = handle.idx;
        self.free_count += 1;
    }

    pub fn slice(self: *BufferPool, handle: BufferHandle) []u8 {
        std.debug.assert(handle.idx < self.capacity);
        std.debug.assert(self.in_use[handle.idx]);
        std.debug.assert(handle.gen == self.generations[handle.idx]);
        const start = @as(usize, handle.idx) * BUFFER_SIZE;
        return self.data[start .. start + BUFFER_SIZE];
    }

    pub fn constSlice(self: *const BufferPool, handle: BufferHandle) []const u8 {
        std.debug.assert(handle.idx < self.capacity);
        std.debug.assert(self.in_use[handle.idx]);
        std.debug.assert(handle.gen == self.generations[handle.idx]);
        const start = @as(usize, handle.idx) * BUFFER_SIZE;
        return self.data[start .. start + BUFFER_SIZE];
    }

    pub fn available(self: *const BufferPool) u16 {
        return self.free_count;
    }

    pub fn isExhausted(self: *const BufferPool) bool {
        return self.free_count == 0;
    }
};

test "BufferPool single-allocation acquire, slice, release, and ABA protection" {
    const allocator = std.testing.allocator;
    const budgets = config.RuntimeBudgets.fromProfile(.openwrt_tiny);
    var pool = try BufferPool.initFromBudgets(allocator, budgets);
    defer pool.deinit(allocator);

    try std.testing.expectEqual(@as(u16, 128), pool.available());

    const h0 = pool.acquire().?;
    const h1 = pool.acquire().?;
    try std.testing.expectEqual(@as(u16, 126), pool.available());

    pool.slice(h0)[0] = 0xAA;
    pool.slice(h1)[BUFFER_SIZE - 1] = 0xBB;
    try std.testing.expectEqual(@as(u8, 0xAA), pool.constSlice(h0)[0]);
    try std.testing.expectEqual(@as(u8, 0xBB), pool.constSlice(h1)[BUFFER_SIZE - 1]);

    try pool.release(h0);
    try std.testing.expectError(BufferPoolError.DoubleRelease, pool.release(h0));

    const h0_reused = pool.acquire().?;
    try std.testing.expectEqual(h0.idx, h0_reused.idx);
    try std.testing.expectEqual(h0.gen + 1, h0_reused.gen);
    try std.testing.expectError(BufferPoolError.StaleBufferGeneration, pool.release(h0));

    try pool.release(h0_reused);
    try pool.release(h1);
    try std.testing.expectEqual(@as(u16, 128), pool.available());
}

test "BufferPool exhaustion and allocation failure safety" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(allocator: std.mem.Allocator) !void {
            var pool = try BufferPool.init(allocator, 2);
            defer pool.deinit(allocator);

            const a = pool.acquire() orelse return error.TestUnexpectedResult;
            const b = pool.acquire() orelse return error.TestUnexpectedResult;
            try std.testing.expect(pool.isExhausted());
            try std.testing.expect(pool.acquire() == null);

            try pool.release(a);
            try pool.release(b);
        }
    }.run, .{});
}
