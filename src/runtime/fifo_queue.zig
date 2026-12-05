const std = @import("std");
const buffer_pool = @import("buffer_pool.zig");
const BufferHandle = buffer_pool.BufferHandle;
const BufferPool = buffer_pool.BufferPool;

pub const MAX_QUEUE_BYTES: usize = 64 * 1024;
pub const MAX_QUEUE_SLOTS: usize = MAX_QUEUE_BYTES / buffer_pool.BUFFER_SIZE;
pub const THROTTLE_THRESHOLD_BYTES: usize = 48 * 1024;
pub const RESUME_THRESHOLD_BYTES: usize = 32 * 1024;

pub const QueueError = error{
    QueueFull,
    InvalidLength,
    ConsumeOutOfBounds,
    NoTailSlot,
};

pub const QueueSlot = struct {
    handle: BufferHandle,
    read_offset: u16,
    write_len: u16,

    pub fn availableBytes(self: *const QueueSlot) usize {
        return self.write_len - self.read_offset;
    }

    pub fn freeTailBytes(self: *const QueueSlot) usize {
        return buffer_pool.BUFFER_SIZE - self.write_len;
    }
};

/// Bounded 64 KiB FIFO with tail-slot coalescing for small reads and 48 KiB / 32 KiB hysteresis.
pub const BoundedFifoQueue = struct {
    slots: [MAX_QUEUE_SLOTS]QueueSlot = undefined,
    head: u8 = 0,
    count: u8 = 0,
    total_pending_bytes: u32 = 0,

    pub fn init() BoundedFifoQueue {
        return .{};
    }

    /// Returns a writable slice at the end of the current tail slot if it has room
    /// and the 64 KiB byte budget allows, enabling zero-extra-slot coalescing.
    pub fn tailWritable(self: *const BoundedFifoQueue, pool: *BufferPool) ?[]u8 {
        if (self.count == 0) return null;
        if (self.total_pending_bytes >= MAX_QUEUE_BYTES) return null;
        const tail_idx = (self.head + self.count - 1) % MAX_QUEUE_SLOTS;
        const tail = &self.slots[tail_idx];
        const tail_free = tail.freeTailBytes();
        if (tail_free == 0) return null;
        const budget_free = MAX_QUEUE_BYTES - self.total_pending_bytes;
        const writable = @min(tail_free, budget_free);
        return pool.slice(tail.handle)[tail.write_len .. tail.write_len + writable];
    }

    pub fn commitTailWrite(self: *BoundedFifoQueue, bytes: usize) QueueError!void {
        if (self.count == 0) return QueueError.NoTailSlot;
        if (bytes == 0) return QueueError.InvalidLength;
        const tail_idx = (self.head + self.count - 1) % MAX_QUEUE_SLOTS;
        const tail = &self.slots[tail_idx];
        if (bytes > tail.freeTailBytes() or self.total_pending_bytes + bytes > MAX_QUEUE_BYTES) {
            return QueueError.QueueFull;
        }
        tail.write_len += @intCast(bytes);
        self.total_pending_bytes += @intCast(bytes);
    }

    pub fn push(self: *BoundedFifoQueue, handle: BufferHandle, valid_len: usize) QueueError!void {
        if (valid_len == 0 or valid_len > buffer_pool.BUFFER_SIZE) {
            return QueueError.InvalidLength;
        }
        if (self.count >= MAX_QUEUE_SLOTS or self.total_pending_bytes + valid_len > MAX_QUEUE_BYTES) {
            return QueueError.QueueFull;
        }

        const tail_idx = (self.head + self.count) % MAX_QUEUE_SLOTS;
        self.slots[tail_idx] = .{
            .handle = handle,
            .read_offset = 0,
            .write_len = @intCast(valid_len),
        };
        self.count += 1;
        self.total_pending_bytes += @intCast(valid_len);
    }

    pub fn peek(self: *const BoundedFifoQueue, pool: *const BufferPool) ?[]const u8 {
        if (self.count == 0) return null;
        const slot = &self.slots[self.head];
        return pool.constSlice(slot.handle)[slot.read_offset..slot.write_len];
    }

    pub fn consume(self: *BoundedFifoQueue, bytes: usize) QueueError!?BufferHandle {
        if (bytes == 0) return null;
        if (self.count == 0) return QueueError.ConsumeOutOfBounds;

        const slot = &self.slots[self.head];
        if (bytes > slot.availableBytes()) return QueueError.ConsumeOutOfBounds;

        slot.read_offset += @intCast(bytes);
        self.total_pending_bytes -= @intCast(bytes);

        if (slot.read_offset == slot.write_len) {
            const finished = slot.handle;
            self.head = @intCast((self.head + 1) % MAX_QUEUE_SLOTS);
            self.count -= 1;
            return finished;
        }
        return null;
    }

    pub fn pendingBytes(self: *const BoundedFifoQueue) usize {
        return self.total_pending_bytes;
    }

    pub fn slotCount(self: *const BoundedFifoQueue) usize {
        return self.count;
    }

    pub fn isEmpty(self: *const BoundedFifoQueue) bool {
        return self.count == 0;
    }

    pub fn isFull(self: *const BoundedFifoQueue) bool {
        return (self.count >= MAX_QUEUE_SLOTS and self.tailFreeBytes() == 0) or
            self.total_pending_bytes >= MAX_QUEUE_BYTES;
    }

    pub fn canAcceptRead(self: *const BoundedFifoQueue) bool {
        if (self.total_pending_bytes > THROTTLE_THRESHOLD_BYTES) return false;
        return self.count < MAX_QUEUE_SLOTS or self.tailFreeBytes() > 0;
    }

    pub fn shouldThrottleReader(self: *const BoundedFifoQueue) bool {
        return self.total_pending_bytes > THROTTLE_THRESHOLD_BYTES or
            (self.count >= MAX_QUEUE_SLOTS and self.tailFreeBytes() == 0);
    }

    pub fn canResumeReader(self: *const BoundedFifoQueue) bool {
        if (self.total_pending_bytes > RESUME_THRESHOLD_BYTES) return false;
        return self.count < MAX_QUEUE_SLOTS or self.tailFreeBytes() > 0;
    }

    pub fn dropAll(self: *BoundedFifoQueue, pool: *BufferPool) buffer_pool.BufferPoolError!void {
        var first_err: ?buffer_pool.BufferPoolError = null;
        var i: usize = 0;
        while (i < self.count) : (i += 1) {
            const idx = (self.head + i) % MAX_QUEUE_SLOTS;
            pool.release(self.slots[idx].handle) catch |err| {
                if (first_err == null) first_err = err;
            };
        }
        self.head = 0;
        self.count = 0;
        self.total_pending_bytes = 0;
        if (first_err) |err| return err;
    }

    fn tailFreeBytes(self: *const BoundedFifoQueue) usize {
        if (self.count == 0) return 0;
        const tail_idx = (self.head + self.count - 1) % MAX_QUEUE_SLOTS;
        return self.slots[tail_idx].freeTailBytes();
    }
};

test "BoundedFifoQueue tail-slot coalesces small reads into a single buffer" {
    const allocator = std.testing.allocator;
    var pool = try BufferPool.init(allocator, 4);
    defer pool.deinit(allocator);

    var queue = BoundedFifoQueue.init();
    const h0 = pool.acquire().?;
    @memcpy(pool.slice(h0)[0..5], "HELLO");
    try queue.push(h0, 5);

    const tail_buf = queue.tailWritable(&pool).?;
    @memcpy(tail_buf[0..6], "_WORLD");
    try queue.commitTailWrite(6);

    try std.testing.expectEqual(@as(usize, 1), queue.slotCount());
    try std.testing.expectEqual(@as(usize, 11), queue.pendingBytes());
    try std.testing.expectEqualStrings("HELLO_WORLD", queue.peek(&pool).?);

    const released = (try queue.consume(11)).?;
    try std.testing.expectEqual(h0.idx, released.idx);
    try pool.release(released);
    try std.testing.expect(queue.isEmpty());
}

test "BoundedFifoQueue 64 KiB cap and 48 KiB / 32 KiB hysteresis" {
    const allocator = std.testing.allocator;
    var pool = try BufferPool.init(allocator, 5);
    defer pool.deinit(allocator);

    var queue = BoundedFifoQueue.init();
    for (0..3) |_| {
        const h = pool.acquire().?;
        try queue.push(h, buffer_pool.BUFFER_SIZE);
    }
    try std.testing.expectEqual(@as(usize, 48 * 1024), queue.pendingBytes());
    try std.testing.expect(!queue.shouldThrottleReader());

    const h3 = pool.acquire().?;
    try queue.push(h3, 1024);
    try std.testing.expect(queue.shouldThrottleReader());

    const r0 = (try queue.consume(buffer_pool.BUFFER_SIZE)).?;
    try pool.release(r0);
    try std.testing.expect(!queue.canResumeReader());

    try std.testing.expect((try queue.consume(1024)) == null);
    try std.testing.expect(queue.canResumeReader());

    try queue.dropAll(&pool);
    try std.testing.expectEqual(@as(u16, 5), pool.available());
}
