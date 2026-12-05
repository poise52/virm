const std = @import("std");
const buffer_pool = @import("buffer_pool.zig");
const fifo_queue = @import("fifo_queue.zig");

const BufferHandle = buffer_pool.BufferHandle;
const BufferPool = buffer_pool.BufferPool;
const BoundedFifoQueue = fifo_queue.BoundedFifoQueue;

pub const Direction = enum(u1) {
    client_to_target = 0,
    target_to_client = 1,

    pub fn opposite(self: Direction) Direction {
        return switch (self) {
            .client_to_target => .target_to_client,
            .target_to_client => .client_to_target,
        };
    }
};

/// Half-duplex state machine conforming to RFC 9293 §3.6.1.
pub const StreamState = enum(u2) {
    streaming,
    draining,
    half_closed,
};

pub const SessionStatus = enum(u2) {
    active,
    terminated,
    aborted,
};

pub const TcpLifecycleError = error{
    SessionNotActive,
    StreamNotStreaming,
    QueueFull,
    InvalidLength,
    NoTailSlot,
};

pub const LifecycleAction = struct {
    unregister_source_read: bool = false,
    resume_source_read: bool = false,
    register_dest_write: bool = false,
    unregister_dest_write: bool = false,
    shutdown_dest_write: bool = false,
    session_terminated: bool = false,
};

pub const WriteResult = struct {
    consumed_handle: ?BufferHandle = null,
    action: LifecycleAction = .{},
};

pub const TcpLifecycle = struct {
    queues: [2]BoundedFifoQueue,
    stream_state: [2]StreamState,
    session_status: SessionStatus,
    drain_deadline_ms: [2]?i64,
    default_drain_timeout_ms: i64,

    pub fn init(default_drain_timeout_ms: i64) TcpLifecycle {
        return .{
            .queues = .{ BoundedFifoQueue.init(), BoundedFifoQueue.init() },
            .stream_state = .{ .streaming, .streaming },
            .session_status = .active,
            .drain_deadline_ms = .{ null, null },
            .default_drain_timeout_ms = default_drain_timeout_ms,
        };
    }

    pub fn canReadSource(self: *const TcpLifecycle, dir: Direction) bool {
        if (self.session_status != .active) return false;
        const d_idx = @backingInt(dir);
        if (self.stream_state[d_idx] != .streaming) return false;
        return self.queues[d_idx].canAcceptRead();
    }

    pub fn canWriteDest(self: *const TcpLifecycle, dir: Direction) bool {
        if (self.session_status != .active) return false;
        const d_idx = @backingInt(dir);
        if (self.stream_state[d_idx] == .half_closed) return false;
        return !self.queues[d_idx].isEmpty();
    }

    pub fn onDataRead(self: *TcpLifecycle, dir: Direction, handle: BufferHandle, len: usize) TcpLifecycleError!LifecycleAction {
        if (self.session_status != .active) return TcpLifecycleError.SessionNotActive;
        const d_idx = @backingInt(dir);
        if (self.stream_state[d_idx] != .streaming) return TcpLifecycleError.StreamNotStreaming;

        self.queues[d_idx].push(handle, len) catch |err| switch (err) {
            fifo_queue.QueueError.QueueFull => return TcpLifecycleError.QueueFull,
            fifo_queue.QueueError.InvalidLength => return TcpLifecycleError.InvalidLength,
            fifo_queue.QueueError.ConsumeOutOfBounds, fifo_queue.QueueError.NoTailSlot => unreachable,
        };

        return self.postReadAction(d_idx);
    }

    pub fn onTailReadCommitted(self: *TcpLifecycle, dir: Direction, len: usize) TcpLifecycleError!LifecycleAction {
        if (self.session_status != .active) return TcpLifecycleError.SessionNotActive;
        const d_idx = @backingInt(dir);
        if (self.stream_state[d_idx] != .streaming) return TcpLifecycleError.StreamNotStreaming;

        self.queues[d_idx].commitTailWrite(len) catch |err| switch (err) {
            fifo_queue.QueueError.QueueFull => return TcpLifecycleError.QueueFull,
            fifo_queue.QueueError.InvalidLength => return TcpLifecycleError.InvalidLength,
            fifo_queue.QueueError.NoTailSlot => return TcpLifecycleError.NoTailSlot,
            fifo_queue.QueueError.ConsumeOutOfBounds => unreachable,
        };

        return self.postReadAction(d_idx);
    }

    fn postReadAction(self: *const TcpLifecycle, d_idx: usize) LifecycleAction {
        var action = LifecycleAction{ .register_dest_write = true };
        if (self.queues[d_idx].shouldThrottleReader()) {
            action.unregister_source_read = true;
        }
        return action;
    }

    pub fn onSourceEof(self: *TcpLifecycle, dir: Direction, now_ms: i64) LifecycleAction {
        const d_idx = @backingInt(dir);
        var action = LifecycleAction{ .unregister_source_read = true };

        if (self.stream_state[d_idx] != .streaming) return action;

        if (self.queues[d_idx].isEmpty()) {
            self.stream_state[d_idx] = .half_closed;
            action.shutdown_dest_write = true;
            action.unregister_dest_write = true;

            const opp_idx = @backingInt(dir.opposite());
            if (self.stream_state[opp_idx] == .half_closed) {
                self.session_status = .terminated;
                action.session_terminated = true;
            }
        } else {
            self.stream_state[d_idx] = .draining;
            self.drain_deadline_ms[d_idx] = now_ms + self.default_drain_timeout_ms;
            action.register_dest_write = true;
        }

        return action;
    }

    pub fn onDestWrite(self: *TcpLifecycle, dir: Direction, bytes_written: usize) !WriteResult {
        const d_idx = @backingInt(dir);
        const consumed_handle = try self.queues[d_idx].consume(bytes_written);

        var action = LifecycleAction{};

        if (self.queues[d_idx].canResumeReader() and self.stream_state[d_idx] == .streaming) {
            action.resume_source_read = true;
        }

        if (self.queues[d_idx].isEmpty()) {
            action.unregister_dest_write = true;

            if (self.stream_state[d_idx] == .draining) {
                self.stream_state[d_idx] = .half_closed;
                self.drain_deadline_ms[d_idx] = null;
                action.shutdown_dest_write = true;

                const opp_idx = @backingInt(dir.opposite());
                if (self.stream_state[opp_idx] == .half_closed) {
                    self.session_status = .terminated;
                    action.session_terminated = true;
                }
            }
        } else {
            action.register_dest_write = true;
        }

        return .{
            .consumed_handle = consumed_handle,
            .action = action,
        };
    }

    pub fn abort(self: *TcpLifecycle, pool: *BufferPool) buffer_pool.BufferPoolError!void {
        var first_err: ?buffer_pool.BufferPoolError = null;
        self.queues[0].dropAll(pool) catch |err| {
            if (first_err == null) first_err = err;
        };
        self.queues[1].dropAll(pool) catch |err| {
            if (first_err == null) first_err = err;
        };
        self.stream_state[0] = .half_closed;
        self.stream_state[1] = .half_closed;
        self.drain_deadline_ms = .{ null, null };
        self.session_status = .aborted;
        if (first_err) |err| return err;
    }

    pub fn isTerminated(self: *const TcpLifecycle) bool {
        return self.session_status == .terminated or self.session_status == .aborted;
    }
};

test "TcpLifecycle client-first EOF allows full server response and symmetric close" {
    const allocator = std.testing.allocator;
    var pool = try BufferPool.init(allocator, 8);
    defer pool.deinit(allocator);

    var lc = TcpLifecycle.init(5000);

    const h0 = pool.acquire().?;
    @memcpy(pool.slice(h0)[0..5], "PING\n");
    _ = try lc.onDataRead(.client_to_target, h0, 5);

    const eof0 = lc.onSourceEof(.client_to_target, 1000);
    try std.testing.expect(eof0.unregister_source_read);
    try std.testing.expect(eof0.register_dest_write);
    try std.testing.expectEqual(StreamState.draining, lc.stream_state[0]);
    try std.testing.expect(!lc.canReadSource(.client_to_target));
    try std.testing.expect(lc.canReadSource(.target_to_client));

    const h1 = pool.acquire().?;
    @memcpy(pool.slice(h1)[0..6], "PONG\r\n");
    _ = try lc.onDataRead(.target_to_client, h1, 6);

    const wr0 = try lc.onDestWrite(.client_to_target, 5);
    try std.testing.expect(wr0.action.shutdown_dest_write);
    try pool.release(wr0.consumed_handle.?);
    try std.testing.expect(!lc.isTerminated());

    const wr1 = try lc.onDestWrite(.target_to_client, 6);
    try pool.release(wr1.consumed_handle.?);

    const eof1 = lc.onSourceEof(.target_to_client, 1050);
    try std.testing.expect(eof1.shutdown_dest_write);
    try std.testing.expect(eof1.session_terminated);
    try std.testing.expect(lc.isTerminated());
}

test "TcpLifecycle abort releases all queued buffers" {
    const allocator = std.testing.allocator;
    var pool = try BufferPool.init(allocator, 4);
    defer pool.deinit(allocator);

    var lc = TcpLifecycle.init(5000);
    const h0 = pool.acquire().?;
    _ = try lc.onDataRead(.client_to_target, h0, 16);
    const h1 = pool.acquire().?;
    _ = try lc.onDataRead(.target_to_client, h1, 32);

    try lc.abort(&pool);
    try std.testing.expect(lc.isTerminated());
    try std.testing.expectEqual(@as(u16, 4), pool.available());
}
