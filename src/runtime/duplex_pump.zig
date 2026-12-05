const std = @import("std");
const buffer_pool = @import("buffer_pool.zig");
const tcp_lifecycle = @import("tcp_lifecycle.zig");

const BufferPool = buffer_pool.BufferPool;
const TcpLifecycle = tcp_lifecycle.TcpLifecycle;
const Direction = tcp_lifecycle.Direction;

pub const ReplyFlushOutcome = enum {
    done,
    would_block,
    closed,
};

pub const PumpOutcome = struct {
    unregister_source_read: bool = false,
    resume_source_read: bool = false,
    want_dest_write: bool = false,
    unregister_dest_write: bool = false,
    pool_exhausted: bool = false,
    aborted: bool = false,
    terminated: bool = false,
    drain_deadline_ms: ?i64 = null,
    bytes_read: usize = 0,
    bytes_written: usize = 0,
};

/// Attempts a write-first flush of `buf[offset.*..]` before registering WRITE interest.
pub fn flushReply(comptime Sys: type, fd: Sys.Fd, buf: []const u8, offset: *usize) ReplyFlushOutcome {
    while (offset.* < buf.len) {
        const res = Sys.writeSocket(fd, buf[offset.*..]) catch return .closed;
        switch (res) {
            .Ok => |n| {
                if (n == 0) return .closed;
                offset.* += n;
            },
            .WouldBlock => return .would_block,
            .BrokenPipe, .Reset => return .closed,
        }
    }
    return .done;
}

/// Reads available data from `source_fd` using tail-slot coalescing when possible,
/// then immediately attempts a write-first flush to `dest_fd`.
pub fn pumpRead(
    comptime Sys: type,
    source_fd: Sys.Fd,
    dest_fd: Sys.Fd,
    dir: Direction,
    lifecycle: *TcpLifecycle,
    pool: *BufferPool,
    eof_hint: bool,
    now_ms: i64,
) PumpOutcome {
    var out = PumpOutcome{};
    if (!lifecycle.canReadSource(dir)) return out;

    const d_idx = @backingInt(dir);
    if (lifecycle.queues[d_idx].tailWritable(pool)) |tail_buf| {
        const read_res = Sys.readSocket(source_fd, tail_buf) catch {
            lifecycle.abort(pool) catch {};
            out.aborted = true;
            return out;
        };
        switch (read_res) {
            .Ok => |n| {
                if (n == 0) {
                    return finishEof(Sys, dest_fd, dir, lifecycle, now_ms);
                }
                const read_act = lifecycle.onTailReadCommitted(dir, n) catch {
                    lifecycle.abort(pool) catch {};
                    out.aborted = true;
                    return out;
                };
                out.unregister_source_read = read_act.unregister_source_read;
                out.bytes_read = n;
                // Do not treat eof_hint as EOF on .Ok: kernel receive buffer may still hold bytes.
                return mergeWrite(out, pumpWrite(Sys, dest_fd, dir, lifecycle, pool));
            },
            .Eof => return finishEof(Sys, dest_fd, dir, lifecycle, now_ms),
            .WouldBlock => {
                if (eof_hint) return finishEof(Sys, dest_fd, dir, lifecycle, now_ms);
                return out;
            },
            .Reset => {
                lifecycle.abort(pool) catch {};
                out.aborted = true;
                return out;
            },
        }
    }

    const handle = pool.acquire() orelse {
        out.pool_exhausted = true;
        out.unregister_source_read = true;
        return out;
    };

    const read_res = Sys.readSocket(source_fd, pool.slice(handle)) catch {
        pool.release(handle) catch {};
        lifecycle.abort(pool) catch {};
        out.aborted = true;
        return out;
    };

    switch (read_res) {
        .Ok => |n| {
            if (n == 0) {
                pool.release(handle) catch {};
                return finishEof(Sys, dest_fd, dir, lifecycle, now_ms);
            }
            const read_act = lifecycle.onDataRead(dir, handle, n) catch {
                pool.release(handle) catch {};
                lifecycle.abort(pool) catch {};
                out.aborted = true;
                return out;
            };
            out.unregister_source_read = read_act.unregister_source_read;
            out.bytes_read = n;
            return mergeWrite(out, pumpWrite(Sys, dest_fd, dir, lifecycle, pool));
        },
        .Eof => {
            pool.release(handle) catch {};
            return finishEof(Sys, dest_fd, dir, lifecycle, now_ms);
        },
        .WouldBlock => {
            pool.release(handle) catch {};
            if (eof_hint) return finishEof(Sys, dest_fd, dir, lifecycle, now_ms);
            return out;
        },
        .Reset => {
            pool.release(handle) catch {};
            lifecycle.abort(pool) catch {};
            out.aborted = true;
            return out;
        },
    }
}

pub fn pumpWrite(
    comptime Sys: type,
    dest_fd: Sys.Fd,
    dir: Direction,
    lifecycle: *TcpLifecycle,
    pool: *BufferPool,
) PumpOutcome {
    var out = PumpOutcome{};
    const d_idx = @backingInt(dir);

    while (lifecycle.queues[d_idx].peek(pool)) |slice| {
        const write_res = Sys.writeSocket(dest_fd, slice) catch {
            lifecycle.abort(pool) catch {};
            out.aborted = true;
            return out;
        };

        switch (write_res) {
            .Ok => |written| {
                if (written == 0) {
                    lifecycle.abort(pool) catch {};
                    out.aborted = true;
                    return out;
                }
                out.bytes_written += written;
                const wr = lifecycle.onDestWrite(dir, written) catch {
                    lifecycle.abort(pool) catch {};
                    out.aborted = true;
                    return out;
                };
                if (wr.consumed_handle) |h| {
                    pool.release(h) catch {};
                }
                if (wr.action.resume_source_read) out.resume_source_read = true;
                if (wr.action.unregister_dest_write) out.unregister_dest_write = true;
                if (wr.action.shutdown_dest_write) Sys.shutdownWrite(dest_fd);
                if (wr.action.session_terminated) out.terminated = true;
            },
            .WouldBlock => {
                out.want_dest_write = true;
                out.unregister_dest_write = false;
                return out;
            },
            .BrokenPipe, .Reset => {
                lifecycle.abort(pool) catch {};
                out.aborted = true;
                return out;
            },
        }
    }

    return out;
}

fn finishEof(
    comptime Sys: type,
    dest_fd: Sys.Fd,
    dir: Direction,
    lifecycle: *TcpLifecycle,
    now_ms: i64,
) PumpOutcome {
    const act = lifecycle.onSourceEof(dir, now_ms);
    if (act.shutdown_dest_write) {
        Sys.shutdownWrite(dest_fd);
    }
    const d_idx = @backingInt(dir);
    return .{
        .unregister_source_read = act.unregister_source_read,
        .want_dest_write = act.register_dest_write,
        .unregister_dest_write = act.unregister_dest_write,
        .terminated = act.session_terminated,
        .drain_deadline_ms = lifecycle.drain_deadline_ms[d_idx],
    };
}

fn mergeWrite(read_out: PumpOutcome, write_out: PumpOutcome) PumpOutcome {
    if (write_out.aborted) return write_out;
    var merged = read_out;
    merged.resume_source_read = merged.resume_source_read or write_out.resume_source_read;
    merged.want_dest_write = write_out.want_dest_write;
    merged.unregister_dest_write = write_out.unregister_dest_write;
    merged.terminated = merged.terminated or write_out.terminated;
    merged.bytes_written = write_out.bytes_written;
    return merged;
}

test "duplex_pump write-first flush and WouldBlock fallback" {
    const allocator = std.testing.allocator;
    const MockSys = struct {
        pub const Fd = i32;
        pub const invalid_fd: Fd = -1;
        pub var read_chunks: [2][]const u8 = .{ "HELLO", "" };
        pub var read_idx: usize = 0;
        pub var block_next_write: bool = false;
        pub var written_bytes: usize = 0;
        pub var shutdown_called: bool = false;

        pub fn readSocket(_: Fd, buf: []u8) !@import("../platform/sys.zig").ReadResult {
            if (read_idx >= read_chunks.len) return .WouldBlock;
            const chunk = read_chunks[read_idx];
            read_idx += 1;
            if (chunk.len == 0) return .Eof;
            @memcpy(buf[0..chunk.len], chunk);
            return .{ .Ok = chunk.len };
        }

        pub fn writeSocket(_: Fd, data: []const u8) !@import("../platform/sys.zig").WriteResult {
            if (block_next_write) {
                block_next_write = false;
                return .WouldBlock;
            }
            written_bytes += data.len;
            return .{ .Ok = data.len };
        }

        pub fn shutdownWrite(_: Fd) void {
            shutdown_called = true;
        }
    };

    var pool = try BufferPool.init(allocator, 4);
    defer pool.deinit(allocator);
    var lc = TcpLifecycle.init(5000);

    // 1. Immediate write-first succeeds without needing WRITE registration.
    const r0 = pumpRead(MockSys, 10, 11, .client_to_target, &lc, &pool, false, 100);
    try std.testing.expect(!r0.want_dest_write);
    try std.testing.expectEqual(@as(usize, 5), MockSys.written_bytes);
    try std.testing.expectEqual(@as(u16, 4), pool.available());

    // 2. Write blocks -> queues data and requests WRITE interest.
    MockSys.read_chunks[0] = "WORLD";
    MockSys.read_idx = 0;
    MockSys.block_next_write = true;
    const r1 = pumpRead(MockSys, 10, 11, .client_to_target, &lc, &pool, false, 110);
    try std.testing.expect(r1.want_dest_write);
    try std.testing.expectEqual(@as(usize, 5), lc.queues[0].pendingBytes());

    // 3. Subsequent pumpWrite drains and releases buffer.
    const w0 = pumpWrite(MockSys, 11, .client_to_target, &lc, &pool);
    try std.testing.expect(w0.unregister_dest_write);
    try std.testing.expectEqual(@as(usize, 10), MockSys.written_bytes);
    try std.testing.expectEqual(@as(u16, 4), pool.available());

    // 4. EOF triggers shutdownWrite.
    const r2 = pumpRead(MockSys, 10, 11, .client_to_target, &lc, &pool, false, 120);
    try std.testing.expect(r2.unregister_source_read);
    try std.testing.expect(MockSys.shutdown_called);
}
