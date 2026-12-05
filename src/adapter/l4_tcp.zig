const std = @import("std");
const builtin = @import("builtin");
const sys = @import("../platform/sys.zig");
const address = @import("../core/address.zig");
const worker_mod = @import("../runtime/worker.zig");

pub const Worker = worker_mod.Worker;
pub const WorkerConfig = worker_mod.WorkerConfig;
pub const SessionPhase = worker_mod.SessionPhase;

/// Direct outbound socket options applied before connecting.
pub const DirectOptions = struct {
    routing_mark: ?u32 = null,
    bind_interface: ?[]const u8 = null,
};

pub fn applyDirectOptions(fd: sys.Fd, opts: DirectOptions) sys.PlatformError!void {
    if (opts.routing_mark) |mark| {
        try sys.setMark(fd, mark);
    }
    if (opts.bind_interface) |iface| {
        try sys.setBindToDevice(fd, iface);
    }
}

pub const SpliceResult = union(enum) {
    ok: usize,
    would_block: void,
    eof: void,
    closed: void,
};

/// Linux-only zero-copy splice(2) helper transferring up to `max_bytes` from `src_fd` to `dst_fd` via `pipe_fds`.
pub fn spliceRelayOnce(src_fd: sys.Fd, dst_fd: sys.Fd, pipe_fds: [2]sys.Fd, max_bytes: usize) SpliceResult {
    if (comptime builtin.os.tag != .linux) return .would_block;
    const linux_sys = sys.backend;
    const flags = linux_sys.SPLICE_F_MOVE | linux_sys.SPLICE_F_NONBLOCK;
    const in_res = linux_sys.splice(src_fd, null, pipe_fds[1], null, max_bytes, flags) catch return .closed;
    const n: usize = switch (in_res) {
        .Ok => |len| len,
        .WouldBlock => return .would_block,
        .Eof => return .eof,
        .Reset => return .closed,
    };
    var sent: usize = 0;
    while (sent < n) {
        const out_res = linux_sys.splice(pipe_fds[0], null, dst_fd, null, n - sent, flags) catch return .closed;
        switch (out_res) {
            .Ok => |w| sent += w,
            .WouldBlock => break,
            .Eof, .Reset => return .closed,
        }
    }
    return .{ .ok = sent };
}

pub const L4TcpServer = struct {
    allocator: std.mem.Allocator,
    worker: Worker,
    target: address.Endpoint,
    direct_opts: DirectOptions = .{},

    pub fn init(
        allocator: std.mem.Allocator,
        listener_fd: sys.Fd,
        target: address.Endpoint,
        cfg: WorkerConfig,
    ) !L4TcpServer {
        return initWithOptions(allocator, listener_fd, target, cfg, .{});
    }

    pub fn initWithOptions(
        allocator: std.mem.Allocator,
        listener_fd: sys.Fd,
        target: address.Endpoint,
        cfg: WorkerConfig,
        direct_opts: DirectOptions,
    ) !L4TcpServer {
        switch (target.addr) {
            .ipv4, .ipv6 => {},
            .domain => return error.UnsupportedAddressType,
        }
        const worker = try Worker.init(allocator, listener_fd, cfg);
        return .{
            .allocator = allocator,
            .worker = worker,
            .target = target,
            .direct_opts = direct_opts,
        };
    }

    pub fn deinit(self: *L4TcpServer) void {
        self.worker.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn step(self: *L4TcpServer, max_wait_ms: ?i64) !usize {
        return self.worker.stepWithHandler(max_wait_ms, self);
    }

    pub fn activeSessions(self: *const L4TcpServer) u32 {
        return self.worker.sessions.activeCount();
    }

    pub fn onAccept(
        self: *L4TcpServer,
        w: *Worker,
        client_fd: sys.Fd,
        _: sys.SockAddr,
        now_ms: i64,
    ) void {
        const target_info = endpointToSockAddr(self.target) orelse {
            sys.closeSocket(client_fd);
            return;
        };

        const target_fd = sys.createNonBlockingTcpSocket(target_info.family) catch {
            sys.closeSocket(client_fd);
            return;
        };
        applyDirectOptions(target_fd, self.direct_opts) catch {
            sys.closeSocket(target_fd);
            sys.closeSocket(client_fd);
            return;
        };
        sys.setTcpNoDelay(client_fd, true) catch {};
        sys.setTcpNoDelay(target_fd, true) catch {};

        const conn_res = sys.connectNonBlocking(target_fd, target_info.sa.asSockAddr(), target_info.sa.len) catch {
            sys.closeSocket(target_fd);
            sys.closeSocket(client_fd);
            return;
        };

        const phase: SessionPhase = if (conn_res == .Connected) .relay else .connecting;
        _ = w.acceptSession(client_fd, target_fd, phase, now_ms) catch {
            sys.closeSocket(target_fd);
            sys.closeSocket(client_fd);
            return;
        };
    }
};

pub fn endpointToSockAddr(ep: address.Endpoint) ?struct { family: sys.AddressFamily, sa: sys.SockAddr } {
    return switch (ep.addr) {
        .ipv4 => |ip| .{ .family = .ipv4, .sa = sys.SockAddr.fromIp4(ip, ep.port) },
        .ipv6 => |ip| .{ .family = .ipv6, .sa = sys.SockAddr.fromIp6(ip, ep.port, 0) },
        .domain => null,
    };
}
