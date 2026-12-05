const std = @import("std");
const sys = @import("../platform/sys.zig");
const address = @import("../core/address.zig");
const worker_mod = @import("../runtime/worker.zig");

pub const Worker = worker_mod.Worker;
pub const WorkerConfig = worker_mod.WorkerConfig;
pub const SessionPhase = worker_mod.SessionPhase;

pub const L4TcpServer = struct {
    allocator: std.mem.Allocator,
    worker: Worker,
    target: address.Endpoint,

    pub fn init(
        allocator: std.mem.Allocator,
        listener_fd: sys.Fd,
        target: address.Endpoint,
        cfg: WorkerConfig,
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
