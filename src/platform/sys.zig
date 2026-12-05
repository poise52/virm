const std = @import("std");
const builtin = @import("builtin");

pub const backend = switch (builtin.os.tag) {
    .macos => @import("darwin.zig"),
    .linux => @import("linux.zig"),
    else => @compileError("unsupported OS: expected macos or linux"),
};

pub const Fd = backend.fd_t;
pub const invalid_fd: Fd = backend.invalid_fd;
pub const socklen_t = backend.socklen_t;
pub const raw_sockaddr = backend.sockaddr;
pub const PlatformError = backend.PlatformError;
pub const AddressFamily = backend.AddressFamily;
pub const ConnectResult = backend.ConnectResult;
pub const ReadResult = backend.ReadResult;
pub const WriteResult = backend.WriteResult;
pub const WakeupFd = backend.WakeupFd;

/// Generic socket address storage supporting IPv4, IPv6, and Unix domain sockets.
pub const SockAddr = struct {
    storage: backend.sockaddr_storage = std.mem.zeroes(backend.sockaddr_storage),
    len: socklen_t = 0,

    pub fn fromIp4(bytes: [4]u8, port: u16) SockAddr {
        var sa: SockAddr = .{ .len = @sizeOf(backend.sockaddr_in) };
        const in: *backend.sockaddr_in = @ptrCast(@alignCast(&sa.storage));
        in.* = .{
            .port = std.mem.nativeToBig(u16, port),
            .addr = @bitCast(bytes),
        };
        return sa;
    }

    pub fn fromIp6(bytes: [16]u8, port: u16, scope_id: u32) SockAddr {
        var sa: SockAddr = .{ .len = @sizeOf(backend.sockaddr_in6) };
        const in6: *backend.sockaddr_in6 = @ptrCast(@alignCast(&sa.storage));
        in6.* = .{
            .port = std.mem.nativeToBig(u16, port),
            .flowinfo = 0,
            .addr = bytes,
            .scope_id = scope_id,
        };
        return sa;
    }

    pub fn fromUnix(path: []const u8) PlatformError!SockAddr {
        const max_path = @typeInfo(@FieldType(backend.sockaddr_un, "path")).array.len;
        if (path.len == 0 or path.len >= max_path) return PlatformError.InvalidAddress;
        var sa: SockAddr = .{};
        const un: *backend.sockaddr_un = @ptrCast(@alignCast(&sa.storage));
        un.family = @intCast(backend.AF_UNIX);
        @memset(&un.path, 0);
        @memcpy(un.path[0..path.len], path);
        if (@hasField(backend.sockaddr_un, "len")) {
            const total: usize = @offsetOf(backend.sockaddr_un, "path") + path.len + 1;
            un.len = @intCast(total);
            sa.len = @intCast(total);
        } else {
            sa.len = @intCast(@offsetOf(backend.sockaddr_un, "path") + path.len + 1);
        }
        return sa;
    }

    pub fn asSockAddr(self: *const SockAddr) *const raw_sockaddr {
        return @ptrCast(&self.storage);
    }

    pub fn asMutSockAddr(self: *SockAddr) *raw_sockaddr {
        return @ptrCast(&self.storage);
    }

    pub fn family(self: *const SockAddr) u16 {
        return @intCast(self.storage.family);
    }

    pub fn getPort(self: *const SockAddr) ?u16 {
        if (self.storage.family == @as(@TypeOf(self.storage.family), @intCast(backend.AF_INET))) {
            const in: *const backend.sockaddr_in = @ptrCast(@alignCast(&self.storage));
            return std.mem.bigToNative(u16, in.port);
        }
        if (self.storage.family == @as(@TypeOf(self.storage.family), @intCast(backend.AF_INET6))) {
            const in6: *const backend.sockaddr_in6 = @ptrCast(@alignCast(&self.storage));
            return std.mem.bigToNative(u16, in6.port);
        }
        return null;
    }

    pub fn getIp4(self: *const SockAddr) ?[4]u8 {
        if (self.storage.family != @as(@TypeOf(self.storage.family), @intCast(backend.AF_INET))) return null;
        const in: *const backend.sockaddr_in = @ptrCast(@alignCast(&self.storage));
        return @bitCast(in.addr);
    }

    pub fn getIp6(self: *const SockAddr) ?[16]u8 {
        if (self.storage.family != @as(@TypeOf(self.storage.family), @intCast(backend.AF_INET6))) return null;
        const in6: *const backend.sockaddr_in6 = @ptrCast(@alignCast(&self.storage));
        return in6.addr;
    }
};

pub const AcceptResult = union(enum) {
    Ok: struct {
        fd: Fd,
        addr: SockAddr,
    },
    WouldBlock: void,
    Aborted: void,
};

pub const RecvFromResult = union(enum) {
    Ok: struct {
        len: usize,
        addr: SockAddr,
    },
    WouldBlock: void,
    Truncated: void,
};

pub fn monotonicMs() i64 {
    return backend.getMonotonicMs();
}

pub fn realtimeSec() i64 {
    return backend.getRealtimeSec();
}

pub fn sleepMs(ms: u32) void {
    backend.sleepMs(ms);
}

pub fn createNonBlockingTcpSocket(family: AddressFamily) PlatformError!Fd {
    return backend.createNonBlockingTcpSocketFamily(family);
}

pub fn createNonBlockingUdpSocket(family: AddressFamily) PlatformError!Fd {
    return backend.createNonBlockingUdpSocket(family);
}

pub fn createNonBlockingUnixSocket() PlatformError!Fd {
    return backend.createNonBlockingUnixSocket();
}

pub fn acceptNonBlocking(fd: Fd) PlatformError!AcceptResult {
    var addr: SockAddr = .{};
    const res = try backend.acceptNonBlockingRaw(fd, &addr.storage, &addr.len);
    return switch (res) {
        .Ok => |client_fd| .{ .Ok = .{ .fd = client_fd, .addr = addr } },
        .WouldBlock => .WouldBlock,
        .Aborted => .Aborted,
    };
}

pub fn connectNonBlocking(fd: Fd, addr: *const raw_sockaddr, len: socklen_t) PlatformError!ConnectResult {
    return backend.connectNonBlockingRaw(fd, addr, len);
}

pub fn bindSocket(fd: Fd, addr: *const raw_sockaddr, len: socklen_t) PlatformError!void {
    return backend.bindSocket(fd, addr, len);
}

pub fn listenSocket(fd: Fd, backlog: u31) PlatformError!void {
    return backend.listenSocket(fd, backlog);
}

pub fn setReuseAddress(fd: Fd) PlatformError!void {
    return backend.setReuseAddress(fd);
}

pub fn setReusePort(fd: Fd) PlatformError!void {
    return backend.setReusePort(fd);
}

pub fn setTcpNoDelay(fd: Fd, enabled: bool) PlatformError!void {
    return backend.setTcpNoDelay(fd, enabled);
}

pub fn setMark(fd: Fd, mark: u32) PlatformError!void {
    return backend.setMark(fd, mark);
}

pub fn setBindToDevice(fd: Fd, ifname: []const u8) PlatformError!void {
    return backend.setBindToDevice(fd, ifname);
}

pub fn readSocket(fd: Fd, buf: []u8) PlatformError!ReadResult {
    return backend.readSocket(fd, buf);
}

pub fn writeSocket(fd: Fd, data: []const u8) PlatformError!WriteResult {
    return backend.writeSocket(fd, data);
}

pub fn recvFrom(fd: Fd, buf: []u8) PlatformError!RecvFromResult {
    var addr: SockAddr = .{};
    const res = try backend.recvFromRaw(fd, buf, &addr.storage, &addr.len);
    return switch (res) {
        .Ok => |n| .{ .Ok = .{ .len = n, .addr = addr } },
        .WouldBlock => .WouldBlock,
        .Truncated => .Truncated,
    };
}

pub fn sendTo(fd: Fd, data: []const u8, addr: *const raw_sockaddr, len: socklen_t) PlatformError!WriteResult {
    return backend.sendTo(fd, data, addr, len);
}

pub fn shutdownWrite(fd: Fd) void {
    backend.shutdownSocket(fd, backend.SHUT_WR);
}

pub fn closeSocket(fd: Fd) void {
    backend.closeSocket(fd);
}

pub fn getSocketError(fd: Fd) PlatformError!bool {
    return backend.checkSocketConnected(fd);
}

pub fn getLocalAddr(fd: Fd) PlatformError!SockAddr {
    var addr: SockAddr = .{};
    try backend.getLocalAddrRaw(fd, &addr.storage, &addr.len);
    return addr;
}

test "sys SockAddr round-trip IPv4, IPv6, Unix" {
    const sa4 = SockAddr.fromIp4(.{ 127, 0, 0, 1 }, 1080);
    try std.testing.expectEqual(@as(?u16, 1080), sa4.getPort());
    try std.testing.expectEqual(@as(?[4]u8, .{ 127, 0, 0, 1 }), sa4.getIp4());
    try std.testing.expectEqual(@as(?[16]u8, null), sa4.getIp6());

    const ip6_bytes = [16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const sa6 = SockAddr.fromIp6(ip6_bytes, 8443, 0);
    try std.testing.expectEqual(@as(?u16, 8443), sa6.getPort());
    try std.testing.expectEqual(@as(?[16]u8, ip6_bytes), sa6.getIp6());
    try std.testing.expectEqual(@as(?[4]u8, null), sa6.getIp4());

    const sa_un = try SockAddr.fromUnix("/tmp/virm-test.sock");
    try std.testing.expectEqual(@as(u16, @intCast(backend.AF_UNIX)), sa_un.family());
    try std.testing.expectError(PlatformError.InvalidAddress, SockAddr.fromUnix(""));
}

test "sys WakeupFd notify and drain" {
    var w = try WakeupFd.init();
    defer w.deinit();

    try std.testing.expect(w.fd() != invalid_fd);
    try w.notify();
    w.drain();
}

test "sys UDP sendTo, recvFrom, and MSG_TRUNC detection" {
    const server = try createNonBlockingUdpSocket(.ipv4);
    defer closeSocket(server);
    try setReuseAddress(server);
    try setReusePort(server);

    const bind_addr = SockAddr.fromIp4(.{ 127, 0, 0, 1 }, 0);
    try bindSocket(server, bind_addr.asSockAddr(), bind_addr.len);
    const bound = try getLocalAddr(server);
    const port = bound.getPort().?;

    const client = try createNonBlockingUdpSocket(.ipv4);
    defer closeSocket(client);

    const dest = SockAddr.fromIp4(.{ 127, 0, 0, 1 }, port);
    const wres = try sendTo(client, "HELLO_UDP_PACKET", dest.asSockAddr(), dest.len);
    try std.testing.expectEqual(@as(usize, 16), wres.Ok);

    var small_buf: [4]u8 = undefined;
    var attempts: usize = 0;
    var got_trunc = false;
    while (attempts < 100) : (attempts += 1) {
        const r = try recvFrom(server, &small_buf);
        switch (r) {
            .Truncated => {
                got_trunc = true;
                break;
            },
            .WouldBlock => sleepMs(1),
            .Ok => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expect(got_trunc);

    const wres2 = try sendTo(client, "OK", dest.asSockAddr(), dest.len);
    try std.testing.expectEqual(@as(usize, 2), wres2.Ok);

    var buf: [32]u8 = undefined;
    var got_ok = false;
    attempts = 0;
    while (attempts < 100) : (attempts += 1) {
        const r = try recvFrom(server, &buf);
        switch (r) {
            .Ok => |info| {
                try std.testing.expectEqualStrings("OK", buf[0..info.len]);
                try std.testing.expect(info.addr.getPort() != null);
                got_ok = true;
                break;
            },
            .WouldBlock => sleepMs(1),
            .Truncated => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expect(got_ok);
}

test "sys TCP socket options and unsupported Linux opts on macOS" {
    const fd = try createNonBlockingTcpSocket(.ipv4);
    defer closeSocket(fd);
    try setReuseAddress(fd);
    try setReusePort(fd);
    try setTcpNoDelay(fd, true);

    if (builtin.os.tag == .macos) {
        try std.testing.expectError(PlatformError.Unsupported, setMark(fd, 0x1234));
        try std.testing.expectError(PlatformError.Unsupported, setBindToDevice(fd, "lo0"));
    }
    _ = monotonicMs();
}
