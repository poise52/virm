const std = @import("std");
const builtin = @import("builtin");
const virm = @import("virm");
const sys = virm.sys;

pub fn countOpenFds() usize {
    var count: usize = 0;
    var fd: i32 = 0;
    while (fd < 512) : (fd += 1) {
        if (builtin.os.tag == .macos) {
            if (std.c.fcntl(fd, std.c.F.GETFD) != -1) {
                count += 1;
            }
        } else {
            const rc = std.os.linux.fcntl(fd, std.os.linux.F.GETFD, 0);
            if (std.os.linux.errno(rc) == .SUCCESS) {
                count += 1;
            }
        }
    }
    return count;
}

pub fn createLoopbackListener() !struct { fd: sys.Fd, port: u16 } {
    const fd = try sys.createNonBlockingTcpSocket(.ipv4);
    errdefer sys.closeSocket(fd);
    try sys.setReuseAddress(fd);
    const sa = sys.SockAddr.fromIp4(.{ 127, 0, 0, 1 }, 0);
    try sys.bindSocket(fd, sa.asSockAddr(), sa.len);
    try sys.listenSocket(fd, 64);
    const bound = try sys.getLocalAddr(fd);
    const port = bound.getPort() orelse return error.InvalidPort;
    return .{ .fd = fd, .port = port };
}

pub fn createUnusedLoopbackPort() !u16 {
    const l = try createLoopbackListener();
    const port = l.port;
    sys.closeSocket(l.fd);
    return port;
}

pub fn connectLoopback(port: u16) !sys.Fd {
    const fd = try sys.createNonBlockingTcpSocket(.ipv4);
    errdefer sys.closeSocket(fd);
    try sys.setTcpNoDelay(fd, true);
    const sa = sys.SockAddr.fromIp4(.{ 127, 0, 0, 1 }, port);
    const res = try sys.connectNonBlocking(fd, sa.asSockAddr(), sa.len);
    if (res == .Connected) return fd;

    var i: usize = 0;
    while (i < 2000) : (i += 1) {
        if (sys.getSocketError(fd)) |ok| {
            if (ok) return fd;
            return error.ConnectionRefused;
        } else |_| {}
        sys.sleepMs(1);
    }
    return error.TimedOut;
}

pub fn acceptNonBlockingRetry(server: anytype, listener_fd: sys.Fd) !sys.Fd {
    var i: usize = 0;
    while (i < 500) : (i += 1) {
        _ = try server.step(2);
        const res = try sys.acceptNonBlocking(listener_fd);
        switch (res) {
            .Ok => |acc| {
                try sys.setTcpNoDelay(acc.fd, true);
                return acc.fd;
            },
            .WouldBlock, .Aborted => {},
        }
    }
    return error.AcceptTimeout;
}

pub fn writeAll(fd: sys.Fd, server: anytype, data: []const u8) !void {
    var offset: usize = 0;
    var stalls: usize = 0;
    while (offset < data.len) {
        _ = try server.step(2);
        const res = try sys.writeSocket(fd, data[offset..]);
        switch (res) {
            .Ok => |n| {
                if (n == 0) return error.UnexpectedEof;
                offset += n;
                stalls = 0;
            },
            .WouldBlock => {
                stalls += 1;
                if (stalls > 2000) return error.WriteTimeout;
            },
            .BrokenPipe, .Reset => return error.BrokenPipe,
        }
    }
}

pub fn readExact(fd: sys.Fd, server: anytype, buf: []u8) !void {
    var offset: usize = 0;
    var stalls: usize = 0;
    while (offset < buf.len) {
        _ = try server.step(2);
        const res = try sys.readSocket(fd, buf[offset..]);
        switch (res) {
            .Ok => |n| {
                if (n == 0) return error.UnexpectedEof;
                offset += n;
                stalls = 0;
            },
            .Eof => return error.UnexpectedEof,
            .WouldBlock => {
                stalls += 1;
                if (stalls > 2000) return error.ReadTimeout;
            },
            .Reset => return error.ConnectionReset,
        }
    }
}

pub fn readUntilEof(fd: sys.Fd, server: anytype, out: []u8) !usize {
    var offset: usize = 0;
    var stalls: usize = 0;
    while (offset < out.len) {
        _ = try server.step(2);
        const res = try sys.readSocket(fd, out[offset..]);
        switch (res) {
            .Ok => |n| {
                if (n == 0) return offset;
                offset += n;
                stalls = 0;
            },
            .Eof => return offset,
            .WouldBlock => {
                stalls += 1;
                if (stalls > 2000) return error.ReadTimeout;
            },
            .Reset => return error.ConnectionReset,
        }
    }
    return offset;
}

pub fn expectEof(fd: sys.Fd, server: anytype) !void {
    var tmp: [1]u8 = undefined;
    var stalls: usize = 0;
    while (stalls < 1000) : (stalls += 1) {
        _ = try server.step(2);
        const res = try sys.readSocket(fd, &tmp);
        switch (res) {
            .Ok => |n| {
                if (n == 0) return;
                return error.ExpectedEofGotData;
            },
            .Eof => return,
            .WouldBlock => {},
            .Reset => return,
        }
    }
    return error.EofTimeout;
}

pub fn stepUntilZeroSessions(server: anytype, max_iters: usize) !void {
    var i: usize = 0;
    while (i < max_iters) : (i += 1) {
        if (server.activeSessions() == 0) return;
        _ = try server.step(2);
    }
    if (server.activeSessions() != 0) return error.SessionsStillActive;
}

pub fn socks5Connect(client_fd: sys.Fd, server: anytype, ip: [4]u8, port: u16) ![10]u8 {
    try writeAll(client_fd, server, &.{ 0x05, 0x01, 0x00 });
    var method_rep: [2]u8 = undefined;
    try readExact(client_fd, server, &method_rep);
    try std.testing.expectEqualSlices(u8, &.{ 0x05, 0x00 }, &method_rep);

    var req: [10]u8 = .{ 0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], 0, 0 };
    std.mem.writeInt(u16, req[8..10], port, .big);
    try writeAll(client_fd, server, &req);

    var rep: [10]u8 = undefined;
    try readExact(client_fd, server, &rep);
    return rep;
}
