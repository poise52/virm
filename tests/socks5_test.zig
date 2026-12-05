const std = @import("std");
const virm = @import("virm");
const sys = virm.sys;
const Router = virm.Router;
const Socks5Server = virm.Socks5Server;
const net = @import("test_net.zig");

fn testCfg(handshake_timeout_ms: i64) virm.WorkerConfig {
    return .{
        .budgets = .{
            .workers = 1,
            .pool_blocks = 32,
            .tcp_sessions = 16,
            .udp_associations = 4,
            .handshakes = 16,
            .security_slots = 8,
        },
        .handshake_timeout_ms = handshake_timeout_ms,
    };
}

test "SOCKS5 CONNECT direct route bidirectional relay" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    const allocator = std.testing.allocator;
    const backend = try net.createLoopbackListener();
    defer sys.closeSocket(backend.fd);

    const proxy = try net.createLoopbackListener();
    defer sys.closeSocket(proxy.fd);

    const router = Router.initStatic(&.{}, .direct);
    var server = try Socks5Server.init(allocator, proxy.fd, router, testCfg(5000));
    defer server.deinit();

    const client_fd = try net.connectLoopback(proxy.port);
    defer sys.closeSocket(client_fd);

    const rep = try net.socks5Connect(client_fd, &server, .{ 127, 0, 0, 1 }, backend.port);
    try std.testing.expectEqual(@as(u8, 0x05), rep[0]);
    try std.testing.expectEqual(@as(u8, 0x00), rep[1]);

    const peer_fd = try net.acceptNonBlockingRetry(&server, backend.fd);
    defer sys.closeSocket(peer_fd);

    try net.writeAll(client_fd, &server, "HELLO_SOCKS5");
    var buf: [32]u8 = undefined;
    try net.readExact(peer_fd, &server, buf[0..12]);
    try std.testing.expectEqualStrings("HELLO_SOCKS5", buf[0..12]);

    try net.writeAll(peer_fd, &server, "WORLD_SOCKS5");
    try net.readExact(client_fd, &server, buf[0..12]);
    try std.testing.expectEqualStrings("WORLD_SOCKS5", buf[0..12]);
}

test "SOCKS5 CONNECT block route returns connection_not_allowed without target socket" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    const allocator = std.testing.allocator;
    const backend = try net.createLoopbackListener();
    defer sys.closeSocket(backend.fd);

    const proxy = try net.createLoopbackListener();
    defer sys.closeSocket(proxy.fd);

    const rules = [_]virm.Rule{
        .{ .action = .block, .ipv4_cidr = try virm.Ipv4Cidr.parse("127.0.0.1/32") },
    };
    const router = Router.initStatic(&rules, .direct);
    var server = try Socks5Server.init(allocator, proxy.fd, router, testCfg(5000));
    defer server.deinit();

    const client_fd = try net.connectLoopback(proxy.port);
    defer sys.closeSocket(client_fd);

    const rep = try net.socks5Connect(client_fd, &server, .{ 127, 0, 0, 1 }, backend.port);
    try std.testing.expectEqual(@as(u8, 0x05), rep[0]);
    try std.testing.expectEqual(@as(u8, 0x02), rep[1]); // connection_not_allowed

    try net.expectEof(client_fd, &server);
    try net.stepUntilZeroSessions(&server, 200);
    try std.testing.expectEqual(sys.AcceptResult.WouldBlock, try sys.acceptNonBlocking(backend.fd));
}

test "SOCKS5 CONNECT domain rejected with host_unreachable" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    const allocator = std.testing.allocator;
    const proxy = try net.createLoopbackListener();
    defer sys.closeSocket(proxy.fd);

    const router = Router.initStatic(&.{}, .direct);
    var server = try Socks5Server.init(allocator, proxy.fd, router, testCfg(5000));
    defer server.deinit();

    const client_fd = try net.connectLoopback(proxy.port);
    defer sys.closeSocket(client_fd);

    try net.writeAll(client_fd, &server, &.{ 0x05, 0x01, 0x00 });
    var method_rep: [2]u8 = undefined;
    try net.readExact(client_fd, &server, &method_rep);
    try std.testing.expectEqualSlices(u8, &.{ 0x05, 0x00 }, &method_rep);

    const domain = "example.com";
    var req: [4 + 1 + domain.len + 2]u8 = undefined;
    req[0] = 0x05;
    req[1] = 0x01;
    req[2] = 0x00;
    req[3] = 0x03;
    req[4] = domain.len;
    @memcpy(req[5 .. 5 + domain.len], domain);
    std.mem.writeInt(u16, req[5 + domain.len ..][0..2], 443, .big);
    try net.writeAll(client_fd, &server, &req);

    var rep: [10]u8 = undefined;
    try net.readExact(client_fd, &server, &rep);
    try std.testing.expectEqual(@as(u8, 0x04), rep[1]); // host_unreachable
    try net.stepUntilZeroSessions(&server, 200);
}

test "SOCKS5 auth negotiation, UDP ASSOCIATE, malformed input, and connect refusal" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    const allocator = std.testing.allocator;
    const proxy = try net.createLoopbackListener();
    defer sys.closeSocket(proxy.fd);

    const router = Router.initStatic(&.{}, .direct);
    var server = try Socks5Server.init(allocator, proxy.fd, router, testCfg(5000));
    defer server.deinit();

    // 1. No acceptable auth methods
    {
        const c = try net.connectLoopback(proxy.port);
        defer sys.closeSocket(c);
        try net.writeAll(c, &server, &.{ 0x05, 0x01, 0x02 });
        var rep: [2]u8 = undefined;
        try net.readExact(c, &server, &rep);
        try std.testing.expectEqualSlices(u8, &.{ 0x05, 0xFF }, &rep);
        try net.stepUntilZeroSessions(&server, 200);
    }

    // 2. UDP ASSOCIATE rejected with command_not_supported (0x07)
    {
        const c = try net.connectLoopback(proxy.port);
        defer sys.closeSocket(c);
        try net.writeAll(c, &server, &.{ 0x05, 0x01, 0x00 });
        var mrep: [2]u8 = undefined;
        try net.readExact(c, &server, &mrep);
        try net.writeAll(c, &server, &.{ 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0 });
        var rep: [10]u8 = undefined;
        try net.readExact(c, &server, &rep);
        try std.testing.expectEqual(@as(u8, 0x07), rep[1]);
        try net.stepUntilZeroSessions(&server, 200);
    }

    // 3. Malformed reserved byte -> general_failure (0x01)
    {
        const c = try net.connectLoopback(proxy.port);
        defer sys.closeSocket(c);
        try net.writeAll(c, &server, &.{ 0x05, 0x01, 0x00 });
        var mrep: [2]u8 = undefined;
        try net.readExact(c, &server, &mrep);
        try net.writeAll(c, &server, &.{ 0x05, 0x01, 0xFF, 0x01, 127, 0, 0, 1, 0, 80 });
        var rep: [10]u8 = undefined;
        try net.readExact(c, &server, &rep);
        try std.testing.expectEqual(@as(u8, 0x01), rep[1]);
        try net.stepUntilZeroSessions(&server, 200);
    }

    // 4. Connect refusal to unused port -> connection_refused (0x05)
    {
        const unused_port = try net.createUnusedLoopbackPort();
        const c = try net.connectLoopback(proxy.port);
        defer sys.closeSocket(c);
        const rep = try net.socks5Connect(c, &server, .{ 127, 0, 0, 1 }, unused_port);
        try std.testing.expectEqual(@as(u8, 0x05), rep[1]);
        try net.stepUntilZeroSessions(&server, 200);
    }
}

test "SOCKS5 coalesced early payload and fragmented handshake" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    const allocator = std.testing.allocator;
    const backend = try net.createLoopbackListener();
    defer sys.closeSocket(backend.fd);

    const proxy = try net.createLoopbackListener();
    defer sys.closeSocket(proxy.fd);

    const router = Router.initStatic(&.{}, .direct);
    var server = try Socks5Server.init(allocator, proxy.fd, router, testCfg(5000));
    defer server.deinit();

    // 1. Coalesced greeting + CONNECT + early payload
    {
        const c = try net.connectLoopback(proxy.port);
        defer sys.closeSocket(c);

        var msg: [3 + 10 + 5]u8 = undefined;
        @memcpy(msg[0..3], &[_]u8{ 0x05, 0x01, 0x00 });
        @memcpy(msg[3..11], &[_]u8{ 0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1 });
        std.mem.writeInt(u16, msg[11..13], backend.port, .big);
        @memcpy(msg[13..18], "EARLY");
        try net.writeAll(c, &server, &msg);

        var rep: [12]u8 = undefined;
        try net.readExact(c, &server, &rep);
        try std.testing.expectEqual(@as(u8, 0x00), rep[1]);
        try std.testing.expectEqual(@as(u8, 0x00), rep[3]);

        const p = try net.acceptNonBlockingRetry(&server, backend.fd);
        defer sys.closeSocket(p);

        var out: [5]u8 = undefined;
        try net.readExact(p, &server, &out);
        try std.testing.expectEqualStrings("EARLY", &out);
    }
    try net.stepUntilZeroSessions(&server, 200);

    // 2. Byte-by-byte fragmented handshake
    {
        const c = try net.connectLoopback(proxy.port);
        defer sys.closeSocket(c);

        const greeting = [_]u8{ 0x05, 0x01, 0x00 };
        for (greeting) |b| {
            try net.writeAll(c, &server, &.{b});
            _ = try server.step(2);
        }
        var mrep: [2]u8 = undefined;
        try net.readExact(c, &server, &mrep);
        try std.testing.expectEqualSlices(u8, &.{ 0x05, 0x00 }, &mrep);

        var req: [10]u8 = .{ 0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 0 };
        std.mem.writeInt(u16, req[8..10], backend.port, .big);
        for (req) |b| {
            try net.writeAll(c, &server, &.{b});
            _ = try server.step(2);
        }
        var rep: [10]u8 = undefined;
        try net.readExact(c, &server, &rep);
        try std.testing.expectEqual(@as(u8, 0x00), rep[1]);

        const p = try net.acceptNonBlockingRetry(&server, backend.fd);
        sys.closeSocket(p);
    }
    try net.stepUntilZeroSessions(&server, 200);
}

test "SOCKS5 handshake timeout and multiple concurrent sessions" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    const allocator = std.testing.allocator;
    const backend = try net.createLoopbackListener();
    defer sys.closeSocket(backend.fd);

    const proxy = try net.createLoopbackListener();
    defer sys.closeSocket(proxy.fd);

    const router = Router.initStatic(&.{}, .direct);
    var server = try Socks5Server.init(allocator, proxy.fd, router, testCfg(50));
    defer server.deinit();

    // Handshake timeout on idle client
    {
        const idle = try net.connectLoopback(proxy.port);
        defer sys.closeSocket(idle);
        try net.stepUntilZeroSessions(&server, 200);
    }

    // Multiple concurrent sessions
    var clients: [4]sys.Fd = undefined;
    var peers: [4]sys.Fd = undefined;
    for (0..4) |i| {
        clients[i] = try net.connectLoopback(proxy.port);
        const rep = try net.socks5Connect(clients[i], &server, .{ 127, 0, 0, 1 }, backend.port);
        try std.testing.expectEqual(@as(u8, 0x00), rep[1]);
        peers[i] = try net.acceptNonBlockingRetry(&server, backend.fd);
    }
    try std.testing.expectEqual(@as(u32, 4), server.activeSessions());

    for (0..4) |i| {
        var msg = [6]u8{ 'M', 'S', 'G', '_', @intCast('0' + i), '\n' };
        try net.writeAll(clients[i], &server, &msg);
        var buf: [6]u8 = undefined;
        try net.readExact(peers[i], &server, &buf);
        try std.testing.expectEqualSlices(u8, &msg, &buf);
        sys.closeSocket(clients[i]);
        sys.closeSocket(peers[i]);
    }
    try net.stepUntilZeroSessions(&server, 200);
}
