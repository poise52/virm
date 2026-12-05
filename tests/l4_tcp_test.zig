const std = @import("std");
const virm = @import("virm");
const sys = virm.sys;
const L4TcpServer = virm.L4TcpServer;
const net = @import("test_net.zig");

fn l4Cfg() virm.WorkerConfig {
    return .{
        .budgets = .{
            .workers = 1,
            .pool_blocks = 16,
            .tcp_sessions = 16,
            .udp_associations = 4,
            .handshakes = 8,
            .security_slots = 8,
        },
    };
}

test "L4 TCP relay bidirectional transfer and concurrent sessions" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    const allocator = std.testing.allocator;
    const backend = try net.createLoopbackListener();
    defer sys.closeSocket(backend.fd);

    const proxy = try net.createLoopbackListener();
    defer sys.closeSocket(proxy.fd);

    const target_ep = virm.Endpoint{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = backend.port };
    var server = try L4TcpServer.init(allocator, proxy.fd, target_ep, l4Cfg());
    defer server.deinit();

    var clients: [3]sys.Fd = undefined;
    var peers: [3]sys.Fd = undefined;
    for (0..3) |i| {
        clients[i] = try net.connectLoopback(proxy.port);
        peers[i] = try net.acceptNonBlockingRetry(&server, backend.fd);
    }
    try std.testing.expectEqual(@as(u32, 3), server.activeSessions());

    for (0..3) |i| {
        const out_msg = [5]u8{ 'L', '4', '_', @intCast('0' + i), '!' };
        try net.writeAll(clients[i], &server, &out_msg);
        var buf: [5]u8 = undefined;
        try net.readExact(peers[i], &server, &buf);
        try std.testing.expectEqualSlices(u8, &out_msg, &buf);

        const in_msg = [5]u8{ 'O', 'K', '_', @intCast('0' + i), '!' };
        try net.writeAll(peers[i], &server, &in_msg);
        try net.readExact(clients[i], &server, &buf);
        try std.testing.expectEqualSlices(u8, &in_msg, &buf);

        sys.closeSocket(clients[i]);
        sys.closeSocket(peers[i]);
    }

    try net.stepUntilZeroSessions(&server, 200);
}

test "L4 TCP relay target refusal closes client cleanly" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    const allocator = std.testing.allocator;
    const unused_port = try net.createUnusedLoopbackPort();

    const proxy = try net.createLoopbackListener();
    defer sys.closeSocket(proxy.fd);

    const target_ep = virm.Endpoint{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = unused_port };
    var server = try L4TcpServer.init(allocator, proxy.fd, target_ep, l4Cfg());
    defer server.deinit();

    const c = try net.connectLoopback(proxy.port);
    defer sys.closeSocket(c);

    try net.expectEof(c, &server);
    try net.stepUntilZeroSessions(&server, 200);
}
