const std = @import("std");
const virm = @import("virm");
const sys = virm.sys;
const L4TcpServer = virm.L4TcpServer;
const Worker = virm.Worker;
const Router = virm.Router;
const net = @import("test_net.zig");

fn tinyCfg(pool_blocks: u32, wait_timeout_ms: i64) virm.WorkerConfig {
    return .{
        .budgets = .{
            .workers = 1,
            .pool_blocks = pool_blocks,
            .tcp_sessions = 16,
            .udp_associations = 4,
            .handshakes = 8,
            .security_slots = 8,
        },
        .buffer_wait_timeout_ms = wait_timeout_ms,
    };
}

test "Gate 1 & 2: Partial write and slow reader <= 64 KiB backpressure" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    const allocator = std.testing.allocator;
    const backend = try net.createLoopbackListener();
    defer sys.closeSocket(backend.fd);

    const proxy = try net.createLoopbackListener();
    defer sys.closeSocket(proxy.fd);

    const target_ep = virm.Endpoint{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = backend.port };
    var server = try L4TcpServer.init(allocator, proxy.fd, target_ep, tinyCfg(32, 5000));
    defer server.deinit();

    const client_fd = try net.connectLoopback(proxy.port);
    defer sys.closeSocket(client_fd);

    const peer_fd = try net.acceptNonBlockingRetry(&server, backend.fd);
    defer sys.closeSocket(peer_fd);

    const total_bytes: usize = 256 * 1024;
    const send_buf = try allocator.alloc(u8, total_bytes);
    defer allocator.free(send_buf);
    for (send_buf, 0..) |*b, i| b.* = @intCast((i * 131 + 17) & 0xFF);

    const recv_buf = try allocator.alloc(u8, total_bytes);
    defer allocator.free(recv_buf);

    var sent: usize = 0;
    var recvd: usize = 0;
    var throttled_observed = false;
    var iters: usize = 0;

    // Phase A: blast from client without reading on peer_fd until backpressure engages.
    while (sent < total_bytes and iters < 500) : (iters += 1) {
        const res = try sys.writeSocket(client_fd, send_buf[sent..]);
        switch (res) {
            .Ok => |n| sent += n,
            .WouldBlock => {},
            .BrokenPipe, .Reset => return error.BrokenPipe,
        }
        _ = try server.step(2);
        const active = server.worker.sessions.activeSlice();
        if (active.len == 1) {
            const s = server.worker.sessions.getSlotUnchecked(active[0]).value;
            try std.testing.expect(s.lifecycle.queues[0].total_pending_bytes <= 64 * 1024);
            if (!s.client_interest.read) throttled_observed = true;
        }
        if (throttled_observed) break;
    }

    // Phase B: drain peer_fd while finishing remaining writes.
    iters = 0;
    while (recvd < total_bytes and iters < 5000) : (iters += 1) {
        if (sent < total_bytes) {
            const wres = try sys.writeSocket(client_fd, send_buf[sent..]);
            if (wres == .Ok) sent += wres.Ok;
        }
        _ = try server.step(2);
        const rres = try sys.readSocket(peer_fd, recv_buf[recvd..]);
        if (rres == .Ok) recvd += rres.Ok;
        const active = server.worker.sessions.activeSlice();
        if (active.len == 1) {
            const s = server.worker.sessions.getSlotUnchecked(active[0]).value;
            try std.testing.expect(s.lifecycle.queues[0].total_pending_bytes <= 64 * 1024);
        }
    }

    try std.testing.expectEqual(total_bytes, sent);
    try std.testing.expectEqual(total_bytes, recvd);
    try std.testing.expectEqualSlices(u8, send_buf, recv_buf);
}

test "Gate 3: Symmetric TCP half-close (client-first and server-first EOF)" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    const allocator = std.testing.allocator;
    const backend = try net.createLoopbackListener();
    defer sys.closeSocket(backend.fd);

    const proxy = try net.createLoopbackListener();
    defer sys.closeSocket(proxy.fd);

    const target_ep = virm.Endpoint{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = backend.port };
    var server = try L4TcpServer.init(allocator, proxy.fd, target_ep, tinyCfg(16, 5000));
    defer server.deinit();

    // Case A: client-first EOF
    {
        const client_fd = try net.connectLoopback(proxy.port);
        defer sys.closeSocket(client_fd);
        const peer_fd = try net.acceptNonBlockingRetry(&server, backend.fd);
        defer sys.closeSocket(peer_fd);

        try net.writeAll(client_fd, &server, "CLIENT_REQ");
        sys.shutdownWrite(client_fd);

        var buf: [64]u8 = undefined;
        const n = try net.readUntilEof(peer_fd, &server, &buf);
        try std.testing.expectEqualStrings("CLIENT_REQ", buf[0..n]);

        try net.writeAll(peer_fd, &server, "SERVER_RESP");
        sys.shutdownWrite(peer_fd);

        const m = try net.readUntilEof(client_fd, &server, &buf);
        try std.testing.expectEqualStrings("SERVER_RESP", buf[0..m]);

        try net.stepUntilZeroSessions(&server, 500);
    }

    // Case B: server-first EOF
    {
        const client_fd = try net.connectLoopback(proxy.port);
        defer sys.closeSocket(client_fd);
        const peer_fd = try net.acceptNonBlockingRetry(&server, backend.fd);
        defer sys.closeSocket(peer_fd);

        try net.writeAll(peer_fd, &server, "SERVER_BANNER");
        sys.shutdownWrite(peer_fd);

        var buf: [64]u8 = undefined;
        const m = try net.readUntilEof(client_fd, &server, &buf);
        try std.testing.expectEqualStrings("SERVER_BANNER", buf[0..m]);

        try net.writeAll(client_fd, &server, "CLIENT_BYE");
        sys.shutdownWrite(client_fd);

        const n = try net.readUntilEof(peer_fd, &server, &buf);
        try std.testing.expectEqualStrings("CLIENT_BYE", buf[0..n]);

        try net.stepUntilZeroSessions(&server, 500);
    }
}

test "Gate 4: Pool exhaustion WaitQueue wakeup and buffer_wait_timeout" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    const allocator = std.testing.allocator;
    const backend = try net.createLoopbackListener();
    defer sys.closeSocket(backend.fd);

    const proxy = try net.createLoopbackListener();
    defer sys.closeSocket(proxy.fd);

    const target_ep = virm.Endpoint{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = backend.port };

    // Part 1: WaitQueue wakes Session 2 when Session 1 releases pool blocks.
    {
        var server = try L4TcpServer.init(allocator, proxy.fd, target_ep, tinyCfg(2, 5000));
        defer server.deinit();

        const c1 = try net.connectLoopback(proxy.port);
        defer sys.closeSocket(c1);
        const p1 = try net.acceptNonBlockingRetry(&server, backend.fd);
        defer sys.closeSocket(p1);

        // Hold both blocks in pool directly via Worker.pool to deterministically exhaust it.
        const b1 = server.worker.pool.acquire().?;
        const b2 = server.worker.pool.acquire().?;
        try std.testing.expect(server.worker.pool.isExhausted());

        try net.writeAll(c1, &server, "WAKE_UP");
        var i: usize = 0;
        while (i < 20) : (i += 1) _ = try server.step(2);
        try std.testing.expect(server.worker.wait_queue.count() >= 1);

        // Release pool blocks; WaitQueue must wake c1 and deliver "WAKE_UP".
        try server.worker.pool.release(b1);
        try server.worker.pool.release(b2);

        var out: [16]u8 = undefined;
        try net.readExact(p1, &server, out[0..7]);
        try std.testing.expectEqualStrings("WAKE_UP", out[0..7]);
    }

    // Part 2: buffer_wait_timeout closes stalled session when pool stays exhausted.
    {
        var server = try L4TcpServer.init(allocator, proxy.fd, target_ep, tinyCfg(1, 50));
        defer server.deinit();

        const c1 = try net.connectLoopback(proxy.port);
        defer sys.closeSocket(c1);
        const p1 = try net.acceptNonBlockingRetry(&server, backend.fd);
        defer sys.closeSocket(p1);

        const held = server.worker.pool.acquire().?;
        defer server.worker.pool.release(held) catch {};

        try net.writeAll(c1, &server, "STALLED");
        try net.stepUntilZeroSessions(&server, 500);
        try net.expectEof(p1, &server);
    }
}

test "Gate 5: Worker-only safe cancellation and FD parity across churn" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    const allocator = std.testing.allocator;
    const backend = try net.createLoopbackListener();
    defer sys.closeSocket(backend.fd);

    const proxy = try net.createLoopbackListener();
    defer sys.closeSocket(proxy.fd);

    const target_ep = virm.Endpoint{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = backend.port };
    var server = try L4TcpServer.init(allocator, proxy.fd, target_ep, tinyCfg(8, 5000));
    defer server.deinit();

    var round: usize = 0;
    while (round < 20) : (round += 1) {
        const c = try net.connectLoopback(proxy.port);
        const p = try net.acceptNonBlockingRetry(&server, backend.fd);
        try net.writeAll(c, &server, "PING");
        var buf: [4]u8 = undefined;
        try net.readExact(p, &server, &buf);
        try std.testing.expectEqualStrings("PING", &buf);
        sys.closeSocket(c);
        sys.closeSocket(p);
        try net.stepUntilZeroSessions(&server, 200);
    }
}

test "Allocation failure safety on Worker.init and Router.setRules" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(allocator: std.mem.Allocator) !void {
            var w = try Worker.init(allocator, sys.invalid_fd, tinyCfg(4, 5000));
            defer w.deinit(allocator);

            var r = Router.init(allocator, .direct);
            defer r.deinit();
            try r.setRules(&.{
                .{ .action = .block, .exact_domain = "blocked.example" },
                .{ .action = .direct, .domain_suffix = "example.org" },
            });
        }
    }.run, .{});
}
