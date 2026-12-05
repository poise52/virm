const std = @import("std");
const virm = @import("virm");
const net = @import("test_net.zig");

const sys = virm.sys;
const SecurityPool = virm.SecurityPool;
const SecurityLayer = virm.SecurityLayer;
const reality = virm.security.reality;
const vision = virm.protocol.vision;
const VlessServer = virm.VlessServer;
const VlessOutboundConn = virm.VlessOutboundConn;
const Router = virm.Router;
const Endpoint = virm.Endpoint;
const Poller = virm.Poller;

fn makeKeypair(seed_byte: u8) std.crypto.dh.X25519.KeyPair {
    const seed: [32]u8 = @splat(seed_byte);
    return std.crypto.dh.X25519.KeyPair.generateDeterministic(seed);
}

fn runSecurityHandshakeLoopback(
    pool: *SecurityPool,
    client: SecurityLayer,
    server: SecurityLayer,
) !void {
    var client_done = false;
    var server_done = false;
    var iters: usize = 0;
    while ((!client_done or !server_done) and iters < 2000) : (iters += 1) {
        if (!client_done) {
            const step = try client.handshakeStep(pool);
            if (step == .complete) client_done = true;
        }
        if (!server_done) {
            const step = try server.handshakeStep(pool);
            if (step == .complete) server_done = true;
        }
        if (!client_done or !server_done) sys.sleepMs(1);
    }
    if (!client_done or !server_done) return error.HandshakeTimeout;
}

test "reality loopback: chrome and firefox templates with Ed25519 and ML-DSA-65" {
    const fd_before = net.countOpenFds();
    const alloc = std.testing.allocator;

    var pool = try SecurityPool.init(alloc, 8, 512 * 1024);
    defer pool.deinit();

    const server_kp = makeKeypair(0x41);
    const short_id: [8]u8 = .{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    const mldsa_seed: [32]u8 = @splat(0x73);
    const mldsa_kp = try reality.MLDSA65.KeyPair.generateDeterministic(mldsa_seed);

    const templates = [_]reality.BrowserFingerprint{ .chrome, .firefox };
    const use_mldsa = [_]bool{ false, true };

    for (templates) |fp| {
        for (use_mldsa) |with_pq| {
            const listener = try net.createLoopbackListener();
            defer sys.closeSocket(listener.fd);

            const client_fd = try net.connectLoopback(listener.port);
            defer sys.closeSocket(client_fd);

            var server_fd = sys.invalid_fd;
            var acc_i: usize = 0;
            while (acc_i < 500) : (acc_i += 1) {
                const res = try sys.acceptNonBlocking(listener.fd);
                switch (res) {
                    .Ok => |acc| {
                        try sys.setTcpNoDelay(acc.fd, true);
                        server_fd = acc.fd;
                        break;
                    },
                    .WouldBlock, .Aborted => sys.sleepMs(1),
                }
            }
            try std.testing.expect(server_fd != sys.invalid_fd);
            defer sys.closeSocket(server_fd);

            var server = try SecurityLayer.initRealityServer(&pool, .{
                .config = .{
                    .private_key = server_kp.secret_key,
                    .short_ids = &.{short_id},
                    .server_names = &.{"example.com"},
                    .mldsa65_keypair = if (with_pq) mldsa_kp else null,
                },
                .bio = .{ .fd = server_fd },
            });
            defer server.deinit(&pool);

            var client = try SecurityLayer.initRealityClient(&pool, .{
                .config = .{
                    .server_public_key = server_kp.public_key,
                    .short_id = short_id,
                    .server_name = "example.com",
                    .fingerprint = fp,
                    .mldsa65_public_key = if (with_pq) mldsa_kp.public_key else null,
                },
                .bio = .{ .fd = client_fd },
            });
            defer client.deinit(&pool);

            try runSecurityHandshakeLoopback(&pool, client, server);

            const msg = "reality-loopback-payload";
            var wr = try client.write(&pool, client_fd, msg);
            while (wr == .want_write or wr == .want_read) {
                sys.sleepMs(1);
                wr = try client.write(&pool, client_fd, msg);
            }
            try std.testing.expectEqual(msg.len, wr.written);

            var rx: [64]u8 = undefined;
            var rd = try server.read(&pool, server_fd, &rx);
            var tries: usize = 0;
            while ((rd == .want_read or rd == .want_write) and tries < 500) : (tries += 1) {
                sys.sleepMs(1);
                rd = try server.read(&pool, server_fd, &rx);
            }
            try std.testing.expectEqual(msg.len, rd.data);
            try std.testing.expectEqualSlices(u8, msg, rx[0..rd.data]);

            const reply = "reality-server-reply";
            var swr = try server.write(&pool, server_fd, reply);
            while (swr == .want_write or swr == .want_read) {
                sys.sleepMs(1);
                swr = try server.write(&pool, server_fd, reply);
            }
            var crx: [64]u8 = undefined;
            var crd = try client.read(&pool, client_fd, &crx);
            tries = 0;
            while ((crd == .want_read or crd == .want_write) and tries < 500) : (tries += 1) {
                sys.sleepMs(1);
                crd = try client.read(&pool, client_fd, &crx);
            }
            try std.testing.expectEqual(reply.len, crd.data);
            try std.testing.expectEqualSlices(u8, reply, crx[0..crd.data]);
        }
    }

    try std.testing.expectEqual(@as(u16, 0), pool.activeCount());
    try std.testing.expectEqual(fd_before, net.countOpenFds());
}

const MockDestCtx = struct {
    listener_fd: sys.Fd,
    expected_response: []const u8,
    received_bytes: usize = 0,
    stop: std.atomic.Value(bool) = .init(false),
};

fn mockDestWorker(ctx: *MockDestCtx) void {
    var accepted: sys.Fd = sys.invalid_fd;
    while (!ctx.stop.load(.acquire)) {
        const res = sys.acceptNonBlocking(ctx.listener_fd) catch break;
        switch (res) {
            .Ok => |acc| {
                accepted = acc.fd;
                break;
            },
            .WouldBlock, .Aborted => sys.sleepMs(1),
        }
    }
    if (accepted == sys.invalid_fd) return;
    defer sys.closeSocket(accepted);

    var buf: [4096]u8 = undefined;
    var replied = false;
    var idle: usize = 0;
    while (!ctx.stop.load(.acquire) and idle < 500) : (idle += 1) {
        const rr = sys.readSocket(accepted, &buf) catch break;
        switch (rr) {
            .Ok => |n| {
                if (n == 0) break;
                ctx.received_bytes += n;
                if (!replied) {
                    var off: usize = 0;
                    while (off < ctx.expected_response.len) {
                        const wr = sys.writeSocket(accepted, ctx.expected_response[off..]) catch break;
                        switch (wr) {
                            .Ok => |w| off += w,
                            .WouldBlock => sys.sleepMs(1),
                            .BrokenPipe, .Reset => break,
                        }
                    }
                    replied = true;
                }
            },
            .Eof, .Reset => break,
            .WouldBlock => sys.sleepMs(1),
        }
    }
}

test "reality fallback: bad short_id and active probe transparently piped to mock dest with open-FD parity" {
    const fd_before = net.countOpenFds();
    const alloc = std.testing.allocator;

    const dest_listener = try net.createLoopbackListener();
    defer sys.closeSocket(dest_listener.fd);
    const dest_resp = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndest";
    var dest_ctx = MockDestCtx{
        .listener_fd = dest_listener.fd,
        .expected_response = dest_resp,
    };
    const dest_thread = try std.Thread.spawn(.{}, mockDestWorker, .{&dest_ctx});

    const vless_listener = try net.createLoopbackListener();
    defer sys.closeSocket(vless_listener.fd);

    const server_kp = makeKeypair(0x52);
    const good_sid: [8]u8 = .{ 1, 2, 3, 4, 5, 6, 7, 8 };
    const uuid = try virm.protocol.vless.parseUuid("de305d54-75b4-431b-adb2-eb6b9e546014");

    var server = try VlessServer.init(alloc, vless_listener.fd, Router.initStatic(&.{}, .direct), .{
        .budgets = .{
            .workers = 1,
            .pool_blocks = 64,
            .tcp_sessions = 16,
            .udp_associations = 8,
            .handshakes = 16,
            .security_slots = 16,
        },
    }, .{
        .users = &.{uuid},
        .reality = .{
            .enabled = true,
            .private_key = server_kp.secret_key,
            .short_ids = &.{good_sid},
            .server_names = &.{"example.com"},
            .dest = .{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = dest_listener.port },
        },
    });

    // Send a plain HTTP probe (active probe / non-REALITY ClientHello).
    const probe_fd = try net.connectLoopback(vless_listener.port);
    const probe_req = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    try net.writeAll(probe_fd, &server, probe_req);

    var got: [128]u8 = undefined;
    try net.readExact(probe_fd, &server, got[0..dest_resp.len]);
    try std.testing.expectEqualSlices(u8, dest_resp, got[0..dest_resp.len]);
    try std.testing.expect(dest_ctx.received_bytes >= probe_req.len);

    sys.closeSocket(probe_fd);
    dest_ctx.stop.store(true, .release);
    dest_thread.join();

    var drain: usize = 0;
    while (server.activeSessions() > 0 and drain < 200) : (drain += 1) {
        _ = try server.step(2);
    }
    try std.testing.expectEqual(@as(u32, 0), server.activeSessions());
    try std.testing.expectEqual(@as(u16, 0), server.sec_pool.?.activeCount());

    // Also test bad short_id with a real REALITY ClientHello -> triggers fallback without handshake leak.
    const dest_listener2 = try net.createLoopbackListener();
    defer sys.closeSocket(dest_listener2.fd);
    var dest_ctx2 = MockDestCtx{
        .listener_fd = dest_listener2.fd,
        .expected_response = dest_resp,
    };
    const dest_thread2 = try std.Thread.spawn(.{}, mockDestWorker, .{&dest_ctx2});

    server.opts.reality.dest = .{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = dest_listener2.port };

    const bad_sid: [8]u8 = .{ 9, 9, 9, 9, 9, 9, 9, 9 };
    var cli_sess = reality.RealityClientSession.init(.{
        .server_public_key = server_kp.public_key,
        .short_id = bad_sid,
        .server_name = "example.com",
    });
    var ch_buf: [2048]u8 = undefined;
    const ch_step = try cli_sess.stepHandshake(@intCast(@max(0, sys.realtimeSec())), &ch_buf);
    const ch_len = ch_step.write_data;

    const bad_fd = try net.connectLoopback(vless_listener.port);
    try net.writeAll(bad_fd, &server, ch_buf[0..ch_len]);

    var got2: [128]u8 = undefined;
    try net.readExact(bad_fd, &server, got2[0..dest_resp.len]);
    try std.testing.expectEqualSlices(u8, dest_resp, got2[0..dest_resp.len]);
    try std.testing.expect(dest_ctx2.received_bytes >= ch_len);

    sys.closeSocket(bad_fd);
    dest_ctx2.stop.store(true, .release);
    dest_thread2.join();

    drain = 0;
    while (server.activeSessions() > 0 and drain < 200) : (drain += 1) {
        _ = try server.step(2);
    }
    try std.testing.expectEqual(@as(u32, 0), server.activeSessions());
    try std.testing.expectEqual(@as(u16, 0), server.sec_pool.?.activeCount());

    server.deinit();
    sys.closeSocket(vless_listener.fd);
    sys.closeSocket(dest_listener.fd);
    sys.closeSocket(dest_listener2.fd);
    try std.testing.expectEqual(fd_before, net.countOpenFds());
}

fn echoServerWorker(listener_fd: sys.Fd, stop: *std.atomic.Value(bool)) void {
    var accepted: sys.Fd = sys.invalid_fd;
    while (!stop.load(.acquire)) {
        const res = sys.acceptNonBlocking(listener_fd) catch break;
        switch (res) {
            .Ok => |acc| {
                accepted = acc.fd;
                break;
            },
            .WouldBlock, .Aborted => sys.sleepMs(1),
        }
    }
    if (accepted == sys.invalid_fd) return;
    defer sys.closeSocket(accepted);

    var buf: [4096]u8 = undefined;
    while (!stop.load(.acquire)) {
        const rr = sys.readSocket(accepted, &buf) catch break;
        switch (rr) {
            .Ok => |n| {
                if (n == 0) break;
                var off: usize = 0;
                while (off < n) {
                    const wr = sys.writeSocket(accepted, buf[off..n]) catch break;
                    switch (wr) {
                        .Ok => |w| off += w,
                        .WouldBlock => sys.sleepMs(1),
                        .BrokenPipe, .Reset => return,
                    }
                }
            },
            .Eof, .Reset => break,
            .WouldBlock => sys.sleepMs(1),
        }
    }
}

test "vless + reality + vision: bypass_direct transition and UDP rejection" {
    const fd_before = net.countOpenFds();
    const alloc = std.testing.allocator;

    const echo_listener = try net.createLoopbackListener();
    defer sys.closeSocket(echo_listener.fd);
    var echo_stop = std.atomic.Value(bool).init(false);
    const echo_thread = try std.Thread.spawn(.{}, echoServerWorker, .{ echo_listener.fd, &echo_stop });

    const vless_listener = try net.createLoopbackListener();
    defer sys.closeSocket(vless_listener.fd);

    const server_kp = makeKeypair(0x63);
    const sid: [8]u8 = .{ 0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4 };
    const uuid = try virm.protocol.vless.parseUuid("de305d54-75b4-431b-adb2-eb6b9e546014");

    var server = try VlessServer.init(alloc, vless_listener.fd, Router.initStatic(&.{}, .direct), .{
        .budgets = .{
            .workers = 1,
            .pool_blocks = 64,
            .tcp_sessions = 16,
            .udp_associations = 8,
            .handshakes = 16,
            .security_slots = 16,
        },
    }, .{
        .users = &.{uuid},
        .vision = true,
        .reality = .{
            .enabled = true,
            .private_key = server_kp.secret_key,
            .short_ids = &.{sid},
            .server_names = &.{"example.com"},
            .dest = .{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = echo_listener.port },
        },
    });

    var cli_pool = try SecurityPool.init(alloc, 4, 256 * 1024);
    var cli_poller = try Poller.init();

    const target_ep: Endpoint = .{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = echo_listener.port };
    const vless_ep: Endpoint = .{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = vless_listener.port };

    // 1. Vision UDP rejection on outbound connector.
    var udp_conn: VlessOutboundConn = .{};
    try std.testing.expectError(
        vision.VisionError.VisionUdpUnsupported,
        udp_conn.startConnect(&cli_pool, &cli_poller, .{ .kind = .tcp_session, .role = .client, .gen = 1, .slot = 0 }, target_ep, .udp, .{
            .server_addr = vless_ep,
            .uuid = uuid,
            .vision = true,
            .reality = .{
                .enabled = true,
                .public_key = server_kp.public_key,
                .short_id = sid,
                .server_name = "example.com",
            },
        }),
    );

    // 2. VLESS + REALITY + Vision TCP connection + .bypass_direct transition.
    var conn: VlessOutboundConn = .{};
    const tok: virm.runtime.EventToken = .{ .kind = .tcp_session, .role = .client, .gen = 1, .slot = 0 };
    const conn_opts: virm.adapter.vless.VlessOutboundOptions = .{
        .server_addr = vless_ep,
        .uuid = uuid,
        .vision = true,
        .reality = .{
            .enabled = true,
            .public_key = server_kp.public_key,
            .short_id = sid,
            .server_name = "example.com",
            .fingerprint = .chrome,
        },
    };
    try conn.startConnect(&cli_pool, &cli_poller, tok, target_ep, .tcp, conn_opts);

    var iters: usize = 0;
    while (conn.state != .ready and iters < 2000) : (iters += 1) {
        _ = try server.step(2);
        var evs: [8]virm.runtime.ReadyEvent = undefined;
        const n = try cli_poller.poll(&evs, 2);
        for (evs[0..n]) |ev| {
            _ = ev;
            _ = try conn.stepHandshakeOrSetup(&cli_pool, &cli_poller, tok, conn_opts, sys.monotonicMs());
        }
    }
    try std.testing.expectEqual(virm.adapter.vless.OutboundState.ready, conn.state);
    try std.testing.expect(conn.sec == .reality);

    // Simulate inner TLS 1.3 handshake records: ClientHello -> ServerHello -> AppData -> triggers .bypass_direct.
    const inner_ch = [_]u8{ 0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0xaa };
    const inner_sh = [_]u8{ 0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0xbb };
    const inner_app = [_]u8{ 0x17, 0x03, 0x03, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef };

    for ([_][]const u8{ &inner_ch, &inner_sh }) |rec| {
        const wr = try conn.write(&cli_pool, rec);
        try std.testing.expectEqual(rec.len, wr.written);
        var echo_buf: [64]u8 = undefined;
        var got_n: usize = 0;
        var r_i: usize = 0;
        while (got_n < rec.len and r_i < 500) : (r_i += 1) {
            _ = try server.step(2);
            const rr = try conn.read(&cli_pool, echo_buf[got_n..]);
            if (rr == .data) got_n += rr.data else if (rr == .eof) return error.UnexpectedEof else sys.sleepMs(1);
        }
        try std.testing.expectEqualSlices(u8, rec, echo_buf[0..got_n]);
    }

    // Sending inner AppData triggers .bypass_direct on both client and server after this record!
    const wr_app = try conn.write(&cli_pool, &inner_app);
    try std.testing.expectEqual(inner_app.len, wr_app.written);
    try std.testing.expect(conn.sec == .bypass_direct);

    var app_echo: [64]u8 = undefined;
    var app_n: usize = 0;
    var a_i: usize = 0;
    while (app_n < inner_app.len and a_i < 500) : (a_i += 1) {
        _ = try server.step(2);
        const rr = try conn.read(&cli_pool, app_echo[app_n..]);
        if (rr == .data) app_n += rr.data else if (rr == .eof) return error.UnexpectedEof else sys.sleepMs(1);
    }
    try std.testing.expectEqualSlices(u8, &inner_app, app_echo[0..app_n]);

    // Subsequent traffic flows directly in bypass_direct mode.
    const post_bypass = "direct-bypass-payload";
    const wr_post = try conn.write(&cli_pool, post_bypass);
    try std.testing.expectEqual(post_bypass.len, wr_post.written);

    var post_echo: [64]u8 = undefined;
    var post_n: usize = 0;
    var p_i: usize = 0;
    while (post_n < post_bypass.len and p_i < 500) : (p_i += 1) {
        _ = try server.step(2);
        const rr = try conn.read(&cli_pool, post_echo[post_n..]);
        if (rr == .data) post_n += rr.data else if (rr == .eof) return error.UnexpectedEof else sys.sleepMs(1);
    }
    try std.testing.expectEqualSlices(u8, post_bypass, post_echo[0..post_n]);

    conn.deinit(&cli_pool, &cli_poller);
    echo_stop.store(true, .release);
    echo_thread.join();

    var drain: usize = 0;
    while (server.activeSessions() > 0 and drain < 200) : (drain += 1) {
        _ = try server.step(2);
    }
    try std.testing.expectEqual(@as(u32, 0), server.activeSessions());
    try std.testing.expectEqual(@as(u16, 0), cli_pool.activeCount());

    server.deinit();
    cli_poller.deinit();
    cli_pool.deinit();
    sys.closeSocket(vless_listener.fd);
    sys.closeSocket(echo_listener.fd);
    try std.testing.expectEqual(fd_before, net.countOpenFds());
}
