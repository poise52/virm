const std = @import("std");
const virm = @import("virm");
const sys = virm.sys;
const framing = virm.transport.framing;
const vless_proto = virm.protocol.vless;
const vless_adapter = virm.adapter.vless;
const socks5_vless = virm.adapter.socks5_vless;
const VlessServer = vless_adapter.VlessServer;
const VlessOutboundConn = vless_adapter.VlessOutboundConn;
const VlessOutboundOptions = vless_adapter.VlessOutboundOptions;
const Socks5VlessServer = socks5_vless.Socks5VlessServer;
const SecurityPool = virm.SecurityPool;
const Poller = virm.Poller;
const Router = virm.Router;
const Endpoint = virm.Endpoint;
const net = @import("test_net.zig");

const TEST_CA_PEM =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBeTCCAR6gAwIBAgIUOPspV7C8K1JD7cw6V9gCXonQjOcwCgYIKoZIzj0EAwIw
    \\GTEXMBUGA1UEAwwOVmlybSBUZXN0IENBIEEwIBcNMjYxMjA1MDYyMjQ2WhgPMjEy
    \\NjExMTEwNjIyNDZaMBkxFzAVBgNVBAMMDlZpcm0gVGVzdCBDQSBBMFkwEwYHKoZI
    \\zj0CAQYIKoZIzj0DAQcDQgAEU6H+TGxW3Mmlue37+HI1vfRiROR/OpCY0Vk8Px+J
    \\jlZv2O6CIgRVJMZC2HBqVpCNctXTZLQQfJXjSquXWTa8AKNCMEAwHQYDVR0OBBYE
    \\FHSF3r96FIpHbpb6TcDclUkC8ST/MA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/
    \\BAQDAgEGMAoGCCqGSM49BAMCA0kAMEYCIQDM4ylkrTGhcft24Dvaz4cgRaomzwIv
    \\FL4PQ+O+/qo0IwIhAK+gpC7F1a7NCyh9N2xSZIZZQxUO9zZviw1mrmNoX+gF
    \\-----END CERTIFICATE-----
;

const TEST_KEY_PEM =
    \\-----BEGIN EC PRIVATE KEY-----
    \\MHcCAQEEINdeE2Xsgw7sHHRHJ0+UGjUci+HyeH6X11EQgudV/2SZoAoGCCqGSM49
    \\AwEHoUQDQgAE6gOEL7zwnxRx660xbu/oPZ2rfYtacOH1IbsvueuEhqnKX04ZFt5o
    \\HY3/l/rPBVzol3t4Wn7VgRwpVDjjYDb8Ew==
    \\-----END EC PRIVATE KEY-----
;

const TEST_CERT_PEM =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBiTCCATCgAwIBAgIUUsKweZFBhu8ivoxjWtfv5+yvG8cwCgYIKoZIzj0EAwIw
    \\GTEXMBUGA1UEAwwOVmlybSBUZXN0IENBIEEwIBcNMjYxMjA1MDYyMjQ2WhgPMjEy
    \\NjExMTEwNjIyNDZaMBQxEjAQBgNVBAMMCXZpcm0udGVzdDBZMBMGByqGSM49AgEG
    \\CCqGSM49AwEHA0IABOoDhC+88J8UceutMW7v6D2dq32LWnDh9SG7L7nrhIapyl9O
    \\GRbeaB2N/5f6zwVc6Jd7eFp+1YEcKVQ442A2/BOjWTBXMCUGA1UdEQQeMByCCWxv
    \\Y2FsaG9zdIIJdmlybS50ZXN0hwR/AAABMAkGA1UdEwQCMAAwDgYDVR0PAQH/BAQD
    \\AgWgMBMGA1UdJQQMMAoGCCsGAQUFBwMBMAoGCCqGSM49BAMCA0cAMEQCICL5Dm+E
    \\7xmPHNgHcjiGWv0BsREUAY0QimeKsivRCRgwAiAuoNy8/t6YaqZP1UqilPHrJu2c
    \\qKj35Yw3HpBF9HEqZQ==
    \\-----END CERTIFICATE-----
;

fn echoWorker(listener_fd: sys.Fd, stop: *std.atomic.Value(bool)) void {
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

fn runVlessEchoRoundtrip(
    inbound_opts: vless_adapter.VlessInboundOptions,
    outbound_opts_template: VlessOutboundOptions,
    payload: []const u8,
    read_chunk_len: usize,
) !void {
    const fd_before = net.countOpenFds();
    const alloc = std.testing.allocator;

    {
        const echo_listener = try net.createLoopbackListener();
        defer sys.closeSocket(echo_listener.fd);
        var echo_stop = std.atomic.Value(bool).init(false);
        const echo_thread = try std.Thread.spawn(.{}, echoWorker, .{ echo_listener.fd, &echo_stop });
        defer {
            echo_stop.store(true, .release);
            echo_thread.join();
        }

        const vless_listener = try net.createLoopbackListener();
        defer sys.closeSocket(vless_listener.fd);

        var server = try VlessServer.init(alloc, vless_listener.fd, Router.initStatic(&.{}, .direct), .{
            .budgets = .{
                .workers = 1,
                .pool_blocks = 64,
                .tcp_sessions = 16,
                .udp_associations = 8,
                .handshakes = 16,
                .security_slots = 16,
            },
        }, inbound_opts);
        defer server.deinit();

        var cli_pool = try SecurityPool.init(alloc, 4, 256 * 1024);
        defer cli_pool.deinit();
        var cli_poller = try Poller.init();
        defer cli_poller.deinit();

        var out_opts = outbound_opts_template;
        out_opts.server_addr = .{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = vless_listener.port };
        const target_ep: Endpoint = .{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = echo_listener.port };

        var conn: VlessOutboundConn = .{};
        const tok: virm.runtime.EventToken = .{ .kind = .tcp_session, .role = .client, .gen = 1, .slot = 0 };
        try conn.startConnect(&cli_pool, &cli_poller, tok, target_ep, .tcp, out_opts);
        defer conn.deinit(&cli_pool, &cli_poller);

        var iters: usize = 0;
        while (conn.state != .ready and iters < 500) : (iters += 1) {
            _ = try server.step(2);
            var evs: [8]virm.runtime.ReadyEvent = undefined;
            const n = try cli_poller.poll(&evs, 2);
            for (evs[0..n]) |_| {
                _ = try conn.stepHandshakeOrSetup(&cli_pool, &cli_poller, tok, out_opts, sys.monotonicMs());
            }
        }
        try std.testing.expectEqual(vless_adapter.OutboundState.ready, conn.state);

        var sent: usize = 0;
        var w_i: usize = 0;
        while (sent < payload.len and w_i < 500) : (w_i += 1) {
            _ = try server.step(1);
            const wr = try conn.write(&cli_pool, payload[sent..]);
            switch (wr) {
                .written => |n| sent += n,
                .want_read, .want_write => sys.sleepMs(1),
            }
        }
        try std.testing.expectEqual(payload.len, sent);

        var echo_buf: [1024]u8 = undefined;
        var got: usize = 0;
        var r_i: usize = 0;
        while (got < payload.len and r_i < 500) : (r_i += 1) {
            _ = try server.step(2);
            const step_cap = @min(read_chunk_len, echo_buf.len - got);
            const rr = try conn.read(&cli_pool, echo_buf[got .. got + step_cap]);
            switch (rr) {
                .data => |n| got += n,
                .eof => return error.UnexpectedEof,
                .want_read, .want_write => sys.sleepMs(1),
            }
        }
        try std.testing.expectEqualSlices(u8, payload, echo_buf[0..got]);
    }
    try std.testing.expectEqual(fd_before, net.countOpenFds());
}

test "wave2: VLESS + h2 loopback echo and small-out-buf read safety" {
    if (!framing.has_h2) return error.SkipZigTest;
    const uuid = try vless_proto.parseUuid("00000000-0000-0000-0000-000000000001");
    const payload = "hello-vless-h2-framing-payload-with-extra-bytes-for-small-buffer-read-safety";
    try runVlessEchoRoundtrip(.{
        .users = &.{uuid},
        .transport = .{ .type = .h2, .path = "/h2tun", .host = "virm.test" },
    }, .{
        .server_addr = .{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = 0 },
        .uuid = uuid,
        .transport = .{ .type = .h2, .path = "/h2tun", .host = "virm.test" },
    }, payload, 7);
}

test "wave2: VLESS + grpc plain, TLS, and REALITY loopback echo" {
    if (!framing.has_grpc) return error.SkipZigTest;
    const uuid = try vless_proto.parseUuid("00000000-0000-0000-0000-000000000002");

    // 1. Plain gRPC
    try runVlessEchoRoundtrip(.{
        .users = &.{uuid},
        .transport = .{ .type = .grpc, .service_name = "GunService", .host = "virm.test" },
    }, .{
        .server_addr = .{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = 0 },
        .uuid = uuid,
        .transport = .{ .type = .grpc, .service_name = "GunService", .host = "virm.test" },
    }, "grpc-plain-echo", 64);

    // 2. TLS gRPC
    try runVlessEchoRoundtrip(.{
        .users = &.{uuid},
        .transport = .{ .type = .grpc, .service_name = "TunSvc", .host = "virm.test" },
        .tls = .{
            .enabled = true,
            .cert_pem = TEST_CERT_PEM,
            .key_pem = TEST_KEY_PEM,
            .alpn_protocols = &.{"h2"},
        },
    }, .{
        .server_addr = .{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = 0 },
        .uuid = uuid,
        .transport = .{ .type = .grpc, .service_name = "TunSvc", .host = "virm.test" },
        .tls = .{
            .enabled = true,
            .sni = "virm.test",
            .alpn_protocols = &.{"h2"},
            .ca_bundle_pem = TEST_CA_PEM,
            .use_system_ca = false,
        },
    }, "grpc-tls-echo", 64);

    // 3. REALITY gRPC
    const kp = std.crypto.dh.X25519.KeyPair.generateDeterministic(@splat(0x42));
    const sid: [8]u8 = .{ 1, 2, 3, 4, 5, 6, 7, 8 };
    const dest_listener = try net.createLoopbackListener();
    defer sys.closeSocket(dest_listener.fd);
    try runVlessEchoRoundtrip(.{
        .users = &.{uuid},
        .transport = .{ .type = .grpc, .service_name = "GunService", .host = "example.com" },
        .reality = .{
            .enabled = true,
            .private_key = kp.secret_key,
            .short_ids = &.{sid},
            .server_names = &.{"example.com"},
            .dest = .{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = dest_listener.port },
        },
    }, .{
        .server_addr = .{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = 0 },
        .uuid = uuid,
        .transport = .{ .type = .grpc, .service_name = "GunService", .host = "example.com" },
        .reality = .{
            .enabled = true,
            .public_key = kp.public_key,
            .short_id = sid,
            .server_name = "example.com",
        },
    }, "grpc-reality-echo", 64);
}

test "wave2: VLESS + xhttp stream-one and packet-up loopback echo" {
    if (!framing.has_xhttp) return error.SkipZigTest;
    const uuid = try vless_proto.parseUuid("00000000-0000-0000-0000-000000000003");

    // 1. stream-one
    try runVlessEchoRoundtrip(.{
        .users = &.{uuid},
        .transport = .{ .type = .xhttp, .path = "/xhttp", .host = "virm.test", .mode = "stream-one" },
    }, .{
        .server_addr = .{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = 0 },
        .uuid = uuid,
        .transport = .{ .type = .xhttp, .path = "/xhttp", .host = "virm.test", .mode = "stream-one" },
    }, "xhttp-stream-one-echo", 11);

    // 2. packet-up
    try runVlessEchoRoundtrip(.{
        .users = &.{uuid},
        .transport = .{ .type = .xhttp, .path = "/xhttp", .host = "virm.test", .mode = "packet-up" },
    }, .{
        .server_addr = .{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = 0 },
        .uuid = uuid,
        .transport = .{ .type = .xhttp, .path = "/xhttp", .host = "virm.test", .mode = "packet-up" },
    }, "xhttp-packet-up-echo", 13);
}

fn lazyVlessServerWorker(listener_fd: sys.Fd, stop: *std.atomic.Value(bool)) void {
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

    const alloc = std.testing.allocator;
    var pool = SecurityPool.init(alloc, 2, 64 * 1024) catch return;
    defer pool.deinit();
    var layer = virm.SecurityLayer.initTlsServer(&pool, .{
        .cert_pem = TEST_CERT_PEM,
        .key_pem = TEST_KEY_PEM,
        .alpn_protocols = &.{"http/1.1"},
        .bio = .{ .fd = accepted },
    }) catch return;
    defer layer.deinit(&pool);

    while (!stop.load(.acquire)) {
        const hs = layer.handshakeStep(&pool) catch return;
        if (hs == .complete) break;
        sys.sleepMs(1);
    }

    var tf = framing.TransportFraming.init(.server, .{ .type = .ws, .path = "/ws", .host = "virm.test" });
    var buf: [2048]u8 = undefined;
    var resp_tmp: [256]u8 = undefined;
    var vless_req_buf: [512]u8 = undefined;
    var vless_req_len: usize = 0;

    // 1. WS handshake
    while (!stop.load(.acquire)) {
        const rr = layer.read(&pool, accepted, &buf) catch return;
        switch (rr) {
            .data => |n| {
                switch (tf.feedHandshake(buf[0..n], .{ .type = .ws, .path = "/ws", .host = "virm.test" }, &resp_tmp, null)) {
                    .need_more => continue,
                    .done => |d| {
                        _ = layer.write(&pool, accepted, resp_tmp[0..d.response_len]) catch return;
                        if (d.consumed < n) {
                            var pong_buf: [64]u8 = undefined;
                            switch (tf.decodeRead(buf[d.consumed..n], &pong_buf)) {
                                .data => |dd| {
                                    @memcpy(vless_req_buf[0..dd.payload.len], dd.payload);
                                    vless_req_len = dd.payload.len;
                                },
                                else => {},
                            }
                        }
                        break;
                    },
                    else => return,
                }
            },
            .want_read, .want_write => sys.sleepMs(1),
            .eof => return,
        }
    }

    // 2. Wait for VLESS request + client payload BEFORE sending [0x00, 0x00] (lazy VLESS response!)
    var parser = vless_proto.VlessRequestParser.init();
    var client_payload_buf: [512]u8 = undefined;
    var client_payload_len: usize = 0;
    var parsed_req = false;

    if (vless_req_len > 0) {
        switch (parser.feed(vless_req_buf[0..vless_req_len])) {
            .done => |rd| {
                parsed_req = true;
                if (rd.request.endpoint.addr != .domain) return;
                if (!std.mem.eql(u8, rd.request.endpoint.addr.domain.slice(), "target.example.com")) return;
                const rem = vless_req_len - rd.consumed;
                if (rem > 0) {
                    @memcpy(client_payload_buf[0..rem], vless_req_buf[rd.consumed..vless_req_len]);
                    client_payload_len = rem;
                }
            },
            else => {},
        }
    }

    while (!stop.load(.acquire) and (!parsed_req or client_payload_len == 0)) {
        const rr = layer.read(&pool, accepted, &buf) catch return;
        switch (rr) {
            .data => |n| {
                var off: usize = 0;
                while (off < n) {
                    var pong_buf: [64]u8 = undefined;
                    switch (tf.decodeRead(buf[off..n], &pong_buf)) {
                        .need_more => |c| {
                            off += c;
                            break;
                        },
                        .data => |dd| {
                            off += dd.consumed;
                            if (!parsed_req) {
                                switch (parser.feed(dd.payload)) {
                                    .done => |rd| {
                                        parsed_req = true;
                                        if (rd.request.endpoint.addr != .domain) return;
                                        if (!std.mem.eql(u8, rd.request.endpoint.addr.domain.slice(), "target.example.com")) return;
                                        const rem = dd.payload.len - rd.consumed;
                                        if (rem > 0) {
                                            @memcpy(client_payload_buf[0..rem], dd.payload[rd.consumed..]);
                                            client_payload_len = rem;
                                        }
                                    },
                                    .need_more => {},
                                    .err => return,
                                }
                            } else {
                                @memcpy(client_payload_buf[client_payload_len .. client_payload_len + dd.payload.len], dd.payload);
                                client_payload_len += dd.payload.len;
                            }
                        },
                        else => return,
                    }
                }
            },
            .want_read, .want_write => sys.sleepMs(1),
            .eof => return,
        }
    }

    // 3. Send VLESS response [0x00, 0x00] + echoed payload in the SAME WS frame!
    var combined: [514]u8 = undefined;
    combined[0] = 0x00;
    combined[1] = 0x00;
    @memcpy(combined[2 .. 2 + client_payload_len], client_payload_buf[0..client_payload_len]);
    var ws_out: [600]u8 = undefined;
    const frame = tf.encodeWrite(combined[0 .. 2 + client_payload_len], &ws_out) catch return;
    _ = layer.write(&pool, accepted, frame) catch return;
    sys.sleepMs(20);
}

test "wave2: SOCKS5 -> VLESS domain CONNECT with lazy VLESS server response + WS+TLS" {
    const fd_before = net.countOpenFds();
    const alloc = std.testing.allocator;
    const uuid = try vless_proto.parseUuid("00000000-0000-0000-0000-000000000004");

    {
        const vless_listener = try net.createLoopbackListener();
        defer sys.closeSocket(vless_listener.fd);
        var srv_stop = std.atomic.Value(bool).init(false);
        const srv_thread = try std.Thread.spawn(.{}, lazyVlessServerWorker, .{ vless_listener.fd, &srv_stop });
        defer {
            srv_stop.store(true, .release);
            srv_thread.join();
        }

        const socks_listener = try net.createLoopbackListener();
        defer sys.closeSocket(socks_listener.fd);

        var server = try Socks5VlessServer.init(alloc, socks_listener.fd, .{
            .budgets = .{
                .workers = 1,
                .pool_blocks = 64,
                .tcp_sessions = 16,
                .udp_associations = 8,
                .handshakes = 16,
                .security_slots = 16,
            },
        }, .{
            .vless = .{
                .server_addr = .{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = vless_listener.port },
                .uuid = uuid,
                .transport = .{ .type = .ws, .path = "/ws", .host = "virm.test" },
                .tls = .{
                    .enabled = true,
                    .sni = "virm.test",
                    .alpn_protocols = &.{"http/1.1"},
                    .ca_bundle_pem = TEST_CA_PEM,
                    .use_system_ca = false,
                },
            },
        });
        defer server.deinit();

        const cli_fd = try net.connectLoopback(socks_listener.port);
        defer sys.closeSocket(cli_fd);
        {
            var pfd = [_]std.posix.pollfd{.{ .fd = cli_fd, .events = std.posix.POLL.OUT, .revents = 0 }};
            _ = try std.posix.poll(&pfd, 1000);
        }

        // SOCKS5 greeting: version 5, 1 method (no auth)
        _ = try sys.writeSocket(cli_fd, &.{ 0x05, 0x01, 0x00 });
        var rep: [32]u8 = undefined;
        var got: usize = 0;
        var i: usize = 0;
        while (got < 2 and i < 500) : (i += 1) {
            _ = try server.step(2);
            const rr = sys.readSocket(cli_fd, rep[got..2]) catch break;
            if (rr == .Ok) got += rr.Ok else sys.sleepMs(1);
        }
        try std.testing.expectEqualSlices(u8, &.{ 0x05, 0x00 }, rep[0..2]);

        // SOCKS5 CONNECT domain "target.example.com":443 (ATYP 0x03)
        const dom = "target.example.com";
        var req_buf: [64]u8 = undefined;
        req_buf[0] = 0x05;
        req_buf[1] = 0x01;
        req_buf[2] = 0x00;
        req_buf[3] = 0x03;
        req_buf[4] = dom.len;
        @memcpy(req_buf[5 .. 5 + dom.len], dom);
        req_buf[5 + dom.len] = 0x01;
        req_buf[6 + dom.len] = 0xBB; // 443
        _ = try sys.writeSocket(cli_fd, req_buf[0 .. 7 + dom.len]);

        got = 0;
        i = 0;
        while (got < 10 and i < 1000) : (i += 1) {
            _ = try server.step(2);
            const rr = sys.readSocket(cli_fd, rep[got..10]) catch break;
            if (rr == .Ok) got += rr.Ok else sys.sleepMs(1);
        }
        try std.testing.expectEqual(@as(usize, 10), got);
        try std.testing.expectEqual(@as(u8, 0x00), rep[1]); // SOCKS5 0x00 succeeded

        // Send client payload AFTER SOCKS5 0x00 (lazy server hasn't sent [0x00, 0x00] yet!)
        const msg = "lazy-vless-ping";
        _ = try sys.writeSocket(cli_fd, msg);

        var echo_buf: [64]u8 = undefined;
        got = 0;
        i = 0;
        while (got < msg.len and i < 1000) : (i += 1) {
            _ = try server.step(2);
            const rr = sys.readSocket(cli_fd, echo_buf[got..]) catch break;
            if (rr == .Ok and rr.Ok > 0) got += rr.Ok else sys.sleepMs(1);
        }
        try std.testing.expectEqualSlices(u8, msg, echo_buf[0..got]);
    }
    try std.testing.expectEqual(fd_before, net.countOpenFds());
}
