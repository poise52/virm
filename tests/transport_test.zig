const std = @import("std");
const virm = @import("virm");
const sys = virm.sys;
const httpupgrade = virm.transport.httpupgrade;
const ws = virm.transport.ws;
const framing = virm.transport.framing;
const vless = virm.protocol.vless;
const vless_adapter = virm.adapter.vless;
const VlessServer = vless_adapter.VlessServer;
const VlessOutboundConn = vless_adapter.VlessOutboundConn;
const VlessOutboundOptions = vless_adapter.VlessOutboundOptions;
const SecurityPool = virm.SecurityPool;
const Poller = virm.Poller;
const Router = virm.Router;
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

test "httpupgrade: client/server handshake, trailing payload, and error rejections" {
    var req_buf: [512]u8 = undefined;
    const req = try httpupgrade.buildClientRequest(&req_buf, "/up", "virm.test");

    var wire_buf: [1024]u8 = undefined;
    @memcpy(wire_buf[0..req.len], req);
    const trailing_req = "VLESS_PAYLOAD";
    @memcpy(wire_buf[req.len .. req.len + trailing_req.len], trailing_req);
    const full_req = wire_buf[0 .. req.len + trailing_req.len];

    // Byte-by-byte incremental server parse
    var srv = httpupgrade.ServerParser.init();
    for (full_req[0 .. req.len - 1]) |b| {
        try std.testing.expect(srv.feed(&.{b}, "/up", "virm.test") == .need_more);
    }
    const tail_chunk = full_req[req.len - 1 ..];
    switch (srv.feed(tail_chunk, "/up", "virm.test")) {
        .done => |consumed| {
            try std.testing.expectEqual(@as(usize, 1), consumed);
            try std.testing.expectEqualStrings(trailing_req, tail_chunk[consumed..]);
        },
        else => return error.TestUnexpectedResult,
    }

    // Path mismatch -> 404
    var srv_404 = httpupgrade.ServerParser.init();
    switch (srv_404.feed(req, "/other", "virm.test")) {
        .reject => |st| try std.testing.expectEqual(@as(u16, 404), st),
        else => return error.TestUnexpectedResult,
    }

    // Host mismatch / missing Upgrade -> 400
    var srv_400 = httpupgrade.ServerParser.init();
    switch (srv_400.feed(req, "/up", "wrong.host")) {
        .reject => |st| try std.testing.expectEqual(@as(u16, 400), st),
        else => return error.TestUnexpectedResult,
    }
    var srv_plain = httpupgrade.ServerParser.init();
    switch (srv_plain.feed("GET /up HTTP/1.1\r\nHost: virm.test\r\n\r\n", "/up", "virm.test")) {
        .reject => |st| try std.testing.expectEqual(@as(u16, 400), st),
        else => return error.TestUnexpectedResult,
    }

    // Client 101 parsing with trailing payload
    var resp_wire: [512]u8 = undefined;
    @memcpy(resp_wire[0..httpupgrade.RESPONSE_101.len], httpupgrade.RESPONSE_101);
    const trailing_resp = "\x00\x00HELLO";
    @memcpy(resp_wire[httpupgrade.RESPONSE_101.len .. httpupgrade.RESPONSE_101.len + trailing_resp.len], trailing_resp);
    const full_resp = resp_wire[0 .. httpupgrade.RESPONSE_101.len + trailing_resp.len];

    var cli = httpupgrade.ClientParser.init();
    switch (cli.feed(full_resp)) {
        .done => |consumed| {
            try std.testing.expectEqual(httpupgrade.RESPONSE_101.len, consumed);
            try std.testing.expectEqualStrings(trailing_resp, full_resp[consumed..]);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "ws: RFC 6455 Sec-WebSocket-Accept vector and early-data handshake" {
    var accept_buf: [28]u8 = undefined;
    const accept = ws.computeAcceptKey("dGhlIHNhbXBsZSBub25jZQ==", &accept_buf);
    try std.testing.expectEqualStrings("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", accept);

    var key_buf: [24]u8 = undefined;
    const key = ws.generateKey(&key_buf);
    const ed_payload = "EARLY_VLESS_HDR";

    var req_buf: [1024]u8 = undefined;
    const req = try ws.buildClientRequest(&req_buf, "/ws", "virm.test", key, 2048, "Sec-WebSocket-Protocol", ed_payload);
    try std.testing.expect(std.mem.indexOf(u8, req, "GET /ws?ed=2048 HTTP/1.1\r\n") != null);

    var srv = ws.ServerParser.init();
    switch (srv.feed(req, "/ws", "virm.test", 2048, "Sec-WebSocket-Protocol")) {
        .done => |d| {
            try std.testing.expectEqual(req.len, d.consumed);
            try std.testing.expectEqualStrings(key, d.key_buf[0..d.key_len]);
            try std.testing.expectEqualStrings(ed_payload, d.early_data_buf[0..d.early_data_len]);

            var resp_buf: [256]u8 = undefined;
            const resp = try ws.buildServerResponse(&resp_buf, d.key_buf[0..d.key_len]);
            var cli = ws.ClientParser.init(key);
            switch (cli.feed(resp)) {
                .done => |c| try std.testing.expectEqual(resp.len, c),
                else => return error.TestUnexpectedResult,
            }
        },
        else => return error.TestUnexpectedResult,
    }
}

test "ws: RFC 6455 frame roundtrip (125B, 126/u16, 64KiB/u64, fragmented, Ping->Pong, Close, unmasked rejection)" {
    const alloc = std.testing.allocator;
    const mask = [4]u8{ 0x37, 0xfa, 0x21, 0x3d };

    // 1. 125B, 300B (126/u16), and 65536B (64KiB/u64) masked client -> server roundtrips
    const sizes = [_]usize{ 125, 300, 65536 };
    for (sizes) |sz| {
        const plain = try alloc.alloc(u8, sz);
        defer alloc.free(plain);
        for (plain, 0..) |*b, i| b.* = @intCast((i * 13 + 7) & 0xFF);

        const wire = try alloc.alloc(u8, sz + ws.MAX_HEADER_LEN);
        defer alloc.free(wire);
        const frame = try ws.encodeFrame(wire, true, .binary, plain, mask);

        var dec = ws.FrameDecoder.init(true);
        var pos: usize = 0;
        var out_pos: usize = 0;
        const decoded = try alloc.alloc(u8, sz);
        defer alloc.free(decoded);

        while (pos < frame.len) {
            switch (dec.feed(wire[pos..frame.len])) {
                .need_more => |c| pos += c,
                .data => |d| {
                    pos += d.consumed;
                    @memcpy(decoded[out_pos .. out_pos + d.payload.len], d.payload);
                    out_pos += d.payload.len;
                },
                else => return error.TestUnexpectedResult,
            }
        }
        try std.testing.expectEqual(sz, out_pos);
        try std.testing.expectEqualSlices(u8, plain, decoded);
    }

    // 2. Fragmented frames (binary fin=0 + continuation fin=0 + continuation fin=1)
    var frag_buf: [256]u8 = undefined;
    const f1 = try ws.encodeFrame(&frag_buf, false, .binary, "PART1-", mask);
    const f2 = try ws.encodeFrame(frag_buf[f1.len..], false, .continuation, "PART2-", mask);
    const f3 = try ws.encodeFrame(frag_buf[f1.len + f2.len ..], true, .continuation, "PART3", mask);
    const total_frag = f1.len + f2.len + f3.len;

    var frag_dec = ws.FrameDecoder.init(true);
    var assembled: [64]u8 = undefined;
    var alen: usize = 0;
    var fpos: usize = 0;
    while (fpos < total_frag) {
        switch (frag_dec.feed(frag_buf[fpos..total_frag])) {
            .need_more => |c| fpos += c,
            .data => |d| {
                fpos += d.consumed;
                @memcpy(assembled[alen .. alen + d.payload.len], d.payload);
                alen += d.payload.len;
            },
            else => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expectEqualStrings("PART1-PART2-PART3", assembled[0..alen]);

    // 3. Ping -> auto Pong via TransportFraming, and Close
    var tf_srv = framing.TransportFraming.init(.server, .{ .type = .ws });
    var ping_wire: [64]u8 = undefined;
    const ping_frame = try ws.encodeFrame(&ping_wire, true, .ping, "hi", mask);
    var pong_out: [ws.MAX_HEADER_LEN + ws.MAX_CONTROL_PAYLOAD]u8 = undefined;
    switch (tf_srv.decodeRead(ping_wire[0..ping_frame.len], &pong_out)) {
        .send_pong => |p| {
            var cli_dec = ws.FrameDecoder.init(false);
            var pong_copy: [64]u8 = undefined;
            @memcpy(pong_copy[0..p.frame.len], p.frame);
            switch (cli_dec.feed(pong_copy[0..p.frame.len])) {
                .pong => |pg| try std.testing.expectEqualStrings("hi", pg.payload),
                else => return error.TestUnexpectedResult,
            }
        },
        else => return error.TestUnexpectedResult,
    }

    var close_wire: [16]u8 = undefined;
    const close_frame = try ws.encodeClose(&close_wire, 1000, mask);
    switch (tf_srv.decodeRead(close_wire[0..close_frame.len], &pong_out)) {
        .close => |c| try std.testing.expectEqual(close_frame.len, c),
        else => return error.TestUnexpectedResult,
    }

    // 4. Reject unmasked client frame
    var unmasked_wire: [32]u8 = undefined;
    const unmasked = try ws.encodeFrame(&unmasked_wire, true, .binary, "bad", null);
    var strict_dec = ws.FrameDecoder.init(true);
    switch (strict_dec.feed(unmasked_wire[0..unmasked.len])) {
        .err => |e| try std.testing.expectEqual(ws.Error.UnmaskedClientFrame, e),
        else => return error.TestUnexpectedResult,
    }
}

test "config: TransportConfig JSON parsing and CompiledCapabilities.current()" {
    const caps = virm.core.capability.CompiledCapabilities.current();
    try std.testing.expect(caps.has_httpupgrade);
    try std.testing.expect(caps.has_ws);
    try std.testing.expect(caps.has_vless);

    const json =
        \\{
        \\  "profile": "openwrt_tiny",
        \\  "inbounds": [
        \\    {
        \\      "tag": "vless-ws",
        \\      "protocol": "vless",
        \\      "listen": "127.0.0.1:8080",
        \\      "users": ["de305d54-75b4-431b-adb2-eb6b9e546014"],
        \\      "transport_config": {
        \\        "type": "ws",
        \\        "path": "/ws",
        \\        "host": "cdn.example.com",
        \\        "max_early_data": 2048,
        \\        "early_data_header_name": "Sec-WebSocket-Protocol"
        \\      }
        \\    }
        \\  ],
        \\  "outbounds": [
        \\    {
        \\      "tag": "vless-out",
        \\      "protocol": "vless",
        \\      "server_addr": "127.0.0.1:8080",
        \\      "uuid": "de305d54-75b4-431b-adb2-eb6b9e546014",
        \\      "transport_config": {
        \\        "type": "httpupgrade",
        \\        "path": "/up",
        \\        "host": "cdn.example.com"
        \\      }
        \\    }
        \\  ],
        \\  "default_outbound": "vless-out"
        \\}
    ;

    const snap = try virm.core.config.loadFromJson(std.testing.allocator, json, caps);
    defer snap.deinit();
    const inb_tc = snap.engine.inbounds[0].transport_config.?;
    try std.testing.expectEqual(virm.core.capability.Transport.ws, inb_tc.type);
    try std.testing.expectEqualStrings("/ws", inb_tc.path);
    try std.testing.expectEqual(@as(u32, 2048), inb_tc.max_early_data);
    try std.testing.expectEqual(virm.core.capability.Transport.httpupgrade, snap.engine.outbounds[0].effectiveTransport());
}

fn stepOutboundUntilReady(
    server: *VlessServer,
    conn: *VlessOutboundConn,
    sec_pool: ?*SecurityPool,
    poller: *Poller,
    opts: VlessOutboundOptions,
) !void {
    const token: virm.runtime.poller.EventToken = .{ .kind = .tcp_session, .role = .client, .gen = 1, .slot = 0 };
    var events: [16]virm.runtime.poller.ReadyEvent = undefined;
    var iters: usize = 0;
    while (conn.state != .ready and iters < 2000) : (iters += 1) {
        _ = try server.step(1);
        const n = try poller.poll(&events, 1);
        for (events[0..n]) |ev| {
            if (ev.err) return error.OutboundFailed;
            _ = try conn.stepHandshakeOrSetup(sec_pool, poller, token, opts, sys.monotonicMs());
        }
    }
    if (conn.state != .ready) return error.HandshakeTimeout;
}

fn closeOutboundGraceful(
    server: *VlessServer,
    conn: *VlessOutboundConn,
    sec_pool: ?*SecurityPool,
    poller: *Poller,
    opts: VlessOutboundOptions,
) !void {
    const token: virm.runtime.poller.EventToken = .{ .kind = .tcp_session, .role = .client, .gen = 1, .slot = 0 };
    if (try conn.stepClose(sec_pool, poller, token, sys.monotonicMs())) return;
    var events: [16]virm.runtime.poller.ReadyEvent = undefined;
    var iters: usize = 0;
    while (conn.state != .closed and iters < 500) : (iters += 1) {
        _ = try server.step(1);
        const n = try poller.poll(&events, 1);
        for (events[0..n]) |_| {
            _ = conn.stepHandshakeOrSetup(sec_pool, poller, token, opts, sys.monotonicMs()) catch {
                conn.deinit(sec_pool, poller);
                return;
            };
        }
    }
    if (conn.state != .closed) conn.deinit(sec_pool, poller);
}

fn runTransportEchoRoundtrip(
    use_tls: bool,
    transport_opts: framing.TransportOptions,
) !void {
    const alloc = std.testing.allocator;
    const uuid = try vless.parseUuid("de305d54-75b4-431b-adb2-eb6b9e546014");

    const vless_listener = try net.createLoopbackListener();
    defer sys.closeSocket(vless_listener.fd);

    const echo_listener = try net.createLoopbackListener();
    defer sys.closeSocket(echo_listener.fd);

    const cfg: virm.WorkerConfig = .{
        .budgets = .{
            .workers = 1,
            .pool_blocks = 32,
            .tcp_sessions = 16,
            .udp_associations = 4,
            .handshakes = 8,
            .security_slots = 8,
        },
    };
    const router = Router.initStatic(&.{}, .direct);
    var server = try VlessServer.init(alloc, vless_listener.fd, router, cfg, .{
        .users = &.{uuid},
        .tls = .{
            .enabled = use_tls,
            .cert_pem = if (use_tls) TEST_CERT_PEM else null,
            .key_pem = if (use_tls) TEST_KEY_PEM else null,
        },
        .transport = transport_opts,
    });
    defer server.deinit();

    var client_poller = try Poller.init();
    defer client_poller.deinit();

    var client_sec_pool: ?SecurityPool = if (use_tls)
        try SecurityPool.initFromBudgets(alloc, cfg.budgets)
    else
        null;
    defer if (client_sec_pool) |*p| p.deinit();

    const pool_ptr: ?*SecurityPool = if (client_sec_pool) |*p| p else null;
    const out_opts = VlessOutboundOptions{
        .server_addr = .{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = vless_listener.port },
        .uuid = uuid,
        .tls = .{
            .enabled = use_tls,
            .sni = "virm.test",
            .ca_bundle_pem = TEST_CA_PEM,
            .use_system_ca = false,
        },
        .transport = transport_opts,
    };
    const target_ep = vless.Endpoint{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = echo_listener.port };
    const token: virm.runtime.poller.EventToken = .{ .kind = .tcp_session, .role = .client, .gen = 1, .slot = 0 };

    var conn = VlessOutboundConn{};
    try conn.startConnect(pool_ptr, &client_poller, token, target_ep, .tcp, out_opts);
    defer conn.deinit(pool_ptr, &client_poller);

    try stepOutboundUntilReady(&server, &conn, pool_ptr, &client_poller, out_opts);

    const echo_fd = try net.acceptNonBlockingRetry(&server, echo_listener.fd);
    defer sys.closeSocket(echo_fd);

    const payload_len: usize = 20000;
    const send_buf = try alloc.alloc(u8, payload_len);
    defer alloc.free(send_buf);
    for (send_buf, 0..) |*b, i| b.* = @intCast((i * 19 + 5) & 0xFF);

    const recv_buf = try alloc.alloc(u8, payload_len);
    defer alloc.free(recv_buf);

    var sent: usize = 0;
    var echo_recvd: usize = 0;
    var echo_sent: usize = 0;
    var client_recvd: usize = 0;
    var iters: usize = 0;
    while (client_recvd < payload_len and iters < 4000) : (iters += 1) {
        _ = try server.step(1);

        if (sent < payload_len) {
            switch (try conn.write(pool_ptr, send_buf[sent..])) {
                .written => |n| sent += n,
                .want_read, .want_write => {},
            }
        }
        if (echo_recvd < payload_len) {
            switch (try sys.readSocket(echo_fd, recv_buf[echo_recvd..])) {
                .Ok => |n| echo_recvd += n,
                .WouldBlock => {},
                .Eof, .Reset => return error.UnexpectedEof,
            }
        }
        if (echo_sent < echo_recvd) {
            switch (try sys.writeSocket(echo_fd, recv_buf[echo_sent..echo_recvd])) {
                .Ok => |n| echo_sent += n,
                .WouldBlock => {},
                .BrokenPipe, .Reset => return error.BrokenPipe,
            }
        }
        if (client_recvd < payload_len) {
            var tmp: [4096]u8 = undefined;
            switch (try conn.read(pool_ptr, &tmp)) {
                .data => |n| {
                    @memcpy(recv_buf[client_recvd .. client_recvd + n], tmp[0..n]);
                    client_recvd += n;
                },
                .want_read, .want_write => {},
                .eof => break,
            }
        }
    }
    try std.testing.expectEqual(payload_len, sent);
    try std.testing.expectEqual(payload_len, client_recvd);
    try std.testing.expectEqualSlices(u8, send_buf, recv_buf);

    try closeOutboundGraceful(&server, &conn, pool_ptr, &client_poller, out_opts);
    var drain_iters: usize = 0;
    while (server.activeSessions() > 0 and drain_iters < 200) : (drain_iters += 1) {
        _ = try server.step(1);
    }
}

test "vless loopback httpupgrade plain and tls + open-FD parity" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    const opts = framing.TransportOptions{
        .type = .httpupgrade,
        .path = "/upgrade",
        .host = "virm.test",
    };
    try runTransportEchoRoundtrip(false, opts);
    if (virm.security.pool.tls_enabled) {
        try runTransportEchoRoundtrip(true, opts);
    }
}

test "vless loopback websocket plain and tls with early-data + open-FD parity" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    const opts_no_ed = framing.TransportOptions{
        .type = .ws,
        .path = "/ws",
        .host = "virm.test",
    };
    try runTransportEchoRoundtrip(false, opts_no_ed);

    const opts_ed = framing.TransportOptions{
        .type = .ws,
        .path = "/ws",
        .host = "virm.test",
        .max_early_data = 2048,
        .early_data_header_name = "Sec-WebSocket-Protocol",
    };
    try runTransportEchoRoundtrip(false, opts_ed);
    if (virm.security.pool.tls_enabled) {
        try runTransportEchoRoundtrip(true, opts_ed);
    }
}
