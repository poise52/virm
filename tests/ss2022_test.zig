const std = @import("std");
const virm = @import("virm");
const net = @import("test_net.zig");
const sys = virm.sys;
const ss2022 = virm.protocol.ss2022;
const Ss2022TcpServer = virm.Ss2022TcpServer;
const Ss2022UdpServer = virm.Ss2022UdpServer;
const Router = virm.Router;
const Endpoint = virm.Endpoint;

const ALL_METHODS = if (virm.adapter.ss2022.enabled) [_]ss2022.Method{
    .aes_128_gcm,
    .aes_256_gcm,
    .chacha20_poly1305,
} else [_]void{};

const MethodOrVoid = if (virm.adapter.ss2022.enabled) ss2022.Method else void;

fn makePsk(method: MethodOrVoid, seed: u8) ss2022.Psk {
    var raw: [ss2022.MAX_KEY_LEN]u8 = undefined;
    for (&raw, 0..) |*b, i| {
        b.* = seed +% @as(u8, @truncate(i * 7 + 3));
    }
    return ss2022.Psk.init(method, raw[0..method.keyLen()]) catch unreachable;
}

fn makeSalt(method: MethodOrVoid, seed: u8) [ss2022.MAX_SALT_LEN]u8 {
    var salt: [ss2022.MAX_SALT_LEN]u8 = @splat(0);
    for (0..method.saltLen()) |i| {
        salt[i] = seed +% @as(u8, @truncate(i * 11 + 5));
    }
    return salt;
}

test "ss2022 tcp roundtrip: all 3 ciphers, request, response, and chunked stream" {
    if (!virm.adapter.ss2022.enabled) return;
    const now_sec: i64 = 1_700_000_000;
    const req_ts: u64 = @intCast(now_sec);
    const resp_ts: u64 = @intCast(now_sec + 2);

    const targets = [_][]const u8{
        "1.2.3.4:443",
        "[2001:db8::1]:8443",
        "example.com:80",
    };

    for (ALL_METHODS) |method| {
        const psk = makePsk(method, 0x10);
        const slen = method.saltLen();
        var replay: ss2022.DefaultReplayFilter = .{};

        for (targets, 0..) |target_str, t_idx| {
            const target = try ss2022.Endpoint.parse(target_str);
            const req_salt_buf = makeSalt(method, @intCast(0x20 + t_idx));
            const req_salt = req_salt_buf[0..slen];
            const padding = [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd };
            const init_payload = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";

            var wire: [1024]u8 = undefined;
            const req_len = try ss2022.encodeClientRequest(
                &psk,
                req_salt,
                req_ts,
                target,
                &padding,
                init_payload,
                &wire,
            );

            var payload_out: [512]u8 = undefined;
            const dec_req = try ss2022.decodeClientRequest(
                &psk,
                wire[0..req_len],
                now_sec,
                &replay,
                &payload_out,
            );

            try std.testing.expectEqual(req_len, dec_req.consumed);
            try std.testing.expectEqual(req_ts, dec_req.timestamp);
            try std.testing.expect(dec_req.endpoint.addr.eql(target.addr));
            try std.testing.expectEqual(target.port, dec_req.endpoint.port);
            try std.testing.expectEqualSlices(u8, init_payload, payload_out[0..dec_req.initial_payload_len]);
            try std.testing.expectEqualSlices(u8, req_salt, dec_req.salt[0..dec_req.salt_len]);

            var client_send_nonce = dec_req.next_nonce;
            var server_recv_nonce = dec_req.next_nonce;
            var client_subkey: [ss2022.MAX_KEY_LEN]u8 = @splat(0);
            try ss2022.deriveSessionSubkey(method, psk.slice(), req_salt, &client_subkey);
            try std.testing.expectEqualSlices(u8, client_subkey[0..slen], dec_req.subkey[0..slen]);

            const chunk_msg = "second-chunk-payload-data";
            var chunk_wire: [256]u8 = undefined;
            const chunk_wire_len = try ss2022.encodeChunk(
                method,
                client_subkey[0..slen],
                &client_send_nonce,
                chunk_msg,
                &chunk_wire,
            );

            const dec_clen = try ss2022.decodeChunkLen(
                method,
                dec_req.subkey[0..slen],
                &server_recv_nonce,
                chunk_wire[0 .. 2 + ss2022.TAG_LEN],
            );
            try std.testing.expectEqual(@as(u16, @intCast(chunk_msg.len)), dec_clen);

            var chunk_out: [128]u8 = undefined;
            const dec_plen = try ss2022.decodeChunkPayload(
                method,
                dec_req.subkey[0..slen],
                &server_recv_nonce,
                dec_clen,
                chunk_wire[2 + ss2022.TAG_LEN .. chunk_wire_len],
                &chunk_out,
            );
            try std.testing.expectEqualSlices(u8, chunk_msg, chunk_out[0..dec_plen]);

            const resp_salt_buf = makeSalt(method, @intCast(0x80 + t_idx));
            const resp_salt = resp_salt_buf[0..slen];
            const resp_init = "HTTP/1.1 200 OK\r\n\r\n";
            var resp_wire: [512]u8 = undefined;
            const resp_len = try ss2022.encodeServerResponse(
                &psk,
                resp_salt,
                req_salt,
                resp_ts,
                resp_init,
                &resp_wire,
            );

            const dec_resp_hdr = try ss2022.decodeServerResponseHeader(
                &psk,
                req_salt,
                resp_wire[0..resp_len],
                now_sec,
            );
            try std.testing.expectEqual(resp_ts, dec_resp_hdr.timestamp);
            try std.testing.expectEqual(@as(u16, @intCast(resp_init.len)), dec_resp_hdr.initial_payload_len);

            var client_resp_nonce = dec_resp_hdr.next_nonce;
            var resp_init_out: [128]u8 = undefined;
            const dec_resp_init_len = try ss2022.decodeChunkPayload(
                method,
                dec_resp_hdr.subkey[0..slen],
                &client_resp_nonce,
                dec_resp_hdr.initial_payload_len,
                resp_wire[dec_resp_hdr.consumed..resp_len],
                &resp_init_out,
            );
            try std.testing.expectEqualSlices(u8, resp_init, resp_init_out[0..dec_resp_init_len]);
        }
    }
}

test "ss2022 udp roundtrip: all 3 ciphers, client and server packets" {
    if (!virm.adapter.ss2022.enabled) return;
    const now_sec: i64 = 1_700_000_000;
    const chacha_nonce: [ss2022.XCHACHA_NONCE_LEN]u8 = @splat(0x42);

    for (ALL_METHODS) |method| {
        const psk = makePsk(method, 0x33);
        const ep = try ss2022.Endpoint.parse("8.8.8.8:53");
        const payload = "\x12\x34dns-query-payload";
        const padding = [_]u8{ 1, 2, 3 };

        const client_pkt: ss2022.UdpPacket = .{
            .session_id = 0x1122334455667788,
            .packet_id = 1,
            .stream_type = .client,
            .timestamp = @intCast(now_sec),
            .endpoint = ep,
            .payload = payload,
        };

        var wire: [512]u8 = undefined;
        const wire_len = try ss2022.encodeUdpPacket(
            &psk,
            client_pkt,
            &padding,
            if (method.isAes()) null else chacha_nonce,
            &wire,
        );

        var out_buf: [512]u8 = undefined;
        const dec_client = try ss2022.decodeUdpPacket(&psk, wire[0..wire_len], now_sec, &out_buf);
        try std.testing.expectEqual(client_pkt.session_id, dec_client.session_id);
        try std.testing.expectEqual(client_pkt.packet_id, dec_client.packet_id);
        try std.testing.expectEqual(ss2022.StreamType.client, dec_client.stream_type);
        try std.testing.expect(dec_client.endpoint.addr.eql(ep.addr));
        try std.testing.expectEqual(ep.port, dec_client.endpoint.port);
        try std.testing.expectEqual(@as(u16, 3), dec_client.padding_len);
        try std.testing.expectEqualSlices(u8, payload, dec_client.payload);

        const server_pkt: ss2022.UdpPacket = .{
            .session_id = 0x99aabbccddeeff00,
            .packet_id = 0,
            .stream_type = .server,
            .timestamp = @intCast(now_sec + 1),
            .client_session_id = client_pkt.session_id,
            .endpoint = ep,
            .payload = "dns-reply",
        };
        const s_wire_len = try ss2022.encodeUdpPacket(
            &psk,
            server_pkt,
            &.{},
            if (method.isAes()) null else chacha_nonce,
            &wire,
        );
        const dec_server = try ss2022.decodeUdpPacket(&psk, wire[0..s_wire_len], now_sec, &out_buf);
        try std.testing.expectEqual(server_pkt.session_id, dec_server.session_id);
        try std.testing.expectEqual(client_pkt.session_id, dec_server.client_session_id);
        try std.testing.expectEqual(ss2022.StreamType.server, dec_server.stream_type);
        try std.testing.expectEqualSlices(u8, "dns-reply", dec_server.payload);
    }
}

test "ss2022 security: wrong PSK, replay, bad timestamp, and salt mismatch" {
    if (!virm.adapter.ss2022.enabled) return;
    const now_sec: i64 = 1_700_000_000;
    const chacha_nonce: [ss2022.XCHACHA_NONCE_LEN]u8 = @splat(0x77);

    for (ALL_METHODS) |method| {
        const psk = makePsk(method, 0x01);
        const wrong_psk = makePsk(method, 0x99);
        const salt_buf = makeSalt(method, 0x55);
        const salt = salt_buf[0..method.saltLen()];
        const ep = try ss2022.Endpoint.parse("127.0.0.1:8080");

        var wire: [512]u8 = undefined;
        const req_len = try ss2022.encodeClientRequest(
            &psk,
            salt,
            @intCast(now_sec),
            ep,
            &.{},
            "hello",
            &wire,
        );

        var out: [256]u8 = undefined;
        var replay: ss2022.DefaultReplayFilter = .{};

        try std.testing.expectError(
            error.AuthenticationFailed,
            ss2022.decodeClientRequest(&wrong_psk, wire[0..req_len], now_sec, &replay, &out),
        );

        try std.testing.expectError(
            error.InvalidTimestamp,
            ss2022.decodeClientRequest(&psk, wire[0..req_len], now_sec + 31, &replay, &out),
        );
        try std.testing.expectError(
            error.InvalidTimestamp,
            ss2022.decodeClientRequest(&psk, wire[0..req_len], now_sec - 31, &replay, &out),
        );

        _ = try ss2022.decodeClientRequest(&psk, wire[0..req_len], now_sec, &replay, &out);
        try std.testing.expectError(
            error.ReplayDetected,
            ss2022.decodeClientRequest(&psk, wire[0..req_len], now_sec, &replay, &out),
        );

        var resp_wire: [256]u8 = undefined;
        const resp_salt_buf = makeSalt(method, 0xaa);
        const resp_len = try ss2022.encodeServerResponse(
            &psk,
            resp_salt_buf[0..method.saltLen()],
            salt,
            @intCast(now_sec),
            "ok",
            &resp_wire,
        );
        const other_salt_buf = makeSalt(method, 0xbb);
        try std.testing.expectError(
            error.SaltMismatch,
            ss2022.decodeServerResponseHeader(&psk, other_salt_buf[0..method.saltLen()], resp_wire[0..resp_len], now_sec),
        );

        const udp_len = try ss2022.encodeUdpPacket(
            &psk,
            .{
                .session_id = 42,
                .packet_id = 7,
                .stream_type = .client,
                .timestamp = @intCast(now_sec),
                .endpoint = ep,
                .payload = "ping",
            },
            &.{},
            if (method.isAes()) null else chacha_nonce,
            &wire,
        );
        try std.testing.expectError(
            error.AuthenticationFailed,
            ss2022.decodeUdpPacket(&wrong_psk, wire[0..udp_len], now_sec, &out),
        );
        try std.testing.expectError(
            error.InvalidTimestamp,
            ss2022.decodeUdpPacket(&psk, wire[0..udp_len], now_sec + 31, &out),
        );
    }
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

test "ss2022 adapter loopback: TCP + UDP roundtrip and wrong-key/replay rejection" {
    if (!virm.adapter.ss2022.enabled) return;
    const fd_before = net.countOpenFds();
    const alloc = std.testing.allocator;

    const echo_listener = try net.createLoopbackListener();
    defer sys.closeSocket(echo_listener.fd);
    var echo_stop = std.atomic.Value(bool).init(false);
    const echo_thread = try std.Thread.spawn(.{}, echoServerWorker, .{ echo_listener.fd, &echo_stop });

    const ss_listener = try net.createLoopbackListener();
    defer sys.closeSocket(ss_listener.fd);

    const psk = makePsk(.aes_256_gcm, 0x44);
    const wrong_psk = makePsk(.aes_256_gcm, 0x99);
    const target_ep = Endpoint{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = echo_listener.port };

    var tcp_server = try Ss2022TcpServer.init(alloc, ss_listener.fd, Router.initStatic(&.{}, .direct), .{
        .budgets = .{
            .workers = 1,
            .pool_blocks = 64,
            .tcp_sessions = 16,
            .udp_associations = 8,
            .handshakes = 16,
            .security_slots = 8,
        },
    }, .{ .psk = psk });

    // 1. Valid TCP request + chunked stream roundtrip.
    const slen = psk.method.saltLen();
    const req_salt = makeSalt(psk.method, 0x11);
    const now_u64: u64 = @intCast(@max(0, sys.realtimeSec()));
    const init_msg = "ss2022-tcp-init";
    var req_wire: [512]u8 = undefined;
    const req_len = try ss2022.encodeClientRequest(&psk, req_salt[0..slen], now_u64, target_ep, &.{}, init_msg, &req_wire);

    const cfd = try net.connectLoopback(ss_listener.port);
    try net.writeAll(cfd, &tcp_server, req_wire[0..req_len]);

    var resp_wire: [512]u8 = undefined;
    var resp_n: usize = 0;
    var tries: usize = 0;
    while (tries < 500) : (tries += 1) {
        _ = try tcp_server.step(2);
        const rr = try sys.readSocket(cfd, resp_wire[resp_n..]);
        if (rr == .Ok and rr.Ok > 0) {
            resp_n += rr.Ok;
            const hdr = ss2022.decodeServerResponseHeader(&psk, req_salt[0..slen], resp_wire[0..resp_n], sys.realtimeSec()) catch |err| switch (err) {
                error.UnexpectedEof => continue,
                else => return err,
            };
            var dec_nonce = hdr.next_nonce;
            var dec_out: [128]u8 = undefined;
            const dlen = try ss2022.decodeChunkPayload(psk.method, hdr.subkey[0..slen], &dec_nonce, hdr.initial_payload_len, resp_wire[hdr.consumed..resp_n], &dec_out);
            try std.testing.expectEqualSlices(u8, init_msg, dec_out[0..dlen]);
            break;
        }
    }
    try std.testing.expect(tries < 500);
    sys.closeSocket(cfd);
    var drain: usize = 0;
    while (tcp_server.activeSessions() > 0 and drain < 200) : (drain += 1) {
        _ = try tcp_server.step(2);
    }

    // 2. Replay of the same TCP request is rejected by the server.
    const replay_fd = try net.connectLoopback(ss_listener.port);
    try net.writeAll(replay_fd, &tcp_server, req_wire[0..req_len]);
    drain = 0;
    while (tcp_server.activeSessions() > 0 and drain < 200) : (drain += 1) {
        _ = try tcp_server.step(2);
    }
    try std.testing.expectEqual(@as(u32, 0), tcp_server.activeSessions());
    sys.closeSocket(replay_fd);

    // 3. Wrong-key TCP request is rejected by the server.
    var bad_wire: [512]u8 = undefined;
    const bad_salt = makeSalt(psk.method, 0x22);
    const bad_len = try ss2022.encodeClientRequest(&wrong_psk, bad_salt[0..slen], now_u64, target_ep, &.{}, "bad", &bad_wire);
    const bad_fd = try net.connectLoopback(ss_listener.port);
    try net.writeAll(bad_fd, &tcp_server, bad_wire[0..bad_len]);
    drain = 0;
    while (tcp_server.activeSessions() > 0 and drain < 200) : (drain += 1) {
        _ = try tcp_server.step(2);
    }
    try std.testing.expectEqual(@as(u32, 0), tcp_server.activeSessions());
    sys.closeSocket(bad_fd);

    // 4. UDP loopback roundtrip + replay/wrong-key rejection.
    const udp_echo_fd = try sys.createNonBlockingUdpSocket(.ipv4);
    try sys.bindSocket(udp_echo_fd, sys.SockAddr.fromIp4(.{ 127, 0, 0, 1 }, 0).asSockAddr(), @sizeOf(std.posix.sockaddr.in));
    const udp_echo_port = (try sys.getLocalAddr(udp_echo_fd)).getPort().?;

    var udp_server = try Ss2022UdpServer.init(alloc, sys.SockAddr.fromIp4(.{ 127, 0, 0, 1 }, 0), .{
        .budgets = .{ .workers = 1, .pool_blocks = 16, .tcp_sessions = 4, .udp_associations = 8, .handshakes = 4, .security_slots = 4 },
    }, .{ .psk = psk });
    const ss_udp_port = try udp_server.localPort();

    const u_cli_fd = try sys.createNonBlockingUdpSocket(.ipv4);
    const ss_sa = sys.SockAddr.fromIp4(.{ 127, 0, 0, 1 }, ss_udp_port);

    var u_wire: [512]u8 = undefined;
    const u_ep = Endpoint{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = udp_echo_port };
    const u_len = try ss2022.encodeUdpPacket(&psk, .{
        .session_id = 0x1020304050607080,
        .packet_id = 1,
        .stream_type = .client,
        .timestamp = @intCast(@max(0, sys.realtimeSec())),
        .endpoint = u_ep,
        .payload = "ss2022-udp-ping",
    }, &.{}, null, &u_wire);
    _ = try sys.sendTo(u_cli_fd, u_wire[0..u_len], ss_sa.asSockAddr(), ss_sa.len);

    var echo_buf: [256]u8 = undefined;
    var u_tries: usize = 0;
    while (u_tries < 200) : (u_tries += 1) {
        _ = try udp_server.step(2);
        const rr = try sys.recvFrom(udp_echo_fd, &echo_buf);
        if (rr == .Ok) {
            try std.testing.expectEqualSlices(u8, "ss2022-udp-ping", echo_buf[0..rr.Ok.len]);
            _ = try sys.sendTo(udp_echo_fd, echo_buf[0..rr.Ok.len], rr.Ok.addr.asSockAddr(), rr.Ok.addr.len);
            break;
        }
    }
    try std.testing.expect(u_tries < 200);

    var cli_rx: [512]u8 = undefined;
    var dec_buf: [512]u8 = undefined;
    u_tries = 0;
    while (u_tries < 200) : (u_tries += 1) {
        _ = try udp_server.step(2);
        const rr = try sys.recvFrom(u_cli_fd, &cli_rx);
        if (rr == .Ok) {
            const dec = try ss2022.decodeUdpPacket(&psk, cli_rx[0..rr.Ok.len], sys.realtimeSec(), &dec_buf);
            try std.testing.expectEqualSlices(u8, "ss2022-udp-ping", dec.payload);
            break;
        }
    }
    try std.testing.expect(u_tries < 200);

    echo_stop.store(true, .release);
    echo_thread.join();

    udp_server.deinit();
    sys.closeSocket(u_cli_fd);
    sys.closeSocket(udp_echo_fd);
    tcp_server.deinit();
    sys.closeSocket(ss_listener.fd);
    sys.closeSocket(echo_listener.fd);
    try std.testing.expectEqual(fd_before, net.countOpenFds());
}
