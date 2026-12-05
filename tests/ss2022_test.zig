const std = @import("std");
const virm = @import("virm");
const ss2022 = virm.protocol.ss2022;

const ALL_METHODS = [_]ss2022.Method{
    .aes_128_gcm,
    .aes_256_gcm,
    .chacha20_poly1305,
};

fn makePsk(method: ss2022.Method, seed: u8) ss2022.Psk {
    var raw: [ss2022.MAX_KEY_LEN]u8 = undefined;
    for (&raw, 0..) |*b, i| {
        b.* = seed +% @as(u8, @truncate(i * 7 + 3));
    }
    return ss2022.Psk.init(method, raw[0..method.keyLen()]) catch unreachable;
}

fn makeSalt(method: ss2022.Method, seed: u8) [ss2022.MAX_SALT_LEN]u8 {
    var salt: [ss2022.MAX_SALT_LEN]u8 = @splat(0);
    for (0..method.saltLen()) |i| {
        salt[i] = seed +% @as(u8, @truncate(i * 11 + 5));
    }
    return salt;
}

test "ss2022 tcp roundtrip: all 3 ciphers, request, response, and chunked stream" {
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
