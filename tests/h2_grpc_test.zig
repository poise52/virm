const std = @import("std");

const grpc = if (@hasDecl(@import("root"), "test_net")) @import("virm").transport.grpc else @import("grpc");
const h2 = grpc.h2;

test "h2: preface, SETTINGS (HEADER_TABLE_SIZE=0), SETTINGS ACK, and fragmented feed" {
    var client = h2.H2Connection.init(.client);
    var server = h2.H2Connection.init(.server);

    var c_init_buf: [128]u8 = undefined;
    const c_init = try client.buildClientInit(&c_init_buf);
    try std.testing.expect(std.mem.startsWith(u8, c_init, h2.CLIENT_PREFACE));

    // Verify SETTINGS_HEADER_TABLE_SIZE = 0 is explicitly advertised.
    const settings_hdr = h2.FrameHeader.decode(c_init[h2.CLIENT_PREFACE.len..][0..h2.FRAME_HEADER_LEN]);
    try std.testing.expectEqual(h2.FrameType.settings, settings_hdr.frame_type);
    try std.testing.expectEqual(@as(u31, 0), settings_hdr.stream_id);
    const settings_payload = c_init[h2.CLIENT_PREFACE.len + h2.FRAME_HEADER_LEN ..];
    try std.testing.expectEqual(@as(u16, @backingInt(h2.SettingId.header_table_size)), std.mem.readInt(u16, settings_payload[0..2], .big));
    try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, settings_payload[2..6], .big));

    // Feed client init to server 1 byte at a time.
    var ctrl_buf: [64]u8 = undefined;
    var saw_preface = false;
    var saw_settings = false;
    var ack_to_client: [h2.FRAME_HEADER_LEN]u8 = undefined;

    for (c_init) |byte| {
        const ev = server.feed(&.{byte}, &ctrl_buf);
        switch (ev) {
            .need_more => {},
            .preface_done => saw_preface = true,
            .settings => |s| {
                saw_settings = true;
                try std.testing.expectEqual(h2.FRAME_HEADER_LEN, s.ack_frame.len);
                @memcpy(&ack_to_client, s.ack_frame);
            },
            else => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expect(saw_preface);
    try std.testing.expect(saw_settings);
    try std.testing.expect(server.remote_settings_acked);

    // Server sends its SETTINGS + ACK to client.
    var s_init_buf: [64]u8 = undefined;
    const s_init = try server.buildServerInit(&s_init_buf);

    var s_to_c: [128]u8 = undefined;
    @memcpy(s_to_c[0..s_init.len], s_init);
    @memcpy(s_to_c[s_init.len .. s_init.len + ack_to_client.len], &ack_to_client);

    var off: usize = 0;
    const total_s_to_c = s_init.len + ack_to_client.len;
    var got_srv_settings = false;
    var got_settings_ack = false;
    while (off < total_s_to_c) {
        switch (client.feed(s_to_c[off..total_s_to_c], &ctrl_buf)) {
            .settings => |s| {
                got_srv_settings = true;
                off += s.consumed;
            },
            .settings_ack => |c| {
                got_settings_ack = true;
                off += c;
            },
            else => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expect(got_srv_settings);
    try std.testing.expect(got_settings_ack);
    try std.testing.expect(client.local_settings_acked);
    try std.testing.expect(client.remote_settings_acked);
}

test "h2: HEADERS + chunked DATA (>16384 B) + END_STREAM roundtrip for POST/PUT" {
    var client = h2.H2Connection.init(.client);
    var server = h2.H2Connection.init(.server);
    server.preface_done = true;

    var hdr_buf: [512]u8 = undefined;
    const req = try client.buildRequestHeaders(
        &hdr_buf,
        "PUT",
        "https",
        "/upload",
        "h2.example.test",
        &.{.{ .name = "content-type", .value = "application/octet-stream" }},
        false,
    );
    try std.testing.expectEqual(@as(u31, 1), req.stream_id);

    // 20,000 bytes -> must split into 16,384 B + 3,616 B DATA frames.
    var payload: [20_000]u8 = undefined;
    for (&payload, 0..) |*b, idx| b.* = @truncate(idx *% 31 +% 7);

    var wire_data: [20_500]u8 = undefined;
    const data_frames = try h2.encodeDataChunked(&wire_data, req.stream_id, &payload, true);
    try std.testing.expectEqual(20_000 + 2 * h2.FRAME_HEADER_LEN, data_frames.len);

    // Feed headers + chunked DATA to server.
    var ctrl_buf: [64]u8 = undefined;
    var dec_hdrs: [16]h2.HeaderField = undefined;
    var scratch: [512]u8 = undefined;

    switch (server.feed(req.frame, &ctrl_buf)) {
        .headers => |h| {
            try std.testing.expectEqual(@as(u31, 1), h.stream_id);
            try std.testing.expect(!h.end_stream);
            try std.testing.expect(h.end_headers);
            const parsed = try h2.hpackDecode(h.header_block, &dec_hdrs, &scratch);
            try std.testing.expectEqualStrings("PUT", parsed[0].value);
            try std.testing.expectEqualStrings("https", parsed[1].value);
            try std.testing.expectEqualStrings("/upload", parsed[2].value);
            try std.testing.expectEqualStrings("h2.example.test", parsed[3].value);
        },
        else => return error.TestUnexpectedResult,
    }

    var reassembled: [20_000]u8 = undefined;
    var reasm_len: usize = 0;
    var off: usize = 0;
    var saw_end_stream = false;
    while (off < data_frames.len) {
        switch (server.feed(data_frames[off..], &ctrl_buf)) {
            .data => |d| {
                try std.testing.expectEqual(@as(u31, 1), d.stream_id);
                @memcpy(reassembled[reasm_len .. reasm_len + d.payload.len], d.payload);
                reasm_len += d.payload.len;
                saw_end_stream = d.end_stream;
                off += d.consumed;
            },
            else => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expect(saw_end_stream);
    try std.testing.expectEqualSlices(u8, &payload, &reassembled);
}

test "h2: PING, WINDOW_UPDATE, RST_STREAM, GOAWAY, and malformed rejections" {
    var client = h2.H2Connection.init(.client);
    var server = h2.H2Connection.init(.server);
    server.preface_done = true;

    var ctrl_buf: [64]u8 = undefined;

    // PING -> PING ACK
    var ping_buf: [h2.FRAME_HEADER_LEN + 8]u8 = undefined;
    const ping_frame = h2.encodePing(&ping_buf, false, "12345678");
    var ping_ack_wire: [h2.FRAME_HEADER_LEN + 8]u8 = undefined;
    switch (server.feed(ping_frame, &ctrl_buf)) {
        .ping => |p| @memcpy(&ping_ack_wire, p.ack_frame),
        else => return error.TestUnexpectedResult,
    }
    switch (client.feed(&ping_ack_wire, &ctrl_buf)) {
        .ping_ack => |pa| try std.testing.expectEqualStrings("12345678", &pa.opaque_data),
        else => return error.TestUnexpectedResult,
    }

    // WINDOW_UPDATE updates send_window
    var wu_buf: [h2.FRAME_HEADER_LEN + 4]u8 = undefined;
    const wu_frame = try h2.encodeWindowUpdate(&wu_buf, 0, 32768);
    const prev_win = client.send_window;
    switch (client.feed(wu_frame, &ctrl_buf)) {
        .window_update => |wu| {
            try std.testing.expectEqual(@as(u31, 0), wu.stream_id);
            try std.testing.expectEqual(@as(u31, 32768), wu.increment);
            try std.testing.expectEqual(prev_win + 32768, client.send_window);
        },
        else => return error.TestUnexpectedResult,
    }

    // RST_STREAM
    var rst_buf: [h2.FRAME_HEADER_LEN + 4]u8 = undefined;
    const rst_frame = try h2.encodeRstStream(&rst_buf, 3, .cancel);
    switch (client.feed(rst_frame, &ctrl_buf)) {
        .rst_stream => |r| {
            try std.testing.expectEqual(@as(u31, 3), r.stream_id);
            try std.testing.expectEqual(h2.ErrorCode.cancel, r.error_code);
        },
        else => return error.TestUnexpectedResult,
    }

    // GOAWAY
    var goaway_buf: [64]u8 = undefined;
    const goaway_frame = try h2.encodeGoaway(&goaway_buf, 5, .no_error, "bye");
    switch (client.feed(goaway_frame, &ctrl_buf)) {
        .goaway => |g| {
            try std.testing.expectEqual(@as(u31, 5), g.last_stream_id);
            try std.testing.expectEqual(h2.ErrorCode.no_error, g.error_code);
            try std.testing.expectEqualStrings("bye", g.debug_data);
            try std.testing.expect(client.goaway_received);
        },
        else => return error.TestUnexpectedResult,
    }

    // Malformed: invalid client preface
    var bad_srv = h2.H2Connection.init(.server);
    switch (bad_srv.feed("GET / HTTP/1.1\r\n\r\n", &ctrl_buf)) {
        .err => |e| try std.testing.expectEqual(h2.Error.InvalidPreface, e),
        else => return error.TestUnexpectedResult,
    }

    // Malformed: frame > MAX_FRAME_SIZE
    var oversized_hdr: [h2.FRAME_HEADER_LEN]u8 = undefined;
    (h2.FrameHeader{
        .length = h2.MAX_FRAME_SIZE + 1,
        .frame_type = .data,
        .flags = 0,
        .stream_id = 1,
    }).encode(&oversized_hdr);
    switch (client.feed(&oversized_hdr, &ctrl_buf)) {
        .err => |e| try std.testing.expectEqual(h2.Error.FrameSizeError, e),
        else => return error.TestUnexpectedResult,
    }

    // Malformed: HPACK dynamic table size > 0 rejected
    var dec_hdrs: [4]h2.HeaderField = undefined;
    var scratch: [64]u8 = undefined;
    try std.testing.expectError(h2.Error.CompressionError, h2.hpackDecode(&.{ 0x3f, 0x01 }, &dec_hdrs, &scratch));
}

test "grpc: Gun Tun/TunMulti headers across plain, tls, and reality" {
    const cases = [_]struct {
        sec: grpc.SecurityMode,
        multi: bool,
        expected_scheme: []const u8,
        expected_path: []const u8,
    }{
        .{ .sec = .plain, .multi = false, .expected_scheme = "http", .expected_path = "/GunService/Tun" },
        .{ .sec = .tls, .multi = false, .expected_scheme = "https", .expected_path = "/my.CustomSvc/Tun" },
        .{ .sec = .reality, .multi = true, .expected_scheme = "https", .expected_path = "/my.CustomSvc/TunMulti" },
    };

    for (cases) |tc| {
        var client = h2.H2Connection.init(.client);
        var server = h2.H2Connection.init(.server);
        server.preface_done = true;

        const opts = grpc.Options{
            .service_name = if (std.mem.indexOf(u8, tc.expected_path, "CustomSvc") != null) "/my.CustomSvc" else "GunService",
            .host = "grpc.virm.test",
            .multi_mode = tc.multi,
            .security = tc.sec,
        };

        var req_buf: [512]u8 = undefined;
        const req = try grpc.buildClientRequest(&client, &req_buf, opts);

        var ctrl_buf: [64]u8 = undefined;
        var dec_hdrs: [16]h2.HeaderField = undefined;
        var scratch: [512]u8 = undefined;

        switch (server.feed(req.frame, &ctrl_buf)) {
            .headers => |h| {
                const parsed = try h2.hpackDecode(h.header_block, &dec_hdrs, &scratch);
                try grpc.validateClientRequestHeaders(parsed, opts);
                try std.testing.expectEqualStrings(tc.expected_scheme, parsed[1].value);
                try std.testing.expectEqualStrings(tc.expected_path, parsed[2].value);
            },
            else => return error.TestUnexpectedResult,
        }

        var resp_buf: [256]u8 = undefined;
        const resp = try grpc.buildServerResponse(&server, &resp_buf, req.stream_id);
        switch (client.feed(resp, &ctrl_buf)) {
            .headers => |h| {
                const parsed = try h2.hpackDecode(h.header_block, &dec_hdrs, &scratch);
                try grpc.validateServerResponseHeaders(parsed);
            },
            else => return error.TestUnexpectedResult,
        }

        var tr_buf: [128]u8 = undefined;
        const trailers = try grpc.buildServerTrailers(&tr_buf, req.stream_id, "0");
        switch (client.feed(trailers, &ctrl_buf)) {
            .headers => |h| {
                try std.testing.expect(h.end_stream);
                const parsed = try h2.hpackDecode(h.header_block, &dec_hdrs, &scratch);
                try std.testing.expectEqualStrings("grpc-status", parsed[0].name);
                try std.testing.expectEqualStrings("0", parsed[0].value);
            },
            else => return error.TestUnexpectedResult,
        }
    }
}

test "grpc: Hunk roundtrip over H2 DATA with fragmented/partial frames and malformed rejection" {
    var server = h2.H2Connection.init(.server);
    server.preface_done = true;

    // Large payload (>16384 B) to exercise H2 DATA chunking + HunkDecoder reassembly.
    var large_payload: [20_000]u8 = undefined;
    for (&large_payload, 0..) |*b, i| b.* = @truncate(i +% 3);

    var scratch: [grpc.MAX_HUNK_BUF]u8 = undefined;
    var h2_out: [24_000]u8 = undefined;
    const h2_data = try grpc.encodeHunkToH2Data(&h2_out, 1, &large_payload, true, &scratch);

    var ctrl_buf: [64]u8 = undefined;
    var hunk_dec = grpc.HunkDecoder.init();
    var decoded_count: usize = 0;

    // Feed H2 wire bytes in awkward 137-byte chunks.
    var off: usize = 0;
    while (off < h2_data.len) {
        const step = @min(@as(usize, 137), h2_data.len - off);
        var chunk = h2_data[off .. off + step];
        off += step;

        while (chunk.len > 0) {
            switch (server.feed(chunk, &ctrl_buf)) {
                .need_more => break,
                .data => |d| {
                    var dp = d.payload;
                    while (dp.len > 0) {
                        switch (hunk_dec.feed(dp)) {
                            .need_more => break,
                            .hunk => |hk| {
                                try std.testing.expectEqualSlices(u8, &large_payload, hk.payload);
                                decoded_count += 1;
                                dp = dp[hk.consumed..];
                            },
                            .err => return error.TestUnexpectedResult,
                        }
                    }
                    chunk = chunk[d.consumed..];
                },
                else => return error.TestUnexpectedResult,
            }
        }
    }
    try std.testing.expectEqual(@as(usize, 1), decoded_count);

    // Byte-by-byte empty Hunk roundtrip
    var empty_buf: [16]u8 = undefined;
    const empty_hunk = try grpc.encodeHunk(&empty_buf, &.{});
    var empty_dec = grpc.HunkDecoder.init();
    for (empty_hunk[0 .. empty_hunk.len - 1]) |b| {
        try std.testing.expectEqual(grpc.HunkFeedResult.need_more, empty_dec.feed(&.{b}));
    }
    switch (empty_dec.feed(empty_hunk[empty_hunk.len - 1 ..])) {
        .hunk => |hk| try std.testing.expectEqual(@as(usize, 0), hk.payload.len),
        else => return error.TestUnexpectedResult,
    }

    // Malformed: wrong protobuf field tag (0x12 instead of 0x0A)
    var bad_tag = [_]u8{ 0x00, 0x00, 0x00, 0x00, 0x03, 0x12, 0x01, 0x41 };
    var dec_bad = grpc.HunkDecoder.init();
    try std.testing.expectEqual(grpc.HunkFeedResult{ .err = grpc.Error.MalformedProtobuf }, dec_bad.feed(&bad_tag));

    // Malformed: mismatched length inside protobuf Hunk
    var bad_len = [_]u8{ 0x00, 0x00, 0x00, 0x00, 0x03, 0x0A, 0x05, 0x41 };
    var dec_bad_len = grpc.HunkDecoder.init();
    try std.testing.expectEqual(grpc.HunkFeedResult{ .err = grpc.Error.MalformedProtobuf }, dec_bad_len.feed(&bad_len));

    // Malformed: oversized gRPC frame
    var too_big = [_]u8{ 0x00, 0x01, 0x00, 0x10, 0x00 };
    var dec_big = grpc.HunkDecoder.init();
    try std.testing.expectEqual(grpc.HunkFeedResult{ .err = grpc.Error.FrameTooLarge }, dec_big.feed(&too_big));
}
