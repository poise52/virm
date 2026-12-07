const std = @import("std");
const xhttp = @import("virm").transport.xhttp;

test "xhttp: padding range parsing and X-Padding generation" {
    const r1 = try xhttp.PaddingRange.parse("100-1000");
    try std.testing.expectEqual(@as(u16, 100), r1.min);
    try std.testing.expectEqual(@as(u16, 1000), r1.max);

    const r2 = try xhttp.PaddingRange.parse("64");
    try std.testing.expectEqual(@as(u16, 64), r2.min);
    try std.testing.expectEqual(@as(u16, 64), r2.max);

    try std.testing.expectError(xhttp.Error.PaddingRangeInvalid, xhttp.PaddingRange.parse("500-100"));
    try std.testing.expectError(xhttp.Error.PaddingRangeInvalid, xhttp.PaddingRange.parse("0-9999"));
    try std.testing.expectError(xhttp.Error.PaddingRangeInvalid, xhttp.PaddingRange.parse(""));

    var buf: [xhttp.MAX_PADDING_LEN]u8 = undefined;
    var i: usize = 0;
    while (i < 16) : (i += 1) {
        const pad = try xhttp.generatePadding(&buf, .{ .min = 100, .max = 250 });
        try std.testing.expect(pad.len >= 100 and pad.len <= 250);
        for (pad) |c| {
            try std.testing.expect(std.ascii.isAlphanumeric(c));
        }
    }

    const empty = try xhttp.generatePadding(&buf, .{ .min = 0, .max = 0 });
    try std.testing.expectEqual(@as(usize, 0), empty.len);
}

test "xhttp: shared path, session id, and target parsing helpers" {
    var sid_buf: [xhttp.MAX_SESSION_ID_LEN]u8 = undefined;
    const sid = try xhttp.generateSessionId(&sid_buf);
    try std.testing.expectEqual(@as(usize, xhttp.UUID_LEN), sid.len);
    try std.testing.expectEqual(@as(u8, '-'), sid[8]);
    try std.testing.expectEqual(@as(u8, '4'), sid[14]);

    var path_buf: [512]u8 = undefined;
    const t1 = try xhttp.buildTargetPath(&path_buf, "/xhttp/", sid, null, "pad123");
    try std.testing.expect(std.mem.startsWith(u8, t1, "/xhttp/"));
    try std.testing.expect(std.mem.endsWith(u8, t1, "?x_padding=pad123"));

    const p1 = xhttp.parseTarget(t1, "/xhttp");
    try std.testing.expect(p1.base_matched);
    try std.testing.expectEqualStrings(sid, p1.session_id.?);
    try std.testing.expect(p1.seq == null);
    try std.testing.expect(p1.has_padding_query);

    const t2 = try xhttp.buildTargetPath(&path_buf, "/", sid, 7, "xyz");
    const p2 = xhttp.parseTarget(t2, "/");
    try std.testing.expect(p2.base_matched);
    try std.testing.expectEqualStrings(sid, p2.session_id.?);
    try std.testing.expectEqual(@as(u64, 7), p2.seq.?);
    try std.testing.expect(p2.has_padding_query);

    const p_bad = xhttp.parseTarget("/other/sess/1", "/xhttp");
    try std.testing.expect(!p_bad.base_matched);
}

test "xhttp stream-one: H1.1 handshake, X-Padding query/header, and rejections" {
    const opts_query = xhttp.Options{
        .mode = .stream_one,
        .path = "/split",
        .host = "xhttp.test",
        .padding = .{ .min = 32, .max = 64 },
        .padding_placement = .query,
    };

    var client = xhttp.StreamOneState.init(.client);
    var server = xhttp.StreamOneState.init(.server);

    var req_buf: [2048]u8 = undefined;
    const req = try client.buildClientHandshake(opts_query, &req_buf);
    try std.testing.expect(std.mem.startsWith(u8, req, "POST /split?x_padding="));
    try std.testing.expect(std.mem.indexOf(u8, req, "Transfer-Encoding: chunked\r\n") != null);

    // Byte-by-byte server handshake parse with trailing chunked payload.
    var wire: [2560]u8 = undefined;
    @memcpy(wire[0..req.len], req);
    const trailing = "5\r\nhello\r\n";
    @memcpy(wire[req.len .. req.len + trailing.len], trailing);
    const full_req = wire[0 .. req.len + trailing.len];

    var resp_buf: [512]u8 = undefined;
    for (full_req[0 .. req.len - 1]) |b| {
        try std.testing.expect(server.feedHandshake(&.{b}, opts_query, &resp_buf) == .need_more);
    }
    const tail = full_req[req.len - 1 ..];
    const srv_res = server.feedHandshake(tail, opts_query, &resp_buf);
    switch (srv_res) {
        .done => |d| {
            try std.testing.expectEqual(@as(usize, 1), d.consumed);
            try std.testing.expectEqualStrings(trailing, tail[d.consumed..]);
            try std.testing.expect(server.isHandshakeDone());
        },
        else => return error.TestUnexpectedResult,
    }

    const resp_len = switch (srv_res) {
        .done => |d| d.response_len,
        else => unreachable,
    };
    const resp = resp_buf[0..resp_len];
    for (resp[0 .. resp.len - 1]) |b| {
        try std.testing.expect(client.feedHandshake(&.{b}, opts_query, &.{}) == .need_more);
    }
    switch (client.feedHandshake(resp[resp.len - 1 ..], opts_query, &.{})) {
        .done => |d| {
            try std.testing.expectEqual(@as(usize, 1), d.consumed);
            try std.testing.expect(client.isHandshakeDone());
        },
        else => return error.TestUnexpectedResult,
    }

    // Header X-Padding placement.
    const opts_hdr = xhttp.Options{
        .mode = .stream_one,
        .path = "/split",
        .host = "xhttp.test",
        .padding = .{ .min = 24, .max = 24 },
        .padding_placement = .header,
    };
    var c2 = xhttp.StreamOneState.init(.client);
    const req2 = try c2.buildClientHandshake(opts_hdr, &req_buf);
    try std.testing.expect(std.mem.startsWith(u8, req2, "POST /split HTTP/1.1\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, req2, "X-Padding: ") != null);

    // Rejections: wrong path -> 404, wrong host -> 400, missing chunked -> 400.
    var s_404 = xhttp.StreamOneState.init(.server);
    switch (s_404.feedHandshake(req, .{ .path = "/other", .host = "xhttp.test" }, &resp_buf)) {
        .reject => |r| try std.testing.expectEqual(@as(u16, 404), r.status),
        else => return error.TestUnexpectedResult,
    }
    var s_400 = xhttp.StreamOneState.init(.server);
    switch (s_400.feedHandshake(req, .{ .path = "/split", .host = "bad.test" }, &resp_buf)) {
        .reject => |r| try std.testing.expectEqual(@as(u16, 400), r.status),
        else => return error.TestUnexpectedResult,
    }
    var s_no_chunk = xhttp.StreamOneState.init(.server);
    const non_chunked = "POST /split HTTP/1.1\r\nHost: xhttp.test\r\nContent-Length: 5\r\n\r\n";
    switch (s_no_chunk.feedHandshake(non_chunked, opts_query, &resp_buf)) {
        .reject => |r| try std.testing.expectEqual(@as(u16, 400), r.status),
        else => return error.TestUnexpectedResult,
    }
}

test "xhttp stream-one: chunked roundtrip, partial chunks, extensions, and trailers" {
    var client = xhttp.StreamOneState.init(.client);
    var server = xhttp.StreamOneState.init(.server);

    var wire: [512]u8 = undefined;
    var wpos: usize = 0;

    const c1 = try client.encodeWrite("hello ", wire[wpos..]);
    wpos += c1.len;
    const c2 = try client.encodeWrite("xhttp world!", wire[wpos..]);
    wpos += c2.len;
    const c_end = try client.encodeClose(wire[wpos..]);
    wpos += c_end.len;

    // Feed 1 byte at a time into server decoder to stress partial chunks.
    var out_buf: [128]u8 = undefined;
    var out_len: usize = 0;
    var saw_close = false;

    for (0..wpos) |idx| {
        var single = [_]u8{wire[idx]};
        switch (server.decodeRead(&single)) {
            .need_more => |consumed| try std.testing.expectEqual(@as(usize, 1), consumed),
            .data => |d| {
                @memcpy(out_buf[out_len .. out_len + d.payload.len], d.payload);
                out_len += d.payload.len;
                try std.testing.expectEqual(@as(usize, 1), d.consumed);
            },
            .close => |consumed| {
                try std.testing.expectEqual(@as(usize, 1), consumed);
                saw_close = true;
            },
            .err => return error.TestUnexpectedResult,
        }
    }

    try std.testing.expect(saw_close);
    try std.testing.expectEqualStrings("hello xhttp world!", out_buf[0..out_len]);

    // Chunk extension + trailer header parsing.
    var dec = xhttp.ChunkDecoder.init();
    var ext_wire_buf: [64]u8 = undefined;
    const ext_wire = "3;foo=bar\r\nabc\r\n0\r\nX-Trailer: ok\r\n\r\n";
    @memcpy(ext_wire_buf[0..ext_wire.len], ext_wire);
    var slice: []u8 = ext_wire_buf[0..ext_wire.len];

    var decoded_ext: [16]u8 = undefined;
    var ext_len: usize = 0;
    var ext_eof = false;
    while (slice.len > 0) {
        switch (dec.feed(slice)) {
            .data => |d| {
                @memcpy(decoded_ext[ext_len .. ext_len + d.payload.len], d.payload);
                ext_len += d.payload.len;
                slice = slice[d.consumed..];
            },
            .eof => |consumed| {
                slice = slice[consumed..];
                ext_eof = true;
                break;
            },
            .need_more => |consumed| {
                slice = slice[consumed..];
            },
            .err => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expect(ext_eof);
    try std.testing.expectEqualStrings("abc", decoded_ext[0..ext_len]);
}

test "xhttp packet-up: request/response parsing and session pairing" {
    const opts = xhttp.Options{
        .mode = .packet_up,
        .path = "/pkt",
        .host = "pkt.test",
        .padding = .{ .min = 16, .max = 16 },
        .padding_placement = .query,
    };

    var table = try xhttp.XhttpSessionTable.init(std.testing.allocator, xhttp.DEFAULT_CAPACITY_SMALL, 30_000_000_000);
    defer table.deinit();

    var sid_buf: [xhttp.MAX_SESSION_ID_LEN]u8 = undefined;
    const sid = try xhttp.generateSessionId(&sid_buf);

    var dl_req_buf: [1024]u8 = undefined;
    const dl_req = try xhttp.buildDownlinkRequest(&dl_req_buf, opts, sid);
    var dl_parser = xhttp.ServerParser.init();
    const dl_info = switch (dl_parser.feed(dl_req, "/pkt", "pkt.test", .packet_up)) {
        .done => |info| info,
        else => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqual(xhttp.HttpMethod.get, dl_info.method);
    try std.testing.expectEqualStrings(sid, dl_info.sessionId().?);
    try std.testing.expect(dl_info.seq == null);
    try std.testing.expect(dl_info.has_padding);

    const slot_dl = try table.createOrBindDownlink(dl_info.sessionId().?, 101, 1_000);
    try std.testing.expect(slot_dl.downlink_bound);
    try std.testing.expectEqual(@as(u64, 101), slot_dl.downlink_id);

    var ul_req_buf: [1024]u8 = undefined;
    const ul_req = try xhttp.buildUplinkRequest(&ul_req_buf, opts, sid, 0, 128);
    var ul_parser = xhttp.ServerParser.init();
    const ul_info = switch (ul_parser.feed(ul_req, "/pkt", "pkt.test", .packet_up)) {
        .done => |info| info,
        else => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqual(xhttp.HttpMethod.post, ul_info.method);
    try std.testing.expectEqualStrings(sid, ul_info.sessionId().?);
    try std.testing.expectEqual(@as(u64, 0), ul_info.seq.?);
    try std.testing.expectEqual(@as(usize, 128), ul_info.content_length.?);

    const slot_ul = try table.bindUplink(ul_info.sessionId().?, 202, 2_000);
    try std.testing.expect(slot_ul.uplink_bound);
    try std.testing.expectEqual(@as(u64, 202), slot_ul.uplink_id);
    try std.testing.expectEqual(@as(u64, 101), slot_ul.downlink_id);

    // Client-side dual-connection pairing.
    var client_sid_buf: [xhttp.MAX_SESSION_ID_LEN]u8 = undefined;
    const client_sid = try table.createClientSession(&client_sid_buf, 301, 302, 3_000);
    const client_slot = table.get(client_sid, 3_000).?;
    try std.testing.expect(client_slot.downlink_bound and client_slot.uplink_bound);
    try std.testing.expectEqual(@as(u64, 301), client_slot.downlink_id);
    try std.testing.expectEqual(@as(u64, 302), client_slot.uplink_id);
}

test "xhttp packet-up: out-of-order sequence handling, timeout, and capacity bounds" {
    var table = try xhttp.XhttpSessionTable.init(std.testing.allocator, 2, 100);
    defer table.deinit();

    _ = try table.createOrBindDownlink("sess-a", 1, 10);
    _ = try table.createOrBindDownlink("sess-b", 2, 10);
    try std.testing.expectEqual(@as(usize, 2), table.count());
    try std.testing.expectError(xhttp.Error.SessionTableFull, table.createOrBindDownlink("sess-c", 3, 20));

    // Out-of-order sequence window: 2, 1, then 0 fills gap -> next_seq becomes 3.
    switch (try table.acceptSequence("sess-a", 2, 20)) {
        .out_of_order => |o| {
            try std.testing.expectEqual(@as(u64, 0), o.expected);
            try std.testing.expectEqual(@as(u64, 2), o.offset);
        },
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectError(xhttp.Error.DuplicateSequence, table.acceptSequence("sess-a", 2, 21));

    switch (try table.acceptSequence("sess-a", 1, 22)) {
        .out_of_order => |o| {
            try std.testing.expectEqual(@as(u64, 0), o.expected);
            try std.testing.expectEqual(@as(u64, 1), o.offset);
        },
        else => return error.TestUnexpectedResult,
    }

    switch (try table.acceptSequence("sess-a", 0, 23)) {
        .in_order => |io| try std.testing.expectEqual(@as(u64, 3), io.next_seq),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectError(xhttp.Error.DuplicateSequence, table.acceptSequence("sess-a", 1, 24));
    try std.testing.expectError(xhttp.Error.SequenceOutOfOrder, table.acceptSequence("sess-a", 3 + xhttp.MAX_SEQ_AHEAD, 25));

    // Idle timeout eviction: sess-b last active at 10, sess-a at 25, timeout = 100.
    // At t = 115, sess-b is expired (115 - 10 >= 100) while sess-a is still alive (115 - 25 < 100).
    const evicted = table.evictExpired(115);
    try std.testing.expectEqual(@as(usize, 1), evicted);
    try std.testing.expect(table.get("sess-b", 115) == null);
    try std.testing.expect(table.get("sess-a", 115) != null);

    // Freed slot allows sess-c.
    _ = try table.createOrBindDownlink("sess-c", 4, 115);
    try std.testing.expectEqual(@as(usize, 2), table.count());

    // Large capacity (256) smoke check.
    var large = try xhttp.XhttpSessionTable.init(std.testing.allocator, xhttp.DEFAULT_CAPACITY_LARGE, 0);
    defer large.deinit();
    try std.testing.expectEqual(@as(usize, 256), large.capacity());
}

fn initSessionTableForOomTest(allocator: std.mem.Allocator) !void {
    var table = try xhttp.XhttpSessionTable.init(allocator, xhttp.DEFAULT_CAPACITY_SMALL, 1_000_000);
    defer table.deinit();
    _ = try table.createOrBindDownlink("oom-sess", 1, 100);
    _ = try table.acceptSequence("oom-sess", 0, 101);
}

test "xhttp: checkAllAllocationFailures on XhttpSessionTable.init" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, initSessionTableForOomTest, .{});
}
