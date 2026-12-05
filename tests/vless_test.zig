const std = @import("std");
const virm = @import("virm");
const vless = virm.protocol.vless;
const address = struct {
    pub const Endpoint = vless.Endpoint;
    pub const DomainName = vless.DomainName;
};

test "vless uuid: 32 and 36 char hex parsing, case insensitivity, and invalid inputs" {
    const dashed_lower = try vless.parseUuid("de305d54-75b4-431b-adb2-eb6b9e546014");
    const dashed_upper = try vless.parseUuid("DE305D54-75B4-431B-ADB2-EB6B9E546014");
    const compact = try vless.parseUuid("de305d5475b4431badb2eb6b9e546014");

    try std.testing.expect(vless.eqlUuid(dashed_lower, dashed_upper));
    try std.testing.expect(vless.eqlUuid(dashed_lower, compact));
    try std.testing.expectEqual([16]u8{
        0xde, 0x30, 0x5d, 0x54,
        0x75, 0xb4, 0x43, 0x1b,
        0xad, 0xb2, 0xeb, 0x6b,
        0x9e, 0x54, 0x60, 0x14,
    }, dashed_lower);

    var modified = dashed_lower;
    modified[0] ^= 0x80;
    try std.testing.expect(!vless.eqlUuid(dashed_lower, modified));

    try std.testing.expectError(error.InvalidUuid, vless.parseUuid(""));
    try std.testing.expectError(error.InvalidUuid, vless.parseUuid("de305d5475b4431badb2eb6b9e54601"));
    try std.testing.expectError(error.InvalidUuid, vless.parseUuid("de305d54-75b4-431b-adb2-eb6b9e5460140"));
    try std.testing.expectError(error.InvalidUuid, vless.parseUuid("de305d54_75b4-431b-adb2-eb6b9e546014"));
    try std.testing.expectError(error.InvalidUuid, vless.parseUuid("de305d54-75b4431b-adb2-eb6b9e546014--"));
    try std.testing.expectError(error.InvalidUuid, vless.parseUuid("gg305d54-75b4-431b-adb2-eb6b9e546014"));
}

test "vless uuid: deterministic SHA-1 UUIDv5 matching Xray-core" {
    // SHA-1("a") = 86f7e437faa5a7fce15d1ddcb9eaeaea377667b8
    // byte[6] = (0xfc & 0x0f) | 0x50 = 0x5c, byte[8] = (0xe1 & 0x3f) | 0x80 = 0xa1
    const u_a = try vless.uuidFromString("a");
    try std.testing.expectEqual([16]u8{
        0x86, 0xf7, 0xe4, 0x37,
        0xfa, 0xa5, 0x57, 0xfc,
        0xa1, 0x5d, 0x1d, 0xdc,
        0xb9, 0xea, 0xea, 0xea,
    }, u_a);
    try std.testing.expect(vless.eqlUuid(u_a, try vless.parseUuidOrString("a")));

    // 30-char max length string succeeds
    const s30 = "123456789012345678901234567890";
    const u_30 = try vless.uuidFromString(s30);
    try std.testing.expectEqual(@as(u8, 0x50), u_30[6] & 0xf0);
    try std.testing.expectEqual(@as(u8, 0x80), u_30[8] & 0xc0);
    try std.testing.expect(vless.eqlUuid(u_30, try vless.uuidFromString(s30)));

    // 0-char and 31-char strings fail
    try std.testing.expectError(error.InvalidUuidStringLength, vless.uuidFromString(""));
    try std.testing.expectError(error.InvalidUuidStringLength, vless.uuidFromString("1234567890123456789012345678901"));
    try std.testing.expectError(error.InvalidUuidStringLength, vless.parseUuidOrString(""));
    try std.testing.expectError(error.InvalidUuidStringLength, vless.parseUuidOrString("1234567890123456789012345678901"));
}

test "vless request/response roundtrip for IPv4, IPv6, Domain, TCP, UDP" {
    const uuid = try vless.parseUuid("b831381d-6324-4d53-ad4f-8cda48b30811");
    const cases = [_]struct {
        cmd: vless.Command,
        ep: address.Endpoint,
        expected_atyp: u8,
        expected_len: usize,
    }{
        .{
            .cmd = .tcp,
            .ep = .{ .addr = .{ .ipv4 = .{ 192, 0, 2, 10 } }, .port = 443 },
            .expected_atyp = 0x01,
            .expected_len = 26,
        },
        .{
            .cmd = .udp,
            .ep = .{ .addr = .{ .ipv6 = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } }, .port = 5353 },
            .expected_atyp = 0x03,
            .expected_len = 38,
        },
        .{
            .cmd = .tcp,
            .ep = .{ .addr = .{ .domain = try address.DomainName.init("proxy.virm.dev") }, .port = 8443 },
            .expected_atyp = 0x02,
            .expected_len = 37,
        },
    };

    var buf: [512]u8 = undefined;
    for (cases) |tc| {
        const req = vless.VlessRequest{
            .uuid = uuid,
            .command = tc.cmd,
            .endpoint = tc.ep,
        };
        const wire = try vless.encodeRequest(&buf, req);
        try std.testing.expectEqual(tc.expected_len, wire.len);
        try std.testing.expectEqual(@as(u8, 0x00), wire[0]);
        try std.testing.expectEqual(@as(u8, 0x00), wire[17]);
        try std.testing.expectEqual(@backingInt(tc.cmd), wire[18]);
        // Port is big-endian before ATYP
        try std.testing.expectEqual(tc.ep.port, std.mem.readInt(u16, wire[19..21], .big));
        try std.testing.expectEqual(tc.expected_atyp, wire[21]);

        switch (vless.parseRequest(wire)) {
            .done => |res| {
                try std.testing.expectEqual(tc.expected_len, res.consumed);
                try std.testing.expect(vless.eqlUuid(uuid, res.request.uuid));
                try std.testing.expectEqual(tc.cmd, res.request.command);
                try std.testing.expectEqual(tc.ep.port, res.request.endpoint.port);
                try std.testing.expect(tc.ep.addr.eql(res.request.endpoint.addr));
            },
            else => return error.TestUnexpectedResult,
        }
    }

    const resp = vless.encodeResponse();
    try std.testing.expectEqualSlices(u8, &.{ 0x00, 0x00 }, &resp);
    switch (vless.parseResponse(&resp)) {
        .done => |d| try std.testing.expectEqual(@as(usize, 2), d.consumed),
        else => return error.TestUnexpectedResult,
    }
}

test "vless incremental parser: byte-by-byte and chunked with trailing payload" {
    const uuid = try vless.parseUuid("de305d54-75b4-431b-adb2-eb6b9e546014");
    const req = vless.VlessRequest{
        .uuid = uuid,
        .command = .tcp,
        .endpoint = .{
            .addr = .{ .domain = try address.DomainName.init("api.example.org") },
            .port = 443,
        },
    };

    var wire_with_payload: [512]u8 = undefined;
    const hdr = try vless.encodeRequest(&wire_with_payload, req);
    const hdr_len = hdr.len;
    const trailing = "GET / HTTP/1.1\r\n";
    @memcpy(wire_with_payload[hdr_len .. hdr_len + trailing.len], trailing);
    const full = wire_with_payload[0 .. hdr_len + trailing.len];

    // Fast path: full header + trailing payload in one feed()
    var fast_parser = vless.VlessRequestParser.init();
    switch (fast_parser.feed(full)) {
        .done => |d| {
            try std.testing.expectEqual(hdr_len, d.consumed);
            try std.testing.expectEqualStrings(trailing, full[d.consumed..]);
            try std.testing.expect(fast_parser.isDone());
        },
        else => return error.TestUnexpectedResult,
    }
    // Feeding after done returns invalid_state
    switch (fast_parser.feed("extra")) {
        .err => |e| try std.testing.expectEqual(vless.ProtocolError.invalid_state, e.code),
        else => return error.TestUnexpectedResult,
    }

    // Byte-by-byte up to last byte, then last header byte + trailing payload together
    var inc_parser = vless.VlessRequestParser.init();
    for (full[0 .. hdr_len - 1]) |b| {
        try std.testing.expect(inc_parser.feed(&.{b}) == .need_more);
    }
    const tail_chunk = full[hdr_len - 1 ..];
    switch (inc_parser.feed(tail_chunk)) {
        .done => |d| {
            try std.testing.expectEqual(@as(usize, 1), d.consumed);
            try std.testing.expectEqualStrings(trailing, tail_chunk[d.consumed..]);
            try std.testing.expect(vless.eqlUuid(uuid, d.request.uuid));
            try std.testing.expectEqual(@as(u16, 443), d.request.endpoint.port);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "vless negative tests: bad version, unsupported addons, bad command, bad atyp, truncated" {
    const uuid = try vless.parseUuid("de305d54-75b4-431b-adb2-eb6b9e546014");
    var valid_buf: [64]u8 = undefined;
    const valid = try vless.encodeRequest(&valid_buf, .{
        .uuid = uuid,
        .command = .tcp,
        .endpoint = .{ .addr = .{ .ipv4 = .{ 1, 1, 1, 1 } }, .port = 80 },
    });

    // Bad version
    var bad_ver: [64]u8 = undefined;
    @memcpy(bad_ver[0..valid.len], valid);
    bad_ver[0] = 0x01;
    var p = vless.VlessRequestParser.init();
    switch (p.feed(bad_ver[0..valid.len])) {
        .err => |e| try std.testing.expectEqual(vless.ProtocolError.unsupported_version, e.code),
        else => return error.TestUnexpectedResult,
    }

    // Unsupported non-empty addons (e.g. flow)
    var bad_addons: [64]u8 = undefined;
    @memcpy(bad_addons[0..valid.len], valid);
    bad_addons[17] = 0x05;
    p.reset();
    switch (p.feed(bad_addons[0..valid.len])) {
        .err => |e| try std.testing.expectEqual(vless.ProtocolError.unsupported_addons, e.code),
        else => return error.TestUnexpectedResult,
    }

    // Unsupported command (Mux 0x03 and unknown 0x09)
    for ([_]u8{ 0x03, 0x09 }) |bad_cmd| {
        var buf: [64]u8 = undefined;
        @memcpy(buf[0..valid.len], valid);
        buf[18] = bad_cmd;
        p.reset();
        switch (p.feed(buf[0..valid.len])) {
            .err => |e| try std.testing.expectEqual(vless.ProtocolError.unsupported_command, e.code),
            else => return error.TestUnexpectedResult,
        }
    }

    // Unsupported ATYP (e.g. SOCKS5 IPv6 0x04 instead of VLESS 0x03)
    var bad_atyp: [64]u8 = undefined;
    @memcpy(bad_atyp[0..valid.len], valid);
    bad_atyp[21] = 0x04;
    p.reset();
    switch (p.feed(bad_atyp[0..valid.len])) {
        .err => |e| try std.testing.expectEqual(vless.ProtocolError.unsupported_address_type, e.code),
        else => return error.TestUnexpectedResult,
    }

    // Zero-length domain
    var bad_domain: [64]u8 = undefined;
    @memcpy(bad_domain[0..valid.len], valid);
    bad_domain[21] = 0x02;
    bad_domain[22] = 0x00;
    p.reset();
    switch (p.feed(bad_domain[0..23])) {
        .err => |e| try std.testing.expectEqual(vless.ProtocolError.malformed_domain, e.code),
        else => return error.TestUnexpectedResult,
    }

    // Truncated header + EOF
    p.reset();
    try std.testing.expect(p.feed(valid[0..10]) == .need_more);
    switch (p.feedEof()) {
        .err => |e| try std.testing.expectEqual(vless.ProtocolError.unexpected_eof, e.code),
        else => return error.TestUnexpectedResult,
    }

    // Response negative cases
    try std.testing.expect(vless.parseResponse(&.{}) == .need_more);
    try std.testing.expect(vless.parseResponse(&.{0x00}) == .need_more);
    switch (vless.parseResponse(&.{ 0x01, 0x00 })) {
        .err => |e| try std.testing.expectEqual(vless.ProtocolError.unsupported_version, e.code),
        else => return error.TestUnexpectedResult,
    }
    switch (vless.parseResponse(&.{ 0x00, 0x02, 0xaa, 0xbb })) {
        .err => |e| try std.testing.expectEqual(vless.ProtocolError.unsupported_addons, e.code),
        else => return error.TestUnexpectedResult,
    }
}

test "vless udp framing: roundtrip, max 16384B, multi-frame stream, and oversized rejection" {
    var stream_buf: [2 + vless.MAX_UDP_PAYLOAD_LEN + 64]u8 = undefined;

    // Empty payload frame (2 bytes: 0x00, 0x00)
    const n0 = try vless.encodeUdpFrame("", &stream_buf);
    try std.testing.expectEqual(@as(usize, 2), n0);

    // Normal payload frame
    const p1 = "DNS_QUERY_PAYLOAD";
    const n1 = try vless.encodeUdpFrame(p1, stream_buf[n0..]);

    // Max-size 16384B payload frame
    var max_payload: [vless.MAX_UDP_PAYLOAD_LEN]u8 = undefined;
    @memset(&max_payload, 0x5a);
    const n2 = try vless.encodeUdpFrame(&max_payload, stream_buf[n0 + n1 ..]);
    try std.testing.expectEqual(@as(usize, 2 + vless.MAX_UDP_PAYLOAD_LEN), n2);

    const total = n0 + n1 + n2;
    var dec = vless.UdpFrameDecoder.init();

    // Decode all 3 back-to-back frames from stream_buf
    var off: usize = 0;
    switch (dec.feed(stream_buf[off..total])) {
        .frame => |f| {
            try std.testing.expectEqual(@as(usize, 0), f.payload.len);
            off += f.consumed;
        },
        else => return error.TestUnexpectedResult,
    }
    switch (dec.feed(stream_buf[off..total])) {
        .frame => |f| {
            try std.testing.expectEqualStrings(p1, f.payload);
            off += f.consumed;
        },
        else => return error.TestUnexpectedResult,
    }
    switch (dec.feed(stream_buf[off..total])) {
        .frame => |f| {
            try std.testing.expectEqual(vless.MAX_UDP_PAYLOAD_LEN, f.payload.len);
            try std.testing.expect(std.mem.eql(u8, &max_payload, f.payload));
            off += f.consumed;
        },
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(total, off);

    // Partial frame across 1-byte header + chunked payload
    dec.reset();
    const frame_slice = stream_buf[n0 .. n0 + n1];
    try std.testing.expect(dec.feed(frame_slice[0..1]) == .need_more);
    try std.testing.expect(dec.feed(frame_slice[1..5]) == .need_more);
    switch (dec.feed(frame_slice[5..])) {
        .frame => |f| {
            try std.testing.expectEqualStrings(p1, f.payload);
            try std.testing.expectEqual(frame_slice.len - 5, f.consumed);
        },
        else => return error.TestUnexpectedResult,
    }

    // Oversized (> 16384B) rejected by both encoder and decoder
    var oversized: [vless.MAX_UDP_PAYLOAD_LEN + 1]u8 = undefined;
    try std.testing.expectError(error.FrameTooLarge, vless.encodeUdpFrame(&oversized, &stream_buf));

    dec.reset();
    try std.testing.expect(dec.feed(&.{0x40}) == .need_more);
    switch (dec.feed(&.{ 0x01, 0xff })) {
        .err => |e| try std.testing.expectEqual(vless.ProtocolError.frame_too_large, e.code),
        else => return error.TestUnexpectedResult,
    }
}
