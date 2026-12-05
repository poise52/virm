const std = @import("std");
const virm = @import("virm");
const sys = virm.sys;
const vless = virm.protocol.vless;
const vless_adapter = virm.adapter.vless;
const VlessServer = vless_adapter.VlessServer;
const VlessOutboundConn = vless_adapter.VlessOutboundConn;
const VlessOutboundOptions = vless_adapter.VlessOutboundOptions;
const SecurityPool = virm.SecurityPool;
const Poller = virm.Poller;
const Router = virm.Router;
const net = @import("test_net.zig");
const address = struct {
    pub const Endpoint = vless.Endpoint;
    pub const DomainName = vless.DomainName;
};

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

fn runVlessTcpEchoRoundtrip(use_tls: bool) !void {
    const alloc = std.testing.allocator;
    const uuid1 = try vless.parseUuid("de305d54-75b4-431b-adb2-eb6b9e546014");
    const uuid2 = try vless.parseUuidOrString("alice");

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
        .users = &.{ uuid1, uuid2 },
        .tls = .{
            .enabled = use_tls,
            .cert_pem = if (use_tls) TEST_CERT_PEM else null,
            .key_pem = if (use_tls) TEST_KEY_PEM else null,
        },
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
        .uuid = uuid2,
        .tls = .{
            .enabled = use_tls,
            .sni = "virm.test",
            .ca_bundle_pem = TEST_CA_PEM,
            .use_system_ca = false,
        },
    };
    const target_ep = address.Endpoint{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = echo_listener.port };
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
    for (send_buf, 0..) |*b, i| b.* = @intCast((i * 17 + 3) & 0xFF);

    const recv_buf = try alloc.alloc(u8, payload_len);
    defer alloc.free(recv_buf);

    // Send 20 KiB through VLESS outbound -> VLESS server -> echo_fd -> back to VLESS outbound.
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

test "vless loopback raw tcp: multi-user UUIDs, 20 KiB payload, and open-FD parity" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    try runVlessTcpEchoRoundtrip(false);
}

test "vless loopback tls: 20 KiB payload, close_notify teardown, and open-FD parity" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    if (!virm.security.pool.tls_enabled) return;
    try runVlessTcpEchoRoundtrip(true);
}

fn runVlessUdpEchoRoundtrip(use_tls: bool) !void {
    const alloc = std.testing.allocator;
    const uuid = try vless.parseUuid("de305d54-75b4-431b-adb2-eb6b9e546014");

    const vless_listener = try net.createLoopbackListener();
    defer sys.closeSocket(vless_listener.fd);

    const udp_echo_fd = try sys.createNonBlockingUdpSocket(.ipv4);
    defer sys.closeSocket(udp_echo_fd);
    const udp_sa = sys.SockAddr.fromIp4(.{ 127, 0, 0, 1 }, 0);
    try sys.bindSocket(udp_echo_fd, udp_sa.asSockAddr(), udp_sa.len);
    const udp_bound = try sys.getLocalAddr(udp_echo_fd);
    const udp_port = udp_bound.getPort() orelse return error.InvalidPort;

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
    };
    const target_ep = address.Endpoint{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = udp_port };
    const token: virm.runtime.poller.EventToken = .{ .kind = .tcp_session, .role = .client, .gen = 1, .slot = 0 };

    var conn = VlessOutboundConn{};
    try conn.startConnect(pool_ptr, &client_poller, token, target_ep, .udp, out_opts);
    defer conn.deinit(pool_ptr, &client_poller);

    try stepOutboundUntilReady(&server, &conn, pool_ptr, &client_poller, out_opts);

    const payload = "VLESS_STD_UDP_ECHO_1234";
    var frame_buf: [128]u8 = undefined;
    const frame_len = try vless.encodeUdpFrame(payload, &frame_buf);

    var frame_off: usize = 0;
    var dec = vless.UdpFrameDecoder.init();
    var echoed = false;
    var got_reply = false;
    var iters: usize = 0;
    while (!got_reply and iters < 2000) : (iters += 1) {
        _ = try server.step(1);

        if (frame_off < frame_len) {
            switch (try conn.write(pool_ptr, frame_buf[frame_off..frame_len])) {
                .written => |n| frame_off += n,
                .want_read, .want_write => {},
            }
        }
        if (!echoed) {
            var dgram: [256]u8 = undefined;
            switch (try sys.recvFrom(udp_echo_fd, &dgram)) {
                .Ok => |ok| {
                    try std.testing.expectEqualStrings(payload, dgram[0..ok.len]);
                    _ = try sys.sendTo(udp_echo_fd, dgram[0..ok.len], ok.addr.asSockAddr(), ok.addr.len);
                    echoed = true;
                },
                .WouldBlock, .Truncated => {},
            }
        }
        var rbuf: [256]u8 = undefined;
        switch (try conn.read(pool_ptr, &rbuf)) {
            .data => |n| {
                switch (dec.feed(rbuf[0..n])) {
                    .frame => |f| {
                        try std.testing.expectEqualStrings(payload, f.payload);
                        got_reply = true;
                    },
                    .need_more => {},
                    .err => return error.TestUnexpectedResult,
                }
            },
            .want_read, .want_write => {},
            .eof => break,
        }
    }
    try std.testing.expect(echoed);
    try std.testing.expect(got_reply);

    try closeOutboundGraceful(&server, &conn, pool_ptr, &client_poller, out_opts);
}

test "vless loopback std udp (0x02): raw tcp and tls datagram echo + open-FD parity" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    try runVlessUdpEchoRoundtrip(false);
    if (virm.security.pool.tls_enabled) {
        try runVlessUdpEchoRoundtrip(true);
    }
}

test "vless inbound rejects invalid UUID without response + open-FD parity" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    const valid_uuid = try vless.parseUuid("de305d54-75b4-431b-adb2-eb6b9e546014");
    const wrong_uuid = try vless.parseUuid("00000000-0000-0000-0000-000000000001");

    const listener = try net.createLoopbackListener();
    defer sys.closeSocket(listener.fd);

    const cfg: virm.WorkerConfig = .{
        .budgets = .{
            .workers = 1,
            .pool_blocks = 16,
            .tcp_sessions = 8,
            .udp_associations = 2,
            .handshakes = 4,
            .security_slots = 2,
        },
    };
    const router = Router.initStatic(&.{}, .direct);
    var server = try VlessServer.init(std.testing.allocator, listener.fd, router, cfg, .{
        .users = &.{valid_uuid},
    });
    defer server.deinit();

    const client_fd = try net.connectLoopback(listener.port);
    defer sys.closeSocket(client_fd);

    var req_buf: [64]u8 = undefined;
    const req = try vless.encodeRequest(&req_buf, .{
        .uuid = wrong_uuid,
        .command = .tcp,
        .endpoint = .{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = 80 },
    });
    try net.writeAll(client_fd, &server, req);

    var resp_buf: [16]u8 = undefined;
    var closed = false;
    var iters: usize = 0;
    while (iters < 500) : (iters += 1) {
        _ = try server.step(1);
        const r = sys.readSocket(client_fd, &resp_buf) catch {
            closed = true;
            break;
        };
        switch (r) {
            .Ok => |n| {
                if (n == 0) {
                    closed = true;
                    break;
                }
                return error.UnexpectedResponse;
            },
            .Eof, .Reset => {
                closed = true;
                break;
            },
            .WouldBlock => {},
        }
    }
    try std.testing.expect(closed);
    try std.testing.expectEqual(@as(u32, 0), server.activeSessions());
}

test "vless config JSON parsing for inbound, outbound, and tls fields" {
    const json =
        \\{
        \\  "profile": "openwrt_tiny",
        \\  "inbounds": [
        \\    {
        \\      "tag": "vless-in",
        \\      "protocol": "vless",
        \\      "listen": "127.0.0.1:8443",
        \\      "security": "tls",
        \\      "users": ["de305d54-75b4-431b-adb2-eb6b9e546014", "alice"],
        \\      "tls": {
        \\        "enabled": true,
        \\        "alpn": ["h2", "http/1.1"],
        \\        "cert_path": "/etc/virm/cert.pem",
        \\        "key_path": "/etc/virm/key.pem"
        \\      }
        \\    }
        \\  ],
        \\  "outbounds": [
        \\    {
        \\      "tag": "vless-out",
        \\      "protocol": "vless",
        \\      "server_addr": "proxy.example.com:443",
        \\      "uuid": "de305d54-75b4-431b-adb2-eb6b9e546014",
        \\      "tls": {
        \\        "enabled": true,
        \\        "sni": "proxy.example.com",
        \\        "ca_path": "/etc/virm/ca.pem"
        \\      }
        \\    }
        \\  ],
        \\  "default_outbound": "vless-out"
        \\}
    ;

    const caps = virm.core.capability.CompiledCapabilities{
        .has_vless = true,
        .has_tls = true,
        .os = .linux,
    };
    const snap = try virm.core.config.loadFromJson(std.testing.allocator, json, caps);
    defer snap.deinit();

    try std.testing.expectEqual(@as(usize, 1), snap.engine.inbounds.len);
    try std.testing.expectEqual(@as(usize, 2), snap.engine.inbounds[0].users.len);
    try std.testing.expect(snap.engine.inbounds[0].tls.enabled);
    try std.testing.expectEqualStrings("/etc/virm/cert.pem", snap.engine.inbounds[0].tls.cert_path.?);
    try std.testing.expectEqualStrings("proxy.example.com:443", snap.engine.outbounds[0].server_addr.?);
    try std.testing.expectEqualStrings("proxy.example.com", snap.engine.outbounds[0].tls.sni.?);
}
