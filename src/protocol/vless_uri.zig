const std = @import("std");

pub const TransportType = enum {
    raw,
    ws,
    httpupgrade,
    h2,
    grpc,
    xhttp,

    pub fn fromString(s: []const u8) ?TransportType {
        if (std.mem.eql(u8, s, "raw") or std.mem.eql(u8, s, "tcp")) return .raw;
        if (std.mem.eql(u8, s, "ws")) return .ws;
        if (std.mem.eql(u8, s, "httpupgrade")) return .httpupgrade;
        if (std.mem.eql(u8, s, "h2") or std.mem.eql(u8, s, "http")) return .h2;
        if (std.mem.eql(u8, s, "grpc")) return .grpc;
        if (std.mem.eql(u8, s, "xhttp") or std.mem.eql(u8, s, "splithttp")) return .xhttp;
        return null;
    }
};

pub const SecurityType = enum {
    none,
    tls,
    reality,

    pub fn fromString(s: []const u8) ?SecurityType {
        if (std.mem.eql(u8, s, "none")) return .none;
        if (std.mem.eql(u8, s, "tls")) return .tls;
        if (std.mem.eql(u8, s, "reality")) return .reality;
        return null;
    }
};

pub const TransportMode = enum {
    gun,
    multi,
    auto,
    stream_one,
    stream_up,
    packet_up,

    pub fn fromString(s: []const u8) ?TransportMode {
        if (std.mem.eql(u8, s, "gun")) return .gun;
        if (std.mem.eql(u8, s, "multi")) return .multi;
        if (std.mem.eql(u8, s, "auto")) return .auto;
        if (std.mem.eql(u8, s, "stream-one")) return .stream_one;
        if (std.mem.eql(u8, s, "stream-up")) return .stream_up;
        if (std.mem.eql(u8, s, "packet-up")) return .packet_up;
        return null;
    }
};

pub const ParseError = error{
    InvalidScheme,
    MissingUuid,
    InvalidUuid,
    InvalidHost,
    MissingPort,
    InvalidPort,
    InvalidPercentEncoding,
    UnsupportedTransport,
    UnsupportedSecurity,
    UnsupportedMode,
    InvalidEarlyData,
    OutOfMemory,
};

pub const VlessUri = struct {
    uuid: [16]u8,
    host: []const u8,
    port: u16,
    transport: TransportType = .raw,
    security: SecurityType = .none,
    sni: ?[]const u8 = null,
    host_header: ?[]const u8 = null,
    path: ?[]const u8 = null,
    service_name: ?[]const u8 = null,
    mode: ?TransportMode = null,
    alpn: []const []const u8 = &.{},
    fp: ?[]const u8 = null,
    pbk: ?[]const u8 = null,
    sid: ?[]const u8 = null,
    flow: ?[]const u8 = null,
    encryption: ?[]const u8 = null,
    authority: ?[]const u8 = null,
    ed: ?u32 = null,
    tag: ?[]const u8 = null,

    pub fn deinit(self: *VlessUri, allocator: std.mem.Allocator) void {
        allocator.free(self.host);
        if (self.sni) |v| allocator.free(v);
        if (self.host_header) |v| allocator.free(v);
        if (self.path) |v| allocator.free(v);
        if (self.service_name) |v| allocator.free(v);
        for (self.alpn) |item| allocator.free(item);
        if (self.alpn.len > 0) allocator.free(self.alpn);
        if (self.fp) |v| allocator.free(v);
        if (self.pbk) |v| allocator.free(v);
        if (self.sid) |v| allocator.free(v);
        if (self.flow) |v| allocator.free(v);
        if (self.encryption) |v| allocator.free(v);
        if (self.authority) |v| allocator.free(v);
        if (self.tag) |v| allocator.free(v);
        self.* = undefined;
    }
};

pub fn parse(allocator: std.mem.Allocator, raw_uri: []const u8) ParseError!VlessUri {
    const prefix = "vless://";
    if (raw_uri.len <= prefix.len or !std.mem.eql(u8, raw_uri[0..prefix.len], prefix)) {
        return error.InvalidScheme;
    }

    var rest = raw_uri[prefix.len..];

    var raw_tag: ?[]const u8 = null;
    if (std.mem.indexOfScalar(u8, rest, '#')) |hash_idx| {
        raw_tag = rest[hash_idx + 1 ..];
        rest = rest[0..hash_idx];
    }

    var raw_query: ?[]const u8 = null;
    if (std.mem.indexOfScalar(u8, rest, '?')) |q_idx| {
        raw_query = rest[q_idx + 1 ..];
        rest = rest[0..q_idx];
    }

    const at_idx = std.mem.indexOfScalar(u8, rest, '@') orelse return error.MissingUuid;
    const raw_uuid = rest[0..at_idx];
    if (raw_uuid.len == 0) return error.MissingUuid;
    const uuid = try parseUuid(raw_uuid);

    const authority = rest[at_idx + 1 ..];
    const host_port = try parseHostPort(authority);

    const decoded_host = try percentDecode(allocator, host_port.host);
    errdefer allocator.free(decoded_host);
    if (decoded_host.len == 0) return error.InvalidHost;

    var result = VlessUri{
        .uuid = uuid,
        .host = decoded_host,
        .port = host_port.port,
    };
    errdefer {
        result.host = &.{};
        result.deinit(allocator);
    }

    if (raw_tag) |t| {
        result.tag = try percentDecode(allocator, t);
    }

    if (raw_query) |q| {
        var pairs = std.mem.splitScalar(u8, q, '&');
        while (pairs.next()) |pair| {
            if (pair.len == 0) continue;
            const eq_idx = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
            const key = pair[0..eq_idx];
            const raw_val = pair[eq_idx + 1 ..];

            if (std.mem.eql(u8, key, "type")) {
                const val = try percentDecode(allocator, raw_val);
                defer allocator.free(val);
                result.transport = TransportType.fromString(val) orelse return error.UnsupportedTransport;
            } else if (std.mem.eql(u8, key, "security")) {
                const val = try percentDecode(allocator, raw_val);
                defer allocator.free(val);
                result.security = SecurityType.fromString(val) orelse return error.UnsupportedSecurity;
            } else if (std.mem.eql(u8, key, "sni")) {
                try replaceOptField(allocator, &result.sni, raw_val);
            } else if (std.mem.eql(u8, key, "host")) {
                try replaceOptField(allocator, &result.host_header, raw_val);
            } else if (std.mem.eql(u8, key, "path")) {
                try replaceOptField(allocator, &result.path, raw_val);
            } else if (std.mem.eql(u8, key, "serviceName")) {
                try replaceOptField(allocator, &result.service_name, raw_val);
            } else if (std.mem.eql(u8, key, "mode")) {
                const val = try percentDecode(allocator, raw_val);
                defer allocator.free(val);
                result.mode = TransportMode.fromString(val) orelse return error.UnsupportedMode;
            } else if (std.mem.eql(u8, key, "alpn")) {
                const decoded_alpn = try percentDecode(allocator, raw_val);
                defer allocator.free(decoded_alpn);
                const new_alpn = try splitAlpn(allocator, decoded_alpn);
                for (result.alpn) |item| allocator.free(item);
                if (result.alpn.len > 0) allocator.free(result.alpn);
                result.alpn = new_alpn;
            } else if (std.mem.eql(u8, key, "fp")) {
                try replaceOptField(allocator, &result.fp, raw_val);
            } else if (std.mem.eql(u8, key, "pbk")) {
                try replaceOptField(allocator, &result.pbk, raw_val);
            } else if (std.mem.eql(u8, key, "sid")) {
                try replaceOptField(allocator, &result.sid, raw_val);
            } else if (std.mem.eql(u8, key, "flow")) {
                try replaceOptField(allocator, &result.flow, raw_val);
            } else if (std.mem.eql(u8, key, "encryption")) {
                try replaceOptField(allocator, &result.encryption, raw_val);
            } else if (std.mem.eql(u8, key, "authority")) {
                try replaceOptField(allocator, &result.authority, raw_val);
            } else if (std.mem.eql(u8, key, "ed")) {
                const val = try percentDecode(allocator, raw_val);
                defer allocator.free(val);
                result.ed = std.fmt.parseInt(u32, val, 10) catch return error.InvalidEarlyData;
            }
        }
    }

    return result;
}

fn replaceOptField(allocator: std.mem.Allocator, dst: *?[]const u8, raw_val: []const u8) ParseError!void {
    const decoded = try percentDecode(allocator, raw_val);
    if (dst.*) |old| allocator.free(old);
    dst.* = decoded;
}

fn splitAlpn(allocator: std.mem.Allocator, decoded: []const u8) ParseError![]const []const u8 {
    if (decoded.len == 0) return &.{};

    var count: usize = 0;
    var count_it = std.mem.splitScalar(u8, decoded, ',');
    while (count_it.next()) |item| {
        if (item.len > 0) count += 1;
    }
    if (count == 0) return &.{};

    const out = try allocator.alloc([]const u8, count);
    var filled: usize = 0;
    errdefer {
        for (out[0..filled]) |item| allocator.free(item);
        allocator.free(out);
    }

    var it = std.mem.splitScalar(u8, decoded, ',');
    while (it.next()) |item| {
        if (item.len == 0) continue;
        out[filled] = try allocator.dupe(u8, item);
        filled += 1;
    }
    return out;
}

const HostPort = struct {
    host: []const u8,
    port: u16,
};

fn parseHostPort(authority: []const u8) ParseError!HostPort {
    if (authority.len == 0) return error.InvalidHost;

    var host_slice: []const u8 = undefined;
    var port_slice: []const u8 = undefined;

    if (authority[0] == '[') {
        const close_bracket = std.mem.indexOfScalar(u8, authority, ']') orelse return error.InvalidHost;
        host_slice = authority[1..close_bracket];
        if (host_slice.len == 0) return error.InvalidHost;
        const after_bracket = authority[close_bracket + 1 ..];
        if (after_bracket.len == 0 or after_bracket[0] != ':') return error.MissingPort;
        port_slice = after_bracket[1..];
    } else {
        const colon_idx = std.mem.lastIndexOfScalar(u8, authority, ':') orelse return error.MissingPort;
        host_slice = authority[0..colon_idx];
        if (host_slice.len == 0) return error.InvalidHost;
        if (std.mem.indexOfScalar(u8, host_slice, ':') != null) return error.InvalidHost;
        port_slice = authority[colon_idx + 1 ..];
    }

    if (port_slice.len == 0) return error.MissingPort;
    const port = std.fmt.parseInt(u16, port_slice, 10) catch return error.InvalidPort;
    if (port == 0) return error.InvalidPort;

    return .{ .host = host_slice, .port = port };
}

pub fn percentDecode(allocator: std.mem.Allocator, input: []const u8) ParseError![]u8 {
    var out = try allocator.alloc(u8, input.len);
    errdefer allocator.free(out);

    var i: usize = 0;
    var w: usize = 0;
    while (i < input.len) {
        if (input[i] == '%') {
            if (i + 2 >= input.len) return error.InvalidPercentEncoding;
            const byte = parseHexByte(input[i + 1], input[i + 2]) orelse return error.InvalidPercentEncoding;
            out[w] = byte;
            w += 1;
            i += 3;
        } else {
            out[w] = input[i];
            w += 1;
            i += 1;
        }
    }
    return allocator.realloc(out, w);
}

fn parseUuid(text: []const u8) ParseError![16]u8 {
    var out: [16]u8 = undefined;
    switch (text.len) {
        32 => {
            for (0..16) |i| {
                out[i] = parseHexByte(text[i * 2], text[i * 2 + 1]) orelse return error.InvalidUuid;
            }
            return out;
        },
        36 => {
            if (text[8] != '-' or text[13] != '-' or text[18] != '-' or text[23] != '-') {
                return error.InvalidUuid;
            }
            const hex_offsets = [16]usize{
                0,  2,  4,  6,
                9,  11, 14, 16,
                19, 21, 24, 26,
                28, 30, 32, 34,
            };
            for (hex_offsets, 0..) |pos, i| {
                out[i] = parseHexByte(text[pos], text[pos + 1]) orelse return error.InvalidUuid;
            }
            return out;
        },
        else => return error.InvalidUuid,
    }
}

fn parseHexByte(hi: u8, lo: u8) ?u8 {
    const h = hexDigit(hi) orelse return null;
    const l = hexDigit(lo) orelse return null;
    return (h << 4) | l;
}

fn hexDigit(c: u8) ?u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        'A'...'F' => c - 'A' + 10,
        else => null,
    };
}

test "parse minimal raw none vless uri" {
    const uri = "vless://00000000-0000-0000-0000-000000000001@example.com:443";
    var parsed = try parse(std.testing.allocator, uri);
    defer parsed.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(u8, 0x01), parsed.uuid[15]);
    try std.testing.expectEqualStrings("example.com", parsed.host);
    try std.testing.expectEqual(@as(u16, 443), parsed.port);
    try std.testing.expectEqual(TransportType.raw, parsed.transport);
    try std.testing.expectEqual(SecurityType.none, parsed.security);
    try std.testing.expectEqual(@as(usize, 0), parsed.alpn.len);
    try std.testing.expect(parsed.tag == null);
}

test "parse reality vision with ipv6 and tag" {
    const uri = "vless://11111111222233334444555566667777@[2001:db8::1]:8443?type=tcp&security=reality&sni=example.com&fp=chrome&pbk=abc%2Bdef%2F123%3D&sid=deadbeef&flow=xtls-rprx-vision&encryption=none#Edge%20Node%201";
    var parsed = try parse(std.testing.allocator, uri);
    defer parsed.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(u8, 0x11), parsed.uuid[0]);
    try std.testing.expectEqual(@as(u8, 0x77), parsed.uuid[15]);
    try std.testing.expectEqualStrings("2001:db8::1", parsed.host);
    try std.testing.expectEqual(@as(u16, 8443), parsed.port);
    try std.testing.expectEqual(TransportType.raw, parsed.transport);
    try std.testing.expectEqual(SecurityType.reality, parsed.security);
    try std.testing.expectEqualStrings("example.com", parsed.sni.?);
    try std.testing.expectEqualStrings("chrome", parsed.fp.?);
    try std.testing.expectEqualStrings("abc+def/123=", parsed.pbk.?);
    try std.testing.expectEqualStrings("deadbeef", parsed.sid.?);
    try std.testing.expectEqualStrings("xtls-rprx-vision", parsed.flow.?);
    try std.testing.expectEqualStrings("none", parsed.encryption.?);
    try std.testing.expectEqualStrings("Edge Node 1", parsed.tag.?);
}

test "parse ws and httpupgrade with percent-encoded path host alpn and ed" {
    const ws_uri = "vless://22222222-2222-2222-2222-222222222222@example.com:443?type=ws&security=tls&sni=cdn.example.com&host=ws.example.com&path=%2Fws%2Fv1%3Ftoken%3D1&alpn=h2%2Chttp%2F1.1&ed=2048#WS%3ATLS";
    var ws_parsed = try parse(std.testing.allocator, ws_uri);
    defer ws_parsed.deinit(std.testing.allocator);

    try std.testing.expectEqual(TransportType.ws, ws_parsed.transport);
    try std.testing.expectEqual(SecurityType.tls, ws_parsed.security);
    try std.testing.expectEqualStrings("cdn.example.com", ws_parsed.sni.?);
    try std.testing.expectEqualStrings("ws.example.com", ws_parsed.host_header.?);
    try std.testing.expectEqualStrings("/ws/v1?token=1", ws_parsed.path.?);
    try std.testing.expectEqual(@as(usize, 2), ws_parsed.alpn.len);
    try std.testing.expectEqualStrings("h2", ws_parsed.alpn[0]);
    try std.testing.expectEqualStrings("http/1.1", ws_parsed.alpn[1]);
    try std.testing.expectEqual(@as(u32, 2048), ws_parsed.ed.?);
    try std.testing.expectEqualStrings("WS:TLS", ws_parsed.tag.?);

    const hu_uri = "vless://22222222-2222-2222-2222-222222222222@example.com:80?type=httpupgrade&security=none&host=example.com&path=%2Fupgrade";
    var hu_parsed = try parse(std.testing.allocator, hu_uri);
    defer hu_parsed.deinit(std.testing.allocator);

    try std.testing.expectEqual(TransportType.httpupgrade, hu_parsed.transport);
    try std.testing.expectEqual(SecurityType.none, hu_parsed.security);
    try std.testing.expectEqualStrings("/upgrade", hu_parsed.path.?);
}

test "parse h2 grpc and xhttp transports with modes" {
    const h2_uri = "vless://33333333-3333-3333-3333-333333333333@example.com:443?type=http&security=tls&host=h2.example.com&path=%2Fh2path";
    var h2_parsed = try parse(std.testing.allocator, h2_uri);
    defer h2_parsed.deinit(std.testing.allocator);
    try std.testing.expectEqual(TransportType.h2, h2_parsed.transport);
    try std.testing.expectEqualStrings("/h2path", h2_parsed.path.?);

    const grpc_uri = "vless://33333333-3333-3333-3333-333333333333@example.com:443?type=grpc&security=tls&serviceName=tun%2Fsvc&mode=gun&authority=grpc.example.com";
    var grpc_parsed = try parse(std.testing.allocator, grpc_uri);
    defer grpc_parsed.deinit(std.testing.allocator);
    try std.testing.expectEqual(TransportType.grpc, grpc_parsed.transport);
    try std.testing.expectEqualStrings("tun/svc", grpc_parsed.service_name.?);
    try std.testing.expectEqual(TransportMode.gun, grpc_parsed.mode.?);
    try std.testing.expectEqualStrings("grpc.example.com", grpc_parsed.authority.?);

    const modes = [_]struct { str: []const u8, expected: TransportMode }{
        .{ .str = "multi", .expected = .multi },
        .{ .str = "auto", .expected = .auto },
        .{ .str = "stream-one", .expected = .stream_one },
        .{ .str = "stream-up", .expected = .stream_up },
        .{ .str = "packet-up", .expected = .packet_up },
    };
    for (modes) |m| {
        var buf: [256]u8 = undefined;
        const xhttp_uri = try std.fmt.bufPrint(
            &buf,
            "vless://44444444-4444-4444-4444-444444444444@example.com:443?type=splithttp&security=tls&mode={s}&path=%2Fxhttp",
            .{m.str},
        );
        var xhttp_parsed = try parse(std.testing.allocator, xhttp_uri);
        defer xhttp_parsed.deinit(std.testing.allocator);
        try std.testing.expectEqual(TransportType.xhttp, xhttp_parsed.transport);
        try std.testing.expectEqual(m.expected, xhttp_parsed.mode.?);
    }
}

test "reject malformed vless uris" {
    const cases = [_]struct { uri: []const u8, err: ParseError }{
        .{ .uri = "vmess://00000000-0000-0000-0000-000000000001@example.com:443", .err = error.InvalidScheme },
        .{ .uri = "vless://", .err = error.InvalidScheme },
        .{ .uri = "vless://example.com:443", .err = error.MissingUuid },
        .{ .uri = "vless://@example.com:443", .err = error.MissingUuid },
        .{ .uri = "vless://not-a-valid-uuid@example.com:443", .err = error.InvalidUuid },
        .{ .uri = "vless://00000000-0000-0000-0000-000000000001@:443", .err = error.InvalidHost },
        .{ .uri = "vless://00000000-0000-0000-0000-000000000001@[::1:443", .err = error.InvalidHost },
        .{ .uri = "vless://00000000-0000-0000-0000-000000000001@example.com", .err = error.MissingPort },
        .{ .uri = "vless://00000000-0000-0000-0000-000000000001@example.com:", .err = error.MissingPort },
        .{ .uri = "vless://00000000-0000-0000-0000-000000000001@example.com:0", .err = error.InvalidPort },
        .{ .uri = "vless://00000000-0000-0000-0000-000000000001@example.com:70000", .err = error.InvalidPort },
        .{ .uri = "vless://00000000-0000-0000-0000-000000000001@example.com:443?type=kcp", .err = error.UnsupportedTransport },
        .{ .uri = "vless://00000000-0000-0000-0000-000000000001@example.com:443?security=xtls", .err = error.UnsupportedSecurity },
        .{ .uri = "vless://00000000-0000-0000-0000-000000000001@example.com:443?mode=unknown", .err = error.UnsupportedMode },
        .{ .uri = "vless://00000000-0000-0000-0000-000000000001@example.com:443?ed=abc", .err = error.InvalidEarlyData },
        .{ .uri = "vless://00000000-0000-0000-0000-000000000001@example.com:443?path=%2", .err = error.InvalidPercentEncoding },
        .{ .uri = "vless://00000000-0000-0000-0000-000000000001@example.com:443?path=%ZZ", .err = error.InvalidPercentEncoding },
    };

    for (cases) |tc| {
        try std.testing.expectError(tc.err, parse(std.testing.allocator, tc.uri));
    }
}
