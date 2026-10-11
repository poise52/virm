//! SOCKS5 UDP Datagram Codec (RFC 1928 Section 7)
//!
//! Encapsulates and parses SOCKS5 UDP request/response datagrams:
//! +----+------+------+----------+----------+----------+
//! |RSV | FRAG | ATYP | DST.ADDR | DST.PORT |   DATA   |
//! +----+------+------+----------+----------+----------+
//! | 2  |  1   |  1   | Variable |    2     | Variable |
//! +----+------+------+----------+----------+----------+
//!
//! All operations are zero-allocation: parsed `TargetEndpoint` owns its address,
//! while `payload` borrows the input slice with datagram lifetime.

const std = @import("std");
const socks5 = @import("socks5.zig");
pub const TargetAddress = socks5.TargetAddress;
pub const TargetEndpoint = socks5.TargetEndpoint;
pub const AddressType = socks5.AddressType;

/// Minimum possible SOCKS5 UDP header length across all supported address types
/// (Domain with 1-byte name: 2 RSV + 1 FRAG + 1 ATYP + 1 len + 1 domain + 2 Port = 8 bytes).
pub const MIN_HEADER_LEN: usize = 8;

/// Minimum possible SOCKS5 UDP header length for IPv4 (2 RSV + 1 FRAG + 1 ATYP + 4 IP + 2 Port = 10 bytes).
pub const IPV4_HEADER_LEN: usize = 10;

/// Minimum possible SOCKS5 UDP header length for IPv6 (2 RSV + 1 FRAG + 1 ATYP + 16 IP + 2 Port = 22 bytes).
pub const IPV6_HEADER_LEN: usize = 22;

/// Maximum possible SOCKS5 UDP header length (Domain with 255-byte name: 2 RSV + 1 FRAG + 1 ATYP + 1 len + 255 domain + 2 Port = 262 bytes).
pub const MAX_HEADER_LEN: usize = 262;

/// Strongly-typed UDP codec errors.
pub const UdpCodecError = error{
    InvalidReserved,
    UnsupportedAddressType,
    TruncatedHeader,
    InvalidDomainLength,
    BufferTooSmall,
};

/// Strongly-typed SOCKS5 UDP packet representation.
pub const UdpPacket = struct {
    endpoint: TargetEndpoint,
    payload: []const u8,
    frag: u8 = 0,
};

/// Result of parsing an atomic SOCKS5 UDP datagram.
pub const UdpParseResult = union(enum) {
    packet: UdpPacket,
    fragment_dropped: u8,
};

/// Returns the exact wire header length for a given destination endpoint.
pub fn headerLen(endpoint: TargetEndpoint) usize {
    return switch (endpoint.address) {
        .ipv4 => 10,
        .ipv6 => 22,
        .domain => |d| 7 + @as(usize, d.len),
    };
}

/// Parses an atomic SOCKS5 UDP datagram from `datagram`.
/// Zero-allocation: `endpoint` owns its address representation, `payload` borrows from `datagram`.
pub fn parse(datagram: []const u8) UdpCodecError!UdpParseResult {
    // 1. Minimum sanity check for RSV + FRAG + ATYP
    if (datagram.len < 4) return error.TruncatedHeader;

    // 2. Validate Reserved bytes (must be 0x0000)
    if (datagram[0] != 0 or datagram[1] != 0) {
        return error.InvalidReserved;
    }

    // 3. Check fragment number. Virm does not reassemble fragments; drop if FRAG != 0.
    const frag = datagram[2];
    if (frag != 0) {
        return .{ .fragment_dropped = frag };
    }

    // 4. Parse address type and endpoint
    const atyp = datagram[3];
    switch (atyp) {
        @intFromEnum(AddressType.ipv4) => {
            if (datagram.len < 10) return error.TruncatedHeader;
            var ip: [4]u8 = undefined;
            @memcpy(&ip, datagram[4..8]);
            const port = std.mem.readInt(u16, datagram[8..10][0..2], .big);
            return .{
                .packet = .{
                    .endpoint = TargetEndpoint.initIpv4(ip, port),
                    .payload = datagram[10..],
                    .frag = frag,
                },
            };
        },
        @intFromEnum(AddressType.ipv6) => {
            if (datagram.len < 22) return error.TruncatedHeader;
            var ip: [16]u8 = undefined;
            @memcpy(&ip, datagram[4..20]);
            const port = std.mem.readInt(u16, datagram[20..22][0..2], .big);
            return .{
                .packet = .{
                    .endpoint = TargetEndpoint.initIpv6(ip, port),
                    .payload = datagram[22..],
                    .frag = frag,
                },
            };
        },
        @intFromEnum(AddressType.domain) => {
            if (datagram.len < 5) return error.TruncatedHeader;
            const dlen: usize = datagram[4];
            if (dlen == 0) return error.InvalidDomainLength;
            const hdr_total = 5 + dlen + 2;
            if (datagram.len < hdr_total) return error.TruncatedHeader;
            const domain_slice = datagram[5 .. 5 + dlen];
            const dn = TargetAddress.DomainName.init(domain_slice) catch return error.InvalidDomainLength;
            const port_off = 5 + dlen;
            const port = std.mem.readInt(u16, datagram[port_off .. port_off + 2][0..2], .big);
            return .{
                .packet = .{
                    .endpoint = .{
                        .address = .{ .domain = dn },
                        .port = port,
                    },
                    .payload = datagram[hdr_total..],
                    .frag = frag,
                },
            };
        },
        else => {
            return error.UnsupportedAddressType;
        },
    }
}

/// Encapsulates a destination endpoint, payload, and optional fragment number into a SOCKS5 UDP datagram.
/// Pre-checks buffer capacity: on error.BufferTooSmall, no bytes are written to `out`.
pub fn encode(endpoint: TargetEndpoint, payload: []const u8, frag: u8, out: []u8) UdpCodecError!usize {
    const hdr_size = headerLen(endpoint);
    const total_size = hdr_size + payload.len;
    if (out.len < total_size) {
        return error.BufferTooSmall;
    }

    out[0] = 0;
    out[1] = 0;
    out[2] = frag;

    switch (endpoint.address) {
        .ipv4 => |ip| {
            out[3] = @intFromEnum(AddressType.ipv4);
            @memcpy(out[4..8], &ip);
            std.mem.writeInt(u16, out[8..10][0..2], endpoint.port, .big);
        },
        .ipv6 => |ip| {
            out[3] = @intFromEnum(AddressType.ipv6);
            @memcpy(out[4..20], &ip);
            std.mem.writeInt(u16, out[20..22][0..2], endpoint.port, .big);
        },
        .domain => |d| {
            out[3] = @intFromEnum(AddressType.domain);
            out[4] = d.len;
            const dlen: usize = d.len;
            @memcpy(out[5 .. 5 + dlen], d.slice());
            const port_off = 5 + dlen;
            std.mem.writeInt(u16, out[port_off .. port_off + 2][0..2], endpoint.port, .big);
        },
    }

    @memcpy(out[hdr_size..total_size], payload);
    return total_size;
}

// ============================================================================
// Comprehensive Unit Tests
// ============================================================================

test "socks5_udp: IPv4 datagram round-trip encode and parse" {
    const ep = TargetEndpoint.initIpv4([_]u8{ 127, 0, 0, 1 }, 5353);
    const payload = "DNS_QUERY_PAYLOAD";
    var buf: [128]u8 = undefined;

    const encoded_len = try encode(ep, payload, 0, &buf);
    try std.testing.expectEqual(10 + payload.len, encoded_len);

    const parsed = try parse(buf[0..encoded_len]);
    switch (parsed) {
        .packet => |pkt| {
            try std.testing.expectEqual(ep, pkt.endpoint);
            try std.testing.expectEqualStrings(payload, pkt.payload);
            try std.testing.expectEqual(@as(u8, 0), pkt.frag);
        },
        .fragment_dropped => return error.TestUnexpectedResult,
    }
}

test "socks5_udp: IPv6 datagram round-trip encode and parse" {
    const ipv6 = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const ep = TargetEndpoint.initIpv6(ipv6, 8080);
    const payload = "IPV6_UDP_PAYLOAD_TEST";
    var buf: [128]u8 = undefined;

    const encoded_len = try encode(ep, payload, 0, &buf);
    try std.testing.expectEqual(22 + payload.len, encoded_len);

    const parsed = try parse(buf[0..encoded_len]);
    switch (parsed) {
        .packet => |pkt| {
            try std.testing.expectEqual(ep, pkt.endpoint);
            try std.testing.expectEqualStrings(payload, pkt.payload);
            try std.testing.expectEqual(@as(u8, 0), pkt.frag);
        },
        .fragment_dropped => return error.TestUnexpectedResult,
    }
}

test "socks5_udp: Domain datagram round-trip with empty payload" {
    const ep = try TargetEndpoint.initDomain("ntp.example.com", 123);
    const payload = "";
    var buf: [128]u8 = undefined;

    const encoded_len = try encode(ep, payload, 0, &buf);
    try std.testing.expectEqual(7 + 15, encoded_len); // 7 + "ntp.example.com".len (15)

    const parsed = try parse(buf[0..encoded_len]);
    switch (parsed) {
        .packet => |pkt| {
            try std.testing.expectEqualStrings("ntp.example.com", pkt.endpoint.address.domain.slice());
            try std.testing.expectEqual(@as(u16, 123), pkt.endpoint.port);
            try std.testing.expectEqualStrings("", pkt.payload);
        },
        .fragment_dropped => return error.TestUnexpectedResult,
    }
}

test "socks5_udp: maximum allowable 255-byte domain" {
    var domain_buf: [255]u8 = undefined;
    @memset(&domain_buf, 'a');
    const ep = try TargetEndpoint.initDomain(&domain_buf, 443);
    const payload = "DATA";
    var buf: [512]u8 = undefined;

    const encoded_len = try encode(ep, payload, 0, &buf);
    try std.testing.expectEqual(7 + 255 + 4, encoded_len);

    const parsed = try parse(buf[0..encoded_len]);
    switch (parsed) {
        .packet => |pkt| {
            try std.testing.expectEqualStrings(&domain_buf, pkt.endpoint.address.domain.slice());
            try std.testing.expectEqual(@as(u16, 443), pkt.endpoint.port);
            try std.testing.expectEqualStrings("DATA", pkt.payload);
        },
        .fragment_dropped => return error.TestUnexpectedResult,
    }
}

test "socks5_udp: wire fixtures for IPv4, IPv6, and Domain" {
    // 1. IPv4 wire fixture: RSV=0, FRAG=0, ATYP=1, IP=10.0.0.1, Port=80, Data="PING"
    const wire_ipv4 = [_]u8{
        0x00, 0x00, 0x00, 0x01,
        10,   0,    0,    1,
        0x00, 0x50, 'P',  'I',
        'N',  'G',
    };
    const parsed_ipv4 = try parse(&wire_ipv4);
    switch (parsed_ipv4) {
        .packet => |p| {
            try std.testing.expectEqual(TargetEndpoint.initIpv4([_]u8{ 10, 0, 0, 1 }, 80), p.endpoint);
            try std.testing.expectEqualStrings("PING", p.payload);
        },
        .fragment_dropped => return error.TestUnexpectedResult,
    }

    // 2. IPv6 wire fixture: RSV=0, FRAG=0, ATYP=4, Port=53, Data=""
    const wire_ipv6 = [_]u8{
        0x00, 0x00, 0x00, 0x04,
        0,    0,    0,    0,
        0,    0,    0,    0,
        0,    0,    0,    0,
        0,    0,    0,    1,
        0x00, 0x35,
    };
    const parsed_ipv6 = try parse(&wire_ipv6);
    switch (parsed_ipv6) {
        .packet => |p| {
            var expected_ip = [_]u8{0} ** 16;
            expected_ip[15] = 1;
            try std.testing.expectEqual(TargetEndpoint.initIpv6(expected_ip, 53), p.endpoint);
            try std.testing.expectEqual(@as(usize, 0), p.payload.len);
        },
        .fragment_dropped => return error.TestUnexpectedResult,
    }

    // 3. Domain wire fixture: RSV=0, FRAG=0, ATYP=3, DLen=7, "one.one", Port=53, Data="REQ"
    const wire_domain = [_]u8{
        0x00, 0x00, 0x00, 0x03,
        7,    'o',  'n',  'e',
        '.',  'o',  'n',  'e',
        0x00, 0x35, 'R',  'E',
        'Q',
    };
    const parsed_domain = try parse(&wire_domain);
    switch (parsed_domain) {
        .packet => |p| {
            try std.testing.expectEqualStrings("one.one", p.endpoint.address.domain.slice());
            try std.testing.expectEqual(@as(u16, 53), p.endpoint.port);
            try std.testing.expectEqualStrings("REQ", p.payload);
        },
        .fragment_dropped => return error.TestUnexpectedResult,
    }
}

test "socks5_udp: non-zero FRAG returns typed fragment_dropped result without assembling" {
    const wire_frag = [_]u8{
        0x00, 0x00, 0x05, 0x01, // FRAG = 5
        127,  0,    0,    1,
        0x00, 0x50, 'F',  'R',
        'A',  'G',  'M',  'E',
        'N',  'T',
    };
    const parsed = try parse(&wire_frag);
    switch (parsed) {
        .fragment_dropped => |frag_id| {
            try std.testing.expectEqual(@as(u8, 5), frag_id);
        },
        .packet => return error.TestUnexpectedResult,
    }
}

test "socks5_udp: invalid RSV rejected" {
    var wire = [_]u8{ 0x01, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 50 };
    try std.testing.expectError(error.InvalidReserved, parse(&wire));

    wire[0] = 0x00;
    wire[1] = 0x01;
    try std.testing.expectError(error.InvalidReserved, parse(&wire));
}

test "socks5_udp: unsupported ATYP rejected" {
    // ATYP 0x02 is invalid in RFC 1928
    const wire_bad_atyp = [_]u8{ 0x00, 0x00, 0x00, 0x02, 127, 0, 0, 1, 0, 50 };
    try std.testing.expectError(error.UnsupportedAddressType, parse(&wire_bad_atyp));

    // ATYP 0xFF is invalid
    const wire_bad_atyp2 = [_]u8{ 0x00, 0x00, 0x00, 0xFF, 127, 0, 0, 1, 0, 50 };
    try std.testing.expectError(error.UnsupportedAddressType, parse(&wire_bad_atyp2));
}

test "socks5_udp: domain with zero length rejected" {
    const wire_zero_domain = [_]u8{ 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x50 };
    try std.testing.expectError(error.InvalidDomainLength, parse(&wire_zero_domain));
}

test "socks5_udp: short domain fixtures with len 1 and 2 and empty payload" {
    // 1-byte domain: wire header is 8 bytes
    const wire_dom1 = [_]u8{ 0x00, 0x00, 0x00, 0x03, 1, 'a', 0x00, 53 };
    try std.testing.expect(MIN_HEADER_LEN <= wire_dom1.len);
    const parsed1 = (try parse(&wire_dom1)).packet;
    try std.testing.expectEqualStrings("a", parsed1.endpoint.address.domain.slice());
    try std.testing.expectEqual(@as(u16, 53), parsed1.endpoint.port);
    try std.testing.expectEqual(@as(usize, 0), parsed1.payload.len);

    var enc_buf1: [16]u8 = undefined;
    const enc_len1 = try encode(parsed1.endpoint, "", 0, &enc_buf1);
    try std.testing.expectEqual(@as(usize, 8), enc_len1);
    try std.testing.expectEqualSlices(u8, &wire_dom1, enc_buf1[0..enc_len1]);

    // 2-byte domain: wire header is 9 bytes
    const wire_dom2 = [_]u8{ 0x00, 0x00, 0x00, 0x03, 2, 'a', 'b', 0x01, 0xbb }; // port 443
    const parsed2 = (try parse(&wire_dom2)).packet;
    try std.testing.expectEqualStrings("ab", parsed2.endpoint.address.domain.slice());
    try std.testing.expectEqual(@as(u16, 443), parsed2.endpoint.port);
    try std.testing.expectEqual(@as(usize, 0), parsed2.payload.len);

    var enc_buf2: [16]u8 = undefined;
    const enc_len2 = try encode(parsed2.endpoint, "", 0, &enc_buf2);
    try std.testing.expectEqual(@as(usize, 9), enc_len2);
    try std.testing.expectEqualSlices(u8, &wire_dom2, enc_buf2[0..enc_len2]);
}

test "socks5_udp: truncated header errors across all boundary slices including final port byte" {
    // IPv4 header truncated: full is 10 bytes, all cuts 0..9 must fail with TruncatedHeader
    const full_ipv4 = [_]u8{ 0, 0, 0, 1, 192, 168, 1, 1, 0, 80 };
    for (0..full_ipv4.len) |cut| {
        try std.testing.expectError(error.TruncatedHeader, parse(full_ipv4[0..cut]));
    }

    // IPv6 header truncated: full is 22 bytes, all cuts 0..21 must fail with TruncatedHeader
    var full_ipv6: [22]u8 = undefined;
    @memcpy(full_ipv6[0..4], &[_]u8{ 0, 0, 0, 4 });
    @memset(full_ipv6[4..20], 0);
    full_ipv6[20] = 0;
    full_ipv6[21] = 80;
    for (0..full_ipv6.len) |cut| {
        try std.testing.expectError(error.TruncatedHeader, parse(full_ipv6[0..cut]));
    }

    // Domain header truncated (8-byte header): full is 15 bytes, all cuts 0..14 must fail
    const full_domain = [_]u8{ 0, 0, 0, 3, 8, 't', 'e', 's', 't', '.', 'c', 'o', 'm', 0, 80 };
    for (0..full_domain.len) |cut| {
        try std.testing.expectError(error.TruncatedHeader, parse(full_domain[0..cut]));
    }

    // 1-byte domain header truncated: full is 8 bytes, all cuts 0..7 must fail
    const full_dom1 = [_]u8{ 0, 0, 0, 3, 1, 'x', 0, 53 };
    for (0..full_dom1.len) |cut| {
        try std.testing.expectError(error.TruncatedHeader, parse(full_dom1[0..cut]));
    }

    // 255-byte domain header: full is 262 bytes, all cuts 0..261 must fail
    var full_max_domain: [262]u8 = undefined;
    full_max_domain[0] = 0;
    full_max_domain[1] = 0;
    full_max_domain[2] = 0;
    full_max_domain[3] = 3;
    full_max_domain[4] = 255;
    @memset(full_max_domain[5..260], 'z');
    full_max_domain[260] = 0x12;
    full_max_domain[261] = 0x34;
    for (0..full_max_domain.len) |cut| {
        try std.testing.expectError(error.TruncatedHeader, parse(full_max_domain[0..cut]));
    }
}

test "socks5_udp: encode pre-checks buffer capacity without partial write" {
    const ep = TargetEndpoint.initIpv4([_]u8{ 127, 0, 0, 1 }, 80);
    const payload = "1234567890";
    const needed = 10 + payload.len; // 20 bytes

    var target_buf: [20]u8 = undefined;
    @memset(&target_buf, 0xAA);

    // Provide buffer smaller than needed: 19 bytes
    const res = encode(ep, payload, 0, target_buf[0 .. needed - 1]);
    try std.testing.expectError(error.BufferTooSmall, res);

    // Verify buffer was completely untouched!
    for (target_buf) |b| {
        try std.testing.expectEqual(@as(u8, 0xAA), b);
    }

    // Provide exact buffer: success
    const written = try encode(ep, payload, 0, &target_buf);
    try std.testing.expectEqual(needed, written);
    try std.testing.expectEqual(@as(u8, 0), target_buf[0]);
    try std.testing.expectEqual(@as(u8, 0), target_buf[1]);
    try std.testing.expectEqual(@as(u8, 0), target_buf[2]);
    try std.testing.expectEqual(@as(u8, 1), target_buf[3]);
}

test "socks5_udp: address ownership is independent of input buffer mutation" {
    var raw_wire = [_]u8{
        0x00, 0x00, 0x00, 0x03,
        7,    'f',  'o',  'o',
        '.',  'b',  'a',  'r',
        0x00, 0x50, 'p',  'a',
        'y',  'l',  'o',  'a',
        'd',
    };
    const parsed = try parse(&raw_wire);
    const pkt = parsed.packet;

    // Mutate the original wire domain bytes
    @memset(raw_wire[5..12], 'z');

    // Parsed packet endpoint was copied and remains intact
    try std.testing.expectEqualStrings("foo.bar", pkt.endpoint.address.domain.slice());
}

test "socks5_udp: review probe - every short output size preserves bytes for all address types" {
    const endpoints = [_]TargetEndpoint{
        TargetEndpoint.initIpv4([_]u8{ 127, 0, 0, 1 }, 0x1234),
        TargetEndpoint.initIpv6([_]u8{0xab} ** 16, 0x1234),
        try TargetEndpoint.initDomain("one.example", 0x1234),
    };
    var out: [100]u8 = undefined;
    for (endpoints) |ep| {
        const n = headerLen(ep) + 7;
        for (0..n) |cut| {
            @memset(&out, 0xa5);
            try std.testing.expectError(error.BufferTooSmall, encode(ep, "PAYLOAD", 0, out[0..cut]));
            for (out) |byte| try std.testing.expectEqual(@as(u8, 0xa5), byte);
        }
        try std.testing.expectEqual(n, try encode(ep, "PAYLOAD", 0, out[0..n]));
    }
}

test "socks5_udp: review probe - owned address and explicitly borrowed payload" {
    var wire = [_]u8{ 0, 0, 0, 3, 3, 'a', '.', 'b', 0x12, 0x34, 'P', 'A', 'Y' };
    const packet = (try parse(&wire)).packet;
    @memset(wire[5..8], 'z');
    wire[10] = 'X';
    try std.testing.expectEqualStrings("a.b", packet.endpoint.address.domain.slice());
    try std.testing.expectEqual(@as(u16, 0x1234), packet.endpoint.port);
    try std.testing.expectEqualStrings("XAY", packet.payload);
    try std.testing.expectEqual(wire[10..].ptr, packet.payload.ptr);
}

test "socks5_udp: review probe - pool wire capacity accounts for response header" {
    const ep = TargetEndpoint.initIpv4([_]u8{ 127, 0, 0, 1 }, 53);
    var payload: [16375]u8 = undefined;
    @memset(&payload, 'x');
    var output: [16384]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 16384), try encode(ep, payload[0..16374], 0, &output));
    @memset(&output, 0xa5);
    try std.testing.expectError(error.BufferTooSmall, encode(ep, &payload, 0, &output));
    for (output) |byte| try std.testing.expectEqual(@as(u8, 0xa5), byte);
}
