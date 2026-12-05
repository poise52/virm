//! VLESS v0 Protocol Codec, Incremental Parser, and UDP Framing
//!
//! Wire format:
//!   Request:  Version(1B=0x00) | UUID(16B) | AddonsLen(1B) | Addons(NB)
//!             | Command(1B) | Port(2B BE) | ATYP(1B) | Address
//!   Response: Version(1B=0x00) | AddonsLen(1B=0x00)
//!   UDP:      Length(2B BE) | Payload(<=16384B)

const std = @import("std");
const addr_mod = @import("../core/address.zig");
const vision = @import("vision.zig");

pub const VLESS_VERSION: u8 = 0x00;
pub const MAX_DOMAIN_LEN: usize = addr_mod.MAX_DOMAIN_LEN;
pub const MAX_REQUEST_LEN: usize = 1 + 16 + 1 + 1 + 2 + 1 + 1 + MAX_DOMAIN_LEN;
pub const HANDSHAKE_BUFFER_SIZE: usize = 512;
pub const RESPONSE_HEADER_LEN: usize = 2;
pub const MAX_UDP_PAYLOAD_LEN: usize = 16384;
pub const MAX_UUID_STRING_LEN: usize = 30;

pub const AddressType = addr_mod.VlessAtyp;
pub const Address = addr_mod.Address;
pub const Endpoint = addr_mod.Endpoint;
pub const DomainName = addr_mod.DomainName;

pub const Command = enum(u8) {
    tcp = 0x01,
    udp = 0x02,
    mux = 0x03,
    _,
};

pub const VlessError = error{
    InvalidUuid,
    InvalidUuidStringLength,
    UnsupportedVersion,
    UnsupportedAddons,
    UnsupportedCommand,
    UnsupportedAddressType,
    MalformedDomain,
    BufferTooSmall,
    FrameTooLarge,
    UnexpectedEof,
    InvalidState,
};

pub const ProtocolError = enum {
    unsupported_version,
    unsupported_addons,
    unsupported_command,
    unsupported_address_type,
    malformed_domain,
    buffer_overflow,
    frame_too_large,
    unexpected_eof,
    invalid_state,
};

/// Parses a standard 32-char or 36-char (dashed) hex UUID (v1-v5) into 16 bytes.
pub fn parseUuid(text: []const u8) VlessError![16]u8 {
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

/// Derives a deterministic UUIDv5 from an arbitrary 1..30-byte string using SHA-1,
/// matching Xray-core's `common/uuid/uuid.go` mapping.
pub fn uuidFromString(input: []const u8) VlessError![16]u8 {
    if (input.len == 0 or input.len > MAX_UUID_STRING_LEN) {
        return error.InvalidUuidStringLength;
    }
    var digest: [std.crypto.hash.Sha1.digest_length]u8 = undefined;
    std.crypto.hash.Sha1.hash(input, &digest, .{});
    var out: [16]u8 = digest[0..16].*;
    out[6] = (out[6] & 0x0f) | (5 << 4);
    out[8] = (out[8] & 0x3f) | 0x80;
    return out;
}

/// Parses a 32/36-char hex UUID, or derives a deterministic UUIDv5 for 1..30-char strings.
pub fn parseUuidOrString(text: []const u8) VlessError![16]u8 {
    if (text.len == 32 or text.len == 36) {
        return parseUuid(text);
    }
    return uuidFromString(text);
}

/// Constant-time UUID comparison.
pub fn eqlUuid(a: [16]u8, b: [16]u8) bool {
    return std.crypto.timing_safe.eql([16]u8, a, b);
}

fn parseHexByte(hi_ch: u8, lo_ch: u8) ?u8 {
    const hi = parseHexNibble(hi_ch) orelse return null;
    const lo = parseHexNibble(lo_ch) orelse return null;
    return (@as(u8, hi) << 4) | @as(u8, lo);
}

fn parseHexNibble(c: u8) ?u4 {
    return switch (c) {
        '0'...'9' => @intCast(c - '0'),
        'a'...'f' => @intCast(c - 'a' + 10),
        'A'...'F' => @intCast(c - 'A' + 10),
        else => null,
    };
}

pub const VlessRequest = struct {
    uuid: [16]u8,
    command: Command,
    endpoint: Endpoint,
    addons: vision.Addons = .{},
};

/// Returns exact wire length of a VLESS v0 request header.
pub fn requestWireLen(req: VlessRequest) usize {
    var tmp: [255]u8 = undefined;
    const addons_slice = vision.encodeAddons(&tmp, req.addons) catch &.{};
    return 1 + 16 + 1 + addons_slice.len + 1 + req.endpoint.vlessWireLen();
}

/// Encodes a VLESS v0 request header into `buf`.
pub fn encodeRequest(buf: []u8, req: VlessRequest) VlessError![]const u8 {
    if (req.command != .tcp and req.command != .udp) {
        return error.UnsupportedCommand;
    }
    var addons_buf: [255]u8 = undefined;
    const addons_slice = vision.encodeAddons(&addons_buf, req.addons) catch return error.UnsupportedAddons;
    const needed = 1 + 16 + 1 + addons_slice.len + 1 + req.endpoint.vlessWireLen();
    if (buf.len < needed) return error.BufferTooSmall;

    buf[0] = VLESS_VERSION;
    @memcpy(buf[1..17], &req.uuid);
    buf[17] = @intCast(addons_slice.len);
    if (addons_slice.len > 0) {
        @memcpy(buf[18 .. 18 + addons_slice.len], addons_slice);
    }
    const cmd_off = 18 + addons_slice.len;
    buf[cmd_off] = @backingInt(req.command);
    const written = req.endpoint.encodeVless(buf[cmd_off + 1 ..]) catch return error.BufferTooSmall;
    return buf[0 .. cmd_off + 1 + written];
}

pub const RequestParseResult = union(enum) {
    need_more: usize,
    done: struct {
        request: VlessRequest,
        consumed: usize,
    },
    err: struct {
        code: ProtocolError,
        consumed: usize,
    },
};

/// Calculates exact required length for a VLESS v0 request header, or null if more bytes are needed.
pub fn expectedRequestLen(slice: []const u8) ?usize {
    if (slice.len < 1) return null;
    if (slice[0] != VLESS_VERSION) return 1;
    if (slice.len < 18) return null;
    const addons_len: usize = slice[17];
    const cmd_off = 18 + addons_len;
    if (addons_len > 0) {
        if (slice.len < cmd_off) return null;
        _ = vision.decodeAddons(slice[18..cmd_off]) catch return cmd_off;
    }
    if (slice.len < cmd_off + 1) return null;

    const cmd = slice[cmd_off];
    if (cmd != @backingInt(Command.tcp) and cmd != @backingInt(Command.udp)) return cmd_off + 1;

    // Need Port(2) + ATYP(1) at offset cmd_off+1..cmd_off+4.
    if (slice.len < cmd_off + 4) return null;
    const atyp = slice[cmd_off + 3];
    switch (atyp) {
        @backingInt(AddressType.ipv4) => return cmd_off + 4 + 4,
        @backingInt(AddressType.ipv6) => return cmd_off + 4 + 16,
        @backingInt(AddressType.domain) => {
            if (slice.len < cmd_off + 5) return null;
            const dlen = slice[cmd_off + 4];
            if (dlen == 0) return cmd_off + 5;
            return cmd_off + 5 + @as(usize, dlen);
        },
        else => return cmd_off + 4,
    }
}

/// Statelessly parses a VLESS v0 request header from `data`.
pub fn parseRequest(data: []const u8) RequestParseResult {
    if (data.len < 1) return .{ .need_more = 1 };
    if (data[0] != VLESS_VERSION) {
        return .{ .err = .{ .code = .unsupported_version, .consumed = 1 } };
    }
    if (data.len < 18) return .{ .need_more = 18 - data.len };
    const addons_len: usize = data[17];
    const cmd_off = 18 + addons_len;
    if (data.len < cmd_off) return .{ .need_more = cmd_off - data.len };

    const addons = if (addons_len > 0)
        vision.decodeAddons(data[18..cmd_off]) catch {
            return .{ .err = .{ .code = .unsupported_addons, .consumed = 18 } };
        }
    else
        vision.Addons{};

    if (data.len < cmd_off + 1) return .{ .need_more = 1 };

    const cmd: Command = switch (data[cmd_off]) {
        @backingInt(Command.tcp) => .tcp,
        @backingInt(Command.udp) => .udp,
        else => return .{ .err = .{ .code = .unsupported_command, .consumed = cmd_off + 1 } },
    };

    if (data.len < cmd_off + 4) return .{ .need_more = (cmd_off + 4) - data.len };

    const dec = Endpoint.decodeVless(data[cmd_off + 1 ..]) catch |err| switch (err) {
        error.UnsupportedAddressType => {
            return .{ .err = .{ .code = .unsupported_address_type, .consumed = cmd_off + 4 } };
        },
        error.InvalidLength => {
            return .{ .err = .{ .code = .malformed_domain, .consumed = cmd_off + 5 } };
        },
        error.UnexpectedEof => {
            const need = if (expectedRequestLen(data)) |req_len| req_len - data.len else 1;
            return .{ .need_more = need };
        },
        error.BufferTooSmall, error.InvalidAddress, error.InvalidPort => unreachable,
    };

    return .{
        .done = .{
            .request = .{
                .uuid = data[1..17].*,
                .command = cmd,
                .endpoint = dec.endpoint,
                .addons = addons,
            },
            .consumed = cmd_off + 1 + dec.consumed,
        },
    };
}

/// Encodes the 2-byte VLESS v0 response header (`0x00, 0x00`).
pub fn encodeResponse() [RESPONSE_HEADER_LEN]u8 {
    return .{ VLESS_VERSION, 0x00 };
}

pub const ResponseParseResult = union(enum) {
    need_more: usize,
    done: struct {
        consumed: usize,
    },
    err: struct {
        code: ProtocolError,
        consumed: usize,
    },
};

/// Statelessly parses a VLESS v0 response header (`Version=0x00 | AddonsLen=0x00`).
pub fn parseResponse(data: []const u8) ResponseParseResult {
    if (data.len < 1) return .{ .need_more = 1 };
    if (data[0] != VLESS_VERSION) {
        return .{ .err = .{ .code = .unsupported_version, .consumed = 1 } };
    }
    if (data.len < 2) return .{ .need_more = 1 };
    if (data[1] != 0x00) {
        return .{ .err = .{ .code = .unsupported_addons, .consumed = 2 } };
    }
    return .{ .done = .{ .consumed = 2 } };
}

pub const RequestParserState = enum {
    awaiting_request,
    done,
    failed,
};

pub const RequestFeedResult = union(enum) {
    need_more,
    done: struct {
        request: VlessRequest,
        consumed: usize,
    },
    err: struct {
        code: ProtocolError,
        consumed: usize,
    },
};

/// Incremental, zero-allocation VLESS v0 request header parser.
pub const VlessRequestParser = struct {
    state: RequestParserState = .awaiting_request,
    buf: [HANDSHAKE_BUFFER_SIZE]u8 = undefined,
    buf_len: usize = 0,
    request: ?VlessRequest = null,
    err_code: ?ProtocolError = null,

    pub fn init() VlessRequestParser {
        return .{};
    }

    pub fn reset(self: *VlessRequestParser) void {
        self.* = init();
    }

    pub fn isDone(self: *const VlessRequestParser) bool {
        return self.state == .done;
    }

    pub fn isFailed(self: *const VlessRequestParser) bool {
        return self.state == .failed;
    }

    pub fn feedEof(self: *VlessRequestParser) RequestFeedResult {
        if (self.state == .failed) {
            return .{ .err = .{ .code = self.err_code orelse .invalid_state, .consumed = 0 } };
        }
        if (self.state == .done) {
            return .need_more;
        }
        self.state = .failed;
        self.err_code = .unexpected_eof;
        return .{ .err = .{ .code = .unexpected_eof, .consumed = 0 } };
    }

    /// Feeds incoming bytes; returns `.done` with exact `consumed` byte count from `data`.
    pub fn feed(self: *VlessRequestParser, data: []const u8) RequestFeedResult {
        if (self.state == .failed) {
            return .{ .err = .{ .code = self.err_code orelse .invalid_state, .consumed = 0 } };
        }
        if (self.state == .done) {
            return .{ .err = .{ .code = .invalid_state, .consumed = 0 } };
        }
        if (data.len == 0) return .need_more;

        if (self.buf_len == 0) {
            if (expectedRequestLen(data)) |total| {
                if (data.len >= total) {
                    return self.finish(parseRequest(data[0..total]), total);
                }
            }
            if (data.len > self.buf.len) {
                self.state = .failed;
                self.err_code = .buffer_overflow;
                return .{ .err = .{ .code = .buffer_overflow, .consumed = data.len } };
            }
            @memcpy(self.buf[0..data.len], data);
            self.buf_len = data.len;
            return .need_more;
        }

        var data_used: usize = 0;
        while (expectedRequestLen(self.buf[0..self.buf_len]) == null) {
            if (data_used >= data.len) return .need_more;
            if (self.buf_len >= self.buf.len) {
                self.state = .failed;
                self.err_code = .buffer_overflow;
                return .{ .err = .{ .code = .buffer_overflow, .consumed = data_used } };
            }
            self.buf[self.buf_len] = data[data_used];
            self.buf_len += 1;
            data_used += 1;
        }

        const total_needed = expectedRequestLen(self.buf[0..self.buf_len]).?;
        if (total_needed > self.buf.len) {
            self.state = .failed;
            self.err_code = .buffer_overflow;
            self.buf_len = 0;
            return .{ .err = .{ .code = .buffer_overflow, .consumed = data_used } };
        }

        const remaining = total_needed - self.buf_len;
        const take = @min(remaining, data.len - data_used);
        @memcpy(self.buf[self.buf_len .. self.buf_len + take], data[data_used .. data_used + take]);
        self.buf_len += take;
        data_used += take;

        if (self.buf_len < total_needed) {
            return .need_more;
        }

        return self.finish(parseRequest(self.buf[0..total_needed]), data_used);
    }

    fn finish(self: *VlessRequestParser, res: RequestParseResult, consumed_from_data: usize) RequestFeedResult {
        switch (res) {
            .need_more => unreachable,
            .done => |ok| {
                self.state = .done;
                self.request = ok.request;
                self.buf_len = 0;
                return .{
                    .done = .{
                        .request = ok.request,
                        .consumed = consumed_from_data,
                    },
                };
            },
            .err => |e| {
                self.state = .failed;
                self.err_code = e.code;
                self.buf_len = 0;
                return .{
                    .err = .{
                        .code = e.code,
                        .consumed = consumed_from_data,
                    },
                };
            },
        }
    }
};

/// Encodes a standard VLESS UDP frame `[Length: u16 BE][Payload]` into `out`.
pub fn encodeUdpFrame(payload: []const u8, out: []u8) VlessError!usize {
    if (payload.len > MAX_UDP_PAYLOAD_LEN) return error.FrameTooLarge;
    const total = 2 + payload.len;
    if (out.len < total) return error.BufferTooSmall;
    std.mem.writeInt(u16, out[0..2], @intCast(payload.len), .big);
    @memcpy(out[2..total], payload);
    return total;
}

pub const UdpDecodeResult = union(enum) {
    need_more: usize,
    frame: struct {
        payload: []const u8,
        consumed: usize,
    },
    err: struct {
        code: ProtocolError,
        consumed: usize,
    },
};

/// Statelessly decodes one standard VLESS UDP frame `[Length: u16 BE][Payload]` from `data`.
pub fn decodeUdpFrame(data: []const u8) UdpDecodeResult {
    if (data.len < 2) return .{ .need_more = 2 - data.len };
    const len = std.mem.readInt(u16, data[0..2], .big);
    if (len > MAX_UDP_PAYLOAD_LEN) {
        return .{ .err = .{ .code = .frame_too_large, .consumed = 2 } };
    }
    const total = 2 + @as(usize, len);
    if (data.len < total) {
        return .{ .need_more = total - data.len };
    }
    return .{
        .frame = .{
            .payload = data[2..total],
            .consumed = total,
        },
    };
}

pub const UdpFeedResult = union(enum) {
    need_more,
    frame: struct {
        payload: []const u8,
        consumed: usize,
    },
    err: struct {
        code: ProtocolError,
        consumed: usize,
    },
};

/// Incremental, zero-allocation decoder for standard VLESS UDP frames (`<= 16384` bytes).
pub const UdpFrameDecoder = struct {
    buf: [2 + MAX_UDP_PAYLOAD_LEN]u8 = undefined,
    buf_len: usize = 0,
    failed: bool = false,
    err_code: ?ProtocolError = null,

    pub fn init() UdpFrameDecoder {
        return .{};
    }

    pub fn reset(self: *UdpFrameDecoder) void {
        self.* = init();
    }

    /// Feeds incoming bytes; emits at most one frame per call.
    /// When `.frame` is returned, `payload` is valid until the next `feed()` or `reset()` call.
    pub fn feed(self: *UdpFrameDecoder, data: []const u8) UdpFeedResult {
        if (self.failed) {
            return .{ .err = .{ .code = self.err_code orelse .invalid_state, .consumed = 0 } };
        }
        if (data.len == 0) return .need_more;

        if (self.buf_len == 0) {
            if (data.len >= 2) {
                const frame_len = std.mem.readInt(u16, data[0..2], .big);
                if (frame_len > MAX_UDP_PAYLOAD_LEN) {
                    self.failed = true;
                    self.err_code = .frame_too_large;
                    return .{ .err = .{ .code = .frame_too_large, .consumed = 2 } };
                }
                const total = 2 + @as(usize, frame_len);
                if (data.len >= total) {
                    return .{
                        .frame = .{
                            .payload = data[2..total],
                            .consumed = total,
                        },
                    };
                }
                @memcpy(self.buf[0..data.len], data);
                self.buf_len = data.len;
                return .need_more;
            }
            self.buf[0] = data[0];
            self.buf_len = 1;
            return .need_more;
        }

        var data_used: usize = 0;
        if (self.buf_len < 2) {
            self.buf[self.buf_len] = data[0];
            self.buf_len += 1;
            data_used += 1;
        }

        const frame_len = std.mem.readInt(u16, self.buf[0..2], .big);
        if (frame_len > MAX_UDP_PAYLOAD_LEN) {
            self.failed = true;
            self.err_code = .frame_too_large;
            self.buf_len = 0;
            return .{ .err = .{ .code = .frame_too_large, .consumed = data_used } };
        }

        const total = 2 + @as(usize, frame_len);
        const remaining = total - self.buf_len;
        const take = @min(remaining, data.len - data_used);
        if (take > 0) {
            @memcpy(self.buf[self.buf_len .. self.buf_len + take], data[data_used .. data_used + take]);
            self.buf_len += take;
            data_used += take;
        }

        if (self.buf_len < total) {
            return .need_more;
        }

        self.buf_len = 0;
        return .{
            .frame = .{
                .payload = self.buf[2..total],
                .consumed = data_used,
            },
        };
    }
};

test "UUID parsing (32 and 36 char), UUIDv5 from string, and constant-time comparison" {
    const uuid_a = try parseUuid("de305d54-75b4-431b-adb2-eb6b9e546014");
    const uuid_b = try parseUuid("DE305D5475B4431BADB2EB6B9E546014");
    try std.testing.expect(eqlUuid(uuid_a, uuid_b));

    var uuid_c = uuid_a;
    uuid_c[15] ^= 0x01;
    try std.testing.expect(!eqlUuid(uuid_a, uuid_c));

    try std.testing.expectError(error.InvalidUuid, parseUuid(""));
    try std.testing.expectError(error.InvalidUuid, parseUuid("de305d54-75b4-431b-adb2-eb6b9e54601"));
    try std.testing.expectError(error.InvalidUuid, parseUuid("de305d54_75b4-431b-adb2-eb6b9e546014"));
    try std.testing.expectError(error.InvalidUuid, parseUuid("zz305d54-75b4-431b-adb2-eb6b9e546014"));

    // Deterministic SHA-1 UUIDv5 matching Xray-core common/uuid/uuid.go
    const alice = try uuidFromString("alice");
    const alice2 = try parseUuidOrString("alice");
    try std.testing.expect(eqlUuid(alice, alice2));
    try std.testing.expectEqual(@as(u8, 0x50), alice[6] & 0xf0); // version 5
    try std.testing.expectEqual(@as(u8, 0x80), alice[8] & 0xc0); // RFC 4122 variant

    // SHA-1("alice") = 522b276a356bdf39013dfabea2cd43e141ecc9e8
    const expected_alice = [16]u8{
        0x52, 0x2b, 0x27, 0x6a,
        0x35, 0x6b, 0x5f, 0x39,
        0x81, 0x3d, 0xfa, 0xbe,
        0xa2, 0xcd, 0x43, 0xe1,
    };
    try std.testing.expect(eqlUuid(alice, expected_alice));

    try std.testing.expectError(error.InvalidUuidStringLength, uuidFromString(""));
    try std.testing.expectError(error.InvalidUuidStringLength, uuidFromString("1234567890123456789012345678901"));
}

test "VLESS request/response roundtrip and incremental parsing" {
    const uuid = try parseUuid("a3482e88-686a-4a58-8126-99c9df64b7bf");
    const req = VlessRequest{
        .uuid = uuid,
        .command = .tcp,
        .endpoint = .{
            .addr = .{ .domain = try DomainName.init("example.com") },
            .port = 443,
        },
    };

    var wire: [512]u8 = undefined;
    const encoded = try encodeRequest(&wire, req);
    // 1(ver) + 16(uuid) + 1(addons) + 1(cmd) + 2(port) + 1(atyp=0x02) + 1(len=11) + 11("example.com") = 34
    try std.testing.expectEqual(@as(usize, 34), encoded.len);
    try std.testing.expectEqual(@as(u8, 0x02), encoded[21]); // VLESS domain ATYP is 0x02

    var parser = VlessRequestParser.init();
    for (encoded[0 .. encoded.len - 1]) |b| {
        const res = parser.feed(&.{b});
        try std.testing.expect(res == .need_more);
    }
    const done = parser.feed(&.{encoded[encoded.len - 1]});
    switch (done) {
        .done => |d| {
            try std.testing.expectEqual(@as(usize, 1), d.consumed);
            try std.testing.expect(eqlUuid(uuid, d.request.uuid));
            try std.testing.expectEqual(Command.tcp, d.request.command);
            try std.testing.expectEqual(@as(u16, 443), d.request.endpoint.port);
            try std.testing.expect(req.endpoint.addr.eql(d.request.endpoint.addr));
        },
        else => return error.TestUnexpectedResult,
    }

    const resp = encodeResponse();
    try std.testing.expectEqualSlices(u8, &.{ 0x00, 0x00 }, &resp);
    switch (parseResponse(&resp)) {
        .done => |d| try std.testing.expectEqual(@as(usize, 2), d.consumed),
        else => return error.TestUnexpectedResult,
    }
}

test "VLESS UDP framing roundtrip, incremental decode, and oversized rejection" {
    var buf: [64]u8 = undefined;
    const written = try encodeUdpFrame("hello-udp", &buf);
    try std.testing.expectEqual(@as(usize, 11), written);

    var dec = UdpFrameDecoder.init();
    for (buf[0 .. written - 1]) |b| {
        try std.testing.expect(dec.feed(&.{b}) == .need_more);
    }
    switch (dec.feed(&.{buf[written - 1]})) {
        .frame => |f| {
            try std.testing.expectEqual(@as(usize, 1), f.consumed);
            try std.testing.expectEqualStrings("hello-udp", f.payload);
        },
        else => return error.TestUnexpectedResult,
    }

    var too_big: [MAX_UDP_PAYLOAD_LEN + 1]u8 = undefined;
    try std.testing.expectError(error.FrameTooLarge, encodeUdpFrame(&too_big, &buf));

    const bad_hdr = [_]u8{ 0x40, 0x01, 0xaa }; // 16385 > 16384
    switch (dec.feed(&bad_hdr)) {
        .err => |e| try std.testing.expectEqual(ProtocolError.frame_too_large, e.code),
        else => return error.TestUnexpectedResult,
    }
}
