const std = @import("std");

pub const CLIENT_PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
pub const FRAME_HEADER_LEN: usize = 9;
pub const MAX_FRAME_SIZE: usize = 16384;
pub const DEFAULT_WINDOW_SIZE: u32 = 65535;
pub const MAX_STATIC_INDEX: usize = 61;

pub const Role = enum {
    client,
    server,
};

pub const FrameType = enum(u8) {
    data = 0x0,
    headers = 0x1,
    priority = 0x2,
    rst_stream = 0x3,
    settings = 0x4,
    push_promise = 0x5,
    ping = 0x6,
    goaway = 0x7,
    window_update = 0x8,
    continuation = 0x9,
    _,
};

pub const Flags = struct {
    pub const NONE: u8 = 0x0;
    pub const END_STREAM: u8 = 0x1;
    pub const ACK: u8 = 0x1;
    pub const END_HEADERS: u8 = 0x4;
    pub const PADDED: u8 = 0x8;
    pub const PRIORITY: u8 = 0x20;
};

pub const ErrorCode = enum(u32) {
    no_error = 0x0,
    protocol_error = 0x1,
    internal_error = 0x2,
    flow_control_error = 0x3,
    settings_timeout = 0x4,
    stream_closed = 0x5,
    frame_size_error = 0x6,
    refused_stream = 0x7,
    cancel = 0x8,
    compression_error = 0x9,
    connect_error = 0xa,
    enhance_your_calm = 0xb,
    inadequate_security = 0xc,
    http_1_1_required = 0xd,
    _,
};

pub const SettingId = enum(u16) {
    header_table_size = 0x1,
    enable_push = 0x2,
    max_concurrent_streams = 0x3,
    initial_window_size = 0x4,
    max_frame_size = 0x5,
    max_header_list_size = 0x6,
    _,
};

pub const Setting = struct {
    id: SettingId,
    value: u32,
};

pub const Error = error{
    BufferTooSmall,
    InvalidState,
    InvalidPreface,
    ProtocolError,
    FrameSizeError,
    FlowControlError,
    CompressionError,
    StreamIdZero,
    StreamIdNonZero,
    InvalidWindowIncrement,
    IntegerOverflow,
};

pub const FrameHeader = struct {
    length: u24,
    frame_type: FrameType,
    flags: u8,
    stream_id: u31,

    pub fn encode(self: FrameHeader, out: *[FRAME_HEADER_LEN]u8) void {
        std.mem.writeInt(u24, out[0..3], self.length, .big);
        out[3] = @backingInt(self.frame_type);
        out[4] = self.flags;
        std.mem.writeInt(u32, out[5..9], @as(u32, self.stream_id), .big);
    }

    pub fn decode(in: *const [FRAME_HEADER_LEN]u8) FrameHeader {
        return .{
            .length = std.mem.readInt(u24, in[0..3], .big),
            .frame_type = @fromBackingInt(@intCast(in[3])),
            .flags = in[4],
            .stream_id = @truncate(std.mem.readInt(u32, in[5..9], .big)),
        };
    }
};

pub fn encodeSettings(out: []u8, settings: []const Setting) Error![]const u8 {
    const payload_len = settings.len * 6;
    if (payload_len > MAX_FRAME_SIZE) return Error.FrameSizeError;
    if (out.len < FRAME_HEADER_LEN + payload_len) return Error.BufferTooSmall;

    const hdr = FrameHeader{
        .length = @intCast(payload_len),
        .frame_type = .settings,
        .flags = Flags.NONE,
        .stream_id = 0,
    };
    hdr.encode(out[0..FRAME_HEADER_LEN]);

    var pos: usize = FRAME_HEADER_LEN;
    for (settings) |s| {
        std.mem.writeInt(u16, out[pos..][0..2], @backingInt(s.id), .big);
        std.mem.writeInt(u32, out[pos + 2 ..][0..4], s.value, .big);
        pos += 6;
    }
    return out[0..pos];
}

pub fn encodeSettingsAck(out: *[FRAME_HEADER_LEN]u8) []const u8 {
    const hdr = FrameHeader{
        .length = 0,
        .frame_type = .settings,
        .flags = Flags.ACK,
        .stream_id = 0,
    };
    hdr.encode(out);
    return out[0..FRAME_HEADER_LEN];
}

pub fn encodeWindowUpdate(out: *[FRAME_HEADER_LEN + 4]u8, stream_id: u31, increment: u31) Error![]const u8 {
    if (increment == 0) return Error.InvalidWindowIncrement;
    const hdr = FrameHeader{
        .length = 4,
        .frame_type = .window_update,
        .flags = Flags.NONE,
        .stream_id = stream_id,
    };
    hdr.encode(out[0..FRAME_HEADER_LEN]);
    std.mem.writeInt(u32, out[FRAME_HEADER_LEN..][0..4], @as(u32, increment), .big);
    return out[0 .. FRAME_HEADER_LEN + 4];
}

pub fn encodePing(out: *[FRAME_HEADER_LEN + 8]u8, ack: bool, opaque_data: *const [8]u8) []const u8 {
    const hdr = FrameHeader{
        .length = 8,
        .frame_type = .ping,
        .flags = if (ack) Flags.ACK else Flags.NONE,
        .stream_id = 0,
    };
    hdr.encode(out[0..FRAME_HEADER_LEN]);
    @memcpy(out[FRAME_HEADER_LEN .. FRAME_HEADER_LEN + 8], opaque_data);
    return out[0 .. FRAME_HEADER_LEN + 8];
}

pub fn encodeRstStream(out: *[FRAME_HEADER_LEN + 4]u8, stream_id: u31, error_code: ErrorCode) Error![]const u8 {
    if (stream_id == 0) return Error.StreamIdZero;
    const hdr = FrameHeader{
        .length = 4,
        .frame_type = .rst_stream,
        .flags = Flags.NONE,
        .stream_id = stream_id,
    };
    hdr.encode(out[0..FRAME_HEADER_LEN]);
    std.mem.writeInt(u32, out[FRAME_HEADER_LEN..][0..4], @backingInt(error_code), .big);
    return out[0 .. FRAME_HEADER_LEN + 4];
}

pub fn encodeGoaway(
    out: []u8,
    last_stream_id: u31,
    error_code: ErrorCode,
    debug_data: []const u8,
) Error![]const u8 {
    const payload_len = 8 + debug_data.len;
    if (payload_len > MAX_FRAME_SIZE) return Error.FrameSizeError;
    if (out.len < FRAME_HEADER_LEN + payload_len) return Error.BufferTooSmall;

    const hdr = FrameHeader{
        .length = @intCast(payload_len),
        .frame_type = .goaway,
        .flags = Flags.NONE,
        .stream_id = 0,
    };
    hdr.encode(out[0..FRAME_HEADER_LEN]);
    std.mem.writeInt(u32, out[FRAME_HEADER_LEN..][0..4], @as(u32, last_stream_id), .big);
    std.mem.writeInt(u32, out[FRAME_HEADER_LEN + 4 ..][0..4], @backingInt(error_code), .big);
    if (debug_data.len > 0) {
        @memcpy(out[FRAME_HEADER_LEN + 8 .. FRAME_HEADER_LEN + 8 + debug_data.len], debug_data);
    }
    return out[0 .. FRAME_HEADER_LEN + payload_len];
}

pub fn encodeHeaders(
    out: []u8,
    stream_id: u31,
    header_block: []const u8,
    end_stream: bool,
    end_headers: bool,
) Error![]const u8 {
    if (stream_id == 0) return Error.StreamIdZero;
    if (header_block.len > MAX_FRAME_SIZE) return Error.FrameSizeError;
    if (out.len < FRAME_HEADER_LEN + header_block.len) return Error.BufferTooSmall;

    var flags: u8 = Flags.NONE;
    if (end_stream) flags |= Flags.END_STREAM;
    if (end_headers) flags |= Flags.END_HEADERS;

    const hdr = FrameHeader{
        .length = @intCast(header_block.len),
        .frame_type = .headers,
        .flags = flags,
        .stream_id = stream_id,
    };
    hdr.encode(out[0..FRAME_HEADER_LEN]);
    if (header_block.len > 0) {
        @memcpy(out[FRAME_HEADER_LEN .. FRAME_HEADER_LEN + header_block.len], header_block);
    }
    return out[0 .. FRAME_HEADER_LEN + header_block.len];
}

pub fn encodeDataFrame(
    out: []u8,
    stream_id: u31,
    payload: []const u8,
    end_stream: bool,
) Error![]const u8 {
    if (stream_id == 0) return Error.StreamIdZero;
    if (payload.len > MAX_FRAME_SIZE) return Error.FrameSizeError;
    if (out.len < FRAME_HEADER_LEN + payload.len) return Error.BufferTooSmall;

    const hdr = FrameHeader{
        .length = @intCast(payload.len),
        .frame_type = .data,
        .flags = if (end_stream) Flags.END_STREAM else Flags.NONE,
        .stream_id = stream_id,
    };
    hdr.encode(out[0..FRAME_HEADER_LEN]);
    if (payload.len > 0) {
        @memcpy(out[FRAME_HEADER_LEN .. FRAME_HEADER_LEN + payload.len], payload);
    }
    return out[0 .. FRAME_HEADER_LEN + payload.len];
}

pub fn encodeDataChunked(
    out: []u8,
    stream_id: u31,
    payload: []const u8,
    end_stream: bool,
) Error![]const u8 {
    if (stream_id == 0) return Error.StreamIdZero;
    if (payload.len == 0) {
        if (!end_stream) return out[0..0];
        return encodeDataFrame(out, stream_id, &.{}, true);
    }

    var pos: usize = 0;
    var offset: usize = 0;
    while (offset < payload.len) {
        const chunk_len = @min(MAX_FRAME_SIZE, payload.len - offset);
        const is_last = (offset + chunk_len) == payload.len;
        const frame = try encodeDataFrame(
            out[pos..],
            stream_id,
            payload[offset .. offset + chunk_len],
            end_stream and is_last,
        );
        pos += frame.len;
        offset += chunk_len;
    }
    return out[0..pos];
}

pub const HeaderField = struct {
    name: []const u8,
    value: []const u8,
};

// RFC 7541 Appendix A static table (1-indexed; slot 0 unused).
const STATIC_TABLE = [MAX_STATIC_INDEX + 1]HeaderField{
    .{ .name = "", .value = "" },
    .{ .name = ":authority", .value = "" },
    .{ .name = ":method", .value = "GET" },
    .{ .name = ":method", .value = "POST" },
    .{ .name = ":path", .value = "/" },
    .{ .name = ":path", .value = "/index.html" },
    .{ .name = ":scheme", .value = "http" },
    .{ .name = ":scheme", .value = "https" },
    .{ .name = ":status", .value = "200" },
    .{ .name = ":status", .value = "204" },
    .{ .name = ":status", .value = "206" },
    .{ .name = ":status", .value = "304" },
    .{ .name = ":status", .value = "400" },
    .{ .name = ":status", .value = "404" },
    .{ .name = ":status", .value = "500" },
    .{ .name = "accept-charset", .value = "" },
    .{ .name = "accept-encoding", .value = "gzip, deflate" },
    .{ .name = "accept-language", .value = "" },
    .{ .name = "accept-ranges", .value = "" },
    .{ .name = "accept", .value = "" },
    .{ .name = "access-control-allow-origin", .value = "" },
    .{ .name = "age", .value = "" },
    .{ .name = "allow", .value = "" },
    .{ .name = "authorization", .value = "" },
    .{ .name = "cache-control", .value = "" },
    .{ .name = "content-disposition", .value = "" },
    .{ .name = "content-encoding", .value = "" },
    .{ .name = "content-language", .value = "" },
    .{ .name = "content-length", .value = "" },
    .{ .name = "content-location", .value = "" },
    .{ .name = "content-range", .value = "" },
    .{ .name = "content-type", .value = "" },
    .{ .name = "cookie", .value = "" },
    .{ .name = "date", .value = "" },
    .{ .name = "etag", .value = "" },
    .{ .name = "expect", .value = "" },
    .{ .name = "expires", .value = "" },
    .{ .name = "from", .value = "" },
    .{ .name = "host", .value = "" },
    .{ .name = "if-match", .value = "" },
    .{ .name = "if-modified-since", .value = "" },
    .{ .name = "if-none-match", .value = "" },
    .{ .name = "if-range", .value = "" },
    .{ .name = "if-unmodified-since", .value = "" },
    .{ .name = "last-modified", .value = "" },
    .{ .name = "link", .value = "" },
    .{ .name = "location", .value = "" },
    .{ .name = "max-forwards", .value = "" },
    .{ .name = "proxy-authenticate", .value = "" },
    .{ .name = "proxy-authorization", .value = "" },
    .{ .name = "range", .value = "" },
    .{ .name = "referer", .value = "" },
    .{ .name = "refresh", .value = "" },
    .{ .name = "retry-after", .value = "" },
    .{ .name = "server", .value = "" },
    .{ .name = "set-cookie", .value = "" },
    .{ .name = "strict-transport-security", .value = "" },
    .{ .name = "transfer-encoding", .value = "" },
    .{ .name = "user-agent", .value = "" },
    .{ .name = "vary", .value = "" },
    .{ .name = "via", .value = "" },
    .{ .name = "www-authenticate", .value = "" },
};

fn findStaticExact(name: []const u8, value: []const u8) ?usize {
    for (STATIC_TABLE[1..], 1..) |entry, idx| {
        if (std.mem.eql(u8, entry.name, name) and std.mem.eql(u8, entry.value, value)) {
            return idx;
        }
    }
    return null;
}

fn findStaticName(name: []const u8) ?usize {
    for (STATIC_TABLE[1..], 1..) |entry, idx| {
        if (std.mem.eql(u8, entry.name, name)) return idx;
    }
    return null;
}

fn encodeInt(out: []u8, prefix_bits: u4, prefix_mask: u8, value: usize) Error!usize {
    if (out.len == 0) return Error.BufferTooSmall;
    const max_prefix: usize = (@as(usize, 1) << prefix_bits) - 1;
    if (value < max_prefix) {
        out[0] = prefix_mask | @as(u8, @intCast(value));
        return 1;
    }
    out[0] = prefix_mask | @as(u8, @intCast(max_prefix));
    var rem = value - max_prefix;
    var pos: usize = 1;
    while (rem >= 128) {
        if (pos >= out.len) return Error.BufferTooSmall;
        out[pos] = @as(u8, @intCast(rem & 0x7f)) | 0x80;
        rem >>= 7;
        pos += 1;
    }
    if (pos >= out.len) return Error.BufferTooSmall;
    out[pos] = @intCast(rem);
    return pos + 1;
}

fn decodeInt(in: []const u8, prefix_bits: u4) Error!struct { value: usize, consumed: usize } {
    if (in.len == 0) return Error.CompressionError;
    const max_prefix: usize = (@as(usize, 1) << prefix_bits) - 1;
    var val: usize = in[0] & @as(u8, @intCast(max_prefix));
    if (val < max_prefix) return .{ .value = val, .consumed = 1 };

    var m: std.math.Log2Int(usize) = 0;
    var pos: usize = 1;
    while (pos < in.len) {
        const b = in[pos];
        pos += 1;
        if (m >= @bitSizeOf(usize) - 7) return Error.IntegerOverflow;
        val = std.math.add(usize, val, @as(usize, b & 0x7f) << m) catch return Error.IntegerOverflow;
        m += 7;
        if ((b & 0x80) == 0) return .{ .value = val, .consumed = pos };
    }
    return Error.CompressionError;
}

fn encodePlainString(out: []u8, s: []const u8) Error!usize {
    const len_bytes = try encodeInt(out, 7, 0x00, s.len);
    if (len_bytes + s.len > out.len) return Error.BufferTooSmall;
    if (s.len > 0) @memcpy(out[len_bytes .. len_bytes + s.len], s);
    return len_bytes + s.len;
}

pub fn hpackEncode(out: []u8, headers: []const HeaderField) Error![]const u8 {
    var pos: usize = 0;
    for (headers) |h| {
        if (findStaticExact(h.name, h.value)) |idx| {
            pos += try encodeInt(out[pos..], 7, 0x80, idx);
        } else if (findStaticName(h.name)) |idx| {
            pos += try encodeInt(out[pos..], 4, 0x00, idx);
            pos += try encodePlainString(out[pos..], h.value);
        } else {
            if (pos >= out.len) return Error.BufferTooSmall;
            out[pos] = 0x00;
            pos += 1;
            pos += try encodePlainString(out[pos..], h.name);
            pos += try encodePlainString(out[pos..], h.value);
        }
    }
    return out[0..pos];
}

// RFC 7541 Appendix B Huffman codes (symbols 0..255 + 256 EOS).
const HuffCode = struct { code: u32, bits: u6 };
const HUFFMAN_CODES = [257]HuffCode{
    .{ .code = 0x1ff8, .bits = 13 },     .{ .code = 0x7fffd8, .bits = 23 },
    .{ .code = 0xfffffe2, .bits = 28 },  .{ .code = 0xfffffe3, .bits = 28 },
    .{ .code = 0xfffffe4, .bits = 28 },  .{ .code = 0xfffffe5, .bits = 28 },
    .{ .code = 0xfffffe6, .bits = 28 },  .{ .code = 0xfffffe7, .bits = 28 },
    .{ .code = 0xfffffe8, .bits = 28 },  .{ .code = 0xffffea, .bits = 24 },
    .{ .code = 0x3ffffffc, .bits = 30 }, .{ .code = 0xfffffe9, .bits = 28 },
    .{ .code = 0xfffffea, .bits = 28 },  .{ .code = 0x3ffffffd, .bits = 30 },
    .{ .code = 0xfffffeb, .bits = 28 },  .{ .code = 0xfffffec, .bits = 28 },
    .{ .code = 0xfffffed, .bits = 28 },  .{ .code = 0xfffffee, .bits = 28 },
    .{ .code = 0xfffffef, .bits = 28 },  .{ .code = 0xffffff0, .bits = 28 },
    .{ .code = 0xffffff1, .bits = 28 },  .{ .code = 0xffffff2, .bits = 28 },
    .{ .code = 0x3ffffffe, .bits = 30 }, .{ .code = 0xffffff3, .bits = 28 },
    .{ .code = 0xffffff4, .bits = 28 },  .{ .code = 0xffffff5, .bits = 28 },
    .{ .code = 0xffffff6, .bits = 28 },  .{ .code = 0xffffff7, .bits = 28 },
    .{ .code = 0xffffff8, .bits = 28 },  .{ .code = 0xffffff9, .bits = 28 },
    .{ .code = 0xffffffa, .bits = 28 },  .{ .code = 0xffffffb, .bits = 28 },
    .{ .code = 0x14, .bits = 6 },        .{ .code = 0x3f8, .bits = 10 },
    .{ .code = 0x3f9, .bits = 10 },      .{ .code = 0xffa, .bits = 12 },
    .{ .code = 0x1ff9, .bits = 13 },     .{ .code = 0x15, .bits = 6 },
    .{ .code = 0xf8, .bits = 8 },        .{ .code = 0x7fa, .bits = 11 },
    .{ .code = 0x3fa, .bits = 10 },      .{ .code = 0x3fb, .bits = 10 },
    .{ .code = 0xf9, .bits = 8 },        .{ .code = 0x7fb, .bits = 11 },
    .{ .code = 0xfa, .bits = 8 },        .{ .code = 0x16, .bits = 6 },
    .{ .code = 0x17, .bits = 6 },        .{ .code = 0x18, .bits = 6 },
    .{ .code = 0x0, .bits = 5 },         .{ .code = 0x1, .bits = 5 },
    .{ .code = 0x2, .bits = 5 },         .{ .code = 0x19, .bits = 6 },
    .{ .code = 0x1a, .bits = 6 },        .{ .code = 0x1b, .bits = 6 },
    .{ .code = 0x1c, .bits = 6 },        .{ .code = 0x1d, .bits = 6 },
    .{ .code = 0x1e, .bits = 6 },        .{ .code = 0x1f, .bits = 6 },
    .{ .code = 0x5c, .bits = 7 },        .{ .code = 0xfb, .bits = 8 },
    .{ .code = 0x7ffc, .bits = 15 },     .{ .code = 0x20, .bits = 6 },
    .{ .code = 0xffb, .bits = 12 },      .{ .code = 0x3fc, .bits = 10 },
    .{ .code = 0x1ffa, .bits = 13 },     .{ .code = 0x21, .bits = 6 },
    .{ .code = 0x5d, .bits = 7 },        .{ .code = 0x5e, .bits = 7 },
    .{ .code = 0x5f, .bits = 7 },        .{ .code = 0x60, .bits = 7 },
    .{ .code = 0x61, .bits = 7 },        .{ .code = 0x62, .bits = 7 },
    .{ .code = 0x63, .bits = 7 },        .{ .code = 0x64, .bits = 7 },
    .{ .code = 0x65, .bits = 7 },        .{ .code = 0x66, .bits = 7 },
    .{ .code = 0x67, .bits = 7 },        .{ .code = 0x68, .bits = 7 },
    .{ .code = 0x69, .bits = 7 },        .{ .code = 0x6a, .bits = 7 },
    .{ .code = 0x6b, .bits = 7 },        .{ .code = 0x6c, .bits = 7 },
    .{ .code = 0x6d, .bits = 7 },        .{ .code = 0x6e, .bits = 7 },
    .{ .code = 0x6f, .bits = 7 },        .{ .code = 0x70, .bits = 7 },
    .{ .code = 0x71, .bits = 7 },        .{ .code = 0x72, .bits = 7 },
    .{ .code = 0xfc, .bits = 8 },        .{ .code = 0x73, .bits = 7 },
    .{ .code = 0xfd, .bits = 8 },        .{ .code = 0x1ffb, .bits = 13 },
    .{ .code = 0x7fff0, .bits = 19 },    .{ .code = 0x1ffc, .bits = 13 },
    .{ .code = 0x3ffc, .bits = 14 },     .{ .code = 0x22, .bits = 6 },
    .{ .code = 0x7ffd, .bits = 15 },     .{ .code = 0x3, .bits = 5 },
    .{ .code = 0x23, .bits = 6 },        .{ .code = 0x4, .bits = 5 },
    .{ .code = 0x24, .bits = 6 },        .{ .code = 0x5, .bits = 5 },
    .{ .code = 0x25, .bits = 6 },        .{ .code = 0x26, .bits = 6 },
    .{ .code = 0x27, .bits = 6 },        .{ .code = 0x6, .bits = 5 },
    .{ .code = 0x74, .bits = 7 },        .{ .code = 0x75, .bits = 7 },
    .{ .code = 0x28, .bits = 6 },        .{ .code = 0x29, .bits = 6 },
    .{ .code = 0x2a, .bits = 6 },        .{ .code = 0x7, .bits = 5 },
    .{ .code = 0x2b, .bits = 6 },        .{ .code = 0x76, .bits = 7 },
    .{ .code = 0x2c, .bits = 6 },        .{ .code = 0x8, .bits = 5 },
    .{ .code = 0x9, .bits = 5 },         .{ .code = 0x2d, .bits = 6 },
    .{ .code = 0x77, .bits = 7 },        .{ .code = 0x78, .bits = 7 },
    .{ .code = 0x79, .bits = 7 },        .{ .code = 0x7a, .bits = 7 },
    .{ .code = 0x7b, .bits = 7 },        .{ .code = 0x7ffe, .bits = 15 },
    .{ .code = 0x7fc, .bits = 11 },      .{ .code = 0x3ffd, .bits = 14 },
    .{ .code = 0x1ffd, .bits = 13 },     .{ .code = 0xffffffc, .bits = 28 },
    .{ .code = 0xfffe6, .bits = 20 },    .{ .code = 0x3fffd2, .bits = 22 },
    .{ .code = 0xfffe7, .bits = 20 },    .{ .code = 0xfffe8, .bits = 20 },
    .{ .code = 0x3fffd3, .bits = 22 },   .{ .code = 0x3fffd4, .bits = 22 },
    .{ .code = 0x3fffd5, .bits = 22 },   .{ .code = 0x7fffd9, .bits = 23 },
    .{ .code = 0x3fffd6, .bits = 22 },   .{ .code = 0x7fffda, .bits = 23 },
    .{ .code = 0x7fffdb, .bits = 23 },   .{ .code = 0x7fffdc, .bits = 23 },
    .{ .code = 0x7fffdd, .bits = 23 },   .{ .code = 0x7fffde, .bits = 23 },
    .{ .code = 0xffffeb, .bits = 24 },   .{ .code = 0x7fffdf, .bits = 23 },
    .{ .code = 0xffffec, .bits = 24 },   .{ .code = 0xffffed, .bits = 24 },
    .{ .code = 0x3fffd7, .bits = 22 },   .{ .code = 0x7fffe0, .bits = 23 },
    .{ .code = 0xffffee, .bits = 24 },   .{ .code = 0x7fffe1, .bits = 23 },
    .{ .code = 0x7fffe2, .bits = 23 },   .{ .code = 0x7fffe3, .bits = 23 },
    .{ .code = 0x7fffe4, .bits = 23 },   .{ .code = 0x1fffdc, .bits = 21 },
    .{ .code = 0x3fffd8, .bits = 22 },   .{ .code = 0x7fffe5, .bits = 23 },
    .{ .code = 0x3fffd9, .bits = 22 },   .{ .code = 0x7fffe6, .bits = 23 },
    .{ .code = 0x7fffe7, .bits = 23 },   .{ .code = 0xffffef, .bits = 24 },
    .{ .code = 0x3fffda, .bits = 22 },   .{ .code = 0x1fffdd, .bits = 21 },
    .{ .code = 0xfffe9, .bits = 20 },    .{ .code = 0x3fffdb, .bits = 22 },
    .{ .code = 0x3fffdc, .bits = 22 },   .{ .code = 0x7fffe8, .bits = 23 },
    .{ .code = 0x7fffe9, .bits = 23 },   .{ .code = 0x1fffde, .bits = 21 },
    .{ .code = 0x7fffea, .bits = 23 },   .{ .code = 0x3fffdd, .bits = 22 },
    .{ .code = 0x3fffde, .bits = 22 },   .{ .code = 0xfffff0, .bits = 24 },
    .{ .code = 0x1fffdf, .bits = 21 },   .{ .code = 0x3fffdf, .bits = 22 },
    .{ .code = 0x7fffeb, .bits = 23 },   .{ .code = 0x7fffec, .bits = 23 },
    .{ .code = 0x1fffe0, .bits = 21 },   .{ .code = 0x1fffe1, .bits = 21 },
    .{ .code = 0x3fffe0, .bits = 22 },   .{ .code = 0x1fffe2, .bits = 21 },
    .{ .code = 0x7fffed, .bits = 23 },   .{ .code = 0x3fffe1, .bits = 22 },
    .{ .code = 0x7fffee, .bits = 23 },   .{ .code = 0x7fffef, .bits = 23 },
    .{ .code = 0xfffea, .bits = 20 },    .{ .code = 0x3fffe2, .bits = 22 },
    .{ .code = 0x3fffe3, .bits = 22 },   .{ .code = 0x3fffe4, .bits = 22 },
    .{ .code = 0x7ffff0, .bits = 23 },   .{ .code = 0x3fffe5, .bits = 22 },
    .{ .code = 0x3fffe6, .bits = 22 },   .{ .code = 0x7ffff1, .bits = 23 },
    .{ .code = 0x3ffffe0, .bits = 26 },  .{ .code = 0x3ffffe1, .bits = 26 },
    .{ .code = 0xfffeb, .bits = 20 },    .{ .code = 0x7fff1, .bits = 19 },
    .{ .code = 0x3fffe7, .bits = 22 },   .{ .code = 0x7ffff2, .bits = 23 },
    .{ .code = 0x3fffe8, .bits = 22 },   .{ .code = 0x1ffffec, .bits = 25 },
    .{ .code = 0x3ffffe2, .bits = 26 },  .{ .code = 0x3ffffe3, .bits = 26 },
    .{ .code = 0x3ffffe4, .bits = 26 },  .{ .code = 0x7ffffde, .bits = 27 },
    .{ .code = 0x7ffffdf, .bits = 27 },  .{ .code = 0x3ffffe5, .bits = 26 },
    .{ .code = 0xfffff1, .bits = 24 },   .{ .code = 0x1ffffed, .bits = 25 },
    .{ .code = 0x7fff2, .bits = 19 },    .{ .code = 0x1fffe3, .bits = 21 },
    .{ .code = 0x3ffffe6, .bits = 26 },  .{ .code = 0x7ffffe0, .bits = 27 },
    .{ .code = 0x7ffffe1, .bits = 27 },  .{ .code = 0x3ffffe7, .bits = 26 },
    .{ .code = 0x7ffffe2, .bits = 27 },  .{ .code = 0xfffff2, .bits = 24 },
    .{ .code = 0x1fffe4, .bits = 21 },   .{ .code = 0x1fffe5, .bits = 21 },
    .{ .code = 0x3ffffe8, .bits = 26 },  .{ .code = 0x3ffffe9, .bits = 26 },
    .{ .code = 0xffffffd, .bits = 28 },  .{ .code = 0x7ffffe3, .bits = 27 },
    .{ .code = 0x7ffffe4, .bits = 27 },  .{ .code = 0x7ffffe5, .bits = 27 },
    .{ .code = 0xfffec, .bits = 20 },    .{ .code = 0xfffff3, .bits = 24 },
    .{ .code = 0xfffed, .bits = 20 },    .{ .code = 0x1fffe6, .bits = 21 },
    .{ .code = 0x3fffe9, .bits = 22 },   .{ .code = 0x1fffe7, .bits = 21 },
    .{ .code = 0x1fffe8, .bits = 21 },   .{ .code = 0x7ffff3, .bits = 23 },
    .{ .code = 0x3fffea, .bits = 22 },   .{ .code = 0x3fffeb, .bits = 22 },
    .{ .code = 0x1ffffee, .bits = 25 },  .{ .code = 0x1ffffef, .bits = 25 },
    .{ .code = 0xfffff4, .bits = 24 },   .{ .code = 0xfffff5, .bits = 24 },
    .{ .code = 0x3ffffea, .bits = 26 },  .{ .code = 0x7ffff4, .bits = 23 },
    .{ .code = 0x3ffffeb, .bits = 26 },  .{ .code = 0x7ffffe6, .bits = 27 },
    .{ .code = 0x3ffffec, .bits = 26 },  .{ .code = 0x3ffffed, .bits = 26 },
    .{ .code = 0x7ffffe7, .bits = 27 },  .{ .code = 0x7ffffe8, .bits = 27 },
    .{ .code = 0x7ffffe9, .bits = 27 },  .{ .code = 0x7ffffea, .bits = 27 },
    .{ .code = 0x7ffffeb, .bits = 27 },  .{ .code = 0xffffffe, .bits = 28 },
    .{ .code = 0x7ffffec, .bits = 27 },  .{ .code = 0x7ffffed, .bits = 27 },
    .{ .code = 0x7ffffee, .bits = 27 },  .{ .code = 0x7ffffef, .bits = 27 },
    .{ .code = 0x7fffff0, .bits = 27 },  .{ .code = 0x3ffffee, .bits = 26 },
    .{ .code = 0x3fffffff, .bits = 30 },
};

const HuffNode = struct {
    child: [2]u16 = .{ 0, 0 },
    sym: i16 = -1,
};

const HUFFMAN_TRIE = blk: {
    @setEvalBranchQuota(200_000);
    var nodes: [513]HuffNode = @splat(HuffNode{});
    var count: u16 = 1;
    var kraft_sum: u64 = 0;

    for (HUFFMAN_CODES, 0..) |entry, sym| {
        kraft_sum += @as(u64, 1) << (30 - entry.bits);
        var cur: u16 = 0;
        var shift: u6 = entry.bits;
        while (shift > 0) {
            shift -= 1;
            const bit: usize = @intCast((entry.code >> shift) & 1);
            if (nodes[cur].sym >= 0) @compileError("Huffman prefix collision");
            if (nodes[cur].child[bit] == 0) {
                nodes[cur].child[bit] = count;
                count += 1;
            }
            cur = nodes[cur].child[bit];
        }
        if (nodes[cur].sym >= 0 or nodes[cur].child[0] != 0 or nodes[cur].child[1] != 0) {
            @compileError("Huffman leaf collision");
        }
        nodes[cur].sym = @intCast(sym);
    }

    if (kraft_sum != (@as(u64, 1) << 30)) @compileError("Huffman Kraft sum mismatch");
    var final_nodes: [count]HuffNode = undefined;
    @memcpy(&final_nodes, nodes[0..count]);
    break :blk final_nodes;
};

fn decodeHuffman(encoded: []const u8, out: []u8) Error![]const u8 {
    var out_pos: usize = 0;
    var node: u16 = 0;
    var sym_bits: u8 = 0;
    var all_ones: bool = true;

    for (encoded) |byte| {
        var bit_idx: u4 = 8;
        while (bit_idx > 0) {
            bit_idx -= 1;
            const b: u1 = @intCast((byte >> @intCast(bit_idx)) & 1);
            if (b == 0) all_ones = false;
            node = HUFFMAN_TRIE[node].child[b];
            sym_bits += 1;
            const sym = HUFFMAN_TRIE[node].sym;
            if (sym >= 0) {
                if (sym == 256) return Error.CompressionError;
                if (out_pos >= out.len) return Error.BufferTooSmall;
                out[out_pos] = @intCast(sym);
                out_pos += 1;
                node = 0;
                sym_bits = 0;
                all_ones = true;
            }
        }
    }

    if (sym_bits > 7 or (sym_bits > 0 and !all_ones)) return Error.CompressionError;
    return out[0..out_pos];
}

fn decodeString(in: []const u8, scratch: []u8, scratch_pos: *usize) Error!struct { str: []const u8, consumed: usize } {
    if (in.len == 0) return Error.CompressionError;
    const huffman = (in[0] & 0x80) != 0;
    const len_res = try decodeInt(in, 7);
    const str_len = len_res.value;
    const hdr_len = len_res.consumed;
    if (hdr_len + str_len > in.len) return Error.CompressionError;

    const raw = in[hdr_len .. hdr_len + str_len];
    if (huffman) {
        const decoded = try decodeHuffman(raw, scratch[scratch_pos.*..]);
        scratch_pos.* += decoded.len;
        return .{ .str = decoded, .consumed = hdr_len + str_len };
    }
    if (scratch_pos.* + raw.len > scratch.len) return Error.BufferTooSmall;
    const dst = scratch[scratch_pos.* .. scratch_pos.* + raw.len];
    if (raw.len > 0) @memcpy(dst, raw);
    scratch_pos.* += raw.len;
    return .{ .str = dst, .consumed = hdr_len + str_len };
}

pub fn hpackDecode(
    block: []const u8,
    out_headers: []HeaderField,
    scratch: []u8,
) Error![]const HeaderField {
    var pos: usize = 0;
    var hdr_count: usize = 0;
    var scratch_pos: usize = 0;

    while (pos < block.len) {
        const b = block[pos];
        if ((b & 0x80) != 0) {
            const idx_res = try decodeInt(block[pos..], 7);
            pos += idx_res.consumed;
            if (idx_res.value == 0 or idx_res.value > MAX_STATIC_INDEX) return Error.CompressionError;
            if (hdr_count >= out_headers.len) return Error.BufferTooSmall;
            out_headers[hdr_count] = STATIC_TABLE[idx_res.value];
            hdr_count += 1;
        } else if ((b & 0xe0) == 0x20) {
            // Dynamic table size update: we advertise SETTINGS_HEADER_TABLE_SIZE = 0.
            const sz_res = try decodeInt(block[pos..], 5);
            pos += sz_res.consumed;
            if (sz_res.value > 0) return Error.CompressionError;
        } else {
            const prefix_bits: u4 = if ((b & 0xc0) == 0x40) 6 else 4;
            const idx_res = try decodeInt(block[pos..], prefix_bits);
            pos += idx_res.consumed;

            var name: []const u8 = undefined;
            if (idx_res.value == 0) {
                const name_res = try decodeString(block[pos..], scratch, &scratch_pos);
                pos += name_res.consumed;
                name = name_res.str;
            } else {
                if (idx_res.value > MAX_STATIC_INDEX) return Error.CompressionError;
                name = STATIC_TABLE[idx_res.value].name;
            }

            const val_res = try decodeString(block[pos..], scratch, &scratch_pos);
            pos += val_res.consumed;
            if (hdr_count >= out_headers.len) return Error.BufferTooSmall;
            out_headers[hdr_count] = .{ .name = name, .value = val_res.str };
            hdr_count += 1;
        }
    }

    return out_headers[0..hdr_count];
}

pub const FrameFeedResult = union(enum) {
    need_more,
    frame: struct {
        header: FrameHeader,
        payload: []const u8,
        consumed: usize,
    },
    err: Error,
};

pub const FrameDecoder = struct {
    pub const MAX_CTRL_BUF: usize = 1024;

    const State = enum {
        idle,
        data_pad_len,
        data_payload,
        data_padding,
    };

    buf: [FRAME_HEADER_LEN + MAX_CTRL_BUF]u8 = undefined,
    len: usize = 0,
    state: State = .idle,
    data_hdr: FrameHeader = undefined,
    data_rem: usize = 0,
    pad_rem: usize = 0,

    pub fn init() FrameDecoder {
        return .{};
    }

    pub fn feed(self: *FrameDecoder, data: []const u8) FrameFeedResult {
        if (data.len == 0) return .need_more;

        if (self.len == 0) {
            if (data.len < FRAME_HEADER_LEN) {
                @memcpy(self.buf[0..data.len], data);
                self.len = data.len;
                return .need_more;
            }
            const hdr = FrameHeader.decode(data[0..FRAME_HEADER_LEN]);
            if (hdr.length > MAX_FRAME_SIZE) return .{ .err = Error.FrameSizeError };
            const total = FRAME_HEADER_LEN + @as(usize, hdr.length);
            if (data.len >= total) {
                return .{ .frame = .{
                    .header = hdr,
                    .payload = data[FRAME_HEADER_LEN..total],
                    .consumed = total,
                } };
            }
            if (hdr.length > MAX_CTRL_BUF) return .{ .err = Error.FrameSizeError };
            @memcpy(self.buf[0..data.len], data);
            self.len = data.len;
            return .need_more;
        }

        const prev_len = self.len;
        if (prev_len < FRAME_HEADER_LEN) {
            const need_hdr = FRAME_HEADER_LEN - prev_len;
            const take = @min(need_hdr, data.len);
            @memcpy(self.buf[prev_len .. prev_len + take], data[0..take]);
            self.len += take;
            if (self.len < FRAME_HEADER_LEN) return .need_more;

            const hdr = FrameHeader.decode(self.buf[0..FRAME_HEADER_LEN]);
            if (hdr.length > MAX_FRAME_SIZE) return .{ .err = Error.FrameSizeError };
            if (hdr.length > MAX_CTRL_BUF) return .{ .err = Error.FrameSizeError };
            const total = FRAME_HEADER_LEN + @as(usize, hdr.length);
            const rem_data = data[take..];
            const rem_needed = total - self.len;
            if (rem_data.len < rem_needed) {
                @memcpy(self.buf[self.len .. self.len + rem_data.len], rem_data);
                self.len += rem_data.len;
                return .need_more;
            }
            if (rem_needed > 0) {
                @memcpy(self.buf[self.len .. self.len + rem_needed], rem_data[0..rem_needed]);
            }
            self.len = 0;
            return .{ .frame = .{
                .header = hdr,
                .payload = self.buf[FRAME_HEADER_LEN..total],
                .consumed = take + rem_needed,
            } };
        }

        const hdr = FrameHeader.decode(self.buf[0..FRAME_HEADER_LEN]);
        if (hdr.length > MAX_FRAME_SIZE) return .{ .err = Error.FrameSizeError };
        if (hdr.length > MAX_CTRL_BUF) return .{ .err = Error.FrameSizeError };
        const total = FRAME_HEADER_LEN + @as(usize, hdr.length);
        const rem_needed = total - prev_len;
        if (data.len < rem_needed) {
            @memcpy(self.buf[prev_len .. prev_len + data.len], data);
            self.len += data.len;
            return .need_more;
        }
        if (rem_needed > 0) {
            @memcpy(self.buf[prev_len .. prev_len + rem_needed], data[0..rem_needed]);
        }
        self.len = 0;
        return .{ .frame = .{
            .header = hdr,
            .payload = self.buf[FRAME_HEADER_LEN..total],
            .consumed = rem_needed,
        } };
    }
};

pub const ConnectionEvent = union(enum) {
    need_more,
    preface_done: usize,
    settings: struct {
        ack_frame: []const u8,
        consumed: usize,
    },
    settings_ack: usize,
    ping: struct {
        ack_frame: []const u8,
        consumed: usize,
    },
    ping_ack: struct {
        opaque_data: [8]u8,
        consumed: usize,
    },
    window_update: struct {
        stream_id: u31,
        increment: u31,
        consumed: usize,
    },
    rst_stream: struct {
        stream_id: u31,
        error_code: ErrorCode,
        consumed: usize,
    },
    goaway: struct {
        last_stream_id: u31,
        error_code: ErrorCode,
        debug_data: []const u8,
        consumed: usize,
    },
    headers: struct {
        stream_id: u31,
        header_block: []const u8,
        end_stream: bool,
        end_headers: bool,
        consumed: usize,
    },
    data: struct {
        stream_id: u31,
        payload: []const u8,
        end_stream: bool,
        window_update_frame: []const u8,
        consumed: usize,
    },
    ignored: usize,
    err: Error,
};

pub const H2Connection = struct {
    role: Role,
    preface_done: bool,
    preface_pos: usize = 0,
    local_settings_acked: bool = false,
    remote_settings_acked: bool = false,
    peer_max_frame_size: u32 = MAX_FRAME_SIZE,
    peer_initial_window_size: u32 = DEFAULT_WINDOW_SIZE,
    send_window: i64 = DEFAULT_WINDOW_SIZE,
    recv_window: u32 = DEFAULT_WINDOW_SIZE,
    next_stream_id: u31,
    last_peer_stream_id: u31 = 0,
    goaway_received: bool = false,
    pending_wu: bool = false,
    decoder: FrameDecoder = FrameDecoder.init(),

    pub fn init(role: Role) H2Connection {
        return .{
            .role = role,
            .preface_done = role == .client,
            .next_stream_id = if (role == .client) 1 else 2,
        };
    }

    pub fn buildClientInit(self: *H2Connection, out: []u8) Error![]const u8 {
        if (self.role != .client) return Error.InvalidState;
        const init_settings = [_]Setting{
            .{ .id = .header_table_size, .value = 0 },
            .{ .id = .enable_push, .value = 0 },
            .{ .id = .max_frame_size, .value = MAX_FRAME_SIZE },
        };
        if (out.len < CLIENT_PREFACE.len + FRAME_HEADER_LEN + init_settings.len * 6) {
            return Error.BufferTooSmall;
        }
        @memcpy(out[0..CLIENT_PREFACE.len], CLIENT_PREFACE);
        const settings_frame = try encodeSettings(out[CLIENT_PREFACE.len..], &init_settings);
        return out[0 .. CLIENT_PREFACE.len + settings_frame.len];
    }

    pub fn buildServerInit(self: *H2Connection, out: []u8) Error![]const u8 {
        if (self.role != .server) return Error.InvalidState;
        const init_settings = [_]Setting{
            .{ .id = .header_table_size, .value = 0 },
            .{ .id = .max_frame_size, .value = MAX_FRAME_SIZE },
        };
        return encodeSettings(out, &init_settings);
    }

    pub fn nextStreamId(self: *H2Connection) u31 {
        const id = self.next_stream_id;
        self.next_stream_id +%= 2;
        return id;
    }

    pub fn buildRequestHeaders(
        self: *H2Connection,
        out: []u8,
        method: []const u8,
        scheme: []const u8,
        path: []const u8,
        authority: []const u8,
        extra_headers: []const HeaderField,
        end_stream: bool,
    ) Error!struct { stream_id: u31, frame: []const u8 } {
        if (self.role != .client) return Error.InvalidState;
        const stream_id = self.nextStreamId();
        var hdrs_buf: [32]HeaderField = undefined;
        if (4 + extra_headers.len > hdrs_buf.len) return Error.BufferTooSmall;

        hdrs_buf[0] = .{ .name = ":method", .value = method };
        hdrs_buf[1] = .{ .name = ":scheme", .value = scheme };
        hdrs_buf[2] = .{ .name = ":path", .value = if (path.len == 0) "/" else path };
        hdrs_buf[3] = .{ .name = ":authority", .value = authority };
        for (extra_headers, 0..) |eh, i| {
            hdrs_buf[4 + i] = eh;
        }

        var hpack_buf: [MAX_FRAME_SIZE]u8 = undefined;
        const block = try hpackEncode(&hpack_buf, hdrs_buf[0 .. 4 + extra_headers.len]);
        const frame = try encodeHeaders(out, stream_id, block, end_stream, true);
        return .{ .stream_id = stream_id, .frame = frame };
    }

    pub fn buildResponseHeaders(
        self: *H2Connection,
        out: []u8,
        stream_id: u31,
        status: []const u8,
        extra_headers: []const HeaderField,
        end_stream: bool,
    ) Error![]const u8 {
        if (self.role != .server) return Error.InvalidState;
        var hdrs_buf: [32]HeaderField = undefined;
        if (1 + extra_headers.len > hdrs_buf.len) return Error.BufferTooSmall;

        hdrs_buf[0] = .{ .name = ":status", .value = status };
        for (extra_headers, 0..) |eh, i| {
            hdrs_buf[1 + i] = eh;
        }

        var hpack_buf: [MAX_FRAME_SIZE]u8 = undefined;
        const block = try hpackEncode(&hpack_buf, hdrs_buf[0 .. 1 + extra_headers.len]);
        return encodeHeaders(out, stream_id, block, end_stream, true);
    }

    pub fn feed(self: *H2Connection, data: []const u8, ctrl_out: []u8) ConnectionEvent {
        if (data.len == 0) return .need_more;

        if (!self.preface_done) {
            const rem = CLIENT_PREFACE.len - self.preface_pos;
            const take = @min(rem, data.len);
            if (!std.mem.eql(u8, data[0..take], CLIENT_PREFACE[self.preface_pos .. self.preface_pos + take])) {
                return .{ .err = Error.InvalidPreface };
            }
            self.preface_pos += take;
            if (self.preface_pos < CLIENT_PREFACE.len) return .need_more;
            self.preface_done = true;
            return .{ .preface_done = take };
        }

        switch (self.decoder.state) {
            .idle => return self.feedIdle(data, ctrl_out),
            .data_pad_len => {
                const pad_len = data[0];
                if (1 + @as(usize, pad_len) > self.decoder.data_hdr.length) {
                    return .{ .err = Error.ProtocolError };
                }
                self.decoder.data_rem = self.decoder.data_hdr.length - 1 - pad_len;
                self.decoder.pad_rem = pad_len;
                return self.streamDataPayload(data[1..], 1, ctrl_out);
            },
            .data_payload => return self.streamDataPayload(data, 0, ctrl_out),
            .data_padding => {
                const skip = @min(data.len, self.decoder.pad_rem);
                self.decoder.pad_rem -= skip;
                if (self.decoder.pad_rem == 0) {
                    self.decoder.state = .idle;
                    return .{ .data = .{
                        .stream_id = self.decoder.data_hdr.stream_id,
                        .payload = data[0..0],
                        .end_stream = (self.decoder.data_hdr.flags & Flags.END_STREAM) != 0,
                        .window_update_frame = self.takePendingWindowUpdate(ctrl_out) catch |e| return .{ .err = e },
                        .consumed = skip,
                    } };
                }
                return .{ .ignored = skip };
            },
        }
    }

    fn takePendingWindowUpdate(self: *H2Connection, ctrl_out: []u8) Error![]const u8 {
        if (!self.pending_wu) return ctrl_out[0..0];
        self.pending_wu = false;
        const inc: u31 = @intCast(DEFAULT_WINDOW_SIZE - self.recv_window);
        if (ctrl_out.len < FRAME_HEADER_LEN + 4) return Error.BufferTooSmall;
        const wu = encodeWindowUpdate(ctrl_out[0 .. FRAME_HEADER_LEN + 4], 0, inc) catch return Error.FlowControlError;
        self.recv_window += inc;
        return wu;
    }

    fn beginDataFrame(self: *H2Connection, hdr: FrameHeader, rest: []const u8, hdr_consumed: usize, ctrl_out: []u8) ConnectionEvent {
        if (hdr.stream_id == 0) return .{ .err = Error.StreamIdZero };
        if (hdr.length > self.recv_window) return .{ .err = Error.FlowControlError };
        self.recv_window -= hdr.length;
        if (self.recv_window <= DEFAULT_WINDOW_SIZE / 2) {
            self.pending_wu = true;
        }
        self.decoder.data_hdr = hdr;

        if ((hdr.flags & Flags.PADDED) != 0) {
            if (hdr.length < 1) return .{ .err = Error.FrameSizeError };
            if (rest.len == 0) {
                self.decoder.state = .data_pad_len;
                return .need_more;
            }
            const pad_len = rest[0];
            if (1 + @as(usize, pad_len) > hdr.length) return .{ .err = Error.ProtocolError };
            self.decoder.data_rem = hdr.length - 1 - pad_len;
            self.decoder.pad_rem = pad_len;
            return self.streamDataPayload(rest[1..], hdr_consumed + 1, ctrl_out);
        }

        self.decoder.data_rem = hdr.length;
        self.decoder.pad_rem = 0;
        return self.streamDataPayload(rest, hdr_consumed, ctrl_out);
    }

    fn streamDataPayload(self: *H2Connection, data: []const u8, base_consumed: usize, ctrl_out: []u8) ConnectionEvent {
        const wu = self.takePendingWindowUpdate(ctrl_out) catch |e| return .{ .err = e };
        if (self.decoder.data_rem == 0) {
            if (self.decoder.pad_rem > 0) {
                const skip = @min(data.len, self.decoder.pad_rem);
                self.decoder.pad_rem -= skip;
                if (self.decoder.pad_rem == 0) {
                    self.decoder.state = .idle;
                    return .{ .data = .{
                        .stream_id = self.decoder.data_hdr.stream_id,
                        .payload = data[0..0],
                        .end_stream = (self.decoder.data_hdr.flags & Flags.END_STREAM) != 0,
                        .window_update_frame = wu,
                        .consumed = base_consumed + skip,
                    } };
                }
                self.decoder.state = .data_padding;
                return .{ .data = .{
                    .stream_id = self.decoder.data_hdr.stream_id,
                    .payload = data[0..0],
                    .end_stream = false,
                    .window_update_frame = wu,
                    .consumed = base_consumed + skip,
                } };
            }
            self.decoder.state = .idle;
            return .{ .data = .{
                .stream_id = self.decoder.data_hdr.stream_id,
                .payload = data[0..0],
                .end_stream = (self.decoder.data_hdr.flags & Flags.END_STREAM) != 0,
                .window_update_frame = wu,
                .consumed = base_consumed,
            } };
        }

        const take = @min(data.len, self.decoder.data_rem);
        if (take == 0) {
            self.decoder.state = .data_payload;
            if (wu.len > 0) {
                return .{ .data = .{
                    .stream_id = self.decoder.data_hdr.stream_id,
                    .payload = data[0..0],
                    .end_stream = false,
                    .window_update_frame = wu,
                    .consumed = base_consumed,
                } };
            }
            return .need_more;
        }

        self.decoder.data_rem -= take;
        if (self.decoder.data_rem == 0) {
            if (self.decoder.pad_rem > 0) {
                const skip = @min(data.len - take, self.decoder.pad_rem);
                self.decoder.pad_rem -= skip;
                self.decoder.state = if (self.decoder.pad_rem == 0) .idle else .data_padding;
                return .{ .data = .{
                    .stream_id = self.decoder.data_hdr.stream_id,
                    .payload = data[0..take],
                    .end_stream = (self.decoder.pad_rem == 0) and ((self.decoder.data_hdr.flags & Flags.END_STREAM) != 0),
                    .window_update_frame = wu,
                    .consumed = base_consumed + take + skip,
                } };
            }
            self.decoder.state = .idle;
            return .{ .data = .{
                .stream_id = self.decoder.data_hdr.stream_id,
                .payload = data[0..take],
                .end_stream = (self.decoder.data_hdr.flags & Flags.END_STREAM) != 0,
                .window_update_frame = wu,
                .consumed = base_consumed + take,
            } };
        }

        self.decoder.state = .data_payload;
        return .{ .data = .{
            .stream_id = self.decoder.data_hdr.stream_id,
            .payload = data[0..take],
            .end_stream = false,
            .window_update_frame = wu,
            .consumed = base_consumed + take,
        } };
    }

    fn feedIdle(self: *H2Connection, data: []const u8, ctrl_out: []u8) ConnectionEvent {
        if (self.decoder.len == 0) {
            if (data.len >= FRAME_HEADER_LEN) {
                const hdr = FrameHeader.decode(data[0..FRAME_HEADER_LEN]);
                if (hdr.length > MAX_FRAME_SIZE) return .{ .err = Error.FrameSizeError };
                if (hdr.frame_type == .data) {
                    return self.beginDataFrame(hdr, data[FRAME_HEADER_LEN..], FRAME_HEADER_LEN, ctrl_out);
                }
            }
        } else if (self.decoder.len < FRAME_HEADER_LEN) {
            const need_hdr = FRAME_HEADER_LEN - self.decoder.len;
            const take = @min(need_hdr, data.len);
            @memcpy(self.decoder.buf[self.decoder.len .. self.decoder.len + take], data[0..take]);
            self.decoder.len += take;
            if (self.decoder.len < FRAME_HEADER_LEN) return .need_more;

            const hdr = FrameHeader.decode(self.decoder.buf[0..FRAME_HEADER_LEN]);
            if (hdr.length > MAX_FRAME_SIZE) return .{ .err = Error.FrameSizeError };
            if (hdr.frame_type == .data) {
                self.decoder.len = 0;
                return self.beginDataFrame(hdr, data[take..], take, ctrl_out);
            }
            if (hdr.length > FrameDecoder.MAX_CTRL_BUF) return .{ .err = Error.FrameSizeError };
            const total = FRAME_HEADER_LEN + @as(usize, hdr.length);
            const rem_data = data[take..];
            const rem_needed = total - self.decoder.len;
            if (rem_data.len < rem_needed) {
                @memcpy(self.decoder.buf[self.decoder.len .. self.decoder.len + rem_data.len], rem_data);
                self.decoder.len += rem_data.len;
                return .need_more;
            }
            if (rem_needed > 0) {
                @memcpy(self.decoder.buf[self.decoder.len .. self.decoder.len + rem_needed], rem_data[0..rem_needed]);
            }
            self.decoder.len = 0;
            return self.handleFrame(hdr, self.decoder.buf[FRAME_HEADER_LEN..total], take + rem_needed, ctrl_out);
        }

        const res = self.decoder.feed(data);
        switch (res) {
            .need_more => return .need_more,
            .err => |e| return .{ .err = e },
            .frame => |f| return self.handleFrame(f.header, f.payload, f.consumed, ctrl_out),
        }
    }

    fn handleFrame(
        self: *H2Connection,
        hdr: FrameHeader,
        payload: []const u8,
        consumed: usize,
        ctrl_out: []u8,
    ) ConnectionEvent {
        switch (hdr.frame_type) {
            .settings => {
                if (hdr.stream_id != 0) return .{ .err = Error.StreamIdNonZero };
                if ((hdr.flags & Flags.ACK) != 0) {
                    if (hdr.length != 0) return .{ .err = Error.FrameSizeError };
                    self.local_settings_acked = true;
                    return .{ .settings_ack = consumed };
                }
                if (hdr.length % 6 != 0) return .{ .err = Error.FrameSizeError };
                var i: usize = 0;
                while (i < payload.len) : (i += 6) {
                    const id: SettingId = @fromBackingInt(@intCast(std.mem.readInt(u16, payload[i..][0..2], .big)));
                    const val = std.mem.readInt(u32, payload[i + 2 ..][0..4], .big);
                    switch (id) {
                        .max_frame_size => {
                            if (val < MAX_FRAME_SIZE or val > 16777215) return .{ .err = Error.ProtocolError };
                            self.peer_max_frame_size = val;
                        },
                        .initial_window_size => {
                            if (val > 0x7fffffff) return .{ .err = Error.FlowControlError };
                            self.peer_initial_window_size = val;
                        },
                        else => {},
                    }
                }
                if (ctrl_out.len < FRAME_HEADER_LEN) return .{ .err = Error.BufferTooSmall };
                const ack = encodeSettingsAck(ctrl_out[0..FRAME_HEADER_LEN]);
                self.remote_settings_acked = true;
                return .{ .settings = .{ .ack_frame = ack, .consumed = consumed } };
            },
            .ping => {
                if (hdr.stream_id != 0) return .{ .err = Error.StreamIdNonZero };
                if (hdr.length != 8) return .{ .err = Error.FrameSizeError };
                if ((hdr.flags & Flags.ACK) != 0) {
                    var op: [8]u8 = undefined;
                    @memcpy(&op, payload[0..8]);
                    return .{ .ping_ack = .{ .opaque_data = op, .consumed = consumed } };
                }
                if (ctrl_out.len < FRAME_HEADER_LEN + 8) return .{ .err = Error.BufferTooSmall };
                const ack = encodePing(ctrl_out[0 .. FRAME_HEADER_LEN + 8], true, payload[0..8]);
                return .{ .ping = .{ .ack_frame = ack, .consumed = consumed } };
            },
            .window_update => {
                if (hdr.length != 4) return .{ .err = Error.FrameSizeError };
                const inc: u31 = @truncate(std.mem.readInt(u32, payload[0..4], .big));
                if (inc == 0) return .{ .err = Error.InvalidWindowIncrement };
                if (hdr.stream_id == 0) {
                    const next_win = self.send_window + @as(i64, inc);
                    if (next_win > 0x7fffffff) return .{ .err = Error.FlowControlError };
                    self.send_window = next_win;
                }
                return .{ .window_update = .{ .stream_id = hdr.stream_id, .increment = inc, .consumed = consumed } };
            },
            .rst_stream => {
                if (hdr.stream_id == 0) return .{ .err = Error.StreamIdZero };
                if (hdr.length != 4) return .{ .err = Error.FrameSizeError };
                const code: ErrorCode = @fromBackingInt(@intCast(std.mem.readInt(u32, payload[0..4], .big)));
                return .{ .rst_stream = .{ .stream_id = hdr.stream_id, .error_code = code, .consumed = consumed } };
            },
            .goaway => {
                if (hdr.stream_id != 0) return .{ .err = Error.StreamIdNonZero };
                if (hdr.length < 8) return .{ .err = Error.FrameSizeError };
                const last_id: u31 = @truncate(std.mem.readInt(u32, payload[0..4], .big));
                const code: ErrorCode = @fromBackingInt(@intCast(std.mem.readInt(u32, payload[4..8], .big)));
                self.goaway_received = true;
                return .{ .goaway = .{
                    .last_stream_id = last_id,
                    .error_code = code,
                    .debug_data = payload[8..],
                    .consumed = consumed,
                } };
            },
            .headers => {
                if (hdr.stream_id == 0) return .{ .err = Error.StreamIdZero };
                var start: usize = 0;
                var end: usize = payload.len;
                if ((hdr.flags & Flags.PADDED) != 0) {
                    if (payload.len < 1) return .{ .err = Error.FrameSizeError };
                    const pad_len = payload[0];
                    start += 1;
                    if (start + pad_len > end) return .{ .err = Error.ProtocolError };
                    end -= pad_len;
                }
                if ((hdr.flags & Flags.PRIORITY) != 0) {
                    if (start + 5 > end) return .{ .err = Error.FrameSizeError };
                    start += 5;
                }
                self.last_peer_stream_id = @max(self.last_peer_stream_id, hdr.stream_id);
                return .{ .headers = .{
                    .stream_id = hdr.stream_id,
                    .header_block = payload[start..end],
                    .end_stream = (hdr.flags & Flags.END_STREAM) != 0,
                    .end_headers = (hdr.flags & Flags.END_HEADERS) != 0,
                    .consumed = consumed,
                } };
            },
            .data => {
                if (hdr.stream_id == 0) return .{ .err = Error.StreamIdZero };
                var start: usize = 0;
                var end: usize = payload.len;
                if ((hdr.flags & Flags.PADDED) != 0) {
                    if (payload.len < 1) return .{ .err = Error.FrameSizeError };
                    const pad_len = payload[0];
                    start += 1;
                    if (start + pad_len > end) return .{ .err = Error.ProtocolError };
                    end -= pad_len;
                }
                if (hdr.length > self.recv_window) return .{ .err = Error.FlowControlError };
                self.recv_window -= hdr.length;

                var wu_slice: []const u8 = ctrl_out[0..0];
                if (self.recv_window <= DEFAULT_WINDOW_SIZE / 2) {
                    const inc: u31 = @intCast(DEFAULT_WINDOW_SIZE - self.recv_window);
                    if (ctrl_out.len < FRAME_HEADER_LEN + 4) return .{ .err = Error.BufferTooSmall };
                    wu_slice = encodeWindowUpdate(ctrl_out[0 .. FRAME_HEADER_LEN + 4], 0, inc) catch return .{ .err = Error.FlowControlError };
                    self.recv_window += inc;
                }

                return .{ .data = .{
                    .stream_id = hdr.stream_id,
                    .payload = payload[start..end],
                    .end_stream = (hdr.flags & Flags.END_STREAM) != 0,
                    .window_update_frame = wu_slice,
                    .consumed = consumed,
                } };
            },
            else => return .{ .ignored = consumed },
        }
    }
};

test "h2: hpack static, literal, and huffman decode roundtrip" {
    const req_hdrs = [_]HeaderField{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/GunService/Tun" },
        .{ .name = ":authority", .value = "example.com" },
        .{ .name = "content-type", .value = "application/grpc" },
        .{ .name = "te", .value = "trailers" },
        .{ .name = "user-agent", .value = "grpc-go/1.64.0" },
    };

    var enc_buf: [512]u8 = undefined;
    const block = try hpackEncode(&enc_buf, &req_hdrs);

    var dec_hdrs: [16]HeaderField = undefined;
    var scratch: [512]u8 = undefined;
    const decoded = try hpackDecode(block, &dec_hdrs, &scratch);

    try std.testing.expectEqual(req_hdrs.len, decoded.len);
    for (req_hdrs, decoded) |expected, actual| {
        try std.testing.expectEqualStrings(expected.name, actual.name);
        try std.testing.expectEqualStrings(expected.value, actual.value);
    }

    // RFC 7541 C.4.1 Huffman-encoded "www.example.com"
    const huff_block = [_]u8{ 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff };
    const huff_dec = try hpackDecode(&huff_block, &dec_hdrs, &scratch);
    try std.testing.expectEqual(@as(usize, 1), huff_dec.len);
    try std.testing.expectEqualStrings(":authority", huff_dec[0].name);
    try std.testing.expectEqualStrings("www.example.com", huff_dec[0].value);
}
