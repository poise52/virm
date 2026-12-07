const std = @import("std");
pub const h2 = @import("h2.zig");

pub const DEFAULT_SERVICE_NAME = "GunService";
pub const USER_AGENT = "grpc-go/1.64.0";
pub const CONTENT_TYPE = "application/grpc";
pub const GRPC_FRAME_HEADER_LEN: usize = 5;
pub const MAX_HUNK_PAYLOAD: usize = 65536;
pub const MAX_HUNK_BUF: usize = GRPC_FRAME_HEADER_LEN + 1 + 5 + MAX_HUNK_PAYLOAD;

pub const SecurityMode = enum {
    plain,
    tls,
    reality,
};

pub fn schemeForSecurity(sec: SecurityMode) []const u8 {
    return switch (sec) {
        .plain => "http",
        .tls, .reality => "https",
    };
}

pub const Options = struct {
    service_name: []const u8 = DEFAULT_SERVICE_NAME,
    host: []const u8 = "localhost",
    multi_mode: bool = false,
    security: SecurityMode = .tls,
};

pub const Error = error{
    BufferTooSmall,
    FrameTooLarge,
    UnsupportedCompression,
    MalformedProtobuf,
    InvalidGrpcHeaders,
    VarintOverflow,
} || h2.Error;

pub fn buildPath(out: []u8, service_name: []const u8, multi_mode: bool) Error![]const u8 {
    const trimmed = std.mem.trimStart(u8, service_name, "/");
    const svc = if (trimmed.len == 0) DEFAULT_SERVICE_NAME else trimmed;
    const suffix = if (multi_mode) "/TunMulti" else "/Tun";
    return std.fmt.bufPrint(out, "/{s}{s}", .{ svc, suffix }) catch return Error.BufferTooSmall;
}

pub fn buildClientRequest(
    conn: *h2.H2Connection,
    out: []u8,
    opts: Options,
) Error!struct { stream_id: u31, frame: []const u8 } {
    var path_buf: [256]u8 = undefined;
    const path = try buildPath(&path_buf, opts.service_name, opts.multi_mode);
    const extra = [_]h2.HeaderField{
        .{ .name = "content-type", .value = CONTENT_TYPE },
        .{ .name = "te", .value = "trailers" },
        .{ .name = "user-agent", .value = USER_AGENT },
    };
    const res = try conn.buildRequestHeaders(
        out,
        "POST",
        schemeForSecurity(opts.security),
        path,
        opts.host,
        &extra,
        false,
    );
    return .{ .stream_id = res.stream_id, .frame = res.frame };
}

pub fn buildServerResponse(conn: *h2.H2Connection, out: []u8, stream_id: u31) Error![]const u8 {
    const extra = [_]h2.HeaderField{
        .{ .name = "content-type", .value = CONTENT_TYPE },
    };
    return conn.buildResponseHeaders(out, stream_id, "200", &extra, false);
}

pub fn buildServerTrailers(out: []u8, stream_id: u31, grpc_status: []const u8) Error![]const u8 {
    const trailers = [_]h2.HeaderField{
        .{ .name = "grpc-status", .value = grpc_status },
    };
    var hpack_buf: [256]u8 = undefined;
    const block = try h2.hpackEncode(&hpack_buf, &trailers);
    return h2.encodeHeaders(out, stream_id, block, true, true);
}

pub fn validateClientRequestHeaders(
    headers: []const h2.HeaderField,
    opts: Options,
) Error!void {
    var path_buf: [256]u8 = undefined;
    const expected_path = try buildPath(&path_buf, opts.service_name, opts.multi_mode);

    var method_ok = false;
    var path_ok = false;
    var ct_ok = false;
    var auth_ok = opts.host.len == 0;

    for (headers) |hdr| {
        if (std.mem.eql(u8, hdr.name, ":method")) {
            if (std.mem.eql(u8, hdr.value, "POST")) method_ok = true;
        } else if (std.mem.eql(u8, hdr.name, ":path")) {
            if (std.mem.eql(u8, hdr.value, expected_path)) path_ok = true;
        } else if (std.mem.eql(u8, hdr.name, "content-type")) {
            if (std.mem.startsWith(u8, hdr.value, CONTENT_TYPE)) ct_ok = true;
        } else if (std.mem.eql(u8, hdr.name, ":authority")) {
            if (opts.host.len == 0 or std.ascii.eqlIgnoreCase(hdr.value, opts.host)) auth_ok = true;
        }
    }

    if (!method_ok or !path_ok or !ct_ok or !auth_ok) return Error.InvalidGrpcHeaders;
}

pub fn validateServerResponseHeaders(headers: []const h2.HeaderField) Error!void {
    var status_ok = false;
    var ct_ok = false;
    for (headers) |hdr| {
        if (std.mem.eql(u8, hdr.name, ":status")) {
            if (std.mem.eql(u8, hdr.value, "200")) status_ok = true;
        } else if (std.mem.eql(u8, hdr.name, "content-type")) {
            if (std.mem.startsWith(u8, hdr.value, CONTENT_TYPE)) ct_ok = true;
        }
    }
    if (!status_ok or !ct_ok) return Error.InvalidGrpcHeaders;
}

fn encodeVarint(out: []u8, val: usize) Error!usize {
    var rem = val;
    var pos: usize = 0;
    while (rem >= 0x80) {
        if (pos >= out.len) return Error.BufferTooSmall;
        out[pos] = @as(u8, @intCast(rem & 0x7f)) | 0x80;
        rem >>= 7;
        pos += 1;
    }
    if (pos >= out.len) return Error.BufferTooSmall;
    out[pos] = @intCast(rem);
    return pos + 1;
}

fn decodeVarint(in: []const u8) Error!struct { value: usize, consumed: usize } {
    var val: usize = 0;
    var shift: std.math.Log2Int(usize) = 0;
    for (in, 0..) |b, i| {
        if (i >= 5 or shift >= @bitSizeOf(usize) - 7) return Error.VarintOverflow;
        val |= @as(usize, b & 0x7f) << shift;
        if ((b & 0x80) == 0) return .{ .value = val, .consumed = i + 1 };
        shift += 7;
    }
    return Error.MalformedProtobuf;
}

pub fn encodeHunk(out: []u8, payload: []const u8) Error![]const u8 {
    if (payload.len > MAX_HUNK_PAYLOAD) return Error.FrameTooLarge;
    var varint_buf: [5]u8 = undefined;
    const varint_len = try encodeVarint(&varint_buf, payload.len);
    const msg_len = 1 + varint_len + payload.len;
    const total = GRPC_FRAME_HEADER_LEN + msg_len;
    if (out.len < total) return Error.BufferTooSmall;

    out[0] = 0x00;
    std.mem.writeInt(u32, out[1..5], @intCast(msg_len), .big);
    out[5] = 0x0A;
    @memcpy(out[6 .. 6 + varint_len], varint_buf[0..varint_len]);
    if (payload.len > 0) {
        @memcpy(out[6 + varint_len .. total], payload);
    }
    return out[0..total];
}

pub fn encodeHunkToH2Data(
    out: []u8,
    stream_id: u31,
    payload: []const u8,
    end_stream: bool,
    hunk_scratch: []u8,
) Error![]const u8 {
    const grpc_frame = try encodeHunk(hunk_scratch, payload);
    return h2.encodeDataChunked(out, stream_id, grpc_frame, end_stream);
}

pub const HunkFeedResult = union(enum) {
    need_more,
    hunk: struct {
        payload: []const u8,
        consumed: usize,
    },
    err: Error,
};

pub const HunkDecoder = struct {
    buf: [MAX_HUNK_BUF]u8 = undefined,
    len: usize = 0,

    pub fn init() HunkDecoder {
        return .{};
    }

    pub fn feed(self: *HunkDecoder, data: []const u8) HunkFeedResult {
        if (data.len == 0) return .need_more;

        if (self.len == 0) {
            if (data.len < GRPC_FRAME_HEADER_LEN) {
                @memcpy(self.buf[0..data.len], data);
                self.len = data.len;
                return .need_more;
            }
            if (data[0] != 0x00) return .{ .err = Error.UnsupportedCompression };
            const msg_len = std.mem.readInt(u32, data[1..5], .big);
            if (msg_len > MAX_HUNK_BUF - GRPC_FRAME_HEADER_LEN) return .{ .err = Error.FrameTooLarge };
            const total = GRPC_FRAME_HEADER_LEN + @as(usize, msg_len);
            if (data.len >= total) {
                const payload = decodeHunkProtobuf(data[GRPC_FRAME_HEADER_LEN..total]) catch |e| {
                    return .{ .err = e };
                };
                return .{ .hunk = .{ .payload = payload, .consumed = total } };
            }
            @memcpy(self.buf[0..data.len], data);
            self.len = data.len;
            return .need_more;
        }

        const prev_len = self.len;
        if (prev_len < GRPC_FRAME_HEADER_LEN) {
            const need_hdr = GRPC_FRAME_HEADER_LEN - prev_len;
            const take = @min(need_hdr, data.len);
            @memcpy(self.buf[prev_len .. prev_len + take], data[0..take]);
            self.len += take;
            if (self.len < GRPC_FRAME_HEADER_LEN) return .need_more;

            if (self.buf[0] != 0x00) return .{ .err = Error.UnsupportedCompression };
            const msg_len = std.mem.readInt(u32, self.buf[1..5], .big);
            if (msg_len > MAX_HUNK_BUF - GRPC_FRAME_HEADER_LEN) return .{ .err = Error.FrameTooLarge };
            const total = GRPC_FRAME_HEADER_LEN + @as(usize, msg_len);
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
            const payload = decodeHunkProtobuf(self.buf[GRPC_FRAME_HEADER_LEN..total]) catch |e| {
                return .{ .err = e };
            };
            return .{ .hunk = .{ .payload = payload, .consumed = take + rem_needed } };
        }

        if (self.buf[0] != 0x00) return .{ .err = Error.UnsupportedCompression };
        const msg_len = std.mem.readInt(u32, self.buf[1..5], .big);
        if (msg_len > MAX_HUNK_BUF - GRPC_FRAME_HEADER_LEN) return .{ .err = Error.FrameTooLarge };
        const total = GRPC_FRAME_HEADER_LEN + @as(usize, msg_len);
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
        const payload = decodeHunkProtobuf(self.buf[GRPC_FRAME_HEADER_LEN..total]) catch |e| {
            return .{ .err = e };
        };
        return .{ .hunk = .{ .payload = payload, .consumed = rem_needed } };
    }
};

fn decodeHunkProtobuf(msg: []const u8) Error![]const u8 {
    if (msg.len == 0) return msg;
    if (msg[0] != 0x0A) return Error.MalformedProtobuf;
    const len_res = try decodeVarint(msg[1..]);
    if (1 + len_res.consumed + len_res.value != msg.len) return Error.MalformedProtobuf;
    return msg[1 + len_res.consumed ..];
}

test "grpc: hunk encode/decode roundtrip and malformed rejection" {
    var buf: [256]u8 = undefined;
    const frame = try encodeHunk(&buf, "hello grpc");
    var dec = HunkDecoder.init();
    switch (dec.feed(frame)) {
        .hunk => |h| {
            try std.testing.expectEqualStrings("hello grpc", h.payload);
            try std.testing.expectEqual(frame.len, h.consumed);
        },
        else => return error.TestUnexpectedResult,
    }

    // Compressed flag != 0 -> UnsupportedCompression
    var bad_comp: [32]u8 = undefined;
    @memcpy(bad_comp[0..frame.len], frame);
    bad_comp[0] = 0x01;
    var dec2 = HunkDecoder.init();
    try std.testing.expectEqual(HunkFeedResult{ .err = Error.UnsupportedCompression }, dec2.feed(bad_comp[0..frame.len]));
}
