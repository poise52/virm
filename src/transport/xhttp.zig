const std = @import("std");
const httpupgrade = @import("httpupgrade.zig");
const ws = @import("ws.zig");

pub const MAX_HTTP_HEADER_LEN: usize = httpupgrade.MAX_HTTP_HEADER_LEN;
pub const MAX_SESSION_ID_LEN: usize = 64;
pub const UUID_LEN: usize = 36;
pub const MAX_PADDING_LEN: usize = 2048;
pub const DEFAULT_PADDING_MIN: u16 = 100;
pub const DEFAULT_PADDING_MAX: u16 = 1000;
pub const MAX_CHUNK_HEADER_LEN: usize = 64;
pub const MAX_CHUNK_SIZE: usize = 16 * 1024 * 1024;
pub const MAX_SEQ_AHEAD: u64 = 64;
pub const DEFAULT_CAPACITY_SMALL: usize = 64;
pub const DEFAULT_CAPACITY_LARGE: usize = 256;

pub const Role = enum {
    client,
    server,
};

pub const Mode = enum {
    stream_one,
    stream_up,
    packet_up,
};

pub const PaddingPlacement = enum {
    query,
    header,
};

pub const Error = error{
    BufferTooSmall,
    InvalidState,
    MalformedHttp,
    InvalidMethod,
    InvalidPath,
    InvalidChunk,
    ChunkTooLarge,
    PaddingRangeInvalid,
    SessionNotFound,
    SessionTableFull,
    InvalidSessionId,
    InvalidSequence,
    SequenceOutOfOrder,
    DuplicateSequence,
    SessionClosed,
};

pub const PaddingRange = struct {
    min: u16 = DEFAULT_PADDING_MIN,
    max: u16 = DEFAULT_PADDING_MAX,

    pub fn validate(self: PaddingRange) Error!void {
        if (self.min > self.max or self.max > MAX_PADDING_LEN) {
            return Error.PaddingRangeInvalid;
        }
    }

    pub fn parse(spec: []const u8) Error!PaddingRange {
        const trimmed = std.mem.trim(u8, spec, " \t");
        if (trimmed.len == 0) return Error.PaddingRangeInvalid;
        if (std.mem.indexOfScalar(u8, trimmed, '-')) |dash| {
            const min_str = std.mem.trim(u8, trimmed[0..dash], " \t");
            const max_str = std.mem.trim(u8, trimmed[dash + 1 ..], " \t");
            const min_val = std.fmt.parseInt(u16, min_str, 10) catch return Error.PaddingRangeInvalid;
            const max_val = std.fmt.parseInt(u16, max_str, 10) catch return Error.PaddingRangeInvalid;
            const range = PaddingRange{ .min = min_val, .max = max_val };
            try range.validate();
            return range;
        }
        const exact = std.fmt.parseInt(u16, trimmed, 10) catch return Error.PaddingRangeInvalid;
        const range = PaddingRange{ .min = exact, .max = exact };
        try range.validate();
        return range;
    }
};

pub const Options = struct {
    mode: Mode = .stream_one,
    path: []const u8 = "/",
    host: ?[]const u8 = null,
    padding: PaddingRange = .{},
    padding_placement: PaddingPlacement = .query,
};

const PADDING_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Generates random URL-safe ASCII padding of length in [range.min, range.max].
pub fn generatePadding(out: []u8, range: PaddingRange) Error![]const u8 {
    try range.validate();
    if (range.max == 0) return out[0..0];

    var len: usize = range.min;
    if (range.max > range.min) {
        var rbytes: [2]u8 = undefined;
        ws.fillRandom(&rbytes);
        const span: u32 = @as(u32, range.max - range.min) + 1;
        const raw: u32 = std.mem.readInt(u16, &rbytes, .little);
        len += @intCast(raw % span);
    }

    if (out.len < len) return Error.BufferTooSmall;
    if (len == 0) return out[0..0];

    ws.fillRandom(out[0..len]);
    for (out[0..len]) |*b| {
        b.* = PADDING_ALPHABET[b.* % PADDING_ALPHABET.len];
    }
    return out[0..len];
}

const HEX_LOWER = "0123456789abcdef";

/// Generates a UUIDv4 session identifier into `out`.
pub fn generateSessionId(out: []u8) Error![]const u8 {
    if (out.len < UUID_LEN) return Error.BufferTooSmall;
    var rnd: [16]u8 = undefined;
    ws.fillRandom(&rnd);
    rnd[6] = (rnd[6] & 0x0f) | 0x40;
    rnd[8] = (rnd[8] & 0x3f) | 0x80;

    var pos: usize = 0;
    for (rnd, 0..) |byte, idx| {
        if (idx == 4 or idx == 6 or idx == 8 or idx == 10) {
            out[pos] = '-';
            pos += 1;
        }
        out[pos] = HEX_LOWER[byte >> 4];
        out[pos + 1] = HEX_LOWER[byte & 0x0f];
        pos += 2;
    }
    return out[0..UUID_LEN];
}

pub fn isValidSessionId(session_id: []const u8) bool {
    if (session_id.len == 0 or session_id.len > MAX_SESSION_ID_LEN) return false;
    for (session_id) |c| {
        const ok = (c >= '0' and c <= '9') or
            (c >= 'a' and c <= 'z') or
            (c >= 'A' and c <= 'Z') or
            c == '-' or c == '_';
        if (!ok) return false;
    }
    return true;
}

fn normalizeBasePath(base_path: []const u8) []const u8 {
    if (base_path.len == 0) return "/";
    if (base_path.len > 1 and base_path[base_path.len - 1] == '/') {
        return base_path[0 .. base_path.len - 1];
    }
    return base_path;
}

/// Builds request target path `<base>[/<session_id>][/<seq>][?x_padding=<padding>]`.
/// Shared by H1.1 and H2 XHTTP composition.
pub fn buildTargetPath(
    out: []u8,
    base_path: []const u8,
    session_id: ?[]const u8,
    seq: ?u64,
    padding: ?[]const u8,
) Error![]const u8 {
    const base = if (base_path.len == 0) "/" else base_path;
    const base_no_query = if (std.mem.indexOfScalar(u8, base, '?')) |q| base[0..q] else base;
    const base_query = if (std.mem.indexOfScalar(u8, base, '?')) |q| base[q + 1 ..] else "";
    const norm_base = normalizeBasePath(base_no_query);

    var pos: usize = 0;
    if (session_id) |sid| {
        if (!isValidSessionId(sid)) return Error.InvalidSessionId;
        const prefix = if (std.mem.eql(u8, norm_base, "/")) "" else norm_base;
        const seg = std.fmt.bufPrint(out[pos..], "{s}/{s}", .{ prefix, sid }) catch return Error.BufferTooSmall;
        pos += seg.len;
        if (seq) |s| {
            const seq_seg = std.fmt.bufPrint(out[pos..], "/{d}", .{s}) catch return Error.BufferTooSmall;
            pos += seq_seg.len;
        }
    } else {
        if (out.len < base_no_query.len) return Error.BufferTooSmall;
        @memcpy(out[pos .. pos + base_no_query.len], base_no_query);
        pos += base_no_query.len;
    }

    if (base_query.len > 0) {
        const qseg = std.fmt.bufPrint(out[pos..], "?{s}", .{base_query}) catch return Error.BufferTooSmall;
        pos += qseg.len;
    }

    if (padding) |pad| {
        if (pad.len > 0) {
            const sep: []const u8 = if (base_query.len > 0) "&" else "?";
            const pseg = std.fmt.bufPrint(out[pos..], "{s}x_padding={s}", .{ sep, pad }) catch return Error.BufferTooSmall;
            pos += pseg.len;
        }
    }

    return out[0..pos];
}

pub const ParsedTarget = struct {
    base_matched: bool,
    session_id: ?[]const u8 = null,
    seq: ?u64 = null,
    has_padding_query: bool = false,
};

/// Parses an incoming request target against `expected_base`.
/// Shared by H1.1 and H2 XHTTP composition.
pub fn parseTarget(target: []const u8, expected_base: []const u8) ParsedTarget {
    const q_idx = std.mem.indexOfScalar(u8, target, '?');
    const req_path = if (q_idx) |q| target[0..q] else target;
    const query = if (q_idx) |q| target[q + 1 ..] else "";
    const has_pad_q = hasPaddingQueryParam(query);

    const exp_no_query = if (std.mem.indexOfScalar(u8, expected_base, '?')) |q| expected_base[0..q] else expected_base;
    const norm_exp = normalizeBasePath(exp_no_query);
    const norm_req = normalizeBasePath(req_path);

    if (std.mem.eql(u8, norm_req, norm_exp)) {
        return .{ .base_matched = true, .has_padding_query = has_pad_q };
    }

    var rest: []const u8 = undefined;
    if (std.mem.eql(u8, norm_exp, "/")) {
        if (req_path.len < 2 or req_path[0] != '/') {
            return .{ .base_matched = false, .has_padding_query = has_pad_q };
        }
        rest = req_path[1..];
    } else {
        if (!std.mem.startsWith(u8, req_path, norm_exp)) {
            return .{ .base_matched = false, .has_padding_query = has_pad_q };
        }
        if (req_path.len <= norm_exp.len or req_path[norm_exp.len] != '/') {
            return .{ .base_matched = false, .has_padding_query = has_pad_q };
        }
        rest = req_path[norm_exp.len + 1 ..];
    }

    if (rest.len == 0) {
        return .{ .base_matched = true, .has_padding_query = has_pad_q };
    }

    if (std.mem.indexOfScalar(u8, rest, '/')) |slash| {
        const sid = rest[0..slash];
        const tail = rest[slash + 1 ..];
        if (!isValidSessionId(sid)) {
            return .{ .base_matched = false, .has_padding_query = has_pad_q };
        }
        if (tail.len == 0) {
            return .{ .base_matched = true, .session_id = sid, .has_padding_query = has_pad_q };
        }
        if (std.mem.indexOfScalar(u8, tail, '/') != null) {
            return .{ .base_matched = false, .has_padding_query = has_pad_q };
        }
        const seq_val = std.fmt.parseInt(u64, tail, 10) catch {
            return .{ .base_matched = false, .has_padding_query = has_pad_q };
        };
        return .{
            .base_matched = true,
            .session_id = sid,
            .seq = seq_val,
            .has_padding_query = has_pad_q,
        };
    }

    if (!isValidSessionId(rest)) {
        return .{ .base_matched = false, .has_padding_query = has_pad_q };
    }
    return .{
        .base_matched = true,
        .session_id = rest,
        .has_padding_query = has_pad_q,
    };
}

fn hasPaddingQueryParam(query: []const u8) bool {
    if (query.len == 0) return false;
    var it = std.mem.splitScalar(u8, query, '&');
    while (it.next()) |param| {
        if (std.mem.startsWith(u8, param, "x_padding=")) return true;
    }
    return false;
}

pub fn buildStreamOneRequest(out: []u8, opts: Options) Error![]const u8 {
    return buildRequestInternal(out, "POST", opts, null, null, null, true);
}

pub fn buildDownlinkRequest(out: []u8, opts: Options, session_id: []const u8) Error![]const u8 {
    return buildRequestInternal(out, "GET", opts, session_id, null, null, false);
}

pub fn buildUplinkRequest(
    out: []u8,
    opts: Options,
    session_id: []const u8,
    seq: ?u64,
    content_len: ?usize,
) Error![]const u8 {
    return buildRequestInternal(out, "POST", opts, session_id, seq, content_len, content_len == null);
}

fn buildRequestInternal(
    out: []u8,
    method: []const u8,
    opts: Options,
    session_id: ?[]const u8,
    seq: ?u64,
    content_len: ?usize,
    chunked: bool,
) Error![]const u8 {
    var pad_buf: [MAX_PADDING_LEN]u8 = undefined;
    const pad = try generatePadding(&pad_buf, opts.padding);
    const query_pad: ?[]const u8 = if (opts.padding_placement == .query and pad.len > 0) pad else null;

    var target_buf: [MAX_HTTP_HEADER_LEN]u8 = undefined;
    const target = try buildTargetPath(&target_buf, opts.path, session_id, seq, query_pad);
    const req_host = if (opts.host) |h| (if (h.len == 0) "localhost" else h) else "localhost";

    var pos: usize = 0;
    const head = std.fmt.bufPrint(
        out[pos..],
        "{s} {s} HTTP/1.1\r\nHost: {s}\r\nCache-Control: no-store\r\n",
        .{ method, target, req_host },
    ) catch return Error.BufferTooSmall;
    pos += head.len;

    if (std.mem.eql(u8, method, "POST")) {
        const ct = std.fmt.bufPrint(
            out[pos..],
            "Content-Type: application/octet-stream\r\n",
            .{},
        ) catch return Error.BufferTooSmall;
        pos += ct.len;

        if (chunked) {
            const te = std.fmt.bufPrint(out[pos..], "Transfer-Encoding: chunked\r\n", .{}) catch return Error.BufferTooSmall;
            pos += te.len;
        } else if (content_len) |cl| {
            const cl_hdr = std.fmt.bufPrint(out[pos..], "Content-Length: {d}\r\n", .{cl}) catch return Error.BufferTooSmall;
            pos += cl_hdr.len;
        }
    }

    if (opts.padding_placement == .header and pad.len > 0) {
        const ph = std.fmt.bufPrint(out[pos..], "X-Padding: {s}\r\n", .{pad}) catch return Error.BufferTooSmall;
        pos += ph.len;
    }

    if (pos + 2 > out.len) return Error.BufferTooSmall;
    @memcpy(out[pos .. pos + 2], "\r\n");
    pos += 2;
    return out[0..pos];
}

pub fn buildStreamResponse(out: []u8, chunked: bool) Error![]const u8 {
    if (chunked) {
        return std.fmt.bufPrint(
            out,
            "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nX-Accel-Buffering: no\r\nTransfer-Encoding: chunked\r\n\r\n",
            .{},
        ) catch return Error.BufferTooSmall;
    }
    return std.fmt.bufPrint(
        out,
        "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nContent-Length: 0\r\n\r\n",
        .{},
    ) catch return Error.BufferTooSmall;
}

pub fn rejectResponse(status: u16) []const u8 {
    return httpupgrade.rejectResponse(status);
}

pub const ClientResponseInfo = struct {
    consumed: usize,
    chunked: bool,
    content_length: ?usize,
};

pub const ClientFeedResult = union(enum) {
    need_more,
    done: ClientResponseInfo,
    err: Error,
};

pub fn ClientParserCap(comptime cap: usize) type {
    return struct {
        const Self = @This();
        buf: [cap]u8 = undefined,
        len: usize = 0,
        done: bool = false,

        pub fn init() Self {
            return .{};
        }

        pub fn feed(self: *Self, data: []const u8) ClientFeedResult {
            if (self.done) return .{ .err = Error.InvalidState };
            if (data.len == 0) return .need_more;

            const prev_len = self.len;
            const copy_len = @min(data.len, cap - prev_len);
            @memcpy(self.buf[prev_len .. prev_len + copy_len], data[0..copy_len]);
            self.len += copy_len;

            const search_start = if (prev_len >= 3) prev_len - 3 else 0;
            const rel_end = std.mem.indexOf(u8, self.buf[search_start..self.len], "\r\n\r\n") orelse {
                if (self.len >= cap) return .{ .err = Error.MalformedHttp };
                return .need_more;
            };

            const header_end = search_start + rel_end + 4;
            const consumed = header_end - prev_len;
            const info = validateClientResponse(self.buf[0..header_end], consumed) catch |e| return .{ .err = e };
            self.done = true;
            return .{ .done = info };
        }
    };
}

pub const ClientParser = ClientParserCap(MAX_HTTP_HEADER_LEN);

fn validateClientResponse(raw: []const u8, consumed: usize) Error!ClientResponseInfo {
    const first_crlf = std.mem.indexOf(u8, raw, "\r\n") orelse return Error.MalformedHttp;
    const status_line = raw[0..first_crlf];
    if (!std.mem.startsWith(u8, status_line, "HTTP/1.1 200") and
        !std.mem.startsWith(u8, status_line, "HTTP/1.0 200"))
    {
        return Error.MalformedHttp;
    }
    if (status_line.len > 12 and status_line[12] != ' ') {
        return Error.MalformedHttp;
    }

    var chunked = false;
    var content_length: ?usize = null;
    var rest = raw[first_crlf + 2 ..];
    while (rest.len > 0) {
        const line_end = std.mem.indexOf(u8, rest, "\r\n") orelse break;
        const line = rest[0..line_end];
        rest = rest[line_end + 2 ..];
        if (line.len == 0) break;

        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return Error.MalformedHttp;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const val = std.mem.trim(u8, line[colon + 1 ..], " \t");

        if (std.ascii.eqlIgnoreCase(name, "Transfer-Encoding")) {
            if (httpupgrade.headerContainsToken(val, "chunked")) chunked = true;
        } else if (std.ascii.eqlIgnoreCase(name, "Content-Length")) {
            content_length = std.fmt.parseInt(usize, val, 10) catch return Error.MalformedHttp;
        }
    }

    return .{
        .consumed = consumed,
        .chunked = chunked,
        .content_length = content_length,
    };
}

pub const HttpMethod = enum {
    get,
    post,
};

pub const ServerRequestInfo = struct {
    consumed: usize,
    method: HttpMethod,
    session_id_buf: [MAX_SESSION_ID_LEN]u8 = undefined,
    session_id_len: u8 = 0,
    seq: ?u64 = null,
    chunked: bool = false,
    content_length: ?usize = null,
    has_padding: bool = false,

    pub fn sessionId(self: *const ServerRequestInfo) ?[]const u8 {
        if (self.session_id_len == 0) return null;
        return self.session_id_buf[0..self.session_id_len];
    }
};

pub const ServerFeedResult = union(enum) {
    need_more,
    done: ServerRequestInfo,
    reject: u16,
};

pub fn ServerParserCap(comptime cap: usize) type {
    return struct {
        const Self = @This();
        buf: [cap]u8 = undefined,
        len: usize = 0,
        done: bool = false,

        pub fn init() Self {
            return .{};
        }

        pub fn feed(
            self: *Self,
            data: []const u8,
            expected_path: []const u8,
            expected_host: ?[]const u8,
            mode: Mode,
        ) ServerFeedResult {
            if (self.done) return .{ .reject = 400 };
            if (data.len == 0) return .need_more;

            const prev_len = self.len;
            const copy_len = @min(data.len, cap - prev_len);
            @memcpy(self.buf[prev_len .. prev_len + copy_len], data[0..copy_len]);
            self.len += copy_len;

            const search_start = if (prev_len >= 3) prev_len - 3 else 0;
            const rel_end = std.mem.indexOf(u8, self.buf[search_start..self.len], "\r\n\r\n") orelse {
                if (self.len >= cap) return .{ .reject = 400 };
                return .need_more;
            };

            const header_end = search_start + rel_end + 4;
            const consumed = header_end - prev_len;
            var info = ServerRequestInfo{
                .consumed = consumed,
                .method = .post,
            };
            if (validateServerRequest(self.buf[0..header_end], expected_path, expected_host, mode, &info)) |status| {
                return .{ .reject = status };
            }
            self.done = true;
            return .{ .done = info };
        }
    };
}

pub const ServerParser = ServerParserCap(MAX_HTTP_HEADER_LEN);

fn validateServerRequest(
    raw: []const u8,
    expected_path: []const u8,
    expected_host: ?[]const u8,
    mode: Mode,
    out_info: *ServerRequestInfo,
) ?u16 {
    const first_crlf = std.mem.indexOf(u8, raw, "\r\n") orelse return 400;
    const req_line = raw[0..first_crlf];

    var parts = std.mem.splitScalar(u8, req_line, ' ');
    const method_str = parts.next() orelse return 400;
    const target = parts.next() orelse return 400;
    const version = parts.next() orelse return 400;
    if (parts.next() != null) return 400;

    if (!std.mem.eql(u8, version, "HTTP/1.1")) return 400;

    const method: HttpMethod = if (std.mem.eql(u8, method_str, "POST"))
        .post
    else if (std.mem.eql(u8, method_str, "GET"))
        .get
    else
        return 400;

    const parsed = parseTarget(target, expected_path);
    if (!parsed.base_matched) return 404;

    switch (mode) {
        .stream_one => {
            if (method != .post) return 400;
            if (parsed.session_id != null or parsed.seq != null) return 404;
        },
        .stream_up => {
            if (parsed.session_id == null) return 404;
            if (method == .get and parsed.seq != null) return 404;
        },
        .packet_up => {
            if (parsed.session_id == null) return 404;
            if (method == .get and parsed.seq != null) return 404;
            if (method == .post and parsed.seq == null) return 400;
        },
    }

    var has_host = false;
    var host_ok = expected_host == null;
    var chunked = false;
    var content_length: ?usize = null;
    var has_padding_hdr = false;

    var rest = raw[first_crlf + 2 ..];
    while (rest.len > 0) {
        const line_end = std.mem.indexOf(u8, rest, "\r\n") orelse break;
        const line = rest[0..line_end];
        rest = rest[line_end + 2 ..];
        if (line.len == 0) break;

        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return 400;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const val = std.mem.trim(u8, line[colon + 1 ..], " \t");

        if (std.ascii.eqlIgnoreCase(name, "Host")) {
            has_host = true;
            if (expected_host) |eh| {
                if (std.ascii.eqlIgnoreCase(val, eh)) host_ok = true;
            }
        } else if (std.ascii.eqlIgnoreCase(name, "Transfer-Encoding")) {
            if (httpupgrade.headerContainsToken(val, "chunked")) chunked = true;
        } else if (std.ascii.eqlIgnoreCase(name, "Content-Length")) {
            content_length = std.fmt.parseInt(usize, val, 10) catch return 400;
        } else if (std.ascii.eqlIgnoreCase(name, "X-Padding")) {
            if (val.len > 0) has_padding_hdr = true;
        }
    }

    if (!has_host or !host_ok) return 400;
    if (mode == .stream_one and !chunked) return 400;

    out_info.method = method;
    if (parsed.session_id) |sid| {
        @memcpy(out_info.session_id_buf[0..sid.len], sid);
        out_info.session_id_len = @intCast(sid.len);
    }
    out_info.seq = parsed.seq;
    out_info.chunked = chunked;
    out_info.content_length = content_length;
    out_info.has_padding = parsed.has_padding_query or has_padding_hdr;
    return null;
}

/// Encodes `payload` as a single HTTP/1.1 chunk `<hex_len>\r\n<payload>\r\n`.
/// Empty payload encodes the terminating `"0\r\n\r\n"` chunk.
pub fn encodeChunk(out: []u8, payload: []const u8) Error![]const u8 {
    if (payload.len == 0) return encodeFinalChunk(out);
    if (payload.len > MAX_CHUNK_SIZE) return Error.ChunkTooLarge;

    var hdr_buf: [MAX_CHUNK_HEADER_LEN]u8 = undefined;
    const hdr = std.fmt.bufPrint(&hdr_buf, "{x}\r\n", .{payload.len}) catch return Error.BufferTooSmall;
    const total = hdr.len + payload.len + 2;
    if (out.len < total) return Error.BufferTooSmall;

    @memcpy(out[0..hdr.len], hdr);
    @memcpy(out[hdr.len .. hdr.len + payload.len], payload);
    out[hdr.len + payload.len] = '\r';
    out[hdr.len + payload.len + 1] = '\n';
    return out[0..total];
}

pub fn encodeFinalChunk(out: []u8) Error![]const u8 {
    const eof = "0\r\n\r\n";
    if (out.len < eof.len) return Error.BufferTooSmall;
    @memcpy(out[0..eof.len], eof);
    return out[0..eof.len];
}

pub const ChunkDecodeResult = union(enum) {
    need_more: usize,
    data: struct {
        payload: []u8,
        consumed: usize,
    },
    eof: usize,
    err: Error,
};

/// Incremental, zero-allocation HTTP/1.1 chunked transfer-encoding decoder.
pub const ChunkDecoder = struct {
    const State = enum {
        size_line,
        data,
        chunk_cr,
        chunk_lf,
        trailer_start,
        trailer_line,
        trailer_lf,
        done,
    };

    state: State = .size_line,
    line_buf: [MAX_CHUNK_HEADER_LEN]u8 = undefined,
    line_len: usize = 0,
    remaining: usize = 0,

    pub fn init() ChunkDecoder {
        return .{};
    }

    pub fn feed(self: *ChunkDecoder, input: []u8) ChunkDecodeResult {
        var pos: usize = 0;

        while (pos < input.len) {
            switch (self.state) {
                .done => return .{ .eof = pos },
                .size_line => {
                    const b = input[pos];
                    pos += 1;
                    if (b == '\n') {
                        if (self.line_len == 0 or self.line_buf[self.line_len - 1] != '\r') {
                            return .{ .err = Error.InvalidChunk };
                        }
                        const raw_line = self.line_buf[0 .. self.line_len - 1];
                        const hex_part = if (std.mem.indexOfScalar(u8, raw_line, ';')) |semi|
                            raw_line[0..semi]
                        else
                            raw_line;
                        const trimmed = std.mem.trim(u8, hex_part, " \t");
                        if (trimmed.len == 0) return .{ .err = Error.InvalidChunk };
                        const chunk_len = std.fmt.parseInt(usize, trimmed, 16) catch return .{ .err = Error.InvalidChunk };
                        if (chunk_len > MAX_CHUNK_SIZE) return .{ .err = Error.ChunkTooLarge };
                        self.line_len = 0;
                        if (chunk_len == 0) {
                            self.state = .trailer_start;
                        } else {
                            self.remaining = chunk_len;
                            self.state = .data;
                        }
                    } else {
                        if (self.line_len >= MAX_CHUNK_HEADER_LEN) return .{ .err = Error.InvalidChunk };
                        self.line_buf[self.line_len] = b;
                        self.line_len += 1;
                    }
                },
                .data => {
                    const avail = input.len - pos;
                    const take = @min(avail, self.remaining);
                    const payload = input[pos .. pos + take];
                    pos += take;
                    self.remaining -= take;
                    if (self.remaining == 0) {
                        self.state = .chunk_cr;
                    }
                    return .{ .data = .{ .payload = payload, .consumed = pos } };
                },
                .chunk_cr => {
                    if (input[pos] != '\r') return .{ .err = Error.InvalidChunk };
                    pos += 1;
                    self.state = .chunk_lf;
                },
                .chunk_lf => {
                    if (input[pos] != '\n') return .{ .err = Error.InvalidChunk };
                    pos += 1;
                    self.state = .size_line;
                },
                .trailer_start => {
                    self.line_len = 0;
                    if (input[pos] == '\r') {
                        pos += 1;
                        self.state = .trailer_lf;
                    } else {
                        self.line_len = 1;
                        self.state = .trailer_line;
                    }
                },
                .trailer_line => {
                    if (input[pos] == '\r') {
                        pos += 1;
                        self.state = .trailer_lf;
                    } else {
                        pos += 1;
                    }
                },
                .trailer_lf => {
                    if (input[pos] != '\n') return .{ .err = Error.InvalidChunk };
                    pos += 1;
                    if (self.line_len == 0) {
                        self.state = .done;
                        return .{ .eof = pos };
                    }
                    self.state = .trailer_start;
                },
            }
        }

        if (self.state == .done) return .{ .eof = pos };
        return .{ .need_more = pos };
    }
};

pub const HandshakeResult = union(enum) {
    need_more,
    done: struct {
        consumed: usize,
        response_len: usize,
    },
    reject: struct {
        status: u16,
        response_len: usize,
    },
    err: Error,
};

pub const StreamDecodeResult = union(enum) {
    need_more: usize,
    data: struct {
        payload: []u8,
        consumed: usize,
    },
    close: usize,
    err: Error,
};

/// Single-connection `stream-one` state machine fitting `TransportFraming`.
pub fn StreamOneStateCap(comptime cap: usize) type {
    return struct {
        const Self = @This();
        role: Role,
        handshake_done: bool = false,
        decoder: ChunkDecoder = ChunkDecoder.init(),
        parser: union {
            client: ClientParserCap(cap),
            server: ServerParserCap(cap),
        },

        pub fn init(role: Role) Self {
            return .{
                .role = role,
                .parser = switch (role) {
                    .client => .{ .client = ClientParserCap(cap).init() },
                    .server => .{ .server = ServerParserCap(cap).init() },
                },
            };
        }

        pub fn isHandshakeDone(self: *const Self) bool {
            return self.handshake_done;
        }

        pub fn buildClientHandshake(self: *const Self, opts: Options, out: []u8) Error![]const u8 {
            if (self.role != .client or self.handshake_done) return Error.InvalidState;
            return buildStreamOneRequest(out, opts);
        }

        pub fn feedHandshake(
            self: *Self,
            data: []const u8,
            opts: Options,
            resp_out: []u8,
        ) HandshakeResult {
            if (self.handshake_done) return .{ .err = Error.InvalidState };
            switch (self.role) {
                .client => switch (self.parser.client.feed(data)) {
                    .need_more => return .need_more,
                    .err => |e| return .{ .err = e },
                    .done => |info| {
                        if (!info.chunked) return .{ .err = Error.MalformedHttp };
                        self.handshake_done = true;
                        return .{ .done = .{ .consumed = info.consumed, .response_len = 0 } };
                    },
                },
                .server => switch (self.parser.server.feed(data, opts.path, opts.host, .stream_one)) {
                    .need_more => return .need_more,
                    .reject => |st| {
                        const r = rejectResponse(st);
                        if (resp_out.len < r.len) return .{ .err = Error.BufferTooSmall };
                        @memcpy(resp_out[0..r.len], r);
                        return .{ .reject = .{ .status = st, .response_len = r.len } };
                    },
                    .done => |info| {
                        const r = buildStreamResponse(resp_out, true) catch |e| return .{ .err = e };
                        self.handshake_done = true;
                        return .{ .done = .{ .consumed = info.consumed, .response_len = r.len } };
                    },
                },
            }
        }

        pub fn encodeWrite(_: *const Self, payload: []const u8, out: []u8) Error![]const u8 {
            return encodeChunk(out, payload);
        }

        pub fn encodeClose(_: *const Self, out: []u8) Error![]const u8 {
            return encodeFinalChunk(out);
        }

        pub fn decodeRead(self: *Self, input: []u8) StreamDecodeResult {
            return switch (self.decoder.feed(input)) {
                .need_more => |c| .{ .need_more = c },
                .data => |d| .{ .data = .{ .payload = d.payload, .consumed = d.consumed } },
                .eof => |c| .{ .close = c },
                .err => |e| .{ .err = e },
            };
        }
    };
}

pub const StreamOneState = StreamOneStateCap(MAX_HTTP_HEADER_LEN);

pub const SeqAcceptResult = union(enum) {
    in_order: struct {
        next_seq: u64,
    },
    out_of_order: struct {
        expected: u64,
        offset: u64,
    },
};

/// Fixed-capacity session table for `stream-up` / `packet-up` pairing.
/// Zero heap allocations after `init`.
pub const XhttpSessionTable = struct {
    pub const Slot = struct {
        active: bool = false,
        closed: bool = false,
        downlink_bound: bool = false,
        uplink_bound: bool = false,
        downlink_id: u64 = 0,
        uplink_id: u64 = 0,
        next_seq: u64 = 0,
        /// Bit `i` (for `i > 0`) indicates `next_seq + i` has been observed out-of-order.
        seen_mask: u64 = 0,
        created_ns: u64 = 0,
        last_active_ns: u64 = 0,
        id_buf: [MAX_SESSION_ID_LEN]u8 = undefined,
        id_len: u8 = 0,

        pub fn sessionId(self: *const Slot) []const u8 {
            return self.id_buf[0..self.id_len];
        }
    };

    allocator: std.mem.Allocator,
    slots: []Slot,
    idle_timeout_ns: u64,

    pub fn init(allocator: std.mem.Allocator, max_slots: usize, idle_timeout_ns: u64) std.mem.Allocator.Error!XhttpSessionTable {
        const cap = if (max_slots == 0) DEFAULT_CAPACITY_SMALL else max_slots;
        const slots = try allocator.alloc(Slot, cap);
        for (slots) |*slot| {
            slot.* = .{};
        }
        return .{
            .allocator = allocator,
            .slots = slots,
            .idle_timeout_ns = idle_timeout_ns,
        };
    }

    pub fn deinit(self: *XhttpSessionTable) void {
        self.allocator.free(self.slots);
        self.slots = &.{};
    }

    pub fn capacity(self: *const XhttpSessionTable) usize {
        return self.slots.len;
    }

    pub fn count(self: *const XhttpSessionTable) usize {
        var n: usize = 0;
        for (self.slots) |slot| {
            if (slot.active) n += 1;
        }
        return n;
    }

    fn isExpired(self: *const XhttpSessionTable, slot: *const Slot, now_ns: u64) bool {
        if (self.idle_timeout_ns == 0) return false;
        return (now_ns -| slot.last_active_ns) >= self.idle_timeout_ns;
    }

    pub fn evictExpired(self: *XhttpSessionTable, now_ns: u64) usize {
        var evicted: usize = 0;
        for (self.slots) |*slot| {
            if (slot.active and self.isExpired(slot, now_ns)) {
                slot.* = .{};
                evicted += 1;
            }
        }
        return evicted;
    }

    fn findSlot(self: *XhttpSessionTable, session_id: []const u8, now_ns: u64) ?*Slot {
        for (self.slots) |*slot| {
            if (!slot.active) continue;
            if (std.mem.eql(u8, slot.sessionId(), session_id)) {
                if (self.isExpired(slot, now_ns)) {
                    slot.* = .{};
                    return null;
                }
                return slot;
            }
        }
        return null;
    }

    fn allocSlot(self: *XhttpSessionTable, session_id: []const u8, now_ns: u64) Error!*Slot {
        if (!isValidSessionId(session_id)) return Error.InvalidSessionId;
        var free_slot: ?*Slot = null;
        for (self.slots) |*slot| {
            if (!slot.active) {
                if (free_slot == null) free_slot = slot;
            } else if (self.isExpired(slot, now_ns)) {
                slot.* = .{};
                if (free_slot == null) free_slot = slot;
            }
        }
        const target = free_slot orelse return Error.SessionTableFull;
        target.* = .{
            .active = true,
            .created_ns = now_ns,
            .last_active_ns = now_ns,
            .id_len = @intCast(session_id.len),
        };
        @memcpy(target.id_buf[0..session_id.len], session_id);
        return target;
    }

    pub fn get(self: *XhttpSessionTable, session_id: []const u8, now_ns: u64) ?*Slot {
        return self.findSlot(session_id, now_ns);
    }

    pub fn createOrBindDownlink(
        self: *XhttpSessionTable,
        session_id: []const u8,
        downlink_id: u64,
        now_ns: u64,
    ) Error!*Slot {
        if (!isValidSessionId(session_id)) return Error.InvalidSessionId;
        if (self.findSlot(session_id, now_ns)) |slot| {
            if (slot.closed) return Error.SessionClosed;
            if (slot.downlink_bound) return Error.InvalidState;
            slot.downlink_bound = true;
            slot.downlink_id = downlink_id;
            slot.last_active_ns = now_ns;
            return slot;
        }
        const slot = try self.allocSlot(session_id, now_ns);
        slot.downlink_bound = true;
        slot.downlink_id = downlink_id;
        return slot;
    }

    pub fn bindUplink(
        self: *XhttpSessionTable,
        session_id: []const u8,
        uplink_id: u64,
        now_ns: u64,
    ) Error!*Slot {
        const slot = self.findSlot(session_id, now_ns) orelse return Error.SessionNotFound;
        if (slot.closed) return Error.SessionClosed;
        slot.uplink_bound = true;
        slot.uplink_id = uplink_id;
        slot.last_active_ns = now_ns;
        return slot;
    }

    pub fn createClientSession(
        self: *XhttpSessionTable,
        session_id_out: *[MAX_SESSION_ID_LEN]u8,
        downlink_id: u64,
        uplink_id: u64,
        now_ns: u64,
    ) Error![]const u8 {
        const sid = try generateSessionId(session_id_out);
        const slot = try self.allocSlot(sid, now_ns);
        slot.downlink_bound = true;
        slot.downlink_id = downlink_id;
        slot.uplink_bound = true;
        slot.uplink_id = uplink_id;
        return sid;
    }

    pub fn acceptSequence(
        self: *XhttpSessionTable,
        session_id: []const u8,
        seq: u64,
        now_ns: u64,
    ) Error!SeqAcceptResult {
        const slot = self.findSlot(session_id, now_ns) orelse return Error.SessionNotFound;
        if (slot.closed) return Error.SessionClosed;
        slot.last_active_ns = now_ns;

        if (seq < slot.next_seq) return Error.DuplicateSequence;
        const offset = seq - slot.next_seq;
        if (offset >= MAX_SEQ_AHEAD) return Error.SequenceOutOfOrder;

        if (offset == 0) {
            slot.next_seq += 1;
            slot.seen_mask >>= 1;
            while ((slot.seen_mask & 1) != 0) {
                slot.next_seq += 1;
                slot.seen_mask >>= 1;
            }
            return .{ .in_order = .{ .next_seq = slot.next_seq } };
        }

        const bit: u64 = @as(u64, 1) << @intCast(offset);
        if ((slot.seen_mask & bit) != 0) return Error.DuplicateSequence;
        slot.seen_mask |= bit;
        return .{ .out_of_order = .{ .expected = slot.next_seq, .offset = offset } };
    }

    pub fn closeSession(self: *XhttpSessionTable, session_id: []const u8) bool {
        for (self.slots) |*slot| {
            if (slot.active and std.mem.eql(u8, slot.sessionId(), session_id)) {
                slot.closed = true;
                return true;
            }
        }
        return false;
    }

    pub fn removeSession(self: *XhttpSessionTable, session_id: []const u8) bool {
        for (self.slots) |*slot| {
            if (slot.active and std.mem.eql(u8, slot.sessionId(), session_id)) {
                slot.* = .{};
                return true;
            }
        }
        return false;
    }
};

test "xhttp: padding range and target path helpers" {
    const r = try PaddingRange.parse("100-1000");
    try std.testing.expectEqual(@as(u16, 100), r.min);
    try std.testing.expectEqual(@as(u16, 1000), r.max);

    var pad_buf: [MAX_PADDING_LEN]u8 = undefined;
    const pad = try generatePadding(&pad_buf, .{ .min = 16, .max = 32 });
    try std.testing.expect(pad.len >= 16 and pad.len <= 32);

    var path_buf: [256]u8 = undefined;
    const p1 = try buildTargetPath(&path_buf, "/xhttp", "sess-1", 42, "abc");
    try std.testing.expectEqualStrings("/xhttp/sess-1/42?x_padding=abc", p1);

    const parsed = parseTarget(p1, "/xhttp");
    try std.testing.expect(parsed.base_matched);
    try std.testing.expectEqualStrings("sess-1", parsed.session_id.?);
    try std.testing.expectEqual(@as(u64, 42), parsed.seq.?);
    try std.testing.expect(parsed.has_padding_query);
}
