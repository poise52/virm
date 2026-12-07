const std = @import("std");
const builtin = @import("builtin");
const httpupgrade = @import("httpupgrade.zig");

pub const MAX_HTTP_HEADER_LEN: usize = httpupgrade.MAX_HTTP_HEADER_LEN;
pub const MAX_CONTROL_PAYLOAD: usize = 125;
pub const MAX_HEADER_LEN: usize = 14;
pub const MAX_EARLY_DATA_LEN: usize = 4096;

pub const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

pub const Opcode = enum(u4) {
    continuation = 0x0,
    text = 0x1,
    binary = 0x2,
    close = 0x8,
    ping = 0x9,
    pong = 0xA,
    _,
};

pub const Error = error{
    BufferTooSmall,
    InvalidState,
    MalformedHttp,
    UpgradeFailed,
    InvalidAccept,
    InvalidEarlyData,
    ReservedBitsSet,
    InvalidOpcode,
    ControlFrameFragmented,
    ControlFrameTooLarge,
    UnmaskedClientFrame,
    PayloadTooLarge,
    UnexpectedContinuation,
    ExpectedContinuation,
};

pub fn computeAcceptKey(client_key_b64: []const u8, out: *[28]u8) []const u8 {
    var hasher = std.crypto.hash.Sha1.init(.{});
    hasher.update(client_key_b64);
    hasher.update(WS_GUID);
    var digest: [20]u8 = undefined;
    hasher.final(&digest);
    return std.base64.standard.Encoder.encode(out, &digest);
}

pub fn fillRandom(buf: []u8) void {
    if (buf.len == 0) return;
    if (builtin.os.tag == .macos) {
        std.c.arc4random_buf(buf.ptr, buf.len);
        return;
    }
    if (builtin.os.tag == .linux) {
        var i: usize = 0;
        while (i < buf.len) {
            const rc = std.os.linux.getrandom(buf[i..].ptr, buf.len - i, 0);
            switch (std.posix.errno(rc)) {
                .SUCCESS => i += @intCast(rc),
                .INTR => continue,
                else => break,
            }
        }
        if (i == buf.len) return;
    }
    @memset(buf, 0xA5);
}

pub fn generateKey(out: *[24]u8) []const u8 {
    var nonce: [16]u8 = undefined;
    fillRandom(&nonce);
    return std.base64.standard.Encoder.encode(out, &nonce);
}

pub fn buildClientRequest(
    out: []u8,
    path: []const u8,
    host: []const u8,
    key_b64: []const u8,
    max_early_data: u32,
    early_data_header_name: []const u8,
    early_data: []const u8,
) Error![]const u8 {
    const req_path = if (path.len == 0) "/" else path;
    const req_host = if (host.len == 0) "localhost" else host;

    var pos: usize = 0;
    const line1 = if (max_early_data > 0 and std.mem.indexOf(u8, req_path, "ed=") == null) blk: {
        const sep: []const u8 = if (std.mem.indexOfScalar(u8, req_path, '?') != null) "&" else "?";
        break :blk std.fmt.bufPrint(
            out[pos..],
            "GET {s}{s}ed={d} HTTP/1.1\r\n",
            .{ req_path, sep, max_early_data },
        ) catch return Error.BufferTooSmall;
    } else std.fmt.bufPrint(
        out[pos..],
        "GET {s} HTTP/1.1\r\n",
        .{req_path},
    ) catch return Error.BufferTooSmall;
    pos += line1.len;

    const hdrs = std.fmt.bufPrint(
        out[pos..],
        "Host: {s}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {s}\r\nSec-WebSocket-Version: 13\r\n",
        .{ req_host, key_b64 },
    ) catch return Error.BufferTooSmall;
    pos += hdrs.len;

    if (early_data.len > 0) {
        const hname = if (early_data_header_name.len == 0) "Sec-WebSocket-Protocol" else early_data_header_name;
        const prefix = std.fmt.bufPrint(out[pos..], "{s}: ", .{hname}) catch return Error.BufferTooSmall;
        pos += prefix.len;

        const enc_len = std.base64.url_safe_no_pad.Encoder.calcSize(early_data.len);
        if (pos + enc_len + 2 > out.len) return Error.BufferTooSmall;
        _ = std.base64.url_safe_no_pad.Encoder.encode(out[pos .. pos + enc_len], early_data);
        pos += enc_len;
        @memcpy(out[pos .. pos + 2], "\r\n");
        pos += 2;
    }

    if (pos + 2 > out.len) return Error.BufferTooSmall;
    @memcpy(out[pos .. pos + 2], "\r\n");
    pos += 2;
    return out[0..pos];
}

pub fn buildServerResponse(out: []u8, client_key_b64: []const u8) Error![]const u8 {
    var accept_buf: [28]u8 = undefined;
    const accept = computeAcceptKey(client_key_b64, &accept_buf);
    return std.fmt.bufPrint(
        out,
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\n\r\n",
        .{accept},
    ) catch return Error.BufferTooSmall;
}

pub const ClientFeedResult = union(enum) {
    need_more,
    done: usize,
    err: Error,
};

pub fn ClientParserCap(comptime cap: usize) type {
    return struct {
        const Self = @This();
        buf: [cap]u8 = undefined,
        len: usize = 0,
        expected_accept: [28]u8 = undefined,
        done: bool = false,

        pub fn init(client_key_b64: []const u8) Self {
            var p = Self{};
            _ = computeAcceptKey(client_key_b64, &p.expected_accept);
            return p;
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
            validateClient101(self.buf[0..header_end], &self.expected_accept) catch |e| return .{ .err = e };
            self.done = true;
            return .{ .done = consumed };
        }
    };
}

pub const ClientParser = ClientParserCap(MAX_HTTP_HEADER_LEN);

pub const ServerHandshakeResult = union(enum) {
    need_more,
    done: struct {
        consumed: usize,
        key_len: u8,
        key_buf: [64]u8,
        early_data_len: u16,
        early_data_buf: [MAX_EARLY_DATA_LEN]u8,
    },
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
            max_early_data: u32,
            early_data_header_name: []const u8,
        ) ServerHandshakeResult {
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
            var key_buf: [64]u8 = undefined;
            var key_len: u8 = 0;
            var ed_buf: [MAX_EARLY_DATA_LEN]u8 = undefined;
            var ed_len: u16 = 0;

            if (validateServerRequest(
                self.buf[0..header_end],
                expected_path,
                expected_host,
                max_early_data,
                early_data_header_name,
                &key_buf,
                &key_len,
                &ed_buf,
                &ed_len,
            )) |status| {
                return .{ .reject = status };
            }

            self.done = true;
            return .{ .done = .{
                .consumed = consumed,
                .key_len = key_len,
                .key_buf = key_buf,
                .early_data_len = ed_len,
                .early_data_buf = ed_buf,
            } };
        }
    };
}

pub const ServerParser = ServerParserCap(MAX_HTTP_HEADER_LEN);

fn validateClient101(raw: []const u8, expected_accept: *const [28]u8) Error!void {
    const first_crlf = std.mem.indexOf(u8, raw, "\r\n") orelse return Error.MalformedHttp;
    const status_line = raw[0..first_crlf];
    if (!std.mem.startsWith(u8, status_line, "HTTP/1.1 101")) return Error.UpgradeFailed;
    if (status_line.len > 12 and status_line[12] != ' ') return Error.MalformedHttp;

    var has_conn_upgrade = false;
    var has_upgrade_ws = false;
    var has_accept = false;

    var rest = raw[first_crlf + 2 ..];
    while (rest.len > 0) {
        const line_end = std.mem.indexOf(u8, rest, "\r\n") orelse break;
        const line = rest[0..line_end];
        rest = rest[line_end + 2 ..];
        if (line.len == 0) break;

        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return Error.MalformedHttp;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const val = std.mem.trim(u8, line[colon + 1 ..], " \t");

        if (std.ascii.eqlIgnoreCase(name, "Connection")) {
            if (httpupgrade.headerContainsToken(val, "upgrade")) has_conn_upgrade = true;
        } else if (std.ascii.eqlIgnoreCase(name, "Upgrade")) {
            if (std.ascii.eqlIgnoreCase(val, "websocket")) has_upgrade_ws = true;
        } else if (std.ascii.eqlIgnoreCase(name, "Sec-WebSocket-Accept")) {
            if (!std.mem.eql(u8, val, expected_accept)) return Error.InvalidAccept;
            has_accept = true;
        }
    }

    if (!has_conn_upgrade or !has_upgrade_ws) return Error.UpgradeFailed;
    if (!has_accept) return Error.InvalidAccept;
}

fn validateServerRequest(
    raw: []const u8,
    expected_path: []const u8,
    expected_host: ?[]const u8,
    max_early_data: u32,
    early_data_header_name: []const u8,
    key_buf: *[64]u8,
    key_len: *u8,
    ed_buf: *[MAX_EARLY_DATA_LEN]u8,
    ed_len: *u16,
) ?u16 {
    const first_crlf = std.mem.indexOf(u8, raw, "\r\n") orelse return 400;
    const req_line = raw[0..first_crlf];

    var parts = std.mem.splitScalar(u8, req_line, ' ');
    const method = parts.next() orelse return 400;
    const target = parts.next() orelse return 400;
    const version = parts.next() orelse return 400;
    if (parts.next() != null) return 400;

    if (!std.mem.eql(u8, method, "GET")) return 400;
    if (!std.mem.eql(u8, version, "HTTP/1.1")) return 400;

    const q_pos = std.mem.indexOfScalar(u8, target, '?');
    const req_path = if (q_pos) |q| target[0..q] else target;
    const norm_expected = if (expected_path.len == 0) "/" else expected_path;
    if (!std.mem.eql(u8, req_path, norm_expected)) return 404;

    var ed_limit: usize = max_early_data;
    if (q_pos) |q| {
        if (parseQueryEd(target[q + 1 ..])) |q_ed| {
            if (max_early_data == 0 or q_ed > max_early_data) {
                ed_limit = @min(q_ed, MAX_EARLY_DATA_LEN);
            } else {
                ed_limit = @min(q_ed, max_early_data);
            }
        }
    }
    ed_limit = @min(ed_limit, MAX_EARLY_DATA_LEN);

    var has_conn_upgrade = false;
    var has_upgrade_ws = false;
    var has_version_13 = false;
    var has_host = false;
    var host_ok = expected_host == null;
    var has_key = false;
    const ed_hdr = if (early_data_header_name.len == 0) "Sec-WebSocket-Protocol" else early_data_header_name;

    var rest = raw[first_crlf + 2 ..];
    while (rest.len > 0) {
        const line_end = std.mem.indexOf(u8, rest, "\r\n") orelse break;
        const line = rest[0..line_end];
        rest = rest[line_end + 2 ..];
        if (line.len == 0) break;

        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return 400;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const val = std.mem.trim(u8, line[colon + 1 ..], " \t");

        if (std.ascii.eqlIgnoreCase(name, "Connection")) {
            if (httpupgrade.headerContainsToken(val, "upgrade")) has_conn_upgrade = true;
        } else if (std.ascii.eqlIgnoreCase(name, "Upgrade")) {
            if (std.ascii.eqlIgnoreCase(val, "websocket")) has_upgrade_ws = true;
        } else if (std.ascii.eqlIgnoreCase(name, "Sec-WebSocket-Version")) {
            if (std.mem.eql(u8, val, "13")) has_version_13 = true;
        } else if (std.ascii.eqlIgnoreCase(name, "Sec-WebSocket-Key")) {
            if (val.len == 0 or val.len > key_buf.len) return 400;
            @memcpy(key_buf[0..val.len], val);
            key_len.* = @intCast(val.len);
            has_key = true;
        } else if (std.ascii.eqlIgnoreCase(name, "Host")) {
            has_host = true;
            if (expected_host) |eh| {
                if (std.ascii.eqlIgnoreCase(val, eh)) host_ok = true;
            }
        } else if (ed_limit > 0 and std.ascii.eqlIgnoreCase(name, ed_hdr)) {
            const decoded_len = decodeBase64Url(val, ed_buf[0..ed_limit]) catch return 400;
            ed_len.* = @intCast(decoded_len);
        }
    }

    if (!has_host or !host_ok) return 400;
    if (!has_conn_upgrade or !has_upgrade_ws or !has_version_13 or !has_key) return 400;
    return null;
}

fn parseQueryEd(query: []const u8) ?usize {
    var it = std.mem.splitScalar(u8, query, '&');
    while (it.next()) |kv| {
        if (std.mem.startsWith(u8, kv, "ed=")) {
            return std.fmt.parseInt(usize, kv[3..], 10) catch null;
        }
    }
    return null;
}

fn decodeBase64Url(src: []const u8, dst: []u8) Error!usize {
    const trimmed = std.mem.trimEnd(u8, src, "=");
    const dec_len = std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(trimmed) catch return Error.InvalidEarlyData;
    if (dec_len > dst.len) return Error.InvalidEarlyData;
    std.base64.url_safe_no_pad.Decoder.decode(dst[0..dec_len], trimmed) catch return Error.InvalidEarlyData;
    return dec_len;
}

pub fn headerLen(payload_len: u64, masked: bool) usize {
    const len_bytes: usize = if (payload_len <= 125) 0 else if (payload_len <= 65535) 2 else 8;
    const mask_bytes: usize = if (masked) 4 else 0;
    return 2 + len_bytes + mask_bytes;
}

pub fn encodeFrameHeader(
    out: []u8,
    fin: bool,
    opcode: Opcode,
    payload_len: u64,
    mask_key: ?[4]u8,
) Error!usize {
    const need = headerLen(payload_len, mask_key != null);
    if (out.len < need) return Error.BufferTooSmall;

    out[0] = (@as(u8, if (fin) 0x80 else 0x00)) | @backingInt(opcode);
    const mask_bit: u8 = if (mask_key != null) 0x80 else 0x00;

    var pos: usize = 2;
    if (payload_len <= 125) {
        out[1] = mask_bit | @as(u8, @intCast(payload_len));
    } else if (payload_len <= 65535) {
        out[1] = mask_bit | 126;
        std.mem.writeInt(u16, out[2..4], @intCast(payload_len), .big);
        pos = 4;
    } else {
        out[1] = mask_bit | 127;
        std.mem.writeInt(u64, out[2..10], payload_len, .big);
        pos = 10;
    }

    if (mask_key) |mk| {
        @memcpy(out[pos .. pos + 4], &mk);
        pos += 4;
    }
    return pos;
}

pub fn applyMask(buf: []u8, mask_key: [4]u8, start_offset: usize) void {
    for (buf, 0..) |*b, i| {
        b.* ^= mask_key[(start_offset + i) & 3];
    }
}

pub fn encodeFrame(
    out: []u8,
    fin: bool,
    opcode: Opcode,
    payload: []const u8,
    mask_key: ?[4]u8,
) Error![]const u8 {
    const hlen = try encodeFrameHeader(out, fin, opcode, payload.len, mask_key);
    if (out.len < hlen + payload.len) return Error.BufferTooSmall;
    @memcpy(out[hlen .. hlen + payload.len], payload);
    if (mask_key) |mk| {
        applyMask(out[hlen .. hlen + payload.len], mk, 0);
    }
    return out[0 .. hlen + payload.len];
}

pub fn encodePong(out: []u8, ping_payload: []const u8, mask_key: ?[4]u8) Error![]const u8 {
    if (ping_payload.len > MAX_CONTROL_PAYLOAD) return Error.ControlFrameTooLarge;
    return encodeFrame(out, true, .pong, ping_payload, mask_key);
}

pub fn encodeClose(out: []u8, code: u16, mask_key: ?[4]u8) Error![]const u8 {
    var payload: [2]u8 = undefined;
    std.mem.writeInt(u16, &payload, code, .big);
    return encodeFrame(out, true, .close, &payload, mask_key);
}

pub const DecodeEvent = union(enum) {
    need_more: usize,
    data: struct {
        payload: []u8,
        consumed: usize,
        fin: bool,
    },
    ping: struct {
        payload: []const u8,
        consumed: usize,
    },
    pong: struct {
        payload: []const u8,
        consumed: usize,
    },
    close: struct {
        payload: []const u8,
        consumed: usize,
    },
    err: Error,
};

pub const FrameDecoder = struct {
    const Phase = enum {
        header_0,
        header_1,
        ext_len,
        mask_key,
        payload,
    };

    require_masked: bool,
    phase: Phase = .header_0,
    fin: bool = false,
    opcode: Opcode = .binary,
    masked: bool = false,
    len_code: u7 = 0,
    hdr_buf: [8]u8 = undefined,
    hdr_pos: u8 = 0,
    hdr_need: u8 = 0,
    mask_key: [4]u8 = .{ 0, 0, 0, 0 },
    mask_off: u2 = 0,
    payload_rem: u64 = 0,
    in_fragmented: bool = false,
    ctrl_buf: [MAX_CONTROL_PAYLOAD]u8 = undefined,
    ctrl_len: u8 = 0,

    pub fn init(require_masked: bool) FrameDecoder {
        return .{ .require_masked = require_masked };
    }

    pub fn reset(self: *FrameDecoder) void {
        self.phase = .header_0;
        self.hdr_pos = 0;
        self.hdr_need = 0;
        self.mask_off = 0;
        self.payload_rem = 0;
        self.in_fragmented = false;
        self.ctrl_len = 0;
    }

    pub fn feed(self: *FrameDecoder, input: []u8) DecodeEvent {
        var pos: usize = 0;

        while (pos < input.len or (self.phase == .payload and self.payload_rem == 0)) {
            switch (self.phase) {
                .header_0 => {
                    const b0 = input[pos];
                    pos += 1;
                    if ((b0 & 0x70) != 0) return .{ .err = Error.ReservedBitsSet };
                    self.fin = (b0 & 0x80) != 0;
                    const op: Opcode = @fromBackingInt(@intCast(@as(u4, @truncate(b0 & 0x0F))));
                    if (!isKnownOpcode(op)) return .{ .err = Error.InvalidOpcode };
                    if (isControlOpcode(op)) {
                        if (!self.fin) return .{ .err = Error.ControlFrameFragmented };
                    } else if (op == .continuation) {
                        if (!self.in_fragmented) return .{ .err = Error.UnexpectedContinuation };
                    } else {
                        if (self.in_fragmented) return .{ .err = Error.ExpectedContinuation };
                    }
                    self.opcode = op;
                    self.phase = .header_1;
                },
                .header_1 => {
                    const b1 = input[pos];
                    pos += 1;
                    self.masked = (b1 & 0x80) != 0;
                    if (self.require_masked and !self.masked) {
                        return .{ .err = Error.UnmaskedClientFrame };
                    }
                    self.len_code = @truncate(b1 & 0x7F);
                    if (isControlOpcode(self.opcode) and self.len_code > MAX_CONTROL_PAYLOAD) {
                        return .{ .err = Error.ControlFrameTooLarge };
                    }

                    if (self.len_code <= 125) {
                        self.payload_rem = self.len_code;
                        self.phase = if (self.masked) .mask_key else .payload;
                        self.hdr_pos = 0;
                        self.hdr_need = if (self.masked) 4 else 0;
                    } else {
                        self.hdr_pos = 0;
                        self.hdr_need = if (self.len_code == 126) 2 else 8;
                        self.phase = .ext_len;
                    }
                },
                .ext_len => {
                    const take = @min(input.len - pos, self.hdr_need - self.hdr_pos);
                    @memcpy(self.hdr_buf[self.hdr_pos .. self.hdr_pos + take], input[pos .. pos + take]);
                    self.hdr_pos += @intCast(take);
                    pos += take;
                    if (self.hdr_pos < self.hdr_need) return .{ .need_more = pos };

                    if (self.hdr_need == 2) {
                        self.payload_rem = std.mem.readInt(u16, self.hdr_buf[0..2], .big);
                    } else {
                        const val = std.mem.readInt(u64, self.hdr_buf[0..8], .big);
                        if ((val >> 63) != 0) return .{ .err = Error.PayloadTooLarge };
                        self.payload_rem = val;
                    }
                    self.hdr_pos = 0;
                    if (self.masked) {
                        self.hdr_need = 4;
                        self.phase = .mask_key;
                    } else {
                        self.phase = .payload;
                    }
                },
                .mask_key => {
                    const take = @min(input.len - pos, 4 - self.hdr_pos);
                    @memcpy(self.mask_key[self.hdr_pos .. self.hdr_pos + take], input[pos .. pos + take]);
                    self.hdr_pos += @intCast(take);
                    pos += take;
                    if (self.hdr_pos < 4) return .{ .need_more = pos };
                    self.mask_off = 0;
                    self.ctrl_len = 0;
                    self.phase = .payload;
                },
                .payload => {
                    if (isControlOpcode(self.opcode)) {
                        const avail = input.len - pos;
                        const take: usize = @intCast(@min(@as(u64, avail), self.payload_rem));
                        if (take > 0) {
                            const dst = self.ctrl_buf[self.ctrl_len .. self.ctrl_len + take];
                            @memcpy(dst, input[pos .. pos + take]);
                            if (self.masked) {
                                applyMask(dst, self.mask_key, self.mask_off);
                                self.mask_off +%= @truncate(take & 3);
                            }
                            self.ctrl_len += @intCast(take);
                            self.payload_rem -= take;
                            pos += take;
                        }
                        if (self.payload_rem > 0) return .{ .need_more = pos };

                        const op = self.opcode;
                        const clen = self.ctrl_len;
                        self.phase = .header_0;
                        return switch (op) {
                            .ping => .{ .ping = .{ .payload = self.ctrl_buf[0..clen], .consumed = pos } },
                            .pong => .{ .pong = .{ .payload = self.ctrl_buf[0..clen], .consumed = pos } },
                            .close => .{ .close = .{ .payload = self.ctrl_buf[0..clen], .consumed = pos } },
                            else => unreachable,
                        };
                    }

                    // Data frame (binary, text, continuation)
                    const avail = input.len - pos;
                    const take: usize = @intCast(@min(@as(u64, avail), self.payload_rem));
                    if (take == 0 and self.payload_rem > 0) {
                        return .{ .need_more = pos };
                    }
                    const slice = input[pos .. pos + take];
                    if (self.masked and take > 0) {
                        applyMask(slice, self.mask_key, self.mask_off);
                        self.mask_off +%= @truncate(take & 3);
                    }
                    self.payload_rem -= take;
                    pos += take;

                    var frame_fin = false;
                    if (self.payload_rem == 0) {
                        frame_fin = self.fin;
                        self.in_fragmented = !self.fin;
                        self.phase = .header_0;
                    }
                    return .{ .data = .{
                        .payload = slice,
                        .consumed = pos,
                        .fin = frame_fin,
                    } };
                },
            }
        }
        return .{ .need_more = pos };
    }
};

fn isKnownOpcode(op: Opcode) bool {
    return switch (op) {
        .continuation, .text, .binary, .close, .ping, .pong => true,
        _ => false,
    };
}

fn isControlOpcode(op: Opcode) bool {
    return switch (op) {
        .close, .ping, .pong => true,
        else => false,
    };
}
