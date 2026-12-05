const std = @import("std");
const builtin = @import("builtin");

pub const FLOW_XTLS_RPRX_VISION = "xtls-rprx-vision";
pub const VLESS_CMD_TCP: u8 = 0x01;
pub const VLESS_CMD_UDP: u8 = 0x02;
pub const VLESS_CMD_MUX: u8 = 0x03;

pub const MAX_ADDONS_FIELD_LEN: usize = 64;
pub const MAX_VISION_CONTENT_LEN: usize = 16384;
pub const MAX_VISION_PADDING_LEN: usize = 4096;
pub const VISION_FRAME_HEADER_LEN: usize = 5;

pub const VisionError = error{
    VisionUdpUnsupported,
    UnsupportedCommand,
    InvalidAddons,
    BufferTooSmall,
    InvalidFrame,
    InvalidState,
};

pub const PaddingCommand = enum(u8) {
    padding_continue = 0x00,
    padding_end = 0x01,
    padding_direct = 0x02,
    _,
};

pub const VisionAction = enum {
    continue_framing,
    switch_to_bypass_direct,
};

pub const Addons = struct {
    flow_buf: [MAX_ADDONS_FIELD_LEN]u8 = @splat(0),
    flow_len: u8 = 0,
    seed_buf: [MAX_ADDONS_FIELD_LEN]u8 = @splat(0),
    seed_len: u8 = 0,

    pub fn fromFlow(flow_str: []const u8) VisionError!Addons {
        if (flow_str.len > MAX_ADDONS_FIELD_LEN) return error.InvalidAddons;
        var out: Addons = .{};
        if (flow_str.len > 0) {
            @memcpy(out.flow_buf[0..flow_str.len], flow_str);
            out.flow_len = @intCast(flow_str.len);
        }
        return out;
    }

    pub fn flow(self: *const Addons) []const u8 {
        return self.flow_buf[0..self.flow_len];
    }

    pub fn seed(self: *const Addons) []const u8 {
        return self.seed_buf[0..self.seed_len];
    }

    pub fn isVision(self: *const Addons) bool {
        return isVisionFlow(self.flow());
    }
};

pub fn isVisionFlow(flow_str: []const u8) bool {
    return std.mem.eql(u8, flow_str, FLOW_XTLS_RPRX_VISION);
}

/// Strictly rejects direct UDP (0x02) under XTLS Vision.
pub fn validateCommand(command: u8) VisionError!void {
    if (command == VLESS_CMD_UDP) return error.VisionUdpUnsupported;
    if (command != VLESS_CMD_TCP) return error.UnsupportedCommand;
}

/// Encodes VLESS protobuf Addons (`field 1: string flow`, `field 2: string seed`).
pub fn encodeAddons(buf: []u8, addons: Addons) VisionError![]const u8 {
    var pos: usize = 0;
    const f = addons.flow();
    if (f.len > 0) {
        pos += try writeProtoStringField(buf[pos..], 1, f);
    }
    const s = addons.seed();
    if (s.len > 0) {
        pos += try writeProtoStringField(buf[pos..], 2, s);
    }
    return buf[0..pos];
}

/// Decodes VLESS protobuf Addons (`field 1: string flow`, `field 2: string seed`).
pub fn decodeAddons(data: []const u8) VisionError!Addons {
    var out: Addons = .{};
    var pos: usize = 0;

    while (pos < data.len) {
        const tag = try readVarint(data, &pos);
        const field_num = tag >> 3;
        const wire_type = tag & 0x07;
        if (field_num == 0) return error.InvalidAddons;

        switch (wire_type) {
            2 => {
                const len_u64 = try readVarint(data, &pos);
                if (len_u64 > data.len - pos) return error.InvalidAddons;
                const len: usize = @intCast(len_u64);
                const val = data[pos .. pos + len];
                pos += len;

                if (field_num == 1) {
                    if (len > MAX_ADDONS_FIELD_LEN) return error.InvalidAddons;
                    @memcpy(out.flow_buf[0..len], val);
                    out.flow_len = @intCast(len);
                } else if (field_num == 2) {
                    if (len > MAX_ADDONS_FIELD_LEN) return error.InvalidAddons;
                    @memcpy(out.seed_buf[0..len], val);
                    out.seed_len = @intCast(len);
                }
            },
            0 => {
                _ = try readVarint(data, &pos);
            },
            1 => {
                if (data.len - pos < 8) return error.InvalidAddons;
                pos += 8;
            },
            5 => {
                if (data.len - pos < 4) return error.InvalidAddons;
                pos += 4;
            },
            else => return error.InvalidAddons,
        }
    }

    return out;
}

/// Encodes a single Vision padded frame:
/// `[optional 16B UUID] [1B Command] [2B ContentLen BE] [2B PaddingLen BE] [Content] [Padding]`
pub fn encodePaddingFrame(
    buf: []u8,
    uuid: ?[16]u8,
    cmd: PaddingCommand,
    content: []const u8,
    padding_len: u16,
) VisionError![]const u8 {
    if (content.len > MAX_VISION_CONTENT_LEN or padding_len > MAX_VISION_PADDING_LEN) {
        return error.InvalidFrame;
    }
    const uuid_len: usize = if (uuid != null) 16 else 0;
    const total = uuid_len + VISION_FRAME_HEADER_LEN + content.len + padding_len;
    if (buf.len < total) return error.BufferTooSmall;

    var pos: usize = 0;
    if (uuid) |u| {
        @memcpy(buf[0..16], &u);
        pos = 16;
    }
    buf[pos] = @backingInt(cmd);
    std.mem.writeInt(u16, buf[pos + 1 ..][0..2], @intCast(content.len), .big);
    std.mem.writeInt(u16, buf[pos + 3 ..][0..2], padding_len, .big);
    pos += VISION_FRAME_HEADER_LEN;

    if (content.len > 0) {
        @memcpy(buf[pos .. pos + content.len], content);
        pos += content.len;
    }
    if (padding_len > 0) {
        fillRandom(buf[pos .. pos + padding_len]);
        pos += padding_len;
    }
    return buf[0..pos];
}

/// Detects inner TLS 1.3 handshake records and signals `.switch_to_bypass_direct`
/// once the inner TLS session transitions to ApplicationData (`0x17`).
pub const InnerTlsDetector = struct {
    saw_client_hello: bool = false,
    saw_server_hello: bool = false,
    saw_app_data: bool = false,
    header_buf: [5]u8 = @splat(0),
    header_len: u8 = 0,
    remaining_payload: usize = 0,
    current_type: u8 = 0,

    pub fn feed(self: *InnerTlsDetector, data: []const u8) VisionAction {
        var pos: usize = 0;
        while (pos < data.len) {
            if (self.remaining_payload > 0) {
                const avail = data.len - pos;
                const consume = @min(avail, self.remaining_payload);
                if (self.current_type == 0x16 and self.remaining_payload == std.mem.readInt(u16, self.header_buf[3..5], .big)) {
                    if (data[pos] == 0x01) self.saw_client_hello = true;
                    if (data[pos] == 0x02) self.saw_server_hello = true;
                }
                self.remaining_payload -= consume;
                pos += consume;
                if (self.current_type == 0x17 and self.remaining_payload == 0 and (self.saw_client_hello or self.saw_server_hello)) {
                    self.saw_app_data = true;
                    return .switch_to_bypass_direct;
                }
                continue;
            }

            const need = 5 - @as(usize, self.header_len);
            const take = @min(need, data.len - pos);
            @memcpy(self.header_buf[self.header_len .. self.header_len + take], data[pos .. pos + take]);
            self.header_len += @intCast(take);
            pos += take;

            if (self.header_len == 5) {
                self.current_type = self.header_buf[0];
                const rec_len = std.mem.readInt(u16, self.header_buf[3..5], .big);
                const valid_ver = self.header_buf[1] == 0x03 and self.header_buf[2] <= 0x04;
                const valid_type = self.current_type == 0x14 or self.current_type == 0x15 or self.current_type == 0x16 or self.current_type == 0x17;
                if (!valid_ver or !valid_type) {
                    self.header_len = 0;
                    continue;
                }
                self.header_len = 0;
                self.remaining_payload = rec_len;
            }
        }
        return if (self.saw_app_data) .switch_to_bypass_direct else .continue_framing;
    }
};

pub const UnframeResult = union(enum) {
    need_more,
    data: struct {
        consumed: usize,
        content_len: usize,
        command: PaddingCommand,
        action: VisionAction,
    },
};

pub const VisionUnframer = struct {
    expect_uuid: bool = true,
    bypass_direct: bool = false,
    detector: InnerTlsDetector = .{},

    pub fn init(expect_uuid: bool) VisionUnframer {
        return .{ .expect_uuid = expect_uuid };
    }

    pub fn decodeFrame(self: *VisionUnframer, in: []const u8, content_out: []u8) VisionError!UnframeResult {
        if (self.bypass_direct) return error.InvalidState;

        const uuid_offset: usize = if (self.expect_uuid) 16 else 0;
        if (in.len < uuid_offset + VISION_FRAME_HEADER_LEN) return .need_more;

        const hdr = in[uuid_offset..][0..VISION_FRAME_HEADER_LEN];
        const cmd: PaddingCommand = @fromBackingInt(@intCast(hdr[0]));
        switch (cmd) {
            .padding_continue, .padding_end, .padding_direct => {},
            _ => return error.InvalidFrame,
        }

        const content_len = std.mem.readInt(u16, hdr[1..3], .big);
        const padding_len = std.mem.readInt(u16, hdr[3..5], .big);
        if (content_len > MAX_VISION_CONTENT_LEN or padding_len > MAX_VISION_PADDING_LEN) {
            return error.InvalidFrame;
        }

        const total = uuid_offset + VISION_FRAME_HEADER_LEN + content_len + padding_len;
        if (in.len < total) return .need_more;
        if (content_out.len < content_len) return error.BufferTooSmall;

        const content_start = uuid_offset + VISION_FRAME_HEADER_LEN;
        if (content_len > 0) {
            @memcpy(content_out[0..content_len], in[content_start .. content_start + content_len]);
        }
        self.expect_uuid = false;

        var action = self.detector.feed(content_out[0..content_len]);
        if (cmd == .padding_direct) {
            action = .switch_to_bypass_direct;
        }
        if (action == .switch_to_bypass_direct) {
            self.bypass_direct = true;
        }

        return .{
            .data = .{
                .consumed = total,
                .content_len = content_len,
                .command = cmd,
                .action = action,
            },
        };
    }
};

fn writeProtoStringField(buf: []u8, field_num: u64, val: []const u8) VisionError!usize {
    const tag: u64 = (field_num << 3) | 2;
    var pos: usize = 0;
    pos += try writeVarint(buf[pos..], tag);
    pos += try writeVarint(buf[pos..], val.len);
    if (buf.len - pos < val.len) return error.BufferTooSmall;
    @memcpy(buf[pos .. pos + val.len], val);
    return pos + val.len;
}

fn writeVarint(buf: []u8, value: u64) VisionError!usize {
    var v = value;
    var i: usize = 0;
    while (true) {
        if (i >= buf.len) return error.BufferTooSmall;
        const byte: u8 = @intCast(v & 0x7f);
        v >>= 7;
        if (v == 0) {
            buf[i] = byte;
            return i + 1;
        }
        buf[i] = byte | 0x80;
        i += 1;
    }
}

fn readVarint(data: []const u8, pos: *usize) VisionError!u64 {
    var result: u64 = 0;
    var shift: u6 = 0;
    while (pos.* < data.len) {
        const b = data[pos.*];
        pos.* += 1;
        result |= @as(u64, b & 0x7f) << shift;
        if ((b & 0x80) == 0) return result;
        if (shift >= 56) return error.InvalidAddons;
        shift += 7;
    }
    return error.InvalidAddons;
}

fn fillRandom(buf: []u8) void {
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
    @memset(buf, 0x5A);
}

test "Vision addons protobuf encode and decode" {
    var buf: [128]u8 = undefined;
    const addons = try Addons.fromFlow(FLOW_XTLS_RPRX_VISION);
    const encoded = try encodeAddons(&buf, addons);

    // Field 1 (0x0a), len 16 (0x10), "xtls-rprx-vision"
    try std.testing.expectEqual(@as(usize, 18), encoded.len);
    try std.testing.expectEqual(@as(u8, 0x0a), encoded[0]);
    try std.testing.expectEqual(@as(u8, 0x10), encoded[1]);
    try std.testing.expectEqualStrings(FLOW_XTLS_RPRX_VISION, encoded[2..18]);

    const decoded = try decodeAddons(encoded);
    try std.testing.expect(decoded.isVision());
    try std.testing.expectEqualStrings(FLOW_XTLS_RPRX_VISION, decoded.flow());

    // Unknown field alongside field 1 should be skipped cleanly
    const with_unknown = [_]u8{ 0x08, 0x01 } ++ [_]u8{ 0x0a, 0x10 } ++ FLOW_XTLS_RPRX_VISION.*;
    const decoded2 = try decodeAddons(&with_unknown);
    try std.testing.expect(decoded2.isVision());

    // Truncated protobuf must fail
    try std.testing.expectError(error.InvalidAddons, decodeAddons(encoded[0..5]));
}

test "Vision rejects direct UDP command" {
    try validateCommand(VLESS_CMD_TCP);
    try std.testing.expectError(error.VisionUdpUnsupported, validateCommand(VLESS_CMD_UDP));
    try std.testing.expectError(error.UnsupportedCommand, validateCommand(VLESS_CMD_MUX));
}

test "Vision padding/unpadding and switch_to_bypass_direct on padding_direct" {
    const uuid: [16]u8 = @splat(0xab);
    var wire: [512]u8 = undefined;
    var out: [512]u8 = undefined;
    var unframer = VisionUnframer.init(true);

    const payload1 = "hello-vision-1";
    const f1 = try encodePaddingFrame(&wire, uuid, .padding_continue, payload1, 17);
    const r1 = try unframer.decodeFrame(f1, &out);
    switch (r1) {
        .data => |d| {
            try std.testing.expectEqual(f1.len, d.consumed);
            try std.testing.expectEqual(PaddingCommand.padding_continue, d.command);
            try std.testing.expectEqual(VisionAction.continue_framing, d.action);
            try std.testing.expectEqualStrings(payload1, out[0..d.content_len]);
        },
        .need_more => return error.TestUnexpectedResult,
    }

    const payload2 = "switch-now";
    const f2 = try encodePaddingFrame(&wire, null, .padding_direct, payload2, 9);
    const r2 = try unframer.decodeFrame(f2, &out);
    switch (r2) {
        .data => |d| {
            try std.testing.expectEqual(PaddingCommand.padding_direct, d.command);
            try std.testing.expectEqual(VisionAction.switch_to_bypass_direct, d.action);
            try std.testing.expectEqualStrings(payload2, out[0..d.content_len]);
        },
        .need_more => return error.TestUnexpectedResult,
    }
    try std.testing.expect(unframer.bypass_direct);
}

test "Vision inner TLS 1.3 detector triggers switch_to_bypass_direct on ApplicationData" {
    var wire: [512]u8 = undefined;
    var out: [512]u8 = undefined;
    var unframer = VisionUnframer.init(false);

    // Inner TLS Handshake (ClientHello 0x01)
    const tls_ch = [_]u8{ 0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00 };
    const f1 = try encodePaddingFrame(&wire, null, .padding_end, &tls_ch, 8);
    const r1 = try unframer.decodeFrame(f1, &out);
    switch (r1) {
        .data => |d| try std.testing.expectEqual(VisionAction.continue_framing, d.action),
        .need_more => return error.TestUnexpectedResult,
    }

    // Inner TLS ApplicationData (0x17 0x03 0x03)
    const tls_app = [_]u8{ 0x17, 0x03, 0x03, 0x00, 0x03, 0xaa, 0xbb, 0xcc };
    const f2 = try encodePaddingFrame(&wire, null, .padding_end, &tls_app, 4);
    const r2 = try unframer.decodeFrame(f2, &out);
    switch (r2) {
        .data => |d| try std.testing.expectEqual(VisionAction.switch_to_bypass_direct, d.action),
        .need_more => return error.TestUnexpectedResult,
    }
    try std.testing.expect(unframer.bypass_direct);
}
