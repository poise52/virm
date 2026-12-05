const std = @import("std");
const capability = @import("../core/capability.zig");
const httpupgrade = @import("httpupgrade.zig");
const ws = @import("ws.zig");

pub const Role = enum {
    client,
    server,
};

pub const TransportOptions = struct {
    type: capability.Transport = .raw,
    path: []const u8 = "/",
    host: ?[]const u8 = null,
    max_early_data: u32 = 0,
    early_data_header_name: []const u8 = "Sec-WebSocket-Protocol",
};

pub const HandshakeResult = union(enum) {
    need_more,
    done: struct {
        consumed: usize,
        response_len: usize,
        early_data_len: usize,
    },
    reject: struct {
        status: u16,
        response_len: usize,
    },
    err: anyerror,
};

pub const DecodeResult = union(enum) {
    need_more: usize,
    data: struct {
        payload: []u8,
        consumed: usize,
    },
    send_pong: struct {
        frame: []const u8,
        consumed: usize,
    },
    pong_ignored: usize,
    close: usize,
    err: ws.Error,
};

pub const HttpUpgradeState = struct {
    role: Role,
    handshake_done: bool = false,
    parser: union {
        client: httpupgrade.ClientParser,
        server: httpupgrade.ServerParser,
    },
};

pub const WsState = struct {
    role: Role,
    handshake_done: bool = false,
    key_buf: [24]u8 = undefined,
    decoder: ws.FrameDecoder,
    parser: union {
        client: ws.ClientParser,
        server: ws.ServerParser,
    },
};

pub const TransportFraming = union(enum) {
    raw,
    httpupgrade: HttpUpgradeState,
    ws: WsState,

    pub fn init(role: Role, opts: TransportOptions) TransportFraming {
        return switch (opts.type) {
            .raw => .raw,
            .httpupgrade => .{
                .httpupgrade = .{
                    .role = role,
                    .parser = switch (role) {
                        .client => .{ .client = httpupgrade.ClientParser.init() },
                        .server => .{ .server = httpupgrade.ServerParser.init() },
                    },
                },
            },
            .ws => blk: {
                var state = WsState{
                    .role = role,
                    .decoder = ws.FrameDecoder.init(role == .server),
                    .parser = undefined,
                };
                switch (role) {
                    .client => {
                        const key = ws.generateKey(&state.key_buf);
                        state.parser = .{ .client = ws.ClientParser.init(key) };
                    },
                    .server => {
                        state.parser = .{ .server = ws.ServerParser.init() };
                    },
                }
                break :blk .{ .ws = state };
            },
        };
    }

    pub fn isHandshakeDone(self: *const TransportFraming) bool {
        return switch (self.*) {
            .raw => true,
            .httpupgrade => |s| s.handshake_done,
            .ws => |s| s.handshake_done,
        };
    }

    pub fn buildClientHandshake(
        self: *TransportFraming,
        opts: TransportOptions,
        early_data: []const u8,
        out: []u8,
    ) ![]const u8 {
        return switch (self.*) {
            .raw => out[0..0],
            .httpupgrade => httpupgrade.buildClientRequest(out, opts.path, opts.host orelse "localhost"),
            .ws => |*s| ws.buildClientRequest(
                out,
                opts.path,
                opts.host orelse "localhost",
                &s.key_buf,
                opts.max_early_data,
                opts.early_data_header_name,
                early_data,
            ),
        };
    }

    pub fn feedHandshake(
        self: *TransportFraming,
        data: []const u8,
        opts: TransportOptions,
        resp_out: []u8,
        early_data_out: ?[]u8,
    ) HandshakeResult {
        switch (self.*) {
            .raw => return .{ .done = .{ .consumed = 0, .response_len = 0, .early_data_len = 0 } },
            .httpupgrade => |*s| {
                if (s.handshake_done) return .{ .err = httpupgrade.Error.InvalidState };
                switch (s.role) {
                    .client => switch (s.parser.client.feed(data)) {
                        .need_more => return .need_more,
                        .err => |e| return .{ .err = e },
                        .done => |c| {
                            s.handshake_done = true;
                            return .{ .done = .{ .consumed = c, .response_len = 0, .early_data_len = 0 } };
                        },
                    },
                    .server => switch (s.parser.server.feed(data, opts.path, opts.host)) {
                        .need_more => return .need_more,
                        .reject => |st| {
                            const r = httpupgrade.rejectResponse(st);
                            if (resp_out.len < r.len) return .{ .err = httpupgrade.Error.BufferTooSmall };
                            @memcpy(resp_out[0..r.len], r);
                            return .{ .reject = .{ .status = st, .response_len = r.len } };
                        },
                        .done => |c| {
                            const r = httpupgrade.RESPONSE_101;
                            if (resp_out.len < r.len) return .{ .err = httpupgrade.Error.BufferTooSmall };
                            @memcpy(resp_out[0..r.len], r);
                            s.handshake_done = true;
                            return .{ .done = .{ .consumed = c, .response_len = r.len, .early_data_len = 0 } };
                        },
                    },
                }
            },
            .ws => |*s| {
                if (s.handshake_done) return .{ .err = ws.Error.InvalidState };
                switch (s.role) {
                    .client => switch (s.parser.client.feed(data)) {
                        .need_more => return .need_more,
                        .err => |e| return .{ .err = e },
                        .done => |c| {
                            s.handshake_done = true;
                            return .{ .done = .{ .consumed = c, .response_len = 0, .early_data_len = 0 } };
                        },
                    },
                    .server => switch (s.parser.server.feed(
                        data,
                        opts.path,
                        opts.host,
                        opts.max_early_data,
                        opts.early_data_header_name,
                    )) {
                        .need_more => return .need_more,
                        .reject => |st| {
                            const r = httpupgrade.rejectResponse(st);
                            if (resp_out.len < r.len) return .{ .err = ws.Error.BufferTooSmall };
                            @memcpy(resp_out[0..r.len], r);
                            return .{ .reject = .{ .status = st, .response_len = r.len } };
                        },
                        .done => |d| {
                            const r = ws.buildServerResponse(resp_out, d.key_buf[0..d.key_len]) catch |e| {
                                return .{ .err = e };
                            };
                            if (d.early_data_len > 0) {
                                if (early_data_out) |ed_dst| {
                                    if (ed_dst.len < d.early_data_len) return .{ .err = ws.Error.BufferTooSmall };
                                    @memcpy(ed_dst[0..d.early_data_len], d.early_data_buf[0..d.early_data_len]);
                                }
                            }
                            s.handshake_done = true;
                            return .{ .done = .{
                                .consumed = d.consumed,
                                .response_len = r.len,
                                .early_data_len = d.early_data_len,
                            } };
                        },
                    },
                }
            },
        }
    }

    pub fn encodeWrite(self: *const TransportFraming, payload: []const u8, out: []u8) ws.Error![]const u8 {
        return switch (self.*) {
            .raw, .httpupgrade => payload,
            .ws => |s| blk: {
                var mask_key: ?[4]u8 = null;
                if (s.role == .client) {
                    var mk: [4]u8 = undefined;
                    ws.fillRandom(&mk);
                    mask_key = mk;
                }
                break :blk ws.encodeFrame(out, true, .binary, payload, mask_key);
            },
        };
    }

    pub fn decodeRead(self: *TransportFraming, input: []u8, pong_out: []u8) DecodeResult {
        return switch (self.*) {
            .raw, .httpupgrade => if (input.len == 0)
                .{ .need_more = 0 }
            else
                .{ .data = .{ .payload = input, .consumed = input.len } },
            .ws => |*s| switch (s.decoder.feed(input)) {
                .need_more => |c| .{ .need_more = c },
                .data => |d| .{ .data = .{ .payload = d.payload, .consumed = d.consumed } },
                .ping => |p| blk: {
                    var mask_key: ?[4]u8 = null;
                    if (s.role == .client) {
                        var mk: [4]u8 = undefined;
                        ws.fillRandom(&mk);
                        mask_key = mk;
                    }
                    const frame = ws.encodePong(pong_out, p.payload, mask_key) catch |e| {
                        break :blk .{ .err = e };
                    };
                    break :blk .{ .send_pong = .{ .frame = frame, .consumed = p.consumed } };
                },
                .pong => |p| .{ .pong_ignored = p.consumed },
                .close => |c| .{ .close = c.consumed },
                .err => |e| .{ .err = e },
            },
        };
    }
};
