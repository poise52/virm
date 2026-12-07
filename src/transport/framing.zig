const std = @import("std");
const build_options = @import("build_options");
const capability = @import("../core/capability.zig");
const httpupgrade = @import("httpupgrade.zig");
const ws = @import("ws.zig");

pub const has_h2 = build_options.with_grpc or build_options.with_xhttp;
pub const has_grpc = build_options.with_grpc;
pub const has_xhttp = build_options.with_xhttp;

pub const h2 = if (has_h2) @import("h2.zig") else struct {};
pub const grpc = if (has_grpc) @import("grpc.zig") else struct {};
pub const xhttp = if (has_xhttp) @import("xhttp.zig") else struct {};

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
    service_name: []const u8 = "GunService",
    mode: ?[]const u8 = null,
    x_padding_bytes: ?[]const u8 = null,
    use_h2: bool = false,
    security: capability.Security = .plain,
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
    err: anyerror,
};

pub const INLINE_HANDSHAKE_BUF_LEN: usize = 1024;

pub const HttpUpgradeState = struct {
    role: Role,
    handshake_done: bool = false,
    parser: union {
        client: httpupgrade.ClientParserCap(INLINE_HANDSHAKE_BUF_LEN),
        server: httpupgrade.ServerParserCap(INLINE_HANDSHAKE_BUF_LEN),
    },
};

pub const WsState = struct {
    role: Role,
    handshake_done: bool = false,
    key_buf: [24]u8 = undefined,
    decoder: ws.FrameDecoder,
    parser: union {
        client: ws.ClientParserCap(INLINE_HANDSHAKE_BUF_LEN),
        server: ws.ServerParserCap(INLINE_HANDSHAKE_BUF_LEN),
    },
};

pub const H2State = if (has_h2) struct {
    role: Role,
    handshake_done: bool = false,
    server_init_sent: bool = false,
    stream_id: u31 = 0,
    conn: h2.H2Connection,
} else struct {
    role: Role,
    handshake_done: bool = false,
};

pub const GrpcState = if (has_grpc) struct {
    role: Role,
    handshake_done: bool = false,
    server_init_sent: bool = false,
    stream_id: u31 = 0,
    conn: h2.H2Connection,
    hdr_buf: [16]u8 = undefined,
    hdr_len: u8 = 0,
    hunk_rem: usize = 0,
} else struct {
    role: Role,
    handshake_done: bool = false,
};

pub const XhttpState = if (has_xhttp) union(enum) {
    h1: xhttp.StreamOneStateCap(INLINE_HANDSHAKE_BUF_LEN),
    h2: if (has_h2) struct {
        role: Role,
        handshake_done: bool = false,
        server_init_sent: bool = false,
        stream_id: u31 = 0,
        conn: h2.H2Connection,
    } else void,
} else struct {
    role: Role,
    handshake_done: bool = false,
};

pub const TransportHandshake = union(enum) {
    none,
    httpupgrade: union(enum) {
        client: httpupgrade.ClientParser,
        server: httpupgrade.ServerParser,
    },
    ws: union(enum) {
        client: ws.ClientParser,
        server: ws.ServerParser,
    },
    xhttp_h1: if (has_xhttp) union(enum) {
        client: xhttp.ClientParser,
        server: xhttp.ServerParser,
    } else void,
};

pub const TransportFraming = union(enum) {
    raw,
    httpupgrade: HttpUpgradeState,
    ws: WsState,
    h2: H2State,
    grpc: GrpcState,
    xhttp: XhttpState,

    pub fn init(role: Role, opts: TransportOptions) TransportFraming {
        return switch (opts.type) {
            .raw => .raw,
            .httpupgrade => .{
                .httpupgrade = .{
                    .role = role,
                    .parser = switch (role) {
                        .client => .{ .client = httpupgrade.ClientParserCap(INLINE_HANDSHAKE_BUF_LEN).init() },
                        .server => .{ .server = httpupgrade.ServerParserCap(INLINE_HANDSHAKE_BUF_LEN).init() },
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
                        state.parser = .{ .client = ws.ClientParserCap(INLINE_HANDSHAKE_BUF_LEN).init(key) };
                    },
                    .server => {
                        state.parser = .{ .server = ws.ServerParserCap(INLINE_HANDSHAKE_BUF_LEN).init() };
                    },
                }
                break :blk .{ .ws = state };
            },
            .h2 => if (has_h2) .{
                .h2 = .{
                    .role = role,
                    .conn = h2.H2Connection.init(if (role == .client) .client else .server),
                },
            } else .raw,
            .grpc => if (has_grpc) .{
                .grpc = .{
                    .role = role,
                    .conn = h2.H2Connection.init(if (role == .client) .client else .server),
                },
            } else .raw,
            .xhttp => if (has_xhttp) blk: {
                if (opts.use_h2 and has_h2) {
                    break :blk .{
                        .xhttp = .{
                            .h2 = .{
                                .role = role,
                                .conn = h2.H2Connection.init(if (role == .client) .client else .server),
                            },
                        },
                    };
                }
                break :blk .{
                    .xhttp = .{
                        .h1 = xhttp.StreamOneStateCap(INLINE_HANDSHAKE_BUF_LEN).init(if (role == .client) .client else .server),
                    },
                };
            } else .raw,
        };
    }

    pub fn initWithHandshake(role: Role, opts: TransportOptions, hs: *TransportHandshake) TransportFraming {
        switch (opts.type) {
            .raw => {
                hs.* = .none;
                return .raw;
            },
            .httpupgrade => {
                hs.* = .{
                    .httpupgrade = switch (role) {
                        .client => .{ .client = httpupgrade.ClientParser.init() },
                        .server => .{ .server = httpupgrade.ServerParser.init() },
                    },
                };
                return .{
                    .httpupgrade = .{
                        .role = role,
                        .parser = undefined,
                    },
                };
            },
            .ws => {
                var state = WsState{
                    .role = role,
                    .decoder = ws.FrameDecoder.init(role == .server),
                    .parser = undefined,
                };
                hs.* = .{
                    .ws = switch (role) {
                        .client => .{ .client = ws.ClientParser.init(ws.generateKey(&state.key_buf)) },
                        .server => .{ .server = ws.ServerParser.init() },
                    },
                };
                return .{ .ws = state };
            },
            .h2 => {
                hs.* = .none;
                return if (has_h2) .{
                    .h2 = .{
                        .role = role,
                        .conn = h2.H2Connection.init(if (role == .client) .client else .server),
                    },
                } else .raw;
            },
            .grpc => {
                hs.* = .none;
                return if (has_grpc) .{
                    .grpc = .{
                        .role = role,
                        .conn = h2.H2Connection.init(if (role == .client) .client else .server),
                    },
                } else .raw;
            },
            .xhttp => {
                if (!has_xhttp) {
                    hs.* = .none;
                    return .raw;
                }
                if (opts.use_h2 and has_h2) {
                    hs.* = .none;
                    return .{
                        .xhttp = .{
                            .h2 = .{
                                .role = role,
                                .conn = h2.H2Connection.init(if (role == .client) .client else .server),
                            },
                        },
                    };
                }
                hs.* = .{
                    .xhttp_h1 = switch (role) {
                        .client => .{ .client = xhttp.ClientParser.init() },
                        .server => .{ .server = xhttp.ServerParser.init() },
                    },
                };
                return .{
                    .xhttp = .{
                        .h1 = .{
                            .role = if (role == .client) .client else .server,
                            .parser = undefined,
                        },
                    },
                };
            },
        }
    }

    pub fn isFramed(self: *const TransportFraming) bool {
        return switch (self.*) {
            .raw, .httpupgrade => false,
            .ws, .h2, .grpc, .xhttp => true,
        };
    }

    pub fn isHandshakeDone(self: *const TransportFraming) bool {
        return switch (self.*) {
            .raw => true,
            .httpupgrade => |s| s.handshake_done,
            .ws => |s| s.handshake_done,
            .h2 => |s| s.handshake_done,
            .grpc => |s| s.handshake_done,
            .xhttp => |s| if (has_xhttp) switch (s) {
                .h1 => |st| st.isHandshakeDone(),
                .h2 => |st| if (has_h2) st.handshake_done else true,
            } else s.handshake_done,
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
            .h2 => |*s| if (has_h2) blk: {
                const init_bytes = try s.conn.buildClientInit(out);
                const scheme: []const u8 = if (opts.security == .plain) "http" else "https";
                const req = try s.conn.buildRequestHeaders(
                    out[init_bytes.len..],
                    "POST",
                    scheme,
                    opts.path,
                    opts.host orelse "localhost",
                    &.{},
                    false,
                );
                s.stream_id = req.stream_id;
                break :blk out[0 .. init_bytes.len + req.frame.len];
            } else error.TransportNotCompiled,
            .grpc => |*s| if (has_grpc) blk: {
                const init_bytes = try s.conn.buildClientInit(out);
                const gopts = toGrpcOptions(opts);
                const req = try grpc.buildClientRequest(&s.conn, out[init_bytes.len..], gopts);
                s.stream_id = req.stream_id;
                break :blk out[0 .. init_bytes.len + req.frame.len];
            } else error.TransportNotCompiled,
            .xhttp => |*s| if (has_xhttp) switch (s.*) {
                .h1 => |*st| st.buildClientHandshake(toXhttpOptions(opts), out),
                .h2 => |*st| if (has_h2) blk: {
                    const init_bytes = try st.conn.buildClientInit(out);
                    const xopts = toXhttpOptions(opts);
                    var pad_buf: [xhttp.MAX_PADDING_LEN]u8 = undefined;
                    const pad = try xhttp.generatePadding(&pad_buf, xopts.padding);
                    var target_buf: [xhttp.MAX_HTTP_HEADER_LEN]u8 = undefined;
                    const target = try xhttp.buildTargetPath(&target_buf, xopts.path, null, null, if (pad.len > 0) pad else null);
                    const scheme: []const u8 = if (opts.security == .plain) "http" else "https";
                    const extra = [_]h2.HeaderField{
                        .{ .name = "content-type", .value = "application/octet-stream" },
                    };
                    const req = try st.conn.buildRequestHeaders(
                        out[init_bytes.len..],
                        "POST",
                        scheme,
                        target,
                        opts.host orelse "localhost",
                        &extra,
                        false,
                    );
                    st.stream_id = req.stream_id;
                    break :blk out[0 .. init_bytes.len + req.frame.len];
                } else error.TransportNotCompiled,
            } else error.TransportNotCompiled,
        };
    }

    pub fn feedHandshake(
        self: *TransportFraming,
        data: []const u8,
        opts: TransportOptions,
        resp_out: []u8,
        early_data_out: ?[]u8,
    ) HandshakeResult {
        return self.feedHandshakeInternal(null, data, opts, resp_out, early_data_out);
    }

    pub fn feedHandshakeWith(
        self: *TransportFraming,
        hs: *TransportHandshake,
        data: []const u8,
        opts: TransportOptions,
        resp_out: []u8,
        early_data_out: ?[]u8,
    ) HandshakeResult {
        return self.feedHandshakeInternal(hs, data, opts, resp_out, early_data_out);
    }

    fn feedHandshakeInternal(
        self: *TransportFraming,
        hs_opt: ?*TransportHandshake,
        data: []const u8,
        opts: TransportOptions,
        resp_out: []u8,
        early_data_out: ?[]u8,
    ) HandshakeResult {
        switch (self.*) {
            .raw => return .{ .done = .{ .consumed = 0, .response_len = 0, .early_data_len = 0 } },
            .httpupgrade => |*s| {
                if (s.handshake_done) return .{ .err = httpupgrade.Error.InvalidState };
                if (hs_opt) |hs| {
                    if (hs.* != .httpupgrade) return .{ .err = httpupgrade.Error.InvalidState };
                    return switch (hs.httpupgrade) {
                        .client => |*p| feedHttpUpgradeClient(&s.handshake_done, p, data),
                        .server => |*p| feedHttpUpgradeServer(&s.handshake_done, p, data, opts, resp_out),
                    };
                }
                return switch (s.role) {
                    .client => feedHttpUpgradeClient(&s.handshake_done, &s.parser.client, data),
                    .server => feedHttpUpgradeServer(&s.handshake_done, &s.parser.server, data, opts, resp_out),
                };
            },
            .ws => |*s| {
                if (s.handshake_done) return .{ .err = ws.Error.InvalidState };
                if (hs_opt) |hs| {
                    if (hs.* != .ws) return .{ .err = ws.Error.InvalidState };
                    return switch (hs.ws) {
                        .client => |*p| feedWsClient(&s.handshake_done, p, data),
                        .server => |*p| feedWsServer(&s.handshake_done, p, data, opts, resp_out, early_data_out),
                    };
                }
                return switch (s.role) {
                    .client => feedWsClient(&s.handshake_done, &s.parser.client, data),
                    .server => feedWsServer(&s.handshake_done, &s.parser.server, data, opts, resp_out, early_data_out),
                };
            },
            .h2 => |*s| {
                if (!has_h2) return .{ .err = error.TransportNotCompiled };
                return feedH2Handshake(&s.conn, s.role, &s.handshake_done, &s.server_init_sent, &s.stream_id, data, resp_out, .{
                    .kind = .h2,
                    .opts = opts,
                });
            },
            .grpc => |*s| {
                if (!has_grpc) return .{ .err = error.TransportNotCompiled };
                return feedH2Handshake(&s.conn, s.role, &s.handshake_done, &s.server_init_sent, &s.stream_id, data, resp_out, .{
                    .kind = .grpc,
                    .opts = opts,
                });
            },
            .xhttp => |*s| {
                if (!has_xhttp) return .{ .err = error.TransportNotCompiled };
                switch (s.*) {
                    .h1 => |*st| {
                        if (st.handshake_done) return .{ .err = xhttp.Error.InvalidState };
                        const xopts = toXhttpOptions(opts);
                        if (hs_opt) |hs| {
                            if (hs.* != .xhttp_h1) return .{ .err = xhttp.Error.InvalidState };
                            return switch (hs.xhttp_h1) {
                                .client => |*p| feedXhttpClient(&st.handshake_done, p, data),
                                .server => |*p| feedXhttpServer(&st.handshake_done, p, data, xopts, resp_out),
                            };
                        }
                        return switch (st.role) {
                            .client => feedXhttpClient(&st.handshake_done, &st.parser.client, data),
                            .server => feedXhttpServer(&st.handshake_done, &st.parser.server, data, xopts, resp_out),
                        };
                    },
                    .h2 => |*st| {
                        if (!has_h2) return .{ .err = error.TransportNotCompiled };
                        return feedH2Handshake(&st.conn, st.role, &st.handshake_done, &st.server_init_sent, &st.stream_id, data, resp_out, .{
                            .kind = .xhttp,
                            .opts = opts,
                        });
                    },
                }
            },
        }
    }

    pub fn encodeWrite(self: *const TransportFraming, payload: []const u8, out: []u8) anyerror![]const u8 {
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
            .h2 => |s| if (has_h2)
                h2.encodeDataChunked(out, s.stream_id, payload, false)
            else
                error.TransportNotCompiled,
            .grpc => |s| if (has_grpc) blk: {
                if (payload.len > 16384) return grpc.Error.FrameTooLarge;
                var scratch: [16384 + 32]u8 = undefined;
                break :blk grpc.encodeHunkToH2Data(out, s.stream_id, payload, false, &scratch);
            } else error.TransportNotCompiled,
            .xhttp => |s| if (has_xhttp) switch (s) {
                .h1 => |st| st.encodeWrite(payload, out),
                .h2 => |st| if (has_h2)
                    h2.encodeDataChunked(out, st.stream_id, payload, false)
                else
                    error.TransportNotCompiled,
            } else error.TransportNotCompiled,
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
            .h2 => |*s| if (has_h2) decodeH2Read(&s.conn, input, pong_out) else .{ .err = error.TransportNotCompiled },
            .grpc => |*s| if (has_grpc) decodeGrpcRead(s, input, pong_out) else .{ .err = error.TransportNotCompiled },
            .xhttp => |*s| if (has_xhttp) switch (s.*) {
                .h1 => |*st| switch (st.decodeRead(input)) {
                    .need_more => |c| .{ .need_more = c },
                    .data => |d| .{ .data = .{ .payload = d.payload, .consumed = d.consumed } },
                    .close => |c| .{ .close = c },
                    .err => |e| .{ .err = e },
                },
                .h2 => |*st| if (has_h2) decodeH2Read(&st.conn, input, pong_out) else .{ .err = error.TransportNotCompiled },
            } else .{ .err = error.TransportNotCompiled },
        };
    }
};

const H2Kind = enum {
    h2,
    grpc,
    xhttp,
};

const H2ValidateCtx = struct {
    kind: H2Kind,
    opts: TransportOptions,
};

fn toGrpcOptions(opts: TransportOptions) grpc.Options {
    return .{
        .service_name = opts.service_name,
        .host = opts.host orelse "localhost",
        .multi_mode = if (opts.mode) |m| std.mem.eql(u8, m, "multi") else false,
        .security = switch (opts.security) {
            .plain => .plain,
            .tls => .tls,
            .reality => .reality,
        },
    };
}

fn toXhttpOptions(opts: TransportOptions) xhttp.Options {
    const mode: xhttp.Mode = if (opts.mode) |m| blk: {
        if (std.mem.eql(u8, m, "packet-up")) break :blk .packet_up;
        if (std.mem.eql(u8, m, "stream-up")) break :blk .stream_up;
        break :blk .stream_one;
    } else .stream_one;
    const padding: xhttp.PaddingRange = if (opts.x_padding_bytes) |spec|
        xhttp.PaddingRange.parse(spec) catch .{}
    else
        .{ .min = 0, .max = 0 };
    return .{
        .mode = mode,
        .path = opts.path,
        .host = opts.host,
        .padding = padding,
    };
}

fn feedH2Handshake(
    conn: anytype,
    role: Role,
    handshake_done: *bool,
    server_init_sent: *bool,
    stream_id_out: *u31,
    data: []const u8,
    resp_out: []u8,
    ctx: H2ValidateCtx,
) HandshakeResult {
    if (!has_h2) return .{ .err = error.TransportNotCompiled };
    if (handshake_done.*) return .{ .err = h2.Error.InvalidState };

    var off: usize = 0;
    var resp_pos: usize = 0;
    var ctrl_buf: [64]u8 = undefined;

    while (off < data.len) {
        switch (conn.feed(data[off..], &ctrl_buf)) {
            .need_more => return .need_more,
            .preface_done => |c| off += c,
            .settings => |s| {
                off += s.consumed;
                if (role == .server) {
                    if (!server_init_sent.*) {
                        const srv_init = conn.buildServerInit(resp_out[resp_pos..]) catch |e| return .{ .err = e };
                        resp_pos += srv_init.len;
                        server_init_sent.* = true;
                    }
                    if (resp_pos + s.ack_frame.len > resp_out.len) return .{ .err = h2.Error.BufferTooSmall };
                    @memcpy(resp_out[resp_pos .. resp_pos + s.ack_frame.len], s.ack_frame);
                    resp_pos += s.ack_frame.len;
                }
            },
            .settings_ack => |c| off += c,
            .ping => |p| {
                off += p.consumed;
                if (role == .server and resp_pos + p.ack_frame.len <= resp_out.len) {
                    @memcpy(resp_out[resp_pos .. resp_pos + p.ack_frame.len], p.ack_frame);
                    resp_pos += p.ack_frame.len;
                }
            },
            .ping_ack => |pa| off += pa.consumed,
            .window_update => |w| off += w.consumed,
            .ignored => |c| off += c,
            .headers => |h| {
                off += h.consumed;
                var hdrs: [32]h2.HeaderField = undefined;
                var scratch: [1024]u8 = undefined;
                const decoded = h2.hpackDecode(h.header_block, &hdrs, &scratch) catch |e| return .{ .err = e };

                if (role == .server) {
                    stream_id_out.* = h.stream_id;
                    switch (ctx.kind) {
                        .grpc => if (has_grpc) {
                            grpc.validateClientRequestHeaders(decoded, toGrpcOptions(ctx.opts)) catch {
                                return rejectH2(conn, resp_out[resp_pos..], resp_pos, h.stream_id, "404");
                            };
                            const ok_resp = grpc.buildServerResponse(conn, resp_out[resp_pos..], h.stream_id) catch |e| return .{ .err = e };
                            resp_pos += ok_resp.len;
                        },
                        .h2, .xhttp => {
                            var path_val: ?[]const u8 = null;
                            var method_ok = false;
                            for (decoded) |fld| {
                                if (std.mem.eql(u8, fld.name, ":method")) {
                                    if (std.mem.eql(u8, fld.value, "POST") or std.mem.eql(u8, fld.value, "PUT")) method_ok = true;
                                } else if (std.mem.eql(u8, fld.name, ":path")) {
                                    path_val = fld.value;
                                }
                            }
                            const p = path_val orelse return rejectH2(conn, resp_out[resp_pos..], resp_pos, h.stream_id, "400");
                            if (!method_ok) return rejectH2(conn, resp_out[resp_pos..], resp_pos, h.stream_id, "405");
                            const path_ok = if (ctx.kind == .xhttp and has_xhttp)
                                xhttp.parseTarget(p, ctx.opts.path).base_matched
                            else
                                std.mem.eql(u8, p, ctx.opts.path);
                            if (!path_ok) return rejectH2(conn, resp_out[resp_pos..], resp_pos, h.stream_id, "404");
                            const ok_resp = conn.buildResponseHeaders(resp_out[resp_pos..], h.stream_id, "200", &.{}, false) catch |e| return .{ .err = e };
                            resp_pos += ok_resp.len;
                        },
                    }
                    handshake_done.* = true;
                    return .{ .done = .{ .consumed = off, .response_len = resp_pos, .early_data_len = 0 } };
                } else {
                    switch (ctx.kind) {
                        .grpc => if (has_grpc) {
                            grpc.validateServerResponseHeaders(decoded) catch |e| return .{ .err = e };
                        },
                        .h2, .xhttp => {
                            var status_ok = false;
                            for (decoded) |fld| {
                                if (std.mem.eql(u8, fld.name, ":status") and std.mem.eql(u8, fld.value, "200")) {
                                    status_ok = true;
                                }
                            }
                            if (!status_ok) return .{ .err = h2.Error.ProtocolError };
                        },
                    }
                    handshake_done.* = true;
                    return .{ .done = .{ .consumed = off, .response_len = 0, .early_data_len = 0 } };
                }
            },
            .rst_stream, .goaway => return .{ .err = h2.Error.ProtocolError },
            .data => return .{ .err = h2.Error.ProtocolError },
            .err => |e| return .{ .err = e },
        }
    }
    return .need_more;
}

fn rejectH2(conn: anytype, out: []u8, base_len: usize, stream_id: u31, status_str: []const u8) HandshakeResult {
    const rej = conn.buildResponseHeaders(out, stream_id, status_str, &.{}, true) catch |e| return .{ .err = e };
    const code = std.fmt.parseInt(u16, status_str, 10) catch 400;
    return .{ .reject = .{ .status = code, .response_len = base_len + rej.len } };
}

fn decodeH2Read(conn: anytype, input: []u8, pong_out: []u8) DecodeResult {
    if (!has_h2) return .{ .err = error.TransportNotCompiled };
    if (input.len == 0) return .{ .need_more = 0 };

    var off: usize = 0;
    var ctrl_buf: [64]u8 = undefined;
    while (off < input.len) {
        switch (conn.feed(input[off..], &ctrl_buf)) {
            .need_more => return .{ .need_more = input.len },
            .settings => |s| {
                off += s.consumed;
                if (s.ack_frame.len <= pong_out.len) {
                    @memcpy(pong_out[0..s.ack_frame.len], s.ack_frame);
                    return .{ .send_pong = .{ .frame = pong_out[0..s.ack_frame.len], .consumed = off } };
                }
            },
            .settings_ack => |c| off += c,
            .ping => |p| {
                off += p.consumed;
                if (p.ack_frame.len <= pong_out.len) {
                    @memcpy(pong_out[0..p.ack_frame.len], p.ack_frame);
                    return .{ .send_pong = .{ .frame = pong_out[0..p.ack_frame.len], .consumed = off } };
                }
            },
            .ping_ack => |pa| off += pa.consumed,
            .window_update => |w| off += w.consumed,
            .ignored => |c| off += c,
            .headers => |h| {
                off += h.consumed;
                if (h.end_stream) return .{ .close = off };
            },
            .data => |d| {
                off += d.consumed;
                if (d.payload.len > 0) {
                    return .{ .data = .{ .payload = @constCast(d.payload), .consumed = off } };
                }
                if (d.end_stream) return .{ .close = off };
            },
            .rst_stream => |r| return .{ .close = off + r.consumed },
            .goaway => |g| return .{ .close = off + g.consumed },
            .preface_done => |c| off += c,
            .err => |e| return .{ .err = e },
        }
    }
    return .{ .need_more = off };
}

fn decodeGrpcRead(s: anytype, input: []u8, pong_out: []u8) DecodeResult {
    if (!has_grpc) return .{ .err = error.TransportNotCompiled };
    if (input.len == 0) return .{ .need_more = 0 };

    // First, get an H2 DATA payload (or control frame).
    const h2_res = decodeH2Read(&s.conn, input, pong_out);
    switch (h2_res) {
        .need_more => |c| return .{ .need_more = c },
        .send_pong => |p| return .{ .send_pong = p },
        .pong_ignored => |c| return .{ .pong_ignored = c },
        .close => |c| return .{ .close = c },
        .err => |e| return .{ .err = e },
        .data => |d| {
            const p = d.payload;
            var pos: usize = 0;
            var write_pos: usize = 0;

            while (pos < p.len) {
                if (s.hunk_rem == 0) {
                    while (pos < p.len and s.hdr_len < 7) {
                        s.hdr_buf[s.hdr_len] = p[pos];
                        s.hdr_len += 1;
                        pos += 1;
                        if (s.hdr_len == 5) {
                            if (s.hdr_buf[0] != 0x00) return .{ .err = grpc.Error.UnsupportedCompression };
                            const msg_len = std.mem.readInt(u32, s.hdr_buf[1..5], .big);
                            if (msg_len == 0) {
                                s.hdr_len = 0;
                                continue;
                            }
                        } else if (s.hdr_len >= 7) {
                            if ((s.hdr_buf[s.hdr_len - 1] & 0x80) == 0) break;
                        }
                    }
                    while (pos < p.len and s.hdr_len >= 7 and (s.hdr_buf[s.hdr_len - 1] & 0x80) != 0) {
                        if (s.hdr_len >= s.hdr_buf.len) return .{ .err = grpc.Error.VarintOverflow };
                        s.hdr_buf[s.hdr_len] = p[pos];
                        s.hdr_len += 1;
                        pos += 1;
                    }
                    if (s.hdr_len < 7 or (s.hdr_buf[s.hdr_len - 1] & 0x80) != 0) {
                        break;
                    }
                    if (s.hdr_buf[5] != 0x0A) return .{ .err = grpc.Error.MalformedProtobuf };
                    var payload_len: usize = 0;
                    var shift: usize = 0;
                    for (s.hdr_buf[6..s.hdr_len]) |vb| {
                        if (shift >= @bitSizeOf(usize)) return .{ .err = grpc.Error.VarintOverflow };
                        payload_len |= @as(usize, vb & 0x7f) << @intCast(shift);
                        shift += 7;
                    }
                    s.hdr_len = 0;
                    s.hunk_rem = payload_len;
                    if (s.hunk_rem == 0) continue;
                }
                const take = @min(p.len - pos, s.hunk_rem);
                if (take > 0) {
                    if (write_pos != pos) {
                        std.mem.copyForwards(u8, p[write_pos .. write_pos + take], p[pos .. pos + take]);
                    }
                    write_pos += take;
                    pos += take;
                    s.hunk_rem -= take;
                }
            }
            if (write_pos > 0) {
                return .{ .data = .{ .payload = p[0..write_pos], .consumed = d.consumed } };
            }
            return .{ .need_more = d.consumed };
        },
    }
}

fn feedHttpUpgradeClient(handshake_done: *bool, parser: anytype, data: []const u8) HandshakeResult {
    return switch (parser.feed(data)) {
        .need_more => .need_more,
        .err => |e| .{ .err = e },
        .done => |c| {
            handshake_done.* = true;
            return .{ .done = .{ .consumed = c, .response_len = 0, .early_data_len = 0 } };
        },
    };
}

fn feedHttpUpgradeServer(
    handshake_done: *bool,
    parser: anytype,
    data: []const u8,
    opts: TransportOptions,
    resp_out: []u8,
) HandshakeResult {
    return switch (parser.feed(data, opts.path, opts.host)) {
        .need_more => .need_more,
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
            handshake_done.* = true;
            return .{ .done = .{ .consumed = c, .response_len = r.len, .early_data_len = 0 } };
        },
    };
}

fn feedWsClient(handshake_done: *bool, parser: anytype, data: []const u8) HandshakeResult {
    return switch (parser.feed(data)) {
        .need_more => .need_more,
        .err => |e| .{ .err = e },
        .done => |c| {
            handshake_done.* = true;
            return .{ .done = .{ .consumed = c, .response_len = 0, .early_data_len = 0 } };
        },
    };
}

fn feedWsServer(
    handshake_done: *bool,
    parser: anytype,
    data: []const u8,
    opts: TransportOptions,
    resp_out: []u8,
    early_data_out: ?[]u8,
) HandshakeResult {
    return switch (parser.feed(
        data,
        opts.path,
        opts.host,
        opts.max_early_data,
        opts.early_data_header_name,
    )) {
        .need_more => .need_more,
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
            handshake_done.* = true;
            return .{ .done = .{
                .consumed = d.consumed,
                .response_len = r.len,
                .early_data_len = d.early_data_len,
            } };
        },
    };
}

fn feedXhttpClient(handshake_done: *bool, parser: anytype, data: []const u8) HandshakeResult {
    return switch (parser.feed(data)) {
        .need_more => .need_more,
        .err => |e| .{ .err = e },
        .done => |info| {
            if (!info.chunked) return .{ .err = xhttp.Error.MalformedHttp };
            handshake_done.* = true;
            return .{ .done = .{ .consumed = info.consumed, .response_len = 0, .early_data_len = 0 } };
        },
    };
}

fn feedXhttpServer(
    handshake_done: *bool,
    parser: anytype,
    data: []const u8,
    opts: xhttp.Options,
    resp_out: []u8,
) HandshakeResult {
    return switch (parser.feed(data, opts.path, opts.host, .stream_one)) {
        .need_more => .need_more,
        .reject => |st| {
            const r = xhttp.rejectResponse(st);
            if (resp_out.len < r.len) return .{ .err = xhttp.Error.BufferTooSmall };
            @memcpy(resp_out[0..r.len], r);
            return .{ .reject = .{ .status = st, .response_len = r.len } };
        },
        .done => |info| {
            const r = xhttp.buildStreamResponse(resp_out, true) catch |e| return .{ .err = e };
            handshake_done.* = true;
            return .{ .done = .{ .consumed = info.consumed, .response_len = r.len, .early_data_len = 0 } };
        },
    };
}

comptime {
    std.debug.assert(@sizeOf(TransportFraming) <= 2048);
}

test "framing: TransportFraming size budget and TransportHandshake roundtrip" {
    try std.testing.expect(@sizeOf(TransportFraming) <= 2048);

    const opts = TransportOptions{
        .type = .ws,
        .path = "/ws",
        .host = "virm.test",
    };
    var cli_hs: TransportHandshake = undefined;
    var srv_hs: TransportHandshake = undefined;
    var cli = TransportFraming.initWithHandshake(.client, opts, &cli_hs);
    var srv = TransportFraming.initWithHandshake(.server, opts, &srv_hs);

    var req_buf: [512]u8 = undefined;
    const req = try cli.buildClientHandshake(opts, &.{}, &req_buf);

    var resp_buf: [512]u8 = undefined;
    switch (srv.feedHandshakeWith(&srv_hs, req, opts, &resp_buf, null)) {
        .done => |d| {
            try std.testing.expect(srv.isHandshakeDone());
            switch (cli.feedHandshakeWith(&cli_hs, resp_buf[0..d.response_len], opts, &.{}, null)) {
                .done => try std.testing.expect(cli.isHandshakeDone()),
                else => return error.TestUnexpectedResult,
            }
        },
        else => return error.TestUnexpectedResult,
    }
}
