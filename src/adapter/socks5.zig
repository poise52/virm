const std = @import("std");
const sys = @import("../platform/sys.zig");
const socks5_proto = @import("../protocol/socks5.zig");
const router_mod = @import("../routing/router.zig");
const poller_mod = @import("../runtime/poller.zig");
const duplex_pump = @import("../runtime/duplex_pump.zig");
const worker_mod = @import("../runtime/worker.zig");
const l4_tcp = @import("l4_tcp.zig");

pub const Worker = worker_mod.Worker;
pub const WorkerConfig = worker_mod.WorkerConfig;

const AfterReply = enum(u2) {
    close,
    handshake,
    relay,
};

pub const Socks5Server = struct {
    allocator: std.mem.Allocator,
    worker: Worker,
    router: router_mod.Router,
    handshakes: []socks5_proto.Socks5Handshake,
    after_reply: []AfterReply,

    pub fn init(
        allocator: std.mem.Allocator,
        listener_fd: sys.Fd,
        router: router_mod.Router,
        cfg: WorkerConfig,
    ) !Socks5Server {
        var worker = try Worker.init(allocator, listener_fd, cfg);
        errdefer worker.deinit(allocator);

        const cap: usize = cfg.budgets.tcp_sessions;
        const handshakes = try allocator.alloc(socks5_proto.Socks5Handshake, cap);
        errdefer allocator.free(handshakes);

        const after_reply = try allocator.alloc(AfterReply, cap);
        errdefer allocator.free(after_reply);
        @memset(after_reply, .close);

        return .{
            .allocator = allocator,
            .worker = worker,
            .router = router,
            .handshakes = handshakes,
            .after_reply = after_reply,
        };
    }

    pub fn deinit(self: *Socks5Server) void {
        self.allocator.free(self.after_reply);
        self.allocator.free(self.handshakes);
        self.worker.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn step(self: *Socks5Server, max_wait_ms: ?i64) !usize {
        return self.worker.stepWithHandler(max_wait_ms, self);
    }

    pub fn activeSessions(self: *const Socks5Server) u32 {
        return self.worker.sessions.activeCount();
    }

    pub fn onAccept(
        self: *Socks5Server,
        w: *Worker,
        client_fd: sys.Fd,
        _: sys.SockAddr,
        now_ms: i64,
    ) void {
        sys.setTcpNoDelay(client_fd, true) catch {};
        const handle = w.acceptSession(client_fd, sys.invalid_fd, .handshake, now_ms) catch {
            sys.closeSocket(client_fd);
            return;
        };
        self.handshakes[handle.slot] = socks5_proto.Socks5Handshake.init();
        self.after_reply[handle.slot] = .close;
    }

    pub fn onHandshakeEvent(
        self: *Socks5Server,
        w: *Worker,
        slot: u32,
        gen: u24,
        ev: poller_mod.ReadyEvent,
        now_ms: i64,
    ) void {
        const s = w.sessions.get(slot, gen) orelse return;
        if (ev.readable) {
            var buf: [1024]u8 = undefined;
            const read_res = sys.readSocket(s.client_fd, &buf) catch {
                w.closeSession(slot, gen);
                return;
            };
            switch (read_res) {
                .Ok => |n| {
                    if (n == 0) {
                        _ = self.handshakes[slot].feedEof();
                        w.closeSession(slot, gen);
                        return;
                    }
                    self.feedHandshakeBytes(w, slot, gen, buf[0..n], now_ms);
                },
                .Eof => {
                    _ = self.handshakes[slot].feedEof();
                    w.closeSession(slot, gen);
                },
                .WouldBlock => {
                    if (ev.eof) {
                        _ = self.handshakes[slot].feedEof();
                        w.closeSession(slot, gen);
                    }
                },
                .Reset => w.closeSession(slot, gen),
            }
        } else if (ev.eof) {
            _ = self.handshakes[slot].feedEof();
            w.closeSession(slot, gen);
        }
    }

    pub fn onConnectComplete(
        self: *Socks5Server,
        w: *Worker,
        slot: u32,
        gen: u24,
        ok: bool,
        now_ms: i64,
    ) void {
        const s = w.sessions.get(slot, gen) orelse return;
        if (!ok) {
            w.detachTarget(slot, gen);
            self.sendErrorReplyAndClose(w, slot, gen, .connection_refused, now_ms);
            return;
        }
        w.setInterest(slot, gen, .target, .{ .read = false, .write = false });
        self.sendSuccessReply(w, slot, gen, s.target_fd, now_ms);
    }

    pub fn onReplyFlushed(
        self: *Socks5Server,
        w: *Worker,
        slot: u32,
        gen: u24,
        now_ms: i64,
    ) void {
        switch (self.after_reply[slot]) {
            .close => w.closeSession(slot, gen),
            .handshake => {
                const s = w.sessions.get(slot, gen) orelse return;
                const hs = w.handshakes.get(s.handshake_slot, s.handshake_gen) orelse {
                    w.closeSession(slot, gen);
                    return;
                };
                s.phase = .handshake;
                w.setInterest(slot, gen, .client, .{ .read = true, .write = false });
                w.armDeadline(slot, 0, now_ms + w.cfg.handshake_timeout_ms);
                if (hs.pending_len > 0) {
                    var tmp: [1024]u8 = undefined;
                    const plen: usize = hs.pending_len;
                    @memcpy(tmp[0..plen], hs.pending_buf[0..plen]);
                    hs.pending_len = 0;
                    self.feedHandshakeBytes(w, slot, gen, tmp[0..plen], now_ms);
                }
            },
            .relay => {
                const s = w.sessions.get(slot, gen) orelse return;
                const hs = w.handshakes.get(s.handshake_slot, s.handshake_gen) orelse {
                    w.closeSession(slot, gen);
                    return;
                };
                const plen: usize = hs.pending_len;
                if (plen > 0) {
                    const buf_handle = w.pool.acquire() orelse {
                        w.closeSession(slot, gen);
                        return;
                    };
                    @memcpy(w.pool.slice(buf_handle)[0..plen], hs.pending_buf[0..plen]);
                    _ = s.lifecycle.onDataRead(.client_to_target, buf_handle, plen) catch {
                        w.pool.release(buf_handle) catch {};
                        w.closeSession(slot, gen);
                        return;
                    };
                    hs.pending_len = 0;
                }
                w.enterRelay(slot, gen);
                if (plen > 0) {
                    const out = duplex_pump.pumpWrite(sys, s.target_fd, .client_to_target, &s.lifecycle, &w.pool);
                    w.applyPumpOutcome(slot, gen, .client_to_target, out);
                }
            },
        }
    }

    fn feedHandshakeBytes(
        self: *Socks5Server,
        w: *Worker,
        slot: u32,
        gen: u24,
        data: []const u8,
        now_ms: i64,
    ) void {
        var offset: usize = 0;
        while (offset < data.len) {
            const s = w.sessions.get(slot, gen) orelse return;
            if (s.phase != .handshake) return;

            const res = self.handshakes[slot].feed(data[offset..]);
            switch (res) {
                .need_more => return,
                .send_method_reply => |mr| {
                    offset += mr.consumed;
                    if (mr.method == .no_acceptable) {
                        self.flushReplyAndClose(w, slot, gen, &mr.reply, now_ms);
                        return;
                    }
                    self.after_reply[slot] = .handshake;
                    w.startReplyFlushWithHandler(slot, gen, &mr.reply, now_ms, self);
                    const s_after = w.sessions.get(slot, gen) orelse return;
                    if (s_after.phase == .flushing_reply) {
                        _ = self.storePending(w, slot, gen, data[offset..]);
                        return;
                    }
                },
                .request_done => |rd| {
                    offset += rd.consumed;
                    self.handleRequest(w, slot, gen, rd.request, data[offset..], now_ms);
                    return;
                },
                .err => |e| {
                    if (e.reply_code) |rc| {
                        self.sendErrorReplyAndClose(w, slot, gen, rc, now_ms);
                    } else {
                        w.closeSession(slot, gen);
                    }
                    return;
                },
            }
        }
    }

    fn handleRequest(
        self: *Socks5Server,
        w: *Worker,
        slot: u32,
        gen: u24,
        req: socks5_proto.Socks5Request,
        leftover: []const u8,
        now_ms: i64,
    ) void {
        if (req.command != .connect) {
            self.sendErrorReplyAndClose(w, slot, gen, .command_not_supported, now_ms);
            return;
        }

        if (self.router.route(req.endpoint.toEndpoint()) == .block) {
            self.sendErrorReplyAndClose(w, slot, gen, .connection_not_allowed, now_ms);
            return;
        }

        const target_info = l4_tcp.endpointToSockAddr(req.endpoint.toEndpoint()) orelse {
            self.sendErrorReplyAndClose(w, slot, gen, .host_unreachable, now_ms);
            return;
        };

        if (!self.storePending(w, slot, gen, leftover)) return;

        const target_fd = sys.createNonBlockingTcpSocket(target_info.family) catch {
            self.sendErrorReplyAndClose(w, slot, gen, .general_failure, now_ms);
            return;
        };
        sys.setTcpNoDelay(target_fd, true) catch {};

        const conn_res = sys.connectNonBlocking(target_fd, target_info.sa.asSockAddr(), target_info.sa.len) catch |err| {
            sys.closeSocket(target_fd);
            self.sendErrorReplyAndClose(w, slot, gen, mapConnectError(err), now_ms);
            return;
        };

        if (conn_res == .InProgress) {
            w.setInterest(slot, gen, .client, .{ .read = false, .write = false });
            w.attachTarget(slot, gen, target_fd, .{ .write = true }) catch {
                sys.closeSocket(target_fd);
                self.sendErrorReplyAndClose(w, slot, gen, .general_failure, now_ms);
                return;
            };
            const s = w.sessions.get(slot, gen) orelse return;
            s.phase = .connecting;
            w.armDeadline(slot, 0, now_ms + w.cfg.connect_timeout_ms);
        } else {
            w.attachTarget(slot, gen, target_fd, .{}) catch {
                sys.closeSocket(target_fd);
                self.sendErrorReplyAndClose(w, slot, gen, .general_failure, now_ms);
                return;
            };
            self.sendSuccessReply(w, slot, gen, target_fd, now_ms);
        }
    }

    fn storePending(self: *Socks5Server, w: *Worker, slot: u32, gen: u24, data: []const u8) bool {
        _ = self;
        if (data.len == 0) return true;
        const s = w.sessions.get(slot, gen) orelse return false;
        const hs = w.handshakes.get(s.handshake_slot, s.handshake_gen) orelse {
            w.closeSession(slot, gen);
            return false;
        };
        if (data.len > hs.pending_buf.len) {
            w.closeSession(slot, gen);
            return false;
        }
        @memcpy(hs.pending_buf[0..data.len], data);
        hs.pending_len = @intCast(data.len);
        return true;
    }

    fn sendSuccessReply(self: *Socks5Server, w: *Worker, slot: u32, gen: u24, target_fd: sys.Fd, now_ms: i64) void {
        var reply_buf: [32]u8 = undefined;
        const bnd_ep = boundEndpointFromFd(target_fd);
        const reply = socks5_proto.encodeReply(&reply_buf, .succeeded, bnd_ep) catch {
            w.closeSession(slot, gen);
            return;
        };
        self.after_reply[slot] = .relay;
        w.startReplyFlushWithHandler(slot, gen, reply, now_ms, self);
    }

    fn sendErrorReplyAndClose(
        self: *Socks5Server,
        w: *Worker,
        slot: u32,
        gen: u24,
        code: socks5_proto.ReplyCode,
        now_ms: i64,
    ) void {
        const reply = socks5_proto.encodeDefaultReply(code);
        self.flushReplyAndClose(w, slot, gen, &reply, now_ms);
    }

    fn flushReplyAndClose(
        self: *Socks5Server,
        w: *Worker,
        slot: u32,
        gen: u24,
        reply: []const u8,
        now_ms: i64,
    ) void {
        self.after_reply[slot] = .close;
        w.startReplyFlushWithHandler(slot, gen, reply, now_ms, self);
    }
};

fn boundEndpointFromFd(fd: sys.Fd) ?socks5_proto.TargetEndpoint {
    const sa = sys.getLocalAddr(fd) catch return null;
    const port = sa.getPort() orelse return null;
    if (sa.getIp4()) |ip4| return socks5_proto.TargetEndpoint.initIpv4(ip4, port);
    if (sa.getIp6()) |ip6| return socks5_proto.TargetEndpoint.initIpv6(ip6, port);
    return null;
}

fn mapConnectError(err: sys.PlatformError) socks5_proto.ReplyCode {
    return switch (err) {
        error.ConnectionRefused => .connection_refused,
        error.NetworkUnreachable => .network_unreachable,
        error.HostUnreachable => .host_unreachable,
        error.TimedOut => .ttl_expired,
        else => .general_failure,
    };
}
