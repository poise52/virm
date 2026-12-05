const std = @import("std");
const sys = @import("../platform/sys.zig");
const address = @import("../core/address.zig");
const dns_resolver = @import("../dns/resolver.zig");
const socks5_proto = @import("../protocol/socks5.zig");
const router_mod = @import("../routing/router.zig");
const poller_mod = @import("../runtime/poller.zig");
const duplex_pump = @import("../runtime/duplex_pump.zig");
const datagram_pump = @import("../runtime/datagram_pump.zig");
const worker_mod = @import("../runtime/worker.zig");
const l4_tcp = @import("l4_tcp.zig");

pub const Worker = worker_mod.Worker;
pub const WorkerConfig = worker_mod.WorkerConfig;

pub const Socks5Options = struct {
    udp_enabled: bool = false,
    dns_config: ?dns_resolver.Config = null,
    direct_opts: l4_tcp.DirectOptions = .{},
    prefer_ipv6: bool = false,
    udp_idle_timeout_ms: i64 = datagram_pump.DEFAULT_IDLE_TIMEOUT_MS,
};

const AfterReply = enum(u2) {
    close,
    handshake,
    relay,
    udp_control,
};

const UdpAssocRef = struct {
    gen: u24,
    assoc_slot: u32,
    assoc_gen: u24,
};

const PendingDns = struct {
    gen: u24,
    port: u16,
    domain: address.DomainName,
    tried_fallback: bool = false,
};

pub const Socks5Server = struct {
    allocator: std.mem.Allocator,
    worker: Worker,
    router: router_mod.Router,
    opts: Socks5Options,
    handshakes: []socks5_proto.Socks5Handshake,
    after_reply: []AfterReply,
    peer_addrs: []sys.SockAddr,
    udp_pump: ?datagram_pump.DatagramPump,
    udp_assocs: []?UdpAssocRef,
    active_udp_count: u32 = 0,
    dns: ?dns_resolver.DnsResolver,
    pending_dns: []?PendingDns,

    pub fn init(
        allocator: std.mem.Allocator,
        listener_fd: sys.Fd,
        router: router_mod.Router,
        cfg: WorkerConfig,
    ) !Socks5Server {
        return initWithOptions(allocator, listener_fd, router, cfg, .{});
    }

    pub fn initWithOptions(
        allocator: std.mem.Allocator,
        listener_fd: sys.Fd,
        router: router_mod.Router,
        cfg: WorkerConfig,
        opts: Socks5Options,
    ) !Socks5Server {
        var worker = try Worker.init(allocator, listener_fd, cfg);
        errdefer worker.deinit(allocator);

        const cap: usize = cfg.budgets.tcp_sessions;
        const handshakes = try allocator.alloc(socks5_proto.Socks5Handshake, cap);
        errdefer allocator.free(handshakes);

        const after_reply = try allocator.alloc(AfterReply, cap);
        errdefer allocator.free(after_reply);
        @memset(after_reply, .close);

        const peer_addrs = try allocator.alloc(sys.SockAddr, cap);
        errdefer allocator.free(peer_addrs);
        @memset(peer_addrs, .{});

        var udp_pump: ?datagram_pump.DatagramPump = null;
        var udp_assocs: []?UdpAssocRef = &.{};
        if (opts.udp_enabled) {
            udp_pump = try datagram_pump.DatagramPump.initFromBudgets(allocator, cfg.budgets, opts.udp_idle_timeout_ms);
            errdefer if (udp_pump) |*p| p.deinit(allocator, &worker.poller);

            udp_assocs = try allocator.alloc(?UdpAssocRef, cap);
            @memset(udp_assocs, null);
        }
        errdefer if (udp_assocs.len > 0) allocator.free(udp_assocs);

        var dns: ?dns_resolver.DnsResolver = null;
        var pending_dns: []?PendingDns = &.{};
        if (opts.dns_config) |dns_cfg| {
            dns = try dns_resolver.DnsResolver.init(allocator, &worker.poller, dns_cfg);
            errdefer if (dns) |*d| d.deinit(&worker.poller, allocator);

            pending_dns = try allocator.alloc(?PendingDns, cap);
            @memset(pending_dns, null);
        }

        return .{
            .allocator = allocator,
            .worker = worker,
            .router = router,
            .opts = opts,
            .handshakes = handshakes,
            .after_reply = after_reply,
            .peer_addrs = peer_addrs,
            .udp_pump = udp_pump,
            .udp_assocs = udp_assocs,
            .dns = dns,
            .pending_dns = pending_dns,
        };
    }

    pub fn deinit(self: *Socks5Server) void {
        if (self.udp_pump) |*pump| {
            pump.deinit(self.allocator, &self.worker.poller);
            self.allocator.free(self.udp_assocs);
        }
        if (self.dns) |*resolver| {
            resolver.deinit(&self.worker.poller, self.allocator);
            self.allocator.free(self.pending_dns);
        }
        self.allocator.free(self.peer_addrs);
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

    pub fn nextAuxDeadlineMs(self: *const Socks5Server) ?i64 {
        var earliest: ?i64 = null;
        if (self.udp_pump) |*pump| {
            earliest = pump.nextDeadlineMs();
        }
        if (self.dns) |*resolver| {
            if (resolver.nextDeadlineMs()) |dl| {
                earliest = if (earliest) |e| @min(e, dl) else dl;
            }
        }
        return earliest;
    }

    pub fn onAuxEvent(
        self: *Socks5Server,
        w: *Worker,
        ev: poller_mod.ReadyEvent,
        now_ms: i64,
    ) void {
        if (dns_resolver.isDnsToken(ev.token)) {
            if (self.dns) |*resolver| {
                var results: [16]dns_resolver.DnsResult = undefined;
                const n = resolver.handleEvent(ev, &results) catch return;
                if (n > 0) self.processDnsResults(w, results[0..n], now_ms);
            }
            return;
        }
        if (self.udp_pump) |*pump| {
            pump.handleEvent(ev, &w.poller, &w.pool, &self.router, now_ms);
        }
    }

    pub fn onTick(self: *Socks5Server, w: *Worker, now_ms: i64) void {
        if (self.dns) |*resolver| {
            var results: [16]dns_resolver.DnsResult = undefined;
            const n = resolver.expireTimeouts(now_ms, &results);
            if (n > 0) self.processDnsResults(w, results[0..n], now_ms);
        }
        if (self.udp_pump) |*pump| {
            _ = pump.expireTimeouts(&w.poller, now_ms);
            if (self.active_udp_count > 0) {
                for (self.udp_assocs, 0..) |*slot_ref, idx| {
                    const ref = slot_ref.* orelse continue;
                    const slot: u32 = @intCast(idx);
                    if (w.sessions.get(slot, ref.gen) == null) {
                        pump.onTcpClose(&w.poller, ref.assoc_slot, ref.assoc_gen, .tcp_eof);
                        slot_ref.* = null;
                        self.active_udp_count -= 1;
                    } else if (pump.getSlot(ref.assoc_slot, ref.assoc_gen) == null) {
                        slot_ref.* = null;
                        self.active_udp_count -= 1;
                        w.closeSession(slot, ref.gen);
                    }
                }
            }
        }
    }

    pub fn onAccept(
        self: *Socks5Server,
        w: *Worker,
        client_fd: sys.Fd,
        peer_addr: sys.SockAddr,
        now_ms: i64,
    ) void {
        sys.setTcpNoDelay(client_fd, true) catch {};
        const handle = w.acceptSession(client_fd, sys.invalid_fd, .handshake, now_ms) catch {
            sys.closeSocket(client_fd);
            return;
        };
        self.handshakes[handle.slot] = socks5_proto.Socks5Handshake.init();
        self.after_reply[handle.slot] = .close;
        self.peer_addrs[handle.slot] = peer_addr;
        if (self.udp_assocs.len > 0) self.udp_assocs[handle.slot] = null;
        if (self.pending_dns.len > 0) self.pending_dns[handle.slot] = null;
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
        if (self.udp_assocs.len > 0 and self.udp_assocs[slot] != null) {
            if (ev.readable) {
                var buf: [256]u8 = undefined;
                const read_res = sys.readSocket(s.client_fd, &buf) catch {
                    self.closeUdpAssocAndSession(w, slot, gen, .tcp_reset);
                    return;
                };
                switch (read_res) {
                    .Ok => |n| if (n == 0) self.closeUdpAssocAndSession(w, slot, gen, .tcp_eof),
                    .Eof => self.closeUdpAssocAndSession(w, slot, gen, .tcp_eof),
                    .Reset => self.closeUdpAssocAndSession(w, slot, gen, .tcp_reset),
                    .WouldBlock => if (ev.eof) self.closeUdpAssocAndSession(w, slot, gen, .tcp_eof),
                }
            } else if (ev.eof) {
                self.closeUdpAssocAndSession(w, slot, gen, .tcp_eof);
            }
            return;
        }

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
            .udp_control => {
                const s = w.sessions.get(slot, gen) orelse return;
                w.cancelDeadline(slot, 0);
                if (s.handshake_gen != 0) {
                    w.handshakes.release(s.handshake_slot, s.handshake_gen) catch {};
                    s.handshake_gen = 0;
                }
                s.phase = .handshake;
                w.setInterest(slot, gen, .client, .{ .read = true, .write = false });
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
        if (req.command == .udp_associate) {
            self.handleUdpAssociate(w, slot, gen, req, now_ms);
            return;
        }
        if (req.command != .connect) {
            self.sendErrorReplyAndClose(w, slot, gen, .command_not_supported, now_ms);
            return;
        }

        const ep = req.endpoint.toEndpoint();
        if (self.router.route(ep) == .block) {
            self.sendErrorReplyAndClose(w, slot, gen, .connection_not_allowed, now_ms);
            return;
        }

        if (!self.storePending(w, slot, gen, leftover)) return;

        switch (ep.addr) {
            .ipv4, .ipv6 => self.connectToEndpoint(w, slot, gen, ep, now_ms),
            .domain => |dom| {
                const resolver = if (self.dns) |*r| r else {
                    self.sendErrorReplyAndClose(w, slot, gen, .host_unreachable, now_ms);
                    return;
                };
                const qtype: dns_resolver.RecordType = if (self.opts.prefer_ipv6) .aaaa else .a;
                const user_data = (@as(u64, gen) << 32) | @as(u64, slot);
                self.pending_dns[slot] = .{
                    .gen = gen,
                    .port = ep.port,
                    .domain = dom,
                    .tried_fallback = false,
                };
                _ = resolver.resolveUser(dom.slice(), qtype, now_ms, user_data) catch {
                    self.pending_dns[slot] = null;
                    self.sendErrorReplyAndClose(w, slot, gen, .host_unreachable, now_ms);
                    return;
                };
                w.setInterest(slot, gen, .client, .{ .read = false, .write = false });
                w.armDeadline(slot, 0, now_ms + w.cfg.connect_timeout_ms);
            },
        }
    }

    fn connectToEndpoint(
        self: *Socks5Server,
        w: *Worker,
        slot: u32,
        gen: u24,
        ep: address.Endpoint,
        now_ms: i64,
    ) void {
        const target_info = l4_tcp.endpointToSockAddr(ep) orelse {
            self.sendErrorReplyAndClose(w, slot, gen, .host_unreachable, now_ms);
            return;
        };

        const target_fd = sys.createNonBlockingTcpSocket(target_info.family) catch {
            self.sendErrorReplyAndClose(w, slot, gen, .general_failure, now_ms);
            return;
        };
        l4_tcp.applyDirectOptions(target_fd, self.opts.direct_opts) catch {
            sys.closeSocket(target_fd);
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

    fn handleUdpAssociate(
        self: *Socks5Server,
        w: *Worker,
        slot: u32,
        gen: u24,
        req: socks5_proto.Socks5Request,
        now_ms: i64,
    ) void {
        const pump = if (self.udp_pump) |*p| p else {
            self.sendErrorReplyAndClose(w, slot, gen, .command_not_supported, now_ms);
            return;
        };
        const s = w.sessions.get(slot, gen) orelse return;
        const tcp_peer_ip = self.peer_addrs[slot].getIp4() orelse {
            self.sendErrorReplyAndClose(w, slot, gen, .address_type_not_supported, now_ms);
            return;
        };
        const local_sa = sys.getLocalAddr(s.client_fd) catch sys.SockAddr.fromIp4(.{ 0, 0, 0, 0 }, 0);
        const bind_ip = local_sa.getIp4() orelse .{ 0, 0, 0, 0 };
        const outbound_family: sys.AddressFamily = if (self.opts.prefer_ipv6) .ipv6 else .ipv4;

        const assoc = pump.createSocks5Association(
            &w.poller,
            tcp_peer_ip,
            req.endpoint.toEndpoint(),
            bind_ip,
            outbound_family,
            now_ms,
            null,
        ) catch |err| {
            const code: socks5_proto.ReplyCode = switch (err) {
                error.ClientIpMismatch => .connection_not_allowed,
                error.UnsupportedAddressType => .address_type_not_supported,
                else => .general_failure,
            };
            self.sendErrorReplyAndClose(w, slot, gen, code, now_ms);
            return;
        };

        self.udp_assocs[slot] = .{ .gen = gen, .assoc_slot = assoc.slot, .assoc_gen = assoc.gen };
        self.active_udp_count += 1;

        var reply_buf: [32]u8 = undefined;
        const bnd_ep = socks5_proto.TargetEndpoint.initIpv4(bind_ip, assoc.relay_port);
        const reply = socks5_proto.encodeReply(&reply_buf, .succeeded, bnd_ep) catch {
            self.closeUdpAssocAndSession(w, slot, gen, .cancelled);
            return;
        };
        self.after_reply[slot] = .udp_control;
        w.startReplyFlushWithHandler(slot, gen, reply, now_ms, self);
    }

    fn closeUdpAssocAndSession(
        self: *Socks5Server,
        w: *Worker,
        slot: u32,
        gen: u24,
        reason: datagram_pump.CloseReason,
    ) void {
        if (self.udp_pump) |*pump| {
            if (self.udp_assocs[slot]) |ref| {
                pump.onTcpClose(&w.poller, ref.assoc_slot, ref.assoc_gen, reason);
                self.udp_assocs[slot] = null;
                self.active_udp_count -= 1;
            }
        }
        w.closeSession(slot, gen);
    }

    fn processDnsResults(
        self: *Socks5Server,
        w: *Worker,
        results: []const dns_resolver.DnsResult,
        now_ms: i64,
    ) void {
        for (results) |res| {
            const slot: u32 = @truncate(res.user_data);
            const gen: u24 = @truncate(res.user_data >> 32);
            if (w.sessions.get(slot, gen) == null) {
                if (slot < self.pending_dns.len) self.pending_dns[slot] = null;
                continue;
            }
            const pending = self.pending_dns[slot] orelse continue;
            if (pending.gen != gen) continue;

            if (res.status == .resolved and res.addr_count > 0) {
                const ep: address.Endpoint = switch (res.addrs[0]) {
                    .ipv4 => |ip| .{ .addr = .{ .ipv4 = ip }, .port = pending.port },
                    .ipv6 => |ip| .{ .addr = .{ .ipv6 = ip }, .port = pending.port },
                };
                self.pending_dns[slot] = null;
                self.connectToEndpoint(w, slot, gen, ep, now_ms);
            } else if (res.status == .resolved and res.addr_count == 0 and !pending.tried_fallback) {
                self.pending_dns[slot].?.tried_fallback = true;
                const next_qtype: dns_resolver.RecordType = if (res.qtype == .a) .aaaa else .a;
                if (self.dns) |*resolver| {
                    _ = resolver.resolveUser(pending.domain.slice(), next_qtype, now_ms, res.user_data) catch {
                        self.pending_dns[slot] = null;
                        self.sendErrorReplyAndClose(w, slot, gen, .host_unreachable, now_ms);
                    };
                }
            } else {
                self.pending_dns[slot] = null;
                const code: socks5_proto.ReplyCode = if (res.status == .timed_out) .ttl_expired else .host_unreachable;
                self.sendErrorReplyAndClose(w, slot, gen, code, now_ms);
            }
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
