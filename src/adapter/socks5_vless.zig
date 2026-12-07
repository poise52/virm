const std = @import("std");
const sys = @import("../platform/sys.zig");
const address = @import("../core/address.zig");
const dns_resolver = @import("../dns/resolver.zig");
const socks5_proto = @import("../protocol/socks5.zig");
const poller_mod = @import("../runtime/poller.zig");
const session_table = @import("../runtime/session_table.zig");
const tcp_lifecycle = @import("../runtime/tcp_lifecycle.zig");
const duplex_pump = @import("../runtime/duplex_pump.zig");
const worker_mod = @import("../runtime/worker.zig");
const security = @import("../security/layer.zig");
const security_pool = @import("../security/pool.zig");
const vless_adapter = @import("vless.zig");

pub const Worker = worker_mod.Worker;
pub const WorkerConfig = worker_mod.WorkerConfig;
pub const SecurityPool = security.SecurityPool;
pub const VlessOutboundConn = vless_adapter.VlessOutboundConn;
pub const VlessOutboundOptions = vless_adapter.VlessOutboundOptions;

pub const DEFAULT_DNS_CACHE_TTL_MS: i64 = 30_000;

pub const Socks5VlessOptions = struct {
    vless: VlessOutboundOptions,
    dns_config: ?dns_resolver.Config = null,
    dns_cache_ttl_ms: i64 = DEFAULT_DNS_CACHE_TTL_MS,
};

const SessionPhase = enum(u3) {
    none,
    socks5_handshake,
    dns_resolving,
    vless_connecting,
    reply_flushing,
    relay,
    closing,
};

const PendingDns = struct {
    gen: u24,
    target_ep: address.Endpoint,
    tried_fallback: bool = false,
};

/// Local SOCKS5 inbound -> VLESS outbound proxy server.
/// Accepts SOCKS5 CONNECT (IPv4, IPv6, and Domain ATYP 0x03 without local target DNS),
/// resolves domain `server_addr` asynchronously via bootstrap DNS with brief caching,
/// and replies SOCKS5 0x00 once the VLESS outbound handshake + request header are sent.
pub const Socks5VlessServer = struct {
    allocator: std.mem.Allocator,
    worker: Worker,
    opts: Socks5VlessOptions,
    sec_pool: ?SecurityPool,
    outbound_hs_pool: vless_adapter.OutboundHandshakePool,
    phases: []SessionPhase,
    gens: []u24,
    s5_handshakes: session_table.SessionTable(socks5_proto.Socks5Handshake),
    s5_hs_slot: []u32,
    s5_hs_gen: []u24,
    targets: []address.Endpoint,
    conns: []VlessOutboundConn,
    reply_buf: [][32]u8,
    reply_len: []u8,
    reply_off: []u8,
    reply_close: []bool,
    dns: ?dns_resolver.DnsResolver,
    pending_dns: []?PendingDns,
    cached_server_ip: ?address.Address = null,
    cached_server_ip_expiry_ms: i64 = 0,

    pub fn init(
        allocator: std.mem.Allocator,
        listener_fd: sys.Fd,
        cfg: WorkerConfig,
        opts: Socks5VlessOptions,
    ) !Socks5VlessServer {
        if (opts.vless.tls.enabled and !opts.vless.reality.enabled and !security_pool.tls_enabled) {
            return security.SecurityError.TlsDisabled;
        }

        var worker = try Worker.init(allocator, listener_fd, cfg);
        errdefer worker.deinit(allocator);

        var sec_pool: ?SecurityPool = null;
        if (opts.vless.tls.enabled or opts.vless.reality.enabled) {
            const sec_mode: security_pool.PoolMode = if (opts.vless.reality.enabled) .reality_only else .tls_only;
            sec_pool = try SecurityPool.initFromBudgetsWithMode(allocator, cfg.budgets, sec_mode);
        }
        errdefer if (sec_pool) |*p| p.deinit();

        var outbound_hs_pool = try vless_adapter.OutboundHandshakePool.init(allocator, cfg.budgets.handshakes);
        errdefer outbound_hs_pool.deinit(allocator);

        const cap: usize = cfg.budgets.tcp_sessions;

        const phases = try allocator.alloc(SessionPhase, cap);
        errdefer allocator.free(phases);
        @memset(phases, .none);

        const gens = try allocator.alloc(u24, cap);
        errdefer allocator.free(gens);
        @memset(gens, 0);

        var s5_handshakes = try session_table.SessionTable(socks5_proto.Socks5Handshake).init(allocator, cfg.budgets.handshakes);
        errdefer s5_handshakes.deinit(allocator);

        const s5_hs_slot = try allocator.alloc(u32, cap);
        errdefer allocator.free(s5_hs_slot);
        @memset(s5_hs_slot, 0);

        const s5_hs_gen = try allocator.alloc(u24, cap);
        errdefer allocator.free(s5_hs_gen);
        @memset(s5_hs_gen, 0);

        const targets = try allocator.alloc(address.Endpoint, cap);
        errdefer allocator.free(targets);

        const conns = try allocator.alloc(VlessOutboundConn, cap);
        errdefer allocator.free(conns);
        @memset(conns, .{});

        const reply_buf = try allocator.alloc([32]u8, cap);
        errdefer allocator.free(reply_buf);

        const reply_len = try allocator.alloc(u8, cap);
        errdefer allocator.free(reply_len);
        @memset(reply_len, 0);

        const reply_off = try allocator.alloc(u8, cap);
        errdefer allocator.free(reply_off);
        @memset(reply_off, 0);

        const reply_close = try allocator.alloc(bool, cap);
        errdefer allocator.free(reply_close);
        @memset(reply_close, false);

        var dns: ?dns_resolver.DnsResolver = null;
        var pending_dns: []?PendingDns = &.{};
        if (opts.vless.server_addr.addr == .domain or opts.dns_config != null) {
            const dns_cfg = opts.dns_config orelse discoverBootstrapDns();
            dns = try dns_resolver.DnsResolver.init(allocator, &worker.poller, dns_cfg);
            errdefer if (dns) |*d| d.deinit(&worker.poller, allocator);

            pending_dns = try allocator.alloc(?PendingDns, cap);
            @memset(pending_dns, null);
        }

        return .{
            .allocator = allocator,
            .worker = worker,
            .opts = opts,
            .sec_pool = sec_pool,
            .outbound_hs_pool = outbound_hs_pool,
            .phases = phases,
            .gens = gens,
            .s5_handshakes = s5_handshakes,
            .s5_hs_slot = s5_hs_slot,
            .s5_hs_gen = s5_hs_gen,
            .targets = targets,
            .conns = conns,
            .reply_buf = reply_buf,
            .reply_len = reply_len,
            .reply_off = reply_off,
            .reply_close = reply_close,
            .dns = dns,
            .pending_dns = pending_dns,
        };
    }

    pub fn deinit(self: *Socks5VlessServer) void {
        const pool_ptr: ?*SecurityPool = if (self.sec_pool) |*p| p else null;
        for (self.phases, 0..) |ph, idx| {
            if (ph != .none) {
                const slot: u32 = @intCast(idx);
                self.releaseS5Handshake(slot);
                self.conns[slot].deinit(pool_ptr, &self.worker.poller);
                self.phases[slot] = .none;
            }
        }
        if (self.dns) |*resolver| {
            resolver.deinit(&self.worker.poller, self.allocator);
            self.allocator.free(self.pending_dns);
        }
        self.allocator.free(self.reply_close);
        self.allocator.free(self.reply_off);
        self.allocator.free(self.reply_len);
        self.allocator.free(self.reply_buf);
        self.allocator.free(self.conns);
        self.allocator.free(self.targets);
        self.allocator.free(self.s5_hs_gen);
        self.allocator.free(self.s5_hs_slot);
        self.s5_handshakes.deinit(self.allocator);
        self.allocator.free(self.gens);
        self.allocator.free(self.phases);
        self.outbound_hs_pool.deinit(self.allocator);
        if (self.sec_pool) |*p| p.deinit();
        self.worker.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn step(self: *Socks5VlessServer, max_wait_ms: ?i64) !usize {
        return self.worker.stepWithHandler(max_wait_ms, self);
    }

    pub fn activeSessions(self: *const Socks5VlessServer) u32 {
        return self.worker.sessions.activeCount();
    }

    pub fn nextAuxDeadlineMs(self: *const Socks5VlessServer) ?i64 {
        if (self.dns) |*resolver| {
            return resolver.nextDeadlineMs();
        }
        return null;
    }

    pub fn onTick(self: *Socks5VlessServer, w: *Worker, now_ms: i64) void {
        if (self.dns) |*resolver| {
            var results: [16]dns_resolver.DnsResult = undefined;
            const n = resolver.expireTimeouts(now_ms, &results);
            if (n > 0) self.processDnsResults(w, results[0..n], now_ms);
        }
        const pool_ptr: ?*SecurityPool = if (self.sec_pool) |*p| p else null;
        for (self.phases, 0..) |ph, idx| {
            if (ph == .none) continue;
            const slot: u32 = @intCast(idx);
            if (w.sessions.get(slot, self.gens[slot]) == null) {
                self.releaseS5Handshake(slot);
                self.conns[slot].deinit(pool_ptr, &w.poller);
                self.phases[slot] = .none;
                if (self.pending_dns.len > 0) self.pending_dns[slot] = null;
            }
        }
    }

    fn releaseS5Handshake(self: *Socks5VlessServer, slot: u32) void {
        if (self.s5_hs_gen[slot] != 0) {
            self.s5_handshakes.release(self.s5_hs_slot[slot], self.s5_hs_gen[slot]) catch {};
            self.s5_hs_gen[slot] = 0;
        }
    }

    pub fn onAccept(self: *Socks5VlessServer, w: *Worker, client_fd: sys.Fd, _: sys.SockAddr, now_ms: i64) void {
        sys.setTcpNoDelay(client_fd, true) catch {};
        const handle = w.acceptSession(client_fd, sys.invalid_fd, .handshake, now_ms) catch {
            sys.closeSocket(client_fd);
            return;
        };
        const slot = handle.slot;
        const s5_h = self.s5_handshakes.allocate(socks5_proto.Socks5Handshake.init()) catch {
            w.closeSession(slot, handle.gen);
            return;
        };
        self.gens[slot] = handle.gen;
        self.phases[slot] = .socks5_handshake;
        self.s5_hs_slot[slot] = s5_h.slot;
        self.s5_hs_gen[slot] = s5_h.gen;
        self.conns[slot] = .{};
        self.reply_len[slot] = 0;
        self.reply_off[slot] = 0;
        self.reply_close[slot] = false;
        if (self.pending_dns.len > 0) self.pending_dns[slot] = null;
    }

    pub fn onHandshakeEvent(self: *Socks5VlessServer, w: *Worker, slot: u32, gen: u24, ev: poller_mod.ReadyEvent, now_ms: i64) void {
        if (w.sessions.get(slot, gen) == null) return;
        switch (self.phases[slot]) {
            .socks5_handshake => self.driveSocks5Handshake(w, slot, gen, ev, now_ms),
            .reply_flushing => {
                if (ev.writable) self.flushSocks5Reply(w, slot, gen, now_ms);
            },
            .relay => self.handleRelayClientEvent(w, slot, gen, ev, now_ms),
            else => {
                if (ev.err) self.abortSession(w, slot, gen);
            },
        }
    }

    pub fn onAuxEvent(self: *Socks5VlessServer, w: *Worker, ev: poller_mod.ReadyEvent, now_ms: i64) void {
        if (dns_resolver.isDnsToken(ev.token)) {
            if (self.dns) |*resolver| {
                var results: [16]dns_resolver.DnsResult = undefined;
                const n = resolver.handleEvent(ev, &results) catch return;
                if (n > 0) self.processDnsResults(w, results[0..n], now_ms);
            }
            return;
        }

        const slot = ev.token.slot;
        const gen = ev.token.gen;
        if (slot >= self.conns.len) return;
        if (self.gens[slot] != gen) return;
        if (w.sessions.get(slot, gen) == null) return;
        if (ev.err) {
            if (self.phases[slot] == .vless_connecting) {
                self.sendErrorReplyAndClose(w, slot, gen, .connection_refused);
            } else {
                self.abortSession(w, slot, gen);
            }
            return;
        }

        const conn = &self.conns[slot];
        const pool_ptr: ?*SecurityPool = if (self.sec_pool) |*p| p else null;
        const token: poller_mod.EventToken = .{ .kind = .udp_assoc, .role = .target, .gen = gen, .slot = slot };

        if (self.phases[slot] == .vless_connecting) {
            const st = conn.stepHandshakeOrSetup(pool_ptr, &w.poller, token, self.resolvedVlessOpts(null), now_ms) catch {
                self.sendErrorReplyAndClose(w, slot, gen, .connection_refused);
                return;
            };
            if (st == .ready) {
                self.onVlessReady(w, slot, gen, now_ms);
            } else if (st == .closed) {
                self.sendErrorReplyAndClose(w, slot, gen, .connection_refused);
            }
            return;
        }

        if (self.phases[slot] == .closing) {
            const done = conn.stepClose(pool_ptr, &w.poller, token, now_ms) catch true;
            if (done) {
                self.phases[slot] = .none;
                w.closeSession(slot, gen);
            }
            return;
        }

        if (self.phases[slot] != .relay) return;

        if (ev.readable or ev.eof) {
            switch (conn.pumpRelayRead(w, slot, gen, pool_ptr, token, now_ms)) {
                .ok => {},
                .close => {
                    self.beginClose(w, slot, gen, now_ms);
                    return;
                },
                .abort => {
                    self.abortSession(w, slot, gen);
                    return;
                },
            }
        }
        if (w.sessions.get(slot, gen) != null and ev.writable and conn.state == .ready) {
            self.flushClientToOutbound(w, slot, gen, pool_ptr, now_ms);
        }
    }

    fn driveSocks5Handshake(self: *Socks5VlessServer, w: *Worker, slot: u32, gen: u24, ev: poller_mod.ReadyEvent, now_ms: i64) void {
        const s = w.sessions.get(slot, gen) orelse return;
        if (!ev.readable) {
            if (ev.eof) self.abortSession(w, slot, gen);
            return;
        }
        var buf: [1024]u8 = undefined;
        const read_res = sys.readSocket(s.client_fd, &buf) catch {
            self.abortSession(w, slot, gen);
            return;
        };
        const n: usize = switch (read_res) {
            .Ok => |len| blk: {
                if (len == 0) {
                    self.abortSession(w, slot, gen);
                    return;
                }
                break :blk len;
            },
            .Eof, .Reset => {
                self.abortSession(w, slot, gen);
                return;
            },
            .WouldBlock => {
                if (ev.eof) self.abortSession(w, slot, gen);
                return;
            },
        };

        const s5_hs = self.s5_handshakes.get(self.s5_hs_slot[slot], self.s5_hs_gen[slot]) orelse {
            self.abortSession(w, slot, gen);
            return;
        };
        var off: usize = 0;
        while (off < n) {
            switch (s5_hs.feed(buf[off..n])) {
                .need_more => return,
                .send_method_reply => |mr| {
                    off += mr.consumed;
                    const wr = sys.writeSocket(s.client_fd, &mr.reply) catch {
                        self.abortSession(w, slot, gen);
                        return;
                    };
                    switch (wr) {
                        .Ok => |wn| if (wn < mr.reply.len) {
                            self.abortSession(w, slot, gen);
                            return;
                        },
                        else => {
                            self.abortSession(w, slot, gen);
                            return;
                        },
                    }
                    if (mr.method == .no_acceptable) {
                        self.abortSession(w, slot, gen);
                        return;
                    }
                },
                .request_done => |rd| {
                    off += rd.consumed;
                    if (rd.request.command != .connect) {
                        self.sendErrorReplyAndClose(w, slot, gen, .command_not_supported);
                        return;
                    }
                    if (off < n) {
                        if (w.handshakes.get(s.handshake_slot, s.handshake_gen)) |hs| {
                            const rem = @min(n - off, hs.pending_buf.len);
                            @memcpy(hs.pending_buf[0..rem], buf[off .. off + rem]);
                            hs.pending_len = @intCast(rem);
                        }
                    }
                    self.targets[slot] = rd.request.endpoint.toEndpoint();
                    self.releaseS5Handshake(slot);
                    w.setInterest(slot, gen, .client, .{ .read = false, .write = false });
                    self.beginOutboundConnect(w, slot, gen, now_ms);
                    return;
                },
                .err => |e| {
                    self.sendErrorReplyAndClose(w, slot, gen, e.reply_code orelse .general_failure);
                    return;
                },
            }
        }
    }

    fn beginOutboundConnect(self: *Socks5VlessServer, w: *Worker, slot: u32, gen: u24, now_ms: i64) void {
        switch (self.opts.vless.server_addr.addr) {
            .ipv4, .ipv6 => {
                self.startVlessConnect(w, slot, gen, null, now_ms);
            },
            .domain => |dom| {
                if (self.cached_server_ip) |cached| {
                    if (now_ms < self.cached_server_ip_expiry_ms) {
                        self.startVlessConnect(w, slot, gen, cached, now_ms);
                        return;
                    }
                }
                const resolver = if (self.dns) |*r| r else {
                    self.sendErrorReplyAndClose(w, slot, gen, .host_unreachable);
                    return;
                };
                self.phases[slot] = .dns_resolving;
                self.pending_dns[slot] = .{
                    .gen = gen,
                    .target_ep = self.targets[slot],
                    .tried_fallback = false,
                };
                const qtype: dns_resolver.RecordType = if (self.opts.vless.prefer_ipv6) .aaaa else .a;
                const user_data = (@as(u64, gen) << 32) | @as(u64, slot);
                _ = resolver.resolveBootstrap(dom.slice(), qtype, now_ms, user_data) catch {
                    self.pending_dns[slot] = null;
                    self.sendErrorReplyAndClose(w, slot, gen, .host_unreachable);
                };
            },
        }
    }

    fn processDnsResults(self: *Socks5VlessServer, w: *Worker, results: []const dns_resolver.DnsResult, now_ms: i64) void {
        for (results) |res| {
            const slot: u32 = @truncate(res.user_data);
            const gen: u24 = @truncate(res.user_data >> 32);
            if (slot >= self.pending_dns.len) continue;
            const pd = self.pending_dns[slot] orelse continue;
            if (pd.gen != gen or self.phases[slot] != .dns_resolving) {
                self.pending_dns[slot] = null;
                continue;
            }
            if (w.sessions.get(slot, pd.gen) == null) {
                self.pending_dns[slot] = null;
                continue;
            }
            if (res.status == .resolved and res.addr_count > 0) {
                const resolved: address.Address = switch (res.addrs[0]) {
                    .ipv4 => |ip| .{ .ipv4 = ip },
                    .ipv6 => |ip| .{ .ipv6 = ip },
                };
                self.cached_server_ip = resolved;
                self.cached_server_ip_expiry_ms = now_ms + self.opts.dns_cache_ttl_ms;
                self.pending_dns[slot] = null;
                self.startVlessConnect(w, slot, pd.gen, resolved, now_ms);
            } else if (!pd.tried_fallback) {
                self.pending_dns[slot].?.tried_fallback = true;
                const fallback_qtype: dns_resolver.RecordType = if (self.opts.vless.prefer_ipv6) .a else .aaaa;
                const dom = self.opts.vless.server_addr.addr.domain.slice();
                if (self.dns) |*resolver| {
                    const user_data = (@as(u64, pd.gen) << 32) | @as(u64, slot);
                    _ = resolver.resolveBootstrap(dom, fallback_qtype, now_ms, user_data) catch {
                        self.pending_dns[slot] = null;
                        self.sendErrorReplyAndClose(w, slot, pd.gen, .host_unreachable);
                    };
                } else {
                    self.pending_dns[slot] = null;
                    self.sendErrorReplyAndClose(w, slot, pd.gen, .host_unreachable);
                }
            } else {
                self.pending_dns[slot] = null;
                self.sendErrorReplyAndClose(w, slot, pd.gen, .host_unreachable);
            }
        }
    }

    fn resolvedVlessOpts(self: *const Socks5VlessServer, resolved_ip: ?address.Address) VlessOutboundOptions {
        var eff = self.opts.vless;
        if (resolved_ip) |ip| {
            if (eff.tls.enabled and eff.tls.sni == null and eff.server_addr.addr == .domain) {
                eff.tls.sni = eff.server_addr.addr.domain.slice();
            }
            if (eff.reality.enabled and eff.reality.server_name.len == 0 and eff.server_addr.addr == .domain) {
                eff.reality.server_name = eff.server_addr.addr.domain.slice();
            }
            if (eff.transport.host == null and eff.server_addr.addr == .domain) {
                eff.transport.host = eff.tls.sni orelse eff.server_addr.addr.domain.slice();
            }
            eff.server_addr = .{ .addr = ip, .port = self.opts.vless.server_addr.port };
        }
        return eff;
    }

    fn startVlessConnect(self: *Socks5VlessServer, w: *Worker, slot: u32, gen: u24, resolved_ip: ?address.Address, now_ms: i64) void {
        self.phases[slot] = .vless_connecting;
        const token: poller_mod.EventToken = .{ .kind = .udp_assoc, .role = .target, .gen = gen, .slot = slot };
        const pool_ptr: ?*SecurityPool = if (self.sec_pool) |*p| p else null;
        const eff_opts = self.resolvedVlessOpts(resolved_ip);
        self.conns[slot].startConnectWithPools(pool_ptr, &w.pool, &self.outbound_hs_pool, &w.poller, token, self.targets[slot], .tcp, eff_opts) catch {
            self.sendErrorReplyAndClose(w, slot, gen, .connection_refused);
            return;
        };
        if (self.conns[slot].state == .ready) {
            self.onVlessReady(w, slot, gen, now_ms);
        }
    }

    fn onVlessReady(self: *Socks5VlessServer, w: *Worker, slot: u32, gen: u24, now_ms: i64) void {
        const s = w.sessions.get(slot, gen) orelse return;
        w.cancelDeadline(slot, 0);
        const r = socks5_proto.encodeReply(&self.reply_buf[slot], .succeeded, null) catch {
            self.abortSession(w, slot, gen);
            return;
        };
        self.reply_len[slot] = @intCast(r.len);
        self.reply_off[slot] = 0;
        self.reply_close[slot] = false;
        self.phases[slot] = .reply_flushing;

        if (s.handshake_gen != 0) {
            if (w.handshakes.get(s.handshake_slot, s.handshake_gen)) |hs| {
                if (hs.pending_len > 0) {
                    if (w.pool.acquire()) |h| {
                        const plen = hs.pending_len;
                        @memcpy(w.pool.slice(h)[0..plen], hs.pending_buf[0..plen]);
                        _ = s.lifecycle.onDataRead(.client_to_target, h, plen) catch {
                            w.pool.release(h) catch {};
                        };
                    }
                }
            }
            w.handshakes.release(s.handshake_slot, s.handshake_gen) catch {};
            s.handshake_gen = 0;
        }
        self.flushSocks5Reply(w, slot, gen, now_ms);
    }

    fn sendErrorReplyAndClose(self: *Socks5VlessServer, w: *Worker, slot: u32, gen: u24, code: socks5_proto.ReplyCode) void {
        const r = socks5_proto.encodeReply(&self.reply_buf[slot], code, null) catch {
            self.abortSession(w, slot, gen);
            return;
        };
        self.reply_len[slot] = @intCast(r.len);
        self.reply_off[slot] = 0;
        self.reply_close[slot] = true;
        self.phases[slot] = .reply_flushing;
        self.flushSocks5Reply(w, slot, gen, 0);
    }

    fn flushSocks5Reply(self: *Socks5VlessServer, w: *Worker, slot: u32, gen: u24, now_ms: i64) void {
        const s = w.sessions.get(slot, gen) orelse return;
        const rlen = self.reply_len[slot];
        while (self.reply_off[slot] < rlen) {
            const wr = sys.writeSocket(s.client_fd, self.reply_buf[slot][self.reply_off[slot]..rlen]) catch {
                self.abortSession(w, slot, gen);
                return;
            };
            switch (wr) {
                .Ok => |n| {
                    if (n == 0) {
                        self.abortSession(w, slot, gen);
                        return;
                    }
                    self.reply_off[slot] += @intCast(n);
                },
                .WouldBlock => {
                    w.setInterest(slot, gen, .client, .{ .read = false, .write = true });
                    return;
                },
                else => {
                    self.abortSession(w, slot, gen);
                    return;
                },
            }
        }
        if (self.reply_close[slot]) {
            self.abortSession(w, slot, gen);
            return;
        }
        self.phases[slot] = .relay;
        w.setInterest(slot, gen, .client, .{ .read = true, .write = false });
        const pool_ptr: ?*SecurityPool = if (self.sec_pool) |*p| p else null;
        self.flushClientToOutbound(w, slot, gen, pool_ptr, now_ms);
    }

    fn handleRelayClientEvent(self: *Socks5VlessServer, w: *Worker, slot: u32, gen: u24, ev: poller_mod.ReadyEvent, now_ms: i64) void {
        const s = w.sessions.get(slot, gen) orelse return;
        const pool_ptr: ?*SecurityPool = if (self.sec_pool) |*p| p else null;

        if (ev.readable or ev.eof) {
            if (s.lifecycle.canReadSource(.client_to_target)) {
                const h = w.pool.acquire() orelse {
                    w.setInterest(slot, gen, .client, .{ .read = false, .write = s.client_interest.write });
                    return;
                };
                const rr = sys.readSocket(s.client_fd, w.pool.slice(h)) catch {
                    w.pool.release(h) catch {};
                    self.abortSession(w, slot, gen);
                    return;
                };
                switch (rr) {
                    .Ok => |n| {
                        if (n == 0) {
                            w.pool.release(h) catch {};
                            const act = s.lifecycle.onSourceEof(.client_to_target, now_ms);
                            if (act.session_terminated) {
                                self.beginClose(w, slot, gen, now_ms);
                                return;
                            }
                            w.setInterest(slot, gen, .client, .{ .read = false, .write = s.client_interest.write });
                        } else {
                            _ = s.lifecycle.onDataRead(.client_to_target, h, n) catch {
                                w.pool.release(h) catch {};
                                self.abortSession(w, slot, gen);
                                return;
                            };
                            self.flushClientToOutbound(w, slot, gen, pool_ptr, now_ms);
                        }
                    },
                    .Eof => {
                        w.pool.release(h) catch {};
                        const act = s.lifecycle.onSourceEof(.client_to_target, now_ms);
                        if (act.session_terminated) {
                            self.beginClose(w, slot, gen, now_ms);
                            return;
                        }
                        w.setInterest(slot, gen, .client, .{ .read = false, .write = s.client_interest.write });
                    },
                    .WouldBlock => {
                        w.pool.release(h) catch {};
                        if (ev.eof) {
                            const act = s.lifecycle.onSourceEof(.client_to_target, now_ms);
                            if (act.session_terminated) {
                                self.beginClose(w, slot, gen, now_ms);
                                return;
                            }
                            w.setInterest(slot, gen, .client, .{ .read = false, .write = s.client_interest.write });
                        }
                    },
                    .Reset => {
                        w.pool.release(h) catch {};
                        self.abortSession(w, slot, gen);
                        return;
                    },
                }
            }
        }
        if (w.sessions.get(slot, gen) == null) return;
        if (ev.writable) {
            const out = duplex_pump.pumpWrite(sys, s.client_fd, .target_to_client, &s.lifecycle, &w.pool);
            if (out.aborted or out.terminated) {
                self.beginClose(w, slot, gen, now_ms);
                return;
            }
            if (out.want_dest_write) {
                w.setInterest(slot, gen, .client, .{ .read = s.client_interest.read, .write = true });
            } else if (out.unregister_dest_write) {
                w.setInterest(slot, gen, .client, .{ .read = s.client_interest.read, .write = false });
            }
        }
    }

    fn flushClientToOutbound(
        self: *Socks5VlessServer,
        w: *Worker,
        slot: u32,
        gen: u24,
        pool_ptr: ?*SecurityPool,
        now_ms: i64,
    ) void {
        const token: poller_mod.EventToken = .{ .kind = .udp_assoc, .role = .target, .gen = gen, .slot = slot };
        switch (self.conns[slot].pumpRelayWrite(w, slot, gen, pool_ptr, token)) {
            .ok => {},
            .close => self.beginClose(w, slot, gen, now_ms),
            .abort => self.abortSession(w, slot, gen),
        }
    }

    fn beginClose(self: *Socks5VlessServer, w: *Worker, slot: u32, gen: u24, now_ms: i64) void {
        const conn = &self.conns[slot];
        const pool_ptr: ?*SecurityPool = if (self.sec_pool) |*p| p else null;
        const token: poller_mod.EventToken = .{ .kind = .udp_assoc, .role = .target, .gen = gen, .slot = slot };
        const done = conn.stepClose(pool_ptr, &w.poller, token, now_ms) catch true;
        if (done) {
            self.phases[slot] = .none;
            w.closeSession(slot, gen);
        } else {
            self.phases[slot] = .closing;
            w.armDeadline(slot, 0, now_ms + security_pool.CLOSE_NOTIFY_TIMEOUT_MS);
        }
    }

    fn abortSession(self: *Socks5VlessServer, w: *Worker, slot: u32, gen: u24) void {
        const pool_ptr: ?*SecurityPool = if (self.sec_pool) |*p| p else null;
        self.releaseS5Handshake(slot);
        self.conns[slot].deinit(pool_ptr, &w.poller);
        self.phases[slot] = .none;
        if (self.pending_dns.len > 0) self.pending_dns[slot] = null;
        w.closeSession(slot, gen);
    }

    fn discoverBootstrapDns() dns_resolver.Config {
        if (std.posix.openat(std.posix.AT.FDCWD, "/etc/resolv.conf", .{ .ACCMODE = .RDONLY }, 0)) |fd| {
            defer _ = std.posix.system.close(fd);
            var buf: [1024]u8 = undefined;
            const rc = std.posix.system.read(fd, &buf, buf.len);
            const n: usize = if (rc > 0) @intCast(rc) else 0;
            if (n > 0) {
                var lines = std.mem.splitScalar(u8, buf[0..n], '\n');
                while (lines.next()) |line| {
                    const trimmed = std.mem.trim(u8, line, " \t\r");
                    if (std.mem.startsWith(u8, trimmed, "nameserver")) {
                        const rest = std.mem.trim(u8, trimmed["nameserver".len..], " \t");
                        if (address.Address.parseIp(rest)) |ip| {
                            if (dns_resolver.sockAddrFromEndpoint(.{
                                .addr = ip,
                                .port = dns_resolver.DEFAULT_PORT,
                            })) |sa| {
                                return .{ .bootstrap_server = sa };
                            } else |_| {}
                        } else |_| {}
                    }
                }
            }
        } else |_| {}
        return .{
            .bootstrap_server = dns_resolver.sockAddrFromEndpoint(.{
                .addr = .{ .ipv4 = .{ 1, 1, 1, 1 } },
                .port = dns_resolver.DEFAULT_PORT,
            }) catch null,
        };
    }
};
