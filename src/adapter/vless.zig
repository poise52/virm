const std = @import("std");
const sys = @import("../platform/sys.zig");
const address = @import("../core/address.zig");
const user_registry = @import("../core/user_registry.zig");
const dns_resolver = @import("../dns/resolver.zig");
const vless_proto = @import("../protocol/vless.zig");
const router_mod = @import("../routing/router.zig");
const poller_mod = @import("../runtime/poller.zig");
const buffer_pool = @import("../runtime/buffer_pool.zig");
const session_table = @import("../runtime/session_table.zig");
const tcp_lifecycle = @import("../runtime/tcp_lifecycle.zig");
const duplex_pump = @import("../runtime/duplex_pump.zig");
const worker_mod = @import("../runtime/worker.zig");
const l4_tcp = @import("l4_tcp.zig");
const security = @import("../security/layer.zig");
const security_pool = @import("../security/pool.zig");
const reality = @import("../security/reality.zig");
const vision = @import("../protocol/vision.zig");
const framing_mod = @import("../transport/framing.zig");
const ws_mod = @import("../transport/ws.zig");

pub const Worker = worker_mod.Worker;
pub const WorkerConfig = worker_mod.WorkerConfig;
pub const SecurityPool = security.SecurityPool;
pub const SecurityLayer = security.SecurityLayer;
pub const TlsSlotHandle = security.TlsSlotHandle;

pub const VlessAdapterError = error{
    InvalidUsers,
    InvalidTlsConfig,
    InvalidServerAddress,
    TlsDisabled,
    PoolExhausted,
};

pub const VlessInboundTlsOptions = struct {
    enabled: bool = false,
    cert_pem: ?[]const u8 = null,
    key_pem: ?[]const u8 = null,
    alpn_protocols: []const [:0]const u8 = &.{},
};

pub const VlessInboundRealityOptions = struct {
    enabled: bool = false,
    private_key: [32]u8 = @splat(0),
    short_ids: []const [reality.SHORT_ID_LEN]u8 = &.{},
    server_names: []const []const u8 = &.{},
    dest: ?address.Endpoint = null,
    max_time_diff_sec: u64 = 60,
    mldsa65_keypair: ?reality.MLDSA65.KeyPair = null,
};

pub const VlessInboundOptions = struct {
    users: []const [16]u8 = &.{},
    user_registry: ?*user_registry.UserRegistry = null,
    tls: VlessInboundTlsOptions = .{},
    reality: VlessInboundRealityOptions = .{},
    vision: bool = false,
    transport: framing_mod.TransportOptions = .{},
    dns_config: ?dns_resolver.Config = null,
    direct_opts: l4_tcp.DirectOptions = .{},
    prefer_ipv6: bool = false,
};

pub const VlessOutboundTlsOptions = struct {
    enabled: bool = false,
    sni: ?[]const u8 = null,
    alpn_protocols: []const [:0]const u8 = &.{},
    ca_bundle_path: ?[]const u8 = null,
    ca_bundle_pem: ?[]const u8 = null,
    use_system_ca: bool = true,
};

pub const VlessOutboundRealityOptions = struct {
    enabled: bool = false,
    public_key: [32]u8 = @splat(0),
    short_id: [reality.SHORT_ID_LEN]u8 = @splat(0),
    server_name: []const u8 = "",
    fingerprint: reality.BrowserFingerprint = .chrome,
    cipher_suite: reality.CipherSuite = .tls_aes_128_gcm_sha256,
    mldsa65_public_key: ?reality.MLDSA65.PublicKey = null,
};

pub const VlessOutboundOptions = struct {
    server_addr: address.Endpoint,
    uuid: [16]u8,
    tls: VlessOutboundTlsOptions = .{},
    reality: VlessOutboundRealityOptions = .{},
    vision: bool = false,
    transport: framing_mod.TransportOptions = .{},
    direct_opts: l4_tcp.DirectOptions = .{},
    prefer_ipv6: bool = false,
};

const SessionState = enum(u4) {
    none,
    tls_handshake,
    reality_fallback,
    transport_handshake,
    transport_101_flush,
    transport_reject,
    vless_request,
    dns_resolving,
    tcp_connecting,
    sending_response,
    relay_plain_tcp,
    relay_framed_tcp,
    relay_udp,
    closing_tls,
};

const PendingDns = struct {
    gen: u24,
    port: u16,
    domain: address.DomainName,
    tried_fallback: bool = false,
};

const VlessUdpState = struct {
    tcp_slot: u32,
    tcp_gen: u24,
    udp_fd: sys.Fd = sys.invalid_fd,
    udp_interest: poller_mod.Interest = .{},
    target_sa: sys.SockAddr = .{},
    decoder: vless_proto.UdpFrameDecoder = vless_proto.UdpFrameDecoder.init(),
};

const MAX_UDP_DATAGRAMS_PER_EVENT: usize = 64;

/// VLESS v0 Inbound Server supporting Raw TCP, TLS (via SecurityPool/SecurityLayer),
/// TCP (0x01) + Standard UDP (0x02) framing, multi-user UUIDs, and async DnsResolver.
pub const VlessServer = struct {
    allocator: std.mem.Allocator,
    worker: Worker,
    router: router_mod.Router,
    opts: VlessInboundOptions,
    users: [][16]u8,
    sec_pool: ?SecurityPool,
    // Indexed by Worker session slot; null/empty when plaintext so plain sessions stay compact.
    security_idx: []?u16,
    security_gen: []u16,
    vision_active: []bool,
    vision_bypass: []bool,
    vision_detectors: []vision.InnerTlsDetector,
    states: []SessionState,
    session_gens: []u24,
    req_cmds: []vless_proto.Command,
    req_ports: []u16,
    resp_buf: [][2 + ws_mod.MAX_HEADER_LEN]u8,
    resp_len: []u8,
    resp_off: []u8,
    framings: []framing_mod.TransportFraming,
    ws_tx_hdr: [][ws_mod.MAX_HEADER_LEN]u8,
    ws_tx_hdr_len: []u8,
    ws_tx_hdr_off: []u8,
    ws_tx_rem: []u32,
    hs_parsers: session_table.SessionTable(vless_proto.VlessRequestParser),
    hs_parser_slot: []u32,
    hs_parser_gen: []u24,
    udp_table: session_table.SessionTable(VlessUdpState),
    udp_slot: []u32,
    udp_gen: []u24,
    dns: ?dns_resolver.DnsResolver,
    pending_dns: []?PendingDns,
    poller_hook: ?PollerEventHook = null,
    reload_hook: ?ReloadConfigHook = null,

    pub const PollerEventHook = struct {
        ctx: *anyopaque,
        cb: *const fn (ctx: *anyopaque, poller: *poller_mod.Poller, ev: poller_mod.ReadyEvent) bool,
    };

    pub const ReloadConfigHook = struct {
        ctx: *anyopaque,
        cb: *const fn (ctx: *anyopaque, server: *VlessServer) void,
    };

    pub fn init(
        allocator: std.mem.Allocator,
        listener_fd: sys.Fd,
        router: router_mod.Router,
        cfg: WorkerConfig,
        opts: VlessInboundOptions,
    ) !VlessServer {
        if (opts.user_registry == null and opts.users.len == 0) return VlessAdapterError.InvalidUsers;
        if (opts.tls.enabled and opts.reality.enabled) return VlessAdapterError.InvalidTlsConfig;
        if (opts.tls.enabled) {
            if (!security_pool.tls_enabled) return security.SecurityError.TlsDisabled;
            if (opts.tls.cert_pem == null or opts.tls.key_pem == null) {
                return VlessAdapterError.InvalidTlsConfig;
            }
        }
        if (opts.reality.enabled) {
            if (opts.reality.dest == null) return VlessAdapterError.InvalidTlsConfig;
        }

        const users = try allocator.dupe([16]u8, opts.users);
        errdefer allocator.free(users);

        var worker = try Worker.init(allocator, listener_fd, cfg);
        errdefer worker.deinit(allocator);
        if (opts.user_registry) |reg| worker.attachUserRegistry(reg);

        var sec_pool: ?SecurityPool = null;
        var security_idx: []?u16 = &.{};
        var security_gen: []u16 = &.{};
        var vision_active: []bool = &.{};
        var vision_bypass: []bool = &.{};
        var vision_detectors: []vision.InnerTlsDetector = &.{};
        const cap: usize = cfg.budgets.tcp_sessions;

        if (opts.tls.enabled or opts.reality.enabled) {
            sec_pool = try SecurityPool.initFromBudgets(allocator, cfg.budgets);
            errdefer if (sec_pool) |*p| p.deinit();

            security_idx = try allocator.alloc(?u16, cap);
            errdefer allocator.free(security_idx);
            @memset(security_idx, null);

            security_gen = try allocator.alloc(u16, cap);
            errdefer allocator.free(security_gen);
            @memset(security_gen, 0);

            vision_active = try allocator.alloc(bool, cap);
            errdefer allocator.free(vision_active);
            @memset(vision_active, false);

            vision_bypass = try allocator.alloc(bool, cap);
            errdefer allocator.free(vision_bypass);
            @memset(vision_bypass, false);

            vision_detectors = try allocator.alloc(vision.InnerTlsDetector, cap);
            errdefer allocator.free(vision_detectors);
            @memset(vision_detectors, .{});
        }

        const states = try allocator.alloc(SessionState, cap);
        errdefer allocator.free(states);
        @memset(states, .none);

        const session_gens = try allocator.alloc(u24, cap);
        errdefer allocator.free(session_gens);
        @memset(session_gens, 0);

        const req_cmds = try allocator.alloc(vless_proto.Command, cap);
        errdefer allocator.free(req_cmds);
        @memset(req_cmds, .tcp);

        const req_ports = try allocator.alloc(u16, cap);
        errdefer allocator.free(req_ports);
        @memset(req_ports, 0);

        const resp_buf = try allocator.alloc([2 + ws_mod.MAX_HEADER_LEN]u8, cap);
        errdefer allocator.free(resp_buf);

        const resp_len = try allocator.alloc(u8, cap);
        errdefer allocator.free(resp_len);
        @memset(resp_len, 0);

        const resp_off = try allocator.alloc(u8, cap);
        errdefer allocator.free(resp_off);
        @memset(resp_off, 0);

        var framings: []framing_mod.TransportFraming = &.{};
        var ws_tx_hdr: [][ws_mod.MAX_HEADER_LEN]u8 = &.{};
        var ws_tx_hdr_len: []u8 = &.{};
        var ws_tx_hdr_off: []u8 = &.{};
        var ws_tx_rem: []u32 = &.{};
        if (opts.transport.type != .raw) {
            framings = try allocator.alloc(framing_mod.TransportFraming, cap);
            errdefer allocator.free(framings);
            @memset(framings, .raw);

            if (opts.transport.type == .ws) {
                ws_tx_hdr = try allocator.alloc([ws_mod.MAX_HEADER_LEN]u8, cap);
                errdefer allocator.free(ws_tx_hdr);
                ws_tx_hdr_len = try allocator.alloc(u8, cap);
                errdefer allocator.free(ws_tx_hdr_len);
                @memset(ws_tx_hdr_len, 0);
                ws_tx_hdr_off = try allocator.alloc(u8, cap);
                errdefer allocator.free(ws_tx_hdr_off);
                @memset(ws_tx_hdr_off, 0);
                ws_tx_rem = try allocator.alloc(u32, cap);
                errdefer allocator.free(ws_tx_rem);
                @memset(ws_tx_rem, 0);
            }
        }

        var hs_parsers = try session_table.SessionTable(vless_proto.VlessRequestParser).init(allocator, cfg.budgets.handshakes);
        errdefer hs_parsers.deinit(allocator);

        const hs_parser_slot = try allocator.alloc(u32, cap);
        errdefer allocator.free(hs_parser_slot);
        @memset(hs_parser_slot, 0);

        const hs_parser_gen = try allocator.alloc(u24, cap);
        errdefer allocator.free(hs_parser_gen);
        @memset(hs_parser_gen, 0);

        var udp_table = try session_table.SessionTable(VlessUdpState).init(allocator, cfg.budgets.udp_associations);
        errdefer udp_table.deinit(allocator);

        const udp_slot = try allocator.alloc(u32, cap);
        errdefer allocator.free(udp_slot);
        @memset(udp_slot, 0);

        const udp_gen = try allocator.alloc(u24, cap);
        errdefer allocator.free(udp_gen);
        @memset(udp_gen, 0);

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
            .users = users,
            .sec_pool = sec_pool,
            .security_idx = security_idx,
            .security_gen = security_gen,
            .vision_active = vision_active,
            .vision_bypass = vision_bypass,
            .vision_detectors = vision_detectors,
            .states = states,
            .session_gens = session_gens,
            .req_cmds = req_cmds,
            .req_ports = req_ports,
            .resp_buf = resp_buf,
            .resp_len = resp_len,
            .resp_off = resp_off,
            .framings = framings,
            .ws_tx_hdr = ws_tx_hdr,
            .ws_tx_hdr_len = ws_tx_hdr_len,
            .ws_tx_hdr_off = ws_tx_hdr_off,
            .ws_tx_rem = ws_tx_rem,
            .hs_parsers = hs_parsers,
            .hs_parser_slot = hs_parser_slot,
            .hs_parser_gen = hs_parser_gen,
            .udp_table = udp_table,
            .udp_slot = udp_slot,
            .udp_gen = udp_gen,
            .dns = dns,
            .pending_dns = pending_dns,
        };
    }

    pub fn deinit(self: *VlessServer) void {
        // Release all per-session aux resources (UDP sockets, TLS slots) before Worker.deinit.
        for (self.states, 0..) |st, idx| {
            if (st != .none) {
                const slot: u32 = @intCast(idx);
                self.cleanupAuxForSlot(slot);
            }
        }
        if (self.dns) |*resolver| {
            resolver.deinit(&self.worker.poller, self.allocator);
            self.allocator.free(self.pending_dns);
        }
        self.udp_table.deinit(self.allocator);
        self.allocator.free(self.udp_gen);
        self.allocator.free(self.udp_slot);
        self.hs_parsers.deinit(self.allocator);
        self.allocator.free(self.hs_parser_gen);
        self.allocator.free(self.hs_parser_slot);
        self.allocator.free(self.resp_off);
        self.allocator.free(self.resp_len);
        self.allocator.free(self.resp_buf);
        if (self.framings.len > 0) {
            if (self.ws_tx_hdr.len > 0) {
                self.allocator.free(self.ws_tx_rem);
                self.allocator.free(self.ws_tx_hdr_off);
                self.allocator.free(self.ws_tx_hdr_len);
                self.allocator.free(self.ws_tx_hdr);
            }
            self.allocator.free(self.framings);
        }
        self.allocator.free(self.req_ports);
        self.allocator.free(self.req_cmds);
        self.allocator.free(self.session_gens);
        self.allocator.free(self.states);
        if (self.sec_pool) |*pool| {
            pool.deinit();
            self.allocator.free(self.vision_detectors);
            self.allocator.free(self.vision_bypass);
            self.allocator.free(self.vision_active);
            self.allocator.free(self.security_gen);
            self.allocator.free(self.security_idx);
        }
        self.worker.deinit(self.allocator);
        self.allocator.free(self.users);
        self.* = undefined;
    }

    pub fn step(self: *VlessServer, max_wait_ms: ?i64) !usize {
        return self.worker.stepWithHandler(max_wait_ms, self);
    }

    pub fn reloadRouter(self: *VlessServer, new_router: router_mod.Router) void {
        self.router = new_router;
    }

    pub fn onPollerEvent(self: *VlessServer, w: *Worker, ev: poller_mod.ReadyEvent, _: i64) bool {
        if (self.poller_hook) |hook| {
            return hook.cb(hook.ctx, &w.poller, ev);
        }
        return false;
    }

    pub fn onSessionEvict(self: *VlessServer, _: *Worker, slot: u32, _: u24) void {
        self.cleanupAuxForSlot(slot);
    }

    pub fn onReloadConfig(self: *VlessServer, _: *Worker) void {
        if (self.reload_hook) |hook| {
            hook.cb(hook.ctx, self);
        }
    }

    pub fn activeSessions(self: *const VlessServer) u32 {
        return self.worker.sessions.activeCount();
    }

    pub fn nextAuxDeadlineMs(self: *const VlessServer) ?i64 {
        if (self.dns) |*resolver| {
            return resolver.nextDeadlineMs();
        }
        return null;
    }

    pub fn onTick(self: *VlessServer, w: *Worker, now_ms: i64) void {
        if (self.dns) |*resolver| {
            var results: [16]dns_resolver.DnsResult = undefined;
            const n = resolver.expireTimeouts(now_ms, &results);
            if (n > 0) self.processDnsResults(w, results[0..n], now_ms);
        }

        // Sweep sessions that Worker expired via deadlines so TLS/UDP slots are never leaked.
        for (self.states, 0..) |st, idx| {
            if (st == .none) continue;
            const slot: u32 = @intCast(idx);
            const gen = self.session_gens[slot];
            if (w.sessions.get(slot, gen) == null) {
                self.cleanupAuxForSlot(slot);
            }
        }
    }

    pub fn onAccept(
        self: *VlessServer,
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

        const slot = handle.slot;
        self.session_gens[slot] = handle.gen;
        self.states[slot] = .none;
        self.resp_len[slot] = 0;
        self.resp_off[slot] = 0;
        self.hs_parser_slot[slot] = 0;
        self.hs_parser_gen[slot] = 0;
        self.udp_slot[slot] = 0;
        self.udp_gen[slot] = 0;
        if (self.framings.len > 0) {
            self.framings[slot] = framing_mod.TransportFraming.init(.server, self.opts.transport);
        }
        if (self.ws_tx_hdr_len.len > 0) {
            self.ws_tx_hdr_len[slot] = 0;
            self.ws_tx_hdr_off[slot] = 0;
            self.ws_tx_rem[slot] = 0;
        }
        if (self.vision_active.len > 0) {
            self.vision_active[slot] = false;
            self.vision_bypass[slot] = false;
            self.vision_detectors[slot] = .{};
        }
        if (self.pending_dns.len > 0) self.pending_dns[slot] = null;

        if (self.opts.reality.enabled) {
            const pool = &self.sec_pool.?;
            const layer = SecurityLayer.initRealityServer(pool, .{
                .config = .{
                    .private_key = self.opts.reality.private_key,
                    .short_ids = self.opts.reality.short_ids,
                    .server_names = self.opts.reality.server_names,
                    .max_time_diff_sec = self.opts.reality.max_time_diff_sec,
                    .mldsa65_keypair = self.opts.reality.mldsa65_keypair,
                },
                .bio = .{ .fd = client_fd },
            }) catch {
                self.abortSession(w, slot, handle.gen);
                return;
            };
            self.security_idx[slot] = layer.reality.idx;
            self.security_gen[slot] = layer.reality.gen;
            self.states[slot] = .tls_handshake;
            self.driveTlsHandshake(w, slot, handle.gen, now_ms);
        } else if (self.opts.tls.enabled) {
            const pool = &self.sec_pool.?;
            const layer = SecurityLayer.initTlsServer(pool, .{
                .cert_pem = self.opts.tls.cert_pem.?,
                .key_pem = self.opts.tls.key_pem.?,
                .alpn_protocols = self.opts.tls.alpn_protocols,
                .bio = .{ .fd = client_fd },
            }) catch {
                self.abortSession(w, slot, handle.gen);
                return;
            };
            self.security_idx[slot] = layer.tls.idx;
            self.security_gen[slot] = layer.tls.gen;
            self.states[slot] = .tls_handshake;
            self.driveTlsHandshake(w, slot, handle.gen, now_ms);
        } else {
            self.beginTransportOrVless(w, slot, handle.gen, now_ms);
        }
    }

    pub fn onHandshakeEvent(
        self: *VlessServer,
        w: *Worker,
        slot: u32,
        gen: u24,
        ev: poller_mod.ReadyEvent,
        now_ms: i64,
    ) void {
        if (w.sessions.get(slot, gen) == null) return;
        switch (self.states[slot]) {
            .tls_handshake => self.driveTlsHandshake(w, slot, gen, now_ms),
            .transport_handshake => self.driveTransportHandshake(w, slot, gen, ev.eof, now_ms),
            .transport_101_flush => self.flushTransport101(w, slot, gen, now_ms),
            .transport_reject => self.flushTransportReject(w, slot, gen),
            .vless_request => self.readVlessRequest(w, slot, gen, ev.eof, now_ms),
            .sending_response => self.flushTlsResponse(w, slot, gen, now_ms),
            .relay_framed_tcp => self.handleTlsRelayClientEvent(w, slot, gen, ev, now_ms),
            .relay_udp => self.handleUdpClientEvent(w, slot, gen, ev, now_ms),
            .closing_tls => self.driveTlsClose(w, slot, gen, now_ms),
            else => {},
        }
    }

    pub fn onConnectComplete(
        self: *VlessServer,
        w: *Worker,
        slot: u32,
        gen: u24,
        ok: bool,
        now_ms: i64,
    ) void {
        if (w.sessions.get(slot, gen) == null) return;
        if (!ok) {
            self.abortSession(w, slot, gen);
            return;
        }
        if (self.states[slot] == .reality_fallback) {
            self.states[slot] = .relay_plain_tcp;
            const s = w.sessions.get(slot, gen) orelse return;
            const pump_out = duplex_pump.pumpWrite(sys, s.target_fd, .client_to_target, &s.lifecycle, &w.pool);
            w.enterRelay(slot, gen);
            w.applyPumpOutcome(slot, gen, .client_to_target, pump_out);
            return;
        }
        w.setInterest(slot, gen, .target, .{ .read = false, .write = false });
        self.sendVlessResponse(w, slot, gen, now_ms);
    }

    pub fn onReplyFlushed(
        self: *VlessServer,
        w: *Worker,
        slot: u32,
        gen: u24,
        now_ms: i64,
    ) void {
        const s = w.sessions.get(slot, gen) orelse return;
        const hs = w.handshakes.get(s.handshake_slot, s.handshake_gen) orelse {
            self.abortSession(w, slot, gen);
            return;
        };

        if (self.states[slot] == .relay_udp) {
            var tmp: [1024]u8 = undefined;
            const plen: usize = hs.pending_len;
            if (plen > 0) {
                @memcpy(tmp[0..plen], hs.pending_buf[0..plen]);
                hs.pending_len = 0;
            }
            w.cancelDeadline(slot, 0);
            w.handshakes.release(s.handshake_slot, s.handshake_gen) catch {};
            s.handshake_gen = 0;
            s.phase = .handshake;
            w.setInterest(slot, gen, .client, .{ .read = true, .write = false });
            if (plen > 0) {
                self.feedUdpClientBytes(w, slot, gen, tmp[0..plen], now_ms);
            }
            return;
        }

        // Plaintext TCP relay: transfer any trailing bytes into lifecycle and enter Worker relay.
        const plen: usize = hs.pending_len;
        if (plen > 0) {
            const buf_handle = w.pool.acquire() orelse {
                self.abortSession(w, slot, gen);
                return;
            };
            @memcpy(w.pool.slice(buf_handle)[0..plen], hs.pending_buf[0..plen]);
            _ = s.lifecycle.onDataRead(.client_to_target, buf_handle, plen) catch {
                w.pool.release(buf_handle) catch {};
                self.abortSession(w, slot, gen);
                return;
            };
            hs.pending_len = 0;
        }
        w.enterRelay(slot, gen);
        if (plen > 0) {
            const out = duplex_pump.pumpWrite(sys, s.target_fd, .client_to_target, &s.lifecycle, &w.pool);
            if (out.bytes_written > 0) {
                if (s.user_record) |rec| {
                    _ = rec.bytes_up.fetchAdd(out.bytes_written, .monotonic);
                }
            }
            w.applyPumpOutcome(slot, gen, .client_to_target, out);
        }
    }

    pub fn onAuxEvent(
        self: *VlessServer,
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

        const slot = ev.token.slot;
        const gen = ev.token.gen;
        if (slot >= self.states.len) return;
        const s = w.sessions.get(slot, gen) orelse return;

        if (self.states[slot] == .relay_framed_tcp and ev.token.role == .target) {
            if (ev.fd) |f| if (f != s.target_fd) return;
            self.handleTlsRelayTargetEvent(w, slot, gen, ev, now_ms);
            return;
        }

        if (self.states[slot] == .relay_udp and ev.token.role == .target) {
            self.handleUdpTargetEvent(w, slot, gen, ev, now_ms);
            return;
        }
    }

    fn getSecurityLayer(self: *const VlessServer, slot: u32) SecurityLayer {
        if (self.vision_bypass.len > 0 and self.vision_bypass[slot]) return .bypass_direct;
        if (self.security_idx.len == 0) return .plain;
        const idx = self.security_idx[slot] orelse return .plain;
        const handle: TlsSlotHandle = .{ .idx = idx, .gen = self.security_gen[slot] };
        return if (self.opts.reality.enabled) .{ .reality = handle } else .{ .tls = handle };
    }

    fn releaseSecuritySlot(self: *VlessServer, slot: u32) void {
        if (self.security_idx.len > 0) {
            if (self.security_idx[slot]) |idx| {
                const handle: TlsSlotHandle = .{ .idx = idx, .gen = self.security_gen[slot] };
                const layer: SecurityLayer = if (self.opts.reality.enabled) .{ .reality = handle } else .{ .tls = handle };
                layer.deinit(&self.sec_pool.?);
                self.security_idx[slot] = null;
                self.security_gen[slot] = 0;
            }
        }
    }

    fn cleanupAuxForSlot(self: *VlessServer, slot: u32) void {
        if (self.hs_parser_gen[slot] != 0) {
            self.hs_parsers.release(self.hs_parser_slot[slot], self.hs_parser_gen[slot]) catch {};
            self.hs_parser_gen[slot] = 0;
        }
        if (self.udp_gen[slot] != 0) {
            if (self.udp_table.get(self.udp_slot[slot], self.udp_gen[slot])) |ust| {
                if (ust.udp_fd != sys.invalid_fd) {
                    self.worker.poller.unregister(ust.udp_fd, ust.udp_interest);
                    sys.closeSocket(ust.udp_fd);
                    ust.udp_fd = sys.invalid_fd;
                }
            }
            self.udp_table.release(self.udp_slot[slot], self.udp_gen[slot]) catch {};
            self.udp_gen[slot] = 0;
        }
        self.releaseSecuritySlot(slot);
        if (self.vision_active.len > 0) {
            self.vision_active[slot] = false;
            self.vision_bypass[slot] = false;
        }
        if (self.pending_dns.len > 0) {
            self.pending_dns[slot] = null;
        }
        self.states[slot] = .none;
    }

    fn abortSession(self: *VlessServer, w: *Worker, slot: u32, gen: u24) void {
        self.cleanupAuxForSlot(slot);
        w.closeSession(slot, gen);
    }

    fn beginTlsClose(self: *VlessServer, w: *Worker, slot: u32, gen: u24, now_ms: i64) void {
        const layer = self.getSecurityLayer(slot);
        if (layer == .plain) {
            self.abortSession(w, slot, gen);
            return;
        }
        w.detachTarget(slot, gen);
        if (self.udp_gen[slot] != 0) {
            if (self.udp_table.get(self.udp_slot[slot], self.udp_gen[slot])) |ust| {
                if (ust.udp_fd != sys.invalid_fd) {
                    w.poller.unregister(ust.udp_fd, ust.udp_interest);
                    sys.closeSocket(ust.udp_fd);
                    ust.udp_fd = sys.invalid_fd;
                }
            }
            self.udp_table.release(self.udp_slot[slot], self.udp_gen[slot]) catch {};
            self.udp_gen[slot] = 0;
        }
        const s = w.sessions.get(slot, gen) orelse return;
        s.phase = .handshake;
        self.states[slot] = .closing_tls;
        w.armDeadline(slot, 0, now_ms + security_pool.CLOSE_NOTIFY_TIMEOUT_MS);
        self.driveTlsClose(w, slot, gen, now_ms);
    }

    fn driveTlsClose(self: *VlessServer, w: *Worker, slot: u32, gen: u24, now_ms: i64) void {
        const layer = self.getSecurityLayer(slot);
        if (layer == .plain) {
            self.abortSession(w, slot, gen);
            return;
        }
        const pool = &self.sec_pool.?;
        const step_res = layer.closeNotifyStep(pool, now_ms) catch {
            self.abortSession(w, slot, gen);
            return;
        };
        switch (step_res) {
            .closed, .timed_out => self.abortSession(w, slot, gen),
            .want_read => w.setInterest(slot, gen, .client, .{ .read = true, .write = false }),
            .want_write => w.setInterest(slot, gen, .client, .{ .read = false, .write = true }),
        }
    }

    fn secPoolPtr(self: *VlessServer) *SecurityPool {
        return if (self.sec_pool) |*p| p else undefined;
    }

    var raw_framing_fallback: framing_mod.TransportFraming = .raw;

    fn getFraming(self: *VlessServer, slot: u32) *framing_mod.TransportFraming {
        if (self.framings.len == 0) return &raw_framing_fallback;
        return &self.framings[slot];
    }

    fn driveTlsHandshake(self: *VlessServer, w: *Worker, slot: u32, gen: u24, now_ms: i64) void {
        const layer = self.getSecurityLayer(slot);
        const pool = &self.sec_pool.?;
        const step_res = layer.handshakeStep(pool) catch {
            self.abortSession(w, slot, gen);
            return;
        };
        switch (step_res) {
            .want_read => w.setInterest(slot, gen, .client, .{ .read = true, .write = false }),
            .want_write => w.setInterest(slot, gen, .client, .{ .read = false, .write = true }),
            .complete => self.beginTransportOrVless(w, slot, gen, now_ms),
            .fallback_to_dest => |initial_bytes| self.startRealityFallback(w, slot, gen, initial_bytes, now_ms),
        }
    }

    fn startRealityFallback(
        self: *VlessServer,
        w: *Worker,
        slot: u32,
        gen: u24,
        initial_bytes: []const u8,
        now_ms: i64,
    ) void {
        const dest_ep = self.opts.reality.dest orelse {
            self.abortSession(w, slot, gen);
            return;
        };
        const dest_info = l4_tcp.endpointToSockAddr(dest_ep) orelse {
            self.abortSession(w, slot, gen);
            return;
        };
        const s = w.sessions.get(slot, gen) orelse return;

        var offset: usize = 0;
        while (offset < initial_bytes.len) {
            const h = w.pool.acquire() orelse {
                self.abortSession(w, slot, gen);
                return;
            };
            const dst = w.pool.slice(h);
            const chunk = @min(dst.len, initial_bytes.len - offset);
            @memcpy(dst[0..chunk], initial_bytes[offset .. offset + chunk]);
            _ = s.lifecycle.onDataRead(.client_to_target, h, chunk) catch {
                w.pool.release(h) catch {};
                self.abortSession(w, slot, gen);
                return;
            };
            offset += chunk;
        }

        self.releaseSecuritySlot(slot);

        const target_fd = sys.createNonBlockingTcpSocket(dest_info.family) catch {
            self.abortSession(w, slot, gen);
            return;
        };
        l4_tcp.applyDirectOptions(target_fd, self.opts.direct_opts) catch {
            sys.closeSocket(target_fd);
            self.abortSession(w, slot, gen);
            return;
        };
        const conn_res = sys.connectNonBlocking(target_fd, dest_info.sa.asSockAddr(), dest_info.sa.len) catch {
            sys.closeSocket(target_fd);
            self.abortSession(w, slot, gen);
            return;
        };

        const connected = (conn_res == .Connected);
        const interest: poller_mod.Interest = if (connected) .{ .read = true } else .{ .write = true };
        w.attachTarget(slot, gen, target_fd, interest) catch {
            sys.closeSocket(target_fd);
            self.abortSession(w, slot, gen);
            return;
        };
        w.setInterest(slot, gen, .client, .{ .read = false, .write = false });

        if (connected) {
            self.states[slot] = .relay_plain_tcp;
            const pump_out = duplex_pump.pumpWrite(sys, target_fd, .client_to_target, &s.lifecycle, &w.pool);
            w.enterRelay(slot, gen);
            w.applyPumpOutcome(slot, gen, .client_to_target, pump_out);
        } else {
            self.states[slot] = .reality_fallback;
            s.phase = .connecting;
            w.armDeadline(slot, 0, now_ms + w.cfg.connect_timeout_ms);
        }
    }

    fn beginTransportOrVless(self: *VlessServer, w: *Worker, slot: u32, gen: u24, now_ms: i64) void {
        const p_handle = self.hs_parsers.allocate(vless_proto.VlessRequestParser.init()) catch {
            self.abortSession(w, slot, gen);
            return;
        };
        self.hs_parser_slot[slot] = p_handle.slot;
        self.hs_parser_gen[slot] = p_handle.gen;
        w.setInterest(slot, gen, .client, .{ .read = true, .write = false });

        if (self.opts.transport.type == .raw) {
            self.states[slot] = .vless_request;
            if (self.getSecurityLayer(slot) != .plain) {
                self.readVlessRequest(w, slot, gen, false, now_ms);
            }
        } else {
            self.states[slot] = .transport_handshake;
            if (self.getSecurityLayer(slot) != .plain) {
                self.driveTransportHandshake(w, slot, gen, false, now_ms);
            }
        }
    }

    fn driveTransportHandshake(self: *VlessServer, w: *Worker, slot: u32, gen: u24, eof_hint: bool, now_ms: i64) void {
        const s = w.sessions.get(slot, gen) orelse return;
        const layer = self.getSecurityLayer(slot);
        const framing = self.getFraming(slot);
        var buf: [2048]u8 = undefined;
        var resp_tmp: [256]u8 = undefined;
        var ed_tmp: [ws_mod.MAX_EARLY_DATA_LEN]u8 = undefined;

        while (true) {
            var n: usize = 0;
            const r = layer.read(self.secPoolPtr(), s.client_fd, &buf) catch {
                self.abortSession(w, slot, gen);
                return;
            };
            switch (r) {
                .data => |len| n = len,
                .eof => {
                    self.abortSession(w, slot, gen);
                    return;
                },
                .want_read => {
                    if (eof_hint) {
                        self.abortSession(w, slot, gen);
                        return;
                    }
                    w.setInterest(slot, gen, .client, .{ .read = true, .write = false });
                    return;
                },
                .want_write => {
                    w.setInterest(slot, gen, .client, .{ .read = false, .write = true });
                    return;
                },
            }

            const hs = w.handshakes.get(s.handshake_slot, s.handshake_gen) orelse {
                self.abortSession(w, slot, gen);
                return;
            };
            switch (framing.feedHandshake(buf[0..n], self.opts.transport, &resp_tmp, &ed_tmp)) {
                .need_more => continue,
                .err => {
                    self.abortSession(w, slot, gen);
                    return;
                },
                .reject => |rej| {
                    @memcpy(hs.reply_buf[0..rej.response_len], resp_tmp[0..rej.response_len]);
                    hs.reply_len = @intCast(rej.response_len);
                    hs.reply_offset = 0;
                    self.states[slot] = .transport_reject;
                    self.flushTransportReject(w, slot, gen);
                    return;
                },
                .done => |d| {
                    @memcpy(hs.reply_buf[0..d.response_len], resp_tmp[0..d.response_len]);
                    hs.reply_len = @intCast(d.response_len);
                    hs.reply_offset = 0;

                    while (hs.reply_offset < hs.reply_len) {
                        const wr = layer.write(self.secPoolPtr(), s.client_fd, hs.reply_buf[hs.reply_offset..hs.reply_len]) catch {
                            self.abortSession(w, slot, gen);
                            return;
                        };
                        switch (wr) {
                            .written => |wn| hs.reply_offset += wn,
                            .want_write => break,
                            .want_read => break,
                        }
                    }

                    if (d.early_data_len > 0) {
                        if (self.feedVlessBytes(w, slot, gen, ed_tmp[0..d.early_data_len], now_ms)) |finished| {
                            if (finished) return;
                        } else {
                            return;
                        }
                    }

                    const leftover = buf[d.consumed..n];
                    if (leftover.len > 0) {
                        if (framing.* == .ws) {
                            if (self.feedWsVlessBytes(w, slot, gen, leftover, now_ms)) |finished| {
                                if (finished) return;
                            } else {
                                return;
                            }
                        } else {
                            if (self.feedVlessBytes(w, slot, gen, leftover, now_ms)) |finished| {
                                if (finished) return;
                            } else {
                                return;
                            }
                        }
                    }

                    if (hs.reply_offset < hs.reply_len) {
                        self.states[slot] = .transport_101_flush;
                        w.setInterest(slot, gen, .client, .{ .read = false, .write = true });
                    } else {
                        self.states[slot] = .vless_request;
                        w.setInterest(slot, gen, .client, .{ .read = true, .write = false });
                    }
                    return;
                },
            }
        }
    }

    fn flushTransport101(self: *VlessServer, w: *Worker, slot: u32, gen: u24, now_ms: i64) void {
        const s = w.sessions.get(slot, gen) orelse return;
        const hs = w.handshakes.get(s.handshake_slot, s.handshake_gen) orelse {
            self.abortSession(w, slot, gen);
            return;
        };
        const layer = self.getSecurityLayer(slot);
        while (hs.reply_offset < hs.reply_len) {
            const wr = layer.write(self.secPoolPtr(), s.client_fd, hs.reply_buf[hs.reply_offset..hs.reply_len]) catch {
                self.abortSession(w, slot, gen);
                return;
            };
            switch (wr) {
                .written => |wn| hs.reply_offset += wn,
                .want_write => {
                    w.setInterest(slot, gen, .client, .{ .read = false, .write = true });
                    return;
                },
                .want_read => {
                    w.setInterest(slot, gen, .client, .{ .read = true, .write = false });
                    return;
                },
            }
        }
        self.states[slot] = .vless_request;
        w.setInterest(slot, gen, .client, .{ .read = true, .write = false });
        self.readVlessRequest(w, slot, gen, false, now_ms);
    }

    fn flushTransportReject(self: *VlessServer, w: *Worker, slot: u32, gen: u24) void {
        const s = w.sessions.get(slot, gen) orelse return;
        const hs = w.handshakes.get(s.handshake_slot, s.handshake_gen) orelse {
            self.abortSession(w, slot, gen);
            return;
        };
        const layer = self.getSecurityLayer(slot);
        while (hs.reply_offset < hs.reply_len) {
            const wr = layer.write(self.secPoolPtr(), s.client_fd, hs.reply_buf[hs.reply_offset..hs.reply_len]) catch {
                self.abortSession(w, slot, gen);
                return;
            };
            switch (wr) {
                .written => |wn| hs.reply_offset += wn,
                .want_write => {
                    w.setInterest(slot, gen, .client, .{ .read = false, .write = true });
                    return;
                },
                .want_read => {
                    w.setInterest(slot, gen, .client, .{ .read = true, .write = false });
                    return;
                },
            }
        }
        self.abortSession(w, slot, gen);
    }

    fn feedVlessBytes(self: *VlessServer, w: *Worker, slot: u32, gen: u24, data: []const u8, now_ms: i64) ?bool {
        const parser = self.hs_parsers.get(self.hs_parser_slot[slot], self.hs_parser_gen[slot]) orelse {
            self.abortSession(w, slot, gen);
            return null;
        };
        switch (parser.feed(data)) {
            .need_more => return false,
            .err => {
                self.abortSession(w, slot, gen);
                return null;
            },
            .done => |rd| {
                if (self.opts.user_registry) |reg| {
                    const rec = reg.acquireByUuid(rd.request.uuid) orelse {
                        self.abortSession(w, slot, gen);
                        return null;
                    };
                    const saved_epoch = rec.epoch();
                    if (!w.registerSessionUser(slot, gen, rec, saved_epoch)) {
                        reg.releaseUser(rec);
                        self.abortSession(w, slot, gen);
                        return null;
                    }
                    if (rec.status.load(.acquire) != .active or rec.epoch() != saved_epoch) {
                        self.abortSession(w, slot, gen);
                        return null;
                    }
                } else if (!isAuthorizedUuid(self.users, rd.request.uuid)) {
                    self.abortSession(w, slot, gen);
                    return null;
                }
                if (self.opts.vision or rd.request.addons.isVision()) {
                    vision.validateCommand(@backingInt(rd.request.command)) catch {
                        self.abortSession(w, slot, gen);
                        return null;
                    };
                    if (self.vision_active.len > 0) {
                        self.vision_active[slot] = true;
                        self.vision_bypass[slot] = false;
                        self.vision_detectors[slot] = .{};
                    }
                }
                self.hs_parsers.release(self.hs_parser_slot[slot], self.hs_parser_gen[slot]) catch {};
                self.hs_parser_gen[slot] = 0;

                const leftover = data[rd.consumed..];
                if (!self.storePending(w, slot, gen, leftover)) {
                    self.abortSession(w, slot, gen);
                    return null;
                }
                self.handleVlessRequest(w, slot, gen, rd.request, now_ms);
                return true;
            },
        }
    }

    fn feedWsVlessBytes(self: *VlessServer, w: *Worker, slot: u32, gen: u24, raw_in: []u8, now_ms: i64) ?bool {
        const s = w.sessions.get(slot, gen) orelse return null;
        const framing = self.getFraming(slot);
        const layer = self.getSecurityLayer(slot);
        var pong_buf: [ws_mod.MAX_HEADER_LEN + ws_mod.MAX_CONTROL_PAYLOAD]u8 = undefined;
        var off: usize = 0;

        while (off < raw_in.len) {
            switch (framing.decodeRead(raw_in[off..], &pong_buf)) {
                .need_more => |c| off += c,
                .pong_ignored => |c| off += c,
                .close => {
                    self.abortSession(w, slot, gen);
                    return null;
                },
                .err => {
                    self.abortSession(w, slot, gen);
                    return null;
                },
                .send_pong => |p| {
                    off += p.consumed;
                    _ = layer.write(self.secPoolPtr(), s.client_fd, p.frame) catch {};
                },
                .data => |d| {
                    off += d.consumed;
                    if (d.payload.len > 0) {
                        if (self.feedVlessBytes(w, slot, gen, d.payload, now_ms)) |finished| {
                            if (finished) {
                                // Decode any remaining WS frames in raw_in[off..] into pending_buf.
                                while (off < raw_in.len) {
                                    switch (framing.decodeRead(raw_in[off..], &pong_buf)) {
                                        .need_more => |c| off += c,
                                        .pong_ignored => |c| off += c,
                                        .send_pong => |p| {
                                            off += p.consumed;
                                            _ = layer.write(self.secPoolPtr(), s.client_fd, p.frame) catch {};
                                        },
                                        .data => |d2| {
                                            off += d2.consumed;
                                            if (!self.appendPending(w, slot, gen, d2.payload)) {
                                                self.abortSession(w, slot, gen);
                                                return null;
                                            }
                                        },
                                        .close, .err => break,
                                    }
                                }
                                return true;
                            }
                        } else {
                            return null;
                        }
                    }
                },
            }
        }
        return false;
    }

    fn readVlessRequest(self: *VlessServer, w: *Worker, slot: u32, gen: u24, eof_hint: bool, now_ms: i64) void {
        const s = w.sessions.get(slot, gen) orelse return;
        const layer = self.getSecurityLayer(slot);
        const framing = self.getFraming(slot);
        var buf: [2048]u8 = undefined;

        while (true) {
            const parser = self.hs_parsers.get(self.hs_parser_slot[slot], self.hs_parser_gen[slot]) orelse {
                self.abortSession(w, slot, gen);
                return;
            };

            const r = layer.read(self.secPoolPtr(), s.client_fd, &buf) catch {
                self.abortSession(w, slot, gen);
                return;
            };
            const n: usize = switch (r) {
                .data => |len| len,
                .eof => {
                    _ = parser.feedEof();
                    self.abortSession(w, slot, gen);
                    return;
                },
                .want_read => {
                    if (eof_hint) {
                        _ = parser.feedEof();
                        self.abortSession(w, slot, gen);
                    } else {
                        w.setInterest(slot, gen, .client, .{ .read = true, .write = false });
                    }
                    return;
                },
                .want_write => {
                    w.setInterest(slot, gen, .client, .{ .read = false, .write = true });
                    return;
                },
            };

            if (framing.* == .ws) {
                if (self.feedWsVlessBytes(w, slot, gen, buf[0..n], now_ms)) |finished| {
                    if (finished) return;
                } else {
                    return;
                }
            } else {
                if (self.feedVlessBytes(w, slot, gen, buf[0..n], now_ms)) |finished| {
                    if (finished) return;
                } else {
                    return;
                }
            }
        }
    }

    fn handleVlessRequest(
        self: *VlessServer,
        w: *Worker,
        slot: u32,
        gen: u24,
        req: vless_proto.VlessRequest,
        now_ms: i64,
    ) void {
        if (self.router.route(req.endpoint) == .block) {
            self.abortSession(w, slot, gen);
            return;
        }
        self.req_cmds[slot] = req.command;
        self.req_ports[slot] = req.endpoint.port;

        switch (req.endpoint.addr) {
            .ipv4, .ipv6 => self.connectTarget(w, slot, gen, req.endpoint, now_ms),
            .domain => |dom| {
                const resolver = if (self.dns) |*r| r else {
                    self.abortSession(w, slot, gen);
                    return;
                };
                const qtype: dns_resolver.RecordType = if (self.opts.prefer_ipv6) .aaaa else .a;
                const user_data = (@as(u64, gen) << 32) | @as(u64, slot);
                self.pending_dns[slot] = .{
                    .gen = gen,
                    .port = req.endpoint.port,
                    .domain = dom,
                    .tried_fallback = false,
                };
                _ = resolver.resolveUser(dom.slice(), qtype, now_ms, user_data) catch {
                    self.pending_dns[slot] = null;
                    self.abortSession(w, slot, gen);
                    return;
                };
                self.states[slot] = .dns_resolving;
                w.setInterest(slot, gen, .client, .{ .read = false, .write = false });
                w.armDeadline(slot, 0, now_ms + w.cfg.connect_timeout_ms);
            },
        }
    }

    fn connectTarget(
        self: *VlessServer,
        w: *Worker,
        slot: u32,
        gen: u24,
        ep: address.Endpoint,
        now_ms: i64,
    ) void {
        const target_info = l4_tcp.endpointToSockAddr(ep) orelse {
            self.abortSession(w, slot, gen);
            return;
        };

        if (self.req_cmds[slot] == .udp) {
            const udp_fd = sys.createNonBlockingUdpSocket(target_info.family) catch {
                self.abortSession(w, slot, gen);
                return;
            };
            l4_tcp.applyDirectOptions(udp_fd, self.opts.direct_opts) catch {
                sys.closeSocket(udp_fd);
                self.abortSession(w, slot, gen);
                return;
            };
            const u_handle = self.udp_table.allocate(.{
                .tcp_slot = slot,
                .tcp_gen = gen,
                .udp_fd = udp_fd,
                .udp_interest = .{ .read = true },
                .target_sa = target_info.sa,
            }) catch {
                sys.closeSocket(udp_fd);
                self.abortSession(w, slot, gen);
                return;
            };
            w.poller.register(udp_fd, .{ .read = true }, .{
                .kind = .udp_assoc,
                .role = .target,
                .gen = gen,
                .slot = slot,
            }) catch {
                self.udp_table.release(u_handle.slot, u_handle.gen) catch {};
                sys.closeSocket(udp_fd);
                self.abortSession(w, slot, gen);
                return;
            };
            self.udp_slot[slot] = u_handle.slot;
            self.udp_gen[slot] = u_handle.gen;
            self.sendVlessResponse(w, slot, gen, now_ms);
            return;
        }

        const target_fd = sys.createNonBlockingTcpSocket(target_info.family) catch {
            self.abortSession(w, slot, gen);
            return;
        };
        l4_tcp.applyDirectOptions(target_fd, self.opts.direct_opts) catch {
            sys.closeSocket(target_fd);
            self.abortSession(w, slot, gen);
            return;
        };
        sys.setTcpNoDelay(target_fd, true) catch {};

        const conn_res = sys.connectNonBlocking(target_fd, target_info.sa.asSockAddr(), target_info.sa.len) catch {
            sys.closeSocket(target_fd);
            self.abortSession(w, slot, gen);
            return;
        };

        if (conn_res == .InProgress) {
            w.setInterest(slot, gen, .client, .{ .read = false, .write = false });
            w.attachTarget(slot, gen, target_fd, .{ .write = true }) catch {
                sys.closeSocket(target_fd);
                self.abortSession(w, slot, gen);
                return;
            };
            const s = w.sessions.get(slot, gen) orelse return;
            s.phase = .connecting;
            self.states[slot] = .tcp_connecting;
            w.armDeadline(slot, 0, now_ms + w.cfg.connect_timeout_ms);
        } else {
            w.attachTarget(slot, gen, target_fd, .{}) catch {
                sys.closeSocket(target_fd);
                self.abortSession(w, slot, gen);
                return;
            };
            self.sendVlessResponse(w, slot, gen, now_ms);
        }
    }

    fn sendVlessResponse(self: *VlessServer, w: *Worker, slot: u32, gen: u24, now_ms: i64) void {
        const resp = vless_proto.encodeResponse();
        const layer = self.getSecurityLayer(slot);
        const s = w.sessions.get(slot, gen) orelse return;
        const has_pending_101 = if (s.handshake_gen != 0) blk: {
            const hs = w.handshakes.get(s.handshake_slot, s.handshake_gen);
            break :blk if (hs) |h| h.reply_offset < h.reply_len else false;
        } else false;

        if (layer == .plain and self.opts.transport.type != .ws and !has_pending_101) {
            self.states[slot] = if (self.req_cmds[slot] == .udp) .relay_udp else .relay_plain_tcp;
            w.startReplyFlushWithHandler(slot, gen, &resp, now_ms, self);
            return;
        }

        // Framed or TLS session: keep Worker phase as .handshake and route target_fd via .udp_assoc token.
        s.phase = .handshake;
        if (self.req_cmds[slot] == .tcp and s.target_fd != sys.invalid_fd) {
            w.poller.unregister(s.target_fd, s.target_interest);
            w.poller.register(s.target_fd, .{ .read = true }, .{
                .kind = .udp_assoc,
                .role = .target,
                .gen = gen,
                .slot = slot,
            }) catch {
                self.abortSession(w, slot, gen);
                return;
            };
            s.target_interest = .{ .read = true };
        }
        const framing = self.getFraming(slot);
        const framed_resp = framing.encodeWrite(&resp, &self.resp_buf[slot]) catch {
            self.abortSession(w, slot, gen);
            return;
        };
        if (framing.* != .ws) {
            @memcpy(self.resp_buf[slot][0..framed_resp.len], framed_resp);
        }
        self.resp_len[slot] = @intCast(framed_resp.len);
        self.resp_off[slot] = 0;
        self.states[slot] = .sending_response;
        self.flushTlsResponse(w, slot, gen, now_ms);
    }

    fn flushTlsResponse(self: *VlessServer, w: *Worker, slot: u32, gen: u24, now_ms: i64) void {
        const s = w.sessions.get(slot, gen) orelse return;
        const layer = self.getSecurityLayer(slot);
        const pool = self.secPoolPtr();

        if (s.handshake_gen != 0) {
            if (w.handshakes.get(s.handshake_slot, s.handshake_gen)) |hs| {
                while (hs.reply_offset < hs.reply_len) {
                    const wr = layer.write(pool, s.client_fd, hs.reply_buf[hs.reply_offset..hs.reply_len]) catch {
                        self.abortSession(w, slot, gen);
                        return;
                    };
                    switch (wr) {
                        .written => |n| hs.reply_offset += n,
                        .want_write => {
                            w.setInterest(slot, gen, .client, .{ .read = false, .write = true });
                            return;
                        },
                        .want_read => {
                            w.setInterest(slot, gen, .client, .{ .read = true, .write = false });
                            return;
                        },
                    }
                }
            }
        }

        const rlen = self.resp_len[slot];
        while (self.resp_off[slot] < rlen) {
            const wr = layer.write(pool, s.client_fd, self.resp_buf[slot][self.resp_off[slot]..rlen]) catch {
                self.abortSession(w, slot, gen);
                return;
            };
            switch (wr) {
                .written => |n| self.resp_off[slot] += @intCast(n),
                .want_write => {
                    w.setInterest(slot, gen, .client, .{ .read = false, .write = true });
                    return;
                },
                .want_read => {
                    w.setInterest(slot, gen, .client, .{ .read = true, .write = false });
                    return;
                },
            }
        }

        w.cancelDeadline(slot, 0);
        var pending_tmp: [1024]u8 = undefined;
        var plen: usize = 0;
        if (s.handshake_gen != 0) {
            if (w.handshakes.get(s.handshake_slot, s.handshake_gen)) |hs| {
                plen = hs.pending_len;
                if (plen > 0) @memcpy(pending_tmp[0..plen], hs.pending_buf[0..plen]);
            }
            w.handshakes.release(s.handshake_slot, s.handshake_gen) catch {};
            s.handshake_gen = 0;
        }

        if (self.req_cmds[slot] == .udp) {
            self.states[slot] = .relay_udp;
            w.setInterest(slot, gen, .client, .{ .read = true, .write = false });
            if (plen > 0) self.feedUdpClientBytes(w, slot, gen, pending_tmp[0..plen], now_ms);
            return;
        }

        self.states[slot] = .relay_framed_tcp;
        w.setInterest(slot, gen, .client, .{ .read = true, .write = false });
        if (plen > 0) {
            const buf_handle = w.pool.acquire() orelse {
                self.abortSession(w, slot, gen);
                return;
            };
            @memcpy(w.pool.slice(buf_handle)[0..plen], pending_tmp[0..plen]);
            _ = s.lifecycle.onDataRead(.client_to_target, buf_handle, plen) catch {
                w.pool.release(buf_handle) catch {};
                self.abortSession(w, slot, gen);
                return;
            };
            const out = duplex_pump.pumpWrite(sys, s.target_fd, .client_to_target, &s.lifecycle, &w.pool);
            self.applyTlsTargetWriteOutcome(w, slot, gen, out, now_ms);
        }
    }

    fn handleTlsRelayClientEvent(
        self: *VlessServer,
        w: *Worker,
        slot: u32,
        gen: u24,
        ev: poller_mod.ReadyEvent,
        now_ms: i64,
    ) void {
        const s = w.sessions.get(slot, gen) orelse return;
        const layer = self.getSecurityLayer(slot);
        const pool = self.secPoolPtr();
        const framing = self.getFraming(slot);

        if (ev.readable or ev.eof) {
            while (s.lifecycle.canReadSource(.client_to_target)) {
                const handle = w.pool.acquire() orelse break;
                const r = layer.read(pool, s.client_fd, w.pool.slice(handle)) catch {
                    w.pool.release(handle) catch {};
                    self.abortSession(w, slot, gen);
                    return;
                };
                switch (r) {
                    .data => |n| {
                        const switch_vision = if (self.vision_active.len > 0 and self.vision_active[slot] and !self.vision_bypass[slot])
                            self.vision_detectors[slot].feed(w.pool.slice(handle)[0..n]) == .switch_to_bypass_direct
                        else
                            false;
                        if (framing.* != .ws) {
                            const act = s.lifecycle.onDataRead(.client_to_target, handle, n) catch {
                                w.pool.release(handle) catch {};
                                self.abortSession(w, slot, gen);
                                return;
                            };
                            if (act.unregister_source_read) {
                                w.setInterest(slot, gen, .client, .{ .read = false, .write = s.client_interest.write });
                            }
                            const out = duplex_pump.pumpWrite(sys, s.target_fd, .client_to_target, &s.lifecycle, &w.pool);
                            if (out.bytes_written > 0) {
                                if (s.user_record) |rec| {
                                    _ = rec.bytes_up.fetchAdd(out.bytes_written, .monotonic);
                                }
                            }
                            self.applyTlsTargetWriteOutcome(w, slot, gen, out, now_ms);
                            if (switch_vision and w.sessions.get(slot, gen) != null) {
                                self.vision_bypass[slot] = true;
                                self.releaseSecuritySlot(slot);
                                break;
                            }
                        } else {
                            var pong_buf: [ws_mod.MAX_HEADER_LEN + ws_mod.MAX_CONTROL_PAYLOAD]u8 = undefined;
                            const raw_slice = w.pool.slice(handle)[0..n];
                            var off: usize = 0;
                            var client_eof = false;
                            while (off < n) {
                                switch (framing.decodeRead(raw_slice[off..], &pong_buf)) {
                                    .need_more => |c| off += c,
                                    .pong_ignored => |c| off += c,
                                    .send_pong => |p| {
                                        off += p.consumed;
                                        _ = layer.write(pool, s.client_fd, p.frame) catch {};
                                    },
                                    .close => |c| {
                                        off += c;
                                        client_eof = true;
                                        break;
                                    },
                                    .err => {
                                        w.pool.release(handle) catch {};
                                        self.abortSession(w, slot, gen);
                                        return;
                                    },
                                    .data => |d| {
                                        off += d.consumed;
                                        if (d.payload.len > 0) {
                                            const h2 = w.pool.acquire() orelse {
                                                w.pool.release(handle) catch {};
                                                self.abortSession(w, slot, gen);
                                                return;
                                            };
                                            @memcpy(w.pool.slice(h2)[0..d.payload.len], d.payload);
                                            const act = s.lifecycle.onDataRead(.client_to_target, h2, d.payload.len) catch {
                                                w.pool.release(h2) catch {};
                                                w.pool.release(handle) catch {};
                                                self.abortSession(w, slot, gen);
                                                return;
                                            };
                                            if (act.unregister_source_read) {
                                                w.setInterest(slot, gen, .client, .{ .read = false, .write = s.client_interest.write });
                                            }
                                            const out = duplex_pump.pumpWrite(sys, s.target_fd, .client_to_target, &s.lifecycle, &w.pool);
                                            if (out.bytes_written > 0) {
                                                if (s.user_record) |rec| {
                                                    _ = rec.bytes_up.fetchAdd(out.bytes_written, .monotonic);
                                                }
                                            }
                                            self.applyTlsTargetWriteOutcome(w, slot, gen, out, now_ms);
                                            if (w.sessions.get(slot, gen) == null or self.states[slot] != .relay_framed_tcp) {
                                                w.pool.release(handle) catch {};
                                                return;
                                            }
                                        }
                                    },
                                }
                            }
                            w.pool.release(handle) catch {};
                            if (client_eof) {
                                const eof_act = s.lifecycle.onSourceEof(.client_to_target, now_ms);
                                if (eof_act.shutdown_dest_write and s.target_fd != sys.invalid_fd) {
                                    sys.shutdownWrite(s.target_fd);
                                }
                                if (eof_act.session_terminated) {
                                    self.beginTlsClose(w, slot, gen, now_ms);
                                    return;
                                }
                                w.setInterest(slot, gen, .client, .{ .read = false, .write = s.client_interest.write });
                                break;
                            }
                        }
                        if (w.sessions.get(slot, gen) == null or self.states[slot] != .relay_framed_tcp) return;
                    },
                    .eof => {
                        w.pool.release(handle) catch {};
                        const eof_act = s.lifecycle.onSourceEof(.client_to_target, now_ms);
                        if (eof_act.shutdown_dest_write and s.target_fd != sys.invalid_fd) {
                            sys.shutdownWrite(s.target_fd);
                        }
                        if (eof_act.session_terminated) {
                            self.beginTlsClose(w, slot, gen, now_ms);
                            return;
                        }
                        w.setInterest(slot, gen, .client, .{ .read = false, .write = s.client_interest.write });
                        break;
                    },
                    .want_read => {
                        w.pool.release(handle) catch {};
                        break;
                    },
                    .want_write => {
                        w.pool.release(handle) catch {};
                        w.setInterest(slot, gen, .client, .{ .read = s.client_interest.read, .write = true });
                        break;
                    },
                }
            }
        }

        if (w.sessions.get(slot, gen) == null or self.states[slot] != .relay_framed_tcp) return;
        if (ev.writable) {
            self.flushTlsTargetToClient(w, slot, gen, now_ms);
        }
    }

    fn handleTlsRelayTargetEvent(
        self: *VlessServer,
        w: *Worker,
        slot: u32,
        gen: u24,
        ev: poller_mod.ReadyEvent,
        now_ms: i64,
    ) void {
        const s = w.sessions.get(slot, gen) orelse return;
        if (ev.err) {
            self.abortSession(w, slot, gen);
            return;
        }

        if (ev.readable or ev.eof) {
            if (s.lifecycle.canReadSource(.target_to_client)) {
                const handle = w.pool.acquire() orelse {
                    self.setTargetAuxInterest(w, slot, gen, .{ .read = false, .write = s.target_interest.write });
                    return;
                };
                const res = sys.readSocket(s.target_fd, w.pool.slice(handle)) catch {
                    w.pool.release(handle) catch {};
                    self.abortSession(w, slot, gen);
                    return;
                };
                switch (res) {
                    .Ok => |n| {
                        if (n == 0) {
                            w.pool.release(handle) catch {};
                            const eof_act = s.lifecycle.onSourceEof(.target_to_client, now_ms);
                            if (eof_act.session_terminated) {
                                self.beginTlsClose(w, slot, gen, now_ms);
                                return;
                            }
                            self.setTargetAuxInterest(w, slot, gen, .{ .read = false, .write = s.target_interest.write });
                        } else {
                            const act = s.lifecycle.onDataRead(.target_to_client, handle, n) catch {
                                w.pool.release(handle) catch {};
                                self.abortSession(w, slot, gen);
                                return;
                            };
                            if (act.unregister_source_read) {
                                self.setTargetAuxInterest(w, slot, gen, .{ .read = false, .write = s.target_interest.write });
                            }
                            self.flushTlsTargetToClient(w, slot, gen, now_ms);
                        }
                    },
                    .Eof => {
                        w.pool.release(handle) catch {};
                        const eof_act = s.lifecycle.onSourceEof(.target_to_client, now_ms);
                        if (eof_act.session_terminated) {
                            self.beginTlsClose(w, slot, gen, now_ms);
                            return;
                        }
                        self.setTargetAuxInterest(w, slot, gen, .{ .read = false, .write = s.target_interest.write });
                    },
                    .WouldBlock => {
                        w.pool.release(handle) catch {};
                        if (ev.eof) {
                            const eof_act = s.lifecycle.onSourceEof(.target_to_client, now_ms);
                            if (eof_act.session_terminated) {
                                self.beginTlsClose(w, slot, gen, now_ms);
                                return;
                            }
                            self.setTargetAuxInterest(w, slot, gen, .{ .read = false, .write = s.target_interest.write });
                        }
                    },
                    .Reset => {
                        w.pool.release(handle) catch {};
                        self.abortSession(w, slot, gen);
                        return;
                    },
                }
            }
        }

        if (w.sessions.get(slot, gen) == null or self.states[slot] != .relay_framed_tcp) return;
        if (ev.writable) {
            const out = duplex_pump.pumpWrite(sys, s.target_fd, .client_to_target, &s.lifecycle, &w.pool);
            if (out.bytes_written > 0) {
                if (s.user_record) |rec| {
                    _ = rec.bytes_up.fetchAdd(out.bytes_written, .monotonic);
                }
            }
            self.applyTlsTargetWriteOutcome(w, slot, gen, out, now_ms);
        }
    }

    fn flushTlsTargetToClient(self: *VlessServer, w: *Worker, slot: u32, gen: u24, now_ms: i64) void {
        const s = w.sessions.get(slot, gen) orelse return;
        const layer = self.getSecurityLayer(slot);
        const pool = self.secPoolPtr();
        const is_ws = self.opts.transport.type == .ws;
        const d_idx = @backingInt(tcp_lifecycle.Direction.target_to_client);

        while (s.lifecycle.queues[d_idx].peek(&w.pool)) |slice| {
            if (is_ws) {
                if (self.ws_tx_rem[slot] == 0) {
                    const hlen = ws_mod.encodeFrameHeader(&self.ws_tx_hdr[slot], true, .binary, slice.len, null) catch {
                        self.abortSession(w, slot, gen);
                        return;
                    };
                    self.ws_tx_hdr_len[slot] = @intCast(hlen);
                    self.ws_tx_hdr_off[slot] = 0;
                    self.ws_tx_rem[slot] = @intCast(slice.len);
                }
                while (self.ws_tx_hdr_off[slot] < self.ws_tx_hdr_len[slot]) {
                    const wr = layer.write(pool, s.client_fd, self.ws_tx_hdr[slot][self.ws_tx_hdr_off[slot]..self.ws_tx_hdr_len[slot]]) catch {
                        self.abortSession(w, slot, gen);
                        return;
                    };
                    switch (wr) {
                        .written => |n| self.ws_tx_hdr_off[slot] += @intCast(n),
                        .want_write => {
                            w.setInterest(slot, gen, .client, .{ .read = s.client_interest.read, .write = true });
                            return;
                        },
                        .want_read => {
                            w.setInterest(slot, gen, .client, .{ .read = true, .write = s.client_interest.write });
                            return;
                        },
                    }
                }
            }

            const to_write = if (is_ws) slice[0..@min(slice.len, self.ws_tx_rem[slot])] else slice;
            const switch_vision = if (self.vision_active.len > 0 and self.vision_active[slot] and !self.vision_bypass[slot])
                self.vision_detectors[slot].feed(to_write) == .switch_to_bypass_direct
            else
                false;
            const wr = layer.write(pool, s.client_fd, to_write) catch {
                self.abortSession(w, slot, gen);
                return;
            };
            switch (wr) {
                .written => |n| {
                    if (n == 0) {
                        self.abortSession(w, slot, gen);
                        return;
                    }
                    if (s.user_record) |rec| {
                        _ = rec.bytes_down.fetchAdd(n, .monotonic);
                    }
                    if (is_ws) self.ws_tx_rem[slot] -= @intCast(n);
                    const res = s.lifecycle.onDestWrite(.target_to_client, n) catch {
                        self.abortSession(w, slot, gen);
                        return;
                    };
                    if (res.consumed_handle) |h| w.pool.release(h) catch {};
                    if (res.action.resume_source_read and s.target_fd != sys.invalid_fd) {
                        self.setTargetAuxInterest(w, slot, gen, .{ .read = true, .write = s.target_interest.write });
                    }
                    if (res.action.session_terminated) {
                        self.beginTlsClose(w, slot, gen, now_ms);
                        return;
                    }
                    if (res.action.shutdown_dest_write) {
                        self.beginTlsClose(w, slot, gen, now_ms);
                        return;
                    }
                    if (switch_vision and n == to_write.len) {
                        self.vision_bypass[slot] = true;
                        self.releaseSecuritySlot(slot);
                        return;
                    }
                },
                .want_write => {
                    w.setInterest(slot, gen, .client, .{ .read = s.client_interest.read, .write = true });
                    return;
                },
                .want_read => {
                    w.setInterest(slot, gen, .client, .{ .read = true, .write = s.client_interest.write });
                    return;
                },
            }
        }
        w.setInterest(slot, gen, .client, .{ .read = s.client_interest.read, .write = false });
    }

    fn applyTlsTargetWriteOutcome(
        self: *VlessServer,
        w: *Worker,
        slot: u32,
        gen: u24,
        out: duplex_pump.PumpOutcome,
        now_ms: i64,
    ) void {
        if (out.aborted) {
            self.abortSession(w, slot, gen);
            return;
        }
        if (out.terminated) {
            self.beginTlsClose(w, slot, gen, now_ms);
            return;
        }
        const s = w.sessions.get(slot, gen) orelse return;
        if (out.resume_source_read) {
            w.setInterest(slot, gen, .client, .{ .read = true, .write = s.client_interest.write });
        }
        if (out.want_dest_write) {
            self.setTargetAuxInterest(w, slot, gen, .{ .read = s.target_interest.read, .write = true });
        } else if (out.unregister_dest_write) {
            self.setTargetAuxInterest(w, slot, gen, .{ .read = s.target_interest.read, .write = false });
        }
    }

    fn setTargetAuxInterest(self: *VlessServer, w: *Worker, slot: u32, gen: u24, next: poller_mod.Interest) void {
        const s = w.sessions.get(slot, gen) orelse return;
        if (s.target_fd == sys.invalid_fd or s.target_interest == next) return;
        w.poller.modify(s.target_fd, s.target_interest, next, .{
            .kind = .udp_assoc,
            .role = .target,
            .gen = gen,
            .slot = slot,
        }) catch {
            self.abortSession(w, slot, gen);
            return;
        };
        s.target_interest = next;
    }

    fn handleUdpClientEvent(
        self: *VlessServer,
        w: *Worker,
        slot: u32,
        gen: u24,
        ev: poller_mod.ReadyEvent,
        now_ms: i64,
    ) void {
        const s = w.sessions.get(slot, gen) orelse return;
        const layer = self.getSecurityLayer(slot);

        if (ev.readable or ev.eof) {
            var buf: [4096]u8 = undefined;
            while (true) {
                if (layer == .tls or layer == .reality) {
                    const r = layer.read(&self.sec_pool.?, s.client_fd, &buf) catch {
                        self.abortSession(w, slot, gen);
                        return;
                    };
                    switch (r) {
                        .data => |n| self.feedUdpClientBytes(w, slot, gen, buf[0..n], now_ms),
                        .eof => {
                            self.beginTlsClose(w, slot, gen, now_ms);
                            return;
                        },
                        .want_read => break,
                        .want_write => {
                            w.setInterest(slot, gen, .client, .{ .read = s.client_interest.read, .write = true });
                            break;
                        },
                    }
                } else {
                    const r = sys.readSocket(s.client_fd, &buf) catch {
                        self.abortSession(w, slot, gen);
                        return;
                    };
                    switch (r) {
                        .Ok => |n| {
                            if (n == 0) {
                                self.abortSession(w, slot, gen);
                                return;
                            }
                            self.feedUdpClientBytes(w, slot, gen, buf[0..n], now_ms);
                        },
                        .Eof, .Reset => {
                            self.abortSession(w, slot, gen);
                            return;
                        },
                        .WouldBlock => {
                            if (ev.eof) {
                                self.abortSession(w, slot, gen);
                                return;
                            }
                            break;
                        },
                    }
                }
                if (w.sessions.get(slot, gen) == null or self.states[slot] != .relay_udp) return;
            }
        }

        if (w.sessions.get(slot, gen) == null or self.states[slot] != .relay_udp) return;
        if (ev.writable) {
            self.flushUdpToClient(w, slot, gen);
        }
    }

    fn feedUdpClientBytes(self: *VlessServer, w: *Worker, slot: u32, gen: u24, data: []const u8, _: i64) void {
        const ust = self.udp_table.get(self.udp_slot[slot], self.udp_gen[slot]) orelse {
            self.abortSession(w, slot, gen);
            return;
        };
        var off: usize = 0;
        while (off < data.len) {
            switch (ust.decoder.feed(data[off..])) {
                .need_more => return,
                .err => {
                    self.abortSession(w, slot, gen);
                    return;
                },
                .frame => |f| {
                    off += f.consumed;
                    if (sys.sendTo(ust.udp_fd, f.payload, ust.target_sa.asSockAddr(), ust.target_sa.len)) |_| {
                        if (w.sessions.get(slot, gen)) |s| {
                            if (s.user_record) |rec| {
                                _ = rec.bytes_up.fetchAdd(f.payload.len, .monotonic);
                            }
                        }
                    } else |_| {}
                },
            }
        }
    }

    fn handleUdpTargetEvent(
        self: *VlessServer,
        w: *Worker,
        slot: u32,
        gen: u24,
        ev: poller_mod.ReadyEvent,
        _: i64,
    ) void {
        if (!ev.readable) return;
        const s = w.sessions.get(slot, gen) orelse return;
        const ust = self.udp_table.get(self.udp_slot[slot], self.udp_gen[slot]) orelse return;

        var dgram_buf: [vless_proto.MAX_UDP_PAYLOAD_LEN]u8 = undefined;
        var count: usize = 0;
        while (count < MAX_UDP_DATAGRAMS_PER_EVENT) : (count += 1) {
            const rr = sys.recvFrom(ust.udp_fd, &dgram_buf) catch return;
            switch (rr) {
                .Ok => |ok| {
                    const block_handle = w.pool.acquire() orelse continue;
                    const frame_len = vless_proto.encodeUdpFrame(dgram_buf[0..ok.len], w.pool.slice(block_handle)) catch {
                        w.pool.release(block_handle) catch {};
                        continue;
                    };
                    _ = s.lifecycle.onDataRead(.target_to_client, block_handle, frame_len) catch {
                        w.pool.release(block_handle) catch {};
                        continue;
                    };
                },
                .WouldBlock => break,
                .Truncated => continue,
            }
        }
        self.flushUdpToClient(w, slot, gen);
    }

    fn flushUdpToClient(self: *VlessServer, w: *Worker, slot: u32, gen: u24) void {
        const s = w.sessions.get(slot, gen) orelse return;
        const layer = self.getSecurityLayer(slot);
        const d_idx = @backingInt(tcp_lifecycle.Direction.target_to_client);

        while (s.lifecycle.queues[d_idx].peek(&w.pool)) |slice| {
            if (layer == .tls or layer == .reality) {
                const wr = layer.write(&self.sec_pool.?, s.client_fd, slice) catch {
                    self.abortSession(w, slot, gen);
                    return;
                };
                switch (wr) {
                    .written => |n| {
                        if (s.user_record) |rec| {
                            _ = rec.bytes_down.fetchAdd(n, .monotonic);
                        }
                        const res = s.lifecycle.onDestWrite(.target_to_client, n) catch {
                            self.abortSession(w, slot, gen);
                            return;
                        };
                        if (res.consumed_handle) |h| w.pool.release(h) catch {};
                    },
                    .want_write => {
                        w.setInterest(slot, gen, .client, .{ .read = s.client_interest.read, .write = true });
                        return;
                    },
                    .want_read => {
                        w.setInterest(slot, gen, .client, .{ .read = true, .write = s.client_interest.write });
                        return;
                    },
                }
            } else {
                const wr = sys.writeSocket(s.client_fd, slice) catch {
                    self.abortSession(w, slot, gen);
                    return;
                };
                switch (wr) {
                    .Ok => |n| {
                        if (n == 0) {
                            self.abortSession(w, slot, gen);
                            return;
                        }
                        if (s.user_record) |rec| {
                            _ = rec.bytes_down.fetchAdd(n, .monotonic);
                        }
                        const res = s.lifecycle.onDestWrite(.target_to_client, n) catch {
                            self.abortSession(w, slot, gen);
                            return;
                        };
                        if (res.consumed_handle) |h| w.pool.release(h) catch {};
                    },
                    .WouldBlock => {
                        w.setInterest(slot, gen, .client, .{ .read = s.client_interest.read, .write = true });
                        return;
                    },
                    .BrokenPipe, .Reset => {
                        self.abortSession(w, slot, gen);
                        return;
                    },
                }
            }
        }
        w.setInterest(slot, gen, .client, .{ .read = s.client_interest.read, .write = false });
    }

    fn processDnsResults(
        self: *VlessServer,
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
                self.connectTarget(w, slot, gen, ep, now_ms);
            } else if (res.status == .resolved and res.addr_count == 0 and !pending.tried_fallback) {
                self.pending_dns[slot].?.tried_fallback = true;
                const next_qtype: dns_resolver.RecordType = if (res.qtype == .a) .aaaa else .a;
                if (self.dns) |*resolver| {
                    _ = resolver.resolveUser(pending.domain.slice(), next_qtype, now_ms, res.user_data) catch {
                        self.pending_dns[slot] = null;
                        self.abortSession(w, slot, gen);
                    };
                }
            } else {
                self.pending_dns[slot] = null;
                self.abortSession(w, slot, gen);
            }
        }
    }

    fn storePending(self: *VlessServer, w: *Worker, slot: u32, gen: u24, data: []const u8) bool {
        _ = self;
        if (data.len == 0) return true;
        const s = w.sessions.get(slot, gen) orelse return false;
        const hs = w.handshakes.get(s.handshake_slot, s.handshake_gen) orelse return false;
        if (data.len > hs.pending_buf.len) return false;
        @memcpy(hs.pending_buf[0..data.len], data);
        hs.pending_len = @intCast(data.len);
        return true;
    }

    fn appendPending(self: *VlessServer, w: *Worker, slot: u32, gen: u24, data: []const u8) bool {
        _ = self;
        if (data.len == 0) return true;
        const s = w.sessions.get(slot, gen) orelse return false;
        const hs = w.handshakes.get(s.handshake_slot, s.handshake_gen) orelse return false;
        if (hs.pending_len + data.len > hs.pending_buf.len) return false;
        @memcpy(hs.pending_buf[hs.pending_len .. hs.pending_len + data.len], data);
        hs.pending_len += @intCast(data.len);
        return true;
    }
};

fn isAuthorizedUuid(users: []const [16]u8, candidate: [16]u8) bool {
    var matched: u8 = 0;
    for (users) |u| {
        if (vless_proto.eqlUuid(u, candidate)) matched |= 1;
    }
    return matched != 0;
}

pub const OutboundState = enum {
    idle,
    connecting,
    tls_handshake,
    transport_handshake_send,
    transport_handshake_recv,
    sending_req,
    reading_resp,
    ready,
    closing_tls,
    closed,
};

/// Non-blocking VLESS v0 outbound connection state machine (Raw, HTTPUpgrade, WS; Plain or TLS).
pub const VlessOutboundConn = struct {
    fd: sys.Fd = sys.invalid_fd,
    interest: poller_mod.Interest = .{},
    sec: SecurityLayer = .plain,
    vision_active: bool = false,
    vision_detector: vision.InnerTlsDetector = .{},
    framing: framing_mod.TransportFraming = .raw,
    transport_opts: framing_mod.TransportOptions = .{},
    state: OutboundState = .idle,
    hs_buf: [1024]u8 = undefined,
    hs_len: usize = 0,
    hs_off: usize = 0,
    req_buf: [vless_proto.MAX_REQUEST_LEN + ws_mod.MAX_HEADER_LEN]u8 = undefined,
    req_len: usize = 0,
    req_off: usize = 0,
    resp_buf: [2]u8 = undefined,
    resp_len: usize = 0,
    pending_buf: [4096]u8 = undefined,
    pending_off: usize = 0,
    pending_len: usize = 0,
    ws_tx_hdr: [ws_mod.MAX_HEADER_LEN]u8 = undefined,
    ws_tx_hdr_len: u8 = 0,
    ws_tx_hdr_off: u8 = 0,
    ws_tx_mask: [4]u8 = .{ 0, 0, 0, 0 },
    ws_tx_mask_off: u2 = 0,
    ws_tx_rem: usize = 0,

    pub fn startConnect(
        self: *VlessOutboundConn,
        pool: ?*SecurityPool,
        poller: *poller_mod.Poller,
        token: poller_mod.EventToken,
        target_ep: address.Endpoint,
        cmd: vless_proto.Command,
        opts: VlessOutboundOptions,
    ) !void {
        const srv_info = l4_tcp.endpointToSockAddr(opts.server_addr) orelse return VlessAdapterError.InvalidServerAddress;
        self.transport_opts = opts.transport;
        self.framing = framing_mod.TransportFraming.init(.client, opts.transport);
        self.hs_len = 0;
        self.hs_off = 0;
        self.pending_off = 0;
        self.pending_len = 0;
        self.ws_tx_hdr_len = 0;
        self.ws_tx_hdr_off = 0;
        self.ws_tx_rem = 0;
        self.vision_active = opts.vision;
        self.vision_detector = .{};

        if (opts.vision) {
            try vision.validateCommand(@backingInt(cmd));
        }

        const addons = if (opts.vision)
            try vision.Addons.fromFlow(vision.FLOW_XTLS_RPRX_VISION)
        else
            vision.Addons{};

        var raw_req: [vless_proto.MAX_REQUEST_LEN + 255]u8 = undefined;
        const req_slice = try vless_proto.encodeRequest(&raw_req, .{
            .uuid = opts.uuid,
            .command = cmd,
            .endpoint = target_ep,
            .addons = addons,
        });

        var early_data: []const u8 = &.{};
        if (opts.transport.type == .ws and opts.transport.max_early_data > 0 and req_slice.len <= opts.transport.max_early_data) {
            early_data = req_slice;
            self.req_len = 0;
            self.req_off = 0;
        } else if (opts.transport.type == .ws) {
            const framed = try self.framing.encodeWrite(req_slice, &self.req_buf);
            self.req_len = framed.len;
            self.req_off = 0;
        } else {
            @memcpy(self.req_buf[0..req_slice.len], req_slice);
            self.req_len = req_slice.len;
            self.req_off = 0;
        }
        self.resp_len = 0;

        if (opts.transport.type != .raw) {
            var eff_opts = opts.transport;
            if (eff_opts.host == null) {
                eff_opts.host = opts.tls.sni orelse switch (opts.server_addr.addr) {
                    .domain => |d| d.slice(),
                    else => "localhost",
                };
            }
            const hs_slice = try self.framing.buildClientHandshake(eff_opts, early_data, &self.hs_buf);
            self.hs_len = hs_slice.len;
        }

        const fd = try sys.createNonBlockingTcpSocket(srv_info.family);
        errdefer sys.closeSocket(fd);
        try l4_tcp.applyDirectOptions(fd, opts.direct_opts);
        sys.setTcpNoDelay(fd, true) catch {};

        const conn_res = try sys.connectNonBlocking(fd, srv_info.sa.asSockAddr(), srv_info.sa.len);
        self.fd = fd;

        if (conn_res == .InProgress) {
            try poller.register(fd, .{ .write = true }, token);
            self.interest = .{ .write = true };
            self.state = .connecting;
        } else {
            try self.onTcpConnected(pool, poller, token, opts);
        }
    }

    pub fn deinit(self: *VlessOutboundConn, pool: ?*SecurityPool, poller: *poller_mod.Poller) void {
        if (self.sec == .tls or self.sec == .reality) {
            if (pool) |p| self.sec.deinit(p);
            self.sec = .plain;
        }
        if (self.fd != sys.invalid_fd) {
            poller.unregister(self.fd, self.interest);
            sys.closeSocket(self.fd);
            self.fd = sys.invalid_fd;
        }
        self.interest = .{};
        self.state = .closed;
    }

    pub fn stepHandshakeOrSetup(
        self: *VlessOutboundConn,
        pool: ?*SecurityPool,
        poller: *poller_mod.Poller,
        token: poller_mod.EventToken,
        opts: VlessOutboundOptions,
        now_ms: i64,
    ) !OutboundState {
        switch (self.state) {
            .connecting => {
                const ok = sys.getSocketError(self.fd) catch false;
                if (!ok) return error.ConnectionRefused;
                try self.onTcpConnected(pool, poller, token, opts);
                return self.state;
            },
            .tls_handshake => {
                try self.driveTlsHandshake(pool, poller, token);
                return self.state;
            },
            .transport_handshake_send => {
                try self.driveTransportSend(pool, poller, token);
                return self.state;
            },
            .transport_handshake_recv => {
                try self.driveTransportRecv(pool, poller, token);
                return self.state;
            },
            .sending_req => {
                try self.driveSendReq(pool, poller, token);
                return self.state;
            },
            .reading_resp => {
                try self.driveReadResp(pool, poller, token);
                return self.state;
            },
            .closing_tls => {
                _ = try self.stepClose(pool, poller, token, now_ms);
                return self.state;
            },
            else => return self.state,
        }
    }

    pub fn read(self: *VlessOutboundConn, pool: ?*SecurityPool, out: []u8) !security.ReadStep {
        const p: *SecurityPool = if (self.sec == .tls or self.sec == .reality) pool.? else undefined;
        if (self.framing != .ws) {
            if (self.pending_off < self.pending_len) {
                const avail = self.pending_len - self.pending_off;
                const take = @min(out.len, avail);
                @memcpy(out[0..take], self.pending_buf[self.pending_off .. self.pending_off + take]);
                self.pending_off += take;
                if (self.pending_off == self.pending_len) {
                    self.pending_off = 0;
                    self.pending_len = 0;
                }
                return .{ .data = take };
            }
            const res = try self.sec.read(p, self.fd, out);
            if (res == .data and self.state == .ready and self.vision_active and self.sec != .bypass_direct) {
                if (self.vision_detector.feed(out[0..res.data]) == .switch_to_bypass_direct) {
                    self.sec.deinit(p);
                    self.sec = .bypass_direct;
                }
            }
            return res;
        }

        while (true) {
            if (self.pending_off < self.pending_len) {
                const avail = self.pending_len - self.pending_off;
                const slice_len = @min(avail, out.len);
                var pong_buf: [ws_mod.MAX_HEADER_LEN + ws_mod.MAX_CONTROL_PAYLOAD]u8 = undefined;
                switch (self.framing.decodeRead(self.pending_buf[self.pending_off .. self.pending_off + slice_len], &pong_buf)) {
                    .need_more => |c| {
                        self.pending_off += c;
                        if (self.pending_off < self.pending_len) {
                            const rem = self.pending_len - self.pending_off;
                            std.mem.copyForwards(u8, self.pending_buf[0..rem], self.pending_buf[self.pending_off..self.pending_len]);
                            self.pending_off = 0;
                            self.pending_len = rem;
                        } else {
                            self.pending_off = 0;
                            self.pending_len = 0;
                        }
                    },
                    .pong_ignored => |c| self.pending_off += c,
                    .send_pong => |pong| {
                        self.pending_off += pong.consumed;
                        _ = self.sec.write(p, self.fd, pong.frame) catch {};
                    },
                    .close => |c| {
                        self.pending_off += c;
                        return .eof;
                    },
                    .err => return error.InvalidWsFrame,
                    .data => |d| {
                        self.pending_off += d.consumed;
                        if (self.pending_off == self.pending_len) {
                            self.pending_off = 0;
                            self.pending_len = 0;
                        }
                        if (d.payload.len > 0) {
                            @memcpy(out[0..d.payload.len], d.payload);
                            return .{ .data = d.payload.len };
                        }
                    },
                }
                continue;
            }

            const rr = try self.sec.read(p, self.fd, &self.pending_buf);
            switch (rr) {
                .data => |n| {
                    self.pending_off = 0;
                    self.pending_len = n;
                },
                .eof => return .eof,
                .want_read => return .want_read,
                .want_write => return .want_write,
            }
        }
    }

    pub fn write(self: *VlessOutboundConn, pool: ?*SecurityPool, data: []const u8) !security.WriteStep {
        const p: *SecurityPool = if (self.sec == .tls or self.sec == .reality) pool.? else undefined;
        if (self.framing != .ws) {
            const switch_vision = if (self.vision_active and self.sec != .bypass_direct)
                self.vision_detector.feed(data) == .switch_to_bypass_direct
            else
                false;
            const wr = try self.sec.write(p, self.fd, data);
            if (switch_vision and wr == .written and wr.written == data.len) {
                self.sec.deinit(p);
                self.sec = .bypass_direct;
            }
            return wr;
        }
        if (data.len == 0) return .{ .written = 0 };

        if (self.ws_tx_rem == 0) {
            const chunk_len = @min(data.len, 16384);
            ws_mod.fillRandom(&self.ws_tx_mask);
            const hlen = try ws_mod.encodeFrameHeader(&self.ws_tx_hdr, true, .binary, chunk_len, self.ws_tx_mask);
            self.ws_tx_hdr_len = @intCast(hlen);
            self.ws_tx_hdr_off = 0;
            self.ws_tx_mask_off = 0;
            self.ws_tx_rem = chunk_len;
        }

        while (self.ws_tx_hdr_off < self.ws_tx_hdr_len) {
            const wr = try self.sec.write(p, self.fd, self.ws_tx_hdr[self.ws_tx_hdr_off..self.ws_tx_hdr_len]);
            switch (wr) {
                .written => |n| self.ws_tx_hdr_off += @intCast(n),
                .want_read => return .want_read,
                .want_write => return .want_write,
            }
        }

        const take = @min(data.len, self.ws_tx_rem);
        var masked: [4096]u8 = undefined;
        const c = @min(take, masked.len);
        @memcpy(masked[0..c], data[0..c]);
        ws_mod.applyMask(masked[0..c], self.ws_tx_mask, self.ws_tx_mask_off);

        const wr = try self.sec.write(p, self.fd, masked[0..c]);
        switch (wr) {
            .written => |n| {
                self.ws_tx_mask_off +%= @truncate(n & 3);
                self.ws_tx_rem -= n;
                return .{ .written = n };
            },
            .want_read => return .want_read,
            .want_write => return .want_write,
        }
    }

    pub fn stepClose(
        self: *VlessOutboundConn,
        pool: ?*SecurityPool,
        poller: *poller_mod.Poller,
        token: poller_mod.EventToken,
        now_ms: i64,
    ) !bool {
        if (self.sec != .tls and self.sec != .reality) {
            self.deinit(pool, poller);
            return true;
        }
        self.state = .closing_tls;
        const p = pool orelse {
            self.deinit(pool, poller);
            return true;
        };
        const cs = self.sec.closeNotifyStep(p, now_ms) catch {
            self.deinit(pool, poller);
            return true;
        };
        switch (cs) {
            .closed, .timed_out => {
                self.deinit(pool, poller);
                return true;
            },
            .want_read => {
                try self.setInterest(poller, token, .{ .read = true, .write = false });
                return false;
            },
            .want_write => {
                try self.setInterest(poller, token, .{ .read = false, .write = true });
                return false;
            },
        }
    }

    fn onTcpConnected(
        self: *VlessOutboundConn,
        pool: ?*SecurityPool,
        poller: *poller_mod.Poller,
        token: poller_mod.EventToken,
        opts: VlessOutboundOptions,
    ) !void {
        if (opts.reality.enabled) {
            const p = pool orelse return VlessAdapterError.TlsDisabled;
            const sni = if (opts.reality.server_name.len > 0) opts.reality.server_name else switch (opts.server_addr.addr) {
                .domain => |d| d.slice(),
                else => "",
            };
            self.sec = try SecurityLayer.initRealityClient(p, .{
                .config = .{
                    .server_public_key = opts.reality.public_key,
                    .short_id = opts.reality.short_id,
                    .server_name = sni,
                    .fingerprint = opts.reality.fingerprint,
                    .cipher_suite = opts.reality.cipher_suite,
                    .mldsa65_public_key = opts.reality.mldsa65_public_key,
                },
                .bio = .{ .fd = self.fd },
            });
            self.state = .tls_handshake;
            try self.driveTlsHandshake(pool, poller, token);
        } else if (opts.tls.enabled) {
            const p = pool orelse return VlessAdapterError.TlsDisabled;
            const sni = opts.tls.sni orelse switch (opts.server_addr.addr) {
                .domain => |d| d.slice(),
                else => null,
            };
            self.sec = try SecurityLayer.initTlsClient(p, .{
                .server_name = sni,
                .alpn_protocols = opts.tls.alpn_protocols,
                .ca_bundle_path = opts.tls.ca_bundle_path,
                .ca_bundle_pem = opts.tls.ca_bundle_pem,
                .use_system_ca = opts.tls.use_system_ca,
                .bio = .{ .fd = self.fd },
            });
            self.state = .tls_handshake;
            try self.driveTlsHandshake(pool, poller, token);
        } else {
            self.sec = .plain;
            if (self.framing != .raw) {
                self.state = .transport_handshake_send;
                try self.driveTransportSend(pool, poller, token);
            } else {
                self.state = .sending_req;
                try self.driveSendReq(pool, poller, token);
            }
        }
    }

    fn driveTlsHandshake(
        self: *VlessOutboundConn,
        pool: ?*SecurityPool,
        poller: *poller_mod.Poller,
        token: poller_mod.EventToken,
    ) !void {
        const hs = try self.sec.handshakeStep(pool.?);
        switch (hs) {
            .want_read => try self.setInterest(poller, token, .{ .read = true, .write = false }),
            .want_write => try self.setInterest(poller, token, .{ .read = false, .write = true }),
            .fallback_to_dest => return error.HandshakeFailed,
            .complete => {
                if (self.framing != .raw) {
                    self.state = .transport_handshake_send;
                    try self.driveTransportSend(pool, poller, token);
                } else {
                    self.state = .sending_req;
                    try self.driveSendReq(pool, poller, token);
                }
            },
        }
    }

    fn driveTransportSend(
        self: *VlessOutboundConn,
        pool: ?*SecurityPool,
        poller: *poller_mod.Poller,
        token: poller_mod.EventToken,
    ) !void {
        const p: *SecurityPool = if (self.sec == .tls or self.sec == .reality) pool.? else undefined;
        while (self.hs_off < self.hs_len) {
            const wr = try self.sec.write(p, self.fd, self.hs_buf[self.hs_off..self.hs_len]);
            switch (wr) {
                .written => |n| {
                    if (n == 0) return error.BrokenPipe;
                    self.hs_off += n;
                },
                .want_write => {
                    try self.setInterest(poller, token, .{ .read = false, .write = true });
                    return;
                },
                .want_read => {
                    try self.setInterest(poller, token, .{ .read = true, .write = false });
                    return;
                },
            }
        }
        self.state = .transport_handshake_recv;
        try self.driveTransportRecv(pool, poller, token);
    }

    fn driveTransportRecv(
        self: *VlessOutboundConn,
        pool: ?*SecurityPool,
        poller: *poller_mod.Poller,
        token: poller_mod.EventToken,
    ) !void {
        const p: *SecurityPool = if (self.sec == .tls or self.sec == .reality) pool.? else undefined;
        var buf: [2048]u8 = undefined;
        while (true) {
            const rr = try self.sec.read(p, self.fd, &buf);
            switch (rr) {
                .data => |n| {
                    switch (self.framing.feedHandshake(buf[0..n], self.transport_opts, &.{}, null)) {
                        .need_more => continue,
                        .err => return error.TransportHandshakeFailed,
                        .reject => return error.TransportHandshakeFailed,
                        .done => |d| {
                            const leftover = buf[d.consumed..n];
                            if (leftover.len > 0) {
                                @memcpy(self.pending_buf[0..leftover.len], leftover);
                                self.pending_off = 0;
                                self.pending_len = leftover.len;
                            }
                            self.state = .sending_req;
                            try self.driveSendReq(pool, poller, token);
                            return;
                        },
                    }
                },
                .eof => return error.UnexpectedEof,
                .want_read => {
                    try self.setInterest(poller, token, .{ .read = true, .write = false });
                    return;
                },
                .want_write => {
                    try self.setInterest(poller, token, .{ .read = false, .write = true });
                    return;
                },
            }
        }
    }

    fn driveSendReq(
        self: *VlessOutboundConn,
        pool: ?*SecurityPool,
        poller: *poller_mod.Poller,
        token: poller_mod.EventToken,
    ) !void {
        const p: *SecurityPool = if (self.sec == .tls or self.sec == .reality) pool.? else undefined;
        while (self.req_off < self.req_len) {
            const wr = try self.sec.write(p, self.fd, self.req_buf[self.req_off..self.req_len]);
            switch (wr) {
                .written => |n| {
                    if (n == 0) return error.BrokenPipe;
                    self.req_off += n;
                },
                .want_write => {
                    try self.setInterest(poller, token, .{ .read = false, .write = true });
                    return;
                },
                .want_read => {
                    try self.setInterest(poller, token, .{ .read = true, .write = false });
                    return;
                },
            }
        }
        self.state = .reading_resp;
        try self.driveReadResp(pool, poller, token);
    }

    fn driveReadResp(
        self: *VlessOutboundConn,
        pool: ?*SecurityPool,
        poller: *poller_mod.Poller,
        token: poller_mod.EventToken,
    ) !void {
        while (self.resp_len < 2) {
            const rr = try self.read(pool, self.resp_buf[self.resp_len..]);
            switch (rr) {
                .data => |n| {
                    self.resp_len += n;
                    switch (vless_proto.parseResponse(self.resp_buf[0..self.resp_len])) {
                        .need_more => continue,
                        .err => return error.InvalidVlessResponse,
                        .done => {
                            self.state = .ready;
                            try self.setInterest(poller, token, .{ .read = true, .write = false });
                            return;
                        },
                    }
                },
                .eof => return error.UnexpectedEof,
                .want_read => {
                    try self.setInterest(poller, token, .{ .read = true, .write = false });
                    return;
                },
                .want_write => {
                    try self.setInterest(poller, token, .{ .read = false, .write = true });
                    return;
                },
            }
        }
    }

    fn setInterest(
        self: *VlessOutboundConn,
        poller: *poller_mod.Poller,
        token: poller_mod.EventToken,
        next: poller_mod.Interest,
    ) !void {
        if (self.fd == sys.invalid_fd or self.interest == next) return;
        if (self.interest.read or self.interest.write) {
            try poller.modify(self.fd, self.interest, next, token);
        } else {
            try poller.register(self.fd, next, token);
        }
        self.interest = next;
    }
};

/// L4 TCP listener forwarding accepted connections through a VLESS outbound server.
pub const VlessForwardServer = struct {
    allocator: std.mem.Allocator,
    worker: Worker,
    target: address.Endpoint,
    opts: VlessOutboundOptions,
    sec_pool: ?SecurityPool,
    conns: []VlessOutboundConn,
    gens: []u24,
    active_flags: []bool,

    pub fn init(
        allocator: std.mem.Allocator,
        listener_fd: sys.Fd,
        target: address.Endpoint,
        cfg: WorkerConfig,
        opts: VlessOutboundOptions,
    ) !VlessForwardServer {
        switch (opts.server_addr.addr) {
            .ipv4, .ipv6 => {},
            .domain => return VlessAdapterError.InvalidServerAddress,
        }
        if (opts.tls.enabled and !opts.reality.enabled and !security_pool.tls_enabled) return security.SecurityError.TlsDisabled;

        var worker = try Worker.init(allocator, listener_fd, cfg);
        errdefer worker.deinit(allocator);

        var sec_pool: ?SecurityPool = null;
        if (opts.tls.enabled or opts.reality.enabled) {
            sec_pool = try SecurityPool.initFromBudgets(allocator, cfg.budgets);
        }
        errdefer if (sec_pool) |*p| p.deinit();

        const cap: usize = cfg.budgets.tcp_sessions;
        const conns = try allocator.alloc(VlessOutboundConn, cap);
        errdefer allocator.free(conns);
        @memset(conns, .{});

        const gens = try allocator.alloc(u24, cap);
        errdefer allocator.free(gens);
        @memset(gens, 0);

        const active_flags = try allocator.alloc(bool, cap);
        errdefer allocator.free(active_flags);
        @memset(active_flags, false);

        return .{
            .allocator = allocator,
            .worker = worker,
            .target = target,
            .opts = opts,
            .sec_pool = sec_pool,
            .conns = conns,
            .gens = gens,
            .active_flags = active_flags,
        };
    }

    pub fn deinit(self: *VlessForwardServer) void {
        for (self.active_flags, 0..) |act, idx| {
            if (act) {
                const slot: u32 = @intCast(idx);
                self.conns[slot].deinit(if (self.sec_pool) |*p| p else null, &self.worker.poller);
                self.active_flags[slot] = false;
            }
        }
        self.allocator.free(self.active_flags);
        self.allocator.free(self.gens);
        self.allocator.free(self.conns);
        if (self.sec_pool) |*p| p.deinit();
        self.worker.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn step(self: *VlessForwardServer, max_wait_ms: ?i64) !usize {
        return self.worker.stepWithHandler(max_wait_ms, self);
    }

    pub fn onTick(self: *VlessForwardServer, w: *Worker, _: i64) void {
        for (self.active_flags, 0..) |act, idx| {
            if (!act) continue;
            const slot: u32 = @intCast(idx);
            if (w.sessions.get(slot, self.gens[slot]) == null) {
                self.conns[slot].deinit(if (self.sec_pool) |*p| p else null, &w.poller);
                self.active_flags[slot] = false;
            }
        }
    }

    pub fn onAccept(self: *VlessForwardServer, w: *Worker, client_fd: sys.Fd, _: sys.SockAddr, now_ms: i64) void {
        sys.setTcpNoDelay(client_fd, true) catch {};
        const handle = w.acceptSession(client_fd, sys.invalid_fd, .handshake, now_ms) catch {
            sys.closeSocket(client_fd);
            return;
        };
        const slot = handle.slot;
        self.gens[slot] = handle.gen;
        self.conns[slot] = .{};
        self.active_flags[slot] = true;
        w.setInterest(slot, handle.gen, .client, .{ .read = false, .write = false });

        const token: poller_mod.EventToken = .{ .kind = .udp_assoc, .role = .target, .gen = handle.gen, .slot = slot };
        const pool_ptr: ?*SecurityPool = if (self.sec_pool) |*p| p else null;
        self.conns[slot].startConnect(pool_ptr, &w.poller, token, self.target, .tcp, self.opts) catch {
            self.abortForward(w, slot, handle.gen);
            return;
        };
        if (self.conns[slot].state == .ready) {
            w.cancelDeadline(slot, 0);
            w.setInterest(slot, handle.gen, .client, .{ .read = true, .write = false });
        }
    }

    pub fn onHandshakeEvent(self: *VlessForwardServer, w: *Worker, slot: u32, gen: u24, ev: poller_mod.ReadyEvent, now_ms: i64) void {
        const s = w.sessions.get(slot, gen) orelse return;
        const conn = &self.conns[slot];
        if (conn.state != .ready) return;
        const pool_ptr: ?*SecurityPool = if (self.sec_pool) |*p| p else null;

        if (ev.readable or ev.eof) {
            if (s.lifecycle.canReadSource(.client_to_target)) {
                const h = w.pool.acquire() orelse {
                    w.setInterest(slot, gen, .client, .{ .read = false, .write = s.client_interest.write });
                    return;
                };
                const rr = sys.readSocket(s.client_fd, w.pool.slice(h)) catch {
                    w.pool.release(h) catch {};
                    self.abortForward(w, slot, gen);
                    return;
                };
                switch (rr) {
                    .Ok => |n| {
                        if (n == 0) {
                            w.pool.release(h) catch {};
                            const act = s.lifecycle.onSourceEof(.client_to_target, now_ms);
                            if (act.session_terminated) {
                                self.beginForwardClose(w, slot, gen, now_ms);
                                return;
                            }
                            w.setInterest(slot, gen, .client, .{ .read = false, .write = s.client_interest.write });
                        } else {
                            _ = s.lifecycle.onDataRead(.client_to_target, h, n) catch {
                                w.pool.release(h) catch {};
                                self.abortForward(w, slot, gen);
                                return;
                            };
                            self.flushClientToOutbound(w, slot, gen, pool_ptr, now_ms);
                        }
                    },
                    .Eof => {
                        w.pool.release(h) catch {};
                        const act = s.lifecycle.onSourceEof(.client_to_target, now_ms);
                        if (act.session_terminated) {
                            self.beginForwardClose(w, slot, gen, now_ms);
                            return;
                        }
                        w.setInterest(slot, gen, .client, .{ .read = false, .write = s.client_interest.write });
                    },
                    .WouldBlock => {
                        w.pool.release(h) catch {};
                        if (ev.eof) {
                            const act = s.lifecycle.onSourceEof(.client_to_target, now_ms);
                            if (act.session_terminated) {
                                self.beginForwardClose(w, slot, gen, now_ms);
                                return;
                            }
                            w.setInterest(slot, gen, .client, .{ .read = false, .write = s.client_interest.write });
                        }
                    },
                    .Reset => {
                        w.pool.release(h) catch {};
                        self.abortForward(w, slot, gen);
                        return;
                    },
                }
            }
        }
        if (w.sessions.get(slot, gen) == null) return;
        if (ev.writable) {
            const out = duplex_pump.pumpWrite(sys, s.client_fd, .target_to_client, &s.lifecycle, &w.pool);
            if (out.aborted or out.terminated) {
                self.beginForwardClose(w, slot, gen, now_ms);
                return;
            }
            if (out.want_dest_write) {
                w.setInterest(slot, gen, .client, .{ .read = s.client_interest.read, .write = true });
            } else if (out.unregister_dest_write) {
                w.setInterest(slot, gen, .client, .{ .read = s.client_interest.read, .write = false });
            }
        }
    }

    pub fn onAuxEvent(self: *VlessForwardServer, w: *Worker, ev: poller_mod.ReadyEvent, now_ms: i64) void {
        const slot = ev.token.slot;
        const gen = ev.token.gen;
        if (slot >= self.conns.len) return;
        const s = w.sessions.get(slot, gen) orelse return;
        if (ev.err) {
            self.abortForward(w, slot, gen);
            return;
        }
        const conn = &self.conns[slot];
        const pool_ptr: ?*SecurityPool = if (self.sec_pool) |*p| p else null;
        const token: poller_mod.EventToken = .{ .kind = .udp_assoc, .role = .target, .gen = gen, .slot = slot };

        if (conn.state != .ready) {
            const st = conn.stepHandshakeOrSetup(pool_ptr, &w.poller, token, self.opts, now_ms) catch {
                self.abortForward(w, slot, gen);
                return;
            };
            if (st == .ready) {
                w.cancelDeadline(slot, 0);
                w.setInterest(slot, gen, .client, .{ .read = true, .write = false });
            } else if (st == .closed) {
                self.abortForward(w, slot, gen);
            }
            return;
        }

        if (ev.readable or ev.eof) {
            while (s.lifecycle.canReadSource(.target_to_client)) {
                const h = w.pool.acquire() orelse break;
                const rr = conn.read(pool_ptr, w.pool.slice(h)) catch {
                    w.pool.release(h) catch {};
                    self.abortForward(w, slot, gen);
                    return;
                };
                switch (rr) {
                    .data => |n| {
                        _ = s.lifecycle.onDataRead(.target_to_client, h, n) catch {
                            w.pool.release(h) catch {};
                            self.abortForward(w, slot, gen);
                            return;
                        };
                        const out = duplex_pump.pumpWrite(sys, s.client_fd, .target_to_client, &s.lifecycle, &w.pool);
                        if (out.aborted or out.terminated) {
                            self.beginForwardClose(w, slot, gen, now_ms);
                            return;
                        }
                        if (out.want_dest_write) {
                            w.setInterest(slot, gen, .client, .{ .read = s.client_interest.read, .write = true });
                        }
                    },
                    .eof => {
                        w.pool.release(h) catch {};
                        const act = s.lifecycle.onSourceEof(.target_to_client, now_ms);
                        if (act.shutdown_dest_write) sys.shutdownWrite(s.client_fd);
                        if (act.session_terminated) {
                            self.beginForwardClose(w, slot, gen, now_ms);
                            return;
                        }
                        conn.setInterest(&w.poller, token, .{ .read = false, .write = conn.interest.write }) catch {};
                        break;
                    },
                    .want_read => {
                        w.pool.release(h) catch {};
                        break;
                    },
                    .want_write => {
                        w.pool.release(h) catch {};
                        conn.setInterest(&w.poller, token, .{ .read = conn.interest.read, .write = true }) catch {};
                        break;
                    },
                }
            }
        }
        if (ev.writable and conn.state == .ready) {
            self.flushClientToOutbound(w, slot, gen, pool_ptr, now_ms);
        }
    }

    fn flushClientToOutbound(
        self: *VlessForwardServer,
        w: *Worker,
        slot: u32,
        gen: u24,
        pool_ptr: ?*SecurityPool,
        now_ms: i64,
    ) void {
        const s = w.sessions.get(slot, gen) orelse return;
        const conn = &self.conns[slot];
        const token: poller_mod.EventToken = .{ .kind = .udp_assoc, .role = .target, .gen = gen, .slot = slot };
        const d_idx = @backingInt(tcp_lifecycle.Direction.client_to_target);

        while (s.lifecycle.queues[d_idx].peek(&w.pool)) |slice| {
            const wr = conn.write(pool_ptr, slice) catch {
                self.abortForward(w, slot, gen);
                return;
            };
            switch (wr) {
                .written => |n| {
                    const res = s.lifecycle.onDestWrite(.client_to_target, n) catch {
                        self.abortForward(w, slot, gen);
                        return;
                    };
                    if (res.consumed_handle) |h| w.pool.release(h) catch {};
                    if (res.action.resume_source_read) {
                        w.setInterest(slot, gen, .client, .{ .read = true, .write = s.client_interest.write });
                    }
                    if (res.action.session_terminated) {
                        self.beginForwardClose(w, slot, gen, now_ms);
                        return;
                    }
                },
                .want_write => {
                    conn.setInterest(&w.poller, token, .{ .read = conn.interest.read, .write = true }) catch {};
                    return;
                },
                .want_read => {
                    conn.setInterest(&w.poller, token, .{ .read = true, .write = conn.interest.write }) catch {};
                    return;
                },
            }
        }
        conn.setInterest(&w.poller, token, .{ .read = conn.interest.read, .write = false }) catch {};
    }

    fn beginForwardClose(self: *VlessForwardServer, w: *Worker, slot: u32, gen: u24, now_ms: i64) void {
        const conn = &self.conns[slot];
        const pool_ptr: ?*SecurityPool = if (self.sec_pool) |*p| p else null;
        const token: poller_mod.EventToken = .{ .kind = .udp_assoc, .role = .target, .gen = gen, .slot = slot };
        const done = conn.stepClose(pool_ptr, &w.poller, token, now_ms) catch true;
        if (done) {
            self.active_flags[slot] = false;
            w.closeSession(slot, gen);
        } else {
            w.armDeadline(slot, 0, now_ms + security_pool.CLOSE_NOTIFY_TIMEOUT_MS);
        }
    }

    fn abortForward(self: *VlessForwardServer, w: *Worker, slot: u32, gen: u24) void {
        const pool_ptr: ?*SecurityPool = if (self.sec_pool) |*p| p else null;
        self.conns[slot].deinit(pool_ptr, &w.poller);
        self.active_flags[slot] = false;
        w.closeSession(slot, gen);
    }
};
