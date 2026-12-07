const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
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
const h2_mod = framing_mod.h2;
const grpc_mod = framing_mod.grpc;
const xhttp_mod = framing_mod.xhttp;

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
    xhttp_uplink,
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
    buf_handle: ?buffer_pool.BufferHandle = null,
    buf_len: u16 = 0,
    expected_len: u16 = 0,
    len_bytes_got: u2 = 0,
    len_hi: u8 = 0,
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
    resp_buf: [][64]u8,
    resp_len: []u8,
    resp_off: []u8,
    framings: []framing_mod.TransportFraming,
    transport_hs_pool: ?OutboundHandshakePool,
    transport_hs_slot: []u32,
    transport_hs_gen: []u24,
    ws_tx_hdr: [][32]u8,
    ws_tx_hdr_len: []u8,
    ws_tx_hdr_off: []u8,
    ws_tx_rem: []u32,
    tx_trailer_len: []u8,
    tx_trailer_off: []u8,
    xhttp_sessions: if (build_options.with_xhttp) ?xhttp_mod.XhttpSessionTable else void,
    xhttp_parsers: if (build_options.with_xhttp) []xhttp_mod.ServerParser else void,
    xhttp_uplink_slot: []?u32,
    xhttp_uplink_gen: []u24,
    xhttp_uplink_rem: []usize,
    hs_parsers: OutboundHandshakePool,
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
        errdefer if (sec_pool) |*p| p.deinit();
        var security_idx: []?u16 = &.{};
        errdefer if (security_idx.len > 0) allocator.free(security_idx);
        var security_gen: []u16 = &.{};
        errdefer if (security_gen.len > 0) allocator.free(security_gen);
        var vision_active: []bool = &.{};
        errdefer if (vision_active.len > 0) allocator.free(vision_active);
        var vision_bypass: []bool = &.{};
        errdefer if (vision_bypass.len > 0) allocator.free(vision_bypass);
        var vision_detectors: []vision.InnerTlsDetector = &.{};
        errdefer if (vision_detectors.len > 0) allocator.free(vision_detectors);
        const cap: usize = cfg.budgets.tcp_sessions;

        if (opts.tls.enabled or opts.reality.enabled) {
            const sec_mode: security_pool.PoolMode = if (opts.reality.enabled) .reality_only else .tls_only;
            sec_pool = try SecurityPool.initFromBudgetsWithMode(allocator, cfg.budgets, sec_mode);

            security_idx = try allocator.alloc(?u16, cap);
            @memset(security_idx, null);

            security_gen = try allocator.alloc(u16, cap);
            @memset(security_gen, 0);

            vision_active = try allocator.alloc(bool, cap);
            @memset(vision_active, false);

            vision_bypass = try allocator.alloc(bool, cap);
            @memset(vision_bypass, false);

            vision_detectors = try allocator.alloc(vision.InnerTlsDetector, cap);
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

        const resp_buf = try allocator.alloc([64]u8, cap);
        errdefer allocator.free(resp_buf);

        const resp_len = try allocator.alloc(u8, cap);
        errdefer allocator.free(resp_len);
        @memset(resp_len, 0);

        const resp_off = try allocator.alloc(u8, cap);
        errdefer allocator.free(resp_off);
        @memset(resp_off, 0);

        var framings: []framing_mod.TransportFraming = &.{};
        errdefer if (framings.len > 0) allocator.free(framings);
        var transport_hs_pool: ?OutboundHandshakePool = null;
        errdefer if (transport_hs_pool) |*tp| tp.deinit(allocator);
        var transport_hs_slot: []u32 = &.{};
        errdefer if (transport_hs_slot.len > 0) allocator.free(transport_hs_slot);
        var transport_hs_gen: []u24 = &.{};
        errdefer if (transport_hs_gen.len > 0) allocator.free(transport_hs_gen);
        var ws_tx_hdr: [][32]u8 = &.{};
        errdefer if (ws_tx_hdr.len > 0) allocator.free(ws_tx_hdr);
        var ws_tx_hdr_len: []u8 = &.{};
        errdefer if (ws_tx_hdr_len.len > 0) allocator.free(ws_tx_hdr_len);
        var ws_tx_hdr_off: []u8 = &.{};
        errdefer if (ws_tx_hdr_off.len > 0) allocator.free(ws_tx_hdr_off);
        var ws_tx_rem: []u32 = &.{};
        errdefer if (ws_tx_rem.len > 0) allocator.free(ws_tx_rem);
        var tx_trailer_len: []u8 = &.{};
        errdefer if (tx_trailer_len.len > 0) allocator.free(tx_trailer_len);
        var tx_trailer_off: []u8 = &.{};
        errdefer if (tx_trailer_off.len > 0) allocator.free(tx_trailer_off);

        if (opts.transport.type != .raw) {
            framings = try allocator.alloc(framing_mod.TransportFraming, cap);
            @memset(framings, .raw);

            transport_hs_pool = try OutboundHandshakePool.init(allocator, cfg.budgets.handshakes);

            transport_hs_slot = try allocator.alloc(u32, cap);
            @memset(transport_hs_slot, 0);

            transport_hs_gen = try allocator.alloc(u24, cap);
            @memset(transport_hs_gen, 0);

            if (opts.transport.type != .httpupgrade) {
                ws_tx_hdr = try allocator.alloc([32]u8, cap);
                ws_tx_hdr_len = try allocator.alloc(u8, cap);
                @memset(ws_tx_hdr_len, 0);
                ws_tx_hdr_off = try allocator.alloc(u8, cap);
                @memset(ws_tx_hdr_off, 0);
                ws_tx_rem = try allocator.alloc(u32, cap);
                @memset(ws_tx_rem, 0);
                tx_trailer_len = try allocator.alloc(u8, cap);
                @memset(tx_trailer_len, 0);
                tx_trailer_off = try allocator.alloc(u8, cap);
                @memset(tx_trailer_off, 0);
            }
        }

        var xhttp_sessions: if (build_options.with_xhttp) ?xhttp_mod.XhttpSessionTable else void = if (build_options.with_xhttp) null else {};
        var xhttp_parsers: if (build_options.with_xhttp) []xhttp_mod.ServerParser else void = if (build_options.with_xhttp) &.{} else {};
        var xhttp_uplink_slot: []?u32 = &.{};
        var xhttp_uplink_gen: []u24 = &.{};
        var xhttp_uplink_rem: []usize = &.{};
        if (build_options.with_xhttp and opts.transport.type == .xhttp) {
            xhttp_sessions = try xhttp_mod.XhttpSessionTable.init(allocator, cap, 60_000_000_000);
            errdefer if (xhttp_sessions) |*xt| xt.deinit();
            xhttp_parsers = try allocator.alloc(xhttp_mod.ServerParser, cap);
            errdefer allocator.free(xhttp_parsers);
            @memset(xhttp_parsers, xhttp_mod.ServerParser.init());
            xhttp_uplink_slot = try allocator.alloc(?u32, cap);
            errdefer allocator.free(xhttp_uplink_slot);
            @memset(xhttp_uplink_slot, null);
            xhttp_uplink_gen = try allocator.alloc(u24, cap);
            errdefer allocator.free(xhttp_uplink_gen);
            @memset(xhttp_uplink_gen, 0);
            xhttp_uplink_rem = try allocator.alloc(usize, cap);
            errdefer allocator.free(xhttp_uplink_rem);
            @memset(xhttp_uplink_rem, 0);
        }

        var hs_parsers = try OutboundHandshakePool.init(allocator, cfg.budgets.handshakes);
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
            .transport_hs_pool = transport_hs_pool,
            .transport_hs_slot = transport_hs_slot,
            .transport_hs_gen = transport_hs_gen,
            .ws_tx_hdr = ws_tx_hdr,
            .ws_tx_hdr_len = ws_tx_hdr_len,
            .ws_tx_hdr_off = ws_tx_hdr_off,
            .ws_tx_rem = ws_tx_rem,
            .tx_trailer_len = tx_trailer_len,
            .tx_trailer_off = tx_trailer_off,
            .xhttp_sessions = xhttp_sessions,
            .xhttp_parsers = xhttp_parsers,
            .xhttp_uplink_slot = xhttp_uplink_slot,
            .xhttp_uplink_gen = xhttp_uplink_gen,
            .xhttp_uplink_rem = xhttp_uplink_rem,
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
        if (build_options.with_xhttp and self.opts.transport.type == .xhttp) {
            if (self.xhttp_sessions) |*xt| xt.deinit();
            self.allocator.free(self.xhttp_uplink_rem);
            self.allocator.free(self.xhttp_uplink_gen);
            self.allocator.free(self.xhttp_uplink_slot);
            self.allocator.free(self.xhttp_parsers);
        }
        if (self.framings.len > 0) {
            if (self.ws_tx_hdr.len > 0) {
                self.allocator.free(self.tx_trailer_off);
                self.allocator.free(self.tx_trailer_len);
                self.allocator.free(self.ws_tx_rem);
                self.allocator.free(self.ws_tx_hdr_off);
                self.allocator.free(self.ws_tx_hdr_len);
                self.allocator.free(self.ws_tx_hdr);
            }
            self.allocator.free(self.transport_hs_gen);
            self.allocator.free(self.transport_hs_slot);
            if (self.transport_hs_pool) |*tp| tp.deinit(self.allocator);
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
        if (build_options.with_xhttp) {
            if (self.xhttp_sessions) |*xt| {
                const now_ns: u64 = @as(u64, @intCast(@max(0, now_ms))) * 1_000_000;
                _ = xt.evictExpired(now_ns);
            }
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
            self.framings[slot] = .raw;
        }
        if (self.transport_hs_gen.len > 0) {
            self.transport_hs_slot[slot] = 0;
            self.transport_hs_gen[slot] = 0;
        }
        if (self.ws_tx_hdr_len.len > 0) {
            self.ws_tx_hdr_len[slot] = 0;
            self.ws_tx_hdr_off[slot] = 0;
            self.ws_tx_rem[slot] = 0;
            self.tx_trailer_len[slot] = 0;
            self.tx_trailer_off[slot] = 0;
        }
        if (build_options.with_xhttp and self.opts.transport.type == .xhttp) {
            self.xhttp_parsers[slot] = xhttp_mod.ServerParser.init();
            self.xhttp_uplink_slot[slot] = null;
            self.xhttp_uplink_gen[slot] = 0;
            self.xhttp_uplink_rem[slot] = 0;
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
            .xhttp_uplink => self.driveXhttpUplink(w, slot, gen, ev.eof, now_ms),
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

    fn releaseTransportHandshake(self: *VlessServer, slot: u32) void {
        if (self.transport_hs_gen.len > 0 and self.transport_hs_gen[slot] != 0) {
            if (self.transport_hs_pool) |*tp| {
                tp.release(self.transport_hs_slot[slot], self.transport_hs_gen[slot]) catch {};
            }
            self.transport_hs_gen[slot] = 0;
        }
    }

    fn cleanupAuxForSlot(self: *VlessServer, slot: u32) void {
        self.releaseTransportHandshake(slot);
        if (self.hs_parser_gen[slot] != 0) {
            self.hs_parsers.release(self.hs_parser_slot[slot], self.hs_parser_gen[slot]) catch {};
            self.hs_parser_gen[slot] = 0;
        }
        if (self.udp_gen[slot] != 0) {
            if (self.udp_table.get(self.udp_slot[slot], self.udp_gen[slot])) |ust| {
                if (ust.buf_handle) |h| {
                    self.worker.pool.release(h) catch {};
                    ust.buf_handle = null;
                }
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
                if (ust.buf_handle) |h| {
                    w.pool.release(h) catch {};
                    ust.buf_handle = null;
                }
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
        const p_handle = self.hs_parsers.allocate(.{}) catch {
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
            const tp = &(self.transport_hs_pool orelse {
                self.abortSession(w, slot, gen);
                return;
            });
            const th_handle = tp.allocate(.{}) catch {
                self.abortSession(w, slot, gen);
                return;
            };
            self.transport_hs_slot[slot] = th_handle.slot;
            self.transport_hs_gen[slot] = th_handle.gen;
            const th_entry = tp.get(th_handle.slot, th_handle.gen).?;
            self.framings[slot] = framing_mod.TransportFraming.initWithHandshake(.server, self.opts.transport, &th_entry.transport_hs);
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
            if (build_options.with_xhttp and self.opts.transport.type == .xhttp) {
                if (self.opts.transport.mode) |m| {
                    if (std.mem.eql(u8, m, "packet-up") or std.mem.eql(u8, m, "stream-up")) {
                        self.handleXhttpSplitHandshake(w, slot, gen, hs, buf[0..n], now_ms);
                        return;
                    }
                }
                if (framing_mod.has_h2 and framing.* == .xhttp and framing.xhttp == .h1 and n >= 4 and std.mem.eql(u8, buf[0..4], "PRI ")) {
                    framing.* = .{ .xhttp = .{ .h2 = .{
                        .role = .server,
                        .conn = h2_mod.H2Connection.init(.server),
                    } } };
                }
            }
            const th_entry = blk: {
                const tp = &(self.transport_hs_pool orelse {
                    self.abortSession(w, slot, gen);
                    return;
                });
                break :blk tp.get(self.transport_hs_slot[slot], self.transport_hs_gen[slot]) orelse {
                    self.abortSession(w, slot, gen);
                    return;
                };
            };
            switch (framing.feedHandshakeWith(&th_entry.transport_hs, buf[0..n], self.opts.transport, &resp_tmp, &ed_tmp)) {
                .need_more => continue,
                .err => {
                    self.abortSession(w, slot, gen);
                    return;
                },
                .reject => |rej| {
                    self.releaseTransportHandshake(slot);
                    @memcpy(hs.reply_buf[0..rej.response_len], resp_tmp[0..rej.response_len]);
                    hs.reply_len = @intCast(rej.response_len);
                    hs.reply_offset = 0;
                    self.states[slot] = .transport_reject;
                    self.flushTransportReject(w, slot, gen);
                    return;
                },
                .done => |d| {
                    self.releaseTransportHandshake(slot);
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
                        if (framing.isFramed()) {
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
        const hs_entry = self.hs_parsers.get(self.hs_parser_slot[slot], self.hs_parser_gen[slot]) orelse {
            self.abortSession(w, slot, gen);
            return null;
        };
        const parser = &hs_entry.vless_parser;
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
            const hs_entry = self.hs_parsers.get(self.hs_parser_slot[slot], self.hs_parser_gen[slot]) orelse {
                self.abortSession(w, slot, gen);
                return;
            };
            const parser = &hs_entry.vless_parser;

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

            if (framing.isFramed()) {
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

        if (layer == .plain and !self.getFraming(slot).isFramed() and !has_pending_101) {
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
        if (framed_resp.ptr != &self.resp_buf[slot]) {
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
        if (layer != .plain and w.sessions.get(slot, gen) != null and self.states[slot] == .relay_framed_tcp) {
            self.handleTlsRelayClientEvent(w, slot, gen, .{
                .fd = s.client_fd,
                .token = .{ .kind = .tcp_session, .role = .client, .gen = gen, .slot = slot },
                .readable = true,
                .writable = false,
                .eof = false,
                .err = false,
            }, now_ms);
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
                        if (!framing.isFramed()) {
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
        const framing = self.getFraming(slot);
        const is_framed = framing.isFramed();
        const d_idx = @backingInt(tcp_lifecycle.Direction.target_to_client);

        while (true) {
            if (is_framed and self.tx_trailer_off[slot] < self.tx_trailer_len[slot]) {
                const wr = layer.write(pool, s.client_fd, "\r\n"[self.tx_trailer_off[slot]..self.tx_trailer_len[slot]]) catch {
                    self.abortSession(w, slot, gen);
                    return;
                };
                switch (wr) {
                    .written => |n| {
                        self.tx_trailer_off[slot] += @intCast(n);
                        if (self.tx_trailer_off[slot] < self.tx_trailer_len[slot]) continue;
                        self.tx_trailer_len[slot] = 0;
                        self.tx_trailer_off[slot] = 0;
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

            const slice = s.lifecycle.queues[d_idx].peek(&w.pool) orelse break;
            if (is_framed) {
                if (self.ws_tx_rem[slot] == 0) {
                    const hdr_len = encodeServerFrameHeader(framing, &self.ws_tx_hdr[slot], slice.len, &self.tx_trailer_len[slot]) catch {
                        self.abortSession(w, slot, gen);
                        return;
                    };
                    self.ws_tx_hdr_len[slot] = @intCast(hdr_len);
                    self.ws_tx_hdr_off[slot] = 0;
                    self.tx_trailer_off[slot] = 0;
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

            const to_write = if (is_framed) slice[0..@min(slice.len, self.ws_tx_rem[slot])] else slice;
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
                    if (is_framed) self.ws_tx_rem[slot] -= @intCast(n);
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

    fn encodeServerFrameHeader(
        framing: *const framing_mod.TransportFraming,
        out: *[32]u8,
        payload_len: usize,
        trailer_len_out: *u8,
    ) !usize {
        trailer_len_out.* = 0;
        return switch (framing.*) {
            .ws => ws_mod.encodeFrameHeader(out, true, .binary, payload_len, null),
            .h2 => |s| if (framing_mod.has_h2) blk: {
                const hdr = h2_mod.FrameHeader{
                    .length = @intCast(payload_len),
                    .frame_type = .data,
                    .flags = h2_mod.Flags.NONE,
                    .stream_id = s.stream_id,
                };
                hdr.encode(out[0..h2_mod.FRAME_HEADER_LEN]);
                break :blk h2_mod.FRAME_HEADER_LEN;
            } else error.TransportNotCompiled,
            .grpc => |s| if (framing_mod.has_grpc) blk: {
                var varint_buf: [5]u8 = undefined;
                var rem = payload_len;
                var vlen: usize = 0;
                while (rem >= 0x80) {
                    varint_buf[vlen] = @as(u8, @intCast(rem & 0x7f)) | 0x80;
                    rem >>= 7;
                    vlen += 1;
                }
                varint_buf[vlen] = @intCast(rem);
                vlen += 1;
                const grpc_msg_len = 1 + vlen + payload_len;
                const h2_payload_len = grpc_mod.GRPC_FRAME_HEADER_LEN + grpc_msg_len;
                const h2_hdr = h2_mod.FrameHeader{
                    .length = @intCast(h2_payload_len),
                    .frame_type = .data,
                    .flags = h2_mod.Flags.NONE,
                    .stream_id = s.stream_id,
                };
                h2_hdr.encode(out[0..h2_mod.FRAME_HEADER_LEN]);
                var pos: usize = h2_mod.FRAME_HEADER_LEN;
                out[pos] = 0x00;
                std.mem.writeInt(u32, out[pos + 1 ..][0..4], @intCast(grpc_msg_len), .big);
                pos += 5;
                out[pos] = 0x0A;
                pos += 1;
                @memcpy(out[pos .. pos + vlen], varint_buf[0..vlen]);
                pos += vlen;
                break :blk pos;
            } else error.TransportNotCompiled,
            .xhttp => |s| if (framing_mod.has_xhttp) switch (s) {
                .h1 => blk: {
                    const slice = std.fmt.bufPrint(out, "{x}\r\n", .{payload_len}) catch return error.BufferTooSmall;
                    trailer_len_out.* = 2;
                    break :blk slice.len;
                },
                .h2 => |st| if (framing_mod.has_h2) blk: {
                    const hdr = h2_mod.FrameHeader{
                        .length = @intCast(payload_len),
                        .frame_type = .data,
                        .flags = h2_mod.Flags.NONE,
                        .stream_id = st.stream_id,
                    };
                    hdr.encode(out[0..h2_mod.FRAME_HEADER_LEN]);
                    break :blk h2_mod.FRAME_HEADER_LEN;
                } else error.TransportNotCompiled,
            } else error.TransportNotCompiled,
            .raw, .httpupgrade => 0,
        };
    }

    fn handleXhttpSplitHandshake(
        self: *VlessServer,
        w: *Worker,
        slot: u32,
        gen: u24,
        hs: anytype,
        data: []const u8,
        now_ms: i64,
    ) void {
        if (!build_options.with_xhttp) return;
        const s = w.sessions.get(slot, gen) orelse return;
        const layer = self.getSecurityLayer(slot);
        const xmode: xhttp_mod.Mode = if (self.opts.transport.mode) |m|
            (if (std.mem.eql(u8, m, "packet-up")) .packet_up else .stream_up)
        else
            .packet_up;
        var resp_tmp: [256]u8 = undefined;
        const now_ns: u64 = @as(u64, @intCast(@max(0, now_ms))) * 1_000_000;

        switch (self.xhttp_parsers[slot].feed(data, self.opts.transport.path, self.opts.transport.host, xmode)) {
            .need_more => return,
            .reject => |st| {
                const r = xhttp_mod.rejectResponse(st);
                @memcpy(hs.reply_buf[0..r.len], r);
                hs.reply_len = @intCast(r.len);
                hs.reply_offset = 0;
                self.states[slot] = .transport_reject;
                self.flushTransportReject(w, slot, gen);
                return;
            },
            .done => |info| {
                const sid = info.sessionId() orelse {
                    self.abortSession(w, slot, gen);
                    return;
                };
                if (info.method == .get) {
                    const packed_id = (@as(u64, gen) << 32) | @as(u64, slot);
                    _ = self.xhttp_sessions.?.createOrBindDownlink(sid, packed_id, now_ns) catch {
                        self.abortSession(w, slot, gen);
                        return;
                    };
                    const r = xhttp_mod.buildStreamResponse(&resp_tmp, true) catch {
                        self.abortSession(w, slot, gen);
                        return;
                    };
                    @memcpy(hs.reply_buf[0..r.len], r);
                    hs.reply_len = @intCast(r.len);
                    hs.reply_offset = 0;
                    while (hs.reply_offset < hs.reply_len) {
                        const wr = layer.write(self.secPoolPtr(), s.client_fd, hs.reply_buf[hs.reply_offset..hs.reply_len]) catch {
                            self.abortSession(w, slot, gen);
                            return;
                        };
                        switch (wr) {
                            .written => |wn| hs.reply_offset += wn,
                            .want_write, .want_read => break,
                        }
                    }
                    if (hs.reply_offset < hs.reply_len) {
                        self.states[slot] = .transport_101_flush;
                        w.setInterest(slot, gen, .client, .{ .read = false, .write = true });
                    } else {
                        self.states[slot] = .vless_request;
                        w.setInterest(slot, gen, .client, .{ .read = true, .write = false });
                    }
                } else {
                    const entry = self.xhttp_sessions.?.get(sid, now_ns) orelse {
                        self.abortSession(w, slot, gen);
                        return;
                    };
                    if (info.seq) |seq| {
                        _ = self.xhttp_sessions.?.acceptSequence(sid, seq, now_ns) catch {
                            self.abortSession(w, slot, gen);
                            return;
                        };
                    }
                    const dl_slot: u32 = @truncate(entry.downlink_id);
                    const dl_gen: u24 = @truncate(entry.downlink_id >> 32);
                    self.xhttp_uplink_slot[slot] = dl_slot;
                    self.xhttp_uplink_gen[slot] = dl_gen;
                    self.xhttp_uplink_rem[slot] = info.content_length orelse 0;
                    self.states[slot] = .xhttp_uplink;

                    const body = data[info.consumed..];
                    self.consumeXhttpUplinkBytes(w, slot, gen, body, now_ms);
                }
            },
        }
    }

    fn driveXhttpUplink(self: *VlessServer, w: *Worker, slot: u32, gen: u24, eof_hint: bool, now_ms: i64) void {
        if (!build_options.with_xhttp) return;
        const s = w.sessions.get(slot, gen) orelse return;
        const layer = self.getSecurityLayer(slot);
        var buf: [2048]u8 = undefined;
        while (true) {
            const r = layer.read(self.secPoolPtr(), s.client_fd, &buf) catch {
                self.abortSession(w, slot, gen);
                return;
            };
            switch (r) {
                .data => |len| {
                    self.consumeXhttpUplinkBytes(w, slot, gen, buf[0..len], now_ms);
                    if (w.sessions.get(slot, gen) == null or self.states[slot] != .xhttp_uplink) return;
                },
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
        }
    }

    fn consumeXhttpUplinkBytes(self: *VlessServer, w: *Worker, slot: u32, gen: u24, bytes: []const u8, now_ms: i64) void {
        if (!build_options.with_xhttp) return;
        const s = w.sessions.get(slot, gen) orelse return;
        const dl_slot = self.xhttp_uplink_slot[slot] orelse {
            self.abortSession(w, slot, gen);
            return;
        };
        const dl_gen = self.xhttp_uplink_gen[slot];
        const take = @min(bytes.len, self.xhttp_uplink_rem[slot]);
        if (take > 0) {
            self.xhttp_uplink_rem[slot] -= take;
            if (w.sessions.get(dl_slot, dl_gen)) |dl_s| {
                if (self.states[dl_slot] == .vless_request) {
                    _ = self.feedVlessBytes(w, dl_slot, dl_gen, bytes[0..take], now_ms);
                } else if (self.states[dl_slot] == .tcp_connecting or self.states[dl_slot] == .sending_response) {
                    _ = self.appendPending(w, dl_slot, dl_gen, bytes[0..take]);
                } else if (self.states[dl_slot] == .relay_framed_tcp and dl_s.target_fd != sys.invalid_fd) {
                    const h2 = w.pool.acquire() orelse {
                        self.abortSession(w, slot, gen);
                        return;
                    };
                    @memcpy(w.pool.slice(h2)[0..take], bytes[0..take]);
                    _ = dl_s.lifecycle.onDataRead(.client_to_target, h2, take) catch {
                        w.pool.release(h2) catch {};
                        self.abortSession(w, dl_slot, dl_gen);
                        self.abortSession(w, slot, gen);
                        return;
                    };
                    const out = duplex_pump.pumpWrite(sys, dl_s.target_fd, .client_to_target, &dl_s.lifecycle, &w.pool);
                    self.applyTlsTargetWriteOutcome(w, dl_slot, dl_gen, out, now_ms);
                }
            }
        }
        if (self.xhttp_uplink_rem[slot] == 0) {
            const layer = self.getSecurityLayer(slot);
            var resp_buf: [128]u8 = undefined;
            const r = xhttp_mod.buildStreamResponse(&resp_buf, false) catch {
                self.abortSession(w, slot, gen);
                return;
            };
            _ = layer.write(self.secPoolPtr(), s.client_fd, r) catch {};
            self.abortSession(w, slot, gen);
        }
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

    fn sendUdpPayload(self: *VlessServer, w: *Worker, slot: u32, gen: u24, ust: *VlessUdpState, payload: []const u8) void {
        _ = self;
        if (sys.sendTo(ust.udp_fd, payload, ust.target_sa.asSockAddr(), ust.target_sa.len)) |_| {
            if (w.sessions.get(slot, gen)) |s| {
                if (s.user_record) |rec| {
                    _ = rec.bytes_up.fetchAdd(payload.len, .monotonic);
                }
            }
        } else |_| {}
    }

    fn feedUdpClientBytes(self: *VlessServer, w: *Worker, slot: u32, gen: u24, data: []const u8, _: i64) void {
        const ust = self.udp_table.get(self.udp_slot[slot], self.udp_gen[slot]) orelse {
            self.abortSession(w, slot, gen);
            return;
        };
        var off: usize = 0;
        while (off < data.len) {
            if (ust.len_bytes_got < 2) {
                if (ust.len_bytes_got == 0) {
                    ust.len_hi = data[off];
                    ust.len_bytes_got = 1;
                    off += 1;
                    continue;
                }
                const frame_len: u16 = (@as(u16, ust.len_hi) << 8) | @as(u16, data[off]);
                off += 1;
                if (frame_len > vless_proto.MAX_UDP_PAYLOAD_LEN) {
                    self.abortSession(w, slot, gen);
                    return;
                }
                ust.expected_len = frame_len;
                ust.len_bytes_got = 2;
            }

            const rem_payload: usize = ust.expected_len - ust.buf_len;
            const avail: usize = data.len - off;
            if (ust.buf_len == 0 and avail >= rem_payload) {
                self.sendUdpPayload(w, slot, gen, ust, data[off .. off + rem_payload]);
                off += rem_payload;
                ust.len_bytes_got = 0;
                ust.expected_len = 0;
                continue;
            }

            const h = ust.buf_handle orelse blk: {
                const acquired = w.pool.acquire() orelse {
                    self.abortSession(w, slot, gen);
                    return;
                };
                ust.buf_handle = acquired;
                break :blk acquired;
            };
            const dst = w.pool.slice(h);
            const take = @min(rem_payload, avail);
            @memcpy(dst[ust.buf_len .. ust.buf_len + take], data[off .. off + take]);
            ust.buf_len += @intCast(take);
            off += take;

            if (ust.buf_len == ust.expected_len) {
                self.sendUdpPayload(w, slot, gen, ust, dst[0..ust.expected_len]);
                w.pool.release(h) catch {};
                ust.buf_handle = null;
                ust.buf_len = 0;
                ust.expected_len = 0;
                ust.len_bytes_got = 0;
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

pub const VlessRespState = enum(u2) {
    version,
    addons_len,
    addons,
    done,
};

pub const OutboundHandshakeEntry = struct {
    hs_buf: [2048]u8 = undefined,
    hs_len: u16 = 0,
    hs_off: u16 = 0,
    req_buf: [vless_proto.MAX_REQUEST_LEN + 64]u8 = undefined,
    req_len: u16 = 0,
    req_off: u16 = 0,
    transport_hs: framing_mod.TransportHandshake = .none,
    vless_parser: vless_proto.VlessRequestParser = vless_proto.VlessRequestParser.init(),
};

pub const OutboundHandshakePool = session_table.SessionTable(OutboundHandshakeEntry);
pub const MAX_FRAMED_WRITE_CHUNK: usize = buffer_pool.BUFFER_SIZE - 64;

/// Non-blocking VLESS v0 outbound connection state machine (Raw, HTTPUpgrade, WS, H2, gRPC, XHTTP; Plain, TLS, or REALITY).
pub const VlessOutboundConn = struct {
    fd: sys.Fd = sys.invalid_fd,
    interest: poller_mod.Interest = .{},
    sec: SecurityLayer = .plain,
    vision_active: bool = false,
    vision_detector: vision.InnerTlsDetector = .{},
    framing: framing_mod.TransportFraming = .raw,
    transport_opts: framing_mod.TransportOptions = .{},
    state: OutboundState = .idle,
    buf_pool: ?*buffer_pool.BufferPool = null,
    hs_pool: ?*OutboundHandshakePool = null,
    hs_slot: u32 = 0,
    hs_gen: u24 = 0,
    fallback_hs: ?*OutboundHandshakeEntry = null,
    resp_buf: [2]u8 = undefined,
    resp_len: usize = 0,
    vless_resp_state: VlessRespState = .version,
    vless_addons_rem: u8 = 0,
    pending_handle: ?buffer_pool.BufferHandle = null,
    pending_fallback: ?*[buffer_pool.BUFFER_SIZE]u8 = null,
    pending_off: u16 = 0,
    pending_len: u16 = 0,
    decoded_handle: ?buffer_pool.BufferHandle = null,
    decoded_fallback: ?*[buffer_pool.BUFFER_SIZE]u8 = null,
    decoded_off: u16 = 0,
    decoded_len: u16 = 0,
    tx_handle: ?buffer_pool.BufferHandle = null,
    tx_fallback: ?*[buffer_pool.BUFFER_SIZE]u8 = null,
    tx_len: u16 = 0,
    tx_off: u16 = 0,
    tx_src_len: u16 = 0,
    xhttp_packet_up: bool = false,
    xhttp_sid: [36]u8 = undefined,
    xhttp_seq: u64 = 0,
    xhttp_srv_addr: address.Endpoint = undefined,
    xhttp_prev_uplink_fd: sys.Fd = sys.invalid_fd,

    fn ensureSlotSlice(
        self: *VlessOutboundConn,
        handle_ptr: *?buffer_pool.BufferHandle,
        fb_ptr: *?*[buffer_pool.BUFFER_SIZE]u8,
    ) ![]u8 {
        if (self.buf_pool) |bp| {
            if (handle_ptr.*) |h| return bp.slice(h);
            const h = bp.acquire() orelse return error.PoolExhausted;
            handle_ptr.* = h;
            return bp.slice(h);
        }
        if (builtin.is_test) {
            if (fb_ptr.*) |p| return p;
            const p = try std.heap.page_allocator.create([buffer_pool.BUFFER_SIZE]u8);
            fb_ptr.* = p;
            return p;
        }
        return error.PoolExhausted;
    }

    fn getSlotSlice(
        self: *VlessOutboundConn,
        handle: ?buffer_pool.BufferHandle,
        fb: ?*[buffer_pool.BUFFER_SIZE]u8,
    ) ?[]u8 {
        if (self.buf_pool) |bp| {
            if (handle) |h| return bp.slice(h);
            return null;
        }
        if (builtin.is_test) {
            if (fb) |p| return p;
        }
        return null;
    }

    fn releaseSlot(
        self: *VlessOutboundConn,
        handle_ptr: *?buffer_pool.BufferHandle,
        fb_ptr: *?*[buffer_pool.BUFFER_SIZE]u8,
    ) void {
        if (self.buf_pool) |bp| {
            if (handle_ptr.*) |h| {
                bp.release(h) catch {};
                handle_ptr.* = null;
            }
        }
        if (builtin.is_test) {
            if (fb_ptr.*) |p| {
                std.heap.page_allocator.destroy(p);
                fb_ptr.* = null;
            }
        }
    }

    fn acquireHandshake(self: *VlessOutboundConn) !*OutboundHandshakeEntry {
        if (self.hs_pool) |hp| {
            const h = hp.allocate(.{}) catch return error.PoolExhausted;
            self.hs_slot = h.slot;
            self.hs_gen = h.gen;
            return hp.get(h.slot, h.gen).?;
        }
        if (builtin.is_test) {
            if (self.fallback_hs) |ptr| {
                ptr.* = .{};
                return ptr;
            }
            const ptr = try std.heap.page_allocator.create(OutboundHandshakeEntry);
            ptr.* = .{};
            self.fallback_hs = ptr;
            return ptr;
        }
        return error.PoolExhausted;
    }

    fn getHandshake(self: *VlessOutboundConn) ?*OutboundHandshakeEntry {
        if (self.hs_pool) |hp| {
            if (self.hs_gen == 0) return null;
            return hp.get(self.hs_slot, self.hs_gen);
        }
        if (builtin.is_test) {
            return self.fallback_hs;
        }
        return null;
    }

    fn releaseHandshake(self: *VlessOutboundConn) void {
        if (self.hs_gen != 0) {
            if (self.hs_pool) |hp| {
                hp.release(self.hs_slot, self.hs_gen) catch {};
            }
            self.hs_gen = 0;
        }
        if (builtin.is_test) {
            if (self.fallback_hs) |ptr| {
                std.heap.page_allocator.destroy(ptr);
                self.fallback_hs = null;
            }
        }
    }

    pub fn setPools(
        self: *VlessOutboundConn,
        buf_pool: ?*buffer_pool.BufferPool,
        hs_pool: ?*OutboundHandshakePool,
    ) void {
        self.buf_pool = buf_pool;
        self.hs_pool = hs_pool;
    }

    pub fn startConnectWithPools(
        self: *VlessOutboundConn,
        pool: ?*SecurityPool,
        buf_pool: ?*buffer_pool.BufferPool,
        hs_pool: ?*OutboundHandshakePool,
        poller: *poller_mod.Poller,
        token: poller_mod.EventToken,
        target_ep: address.Endpoint,
        cmd: vless_proto.Command,
        opts: VlessOutboundOptions,
    ) !void {
        self.setPools(buf_pool, hs_pool);
        return self.startConnect(pool, poller, token, target_ep, cmd, opts);
    }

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
        var eff_transport = opts.transport;
        if (eff_transport.type == .xhttp and !eff_transport.use_h2) {
            for (opts.tls.alpn_protocols) |a| {
                if (std.mem.eql(u8, a, "h2")) {
                    eff_transport.use_h2 = true;
                    break;
                }
            }
        }
        if (eff_transport.security == .plain) {
            if (opts.reality.enabled) {
                eff_transport.security = .reality;
            } else if (opts.tls.enabled) {
                eff_transport.security = .tls;
            }
        }
        if (eff_transport.host == null) {
            eff_transport.host = opts.tls.sni orelse (if (opts.reality.server_name.len > 0) opts.reality.server_name else switch (opts.server_addr.addr) {
                .domain => |d| d.slice(),
                else => "localhost",
            });
        }
        self.transport_opts = eff_transport;
        const hs_entry = try self.acquireHandshake();
        errdefer self.releaseHandshake();
        self.framing = framing_mod.TransportFraming.initWithHandshake(.client, eff_transport, &hs_entry.transport_hs);
        self.pending_off = 0;
        self.pending_len = 0;
        self.decoded_off = 0;
        self.decoded_len = 0;
        self.tx_len = 0;
        self.tx_off = 0;
        self.tx_src_len = 0;
        self.vless_resp_state = .version;
        self.vless_addons_rem = 0;
        self.xhttp_packet_up = false;
        self.xhttp_seq = 0;
        self.xhttp_srv_addr = opts.server_addr;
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
        const is_ws_ed = (eff_transport.type == .ws and eff_transport.max_early_data > 0 and req_slice.len <= eff_transport.max_early_data);
        if (is_ws_ed) {
            early_data = req_slice;
        }

        if (build_options.with_xhttp and eff_transport.type == .xhttp and eff_transport.mode != null and std.mem.eql(u8, eff_transport.mode.?, "packet-up")) {
            self.xhttp_packet_up = true;
            _ = try xhttp_mod.generateSessionId(&self.xhttp_sid);
            const xopts = xhttp_mod.Options{
                .mode = .packet_up,
                .path = eff_transport.path,
                .host = eff_transport.host,
                .padding = .{ .min = 0, .max = 0 },
            };
            const hs_slice = try xhttp_mod.buildDownlinkRequest(&hs_entry.hs_buf, xopts, &self.xhttp_sid);
            hs_entry.hs_len = @intCast(hs_slice.len);
            @memcpy(hs_entry.req_buf[0..req_slice.len], req_slice);
            hs_entry.req_len = @intCast(req_slice.len);
            hs_entry.req_off = 0;
        } else {
            if (eff_transport.type != .raw) {
                const hs_slice = try self.framing.buildClientHandshake(eff_transport, early_data, &hs_entry.hs_buf);
                hs_entry.hs_len = @intCast(hs_slice.len);
            }

            if (is_ws_ed) {
                hs_entry.req_len = 0;
                hs_entry.req_off = 0;
            } else if (self.framing.isFramed()) {
                const framed = try self.framing.encodeWrite(req_slice, &hs_entry.req_buf);
                if (framed.ptr != &hs_entry.req_buf) {
                    @memcpy(hs_entry.req_buf[0..framed.len], framed);
                }
                hs_entry.req_len = @intCast(framed.len);
                hs_entry.req_off = 0;
            } else {
                @memcpy(hs_entry.req_buf[0..req_slice.len], req_slice);
                hs_entry.req_len = @intCast(req_slice.len);
                hs_entry.req_off = 0;
            }
        }
        self.resp_len = 0;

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
        self.releaseHandshake();
        const handles = [_]*?buffer_pool.BufferHandle{ &self.pending_handle, &self.decoded_handle, &self.tx_handle };
        const fallbacks = [_]*?*[buffer_pool.BUFFER_SIZE]u8{ &self.pending_fallback, &self.decoded_fallback, &self.tx_fallback };
        for (handles, fallbacks) |hp, fp| {
            self.releaseSlot(hp, fp);
        }
        self.pending_off = 0;
        self.pending_len = 0;
        self.decoded_off = 0;
        self.decoded_len = 0;
        self.tx_off = 0;
        self.tx_len = 0;
        self.tx_src_len = 0;
        if (self.xhttp_prev_uplink_fd != sys.invalid_fd) {
            sys.closeSocket(self.xhttp_prev_uplink_fd);
            self.xhttp_prev_uplink_fd = sys.invalid_fd;
        }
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
            .closing_tls => {
                _ = try self.stepClose(pool, poller, token, now_ms);
                return self.state;
            },
            else => return self.state,
        }
    }

    fn stripVlessRespHeader(self: *VlessOutboundConn, data: []const u8) ![]const u8 {
        var i: usize = 0;
        while (i < data.len and self.vless_resp_state != .done) : (i += 1) {
            const b = data[i];
            switch (self.vless_resp_state) {
                .version => {
                    if (b != 0x00) return error.InvalidVlessResponse;
                    self.vless_resp_state = .addons_len;
                },
                .addons_len => {
                    if (b == 0) {
                        self.vless_resp_state = .done;
                    } else {
                        self.vless_addons_rem = b;
                        self.vless_resp_state = .addons;
                    }
                },
                .addons => {
                    self.vless_addons_rem -= 1;
                    if (self.vless_addons_rem == 0) {
                        self.vless_resp_state = .done;
                    }
                },
                .done => unreachable,
            }
        }
        return data[i..];
    }

    fn resetPendingIfDrained(self: *VlessOutboundConn) void {
        if (self.pending_off == self.pending_len) {
            self.pending_off = 0;
            self.pending_len = 0;
            self.releaseSlot(&self.pending_handle, &self.pending_fallback);
        }
    }

    pub fn read(self: *VlessOutboundConn, pool: ?*SecurityPool, out: []u8) !security.ReadStep {
        const p: *SecurityPool = if (self.sec == .tls or self.sec == .reality) pool.? else undefined;
        if (self.decoded_off < self.decoded_len) {
            const dec = self.getSlotSlice(self.decoded_handle, self.decoded_fallback).?;
            const avail = self.decoded_len - self.decoded_off;
            const take = @min(out.len, avail);
            @memcpy(out[0..take], dec[self.decoded_off .. self.decoded_off + take]);
            self.decoded_off += @intCast(take);
            if (self.decoded_off == self.decoded_len) {
                self.decoded_off = 0;
                self.decoded_len = 0;
                self.releaseSlot(&self.decoded_handle, &self.decoded_fallback);
            }
            return .{ .data = take };
        }

        if (!self.framing.isFramed()) {
            while (self.pending_off < self.pending_len) {
                const pend = self.getSlotSlice(self.pending_handle, self.pending_fallback).?;
                const avail = self.pending_len - self.pending_off;
                const take = @min(out.len, avail);
                const raw = pend[self.pending_off .. self.pending_off + take];
                const payload = try self.stripVlessRespHeader(raw);
                const plen = payload.len;
                if (plen > 0) {
                    @memcpy(out[0..plen], payload);
                }
                self.pending_off += @intCast(take);
                self.resetPendingIfDrained();
                if (plen > 0) {
                    return .{ .data = plen };
                }
            }
            while (true) {
                const res = try self.sec.read(p, self.fd, out);
                switch (res) {
                    .data => |n| {
                        const payload = try self.stripVlessRespHeader(out[0..n]);
                        if (payload.len == 0) continue;
                        if (payload.ptr != out.ptr) {
                            std.mem.copyForwards(u8, out[0..payload.len], payload);
                        }
                        if (self.state == .ready and self.vision_active and self.sec != .bypass_direct) {
                            if (self.vision_detector.feed(out[0..payload.len]) == .switch_to_bypass_direct) {
                                self.sec.deinit(p);
                                self.sec = .bypass_direct;
                            }
                        }
                        return .{ .data = payload.len };
                    },
                    else => return res,
                }
            }
        }

        while (true) {
            if (self.pending_off < self.pending_len) {
                const pend = self.getSlotSlice(self.pending_handle, self.pending_fallback).?;
                var pong_buf: [ws_mod.MAX_HEADER_LEN + ws_mod.MAX_CONTROL_PAYLOAD]u8 = undefined;
                switch (self.framing.decodeRead(pend[self.pending_off..self.pending_len], &pong_buf)) {
                    .need_more => |c| {
                        self.pending_off += @intCast(c);
                        if (self.pending_off < self.pending_len) {
                            const rem = self.pending_len - self.pending_off;
                            std.mem.copyForwards(u8, pend[0..rem], pend[self.pending_off..self.pending_len]);
                            self.pending_off = 0;
                            self.pending_len = @intCast(rem);
                        } else {
                            self.pending_off = 0;
                            self.pending_len = 0;
                        }
                        if (self.pending_len == pend.len) return error.InvalidWsFrame;
                    },
                    .pong_ignored => |c| {
                        self.pending_off += @intCast(c);
                        self.resetPendingIfDrained();
                        continue;
                    },
                    .send_pong => |pong| {
                        self.pending_off += @intCast(pong.consumed);
                        self.resetPendingIfDrained();
                        _ = self.sec.write(p, self.fd, pong.frame) catch {};
                        continue;
                    },
                    .close => |c| {
                        self.pending_off += @intCast(c);
                        self.resetPendingIfDrained();
                        return .eof;
                    },
                    .err => return error.InvalidWsFrame,
                    .data => |d| {
                        const payload = try self.stripVlessRespHeader(d.payload);
                        self.pending_off += @intCast(d.consumed);
                        if (payload.len > 0) {
                            if (payload.len <= out.len) {
                                @memcpy(out[0..payload.len], payload);
                                self.resetPendingIfDrained();
                                return .{ .data = payload.len };
                            }
                            @memcpy(out, payload[0..out.len]);
                            const rem = payload.len - out.len;
                            const dec = try self.ensureSlotSlice(&self.decoded_handle, &self.decoded_fallback);
                            @memcpy(dec[0..rem], payload[out.len..]);
                            self.decoded_off = 0;
                            self.decoded_len = @intCast(rem);
                            self.resetPendingIfDrained();
                            return .{ .data = out.len };
                        }
                        self.resetPendingIfDrained();
                        continue;
                    },
                }
            }

            const pend = try self.ensureSlotSlice(&self.pending_handle, &self.pending_fallback);
            const rr = try self.sec.read(p, self.fd, pend[self.pending_len..]);
            switch (rr) {
                .data => |n| self.pending_len += @intCast(n),
                .eof, .want_read, .want_write => {
                    self.resetPendingIfDrained();
                    return switch (rr) {
                        .eof => .eof,
                        .want_read => .want_read,
                        .want_write => .want_write,
                        .data => unreachable,
                    };
                },
            }
        }
    }

    pub fn write(self: *VlessOutboundConn, pool: ?*SecurityPool, data: []const u8) !security.WriteStep {
        const p: *SecurityPool = if (self.sec == .tls or self.sec == .reality) pool.? else undefined;
        if (self.xhttp_packet_up) {
            if (data.len == 0) return .{ .written = 0 };
            try self.sendPacketUpUplink(data);
            return .{ .written = data.len };
        }
        if (!self.framing.isFramed()) {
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

        if (self.tx_off == self.tx_len) {
            const chunk_len = @min(data.len, MAX_FRAMED_WRITE_CHUNK);
            const tx = try self.ensureSlotSlice(&self.tx_handle, &self.tx_fallback);
            const framed = try self.framing.encodeWrite(data[0..chunk_len], tx);
            if (framed.ptr != tx.ptr) {
                @memcpy(tx[0..framed.len], framed);
            }
            self.tx_len = @intCast(framed.len);
            self.tx_off = 0;
            self.tx_src_len = @intCast(chunk_len);
        }

        const tx = self.getSlotSlice(self.tx_handle, self.tx_fallback).?;
        while (self.tx_off < self.tx_len) {
            const wr = try self.sec.write(p, self.fd, tx[self.tx_off..self.tx_len]);
            switch (wr) {
                .written => |n| {
                    if (n == 0) return error.BrokenPipe;
                    self.tx_off += @intCast(n);
                },
                .want_read => return .want_read,
                .want_write => return .want_write,
            }
        }

        const consumed = self.tx_src_len;
        self.tx_off = 0;
        self.tx_len = 0;
        self.tx_src_len = 0;
        self.releaseSlot(&self.tx_handle, &self.tx_fallback);
        return .{ .written = consumed };
    }

    fn sendPacketUpUplink(self: *VlessOutboundConn, payload: []const u8) !void {
        if (!build_options.with_xhttp) return error.TransportNotCompiled;
        if (self.xhttp_prev_uplink_fd != sys.invalid_fd) {
            sys.closeSocket(self.xhttp_prev_uplink_fd);
            self.xhttp_prev_uplink_fd = sys.invalid_fd;
        }
        const srv_info = l4_tcp.endpointToSockAddr(self.xhttp_srv_addr) orelse return VlessAdapterError.InvalidServerAddress;
        const fd = try sys.createNonBlockingTcpSocket(srv_info.family);
        errdefer sys.closeSocket(fd);
        sys.setTcpNoDelay(fd, true) catch {};

        const conn_res = try sys.connectNonBlocking(fd, srv_info.sa.asSockAddr(), srv_info.sa.len);
        if (conn_res == .InProgress) {
            var pfd = [_]std.posix.pollfd{.{ .fd = fd, .events = std.posix.POLL.OUT, .revents = 0 }};
            _ = std.posix.poll(&pfd, 5000) catch return error.ConnectionRefused;
            if (!(sys.getSocketError(fd) catch false)) return error.ConnectionRefused;
        }

        var hdr_buf: [2048]u8 = undefined;
        const xopts = xhttp_mod.Options{
            .mode = .packet_up,
            .path = self.transport_opts.path,
            .host = self.transport_opts.host,
            .padding = .{ .min = 0, .max = 0 },
        };
        const hdr = try xhttp_mod.buildUplinkRequest(&hdr_buf, xopts, &self.xhttp_sid, self.xhttp_seq, payload.len);
        self.xhttp_seq += 1;

        try writeAllBlocking(fd, hdr);
        if (payload.len > 0) try writeAllBlocking(fd, payload);
        sys.shutdownWrite(fd);
        self.xhttp_prev_uplink_fd = fd;
    }

    fn writeAllBlocking(fd: sys.Fd, data: []const u8) !void {
        var off: usize = 0;
        while (off < data.len) {
            const wr = sys.writeSocket(fd, data[off..]) catch return error.BrokenPipe;
            switch (wr) {
                .Ok => |n| {
                    if (n == 0) return error.BrokenPipe;
                    off += n;
                },
                .WouldBlock => {
                    var pfd = [_]std.posix.pollfd{.{ .fd = fd, .events = std.posix.POLL.OUT, .revents = 0 }};
                    _ = std.posix.poll(&pfd, 5000) catch return error.BrokenPipe;
                },
                else => return error.BrokenPipe,
            }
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
        const hs_entry = self.getHandshake() orelse return error.InvalidState;
        const p: *SecurityPool = if (self.sec == .tls or self.sec == .reality) pool.? else undefined;
        while (hs_entry.hs_off < hs_entry.hs_len) {
            const wr = try self.sec.write(p, self.fd, hs_entry.hs_buf[hs_entry.hs_off..hs_entry.hs_len]);
            switch (wr) {
                .written => |n| {
                    if (n == 0) return error.BrokenPipe;
                    hs_entry.hs_off += @intCast(n);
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
        const hs_entry = self.getHandshake() orelse return error.InvalidState;
        const p: *SecurityPool = if (self.sec == .tls or self.sec == .reality) pool.? else undefined;
        var buf: [2048]u8 = undefined;
        while (true) {
            const rr = try self.sec.read(p, self.fd, &buf);
            switch (rr) {
                .data => |n| {
                    switch (self.framing.feedHandshakeWith(&hs_entry.transport_hs, buf[0..n], self.transport_opts, &.{}, null)) {
                        .need_more => continue,
                        .err => return error.TransportHandshakeFailed,
                        .reject => return error.TransportHandshakeFailed,
                        .done => |d| {
                            const leftover = buf[d.consumed..n];
                            if (leftover.len > 0) {
                                const pend = try self.ensureSlotSlice(&self.pending_handle, &self.pending_fallback);
                                @memcpy(pend[0..leftover.len], leftover);
                                self.pending_off = 0;
                                self.pending_len = @intCast(leftover.len);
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
        const hs_entry = self.getHandshake() orelse return error.InvalidState;
        if (self.xhttp_packet_up) {
            if (hs_entry.req_off < hs_entry.req_len) {
                try self.sendPacketUpUplink(hs_entry.req_buf[hs_entry.req_off..hs_entry.req_len]);
                hs_entry.req_off = hs_entry.req_len;
            }
            self.releaseHandshake();
            self.state = .ready;
            try self.setInterest(poller, token, .{ .read = true, .write = false });
            return;
        }
        const p: *SecurityPool = if (self.sec == .tls or self.sec == .reality) pool.? else undefined;
        while (hs_entry.req_off < hs_entry.req_len) {
            const wr = try self.sec.write(p, self.fd, hs_entry.req_buf[hs_entry.req_off..hs_entry.req_len]);
            switch (wr) {
                .written => |n| {
                    if (n == 0) return error.BrokenPipe;
                    hs_entry.req_off += @intCast(n);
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
        // Transition immediately to .ready so client data can be forwarded without blocking
        // on the lazy VLESS response header [0x00, 0x00].
        self.releaseHandshake();
        self.state = .ready;
        try self.setInterest(poller, token, .{ .read = true, .write = false });
    }

    pub const RelayPumpOutcome = enum {
        ok,
        close,
        abort,
    };

    pub fn pumpRelayRead(
        self: *VlessOutboundConn,
        w: *Worker,
        slot: u32,
        gen: u24,
        pool_ptr: ?*SecurityPool,
        token: poller_mod.EventToken,
        now_ms: i64,
    ) RelayPumpOutcome {
        const s = w.sessions.get(slot, gen) orelse return .ok;
        while (s.lifecycle.canReadSource(.target_to_client)) {
            const h = w.pool.acquire() orelse break;
            const rr = self.read(pool_ptr, w.pool.slice(h)) catch {
                w.pool.release(h) catch {};
                return .abort;
            };
            switch (rr) {
                .data => |n| {
                    _ = s.lifecycle.onDataRead(.target_to_client, h, n) catch {
                        w.pool.release(h) catch {};
                        return .abort;
                    };
                    const out = duplex_pump.pumpWrite(sys, s.client_fd, .target_to_client, &s.lifecycle, &w.pool);
                    if (out.aborted or out.terminated) return .close;
                    if (out.want_dest_write) {
                        w.setInterest(slot, gen, .client, .{ .read = s.client_interest.read, .write = true });
                    }
                },
                .eof => {
                    w.pool.release(h) catch {};
                    const act = s.lifecycle.onSourceEof(.target_to_client, now_ms);
                    if (act.shutdown_dest_write) sys.shutdownWrite(s.client_fd);
                    if (act.session_terminated) return .close;
                    self.setInterest(&w.poller, token, .{ .read = false, .write = self.interest.write }) catch {};
                    break;
                },
                .want_read => {
                    w.pool.release(h) catch {};
                    break;
                },
                .want_write => {
                    w.pool.release(h) catch {};
                    self.setInterest(&w.poller, token, .{ .read = self.interest.read, .write = true }) catch {};
                    break;
                },
            }
        }
        return .ok;
    }

    pub fn pumpRelayWrite(
        self: *VlessOutboundConn,
        w: *Worker,
        slot: u32,
        gen: u24,
        pool_ptr: ?*SecurityPool,
        token: poller_mod.EventToken,
    ) RelayPumpOutcome {
        const s = w.sessions.get(slot, gen) orelse return .ok;
        const d_idx = @backingInt(tcp_lifecycle.Direction.client_to_target);
        while (s.lifecycle.queues[d_idx].peek(&w.pool)) |slice| {
            const wr = self.write(pool_ptr, slice) catch return .abort;
            switch (wr) {
                .written => |n| {
                    const res = s.lifecycle.onDestWrite(.client_to_target, n) catch return .abort;
                    if (res.consumed_handle) |h| w.pool.release(h) catch {};
                    if (res.action.resume_source_read) {
                        w.setInterest(slot, gen, .client, .{ .read = true, .write = s.client_interest.write });
                    }
                    if (res.action.session_terminated) return .close;
                },
                .want_write => {
                    self.setInterest(&w.poller, token, .{ .read = self.interest.read, .write = true }) catch {};
                    return .ok;
                },
                .want_read => {
                    self.setInterest(&w.poller, token, .{ .read = true, .write = self.interest.write }) catch {};
                    return .ok;
                },
            }
        }
        self.setInterest(&w.poller, token, .{ .read = self.interest.read, .write = false }) catch {};
        return .ok;
    }

    pub fn setInterest(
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

comptime {
    std.debug.assert(@sizeOf(VlessOutboundConn) <= 2048);
}

/// L4 TCP listener forwarding accepted connections through a VLESS outbound server.
pub const VlessForwardServer = struct {
    allocator: std.mem.Allocator,
    worker: Worker,
    target: address.Endpoint,
    opts: VlessOutboundOptions,
    sec_pool: ?SecurityPool,
    outbound_hs_pool: OutboundHandshakePool,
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
            const sec_mode: security_pool.PoolMode = if (opts.reality.enabled) .reality_only else .tls_only;
            sec_pool = try SecurityPool.initFromBudgetsWithMode(allocator, cfg.budgets, sec_mode);
        }
        errdefer if (sec_pool) |*p| p.deinit();

        var outbound_hs_pool = try OutboundHandshakePool.init(allocator, cfg.budgets.handshakes);
        errdefer outbound_hs_pool.deinit(allocator);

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
            .outbound_hs_pool = outbound_hs_pool,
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
        self.outbound_hs_pool.deinit(self.allocator);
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
        self.conns[slot].startConnectWithPools(pool_ptr, &w.pool, &self.outbound_hs_pool, &w.poller, token, self.target, .tcp, self.opts) catch {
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
        if (w.sessions.get(slot, gen) == null) return;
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
            switch (conn.pumpRelayRead(w, slot, gen, pool_ptr, token, now_ms)) {
                .ok => {},
                .close => {
                    self.beginForwardClose(w, slot, gen, now_ms);
                    return;
                },
                .abort => {
                    self.abortForward(w, slot, gen);
                    return;
                },
            }
        }
        if (w.sessions.get(slot, gen) != null and ev.writable and conn.state == .ready) {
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
        const token: poller_mod.EventToken = .{ .kind = .udp_assoc, .role = .target, .gen = gen, .slot = slot };
        switch (self.conns[slot].pumpRelayWrite(w, slot, gen, pool_ptr, token)) {
            .ok => {},
            .close => self.beginForwardClose(w, slot, gen, now_ms),
            .abort => self.abortForward(w, slot, gen),
        }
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
