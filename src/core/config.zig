const std = @import("std");
const address = @import("address.zig");
pub const capability = @import("capability.zig");

pub const BUFFER_BLOCK_SIZE: usize = 16 * 1024;

/// Memory sizing preset for embedded routers vs. server deployments.
pub const MemoryProfile = enum {
    openwrt_tiny,
    server,
};

/// Deterministic resource budgets derived from a `MemoryProfile`.
pub const RuntimeBudgets = struct {
    workers: u16,
    pool_blocks: u32,
    tcp_sessions: u32,
    udp_associations: u32,
    handshakes: u32,
    security_slots: u32,

    pub fn fromProfile(profile: MemoryProfile) RuntimeBudgets {
        return switch (profile) {
            .openwrt_tiny => .{
                .workers = 1,
                .pool_blocks = 128,
                .tcp_sessions = 256,
                .udp_associations = 64,
                .handshakes = 32,
                .security_slots = 64,
            },
            .server => .{
                .workers = 4,
                .pool_blocks = 2048,
                .tcp_sessions = 1000,
                .udp_associations = 256,
                .handshakes = 256,
                .security_slots = 512,
            },
        };
    }

    pub fn poolBytes(self: RuntimeBudgets) usize {
        return @as(usize, self.pool_blocks) * BUFFER_BLOCK_SIZE;
    }
};

/// Transport framing configuration for HTTPUpgrade and WebSocket streams.
pub const TransportConfig = struct {
    type: capability.Transport = .raw,
    path: []const u8 = "/",
    host: ?[]const u8 = null,
    max_early_data: u32 = 0,
    early_data_header_name: []const u8 = "Sec-WebSocket-Protocol",
    service_name: []const u8 = "GunService",
    mode: ?[]const u8 = null,
    x_padding_bytes: ?[]const u8 = null,
};

/// TLS configuration shared by inbound listeners and outbound connectors.
pub const TlsConfig = struct {
    enabled: bool = false,
    sni: ?[]const u8 = null,
    alpn: []const []const u8 = &.{},
    ca_path: ?[]const u8 = null,
    cert_path: ?[]const u8 = null,
    key_path: ?[]const u8 = null,
    fingerprint: ?[]const u8 = null,
};

pub const RealityConfig = struct {
    enabled: bool = false,
    private_key: ?[]const u8 = null,
    public_key: ?[]const u8 = null,
    short_id: ?[]const u8 = null,
    short_ids: []const []const u8 = &.{},
    dest: ?[]const u8 = null,
    server_names: []const []const u8 = &.{},
    server_name: ?[]const u8 = null,
    max_time_diff_sec: u64 = 60,
    fingerprint: []const u8 = "chrome",
    mldsa65_seed: ?[]const u8 = null,
    mldsa65_public_key: ?[]const u8 = null,
};

/// Declarative inbound listener configuration.
pub const InboundConfig = struct {
    tag: []const u8,
    protocol: capability.Protocol,
    listen: []const u8,
    transport: capability.Transport = .raw,
    transport_config: ?TransportConfig = null,
    security: capability.Security = .plain,
    flow: capability.Flow = .none,
    network: ?capability.Network = null,
    target: ?[]const u8 = null,
    udp_enabled: bool = false,
    uuid: ?[]const u8 = null,
    users: []const []const u8 = &.{},
    method: ?[]const u8 = null,
    password: ?[]const u8 = null,
    tls: TlsConfig = .{},
    reality: RealityConfig = .{},

    pub fn effectiveNetwork(self: InboundConfig) capability.Network {
        if (self.network) |net| return net;
        return switch (self.protocol) {
            .l4_tcp => .tcp,
            .l4_udp => .udp,
            .socks5 => if (self.udp_enabled) .tcp_udp else .tcp,
            .vless => if (self.flow == .vision) .tcp else .tcp_udp,
            .ss2022 => .tcp_udp,
            else => .tcp,
        };
    }

    pub fn effectiveSecurity(self: InboundConfig) capability.Security {
        if (self.security == .plain) {
            if (self.reality.enabled) return .reality;
            if (self.tls.enabled) return .tls;
        }
        return self.security;
    }

    pub fn effectiveTransport(self: InboundConfig) capability.Transport {
        if (self.transport_config) |tc| return tc.type;
        return self.transport;
    }
};

/// Declarative outbound handler configuration.
pub const OutboundConfig = struct {
    tag: []const u8,
    protocol: capability.Protocol,
    transport: capability.Transport = .raw,
    transport_config: ?TransportConfig = null,
    security: capability.Security = .plain,
    flow: capability.Flow = .none,
    network: ?capability.Network = null,
    bind_interface: ?[]const u8 = null,
    routing_mark: ?u32 = null,
    prefer_ipv6: bool = false,
    server_addr: ?[]const u8 = null,
    uuid: ?[]const u8 = null,
    method: ?[]const u8 = null,
    password: ?[]const u8 = null,
    tls: TlsConfig = .{},
    reality: RealityConfig = .{},

    pub fn effectiveNetwork(self: OutboundConfig) capability.Network {
        if (self.network) |net| return net;
        return switch (self.protocol) {
            .vless => if (self.flow == .vision) .tcp else .tcp_udp,
            else => .tcp_udp,
        };
    }

    pub fn effectiveSecurity(self: OutboundConfig) capability.Security {
        if (self.security == .plain) {
            if (self.reality.enabled) return .reality;
            if (self.tls.enabled) return .tls;
        }
        return self.security;
    }

    pub fn effectiveTransport(self: OutboundConfig) capability.Transport {
        if (self.transport_config) |tc| return tc.type;
        return self.transport;
    }
};

/// DNS resolver endpoints for bootstrap and user queries.
pub const DnsConfig = struct {
    bootstrap_server: ?[]const u8 = null,
    user_server: ?[]const u8 = null,
};

/// Inclusive TCP/UDP port range matcher for routing rules.
pub const PortRangeConfig = struct {
    min: u16,
    max: u16,
};

/// Declarative routing rule configuration.
pub const RouteRuleConfig = struct {
    outbound: []const u8,
    exact_domain: ?[]const u8 = null,
    domain_suffix: ?[]const u8 = null,
    ipv4_cidr: ?[]const u8 = null,
    ipv6_cidr: ?[]const u8 = null,
    port: ?u16 = null,
    port_range: ?PortRangeConfig = null,
};

/// Top-level engine configuration parsed from JSON.
pub const EngineConfig = struct {
    profile: MemoryProfile = .openwrt_tiny,
    inbounds: []const InboundConfig = &.{},
    outbounds: []const OutboundConfig = &.{},
    dns: DnsConfig = .{},
    routes: []const RouteRuleConfig = &.{},
    default_outbound: []const u8 = "direct",
};

/// Validation errors for semantic configuration checks.
pub const ConfigError = error{
    InvalidConfig,
    DuplicateTag,
    InvalidAddress,
    MissingTarget,
    UnexpectedTarget,
    InvalidDnsServer,
    InvalidRouteRule,
    UnknownOutboundTag,
};

/// Error set returned by `loadFromJson`.
pub const LoadError = std.mem.Allocator.Error ||
    std.json.ParseError(std.json.Scanner) ||
    capability.CapabilityError ||
    ConfigError;

/// Reference-counted configuration snapshot for lock-free atomic generation swaps.
pub const ConfigSnapshot = struct {
    generation: u64,
    profile: MemoryProfile,
    budgets: RuntimeBudgets,
    engine: EngineConfig,
    arena: ?std.heap.ArenaAllocator,
    refcount: std.atomic.Value(u32),
    allocator: std.mem.Allocator,

    pub fn create(
        allocator: std.mem.Allocator,
        generation: u64,
        profile: MemoryProfile,
        budgets: RuntimeBudgets,
    ) std.mem.Allocator.Error!*ConfigSnapshot {
        const snap = try allocator.create(ConfigSnapshot);
        snap.* = .{
            .generation = generation,
            .profile = profile,
            .budgets = budgets,
            .engine = .{},
            .arena = null,
            .refcount = std.atomic.Value(u32).init(1),
            .allocator = allocator,
        };
        return snap;
    }

    pub fn retain(self: *ConfigSnapshot) *ConfigSnapshot {
        const prev = self.refcount.fetchAdd(1, .monotonic);
        std.debug.assert(prev > 0);
        return self;
    }

    pub fn release(self: *ConfigSnapshot) void {
        const prev = self.refcount.fetchSub(1, .acq_rel);
        std.debug.assert(prev > 0);
        if (prev == 1) {
            const alloc = self.allocator;
            if (self.arena) |*a| {
                a.deinit();
            }
            alloc.destroy(self);
        }
    }

    /// Convenience alias for `release`.
    pub fn deinit(self: *ConfigSnapshot) void {
        self.release();
    }

    pub fn refCount(self: *const ConfigSnapshot) u32 {
        return self.refcount.load(.acquire);
    }
};

/// Parses and validates `json_bytes` into a refcounted `ConfigSnapshot` owning an `ArenaAllocator`.
pub fn loadFromJson(
    allocator: std.mem.Allocator,
    json_bytes: []const u8,
    compiled_caps: capability.CompiledCapabilities,
) LoadError!*ConfigSnapshot {
    return loadFromJsonWithGeneration(allocator, 1, json_bytes, compiled_caps);
}

/// Parses and validates `json_bytes` with an explicit snapshot `generation`.
pub fn loadFromJsonWithGeneration(
    allocator: std.mem.Allocator,
    generation: u64,
    json_bytes: []const u8,
    compiled_caps: capability.CompiledCapabilities,
) LoadError!*ConfigSnapshot {
    const snap = try allocator.create(ConfigSnapshot);
    errdefer allocator.destroy(snap);

    snap.* = .{
        .generation = generation,
        .profile = .openwrt_tiny,
        .budgets = RuntimeBudgets.fromProfile(.openwrt_tiny),
        .engine = .{},
        .arena = std.heap.ArenaAllocator.init(allocator),
        .refcount = std.atomic.Value(u32).init(1),
        .allocator = allocator,
    };
    errdefer snap.arena.?.deinit();

    const arena_alloc = snap.arena.?.allocator();
    var scanner = std.json.Scanner.initCompleteInput(allocator, json_bytes);
    defer scanner.deinit();

    const parsed = try std.json.parseFromTokenSourceLeaky(
        EngineConfig,
        arena_alloc,
        &scanner,
        .{
            .allocate = .alloc_always,
            .ignore_unknown_fields = false,
        },
    );

    try validateEngineConfig(&parsed, compiled_caps);

    snap.profile = parsed.profile;
    snap.budgets = RuntimeBudgets.fromProfile(parsed.profile);
    snap.engine = parsed;
    return snap;
}

fn validateEngineConfig(
    cfg: *const EngineConfig,
    compiled_caps: capability.CompiledCapabilities,
) (capability.CapabilityError || ConfigError)!void {
    for (cfg.inbounds, 0..) |inb, i| {
        if (inb.tag.len == 0) return ConfigError.InvalidConfig;
        for (cfg.inbounds[0..i]) |prev| {
            if (std.mem.eql(u8, prev.tag, inb.tag)) return ConfigError.DuplicateTag;
        }

        _ = address.ListenTarget.parse(inb.listen) catch return ConfigError.InvalidAddress;

        const inb_sec = inb.effectiveSecurity();
        if (inb.security == .reality and inb.tls.enabled) return ConfigError.InvalidConfig;
        const inb_transport = inb.effectiveTransport();
        if (inb.transport_config) |tc| {
            if (inb.transport != .raw and inb.transport != tc.type) return ConfigError.InvalidConfig;
            try validateTransportConfig(tc);
        }

        try capability.validate(.{
            .direction = .inbound,
            .protocol = inb.protocol,
            .transport = inb_transport,
            .security = inb_sec,
            .flow = inb.flow,
            .network = inb.effectiveNetwork(),
        }, compiled_caps);

        switch (inb.protocol) {
            .l4_tcp, .l4_udp => {
                const target = inb.target orelse return ConfigError.MissingTarget;
                _ = address.Endpoint.parse(target) catch return ConfigError.InvalidAddress;
            },
            .socks5 => {
                if (inb.target != null) return ConfigError.UnexpectedTarget;
            },
            .vless => {
                if (inb.target != null) return ConfigError.UnexpectedTarget;
                if (inb.uuid == null and inb.users.len == 0) return ConfigError.InvalidConfig;
                if (inb.uuid) |u| {
                    if (!isValidUuidOrString(u)) return ConfigError.InvalidConfig;
                }
                for (inb.users) |u| {
                    if (!isValidUuidOrString(u)) return ConfigError.InvalidConfig;
                }
                try validateTlsConfig(inb.tls, inb_sec, true);
                try validateRealityConfig(inb.reality, inb_sec, true);
            },
            .ss2022 => {
                if (inb.target != null) return ConfigError.UnexpectedTarget;
                try validateSs2022Fields(inb.method, inb.password);
            },
            else => {},
        }
    }

    for (cfg.outbounds, 0..) |out, i| {
        if (out.tag.len == 0) return ConfigError.InvalidConfig;
        for (cfg.outbounds[0..i]) |prev| {
            if (std.mem.eql(u8, prev.tag, out.tag)) return ConfigError.DuplicateTag;
        }

        if (out.bind_interface) |iface| {
            if (iface.len == 0) return ConfigError.InvalidConfig;
        }

        const out_sec = out.effectiveSecurity();
        if (out.security == .reality and out.tls.enabled) return ConfigError.InvalidConfig;
        const out_transport = out.effectiveTransport();
        if (out.transport_config) |tc| {
            if (out.transport != .raw and out.transport != tc.type) return ConfigError.InvalidConfig;
            try validateTransportConfig(tc);
        }

        try capability.validate(.{
            .direction = .outbound,
            .protocol = out.protocol,
            .transport = out_transport,
            .security = out_sec,
            .flow = out.flow,
            .network = out.effectiveNetwork(),
        }, compiled_caps);

        if (out.protocol == .vless) {
            const saddr = out.server_addr orelse return ConfigError.MissingTarget;
            _ = address.Endpoint.parse(saddr) catch return ConfigError.InvalidAddress;
            const u = out.uuid orelse return ConfigError.InvalidConfig;
            if (!isValidUuidOrString(u)) return ConfigError.InvalidConfig;
            try validateTlsConfig(out.tls, out_sec, false);
            try validateRealityConfig(out.reality, out_sec, false);
        } else if (out.protocol == .ss2022) {
            const saddr = out.server_addr orelse return ConfigError.MissingTarget;
            _ = address.Endpoint.parse(saddr) catch return ConfigError.InvalidAddress;
            try validateSs2022Fields(out.method, out.password);
        }
    }

    if (cfg.dns.bootstrap_server) |s| try validateDnsServer(s);
    if (cfg.dns.user_server) |s| try validateDnsServer(s);

    if (cfg.default_outbound.len == 0) return ConfigError.InvalidConfig;
    if (!isKnownOutbound(cfg.outbounds, cfg.default_outbound)) {
        return ConfigError.UnknownOutboundTag;
    }

    for (cfg.routes) |rule| {
        if (rule.outbound.len == 0) return ConfigError.InvalidRouteRule;
        if (!isKnownOutbound(cfg.outbounds, rule.outbound)) {
            return ConfigError.UnknownOutboundTag;
        }
        if (rule.exact_domain) |d| {
            if (d.len == 0) return ConfigError.InvalidRouteRule;
        }
        if (rule.domain_suffix) |d| {
            if (d.len == 0) return ConfigError.InvalidRouteRule;
        }
        if (rule.port_range) |pr| {
            if (pr.min > pr.max) return ConfigError.InvalidRouteRule;
        }
        if (rule.ipv4_cidr) |cidr| try validateCidr(cidr, true);
        if (rule.ipv6_cidr) |cidr| try validateCidr(cidr, false);
    }
}

fn validateTransportConfig(tc: TransportConfig) ConfigError!void {
    if (tc.path.len == 0 or tc.path[0] != '/') return ConfigError.InvalidConfig;
    for (tc.path) |ch| {
        if (ch == ' ' or ch == '\r' or ch == '\n') return ConfigError.InvalidConfig;
    }
    if (tc.host) |h| {
        if (h.len == 0) return ConfigError.InvalidConfig;
        for (h) |ch| {
            if (ch == '\r' or ch == '\n') return ConfigError.InvalidConfig;
        }
    }
    if (tc.early_data_header_name.len == 0) return ConfigError.InvalidConfig;
    if (tc.max_early_data > 0 and tc.type != .ws) return ConfigError.InvalidConfig;
}

fn isValidUuidOrString(text: []const u8) bool {
    switch (text.len) {
        0 => return false,
        32 => {
            for (text) |ch| {
                if (!std.ascii.isHex(ch)) return false;
            }
            return true;
        },
        36 => {
            if (text[8] != '-' or text[13] != '-' or text[18] != '-' or text[23] != '-') return false;
            for (text, 0..) |ch, i| {
                if (i == 8 or i == 13 or i == 18 or i == 23) continue;
                if (!std.ascii.isHex(ch)) return false;
            }
            return true;
        },
        else => return text.len <= 30,
    }
}

fn validateTlsConfig(tls: TlsConfig, sec: capability.Security, is_inbound: bool) ConfigError!void {
    if (sec == .tls) {
        if (is_inbound) {
            const cert = tls.cert_path orelse return ConfigError.InvalidConfig;
            const key = tls.key_path orelse return ConfigError.InvalidConfig;
            if (cert.len == 0 or key.len == 0) return ConfigError.InvalidConfig;
        }
        if (tls.ca_path) |p| if (p.len == 0) return ConfigError.InvalidConfig;
        if (tls.sni) |s| if (s.len == 0) return ConfigError.InvalidConfig;
        for (tls.alpn) |a| {
            if (a.len == 0) return ConfigError.InvalidConfig;
        }
    } else if (tls.enabled) {
        return ConfigError.InvalidConfig;
    }
}

fn validateRealityConfig(rc: RealityConfig, sec: capability.Security, is_inbound: bool) ConfigError!void {
    if (sec == .reality) {
        if (is_inbound) {
            const pk = rc.private_key orelse return ConfigError.InvalidConfig;
            if (pk.len == 0) return ConfigError.InvalidConfig;
            const dest = rc.dest orelse return ConfigError.InvalidConfig;
            if (dest.len == 0) return ConfigError.InvalidConfig;
            _ = address.Endpoint.parse(dest) catch return ConfigError.InvalidAddress;
            if (rc.server_names.len == 0 and rc.server_name == null) return ConfigError.InvalidConfig;
        } else {
            const pub_k = rc.public_key orelse return ConfigError.InvalidConfig;
            if (pub_k.len == 0) return ConfigError.InvalidConfig;
            const sid = rc.short_id orelse return ConfigError.InvalidConfig;
            if (sid.len == 0) return ConfigError.InvalidConfig;
        }
        if (!std.mem.eql(u8, rc.fingerprint, "chrome") and !std.mem.eql(u8, rc.fingerprint, "firefox")) {
            return ConfigError.InvalidConfig;
        }
    } else if (rc.enabled) {
        return ConfigError.InvalidConfig;
    }
}

fn validateSs2022Fields(method_opt: ?[]const u8, password_opt: ?[]const u8) ConfigError!void {
    const method = method_opt orelse return ConfigError.InvalidConfig;
    if (!std.mem.eql(u8, method, "2022-blake3-aes-128-gcm") and
        !std.mem.eql(u8, method, "2022-blake3-aes-256-gcm") and
        !std.mem.eql(u8, method, "2022-blake3-chacha20-poly1305"))
    {
        return ConfigError.InvalidConfig;
    }
    const pw = password_opt orelse return ConfigError.InvalidConfig;
    if (pw.len == 0) return ConfigError.InvalidConfig;
}

fn isKnownOutbound(outbounds: []const OutboundConfig, tag: []const u8) bool {
    for (outbounds) |out| {
        if (std.mem.eql(u8, out.tag, tag)) return true;
    }
    return outbounds.len == 0 and (std.mem.eql(u8, tag, "direct") or std.mem.eql(u8, tag, "block"));
}

fn validateDnsServer(server: []const u8) ConfigError!void {
    if (server.len == 0) return ConfigError.InvalidDnsServer;
    if (address.Address.parseIp(server)) |_| {
        return;
    } else |_| {}
    if (address.Endpoint.parse(server)) |_| {
        return;
    } else |_| {}
    return ConfigError.InvalidDnsServer;
}

fn validateCidr(text: []const u8, expect_ipv4: bool) ConfigError!void {
    var it = std.mem.splitScalar(u8, text, '/');
    const ip_str = it.next() orelse return ConfigError.InvalidRouteRule;
    const mask_str = it.next();
    if (it.next() != null) return ConfigError.InvalidRouteRule;

    const parsed_ip = address.Address.parseIp(ip_str) catch return ConfigError.InvalidRouteRule;
    if (expect_ipv4) {
        if (parsed_ip != .ipv4) return ConfigError.InvalidRouteRule;
        if (mask_str) |m| {
            const val = std.fmt.parseInt(u8, m, 10) catch return ConfigError.InvalidRouteRule;
            if (val > 32) return ConfigError.InvalidRouteRule;
        }
    } else {
        if (parsed_ip != .ipv6) return ConfigError.InvalidRouteRule;
        if (mask_str) |m| {
            const val = std.fmt.parseInt(u8, m, 10) catch return ConfigError.InvalidRouteRule;
            if (val > 128) return ConfigError.InvalidRouteRule;
        }
    }
}

test {
    std.testing.refAllDecls(capability);
}

test "MemoryProfile presets match target budgets" {
    const tiny = RuntimeBudgets.fromProfile(.openwrt_tiny);
    try std.testing.expectEqual(@as(u16, 1), tiny.workers);
    try std.testing.expectEqual(@as(u32, 128), tiny.pool_blocks);
    try std.testing.expectEqual(@as(usize, 2 * 1024 * 1024), tiny.poolBytes());
    try std.testing.expectEqual(@as(u32, 256), tiny.tcp_sessions);
    try std.testing.expectEqual(@as(u32, 64), tiny.udp_associations);
    try std.testing.expectEqual(@as(u32, 32), tiny.handshakes);
    try std.testing.expectEqual(@as(u32, 64), tiny.security_slots);

    const srv = RuntimeBudgets.fromProfile(.server);
    try std.testing.expectEqual(@as(u32, 2048), srv.pool_blocks);
    try std.testing.expectEqual(@as(usize, 32 * 1024 * 1024), srv.poolBytes());
    try std.testing.expectEqual(@as(u32, 1000), srv.tcp_sessions);
    try std.testing.expectEqual(@as(u32, 256), srv.udp_associations);
    try std.testing.expectEqual(@as(u32, 256), srv.handshakes);
    try std.testing.expectEqual(@as(u32, 512), srv.security_slots);
}

test "ConfigSnapshot refcount lifecycle and atomic generation swap" {
    const alloc = std.testing.allocator;
    const snap1 = try ConfigSnapshot.create(alloc, 1, .openwrt_tiny, RuntimeBudgets.fromProfile(.openwrt_tiny));
    try std.testing.expectEqual(@as(u32, 1), snap1.refCount());

    var active = std.atomic.Value(*ConfigSnapshot).init(snap1);

    const worker_ref = active.load(.acquire).retain();
    try std.testing.expectEqual(@as(u32, 2), snap1.refCount());

    const snap2 = try ConfigSnapshot.create(alloc, 2, .server, RuntimeBudgets.fromProfile(.server));
    const old = active.swap(snap2, .acq_rel);
    old.release();

    try std.testing.expectEqual(@as(u32, 1), snap1.refCount());
    try std.testing.expectEqual(@as(u64, 1), worker_ref.generation);
    worker_ref.release();

    active.load(.acquire).release();
}

test "loadFromJson parses full M1 config into arena-backed ConfigSnapshot" {
    const json =
        \\{
        \\  "profile": "server",
        \\  "inbounds": [
        \\    { "tag": "tcp-relay", "protocol": "l4_tcp", "listen": "0.0.0.0:8080", "target": "10.0.0.2:80" },
        \\    { "tag": "udp-relay", "protocol": "l4_udp", "listen": "0.0.0.0:5353", "target": "8.8.8.8:53" },
        \\    { "tag": "socks-in", "protocol": "socks5", "listen": "127.0.0.1:1080", "udp_enabled": true }
        \\  ],
        \\  "outbounds": [
        \\    { "tag": "direct", "protocol": "direct", "bind_interface": "eth0", "routing_mark": 255, "prefer_ipv6": true },
        \\    { "tag": "block", "protocol": "block" }
        \\  ],
        \\  "dns": {
        \\    "bootstrap_server": "1.1.1.1",
        \\    "user_server": "9.9.9.9:53"
        \\  },
        \\  "routes": [
        \\    { "outbound": "block", "domain_suffix": "ads.example.com", "port": 443 },
        \\    { "outbound": "direct", "ipv4_cidr": "10.0.0.0/8", "port_range": { "min": 80, "max": 443 } }
        \\  ],
        \\  "default_outbound": "direct"
        \\}
    ;

    const caps = capability.CompiledCapabilities{ .os = .linux };
    const snap = try loadFromJson(std.testing.allocator, json, caps);
    defer snap.deinit();

    try std.testing.expectEqual(MemoryProfile.server, snap.profile);
    try std.testing.expectEqual(@as(u32, 2048), snap.budgets.pool_blocks);
    try std.testing.expectEqual(@as(usize, 3), snap.engine.inbounds.len);
    try std.testing.expectEqualStrings("socks-in", snap.engine.inbounds[2].tag);
    try std.testing.expectEqual(capability.Network.tcp_udp, snap.engine.inbounds[2].effectiveNetwork());
    try std.testing.expectEqual(@as(usize, 2), snap.engine.outbounds.len);
    try std.testing.expectEqualStrings("eth0", snap.engine.outbounds[0].bind_interface.?);
    try std.testing.expectEqual(@as(u32, 255), snap.engine.outbounds[0].routing_mark.?);
    try std.testing.expect(snap.engine.outbounds[0].prefer_ipv6);
    try std.testing.expectEqualStrings("1.1.1.1", snap.engine.dns.bootstrap_server.?);
    try std.testing.expectEqualStrings("9.9.9.9:53", snap.engine.dns.user_server.?);
    try std.testing.expectEqual(@as(usize, 2), snap.engine.routes.len);
}

test "loadFromJson rejects unknown or unsupported capabilities fail-fast" {
    const caps = capability.CompiledCapabilities{ .os = .linux };

    try std.testing.expectError(
        error.UnknownField,
        loadFromJson(std.testing.allocator, "{ \"unknown_key\": true }", caps),
    );
    try std.testing.expectError(
        error.InvalidEnumTag,
        loadFromJson(std.testing.allocator, "{ \"inbounds\": [{ \"tag\": \"x\", \"protocol\": \"vmess\", \"listen\": \"127.0.0.1:1080\" }] }", caps),
    );
    try std.testing.expectError(
        capability.CapabilityError.UnsupportedProtocol,
        loadFromJson(std.testing.allocator, "{ \"outbounds\": [{ \"tag\": \"v\", \"protocol\": \"vless\" }] }", caps),
    );
    try std.testing.expectError(
        capability.CapabilityError.UnsupportedTransport,
        loadFromJson(std.testing.allocator, "{ \"inbounds\": [{ \"tag\": \"s\", \"protocol\": \"socks5\", \"listen\": \"127.0.0.1:1080\", \"transport\": \"ws\" }] }", caps),
    );
    try std.testing.expectError(
        capability.CapabilityError.TlsNotCompiled,
        loadFromJson(std.testing.allocator, "{ \"inbounds\": [{ \"tag\": \"s\", \"protocol\": \"socks5\", \"listen\": \"127.0.0.1:1080\", \"security\": \"tls\" }] }", caps),
    );
    try std.testing.expectError(
        ConfigError.MissingTarget,
        loadFromJson(std.testing.allocator, "{ \"inbounds\": [{ \"tag\": \"t\", \"protocol\": \"l4_tcp\", \"listen\": \"127.0.0.1:8080\" }] }", caps),
    );
    try std.testing.expectError(
        ConfigError.UnknownOutboundTag,
        loadFromJson(std.testing.allocator, "{ \"routes\": [{ \"outbound\": \"missing\", \"port\": 80 }] }", caps),
    );
    try std.testing.expectError(
        ConfigError.InvalidRouteRule,
        loadFromJson(std.testing.allocator, "{ \"routes\": [{ \"outbound\": \"direct\", \"port_range\": { \"min\": 500, \"max\": 100 } }] }", caps),
    );
}

test "loadFromJson and ConfigSnapshot refcount handle all allocation failures" {
    const json =
        \\{
        \\  "profile": "openwrt_tiny",
        \\  "inbounds": [
        \\    { "tag": "socks-in", "protocol": "socks5", "listen": "127.0.0.1:1080", "udp_enabled": true }
        \\  ],
        \\  "outbounds": [
        \\    { "tag": "direct", "protocol": "direct", "bind_interface": "eth0" },
        \\    { "tag": "block", "protocol": "block" }
        \\  ],
        \\  "dns": { "bootstrap_server": "1.1.1.1", "user_server": "8.8.8.8:53" },
        \\  "routes": [
        \\    { "outbound": "block", "exact_domain": "bad.example.com" }
        \\  ]
        \\}
    ;

    const OomTest = struct {
        fn run(allocator: std.mem.Allocator) !void {
            const snap = try loadFromJson(allocator, json, .{ .os = .linux });
            const retained = snap.retain();
            snap.release();
            retained.deinit();
        }
    }.run;

    try std.testing.checkAllAllocationFailures(std.testing.allocator, OomTest, .{});
}
