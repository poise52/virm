const std = @import("std");
const address = @import("address.zig");
const capability = @import("capability.zig");
const config = @import("config.zig");

pub const XrayError = error{
    MissingSettings,
    MissingEncryption,
    InvalidEncryption,
    InvalidVlessUser,
    UnsupportedXrayTransport,
    UnsupportedXraySecurity,
    UnsupportedXrayProtocol,
    InvalidTlsSettings,
    InvalidStreamSettings,
};

pub const ImportError = std.mem.Allocator.Error ||
    std.json.ParseError(std.json.Scanner) ||
    capability.CapabilityError ||
    config.ConfigError ||
    XrayError;

const XrayCertificate = struct {
    certificateFile: ?[]const u8 = null,
    keyFile: ?[]const u8 = null,
};

const XrayTlsSettings = struct {
    serverName: ?[]const u8 = null,
    alpn: []const []const u8 = &.{},
    allowInsecure: bool = false,
    fingerprint: ?[]const u8 = null,
    certificates: []const XrayCertificate = &.{},
};

const XrayHeaders = struct {
    Host: ?[]const u8 = null,
    host: ?[]const u8 = null,
};

const XrayWsSettings = struct {
    path: ?[]const u8 = null,
    host: ?[]const u8 = null,
    headers: ?XrayHeaders = null,
};

const XrayHttpUpgradeSettings = struct {
    path: ?[]const u8 = null,
    host: ?[]const u8 = null,
};

const XrayHttpSettings = struct {
    path: ?[]const u8 = null,
    host: []const []const u8 = &.{},
};

const XrayGrpcSettings = struct {
    serviceName: ?[]const u8 = null,
    multiMode: bool = false,
    authority: ?[]const u8 = null,
};

const XrayXhttpSettings = struct {
    path: ?[]const u8 = null,
    host: ?[]const u8 = null,
    mode: ?[]const u8 = null,
    xPaddingBytes: ?[]const u8 = null,
};

const XraySockopt = struct {
    mark: ?u32 = null,
    interface: ?[]const u8 = null,
};

const XrayStreamSettings = struct {
    network: ?[]const u8 = null,
    security: ?[]const u8 = null,
    tlsSettings: ?XrayTlsSettings = null,
    wsSettings: ?XrayWsSettings = null,
    httpupgradeSettings: ?XrayHttpUpgradeSettings = null,
    httpSettings: ?XrayHttpSettings = null,
    grpcSettings: ?XrayGrpcSettings = null,
    xhttpSettings: ?XrayXhttpSettings = null,
    splithttpSettings: ?XrayXhttpSettings = null,
    sockopt: ?XraySockopt = null,
};

const XrayVlessClient = struct {
    id: []const u8,
    flow: ?[]const u8 = null,
    encryption: ?[]const u8 = null,
};

const XrayVlessUser = struct {
    id: []const u8,
    encryption: ?[]const u8 = null,
    flow: ?[]const u8 = null,
};

const XrayVnext = struct {
    address: []const u8,
    port: u16,
    users: []const XrayVlessUser = &.{},
};

const XrayInboundSettings = struct {
    udp: bool = false,
    clients: []const XrayVlessClient = &.{},
    decryption: ?[]const u8 = null,
};

const XrayOutboundSettings = struct {
    vnext: []const XrayVnext = &.{},
};

const XrayInbound = struct {
    tag: ?[]const u8 = null,
    listen: ?[]const u8 = null,
    port: u16,
    protocol: []const u8,
    settings: ?XrayInboundSettings = null,
    streamSettings: ?XrayStreamSettings = null,
};

const XrayOutbound = struct {
    tag: ?[]const u8 = null,
    protocol: []const u8,
    settings: ?XrayOutboundSettings = null,
    streamSettings: ?XrayStreamSettings = null,
};

const XrayRouteRule = struct {
    outboundTag: ?[]const u8 = null,
    domain: []const []const u8 = &.{},
    ip: []const []const u8 = &.{},
    port: ?std.json.Value = null,
};

const XrayRouting = struct {
    rules: []const XrayRouteRule = &.{},
};

const XrayDns = struct {
    servers: []const std.json.Value = &.{},
};

const XrayConfig = struct {
    inbounds: []const XrayInbound = &.{},
    outbounds: []const XrayOutbound = &.{},
    routing: ?XrayRouting = null,
    dns: ?XrayDns = null,
};

/// Imports a minimal Xray JSON config into a refcounted `ConfigSnapshot` and validates capabilities fail-fast.
pub fn importFromJson(
    allocator: std.mem.Allocator,
    json_bytes: []const u8,
    compiled_caps: capability.CompiledCapabilities,
) ImportError!*config.ConfigSnapshot {
    return importFromJsonWithProfile(allocator, 1, .openwrt_tiny, json_bytes, compiled_caps);
}

/// Imports an Xray JSON config with an explicit snapshot `generation` and `MemoryProfile`.
pub fn importFromJsonWithProfile(
    allocator: std.mem.Allocator,
    generation: u64,
    profile: config.MemoryProfile,
    json_bytes: []const u8,
    compiled_caps: capability.CompiledCapabilities,
) ImportError!*config.ConfigSnapshot {
    const snap = try allocator.create(config.ConfigSnapshot);
    errdefer allocator.destroy(snap);

    snap.* = .{
        .generation = generation,
        .profile = profile,
        .budgets = config.RuntimeBudgets.fromProfile(profile),
        .engine = .{},
        .arena = std.heap.ArenaAllocator.init(allocator),
        .refcount = std.atomic.Value(u32).init(1),
        .allocator = allocator,
    };
    errdefer snap.arena.?.deinit();

    const arena = snap.arena.?.allocator();
    var scanner = std.json.Scanner.initCompleteInput(allocator, json_bytes);
    defer scanner.deinit();

    const xray = try std.json.parseFromTokenSourceLeaky(
        XrayConfig,
        arena,
        &scanner,
        .{
            .allocate = .alloc_always,
            .ignore_unknown_fields = true,
        },
    );

    const inbounds = try translateInbounds(arena, xray.inbounds, compiled_caps);
    const outbounds = try translateOutbounds(arena, xray.outbounds, compiled_caps);
    const default_outbound = if (outbounds.len > 0) outbounds[0].tag else "direct";
    const routes = try translateRoutes(arena, xray.routing, outbounds);
    const dns = try translateDns(arena, xray.dns);

    snap.engine = .{
        .profile = profile,
        .inbounds = inbounds,
        .outbounds = outbounds,
        .dns = dns,
        .routes = routes,
        .default_outbound = default_outbound,
    };
    return snap;
}

fn translateInbounds(
    arena: std.mem.Allocator,
    raw_inbounds: []const XrayInbound,
    compiled_caps: capability.CompiledCapabilities,
) ImportError![]const config.InboundConfig {
    const out = try arena.alloc(config.InboundConfig, raw_inbounds.len);
    for (raw_inbounds, 0..) |inb, i| {
        const tag = if (inb.tag) |t| blk: {
            if (t.len == 0) return config.ConfigError.InvalidConfig;
            break :blk t;
        } else try std.fmt.allocPrint(arena, "inbound-{d}", .{i});

        for (out[0..i]) |prev| {
            if (std.mem.eql(u8, prev.tag, tag)) return config.ConfigError.DuplicateTag;
        }

        if (inb.port == 0) return config.ConfigError.InvalidAddress;
        const listen_host = inb.listen orelse "0.0.0.0";
        if (listen_host.len == 0) return config.ConfigError.InvalidAddress;
        const listen_str = try formatEndpoint(arena, listen_host, inb.port);
        _ = address.ListenTarget.parse(listen_str) catch return config.ConfigError.InvalidAddress;

        const stream = try parseStreamSettings(arena, inb.streamSettings, true);
        const proto = parseInboundProtocol(inb.protocol) orelse return XrayError.UnsupportedXrayProtocol;

        var cfg: config.InboundConfig = .{
            .tag = tag,
            .protocol = proto,
            .listen = listen_str,
            .transport = stream.transport,
            .transport_config = stream.transport_config,
            .security = stream.security,
            .tls = stream.tls,
        };

        switch (proto) {
            .socks5 => {
                if (inb.settings) |s| {
                    cfg.udp_enabled = s.udp;
                }
            },
            .vless => {
                const s = inb.settings orelse return XrayError.MissingSettings;
                if (s.decryption) |dec| {
                    if (!std.mem.eql(u8, dec, "none")) return XrayError.InvalidEncryption;
                }
                if (s.clients.len == 0) return XrayError.InvalidVlessUser;

                const users = try arena.alloc([]const u8, s.clients.len);
                var flow: capability.Flow = .none;
                for (s.clients, 0..) |client, ci| {
                    if (client.encryption) |enc| {
                        if (!std.mem.eql(u8, enc, "none")) return XrayError.InvalidEncryption;
                    }
                    _ = parseUuidOrString(client.id) catch return XrayError.InvalidVlessUser;
                    users[ci] = client.id;
                    const cflow = try parseFlow(client.flow);
                    if (ci == 0) {
                        flow = cflow;
                    } else if (cflow != flow) {
                        return capability.CapabilityError.UnsupportedFlow;
                    }
                }
                cfg.users = users;
                cfg.uuid = users[0];
                cfg.flow = flow;
            },
            else => unreachable,
        }

        try capability.validate(.{
            .direction = .inbound,
            .protocol = cfg.protocol,
            .transport = cfg.effectiveTransport(),
            .security = cfg.effectiveSecurity(),
            .flow = cfg.flow,
            .network = cfg.effectiveNetwork(),
        }, compiled_caps);

        out[i] = cfg;
    }
    return out;
}

fn translateOutbounds(
    arena: std.mem.Allocator,
    raw_outbounds: []const XrayOutbound,
    compiled_caps: capability.CompiledCapabilities,
) ImportError![]const config.OutboundConfig {
    const out = try arena.alloc(config.OutboundConfig, raw_outbounds.len);
    for (raw_outbounds, 0..) |ob, i| {
        const tag = if (ob.tag) |t| blk: {
            if (t.len == 0) return config.ConfigError.InvalidConfig;
            break :blk t;
        } else try std.fmt.allocPrint(arena, "outbound-{d}", .{i});

        for (out[0..i]) |prev| {
            if (std.mem.eql(u8, prev.tag, tag)) return config.ConfigError.DuplicateTag;
        }

        const proto = parseOutboundProtocol(ob.protocol) orelse return XrayError.UnsupportedXrayProtocol;
        const stream = try parseStreamSettings(arena, ob.streamSettings, false);

        var cfg: config.OutboundConfig = .{
            .tag = tag,
            .protocol = proto,
            .transport = stream.transport,
            .transport_config = stream.transport_config,
            .security = stream.security,
            .tls = stream.tls,
            .bind_interface = stream.bind_interface,
            .routing_mark = stream.routing_mark,
        };

        if (proto == .vless) {
            const s = ob.settings orelse return XrayError.MissingSettings;
            if (s.vnext.len == 0) return config.ConfigError.MissingTarget;
            const vnext = s.vnext[0];
            if (vnext.address.len == 0 or vnext.port == 0) return config.ConfigError.InvalidAddress;
            const server_addr = try formatEndpoint(arena, vnext.address, vnext.port);
            _ = address.Endpoint.parse(server_addr) catch return config.ConfigError.InvalidAddress;

            if (vnext.users.len == 0) return XrayError.InvalidVlessUser;
            const user = vnext.users[0];
            const enc = user.encryption orelse return XrayError.MissingEncryption;
            if (!std.mem.eql(u8, enc, "none")) return XrayError.InvalidEncryption;
            _ = parseUuidOrString(user.id) catch return XrayError.InvalidVlessUser;

            cfg.server_addr = server_addr;
            cfg.uuid = user.id;
            cfg.flow = try parseFlow(user.flow);
        }

        try capability.validate(.{
            .direction = .outbound,
            .protocol = cfg.protocol,
            .transport = cfg.effectiveTransport(),
            .security = cfg.effectiveSecurity(),
            .flow = cfg.flow,
            .network = cfg.effectiveNetwork(),
        }, compiled_caps);

        out[i] = cfg;
    }
    return out;
}

const ParsedStream = struct {
    transport: capability.Transport = .raw,
    transport_config: ?config.TransportConfig = null,
    security: capability.Security = .plain,
    tls: config.TlsConfig = .{},
    bind_interface: ?[]const u8 = null,
    routing_mark: ?u32 = null,
};

fn parseStreamSettings(
    arena: std.mem.Allocator,
    stream_opt: ?XrayStreamSettings,
    is_inbound: bool,
) ImportError!ParsedStream {
    const stream = stream_opt orelse return .{};

    var res: ParsedStream = .{};
    if (stream.sockopt) |so| {
        if (so.interface) |iface| {
            if (iface.len == 0) return config.ConfigError.InvalidConfig;
            res.bind_interface = iface;
        }
        res.routing_mark = so.mark;
    }

    const net_name = stream.network orelse "tcp";
    if (std.mem.eql(u8, net_name, "tcp") or std.mem.eql(u8, net_name, "raw")) {
        res.transport = .raw;
    } else if (std.mem.eql(u8, net_name, "ws")) {
        res.transport = .ws;
        const ws = stream.wsSettings orelse XrayWsSettings{};
        const path = ws.path orelse "/";
        const host = ws.host orelse if (ws.headers) |h| (h.Host orelse h.host) else null;
        const tc: config.TransportConfig = .{
            .type = .ws,
            .path = path,
            .host = host,
        };
        try validateTransportConfig(tc);
        res.transport_config = tc;
    } else if (std.mem.eql(u8, net_name, "httpupgrade")) {
        res.transport = .httpupgrade;
        const hu = stream.httpupgradeSettings orelse XrayHttpUpgradeSettings{};
        const tc: config.TransportConfig = .{
            .type = .httpupgrade,
            .path = hu.path orelse "/",
            .host = hu.host,
        };
        try validateTransportConfig(tc);
        res.transport_config = tc;
    } else if (std.mem.eql(u8, net_name, "h2") or std.mem.eql(u8, net_name, "http")) {
        res.transport = .h2;
        const hs = stream.httpSettings orelse XrayHttpSettings{};
        const host = if (hs.host.len > 0) hs.host[0] else null;
        const tc: config.TransportConfig = .{
            .type = .h2,
            .path = hs.path orelse "/",
            .host = host,
        };
        try validateTransportConfig(tc);
        res.transport_config = tc;
    } else if (std.mem.eql(u8, net_name, "grpc")) {
        res.transport = .grpc;
        const gs = stream.grpcSettings orelse XrayGrpcSettings{};
        const svc = gs.serviceName orelse "GunService";
        const tc: config.TransportConfig = .{
            .type = .grpc,
            .path = "/",
            .host = gs.authority,
            .service_name = if (svc.len > 0) svc else "GunService",
            .mode = if (gs.multiMode) "multi" else "gun",
        };
        try validateTransportConfig(tc);
        res.transport_config = tc;
    } else if (std.mem.eql(u8, net_name, "xhttp") or std.mem.eql(u8, net_name, "splithttp")) {
        res.transport = .xhttp;
        const xs = stream.xhttpSettings orelse stream.splithttpSettings orelse XrayXhttpSettings{};
        const tc: config.TransportConfig = .{
            .type = .xhttp,
            .path = xs.path orelse "/",
            .host = xs.host,
            .mode = xs.mode,
            .x_padding_bytes = xs.xPaddingBytes,
        };
        try validateTransportConfig(tc);
        res.transport_config = tc;
    } else {
        return XrayError.UnsupportedXrayTransport;
    }

    const sec_name = stream.security orelse "none";
    if (std.mem.eql(u8, sec_name, "none") or sec_name.len == 0) {
        res.security = .plain;
    } else if (std.mem.eql(u8, sec_name, "tls")) {
        res.security = .tls;
        const ts = stream.tlsSettings orelse XrayTlsSettings{};
        if (ts.allowInsecure) return XrayError.InvalidTlsSettings;

        var tls: config.TlsConfig = .{ .enabled = true, .fingerprint = ts.fingerprint };
        if (ts.serverName) |sni| {
            if (sni.len == 0) return XrayError.InvalidTlsSettings;
            tls.sni = sni;
        }
        if (ts.alpn.len > 0) {
            const alpn = try arena.alloc([]const u8, ts.alpn.len);
            for (ts.alpn, 0..) |a, idx| {
                if (a.len == 0) return XrayError.InvalidTlsSettings;
                alpn[idx] = a;
            }
            tls.alpn = alpn;
        }
        if (is_inbound) {
            if (ts.certificates.len == 0) return XrayError.InvalidTlsSettings;
            const cert = ts.certificates[0].certificateFile orelse return XrayError.InvalidTlsSettings;
            const key = ts.certificates[0].keyFile orelse return XrayError.InvalidTlsSettings;
            if (cert.len == 0 or key.len == 0) return XrayError.InvalidTlsSettings;
            tls.cert_path = cert;
            tls.key_path = key;
        }
        res.tls = tls;
    } else if (std.mem.eql(u8, sec_name, "reality")) {
        res.security = .reality;
    } else {
        return XrayError.UnsupportedXraySecurity;
    }

    return res;
}

fn translateRoutes(
    arena: std.mem.Allocator,
    routing_opt: ?XrayRouting,
    outbounds: []const config.OutboundConfig,
) ImportError![]const config.RouteRuleConfig {
    const routing = routing_opt orelse return &.{};
    if (routing.rules.len == 0) return &.{};

    var list: std.ArrayListUnmanaged(config.RouteRuleConfig) = .empty;
    for (routing.rules) |rule| {
        const tag = rule.outboundTag orelse return config.ConfigError.InvalidRouteRule;
        if (tag.len == 0) return config.ConfigError.InvalidRouteRule;
        if (!isKnownOutbound(outbounds, tag)) return config.ConfigError.UnknownOutboundTag;

        var emitted = false;
        for (rule.domain) |d| {
            if (std.mem.startsWith(u8, d, "full:")) {
                const val = d["full:".len..];
                if (val.len == 0) return config.ConfigError.InvalidRouteRule;
                try list.append(arena, .{ .outbound = tag, .exact_domain = val });
            } else if (std.mem.startsWith(u8, d, "domain:")) {
                const val = d["domain:".len..];
                if (val.len == 0) return config.ConfigError.InvalidRouteRule;
                try list.append(arena, .{ .outbound = tag, .domain_suffix = val });
            } else if (std.mem.indexOfScalar(u8, d, ':') != null) {
                return config.ConfigError.InvalidRouteRule;
            } else {
                if (d.len == 0) return config.ConfigError.InvalidRouteRule;
                try list.append(arena, .{ .outbound = tag, .domain_suffix = d });
            }
            emitted = true;
        }

        for (rule.ip) |ip| {
            if (std.mem.indexOfScalar(u8, ip, ':') != null) {
                if (std.mem.startsWith(u8, ip, "geoip:")) return config.ConfigError.InvalidRouteRule;
                try validateCidr(ip, false);
                try list.append(arena, .{ .outbound = tag, .ipv6_cidr = ip });
            } else {
                try validateCidr(ip, true);
                try list.append(arena, .{ .outbound = tag, .ipv4_cidr = ip });
            }
            emitted = true;
        }

        if (rule.port) |port_val| {
            try appendPortRules(arena, &list, tag, port_val);
            emitted = true;
        }

        if (!emitted) return config.ConfigError.InvalidRouteRule;
    }

    return list.items;
}

fn appendPortRules(
    arena: std.mem.Allocator,
    list: *std.ArrayListUnmanaged(config.RouteRuleConfig),
    tag: []const u8,
    port_val: std.json.Value,
) ImportError!void {
    switch (port_val) {
        .integer => |n| {
            if (n < 1 or n > 65535) return config.ConfigError.InvalidRouteRule;
            try list.append(arena, .{ .outbound = tag, .port = @intCast(n) });
        },
        .string => |s| {
            if (s.len == 0) return config.ConfigError.InvalidRouteRule;
            var it = std.mem.splitScalar(u8, s, ',');
            while (it.next()) |part| {
                const trimmed = std.mem.trim(u8, part, " ");
                if (trimmed.len == 0) return config.ConfigError.InvalidRouteRule;
                if (std.mem.indexOfScalar(u8, trimmed, '-')) |dash| {
                    const min_p = std.fmt.parseInt(u16, trimmed[0..dash], 10) catch return config.ConfigError.InvalidRouteRule;
                    const max_p = std.fmt.parseInt(u16, trimmed[dash + 1 ..], 10) catch return config.ConfigError.InvalidRouteRule;
                    if (min_p == 0 or min_p > max_p) return config.ConfigError.InvalidRouteRule;
                    try list.append(arena, .{ .outbound = tag, .port_range = .{ .min = min_p, .max = max_p } });
                } else {
                    const p = std.fmt.parseInt(u16, trimmed, 10) catch return config.ConfigError.InvalidRouteRule;
                    if (p == 0) return config.ConfigError.InvalidRouteRule;
                    try list.append(arena, .{ .outbound = tag, .port = p });
                }
            }
        },
        else => return config.ConfigError.InvalidRouteRule,
    }
}

fn translateDns(arena: std.mem.Allocator, dns_opt: ?XrayDns) ImportError!config.DnsConfig {
    const dns = dns_opt orelse return .{};
    if (dns.servers.len == 0) return .{};

    var out: config.DnsConfig = .{};
    out.user_server = try parseDnsEntry(arena, dns.servers[0]);
    if (dns.servers.len > 1) {
        out.bootstrap_server = try parseDnsEntry(arena, dns.servers[1]);
    }
    return out;
}

fn parseDnsEntry(arena: std.mem.Allocator, val: std.json.Value) ImportError![]const u8 {
    switch (val) {
        .string => |s| {
            try validateDnsServer(s);
            return s;
        },
        .object => |obj| {
            const addr_val = obj.get("address") orelse return config.ConfigError.InvalidDnsServer;
            const addr_str = switch (addr_val) {
                .string => |s| s,
                else => return config.ConfigError.InvalidDnsServer,
            };
            if (obj.get("port")) |port_val| {
                const port_num: u16 = switch (port_val) {
                    .integer => |n| if (n >= 1 and n <= 65535) @intCast(n) else return config.ConfigError.InvalidDnsServer,
                    else => return config.ConfigError.InvalidDnsServer,
                };
                const formatted = try formatEndpoint(arena, addr_str, port_num);
                try validateDnsServer(formatted);
                return formatted;
            }
            try validateDnsServer(addr_str);
            return addr_str;
        },
        else => return config.ConfigError.InvalidDnsServer,
    }
}

fn parseInboundProtocol(name: []const u8) ?capability.Protocol {
    if (std.mem.eql(u8, name, "socks")) return .socks5;
    if (std.mem.eql(u8, name, "vless")) return .vless;
    return null;
}

fn parseOutboundProtocol(name: []const u8) ?capability.Protocol {
    if (std.mem.eql(u8, name, "freedom") or std.mem.eql(u8, name, "direct")) return .direct;
    if (std.mem.eql(u8, name, "blackhole") or std.mem.eql(u8, name, "block")) return .block;
    if (std.mem.eql(u8, name, "vless")) return .vless;
    return null;
}

fn parseFlow(flow_opt: ?[]const u8) capability.CapabilityError!capability.Flow {
    const flow = flow_opt orelse return .none;
    if (flow.len == 0 or std.mem.eql(u8, flow, "none")) return .none;
    if (std.mem.eql(u8, flow, "xtls-rprx-vision")) return .vision;
    return capability.CapabilityError.UnsupportedFlow;
}

fn formatEndpoint(arena: std.mem.Allocator, host: []const u8, port: u16) std.mem.Allocator.Error![]const u8 {
    if (std.mem.indexOfScalar(u8, host, ':') != null and host[0] != '[') {
        return std.fmt.allocPrint(arena, "[{s}]:{d}", .{ host, port });
    }
    return std.fmt.allocPrint(arena, "{s}:{d}", .{ host, port });
}

fn validateTransportConfig(tc: config.TransportConfig) config.ConfigError!void {
    if (tc.path.len == 0 or tc.path[0] != '/') return config.ConfigError.InvalidConfig;
    for (tc.path) |ch| {
        if (ch == ' ' or ch == '\r' or ch == '\n') return config.ConfigError.InvalidConfig;
    }
    if (tc.host) |h| {
        if (h.len == 0) return config.ConfigError.InvalidConfig;
        for (h) |ch| {
            if (ch == '\r' or ch == '\n') return config.ConfigError.InvalidConfig;
        }
    }
}

fn validateDnsServer(server: []const u8) config.ConfigError!void {
    if (server.len == 0) return config.ConfigError.InvalidDnsServer;
    if (address.Address.parseIp(server)) |_| {
        return;
    } else |_| {}
    if (address.Endpoint.parse(server)) |_| {
        return;
    } else |_| {}
    return config.ConfigError.InvalidDnsServer;
}

fn validateCidr(text: []const u8, expect_ipv4: bool) config.ConfigError!void {
    var it = std.mem.splitScalar(u8, text, '/');
    const ip_str = it.next() orelse return config.ConfigError.InvalidRouteRule;
    const mask_str = it.next();
    if (it.next() != null) return config.ConfigError.InvalidRouteRule;

    const parsed_ip = address.Address.parseIp(ip_str) catch return config.ConfigError.InvalidRouteRule;
    if (expect_ipv4) {
        if (parsed_ip != .ipv4) return config.ConfigError.InvalidRouteRule;
        if (mask_str) |m| {
            const val = std.fmt.parseInt(u8, m, 10) catch return config.ConfigError.InvalidRouteRule;
            if (val > 32) return config.ConfigError.InvalidRouteRule;
        }
    } else {
        if (parsed_ip != .ipv6) return config.ConfigError.InvalidRouteRule;
        if (mask_str) |m| {
            const val = std.fmt.parseInt(u8, m, 10) catch return config.ConfigError.InvalidRouteRule;
            if (val > 128) return config.ConfigError.InvalidRouteRule;
        }
    }
}

fn parseUuidOrString(text: []const u8) XrayError![16]u8 {
    if (text.len == 32 or text.len == 36) {
        return parseUuid(text);
    }
    if (text.len == 0 or text.len > 30) return XrayError.InvalidVlessUser;
    var digest: [std.crypto.hash.Sha1.digest_length]u8 = undefined;
    std.crypto.hash.Sha1.hash(text, &digest, .{});
    var out: [16]u8 = digest[0..16].*;
    out[6] = (out[6] & 0x0f) | (5 << 4);
    out[8] = (out[8] & 0x3f) | 0x80;
    return out;
}

fn parseUuid(text: []const u8) XrayError![16]u8 {
    var out: [16]u8 = undefined;
    switch (text.len) {
        32 => {
            for (0..16) |i| {
                const hi = std.fmt.charToDigit(text[i * 2], 16) catch return XrayError.InvalidVlessUser;
                const lo = std.fmt.charToDigit(text[i * 2 + 1], 16) catch return XrayError.InvalidVlessUser;
                out[i] = (@as(u8, hi) << 4) | @as(u8, lo);
            }
            return out;
        },
        36 => {
            if (text[8] != '-' or text[13] != '-' or text[18] != '-' or text[23] != '-') {
                return XrayError.InvalidVlessUser;
            }
            const offsets = [16]usize{ 0, 2, 4, 6, 9, 11, 14, 16, 19, 21, 24, 26, 28, 30, 32, 34 };
            for (offsets, 0..) |pos, i| {
                const hi = std.fmt.charToDigit(text[pos], 16) catch return XrayError.InvalidVlessUser;
                const lo = std.fmt.charToDigit(text[pos + 1], 16) catch return XrayError.InvalidVlessUser;
                out[i] = (@as(u8, hi) << 4) | @as(u8, lo);
            }
            return out;
        },
        else => return XrayError.InvalidVlessUser,
    }
}

fn isKnownOutbound(outbounds: []const config.OutboundConfig, tag: []const u8) bool {
    for (outbounds) |out| {
        if (std.mem.eql(u8, out.tag, tag)) return true;
    }
    return outbounds.len == 0 and (std.mem.eql(u8, tag, "direct") or std.mem.eql(u8, tag, "block"));
}

test "xray_import: valid SOCKS5 + VLESS WS TLS + routing + dns" {
    const json =
        \\{
        \\  "log": { "loglevel": "warning" },
        \\  "inbounds": [
        \\    {
        \\      "tag": "socks-in",
        \\      "listen": "127.0.0.1",
        \\      "port": 1080,
        \\      "protocol": "socks",
        \\      "settings": { "auth": "noauth", "udp": true }
        \\    },
        \\    {
        \\      "tag": "vless-ws-in",
        \\      "listen": "::",
        \\      "port": 8443,
        \\      "protocol": "vless",
        \\      "settings": {
        \\        "clients": [
        \\          { "id": "b831381d-6324-4d53-ad4f-8cda48b30811" },
        \\          { "id": "alice-router" }
        \\        ],
        \\        "decryption": "none"
        \\      },
        \\      "streamSettings": {
        \\        "network": "ws",
        \\        "security": "tls",
        \\        "tlsSettings": {
        \\          "serverName": "node.example.com",
        \\          "alpn": ["h2", "http/1.1"],
        \\          "certificates": [
        \\            { "certificateFile": "/etc/virm/cert.pem", "keyFile": "/etc/virm/key.pem" }
        \\          ]
        \\        },
        \\        "wsSettings": {
        \\          "path": "/tunnel",
        \\          "headers": { "Host": "cdn.example.com" }
        \\        }
        \\      }
        \\    }
        \\  ],
        \\  "outbounds": [
        \\    {
        \\      "tag": "proxy",
        \\      "protocol": "vless",
        \\      "settings": {
        \\        "vnext": [
        \\          {
        \\            "address": "edge.example.com",
        \\            "port": 443,
        \\            "users": [
        \\              { "id": "b831381d-6324-4d53-ad4f-8cda48b30811", "encryption": "none" }
        \\            ]
        \\          }
        \\        ]
        \\      },
        \\      "streamSettings": {
        \\        "network": "httpupgrade",
        \\        "security": "tls",
        \\        "tlsSettings": { "serverName": "edge.example.com" },
        \\        "httpupgradeSettings": { "path": "/up", "host": "edge.example.com" },
        \\        "sockopt": { "mark": 255, "interface": "eth0" }
        \\      }
        \\    },
        \\    { "tag": "direct", "protocol": "freedom" },
        \\    { "tag": "block", "protocol": "blackhole" }
        \\  ],
        \\  "routing": {
        \\    "rules": [
        \\      { "outboundTag": "block", "domain": ["full:ads.example.com", "domain:tracker.net"] },
        \\      { "outboundTag": "direct", "ip": ["10.0.0.0/8", "fc00::/7"], "port": "80,443-445" }
        \\    ]
        \\  },
        \\  "dns": {
        \\    "servers": [
        \\      "1.1.1.1",
        \\      { "address": "8.8.8.8", "port": 53 }
        \\    ]
        \\  }
        \\}
    ;

    const caps = capability.CompiledCapabilities{
        .has_tls = true,
        .has_ws = true,
        .has_httpupgrade = true,
        .has_vless = true,
        .os = .linux,
    };

    const snap = try importFromJsonWithProfile(std.testing.allocator, 2, .server, json, caps);
    defer snap.deinit();

    try std.testing.expectEqual(@as(u64, 2), snap.generation);
    try std.testing.expectEqual(config.MemoryProfile.server, snap.profile);
    try std.testing.expectEqual(@as(usize, 2), snap.engine.inbounds.len);
    try std.testing.expectEqual(capability.Protocol.socks5, snap.engine.inbounds[0].protocol);
    try std.testing.expectEqualStrings("127.0.0.1:1080", snap.engine.inbounds[0].listen);
    try std.testing.expect(snap.engine.inbounds[0].udp_enabled);

    const vless_in = snap.engine.inbounds[1];
    try std.testing.expectEqual(capability.Protocol.vless, vless_in.protocol);
    try std.testing.expectEqualStrings("[::]:8443", vless_in.listen);
    try std.testing.expectEqual(capability.Transport.ws, vless_in.effectiveTransport());
    try std.testing.expectEqual(capability.Security.tls, vless_in.effectiveSecurity());
    try std.testing.expectEqual(@as(usize, 2), vless_in.users.len);
    try std.testing.expectEqualStrings("alice-router", vless_in.users[1]);
    try std.testing.expectEqualStrings("/tunnel", vless_in.transport_config.?.path);
    try std.testing.expectEqualStrings("cdn.example.com", vless_in.transport_config.?.host.?);
    try std.testing.expectEqualStrings("/etc/virm/cert.pem", vless_in.tls.cert_path.?);
    try std.testing.expectEqualStrings("/etc/virm/key.pem", vless_in.tls.key_path.?);

    try std.testing.expectEqual(@as(usize, 3), snap.engine.outbounds.len);
    const vless_out = snap.engine.outbounds[0];
    try std.testing.expectEqual(capability.Protocol.vless, vless_out.protocol);
    try std.testing.expectEqual(capability.Transport.httpupgrade, vless_out.effectiveTransport());
    try std.testing.expectEqualStrings("edge.example.com:443", vless_out.server_addr.?);
    try std.testing.expectEqual(@as(u32, 255), vless_out.routing_mark.?);
    try std.testing.expectEqualStrings("eth0", vless_out.bind_interface.?);
    try std.testing.expectEqualStrings("proxy", snap.engine.default_outbound);

    try std.testing.expectEqual(@as(usize, 6), snap.engine.routes.len);
    try std.testing.expectEqualStrings("ads.example.com", snap.engine.routes[0].exact_domain.?);
    try std.testing.expectEqualStrings("tracker.net", snap.engine.routes[1].domain_suffix.?);
    try std.testing.expectEqualStrings("10.0.0.0/8", snap.engine.routes[2].ipv4_cidr.?);
    try std.testing.expectEqualStrings("fc00::/7", snap.engine.routes[3].ipv6_cidr.?);
    try std.testing.expectEqual(@as(u16, 80), snap.engine.routes[4].port.?);
    try std.testing.expectEqual(@as(u16, 443), snap.engine.routes[5].port_range.?.min);
    try std.testing.expectEqual(@as(u16, 445), snap.engine.routes[5].port_range.?.max);

    try std.testing.expectEqualStrings("1.1.1.1", snap.engine.dns.user_server.?);
    try std.testing.expectEqualStrings("8.8.8.8:53", snap.engine.dns.bootstrap_server.?);
}

test "xray_import: fail-fast on unsupported transports, invalid encryption, and invalid TLS" {
    const caps = capability.CompiledCapabilities{
        .has_tls = true,
        .has_ws = true,
        .has_httpupgrade = true,
        .has_vless = true,
        .os = .linux,
    };

    const grpc_json =
        \\{
        \\  "outbounds": [{
        \\    "tag": "p", "protocol": "vless",
        \\    "settings": { "vnext": [{ "address": "1.2.3.4", "port": 443, "users": [{ "id": "alice", "encryption": "none" }] }] },
        \\    "streamSettings": { "network": "grpc", "security": "tls" }
        \\  }]
        \\}
    ;
    try std.testing.expectError(capability.CapabilityError.TransportNotCompiled, importFromJson(std.testing.allocator, grpc_json, caps));

    const unknown_transport_json =
        \\{
        \\  "outbounds": [{
        \\    "tag": "p", "protocol": "vless",
        \\    "settings": { "vnext": [{ "address": "1.2.3.4", "port": 443, "users": [{ "id": "alice", "encryption": "none" }] }] },
        \\    "streamSettings": { "network": "kcp", "security": "tls" }
        \\  }]
        \\}
    ;
    try std.testing.expectError(XrayError.UnsupportedXrayTransport, importFromJson(std.testing.allocator, unknown_transport_json, caps));

    const missing_enc_json =
        \\{
        \\  "outbounds": [{
        \\    "tag": "p", "protocol": "vless",
        \\    "settings": { "vnext": [{ "address": "1.2.3.4", "port": 443, "users": [{ "id": "alice" }] }] }
        \\  }]
        \\}
    ;
    try std.testing.expectError(XrayError.MissingEncryption, importFromJson(std.testing.allocator, missing_enc_json, caps));

    const bad_enc_json =
        \\{
        \\  "outbounds": [{
        \\    "tag": "p", "protocol": "vless",
        \\    "settings": { "vnext": [{ "address": "1.2.3.4", "port": 443, "users": [{ "id": "alice", "encryption": "aes-128-gcm" }] }] }
        \\  }]
        \\}
    ;
    try std.testing.expectError(XrayError.InvalidEncryption, importFromJson(std.testing.allocator, bad_enc_json, caps));

    const bad_tls_inbound_json =
        \\{
        \\  "inbounds": [{
        \\    "tag": "v", "port": 443, "protocol": "vless",
        \\    "settings": { "clients": [{ "id": "alice" }], "decryption": "none" },
        \\    "streamSettings": { "network": "tcp", "security": "tls", "tlsSettings": { "serverName": "x.com" } }
        \\  }]
        \\}
    ;
    try std.testing.expectError(XrayError.InvalidTlsSettings, importFromJson(std.testing.allocator, bad_tls_inbound_json, caps));

    const insecure_tls_json =
        \\{
        \\  "outbounds": [{
        \\    "tag": "p", "protocol": "vless",
        \\    "settings": { "vnext": [{ "address": "1.2.3.4", "port": 443, "users": [{ "id": "alice", "encryption": "none" }] }] },
        \\    "streamSettings": { "network": "tcp", "security": "tls", "tlsSettings": { "allowInsecure": true } }
        \\  }]
        \\}
    ;
    try std.testing.expectError(XrayError.InvalidTlsSettings, importFromJson(std.testing.allocator, insecure_tls_json, caps));

    const reality_json =
        \\{
        \\  "outbounds": [{
        \\    "tag": "p", "protocol": "vless",
        \\    "settings": { "vnext": [{ "address": "1.2.3.4", "port": 443, "users": [{ "id": "alice", "encryption": "none" }] }] },
        \\    "streamSettings": { "network": "tcp", "security": "reality" }
        \\  }]
        \\}
    ;
    try std.testing.expectError(capability.CapabilityError.RealityNotCompiled, importFromJson(std.testing.allocator, reality_json, caps));
}

test "xray_import: checkAllAllocationFailures" {
    const json =
        \\{
        \\  "inbounds": [
        \\    { "tag": "socks-in", "listen": "127.0.0.1", "port": 1080, "protocol": "socks", "settings": { "udp": true } }
        \\  ],
        \\  "outbounds": [
        \\    {
        \\      "tag": "proxy",
        \\      "protocol": "vless",
        \\      "settings": { "vnext": [{ "address": "example.com", "port": 443, "users": [{ "id": "alice", "encryption": "none" }] }] },
        \\      "streamSettings": {
        \\        "network": "ws",
        \\        "security": "tls",
        \\        "tlsSettings": { "serverName": "example.com", "alpn": ["h2"] },
        \\        "wsSettings": { "path": "/ws", "headers": { "Host": "example.com" } }
        \\      }
        \\    },
        \\    { "tag": "direct", "protocol": "freedom" }
        \\  ],
        \\  "routing": {
        \\    "rules": [{ "outboundTag": "direct", "domain": ["full:ok.example.com"], "port": "443" }]
        \\  },
        \\  "dns": { "servers": ["1.1.1.1", { "address": "8.8.8.8", "port": 53 }] }
        \\}
    ;

    const caps = capability.CompiledCapabilities{
        .has_tls = true,
        .has_ws = true,
        .has_vless = true,
        .os = .linux,
    };

    const OomTest = struct {
        fn run(allocator: std.mem.Allocator) !void {
            const snap = try importFromJson(allocator, json, caps);
            snap.deinit();
        }
    }.run;

    try std.testing.checkAllAllocationFailures(std.testing.allocator, OomTest, .{});
}
