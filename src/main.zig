const std = @import("std");
const builtin = @import("builtin");
const virm = @import("virm");
const sys = virm.sys;
const address = virm.core.address;
const config = virm.core.config;
const capability = virm.core.capability;
const dns_resolver = virm.dns.resolver;
const Endpoint = virm.Endpoint;
const MemoryProfile = virm.MemoryProfile;
const RuntimeBudgets = virm.RuntimeBudgets;
const Router = virm.Router;
const Rule = virm.Rule;
const OutboundAction = virm.OutboundAction;
const Socks5Server = virm.Socks5Server;
const Socks5VlessServer = virm.Socks5VlessServer;
const L4TcpServer = virm.L4TcpServer;
const L4UdpServer = virm.L4UdpServer;
const VlessServer = virm.VlessServer;
const VlessForwardServer = virm.VlessForwardServer;
const Ss2022TcpServer = virm.Ss2022TcpServer;
const DirectOptions = virm.adapter.l4_tcp.DirectOptions;
const UserRegistry = virm.UserRegistry;
const CommandQueue = virm.CommandQueue;
const UdsServer = virm.UdsServer;

const Mode = enum {
    socks5,
    l4_tcp,
    l4_udp,
};

fn nextArg(args: []const []const u8, idx: *usize, flag: []const u8) ![]const u8 {
    idx.* += 1;
    if (idx.* >= args.len) {
        std.debug.print("Error: missing value for {s}\n", .{flag});
        return error.InvalidArguments;
    }
    return args[idx.*];
}

fn printUsage() void {
    std.debug.print(
        \\Usage: virm [options]
        \\
        \\Options:
        \\  --config, -c <path.json>         Load engine configuration from JSON file
        \\  --xray-config <path.json>        Load Xray JSON subset configuration
        \\  --vless-uri <vless://...>        Run SOCKS5 -> VLESS client from a VLESS URI
        \\  --control-socket <path>          Enable UDS JSON-RPC control plane socket
        \\  --listen, -l <ip:port>           Listener address and port (default: 127.0.0.1:1080)
        \\  --mode, -m <socks5|l4|l4_udp>    Proxy mode (default: socks5)
        \\  --target, -t <ip:port>           Target endpoint for l4/l4_udp mode
        \\  --profile, -p <openwrt_tiny|server>  Memory budget profile (default: server)
        \\  --default, -d <direct|block>     Default router action (default: direct)
        \\  --help, -h                       Display this help message
        \\
    , .{});
}

fn parseDnsSockAddr(spec: []const u8) !sys.SockAddr {
    if (address.Address.parseIp(spec)) |ip| {
        return dns_resolver.sockAddrFromEndpoint(.{ .addr = ip, .port = dns_resolver.DEFAULT_PORT });
    } else |_| {}
    const ep = try Endpoint.parse(spec);
    return dns_resolver.sockAddrFromEndpoint(ep);
}

fn actionForOutbound(cfg: config.EngineConfig, tag: []const u8) OutboundAction {
    for (cfg.outbounds) |out| {
        if (std.mem.eql(u8, out.tag, tag)) {
            return if (out.protocol == .block) .block else .direct;
        }
    }
    return if (std.mem.eql(u8, tag, "block")) .block else .direct;
}

fn buildRouter(arena: std.mem.Allocator, cfg: config.EngineConfig) !Router {
    const default_act = actionForOutbound(cfg, cfg.default_outbound);
    if (cfg.routes.len == 0) return Router.initStatic(&.{}, default_act);

    const rules = try arena.alloc(Rule, cfg.routes.len);
    for (cfg.routes, 0..) |r, i| {
        rules[i] = .{
            .action = actionForOutbound(cfg, r.outbound),
            .exact_domain = r.exact_domain,
            .domain_suffix = r.domain_suffix,
            .ipv4_cidr = if (r.ipv4_cidr) |c| try virm.Ipv4Cidr.parse(c) else null,
            .ipv6_cidr = if (r.ipv6_cidr) |c| try virm.Ipv6Cidr.parse(c) else null,
            .port = r.port,
            .port_range = if (r.port_range) |pr| .{ .min = pr.min, .max = pr.max } else null,
        };
    }
    return Router.initStatic(rules, default_act);
}

fn openTcpListener(listen_info: anytype) !sys.Fd {
    const listener_fd = try sys.createNonBlockingTcpSocket(listen_info.family);
    errdefer sys.closeSocket(listener_fd);
    try sys.setReuseAddress(listener_fd);
    try sys.bindSocket(listener_fd, listen_info.sa.asSockAddr(), listen_info.sa.len);
    try sys.listenSocket(listener_fd, 128);
    return listener_fd;
}

fn runSocks5(
    runtime_alloc: std.mem.Allocator,
    listen_str: []const u8,
    listen_info: anytype,
    router: Router,
    cfg: virm.WorkerConfig,
    opts: virm.adapter.socks5.Socks5Options,
) !void {
    const listener_fd = try openTcpListener(listen_info);
    defer sys.closeSocket(listener_fd);

    var server = try Socks5Server.initWithOptions(runtime_alloc, listener_fd, router, cfg, opts);
    defer server.deinit();

    std.debug.print("virm listening on {s} (mode=socks5, udp={}, profile={s})\n", .{
        listen_str,
        opts.udp_enabled,
        @tagName(if (cfg.budgets.workers == 1) MemoryProfile.openwrt_tiny else MemoryProfile.server),
    });

    while (true) {
        _ = server.step(500) catch |err| {
            std.debug.print("Reactor step error: {s}\n", .{@errorName(err)});
            break;
        };
    }
}

fn runL4Tcp(
    runtime_alloc: std.mem.Allocator,
    listen_str: []const u8,
    listen_info: anytype,
    target_str: []const u8,
    target_ep: Endpoint,
    cfg: virm.WorkerConfig,
    direct_opts: DirectOptions,
) !void {
    const listener_fd = try openTcpListener(listen_info);
    defer sys.closeSocket(listener_fd);

    var server = try L4TcpServer.initWithOptions(runtime_alloc, listener_fd, target_ep, cfg, direct_opts);
    defer server.deinit();

    std.debug.print("virm listening on {s} -> {s} (mode=l4_tcp)\n", .{ listen_str, target_str });

    while (true) {
        _ = server.step(500) catch |err| {
            std.debug.print("Reactor step error: {s}\n", .{@errorName(err)});
            break;
        };
    }
}

fn runL4Udp(
    runtime_alloc: std.mem.Allocator,
    listen_str: []const u8,
    listen_sa: sys.SockAddr,
    target_str: []const u8,
    target_ep: Endpoint,
    cfg: virm.WorkerConfig,
) !void {
    var server = try L4UdpServer.init(runtime_alloc, listen_sa, target_ep, cfg);
    defer server.deinit();

    std.debug.print("virm listening on {s} -> {s} (mode=l4_udp)\n", .{ listen_str, target_str });

    while (true) {
        _ = server.step(500) catch |err| {
            std.debug.print("Reactor step error: {s}\n", .{@errorName(err)});
            break;
        };
    }
}

const ControlLoopCtx = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    config_path: []const u8,
    is_xray: bool,
    profile: MemoryProfile,
    active_snap: *config.ConfigSnapshot,
    uds: *UdsServer,

    fn onPollerEvent(ctx_ptr: *anyopaque, poller: *virm.Poller, ev: virm.runtime.ReadyEvent) bool {
        const self: *ControlLoopCtx = @ptrCast(@alignCast(ctx_ptr));
        return self.uds.dispatchEvent(poller, ev);
    }

    fn onReloadConfig(ctx_ptr: *anyopaque, server: *VlessServer) void {
        const self: *ControlLoopCtx = @ptrCast(@alignCast(ctx_ptr));
        self.reload(server) catch |err| {
            std.debug.print("Config reload failed: {s}\n", .{@errorName(err)});
        };
    }

    fn reload(self: *ControlLoopCtx, server: *VlessServer) !void {
        const compiled_caps = virm.compiledCapabilities();
        const json_bytes = try std.Io.Dir.cwd().readFileAlloc(self.io, self.config_path, self.allocator, .limited(1024 * 1024));
        defer self.allocator.free(json_bytes);

        const next_gen = self.active_snap.generation + 1;
        const new_snap = if (self.is_xray)
            try virm.core.xray_import.importFromJsonWithProfile(self.allocator, next_gen, self.profile, json_bytes, compiled_caps)
        else
            try config.loadFromJsonWithGeneration(self.allocator, next_gen, json_bytes, compiled_caps);
        errdefer new_snap.release();

        const new_router = try buildRouter(new_snap.arena.?.allocator(), new_snap.engine);
        server.reloadRouter(new_router);

        const old_snap = self.active_snap;
        self.active_snap = new_snap;
        old_snap.release();
    }
};

fn runVlessInbound(
    runtime_alloc: std.mem.Allocator,
    io: std.Io,
    listen_str: []const u8,
    listen_info: anytype,
    router: Router,
    cfg: virm.WorkerConfig,
    opts: virm.adapter.vless.VlessInboundOptions,
    control_socket_path: ?[]const u8,
    config_path: ?[]const u8,
    is_xray: bool,
    profile: MemoryProfile,
    active_snap: ?*config.ConfigSnapshot,
    flow: capability.Flow,
) !void {
    const listener_fd = try openTcpListener(listen_info);
    defer sys.closeSocket(listener_fd);

    var registry = UserRegistry.initWithIo(runtime_alloc, io);
    defer registry.deinit();

    var cmd_queue: ?CommandQueue = null;
    defer if (cmd_queue) |*q| q.deinit(runtime_alloc);

    var effective_opts = opts;
    if (control_socket_path != null) {
        for (opts.users, 0..) |uuid, i| {
            var name_buf: [32]u8 = undefined;
            const name = std.fmt.bufPrint(&name_buf, "user-{d}", .{i + 1}) catch "user";
            try registry.addUser(@intCast(i + 1), name, uuid, flow);
        }
        cmd_queue = try CommandQueue.initWithIo(runtime_alloc, virm.runtime.command_queue.DEFAULT_CAPACITY, io);
        effective_opts.user_registry = &registry;
    }

    var server = try VlessServer.init(runtime_alloc, listener_fd, router, cfg, effective_opts);
    defer server.deinit();

    var uds_opt: ?UdsServer = null;
    defer if (uds_opt) |*uds| uds.deinit(runtime_alloc, &server.worker.poller);

    var ctrl_ctx: ControlLoopCtx = undefined;
    var has_ctrl_ctx = false;
    defer if (has_ctrl_ctx) ctrl_ctx.active_snap.release();
    if (control_socket_path) |sock_path| {
        try server.worker.attachCommandQueue(&cmd_queue.?);
        uds_opt = try UdsServer.init(runtime_alloc, .{ .socket_path = sock_path }, &registry, &cmd_queue.?);
        try uds_opt.?.register(&server.worker.poller);

        ctrl_ctx = .{
            .allocator = runtime_alloc,
            .io = io,
            .config_path = config_path orelse "",
            .is_xray = is_xray,
            .profile = profile,
            .active_snap = active_snap.?.retain(),
            .uds = &uds_opt.?,
        };
        has_ctrl_ctx = true;
        server.poller_hook = .{
            .ctx = @ptrCast(&ctrl_ctx),
            .cb = ControlLoopCtx.onPollerEvent,
        };
        if (config_path != null) {
            server.reload_hook = .{
                .ctx = @ptrCast(&ctrl_ctx),
                .cb = ControlLoopCtx.onReloadConfig,
            };
        }
    }

    std.debug.print("virm listening on {s} (mode=vless, tls={}, users={d})\n", .{
        listen_str,
        opts.tls.enabled,
        opts.users.len,
    });

    while (!server.worker.shutdown_requested) {
        _ = server.step(500) catch |err| {
            std.debug.print("Reactor step error: {s}\n", .{@errorName(err)});
            break;
        };
    }
}

fn runVlessForward(
    runtime_alloc: std.mem.Allocator,
    listen_str: []const u8,
    listen_info: anytype,
    target_str: []const u8,
    target_ep: Endpoint,
    cfg: virm.WorkerConfig,
    opts: virm.adapter.vless.VlessOutboundOptions,
) !void {
    const listener_fd = try openTcpListener(listen_info);
    defer sys.closeSocket(listener_fd);

    var server = try VlessForwardServer.init(runtime_alloc, listener_fd, target_ep, cfg, opts);
    defer server.deinit();

    std.debug.print("virm listening on {s} -> {s} (mode=l4_tcp->vless, tls={})\n", .{
        listen_str,
        target_str,
        opts.tls.enabled,
    });

    while (true) {
        _ = server.step(500) catch |err| {
            std.debug.print("Reactor step error: {s}\n", .{@errorName(err)});
            break;
        };
    }
}

fn runSocks5Vless(
    runtime_alloc: std.mem.Allocator,
    listen_str: []const u8,
    listen_info: anytype,
    cfg: virm.WorkerConfig,
    opts: virm.adapter.socks5_vless.Socks5VlessOptions,
) !void {
    const listener_fd = try openTcpListener(listen_info);
    defer sys.closeSocket(listener_fd);

    var server = try Socks5VlessServer.init(runtime_alloc, listener_fd, cfg, opts);
    defer server.deinit();

    std.debug.print("virm listening on {s} (mode=socks5->vless, transport={s}, security={s})\n", .{
        listen_str,
        @tagName(opts.vless.transport.type),
        if (opts.vless.reality.enabled) "reality" else if (opts.vless.tls.enabled) "tls" else "plain",
    });

    while (true) {
        _ = server.step(500) catch |err| {
            std.debug.print("Reactor step error: {s}\n", .{@errorName(err)});
            break;
        };
    }
}

fn runSs2022Inbound(
    runtime_alloc: std.mem.Allocator,
    listen_str: []const u8,
    listen_info: anytype,
    router: Router,
    cfg: virm.WorkerConfig,
    method_str: []const u8,
    password: []const u8,
    direct_opts: DirectOptions,
) !void {
    if (!virm.adapter.ss2022.enabled) return capability.CapabilityError.UnsupportedProtocol;
    const ss_mod = virm.adapter.ss2022.ss2022;
    const method = ss_mod.Method.fromString(method_str) orelse return error.InvalidConfig;
    const psk = try ss_mod.Psk.fromBase64(method, password);

    const listener_fd = try openTcpListener(listen_info);
    defer sys.closeSocket(listener_fd);

    var server = try Ss2022TcpServer.init(runtime_alloc, listener_fd, router, cfg, .{
        .psk = psk,
        .direct_opts = direct_opts,
    });
    defer server.deinit();

    std.debug.print("virm listening on {s} (mode=ss2022, method={s})\n", .{ listen_str, method_str });

    while (true) {
        _ = server.step(500) catch |err| {
            std.debug.print("Reactor step error: {s}\n", .{@errorName(err)});
            break;
        };
    }
}

fn parseKey32(text: []const u8) ![32]u8 {
    var out: [32]u8 = undefined;
    if (text.len == 64) {
        _ = try std.fmt.hexToBytes(&out, text);
        return out;
    }
    const dec = std.base64.url_safe_no_pad.Decoder;
    if ((dec.calcSizeForSlice(text) catch 999) == 32) {
        try dec.decode(&out, text);
        return out;
    }
    const std_dec = std.base64.standard.Decoder;
    if ((std_dec.calcSizeForSlice(text) catch 999) == 32) {
        try std_dec.decode(&out, text);
        return out;
    }
    return error.InvalidConfig;
}

fn parseShortId8(text: []const u8) ![8]u8 {
    var out: [8]u8 = @splat(0);
    if (text.len == 0) return out;
    if (text.len > 16 or text.len % 2 != 0) return error.InvalidConfig;
    _ = try std.fmt.hexToBytes(out[0 .. text.len / 2], text);
    return out;
}

fn hasH2Alpn(alpn: []const []const u8) bool {
    for (alpn) |a| {
        if (std.mem.eql(u8, a, "h2")) return true;
    }
    return false;
}

fn buildTransportOptions(
    tr: capability.Transport,
    tc_opt: ?config.TransportConfig,
    sec: capability.Security,
    alpn: []const []const u8,
) virm.transport.framing.TransportOptions {
    const use_h2 = (tr == .h2 or tr == .grpc) or (tr == .xhttp and hasH2Alpn(alpn));
    if (tc_opt) |tc| {
        return .{
            .type = tc.type,
            .path = tc.path,
            .host = tc.host,
            .max_early_data = tc.max_early_data,
            .early_data_header_name = tc.early_data_header_name,
            .service_name = tc.service_name,
            .mode = tc.mode,
            .x_padding_bytes = tc.x_padding_bytes,
            .use_h2 = use_h2,
            .security = sec,
        };
    }
    return .{
        .type = tr,
        .use_h2 = use_h2,
        .security = sec,
    };
}

fn buildVlessOutboundOptions(
    cli_arena: std.mem.Allocator,
    out: config.OutboundConfig,
    direct_opts: DirectOptions,
) !virm.adapter.vless.VlessOutboundOptions {
    const srv_ep = try Endpoint.parse(out.server_addr.?);
    const uuid = try virm.protocol.vless.parseUuidOrString(out.uuid.?);
    const alpn = try buildAlpnSlices(cli_arena, out.tls.alpn);
    const sec = out.effectiveSecurity();
    const is_reality = sec == .reality;
    const reality_opts: virm.adapter.vless.VlessOutboundRealityOptions = if (is_reality) .{
        .enabled = true,
        .public_key = try parseKey32(out.reality.public_key.?),
        .short_id = if (out.reality.short_id) |sid| try parseShortId8(sid) else @splat(0),
        .server_name = out.reality.server_name orelse "",
        .fingerprint = if (std.mem.eql(u8, out.reality.fingerprint, "firefox")) .firefox else .chrome,
    } else .{};
    return .{
        .server_addr = srv_ep,
        .uuid = uuid,
        .direct_opts = direct_opts,
        .prefer_ipv6 = out.prefer_ipv6,
        .vision = out.flow == .vision,
        .transport = buildTransportOptions(out.effectiveTransport(), out.transport_config, sec, out.tls.alpn),
        .tls = .{
            .enabled = sec == .tls,
            .sni = out.tls.sni,
            .alpn_protocols = alpn,
            .ca_bundle_path = out.tls.ca_path,
        },
        .reality = reality_opts,
    };
}

fn buildVlessOutboundOptionsFromUri(
    cli_arena: std.mem.Allocator,
    uri_str: []const u8,
) !virm.adapter.vless.VlessOutboundOptions {
    const parsed = try virm.protocol.vless_uri.parse(cli_arena, uri_str);
    const tr: capability.Transport = switch (parsed.transport) {
        .raw => .raw,
        .ws => .ws,
        .httpupgrade => .httpupgrade,
        .h2 => .h2,
        .grpc => .grpc,
        .xhttp => .xhttp,
    };
    const sec: capability.Security = switch (parsed.security) {
        .none => .plain,
        .tls => .tls,
        .reality => .reality,
    };
    const flow: capability.Flow = if (parsed.flow) |f|
        (if (std.mem.eql(u8, f, "xtls-rprx-vision") or std.mem.eql(u8, f, "vision")) .vision else .none)
    else
        .none;

    try capability.validate(.{
        .direction = .outbound,
        .protocol = .vless,
        .transport = tr,
        .security = sec,
        .flow = flow,
        .network = if (flow == .vision) .tcp else .tcp_udp,
    }, virm.compiledCapabilities());

    const ep_str = if (std.mem.indexOfScalar(u8, parsed.host, ':') != null and parsed.host[0] != '[')
        try std.fmt.allocPrint(cli_arena, "[{s}]:{d}", .{ parsed.host, parsed.port })
    else
        try std.fmt.allocPrint(cli_arena, "{s}:{d}", .{ parsed.host, parsed.port });
    const srv_ep = try Endpoint.parse(ep_str);
    const alpn = try buildAlpnSlices(cli_arena, parsed.alpn);

    const use_h2 = (tr == .h2 or tr == .grpc) or (tr == .xhttp and hasH2Alpn(parsed.alpn));

    const mode_str: ?[]const u8 = if (parsed.mode) |m| switch (m) {
        .gun => "gun",
        .multi => "multi",
        .auto => "auto",
        .stream_one => "stream-one",
        .stream_up => "stream-up",
        .packet_up => "packet-up",
    } else null;

    const reality_opts: virm.adapter.vless.VlessOutboundRealityOptions = if (sec == .reality) .{
        .enabled = true,
        .public_key = try parseKey32(parsed.pbk orelse return error.InvalidConfig),
        .short_id = if (parsed.sid) |sid| try parseShortId8(sid) else @splat(0),
        .server_name = parsed.sni orelse "",
        .fingerprint = if (parsed.fp != null and std.mem.eql(u8, parsed.fp.?, "firefox")) .firefox else .chrome,
    } else .{};

    return .{
        .server_addr = srv_ep,
        .uuid = parsed.uuid,
        .vision = flow == .vision,
        .transport = .{
            .type = tr,
            .path = parsed.path orelse "/",
            .host = parsed.host_header orelse parsed.authority orelse parsed.sni,
            .max_early_data = parsed.ed orelse 0,
            .service_name = parsed.service_name orelse "GunService",
            .mode = mode_str,
            .use_h2 = use_h2,
            .security = sec,
        },
        .tls = .{
            .enabled = sec == .tls,
            .sni = parsed.sni orelse switch (srv_ep.addr) {
                .domain => |d| d.slice(),
                else => null,
            },
            .alpn_protocols = alpn,
        },
        .reality = reality_opts,
    };
}

fn buildAlpnSlices(arena: std.mem.Allocator, alpn: []const []const u8) ![]const [:0]const u8 {
    if (alpn.len == 0) return &.{};
    const out = try arena.alloc([:0]const u8, alpn.len);
    for (alpn, 0..) |a, i| {
        out[i] = try arena.dupeSentinel(u8, a, 0);
    }
    return out;
}

fn findDefaultOutbound(cfg: config.EngineConfig) ?config.OutboundConfig {
    for (cfg.outbounds) |out| {
        if (std.mem.eql(u8, out.tag, cfg.default_outbound)) return out;
    }
    return null;
}

pub fn main(init: std.process.Init) !void {
    const cli_arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(cli_arena);

    var config_path: ?[]const u8 = null;
    var xray_config_path: ?[]const u8 = null;
    var vless_uri_str: ?[]const u8 = null;
    var control_socket_path: ?[]const u8 = null;
    var listen_str: []const u8 = "127.0.0.1:1080";
    var mode: Mode = .socks5;
    var target_str: ?[]const u8 = null;
    var profile: MemoryProfile = .server;
    var default_action: OutboundAction = .direct;

    var idx: usize = 1;
    while (idx < args.len) : (idx += 1) {
        const arg = args[idx];
        if (std.mem.eql(u8, arg, "--config") or std.mem.eql(u8, arg, "-c")) {
            config_path = try nextArg(args, &idx, arg);
        } else if (std.mem.eql(u8, arg, "--xray-config")) {
            xray_config_path = try nextArg(args, &idx, arg);
        } else if (std.mem.eql(u8, arg, "--vless-uri")) {
            vless_uri_str = try nextArg(args, &idx, arg);
        } else if (std.mem.eql(u8, arg, "--control-socket")) {
            control_socket_path = try nextArg(args, &idx, arg);
        } else if (std.mem.eql(u8, arg, "--listen") or std.mem.eql(u8, arg, "-l")) {
            listen_str = try nextArg(args, &idx, arg);
        } else if (std.mem.eql(u8, arg, "--mode") or std.mem.eql(u8, arg, "-m")) {
            const val = try nextArg(args, &idx, arg);
            if (std.ascii.eqlIgnoreCase(val, "socks5")) {
                mode = .socks5;
            } else if (std.ascii.eqlIgnoreCase(val, "l4") or std.ascii.eqlIgnoreCase(val, "l4_tcp")) {
                mode = .l4_tcp;
            } else if (std.ascii.eqlIgnoreCase(val, "l4_udp")) {
                mode = .l4_udp;
            } else {
                std.debug.print("Error: invalid mode '{s}' (must be 'socks5', 'l4', 'l4_tcp', or 'l4_udp')\n", .{val});
                return error.InvalidArguments;
            }
        } else if (std.mem.eql(u8, arg, "--target") or std.mem.eql(u8, arg, "-t")) {
            target_str = try nextArg(args, &idx, arg);
        } else if (std.mem.eql(u8, arg, "--profile") or std.mem.eql(u8, arg, "-p")) {
            const val = try nextArg(args, &idx, arg);
            if (std.ascii.eqlIgnoreCase(val, "openwrt_tiny")) {
                profile = .openwrt_tiny;
            } else if (std.ascii.eqlIgnoreCase(val, "server")) {
                profile = .server;
            } else {
                std.debug.print("Error: invalid profile '{s}' (must be 'openwrt_tiny' or 'server')\n", .{val});
                return error.InvalidArguments;
            }
        } else if (std.mem.eql(u8, arg, "--default") or std.mem.eql(u8, arg, "-d")) {
            const val = try nextArg(args, &idx, arg);
            if (std.ascii.eqlIgnoreCase(val, "direct")) {
                default_action = .direct;
            } else if (std.ascii.eqlIgnoreCase(val, "block")) {
                default_action = .block;
            } else {
                std.debug.print("Error: invalid default action '{s}' (must be 'direct' or 'block')\n", .{val});
                return error.InvalidArguments;
            }
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            printUsage();
            return;
        } else {
            std.debug.print("Unknown argument: {s}. Use --help for usage.\n", .{arg});
            return error.InvalidArguments;
        }
    }

    var gpa: if (builtin.mode == .debug) std.heap.DebugAllocator(.{}) else void =
        if (builtin.mode == .debug) .init else {};
    defer if (builtin.mode == .debug) {
        _ = gpa.deinit();
    };
    const runtime_alloc: std.mem.Allocator = if (builtin.mode == .debug)
        gpa.allocator()
    else if (builtin.single_threaded)
        std.heap.page_allocator
    else
        std.heap.smp_allocator;

    if (config_path != null and xray_config_path != null) {
        std.debug.print("Error: --config and --xray-config are mutually exclusive\n", .{});
        return error.InvalidArguments;
    }

    if (vless_uri_str) |uri_str| {
        const listen_ep = try Endpoint.parse(listen_str);
        const listen_info = virm.adapter.l4_tcp.endpointToSockAddr(listen_ep) orelse return error.InvalidAddress;
        const cfg = virm.WorkerConfig{
            .budgets = RuntimeBudgets.fromProfile(profile),
        };
        const vless_opts = buildVlessOutboundOptionsFromUri(cli_arena, uri_str) catch |err| {
            std.debug.print("VLESS URI error: {s}\n", .{@errorName(err)});
            return err;
        };
        try runSocks5Vless(runtime_alloc, listen_str, listen_info, cfg, .{ .vless = vless_opts });
        return;
    }

    const active_cfg_path: ?[]const u8 = config_path orelse xray_config_path;
    const is_xray = xray_config_path != null;

    if (active_cfg_path) |path| {
        const json_bytes = try std.Io.Dir.cwd().readFileAlloc(init.io, path, cli_arena, .limited(1024 * 1024));
        const compiled_caps = virm.compiledCapabilities();
        const snap = (if (is_xray)
            virm.core.xray_import.importFromJsonWithProfile(runtime_alloc, 1, profile, json_bytes, compiled_caps)
        else
            config.loadFromJson(runtime_alloc, json_bytes, compiled_caps)) catch |err| {
            std.debug.print("Config error: {s}\n", .{@errorName(err)});
            return err;
        };
        defer snap.release();

        if (snap.engine.inbounds.len == 0) {
            std.debug.print("Config error: no inbounds configured\n", .{});
            return error.InvalidConfig;
        }

        const inb = snap.engine.inbounds[0];
        const listen_ep = try Endpoint.parse(inb.listen);
        const listen_info = virm.adapter.l4_tcp.endpointToSockAddr(listen_ep) orelse return error.InvalidAddress;
        const cfg = virm.WorkerConfig{ .budgets = snap.budgets };

        const default_out = findDefaultOutbound(snap.engine);
        const direct_opts: DirectOptions = if (default_out) |out| .{
            .routing_mark = out.routing_mark,
            .bind_interface = out.bind_interface,
        } else .{};
        const prefer_ipv6 = if (default_out) |out| out.prefer_ipv6 else false;
        const dns_cfg: ?dns_resolver.Config = if (snap.engine.dns.bootstrap_server != null or snap.engine.dns.user_server != null) .{
            .bootstrap_server = if (snap.engine.dns.bootstrap_server) |s| try parseDnsSockAddr(s) else null,
            .user_server = if (snap.engine.dns.user_server) |s| try parseDnsSockAddr(s) else null,
        } else null;

        switch (inb.protocol) {
            .socks5 => {
                if (default_out) |out| {
                    if (out.protocol == .vless) {
                        const vless_opts = try buildVlessOutboundOptions(cli_arena, out, direct_opts);
                        try runSocks5Vless(runtime_alloc, inb.listen, listen_info, cfg, .{
                            .vless = vless_opts,
                            .dns_config = dns_cfg,
                        });
                        return;
                    }
                }
                const router = try buildRouter(cli_arena, snap.engine);
                try runSocks5(runtime_alloc, inb.listen, listen_info, router, cfg, .{
                    .udp_enabled = inb.udp_enabled or inb.effectiveNetwork() == .tcp_udp,
                    .dns_config = dns_cfg,
                    .direct_opts = direct_opts,
                    .prefer_ipv6 = prefer_ipv6,
                });
            },
            .l4_tcp => {
                const t_str = inb.target orelse return error.MissingTarget;
                const target_ep = try Endpoint.parse(t_str);
                if (default_out) |out| {
                    if (out.protocol == .vless) {
                        const vless_opts = try buildVlessOutboundOptions(cli_arena, out, direct_opts);
                        try runVlessForward(runtime_alloc, inb.listen, listen_info, t_str, target_ep, cfg, vless_opts);
                        return;
                    }
                }
                try runL4Tcp(runtime_alloc, inb.listen, listen_info, t_str, target_ep, cfg, direct_opts);
            },
            .l4_udp => {
                const t_str = inb.target orelse return error.MissingTarget;
                const target_ep = try Endpoint.parse(t_str);
                try runL4Udp(runtime_alloc, inb.listen, listen_info.sa, t_str, target_ep, cfg);
            },
            .vless => {
                const router = try buildRouter(cli_arena, snap.engine);
                const user_count = inb.users.len + @as(usize, if (inb.uuid != null) 1 else 0);
                const uuids = try cli_arena.alloc([16]u8, user_count);
                var ui: usize = 0;
                if (inb.uuid) |u| {
                    uuids[ui] = try virm.protocol.vless.parseUuidOrString(u);
                    ui += 1;
                }
                for (inb.users) |u| {
                    uuids[ui] = try virm.protocol.vless.parseUuidOrString(u);
                    ui += 1;
                }
                const tls_enabled = inb.effectiveSecurity() == .tls;
                const cert_pem: ?[]const u8 = if (tls_enabled)
                    try std.Io.Dir.cwd().readFileAlloc(init.io, inb.tls.cert_path.?, cli_arena, .limited(1024 * 1024))
                else
                    null;
                const key_pem: ?[]const u8 = if (tls_enabled)
                    try std.Io.Dir.cwd().readFileAlloc(init.io, inb.tls.key_path.?, cli_arena, .limited(1024 * 1024))
                else
                    null;
                const alpn = try buildAlpnSlices(cli_arena, inb.tls.alpn);
                const is_reality = inb.effectiveSecurity() == .reality;
                var reality_opts: virm.adapter.vless.VlessInboundRealityOptions = .{};
                if (is_reality) {
                    const sid_count = inb.reality.short_ids.len + @as(usize, if (inb.reality.short_id != null) 1 else 0);
                    const sids = try cli_arena.alloc([8]u8, sid_count);
                    var si: usize = 0;
                    if (inb.reality.short_id) |sid| {
                        sids[si] = try parseShortId8(sid);
                        si += 1;
                    }
                    for (inb.reality.short_ids) |sid| {
                        sids[si] = try parseShortId8(sid);
                        si += 1;
                    }
                    const sn_count = inb.reality.server_names.len + @as(usize, if (inb.reality.server_name != null) 1 else 0);
                    const sns = try cli_arena.alloc([]const u8, sn_count);
                    var sni_idx: usize = 0;
                    if (inb.reality.server_name) |sn| {
                        sns[sni_idx] = sn;
                        sni_idx += 1;
                    }
                    for (inb.reality.server_names) |sn| {
                        sns[sni_idx] = sn;
                        sni_idx += 1;
                    }
                    reality_opts = .{
                        .enabled = true,
                        .private_key = try parseKey32(inb.reality.private_key.?),
                        .short_ids = sids,
                        .server_names = sns,
                        .dest = try Endpoint.parse(inb.reality.dest.?),
                        .max_time_diff_sec = inb.reality.max_time_diff_sec,
                    };
                }
                try runVlessInbound(runtime_alloc, init.io, inb.listen, listen_info, router, cfg, .{
                    .users = uuids,
                    .vision = inb.flow == .vision,
                    .transport = buildTransportOptions(inb.effectiveTransport(), inb.transport_config, inb.effectiveSecurity(), inb.tls.alpn),
                    .tls = .{
                        .enabled = tls_enabled,
                        .cert_pem = cert_pem,
                        .key_pem = key_pem,
                        .alpn_protocols = alpn,
                    },
                    .reality = reality_opts,
                    .dns_config = dns_cfg,
                    .direct_opts = direct_opts,
                    .prefer_ipv6 = prefer_ipv6,
                }, control_socket_path, active_cfg_path, is_xray, profile, snap, inb.flow);
            },
            .ss2022 => {
                const router = try buildRouter(cli_arena, snap.engine);
                try runSs2022Inbound(runtime_alloc, inb.listen, listen_info, router, cfg, inb.method.?, inb.password.?, direct_opts);
            },
            else => return capability.CapabilityError.UnsupportedProtocol,
        }
        return;
    }

    const listen_ep = try Endpoint.parse(listen_str);
    const listen_info = virm.adapter.l4_tcp.endpointToSockAddr(listen_ep) orelse return error.InvalidAddress;
    const cfg = virm.WorkerConfig{
        .budgets = RuntimeBudgets.fromProfile(profile),
    };

    switch (mode) {
        .socks5 => {
            const router = Router.initStatic(&.{}, default_action);
            try runSocks5(runtime_alloc, listen_str, listen_info, router, cfg, .{ .udp_enabled = true });
        },
        .l4_tcp, .l4_udp => {
            const t_str = target_str orelse {
                std.debug.print("Error: --target is required in {s} mode\n", .{@tagName(mode)});
                return error.InvalidArguments;
            };
            const target_ep = try Endpoint.parse(t_str);
            if (virm.adapter.l4_tcp.endpointToSockAddr(target_ep) == null) return error.InvalidAddress;
            if (mode == .l4_tcp) {
                try runL4Tcp(runtime_alloc, listen_str, listen_info, t_str, target_ep, cfg, .{});
            } else {
                try runL4Udp(runtime_alloc, listen_str, listen_info.sa, t_str, target_ep, cfg);
            }
        },
    }
}
