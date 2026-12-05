const std = @import("std");
const virm = @import("virm");
const sys = virm.sys;
const Endpoint = virm.Endpoint;
const MemoryProfile = virm.MemoryProfile;
const RuntimeBudgets = virm.RuntimeBudgets;
const Router = virm.Router;
const OutboundAction = virm.OutboundAction;
const Socks5Server = virm.Socks5Server;
const L4TcpServer = virm.L4TcpServer;

const Mode = enum {
    socks5,
    l4,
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
        \\  --listen, -l <ip:port>           Listener address and port (default: 127.0.0.1:1080)
        \\  --mode, -m <socks5|l4>           Proxy mode (default: socks5)
        \\  --target, -t <ip:port>           Target endpoint for l4 mode
        \\  --profile, -p <openwrt_tiny|server>  Memory budget profile (default: server)
        \\  --default, -d <direct|block>     Default router action (default: direct)
        \\  --help, -h                       Display this help message
        \\
    , .{});
}

pub fn main(init: std.process.Init) !void {
    const cli_arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(cli_arena);

    var listen_str: []const u8 = "127.0.0.1:1080";
    var mode: Mode = .socks5;
    var target_str: ?[]const u8 = null;
    var profile: MemoryProfile = .server;
    var default_action: OutboundAction = .direct;

    var idx: usize = 1;
    while (idx < args.len) : (idx += 1) {
        const arg = args[idx];
        if (std.mem.eql(u8, arg, "--listen") or std.mem.eql(u8, arg, "-l")) {
            listen_str = try nextArg(args, &idx, arg);
        } else if (std.mem.eql(u8, arg, "--mode") or std.mem.eql(u8, arg, "-m")) {
            const val = try nextArg(args, &idx, arg);
            if (std.ascii.eqlIgnoreCase(val, "socks5")) {
                mode = .socks5;
            } else if (std.ascii.eqlIgnoreCase(val, "l4")) {
                mode = .l4;
            } else {
                std.debug.print("Error: invalid mode '{s}' (must be 'socks5' or 'l4')\n", .{val});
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

    const listen_ep = try Endpoint.parse(listen_str);
    const listen_info = virm.adapter.l4_tcp.endpointToSockAddr(listen_ep) orelse return error.InvalidAddress;

    var target_ep: ?Endpoint = null;
    if (mode == .l4) {
        const t_str = target_str orelse {
            std.debug.print("Error: --target is required in l4 mode\n", .{});
            return error.InvalidArguments;
        };
        const ep = try Endpoint.parse(t_str);
        if (virm.adapter.l4_tcp.endpointToSockAddr(ep) == null) return error.InvalidAddress;
        target_ep = ep;
    }

    var gpa: std.heap.DebugAllocator(.{}) = .init;
    defer _ = gpa.deinit();
    const runtime_alloc = gpa.allocator();

    const listener_fd = try sys.createNonBlockingTcpSocket(listen_info.family);
    defer sys.closeSocket(listener_fd);
    try sys.setReuseAddress(listener_fd);
    try sys.bindSocket(listener_fd, listen_info.sa.asSockAddr(), listen_info.sa.len);
    try sys.listenSocket(listener_fd, 128);

    const cfg = virm.WorkerConfig{
        .budgets = RuntimeBudgets.fromProfile(profile),
    };

    switch (mode) {
        .socks5 => {
            var router = Router.init(runtime_alloc, default_action);
            defer router.deinit();
            var server = try Socks5Server.init(runtime_alloc, listener_fd, router, cfg);
            defer server.deinit();

            std.debug.print("virm listening on {s} (mode=socks5, profile={s}, default={s})\n", .{
                listen_str,
                @tagName(profile),
                @tagName(default_action),
            });

            while (true) {
                _ = server.step(500) catch |err| {
                    std.debug.print("Reactor step error: {s}\n", .{@errorName(err)});
                    break;
                };
            }
        },
        .l4 => {
            var server = try L4TcpServer.init(runtime_alloc, listener_fd, target_ep.?, cfg);
            defer server.deinit();

            std.debug.print("virm listening on {s} -> {s} (mode=l4, profile={s})\n", .{
                listen_str,
                target_str.?,
                @tagName(profile),
            });

            while (true) {
                _ = server.step(500) catch |err| {
                    std.debug.print("Reactor step error: {s}\n", .{@errorName(err)});
                    break;
                };
            }
        },
    }
}
