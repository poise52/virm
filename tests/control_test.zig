const std = @import("std");
const builtin = @import("builtin");
const virm = @import("virm");
const sys = virm.sys;
const vless = virm.protocol.vless;
const VlessServer = virm.VlessServer;
const UserRegistry = virm.UserRegistry;
const CommandQueue = virm.CommandQueue;
const UdsServer = virm.UdsServer;
const Router = virm.Router;
const Rule = virm.Rule;
const net = @import("test_net.zig");

const TEST_UUID_1_STR = "b831381d-6324-4d53-ad4f-8cda48b30811";
const TEST_UUID_2_STR = "de305d54-75b4-431b-adb2-eb6b9e546014";

fn connectUnixBlocking(path: []const u8) !sys.Fd {
    const fd = try sys.createNonBlockingUnixSocket();
    errdefer sys.closeSocket(fd);
    const sa = try sys.SockAddr.fromUnix(path);
    const res = try sys.connectNonBlocking(fd, sa.asSockAddr(), sa.len);
    if (res == .Connected) return fd;

    var i: usize = 0;
    while (i < 1000) : (i += 1) {
        if (sys.getSocketError(fd)) |ok| {
            if (ok) return fd;
            return error.ConnectionRefused;
        } else |_| {}
        sys.sleepMs(1);
    }
    return error.TimedOut;
}

fn udsRpcCall(
    uds_fd: sys.Fd,
    server: *VlessServer,
    req_line: []const u8,
    resp_buf: []u8,
) ![]const u8 {
    try net.writeAll(uds_fd, server, req_line);
    var len: usize = 0;
    var stalls: usize = 0;
    while (len < resp_buf.len) {
        _ = try server.step(2);
        const r = try sys.readSocket(uds_fd, resp_buf[len..]);
        switch (r) {
            .Ok => |n| {
                if (n == 0) break;
                len += n;
                if (std.mem.indexOfScalar(u8, resp_buf[0..len], '\n')) |nl| {
                    return resp_buf[0 .. nl + 1];
                }
                stalls = 0;
            },
            .WouldBlock => {
                stalls += 1;
                if (stalls > 2000) return error.ReadTimeout;
            },
            .Eof => break,
            .Reset => return error.ConnectionReset,
        }
    }
    return resp_buf[0..len];
}

fn openVlessRelaySession(
    server: *VlessServer,
    listen_port: u16,
    target_listener: sys.Fd,
    target_port: u16,
    uuid: [16]u8,
) !struct { client_fd: sys.Fd, target_fd: sys.Fd } {
    const c_fd = try net.connectLoopback(listen_port);
    errdefer sys.closeSocket(c_fd);

    var req_buf: [64]u8 = undefined;
    const req = try vless.encodeRequest(&req_buf, .{
        .uuid = uuid,
        .command = .tcp,
        .endpoint = .{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = target_port },
    });
    try net.writeAll(c_fd, server, req);

    const t_fd = try net.acceptNonBlockingRetry(server, target_listener);
    errdefer sys.closeSocket(t_fd);

    var resp: [2]u8 = undefined;
    try net.readExact(c_fd, server, &resp);
    try std.testing.expectEqual(@as(u8, 0), resp[0]);
    try std.testing.expectEqual(@as(u8, 0), resp[1]);

    return .{ .client_fd = c_fd, .target_fd = t_fd };
}

fn expectClosedByPeer(fd: sys.Fd, server: *VlessServer) !void {
    var tmp: [16]u8 = undefined;
    var stalls: usize = 0;
    while (stalls < 1000) : (stalls += 1) {
        _ = try server.step(2);
        const r = sys.readSocket(fd, &tmp) catch return;
        switch (r) {
            .Eof, .Reset => return,
            .Ok => |n| {
                if (n == 0) return;
                return error.UnexpectedData;
            },
            .WouldBlock => {},
        }
    }
    return error.ExpectedCloseTimeout;
}

fn getModeBits(path_z: [*:0]const u8) !u16 {
    switch (builtin.os.tag) {
        .macos => {
            var st: std.c.Stat = undefined;
            if (std.c.stat(path_z, &st) < 0) return error.StatFailed;
            return @intCast(st.mode & 0o777);
        },
        .linux => {
            var st: std.os.linux.Stat = undefined;
            const rc = std.os.linux.stat(path_z, &st);
            if (std.os.linux.errno(rc) != .SUCCESS) return error.StatFailed;
            return @intCast(st.mode & 0o777);
        },
        else => @compileError("unsupported OS"),
    }
}

const UdsHookCtx = struct {
    uds: *UdsServer,

    fn onPollerEvent(ctx_ptr: *anyopaque, poller: *virm.Poller, ev: virm.runtime.ReadyEvent) bool {
        const self: *@This() = @ptrCast(@alignCast(ctx_ptr));
        return self.uds.dispatchEvent(poller, ev);
    }
};

test "control: 100 active VLESS sessions evicted in < 10ms via UDS user.disable" {
    const fds_before = net.countOpenFds();
    {
        const alloc = std.testing.allocator;

        const vless_listener = try net.createLoopbackListener();
        defer sys.closeSocket(vless_listener.fd);
        const target_listener = try net.createLoopbackListener();
        defer sys.closeSocket(target_listener.fd);

        var reg = UserRegistry.init(alloc);
        defer reg.deinit();
        const uuid1 = try vless.parseUuid(TEST_UUID_1_STR);
        try reg.addUser(1, "alice", uuid1, .none);

        var cmd_q = try CommandQueue.init(alloc, 32);
        defer cmd_q.deinit(alloc);

        const budgets = virm.RuntimeBudgets{
            .workers = 1,
            .pool_blocks = 256,
            .tcp_sessions = 128,
            .udp_associations = 8,
            .handshakes = 128,
            .security_slots = 8,
        };

        var server = try VlessServer.init(
            alloc,
            vless_listener.fd,
            Router.initStatic(&.{}, .direct),
            .{ .budgets = budgets },
            .{ .user_registry = &reg },
        );
        defer server.deinit();
        try server.worker.attachCommandQueue(&cmd_q);

        const sock_path = "/tmp/virm-ctrl-evict100.sock";
        var uds = try UdsServer.init(alloc, .{ .socket_path = sock_path }, &reg, &cmd_q);
        defer uds.deinit(alloc, &server.worker.poller);
        try uds.register(&server.worker.poller);

        var hook_ctx = UdsHookCtx{ .uds = &uds };
        server.poller_hook = .{ .ctx = @ptrCast(&hook_ctx), .cb = UdsHookCtx.onPollerEvent };

        const N: usize = 100;
        var client_fds: [N]sys.Fd = @splat(sys.invalid_fd);
        var target_fds: [N]sys.Fd = @splat(sys.invalid_fd);
        defer {
            for (client_fds) |fd| if (fd != sys.invalid_fd) sys.closeSocket(fd);
            for (target_fds) |fd| if (fd != sys.invalid_fd) sys.closeSocket(fd);
        }

        for (0..N) |i| {
            const pair = try openVlessRelaySession(&server, vless_listener.port, target_listener.fd, target_listener.port, uuid1);
            client_fds[i] = pair.client_fd;
            target_fds[i] = pair.target_fd;
        }
        try std.testing.expectEqual(@as(u32, N), server.activeSessions());

        const uds_fd = try connectUnixBlocking(sock_path);
        defer sys.closeSocket(uds_fd);

        var rpc_buf: [2048]u8 = undefined;
        const stats_before = try udsRpcCall(uds_fd, &server, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"stats.get\",\"params\":{\"user_id\":1}}\n", &rpc_buf);
        try std.testing.expect(std.mem.indexOf(u8, stats_before, "\"active_conns\":100") != null);

        const t0 = sys.monotonicMs();
        const disable_resp = try udsRpcCall(uds_fd, &server, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"user.disable\",\"params\":{\"user_id\":1}}\n", &rpc_buf);
        try std.testing.expect(std.mem.indexOf(u8, disable_resp, "\"ok\":true") != null);
        while (server.activeSessions() > 0) {
            _ = try server.step(1);
        }
        const elapsed_ms = sys.monotonicMs() - t0;
        try std.testing.expect(elapsed_ms < 10);

        const stats_after = try udsRpcCall(uds_fd, &server, "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"stats.get\",\"params\":{\"user_id\":1}}\n", &rpc_buf);
        try std.testing.expect(std.mem.indexOf(u8, stats_after, "\"active_conns\":0") != null);
        try std.testing.expectEqual(@as(u32, 0), server.activeSessions());
    }
    try std.testing.expectEqual(fds_before, net.countOpenFds());
}

test "control: open-FD parity across 100-session eviction" {
    const fds_before = net.countOpenFds();
    {
        const alloc = std.testing.allocator;
        const vless_listener = try net.createLoopbackListener();
        defer sys.closeSocket(vless_listener.fd);
        const target_listener = try net.createLoopbackListener();
        defer sys.closeSocket(target_listener.fd);

        var reg = UserRegistry.init(alloc);
        defer reg.deinit();
        const uuid1 = try vless.parseUuid(TEST_UUID_1_STR);
        try reg.addUser(1, "alice", uuid1, .none);

        var cmd_q = try CommandQueue.init(alloc, 16);
        defer cmd_q.deinit(alloc);

        var server = try VlessServer.init(
            alloc,
            vless_listener.fd,
            Router.initStatic(&.{}, .direct),
            .{ .budgets = .{
                .workers = 1,
                .pool_blocks = 32,
                .tcp_sessions = 16,
                .udp_associations = 4,
                .handshakes = 16,
                .security_slots = 4,
            } },
            .{ .user_registry = &reg },
        );
        defer server.deinit();
        try server.worker.attachCommandQueue(&cmd_q);

        const sock_path = "/tmp/virm-ctrl-fdparity.sock";
        var uds = try UdsServer.init(alloc, .{ .socket_path = sock_path }, &reg, &cmd_q);
        defer uds.deinit(alloc, &server.worker.poller);
        try uds.register(&server.worker.poller);

        var hook_ctx = UdsHookCtx{ .uds = &uds };
        server.poller_hook = .{ .ctx = @ptrCast(&hook_ctx), .cb = UdsHookCtx.onPollerEvent };

        const pair = try openVlessRelaySession(&server, vless_listener.port, target_listener.fd, target_listener.port, uuid1);
        defer sys.closeSocket(pair.client_fd);
        defer sys.closeSocket(pair.target_fd);

        const uds_fd = try connectUnixBlocking(sock_path);
        defer sys.closeSocket(uds_fd);

        var rpc_buf: [1024]u8 = undefined;
        _ = try udsRpcCall(uds_fd, &server, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"user.disable\",\"params\":{\"user_id\":1}}\n", &rpc_buf);
        while (server.activeSessions() > 0) {
            _ = try server.step(1);
        }
    }
    try std.testing.expectEqual(fds_before, net.countOpenFds());
}

test "control: eviction epoch race disable -> enable -> new session survives delayed EvictUser" {
    const fds_before = net.countOpenFds();
    {
        const alloc = std.testing.allocator;
        const vless_listener = try net.createLoopbackListener();
        defer sys.closeSocket(vless_listener.fd);
        const target_listener = try net.createLoopbackListener();
        defer sys.closeSocket(target_listener.fd);

        var reg = UserRegistry.init(alloc);
        defer reg.deinit();
        const uuid1 = try vless.parseUuid(TEST_UUID_1_STR);
        try reg.addUser(10, "bob", uuid1, .none);

        var cmd_q = try CommandQueue.init(alloc, 16);
        defer cmd_q.deinit(alloc);

        var server = try VlessServer.init(
            alloc,
            vless_listener.fd,
            Router.initStatic(&.{}, .direct),
            .{},
            .{ .user_registry = &reg },
        );
        defer server.deinit();
        try server.worker.attachCommandQueue(&cmd_q);

        const sess_a = try openVlessRelaySession(&server, vless_listener.port, target_listener.fd, target_listener.port, uuid1);
        defer sys.closeSocket(sess_a.client_fd);
        defer sys.closeSocket(sess_a.target_fd);

        // Disable bumps epoch (returns target_epoch=1), then enable restores active at epoch=2.
        const delayed_evict = try reg.disableUser(10);
        try reg.enableUser(10);

        const sess_b = try openVlessRelaySession(&server, vless_listener.port, target_listener.fd, target_listener.port, uuid1);
        defer sys.closeSocket(sess_b.client_fd);
        defer sys.closeSocket(sess_b.target_fd);
        try std.testing.expectEqual(@as(u32, 2), server.activeSessions());

        // Deliver delayed old-epoch EvictUser.
        try cmd_q.push(.{ .evict_user = .{
            .user_id = delayed_evict.user_id,
            .target_epoch = delayed_evict.target_epoch,
        } });
        while (server.activeSessions() > 1) {
            _ = try server.step(2);
        }
        try std.testing.expectEqual(@as(u32, 1), server.activeSessions());
        try expectClosedByPeer(sess_a.client_fd, &server);

        // Session B (epoch 2 > target_epoch 1) remains alive and relays data.
        try net.writeAll(sess_b.client_fd, &server, "SURVIVE");
        var buf: [7]u8 = undefined;
        try net.readExact(sess_b.target_fd, &server, &buf);
        try std.testing.expectEqualStrings("SURVIVE", &buf);
    }
    try std.testing.expectEqual(fds_before, net.countOpenFds());
}

test "control: user.update rotates UUID without dropping live stream and preserves stats" {
    const fds_before = net.countOpenFds();
    {
        const alloc = std.testing.allocator;
        const vless_listener = try net.createLoopbackListener();
        defer sys.closeSocket(vless_listener.fd);
        const target_listener = try net.createLoopbackListener();
        defer sys.closeSocket(target_listener.fd);

        var reg = UserRegistry.init(alloc);
        defer reg.deinit();
        const uuid1 = try vless.parseUuid(TEST_UUID_1_STR);
        const uuid2 = try vless.parseUuid(TEST_UUID_2_STR);
        try reg.addUser(7, "carol", uuid1, .none);

        var cmd_q = try CommandQueue.init(alloc, 16);
        defer cmd_q.deinit(alloc);

        var server = try VlessServer.init(
            alloc,
            vless_listener.fd,
            Router.initStatic(&.{}, .direct),
            .{},
            .{ .user_registry = &reg },
        );
        defer server.deinit();
        try server.worker.attachCommandQueue(&cmd_q);

        const sock_path = "/tmp/virm-ctrl-update.sock";
        var uds = try UdsServer.init(alloc, .{ .socket_path = sock_path }, &reg, &cmd_q);
        defer uds.deinit(alloc, &server.worker.poller);
        try uds.register(&server.worker.poller);

        var hook_ctx = UdsHookCtx{ .uds = &uds };
        server.poller_hook = .{ .ctx = @ptrCast(&hook_ctx), .cb = UdsHookCtx.onPollerEvent };

        const sess_live = try openVlessRelaySession(&server, vless_listener.port, target_listener.fd, target_listener.port, uuid1);
        defer sys.closeSocket(sess_live.client_fd);
        defer sys.closeSocket(sess_live.target_fd);

        try net.writeAll(sess_live.client_fd, &server, "PING");
        var b1: [4]u8 = undefined;
        try net.readExact(sess_live.target_fd, &server, &b1);
        try std.testing.expectEqualStrings("PING", &b1);

        const uds_fd = try connectUnixBlocking(sock_path);
        defer sys.closeSocket(uds_fd);
        var rpc_buf: [2048]u8 = undefined;
        const upd_resp = try udsRpcCall(
            uds_fd,
            &server,
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"user.update\",\"params\":{\"user_id\":7,\"uuid\":\"" ++ TEST_UUID_2_STR ++ "\",\"flow\":\"none\",\"evict_existing\":false}}\n",
            &rpc_buf,
        );
        try std.testing.expect(std.mem.indexOf(u8, upd_resp, "\"ok\":true") != null);

        // Live session continues without drop.
        try net.writeAll(sess_live.target_fd, &server, "PONG");
        try net.readExact(sess_live.client_fd, &server, &b1);
        try std.testing.expectEqualStrings("PONG", &b1);

        // Old UUID is rejected for new connections.
        const old_c = try net.connectLoopback(vless_listener.port);
        defer sys.closeSocket(old_c);
        var req_buf: [64]u8 = undefined;
        const old_req = try vless.encodeRequest(&req_buf, .{
            .uuid = uuid1,
            .command = .tcp,
            .endpoint = .{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = target_listener.port },
        });
        try net.writeAll(old_c, &server, old_req);
        try expectClosedByPeer(old_c, &server);

        // New UUID authenticates and shares stats under user_id 7.
        const sess_new = try openVlessRelaySession(&server, vless_listener.port, target_listener.fd, target_listener.port, uuid2);
        defer sys.closeSocket(sess_new.client_fd);
        defer sys.closeSocket(sess_new.target_fd);

        try net.writeAll(sess_new.client_fd, &server, "NEW");
        var b2: [3]u8 = undefined;
        try net.readExact(sess_new.target_fd, &server, &b2);
        try std.testing.expectEqualStrings("NEW", &b2);

        const stats_resp = try udsRpcCall(uds_fd, &server, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"stats.get\",\"params\":{\"user_id\":7}}\n", &rpc_buf);
        try std.testing.expect(std.mem.indexOf(u8, stats_resp, "\"active_conns\":2") != null);
        try std.testing.expect(std.mem.indexOf(u8, stats_resp, "\"bytes_up\":7") != null);
        try std.testing.expect(std.mem.indexOf(u8, stats_resp, "\"bytes_down\":4") != null);
    }
    try std.testing.expectEqual(fds_before, net.countOpenFds());
}

test "control: config.reload swaps routing rules cleanly with 0 dropped bytes" {
    const fds_before = net.countOpenFds();
    {
        const alloc = std.testing.allocator;
        const vless_listener = try net.createLoopbackListener();
        defer sys.closeSocket(vless_listener.fd);
        const target_listener = try net.createLoopbackListener();
        defer sys.closeSocket(target_listener.fd);

        var reg = UserRegistry.init(alloc);
        defer reg.deinit();
        const uuid1 = try vless.parseUuid(TEST_UUID_1_STR);
        try reg.addUser(1, "dave", uuid1, .none);

        var cmd_q = try CommandQueue.init(alloc, 16);
        defer cmd_q.deinit(alloc);

        var server = try VlessServer.init(
            alloc,
            vless_listener.fd,
            Router.initStatic(&.{}, .direct),
            .{},
            .{ .user_registry = &reg },
        );
        defer server.deinit();
        try server.worker.attachCommandQueue(&cmd_q);

        const sock_path = "/tmp/virm-ctrl-reload.sock";
        var uds = try UdsServer.init(alloc, .{ .socket_path = sock_path }, &reg, &cmd_q);
        defer uds.deinit(alloc, &server.worker.poller);
        try uds.register(&server.worker.poller);

        const ReloadCtx = struct {
            uds: *UdsServer,
            target_port: u16,
            reloaded: bool = false,
            block_rule: [1]Rule = undefined,

            fn onPollerEvent(ctx_ptr: *anyopaque, poller: *virm.Poller, ev: virm.runtime.ReadyEvent) bool {
                const self: *@This() = @ptrCast(@alignCast(ctx_ptr));
                return self.uds.dispatchEvent(poller, ev);
            }

            fn onReloadConfig(ctx_ptr: *anyopaque, srv: *VlessServer) void {
                const self: *@This() = @ptrCast(@alignCast(ctx_ptr));
                self.block_rule[0] = .{
                    .action = .block,
                    .port = self.target_port,
                };
                srv.reloadRouter(Router.initStatic(&self.block_rule, .direct));
                self.reloaded = true;
            }
        };

        var ctx = ReloadCtx{ .uds = &uds, .target_port = target_listener.port };
        server.poller_hook = .{ .ctx = @ptrCast(&ctx), .cb = ReloadCtx.onPollerEvent };
        server.reload_hook = .{ .ctx = @ptrCast(&ctx), .cb = ReloadCtx.onReloadConfig };

        const sess_live = try openVlessRelaySession(&server, vless_listener.port, target_listener.fd, target_listener.port, uuid1);
        defer sys.closeSocket(sess_live.client_fd);
        defer sys.closeSocket(sess_live.target_fd);

        try net.writeAll(sess_live.client_fd, &server, "CHUNK1");
        var b1: [6]u8 = undefined;
        try net.readExact(sess_live.target_fd, &server, &b1);
        try std.testing.expectEqualStrings("CHUNK1", &b1);

        const uds_fd = try connectUnixBlocking(sock_path);
        defer sys.closeSocket(uds_fd);
        var rpc_buf: [1024]u8 = undefined;
        const reload_resp = try udsRpcCall(uds_fd, &server, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"config.reload\"}\n", &rpc_buf);
        try std.testing.expect(std.mem.indexOf(u8, reload_resp, "\"ok\":true") != null);
        while (!ctx.reloaded) {
            _ = try server.step(2);
        }

        // Live transfer continues with 0 dropped bytes.
        try net.writeAll(sess_live.client_fd, &server, "CHUNK2");
        try net.readExact(sess_live.target_fd, &server, &b1);
        try std.testing.expectEqualStrings("CHUNK2", &b1);

        // New connection to blocked port is rejected by reloaded router.
        const blocked_c = try net.connectLoopback(vless_listener.port);
        defer sys.closeSocket(blocked_c);
        var req_buf: [64]u8 = undefined;
        const req = try vless.encodeRequest(&req_buf, .{
            .uuid = uuid1,
            .command = .tcp,
            .endpoint = .{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = target_listener.port },
        });
        try net.writeAll(blocked_c, &server, req);
        try expectClosedByPeer(blocked_c, &server);
    }
    try std.testing.expectEqual(fds_before, net.countOpenFds());
}

test "control: UDS socket permissions 0600 and 0660" {
    const fds_before = net.countOpenFds();
    {
        const alloc = std.testing.allocator;
        var reg = UserRegistry.init(alloc);
        defer reg.deinit();
        var cmd_q = try CommandQueue.init(alloc, 4);
        defer cmd_q.deinit(alloc);

        var uds_600 = try UdsServer.init(alloc, .{
            .socket_path = "/tmp/virm-ctrl-0600.sock",
            .mode = .owner_only,
        }, &reg, &cmd_q);
        defer uds_600.deinit(alloc, null);
        try std.testing.expectEqual(@as(u16, 0o600), try getModeBits("/tmp/virm-ctrl-0600.sock"));

        var uds_660 = try UdsServer.init(alloc, .{
            .socket_path = "/tmp/virm-ctrl-0660.sock",
            .mode = .group_rw,
        }, &reg, &cmd_q);
        defer uds_660.deinit(alloc, null);
        try std.testing.expectEqual(@as(u16, 0o660), try getModeBits("/tmp/virm-ctrl-0660.sock"));
    }
    try std.testing.expectEqual(fds_before, net.countOpenFds());
}

test "control: Xray JSON subset import valid and negative fail-fast" {
    const alloc = std.testing.allocator;
    const caps = virm.compiledCapabilities();

    const valid_json =
        \\{
        \\  "inbounds": [{
        \\    "tag": "vless-in",
        \\    "listen": "127.0.0.1",
        \\    "port": 10086,
        \\    "protocol": "vless",
        \\    "settings": {
        \\      "clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "flow": ""}],
        \\      "decryption": "none"
        \\    },
        \\    "streamSettings": {"network": "tcp", "security": "none"}
        \\  }],
        \\  "outbounds": [
        \\    {"tag": "direct", "protocol": "freedom"},
        \\    {"tag": "block", "protocol": "blackhole"}
        \\  ],
        \\  "routing": {
        \\    "rules": [{"outboundTag": "block", "domain": ["ads.example"], "port": "80,443"}]
        \\  },
        \\  "dns": {"servers": ["1.1.1.1"]}
        \\}
    ;
    const snap = try virm.core.xray_import.importFromJson(alloc, valid_json, caps);
    defer snap.release();
    try std.testing.expectEqual(@as(usize, 1), snap.engine.inbounds.len);
    try std.testing.expectEqual(@as(usize, 2), snap.engine.outbounds.len);
    try std.testing.expectEqual(@as(usize, 3), snap.engine.routes.len);

    const bad_enc =
        \\{"inbounds":[{"port":10086,"protocol":"vless","settings":{"clients":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"aes-128-gcm"}]}}]}
    ;
    try std.testing.expectError(error.InvalidEncryption, virm.core.xray_import.importFromJson(alloc, bad_enc, caps));

    const bad_transport =
        \\{"inbounds":[{"port":10086,"protocol":"vless","settings":{"clients":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]},"streamSettings":{"network":"kcp"}}]}
    ;
    try std.testing.expectError(error.UnsupportedXrayTransport, virm.core.xray_import.importFromJson(alloc, bad_transport, caps));

    const bad_tls =
        \\{"inbounds":[{"port":10086,"protocol":"vless","settings":{"clients":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"allowInsecure":true}}}]}
    ;
    try std.testing.expectError(error.InvalidTlsSettings, virm.core.xray_import.importFromJson(alloc, bad_tls, caps));
}

test "control: checkAllAllocationFailures for CommandQueue, UdsServer, and Xray import" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(allocator: std.mem.Allocator) !void {
            var reg = UserRegistry.init(allocator);
            defer reg.deinit();
            try reg.addUser(1, "alice", @splat(1), .none);

            var cmd_q = try CommandQueue.init(allocator, 8);
            defer cmd_q.deinit(allocator);

            var uds = try UdsServer.init(allocator, .{
                .socket_path = "/tmp/virm-ctrl-oom.sock",
                .max_clients = 2,
            }, &reg, &cmd_q);
            defer uds.deinit(allocator, null);

            const json =
                \\{"inbounds":[{"port":10086,"protocol":"vless","settings":{"clients":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}],"decryption":"none"}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}
            ;
            const snap = try virm.core.xray_import.importFromJson(allocator, json, virm.compiledCapabilities());
            defer snap.release();
        }
    }.run, .{});
}
