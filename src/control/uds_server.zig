const std = @import("std");
const builtin = @import("builtin");
const sys = @import("../platform/sys.zig");
const poller_mod = @import("../runtime/poller.zig");
const user_registry = @import("../core/user_registry.zig");
const command_queue = @import("../runtime/command_queue.zig");
const jsonrpc = @import("jsonrpc.zig");

const Poller = poller_mod.Poller;
const EventToken = poller_mod.EventToken;
const Interest = poller_mod.Interest;
const ReadyEvent = poller_mod.ReadyEvent;

pub const SocketMode = enum(u16) {
    owner_only = 0o600,
    group_rw = 0o660,
};

pub const DEFAULT_MAX_CLIENTS: u16 = 8;
pub const READ_BUF_BYTES: usize = jsonrpc.MAX_REQUEST_BYTES + 1;
pub const WRITE_BUF_BYTES: usize = jsonrpc.MAX_RESPONSE_BYTES;

pub const UdsConfig = struct {
    socket_path: []const u8,
    mode: SocketMode = .owner_only,
    max_clients: u16 = DEFAULT_MAX_CLIENTS,
    backlog: u31 = 16,
    listener_slot: u32 = 0xFFFF_0000,
    client_slot_base: u32 = 0x8000_0000,
};

pub const UdsError = error{
    InvalidConfig,
    ChmodFailed,
};

const ClientSlot = struct {
    fd: sys.Fd = sys.invalid_fd,
    gen: u24 = 1,
    interest: Interest = .{},
    in_buf: [READ_BUF_BYTES]u8 = undefined,
    in_len: usize = 0,
    out_buf: [WRITE_BUF_BYTES]u8 = undefined,
    out_len: usize = 0,
    out_offset: usize = 0,
    peer_closed: bool = false,

    fn isActive(self: *const ClientSlot) bool {
        return self.fd != sys.invalid_fd;
    }

    fn resetForReuse(self: *ClientSlot) void {
        self.fd = sys.invalid_fd;
        self.gen = if (self.gen == std.math.maxInt(u24)) 1 else self.gen + 1;
        self.interest = .{};
        self.in_len = 0;
        self.out_len = 0;
        self.out_offset = 0;
        self.peer_closed = false;
    }
};

/// Nonblocking AF_UNIX control server driven directly on `Poller` with bounded client slots.
pub const UdsServer = struct {
    listener_fd: sys.Fd,
    listener_gen: u24 = 1,
    registered_listener: bool = false,
    path_z: [:0]u8,
    cfg: UdsConfig,
    clients: []ClientSlot,
    registry: *user_registry.UserRegistry,
    cmd_queue: *command_queue.CommandQueue,

    pub fn init(
        allocator: std.mem.Allocator,
        cfg: UdsConfig,
        registry: *user_registry.UserRegistry,
        cmd_queue: *command_queue.CommandQueue,
    ) !UdsServer {
        if (cfg.max_clients == 0) return UdsError.InvalidConfig;
        if (cfg.client_slot_base + cfg.max_clients > cfg.listener_slot) {
            return UdsError.InvalidConfig;
        }

        const path_z = try allocator.allocSentinel(u8, cfg.socket_path.len, 0);
        @memcpy(path_z[0..cfg.socket_path.len], cfg.socket_path);
        errdefer allocator.free(path_z);

        const clients = try allocator.alloc(ClientSlot, cfg.max_clients);
        errdefer allocator.free(clients);
        for (clients) |*c| c.* = .{};

        const sa = try sys.SockAddr.fromUnix(cfg.socket_path);
        const listener_fd = try sys.createNonBlockingUnixSocket();
        errdefer sys.closeSocket(listener_fd);

        unlinkPath(path_z.ptr);
        try sys.bindSocket(listener_fd, sa.asSockAddr(), sa.len);
        errdefer unlinkPath(path_z.ptr);

        try chmodPath(path_z.ptr, @backingInt(cfg.mode));
        try sys.listenSocket(listener_fd, cfg.backlog);

        return .{
            .listener_fd = listener_fd,
            .path_z = path_z,
            .cfg = cfg,
            .clients = clients,
            .registry = registry,
            .cmd_queue = cmd_queue,
        };
    }

    pub fn deinit(self: *UdsServer, allocator: std.mem.Allocator, poller: ?*Poller) void {
        for (self.clients, 0..) |*c, idx| {
            if (c.isActive()) {
                if (poller) |p| p.unregister(c.fd, c.interest);
                sys.closeSocket(c.fd);
                c.resetForReuse();
            }
            _ = idx;
        }
        if (self.listener_fd != sys.invalid_fd) {
            if (poller) |p| {
                if (self.registered_listener) {
                    p.unregister(self.listener_fd, .{ .read = true });
                }
            }
            sys.closeSocket(self.listener_fd);
            self.listener_fd = sys.invalid_fd;
        }
        unlinkPath(self.path_z.ptr);
        allocator.free(self.clients);
        allocator.free(self.path_z);
        self.* = undefined;
    }

    pub fn register(self: *UdsServer, poller: *Poller) !void {
        try poller.register(self.listener_fd, .{ .read = true }, self.listenerToken());
        self.registered_listener = true;
    }

    pub fn unregister(self: *UdsServer, poller: *Poller) void {
        if (self.registered_listener) {
            poller.unregister(self.listener_fd, .{ .read = true });
            self.registered_listener = false;
        }
    }

    pub fn listenerToken(self: *const UdsServer) EventToken {
        return .{
            .kind = .listener,
            .role = .none,
            .gen = self.listener_gen,
            .slot = self.cfg.listener_slot,
        };
    }

    pub fn ownsToken(self: *const UdsServer, token: EventToken) bool {
        if (token.kind == .listener and token.slot == self.cfg.listener_slot) return true;
        if (token.kind == .tcp_session and
            token.slot >= self.cfg.client_slot_base and
            token.slot < self.cfg.client_slot_base + self.cfg.max_clients)
        {
            return true;
        }
        return false;
    }

    /// Dispatches a `Poller` event if it belongs to this `UdsServer`.
    pub fn dispatchEvent(self: *UdsServer, poller: *Poller, ev: ReadyEvent) bool {
        if (!self.ownsToken(ev.token)) return false;

        if (ev.token.kind == .listener and ev.token.slot == self.cfg.listener_slot) {
            if (ev.token.gen == self.listener_gen and (ev.readable or ev.err)) {
                self.acceptPending(poller);
            }
            return true;
        }

        const idx: usize = ev.token.slot - self.cfg.client_slot_base;
        if (idx >= self.clients.len) return true;
        const c = &self.clients[idx];
        if (!c.isActive() or c.gen != ev.token.gen) return true;

        self.handleClientEvent(poller, idx, ev);
        return true;
    }

    pub fn activeClientCount(self: *const UdsServer) usize {
        var n: usize = 0;
        for (self.clients) |c| {
            if (c.isActive()) n += 1;
        }
        return n;
    }

    fn acceptPending(self: *UdsServer, poller: *Poller) void {
        while (true) {
            const acc = sys.acceptNonBlocking(self.listener_fd) catch return;
            switch (acc) {
                .Ok => |info| {
                    const slot_idx = self.findFreeSlot() orelse {
                        sys.closeSocket(info.fd);
                        continue;
                    };
                    const c = &self.clients[slot_idx];
                    c.fd = info.fd;
                    c.interest = .{ .read = true };
                    c.in_len = 0;
                    c.out_len = 0;
                    c.out_offset = 0;
                    c.peer_closed = false;

                    const tok = self.clientToken(slot_idx, c.gen);
                    poller.register(c.fd, c.interest, tok) catch {
                        sys.closeSocket(c.fd);
                        c.resetForReuse();
                    };
                },
                .WouldBlock => return,
                .Aborted => continue,
            }
        }
    }

    fn handleClientEvent(self: *UdsServer, poller: *Poller, idx: usize, ev: ReadyEvent) void {
        const c = &self.clients[idx];
        if (ev.err) {
            self.closeClient(poller, idx);
            return;
        }

        if (ev.readable and !c.peer_closed) {
            while (c.in_len < c.in_buf.len) {
                const r = sys.readSocket(c.fd, c.in_buf[c.in_len..]) catch {
                    self.closeClient(poller, idx);
                    return;
                };
                switch (r) {
                    .Ok => |n| {
                        c.in_len += n;
                        self.processLines(idx);
                    },
                    .Eof => {
                        c.peer_closed = true;
                        break;
                    },
                    .WouldBlock => break,
                    .Reset => {
                        self.closeClient(poller, idx);
                        return;
                    },
                }
            }
        } else if (ev.eof) {
            c.peer_closed = true;
        }

        if (c.out_offset < c.out_len) {
            while (c.out_offset < c.out_len) {
                const w = sys.writeSocket(c.fd, c.out_buf[c.out_offset..c.out_len]) catch {
                    self.closeClient(poller, idx);
                    return;
                };
                switch (w) {
                    .Ok => |n| c.out_offset += n,
                    .WouldBlock => break,
                    .BrokenPipe, .Reset => {
                        self.closeClient(poller, idx);
                        return;
                    },
                }
            }
            if (c.out_offset == c.out_len) {
                c.out_len = 0;
                c.out_offset = 0;
            }
        }

        if (c.peer_closed and c.out_offset == c.out_len) {
            self.closeClient(poller, idx);
            return;
        }

        const next_interest = Interest{
            .read = !c.peer_closed and (c.out_offset == c.out_len),
            .write = (c.out_offset < c.out_len),
        };
        if (next_interest != c.interest) {
            const tok = self.clientToken(idx, c.gen);
            poller.modify(c.fd, c.interest, next_interest, tok) catch {
                self.closeClient(poller, idx);
                return;
            };
            c.interest = next_interest;
        }
    }

    fn processLines(self: *UdsServer, idx: usize) void {
        const c = &self.clients[idx];
        while (std.mem.indexOfScalar(u8, c.in_buf[0..c.in_len], '\n')) |nl_idx| {
            const raw_line = std.mem.trimEnd(u8, c.in_buf[0..nl_idx], "\r");
            if (raw_line.len > 0) {
                if (c.out_len < c.out_buf.len) {
                    if (jsonrpc.dispatch(
                        self.registry,
                        self.cmd_queue,
                        raw_line,
                        c.out_buf[c.out_len..],
                    )) |resp| {
                        c.out_len += resp.len;
                    }
                }
            }
            const rem = c.in_len - (nl_idx + 1);
            if (rem > 0) {
                std.mem.copyForwards(u8, c.in_buf[0..rem], c.in_buf[nl_idx + 1 .. c.in_len]);
            }
            c.in_len = rem;
        }

        // Line exceeded MAX_REQUEST_BYTES without newline delimiter.
        if (c.in_len == c.in_buf.len) {
            c.in_len = 0;
            if (c.out_len < c.out_buf.len) {
                if (jsonrpc.encodeError(
                    c.out_buf[c.out_len..],
                    .null_id,
                    .invalid_request,
                    "request line too large",
                ) catch null) |resp| {
                    c.out_len += resp.len;
                }
            }
            c.peer_closed = true;
        }
    }

    fn closeClient(self: *UdsServer, poller: *Poller, idx: usize) void {
        const c = &self.clients[idx];
        if (!c.isActive()) return;
        poller.unregister(c.fd, c.interest);
        sys.closeSocket(c.fd);
        c.resetForReuse();
    }

    fn findFreeSlot(self: *const UdsServer) ?usize {
        for (self.clients, 0..) |c, i| {
            if (!c.isActive()) return i;
        }
        return null;
    }

    fn clientToken(self: *const UdsServer, idx: usize, gen: u24) EventToken {
        return .{
            .kind = .tcp_session,
            .role = .client,
            .gen = gen,
            .slot = self.cfg.client_slot_base + @as(u32, @intCast(idx)),
        };
    }
};

fn unlinkPath(path_z: [*:0]const u8) void {
    switch (builtin.os.tag) {
        .macos => _ = std.c.unlink(path_z),
        .linux => _ = std.os.linux.unlink(path_z),
        else => @compileError("unsupported OS"),
    }
}

fn chmodPath(path_z: [*:0]const u8, mode: u16) !void {
    switch (builtin.os.tag) {
        .macos => {
            if (std.c.chmod(path_z, @intCast(mode)) < 0) return UdsError.ChmodFailed;
        },
        .linux => {
            const rc = std.os.linux.chmod(path_z, @intCast(mode));
            if (std.os.linux.errno(rc) != .SUCCESS) return UdsError.ChmodFailed;
        },
        else => @compileError("unsupported OS"),
    }
}

fn getFilePermBits(path_z: [*:0]const u8) !u16 {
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

test "UdsServer permissions 0600 and 0660 and stale socket unlink" {
    const alloc = std.testing.allocator;
    var reg = user_registry.UserRegistry.init(alloc);
    defer reg.deinit();
    var q = try command_queue.CommandQueue.init(alloc, 8);
    defer q.deinit(alloc);

    const path_600 = "/tmp/virm_test_600.sock";
    const path_660 = "/tmp/virm_test_660.sock";

    // Create a stale socket first to verify unlink-on-bind.
    {
        var srv0 = try UdsServer.init(alloc, .{ .socket_path = path_600, .mode = .owner_only }, &reg, &q);
        // Close listener without deinit-unlink by re-creating? No, just bind a raw fd on path_600:
        srv0.deinit(alloc, null);
    }
    {
        const stale = try sys.createNonBlockingUnixSocket();
        defer sys.closeSocket(stale);
        const sa = try sys.SockAddr.fromUnix(path_600);
        try sys.bindSocket(stale, sa.asSockAddr(), sa.len);
    }

    var srv_600 = try UdsServer.init(alloc, .{ .socket_path = path_600, .mode = .owner_only }, &reg, &q);
    defer srv_600.deinit(alloc, null);
    try std.testing.expectEqual(@as(u16, 0o600), try getFilePermBits(path_600));

    var srv_660 = try UdsServer.init(alloc, .{ .socket_path = path_660, .mode = .group_rw }, &reg, &q);
    defer srv_660.deinit(alloc, null);
    try std.testing.expectEqual(@as(u16, 0o660), try getFilePermBits(path_660));
}

test "UdsServer init OOM safety via checkAllAllocationFailures" {
    const TestCtx = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var reg = user_registry.UserRegistry.init(allocator);
            defer reg.deinit();
            var q = try command_queue.CommandQueue.init(allocator, 8);
            defer q.deinit(allocator);

            var srv = try UdsServer.init(
                allocator,
                .{ .socket_path = "/tmp/virm_test_oom.sock", .mode = .owner_only, .max_clients = 4 },
                &reg,
                &q,
            );
            defer srv.deinit(allocator, null);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, TestCtx.run, .{});
}

test "UdsServer Poller-driven JSON-RPC dispatch and bounded client slots" {
    const alloc = std.testing.allocator;
    var reg = user_registry.UserRegistry.init(alloc);
    defer reg.deinit();
    var q = try command_queue.CommandQueue.init(alloc, 16);
    defer q.deinit(alloc);

    var poller = try Poller.init();
    defer poller.deinit();

    const sock_path = "/tmp/virm_test_rpc.sock";
    var srv = try UdsServer.init(
        alloc,
        .{ .socket_path = sock_path, .mode = .owner_only, .max_clients = 2 },
        &reg,
        &q,
    );
    defer srv.deinit(alloc, &poller);
    try srv.register(&poller);

    const sa = try sys.SockAddr.fromUnix(sock_path);
    const c1 = try sys.createNonBlockingUnixSocket();
    defer sys.closeSocket(c1);
    _ = try sys.connectNonBlocking(c1, sa.asSockAddr(), sa.len);

    const c2 = try sys.createNonBlockingUnixSocket();
    defer sys.closeSocket(c2);
    _ = try sys.connectNonBlocking(c2, sa.asSockAddr(), sa.len);

    // Third client exceeds max_clients=2 and should be closed by server.
    const c3 = try sys.createNonBlockingUnixSocket();
    defer sys.closeSocket(c3);
    _ = try sys.connectNonBlocking(c3, sa.asSockAddr(), sa.len);

    // Drive poller to accept connections.
    var events: [16]ReadyEvent = undefined;
    var spins: usize = 0;
    while (srv.activeClientCount() < 2 and spins < 50) : (spins += 1) {
        const n = try poller.poll(&events, 10);
        for (events[0..n]) |ev| {
            _ = srv.dispatchEvent(&poller, ev);
        }
    }
    try std.testing.expectEqual(@as(usize, 2), srv.activeClientCount());

    // Send user.add + user.disable over c1.
    const req1 =
        \\{"jsonrpc":"2.0","id":1,"method":"user.add","params":{"user_id":55,"name":"bob","uuid":"11111111-1111-1111-1111-111111111111"}}
    ++ "\n";
    _ = try sys.writeSocket(c1, req1);

    var resp_buf: [1024]u8 = undefined;
    var resp_len: usize = 0;
    spins = 0;
    while (spins < 50) : (spins += 1) {
        const n = try poller.poll(&events, 10);
        for (events[0..n]) |ev| {
            _ = srv.dispatchEvent(&poller, ev);
        }
        const r = sys.readSocket(c1, resp_buf[resp_len..]) catch break;
        if (r == .Ok) {
            resp_len += r.Ok;
            if (std.mem.indexOfScalar(u8, resp_buf[0..resp_len], '\n') != null) break;
        }
    }
    try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..resp_len], "\"ok\":true") != null);
    try std.testing.expectEqual(@as(usize, 1), reg.userCount());

    // Send user.disable over c2 and verify CommandQueue receives evict_user.
    const req2 =
        \\{"jsonrpc":"2.0","id":2,"method":"user.disable","params":{"user_id":55}}
    ++ "\n";
    _ = try sys.writeSocket(c2, req2);

    resp_len = 0;
    spins = 0;
    while (spins < 50) : (spins += 1) {
        const n = try poller.poll(&events, 10);
        for (events[0..n]) |ev| {
            _ = srv.dispatchEvent(&poller, ev);
        }
        const r = sys.readSocket(c2, resp_buf[resp_len..]) catch break;
        if (r == .Ok) {
            resp_len += r.Ok;
            if (std.mem.indexOfScalar(u8, resp_buf[0..resp_len], '\n') != null) break;
        }
    }
    try std.testing.expect(std.mem.indexOf(u8, resp_buf[0..resp_len], "\"evicted_epoch\":1") != null);
    const cmd = q.pop().?;
    try std.testing.expectEqual(@as(u128, 55), cmd.evict_user.user_id);
    try std.testing.expectEqual(@as(u64, 1), cmd.evict_user.target_epoch);
}
