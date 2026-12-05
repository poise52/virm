//! Atomic UDP DatagramPump for SOCKS5 UDP ASSOCIATE and L4 Raw UDP NAT
//!
//! Zero heap allocation after `init`; no `Allocator` field is stored on `DatagramPump`.
//! Enforces dedicated nonblocking inbound/outbound UDP sockets, `MSG_TRUNC` drop,
//! zero-length datagram forwarding, drop-tail on `WouldBlock` or pool exhaustion,
//! and strict `Poller` unregister-before-close ordering.

const std = @import("std");
const address = @import("../core/address.zig");
const config = @import("../core/config.zig");
const sys = @import("../platform/sys.zig");
const socks5_udp = @import("../protocol/socks5_udp.zig");
const udp_assoc = @import("../net/udp_association.zig");
const routing = @import("../routing/router.zig");
const poller_mod = @import("poller.zig");
const buffer_pool = @import("buffer_pool.zig");
const session_table = @import("session_table.zig");
const deadline_mod = @import("deadline.zig");

pub const Endpoint = address.Endpoint;
pub const UdpAssociation = udp_assoc.UdpAssociation;
pub const CloseReason = udp_assoc.CloseReason;
pub const Router = routing.Router;
pub const BufferPool = buffer_pool.BufferPool;
pub const DeadlineTracker = deadline_mod.DeadlineTracker;
pub const EventToken = poller_mod.EventToken;
pub const Interest = poller_mod.Interest;
pub const ReadyEvent = poller_mod.ReadyEvent;

pub const MAX_PEER_ENTRIES: usize = 64;
pub const MAX_DATAGRAMS_PER_EVENT: usize = 64;
pub const DEFAULT_IDLE_TIMEOUT_MS: i64 = 60_000;

pub const DatagramPumpError = error{
    OutOfMemory,
    InvalidCapacity,
    TableFull,
    UnsupportedAddressType,
    ClientIpMismatch,
    InvalidPort,
} || sys.PlatformError || poller_mod.PollerError;

pub const AssociationHandle = struct {
    slot: u32,
    gen: u24,
    relay_port: u16,
};

pub const PeerAddr = struct {
    family: sys.AddressFamily,
    port: u16,
    ip: [16]u8 = @splat(0),

    pub fn fromSockAddr(sa: sys.SockAddr) ?PeerAddr {
        const port = sa.getPort() orelse return null;
        if (sa.getIp4()) |ip4| {
            var p: PeerAddr = .{ .family = .ipv4, .port = port };
            @memcpy(p.ip[0..4], &ip4);
            return p;
        }
        if (sa.getIp6()) |ip6| {
            return .{ .family = .ipv6, .port = port, .ip = ip6 };
        }
        return null;
    }

    pub fn fromEndpoint(ep: Endpoint) ?PeerAddr {
        return switch (ep.addr) {
            .ipv4 => |ip4| blk: {
                var p: PeerAddr = .{ .family = .ipv4, .port = ep.port };
                @memcpy(p.ip[0..4], &ip4);
                break :blk p;
            },
            .ipv6 => |ip6| .{ .family = .ipv6, .port = ep.port, .ip = ip6 },
            .domain => null,
        };
    }

    pub fn toSockAddr(self: PeerAddr) sys.SockAddr {
        return switch (self.family) {
            .ipv4 => sys.SockAddr.fromIp4(self.ip[0..4].*, self.port),
            .ipv6 => sys.SockAddr.fromIp6(self.ip, self.port, 0),
            .unix => unreachable,
        };
    }

    pub fn toEndpoint(self: PeerAddr) Endpoint {
        return switch (self.family) {
            .ipv4 => .{ .addr = .{ .ipv4 = self.ip[0..4].* }, .port = self.port },
            .ipv6 => .{ .addr = .{ .ipv6 = self.ip }, .port = self.port },
            .unix => unreachable,
        };
    }

    pub fn eql(self: PeerAddr, other: PeerAddr) bool {
        if (self.family != other.family or self.port != other.port) return false;
        return switch (self.family) {
            .ipv4 => std.mem.eql(u8, self.ip[0..4], other.ip[0..4]),
            .ipv6 => std.mem.eql(u8, &self.ip, &other.ip),
            .unix => unreachable,
        };
    }
};

pub const PeerEntry = struct {
    addr: PeerAddr,
    last_used_ms: i64,
};

/// Fixed-capacity 64-entry LRU table (target map for SOCKS5, client NAT table for L4).
pub const PeerLru = struct {
    entries: [MAX_PEER_ENTRIES]PeerEntry = undefined,
    len: usize = 0,

    pub fn touch(self: *PeerLru, addr: PeerAddr, now_ms: i64) void {
        for (self.entries[0..self.len], 0..) |entry, i| {
            if (entry.addr.eql(addr)) {
                self.promote(i, now_ms);
                return;
            }
        }
        const limit = @min(self.len, MAX_PEER_ENTRIES - 1);
        var i: usize = limit;
        while (i > 0) : (i -= 1) {
            self.entries[i] = self.entries[i - 1];
        }
        self.entries[0] = .{ .addr = addr, .last_used_ms = now_ms };
        if (self.len < MAX_PEER_ENTRIES) {
            self.len += 1;
        }
    }

    pub fn mostRecent(self: *const PeerLru) ?PeerAddr {
        if (self.len == 0) return null;
        return self.entries[0].addr;
    }

    pub fn contains(self: *const PeerLru, addr: PeerAddr) bool {
        for (self.entries[0..self.len]) |entry| {
            if (entry.addr.eql(addr)) return true;
        }
        return false;
    }

    fn promote(self: *PeerLru, idx: usize, now_ms: i64) void {
        const entry = PeerEntry{ .addr = self.entries[idx].addr, .last_used_ms = now_ms };
        var i: usize = idx;
        while (i > 0) : (i -= 1) {
            self.entries[i] = self.entries[i - 1];
        }
        self.entries[0] = entry;
    }
};

pub fn DatagramPumpType(comptime Sys: type) type {
    const Poller = poller_mod.PollerType(Sys);

    return struct {
        const Self = @This();

        pub const L4State = struct {
            target: PeerAddr,
            target_sa: Sys.SockAddr,
            last_activity_ms: i64,
            idle_timeout_ms: i64,
            closed: bool = false,

            pub fn checkTimeout(self: *L4State, now_ms: i64) bool {
                if (self.closed) return false;
                if (now_ms - self.last_activity_ms >= self.idle_timeout_ms) {
                    self.closed = true;
                    return true;
                }
                return false;
            }

            pub fn onReplyDelivered(self: *L4State, now_ms: i64) void {
                if (self.closed) return;
                if (self.checkTimeout(now_ms)) return;
                self.last_activity_ms = now_ms;
            }
        };

        pub const Mode = union(enum) {
            socks5: UdpAssociation,
            l4_raw: L4State,
        };

        pub const UdpSlot = struct {
            client_fd: Sys.Fd,
            target_fd: Sys.Fd,
            inbound_family: Sys.AddressFamily,
            outbound_family: Sys.AddressFamily,
            client_port: u16,
            mode: Mode,
            peers: PeerLru = .{},

            pub fn checkTimeout(self: *UdpSlot, now_ms: i64) bool {
                return switch (self.mode) {
                    .socks5 => |*a| a.checkTimeout(now_ms),
                    .l4_raw => |*l| l.checkTimeout(now_ms),
                };
            }
        };

        table: session_table.SessionTable(UdpSlot),
        deadlines: DeadlineTracker,
        default_idle_timeout_ms: i64,

        pub fn init(allocator: std.mem.Allocator, max_associations: u32, default_idle_timeout_ms: i64) DatagramPumpError!Self {
            if (max_associations == 0) return DatagramPumpError.InvalidCapacity;
            var table = session_table.SessionTable(UdpSlot).init(allocator, max_associations) catch |err| switch (err) {
                error.InvalidCapacity => return DatagramPumpError.InvalidCapacity,
                error.OutOfMemory => return DatagramPumpError.OutOfMemory,
                else => unreachable,
            };
            errdefer table.deinit(allocator);

            var deadlines = DeadlineTracker.init(allocator, max_associations) catch |err| switch (err) {
                error.InvalidCapacity => return DatagramPumpError.InvalidCapacity,
                error.OutOfMemory => return DatagramPumpError.OutOfMemory,
            };
            errdefer deadlines.deinit(allocator);

            return .{
                .table = table,
                .deadlines = deadlines,
                .default_idle_timeout_ms = default_idle_timeout_ms,
            };
        }

        pub fn initFromBudgets(
            allocator: std.mem.Allocator,
            budgets: config.RuntimeBudgets,
            default_idle_timeout_ms: i64,
        ) DatagramPumpError!Self {
            return init(allocator, budgets.udp_associations, default_idle_timeout_ms);
        }

        pub fn deinit(self: *Self, allocator: std.mem.Allocator, poller: *Poller) void {
            while (self.table.activeCount() > 0) {
                const slot_idx = self.table.activeSlice()[0];
                const slot_ptr = self.table.getSlotUnchecked(slot_idx);
                self.closeAssociation(poller, slot_idx, slot_ptr.gen, .cancelled);
            }
            self.deadlines.deinit(allocator);
            self.table.deinit(allocator);
            self.* = undefined;
        }

        pub fn activeCount(self: *const Self) u32 {
            return self.table.activeCount();
        }

        pub fn capacity(self: *const Self) u32 {
            return self.table.capacity();
        }

        pub fn nextDeadlineMs(self: *const Self) ?i64 {
            return self.deadlines.nextDeadlineMs();
        }

        pub fn getSlot(self: *const Self, slot: u32, gen: u24) ?*const UdpSlot {
            return self.table.getConst(slot, gen);
        }

        pub fn createSocks5Association(
            self: *Self,
            poller: *Poller,
            tcp_peer_ip: [4]u8,
            req_endpoint: Endpoint,
            inbound_bind_ip: [4]u8,
            outbound_family: Sys.AddressFamily,
            now_ms: i64,
            idle_timeout_ms: ?i64,
        ) DatagramPumpError!AssociationHandle {
            if (outbound_family == .unix) return DatagramPumpError.UnsupportedAddressType;
            const timeout_ms = idle_timeout_ms orelse self.default_idle_timeout_ms;

            const client_fd = try Sys.createNonBlockingUdpSocket(.ipv4);
            errdefer Sys.closeSocket(client_fd);
            try Sys.setReuseAddress(client_fd);
            const bind_sa = Sys.SockAddr.fromIp4(inbound_bind_ip, 0);
            try Sys.bindSocket(client_fd, bind_sa.asSockAddr(), bind_sa.len);
            const bound_sa = try Sys.getLocalAddr(client_fd);
            const relay_port = bound_sa.getPort() orelse return DatagramPumpError.InvalidPort;

            const target_fd = try Sys.createNonBlockingUdpSocket(outbound_family);
            errdefer Sys.closeSocket(target_fd);
            const out_bind = ephemeralZeroAddr(outbound_family);
            try Sys.bindSocket(target_fd, out_bind.asSockAddr(), out_bind.len);

            const assoc = try UdpAssociation.init(
                tcp_peer_ip,
                req_endpoint,
                inbound_bind_ip,
                relay_port,
                now_ms,
                timeout_ms,
            );

            const handle = self.table.allocate(.{
                .client_fd = client_fd,
                .target_fd = target_fd,
                .inbound_family = .ipv4,
                .outbound_family = outbound_family,
                .client_port = relay_port,
                .mode = .{ .socks5 = assoc },
            }) catch return DatagramPumpError.TableFull;
            errdefer self.table.release(handle.slot, handle.gen) catch {};

            try poller.register(client_fd, .{ .read = true }, .{
                .kind = .udp_assoc,
                .role = .client,
                .gen = handle.gen,
                .slot = handle.slot,
            });
            errdefer poller.unregister(client_fd, .{ .read = true });

            try poller.register(target_fd, .{ .read = true }, .{
                .kind = .udp_assoc,
                .role = .target,
                .gen = handle.gen,
                .slot = handle.slot,
            });

            self.deadlines.arm(handle.slot, now_ms + timeout_ms);
            return .{
                .slot = handle.slot,
                .gen = handle.gen,
                .relay_port = relay_port,
            };
        }

        pub fn createL4Association(
            self: *Self,
            poller: *Poller,
            inbound_bind: Sys.SockAddr,
            target_ep: Endpoint,
            now_ms: i64,
            idle_timeout_ms: ?i64,
        ) DatagramPumpError!AssociationHandle {
            const timeout_ms = idle_timeout_ms orelse self.default_idle_timeout_ms;
            const target_peer = PeerAddr.fromEndpoint(target_ep) orelse return DatagramPumpError.UnsupportedAddressType;
            const inbound_family: Sys.AddressFamily = if (inbound_bind.getIp6() != null) .ipv6 else .ipv4;

            const client_fd = try Sys.createNonBlockingUdpSocket(inbound_family);
            errdefer Sys.closeSocket(client_fd);
            try Sys.setReuseAddress(client_fd);
            try Sys.bindSocket(client_fd, inbound_bind.asSockAddr(), inbound_bind.len);
            const bound_sa = try Sys.getLocalAddr(client_fd);
            const relay_port = bound_sa.getPort() orelse return DatagramPumpError.InvalidPort;

            const target_fd = try Sys.createNonBlockingUdpSocket(target_peer.family);
            errdefer Sys.closeSocket(target_fd);
            const out_bind = ephemeralZeroAddr(target_peer.family);
            try Sys.bindSocket(target_fd, out_bind.asSockAddr(), out_bind.len);

            const handle = self.table.allocate(.{
                .client_fd = client_fd,
                .target_fd = target_fd,
                .inbound_family = inbound_family,
                .outbound_family = target_peer.family,
                .client_port = relay_port,
                .mode = .{
                    .l4_raw = .{
                        .target = target_peer,
                        .target_sa = target_peer.toSockAddr(),
                        .last_activity_ms = now_ms,
                        .idle_timeout_ms = timeout_ms,
                    },
                },
            }) catch return DatagramPumpError.TableFull;
            errdefer self.table.release(handle.slot, handle.gen) catch {};

            try poller.register(client_fd, .{ .read = true }, .{
                .kind = .udp_assoc,
                .role = .client,
                .gen = handle.gen,
                .slot = handle.slot,
            });
            errdefer poller.unregister(client_fd, .{ .read = true });

            try poller.register(target_fd, .{ .read = true }, .{
                .kind = .udp_assoc,
                .role = .target,
                .gen = handle.gen,
                .slot = handle.slot,
            });

            self.deadlines.arm(handle.slot, now_ms + timeout_ms);
            return .{
                .slot = handle.slot,
                .gen = handle.gen,
                .relay_port = relay_port,
            };
        }

        pub fn closeAssociation(self: *Self, poller: *Poller, slot: u32, gen: u24, reason: CloseReason) void {
            const entry = self.table.get(slot, gen) orelse return;
            switch (entry.mode) {
                .socks5 => |*a| a.close(reason),
                .l4_raw => |*l| l.closed = true,
            }
            self.deadlines.cancel(slot);
            // Invariant: unregister both UDP fds from Poller BEFORE closing sockets.
            poller.unregister(entry.client_fd, .{ .read = true });
            poller.unregister(entry.target_fd, .{ .read = true });
            Sys.closeSocket(entry.client_fd);
            Sys.closeSocket(entry.target_fd);
            self.table.release(slot, gen) catch {};
        }

        pub fn onTcpClose(self: *Self, poller: *Poller, slot: u32, gen: u24, reason: CloseReason) void {
            self.closeAssociation(poller, slot, gen, reason);
        }

        pub fn expireTimeouts(self: *Self, poller: *Poller, now_ms: i64) usize {
            var expired: usize = 0;
            while (self.deadlines.popExpired(now_ms)) |slot_idx| {
                const slot_ptr = self.table.getSlotUnchecked(slot_idx);
                if (!slot_ptr.active) continue;
                self.closeAssociation(poller, slot_idx, slot_ptr.gen, .idle_timeout);
                expired += 1;
            }
            return expired;
        }

        pub fn handleEvent(
            self: *Self,
            ev: ReadyEvent,
            poller: *Poller,
            pool: *BufferPool,
            router: *const Router,
            now_ms: i64,
        ) void {
            if (ev.token.kind != .udp_assoc) return;
            const entry = self.table.get(ev.token.slot, ev.token.gen) orelse return;

            // Invariant: check timeout BEFORE processing so expired associations cannot revive.
            if (entry.checkTimeout(now_ms)) {
                self.closeAssociation(poller, ev.token.slot, ev.token.gen, .idle_timeout);
                return;
            }

            if (!ev.readable) return;

            switch (ev.token.role) {
                .client => self.pumpClientToTarget(entry, ev.token.slot, pool, router, now_ms),
                .target => self.pumpTargetToClient(entry, ev.token.slot, pool, now_ms),
                .none => {},
            }
        }

        fn pumpClientToTarget(
            self: *Self,
            entry: *UdpSlot,
            slot: u32,
            pool: *BufferPool,
            router: *const Router,
            now_ms: i64,
        ) void {
            var count: usize = 0;
            while (count < MAX_DATAGRAMS_PER_EVENT) : (count += 1) {
                const handle = pool.acquire() orelse {
                    // Drain-and-drop one datagram so level-triggered poller does not busy-spin.
                    var discard: [1]u8 = undefined;
                    const r = Sys.recvFrom(entry.client_fd, &discard) catch break;
                    if (r == .WouldBlock) break;
                    continue;
                };
                defer pool.release(handle) catch {};

                const buf = pool.slice(handle);
                const recv_res = Sys.recvFrom(entry.client_fd, buf) catch break;
                switch (recv_res) {
                    .WouldBlock => break,
                    .Truncated => continue,
                    .Ok => |info| {
                        const datagram = buf[0..info.len];
                        switch (entry.mode) {
                            .socks5 => |*assoc| {
                                const src_ip = info.addr.getIp4() orelse continue;
                                const src_port = info.addr.getPort() orelse continue;
                                const res = assoc.processClientDatagram(src_ip, src_port, datagram, now_ms);
                                switch (res) {
                                    .ok => |pkt| {
                                        self.deadlines.arm(slot, assoc.last_activity_ms + assoc.idle_timeout_ms);
                                        if (router.route(pkt.endpoint) == .block) continue;
                                        const target_peer = PeerAddr.fromEndpoint(pkt.endpoint) orelse continue;
                                        if (target_peer.family != entry.outbound_family) continue;
                                        entry.peers.touch(target_peer, now_ms);
                                        const target_sa = target_peer.toSockAddr();
                                        _ = Sys.sendTo(entry.target_fd, pkt.payload, target_sa.asSockAddr(), target_sa.len) catch {};
                                    },
                                    .dropped_closed => return,
                                    .dropped_source_mismatch, .dropped_fragment, .dropped_malformed => continue,
                                }
                            },
                            .l4_raw => |*l4| {
                                const client_peer = PeerAddr.fromSockAddr(info.addr) orelse continue;
                                if (client_peer.family != entry.inbound_family) continue;
                                l4.last_activity_ms = now_ms;
                                self.deadlines.arm(slot, l4.last_activity_ms + l4.idle_timeout_ms);
                                entry.peers.touch(client_peer, now_ms);
                                _ = Sys.sendTo(entry.target_fd, datagram, l4.target_sa.asSockAddr(), l4.target_sa.len) catch {};
                            },
                        }
                    },
                }
            }
        }

        fn pumpTargetToClient(
            self: *Self,
            entry: *UdpSlot,
            slot: u32,
            pool: *BufferPool,
            now_ms: i64,
        ) void {
            var count: usize = 0;
            while (count < MAX_DATAGRAMS_PER_EVENT) : (count += 1) {
                const recv_handle = pool.acquire() orelse {
                    var discard: [1]u8 = undefined;
                    const r = Sys.recvFrom(entry.target_fd, &discard) catch break;
                    if (r == .WouldBlock) break;
                    continue;
                };
                defer pool.release(recv_handle) catch {};

                const recv_buf = pool.slice(recv_handle);
                const recv_res = Sys.recvFrom(entry.target_fd, recv_buf) catch break;
                switch (recv_res) {
                    .WouldBlock => break,
                    .Truncated => continue,
                    .Ok => |info| {
                        const payload = recv_buf[0..info.len];
                        switch (entry.mode) {
                            .socks5 => |*assoc| {
                                const client_ep = assoc.getClientEndpoint() orelse continue;
                                const src_peer = PeerAddr.fromSockAddr(info.addr) orelse continue;
                                entry.peers.touch(src_peer, now_ms);

                                const send_handle = pool.acquire() orelse continue;
                                defer pool.release(send_handle) catch {};

                                const send_buf = pool.slice(send_handle);
                                const encoded_len = socks5_udp.encode(src_peer.toEndpoint(), payload, 0, send_buf) catch continue;
                                const client_sa = Sys.SockAddr.fromIp4(client_ep.ip, client_ep.port);
                                const wres = Sys.sendTo(entry.client_fd, send_buf[0..encoded_len], client_sa.asSockAddr(), client_sa.len) catch continue;
                                if (wres == .Ok) {
                                    assoc.onTargetReplyDelivered(now_ms);
                                    if (!assoc.isClosed()) {
                                        self.deadlines.arm(slot, assoc.last_activity_ms + assoc.idle_timeout_ms);
                                    }
                                }
                            },
                            .l4_raw => |*l4| {
                                const client_peer = entry.peers.mostRecent() orelse continue;
                                const client_sa = client_peer.toSockAddr();
                                const wres = Sys.sendTo(entry.client_fd, payload, client_sa.asSockAddr(), client_sa.len) catch continue;
                                if (wres == .Ok) {
                                    l4.onReplyDelivered(now_ms);
                                    if (!l4.closed) {
                                        self.deadlines.arm(slot, l4.last_activity_ms + l4.idle_timeout_ms);
                                    }
                                }
                            },
                        }
                    },
                }
            }
        }

        fn ephemeralZeroAddr(family: Sys.AddressFamily) Sys.SockAddr {
            return switch (family) {
                .ipv4 => Sys.SockAddr.fromIp4(.{ 0, 0, 0, 0 }, 0),
                .ipv6 => Sys.SockAddr.fromIp6(@splat(0), 0, 0),
                .unix => unreachable,
            };
        }
    };
}

pub const DatagramPump = DatagramPumpType(sys);

test "PeerLru: 64-entry capacity, MRU promotion, and LRU eviction" {
    var lru: PeerLru = .{};
    for (0..MAX_PEER_ENTRIES) |i| {
        const ep = Endpoint{ .addr = .{ .ipv4 = .{ 10, 0, 0, @intCast(i) } }, .port = @intCast(1000 + i) };
        lru.touch(PeerAddr.fromEndpoint(ep).?, @intCast(i));
    }
    try std.testing.expectEqual(@as(usize, MAX_PEER_ENTRIES), lru.len);

    // Promote oldest entry (0) to MRU before inserting a 65th entry (evicts entry 1).
    const p0 = PeerAddr.fromEndpoint(.{ .addr = .{ .ipv4 = .{ 10, 0, 0, 0 } }, .port = 1000 }).?;
    const p1 = PeerAddr.fromEndpoint(.{ .addr = .{ .ipv4 = .{ 10, 0, 0, 1 } }, .port = 1001 }).?;
    const p64 = PeerAddr.fromEndpoint(.{ .addr = .{ .ipv4 = .{ 10, 0, 1, 0 } }, .port = 2000 }).?;

    lru.touch(p0, 100);
    try std.testing.expect(lru.mostRecent().?.eql(p0));

    lru.touch(p64, 101);
    try std.testing.expectEqual(@as(usize, MAX_PEER_ENTRIES), lru.len);
    try std.testing.expect(lru.mostRecent().?.eql(p64));
    try std.testing.expect(lru.contains(p0));
    try std.testing.expect(!lru.contains(p1));
}

test "DatagramPump: allocation failure safety on init" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(allocator: std.mem.Allocator) !void {
            var poller = try poller_mod.Poller.init();
            defer poller.deinit();

            var pump = try DatagramPump.init(allocator, 8, DEFAULT_IDLE_TIMEOUT_MS);
            defer pump.deinit(allocator, &poller);
        }
    }.run, .{});
}

test "DatagramPump: bounded capacity, stale token ignored, and deadline expiry" {
    const allocator = std.testing.allocator;
    var poller = try poller_mod.Poller.init();
    defer poller.deinit();

    var pool = try BufferPool.init(allocator, 4);
    defer pool.deinit(allocator);

    const router = Router.initStatic(&.{}, .direct);

    var pump = try DatagramPump.init(allocator, 1, 1000);
    defer pump.deinit(allocator, &poller);

    const req = Endpoint{ .addr = .{ .ipv4 = .{ 0, 0, 0, 0 } }, .port = 0 };
    const h = try pump.createSocks5Association(&poller, .{ 127, 0, 0, 1 }, req, .{ 127, 0, 0, 1 }, .ipv4, 100, null);
    try std.testing.expectEqual(@as(u32, 1), pump.activeCount());
    try std.testing.expectEqual(@as(?i64, 1100), pump.nextDeadlineMs());

    try std.testing.expectError(
        DatagramPumpError.TableFull,
        pump.createSocks5Association(&poller, .{ 127, 0, 0, 1 }, req, .{ 127, 0, 0, 1 }, .ipv4, 100, null),
    );

    // Stale generation token is ignored without panicking or mutating state.
    pump.handleEvent(.{
        .fd = null,
        .token = .{ .kind = .udp_assoc, .role = .client, .gen = h.gen +% 1, .slot = h.slot },
        .readable = true,
    }, &poller, &pool, &router, 200);
    try std.testing.expectEqual(@as(u32, 1), pump.activeCount());

    // 1 ms before deadline: still active.
    try std.testing.expectEqual(@as(usize, 0), pump.expireTimeouts(&poller, 1099));
    try std.testing.expectEqual(@as(u32, 1), pump.activeCount());

    // Exactly at deadline: expired and closed.
    try std.testing.expectEqual(@as(usize, 1), pump.expireTimeouts(&poller, 1100));
    try std.testing.expectEqual(@as(u32, 0), pump.activeCount());
    try std.testing.expectEqual(@as(?i64, null), pump.nextDeadlineMs());
}

test "DatagramPump: MSG_TRUNC drops datagram without renewing deadline or leaking buffer" {
    const allocator = std.testing.allocator;
    var poller = try poller_mod.Poller.init();
    defer poller.deinit();

    var pool = try BufferPool.init(allocator, 2);
    defer pool.deinit(allocator);

    const router = Router.initStatic(&.{}, .direct);
    var pump = try DatagramPump.init(allocator, 4, 1000);
    defer pump.deinit(allocator, &poller);

    const req = Endpoint{ .addr = .{ .ipv4 = .{ 0, 0, 0, 0 } }, .port = 0 };
    const h = try pump.createSocks5Association(&poller, .{ 127, 0, 0, 1 }, req, .{ 127, 0, 0, 1 }, .ipv4, 100, null);

    // Send a datagram larger than BUFFER_SIZE (16 KiB) to trigger MSG_TRUNC on recvFrom.
    const sender = try sys.createNonBlockingUdpSocket(.ipv4);
    defer sys.closeSocket(sender);

    var oversized: [buffer_pool.BUFFER_SIZE + 64]u8 = @splat(0x41);
    const dest = sys.SockAddr.fromIp4(.{ 127, 0, 0, 1 }, h.relay_port);
    _ = sys.sendTo(sender, &oversized, dest.asSockAddr(), dest.len) catch |err| switch (err) {
        // Some platforms may reject >9KB UDP on loopback with MessageTooLong/Unexpected; skip if so.
        else => return,
    };

    var events: [8]ReadyEvent = undefined;
    const n = try poller.poll(&events, 100);
    for (events[0..n]) |ev| {
        pump.handleEvent(ev, &poller, &pool, &router, 500);
    }

    // Pool buffers must all be returned and deadline must remain at 1100 (100 + 1000).
    try std.testing.expectEqual(@as(u16, 2), pool.available());
    try std.testing.expectEqual(@as(?i64, 1100), pump.nextDeadlineMs());
    try std.testing.expect(!pump.getSlot(h.slot, h.gen).?.mode.socks5.is_bound);
}
