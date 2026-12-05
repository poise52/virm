const std = @import("std");
const sys = @import("../platform/sys.zig");
const address = @import("../core/address.zig");
const routing = @import("../routing/router.zig");
const poller_mod = @import("../runtime/poller.zig");
const buffer_pool = @import("../runtime/buffer_pool.zig");
const datagram_pump = @import("../runtime/datagram_pump.zig");
const worker_mod = @import("../runtime/worker.zig");

pub const WorkerConfig = worker_mod.WorkerConfig;
pub const Poller = poller_mod.Poller;
pub const BufferPool = buffer_pool.BufferPool;
pub const DatagramPump = datagram_pump.DatagramPump;
pub const AssociationHandle = datagram_pump.AssociationHandle;
pub const Router = routing.Router;

/// Thin L4 UDP relay adapter backed by `DatagramPump`.
pub const L4UdpServer = struct {
    allocator: std.mem.Allocator,
    poller: Poller,
    pool: BufferPool,
    router: Router,
    pump: DatagramPump,
    inbound_bind: sys.SockAddr,
    target: address.Endpoint,
    assoc: AssociationHandle,
    idle_timeout_ms: i64,

    pub fn init(
        allocator: std.mem.Allocator,
        inbound_bind: sys.SockAddr,
        target: address.Endpoint,
        cfg: WorkerConfig,
    ) !L4UdpServer {
        return initWithTimeout(allocator, inbound_bind, target, cfg, datagram_pump.DEFAULT_IDLE_TIMEOUT_MS);
    }

    pub fn initWithTimeout(
        allocator: std.mem.Allocator,
        inbound_bind: sys.SockAddr,
        target: address.Endpoint,
        cfg: WorkerConfig,
        idle_timeout_ms: i64,
    ) !L4UdpServer {
        switch (target.addr) {
            .ipv4, .ipv6 => {},
            .domain => return error.UnsupportedAddressType,
        }

        var poller = try Poller.init();
        errdefer poller.deinit();

        var pool = try BufferPool.initFromBudgets(allocator, cfg.budgets);
        errdefer pool.deinit(allocator);

        var pump = try DatagramPump.initFromBudgets(allocator, cfg.budgets, idle_timeout_ms);
        errdefer pump.deinit(allocator, &poller);

        const now_ms = sys.monotonicMs();
        const assoc = try pump.createL4Association(&poller, inbound_bind, target, now_ms, idle_timeout_ms);

        return .{
            .allocator = allocator,
            .poller = poller,
            .pool = pool,
            .router = Router.initStatic(&.{}, .direct),
            .pump = pump,
            .inbound_bind = inbound_bind,
            .target = target,
            .assoc = assoc,
            .idle_timeout_ms = idle_timeout_ms,
        };
    }

    pub fn deinit(self: *L4UdpServer) void {
        self.pump.deinit(self.allocator, &self.poller);
        self.pool.deinit(self.allocator);
        self.poller.deinit();
        self.* = undefined;
    }

    pub fn relayPort(self: *const L4UdpServer) u16 {
        return self.assoc.relay_port;
    }

    pub fn activeAssociations(self: *const L4UdpServer) u32 {
        return self.pump.activeCount();
    }

    pub fn step(self: *L4UdpServer, max_wait_ms: ?i64) !usize {
        const now_ms = sys.monotonicMs();
        var eff_timeout = max_wait_ms;
        if (self.pump.nextDeadlineMs()) |dl| {
            const rem = @max(@as(i64, 0), dl - now_ms);
            eff_timeout = if (eff_timeout) |m| @min(m, rem) else rem;
        }

        var events: [64]poller_mod.ReadyEvent = undefined;
        const n = try self.poller.poll(&events, eff_timeout);
        const post_ms = sys.monotonicMs();

        for (events[0..n]) |ev| {
            self.pump.handleEvent(ev, &self.poller, &self.pool, &self.router, post_ms);
        }

        if (self.pump.expireTimeouts(&self.poller, post_ms) > 0 and self.pump.activeCount() == 0) {
            // Re-arm the static L4 UDP listener after idle NAT state eviction.
            self.assoc = try self.pump.createL4Association(&self.poller, self.inbound_bind, self.target, post_ms, self.idle_timeout_ms);
        }

        return n;
    }
};
