const std = @import("std");

pub const BUFFER_BLOCK_SIZE: usize = 16 * 1024;

pub const MemoryProfile = enum {
    openwrt_tiny,
    server,
};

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

/// Reference-counted configuration snapshot for lock-free atomic generation swaps.
pub const ConfigSnapshot = struct {
    generation: u64,
    profile: MemoryProfile,
    budgets: RuntimeBudgets,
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
            alloc.destroy(self);
        }
    }

    pub fn refCount(self: *const ConfigSnapshot) u32 {
        return self.refcount.load(.acquire);
    }
};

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
