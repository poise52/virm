const std = @import("std");
const capability = @import("capability.zig");

pub const FlowMode = capability.Flow;
pub const MAX_NAME_LEN: usize = 64;

pub const AtomicU64 = if (@bitSizeOf(usize) >= 64)
    std.atomic.Value(u64)
else
    struct {
        raw: u64 = 0,
        lock: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),

        pub fn init(v: u64) @This() {
            return .{ .raw = v };
        }

        pub fn load(self: *const @This(), _: std.builtin.AtomicOrder) u64 {
            const mut = @constCast(self);
            mut.acquireLock();
            defer mut.releaseLock();
            return mut.raw;
        }

        pub fn fetchAdd(self: *@This(), operand: u64, _: std.builtin.AtomicOrder) u64 {
            self.acquireLock();
            defer self.releaseLock();
            const prev = self.raw;
            self.raw +%= operand;
            return prev;
        }

        fn acquireLock(self: *@This()) void {
            while (self.lock.cmpxchgWeak(0, 1, .acquire, .monotonic) != null) {
                std.atomic.spinLoopHint();
            }
        }

        fn releaseLock(self: *@This()) void {
            self.lock.store(0, .release);
        }
    };

pub const UserStatus = enum(u8) {
    active = 0,
    disabled = 1,
    removed = 2,
};

pub const UserCredentials = struct {
    uuid: [16]u8,
    flow: FlowMode,
};

pub const EvictUser = struct {
    user_id: u128,
    target_epoch: u64,
};

pub const UserStats = struct {
    user_id: u128,
    name: [MAX_NAME_LEN]u8,
    name_len: u8,
    status: UserStatus,
    revocation_epoch: u64,
    active_conns: usize,
    bytes_up: u64,
    bytes_down: u64,

    pub fn nameSlice(self: *const UserStats) []const u8 {
        return self.name[0..self.name_len];
    }
};

pub const RegistryError = error{
    NameTooLong,
    DuplicateUserId,
    DuplicateUuid,
    UserNotFound,
    OutOfMemory,
};

pub const UserRecord = struct {
    user_id: u128,
    name: [MAX_NAME_LEN]u8,
    name_len: u8,
    status: std.atomic.Value(UserStatus),
    revocation_epoch: AtomicU64,
    ref_count: std.atomic.Value(usize),
    active_conns: std.atomic.Value(usize),
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
    credentials: std.atomic.Value(*const UserCredentials),
    next_deferred: ?*UserRecord = null,

    pub fn nameSlice(self: *const UserRecord) []const u8 {
        return self.name[0..self.name_len];
    }

    pub fn loadCredentials(self: *const UserRecord) *const UserCredentials {
        return self.credentials.load(.acquire);
    }

    pub fn epoch(self: *const UserRecord) u64 {
        return self.revocation_epoch.load(.acquire);
    }

    pub fn isEpochValid(self: *const UserRecord, pinned_epoch: u64) bool {
        return self.status.load(.acquire) == .active and
            self.revocation_epoch.load(.acquire) == pinned_epoch;
    }
};

/// Thread-safe user registry with RwLock-protected lookup-and-pin and deferred record reclamation.
pub const UserRegistry = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    rwlock: std.Io.RwLock = .init,
    by_id: std.AutoHashMapUnmanaged(u128, *UserRecord) = .empty,
    by_uuid: std.AutoHashMapUnmanaged([16]u8, *UserRecord) = .empty,
    deferred_head: ?*UserRecord = null,
    retired_creds: std.ArrayListUnmanaged(*const UserCredentials) = .empty,

    pub fn init(allocator: std.mem.Allocator) UserRegistry {
        return initWithIo(allocator, std.Io.Threaded.global_single_threaded.io());
    }

    pub fn initWithIo(allocator: std.mem.Allocator, io: std.Io) UserRegistry {
        return .{ .allocator = allocator, .io = io };
    }

    pub fn deinit(self: *UserRegistry) void {
        var it = self.by_id.valueIterator();
        while (it.next()) |rec_ptr| {
            self.freeRecord(rec_ptr.*);
        }

        var cur = self.deferred_head;
        while (cur) |rec| {
            const next = rec.next_deferred;
            self.freeRecord(rec);
            cur = next;
        }
        self.deferred_head = null;

        for (self.retired_creds.items) |creds| {
            self.allocator.destroy(creds);
        }
        self.retired_creds.deinit(self.allocator);
        self.by_id.deinit(self.allocator);
        self.by_uuid.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn addUser(
        self: *UserRegistry,
        user_id: u128,
        name: []const u8,
        uuid: [16]u8,
        flow: FlowMode,
    ) RegistryError!void {
        if (name.len > MAX_NAME_LEN) return error.NameTooLong;

        self.rwlock.lockUncancelable(self.io);
        defer self.rwlock.unlock(self.io);

        if (self.by_id.contains(user_id)) return error.DuplicateUserId;
        if (self.by_uuid.contains(uuid)) return error.DuplicateUuid;

        try self.by_id.ensureUnusedCapacity(self.allocator, 1);
        try self.by_uuid.ensureUnusedCapacity(self.allocator, 1);

        const creds = try self.allocator.create(UserCredentials);
        errdefer self.allocator.destroy(creds);
        creds.* = .{
            .uuid = uuid,
            .flow = flow,
        };

        const rec = try self.allocator.create(UserRecord);
        errdefer self.allocator.destroy(rec);

        var name_buf: [MAX_NAME_LEN]u8 = @splat(0);
        if (name.len > 0) @memcpy(name_buf[0..name.len], name);

        rec.* = .{
            .user_id = user_id,
            .name = name_buf,
            .name_len = @intCast(name.len),
            .status = std.atomic.Value(UserStatus).init(.active),
            .revocation_epoch = AtomicU64.init(1),
            .ref_count = std.atomic.Value(usize).init(0),
            .active_conns = std.atomic.Value(usize).init(0),
            .bytes_up = AtomicU64.init(0),
            .bytes_down = AtomicU64.init(0),
            .credentials = std.atomic.Value(*const UserCredentials).init(creds),
            .next_deferred = null,
        };

        self.by_id.putAssumeCapacity(user_id, rec);
        self.by_uuid.putAssumeCapacity(uuid, rec);
    }

    pub fn removeUser(self: *UserRegistry, user_id: u128) RegistryError!EvictUser {
        self.rwlock.lockUncancelable(self.io);
        defer self.rwlock.unlock(self.io);

        const kv = self.by_id.fetchRemove(user_id) orelse return error.UserNotFound;
        const rec = kv.value;
        const creds = rec.credentials.load(.acquire);
        _ = self.by_uuid.remove(creds.uuid);

        rec.status.store(.removed, .release);
        const old_epoch = rec.revocation_epoch.fetchAdd(1, .acq_rel);

        if (rec.ref_count.load(.acquire) == 0) {
            self.freeRecord(rec);
        } else {
            rec.next_deferred = self.deferred_head;
            self.deferred_head = rec;
        }

        return .{
            .user_id = user_id,
            .target_epoch = old_epoch,
        };
    }

    pub fn disableUser(self: *UserRegistry, user_id: u128) RegistryError!EvictUser {
        self.rwlock.lockUncancelable(self.io);
        defer self.rwlock.unlock(self.io);

        const rec = self.by_id.get(user_id) orelse return error.UserNotFound;
        rec.status.store(.disabled, .release);
        const old_epoch = rec.revocation_epoch.fetchAdd(1, .acq_rel);
        return .{
            .user_id = user_id,
            .target_epoch = old_epoch,
        };
    }

    pub fn enableUser(self: *UserRegistry, user_id: u128) RegistryError!void {
        self.rwlock.lockUncancelable(self.io);
        defer self.rwlock.unlock(self.io);

        const rec = self.by_id.get(user_id) orelse return error.UserNotFound;
        rec.status.store(.active, .release);
    }

    pub fn updateUser(
        self: *UserRegistry,
        user_id: u128,
        uuid: [16]u8,
        flow: FlowMode,
        evict_existing: bool,
    ) RegistryError!?EvictUser {
        self.rwlock.lockUncancelable(self.io);
        defer self.rwlock.unlock(self.io);

        const rec = self.by_id.get(user_id) orelse return error.UserNotFound;
        const old_creds = rec.credentials.load(.acquire);
        const uuid_changed = !std.mem.eql(u8, &old_creds.uuid, &uuid);

        if (uuid_changed) {
            if (self.by_uuid.contains(uuid)) return error.DuplicateUuid;
            try self.by_uuid.ensureUnusedCapacity(self.allocator, 1);
        }

        const new_creds = try self.allocator.create(UserCredentials);
        errdefer self.allocator.destroy(new_creds);
        new_creds.* = .{
            .uuid = uuid,
            .flow = flow,
        };

        const pinned = rec.ref_count.load(.acquire) > 0;
        if (pinned) {
            try self.retired_creds.append(self.allocator, old_creds);
        }

        if (uuid_changed) {
            _ = self.by_uuid.remove(old_creds.uuid);
            self.by_uuid.putAssumeCapacity(uuid, rec);
        }

        rec.credentials.store(new_creds, .release);
        if (!pinned) {
            self.allocator.destroy(old_creds);
        }

        if (evict_existing) {
            const old_epoch = rec.revocation_epoch.fetchAdd(1, .acq_rel);
            return .{
                .user_id = user_id,
                .target_epoch = old_epoch,
            };
        }
        return null;
    }

    /// Looks up an active user by ID and pins its `ref_count` under shared lock.
    pub fn acquireUser(self: *UserRegistry, user_id: u128) ?*UserRecord {
        self.rwlock.lockSharedUncancelable(self.io);
        defer self.rwlock.unlockShared(self.io);

        const rec = self.by_id.get(user_id) orelse return null;
        if (rec.status.load(.acquire) != .active) return null;
        _ = rec.ref_count.fetchAdd(1, .acq_rel);
        return rec;
    }

    /// Looks up an active user by UUID and pins its `ref_count` under shared lock.
    pub fn acquireByUuid(self: *UserRegistry, uuid: [16]u8) ?*UserRecord {
        self.rwlock.lockSharedUncancelable(self.io);
        defer self.rwlock.unlockShared(self.io);

        const rec = self.by_uuid.get(uuid) orelse return null;
        if (rec.status.load(.acquire) != .active) return null;
        _ = rec.ref_count.fetchAdd(1, .acq_rel);
        return rec;
    }

    /// Releases a pin obtained from `acquireUser` or `acquireByUuid`, reclaiming
    /// deferred-free records once `ref_count` reaches zero.
    pub fn releaseUser(self: *UserRegistry, rec: *UserRecord) void {
        const prev = rec.ref_count.fetchSub(1, .acq_rel);
        std.debug.assert(prev > 0);
        if (prev == 1 and rec.status.load(.acquire) == .removed) {
            self.reclaimDeferred();
        }
    }

    pub fn getStats(self: *UserRegistry, user_id: u128) ?UserStats {
        self.rwlock.lockSharedUncancelable(self.io);
        defer self.rwlock.unlockShared(self.io);

        const rec = self.by_id.get(user_id) orelse return null;
        return snapshotRecordStats(rec);
    }

    pub fn collectStats(self: *UserRegistry, out: []UserStats) struct { count: usize, total: usize } {
        self.rwlock.lockSharedUncancelable(self.io);
        defer self.rwlock.unlockShared(self.io);

        var count: usize = 0;
        var it = self.by_id.valueIterator();
        while (it.next()) |rec_ptr| {
            if (count < out.len) {
                out[count] = snapshotRecordStats(rec_ptr.*);
                count += 1;
            }
        }
        return .{ .count = count, .total = self.by_id.count() };
    }

    pub fn userCount(self: *UserRegistry) usize {
        self.rwlock.lockSharedUncancelable(self.io);
        defer self.rwlock.unlockShared(self.io);
        return self.by_id.count();
    }

    pub fn deferredCount(self: *UserRegistry) usize {
        self.rwlock.lockSharedUncancelable(self.io);
        defer self.rwlock.unlockShared(self.io);
        var n: usize = 0;
        var cur = self.deferred_head;
        while (cur) |rec| : (cur = rec.next_deferred) {
            n += 1;
        }
        return n;
    }

    fn reclaimDeferred(self: *UserRegistry) void {
        self.rwlock.lockUncancelable(self.io);
        defer self.rwlock.unlock(self.io);

        var prev: ?*UserRecord = null;
        var cur = self.deferred_head;
        while (cur) |rec| {
            const next = rec.next_deferred;
            if (rec.ref_count.load(.acquire) == 0) {
                if (prev) |p| {
                    p.next_deferred = next;
                } else {
                    self.deferred_head = next;
                }
                self.freeRecord(rec);
            } else {
                prev = rec;
            }
            cur = next;
        }
    }

    fn freeRecord(self: *UserRegistry, rec: *UserRecord) void {
        const creds = rec.credentials.load(.acquire);
        self.allocator.destroy(creds);
        self.allocator.destroy(rec);
    }

    fn snapshotRecordStats(rec: *const UserRecord) UserStats {
        return .{
            .user_id = rec.user_id,
            .name = rec.name,
            .name_len = rec.name_len,
            .status = rec.status.load(.acquire),
            .revocation_epoch = rec.revocation_epoch.load(.acquire),
            .active_conns = rec.active_conns.load(.acquire),
            .bytes_up = rec.bytes_up.load(.acquire),
            .bytes_down = rec.bytes_down.load(.acquire),
        };
    }
};

test "UserRegistry add, acquire, disable, enable, update, remove lifecycle" {
    const alloc = std.testing.allocator;
    var reg = UserRegistry.init(alloc);
    defer reg.deinit();

    const uuid1: [16]u8 = @splat(1);
    const uuid2: [16]u8 = @splat(2);

    try reg.addUser(100, "alice", uuid1, .none);
    try std.testing.expectEqual(@as(usize, 1), reg.userCount());

    const rec = reg.acquireByUuid(uuid1).?;
    const epoch1 = rec.epoch();
    try std.testing.expectEqual(@as(u64, 1), epoch1);
    try std.testing.expectEqualStrings("alice", rec.nameSlice());
    try std.testing.expect(rec.isEpochValid(epoch1));

    // Disable increments epoch and returns old_epoch for eviction.
    const ev1 = try reg.disableUser(100);
    try std.testing.expectEqual(@as(u128, 100), ev1.user_id);
    try std.testing.expectEqual(@as(u64, 1), ev1.target_epoch);
    try std.testing.expect(!rec.isEpochValid(epoch1));
    try std.testing.expect(reg.acquireUser(100) == null);

    // Enable restores active while keeping revocation_epoch at 2.
    try reg.enableUser(100);
    const rec2 = reg.acquireUser(100).?;
    try std.testing.expectEqual(@as(u64, 2), rec2.epoch());
    reg.releaseUser(rec2);

    // Update without eviction preserves epoch.
    const ev_none = try reg.updateUser(100, uuid2, .vision, false);
    try std.testing.expect(ev_none == null);
    try std.testing.expectEqual(@as(u64, 2), rec.epoch());
    try std.testing.expectEqual(FlowMode.vision, rec.loadCredentials().flow);
    try std.testing.expect(reg.acquireByUuid(uuid1) == null);

    // Update with eviction increments epoch.
    const ev2 = (try reg.updateUser(100, uuid2, .none, true)).?;
    try std.testing.expectEqual(@as(u64, 2), ev2.target_epoch);
    try std.testing.expectEqual(@as(u64, 3), rec.epoch());

    // Remove while pinned defers free until releaseUser.
    const ev3 = try reg.removeUser(100);
    try std.testing.expectEqual(@as(u64, 3), ev3.target_epoch);
    try std.testing.expectEqual(@as(usize, 0), reg.userCount());
    try std.testing.expectEqual(@as(usize, 1), reg.deferredCount());

    reg.releaseUser(rec);
    try std.testing.expectEqual(@as(usize, 0), reg.deferredCount());
}

test "UserRegistry OOM safety via checkAllAllocationFailures" {
    const TestCtx = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var reg = UserRegistry.init(allocator);
            defer reg.deinit();

            const uuid1: [16]u8 = @splat(0xAA);
            const uuid2: [16]u8 = @splat(0xBB);
            try reg.addUser(1, "user1", uuid1, .none);
            const rec = reg.acquireUser(1).?;
            defer reg.releaseUser(rec);
            _ = try reg.updateUser(1, uuid2, .vision, false);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, TestCtx.run, .{});
}

test "UserRegistry concurrent acquire/release and remove" {
    const alloc = std.testing.allocator;
    var reg = UserRegistry.init(alloc);
    defer reg.deinit();

    const uuid: [16]u8 = @splat(0x42);
    try reg.addUser(7, "concurrent", uuid, .none);

    const WorkerCtx = struct {
        reg: *UserRegistry,
        uuid: [16]u8,
        fn run(ctx: *@This()) void {
            var i: usize = 0;
            while (i < 200) : (i += 1) {
                if (ctx.reg.acquireByUuid(ctx.uuid)) |rec| {
                    _ = rec.bytes_up.fetchAdd(64, .monotonic);
                    ctx.reg.releaseUser(rec);
                }
            }
        }
    };

    var ctx = WorkerCtx{ .reg = &reg, .uuid = uuid };
    const t1 = try std.Thread.spawn(.{}, WorkerCtx.run, .{&ctx});
    const t2 = try std.Thread.spawn(.{}, WorkerCtx.run, .{&ctx});

    for (0..20) |_| std.Thread.yield() catch {};
    _ = try reg.removeUser(7);

    t1.join();
    t2.join();
    try std.testing.expectEqual(@as(usize, 0), reg.deferredCount());
}

test "UserRegistry error paths and stats snapshot" {
    const alloc = std.testing.allocator;
    var reg = UserRegistry.init(alloc);
    defer reg.deinit();

    const uuid1: [16]u8 = @splat(0x11);
    const uuid2: [16]u8 = @splat(0x22);
    const long_name: [MAX_NAME_LEN + 1]u8 = @splat('a');

    try std.testing.expectError(error.NameTooLong, reg.addUser(1, &long_name, uuid1, .none));
    try reg.addUser(1, "bob", uuid1, .none);
    try std.testing.expectError(error.DuplicateUserId, reg.addUser(1, "bob2", uuid2, .none));
    try std.testing.expectError(error.DuplicateUuid, reg.addUser(2, "bob2", uuid1, .none));
    try std.testing.expectError(error.UserNotFound, reg.removeUser(999));
    try std.testing.expectError(error.UserNotFound, reg.disableUser(999));
    try std.testing.expectError(error.UserNotFound, reg.enableUser(999));
    try std.testing.expectError(error.UserNotFound, reg.updateUser(999, uuid2, .none, false));

    const rec = reg.acquireUser(1).?;
    _ = rec.active_conns.fetchAdd(3, .monotonic);
    _ = rec.bytes_up.fetchAdd(1024, .monotonic);
    _ = rec.bytes_down.fetchAdd(2048, .monotonic);
    reg.releaseUser(rec);

    const st = reg.getStats(1).?;
    try std.testing.expectEqualStrings("bob", st.nameSlice());
    try std.testing.expectEqual(@as(usize, 3), st.active_conns);
    try std.testing.expectEqual(@as(u64, 1024), st.bytes_up);
    try std.testing.expectEqual(@as(u64, 2048), st.bytes_down);

    var buf: [4]UserStats = undefined;
    const res = reg.collectStats(&buf);
    try std.testing.expectEqual(@as(usize, 1), res.count);
    try std.testing.expectEqual(@as(usize, 1), res.total);
}
