const std = @import("std");

pub const SessionTableError = error{
    OutOfMemory,
    InvalidCapacity,
    TableFull,
    InvalidSlot,
    DoubleRelease,
    StaleGeneration,
};

pub fn SessionTable(comptime T: type) type {
    return struct {
        const Self = @This();

        pub const Handle = struct {
            slot: u32,
            gen: u24,
        };

        pub const Slot = struct {
            value: T,
            gen: u24,
            active: bool,
            active_pos: u32,
        };

        slots: []Slot,
        free_stack: []u32,
        active_slots: []u32,
        free_count: u32,
        active_count: u32,

        pub fn init(allocator: std.mem.Allocator, capacity_u32: u32) SessionTableError!Self {
            if (capacity_u32 == 0) return SessionTableError.InvalidCapacity;
            const cap: usize = capacity_u32;

            const slots = allocator.alloc(Slot, cap) catch return SessionTableError.OutOfMemory;
            errdefer allocator.free(slots);

            const free_stack = allocator.alloc(u32, cap) catch return SessionTableError.OutOfMemory;
            errdefer allocator.free(free_stack);

            const active_slots = allocator.alloc(u32, cap) catch return SessionTableError.OutOfMemory;
            errdefer allocator.free(active_slots);

            for (0..cap) |i| {
                slots[i] = .{
                    .value = undefined,
                    .gen = 1,
                    .active = false,
                    .active_pos = 0,
                };
                free_stack[i] = @intCast(cap - 1 - i);
            }

            return .{
                .slots = slots,
                .free_stack = free_stack,
                .active_slots = active_slots,
                .free_count = capacity_u32,
                .active_count = 0,
            };
        }

        pub fn deinit(self: *Self, allocator: std.mem.Allocator) void {
            std.debug.assert(self.active_count == 0);
            allocator.free(self.active_slots);
            allocator.free(self.free_stack);
            allocator.free(self.slots);
            self.* = undefined;
        }

        pub fn allocate(self: *Self, initial: T) SessionTableError!Handle {
            if (self.free_count == 0) return SessionTableError.TableFull;
            self.free_count -= 1;
            const slot_idx = self.free_stack[self.free_count];
            const slot = &self.slots[slot_idx];
            std.debug.assert(!slot.active);

            slot.value = initial;
            slot.active = true;
            slot.active_pos = self.active_count;
            self.active_slots[self.active_count] = slot_idx;
            self.active_count += 1;

            return .{
                .slot = slot_idx,
                .gen = slot.gen,
            };
        }

        pub fn release(self: *Self, slot_idx: u32, gen: u24) SessionTableError!void {
            if (slot_idx >= self.slots.len) return SessionTableError.InvalidSlot;
            const slot = &self.slots[slot_idx];
            if (!slot.active) return SessionTableError.DoubleRelease;
            if (slot.gen != gen) return SessionTableError.StaleGeneration;

            const pos = slot.active_pos;
            self.active_count -= 1;
            if (pos != self.active_count) {
                const moved_slot = self.active_slots[self.active_count];
                self.active_slots[pos] = moved_slot;
                self.slots[moved_slot].active_pos = pos;
            }

            // Skip 0 on wrap so 0 remains an invalid sentinel generation.
            var next_gen = slot.gen +% 1;
            if (next_gen == 0) next_gen = 1;
            slot.gen = next_gen;
            slot.active = false;
            slot.value = undefined;

            self.free_stack[self.free_count] = slot_idx;
            self.free_count += 1;
        }

        pub fn get(self: *Self, slot_idx: u32, gen: u24) ?*T {
            if (slot_idx >= self.slots.len) return null;
            const slot = &self.slots[slot_idx];
            if (!slot.active or slot.gen != gen) return null;
            return &slot.value;
        }

        pub fn getConst(self: *const Self, slot_idx: u32, gen: u24) ?*const T {
            if (slot_idx >= self.slots.len) return null;
            const slot = &self.slots[slot_idx];
            if (!slot.active or slot.gen != gen) return null;
            return &slot.value;
        }

        pub fn getSlotUnchecked(self: *Self, slot_idx: u32) *Slot {
            std.debug.assert(slot_idx < self.slots.len);
            return &self.slots[slot_idx];
        }

        pub fn activeSlice(self: *const Self) []const u32 {
            return self.active_slots[0..self.active_count];
        }

        pub fn activeCount(self: *const Self) u32 {
            return self.active_count;
        }

        pub fn capacity(self: *const Self) u32 {
            return @intCast(self.slots.len);
        }
    };
}

test "SessionTable allocate, get, ABA check, active iteration, and generation wrap" {
    const allocator = std.testing.allocator;
    const Item = struct { x: u32 };
    var table = try SessionTable(Item).init(allocator, 2);
    defer table.deinit(allocator);

    const h0 = try table.allocate(.{ .x = 10 });
    const h1 = try table.allocate(.{ .x = 20 });
    try std.testing.expectError(SessionTableError.TableFull, table.allocate(.{ .x = 30 }));
    try std.testing.expectEqual(@as(u32, 2), table.activeCount());

    try std.testing.expectEqual(@as(u32, 10), table.get(h0.slot, h0.gen).?.x);
    try std.testing.expect(table.get(h0.slot, h0.gen +% 1) == null);

    try table.release(h0.slot, h0.gen);
    try std.testing.expectError(SessionTableError.DoubleRelease, table.release(h0.slot, h0.gen));
    try std.testing.expectEqual(@as(u32, 1), table.activeCount());
    try std.testing.expectEqual(@as(u32, h1.slot), table.activeSlice()[0]);

    // Force generation wrap past maxInt(u24) -> skips 0 and lands on 1.
    table.slots[h0.slot].gen = std.math.maxInt(u24);
    const h_wrap = try table.allocate(.{ .x = 99 });
    try std.testing.expectEqual(std.math.maxInt(u24), h_wrap.gen);
    try table.release(h_wrap.slot, h_wrap.gen);
    const h_after = try table.allocate(.{ .x = 100 });
    try std.testing.expectEqual(@as(u24, 1), h_after.gen);

    try table.release(h_after.slot, h_after.gen);
    try table.release(h1.slot, h1.gen);
}

test "SessionTable allocation failure safety" {
    const Item = struct { x: u64 };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(allocator: std.mem.Allocator) !void {
            var table = try SessionTable(Item).init(allocator, 4);
            defer table.deinit(allocator);
            const h = try table.allocate(.{ .x = 42 });
            try table.release(h.slot, h.gen);
        }
    }.run, .{});
}
