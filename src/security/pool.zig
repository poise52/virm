const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const config = @import("../core/config.zig");
const sys = @import("../platform/sys.zig");
pub const reality = @import("reality.zig");

pub const tls_enabled: bool = (build_options.tls != .none);

pub const c = if (tls_enabled) @import("mbedtls_c") else struct {};

pub const MAX_TLS_PLAINTEXT_CHUNK: usize = 16123;
pub const CLOSE_NOTIFY_TIMEOUT_MS: i64 = 3000;
pub const SYSTEM_CA_PATH: []const u8 = if (builtin.os.tag == .macos)
    "/etc/ssl/cert.pem"
else
    "/etc/ssl/certs/ca-certificates.crt";

pub const SecurityPoolError = error{
    OutOfMemory,
    InvalidCapacity,
    PoolExhausted,
    InvalidSlot,
    DoubleRelease,
    StaleGeneration,
    TlsDisabled,
    CryptoInitFailed,
    CaLoadFailed,
    FileReadFailed,
};

/// Compact handle referencing a slot in `SecurityPool`.
/// `TcpSession` can store `security_idx: ?u16` (4 bytes) or `TlsSlotHandle` (4 bytes).
pub const TlsSlotHandle = struct {
    idx: u16,
    gen: u16,
};

/// Fixed-capacity nonblocking ring buffer for in-memory BIO testing or decoupled I/O.
pub const BioRing = struct {
    buf: []u8,
    head: usize = 0,
    tail: usize = 0,
    len: usize = 0,
    eof: bool = false,

    pub fn init(buf: []u8) BioRing {
        return .{ .buf = buf };
    }

    pub fn write(self: *BioRing, data: []const u8) usize {
        const avail = self.buf.len - self.len;
        const n = @min(avail, data.len);
        if (n == 0) return 0;

        const first = @min(n, self.buf.len - self.tail);
        @memcpy(self.buf[self.tail .. self.tail + first], data[0..first]);
        if (n > first) {
            @memcpy(self.buf[0 .. n - first], data[first..n]);
        }
        self.tail = (self.tail + n) % self.buf.len;
        self.len += n;
        return n;
    }

    pub fn read(self: *BioRing, out: []u8) usize {
        const n = @min(self.len, out.len);
        if (n == 0) return 0;

        const first = @min(n, self.buf.len - self.head);
        @memcpy(out[0..first], self.buf[self.head .. self.head + first]);
        if (n > first) {
            @memcpy(out[first..n], self.buf[0 .. n - first]);
        }
        self.head = (self.head + n) % self.buf.len;
        self.len -= n;
        return n;
    }
};

pub const BioPair = struct {
    rx: *BioRing,
    tx: *BioRing,
};

pub const BioBackend = union(enum) {
    none,
    fd: sys.Fd,
    ring: BioPair,
};

pub const BioContext = struct {
    backend: BioBackend = .none,
    want_read: bool = false,
    want_write: bool = false,
};

pub const PoolMode = enum {
    tls_only,
    reality_only,
    both,
};

pub const RealitySlotState = struct {
    session: union(enum) {
        server: reality.RealityServerSession,
        client: reality.RealityClientSession,
    } = undefined,
    bio: BioContext = .{},
    tx_buf: [reality.MAX_RECORD_PAYLOAD_LEN + reality.TLS_RECORD_HEADER_LEN]u8 = undefined,
    tx_len: usize = 0,
    tx_off: usize = 0,
    tx_plain_consumed: usize = 0,
    rx_buf: [reality.MAX_RECORD_PAYLOAD_LEN + reality.TLS_RECORD_HEADER_LEN]u8 = undefined,
    rx_len: usize = 0,
    rx_eof: bool = false,
    plain_buf: [reality.MAX_RECORD_PAYLOAD_LEN]u8 = undefined,
    plain_off: usize = 0,
    plain_len: usize = 0,
    handshake_complete: bool = false,
    drained_hs_recv: bool = false,
    close_started: bool = false,
    close_deadline_ms: ?i64 = null,
};

/// Per-connection TLS state held in a `SecurityPool` slot.
pub const TlsSlot = struct {
    ssl: if (tls_enabled) c.mbedtls_ssl_context else void = if (tls_enabled) undefined else {},
    conf: if (tls_enabled) c.mbedtls_ssl_config else void = if (tls_enabled) undefined else {},
    custom_ca: if (tls_enabled) ?c.mbedtls_x509_crt else void = if (tls_enabled) null else {},
    own_cert: if (tls_enabled) ?c.mbedtls_x509_crt else void = if (tls_enabled) null else {},
    own_key: if (tls_enabled) ?c.mbedtls_pk_context else void = if (tls_enabled) null else {},
    alpn_ptrs: [9]?[*:0]const u8 = @splat(null),
    bio: BioContext = .{},
    ssl_initialized: bool = false,
    conf_initialized: bool = false,
    handshake_done: bool = false,
    close_started: bool = false,
    close_deadline_ms: ?i64 = null,
    last_verify_flags: u32 = 0,
    last_tls_err: i32 = 0,
};

comptime {
    std.debug.assert(@sizeOf(TlsSlot) <= 4096);
}

const AllocHeader = extern struct {
    size: usize,
    _pad: usize = 0,
};

var g_mem_used: std.atomic.Value(usize) = .init(0);
var g_mem_limit: std.atomic.Value(usize) = .init(0);
var g_active_pools: std.atomic.Value(u32) = .init(0);

fn boundedCalloc(nmemb: usize, size: usize) callconv(.c) ?*anyopaque {
    if (!tls_enabled) return null;
    const payload_bytes = std.math.mul(usize, nmemb, size) catch return null;
    const total_bytes = std.math.add(usize, @sizeOf(AllocHeader), payload_bytes) catch return null;

    while (true) {
        const cur = g_mem_used.load(.monotonic);
        const next = std.math.add(usize, cur, total_bytes) catch return null;
        if (next > g_mem_limit.load(.monotonic)) return null;
        if (g_mem_used.cmpxchgWeak(cur, next, .acq_rel, .monotonic) == null) break;
    }

    const raw_ptr = std.c.malloc(total_bytes) orelse {
        _ = g_mem_used.fetchSub(total_bytes, .acq_rel);
        return null;
    };
    const raw_bytes: [*]u8 = @ptrCast(raw_ptr);
    const header: *AllocHeader = @ptrCast(@alignCast(raw_bytes));
    header.* = .{ .size = total_bytes };

    const payload_ptr = raw_bytes + @sizeOf(AllocHeader);
    if (payload_bytes > 0) {
        @memset(payload_ptr[0..payload_bytes], 0);
    }
    return @ptrCast(payload_ptr);
}

fn boundedFree(ptr: ?*anyopaque) callconv(.c) void {
    if (!tls_enabled) return;
    const p = ptr orelse return;
    const payload_bytes: [*]u8 = @ptrCast(p);
    const raw_bytes = payload_bytes - @sizeOf(AllocHeader);
    const header: *const AllocHeader = @ptrCast(@alignCast(raw_bytes));
    const total_bytes = header.size;
    _ = g_mem_used.fetchSub(total_bytes, .acq_rel);
    std.c.free(@ptrCast(@constCast(raw_bytes)));
}

pub fn mbedtlsBytesUsed() usize {
    return g_mem_used.load(.acquire);
}

pub fn mbedtlsBytesLimit() usize {
    return g_mem_limit.load(.acquire);
}

pub fn defaultMemoryCeiling(security_slots: u32) usize {
    return @as(usize, security_slots) * 48 * 1024 + 2 * 1024 * 1024;
}

fn SlotArena(comptime T: type) type {
    return struct {
        const Self = @This();

        slots: []T,
        free_stack: []u16,
        generations: []u16,
        in_use: []bool,
        capacity: u16,
        free_count: u16,

        fn init(allocator: std.mem.Allocator, cap: usize) SecurityPoolError!Self {
            const slots = allocator.alloc(T, cap) catch return SecurityPoolError.OutOfMemory;
            errdefer allocator.free(slots);

            const free_stack = allocator.alloc(u16, cap) catch return SecurityPoolError.OutOfMemory;
            errdefer allocator.free(free_stack);

            const generations = allocator.alloc(u16, cap) catch return SecurityPoolError.OutOfMemory;
            errdefer allocator.free(generations);

            const in_use = allocator.alloc(bool, cap) catch return SecurityPoolError.OutOfMemory;
            errdefer allocator.free(in_use);

            for (0..cap) |i| {
                slots[i] = .{};
                free_stack[i] = @intCast(cap - 1 - i);
                generations[i] = 1;
                in_use[i] = false;
            }

            return .{
                .slots = slots,
                .free_stack = free_stack,
                .generations = generations,
                .in_use = in_use,
                .capacity = @intCast(cap),
                .free_count = @intCast(cap),
            };
        }

        fn deinit(self: *Self, allocator: std.mem.Allocator, comptime cleanup: ?fn (*T) void) void {
            if (cleanup) |fn_ptr| {
                for (0..self.capacity) |i| {
                    if (self.in_use[i]) {
                        fn_ptr(&self.slots[i]);
                        self.in_use[i] = false;
                    }
                }
            }
            allocator.free(self.in_use);
            allocator.free(self.generations);
            allocator.free(self.free_stack);
            allocator.free(self.slots);
        }

        fn acquire(self: *Self) SecurityPoolError!TlsSlotHandle {
            if (self.free_count == 0) return SecurityPoolError.PoolExhausted;

            self.free_count -= 1;
            const idx = self.free_stack[self.free_count];
            std.debug.assert(!self.in_use[idx]);
            self.in_use[idx] = true;
            self.slots[idx] = .{};
            return .{
                .idx = idx,
                .gen = self.generations[idx],
            };
        }

        fn release(self: *Self, handle: TlsSlotHandle, comptime cleanup: ?fn (*T) void) SecurityPoolError!void {
            if (handle.idx >= self.capacity) return SecurityPoolError.InvalidSlot;
            if (!self.in_use[handle.idx]) return SecurityPoolError.DoubleRelease;
            if (handle.gen != self.generations[handle.idx]) return SecurityPoolError.StaleGeneration;

            if (cleanup) |fn_ptr| {
                fn_ptr(&self.slots[handle.idx]);
            } else {
                self.slots[handle.idx] = .{};
            }

            var next_gen = self.generations[handle.idx] +% 1;
            if (next_gen == 0) next_gen = 1;
            self.generations[handle.idx] = next_gen;

            self.in_use[handle.idx] = false;
            self.free_stack[self.free_count] = handle.idx;
            self.free_count += 1;
        }

        fn get(self: *Self, handle: TlsSlotHandle) SecurityPoolError!*T {
            if (handle.idx >= self.capacity) return SecurityPoolError.InvalidSlot;
            if (!self.in_use[handle.idx]) return SecurityPoolError.InvalidSlot;
            if (handle.gen != self.generations[handle.idx]) return SecurityPoolError.StaleGeneration;
            return &self.slots[handle.idx];
        }

        fn getByIdx(self: *Self, idx: u16) ?*T {
            if (idx >= self.capacity or !self.in_use[idx]) return null;
            return &self.slots[idx];
        }

        fn activeCount(self: *const Self) u16 {
            return self.capacity - self.free_count;
        }
    };
}

/// Bounded pool of TLS/REALITY contexts sized by `budgets.security_slots`.
/// All Zig-side slot arrays are allocated upfront in `init`; mbedTLS internal
/// allocations are bounded by `memory_ceiling_bytes` via `mbedtls_platform_set_calloc_free`.
pub const SecurityPool = struct {
    allocator: std.mem.Allocator,
    mode: PoolMode,
    capacity: u16,
    tls: ?SlotArena(TlsSlot),
    reality: ?SlotArena(RealitySlotState),
    entropy: if (tls_enabled) c.mbedtls_entropy_context else void,
    ctr_drbg: if (tls_enabled) c.mbedtls_ctr_drbg_context else void,
    system_ca: if (tls_enabled) c.mbedtls_x509_crt else void,
    system_ca_loaded: bool = false,

    pub fn init(
        allocator: std.mem.Allocator,
        capacity_u32: u32,
        memory_ceiling_bytes: usize,
    ) SecurityPoolError!SecurityPool {
        return initInternal(allocator, capacity_u32, memory_ceiling_bytes, .both);
    }

    pub fn initWithMode(
        allocator: std.mem.Allocator,
        capacity_u32: u32,
        mode: PoolMode,
    ) SecurityPoolError!SecurityPool {
        const ceiling = if (mode == .reality_only) 0 else defaultMemoryCeiling(capacity_u32);
        return initInternal(allocator, capacity_u32, ceiling, mode);
    }

    fn initInternal(
        allocator: std.mem.Allocator,
        capacity_u32: u32,
        memory_ceiling_bytes: usize,
        mode: PoolMode,
    ) SecurityPoolError!SecurityPool {
        if (capacity_u32 == 0 or capacity_u32 > std.math.maxInt(u16)) {
            return SecurityPoolError.InvalidCapacity;
        }
        const cap: usize = capacity_u32;

        var tls_arena: ?SlotArena(TlsSlot) = if (mode != .reality_only)
            try SlotArena(TlsSlot).init(allocator, cap)
        else
            null;
        errdefer if (tls_arena) |*arena| arena.deinit(allocator, freeSlotResources);

        var reality_arena: ?SlotArena(RealitySlotState) = if (mode != .tls_only)
            try SlotArena(RealitySlotState).init(allocator, cap)
        else
            null;
        errdefer if (reality_arena) |*arena| arena.deinit(allocator, null);

        var pool = SecurityPool{
            .allocator = allocator,
            .mode = mode,
            .capacity = @intCast(cap),
            .tls = tls_arena,
            .reality = reality_arena,
            .entropy = if (tls_enabled) undefined else {},
            .ctr_drbg = if (tls_enabled) undefined else {},
            .system_ca = if (tls_enabled) undefined else {},
            .system_ca_loaded = false,
        };

        if (tls_enabled and mode != .reality_only) {
            const prev_pools = g_active_pools.fetchAdd(1, .acq_rel);
            errdefer {
                if (g_active_pools.fetchSub(1, .acq_rel) == 1) {
                    c.mbedtls_psa_crypto_free();
                }
            }

            if (prev_pools == 0) {
                g_mem_limit.store(memory_ceiling_bytes, .release);
                _ = c.mbedtls_platform_set_calloc_free(boundedCalloc, boundedFree);
                if (c.psa_crypto_init() != c.PSA_SUCCESS) {
                    return SecurityPoolError.CryptoInitFailed;
                }
            } else {
                // Keep the highest configured ceiling if multiple pools coexist.
                var cur_lim = g_mem_limit.load(.monotonic);
                while (memory_ceiling_bytes > cur_lim) {
                    if (g_mem_limit.cmpxchgWeak(cur_lim, memory_ceiling_bytes, .acq_rel, .monotonic)) |actual| {
                        cur_lim = actual;
                    } else break;
                }
            }

            c.mbedtls_entropy_init(&pool.entropy);
            errdefer c.mbedtls_entropy_free(&pool.entropy);

            c.mbedtls_ctr_drbg_init(&pool.ctr_drbg);
            errdefer c.mbedtls_ctr_drbg_free(&pool.ctr_drbg);

            const pers = "virm-tls";
            if (c.mbedtls_ctr_drbg_seed(
                &pool.ctr_drbg,
                c.mbedtls_entropy_func,
                &pool.entropy,
                pers.ptr,
                pers.len,
            ) != 0) {
                return SecurityPoolError.CryptoInitFailed;
            }

            c.mbedtls_x509_crt_init(&pool.system_ca);
        }

        return pool;
    }

    pub fn initFromBudgets(
        allocator: std.mem.Allocator,
        budgets: config.RuntimeBudgets,
    ) SecurityPoolError!SecurityPool {
        return initFromBudgetsWithMode(allocator, budgets, .both);
    }

    pub fn initFromBudgetsWithMode(
        allocator: std.mem.Allocator,
        budgets: config.RuntimeBudgets,
        mode: PoolMode,
    ) SecurityPoolError!SecurityPool {
        const ceiling = if (mode == .reality_only) 0 else defaultMemoryCeiling(budgets.security_slots);
        return initInternal(allocator, budgets.security_slots, ceiling, mode);
    }

    pub fn deinit(self: *SecurityPool) void {
        if (self.tls) |*arena| {
            arena.deinit(self.allocator, freeSlotResources);
        }
        if (self.reality) |*arena| {
            arena.deinit(self.allocator, null);
        }

        if (tls_enabled and self.mode != .reality_only) {
            c.mbedtls_x509_crt_free(&self.system_ca);
            c.mbedtls_ctr_drbg_free(&self.ctr_drbg);
            c.mbedtls_entropy_free(&self.entropy);
            if (g_active_pools.fetchSub(1, .acq_rel) == 1) {
                c.mbedtls_psa_crypto_free();
            }
        }

        self.* = undefined;
    }

    pub fn loadSystemCa(self: *SecurityPool) SecurityPoolError!void {
        if (!tls_enabled or self.mode == .reality_only) return SecurityPoolError.TlsDisabled;
        if (self.system_ca_loaded) return;
        try self.loadCaFromFile(SYSTEM_CA_PATH);
        self.system_ca_loaded = true;
    }

    pub fn loadCaFromFile(self: *SecurityPool, path: []const u8) SecurityPoolError!void {
        if (!tls_enabled or self.mode == .reality_only) return SecurityPoolError.TlsDisabled;
        const pem = readFileZ(self.allocator, path, 8 * 1024 * 1024) catch {
            return SecurityPoolError.FileReadFailed;
        };
        defer self.allocator.free(pem);
        try self.loadCaFromPem(pem);
    }

    pub fn loadCaFromPem(self: *SecurityPool, pem: []const u8) SecurityPoolError!void {
        if (!tls_enabled or self.mode == .reality_only) return SecurityPoolError.TlsDisabled;
        const pem_z = dupeZ(self.allocator, pem) catch return SecurityPoolError.OutOfMemory;
        defer self.allocator.free(pem_z);

        const rc = c.mbedtls_x509_crt_parse(&self.system_ca, pem_z.ptr, pem_z.len + 1);
        if (rc < 0) return SecurityPoolError.CaLoadFailed;
        self.system_ca_loaded = true;
    }

    pub fn acquire(self: *SecurityPool) SecurityPoolError!TlsSlotHandle {
        return self.acquireTls();
    }

    pub fn acquireTls(self: *SecurityPool) SecurityPoolError!TlsSlotHandle {
        const arena = if (self.tls) |*a| a else return SecurityPoolError.TlsDisabled;
        return arena.acquire();
    }

    pub fn acquireReality(self: *SecurityPool) SecurityPoolError!TlsSlotHandle {
        const arena = if (self.reality) |*a| a else return SecurityPoolError.InvalidSlot;
        return arena.acquire();
    }

    pub fn release(self: *SecurityPool, handle: TlsSlotHandle) SecurityPoolError!void {
        return self.releaseTls(handle);
    }

    pub fn releaseTls(self: *SecurityPool, handle: TlsSlotHandle) SecurityPoolError!void {
        const arena = if (self.tls) |*a| a else return SecurityPoolError.InvalidSlot;
        return arena.release(handle, freeSlotResources);
    }

    pub fn releaseReality(self: *SecurityPool, handle: TlsSlotHandle) SecurityPoolError!void {
        const arena = if (self.reality) |*a| a else return SecurityPoolError.InvalidSlot;
        return arena.release(handle, null);
    }

    pub fn getSlot(self: *SecurityPool, handle: TlsSlotHandle) SecurityPoolError!*TlsSlot {
        const arena = if (self.tls) |*a| a else return SecurityPoolError.InvalidSlot;
        return arena.get(handle);
    }

    pub fn getSlotByIdx(self: *SecurityPool, idx: u16) ?*TlsSlot {
        const arena = if (self.tls) |*a| a else return null;
        return arena.getByIdx(idx);
    }

    pub fn getRealitySlot(self: *SecurityPool, handle: TlsSlotHandle) SecurityPoolError!*RealitySlotState {
        const arena = if (self.reality) |*a| a else return SecurityPoolError.InvalidSlot;
        return arena.get(handle);
    }

    pub fn getRealitySlotByIdx(self: *SecurityPool, idx: u16) ?*RealitySlotState {
        const arena = if (self.reality) |*a| a else return null;
        return arena.getByIdx(idx);
    }

    pub fn activeCount(self: *const SecurityPool) u16 {
        const tls_active: u16 = if (self.tls) |*a| a.activeCount() else 0;
        const reality_active: u16 = if (self.reality) |*a| a.activeCount() else 0;
        return tls_active + reality_active;
    }

    pub fn availableCount(self: *const SecurityPool) u16 {
        const tls_free: u16 = if (self.tls) |*a| a.free_count else 0;
        const reality_free: u16 = if (self.reality) |*a| a.free_count else 0;
        return tls_free + reality_free;
    }
};

fn freeSlotResources(slot: *TlsSlot) void {
    if (tls_enabled) {
        if (slot.ssl_initialized) {
            c.mbedtls_ssl_free(&slot.ssl);
            slot.ssl_initialized = false;
        }
        if (slot.conf_initialized) {
            c.mbedtls_ssl_config_free(&slot.conf);
            slot.conf_initialized = false;
        }
        if (slot.custom_ca) |*ca| {
            c.mbedtls_x509_crt_free(ca);
            slot.custom_ca = null;
        }
        if (slot.own_cert) |*cert| {
            c.mbedtls_x509_crt_free(cert);
            slot.own_cert = null;
        }
        if (slot.own_key) |*key| {
            c.mbedtls_pk_free(key);
            slot.own_key = null;
        }
    }
    slot.* = .{};
}

pub fn dupeZ(allocator: std.mem.Allocator, bytes: []const u8) std.mem.Allocator.Error![:0]u8 {
    const buf = try allocator.allocSentinel(u8, bytes.len, 0);
    @memcpy(buf, bytes);
    return buf;
}

pub fn readFileZ(allocator: std.mem.Allocator, path: []const u8, max_bytes: usize) ![:0]u8 {
    const path_z = try dupeZ(allocator, path);
    defer allocator.free(path_z);

    const file = std.c.fopen(path_z.ptr, "rb") orelse return error.FileNotFound;
    defer _ = std.c.fclose(file);

    var buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer buf.deinit(allocator);

    var chunk: [4096]u8 = undefined;
    while (true) {
        const n = std.c.fread(&chunk, 1, chunk.len, file);
        if (n > 0) {
            if (buf.items.len + n > max_bytes) return error.FileTooBig;
            try buf.appendSlice(allocator, chunk[0..n]);
        }
        if (n < chunk.len) break;
    }

    return try buf.toOwnedSliceSentinel(allocator, 0);
}

test "SecurityPool PoolMode isolation and TlsSlot size" {
    try std.testing.expect(@sizeOf(TlsSlot) <= 4096);

    var tls_only = try SecurityPool.initWithMode(std.testing.allocator, 2, .tls_only);
    defer tls_only.deinit();
    try std.testing.expect(tls_only.tls != null);
    try std.testing.expect(tls_only.reality == null);
    try std.testing.expectError(SecurityPoolError.InvalidSlot, tls_only.acquireReality());
    const th = try tls_only.acquireTls();
    try std.testing.expectEqual(@as(u16, 1), tls_only.activeCount());
    try tls_only.releaseTls(th);
    try std.testing.expectEqual(@as(u16, 0), tls_only.activeCount());

    var reality_only = try SecurityPool.initWithMode(std.testing.allocator, 2, .reality_only);
    defer reality_only.deinit();
    try std.testing.expect(reality_only.tls == null);
    try std.testing.expect(reality_only.reality != null);
    try std.testing.expectError(SecurityPoolError.TlsDisabled, reality_only.acquireTls());
    const rh = try reality_only.acquireReality();
    try std.testing.expectEqual(@as(u16, 1), reality_only.activeCount());
    try reality_only.releaseReality(rh);
    try std.testing.expectEqual(@as(u16, 0), reality_only.activeCount());

    var both = try SecurityPool.initFromBudgetsWithMode(std.testing.allocator, config.RuntimeBudgets.fromProfile(.openwrt_tiny), .both);
    defer both.deinit();
    try std.testing.expect(both.tls != null);
    try std.testing.expect(both.reality != null);
}
