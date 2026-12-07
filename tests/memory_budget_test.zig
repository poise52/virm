const std = @import("std");
const virm = @import("virm");
const sys = virm.sys;
const config = virm.core.config;
const vless = virm.protocol.vless;
const vless_adapter = virm.adapter.vless;
const socks5_vless = virm.adapter.socks5_vless;
const VlessServer = vless_adapter.VlessServer;
const VlessOutboundConn = vless_adapter.VlessOutboundConn;
const Socks5VlessServer = socks5_vless.Socks5VlessServer;
const Router = virm.Router;

comptime {
    std.debug.assert(@sizeOf(virm.security.pool.TlsSlot) <= 4096);
    std.debug.assert(@sizeOf(virm.transport.framing.TransportFraming) <= 2048);
    std.debug.assert(@sizeOf(VlessOutboundConn) <= 2048);
}

const MAX_OPENWRT_TINY_HEAP_BYTES: usize = 3_670_016; // 3.5 MiB

const TEST_KEY_PEM =
    \\-----BEGIN EC PRIVATE KEY-----
    \\MHcCAQEEINdeE2Xsgw7sHHRHJ0+UGjUci+HyeH6X11EQgudV/2SZoAoGCCqGSM49
    \\AwEHoUQDQgAE6gOEL7zwnxRx660xbu/oPZ2rfYtacOH1IbsvueuEhqnKX04ZFt5o
    \\HY3/l/rPBVzol3t4Wn7VgRwpVDjjYDb8Ew==
    \\-----END EC PRIVATE KEY-----
;

const TEST_CERT_PEM =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBiTCCATCgAwIBAgIUUsKweZFBhu8ivoxjWtfv5+yvG8cwCgYIKoZIzj0EAwIw
    \\GTEXMBUGA1UEAwwOVmlybSBUZXN0IENBIEEwIBcNMjYxMjA1MDYyMjQ2WhgPMjEy
    \\NjExMTEwNjIyNDZaMBQxEjAQBgNVBAMMCXZpcm0udGVzdDBZMBMGByqGSM49AgEG
    \\CCqGSM49AwEHA0IABOoDhC+88J8UceutMW7v6D2dq32LWnDh9SG7L7nrhIapyl9O
    \\GRbeaB2N/5f6zwVc6Jd7eFp+1YEcKVQ442A2/BOjWTBXMCUGA1UdEQQeMByCCWxv
    \\Y2FsaG9zdIIJdmlybS50ZXN0hwR/AAABMAkGA1UdEwQCMAAwDgYDVR0PAQH/BAQD
    \\AgWgMBMGA1UdJQQMMAoGCCsGAQUFBwMBMAoGCCqGSM49BAMCA0cAMEQCICL5Dm+E
    \\7xmPHNgHcjiGWv0BsREUAY0QimeKsivRCRgwAiAuoNy8/t6YaqZP1UqilPHrJu2c
    \\qKj35Yw3HpBF9HEqZQ==
    \\-----END CERTIFICATE-----
;

const CountingAllocator = struct {
    child: std.mem.Allocator,
    total_allocated: usize = 0,
    live_bytes: usize = 0,
    peak_bytes: usize = 0,

    fn allocator(self: *CountingAllocator) std.mem.Allocator {
        return .{
            .ptr = self,
            .vtable = &.{
                .alloc = alloc,
                .resize = resize,
                .remap = remap,
                .free = free,
            },
        };
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        const ptr = self.child.rawAlloc(len, alignment, ret_addr) orelse return null;
        self.total_allocated += len;
        self.live_bytes += len;
        if (self.live_bytes > self.peak_bytes) self.peak_bytes = self.live_bytes;
        return ptr;
    }

    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        if (!self.child.rawResize(memory, alignment, new_len, ret_addr)) return false;
        if (new_len >= memory.len) {
            const delta = new_len - memory.len;
            self.total_allocated += delta;
            self.live_bytes += delta;
            if (self.live_bytes > self.peak_bytes) self.peak_bytes = self.live_bytes;
        } else {
            self.live_bytes -= (memory.len - new_len);
        }
        return true;
    }

    fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        const ptr = self.child.rawRemap(memory, alignment, new_len, ret_addr) orelse return null;
        if (new_len >= memory.len) {
            const delta = new_len - memory.len;
            self.total_allocated += delta;
            self.live_bytes += delta;
            if (self.live_bytes > self.peak_bytes) self.peak_bytes = self.live_bytes;
        } else {
            self.live_bytes -= (memory.len - new_len);
        }
        return ptr;
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        self.child.rawFree(memory, alignment, ret_addr);
        self.live_bytes -= memory.len;
    }
};

test "memory budget: comptime struct sizes" {
    try std.testing.expect(@sizeOf(virm.security.pool.TlsSlot) <= 4096);
    try std.testing.expect(@sizeOf(virm.transport.framing.TransportFraming) <= 2048);
    try std.testing.expect(@sizeOf(VlessOutboundConn) <= 2048);
}

test "memory budget: Socks5VlessServer openwrt_tiny WS+TLS <= 3.5 MiB and zero leaks" {
    var ca = CountingAllocator{ .child = std.testing.allocator };
    const alloc = ca.allocator();

    const cfg = vless_adapter.WorkerConfig{
        .budgets = config.RuntimeBudgets.fromProfile(.openwrt_tiny),
    };
    const uuid = try vless.parseUuid("de305d54-75b4-431b-adb2-eb6b9e546014");
    const tls_on = virm.security.pool.tls_enabled;

    var srv = try Socks5VlessServer.init(alloc, sys.invalid_fd, cfg, .{
        .vless = .{
            .server_addr = .{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = 443 },
            .uuid = uuid,
            .tls = .{ .enabled = tls_on, .sni = "virm.test", .use_system_ca = false },
            .transport = .{ .type = .ws, .path = "/ws", .host = "virm.test" },
        },
    });
    const peak = ca.peak_bytes;
    const total = ca.total_allocated;
    srv.deinit();

    try std.testing.expectEqual(@as(usize, 0), ca.live_bytes);
    try std.testing.expect(total <= MAX_OPENWRT_TINY_HEAP_BYTES);
    try std.testing.expect(peak <= MAX_OPENWRT_TINY_HEAP_BYTES);
}

test "memory budget: VlessServer openwrt_tiny Raw+TLS and WS+TLS <= 3.5 MiB and zero leaks" {
    const cfg = vless_adapter.WorkerConfig{
        .budgets = config.RuntimeBudgets.fromProfile(.openwrt_tiny),
    };
    const uuid = try vless.parseUuid("de305d54-75b4-431b-adb2-eb6b9e546014");
    const users = [_][16]u8{uuid};
    const tls_on = virm.security.pool.tls_enabled;
    const router = Router.initStatic(&.{}, .direct);

    // Raw + TLS
    {
        var ca = CountingAllocator{ .child = std.testing.allocator };
        const alloc = ca.allocator();
        var srv = try VlessServer.init(alloc, sys.invalid_fd, router, cfg, .{
            .users = &users,
            .tls = .{
                .enabled = tls_on,
                .cert_pem = TEST_CERT_PEM,
                .key_pem = TEST_KEY_PEM,
            },
            .transport = .{ .type = .raw },
        });
        const peak = ca.peak_bytes;
        const total = ca.total_allocated;
        srv.deinit();

        try std.testing.expectEqual(@as(usize, 0), ca.live_bytes);
        try std.testing.expect(total <= MAX_OPENWRT_TINY_HEAP_BYTES);
        try std.testing.expect(peak <= MAX_OPENWRT_TINY_HEAP_BYTES);
    }

    // WS + TLS
    {
        var ca = CountingAllocator{ .child = std.testing.allocator };
        const alloc = ca.allocator();
        var srv = try VlessServer.init(alloc, sys.invalid_fd, router, cfg, .{
            .users = &users,
            .tls = .{
                .enabled = tls_on,
                .cert_pem = TEST_CERT_PEM,
                .key_pem = TEST_KEY_PEM,
            },
            .transport = .{ .type = .ws, .path = "/ws", .host = "virm.test" },
        });
        const peak = ca.peak_bytes;
        const total = ca.total_allocated;
        srv.deinit();

        try std.testing.expectEqual(@as(usize, 0), ca.live_bytes);
        try std.testing.expect(total <= MAX_OPENWRT_TINY_HEAP_BYTES);
        try std.testing.expect(peak <= MAX_OPENWRT_TINY_HEAP_BYTES);
    }
}

test "memory budget: Socks5VlessServer and VlessServer allocation failure safety" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(alloc: std.mem.Allocator) !void {
            const cfg = vless_adapter.WorkerConfig{
                .budgets = config.RuntimeBudgets.fromProfile(.openwrt_tiny),
            };
            const uuid = try vless.parseUuid("de305d54-75b4-431b-adb2-eb6b9e546014");
            const tls_on = virm.security.pool.tls_enabled;

            var s5 = try Socks5VlessServer.init(alloc, sys.invalid_fd, cfg, .{
                .vless = .{
                    .server_addr = .{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = 443 },
                    .uuid = uuid,
                    .tls = .{ .enabled = tls_on, .sni = "virm.test", .use_system_ca = false },
                    .transport = .{ .type = .ws, .path = "/ws", .host = "virm.test" },
                },
            });
            s5.deinit();

            const users = [_][16]u8{uuid};
            const router = Router.initStatic(&.{}, .direct);
            var vs = try VlessServer.init(alloc, sys.invalid_fd, router, cfg, .{
                .users = &users,
                .tls = .{
                    .enabled = tls_on,
                    .cert_pem = TEST_CERT_PEM,
                    .key_pem = TEST_KEY_PEM,
                },
                .transport = .{ .type = .ws, .path = "/ws", .host = "virm.test" },
            });
            vs.deinit();
        }
    }.run, .{});
}
