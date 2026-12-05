const std = @import("std");
const virm = @import("virm");
const sys = virm.sys;
const security = virm.security;
const SecurityPool = virm.SecurityPool;
const SecurityLayer = virm.SecurityLayer;
const net = @import("test_net.zig");

const CA_A_PEM =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBeTCCAR6gAwIBAgIUOPspV7C8K1JD7cw6V9gCXonQjOcwCgYIKoZIzj0EAwIw
    \\GTEXMBUGA1UEAwwOVmlybSBUZXN0IENBIEEwIBcNMjYxMjA1MDYyMjQ2WhgPMjEy
    \\NjExMTEwNjIyNDZaMBkxFzAVBgNVBAMMDlZpcm0gVGVzdCBDQSBBMFkwEwYHKoZI
    \\zj0CAQYIKoZIzj0DAQcDQgAEU6H+TGxW3Mmlue37+HI1vfRiROR/OpCY0Vk8Px+J
    \\jlZv2O6CIgRVJMZC2HBqVpCNctXTZLQQfJXjSquXWTa8AKNCMEAwHQYDVR0OBBYE
    \\FHSF3r96FIpHbpb6TcDclUkC8ST/MA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/
    \\BAQDAgEGMAoGCCqGSM49BAMCA0kAMEYCIQDM4ylkrTGhcft24Dvaz4cgRaomzwIv
    \\FL4PQ+O+/qo0IwIhAK+gpC7F1a7NCyh9N2xSZIZZQxUO9zZviw1mrmNoX+gF
    \\-----END CERTIFICATE-----
;

const LEAF_KEY_PEM =
    \\-----BEGIN EC PRIVATE KEY-----
    \\MHcCAQEEINdeE2Xsgw7sHHRHJ0+UGjUci+HyeH6X11EQgudV/2SZoAoGCCqGSM49
    \\AwEHoUQDQgAE6gOEL7zwnxRx660xbu/oPZ2rfYtacOH1IbsvueuEhqnKX04ZFt5o
    \\HY3/l/rPBVzol3t4Wn7VgRwpVDjjYDb8Ew==
    \\-----END EC PRIVATE KEY-----
;

const LEAF_VALID_PEM =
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

const LEAF_UNTRUSTED_PEM =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBjzCCATWgAwIBAgIUWO4WBiFBNliBUu+OyiB5rE1WoWcwCgYIKoZIzj0EAwIw
    \\HjEcMBoGA1UEAwwTVmlybSBVbnRydXN0ZWQgQ0EgQjAgFw0yNjEyMDUwNjIyNDZa
    \\GA8yMTI2MTExMTA2MjI0NlowFDESMBAGA1UEAwwJdmlybS50ZXN0MFkwEwYHKoZI
    \\zj0CAQYIKoZIzj0DAQcDQgAE6gOEL7zwnxRx660xbu/oPZ2rfYtacOH1IbsvueuE
    \\hqnKX04ZFt5oHY3/l/rPBVzol3t4Wn7VgRwpVDjjYDb8E6NZMFcwJQYDVR0RBB4w
    \\HIIJbG9jYWxob3N0ggl2aXJtLnRlc3SHBH8AAAEwCQYDVR0TBAIwADAOBgNVHQ8B
    \\Af8EBAMCBaAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwCgYIKoZIzj0EAwIDSAAwRQIg
    \\LDE7lnGGLF9vfrDuaoDcao9W1rip+ZT7XYkUJCj5ZoQCIQDscIrW2TFHF3agA0FQ
    \\pUcGbeWEbKWataK23QoYCpxl6Q==
    \\-----END CERTIFICATE-----
;

const LEAF_EXPIRED_PEM =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBdTCCARygAwIBAgICEAAwCgYIKoZIzj0EAwIwGTEXMBUGA1UEAwwOVmlybSBU
    \\ZXN0IENBIEEwHhcNMjAwMTAxMDAwMDAwWhcNMjAwMTAyMDAwMDAwWjAUMRIwEAYD
    \\VQQDDAl2aXJtLnRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATqA4QvvPCf
    \\FHHrrTFu7+g9nat9i1pw4fUhuy+564SGqcpfThkW3mgdjf+X+s8FXOiXe3haftWB
    \\HClUOONgNvwTo1kwVzAlBgNVHREEHjAcgglsb2NhbGhvc3SCCXZpcm0udGVzdIcE
    \\fwAAATAJBgNVHRMEAjAAMA4GA1UdDwEB/wQEAwIFoDATBgNVHSUEDDAKBggrBgEF
    \\BQcDATAKBggqhkjOPQQDAgNHADBEAiB/wnEno0KDeSF+yNPxWMjP2nu1iraai+wl
    \\ze8YZ4rGXgIgQhDV1xmWjXZlxp9Vd764pPctu5MaQNfjhs8V8uVLMU0=
    \\-----END CERTIFICATE-----
;

fn driveHandshake(
    pool: *SecurityPool,
    client: SecurityLayer,
    server: SecurityLayer,
) !void {
    var client_done = false;
    var server_done = false;
    var iters: usize = 0;
    while ((!client_done or !server_done) and iters < 2000) : (iters += 1) {
        if (!client_done) {
            const step = try client.handshakeStep(pool);
            if (step == .complete) client_done = true;
        }
        if (!server_done) {
            const step = try server.handshakeStep(pool);
            if (step == .complete) server_done = true;
        }
        if (!client_done or !server_done) sys.sleepMs(1);
    }
    if (!client_done or !server_done) return error.HandshakeTimeout;
}

fn setupLoopbackTlsPair(
    pool: *SecurityPool,
    cert_pem: []const u8,
    server_name: []const u8,
) !struct {
    listener_fd: sys.Fd,
    client_fd: sys.Fd,
    server_fd: sys.Fd,
    client: SecurityLayer,
    server: SecurityLayer,
} {
    const listener = try net.createLoopbackListener();
    errdefer sys.closeSocket(listener.fd);

    const client_fd = try net.connectLoopback(listener.port);
    errdefer sys.closeSocket(client_fd);

    var server_fd: sys.Fd = sys.invalid_fd;
    var attempts: usize = 0;
    while (attempts < 500) : (attempts += 1) {
        const res = try sys.acceptNonBlocking(listener.fd);
        if (res == .Ok) {
            server_fd = res.Ok.fd;
            try sys.setTcpNoDelay(server_fd, true);
            break;
        }
        sys.sleepMs(1);
    }
    if (server_fd == sys.invalid_fd) return error.AcceptTimeout;
    errdefer sys.closeSocket(server_fd);

    const server = try SecurityLayer.initTlsServer(pool, .{
        .cert_pem = cert_pem,
        .key_pem = LEAF_KEY_PEM,
        .bio = .{ .fd = server_fd },
    });
    errdefer server.deinit(pool);

    const client = try SecurityLayer.initTlsClient(pool, .{
        .server_name = server_name,
        .ca_bundle_pem = CA_A_PEM,
        .use_system_ca = false,
        .bio = .{ .fd = client_fd },
    });
    errdefer client.deinit(pool);

    return .{
        .listener_fd = listener.fd,
        .client_fd = client_fd,
        .server_fd = server_fd,
        .client = client,
        .server = server,
    };
}

fn checkPoolInitOom(allocator: std.mem.Allocator) !void {
    var pool = try SecurityPool.init(allocator, 8, security.pool.defaultMemoryCeiling(8));
    defer pool.deinit();

    if (security.pool.tls_enabled) {
        const h = try pool.acquire();
        try pool.release(h);
    }
}

test "SecurityPool init checkAllAllocationFailures and zero-leak deinit" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    try std.testing.checkAllAllocationFailures(std.testing.allocator, checkPoolInitOom, .{});
    if (security.pool.tls_enabled) {
        try std.testing.expectEqual(@as(usize, 0), security.pool.mbedtlsBytesUsed());
    }
}

test "SecurityPool bounded mbedTLS memory ceiling enforcement" {
    if (!security.pool.tls_enabled) return;

    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    // Tiny ceiling (512 bytes) must reject large certificate parsing cleanly.
    var pool = try SecurityPool.init(std.testing.allocator, 4, 512);
    defer pool.deinit();

    try std.testing.expectError(security.pool.SecurityPoolError.CaLoadFailed, pool.loadCaFromPem(CA_A_PEM));
}

test "TLS 1.3 Gate Positive: valid CA, DNS SAN, IP SAN, data transfer, and close_notify" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    if (!security.pool.tls_enabled) return;

    var pool = try SecurityPool.initFromBudgets(std.testing.allocator, virm.RuntimeBudgets.fromProfile(.openwrt_tiny));
    defer {
        pool.deinit();
        std.testing.expectEqual(@as(usize, 0), security.pool.mbedtlsBytesUsed()) catch unreachable;
    }

    // 1) DNS SAN match ("virm.test") + 20 KiB data transfer (verifies <= 16123 B chunking).
    {
        var pair = try setupLoopbackTlsPair(&pool, LEAF_VALID_PEM, "virm.test");
        defer {
            pair.client.deinit(&pool);
            pair.server.deinit(&pool);
            sys.closeSocket(pair.client_fd);
            sys.closeSocket(pair.server_fd);
            sys.closeSocket(pair.listener_fd);
        }

        try driveHandshake(&pool, pair.client, pair.server);

        const slot = try pool.getSlot(pair.client.tls);
        const version_c = security.pool.c.mbedtls_ssl_get_version(&slot.ssl);
        const version_str = std.mem.span(version_c);
        try std.testing.expectEqualStrings("TLSv1.3", version_str);

        const payload_len: usize = 20000;
        const send_buf = try std.testing.allocator.alloc(u8, payload_len);
        defer std.testing.allocator.free(send_buf);
        for (send_buf, 0..) |*b, i| b.* = @intCast((i * 31 + 7) & 0xFF);

        const recv_buf = try std.testing.allocator.alloc(u8, payload_len);
        defer std.testing.allocator.free(recv_buf);

        var sent: usize = 0;
        var recvd: usize = 0;
        var iters: usize = 0;
        while (recvd < payload_len and iters < 2000) : (iters += 1) {
            if (sent < payload_len) {
                switch (try pair.client.write(&pool, pair.client_fd, send_buf[sent..])) {
                    .written => |n| {
                        try std.testing.expect(n <= security.pool.MAX_TLS_PLAINTEXT_CHUNK);
                        sent += n;
                    },
                    .want_read, .want_write => {},
                }
            }
            switch (try pair.server.read(&pool, pair.server_fd, recv_buf[recvd..])) {
                .data => |n| recvd += n,
                .want_read, .want_write => {},
                .eof => break,
            }
            if (recvd < payload_len) sys.sleepMs(1);
        }
        try std.testing.expectEqual(payload_len, sent);
        try std.testing.expectEqual(payload_len, recvd);
        try std.testing.expectEqualSlices(u8, send_buf, recv_buf);

        // Async close_notify + 3s deadline check.
        const t0 = sys.monotonicMs();
        var close_iters: usize = 0;
        while (close_iters < 500) : (close_iters += 1) {
            const cs = try pair.client.closeNotifyStep(&pool, sys.monotonicMs());
            if (cs == .closed) break;
            sys.sleepMs(1);
        }
        // Verify deadline enforcement when now_ms >= start + 3000ms.
        const timed_out = try pair.server.closeNotifyStep(&pool, t0);
        if (timed_out != .closed) {
            try std.testing.expectEqual(security.layer.CloseStep.timed_out, try pair.server.closeNotifyStep(&pool, t0 + 3000));
        }
    }

    // 2) IP SAN match ("127.0.0.1").
    {
        var pair = try setupLoopbackTlsPair(&pool, LEAF_VALID_PEM, "127.0.0.1");
        defer {
            pair.client.deinit(&pool);
            pair.server.deinit(&pool);
            sys.closeSocket(pair.client_fd);
            sys.closeSocket(pair.server_fd);
            sys.closeSocket(pair.listener_fd);
        }
        try driveHandshake(&pool, pair.client, pair.server);
    }
}

test "TLS 1.3 Gate Negative (a): untrusted CA rejected" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    if (!security.pool.tls_enabled) return;

    var pool = try SecurityPool.init(std.testing.allocator, 4, security.pool.defaultMemoryCeiling(4));
    defer pool.deinit();

    var pair = try setupLoopbackTlsPair(&pool, LEAF_UNTRUSTED_PEM, "virm.test");
    defer {
        pair.client.deinit(&pool);
        pair.server.deinit(&pool);
        sys.closeSocket(pair.client_fd);
        sys.closeSocket(pair.server_fd);
        sys.closeSocket(pair.listener_fd);
    }

    try std.testing.expectError(security.layer.SecurityError.CertificateVerifyFailed, driveHandshake(&pool, pair.client, pair.server));
}

test "TLS 1.3 Gate Negative (b): expired cert rejected" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    if (!security.pool.tls_enabled) return;

    var pool = try SecurityPool.init(std.testing.allocator, 4, security.pool.defaultMemoryCeiling(4));
    defer pool.deinit();

    var pair = try setupLoopbackTlsPair(&pool, LEAF_EXPIRED_PEM, "virm.test");
    defer {
        pair.client.deinit(&pool);
        pair.server.deinit(&pool);
        sys.closeSocket(pair.client_fd);
        sys.closeSocket(pair.server_fd);
        sys.closeSocket(pair.listener_fd);
    }

    try std.testing.expectError(security.layer.SecurityError.CertificateVerifyFailed, driveHandshake(&pool, pair.client, pair.server));
}

test "TLS 1.3 Gate Negative (c): DNS hostname mismatch rejected" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    if (!security.pool.tls_enabled) return;

    var pool = try SecurityPool.init(std.testing.allocator, 4, security.pool.defaultMemoryCeiling(4));
    defer pool.deinit();

    var pair = try setupLoopbackTlsPair(&pool, LEAF_VALID_PEM, "wrong.example.com");
    defer {
        pair.client.deinit(&pool);
        pair.server.deinit(&pool);
        sys.closeSocket(pair.client_fd);
        sys.closeSocket(pair.server_fd);
        sys.closeSocket(pair.listener_fd);
    }

    try std.testing.expectError(security.layer.SecurityError.CertificateVerifyFailed, driveHandshake(&pool, pair.client, pair.server));
}

test "TLS 1.3 Gate Negative (d): IP SAN mismatch rejected" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    if (!security.pool.tls_enabled) return;

    var pool = try SecurityPool.init(std.testing.allocator, 4, security.pool.defaultMemoryCeiling(4));
    defer pool.deinit();

    var pair = try setupLoopbackTlsPair(&pool, LEAF_VALID_PEM, "127.0.0.2");
    defer {
        pair.client.deinit(&pool);
        pair.server.deinit(&pool);
        sys.closeSocket(pair.client_fd);
        sys.closeSocket(pair.server_fd);
        sys.closeSocket(pair.listener_fd);
    }

    try std.testing.expectError(security.layer.SecurityError.CertificateVerifyFailed, driveHandshake(&pool, pair.client, pair.server));
}
