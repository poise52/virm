const std = @import("std");
const sys = @import("../platform/sys.zig");
const pool_mod = @import("pool.zig");

pub const SecurityPool = pool_mod.SecurityPool;
pub const TlsSlotHandle = pool_mod.TlsSlotHandle;
pub const BioBackend = pool_mod.BioBackend;
pub const BioContext = pool_mod.BioContext;
pub const BioRing = pool_mod.BioRing;
pub const BioPair = pool_mod.BioPair;
pub const tls_enabled = pool_mod.tls_enabled;
pub const MAX_TLS_PLAINTEXT_CHUNK = pool_mod.MAX_TLS_PLAINTEXT_CHUNK;
pub const CLOSE_NOTIFY_TIMEOUT_MS = pool_mod.CLOSE_NOTIFY_TIMEOUT_MS;

const c = pool_mod.c;

pub const SecurityError = error{
    TlsDisabled,
    OutOfMemory,
    ConfigFailed,
    CertificateLoadFailed,
    KeyLoadFailed,
    CertificateVerifyFailed,
    HandshakeFailed,
    TlsReadFailed,
    TlsWriteFailed,
    IoFailed,
    BrokenPipe,
    ConnectionReset,
} || pool_mod.SecurityPoolError;

pub const TlsClientOptions = struct {
    server_name: ?[]const u8 = null,
    alpn_protocols: []const [:0]const u8 = &.{},
    ca_bundle_path: ?[]const u8 = null,
    ca_bundle_pem: ?[]const u8 = null,
    use_system_ca: bool = true,
    bio: BioBackend = .none,
};

pub const TlsServerOptions = struct {
    cert_pem: []const u8,
    key_pem: []const u8,
    alpn_protocols: []const [:0]const u8 = &.{},
    bio: BioBackend = .none,
};

pub const HandshakeStep = enum {
    complete,
    want_read,
    want_write,
};

pub const ReadStep = union(enum) {
    data: usize,
    eof,
    want_read,
    want_write,
};

pub const WriteStep = union(enum) {
    written: usize,
    want_read,
    want_write,
};

pub const CloseStep = enum {
    closed,
    want_read,
    want_write,
    timed_out,
};

/// Per-session security wrapper: plaintext, TLS (backed by a `SecurityPool` slot),
/// or direct bypass. Compiles cleanly under `-Dtls=none`.
pub const SecurityLayer = union(enum) {
    plain,
    tls: TlsSlotHandle,
    bypass_direct,

    pub fn initTlsClient(pool: *SecurityPool, opts: TlsClientOptions) SecurityError!SecurityLayer {
        if (!tls_enabled) return SecurityError.TlsDisabled;

        const handle = try pool.acquire();
        errdefer pool.release(handle) catch {};

        const slot = try pool.getSlot(handle);
        c.mbedtls_ssl_init(&slot.ssl);
        slot.ssl_initialized = true;
        c.mbedtls_ssl_config_init(&slot.conf);
        slot.conf_initialized = true;

        if (c.mbedtls_ssl_config_defaults(
            &slot.conf,
            c.MBEDTLS_SSL_IS_CLIENT,
            c.MBEDTLS_SSL_TRANSPORT_STREAM,
            c.MBEDTLS_SSL_PRESET_DEFAULT,
        ) != 0) {
            return SecurityError.ConfigFailed;
        }

        c.mbedtls_ssl_conf_rng(&slot.conf, c.mbedtls_ctr_drbg_random, &pool.ctr_drbg);
        c.mbedtls_ssl_conf_authmode(&slot.conf, c.MBEDTLS_SSL_VERIFY_REQUIRED);

        if (opts.ca_bundle_pem) |pem| {
            var ca: c.mbedtls_x509_crt = undefined;
            c.mbedtls_x509_crt_init(&ca);
            slot.custom_ca = ca;

            const pem_z = pool_mod.dupeZ(pool.allocator, pem) catch return SecurityError.OutOfMemory;
            defer pool.allocator.free(pem_z);

            if (c.mbedtls_x509_crt_parse(&slot.custom_ca.?, pem_z.ptr, pem_z.len + 1) < 0) {
                return SecurityError.CertificateLoadFailed;
            }
            c.mbedtls_ssl_conf_ca_chain(&slot.conf, &slot.custom_ca.?, null);
        } else if (opts.ca_bundle_path) |path| {
            var ca: c.mbedtls_x509_crt = undefined;
            c.mbedtls_x509_crt_init(&ca);
            slot.custom_ca = ca;

            const pem_z = pool_mod.readFileZ(pool.allocator, path, 8 * 1024 * 1024) catch {
                return SecurityError.CertificateLoadFailed;
            };
            defer pool.allocator.free(pem_z);

            if (c.mbedtls_x509_crt_parse(&slot.custom_ca.?, pem_z.ptr, pem_z.len + 1) < 0) {
                return SecurityError.CertificateLoadFailed;
            }
            c.mbedtls_ssl_conf_ca_chain(&slot.conf, &slot.custom_ca.?, null);
        } else if (opts.use_system_ca) {
            if (!pool.system_ca_loaded) {
                try pool.loadSystemCa();
            }
            c.mbedtls_ssl_conf_ca_chain(&slot.conf, &pool.system_ca, null);
        } else {
            return SecurityError.ConfigFailed;
        }

        if (opts.alpn_protocols.len > 0) {
            if (opts.alpn_protocols.len > 8) return SecurityError.ConfigFailed;
            for (opts.alpn_protocols, 0..) |proto, i| {
                slot.alpn_ptrs[i] = proto.ptr;
            }
            slot.alpn_ptrs[opts.alpn_protocols.len] = null;
            if (c.mbedtls_ssl_conf_alpn_protocols(&slot.conf, @ptrCast(&slot.alpn_ptrs)) != 0) {
                return SecurityError.ConfigFailed;
            }
        }

        if (c.mbedtls_ssl_setup(&slot.ssl, &slot.conf) != 0) {
            return SecurityError.ConfigFailed;
        }

        if (opts.server_name) |name| {
            const name_z = pool_mod.dupeZ(pool.allocator, name) catch return SecurityError.OutOfMemory;
            defer pool.allocator.free(name_z);
            if (c.mbedtls_ssl_set_hostname(&slot.ssl, name_z.ptr) != 0) {
                return SecurityError.ConfigFailed;
            }
        }

        slot.bio = .{ .backend = opts.bio };
        c.mbedtls_ssl_set_bio(&slot.ssl, &slot.bio, bioSend, bioRecv, null);

        return .{ .tls = handle };
    }

    pub fn initTlsServer(pool: *SecurityPool, opts: TlsServerOptions) SecurityError!SecurityLayer {
        if (!tls_enabled) return SecurityError.TlsDisabled;

        const handle = try pool.acquire();
        errdefer pool.release(handle) catch {};

        const slot = try pool.getSlot(handle);
        c.mbedtls_ssl_init(&slot.ssl);
        slot.ssl_initialized = true;
        c.mbedtls_ssl_config_init(&slot.conf);
        slot.conf_initialized = true;

        if (c.mbedtls_ssl_config_defaults(
            &slot.conf,
            c.MBEDTLS_SSL_IS_SERVER,
            c.MBEDTLS_SSL_TRANSPORT_STREAM,
            c.MBEDTLS_SSL_PRESET_DEFAULT,
        ) != 0) {
            return SecurityError.ConfigFailed;
        }

        c.mbedtls_ssl_conf_rng(&slot.conf, c.mbedtls_ctr_drbg_random, &pool.ctr_drbg);

        var cert: c.mbedtls_x509_crt = undefined;
        c.mbedtls_x509_crt_init(&cert);
        slot.own_cert = cert;

        const cert_z = pool_mod.dupeZ(pool.allocator, opts.cert_pem) catch return SecurityError.OutOfMemory;
        defer pool.allocator.free(cert_z);
        if (c.mbedtls_x509_crt_parse(&slot.own_cert.?, cert_z.ptr, cert_z.len + 1) != 0) {
            return SecurityError.CertificateLoadFailed;
        }

        var key: c.mbedtls_pk_context = undefined;
        c.mbedtls_pk_init(&key);
        slot.own_key = key;

        const key_z = pool_mod.dupeZ(pool.allocator, opts.key_pem) catch return SecurityError.OutOfMemory;
        defer pool.allocator.free(key_z);
        if (c.mbedtls_pk_parse_key(
            &slot.own_key.?,
            key_z.ptr,
            key_z.len + 1,
            null,
            0,
            c.mbedtls_ctr_drbg_random,
            &pool.ctr_drbg,
        ) != 0) {
            return SecurityError.KeyLoadFailed;
        }

        if (opts.alpn_protocols.len > 0) {
            if (opts.alpn_protocols.len > 8) return SecurityError.ConfigFailed;
            for (opts.alpn_protocols, 0..) |proto, i| {
                slot.alpn_ptrs[i] = proto.ptr;
            }
            slot.alpn_ptrs[opts.alpn_protocols.len] = null;
            if (c.mbedtls_ssl_conf_alpn_protocols(&slot.conf, @ptrCast(&slot.alpn_ptrs)) != 0) {
                return SecurityError.ConfigFailed;
            }
        }

        if (c.mbedtls_ssl_conf_own_cert(&slot.conf, &slot.own_cert.?, &slot.own_key.?) != 0) {
            return SecurityError.ConfigFailed;
        }

        if (opts.alpn_protocols.len > 0) {
            if (opts.alpn_protocols.len > 8) return SecurityError.ConfigFailed;
            for (opts.alpn_protocols, 0..) |proto, i| {
                slot.alpn_ptrs[i] = proto.ptr;
            }
            slot.alpn_ptrs[opts.alpn_protocols.len] = null;
            if (c.mbedtls_ssl_conf_alpn_protocols(&slot.conf, @ptrCast(&slot.alpn_ptrs)) != 0) {
                return SecurityError.ConfigFailed;
            }
        }

        if (c.mbedtls_ssl_setup(&slot.ssl, &slot.conf) != 0) {
            return SecurityError.ConfigFailed;
        }

        slot.bio = .{ .backend = opts.bio };
        c.mbedtls_ssl_set_bio(&slot.ssl, &slot.bio, bioSend, bioRecv, null);

        return .{ .tls = handle };
    }

    pub fn deinit(self: SecurityLayer, pool: *SecurityPool) void {
        switch (self) {
            .plain, .bypass_direct => {},
            .tls => |handle| pool.release(handle) catch {},
        }
    }

    pub fn handshakeStep(self: SecurityLayer, pool: *SecurityPool) SecurityError!HandshakeStep {
        switch (self) {
            .plain, .bypass_direct => return .complete,
            .tls => |handle| {
                if (!tls_enabled) return SecurityError.TlsDisabled;
                const slot = try pool.getSlot(handle);
                if (slot.handshake_done) return .complete;

                const rc = c.mbedtls_ssl_handshake(&slot.ssl);
                if (rc == 0) {
                    slot.handshake_done = true;
                    return .complete;
                }
                if (rc == c.MBEDTLS_ERR_SSL_WANT_READ) return .want_read;
                if (rc == c.MBEDTLS_ERR_SSL_WANT_WRITE) return .want_write;

                slot.last_tls_err = rc;
                slot.last_verify_flags = c.mbedtls_ssl_get_verify_result(&slot.ssl);
                if (slot.last_verify_flags != 0 or rc == c.MBEDTLS_ERR_X509_CERT_VERIFY_FAILED) {
                    return SecurityError.CertificateVerifyFailed;
                }
                return SecurityError.HandshakeFailed;
            },
        }
    }

    pub fn write(self: SecurityLayer, pool: *SecurityPool, fd: sys.Fd, data: []const u8) SecurityError!WriteStep {
        switch (self) {
            .plain, .bypass_direct => {
                const res = sys.writeSocket(fd, data) catch return SecurityError.IoFailed;
                return switch (res) {
                    .Ok => |n| .{ .written = n },
                    .WouldBlock => .want_write,
                    .BrokenPipe => SecurityError.BrokenPipe,
                    .Reset => SecurityError.ConnectionReset,
                };
            },
            .tls => |handle| {
                if (!tls_enabled) return SecurityError.TlsDisabled;
                const slot = try pool.getSlot(handle);
                const chunk_len = @min(data.len, MAX_TLS_PLAINTEXT_CHUNK);
                if (chunk_len == 0) return .{ .written = 0 };

                const rc = c.mbedtls_ssl_write(&slot.ssl, data.ptr, chunk_len);
                if (rc > 0) return .{ .written = @intCast(rc) };
                if (rc == c.MBEDTLS_ERR_SSL_WANT_READ) return .want_read;
                if (rc == c.MBEDTLS_ERR_SSL_WANT_WRITE) return .want_write;

                slot.last_tls_err = rc;
                return SecurityError.TlsWriteFailed;
            },
        }
    }

    pub fn read(self: SecurityLayer, pool: *SecurityPool, fd: sys.Fd, out: []u8) SecurityError!ReadStep {
        switch (self) {
            .plain, .bypass_direct => {
                const res = sys.readSocket(fd, out) catch return SecurityError.IoFailed;
                return switch (res) {
                    .Ok => |n| if (n == 0) .eof else .{ .data = n },
                    .Eof => .eof,
                    .WouldBlock => .want_read,
                    .Reset => .eof,
                };
            },
            .tls => |handle| {
                if (!tls_enabled) return SecurityError.TlsDisabled;
                const slot = try pool.getSlot(handle);
                const rc = c.mbedtls_ssl_read(&slot.ssl, out.ptr, out.len);
                if (rc > 0) return .{ .data = @intCast(rc) };
                if (rc == 0 or rc == c.MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) return .eof;
                if (rc == c.MBEDTLS_ERR_SSL_WANT_READ) return .want_read;
                if (rc == c.MBEDTLS_ERR_SSL_WANT_WRITE) return .want_write;

                slot.last_tls_err = rc;
                return SecurityError.TlsReadFailed;
            },
        }
    }

    pub fn closeNotifyStep(self: SecurityLayer, pool: *SecurityPool, now_ms: i64) SecurityError!CloseStep {
        switch (self) {
            .plain, .bypass_direct => return .closed,
            .tls => |handle| {
                if (!tls_enabled) return SecurityError.TlsDisabled;
                const slot = try pool.getSlot(handle);
                if (!slot.close_started) {
                    slot.close_started = true;
                    slot.close_deadline_ms = now_ms + CLOSE_NOTIFY_TIMEOUT_MS;
                }
                if (slot.close_deadline_ms) |deadline_ms| {
                    if (now_ms >= deadline_ms) return .timed_out;
                }

                const rc = c.mbedtls_ssl_close_notify(&slot.ssl);
                if (rc == 0) return .closed;
                if (rc == c.MBEDTLS_ERR_SSL_WANT_READ) return .want_read;
                if (rc == c.MBEDTLS_ERR_SSL_WANT_WRITE) return .want_write;

                slot.last_tls_err = rc;
                return .closed;
            },
        }
    }
};

fn bioSend(ctx_ptr: ?*anyopaque, buf: [*c]const u8, len: usize) callconv(.c) c_int {
    if (!tls_enabled) return -1;
    const raw = ctx_ptr orelse return c.MBEDTLS_ERR_NET_SEND_FAILED;
    const bio: *BioContext = @ptrCast(@alignCast(raw));
    bio.want_write = false;

    switch (bio.backend) {
        .none => return c.MBEDTLS_ERR_NET_SEND_FAILED,
        .fd => |fd| {
            const res = sys.writeSocket(fd, buf[0..len]) catch return c.MBEDTLS_ERR_NET_SEND_FAILED;
            return switch (res) {
                .Ok => |n| @intCast(n),
                .WouldBlock => {
                    bio.want_write = true;
                    return c.MBEDTLS_ERR_SSL_WANT_WRITE;
                },
                .BrokenPipe, .Reset => c.MBEDTLS_ERR_NET_CONN_RESET,
            };
        },
        .ring => |pair| {
            const n = pair.tx.write(buf[0..len]);
            if (n == 0) {
                bio.want_write = true;
                return c.MBEDTLS_ERR_SSL_WANT_WRITE;
            }
            return @intCast(n);
        },
    }
}

fn bioRecv(ctx_ptr: ?*anyopaque, buf: [*c]u8, len: usize) callconv(.c) c_int {
    if (!tls_enabled) return -1;
    const raw = ctx_ptr orelse return c.MBEDTLS_ERR_NET_RECV_FAILED;
    const bio: *BioContext = @ptrCast(@alignCast(raw));
    bio.want_read = false;

    switch (bio.backend) {
        .none => return c.MBEDTLS_ERR_NET_RECV_FAILED,
        .fd => |fd| {
            const res = sys.readSocket(fd, buf[0..len]) catch return c.MBEDTLS_ERR_NET_RECV_FAILED;
            return switch (res) {
                .Ok => |n| @intCast(n),
                .Eof => 0,
                .WouldBlock => {
                    bio.want_read = true;
                    return c.MBEDTLS_ERR_SSL_WANT_READ;
                },
                .Reset => c.MBEDTLS_ERR_NET_CONN_RESET,
            };
        },
        .ring => |pair| {
            const n = pair.rx.read(buf[0..len]);
            if (n == 0) {
                if (pair.rx.eof) return 0;
                bio.want_read = true;
                return c.MBEDTLS_ERR_SSL_WANT_READ;
            }
            return @intCast(n);
        },
    }
}
