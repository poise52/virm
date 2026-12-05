//! Shadowsocks-2022 (SIP022) Pure-Zig Protocol Codec
//!
//! Supported methods:
//!   - 2022-blake3-aes-128-gcm (16B PSK / 16B salt)
//!   - 2022-blake3-aes-256-gcm (32B PSK / 32B salt)
//!   - 2022-blake3-chacha20-poly1305 (32B PSK / 32B salt)

const std = @import("std");
const crypto = std.crypto;
const addr_mod = @import("../core/address.zig");

const Aes128Gcm = crypto.aead.aes_gcm.Aes128Gcm;
const Aes256Gcm = crypto.aead.aes_gcm.Aes256Gcm;
const ChaCha20Poly1305 = crypto.aead.chacha_poly.ChaCha20Poly1305;
const XChaCha20Poly1305 = crypto.aead.chacha_poly.XChaCha20Poly1305;
const Aes128 = crypto.core.aes.Aes128;
const Aes256 = crypto.core.aes.Aes256;
const Blake3 = crypto.hash.Blake3;

pub const Endpoint = addr_mod.Endpoint;
pub const Address = addr_mod.Address;
pub const DomainName = addr_mod.DomainName;

pub const MAX_KEY_LEN: usize = 32;
pub const MAX_SALT_LEN: usize = 32;
pub const TAG_LEN: usize = 16;
pub const TCP_NONCE_LEN: usize = 12;
pub const XCHACHA_NONCE_LEN: usize = 24;
pub const UDP_HEADER_LEN: usize = 16;
pub const MAX_PADDING_LEN: usize = 900;
pub const MAX_CHUNK_LEN: usize = 65535;
pub const TIMESTAMP_TOLERANCE_SEC: i64 = 30;
pub const CLIENT_FIXED_HEADER_LEN: usize = 1 + 8 + 2;
pub const KDF_CONTEXT: []const u8 = "shadowsocks 2022 session subkey";

pub const StreamType = enum(u8) {
    client = 0,
    server = 1,
};

pub const Method = enum {
    aes_128_gcm,
    aes_256_gcm,
    chacha20_poly1305,

    pub fn fromString(name: []const u8) ?Method {
        if (std.mem.eql(u8, name, "2022-blake3-aes-128-gcm")) return .aes_128_gcm;
        if (std.mem.eql(u8, name, "2022-blake3-aes-256-gcm")) return .aes_256_gcm;
        if (std.mem.eql(u8, name, "2022-blake3-chacha20-poly1305")) return .chacha20_poly1305;
        return null;
    }

    pub fn toString(self: Method) []const u8 {
        return switch (self) {
            .aes_128_gcm => "2022-blake3-aes-128-gcm",
            .aes_256_gcm => "2022-blake3-aes-256-gcm",
            .chacha20_poly1305 => "2022-blake3-chacha20-poly1305",
        };
    }

    pub fn keyLen(self: Method) usize {
        return switch (self) {
            .aes_128_gcm => 16,
            .aes_256_gcm => 32,
            .chacha20_poly1305 => 32,
        };
    }

    pub fn saltLen(self: Method) usize {
        return self.keyLen();
    }

    pub fn isAes(self: Method) bool {
        return switch (self) {
            .aes_128_gcm, .aes_256_gcm => true,
            .chacha20_poly1305 => false,
        };
    }
};

pub const Error = error{
    InvalidMethod,
    InvalidPskLength,
    InvalidBase64,
    InvalidStreamType,
    InvalidTimestamp,
    InvalidPaddingLength,
    InvalidChunkLength,
    InvalidVariableHeaderLength,
    InvalidAddress,
    SaltMismatch,
    ReplayDetected,
    AuthenticationFailed,
    BufferTooSmall,
    UnexpectedEof,
    NonceOverflow,
};

pub const Psk = struct {
    method: Method,
    bytes: [MAX_KEY_LEN]u8 = @splat(0),
    len: u8,

    pub fn init(method: Method, raw_key: []const u8) Error!Psk {
        const expected = method.keyLen();
        if (raw_key.len != expected) return error.InvalidPskLength;
        var psk: Psk = .{
            .method = method,
            .len = @intCast(expected),
        };
        @memcpy(psk.bytes[0..expected], raw_key);
        return psk;
    }

    pub fn fromBase64(method: Method, b64: []const u8) Error!Psk {
        const expected = method.keyLen();
        const decoder = std.base64.standard.Decoder;
        const decoded_len = decoder.calcSizeForSlice(b64) catch return error.InvalidBase64;
        if (decoded_len != expected) return error.InvalidPskLength;
        var psk: Psk = .{
            .method = method,
            .len = @intCast(expected),
        };
        decoder.decode(psk.bytes[0..expected], b64) catch return error.InvalidBase64;
        return psk;
    }

    pub fn slice(self: *const Psk) []const u8 {
        return self.bytes[0..self.len];
    }
};

/// Derives a session subkey using BLAKE3 KDF with `"shadowsocks 2022 session subkey"` and `psk || salt`.
pub fn deriveSessionSubkey(method: Method, psk: []const u8, salt: []const u8, out: []u8) Error!void {
    const klen = method.keyLen();
    if (psk.len != klen) return error.InvalidPskLength;
    if (out.len < klen) return error.BufferTooSmall;
    var kdf = Blake3.initKdf(KDF_CONTEXT, .{});
    kdf.update(psk);
    kdf.update(salt);
    kdf.final(out[0..klen]);
}

/// Increments a 96-bit little-endian nonce by 1.
pub fn incrementNonce(nonce: *[TCP_NONCE_LEN]u8) Error!void {
    var carry: u8 = 1;
    for (nonce) |*b| {
        const sum, const ov = @addWithOverflow(b.*, carry);
        b.* = sum;
        carry = ov;
        if (carry == 0) return;
    }
    return error.NonceOverflow;
}

fn timingSafeEqlSlice(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    var diff: u8 = 0;
    for (a, b) |x, y| {
        diff |= x ^ y;
    }
    return diff == 0;
}

/// Validates that `packet_ts` is within `+- TIMESTAMP_TOLERANCE_SEC` of `now_sec`.
pub fn validateTimestamp(packet_ts: u64, now_sec: i64) Error!void {
    if (now_sec < 0) return error.InvalidTimestamp;
    if (packet_ts > std.math.maxInt(i64)) return error.InvalidTimestamp;
    const ts: i64 = @intCast(packet_ts);
    const diff = ts - now_sec;
    if (diff < -TIMESTAMP_TOLERANCE_SEC or diff > TIMESTAMP_TOLERANCE_SEC) {
        return error.InvalidTimestamp;
    }
}

/// Bounded zero-allocation salt replay filter using a 4-way set-associative table.
pub fn ReplayFilter(comptime capacity: usize) type {
    comptime {
        if (capacity == 0 or capacity % 4 != 0) {
            @compileError("ReplayFilter capacity must be a non-zero multiple of 4");
        }
    }
    const num_buckets = capacity / 4;

    return struct {
        const Self = @This();

        const Entry = struct {
            salt: [MAX_SALT_LEN]u8 = @splat(0),
            salt_len: u8 = 0,
            timestamp: u64 = 0,
            occupied: bool = false,
        };

        entries: [capacity]Entry = @splat(.{}),

        pub fn checkAndInsert(self: *Self, salt: []const u8, packet_ts: u64, now_sec: i64) Error!void {
            try validateTimestamp(packet_ts, now_sec);
            if (salt.len == 0 or salt.len > MAX_SALT_LEN) return error.SaltMismatch;

            var h_buf: [8]u8 = @splat(0);
            const copy_len = @min(salt.len, 8);
            @memcpy(h_buf[0..copy_len], salt[0..copy_len]);
            const h = std.mem.readInt(u64, &h_buf, .little);
            const bucket_base = (@as(usize, @truncate(h)) % num_buckets) * 4;
            const expire_before: i64 = now_sec - TIMESTAMP_TOLERANCE_SEC;

            var evict_idx: ?usize = null;
            var oldest_ts: u64 = std.math.maxInt(u64);
            var oldest_idx: usize = bucket_base;

            for (0..4) |way| {
                const idx = bucket_base + way;
                const entry = &self.entries[idx];
                if (!entry.occupied) {
                    if (evict_idx == null) evict_idx = idx;
                    continue;
                }
                if (entry.salt_len == salt.len and
                    timingSafeEqlSlice(entry.salt[0..salt.len], salt))
                {
                    return error.ReplayDetected;
                }
                const entry_ts: i64 = if (entry.timestamp <= std.math.maxInt(i64)) @intCast(entry.timestamp) else std.math.maxInt(i64);
                if (entry_ts < expire_before) {
                    if (evict_idx == null) evict_idx = idx;
                } else if (entry.timestamp < oldest_ts) {
                    oldest_ts = entry.timestamp;
                    oldest_idx = idx;
                }
            }

            const target_idx = evict_idx orelse oldest_idx;
            var slot = &self.entries[target_idx];
            slot.occupied = true;
            slot.salt_len = @intCast(salt.len);
            slot.timestamp = packet_ts;
            @memcpy(slot.salt[0..salt.len], salt);
        }

        pub fn clear(self: *Self) void {
            self.entries = @splat(.{});
        }
    };
}

pub const DefaultReplayFilter = ReplayFilter(512);

/// 64-bit sliding window anti-replay tracker for UDP `packet_id`.
pub const UdpReplayWindow = struct {
    highest_id: u64 = 0,
    bitmap: u64 = 0,
    initialized: bool = false,

    pub fn checkAndUpdate(self: *UdpReplayWindow, packet_id: u64) Error!void {
        if (!self.initialized) {
            self.initialized = true;
            self.highest_id = packet_id;
            self.bitmap = 1;
            return;
        }
        if (packet_id > self.highest_id) {
            const shift = packet_id - self.highest_id;
            if (shift >= 64) {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << @intCast(shift)) | 1;
            }
            self.highest_id = packet_id;
            return;
        }
        const delta = self.highest_id - packet_id;
        if (delta >= 64) return error.ReplayDetected;
        const mask = @as(u64, 1) << @intCast(delta);
        if ((self.bitmap & mask) != 0) return error.ReplayDetected;
        self.bitmap |= mask;
    }
};

fn aeadEncrypt(
    method: Method,
    key: []const u8,
    nonce: [TCP_NONCE_LEN]u8,
    ad: []const u8,
    plaintext: []const u8,
    ciphertext: []u8,
    tag: *[TAG_LEN]u8,
) void {
    switch (method) {
        .aes_128_gcm => Aes128Gcm.encrypt(ciphertext, tag, plaintext, ad, nonce, key[0..16].*),
        .aes_256_gcm => Aes256Gcm.encrypt(ciphertext, tag, plaintext, ad, nonce, key[0..32].*),
        .chacha20_poly1305 => ChaCha20Poly1305.encrypt(ciphertext, tag, plaintext, ad, nonce, key[0..32].*),
    }
}

fn aeadDecrypt(
    method: Method,
    key: []const u8,
    nonce: [TCP_NONCE_LEN]u8,
    ad: []const u8,
    plaintext: []u8,
    ciphertext: []const u8,
    tag: [TAG_LEN]u8,
) Error!void {
    switch (method) {
        .aes_128_gcm => Aes128Gcm.decrypt(plaintext, ciphertext, tag, ad, nonce, key[0..16].*) catch return error.AuthenticationFailed,
        .aes_256_gcm => Aes256Gcm.decrypt(plaintext, ciphertext, tag, ad, nonce, key[0..32].*) catch return error.AuthenticationFailed,
        .chacha20_poly1305 => ChaCha20Poly1305.decrypt(plaintext, ciphertext, tag, ad, nonce, key[0..32].*) catch return error.AuthenticationFailed,
    }
}

pub const ClientRequestResult = struct {
    endpoint: Endpoint,
    timestamp: u64,
    salt: [MAX_SALT_LEN]u8,
    salt_len: u8,
    subkey: [MAX_KEY_LEN]u8,
    initial_payload_len: usize,
    consumed: usize,
    next_nonce: [TCP_NONCE_LEN]u8,
};

pub const ServerResponseHeader = struct {
    timestamp: u64,
    subkey: [MAX_KEY_LEN]u8,
    initial_payload_len: u16,
    consumed: usize,
    next_nonce: [TCP_NONCE_LEN]u8,
};

/// Encodes a Shadowsocks-2022 TCP client request (salt + fixed header + variable header).
pub fn encodeClientRequest(
    psk: *const Psk,
    salt: []const u8,
    timestamp: u64,
    target: Endpoint,
    padding: []const u8,
    initial_payload: []const u8,
    out: []u8,
) Error!usize {
    const slen = psk.method.saltLen();
    if (salt.len != slen) return error.SaltMismatch;
    if (padding.len > MAX_PADDING_LEN) return error.InvalidPaddingLength;

    const addr_len = target.socks5WireLen();
    const var_len_usize = addr_len + 2 + padding.len + initial_payload.len;
    if (var_len_usize > MAX_CHUNK_LEN) return error.InvalidVariableHeaderLength;
    const var_len: u16 = @intCast(var_len_usize);

    const total_len = slen + (CLIENT_FIXED_HEADER_LEN + TAG_LEN) + (var_len_usize + TAG_LEN);
    if (out.len < total_len) return error.BufferTooSmall;

    @memcpy(out[0..slen], salt);

    var subkey: [MAX_KEY_LEN]u8 = @splat(0);
    try deriveSessionSubkey(psk.method, psk.slice(), salt, &subkey);
    defer crypto.secureZero(u8, &subkey);

    var nonce: [TCP_NONCE_LEN]u8 = @splat(0);

    var fixed_pt: [CLIENT_FIXED_HEADER_LEN]u8 = undefined;
    fixed_pt[0] = @backingInt(StreamType.client);
    std.mem.writeInt(u64, fixed_pt[1..9], timestamp, .big);
    std.mem.writeInt(u16, fixed_pt[9..11], var_len, .big);

    const fixed_ct_off = slen;
    const fixed_tag_off = fixed_ct_off + CLIENT_FIXED_HEADER_LEN;
    aeadEncrypt(
        psk.method,
        subkey[0..slen],
        nonce,
        &.{},
        &fixed_pt,
        out[fixed_ct_off..fixed_tag_off],
        out[fixed_tag_off..][0..TAG_LEN],
    );
    try incrementNonce(&nonce);

    const var_ct_off = fixed_tag_off + TAG_LEN;
    var idx = var_ct_off;
    const written_addr = target.encodeSocks5(out[idx..]) catch return error.InvalidAddress;
    idx += written_addr;
    std.mem.writeInt(u16, out[idx..][0..2], @intCast(padding.len), .big);
    idx += 2;
    if (padding.len > 0) {
        @memcpy(out[idx .. idx + padding.len], padding);
        idx += padding.len;
    }
    if (initial_payload.len > 0) {
        @memcpy(out[idx .. idx + initial_payload.len], initial_payload);
        idx += initial_payload.len;
    }

    const var_tag_off = var_ct_off + var_len_usize;
    aeadEncrypt(
        psk.method,
        subkey[0..slen],
        nonce,
        &.{},
        out[var_ct_off..var_tag_off],
        out[var_ct_off..var_tag_off],
        out[var_tag_off..][0..TAG_LEN],
    );

    return total_len;
}

/// Decodes and authenticates a Shadowsocks-2022 TCP client request.
/// Checks timestamp window (`+- 30s`) and optional `replay_filter` before returning.
pub fn decodeClientRequest(
    psk: *const Psk,
    data: []const u8,
    now_sec: i64,
    replay_filter: anytype,
    payload_out: []u8,
) Error!ClientRequestResult {
    const slen = psk.method.saltLen();
    const fixed_total = slen + CLIENT_FIXED_HEADER_LEN + TAG_LEN;
    if (data.len < fixed_total) return error.UnexpectedEof;

    const salt = data[0..slen];
    var subkey: [MAX_KEY_LEN]u8 = @splat(0);
    errdefer crypto.secureZero(u8, &subkey);
    try deriveSessionSubkey(psk.method, psk.slice(), salt, &subkey);

    var nonce: [TCP_NONCE_LEN]u8 = @splat(0);
    var fixed_pt: [CLIENT_FIXED_HEADER_LEN]u8 = undefined;
    const fixed_ct = data[slen .. slen + CLIENT_FIXED_HEADER_LEN];
    const fixed_tag = data[slen + CLIENT_FIXED_HEADER_LEN ..][0..TAG_LEN].*;
    try aeadDecrypt(psk.method, subkey[0..slen], nonce, &.{}, &fixed_pt, fixed_ct, fixed_tag);
    try incrementNonce(&nonce);

    if (fixed_pt[0] != @backingInt(StreamType.client)) return error.InvalidStreamType;
    const timestamp = std.mem.readInt(u64, fixed_pt[1..9], .big);
    const var_len = std.mem.readInt(u16, fixed_pt[9..11], .big);
    if (var_len < 7) return error.InvalidVariableHeaderLength;

    const total_len = fixed_total + @as(usize, var_len) + TAG_LEN;
    if (data.len < total_len) return error.UnexpectedEof;

    if (@TypeOf(replay_filter) != @TypeOf(null)) {
        try replay_filter.checkAndInsert(salt, timestamp, now_sec);
    } else {
        try validateTimestamp(timestamp, now_sec);
    }

    var var_stack: [4096]u8 = undefined;
    if (var_len > var_stack.len and payload_out.len < var_len) return error.BufferTooSmall;
    const var_pt_buf = if (var_len <= var_stack.len) var_stack[0..var_len] else payload_out[0..var_len];

    const var_ct = data[fixed_total .. fixed_total + var_len];
    const var_tag = data[fixed_total + var_len ..][0..TAG_LEN].*;
    try aeadDecrypt(psk.method, subkey[0..slen], nonce, &.{}, var_pt_buf, var_ct, var_tag);
    try incrementNonce(&nonce);

    const addr_res = Endpoint.decodeSocks5(var_pt_buf) catch return error.InvalidAddress;
    var idx = addr_res.consumed;
    if (idx + 2 > var_len) return error.InvalidVariableHeaderLength;
    const padding_len = std.mem.readInt(u16, var_pt_buf[idx..][0..2], .big);
    idx += 2;
    if (padding_len > MAX_PADDING_LEN) return error.InvalidPaddingLength;
    if (idx + padding_len > var_len) return error.InvalidVariableHeaderLength;
    idx += padding_len;

    const init_len = var_len - idx;
    if (init_len > payload_out.len) return error.BufferTooSmall;
    if (init_len > 0) {
        if (var_pt_buf.ptr == payload_out.ptr) {
            std.mem.copyForwards(u8, payload_out[0..init_len], var_pt_buf[idx .. idx + init_len]);
        } else {
            @memcpy(payload_out[0..init_len], var_pt_buf[idx .. idx + init_len]);
        }
    }

    var res_salt: [MAX_SALT_LEN]u8 = @splat(0);
    @memcpy(res_salt[0..slen], salt);

    return .{
        .endpoint = addr_res.endpoint,
        .timestamp = timestamp,
        .salt = res_salt,
        .salt_len = @intCast(slen),
        .subkey = subkey,
        .initial_payload_len = init_len,
        .consumed = total_len,
        .next_nonce = nonce,
    };
}

/// Encodes a Shadowsocks-2022 TCP server response header and optional initial payload chunk.
pub fn encodeServerResponse(
    psk: *const Psk,
    resp_salt: []const u8,
    req_salt: []const u8,
    timestamp: u64,
    initial_payload: []const u8,
    out: []u8,
) Error!usize {
    const slen = psk.method.saltLen();
    if (resp_salt.len != slen or req_salt.len != slen) return error.SaltMismatch;
    if (initial_payload.len > MAX_CHUNK_LEN) return error.InvalidChunkLength;

    const fixed_pt_len = 1 + 8 + slen + 2;
    const init_chunk_total = if (initial_payload.len > 0) initial_payload.len + TAG_LEN else 0;
    const total_len = slen + fixed_pt_len + TAG_LEN + init_chunk_total;
    if (out.len < total_len) return error.BufferTooSmall;

    @memcpy(out[0..slen], resp_salt);

    var subkey: [MAX_KEY_LEN]u8 = @splat(0);
    try deriveSessionSubkey(psk.method, psk.slice(), resp_salt, &subkey);
    defer crypto.secureZero(u8, &subkey);

    var nonce: [TCP_NONCE_LEN]u8 = @splat(0);

    var fixed_pt: [1 + 8 + MAX_SALT_LEN + 2]u8 = undefined;
    fixed_pt[0] = @backingInt(StreamType.server);
    std.mem.writeInt(u64, fixed_pt[1..9], timestamp, .big);
    @memcpy(fixed_pt[9 .. 9 + slen], req_salt);
    std.mem.writeInt(u16, fixed_pt[9 + slen ..][0..2], @intCast(initial_payload.len), .big);

    const fixed_ct_off = slen;
    const fixed_tag_off = fixed_ct_off + fixed_pt_len;
    aeadEncrypt(
        psk.method,
        subkey[0..slen],
        nonce,
        &.{},
        fixed_pt[0..fixed_pt_len],
        out[fixed_ct_off..fixed_tag_off],
        out[fixed_tag_off..][0..TAG_LEN],
    );
    try incrementNonce(&nonce);

    if (initial_payload.len > 0) {
        const init_ct_off = fixed_tag_off + TAG_LEN;
        const init_tag_off = init_ct_off + initial_payload.len;
        aeadEncrypt(
            psk.method,
            subkey[0..slen],
            nonce,
            &.{},
            initial_payload,
            out[init_ct_off..init_tag_off],
            out[init_tag_off..][0..TAG_LEN],
        );
    }

    return total_len;
}

/// Decodes and validates a Shadowsocks-2022 TCP server response fixed header.
pub fn decodeServerResponseHeader(
    psk: *const Psk,
    expected_req_salt: []const u8,
    data: []const u8,
    now_sec: i64,
) Error!ServerResponseHeader {
    const slen = psk.method.saltLen();
    if (expected_req_salt.len != slen) return error.SaltMismatch;
    const fixed_pt_len = 1 + 8 + slen + 2;
    const total_len = slen + fixed_pt_len + TAG_LEN;
    if (data.len < total_len) return error.UnexpectedEof;

    const resp_salt = data[0..slen];
    var subkey: [MAX_KEY_LEN]u8 = @splat(0);
    errdefer crypto.secureZero(u8, &subkey);
    try deriveSessionSubkey(psk.method, psk.slice(), resp_salt, &subkey);

    var nonce: [TCP_NONCE_LEN]u8 = @splat(0);
    var fixed_pt: [1 + 8 + MAX_SALT_LEN + 2]u8 = undefined;
    const fixed_ct = data[slen .. slen + fixed_pt_len];
    const fixed_tag = data[slen + fixed_pt_len ..][0..TAG_LEN].*;
    try aeadDecrypt(psk.method, subkey[0..slen], nonce, &.{}, fixed_pt[0..fixed_pt_len], fixed_ct, fixed_tag);
    try incrementNonce(&nonce);

    if (fixed_pt[0] != @backingInt(StreamType.server)) return error.InvalidStreamType;
    const timestamp = std.mem.readInt(u64, fixed_pt[1..9], .big);
    try validateTimestamp(timestamp, now_sec);

    if (!timingSafeEqlSlice(fixed_pt[9 .. 9 + slen], expected_req_salt)) {
        return error.SaltMismatch;
    }

    const init_len = std.mem.readInt(u16, fixed_pt[9 + slen ..][0..2], .big);
    return .{
        .timestamp = timestamp,
        .subkey = subkey,
        .initial_payload_len = init_len,
        .consumed = total_len,
        .next_nonce = nonce,
    };
}

/// Encodes a single TCP AEAD chunk `[len:2+tag:16][payload:len+tag:16]`.
pub fn encodeChunk(
    method: Method,
    subkey: []const u8,
    nonce: *[TCP_NONCE_LEN]u8,
    payload: []const u8,
    out: []u8,
) Error!usize {
    if (payload.len == 0 or payload.len > MAX_CHUNK_LEN) return error.InvalidChunkLength;
    const needed = 2 + TAG_LEN + payload.len + TAG_LEN;
    if (out.len < needed) return error.BufferTooSmall;

    var len_buf: [2]u8 = undefined;
    std.mem.writeInt(u16, &len_buf, @intCast(payload.len), .big);
    aeadEncrypt(method, subkey, nonce.*, &.{}, &len_buf, out[0..2], out[2..][0..TAG_LEN]);
    try incrementNonce(nonce);

    const payload_off = 2 + TAG_LEN;
    aeadEncrypt(
        method,
        subkey,
        nonce.*,
        &.{},
        payload,
        out[payload_off .. payload_off + payload.len],
        out[payload_off + payload.len ..][0..TAG_LEN],
    );
    try incrementNonce(nonce);
    return needed;
}

/// Decodes a 2-byte chunk length header (`2 + TAG_LEN` bytes).
pub fn decodeChunkLen(
    method: Method,
    subkey: []const u8,
    nonce: *[TCP_NONCE_LEN]u8,
    data: []const u8,
) Error!u16 {
    if (data.len < 2 + TAG_LEN) return error.UnexpectedEof;
    var len_buf: [2]u8 = undefined;
    try aeadDecrypt(method, subkey, nonce.*, &.{}, &len_buf, data[0..2], data[2..][0..TAG_LEN].*);
    try incrementNonce(nonce);
    const chunk_len = std.mem.readInt(u16, &len_buf, .big);
    if (chunk_len == 0) return error.InvalidChunkLength;
    return chunk_len;
}

/// Decodes a chunk payload (`chunk_len + TAG_LEN` bytes) into `out`.
pub fn decodeChunkPayload(
    method: Method,
    subkey: []const u8,
    nonce: *[TCP_NONCE_LEN]u8,
    chunk_len: u16,
    data: []const u8,
    out: []u8,
) Error!usize {
    const clen: usize = chunk_len;
    if (clen == 0) return error.InvalidChunkLength;
    if (data.len < clen + TAG_LEN) return error.UnexpectedEof;
    if (out.len < clen) return error.BufferTooSmall;
    try aeadDecrypt(method, subkey, nonce.*, &.{}, out[0..clen], data[0..clen], data[clen..][0..TAG_LEN].*);
    try incrementNonce(nonce);
    return clen;
}

pub const UdpPacket = struct {
    session_id: u64,
    packet_id: u64,
    stream_type: StreamType,
    timestamp: u64,
    client_session_id: u64 = 0,
    endpoint: Endpoint,
    padding_len: u16 = 0,
    payload: []const u8,
};

fn aesEcbEncryptBlock(method: Method, key: []const u8, out: *[16]u8, in: *const [16]u8) void {
    switch (method) {
        .aes_128_gcm => {
            const ctx = Aes128.initEnc(key[0..16].*);
            ctx.encrypt(out, in);
        },
        .aes_256_gcm => {
            const ctx = Aes256.initEnc(key[0..32].*);
            ctx.encrypt(out, in);
        },
        .chacha20_poly1305 => unreachable,
    }
}

fn aesEcbDecryptBlock(method: Method, key: []const u8, out: *[16]u8, in: *const [16]u8) void {
    switch (method) {
        .aes_128_gcm => {
            const ctx = Aes128.initDec(key[0..16].*);
            ctx.decrypt(out, in);
        },
        .aes_256_gcm => {
            const ctx = Aes256.initDec(key[0..32].*);
            ctx.decrypt(out, in);
        },
        .chacha20_poly1305 => unreachable,
    }
}

fn writeUdpBody(pkt: UdpPacket, padding: []const u8, out: []u8) Error!usize {
    if (padding.len > MAX_PADDING_LEN) return error.InvalidPaddingLength;
    const extra_cid: usize = if (pkt.stream_type == .server) 8 else 0;
    const addr_len = pkt.endpoint.socks5WireLen();
    const body_len = 1 + 8 + extra_cid + 2 + padding.len + addr_len + pkt.payload.len;
    if (out.len < body_len) return error.BufferTooSmall;

    var idx: usize = 0;
    out[idx] = @backingInt(pkt.stream_type);
    idx += 1;
    std.mem.writeInt(u64, out[idx..][0..8], pkt.timestamp, .big);
    idx += 8;
    if (pkt.stream_type == .server) {
        std.mem.writeInt(u64, out[idx..][0..8], pkt.client_session_id, .big);
        idx += 8;
    }
    std.mem.writeInt(u16, out[idx..][0..2], @intCast(padding.len), .big);
    idx += 2;
    if (padding.len > 0) {
        @memcpy(out[idx .. idx + padding.len], padding);
        idx += padding.len;
    }
    const written_addr = pkt.endpoint.encodeSocks5(out[idx..]) catch return error.InvalidAddress;
    idx += written_addr;
    if (pkt.payload.len > 0) {
        @memcpy(out[idx .. idx + pkt.payload.len], pkt.payload);
        idx += pkt.payload.len;
    }
    return idx;
}

fn parseUdpBody(session_id: u64, packet_id: u64, body: []const u8, now_sec: i64) Error!UdpPacket {
    if (body.len < 1 + 8 + 2) return error.UnexpectedEof;
    const stype_raw = body[0];
    const stype: StreamType = switch (stype_raw) {
        0 => .client,
        1 => .server,
        else => return error.InvalidStreamType,
    };
    const timestamp = std.mem.readInt(u64, body[1..9], .big);
    try validateTimestamp(timestamp, now_sec);

    var idx: usize = 9;
    var client_session_id: u64 = 0;
    if (stype == .server) {
        if (body.len < idx + 8 + 2) return error.UnexpectedEof;
        client_session_id = std.mem.readInt(u64, body[idx..][0..8], .big);
        idx += 8;
    }

    if (body.len < idx + 2) return error.UnexpectedEof;
    const padding_len = std.mem.readInt(u16, body[idx..][0..2], .big);
    idx += 2;
    if (padding_len > MAX_PADDING_LEN) return error.InvalidPaddingLength;
    if (body.len < idx + padding_len) return error.UnexpectedEof;
    idx += padding_len;

    const addr_res = Endpoint.decodeSocks5(body[idx..]) catch return error.InvalidAddress;
    idx += addr_res.consumed;

    return .{
        .session_id = session_id,
        .packet_id = packet_id,
        .stream_type = stype,
        .timestamp = timestamp,
        .client_session_id = client_session_id,
        .endpoint = addr_res.endpoint,
        .padding_len = padding_len,
        .payload = body[idx..],
    };
}

/// Encodes a Shadowsocks-2022 UDP packet.
/// For ChaCha20-Poly1305, `chacha_nonce` must be provided (24 bytes).
pub fn encodeUdpPacket(
    psk: *const Psk,
    pkt: UdpPacket,
    padding: []const u8,
    chacha_nonce: ?[XCHACHA_NONCE_LEN]u8,
    out: []u8,
) Error!usize {
    const extra_cid: usize = if (pkt.stream_type == .server) 8 else 0;
    const body_len = 1 + 8 + extra_cid + 2 + padding.len + pkt.endpoint.socks5WireLen() + pkt.payload.len;

    if (psk.method.isAes()) {
        const total_len = UDP_HEADER_LEN + body_len + TAG_LEN;
        if (out.len < total_len) return error.BufferTooSmall;

        var header: [UDP_HEADER_LEN]u8 = undefined;
        std.mem.writeInt(u64, header[0..8], pkt.session_id, .big);
        std.mem.writeInt(u64, header[8..16], pkt.packet_id, .big);

        aesEcbEncryptBlock(psk.method, psk.slice(), out[0..16], &header);

        var subkey: [MAX_KEY_LEN]u8 = @splat(0);
        try deriveSessionSubkey(psk.method, psk.slice(), header[0..8], &subkey);
        defer crypto.secureZero(u8, &subkey);

        const body_off = UDP_HEADER_LEN;
        const written_body = try writeUdpBody(pkt, padding, out[body_off..]);
        const tag_off = body_off + written_body;
        const nonce: [TCP_NONCE_LEN]u8 = header[4..16].*;
        aeadEncrypt(
            psk.method,
            subkey[0..psk.method.keyLen()],
            nonce,
            &.{},
            out[body_off..tag_off],
            out[body_off..tag_off],
            out[tag_off..][0..TAG_LEN],
        );
        return total_len;
    } else {
        const nonce = chacha_nonce orelse return error.InvalidMethod;
        const pt_len = UDP_HEADER_LEN + body_len;
        const total_len = XCHACHA_NONCE_LEN + pt_len + TAG_LEN;
        if (out.len < total_len) return error.BufferTooSmall;

        @memcpy(out[0..XCHACHA_NONCE_LEN], &nonce);
        const pt_off = XCHACHA_NONCE_LEN;
        std.mem.writeInt(u64, out[pt_off..][0..8], pkt.session_id, .big);
        std.mem.writeInt(u64, out[pt_off + 8 ..][0..8], pkt.packet_id, .big);
        _ = try writeUdpBody(pkt, padding, out[pt_off + UDP_HEADER_LEN ..]);

        const tag_off = pt_off + pt_len;
        XChaCha20Poly1305.encrypt(
            out[pt_off..tag_off],
            out[tag_off..][0..TAG_LEN],
            out[pt_off..tag_off],
            &.{},
            nonce,
            psk.bytes[0..32].*,
        );
        return total_len;
    }
}

/// Decodes and authenticates a Shadowsocks-2022 UDP packet into `out_buf`.
/// `pkt.payload` slices into `out_buf`.
pub fn decodeUdpPacket(
    psk: *const Psk,
    data: []const u8,
    now_sec: i64,
    out_buf: []u8,
) Error!UdpPacket {
    if (psk.method.isAes()) {
        if (data.len < UDP_HEADER_LEN + 1 + 8 + 2 + TAG_LEN) return error.UnexpectedEof;

        var header: [UDP_HEADER_LEN]u8 = undefined;
        aesEcbDecryptBlock(psk.method, psk.slice(), &header, data[0..16]);

        const session_id = std.mem.readInt(u64, header[0..8], .big);
        const packet_id = std.mem.readInt(u64, header[8..16], .big);

        var subkey: [MAX_KEY_LEN]u8 = @splat(0);
        try deriveSessionSubkey(psk.method, psk.slice(), header[0..8], &subkey);
        defer crypto.secureZero(u8, &subkey);

        const body_len = data.len - UDP_HEADER_LEN - TAG_LEN;
        if (out_buf.len < body_len) return error.BufferTooSmall;

        const nonce: [TCP_NONCE_LEN]u8 = header[4..16].*;
        try aeadDecrypt(
            psk.method,
            subkey[0..psk.method.keyLen()],
            nonce,
            &.{},
            out_buf[0..body_len],
            data[UDP_HEADER_LEN .. UDP_HEADER_LEN + body_len],
            data[UDP_HEADER_LEN + body_len ..][0..TAG_LEN].*,
        );

        return parseUdpBody(session_id, packet_id, out_buf[0..body_len], now_sec);
    } else {
        if (data.len < XCHACHA_NONCE_LEN + UDP_HEADER_LEN + 1 + 8 + 2 + TAG_LEN) return error.UnexpectedEof;

        const nonce: [XCHACHA_NONCE_LEN]u8 = data[0..XCHACHA_NONCE_LEN].*;
        const pt_len = data.len - XCHACHA_NONCE_LEN - TAG_LEN;
        if (out_buf.len < pt_len) return error.BufferTooSmall;

        XChaCha20Poly1305.decrypt(
            out_buf[0..pt_len],
            data[XCHACHA_NONCE_LEN .. XCHACHA_NONCE_LEN + pt_len],
            data[XCHACHA_NONCE_LEN + pt_len ..][0..TAG_LEN].*,
            &.{},
            nonce,
            psk.bytes[0..32].*,
        ) catch return error.AuthenticationFailed;

        const session_id = std.mem.readInt(u64, out_buf[0..8], .big);
        const packet_id = std.mem.readInt(u64, out_buf[8..16], .big);
        return parseUdpBody(session_id, packet_id, out_buf[UDP_HEADER_LEN..pt_len], now_sec);
    }
}

test "ss2022 unit: method and psk parsing" {
    const m1 = Method.fromString("2022-blake3-aes-128-gcm").?;
    try std.testing.expectEqual(@as(usize, 16), m1.keyLen());
    try std.testing.expect(m1.isAes());

    const m2 = Method.fromString("2022-blake3-aes-256-gcm").?;
    try std.testing.expectEqual(@as(usize, 32), m2.keyLen());

    const m3 = Method.fromString("2022-blake3-chacha20-poly1305").?;
    try std.testing.expectEqual(@as(usize, 32), m3.keyLen());
    try std.testing.expect(!m3.isAes());

    try std.testing.expect(Method.fromString("aes-256-gcm") == null);

    var raw16: [16]u8 = undefined;
    for (&raw16, 0..) |*b, i| b.* = @intCast(i + 1);
    const psk = try Psk.init(.aes_128_gcm, &raw16);
    try std.testing.expectEqualSlices(u8, &raw16, psk.slice());

    var b64_buf: [24]u8 = undefined;
    const b64 = std.base64.standard.Encoder.encode(&b64_buf, &raw16);
    const psk_b64 = try Psk.fromBase64(.aes_128_gcm, b64);
    try std.testing.expectEqualSlices(u8, &raw16, psk_b64.slice());

    try std.testing.expectError(error.InvalidPskLength, Psk.init(.aes_256_gcm, &raw16));
}

test "ss2022 unit: nonce increment and timestamp validation" {
    var nonce: [TCP_NONCE_LEN]u8 = @splat(0);
    nonce[0] = 0xfe;
    try incrementNonce(&nonce);
    try std.testing.expectEqual(@as(u8, 0xff), nonce[0]);
    try incrementNonce(&nonce);
    try std.testing.expectEqual(@as(u8, 0x00), nonce[0]);
    try std.testing.expectEqual(@as(u8, 0x01), nonce[1]);

    var max_nonce: [TCP_NONCE_LEN]u8 = @splat(0xff);
    try std.testing.expectError(error.NonceOverflow, incrementNonce(&max_nonce));

    try validateTimestamp(1000, 1000);
    try validateTimestamp(1030, 1000);
    try validateTimestamp(970, 1000);
    try std.testing.expectError(error.InvalidTimestamp, validateTimestamp(1031, 1000));
    try std.testing.expectError(error.InvalidTimestamp, validateTimestamp(969, 1000));
}

test "ss2022 unit: udp replay window" {
    var win: UdpReplayWindow = .{};
    try win.checkAndUpdate(0);
    try std.testing.expectError(error.ReplayDetected, win.checkAndUpdate(0));
    try win.checkAndUpdate(2);
    try win.checkAndUpdate(1);
    try std.testing.expectError(error.ReplayDetected, win.checkAndUpdate(1));
    try win.checkAndUpdate(100);
    try std.testing.expectError(error.ReplayDetected, win.checkAndUpdate(36));
    try win.checkAndUpdate(99);
}
