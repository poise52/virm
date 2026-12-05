const std = @import("std");
const builtin = @import("builtin");

const crypto = std.crypto;
const Aes128Gcm = crypto.aead.aes_gcm.Aes128Gcm;
const Aes256Gcm = crypto.aead.aes_gcm.Aes256Gcm;
const ChaCha20Poly1305 = crypto.aead.chacha_poly.ChaCha20Poly1305;
const HkdfSha256 = crypto.kdf.hkdf.HkdfSha256;
const HmacSha256 = crypto.auth.hmac.sha2.HmacSha256;
const HmacSha512 = crypto.auth.hmac.sha2.HmacSha512;
const Sha256 = crypto.hash.sha2.Sha256;
const X25519 = crypto.dh.X25519;
const Ed25519 = crypto.sign.Ed25519;
pub const MLDSA65 = crypto.sign.mldsa.MLDSA65;

pub const MAX_TLS_PLAINTEXT_CHUNK: usize = 16123;
pub const TLS_RECORD_HEADER_LEN: usize = 5;
pub const TLS_HANDSHAKE_HEADER_LEN: usize = 4;
pub const MAX_RECORD_PAYLOAD_LEN: usize = 16384 + 256;
pub const MAX_HANDSHAKE_BUF_LEN: usize = 8192;
pub const MAX_SERVER_NAMES: usize = 8;
pub const MAX_SHORT_IDS: usize = 8;
pub const SHORT_ID_LEN: usize = 8;
pub const AUTH_KEY_LEN: usize = 32;

pub const TLS_AES_128_GCM_SHA256: u16 = 0x1301;
pub const TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

pub const PROTOCOL_VERSION_MAJOR: u8 = 1;
pub const PROTOCOL_VERSION_MINOR: u8 = 8;
pub const PROTOCOL_VERSION_PATCH: u8 = 0;

pub const BrowserFingerprint = enum {
    chrome,
    firefox,
};

pub const CipherSuite = enum(u16) {
    tls_aes_128_gcm_sha256 = TLS_AES_128_GCM_SHA256,
    tls_chacha20_poly1305_sha256 = TLS_CHACHA20_POLY1305_SHA256,
};

pub const RealityError = error{
    InvalidConfig,
    BufferTooSmall,
    RecordTooLarge,
    HandshakeFailed,
    AuthenticationFailed,
    CertificateVerifyFailed,
    UnsupportedCipherSuite,
    DecryptionFailed,
    InvalidRecord,
    UnexpectedMessage,
    InvalidState,
};

pub const RealityServerConfig = struct {
    private_key: [X25519.secret_length]u8,
    short_ids: []const [SHORT_ID_LEN]u8 = &.{},
    server_names: []const []const u8 = &.{},
    max_time_diff_sec: u64 = 60,
    mldsa65_keypair: ?MLDSA65.KeyPair = null,
};

pub const RealityClientConfig = struct {
    server_public_key: [X25519.public_length]u8,
    short_id: [SHORT_ID_LEN]u8 = @splat(0),
    server_name: []const u8 = "",
    fingerprint: BrowserFingerprint = .chrome,
    cipher_suite: CipherSuite = .tls_aes_128_gcm_sha256,
    mldsa65_public_key: ?MLDSA65.PublicKey = null,
};

pub const ServerHandshakeStep = union(enum) {
    need_more,
    write_data: usize,
    complete,
    fallback_to_dest: []const u8,
};

pub const ClientHandshakeStep = union(enum) {
    need_more,
    write_data: usize,
    complete,
};

pub const EncryptResult = struct {
    consumed: usize,
    written: usize,
};

pub const DecryptResult = union(enum) {
    need_more,
    data: struct {
        consumed: usize,
        written: usize,
    },
    eof,
};

const ContentType = enum(u8) {
    change_cipher_spec = 0x14,
    alert = 0x15,
    handshake = 0x16,
    application_data = 0x17,
    _,
};

const HandshakeType = enum(u8) {
    client_hello = 0x01,
    server_hello = 0x02,
    encrypted_extensions = 0x08,
    certificate = 0x0b,
    certificate_verify = 0x0f,
    finished = 0x14,
    _,
};

const ExtensionType = enum(u16) {
    server_name = 0x0000,
    supported_groups = 0x000a,
    signature_algorithms = 0x000d,
    application_layer_protocol_negotiation = 0x0010,
    supported_versions = 0x002b,
    psk_key_exchange_modes = 0x002d,
    key_share = 0x0033,
    _,
};

const ParsedClientHello = struct {
    handshake_start: usize,
    handshake_len: usize,
    session_id_offset: usize,
    random: [32]u8,
    session_id: [32]u8,
    client_pub: [32]u8,
    sni: []const u8,
    cipher_suite: CipherSuite,
};

const TrafficKeys = struct {
    cipher: CipherSuite,
    key: [32]u8,
    iv: [12]u8,
    seq: u64 = 0,

    fn fromSecret(cipher: CipherSuite, secret: [32]u8) TrafficKeys {
        var out: TrafficKeys = .{
            .cipher = cipher,
            .key = @splat(0),
            .iv = undefined,
            .seq = 0,
        };
        const key_len: usize = switch (cipher) {
            .tls_aes_128_gcm_sha256 => 16,
            .tls_chacha20_poly1305_sha256 => 32,
        };
        hkdfExpandLabel(out.key[0..key_len], secret, "key", "");
        hkdfExpandLabel(&out.iv, secret, "iv", "");
        return out;
    }

    fn computeNonce(self: *const TrafficKeys) [12]u8 {
        var nonce = self.iv;
        var seq_be: [8]u8 = undefined;
        std.mem.writeInt(u64, &seq_be, self.seq, .big);
        for (0..8) |i| {
            nonce[4 + i] ^= seq_be[i];
        }
        return nonce;
    }

    fn encryptRecord(
        self: *TrafficKeys,
        inner_type: ContentType,
        plaintext: []const u8,
        out: []u8,
    ) RealityError!usize {
        if (plaintext.len > MAX_RECORD_PAYLOAD_LEN - 1) return error.RecordTooLarge;
        const inner_len = plaintext.len + 1;
        const ciphertext_len = inner_len + 16;
        const total_len = TLS_RECORD_HEADER_LEN + ciphertext_len;
        if (out.len < total_len) return error.BufferTooSmall;

        out[0] = @backingInt(ContentType.application_data);
        out[1] = 0x03;
        out[2] = 0x03;
        std.mem.writeInt(u16, out[3..5], @intCast(ciphertext_len), .big);

        var inner_buf: [MAX_RECORD_PAYLOAD_LEN]u8 = undefined;
        @memcpy(inner_buf[0..plaintext.len], plaintext);
        inner_buf[plaintext.len] = @backingInt(inner_type);

        const nonce = self.computeNonce();
        const aad = out[0..5];
        const ct = out[5 .. 5 + inner_len];
        const tag = out[5 + inner_len .. total_len][0..16];

        switch (self.cipher) {
            .tls_aes_128_gcm_sha256 => {
                Aes128Gcm.encrypt(ct, tag, inner_buf[0..inner_len], aad, nonce, self.key[0..16].*);
            },
            .tls_chacha20_poly1305_sha256 => {
                ChaCha20Poly1305.encrypt(ct, tag, inner_buf[0..inner_len], aad, nonce, self.key);
            },
        }
        self.seq += 1;
        return total_len;
    }

    fn decryptRecord(
        self: *TrafficKeys,
        record: []const u8,
        out: []u8,
    ) RealityError!struct { inner_type: ContentType, len: usize } {
        if (record.len < TLS_RECORD_HEADER_LEN + 1 + 16) return error.InvalidRecord;
        if (record[0] != @backingInt(ContentType.application_data)) return error.InvalidRecord;
        const payload_len = std.mem.readInt(u16, record[3..5], .big);
        if (record.len < TLS_RECORD_HEADER_LEN + payload_len or payload_len < 17) {
            return error.InvalidRecord;
        }
        const inner_len = payload_len - 16;
        if (inner_len > MAX_RECORD_PAYLOAD_LEN or out.len < inner_len) {
            return error.BufferTooSmall;
        }

        const nonce = self.computeNonce();
        const aad = record[0..5];
        const ct = record[5 .. 5 + inner_len];
        const tag = record[5 + inner_len .. 5 + payload_len][0..16].*;

        switch (self.cipher) {
            .tls_aes_128_gcm_sha256 => {
                Aes128Gcm.decrypt(out[0..inner_len], ct, tag, aad, nonce, self.key[0..16].*) catch {
                    return error.DecryptionFailed;
                };
            },
            .tls_chacha20_poly1305_sha256 => {
                ChaCha20Poly1305.decrypt(out[0..inner_len], ct, tag, aad, nonce, self.key) catch {
                    return error.DecryptionFailed;
                };
            },
        }
        self.seq += 1;

        var end = inner_len;
        while (end > 0 and out[end - 1] == 0) {
            end -= 1;
        }
        if (end == 0) return error.InvalidRecord;
        const inner_type: ContentType = @fromBackingInt(@intCast(out[end - 1]));
        return .{ .inner_type = inner_type, .len = end - 1 };
    }
};

pub const RealityServerSession = struct {
    config: RealityServerConfig,
    state: State = .reading_client_hello,
    recv_buf: [MAX_HANDSHAKE_BUF_LEN]u8 = undefined,
    recv_len: usize = 0,

    transcript: Sha256 = Sha256.init(.{}),
    cipher: CipherSuite = .tls_aes_128_gcm_sha256,
    auth_key: [AUTH_KEY_LEN]u8 = undefined,
    client_random: [32]u8 = undefined,
    client_pub: [32]u8 = undefined,
    session_id: [32]u8 = undefined,

    client_hs_keys: TrafficKeys = undefined,
    server_hs_keys: TrafficKeys = undefined,
    client_app_keys: TrafficKeys = undefined,
    server_app_keys: TrafficKeys = undefined,
    hs_secret: [32]u8 = undefined,
    client_hs_secret: [32]u8 = undefined,
    server_hs_secret: [32]u8 = undefined,
    got_ee: bool = false,
    got_cert: bool = false,
    got_cv: bool = false,
    server_ed_pub: [32]u8 = undefined,
    client_finished_key: [32]u8 = undefined,
    server_finished_digest: [32]u8 = undefined,

    const State = enum {
        reading_client_hello,
        sending_server_flight,
        reading_client_finished,
        established,
        fallback,
    };

    pub fn init(config: RealityServerConfig) RealityServerSession {
        return .{ .config = config };
    }

    pub fn feed(self: *RealityServerSession, data: []const u8) RealityError!usize {
        const space = self.recv_buf.len - self.recv_len;
        const take = @min(space, data.len);
        if (take > 0) {
            @memcpy(self.recv_buf[self.recv_len .. self.recv_len + take], data[0..take]);
            self.recv_len += take;
        }
        return take;
    }

    pub fn stepHandshake(
        self: *RealityServerSession,
        now_sec: u64,
        out: []u8,
    ) RealityError!ServerHandshakeStep {
        return self.stepHandshakeWithSeed(now_sec, out, null);
    }

    pub fn stepHandshakeWithSeed(
        self: *RealityServerSession,
        now_sec: u64,
        out: []u8,
        ephemeral_seed: ?[32]u8,
    ) RealityError!ServerHandshakeStep {
        switch (self.state) {
            .reading_client_hello => {
                if (self.recv_len < TLS_RECORD_HEADER_LEN) return .need_more;
                if (self.recv_buf[0] != @backingInt(ContentType.handshake)) {
                    self.state = .fallback;
                    return .{ .fallback_to_dest = self.recv_buf[0..self.recv_len] };
                }
                const rec_len = std.mem.readInt(u16, self.recv_buf[3..5], .big);
                if (rec_len > MAX_HANDSHAKE_BUF_LEN - TLS_RECORD_HEADER_LEN or rec_len < TLS_HANDSHAKE_HEADER_LEN) {
                    self.state = .fallback;
                    return .{ .fallback_to_dest = self.recv_buf[0..self.recv_len] };
                }
                const total_rec = TLS_RECORD_HEADER_LEN + rec_len;
                if (self.recv_len < total_rec) return .need_more;

                const parsed = parseClientHello(self.recv_buf[0..total_rec]) catch {
                    self.state = .fallback;
                    return .{ .fallback_to_dest = self.recv_buf[0..self.recv_len] };
                };

                if (!self.authenticateClientHello(parsed, now_sec)) {
                    self.state = .fallback;
                    return .{ .fallback_to_dest = self.recv_buf[0..self.recv_len] };
                }

                self.cipher = parsed.cipher_suite;
                self.client_random = parsed.random;
                self.client_pub = parsed.client_pub;
                self.session_id = parsed.session_id;
                self.transcript = Sha256.init(.{});
                self.transcript.update(self.recv_buf[parsed.handshake_start .. parsed.handshake_start + parsed.handshake_len]);

                self.consumeRecv(total_rec);
                self.state = .sending_server_flight;
                const written = try self.writeServerFlight(out, ephemeral_seed);
                self.state = .reading_client_finished;
                return .{ .write_data = written };
            },
            .sending_server_flight => {
                const written = try self.writeServerFlight(out, ephemeral_seed);
                self.state = .reading_client_finished;
                return .{ .write_data = written };
            },
            .reading_client_finished => {
                while (true) {
                    if (self.recv_len < TLS_RECORD_HEADER_LEN) return .need_more;
                    const rec_type: ContentType = @fromBackingInt(@intCast(self.recv_buf[0]));
                    const rec_len = std.mem.readInt(u16, self.recv_buf[3..5], .big);
                    const total_rec = TLS_RECORD_HEADER_LEN + rec_len;
                    if (total_rec > self.recv_buf.len) return error.RecordTooLarge;
                    if (self.recv_len < total_rec) return .need_more;

                    if (rec_type == .change_cipher_spec) {
                        self.consumeRecv(total_rec);
                        continue;
                    }
                    if (rec_type != .application_data) return error.UnexpectedMessage;

                    var pt_buf: [MAX_RECORD_PAYLOAD_LEN]u8 = undefined;
                    const dec = try self.client_hs_keys.decryptRecord(self.recv_buf[0..total_rec], &pt_buf);
                    self.consumeRecv(total_rec);
                    if (dec.inner_type != .handshake) return error.UnexpectedMessage;
                    const hs = pt_buf[0..dec.len];
                    if (hs.len != TLS_HANDSHAKE_HEADER_LEN + 32) return error.HandshakeFailed;
                    if (hs[0] != @backingInt(HandshakeType.finished)) return error.UnexpectedMessage;
                    if (readUint24(hs[1..4]) != 32) return error.HandshakeFailed;

                    var expected_verify: [32]u8 = undefined;
                    HmacSha256.create(&expected_verify, &self.server_finished_digest, &self.client_finished_key);
                    if (!crypto.timing_safe.eql([32]u8, expected_verify, hs[4..36].*)) {
                        return error.AuthenticationFailed;
                    }

                    self.state = .established;
                    return .complete;
                }
            },
            .established => return .complete,
            .fallback => return .{ .fallback_to_dest = self.recv_buf[0..self.recv_len] },
        }
    }

    pub fn encryptRecord(self: *RealityServerSession, plaintext: []const u8, out: []u8) RealityError!EncryptResult {
        if (self.state != .established) return error.InvalidState;
        const chunk = @min(plaintext.len, MAX_TLS_PLAINTEXT_CHUNK);
        const written = try self.server_app_keys.encryptRecord(.application_data, plaintext[0..chunk], out);
        return .{ .consumed = chunk, .written = written };
    }

    pub fn decryptRecord(self: *RealityServerSession, record_bytes: []const u8, out: []u8) RealityError!DecryptResult {
        if (self.state != .established) return error.InvalidState;
        if (record_bytes.len < TLS_RECORD_HEADER_LEN) return .need_more;
        const rec_len = std.mem.readInt(u16, record_bytes[3..5], .big);
        const total = TLS_RECORD_HEADER_LEN + rec_len;
        if (rec_len > MAX_RECORD_PAYLOAD_LEN) return error.RecordTooLarge;
        if (record_bytes.len < total) return .need_more;

        const dec = try self.client_app_keys.decryptRecord(record_bytes[0..total], out);
        if (dec.inner_type == .alert) return .eof;
        return .{ .data = .{ .consumed = total, .written = dec.len } };
    }

    pub fn encryptCloseNotify(self: *RealityServerSession, out: []u8) RealityError!usize {
        if (self.state != .established) return error.InvalidState;
        const alert = [2]u8{ 0x01, 0x00 };
        return self.server_app_keys.encryptRecord(.alert, &alert, out);
    }

    fn authenticateClientHello(self: *RealityServerSession, parsed: ParsedClientHello, now_sec: u64) bool {
        if (self.config.server_names.len > 0) {
            var sni_matched = false;
            for (self.config.server_names) |allowed| {
                if (std.mem.eql(u8, allowed, parsed.sni)) {
                    sni_matched = true;
                    break;
                }
            }
            if (!sni_matched) return false;
        }

        const shared_secret = X25519.scalarmult(self.config.private_key, parsed.client_pub) catch return false;
        const prk = HkdfSha256.extract(parsed.random[0..20], &shared_secret);
        HkdfSha256.expand(&self.auth_key, "REALITY", prk);

        var aad_buf: [MAX_HANDSHAKE_BUF_LEN]u8 = undefined;
        const aad = aad_buf[0..parsed.handshake_len];
        @memcpy(aad, self.recv_buf[parsed.handshake_start .. parsed.handshake_start + parsed.handshake_len]);
        const rel_sid = parsed.session_id_offset - parsed.handshake_start;
        @memset(aad[rel_sid .. rel_sid + 32], 0);

        var plaintext: [16]u8 = undefined;
        const ct = parsed.session_id[0..16];
        const tag = parsed.session_id[16..32].*;
        const nonce = parsed.random[20..32].*;

        Aes256Gcm.decrypt(&plaintext, ct, tag, aad, nonce, self.auth_key) catch return false;

        if (plaintext[0] != PROTOCOL_VERSION_MAJOR) return false;

        const ts_sec: u64 = std.mem.readInt(u32, plaintext[4..8], .big);
        const diff = if (now_sec >= ts_sec) now_sec - ts_sec else ts_sec - now_sec;
        if (diff > self.config.max_time_diff_sec) return false;

        if (self.config.short_ids.len > 0) {
            var sid_ok = false;
            for (self.config.short_ids) |allowed_sid| {
                if (crypto.timing_safe.eql([SHORT_ID_LEN]u8, allowed_sid, plaintext[8..16].*)) {
                    sid_ok = true;
                    break;
                }
            }
            if (!sid_ok) return false;
        }

        return true;
    }

    fn writeServerFlight(self: *RealityServerSession, out: []u8, ephemeral_seed: ?[32]u8) RealityError!usize {
        var pos: usize = 0;

        var seed: [32]u8 = undefined;
        if (ephemeral_seed) |s| {
            seed = s;
        } else {
            fillRandom(&seed);
        }
        const srv_ephem = X25519.KeyPair.generateDeterministic(seed);
        var srv_random: [32]u8 = undefined;
        fillRandom(&srv_random);

        var sh_buf: [128]u8 = undefined;
        const sh = buildServerHello(&sh_buf, srv_random, self.session_id, self.cipher, srv_ephem.public_key);
        self.transcript.update(sh);

        const sh_rec_len = TLS_RECORD_HEADER_LEN + sh.len;
        if (out.len < pos + sh_rec_len) return error.BufferTooSmall;
        out[pos] = @backingInt(ContentType.handshake);
        out[pos + 1] = 0x03;
        out[pos + 2] = 0x03;
        std.mem.writeInt(u16, out[pos + 3 ..][0..2], @intCast(sh.len), .big);
        @memcpy(out[pos + 5 .. pos + 5 + sh.len], sh);
        pos += sh_rec_len;

        // ChangeCipherSpec for middlebox compatibility
        if (out.len < pos + 6) return error.BufferTooSmall;
        @memcpy(out[pos .. pos + 6], &[_]u8{ 0x14, 0x03, 0x03, 0x00, 0x01, 0x01 });
        pos += 6;

        const ecdhe_shared = X25519.scalarmult(srv_ephem.secret_key, self.client_pub) catch {
            return error.HandshakeFailed;
        };
        const ch_sh_hash = digestCopy(&self.transcript);
        const hs_secrets = deriveHandshakeSecrets(ecdhe_shared, ch_sh_hash);
        self.client_hs_keys = TrafficKeys.fromSecret(self.cipher, hs_secrets.client_hs);
        self.server_hs_keys = TrafficKeys.fromSecret(self.cipher, hs_secrets.server_hs);

        // EncryptedExtensions
        const ee = [_]u8{ @backingInt(HandshakeType.encrypted_extensions), 0x00, 0x00, 0x02, 0x00, 0x00 };
        self.transcript.update(&ee);
        pos += try self.server_hs_keys.encryptRecord(.handshake, &ee, out[pos..]);

        // Temporary Ed25519 cert signed via HMAC-SHA512(auth_key, ed_pub) + optional MLDSA65
        var ed_seed: [32]u8 = undefined;
        fillRandom(&ed_seed);
        const ed_kp = Ed25519.KeyPair.generateDeterministic(ed_seed) catch return error.HandshakeFailed;
        const ed_pub = ed_kp.public_key.toBytes();

        var cert_buf: [4096]u8 = undefined;
        const cert_msg = try buildRealityCertificateMsg(
            &cert_buf,
            self.auth_key,
            ed_pub,
            self.config.mldsa65_keypair,
        );
        self.transcript.update(cert_msg);
        pos += try self.server_hs_keys.encryptRecord(.handshake, cert_msg, out[pos..]);

        // CertificateVerify
        const cert_hash = digestCopy(&self.transcript);
        var cv_buf: [128]u8 = undefined;
        const cv_msg = try buildCertificateVerify(&cv_buf, ed_kp, cert_hash);
        self.transcript.update(cv_msg);
        pos += try self.server_hs_keys.encryptRecord(.handshake, cv_msg, out[pos..]);

        // Server Finished
        var s_fin_key: [32]u8 = undefined;
        hkdfExpandLabel(&s_fin_key, hs_secrets.server_hs, "finished", "");
        hkdfExpandLabel(&self.client_finished_key, hs_secrets.client_hs, "finished", "");

        const cv_hash = digestCopy(&self.transcript);
        var verify_data: [32]u8 = undefined;
        HmacSha256.create(&verify_data, &cv_hash, &s_fin_key);

        var fin_msg: [TLS_HANDSHAKE_HEADER_LEN + 32]u8 = undefined;
        fin_msg[0] = @backingInt(HandshakeType.finished);
        writeUint24(fin_msg[1..4], 32);
        @memcpy(fin_msg[4..36], &verify_data);
        self.transcript.update(&fin_msg);
        pos += try self.server_hs_keys.encryptRecord(.handshake, &fin_msg, out[pos..]);

        self.server_finished_digest = digestCopy(&self.transcript);
        const app_secrets = deriveApplicationSecrets(hs_secrets.handshake_secret, self.server_finished_digest);
        self.client_app_keys = TrafficKeys.fromSecret(self.cipher, app_secrets.client_app);
        self.server_app_keys = TrafficKeys.fromSecret(self.cipher, app_secrets.server_app);

        return pos;
    }

    fn consumeRecv(self: *RealityServerSession, n: usize) void {
        if (n >= self.recv_len) {
            self.recv_len = 0;
            return;
        }
        const rem = self.recv_len - n;
        std.mem.copyForwards(u8, self.recv_buf[0..rem], self.recv_buf[n..self.recv_len]);
        self.recv_len = rem;
    }
};

pub const RealityClientSession = struct {
    config: RealityClientConfig,
    state: State = .sending_client_hello,
    recv_buf: [MAX_HANDSHAKE_BUF_LEN]u8 = undefined,
    recv_len: usize = 0,

    transcript: Sha256 = Sha256.init(.{}),
    cipher: CipherSuite = .tls_aes_128_gcm_sha256,
    auth_key: [AUTH_KEY_LEN]u8 = undefined,
    client_ephem: X25519.KeyPair = undefined,
    client_random: [32]u8 = undefined,
    session_id: [32]u8 = undefined,

    client_hs_keys: TrafficKeys = undefined,
    server_hs_keys: TrafficKeys = undefined,
    client_app_keys: TrafficKeys = undefined,
    server_app_keys: TrafficKeys = undefined,
    hs_secret: [32]u8 = undefined,
    client_hs_secret: [32]u8 = undefined,
    server_hs_secret: [32]u8 = undefined,
    got_ee: bool = false,
    got_cert: bool = false,
    got_cv: bool = false,
    server_ed_pub: [32]u8 = undefined,

    const State = enum {
        sending_client_hello,
        reading_server_hello,
        reading_server_flight,
        established,
    };

    pub fn init(config: RealityClientConfig) RealityClientSession {
        return .{ .config = config };
    }

    pub fn feed(self: *RealityClientSession, data: []const u8) RealityError!usize {
        const space = self.recv_buf.len - self.recv_len;
        const take = @min(space, data.len);
        if (take > 0) {
            @memcpy(self.recv_buf[self.recv_len .. self.recv_len + take], data[0..take]);
            self.recv_len += take;
        }
        return take;
    }

    pub fn stepHandshake(
        self: *RealityClientSession,
        now_sec: u64,
        out: []u8,
    ) RealityError!ClientHandshakeStep {
        return self.stepHandshakeWithSeed(now_sec, out, null);
    }

    pub fn stepHandshakeWithSeed(
        self: *RealityClientSession,
        now_sec: u64,
        out: []u8,
        ephemeral_seed: ?[32]u8,
    ) RealityError!ClientHandshakeStep {
        switch (self.state) {
            .sending_client_hello => {
                var seed: [32]u8 = undefined;
                if (ephemeral_seed) |s| {
                    seed = s;
                } else {
                    fillRandom(&seed);
                }
                self.client_ephem = X25519.KeyPair.generateDeterministic(seed);
                fillRandom(&self.client_random);

                const shared_secret = X25519.scalarmult(
                    self.client_ephem.secret_key,
                    self.config.server_public_key,
                ) catch return error.HandshakeFailed;
                const prk = HkdfSha256.extract(self.client_random[0..20], &shared_secret);
                HkdfSha256.expand(&self.auth_key, "REALITY", prk);

                const total = try self.writeClientHello(now_sec, out);
                self.state = .reading_server_hello;
                return .{ .write_data = total };
            },
            .reading_server_hello => {
                if (self.recv_len < TLS_RECORD_HEADER_LEN) return .need_more;
                if (self.recv_buf[0] != @backingInt(ContentType.handshake)) return error.UnexpectedMessage;
                const rec_len = std.mem.readInt(u16, self.recv_buf[3..5], .big);
                const total_rec = TLS_RECORD_HEADER_LEN + rec_len;
                if (total_rec > self.recv_buf.len) return error.RecordTooLarge;
                if (self.recv_len < total_rec) return .need_more;

                const sh = self.recv_buf[TLS_RECORD_HEADER_LEN..total_rec];
                const parsed_sh = try parseServerHello(sh);
                if (!crypto.timing_safe.eql([32]u8, parsed_sh.session_id, self.session_id)) {
                    return error.HandshakeFailed;
                }
                self.cipher = parsed_sh.cipher;
                self.transcript.update(sh);
                self.consumeRecv(total_rec);

                const ecdhe_shared = X25519.scalarmult(
                    self.client_ephem.secret_key,
                    parsed_sh.server_pub,
                ) catch return error.HandshakeFailed;
                const ch_sh_hash = digestCopy(&self.transcript);
                const hs_secrets = deriveHandshakeSecrets(ecdhe_shared, ch_sh_hash);
                self.client_hs_keys = TrafficKeys.fromSecret(self.cipher, hs_secrets.client_hs);
                self.server_hs_keys = TrafficKeys.fromSecret(self.cipher, hs_secrets.server_hs);

                self.hs_secret = hs_secrets.handshake_secret;
                self.client_hs_secret = hs_secrets.client_hs;
                self.server_hs_secret = hs_secrets.server_hs;
                self.got_ee = false;
                self.got_cert = false;
                self.got_cv = false;
                self.state = .reading_server_flight;
                return self.processServerFlight(out);
            },
            .reading_server_flight => {
                return self.processServerFlight(out);
            },
            .established => return .complete,
        }
    }

    pub fn encryptRecord(self: *RealityClientSession, plaintext: []const u8, out: []u8) RealityError!EncryptResult {
        if (self.state != .established) return error.InvalidState;
        const chunk = @min(plaintext.len, MAX_TLS_PLAINTEXT_CHUNK);
        const written = try self.client_app_keys.encryptRecord(.application_data, plaintext[0..chunk], out);
        return .{ .consumed = chunk, .written = written };
    }

    pub fn decryptRecord(self: *RealityClientSession, record_bytes: []const u8, out: []u8) RealityError!DecryptResult {
        if (self.state != .established) return error.InvalidState;
        if (record_bytes.len < TLS_RECORD_HEADER_LEN) return .need_more;
        const rec_len = std.mem.readInt(u16, record_bytes[3..5], .big);
        const total = TLS_RECORD_HEADER_LEN + rec_len;
        if (rec_len > MAX_RECORD_PAYLOAD_LEN) return error.RecordTooLarge;
        if (record_bytes.len < total) return .need_more;

        const dec = try self.server_app_keys.decryptRecord(record_bytes[0..total], out);
        if (dec.inner_type == .alert) return .eof;
        return .{ .data = .{ .consumed = total, .written = dec.len } };
    }

    pub fn encryptCloseNotify(self: *RealityClientSession, out: []u8) RealityError!usize {
        if (self.state != .established) return error.InvalidState;
        const alert = [2]u8{ 0x01, 0x00 };
        return self.client_app_keys.encryptRecord(.alert, &alert, out);
    }

    fn writeClientHello(self: *RealityClientSession, now_sec: u64, out: []u8) RealityError!usize {
        var hs_buf: [1024]u8 = undefined;
        var pos: usize = 0;

        // Handshake header placeholder (4 bytes)
        hs_buf[0] = @backingInt(HandshakeType.client_hello);
        pos = 4;

        // legacy_version = 0x0303
        hs_buf[pos] = 0x03;
        hs_buf[pos + 1] = 0x03;
        pos += 2;

        // random (32 bytes)
        @memcpy(hs_buf[pos .. pos + 32], &self.client_random);
        pos += 32;

        // session_id_len = 32, initially zeroed for AAD
        hs_buf[pos] = 32;
        pos += 1;
        const sid_offset = pos;
        @memset(hs_buf[sid_offset .. sid_offset + 32], 0);
        pos += 32;

        // Cipher suites per browser fingerprint (with GREASE)
        switch (self.config.fingerprint) {
            .chrome => {
                const suites = [_]u16{
                    0x0a0a,
                    TLS_AES_128_GCM_SHA256,
                    TLS_CHACHA20_POLY1305_SHA256,
                };
                std.mem.writeInt(u16, hs_buf[pos..][0..2], @intCast(suites.len * 2), .big);
                pos += 2;
                for (suites) |s| {
                    const chosen = if (s == TLS_AES_128_GCM_SHA256 and self.config.cipher_suite == .tls_chacha20_poly1305_sha256)
                        TLS_CHACHA20_POLY1305_SHA256
                    else
                        s;
                    std.mem.writeInt(u16, hs_buf[pos..][0..2], chosen, .big);
                    pos += 2;
                }
            },
            .firefox => {
                const suites = if (self.config.cipher_suite == .tls_chacha20_poly1305_sha256)
                    [_]u16{ TLS_CHACHA20_POLY1305_SHA256, TLS_AES_128_GCM_SHA256 }
                else
                    [_]u16{ TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256 };
                std.mem.writeInt(u16, hs_buf[pos..][0..2], @intCast(suites.len * 2), .big);
                pos += 2;
                for (suites) |s| {
                    std.mem.writeInt(u16, hs_buf[pos..][0..2], s, .big);
                    pos += 2;
                }
            },
        }

        // Compression methods: 1 byte len (0x01), 0x00
        hs_buf[pos] = 0x01;
        hs_buf[pos + 1] = 0x00;
        pos += 2;

        // Extensions length placeholder
        const ext_len_pos = pos;
        pos += 2;
        const ext_start = pos;

        switch (self.config.fingerprint) {
            .chrome => {
                pos += writeGreaseExt(hs_buf[pos..], 0x2a2a);
                pos += try writeSniExt(hs_buf[pos..], self.config.server_name);
                pos += writeSupportedGroupsExt(hs_buf[pos..], true);
                pos += writeSigAlgsExt(hs_buf[pos..]);
                pos += writeKeyShareExt(hs_buf[pos..], self.client_ephem.public_key, true);
                pos += writeSupportedVersionsExt(hs_buf[pos..], true);
                pos += writePskModesExt(hs_buf[pos..]);
                pos += writeGreaseExt(hs_buf[pos..], 0x6a6a);
            },
            .firefox => {
                pos += try writeSniExt(hs_buf[pos..], self.config.server_name);
                pos += writeSupportedGroupsExt(hs_buf[pos..], false);
                pos += writeKeyShareExt(hs_buf[pos..], self.client_ephem.public_key, false);
                pos += writeSupportedVersionsExt(hs_buf[pos..], false);
                pos += writeSigAlgsExt(hs_buf[pos..]);
                pos += writePskModesExt(hs_buf[pos..]);
            },
        }

        std.mem.writeInt(u16, hs_buf[ext_len_pos..][0..2], @intCast(pos - ext_start), .big);
        writeUint24(hs_buf[1..4], @intCast(pos - 4));

        // Encrypt session_id using AAD = ClientHello with zeroed session_id
        var sid_pt: [16]u8 = @splat(0);
        sid_pt[0] = PROTOCOL_VERSION_MAJOR;
        sid_pt[1] = PROTOCOL_VERSION_MINOR;
        sid_pt[2] = PROTOCOL_VERSION_PATCH;
        std.mem.writeInt(u32, sid_pt[4..8], @truncate(now_sec), .big);
        @memcpy(sid_pt[8..16], &self.config.short_id);

        var tag: [16]u8 = undefined;
        Aes256Gcm.encrypt(
            self.session_id[0..16],
            &tag,
            &sid_pt,
            hs_buf[0..pos],
            self.client_random[20..32].*,
            self.auth_key,
        );
        @memcpy(self.session_id[16..32], &tag);
        @memcpy(hs_buf[sid_offset .. sid_offset + 32], &self.session_id);

        self.transcript = Sha256.init(.{});
        self.transcript.update(hs_buf[0..pos]);

        const total_rec = TLS_RECORD_HEADER_LEN + pos;
        if (out.len < total_rec) return error.BufferTooSmall;
        out[0] = @backingInt(ContentType.handshake);
        out[1] = 0x03;
        out[2] = 0x01;
        std.mem.writeInt(u16, out[3..5], @intCast(pos), .big);
        @memcpy(out[5 .. 5 + pos], hs_buf[0..pos]);
        return total_rec;
    }

    fn processServerFlight(
        self: *RealityClientSession,
        out: []u8,
    ) RealityError!ClientHandshakeStep {
        var got_fin = false;

        while (!got_fin) {
            if (self.recv_len < TLS_RECORD_HEADER_LEN) return .need_more;
            const rec_type: ContentType = @fromBackingInt(@intCast(self.recv_buf[0]));
            const rec_len = std.mem.readInt(u16, self.recv_buf[3..5], .big);
            const total_rec = TLS_RECORD_HEADER_LEN + rec_len;
            if (total_rec > self.recv_buf.len) return error.RecordTooLarge;
            if (self.recv_len < total_rec) return .need_more;

            if (rec_type == .change_cipher_spec) {
                self.consumeRecv(total_rec);
                continue;
            }
            if (rec_type != .application_data) return error.UnexpectedMessage;

            var pt_buf: [MAX_RECORD_PAYLOAD_LEN]u8 = undefined;
            const dec = try self.server_hs_keys.decryptRecord(self.recv_buf[0..total_rec], &pt_buf);
            self.consumeRecv(total_rec);
            if (dec.inner_type != .handshake) return error.UnexpectedMessage;

            const hs = pt_buf[0..dec.len];
            if (hs.len < TLS_HANDSHAKE_HEADER_LEN) return error.HandshakeFailed;
            const hs_type: HandshakeType = @fromBackingInt(@intCast(hs[0]));

            switch (hs_type) {
                .encrypted_extensions => {
                    self.transcript.update(hs);
                    self.got_ee = true;
                },
                .certificate => {
                    if (!self.got_ee) return error.UnexpectedMessage;
                    self.server_ed_pub = try verifyRealityCertificateMsg(
                        hs,
                        self.auth_key,
                        self.config.mldsa65_public_key,
                    );
                    self.transcript.update(hs);
                    self.got_cert = true;
                },
                .certificate_verify => {
                    if (!self.got_cert) return error.UnexpectedMessage;
                    const cert_hash = digestCopy(&self.transcript);
                    try verifyCertificateVerify(hs, self.server_ed_pub, cert_hash);
                    self.transcript.update(hs);
                    self.got_cv = true;
                },
                .finished => {
                    if (!self.got_cv) return error.UnexpectedMessage;
                    if (hs.len != TLS_HANDSHAKE_HEADER_LEN + 32) return error.HandshakeFailed;
                    var s_fin_key: [32]u8 = undefined;
                    hkdfExpandLabel(&s_fin_key, self.server_hs_secret, "finished", "");
                    const cv_hash = digestCopy(&self.transcript);
                    var expected: [32]u8 = undefined;
                    HmacSha256.create(&expected, &cv_hash, &s_fin_key);
                    if (!crypto.timing_safe.eql([32]u8, expected, hs[4..36].*)) {
                        return error.AuthenticationFailed;
                    }
                    self.transcript.update(hs);
                    got_fin = true;
                },
                else => return error.UnexpectedMessage,
            }
        }

        const srv_fin_hash = digestCopy(&self.transcript);
        const app_secrets = deriveApplicationSecrets(self.hs_secret, srv_fin_hash);
        self.client_app_keys = TrafficKeys.fromSecret(self.cipher, app_secrets.client_app);
        self.server_app_keys = TrafficKeys.fromSecret(self.cipher, app_secrets.server_app);

        var c_fin_key: [32]u8 = undefined;
        hkdfExpandLabel(&c_fin_key, self.client_hs_secret, "finished", "");
        var verify_data: [32]u8 = undefined;
        HmacSha256.create(&verify_data, &srv_fin_hash, &c_fin_key);

        var fin_msg: [TLS_HANDSHAKE_HEADER_LEN + 32]u8 = undefined;
        fin_msg[0] = @backingInt(HandshakeType.finished);
        writeUint24(fin_msg[1..4], 32);
        @memcpy(fin_msg[4..36], &verify_data);

        const written = try self.client_hs_keys.encryptRecord(.handshake, &fin_msg, out);
        self.state = .established;
        return .{ .write_data = written };
    }

    fn consumeRecv(self: *RealityClientSession, n: usize) void {
        if (n >= self.recv_len) {
            self.recv_len = 0;
            return;
        }
        const rem = self.recv_len - n;
        std.mem.copyForwards(u8, self.recv_buf[0..rem], self.recv_buf[n..self.recv_len]);
        self.recv_len = rem;
    }
};

fn parseClientHello(rec: []const u8) RealityError!ParsedClientHello {
    if (rec.len < TLS_RECORD_HEADER_LEN + TLS_HANDSHAKE_HEADER_LEN) return error.HandshakeFailed;
    if (rec[0] != @backingInt(ContentType.handshake)) return error.UnexpectedMessage;
    const rec_len = std.mem.readInt(u16, rec[3..5], .big);
    if (rec.len < TLS_RECORD_HEADER_LEN + rec_len) return error.HandshakeFailed;

    const hs_start = TLS_RECORD_HEADER_LEN;
    const hs = rec[hs_start .. hs_start + rec_len];
    if (hs[0] != @backingInt(HandshakeType.client_hello)) return error.UnexpectedMessage;
    const body_len = readUint24(hs[1..4]);
    if (TLS_HANDSHAKE_HEADER_LEN + body_len > hs.len) return error.HandshakeFailed;
    const hs_len = TLS_HANDSHAKE_HEADER_LEN + body_len;
    const body = hs[4..hs_len];

    var pos: usize = 0;
    if (body.len < 2 + 32 + 1) return error.HandshakeFailed;
    pos += 2; // legacy_version

    const random: [32]u8 = body[pos..][0..32].*;
    pos += 32;

    const sid_len = body[pos];
    pos += 1;
    if (sid_len != 32 or pos + 32 > body.len) return error.HandshakeFailed;
    const session_id_offset = hs_start + 4 + pos;
    const session_id: [32]u8 = body[pos..][0..32].*;
    pos += 32;

    if (pos + 2 > body.len) return error.HandshakeFailed;
    const cs_len = std.mem.readInt(u16, body[pos..][0..2], .big);
    pos += 2;
    if (cs_len < 2 or cs_len % 2 != 0 or pos + cs_len > body.len) return error.HandshakeFailed;

    var selected_cipher: ?CipherSuite = null;
    var cs_i: usize = 0;
    while (cs_i < cs_len) : (cs_i += 2) {
        const suite = std.mem.readInt(u16, body[pos + cs_i ..][0..2], .big);
        if (selected_cipher == null) {
            if (suite == TLS_AES_128_GCM_SHA256) {
                selected_cipher = .tls_aes_128_gcm_sha256;
            } else if (suite == TLS_CHACHA20_POLY1305_SHA256) {
                selected_cipher = .tls_chacha20_poly1305_sha256;
            }
        }
    }
    pos += cs_len;
    const cipher = selected_cipher orelse return error.UnsupportedCipherSuite;

    if (pos + 1 > body.len) return error.HandshakeFailed;
    const comp_len = body[pos];
    pos += 1;
    if (pos + comp_len + 2 > body.len) return error.HandshakeFailed;
    pos += comp_len;

    const ext_total = std.mem.readInt(u16, body[pos..][0..2], .big);
    pos += 2;
    if (pos + ext_total > body.len) return error.HandshakeFailed;
    const ext_end = pos + ext_total;

    var sni: []const u8 = "";
    var client_pub: ?[32]u8 = null;

    while (pos + 4 <= ext_end) {
        const ext_type = std.mem.readInt(u16, body[pos..][0..2], .big);
        const ext_len = std.mem.readInt(u16, body[pos + 2 ..][0..2], .big);
        pos += 4;
        if (pos + ext_len > ext_end) return error.HandshakeFailed;
        const ext_data = body[pos .. pos + ext_len];
        pos += ext_len;

        switch (ext_type) {
            @backingInt(ExtensionType.server_name) => {
                if (ext_data.len >= 5) {
                    const list_len = std.mem.readInt(u16, ext_data[0..2], .big);
                    if (2 + list_len <= ext_data.len and ext_data[2] == 0x00) {
                        const name_len = std.mem.readInt(u16, ext_data[3..5], .big);
                        if (5 + name_len <= ext_data.len) {
                            sni = ext_data[5 .. 5 + name_len];
                        }
                    }
                }
            },
            @backingInt(ExtensionType.key_share) => {
                if (ext_data.len >= 2) {
                    const ks_len = std.mem.readInt(u16, ext_data[0..2], .big);
                    var kpos: usize = 2;
                    const kend = @min(2 + ks_len, ext_data.len);
                    while (kpos + 4 <= kend) {
                        const group = std.mem.readInt(u16, ext_data[kpos..][0..2], .big);
                        const klen = std.mem.readInt(u16, ext_data[kpos + 2 ..][0..2], .big);
                        kpos += 4;
                        if (kpos + klen > kend) break;
                        if (group == 0x001d and klen == 32) {
                            client_pub = ext_data[kpos..][0..32].*;
                            break;
                        }
                        kpos += klen;
                    }
                }
            },
            else => {},
        }
    }

    return .{
        .handshake_start = hs_start,
        .handshake_len = hs_len,
        .session_id_offset = session_id_offset,
        .random = random,
        .session_id = session_id,
        .client_pub = client_pub orelse return error.HandshakeFailed,
        .sni = sni,
        .cipher_suite = cipher,
    };
}

fn buildServerHello(
    buf: *[128]u8,
    random: [32]u8,
    session_id: [32]u8,
    cipher: CipherSuite,
    server_pub: [32]u8,
) []const u8 {
    var pos: usize = 4;
    buf[0] = @backingInt(HandshakeType.server_hello);

    // legacy_version
    buf[pos] = 0x03;
    buf[pos + 1] = 0x03;
    pos += 2;

    @memcpy(buf[pos .. pos + 32], &random);
    pos += 32;

    buf[pos] = 32;
    pos += 1;
    @memcpy(buf[pos .. pos + 32], &session_id);
    pos += 32;

    std.mem.writeInt(u16, buf[pos..][0..2], @backingInt(cipher), .big);
    pos += 2;

    buf[pos] = 0x00; // compression
    pos += 1;

    // Extensions: supported_versions (6B) + key_share (40B) = 46B
    std.mem.writeInt(u16, buf[pos..][0..2], 46, .big);
    pos += 2;

    // supported_versions (0x002b): len 2, 0x0304
    std.mem.writeInt(u16, buf[pos..][0..2], @backingInt(ExtensionType.supported_versions), .big);
    std.mem.writeInt(u16, buf[pos + 2 ..][0..2], 2, .big);
    std.mem.writeInt(u16, buf[pos + 4 ..][0..2], 0x0304, .big);
    pos += 6;

    // key_share (0x0033): len 36, group 0x001d, key_len 32, pubkey
    std.mem.writeInt(u16, buf[pos..][0..2], @backingInt(ExtensionType.key_share), .big);
    std.mem.writeInt(u16, buf[pos + 2 ..][0..2], 36, .big);
    std.mem.writeInt(u16, buf[pos + 4 ..][0..2], 0x001d, .big);
    std.mem.writeInt(u16, buf[pos + 6 ..][0..2], 32, .big);
    @memcpy(buf[pos + 8 .. pos + 40], &server_pub);
    pos += 40;

    writeUint24(buf[1..4], @intCast(pos - 4));
    return buf[0..pos];
}

fn parseServerHello(sh: []const u8) RealityError!struct {
    session_id: [32]u8,
    cipher: CipherSuite,
    server_pub: [32]u8,
} {
    if (sh.len < TLS_HANDSHAKE_HEADER_LEN + 2 + 32 + 1 + 32 + 2 + 1 + 2) return error.HandshakeFailed;
    if (sh[0] != @backingInt(HandshakeType.server_hello)) return error.UnexpectedMessage;
    const body_len = readUint24(sh[1..4]);
    if (TLS_HANDSHAKE_HEADER_LEN + body_len > sh.len) return error.HandshakeFailed;
    const body = sh[4 .. 4 + body_len];

    var pos: usize = 2 + 32; // legacy_version + random
    if (body[pos] != 32) return error.HandshakeFailed;
    pos += 1;
    const session_id: [32]u8 = body[pos..][0..32].*;
    pos += 32;

    const cs_raw = std.mem.readInt(u16, body[pos..][0..2], .big);
    const cipher: CipherSuite = switch (cs_raw) {
        TLS_AES_128_GCM_SHA256 => .tls_aes_128_gcm_sha256,
        TLS_CHACHA20_POLY1305_SHA256 => .tls_chacha20_poly1305_sha256,
        else => return error.UnsupportedCipherSuite,
    };
    pos += 2;
    pos += 1; // compression

    const ext_len = std.mem.readInt(u16, body[pos..][0..2], .big);
    pos += 2;
    if (pos + ext_len > body.len) return error.HandshakeFailed;
    const ext_end = pos + ext_len;

    var tls13_ok = false;
    var server_pub: ?[32]u8 = null;

    while (pos + 4 <= ext_end) {
        const etype = std.mem.readInt(u16, body[pos..][0..2], .big);
        const elen = std.mem.readInt(u16, body[pos + 2 ..][0..2], .big);
        pos += 4;
        if (pos + elen > ext_end) return error.HandshakeFailed;
        const edata = body[pos .. pos + elen];
        pos += elen;

        if (etype == @backingInt(ExtensionType.supported_versions) and elen == 2) {
            if (std.mem.readInt(u16, edata[0..2], .big) == 0x0304) tls13_ok = true;
        } else if (etype == @backingInt(ExtensionType.key_share) and elen == 36) {
            const group = std.mem.readInt(u16, edata[0..2], .big);
            const klen = std.mem.readInt(u16, edata[2..4], .big);
            if (group == 0x001d and klen == 32) {
                server_pub = edata[4..36].*;
            }
        }
    }

    if (!tls13_ok) return error.HandshakeFailed;
    return .{
        .session_id = session_id,
        .cipher = cipher,
        .server_pub = server_pub orelse return error.HandshakeFailed,
    };
}

/// Builds a TLS 1.3 Certificate message containing a minimal DER X.509 Ed25519
/// certificate whose signature is `HMAC-SHA512(auth_key, ed25519_pub)`, plus
/// an optional ML-DSA-65 signature extension on the certificate entry.
fn buildRealityCertificateMsg(
    buf: []u8,
    auth_key: [AUTH_KEY_LEN]u8,
    ed_pub: [32]u8,
    mldsa65_kp: ?MLDSA65.KeyPair,
) RealityError![]const u8 {
    var cert_der: [256]u8 = undefined;
    const der = buildTempEd25519CertDer(&cert_der, auth_key, ed_pub);

    var mldsa_sig_bytes: [MLDSA65.Signature.encoded_length]u8 = undefined;
    var ext_len: usize = 0;
    if (mldsa65_kp) |kp| {
        var msg_buf: [64]u8 = undefined;
        @memcpy(msg_buf[0..32], &auth_key);
        @memcpy(msg_buf[32..64], &ed_pub);
        const sig = kp.sign(&msg_buf, null) catch return error.HandshakeFailed;
        mldsa_sig_bytes = sig.toBytes();
        ext_len = 4 + MLDSA65.Signature.encoded_length;
    }

    const entry_len = 3 + der.len + 2 + ext_len;
    const list_len = entry_len;
    const body_len = 1 + 3 + list_len;
    const total = TLS_HANDSHAKE_HEADER_LEN + body_len;
    if (buf.len < total) return error.BufferTooSmall;

    var pos: usize = 0;
    buf[pos] = @backingInt(HandshakeType.certificate);
    writeUint24(buf[pos + 1 ..][0..3], @intCast(body_len));
    pos += 4;

    buf[pos] = 0x00; // certificate_request_context len = 0
    pos += 1;
    writeUint24(buf[pos..][0..3], @intCast(list_len));
    pos += 3;

    writeUint24(buf[pos..][0..3], @intCast(der.len));
    pos += 3;
    @memcpy(buf[pos .. pos + der.len], der);
    pos += der.len;

    std.mem.writeInt(u16, buf[pos..][0..2], @intCast(ext_len), .big);
    pos += 2;
    if (ext_len > 0) {
        std.mem.writeInt(u16, buf[pos..][0..2], 0xfe01, .big);
        std.mem.writeInt(u16, buf[pos + 2 ..][0..2], @intCast(MLDSA65.Signature.encoded_length), .big);
        pos += 4;
        @memcpy(buf[pos .. pos + MLDSA65.Signature.encoded_length], &mldsa_sig_bytes);
        pos += MLDSA65.Signature.encoded_length;
    }

    return buf[0..pos];
}

fn verifyRealityCertificateMsg(
    hs: []const u8,
    auth_key: [AUTH_KEY_LEN]u8,
    mldsa65_pk: ?MLDSA65.PublicKey,
) RealityError![32]u8 {
    if (hs.len < TLS_HANDSHAKE_HEADER_LEN + 1 + 3 + 3 + 2) return error.CertificateVerifyFailed;
    if (hs[0] != @backingInt(HandshakeType.certificate)) return error.UnexpectedMessage;
    const body_len = readUint24(hs[1..4]);
    if (TLS_HANDSHAKE_HEADER_LEN + body_len > hs.len) return error.CertificateVerifyFailed;
    const body = hs[4 .. 4 + body_len];

    var pos: usize = 0;
    const ctx_len = body[pos];
    pos += 1 + ctx_len;
    if (pos + 3 > body.len) return error.CertificateVerifyFailed;
    const list_len = readUint24(body[pos..][0..3]);
    pos += 3;
    if (pos + list_len > body.len or list_len < 5) return error.CertificateVerifyFailed;

    const der_len = readUint24(body[pos..][0..3]);
    pos += 3;
    if (pos + der_len + 2 > body.len) return error.CertificateVerifyFailed;
    const der = body[pos .. pos + der_len];
    pos += der_len;

    const ed_pub = try parseAndVerifyTempEd25519CertDer(der, auth_key);

    const ext_len = std.mem.readInt(u16, body[pos..][0..2], .big);
    pos += 2;
    if (pos + ext_len > body.len) return error.CertificateVerifyFailed;
    const ext_data = body[pos .. pos + ext_len];

    if (mldsa65_pk) |pk| {
        var found_mldsa = false;
        var epos: usize = 0;
        while (epos + 4 <= ext_data.len) {
            const etype = std.mem.readInt(u16, ext_data[epos..][0..2], .big);
            const elen = std.mem.readInt(u16, ext_data[epos + 2 ..][0..2], .big);
            epos += 4;
            if (epos + elen > ext_data.len) return error.CertificateVerifyFailed;
            if (etype == 0xfe01 and elen == MLDSA65.Signature.encoded_length) {
                const sig = MLDSA65.Signature.fromBytes(ext_data[epos..][0..MLDSA65.Signature.encoded_length].*) catch {
                    return error.CertificateVerifyFailed;
                };
                var msg_buf: [64]u8 = undefined;
                @memcpy(msg_buf[0..32], &auth_key);
                @memcpy(msg_buf[32..64], &ed_pub);
                sig.verify(&msg_buf, pk) catch return error.CertificateVerifyFailed;
                found_mldsa = true;
                break;
            }
            epos += elen;
        }
        if (!found_mldsa) return error.CertificateVerifyFailed;
    }

    return ed_pub;
}

/// Minimal X.509 DER-like structure carrying Ed25519 public key (32B) and
/// HMAC-SHA512(auth_key, ed_pub) (64B).
fn buildTempEd25519CertDer(buf: *[256]u8, auth_key: [AUTH_KEY_LEN]u8, ed_pub: [32]u8) []const u8 {
    // Fixed minimal X.509 DER header + TBS + Ed25519 SPKI (OID 1.3.101.112) + 64B signature
    const tbs_prefix = [_]u8{
        0x30, 0x3b, // TBS SEQUENCE (59 bytes)
        0xa0, 0x03, 0x02, 0x01, 0x02, // version v3
        0x02, 0x01, 0x01, // serialNumber 1
        0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, // sigAlg Ed25519
        0x30, 0x00, // issuer
        0x30, 0x00, // validity
        0x30, 0x00, // subject
        0x30, 0x2a, // SubjectPublicKeyInfo (42 bytes)
        0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, // AlgId Ed25519
        0x03, 0x21, 0x00, // BIT STRING (33 bytes, 0 unused bits)
    };
    const sig_alg = [_]u8{
        0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, // signatureAlgorithm Ed25519
        0x03, 0x41, 0x00, // BIT STRING (65 bytes, 0 unused bits)
    };
    const inner_len = tbs_prefix.len + 32 + sig_alg.len + 64;

    var pos: usize = 0;
    buf[pos] = 0x30;
    buf[pos + 1] = 0x81;
    buf[pos + 2] = @intCast(inner_len);
    pos += 3;

    @memcpy(buf[pos .. pos + tbs_prefix.len], &tbs_prefix);
    pos += tbs_prefix.len;
    @memcpy(buf[pos .. pos + 32], &ed_pub);
    pos += 32;

    @memcpy(buf[pos .. pos + sig_alg.len], &sig_alg);
    pos += sig_alg.len;

    var hmac_sig: [64]u8 = undefined;
    HmacSha512.create(&hmac_sig, &ed_pub, &auth_key);
    @memcpy(buf[pos .. pos + 64], &hmac_sig);
    pos += 64;

    return buf[0..pos];
}

fn parseAndVerifyTempEd25519CertDer(der: []const u8, auth_key: [AUTH_KEY_LEN]u8) RealityError![32]u8 {
    // Expected exact layout from buildTempEd25519CertDer (3 + 35 + 32 + 10 + 64 = 144 bytes)
    const expected_len = 3 + 35 + 32 + 10 + 64;
    if (der.len != expected_len) return error.CertificateVerifyFailed;
    if (der[0] != 0x30 or der[1] != 0x81) return error.CertificateVerifyFailed;

    const ed_pub: [32]u8 = der[38..70].*;
    const cert_sig: [64]u8 = der[80..144].*;

    var expected_hmac: [64]u8 = undefined;
    HmacSha512.create(&expected_hmac, &ed_pub, &auth_key);
    if (!crypto.timing_safe.eql([64]u8, expected_hmac, cert_sig)) {
        return error.CertificateVerifyFailed;
    }
    return ed_pub;
}

fn buildCertificateVerify(buf: *[128]u8, ed_kp: Ed25519.KeyPair, transcript_hash: [32]u8) RealityError![]const u8 {
    var content: [64 + 34 + 32]u8 = undefined;
    @memset(content[0..64], 0x20);
    const label = "TLS 1.3, server CertificateVerify\x00";
    @memcpy(content[64 .. 64 + label.len], label);
    @memcpy(content[64 + label.len ..][0..32], &transcript_hash);

    const sig = ed_kp.sign(&content, null) catch return error.HandshakeFailed;
    const sig_bytes = sig.toBytes();

    buf[0] = @backingInt(HandshakeType.certificate_verify);
    writeUint24(buf[1..4], 4 + 64);
    std.mem.writeInt(u16, buf[4..6], 0x0807, .big); // Ed25519
    std.mem.writeInt(u16, buf[6..8], 64, .big);
    @memcpy(buf[8..72], &sig_bytes);
    return buf[0..72];
}

fn verifyCertificateVerify(hs: []const u8, ed_pub_bytes: [32]u8, transcript_hash: [32]u8) RealityError!void {
    if (hs.len != 4 + 4 + 64) return error.CertificateVerifyFailed;
    if (hs[0] != @backingInt(HandshakeType.certificate_verify)) return error.UnexpectedMessage;
    if (std.mem.readInt(u16, hs[4..6], .big) != 0x0807) return error.CertificateVerifyFailed;
    if (std.mem.readInt(u16, hs[6..8], .big) != 64) return error.CertificateVerifyFailed;

    var content: [64 + 34 + 32]u8 = undefined;
    @memset(content[0..64], 0x20);
    const label = "TLS 1.3, server CertificateVerify\x00";
    @memcpy(content[64 .. 64 + label.len], label);
    @memcpy(content[64 + label.len ..][0..32], &transcript_hash);

    const pk = Ed25519.PublicKey.fromBytes(ed_pub_bytes) catch return error.CertificateVerifyFailed;
    const sig = Ed25519.Signature.fromBytes(hs[8..72].*);
    sig.verify(&content, pk) catch return error.CertificateVerifyFailed;
}

fn writeGreaseExt(out: []u8, grease_val: u16) usize {
    std.mem.writeInt(u16, out[0..2], grease_val, .big);
    std.mem.writeInt(u16, out[2..4], 0, .big);
    return 4;
}

fn writeSniExt(out: []u8, sni: []const u8) RealityError!usize {
    if (sni.len > 255 or out.len < 9 + sni.len) return error.BufferTooSmall;
    std.mem.writeInt(u16, out[0..2], @backingInt(ExtensionType.server_name), .big);
    std.mem.writeInt(u16, out[2..4], @intCast(5 + sni.len), .big);
    std.mem.writeInt(u16, out[4..6], @intCast(3 + sni.len), .big);
    out[6] = 0x00;
    std.mem.writeInt(u16, out[7..9], @intCast(sni.len), .big);
    @memcpy(out[9 .. 9 + sni.len], sni);
    return 9 + sni.len;
}

fn writeSupportedGroupsExt(out: []u8, include_grease: bool) usize {
    std.mem.writeInt(u16, out[0..2], @backingInt(ExtensionType.supported_groups), .big);
    if (include_grease) {
        std.mem.writeInt(u16, out[2..4], 6, .big);
        std.mem.writeInt(u16, out[4..6], 4, .big);
        std.mem.writeInt(u16, out[6..8], 0x4a4a, .big);
        std.mem.writeInt(u16, out[8..10], 0x001d, .big);
        return 10;
    }
    std.mem.writeInt(u16, out[2..4], 4, .big);
    std.mem.writeInt(u16, out[4..6], 2, .big);
    std.mem.writeInt(u16, out[6..8], 0x001d, .big);
    return 8;
}

fn writeSigAlgsExt(out: []u8) usize {
    const algs = [_]u16{ 0x0807, 0x0403, 0x0804 };
    std.mem.writeInt(u16, out[0..2], @backingInt(ExtensionType.signature_algorithms), .big);
    std.mem.writeInt(u16, out[2..4], @intCast(2 + algs.len * 2), .big);
    std.mem.writeInt(u16, out[4..6], @intCast(algs.len * 2), .big);
    for (algs, 0..) |alg, i| {
        std.mem.writeInt(u16, out[6 + i * 2 ..][0..2], alg, .big);
    }
    return 6 + algs.len * 2;
}

fn writeKeyShareExt(out: []u8, pub_key: [32]u8, include_grease: bool) usize {
    std.mem.writeInt(u16, out[0..2], @backingInt(ExtensionType.key_share), .big);
    if (include_grease) {
        std.mem.writeInt(u16, out[2..4], 43, .big);
        std.mem.writeInt(u16, out[4..6], 41, .big);
        std.mem.writeInt(u16, out[6..8], 0x4a4a, .big);
        std.mem.writeInt(u16, out[8..10], 1, .big);
        out[10] = 0x00;
        std.mem.writeInt(u16, out[11..13], 0x001d, .big);
        std.mem.writeInt(u16, out[13..15], 32, .big);
        @memcpy(out[15..47], &pub_key);
        return 47;
    }
    std.mem.writeInt(u16, out[2..4], 38, .big);
    std.mem.writeInt(u16, out[4..6], 36, .big);
    std.mem.writeInt(u16, out[6..8], 0x001d, .big);
    std.mem.writeInt(u16, out[8..10], 32, .big);
    @memcpy(out[10..42], &pub_key);
    return 42;
}

fn writeSupportedVersionsExt(out: []u8, include_grease: bool) usize {
    std.mem.writeInt(u16, out[0..2], @backingInt(ExtensionType.supported_versions), .big);
    if (include_grease) {
        std.mem.writeInt(u16, out[2..4], 5, .big);
        out[4] = 4;
        std.mem.writeInt(u16, out[5..7], 0x7a7a, .big);
        std.mem.writeInt(u16, out[7..9], 0x0304, .big);
        return 9;
    }
    std.mem.writeInt(u16, out[2..4], 3, .big);
    out[4] = 2;
    std.mem.writeInt(u16, out[5..7], 0x0304, .big);
    return 7;
}

fn writePskModesExt(out: []u8) usize {
    std.mem.writeInt(u16, out[0..2], @backingInt(ExtensionType.psk_key_exchange_modes), .big);
    std.mem.writeInt(u16, out[2..4], 2, .big);
    out[4] = 1;
    out[5] = 0x01;
    return 6;
}

fn hkdfExpandLabel(out: []u8, secret: [32]u8, label: []const u8, context: []const u8) void {
    var info: [128]u8 = undefined;
    var pos: usize = 0;
    std.mem.writeInt(u16, info[pos..][0..2], @intCast(out.len), .big);
    pos += 2;
    const prefix = "tls13 ";
    info[pos] = @intCast(prefix.len + label.len);
    pos += 1;
    @memcpy(info[pos .. pos + prefix.len], prefix);
    pos += prefix.len;
    @memcpy(info[pos .. pos + label.len], label);
    pos += label.len;
    info[pos] = @intCast(context.len);
    pos += 1;
    if (context.len > 0) {
        @memcpy(info[pos .. pos + context.len], context);
        pos += context.len;
    }
    HkdfSha256.expand(out, info[0..pos], secret);
}

fn deriveSecret(secret: [32]u8, label: []const u8, transcript_hash: [32]u8) [32]u8 {
    var out: [32]u8 = undefined;
    hkdfExpandLabel(&out, secret, label, &transcript_hash);
    return out;
}

fn deriveHandshakeSecrets(
    ecdhe_shared: [32]u8,
    ch_sh_hash: [32]u8,
) struct { handshake_secret: [32]u8, client_hs: [32]u8, server_hs: [32]u8 } {
    const zeros: [32]u8 = @splat(0);
    var empty_hash: [32]u8 = undefined;
    Sha256.hash(&.{}, &empty_hash, .{});

    const early_secret = HkdfSha256.extract(&zeros, &zeros);
    const derived = deriveSecret(early_secret, "derived", empty_hash);
    const handshake_secret = HkdfSha256.extract(&derived, &ecdhe_shared);
    return .{
        .handshake_secret = handshake_secret,
        .client_hs = deriveSecret(handshake_secret, "c hs traffic", ch_sh_hash),
        .server_hs = deriveSecret(handshake_secret, "s hs traffic", ch_sh_hash),
    };
}

fn deriveApplicationSecrets(
    handshake_secret: [32]u8,
    srv_fin_hash: [32]u8,
) struct { client_app: [32]u8, server_app: [32]u8 } {
    const zeros: [32]u8 = @splat(0);
    var empty_hash: [32]u8 = undefined;
    Sha256.hash(&.{}, &empty_hash, .{});

    const derived = deriveSecret(handshake_secret, "derived", empty_hash);
    const master_secret = HkdfSha256.extract(&derived, &zeros);
    return .{
        .client_app = deriveSecret(master_secret, "c ap traffic", srv_fin_hash),
        .server_app = deriveSecret(master_secret, "s ap traffic", srv_fin_hash),
    };
}

fn digestCopy(h: *const Sha256) [32]u8 {
    var copy = h.*;
    var out: [32]u8 = undefined;
    copy.final(&out);
    return out;
}

fn readUint24(b: *const [3]u8) usize {
    return (@as(usize, b[0]) << 16) | (@as(usize, b[1]) << 8) | @as(usize, b[2]);
}

fn writeUint24(b: *[3]u8, v: usize) void {
    b[0] = @intCast((v >> 16) & 0xff);
    b[1] = @intCast((v >> 8) & 0xff);
    b[2] = @intCast(v & 0xff);
}

fn fillRandom(buf: []u8) void {
    if (buf.len == 0) return;
    if (builtin.os.tag == .macos) {
        std.c.arc4random_buf(buf.ptr, buf.len);
        return;
    }
    if (builtin.os.tag == .linux) {
        var i: usize = 0;
        while (i < buf.len) {
            const rc = std.os.linux.getrandom(buf[i..].ptr, buf.len - i, 0);
            switch (std.posix.errno(rc)) {
                .SUCCESS => i += @intCast(rc),
                .INTR => continue,
                else => break,
            }
        }
        if (i == buf.len) return;
    }
    @memset(buf, 0xA5);
}

fn runTestHandshake(
    server: *RealityServerSession,
    client: *RealityClientSession,
    now_sec: u64,
) !void {
    var c2s: [8192]u8 = undefined;
    var s2c: [8192]u8 = undefined;

    const c1 = try client.stepHandshake(now_sec, &c2s);
    const c1_len = switch (c1) {
        .write_data => |n| n,
        else => return error.TestUnexpectedResult,
    };

    // Feed ClientHello incrementally to test buffering
    const split = c1_len / 2;
    _ = try server.feed(c2s[0..split]);
    try std.testing.expectEqual(ServerHandshakeStep.need_more, try server.stepHandshake(now_sec, &s2c));
    _ = try server.feed(c2s[split..c1_len]);

    const s1 = try server.stepHandshake(now_sec, &s2c);
    const s1_len = switch (s1) {
        .write_data => |n| n,
        else => return error.TestUnexpectedResult,
    };

    _ = try client.feed(s2c[0..s1_len]);
    const c2 = try client.stepHandshake(now_sec, &c2s);
    const c2_len = switch (c2) {
        .write_data => |n| n,
        else => return error.TestUnexpectedResult,
    };

    _ = try server.feed(c2s[0..c2_len]);
    const s2 = try server.stepHandshake(now_sec, &s2c);
    try std.testing.expectEqual(ServerHandshakeStep.complete, s2);
    try std.testing.expectEqual(ClientHandshakeStep.complete, try client.stepHandshake(now_sec, &c2s));
}

test "REALITY handshake and AEAD data transfer for chrome and firefox" {
    const server_kp = X25519.KeyPair.generateDeterministic(@splat(0x11));
    const short_id = [_]u8{ 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04 };
    const now_sec: u64 = 1_700_000_000;

    const cases = [_]struct {
        fp: BrowserFingerprint,
        cs: CipherSuite,
    }{
        .{ .fp = .chrome, .cs = .tls_aes_128_gcm_sha256 },
        .{ .fp = .firefox, .cs = .tls_chacha20_poly1305_sha256 },
    };

    for (cases) |tc| {
        var server = RealityServerSession.init(.{
            .private_key = server_kp.secret_key,
            .short_ids = &.{short_id},
            .server_names = &.{"www.example.com"},
            .max_time_diff_sec = 60,
        });
        var client = RealityClientSession.init(.{
            .server_public_key = server_kp.public_key,
            .short_id = short_id,
            .server_name = "www.example.com",
            .fingerprint = tc.fp,
            .cipher_suite = tc.cs,
        });

        try runTestHandshake(&server, &client, now_sec);

        // Client -> Server encrypted data (including > MAX_TLS_PLAINTEXT_CHUNK split)
        var big_msg: [MAX_TLS_PLAINTEXT_CHUNK + 100]u8 = undefined;
        for (&big_msg, 0..) |*b, i| b.* = @truncate(i);

        var rec_buf: [MAX_RECORD_PAYLOAD_LEN + TLS_RECORD_HEADER_LEN]u8 = undefined;
        var out_buf: [MAX_RECORD_PAYLOAD_LEN]u8 = undefined;

        const enc1 = try client.encryptRecord(&big_msg, &rec_buf);
        try std.testing.expectEqual(MAX_TLS_PLAINTEXT_CHUNK, enc1.consumed);

        const dec1 = try server.decryptRecord(rec_buf[0..enc1.written], &out_buf);
        switch (dec1) {
            .data => |d| {
                try std.testing.expectEqual(MAX_TLS_PLAINTEXT_CHUNK, d.written);
                try std.testing.expectEqualSlices(u8, big_msg[0..MAX_TLS_PLAINTEXT_CHUNK], out_buf[0..d.written]);
            },
            else => return error.TestUnexpectedResult,
        }

        // Server -> Client encrypted data
        const reply = "hello from pure-zig reality server";
        const enc2 = try server.encryptRecord(reply, &rec_buf);
        const dec2 = try client.decryptRecord(rec_buf[0..enc2.written], &out_buf);
        switch (dec2) {
            .data => |d| {
                try std.testing.expectEqualSlices(u8, reply, out_buf[0..d.written]);
            },
            else => return error.TestUnexpectedResult,
        }
    }
}

test "REALITY optional MLDSA65 server authentication" {
    const server_kp = X25519.KeyPair.generateDeterministic(@splat(0x22));
    const mldsa_kp = try MLDSA65.KeyPair.generateDeterministic(@splat(0x33));
    const short_id = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    const now_sec: u64 = 1_700_000_000;

    var server = RealityServerSession.init(.{
        .private_key = server_kp.secret_key,
        .short_ids = &.{short_id},
        .server_names = &.{"pq.example.com"},
        .mldsa65_keypair = mldsa_kp,
    });
    var client = RealityClientSession.init(.{
        .server_public_key = server_kp.public_key,
        .short_id = short_id,
        .server_name = "pq.example.com",
        .fingerprint = .chrome,
        .mldsa65_public_key = mldsa_kp.public_key,
    });

    try runTestHandshake(&server, &client, now_sec);
}

test "REALITY bad short_id triggers fallback_to_dest with raw ClientHello" {
    const server_kp = X25519.KeyPair.generateDeterministic(@splat(0x44));
    const now_sec: u64 = 1_700_000_000;

    var server = RealityServerSession.init(.{
        .private_key = server_kp.secret_key,
        .short_ids = &.{.{ 0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44 }},
        .server_names = &.{"www.example.com"},
    });
    var client = RealityClientSession.init(.{
        .server_public_key = server_kp.public_key,
        .short_id = .{ 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 },
        .server_name = "www.example.com",
    });

    var c2s: [2048]u8 = undefined;
    var s2c: [2048]u8 = undefined;
    const c1 = try client.stepHandshake(now_sec, &c2s);
    const c1_len = switch (c1) {
        .write_data => |n| n,
        else => return error.TestUnexpectedResult,
    };

    _ = try server.feed(c2s[0..c1_len]);
    const res = try server.stepHandshake(now_sec, &s2c);
    switch (res) {
        .fallback_to_dest => |raw| {
            try std.testing.expectEqualSlices(u8, c2s[0..c1_len], raw);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "REALITY expired timestamp triggers fallback_to_dest" {
    const server_kp = X25519.KeyPair.generateDeterministic(@splat(0x55));
    const short_id = [_]u8{ 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80 };

    var server = RealityServerSession.init(.{
        .private_key = server_kp.secret_key,
        .short_ids = &.{short_id},
        .server_names = &.{"www.example.com"},
        .max_time_diff_sec = 60,
    });
    var client = RealityClientSession.init(.{
        .server_public_key = server_kp.public_key,
        .short_id = short_id,
        .server_name = "www.example.com",
    });

    var c2s: [2048]u8 = undefined;
    var s2c: [2048]u8 = undefined;
    const c1 = try client.stepHandshake(1_700_000_000, &c2s);
    const c1_len = switch (c1) {
        .write_data => |n| n,
        else => return error.TestUnexpectedResult,
    };

    _ = try server.feed(c2s[0..c1_len]);
    const res = try server.stepHandshake(1_700_000_120, &s2c);
    switch (res) {
        .fallback_to_dest => |raw| {
            try std.testing.expectEqualSlices(u8, c2s[0..c1_len], raw);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "REALITY tampered ClientHello triggers fallback_to_dest" {
    const server_kp = X25519.KeyPair.generateDeterministic(@splat(0x66));
    const short_id = [_]u8{ 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80 };
    const now_sec: u64 = 1_700_000_000;

    var server = RealityServerSession.init(.{
        .private_key = server_kp.secret_key,
        .short_ids = &.{short_id},
        .server_names = &.{"www.example.com"},
    });
    var client = RealityClientSession.init(.{
        .server_public_key = server_kp.public_key,
        .short_id = short_id,
        .server_name = "www.example.com",
    });

    var c2s: [2048]u8 = undefined;
    var s2c: [2048]u8 = undefined;
    const c1 = try client.stepHandshake(now_sec, &c2s);
    const c1_len = switch (c1) {
        .write_data => |n| n,
        else => return error.TestUnexpectedResult,
    };

    // Tamper with a byte inside the ClientHello extensions (changes AAD)
    c2s[c1_len - 3] ^= 0xff;

    _ = try server.feed(c2s[0..c1_len]);
    const res = try server.stepHandshake(now_sec, &s2c);
    switch (res) {
        .fallback_to_dest => |raw| {
            try std.testing.expectEqualSlices(u8, c2s[0..c1_len], raw);
        },
        else => return error.TestUnexpectedResult,
    }
}
