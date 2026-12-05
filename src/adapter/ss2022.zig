const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const sys = @import("../platform/sys.zig");
const address = @import("../core/address.zig");
const router_mod = @import("../routing/router.zig");
const poller_mod = @import("../runtime/poller.zig");
const tcp_lifecycle = @import("../runtime/tcp_lifecycle.zig");
const duplex_pump = @import("../runtime/duplex_pump.zig");
const worker_mod = @import("../runtime/worker.zig");
const l4_tcp = @import("l4_tcp.zig");

pub const enabled: bool = build_options.with_ss2022;
pub const ss2022 = if (enabled) @import("../protocol/ss2022.zig") else struct {};

pub const Worker = worker_mod.Worker;
pub const WorkerConfig = worker_mod.WorkerConfig;

pub const Ss2022AdapterError = error{
    Ss2022Disabled,
    InvalidServerAddress,
    UnsupportedAddressType,
};

pub const Ss2022Options = if (enabled) struct {
    psk: ss2022.Psk,
    direct_opts: l4_tcp.DirectOptions = .{},
} else struct {
    direct_opts: l4_tcp.DirectOptions = .{},
};

const MAX_CHUNK_BUF: usize = 16384 + 128;
const MAX_TX_BUF: usize = 16384 + 256;

const TcpSessionState = enum(u3) {
    none,
    reading_request,
    connecting,
    relay,
};

pub const Ss2022TcpServer = if (!enabled) struct {
    pub fn init(_: std.mem.Allocator, _: sys.Fd, _: router_mod.Router, _: WorkerConfig, _: Ss2022Options) !@This() {
        return Ss2022AdapterError.Ss2022Disabled;
    }
    pub fn deinit(_: *@This()) void {}
    pub fn step(_: *@This(), _: ?i64) !usize {
        return Ss2022AdapterError.Ss2022Disabled;
    }
} else struct {
    allocator: std.mem.Allocator,
    worker: Worker,
    router: router_mod.Router,
    opts: Ss2022Options,
    replay_filter: ss2022.DefaultReplayFilter = .{},
    states: []TcpSessionState,
    session_gens: []u24,
    client_salts: [][ss2022.MAX_SALT_LEN]u8,
    recv_subkeys: [][ss2022.MAX_KEY_LEN]u8,
    recv_nonces: [][ss2022.TCP_NONCE_LEN]u8,
    recv_chunk_lens: []?u16,
    send_subkeys: [][ss2022.MAX_KEY_LEN]u8,
    send_nonces: [][ss2022.TCP_NONCE_LEN]u8,
    resp_sent: []bool,
    rx_bufs: [][MAX_CHUNK_BUF]u8,
    rx_lens: []usize,
    tx_bufs: [][MAX_TX_BUF]u8,
    tx_lens: []usize,
    tx_offs: []usize,

    pub fn init(
        allocator: std.mem.Allocator,
        listener_fd: sys.Fd,
        router: router_mod.Router,
        cfg: WorkerConfig,
        opts: Ss2022Options,
    ) !Ss2022TcpServer {
        var worker = try Worker.init(allocator, listener_fd, cfg);
        errdefer worker.deinit(allocator);

        const cap: usize = cfg.budgets.tcp_sessions;
        const states = try allocator.alloc(TcpSessionState, cap);
        errdefer allocator.free(states);
        @memset(states, .none);

        const session_gens = try allocator.alloc(u24, cap);
        errdefer allocator.free(session_gens);
        @memset(session_gens, 0);

        const client_salts = try allocator.alloc([ss2022.MAX_SALT_LEN]u8, cap);
        errdefer allocator.free(client_salts);

        const recv_subkeys = try allocator.alloc([ss2022.MAX_KEY_LEN]u8, cap);
        errdefer allocator.free(recv_subkeys);

        const recv_nonces = try allocator.alloc([ss2022.TCP_NONCE_LEN]u8, cap);
        errdefer allocator.free(recv_nonces);

        const recv_chunk_lens = try allocator.alloc(?u16, cap);
        errdefer allocator.free(recv_chunk_lens);
        @memset(recv_chunk_lens, null);

        const send_subkeys = try allocator.alloc([ss2022.MAX_KEY_LEN]u8, cap);
        errdefer allocator.free(send_subkeys);

        const send_nonces = try allocator.alloc([ss2022.TCP_NONCE_LEN]u8, cap);
        errdefer allocator.free(send_nonces);

        const resp_sent = try allocator.alloc(bool, cap);
        errdefer allocator.free(resp_sent);
        @memset(resp_sent, false);

        const rx_bufs = try allocator.alloc([MAX_CHUNK_BUF]u8, cap);
        errdefer allocator.free(rx_bufs);

        const rx_lens = try allocator.alloc(usize, cap);
        errdefer allocator.free(rx_lens);
        @memset(rx_lens, 0);

        const tx_bufs = try allocator.alloc([MAX_TX_BUF]u8, cap);
        errdefer allocator.free(tx_bufs);

        const tx_lens = try allocator.alloc(usize, cap);
        errdefer allocator.free(tx_lens);
        @memset(tx_lens, 0);

        const tx_offs = try allocator.alloc(usize, cap);
        errdefer allocator.free(tx_offs);
        @memset(tx_offs, 0);

        return .{
            .allocator = allocator,
            .worker = worker,
            .router = router,
            .opts = opts,
            .states = states,
            .session_gens = session_gens,
            .client_salts = client_salts,
            .recv_subkeys = recv_subkeys,
            .recv_nonces = recv_nonces,
            .recv_chunk_lens = recv_chunk_lens,
            .send_subkeys = send_subkeys,
            .send_nonces = send_nonces,
            .resp_sent = resp_sent,
            .rx_bufs = rx_bufs,
            .rx_lens = rx_lens,
            .tx_bufs = tx_bufs,
            .tx_lens = tx_lens,
            .tx_offs = tx_offs,
        };
    }

    pub fn deinit(self: *Ss2022TcpServer) void {
        self.allocator.free(self.tx_offs);
        self.allocator.free(self.tx_lens);
        self.allocator.free(self.tx_bufs);
        self.allocator.free(self.rx_lens);
        self.allocator.free(self.rx_bufs);
        self.allocator.free(self.resp_sent);
        self.allocator.free(self.send_nonces);
        self.allocator.free(self.send_subkeys);
        self.allocator.free(self.recv_chunk_lens);
        self.allocator.free(self.recv_nonces);
        self.allocator.free(self.recv_subkeys);
        self.allocator.free(self.client_salts);
        self.allocator.free(self.session_gens);
        self.allocator.free(self.states);
        self.worker.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn step(self: *Ss2022TcpServer, max_wait_ms: ?i64) !usize {
        return self.worker.stepWithHandler(max_wait_ms, self);
    }

    pub fn activeSessions(self: *const Ss2022TcpServer) u32 {
        return self.worker.sessions.activeCount();
    }

    pub fn onAccept(
        self: *Ss2022TcpServer,
        w: *Worker,
        client_fd: sys.Fd,
        _: sys.SockAddr,
        now_ms: i64,
    ) void {
        const handle = w.acceptSession(client_fd, sys.invalid_fd, .handshake, now_ms) catch {
            sys.closeSocket(client_fd);
            return;
        };
        const slot = handle.slot;
        self.states[slot] = .reading_request;
        self.session_gens[slot] = handle.gen;
        self.recv_chunk_lens[slot] = null;
        self.resp_sent[slot] = false;
        self.rx_lens[slot] = 0;
        self.tx_lens[slot] = 0;
        self.tx_offs[slot] = 0;
        w.setInterest(slot, handle.gen, .client, .{ .read = true, .write = false });
    }

    pub fn onHandshakeEvent(
        self: *Ss2022TcpServer,
        w: *Worker,
        slot: u32,
        gen: u24,
        ev: poller_mod.ReadyEvent,
        now_ms: i64,
    ) void {
        if (w.sessions.get(slot, gen) == null) return;
        switch (self.states[slot]) {
            .reading_request => self.readRequest(w, slot, gen, ev.eof, now_ms),
            .relay => self.handleClientRelay(w, slot, gen, ev, now_ms),
            else => {},
        }
    }

    pub fn onConnectComplete(
        self: *Ss2022TcpServer,
        w: *Worker,
        slot: u32,
        gen: u24,
        ok: bool,
        now_ms: i64,
    ) void {
        if (w.sessions.get(slot, gen) == null) return;
        if (!ok) {
            self.abortSession(w, slot, gen);
            return;
        }
        self.enterRelayState(w, slot, gen, now_ms);
    }

    pub fn onAuxEvent(
        self: *Ss2022TcpServer,
        w: *Worker,
        ev: poller_mod.ReadyEvent,
        now_ms: i64,
    ) void {
        if (ev.token.kind != .udp_assoc or ev.token.role != .target) return;
        const slot = ev.token.slot;
        const gen = ev.token.gen;
        const s = w.sessions.get(slot, gen) orelse return;
        if (ev.fd) |f| if (f != s.target_fd) return;
        if (ev.err) {
            self.abortSession(w, slot, gen);
            return;
        }
        if (self.states[slot] != .relay) return;

        if (ev.writable) {
            const out = duplex_pump.pumpWrite(sys, s.target_fd, .client_to_target, &s.lifecycle, &w.pool);
            self.applyTargetWriteOutcome(w, slot, gen, out, now_ms);
        }
        if (w.sessions.get(slot, gen) == null or self.states[slot] != .relay) return;

        if (ev.readable or ev.eof) {
            while (s.lifecycle.canReadSource(.target_to_client)) {
                const h = w.pool.acquire() orelse {
                    self.setTargetAuxInterest(w, slot, gen, .{ .read = false, .write = s.target_interest.write });
                    break;
                };
                const res = sys.readSocket(s.target_fd, w.pool.slice(h)) catch {
                    w.pool.release(h) catch {};
                    self.abortSession(w, slot, gen);
                    return;
                };
                switch (res) {
                    .Ok => |n| {
                        if (n == 0) {
                            w.pool.release(h) catch {};
                            const eof_act = s.lifecycle.onSourceEof(.target_to_client, now_ms);
                            if (eof_act.session_terminated) {
                                self.abortSession(w, slot, gen);
                                return;
                            }
                            self.setTargetAuxInterest(w, slot, gen, .{ .read = false, .write = s.target_interest.write });
                            break;
                        }
                        const act = s.lifecycle.onDataRead(.target_to_client, h, n) catch {
                            w.pool.release(h) catch {};
                            self.abortSession(w, slot, gen);
                            return;
                        };
                        if (act.unregister_source_read) {
                            self.setTargetAuxInterest(w, slot, gen, .{ .read = false, .write = s.target_interest.write });
                        }
                        self.flushTargetToClient(w, slot, gen, now_ms);
                        if (w.sessions.get(slot, gen) == null or self.states[slot] != .relay) return;
                    },
                    .Eof => {
                        w.pool.release(h) catch {};
                        const eof_act = s.lifecycle.onSourceEof(.target_to_client, now_ms);
                        if (eof_act.session_terminated) {
                            self.abortSession(w, slot, gen);
                            return;
                        }
                        self.setTargetAuxInterest(w, slot, gen, .{ .read = false, .write = s.target_interest.write });
                        break;
                    },
                    .WouldBlock => {
                        w.pool.release(h) catch {};
                        break;
                    },
                    .Reset => {
                        w.pool.release(h) catch {};
                        self.abortSession(w, slot, gen);
                        return;
                    },
                }
            }
        }
    }

    fn abortSession(self: *Ss2022TcpServer, w: *Worker, slot: u32, gen: u24) void {
        self.states[slot] = .none;
        w.closeSession(slot, gen);
    }

    fn setTargetAuxInterest(self: *Ss2022TcpServer, w: *Worker, slot: u32, gen: u24, next: poller_mod.Interest) void {
        _ = self;
        const s = w.sessions.get(slot, gen) orelse return;
        if (s.target_fd == sys.invalid_fd) return;
        if (@as(u2, @bitCast(s.target_interest)) == @as(u2, @bitCast(next))) return;
        w.poller.modify(s.target_fd, s.target_interest, next, .{
            .kind = .udp_assoc,
            .role = .target,
            .gen = gen,
            .slot = slot,
        }) catch return;
        s.target_interest = next;
    }

    fn readRequest(self: *Ss2022TcpServer, w: *Worker, slot: u32, gen: u24, eof_hint: bool, now_ms: i64) void {
        const s = w.sessions.get(slot, gen) orelse return;
        while (self.rx_lens[slot] < self.rx_bufs[slot].len) {
            const res = sys.readSocket(s.client_fd, self.rx_bufs[slot][self.rx_lens[slot]..]) catch {
                self.abortSession(w, slot, gen);
                return;
            };
            switch (res) {
                .Ok => |n| {
                    if (n == 0) {
                        self.abortSession(w, slot, gen);
                        return;
                    }
                    self.rx_lens[slot] += n;
                    var init_payload: [MAX_CHUNK_BUF]u8 = undefined;
                    const now_sec = sys.realtimeSec();
                    const req = ss2022.decodeClientRequest(
                        &self.opts.psk,
                        self.rx_bufs[slot][0..self.rx_lens[slot]],
                        now_sec,
                        &self.replay_filter,
                        &init_payload,
                    ) catch |err| switch (err) {
                        error.UnexpectedEof => continue,
                        else => {
                            self.abortSession(w, slot, gen);
                            return;
                        },
                    };

                    if (self.router.route(req.endpoint) == .block) {
                        self.abortSession(w, slot, gen);
                        return;
                    }

                    @memcpy(self.client_salts[slot][0..req.salt_len], req.salt[0..req.salt_len]);
                    @memcpy(self.recv_subkeys[slot][0..req.salt_len], req.subkey[0..req.salt_len]);
                    self.recv_nonces[slot] = req.next_nonce;

                    const rem = self.rx_lens[slot] - req.consumed;
                    if (rem > 0) {
                        std.mem.copyForwards(u8, self.rx_bufs[slot][0..rem], self.rx_bufs[slot][req.consumed..self.rx_lens[slot]]);
                    }
                    self.rx_lens[slot] = rem;

                    if (req.initial_payload_len > 0) {
                        const h = w.pool.acquire() orelse {
                            self.abortSession(w, slot, gen);
                            return;
                        };
                        const dst = w.pool.slice(h);
                        const take = @min(dst.len, req.initial_payload_len);
                        @memcpy(dst[0..take], init_payload[0..take]);
                        _ = s.lifecycle.onDataRead(.client_to_target, h, take) catch {
                            w.pool.release(h) catch {};
                            self.abortSession(w, slot, gen);
                            return;
                        };
                    }

                    self.connectTarget(w, slot, gen, req.endpoint, now_ms);
                    return;
                },
                .Eof, .Reset => {
                    self.abortSession(w, slot, gen);
                    return;
                },
                .WouldBlock => {
                    if (eof_hint) self.abortSession(w, slot, gen);
                    return;
                },
            }
        }
        self.abortSession(w, slot, gen);
    }

    fn connectTarget(self: *Ss2022TcpServer, w: *Worker, slot: u32, gen: u24, ep: address.Endpoint, now_ms: i64) void {
        const info = l4_tcp.endpointToSockAddr(ep) orelse {
            self.abortSession(w, slot, gen);
            return;
        };
        const target_fd = sys.createNonBlockingTcpSocket(info.family) catch {
            self.abortSession(w, slot, gen);
            return;
        };
        l4_tcp.applyDirectOptions(target_fd, self.opts.direct_opts) catch {
            sys.closeSocket(target_fd);
            self.abortSession(w, slot, gen);
            return;
        };
        const conn_res = sys.connectNonBlocking(target_fd, info.sa.asSockAddr(), info.sa.len) catch {
            sys.closeSocket(target_fd);
            self.abortSession(w, slot, gen);
            return;
        };
        const connected = (conn_res == .Connected);
        const interest: poller_mod.Interest = if (connected) .{ .read = true } else .{ .write = true };
        w.attachTarget(slot, gen, target_fd, interest) catch {
            sys.closeSocket(target_fd);
            self.abortSession(w, slot, gen);
            return;
        };
        w.setInterest(slot, gen, .client, .{ .read = false, .write = false });
        if (connected) {
            self.enterRelayState(w, slot, gen, now_ms);
        } else {
            self.states[slot] = .connecting;
            const s = w.sessions.get(slot, gen) orelse return;
            s.phase = .connecting;
            w.armDeadline(slot, 0, now_ms + w.cfg.connect_timeout_ms);
        }
    }

    fn enterRelayState(self: *Ss2022TcpServer, w: *Worker, slot: u32, gen: u24, now_ms: i64) void {
        const s = w.sessions.get(slot, gen) orelse return;
        s.phase = .handshake;
        w.cancelDeadline(slot, 0);
        w.poller.unregister(s.target_fd, s.target_interest);
        w.poller.register(s.target_fd, .{ .read = true }, .{
            .kind = .udp_assoc,
            .role = .target,
            .gen = gen,
            .slot = slot,
        }) catch {
            self.abortSession(w, slot, gen);
            return;
        };
        s.target_interest = .{ .read = true };
        self.states[slot] = .relay;
        w.setInterest(slot, gen, .client, .{ .read = true, .write = false });

        const out = duplex_pump.pumpWrite(sys, s.target_fd, .client_to_target, &s.lifecycle, &w.pool);
        self.applyTargetWriteOutcome(w, slot, gen, out, now_ms);
        if (w.sessions.get(slot, gen) != null and self.rx_lens[slot] > 0) {
            self.processClientChunks(w, slot, gen, now_ms);
        }
    }

    fn handleClientRelay(self: *Ss2022TcpServer, w: *Worker, slot: u32, gen: u24, ev: poller_mod.ReadyEvent, now_ms: i64) void {
        const s = w.sessions.get(slot, gen) orelse return;
        if (ev.writable and self.tx_offs[slot] < self.tx_lens[slot]) {
            self.flushTxBuf(w, slot, gen);
            if (w.sessions.get(slot, gen) == null) return;
            if (self.tx_offs[slot] == self.tx_lens[slot]) {
                self.flushTargetToClient(w, slot, gen, now_ms);
            }
        }
        if (w.sessions.get(slot, gen) == null) return;
        if (ev.readable or ev.eof) {
            while (s.lifecycle.canReadSource(.client_to_target) and self.rx_lens[slot] < self.rx_bufs[slot].len) {
                const res = sys.readSocket(s.client_fd, self.rx_bufs[slot][self.rx_lens[slot]..]) catch {
                    self.abortSession(w, slot, gen);
                    return;
                };
                switch (res) {
                    .Ok => |n| {
                        if (n == 0) {
                            const eof_act = s.lifecycle.onSourceEof(.client_to_target, now_ms);
                            if (eof_act.shutdown_dest_write and s.target_fd != sys.invalid_fd) sys.shutdownWrite(s.target_fd);
                            if (eof_act.session_terminated) {
                                self.abortSession(w, slot, gen);
                                return;
                            }
                            w.setInterest(slot, gen, .client, .{ .read = false, .write = s.client_interest.write });
                            break;
                        }
                        self.rx_lens[slot] += n;
                        self.processClientChunks(w, slot, gen, now_ms);
                        if (w.sessions.get(slot, gen) == null) return;
                    },
                    .Eof => {
                        const eof_act = s.lifecycle.onSourceEof(.client_to_target, now_ms);
                        if (eof_act.shutdown_dest_write and s.target_fd != sys.invalid_fd) sys.shutdownWrite(s.target_fd);
                        if (eof_act.session_terminated) {
                            self.abortSession(w, slot, gen);
                            return;
                        }
                        w.setInterest(slot, gen, .client, .{ .read = false, .write = s.client_interest.write });
                        break;
                    },
                    .WouldBlock => break,
                    .Reset => {
                        self.abortSession(w, slot, gen);
                        return;
                    },
                }
            }
        }
    }

    fn processClientChunks(self: *Ss2022TcpServer, w: *Worker, slot: u32, gen: u24, now_ms: i64) void {
        const s = w.sessions.get(slot, gen) orelse return;
        const method = self.opts.psk.method;
        const klen = method.keyLen();
        const subkey = self.recv_subkeys[slot][0..klen];

        while (true) {
            if (self.recv_chunk_lens[slot] == null) {
                const need = 2 + ss2022.TAG_LEN;
                if (self.rx_lens[slot] < need) break;
                const clen = ss2022.decodeChunkLen(method, subkey, &self.recv_nonces[slot], self.rx_bufs[slot][0..need]) catch {
                    self.abortSession(w, slot, gen);
                    return;
                };
                self.recv_chunk_lens[slot] = clen;
                const rem = self.rx_lens[slot] - need;
                if (rem > 0) std.mem.copyForwards(u8, self.rx_bufs[slot][0..rem], self.rx_bufs[slot][need..self.rx_lens[slot]]);
                self.rx_lens[slot] = rem;
            }
            const clen = self.recv_chunk_lens[slot].?;
            const need = @as(usize, clen) + ss2022.TAG_LEN;
            if (self.rx_lens[slot] < need) break;

            const h = w.pool.acquire() orelse break;
            const dec_len = ss2022.decodeChunkPayload(method, subkey, &self.recv_nonces[slot], clen, self.rx_bufs[slot][0..need], w.pool.slice(h)) catch {
                w.pool.release(h) catch {};
                self.abortSession(w, slot, gen);
                return;
            };
            self.recv_chunk_lens[slot] = null;
            const rem = self.rx_lens[slot] - need;
            if (rem > 0) std.mem.copyForwards(u8, self.rx_bufs[slot][0..rem], self.rx_bufs[slot][need..self.rx_lens[slot]]);
            self.rx_lens[slot] = rem;

            const act = s.lifecycle.onDataRead(.client_to_target, h, dec_len) catch {
                w.pool.release(h) catch {};
                self.abortSession(w, slot, gen);
                return;
            };
            if (act.unregister_source_read) {
                w.setInterest(slot, gen, .client, .{ .read = false, .write = s.client_interest.write });
            }
            const out = duplex_pump.pumpWrite(sys, s.target_fd, .client_to_target, &s.lifecycle, &w.pool);
            self.applyTargetWriteOutcome(w, slot, gen, out, now_ms);
            if (w.sessions.get(slot, gen) == null) return;
        }
    }

    fn flushTxBuf(self: *Ss2022TcpServer, w: *Worker, slot: u32, gen: u24) void {
        const s = w.sessions.get(slot, gen) orelse return;
        while (self.tx_offs[slot] < self.tx_lens[slot]) {
            const res = sys.writeSocket(s.client_fd, self.tx_bufs[slot][self.tx_offs[slot]..self.tx_lens[slot]]) catch {
                self.abortSession(w, slot, gen);
                return;
            };
            switch (res) {
                .Ok => |n| {
                    if (n == 0) {
                        self.abortSession(w, slot, gen);
                        return;
                    }
                    self.tx_offs[slot] += n;
                },
                .WouldBlock => {
                    w.setInterest(slot, gen, .client, .{ .read = s.client_interest.read, .write = true });
                    return;
                },
                .BrokenPipe, .Reset => {
                    self.abortSession(w, slot, gen);
                    return;
                },
            }
        }
        self.tx_lens[slot] = 0;
        self.tx_offs[slot] = 0;
        w.setInterest(slot, gen, .client, .{ .read = s.client_interest.read, .write = false });
    }

    fn flushTargetToClient(self: *Ss2022TcpServer, w: *Worker, slot: u32, gen: u24, _: i64) void {
        const s = w.sessions.get(slot, gen) orelse return;
        if (self.tx_offs[slot] < self.tx_lens[slot]) {
            self.flushTxBuf(w, slot, gen);
            if (self.tx_offs[slot] < self.tx_lens[slot]) return;
        }
        const d_idx = @backingInt(tcp_lifecycle.Direction.target_to_client);
        const method = self.opts.psk.method;
        const slen = method.saltLen();

        while (s.lifecycle.queues[d_idx].peek(&w.pool)) |slice| {
            if (!self.resp_sent[slot]) {
                var resp_salt: [ss2022.MAX_SALT_LEN]u8 = @splat(0);
                fillRandom(resp_salt[0..slen]);
                const now_u64: u64 = @intCast(@max(0, sys.realtimeSec()));
                const enc_len = ss2022.encodeServerResponse(
                    &self.opts.psk,
                    resp_salt[0..slen],
                    self.client_salts[slot][0..slen],
                    now_u64,
                    slice,
                    &self.tx_bufs[slot],
                ) catch {
                    self.abortSession(w, slot, gen);
                    return;
                };
                ss2022.deriveSessionSubkey(method, self.opts.psk.slice(), resp_salt[0..slen], &self.send_subkeys[slot]) catch {
                    self.abortSession(w, slot, gen);
                    return;
                };
                self.send_nonces[slot] = @splat(0);
                self.send_nonces[slot][0] = 1;
                self.resp_sent[slot] = true;
                self.tx_lens[slot] = enc_len;
                self.tx_offs[slot] = 0;
            } else {
                const enc_len = ss2022.encodeChunk(
                    method,
                    self.send_subkeys[slot][0..slen],
                    &self.send_nonces[slot],
                    slice,
                    &self.tx_bufs[slot],
                ) catch {
                    self.abortSession(w, slot, gen);
                    return;
                };
                self.tx_lens[slot] = enc_len;
                self.tx_offs[slot] = 0;
            }

            const res = s.lifecycle.onDestWrite(.target_to_client, slice.len) catch {
                self.abortSession(w, slot, gen);
                return;
            };
            if (res.consumed_handle) |h| w.pool.release(h) catch {};
            if (res.action.resume_source_read and s.target_fd != sys.invalid_fd) {
                self.setTargetAuxInterest(w, slot, gen, .{ .read = true, .write = s.target_interest.write });
            }

            self.flushTxBuf(w, slot, gen);
            if (w.sessions.get(slot, gen) == null) return;
            if (self.tx_offs[slot] < self.tx_lens[slot]) return;
            if (res.action.session_terminated or res.action.shutdown_dest_write) {
                self.abortSession(w, slot, gen);
                return;
            }
        }
    }

    fn applyTargetWriteOutcome(self: *Ss2022TcpServer, w: *Worker, slot: u32, gen: u24, out: duplex_pump.PumpOutcome, _: i64) void {
        if (out.aborted or out.terminated) {
            self.abortSession(w, slot, gen);
            return;
        }
        const s = w.sessions.get(slot, gen) orelse return;
        if (out.resume_source_read) {
            w.setInterest(slot, gen, .client, .{ .read = true, .write = s.client_interest.write });
        }
        if (out.want_dest_write) {
            self.setTargetAuxInterest(w, slot, gen, .{ .read = s.target_interest.read, .write = true });
        } else if (out.unregister_dest_write) {
            self.setTargetAuxInterest(w, slot, gen, .{ .read = s.target_interest.read, .write = false });
        }
    }
};

pub const Ss2022UdpServer = if (!enabled) struct {
    pub fn init(_: std.mem.Allocator, _: sys.SockAddr, _: WorkerConfig, _: Ss2022Options) !@This() {
        return Ss2022AdapterError.Ss2022Disabled;
    }
    pub fn deinit(_: *@This()) void {}
    pub fn step(_: *@This(), _: ?i64) !usize {
        return Ss2022AdapterError.Ss2022Disabled;
    }
} else struct {
    const Poller = poller_mod.PollerType(sys);
    const Assoc = struct {
        client_sa: sys.SockAddr,
        client_session_id: u64,
        server_session_id: u64,
        server_pkt_id: u64 = 0,
        target_fd: sys.Fd,
        target_sa: sys.SockAddr,
        replay: ss2022.UdpReplayWindow = .{},
    };

    allocator: std.mem.Allocator,
    poller: Poller,
    listen_fd: sys.Fd,
    psk: ss2022.Psk,
    assocs: []?Assoc,

    pub fn init(allocator: std.mem.Allocator, listen_sa: sys.SockAddr, cfg: WorkerConfig, opts: Ss2022Options) !Ss2022UdpServer {
        var poller = try Poller.init();
        errdefer poller.deinit();

        const fam: sys.AddressFamily = if (listen_sa.getIp6() != null) .ipv6 else .ipv4;
        const fd = try sys.createNonBlockingUdpSocket(fam);
        errdefer sys.closeSocket(fd);
        try sys.setReuseAddress(fd);
        try sys.bindSocket(fd, listen_sa.asSockAddr(), listen_sa.len);
        try poller.register(fd, .{ .read = true }, .{ .kind = .listener, .role = .none, .gen = 1, .slot = 0 });

        const cap = @max(@as(usize, 1), cfg.budgets.udp_associations);
        const assocs = try allocator.alloc(?Assoc, cap);
        @memset(assocs, null);

        return .{
            .allocator = allocator,
            .poller = poller,
            .listen_fd = fd,
            .psk = opts.psk,
            .assocs = assocs,
        };
    }

    pub fn deinit(self: *Ss2022UdpServer) void {
        for (self.assocs) |maybe_a| {
            if (maybe_a) |a| {
                self.poller.unregister(a.target_fd, .{ .read = true });
                sys.closeSocket(a.target_fd);
            }
        }
        self.allocator.free(self.assocs);
        self.poller.unregister(self.listen_fd, .{ .read = true });
        sys.closeSocket(self.listen_fd);
        self.poller.deinit();
        self.* = undefined;
    }

    pub fn localPort(self: *const Ss2022UdpServer) !u16 {
        const sa = try sys.getLocalAddr(self.listen_fd);
        return sa.getPort() orelse 0;
    }

    pub fn step(self: *Ss2022UdpServer, max_wait_ms: ?i64) !usize {
        var events: [64]poller_mod.ReadyEvent = undefined;
        const n = try self.poller.poll(&events, max_wait_ms);
        for (events[0..n]) |ev| {
            if (ev.token.kind == .listener) {
                self.handleClientReadable();
            } else if (ev.token.kind == .udp_assoc) {
                self.handleTargetReadable(ev.token.slot);
            }
        }
        return n;
    }

    fn handleClientReadable(self: *Ss2022UdpServer) void {
        var buf: [2048]u8 = undefined;
        var out_buf: [2048]u8 = undefined;
        while (true) {
            const rr = sys.recvFrom(self.listen_fd, &buf) catch return;
            switch (rr) {
                .Ok => |pkt| {
                    const dec = ss2022.decodeUdpPacket(&self.psk, buf[0..pkt.len], sys.realtimeSec(), &out_buf) catch continue;
                    if (dec.stream_type != .client) continue;
                    const slot = self.findOrCreateAssoc(dec.session_id, pkt.addr, dec.endpoint) orelse continue;
                    var a = &self.assocs[slot].?;
                    a.replay.checkAndUpdate(dec.packet_id) catch continue;
                    _ = sys.sendTo(a.target_fd, dec.payload, a.target_sa.asSockAddr(), a.target_sa.len) catch {};
                },
                .WouldBlock, .Truncated => return,
            }
        }
    }

    fn handleTargetReadable(self: *Ss2022UdpServer, slot: u32) void {
        if (slot >= self.assocs.len) return;
        const a_ptr = &(self.assocs[slot] orelse return);
        var buf: [2048]u8 = undefined;
        var wire: [2048]u8 = undefined;
        while (true) {
            const rr = sys.recvFrom(a_ptr.target_fd, &buf) catch return;
            switch (rr) {
                .Ok => |pkt| {
                    const ep = sockAddrToEndpoint(a_ptr.target_sa) orelse continue;
                    const chacha_nonce: ?[ss2022.XCHACHA_NONCE_LEN]u8 = if (self.psk.method.isAes()) null else blk: {
                        var n: [ss2022.XCHACHA_NONCE_LEN]u8 = undefined;
                        fillRandom(&n);
                        break :blk n;
                    };
                    const wlen = ss2022.encodeUdpPacket(&self.psk, .{
                        .session_id = a_ptr.server_session_id,
                        .packet_id = a_ptr.server_pkt_id,
                        .stream_type = .server,
                        .timestamp = @intCast(@max(0, sys.realtimeSec())),
                        .client_session_id = a_ptr.client_session_id,
                        .endpoint = ep,
                        .payload = buf[0..pkt.len],
                    }, &.{}, chacha_nonce, &wire) catch continue;
                    a_ptr.server_pkt_id +%= 1;
                    _ = sys.sendTo(self.listen_fd, wire[0..wlen], a_ptr.client_sa.asSockAddr(), a_ptr.client_sa.len) catch {};
                },
                .WouldBlock, .Truncated => return,
            }
        }
    }

    fn findOrCreateAssoc(self: *Ss2022UdpServer, sid: u64, client_sa: sys.SockAddr, target_ep: address.Endpoint) ?usize {
        var free_idx: ?usize = null;
        for (self.assocs, 0..) |maybe_a, i| {
            if (maybe_a) |a| {
                if (a.client_session_id == sid) return i;
            } else if (free_idx == null) {
                free_idx = i;
            }
        }
        const idx = free_idx orelse return null;
        const target_info = l4_tcp.endpointToSockAddr(target_ep) orelse return null;
        const tfd = sys.createNonBlockingUdpSocket(target_info.family) catch return null;
        self.poller.register(tfd, .{ .read = true }, .{ .kind = .udp_assoc, .role = .target, .gen = 1, .slot = @intCast(idx) }) catch {
            sys.closeSocket(tfd);
            return null;
        };
        var srv_sid: u64 = 0;
        fillRandom(std.mem.asBytes(&srv_sid));
        self.assocs[idx] = .{
            .client_sa = client_sa,
            .client_session_id = sid,
            .server_session_id = srv_sid,
            .target_fd = tfd,
            .target_sa = target_info.sa,
        };
        return idx;
    }
};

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
                .SUCCESS => i += rc,
                .INTR => continue,
                else => unreachable,
            }
        }
    }
}

fn sockAddrToEndpoint(sa: sys.SockAddr) ?address.Endpoint {
    const port = sa.getPort() orelse return null;
    if (sa.getIp4()) |ip4| return .{ .addr = .{ .ipv4 = ip4 }, .port = port };
    if (sa.getIp6()) |ip6| return .{ .addr = .{ .ipv6 = ip6 }, .port = port };
    return null;
}
