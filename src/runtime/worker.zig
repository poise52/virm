const std = @import("std");
const sys = @import("../platform/sys.zig");
const config = @import("../core/config.zig");
const poller_mod = @import("poller.zig");
const buffer_pool = @import("buffer_pool.zig");
const wait_queue_mod = @import("wait_queue.zig");
const session_table = @import("session_table.zig");
const deadline_mod = @import("deadline.zig");
const tcp_lifecycle = @import("tcp_lifecycle.zig");
const duplex_pump = @import("duplex_pump.zig");
const user_registry = @import("../core/user_registry.zig");
const command_queue = @import("command_queue.zig");

const EventToken = poller_mod.EventToken;
const EventRole = poller_mod.EventRole;
const Interest = poller_mod.Interest;
const ReadyEvent = poller_mod.ReadyEvent;
const BufferPool = buffer_pool.BufferPool;
const WaitQueue = wait_queue_mod.WaitQueue;
const WaitEntry = wait_queue_mod.WaitEntry;
const SessionTable = session_table.SessionTable;
const DeadlineTracker = deadline_mod.DeadlineTracker;
const TcpLifecycle = tcp_lifecycle.TcpLifecycle;
const Direction = tcp_lifecycle.Direction;

pub const SessionPhase = enum(u2) {
    handshake,
    connecting,
    flushing_reply,
    relay,
};

pub const HandshakeEntry = struct {
    reply_buf: [262]u8 = undefined,
    reply_len: u16 = 0,
    reply_offset: usize = 0,
    pending_buf: [1024]u8 = undefined,
    pending_len: u16 = 0,
};

pub const WorkerConfig = struct {
    budgets: config.RuntimeBudgets = config.RuntimeBudgets.fromProfile(.openwrt_tiny),
    handshake_timeout_ms: i64 = 10_000,
    connect_timeout_ms: i64 = 10_000,
    reply_timeout_ms: i64 = 5_000,
    drain_timeout_ms: i64 = 5_000,
    buffer_wait_timeout_ms: i64 = wait_queue_mod.DEFAULT_BUFFER_WAIT_TIMEOUT_MS,
};

pub fn WorkerType(comptime Sys: type) type {
    const Poller = poller_mod.PollerType(Sys);

    return struct {
        const Self = @This();

        pub const TcpSession = struct {
            client_fd: Sys.Fd,
            target_fd: Sys.Fd,
            handshake_slot: u32 = 0,
            handshake_gen: u24 = 0,
            phase: SessionPhase,
            client_interest: Interest = .{},
            target_interest: Interest = .{},
            client_waiting_pool: bool = false,
            target_waiting_pool: bool = false,
            user_id: u128 = 0,
            registered_epoch: u64 = 0,
            user_record: ?*user_registry.UserRecord = null,
            lifecycle: TcpLifecycle,
        };

        poller: Poller,
        pool: BufferPool,
        wait_queue: WaitQueue,
        deadlines: DeadlineTracker,
        sessions: SessionTable(TcpSession),
        handshakes: SessionTable(HandshakeEntry),
        listener_fd: Sys.Fd,
        listener_gen: u24 = 1,
        cfg: WorkerConfig,
        cmd_queue: ?*command_queue.CommandQueueType(Sys) = null,
        user_registry: ?*user_registry.UserRegistry = null,
        shutdown_requested: bool = false,

        pub fn init(allocator: std.mem.Allocator, listener_fd: Sys.Fd, cfg: WorkerConfig) !Self {
            var poller = try Poller.init();
            errdefer poller.deinit();

            var pool = try BufferPool.initFromBudgets(allocator, cfg.budgets);
            errdefer pool.deinit(allocator);

            var wq = try WaitQueue.init(allocator, cfg.budgets.tcp_sessions, cfg.buffer_wait_timeout_ms);
            errdefer wq.deinit(allocator);

            const deadline_ids = std.math.mul(u32, cfg.budgets.tcp_sessions, 3) catch return error.OutOfMemory;
            var deadlines = try DeadlineTracker.init(allocator, deadline_ids);
            errdefer deadlines.deinit(allocator);

            var sessions = try SessionTable(TcpSession).init(allocator, cfg.budgets.tcp_sessions);
            errdefer sessions.deinit(allocator);

            var handshakes = try SessionTable(HandshakeEntry).init(allocator, cfg.budgets.handshakes);
            errdefer handshakes.deinit(allocator);

            if (listener_fd != Sys.invalid_fd) {
                try poller.register(listener_fd, .{ .read = true }, .{
                    .kind = .listener,
                    .role = .none,
                    .gen = 1,
                    .slot = 0,
                });
            }

            return .{
                .poller = poller,
                .pool = pool,
                .wait_queue = wq,
                .deadlines = deadlines,
                .sessions = sessions,
                .handshakes = handshakes,
                .listener_fd = listener_fd,
                .cfg = cfg,
            };
        }

        pub fn deinit(self: *Self, allocator: std.mem.Allocator) void {
            while (self.sessions.activeCount() > 0) {
                const slot = self.sessions.activeSlice()[0];
                const gen = self.sessions.getSlotUnchecked(slot).gen;
                self.closeSession(slot, gen);
            }
            if (self.listener_fd != Sys.invalid_fd) {
                self.poller.unregister(self.listener_fd, .{ .read = true });
            }
            if (self.cmd_queue) |q| {
                self.poller.unregister(q.wakeupFd(), .{ .read = true });
            }
            self.handshakes.deinit(allocator);
            self.sessions.deinit(allocator);
            self.deadlines.deinit(allocator);
            self.wait_queue.deinit(allocator);
            self.pool.deinit(allocator);
            self.poller.deinit();
            self.* = undefined;
        }

        pub fn step(self: *Self, max_wait_ms: ?i64) !usize {
            return self.stepWithHandler(max_wait_ms, .{});
        }

        pub fn stepWithHandler(self: *Self, max_wait_ms: ?i64, handler: anytype) !usize {
            const now_ms = Sys.monotonicMs();
            const aux_dl: ?i64 = if (comptime handlerDecl(@TypeOf(handler), "nextAuxDeadlineMs"))
                handler.nextAuxDeadlineMs()
            else
                null;
            const eff_timeout = self.computeTimeoutMsWithAux(now_ms, max_wait_ms, aux_dl);

            var events: [128]ReadyEvent = undefined;
            const n = try self.poller.poll(&events, eff_timeout);
            const post_ms = Sys.monotonicMs();

            for (events[0..n]) |ev| {
                self.dispatchEvent(ev, post_ms, handler);
            }

            self.drainWaitQueue(post_ms);
            self.processExpiredDeadlines(post_ms);
            if (comptime handlerDecl(@TypeOf(handler), "onTick")) {
                handler.onTick(self, post_ms);
            }
            return n;
        }

        pub fn acceptSession(self: *Self, client_fd: Sys.Fd, target_fd: Sys.Fd, phase: SessionPhase, now_ms: i64) !SessionTable(TcpSession).Handle {
            var hs_slot: u32 = 0;
            var hs_gen: u24 = 0;
            if (phase != .relay) {
                const hs = try self.handshakes.allocate(.{});
                hs_slot = hs.slot;
                hs_gen = hs.gen;
            }
            errdefer if (hs_gen != 0) {
                self.handshakes.release(hs_slot, hs_gen) catch {};
            };

            const handle = try self.sessions.allocate(.{
                .client_fd = client_fd,
                .target_fd = target_fd,
                .handshake_slot = hs_slot,
                .handshake_gen = hs_gen,
                .phase = phase,
                .lifecycle = TcpLifecycle.init(self.cfg.drain_timeout_ms),
            });
            errdefer self.sessions.release(handle.slot, handle.gen) catch {};

            const s = self.sessions.get(handle.slot, handle.gen).?;
            if (client_fd != Sys.invalid_fd) {
                const c_interest: Interest = .{ .read = (phase == .relay or phase == .handshake) };
                if (c_interest.read) {
                    try self.poller.register(client_fd, c_interest, .{
                        .kind = .tcp_session,
                        .role = .client,
                        .gen = handle.gen,
                        .slot = handle.slot,
                    });
                    s.client_interest = c_interest;
                }
            }
            if (target_fd != Sys.invalid_fd) {
                const t_interest: Interest = .{
                    .read = (phase == .relay),
                    .write = (phase == .connecting),
                };
                if (t_interest.read or t_interest.write) {
                    try self.poller.register(target_fd, t_interest, .{
                        .kind = .tcp_session,
                        .role = .target,
                        .gen = handle.gen,
                        .slot = handle.slot,
                    });
                    s.target_interest = t_interest;
                }
            }

            if (phase == .handshake) {
                self.deadlines.arm(deadlineId(handle.slot, 0), now_ms + self.cfg.handshake_timeout_ms);
            } else if (phase == .connecting) {
                self.deadlines.arm(deadlineId(handle.slot, 0), now_ms + self.cfg.connect_timeout_ms);
            } else if (phase == .flushing_reply) {
                self.deadlines.arm(deadlineId(handle.slot, 0), now_ms + self.cfg.reply_timeout_ms);
            }

            return handle;
        }

        pub fn startReplyFlush(self: *Self, slot: u32, gen: u24, reply: []const u8, now_ms: i64) void {
            self.startReplyFlushWithHandler(slot, gen, reply, now_ms, .{});
        }

        pub fn startReplyFlushWithHandler(self: *Self, slot: u32, gen: u24, reply: []const u8, now_ms: i64, handler: anytype) void {
            const s = self.sessions.get(slot, gen) orelse return;
            const hs = self.handshakes.get(s.handshake_slot, s.handshake_gen) orelse {
                self.closeSession(slot, gen);
                return;
            };
            if (reply.len > hs.reply_buf.len) {
                self.closeSession(slot, gen);
                return;
            }
            @memcpy(hs.reply_buf[0..reply.len], reply);
            hs.reply_len = @intCast(reply.len);
            hs.reply_offset = 0;
            s.phase = .flushing_reply;

            self.flushReplyState(slot, gen, now_ms, handler);
        }

        pub fn attachTarget(self: *Self, slot: u32, gen: u24, target_fd: Sys.Fd, interest: Interest) !void {
            const s = self.sessions.get(slot, gen) orelse return error.InvalidSession;
            self.detachTarget(slot, gen);
            if (target_fd != Sys.invalid_fd) {
                if (interest.read or interest.write) {
                    try self.poller.register(target_fd, interest, .{
                        .kind = .tcp_session,
                        .role = .target,
                        .gen = gen,
                        .slot = slot,
                    });
                }
                s.target_fd = target_fd;
                s.target_interest = interest;
            }
        }

        pub fn detachTarget(self: *Self, slot: u32, gen: u24) void {
            const s = self.sessions.get(slot, gen) orelse return;
            if (s.target_fd != Sys.invalid_fd) {
                self.poller.unregister(s.target_fd, s.target_interest);
                Sys.closeSocket(s.target_fd);
                s.target_fd = Sys.invalid_fd;
                s.target_interest = .{};
            }
        }

        pub fn armDeadline(self: *Self, slot: u32, kind_idx: u32, deadline_ms: i64) void {
            self.deadlines.arm(deadlineId(slot, kind_idx), deadline_ms);
        }

        pub fn cancelDeadline(self: *Self, slot: u32, kind_idx: u32) void {
            self.deadlines.cancel(deadlineId(slot, kind_idx));
        }

        pub fn closeSession(self: *Self, slot: u32, gen: u24) void {
            const s = self.sessions.get(slot, gen) orelse return;

            self.deadlines.cancel(deadlineId(slot, 0));
            self.deadlines.cancel(deadlineId(slot, 1));
            self.deadlines.cancel(deadlineId(slot, 2));

            s.client_waiting_pool = false;
            s.target_waiting_pool = false;

            if (s.handshake_gen != 0) {
                self.handshakes.release(s.handshake_slot, s.handshake_gen) catch {};
                s.handshake_gen = 0;
            }

            s.lifecycle.abort(&self.pool) catch {};

            if (s.user_record) |rec| {
                _ = rec.active_conns.fetchSub(1, .acq_rel);
                if (self.user_registry) |reg| {
                    reg.releaseUser(rec);
                }
                s.user_record = null;
                s.user_id = 0;
                s.registered_epoch = 0;
            }

            // Unregister from Poller before closing the fd to prevent stale kernel events on reused fds.
            if (s.client_fd != Sys.invalid_fd) {
                self.poller.unregister(s.client_fd, s.client_interest);
                Sys.closeSocket(s.client_fd);
                s.client_fd = Sys.invalid_fd;
            }
            if (s.target_fd != Sys.invalid_fd) {
                self.poller.unregister(s.target_fd, s.target_interest);
                Sys.closeSocket(s.target_fd);
                s.target_fd = Sys.invalid_fd;
            }

            self.sessions.release(slot, gen) catch {};
        }

        pub fn attachCommandQueue(self: *Self, q: *command_queue.CommandQueueType(Sys)) !void {
            if (self.cmd_queue) |prev| {
                self.poller.unregister(prev.wakeupFd(), .{ .read = true });
            }
            try self.poller.register(q.wakeupFd(), .{ .read = true }, .{
                .kind = .wakeup,
                .role = .none,
                .gen = 1,
                .slot = 0,
            });
            self.cmd_queue = q;
        }

        pub fn attachUserRegistry(self: *Self, reg: *user_registry.UserRegistry) void {
            self.user_registry = reg;
        }

        pub fn registerSessionUser(self: *Self, slot: u32, gen: u24, rec: *user_registry.UserRecord, epoch: u64) bool {
            const s = self.sessions.get(slot, gen) orelse return false;
            s.user_record = rec;
            s.user_id = rec.user_id;
            s.registered_epoch = epoch;
            _ = rec.active_conns.fetchAdd(1, .acq_rel);
            return true;
        }

        pub fn evictUserSessions(self: *Self, user_id: u128, target_epoch: u64, handler: anytype) usize {
            var evicted: usize = 0;
            var i: usize = 0;
            while (i < self.sessions.activeCount()) {
                const slot = self.sessions.activeSlice()[i];
                const entry = self.sessions.getSlotUnchecked(slot);
                if (entry.value.user_record != null and
                    entry.value.user_id == user_id and
                    entry.value.registered_epoch <= target_epoch)
                {
                    if (comptime handlerDecl(@TypeOf(handler), "onSessionEvict")) {
                        handler.onSessionEvict(self, slot, entry.gen);
                    }
                    self.closeSession(slot, entry.gen);
                    evicted += 1;
                } else {
                    i += 1;
                }
            }
            return evicted;
        }

        fn handlerDecl(comptime Handler: type, comptime name: []const u8) bool {
            const T = switch (@typeInfo(Handler)) {
                .pointer => |p| p.child,
                else => Handler,
            };
            return @hasDecl(T, name);
        }

        fn acceptLoop(self: *Self, now_ms: i64, handler: anytype) void {
            while (true) {
                const res = Sys.acceptNonBlocking(self.listener_fd) catch return;
                switch (res) {
                    .Ok => |acc| {
                        if (comptime handlerDecl(@TypeOf(handler), "onAccept")) {
                            handler.onAccept(self, acc.fd, acc.addr, now_ms);
                        } else {
                            _ = self.acceptSession(acc.fd, Sys.invalid_fd, .handshake, now_ms) catch {
                                Sys.closeSocket(acc.fd);
                                continue;
                            };
                        }
                    },
                    .WouldBlock => return,
                    .Aborted => continue,
                }
            }
        }

        fn dispatchEvent(self: *Self, ev: ReadyEvent, now_ms: i64, handler: anytype) void {
            if (ev.token.kind == .wakeup) {
                if (self.cmd_queue) |q| {
                    q.drainWakeup();
                    while (q.pop()) |cmd| {
                        switch (cmd) {
                            .evict_user => |ev_cmd| {
                                _ = self.evictUserSessions(ev_cmd.user_id, ev_cmd.target_epoch, handler);
                            },
                            .reload_config => {
                                if (comptime handlerDecl(@TypeOf(handler), "onReloadConfig")) {
                                    handler.onReloadConfig(self);
                                }
                            },
                            .shutdown => {
                                self.shutdown_requested = true;
                            },
                        }
                    }
                }
                return;
            }

            if (comptime handlerDecl(@TypeOf(handler), "onPollerEvent")) {
                if (handler.onPollerEvent(self, ev, now_ms)) return;
            }

            if (ev.token.kind == .listener) {
                if (ev.fd) |f| if (f != self.listener_fd) return;
                if (ev.token.gen != self.listener_gen) return;
                self.acceptLoop(now_ms, handler);
                return;
            }

            if (ev.token.kind == .udp_assoc) {
                if (comptime handlerDecl(@TypeOf(handler), "onAuxEvent")) {
                    handler.onAuxEvent(self, ev, now_ms);
                }
                return;
            }

            if (ev.token.kind != .tcp_session) return;
            const s = self.sessions.get(ev.token.slot, ev.token.gen) orelse return;
            const expected_fd: Sys.Fd = switch (ev.token.role) {
                .client => s.client_fd,
                .target => s.target_fd,
                else => return,
            };
            if (expected_fd == Sys.invalid_fd) return;
            if (ev.fd) |f| if (f != expected_fd) return;

            if (ev.err) {
                self.closeSession(ev.token.slot, ev.token.gen);
                return;
            }

            switch (s.phase) {
                .relay => self.handleRelayEvent(ev.token.slot, ev.token.gen, ev.token.role, ev, now_ms),
                .flushing_reply => {
                    if (ev.token.role == .client and ev.writable) {
                        self.flushReplyState(ev.token.slot, ev.token.gen, now_ms, handler);
                    }
                },
                .connecting => {
                    if (ev.token.role == .target and ev.writable) {
                        const ok = Sys.getSocketError(s.target_fd) catch false;
                        if (comptime handlerDecl(@TypeOf(handler), "onConnectComplete")) {
                            handler.onConnectComplete(self, ev.token.slot, ev.token.gen, ok, now_ms);
                        } else {
                            if (!ok) {
                                self.closeSession(ev.token.slot, ev.token.gen);
                                return;
                            }
                            self.enterRelay(ev.token.slot, ev.token.gen);
                        }
                    }
                },
                .handshake => {
                    if (ev.token.role == .client) {
                        if (comptime handlerDecl(@TypeOf(handler), "onHandshakeEvent")) {
                            handler.onHandshakeEvent(self, ev.token.slot, ev.token.gen, ev, now_ms);
                        } else if (ev.eof and !ev.readable) {
                            self.closeSession(ev.token.slot, ev.token.gen);
                        }
                    }
                },
            }
        }

        fn flushReplyState(self: *Self, slot: u32, gen: u24, now_ms: i64, handler: anytype) void {
            const s = self.sessions.get(slot, gen) orelse return;
            const hs = self.handshakes.get(s.handshake_slot, s.handshake_gen) orelse {
                self.closeSession(slot, gen);
                return;
            };
            const outcome = duplex_pump.flushReply(Sys, s.client_fd, hs.reply_buf[0..hs.reply_len], &hs.reply_offset);
            switch (outcome) {
                .done => {
                    if (comptime handlerDecl(@TypeOf(handler), "onReplyFlushed")) {
                        handler.onReplyFlushed(self, slot, gen, now_ms);
                    } else {
                        self.setInterest(slot, gen, .client, .{ .read = true, .write = false });
                        self.enterRelay(slot, gen);
                    }
                },
                .would_block => {
                    self.setInterest(slot, gen, .client, .{ .read = s.client_interest.read, .write = true });
                    self.deadlines.arm(deadlineId(slot, 0), now_ms + self.cfg.reply_timeout_ms);
                },
                .closed => self.closeSession(slot, gen),
            }
        }

        pub fn enterRelay(self: *Self, slot: u32, gen: u24) void {
            const s = self.sessions.get(slot, gen) orelse return;
            self.deadlines.cancel(deadlineId(slot, 0));
            if (s.handshake_gen != 0) {
                self.handshakes.release(s.handshake_slot, s.handshake_gen) catch {};
                s.handshake_gen = 0;
            }
            s.phase = .relay;
            if (s.client_fd != Sys.invalid_fd) {
                self.setInterest(slot, gen, .client, .{ .read = true, .write = s.client_interest.write });
            }
            if (s.target_fd != Sys.invalid_fd) {
                self.setInterest(slot, gen, .target, .{ .read = true, .write = false });
            }
        }

        fn handleRelayEvent(self: *Self, slot: u32, gen: u24, role: EventRole, ev: ReadyEvent, now_ms: i64) void {
            const s = self.sessions.get(slot, gen) orelse return;

            if (ev.readable or ev.eof) {
                const dir: Direction = if (role == .client) .client_to_target else .target_to_client;
                const src_fd = if (role == .client) s.client_fd else s.target_fd;
                const dst_fd = if (role == .client) s.target_fd else s.client_fd;
                const out = duplex_pump.pumpRead(Sys, src_fd, dst_fd, dir, &s.lifecycle, &self.pool, ev.eof, now_ms);
                if (out.bytes_written > 0) {
                    if (s.user_record) |rec| {
                        switch (dir) {
                            .client_to_target => _ = rec.bytes_up.fetchAdd(out.bytes_written, .monotonic),
                            .target_to_client => _ = rec.bytes_down.fetchAdd(out.bytes_written, .monotonic),
                        }
                    }
                }
                self.applyPumpOutcome(slot, gen, dir, out);
            }

            if (self.sessions.get(slot, gen) == null) return;
            if (ev.writable) {
                const dir: Direction = if (role == .target) .client_to_target else .target_to_client;
                const dst_fd = if (role == .target) s.target_fd else s.client_fd;
                const out = duplex_pump.pumpWrite(Sys, dst_fd, dir, &s.lifecycle, &self.pool);
                if (out.bytes_written > 0) {
                    if (s.user_record) |rec| {
                        switch (dir) {
                            .client_to_target => _ = rec.bytes_up.fetchAdd(out.bytes_written, .monotonic),
                            .target_to_client => _ = rec.bytes_down.fetchAdd(out.bytes_written, .monotonic),
                        }
                    }
                }
                self.applyPumpOutcome(slot, gen, dir, out);
            }
        }

        pub fn applyPumpOutcome(self: *Self, slot: u32, gen: u24, dir: Direction, out: duplex_pump.PumpOutcome) void {
            if (out.aborted or out.terminated) {
                self.closeSession(slot, gen);
                return;
            }
            const s = self.sessions.get(slot, gen) orelse return;
            const src_role: EventRole = if (dir == .client_to_target) .client else .target;
            const dst_role: EventRole = if (dir == .client_to_target) .target else .client;

            if (out.unregister_source_read) {
                var next = if (src_role == .client) s.client_interest else s.target_interest;
                next.read = false;
                self.setInterest(slot, gen, src_role, next);
            } else if (out.resume_source_read) {
                var next = if (src_role == .client) s.client_interest else s.target_interest;
                next.read = true;
                self.setInterest(slot, gen, src_role, next);
            }

            if (out.want_dest_write) {
                var next = if (dst_role == .client) s.client_interest else s.target_interest;
                next.write = true;
                self.setInterest(slot, gen, dst_role, next);
            } else if (out.unregister_dest_write) {
                var next = if (dst_role == .client) s.client_interest else s.target_interest;
                next.write = false;
                self.setInterest(slot, gen, dst_role, next);
            }

            if (out.drain_deadline_ms) |dl| {
                const kind_idx: u32 = if (dir == .client_to_target) 1 else 2;
                self.deadlines.arm(deadlineId(slot, kind_idx), dl);
            }

            if (out.pool_exhausted) {
                const waiting_flag = if (src_role == .client) &s.client_waiting_pool else &s.target_waiting_pool;
                if (!waiting_flag.*) {
                    waiting_flag.* = self.wait_queue.push(slot, gen, src_role, Sys.monotonicMs());
                }
            }
        }

        pub fn setInterest(self: *Self, slot: u32, gen: u24, role: EventRole, next: Interest) void {
            const s = self.sessions.get(slot, gen) orelse return;
            const fd = if (role == .client) s.client_fd else s.target_fd;
            const prev_ptr = if (role == .client) &s.client_interest else &s.target_interest;
            if (fd == Sys.invalid_fd or prev_ptr.* == next) return;

            self.poller.modify(fd, prev_ptr.*, next, .{
                .kind = .tcp_session,
                .role = role,
                .gen = gen,
                .slot = slot,
            }) catch {
                self.closeSession(slot, gen);
                return;
            };
            prev_ptr.* = next;
        }

        fn drainWaitQueue(self: *Self, now_ms: i64) void {
            while (!self.pool.isExhausted() and !self.wait_queue.isEmpty()) {
                const entry = self.wait_queue.pop() orelse break;
                const s = self.sessions.get(entry.slot, entry.gen) orelse continue;
                const waiting_flag = if (entry.role == .client) &s.client_waiting_pool else &s.target_waiting_pool;
                if (!waiting_flag.*) continue;
                waiting_flag.* = false;

                if (s.phase == .relay) {
                    const dir: Direction = if (entry.role == .client) .client_to_target else .target_to_client;
                    if (s.lifecycle.canReadSource(dir)) {
                        var next = if (entry.role == .client) s.client_interest else s.target_interest;
                        next.read = true;
                        self.setInterest(entry.slot, entry.gen, entry.role, next);
                    }
                }
            }

            while (self.wait_queue.peek()) |head| {
                if (head.deadline_ms > now_ms) break;
                _ = self.wait_queue.pop();
                if (self.sessions.get(head.slot, head.gen)) |s| {
                    const waiting = if (head.role == .client) s.client_waiting_pool else s.target_waiting_pool;
                    if (waiting) {
                        self.closeSession(head.slot, head.gen);
                    }
                }
            }
        }

        fn processExpiredDeadlines(self: *Self, now_ms: i64) void {
            while (self.deadlines.popExpired(now_ms)) |id| {
                const slot = id / 3;
                const slot_entry = self.sessions.getSlotUnchecked(slot);
                if (slot_entry.active) {
                    self.closeSession(slot, slot_entry.gen);
                }
            }
        }

        fn computeTimeoutMs(self: *const Self, now_ms: i64, max_wait_ms: ?i64) ?i64 {
            return self.computeTimeoutMsWithAux(now_ms, max_wait_ms, null);
        }

        fn computeTimeoutMsWithAux(self: *const Self, now_ms: i64, max_wait_ms: ?i64, aux_dl: ?i64) ?i64 {
            var earliest: ?i64 = null;
            if (self.deadlines.nextDeadlineMs()) |dl| {
                earliest = @max(@as(i64, 0), dl - now_ms);
            }
            if (self.wait_queue.nextDeadlineMs()) |wq_dl| {
                const rem = @max(@as(i64, 0), wq_dl - now_ms);
                earliest = if (earliest) |e| @min(e, rem) else rem;
            }
            if (aux_dl) |adl| {
                const rem = @max(@as(i64, 0), adl - now_ms);
                earliest = if (earliest) |e| @min(e, rem) else rem;
            }
            if (max_wait_ms) |m| {
                earliest = if (earliest) |e| @min(e, m) else m;
            }
            return earliest;
        }

        fn deadlineId(slot: u32, kind_idx: u32) u32 {
            return slot * 3 + kind_idx;
        }
    };
}

pub const Worker = WorkerType(sys);

test "Worker TcpSession size is compact (~<=384 bytes)" {
    try std.testing.expect(@sizeOf(Worker.TcpSession) <= 384);
}

test "WorkerType(MockSys) deterministic reply-write WouldBlock and HandshakeTable release" {
    const MockSys = struct {
        pub const Fd = i32;
        pub const invalid_fd: Fd = -1;
        pub const AcceptResult = sys.AcceptResult;
        pub const ReadResult = sys.ReadResult;
        pub const WriteResult = sys.WriteResult;

        pub var now_ms: i64 = 1000;
        pub var block_reply_write: bool = true;
        pub var closed_fds: [16]Fd = @splat(-1);
        pub var closed_count: usize = 0;

        pub const Poller = struct {
            pub fn init() !@This() {
                return .{};
            }
            pub fn deinit(_: *@This()) void {}
            pub fn register(_: *@This(), _: Fd, _: Interest, _: EventToken) !void {}
            pub fn modify(_: *@This(), _: Fd, _: Interest, _: Interest, _: EventToken) !void {}
            pub fn unregister(_: *@This(), _: Fd, _: Interest) void {}
            pub fn poll(_: *@This(), _: []ReadyEvent, _: ?i64) !usize {
                return 0;
            }
        };

        pub const WakeupFd = struct {
            pub fn init() !@This() {
                return .{};
            }
            pub fn deinit(_: *@This()) void {}
            pub fn notify(_: *const @This()) !void {}
            pub fn drain(_: *const @This()) void {}
            pub fn fd(_: *const @This()) Fd {
                return invalid_fd;
            }
        };

        pub fn monotonicMs() i64 {
            return now_ms;
        }
        pub fn acceptNonBlocking(_: Fd) !AcceptResult {
            return .WouldBlock;
        }
        pub fn readSocket(_: Fd, _: []u8) !ReadResult {
            return .WouldBlock;
        }
        pub fn writeSocket(_: Fd, data: []const u8) !WriteResult {
            if (block_reply_write) return .WouldBlock;
            return .{ .Ok = data.len };
        }
        pub fn shutdownWrite(_: Fd) void {}
        pub fn closeSocket(fd: Fd) void {
            if (closed_count < closed_fds.len) {
                closed_fds[closed_count] = fd;
                closed_count += 1;
            }
        }
        pub fn getSocketError(_: Fd) !bool {
            return true;
        }
    };

    const MockWorker = WorkerType(MockSys);
    const allocator = std.testing.allocator;
    var w = try MockWorker.init(allocator, 3, .{});
    defer w.deinit(allocator);

    const h = try w.acceptSession(10, 11, .handshake, 1000);
    try std.testing.expectEqual(@as(u32, 1), w.handshakes.activeCount());

    w.startReplyFlush(h.slot, h.gen, "OK", 1000);
    try std.testing.expectEqual(SessionPhase.flushing_reply, w.sessions.get(h.slot, h.gen).?.phase);
    try std.testing.expect(w.sessions.get(h.slot, h.gen).?.client_interest.write);

    MockSys.block_reply_write = false;
    w.dispatchEvent(.{
        .fd = 10,
        .token = .{ .kind = .tcp_session, .role = .client, .gen = h.gen, .slot = h.slot },
        .writable = true,
    }, 1010, .{});

    try std.testing.expectEqual(SessionPhase.relay, w.sessions.get(h.slot, h.gen).?.phase);
    try std.testing.expectEqual(@as(u32, 0), w.handshakes.activeCount());
}

test "Worker init handles allocation failures without leaks" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(allocator: std.mem.Allocator) !void {
            var w = try Worker.init(allocator, sys.invalid_fd, .{
                .budgets = .{
                    .workers = 1,
                    .pool_blocks = 4,
                    .tcp_sessions = 4,
                    .udp_associations = 2,
                    .handshakes = 2,
                    .security_slots = 2,
                },
            });
            defer w.deinit(allocator);
        }
    }.run, .{});
}
