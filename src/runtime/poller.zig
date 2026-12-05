const std = @import("std");
const builtin = @import("builtin");
const sys = @import("../platform/sys.zig");

pub const PollerError = error{
    InitFailed,
    RegistrationFailed,
    PollFailed,
};

pub const EventKind = enum(u4) {
    listener = 0,
    tcp_session = 1,
    udp_assoc = 2,
    wakeup = 3,
};

pub const EventRole = enum(u4) {
    none = 0,
    client = 1,
    target = 2,
};

pub const EventToken = packed struct(u64) {
    kind: EventKind = .tcp_session,
    role: EventRole = .none,
    gen: u24 = 0,
    slot: u32 = 0,

    pub fn toU64(self: EventToken) u64 {
        return @bitCast(self);
    }

    pub fn fromU64(raw: u64) EventToken {
        return @bitCast(raw);
    }

    pub fn toUsize(self: EventToken) usize {
        return @intCast(self.toU64());
    }

    pub fn fromUsize(raw: usize) EventToken {
        return fromU64(@intCast(raw));
    }
};

pub const Interest = packed struct(u2) {
    read: bool = false,
    write: bool = false,
};

pub const ReadyEvent = struct {
    fd: ?sys.Fd,
    token: EventToken,
    readable: bool = false,
    writable: bool = false,
    eof: bool = false,
    err: bool = false,
};

pub const KqueuePoller = struct {
    const darwin = @import("../platform/darwin.zig");
    pub const CHANGE_CAP: usize = 128;

    kq_fd: darwin.fd_t,
    changelist: [CHANGE_CAP]darwin.Kevent = undefined,
    change_len: usize = 0,

    pub fn init() PollerError!KqueuePoller {
        const raw_kq = darwin.kqueue();
        if (raw_kq < 0) return PollerError.InitFailed;
        const kq: darwin.fd_t = @intCast(raw_kq);
        errdefer darwin.closeSocket(kq);

        darwin.setCloseOnExec(kq) catch return PollerError.InitFailed;
        return .{ .kq_fd = kq };
    }

    pub fn deinit(self: *KqueuePoller) void {
        if (self.kq_fd != darwin.invalid_fd) {
            darwin.closeSocket(self.kq_fd);
            self.kq_fd = darwin.invalid_fd;
        }
        self.change_len = 0;
    }

    pub fn register(self: *KqueuePoller, fd: sys.Fd, interest: Interest, token: EventToken) PollerError!void {
        if (interest.read) {
            try self.enqueueChange(fd, darwin.EVFILT_READ, darwin.EV_ADD | darwin.EV_ENABLE, token);
        }
        if (interest.write) {
            try self.enqueueChange(fd, darwin.EVFILT_WRITE, darwin.EV_ADD | darwin.EV_ENABLE, token);
        }
    }

    pub fn modify(self: *KqueuePoller, fd: sys.Fd, prev: Interest, next: Interest, token: EventToken) PollerError!void {
        if (prev.read != next.read) {
            if (next.read) {
                try self.enqueueChange(fd, darwin.EVFILT_READ, darwin.EV_ADD | darwin.EV_ENABLE, token);
            } else {
                try self.enqueueChange(fd, darwin.EVFILT_READ, darwin.EV_DELETE, .{});
            }
        }
        if (prev.write != next.write) {
            if (next.write) {
                try self.enqueueChange(fd, darwin.EVFILT_WRITE, darwin.EV_ADD | darwin.EV_ENABLE, token);
            } else {
                try self.enqueueChange(fd, darwin.EVFILT_WRITE, darwin.EV_DELETE, .{});
            }
        }
    }

    /// Removes active filters immediately before closing `fd` so pending
    /// changelist entries cannot target a closed or reused descriptor.
    pub fn unregister(self: *KqueuePoller, fd: sys.Fd, active: Interest) void {
        self.purgePendingForFd(fd);

        var deletes: [2]darwin.Kevent = undefined;
        var count: usize = 0;
        if (active.read) {
            deletes[count] = makeKevent(fd, darwin.EVFILT_READ, darwin.EV_DELETE, .{});
            count += 1;
        }
        if (active.write) {
            deletes[count] = makeKevent(fd, darwin.EVFILT_WRITE, darwin.EV_DELETE, .{});
            count += 1;
        }
        if (count == 0) return;

        while (true) {
            const rc = darwin.kevent(self.kq_fd, @ptrCast(&deletes), @intCast(count), null, 0, null);
            if (rc >= 0) return;
            if (darwin.getErrno() == @backingInt(std.posix.E.INTR)) continue;
            return;
        }
    }

    pub fn poll(self: *KqueuePoller, out: []ReadyEvent, timeout_ms: ?i64) PollerError!usize {
        var raw_buf: [CHANGE_CAP]darwin.Kevent = undefined;
        const max_events = @min(out.len, raw_buf.len);

        var ts_storage: darwin.timespec = undefined;
        const ts_ptr: ?*const darwin.timespec = if (timeout_ms) |t_ms| blk: {
            if (t_ms <= 0) {
                ts_storage = .{ .sec = 0, .nsec = 0 };
            } else {
                ts_storage = .{
                    .sec = @intCast(@divTrunc(t_ms, 1000)),
                    .nsec = @intCast(@mod(t_ms, 1000) * 1_000_000),
                };
            }
            break :blk &ts_storage;
        } else null;

        const changes_ptr: ?[*]const darwin.Kevent = if (self.change_len > 0) @ptrCast(&self.changelist) else null;
        const nchanges: c_int = @intCast(self.change_len);

        while (true) {
            const rc = darwin.kevent(
                self.kq_fd,
                changes_ptr,
                nchanges,
                @ptrCast(&raw_buf),
                @intCast(max_events),
                ts_ptr,
            );
            if (rc >= 0) {
                self.change_len = 0;
                const n: usize = @intCast(rc);
                var out_len: usize = 0;
                for (raw_buf[0..n]) |kev| {
                    if (kev.flags & darwin.EV_ERROR != 0) {
                        const enoent = @backingInt(std.posix.E.NOENT);
                        const ebadf = @backingInt(std.posix.E.BADF);
                        if (kev.data == 0 or kev.data == enoent or kev.data == ebadf) continue;
                    }
                    out[out_len] = .{
                        .fd = @intCast(kev.ident),
                        .token = EventToken.fromUsize(kev.udata),
                        .readable = kev.filter == darwin.EVFILT_READ,
                        .writable = kev.filter == darwin.EVFILT_WRITE,
                        .eof = (kev.flags & darwin.EV_EOF) != 0,
                        .err = (kev.flags & darwin.EV_ERROR) != 0,
                    };
                    out_len += 1;
                }
                return out_len;
            }

            if (darwin.getErrno() == @backingInt(std.posix.E.INTR)) {
                self.change_len = 0;
                return 0;
            }
            return PollerError.PollFailed;
        }
    }

    fn enqueueChange(self: *KqueuePoller, fd: sys.Fd, filter: i16, flags: u16, token: EventToken) PollerError!void {
        if (self.change_len == CHANGE_CAP) {
            try self.flushChanges();
        }
        self.changelist[self.change_len] = makeKevent(fd, filter, flags, token);
        self.change_len += 1;
    }

    fn flushChanges(self: *KqueuePoller) PollerError!void {
        if (self.change_len == 0) return;
        while (true) {
            const rc = darwin.kevent(
                self.kq_fd,
                @ptrCast(&self.changelist),
                @intCast(self.change_len),
                null,
                0,
                null,
            );
            if (rc >= 0) {
                self.change_len = 0;
                return;
            }
            if (darwin.getErrno() == @backingInt(std.posix.E.INTR)) continue;
            self.change_len = 0;
            return PollerError.RegistrationFailed;
        }
    }

    fn purgePendingForFd(self: *KqueuePoller, fd: sys.Fd) void {
        const target_ident: usize = @intCast(fd);
        var write_idx: usize = 0;
        for (self.changelist[0..self.change_len]) |kev| {
            if (kev.ident != target_ident) {
                self.changelist[write_idx] = kev;
                write_idx += 1;
            }
        }
        self.change_len = write_idx;
    }

    fn makeKevent(fd: sys.Fd, filter: i16, flags: u16, token: EventToken) darwin.Kevent {
        return .{
            .ident = @intCast(fd),
            .filter = filter,
            .flags = flags,
            .fflags = 0,
            .data = 0,
            .udata = token.toUsize(),
        };
    }
};

pub const EpollPoller = struct {
    const linux = std.os.linux;
    pub const MAX_EVENTS: usize = 128;

    epfd: linux.fd_t,

    pub fn init() PollerError!EpollPoller {
        const rc = linux.epoll_create1(linux.EPOLL.CLOEXEC);
        if (linux.errno(rc) != .SUCCESS) return PollerError.InitFailed;
        return .{ .epfd = @intCast(rc) };
    }

    pub fn deinit(self: *EpollPoller) void {
        if (self.epfd >= 0) {
            _ = linux.close(self.epfd);
            self.epfd = -1;
        }
    }

    pub fn register(self: *EpollPoller, fd: sys.Fd, interest: Interest, token: EventToken) PollerError!void {
        var ev = linux.epoll_event{
            .events = interestMask(interest),
            .data = .{ .u64 = token.toU64() },
        };
        const rc = linux.epoll_ctl(self.epfd, linux.EPOLL.CTL_ADD, fd, &ev);
        if (linux.errno(rc) != .SUCCESS) return PollerError.RegistrationFailed;
    }

    pub fn modify(self: *EpollPoller, fd: sys.Fd, prev: Interest, next: Interest, token: EventToken) PollerError!void {
        if (prev == next) return;
        var ev = linux.epoll_event{
            .events = interestMask(next),
            .data = .{ .u64 = token.toU64() },
        };
        const rc = linux.epoll_ctl(self.epfd, linux.EPOLL.CTL_MOD, fd, &ev);
        if (linux.errno(rc) != .SUCCESS) return PollerError.RegistrationFailed;
    }

    pub fn unregister(self: *EpollPoller, fd: sys.Fd, active: Interest) void {
        _ = active;
        _ = linux.epoll_ctl(self.epfd, linux.EPOLL.CTL_DEL, fd, null);
    }

    pub fn poll(self: *EpollPoller, out: []ReadyEvent, timeout_ms: ?i64) PollerError!usize {
        var raw_buf: [MAX_EVENTS]linux.epoll_event = undefined;
        const max_events = @min(out.len, raw_buf.len);
        const timeout_i32: i32 = if (timeout_ms) |t|
            if (t <= 0) 0 else @intCast(@min(t, std.math.maxInt(i32)))
        else
            -1;

        while (true) {
            const rc = linux.epoll_wait(self.epfd, &raw_buf, @intCast(max_events), timeout_i32);
            switch (linux.errno(rc)) {
                .SUCCESS => {
                    const n: usize = @intCast(rc);
                    for (raw_buf[0..n], 0..) |ev, i| {
                        const has_hup = (ev.events & (linux.EPOLL.HUP | linux.EPOLL.RDHUP)) != 0;
                        out[i] = .{
                            .fd = null,
                            .token = EventToken.fromU64(ev.data.u64),
                            .readable = (ev.events & linux.EPOLL.IN) != 0 or has_hup,
                            .writable = (ev.events & linux.EPOLL.OUT) != 0,
                            .eof = has_hup,
                            .err = (ev.events & linux.EPOLL.ERR) != 0,
                        };
                    }
                    return n;
                },
                .INTR => return 0,
                else => return PollerError.PollFailed,
            }
        }
    }

    fn interestMask(interest: Interest) u32 {
        var mask: u32 = linux.EPOLL.RDHUP;
        if (interest.read) mask |= linux.EPOLL.IN;
        if (interest.write) mask |= linux.EPOLL.OUT;
        return mask;
    }
};

pub fn PollerType(comptime Sys: type) type {
    if (@hasDecl(Sys, "Poller")) return Sys.Poller;
    return switch (builtin.os.tag) {
        .macos => KqueuePoller,
        .linux => EpollPoller,
        else => @compileError("unsupported OS: expected macos or linux"),
    };
}

pub const Poller = PollerType(sys);

test "EventToken packed layout and round-trip" {
    try std.testing.expectEqual(@as(usize, 8), @sizeOf(EventToken));
    const tok = EventToken{
        .kind = .tcp_session,
        .role = .target,
        .gen = 0xABCDEF,
        .slot = 0x12345678,
    };
    const decoded = EventToken.fromU64(tok.toU64());
    try std.testing.expectEqual(tok.kind, decoded.kind);
    try std.testing.expectEqual(tok.role, decoded.role);
    try std.testing.expectEqual(tok.gen, decoded.gen);
    try std.testing.expectEqual(tok.slot, decoded.slot);
}

test "Poller batched register, modify, poll, and unregister" {
    var poller = try Poller.init();
    defer poller.deinit();

    const listener = try sys.createNonBlockingTcpSocket(.ipv4);
    defer sys.closeSocket(listener);
    try sys.setReuseAddress(listener);

    const bind_addr = sys.SockAddr.fromIp4(.{ 127, 0, 0, 1 }, 0);
    try sys.bindSocket(listener, bind_addr.asSockAddr(), bind_addr.len);
    try sys.listenSocket(listener, 8);
    const bound = try sys.getLocalAddr(listener);
    const port = bound.getPort().?;

    const tok = EventToken{ .kind = .listener, .role = .none, .gen = 1, .slot = 0 };
    try poller.register(listener, .{ .read = true }, tok);

    var events: [16]ReadyEvent = undefined;
    const n0 = try poller.poll(&events, 0);
    try std.testing.expectEqual(@as(usize, 0), n0);

    const client = try sys.createNonBlockingTcpSocket(.ipv4);
    defer sys.closeSocket(client);
    const dest = sys.SockAddr.fromIp4(.{ 127, 0, 0, 1 }, port);
    _ = try sys.connectNonBlocking(client, dest.asSockAddr(), dest.len);

    const n1 = try poller.poll(&events, 100);
    try std.testing.expect(n1 >= 1);
    try std.testing.expect(events[0].readable);
    try std.testing.expectEqual(tok.toU64(), events[0].token.toU64());
    if (events[0].fd) |ev_fd| {
        try std.testing.expectEqual(listener, ev_fd);
    }

    poller.unregister(listener, .{ .read = true });
    const acc = try sys.acceptNonBlocking(listener);
    if (acc == .Ok) {
        sys.closeSocket(acc.Ok.fd);
    }

    const n2 = try poller.poll(&events, 0);
    try std.testing.expectEqual(@as(usize, 0), n2);
}
