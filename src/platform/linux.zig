const std = @import("std");
const linux = std.os.linux;

pub const fd_t = linux.fd_t;
pub const invalid_fd: fd_t = -1;
pub const socklen_t = linux.socklen_t;
pub const sockaddr = linux.sockaddr;
pub const sockaddr_in = linux.sockaddr.in;
pub const sockaddr_in6 = linux.sockaddr.in6;
pub const sockaddr_un = linux.sockaddr.un;
pub const sockaddr_storage = linux.sockaddr.storage;
pub const timespec = linux.timespec;
pub const epoll_event = linux.epoll_event;

pub const AF_INET: u32 = linux.AF.INET;
pub const AF_INET6: u32 = linux.AF.INET6;
pub const AF_UNIX: u32 = linux.AF.UNIX;
pub const SOCK_STREAM: u32 = linux.SOCK.STREAM;
pub const SOCK_DGRAM: u32 = linux.SOCK.DGRAM;
pub const IPPROTO_TCP: u32 = linux.IPPROTO.TCP;
pub const IPPROTO_UDP: u32 = linux.IPPROTO.UDP;

pub const SOL_SOCKET: i32 = linux.SOL.SOCKET;
pub const SO_REUSEADDR: u32 = linux.SO.REUSEADDR;
pub const SO_REUSEPORT: u32 = linux.SO.REUSEPORT;
pub const SO_ERROR: u32 = linux.SO.ERROR;
pub const SO_MARK: u32 = linux.SO.MARK;
pub const SO_BINDTODEVICE: u32 = linux.SO.BINDTODEVICE;
pub const TCP_NODELAY: u32 = linux.TCP.NODELAY;
pub const MSG_TRUNC: u32 = linux.MSG.TRUNC;
pub const MSG_NOSIGNAL: u32 = linux.MSG.NOSIGNAL;

pub const SHUT_RD: i32 = linux.SHUT.RD;
pub const SHUT_WR: i32 = linux.SHUT.WR;
pub const SHUT_RDWR: i32 = linux.SHUT.RDWR;

pub const EPOLL = linux.EPOLL;

pub const SPLICE_F_MOVE: u32 = 1;
pub const SPLICE_F_NONBLOCK: u32 = 2;
pub const SPLICE_F_MORE: u32 = 4;

pub const PlatformError = error{
    SocketCreationFailed,
    SetSockOptFailed,
    FcntlFailed,
    BindFailed,
    ListenFailed,
    ConnectionRefused,
    NetworkUnreachable,
    HostUnreachable,
    AddressInUse,
    ConnectionReset,
    TimedOut,
    InvalidAddress,
    Unsupported,
    Unexpected,
};

pub const AddressFamily = enum {
    ipv4,
    ipv6,
    unix,
};

pub const ConnectResult = enum {
    Connected,
    InProgress,
};

pub const ReadResult = union(enum) {
    Ok: usize,
    Eof: void,
    WouldBlock: void,
    Reset: void,
};

pub const WriteResult = union(enum) {
    Ok: usize,
    WouldBlock: void,
    BrokenPipe: void,
    Reset: void,
};

pub const RecvFromRawResult = union(enum) {
    Ok: usize,
    WouldBlock: void,
    Truncated: void,
};

pub const AcceptRawResult = union(enum) {
    Ok: fd_t,
    WouldBlock: void,
    Aborted: void,
};

/// Eventfd-based wakeup mechanism for waking epoll_wait on Linux.
pub const WakeupFd = struct {
    efd: fd_t,

    pub fn init() PlatformError!WakeupFd {
        const rc = linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC);
        if (linux.errno(rc) != .SUCCESS) {
            return PlatformError.SocketCreationFailed;
        }
        return .{ .efd = @intCast(rc) };
    }

    pub fn deinit(self: *WakeupFd) void {
        if (self.efd != invalid_fd) {
            closeSocket(self.efd);
            self.efd = invalid_fd;
        }
    }

    pub fn fd(self: *const WakeupFd) fd_t {
        return self.efd;
    }

    pub fn notify(self: *const WakeupFd) PlatformError!void {
        const val: u64 = 1;
        const bytes = std.mem.asBytes(&val);
        while (true) {
            const rc = linux.write(self.efd, bytes.ptr, bytes.len);
            switch (linux.errno(rc)) {
                .SUCCESS, .AGAIN => return,
                .INTR => continue,
                else => return PlatformError.Unexpected,
            }
        }
    }

    pub fn drain(self: *const WakeupFd) void {
        var val: u64 = 0;
        const bytes = std.mem.asBytes(&val);
        while (true) {
            const rc = linux.read(self.efd, bytes.ptr, bytes.len);
            switch (linux.errno(rc)) {
                .SUCCESS => continue,
                .INTR => continue,
                else => return,
            }
        }
    }
};

pub fn setReuseAddress(fd: fd_t) PlatformError!void {
    const one: i32 = 1;
    const rc = linux.setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, std.mem.asBytes(&one).ptr, @sizeOf(i32));
    if (linux.errno(rc) != .SUCCESS) return PlatformError.SetSockOptFailed;
}

pub fn setReusePort(fd: fd_t) PlatformError!void {
    const one: i32 = 1;
    const rc = linux.setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, std.mem.asBytes(&one).ptr, @sizeOf(i32));
    if (linux.errno(rc) != .SUCCESS) return PlatformError.SetSockOptFailed;
}

pub fn setTcpNoDelay(fd: fd_t, enabled: bool) PlatformError!void {
    const val: i32 = if (enabled) 1 else 0;
    const rc = linux.setsockopt(fd, @intCast(IPPROTO_TCP), TCP_NODELAY, std.mem.asBytes(&val).ptr, @sizeOf(i32));
    if (linux.errno(rc) != .SUCCESS) return PlatformError.SetSockOptFailed;
}

pub fn setMark(fd: fd_t, mark: u32) PlatformError!void {
    const rc = linux.setsockopt(fd, SOL_SOCKET, SO_MARK, std.mem.asBytes(&mark).ptr, @sizeOf(u32));
    if (linux.errno(rc) != .SUCCESS) return PlatformError.SetSockOptFailed;
}

pub fn setBindToDevice(fd: fd_t, ifname: []const u8) PlatformError!void {
    if (ifname.len == 0 or ifname.len >= 16) return PlatformError.InvalidAddress;
    var buf: [16]u8 = @splat(0);
    @memcpy(buf[0..ifname.len], ifname);
    const rc = linux.setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, &buf, @intCast(ifname.len + 1));
    if (linux.errno(rc) != .SUCCESS) return PlatformError.SetSockOptFailed;
}

pub fn createNonBlockingTcpSocketFamily(family: AddressFamily) PlatformError!fd_t {
    const domain: u32 = switch (family) {
        .ipv4 => AF_INET,
        .ipv6 => AF_INET6,
        .unix => return PlatformError.InvalidAddress,
    };
    const rc = linux.socket(domain, SOCK_STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, IPPROTO_TCP);
    if (linux.errno(rc) != .SUCCESS) return PlatformError.SocketCreationFailed;
    return @intCast(rc);
}

pub fn createNonBlockingTcpSocket() PlatformError!fd_t {
    return createNonBlockingTcpSocketFamily(.ipv4);
}

pub fn createNonBlockingUdpSocket(family: AddressFamily) PlatformError!fd_t {
    const domain: u32 = switch (family) {
        .ipv4 => AF_INET,
        .ipv6 => AF_INET6,
        .unix => return PlatformError.InvalidAddress,
    };
    const rc = linux.socket(domain, SOCK_DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, IPPROTO_UDP);
    if (linux.errno(rc) != .SUCCESS) return PlatformError.SocketCreationFailed;
    return @intCast(rc);
}

pub fn createNonBlockingUnixSocket() PlatformError!fd_t {
    const rc = linux.socket(AF_UNIX, SOCK_STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return PlatformError.SocketCreationFailed;
    return @intCast(rc);
}

pub fn acceptNonBlockingRaw(
    listener_fd: fd_t,
    storage_out: *sockaddr_storage,
    len_out: *socklen_t,
) PlatformError!AcceptRawResult {
    len_out.* = @sizeOf(sockaddr_storage);
    const rc = linux.accept4(
        listener_fd,
        @ptrCast(storage_out),
        len_out,
        linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC,
    );
    return switch (linux.errno(rc)) {
        .SUCCESS => .{ .Ok = @intCast(rc) },
        .AGAIN, .INTR => .WouldBlock,
        .CONNABORTED => .Aborted,
        else => PlatformError.Unexpected,
    };
}

pub fn connectNonBlockingRaw(fd: fd_t, addr: *const sockaddr, len: socklen_t) PlatformError!ConnectResult {
    const rc = linux.connect(fd, addr, len);
    return switch (linux.errno(rc)) {
        .SUCCESS => .Connected,
        .INPROGRESS, .AGAIN, .INTR => .InProgress,
        .CONNREFUSED => PlatformError.ConnectionRefused,
        .NETUNREACH => PlatformError.NetworkUnreachable,
        .HOSTUNREACH => PlatformError.HostUnreachable,
        .ADDRINUSE => PlatformError.AddressInUse,
        .TIMEDOUT => PlatformError.TimedOut,
        else => PlatformError.Unexpected,
    };
}

pub fn bindSocket(fd: fd_t, addr: *const sockaddr, len: socklen_t) PlatformError!void {
    const rc = linux.bind(fd, addr, len);
    return switch (linux.errno(rc)) {
        .SUCCESS => {},
        .ADDRINUSE => PlatformError.AddressInUse,
        else => PlatformError.BindFailed,
    };
}

pub fn listenSocket(fd: fd_t, backlog: u31) PlatformError!void {
    const rc = linux.listen(fd, @intCast(backlog));
    if (linux.errno(rc) != .SUCCESS) return PlatformError.ListenFailed;
}

pub fn getLocalAddrRaw(fd: fd_t, storage_out: *sockaddr_storage, len_out: *socklen_t) PlatformError!void {
    len_out.* = @sizeOf(sockaddr_storage);
    const rc = linux.getsockname(fd, @ptrCast(storage_out), len_out);
    if (linux.errno(rc) != .SUCCESS) return PlatformError.Unexpected;
}

pub fn checkSocketConnected(fd: fd_t) PlatformError!bool {
    var err: i32 = 0;
    var len: socklen_t = @sizeOf(i32);
    const rc = linux.getsockopt(fd, SOL_SOCKET, SO_ERROR, std.mem.asBytes(&err).ptr, &len);
    if (linux.errno(rc) != .SUCCESS) return PlatformError.Unexpected;

    if (err == 0) return true;
    const e: linux.E = @fromBackingInt(@intCast(@as(u16, @intCast(err))));
    return switch (e) {
        .CONNREFUSED => PlatformError.ConnectionRefused,
        .NETUNREACH => PlatformError.NetworkUnreachable,
        .HOSTUNREACH => PlatformError.HostUnreachable,
        .TIMEDOUT => PlatformError.TimedOut,
        .CONNRESET => PlatformError.ConnectionReset,
        else => PlatformError.Unexpected,
    };
}

pub fn readSocket(fd: fd_t, buf: []u8) PlatformError!ReadResult {
    while (true) {
        const rc = linux.read(fd, buf.ptr, buf.len);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return .Eof;
                return .{ .Ok = rc };
            },
            .INTR => continue,
            .AGAIN => return .WouldBlock,
            .CONNRESET, .PIPE => return .Reset,
            else => return PlatformError.Unexpected,
        }
    }
}

pub fn writeSocket(fd: fd_t, data: []const u8) PlatformError!WriteResult {
    while (true) {
        const rc = linux.sendto(fd, data.ptr, data.len, MSG_NOSIGNAL, null, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => return .{ .Ok = rc },
            .INTR => continue,
            .AGAIN => return .WouldBlock,
            .PIPE => return .BrokenPipe,
            .CONNRESET => return .Reset,
            .NOTSOCK => {
                const wrc = linux.write(fd, data.ptr, data.len);
                switch (linux.errno(wrc)) {
                    .SUCCESS => return .{ .Ok = wrc },
                    .INTR => continue,
                    .AGAIN => return .WouldBlock,
                    .PIPE => return .BrokenPipe,
                    .CONNRESET => return .Reset,
                    else => return PlatformError.Unexpected,
                }
            },
            else => return PlatformError.Unexpected,
        }
    }
}

pub fn recvFromRaw(
    fd: fd_t,
    buf: []u8,
    storage_out: *sockaddr_storage,
    len_out: *socklen_t,
) PlatformError!RecvFromRawResult {
    var iov = [1]std.posix.iovec{.{
        .base = buf.ptr,
        .len = buf.len,
    }};
    var msg: linux.msghdr = .{
        .name = @ptrCast(storage_out),
        .namelen = @sizeOf(sockaddr_storage),
        .iov = &iov,
        .iovlen = 1,
        .control = null,
        .controllen = 0,
        .flags = 0,
    };

    while (true) {
        const rc = linux.recvmsg(fd, &msg, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if ((msg.flags & MSG_TRUNC) != 0) {
                    return .Truncated;
                }
                len_out.* = msg.namelen;
                return .{ .Ok = rc };
            },
            .INTR => continue,
            .AGAIN => return .WouldBlock,
            else => return PlatformError.Unexpected,
        }
    }
}

pub fn sendTo(fd: fd_t, data: []const u8, addr: *const sockaddr, len: socklen_t) PlatformError!WriteResult {
    while (true) {
        const rc = linux.sendto(fd, data.ptr, data.len, MSG_NOSIGNAL, addr, len);
        switch (linux.errno(rc)) {
            .SUCCESS => return .{ .Ok = rc },
            .INTR => continue,
            .AGAIN => return .WouldBlock,
            .PIPE => return .BrokenPipe,
            .CONNRESET => return .Reset,
            else => return PlatformError.Unexpected,
        }
    }
}

pub fn shutdownSocket(fd: fd_t, how: i32) void {
    _ = linux.shutdown(fd, how);
}

pub fn closeSocket(fd: fd_t) void {
    _ = linux.close(fd);
}

pub fn sleepMs(ms: u32) void {
    var req = timespec{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * 1_000_000),
    };
    _ = linux.nanosleep(&req, null);
}

pub fn getMonotonicMs() i64 {
    var ts: timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return (@as(i64, ts.sec) * 1000) + @divTrunc(@as(i64, ts.nsec), 1_000_000);
}

pub fn getRealtimeSec() i64 {
    var ts: timespec = undefined;
    _ = linux.clock_gettime(.REALTIME, &ts);
    return @intCast(ts.sec);
}

/// Zero-copy data transfer between a socket and a pipe (or vice versa) via splice(2).
pub fn splice(
    fd_in: fd_t,
    off_in: ?*i64,
    fd_out: fd_t,
    off_out: ?*i64,
    len: usize,
    flags: u32,
) PlatformError!ReadResult {
    while (true) {
        const rc = linux.syscall6(
            .splice,
            @as(usize, @bitCast(@as(isize, fd_in))),
            if (off_in) |p| @intFromPtr(p) else 0,
            @as(usize, @bitCast(@as(isize, fd_out))),
            if (off_out) |p| @intFromPtr(p) else 0,
            len,
            flags,
        );
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return .Eof;
                return .{ .Ok = rc };
            },
            .INTR => continue,
            .AGAIN => return .WouldBlock,
            .PIPE, .CONNRESET => return .Reset,
            else => return PlatformError.Unexpected,
        }
    }
}

pub fn epollCreate1(flags: u32) PlatformError!fd_t {
    const rc = linux.epoll_create1(flags);
    if (linux.errno(rc) != .SUCCESS) return PlatformError.SocketCreationFailed;
    return @intCast(rc);
}

pub fn epollCtl(epoll_fd: fd_t, op: u32, fd: fd_t, ev: ?*epoll_event) PlatformError!void {
    const rc = linux.epoll_ctl(epoll_fd, op, fd, ev);
    if (linux.errno(rc) != .SUCCESS) return PlatformError.Unexpected;
}

pub fn epollWait(epoll_fd: fd_t, events: []epoll_event, timeout_ms: i32) PlatformError!usize {
    const rc = linux.epoll_wait(epoll_fd, events.ptr, @intCast(events.len), timeout_ms);
    return switch (linux.errno(rc)) {
        .SUCCESS => rc,
        .INTR => 0,
        else => PlatformError.Unexpected,
    };
}
