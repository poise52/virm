const std = @import("std");

/// Darwin platform types and definitions from libSystem / POSIX.
pub const fd_t = std.c.fd_t;
pub const invalid_fd: fd_t = -1;
pub const socklen_t = std.c.socklen_t;
pub const sockaddr = std.c.sockaddr;
pub const sockaddr_in = std.posix.sockaddr.in;
pub const sockaddr_in6 = std.c.sockaddr.in6;
pub const sockaddr_un = std.c.sockaddr.un;
pub const sockaddr_storage = std.c.sockaddr.storage;
pub const timespec = std.c.timespec;
pub const Kevent = std.c.Kevent;

// Socket domains and types
pub const AF_INET: c_int = 2;
pub const AF_INET6: c_int = std.c.AF.INET6;
pub const AF_UNIX: c_int = std.c.AF.UNIX;
pub const SOCK_STREAM: c_int = 1;
pub const SOCK_DGRAM: c_int = std.c.SOCK.DGRAM;
pub const IPPROTO_TCP: c_int = 6;
pub const IPPROTO_UDP: c_int = std.c.IPPROTO.UDP;

// Socket options (Darwin specific constants)
pub const SOL_SOCKET: c_int = 0xffff;
pub const SO_REUSEADDR: c_int = 0x0004;
pub const SO_REUSEPORT: c_int = std.c.SO.REUSEPORT;
pub const SO_ERROR: c_int = 0x1007;
pub const SO_NOSIGPIPE: c_int = 0x1022;
pub const SO_SNDBUF: c_int = 0x1001;
pub const SO_RCVBUF: c_int = 0x1002;
pub const IPPROTO_IP: c_int = 0;
pub const TCP_NODELAY: c_int = std.c.TCP.NODELAY;
pub const MSG_TRUNC: u32 = std.c.MSG.TRUNC;

// File control flags
pub const F_GETFL: c_int = 3;
pub const F_SETFL: c_int = 4;
pub const F_GETFD: c_int = 1;
pub const F_SETFD: c_int = 2;
pub const O_NONBLOCK: c_int = 0x0004;
pub const FD_CLOEXEC: c_int = 1;

// Shutdown directions
pub const SHUT_RD: c_int = 0;
pub const SHUT_WR: c_int = 1;
pub const SHUT_RDWR: c_int = 2;

// kqueue filter and event flags
pub const EVFILT_READ: i16 = std.c.EVFILT.READ;
pub const EVFILT_WRITE: i16 = std.c.EVFILT.WRITE;
pub const EV_ADD: u16 = std.c.EV.ADD;
pub const EV_DELETE: u16 = std.c.EV.DELETE;
pub const EV_ENABLE: u16 = std.c.EV.ENABLE;
pub const EV_DISABLE: u16 = std.c.EV.DISABLE;
pub const EV_CLEAR: u16 = std.c.EV.CLEAR;
pub const EV_EOF: u16 = std.c.EV.EOF;
pub const EV_ERROR: u16 = std.c.EV.ERROR;

// Direct C ABI bindings
pub const socket = std.c.socket;
pub const bind = std.c.bind;
pub const listen = std.c.listen;
pub const connect = std.c.connect;
pub const accept = std.c.accept;
pub const getsockopt = std.c.getsockopt;
pub const setsockopt = std.c.setsockopt;
pub const getsockname = std.c.getsockname;
pub const read = std.c.read;
pub const write = std.c.write;
pub const shutdown = std.c.shutdown;
pub const close = std.c.close;
pub const fcntl = std.c.fcntl;
pub const kqueue = std.c.kqueue;
pub const pipe = std.c.pipe;
pub const recvmsg = std.c.recvmsg;
pub const sendto = std.c.sendto;

pub extern "c" fn kevent(
    kq: c_int,
    changelist: ?[*]const Kevent,
    nchanges: c_int,
    eventlist: ?[*]Kevent,
    nevents: c_int,
    timeout: ?*const timespec,
) c_int;

pub fn getErrno() c_int {
    return std.c._errno().*;
}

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

pub const AcceptResult = union(enum) {
    Ok: struct {
        fd: fd_t,
        addr: sockaddr_in,
    },
    WouldBlock: void,
    Aborted: void,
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

/// Self-pipe wakeup mechanism for waking kqueue on macOS.
pub const WakeupFd = struct {
    read_fd: fd_t,
    write_fd: fd_t,

    pub fn init() PlatformError!WakeupFd {
        var fds: [2]fd_t = undefined;
        if (pipe(&fds) < 0) return PlatformError.SocketCreationFailed;
        errdefer {
            closeSocket(fds[0]);
            closeSocket(fds[1]);
        }
        try setNonBlocking(fds[0]);
        try setCloseOnExec(fds[0]);
        try setNonBlocking(fds[1]);
        try setCloseOnExec(fds[1]);
        return .{ .read_fd = fds[0], .write_fd = fds[1] };
    }

    pub fn deinit(self: *WakeupFd) void {
        if (self.read_fd != invalid_fd) {
            closeSocket(self.read_fd);
            self.read_fd = invalid_fd;
        }
        if (self.write_fd != invalid_fd) {
            closeSocket(self.write_fd);
            self.write_fd = invalid_fd;
        }
    }

    pub fn fd(self: *const WakeupFd) fd_t {
        return self.read_fd;
    }

    pub fn notify(self: *const WakeupFd) PlatformError!void {
        const byte = [1]u8{1};
        const res = try writeSocket(self.write_fd, &byte);
        switch (res) {
            .Ok, .WouldBlock => {},
            .BrokenPipe, .Reset => return PlatformError.Unexpected,
        }
    }

    pub fn drain(self: *const WakeupFd) void {
        var buf: [64]u8 = undefined;
        while (true) {
            const res = readSocket(self.read_fd, &buf) catch return;
            switch (res) {
                .Ok => |n| if (n < buf.len) return,
                .WouldBlock, .Eof, .Reset => return,
            }
        }
    }
};

/// Sets O_NONBLOCK on the given file descriptor using fcntl.
pub fn setNonBlocking(fd: fd_t) PlatformError!void {
    const flags = fcntl(fd, F_GETFL, @as(c_int, 0));
    if (flags < 0) return PlatformError.FcntlFailed;

    const rc = fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    if (rc < 0) return PlatformError.FcntlFailed;
}

/// Sets FD_CLOEXEC on the given file descriptor using fcntl.
pub fn setCloseOnExec(fd: fd_t) PlatformError!void {
    const flags = fcntl(fd, F_GETFD, @as(c_int, 0));
    if (flags < 0) return PlatformError.FcntlFailed;

    const rc = fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
    if (rc < 0) return PlatformError.FcntlFailed;
}

/// Suppresses SIGPIPE on socket writes on macOS via SO_NOSIGPIPE.
pub fn setNoSigPipe(fd: fd_t) PlatformError!void {
    const one: c_int = 1;
    const rc = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, @sizeOf(c_int));
    if (rc < 0) return PlatformError.SetSockOptFailed;
}

/// Sets SO_REUSEADDR on the socket to allow fast local rebinding.
pub fn setReuseAddress(fd: fd_t) PlatformError!void {
    const one: c_int = 1;
    const rc = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, @sizeOf(c_int));
    if (rc < 0) return PlatformError.SetSockOptFailed;
}

/// Sets SO_REUSEPORT on the socket.
pub fn setReusePort(fd: fd_t) PlatformError!void {
    const one: c_int = 1;
    const rc = setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, @sizeOf(c_int));
    if (rc < 0) return PlatformError.SetSockOptFailed;
}

/// Enables or disables TCP_NODELAY on a TCP socket.
pub fn setTcpNoDelay(fd: fd_t, enabled: bool) PlatformError!void {
    const val: c_int = if (enabled) 1 else 0;
    const rc = setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &val, @sizeOf(c_int));
    if (rc < 0) return PlatformError.SetSockOptFailed;
}

/// Routing mark is Linux-specific (SO_MARK); unsupported on macOS.
pub fn setMark(_: fd_t, _: u32) PlatformError!void {
    return PlatformError.Unsupported;
}

/// Interface binding via SO_BINDTODEVICE is Linux-specific; unsupported on macOS.
pub fn setBindToDevice(_: fd_t, _: []const u8) PlatformError!void {
    return PlatformError.Unsupported;
}

/// Creates a TCP socket for the specified address family with O_NONBLOCK, FD_CLOEXEC, and SO_NOSIGPIPE.
pub fn createNonBlockingTcpSocketFamily(family: AddressFamily) PlatformError!fd_t {
    const domain: c_uint = switch (family) {
        .ipv4 => AF_INET,
        .ipv6 => AF_INET6,
        .unix => return PlatformError.InvalidAddress,
    };
    const raw_fd = socket(domain, SOCK_STREAM, IPPROTO_TCP);
    if (raw_fd < 0) return PlatformError.SocketCreationFailed;
    const fd: fd_t = @intCast(raw_fd);
    errdefer closeSocket(fd);

    try setNonBlocking(fd);
    try setCloseOnExec(fd);
    try setNoSigPipe(fd);

    return fd;
}

/// Creates an IPv4 TCP socket pre-configured with O_NONBLOCK, FD_CLOEXEC, and SO_NOSIGPIPE.
pub fn createNonBlockingTcpSocket() PlatformError!fd_t {
    return createNonBlockingTcpSocketFamily(.ipv4);
}

/// Creates a UDP socket for the specified address family with O_NONBLOCK, FD_CLOEXEC, and SO_NOSIGPIPE.
pub fn createNonBlockingUdpSocket(family: AddressFamily) PlatformError!fd_t {
    const domain: c_uint = switch (family) {
        .ipv4 => AF_INET,
        .ipv6 => AF_INET6,
        .unix => return PlatformError.InvalidAddress,
    };
    const raw_fd = socket(domain, SOCK_DGRAM, IPPROTO_UDP);
    if (raw_fd < 0) return PlatformError.SocketCreationFailed;
    const fd: fd_t = @intCast(raw_fd);
    errdefer closeSocket(fd);

    try setNonBlocking(fd);
    try setCloseOnExec(fd);
    try setNoSigPipe(fd);

    return fd;
}

/// Creates a Unix domain stream socket with O_NONBLOCK, FD_CLOEXEC, and SO_NOSIGPIPE.
pub fn createNonBlockingUnixSocket() PlatformError!fd_t {
    const raw_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (raw_fd < 0) return PlatformError.SocketCreationFailed;
    const fd: fd_t = @intCast(raw_fd);
    errdefer closeSocket(fd);

    try setNonBlocking(fd);
    try setCloseOnExec(fd);
    try setNoSigPipe(fd);

    return fd;
}

/// Accepts a connection on a nonblocking listening socket.
/// Automatically applies O_NONBLOCK, FD_CLOEXEC, and SO_NOSIGPIPE to the accepted socket.
pub fn acceptNonBlocking(listener_fd: fd_t) PlatformError!AcceptResult {
    var raw_addr: sockaddr_in = undefined;
    var addr_len: socklen_t = @sizeOf(sockaddr_in);

    const rc = accept(listener_fd, @ptrCast(&raw_addr), &addr_len);
    if (rc < 0) {
        const errno = getErrno();
        if (errno == @backingInt(std.posix.E.AGAIN)) {
            return .WouldBlock;
        }
        if (errno == @backingInt(std.posix.E.INTR)) {
            return .WouldBlock;
        }
        if (errno == @backingInt(std.posix.E.CONNABORTED)) {
            return .Aborted;
        }
        return PlatformError.Unexpected;
    }

    const client_fd: fd_t = @intCast(rc);
    errdefer closeSocket(client_fd);

    try setNonBlocking(client_fd);
    try setCloseOnExec(client_fd);
    try setNoSigPipe(client_fd);

    return .{
        .Ok = .{
            .fd = client_fd,
            .addr = raw_addr,
        },
    };
}

/// Initiates an asynchronous nonblocking TCP connection.
pub fn connectNonBlocking(fd: fd_t, addr: sockaddr_in) PlatformError!ConnectResult {
    const rc = connect(fd, @ptrCast(&addr), @sizeOf(sockaddr_in));
    if (rc == 0) return .Connected;

    const errno = getErrno();
    if (errno == @backingInt(std.posix.E.INPROGRESS) or
        errno == @backingInt(std.posix.E.AGAIN) or
        errno == @backingInt(std.posix.E.INTR))
    {
        return .InProgress;
    }

    return switch (errno) {
        @backingInt(std.posix.E.CONNREFUSED) => PlatformError.ConnectionRefused,
        @backingInt(std.posix.E.NETUNREACH) => PlatformError.NetworkUnreachable,
        @backingInt(std.posix.E.HOSTUNREACH) => PlatformError.HostUnreachable,
        @backingInt(std.posix.E.ADDRINUSE) => PlatformError.AddressInUse,
        @backingInt(std.posix.E.TIMEDOUT) => PlatformError.TimedOut,
        else => PlatformError.Unexpected,
    };
}

/// Queries the local bound address of a connected socket via getsockname.
pub fn getLocalAddress(fd: fd_t) PlatformError!sockaddr_in {
    var raw_addr: sockaddr_in = undefined;
    var len: socklen_t = @sizeOf(sockaddr_in);
    const rc = getsockname(fd, @ptrCast(&raw_addr), &len);
    if (rc < 0) return PlatformError.Unexpected;
    return raw_addr;
}

/// Queries SO_ERROR to check if an asynchronous connect succeeded.
pub fn checkSocketConnected(fd: fd_t) PlatformError!bool {
    var err: c_int = 0;
    var len: socklen_t = @sizeOf(c_int);
    const rc = getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len);
    if (rc < 0) return PlatformError.Unexpected;

    if (err == 0) return true;

    return switch (err) {
        @backingInt(std.posix.E.CONNREFUSED) => PlatformError.ConnectionRefused,
        @backingInt(std.posix.E.NETUNREACH) => PlatformError.NetworkUnreachable,
        @backingInt(std.posix.E.HOSTUNREACH) => PlatformError.HostUnreachable,
        @backingInt(std.posix.E.TIMEDOUT) => PlatformError.TimedOut,
        @backingInt(std.posix.E.CONNRESET) => PlatformError.ConnectionReset,
        else => PlatformError.Unexpected,
    };
}

/// Performs a nonblocking read on the socket, handling EINTR and mapping errors.
pub fn readSocket(fd: fd_t, buf: []u8) PlatformError!ReadResult {
    while (true) {
        const rc = read(fd, buf.ptr, buf.len);
        if (rc > 0) {
            return .{ .Ok = @intCast(rc) };
        } else if (rc == 0) {
            return .Eof;
        } else {
            const errno = getErrno();
            if (errno == @backingInt(std.posix.E.INTR)) {
                continue;
            }
            if (errno == @backingInt(std.posix.E.AGAIN)) {
                return .WouldBlock;
            }
            if (errno == @backingInt(std.posix.E.CONNRESET) or
                errno == @backingInt(std.posix.E.PIPE))
            {
                return .Reset;
            }
            return PlatformError.Unexpected;
        }
    }
}

/// Performs a nonblocking write on the socket, handling EINTR and mapping errors.
pub fn writeSocket(fd: fd_t, data: []const u8) PlatformError!WriteResult {
    while (true) {
        const rc = write(fd, data.ptr, data.len);
        if (rc > 0) {
            return .{ .Ok = @intCast(rc) };
        } else if (rc == 0) {
            return .{ .Ok = 0 };
        } else {
            const errno = getErrno();
            if (errno == @backingInt(std.posix.E.INTR)) {
                continue;
            }
            if (errno == @backingInt(std.posix.E.AGAIN)) {
                return .WouldBlock;
            }
            if (errno == @backingInt(std.posix.E.PIPE)) {
                return .BrokenPipe;
            }
            if (errno == @backingInt(std.posix.E.CONNRESET)) {
                return .Reset;
            }
            return PlatformError.Unexpected;
        }
    }
}

/// Gracefully shuts down a direction of the socket (e.g. SHUT_WR for half-close).
pub fn shutdownSocket(fd: fd_t, how: c_int) void {
    _ = shutdown(fd, how);
}

/// Closes the socket file descriptor.
pub fn closeSocket(fd: fd_t) void {
    _ = close(fd);
}

/// Helper to create a loopback IPv4 sockaddr_in (127.0.0.1:port).
pub fn makeLoopbackAddr(port: u16) sockaddr_in {
    return .{
        .port = std.mem.nativeToBig(u16, port),
        .addr = std.mem.nativeToBig(u32, 0x7F000001), // 127.0.0.1 in network byte order
    };
}

/// Suspends execution for specified milliseconds using nanosleep.
pub fn sleepMs(ms: u32) void {
    const req = timespec{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * 1_000_000),
    };
    _ = std.c.nanosleep(&req, null);
}

/// Accepts a connection on a nonblocking listening socket into a generic sockaddr_storage.
pub fn acceptNonBlockingRaw(
    listener_fd: fd_t,
    storage_out: *sockaddr_storage,
    len_out: *socklen_t,
) PlatformError!AcceptRawResult {
    len_out.* = @sizeOf(sockaddr_storage);
    const rc = accept(listener_fd, @ptrCast(storage_out), len_out);
    if (rc < 0) {
        const errno = getErrno();
        if (errno == @backingInt(std.posix.E.AGAIN) or errno == @backingInt(std.posix.E.INTR)) {
            return .WouldBlock;
        }
        if (errno == @backingInt(std.posix.E.CONNABORTED)) {
            return .Aborted;
        }
        return PlatformError.Unexpected;
    }

    const client_fd: fd_t = @intCast(rc);
    errdefer closeSocket(client_fd);

    try setNonBlocking(client_fd);
    try setCloseOnExec(client_fd);
    try setNoSigPipe(client_fd);

    return .{ .Ok = client_fd };
}

/// Initiates an asynchronous nonblocking connection using a generic sockaddr pointer.
pub fn connectNonBlockingRaw(fd: fd_t, addr: *const sockaddr, len: socklen_t) PlatformError!ConnectResult {
    const rc = connect(fd, addr, len);
    if (rc == 0) return .Connected;

    const errno = getErrno();
    if (errno == @backingInt(std.posix.E.INPROGRESS) or
        errno == @backingInt(std.posix.E.AGAIN) or
        errno == @backingInt(std.posix.E.INTR))
    {
        return .InProgress;
    }

    return switch (errno) {
        @backingInt(std.posix.E.CONNREFUSED) => PlatformError.ConnectionRefused,
        @backingInt(std.posix.E.NETUNREACH) => PlatformError.NetworkUnreachable,
        @backingInt(std.posix.E.HOSTUNREACH) => PlatformError.HostUnreachable,
        @backingInt(std.posix.E.ADDRINUSE) => PlatformError.AddressInUse,
        @backingInt(std.posix.E.TIMEDOUT) => PlatformError.TimedOut,
        else => PlatformError.Unexpected,
    };
}

/// Binds a socket to the given address.
pub fn bindSocket(fd: fd_t, addr: *const sockaddr, len: socklen_t) PlatformError!void {
    if (bind(fd, addr, len) < 0) {
        return switch (getErrno()) {
            @backingInt(std.posix.E.ADDRINUSE) => PlatformError.AddressInUse,
            else => PlatformError.BindFailed,
        };
    }
}

/// Marks a socket as passive listening with the given backlog.
pub fn listenSocket(fd: fd_t, backlog: u31) PlatformError!void {
    if (listen(fd, @intCast(backlog)) < 0) {
        return PlatformError.ListenFailed;
    }
}

/// Queries the local bound address of a socket into a generic sockaddr_storage.
pub fn getLocalAddrRaw(fd: fd_t, storage_out: *sockaddr_storage, len_out: *socklen_t) PlatformError!void {
    len_out.* = @sizeOf(sockaddr_storage);
    if (getsockname(fd, @ptrCast(storage_out), len_out) < 0) {
        return PlatformError.Unexpected;
    }
}

/// Receives a datagram using recvmsg and checks MSG_TRUNC to detect truncated packets.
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
    var msg: std.c.msghdr = .{
        .name = @ptrCast(storage_out),
        .namelen = @sizeOf(sockaddr_storage),
        .iov = &iov,
        .iovlen = 1,
        .control = null,
        .controllen = 0,
        .flags = 0,
    };

    while (true) {
        const rc = recvmsg(fd, &msg, 0);
        if (rc >= 0) {
            if ((msg.flags & MSG_TRUNC) != 0) {
                return .Truncated;
            }
            len_out.* = msg.namelen;
            return .{ .Ok = @intCast(rc) };
        }
        const errno = getErrno();
        if (errno == @backingInt(std.posix.E.INTR)) continue;
        if (errno == @backingInt(std.posix.E.AGAIN)) return .WouldBlock;
        return PlatformError.Unexpected;
    }
}

/// Sends a datagram to the specified destination address.
pub fn sendTo(fd: fd_t, data: []const u8, addr: *const sockaddr, len: socklen_t) PlatformError!WriteResult {
    while (true) {
        const rc = sendto(fd, data.ptr, data.len, 0, addr, len);
        if (rc >= 0) {
            return .{ .Ok = @intCast(rc) };
        }
        const errno = getErrno();
        if (errno == @backingInt(std.posix.E.INTR)) continue;
        if (errno == @backingInt(std.posix.E.AGAIN)) return .WouldBlock;
        if (errno == @backingInt(std.posix.E.PIPE)) return .BrokenPipe;
        if (errno == @backingInt(std.posix.E.CONNRESET)) return .Reset;
        return PlatformError.Unexpected;
    }
}

/// Returns current monotonic timestamp in milliseconds.
pub fn getMonotonicMs() i64 {
    var ts: timespec = undefined;
    _ = std.c.clock_gettime(.MONOTONIC_RAW, &ts);
    return (@as(i64, ts.sec) * 1000) + @divTrunc(ts.nsec, 1_000_000);
}

pub fn getRealtimeSec() i64 {
    var ts: timespec = undefined;
    _ = std.c.clock_gettime(.REALTIME, &ts);
    return @intCast(ts.sec);
}

test "Darwin socket options and nonblocking loopback lifecycle" {
    const listener = try createNonBlockingTcpSocket();
    defer closeSocket(listener);
    try setReuseAddress(listener);

    const addr = makeLoopbackAddr(0); // Ephemeral port
    const bind_rc = bind(listener, @ptrCast(&addr), @sizeOf(sockaddr_in));
    try std.testing.expect(bind_rc == 0);

    const listen_rc = listen(listener, 16);
    try std.testing.expect(listen_rc == 0);

    // Get bound ephemeral port
    var bound_addr: sockaddr_in = undefined;
    var bound_len: socklen_t = @sizeOf(sockaddr_in);
    const gsn_rc = std.c.getsockname(listener, @ptrCast(&bound_addr), &bound_len);
    try std.testing.expect(gsn_rc == 0);
    const bound_port = std.mem.bigToNative(u16, bound_addr.port);

    // Empty accept returns WouldBlock
    const empty_acc = try acceptNonBlocking(listener);
    try std.testing.expectEqual(AcceptResult.WouldBlock, empty_acc);

    // Connect client
    const client = try createNonBlockingTcpSocket();
    defer closeSocket(client);

    const conn_res = try connectNonBlocking(client, makeLoopbackAddr(bound_port));
    // Either connected immediately or in progress
    _ = conn_res;

    // Accept client
    var accepted: ?fd_t = null;
    var attempts: usize = 0;
    while (attempts < 100) : (attempts += 1) {
        const acc_res = try acceptNonBlocking(listener);
        switch (acc_res) {
            .Ok => |info| {
                accepted = info.fd;
                break;
            },
            .WouldBlock => {
                sleepMs(1);
            },
            .Aborted => break,
        }
    }
    const server_fd = accepted orelse return error.TestUnexpectedResult;
    defer closeSocket(server_fd);

    // Verify client connection
    const is_conn = try checkSocketConnected(client);
    try std.testing.expect(is_conn);

    // Send payload client -> server
    const w_res = try writeSocket(client, "PING");
    try std.testing.expectEqual(@as(usize, 4), w_res.Ok);

    // Read payload on server
    var r_buf: [16]u8 = undefined;
    var r_ok = false;
    var r_attempts: usize = 0;
    while (r_attempts < 100) : (r_attempts += 1) {
        const r_res = try readSocket(server_fd, &r_buf);
        switch (r_res) {
            .Ok => |len| {
                try std.testing.expectEqualStrings("PING", r_buf[0..len]);
                r_ok = true;
                break;
            },
            .WouldBlock => {
                sleepMs(1);
            },
            else => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expect(r_ok);

    // Half-close write on client
    shutdownSocket(client, SHUT_WR);

    // Server reads EOF
    var eof_attempts: usize = 0;
    var got_eof = false;
    while (eof_attempts < 100) : (eof_attempts += 1) {
        const r_res = try readSocket(server_fd, &r_buf);
        switch (r_res) {
            .Eof => {
                got_eof = true;
                break;
            },
            .WouldBlock => {
                sleepMs(1);
            },
            else => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expect(got_eof);

    // But server can still send back to client!
    const w_back = try writeSocket(server_fd, "PONG");
    try std.testing.expectEqual(@as(usize, 4), w_back.Ok);

    var client_r_buf: [16]u8 = undefined;
    var got_pong = false;
    var pong_attempts: usize = 0;
    while (pong_attempts < 100) : (pong_attempts += 1) {
        const client_r_res = try readSocket(client, &client_r_buf);
        switch (client_r_res) {
            .Ok => |len| {
                try std.testing.expectEqual(@as(usize, 4), len);
                try std.testing.expectEqualStrings("PONG", client_r_buf[0..4]);
                got_pong = true;
                break;
            },
            .WouldBlock => {
                sleepMs(1);
            },
            else => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expect(got_pong);
}
