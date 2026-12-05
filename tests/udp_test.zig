const std = @import("std");
const virm = @import("virm");
const sys = virm.sys;
const Poller = virm.Poller;
const BufferPool = virm.BufferPool;
const Router = virm.Router;
const Rule = virm.Rule;
const Ipv4Cidr = virm.Ipv4Cidr;
const Endpoint = virm.Endpoint;
const socks5_udp = virm.socks5_udp;
const net = @import("test_net.zig");

const datagram_pump = if (@hasDecl(virm, "datagram_pump"))
    virm.datagram_pump
else if (@hasDecl(virm.runtime, "datagram_pump"))
    virm.runtime.datagram_pump
else
    @import("datagram_pump");

const DatagramPump = if (@hasDecl(virm, "DatagramPump"))
    virm.DatagramPump
else
    datagram_pump.DatagramPump;

fn bindLoopbackUdp4() !struct { fd: sys.Fd, port: u16 } {
    const fd = try sys.createNonBlockingUdpSocket(.ipv4);
    errdefer sys.closeSocket(fd);
    try sys.setReuseAddress(fd);
    const sa = sys.SockAddr.fromIp4(.{ 127, 0, 0, 1 }, 0);
    try sys.bindSocket(fd, sa.asSockAddr(), sa.len);
    const bound = try sys.getLocalAddr(fd);
    const port = bound.getPort() orelse return error.InvalidPort;
    return .{ .fd = fd, .port = port };
}

fn bindLoopbackUdp6() !struct { fd: sys.Fd, port: u16 } {
    const fd = try sys.createNonBlockingUdpSocket(.ipv6);
    errdefer sys.closeSocket(fd);
    try sys.setReuseAddress(fd);
    var loop6: [16]u8 = @splat(0);
    loop6[15] = 1;
    const sa = sys.SockAddr.fromIp6(loop6, 0, 0);
    try sys.bindSocket(fd, sa.asSockAddr(), sa.len);
    const bound = try sys.getLocalAddr(fd);
    const port = bound.getPort() orelse return error.InvalidPort;
    return .{ .fd = fd, .port = port };
}

fn pumpOnce(
    pump: *DatagramPump,
    poller: *Poller,
    pool: *BufferPool,
    router: *const Router,
    now_ms: i64,
    timeout_ms: i64,
) !usize {
    var events: [32]virm.runtime.ReadyEvent = undefined;
    const n = try poller.poll(&events, timeout_ms);
    for (events[0..n]) |ev| {
        pump.handleEvent(ev, poller, pool, router, now_ms);
    }
    return n;
}

fn echoBackendOnce(
    backend_fd: sys.Fd,
    pump: *DatagramPump,
    poller: *Poller,
    pool: *BufferPool,
    router: *const Router,
    now_ms: i64,
) !?usize {
    var buf: [2048]u8 = undefined;
    var attempts: usize = 0;
    while (attempts < 100) : (attempts += 1) {
        _ = try pumpOnce(pump, poller, pool, router, now_ms, 5);
        const r = try sys.recvFrom(backend_fd, &buf);
        switch (r) {
            .Ok => |info| {
                _ = try sys.sendTo(backend_fd, buf[0..info.len], info.addr.asSockAddr(), info.addr.len);
                return info.len;
            },
            .WouldBlock => sys.sleepMs(1),
            .Truncated => return error.TestUnexpectedResult,
        }
    }
    return null;
}

fn recvClientRetry(
    client_fd: sys.Fd,
    out: []u8,
    pump: *DatagramPump,
    poller: *Poller,
    pool: *BufferPool,
    router: *const Router,
    now_ms: i64,
) !usize {
    var attempts: usize = 0;
    while (attempts < 100) : (attempts += 1) {
        _ = try pumpOnce(pump, poller, pool, router, now_ms, 5);
        const r = try sys.recvFrom(client_fd, out);
        switch (r) {
            .Ok => |info| return info.len,
            .WouldBlock => sys.sleepMs(1),
            .Truncated => return error.TestUnexpectedResult,
        }
    }
    return error.Timeout;
}

test "UDP SOCKS5 M1b.2 dual 0.0.0.0:0 association isolation and open-FD parity" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    const allocator = std.testing.allocator;
    var poller = try Poller.init();
    defer poller.deinit();

    var pool = try BufferPool.init(allocator, 16);
    defer pool.deinit(allocator);

    const router = Router.initStatic(&.{}, .direct);
    var pump = try DatagramPump.init(allocator, 8, 30_000);
    defer pump.deinit(allocator, &poller);

    const backend = try bindLoopbackUdp4();
    defer sys.closeSocket(backend.fd);
    const backend_ep = Endpoint{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = backend.port };

    const zero_req = Endpoint{ .addr = .{ .ipv4 = .{ 0, 0, 0, 0 } }, .port = 0 };
    const assoc_a = try pump.createSocks5Association(&poller, .{ 127, 0, 0, 1 }, zero_req, .{ 127, 0, 0, 1 }, .ipv4, 1000, null);
    const assoc_b = try pump.createSocks5Association(&poller, .{ 127, 0, 0, 1 }, zero_req, .{ 127, 0, 0, 1 }, .ipv4, 1000, null);
    try std.testing.expect(assoc_a.relay_port != assoc_b.relay_port);

    const client_a = try bindLoopbackUdp4();
    defer sys.closeSocket(client_a.fd);
    const client_b = try bindLoopbackUdp4();
    defer sys.closeSocket(client_b.fd);

    var wire_a: [128]u8 = undefined;
    const len_a = try socks5_udp.encode(backend_ep, "FROM_A", 0, &wire_a);
    const relay_a = sys.SockAddr.fromIp4(.{ 127, 0, 0, 1 }, assoc_a.relay_port);
    _ = try sys.sendTo(client_a.fd, wire_a[0..len_a], relay_a.asSockAddr(), relay_a.len);

    try std.testing.expectEqual(@as(?usize, 6), try echoBackendOnce(backend.fd, &pump, &poller, &pool, &router, 1010));

    var recv_buf: [256]u8 = undefined;
    const rlen_a = try recvClientRetry(client_a.fd, &recv_buf, &pump, &poller, &pool, &router, 1020);
    const parsed_a = (try socks5_udp.parse(recv_buf[0..rlen_a])).packet;
    try std.testing.expectEqualStrings("FROM_A", parsed_a.payload);
    try std.testing.expectEqual(backend_ep.port, parsed_a.endpoint.port);

    // Client B sends to Assoc B -> echoed back ONLY to Client B.
    var wire_b: [128]u8 = undefined;
    const len_b = try socks5_udp.encode(backend_ep, "FROM_B", 0, &wire_b);
    const relay_b = sys.SockAddr.fromIp4(.{ 127, 0, 0, 1 }, assoc_b.relay_port);
    _ = try sys.sendTo(client_b.fd, wire_b[0..len_b], relay_b.asSockAddr(), relay_b.len);

    try std.testing.expectEqual(@as(?usize, 6), try echoBackendOnce(backend.fd, &pump, &poller, &pool, &router, 1030));
    const rlen_b = try recvClientRetry(client_b.fd, &recv_buf, &pump, &poller, &pool, &router, 1040);
    const parsed_b = (try socks5_udp.parse(recv_buf[0..rlen_b])).packet;
    try std.testing.expectEqualStrings("FROM_B", parsed_b.payload);

    // Cross-talk: Client B tries to inject into Assoc A (already pinned to Client A's port).
    _ = try sys.sendTo(client_b.fd, wire_b[0..len_b], relay_a.asSockAddr(), relay_a.len);
    _ = try pumpOnce(&pump, &poller, &pool, &router, 1050, 10);
    try std.testing.expectEqual(sys.RecvFromResult.WouldBlock, try sys.recvFrom(backend.fd, &recv_buf));
    try std.testing.expectEqual(@as(u16, 16), pool.available());
}

test "UDP SOCKS5 zero-length datagram, block vs direct, FRAG/malformed/domain drop" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    const allocator = std.testing.allocator;
    var poller = try Poller.init();
    defer poller.deinit();

    var pool = try BufferPool.init(allocator, 16);
    defer pool.deinit(allocator);

    const backend = try bindLoopbackUdp4();
    defer sys.closeSocket(backend.fd);
    const blocked_backend = try bindLoopbackUdp4();
    defer sys.closeSocket(blocked_backend.fd);

    const rules = [_]Rule{
        .{
            .action = .block,
            .ipv4_cidr = try Ipv4Cidr.parse("127.0.0.1/32"),
            .port = blocked_backend.port,
        },
    };
    const router = Router.initStatic(&rules, .direct);

    var pump = try DatagramPump.init(allocator, 4, 1000);
    defer pump.deinit(allocator, &poller);

    const client = try bindLoopbackUdp4();
    defer sys.closeSocket(client.fd);

    const pinned_req = Endpoint{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = client.port };
    const h = try pump.createSocks5Association(&poller, .{ 127, 0, 0, 1 }, pinned_req, .{ 127, 0, 0, 1 }, .ipv4, 1000, null);
    const relay_sa = sys.SockAddr.fromIp4(.{ 127, 0, 0, 1 }, h.relay_port);

    // 1. FRAG != 0 and malformed packets drop without renewing idle deadline (stays 2000).
    const backend_ep = Endpoint{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = backend.port };
    var wire: [128]u8 = undefined;
    const frag_len = try socks5_udp.encode(backend_ep, "FRAG", 3, &wire);
    _ = try sys.sendTo(client.fd, wire[0..frag_len], relay_sa.asSockAddr(), relay_sa.len);
    _ = try pumpOnce(&pump, &poller, &pool, &router, 1200, 10);
    try std.testing.expectEqual(@as(?i64, 2000), pump.nextDeadlineMs());

    const malformed = [_]u8{ 0x01, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 53 };
    _ = try sys.sendTo(client.fd, &malformed, relay_sa.asSockAddr(), relay_sa.len);
    _ = try pumpOnce(&pump, &poller, &pool, &router, 1300, 10);
    try std.testing.expectEqual(@as(?i64, 2000), pump.nextDeadlineMs());

    // 2. Domain target drops cleanly without closing association.
    const domain_ep = Endpoint{ .addr = .{ .domain = try virm.core.address.DomainName.init("example.com") }, .port = 53 };
    const dom_len = try socks5_udp.encode(domain_ep, "DNS", 0, &wire);
    _ = try sys.sendTo(client.fd, wire[0..dom_len], relay_sa.asSockAddr(), relay_sa.len);
    _ = try pumpOnce(&pump, &poller, &pool, &router, 1400, 10);
    try std.testing.expectEqual(@as(u32, 1), pump.activeCount());

    // 3. Blocked route drops only that datagram without closing association.
    const blocked_ep = Endpoint{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = blocked_backend.port };
    const blk_len = try socks5_udp.encode(blocked_ep, "BLOCKME", 0, &wire);
    _ = try sys.sendTo(client.fd, wire[0..blk_len], relay_sa.asSockAddr(), relay_sa.len);
    _ = try pumpOnce(&pump, &poller, &pool, &router, 1500, 10);
    var scratch: [64]u8 = undefined;
    try std.testing.expectEqual(sys.RecvFromResult.WouldBlock, try sys.recvFrom(blocked_backend.fd, &scratch));
    try std.testing.expectEqual(@as(u32, 1), pump.activeCount());

    // 4. Zero-length datagram on direct route is forwarded both ways (NOT EOF).
    const zero_len = try socks5_udp.encode(backend_ep, "", 0, &wire);
    _ = try sys.sendTo(client.fd, wire[0..zero_len], relay_sa.asSockAddr(), relay_sa.len);
    try std.testing.expectEqual(@as(?usize, 0), try echoBackendOnce(backend.fd, &pump, &poller, &pool, &router, 1600));

    var recv_buf: [64]u8 = undefined;
    const rlen = try recvClientRetry(client.fd, &recv_buf, &pump, &poller, &pool, &router, 1610);
    const parsed = (try socks5_udp.parse(recv_buf[0..rlen])).packet;
    try std.testing.expectEqual(@as(usize, 0), parsed.payload.len);
    try std.testing.expectEqual(@as(u16, 16), pool.available());
}

test "UDP L4 raw relay bidirectional, zero-length, multi-client NAT, and pool exhaustion drop-tail" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    const allocator = std.testing.allocator;
    var poller = try Poller.init();
    defer poller.deinit();

    var pool = try BufferPool.init(allocator, 1);
    defer pool.deinit(allocator);

    const router = Router.initStatic(&.{}, .direct);
    var pump = try DatagramPump.init(allocator, 4, 2000);
    defer pump.deinit(allocator, &poller);

    const backend = try bindLoopbackUdp4();
    defer sys.closeSocket(backend.fd);
    const backend_ep = Endpoint{ .addr = .{ .ipv4 = .{ 127, 0, 0, 1 } }, .port = backend.port };

    const bind_sa = sys.SockAddr.fromIp4(.{ 127, 0, 0, 1 }, 0);
    const h = try pump.createL4Association(&poller, bind_sa, backend_ep, 1000, null);
    const relay_sa = sys.SockAddr.fromIp4(.{ 127, 0, 0, 1 }, h.relay_port);

    const c1 = try bindLoopbackUdp4();
    defer sys.closeSocket(c1.fd);
    const c2 = try bindLoopbackUdp4();
    defer sys.closeSocket(c2.fd);

    // Exhaust pool: datagram must drop-tail cleanly without stalling or crashing.
    const held = pool.acquire().?;
    _ = try sys.sendTo(c1.fd, "DROPPED", relay_sa.asSockAddr(), relay_sa.len);
    _ = try pumpOnce(&pump, &poller, &pool, &router, 1100, 10);
    try pool.release(held);

    var scratch: [64]u8 = undefined;
    try std.testing.expectEqual(sys.RecvFromResult.WouldBlock, try sys.recvFrom(backend.fd, &scratch));

    // Client 1 normal + zero-length datagram.
    _ = try sys.sendTo(c1.fd, "L4_HELLO", relay_sa.asSockAddr(), relay_sa.len);
    try std.testing.expectEqual(@as(?usize, 8), try echoBackendOnce(backend.fd, &pump, &poller, &pool, &router, 1200));
    var recv_buf: [64]u8 = undefined;
    const n1 = try recvClientRetry(c1.fd, &recv_buf, &pump, &poller, &pool, &router, 1210);
    try std.testing.expectEqualStrings("L4_HELLO", recv_buf[0..n1]);

    _ = try sys.sendTo(c1.fd, "", relay_sa.asSockAddr(), relay_sa.len);
    try std.testing.expectEqual(@as(?usize, 0), try echoBackendOnce(backend.fd, &pump, &poller, &pool, &router, 1220));
    const n_zero = try recvClientRetry(c1.fd, &recv_buf, &pump, &poller, &pool, &router, 1230);
    try std.testing.expectEqual(@as(usize, 0), n_zero);

    // Client 2 NAT.
    _ = try sys.sendTo(c2.fd, "CLIENT2", relay_sa.asSockAddr(), relay_sa.len);
    try std.testing.expectEqual(@as(?usize, 7), try echoBackendOnce(backend.fd, &pump, &poller, &pool, &router, 1240));
    const n2 = try recvClientRetry(c2.fd, &recv_buf, &pump, &poller, &pool, &router, 1250);
    try std.testing.expectEqualStrings("CLIENT2", recv_buf[0..n2]);

    // Idle timeout closes association and returns open FDs to baseline.
    try std.testing.expectEqual(@as(usize, 1), pump.expireTimeouts(&poller, 3250));
    try std.testing.expectEqual(@as(u32, 0), pump.activeCount());
    try std.testing.expectEqual(@as(u16, 1), pool.available());
}

test "UDP L4 IPv6 loopback relay and open-FD parity" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    const backend6 = bindLoopbackUdp6() catch return;
    defer sys.closeSocket(backend6.fd);

    const client6 = bindLoopbackUdp6() catch return;
    defer sys.closeSocket(client6.fd);

    const allocator = std.testing.allocator;
    var poller = try Poller.init();
    defer poller.deinit();

    var pool = try BufferPool.init(allocator, 8);
    defer pool.deinit(allocator);

    const router = Router.initStatic(&.{}, .direct);
    var pump = try DatagramPump.init(allocator, 4, 5000);
    defer pump.deinit(allocator, &poller);

    var loop6: [16]u8 = @splat(0);
    loop6[15] = 1;
    const backend_ep = Endpoint{ .addr = .{ .ipv6 = loop6 }, .port = backend6.port };
    const bind_sa = sys.SockAddr.fromIp6(loop6, 0, 0);

    const h = try pump.createL4Association(&poller, bind_sa, backend_ep, 1000, null);
    const relay_sa = sys.SockAddr.fromIp6(loop6, h.relay_port, 0);

    _ = try sys.sendTo(client6.fd, "IPV6_UDP", relay_sa.asSockAddr(), relay_sa.len);
    try std.testing.expectEqual(@as(?usize, 8), try echoBackendOnce(backend6.fd, &pump, &poller, &pool, &router, 1010));

    var recv_buf: [64]u8 = undefined;
    const n = try recvClientRetry(client6.fd, &recv_buf, &pump, &poller, &pool, &router, 1020);
    try std.testing.expectEqualStrings("IPV6_UDP", recv_buf[0..n]);
}
