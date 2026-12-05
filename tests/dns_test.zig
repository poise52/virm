const std = @import("std");
const virm = @import("virm");
const sys = virm.sys;
const Poller = virm.Poller;
const ReadyEvent = virm.runtime.ReadyEvent;
const dns = virm.dns.resolver;
const DnsResolver = dns.DnsResolver;
const DnsResult = dns.DnsResult;
const net = @import("test_net.zig");

fn bindLoopbackUdp() !struct { fd: sys.Fd, addr: sys.SockAddr } {
    const fd = try sys.createNonBlockingUdpSocket(.ipv4);
    errdefer sys.closeSocket(fd);

    const bind_sa = sys.SockAddr.fromIp4(.{ 127, 0, 0, 1 }, 0);
    try sys.bindSocket(fd, bind_sa.asSockAddr(), bind_sa.len);
    const bound = try sys.getLocalAddr(fd);
    return .{ .fd = fd, .addr = bound };
}

fn recvUdpRetry(fd: sys.Fd, buf: []u8) !struct { len: usize, addr: sys.SockAddr } {
    var attempts: usize = 0;
    while (attempts < 100) : (attempts += 1) {
        const rr = try sys.recvFrom(fd, buf);
        switch (rr) {
            .Ok => |ok| return .{ .len = ok.len, .addr = ok.addr },
            .WouldBlock => sys.sleepMs(2),
            .Truncated => return error.Truncated,
        }
    }
    return error.Timeout;
}

fn buildMockResponse(
    query: []const u8,
    out: []u8,
    rcode: dns.ResponseCode,
    rtype: dns.RecordType,
    rdata: []const u8,
) !usize {
    if (query.len < 12) return error.InvalidQuery;
    @memcpy(out[0..query.len], query);
    // QR=1, RD=1, RA=1, RCODE
    const flags: u16 = 0x8180 | @as(u16, @backingInt(rcode));
    std.mem.writeInt(u16, out[2..4], flags, .big);
    std.mem.writeInt(u16, out[6..8], 1, .big);

    var idx = query.len;
    // Compressed pointer to question name at offset 12 (0xC00C).
    out[idx] = 0xC0;
    out[idx + 1] = 0x0C;
    idx += 2;
    std.mem.writeInt(u16, out[idx..][0..2], @backingInt(rtype), .big);
    std.mem.writeInt(u16, out[idx + 2 ..][0..2], @backingInt(dns.RecordClass.in), .big);
    std.mem.writeInt(u32, out[idx + 4 ..][0..4], 60, .big);
    std.mem.writeInt(u16, out[idx + 8 ..][0..2], @intCast(rdata.len), .big);
    idx += 10;
    @memcpy(out[idx .. idx + rdata.len], rdata);
    return idx + rdata.len;
}

test "DNS wire codec handles multi-label compression and rejects malformed packets" {
    // Question at 12: "www.example.com" -> Answer at 33: label "api" + pointer to "example.com" at offset 16.
    const pkt = [_]u8{
        0x00, 0x42, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        // offset 12: 3 www
        0x03, 'w',  'w',  'w',
        // offset 16: 7 example 3 com 0
         0x07, 'e',  'x',  'a',  'm',  'p',  'l',  'e',
        0x03, 'c',  'o',  'm',  0x00, 0x00, 0x01, 0x00, 0x01,
        // offset 33: 3 api + ptr 0xC010 (offset 16)
        0x03, 'a',  'p',
        'i',  0xC0, 0x10, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x1E, 0x00,
        0x04, 10,   20,   30,   40,
    };

    var name_buf: [255]u8 = undefined;
    const decoded_name = try dns.decodeName(&pkt, 33, &name_buf);
    try std.testing.expectEqualStrings("api.example.com", name_buf[0..decoded_name.len]);
    try std.testing.expectEqual(@as(usize, 39), decoded_name.next_offset);

    var addrs: [2]dns.DecodedAddr = undefined;
    const resp = try dns.decodeResponse(&pkt, &addrs);
    try std.testing.expectEqual(@as(u16, 0x0042), resp.id);
    try std.testing.expectEqual(@as(usize, 1), resp.addr_count);
    try std.testing.expectEqual([4]u8{ 10, 20, 30, 40 }, addrs[0].ipv4);

    // Non-response (QR=0) must be rejected.
    var query_pkt: [dns.MAX_DNS_PACKET_LEN]u8 = undefined;
    const qlen = try dns.encodeQuery(&query_pkt, 7, "example.com", .a);
    try std.testing.expectError(dns.WireError.FormatError, dns.decodeResponse(query_pkt[0..qlen], &addrs));

    // Truncated header must be rejected.
    try std.testing.expectError(dns.WireError.UnexpectedEof, dns.decodeResponse(pkt[0..11], &addrs));
}

test "DnsResolver init allocation failure safety" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(allocator: std.mem.Allocator) !void {
            var poller = try Poller.init();
            defer poller.deinit();

            var resolver = try DnsResolver.init(allocator, &poller, .{
                .bootstrap_server = sys.SockAddr.fromIp4(.{ 127, 0, 0, 1 }, 53),
                .user_server = sys.SockAddr.fromIp4(.{ 127, 0, 0, 1 }, 5353),
                .max_queries = 8,
            });
            defer resolver.deinit(&poller, allocator);
        }
    }.run, .{});
}

test "DnsResolver loopback A and AAAA resolution, strict isolation, and timeout" {
    const fds_before = net.countOpenFds();
    defer std.testing.expectEqual(fds_before, net.countOpenFds()) catch unreachable;

    const allocator = std.testing.allocator;
    const mock_bootstrap = try bindLoopbackUdp();
    defer sys.closeSocket(mock_bootstrap.fd);

    const mock_user = try bindLoopbackUdp();
    defer sys.closeSocket(mock_user.fd);

    var poller = try Poller.init();
    defer poller.deinit();

    var resolver = try DnsResolver.init(allocator, &poller, .{
        .bootstrap_server = mock_bootstrap.addr,
        .user_server = mock_user.addr,
        .max_queries = 16,
        .query_timeout_ms = 200,
    });
    defer resolver.deinit(&poller, allocator);

    // 1. Bootstrap A query
    const h_boot = try resolver.resolveBootstrap("proxy.example.com", .a, 1000, 101);
    try std.testing.expectEqual(@as(u32, 1), resolver.activeCount());
    try std.testing.expectEqual(@as(?i64, 1200), resolver.nextDeadlineMs());

    var qbuf: [dns.MAX_DNS_PACKET_LEN]u8 = undefined;
    const boot_req = try recvUdpRetry(mock_bootstrap.fd, &qbuf);
    var rbuf: [dns.MAX_DNS_PACKET_LEN]u8 = undefined;
    const boot_resp_len = try buildMockResponse(
        qbuf[0..boot_req.len],
        &rbuf,
        .no_error,
        .a,
        &[_]u8{ 203, 0, 113, 10 },
    );
    _ = try sys.sendTo(mock_bootstrap.fd, rbuf[0..boot_resp_len], boot_req.addr.asSockAddr(), boot_req.addr.len);

    var events: [8]ReadyEvent = undefined;
    var results: [8]DnsResult = undefined;
    var n_ev = try poller.poll(&events, 200);
    try std.testing.expect(n_ev >= 1);

    const n_boot = try resolver.handleEvent(events[0], &results);
    try std.testing.expectEqual(@as(usize, 1), n_boot);
    try std.testing.expectEqual(h_boot.slot, results[0].handle.slot);
    try std.testing.expectEqual(dns.DnsClass.bootstrap, results[0].class);
    try std.testing.expectEqual(dns.QueryStatus.resolved, results[0].status);
    try std.testing.expectEqual(@as(u64, 101), results[0].user_data);
    try std.testing.expectEqual(@as(usize, 1), results[0].addr_count);
    try std.testing.expectEqual([4]u8{ 203, 0, 113, 10 }, results[0].addrs[0].ipv4);
    try std.testing.expectEqual(@as(u32, 0), resolver.activeCount());

    // 2. User AAAA query + strict cross-channel isolation
    const h_user = try resolver.resolveUser("target.example.org", .aaaa, 1100, 202);
    const user_req = try recvUdpRetry(mock_user.fd, &qbuf);

    // Send a forged response with user's tx_id from the bootstrap server: must be ignored.
    const forged_len = try buildMockResponse(
        qbuf[0..user_req.len],
        &rbuf,
        .no_error,
        .aaaa,
        &[_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
    );
    _ = try sys.sendTo(mock_bootstrap.fd, rbuf[0..forged_len], boot_req.addr.asSockAddr(), boot_req.addr.len);
    n_ev = try poller.poll(&events, 50);
    if (n_ev > 0) {
        const n_forged = try resolver.handleEvent(events[0], &results);
        try std.testing.expectEqual(@as(usize, 0), n_forged);
    }
    try std.testing.expectEqual(@as(u32, 1), resolver.activeCount());

    // Now send legitimate response from mock_user server.
    const expected_ip6 = [16]u8{ 0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11 };
    const user_resp_len = try buildMockResponse(qbuf[0..user_req.len], &rbuf, .no_error, .aaaa, &expected_ip6);
    _ = try sys.sendTo(mock_user.fd, rbuf[0..user_resp_len], user_req.addr.asSockAddr(), user_req.addr.len);

    n_ev = try poller.poll(&events, 200);
    try std.testing.expect(n_ev >= 1);
    const n_user = try resolver.handleEvent(events[0], &results);
    try std.testing.expectEqual(@as(usize, 1), n_user);
    try std.testing.expectEqual(h_user.slot, results[0].handle.slot);
    try std.testing.expectEqual(dns.DnsClass.user, results[0].class);
    try std.testing.expectEqual(dns.QueryStatus.resolved, results[0].status);
    try std.testing.expectEqual(@as(u64, 202), results[0].user_data);
    try std.testing.expectEqual(expected_ip6, results[0].addrs[0].ipv6);

    // 3. Timeout expiration
    const h_timeout = try resolver.resolveUser("slow.example.net", .a, 2000, 303);
    _ = try recvUdpRetry(mock_user.fd, &qbuf);
    try std.testing.expectEqual(@as(?i64, 2200), resolver.nextDeadlineMs());
    try std.testing.expectEqual(@as(usize, 0), resolver.expireTimeouts(2199, &results));

    const n_expired = resolver.expireTimeouts(2200, &results);
    try std.testing.expectEqual(@as(usize, 1), n_expired);
    try std.testing.expectEqual(h_timeout.slot, results[0].handle.slot);
    try std.testing.expectEqual(dns.QueryStatus.timed_out, results[0].status);
    try std.testing.expectEqual(@as(u64, 303), results[0].user_data);
    try std.testing.expectEqual(@as(?i64, null), resolver.nextDeadlineMs());
    try std.testing.expectEqual(@as(u32, 0), resolver.activeCount());
}
