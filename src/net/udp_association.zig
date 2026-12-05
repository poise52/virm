//! SOCKS5 UDP Association State Model (RFC 1928 Section 4 & 7)
//!
//! Pure state machine for a UDP association bound to a controlling TCP session.
//! Receives monotonic `now_ms` without wall-clock or socket dependencies.

const std = @import("std");
const address = @import("../core/address.zig");
const socks5_udp = @import("../protocol/socks5_udp.zig");

pub const Endpoint = address.Endpoint;
pub const Address = address.Address;

pub const AssociationState = enum {
    active,
    closed,
};

pub const CloseReason = enum {
    tcp_eof,
    tcp_reset,
    cancelled,
    idle_timeout,
};

pub const AssociationInitError = error{
    UnsupportedAddressType,
    ClientIpMismatch,
};

pub const ClientDatagramResult = union(enum) {
    ok: socks5_udp.UdpPacket,
    dropped_closed,
    dropped_source_mismatch,
    dropped_fragment: u8,
    dropped_malformed: socks5_udp.UdpCodecError,
};

pub const ClientEndpoint = struct {
    ip: [4]u8,
    port: u16,
};

pub const UdpAssociation = struct {
    expected_client_ip: [4]u8,
    bound_port: ?u16,
    is_bound: bool,
    state: AssociationState,
    close_reason: ?CloseReason,
    last_activity_ms: i64,
    idle_timeout_ms: i64,

    relay_ip: [4]u8,
    relay_port: u16,

    /// Initializes an association; `0.0.0.0` binds to `tcp_peer_ip`, nonzero port pins immediately.
    pub fn init(
        tcp_peer_ip: [4]u8,
        req_endpoint: Endpoint,
        relay_ip: [4]u8,
        relay_port: u16,
        now_ms: i64,
        idle_timeout_ms: i64,
    ) AssociationInitError!UdpAssociation {
        switch (req_endpoint.addr) {
            .ipv4 => |req_ip| {
                const is_zero_ip = std.mem.eql(u8, &req_ip, &[_]u8{ 0, 0, 0, 0 });
                const is_peer_ip = std.mem.eql(u8, &req_ip, &tcp_peer_ip);
                if (!is_zero_ip and !is_peer_ip) {
                    return error.ClientIpMismatch;
                }
            },
            else => return error.UnsupportedAddressType,
        }

        const is_port_pinned = (req_endpoint.port != 0);
        return .{
            .expected_client_ip = tcp_peer_ip,
            .bound_port = if (is_port_pinned) req_endpoint.port else null,
            .is_bound = is_port_pinned,
            .state = .active,
            .close_reason = null,
            .last_activity_ms = now_ms,
            .idle_timeout_ms = idle_timeout_ms,
            .relay_ip = relay_ip,
            .relay_port = relay_port,
        };
    }

    pub fn isClosed(self: *const UdpAssociation) bool {
        return self.state == .closed;
    }

    /// Idempotent close; preserves the first close reason.
    pub fn close(self: *UdpAssociation, reason: CloseReason) void {
        if (self.state == .closed) return;
        self.state = .closed;
        self.close_reason = reason;
    }

    /// Closes the association if idle deadline has expired at `now_ms`.
    pub fn checkTimeout(self: *UdpAssociation, now_ms: i64) bool {
        if (self.state == .closed) return false;
        if (now_ms - self.last_activity_ms >= self.idle_timeout_ms) {
            self.close(.idle_timeout);
            return true;
        }
        return false;
    }

    pub fn onTcpClose(self: *UdpAssociation, reason: CloseReason) void {
        self.close(reason);
    }

    /// Validates source, parses SOCKS5 UDP header, lazily pins port 0, and updates activity.
    /// Malformed packets or fragments never pin the port or renew the idle deadline.
    pub fn processClientDatagram(
        self: *UdpAssociation,
        src_ip: [4]u8,
        src_port: u16,
        raw_bytes: []const u8,
        now_ms: i64,
    ) ClientDatagramResult {
        if (self.state == .closed) return .dropped_closed;
        if (self.checkTimeout(now_ms)) return .dropped_closed;

        if (!std.mem.eql(u8, &src_ip, &self.expected_client_ip)) {
            return .dropped_source_mismatch;
        }
        if (self.is_bound and src_port != self.bound_port.?) {
            return .dropped_source_mismatch;
        }

        const parsed = socks5_udp.parse(raw_bytes) catch |err| {
            return .{ .dropped_malformed = err };
        };

        switch (parsed) {
            .fragment_dropped => |frag| {
                return .{ .dropped_fragment = frag };
            },
            .packet => |pkt| {
                if (!self.is_bound) {
                    self.bound_port = src_port;
                    self.is_bound = true;
                }
                self.last_activity_ms = now_ms;
                return .{ .ok = pkt };
            },
        }
    }

    pub fn getClientEndpoint(self: *const UdpAssociation) ?ClientEndpoint {
        if (self.state == .closed or !self.is_bound) return null;
        return .{
            .ip = self.expected_client_ip,
            .port = self.bound_port.?,
        };
    }

    /// Updates activity timestamp on target reply, or closes if already expired at `now_ms`.
    pub fn onTargetReplyDelivered(self: *UdpAssociation, now_ms: i64) void {
        if (self.state == .closed) return;
        if (self.checkTimeout(now_ms)) return;
        self.last_activity_ms = now_ms;
    }
};

fn epIpv4(ip: [4]u8, port: u16) Endpoint {
    return .{ .addr = .{ .ipv4 = ip }, .port = port };
}

test "udp_association: alien client IP in request rejected" {
    const tcp_peer = [_]u8{ 192, 168, 1, 50 };
    const alien_req = epIpv4(.{ 10, 0, 0, 1 }, 1234);

    const res = UdpAssociation.init(tcp_peer, alien_req, [_]u8{ 127, 0, 0, 1 }, 9000, 1000, 30_000);
    try std.testing.expectError(error.ClientIpMismatch, res);
}

test "udp_association: zero client IP in request binds to TCP peer" {
    const tcp_peer = [_]u8{ 192, 168, 1, 50 };
    const zero_req = epIpv4(.{ 0, 0, 0, 0 }, 1234);

    var assoc = try UdpAssociation.init(tcp_peer, zero_req, [_]u8{ 127, 0, 0, 1 }, 9000, 1000, 30_000);
    try std.testing.expectEqual(tcp_peer, assoc.expected_client_ip);
    try std.testing.expect(assoc.is_bound);
    try std.testing.expectEqual(@as(?u16, 1234), assoc.bound_port);
    try std.testing.expect(!assoc.isClosed());
}

test "udp_association: non-IPv4 request address rejected" {
    const tcp_peer = [_]u8{ 127, 0, 0, 1 };
    const domain_req: Endpoint = .{
        .addr = .{ .domain = try address.DomainName.init("example.com") },
        .port = 53,
    };

    const res = UdpAssociation.init(tcp_peer, domain_req, [_]u8{ 127, 0, 0, 1 }, 9000, 1000, 30_000);
    try std.testing.expectError(error.UnsupportedAddressType, res);
}

test "udp_association: nonzero requested port is pinned immediately" {
    const tcp_peer = [_]u8{ 127, 0, 0, 1 };
    const req = epIpv4(tcp_peer, 5555);

    var assoc = try UdpAssociation.init(tcp_peer, req, [_]u8{ 127, 0, 0, 1 }, 9000, 1000, 30_000);
    try std.testing.expect(assoc.is_bound);
    try std.testing.expectEqual(@as(?u16, 5555), assoc.bound_port);

    const target_ep = epIpv4(.{ 8, 8, 8, 8 }, 53);
    var wire: [64]u8 = undefined;
    const wire_len = try socks5_udp.encode(target_ep, "DNS", 0, &wire);

    // Datagram from pinned port 5555: accepted
    const res1 = assoc.processClientDatagram(tcp_peer, 5555, wire[0..wire_len], 1500);
    switch (res1) {
        .ok => |pkt| {
            try std.testing.expectEqual(target_ep, pkt.endpoint);
            try std.testing.expectEqualStrings("DNS", pkt.payload);
        },
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(i64, 1500), assoc.last_activity_ms);

    // Datagram from unexpected port 6666: dropped as source mismatch
    const res2 = assoc.processClientDatagram(tcp_peer, 6666, wire[0..wire_len], 2000);
    try std.testing.expectEqual(ClientDatagramResult.dropped_source_mismatch, res2);
    // Timestamp was not touched:
    try std.testing.expectEqual(@as(i64, 1500), assoc.last_activity_ms);
}

test "udp_association: zero port lazy pinning on first valid packet" {
    const tcp_peer = [_]u8{ 192, 168, 1, 10 };
    const req = epIpv4(.{ 0, 0, 0, 0 }, 0);

    var assoc = try UdpAssociation.init(tcp_peer, req, [_]u8{ 127, 0, 0, 1 }, 9000, 1000, 30_000);
    try std.testing.expect(!assoc.is_bound);
    try std.testing.expectEqual(@as(?u16, null), assoc.bound_port);

    const target_ep = epIpv4(.{ 1, 1, 1, 1 }, 53);
    var valid_wire: [64]u8 = undefined;
    const valid_len = try socks5_udp.encode(target_ep, "QUERY", 0, &valid_wire);

    // 1. Alien IP dropped without binding
    const alien_ip = [_]u8{ 10, 0, 0, 1 };
    const r1 = assoc.processClientDatagram(alien_ip, 7777, valid_wire[0..valid_len], 1100);
    try std.testing.expectEqual(ClientDatagramResult.dropped_source_mismatch, r1);
    try std.testing.expect(!assoc.is_bound);
    try std.testing.expectEqual(@as(i64, 1000), assoc.last_activity_ms);

    // 2. Malformed packet from correct IP dropped without binding or renewing deadline
    const malformed = [_]u8{ 0x01, 0x00, 0x00, 0x01, 1, 1, 1, 1, 0, 53 }; // bad RSV
    const r2 = assoc.processClientDatagram(tcp_peer, 7777, &malformed, 1200);
    switch (r2) {
        .dropped_malformed => |err| try std.testing.expectEqual(socks5_udp.UdpCodecError.InvalidReserved, err),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expect(!assoc.is_bound);
    try std.testing.expectEqual(@as(i64, 1000), assoc.last_activity_ms);

    // 3. Fragment packet dropped without binding or renewing deadline
    var frag_wire: [64]u8 = undefined;
    const frag_len = try socks5_udp.encode(target_ep, "FRAG", 2, &frag_wire);
    const r3 = assoc.processClientDatagram(tcp_peer, 7777, frag_wire[0..frag_len], 1300);
    switch (r3) {
        .dropped_fragment => |f| try std.testing.expectEqual(@as(u8, 2), f),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expect(!assoc.is_bound);
    try std.testing.expectEqual(@as(i64, 1000), assoc.last_activity_ms);

    // 4. First valid datagram from port 7777 pins port and updates deadline!
    const r4 = assoc.processClientDatagram(tcp_peer, 7777, valid_wire[0..valid_len], 1400);
    switch (r4) {
        .ok => |pkt| try std.testing.expectEqualStrings("QUERY", pkt.payload),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expect(assoc.is_bound);
    try std.testing.expectEqual(@as(?u16, 7777), assoc.bound_port);
    try std.testing.expectEqual(@as(i64, 1400), assoc.last_activity_ms);

    // 5. Subsequent packet from different port 8888 is forbidden (cannot switch pinned port!)
    const r5 = assoc.processClientDatagram(tcp_peer, 8888, valid_wire[0..valid_len], 1500);
    try std.testing.expectEqual(ClientDatagramResult.dropped_source_mismatch, r5);
    try std.testing.expectEqual(@as(?u16, 7777), assoc.bound_port);
    try std.testing.expectEqual(@as(i64, 1400), assoc.last_activity_ms);
}

test "udp_association: idle timeout deadline boundaries" {
    const tcp_peer = [_]u8{ 127, 0, 0, 1 };
    const req = epIpv4(tcp_peer, 5000);
    const timeout_ms = 30_000;
    var assoc = try UdpAssociation.init(tcp_peer, req, [_]u8{ 127, 0, 0, 1 }, 9000, 1000, timeout_ms);

    // 1 ms before deadline: still active
    try std.testing.expect(!assoc.checkTimeout(1000 + timeout_ms - 1));
    try std.testing.expect(!assoc.isClosed());

    // Exactly at deadline: times out and closes
    try std.testing.expect(assoc.checkTimeout(1000 + timeout_ms));
    try std.testing.expect(assoc.isClosed());
    try std.testing.expectEqual(CloseReason.idle_timeout, assoc.close_reason);

    // Subsequent timeout checks return false
    try std.testing.expect(!assoc.checkTimeout(1000 + timeout_ms + 100));
}

test "udp_association: TCP EOF, reset, and idempotent close" {
    const tcp_peer = [_]u8{ 127, 0, 0, 1 };
    const req = epIpv4(tcp_peer, 5000);
    var assoc = try UdpAssociation.init(tcp_peer, req, [_]u8{ 127, 0, 0, 1 }, 9000, 1000, 30_000);

    // TCP EOF closes association
    assoc.onTcpClose(.tcp_eof);
    try std.testing.expect(assoc.isClosed());
    try std.testing.expectEqual(CloseReason.tcp_eof, assoc.close_reason);

    // Re-closing with reset is a safe no-op (preserves original close reason)
    assoc.close(.tcp_reset);
    try std.testing.expectEqual(CloseReason.tcp_eof, assoc.close_reason);
}

test "udp_association: closed association cannot be revived by subsequent events" {
    const tcp_peer = [_]u8{ 127, 0, 0, 1 };
    const req = epIpv4(tcp_peer, 5000);
    var assoc = try UdpAssociation.init(tcp_peer, req, [_]u8{ 127, 0, 0, 1 }, 9000, 1000, 30_000);
    assoc.close(.cancelled);

    const target_ep = epIpv4(.{ 8, 8, 8, 8 }, 53);
    var wire: [64]u8 = undefined;
    const wire_len = try socks5_udp.encode(target_ep, "TEST", 0, &wire);

    const r = assoc.processClientDatagram(tcp_peer, 5000, wire[0..wire_len], 2000);
    try std.testing.expectEqual(ClientDatagramResult.dropped_closed, r);
    try std.testing.expect(assoc.isClosed());
    try std.testing.expectEqual(@as(?ClientEndpoint, null), assoc.getClientEndpoint());
}

test "udp_association: onTargetReplyDelivered deadline boundaries" {
    const tcp_peer = [_]u8{ 127, 0, 0, 1 };
    const req = epIpv4(tcp_peer, 5000);

    // 1. Exactly at deadline: must not revive expired association!
    var a1 = try UdpAssociation.init(tcp_peer, req, [_]u8{ 127, 0, 0, 1 }, 9000, 1000, 100);
    a1.onTargetReplyDelivered(1100);
    try std.testing.expect(a1.isClosed());
    try std.testing.expectEqual(CloseReason.idle_timeout, a1.close_reason.?);
    try std.testing.expectEqual(@as(i64, 1000), a1.last_activity_ms);
    // Subsequent timeout check returns false because already closed
    try std.testing.expect(!a1.checkTimeout(1100));

    // 2. After deadline: closes and preserves timestamp
    var a2 = try UdpAssociation.init(tcp_peer, req, [_]u8{ 127, 0, 0, 1 }, 9000, 1000, 100);
    a2.onTargetReplyDelivered(1150);
    try std.testing.expect(a2.isClosed());
    try std.testing.expectEqual(CloseReason.idle_timeout, a2.close_reason.?);
    try std.testing.expectEqual(@as(i64, 1000), a2.last_activity_ms);

    // 3. Before deadline (1 ms before): updates activity timestamp
    var a3 = try UdpAssociation.init(tcp_peer, req, [_]u8{ 127, 0, 0, 1 }, 9000, 1000, 100);
    a3.onTargetReplyDelivered(1099);
    try std.testing.expect(!a3.isClosed());
    try std.testing.expectEqual(@as(i64, 1099), a3.last_activity_ms);

    // 4. Closed target callbacks preserve timestamp and first close reason
    var a4 = try UdpAssociation.init(tcp_peer, req, [_]u8{ 127, 0, 0, 1 }, 9000, 1000, 100);
    a4.onTcpClose(.tcp_eof);
    a4.onTargetReplyDelivered(1005);
    a4.close(.cancelled);
    try std.testing.expect(a4.isClosed());
    try std.testing.expectEqual(CloseReason.tcp_eof, a4.close_reason.?);
    try std.testing.expectEqual(@as(i64, 1000), a4.last_activity_ms);
}

test "udp_association: every fragment number leaves endpoint and activity unchanged" {
    const tcp_peer = [_]u8{ 127, 0, 0, 1 };
    var a = try UdpAssociation.init(tcp_peer, epIpv4(tcp_peer, 0), tcp_peer, 9000, 0, 1000);
    var wire = [_]u8{ 0, 0, 1, 1, 1, 2, 3, 4, 0, 53 };
    for (1..256) |fragment| {
        wire[2] = @intCast(fragment);
        const r = a.processClientDatagram(tcp_peer, 5000, &wire, @intCast(fragment));
        try std.testing.expectEqual(@as(u8, @intCast(fragment)), r.dropped_fragment);
        try std.testing.expect(!a.is_bound);
        try std.testing.expectEqual(@as(i64, 0), a.last_activity_ms);
    }
}
