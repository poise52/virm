//! SOCKS5 UDP Association Model (RFC 1928 Section 4 & 7)
//!
//! Pure state model for a SOCKS5 UDP association over a controlling TCP session.
//! Receives monotonic `now_ms` without wall-clock dependencies.
//!
//! Virm Policy (IPv4 Runtime):
//! 1. The expected client IP is strictly derived from the controlling TCP peer IP.
//!    Non-matching explicitly declared client IPs are rejected with `ClientIpMismatch`.
//!    An address of all zeros (0.0.0.0) is accepted and bound to the TCP peer IP.
//! 2. If a non-zero UDP port was requested during handshake, the client endpoint is pinned immediately.
//!    If port 0 was requested, the port is pinned upon receiving the first valid SOCKS5 UDP datagram.
//! 3. Invalid datagrams (malformed headers or dropped fragments) never pin the port and never renew the idle deadline.
//! 4. Once bound, switching client IP or port is strictly forbidden; mismatched packets are dropped.
//! 5. TCP EOF, TCP reset, explicit cancellation, or idle timeout transition the association to `closed`.
//!    Re-closing is safe and idempotent. Once closed, no subsequent events can revive the association.
//!
//! ============================================================================
//! Runtime Contract for M1b.2 (kqueue UDP Relay Engine)
//! ============================================================================
//! 1. Scope & Protocol Boundaries:
//!    - Target runtime scope for M1b.2 is macOS / kqueue / IPv4 Direct UDP relaying.
//!    - Syntactic codec in `socks5_udp.zig` supports all ATYP (IPv4, IPv6, Domain up to 255 bytes).
//!    - Datagrams destined to Domain or IPv6 are safely dropped at runtime without DNS fallback
//!      or IPv6 outbound until async DNS resolution and IPv6 sockets are added in future milestones.
//!
//! 2. Socket Topology & Resource Budgets:
//!    - Each association owns one dedicated non-blocking inbound relay socket and one outbound target socket.
//!    - Distinct announced BND endpoints and generation-checked inbound fd tokens identify the association
//!      before source validation or lazy port pinning, including same-peer-IP requests of 0.0.0.0:0.
//!    - Both sockets must be bound and registered before success; setup failure rolls back acquired resources.
//!    - TCP close, cancellation, or timeout unregisters and closes both owned UDP sockets and clears mappings.
//!    - Global capacity cap: MAX_UDP_ASSOCIATIONS = 256. Overflow handshakes rejected with REP = 0x01 / 0x05.
//!    - UDP FD budget: 2 * 256 = 512. Up to 256 TCP control fds and service listener/reactor fds are separate.
//!    - Target mappings: MAX_TARGET_MAPPINGS = 64 per association with LRU eviction and idle cleanup.
//!
//! 3. Buffer Limits, Wire vs. Payload Size, and Datagram Atomicity:
//!    - WorkerBufferPool provides 16 KiB buffers (BUFFER_SIZE = 16384 bytes).
//!    - Wire capacity is 16384 bytes; maximum target response payload for IPv4 is 16374 bytes
//!      (16384 - 10 bytes SOCKS5 IPv4 header). Payloads exceeding 16374 bytes are dropped.
//!    - Datagrams are strictly atomic: truncated datagrams (MSG_TRUNC or bytes > 16384) are dropped entirely.
//!      Partial forwarding is strictly forbidden.
//!    - Zero-length UDP datagrams (payload.len == 0) are valid UDP and MUST NOT be treated as EOF.
//!
//! 4. Queueing, WouldBlock, and Short-Send Policy:
//!    - No intermediate application-level queuing: datagrams are connectionless messages.
//!    - Drop-tail on WouldBlock: if sendto/sendmsg returns EWOULDBLOCK / EAGAIN, packet is dropped immediately.
//!    - Drop-tail on buffer pool exhaustion: incoming datagrams dropped at read boundary.
//!    - Short-send: partial sends are treated as drops; no stream-style re-queuing or partial buffering.
//!
//! 5. Client Endpoint Pinning:
//!    - The dedicated inbound socket selects the association; client IP/port alone must not select it.
//!    - Expected client IP is derived strictly from TCP peer IPv4.
//!    - Non-zero port in request pins immediately; port 0 pins on first valid datagram.
//!    - Alien IPs, non-pinned ports, malformed headers, and non-zero FRAG dropped without updating deadline.
//!
//! 6. Router Integration (Direct / Block):
//!    - Evaluated synchronously without DNS or blocking syscalls.
//!    - Block drops datagram silently without panics, without leaks, and WITHOUT terminating the association.
//!
//! 7. Response Filtering:
//!    - Inbound responses on outbound socket matched against active target mappings.
//!    - Unsolicited or mismatched responses dropped immediately to prevent reflection/spoofing.
//!    - Valid responses encapsulated via `socks5_udp.encode` and delivered to pinned client.
//!
//! 8. Harmonized Activity & Idle Deadline Policy:
//!    - Valid client packet accepted by `processClientDatagram` updates `last_activity_ms`.
//!    - Valid target response delivered by `onTargetReplyDelivered` updates `last_activity_ms`.
//!    - In both event paths, `checkTimeout(now_ms)` is evaluated FIRST: if expired, association transitions
//!      to closed with idle_timeout, packet is dropped, and `last_activity_ms` is preserved without change.
//!    - Reactor poll loop clamps poll timeout to min(association.deadline) across all active associations.

const std = @import("std");
const socks5 = @import("../protocol/socks5.zig");
const socks5_udp = @import("../protocol/socks5_udp.zig");
pub const TargetEndpoint = socks5.TargetEndpoint;

/// Lifecycle state of a UDP association.
pub const AssociationState = enum {
    active,
    closed,
};

/// Specific reason why the association was terminated.
pub const CloseReason = enum {
    tcp_eof,
    tcp_reset,
    cancelled,
    idle_timeout,
};

/// Initialization error for UDP association requests.
pub const AssociationInitError = error{
    UnsupportedAddressType,
    ClientIpMismatch,
};

/// Result of processing an incoming client UDP datagram.
pub const ClientDatagramResult = union(enum) {
    ok: socks5_udp.UdpPacket,
    dropped_closed,
    dropped_source_mismatch,
    dropped_fragment: u8,
    dropped_malformed: socks5_udp.UdpCodecError,
};

/// Resolved client endpoint with pinned IPv4 and port.
pub const ClientEndpoint = struct {
    ip: [4]u8,
    port: u16,
};

/// Pure SOCKS5 UDP association state machine.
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

    /// Initializes a new UDP association from a client's handshake request and TCP peer IP.
    pub fn init(
        tcp_peer_ip: [4]u8,
        req_endpoint: TargetEndpoint,
        relay_ip: [4]u8,
        relay_port: u16,
        now_ms: i64,
        idle_timeout_ms: i64,
    ) AssociationInitError!UdpAssociation {
        // First IPv4 runtime policy: only IPv4 client endpoints supported
        switch (req_endpoint.address) {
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

    /// Returns true if the association is closed and cannot process further events.
    pub fn isClosed(self: *const UdpAssociation) bool {
        return self.state == .closed;
    }

    /// Safely closes the association. Safe and idempotent on multiple invocations.
    pub fn close(self: *UdpAssociation, reason: CloseReason) void {
        if (self.state == .closed) return;
        self.state = .closed;
        self.close_reason = reason;
    }

    /// Inspects whether the idle deadline has expired. Closes the association if expired.
    pub fn checkTimeout(self: *UdpAssociation, now_ms: i64) bool {
        if (self.state == .closed) return false;
        if (now_ms - self.last_activity_ms >= self.idle_timeout_ms) {
            self.close(.idle_timeout);
            return true;
        }
        return false;
    }

    /// Notifies the association that the controlling TCP connection closed.
    pub fn onTcpClose(self: *UdpAssociation, reason: CloseReason) void {
        self.close(reason);
    }

    /// Processes an incoming datagram from a client UDP socket.
    pub fn processClientDatagram(
        self: *UdpAssociation,
        src_ip: [4]u8,
        src_port: u16,
        raw_bytes: []const u8,
        now_ms: i64,
    ) ClientDatagramResult {
        // 1. Inactive or closed associations discard all packets
        if (self.state == .closed) return .dropped_closed;

        // 2. Check idle deadline expiration at current timestamp
        if (self.checkTimeout(now_ms)) {
            return .dropped_closed;
        }

        // 3. Client IP must strictly match expected TCP peer IP
        if (!std.mem.eql(u8, &src_ip, &self.expected_client_ip)) {
            return .dropped_source_mismatch;
        }

        // 4. If client port is already pinned, source port must match
        if (self.is_bound) {
            if (src_port != self.bound_port.?) {
                return .dropped_source_mismatch;
            }
        }

        // 5. Parse and validate SOCKS5 UDP datagram header.
        // Malformed packets or fragments do NOT bind the port and do NOT renew the idle deadline.
        const parsed = socks5_udp.parse(raw_bytes) catch |err| {
            return .{ .dropped_malformed = err };
        };

        switch (parsed) {
            .fragment_dropped => |frag| {
                return .{ .dropped_fragment = frag };
            },
            .packet => |pkt| {
                // 6. Valid datagram pins client port if unbound and updates activity timestamp
                if (!self.is_bound) {
                    self.bound_port = src_port;
                    self.is_bound = true;
                }
                self.last_activity_ms = now_ms;
                return .{ .ok = pkt };
            },
        }
    }

    /// Returns the active pinned client endpoint if bound, or null otherwise.
    pub fn getClientEndpoint(self: *const UdpAssociation) ?ClientEndpoint {
        if (self.state == .closed or !self.is_bound) return null;
        return .{
            .ip = self.expected_client_ip,
            .port = self.bound_port.?,
        };
    }

    /// Updates activity timestamp when a response from a target is successfully forwarded back to client.
    /// Strictly verifies deadline expiration: if expired at now_ms, closes association with idle_timeout
    /// and preserves previous last_activity_ms.
    pub fn onTargetReplyDelivered(self: *UdpAssociation, now_ms: i64) void {
        if (self.state == .closed) return;
        if (self.checkTimeout(now_ms)) return;
        self.last_activity_ms = now_ms;
    }
};

// ============================================================================
// Comprehensive Unit Tests
// ============================================================================

test "udp_association: alien client IP in request rejected" {
    const tcp_peer = [_]u8{ 192, 168, 1, 50 };
    const alien_req = TargetEndpoint.initIpv4([_]u8{ 10, 0, 0, 1 }, 1234);

    const res = UdpAssociation.init(tcp_peer, alien_req, [_]u8{ 127, 0, 0, 1 }, 9000, 1000, 30_000);
    try std.testing.expectError(error.ClientIpMismatch, res);
}

test "udp_association: zero client IP in request binds to TCP peer" {
    const tcp_peer = [_]u8{ 192, 168, 1, 50 };
    const zero_req = TargetEndpoint.initIpv4([_]u8{ 0, 0, 0, 0 }, 1234);

    var assoc = try UdpAssociation.init(tcp_peer, zero_req, [_]u8{ 127, 0, 0, 1 }, 9000, 1000, 30_000);
    try std.testing.expectEqual(tcp_peer, assoc.expected_client_ip);
    try std.testing.expect(assoc.is_bound);
    try std.testing.expectEqual(@as(?u16, 1234), assoc.bound_port);
    try std.testing.expect(!assoc.isClosed());
}

test "udp_association: non-IPv4 request address rejected" {
    const tcp_peer = [_]u8{ 127, 0, 0, 1 };
    const domain_req = try TargetEndpoint.initDomain("example.com", 53);

    const res = UdpAssociation.init(tcp_peer, domain_req, [_]u8{ 127, 0, 0, 1 }, 9000, 1000, 30_000);
    try std.testing.expectError(error.UnsupportedAddressType, res);
}

test "udp_association: nonzero requested port is pinned immediately" {
    const tcp_peer = [_]u8{ 127, 0, 0, 1 };
    const req = TargetEndpoint.initIpv4(tcp_peer, 5555);

    var assoc = try UdpAssociation.init(tcp_peer, req, [_]u8{ 127, 0, 0, 1 }, 9000, 1000, 30_000);
    try std.testing.expect(assoc.is_bound);
    try std.testing.expectEqual(@as(?u16, 5555), assoc.bound_port);

    // Build valid SOCKS5 UDP datagram targeting 8.8.8.8:53
    const target_ep = TargetEndpoint.initIpv4([_]u8{ 8, 8, 8, 8 }, 53);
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
    const req = TargetEndpoint.initIpv4([_]u8{ 0, 0, 0, 0 }, 0); // port 0

    var assoc = try UdpAssociation.init(tcp_peer, req, [_]u8{ 127, 0, 0, 1 }, 9000, 1000, 30_000);
    try std.testing.expect(!assoc.is_bound);
    try std.testing.expectEqual(@as(?u16, null), assoc.bound_port);

    const target_ep = TargetEndpoint.initIpv4([_]u8{ 1, 1, 1, 1 }, 53);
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
    const req = TargetEndpoint.initIpv4(tcp_peer, 5000);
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
    const req = TargetEndpoint.initIpv4(tcp_peer, 5000);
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
    const req = TargetEndpoint.initIpv4(tcp_peer, 5000);
    var assoc = try UdpAssociation.init(tcp_peer, req, [_]u8{ 127, 0, 0, 1 }, 9000, 1000, 30_000);
    assoc.close(.cancelled);

    const target_ep = TargetEndpoint.initIpv4([_]u8{ 8, 8, 8, 8 }, 53);
    var wire: [64]u8 = undefined;
    const wire_len = try socks5_udp.encode(target_ep, "TEST", 0, &wire);

    // Packets received after close are dropped
    const r = assoc.processClientDatagram(tcp_peer, 5000, wire[0..wire_len], 2000);
    try std.testing.expectEqual(ClientDatagramResult.dropped_closed, r);
    try std.testing.expect(assoc.isClosed());
    try std.testing.expectEqual(@as(?ClientEndpoint, null), assoc.getClientEndpoint());
}

test "udp_association: onTargetReplyDelivered deadline boundaries (M1B1-01 regression)" {
    const tcp_peer = [_]u8{ 127, 0, 0, 1 };
    const req = TargetEndpoint.initIpv4(tcp_peer, 5000);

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

test "udp_association: review probe - every fragment number leaves endpoint and activity unchanged" {
    const tcp_peer = [_]u8{ 127, 0, 0, 1 };
    var a = try UdpAssociation.init(tcp_peer, TargetEndpoint.initIpv4(tcp_peer, 0), tcp_peer, 9000, 0, 1000);
    var wire = [_]u8{ 0, 0, 1, 1, 1, 2, 3, 4, 0, 53 };
    for (1..256) |fragment| {
        wire[2] = @intCast(fragment);
        const r = a.processClientDatagram(tcp_peer, 5000, &wire, @intCast(fragment));
        try std.testing.expectEqual(@as(u8, @intCast(fragment)), r.dropped_fragment);
        try std.testing.expect(!a.is_bound);
        try std.testing.expectEqual(@as(i64, 0), a.last_activity_ms);
    }
}
