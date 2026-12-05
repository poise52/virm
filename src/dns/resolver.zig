const std = @import("std");
const sys = @import("../platform/sys.zig");
const address = @import("../core/address.zig");
const poller_mod = @import("../runtime/poller.zig");
const session_table_mod = @import("../runtime/session_table.zig");
const deadline_mod = @import("../runtime/deadline.zig");

pub const Poller = poller_mod.Poller;
pub const EventToken = poller_mod.EventToken;
pub const ReadyEvent = poller_mod.ReadyEvent;

pub const DEFAULT_PORT: u16 = 53;
pub const DEFAULT_MAX_QUERIES: u32 = 128;
pub const DEFAULT_TIMEOUT_MS: i64 = 3000;
pub const MAX_DNS_PACKET_LEN: usize = 512;
pub const RECV_BUF_LEN: usize = 1500;
pub const MAX_NAME_LEN: usize = address.MAX_DOMAIN_LEN;
pub const MAX_LABEL_LEN: usize = 63;
pub const MAX_POINTER_JUMPS: usize = 32;
pub const MAX_RESULT_ADDRS: usize = 8;

pub const BOOTSTRAP_TOKEN: EventToken = .{ .kind = .udp_assoc, .role = .none, .gen = 0, .slot = 0 };
pub const USER_TOKEN: EventToken = .{ .kind = .udp_assoc, .role = .none, .gen = 0, .slot = 1 };

/// DNS record type values defined by RFC 1035 and RFC 3596.
pub const RecordType = enum(u16) {
    a = 1,
    cname = 5,
    aaaa = 28,
    _,
};

/// DNS record class values defined by RFC 1035.
pub const RecordClass = enum(u16) {
    in = 1,
    _,
};

/// DNS header RCODE values.
pub const ResponseCode = enum(u4) {
    no_error = 0,
    format_error = 1,
    server_failure = 2,
    name_error = 3,
    not_implemented = 4,
    refused = 5,
    _,
};

/// Errors returned by RFC 1035 wire encoding and decoding.
pub const WireError = error{
    BufferTooSmall,
    InvalidName,
    LabelTooLong,
    UnexpectedEof,
    InvalidPointer,
    PointerLoop,
    FormatError,
    UnsupportedType,
};

/// Errors returned by `DnsResolver` operations.
pub const ResolverError = error{
    OutOfMemory,
    InvalidCapacity,
    InvalidTimeout,
    InvalidServerAddress,
    BootstrapDnsNotConfigured,
    UserDnsNotConfigured,
    TableFull,
    SocketInitFailed,
    PollerRegistrationFailed,
    SendFailed,
    RecvFailed,
    InvalidName,
    UnsupportedType,
};

/// Strict DNS traffic isolation class: `bootstrap` resolves outbound servers directly; `user` resolves target domains per policy.
pub const DnsClass = enum {
    bootstrap,
    user,
};

/// Decoded A or AAAA record address.
pub const DecodedAddr = union(enum) {
    ipv4: [4]u8,
    ipv6: [16]u8,
};

/// Result of decoding an RFC 1035 DNS name.
pub const DecodedName = struct {
    len: usize,
    next_offset: usize,
};

/// Summary of a decoded DNS response message.
pub const DecodedResponse = struct {
    id: u16,
    rcode: ResponseCode,
    truncated: bool,
    addr_count: usize,
};

/// Configuration for `DnsResolver`.
pub const Config = struct {
    bootstrap_server: ?sys.SockAddr = null,
    user_server: ?sys.SockAddr = null,
    max_queries: u32 = DEFAULT_MAX_QUERIES,
    query_timeout_ms: i64 = DEFAULT_TIMEOUT_MS,
};

/// State of an in-flight DNS query stored in the bounded table.
pub const PendingQuery = struct {
    tx_id: u16,
    class: DnsClass,
    qtype: RecordType,
    domain: address.DomainName,
    created_ms: i64,
    deadline_ms: i64,
    user_data: u64 = 0,
};

/// Opaque generation-checked handle to an in-flight query.
pub const QueryHandle = session_table_mod.SessionTable(PendingQuery).Handle;

/// Outcome status of a completed or expired DNS query.
pub const QueryStatus = enum {
    resolved,
    nxdomain,
    server_error,
    timed_out,
};

/// Completed or timed-out DNS query result delivered to the caller.
pub const DnsResult = struct {
    handle: QueryHandle,
    class: DnsClass,
    qtype: RecordType,
    status: QueryStatus,
    addrs: [MAX_RESULT_ADDRS]DecodedAddr = undefined,
    addr_count: usize = 0,
    user_data: u64 = 0,
};

/// Encodes a domain name into RFC 1035 length-prefixed label wire format.
pub fn encodeName(domain: []const u8, out: []u8) WireError!usize {
    if (domain.len == 0) return WireError.InvalidName;
    const trimmed = if (domain.len > 1 and domain[domain.len - 1] == '.')
        domain[0 .. domain.len - 1]
    else
        domain;
    if (trimmed.len == 0) return WireError.InvalidName;

    var out_idx: usize = 0;
    var label_start: usize = 0;

    for (trimmed, 0..) |ch, i| {
        if (ch == '.') {
            const label_len = i - label_start;
            if (label_len == 0) return WireError.InvalidName;
            if (label_len > MAX_LABEL_LEN) return WireError.LabelTooLong;
            if (out_idx + 1 + label_len >= MAX_NAME_LEN) return WireError.InvalidName;
            if (out_idx + 1 + label_len > out.len) return WireError.BufferTooSmall;
            out[out_idx] = @intCast(label_len);
            @memcpy(out[out_idx + 1 .. out_idx + 1 + label_len], trimmed[label_start..i]);
            out_idx += 1 + label_len;
            label_start = i + 1;
        }
    }

    const last_len = trimmed.len - label_start;
    if (last_len == 0) return WireError.InvalidName;
    if (last_len > MAX_LABEL_LEN) return WireError.LabelTooLong;
    if (out_idx + 1 + last_len + 1 > MAX_NAME_LEN) return WireError.InvalidName;
    if (out_idx + 1 + last_len + 1 > out.len) return WireError.BufferTooSmall;

    out[out_idx] = @intCast(last_len);
    @memcpy(out[out_idx + 1 .. out_idx + 1 + last_len], trimmed[label_start..]);
    out_idx += 1 + last_len;
    out[out_idx] = 0;
    return out_idx + 1;
}

/// Encodes a standard RFC 1035 DNS query for an A or AAAA record.
pub fn encodeQuery(buf: []u8, id: u16, domain: []const u8, qtype: RecordType) WireError!usize {
    if (qtype != .a and qtype != .aaaa) return WireError.UnsupportedType;
    if (buf.len < 12) return WireError.BufferTooSmall;

    std.mem.writeInt(u16, buf[0..2], id, .big);
    std.mem.writeInt(u16, buf[2..4], 0x0100, .big);
    std.mem.writeInt(u16, buf[4..6], 1, .big);
    std.mem.writeInt(u16, buf[6..8], 0, .big);
    std.mem.writeInt(u16, buf[8..10], 0, .big);
    std.mem.writeInt(u16, buf[10..12], 0, .big);

    const name_len = try encodeName(domain, buf[12..]);
    const tail = 12 + name_len;
    if (buf.len < tail + 4) return WireError.BufferTooSmall;

    std.mem.writeInt(u16, buf[tail..][0..2], @backingInt(qtype), .big);
    std.mem.writeInt(u16, buf[tail + 2 ..][0..2], @backingInt(RecordClass.in), .big);
    return tail + 4;
}

/// Decodes an RFC 1035 wire name starting at `start_offset`, following compression pointers safely.
pub fn decodeName(packet: []const u8, start_offset: usize, out_name: ?[]u8) WireError!DecodedName {
    var pos = start_offset;
    var next_offset: usize = 0;
    var jumped = false;
    var jumps: usize = 0;
    var out_len: usize = 0;

    while (true) {
        if (pos >= packet.len) return WireError.UnexpectedEof;
        const len_byte = packet[pos];
        const tag = len_byte & 0xC0;

        if (tag == 0xC0) {
            if (pos + 1 >= packet.len) return WireError.UnexpectedEof;
            const ptr: usize = (@as(usize, len_byte & 0x3F) << 8) | packet[pos + 1];
            // Compression pointer loop guard: reject out-of-bounds/header targets and cap total pointer jumps.
            if (ptr < 12 or ptr >= packet.len) return WireError.InvalidPointer;
            jumps += 1;
            if (jumps > MAX_POINTER_JUMPS) return WireError.PointerLoop;

            if (!jumped) {
                next_offset = pos + 2;
                jumped = true;
            }
            pos = ptr;
            continue;
        }

        if (tag != 0x00) return WireError.InvalidName;

        const label_len: usize = len_byte;
        if (label_len == 0) {
            if (!jumped) next_offset = pos + 1;
            break;
        }

        if (pos + 1 + label_len > packet.len) return WireError.UnexpectedEof;
        const need_dot: usize = if (out_len > 0) 1 else 0;
        if (out_len + need_dot + label_len > MAX_NAME_LEN) return WireError.InvalidName;

        if (out_name) |dst| {
            if (out_len + need_dot + label_len > dst.len) return WireError.BufferTooSmall;
            if (need_dot == 1) {
                dst[out_len] = '.';
                out_len += 1;
            }
            @memcpy(dst[out_len .. out_len + label_len], packet[pos + 1 .. pos + 1 + label_len]);
        } else {
            out_len += need_dot;
        }
        out_len += label_len;
        pos += 1 + label_len;
    }

    return .{ .len = out_len, .next_offset = next_offset };
}

/// Decodes an RFC 1035 DNS response and extracts A and AAAA answer addresses.
pub fn decodeResponse(packet: []const u8, out_addrs: []DecodedAddr) WireError!DecodedResponse {
    if (packet.len < 12) return WireError.UnexpectedEof;

    const id = std.mem.readInt(u16, packet[0..2], .big);
    const flags = std.mem.readInt(u16, packet[2..4], .big);
    if ((flags & 0x8000) == 0) return WireError.FormatError;

    const rcode: ResponseCode = @fromBackingInt(@intCast(@as(u4, @truncate(flags & 0x000F))));
    const truncated = (flags & 0x0200) != 0;
    const qdcount = std.mem.readInt(u16, packet[4..6], .big);
    const ancount = std.mem.readInt(u16, packet[6..8], .big);

    var offset: usize = 12;
    for (0..qdcount) |_| {
        const qname = try decodeName(packet, offset, null);
        offset = qname.next_offset;
        if (offset + 4 > packet.len) return WireError.UnexpectedEof;
        offset += 4;
    }

    var addr_count: usize = 0;
    for (0..ancount) |_| {
        const aname = try decodeName(packet, offset, null);
        offset = aname.next_offset;
        if (offset + 10 > packet.len) return WireError.UnexpectedEof;

        const rtype: RecordType = @fromBackingInt(@intCast(std.mem.readInt(u16, packet[offset..][0..2], .big)));
        const rclass: RecordClass = @fromBackingInt(@intCast(std.mem.readInt(u16, packet[offset + 2 ..][0..2], .big)));
        const rdlength = std.mem.readInt(u16, packet[offset + 8 ..][0..2], .big);
        offset += 10;

        if (offset + rdlength > packet.len) return WireError.UnexpectedEof;

        if (rclass == .in) {
            if (rtype == .a and rdlength == 4) {
                if (addr_count < out_addrs.len) {
                    out_addrs[addr_count] = .{ .ipv4 = packet[offset..][0..4].* };
                    addr_count += 1;
                }
            } else if (rtype == .aaaa and rdlength == 16) {
                if (addr_count < out_addrs.len) {
                    out_addrs[addr_count] = .{ .ipv6 = packet[offset..][0..16].* };
                    addr_count += 1;
                }
            }
        }
        offset += rdlength;
    }

    return .{
        .id = id,
        .rcode = rcode,
        .truncated = truncated,
        .addr_count = addr_count,
    };
}

/// Converts an IP `Endpoint` into a `sys.SockAddr`.
pub fn sockAddrFromEndpoint(ep: address.Endpoint) ResolverError!sys.SockAddr {
    return switch (ep.addr) {
        .ipv4 => |ip| sys.SockAddr.fromIp4(ip, ep.port),
        .ipv6 => |ip| sys.SockAddr.fromIp6(ip, ep.port, 0),
        .domain => ResolverError.InvalidServerAddress,
    };
}

/// Returns true when `token` belongs to a `DnsResolver` socket.
pub fn isDnsToken(token: EventToken) bool {
    return token.kind == .udp_assoc and token.role == .none and token.gen == 0 and (token.slot == 0 or token.slot == 1);
}

/// Maps a `DnsResolver` poller token back to its `DnsClass`.
pub fn classFromToken(token: EventToken) ?DnsClass {
    if (!isDnsToken(token)) return null;
    return if (token.slot == 0) .bootstrap else .user;
}

/// Nonblocking UDP 53 DNS resolver with bounded query table and strict bootstrap/user separation.
pub const DnsResolver = struct {
    const PendingTable = session_table_mod.SessionTable(PendingQuery);

    bootstrap_server: ?sys.SockAddr,
    user_server: ?sys.SockAddr,
    bootstrap_fd: sys.Fd,
    user_fd: sys.Fd,
    query_timeout_ms: i64,
    pending: PendingTable,
    deadlines: deadline_mod.DeadlineTracker,
    tx_seq: u16,

    /// Initializes the resolver, preallocating the bounded query table and opening nonblocking UDP sockets.
    pub fn init(allocator: std.mem.Allocator, poller: *Poller, cfg: Config) ResolverError!DnsResolver {
        if (cfg.max_queries == 0) return ResolverError.InvalidCapacity;
        if (cfg.query_timeout_ms <= 0) return ResolverError.InvalidTimeout;

        var pending = PendingTable.init(allocator, cfg.max_queries) catch |err| switch (err) {
            error.OutOfMemory => return ResolverError.OutOfMemory,
            else => return ResolverError.InvalidCapacity,
        };
        errdefer pending.deinit(allocator);

        var deadlines = deadline_mod.DeadlineTracker.init(allocator, cfg.max_queries) catch |err| switch (err) {
            error.OutOfMemory => return ResolverError.OutOfMemory,
            else => return ResolverError.InvalidCapacity,
        };
        errdefer deadlines.deinit(allocator);

        const bootstrap_fd = if (cfg.bootstrap_server) |sa|
            try openAndRegisterSocket(poller, sa, BOOTSTRAP_TOKEN)
        else
            sys.invalid_fd;
        errdefer if (bootstrap_fd != sys.invalid_fd) {
            poller.unregister(bootstrap_fd, .{ .read = true });
            sys.closeSocket(bootstrap_fd);
        };

        const user_fd = if (cfg.user_server) |sa|
            try openAndRegisterSocket(poller, sa, USER_TOKEN)
        else
            sys.invalid_fd;
        errdefer if (user_fd != sys.invalid_fd) {
            poller.unregister(user_fd, .{ .read = true });
            sys.closeSocket(user_fd);
        };

        const seed: u16 = @truncate(@as(u64, @bitCast(sys.monotonicMs())) ^ 0xA55A);
        return .{
            .bootstrap_server = cfg.bootstrap_server,
            .user_server = cfg.user_server,
            .bootstrap_fd = bootstrap_fd,
            .user_fd = user_fd,
            .query_timeout_ms = cfg.query_timeout_ms,
            .pending = pending,
            .deadlines = deadlines,
            .tx_seq = seed,
        };
    }

    /// Unregisters sockets from `poller`, closes descriptors, and frees preallocated tables.
    pub fn deinit(self: *DnsResolver, poller: *Poller, allocator: std.mem.Allocator) void {
        if (self.user_fd != sys.invalid_fd) {
            poller.unregister(self.user_fd, .{ .read = true });
            sys.closeSocket(self.user_fd);
            self.user_fd = sys.invalid_fd;
        }
        if (self.bootstrap_fd != sys.invalid_fd) {
            poller.unregister(self.bootstrap_fd, .{ .read = true });
            sys.closeSocket(self.bootstrap_fd);
            self.bootstrap_fd = sys.invalid_fd;
        }

        while (self.pending.activeCount() > 0) {
            const slot_idx = self.pending.activeSlice()[0];
            const slot = self.pending.getSlotUnchecked(slot_idx);
            self.deadlines.cancel(slot_idx);
            self.pending.release(slot_idx, slot.gen) catch unreachable;
        }

        self.deadlines.deinit(allocator);
        self.pending.deinit(allocator);
        self.* = undefined;
    }

    /// Submits a nonblocking DNS query using the bootstrap server (for outbound server domains only).
    pub fn resolveBootstrap(self: *DnsResolver, domain: []const u8, qtype: RecordType, now_ms: i64, user_data: u64) ResolverError!QueryHandle {
        return self.submit(.bootstrap, domain, qtype, now_ms, user_data);
    }

    /// Submits a nonblocking DNS query using the user server (never falls back to bootstrap/direct).
    pub fn resolveUser(self: *DnsResolver, domain: []const u8, qtype: RecordType, now_ms: i64, user_data: u64) ResolverError!QueryHandle {
        return self.submit(.user, domain, qtype, now_ms, user_data);
    }

    /// Submits a nonblocking A or AAAA query under the specified `DnsClass`.
    pub fn submit(
        self: *DnsResolver,
        class: DnsClass,
        domain: []const u8,
        qtype: RecordType,
        now_ms: i64,
        user_data: u64,
    ) ResolverError!QueryHandle {
        const target = self.channel(class) orelse return switch (class) {
            .bootstrap => ResolverError.BootstrapDnsNotConfigured,
            .user => ResolverError.UserDnsNotConfigured,
        };
        if (qtype != .a and qtype != .aaaa) return ResolverError.UnsupportedType;

        const dn = address.DomainName.init(domain) catch return ResolverError.InvalidName;
        const tx_id = self.allocateTxId(class);

        var pkt: [MAX_DNS_PACKET_LEN]u8 = undefined;
        const pkt_len = encodeQuery(&pkt, tx_id, dn.slice(), qtype) catch |err| switch (err) {
            WireError.UnsupportedType => return ResolverError.UnsupportedType,
            else => return ResolverError.InvalidName,
        };

        const deadline_ms = now_ms + self.query_timeout_ms;
        const handle = self.pending.allocate(.{
            .tx_id = tx_id,
            .class = class,
            .qtype = qtype,
            .domain = dn,
            .created_ms = now_ms,
            .deadline_ms = deadline_ms,
            .user_data = user_data,
        }) catch return ResolverError.TableFull;
        errdefer self.pending.release(handle.slot, handle.gen) catch {};

        const wr = sys.sendTo(target.fd, pkt[0..pkt_len], target.server.asSockAddr(), target.server.len) catch {
            return ResolverError.SendFailed;
        };
        switch (wr) {
            .Ok => |n| {
                if (n != pkt_len) return ResolverError.SendFailed;
            },
            .WouldBlock, .BrokenPipe, .Reset => return ResolverError.SendFailed,
        }

        self.deadlines.arm(handle.slot, deadline_ms);
        return handle;
    }

    /// Cancels an in-flight query by handle. Returns true if it was active.
    pub fn cancel(self: *DnsResolver, handle: QueryHandle) bool {
        if (self.pending.get(handle.slot, handle.gen) == null) return false;
        self.deadlines.cancel(handle.slot);
        self.pending.release(handle.slot, handle.gen) catch return false;
        return true;
    }

    /// Handles a poller ready event for a DNS socket, writing completed results into `out`.
    pub fn handleEvent(self: *DnsResolver, ev: ReadyEvent, out: []DnsResult) ResolverError!usize {
        const class = classFromToken(ev.token) orelse return 0;
        if (!ev.readable) return 0;
        return self.drainResponses(class, out);
    }

    /// Drains readable UDP responses for `class`, matching transaction IDs and source addresses.
    pub fn drainResponses(self: *DnsResolver, class: DnsClass, out: []DnsResult) ResolverError!usize {
        const target = self.channel(class) orelse return 0;
        var count: usize = 0;
        var buf: [RECV_BUF_LEN]u8 = undefined;

        while (count < out.len) {
            const rr = sys.recvFrom(target.fd, &buf) catch return ResolverError.RecvFailed;
            switch (rr) {
                .WouldBlock => break,
                .Truncated => continue,
                .Ok => |pkt| {
                    if (!sockAddrEql(pkt.addr, target.server)) continue;
                    var decoded_addrs: [MAX_RESULT_ADDRS]DecodedAddr = undefined;
                    const resp = decodeResponse(buf[0..pkt.len], &decoded_addrs) catch continue;

                    const matched = self.takeMatchingQuery(class, resp.id) orelse continue;
                    const status: QueryStatus = switch (resp.rcode) {
                        .no_error => .resolved,
                        .name_error => .nxdomain,
                        else => .server_error,
                    };
                    var result = DnsResult{
                        .handle = matched.handle,
                        .class = matched.query.class,
                        .qtype = matched.query.qtype,
                        .status = status,
                        .addr_count = if (status == .resolved) resp.addr_count else 0,
                        .user_data = matched.query.user_data,
                    };
                    if (result.addr_count > 0) {
                        @memcpy(result.addrs[0..result.addr_count], decoded_addrs[0..result.addr_count]);
                    }
                    out[count] = result;
                    count += 1;
                },
            }
        }
        return count;
    }

    /// Returns the earliest pending query deadline in milliseconds, or `null` if none are active.
    pub fn nextDeadlineMs(self: *const DnsResolver) ?i64 {
        return self.deadlines.nextDeadlineMs();
    }

    /// Expires queries whose deadline is at or before `now_ms`, writing `.timed_out` results into `out`.
    pub fn expireTimeouts(self: *DnsResolver, now_ms: i64, out: []DnsResult) usize {
        var count: usize = 0;
        while (count < out.len) {
            const min_entry = self.deadlines.peekMin() orelse break;
            if (min_entry.deadline_ms > now_ms) break;

            const slot_idx = min_entry.id;
            self.deadlines.cancel(slot_idx);
            const slot = self.pending.getSlotUnchecked(slot_idx);
            const q = slot.value;
            const handle = QueryHandle{ .slot = slot_idx, .gen = slot.gen };
            self.pending.release(slot_idx, slot.gen) catch unreachable;

            out[count] = .{
                .handle = handle,
                .class = q.class,
                .qtype = q.qtype,
                .status = .timed_out,
                .addr_count = 0,
                .user_data = q.user_data,
            };
            count += 1;
        }
        return count;
    }

    /// Returns the number of currently in-flight queries.
    pub fn activeCount(self: *const DnsResolver) u32 {
        return self.pending.activeCount();
    }

    const Channel = struct {
        fd: sys.Fd,
        server: sys.SockAddr,
    };

    fn channel(self: *const DnsResolver, class: DnsClass) ?Channel {
        return switch (class) {
            .bootstrap => if (self.bootstrap_server) |sa| .{ .fd = self.bootstrap_fd, .server = sa } else null,
            .user => if (self.user_server) |sa| .{ .fd = self.user_fd, .server = sa } else null,
        };
    }

    fn openAndRegisterSocket(poller: *Poller, server: sys.SockAddr, token: EventToken) ResolverError!sys.Fd {
        const family = addressFamily(server) orelse return ResolverError.InvalidServerAddress;
        const fd = sys.createNonBlockingUdpSocket(family) catch return ResolverError.SocketInitFailed;
        errdefer sys.closeSocket(fd);

        poller.register(fd, .{ .read = true }, token) catch return ResolverError.PollerRegistrationFailed;
        return fd;
    }

    fn allocateTxId(self: *DnsResolver, class: DnsClass) u16 {
        var attempts: usize = 0;
        while (attempts <= self.pending.capacity()) : (attempts += 1) {
            self.tx_seq +%= 0x9E37;
            if (self.tx_seq == 0) self.tx_seq = 1;
            const candidate = self.tx_seq;
            var in_use = false;
            for (self.pending.activeSlice()) |slot_idx| {
                const q = self.pending.slots[slot_idx].value;
                if (q.class == class and q.tx_id == candidate) {
                    in_use = true;
                    break;
                }
            }
            if (!in_use) return candidate;
        }
        self.tx_seq +%= 1;
        return self.tx_seq;
    }

    const MatchedQuery = struct {
        handle: QueryHandle,
        query: PendingQuery,
    };

    fn takeMatchingQuery(self: *DnsResolver, class: DnsClass, tx_id: u16) ?MatchedQuery {
        for (self.pending.activeSlice()) |slot_idx| {
            const slot = self.pending.getSlotUnchecked(slot_idx);
            if (slot.value.class == class and slot.value.tx_id == tx_id) {
                const q = slot.value;
                const handle = QueryHandle{ .slot = slot_idx, .gen = slot.gen };
                self.deadlines.cancel(slot_idx);
                self.pending.release(slot_idx, slot.gen) catch unreachable;
                return .{ .handle = handle, .query = q };
            }
        }
        return null;
    }
};

fn addressFamily(sa: sys.SockAddr) ?sys.AddressFamily {
    if (sa.getIp4() != null) return .ipv4;
    if (sa.getIp6() != null) return .ipv6;
    return null;
}

fn sockAddrEql(a: sys.SockAddr, b: sys.SockAddr) bool {
    const port_a = a.getPort() orelse return false;
    const port_b = b.getPort() orelse return false;
    if (port_a != port_b) return false;

    if (a.getIp4()) |ip4_a| {
        const ip4_b = b.getIp4() orelse return false;
        return std.mem.eql(u8, &ip4_a, &ip4_b);
    }
    if (a.getIp6()) |ip6_a| {
        const ip6_b = b.getIp6() orelse return false;
        return std.mem.eql(u8, &ip6_a, &ip6_b);
    }
    return false;
}

test "RFC 1035 encodeQuery and decodeResponse for A and AAAA" {
    var qbuf: [MAX_DNS_PACKET_LEN]u8 = undefined;
    const qlen_a = try encodeQuery(&qbuf, 0x1234, "example.com", .a);
    try std.testing.expectEqual(@as(usize, 29), qlen_a);
    try std.testing.expectEqual(@as(u16, 0x1234), std.mem.readInt(u16, qbuf[0..2], .big));
    try std.testing.expectEqual(@as(u16, 1), std.mem.readInt(u16, qbuf[qlen_a - 4 ..][0..2], .big));

    const qlen_aaaa = try encodeQuery(&qbuf, 0xABCD, "ipv6.example.org.", .aaaa);
    try std.testing.expectEqual(@as(u16, 28), std.mem.readInt(u16, qbuf[qlen_aaaa - 4 ..][0..2], .big));
    try std.testing.expectError(WireError.UnsupportedType, encodeQuery(&qbuf, 1, "a.com", .cname));

    // Response with compressed pointer (0xC0 0x0C) in Answer pointing to Question name at offset 12.
    const resp_bytes = [_]u8{
        0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        // Question: example.com A IN
        0x07, 'e',  'x',  'a',  'm',  'p',  'l',  'e',  0x03, 'c',  'o',  'm',
        0x00, 0x00, 0x01, 0x00, 0x01,
        // Answer 1: ptr 0xC00C, A, IN, TTL=60, len=4, 93.184.216.34
        0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x3C, 0x00, 0x04, 93,   184,  216,  34,
        // Answer 2: ptr 0xC00C, AAAA, IN, TTL=60, len=16, 2606:2800:220:1:248:1893:25c8:1946
          0xC0, 0x0C, 0x00,
        0x1C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x10, 0x26, 0x06, 0x28,
        0x00, 0x02, 0x20, 0x00, 0x01, 0x02, 0x48, 0x18, 0x93, 0x25, 0xC8, 0x19,
        0x46,
    };

    var addrs: [4]DecodedAddr = undefined;
    const dec = try decodeResponse(&resp_bytes, &addrs);
    try std.testing.expectEqual(@as(u16, 0x1234), dec.id);
    try std.testing.expectEqual(ResponseCode.no_error, dec.rcode);
    try std.testing.expect(!dec.truncated);
    try std.testing.expectEqual(@as(usize, 2), dec.addr_count);
    try std.testing.expectEqual([4]u8{ 93, 184, 216, 34 }, addrs[0].ipv4);
    try std.testing.expectEqual([16]u8{
        0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01,
        0x02, 0x48, 0x18, 0x93, 0x25, 0xC8, 0x19, 0x46,
    }, addrs[1].ipv6);
}

test "RFC 1035 decodeName rejects cyclic and out-of-bounds compression pointers" {
    // Self-referential pointer at offset 12 -> 0xC0 0x0C
    const self_loop = [_]u8{
        0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01,
    };
    try std.testing.expectError(WireError.PointerLoop, decodeName(&self_loop, 12, null));

    // Mutual 2-node pointer cycle: offset 12 -> 14, offset 14 -> 12
    const two_cycle = [_]u8{
        0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x0E, 0xC0, 0x0C,
    };
    try std.testing.expectError(WireError.PointerLoop, decodeName(&two_cycle, 12, null));

    // Pointer into header (< 12)
    const header_ptr = [_]u8{
        0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x04,
    };
    try std.testing.expectError(WireError.InvalidPointer, decodeName(&header_ptr, 12, null));

    // Pointer beyond packet length
    const oob_ptr = [_]u8{
        0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x50,
    };
    try std.testing.expectError(WireError.InvalidPointer, decodeName(&oob_ptr, 12, null));
}

test "DnsResolver init allocation failure safety" {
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

test "DnsResolver strict bootstrap vs user separation" {
    const allocator = std.testing.allocator;
    var poller = try Poller.init();
    defer poller.deinit();

    var resolver = try DnsResolver.init(allocator, &poller, .{
        .bootstrap_server = sys.SockAddr.fromIp4(.{ 127, 0, 0, 1 }, 53),
        .user_server = null,
        .max_queries = 4,
    });
    defer resolver.deinit(&poller, allocator);

    try std.testing.expectError(
        ResolverError.UserDnsNotConfigured,
        resolver.resolveUser("target.example", .a, 1000, 1),
    );
}
