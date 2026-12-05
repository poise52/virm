const std = @import("std");
const net = std.Io.net;

pub const MAX_DOMAIN_LEN: usize = 255;
pub const MAX_UNIX_PATH_LEN: usize = 103;

pub const AddressError = error{
    InvalidAddress,
    InvalidPort,
    InvalidLength,
    BufferTooSmall,
    UnexpectedEof,
    UnsupportedAddressType,
};

pub const Socks5Atyp = enum(u8) {
    ipv4 = 0x01,
    domain = 0x03,
    ipv6 = 0x04,
    _,
};

pub const VlessAtyp = enum(u8) {
    ipv4 = 0x01,
    domain = 0x02,
    ipv6 = 0x03,
    _,
};

pub const DomainName = struct {
    buf: [MAX_DOMAIN_LEN]u8 = undefined,
    len: u8 = 0,

    pub fn init(name: []const u8) AddressError!DomainName {
        if (name.len == 0 or name.len > MAX_DOMAIN_LEN) return AddressError.InvalidLength;
        var dn: DomainName = .{ .len = @intCast(name.len) };
        @memcpy(dn.buf[0..name.len], name);
        return dn;
    }

    pub fn slice(self: *const DomainName) []const u8 {
        return self.buf[0..self.len];
    }

    pub fn eql(self: *const DomainName, other: []const u8) bool {
        return std.mem.eql(u8, self.slice(), other);
    }
};

pub const UnixPath = struct {
    buf: [MAX_UNIX_PATH_LEN + 1]u8 = @splat(0),
    len: u8 = 0,

    pub fn init(path: []const u8) AddressError!UnixPath {
        if (path.len == 0 or path.len > MAX_UNIX_PATH_LEN) return AddressError.InvalidLength;
        var up: UnixPath = .{ .len = @intCast(path.len) };
        @memcpy(up.buf[0..path.len], path);
        return up;
    }

    /// Parses a UDS literal (`unix:/path/to.sock` or `/path/to.sock`).
    pub fn parse(text: []const u8) AddressError!UnixPath {
        const raw = if (std.mem.startsWith(u8, text, "unix:"))
            text["unix:".len..]
        else
            text;
        if (raw.len == 0 or raw[0] != '/') return AddressError.InvalidAddress;
        return init(raw);
    }

    pub fn slice(self: *const UnixPath) []const u8 {
        return self.buf[0..self.len];
    }
};

pub const Address = union(enum) {
    ipv4: [4]u8,
    ipv6: [16]u8,
    domain: DomainName,

    /// Parses an IPv4 or IPv6 literal without heap allocation.
    pub fn parseIp(text: []const u8) AddressError!Address {
        if (net.Ip4Address.parse(text, 0)) |ip4| {
            return .{ .ipv4 = ip4.bytes };
        } else |_| {}

        if (net.Ip6Address.parse(text, 0)) |ip6| {
            return .{ .ipv6 = ip6.bytes };
        } else |_| {}

        return AddressError.InvalidAddress;
    }

    /// Parses an IPv4 literal, IPv6 literal, or domain name without heap allocation.
    pub fn parse(text: []const u8) AddressError!Address {
        if (parseIp(text)) |ip| {
            return ip;
        } else |_| {}

        const dn = DomainName.init(text) catch return AddressError.InvalidAddress;
        return .{ .domain = dn };
    }

    pub fn eql(self: Address, other: Address) bool {
        return switch (self) {
            .ipv4 => |a| switch (other) {
                .ipv4 => |b| std.mem.eql(u8, &a, &b),
                else => false,
            },
            .ipv6 => |a| switch (other) {
                .ipv6 => |b| std.mem.eql(u8, &a, &b),
                else => false,
            },
            .domain => |a| switch (other) {
                .domain => |b| a.eql(b.slice()),
                else => false,
            },
        };
    }

    pub fn format(self: Address, writer: *std.Io.Writer) !void {
        switch (self) {
            .ipv4 => |ip| try writer.print("{d}.{d}.{d}.{d}", .{ ip[0], ip[1], ip[2], ip[3] }),
            .domain => |d| try writer.print("{s}", .{d.slice()}),
            .ipv6 => |ip| {
                const u: net.Ip6Address.Unresolved = .{ .bytes = ip, .interface_name = null };
                try writer.print("{f}", .{u});
            },
        }
    }
};

pub const DecodeResult = struct {
    endpoint: Endpoint,
    consumed: usize,
};

pub const Endpoint = struct {
    addr: Address,
    port: u16,

    /// Parses `host:port` for IPv4, `[ipv6]:port`, or `domain:port` without heap allocation.
    pub fn parse(text: []const u8) AddressError!Endpoint {
        if (text.len == 0) return AddressError.InvalidAddress;

        if (text[0] == '[') {
            const close_idx = std.mem.findScalar(u8, text, ']') orelse return AddressError.InvalidAddress;
            if (close_idx + 1 >= text.len or text[close_idx + 1] != ':') return AddressError.InvalidPort;
            const parsed = net.IpAddress.parseLiteral(text) catch |err| switch (err) {
                error.InvalidPort => return AddressError.InvalidPort,
                error.InvalidAddress => return AddressError.InvalidAddress,
            };
            return .{
                .addr = .{ .ipv6 = parsed.ip6.bytes },
                .port = parsed.ip6.port,
            };
        }

        const colon_idx = std.mem.lastIndexOfScalar(u8, text, ':') orelse return AddressError.InvalidPort;
        if (colon_idx == 0 or colon_idx + 1 >= text.len) return AddressError.InvalidPort;

        const host_part = text[0..colon_idx];
        const port_part = text[colon_idx + 1 ..];
        const port = std.fmt.parseInt(u16, port_part, 10) catch return AddressError.InvalidPort;

        if (net.Ip4Address.parse(host_part, port)) |ip4| {
            return .{
                .addr = .{ .ipv4 = ip4.bytes },
                .port = ip4.port,
            };
        } else |_| {}

        const dn = DomainName.init(host_part) catch return AddressError.InvalidAddress;
        return .{
            .addr = .{ .domain = dn },
            .port = port,
        };
    }

    pub fn socks5WireLen(self: Endpoint) usize {
        return switch (self.addr) {
            .ipv4 => 1 + 4 + 2,
            .ipv6 => 1 + 16 + 2,
            .domain => |d| 1 + 1 + @as(usize, d.len) + 2,
        };
    }

    pub fn vlessWireLen(self: Endpoint) usize {
        return switch (self.addr) {
            .ipv4 => 2 + 1 + 4,
            .ipv6 => 2 + 1 + 16,
            .domain => |d| 2 + 1 + 1 + @as(usize, d.len),
        };
    }

    /// Encodes `[ATYP][ADDR][PORT]` (SOCKS5 wire format).
    pub fn encodeSocks5(self: Endpoint, buf: []u8) AddressError!usize {
        const needed = self.socks5WireLen();
        if (buf.len < needed) return AddressError.BufferTooSmall;

        var idx: usize = 0;
        switch (self.addr) {
            .ipv4 => |ip| {
                buf[idx] = @backingInt(Socks5Atyp.ipv4);
                idx += 1;
                @memcpy(buf[idx .. idx + 4], &ip);
                idx += 4;
            },
            .domain => |d| {
                buf[idx] = @backingInt(Socks5Atyp.domain);
                idx += 1;
                buf[idx] = d.len;
                idx += 1;
                @memcpy(buf[idx .. idx + d.len], d.slice());
                idx += d.len;
            },
            .ipv6 => |ip| {
                buf[idx] = @backingInt(Socks5Atyp.ipv6);
                idx += 1;
                @memcpy(buf[idx .. idx + 16], &ip);
                idx += 16;
            },
        }
        std.mem.writeInt(u16, buf[idx..][0..2], self.port, .big);
        return idx + 2;
    }

    /// Decodes `[ATYP][ADDR][PORT]` (SOCKS5 wire format).
    pub fn decodeSocks5(buf: []const u8) AddressError!DecodeResult {
        if (buf.len < 1) return AddressError.UnexpectedEof;
        const atyp: Socks5Atyp = @fromBackingInt(@intCast(buf[0]));
        var idx: usize = 1;

        const addr: Address = switch (atyp) {
            .ipv4 => blk: {
                if (buf.len < idx + 4 + 2) return AddressError.UnexpectedEof;
                var ip: [4]u8 = undefined;
                @memcpy(&ip, buf[idx .. idx + 4]);
                idx += 4;
                break :blk .{ .ipv4 = ip };
            },
            .domain => blk: {
                if (buf.len < idx + 1) return AddressError.UnexpectedEof;
                const dlen = buf[idx];
                idx += 1;
                if (dlen == 0) return AddressError.InvalidLength;
                if (buf.len < idx + dlen + 2) return AddressError.UnexpectedEof;
                const dn = try DomainName.init(buf[idx .. idx + dlen]);
                idx += dlen;
                break :blk .{ .domain = dn };
            },
            .ipv6 => blk: {
                if (buf.len < idx + 16 + 2) return AddressError.UnexpectedEof;
                var ip: [16]u8 = undefined;
                @memcpy(&ip, buf[idx .. idx + 16]);
                idx += 16;
                break :blk .{ .ipv6 = ip };
            },
            _ => return AddressError.UnsupportedAddressType,
        };

        const port = std.mem.readInt(u16, buf[idx..][0..2], .big);
        return .{
            .endpoint = .{ .addr = addr, .port = port },
            .consumed = idx + 2,
        };
    }

    /// Encodes `[PORT][ATYP][ADDR]` (VLESS wire format).
    pub fn encodeVless(self: Endpoint, buf: []u8) AddressError!usize {
        const needed = self.vlessWireLen();
        if (buf.len < needed) return AddressError.BufferTooSmall;

        std.mem.writeInt(u16, buf[0..2], self.port, .big);
        var idx: usize = 2;
        switch (self.addr) {
            .ipv4 => |ip| {
                buf[idx] = @backingInt(VlessAtyp.ipv4);
                idx += 1;
                @memcpy(buf[idx .. idx + 4], &ip);
                idx += 4;
            },
            .domain => |d| {
                buf[idx] = @backingInt(VlessAtyp.domain);
                idx += 1;
                buf[idx] = d.len;
                idx += 1;
                @memcpy(buf[idx .. idx + d.len], d.slice());
                idx += d.len;
            },
            .ipv6 => |ip| {
                buf[idx] = @backingInt(VlessAtyp.ipv6);
                idx += 1;
                @memcpy(buf[idx .. idx + 16], &ip);
                idx += 16;
            },
        }
        return idx;
    }

    /// Decodes `[PORT][ATYP][ADDR]` (VLESS wire format).
    pub fn decodeVless(buf: []const u8) AddressError!DecodeResult {
        if (buf.len < 3) return AddressError.UnexpectedEof;
        const port = std.mem.readInt(u16, buf[0..2], .big);
        const atyp: VlessAtyp = @fromBackingInt(@intCast(buf[2]));
        var idx: usize = 3;

        const addr: Address = switch (atyp) {
            .ipv4 => blk: {
                if (buf.len < idx + 4) return AddressError.UnexpectedEof;
                var ip: [4]u8 = undefined;
                @memcpy(&ip, buf[idx .. idx + 4]);
                idx += 4;
                break :blk .{ .ipv4 = ip };
            },
            .domain => blk: {
                if (buf.len < idx + 1) return AddressError.UnexpectedEof;
                const dlen = buf[idx];
                idx += 1;
                if (dlen == 0) return AddressError.InvalidLength;
                if (buf.len < idx + dlen) return AddressError.UnexpectedEof;
                const dn = try DomainName.init(buf[idx .. idx + dlen]);
                idx += dlen;
                break :blk .{ .domain = dn };
            },
            .ipv6 => blk: {
                if (buf.len < idx + 16) return AddressError.UnexpectedEof;
                var ip: [16]u8 = undefined;
                @memcpy(&ip, buf[idx .. idx + 16]);
                idx += 16;
                break :blk .{ .ipv6 = ip };
            },
            _ => return AddressError.UnsupportedAddressType,
        };

        return .{
            .endpoint = .{ .addr = addr, .port = port },
            .consumed = idx,
        };
    }
};

pub const ListenTarget = union(enum) {
    endpoint: Endpoint,
    unix: UnixPath,

    pub fn parse(text: []const u8) AddressError!ListenTarget {
        if (std.mem.startsWith(u8, text, "unix:") or std.mem.startsWith(u8, text, "/")) {
            return .{ .unix = try UnixPath.parse(text) };
        }
        return .{ .endpoint = try Endpoint.parse(text) };
    }
};

test "Address zero-alloc IPv4, IPv6, and domain parsing" {
    const a4 = try Address.parse("192.168.1.42");
    try std.testing.expectEqual([4]u8{ 192, 168, 1, 42 }, a4.ipv4);

    const a6 = try Address.parse("2001:db8::1");
    try std.testing.expectEqual([16]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, a6.ipv6);

    const ad = try Address.parse("example.com");
    try std.testing.expectEqualStrings("example.com", ad.domain.slice());

    try std.testing.expectError(AddressError.InvalidAddress, Address.parse(""));
    try std.testing.expectError(AddressError.InvalidAddress, Address.parseIp("example.com"));
}

test "Endpoint parse IPv4, IPv6, domain, and ListenTarget UDS" {
    const e4 = try Endpoint.parse("127.0.0.1:1080");
    try std.testing.expectEqual([4]u8{ 127, 0, 0, 1 }, e4.addr.ipv4);
    try std.testing.expectEqual(@as(u16, 1080), e4.port);

    const e6 = try Endpoint.parse("[::1]:8443");
    try std.testing.expectEqual([16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, e6.addr.ipv6);
    try std.testing.expectEqual(@as(u16, 8443), e6.port);

    const ed = try Endpoint.parse("api.example.org:443");
    try std.testing.expectEqualStrings("api.example.org", ed.addr.domain.slice());
    try std.testing.expectEqual(@as(u16, 443), ed.port);

    try std.testing.expectError(AddressError.InvalidPort, Endpoint.parse("127.0.0.1"));
    try std.testing.expectError(AddressError.InvalidPort, Endpoint.parse("[::1]"));
    try std.testing.expectError(AddressError.InvalidPort, Endpoint.parse("example.com:99999"));

    const lt_u1 = try ListenTarget.parse("unix:/var/run/virm.sock");
    try std.testing.expectEqualStrings("/var/run/virm.sock", lt_u1.unix.slice());

    const lt_u2 = try ListenTarget.parse("/tmp/virm.sock");
    try std.testing.expectEqualStrings("/tmp/virm.sock", lt_u2.unix.slice());

    const lt4 = try ListenTarget.parse("0.0.0.0:1080");
    try std.testing.expectEqual(@as(u16, 1080), lt4.endpoint.port);
}

test "SOCKS5 and VLESS ATYP wire encode/decode round-trip" {
    const cases = [_]Endpoint{
        .{ .addr = .{ .ipv4 = .{ 10, 0, 0, 1 } }, .port = 443 },
        .{ .addr = .{ .ipv6 = .{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } }, .port = 8443 },
        .{ .addr = .{ .domain = try DomainName.init("relay.virm.internal") }, .port = 1080 },
    };

    var buf: [300]u8 = undefined;
    for (cases) |ep| {
        const s_len = try ep.encodeSocks5(&buf);
        try std.testing.expectEqual(ep.socks5WireLen(), s_len);
        const s_dec = try Endpoint.decodeSocks5(buf[0..s_len]);
        try std.testing.expectEqual(s_len, s_dec.consumed);
        try std.testing.expectEqual(ep.port, s_dec.endpoint.port);
        try std.testing.expect(ep.addr.eql(s_dec.endpoint.addr));

        const v_len = try ep.encodeVless(&buf);
        try std.testing.expectEqual(ep.vlessWireLen(), v_len);
        const v_dec = try Endpoint.decodeVless(buf[0..v_len]);
        try std.testing.expectEqual(v_len, v_dec.consumed);
        try std.testing.expectEqual(ep.port, v_dec.endpoint.port);
        try std.testing.expect(ep.addr.eql(v_dec.endpoint.addr));
    }

    try std.testing.expectError(AddressError.BufferTooSmall, cases[0].encodeSocks5(buf[0..3]));
    try std.testing.expectError(AddressError.BufferTooSmall, cases[0].encodeVless(buf[0..3]));
    try std.testing.expectError(AddressError.UnexpectedEof, Endpoint.decodeSocks5(&.{}));
    try std.testing.expectError(AddressError.UnexpectedEof, Endpoint.decodeVless(&.{ 0x01, 0xbb }));
    try std.testing.expectError(AddressError.UnsupportedAddressType, Endpoint.decodeSocks5(&.{ 0x09, 0, 0 }));
    try std.testing.expectError(AddressError.UnsupportedAddressType, Endpoint.decodeVless(&.{ 0x01, 0xbb, 0x09 }));
}

test "Address formatting works without heap allocation" {
    var buf: [128]u8 = undefined;
    const addr = try Address.parse("127.0.0.1");
    const formatted = try std.fmt.bufPrint(&buf, "{f}", .{addr});
    try std.testing.expectEqualStrings("127.0.0.1", formatted);

    const addr6 = try Address.parse("2001:db8::1");
    const formatted6 = try std.fmt.bufPrint(&buf, "{f}", .{addr6});
    try std.testing.expectEqualStrings("2001:db8::1", formatted6);

    const alloc = std.testing.allocator;
    var aw: std.Io.Writer.Allocating = .init(alloc);
    defer aw.deinit();
    try aw.writer.print("{f}", .{addr});
    try std.testing.expectEqualStrings("127.0.0.1", aw.written());
}
