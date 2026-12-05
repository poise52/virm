//! Routing Engine for Virm SOCKS5 Proxy
//!
//! Evaluates inbound target endpoints against an ordered list of rules
//! with exact domain, domain suffix (with boundary checking), IPv4/IPv6 CIDR,
//! and port matchers. All conditions within a single rule are combined via AND.
//! The first matching rule determines the outbound action; if no rule matches,
//! the explicit default outbound action is returned.
//!
//! Routing decisions perform strictly in-memory evaluation with ZERO DNS
//! or network operations.

const std = @import("std");
const address = @import("../core/address.zig");

pub const Endpoint = address.Endpoint;
pub const Address = address.Address;

pub const OutboundAction = enum {
    direct,
    block,
};

fn splitCidr(text: []const u8) !struct { ip: []const u8, mask: ?[]const u8 } {
    var it = std.mem.splitScalar(u8, text, '/');
    const ip_str = it.next() orelse return error.InvalidCidrFormat;
    const mask_str = it.next();
    if (it.next() != null) return error.InvalidCidrFormat;
    return .{ .ip = ip_str, .mask = mask_str };
}

pub const Ipv4Cidr = struct {
    prefix: [4]u8,
    prefix_len: u6,

    pub fn init(prefix: [4]u8, prefix_len: u6) !Ipv4Cidr {
        if (prefix_len > 32) return error.InvalidPrefixLength;
        return .{
            .prefix = prefix,
            .prefix_len = prefix_len,
        };
    }

    /// Parses "A.B.C.D/M" or "A.B.C.D" (assumes /32).
    pub fn parse(text: []const u8) !Ipv4Cidr {
        const parts = try splitCidr(text);
        const addr = Address.parseIp(parts.ip) catch return error.InvalidIpFormat;
        const ip = switch (addr) {
            .ipv4 => |v4| v4,
            else => return error.InvalidIpFormat,
        };

        const prefix_len: u6 = if (parts.mask) |m| blk: {
            const val = try std.fmt.parseInt(u6, m, 10);
            if (val > 32) return error.InvalidPrefixLength;
            break :blk val;
        } else 32;

        return init(ip, prefix_len);
    }

    pub fn matches(self: Ipv4Cidr, ip: [4]u8) bool {
        if (self.prefix_len == 0) return true;
        const mask: u32 = if (self.prefix_len == 32)
            0xFFFF_FFFF
        else
            ~(@as(u32, 0xFFFF_FFFF) >> @as(u5, @intCast(self.prefix_len)));

        const prefix_val = std.mem.readInt(u32, &self.prefix, .big);
        const ip_val = std.mem.readInt(u32, &ip, .big);
        return (ip_val & mask) == (prefix_val & mask);
    }
};

pub const Ipv6Cidr = struct {
    prefix: [16]u8,
    prefix_len: u8,

    pub fn init(prefix: [16]u8, prefix_len: u8) !Ipv6Cidr {
        if (prefix_len > 128) return error.InvalidPrefixLength;
        return .{
            .prefix = prefix,
            .prefix_len = prefix_len,
        };
    }

    /// Parses "<ipv6>/M" or "<ipv6>" (assumes /128).
    pub fn parse(text: []const u8) !Ipv6Cidr {
        const parts = try splitCidr(text);
        const addr = Address.parseIp(parts.ip) catch return error.InvalidIpFormat;
        const ip = switch (addr) {
            .ipv6 => |v6| v6,
            else => return error.InvalidIpFormat,
        };

        const prefix_len: u8 = if (parts.mask) |m| blk: {
            const val = try std.fmt.parseInt(u8, m, 10);
            if (val > 128) return error.InvalidPrefixLength;
            break :blk val;
        } else 128;

        return init(ip, prefix_len);
    }

    pub fn matches(self: Ipv6Cidr, ip: [16]u8) bool {
        if (self.prefix_len == 0) return true;
        const full_bytes = self.prefix_len / 8;
        const remaining_bits: u8 = self.prefix_len % 8;

        if (full_bytes > 0) {
            if (!std.mem.eql(u8, self.prefix[0..full_bytes], ip[0..full_bytes])) {
                return false;
            }
        }

        if (remaining_bits > 0) {
            const shift: u3 = @intCast(8 - remaining_bits);
            const mask: u8 = @as(u8, 0xFF) << shift;
            return (ip[full_bytes] & mask) == (self.prefix[full_bytes] & mask);
        }

        return true;
    }
};

/// Checks if `domain` matches `suffix` taking domain label boundaries into account.
/// E.g. "example.com" matches "example.com" and "a.example.com",
/// but NOT "badexample.com".
pub fn matchDomainSuffix(domain: []const u8, suffix: []const u8) bool {
    const norm_suffix = if (suffix.len > 0 and suffix[0] == '.') suffix[1..] else suffix;
    if (norm_suffix.len == 0) return true;
    if (domain.len < norm_suffix.len) return false;
    if (domain.len == norm_suffix.len) {
        return std.ascii.eqlIgnoreCase(domain, norm_suffix);
    }
    const prefix_len = domain.len - norm_suffix.len;
    if (domain[prefix_len - 1] != '.') return false;
    return std.ascii.eqlIgnoreCase(domain[prefix_len..], norm_suffix);
}

/// Matcher conditions for a single routing rule.
pub const Rule = struct {
    action: OutboundAction,
    exact_domain: ?[]const u8 = null,
    domain_suffix: ?[]const u8 = null,
    ipv4_cidr: ?Ipv4Cidr = null,
    ipv6_cidr: ?Ipv6Cidr = null,
    port: ?u16 = null,
    port_range: ?struct { min: u16, max: u16 } = null,

    /// Evaluates if the rule matches `target`. All specified conditions are combined via AND.
    pub fn matches(self: Rule, target: Endpoint) bool {
        if (self.port) |p| {
            if (target.port != p) return false;
        }
        if (self.port_range) |r| {
            if (target.port < r.min or target.port > r.max) return false;
        }

        switch (target.addr) {
            .domain => |d| {
                const domain_str = d.slice();
                if (self.ipv4_cidr != null or self.ipv6_cidr != null) {
                    return false;
                }
                if (self.exact_domain) |ed| {
                    if (!std.ascii.eqlIgnoreCase(domain_str, ed)) return false;
                }
                if (self.domain_suffix) |ds| {
                    if (!matchDomainSuffix(domain_str, ds)) return false;
                }
            },
            .ipv4 => |ip| {
                if (self.exact_domain != null or self.domain_suffix != null or self.ipv6_cidr != null) {
                    return false;
                }
                if (self.ipv4_cidr) |cidr| {
                    if (!cidr.matches(ip)) return false;
                }
            },
            .ipv6 => |ip| {
                if (self.exact_domain != null or self.domain_suffix != null or self.ipv4_cidr != null) {
                    return false;
                }
                if (self.ipv6_cidr) |cidr| {
                    if (!cidr.matches(ip)) return false;
                }
            },
        }

        return true;
    }
};

/// Ordered routing table.
pub const Router = struct {
    rules: []const Rule,
    default_outbound: OutboundAction,
    owned_rules: ?[]Rule = null,
    arena: ?std.heap.ArenaAllocator = null,

    /// Initializes a Router using borrowed or static/comptime rules.
    /// Does not allocate memory; caller retains ownership of the slice and string data.
    pub fn initStatic(rules: []const Rule, default_outbound: OutboundAction) Router {
        return .{
            .rules = rules,
            .default_outbound = default_outbound,
            .owned_rules = null,
            .arena = null,
        };
    }

    /// Initializes a Router that owns its rules and allocated data.
    pub fn init(allocator: std.mem.Allocator, default_outbound: OutboundAction) Router {
        return .{
            .rules = &[_]Rule{},
            .default_outbound = default_outbound,
            .owned_rules = null,
            .arena = std.heap.ArenaAllocator.init(allocator),
        };
    }

    pub fn deinit(self: *Router) void {
        if (self.arena) |*a| {
            a.deinit();
            self.arena = null;
        }
        self.rules = &[_]Rule{};
        self.owned_rules = null;
    }

    /// Replaces owned rules atomically using a fresh arena; preserves prior rules on OOM.
    pub fn setRules(self: *Router, rules_slice: []const Rule) !void {
        if (self.arena == null) return error.NotAllocatedRouter;
        const child_alloc = self.arena.?.child_allocator;

        var new_arena = std.heap.ArenaAllocator.init(child_alloc);
        errdefer new_arena.deinit();
        const arena_alloc = new_arena.allocator();

        const copy = try arena_alloc.alloc(Rule, rules_slice.len);
        for (rules_slice, 0..) |r, i| {
            var r_copy = r;
            if (r.exact_domain) |ed| {
                r_copy.exact_domain = try arena_alloc.dupe(u8, ed);
            }
            if (r.domain_suffix) |ds| {
                r_copy.domain_suffix = try arena_alloc.dupe(u8, ds);
            }
            copy[i] = r_copy;
        }

        self.arena.?.deinit();
        self.arena = new_arena;
        self.owned_rules = copy;
        self.rules = copy;
    }

    /// Evaluates target endpoint against rules in order.
    pub fn route(self: Router, endpoint: anytype) OutboundAction {
        const ep: Endpoint = if (@TypeOf(endpoint) == Endpoint) endpoint else endpoint.toEndpoint();
        for (self.rules) |rule| {
            if (rule.matches(ep)) {
                return rule.action;
            }
        }
        return self.default_outbound;
    }
};

fn epIpv4(ip: [4]u8, port: u16) Endpoint {
    return .{ .addr = .{ .ipv4 = ip }, .port = port };
}

fn epDomain(name: []const u8, port: u16) !Endpoint {
    return .{ .addr = .{ .domain = try address.DomainName.init(name) }, .port = port };
}

test "router: domain suffix label boundary matching" {
    // Exact domain
    try std.testing.expect(matchDomainSuffix("example.com", "example.com"));
    try std.testing.expect(matchDomainSuffix("EXAMPLE.COM", "example.com"));
    try std.testing.expect(matchDomainSuffix("example.com", "EXAMPLE.COM"));

    // Subdomains
    try std.testing.expect(matchDomainSuffix("a.example.com", "example.com"));
    try std.testing.expect(matchDomainSuffix("b.a.example.com", "example.com"));
    try std.testing.expect(matchDomainSuffix("a.b.c.example.com", ".example.com"));

    // Name boundary checks: must NOT match if dot is missing before suffix
    try std.testing.expect(!matchDomainSuffix("badexample.com", "example.com"));
    try std.testing.expect(!matchDomainSuffix("myexample.com", "example.com"));
    try std.testing.expect(!matchDomainSuffix("com", "example.com"));
    try std.testing.expect(!matchDomainSuffix("example.org", "example.com"));
}

test "router: IPv4 CIDR matching" {
    const cidr = try Ipv4Cidr.parse("192.168.1.0/24");
    try std.testing.expect(cidr.matches([_]u8{ 192, 168, 1, 1 }));
    try std.testing.expect(cidr.matches([_]u8{ 192, 168, 1, 254 }));
    try std.testing.expect(!cidr.matches([_]u8{ 192, 168, 2, 1 }));
    try std.testing.expect(!cidr.matches([_]u8{ 10, 0, 0, 1 }));

    const host_cidr = try Ipv4Cidr.parse("10.0.0.1/32");
    try std.testing.expect(host_cidr.matches([_]u8{ 10, 0, 0, 1 }));
    try std.testing.expect(!host_cidr.matches([_]u8{ 10, 0, 0, 2 }));

    const any_cidr = try Ipv4Cidr.parse("0.0.0.0/0");
    try std.testing.expect(any_cidr.matches([_]u8{ 1, 2, 3, 4 }));
    try std.testing.expect(any_cidr.matches([_]u8{ 127, 0, 0, 1 }));
}

test "router: IPv6 CIDR matching" {
    const cidr = try Ipv6Cidr.parse("2001:db8::/32");

    const matching_ip = (try Address.parseIp("2001:db8::1")).ipv6;
    try std.testing.expect(cidr.matches(matching_ip));

    const non_matching_ip = (try Address.parseIp("2002:db8::1")).ipv6;
    try std.testing.expect(!cidr.matches(non_matching_ip));

    const host_cidr = try Ipv6Cidr.parse("::1");
    try std.testing.expect(host_cidr.matches((try Address.parseIp("::1")).ipv6));
    try std.testing.expect(!host_cidr.matches((try Address.parseIp("::2")).ipv6));
}

test "router: first matching rule determines outbound" {
    const rules = [_]Rule{
        // 1. Block specific internal domain
        .{
            .action = .block,
            .exact_domain = "block.internal.net",
        },
        // 2. Direct for all other internal.net subdomains on port 443
        .{
            .action = .direct,
            .domain_suffix = "internal.net",
            .port = 443,
        },
        // 3. Block any other internal.net
        .{
            .action = .block,
            .domain_suffix = "internal.net",
        },
        // 4. Direct for 127.0.0.0/8 on port 8080
        .{
            .action = .direct,
            .ipv4_cidr = try Ipv4Cidr.parse("127.0.0.0/8"),
            .port = 8080,
        },
    };

    const router = Router.initStatic(&rules, .direct);

    const ep1 = try epDomain("block.internal.net", 443);
    try std.testing.expectEqual(OutboundAction.block, router.route(ep1));

    const ep2 = try epDomain("api.internal.net", 443);
    try std.testing.expectEqual(OutboundAction.direct, router.route(ep2));

    const ep3 = try epDomain("api.internal.net", 80);
    try std.testing.expectEqual(OutboundAction.block, router.route(ep3));

    const ep4 = epIpv4(.{ 127, 0, 0, 1 }, 8080);
    try std.testing.expectEqual(OutboundAction.direct, router.route(ep4));

    const ep_default = epIpv4(.{ 8, 8, 8, 8 }, 53);
    try std.testing.expectEqual(OutboundAction.direct, router.route(ep_default));
}

test "router: AND conjunction of rule conditions" {
    const rules = [_]Rule{
        .{
            .action = .block,
            .domain_suffix = "adserver.com",
            .port = 80,
        },
    };
    const router = Router.initStatic(&rules, .direct);

    const ep_blocked = try epDomain("track.adserver.com", 80);
    try std.testing.expectEqual(OutboundAction.block, router.route(ep_blocked));

    const ep_allowed = try epDomain("track.adserver.com", 443);
    try std.testing.expectEqual(OutboundAction.direct, router.route(ep_allowed));
}

test "router: owned rules arena reload replaces previous allocations" {
    var router = Router.init(std.testing.allocator, .block);
    defer router.deinit();

    try router.setRules(&.{
        .{ .action = .direct, .exact_domain = "allowed.com" },
    });
    try std.testing.expectEqual(OutboundAction.direct, router.route(try epDomain("allowed.com", 443)));
    try std.testing.expectEqual(OutboundAction.block, router.route(try epDomain("denied.com", 443)));

    try router.setRules(&.{
        .{ .action = .direct, .domain_suffix = "reloaded.org", .port = 443 },
    });
    try std.testing.expectEqual(OutboundAction.block, router.route(try epDomain("allowed.com", 443)));
    try std.testing.expectEqual(OutboundAction.direct, router.route(try epDomain("api.reloaded.org", 443)));
}

test "router: owned router reload allocation failures clean up and preserve prior rules" {
    const routerOOM = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var router = Router.init(allocator, .block);
            defer router.deinit();
            try router.setRules(&.{.{
                .action = .direct,
                .exact_domain = "example.com",
                .domain_suffix = "example.com",
                .port = 443,
            }});
            try std.testing.expectEqual(OutboundAction.direct, router.route(try epDomain("example.com", 443)));

            try router.setRules(&.{
                .{ .action = .direct, .exact_domain = "next.example.org", .port = 8443 },
                .{ .action = .block, .domain_suffix = "ads.example.org" },
            });
            try std.testing.expectEqual(OutboundAction.direct, router.route(try epDomain("next.example.org", 8443)));
            try std.testing.expectEqual(OutboundAction.block, router.route(try epDomain("example.com", 443)));
        }
    }.run;
    try std.testing.checkAllAllocationFailures(std.testing.allocator, routerOOM, .{});
}
