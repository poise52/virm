const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");

/// Traffic direction for a capability tuple.
pub const Direction = enum {
    inbound,
    outbound,
};

/// Proxy or relay protocol identifier.
pub const Protocol = enum {
    l4_tcp,
    l4_udp,
    socks5,
    vless,
    ss2022,
    direct,
    block,
};

/// Underlying stream transport framing.
pub const Transport = enum {
    raw,
    httpupgrade,
    ws,
    h2,
    grpc,
    xhttp,
};

/// Transport security layer.
pub const Security = enum {
    plain,
    tls,
    reality,
};

/// Protocol-specific flow control mode.
pub const Flow = enum {
    none,
    vision,

    pub fn jsonParse(
        allocator: std.mem.Allocator,
        source: anytype,
        options: std.json.ParseOptions,
    ) std.json.ParseError(@TypeOf(source.*))!Flow {
        _ = allocator;
        _ = options;
        const tok = try source.next();
        switch (tok) {
            .string, .allocated_string => |s| {
                if (s.len == 0 or std.mem.eql(u8, s, "none")) return .none;
                if (std.mem.eql(u8, s, "vision") or std.mem.eql(u8, s, "xtls-rprx-vision")) return .vision;
                return error.InvalidEnumTag;
            },
            else => return error.UnexpectedToken,
        }
    }
};

/// Transport-layer IP protocol family.
pub const Network = enum {
    tcp,
    udp,
    tcp_udp,
};

/// Declarative capability tuple describing a single inbound or outbound stack.
pub const CapabilityTuple = struct {
    direction: Direction,
    protocol: Protocol,
    transport: Transport = .raw,
    security: Security = .plain,
    flow: Flow = .none,
    network: Network = .tcp,
};

/// Classification of a capability tuple against compiled features and target OS.
pub const CapabilityState = enum {
    supported,
    unsupported,
    platform_dependent,
};

/// Compile-time and target feature flags used to validate capability tuples.
pub const CompiledCapabilities = struct {
    has_tls: bool = false,
    has_reality: bool = false,
    has_ss2022: bool = false,
    has_httpupgrade: bool = false,
    has_ws: bool = false,
    has_h2: bool = false,
    has_grpc: bool = false,
    has_xhttp: bool = false,
    has_vless: bool = false,
    os: std.Target.Os.Tag = builtin.os.tag,

    /// Returns capabilities compiled into the current build target.
    pub fn current() CompiledCapabilities {
        return .{
            .has_tls = build_options.tls != .none,
            .has_reality = true,
            .has_ss2022 = build_options.with_ss2022,
            .has_httpupgrade = true,
            .has_ws = true,
            .has_h2 = build_options.with_grpc,
            .has_grpc = build_options.with_grpc,
            .has_xhttp = build_options.with_xhttp,
            .has_vless = true,
        };
    }
};

/// Diagnostic error returned when a capability tuple is invalid or unsupported.
pub const CapabilityError = error{
    UnsupportedPlatform,
    UnsupportedProtocol,
    UnsupportedDirectionForProtocol,
    UnsupportedNetworkForProtocol,
    UnsupportedTransport,
    TransportNotCompiled,
    UnsupportedSecurity,
    TlsNotCompiled,
    RealityNotCompiled,
    IncompatibleTransportSecurity,
    UnsupportedFlow,
    VisionFlowRequiresVlessTcp,
    VisionFlowRequiresTlsOrReality,
};

/// Validates `tuple` against `compiled` capabilities, failing fast without fallback or downgrade.
pub fn validate(tuple: CapabilityTuple, compiled: CompiledCapabilities) CapabilityError!void {
    if (compiled.os != .linux and compiled.os != .macos) {
        return CapabilityError.UnsupportedPlatform;
    }

    switch (tuple.protocol) {
        .l4_tcp => {
            if (tuple.direction != .inbound) return CapabilityError.UnsupportedDirectionForProtocol;
            if (tuple.network != .tcp) return CapabilityError.UnsupportedNetworkForProtocol;
            if (tuple.transport != .raw) return CapabilityError.UnsupportedTransport;
            if (tuple.security != .plain) return CapabilityError.UnsupportedSecurity;
            if (tuple.flow != .none) return CapabilityError.UnsupportedFlow;
        },
        .l4_udp => {
            if (tuple.direction != .inbound) return CapabilityError.UnsupportedDirectionForProtocol;
            if (tuple.network != .udp) return CapabilityError.UnsupportedNetworkForProtocol;
            if (tuple.transport != .raw) return CapabilityError.UnsupportedTransport;
            if (tuple.security != .plain) return CapabilityError.UnsupportedSecurity;
            if (tuple.flow != .none) return CapabilityError.UnsupportedFlow;
        },
        .socks5 => {
            if (tuple.direction != .inbound) return CapabilityError.UnsupportedDirectionForProtocol;
            if (tuple.transport != .raw) return CapabilityError.UnsupportedTransport;
            if (tuple.flow != .none) return CapabilityError.UnsupportedFlow;
            switch (tuple.security) {
                .plain => {},
                .tls => if (!compiled.has_tls) return CapabilityError.TlsNotCompiled,
                .reality => return CapabilityError.UnsupportedSecurity,
            }
        },
        .ss2022 => {
            if (!compiled.has_ss2022) return CapabilityError.UnsupportedProtocol;
            if (tuple.transport != .raw) return CapabilityError.UnsupportedTransport;
            if (tuple.security != .plain) return CapabilityError.UnsupportedSecurity;
            if (tuple.flow != .none) return CapabilityError.UnsupportedFlow;
        },
        .direct, .block => {
            if (tuple.direction != .outbound) return CapabilityError.UnsupportedDirectionForProtocol;
            if (tuple.transport != .raw) return CapabilityError.UnsupportedTransport;
            if (tuple.security != .plain) return CapabilityError.UnsupportedSecurity;
            if (tuple.flow != .none) return CapabilityError.UnsupportedFlow;
        },
        .vless => {
            if (!compiled.has_vless) return CapabilityError.UnsupportedProtocol;

            switch (tuple.transport) {
                .raw => {},
                .httpupgrade => if (!compiled.has_httpupgrade) return CapabilityError.TransportNotCompiled,
                .ws => if (!compiled.has_ws) return CapabilityError.TransportNotCompiled,
                .h2 => if (!compiled.has_h2) return CapabilityError.TransportNotCompiled,
                .grpc => if (!compiled.has_grpc) return CapabilityError.TransportNotCompiled,
                .xhttp => if (!compiled.has_xhttp) return CapabilityError.TransportNotCompiled,
            }

            switch (tuple.security) {
                .plain => {},
                .tls => if (!compiled.has_tls) return CapabilityError.TlsNotCompiled,
                .reality => {
                    if (!compiled.has_reality) return CapabilityError.RealityNotCompiled;
                    if (tuple.transport == .ws or tuple.transport == .httpupgrade) {
                        return CapabilityError.IncompatibleTransportSecurity;
                    }
                },
            }

            switch (tuple.flow) {
                .none => {},
                .vision => {
                    if (tuple.network != .tcp) return CapabilityError.VisionFlowRequiresVlessTcp;
                    if (tuple.transport != .raw) return CapabilityError.UnsupportedFlow;
                    if (tuple.security != .tls and tuple.security != .reality) {
                        return CapabilityError.VisionFlowRequiresTlsOrReality;
                    }
                },
            }
        },
    }
}

/// Classifies `tuple` into supported, unsupported, or platform_dependent.
pub fn classify(tuple: CapabilityTuple, compiled: CompiledCapabilities) CapabilityState {
    validate(tuple, compiled) catch return .unsupported;
    return switch (tuple.protocol) {
        .l4_udp => .platform_dependent,
        else => .supported,
    };
}

/// Returns whether Linux-specific socket routing marks (`SO_MARK`) are supported on `compiled.os`.
pub fn routingMarkState(compiled: CompiledCapabilities) CapabilityState {
    return if (compiled.os == .linux) .supported else .platform_dependent;
}

test "capability: M1 baseline inbound and outbound tuples validate" {
    const caps = CompiledCapabilities{ .os = .linux };

    try validate(.{ .direction = .inbound, .protocol = .l4_tcp, .network = .tcp }, caps);
    try validate(.{ .direction = .inbound, .protocol = .l4_udp, .network = .udp }, caps);
    try validate(.{ .direction = .inbound, .protocol = .socks5, .network = .tcp_udp }, caps);
    try validate(.{ .direction = .outbound, .protocol = .direct, .network = .tcp_udp }, caps);
    try validate(.{ .direction = .outbound, .protocol = .block, .network = .tcp_udp }, caps);

    try std.testing.expectEqual(CapabilityState.supported, classify(.{
        .direction = .inbound,
        .protocol = .l4_tcp,
        .network = .tcp,
    }, caps));
    try std.testing.expectEqual(CapabilityState.platform_dependent, classify(.{
        .direction = .inbound,
        .protocol = .l4_udp,
        .network = .udp,
    }, caps));
    try std.testing.expectEqual(CapabilityState.supported, routingMarkState(.{ .os = .linux }));
    try std.testing.expectEqual(CapabilityState.platform_dependent, routingMarkState(.{ .os = .macos }));
}

test "capability: fail-fast diagnostics prevent silent fallback or downgrade" {
    const base = CompiledCapabilities{ .os = .macos };

    try std.testing.expectError(
        CapabilityError.UnsupportedPlatform,
        validate(.{ .direction = .inbound, .protocol = .l4_tcp }, .{ .os = .windows }),
    );
    try std.testing.expectError(
        CapabilityError.UnsupportedDirectionForProtocol,
        validate(.{ .direction = .outbound, .protocol = .socks5 }, base),
    );
    try std.testing.expectError(
        CapabilityError.UnsupportedDirectionForProtocol,
        validate(.{ .direction = .inbound, .protocol = .direct }, base),
    );
    try std.testing.expectError(
        CapabilityError.UnsupportedNetworkForProtocol,
        validate(.{ .direction = .inbound, .protocol = .l4_tcp, .network = .udp }, base),
    );
    try std.testing.expectError(
        CapabilityError.UnsupportedNetworkForProtocol,
        validate(.{ .direction = .inbound, .protocol = .l4_udp, .network = .tcp }, base),
    );
    try std.testing.expectError(
        CapabilityError.UnsupportedTransport,
        validate(.{ .direction = .inbound, .protocol = .socks5, .transport = .ws }, base),
    );
    try std.testing.expectError(
        CapabilityError.TlsNotCompiled,
        validate(.{ .direction = .inbound, .protocol = .socks5, .security = .tls }, base),
    );
    try std.testing.expectError(
        CapabilityError.UnsupportedSecurity,
        validate(.{ .direction = .outbound, .protocol = .direct, .security = .tls }, base),
    );
    try std.testing.expectError(
        CapabilityError.UnsupportedProtocol,
        validate(.{ .direction = .outbound, .protocol = .vless }, base),
    );

    const vless_only = CompiledCapabilities{ .has_vless = true, .os = .linux };
    try std.testing.expectError(
        CapabilityError.TransportNotCompiled,
        validate(.{ .direction = .outbound, .protocol = .vless, .transport = .ws }, vless_only),
    );
    try std.testing.expectError(
        CapabilityError.TransportNotCompiled,
        validate(.{ .direction = .outbound, .protocol = .vless, .transport = .httpupgrade }, vless_only),
    );
    try std.testing.expectError(
        CapabilityError.RealityNotCompiled,
        validate(.{ .direction = .outbound, .protocol = .vless, .security = .reality }, vless_only),
    );

    const full_vless = CompiledCapabilities{
        .has_vless = true,
        .has_tls = true,
        .has_reality = true,
        .has_httpupgrade = true,
        .has_ws = true,
        .os = .linux,
    };
    try validate(.{
        .direction = .outbound,
        .protocol = .vless,
        .transport = .raw,
        .security = .reality,
        .flow = .vision,
        .network = .tcp,
    }, full_vless);
    try std.testing.expectError(
        CapabilityError.VisionFlowRequiresTlsOrReality,
        validate(.{
            .direction = .outbound,
            .protocol = .vless,
            .transport = .raw,
            .security = .plain,
            .flow = .vision,
            .network = .tcp,
        }, full_vless),
    );
    try std.testing.expectError(
        CapabilityError.VisionFlowRequiresVlessTcp,
        validate(.{
            .direction = .outbound,
            .protocol = .vless,
            .transport = .raw,
            .security = .tls,
            .flow = .vision,
            .network = .udp,
        }, full_vless),
    );
    try std.testing.expectError(
        CapabilityError.IncompatibleTransportSecurity,
        validate(.{
            .direction = .outbound,
            .protocol = .vless,
            .transport = .ws,
            .security = .reality,
            .network = .tcp,
        }, full_vless),
    );
}
