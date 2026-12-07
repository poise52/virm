const std = @import("std");
const build_options = @import("build_options");

pub const platform = struct {
    pub const sys = @import("platform/sys.zig");
};

pub const core = struct {
    pub const address = @import("core/address.zig");
    pub const capability = @import("core/capability.zig");
    pub const config = @import("core/config.zig");
    pub const user_registry = @import("core/user_registry.zig");
    pub const xray_import = @import("core/xray_import.zig");
};

pub const control = struct {
    pub const jsonrpc = @import("control/jsonrpc.zig");
    pub const uds_server = @import("control/uds_server.zig");
};

pub const dns = struct {
    pub const resolver = @import("dns/resolver.zig");
};

pub const runtime = @import("runtime/runtime.zig");

pub const adapter = struct {
    pub const l4_tcp = @import("adapter/l4_tcp.zig");
    pub const l4_udp = @import("adapter/l4_udp.zig");
    pub const socks5 = @import("adapter/socks5.zig");
    pub const socks5_vless = @import("adapter/socks5_vless.zig");
    pub const vless = @import("adapter/vless.zig");
    pub const ss2022 = @import("adapter/ss2022.zig");
};

pub const net = struct {
    pub const udp_association = @import("net/udp_association.zig");
};

pub const protocol = struct {
    pub const socks5 = @import("protocol/socks5.zig");
    pub const socks5_udp = @import("protocol/socks5_udp.zig");
    pub const vless = @import("protocol/vless.zig");
    pub const vless_uri = @import("protocol/vless_uri.zig");
    pub const vision = @import("protocol/vision.zig");
    pub const ss2022 = if (build_options.with_ss2022) @import("protocol/ss2022.zig") else struct {};
};

pub const routing = struct {
    pub const router = @import("routing/router.zig");
};

pub const security = struct {
    pub const pool = @import("security/pool.zig");
    pub const layer = @import("security/layer.zig");
    pub const reality = @import("security/reality.zig");
};

pub const transport = struct {
    pub const httpupgrade = @import("transport/httpupgrade.zig");
    pub const ws = @import("transport/ws.zig");
    pub const h2 = if (build_options.with_grpc or build_options.with_xhttp) @import("transport/h2.zig") else struct {};
    pub const grpc = if (build_options.with_grpc) @import("transport/grpc.zig") else struct {};
    pub const xhttp = if (build_options.with_xhttp) @import("transport/xhttp.zig") else struct {};
    pub const framing = @import("transport/framing.zig");
};

pub const sys = platform.sys;
pub const Address = core.address.Address;
pub const Endpoint = core.address.Endpoint;
pub const MemoryProfile = core.config.MemoryProfile;
pub const RuntimeBudgets = core.config.RuntimeBudgets;

pub const Poller = runtime.Poller;
pub const BufferPool = runtime.BufferPool;
pub const WaitQueue = runtime.WaitQueue;
pub const SessionTable = runtime.SessionTable;
pub const DeadlineTracker = runtime.DeadlineTracker;
pub const TcpLifecycle = runtime.TcpLifecycle;
pub const Worker = runtime.Worker;
pub const WorkerType = runtime.WorkerType;
pub const WorkerConfig = runtime.WorkerConfig;
pub const CommandQueue = runtime.CommandQueue;
pub const CommandQueueType = runtime.CommandQueueType;
pub const WorkerCommand = runtime.WorkerCommand;
pub const EvictUserCmd = runtime.EvictUserCmd;
pub const UserRegistry = core.user_registry.UserRegistry;
pub const UserRecord = core.user_registry.UserRecord;
pub const UserStats = core.user_registry.UserStats;
pub const UdsServer = control.uds_server.UdsServer;
pub const UdsConfig = control.uds_server.UdsConfig;
pub const SocketMode = control.uds_server.SocketMode;
pub const DatagramPump = runtime.DatagramPump;
pub const DnsResolver = dns.resolver.DnsResolver;

pub const L4TcpServer = adapter.l4_tcp.L4TcpServer;
pub const L4UdpServer = adapter.l4_udp.L4UdpServer;
pub const Socks5Server = adapter.socks5.Socks5Server;
pub const Socks5VlessServer = adapter.socks5_vless.Socks5VlessServer;
pub const VlessServer = adapter.vless.VlessServer;
pub const VlessOutboundConn = adapter.vless.VlessOutboundConn;
pub const VlessForwardServer = adapter.vless.VlessForwardServer;
pub const Ss2022TcpServer = adapter.ss2022.Ss2022TcpServer;
pub const Ss2022UdpServer = adapter.ss2022.Ss2022UdpServer;

pub const UdpAssociation = net.udp_association.UdpAssociation;
pub const AssociationState = net.udp_association.AssociationState;
pub const CloseReason = net.udp_association.CloseReason;

pub const socks5 = protocol.socks5;
pub const socks5_udp = protocol.socks5_udp;

pub const Router = routing.router.Router;
pub const Rule = routing.router.Rule;
pub const OutboundAction = routing.router.OutboundAction;
pub const Ipv4Cidr = routing.router.Ipv4Cidr;
pub const Ipv6Cidr = routing.router.Ipv6Cidr;

pub const SecurityPool = security.pool.SecurityPool;
pub const TlsSlotHandle = security.pool.TlsSlotHandle;
pub const SecurityLayer = security.layer.SecurityLayer;

pub fn compiledCapabilities() core.capability.CompiledCapabilities {
    return .{
        .has_tls = security.pool.tls_enabled,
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

test {
    std.testing.refAllDecls(@This());
    std.testing.refAllDecls(platform);
    std.testing.refAllDecls(platform.sys);
    std.testing.refAllDecls(core);
    std.testing.refAllDecls(core.address);
    std.testing.refAllDecls(core.capability);
    std.testing.refAllDecls(core.config);
    std.testing.refAllDecls(core.user_registry);
    std.testing.refAllDecls(core.xray_import);
    std.testing.refAllDecls(control);
    std.testing.refAllDecls(control.jsonrpc);
    std.testing.refAllDecls(control.uds_server);
    std.testing.refAllDecls(dns);
    std.testing.refAllDecls(dns.resolver);
    std.testing.refAllDecls(runtime);
    std.testing.refAllDecls(adapter);
    std.testing.refAllDecls(adapter.l4_tcp);
    std.testing.refAllDecls(adapter.l4_udp);
    std.testing.refAllDecls(adapter.socks5);
    std.testing.refAllDecls(adapter.socks5_vless);
    std.testing.refAllDecls(adapter.vless);
    std.testing.refAllDecls(adapter.ss2022);
    std.testing.refAllDecls(net);
    std.testing.refAllDecls(net.udp_association);
    std.testing.refAllDecls(protocol);
    std.testing.refAllDecls(protocol.socks5);
    std.testing.refAllDecls(protocol.socks5_udp);
    std.testing.refAllDecls(protocol.vless);
    std.testing.refAllDecls(protocol.vless_uri);
    std.testing.refAllDecls(protocol.vision);
    std.testing.refAllDecls(protocol.ss2022);
    std.testing.refAllDecls(routing);
    std.testing.refAllDecls(routing.router);
    std.testing.refAllDecls(security);
    std.testing.refAllDecls(security.pool);
    std.testing.refAllDecls(security.layer);
    std.testing.refAllDecls(security.reality);
    std.testing.refAllDecls(transport);
    std.testing.refAllDecls(transport.httpupgrade);
    std.testing.refAllDecls(transport.ws);
    std.testing.refAllDecls(transport.h2);
    std.testing.refAllDecls(transport.grpc);
    std.testing.refAllDecls(transport.xhttp);
    std.testing.refAllDecls(transport.framing);
}
