const std = @import("std");
const virm = @import("virm");

pub const test_net = @import("test_net.zig");
pub const io_gates_test = @import("io_gates_test.zig");
pub const dns_test = @import("dns_test.zig");
pub const udp_test = @import("udp_test.zig");
pub const socks5_test = @import("socks5_test.zig");
pub const l4_tcp_test = @import("l4_tcp_test.zig");
pub const tls_test = @import("tls_test.zig");
pub const vless_test = @import("vless_test.zig");
pub const transport_test = @import("transport_test.zig");
pub const control_test = @import("control_test.zig");
pub const reality_test = @import("reality_test.zig");
pub const ss2022_test = @import("ss2022_test.zig");
pub const h2_grpc_test = if (virm.transport.framing.has_grpc) @import("h2_grpc_test.zig") else struct {};
pub const xhttp_test = if (virm.transport.framing.has_xhttp) @import("xhttp_test.zig") else struct {};
pub const wave2_integration_test = @import("wave2_integration_test.zig");
pub const memory_budget_test = @import("memory_budget_test.zig");

test {
    std.testing.refAllDecls(@This());
    std.testing.refAllDecls(test_net);
    std.testing.refAllDecls(io_gates_test);
    std.testing.refAllDecls(dns_test);
    std.testing.refAllDecls(udp_test);
    std.testing.refAllDecls(socks5_test);
    std.testing.refAllDecls(l4_tcp_test);
    std.testing.refAllDecls(tls_test);
    std.testing.refAllDecls(vless_test);
    std.testing.refAllDecls(transport_test);
    std.testing.refAllDecls(control_test);
    std.testing.refAllDecls(reality_test);
    std.testing.refAllDecls(ss2022_test);
    std.testing.refAllDecls(h2_grpc_test);
    std.testing.refAllDecls(xhttp_test);
    std.testing.refAllDecls(wave2_integration_test);
    std.testing.refAllDecls(memory_budget_test);
}
