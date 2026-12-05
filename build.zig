const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const strip = b.option(bool, "strip", "Strip debug symbols");

    const os_tag = target.result.os.tag;
    if (os_tag != .macos and os_tag != .linux) {
        std.log.err("Virm supports macOS and Linux targets only; requested OS: {s}", .{@tagName(os_tag)});
        std.process.exit(1);
    }

    const link_libc = (os_tag == .macos);

    const sys_module = b.createModule(.{
        .root_source_file = b.path("src/platform/sys.zig"),
        .target = target,
        .optimize = optimize,
        .strip = strip,
        .link_libc = link_libc,
    });
    const address_module = b.createModule(.{
        .root_source_file = b.path("src/core/address.zig"),
        .target = target,
        .optimize = optimize,
        .strip = strip,
        .link_libc = link_libc,
    });
    const config_module = b.createModule(.{
        .root_source_file = b.path("src/core/config.zig"),
        .target = target,
        .optimize = optimize,
        .strip = strip,
        .link_libc = link_libc,
    });

    const core_module = b.addModule("virm", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .strip = strip,
        .link_libc = link_libc,
    });
    const cli_module = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .strip = strip,
        .link_libc = link_libc,
        .imports = &.{.{ .name = "virm", .module = core_module }},
    });
    const tests_module = b.createModule(.{
        .root_source_file = b.path("tests/root.zig"),
        .target = target,
        .optimize = optimize,
        .strip = strip,
        .link_libc = link_libc,
        .imports = &.{.{ .name = "virm", .module = core_module }},
    });

    const exe = b.addExecutable(.{
        .name = "virm",
        .root_module = cli_module,
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();

    const run_step = b.step("run", "Run the virm proxy server");
    run_step.dependOn(&run_cmd.step);

    const sys_tests = b.addTest(.{ .root_module = sys_module });
    const address_tests = b.addTest(.{ .root_module = address_module });
    const config_tests = b.addTest(.{ .root_module = config_module });
    const core_tests = b.addTest(.{ .root_module = core_module });
    const cli_tests = b.addTest(.{ .root_module = cli_module });
    const integration_tests = b.addTest(.{ .root_module = tests_module });

    const linux_core_check = b.step(
        "linux-core-check",
        "Compile platform/sys, core/address, and core/config tests for the target",
    );
    linux_core_check.dependOn(&sys_tests.step);
    linux_core_check.dependOn(&address_tests.step);
    linux_core_check.dependOn(&config_tests.step);

    const test_step = b.step("test", "Run unit and integration tests");
    test_step.dependOn(&b.addRunArtifact(sys_tests).step);
    test_step.dependOn(&b.addRunArtifact(address_tests).step);
    test_step.dependOn(&b.addRunArtifact(config_tests).step);
    test_step.dependOn(&b.addRunArtifact(core_tests).step);
    test_step.dependOn(&b.addRunArtifact(cli_tests).step);
    test_step.dependOn(&b.addRunArtifact(integration_tests).step);
}
