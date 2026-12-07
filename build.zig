const std = @import("std");

pub const TlsMode = enum {
    @"mbedtls-static",
    @"mbedtls-system",
    none,
};

const mbedtls_c_files = [_][]const u8{
    "aes.c",
    "aesce.c",
    "aesni.c",
    "aria.c",
    "asn1parse.c",
    "asn1write.c",
    "base64.c",
    "bignum.c",
    "bignum_core.c",
    "bignum_mod.c",
    "bignum_mod_raw.c",
    "block_cipher.c",
    "camellia.c",
    "ccm.c",
    "chacha20.c",
    "chachapoly.c",
    "cipher.c",
    "cipher_wrap.c",
    "cmac.c",
    "constant_time.c",
    "ctr_drbg.c",
    "debug.c",
    "des.c",
    "dhm.c",
    "ecdh.c",
    "ecdsa.c",
    "ecjpake.c",
    "ecp.c",
    "ecp_curves.c",
    "ecp_curves_new.c",
    "entropy.c",
    "entropy_poll.c",
    "error.c",
    "gcm.c",
    "hkdf.c",
    "hmac_drbg.c",
    "lmots.c",
    "lms.c",
    "md.c",
    "md5.c",
    "memory_buffer_alloc.c",
    "mps_reader.c",
    "mps_trace.c",
    "net_sockets.c",
    "nist_kw.c",
    "oid.c",
    "padlock.c",
    "pem.c",
    "pk.c",
    "pk_ecc.c",
    "pk_wrap.c",
    "pkcs12.c",
    "pkcs5.c",
    "pkcs7.c",
    "pkparse.c",
    "pkwrite.c",
    "platform.c",
    "platform_util.c",
    "poly1305.c",
    "psa_crypto.c",
    "psa_crypto_aead.c",
    "psa_crypto_cipher.c",
    "psa_crypto_client.c",
    "psa_crypto_driver_wrappers_no_static.c",
    "psa_crypto_ecp.c",
    "psa_crypto_ffdh.c",
    "psa_crypto_hash.c",
    "psa_crypto_mac.c",
    "psa_crypto_pake.c",
    "psa_crypto_rsa.c",
    "psa_crypto_se.c",
    "psa_crypto_slot_management.c",
    "psa_crypto_storage.c",
    "psa_its_file.c",
    "psa_util.c",
    "ripemd160.c",
    "rsa.c",
    "rsa_alt_helpers.c",
    "sha1.c",
    "sha256.c",
    "sha3.c",
    "sha512.c",
    "ssl_cache.c",
    "ssl_ciphersuites.c",
    "ssl_client.c",
    "ssl_cookie.c",
    "ssl_debug_helpers_generated.c",
    "ssl_msg.c",
    "ssl_ticket.c",
    "ssl_tls.c",
    "ssl_tls12_client.c",
    "ssl_tls12_server.c",
    "ssl_tls13_client.c",
    "ssl_tls13_generic.c",
    "ssl_tls13_keys.c",
    "ssl_tls13_server.c",
    "threading.c",
    "timing.c",
    "version.c",
    "version_features.c",
    "x509.c",
    "x509_create.c",
    "x509_crl.c",
    "x509_crt.c",
    "x509_csr.c",
    "x509write.c",
    "x509write_crt.c",
    "x509write_csr.c",
};

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const strip = b.option(bool, "strip", "Strip debug symbols");
    const tls_mode = b.option(TlsMode, "tls", "TLS backend (mbedtls-static, mbedtls-system, none)") orelse .@"mbedtls-static";
    const with_ss2022 = b.option(bool, "with-ss2022", "Enable Shadowsocks-2022 protocol and adapter (default: true)") orelse true;
    const with_grpc = b.option(bool, "with-grpc", "Enable gRPC/H2 transport (default: true)") orelse true;
    const with_xhttp = b.option(bool, "with-xhttp", "Enable XHTTP transport (default: true)") orelse true;

    const os_tag = target.result.os.tag;
    if (os_tag != .macos and os_tag != .linux) {
        std.log.err("Virm supports macOS and Linux targets only; requested OS: {s}", .{@tagName(os_tag)});
        std.process.exit(1);
    }

    const link_libc = (os_tag == .macos) or (tls_mode != .none);

    const build_options = b.addOptions();
    build_options.addOption(TlsMode, "tls", tls_mode);
    build_options.addOption(bool, "with_ss2022", with_ss2022);
    build_options.addOption(bool, "with_grpc", with_grpc);
    build_options.addOption(bool, "with_xhttp", with_xhttp);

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
    config_module.addOptions("build_options", build_options);

    const core_module = b.addModule("virm", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .strip = strip,
        .link_libc = link_libc,
    });
    core_module.addOptions("build_options", build_options);

    switch (tls_mode) {
        .@"mbedtls-static" => {
            if (b.lazyDependency("mbedtls", .{})) |mbedtls_dep| {
                const mbedtls_mod = b.createModule(.{
                    .target = target,
                    .optimize = optimize,
                    .strip = strip,
                    .link_libc = true,
                });
                mbedtls_mod.addIncludePath(b.path("vendor"));
                mbedtls_mod.addIncludePath(mbedtls_dep.path("include"));
                mbedtls_mod.addIncludePath(mbedtls_dep.path("library"));
                mbedtls_mod.addCSourceFiles(.{
                    .root = mbedtls_dep.path("library"),
                    .files = &mbedtls_c_files,
                    .flags = &.{
                        "-DMBEDTLS_CONFIG_FILE=<mbedtls_config.h>",
                        "-std=c99",
                        "-ffunction-sections",
                        "-fdata-sections",
                    },
                });
                const mbedtls_lib = b.addLibrary(.{
                    .name = "mbedtls",
                    .linkage = .static,
                    .root_module = mbedtls_mod,
                });
                core_module.linkLibrary(mbedtls_lib);

                const translate_c = b.addTranslateC(.{
                    .root_source_file = b.path("vendor/mbedtls_all.h"),
                    .target = target,
                    .optimize = optimize,
                    .link_libc = true,
                });
                translate_c.addIncludePath(b.path("vendor"));
                translate_c.addIncludePath(mbedtls_dep.path("include"));
                translate_c.defineCMacro("MBEDTLS_CONFIG_FILE", "<mbedtls_config.h>");
                core_module.addImport("mbedtls_c", translate_c.createModule());
            }
        },
        .@"mbedtls-system" => {
            core_module.linkSystemLibrary("mbedtls", .{});
            core_module.linkSystemLibrary("mbedx509", .{});
            core_module.linkSystemLibrary("mbedcrypto", .{});

            const translate_c = b.addTranslateC(.{
                .root_source_file = b.path("vendor/mbedtls_all.h"),
                .target = target,
                .optimize = optimize,
                .link_libc = true,
            });
            core_module.addImport("mbedtls_c", translate_c.createModule());
        },
        .none => {},
    }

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
    tests_module.addOptions("build_options", build_options);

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
