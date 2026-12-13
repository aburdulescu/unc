const std = @import("std");
const builtin = @import("builtin");

pub fn build(b: *std.Build) void {
    comptime {
        const needed = "0.17.0";
        const current = builtin.zig_version;
        const needed_vers = std.SemanticVersion.parse(needed) catch unreachable;
        if (current.order(needed_vers) != .eq) {
            @compileError("Your zig version is not supported, need version " ++ needed);
        }
    }

    const targets = [_]std.Target.Query{
        // linux
        .{ .os_tag = .linux, .cpu_arch = .x86_64, .abi = .musl },
        .{ .os_tag = .linux, .cpu_arch = .aarch64, .abi = .musl },
        .{ .os_tag = .linux, .cpu_arch = .aarch64_be, .abi = .musl },
        .{ .os_tag = .linux, .cpu_arch = .arm, .abi = .musleabihf },
        .{ .os_tag = .linux, .cpu_arch = .thumb, .abi = .musleabihf },
        .{ .os_tag = .linux, .cpu_arch = .powerpc, .abi = .musleabi },
        .{ .os_tag = .linux, .cpu_arch = .powerpc64, .abi = .musl },
        .{ .os_tag = .linux, .cpu_arch = .powerpc64le, .abi = .musl },
        .{ .os_tag = .linux, .cpu_arch = .riscv32, .abi = .musl },
        .{ .os_tag = .linux, .cpu_arch = .riscv64, .abi = .musl },

        // bsd
        .{ .os_tag = .freebsd, .cpu_arch = .x86_64, .abi = .none },
        .{ .os_tag = .freebsd, .cpu_arch = .aarch64, .abi = .none },
        .{ .os_tag = .netbsd, .cpu_arch = .x86_64, .abi = .none },
        .{ .os_tag = .netbsd, .cpu_arch = .aarch64, .abi = .none },
        .{ .os_tag = .netbsd, .cpu_arch = .riscv64, .abi = .none },
        .{ .os_tag = .openbsd, .cpu_arch = .x86_64, .abi = .none },
        .{ .os_tag = .openbsd, .cpu_arch = .aarch64, .abi = .none },
        .{ .os_tag = .openbsd, .cpu_arch = .riscv64, .abi = .none },

        // macos
        .{ .os_tag = .macos, .cpu_arch = .x86_64, .abi = .none },
        .{ .os_tag = .macos, .cpu_arch = .aarch64, .abi = .none },
    };

    for (targets) |target_query| {
        const target = b.resolveTargetQuery(target_query);

        const exe = b.addExecutable(.{
            .name = b.fmt("unc-{s}-{s}", .{ @tagName(target_query.os_tag.?), @tagName(target_query.cpu_arch.?) }),
            .root_module = b.createModule(.{
                .target = target,
                .optimize = .fast,
                .link_libc = true,
                .strip = true,
            }),
        });

        exe.root_module.addCSourceFile(.{
            .file = b.path("unc.c"),
            .flags = &[_][]const u8{
                "-Wall",
                "-Wextra",
                "-Wshadow",
                "-Werror",
                "-Wpedantic",
                "-Wformat=2",
                "-Wvla",
                "-Wnull-dereference",
                "-Wstrict-prototypes",
                "-Wmissing-prototypes",
                "-Wold-style-definition",
                "-Wundef",
                "-Wwrite-strings",
                "-Wpointer-arith",
                "-Wswitch-enum",
                "-Wimplicit-fallthrough",
                "-Wdouble-promotion",
                "-Wfloat-equal",
                "-Wconversion",
                "-Wformat-signedness",
                "-D_FORTIFY_SOURCE=2",
                "-fstack-protector-strong",
                "-D_POSIX_C_SOURCE=200809L",
                "-std=c99",
            },
        });

        b.installArtifact(exe);
    }
}
