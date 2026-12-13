const std = @import("std");
const builtin = @import("builtin");

// zig build                                  all targets
// zig build -Dtarget=linux-arm               one target
// zig build -Dtarget=linux-arm,macos-aarch64 several (comma separated)
// zig build -Dtarget=native                  the machine you are on, named "unc"
// zig build -Dtarget=list                    print the target names and stop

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

const c_flags = [_][]const u8{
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
};

// "linux-arm", "macos-aarch64", ...: the same names as the output files without "unc-"
fn targetName(b: *std.Build, q: std.Target.Query) []const u8 {
    return b.fmt("{s}-{s}", .{ @tagName(q.os_tag.?), @tagName(q.cpu_arch.?) });
}

fn addExecutable(b: *std.Build, name: []const u8, target_query: std.Target.Query) void {
    const exe = b.addExecutable(.{
        .name = name,
        .root_module = b.createModule(.{
            .target = b.resolveTargetQuery(target_query),
            .optimize = .fast,
            .link_libc = true,
            .strip = true,
        }),
    });
    exe.root_module.addCSourceFile(.{ .file = b.path("unc.c"), .flags = &c_flags });
    b.installArtifact(exe);
}

fn printTargets(b: *std.Build) void {
    std.debug.print("targets (use with -Dtarget=NAME[,NAME...]):\n  native\n", .{});
    for (targets) |q| std.debug.print("  {s}\n", .{targetName(b, q)});
}

pub fn build(b: *std.Build) void {
    comptime {
        const needed = "0.17.0";
        const current = builtin.zig_version;
        const needed_vers = std.SemanticVersion.parse(needed) catch unreachable;
        if (current.order(needed_vers) != .eq) {
            @compileError("Your zig version is not supported, need version " ++ needed);
        }
    }

    const selection = b.option(
        []const u8,
        "target",
        "comma-separated targets such as linux-arm,macos-aarch64; 'native' for this machine; 'list' to show all; default: all",
    );

    // no -Dtarget: build everything
    const sel = selection orelse {
        for (targets) |q| addExecutable(b, b.fmt("unc-{s}", .{targetName(b, q)}), q);
        return;
    };

    if (std.mem.eql(u8, sel, "list")) {
        printTargets(b);
        return;
    }

    var it = std.mem.tokenizeScalar(u8, sel, ',');
    while (it.next()) |want| {
        if (std.mem.eql(u8, want, "native")) {
            addExecutable(b, "unc", .{}); // empty query = the host
            continue;
        }
        var found = false;
        for (targets) |q| {
            if (std.mem.eql(u8, want, targetName(b, q))) {
                addExecutable(b, b.fmt("unc-{s}", .{want}), q);
                found = true;
                break;
            }
        }
        if (!found) {
            std.debug.print("error: unknown target '{s}'\n", .{want});
            printTargets(b);
            std.process.exit(1);
        }
    }
}
