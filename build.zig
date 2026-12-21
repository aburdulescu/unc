const std = @import("std");
const builtin = @import("builtin");

// zig build                                  native target, named "unc"
// zig build -Dtarget=linux-arm               one target
// zig build -Dtarget=linux-arm,macos-aarch64 several (comma separated)
// zig build -Dtarget=all                     all supported targets
// zig build -Dtarget=list                    print the target names and stop
// zig build dist -Ddist-version=0.1.0         a release in zig-out/dist (see addDist)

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
    "-std=c99",
};

// c_flags without -D_FORTIFY_SOURCE, which needs optimisation: for debug builds (tests)
const debug_c_flags = blk: {
    var out: [c_flags.len][]const u8 = undefined;
    var n: usize = 0;
    for (c_flags) |f| {
        if (std.mem.startsWith(u8, f, "-D_FORTIFY_SOURCE")) continue;
        out[n] = f;
        n += 1;
    }
    const final = out[0..n].*;
    break :blk final;
};

// Four separate steps, each with its own flags after --:
//   zig build unit                       tests/unit_check.c: parsers, names and the
//                                        resume model, fuzzed directly; cached: reruns
//                                        only when unc.c or unit_check.c change
//   zig build unit -Dunit-force          run it anyway, with its output
//   zig build e2e                        tests/unc_test.zig against a real unc:
//   zig build e2e -- -k resume --keep    transfers, hostile peers, interruptions;
//                                        always runs
//   zig build fuzz                       tests/unc_fuzz.zig: random sessions and
//   zig build fuzz -- --cases 5000       replies through the real sockets; always runs
//   zig build bench                      tests/unc_bench.zig: timed transfers with an
//   zig build bench -- 1024              optimised unc (MiB, default 256)
// unit, e2e and fuzz build their C code with the system cc and ASan + UBSan (zig's own
// compiler has no ASan); -Dtest-cc=clang picks another compiler (default: cc).
fn addTests(b: *std.Build) void {
    const host = b.graph.host;
    const cc = b.option([]const u8, "test-cc", "C compiler for the ASan/UBSan test builds (default: cc)") orelse "cc";

    // unit
    const unit = sanitizedBuild(b, cc, "tests/unit_check.c", "unit_check-asan");
    const run_unit = std.Build.Step.Run.create(b, "run unit_check");
    run_unit.addFileArg(unit);
    setSanitizerEnv(run_unit);
    const unit_force = b.option(bool, "unit-force", "run unit even if unc.c and unit_check.c did not change, and show its output") orelse false;
    if (unit_force) {
        run_unit.has_side_effects = true; // never cached; output shown, a non-zero exit fails the step
    } else {
        run_unit.expectExitCode(0); // a checked run is cached by zig; output shown only on failure
    }
    b.step("unit", "unit_check.c with ASan + UBSan: parsers, names, resume model").dependOn(&run_unit.step);

    // e2e and fuzz: Zig programs that run the same sanitized unc
    const unc = sanitizedBuild(b, cc, "unc.c", "unc-asan");
    const run_e2e = runAgainstUnc(b, "unc_test", "tests/unc_test.zig", unc);
    b.step("e2e", "end-to-end tests with ASan + UBSan (after --: -k NAME, --keep)").dependOn(&run_e2e.step);
    const run_fuzz = runAgainstUnc(b, "unc_fuzz", "tests/unc_fuzz.zig", unc);
    b.step("fuzz", "fuzzing through the sockets with ASan + UBSan (after --: -k NAME, --cases N, --seed S, --case K, --keep)").dependOn(&run_fuzz.step);

    // bench: the same flags as the release targets
    const unc_fast = b.addExecutable(.{
        .name = "unc-bench",
        .root_module = b.createModule(.{ .target = host, .optimize = .safe, .link_libc = true }),
    });
    unc_fast.root_module.addCSourceFile(.{ .file = b.path("unc.c"), .flags = &c_flags });
    const bench = b.addExecutable(.{
        .name = "unc_bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/unc_bench.zig"),
            .target = host,
            .optimize = .safe,
            .link_libc = true,
        }),
    });
    const run_bench = b.addRunArtifact(bench);
    run_bench.addArtifactArg(unc_fast);
    run_bench.addPassthruArgs(); // zig build bench -- MIB
    run_bench.has_side_effects = true;
    b.step("bench", "time transfers with an optimised unc (after --: MIB, default 256)").dependOn(&run_bench.step);
}

/// builds the Zig program at `root` and runs it with the unc at `unc` as its first
/// argument, then the arguments after --; always runs, never cached
fn runAgainstUnc(b: *std.Build, name: []const u8, root: []const u8, unc: std.Build.LazyPath) *std.Build.Step.Run {
    const exe = b.addExecutable(.{
        .name = name,
        .root_module = b.createModule(.{
            .root_source_file = b.path(root),
            .target = b.graph.host,
            .optimize = .debug,
            .link_libc = true,
        }),
    });
    const run = b.addRunArtifact(exe);
    run.addFileArg(unc);
    run.addPassthruArgs();
    setSanitizerEnv(run);
    run.has_side_effects = true;
    return run;
}

/// `cc DEBUG_FLAGS -g -fsanitize=address,undefined SRC -o NAME`, cached by zig;
/// unc.c and xxhash.h are declared as inputs because unit_check.c includes them
fn sanitizedBuild(b: *std.Build, cc: []const u8, src: []const u8, name: []const u8) std.Build.LazyPath {
    const cmd = b.addSystemCommand(&.{cc});
    cmd.addArgs(&debug_c_flags);
    cmd.addArgs(&.{
        "-Wno-unknown-warning-option", // an older clang lacks -Wformat-signedness: skip it, don't fail
        "-g",
        "-fno-omit-frame-pointer",
        "-fsanitize=address,undefined",
    });
    cmd.addFileArg(b.path(src));
    cmd.addFileInput(b.path("unc.c"));
    cmd.addFileInput(b.path("xxhash.h"));
    cmd.addArg("-o");
    return cmd.addOutputFileArg(name);
}

fn setSanitizerEnv(run: *std.Build.Step.Run) void {
    // unc does not free by design (short-lived process), so no leak reports
    run.setEnvironmentVariable("ASAN_OPTIONS", "detect_leaks=0");
    run.setEnvironmentVariable("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1");
}

// The release, in zig-out/dist:
//   unc.c                    one file: unc.c with xxhash.h pasted in; builds with cc alone
//   unc-VERSION-OS-ARCH      ReleaseSafe binaries for dist_targets, statically linked on Linux
//                            (unc-OS-ARCH without -Ddist-version)
//   LICENSE, LICENSE-xxhash  unc's MIT license and xxHash's BSD license (needed with binaries)
//   readme.txt
//   SHA256SUMS               check with: sha256sum -c SHA256SUMS (or shasum -a 256 -c)
// The single unc.c is also compiled on its own (with every warning flag) as a check.
const dist_targets = [_]std.Target.Query{
    .{ .os_tag = .linux, .cpu_arch = .x86_64, .abi = .musl },
    .{ .os_tag = .linux, .cpu_arch = .aarch64, .abi = .musl },
    .{ .os_tag = .linux, .cpu_arch = .arm, .abi = .musleabihf },
    .{ .os_tag = .macos, .cpu_arch = .x86_64, .abi = .none },
    .{ .os_tag = .macos, .cpu_arch = .aarch64, .abi = .none },
};

fn addDist(b: *std.Build) void {
    // without it: unc-OS-ARCH file names, and unc -version says unc.c's default, dev
    const version_opt = b.option([]const u8, "dist-version", "release version, semver such as 0.1.0: in the file names and in unc -version");
    // semver allows only digits, letters, '.', '-' and '+': safe in a C string and in file names
    if (version_opt) |v| {
        _ = std.SemanticVersion.parse(v) catch
            std.debug.panic("-Ddist-version: \"{s}\" is not a semantic version such as 0.1.0 (no leading v)", .{v});
    }
    const version = version_opt orelse "dev";
    // c_flags plus -DUNC_VERSION="VERSION"; the quotes are part of the macro, no shell is involved
    const dist_flags = std.mem.concat(b.allocator, []const u8, &.{ &c_flags, &.{b.fmt("-DUNC_VERSION=\"{s}\"", .{version})} }) catch @panic("OOM");
    const dist = b.step("dist", "release files in zig-out/dist: one-file unc.c, binaries, licenses, SHA256SUMS");
    const dir: std.Build.InstallDir = .{ .custom = "dist" };

    const tool = b.addExecutable(.{
        .name = "dist",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/dist.zig"),
            .target = b.graph.host,
            .optimize = .safe,
        }),
    });

    // SHA256SUMS over everything below, by release name
    const sums = b.addRunArtifact(tool);
    sums.addArg("sums");
    const sums_out = sums.addOutputFileArg("SHA256SUMS");

    // one-file unc.c
    const amalgamate = b.addRunArtifact(tool);
    amalgamate.addArg("amalgamate");
    amalgamate.addFileArg(b.path("unc.c"));
    amalgamate.addFileArg(b.path("xxhash.h"));
    amalgamate.addArg(version);
    const single = amalgamate.addOutputFileArg("unc.c");
    dist.dependOn(&b.addInstallFileWithDir(single, dir, "unc.c").step);
    sums.addPrefixedFileArg("unc.c=", single);

    // check: it builds alone, from a directory without xxhash.h (with c_flags only:
    // its version comes from the file itself)
    const check = b.addExecutable(.{
        .name = "unc-single-file-check",
        .root_module = b.createModule(.{ .target = b.graph.host, .optimize = .safe, .link_libc = true }),
    });
    check.root_module.addCSourceFile(.{ .file = single, .flags = &c_flags });
    dist.dependOn(&check.step);

    // licenses and readme
    const license_xxhash = b.addRunArtifact(tool);
    license_xxhash.addArg("license");
    license_xxhash.addFileArg(b.path("xxhash.h"));
    const license_xxhash_out = license_xxhash.addOutputFileArg("LICENSE-xxhash");
    dist.dependOn(&b.addInstallFileWithDir(license_xxhash_out, dir, "LICENSE-xxhash").step);
    sums.addPrefixedFileArg("LICENSE-xxhash=", license_xxhash_out);
    for ([_][]const u8{ "LICENSE", "readme.txt" }) |name| {
        dist.dependOn(&b.addInstallFileWithDir(b.path(name), dir, name).step);
        sums.addPrefixedFileArg(b.fmt("{s}=", .{name}), b.path(name));
    }

    // binaries
    for (dist_targets) |q| {
        const name = if (version_opt) |v| b.fmt("unc-{s}-{s}", .{ v, targetName(b, q) }) else b.fmt("unc-{s}", .{targetName(b, q)});
        const exe = b.addExecutable(.{
            .name = "unc",
            .root_module = b.createModule(.{
                .target = b.resolveTargetQuery(q),
                .optimize = .safe,
                .link_libc = true,
                .strip = true,
            }),
        });
        exe.root_module.addCSourceFile(.{ .file = b.path("unc.c"), .flags = dist_flags });
        dist.dependOn(&b.addInstallArtifact(exe, .{
            .dest_dir = .{ .override = dir },
            .dest_sub_path = name,
        }).step);
        sums.addPrefixedFileArg(b.fmt("{s}=", .{name}), exe.getEmittedBin());
    }

    dist.dependOn(&b.addInstallFileWithDir(sums_out, dir, "SHA256SUMS").step);
}

// "linux-arm", "macos-aarch64", ...: the same names as the output files without "unc-"
fn targetName(b: *std.Build, q: std.Target.Query) []const u8 {
    return b.fmt("{s}-{s}", .{ @tagName(q.os_tag.?), @tagName(q.cpu_arch.?) });
}

fn addExecutable(b: *std.Build, name: []const u8, target_query: std.Target.Query) void {
    const exe = b.addExecutable(.{
        .name = name,
        .root_module = b.createModule(.{
            .target = b.resolveTargetQuery(target_query),
            .optimize = .safe,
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

    addTests(b);
    addDist(b);

    const selection = b.option(
        []const u8,
        "target",
        "comma-separated targets such as linux-arm,macos-aarch64; 'native' for this machine; 'all' for all supported targets; 'list' to show all; default: native",
    );

    // no -Dtarget: build native
    const sel = selection orelse {
        addExecutable(b, "unc", .{});
        return;
    };

    if (std.mem.eql(u8, sel, "list")) {
        printTargets(b);
        return;
    }

    // build all
    if (std.mem.eql(u8, sel, "all")) {
        for (targets) |q| addExecutable(b, b.fmt("unc-{s}", .{targetName(b, q)}), q);
        return;
    }

    var it = std.mem.tokenizeScalar(u8, sel, ',');
    while (it.next()) |want| {
        if (std.mem.eql(u8, want, "native")) {
            addExecutable(b, "unc", .{});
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
