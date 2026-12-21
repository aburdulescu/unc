//! Release helper for `zig build dist`; not part of unc.
//!
//!   dist amalgamate UNC_C XXHASH_H VERSION OUT
//!                                        unc.c with xxhash.h pasted in place of its
//!                                        #include line, so it builds as one file, and
//!                                        its default UNC_VERSION "0.0.0-dev" set to VERSION
//!   dist license XXHASH_H OUT            xxHash's license: the header's first comment
//!   dist sums OUT NAME=PATH...           SHA256SUMS, in the format `sha256sum -c` and
//!                                        `shasum -a 256 -c` read

const std = @import("std");
const mem = std.mem;
const Io = std.Io;
const Dir = std.Io.Dir;
const Allocator = mem.Allocator;

fn fail(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("dist: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}

fn readAll(io: Io, a: Allocator, p: []const u8) []u8 {
    return Dir.cwd().readFileAlloc(io, p, a, .unlimited) catch |err| fail("cannot read {s}: {s}", .{ p, @errorName(err) });
}

fn writeAll(io: Io, p: []const u8, data: []const u8) void {
    Dir.cwd().writeFile(io, .{ .sub_path = p, .data = data }) catch |err| fail("cannot write {s}: {s}", .{ p, @errorName(err) });
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const a = init.arena.allocator();
    const args = try init.minimal.args.toSlice(a);
    if (args.len < 2) fail("usage: dist amalgamate|license|sums ...", .{});
    const cmd = args[1];

    if (mem.eql(u8, cmd, "amalgamate")) {
        if (args.len != 6) fail("usage: dist amalgamate UNC_C XXHASH_H VERSION OUT", .{});
        const unc_in = readAll(io, a, args[2]);
        const xxh = readAll(io, a, args[3]);
        const version = args[4];

        // the version: the one default definition becomes the release's
        const dev = "\n#define UNC_VERSION \"0.0.0-dev\"\n";
        const v_at = mem.find(u8, unc_in, dev) orelse fail("{s} has no #define UNC_VERSION \"0.0.0-dev\" line", .{args[2]});
        if (mem.find(u8, unc_in[v_at + dev.len - 1 ..], dev) != null) fail("{s} defines UNC_VERSION \"0.0.0-dev\" more than once", .{args[2]});
        const unc = try mem.concat(a, u8, &.{ unc_in[0 .. v_at + 1], "#define UNC_VERSION \"", version, "\"\n", unc_in[v_at + dev.len ..] });

        // the include must be a line of its own, and there must be exactly one
        const line = "\n#include \"xxhash.h\"\n";
        const at = mem.find(u8, unc, line) orelse fail("{s} has no #include \"xxhash.h\" line", .{args[2]});
        if (mem.find(u8, unc[at + line.len - 1 ..], line) != null) // - 1: the next line starts at our '\n'
            fail("{s} includes xxhash.h more than once", .{args[2]});

        const out = try mem.concat(a, u8, &.{
            unc[0 .. at + 1],
            "// ---- xxhash.h (BSD 2-Clause, see its license below), pasted in by zig build dist ----\n",
            xxh,
            if (mem.endsWith(u8, xxh, "\n")) "" else "\n",
            "// ---- end of xxhash.h ----\n",
            unc[at + line.len ..],
        });
        writeAll(io, args[5], out);
        return;
    }

    if (mem.eql(u8, cmd, "license")) {
        if (args.len != 4) fail("usage: dist license XXHASH_H OUT", .{});
        const xxh = readAll(io, a, args[2]);
        const start = mem.find(u8, xxh, "/*") orelse fail("{s} has no comment", .{args[2]});
        const len = mem.find(u8, xxh[start..], "*/") orelse fail("{s}: unterminated comment", .{args[2]});
        const text = xxh[start .. start + len + 2];
        if (mem.find(u8, text, "License") == null) fail("the first comment of {s} is not its license", .{args[2]});
        writeAll(io, args[3], try mem.concat(a, u8, &.{ text, "\n" }));
        return;
    }

    if (mem.eql(u8, cmd, "sums")) {
        if (args.len < 4) fail("usage: dist sums OUT NAME=PATH...", .{});
        var out: std.ArrayList(u8) = .empty;
        for (args[3..]) |arg| {
            const eq = mem.findScalar(u8, arg, '=') orelse fail("expected NAME=PATH, got {s}", .{arg});
            const data = readAll(io, a, arg[eq + 1 ..]);
            var digest: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(data, &digest, .{});
            const hex = std.fmt.bytesToHex(digest, .lower);
            try out.print(a, "{s}  {s}\n", .{ &hex, arg[0..eq] });
        }
        writeAll(io, args[2], out.items);
        return;
    }

    fail("unknown command {s}", .{cmd});
}
