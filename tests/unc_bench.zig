//! Benchmark for unc: times transfers over 127.0.0.1. Not a test; prints numbers.
//!
//!   zig build bench             256 MiB
//!   zig build bench -- 1024     1 GiB
//! Directly:  unc_bench PATH_TO_UNC [MIB]
//!
//! Times are the sender's wall clock, process start included. Source and
//! destination are in a temp directory (TMPDIR, else /tmp), so the numbers
//! depend on that disk and on the page cache.

const std = @import("std");
const c = std.c;
const Io = std.Io;
const Dir = std.Io.Dir;
const mem = std.mem;
const Allocator = mem.Allocator;

extern "c" fn execv(path: [*:0]const u8, argv: [*:null]const ?[*:0]const u8) c_int;
extern "c" fn mkdtemp(template: [*:0]u8) ?[*:0]u8;

var io: Io = undefined;
var unc_path: [:0]const u8 = undefined;

fn nowMs() i64 {
    return Io.Timestamp.now(io, .awake).toMilliseconds();
}

fn sleepMs(ms: i64) void {
    io.sleep(Io.Duration.fromMilliseconds(ms), .awake) catch {};
}

fn fail(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("bench: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}

/// fork + execv `unc ARGS...`, stdout and stderr to out_path; returns the pid
fn spawn(a: Allocator, args: []const []const u8, out_path: []const u8) !c.pid_t {
    const argv = try a.allocSentinel(?[*:0]const u8, args.len + 1, null);
    argv[0] = unc_path.ptr;
    for (args, 1..) |s, i| argv[i] = (try a.dupeSentinel(u8, s, 0)).ptr;

    const f = try Dir.cwd().createFile(io, out_path, .{ .read = true });
    defer f.close(io);

    const pid = c.fork();
    if (pid < 0) return error.ForkFailed;
    if (pid == 0) {
        _ = c.dup2(f.handle, 1);
        _ = c.dup2(f.handle, 2);
        _ = execv(argv[0].?, argv.ptr);
        c._exit(127);
    }
    return pid;
}

/// waits for the process; true if it exited with 0
fn waitOk(pid: c.pid_t) bool {
    var status: c_int = 0;
    _ = c.waitpid(pid, &status, 0);
    const s: u32 = @bitCast(status);
    return s & 0x7f == 0 and (s >> 8) & 0xff == 0;
}

fn readFile(a: Allocator, p: []const u8) []const u8 {
    return Dir.cwd().readFileAlloc(io, p, a, .unlimited) catch "";
}

/// one transfer: start a receiver, time the sender, check the result
fn one(a: Allocator, root: []const u8, label: []const u8, name: []const u8, data: []const u8) !void {
    const src = try a.print("{s}/src/{s}", .{ root, name });
    const dst_dir = try a.print("{s}/dst", .{root});
    try Dir.cwd().writeFile(io, .{ .sub_path = src, .data = data });

    const recv_out = try a.print("{s}/recv.out", .{root});
    const recv = try spawn(a, &.{ "recv", dst_dir }, recv_out);
    const deadline = nowMs() + 10_000;
    while (!mem.containsAtLeast(u8, readFile(a, recv_out), 1, "listening")) {
        if (nowMs() > deadline) fail("receiver did not start: {s}", .{readFile(a, recv_out)});
        sleepMs(10);
    }

    const send_out = try a.print("{s}/send.out", .{root});
    const t0 = nowMs();
    const send = try spawn(a, &.{ "send", "127.0.0.1", "10224", src }, send_out);
    const send_ok = waitOk(send);
    const ms = nowMs() - t0;
    const recv_ok = waitOk(recv);
    if (!send_ok or !recv_ok) fail("{s}: transfer failed\nsender: {s}\nreceiver: {s}", .{ label, readFile(a, send_out), readFile(a, recv_out) });

    const got = readFile(a, try a.print("{s}/{s}", .{ dst_dir, name }));
    if (!mem.eql(u8, got, data)) fail("{s}: the received file differs", .{label});

    const mib = @as(f64, @floatFromInt(data.len)) / (1024.0 * 1024.0);
    const secs = @as(f64, @floatFromInt(@max(ms, 1))) / 1000.0;
    std.debug.print("{s:<34} {d:>8.1} MiB  {d:>7.3} s  {d:>8.1} MiB/s\n", .{ label, mib, secs, mib / secs });
}

pub fn main(init: std.process.Init) !void {
    io = init.io;
    const a = init.arena.allocator();
    const args = try init.minimal.args.toSlice(a);
    if (args.len < 2 or args.len > 3) {
        std.debug.print("usage: unc_bench PATH_TO_UNC [MIB]\n", .{});
        std.process.exit(2);
    }
    unc_path = args[1];
    const mib: usize = if (args.len == 3) std.fmt.parseInt(usize, args[2], 10) catch fail("MIB must be a number", .{}) else 256;

    const tmp = if (c.getenv("TMPDIR")) |d| mem.span(d) else "/tmp";
    const template = try a.printSentinel("{s}/unc-bench-XXXXXX", .{mem.trimEnd(u8, tmp, "/")}, 0);
    const root = mem.span(mkdtemp(template.ptr) orelse fail("cannot create a temp directory under {s}", .{tmp}));
    defer Dir.cwd().deleteTree(io, root) catch {};
    try Dir.cwd().createDirPath(io, try a.print("{s}/src", .{root}));
    try Dir.cwd().createDirPath(io, try a.print("{s}/dst", .{root}));

    // pseudo-random data (xorshift64*), so nothing compresses or dedupes
    const data = try a.alloc(u8, mib << 20);
    var x: u64 = 0x9E3779B97F4A7C15;
    var i: usize = 0;
    while (i + 8 <= data.len) : (i += 8) {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        mem.writeInt(u64, data[i..][0..8], x *% 0x2545F4914F6CDD1D, .little);
    }

    std.debug.print("benchmark: {d} MiB over 127.0.0.1, sender wall clock (process start included), temp dir {s}\n", .{ mib, tmp });
    try one(a, root, "fresh transfer", "bench.bin", data);
    try one(a, root, "identical resend (hash only)", "bench.bin", data);
    data[data.len / 2] ^= 1;
    try one(a, root, "one byte changed in the middle", "bench.bin", data);
    try one(a, root, "fresh transfer, second file", "bench2.bin", data);
}
