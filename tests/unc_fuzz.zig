//! Fuzzing unc through the real sockets, in Zig (0.17). unit_check.c fuzzes the
//! parsers directly; this checks that the processes as a whole never crash, hang,
//! trip a sanitizer, or write anything they should not:
//!   fuzz/receiver_with_mutated_sessions  a real receiver gets valid sessions
//!                                        with 1 to 3 random changes each
//!   fuzz/sender_with_hostile_replies     a real sender gets random replies from
//!                                        a fake receiver (half as many cases)
//!
//!   zig build fuzz                              200 cases, seed 1592590337
//!   zig build fuzz -- --cases 5000 --seed 7     longer, another seed
//!   zig build fuzz -- -k receiver --seed S --case K
//!                                               reproduce one failure (printed on failure)
//! Directly:  unc_fuzz PATH_TO_UNC [-k SUBSTRING] [--cases N] [--seed S] [--case K] [--keep]
//! The code shared with the end-to-end tests is in common.zig.

const std = @import("std");
const common = @import("common.zig");
const c = std.c;
const mem = std.mem;
const Dir = std.Io.Dir;

var fuzz_cases: u32 = 200;
var fuzz_seed: u64 = 0x5EED0001;
var fuzz_only_case: ?u32 = null;

const CHUNK = common.CHUNK;
const Case = common.Case;
const Client = common.Client;
const DONE = common.DONE;
const ERROR = common.ERROR;
const HAVE = common.HAVE;
const PORT = common.PORT;
const Receiver = common.Receiver;
const RunOptions = common.RunOptions;
const T = common.T;
const Test = common.Test;
const acceptWithin = common.acceptWithin;
const frameOf = common.frameOf;
const hasControlChar = common.hasControlChar;
const hdr = common.hdr;
const listenOn = common.listenOn;
const mChunk = common.mChunk;
const mFile = common.mFile;
const mHandshake = common.mHandshake;
const mStart = common.mStart;
const nextInt = common.nextInt;
const nowMs = common.nowMs;
const putU32 = common.putU32;
const putU64 = common.putU64;
const recvFrame = common.recvFrame;
const runTests = common.runTests;
const sanitizerReport = common.sanitizerReport;
const sendAll = common.sendAll;
const spawn = common.spawn;
const tail = common.tail;
const waitReadable = common.waitReadable;

/// HANDSHAKE, FILE, START(0) and the chunks of a small random file (1 KiB chunks)
fn validSession(t: *Case, name: []const u8) !std.ArrayList([]u8) {
    const cl: u32 = 1024;
    const data = try t.rand(t.below(5000));
    var msgs: std.ArrayList([]u8) = .empty;
    try msgs.append(t.a, try mHandshake(t.a, .{}));
    try msgs.append(t.a, try mFile(t.a, data.len, cl, name, ""));
    try msgs.append(t.a, try mStart(t.a, 0));
    var off: usize = 0;
    var i: u64 = 0;
    while (off < data.len) : ({
        off += cl;
        i += 1;
    }) {
        try msgs.append(t.a, try mChunk(t.a, i, data[off..@min(data.len, off + cl)], null));
    }
    return msgs;
}

/// one random change to a session: flip a bit, rewrite a length, cut, drop,
/// insert or swap messages, or replace everything with noise
fn mutate(t: *Case, msgs: *std.ArrayList([]u8)) !void {
    if (msgs.items.len == 0) {
        try msgs.append(t.a, try t.rand(t.below(256)));
        return;
    }
    const k = t.below(msgs.items.len);
    const m = msgs.items[k];
    switch (t.below(8)) {
        0, 1 => if (m.len > 0) {
            m[t.below(m.len)] ^= @as(u8, 1) << @intCast(t.below(8));
        },
        2 => if (m.len >= 5) {
            const choices = [_]u32{ 0, 1, @intCast(m.len - 5 + 1), @intCast(m.len - 5 -| 1), 0xFFFFFFFF, 64 << 20, @truncate(t.next()) };
            mem.writeInt(u32, m[1..5], choices[t.below(choices.len)], .little);
        },
        3 => {
            msgs.items[k] = m[0..t.below(m.len + 1)];
        },
        4 => {
            _ = msgs.orderedRemove(k);
        },
        5 => try msgs.insert(t.a, k, try frameOf(t.a, @truncate(t.below(12)), try t.rand(t.below(64)))),
        6 => {
            const j = t.below(msgs.items.len);
            msgs.items[k] = msgs.items[j];
            msgs.items[j] = m;
        },
        else => {
            msgs.clearRetainingCapacity();
            try msgs.append(t.a, try t.rand(t.below(512)));
        },
    }
}

/// every entry in dir must be a regular file with a clean name
fn checkFuzzDir(t: *Case, dir: []const u8, case: u32) !void {
    for (try t.listDir(dir)) |n| {
        if (hasControlChar(n)) return t.fail("case {d} (seed {d}): created a name with control characters", .{ case, fuzz_seed });
        const p = try t.path("{s}/{s}", .{ dir, n });
        const st = Dir.cwd().statFile(common.io, p, .{ .follow_symlinks = false }) catch continue;
        if (st.kind != .file) return t.fail("case {d} (seed {d}): created {s}, which is not a regular file", .{ case, fuzz_seed, n });
    }
}

fn caseSeed(case: u32) u64 {
    return (fuzz_seed *% 0x9E3779B97F4A7C15 +% case) | 1;
}

fn receiver_with_mutated_sessions(t: *Case) anyerror!void {
    var case: u32 = 0;
    while (case < fuzz_cases) : (case += 1) {
        if (fuzz_only_case) |only| if (case != only) continue;
        t.rng = caseSeed(case);
        const dir = try t.path("{s}/fz-{d}", .{ t.root, case });
        try Dir.cwd().createDirPath(common.io, dir);
        var msgs = try validSession(t, "fz.bin");
        const n_mut = 1 + t.below(3);
        for (0..n_mut) |_| try mutate(t, &msgs);

        var r = try Receiver.start(t, dir, null);
        defer r.kill();
        var cl = try Client.connect(t);
        for (msgs.items) |m| {
            if (!sendAll(cl.fd, m)) break;
        }
        cl.close();
        const f = try r.finish(t, 10_000);
        if (f.exit.isTimeout()) return t.fail("case {d} (seed {d}): the receiver hung after the client closed", .{ case, fuzz_seed });
        if (f.exit.crashed()) return t.fail("case {d} (seed {d}): the receiver crashed ({s}):\n{s}", .{ case, fuzz_seed, f.exit.describe(t.a), tail(f.err, 400) });
        try checkFuzzDir(t, dir, case);
    }
    // nothing may appear outside the per-case directories
    for (try t.listDir(t.root)) |n| {
        if (mem.startsWith(u8, n, "fz-") or mem.startsWith(u8, n, "recv-")) continue;
        if (mem.eql(u8, n, "src") or mem.eql(u8, n, "dst")) continue;
        return t.fail("file written outside the case directories: {s}", .{n});
    }
}

/// reads and discards whatever the sender sends, until it closes or `ms` pass
fn drain(fd: c_int, ms: i64) void {
    const deadline = nowMs() + ms;
    var buf: [65536]u8 = undefined;
    while (nowMs() < deadline) {
        if (!waitReadable(fd, 50)) continue;
        const n = c.recv(fd, &buf, buf.len, 0);
        if (n <= 0) return;
    }
}

/// a reply a hostile receiver might send after FILE
fn hostileReply(t: *Case, file_payload: []const u8) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    const num_chunks: u64 = if (file_payload.len >= 12) blk: {
        const size = mem.readInt(u64, file_payload[0..8], .little);
        const cl = mem.readInt(u32, file_payload[8..12], .little);
        break :blk if (cl == 0) 0 else (size + cl - 1) / cl;
    } else 0;
    switch (t.below(6)) {
        0 => { // HAVE with a random count of random hashes, maybe followed by DONE
            const n: u32 = @intCast(t.below(num_chunks + 3));
            var p: std.ArrayList(u8) = .empty;
            try putU32(&p, t.a, n);
            for (0..n) |_| try putU64(&p, t.a, t.next());
            try out.append(t.a, try frameOf(t.a, HAVE, p.items));
            if (t.below(2) == 0) try out.append(t.a, try frameOf(t.a, DONE, ""));
        },
        1 => { // HAVE whose count disagrees with its length
            var p: std.ArrayList(u8) = .empty;
            try putU32(&p, t.a, @truncate(t.next()));
            try p.appendSlice(t.a, try t.rand(t.below(40)));
            try out.append(t.a, try frameOf(t.a, HAVE, p.items));
        },
        2 => try out.append(t.a, try hdr(t.a, @truncate(t.below(12)), @truncate(t.next()))), // a header claiming anything
        3 => try out.append(t.a, try frameOf(t.a, @truncate(t.below(12)), try t.rand(t.below(300)))), // any kind, random payload
        4 => { // ERROR with random text, including control bytes
            const text = try t.rand(t.below(250));
            var p: std.ArrayList(u8) = .empty;
            try putU32(&p, t.a, @intCast(text.len));
            try p.appendSlice(t.a, text);
            try out.append(t.a, try frameOf(t.a, ERROR, p.items));
        },
        else => try out.append(t.a, try t.rand(t.below(64))), // noise
    }
    return out.items;
}

fn sender_with_hostile_replies(t: *Case) anyerror!void {
    const cases = @max(1, fuzz_cases / 2);
    var case: u32 = 0;
    while (case < cases) : (case += 1) {
        if (fuzz_only_case) |only| if (case != only) continue;
        t.rng = caseSeed(case);
        const p = try t.writeSrc("fs.bin", try t.rand(t.below(2 * CHUNK)));
        const lfd = try listenOn(t, PORT);
        var sp = spawn(t, &.{ "send", "127.0.0.1", "10224", p }, try t.path("{s}/sender-{d}.out", .{ t.root, case })) catch |err| {
            _ = c.close(lfd);
            return err;
        };
        defer sp.kill();
        const fd = acceptWithin(t, lfd, 10_000) catch |err| {
            _ = c.close(lfd);
            return err;
        };
        _ = c.close(lfd);

        _ = recvFrame(t.a, fd); // HANDSHAKE
        const file = recvFrame(t.a, fd);
        for (try hostileReply(t, if (file) |f| f.payload else "")) |m| _ = sendAll(fd, m);
        drain(fd, 2_000);
        _ = c.close(fd);

        var e = sp.waitFor(15_000);
        if (e.isTimeout()) {
            sp.kill();
            e = .timeout;
        }
        const out = t.readFile(sp.out_path) orelse "";
        if (sanitizerReport(out)) |rep| return t.fail("case {d} (seed {d}): sanitizer report in sender:\n{s}", .{ case, fuzz_seed, rep });
        if (e.isTimeout()) return t.fail("case {d} (seed {d}): the sender hung after the receiver closed", .{ case, fuzz_seed });
        if (e.crashed()) return t.fail("case {d} (seed {d}): the sender crashed ({s}):\n{s}", .{ case, fuzz_seed, e.describe(t.a), tail(out, 400) });
        if (mem.findScalar(u8, out, 0x1b) != null) return t.fail("case {d} (seed {d}): the sender printed a raw escape byte", .{ case, fuzz_seed });
    }
}

// ---------------------------------------------------------------------------
// the list

const tests = [_]Test{
    T("fuzz/receiver_with_mutated_sessions", "", receiver_with_mutated_sessions),
    T("fuzz/sender_with_hostile_replies", "", sender_with_hostile_replies),
};

fn usage() noreturn {
    std.debug.print(
        \\usage: unc_fuzz PATH_TO_UNC [options]
        \\  -k SUBSTRING   only the fuzzers whose name contains SUBSTRING (receiver, sender)
        \\  --cases N      cases for the receiver; half as many for the sender (default 200)
        \\  --seed S       seed (default 1592590337)
        \\  --case K       run only case K (to reproduce a failure)
        \\  --keep         keep the temp directories
        \\
    , .{});
    std.process.exit(2);
}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var o: RunOptions = .{ .unc = undefined, .tmp_prefix = "unc-fuzz" };
    var unc: ?[:0]const u8 = null;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (mem.eql(u8, a, "-k")) {
            i += 1;
            if (i >= args.len) usage();
            o.filter = args[i];
        } else if (mem.eql(u8, a, "--keep")) {
            o.keep = true;
        } else if (mem.eql(u8, a, "--cases")) {
            fuzz_cases = nextInt(u32, args, &i) orelse usage();
        } else if (mem.eql(u8, a, "--seed")) {
            fuzz_seed = nextInt(u64, args, &i) orelse usage();
        } else if (mem.eql(u8, a, "--case")) {
            fuzz_only_case = nextInt(u32, args, &i) orelse usage();
        } else if (unc == null and !mem.startsWith(u8, a, "-")) {
            unc = a;
        } else usage();
    }
    o.unc = unc orelse usage();
    std.debug.print("seed {d}, {d} cases; reproduce a failure with -k NAME --seed {d} --case K\n\n", .{ fuzz_seed, fuzz_cases, fuzz_seed });
    try runTests(init, &tests, o);
}
