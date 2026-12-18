//! End-to-end tests for unc, in Zig (0.17). Port of tests/unc_test.py.
//!
//! Runs real receiver/sender pairs on 127.0.0.1, plus a hand-written client
//! that speaks the wire format directly so it can send things the real sender
//! never would, and fake receivers that feed the real sender hostile replies.
//! Fuzzing is in unc_fuzz.zig; the code both use is in common.zig.
//!
//! Normally run through the build:  zig build e2e
//!                     a subset:    zig build e2e -- -k resume
//!                     keep files:  zig build e2e -- --keep
//! The build compiles unc with the system cc and -fsanitize=address,undefined
//! (zig's own compiler has no ASan) and passes its path as the first argument.
//! Directly:  unc_test PATH_TO_UNC [-k SUBSTRING] [--keep]

const std = @import("std");
const common = @import("common.zig");
const c = std.c;
const mem = std.mem;
const Dir = std.Io.Dir;
const Allocator = mem.Allocator;

const CHUNK = common.CHUNK;
const CHUNKMSG = common.CHUNKMSG;
const Case = common.Case;
const Client = common.Client;
const ERROR = common.ERROR;
const Exit = common.Exit;
const Frame = common.Frame;
const HAVE = common.HAVE;
const PORT = common.PORT;
const Proc = common.Proc;
const Receiver = common.Receiver;
const RunOptions = common.RunOptions;
const T = common.T;
const Test = common.Test;
const acceptWithin = common.acceptWithin;
const chunkOf = common.chunkOf;
const contains = common.contains;
const execv = common.execv;
const expectRejected = common.expectRejected;
const frameOf = common.frameOf;
const hasControlChar = common.hasControlChar;
const hdr = common.hdr;
const hostile = common.hostile;
const lastLine = common.lastLine;
const listenOn = common.listenOn;
const mChunk = common.mChunk;
const mFile = common.mFile;
const mHandshake = common.mHandshake;
const mStart = common.mStart;
const mkfifo = common.mkfifo;
const nowMs = common.nowMs;
const putU32 = common.putU32;
const recvFrame = common.recvFrame;
const run = common.run;
const runTests = common.runTests;
const sanitizerReport = common.sanitizerReport;
const send = common.send;
const sendAll = common.sendAll;
const sleepMs = common.sleepMs;
const spawn = common.spawn;
const tail = common.tail;
const truncate = common.truncate;
const waitReadable = common.waitReadable;
const xxh3 = common.xxh3;

// ---------------------------------------------------------------------------
// tests: transfers and resume

fn fresh_transfer(t: *Case) anyerror!void {
    _ = try t.transfer("a.bin", try t.rand(3_000_000));
}

fn sizes_around_chunk_boundaries(t: *Case) anyerror!void {
    for ([_]usize{ 1, CHUNK - 1, CHUNK, CHUNK + 1, 4 * CHUNK }) |n| {
        _ = try t.transfer(try t.a.print("s{d}.bin", .{n}), try t.rand(n));
    }
}

fn empty_file(t: *Case) anyerror!void {
    _ = try t.transfer("empty.bin", "");
}

fn empty_over_non_empty(t: *Case) anyerror!void {
    _ = try t.transfer("e.bin", try t.rand(1_000_000));
    _ = try t.transfer("e.bin", "");
}

fn identical_resend_leaves_file_alone(t: *Case) anyerror!void {
    const data = try t.rand(3_000_000);
    _ = try t.transfer("a.bin", data);
    const p = try t.dstPath("a.bin");
    const st = try Dir.cwd().statFile(common.io, p, .{});
    _ = try t.transfer("a.bin", data);
    const st2 = try Dir.cwd().statFile(common.io, p, .{});
    if (st.inode != st2.inode or st.mtime.nanoseconds != st2.mtime.nanoseconds)
        return t.fail("destination file was rewritten although it was already identical", .{});
}

fn source_grew(t: *Case) anyerror!void {
    const a = try t.rand(3_000_000);
    _ = try t.transfer("a.bin", a);
    const b = try t.rand(1_000_000);
    _ = try t.transfer("a.bin", try mem.concat(t.a, u8, &.{ a, b }));
}

fn one_byte_changed(t: *Case) anyerror!void {
    const a = try t.rand(3_000_000);
    _ = try t.transfer("a.bin", a);
    a[1_500_000] ^= 0xFF;
    _ = try t.transfer("a.bin", a);
}

fn chunks_2_and_4_differ(t: *Case) anyerror!void {
    const a = try t.rand(4 * CHUNK);
    _ = try t.transfer("a.bin", a);
    a[1 * CHUNK + 7] ^= 1;
    a[3 * CHUNK + 7] ^= 1;
    _ = try t.transfer("a.bin", a);
}

fn source_shrank(t: *Case) anyerror!void {
    const a = try t.rand(3_000_000);
    _ = try t.transfer("a.bin", a);
    _ = try t.transfer("a.bin", a[0..700_000]);
}

fn source_shrank_to_exact_chunks(t: *Case) anyerror!void {
    const a = try t.rand(3_000_000);
    _ = try t.transfer("a.bin", a);
    _ = try t.transfer("a.bin", a[0 .. 2 * CHUNK]);
}

fn leftover_part_unaligned_prefix(t: *Case) anyerror!void {
    const a = try t.rand(3_000_000);
    try t.writeFile(try t.dstPath("a.bin.part"), a[0..1_200_000]);
    _ = try t.transfer("a.bin", a);
}

fn leftover_part_with_junk(t: *Case) anyerror!void {
    const a = try t.rand(3_000_000);
    const junk = try t.rand(5_000_000);
    try t.writeFile(try t.dstPath("a.bin.part"), try mem.concat(t.a, u8, &.{ a[0 .. 2 * CHUNK], junk }));
    _ = try t.transfer("a.bin", a);
}

fn failed_update_keeps_old_file(t: *Case) anyerror!void {
    const old = try t.rand(5 * CHUNK);
    _ = try t.transfer("a.bin", old);
    const new = try t.a.dupe(u8, old);
    new[2 * CHUNK + 1] ^= 1; // chunks 0-1 match, 2-4 differ
    {
        var r = try Receiver.start(t, t.dst, null);
        defer r.kill();
        var cl = try Client.connect(t);
        defer cl.close();
        _ = cl.sendMsgs(&.{ try mHandshake(t.a, .{}), try mFile(t.a, new.len, CHUNK, "a.bin", "") });
        _ = cl.reply();
        // keep chunks 0-1, one new chunk, then vanish
        _ = cl.sendMsgs(&.{ try mStart(t.a, 2), try mChunk(t.a, 2, chunkOf(new, 2), null) });
        sleepMs(300);
        cl.close();
        _ = try r.finish(t, 20_000);
    }
    const now = t.readFile(try t.dstPath("a.bin")) orelse "";
    if (!mem.eql(u8, now, old)) return t.fail("the old a.bin was lost or changed by a failed update", .{});
    _ = try t.transfer("a.bin", new); // and the update still completes later
}

fn dangling_symlink_part_with_old_file(t: *Case) anyerror!void {
    _ = try t.transfer("a.bin", try t.rand(3 * CHUNK));
    const target = try t.path("{s}/created-by-attacker", .{t.root});
    try t.symlink(target, try t.dstPath("a.bin.part"));
    const p = try t.writeSrc("a.bin", try t.rand(3 * CHUNK));
    var r = try Receiver.start(t, t.dst, null);
    defer r.kill();
    _ = try send(t, p, .{});
    _ = try r.finish(t, 20_000);
    if (t.exists(target))
        return t.fail("the receiver followed a dangling a.bin.part symlink and created created-by-attacker", .{});
}

fn sender_disconnects_then_resumes(t: *Case) anyerror!void {
    const a = try t.rand(5 * CHUNK);
    {
        var r = try Receiver.start(t, t.dst, null);
        defer r.kill();
        var cl = try Client.connect(t);
        defer cl.close();
        _ = cl.sendMsgs(&.{ try mHandshake(t.a, .{}), try mFile(t.a, a.len, CHUNK, "a.bin", "") });
        _ = cl.reply();
        _ = cl.sendMsgs(&.{ try mStart(t.a, 0), try mChunk(t.a, 0, chunkOf(a, 0), null), try mChunk(t.a, 1, chunkOf(a, 1), null) });
        sleepMs(300);
        cl.close();
        const f = try r.finish(t, 20_000);
        if (f.exit.ok()) return t.fail("receiver exited 0 after the sender vanished mid-file", .{});
    }
    const part = try t.dstPath("a.bin.part");
    const st = Dir.cwd().statFile(common.io, part, .{}) catch return t.fail("expected a .part with the 2 received chunks", .{});
    if (st.size < 2 * CHUNK) return t.fail("expected a .part with the 2 received chunks, it has {d} bytes", .{st.size});
    _ = try t.transfer("a.bin", a);
}

// ---------------------------------------------------------------------------
// tests: hostile sender

fn size_without_chunks(t: *Case) anyerror!void {
    // an 8 GiB file the receiver doesn't have, then SKIP ("you already have it")
    const e = try hostile(t, &.{ try mHandshake(t.a, .{}), try mFile(t.a, 8 << 30, CHUNK, "big.bin", "") }, .{ .start = .skip });
    try expectRejected(t, e, "big.bin");
}

fn short_chunk_frames(t: *Case) anyerror!void {
    // 3 x 100 B for a 3 x 1024 B file
    var chunks: [3][]const u8 = undefined;
    for (&chunks, 0..) |*ch, i| ch.* = try mChunk(t.a, i, try t.rand(100), null);
    const e = try hostile(t, &.{ try mHandshake(t.a, .{}), try mFile(t.a, 3 * 1024, 1024, "short.bin", "") }, .{ .chunks = &chunks });
    try expectRejected(t, e, "short.bin");
}

fn trailing_bytes_after_messages(t: *Case) anyerror!void {
    const data = try t.rand(1000);
    const j = try t.a.alloc(u8, 88);
    @memset(j, 'J');
    const k = try t.a.alloc(u8, 50);
    @memset(k, 'K');
    const e = try hostile(t, &.{ try mHandshake(t.a, .{ .pad = j }), try mFile(t.a, data.len, CHUNK, "trail.bin", k) }, .{
        .chunks = &.{try mChunk(t.a, 0, data, null)},
    });
    try expectRejected(t, e, "trail.bin");
}

fn num_files_not_one(t: *Case) anyerror!void {
    const data = try t.rand(1000);
    const e = try hostile(t, &.{ try mHandshake(t.a, .{ .num_files = 2 }), try mFile(t.a, data.len, CHUNK, "two.bin", "") }, .{
        .chunks = &.{try mChunk(t.a, 0, data, null)},
    });
    if (e.ok()) return t.fail("receiver announced 2 files, got 1, and exited 0", .{});
}

/// the bytes with control characters written as \xNN, for messages
fn printable(a: Allocator, s: []const u8) ![]u8 {
    var l: std.ArrayList(u8) = .empty;
    for (s) |ch| {
        if (ch < 0x20 or ch == 0x7f or ch == '\\') {
            try l.appendSlice(a, try a.print("\\x{x:0>2}", .{ch}));
        } else try l.append(a, ch);
    }
    return l.items;
}

fn control_characters_in_name(t: *Case) anyerror!void {
    const data = try t.rand(1000);
    const e = try hostile(t, &.{ try mHandshake(t.a, .{}), try mFile(t.a, data.len, CHUNK, "\x1b[31mRED\x1b[0m\x07bell", "") }, .{
        .chunks = &.{try mChunk(t.a, 0, data, null)},
    });
    for (try t.listDir(t.dst)) |n| if (hasControlChar(n)) return t.fail("a name with control characters was created", .{});
    if (e.ok()) return t.fail("name with control characters accepted (exit 0)", .{});
}

fn control_character_at_end_of_name(t: *Case) anyerror!void {
    const data = try t.rand(1000);
    const e = try hostile(t, &.{ try mHandshake(t.a, .{}), try mFile(t.a, data.len, CHUNK, "bell\x07", "") }, .{
        .chunks = &.{try mChunk(t.a, 0, data, null)},
    });
    if (e.ok() or t.exists(try t.dstPath("bell\x07"))) return t.fail("a name ending in a control character was accepted", .{});
}

fn name_with_trailing_nul_rejected(t: *Case) anyerror!void {
    const data = try t.rand(10);
    const e = try hostile(t, &.{ try mHandshake(t.a, .{}), try mFile(t.a, data.len, CHUNK, "old-style.bin\x00", "") }, .{
        .chunks = &.{try mChunk(t.a, 0, data, null)},
    });
    if (e.ok()) return t.fail("a name with a NUL at the end (old wire format) was accepted", .{});
}

fn path_names_rejected(t: *Case) anyerror!void {
    const data = try t.rand(10);
    const names = [_][]const u8{ ".", "..", "../escape.bin", "a/b.bin", "/abs.bin", "back\\slash.bin", "nul\x00inside" };
    for (names) |name| {
        const e = try hostile(t, &.{ try mHandshake(t.a, .{}), try mFile(t.a, data.len, CHUNK, name, "") }, .{
            .chunks = &.{try mChunk(t.a, 0, data, null)},
        });
        if (e.ok()) return t.fail("name \"{s}\" accepted", .{try printable(t.a, name)});
    }
    for (try t.listDir(t.root)) |n| {
        if (mem.eql(u8, n, "src") or mem.eql(u8, n, "dst")) continue;
        if (mem.startsWith(u8, n, "recv-") or mem.startsWith(u8, n, "run-")) continue;
        return t.fail("file written outside dst: {s}", .{n});
    }
    const in_dst = try t.listDir(t.dst);
    if (in_dst.len != 0) return t.fail("files written in dst, the first: {s}", .{in_dst[0]});
}

fn symlinked_part_file(t: *Case) anyerror!void {
    const victim = try t.path("{s}/victim.txt", .{t.root});
    try t.writeFile(victim, "ORIGINAL\n");
    try t.symlink(victim, try t.dstPath("x.bin.part"));
    const p = try t.writeSrc("x.bin", try t.rand(100_000));
    var r = try Receiver.start(t, t.dst, null);
    defer r.kill();
    _ = try send(t, p, .{});
    _ = try r.finish(t, 20_000);
    if (!mem.eql(u8, t.readFile(victim) orelse "", "ORIGINAL\n"))
        return t.fail("the write went through the symlink into victim.txt", .{});
}

fn fifo_part_file(t: *Case) anyerror!void {
    const fifo = try t.dstPath("x.bin.part");
    if (mkfifo(fifo.ptr, 0o600) != 0) return t.fail("mkfifo failed", .{});
    const p = try t.writeSrc("x.bin", try t.rand(100_000));
    var r = try Receiver.start(t, t.dst, null);
    defer r.kill();
    const s = try send(t, p, .{ .timeout_ms = 5_000 });
    const f = try r.finish(t, 2_000);
    if (s.exit.isTimeout() or f.exit.isTimeout()) return t.fail("a named pipe called x.bin.part made the transfer hang", .{});
    if (f.exit.ok()) return t.fail("receiver exited 0 although x.bin.part is not a regular file", .{});
}

fn symlinked_full_file(t: *Case) anyerror!void {
    const victim = try t.path("{s}/victim.bin", .{t.root});
    try t.writeFile(victim, "ORIGINAL\n");
    try t.symlink(victim, try t.dstPath("x.bin"));
    const p = try t.writeSrc("x.bin", try t.rand(100_000));
    var r = try Receiver.start(t, t.dst, null);
    defer r.kill();
    _ = try send(t, p, .{ .timeout_ms = 10_000 });
    const f = try r.finish(t, 5_000);
    if (!mem.eql(u8, t.readFile(victim) orelse "", "ORIGINAL\n"))
        return t.fail("the receiver wrote through a symlink called x.bin into victim.bin", .{});
    if (f.exit.ok()) return t.fail("receiver exited 0 although x.bin is a symlink", .{});
}

fn chunk_with_wrong_index(t: *Case) anyerror!void {
    const data = try t.rand(3 * CHUNK);
    const e = try hostile(t, &.{ try mHandshake(t.a, .{}), try mFile(t.a, data.len, CHUNK, "idx.bin", "") }, .{
        .chunks = &.{ // 2 arrives before 1
            try mChunk(t.a, 0, chunkOf(data, 0), null),
            try mChunk(t.a, 2, chunkOf(data, 2), null),
            try mChunk(t.a, 1, chunkOf(data, 1), null),
        },
    });
    try expectRejected(t, e, "idx.bin");
}

fn chunk_with_wrong_hash(t: *Case) anyerror!void {
    const data = try t.rand(1000);
    const e = try hostile(t, &.{ try mHandshake(t.a, .{}), try mFile(t.a, data.len, CHUNK, "hash.bin", "") }, .{
        .chunks = &.{try mChunk(t.a, 0, data, xxh3(data) ^ 1)},
    });
    try expectRejected(t, e, "hash.bin");
}

fn start_beyond_what_receiver_has(t: *Case) anyerror!void {
    // the receiver has nothing, so HAVE is empty; START(2) claims it may keep chunks 0-1
    const data = try t.rand(3 * CHUNK);
    const e = try hostile(t, &.{ try mHandshake(t.a, .{}), try mFile(t.a, data.len, CHUNK, "gap.bin", "") }, .{
        .start = .{ .index = 2 },
        .chunks = &.{try mChunk(t.a, 2, chunkOf(data, 2), null)},
    });
    try expectRejected(t, e, "gap.bin");
}

fn start_beyond_end_of_file(t: *Case) anyerror!void {
    // the receiver has 3 chunks; the new file has 1 chunk; START(3) is past its end
    const old = try t.rand(3 * CHUNK);
    _ = try t.transfer("end.bin", old);
    const e = try hostile(t, &.{ try mHandshake(t.a, .{}), try mFile(t.a, 1000, CHUNK, "end.bin", "") }, .{ .start = .{ .index = 3 } });
    if (e.ok()) return t.fail("receiver accepted START past the end of the file", .{});
    if (!mem.eql(u8, t.readFile(try t.dstPath("end.bin")) orelse "", old)) return t.fail("end.bin was changed", .{});
}

fn skip_promotes_part_of_wrong_size(t: *Case) anyerror!void {
    // a 1000-byte .part; the client claims the file is 8 GiB and says SKIP
    try t.writeFile(try t.dstPath("sk.bin.part"), try t.rand(1000));
    const e = try hostile(t, &.{ try mHandshake(t.a, .{}), try mFile(t.a, 8 << 30, CHUNK, "sk.bin", "") }, .{ .start = .skip });
    try expectRejected(t, e, "sk.bin");
}

fn skip_on_full_file_of_wrong_size(t: *Case) anyerror!void {
    // the receiver has a 1000-byte sk2.bin; the client says the file is 5000 bytes, then SKIP
    const old = try t.rand(1000);
    _ = try t.transfer("sk2.bin", old);
    const e = try hostile(t, &.{ try mHandshake(t.a, .{}), try mFile(t.a, 5000, CHUNK, "sk2.bin", "") }, .{ .start = .skip });
    if (e.ok()) return t.fail("receiver answered DONE for a file of a different size", .{});
    if (!mem.eql(u8, t.readFile(try t.dstPath("sk2.bin")) orelse "", old)) return t.fail("sk2.bin was changed", .{});
}

/// sends HANDSHAKE + FILE and returns the receiver's first reply kind (null if it closed) and exit
fn firstReply(t: *Case, file_msg: []const u8) !struct { kind: ?u8, exit: Exit } {
    var r = try Receiver.start(t, t.dst, null);
    defer r.kill();
    var cl = try Client.connect(t);
    defer cl.close();
    _ = cl.sendMsgs(&.{ try mHandshake(t.a, .{}), file_msg });
    const got = cl.reply();
    cl.close();
    const f = try r.finish(t, 20_000);
    return .{ .kind = got, .exit = f.exit };
}

fn size_above_int64_max(t: *Case) anyerror!void {
    // off_t is signed: the receiver must refuse such a size at FILE, before HAVE
    const res = try firstReply(t, try mFile(t.a, (1 << 63) + 1, CHUNK, "neg.bin", ""));
    if (res.kind) |k| if (k != ERROR) return t.fail("receiver answered FILE (message kind {d}) instead of refusing the size", .{k});
    try expectRejected(t, res.exit, "neg.bin");
}

fn file_whose_have_cannot_fit(t: *Case) anyerror!void {
    // 1 TiB in 1-byte chunks: far more hashes than one HAVE can carry
    const res = try firstReply(t, try mFile(t.a, 1 << 40, 1, "tiny_chunks.bin", ""));
    if (res.kind) |k| if (k != ERROR) return t.fail("receiver answered FILE (message kind {d}) although its HAVE could not fit", .{k});
    try expectRejected(t, res.exit, "tiny_chunks.bin");
}

fn refusal_carries_the_reason(t: *Case) anyerror!void {
    // a 251-character name is refused; the receiver must say so in an ERROR frame
    const name = try t.a.alloc(u8, 251);
    @memset(name, 'n');
    var r = try Receiver.start(t, t.dst, null);
    defer r.kill();
    var cl = try Client.connect(t);
    defer cl.close();
    _ = cl.sendMsgs(&.{ try mHandshake(t.a, .{}), try mFile(t.a, 10, CHUNK, name, "") });
    const f = cl.frame() orelse return t.fail("receiver closed without an ERROR frame", .{});
    cl.close();
    _ = try r.finish(t, 20_000);
    if (f.kind != ERROR) return t.fail("expected ERROR (8), got message kind {d}", .{f.kind});
    if (f.payload.len < 4 or mem.readInt(u32, f.payload[0..4], .little) != f.payload.len - 4)
        return t.fail("ERROR payload is not u32 len + text", .{});
    const text = f.payload[4..];
    if (!contains(text, "250") and !contains(text, "long")) return t.fail("ERROR text does not say what was wrong: {s}", .{text});
}

fn name_of_250_characters(t: *Case) anyerror!void {
    const name = try t.a.alloc(u8, 250);
    @memset(name, 'n');
    @memcpy(name[246..], ".bin");
    _ = try t.transfer(name, try t.rand(1000));
}

fn name_of_251_characters(t: *Case) anyerror!void {
    const name = try t.a.alloc(u8, 251);
    @memset(name, 'n');
    @memcpy(name[247..], ".bin");
    const p = try t.writeSrc(name, try t.rand(1000));
    var r = try Receiver.start(t, t.dst, null);
    defer r.kill();
    const s = try send(t, p, .{});
    _ = try r.finish(t, 20_000);
    if (s.exit.ok() and t.exists(try t.dstPath(name))) return; // fixed by supporting the name
    if (s.exit.ok()) return t.fail("sender exited 0 but no file arrived", .{});
    const last = lastLine(s.out);
    if (contains(last, "connection closed") or contains(last, "reset")) return t.fail("sender was not told why: {s}", .{last});
}

fn second_sender_is_refused(t: *Case) anyerror!void {
    const p = try t.writeSrc("b.bin", try t.rand(1000));
    var r = try Receiver.start(t, t.dst, null);
    defer r.kill();
    var cl = try Client.connect(t);
    defer cl.close();
    _ = cl.sendMsgs(&.{try mHandshake(t.a, .{})}); // hold the receiver
    const s = try send(t, p, .{ .timeout_ms = 5_000 });
    cl.close();
    if (s.exit.isTimeout()) return t.fail("second sender hung for 5 s instead of being refused", .{});
    if (s.exit.ok()) return t.fail("second sender exited 0", .{});
}

// ---------------------------------------------------------------------------
// tests: the sender and the command line

fn send_dev_zero(t: *Case) anyerror!void {
    var r = try Receiver.start(t, t.dst, null);
    defer r.kill();
    const s = try send(t, "/dev/zero", .{ .timeout_ms = 5_000 });
    if (s.exit.isTimeout()) return t.fail("still running after 5 s", .{});
    if (s.exit.ok()) return t.fail("exited 0", .{});
}

fn send_symlink_to_file(t: *Case) anyerror!void {
    const data = try t.rand(100_000);
    const real = try t.writeSrc("real.bin", data);
    const link = try t.path("{s}/link.bin", .{t.src});
    try t.symlink(real, link);
    var r = try Receiver.start(t, t.dst, null);
    defer r.kill();
    const s = try send(t, link, .{});
    _ = try r.finish(t, 5_000);
    if (!s.exit.ok()) return t.fail("sending a symlink to a regular file failed: {s}", .{tail(s.out, 200)});
    try t.expectFile("link.bin", data);
}

fn send_directory_or_missing(t: *Case) anyerror!void {
    const paths = [_][]const u8{ t.src, try t.path("{s}/does-not-exist", .{t.root}) };
    for (paths) |p| {
        const s = try send(t, p, .{ .timeout_ms = 5_000 });
        if (s.exit.ok() or s.exit.isTimeout()) return t.fail("send {s}: {s}", .{ p, s.exit.describe(t.a) });
    }
}

fn send_to_hostname(t: *Case) anyerror!void {
    const data = try t.rand(100_000);
    const p = try t.writeSrc("h.bin", data);
    var r = try Receiver.start(t, t.dst, null);
    defer r.kill();
    const s = try send(t, p, .{ .address = "localhost" });
    _ = try r.finish(t, 20_000);
    if (!s.exit.ok()) return t.fail("send to \"localhost\" failed: {s}", .{tail(s.out, 200)});
    try t.expectFile("h.bin", data);
}

fn send_usage_errors(t: *Case) anyerror!void {
    const p = try t.writeSrc("u.bin", try t.rand(10));
    const cases = [_][]const []const u8{
        &.{},
        &.{p},
        &.{ "127.0.0.1", "24242", p, "extra" },
    };
    for (cases) |argv| {
        const s = try send(t, "", .{ .timeout_ms = 5_000, .argv = argv });
        if (s.exit.ok() or s.exit.isTimeout()) return t.fail("unc send with {d} arguments: {s}", .{ argv.len, s.exit.describe(t.a) });
        if (!contains(s.out, "usage")) return t.fail("unc send with {d} arguments printed no usage line: {s}", .{ argv.len, tail(s.out, 200) });
    }
}

fn default_and_custom_ports(t: *Case) anyerror!void {
    // recv DIRPATH [PORT] and send ADDRESS [PORT] FILEPATH: PORT defaults to 24242
    const data = try t.rand(5000);
    const p = try t.writeSrc("dp.bin", data);
    {
        var r = try Receiver.start(t, t.dst, null); // default port
        defer r.kill();
        const s = try send(t, "", .{ .argv = &.{ "127.0.0.1", p } }); // no PORT
        _ = try r.finish(t, 20_000);
        if (!s.exit.ok()) return t.fail("send without PORT to a default receiver failed: {s}", .{tail(s.out, 200)});
    }
    const other = PORT + 1;
    const q = try t.writeSrc("cp.bin", data);
    {
        var r = try Receiver.start(t, t.dst, other);
        defer r.kill();
        const s = try send(t, q, .{ .port = other });
        _ = try r.finish(t, 20_000);
        if (!s.exit.ok()) return t.fail("send to a receiver on port {d} failed: {s}", .{ other, tail(s.out, 200) });
    }
    try t.expectFile("dp.bin", data);
    try t.expectFile("cp.bin", data);
}

fn recv_rejects_bad_port(t: *Case) anyerror!void {
    for ([_][]const u8{ "0", "65536", "abc" }) |port| {
        const res = try run(t, &.{ "recv", t.dst, port }, 5_000, "receiver");
        if (res.exit.ok() or !contains(res.out, "port"))
            return t.fail("unc recv DIR {s}: {s} {s}", .{ port, res.exit.describe(t.a), tail(res.out, 200) });
    }
}

fn send_rejects_bad_port(t: *Case) anyerror!void {
    const p = try t.writeSrc("b.bin", try t.rand(10));
    for ([_][]const u8{ "0", "-1", "65536", "99999", "abc", "24242x", "" }) |port| {
        const s = try send(t, "", .{ .timeout_ms = 5_000, .argv = &.{ "127.0.0.1", port, p } });
        if (s.exit.ok() or s.exit.isTimeout()) return t.fail("port \"{s}\": {s}", .{ port, s.exit.describe(t.a) });
        if (!contains(s.out, "port")) return t.fail("port \"{s}\" was not reported as a bad port: {s}", .{ port, lastLine(s.out) });
    }
}

fn send_rejects_extra_arguments(t: *Case) anyerror!void {
    // "unc send HOST PORT a b" must not quietly send only a
    const a = try t.writeSrc("x1.bin", try t.rand(10));
    const b = try t.writeSrc("x2.bin", try t.rand(10));
    var r = try Receiver.start(t, t.dst, null);
    defer r.kill();
    const s = try send(t, "", .{ .timeout_ms = 5_000, .argv = &.{ "127.0.0.1", "24242", a, b } });
    r.kill();
    if (s.exit.ok()) return t.fail("unc send with two files exited 0 (sent only the first)", .{});
    if (!contains(s.out, "usage")) return t.fail("no usage line: {s}", .{tail(s.out, 200)});
}

fn refused_connection_says_refused(t: *Case) anyerror!void {
    const p = try t.writeSrc("r.bin", try t.rand(10));
    const s = try send(t, p, .{ .timeout_ms = 10_000 });
    if (s.exit.ok()) return t.fail("exited 0 with no receiver", .{});
    const last = lastLine(s.out);
    if (!contains(last, "refused") and !contains(last, "Refused")) return t.fail("last line does not say why: {s}", .{last});
}

fn help_and_no_arguments(t: *Case) anyerror!void {
    const cases = [_][]const []const u8{ &.{}, &.{"-h"}, &.{"--help"} };
    for (cases) |argv| {
        const res = try run(t, argv, 5_000, "unc");
        if (!contains(res.out, "unc send") or !contains(res.out, "unc recv"))
            return t.fail("unc with {d} arguments does not show both commands: {s}", .{ argv.len, tail(res.out, 200) });
        if (argv.len > 0 and !res.exit.ok())
            return t.fail("unc {s} exited with {s}; asking for help is not an error", .{ argv[0], res.exit.describe(t.a) });
    }
}

fn source_shrinks_while_sending(t: *Case) anyerror!void {
    // A fake receiver accepts the real sender, sends an empty HAVE, lets the sender fill
    // the socket, then truncates the source to one chunk. The sender must notice instead
    // of sending chunks of the wrong length.
    const size = 64 * CHUNK;
    const p = try t.writeSrc("shrink.bin", try t.rand(size));
    const lfd = try listenOn(t, PORT);
    var sp = spawn(t, &.{ "send", "127.0.0.1", "24242", p }, try t.path("{s}/sender.out", .{t.root})) catch |err| {
        _ = c.close(lfd);
        return err;
    };
    defer sp.kill();

    const fd = acceptWithin(t, lfd, 10_000) catch |err| {
        _ = c.close(lfd);
        return err;
    };
    _ = c.close(lfd);
    defer _ = c.close(fd);

    _ = recvFrame(t.a, fd); // HANDSHAKE
    const file = recvFrame(t.a, fd) orelse return t.fail("no FILE from the sender", .{});
    const fsize = mem.readInt(u64, file.payload[0..8], .little);
    const cl: u64 = mem.readInt(u32, file.payload[8..12], .little);
    _ = sendAll(fd, try frameOf(t.a, HAVE, &.{ 0, 0, 0, 0 }));
    sleepMs(300); // the sender blocks on a full socket
    if (truncate(p.ptr, @intCast(CHUNK)) != 0) return t.fail("truncate failed", .{});

    while (recvFrame(t.a, fd)) |f| {
        if (f.kind != CHUNKMSG) continue;
        const i = mem.readInt(u64, f.payload[0..8], .little);
        const n: u64 = mem.readInt(u32, f.payload[16..20], .little);
        const want = @min(cl, fsize - i * cl);
        if (n != want) return t.fail("sender sent chunk {d} with {d} bytes, FILE promised {d} (source shrank)", .{ i, n, want });
    }

    var e = sp.waitFor(15_000);
    if (e.isTimeout()) {
        sp.kill();
        e = .timeout;
    }
    const out = t.readFile(sp.out_path) orelse "";
    if (e.ok()) return t.fail("sender exited 0 although its file shrank: {s}", .{tail(out, 200)});
}

fn file_too_large_refused_before_dial(t: *Case) anyerror!void {
    // a 4 TiB sparse file needs more hashes than one HAVE can carry: refuse before dialing
    const p = try t.path("{s}/huge.bin", .{t.src});
    try t.sparse(p, 4 << 40);
    const s = try send(t, p, .{ .timeout_ms = 10_000 }); // no receiver on purpose
    if (s.exit.ok() or s.exit.isTimeout()) return t.fail("{s}", .{s.exit.describe(t.a)});
    if (contains(s.out, "tcp_dial") or contains(s.out, "refused"))
        return t.fail("sender tried to connect instead of refusing the size: {s}", .{lastLine(s.out)});
}

/// Accepts the real sender, reads HANDSHAKE and FILE, answers with an ERROR frame whose
/// header declares `declared` bytes, followed by `payload`. Returns the sender's exit and output.
fn fakeReceiverError(t: *Case, payload: []const u8, declared: u32) !struct { exit: Exit, out: []const u8 } {
    const p = try t.writeSrc("fe.bin", try t.rand(1000));
    const lfd = try listenOn(t, PORT);
    var sp = spawn(t, &.{ "send", "127.0.0.1", "24242", p }, try t.path("{s}/sender-{d}.out", .{ t.root, t.nextId() })) catch |err| {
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
    _ = recvFrame(t.a, fd); // FILE
    _ = sendAll(fd, try hdr(t.a, ERROR, declared));
    _ = sendAll(fd, payload);
    sleepMs(200);
    _ = c.close(fd);

    var e = sp.waitFor(15_000);
    if (e.isTimeout()) {
        sp.kill();
        e = .timeout;
    }
    return .{ .exit = e, .out = t.readFile(sp.out_path) orelse "" };
}

fn errorPayload(t: *Case, text_len: u32, text: []const u8) ![]u8 {
    var l: std.ArrayList(u8) = .empty;
    try putU32(&l, t.a, text_len);
    try l.appendSlice(t.a, text);
    return l.items;
}

fn prints_the_receivers_reason(t: *Case) anyerror!void {
    const text = "disk is full";
    const pl = try errorPayload(t, text.len, text);
    const res = try fakeReceiverError(t, pl, @intCast(pl.len));
    if (res.exit.ok()) return t.fail("sender exited 0 after an ERROR", .{});
    if (!contains(res.out, text)) return t.fail("sender did not print the reason: {s}", .{tail(res.out, 200)});
}

fn error_frame_longer_than_its_buffer(t: *Case) anyerror!void {
    // A hostile receiver declares a 64 KiB ERROR; the sender's buffer is 204 bytes.
    const text = try t.a.alloc(u8, 65536);
    @memset(text, 'x');
    const pl = try errorPayload(t, @intCast(text.len), text);
    const res = try fakeReceiverError(t, pl, @intCast(pl.len));
    if (sanitizerReport(res.out) != null or res.exit.crashed()) return t.fail("sender crashed: {s}", .{tail(res.out, 200)});
    if (res.exit.ok()) return t.fail("sender exited 0", .{});
}

fn error_text_length_lies(t: *Case) anyerror!void {
    // the frame is 10 bytes, but the text length inside claims 200
    const pl = try errorPayload(t, 200, "abcdef");
    const res = try fakeReceiverError(t, pl, @intCast(pl.len));
    if (sanitizerReport(res.out) != null or res.exit.crashed()) return t.fail("sender crashed: {s}", .{tail(res.out, 200)});
    if (res.exit.ok()) return t.fail("sender exited 0", .{});
}

fn error_text_cannot_drive_the_terminal(t: *Case) anyerror!void {
    // the text comes from the network: escape sequences must not reach the terminal raw
    const text = "\x1b[2J\x1b[31mgotcha";
    const pl = try errorPayload(t, text.len, text);
    const res = try fakeReceiverError(t, pl, @intCast(pl.len));
    if (mem.findScalar(u8, res.out, 0x1b) != null) return t.fail("sender printed a raw escape sequence from the receiver", .{});
}

fn no_receiver_fails_fast(t: *Case) anyerror!void {
    const p = try t.path("{s}/sparse.bin", .{t.src});
    try t.sparse(p, 512 << 20); // 512 MiB of holes, nothing on disk
    const s = try send(t, p, .{ .timeout_ms = 60_000 });
    if (s.exit.ok()) return t.fail("exited 0 with no receiver", .{});
    // 150 ms in the Python version; process start-up through fork+exec is included here too
    if (s.ms > 250) return t.fail("took {d} ms to notice nobody is listening (hashes first?)", .{s.ms});
}

fn listening_line_reaches_a_pipe(t: *Case) anyerror!void {
    // the "listening on" line must be readable through a pipe right away (not block-buffered)
    var fds: [2]c.fd_t = undefined;
    if (c.pipe(&fds) != 0) return t.fail("pipe failed", .{});
    const dst = try t.a.dupeSentinel(u8, t.dst, 0);
    const argv = try t.a.allocSentinel(?[*:0]const u8, 3, null);
    argv[0] = common.unc_path.ptr;
    argv[1] = "recv";
    argv[2] = dst.ptr;
    const pid = c.fork();
    if (pid < 0) return t.fail("fork failed", .{});
    if (pid == 0) {
        _ = c.dup2(fds[1], 1);
        _ = c.dup2(fds[1], 2);
        _ = c.close(fds[0]);
        _ = execv(argv[0].?, argv.ptr);
        c._exit(127);
    }
    _ = c.close(fds[1]);
    var p: Proc = .{ .pid = pid, .out_path = "" };
    defer p.kill();
    defer _ = c.close(fds[0]);

    var seen: std.ArrayList(u8) = .empty;
    const deadline = nowMs() + 3_000;
    var buf: [4096]u8 = undefined;
    while (nowMs() < deadline and !contains(seen.items, "listening")) {
        if (!waitReadable(fds[0], 100)) continue;
        const n = c.read(fds[0], &buf, buf.len);
        if (n <= 0) break;
        try seen.appendSlice(t.a, buf[0..@intCast(n)]);
    }
    if (!contains(seen.items, "listening")) return t.fail("\"listening on\" not readable through a pipe within 3 s", .{});
}


// ---------------------------------------------------------------------------
// tests: interruptions and big files

fn receiver_killed_mid_file_then_resumes(t: *Case) anyerror!void {
    // SIGKILL, not a clean close: nothing runs on the receiver's side
    const data = try t.rand(8 * CHUNK);
    {
        var r = try Receiver.start(t, t.dst, null);
        defer r.kill();
        var cl = try Client.connect(t);
        defer cl.close();
        _ = cl.sendMsgs(&.{ try mHandshake(t.a, .{}), try mFile(t.a, data.len, CHUNK, "k.bin", "") });
        _ = cl.reply();
        _ = cl.sendMsgs(&.{try mStart(t.a, 0)});
        for (0..4) |i| _ = cl.sendMsgs(&.{try mChunk(t.a, i, chunkOf(data, i), null)});
        sleepMs(300); // let it write
        r.kill();
    }
    _ = try t.transfer("k.bin", data);
}

fn frame_cut_in_the_middle_then_resumes(t: *Case) anyerror!void {
    // the sender vanishes halfway through a CHUNK frame
    const data = try t.rand(4 * CHUNK);
    {
        var r = try Receiver.start(t, t.dst, null);
        defer r.kill();
        var cl = try Client.connect(t);
        defer cl.close();
        _ = cl.sendMsgs(&.{ try mHandshake(t.a, .{}), try mFile(t.a, data.len, CHUNK, "cut.bin", "") });
        _ = cl.reply();
        const half = try mChunk(t.a, 1, chunkOf(data, 1), null);
        _ = cl.sendMsgs(&.{ try mStart(t.a, 0), try mChunk(t.a, 0, chunkOf(data, 0), null), half[0 .. half.len / 2] });
        sleepMs(300);
        cl.close();
        const f = try r.finish(t, 20_000);
        if (f.exit.ok()) return t.fail("receiver exited 0 after half a frame", .{});
    }
    _ = try t.transfer("cut.bin", data);
}

/// the index of the first chunk the receiver does not have, from its HAVE frame
fn firstMissing(t: *Case, have: Frame, data: []const u8) !u64 {
    if (have.kind != HAVE or have.payload.len < 4) return t.fail("expected HAVE, got message kind {d}", .{have.kind});
    const n = mem.readInt(u32, have.payload[0..4], .little);
    if (have.payload.len != 4 + 8 * @as(usize, n)) return t.fail("HAVE payload has the wrong length", .{});
    const num_chunks = (data.len + CHUNK - 1) / CHUNK;
    var i: usize = 0;
    while (i < n and i < num_chunks) : (i += 1) {
        const off = 4 + 8 * i;
        const h = mem.readInt(u64, have.payload[off..][0..8], .little);
        if (h != xxh3(chunkOf(data, i))) break;
    }
    return i;
}

fn many_interruptions_then_complete(t: *Case) anyerror!void {
    // five sessions, each resuming where the last stopped, sending two chunks and
    // vanishing (the last one mid-frame); then the real sender finishes the file
    const data = try t.rand(12 * CHUNK);
    const num_chunks = data.len / CHUNK;
    var round: u32 = 0;
    while (round < 5) : (round += 1) {
        var r = try Receiver.start(t, t.dst, null);
        defer r.kill();
        var cl = try Client.connect(t);
        defer cl.close();
        _ = cl.sendMsgs(&.{ try mHandshake(t.a, .{}), try mFile(t.a, data.len, CHUNK, "many.bin", "") });
        const have = cl.frame() orelse return t.fail("round {d}: no HAVE", .{round});
        const start = try firstMissing(t, have, data);
        if (start != 2 * round) return t.fail("round {d}: receiver kept {d} chunks, expected {d}", .{ round, start, 2 * round });
        _ = cl.sendMsgs(&.{try mStart(t.a, start)});
        var i = start;
        while (i < start + 2 and i < num_chunks) : (i += 1) _ = cl.sendMsgs(&.{try mChunk(t.a, i, chunkOf(data, i), null)});
        if (round == 4 and i < num_chunks) {
            const partial = try mChunk(t.a, i, chunkOf(data, i), null);
            _ = cl.sendMsgs(&.{partial[0 .. partial.len / 3]});
        }
        sleepMs(200);
        cl.close();
        _ = try r.finish(t, 20_000);
    }
    _ = try t.transfer("many.bin", data);
}

fn large_file_64_mib(t: *Case) anyerror!void {
    const data = try t.rand(64 << 20);
    _ = try t.transfer("big.bin", data);
    data[data.len - 1] ^= 1; // then only the last chunk differs
    _ = try t.transfer("big.bin", data);
}

fn name_is_an_existing_directory(t: *Case) anyerror!void {
    const d = try t.dstPath("d.bin");
    try Dir.cwd().createDirPath(common.io, d);
    const p = try t.writeSrc("d.bin", try t.rand(1000));
    var r = try Receiver.start(t, t.dst, null);
    defer r.kill();
    const s = try send(t, p, .{});
    const f = try r.finish(t, 20_000);
    if (s.exit.ok() or f.exit.ok()) return t.fail("a directory called d.bin was accepted as the destination file", .{});
    const st = Dir.cwd().statFile(common.io, d, .{ .follow_symlinks = false }) catch return t.fail("the directory d.bin is gone", .{});
    if (st.kind != .directory) return t.fail("d.bin is no longer a directory", .{});
}

// ---------------------------------------------------------------------------
// the list

const tests = [_]Test{
    T("resume/fresh_transfer", "", fresh_transfer),
    T("resume/sizes_around_chunk_boundaries", "", sizes_around_chunk_boundaries),
    T("resume/empty_file", "", empty_file),
    T("resume/empty_over_non_empty", "", empty_over_non_empty),
    T("resume/identical_resend_leaves_file_alone", "", identical_resend_leaves_file_alone),
    T("resume/source_grew", "", source_grew),
    T("resume/one_byte_changed", "", one_byte_changed),
    T("resume/chunks_2_and_4_differ", "", chunks_2_and_4_differ),
    T("resume/source_shrank", "", source_shrank),
    T("resume/source_shrank_to_exact_chunks", "", source_shrank_to_exact_chunks),
    T("resume/leftover_part_unaligned_prefix", "", leftover_part_unaligned_prefix),
    T("resume/leftover_part_with_junk", "", leftover_part_with_junk),
    T("resume/failed_update_keeps_old_file", "clobber-old", failed_update_keeps_old_file),
    T("hostile/dangling_symlink_part_with_old_file", "symlink-part", dangling_symlink_part_with_old_file),
    T("resume/sender_disconnects_then_resumes", "", sender_disconnects_then_resumes),
    T("hostile/size_without_chunks", "size-check", size_without_chunks),
    T("hostile/short_chunk_frames", "size-check", short_chunk_frames),
    T("hostile/trailing_bytes_after_messages", "msg-len-exact", trailing_bytes_after_messages),
    T("hostile/num_files_not_one", "msg-len-exact", num_files_not_one),
    T("hostile/control_characters_in_name", "ansi-name", control_characters_in_name),
    T("hostile/control_character_at_end_of_name", "ansi-name", control_character_at_end_of_name),
    T("hostile/name_with_trailing_nul_rejected", "", name_with_trailing_nul_rejected),
    T("hostile/path_names_rejected", "", path_names_rejected),
    T("hostile/symlinked_part_file", "symlink-part", symlinked_part_file),
    T("hostile/fifo_part_file", "symlink-part", fifo_part_file),
    T("hostile/symlinked_full_file", "symlink-part", symlinked_full_file),
    T("hostile/chunk_with_wrong_index", "step-1", chunk_with_wrong_index),
    T("hostile/chunk_with_wrong_hash", "step-1", chunk_with_wrong_hash),
    T("hostile/start_beyond_what_receiver_has", "step-2", start_beyond_what_receiver_has),
    T("hostile/start_beyond_end_of_file", "step-2", start_beyond_end_of_file),
    T("hostile/skip_promotes_part_of_wrong_size", "skip-size", skip_promotes_part_of_wrong_size),
    T("hostile/skip_on_full_file_of_wrong_size", "skip-size", skip_on_full_file_of_wrong_size),
    T("hostile/size_above_int64_max", "size-int64", size_above_int64_max),
    T("hostile/file_whose_have_cannot_fit", "size-int64", file_whose_have_cannot_fit),
    T("hostile/refusal_carries_the_reason", "error-msg", refusal_carries_the_reason),
    T("hostile/name_of_250_characters", "", name_of_250_characters),
    T("hostile/name_of_251_characters", "name-len", name_of_251_characters),
    T("hostile/second_sender_is_refused", "listener-open", second_sender_is_refused),
    T("sender/send_dev_zero", "nonregular", send_dev_zero),
    T("sender/send_symlink_to_file", "symlink-part", send_symlink_to_file),
    T("sender/send_directory_or_missing", "", send_directory_or_missing),
    T("sender/send_to_hostname", "", send_to_hostname),
    T("sender/send_usage_errors", "", send_usage_errors),
    T("cli/default_and_custom_ports", "qol-port", default_and_custom_ports),
    T("cli/recv_rejects_bad_port", "qol-port", recv_rejects_bad_port),
    T("sender/send_rejects_bad_port", "port-arg", send_rejects_bad_port),
    T("sender/send_rejects_extra_arguments", "extra-args", send_rejects_extra_arguments),
    T("sender/refused_connection_says_refused", "dial-reason", refused_connection_says_refused),
    T("cli/help_and_no_arguments", "usage-help", help_and_no_arguments),
    T("sender/source_shrinks_while_sending", "changed-while-sending", source_shrinks_while_sending),
    T("sender/file_too_large_refused_before_dial", "size-int64", file_too_large_refused_before_dial),
    T("sender/prints_the_receivers_reason", "error-msg", prints_the_receivers_reason),
    T("sender/error_frame_longer_than_its_buffer", "error-msg", error_frame_longer_than_its_buffer),
    T("sender/error_text_length_lies", "error-msg", error_text_length_lies),
    T("sender/error_text_cannot_drive_the_terminal", "error-msg", error_text_cannot_drive_the_terminal),
    T("sender/no_receiver_fails_fast", "hash-before-dial", no_receiver_fails_fast),
    T("receiver/listening_line_reaches_a_pipe", "stdout-buffer", listening_line_reaches_a_pipe),
    T("resume/receiver_killed_mid_file_then_resumes", "", receiver_killed_mid_file_then_resumes),
    T("resume/frame_cut_in_the_middle_then_resumes", "", frame_cut_in_the_middle_then_resumes),
    T("resume/many_interruptions_then_complete", "", many_interruptions_then_complete),
    T("resume/large_file_64_mib", "", large_file_64_mib),
    T("hostile/name_is_an_existing_directory", "", name_is_an_existing_directory),
};

fn usage() noreturn {
    std.debug.print(
        \\usage: unc_test PATH_TO_UNC [-k SUBSTRING] [--keep]
        \\  -k SUBSTRING   only tests whose name contains SUBSTRING
        \\  --keep         keep the temp directories
        \\
    , .{});
    std.process.exit(2);
}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var o: RunOptions = .{ .unc = undefined, .tmp_prefix = "unc-test" };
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
        } else if (unc == null and !mem.startsWith(u8, a, "-")) {
            unc = a;
        } else usage();
    }
    o.unc = unc orelse usage();
    try runTests(init, &tests, o);
}
