//! Shared by the end-to-end tests (unc_test.zig) and the socket fuzzer
//! (unc_fuzz.zig): starting unc, temp directories, the hand-written client,
//! fake receivers, wire-format builders and the test runner.
//!
//! OS work (processes, sockets, poll) goes through libc (std.c) because its
//! interface is stable across Zig versions; files and directories go through
//! std.Io.Dir.

const std = @import("std");
const c = std.c;
const Io = std.Io;
const Dir = std.Io.Dir;
const mem = std.mem;
const Allocator = mem.Allocator;

// libc functions that std.c does not declare
pub extern "c" fn execv(path: [*:0]const u8, argv: [*:null]const ?[*:0]const u8) c_int;
pub extern "c" fn setenv(name: [*:0]const u8, value: [*:0]const u8, overwrite: c_int) c_int;
pub extern "c" fn mkfifo(path: [*:0]const u8, mode: c.mode_t) c_int;
pub extern "c" fn truncate(path: [*:0]const u8, length: c.off_t) c_int;
pub extern "c" fn mkdtemp(template: [*:0]u8) ?[*:0]u8;
pub extern "c" fn signal(sig: c_int, handler: usize) usize;

pub const SIGPIPE: c_int = 13; // same number on Linux, macOS and the BSDs
pub const SIG_IGN: usize = 1;

pub const CHUNK: usize = 512 * 1024; // UNC_CHUNK_LEN_DEFAULT, the sender's chunk_len
pub const PORT: u16 = 24242; // UNC_PORT_DEFAULT; most tests pass it explicitly with -port

// wire format: u8 kind + u32 length, little endian
pub const HANDSHAKE: u8 = 1;
pub const FILE: u8 = 2;
pub const CHUNKMSG: u8 = 3;
pub const DONE: u8 = 4;
pub const HAVE: u8 = 5;
pub const SKIP: u8 = 6;
pub const START: u8 = 7;
pub const ERROR: u8 = 8;

pub var io: Io = undefined;
pub var unc_path: [:0]const u8 = undefined;

// ---------------------------------------------------------------------------
// small helpers

pub fn hasControlChar(s: []const u8) bool {
    for (s) |ch| if (ch < 0x20 or ch == 0x7f) return true;
    return false;
}

pub fn nowMs() i64 {
    return Io.Timestamp.now(io, .awake).toMilliseconds();
}

pub fn sleepMs(ms: i64) void {
    io.sleep(Io.Duration.fromMilliseconds(ms), .awake) catch {};
}

pub fn contains(haystack: []const u8, needle: []const u8) bool {
    return mem.find(u8, haystack, needle) != null;
}

pub fn xxh3(data: []const u8) u64 {
    // same function as XXH3_64bits() in xxhash.h (seed 0); std's test vectors check it
    return std.hash.XxHash3.hash(0, data);
}

pub fn lastLine(text: []const u8) []const u8 {
    const trimmed = mem.trim(u8, text, " \t\r\n");
    const i = mem.findScalarLast(u8, trimmed, '\n') orelse return trimmed;
    return trimmed[i + 1 ..];
}

pub fn tail(text: []const u8, n: usize) []const u8 {
    const trimmed = mem.trim(u8, text, " \t\r\n");
    return if (trimmed.len > n) trimmed[trimmed.len - n ..] else trimmed;
}

pub fn sanitizerReport(text: []const u8) ?[]const u8 {
    const markers = [_][]const u8{ "runtime error:", "AddressSanitizer", "LeakSanitizer", "panic:" };
    for (markers) |m| {
        if (mem.find(u8, text, m)) |i| {
            const from = if (i > 200) i - 200 else 0;
            const to = @min(text.len, i + 600);
            return text[from..to];
        }
    }
    return null;
}

// ---------------------------------------------------------------------------
// processes (fork + execv; stdout and stderr go to one file)

pub const Exit = union(enum) {
    code: u8,
    signal: u32,
    timeout,

    pub fn ok(e: Exit) bool {
        return switch (e) {
            .code => |v| v == 0,
            else => false,
        };
    }

    pub fn isTimeout(e: Exit) bool {
        return e == .timeout;
    }

    pub fn crashed(e: Exit) bool {
        return e == .signal;
    }

    pub fn describe(e: Exit, a: Allocator) []const u8 {
        return switch (e) {
            .code => |v| a.print("exit {d}", .{v}) catch "exit ?",
            .signal => |s| a.print("signal {d}", .{s}) catch "signal ?",
            .timeout => "timeout",
        };
    }
};

pub fn decodeStatus(status: c_int) Exit {
    const s: u32 = @bitCast(status);
    if (s & 0x7f == 0) return .{ .code = @truncate(s >> 8) };
    return .{ .signal = s & 0x7f };
}

pub const Proc = struct {
    pid: c.pid_t,
    out_path: [:0]const u8,
    exit: ?Exit = null,

    /// non-blocking: has it exited?
    pub fn poll(p: *Proc) bool {
        if (p.exit != null) return true;
        var status: c_int = 0;
        const r = c.waitpid(p.pid, &status, c.W.NOHANG);
        if (r == p.pid) {
            p.exit = decodeStatus(status);
            return true;
        }
        return false;
    }

    /// waits up to timeout_ms; returns .timeout (and leaves it running) if it did not exit
    pub fn waitFor(p: *Proc, timeout_ms: i64) Exit {
        const deadline = nowMs() + timeout_ms;
        while (true) {
            if (p.poll()) return p.exit.?;
            if (nowMs() >= deadline) return .timeout;
            sleepMs(10);
        }
    }

    pub fn kill(p: *Proc) void {
        if (p.poll()) return;
        _ = c.kill(p.pid, .KILL);
        var status: c_int = 0;
        _ = c.waitpid(p.pid, &status, 0);
        p.exit = decodeStatus(status);
    }
};

pub fn spawn(t: *Case, args: []const []const u8, out_path: [:0]const u8) !Proc {
    const argv = try t.a.allocSentinel(?[*:0]const u8, args.len + 1, null);
    argv[0] = unc_path.ptr;
    for (args, 1..) |s, i| argv[i] = (try t.a.dupeSentinel(u8, s, 0)).ptr;

    const f = try Dir.cwd().createFile(io, out_path, .{ .read = true });
    defer f.close(io);

    const pid = c.fork();
    if (pid < 0) return error.ForkFailed;
    if (pid == 0) {
        // child: only async-signal-safe calls until exec
        _ = c.dup2(f.handle, 1);
        _ = c.dup2(f.handle, 2);
        _ = execv(argv[0].?, argv.ptr);
        c._exit(127);
    }
    return .{ .pid = pid, .out_path = out_path };
}

pub const RunResult = struct {
    exit: Exit,
    out: []const u8, // stdout and stderr together (unc writes everything but -h to stderr)
    ms: i64,
};

/// runs `unc ARGS...` to completion or timeout; fails the test on a sanitizer report
pub fn run(t: *Case, args: []const []const u8, timeout_ms: i64, who: []const u8) !RunResult {
    const out_path = try t.path("{s}/run-{d}.out", .{ t.root, t.nextId() });
    const t0 = nowMs();
    var p = try spawn(t, args, out_path);
    var e = p.waitFor(timeout_ms);
    if (e.isTimeout()) {
        p.kill();
        e = .timeout;
    }
    const ms = nowMs() - t0;
    const out = t.readFile(out_path) orelse "";
    if (sanitizerReport(out)) |rep| return t.fail("sanitizer report in {s}:\n{s}", .{ who, rep });
    return .{ .exit = e, .out = out, .ms = ms };
}

pub const SendOptions = struct {
    timeout_ms: i64 = 30_000,
    address: []const u8 = "127.0.0.1",
    port: u16 = PORT,
    /// replaces everything after "send" (for usage tests)
    argv: ?[]const []const u8 = null,
};

/// unc send -addr ADDRESS -port PORT PATH
pub fn send(t: *Case, path: []const u8, o: SendOptions) !RunResult {
    var args: std.ArrayList([]const u8) = .empty;
    try args.append(t.a, "send");
    if (o.argv) |av| {
        try args.appendSlice(t.a, av);
    } else {
        try args.appendSlice(t.a, &.{ "-addr", o.address, "-port", try t.a.print("{d}", .{o.port}), path });
    }
    return run(t, args.items, o.timeout_ms, "sender");
}

pub const Receiver = struct {
    proc: Proc,

    /// unc recv [-port PORT] DIR, started and waited for until it prints "listening"
    pub fn start(t: *Case, dst: []const u8, port: ?u16) !Receiver {
        var args: std.ArrayList([]const u8) = .empty;
        if (port) |p| try args.appendSlice(t.a, &.{ "-port", try t.a.print("{d}", .{p}) });
        try args.append(t.a, dst);
        return startArgs(t, args.items);
    }

    /// unc recv ARGS..., started and waited for until it prints "listening"
    pub fn startArgs(t: *Case, recv_args: []const []const u8) !Receiver {
        var attempt: u32 = 0;
        var last: []const u8 = "";
        while (attempt < 25) : (attempt += 1) {
            const out_path = try t.path("{s}/recv-{d}.err", .{ t.root, t.nextId() });
            var args: std.ArrayList([]const u8) = .empty;
            try args.append(t.a, "recv");
            try args.appendSlice(t.a, recv_args);
            var p = try spawn(t, args.items, out_path);

            const deadline = nowMs() + 10_000;
            while (nowMs() < deadline) {
                if (contains(t.readFile(out_path) orelse "", "listening")) return .{ .proc = p };
                if (p.poll()) break;
                sleepMs(20);
            }
            p.kill();
            last = t.readFile(out_path) orelse "";
            if (!contains(last, "in use")) break; // only retry while the port is still taken
            sleepMs(200);
        }
        return t.fail("receiver did not start listening:\n{s}", .{last});
    }

    pub const Finish = struct { exit: Exit, err: []const u8 };

    /// waits for exit (killing it after timeout_ms); fails the test on a sanitizer report
    pub fn finish(r: *Receiver, t: *Case, timeout_ms: i64) !Finish {
        var e = r.proc.waitFor(timeout_ms);
        if (e.isTimeout()) {
            r.proc.kill();
            e = .timeout;
        }
        const err = t.readFile(r.proc.out_path) orelse "";
        if (sanitizerReport(err)) |rep| return t.fail("sanitizer report in receiver:\n{s}", .{rep});
        return .{ .exit = e, .err = err };
    }

    pub fn kill(r: *Receiver) void {
        r.proc.kill();
    }

    /// true if it has not exited (a -loop receiver must outlive every transfer)
    pub fn running(r: *Receiver) bool {
        return !r.proc.poll();
    }

    /// everything it printed so far; fails the test on a sanitizer report
    pub fn output(r: *Receiver, t: *Case) ![]const u8 {
        const out = t.readFile(r.proc.out_path) orelse "";
        if (sanitizerReport(out)) |rep| return t.fail("sanitizer report in receiver:\n{s}", .{rep});
        return out;
    }
};

// ---------------------------------------------------------------------------
// sockets

pub fn loopback(port: u16) c.sockaddr.in {
    return .{
        .port = mem.nativeToBig(u16, port),
        .addr = mem.nativeToBig(u32, 0x7f000001),
    };
}

/// waits until fd is readable; false on timeout
pub fn waitReadable(fd: c_int, timeout_ms: c_int) bool {
    var pfd = [1]c.pollfd{.{ .fd = fd, .events = c.POLL.IN, .revents = 0 }};
    while (true) {
        const r = c.poll(&pfd, 1, timeout_ms);
        if (r > 0) return true;
        if (r == 0) return false;
        // r < 0: EINTR or a real error; try again once more after a short pause
        sleepMs(1);
    }
}

/// reads exactly buf.len bytes; false if the peer closed or 10 s passed
pub fn recvExact(fd: c_int, buf: []u8) bool {
    var got: usize = 0;
    while (got < buf.len) {
        if (!waitReadable(fd, 10_000)) return false;
        const n = c.recv(fd, buf[got..].ptr, buf.len - got, 0);
        if (n <= 0) return false;
        got += @intCast(n);
    }
    return true;
}

pub fn sendAll(fd: c_int, data: []const u8) bool {
    var sent: usize = 0;
    while (sent < data.len) {
        const n = c.send(fd, data[sent..].ptr, data.len - sent, 0);
        if (n <= 0) return false;
        sent += @intCast(n);
    }
    return true;
}

pub const Frame = struct { kind: u8, payload: []u8 };

pub fn recvFrame(a: Allocator, fd: c_int) ?Frame {
    var h: [5]u8 = undefined;
    if (!recvExact(fd, &h)) return null;
    const n = mem.readInt(u32, h[1..5], .little);
    const p = a.alloc(u8, n) catch return null;
    if (!recvExact(fd, p)) return null;
    return .{ .kind = h[0], .payload = p };
}

/// the hand-written sender: connects to a receiver on 127.0.0.1:PORT
pub const Client = struct {
    fd: c_int,
    a: Allocator,

    pub fn connect(t: *Case) !Client {
        const fd = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
        if (fd < 0) return t.fail("client: socket failed", .{});
        const addr = loopback(PORT);
        if (c.connect(fd, @ptrCast(&addr), @sizeOf(c.sockaddr.in)) != 0) {
            _ = c.close(fd);
            return t.fail("client: cannot connect to 127.0.0.1:{d}", .{PORT});
        }
        return .{ .fd = fd, .a = t.a };
    }

    pub fn sendMsgs(cl: *Client, msgs: []const []const u8) bool {
        for (msgs) |m| if (!sendAll(cl.fd, m)) return false;
        return true;
    }

    /// next frame from the receiver, or null if it closed
    pub fn frame(cl: *Client) ?Frame {
        return recvFrame(cl.a, cl.fd);
    }

    /// next message kind from the receiver, or null if it closed
    pub fn reply(cl: *Client) ?u8 {
        const f = cl.frame() orelse return null;
        return f.kind;
    }

    pub fn close(cl: *Client) void {
        if (cl.fd >= 0) _ = c.close(cl.fd);
        cl.fd = -1;
    }
};

/// a listening socket on 0.0.0.0:PORT, for fake receivers that talk to the real sender
pub fn listenOn(t: *Case, port: u16) !c_int {
    const fd = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
    if (fd < 0) return t.fail("listen: socket failed", .{});
    const one: c_int = 1;
    _ = c.setsockopt(fd, c.SOL.SOCKET, c.SO.REUSEADDR, &one, @sizeOf(c_int));
    const addr: c.sockaddr.in = .{ .port = mem.nativeToBig(u16, port), .addr = 0 };
    if (c.bind(fd, @ptrCast(&addr), @sizeOf(c.sockaddr.in)) != 0 or c.listen(fd, 1) != 0) {
        _ = c.close(fd);
        return t.fail("listen: cannot bind 0.0.0.0:{d}", .{port});
    }
    return fd;
}

pub fn acceptWithin(t: *Case, lfd: c_int, timeout_ms: c_int) !c_int {
    if (!waitReadable(lfd, timeout_ms)) return t.fail("the sender never connected", .{});
    const fd = c.accept(lfd, null, null);
    if (fd < 0) return t.fail("accept failed", .{});
    return fd;
}

// ---------------------------------------------------------------------------
// wire-format builders

pub fn putU32(l: *std.ArrayList(u8), a: Allocator, v: u32) !void {
    var b: [4]u8 = undefined;
    mem.writeInt(u32, &b, v, .little);
    try l.appendSlice(a, &b);
}

pub fn putU64(l: *std.ArrayList(u8), a: Allocator, v: u64) !void {
    var b: [8]u8 = undefined;
    mem.writeInt(u64, &b, v, .little);
    try l.appendSlice(a, &b);
}

/// header + payload as one message
pub fn frameOf(a: Allocator, kind: u8, payload: []const u8) ![]u8 {
    var l: std.ArrayList(u8) = .empty;
    try l.append(a, kind);
    try putU32(&l, a, @intCast(payload.len));
    try l.appendSlice(a, payload);
    return l.items;
}

/// just a header, with any declared length
pub fn hdr(a: Allocator, kind: u8, n: u32) ![]u8 {
    var l: std.ArrayList(u8) = .empty;
    try l.append(a, kind);
    try putU32(&l, a, n);
    return l.items;
}

/// HANDSHAKE: u32 version
pub const HandshakeOpts = struct { version: u32 = 1, pad: []const u8 = "" };

pub fn mHandshake(a: Allocator, o: HandshakeOpts) ![]u8 {
    var p: std.ArrayList(u8) = .empty;
    try putU32(&p, a, o.version);
    try p.appendSlice(a, o.pad);
    return frameOf(a, HANDSHAKE, p.items);
}

/// FILE: u64 size, u32 chunk_len, u32 mode, i64 mtime, u32 name_len, name
pub fn mFile(a: Allocator, size: u64, chunk_len: u32, name: []const u8, pad: []const u8) ![]u8 {
    return mFileMeta(a, size, chunk_len, 0o644, 1_000_000_000, name, pad);
}

pub fn mFileMeta(a: Allocator, size: u64, chunk_len: u32, mode: u32, mtime: i64, name: []const u8, pad: []const u8) ![]u8 {
    var p: std.ArrayList(u8) = .empty;
    try putU64(&p, a, size);
    try putU32(&p, a, chunk_len);
    try putU32(&p, a, mode);
    try putU64(&p, a, @bitCast(mtime));
    try putU32(&p, a, @intCast(name.len));
    try p.appendSlice(a, name); // no NUL on the wire
    try p.appendSlice(a, pad);
    return frameOf(a, FILE, p.items);
}

pub fn mStart(a: Allocator, index: u64) ![]u8 {
    var p: std.ArrayList(u8) = .empty;
    try putU64(&p, a, index);
    return frameOf(a, START, p.items);
}

pub fn mSkip(a: Allocator) ![]u8 {
    return frameOf(a, SKIP, "");
}

/// CHUNK: u64 index, u64 hash, u32 len, data. hash defaults to the real XXH3 of data.
pub fn mChunk(a: Allocator, index: u64, data: []const u8, hash: ?u64) ![]u8 {
    var p: std.ArrayList(u8) = .empty;
    try putU64(&p, a, index);
    try putU64(&p, a, hash orelse xxh3(data));
    try putU32(&p, a, @intCast(data.len));
    try p.appendSlice(a, data);
    return frameOf(a, CHUNKMSG, p.items);
}

pub fn chunkOf(data: []const u8, i: usize) []const u8 {
    const from = i * CHUNK;
    return data[from..@min(data.len, from + CHUNK)];
}

// ---------------------------------------------------------------------------
// the test case: a fresh directory with src/ and dst/

pub const Meta = struct { mode: u32, mtime: i64 };

/// what the sender and the receiver printed
pub const TransferOut = struct { err_s: []const u8, err_r: []const u8 };

pub const Case = struct {
    a: Allocator,
    root: []const u8,
    src: []const u8,
    dst: []const u8,
    n: u32 = 0,
    why: []const u8 = "",
    rng: u64,

    pub fn fail(t: *Case, comptime fmt: []const u8, args: anytype) error{TestFailed} {
        t.why = t.a.print(fmt, args) catch "out of memory while formatting the failure";
        return error.TestFailed;
    }

    pub fn nextId(t: *Case) u32 {
        t.n += 1;
        return t.n;
    }

    pub fn path(t: *Case, comptime fmt: []const u8, args: anytype) ![:0]u8 {
        return t.a.printSentinel(fmt, args, 0);
    }

    pub fn dstPath(t: *Case, name: []const u8) ![:0]u8 {
        return t.path("{s}/{s}", .{ t.dst, name });
    }

    /// next pseudo-random number (xorshift64*); plenty for test data and fuzzing
    pub fn next(t: *Case) u64 {
        t.rng ^= t.rng >> 12;
        t.rng ^= t.rng << 25;
        t.rng ^= t.rng >> 27;
        return t.rng *% 0x2545F4914F6CDD1D;
    }

    /// a number in 0..n-1 (0 when n is 0)
    pub fn below(t: *Case, n: u64) u64 {
        return if (n == 0) 0 else t.next() % n;
    }

    /// pseudo-random bytes
    pub fn rand(t: *Case, n: usize) ![]u8 {
        const b = try t.a.alloc(u8, n);
        var i: usize = 0;
        while (i < n) {
            const v = t.next();
            var k: usize = 0;
            while (k < 8 and i < n) : (k += 1) {
                b[i] = @truncate(v >> @intCast(k * 8));
                i += 1;
            }
        }
        return b;
    }

    pub fn writeFile(t: *Case, p: []const u8, data: []const u8) !void {
        _ = t;
        try Dir.cwd().writeFile(io, .{ .sub_path = p, .data = data });
    }

    pub fn readFile(t: *Case, p: []const u8) ?[]u8 {
        return Dir.cwd().readFileAlloc(io, p, t.a, .unlimited) catch null;
    }

    pub fn exists(t: *Case, p: []const u8) bool {
        _ = t;
        Dir.cwd().access(io, p, .{}) catch return false;
        return true;
    }

    /// sets a file's permission bits and modification time (whole seconds)
    pub fn setMeta(t: *Case, p: []const u8, mode: u32, mtime_s: i64) !void {
        Dir.cwd().setFilePermissions(io, p, .fromMode(@intCast(mode)), .{}) catch |err|
            return t.fail("chmod {s}: {s}", .{ p, @errorName(err) });
        Dir.cwd().setTimestamps(io, p, .{ .modify_timestamp = .{ .new = .{ .nanoseconds = @as(i96, mtime_s) * std.time.ns_per_s } } }) catch |err|
            return t.fail("set mtime of {s}: {s}", .{ p, @errorName(err) });
    }

    /// a file's permission bits and modification time (whole seconds)
    pub fn meta(t: *Case, p: []const u8) !Meta {
        const st = Dir.cwd().statFile(io, p, .{}) catch |err| return t.fail("stat {s}: {s}", .{ p, @errorName(err) });
        return .{ .mode = @intCast(st.permissions.toMode() & 0o777), .mtime = st.mtime.toSeconds() };
    }

    pub fn writeSrc(t: *Case, name: []const u8, data: []const u8) ![:0]u8 {
        const p = try t.path("{s}/{s}", .{ t.src, name });
        try t.writeFile(p, data);
        return p;
    }

    /// writes src/NAME, runs receiver + sender, checks dst/NAME; returns both outputs
    pub fn transfer(t: *Case, name: []const u8, data: []const u8) !TransferOut {
        _ = try t.writeSrc(name, data);
        return t.transferExisting(name, data);
    }

    /// like transfer, for a src/NAME that is already there (its mode and mtime untouched)
    pub fn transferExisting(t: *Case, name: []const u8, data: []const u8) !TransferOut {
        const p = try t.path("{s}/{s}", .{ t.src, name });
        var r = try Receiver.start(t, t.dst, null);
        defer r.kill();
        const s = try send(t, p, .{});
        const f = try r.finish(t, 20_000);
        if (!s.exit.ok() or !f.exit.ok())
            return t.fail("transfer failed: sender {s}, receiver {s}\nsender: {s}\nreceiver: {s}", .{
                s.exit.describe(t.a), f.exit.describe(t.a), tail(s.out, 400), tail(f.err, 400),
            });
        try t.expectFile(name, data);
        return .{ .err_s = s.out, .err_r = f.err };
    }

    pub fn expectFile(t: *Case, name: []const u8, data: []const u8) !void {
        const p = try t.dstPath(name);
        const got = t.readFile(p) orelse return t.fail("{s} missing from destination", .{name});
        if (!mem.eql(u8, got, data)) {
            const m = @min(got.len, data.len);
            var first: usize = m;
            for (0..m) |i| {
                if (got[i] != data[i]) {
                    first = i;
                    break;
                }
            }
            return t.fail("{s} differs: {d} bytes, expected {d}, first difference at offset {d}", .{ name, got.len, data.len, first });
        }
        if (t.exists(try t.path("{s}.part", .{p}))) return t.fail("{s}.part left behind", .{name});
    }

    pub fn listDir(t: *Case, p: []const u8) ![]const []const u8 {
        const d = try Dir.cwd().openDir(io, p, .{ .iterate = true });
        defer d.close(io);
        var names: std.ArrayList([]const u8) = .empty;
        var it = d.iterate();
        while (try it.next(io)) |e| try names.append(t.a, try t.a.dupe(u8, e.name));
        return names.items;
    }

    pub fn symlink(t: *Case, target: []const u8, link: []const u8) !void {
        _ = t;
        try Dir.cwd().symLink(io, target, link, .{});
    }

    /// a sparse file of `size` bytes: takes no disk space
    pub fn sparse(t: *Case, p: [:0]const u8, size: u64) !void {
        try t.writeFile(p, "");
        if (truncate(p.ptr, @intCast(size)) != 0) return t.fail("truncate {s} failed", .{p});
    }
};

// ---------------------------------------------------------------------------
// the hostile sender, run against a real receiver

pub const Start = union(enum) { index: u64, skip, none };

pub const HostileOpts = struct {
    read_replies: u32 = 2,
    chunks: []const []const u8 = &.{},
    start: Start = .{ .index = 0 },
};

/// After the receiver's first reply (HAVE) the client sends START(index), or SKIP,
/// or nothing, then the chunks. Returns the receiver's exit.
pub fn hostile(t: *Case, msgs: []const []const u8, o: HostileOpts) !Exit {
    var r = try Receiver.start(t, t.dst, null);
    defer r.kill();
    var cl = try Client.connect(t);
    defer cl.close();
    _ = cl.sendMsgs(msgs);
    if (cl.reply() != null) {
        switch (o.start) {
            .skip => {
                _ = cl.sendMsgs(&.{try mSkip(t.a)});
            },
            .index => |i| {
                _ = cl.sendMsgs(&.{try mStart(t.a, i)});
            },
            .none => {},
        }
        _ = cl.sendMsgs(o.chunks);
        var k: u32 = 1;
        while (k < o.read_replies) : (k += 1) _ = cl.reply();
    }
    cl.close();
    const f = try r.finish(t, 20_000);
    return f.exit;
}

pub fn expectRejected(t: *Case, e: Exit, name: ?[]const u8) !void {
    if (e.ok()) return t.fail("receiver exited 0 (accepted the transfer)", .{});
    if (name) |n| if (t.exists(try t.dstPath(n))) return t.fail("{s} was created", .{n});
}

// ---------------------------------------------------------------------------
// running a list of tests

pub const TestFn = *const fn (*Case) anyerror!void;
pub const Test = struct { name: []const u8, finding: []const u8, func: TestFn };

pub fn T(name: []const u8, finding: []const u8, func: TestFn) Test {
    return .{ .name = name, .finding = finding, .func = func };
}

pub const RunOptions = struct {
    unc: [:0]const u8,
    filter: []const u8 = "",
    keep: bool = false,
    /// name of the temp directory, before -XXXXXX
    tmp_prefix: []const u8,
};

/// runs every test whose name contains o.filter, each in a fresh directory, prints
/// one line per test and a summary, and exits: 0 if all passed
pub fn runTests(init: std.process.Init, tests: []const Test, o: RunOptions) !noreturn {
    io = init.io;
    unc_path = o.unc;
    const gpa = init.gpa;

    // a peer that closes must not kill the harness; leaks are a known design choice
    _ = signal(SIGPIPE, SIG_IGN);
    _ = setenv("ASAN_OPTIONS", "detect_leaks=0", 0);

    // one temp directory for the run, one subdirectory per test
    const tmp = if (c.getenv("TMPDIR")) |d| mem.span(d) else "/tmp";
    const template = try init.arena.allocator().printSentinel("{s}/{s}-XXXXXX", .{ mem.trimEnd(u8, tmp, "/"), o.tmp_prefix }, 0);
    const base_c = mkdtemp(template.ptr) orelse {
        std.debug.print("cannot create a temp directory under {s}\n", .{tmp});
        std.process.exit(1);
    };
    const base = mem.span(base_c);

    var passed: u32 = 0;
    var failed: u32 = 0;
    var seed: u64 = 0x9E3779B97F4A7C15;
    for (tests) |tc| {
        if (!contains(tc.name, o.filter)) continue;

        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        const a = arena_state.allocator();

        const dir_name = try a.dupe(u8, tc.name);
        mem.replaceScalar(u8, dir_name, '/', '_');
        const root = try a.print("{s}/{s}", .{ base, dir_name });
        const src = try a.print("{s}/src", .{root});
        const dst = try a.print("{s}/dst", .{root});
        try Dir.cwd().createDirPath(io, src);
        try Dir.cwd().createDirPath(io, dst);

        seed +%= 0x9E3779B97F4A7C15;
        var t: Case = .{ .a = a, .root = root, .src = src, .dst = dst, .rng = seed | 1 };
        const t0 = nowMs();
        var status: []const u8 = "PASS";
        var why: []const u8 = "";
        tc.func(&t) catch |err| switch (err) {
            error.TestFailed => {
                status = "FAIL";
                why = t.why;
            },
            else => {
                // a bug in the test or the harness, or an unexpected system error
                status = "ERROR";
                why = a.print("{s}", .{@errorName(err)}) catch "?";
            },
        };
        const secs: f64 = @as(f64, @floatFromInt(nowMs() - t0)) / 1000.0;
        if (tc.finding.len > 0) {
            std.debug.print("{s:<5} {s:<50} {d:>5.1}s  [{s}]\n", .{ status, tc.name, secs, tc.finding });
        } else {
            std.debug.print("{s:<5} {s:<50} {d:>5.1}s\n", .{ status, tc.name, secs });
        }
        if (why.len > 0) {
            var lines = mem.splitScalar(u8, why, '\n');
            while (lines.next()) |line| std.debug.print("      {s}\n", .{line});
            failed += 1;
        } else passed += 1;
    }

    if (o.keep) {
        std.debug.print("temp files kept in {s}\n", .{base});
    } else {
        Dir.cwd().deleteTree(io, base) catch {};
    }
    if (passed + failed == 0) {
        std.debug.print("no test name contains \"{s}\"\n", .{o.filter});
        std.process.exit(1);
    }
    std.debug.print("\n{d} passed, {d} failed\n", .{ passed, failed });
    std.process.exit(if (failed == 0) 0 else 1);
}

/// for numeric options: the next argument as Int, or null if it is missing or not a number
pub fn nextInt(comptime Int: type, args: []const [:0]const u8, i: *usize) ?Int {
    i.* += 1;
    if (i.* >= args.len) return null;
    return std.fmt.parseInt(Int, args[i.*], 10) catch null;
}
