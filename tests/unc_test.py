#!/usr/bin/env python3
"""End-to-end tests for unc.

Builds unc with build.zig's warning flags (debug: ASan + UBSan) and runs real
receiver/sender pairs on 127.0.0.1:10224, plus a hand-written client that
speaks the wire format directly so it can send things the real sender never
would.

    python3 tests/unc_test.py            # build, run every test
    python3 tests/unc_test.py -k resume  # only tests whose name contains "resume"
    python3 tests/unc_test.py --unit     # also build and run tests/unit_check.c
    python3 tests/unc_test.py --unc ./unc --no-build   # test an existing binary

Each test that covers a review finding names it in [brackets], using the
same ids as the review checklist. Those tests assert the FIXED behaviour, so
they fail until the finding is fixed. Exit status is 0 only if everything
passed. Needs Python 3.8+ and a C compiler; Linux or macOS.
"""
import argparse
import ctypes
import functools
import os
import pty
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BUILD = os.path.join(HERE, 'build')
PORT = 10224                     # UNC_PORT_DEFAULT; the tests pass it explicitly
CHUNK = 512 * 1024               # UNC_CHUNK_LEN_DEFAULT, the sender's chunk_len

ENV = dict(os.environ)
# Leaks are a known finding and LeakSanitizer would turn every run into exit 1.
ENV.setdefault('ASAN_OPTIONS', 'detect_leaks=0')
ENV.setdefault('UBSAN_OPTIONS', 'print_stacktrace=1:halt_on_error=1')

UNC = None
xxh3 = None

# wire format: u8 type + u32 length, little endian
HANDSHAKE, FILE, CHUNKMSG, DONE, HAVE, SKIP, START, ERROR = 1, 2, 3, 4, 5, 6, 7, 8


class Fail(Exception):
    pass


# ---------------------------------------------------------------------------
# build

def run_cc(args):
    cc = os.environ.get('CC', 'cc')
    r = subprocess.run([cc] + args, capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit('build failed: %s %s\n%s' % (cc, ' '.join(args), r.stderr))


@functools.lru_cache(maxsize=None)
def dev_flags():
    """The strict compiler flags from build.zig's c_flags list, so the tests build
    unc exactly as development does. Warning flags the local compiler does not
    know are dropped with a note (an older Apple clang lacks -Wformat-signedness)."""
    path = os.path.join(ROOT, 'build.zig')
    try:
        text = open(path).read()
    except OSError as e:
        sys.exit('cannot read %s: %s' % (path, e))
    m = re.search(r'const\s+c_flags\s*=\s*\[_\]\[\]const u8\s*\{(.*?)\};', text, re.S)
    if not m:
        sys.exit('%s: no "const c_flags = [_][]const u8{ ... };" list' % path)
    flags = re.findall(r'"([^"]*)"', m.group(1))
    cc = os.environ.get('CC', 'cc')
    kept = []
    for f in flags:
        if f.startswith('-W') and f != '-Werror':
            probe = subprocess.run([cc, '-Werror', f, '-x', 'c', '-c', '-o', os.devnull, '-'],
                                   input='int unc_probe;\n', capture_output=True, text=True)
            if probe.returncode != 0:
                print('note: %s does not know %s; building without it' % (cc, f))
                continue
        kept.append(f)
    return tuple(kept)


def build_flags(sanitize):
    """debug: build.zig's flags, no optimisation (so no _FORTIFY_SOURCE, which
    needs it), plus sanitizers. release: build.zig's flags plus -O3."""
    flags = list(dev_flags())
    if sanitize:
        return [f for f in flags if not f.startswith('-D_FORTIFY_SOURCE')] + ['-g', '-fsanitize=undefined,address']
    return flags + ['-O3']


def build(sanitize):
    os.makedirs(BUILD, exist_ok=True)
    out = os.path.join(BUILD, 'unc')
    run_cc([os.path.join(ROOT, 'unc.c'), '-o', out] + build_flags(sanitize))
    return out


def build_shim():
    lib = os.path.join(BUILD, 'libxxh3shim.so')
    run_cc(['-O2', '-shared', '-fPIC', '-I', ROOT, os.path.join(HERE, 'xxh3_shim.c'), '-o', lib])
    f = ctypes.CDLL(lib).unc_test_xxh3
    f.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    f.restype = ctypes.c_ulonglong
    return lambda b: f(b, len(b))


# ---------------------------------------------------------------------------
# processes

def sanitizer_report(text):
    for marker in ('runtime error:', 'AddressSanitizer', 'LeakSanitizer'):
        i = text.find(marker)
        if i >= 0:
            return text[max(0, i - 200): i + 600]
    return None


class Receiver:
    """unc recv DIR, started and waited for. stdout goes to a pty so the
    'listening on' line is seen even while stdout is block-buffered."""

    def __init__(self, tc, dst, port=None):
        self.tc = tc
        self.errpath = tc.path('recv-%d.err' % tc.next_id())
        for attempt in range(25):
            self.errf = open(self.errpath, 'w+')
            master, slave = pty.openpty()
            argv = [UNC, 'recv', dst] + ([str(port)] if port is not None else [])
            self.p = subprocess.Popen(argv, stdin=subprocess.DEVNULL,
                                      stdout=slave, stderr=self.errf, env=ENV)
            os.close(slave)
            self.master = master
            if self._wait_listening():
                return
            self.kill()
            if 'in use' not in self.stderr():
                break
            time.sleep(0.2)
        raise Fail('receiver did not start listening:\n' + self.stderr())

    def _wait_listening(self, timeout=10.0):
        out = b''
        end = time.time() + timeout
        while time.time() < end:
            if b'listening' in out or 'listening' in self.stderr():
                return True
            if self.p.poll() is not None:
                return False
            r, _, _ = select.select([self.master], [], [], 0.05)
            if r:
                try:
                    out += os.read(self.master, 4096)
                except OSError:
                    pass
        return False

    def stderr(self):
        self.errf.flush()
        with open(self.errpath, errors='replace') as f:
            return f.read()

    def finish(self, timeout=20.0):
        """wait for exit; returns (exit code or 'timeout', stderr)"""
        try:
            rc = self.p.wait(timeout)
        except subprocess.TimeoutExpired:
            self.kill()
            rc = 'timeout'
        self.close()
        err = self.stderr()
        rep = sanitizer_report(err)
        if rep:
            raise Fail('sanitizer report in receiver:\n' + rep)
        return rc, err

    def kill(self):
        if self.p.poll() is None:
            self.p.kill()
            self.p.wait()
        self.close()

    def close(self):
        if self.master is not None:
            os.close(self.master)
            self.master = None

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.kill()


def send(path, timeout=30.0, address='127.0.0.1', port=PORT, argv=None):
    """unc send ADDRESS PORT PATH; returns (exit code or 'timeout', stderr, seconds).
    argv replaces the arguments after 'send' entirely (for usage tests)."""
    t0 = time.time()
    args = [UNC, 'send'] + (argv if argv is not None else [address, str(port), path])
    try:
        r = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, errors='replace', timeout=timeout, env=ENV)
        rc, err = r.returncode, r.stderr
    except subprocess.TimeoutExpired as e:
        rc = 'timeout'
        err = e.stderr.decode(errors='replace') if isinstance(e.stderr, bytes) else (e.stderr or '')
    dt = time.time() - t0
    rep = sanitizer_report(err)
    if rep:
        raise Fail('sanitizer report in sender:\n' + rep)
    return rc, err, dt


def resume_index(sender_err):
    """the RESUME index the sender printed, or None if it prints none"""
    m = re.search(r'msg\.index = (\d+)', sender_err)
    return int(m.group(1)) if m else None


# ---------------------------------------------------------------------------
# hand-written client

def hdr(t, n):
    return struct.pack('<BI', t, n)


def m_handshake(version=1, num_files=1, pad=b''):
    p = struct.pack('<II', version, num_files) + pad
    return hdr(HANDSHAKE, len(p)) + p


def m_file(size, chunk_len, name, pad=b''):
    p = struct.pack('<QII', size, chunk_len, len(name)) + name   # no NUL on the wire
    p += pad
    return hdr(FILE, len(p)) + p


def m_start(index):
    p = struct.pack('<Q', index)
    return hdr(START, len(p)) + p


def m_skip():
    return hdr(SKIP, 0)


def m_chunk(index, data, hash_=None):
    """CHUNK frame: u64 index, u64 hash, u32 len, data. hash_ defaults to the real XXH3 of data."""
    h = xxh3(data) if hash_ is None else hash_
    p = struct.pack('<QQI', index, h, len(data)) + data
    return hdr(CHUNKMSG, len(p)) + p


def chunks_of(data, cl=CHUNK):
    return [data[i:i + cl] for i in range(0, len(data), cl)]


class Client:
    def __init__(self):
        self.s = socket.create_connection(('127.0.0.1', PORT), timeout=10)

    def send(self, *msgs):
        for m in msgs:
            try:
                self.s.sendall(m)
            except OSError:
                return False
        return True

    def reply(self):
        """next message type from the receiver, or None if it closed"""
        try:
            h = b''
            while len(h) < 5:
                c = self.s.recv(5 - len(h))
                if not c:
                    return None
                h += c
            t, n = struct.unpack('<BI', h)
            got = 0
            while got < n:
                c = self.s.recv(n - got)
                if not c:
                    return None
                got += len(c)
            return t
        except OSError:
            return None

    def frame(self):
        """next (type, payload) from the receiver, or None if it closed"""
        try:
            h = b''
            while len(h) < 5:
                c = self.s.recv(5 - len(h))
                if not c:
                    return None
                h += c
            t, n = struct.unpack('<BI', h)
            p = b''
            while len(p) < n:
                c = self.s.recv(n - len(p))
                if not c:
                    return None
                p += c
            return t, p
        except OSError:
            return None

    def close(self):
        self.s.close()


# ---------------------------------------------------------------------------
# tests

TESTS = []


def test(group, finding=None):
    def deco(f):
        TESTS.append((group + '/' + f.__name__, finding, f))
        return f
    return deco


class Case:
    def __init__(self, root):
        self.root = root
        self.src = os.path.join(root, 'src')
        self.dst = os.path.join(root, 'dst')
        os.makedirs(self.src)
        os.makedirs(self.dst)
        self.n = 0

    def next_id(self):
        self.n += 1
        return self.n

    def path(self, *p):
        return os.path.join(self.root, *p)

    def write_src(self, name, data):
        p = os.path.join(self.src, name)
        with open(p, 'wb') as f:
            f.write(data)
        return p

    def transfer(self, name, data, timeout=30.0):
        """write src/name, run receiver + sender; returns (sender_err, receiver_err)"""
        p = self.write_src(name, data)
        with Receiver(self, self.dst) as r:
            rc_s, err_s, _ = send(p, timeout)
            rc_r, err_r = r.finish()
        if rc_s != 0 or rc_r != 0:
            raise Fail('transfer failed: sender rc=%s receiver rc=%s\nsender: %s\nreceiver: %s'
                       % (rc_s, rc_r, err_s.strip()[-400:], err_r.strip()[-400:]))
        self.expect_file(name, data)
        return err_s, err_r

    def expect_file(self, name, data):
        p = os.path.join(self.dst, name)
        if not os.path.isfile(p):
            raise Fail('%s missing from destination' % name)
        with open(p, 'rb') as f:
            got = f.read()
        if got != data:
            first = next((i for i in range(min(len(got), len(data))) if got[i] != data[i]), min(len(got), len(data)))
            raise Fail('%s differs: %d bytes, expected %d, first difference at offset %d'
                       % (name, len(got), len(data), first))
        if os.path.exists(p + '.part'):
            raise Fail('%s.part left behind' % name)

    def expect_index(self, err_s, want):
        got = resume_index(err_s)
        if got is not None and got != want:
            raise Fail('resumed at chunk %d, expected %d' % (got, want))


def rand(n):
    return os.urandom(n)


# ---- transfers and resume (these pass on the current code) -----------------

@test('resume')
def fresh_transfer(t):
    t.transfer('a.bin', rand(3000000))


@test('resume')
def sizes_around_chunk_boundaries(t):
    for n in (1, CHUNK - 1, CHUNK, CHUNK + 1, 4 * CHUNK):
        t.transfer('s%d.bin' % n, rand(n))


@test('resume')
def empty_file(t):
    t.transfer('empty.bin', b'')


@test('resume')
def empty_over_non_empty(t):
    t.transfer('e.bin', rand(1000000))
    t.transfer('e.bin', b'')


@test('resume')
def identical_resend_leaves_file_alone(t):
    data = rand(3000000)
    t.transfer('a.bin', data)
    st = os.stat(os.path.join(t.dst, 'a.bin'))
    t.transfer('a.bin', data)
    st2 = os.stat(os.path.join(t.dst, 'a.bin'))
    if (st.st_ino, st.st_mtime_ns) != (st2.st_ino, st2.st_mtime_ns):
        raise Fail('destination file was rewritten although it was already identical')


@test('resume')
def source_grew(t):
    a = rand(3000000)
    t.transfer('a.bin', a)
    err_s, _ = t.transfer('a.bin', a + rand(1000000))
    t.expect_index(err_s, 3000000 // CHUNK)


@test('resume')
def one_byte_changed(t):
    a = bytearray(rand(3000000))
    t.transfer('a.bin', bytes(a))
    a[1500000] ^= 0xFF
    err_s, _ = t.transfer('a.bin', bytes(a))
    t.expect_index(err_s, 1500000 // CHUNK)


@test('resume')
def chunks_2_and_4_differ(t):
    a = bytearray(rand(4 * CHUNK))
    t.transfer('a.bin', bytes(a))
    a[1 * CHUNK + 7] ^= 1
    a[3 * CHUNK + 7] ^= 1
    err_s, _ = t.transfer('a.bin', bytes(a))
    t.expect_index(err_s, 1)


@test('resume')
def source_shrank(t):
    a = rand(3000000)
    t.transfer('a.bin', a)
    t.transfer('a.bin', a[:700000])


@test('resume')
def source_shrank_to_exact_chunks(t):
    a = rand(3000000)
    t.transfer('a.bin', a)
    t.transfer('a.bin', a[:2 * CHUNK])


@test('resume')
def leftover_part_unaligned_prefix(t):
    a = rand(3000000)
    with open(os.path.join(t.dst, 'a.bin.part'), 'wb') as f:
        f.write(a[:1200000])
    err_s, _ = t.transfer('a.bin', a)
    t.expect_index(err_s, 2)


@test('resume')
def leftover_part_with_junk(t):
    a = rand(3000000)
    with open(os.path.join(t.dst, 'a.bin.part'), 'wb') as f:
        f.write(a[:2 * CHUNK] + rand(5000000))
    err_s, _ = t.transfer('a.bin', a)
    t.expect_index(err_s, 2)


@test('resume', 'clobber-old')
def failed_update_keeps_old_file(t):
    old = rand(5 * CHUNK)
    t.transfer('a.bin', old)
    new = bytearray(old)
    new[2 * CHUNK + 1] ^= 1                        # chunks 0-1 match, 2-4 differ
    new = bytes(new)
    cs = chunks_of(new)
    with Receiver(t, t.dst) as r:
        c = Client()
        c.send(m_handshake(), m_file(len(new), CHUNK, b'a.bin'))
        c.reply()
        c.send(m_start(2), m_chunk(2, cs[2]))        # keep chunks 0-1, one new chunk, then vanish
        time.sleep(0.3)
        c.close()
        r.finish()
    with open(os.path.join(t.dst, 'a.bin'), 'rb') as f:
        if f.read() != old:
            raise Fail('the old a.bin was lost or changed by a failed update')
    t.transfer('a.bin', new)                       # and the update still completes later


@test('hostile', 'symlink-part')
def dangling_symlink_part_with_old_file(t):
    t.transfer('a.bin', rand(3 * CHUNK))
    target = t.path('created-by-attacker')
    os.symlink(target, os.path.join(t.dst, 'a.bin.part'))
    p = t.write_src('a.bin', rand(3 * CHUNK))
    with Receiver(t, t.dst) as r:
        send(p)
        r.finish()
    if os.path.exists(target):
        raise Fail('the receiver followed a dangling a.bin.part symlink and created %s' % os.path.basename(target))


@test('resume')
def sender_disconnects_then_resumes(t):
    a = rand(5 * CHUNK)
    cs = chunks_of(a)
    with Receiver(t, t.dst) as r:
        c = Client()
        c.send(m_handshake(), m_file(len(a), CHUNK, b'a.bin'))
        c.reply()
        c.send(m_start(0), m_chunk(0, cs[0]), m_chunk(1, cs[1]))
        time.sleep(0.3)
        c.close()
        rc, _ = r.finish()
    if rc == 0:
        raise Fail('receiver exited 0 after the sender vanished mid-file')
    part = os.path.join(t.dst, 'a.bin.part')
    if not os.path.exists(part) or os.path.getsize(part) < 2 * CHUNK:
        raise Fail('expected a .part with the 2 received chunks')
    err_s, _ = t.transfer('a.bin', a)
    t.expect_index(err_s, 2)


# ---- hostile peer (fail until the finding is fixed) ------------------------

def hostile(t, msgs, read_replies=2, chunks=(), start=0):
    """run a receiver against the hand-written client; returns receiver rc.
    After the receiver's first reply (HAVE) the client sends START(start), or SKIP
    when start is 'skip', or nothing when start is None, then the chunks."""
    with Receiver(t, t.dst) as r:
        c = Client()
        c.send(*msgs)
        if c.reply() is not None:
            if start == 'skip':
                c.send(m_skip())
            elif start is not None:
                c.send(m_start(start))
            c.send(*chunks)
            for _ in range(read_replies - 1):
                c.reply()
        c.close()
        rc, _ = r.finish()
    return rc


def expect_rejected(t, rc, name):
    if rc == 0:
        raise Fail('receiver exited 0 (accepted the transfer)')
    if name is not None and os.path.exists(os.path.join(t.dst, name)):
        raise Fail('%s was created' % name)


@test('hostile', 'size-check')
def size_without_chunks(t):
    # an 8 GiB file the receiver doesn't have, then SKIP ("you already have it")
    rc = hostile(t, [m_handshake(), m_file(8 * 1024 ** 3, CHUNK, b'big.bin')], start='skip')
    expect_rejected(t, rc, 'big.bin')


@test('hostile', 'size-check')
def short_chunk_frames(t):
    frames = [rand(100) for _ in range(3)]          # 3 x 100 B for a 3 x 1024 B file
    rc = hostile(t, [m_handshake(), m_file(3 * 1024, 1024, b'short.bin')],
                 chunks=[m_chunk(i, d) for i, d in enumerate(frames)])
    expect_rejected(t, rc, 'short.bin')


@test('hostile', 'msg-len-exact')
def trailing_bytes_after_messages(t):
    data = rand(1000)
    rc = hostile(t, [m_handshake(pad=b'J' * 88), m_file(len(data), CHUNK, b'trail.bin', pad=b'K' * 50)],
                 chunks=[m_chunk(0, data)])
    expect_rejected(t, rc, 'trail.bin')


@test('hostile', 'msg-len-exact')
def num_files_not_one(t):
    data = rand(1000)
    rc = hostile(t, [m_handshake(num_files=2), m_file(len(data), CHUNK, b'two.bin')],
                 chunks=[m_chunk(0, data)])
    if rc == 0:
        raise Fail('receiver announced 2 files, got 1, and exited 0')


@test('hostile', 'ansi-name')
def control_characters_in_name(t):
    data = rand(1000)
    rc = hostile(t, [m_handshake(), m_file(len(data), CHUNK, b'\x1b[31mRED\x1b[0m\x07bell')],
                 chunks=[m_chunk(0, data)])
    bad = [n for n in os.listdir(t.dst) if any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in n)]
    if bad or rc == 0:
        raise Fail('name with control characters accepted (rc=%s, created: %r)' % (rc, bad))


@test('hostile', 'ansi-name')
def control_character_at_end_of_name(t):
    data = rand(1000)
    rc = hostile(t, [m_handshake(), m_file(len(data), CHUNK, b'bell\x07')],
                 chunks=[m_chunk(0, data)])
    if rc == 0 or os.path.exists(os.path.join(t.dst, 'bell\x07')):
        raise Fail('a name ending in a control character was accepted')


@test('hostile')
def name_with_trailing_nul_rejected(t):
    data = rand(10)
    rc = hostile(t, [m_handshake(), m_file(len(data), CHUNK, b'old-style.bin\0')],
                 chunks=[m_chunk(0, data)])
    if rc == 0:
        raise Fail('a name with a NUL at the end (old wire format) was accepted')


@test('hostile')
def path_names_rejected(t):
    data = rand(10)
    for name in (b'.', b'..', b'../escape.bin', b'a/b.bin', b'/abs.bin', b'back\\slash.bin', b'nul\0inside'):
        rc = hostile(t, [m_handshake(), m_file(len(data), CHUNK, name)], chunks=[m_chunk(0, data)])
        if rc == 0:
            raise Fail('name %r accepted' % name)
    stray = sorted(set(os.listdir(t.root)) - {'src', 'dst'} - {n for n in os.listdir(t.root) if n.startswith('recv-')})
    if stray or os.listdir(t.dst):
        raise Fail('files written: %r %r' % (stray, os.listdir(t.dst)))


@test('hostile', 'symlink-part')
def symlinked_part_file(t):
    victim = t.path('victim.txt')
    with open(victim, 'wb') as f:
        f.write(b'ORIGINAL\n')
    os.symlink(victim, os.path.join(t.dst, 'x.bin.part'))
    p = t.write_src('x.bin', rand(100000))
    with Receiver(t, t.dst) as r:
        send(p)
        r.finish()
    with open(victim, 'rb') as f:
        if f.read() != b'ORIGINAL\n':
            raise Fail('the write went through the symlink into victim.txt')


@test('hostile', 'symlink-part')
def fifo_part_file(t):
    os.mkfifo(os.path.join(t.dst, 'x.bin.part'))
    p = t.write_src('x.bin', rand(100000))
    with Receiver(t, t.dst) as r:
        rc_s, _, _ = send(p, timeout=5)
        rc_r, _ = r.finish(timeout=2)
    if rc_s == 'timeout' or rc_r == 'timeout':
        raise Fail('a named pipe called x.bin.part made the transfer hang')
    if rc_r == 0:
        raise Fail('receiver exited 0 although x.bin.part is not a regular file')


@test('hostile', 'symlink-part')
def symlinked_full_file(t):
    victim = t.path('victim.bin')
    with open(victim, 'wb') as f:
        f.write(b'ORIGINAL\n')
    os.symlink(victim, os.path.join(t.dst, 'x.bin'))
    p = t.write_src('x.bin', rand(100000))
    with Receiver(t, t.dst) as r:
        send(p, timeout=10)
        rc_r, _ = r.finish(timeout=5)
    with open(victim, 'rb') as f:
        if f.read() != b'ORIGINAL\n':
            raise Fail('the receiver wrote through a symlink called x.bin into victim.bin')
    if rc_r == 0:
        raise Fail('receiver exited 0 although x.bin is a symlink')


@test('hostile', 'step-1')
def chunk_with_wrong_index(t):
    data = rand(3 * CHUNK)
    cs = chunks_of(data)
    rc = hostile(t, [m_handshake(), m_file(len(data), CHUNK, b'idx.bin')],
                 chunks=[m_chunk(0, cs[0]), m_chunk(2, cs[2]), m_chunk(1, cs[1])])   # 2 arrives before 1
    expect_rejected(t, rc, 'idx.bin')


@test('hostile', 'step-1')
def chunk_with_wrong_hash(t):
    data = rand(1000)
    rc = hostile(t, [m_handshake(), m_file(len(data), CHUNK, b'hash.bin')],
                 chunks=[m_chunk(0, data, hash_=xxh3(data) ^ 1)])
    expect_rejected(t, rc, 'hash.bin')


@test('hostile', 'step-2')
def start_beyond_what_receiver_has(t):
    data = rand(3 * CHUNK)
    cs = chunks_of(data)
    # receiver has nothing, so HAVE is empty; START(2) claims it may keep chunks 0-1
    rc = hostile(t, [m_handshake(), m_file(len(data), CHUNK, b'gap.bin')],
                 start=2, chunks=[m_chunk(2, cs[2])])
    expect_rejected(t, rc, 'gap.bin')


@test('hostile', 'step-2')
def start_beyond_end_of_file(t):
    old = rand(3 * CHUNK)
    t.transfer('end.bin', old)
    # receiver has 3 chunks; the new file has 1 chunk; START(3) is past its end
    rc = hostile(t, [m_handshake(), m_file(1000, CHUNK, b'end.bin')], start=3)
    if rc == 0:
        raise Fail('receiver accepted START past the end of the file')
    with open(os.path.join(t.dst, 'end.bin'), 'rb') as f:
        if f.read() != old:
            raise Fail('end.bin was changed')


@test('hostile', 'skip-size')
def skip_promotes_part_of_wrong_size(t):
    # a 1000-byte .part; the client claims the file is 8 GiB and says SKIP.
    # The receiver must not promote the .part: the sizes differ, so it can't be complete.
    with open(os.path.join(t.dst, 'sk.bin.part'), 'wb') as f:
        f.write(rand(1000))
    rc = hostile(t, [m_handshake(), m_file(8 * 1024 ** 3, CHUNK, b'sk.bin')], start='skip')
    expect_rejected(t, rc, 'sk.bin')


@test('hostile', 'skip-size')
def skip_on_full_file_of_wrong_size(t):
    # the receiver has a 1000-byte sk2.bin; the client says the file is 5000 bytes, then SKIP.
    # Answering DONE would tell the sender the receiver has a file it doesn't have.
    old = rand(1000)
    t.transfer('sk2.bin', old)
    rc = hostile(t, [m_handshake(), m_file(5000, CHUNK, b'sk2.bin')], start='skip')
    if rc == 0:
        raise Fail('receiver answered DONE for a file of a different size')
    with open(os.path.join(t.dst, 'sk2.bin'), 'rb') as f:
        if f.read() != old:
            raise Fail('sk2.bin was changed')


@test('hostile', 'size-int64')
def size_above_int64_max(t):
    # off_t is signed: a size of 2^63 or more turns negative in ftruncate and pwrite.
    # The receiver must refuse it at FILE, before hashing or answering with HAVE.
    with Receiver(t, t.dst) as r:
        c = Client()
        c.send(m_handshake(), m_file(2 ** 63 + 1, CHUNK, b'neg.bin'))
        got = c.reply()
        c.close()
        rc, _ = r.finish()
    if got is not None and got != ERROR:
        raise Fail('receiver answered FILE (message kind %d) instead of refusing the size' % got)
    expect_rejected(t, rc, 'neg.bin')


@test('hostile', 'size-int64')
def file_whose_have_cannot_fit(t):
    # 1 TiB in 1-byte chunks: 2^40 chunks, far more hashes than one HAVE can carry.
    # The receiver must refuse at FILE, like the sender does before dialing; otherwise
    # a hostile sender can make it hash an existing file one byte at a time.
    with Receiver(t, t.dst) as r:
        c = Client()
        c.send(m_handshake(), m_file(2 ** 40, 1, b'tiny_chunks.bin'))
        got = c.reply()
        c.close()
        rc, _ = r.finish()
    if got is not None and got != ERROR:
        raise Fail('receiver answered FILE (message kind %d) although its HAVE could not fit' % got)
    expect_rejected(t, rc, 'tiny_chunks.bin')


@test('hostile', 'error-msg')
def refusal_carries_the_reason(t):
    # a 251-character name is refused; the receiver must say so in an ERROR frame
    with Receiver(t, t.dst) as r:
        c = Client()
        c.send(m_handshake(), m_file(10, CHUNK, b'n' * 251))
        f = c.frame()
        c.close()
        r.finish()
    if f is None:
        raise Fail('receiver closed without an ERROR frame')
    k, payload = f
    if k != ERROR:
        raise Fail('expected ERROR (8), got message kind %d' % k)
    if len(payload) < 4 or struct.unpack('<I', payload[:4])[0] != len(payload) - 4:
        raise Fail('ERROR payload is not u32 len + text: %r' % payload[:40])
    text = payload[4:].decode(errors='replace')
    if '250' not in text and 'long' not in text:
        raise Fail('ERROR text does not say what was wrong: %r' % text)


@test('hostile')
def name_of_250_characters(t):
    t.transfer('n' * 246 + '.bin', rand(1000))


@test('hostile', 'name-len, no-error-msg')
def name_of_251_characters(t):
    name = 'n' * 247 + '.bin'
    p = t.write_src(name, rand(1000))
    with Receiver(t, t.dst) as r:
        rc_s, err_s, _ = send(p)
        r.finish()
    if rc_s == 0 and os.path.exists(os.path.join(t.dst, name)):
        return                                    # fixed by supporting the name
    if rc_s == 0:
        raise Fail('sender exited 0 but no file arrived')
    last = err_s.strip().splitlines()[-1] if err_s.strip() else ''
    if 'connection closed' in last or 'reset' in last.lower():
        raise Fail('sender was not told why: %r' % last)


@test('hostile', 'listener-open')
def second_sender_is_refused(t):
    p = t.write_src('b.bin', rand(1000))
    with Receiver(t, t.dst):
        c = Client()
        c.send(m_handshake())                     # hold the receiver
        rc, _, dt = send(p, timeout=5)
        c.close()
    if rc == 'timeout':
        raise Fail('second sender hung for 5 s instead of being refused')
    if rc == 0:
        raise Fail('second sender exited 0')


# ---- sender-side faults ------------------------------------------------------

@test('sender', 'nonregular')
def send_dev_zero(t):
    with Receiver(t, t.dst):
        rc, _, _ = send('/dev/zero', timeout=5)
    if rc == 'timeout':
        raise Fail('still running after 5 s')
    if rc == 0:
        raise Fail('exited 0')


@test('sender', 'symlink-part')
def send_symlink_to_file(t):
    data = rand(100000)
    real = t.write_src('real.bin', data)
    os.symlink(real, os.path.join(t.src, 'link.bin'))
    with Receiver(t, t.dst) as r:
        rc_s, err_s, _ = send(os.path.join(t.src, 'link.bin'))
        rc_r, _ = r.finish(timeout=5)
    if rc_s != 0:
        raise Fail('sending a symlink to a regular file failed: %s' % err_s.strip()[-200:])
    t.expect_file('link.bin', data)


@test('sender')
def send_directory_or_missing(t):
    for p in (t.src, t.path('does-not-exist')):
        rc, _, _ = send(p, timeout=5)
        if rc == 0 or rc == 'timeout':
            raise Fail('send %s: rc=%s' % (os.path.basename(p), rc))


@test('sender')
def send_to_hostname(t):
    data = rand(100000)
    p = t.write_src('h.bin', data)
    with Receiver(t, t.dst) as r:
        rc, err, _ = send(p, address='localhost')
        r.finish()
    if rc != 0:
        raise Fail('send to "localhost" failed: %s' % err.strip()[-200:])
    t.expect_file('h.bin', data)


@test('sender')
def send_usage_errors(t):
    p = t.write_src('u.bin', rand(10))
    for argv in ([], [p], ['127.0.0.1', str(PORT), p, 'extra']):
        rc, err, _ = send(None, timeout=5, argv=argv)
        if rc == 0 or rc == 'timeout':
            raise Fail('unc send %r: rc=%s' % (argv, rc))
        if 'usage' not in err:
            raise Fail('unc send %r printed no usage line: %r' % (argv, err.strip()[-200:]))


@test('cli', 'qol-port')
def default_and_custom_ports(t):
    # recv DIRPATH [PORT] and send ADDRESS [PORT] FILEPATH: PORT defaults to 10224
    data = rand(5000)
    p = t.write_src('dp.bin', data)
    with Receiver(t, t.dst) as r:                      # default port
        rc, err, _ = send(None, argv=['127.0.0.1', p])  # no PORT
        r.finish()
    if rc != 0:
        raise Fail('send without PORT to a default receiver failed: %r' % err.strip()[-200:])
    other = PORT + 1
    q = t.write_src('cp.bin', data)
    with Receiver(t, t.dst, port=other) as r:
        rc, err, _ = send(q, port=other)
        r.finish()
    if rc != 0:
        raise Fail('send to a receiver on port %d failed: %r' % (other, err.strip()[-200:]))
    for name in ('dp.bin', 'cp.bin'):
        with open(os.path.join(t.dst, name), 'rb') as f:
            if f.read() != data:
                raise Fail('%s arrived different' % name)


@test('cli', 'qol-port')
def recv_rejects_bad_port(t):
    for port in ('0', '65536', 'abc'):
        r = subprocess.run([UNC, 'recv', t.dst, port], stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, errors='replace', timeout=5, env=ENV)
        if r.returncode == 0 or 'port' not in r.stderr.lower():
            raise Fail('unc recv DIR %r: rc=%d %r' % (port, r.returncode, r.stderr.strip()[-200:]))


@test('sender', 'port-arg')
def send_rejects_bad_port(t):
    p = t.write_src('b.bin', rand(10))
    for port in ('0', '-1', '65536', '99999', 'abc', '10224x', ''):
        rc, err, dt = send(None, timeout=5, argv=['127.0.0.1', port, p])
        if rc == 0 or rc == 'timeout':
            raise Fail('port %r: rc=%s' % (port, rc))
        if 'port' not in err.lower():
            raise Fail('port %r was not reported as a bad port: %r' % (port, err.strip().splitlines()[-1] if err.strip() else ''))


@test('sender', 'extra-args')
def send_rejects_extra_arguments(t):
    # "unc send HOST PORT a b" must not quietly send only a
    a = t.write_src('x1.bin', rand(10))
    b = t.write_src('x2.bin', rand(10))
    with Receiver(t, t.dst) as r:
        rc, err, _ = send(None, timeout=5, argv=['127.0.0.1', str(PORT), a, b])
        r.kill()
    if rc == 0:
        raise Fail('unc send with two files exited 0 (sent only the first)')
    if 'usage' not in err:
        raise Fail('no usage line: %r' % err.strip()[-200:])


@test('sender', 'dial-reason')
def refused_connection_says_refused(t):
    p = t.write_src('r.bin', rand(10))
    rc, err, _ = send(p, timeout=10)
    last = err.strip().splitlines()[-1] if err.strip() else ''
    if rc == 0:
        raise Fail('exited 0 with no receiver')
    if 'refused' not in last.lower():
        raise Fail('last line does not say why: %r' % last)


@test('cli', 'usage-help')
def help_and_no_arguments(t):
    for argv in ([], ['-h'], ['--help']):
        r = subprocess.run([UNC] + argv, stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, errors='replace', timeout=5, env=ENV)
        out = r.stdout + r.stderr
        if 'unc send' not in out or 'unc recv' not in out:
            raise Fail('unc %s does not show both commands: %r' % (' '.join(argv), out.strip()[-200:]))
        if argv and r.returncode != 0:
            raise Fail('unc %s exited %d; asking for help is not an error' % (' '.join(argv), r.returncode))


def recv_exact(sock, n):
    b = b''
    while len(b) < n:
        c = sock.recv(n - len(b))
        if not c:
            return None
        b += c
    return b


def recv_frame(sock):
    """(type, payload) from the real sender, or None when it closed"""
    h = recv_exact(sock, 5)
    if h is None:
        return None
    k, n = struct.unpack('<BI', h)
    p = recv_exact(sock, n)
    return None if p is None else (k, p)


@test('sender', 'changed-while-sending')
def source_shrinks_while_sending(t):
    # A fake receiver accepts the real sender, sends an empty HAVE, lets the sender
    # fill the socket, then truncates the source to one chunk. The sender must notice
    # (a read shorter than FILE promised) instead of sending chunks of the wrong length.
    size = 64 * CHUNK
    p = t.write_src('shrink.bin', rand(size))
    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(('0.0.0.0', PORT))
    ls.listen(1)
    sp = subprocess.Popen([UNC, 'send', '127.0.0.1', str(PORT), p], stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=ENV)
    bad = None
    try:
        ls.settimeout(10)
        c, _ = ls.accept()
        ls.close()
        c.settimeout(10)
        recv_frame(c)                                # HANDSHAKE
        k, payload = recv_frame(c)                   # FILE
        fsize, cl = struct.unpack('<QI', payload[:12])
        c.sendall(hdr(HAVE, 4) + struct.pack('<I', 0))
        time.sleep(0.3)                              # the sender blocks on a full socket
        os.truncate(p, CHUNK)
        while True:
            f = recv_frame(c)
            if f is None:
                break
            k, payload = f
            if k == CHUNKMSG:
                i, _, n = struct.unpack('<QQI', payload[:20])
                want = min(cl, fsize - i * cl)
                if n != want and bad is None:
                    bad = (i, n, want)
                    break
        c.close()
    finally:
        try:
            sp.wait(15)
        except subprocess.TimeoutExpired:
            sp.kill()
            sp.wait()
        err = sp.stderr.read().decode(errors='replace')
    if bad is not None:
        raise Fail('sender sent chunk %d with %d bytes, FILE promised %d (source shrank)' % bad)
    if sp.returncode == 0:
        raise Fail('sender exited 0 although its file shrank: %r' % err.strip()[-200:])


@test('sender', 'size-int64')
def file_too_large_refused_before_dial(t):
    # A 4 TiB sparse file needs more hashes than one HAVE can carry (about 2 TiB at
    # 512 KiB chunks). The sender must say so before dialing, not truncate the limit.
    p = t.path('src', 'huge.bin')
    with open(p, 'wb') as f:
        f.truncate(4 * 1024 ** 4)                  # sparse: takes no disk space
    rc, err, _ = send(p, timeout=10)               # no receiver on purpose
    if rc == 0 or rc == 'timeout':
        raise Fail('rc=%s' % rc)
    if 'tcp_dial' in err or 'refused' in err.lower():
        raise Fail('sender tried to connect instead of refusing the size: %r' % err.strip().splitlines()[-1])


def fake_receiver_error(t, payload, declared_len=None):
    """Accept the real sender, read HANDSHAKE and FILE, answer with an ERROR frame
    carrying `payload` (declared length `declared_len`, default len(payload)).
    Returns (sender rc, sender stderr)."""
    p = t.write_src('fe.bin', rand(1000))
    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(('0.0.0.0', PORT))
    ls.listen(1)
    sp = subprocess.Popen([UNC, 'send', '127.0.0.1', str(PORT), p], stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=ENV)
    try:
        ls.settimeout(10)
        c, _ = ls.accept()
        ls.close()
        c.settimeout(10)
        recv_frame(c)                                # HANDSHAKE
        recv_frame(c)                                # FILE
        n = len(payload) if declared_len is None else declared_len
        try:
            c.sendall(hdr(ERROR, n) + payload)
        except OSError:
            pass
        time.sleep(0.2)
        c.close()
    finally:
        try:
            sp.wait(15)
        except subprocess.TimeoutExpired:
            sp.kill()
            sp.wait()
        err = sp.stderr.read().decode(errors='replace')
    return sp.returncode, err


@test('sender', 'error-msg')
def prints_the_receivers_reason(t):
    text = b'disk is full'
    rc, err = fake_receiver_error(t, struct.pack('<I', len(text)) + text)
    if rc == 0:
        raise Fail('sender exited 0 after an ERROR')
    if 'disk is full' not in err:
        raise Fail('sender did not print the reason: %r' % err.strip()[-200:])


@test('sender', 'error-msg')
def error_frame_longer_than_its_buffer(t):
    # A hostile receiver declares a 64 KiB ERROR. The sender's buffer is 204 bytes:
    # it must refuse the length, not read 64 KiB into the stack.
    text = b'x' * 65536
    rc, err = fake_receiver_error(t, struct.pack('<I', len(text)) + text)
    if 'AddressSanitizer' in err or (isinstance(rc, int) and rc < 0):
        raise Fail('sender crashed: %s' % (err.strip().splitlines() or ['rc=%s' % rc])[0][:200])
    if rc == 0:
        raise Fail('sender exited 0')


@test('sender', 'error-msg')
def error_text_length_lies(t):
    # declared frame is 10 bytes, but the text length inside claims 200: the sender
    # must not read past the 6 text bytes it actually received
    rc, err = fake_receiver_error(t, struct.pack('<I', 200) + b'abcdef')
    if 'AddressSanitizer' in err or (isinstance(rc, int) and rc < 0):
        raise Fail('sender crashed: %s' % (err.strip().splitlines() or ['rc=%s' % rc])[0][:200])
    if rc == 0:
        raise Fail('sender exited 0')


@test('sender', 'error-msg')
def error_text_cannot_drive_the_terminal(t):
    # the text comes from the network: escape sequences must not reach the terminal raw
    text = b'\x1b[2J\x1b[31mgotcha'
    rc, err = fake_receiver_error(t, struct.pack('<I', len(text)) + text)
    if '\x1b' in err:
        raise Fail('sender printed a raw escape sequence from the receiver: %r' % err.strip()[-120:])


@test('sender', 'hash-before-dial')
def no_receiver_fails_fast(t):
    p = t.path('src', 'sparse.bin')
    with open(p, 'wb') as f:
        f.truncate(512 * 1024 ** 2)                # 512 MiB of holes, nothing on disk
    rc, err, dt = send(p, timeout=60)
    if rc == 0:
        raise Fail('exited 0 with no receiver')
    if dt > 0.15:
        raise Fail('took %.2f s to notice nobody is listening (hashes first)' % dt)


@test('receiver', 'stdout-buffer')
def listening_line_reaches_a_pipe(t):
    p = subprocess.Popen([UNC, 'recv', t.dst], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, env=ENV)
    seen = b''
    end = time.time() + 3
    try:
        while time.time() < end and b'listening' not in seen:
            r, _, _ = select.select([p.stdout, p.stderr], [], [], 0.1)
            for s in r:
                seen += os.read(s.fileno(), 4096)
    finally:
        p.kill()
        p.wait()
    if b'listening' not in seen:
        raise Fail('"listening on" not readable through a pipe within 3 s')


# ---------------------------------------------------------------------------

def run_unit(sanitize):
    out = os.path.join(BUILD, 'unit_check')
    run_cc([os.path.join(HERE, 'unit_check.c'), '-o', out] + build_flags(sanitize))
    print('-- unit_check (parsers, names, resume model)')
    r = subprocess.run([out], env=ENV)
    return r.returncode == 0


def main():
    global UNC, xxh3
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('-k', default='', help='only run tests whose name contains this')
    ap.add_argument('--unc', help='binary to test (default: build tests/build/unc)')
    ap.add_argument('--no-build', action='store_true', help='with --unc: do not build unc')
    ap.add_argument('--no-sanitize', action='store_true', help="build with -O3 and no sanitizers instead of the debug build")
    ap.add_argument('--unit', action='store_true', help='also build and run unit_check.c')
    ap.add_argument('--keep', action='store_true', help='keep the temp directories')
    a = ap.parse_args()

    UNC = os.path.abspath(a.unc) if a.unc and a.no_build else build(not a.no_sanitize)
    xxh3 = build_shim()

    selected = [x for x in TESTS if a.k in x[0]]
    failed = []
    base = tempfile.mkdtemp(prefix='unc-test-')
    for name, finding, f in selected:
        root = os.path.join(base, name.replace('/', '_'))
        os.makedirs(root)
        t0 = time.time()
        try:
            f(Case(root))
            status, why = 'PASS', ''
        except Fail as e:
            status, why = 'FAIL', str(e)
        except Exception as e:                       # a bug in the test or the harness
            status, why = 'ERROR', '%s: %s' % (type(e).__name__, e)
        tag = '  [%s]' % finding if finding else ''
        print('%-5s %-45s %5.1fs%s' % (status, name, time.time() - t0, tag))
        if why:
            print('      ' + why.replace('\n', '\n      '))
            failed.append(name)
    if a.unit and not run_unit(not a.no_sanitize):
        failed.append('unit_check')
    if a.keep:
        print('temp files kept in', base)
    else:
        shutil.rmtree(base, ignore_errors=True)
    print('\n%d passed, %d failed' % (len(selected) - len([x for x in failed if x != 'unit_check']), len(failed)))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
