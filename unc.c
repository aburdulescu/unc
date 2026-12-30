// MIT License
//
// Copyright (c) 2026 Andrei Burdulescu
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

// POSIX 2008 interfaces (strndup, openat, pread, ...): defined here so a plain
// "cc unc.c" builds even in strict C99 mode, without any -D on the command line
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

// large file support
#define _LARGEFILE64_SOURCE 1
// force file offsets to 64 bits
#define _FILE_OFFSET_BITS 64

#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif

// NetBSD's <sys/stat.h> declares fchmod (POSIX since 2001) only with
// _NETBSD_SOURCE or _XOPEN_SOURCE
#if defined(__NetBSD__)
#define _NETBSD_SOURCE
#endif

#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <inttypes.h>
#include <stdlib.h>
#include <time.h>
#include <stdbool.h>

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <poll.h>
#include <fcntl.h>

#define XXH_INLINE_ALL
#include "xxhash.h"

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int8_t   i8;
typedef int16_t  i16;
typedef int32_t  i32;
typedef int64_t  i64;

#define UNC_CAT2(a, b) a##b
#define UNC_CAT(a, b) UNC_CAT2(a, b)

#define unc_assert(x) ((void)((x) || (fprintf(stderr, "assertion failed: '%s' %s() %s:%d\n", #x, __func__, __FILE__, __LINE__), abort(), 0)))

#define unc_static_assert(cond) typedef char UNC_CAT(unc_static_assert_, __LINE__)[(cond) ? 1 : -1]

#ifndef UNC_VERSION
#define UNC_VERSION "dev"
#endif

#define UNC_PART_SUFFIX ".part"
#define UNC_PORT_DEFAULT_STR "24242"
#define UNC_ADDR_DEFAULT "127.0.0.1"

enum {
    UNC_NAME_MAX = 255,
    UNC_PART_SUFFIX_LEN = 5, // strlen(UNC_PART_SUFFIX)

    UNC_PROTOCOL_VERSION = 1,
    UNC_PORT_DEFAULT = 24242,
    UNC_MSG_LEN_MAX = 32 * 1024 * 1024,
    UNC_TCP_WAIT_TIMEOUT_MS = 60000,
    UNC_TCP_CONNECT_TIMEOUT_MS = 5000,
    UNC_CHUNK_LEN_MAX = 16 * 1024 * 1024,
    UNC_CHUNK_LEN_DEFAULT = 512 * 1024, // what the sender uses
    UNC_ERROR_TEXT_MAX = 200,
    UNC_PROGRESS_INTERVAL_MS = 250, // progress line is printed at most this often
};

// compile-time checks: each one turns an assumption the code relies on into a build error
unc_static_assert(sizeof(off_t) == 8);                                   // offsets past 2 GiB must not wrap (32-bit machines)
unc_static_assert(sizeof(UNC_PART_SUFFIX) - 1 == UNC_PART_SUFFIX_LEN);   // the 250-char name limit is computed from it
unc_static_assert(UNC_CHUNK_LEN_DEFAULT > 0 && UNC_CHUNK_LEN_DEFAULT <= UNC_CHUNK_LEN_MAX); // the receiver must accept what we send

typedef const char* Error;

static
void* unc_malloc(size_t n)
{
    void* p = malloc(n ? n : 1);   // malloc(0) may legally return NULL
    unc_assert(p != NULL);
    return p;
}

static
void* unc_realloc(void* p, size_t n)
{
    p = realloc(p, n ? n : 1);
    unc_assert(p != NULL);
    return p;
}

static
char* unc_strndup(const char* s1, size_t n)
{
    char* s2 = strndup(s1, n);
    unc_assert(s2 != NULL);
    return s2;
}

static
char* unc_strdup(const char* s1)
{
    return unc_strndup(s1, strlen(s1));
}

static
Error error_from_errno(int e)
{
    return unc_strdup(strerror(e));
}

static
i64 time_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (i64)ts.tv_sec * 1000000000LL + (i64)ts.tv_nsec; // ns
}

static
double time_delta(i64 t0)
{
    return (double)(time_now() - t0) / 1000.0 / 1000.0; // ms
}

typedef struct Progress {
    bool enabled;
    bool printed;
    const char* label;
    u64 total;
    i64 t0;
    i64 last_print;
} Progress;

static
void progress_update(Progress* self, const char* label, u64 total)
{
    self->label = label;
    self->total = total;
    self->t0 = time_now();
    self->last_print = self->t0;
}

static
void progress_start(Progress* self, const char* label, u64 total)
{
    *self = (Progress){ .enabled = isatty(STDERR_FILENO) == 1 };
    progress_update(self, label, total);
}

// done: position in the file, moved: bytes counted for the rate
static
void progress_print(Progress* self, u64 done, u64 moved)
{
    if (!self->enabled) return;

    const i64 now = time_now();
    const bool due = now - self->last_print >= (i64)UNC_PROGRESS_INTERVAL_MS * 1000000;
    const bool last = self->printed && done == self->total; // the line that stays must say 100%
    if (!due && !last) return;
    self->last_print = now;

    if (self->printed) fprintf(stderr, "\033[A\033[K"); // cursor up, erase line

    const double mib = 1024.0 * 1024.0;
    fprintf(stderr,
            "%s %.1f/%.1f MiB %.0f%% %.1f MiB/s\n",
            self->label,
            (double)done / mib,
            (double)self->total / mib,
            100.0 * (double)done / (double)self->total,
            (double)moved / mib / ((double)(now - self->t0) / 1e9));
    self->printed = true;
}

typedef struct IpString {
    char str[INET6_ADDRSTRLEN];
} IpString;

static
IpString ip_string_from(const struct addrinfo* addr)
{
    IpString self = {0};
    const void* src = addr->ai_family == AF_INET ?
        (void*)&((struct sockaddr_in*)addr->ai_addr)->sin_addr :
        (void*)&((struct sockaddr_in6*)addr->ai_addr)->sin6_addr;
    inet_ntop(addr->ai_family, src, self.str, sizeof(self.str));
    return self;
}

typedef struct TcpListener {
    int fd;
} TcpListener;

typedef struct TcpConnection {
    int fd;
} TcpConnection;

// collects why each address failed
typedef struct Reasons {
    char text[512];
    size_t len;
} Reasons;

static
void reasons_add(Reasons* self, const char* ip, int port, const char* what, const char* why)
{
    if (self->len >= sizeof(self->text) - 1) return;
    int n = snprintf(self->text + self->len,
                     sizeof(self->text) - self->len,
                     "%s%s:%d: %s: %s",
                     self->len > 0 ? "; " : "", ip, port, what, why);
    if (n < 0) return;
    self->len += (size_t)n;
    if (self->len >= sizeof(self->text)) self->len = sizeof(self->text) - 1;  // truncated
}

static
Error reasons_error(const Reasons* self)
{
    if (self->len == 0) return "no usable address";
    return unc_strdup(self->text);
}

static
Error tcp_listen(TcpListener* self, const char* address, int port)
{
    char port_str[16] = {0};
    snprintf(port_str, sizeof(port_str), "%d", port);

    struct addrinfo hints = {
        .ai_family = AF_UNSPEC,
        .ai_socktype = SOCK_STREAM,
        .ai_flags = AI_PASSIVE,
    };

    struct addrinfo* res = NULL;
    int rc = getaddrinfo(address, port_str, &hints, &res);
    if (rc != 0) {
        Reasons reasons = {0};
        reasons_add(&reasons, address, port, "resolve", gai_strerror(rc));
        return reasons_error(&reasons);
    }

    Reasons reasons = {0};
    for (struct addrinfo* rp = res; rp != NULL; rp = rp->ai_next) {
        IpString ip = ip_string_from(rp);

        int fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) {
            reasons_add(&reasons, ip.str, port, "socket", strerror(errno));
            continue;
        }

        int opt = 1;
        if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0) {
            reasons_add(&reasons, ip.str, port, "setsockopt", strerror(errno));
            close(fd);
            continue;
        }

        if (bind(fd, rp->ai_addr, rp->ai_addrlen) < 0) {
            reasons_add(&reasons, ip.str, port, "bind", strerror(errno));
            close(fd);
            continue;
        }

        if (listen(fd, SOMAXCONN) < 0) {
            reasons_add(&reasons, ip.str, port, "listen", strerror(errno));
            close(fd);
            continue;
        }

        freeaddrinfo(res);

        self->fd = fd;

        return NULL; // success
    }

    freeaddrinfo(res);

    // all attempts failed
    return reasons_error(&reasons);
}

static
Error tcp_accept(TcpListener self, TcpConnection* conn, IpString* peer)
{
    struct sockaddr_storage addr = {0};
    socklen_t addr_len = sizeof(addr);

    int fd = -1;
    for (;;) {
        fd = accept(self.fd, (struct sockaddr*)&addr, &addr_len);
        if (fd != -1) break;
        if (errno == EINTR || errno == ECONNABORTED) {
            // interrupted, or the client gave up before we accepted
            addr_len = sizeof(addr);
            continue;
        }
        return error_from_errno(errno);
    }

    conn->fd = fd;

    IpString ip = {0};
    int rc = getnameinfo((struct sockaddr*)&addr, addr_len, ip.str, sizeof(ip.str), NULL, 0, NI_NUMERICHOST);
    if (rc != 0) snprintf(ip.str, sizeof(ip.str), "?");

    *peer = ip;

    return NULL;
}

static
Error tcp_dial(TcpConnection* self, const char* address, int port, int timeout_ms)
{
    char port_str[16] = {0};
    snprintf(port_str, sizeof(port_str), "%d", port);

    struct addrinfo hints = {
        .ai_family = AF_UNSPEC,
        .ai_socktype = SOCK_STREAM,
    };

    struct addrinfo* res = NULL;
    int rc = getaddrinfo(address, port_str, &hints, &res);
    if (rc != 0) {
        Reasons reasons = {0};
        reasons_add(&reasons, address, port, "resolve", gai_strerror(rc));
        return reasons_error(&reasons);
    }

    Reasons reasons = {0};
    for (struct addrinfo* rp = res; rp != NULL; rp = rp->ai_next) {
        IpString ip = ip_string_from(rp);

        int fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) {
            reasons_add(&reasons, ip.str, port, "socket", strerror(errno));
            continue;
        }

        // nonblocking BEFORE connect
        int flags = fcntl(fd, F_GETFL, 0);
        if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
            reasons_add(&reasons, ip.str, port, "fcntl", strerror(errno));
            close(fd);
            continue;
        }

        int cr = connect(fd, rp->ai_addr, rp->ai_addrlen);
        if (cr < 0 && errno != EINPROGRESS) {
            reasons_add(&reasons, ip.str, port, "connect", strerror(errno));
            close(fd);
            continue;
        }

        if (cr < 0) {
            // EINPROGRESS: wait for completion
            // one deadline: a signal (EINTR) must not restart the full timeout
            struct pollfd pfd = { .fd = fd, .events = POLLOUT };
            const i64 deadline = time_now() + (i64)timeout_ms * 1000000;
            int pr;
            do {
                const i64 left_ns = deadline - time_now();
                if (left_ns <= 0) { pr = 0; break; }
                pfd.revents = 0;
                pr = poll(&pfd, 1, (int)((left_ns + 999999) / 1000000));
            } while (pr < 0 && errno == EINTR);

            if (pr < 0) {
                reasons_add(&reasons, ip.str, port, "poll", strerror(errno));
                close(fd);
                continue;
            }
            if (pr == 0) {
                reasons_add(&reasons, ip.str, port, "connect", "timed out");
                close(fd);
                continue;
            }

            // writable may mean success OR async failure - SO_ERROR tells us
            int err = 0;
            socklen_t len = sizeof(err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) < 0) {
                reasons_add(&reasons, ip.str, port, "getsockopt", strerror(errno));
                close(fd);
                continue;
            }
            if (err != 0) {
                reasons_add(&reasons, ip.str, port, "connect", strerror(err));
                close(fd);
                continue;
            }
        }

        // success - leave nonblocking, caller expects that
        freeaddrinfo(res);
        self->fd = fd;

        return NULL;
    }

    freeaddrinfo(res);

    return reasons_error(&reasons);
}

static
Error tcp_wait(int fd, short events)
{
    struct pollfd pfd = {
        .fd = fd,
        .events = events,
    };

    while (1) {
        pfd.revents = 0;
        int rc = poll(&pfd, 1, UNC_TCP_WAIT_TIMEOUT_MS);
        if (rc == 0) return "wait timeout";
        if (rc < 0) {
            if (errno == EINTR) continue;
            return error_from_errno(errno);
        }
        if (pfd.revents & POLLNVAL) return "invalid socket";
        if (pfd.revents & POLLERR) {
            int err = 0;
            socklen_t len = sizeof(err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && err) return strerror(err);
            return "socket error";
        }
        if (pfd.revents & (events | POLLHUP)) return NULL;
    }

    return "operation cancelled";
}

static
Error tcp_recv_all(int fd, void* buffer, size_t size)
{
    uint8_t* p = buffer;
    size_t remaining = size;

    // the socket is non-blocking: try first, and wait in poll only when there is nothing to read yet
    while (remaining > 0) {
        ssize_t n = recv(fd, p, remaining, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                Error err = tcp_wait(fd, POLLIN);
                if (err != NULL) return err;
                continue;
            }
            return error_from_errno(errno);
        }

        if (n == 0) return "connection closed";

        p += n;
        remaining -= (size_t)n;
    }

    return NULL;
}

static
Error tcp_send_all(int fd, const void* buffer, size_t size)
{
    const uint8_t* p = buffer;
    size_t remaining = size;

    // the socket is non-blocking: try first, and wait in poll only when the send buffer is full
    while (remaining > 0) {
        ssize_t n = send(fd, p, remaining, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                Error err = tcp_wait(fd, POLLOUT);
                if (err != NULL) return err;
                continue;
            }
            return error_from_errno(errno);
        }

        if (n == 0) return "connection closed";

        p += n;
        remaining -= (size_t)n;
    }

    return NULL;
}

static
Error tcp_set_nonblocking(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return error_from_errno(errno);
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) return error_from_errno(errno);
    return NULL;
}

static
u32 le_u32_get(const u8* b)
{
    return (u32)b[0] | ((u32)b[1] << 8) | ((u32)b[2] << 16) | ((u32)b[3] << 24);
}

static
u64 le_u64_get(const u8* b)
{
    return (u64)b[0] | ((u64)b[1] << 8) | ((u64)b[2] << 16) | ((u64)b[3] << 24) | ((u64)b[4] << 32) | ((u64)b[5] << 40) | ((u64)b[6] << 48) | ((u64)b[7] << 56);
}

static
void le_u32_put(u8* b, u32 v)
{
    b[0] = (u8)(v);
    b[1] = (u8)(v >> 8);
    b[2] = (u8)(v >> 16);
    b[3] = (u8)(v >> 24);
}

static
void le_u64_put(u8* b, u64 v)
{
    b[0] = (u8)(v);
    b[1] = (u8)(v >> 8);
    b[2] = (u8)(v >> 16);
    b[3] = (u8)(v >> 24);
    b[4] = (u8)(v >> 32);
    b[5] = (u8)(v >> 40);
    b[6] = (u8)(v >> 48);
    b[7] = (u8)(v >> 56);
}

typedef struct Buffer {
    u8* ptr;
    u32 len;
    Error err;
} Buffer;

static
Error buffer_done(Buffer b)
{
    if (b.err != NULL) return b.err;
    if (b.len != 0) return "trailing bytes";
    return NULL;
}

static
void buffer_u8_put(Buffer* self, u8 v)
{
    const u32 n = sizeof(u8);
    if (self->err != NULL) return;
    if (self->len < n) { self->err = "length too small"; return; }
    self->ptr[0] = v;
    self->ptr += n;
    self->len -= n;
}

static
u8 buffer_u8_get(Buffer* self)
{
    const u32 n = sizeof(u8);
    if (self->err != NULL) return 0;
    if (self->len < n) { self->err = "length too small"; return 0; }
    u8 v = self->ptr[0];
    self->ptr += n;
    self->len -= n;
    return v;
}

static
void buffer_u32_put(Buffer* self, u32 v)
{
    const u32 n = sizeof(u32);
    if (self->err != NULL) return;
    if (self->len < n) { self->err = "length too small"; return; }
    le_u32_put(self->ptr, v);
    self->ptr += n;
    self->len -= n;
}

static
u32 buffer_u32_get(Buffer* self)
{
    const u32 n = sizeof(u32);
    if (self->err != NULL) return 0;
    if (self->len < n) { self->err = "length too small"; return 0; }
    u32 v = le_u32_get(self->ptr);
    self->ptr += n;
    self->len -= n;
    return v;
}

static
void buffer_u64_put(Buffer* self, u64 v)
{
    const u32 n = sizeof(u64);
    if (self->err != NULL) return;
    if (self->len < n) { self->err = "length too small"; return; }
    le_u64_put(self->ptr, v);
    self->ptr += n;
    self->len -= n;
}

static
u64 buffer_u64_get(Buffer* self)
{
    const u32 n = sizeof(u64);
    if (self->err != NULL) return 0;
    if (self->len < n) { self->err = "length too small"; return 0; }
    u64 v = le_u64_get(self->ptr);
    self->ptr += n;
    self->len -= n;
    return v;
}

static
void buffer_put(Buffer* self, const u8* v, u32 n)
{
    if (self->err != NULL) return;
    if (self->len < n) { self->err = "length too small"; return; }
    memcpy(self->ptr, v, n);
    self->ptr += n;
    self->len -= n;
}

static
void buffer_get_cpy(Buffer* self, u8* v, u32 n)
{
    if (self->err != NULL) return;
    if (self->len < n) { self->err = "length too small"; return; }
    memcpy(v, self->ptr, n);
    self->ptr += n;
    self->len -= n;
}

static
void buffer_get_ptr(Buffer* self, u8** v, u32 n)
{
    if (self->err != NULL) return;
    if (self->len < n) { self->err = "length too small"; return; }
    *v = self->ptr;
    self->ptr += n;
    self->len -= n;
}

typedef enum MsgKind {
    MSG_KIND_UNKNOWN = 0,
    MSG_KIND_HANDSHAKE,
    MSG_KIND_FILE,
    MSG_KIND_CHUNK,
    MSG_KIND_DONE,
    MSG_KIND_HAVE,
    MSG_KIND_SKIP,
    MSG_KIND_START,
    MSG_KIND_ERROR,
} MsgKind;

unc_static_assert(MSG_KIND_ERROR <= UINT8_MAX); // the kind travels as a u8

typedef struct MsgHeader {
    u8 msg_kind;
    u32 msg_len;
} MsgHeader;

typedef struct MsgError {
    u32 text_len;
    char* text;
} MsgError;

typedef struct MsgHandshake {
    u32 version;
} MsgHandshake;

typedef struct MsgFile {
    u64 size;
    u32 chunk_len;
    u32 mode;   // at most 0777
    i64 mtime;  // seconds since the epoch
    u32 name_len;
    char* name;
} MsgFile;

typedef struct MsgStart {
    u64 index;
} MsgStart;

typedef struct MsgChunk {
    u64 index;
    u64 hash;
    u32 len;
    u8* data;
} MsgChunk;

typedef struct MsgHave {
    u32 hashes_len;
    u64* hashes;
} MsgHave;

enum {
    MSG_HEADER_LEN = sizeof(u8) + sizeof(u32),
    MSG_HANDSHAKE_LEN = sizeof(u32),
    MSG_START_LEN = sizeof(u64),
    MSG_CHUNK_PREFIX_LEN = sizeof(u64) + sizeof(u64) + sizeof(u32), // index, hash, len; the data follows
};

// the wire format: a changed field type must be a deliberate edit, not a silent one
unc_static_assert(MSG_HEADER_LEN == 5);
unc_static_assert(MSG_HANDSHAKE_LEN == 4);
unc_static_assert(MSG_START_LEN == 8);
unc_static_assert(MSG_CHUNK_PREFIX_LEN == 20);
unc_static_assert((u64)UNC_CHUNK_LEN_MAX + MSG_CHUNK_PREFIX_LEN <= UNC_MSG_LEN_MAX); // the largest chunk frame fits

static
void msg_header_serialize(MsgHeader self, Buffer* b)
{
    buffer_u8_put(b, self.msg_kind);
    buffer_u32_put(b, self.msg_len);
}

static
Error msg_header_deserialize(MsgHeader* self, Buffer b)
{
    self->msg_kind = buffer_u8_get(&b);
    self->msg_len = buffer_u32_get(&b);
    return buffer_done(b);
}

static
void msg_handshake_serialize(MsgHandshake self, Buffer* b)
{
    buffer_u32_put(b, self.version);
}

static
Error msg_handshake_deserialize(MsgHandshake* self, Buffer b)
{
    self->version = buffer_u32_get(&b);
    return buffer_done(b);
}

static
u32 msg_file_len(u32 name_len)
{
    return sizeof(u64) + sizeof(u32) + sizeof(u32) + sizeof(i64) + sizeof(u32) + sizeof(char) * name_len;
}

static
void msg_file_serialize(MsgFile self, Buffer* b)
{
    buffer_u64_put(b, self.size);
    buffer_u32_put(b, self.chunk_len);
    buffer_u32_put(b, self.mode);
    buffer_u64_put(b, (u64)self.mtime);
    buffer_u32_put(b, self.name_len);
    buffer_put(b, (u8*)self.name, self.name_len);
}

static
Error msg_file_deserialize(MsgFile* self, Buffer b)
{
    self->size = buffer_u64_get(&b);
    if (self->size > INT64_MAX) return "file size too big";

    self->chunk_len = buffer_u32_get(&b);
    if (self->chunk_len == 0 || self->chunk_len > UNC_CHUNK_LEN_MAX) return "bad chunk_len";

    self->mode = buffer_u32_get(&b);
    if (self->mode > 0777) return "bad mode"; // no setuid, setgid or sticky bits from the network

    self->mtime = (i64)buffer_u64_get(&b);

    self->name_len = buffer_u32_get(&b);
    if (self->name_len == 0 || self->name_len > UNC_NAME_MAX) return "bad name_len";
    self->name = unc_malloc(self->name_len + 1);
    buffer_get_cpy(&b, (u8*)self->name, self->name_len);
    self->name[self->name_len] = '\0';

    return buffer_done(b);
}

static
u64 msg_have_len(u64 hashes_len)
{
    return sizeof(u32) + hashes_len * sizeof(u64);
}

static
void msg_have_serialize(MsgHave self, Buffer* b)
{
    buffer_u32_put(b, self.hashes_len);
    for (u64 i = 0; i < self.hashes_len; i += 1) {
        buffer_u64_put(b, self.hashes[i]);
    }
}

static
Error msg_have_deserialize(MsgHave* self, Buffer b)
{
    self->hashes_len = buffer_u32_get(&b);
    if (self->hashes_len > b.len / sizeof(u64)) return "bad hashes_len";
    self->hashes = unc_malloc(sizeof(u64) * self->hashes_len);
    for (u64 i = 0; i < self->hashes_len; i += 1) {
        self->hashes[i] = buffer_u64_get(&b);
    }
    return buffer_done(b);
}

static
void msg_start_serialize(MsgStart self, Buffer* b)
{
    buffer_u64_put(b, self.index);
}

static
Error msg_start_deserialize(MsgStart* self, Buffer b)
{
    self->index = buffer_u64_get(&b);
    return buffer_done(b);
}

static
u32 msg_error_len(u32 text_len)
{
    return sizeof(u32) + text_len;
}

static
void msg_error_serialize(MsgError self, Buffer* b)
{
    buffer_u32_put(b, self.text_len);
    buffer_put(b, (const u8*)self.text, self.text_len);
}

// the text comes from the network: cap it, and replace control bytes so it can't
// drive the terminal it is printed on
static
Error msg_error_deserialize(MsgError* self, Buffer b)
{
    self->text_len = buffer_u32_get(&b);
    if (self->text_len > UNC_ERROR_TEXT_MAX) return "error text too long";
    self->text = unc_malloc(self->text_len + 1);
    buffer_get_cpy(&b, (u8*)self->text, self->text_len);
    for (u32 i = 0; i < self->text_len; i += 1) {
        const u8 c = (u8)self->text[i];
        if (c < 0x20 || c == 0x7f) self->text[i] = '?';
    }
    self->text[self->text_len] = '\0';
    return buffer_done(b);
}

static
u32 msg_chunk_len(u32 len)
{
    return MSG_CHUNK_PREFIX_LEN + len;
}

static
void msg_chunk_serialize(MsgChunk self, Buffer* b)
{
    buffer_u64_put(b, self.index);
    buffer_u64_put(b, self.hash);
    buffer_u32_put(b, self.len);

    // .data needs no update since:
    // chunk is already written in the buffer
}

static
Error msg_chunk_deserialize(MsgChunk* self, Buffer b)
{
    self->index = buffer_u64_get(&b);
    self->hash = buffer_u64_get(&b);
    self->len = buffer_u32_get(&b);
    // zero copy, need only the ptr
    buffer_get_ptr(&b, &self->data, self->len);
    return buffer_done(b);
}

static
Error send_msg(TcpConnection conn, MsgKind msg)
{
    u8 buf_ptr[MSG_HEADER_LEN];
    const u32 buf_len = sizeof(buf_ptr);
    {
        Buffer buf = { .len = buf_len, .ptr = buf_ptr };
        const MsgHeader header = { .msg_kind = (u8)msg, .msg_len = 0 };
        msg_header_serialize(header, &buf);
        if (buf.err != NULL) return buf.err;
    }
    return tcp_send_all(conn.fd, buf_ptr, buf_len);
}

// from receiver, on failure; best effort: the connection may already be gone
static
void send_err(TcpConnection conn, Error err)
{
    if (conn.fd == -1) return;
    if (err == NULL) err = "receiver error";

    size_t n = strlen(err);
    if (n > UNC_ERROR_TEXT_MAX) n = UNC_ERROR_TEXT_MAX;

    const MsgError msg = { .text_len = (u32)n, .text = (char*)err };
    const u32 msg_len = msg_error_len(msg.text_len);
    u8 buf_ptr[MSG_HEADER_LEN + sizeof(u32) + UNC_ERROR_TEXT_MAX];
    const u32 buf_len = MSG_HEADER_LEN + msg_len;

    Buffer buf = { .ptr = buf_ptr, .len = buf_len };
    msg_header_serialize((MsgHeader){ .msg_kind = MSG_KIND_ERROR, .msg_len = msg_len }, &buf);
    msg_error_serialize(msg, &buf);
    if (buf.err != NULL) return;

    (void)tcp_send_all(conn.fd, buf_ptr, buf_len);
}

static
Error send_msg_handshake(TcpConnection conn, MsgHandshake msg)
{
    const u32 msg_len = MSG_HANDSHAKE_LEN;
    u8 buf_ptr[MSG_HEADER_LEN + MSG_HANDSHAKE_LEN];
    const u32 buf_len = sizeof(buf_ptr);
    {
        Buffer buf = { .len = buf_len, .ptr = buf_ptr };
        const MsgHeader header = { .msg_kind = MSG_KIND_HANDSHAKE, .msg_len = msg_len };
        msg_header_serialize(header, &buf);
        msg_handshake_serialize(msg, &buf);
        if (buf.err != NULL) return buf.err;
    }
    return tcp_send_all(conn.fd, buf_ptr, buf_len);
}

static
Error send_msg_start(TcpConnection conn, MsgStart msg)
{
    const u32 msg_len = MSG_START_LEN;
    u8 buf_ptr[MSG_HEADER_LEN + MSG_START_LEN];
    const u32 buf_len = sizeof(buf_ptr);
    {
        Buffer buf = { .len = buf_len, .ptr = buf_ptr };
        const MsgHeader header = { .msg_kind = MSG_KIND_START, .msg_len = msg_len };
        msg_header_serialize(header, &buf);
        msg_start_serialize(msg, &buf);
        if (buf.err != NULL) return buf.err;
    }
    return tcp_send_all(conn.fd, buf_ptr, buf_len);
}

//
// msg_chunk_serialize writes only the index(u64), hash(u64), len(u32);
// the chunk bytes are already in place, written by chunk_read() directly into the buffer at the end.
//
// this is the only special case, the other messages are small enough and most are sent once
// which means we can be lazy with copies and heap allocs
//
static
Error send_msg_chunk(TcpConnection conn, MsgChunk msg, u8* buf_ptr, u32 buf_len)
{
    // get buffer from outside
    {
        const u32 msg_len = buf_len - MSG_HEADER_LEN;
        Buffer buf = { .len = buf_len, .ptr = buf_ptr };
        const MsgHeader header = { .msg_kind = MSG_KIND_CHUNK, .msg_len = msg_len };
        msg_header_serialize(header, &buf);
        msg_chunk_serialize(msg, &buf);
        if (buf.err != NULL) return buf.err;
    }
    return tcp_send_all(conn.fd, buf_ptr, buf_len);
}

static
Error send_msg_file(TcpConnection conn, MsgFile msg)
{
    const u32 msg_len = msg_file_len(msg.name_len);
    const u32 buf_len = MSG_HEADER_LEN + msg_len;
    u8* buf_ptr = unc_malloc(buf_len);
    {
        Buffer buf = { .len = buf_len, .ptr = buf_ptr };
        const MsgHeader header = { .msg_kind = MSG_KIND_FILE, .msg_len = msg_len };
        msg_header_serialize(header, &buf);
        msg_file_serialize(msg, &buf);
        if (buf.err != NULL) return buf.err;
    }
    return tcp_send_all(conn.fd, buf_ptr, buf_len);
}

static
Error send_msg_have(TcpConnection conn, MsgHave msg)
{
    const u32 msg_len = (u32)msg_have_len(msg.hashes_len);
    if (msg_len > UNC_MSG_LEN_MAX) return "file too big and cannot be tranferred";
    const u32 buf_len = MSG_HEADER_LEN + msg_len;
    u8* buf_ptr = unc_malloc(buf_len);
    {
        Buffer buf = { .len = buf_len, .ptr = buf_ptr };
        const MsgHeader header = { .msg_kind = MSG_KIND_HAVE, .msg_len = msg_len };
        msg_header_serialize(header, &buf);
        msg_have_serialize(msg, &buf);
        if (buf.err != NULL) return buf.err;
    }
    return tcp_send_all(conn.fd, buf_ptr, buf_len);
}

// want == MSG_KIND_UNKNOWN accepts any kind (the caller switches on header->msg_kind);
// an ERROR from the peer is always turned into an error
static
Error recv_header(TcpConnection conn, MsgKind want, MsgHeader* header)
{
    u8 header_buf[MSG_HEADER_LEN];
    Error err = tcp_recv_all(conn.fd, header_buf, sizeof(header_buf));
    if (err) return err;

    MsgHeader h = {0};
    err = msg_header_deserialize(&h, (Buffer){ .ptr = header_buf, .len = sizeof(header_buf) });
    if (err) return err;

    // the peer refused: its reason becomes our error
    if (h.msg_kind == MSG_KIND_ERROR) {
        u8 buf[sizeof(u32) + UNC_ERROR_TEXT_MAX];
        if (h.msg_len < sizeof(u32) || h.msg_len > sizeof(buf)) return "bad error message from peer";

        err = tcp_recv_all(conn.fd, buf, h.msg_len);
        if (err) return err;

        MsgError msg = {0};
        err = msg_error_deserialize(&msg, (Buffer){ .ptr = buf, .len = h.msg_len });
        if (err) return "bad error message from peer";

        char text[64 + UNC_ERROR_TEXT_MAX];
        snprintf(text, sizeof(text), "refused by peer: %s", msg.text);
        return unc_strdup(text);
    }

    if (want != MSG_KIND_UNKNOWN && h.msg_kind != want) return "unexpected message";

    if (header != NULL) *header = h;

    return NULL;
}

static
Error recv_msg_empty(TcpConnection conn, MsgKind want)
{
    MsgHeader h = {0};
    Error err = recv_header(conn, want, &h);
    if (err) return err;
    if (h.msg_len != 0) return "msg not empty";
    return NULL;
}

static
Error recv_msg(TcpConnection conn, MsgKind want, u32 msg_len_max, const Buffer* payload_buf, Buffer* payload)
{
    MsgHeader header = {0};
    Error err = recv_header(conn, want, &header);
    if (err) return err;

    if (header.msg_len > msg_len_max) return "message too big";

    u8* buf = NULL;
    if (payload_buf == NULL) {
        buf = unc_malloc(header.msg_len);
    } else {
        if (header.msg_len > payload_buf->len) return "msg len bigger than given buffer";
        buf = payload_buf->ptr;
    }

    err = tcp_recv_all(conn.fd, buf, header.msg_len);
    if (err) return err;

    *payload = (Buffer){ .ptr = buf, .len = header.msg_len };

    return NULL;
}

typedef struct Hashes {
    u64* ptr;
    u32 cap;
    u32 len;
} Hashes;

static
Hashes hashes_init(u32 cap)
{
    unc_assert(cap > 0);
    return (Hashes){
        .cap = cap,
        .ptr = unc_malloc(sizeof(u64) * cap),
        .len = 0,
    };
}

static
void hashes_append(Hashes* self, u64 v)
{
    if (self->len >= self->cap) {
        self->cap *= 2;
        self->ptr = unc_realloc(self->ptr, sizeof(u64) * self->cap);
    }
    self->ptr[self->len] = v;
    self->len += 1;
}

static
Error file_read(int fd, u64 offset, u8* buf, u32 buf_len, u32* actual_len)
{
    u32 n = 0;

    while (n < buf_len) {
        ssize_t nr = pread(fd, buf + n, buf_len - n, (off_t)(offset + n));
        if (nr > 0) {
            n += (u32)nr;
            continue;
        }

        // try again if interrupted
        if (nr == -1 && errno == EINTR) continue;

        if (nr == -1) return error_from_errno(errno);

        break; // EOF
    }

    *actual_len = n;

    return NULL;
}

static
Error file_write(int fd, u64 offset, const u8* buf, u32 buf_len)
{
    u32 n = 0;

    while (n < buf_len) {
        ssize_t nw = pwrite(fd, buf + n, buf_len - n, (off_t)(offset + n));

        if (nw == 0) return "write returned 0";

        if (nw > 0) {
            n += (u32)nw;
            continue;
        }

        // try again if interrupted
        if (nw == -1 && errno == EINTR) continue;

        if (nw == -1) return error_from_errno(errno);
    }

    return NULL;
}

static
Error file_hash(int fd, u8* chunk, u32 chunk_len, u64 max_chunks, Hashes* hashes)
{
    Error err = NULL;

    u64 i = 0;
    for (;;) {
        const u64 offset = i * (u64)chunk_len;
        u32 actual_len = 0;

        err = file_read(fd, offset, chunk, chunk_len, &actual_len);
        if (err != NULL) break;

        // empty file
        if (actual_len == 0) break;

        XXH64_hash_t h = XXH3_64bits(chunk, actual_len);
        hashes_append(hashes, h);

        i += 1;

        if (i == max_chunks) break;
    }

    return err;
}

static
const char* filepath_base(const char* path)
{
    const char* slash = strrchr(path, '/');
    return slash != NULL ? slash + 1 : path;
}

static
Error filename_validate(const char* name, u32 name_len)
{
    if (name_len == 0) return "empty filename";
    if (name_len > UNC_NAME_MAX - UNC_PART_SUFFIX_LEN) return "filename longer than 250 chars";
    if (name[0] == '\0') return "empty filename";
    if (name[0] == '/') return "absolute path";
    if (strchr(name, '/') != NULL) return "filename contains '/'";
    if (strchr(name, '\\') != NULL) return "filename contains '\\'";
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return "filename is '.' or '..'";
    if (strlen(name) != name_len) return "filename has embedded '\\0'";
    for (u32 i = 0; i < name_len; i += 1) {
        u8 c = (u8)name[i];
        if (c < 0x20 || c == 0x7f) return "filename has control characters";
    }
    return NULL;
}

static
Error open_and_hash(int dir_fd, const char* filename, u8* chunk, u32 chunk_len, u64 max_chunks, Hashes* hashes)
{
    int fd = openat(dir_fd, filename, O_RDONLY | O_NOFOLLOW);
    if (fd == -1) return error_from_errno(errno);

    Error err = file_hash(fd, chunk, chunk_len, max_chunks, hashes);
    if (err != NULL) {
        fprintf(stderr, "error: hash_file: %s\n", err);
        close(fd);
        return err;
    }

    close(fd);

    return NULL;
}

static
void file_meta_apply(int fd, u32 mode, i64 mtime)
{
    if (fchmod(fd, (mode_t)mode) == -1) {
        fprintf(stderr, "warning: fchmod: %s\n", strerror(errno));
    }
    const time_t t = (time_t)mtime;
    if ((i64)t != mtime) {
        fprintf(stderr, "warning: modification time %" PRId64 " does not fit time_t, not set\n", mtime);
        return;
    }
    const struct timespec times[2] = {
        { .tv_sec = 0, .tv_nsec = UTIME_OMIT }, // access time: leave it
        { .tv_sec = t, .tv_nsec = 0 },          // modification time
    };
    if (futimens(fd, times) == -1) {
        fprintf(stderr, "warning: futimens: %s\n", strerror(errno));
    }
}

static
Error file_sync(int base_dir_fd, int file_fd, const MsgFile* file, const char* src_name, const char* dst_name)
{
    if (ftruncate(file_fd, (off_t)file->size) == -1) {
        fprintf(stderr, "error: ftruncate: %s\n", strerror(errno));
        return error_from_errno(errno);
    }
    file_meta_apply(file_fd, file->mode, file->mtime);
    if (fsync(file_fd) == -1) {
        fprintf(stderr, "error: fsync: %s\n", strerror(errno));
        return error_from_errno(errno);
    }
    if (renameat(base_dir_fd, src_name, base_dir_fd, dst_name) == -1) {
        fprintf(stderr, "error: renameat: %s\n", strerror(errno));
        return error_from_errno(errno);
    }
    if (fsync(base_dir_fd) == -1) {
        fprintf(stderr, "error: fsync(dir): %s\n", strerror(errno));
        return error_from_errno(errno);
    }
    return NULL;
}

static
int parse_port(const char* s)
{
    char* end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v < 1 || v > 65535) return -1;
    return (int)v;
}

typedef struct RecvBuffers {
    u8* chunk;
    u32 chunk_cap;
    u8* msg_chunk;
    u32 msg_chunk_cap;
    Hashes hashes;
} RecvBuffers;

static
u8* bytes_reserve(u8* ptr, u32* cap, u32 len)
{
    if (len <= *cap) return ptr;
    *cap = len;
    return unc_realloc(ptr, len);
}

static
int recv_conn(TcpConnection conn, IpString conn_addr, int fd_dir, RecvBuffers* bufs)
{
    Progress progress = {0};
    int fd_file = -1;

    Error err = NULL;

    err = tcp_set_nonblocking(conn.fd);
    if (err != NULL) {
        fprintf(stderr, "error: tcp_set_nonblocking: %s\n", err);
        err = "failed to setup socket";
        goto fail;
    }

    fprintf(stderr, "connection from %s\n", conn_addr.str);

    // recv HANDSHAKE
    {
        MsgHandshake msg = {0};
        {
            Buffer payload = {0};
            err = recv_msg(conn, MSG_KIND_HANDSHAKE, MSG_HANDSHAKE_LEN, NULL, &payload);
            if (err != NULL) {
                fprintf(stderr, "error: recv(handshake): %s\n", err);
                goto fail;
            }
            err = msg_handshake_deserialize(&msg, payload);
            if (err != NULL) {
                fprintf(stderr, "error: msg_handshake_deserialize: %s\n", err);
                goto fail;
            }
        }

        if (msg.version != UNC_PROTOCOL_VERSION) {
            err = "unexpected protocol version";
            fprintf(stderr, "error: %s: have %" PRIu32 ", want %d\n", err, msg.version, UNC_PROTOCOL_VERSION);
            goto fail;
        }
    }

    i64 t0 = time_now();

    // recv FILE
    MsgFile msg_file = {0};
    u64 transfer_size = 0;
    {
        {
            Buffer payload = {0};
            err = recv_msg(conn, MSG_KIND_FILE, msg_file_len(UNC_NAME_MAX), NULL, &payload);
            if (err != NULL) {
                fprintf(stderr, "error: recv(file): %s\n", err);
                goto fail;
            }
            err = msg_file_deserialize(&msg_file, payload);
            if (err != NULL) {
                fprintf(stderr, "error: msg_file_deserialize: %s\n", err);
                goto fail;
            }
        }

        const u64 num_chunks = msg_file.size / msg_file.chunk_len + (msg_file.size % msg_file.chunk_len != 0);

        // avoid msg overflow
        {
            const u64 msg_len = msg_have_len(num_chunks + 1);
            if (msg_len > UNC_MSG_LEN_MAX) {
                err = "file too big and cannot be tranferred";
                fprintf(stderr, "error: %s\n", err);
                goto fail;
            }
        }

        err = filename_validate(msg_file.name, msg_file.name_len);
        if (err != NULL) {
            fprintf(stderr, "error: invalid filename: %s\n", err);
            goto fail;
        }

        fprintf(stderr, "file %s\n", msg_file.name);

        bufs->chunk = bytes_reserve(bufs->chunk, &bufs->chunk_cap, msg_file.chunk_len);
        u8* chunk = bufs->chunk;

        const char* filename_full = msg_file.name;

        char filename_part[UNC_NAME_MAX + 1]; // name (at most 250) + ".part" + NUL
        {
            int n = snprintf(filename_part, sizeof(filename_part), "%s" UNC_PART_SUFFIX, filename_full);
            if (n < 0 || (size_t)n >= sizeof(filename_part)) {
                err = "filename_part too long";
                fprintf(stderr, "error: %s\n", err);
                goto fail;
            }
        }

        // choosing a candidate:
        // use part if exists -> otherwise, use full if exists -> otherwise, transfer from scratch

        // gather hashes
        Hashes* hashes = &bufs->hashes;
        hashes->len = 0;

        enum CandidateKind {
            CANDIDATE_KIND_NONE,
            CANDIDATE_KIND_PART,
            CANDIDATE_KIND_FULL,
        } candidate_kind = CANDIDATE_KIND_NONE;

        u64 candidate_size = 0;

        // check for part
        struct stat st = {0};
        if (fstatat(fd_dir, filename_part, &st, AT_SYMLINK_NOFOLLOW) == -1) {
            if (errno != ENOENT) {
                err = "failed to stat partial file";
                fprintf(stderr, "error: stat(part): %s\n", error_from_errno(errno));
                goto fail;
            }

            // errno == ENOENT -> part does not exist

            // check for full
            if (fstatat(fd_dir, msg_file.name, &st, AT_SYMLINK_NOFOLLOW) == -1) {
                if (errno != ENOENT) {
                    err = "failed to stat file";
                    fprintf(stderr, "error: stat(full): %s\n", strerror(errno));
                    goto fail;
                }

                // errno == ENOENT -> full does not exist

                // part and full do not exist
                candidate_kind = CANDIDATE_KIND_NONE;
                candidate_size = 0;
            } else {
                // full exists
                if (!S_ISREG(st.st_mode)) {
                    err = "file exists and is not a regular file";
                    fprintf(stderr, "error: %s exists and is not a regular file\n", filename_full);
                    goto fail;
                }
                fprintf(stderr, "hashing ...\n");
                err = open_and_hash(fd_dir, filename_full, chunk, msg_file.chunk_len, num_chunks + 1, hashes);
                if (err != NULL) {
                    fprintf(stderr, "error: open_and_hash(full): %s\n", err);
                    goto fail;
                }
                candidate_kind = CANDIDATE_KIND_FULL;
                candidate_size = (u64)st.st_size;
            }
        } else {
            // part exists
            if (!S_ISREG(st.st_mode)) {
                err = "file exists and is not a regular file";
                fprintf(stderr, "error: %s exists and is not a regular file\n", filename_part);
                goto fail;
            }
            fprintf(stderr, "hashing ...\n");
            err = open_and_hash(fd_dir, filename_part, chunk, msg_file.chunk_len, num_chunks + 1, hashes);
            if (err != NULL) {
                fprintf(stderr, "error: open_and_hash(part): %s\n", err);
                goto fail;
            }
            candidate_kind = CANDIDATE_KIND_PART;
            candidate_size = (u64)st.st_size;
        }

        // send HAVE
        err = send_msg_have(conn, (MsgHave){.hashes_len = hashes->len, .hashes = hashes->ptr});
        if (err != NULL) {
            fprintf(stderr, "error: send_msg_have: %s\n", err);
            goto fail;
        }

        // recv SKIP or START
        {
            MsgHeader header = {0};
            err = recv_header(conn, MSG_KIND_UNKNOWN, &header);
            if (err != NULL) {
                fprintf(stderr, "error: recv(start or skip): %s\n", err);
                goto fail;
            }

            if (header.msg_len > UNC_MSG_LEN_MAX)  {
                err = "msg too big";
                fprintf(stderr, "error: %s\n", err);
                goto fail;
            }

            err = NULL;

            switch (header.msg_kind) {

            case MSG_KIND_SKIP: {
                switch (candidate_kind) {
                case CANDIDATE_KIND_FULL:  {
                    if (candidate_size != msg_file.size) {
                        err = "skip requested but candidate size does not match file size";
                        fprintf(stderr, "error: %s\n", err);
                        goto fail;
                    }

                    // same content: bring mode and mtime up to date
                    int fd = openat(fd_dir, filename_full, O_RDONLY | O_NOFOLLOW);
                    if (fd == -1) {
                        fprintf(stderr, "warning: open(full): %s, mode and modification time not set\n", strerror(errno));
                    } else {
                        file_meta_apply(fd, msg_file.mode, msg_file.mtime);
                        if (fsync(fd) == -1) fprintf(stderr, "warning: fsync(full): %s\n", strerror(errno));
                        close(fd);
                    }

                    err = send_msg(conn, MSG_KIND_DONE);
                    if (err != NULL) {
                        fprintf(stderr, "error: send_msg_done: %s\n", err);
                        goto fail;
                    }
                } break;

                case CANDIDATE_KIND_PART: {
                    if (candidate_size != msg_file.size) {
                        err = "skip requested but candidate size does not match file size";
                        fprintf(stderr, "error: %s\n", err);
                        goto fail;
                    }

                    // part exists and matches -> rename to full
                    int fd = openat(fd_dir, filename_part, O_WRONLY | O_NOFOLLOW);
                    if (fd == -1) {
                        err = "failed to open partial file";
                        fprintf(stderr, "error: open(part): %s\n", strerror(errno));
                        goto fail;
                    }
                    err = file_sync(fd_dir, fd, &msg_file, filename_part, filename_full);
                    close(fd);
                    if (err != NULL) goto fail;

                    err = send_msg(conn, MSG_KIND_DONE);
                    if (err != NULL) {
                        fprintf(stderr, "error: send_msg_done: %s\n", err);
                        goto fail;
                    }
                } break;

                case CANDIDATE_KIND_NONE: {
                    if (num_chunks != 0) {
                        err = "no candidate and received skip";
                        fprintf(stderr, "error: %s\n", err);
                        goto fail;
                    }

                    // create empty file
                    int fd = openat(fd_dir, filename_part, O_WRONLY | O_CREAT | O_NOFOLLOW, S_IRUSR | S_IWUSR);
                    if (fd == -1) {
                        err = "failed to create file";
                        fprintf(stderr, "error: open: %s\n", strerror(errno));
                        goto fail;
                    }
                    err = file_sync(fd_dir, fd, &msg_file, filename_part, filename_full);
                    close(fd);
                    if (err != NULL) goto fail;

                    err = send_msg(conn, MSG_KIND_DONE);
                    if (err != NULL) {
                        fprintf(stderr, "error: send_msg_done: %s\n", err);
                        goto fail;
                    }
                } break;

                }
            } break;

            case MSG_KIND_START: {
                if (header.msg_len != MSG_START_LEN) {
                    err = "bad START length";
                    fprintf(stderr, "error: %s: %" PRIu32 "\n", err, header.msg_len);
                    goto fail;
                }
                u8 start_buf[MSG_START_LEN];
                Buffer msg_buf = { .len = MSG_START_LEN, .ptr = start_buf };

                err = tcp_recv_all(conn.fd, msg_buf.ptr, msg_buf.len);
                if (err != NULL) {
                    fprintf(stderr, "error: tcp_recv_all(start): %s\n", err);
                    goto fail;
                }

                MsgStart msg_start = {0};
                err = msg_start_deserialize(&msg_start, msg_buf);
                if (err != NULL) {
                    fprintf(stderr, "error: msg_start_deserialize: %s\n", err);
                    goto fail;
                }

                if (msg_start.index > hashes->len) {
                    err = "invalid index, bigger than hashes";
                    fprintf(stderr, "error: index %" PRIu64 " is bigger than hashes len %" PRIu32 "\n", msg_start.index, hashes->len);
                    goto fail;
                }
                if (msg_start.index > num_chunks) {
                    err = "invalid index, bigger than num chunks";
                    fprintf(stderr, "error: index %" PRIu64 " is bigger than max chunks %" PRIu64 "\n", msg_start.index, num_chunks);
                    goto fail;
                }

                switch (candidate_kind) {

                case CANDIDATE_KIND_FULL: {
                    // copy to part
                    int fd_src = openat(fd_dir, filename_full, O_RDONLY | O_NOFOLLOW);
                    if (fd_src == -1) {
                        err = "failed to open src file";
                        fprintf(stderr, "error: open: %s\n", error_from_errno(errno));
                        goto fail;
                    }
                    int fd_dst = openat(fd_dir, filename_part, O_WRONLY | O_CREAT | O_NOFOLLOW, S_IRUSR | S_IWUSR);
                    if (fd_dst == -1) {
                        err = "failed to open dst file";
                        fprintf(stderr, "error: open: %s\n", error_from_errno(errno));
                        close(fd_src);
                        goto fail;
                    }
                    err = NULL;
                    progress_start(&progress, "copy", msg_start.index * (u64)msg_file.chunk_len);
                    for (u64 i = 0; i < msg_start.index; i += 1) {
                        u32 n = 0;
                        const u64 offset = i * (u64)msg_file.chunk_len;
                        err = file_read(fd_src, offset, chunk, msg_file.chunk_len, &n);
                        if (err != NULL) {
                            fprintf(stderr, "error: file_read: %s\n", err);
                            break;
                        }
                        err = file_write(fd_dst, offset, chunk, n);
                        if (err != NULL) {
                            fprintf(stderr, "error: file_write: %s\n", err);
                            break;
                        }
                        progress_print(&progress, offset + n, offset + n);
                    }
                    close(fd_src);
                    close(fd_dst);
                    if (err != NULL) goto fail;
                } break;

                case CANDIDATE_KIND_PART: {
                    // nothing to do
                } break;

                case CANDIDATE_KIND_NONE: {
                    if (msg_start.index != 0) {
                        err = "unexpected index";
                        fprintf(stderr, "error: unexpected index: must be 0 when no file exists, have %" PRIu64 "\n", msg_start.index);
                        goto fail;
                    }
                } break;

                }

                // recv chunks -> write to part -> rename(part, target) -> send DONE

                fd_file = openat(fd_dir, filename_part, O_WRONLY | O_CREAT | O_NOFOLLOW, S_IRUSR | S_IWUSR);
                if (fd_file == -1) {
                    err = "failed to create file";
                    fprintf(stderr, "error: open: %s\n", strerror(errno));
                    goto fail;
                }

                const u32 msg_chunk_buf_len = msg_chunk_len(msg_file.chunk_len);
                bufs->msg_chunk = bytes_reserve(bufs->msg_chunk, &bufs->msg_chunk_cap, msg_chunk_buf_len);
                u8* msg_chunk_buf_ptr = bufs->msg_chunk;
                Buffer msg_chunk_buf = {.len = msg_chunk_buf_len, .ptr = msg_chunk_buf_ptr };

                err = NULL;
                progress_start(&progress, "recv", msg_file.size);
                for (u64 i = msg_start.index; i < num_chunks; i += 1) {
                    Buffer payload = {0};
                    err = recv_msg(conn, MSG_KIND_CHUNK, msg_chunk_buf_len, &msg_chunk_buf, &payload);
                    if (err != NULL) {
                        fprintf(stderr, "error: recv(chunk): %s\n", err);
                        break;
                    }

                    MsgChunk msg_chunk = {0};
                    err = msg_chunk_deserialize(&msg_chunk, payload);
                    if (err != NULL) {
                        fprintf(stderr, "error: msg_chunk_deserialize: %s\n", err);
                        break;
                    }

                    if (msg_chunk.index != i) {
                        err = "unexpected index";
                        fprintf(stderr, "error: received bad index: want %" PRIu64 " have %" PRIu64 "\n", i, msg_chunk.index);
                        break;
                    }

                    // check chunk len against expected size
                    {
                        const u32 want = (i + 1 < num_chunks) ? msg_file.chunk_len : (u32)(msg_file.size - i * (u64)msg_file.chunk_len);
                        if (msg_chunk.len != want) {
                            err = "bad chunk length";
                            fprintf(stderr, "error: bad chunk length for chunk #%" PRIu64 ": want %" PRIu32 " have %" PRIu32 "\n", i, want, msg_chunk.len);
                            break;
                        }
                    }

                    XXH64_hash_t h = XXH3_64bits(msg_chunk.data, msg_chunk.len);
                    if (h != msg_chunk.hash) {
                        err = "wrong hash";
                        fprintf(stderr, "error: chunk#%" PRIu64 " has diff hash: want %" PRIu64 " have %" PRIu64 "\n", i, msg_chunk.hash, h);
                        break;
                    }

                    err = file_write(fd_file, i * (u64)msg_file.chunk_len, msg_chunk.data, msg_chunk.len);
                    if (err != NULL) {
                        fprintf(stderr, "error: chunk_write: %s\n", err);
                        break;
                    }

                    transfer_size += msg_chunk.len;
                    progress_print(&progress, i * (u64)msg_file.chunk_len + msg_chunk.len, transfer_size);
                }
                if (err != NULL) goto fail;

                err = file_sync(fd_dir, fd_file, &msg_file, filename_part, filename_full);
                if (err != NULL) {
                    fprintf(stderr, "error: file_sync: %s\n", err);
                    goto fail;
                }

                // send DONE
                err = send_msg(conn, MSG_KIND_DONE);
                if (err != NULL) {
                    fprintf(stderr, "error: send_Msg(done): %s\n", err);
                    goto fail;
                }
            } break;

            default: {
                err = "unexpected msg";
                fprintf(stderr, "error: unexpected msg: %" PRIu8 "\n", header.msg_kind);
                goto fail;
            } break;

            }
            if (err != NULL) goto fail;
        }
    }

    fprintf(stderr,
            "summary: size %.3f MiB transfer %.3f MiB time %.3f seconds\n",
            (double)msg_file.size / 1024.0 / 1024.0,
            (double)transfer_size / 1024.0 / 1024.0,
            time_delta(t0) / 1000.0);

    // cleanup
    if (fd_file != -1) close(fd_file);

    return 0;

    // fail
fail:

    send_err(conn, err);

    if (fd_file != -1) close(fd_file);

    return 1;
}

static
int cmd_recv(char** args, int args_len)
{
    bool loop = false;
    int port = UNC_PORT_DEFAULT;
    const char* address = UNC_ADDR_DEFAULT;

    char* args_pos[1] = {0};
    u32 args_pos_len = 0;

    for (int i = 0; i < args_len; i += 1) {
        if (strcmp(args[i], "-loop") == 0 || strcmp(args[i], "--loop") == 0) {
            loop = true;
            continue;
        }

        if (strcmp(args[i], "-port") == 0 || strcmp(args[i], "--port") == 0) {
            if (i+1 == args_len) {
                fprintf(stderr, "error: -port needs a value\n");
                return 1;
            }
            i += 1;
            port = parse_port(args[i]);
            if (port == -1) {
                fprintf(stderr, "error: invalid port\n");
                return 1;
            }
            continue;
        }

        if (strcmp(args[i], "-addr") == 0 || strcmp(args[i], "--addr") == 0) {
            if (i+1 == args_len) {
                fprintf(stderr, "error: -addr needs a value\n");
                return 1;
            }
            i += 1;
            address = args[i];
            continue;
        }

        if (args_pos_len == 1) {
            args_pos_len = 2; // too many
            break;
        }

        args_pos[args_pos_len] = args[i];
        args_pos_len += 1;
    }

    if (args_pos_len != 1) {
        fprintf(stderr, "usage: unc recv [-addr ADDRESS] [-port PORT] DIRPATH [-loop]\n");
        return 1;
    }
    const char* files_dir = args_pos[0];

    int fd_dir = open(files_dir, O_RDONLY | O_DIRECTORY);
    if (fd_dir == -1) {
        fprintf(stderr, "error: open(dir): %s\n", strerror(errno));
        return 1;
    }

    // check files dir
    {
        struct stat st = {0};
        if (fstat(fd_dir, &st) == -1) {
            fprintf(stderr, "error: stat(DIRPATH): %s\n", strerror(errno));
            close(fd_dir);
            return 1;
        }
        if (!S_ISDIR(st.st_mode)) {
            fprintf(stderr, "error: DIRPATH is not a directory\n");
            close(fd_dir);
            return 1;
        }
    }

    TcpListener listener = {.fd = -1};
    {
        Error err = tcp_listen(&listener, address, port);
        if (err != NULL) {
            fprintf(stderr, "error: tcp_listen: %s\n", err);
            close(fd_dir);
            return 1;
        }
    }

    fprintf(stderr, "listening on %s:%d\n", address, port);

    RecvBuffers bufs = { .hashes = hashes_init(42) }; // some random initial capacity
    int rc = 0;
    for (;;) {
        TcpConnection conn = {.fd = -1};
        IpString conn_addr = {0};
        Error err = tcp_accept(listener, &conn, &conn_addr);
        if (err != NULL) {
            fprintf(stderr, "error: tcp_accept: %s\n", err);
            rc = 1;
            break;
        }
        if (!loop) {
            // a second sender gets "connection refused" at once instead of waiting
            close(listener.fd);
            listener.fd = -1;
        }

        rc = recv_conn(conn, conn_addr, fd_dir, &bufs);
        close(conn.fd);

        if (!loop) break;
    }

    if (listener.fd != -1) close(listener.fd);
    close(fd_dir);

    return rc;
}

static
int cmd_send(char** args, int args_len)
{
    int port = UNC_PORT_DEFAULT;
    const char* address = UNC_ADDR_DEFAULT;

    char* args_pos[1] = {0};
    u32 args_pos_len = 0;

    for (int i = 0; i < args_len; i += 1) {
        if (strcmp(args[i], "-port") == 0 || strcmp(args[i], "--port") == 0) {
            if (i+1 == args_len) {
                fprintf(stderr, "error: -port needs a value\n");
                return 1;
            }
            i += 1;
            port = parse_port(args[i]);
            if (port == -1) {
                fprintf(stderr, "error: invalid port\n");
                return 1;
            }
            continue;
        }

        if (strcmp(args[i], "-addr") == 0 || strcmp(args[i], "--addr") == 0) {
            if (i+1 == args_len) {
                fprintf(stderr, "error: -addr needs a value\n");
                return 1;
            }
            i += 1;
            address = args[i];
            continue;
        }

        if (args_pos_len == 1) {
            args_pos_len = 2; // too many
            break;
        }

        args_pos[args_pos_len] = args[i];
        args_pos_len += 1;
    }

    if (args_pos_len != 1) {
        fprintf(stderr, "usage: unc send [-addr ADDRESS] [-port PORT] FILEPATH\n");
        return 1;
    }
    const char* filepath = args_pos[0];

    // sensible defaults
    const u32 chunk_len = UNC_CHUNK_LEN_DEFAULT;

    int file_fd = -1;
    u64 file_size = 0;
    u32 file_mode = 0;
    i64 file_mtime = 0;
    TcpConnection conn = {.fd = -1};

    // open the file
    {
        int fd = open(filepath, O_RDONLY | O_NONBLOCK);
        if (fd == -1) {
            fprintf(stderr, "error: open: %s\n", strerror(errno));
            goto fail;
        }
        file_fd = fd;

        struct stat st = {0};
        if (fstat(fd, &st) == -1) {
            fprintf(stderr, "error: fstat: %s\n", strerror(errno));
            goto fail;
        }
        if (!S_ISREG(st.st_mode)) {
            fprintf(stderr, "error: %s is not a regular file\n", filepath);
            goto fail;
        }

        file_size = (u64)st.st_size;
        file_mode = (u32)(st.st_mode & 0777);
        file_mtime = (i64)st.st_mtime;
    }

    const u64 num_chunks = file_size / chunk_len + (file_size % chunk_len != 0);

    // avoid msg overflow
    {
        const u64 msg_len = msg_have_len(num_chunks + 1);
        if (msg_len > UNC_MSG_LEN_MAX) {
            fprintf(stderr, "error: file too big and cannot be tranferred\n");
            goto fail;
        }
    }

    // connect to receiver
    {
        Error err = tcp_dial(&conn, address, port, UNC_TCP_CONNECT_TIMEOUT_MS);
        if (err != NULL) {
            fprintf(stderr, "error: tcp_dial: %s\n", err);
            goto fail;
        }

        err = tcp_set_nonblocking(conn.fd);
        if (err != NULL) {
            fprintf(stderr, "error: tcp_set_nonblocking: %s\n", err);
            goto fail;
        }
    }

    // send HANDSHAKE
    {
        const MsgHandshake msg = { .version = UNC_PROTOCOL_VERSION };
        Error err = send_msg_handshake(conn, msg);
        if (err != NULL) {
            fprintf(stderr, "error: send_MsgHandshake: %s\n", err);
            goto fail;
        }
    }

    i64 t0 = time_now();

    fprintf(stderr, "file %s\n", filepath);

    // send FILE
    {
        char* name = unc_strdup(filepath_base(filepath));
        const u32 name_len = (u32)strlen(name);

        Error err = filename_validate(name, name_len);
        if (err != NULL) {
            fprintf(stderr, "error: filename_validate: %s\n", err);
            goto fail;
        }

        const MsgFile msg = {
            .size = file_size,
            .chunk_len = chunk_len,
            .mode = file_mode,
            .mtime = file_mtime,
            .name_len = name_len,
            .name = name,
        };

        err = send_msg_file(conn, msg);
        if (err != NULL) {
            fprintf(stderr, "error: send_MsgFile: %s\n", err);
            goto fail;
        }
    }

    // recv HAVE
    MsgHave msg_have = {0};
    {
        const u32 msg_len = (u32)msg_have_len(num_chunks + 1);
        Buffer payload = {0};
        fprintf(stderr, "waiting for receiver ...\n");
        Error err = recv_msg(conn, MSG_KIND_HAVE, msg_len, NULL, &payload);
        if (err != NULL) {
            fprintf(stderr, "error: recv(have): %s\n", err);
            goto fail;
        }
        err = msg_have_deserialize(&msg_have, payload);
        if (err != NULL) {
            fprintf(stderr, "error: msg_have_deserialize: %s\n", err);
            goto fail;
        }
    }

    u64 transfer_size = 0;
    bool started = 0;
    Progress progress = {0};

    // hash and send
    {
        // here do some "hacks" to avoid alloc and copy of each chunk
        // basically write the chunk directly to the serialized buffer

        const u32 msg_len = msg_chunk_len(chunk_len);
        const u32 buf_len = MSG_HEADER_LEN + msg_len;
        u8* buf_ptr = unc_malloc(buf_len);
        u8* chunk = buf_ptr + MSG_HEADER_LEN + (msg_len - chunk_len); // write chunk in place

        progress_start(&progress, "check", file_size);
        for (u64 i = 0; i < num_chunks; i += 1) {
            u32 actual_len = 0;
            Error err = file_read(file_fd, i * (u64)chunk_len, chunk, chunk_len, &actual_len);
            if (err != NULL) {
                fprintf(stderr, "error: file_read: %s\n", err);
                goto fail;
            }

            const u32 want_len = (i + 1 < num_chunks) ? chunk_len : (u32)(file_size - i * (u64)chunk_len);
            if (actual_len != want_len) {
                fprintf(stderr,
                        "error: file changed while sending: chunk #%" PRIu64 " has unexpected size: want %" PRIu32 " have %" PRIu32 "\n", i,
                        want_len,
                        actual_len);
                goto fail;
            }

            XXH64_hash_t hash = XXH3_64bits(chunk, actual_len);

            if (!started) {
                if (i < msg_have.hashes_len && hash == msg_have.hashes[i]) {
                    // do nothing
                } else {
                    err = send_msg_start(conn, (MsgStart){.index = i});
                    if (err != NULL) {
                        fprintf(stderr, "error: send_msg_start: %s\n", err);
                        goto fail;
                    }
                    started = 1;
                    progress_update(&progress, "send", file_size);
                }
            }

            if (started) {
                const MsgChunk msg_chunk = {
                    .index = i,
                    .hash = hash,
                    .len = actual_len,
                    .data = chunk,
                };
                const u32 actual_buf_len = MSG_HEADER_LEN + msg_chunk_len(actual_len);

                err = send_msg_chunk(conn, msg_chunk, buf_ptr, actual_buf_len);
                if (err != NULL) {
                    fprintf(stderr, "error: send_MsgChunk: %s\n", err);
                    goto fail;
                }

                transfer_size += actual_len;
            }

            const u64 done = i * (u64)chunk_len + actual_len;
            progress_print(&progress, done, started ? transfer_size : done);
        }
    }

    if (!started) {
        if (msg_have.hashes_len == num_chunks) {
            Error err = send_msg(conn, MSG_KIND_SKIP);
            if (err != NULL) {
                fprintf(stderr, "error: send_msg_skip: %s\n", err);
                goto fail;
            }
        } else if (msg_have.hashes_len > num_chunks) {
            Error err = send_msg_start(conn, (MsgStart){.index = num_chunks});
            if (err != NULL) {
                fprintf(stderr, "error: send_msg_start: %s\n", err);
                goto fail;
            }
        } else {
            // covered by the hash+send loop from above
        }
    }

    // recv DONE
    Error err = recv_msg_empty(conn, MSG_KIND_DONE);
    if (err != NULL) {
        fprintf(stderr, "error: recv_msg(DONE): %s\n", err);
        goto fail;
    }

    fprintf(stderr,
            "summary: size %.3f MiB transfer %.3f MiB time %.3f seconds\n",
            (double)file_size / 1024.0 / 1024.0,
            (double)transfer_size / 1024.0 / 1024.0,
            time_delta(t0) / 1000.0);

    // cleanup
    if (file_fd != -1) close(file_fd);
    if (conn.fd != -1) close(conn.fd);

    return 0;

    // fail
fail:
    if (file_fd != -1) close(file_fd);
    if (conn.fd != -1) close(conn.fd);

    return 1;
}

static
void print_usage(FILE* out)
{
    fprintf(out,
            "usage:\n"
            "  unc recv [-addr ADDRESS] [-port PORT] DIRPATH [-loop]\n"
            "\n"
            "    Receive one file into DIRPATH.\n"
            "    -loop          keep receiving, one sender at a time, until stopped\n"
            "    -addr ADDRESS  use ADDRESS to listen on; default " UNC_ADDR_DEFAULT "\n"
            "    -port PORT     use PORT to listen on; default " UNC_PORT_DEFAULT_STR "\n"
            "\n"
            "  unc send [-addr ADDRESS] [-port PORT] FILEPATH\n"
            "\n"
            "    Send FILEPATH to the receiver at ADDRESS:PORT.\n"
            "    -addr ADDRESS  send to ADDRESS; default " UNC_ADDR_DEFAULT "\n"
            "    -port PORT     send to PORT; default " UNC_PORT_DEFAULT_STR "\n"
            "\n"
            "  Other options:\n"
            "    -help     print this message\n"
            "    -version  print version information\n"
            "");
}

int main(int argc, char** argv)
{
    const int args_len = argc - 1;
    char** args = argv + 1;

    if (args_len < 1) {
        print_usage(stderr);
        return 1;
    }

    const char* cmd = args[0];
    if (strcmp(cmd, "-help") == 0 || strcmp(cmd, "--help") == 0) {
        print_usage(stdout);
        return 0;
    }
    if (strcmp(cmd, "-version") == 0 || strcmp(cmd, "--version") == 0) {
        fprintf(stdout, "unc version " UNC_VERSION "\n");
        return 0;
    }

    if (strcmp(cmd, "recv") == 0) return cmd_recv(args + 1, args_len - 1);
    if (strcmp(cmd, "send") == 0) return cmd_send(args + 1, args_len - 1);

    fprintf(stderr, "error: unknown subcommand '%s'\n", cmd);
    print_usage(stderr);
    return 1;
}
