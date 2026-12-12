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

// large file support
#define _LARGEFILE64_SOURCE 1
// force file offsets to 64 bits
#define _FILE_OFFSET_BITS 64

#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif

#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <inttypes.h>
#include <stdlib.h>
#include <time.h>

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

__attribute__((noreturn))
static
void unc_assert_fail(const char *expr, const char *file, int line, const char *func)
{
	fprintf(stderr, "assertion failed: '%s' %s() %s:%d\n", expr, func, file, line);
	abort();
}

#define unc_assert(x) ((void)((x) || (unc_assert_fail(#x, __FILE__, __LINE__, __func__), 0)))

enum {
    UNC_PATH_MAX = 4096,
    UNC_NAME_MAX = 255,
    UNC_PART_SUFFIX_LEN = 5, // ".part"
};

static const u32 UNC_PROTOCOL_VERSION = 1;
static const u32 UNC_MSG_LEN_MAX = 32 * 1024 * 1024;
static const u32 UNC_TCP_WAIT_TIMEOUT_MS = 60000;
static const u32 UNC_TCP_CONNECT_TIMEOUT_MS = 5000;
static const u32 UNC_CHUNK_LEN_MAX = 16 * 1024 * 1024;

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
char* unc_strndup(const char* s1, u32 n)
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

typedef struct IpString {
    char str[INET6_ADDRSTRLEN];
} IpString;

static
IpString ip_string_from(const struct addrinfo* addr)
{
    IpString self = {0};
    const void* src =
        addr->ai_family == AF_INET
        ?
        (void*)&((struct sockaddr_in*)addr->ai_addr)->sin_addr
        :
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
    if (rc != 0) return gai_strerror(rc);

    for (struct addrinfo* rp = res; rp != NULL; rp = rp->ai_next) {
        int fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) continue;

        IpString ip = ip_string_from(rp);

        int opt = 1;
        if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0) {
            fprintf(stderr, "warning: tcp_listen (%s:%d): %s\n", ip.str, port, strerror(errno));
            close(fd);
            continue;
        }

        if (bind(fd, rp->ai_addr, rp->ai_addrlen) < 0) {
            fprintf(stderr, "warning: tcp_listen (%s:%d): %s\n", ip.str, port, strerror(errno));
            close(fd);
            continue;
        }

        if (listen(fd, SOMAXCONN) < 0) {
            fprintf(stderr, "warning: tcp_listen (%s:%d): %s\n", ip.str, port, strerror(errno));
            close(fd);
            continue;
        }

        freeaddrinfo(res);

        self->fd = fd;

        return NULL; // success
    }

    freeaddrinfo(res);

    // all attempts failed
    return "failed to create socket";
}

static
int tcp_accept(TcpListener self, TcpConnection* conn)
{
    int fd = accept(self.fd, NULL, NULL);
    if (fd == -1) return errno;
    conn->fd = fd;
    return 0;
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
    if (rc != 0) return gai_strerror(rc);

    for (struct addrinfo* rp = res; rp != NULL; rp = rp->ai_next) {
        int fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) continue;

        IpString ip = ip_string_from(rp);

        // nonblocking BEFORE connect
        int flags = fcntl(fd, F_GETFL, 0);
        if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
            fprintf(stderr, "warning: tcp_dial (%s:%d): fcntl: %s\n", ip.str, port, strerror(errno));
            close(fd);
            continue;
        }

        int cr = connect(fd, rp->ai_addr, rp->ai_addrlen);
        if (cr < 0 && errno != EINPROGRESS) {
            fprintf(stderr, "warning: tcp_dial (%s:%d): %s\n", ip.str, port, strerror(errno));
            close(fd);
            continue;
        }

        if (cr < 0) { // EINPROGRESS: wait for completion
            struct pollfd pfd = { .fd = fd, .events = POLLOUT };
            int pr;
            do {
                pfd.revents = 0;
                pr = poll(&pfd, 1, timeout_ms);
            } while (pr < 0 && errno == EINTR);

            if (pr < 0) {
                fprintf(stderr, "warning: tcp_dial (%s:%d): poll: %s\n", ip.str, port, strerror(errno));
                close(fd);
                continue;
            }
            if (pr == 0) {
                fprintf(stderr, "warning: tcp_dial (%s:%d): connect timeout after %d ms\n", ip.str, port, timeout_ms);
                close(fd);
                continue;
            }

            // writable may mean success OR async failure - SO_ERROR tells us
            int err = 0;
            socklen_t len = sizeof(err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) < 0) {
                fprintf(stderr, "warning: tcp_dial (%s:%d): getsockopt: %s\n", ip.str, port, strerror(errno));
                close(fd);
                continue;
            }
            if (err != 0) {
                fprintf(stderr, "warning: tcp_dial (%s:%d): connect: %s\n", ip.str, port, strerror(err));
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

    return "failed to create socket";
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

    while (remaining > 0) {
        Error err = tcp_wait(fd, POLLIN);
        if (err != NULL) return err;

        ssize_t n = recv(fd, p, remaining, 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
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

    while (remaining > 0) {
        Error err = tcp_wait(fd, POLLOUT);
        if (err != NULL) return err;

        ssize_t n = send(fd, p, remaining, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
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
    MSG_KIND_RESUME,
    MSG_KIND_CHUNK,
    MSG_KIND_DONE,
    MSG_KIND_HAVE,
    MSG_KIND_SKIP,
    MSG_KIND_START,
} MsgKind;

typedef struct MsgHeader {
    u8 msg_kind;
    u32 msg_len;
} MsgHeader;

typedef struct MsgHandshake {
    u32 version;
    u32 num_files;
} MsgHandshake;

typedef struct MsgFile {
    u64 size;
    u32 chunk_len;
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
    MSG_HANDSHAKE_LEN = sizeof(u32) + sizeof(u32),
    MSG_START_LEN = sizeof(u64),
};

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
    buffer_u32_put(b, self.num_files);
}

static
Error msg_handshake_deserialize(MsgHandshake* self, Buffer b)
{
    self->version = buffer_u32_get(&b);
    self->num_files = buffer_u32_get(&b);
    return buffer_done(b);
}

static
u32 msg_file_len(u32 name_len)
{
    return sizeof(u64) + sizeof(u32) + sizeof(u32) + sizeof(char) * name_len + sizeof(u32);
}

static
void msg_file_serialize(MsgFile self, Buffer* b)
{
    buffer_u64_put(b, self.size);
    buffer_u32_put(b, self.chunk_len);
    buffer_u32_put(b, self.name_len);
    buffer_put(b, (u8*)self.name, self.name_len);
}

static
Error msg_file_deserialize(MsgFile* self, Buffer b)
{
    self->size = buffer_u64_get(&b);
    self->chunk_len = buffer_u32_get(&b);
    if (self->chunk_len == 0 || self->chunk_len > UNC_CHUNK_LEN_MAX) return "bad chunk_len";

    self->name_len = buffer_u32_get(&b);
    if (self->name_len == 0 || self->name_len > UNC_NAME_MAX) return "bad name_len";
    self->name = unc_malloc(self->name_len + 1);
    buffer_get_cpy(&b, (u8*)self->name, self->name_len);
    self->name[self->name_len] = '\0';

    return buffer_done(b);
}

static
u32 msg_have_len(u32 hashes_len)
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
    return b.err;
}

static
u32 msg_chunk_len(u32 len)
{
    return sizeof(u64) + sizeof(u64) + sizeof(u32) + sizeof(u8) * len;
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
        const MsgHeader header = { .msg_kind = msg, .msg_len = 0 };
        msg_header_serialize(header, &buf);
        if (buf.err != NULL) return buf.err;
    }
    return tcp_send_all(conn.fd, buf_ptr, buf_len);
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
    const u32 msg_len = msg_have_len(msg.hashes_len);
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

// helper to receive messages on the receiver end
// for sender, keep using step-by-step flow: recv(h) -> deser(h) -> recv(p) -> deser(p)
static
Error recv_msg(TcpConnection conn, MsgKind want, u32 msg_len_max, const Buffer* payload_buf, Buffer* payload)
{
    u8 header_buf[MSG_HEADER_LEN];
    Error err = tcp_recv_all(conn.fd, header_buf, sizeof(header_buf));
    if (err) return err;

    MsgHeader header = {0};
    err = msg_header_deserialize(&header, (Buffer){ .ptr = header_buf, .len = sizeof(header_buf) });
    if (err) return err;

    if (header.msg_kind != want) return "unexpected message";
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
    size_t n = 0;

    while (n < buf_len) {
        ssize_t nr = pread(fd, buf + n, buf_len - n, offset + n);
        if (nr > 0) {
            n += (size_t)nr;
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
    size_t n = 0;

    while (n < buf_len) {
        ssize_t nw = pwrite(fd, buf + n, buf_len - n, offset + n);

        if (nw == 0) return "write returned 0";

        if (nw > 0) {
            n += (size_t)nw;
            continue;
        }

        // try again if interrupted
        if (nw == -1 && errno == EINTR) continue;

        if (nw == -1) return error_from_errno(errno);
    }

    return NULL;
}

static
Error file_hash(int fd, u8* chunk, u32 chunk_len, const u64* max_chunks, Hashes* hashes)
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

        if (max_chunks != NULL && i == *max_chunks) break;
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

typedef struct HashResult {
    int resume;
    u64 index;
} HashResult;

static
int first_mismatch(const u64* have, u64 have_len, const u64* want, u64 want_len, u64* index)
{
    *index = 0;
    int resume = 0;
    const u64 min_len = (have_len < want_len) ? have_len : want_len;
    for (u64 i = 0; i < min_len; i += 1) {
        if (have[i] != want[i]) {
            *index = i;
            resume = 1;
            break;
        }
    }
    // check if file matches but is smaller than new one
    if (!resume && have_len != want_len) {
        resume = 1;
        *index = min_len;
    }
    return resume;
}

static
Error open_and_hash(int dir_fd, const char* filename, u8* chunk, u32 chunk_len, u64 max_chunks, Hashes* hashes)
{
    int fd = openat(dir_fd, filename, O_RDONLY | O_NOFOLLOW);
    if (fd == -1) return error_from_errno(errno);

    Error err = file_hash(fd, chunk, chunk_len, &max_chunks, hashes);
    if (err != NULL) {
        fprintf(stderr, "error: hash_file: %s\n", err);
        close(fd);
        return err;
    }

    close(fd);

    return NULL;
}

static
Error file_sync(int base_dir_fd, int file_fd, u64 size, const char* src_name, const char* dst_name)
{
    if (ftruncate(file_fd, size) == -1) {
        fprintf(stderr, "error: ftruncate: %s\n", strerror(errno));
        return error_from_errno(errno);
    }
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
int cmd_recv(char** args, int args_len)
{
    if (args_len < 1) {
        fprintf(stderr, "usage: unc recv DIRPATH\n");
        return 1;
    }
    const char* files_dir = args[0];

    if (strlen(files_dir) >= UNC_PATH_MAX - 256) {   // leave room for name + ".part"
        fprintf(stderr, "error: DIRPATH too long\n");
        return 1;
    }

    const char* address = "0.0.0.0";
    const int port = 10224;

    int fd_dir = -1;
    int fd_file = -1;
    TcpListener listener = {.fd = -1};
    TcpConnection conn = {.fd = -1};

    fd_dir = open(files_dir, O_RDONLY | O_DIRECTORY);
    if (fd_dir == -1) {
        fprintf(stderr, "error: open(dir): %s\n", strerror(errno));
        return 1;
    }

    // check files dir
    {
        struct stat st = {0};
        if (fstat(fd_dir, &st) == -1) {
            fprintf(stderr, "error: stat(DIRPATH): %s\n", strerror(errno));
            goto fail;
        }
        if (!S_ISDIR(st.st_mode)) {
            fprintf(stderr, "error: DIRPATH is not a directory\n");
            goto fail;
        }
    }

    Error err = tcp_listen(&listener, address, port);
    if (err != NULL) {
        fprintf(stderr, "error: tcp_listen: %s\n", err);
        goto fail;
    }

    fprintf(stderr, "listening on %s:%d\n", address, port);

    int rc = tcp_accept(listener, &conn);
    if (rc != 0) {
        fprintf(stderr, "error: tcp_accept: %s\n", strerror(rc));
        goto fail;
    }
    close(listener.fd);

    err = tcp_set_nonblocking(conn.fd);
    if (err != NULL) {
        fprintf(stderr, "error: tcp_set_nonblocking: %s\n", err);
        goto fail;
    }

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
            fprintf(stderr, "error: unexpected protocol version: want %" PRIu32 "\n", UNC_PROTOCOL_VERSION);
            goto fail;
        }

        if (msg.num_files == 0) {
            fprintf(stderr, "error: num_files cannot be zero\n");
            goto fail;
        }

        // TODO: remove when multi-file support is added
        if (msg.num_files != 1) {
            fprintf(stderr, "error: cannot handle more than one file, got num_files=%" PRIu32 "\n", msg.num_files);
            goto fail;
        }
    }

    // recv FILE
    {
        MsgFile msg_file = {0};
        {
            Buffer payload = {0};
            err = recv_msg(conn, MSG_KIND_FILE, UNC_MSG_LEN_MAX, NULL, &payload);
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

        err = filename_validate(msg_file.name, msg_file.name_len);
        if (err != NULL) {
            fprintf(stderr, "error: invalid filename: %s\n", err);
            goto fail;
        }

        fprintf(stderr, "msg_file.size = %" PRIu64 "\n", msg_file.size);
        fprintf(stderr, "msg_file.chunk_len = %" PRIu32 "\n", msg_file.chunk_len);
        fprintf(stderr, "msg_file.name = %s\n", msg_file.name);

        u8* chunk = unc_malloc(msg_file.chunk_len);

        const char* filename_full = msg_file.name;

        char filename_part[UNC_PATH_MAX];
        {
            int n = snprintf(filename_part, sizeof(filename_part), "%s.part", filename_full);
            if (n < 0 || (size_t)n >= sizeof(filename_part)) {
                fprintf(stderr, "error: filename_part too long\n");
                goto fail;
            }
        }

        // short:
        // use part if exists -> otherwise, use full if exists -> otherwise, transfer from scratch
        //
        // long:
        // sender sends: FILE{file_name, file_size, file_hashes[N]}
        // receiver:
        // 1. check for part -> hash it -> if complete send DONE -> else, send back index of 1st diff chunk(K) -> RESUME{K}
        // 2. check for full -> hash it -> if complete send DONE -> else, rename to part, send back index of 1st diff chunk(K) -> RESUME{K}
        // 3. part and full not exist -> RESUME{0}
        // 4. if RESUME was sent -> recv chunks -> write to part -> rename(part, target) -> send DONE
        //
        // NOTES:
        // - append only, always write from first different chunk

        // gather hashes
        Hashes hashes = hashes_init(42); // some random initial capacity

        enum CandidateKind {
            FULL, PART, NONE,
        } candidate = {0};

        // 1. check for part
        struct stat st = {0};
        if (fstatat(fd_dir, filename_part, &st, AT_SYMLINK_NOFOLLOW) == -1) {
            if (errno != ENOENT) {
                fprintf(stderr, "error: stat(part): %s\n", strerror(errno));
                goto fail;
            }

            // errno == ENOENT -> part does not exist

            // 2. check for full
            if (fstatat(fd_dir, msg_file.name, &st, AT_SYMLINK_NOFOLLOW) == -1) {
                if (errno != ENOENT) {
                    fprintf(stderr, "error: stat(full): %s\n", strerror(errno));
                    goto fail;
                }

                // errno == ENOENT -> full does not exist

                // 3. part and full do not exist
            } else {
                // full exists
                if (!S_ISREG(st.st_mode)) {
                    fprintf(stderr, "error: %s exists and is not a regular file\n", filename_full);
                    goto fail;
                }
                err = open_and_hash(fd_dir, filename_full, chunk, msg_file.chunk_len, num_chunks + 1, &hashes);
                if (err != NULL) {
                    fprintf(stderr, "error: open_and_hash(full): %s\n", err);
                    goto fail;
                }
                candidate = FULL;
            }
        } else {
            // part exists
            if (!S_ISREG(st.st_mode)) {
                fprintf(stderr, "error: %s exists and is not a regular file\n", filename_part);
                goto fail;
            }
            err = open_and_hash(fd_dir, filename_part, chunk, msg_file.chunk_len, num_chunks + 1, &hashes);
            if (err != NULL) {
                fprintf(stderr, "error: open_and_hash(part): %s\n", err);
                goto fail;
            }
            candidate = PART;
        }

        // send HAVE
        err = send_msg_have(conn, (MsgHave){.hashes_len = hashes.len, .hashes = hashes.ptr});
        if (err != NULL) {
            fprintf(stderr, "error: send_MsgHave: %s\n", err);
            goto fail;
        }

        // recv SKIP or START
        {
            u8 header_buf_ptr[MSG_HEADER_LEN];
            Buffer header_buf = { .len = sizeof(header_buf_ptr), .ptr = header_buf_ptr };

            err = tcp_recv_all(conn.fd, header_buf.ptr, header_buf.len);
            if (err != NULL) {
                fprintf(stderr, "error: tcp_recv_all: %s\n", err);
                goto fail;
            }

            MsgHeader header = {0};
            err = msg_header_deserialize(&header, header_buf);
            if (err != NULL) {
                fprintf(stderr, "error: msg_header_deserialize: %s\n", err);
                goto fail;
            }

            if (header.msg_len > UNC_MSG_LEN_MAX)  {
                fprintf(stderr, "error: msg too big\n");
                goto fail;
            }

            err = NULL;

            switch (header.msg_kind) {

            case MSG_KIND_SKIP: {
                switch (candidate) {
                case FULL:  {
                    err = send_msg(conn, MSG_KIND_DONE);
                    if (err != NULL) {
                        fprintf(stderr, "error: send_MsgDone: %s\n", err);
                        goto fail;
                    }
                } break;

                case PART: {
                    // part exists and matches -> rename to full
                    int fd = openat(fd_dir, filename_part, O_WRONLY | O_NOFOLLOW);
                    if (fd == -1) {
                        fprintf(stderr, "error: open(part): %s\n", strerror(errno));
                        goto fail;
                    }
                    err = file_sync(fd_dir, fd, msg_file.size, filename_part, filename_full);
                    close(fd);
                    if (err != NULL) goto fail;

                    err = send_msg(conn, MSG_KIND_DONE);
                    if (err != NULL) {
                        fprintf(stderr, "error: send_MsgDone: %s\n", err);
                        goto fail;
                    }
                } break;

                case NONE: {
                    if (num_chunks != 0) {
                        fprintf(stderr, "error: no candidate and received skip\n");
                        goto fail;
                    }

                    // create empty file
                    int fd = openat(fd_dir, filename_part, O_WRONLY | O_CREAT | O_NOFOLLOW, S_IRUSR | S_IWUSR);
                    if (fd_file == -1) {
                        fprintf(stderr, "error: open: %s\n", strerror(errno));
                        goto fail;
                    }
                    err = file_sync(fd_dir, fd, msg_file.size, filename_part, filename_full);
                    close(fd);
                    if (err != NULL) goto fail;

                    err = send_msg(conn, MSG_KIND_DONE);
                    if (err != NULL) {
                        fprintf(stderr, "error: send_MsgDone: %s\n", err);
                        goto fail;
                    }
                } break;

                }
            } break;

            case MSG_KIND_START: {
                Buffer msg_buf = { .len = header.msg_len, .ptr = unc_malloc(header.msg_len) };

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

                if (msg_start.index > hashes.len) {
                    fprintf(stderr, "error: index %" PRIu64 " is bigger than hashes len %" PRIu32 "\n", msg_start.index, hashes.len);
                    goto fail;
                }
                if (msg_start.index > num_chunks) {
                    fprintf(stderr, "error: index %" PRIu64 " is bigger than max chunks %" PRIu64 "\n", msg_start.index, num_chunks);
                    goto fail;
                }

                switch (candidate) {

                case FULL: {
                    // copy to part
                    int fd_src = openat(fd_dir, filename_full, O_RDONLY | O_NOFOLLOW);
                    if (fd_src == -1) {
                        fprintf(stderr, "error: open: %s\n", error_from_errno(errno));
                        goto fail;
                    }
                    int fd_dst = openat(fd_dir, filename_part, O_WRONLY | O_CREAT | O_NOFOLLOW, S_IRUSR | S_IWUSR);
                    if (fd_dst == -1) {
                        fprintf(stderr, "error: open: %s\n", error_from_errno(errno));
                        close(fd_src);
                        goto fail;
                    }
                    err = NULL;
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
                    }
                    close(fd_src);
                    close(fd_dst);
                    if (err != NULL) goto fail;
                } break;

                case PART: {
                    // nothing to do
                } break;

                case NONE: {
                    if (msg_start.index != 0) {
                        err = "unexpected index";
                        fprintf(stderr, "error: unexpected index: must be 0 when SKIP is recv, have %" PRIu64 "\n", msg_start.index);
                    }
                } break;

                }

                // 4. recv chunks -> write to part -> rename(part, target) -> send DONE

                fd_file = openat(fd_dir, filename_part, O_WRONLY | O_CREAT | O_NOFOLLOW, S_IRUSR | S_IWUSR);
                if (fd_file == -1) {
                    fprintf(stderr, "error: open: %s\n", strerror(errno));
                    goto fail;
                }

                const u32 msg_chunk_buf_len = msg_chunk_len(msg_file.chunk_len);
                u8* msg_chunk_buf_ptr = unc_malloc(msg_chunk_buf_len);
                Buffer msg_chunk_buf = {.len = msg_chunk_buf_len, .ptr = msg_chunk_buf_ptr };

                err = NULL;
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
                        fprintf(stderr, "error: received bad index: want %" PRIu64 " have %" PRIu64 "\n", i, msg_chunk.index);
                        err = "unexpected index";
                        break;
                    }

                    // check chunk len against expected size
                    {
                        const u32 want = (i + 1 < num_chunks) ? msg_file.chunk_len : (u32)(msg_file.size - i * (u64)msg_file.chunk_len);
                        if (msg_chunk.len != want) {
                            fprintf(stderr, "error: bad chunk length for chunk #%" PRIu64 ": want %" PRIu32 " have %" PRIu32 "\n", i, want, msg_chunk.len);
                            err = "bad chunk length";
                            break;
                        }
                    }

                    XXH64_hash_t h = XXH3_64bits(msg_chunk.data, msg_chunk.len);
                    if (h != msg_chunk.hash) {
                        fprintf(stderr, "error: chunk#%" PRIu64 " has diff hash: want %" PRIu64 " have %" PRIu64 "\n", i, msg_chunk.hash, h);
                        err = "wrong hash";
                        break;
                    }

                    err = file_write(fd_file, i * (u64)msg_file.chunk_len, msg_chunk.data, msg_chunk.len);
                    if (err != NULL) {
                        fprintf(stderr, "error: chunk_write: %s\n", err);
                        break;
                    }
                }
                if (err != NULL) goto fail;

                err = file_sync(fd_dir, fd_file, msg_file.size, filename_part, filename_full);
                if (err != NULL) {
                    fprintf(stderr, "error: file_sync: %s\n", err);
                    goto fail;
                }

                fprintf(stderr, "file was transferred\n");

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
            } break;

            }
            if (err != NULL) goto fail;
        }
    }

    // cleanup
    if (fd_file != -1) close(fd_file);
    if (fd_dir != -1) close(fd_dir);
    if (conn.fd != -1) close(conn.fd);

    return 0;

    // fail
fail:
    if (fd_file != -1) close(fd_file);
    if (fd_dir != -1) close(fd_dir);
    if (conn.fd != -1) close(conn.fd);

    return 1;
}

static
Error cmd_send_start(MsgHeader header, TcpConnection conn, Hashes hashes, int file_fd, Buffer header_buf, u32 chunk_len)
{
    Buffer msg_buf = { .len = header.msg_len, .ptr = unc_malloc(header.msg_len) };
    Error err = tcp_recv_all(conn.fd, msg_buf.ptr, msg_buf.len);
    if (err != NULL) {
        fprintf(stderr, "error: tcp_recv_all(start): %s\n", err);
        return err;
    }

    MsgStart msg = {0};
    err = msg_start_deserialize(&msg, msg_buf);
    if (err != NULL) {
        fprintf(stderr, "error: msg_start_deserialize: %s\n", err);
        return err;
    }

    fprintf(stderr, "msg.index = %" PRIu64 "\n", msg.index);

    if (msg.index > hashes.len) {
        fprintf(stderr, "error: received chunk index is out of bounds\n");
        return "chunk index out of bounds";
    }

    // here do some "hacks" to avoid alloc and copy of each chunk
    // basically write the chunk directly to the serialized buffer

    const u32 msg_len = msg_chunk_len(chunk_len);
    const u32 buf_len = MSG_HEADER_LEN + msg_len;
    u8* buf_ptr = unc_malloc(buf_len);
    u8* chunk = buf_ptr + MSG_HEADER_LEN + (msg_len - chunk_len); // write chunk in place

    err = NULL;
    for (u64 i = msg.index; i < hashes.len; i += 1) {
        u32 actual_len = 0;
        err = file_read(file_fd, i * (u64)chunk_len, chunk, chunk_len, &actual_len);
        if (err != NULL) {
            fprintf(stderr, "error: failed to read chunk#%" PRIu64 ": %s\n", i, err);
            break;
        }

        XXH64_hash_t h = XXH3_64bits(chunk, actual_len);
        if (h != hashes.ptr[i]) {
            fprintf(stderr, "error: chunk#%" PRIu64 " has diff hash: want %" PRIu64 " have %" PRIu64 "\n", i, hashes.ptr[i], h);
            err = "wrong hash";
            break;
        }

        // update lengths since last chunk can be smaller
        const MsgChunk msg_chunk = {
            .index = i,
            .hash = h,
            .len = actual_len,
            .data = chunk,
        };
        const u32 actual_buf_len = MSG_HEADER_LEN + msg_chunk_len(actual_len);

        err = send_msg_chunk(conn, msg_chunk, buf_ptr, actual_buf_len);
        if (err != NULL) {
            fprintf(stderr, "error: send_MsgChunk: %s\n", err);
            break;
        }
    }
    if (err != NULL) return err;

    // wait for done
    {
        err = tcp_recv_all(conn.fd, header_buf.ptr, header_buf.len);
        if (err != NULL) {
            fprintf(stderr, "error: tcp_recv_all: %s\n", err);
            return err;
        }

        header = (MsgHeader){0};
        err = msg_header_deserialize(&header, header_buf);
        if (err != NULL) {
            fprintf(stderr, "error: msg_header_deserialize: %s\n", err);
            return err;
        }

        if (header.msg_kind != MSG_KIND_DONE) {
            fprintf(stderr, "error: unexpected msg: %d\n", header.msg_kind);
            return "unexpected msg";
        }
    }

    return NULL;
}

static int parse_port(const char* s)
{
    char* end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v < 1 || v > 65535) return -1;
    return (int)v;
}

static
int cmd_send(char** args, int args_len)
{
    if (args_len < 3) {
        fprintf(stderr, "usage: unc send ADDRESS PORT FILEPATH\n");
        return 1;
    }
    const char* receiver_address = args[0];
    const int receiver_port = parse_port(args[1]);
    if (receiver_port == -1) {
        fprintf(stderr, "error: invalid port\n");
        return 1;
    }
    const char* filepath = args[2];

    // TODO: if path is dir, list and transfer all, maybe enable only when a flag is given (like -dir)
    const u32 num_files = 1;

    // sensible defaults
    const u32 chunk_len = 512 * 1024;

    int file_fd = -1;
    u64 file_size = 0;
    TcpConnection conn = {.fd = -1};
    Hashes hashes = hashes_init(10);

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

        file_size = st.st_size;
    }

    // hash the file
    {
        const i64 t0 = time_now();

        u8* chunk = unc_malloc(chunk_len);
        Error err = file_hash(file_fd, chunk, chunk_len, NULL, &hashes);
        if (err != NULL) {
            fprintf(stderr, "error: hash_file: %s\n", err);
            goto fail;
        }

        fprintf(stderr, "perf: hash_file %.6f ms\n", time_delta(t0));
    }

    // connect to receiver
    {
        Error err = tcp_dial(&conn, receiver_address, receiver_port, UNC_TCP_CONNECT_TIMEOUT_MS);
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
        const MsgHandshake msg = { .version = UNC_PROTOCOL_VERSION, .num_files = num_files };
        Error err = send_msg_handshake(conn, msg);
        if (err != NULL) {
            fprintf(stderr, "error: send_MsgHandshake: %s\n", err);
            goto fail;
        }
    }

    // send FILE
    {
        char* name = unc_strdup(filepath_base(filepath));
        const u32 name_len = strlen(name);

        Error err = filename_validate(name, name_len);
        if (err != NULL) {
            fprintf(stderr, "error: filename_validate: %s\n", err);
            goto fail;
        }

        const MsgFile msg = {
            .size = file_size,
            .chunk_len = chunk_len,
            .name_len = name_len,
            .name = name,
        };

        err = send_msg_file(conn, msg);
        if (err != NULL) {
            fprintf(stderr, "error: send_MsgFile: %s\n", err);
            goto fail;
        }
    }

    u8 header_buf_ptr[MSG_HEADER_LEN];
    Buffer header_buf = { .len = sizeof(header_buf_ptr), .ptr = header_buf_ptr };

    // recv DONE or RESUME
    {
        Error err = tcp_recv_all(conn.fd, header_buf.ptr, header_buf.len);
        if (err != NULL) {
            fprintf(stderr, "error: tcp_recv_all: %s\n", err);
            goto fail;
        }

        MsgHeader header = {0};
        err = msg_header_deserialize(&header, header_buf);
        if (err != NULL) {
            fprintf(stderr, "error: msg_header_deserialize: %s\n", err);
            goto fail;
        }

        if (header.msg_len > UNC_MSG_LEN_MAX)  {
            fprintf(stderr, "error: msg too big\n");
            goto fail;
        }

        err = NULL;
        switch (header.msg_kind) {

        case MSG_KIND_DONE: {
            fprintf(stderr, "done\n");
            err = NULL;
        } break;

        case MSG_KIND_RESUME: {
            err = cmd_send_start(header, conn, hashes, file_fd, header_buf, chunk_len);
        } break;

        default: {
            err = "unexpected msg";
            fprintf(stderr, "error: unexpected msg: %" PRIu8 "\n", header.msg_kind);
        } break;

        }
        if (err != NULL) goto fail;
    }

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


// TODO:

/*
  Today's order: sender hashes everything, sends every hash, receiver compares against its copy, answers RESUME(i), sender reads again from chunk i.

  Proposal:
  Sender: FILE(name, size, chunk_len), no hashes.
  Receiver: hashes the chunks of its existing .part or file (it has to read them today too) and sends HAVE(hashes of my chunks), an empty list if it has nothing.
  Sender: reads chunk 0, hashes it, compares with HAVE[0]. While they match, it moves on without sending. At the first difference (or the end of HAVE) it sends RESUME_AT(i), then streams every chunk from there as CHUNK(index, hash, data).
  Receiver: checks each chunk against the hash inside its own frame and writes it at index × chunk_len.

  Benefits:
  A new file starts sending immediately, since HAVE is empty.
  The sender reads the source once. hash_file, the Hashes type and the up-front pass disappear from the sender.
  No message holds a list proportional to the sender's file, so the 2 TiB ceiling goes away. HAVE is proportional to what the receiver has, so it can be sent in several messages.
  The size checks get simpler: the receiver computes the chunk count from size and checks each frame's index and length.
  The cost. When resuming, a hash list travels from receiver to sender instead of the other way: same size.
*/


int main(int argc, char** argv)
{
    const int args_len = argc - 1;
    char** args = argv + 1;

    if (args_len < 1) {
        fprintf(stderr, "error: need subcommand\n");
        return 1;
    }

    const char* cmd = args[0];
    if (strcmp(cmd, "recv") == 0) return cmd_recv(args + 1, args_len - 1);
    else if (strcmp(cmd, "send") == 0) return cmd_send(args + 1, args_len - 1);
    else {
        fprintf(stderr, "error: unknown subcommand '%s'\n", cmd);
        return 1;
    }

    return 0;
}
