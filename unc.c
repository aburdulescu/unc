// large file support
#define _LARGEFILE64_SOURCE 1
// force file offsets to 64 bits
#define _FILE_OFFSET_BITS 64

#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <inttypes.h>
#include <stdlib.h>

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

typedef const char* Error;
typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int8_t   i8;
typedef int16_t  i16;
typedef int32_t  i32;
typedef int64_t  i64;

static
void unc_assert_fail(const char *expr, const char *file, int line, const char *func)
{
	fprintf(stderr, "assertion failed: '%s' %s() %s:%d\n", expr, func, file, line);
	abort();
}

#define unc_assert(x) ((void)((x) || (unc_assert_fail(#x, __FILE__, __LINE__, __func__), 0)))

#define UNC_PATH_MAX 4096
#define UNC_NAME_MAX 255

static const u32 UNC_PROTOCOL_VERSION = 1;
static const u32 UNC_MSG_LEN_MAX = 32 * 1024 * 1024;
static const u32 UNC_TCP_WAIT_TIMEOUT_MS = 10000;
static const u32 UNC_TCP_CONNECT_TIMEOUT_MS = 5000;

typedef struct IpString {
    char str[INET6_ADDRSTRLEN];
} IpString;

static
IpString ip_from(const struct addrinfo* addr)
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

        IpString ip = ip_from(rp);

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

        IpString ip = ip_from(rp);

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
        if (rc < 0) {
            if (errno == EINTR) continue;
            return strerror(errno);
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
            return strerror(errno);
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
            return strerror(errno);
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
    if (flags < 0) return strerror(errno);
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) return strerror(errno);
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
void buffer_u8_put(Buffer* self, u32 v)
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

typedef enum MsgType {
    MSG_TYPE_UNKNOWN = 0,
    MSG_TYPE_HANDSHAKE,
    MSG_TYPE_FILE,
    MSG_TYPE_RESUME,
    MSG_TYPE_CHUNK,
    MSG_TYPE_DONE,
} MsgType;

typedef struct MsgHeader {
    u8 msg;
    u32 msg_len;
} MsgHeader;

static const u32 MsgHeader_len = sizeof(u8) + sizeof(u32);

static
void MsgHeader_serialize(MsgHeader self, Buffer* b)
{
    buffer_u8_put(b, self.msg);
    buffer_u32_put(b, self.msg_len);
}

static
Error MsgHeader_deserialize(MsgHeader* self, Buffer b)
{
    self->msg = buffer_u8_get(&b);
    self->msg_len = buffer_u32_get(&b);
    return b.err;
}

typedef struct MsgHandshake {
    u32 version;
    u64 num_files;
} MsgHandshake;

static const u32 MsgHandshake_len = sizeof(u32) + sizeof(u64);

static
void MsgHandshake_serialize(MsgHandshake self, Buffer* b)
{
    buffer_u32_put(b, self.version);
    buffer_u64_put(b, self.num_files);
}

static
Error MsgHandshake_deserialize(MsgHandshake* self, Buffer b)
{
    self->version = buffer_u32_get(&b);
    self->num_files = buffer_u64_get(&b);
    return b.err;
}

typedef struct MsgFile {
    u64 size;
    u32 chunk_len;

    u32 name_len; // must include \0
    char* name;

    u32 hashes_len;
    u64* hashes;
} MsgFile;

static
u32 MsgFile_len(u32 name_len, u32 hashes_len)
{
    return sizeof(u64) + sizeof(u32) + sizeof(u32) + sizeof(char) * name_len + sizeof(u32) + sizeof(u64) * hashes_len;
}

static
void MsgFile_serialize(MsgFile self, Buffer* b)
{
    buffer_u64_put(b, self.size);
    buffer_u32_put(b, self.chunk_len);
    buffer_u32_put(b, self.name_len);
    buffer_put(b, (u8*)self.name, self.name_len);
    buffer_u32_put(b, self.hashes_len);

    for (u64 i = 0; i < self.hashes_len; i += 1) {
        buffer_u64_put(b, self.hashes[i]);
    }
}

static
Error MsgFile_deserialize(MsgFile* self, Buffer b)
{
    self->size = buffer_u64_get(&b);
    self->chunk_len = buffer_u32_get(&b);

    self->name_len = buffer_u32_get(&b);
    if (self->name_len == 0 || self->name_len > UNC_NAME_MAX + 1) return "bad name_len";
    self->name = malloc(self->name_len);
    buffer_get_cpy(&b, (u8*)self->name, self->name_len);

    self->hashes_len = buffer_u32_get(&b);
    if (self->hashes_len > b.len / sizeof(u64)) return "bad hashes_len";

    self->hashes = malloc(sizeof(u64) * self->hashes_len);
    for (u64 i = 0; i < self->hashes_len; i += 1) {
        self->hashes[i] = buffer_u64_get(&b);
    }

    return b.err;
}

typedef struct MsgResume {
    u64 index;
} MsgResume;

static const u32 MsgResume_len = sizeof(u64);

static
void MsgResume_serialize(MsgResume self, Buffer* b)
{
    buffer_u64_put(b, self.index);
}

static
Error MsgResume_deserialize(MsgResume* self, Buffer b)
{
    self->index = buffer_u64_get(&b);
    return b.err;
}

typedef struct MsgChunk {
    u32 len;
    u8* ptr;
} MsgChunk;

static
u32 MsgChunk_len(u32 len)
{
    return sizeof(u32) + sizeof(u8) * len;
}

static
void MsgChunk_serialize(MsgChunk self, Buffer* b)
{
    buffer_u32_put(b, self.len);

    // .ptr needs no update since:
    // chunk is already written in the buffer
}

static
Error MsgChunk_deserialize(MsgChunk* self, Buffer b)
{
    self->len = buffer_u32_get(&b);
    // zero copy, need only the ptr
    buffer_get_ptr(&b, &self->ptr, self->len);
    return b.err;
}

static
Error send_Msg(TcpConnection conn, MsgType msg)
{
    const u32 buf_len = MsgHeader_len;
    u8* buf_ptr = malloc(buf_len);
    {
        Buffer buf = { .len = buf_len, .ptr = buf_ptr };
        const MsgHeader header = { .msg = msg, .msg_len = 0 };
        MsgHeader_serialize(header, &buf);
        if (buf.err != NULL) return buf.err;
    }
    return tcp_send_all(conn.fd, buf_ptr, buf_len);
}

static
Error send_MsgHandshake(TcpConnection conn, MsgHandshake msg)
{
    const u32 msg_len = MsgHandshake_len;
    const u32 buf_len = MsgHeader_len + msg_len;
    u8* buf_ptr = malloc(buf_len);
    {
        Buffer buf = { .len = buf_len, .ptr = buf_ptr };
        const MsgHeader header = { .msg = MSG_TYPE_HANDSHAKE, .msg_len = msg_len };
        MsgHeader_serialize(header, &buf);
        MsgHandshake_serialize(msg, &buf);
        if (buf.err != NULL) return buf.err;
    }
    return tcp_send_all(conn.fd, buf_ptr, buf_len);
}

static
Error send_MsgResume(TcpConnection conn, MsgResume msg)
{
    const u32 msg_len = MsgResume_len;
    const u32 buf_len = MsgHeader_len + msg_len;
    u8* buf_ptr = malloc(buf_len);
    {
        Buffer buf = { .len = buf_len, .ptr = buf_ptr };
        const MsgHeader header = { .msg = MSG_TYPE_RESUME, .msg_len = msg_len };
        MsgHeader_serialize(header, &buf);
        MsgResume_serialize(msg, &buf);
        if (buf.err != NULL) return buf.err;
    }
    return tcp_send_all(conn.fd, buf_ptr, buf_len);
}

//
// buf_ptr layout: [MsgHeader 5][MsgChunk.len 4][chunk bytes, chunk_len max]
// MsgChunk_serialize writes only the u32 len;
// the chunk bytes are already in place, written by chunk_read() directly into the buffer.
//
// this is the only special case, the other messages are small enough and most are sent once
// which means we can be lazy with copies and heap allocs
//
static
Error send_MsgChunk(TcpConnection conn, MsgChunk msg, u8* buf_ptr, u32 buf_len)
{
    // get buffer from outside
    {
        const u32 msg_len = buf_len - MsgHeader_len;
        Buffer buf = { .len = buf_len, .ptr = buf_ptr };
        const MsgHeader header = { .msg = MSG_TYPE_CHUNK, .msg_len = msg_len };
        MsgHeader_serialize(header, &buf);
        MsgChunk_serialize(msg, &buf);
        if (buf.err != NULL) return buf.err;
    }
    return tcp_send_all(conn.fd, buf_ptr, buf_len);
}

static
Error send_MsgFile(TcpConnection conn, MsgFile msg)
{
    const u32 msg_len = MsgFile_len(msg.name_len, msg.hashes_len);
    const u32 buf_len = MsgHeader_len + msg_len;
    u8* buf_ptr = malloc(buf_len);
    {
        Buffer buf = { .len = buf_len, .ptr = buf_ptr };
        const MsgHeader header = { .msg = MSG_TYPE_FILE, .msg_len = msg_len };
        MsgHeader_serialize(header, &buf);
        MsgFile_serialize(msg, &buf);
        if (buf.err != NULL) return buf.err;
    }
    return tcp_send_all(conn.fd, buf_ptr, buf_len);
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
        .ptr = malloc(sizeof(u64) * cap),
        .len = 0,
    };
}

static
void hashes_append(Hashes* self, u64 v)
{
    if (self->len >= self->cap) {
        self->cap *= 2;
        self->ptr = realloc(self->ptr, sizeof(u64) * self->cap);
    }
    self->ptr[self->len] = v;
    self->len += 1;
}

static
Error hash_file(const char* filepath, u8* chunk, u32 chunk_len, Hashes* hashes)
{
    int fd = open(filepath, O_RDONLY, 0);
    if (fd == -1) return strerror(errno);

    for (;;) {
        size_t n = 0;

        while (n < chunk_len) {
            ssize_t nr = read(fd, chunk + n, chunk_len - n);
            if (nr > 0) {
                n += (size_t)nr;
                continue;
            }

            // try again if interrupted
            if (nr == -1 && errno == EINTR) continue;

            if (nr == -1) {
                close(fd);
                return strerror(errno);
            }

            break; // EOF
        }

        // empty file
        if (n == 0) break;

        XXH64_hash_t h = XXH3_64bits(chunk, n);
        printf("%" PRIu32 " %zu %016" PRIx64 "\n", hashes->len, n, h);
        hashes_append(hashes, h);
    }

    close(fd);

    return NULL;
}

static
Error chunk_read(int fd, u8* chunk, u32 chunk_len, u32* actual_size)
{
    size_t n = 0;

    while (n < chunk_len) {
        ssize_t nr = read(fd, chunk + n, chunk_len - n);
        if (nr > 0) {
            n += (size_t)nr;
            continue;
        }

        // try again if interrupted
        if (nr == -1 && errno == EINTR) continue;

        if (nr == -1) return strerror(errno);

        break; // EOF
    }

    *actual_size = n;

    return NULL;
}

static
Error chunk_write(int fd, const u8* chunk, u32 chunk_len)
{
    size_t n = 0;

    while (n < chunk_len) {
        ssize_t nw = write(fd, chunk + n, chunk_len - n);
        if (nw > 0) {
            n += (size_t)nw;
            continue;
        }

        // try again if interrupted
        if (nw == -1 && errno == EINTR) continue;

        if (nw == -1) return strerror(errno);
    }

    return NULL;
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
    if (name_len > UNC_NAME_MAX) return "filename too long";
    if (name[name_len - 1] != '\0') return "filename not null-terminated";
    if (name[0] == '\0') return "empty filename";
    if (name[0] == '/') return "absolute path";
    if (strchr(name, '/') != NULL) return "filename contains '/'";
    if (strchr(name, '\\') != NULL) return "filename contains '\\'";
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return "filename is '.' or '..'";
    if (strlen(name) != name_len - 1) return "filename has embedded '\\0'";
    return NULL;
}

typedef struct HashResult {
    int resume;
    u64 index;
} HashResult;

static
Error hash_and_compare(const char* path, u8* chunk, MsgFile msg_file, HashResult* result)
{
    result->resume = 0;
    result->index = 0;

    Hashes hashes = hashes_init(10);
    Error err = hash_file(path, chunk, msg_file.chunk_len, &hashes);
    if (err != NULL) {
        fprintf(stderr, "error: hash_file: %s\n", err);
        return err;
    }

    printf("hashes.len = %u\n", hashes.len);

    // check hashes
    {
        const u32 min_len = (hashes.len < msg_file.hashes_len) ? hashes.len : msg_file.hashes_len;
        for (u64 i = 0; i < min_len; i += 1) {
            if (hashes.ptr[i] != msg_file.hashes[i]) {
                result->index = i;
                result->resume = 1;
                break;
            }
        }
        // check if file matches but is smaller than new one
        if (!result->resume && hashes.len != msg_file.hashes_len) {
            result->resume = 1;
            result->index = min_len;
        }
    }

    return NULL;
}

static
Error file_sync(const char* base_dir, int fd, u64 size, const char* src, const char* dst)
{
    if (ftruncate(fd, size) == -1) {
        fprintf(stderr, "error: ftruncate: %s\n", strerror(errno));
        return strerror(errno);
    }
    if (fsync(fd) == -1) {
        fprintf(stderr, "error: fsync: %s\n", strerror(errno));
        return strerror(errno);
    }
    if (rename(src, dst) == -1) {
        fprintf(stderr, "error: rename: %s\n", strerror(errno));
        return strerror(errno);
    }
    int dir_fd = open(base_dir, O_RDONLY | O_DIRECTORY);
    if (dir_fd == -1) {
        fprintf(stderr, "error: open(dir): %s\n", strerror(errno));
        return strerror(errno);
    }
    if (fsync(dir_fd) == -1) {
        fprintf(stderr, "error: fsync(dir): %s\n", strerror(errno));
        close(dir_fd);
        return strerror(errno);
    }
    close(dir_fd);
    return NULL;
}

static
int cmd_recv(char** args, int args_len)
{
    if (args_len < 2) {
        fprintf(stderr, "usage: unc recv DIRPATH\n");
        return 1;
    }
    const char* files_dir = args[1];

    if (strlen(files_dir) >= UNC_PATH_MAX - 256) {   // leave room for name + ".part"
        fprintf(stderr, "error: DIRPATH too long\n");
        return 1;
    }
    {
        struct stat st = {0};
        if (stat(files_dir, &st) == -1) {
            fprintf(stderr, "error: stat(DIRPATH): %s\n", strerror(errno));
            return 1;
        }
        if (!S_ISDIR(st.st_mode)) {
            fprintf(stderr, "error: DIRPATH is not a directory\n");
            return 1;
        }
    }

    const char* address = "0.0.0.0";
    const int port = 10224;

    TcpListener listener = {.fd = -1};
    Error err = tcp_listen(&listener, address, port);
    if (err != NULL) {
        fprintf(stderr, "error: tcp_listen: %s\n", err);
        return 1;
    }

    printf("listening on %s:%d\n", address, port);

    TcpConnection conn = {.fd = -1};
    int rc = tcp_accept(listener, &conn);
    if (rc != 0) {
        fprintf(stderr, "error: tcp_accept: %s\n", strerror(rc));
        close(listener.fd);
        return 1;
    }

    err = tcp_set_nonblocking(conn.fd);
    if (err != NULL) {
        fprintf(stderr, "error: tcp_set_nonblocking: %s\n", err);
        close(conn.fd);
        close(listener.fd);
        return 1;
    }

    const u32 header_buf_len = MsgHeader_len;
    Buffer header_buf = { .len = header_buf_len, .ptr = malloc(header_buf_len) };

    // handshake
    {
        err = tcp_recv_all(conn.fd, header_buf.ptr, header_buf.len);
        if (err != NULL) {
            fprintf(stderr, "error: tcp_recv_all(header): %s\n", err);
            close(conn.fd);
            close(listener.fd);
            return 1;
        }

        MsgHeader header = {0};
        Error err = MsgHeader_deserialize(&header, header_buf);
        if (err != NULL) {
            fprintf(stderr, "error: MsgHeader_deserialize: %s\n", err);
            close(conn.fd);
            close(listener.fd);
            return 1;
        }
        printf("header.msg = %u\n", header.msg);
        printf("header.msg_len = %u\n", header.msg_len);

        if (header.msg != MSG_TYPE_HANDSHAKE)  {
            fprintf(stderr, "error: received unexpected msg: %d\n", header.msg);
            close(conn.fd);
            close(listener.fd);
            return 1;
        }

        if (header.msg_len > UNC_MSG_LEN_MAX)  {
            fprintf(stderr, "error: msg too big\n");
            close(conn.fd);
            close(listener.fd);
            return 1;
        }

        Buffer msg_buf = { .len = header.msg_len, .ptr = malloc(header.msg_len) };
        err = tcp_recv_all(conn.fd, msg_buf.ptr, msg_buf.len);
        if (err != NULL) {
            fprintf(stderr, "error: tcp_recv_all(msg): %s\n", err);
            close(conn.fd);
            close(listener.fd);
            return 1;
        }

        MsgHandshake msg = {0};
        err = MsgHandshake_deserialize(&msg, msg_buf);
        if (err != NULL) {
            fprintf(stderr, "error: MsgHandshake_deserialize: %s\n", err);
            close(conn.fd);
            close(listener.fd);
            return 1;
        }

        printf("msg.version = %" PRIu32 "\n", msg.version);
        printf("msg.num_files = %" PRIu64 "\n", msg.num_files);

        if (msg.version != UNC_PROTOCOL_VERSION) {
            fprintf(stderr, "error: unexpected protocol version: want %" PRIu32 "\n", UNC_PROTOCOL_VERSION);
            close(conn.fd);
            close(listener.fd);
            return 1;
        }
    }

    // file
    {
        err = tcp_recv_all(conn.fd, header_buf.ptr, header_buf.len);
        if (err != NULL) {
            fprintf(stderr, "error: tcp_recv_all(header): %s\n", err);
            close(conn.fd);
            close(listener.fd);
            return 1;
        }

        MsgHeader header = {0};
        Error err = MsgHeader_deserialize(&header, header_buf);
        if (err != NULL) {
            fprintf(stderr, "error: MsgHeader_deserialize: %s\n", err);
            close(conn.fd);
            close(listener.fd);
            return 1;
        }

        printf("header.msg = %u\n", header.msg);
        printf("header.msg_len = %u\n", header.msg_len);

        if (header.msg != MSG_TYPE_FILE)  {
            fprintf(stderr, "error: received unexpected msg: %d\n", header.msg);
            close(conn.fd);
            close(listener.fd);
            return 1;
        }

        if (header.msg_len > UNC_MSG_LEN_MAX)  {
            fprintf(stderr, "error: msg too big\n");
            close(conn.fd);
            close(listener.fd);
            return 1;
        }

        Buffer msg_buf = { .len = header.msg_len, .ptr = malloc(header.msg_len) };
        err = tcp_recv_all(conn.fd, msg_buf.ptr, msg_buf.len);
        if (err != NULL) {
            fprintf(stderr, "error: tcp_recv_all(msg): %s\n", err);
            close(conn.fd);
            close(listener.fd);
            return 1;
        }

        MsgFile msg_file = {0};
        err = MsgFile_deserialize(&msg_file, msg_buf);
        if (err != NULL) {
            fprintf(stderr, "error: MsgFile_deserialize: %s\n", err);
            close(conn.fd);
            close(listener.fd);
            return 1;
        }

        printf("msg_file.size = %" PRIu64 "\n", msg_file.size);
        printf("msg_file.chunk_len = %" PRIu32 "\n", msg_file.chunk_len);
        printf("msg_file.name = %s\n", msg_file.name);
        printf("msg_file.hashes_len = %" PRIu32 "\n", msg_file.hashes_len);

        err = filename_validate(msg_file.name, msg_file.name_len);
        if (err != NULL) {
            fprintf(stderr, "error: invalid filename: %s\n", err);
            close(conn.fd);
            close(listener.fd);
            return 1;
        }

        u8* chunk = malloc(msg_file.chunk_len);

        char path_full[UNC_PATH_MAX];
        int n = snprintf(path_full, sizeof(path_full), "%s/%s", files_dir, msg_file.name);
        if (n < 0 || (size_t)n >= sizeof(path_full)) {
            fprintf(stderr, "error: path_full too long\n");
            close(conn.fd);
            close(listener.fd);
            return 1;
        }

        char path_part[UNC_PATH_MAX];
        n = snprintf(path_part, sizeof(path_part), "%s/%s.part", files_dir, msg_file.name);
        if (n < 0 || (size_t)n >= sizeof(path_part)) {
            fprintf(stderr, "error: path_part too long\n");
            close(conn.fd);
            close(listener.fd);
            return 1;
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

        HashResult result = {
            .resume = 0,
            .index = 0,
        };

        // 1. check for part
        struct stat st = {0};
        if (stat(path_part, &st) == -1) {
            if (errno != ENOENT) {
                fprintf(stderr, "error: stat(part): %s\n", strerror(errno));
                close(conn.fd);
                close(listener.fd);
                return 1;
            }

            // errno == ENOENT -> part does not exist

            // 2. check for full
            if (stat(path_full, &st) == -1) {
                if (errno != ENOENT) {
                    fprintf(stderr, "error: stat(full): %s\n", strerror(errno));
                    close(conn.fd);
                    close(listener.fd);
                    return 1;
                }

                // errno == ENOENT -> full does not exist

                // 3. part and full do not exist
                result.resume = 1;
                result.index = 0;
            } else {
                // full exists
                err = hash_and_compare(path_full, chunk, msg_file, &result);
                if (err != NULL) {
                    fprintf(stderr, "error: hash_and_compare: %s\n", err);
                    close(conn.fd);
                    close(listener.fd);
                    return 1;
                }
                if (result.resume) {
                    // rename to part
                    if (rename(path_full, path_part) == -1) {
                        fprintf(stderr, "error: rename: %s\n", strerror(errno));
                        close(conn.fd);
                        close(listener.fd);
                        return 1;
                    }
                }
            }
        } else {
            // part exists
            err = hash_and_compare(path_part, chunk, msg_file, &result);
            if (err != NULL) {
                fprintf(stderr, "error: hash_and_compare: %s\n", err);
                close(conn.fd);
                close(listener.fd);
                return 1;
            }
            if (!result.resume) {
                // part exists and matches -> rename to full
                if (rename(path_part, path_full) == -1) {
                    fprintf(stderr, "error: rename: %s\n", strerror(errno));
                    close(conn.fd);
                    close(listener.fd);
                    return 1;
                }
            }
        }

        if (!result.resume) {
            // send DONE
            Error err = send_Msg(conn, MSG_TYPE_DONE);
            if (err != NULL) {
                fprintf(stderr, "error: send_MsgDone: %s\n", err);
                close(conn.fd);
                close(listener.fd);
                return 1;
            }
        } else {
            // send RESUME(index)
            Error err = send_MsgResume(conn, (MsgResume){.index = result.index});
            if (err != NULL) {
                fprintf(stderr, "error: send_MsgResume: %s\n", err);
                close(conn.fd);
                close(listener.fd);
                return 1;
            }

            // 4. recv chunks -> write to part -> rename(part, target) -> send DONE

            int fd_part = open(path_part, O_WRONLY | O_CREAT, S_IRUSR | S_IWUSR);
            if (fd_part == -1) {
                fprintf(stderr, "error: open: %s\n", strerror(errno));
                close(conn.fd);
                close(listener.fd);
                return 1;
            }
            if (lseek(fd_part, result.index * msg_file.chunk_len, SEEK_SET) == -1) {
                fprintf(stderr, "error: lseek: %s\n", strerror(errno));
                close(fd_part);
                close(conn.fd);
                close(listener.fd);
                return 1;
            }

            const u32 msg_chunk_len_max = MsgChunk_len(msg_file.chunk_len);
            u8* msg_chunk_buf_ptr = malloc(msg_chunk_len_max);

            err = NULL;
            for (u64 i = result.index; i < msg_file.hashes_len; i += 1) {
                err = tcp_recv_all(conn.fd, header_buf.ptr, header_buf.len);
                if (err != NULL) {
                    fprintf(stderr, "error: tcp_recv_all(header): %s\n", err);
                    break;
                }

                MsgHeader header = {0};
                Error err = MsgHeader_deserialize(&header, header_buf);
                if (err != NULL) {
                    fprintf(stderr, "error: MsgHeader_deserialize: %s\n", err);
                    break;
                }

                printf("header.msg = %u\n", header.msg);
                printf("header.msg_len = %u\n", header.msg_len);

                if (header.msg != MSG_TYPE_CHUNK)  {
                    fprintf(stderr, "error: received unexpected msg: %d\n", header.msg);
                    err = "unexpected msg";
                    break;
                }

                if (header.msg_len > msg_chunk_len_max) {
                    fprintf(stderr, "error: chunk frame too big: %" PRIu32 " > %" PRIu32 "\n", header.msg_len, msg_chunk_len_max);
                    err = "chunk frame too big";
                    break;
                }

                Buffer msg_chunk_buf = { .len = header.msg_len, .ptr = msg_chunk_buf_ptr };
                err = tcp_recv_all(conn.fd, msg_chunk_buf.ptr, msg_chunk_buf.len);
                if (err != NULL) {
                    fprintf(stderr, "error: tcp_recv_all(msg): %s\n", err);
                    break;
                }

                MsgChunk msg_chunk = {0};
                err = MsgChunk_deserialize(&msg_chunk, msg_chunk_buf);
                if (err != NULL) {
                    fprintf(stderr, "error: MsgChunk_deserialize: %s\n", err);
                    break;
                }

                XXH64_hash_t h = XXH3_64bits(msg_chunk.ptr, msg_chunk.len);
                if (h != msg_file.hashes[i]) {
                    fprintf(stderr, "error: chunk#%" PRIu64 " has diff hash: want %" PRIu64 " have %" PRIu64 "\n", i, msg_file.hashes[i], h);
                    err = "wrong hash";
                    break;
                }

                printf("received chunk #%" PRIu64 " size %" PRIu32 " hash %016" PRIx64 "\n", i, msg_chunk.len, h);

                err = chunk_write(fd_part, msg_chunk.ptr, msg_chunk.len);
                if (err != NULL) {
                    fprintf(stderr, "error: chunk_write: %s\n", err);
                    break;
                }
            }
            if (err != NULL) {
                close(fd_part);
                close(conn.fd);
                close(listener.fd);
                return 1;
            }

            err = file_sync(files_dir, fd_part, msg_file.size, path_part, path_full);
            if (err != NULL) {
                fprintf(stderr, "error: sync_file: %s\n", err);
                close(fd_part);
                close(conn.fd);
                close(listener.fd);
                return 1;
            }

            close(fd_part);

            printf("file was transfered\n");

            // send DONE
            err = send_Msg(conn, MSG_TYPE_DONE);
            if (err != NULL) {
                fprintf(stderr, "error: send_Msg(done): %s\n", err);
                close(conn.fd);
                close(listener.fd);
                return 1;
            }
        }
    }

    // cleanup
    close(conn.fd);
    close(listener.fd);

    return 0;
}

static
Error cmd_send_resume(MsgHeader header, TcpConnection conn, Hashes hashes, const char* filepath, Buffer header_buf, u32 chunk_len)
{
    Buffer msg_buf = { .len = header.msg_len, .ptr = malloc(header.msg_len) };
    Error err = tcp_recv_all(conn.fd, msg_buf.ptr, msg_buf.len);
    if (err != NULL) {
        fprintf(stderr, "error: tcp_recv_all(resume): %s\n", err);
        return err;
    }

    MsgResume msg = {0};
    err = MsgResume_deserialize(&msg, msg_buf);
    if (err != NULL) {
        fprintf(stderr, "error: MsgResume_deserialize: %s\n", err);
        return err;
    }

    printf("msg.index = %" PRIu64 "\n", msg.index);

    if (msg.index >= hashes.len) {
        fprintf(stderr, "error: received chunk index is out of bounds\n");
        return "chunk index out of bounds";
    }

    int fd = open(filepath, O_RDONLY, 0);
    if (fd == -1) {
        fprintf(stderr, "error: open: %s\n", strerror(errno));
        return err;
    }

    if (lseek(fd, msg.index * chunk_len, SEEK_SET) == -1) {
        fprintf(stderr, "error: lseek: %s\n", strerror(errno));
        close(fd);
        return err;
    }

    // here do some "hacks" to avoid alloc and copy of each chunk
    // basically write the chunk directly to the serialized buffer

    const u32 msg_len = MsgChunk_len(chunk_len);
    const u32 buf_len = MsgHeader_len + msg_len;
    u8* buf_ptr = malloc(buf_len);
    u8* chunk = buf_ptr + MsgHeader_len + sizeof(u32); // write chunk in place

    err = NULL;
    for (u64 i = msg.index; i < hashes.len; i += 1) {
        u32 actual_len = 0;
        err = chunk_read(fd, chunk, chunk_len, &actual_len);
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

        // update lenghts since last chunk can be smaller
        const MsgChunk msg = { .len = actual_len, .ptr = chunk };
        const u32 actual_buf_len = MsgHeader_len + MsgChunk_len(actual_len);

        err = send_MsgChunk(conn, msg, buf_ptr, actual_buf_len);
        if (err != NULL) {
            fprintf(stderr, "error: send_MsgChunk: %s\n", err);
            break;
        }
    }
    if (err != NULL) {
        close(fd);
        return err;
    }

    // wait for done
    {
        err = tcp_recv_all(conn.fd, header_buf.ptr, header_buf.len);
        if (err != NULL) {
            fprintf(stderr, "error: tcp_recv_all: %s\n", err);
            close(fd);
            return err;
        }

        MsgHeader header = {0};
        err = MsgHeader_deserialize(&header, header_buf);
        if (err != NULL) {
            fprintf(stderr, "error: MsgHeader_deserialize: %s\n", err);
            close(fd);
            return err;
        }

        printf("header.msg = %u\n", header.msg);
        printf("header.msg_len = %u\n", header.msg_len);

        if (header.msg != MSG_TYPE_DONE) {
            fprintf(stderr, "error: unexpected msg: %d\n", header.msg);
            close(fd);
            return err;
        }
    }

    close(fd);

    return NULL;
}

static
int cmd_send(char** args, int args_len)
{
    // TODO: take from args
    const char* receiver_address = "127.0.0.1";
    const int receiver_port = 10224;
    const u32 num_files = 1;

    // sensible defaults
    const u32 chunk_len = 512 * 1024;

    if (args_len < 2) {
        fprintf(stderr, "usage: unc send FILEPATH\n");
        return 1;
    }
    const char* filepath = args[1];

    Hashes hashes = hashes_init(10);
    {
        u8* chunk = malloc(chunk_len);
        Error err = hash_file(filepath, chunk, chunk_len, &hashes);
        if (err != NULL) {
            fprintf(stderr, "error: hash_file: %s\n", err);
            return 1;
        }
    }

    TcpConnection conn = {.fd = -1};

    // connect to receiver
    {
        Error err = tcp_dial(&conn, receiver_address, receiver_port, UNC_TCP_CONNECT_TIMEOUT_MS);
        if (err != NULL) {
            fprintf(stderr, "error: tcp_dial: %s\n", err);
            return 1;
        }

        err = tcp_set_nonblocking(conn.fd);
        if (err != NULL) {
            close(conn.fd);
            fprintf(stderr, "error: tcp_set_nonblocking: %s\n", err);
            return 1;
        }
    }

    // send hanshake
    {
        const MsgHandshake msg = { .version = UNC_PROTOCOL_VERSION, .num_files = num_files };
        Error err = send_MsgHandshake(conn, msg);
        if (err != NULL) {
            close(conn.fd);
            fprintf(stderr, "error: send_MsgHandshake: %s\n", err);
            return 1;
        }
    }

    // send file request
    {
        struct stat st = {0};
        if (stat(filepath, &st) == -1) {
            close(conn.fd);
            fprintf(stderr, "error: stat: %s\n", strerror(errno));
            return 1;
        }

        char* name = strdup(filepath_base(filepath));
        const u32 name_len = strlen(name) + 1;

        Error err = filename_validate(name, name_len);
        if (err != NULL) {
            close(conn.fd);
            fprintf(stderr, "error: filename_validate: %s\n", err);
            return 1;
        }

        const MsgFile msg = {
            .size = st.st_size,
            .chunk_len = chunk_len,
            .name_len = name_len,
            .name = name,
            .hashes_len = hashes.len,
            .hashes = hashes.ptr,
        };

        err = send_MsgFile(conn, msg);
        if (err != NULL) {
            close(conn.fd);
            fprintf(stderr, "error: send_MsgFile: %s\n", err);
            return 1;
        }
    }

    const u32 header_buf_len = MsgHeader_len;
    Buffer header_buf = { .len = header_buf_len, .ptr = malloc(header_buf_len) };

    // response
    {
        Error err = tcp_recv_all(conn.fd, header_buf.ptr, header_buf.len);
        if (err != NULL) {
            fprintf(stderr, "error: tcp_recv_all: %s\n", err);
            close(conn.fd);
            return 1;
        }

        MsgHeader header = {0};
        err = MsgHeader_deserialize(&header, header_buf);
        if (err != NULL) {
            fprintf(stderr, "error: MsgHeader_deserialize: %s\n", err);
            close(conn.fd);
            return 1;
        }

        printf("header.msg = %u\n", header.msg);
        printf("header.msg_len = %u\n", header.msg_len);

        if (header.msg_len > UNC_MSG_LEN_MAX)  {
            fprintf(stderr, "error: msg too big\n");
            close(conn.fd);
            return 1;
        }

        err = NULL;
        switch (header.msg) {

        case MSG_TYPE_DONE: {
            err = NULL;
            printf("done\n");
        } break;

        case MSG_TYPE_RESUME: {
            err = cmd_send_resume(header, conn, hashes, filepath, header_buf, chunk_len);
            if (err != NULL) {
                close(conn.fd);
                return 1;
            }

        } break;

        default: {
            err = "unexpected msg";
            fprintf(stderr, "error: unexpected msg: %" PRIu8 "\n", header.msg);
        } break;

        }
        if (err != NULL) {
            close(conn.fd);
            return 1;
        }
    }

    close(conn.fd);

    return 0;
}

int main(int argc, char** argv)
{
    const int args_len = argc - 1;
    char** args = argv + 1;

    if (args_len < 1) {
        fprintf(stderr, "error: need subcommand\n");
        return 1;
    }

    const char* cmd = args[0];
    if (strcmp(cmd, "recv") == 0) return cmd_recv(args, args_len);
    else if (strcmp(cmd, "send") == 0) return cmd_send(args, args_len);
    else {
        fprintf(stderr, "error: unknown subcommand '%s'\n", cmd);
        return 1;
    }

    return 0;
}
