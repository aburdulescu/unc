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
#include <signal.h>
#include <poll.h>
#include <fcntl.h>

#define XXH_INLINE_ALL
#include "xxhash.h"

static
void unc_assert_fail(const char *expr, const char *file, int line, const char *func)
{
	fprintf(stderr, "assertion failed: '%s' %s() %s:%d\n", expr, func, file, line);
	abort();
}

#define unc_assert(x) ((void)((x) || (unc_assert_fail(#x, __FILE__, __LINE__, __func__), 0)))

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
volatile sig_atomic_t g_shutdown = 0;

static
void handle_signal(int signo)
{
    (void)signo;
    g_shutdown = 1;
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

        char ipstr[INET_ADDRSTRLEN] = {0};
        inet_ntop(rp->ai_family, &((struct sockaddr_in*)rp->ai_addr)->sin_addr, ipstr, sizeof(ipstr));

        int opt = 1;
        if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0) {
            fprintf(stderr, "warning: tcp_listen (%s:%d): %s\n", ipstr, port, strerror(errno));
            close(fd);
            continue;
        }

        if (bind(fd, rp->ai_addr, rp->ai_addrlen) < 0) {
            fprintf(stderr, "warning: tcp_listen (%s:%d): %s\n", ipstr, port, strerror(errno));
            close(fd);
            continue;
        }

        if (listen(fd, SOMAXCONN) < 0) {
            fprintf(stderr, "warning: tcp_listen (%s:%d): %s\n", ipstr, port, strerror(errno));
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
    struct sockaddr_storage addr;
    socklen_t addrlen = sizeof(addr);

    int fd = accept(self.fd, (struct sockaddr*)&addr, &addrlen);
    if (fd == -1) return errno;

    conn->fd = fd;

    return 0;
}

static
Error tcp_dial(TcpConnection* self, const char* address, int port)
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
        // TODO: make this cancellable
        if (connect(fd, rp->ai_addr, rp->ai_addrlen) == 0) {
            freeaddrinfo(res);
            self->fd = fd;
            return NULL;  // success
        }

        char ipstr[INET6_ADDRSTRLEN] = {0};
        inet_ntop(rp->ai_family, &((struct sockaddr_in*)rp->ai_addr)->sin_addr, ipstr, sizeof(ipstr));
        fprintf(stderr, "warning: tcp_dial (%s:%d): %s\n", ipstr, port, strerror(errno));
        close(fd);
    }

    freeaddrinfo(res);

    // all attempts failed
    return "failed to create socket";
}

static
Error tcp_wait(int fd, short events)
{
    struct pollfd pfd = {
        .fd = fd,
        .events = events,
    };

    while (!g_shutdown) {
        pfd.revents = 0;
        int rc = poll(&pfd, 1, -1);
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

    while (remaining > 0 && !g_shutdown) {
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

    return g_shutdown ? "operation cancelled" : NULL;
}

static
Error tcp_send_all(int fd, const void* buffer, size_t size)
{
    const uint8_t* p = buffer;
    size_t remaining = size;

    while (remaining > 0 && !g_shutdown) {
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

    return g_shutdown ? "operation cancelled" : NULL;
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

enum Msg {
    MSG_UNKNOWN = 0,
    MSG_PUSH,
    MSG_PULL,
    MSG_RESUME,
    MSG_DONE,
};

typedef struct MsgHeader {
    u8 msg;
    u32 msg_len;
} MsgHeader;

static const u32 MsgHeader_len = sizeof(u8) + sizeof(u32);

static
void MsgHeader_serialize(MsgHeader self, u8* b, u32 n)
{
    unc_assert(n >= MsgHeader_len);

    b[0] = self.msg;
    b += 1;
    n -= 1;

    le_u32_put(b, self.msg_len);
    b += sizeof(u32);
    n -= sizeof(u32);
}

static
MsgHeader MsgHeader_deserialize(const u8* b, u32 n)
{
    unc_assert(n >= MsgHeader_len);

    MsgHeader self = {0};

    self.msg = b[0];
    b += 1;
    n -= 1;

    self.msg_len = le_u32_get(b);
    b += sizeof(u32);
    n -= sizeof(u32);

    return self;
}

typedef struct MsgPush {
    u64 file_size;
    u32 filename_len; // must include \0
    char* filename;
    u32 hashes_len;
    u64* hashes;
} MsgPush;

static
u32 MsgPush_len(u32 filename_len, u32 hashes_len)
{
    return sizeof(u64) + sizeof(u32) + sizeof(char) * filename_len + sizeof(u32) + sizeof(u64) * hashes_len;
}

static
void MsgPush_serialize(MsgPush self, u8* b, u32 n)
{
    const u32 msg_len = MsgPush_len(self.filename_len, self.hashes_len);
    unc_assert(n >= msg_len);

    le_u64_put(b, self.file_size);
    b += sizeof(u64);
    n -= sizeof(u64);

    le_u32_put(b, self.filename_len);
    b += sizeof(u32);
    n -= sizeof(u32);

    memcpy(b, self.filename, self.filename_len);
    b += self.filename_len;
    n -= self.filename_len;

    le_u32_put(b, self.hashes_len);
    b += sizeof(u32);

    for (u64 i = 0; i < self.hashes_len; i += 1) {
        le_u64_put(b, self.hashes[i]);
        b += sizeof(u64);
    }
}

static
MsgPush MsgPush_deserialize(const u8* b, u32 n)
{
    unc_assert(n >= sizeof(u64) + 2 * sizeof(u32));

    MsgPush self = {0};

    self.file_size = le_u64_get(b);
    b += sizeof(u64);
    n -= sizeof(u64);

    self.filename_len = le_u32_get(b);
    b += sizeof(u32);
    n -= sizeof(u32);

    unc_assert(n >= self.filename_len);

    self.filename = malloc(self.filename_len);
    memcpy(self.filename, b, self.filename_len);
    b += self.filename_len;
    n -= self.filename_len;

    self.hashes_len = le_u32_get(b);
    b += sizeof(u32);
    n -= sizeof(u32);

    self.hashes = malloc(sizeof(u64) * self.hashes_len);

    for (u64 i = 0; i < self.hashes_len; i += 1) {
        self.hashes[i] = le_u64_get(b);
        b += sizeof(u64);
        n -= sizeof(u64);
    }

    return self;
}

typedef struct MsgResume {
    u64 chunk_index;
} MsgResume;

static const u32 MsgResume_len = sizeof(u64);

static
void MsgResume_serialize(MsgResume self, u8* b, u32 n)
{
    unc_assert(n >= MsgResume_len);

    le_u64_put(b, self.chunk_index);
    b += sizeof(u64);
    n -= sizeof(u64);
}

static
MsgResume MsgResume_deserialize(const u8* b, u32 n)
{
    unc_assert(n >= MsgResume_len);

    MsgResume self = {0};

    self.chunk_index = le_u32_get(b);
    b += sizeof(u64);
    n -= sizeof(u64);

    return self;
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
Error hash_file(const char* filepath, Hashes* hashes)
{
    int fd = open(filepath, O_RDONLY, 0);
    if (fd == -1) return strerror(errno);

    u8 buf[512 * 1024];
    const size_t buf_len = sizeof(buf);
    for (;;) {
        size_t n = 0;

        while (n < buf_len) {
            ssize_t nr = read(fd, buf + n, buf_len - n);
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

        XXH64_hash_t h = XXH3_64bits(buf, n);
        printf("%" PRIu32 " %zu %016" PRIx64 "\n", hashes->len, n, h);
        hashes_append(hashes, h);
    }

    close(fd);

    return NULL;
}

static
const char* filepath_base(const char* path)
{
    const char* slash = strrchr(path, '/');
    return slash != NULL ? slash + 1 : path;
}

static
int cmd_serve(char** args, int args_len)
{
    if (args_len < 2) {
        fprintf(stderr, "usage: unc serve DIRPATH\n");
        return 1;
    }
    const char* files_dir = args[1];

    const char* address = "0.0.0.0";
    const int port = 10224;

    TcpListener listener = {.fd = -1};
    Error err = tcp_listen(&listener, address, port);
    if (err != NULL) {
        fprintf(stderr, "error: tcp_listen: %s\n", err);
        return 1;
    }

    printf("tcp listener on %s:%d\n", address, port);

    while (!g_shutdown) {
        TcpConnection conn = {.fd = -1};
        int rc = tcp_accept(listener, &conn);
        if (rc != 0) {
            if (g_shutdown) break;
            if (rc == EINTR) continue;
            fprintf(stderr, "error: tcp_accept: %s\n", strerror(rc));
            continue;
        }

        err = tcp_set_nonblocking(conn.fd);
        if (err != NULL) {
            fprintf(stderr, "error: nonblocking: %s\n", err);
            close(conn.fd);
            continue;
        }

        const u32 header_buf_len = MsgHeader_len;
        u8* header_buf = malloc(header_buf_len);
        err = tcp_recv_all(conn.fd, header_buf, header_buf_len);
        if (err != NULL) {
            fprintf(stderr, "error: recv: %s\n", err);
        } else {
            MsgHeader header = MsgHeader_deserialize(header_buf, header_buf_len);
            printf("header.msg = %u\n", header.msg);
            printf("header.msg_len = %u\n", header.msg_len);

            const u32 msg_buf_len = header.msg_len;
            u8* msg_buf = malloc(msg_buf_len);
            err = tcp_recv_all(conn.fd, msg_buf, msg_buf_len);
            if (err != NULL) {
                fprintf(stderr, "error: recv: %s\n", err);
            } else {
                switch (header.msg) {
                case MSG_PUSH:
                {
                    MsgPush msg = MsgPush_deserialize(msg_buf, msg_buf_len);

                    printf("msg.file_size = %" PRIu64 "\n", msg.file_size);
                    printf("msg.filename = %s\n", msg.filename);
                    printf("msg.hashes_len = %" PRIu32 "\n", msg.hashes_len);

                    char path_full[PATH_MAX];
                    snprintf(path_full, PATH_MAX, "%s/%s", files_dir, msg.filename);

                    char path_part[PATH_MAX];
                    snprintf(path_part, PATH_MAX, "%s/%s.unc", files_dir, msg.filename);

                    // short: use part if exists -> otherwise, use full if exists -> otherwise, transfer from scratch
                    //
                    // long:
                    // client sends: PUSH{file_name, file_size, file_hashes[N]}
                    // server:
                    // 1. check for part -> hash it -> if complete send DONE -> else, send back index of 1st diff chunk(K) -> RESUME{K}
                    // 2. check for full -> hash it -> if complete send DONE -> else, rename to part, send back index of 1st diff chunk(K) -> RESUME{K}
                    // 3. part and full not exist -> RESUME{0}
                    // 4. if RESUME was sent -> recv chunks -> write to part -> rename(part, target) -> send DONE
                    //
                    // NOTES:
                    // - append only, always write from first different chunk

                    struct stat st = {0};
                    if (stat(path_part, &st) == 0) {
                        // 1. part exists

                        Hashes hashes = hashes_init(10);
                        Error err = hash_file(path_part, &hashes);
                        if (err != NULL) {
                            fprintf(stderr, "error: hash_file: %s\n", err);
                        } else {
                            printf("hashes.len = %u\n", hashes.len);

                            int same = 1;
                            u64 chunk_index = 0;
                            {
                                const u32 min_len = (hashes.len < msg.hashes_len) ? hashes.len : msg.hashes_len;
                                for (u64 i = 0; i < min_len; i += 1) {
                                    if (hashes.ptr[i] != msg.hashes[i]) {
                                        chunk_index = i;
                                        same = 0;
                                        break;
                                    }
                                }
                            }

                            if (same) {
                                // send DONE

                                const u32 buf_len = MsgHeader_len;
                                u8* buf = malloc(buf_len);
                                const MsgHeader header = { .msg = MSG_DONE, .msg_len = 0 };
                                MsgHeader_serialize(header, buf, MsgHeader_len);

                                Error err = tcp_send_all(conn.fd, buf, buf_len);
                                if (err != NULL) fprintf(stderr, "error: tcp_send_all: %s\n", err);

                            } else {
                                // send RESUME(chunk_index)

                                const u32 msg_len = MsgResume_len;
                                const u32 buf_len = MsgHeader_len + msg_len;
                                u8* buf = malloc(buf_len);

                                const MsgHeader header = { .msg = MSG_RESUME, .msg_len = msg_len };
                                const MsgResume msg = { .chunk_index = chunk_index };

                                MsgHeader_serialize(header, buf, MsgHeader_len);
                                MsgResume_serialize(msg, buf + MsgHeader_len, msg_len);

                                Error err = tcp_send_all(conn.fd, buf, buf_len);
                                if (err != NULL) fprintf(stderr, "error: tcp_send_all: %s\n", err);

                            }

                        }

                    } else {

                        if (errno == ENOENT) {
                            // part does not exist

                            if (stat(path_full, &st) == 0) {
                                // 2. full exists

                                Hashes hashes = hashes_init(10);
                                Error err = hash_file(path_full, &hashes);
                                if (err != NULL) {
                                    fprintf(stderr, "error: hash_file: %s\n", err);
                                } else {
                                    printf("hashes.len = %u\n", hashes.len);

                                    int same = 1;
                                    u64 chunk_index = 0;
                                    {
                                        const u32 min_len = (hashes.len < msg.hashes_len) ? hashes.len : msg.hashes_len;
                                        for (u64 i = 0; i < min_len; i += 1) {
                                            if (hashes.ptr[i] != msg.hashes[i]) {
                                                chunk_index = i;
                                                same = 0;
                                                break;
                                            }
                                        }
                                    }

                                    if (same) {
                                        // send DONE

                                        const u32 buf_len = MsgHeader_len;
                                        u8* buf = malloc(buf_len);
                                        const MsgHeader header = { .msg = MSG_DONE, .msg_len = 0 };
                                        MsgHeader_serialize(header, buf, MsgHeader_len);

                                        Error err = tcp_send_all(conn.fd, buf, buf_len);
                                        if (err != NULL) fprintf(stderr, "error: tcp_send_all: %s\n", err);

                                    } else {

                                        if (rename(path_full, path_part) == -1) {
                                            fprintf(stderr, "error: rename: %s\n", strerror(errno));
                                        } else {
                                            // send RESUME(chunk_index)

                                            const u32 msg_len = MsgResume_len;
                                            const u32 buf_len = MsgHeader_len + msg_len;
                                            u8* buf = malloc(buf_len);

                                            const MsgHeader header = { .msg = MSG_RESUME, .msg_len = msg_len };
                                            const MsgResume msg = { .chunk_index = chunk_index };

                                            MsgHeader_serialize(header, buf, MsgHeader_len);
                                            MsgResume_serialize(msg, buf + MsgHeader_len, msg_len);

                                            Error err = tcp_send_all(conn.fd, buf, buf_len);
                                            if (err != NULL) fprintf(stderr, "error: tcp_send_all: %s\n", err);
                                        }

                                    }
                                }

                            } else {

                                if (errno == ENOENT) {
                                    // 3. part and full do not exist

                                    // send RESUME(0)

                                    const u32 msg_len = MsgResume_len;
                                    const u32 buf_len = MsgHeader_len + msg_len;
                                    u8* buf = malloc(buf_len);

                                    const MsgHeader header = { .msg = MSG_RESUME, .msg_len = msg_len };
                                    const MsgResume msg = { .chunk_index = 0 };

                                    MsgHeader_serialize(header, buf, MsgHeader_len);
                                    MsgResume_serialize(msg, buf + MsgHeader_len, msg_len);

                                    Error err = tcp_send_all(conn.fd, buf, buf_len);
                                    if (err != NULL) fprintf(stderr, "error: tcp_send_all: %s\n", err);

                                } else {
                                    fprintf(stderr, "error: stat: %s\n", strerror(errno));
                                }

                            }

                        } else {
                            fprintf(stderr, "error: stat: %s\n", strerror(errno));
                        }

                    }

                    // TODO:
                    // 4. if RESUME was sent -> recv chunks -> write to part -> rename(part, target) -> send DONE

                } break;
                default:
                {
                    fprintf(stderr, "error: unexpected msg: %u\n", header.msg);
                } break;
                }
            }
        }

        close(conn.fd);
    }

    printf("tcp listener stopped\n");

    close(listener.fd);

    return 0;
}

static
int cmd_push(char** args, int args_len)
{
    if (args_len < 2) {
        fprintf(stderr, "usage: unc push FILEPATH\n");
        return 1;
    }
    const char* filepath = args[1];

    Hashes hashes = hashes_init(10);
    {
        Error err = hash_file(filepath, &hashes);
        if (err != NULL) {
            fprintf(stderr, "error: hash_file: %s\n", err);
            return 1;
        }
    }

    TcpConnection conn = {.fd = -1};

    // connect to server
    {
        const int port = 10224;

        Error err = tcp_dial(&conn, "127.0.0.1", port);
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

    // hanshake => exchange hashes

    // request
    {
        struct stat st = {0};
        if (stat(filepath, &st) == -1) {
            close(conn.fd);
            fprintf(stderr, "error: stat: %s\n", strerror(errno));
            return 1;
        }

        char* filename = strdup(filepath_base(filepath));
        const u32 filename_len = strlen(filename) + 1;

        const u32 msg_len = MsgPush_len(filename_len, hashes.len);
        const u32 buf_len = MsgHeader_len + msg_len;
        u8* buf = malloc(buf_len);

        const MsgHeader header = { .msg = MSG_PUSH, .msg_len = msg_len };
        const MsgPush msg = {
            .file_size = st.st_size,
            .filename_len = filename_len,
            .filename = filename,
            .hashes_len = hashes.len,
            .hashes = hashes.ptr,
        };

        MsgHeader_serialize(header, buf, MsgHeader_len);
        MsgPush_serialize(msg, buf + MsgHeader_len, msg_len);

        Error err = tcp_send_all(conn.fd, buf, buf_len);
        if (err != NULL) {
            close(conn.fd);
            fprintf(stderr, "error: tcp_send_all: %s\n", err);
            return 1;
        }
    }

    // response
    {
        const u32 header_buf_len = MsgHeader_len;
        u8* header_buf = malloc(header_buf_len);
        Error err = tcp_recv_all(conn.fd, header_buf, header_buf_len);
        if (err != NULL) {
            fprintf(stderr, "error: recv: %s\n", err);
        } else {
            MsgHeader header = MsgHeader_deserialize(header_buf, header_buf_len);
            printf("header.msg = %u\n", header.msg);
            printf("header.msg_len = %u\n", header.msg_len);

            switch (header.msg) {
            case MSG_DONE: {

                printf("done\n");

            } break;
            case MSG_RESUME: {

                const u32 msg_buf_len = header.msg_len;
                u8* msg_buf = malloc(msg_buf_len);
                err = tcp_recv_all(conn.fd, msg_buf, msg_buf_len);
                if (err != NULL) {
                    fprintf(stderr, "error: recv: %s\n", err);
                } else {
                    MsgResume msg = MsgResume_deserialize(msg_buf, msg_buf_len);

                    printf("msg.chunk_index = %" PRIu64 "\n", msg.chunk_index);
                }

            } break;
            default: {
                fprintf(stderr, "error: unexpected msg: %" PRIu8 "\n", header.msg);
            } break;
            }
        }
    }

    close(conn.fd);

    return 0;
}

static
int cmd_pull(char** args, int args_len)
{
    (void)args;
    (void)args_len;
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

    struct sigaction sa = {0};
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;

    if (sigaction(SIGINT, &sa, NULL) < 0 || sigaction(SIGTERM, &sa, NULL) < 0) {
        fprintf(stderr, "error: sigaction: %s\n", strerror(errno));
        return 1;
    }

    const char* cmd = args[0];
    if (strcmp(cmd, "serve") == 0) return cmd_serve(args, args_len);
    else if (strcmp(cmd, "push") == 0) return cmd_push(args, args_len);
    else if (strcmp(cmd, "pull") == 0) return cmd_pull(args, args_len);
    else {
        fprintf(stderr, "error: unknown subcommand '%s'\n", cmd);
        return 1;
    }

    return 0;
}

// TODOs:
// - add MSG_ERROR because client/server need to know when the other failed and why
