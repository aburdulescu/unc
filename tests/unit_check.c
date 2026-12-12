/* unit_check.c - in-process checks of unc's parsers and resume decision.
 *
 * Includes ../unc.c directly (with main renamed), so it calls the real static
 * functions: msg_file_deserialize & co, filename_validate, open_and_hash and
 * first_mismatch.
 * It depends on those internal names; update it when you rename them.
 *
 * Build and run (unc_test.py --unit does this for you):
 *   cc -Wall -Wextra -Wshadow -Werror -pedantic -D_POSIX_C_SOURCE=200809L -std=c99 \
 *      -g -fsanitize=undefined,address tests/unit_check.c -o tests/build/unit_check
 *   tests/build/unit_check [parser_inputs] [resume_cases]
 *
 * 1. Parser fuzz: random and structured-but-mutated payloads through every
 *    deserializer. Under ASan/UBSan any over-read or UB aborts the run; the
 *    asserts check what an accepted message promises.
 * 2. Name fuzz: every name filename_validate accepts must be a plain single
 *    path component with no NUL and no control characters. Names travel
 *    without a NUL; the receiver adds one after name_len bytes.
 * 3. Resume model: random (existing file, wanted file) pairs through
 *    open_and_hash (the receiver's HAVE, at most num_chunks + 1 hashes) and
 *    first_mismatch (the sender's decision). The resume index must be safe (the skipped prefix is
 *    really equal), minimal, and keeping existing[:idx] + sending wanted[idx:]
 *    must rebuild the wanted file exactly.
 */
#define main unc_main
#include "../unc.c"
#undef main

#include <assert.h>

static u64 rng_state = 0x9E3779B97F4A7C15ULL;

static u64 rnd(void)
{
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return rng_state;
}

static u32 rn(u32 n) { return n ? (u32)(rnd() % n) : 0; }

/* exact-size heap copy, so ASan catches any read past the end */
static u8* heap_copy(const u8* src, u32 n)
{
    u8* p = malloc(n ? n : 1);
    assert(p != NULL);
    if (n) memcpy(p, src, n);
    return p;
}

static void put_le(u8* dst, u32* off, u64 v, int bytes)
{
    for (int i = 0; i < bytes; i++) dst[(*off)++] = (u8)(v >> (8 * i));
}

static void check_name_is_safe(const char* name, u32 name_len)
{
    assert(name_len >= 1 && name[name_len] == '\0');          /* the receiver's own terminator */
    assert(strlen(name) == name_len);                         /* no NUL inside */
    for (u32 i = 0; i < name_len; i++)                        /* no control characters, last byte included */
        assert((u8)name[i] >= 0x20 && (u8)name[i] != 0x7f);
    assert(strchr(name, '/') == NULL && strchr(name, '\\') == NULL);
    assert(name[0] != '\0' && strcmp(name, ".") != 0 && strcmp(name, "..") != 0);
}

static void fuzz_parsers(long iters)
{
    long file_ok = 0, have_ok = 0;
    for (long it = 0; it < iters; it++) {
        u8 tmp[600];
        u32 n = 0;
        int mode = (int)rn(3);
        if (mode == 0) {                       /* pure noise */
            n = rn(300);
            for (u32 i = 0; i < n; i++) tmp[i] = (u8)rnd();
        } else if (mode == 1) {                /* plausible MsgFile, then mutated */
            u32 name_len = rn(4) ? 1 + rn(40) : rn(300);
            u32 chunk_len = (rn(4) == 0) ? (u32)rnd() : 1 + rn(1u << 20);
            put_le(tmp, &n, rnd(), 8);
            put_le(tmp, &n, chunk_len, 4);
            put_le(tmp, &n, (rn(4) == 0) ? (u32)rnd() : name_len, 4);
            for (u32 i = 0; i < name_len; i++) tmp[n++] = (rn(8) == 0) ? 0 : (u8)"ab/.\\x"[rn(6)];
            if (rn(6) == 0) for (u32 k = 1 + rn(8); k > 0; k--) tmp[n++] = (u8)rnd();   /* trailing junk */
            for (int k = (int)rn(4); k > 0; k--) if (n) tmp[rn(n)] = (u8)rnd();
            if (rn(4) == 0 && n) n = rn(n);
        } else {                               /* plausible MsgHave, then mutated */
            u32 hashes_len = rn(30);
            put_le(tmp, &n, (rn(4) == 0) ? (u32)rnd() : hashes_len, 4);
            for (u32 i = 0; i < hashes_len; i++) put_le(tmp, &n, rnd(), 8);
            for (int k = (int)rn(3); k > 0; k--) if (n) tmp[rn(n)] = (u8)rnd();
            if (rn(4) == 0 && n) n = rn(n);
        }
        u8* h = heap_copy(tmp, n);

        {
            MsgFile mf = {0};
            if (msg_file_deserialize(&mf, (Buffer){ .ptr = h, .len = n }) == NULL) {
                file_ok++;
                assert(mf.chunk_len >= 1 && mf.chunk_len <= UNC_CHUNK_LEN_MAX);
                assert(mf.name_len >= 1 && mf.name_len <= UNC_NAME_MAX);
                assert(16ull + mf.name_len == n);   /* size, chunk_len, name_len, name; no trailing bytes */
                volatile u8 sink = 0;
                for (u32 i = 0; i < mf.name_len; i++) sink ^= (u8)mf.name[i];
                if (filename_validate(mf.name, mf.name_len) == NULL) check_name_is_safe(mf.name, mf.name_len);
            }
            free(mf.name);
        }
        {
            MsgHave m = {0};
            if (msg_have_deserialize(&m, (Buffer){ .ptr = h, .len = n }) == NULL) {
                have_ok++;
                assert(4ull + 8ull * m.hashes_len == n);
                volatile u64 sink = 0;
                for (u32 i = 0; i < m.hashes_len; i++) sink ^= m.hashes[i];
            }
            free(m.hashes);
        }
        { MsgHandshake m = {0}; if (msg_handshake_deserialize(&m, (Buffer){ .ptr = h, .len = n }) == NULL) assert(n == 8); }
        { MsgStart m = {0};     if (msg_start_deserialize(&m, (Buffer){ .ptr = h, .len = n }) == NULL) assert(n >= 8); }
        { MsgHeader m = {0};    if (msg_header_deserialize(&m, (Buffer){ .ptr = h, .len = n }) == NULL) assert(n == 5); }
        {
            MsgChunk m = {0};
            if (msg_chunk_deserialize(&m, (Buffer){ .ptr = h, .len = n }) == NULL) {
                assert(m.data == h + 20 && m.data + m.len == h + n);   /* index u64, hash u64, len u32, data */
                volatile u8 sink = 0;
                for (u32 i = 0; i < m.len; i++) sink ^= m.data[i];
            }
        }
        free(h);
    }
    printf("parsers: %ld inputs, %ld accepted as MsgFile, %ld as MsgHave, no assertion or sanitizer failures\n", iters, file_ok, have_ok);
}

static void fuzz_names(long iters)
{
    static const char alpha[] = { 'a', 'b', '.', '/', '\\', 0, '\n', 'x' };
    long ok = 0;
    for (long it = 0; it < iters; it++) {
        u32 len = rn(12);
        char* nm = malloc(len + 1);                 /* like the receiver: len bytes + its own NUL */
        assert(nm != NULL);
        for (u32 i = 0; i < len; i++) nm[i] = alpha[rn(sizeof alpha)];
        nm[len] = '\0';
        if (filename_validate(nm, len) == NULL) { ok++; check_name_is_safe(nm, len); }
        free(nm);
    }
    printf("filename_validate: %ld random names, %ld accepted, all of them safe\n", iters, ok);
}

static int chunk_eq(const u8* a, u32 al, const u8* b, u32 bl, u32 cl, u32 i)
{
    u32 s = i * cl;
    u32 x = al > s ? (al - s < cl ? al - s : cl) : 0;
    u32 y = bl > s ? (bl - s < cl ? bl - s : cl) : 0;
    return x == y && memcmp(a + s, b + s, x) == 0;
}

static long model_resume(long iters)
{
    enum { CL = 16 };                          /* tiny chunks keep the cases dense */
    const char* tmpdir = getenv("TMPDIR");
    char path[512];
    snprintf(path, sizeof path, "%s/unc_model_XXXXXX", tmpdir && *tmpdir ? tmpdir : "/tmp");
    int tfd = mkstemp(path);
    if (tfd < 0) { perror("mkstemp"); exit(2); }
    close(tfd);

    u8 chunkbuf[CL];
    long violations = 0, n_done = 0, n_resume = 0;

    for (long it = 0; it < iters; it++) {
        u8 W[256], E[512];                     /* W: wanted (sender) file, E: existing file */
        u32 wl = 0, el = 0;
        u32 nw = rn(7);
        for (u32 c = 0; c < nw; c++) {
            u8 v = (u8)(1 + rn(3));
            u32 l = (c + 1 == nw && rn(2)) ? 1 + rn(CL - 1) : CL;
            memset(W + wl, v, l);
            wl += l;
        }
        u32 p = rn(nw + 1);                    /* E starts with a correct prefix of p chunks */
        u32 pl = p * CL < wl ? p * CL : wl;
        memcpy(E, W, pl);
        el = pl;
        switch (rn(4)) {                       /* ...followed by nothing, junk, or a partial chunk */
        case 0: break;
        case 1: { u8 v = (u8)(4 + rn(2)); u32 l = 1 + rn(CL); memset(E + el, v, l); el += l; } break;
        case 2: { for (u32 k = 1 + rn(3); k > 0; k--) { memset(E + el, (int)(1 + rn(3)), CL); el += CL; } } break;
        case 3: if (p < nw) { u32 l = 1 + rn(CL - 1); u32 avail = wl - pl; if (l > avail) l = avail; memcpy(E + el, W + pl, l); el += l; } break;
        }

        int fd = open(path, O_WRONLY | O_TRUNC);
        assert(fd >= 0);
        if (el) assert((u32)write(fd, E, el) == el);
        close(fd);

        u64 wh[16];
        u32 nW = (wl + CL - 1) / CL;
        for (u32 i = 0; i < nW; i++) wh[i] = XXH3_64bits(W + i * CL, (wl - i * CL < CL) ? wl - i * CL : CL);
        /* what the receiver does: hash at most num_chunks + 1 chunks of its file (HAVE) */
        Hashes have = hashes_init(4);
        Error e = open_and_hash(AT_FDCWD, path, chunkbuf, CL, (u64)nW + 1, &have);   /* absolute path: dir fd ignored */
        assert(e == NULL);
        /* what the sender does with HAVE */
        struct { int resume; u64 index; } r;
        r.resume = first_mismatch(have.ptr, have.len, wh, nW, &r.index);
        free(have.ptr);

        u32 nE = (el + CL - 1) / CL, m = nE < nW ? nE : nW;
        int ok = 1;
        if (!r.resume) {
            n_done++;
            ok = (el == wl && memcmp(E, W, wl) == 0);
        } else {
            n_resume++;
            u32 idx = (u32)r.index;
            if (idx > m) ok = 0;
            for (u32 i = 0; ok && i < idx; i++) if (!chunk_eq(E, el, W, wl, CL, i)) ok = 0;   /* safe */
            if (ok && idx < m && chunk_eq(E, el, W, wl, CL, idx)) ok = 0;                     /* minimal */
            if (ok && idx == m && nE == nW) ok = 0;                                           /* should be DONE */
            u8 R[1024] = {0};
            u32 keep = idx * CL < el ? idx * CL : el;
            memcpy(R, E, keep);
            if (wl > idx * CL) memcpy(R + idx * CL, W + idx * CL, wl - idx * CL);
            if (memcmp(R, W, wl) != 0) ok = 0;                                                /* rebuilds W */
        }
        if (!ok) {
            violations++;
            if (violations <= 5)
                fprintf(stderr, "VIOLATION case=%ld existing_chunks=%u wanted_chunks=%u resume=%d index=%llu\n",
                        it, nE, nW, r.resume, (unsigned long long)r.index);
        }
    }
    unlink(path);
    printf("resume model: %ld cases (%ld DONE, %ld RESUME), %ld violations\n", iters, n_done, n_resume, violations);
    return violations;
}

/* 4. first_mismatch on its own: random hash arrays, no files. Hashes are drawn
 *    from a tiny alphabet so matches and near-matches are common. */
static long model_first_mismatch(long iters)
{
    long violations = 0, n_same = 0, n_send = 0;
    for (long it = 0; it < iters; it++) {
        u64 have[12], want[12];
        u64 hn = rn(12), wn = rn(12);
        for (u64 i = 0; i < wn; i++) want[i] = rn(3);
        u64 keep = rn((u32)hn + 1);                 /* have starts with a copy of want... */
        for (u64 i = 0; i < hn; i++) have[i] = (i < keep && i < wn) ? want[i] : rn(3);   /* ...then anything */

        u64 idx = 0xdeadbeef;
        int send = first_mismatch(hn ? have : NULL, hn, wn ? want : NULL, wn, &idx);
        u64 m = hn < wn ? hn : wn;
        int ok = 1;
        if (!send) {
            n_same++;
            if (hn != wn) ok = 0;                                         /* "identical" needs equal counts */
            for (u64 i = 0; ok && i < m; i++) if (have[i] != want[i]) ok = 0;
        } else {
            n_send++;
            if (idx > m) ok = 0;
            for (u64 i = 0; ok && i < idx; i++) if (have[i] != want[i]) ok = 0;   /* safe: prefix matches */
            if (ok && idx < m && have[idx] == want[idx]) ok = 0;                 /* minimal: first difference */
            if (ok && idx == m && hn == wn) ok = 0;                              /* equal arrays must not resend */
        }
        if (!ok) {
            violations++;
            if (violations <= 5)
                fprintf(stderr, "VIOLATION first_mismatch case=%ld have_len=%llu want_len=%llu send=%d index=%llu\n",
                        it, (unsigned long long)hn, (unsigned long long)wn, send, (unsigned long long)idx);
        }
    }
    printf("first_mismatch: %ld cases (%ld identical, %ld send), %ld violations\n", iters, n_same, n_send, violations);
    return violations;
}

int main(int argc, char** argv)
{
    long n_parse = argc > 1 ? atol(argv[1]) : 1000000;
    long n_model = argc > 2 ? atol(argv[2]) : 30000;
    fuzz_parsers(n_parse);
    fuzz_names(n_parse);
    long bad = model_resume(n_model);
    bad += model_first_mismatch(n_parse);
    return bad == 0 ? 0 : 1;
}
