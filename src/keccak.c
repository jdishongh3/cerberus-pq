#include "cerberus/cerberus.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#if defined(__linux__)
#include <sys/random.h>
#endif

void cerb_secure_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) *p++ = 0;
}

uint8_t cerb_ct_equal(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) diff |= (uint8_t)(a[i] ^ b[i]);
    uint32_t d = diff;
    return (uint8_t)((d - 1u) >> 31);
}

void cerb_ct_cmov(uint8_t *dst, const uint8_t *src, size_t len, uint8_t cond) {
    uint8_t mask = (uint8_t)(-(int8_t)(cond & 1u));
    for (size_t i = 0; i < len; ++i) {
        dst[i] ^= (uint8_t)(mask & (dst[i] ^ src[i]));
    }
}

int cerb_os_random(uint8_t *out, size_t len) {
    size_t off = 0;
#if defined(__linux__)
    while (off < len) {
        ssize_t n = getrandom(out + off, len - off, 0);
        if (n > 0) off += (size_t)n;
        else if (errno == EINTR) continue;
        else break;
    }
#endif
    if (off < len) {
        FILE *f = fopen("/dev/urandom", "rb");
        if (!f) return -1;
        size_t got = fread(out + off, 1, len - off, f);
        fclose(f);
        if (got != len - off) return -1;
    }
    return 0;
}

void cerb_to_hex(const uint8_t *in, size_t len, char *out) {
    static const char kHex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        out[2 * i]     = kHex[in[i] >> 4];
        out[2 * i + 1] = kHex[in[i] & 0x0Fu];
    }
    out[2 * len] = '\0';
}

size_t cerb_encode_pem(const char *label, const uint8_t *der, size_t der_len,
                       char *out, size_t out_cap) {
    static const char kTab[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t pos = 0;
    int n = snprintf(out, out_cap, "-----BEGIN %s-----\n", label);
    if (n < 0 || (size_t)n >= out_cap) return 0;
    pos = (size_t)n;
    size_t col = 0;
    for (size_t i = 0; i < der_len; i += 3) {
        uint32_t v = ((uint32_t)der[i] << 16);
        if (i + 1 < der_len) v |= ((uint32_t)der[i + 1] << 8);
        if (i + 2 < der_len) v |= (uint32_t)der[i + 2];
        char chs[4] = {
            kTab[(v >> 18) & 63u],
            kTab[(v >> 12) & 63u],
            (i + 1 < der_len) ? kTab[(v >> 6) & 63u] : '=',
            (i + 2 < der_len) ? kTab[v & 63u] : '='
        };
        for (int k = 0; k < 4; ++k) {
            if (pos + 2 >= out_cap) return 0;
            out[pos++] = chs[k];
            if (++col == 64) { out[pos++] = '\n'; col = 0; }
        }
    }
    if (col != 0 && pos + 1 < out_cap) out[pos++] = '\n';
    n = snprintf(out + pos, out_cap - pos, "-----END %s-----\n", label);
    if (n < 0 || pos + (size_t)n >= out_cap) return 0;
    return pos + (size_t)n;
}

uint64_t cerb_rdtscp(void) {
#if defined(__x86_64__) || defined(_M_X64)
    uint32_t lo = 0, hi = 0;
    __asm__ __volatile__("rdtscp" : "=a"(lo), "=d"(hi) :: "rcx");
    return ((uint64_t)hi << 32) | lo;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

/* ---- FIPS 202 Keccak-f[1600] ---- */
static inline uint64_t rotl64(uint64_t x, unsigned n) {
    return (x << n) | (x >> (64u - n));
}

static inline uint64_t load_le64(const uint8_t *p) {
    return ((uint64_t)p[0])       | ((uint64_t)p[1] << 8)  |
           ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static inline void store_le64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (8 * i));
}

static void keccak_f1600(uint64_t st[25]) {
    static const uint64_t kRC[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
        0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
        0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
        0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
        0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
        0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
        0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
    };
    static const unsigned kRot[24] = {
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
        27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
    };
    static const unsigned kPi[24] = {
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
        15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
    };

    for (unsigned r = 0; r < 24; ++r) {
        uint64_t bc[5];
        for (unsigned i = 0; i < 5; ++i)
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (unsigned i = 0; i < 5; ++i) {
            uint64_t t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            for (unsigned j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        uint64_t t = st[1];
        for (unsigned i = 0; i < 24; ++i) {
            unsigned j = kPi[i];
            uint64_t tmp = st[j];
            st[j] = rotl64(t, kRot[i]);
            t = tmp;
        }
        for (unsigned j = 0; j < 25; j += 5) {
            for (unsigned i = 0; i < 5; ++i) bc[i] = st[j + i];
            for (unsigned i = 0; i < 5; ++i)
                st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        st[0] ^= kRC[r];
    }
}

static void xor_block(cerb_sponge_t *s) {
    size_t words = s->rate / 8;
    for (size_t i = 0; i < words; ++i) s->st[i] ^= load_le64(s->buf + i * 8);
}

static void extract_block(cerb_sponge_t *s) {
    size_t words = s->rate / 8;
    for (size_t i = 0; i < words; ++i) store_le64(s->buf + i * 8, s->st[i]);
}

void cerb_sponge_init(cerb_sponge_t *s, size_t rate, uint8_t ds) {
    memset(s, 0, sizeof(*s));
    s->rate = rate;
    s->ds = ds;
}

void cerb_sponge_absorb(cerb_sponge_t *s, const uint8_t *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        size_t take = s->rate - s->pos;
        if (take > len - off) take = len - off;
        memcpy(s->buf + s->pos, data + off, take);
        s->pos += take;
        off += take;
        if (s->pos == s->rate) {
            xor_block(s);
            keccak_f1600(s->st);
            s->pos = 0;
        }
    }
}

void cerb_sponge_squeeze(cerb_sponge_t *s, uint8_t *out, size_t len) {
    if (!s->squeezing) {
        memset(s->buf + s->pos, 0, s->rate - s->pos);
        s->buf[s->pos] ^= s->ds;
        s->buf[s->rate - 1] ^= 0x80u;
        xor_block(s);
        keccak_f1600(s->st);
        extract_block(s);
        s->pos = 0;
        s->squeezing = true;
    }
    size_t off = 0;
    while (off < len) {
        if (s->pos == s->rate) {
            keccak_f1600(s->st);
            extract_block(s);
            s->pos = 0;
        }
        size_t take = s->rate - s->pos;
        if (take > len - off) take = len - off;
        memcpy(out + off, s->buf + s->pos, take);
        s->pos += take;
        off += take;
    }
}

void cerb_sha3_256(const uint8_t *in, size_t len, uint8_t out[32]) {
    cerb_sponge_t s;
    cerb_sponge_init(&s, 136, 0x06u);
    if (len > 0) cerb_sponge_absorb(&s, in, len);
    cerb_sponge_squeeze(&s, out, 32);
    cerb_secure_zero(&s, sizeof(s));
}

void cerb_sha3_512(const uint8_t *in, size_t len, uint8_t out[64]) {
    cerb_sponge_t s;
    cerb_sponge_init(&s, 72, 0x06u);
    if (len > 0) cerb_sponge_absorb(&s, in, len);
    cerb_sponge_squeeze(&s, out, 64);
    cerb_secure_zero(&s, sizeof(s));
}

void cerb_shake128(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len) {
    cerb_sponge_t s;
    cerb_sponge_init(&s, 168, 0x1Fu);
    if (in_len > 0) cerb_sponge_absorb(&s, in, in_len);
    cerb_sponge_squeeze(&s, out, out_len);
    cerb_secure_zero(&s, sizeof(s));
}

void cerb_shake256(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len) {
    cerb_sponge_t s;
    cerb_sponge_init(&s, 136, 0x1Fu);
    if (in_len > 0) cerb_sponge_absorb(&s, in, in_len);
    cerb_sponge_squeeze(&s, out, out_len);
    cerb_secure_zero(&s, sizeof(s));
}
