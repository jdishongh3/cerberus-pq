#include "cerberus/cerberus.h"

#include <string.h>

static const uint8_t kKemSpkiPrefix[22] = {
    0x30, 0x82, 0x04, 0xb2, 0x30, 0x0b, 0x06, 0x09,
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04,
    0x02, 0x03, 0x82, 0x04, 0xa1, 0x00
};

static int g_gammas_ready = 0;
static int16_t k_gammas[128];

static uint32_t kem_pow(uint32_t b, uint32_t e) {
    uint32_t r = 1;
    while (e > 0) {
        if (e & 1u) r = (r * b) % KEM_Q;
        b = (b * b) % KEM_Q;
        e >>= 1;
    }
    return r;
}

static void init_gammas(void) {
    if (g_gammas_ready) return;
    for (uint32_t i = 0; i < 128; ++i) {
        uint32_t br = 0, x = i;
        for (int b = 0; b < 7; ++b) { br = (br << 1) | (x & 1u); x >>= 1; }
        k_gammas[i] = (int16_t)kem_pow(17u, 2u * br + 1u);
    }
    g_gammas_ready = 1;
}

static inline int16_t add_q(int16_t a, int16_t b) {
    int32_t s = (int32_t)a + (int32_t)b;
    return (int16_t)(s >= KEM_Q ? s - KEM_Q : s);
}

static inline int16_t sub_q(int16_t a, int16_t b) {
    int32_t d = (int32_t)a - (int32_t)b;
    return (int16_t)(d < 0 ? d + KEM_Q : d);
}

static inline int16_t mul_q(int16_t a, int16_t b) {
    return (int16_t)(((int32_t)a * (int32_t)b) % KEM_Q);
}

void cerb_kem_basemul(const int16_t f[KEM_N], const int16_t g[KEM_N], int16_t h[KEM_N]) {
    init_gammas();
    for (size_t i = 0; i < 128; ++i) {
        int16_t a0 = f[2 * i], a1 = f[2 * i + 1];
        int16_t b0 = g[2 * i], b1 = g[2 * i + 1];
        int16_t gm = k_gammas[i];
        h[2 * i]     = add_q(mul_q(a0, b0), mul_q(mul_q(a1, b1), gm));
        h[2 * i + 1] = add_q(mul_q(a0, b1), mul_q(a1, b0));
    }
}

static uint16_t compress_u(int16_t x, unsigned d) {
    uint64_t num = ((uint64_t)(uint16_t)x << d) + (KEM_Q / 2u);
    return (uint16_t)((num / KEM_Q) & ((1ULL << d) - 1ULL));
}

static int16_t decompress_u(uint16_t y, unsigned d) {
    uint64_t num = (uint64_t)y * KEM_Q + (1ULL << (d - 1u));
    return (int16_t)(num >> d);
}

static void byte_encode(const int16_t f[KEM_N], unsigned d, uint8_t *out) {
    memset(out, 0, 32u * d);
    uint64_t buf = 0;
    unsigned bits = 0;
    size_t idx = 0;
    uint32_t mask = (1u << d) - 1u;
    for (size_t i = 0; i < KEM_N; ++i) {
        buf |= ((uint64_t)((uint16_t)f[i] & mask)) << bits;
        bits += d;
        while (bits >= 8) {
            out[idx++] = (uint8_t)buf;
            buf >>= 8;
            bits -= 8;
        }
    }
}

static bool byte_decode(const uint8_t *in, unsigned d, int16_t out[KEM_N], bool check_q) {
    uint64_t buf = 0;
    unsigned bits = 0;
    size_t idx = 0;
    uint32_t mask = (1u << d) - 1u;
    for (size_t i = 0; i < KEM_N; ++i) {
        while (bits < d) {
            buf |= ((uint64_t)in[idx++]) << bits;
            bits += 8;
        }
        uint16_t v = (uint16_t)(buf & mask);
        buf >>= d;
        bits -= d;
        if (check_q && v >= KEM_Q) return false;
        out[i] = (int16_t)v;
    }
    return true;
}

void cerb_kem_encode12(const int16_t f[KEM_N], uint8_t out[384]) {
    byte_encode(f, 12, out);
}

bool cerb_kem_decode12(const uint8_t in[384], int16_t out[KEM_N], bool check_q) {
    return byte_decode(in, 12, out, check_q);
}

void cerb_kem_sample_ntt(const uint8_t rho[32], uint8_t i_idx, uint8_t j_idx, int16_t a[KEM_N]) {
    cerb_sponge_t xof;
    cerb_sponge_init(&xof, 168, 0x1Fu);
    cerb_sponge_absorb(&xof, rho, 32);
    uint8_t coords[2] = {i_idx, j_idx};
    cerb_sponge_absorb(&xof, coords, 2);
    size_t n = 0;
    uint8_t b[3];
    while (n < KEM_N) {
        cerb_sponge_squeeze(&xof, b, 3);
        uint16_t d1 = (uint16_t)b[0] | ((uint16_t)(b[1] & 0x0Fu) << 8);
        uint16_t d2 = (uint16_t)(b[1] >> 4) | ((uint16_t)b[2] << 4);
        if (d1 < KEM_Q) a[n++] = (int16_t)d1;
        if (d2 < KEM_Q && n < KEM_N) a[n++] = (int16_t)d2;
    }
}

static void sample_cbd2(const uint8_t sigma[32], uint8_t nonce, int16_t f[KEM_N]) {
    cerb_sponge_t xof;
    cerb_sponge_init(&xof, 136, 0x1Fu);
    cerb_sponge_absorb(&xof, sigma, 32);
    cerb_sponge_absorb(&xof, &nonce, 1);
    uint8_t buf[128];
    cerb_sponge_squeeze(&xof, buf, 128);
    for (size_t i = 0; i < KEM_N; ++i) {
        size_t bp = 4u * i;
        uint8_t nib = (uint8_t)((buf[bp >> 3] >> (bp & 7u)) & 0x0Fu);
        int16_t x = (int16_t)((nib & 1u) + ((nib >> 1) & 1u));
        int16_t y = (int16_t)(((nib >> 2) & 1u) + ((nib >> 3) & 1u));
        f[i] = sub_q(x, y);
    }
    cerb_secure_zero(buf, sizeof(buf));
}

bool cerb_kem_validate_ek(const uint8_t ek[KEM_EKBYTES]) {
    int16_t tmp[KEM_N];
    for (size_t i = 0; i < KEM_K; ++i) {
        if (!byte_decode(ek + i * 384, 12, tmp, true)) return false;
    }
    return true;
}

void cerb_kem_decode_ct(const uint8_t ct[KEM_CTBYTES], int16_t u[KEM_K][KEM_N], int16_t v[KEM_N]) {
    for (size_t i = 0; i < KEM_K; ++i) {
        byte_decode(ct + i * 320, 10, u[i], false);
        for (size_t j = 0; j < KEM_N; ++j) u[i][j] = decompress_u((uint16_t)u[i][j], 10);
    }
    byte_decode(ct + 960, 4, v, false);
    for (size_t j = 0; j < KEM_N; ++j) v[j] = decompress_u((uint16_t)v[j], 4);
}

bool cerb_kem_kpke_encrypt(const uint8_t ek[KEM_EKBYTES], const uint8_t m[32],
                           const uint8_t r[32], uint8_t ct[KEM_CTBYTES]) {
    int16_t t_hat[KEM_K][KEM_N];
    for (size_t i = 0; i < KEM_K; ++i) {
        if (!byte_decode(ek + i * 384, 12, t_hat[i], true)) return false;
    }
    const uint8_t *rho = ek + 1152;
    int16_t a_hat[KEM_K][KEM_K][KEM_N];
    for (size_t i = 0; i < KEM_K; ++i) {
        for (size_t j = 0; j < KEM_K; ++j) {
            cerb_kem_sample_ntt(rho, (uint8_t)j, (uint8_t)i, a_hat[i][j]);
        }
    }
    uint8_t nc = 0;
    int16_t y[KEM_K][KEM_N], e1[KEM_K][KEM_N], e2[KEM_N];
    for (size_t i = 0; i < KEM_K; ++i) { sample_cbd2(r, nc++, y[i]); cerb_kem_ntt(y[i]); }
    for (size_t i = 0; i < KEM_K; ++i) sample_cbd2(r, nc++, e1[i]);
    sample_cbd2(r, nc, e2);

    for (size_t i = 0; i < KEM_K; ++i) {
        int16_t acc[KEM_N] = {0}, prod[KEM_N];
        for (size_t j = 0; j < KEM_K; ++j) {
            cerb_kem_basemul(a_hat[j][i], y[j], prod);
            for (size_t c = 0; c < KEM_N; ++c) acc[c] = add_q(acc[c], prod[c]);
        }
        cerb_kem_invntt(acc);
        int16_t cu[KEM_N];
        for (size_t c = 0; c < KEM_N; ++c) cu[c] = (int16_t)compress_u(add_q(acc[c], e1[i][c]), 10);
        byte_encode(cu, 10, ct + i * 320);
    }

    int16_t mu[KEM_N];
    byte_decode(m, 1, mu, false);
    for (size_t c = 0; c < KEM_N; ++c) mu[c] = decompress_u((uint16_t)mu[c], 1);

    int16_t vacc[KEM_N] = {0}, prod[KEM_N];
    for (size_t i = 0; i < KEM_K; ++i) {
        cerb_kem_basemul(t_hat[i], y[i], prod);
        for (size_t c = 0; c < KEM_N; ++c) vacc[c] = add_q(vacc[c], prod[c]);
    }
    cerb_kem_invntt(vacc);
    int16_t cv[KEM_N];
    for (size_t c = 0; c < KEM_N; ++c) cv[c] = (int16_t)compress_u(add_q(add_q(vacc[c], e2[c]), mu[c]), 4);
    byte_encode(cv, 4, ct + 960);
    return true;
}

void cerb_kem_keygen_from_seed(const uint8_t seed[KEM_SEEDBYTES],
                               uint8_t ek[KEM_EKBYTES], uint8_t dk[KEM_DKBYTES]) {
    uint8_t d_k[33];
    memcpy(d_k, seed, 32);
    d_k[32] = KEM_K;
    uint8_t g[64];
    cerb_sha3_512(d_k, 33, g);
    const uint8_t *rho = g, *sigma = g + 32;

    int16_t a_hat[KEM_K][KEM_K][KEM_N];
    for (size_t i = 0; i < KEM_K; ++i)
        for (size_t j = 0; j < KEM_K; ++j)
            cerb_kem_sample_ntt(rho, (uint8_t)j, (uint8_t)i, a_hat[i][j]);

    uint8_t nc = 0;
    int16_t s_hat[KEM_K][KEM_N], e_hat[KEM_K][KEM_N];
    for (size_t i = 0; i < KEM_K; ++i) { sample_cbd2(sigma, nc++, s_hat[i]); cerb_kem_ntt(s_hat[i]); }
    for (size_t i = 0; i < KEM_K; ++i) { sample_cbd2(sigma, nc++, e_hat[i]); cerb_kem_ntt(e_hat[i]); }

    for (size_t i = 0; i < KEM_K; ++i) {
        int16_t acc[KEM_N] = {0}, prod[KEM_N];
        for (size_t j = 0; j < KEM_K; ++j) {
            cerb_kem_basemul(a_hat[i][j], s_hat[j], prod);
            for (size_t c = 0; c < KEM_N; ++c) acc[c] = add_q(acc[c], prod[c]);
        }
        for (size_t c = 0; c < KEM_N; ++c) acc[c] = add_q(acc[c], e_hat[i][c]);
        byte_encode(acc, 12, ek + i * 384);
        byte_encode(s_hat[i], 12, dk + i * 384);
    }
    memcpy(ek + 1152, rho, 32);
    memcpy(dk + 1152, ek, KEM_EKBYTES);
    cerb_sha3_256(ek, KEM_EKBYTES, dk + 2336);
    memcpy(dk + 2368, seed + 32, 32);
    cerb_secure_zero(d_k, sizeof(d_k));
    cerb_secure_zero(g, sizeof(g));
}

int cerb_kem_keygen(uint8_t ek[KEM_EKBYTES], uint8_t dk[KEM_DKBYTES]) {
    uint8_t seed[KEM_SEEDBYTES];
    if (cerb_os_random(seed, sizeof(seed)) != 0) return -1;
    cerb_kem_keygen_from_seed(seed, ek, dk);
    cerb_secure_zero(seed, sizeof(seed));
    return 0;
}

bool cerb_kem_encaps_from_rand(const uint8_t ek[KEM_EKBYTES], const uint8_t m[32],
                               uint8_t ct[KEM_CTBYTES], uint8_t ss[KEM_SSBYTES]) {
    if (!cerb_kem_validate_ek(ek)) return false;
    uint8_t mh[64], kr[64];
    memcpy(mh, m, 32);
    cerb_sha3_256(ek, KEM_EKBYTES, mh + 32);
    cerb_sha3_512(mh, 64, kr);
    memcpy(ss, kr, 32);
    bool ok = cerb_kem_kpke_encrypt(ek, m, kr + 32, ct);
    cerb_secure_zero(mh, sizeof(mh));
    cerb_secure_zero(kr, sizeof(kr));
    return ok;
}

bool cerb_kem_encaps(const uint8_t ek[KEM_EKBYTES], uint8_t ct[KEM_CTBYTES], uint8_t ss[KEM_SSBYTES]) {
    uint8_t m[32];
    if (cerb_os_random(m, 32) != 0) return false;
    bool ok = cerb_kem_encaps_from_rand(ek, m, ct, ss);
    cerb_secure_zero(m, sizeof(m));
    return ok;
}

void cerb_kem_decaps(const uint8_t dk[KEM_DKBYTES], const uint8_t ct[KEM_CTBYTES], uint8_t ss[KEM_SSBYTES]) {
    const uint8_t *ek = dk + 1152, *h_ek = dk + 2336, *z = dk + 2368;
    int16_t u[KEM_K][KEM_N], v[KEM_N], s_hat[KEM_K][KEM_N];
    cerb_kem_decode_ct(ct, u, v);
    for (size_t i = 0; i < KEM_K; ++i) {
        byte_decode(dk + i * 384, 12, s_hat[i], false);
        cerb_kem_ntt(u[i]);
    }
    int16_t acc[KEM_N] = {0}, prod[KEM_N];
    for (size_t i = 0; i < KEM_K; ++i) {
        cerb_kem_basemul(s_hat[i], u[i], prod);
        for (size_t c = 0; c < KEM_N; ++c) acc[c] = add_q(acc[c], prod[c]);
    }
    cerb_kem_invntt(acc);
    int16_t mp[KEM_N];
    for (size_t c = 0; c < KEM_N; ++c) mp[c] = (int16_t)compress_u(sub_q(v[c], acc[c]), 1);
    uint8_t m_prime[32];
    byte_encode(mp, 1, m_prime);

    uint8_t mh[64], kr[64];
    memcpy(mh, m_prime, 32);
    memcpy(mh + 32, h_ek, 32);
    cerb_sha3_512(mh, 64, kr);

    cerb_sponge_t xof;
    cerb_sponge_init(&xof, 136, 0x1Fu);
    cerb_sponge_absorb(&xof, z, 32);
    cerb_sponge_absorb(&xof, ct, KEM_CTBYTES);
    uint8_t k_bar[32];
    cerb_sponge_squeeze(&xof, k_bar, 32);

    uint8_t c_prime[KEM_CTBYTES];
    cerb_kem_kpke_encrypt(ek, m_prime, kr + 32, c_prime);

    uint8_t eq = cerb_ct_equal(ct, c_prime, KEM_CTBYTES);
    memcpy(ss, k_bar, 32);
    cerb_ct_cmov(ss, kr, 32, eq);

    cerb_secure_zero(m_prime, sizeof(m_prime));
    cerb_secure_zero(mh, sizeof(mh));
    cerb_secure_zero(kr, sizeof(kr));
    cerb_secure_zero(k_bar, sizeof(k_bar));
    cerb_secure_zero(c_prime, sizeof(c_prime));
}

void cerb_kem_encode_spki(const uint8_t ek[KEM_EKBYTES], uint8_t der[KEM_SPKI_LEN]) {
    memcpy(der, kKemSpkiPrefix, 22);
    memcpy(der + 22, ek, KEM_EKBYTES);
}

bool cerb_kem_decode_spki(const uint8_t *der, size_t len, uint8_t ek[KEM_EKBYTES]) {
    if (len != KEM_SPKI_LEN) return false;
    if (memcmp(der, kKemSpkiPrefix, 22) != 0) return false;
    memcpy(ek, der + 22, KEM_EKBYTES);
    return cerb_kem_validate_ek(ek);
}
