#include "cerberus/cerberus.h"

#include <string.h>

static const uint8_t kDsaSpkiPrefix[22] = {
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09,
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00
};

static inline int32_t mod_q(int64_t a) {
    int64_t r = a % DSA_Q;
    return (int32_t)(r < 0 ? r + DSA_Q : r);
}

static inline int32_t add_q(int32_t a, int32_t b) {
    int32_t s = a + b;
    return s >= DSA_Q ? s - DSA_Q : s;
}

static inline int32_t sub_q(int32_t a, int32_t b) {
    int32_t d = a - b;
    return d < 0 ? d + DSA_Q : d;
}

static inline int32_t mul_q(int32_t a, int32_t b) {
    return (int32_t)(((int64_t)a * (int64_t)b) % DSA_Q);
}

static inline int32_t centered(int32_t a) {
    return a > (DSA_Q - 1) / 2 ? a - DSA_Q : a;
}

int32_t cerb_dsa_inf_norm(const int32_t p[DSA_N]) {
    int32_t mx = 0;
    for (size_t i = 0; i < DSA_N; ++i) {
        int32_t v = centered(p[i]);
        if (v < 0) v = -v;
        if (v > mx) mx = v;
    }
    return mx;
}

void cerb_dsa_power2round(int32_t r, int32_t *r1, int32_t *r0) {
    int32_t rem = r & ((1 << DSA_D) - 1);
    if (rem > (1 << (DSA_D - 1))) rem -= (1 << DSA_D);
    *r0 = rem;
    *r1 = (r - rem) >> DSA_D;
}

void cerb_dsa_decompose(int32_t r, int32_t *r1, int32_t *r0) {
    const int32_t two_g2 = 2 * DSA_GAMMA2;
    int32_t rem = r % two_g2;
    if (rem > DSA_GAMMA2) rem -= two_g2;
    if (r - rem == DSA_Q - 1) {
        *r1 = 0;
        *r0 = rem - 1;
    } else {
        *r1 = (r - rem) / two_g2;
        *r0 = rem;
    }
}

uint8_t cerb_dsa_make_hint(int32_t z, int32_t r) {
    int32_t r1, r0, v1, v0;
    cerb_dsa_decompose(r, &r1, &r0);
    cerb_dsa_decompose(add_q(r, z), &v1, &v0);
    return r1 != v1 ? 1u : 0u;
}

static int32_t use_hint(uint8_t h, int32_t r) {
    int32_t r1, r0;
    cerb_dsa_decompose(r, &r1, &r0);
    if (h == 1u) {
        if (r0 > 0) return (r1 + 1) & 15;
        return (r1 + 15) & 15;
    }
    return r1;
}

void cerb_dsa_pack_t1(const int32_t t1[DSA_N], uint8_t out[320]) {
    for (size_t i = 0; i < 64; ++i) {
        uint32_t c0 = (uint32_t)t1[4 * i], c1 = (uint32_t)t1[4 * i + 1];
        uint32_t c2 = (uint32_t)t1[4 * i + 2], c3 = (uint32_t)t1[4 * i + 3];
        out[5 * i + 0] = (uint8_t)c0;
        out[5 * i + 1] = (uint8_t)((c0 >> 8) | (c1 << 2));
        out[5 * i + 2] = (uint8_t)((c1 >> 6) | (c2 << 4));
        out[5 * i + 3] = (uint8_t)((c2 >> 4) | (c3 << 6));
        out[5 * i + 4] = (uint8_t)(c3 >> 2);
    }
}

static void unpack_t1(const uint8_t in[320], int32_t t1[DSA_N]) {
    for (size_t i = 0; i < 64; ++i) {
        t1[4 * i + 0] = (int32_t)(((uint32_t)in[5 * i + 0] | ((uint32_t)in[5 * i + 1] << 8)) & 0x3FFu);
        t1[4 * i + 1] = (int32_t)((((uint32_t)in[5 * i + 1] >> 2) | ((uint32_t)in[5 * i + 2] << 6)) & 0x3FFu);
        t1[4 * i + 2] = (int32_t)((((uint32_t)in[5 * i + 2] >> 4) | ((uint32_t)in[5 * i + 3] << 4)) & 0x3FFu);
        t1[4 * i + 3] = (int32_t)((((uint32_t)in[5 * i + 3] >> 6) | ((uint32_t)in[5 * i + 4] << 2)) & 0x3FFu);
    }
}

static void pack_t0(const int32_t t0[DSA_N], uint8_t out[416]) {
    for (size_t i = 0; i < 32; ++i) {
        uint32_t t[8];
        for (size_t j = 0; j < 8; ++j) t[j] = (uint32_t)(4096 - t0[8 * i + j]);
        out[13 * i + 0] = (uint8_t)t[0];
        out[13 * i + 1] = (uint8_t)((t[0] >> 8) | (t[1] << 5));
        out[13 * i + 2] = (uint8_t)(t[1] >> 3);
        out[13 * i + 3] = (uint8_t)((t[1] >> 11) | (t[2] << 2));
        out[13 * i + 4] = (uint8_t)((t[2] >> 6) | (t[3] << 7));
        out[13 * i + 5] = (uint8_t)(t[3] >> 1);
        out[13 * i + 6] = (uint8_t)((t[3] >> 9) | (t[4] << 4));
        out[13 * i + 7] = (uint8_t)(t[4] >> 4);
        out[13 * i + 8] = (uint8_t)((t[4] >> 12) | (t[5] << 1));
        out[13 * i + 9] = (uint8_t)((t[5] >> 7) | (t[6] << 6));
        out[13 * i + 10] = (uint8_t)(t[6] >> 2);
        out[13 * i + 11] = (uint8_t)((t[6] >> 10) | (t[7] << 3));
        out[13 * i + 12] = (uint8_t)(t[7] >> 5);
    }
}

static void unpack_t0(const uint8_t in[416], int32_t t0[DSA_N]) {
    for (size_t i = 0; i < 32; ++i) {
        const uint8_t *a = in + 13 * i;
        uint32_t t[8];
        t[0] = ((uint32_t)a[0] | ((uint32_t)a[1] << 8)) & 0x1FFFu;
        t[1] = (((uint32_t)a[1] >> 5) | ((uint32_t)a[2] << 3) | ((uint32_t)a[3] << 11)) & 0x1FFFu;
        t[2] = (((uint32_t)a[3] >> 2) | ((uint32_t)a[4] << 6)) & 0x1FFFu;
        t[3] = (((uint32_t)a[4] >> 7) | ((uint32_t)a[5] << 1) | ((uint32_t)a[6] << 9)) & 0x1FFFu;
        t[4] = (((uint32_t)a[6] >> 4) | ((uint32_t)a[7] << 4) | ((uint32_t)a[8] << 12)) & 0x1FFFu;
        t[5] = (((uint32_t)a[8] >> 1) | ((uint32_t)a[9] << 7)) & 0x1FFFu;
        t[6] = (((uint32_t)a[9] >> 6) | ((uint32_t)a[10] << 2) | ((uint32_t)a[11] << 10)) & 0x1FFFu;
        t[7] = (((uint32_t)a[11] >> 3) | ((uint32_t)a[12] << 5)) & 0x1FFFu;
        for (size_t j = 0; j < 8; ++j) t0[8 * i + j] = mod_q(4096 - (int32_t)t[j]);
    }
}

static void pack_eta4(const int32_t s[DSA_N], uint8_t out[128]) {
    for (size_t i = 0; i < 128; ++i) {
        uint8_t t0 = (uint8_t)(DSA_ETA - centered(s[2 * i]));
        uint8_t t1 = (uint8_t)(DSA_ETA - centered(s[2 * i + 1]));
        out[i] = (uint8_t)(t0 | (t1 << 4));
    }
}

static bool unpack_eta4(const uint8_t in[128], int32_t s[DSA_N]) {
    for (size_t i = 0; i < 128; ++i) {
        uint8_t t0 = in[i] & 0x0Fu, t1 = in[i] >> 4;
        if (t0 > 8 || t1 > 8) return false;
        s[2 * i]     = mod_q(DSA_ETA - (int32_t)t0);
        s[2 * i + 1] = mod_q(DSA_ETA - (int32_t)t1);
    }
    return true;
}

void cerb_dsa_pack_z(const int32_t z[DSA_N], uint8_t out[640]) {
    for (size_t i = 0; i < 128; ++i) {
        uint32_t t0 = (uint32_t)(DSA_GAMMA1 - centered(z[2 * i]));
        uint32_t t1 = (uint32_t)(DSA_GAMMA1 - centered(z[2 * i + 1]));
        out[5 * i + 0] = (uint8_t)t0;
        out[5 * i + 1] = (uint8_t)(t0 >> 8);
        out[5 * i + 2] = (uint8_t)((t0 >> 16) | ((t1 & 0x0Fu) << 4));
        out[5 * i + 3] = (uint8_t)(t1 >> 4);
        out[5 * i + 4] = (uint8_t)(t1 >> 12);
    }
}

static void unpack_z(const uint8_t in[640], int32_t z[DSA_N]) {
    for (size_t i = 0; i < 128; ++i) {
        uint32_t t0 = (uint32_t)in[5 * i + 0] | ((uint32_t)in[5 * i + 1] << 8) | (((uint32_t)in[5 * i + 2] & 0x0Fu) << 16);
        uint32_t t1 = ((uint32_t)in[5 * i + 2] >> 4) | ((uint32_t)in[5 * i + 3] << 4) | ((uint32_t)in[5 * i + 4] << 12);
        z[2 * i]     = mod_q(DSA_GAMMA1 - (int32_t)t0);
        z[2 * i + 1] = mod_q(DSA_GAMMA1 - (int32_t)t1);
    }
}

void cerb_dsa_pack_w1(int32_t w1[DSA_K][DSA_N], uint8_t out[DSA_K * 128]) {
    for (size_t r = 0; r < DSA_K; ++r)
        for (size_t i = 0; i < 128; ++i)
            out[r * 128 + i] = (uint8_t)(w1[r][2 * i] | (w1[r][2 * i + 1] << 4));
}

void cerb_dsa_expand_a(const uint8_t rho[32], int32_t a_hat[DSA_K][DSA_L][DSA_N]) {
    for (size_t r = 0; r < DSA_K; ++r) {
        for (size_t s = 0; s < DSA_L; ++s) {
            cerb_sponge_t xof;
            cerb_sponge_init(&xof, 168, 0x1Fu);
            cerb_sponge_absorb(&xof, rho, 32);
            uint8_t idx[2] = {(uint8_t)s, (uint8_t)r};
            cerb_sponge_absorb(&xof, idx, 2);
            size_t j = 0;
            uint8_t b[3];
            while (j < DSA_N) {
                cerb_sponge_squeeze(&xof, b, 3);
                int32_t v = (int32_t)((uint32_t)b[0] | ((uint32_t)b[1] << 8) | (((uint32_t)b[2] & 0x7Fu) << 16));
                if (v < DSA_Q) a_hat[r][s][j++] = v;
            }
        }
    }
}

static void rej_bounded(const uint8_t rho_p[64], uint16_t nonce, int32_t a[DSA_N]) {
    cerb_sponge_t xof;
    cerb_sponge_init(&xof, 136, 0x1Fu);
    cerb_sponge_absorb(&xof, rho_p, 64);
    uint8_t le[2] = {(uint8_t)(nonce & 0xFFu), (uint8_t)(nonce >> 8)};
    cerb_sponge_absorb(&xof, le, 2);
    size_t j = 0;
    uint8_t z = 0;
    while (j < DSA_N) {
        cerb_sponge_squeeze(&xof, &z, 1);
        uint8_t z0 = z & 0x0Fu, z1 = z >> 4;
        if (z0 < 9) a[j++] = mod_q(DSA_ETA - (int32_t)z0);
        if (z1 < 9 && j < DSA_N) a[j++] = mod_q(DSA_ETA - (int32_t)z1);
    }
}

void cerb_dsa_sample_in_ball(const uint8_t c_tilde[DSA_CTILDE], int32_t c[DSA_N]) {
    memset(c, 0, sizeof(int32_t) * DSA_N);
    cerb_sponge_t xof;
    cerb_sponge_init(&xof, 136, 0x1Fu);
    cerb_sponge_absorb(&xof, c_tilde, DSA_CTILDE);
    uint8_t sb[8];
    cerb_sponge_squeeze(&xof, sb, 8);
    uint64_t signs = 0;
    for (int i = 0; i < 8; ++i) signs |= ((uint64_t)sb[i] << (8 * i));
    for (size_t i = DSA_N - DSA_TAU; i < DSA_N; ++i) {
        uint8_t j = 0;
        do { cerb_sponge_squeeze(&xof, &j, 1); } while (j > i);
        c[i] = c[j];
        c[j] = (signs & 1u) ? (DSA_Q - 1) : 1;
        signs >>= 1;
    }
}

static bool unpack_hints(const uint8_t y[DSA_OMEGA + DSA_K], uint8_t h[DSA_K][DSA_N]) {
    memset(h, 0, DSA_K * DSA_N);
    size_t idx = 0;
    for (size_t i = 0; i < DSA_K; ++i) {
        size_t lim = y[DSA_OMEGA + i];
        if (lim < idx || lim > DSA_OMEGA) return false;
        size_t first = idx;
        while (idx < lim) {
            if (idx > first && y[idx] <= y[idx - 1]) return false;
            h[i][y[idx]] = 1u;
            ++idx;
        }
    }
    for (size_t i = idx; i < DSA_OMEGA; ++i) {
        if (y[i] != 0) return false;
    }
    return true;
}

void cerb_dsa_keygen_from_seed(const uint8_t xi[DSA_SEEDBYTES],
                               uint8_t pk[DSA_PKBYTES], uint8_t sk[DSA_SKBYTES]) {
    cerb_sponge_t xof;
    cerb_sponge_init(&xof, 136, 0x1Fu);
    cerb_sponge_absorb(&xof, xi, DSA_SEEDBYTES);
    uint8_t dom[2] = {DSA_K, DSA_L};
    cerb_sponge_absorb(&xof, dom, 2);
    uint8_t exp[128];
    cerb_sponge_squeeze(&xof, exp, 128);
    const uint8_t *rho = exp, *rho_p = exp + 32, *K = exp + 96;

    int32_t a_hat[DSA_K][DSA_L][DSA_N];
    cerb_dsa_expand_a(rho, a_hat);

    int32_t s1[DSA_L][DSA_N], s1_hat[DSA_L][DSA_N], s2[DSA_K][DSA_N];
    for (size_t i = 0; i < DSA_L; ++i) {
        rej_bounded(rho_p, (uint16_t)i, s1[i]);
        memcpy(s1_hat[i], s1[i], sizeof(s1[i]));
        cerb_dsa_ntt(s1_hat[i]);
    }
    for (size_t i = 0; i < DSA_K; ++i) rej_bounded(rho_p, (uint16_t)(DSA_L + i), s2[i]);

    int32_t t1[DSA_K][DSA_N], t0[DSA_K][DSA_N];
    for (size_t r = 0; r < DSA_K; ++r) {
        int32_t acc[DSA_N] = {0};
        for (size_t s = 0; s < DSA_L; ++s)
            for (size_t j = 0; j < DSA_N; ++j)
                acc[j] = add_q(acc[j], mul_q(a_hat[r][s][j], s1_hat[s][j]));
        cerb_dsa_invntt(acc);
        for (size_t j = 0; j < DSA_N; ++j) {
            int32_t tv = add_q(acc[j], s2[r][j]);
            cerb_dsa_power2round(tv, &t1[r][j], &t0[r][j]);
        }
    }

    memcpy(pk, rho, 32);
    for (size_t r = 0; r < DSA_K; ++r) cerb_dsa_pack_t1(t1[r], pk + 32 + r * 320);

    uint8_t tr[64];
    cerb_shake256(pk, DSA_PKBYTES, tr, 64);

    size_t off = 0;
    memcpy(sk + off, rho, 32); off += 32;
    memcpy(sk + off, K, 32);   off += 32;
    memcpy(sk + off, tr, 64);  off += 64;
    for (size_t i = 0; i < DSA_L; ++i) { pack_eta4(s1[i], sk + off); off += 128; }
    for (size_t i = 0; i < DSA_K; ++i) { pack_eta4(s2[i], sk + off); off += 128; }
    for (size_t i = 0; i < DSA_K; ++i) { pack_t0(t0[i], sk + off);   off += 416; }

    cerb_secure_zero(exp, sizeof(exp));
}

int cerb_dsa_keygen(uint8_t pk[DSA_PKBYTES], uint8_t sk[DSA_SKBYTES]) {
    uint8_t xi[DSA_SEEDBYTES];
    if (cerb_os_random(xi, sizeof(xi)) != 0) return -1;
    cerb_dsa_keygen_from_seed(xi, pk, sk);
    cerb_secure_zero(xi, sizeof(xi));
    return 0;
}

bool cerb_dsa_sign_internal(const uint8_t sk[DSA_SKBYTES],
                            const uint8_t *msg, size_t msg_len,
                            const uint8_t *ctx, size_t ctx_len,
                            const uint8_t rnd[32], uint8_t sig[DSA_SIGBYTES]) {
    if (ctx_len > 255) return false;
    const uint8_t *rho = sk, *K = sk + 32, *tr = sk + 64;

    int32_t s1_hat[DSA_L][DSA_N], s2_hat[DSA_K][DSA_N], t0_hat[DSA_K][DSA_N];
    size_t off = 128;
    for (size_t i = 0; i < DSA_L; ++i) {
        if (!unpack_eta4(sk + off, s1_hat[i])) return false;
        cerb_dsa_ntt(s1_hat[i]); off += 128;
    }
    for (size_t i = 0; i < DSA_K; ++i) {
        if (!unpack_eta4(sk + off, s2_hat[i])) return false;
        cerb_dsa_ntt(s2_hat[i]); off += 128;
    }
    for (size_t i = 0; i < DSA_K; ++i) {
        unpack_t0(sk + off, t0_hat[i]);
        cerb_dsa_ntt(t0_hat[i]); off += 416;
    }

    int32_t a_hat[DSA_K][DSA_L][DSA_N];
    cerb_dsa_expand_a(rho, a_hat);

    cerb_sponge_t xof;
    cerb_sponge_init(&xof, 136, 0x1Fu);
    cerb_sponge_absorb(&xof, tr, 64);
    uint8_t pref[2] = {0x00u, (uint8_t)ctx_len};
    cerb_sponge_absorb(&xof, pref, 2);
    if (ctx_len > 0) cerb_sponge_absorb(&xof, ctx, ctx_len);
    if (msg_len > 0) cerb_sponge_absorb(&xof, msg, msg_len);
    uint8_t mu[64];
    cerb_sponge_squeeze(&xof, mu, 64);

    cerb_sponge_init(&xof, 136, 0x1Fu);
    cerb_sponge_absorb(&xof, K, 32);
    cerb_sponge_absorb(&xof, rnd, 32);
    cerb_sponge_absorb(&xof, mu, 64);
    uint8_t rho_pp[64];
    cerb_sponge_squeeze(&xof, rho_pp, 64);

    uint16_t kappa = 0;
    for (int attempt = 0; attempt < 4096; ++attempt) {
        int32_t y[DSA_L][DSA_N], y_hat[DSA_L][DSA_N];
        for (size_t i = 0; i < DSA_L; ++i) {
            cerb_sponge_t mx;
            cerb_sponge_init(&mx, 136, 0x1Fu);
            cerb_sponge_absorb(&mx, rho_pp, 64);
            uint16_t nc = (uint16_t)(kappa + i);
            uint8_t le[2] = {(uint8_t)(nc & 0xFFu), (uint8_t)(nc >> 8)};
            cerb_sponge_absorb(&mx, le, 2);
            uint8_t buf[640];
            cerb_sponge_squeeze(&mx, buf, 640);
            unpack_z(buf, y[i]);
            memcpy(y_hat[i], y[i], sizeof(y[i]));
            cerb_dsa_ntt(y_hat[i]);
            cerb_secure_zero(buf, sizeof(buf));
        }
        kappa = (uint16_t)(kappa + DSA_L);

        int32_t w[DSA_K][DSA_N], w1[DSA_K][DSA_N];
        for (size_t r = 0; r < DSA_K; ++r) {
            memset(w[r], 0, sizeof(w[r]));
            for (size_t s = 0; s < DSA_L; ++s)
                for (size_t j = 0; j < DSA_N; ++j)
                    w[r][j] = add_q(w[r][j], mul_q(a_hat[r][s][j], y_hat[s][j]));
            cerb_dsa_invntt(w[r]);
            for (size_t j = 0; j < DSA_N; ++j) {
                int32_t r0_tmp;
                cerb_dsa_decompose(w[r][j], &w1[r][j], &r0_tmp);
            }
        }

        uint8_t w1p[DSA_K * 128];
        cerb_dsa_pack_w1(w1, w1p);
        cerb_sponge_init(&xof, 136, 0x1Fu);
        cerb_sponge_absorb(&xof, mu, 64);
        cerb_sponge_absorb(&xof, w1p, sizeof(w1p));
        uint8_t c_tilde[DSA_CTILDE];
        cerb_sponge_squeeze(&xof, c_tilde, DSA_CTILDE);

        int32_t c_hat[DSA_N];
        cerb_dsa_sample_in_ball(c_tilde, c_hat);
        cerb_dsa_ntt(c_hat);

        int32_t z[DSA_L][DSA_N];
        bool rej = false;
        for (size_t i = 0; i < DSA_L; ++i) {
            int32_t cs1[DSA_N];
            for (size_t j = 0; j < DSA_N; ++j) cs1[j] = mul_q(c_hat[j], s1_hat[i][j]);
            cerb_dsa_invntt(cs1);
            for (size_t j = 0; j < DSA_N; ++j) z[i][j] = add_q(y[i][j], cs1[j]);
            if (cerb_dsa_inf_norm(z[i]) >= DSA_GAMMA1 - DSA_BETA) { rej = true; break; }
        }
        if (rej) continue;

        int32_t w_cs2[DSA_K][DSA_N];
        for (size_t r = 0; r < DSA_K; ++r) {
            int32_t cs2[DSA_N];
            for (size_t j = 0; j < DSA_N; ++j) cs2[j] = mul_q(c_hat[j], s2_hat[r][j]);
            cerb_dsa_invntt(cs2);
            for (size_t j = 0; j < DSA_N; ++j) {
                w_cs2[r][j] = sub_q(w[r][j], cs2[j]);
                int32_t h1, lb;
                cerb_dsa_decompose(w_cs2[r][j], &h1, &lb);
                if (lb < 0) lb = -lb;
                if (lb >= DSA_GAMMA2 - DSA_BETA) { rej = true; break; }
            }
            if (rej) break;
        }
        if (rej) continue;

        uint8_t h[DSA_K][DSA_N];
        size_t h_cnt = 0;
        for (size_t r = 0; r < DSA_K; ++r) {
            int32_t ct0[DSA_N];
            for (size_t j = 0; j < DSA_N; ++j) ct0[j] = mul_q(c_hat[j], t0_hat[r][j]);
            cerb_dsa_invntt(ct0);
            if (cerb_dsa_inf_norm(ct0) >= DSA_GAMMA2) { rej = true; break; }
            for (size_t j = 0; j < DSA_N; ++j) {
                uint8_t hb = cerb_dsa_make_hint(sub_q(0, ct0[j]), add_q(w_cs2[r][j], ct0[j]));
                h[r][j] = hb;
                h_cnt += hb;
            }
            if (h_cnt > DSA_OMEGA) { rej = true; break; }
        }
        if (rej) continue;

        memcpy(sig, c_tilde, DSA_CTILDE);
        for (size_t i = 0; i < DSA_L; ++i) cerb_dsa_pack_z(z[i], sig + DSA_CTILDE + i * 640);
        uint8_t *ho = sig + DSA_CTILDE + DSA_L * 640;
        memset(ho, 0, DSA_OMEGA + DSA_K);
        size_t idx = 0;
        for (size_t r = 0; r < DSA_K; ++r) {
            for (size_t j = 0; j < DSA_N; ++j) if (h[r][j]) ho[idx++] = (uint8_t)j;
            ho[DSA_OMEGA + r] = (uint8_t)idx;
        }
        cerb_secure_zero(rho_pp, sizeof(rho_pp));
        return true;
    }
    cerb_secure_zero(rho_pp, sizeof(rho_pp));
    return false;
}

bool cerb_dsa_sign(const uint8_t sk[DSA_SKBYTES],
                   const uint8_t *msg, size_t msg_len,
                   const uint8_t *ctx, size_t ctx_len,
                   uint8_t sig[DSA_SIGBYTES]) {
    uint8_t rnd[32];
    if (cerb_os_random(rnd, 32) != 0) return false;
    bool ok = cerb_dsa_sign_internal(sk, msg, msg_len, ctx, ctx_len, rnd, sig);
    cerb_secure_zero(rnd, sizeof(rnd));
    return ok;
}

bool cerb_dsa_verify(const uint8_t pk[DSA_PKBYTES],
                     const uint8_t *msg, size_t msg_len,
                     const uint8_t *ctx, size_t ctx_len,
                     const uint8_t sig[DSA_SIGBYTES]) {
    if (ctx_len > 255) return false;
    const uint8_t *rho = pk, *c_tilde = sig;

    int32_t z_hat[DSA_L][DSA_N];
    for (size_t i = 0; i < DSA_L; ++i) {
        unpack_z(sig + DSA_CTILDE + i * 640, z_hat[i]);
        if (cerb_dsa_inf_norm(z_hat[i]) >= DSA_GAMMA1 - DSA_BETA) return false;
        cerb_dsa_ntt(z_hat[i]);
    }

    uint8_t h[DSA_K][DSA_N];
    if (!unpack_hints(sig + DSA_CTILDE + DSA_L * 640, h)) return false;

    uint8_t tr[64], mu[64];
    cerb_shake256(pk, DSA_PKBYTES, tr, 64);
    cerb_sponge_t xof;
    cerb_sponge_init(&xof, 136, 0x1Fu);
    cerb_sponge_absorb(&xof, tr, 64);
    uint8_t pref[2] = {0x00u, (uint8_t)ctx_len};
    cerb_sponge_absorb(&xof, pref, 2);
    if (ctx_len > 0) cerb_sponge_absorb(&xof, ctx, ctx_len);
    if (msg_len > 0) cerb_sponge_absorb(&xof, msg, msg_len);
    cerb_sponge_squeeze(&xof, mu, 64);

    int32_t a_hat[DSA_K][DSA_L][DSA_N];
    cerb_dsa_expand_a(rho, a_hat);
    int32_t c_hat[DSA_N];
    cerb_dsa_sample_in_ball(c_tilde, c_hat);
    cerb_dsa_ntt(c_hat);

    int32_t w1p[DSA_K][DSA_N];
    for (size_t r = 0; r < DSA_K; ++r) {
        int32_t t1[DSA_N];
        unpack_t1(pk + 32 + r * 320, t1);
        for (size_t j = 0; j < DSA_N; ++j) t1[j] <<= DSA_D;
        cerb_dsa_ntt(t1);

        int32_t acc[DSA_N] = {0};
        for (size_t s = 0; s < DSA_L; ++s)
            for (size_t j = 0; j < DSA_N; ++j)
                acc[j] = add_q(acc[j], mul_q(a_hat[r][s][j], z_hat[s][j]));
        for (size_t j = 0; j < DSA_N; ++j)
            acc[j] = sub_q(acc[j], mul_q(c_hat[j], t1[j]));
        cerb_dsa_invntt(acc);
        for (size_t j = 0; j < DSA_N; ++j) w1p[r][j] = use_hint(h[r][j], acc[j]);
    }

    uint8_t w1_bytes[DSA_K * 128], c_chk[DSA_CTILDE];
    cerb_dsa_pack_w1(w1p, w1_bytes);
    cerb_sponge_init(&xof, 136, 0x1Fu);
    cerb_sponge_absorb(&xof, mu, 64);
    cerb_sponge_absorb(&xof, w1_bytes, sizeof(w1_bytes));
    cerb_sponge_squeeze(&xof, c_chk, DSA_CTILDE);
    return cerb_ct_equal(c_tilde, c_chk, DSA_CTILDE) == 1u;
}

void cerb_dsa_encode_spki(const uint8_t pk[DSA_PKBYTES], uint8_t der[DSA_SPKI_LEN]) {
    memcpy(der, kDsaSpkiPrefix, 22);
    memcpy(der + 22, pk, DSA_PKBYTES);
}

bool cerb_dsa_decode_spki(const uint8_t *der, size_t len, uint8_t pk[DSA_PKBYTES]) {
    if (len != DSA_SPKI_LEN) return false;
    if (memcmp(der, kDsaSpkiPrefix, 22) != 0) return false;
    memcpy(pk, der + 22, DSA_PKBYTES);
    return true;
}
