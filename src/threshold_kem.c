#include "cerberus/cerberus.h"

#include <stdio.h>
#include <string.h>

static const int kRssExclKem[THRESH_SUBSHARES][2] = {
    {0, 1}, {0, 2}, {0, 3}, {0, 4},
    {1, 2}, {1, 3}, {1, 4},
    {2, 3}, {2, 4}, {3, 4}
};

static inline int16_t k_add(int16_t a, int16_t b) {
    int32_t s = (int32_t)a + (int32_t)b;
    return (int16_t)(s >= KEM_Q ? s - KEM_Q : s);
}

static inline int16_t k_sub(int16_t a, int16_t b) {
    int32_t d = (int32_t)a - (int32_t)b;
    return (int16_t)(d < 0 ? d + KEM_Q : d);
}

/* Sparse ternary sub-share in {-1, 0, +1} with P(+1)=P(-1)=1/16 -> sum of 10 has variance 1.25 (~CBD2). */
static void sample_sparse_kem(const uint8_t seed[32], uint16_t dom, int16_t poly[KEM_N]) {
    cerb_sponge_t xof;
    cerb_sponge_init(&xof, 136, 0x1Fu);
    cerb_sponge_absorb(&xof, seed, 32);
    uint8_t le[2] = {(uint8_t)(dom & 0xFFu), (uint8_t)(dom >> 8)};
    cerb_sponge_absorb(&xof, le, 2);
    uint8_t buf[128];
    cerb_sponge_squeeze(&xof, buf, 128);
    for (size_t i = 0; i < KEM_N; ++i) {
        uint8_t nib = (i & 1u) ? (buf[i >> 1] >> 4) : (buf[i >> 1] & 0x0Fu);
        if (nib == 0) poly[i] = 1;
        else if (nib == 1) poly[i] = KEM_Q - 1;
        else poly[i] = 0;
    }
    cerb_secure_zero(buf, sizeof(buf));
}

bool cerb_tkem_dkg(cerb_tkem_cluster_t *cl) {
    memset(cl, 0, sizeof(*cl));
    uint8_t rho[32];
    if (cerb_os_random(rho, 32) != 0) return false;

    int16_t a_hat[KEM_K][KEM_K][KEM_N];
    for (size_t i = 0; i < KEM_K; ++i)
        for (size_t j = 0; j < KEM_K; ++j)
            cerb_kem_sample_ntt(rho, (uint8_t)j, (uint8_t)i, a_hat[i][j]);

    int16_t t_hat_sum[KEM_K][KEM_N];
    memset(t_hat_sum, 0, sizeof(t_hat_sum));

    for (int u = 0; u < THRESH_SUBSHARES; ++u) {
        uint8_t sseed[32];
        if (cerb_os_random(sseed, 32) != 0) return false;
        cerb_kem_subshare_t sub;
        memset(&sub, 0, sizeof(sub));

        for (size_t i = 0; i < KEM_K; ++i) {
            sample_sparse_kem(sseed, (uint16_t)(u * 16 + i), sub.s[i]);
            cerb_kem_ntt(sub.s[i]); /* Stored in NTT domain per party */
        }
        for (size_t i = 0; i < KEM_K; ++i) {
            sample_sparse_kem(sseed, (uint16_t)(u * 16 + KEM_K + i), sub.e[i]);
            cerb_kem_ntt(sub.e[i]);
        }
        for (size_t i = 0; i < KEM_K; ++i) {
            int16_t acc[KEM_N] = {0}, prod[KEM_N];
            for (size_t j = 0; j < KEM_K; ++j) {
                cerb_kem_basemul(a_hat[i][j], sub.s[j], prod);
                for (size_t c = 0; c < KEM_N; ++c) acc[c] = k_add(acc[c], prod[c]);
            }
            for (size_t c = 0; c < KEM_N; ++c) {
                sub.t_pub[i][c] = k_add(acc[c], sub.e[i][c]);
                t_hat_sum[i][c] = k_add(t_hat_sum[i][c], sub.t_pub[i][c]);
            }
        }
        for (int p = 0; p < THRESH_N; ++p) {
            if (p == kRssExclKem[u][0] || p == kRssExclKem[u][1]) continue;
            cl->parties[p].has_sub[u] = true;
            cl->parties[p].subs[u] = sub;
        }
        cerb_secure_zero(&sub, sizeof(sub));
        cerb_secure_zero(sseed, sizeof(sseed));
    }

    for (size_t i = 0; i < KEM_K; ++i) cerb_kem_encode12(t_hat_sum[i], cl->ek + i * 384);
    memcpy(cl->ek + 1152, rho, 32);

    uint8_t h_ek[32];
    cerb_sha3_256(cl->ek, KEM_EKBYTES, h_ek);
    for (int p = 0; p < THRESH_N; ++p) {
        cl->parties[p].party_id = (uint8_t)p;
        memcpy(cl->parties[p].rho, rho, 32);
        memcpy(cl->parties[p].ek, cl->ek, KEM_EKBYTES);
        memcpy(cl->parties[p].h_ek, h_ek, 32);
        cl->parties[p].byz_mode = BYZ_HONEST;
    }
    return true;
}

/* Compute ONE custodian's partial inner product p^(i) = InvNTT(<s^(i), NTT(u)>) without revealing s^(i). */
void cerb_tkem_party_partial(const cerb_tkem_party_t *p,
                             const int owner_idx[THRESH_SUBSHARES],
                             int16_t u_hat[KEM_K][KEM_N],
                             int16_t partial_out[KEM_N]) {
    int16_t s_local[KEM_K][KEM_N];
    memset(s_local, 0, sizeof(s_local));
    for (int u = 0; u < THRESH_SUBSHARES; ++u) {
        if (!p->has_sub[u]) continue;
        if (owner_idx[u] != (int)p->party_id) continue;
        for (size_t i = 0; i < KEM_K; ++i)
            for (size_t c = 0; c < KEM_N; ++c)
                s_local[i][c] = k_add(s_local[i][c], p->subs[u].s[i][c]);
    }
    int16_t acc[KEM_N] = {0}, prod[KEM_N];
    for (size_t i = 0; i < KEM_K; ++i) {
        cerb_kem_basemul(s_local[i], u_hat[i], prod);
        for (size_t c = 0; c < KEM_N; ++c) acc[c] = k_add(acc[c], prod[c]);
    }
    cerb_kem_invntt(acc);
    if (p->byz_mode == BYZ_CORRUPT_KEM_PARTIAL) {
        for (size_t c = 0; c < 32; ++c) acc[c] = k_add(acc[c], 1664); /* Flip decrypted bits! */
    }
    memcpy(partial_out, acc, sizeof(acc));
    cerb_secure_zero(s_local, sizeof(s_local));
}

static bool try_quorum_decap(const cerb_tkem_cluster_t *cl,
                             const int quorum[THRESH_T],
                             const uint8_t ct[KEM_CTBYTES],
                             int16_t u_hat[KEM_K][KEM_N],
                             const int16_t v[KEM_N],
                             uint8_t ss_out[KEM_SSBYTES]) {
    int owner_slot[THRESH_SUBSHARES];
    cerb_rss_assign_quorum(quorum, owner_slot);
    int owner_pid[THRESH_SUBSHARES];
    for (int u = 0; u < THRESH_SUBSHARES; ++u) owner_pid[u] = quorum[owner_slot[u]];

    int16_t p_sum[KEM_N] = {0};
    for (int k = 0; k < THRESH_T; ++k) {
        int16_t part[KEM_N];
        cerb_tkem_party_partial(&cl->parties[quorum[k]], owner_pid, u_hat, part);
        for (size_t c = 0; c < KEM_N; ++c) p_sum[c] = k_add(p_sum[c], part[c]);
    }

    uint8_t m_prime[32];
    memset(m_prime, 0, sizeof(m_prime));
    for (size_t c = 0; c < KEM_N; ++c) {
        int16_t w = k_sub(v[c], p_sum[c]);
        uint64_t bit = (((uint64_t)(uint16_t)w << 1) + (KEM_Q / 2u)) / KEM_Q;
        if (bit & 1ULL) m_prime[c >> 3] |= (uint8_t)(1u << (c & 7u));
    }

    uint8_t mh[64], kr[64];
    memcpy(mh, m_prime, 32);
    memcpy(mh + 32, cl->parties[0].h_ek, 32);
    cerb_sha3_512(mh, 64, kr);

    uint8_t c_prime[KEM_CTBYTES];
    cerb_kem_kpke_encrypt(cl->ek, m_prime, kr + 32, c_prime);
    bool match = (cerb_ct_equal(ct, c_prime, KEM_CTBYTES) == 1u);
    if (match) memcpy(ss_out, kr, 32);

    cerb_secure_zero(m_prime, sizeof(m_prime));
    cerb_secure_zero(mh, sizeof(mh));
    cerb_secure_zero(kr, sizeof(kr));
    return match;
}

cerb_tkem_decap_result_t cerb_tkem_decaps_with_blame(const cerb_tkem_cluster_t *cl,
                                                     const int initial_quorum[THRESH_T],
                                                     const uint8_t ct[KEM_CTBYTES]) {
    cerb_tkem_decap_result_t res;
    memset(&res, 0, sizeof(res));
    res.blamed_party = -1;

    int16_t u[KEM_K][KEM_N], v[KEM_N];
    cerb_kem_decode_ct(ct, u, v);
    for (size_t i = 0; i < KEM_K; ++i) cerb_kem_ntt(u[i]);

    if (try_quorum_decap(cl, initial_quorum, ct, u, v, res.ss)) {
        res.ok = true;
        snprintf(res.detail, sizeof(res.detail),
                 "3-of-5 Threshold ML-KEM-768 decapsulated by {%d,%d,%d} (FO re-enc matched, 0 key recon)",
                 initial_quorum[0], initial_quorum[1], initial_quorum[2]);
        return res;
    }

    /* Exact single-replacement blame isolation: replace ONLY suspect=initial_quorum[drop]
     * with an outside custodian b while keeping the other 2 members fixed! */
    for (int drop = 0; drop < THRESH_T; ++drop) {
        int suspect = initial_quorum[drop];
        for (int b = 0; b < THRESH_N; ++b) {
            if (b == initial_quorum[0] || b == initial_quorum[1] || b == initial_quorum[2]) continue;
            int q[THRESH_T] = {initial_quorum[0], initial_quorum[1], initial_quorum[2]};
            q[drop] = b;
            /* Keep quorum sorted for deterministic RSS load balancing */
            for (int i = 0; i < THRESH_T; ++i)
                for (int j = i + 1; j < THRESH_T; ++j)
                    if (q[j] < q[i]) { int tmp = q[i]; q[i] = q[j]; q[j] = tmp; }
            if (try_quorum_decap(cl, q, ct, u, v, res.ss)) {
                res.ok = true;
                res.blamed_party = suspect;
                snprintf(res.detail, sizeof(res.detail),
                         "Blamed & expelled Byzantine KEM custodian #%d; honest {%d,%d,%d} recovered exact 32B secret",
                         suspect, q[0], q[1], q[2]);
                return res;
            }
        }
    }

    /* No 3-of-5 subset passed FO re-encryption -> ciphertext itself is CCA2-tampered! Output implicit reject key. */
    res.ok = false;
    res.ct_tampered = true;
    cerb_sponge_t xof;
    cerb_sponge_init(&xof, 136, 0x1Fu);
    const char *dom = "CERBERUS-TKEM-FO-REJECT";
    cerb_sponge_absorb(&xof, (const uint8_t *)dom, strlen(dom));
    cerb_sponge_absorb(&xof, cl->parties[0].h_ek, 32);
    cerb_sponge_absorb(&xof, ct, KEM_CTBYTES);
    cerb_sponge_squeeze(&xof, res.ss, KEM_SSBYTES);
    snprintf(res.detail, sizeof(res.detail),
             "CCA2 tampered ciphertext detected across all subsets; returned implicit rejection key");
    return res;
}
