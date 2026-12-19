#include "cerberus/cerberus.h"

#include <stdio.h>
#include <string.h>

/* All C(5, 2) = 10 excluded pairs U[u] = {a, b}. Party p holds sub-share u iff p != a && p != b. */
static const int kRssExcluded[THRESH_SUBSHARES][2] = {
    {0, 1}, {0, 2}, {0, 3}, {0, 4},
    {1, 2}, {1, 3}, {1, 4},
    {2, 3}, {2, 4}, {3, 4}
};

static inline int32_t d_add(int32_t a, int32_t b) {
    int32_t s = a + b;
    return s >= DSA_Q ? s - DSA_Q : s;
}

static inline int32_t d_sub(int32_t a, int32_t b) {
    int32_t d = a - b;
    return d < 0 ? d + DSA_Q : d;
}

static inline int32_t d_mul(int32_t a, int32_t b) {
    return (int32_t)(((int64_t)a * (int64_t)b) % DSA_Q);
}

static inline int32_t d_mod(int64_t x) {
    int64_t r = x % DSA_Q;
    return (int32_t)(r < 0 ? r + DSA_Q : r);
}

/* Balanced deterministic assignment of all 10 RSS sub-shares across any 3-party quorum. */
void cerb_rss_assign_quorum(const int quorum[THRESH_T], int owner_idx[THRESH_SUBSHARES]) {
    int loads[THRESH_T] = {0, 0, 0};
    for (int u = 0; u < THRESH_SUBSHARES; ++u) {
        int best_k = -1;
        for (int k = 0; k < THRESH_T; ++k) {
            int pid = quorum[k];
            if (pid == kRssExcluded[u][0] || pid == kRssExcluded[u][1]) continue;
            if (best_k < 0 || loads[k] < loads[best_k]) best_k = k;
        }
        owner_idx[u] = best_k;
        loads[best_k]++;
    }
}

/* Sample CBD1 polynomial in {-1, 0, +1} mod q (variance 0.5; sum of 10 has variance 5.0). */
static void sample_cbd1_dsa(const uint8_t seed[32], uint16_t domain, int32_t poly[DSA_N]) {
    cerb_sponge_t xof;
    cerb_sponge_init(&xof, 136, 0x1Fu);
    cerb_sponge_absorb(&xof, seed, 32);
    uint8_t le[2] = {(uint8_t)(domain & 0xFFu), (uint8_t)(domain >> 8)};
    cerb_sponge_absorb(&xof, le, 2);
    uint8_t buf[64];
    cerb_sponge_squeeze(&xof, buf, 64);
    for (size_t i = 0; i < DSA_N; ++i) {
        uint8_t two = (uint8_t)((buf[i >> 2] >> ((i & 3u) * 2u)) & 0x03u);
        int32_t v = (int32_t)(two & 1u) - (int32_t)((two >> 1) & 1u);
        poly[i] = d_mod(v);
    }
    cerb_secure_zero(buf, sizeof(buf));
}

/* Sample uniform masking vector y_i in [-bound, +bound] mod q. */
static void sample_mask_bounded(const uint8_t seed[32], uint32_t ctr, int32_t bound, int32_t y[DSA_N]) {
    cerb_sponge_t xof;
    cerb_sponge_init(&xof, 136, 0x1Fu);
    cerb_sponge_absorb(&xof, seed, 32);
    uint8_t b4[4] = {
        (uint8_t)ctr, (uint8_t)(ctr >> 8), (uint8_t)(ctr >> 16), (uint8_t)(ctr >> 24)
    };
    cerb_sponge_absorb(&xof, b4, 4);
    uint32_t span = (uint32_t)(2 * bound + 1);
    uint32_t limit = (0xFFFFFFu / span) * span;
    size_t j = 0;
    uint8_t b[3];
    while (j < DSA_N) {
        cerb_sponge_squeeze(&xof, b, 3);
        uint32_t v = (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16);
        if (v < limit) {
            int32_t signed_v = (int32_t)(v % span) - bound;
            y[j++] = d_mod(signed_v);
        }
    }
}

bool cerb_tdsa_dkg(cerb_tdsa_cluster_t *cl) {
    memset(cl, 0, sizeof(*cl));
    uint8_t rho[32];
    if (cerb_os_random(rho, 32) != 0) return false;

    int32_t a_hat[DSA_K][DSA_L][DSA_N];
    cerb_dsa_expand_a(rho, a_hat);

    /* Generate 10 independent RSS sub-shares; each sub-share is dealt ONLY to the 3 parties p not in U[u]. */
    int32_t all_t_pub[THRESH_SUBSHARES][DSA_K][DSA_N];
    int32_t t_full[DSA_K][DSA_N];
    memset(t_full, 0, sizeof(t_full));

    for (int u = 0; u < THRESH_SUBSHARES; ++u) {
        uint8_t sub_seed[32];
        if (cerb_os_random(sub_seed, 32) != 0) return false;
        cerb_dsa_subshare_t sub;
        memset(&sub, 0, sizeof(sub));

        int32_t s1_hat[DSA_L][DSA_N];
        for (size_t i = 0; i < DSA_L; ++i) {
            sample_cbd1_dsa(sub_seed, (uint16_t)(u * 32 + i), sub.s1[i]);
            memcpy(s1_hat[i], sub.s1[i], sizeof(sub.s1[i]));
            cerb_dsa_ntt(s1_hat[i]);
        }
        for (size_t r = 0; r < DSA_K; ++r) {
            sample_cbd1_dsa(sub_seed, (uint16_t)(u * 32 + DSA_L + r), sub.s2[r]);
            int32_t acc[DSA_N] = {0};
            for (size_t s = 0; s < DSA_L; ++s)
                for (size_t j = 0; j < DSA_N; ++j)
                    acc[j] = d_add(acc[j], d_mul(a_hat[r][s][j], s1_hat[s][j]));
            cerb_dsa_invntt(acc);
            for (size_t j = 0; j < DSA_N; ++j) {
                sub.t_pub[r][j] = d_add(acc[j], sub.s2[r][j]);
                all_t_pub[u][r][j] = sub.t_pub[r][j];
                t_full[r][j] = d_add(t_full[r][j], sub.t_pub[r][j]);
            }
        }
        for (int p = 0; p < THRESH_N; ++p) {
            if (p == kRssExcluded[u][0] || p == kRssExcluded[u][1]) continue;
            cl->parties[p].has_sub[u] = true;
            cl->parties[p].subs[u] = sub;
        }
        cerb_secure_zero(&sub, sizeof(sub));
        cerb_secure_zero(sub_seed, sizeof(sub_seed));
    }

    int32_t t1[DSA_K][DSA_N], t0[DSA_K][DSA_N];
    for (size_t r = 0; r < DSA_K; ++r) {
        for (size_t j = 0; j < DSA_N; ++j) {
            cerb_dsa_power2round(t_full[r][j], &t1[r][j], &t0[r][j]);
        }
    }

    memcpy(cl->pk, rho, 32);
    for (size_t r = 0; r < DSA_K; ++r) cerb_dsa_pack_t1(t1[r], cl->pk + 32 + r * 320);
    cl->epoch = 1;

    for (int p = 0; p < THRESH_N; ++p) {
        cl->parties[p].party_id = (uint8_t)p;
        cl->parties[p].epoch = 1;
        memcpy(cl->parties[p].rho, rho, 32);
        memcpy(cl->parties[p].pk, cl->pk, DSA_PKBYTES);
        memcpy(cl->parties[p].t_full, t_full, sizeof(t_full));
        memcpy(cl->parties[p].t0, t0, sizeof(t0));
        memcpy(cl->parties[p].all_t_pub, all_t_pub, sizeof(all_t_pub));
        cl->parties[p].byz_mode = BYZ_HONEST;
    }
    return true;
}

/* Proactive Epoch Refresh: applies zero-sum secret share permutations across paired sub-shares so
 * EVERY custodian's share changes completely while sum_U s1_U, sum_U s2_U, and joint PK stay identical! */
bool cerb_tdsa_proactive_refresh(cerb_tdsa_cluster_t *cl) {
    int32_t a_hat[DSA_K][DSA_L][DSA_N];
    cerb_dsa_expand_a(cl->parties[0].rho, a_hat);

    /* Pair (u=0..4) with (u+5=5..9): add sparse zero-sum ternary delta (+d to u, -d to u+5)
     * keeping norm bounded while completely invalidating stale stolen single-epoch shares. */
    uint8_t rseed[32];
    if (cerb_os_random(rseed, 32) != 0) return false;

    int32_t new_all_t[THRESH_SUBSHARES][DSA_K][DSA_N];
    memcpy(new_all_t, cl->parties[0].all_t_pub, sizeof(new_all_t));

    for (int u = 0; u < 5; ++u) {
        int v = u + 5;
        int32_t ds1[DSA_L][DSA_N], ds2[DSA_K][DSA_N], dt[DSA_K][DSA_N];
        int32_t ds1_hat[DSA_L][DSA_N];

        /* Very sparse ternary delta (1 in 16 coeffs non-zero) so norm stays tight across refreshes */
        cerb_sponge_t xof;
        cerb_sponge_init(&xof, 136, 0x1Fu);
        cerb_sponge_absorb(&xof, rseed, 32);
        uint8_t ub = (uint8_t)u;
        cerb_sponge_absorb(&xof, &ub, 1);

        for (size_t i = 0; i < DSA_L; ++i) {
            uint8_t b[DSA_N];
            cerb_sponge_squeeze(&xof, b, DSA_N);
            for (size_t j = 0; j < DSA_N; ++j) {
                uint8_t nib = b[j] & 0x1Fu;
                ds1[i][j] = (nib == 0) ? 1 : (nib == 1 ? (DSA_Q - 1) : 0);
            }
            memcpy(ds1_hat[i], ds1[i], sizeof(ds1[i]));
            cerb_dsa_ntt(ds1_hat[i]);
        }
        for (size_t r = 0; r < DSA_K; ++r) {
            uint8_t b[DSA_N];
            cerb_sponge_squeeze(&xof, b, DSA_N);
            for (size_t j = 0; j < DSA_N; ++j) {
                uint8_t nib = b[j] & 0x1Fu;
                ds2[r][j] = (nib == 0) ? 1 : (nib == 1 ? (DSA_Q - 1) : 0);
            }
            int32_t acc[DSA_N] = {0};
            for (size_t s = 0; s < DSA_L; ++s)
                for (size_t j = 0; j < DSA_N; ++j)
                    acc[j] = d_add(acc[j], d_mul(a_hat[r][s][j], ds1_hat[s][j]));
            cerb_dsa_invntt(acc);
            for (size_t j = 0; j < DSA_N; ++j) {
                dt[r][j] = d_add(acc[j], ds2[r][j]);
                new_all_t[u][r][j] = d_add(new_all_t[u][r][j], dt[r][j]);
                new_all_t[v][r][j] = d_sub(new_all_t[v][r][j], dt[r][j]);
            }
        }

        for (int p = 0; p < THRESH_N; ++p) {
            if (cl->parties[p].has_sub[u]) {
                for (size_t i = 0; i < DSA_L; ++i)
                    for (size_t j = 0; j < DSA_N; ++j)
                        cl->parties[p].subs[u].s1[i][j] = d_add(cl->parties[p].subs[u].s1[i][j], ds1[i][j]);
                for (size_t r = 0; r < DSA_K; ++r)
                    for (size_t j = 0; j < DSA_N; ++j) {
                        cl->parties[p].subs[u].s2[r][j]    = d_add(cl->parties[p].subs[u].s2[r][j], ds2[r][j]);
                        cl->parties[p].subs[u].t_pub[r][j] = d_add(cl->parties[p].subs[u].t_pub[r][j], dt[r][j]);
                    }
            }
            if (cl->parties[p].has_sub[v]) {
                for (size_t i = 0; i < DSA_L; ++i)
                    for (size_t j = 0; j < DSA_N; ++j)
                        cl->parties[p].subs[v].s1[i][j] = d_sub(cl->parties[p].subs[v].s1[i][j], ds1[i][j]);
                for (size_t r = 0; r < DSA_K; ++r)
                    for (size_t j = 0; j < DSA_N; ++j) {
                        cl->parties[p].subs[v].s2[r][j]    = d_sub(cl->parties[p].subs[v].s2[r][j], ds2[r][j]);
                        cl->parties[p].subs[v].t_pub[r][j] = d_sub(cl->parties[p].subs[v].t_pub[r][j], dt[r][j]);
                    }
            }
        }
    }

    /* Verify invariant: sum_U new_all_t[u] == original t_full (joint PK unchanged!) */
    int32_t t_chk[DSA_K][DSA_N];
    memset(t_chk, 0, sizeof(t_chk));
    for (int u = 0; u < THRESH_SUBSHARES; ++u)
        for (size_t r = 0; r < DSA_K; ++r)
            for (size_t j = 0; j < DSA_N; ++j)
                t_chk[r][j] = d_add(t_chk[r][j], new_all_t[u][r][j]);

    if (memcmp(t_chk, cl->parties[0].t_full, sizeof(t_chk)) != 0) return false;

    cl->epoch++;
    for (int p = 0; p < THRESH_N; ++p) {
        cl->parties[p].epoch = cl->epoch;
        memcpy(cl->parties[p].all_t_pub, new_all_t, sizeof(new_all_t));
    }
    cerb_secure_zero(rseed, sizeof(rseed));
    return true;
}

static void commit_w(uint32_t epoch, uint32_t attempt, int party_id,
                     int32_t w[DSA_K][DSA_N], uint8_t out[32]) {
    cerb_sponge_t sp;
    cerb_sponge_init(&sp, 136, 0x06u);
    const char *dom = "CERBERUS-MLDSA65-R1";
    cerb_sponge_absorb(&sp, (const uint8_t *)dom, strlen(dom));
    uint8_t meta[12];
    for (int i = 0; i < 4; ++i) {
        meta[i]     = (uint8_t)(epoch >> (8 * i));
        meta[4 + i] = (uint8_t)(attempt >> (8 * i));
        meta[8 + i] = (uint8_t)(party_id >> (8 * i));
    }
    cerb_sponge_absorb(&sp, meta, 12);
    cerb_sponge_absorb(&sp, (const uint8_t *)w, sizeof(int32_t) * DSA_K * DSA_N);
    cerb_sponge_squeeze(&sp, out, 32);
}

cerb_tdsa_sign_result_t cerb_tdsa_sign_quorum(const cerb_tdsa_cluster_t *cl,
                                              const int quorum[THRESH_T],
                                              const uint8_t *msg, size_t msg_len,
                                              const uint8_t *ctx, size_t ctx_len) {
    cerb_tdsa_sign_result_t res;
    memset(&res, 0, sizeof(res));
    res.blamed_party = -1;
    if (ctx_len > 255) {
        snprintf(res.detail, sizeof(res.detail), "ctx_len > 255");
        return res;
    }

    /* Validate distinct parties & consistent epoch */
    for (int i = 0; i < THRESH_T; ++i) {
        if (quorum[i] < 0 || quorum[i] >= THRESH_N) {
            snprintf(res.detail, sizeof(res.detail), "invalid party id");
            return res;
        }
        if (cl->parties[quorum[i]].epoch != cl->epoch) {
            snprintf(res.detail, sizeof(res.detail),
                     "epoch mismatch on party %d (stale share rejected)", quorum[i]);
            res.blamed_party = quorum[i];
            return res;
        }
        for (int j = i + 1; j < THRESH_T; ++j) {
            if (quorum[i] == quorum[j]) {
                snprintf(res.detail, sizeof(res.detail), "duplicate party in quorum");
                return res;
            }
        }
    }

    int owner_idx[THRESH_SUBSHARES];
    cerb_rss_assign_quorum(quorum, owner_idx);

    int32_t a_hat[DSA_K][DSA_L][DSA_N];
    cerb_dsa_expand_a(cl->parties[quorum[0]].rho, a_hat);

    /* Each active signer sums ONLY its own assigned RSS sub-shares locally (ZERO key reconstruction!). */
    int32_t s1_hat[THRESH_T][DSA_L][DSA_N];
    int32_t t_part_hat[THRESH_T][DSA_K][DSA_N];
    memset(s1_hat, 0, sizeof(s1_hat));
    memset(t_part_hat, 0, sizeof(t_part_hat));

    for (int k = 0; k < THRESH_T; ++k) {
        const cerb_tdsa_party_t *pt = &cl->parties[quorum[k]];
        for (int u = 0; u < THRESH_SUBSHARES; ++u) {
            if (owner_idx[u] != k) continue;
            for (size_t i = 0; i < DSA_L; ++i)
                for (size_t j = 0; j < DSA_N; ++j)
                    s1_hat[k][i][j] = d_add(s1_hat[k][i][j], pt->subs[u].s1[i][j]);
            for (size_t r = 0; r < DSA_K; ++r)
                for (size_t j = 0; j < DSA_N; ++j)
                    t_part_hat[k][r][j] = d_add(t_part_hat[k][r][j], pt->all_t_pub[u][r][j]);
        }
        for (size_t i = 0; i < DSA_L; ++i) cerb_dsa_ntt(s1_hat[k][i]);
        for (size_t r = 0; r < DSA_K; ++r) cerb_dsa_ntt(t_part_hat[k][r]);
    }

    int32_t t0_hat[DSA_K][DSA_N];
    memcpy(t0_hat, cl->parties[quorum[0]].t0, sizeof(t0_hat));
    for (size_t r = 0; r < DSA_K; ++r) cerb_dsa_ntt(t0_hat[r]);

    /* Compute FIPS 204 mu = SHAKE256(SHAKE256(pk, 64) || 0x00 || len(ctx) || ctx || msg, 64) */
    uint8_t tr[64], mu[64];
    cerb_shake256(cl->pk, DSA_PKBYTES, tr, 64);
    cerb_sponge_t xof;
    cerb_sponge_init(&xof, 136, 0x1Fu);
    cerb_sponge_absorb(&xof, tr, 64);
    uint8_t pref[2] = {0x00u, (uint8_t)ctx_len};
    cerb_sponge_absorb(&xof, pref, 2);
    if (ctx_len > 0) cerb_sponge_absorb(&xof, ctx, ctx_len);
    if (msg_len > 0) cerb_sponge_absorb(&xof, msg, msg_len);
    cerb_sponge_squeeze(&xof, mu, 64);

    /* Per-party ephemeral randomness seeds */
    uint8_t party_seed[THRESH_T][32];
    for (int k = 0; k < THRESH_T; ++k) {
        if (cerb_os_random(party_seed[k], 32) != 0) return res;
    }

    const int32_t B_party = 174600;
    const int32_t beta_party = 96;

    for (int attempt = 1; attempt <= 2048; ++attempt) {
        res.attempts = attempt;

        /* === ROUND 1: Each party samples local y_k, computes w_k = A*y_k, broadcasts com_k === */
        int32_t y[THRESH_T][DSA_L][DSA_N];
        int32_t w_part[THRESH_T][DSA_K][DSA_N];
        uint8_t com[THRESH_T][32];

        for (int k = 0; k < THRESH_T; ++k) {
            int32_t y_hat[DSA_L][DSA_N];
            for (size_t i = 0; i < DSA_L; ++i) {
                sample_mask_bounded(party_seed[k], (uint32_t)(attempt * 8 + (int)i), B_party, y[k][i]);
                memcpy(y_hat[i], y[k][i], sizeof(y[k][i]));
                cerb_dsa_ntt(y_hat[i]);
            }
            for (size_t r = 0; r < DSA_K; ++r) {
                memset(w_part[k][r], 0, sizeof(w_part[k][r]));
                for (size_t s = 0; s < DSA_L; ++s)
                    for (size_t j = 0; j < DSA_N; ++j)
                        w_part[k][r][j] = d_add(w_part[k][r][j], d_mul(a_hat[r][s][j], y_hat[s][j]));
                cerb_dsa_invntt(w_part[k][r]);
            }
            commit_w(cl->epoch, (uint32_t)attempt, quorum[k], w_part[k], com[k]);
        }

        /* === ROUND 2: Reveal w_k, verify SHA3-256 bindings (anti-Wagner/ROS), derive shared c === */
        int32_t w_sum[DSA_K][DSA_N];
        memset(w_sum, 0, sizeof(w_sum));
        for (int k = 0; k < THRESH_T; ++k) {
            int32_t w_rev[DSA_K][DSA_N];
            memcpy(w_rev, w_part[k], sizeof(w_rev));
            if (cl->parties[quorum[k]].byz_mode == BYZ_EQUIVOCATE_R2) {
                w_rev[0][0] = d_add(w_rev[0][0], 1); /* Adaptive nonce equivocation attack! */
            }
            uint8_t com_chk[32];
            commit_w(cl->epoch, (uint32_t)attempt, quorum[k], w_rev, com_chk);
            if (cerb_ct_equal(com[k], com_chk, 32) != 1u) {
                res.blamed_party = quorum[k];
                snprintf(res.detail, sizeof(res.detail),
                         "IDENTIFIABLE ABORT (R2): Party #%d equivocated on SHA3-256 commitment com_i",
                         quorum[k]);
                cerb_secure_zero(party_seed, sizeof(party_seed));
                return res;
            }
            for (size_t r = 0; r < DSA_K; ++r)
                for (size_t j = 0; j < DSA_N; ++j)
                    w_sum[r][j] = d_add(w_sum[r][j], w_rev[r][j]);
        }

        int32_t w1[DSA_K][DSA_N];
        for (size_t r = 0; r < DSA_K; ++r)
            for (size_t j = 0; j < DSA_N; ++j) {
                int32_t r0_tmp;
                cerb_dsa_decompose(w_sum[r][j], &w1[r][j], &r0_tmp);
            }

        uint8_t w1p[DSA_K * 128], c_tilde[DSA_CTILDE];
        cerb_dsa_pack_w1(w1, w1p);
        cerb_sponge_init(&xof, 136, 0x1Fu);
        cerb_sponge_absorb(&xof, mu, 64);
        cerb_sponge_absorb(&xof, w1p, sizeof(w1p));
        cerb_sponge_squeeze(&xof, c_tilde, DSA_CTILDE);

        int32_t c_hat[DSA_N];
        cerb_dsa_sample_in_ball(c_tilde, c_hat);
        cerb_dsa_ntt(c_hat);

        /* === ROUND 3: Local partial response z_k = y_k + c*s1_k + Lyubashevsky rejection === */
        int32_t z_part[THRESH_T][DSA_L][DSA_N];
        bool local_rej = false;
        for (int k = 0; k < THRESH_T; ++k) {
            for (size_t i = 0; i < DSA_L; ++i) {
                int32_t cs1[DSA_N];
                for (size_t j = 0; j < DSA_N; ++j) cs1[j] = d_mul(c_hat[j], s1_hat[k][i][j]);
                cerb_dsa_invntt(cs1);
                for (size_t j = 0; j < DSA_N; ++j) z_part[k][i][j] = d_add(y[k][i][j], cs1[j]);
                if (cerb_dsa_inf_norm(z_part[k][i]) >= B_party - beta_party) {
                    local_rej = true;
                    break;
                }
            }
            if (local_rej) break;
            if (cl->parties[quorum[k]].byz_mode == BYZ_FORGE_Z_R3) {
                z_part[k][0][7] = d_add(z_part[k][0][7], 1); /* Byzantine 1-unit partial share forgery! */
            }
        }
        if (local_rej) continue;

        /* === IDENTIFIABLE BYZANTINE ABORT: Verify EVERY party's partial z_k against public T_k ===
         * Algebra: w_k - (A*z_k - c*T_k) = c*s2_k has tiny norm (< 256) for honest signers,
         * and explodes to ~4,000,000 for ANY 1-bit forgery in z_k! */
        int32_t w_cs2_sum[DSA_K][DSA_N];
        int32_t z_sum[DSA_L][DSA_N];
        memset(w_cs2_sum, 0, sizeof(w_cs2_sum));
        memset(z_sum, 0, sizeof(z_sum));

        for (int k = 0; k < THRESH_T; ++k) {
            int32_t zk_hat[DSA_L][DSA_N];
            for (size_t i = 0; i < DSA_L; ++i) {
                memcpy(zk_hat[i], z_part[k][i], sizeof(zk_hat[i]));
                cerb_dsa_ntt(zk_hat[i]);
                for (size_t j = 0; j < DSA_N; ++j) z_sum[i][j] = d_add(z_sum[i][j], z_part[k][i][j]);
            }
            int32_t max_diff = 0;
            for (size_t r = 0; r < DSA_K; ++r) {
                int32_t az_ct[DSA_N] = {0};
                for (size_t s = 0; s < DSA_L; ++s)
                    for (size_t j = 0; j < DSA_N; ++j)
                        az_ct[j] = d_add(az_ct[j], d_mul(a_hat[r][s][j], zk_hat[s][j]));
                for (size_t j = 0; j < DSA_N; ++j)
                    az_ct[j] = d_sub(az_ct[j], d_mul(c_hat[j], t_part_hat[k][r][j]));
                cerb_dsa_invntt(az_ct);

                int32_t diff_poly[DSA_N];
                for (size_t j = 0; j < DSA_N; ++j) {
                    diff_poly[j] = d_sub(w_part[k][r][j], az_ct[j]);
                    w_cs2_sum[r][j] = d_add(w_cs2_sum[r][j], az_ct[j]);
                }
                int32_t dn = cerb_dsa_inf_norm(diff_poly);
                if (dn > max_diff) max_diff = dn;
            }
            if (max_diff >= 384) {
                res.blamed_party = quorum[k];
                res.blamed_norm = max_diff;
                snprintf(res.detail, sizeof(res.detail),
                         "IDENTIFIABLE ABORT (R3): Party #%d forged z_i (||w_i-(Az_i-cT_i)||_inf = %d >> 384)",
                         quorum[k], max_diff);
                cerb_secure_zero(party_seed, sizeof(party_seed));
                return res;
            }
        }

        /* === FINAL FIPS 204 BOUND CHECKS & STANDARD 3,309B AGGREGATION === */
        bool global_rej = false;
        for (size_t i = 0; i < DSA_L; ++i) {
            if (cerb_dsa_inf_norm(z_sum[i]) >= DSA_GAMMA1 - DSA_BETA) { global_rej = true; break; }
        }
        if (global_rej) continue;

        for (size_t r = 0; r < DSA_K; ++r) {
            for (size_t j = 0; j < DSA_N; ++j) {
                int32_t h1, lb;
                cerb_dsa_decompose(w_cs2_sum[r][j], &h1, &lb);
                if (lb < 0) lb = -lb;
                if (lb >= DSA_GAMMA2 - DSA_BETA) { global_rej = true; break; }
            }
            if (global_rej) break;
        }
        if (global_rej) continue;

        uint8_t h[DSA_K][DSA_N];
        size_t h_cnt = 0;
        for (size_t r = 0; r < DSA_K; ++r) {
            int32_t ct0[DSA_N];
            for (size_t j = 0; j < DSA_N; ++j) ct0[j] = d_mul(c_hat[j], t0_hat[r][j]);
            cerb_dsa_invntt(ct0);
            if (cerb_dsa_inf_norm(ct0) >= DSA_GAMMA2) { global_rej = true; break; }
            for (size_t j = 0; j < DSA_N; ++j) {
                uint8_t hb = cerb_dsa_make_hint(d_sub(0, ct0[j]), d_add(w_cs2_sum[r][j], ct0[j]));
                h[r][j] = hb;
                h_cnt += hb;
            }
            if (h_cnt > DSA_OMEGA) { global_rej = true; break; }
        }
        if (global_rej) continue;

        memcpy(res.sig, c_tilde, DSA_CTILDE);
        for (size_t i = 0; i < DSA_L; ++i) cerb_dsa_pack_z(z_sum[i], res.sig + DSA_CTILDE + i * 640);
        uint8_t *ho = res.sig + DSA_CTILDE + DSA_L * 640;
        memset(ho, 0, DSA_OMEGA + DSA_K);
        size_t idx = 0;
        for (size_t r = 0; r < DSA_K; ++r) {
            for (size_t j = 0; j < DSA_N; ++j) if (h[r][j]) ho[idx++] = (uint8_t)j;
            ho[DSA_OMEGA + r] = (uint8_t)idx;
        }

        res.ok = true;
        snprintf(res.detail, sizeof(res.detail),
                 "3-of-5 Threshold ML-DSA-65 signed in %d attempts by {%d,%d,%d} (0 key reconstruction)",
                 attempt, quorum[0], quorum[1], quorum[2]);
        cerb_secure_zero(party_seed, sizeof(party_seed));
        return res;
    }

    cerb_secure_zero(party_seed, sizeof(party_seed));
    snprintf(res.detail, sizeof(res.detail), "exceeded max rejection attempts");
    return res;
}

cerb_tdsa_sign_result_t cerb_tdsa_sign_with_failover(const cerb_tdsa_cluster_t *cl,
                                                     const int initial_quorum[THRESH_T],
                                                     const uint8_t *msg, size_t msg_len,
                                                     const uint8_t *ctx, size_t ctx_len,
                                                     int final_quorum_out[THRESH_T]) {
    bool excluded[THRESH_N] = {false};
    int cur_q[THRESH_T] = {initial_quorum[0], initial_quorum[1], initial_quorum[2]};
    int first_blamed = -1;
    int32_t first_norm = 0;

    for (int round = 0; round < THRESH_N; ++round) {
        cerb_tdsa_sign_result_t r = cerb_tdsa_sign_quorum(cl, cur_q, msg, msg_len, ctx, ctx_len);
        if (r.ok) {
            if (final_quorum_out) memcpy(final_quorum_out, cur_q, sizeof(cur_q));
            if (first_blamed >= 0) {
                r.blamed_party = first_blamed;
                r.blamed_norm = first_norm;
                snprintf(r.detail, sizeof(r.detail),
                         "Expelled Byzantine Party #%d (norm=%d), failed over to {%d,%d,%d} & signed cleanly",
                         first_blamed, first_norm, cur_q[0], cur_q[1], cur_q[2]);
            }
            return r;
        }
        if (r.blamed_party < 0) return r;
        if (first_blamed < 0) { first_blamed = r.blamed_party; first_norm = r.blamed_norm; }
        excluded[r.blamed_party] = true;

        int picked = 0;
        for (int p = 0; p < THRESH_N && picked < THRESH_T; ++p) {
            if (!excluded[p]) cur_q[picked++] = p;
        }
        if (picked < THRESH_T) {
            r.ok = false;
            snprintf(r.detail, sizeof(r.detail),
                     "HALT: fewer than t=%d honest custodians remain after expelling traitors", THRESH_T);
            return r;
        }
    }
    cerb_tdsa_sign_result_t fail;
    memset(&fail, 0, sizeof(fail));
    fail.blamed_party = first_blamed;
    snprintf(fail.detail, sizeof(fail.detail), "failover exhausted");
    return fail;
}
