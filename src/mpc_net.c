#include "cerberus/cerberus.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* Wire MPC opcodes: [1B op][4B be32 payload_len][payload] */
enum {
    OP_DSA_ROUND1  = 0x11, /* Req: [4B attempt][10B owner_pid] -> Resp: [32B com] */
    OP_DSA_ROUND2  = 0x12, /* Req: [4B attempt] -> Resp: [DSA_K*DSA_N*4B w_part] */
    OP_DSA_ROUND3  = 0x13, /* Req: [4B attempt][48B c_tilde] -> Resp: [1B ok][DSA_L*DSA_N*4B z_part] */
    OP_KEM_PARTIAL = 0x21, /* Req: [10B owner_pid][1088B ct] -> Resp: [KEM_N*2B partial] */
    OP_SHUTDOWN    = 0xFF
};

static inline void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

static inline uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static bool send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (n <= 0) return false;
        off += (size_t)n;
    }
    return true;
}

static bool recv_all(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = recv(fd, p + off, len - off, 0);
        if (n <= 0) return false;
        off += (size_t)n;
    }
    return true;
}

static bool send_msg(int fd, uint8_t op, const void *payload, uint32_t len) {
    uint8_t hdr[5];
    hdr[0] = op;
    put_be32(hdr + 1, len);
    if (!send_all(fd, hdr, 5)) return false;
    if (len > 0 && !send_all(fd, payload, len)) return false;
    return true;
}

static bool recv_msg(int fd, uint8_t *op, void *buf, uint32_t cap, uint32_t *len_out) {
    uint8_t hdr[5];
    if (!recv_all(fd, hdr, 5)) return false;
    *op = hdr[0];
    uint32_t len = get_be32(hdr + 1);
    if (len > cap) return false;
    if (len > 0 && !recv_all(fd, buf, len)) return false;
    *len_out = len;
    return true;
}

static int listen_loopback(uint16_t *port_out) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(fd, 8) != 0) {
        close(fd);
        return -1;
    }
    socklen_t sl = sizeof(a);
    getsockname(fd, (struct sockaddr *)&a, &sl);
    *port_out = ntohs(a.sin_port);
    return fd;
}

static int connect_loopback(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int nd = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nd, sizeof(nd));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* ---- Local math helpers for independent node threads ---- */
static inline int32_t d_add(int32_t a, int32_t b) { int32_t s = a + b; return s >= DSA_Q ? s - DSA_Q : s; }
static inline int32_t d_sub(int32_t a, int32_t b) { int32_t d = a - b; return d < 0 ? d + DSA_Q : d; }
static inline int32_t d_mul(int32_t a, int32_t b) { return (int32_t)(((int64_t)a * (int64_t)b) % DSA_Q); }
static inline int32_t d_mod(int64_t x) { int64_t r = x % DSA_Q; return (int32_t)(r < 0 ? r + DSA_Q : r); }

static void sample_mask_net(const uint8_t seed[32], uint32_t ctr, int32_t bound, int32_t y[DSA_N]) {
    cerb_sponge_t xof;
    cerb_sponge_init(&xof, 136, 0x1Fu);
    cerb_sponge_absorb(&xof, seed, 32);
    uint8_t b4[4] = {(uint8_t)ctr, (uint8_t)(ctr >> 8), (uint8_t)(ctr >> 16), (uint8_t)(ctr >> 24)};
    cerb_sponge_absorb(&xof, b4, 4);
    uint32_t span = (uint32_t)(2 * bound + 1);
    uint32_t lim = (0xFFFFFFu / span) * span;
    size_t j = 0;
    uint8_t b[3];
    while (j < DSA_N) {
        cerb_sponge_squeeze(&xof, b, 3);
        uint32_t v = (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16);
        if (v < lim) y[j++] = d_mod((int32_t)(v % span) - bound);
    }
}

static void net_commit_w(uint32_t epoch, uint32_t attempt, int pid,
                         int32_t w[DSA_K][DSA_N], uint8_t out[32]) {
    cerb_sponge_t sp;
    cerb_sponge_init(&sp, 136, 0x06u);
    const char *dom = "CERBERUS-TCP-R1";
    cerb_sponge_absorb(&sp, (const uint8_t *)dom, strlen(dom));
    uint8_t meta[12];
    for (int i = 0; i < 4; ++i) {
        meta[i]     = (uint8_t)(epoch >> (8 * i));
        meta[4 + i] = (uint8_t)(attempt >> (8 * i));
        meta[8 + i] = (uint8_t)(pid >> (8 * i));
    }
    cerb_sponge_absorb(&sp, meta, 12);
    cerb_sponge_absorb(&sp, (const uint8_t *)w, sizeof(int32_t) * DSA_K * DSA_N);
    cerb_sponge_squeeze(&sp, out, 32);
}

/* ==================== 5-NODE LIVE TCP THRESHOLD ML-DSA-65 SERVER ==================== */
typedef struct {
    int listen_fd;
    const cerb_tdsa_party_t *party;
} dsa_node_arg_t;

static void *dsa_node_thread(void *arg) {
    dsa_node_arg_t *na = (dsa_node_arg_t *)arg;
    const cerb_tdsa_party_t *p = na->party;

    int32_t a_hat[DSA_K][DSA_L][DSA_N];
    cerb_dsa_expand_a(p->rho, a_hat);
    uint8_t local_seed[32];
    (void)cerb_os_random(local_seed, 32);

    /* Per-connection session state held strictly inside this node thread (ZERO key sharing!) */
    int32_t cur_s1_hat[DSA_L][DSA_N];
    int32_t cur_y[DSA_L][DSA_N];
    int32_t cur_w[DSA_K][DSA_N];
    uint32_t cur_attempt = 0;

    bool running = true;
    while (running) {
        int cfd = accept(na->listen_fd, NULL, NULL);
        if (cfd < 0) break;
        int nd = 1;
        setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &nd, sizeof(nd));
        for (;;) {
            uint8_t op = 0;
            uint8_t req[256];
            uint32_t rlen = 0;
            if (!recv_msg(cfd, &op, req, sizeof(req), &rlen)) break;

            if (op == OP_SHUTDOWN) {
                running = false;
                break;
            } else if (op == OP_DSA_ROUND1 && rlen == 14) {
                cur_attempt = get_be32(req);
                memset(cur_s1_hat, 0, sizeof(cur_s1_hat));
                for (int u = 0; u < THRESH_SUBSHARES; ++u) {
                    if ((int)req[4 + u] == (int)p->party_id && p->has_sub[u]) {
                        for (size_t i = 0; i < DSA_L; ++i)
                            for (size_t j = 0; j < DSA_N; ++j)
                                cur_s1_hat[i][j] = d_add(cur_s1_hat[i][j], p->subs[u].s1[i][j]);
                    }
                }
                for (size_t i = 0; i < DSA_L; ++i) cerb_dsa_ntt(cur_s1_hat[i]);

                int32_t y_hat[DSA_L][DSA_N];
                for (size_t i = 0; i < DSA_L; ++i) {
                    sample_mask_net(local_seed, cur_attempt * 8u + (uint32_t)i, 174600, cur_y[i]);
                    memcpy(y_hat[i], cur_y[i], sizeof(cur_y[i]));
                    cerb_dsa_ntt(y_hat[i]);
                }
                for (size_t r = 0; r < DSA_K; ++r) {
                    memset(cur_w[r], 0, sizeof(cur_w[r]));
                    for (size_t s = 0; s < DSA_L; ++s)
                        for (size_t j = 0; j < DSA_N; ++j)
                            cur_w[r][j] = d_add(cur_w[r][j], d_mul(a_hat[r][s][j], y_hat[s][j]));
                    cerb_dsa_invntt(cur_w[r]);
                }
                uint8_t com[32];
                net_commit_w(p->epoch, cur_attempt, p->party_id, cur_w, com);
                if (!send_msg(cfd, OP_DSA_ROUND1, com, 32)) break;
            } else if (op == OP_DSA_ROUND2 && rlen == 4) {
                int32_t w_send[DSA_K][DSA_N];
                memcpy(w_send, cur_w, sizeof(w_send));
                if (p->byz_mode == BYZ_EQUIVOCATE_R2) w_send[0][0] = d_add(w_send[0][0], 1);
                if (!send_msg(cfd, OP_DSA_ROUND2, w_send, sizeof(w_send))) break;
            } else if (op == OP_DSA_ROUND3 && rlen == 4 + DSA_CTILDE) {
                int32_t c_hat[DSA_N];
                cerb_dsa_sample_in_ball(req + 4, c_hat);
                cerb_dsa_ntt(c_hat);

                struct { uint8_t ok; int32_t z[DSA_L][DSA_N]; } resp;
                resp.ok = 1;
                for (size_t i = 0; i < DSA_L; ++i) {
                    int32_t cs1[DSA_N];
                    for (size_t j = 0; j < DSA_N; ++j) cs1[j] = d_mul(c_hat[j], cur_s1_hat[i][j]);
                    cerb_dsa_invntt(cs1);
                    for (size_t j = 0; j < DSA_N; ++j) resp.z[i][j] = d_add(cur_y[i][j], cs1[j]);
                    if (cerb_dsa_inf_norm(resp.z[i]) >= 174600 - 96) {
                        resp.ok = 0;
                        break;
                    }
                }
                if (resp.ok && p->byz_mode == BYZ_FORGE_Z_R3) {
                    resp.z[0][3] = d_add(resp.z[0][3], 1);
                }
                if (!send_msg(cfd, OP_DSA_ROUND3, &resp, sizeof(resp))) break;
            }
        }
        close(cfd);
    }
    cerb_secure_zero(local_seed, sizeof(local_seed));
    cerb_secure_zero(cur_s1_hat, sizeof(cur_s1_hat));
    cerb_secure_zero(cur_y, sizeof(cur_y));
    close(na->listen_fd);
    return NULL;
}

cerb_mpc_net_dsa_res_t cerb_mpc_tcp_threshold_sign(const cerb_tdsa_cluster_t *cl,
                                                   const int initial_quorum[THRESH_T],
                                                   const uint8_t *msg, size_t msg_len) {
    cerb_mpc_net_dsa_res_t out;
    memset(&out, 0, sizeof(out));
    out.blamed_party = -1;

    uint16_t ports[THRESH_N] = {0};
    dsa_node_arg_t args[THRESH_N];
    pthread_t th[THRESH_N];

    for (int i = 0; i < THRESH_N; ++i) {
        args[i].listen_fd = listen_loopback(&ports[i]);
        args[i].party = &cl->parties[i];
        if (args[i].listen_fd < 0 || pthread_create(&th[i], NULL, dsa_node_thread, &args[i]) != 0) {
            snprintf(out.detail, sizeof(out.detail), "failed to start 5-node TCP MPC cluster");
            return out;
        }
    }

    int32_t a_hat[DSA_K][DSA_L][DSA_N];
    cerb_dsa_expand_a(cl->parties[0].rho, a_hat);
    int32_t t0_hat[DSA_K][DSA_N];
    memcpy(t0_hat, cl->parties[0].t0, sizeof(t0_hat));
    for (size_t r = 0; r < DSA_K; ++r) cerb_dsa_ntt(t0_hat[r]);

    uint8_t tr[64], mu[64];
    cerb_shake256(cl->pk, DSA_PKBYTES, tr, 64);
    cerb_sponge_t xof;
    cerb_sponge_init(&xof, 136, 0x1Fu);
    cerb_sponge_absorb(&xof, tr, 64);
    uint8_t pref[2] = {0x00u, 0x00u};
    cerb_sponge_absorb(&xof, pref, 2);
    if (msg_len > 0) cerb_sponge_absorb(&xof, msg, msg_len);
    cerb_sponge_squeeze(&xof, mu, 64);

    bool excluded[THRESH_N] = {false};
    int cur_q[THRESH_T] = {initial_quorum[0], initial_quorum[1], initial_quorum[2]};
    int first_blamed = -1;

    for (int failover = 0; failover < THRESH_N && !out.ok; ++failover) {
        int fds[THRESH_T] = {-1, -1, -1};
        bool conn_ok = true;
        for (int k = 0; k < THRESH_T; ++k) {
            fds[k] = connect_loopback(ports[cur_q[k]]);
            if (fds[k] < 0) conn_ok = false;
        }
        if (!conn_ok) {
            for (int k = 0; k < THRESH_T; ++k) if (fds[k] >= 0) close(fds[k]);
            break;
        }

        int owner_slot[THRESH_SUBSHARES];
        cerb_rss_assign_quorum(cur_q, owner_slot);
        uint8_t owner_pid_b[THRESH_SUBSHARES];
        int32_t t_part_hat[THRESH_T][DSA_K][DSA_N];
        memset(t_part_hat, 0, sizeof(t_part_hat));
        for (int u = 0; u < THRESH_SUBSHARES; ++u) {
            owner_pid_b[u] = (uint8_t)cur_q[owner_slot[u]];
            for (size_t r = 0; r < DSA_K; ++r)
                for (size_t j = 0; j < DSA_N; ++j)
                    t_part_hat[owner_slot[u]][r][j] =
                        d_add(t_part_hat[owner_slot[u]][r][j], cl->parties[0].all_t_pub[u][r][j]);
        }
        for (int k = 0; k < THRESH_T; ++k)
            for (size_t r = 0; r < DSA_K; ++r)
                cerb_dsa_ntt(t_part_hat[k][r]);

        int blamed_this_round = -1;
        for (uint32_t attempt = 1; attempt <= 2048; ++attempt) {
            out.attempts++;
            uint8_t com[THRESH_T][32];
            uint8_t r1_req[14];
            put_be32(r1_req, attempt);
            memcpy(r1_req + 4, owner_pid_b, THRESH_SUBSHARES);

            /* TCP Round 1: Gather commitments */
            for (int k = 0; k < THRESH_T; ++k) {
                uint8_t rop = 0; uint32_t rlen = 0;
                send_msg(fds[k], OP_DSA_ROUND1, r1_req, 14);
                recv_msg(fds[k], &rop, com[k], 32, &rlen);
            }

            /* TCP Round 2: Gather w_k & verify commitments */
            int32_t w_part[THRESH_T][DSA_K][DSA_N];
            int32_t w_sum[DSA_K][DSA_N];
            memset(w_sum, 0, sizeof(w_sum));
            uint8_t r2_req[4]; put_be32(r2_req, attempt);
            for (int k = 0; k < THRESH_T; ++k) {
                uint8_t rop = 0; uint32_t rlen = 0;
                send_msg(fds[k], OP_DSA_ROUND2, r2_req, 4);
                recv_msg(fds[k], &rop, w_part[k], sizeof(w_part[k]), &rlen);
                uint8_t chk[32];
                net_commit_w(cl->epoch, attempt, cur_q[k], w_part[k], chk);
                if (cerb_ct_equal(com[k], chk, 32) != 1u) {
                    blamed_this_round = cur_q[k];
                    break;
                }
                for (size_t r = 0; r < DSA_K; ++r)
                    for (size_t j = 0; j < DSA_N; ++j)
                        w_sum[r][j] = d_add(w_sum[r][j], w_part[k][r][j]);
            }
            if (blamed_this_round >= 0) break;

            int32_t w1[DSA_K][DSA_N];
            for (size_t r = 0; r < DSA_K; ++r)
                for (size_t j = 0; j < DSA_N; ++j) {
                    int32_t r0_t;
                    cerb_dsa_decompose(w_sum[r][j], &w1[r][j], &r0_t);
                }
            uint8_t w1p[DSA_K * 128], c_tilde[DSA_CTILDE];
            cerb_dsa_pack_w1(w1, w1p);
            cerb_sponge_init(&xof, 136, 0x1Fu);
            cerb_sponge_absorb(&xof, mu, 64);
            cerb_sponge_absorb(&xof, w1p, sizeof(w1p));
            cerb_sponge_squeeze(&xof, c_tilde, DSA_CTILDE);

            /* TCP Round 3: Send shared challenge c_tilde, collect partial z_k */
            uint8_t r3_req[4 + DSA_CTILDE];
            put_be32(r3_req, attempt);
            memcpy(r3_req + 4, c_tilde, DSA_CTILDE);

            struct { uint8_t ok; int32_t z[DSA_L][DSA_N]; } resp[THRESH_T];
            bool local_rej = false;
            for (int k = 0; k < THRESH_T; ++k) {
                uint8_t rop = 0; uint32_t rlen = 0;
                send_msg(fds[k], OP_DSA_ROUND3, r3_req, sizeof(r3_req));
                recv_msg(fds[k], &rop, &resp[k], sizeof(resp[k]), &rlen);
                if (!resp[k].ok) local_rej = true;
            }
            if (local_rej) continue;

            int32_t c_hat[DSA_N];
            cerb_dsa_sample_in_ball(c_tilde, c_hat);
            cerb_dsa_ntt(c_hat);

            /* Identifiable Byzantine Abort over TCP */
            int32_t w_cs2_sum[DSA_K][DSA_N], z_sum[DSA_L][DSA_N];
            memset(w_cs2_sum, 0, sizeof(w_cs2_sum));
            memset(z_sum, 0, sizeof(z_sum));
            for (int k = 0; k < THRESH_T; ++k) {
                int32_t zk_hat[DSA_L][DSA_N];
                for (size_t i = 0; i < DSA_L; ++i) {
                    memcpy(zk_hat[i], resp[k].z[i], sizeof(zk_hat[i]));
                    cerb_dsa_ntt(zk_hat[i]);
                    for (size_t j = 0; j < DSA_N; ++j) z_sum[i][j] = d_add(z_sum[i][j], resp[k].z[i][j]);
                }
                int32_t mx = 0;
                for (size_t r = 0; r < DSA_K; ++r) {
                    int32_t az_ct[DSA_N] = {0};
                    for (size_t s = 0; s < DSA_L; ++s)
                        for (size_t j = 0; j < DSA_N; ++j)
                            az_ct[j] = d_add(az_ct[j], d_mul(a_hat[r][s][j], zk_hat[s][j]));
                    for (size_t j = 0; j < DSA_N; ++j)
                        az_ct[j] = d_sub(az_ct[j], d_mul(c_hat[j], t_part_hat[k][r][j]));
                    cerb_dsa_invntt(az_ct);
                    int32_t dp[DSA_N];
                    for (size_t j = 0; j < DSA_N; ++j) {
                        dp[j] = d_sub(w_part[k][r][j], az_ct[j]);
                        w_cs2_sum[r][j] = d_add(w_cs2_sum[r][j], az_ct[j]);
                    }
                    int32_t dn = cerb_dsa_inf_norm(dp);
                    if (dn > mx) mx = dn;
                }
                if (mx >= 384) {
                    blamed_this_round = cur_q[k];
                    break;
                }
            }
            if (blamed_this_round >= 0) break;

            bool global_rej = false;
            for (size_t i = 0; i < DSA_L; ++i)
                if (cerb_dsa_inf_norm(z_sum[i]) >= DSA_GAMMA1 - DSA_BETA) { global_rej = true; break; }
            if (global_rej) continue;
            for (size_t r = 0; r < DSA_K && !global_rej; ++r)
                for (size_t j = 0; j < DSA_N; ++j) {
                    int32_t h1, lb;
                    cerb_dsa_decompose(w_cs2_sum[r][j], &h1, &lb);
                    if (lb < 0) lb = -lb;
                    if (lb >= DSA_GAMMA2 - DSA_BETA) { global_rej = true; break; }
                }
            if (global_rej) continue;

            uint8_t h[DSA_K][DSA_N];
            size_t h_cnt = 0;
            for (size_t r = 0; r < DSA_K && !global_rej; ++r) {
                int32_t ct0[DSA_N];
                for (size_t j = 0; j < DSA_N; ++j) ct0[j] = d_mul(c_hat[j], t0_hat[r][j]);
                cerb_dsa_invntt(ct0);
                if (cerb_dsa_inf_norm(ct0) >= DSA_GAMMA2) { global_rej = true; break; }
                for (size_t j = 0; j < DSA_N; ++j) {
                    uint8_t hb = cerb_dsa_make_hint(d_sub(0, ct0[j]), d_add(w_cs2_sum[r][j], ct0[j]));
                    h[r][j] = hb; h_cnt += hb;
                }
                if (h_cnt > DSA_OMEGA) { global_rej = true; break; }
            }
            if (global_rej) continue;

            memcpy(out.sig, c_tilde, DSA_CTILDE);
            for (size_t i = 0; i < DSA_L; ++i) cerb_dsa_pack_z(z_sum[i], out.sig + DSA_CTILDE + i * 640);
            uint8_t *ho = out.sig + DSA_CTILDE + DSA_L * 640;
            memset(ho, 0, DSA_OMEGA + DSA_K);
            size_t idx = 0;
            for (size_t r = 0; r < DSA_K; ++r) {
                for (size_t j = 0; j < DSA_N; ++j) if (h[r][j]) ho[idx++] = (uint8_t)j;
                ho[DSA_OMEGA + r] = (uint8_t)idx;
            }
            out.ok = true;
            out.blamed_party = first_blamed;
            memcpy(out.final_quorum, cur_q, sizeof(cur_q));
            if (first_blamed >= 0) {
                snprintf(out.detail, sizeof(out.detail),
                         "Live 5-node TCP MPC expelled traitor #%d, failed over to {%d,%d,%d} & signed",
                         first_blamed, cur_q[0], cur_q[1], cur_q[2]);
            } else {
                snprintf(out.detail, sizeof(out.detail),
                         "Live 5-node TCP MPC signed ML-DSA-65 over 3 TCP sockets ({%d,%d,%d})",
                         cur_q[0], cur_q[1], cur_q[2]);
            }
            break;
        }

        for (int k = 0; k < THRESH_T; ++k) close(fds[k]);

        if (!out.ok && blamed_this_round >= 0) {
            if (first_blamed < 0) first_blamed = blamed_this_round;
            excluded[blamed_this_round] = true;
            int picked = 0;
            for (int p = 0; p < THRESH_N && picked < THRESH_T; ++p)
                if (!excluded[p]) cur_q[picked++] = p;
            if (picked < THRESH_T) break;
        } else {
            break;
        }
    }

    for (int i = 0; i < THRESH_N; ++i) {
        int sfd = connect_loopback(ports[i]);
        if (sfd >= 0) { send_msg(sfd, OP_SHUTDOWN, NULL, 0); close(sfd); }
        pthread_join(th[i], NULL);
    }
    return out;
}

/* ==================== 5-NODE LIVE TCP THRESHOLD ML-KEM-768 SERVER ==================== */
typedef struct {
    int listen_fd;
    const cerb_tkem_party_t *party;
} kem_node_arg_t;

static void *kem_node_thread(void *arg) {
    kem_node_arg_t *na = (kem_node_arg_t *)arg;
    bool running = true;
    while (running) {
        int cfd = accept(na->listen_fd, NULL, NULL);
        if (cfd < 0) break;
        int nd = 1;
        setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &nd, sizeof(nd));
        uint8_t op = 0;
        uint8_t req[THRESH_SUBSHARES + KEM_CTBYTES];
        uint32_t rlen = 0;
        if (recv_msg(cfd, &op, req, sizeof(req), &rlen)) {
            if (op == OP_SHUTDOWN) {
                running = false;
            } else if (op == OP_KEM_PARTIAL && rlen == THRESH_SUBSHARES + KEM_CTBYTES) {
                int owner_pid[THRESH_SUBSHARES];
                for (int u = 0; u < THRESH_SUBSHARES; ++u) owner_pid[u] = req[u];
                int16_t u_poly[KEM_K][KEM_N], v_poly[KEM_N], part[KEM_N];
                cerb_kem_decode_ct(req + THRESH_SUBSHARES, u_poly, v_poly);
                for (size_t i = 0; i < KEM_K; ++i) cerb_kem_ntt(u_poly[i]);
                cerb_tkem_party_partial(na->party, owner_pid, u_poly, part);
                send_msg(cfd, OP_KEM_PARTIAL, part, sizeof(part));
            }
        }
        close(cfd);
    }
    close(na->listen_fd);
    return NULL;
}

static bool tcp_try_kem_quorum(const cerb_tkem_cluster_t *cl, const uint16_t ports[THRESH_N],
                               const int quorum[THRESH_T], const uint8_t ct[KEM_CTBYTES],
                               uint8_t ss_out[KEM_SSBYTES]) {
    int owner_slot[THRESH_SUBSHARES];
    cerb_rss_assign_quorum(quorum, owner_slot);
    uint8_t req[THRESH_SUBSHARES + KEM_CTBYTES];
    for (int u = 0; u < THRESH_SUBSHARES; ++u) req[u] = (uint8_t)quorum[owner_slot[u]];
    memcpy(req + THRESH_SUBSHARES, ct, KEM_CTBYTES);

    int16_t p_sum[KEM_N] = {0};
    for (int k = 0; k < THRESH_T; ++k) {
        int fd = connect_loopback(ports[quorum[k]]);
        if (fd < 0) return false;
        send_msg(fd, OP_KEM_PARTIAL, req, sizeof(req));
        uint8_t rop = 0; uint32_t rlen = 0;
        int16_t part[KEM_N];
        bool ok = recv_msg(fd, &rop, part, sizeof(part), &rlen) && rlen == sizeof(part);
        close(fd);
        if (!ok) return false;
        for (size_t c = 0; c < KEM_N; ++c) {
            int32_t s = (int32_t)p_sum[c] + (int32_t)part[c];
            p_sum[c] = (int16_t)(s >= KEM_Q ? s - KEM_Q : s);
        }
    }

    int16_t u_poly[KEM_K][KEM_N], v_poly[KEM_N];
    cerb_kem_decode_ct(ct, u_poly, v_poly);
    uint8_t m_prime[32];
    memset(m_prime, 0, sizeof(m_prime));
    for (size_t c = 0; c < KEM_N; ++c) {
        int32_t w = (int32_t)v_poly[c] - (int32_t)p_sum[c];
        if (w < 0) w += KEM_Q;
        uint64_t bit = (((uint64_t)(uint32_t)w << 1) + (KEM_Q / 2u)) / KEM_Q;
        if (bit & 1ULL) m_prime[c >> 3] |= (uint8_t)(1u << (c & 7u));
    }

    uint8_t mh[64], kr[64], c_prime[KEM_CTBYTES];
    memcpy(mh, m_prime, 32);
    memcpy(mh + 32, cl->parties[0].h_ek, 32);
    cerb_sha3_512(mh, 64, kr);
    cerb_kem_kpke_encrypt(cl->ek, m_prime, kr + 32, c_prime);
    bool match = (cerb_ct_equal(ct, c_prime, KEM_CTBYTES) == 1u);
    if (match) memcpy(ss_out, kr, 32);
    cerb_secure_zero(m_prime, sizeof(m_prime));
    cerb_secure_zero(kr, sizeof(kr));
    return match;
}

cerb_mpc_net_kem_res_t cerb_mpc_tcp_threshold_decaps(const cerb_tkem_cluster_t *cl,
                                                     const int initial_quorum[THRESH_T],
                                                     const uint8_t ct[KEM_CTBYTES]) {
    cerb_mpc_net_kem_res_t out;
    memset(&out, 0, sizeof(out));
    out.blamed_party = -1;

    uint16_t ports[THRESH_N] = {0};
    kem_node_arg_t args[THRESH_N];
    pthread_t th[THRESH_N];
    for (int i = 0; i < THRESH_N; ++i) {
        args[i].listen_fd = listen_loopback(&ports[i]);
        args[i].party = &cl->parties[i];
        if (args[i].listen_fd < 0 || pthread_create(&th[i], NULL, kem_node_thread, &args[i]) != 0) {
            snprintf(out.detail, sizeof(out.detail), "failed to start 5-node KEM TCP cluster");
            return out;
        }
    }

    if (tcp_try_kem_quorum(cl, ports, initial_quorum, ct, out.ss)) {
        out.ok = true;
        snprintf(out.detail, sizeof(out.detail),
                 "Live 5-node TCP Threshold ML-KEM-768 decapsulated cleanly by {%d,%d,%d}",
                 initial_quorum[0], initial_quorum[1], initial_quorum[2]);
    } else {
        for (int drop = 0; drop < THRESH_T && !out.ok; ++drop) {
            int suspect = initial_quorum[drop];
            for (int b = 0; b < THRESH_N && !out.ok; ++b) {
                if (b == initial_quorum[0] || b == initial_quorum[1] || b == initial_quorum[2]) continue;
                int q[THRESH_T] = {initial_quorum[0], initial_quorum[1], initial_quorum[2]};
                q[drop] = b;
                for (int i = 0; i < THRESH_T; ++i)
                    for (int j = i + 1; j < THRESH_T; ++j)
                        if (q[j] < q[i]) { int tmp = q[i]; q[i] = q[j]; q[j] = tmp; }
                if (tcp_try_kem_quorum(cl, ports, q, ct, out.ss)) {
                    out.ok = true;
                    out.blamed_party = suspect;
                    snprintf(out.detail, sizeof(out.detail),
                             "Live TCP KEM expelled traitor #%d; honest {%d,%d,%d} recovered exact 32B secret",
                             suspect, q[0], q[1], q[2]);
                }
            }
        }
    }

    for (int i = 0; i < THRESH_N; ++i) {
        int sfd = connect_loopback(ports[i]);
        if (sfd >= 0) { send_msg(sfd, OP_SHUTDOWN, NULL, 0); close(sfd); }
        pthread_join(th[i], NULL);
    }
    return out;
}
