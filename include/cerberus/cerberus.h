#ifndef CERBERUS_PQ_H
#define CERBERUS_PQ_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CERBERUS_VERSION "1.0.0"

/* ---- FIPS 203 ML-KEM-768 constants ---- */
#define KEM_Q         3329
#define KEM_N         256
#define KEM_K         3
#define KEM_SEEDBYTES 64
#define KEM_EKBYTES   1184
#define KEM_DKBYTES   2400
#define KEM_CTBYTES   1088
#define KEM_SSBYTES   32
#define KEM_SPKI_LEN  (22 + KEM_EKBYTES)

/* ---- FIPS 204 ML-DSA-65 constants ---- */
#define DSA_Q          8380417
#define DSA_N          256
#define DSA_D          13
#define DSA_K          6
#define DSA_L          5
#define DSA_ETA        4
#define DSA_TAU        49
#define DSA_BETA       196
#define DSA_GAMMA1     524288
#define DSA_GAMMA2     261888
#define DSA_OMEGA      55
#define DSA_CTILDE     48
#define DSA_SEEDBYTES  32
#define DSA_PKBYTES    1952
#define DSA_SKBYTES    4032
#define DSA_SIGBYTES   3309
#define DSA_SPKI_LEN   (22 + DSA_PKBYTES)

/* ---- 3-of-5 Combinatorial Replicated Secret Sharing (RSS) constants ---- */
#define THRESH_N          5
#define THRESH_T          3
#define THRESH_SUBSHARES  10 /* C(5, 2) = 10 */

/* ---- Constant-time utilities & Keccak (FIPS 202) ---- */
void     cerb_secure_zero(void *ptr, size_t len);
uint8_t  cerb_ct_equal(const uint8_t *a, const uint8_t *b, size_t len);
void     cerb_ct_cmov(uint8_t *dst, const uint8_t *src, size_t len, uint8_t cond);
int      cerb_os_random(uint8_t *out, size_t len);
void     cerb_to_hex(const uint8_t *in, size_t len, char *out);
size_t   cerb_encode_pem(const char *label, const uint8_t *der, size_t der_len, char *out, size_t out_cap);
uint64_t cerb_rdtscp(void);

typedef struct {
    uint64_t st[25];
    uint8_t  buf[200];
    size_t   rate;
    size_t   pos;
    uint8_t  ds;
    bool     squeezing;
} cerb_sponge_t;

void cerb_sponge_init(cerb_sponge_t *s, size_t rate, uint8_t ds);
void cerb_sponge_absorb(cerb_sponge_t *s, const uint8_t *data, size_t len);
void cerb_sponge_squeeze(cerb_sponge_t *s, uint8_t *out, size_t len);
void cerb_sha3_256(const uint8_t *in, size_t len, uint8_t out[32]);
void cerb_sha3_512(const uint8_t *in, size_t len, uint8_t out[64]);
void cerb_shake128(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len);
void cerb_shake256(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len);

/* ---- Runtime-Dispatched 256-bit AVX2 / Scalar Montgomery NTT ---- */
bool cerb_cpu_has_avx2(void);
void cerb_kem_ntt_scalar(int16_t a[KEM_N]);
void cerb_kem_invntt_scalar(int16_t a[KEM_N]);
void cerb_kem_ntt_avx2(int16_t a[KEM_N]);
void cerb_kem_invntt_avx2(int16_t a[KEM_N]);
void cerb_kem_ntt(int16_t a[KEM_N]);
void cerb_kem_invntt(int16_t a[KEM_N]);

void cerb_dsa_ntt_scalar(int32_t a[DSA_N]);
void cerb_dsa_invntt_scalar(int32_t a[DSA_N]);
void cerb_dsa_ntt_avx2(int32_t a[DSA_N]);
void cerb_dsa_invntt_avx2(int32_t a[DSA_N]);
void cerb_dsa_ntt(int32_t a[DSA_N]);
void cerb_dsa_invntt(int32_t a[DSA_N]);

/* ---- Standard FIPS 203 ML-KEM-768 ---- */
bool cerb_kem_validate_ek(const uint8_t ek[KEM_EKBYTES]);
void cerb_kem_keygen_from_seed(const uint8_t seed[KEM_SEEDBYTES],
                               uint8_t ek[KEM_EKBYTES], uint8_t dk[KEM_DKBYTES]);
int  cerb_kem_keygen(uint8_t ek[KEM_EKBYTES], uint8_t dk[KEM_DKBYTES]);
bool cerb_kem_encaps_from_rand(const uint8_t ek[KEM_EKBYTES], const uint8_t m[32],
                               uint8_t ct[KEM_CTBYTES], uint8_t ss[KEM_SSBYTES]);
bool cerb_kem_encaps(const uint8_t ek[KEM_EKBYTES], uint8_t ct[KEM_CTBYTES], uint8_t ss[KEM_SSBYTES]);
void cerb_kem_decaps(const uint8_t dk[KEM_DKBYTES], const uint8_t ct[KEM_CTBYTES], uint8_t ss[KEM_SSBYTES]);
void cerb_kem_encode_spki(const uint8_t ek[KEM_EKBYTES], uint8_t der[KEM_SPKI_LEN]);
bool cerb_kem_decode_spki(const uint8_t *der, size_t len, uint8_t ek[KEM_EKBYTES]);

/* Internal KEM primitives reused by Threshold ML-KEM-768 */
void cerb_kem_sample_ntt(const uint8_t rho[32], uint8_t i_idx, uint8_t j_idx, int16_t a[KEM_N]);
void cerb_kem_basemul(const int16_t f[KEM_N], const int16_t g[KEM_N], int16_t h[KEM_N]);
void cerb_kem_encode12(const int16_t f[KEM_N], uint8_t out[384]);
bool cerb_kem_decode12(const uint8_t in[384], int16_t out[KEM_N], bool check_q);
void cerb_kem_decode_ct(const uint8_t ct[KEM_CTBYTES], int16_t u[KEM_K][KEM_N], int16_t v[KEM_N]);
bool cerb_kem_kpke_encrypt(const uint8_t ek[KEM_EKBYTES], const uint8_t m[32],
                           const uint8_t r[32], uint8_t ct[KEM_CTBYTES]);

/* ---- Standard FIPS 204 ML-DSA-65 ---- */
void cerb_dsa_keygen_from_seed(const uint8_t xi[DSA_SEEDBYTES],
                               uint8_t pk[DSA_PKBYTES], uint8_t sk[DSA_SKBYTES]);
int  cerb_dsa_keygen(uint8_t pk[DSA_PKBYTES], uint8_t sk[DSA_SKBYTES]);
bool cerb_dsa_sign_internal(const uint8_t sk[DSA_SKBYTES],
                            const uint8_t *msg, size_t msg_len,
                            const uint8_t *ctx, size_t ctx_len,
                            const uint8_t rnd[32], uint8_t sig[DSA_SIGBYTES]);
bool cerb_dsa_sign(const uint8_t sk[DSA_SKBYTES],
                   const uint8_t *msg, size_t msg_len,
                   const uint8_t *ctx, size_t ctx_len,
                   uint8_t sig[DSA_SIGBYTES]);
bool cerb_dsa_verify(const uint8_t pk[DSA_PKBYTES],
                     const uint8_t *msg, size_t msg_len,
                     const uint8_t *ctx, size_t ctx_len,
                     const uint8_t sig[DSA_SIGBYTES]);
void cerb_dsa_encode_spki(const uint8_t pk[DSA_PKBYTES], uint8_t der[DSA_SPKI_LEN]);
bool cerb_dsa_decode_spki(const uint8_t *der, size_t len, uint8_t pk[DSA_PKBYTES]);

/* Internal DSA primitives reused by Threshold ML-DSA-65 */
void    cerb_dsa_expand_a(const uint8_t rho[32], int32_t a_hat[DSA_K][DSA_L][DSA_N]);
void    cerb_dsa_power2round(int32_t r, int32_t *r1, int32_t *r0);
void    cerb_dsa_decompose(int32_t r, int32_t *r1, int32_t *r0);
uint8_t cerb_dsa_make_hint(int32_t z, int32_t r);
int32_t cerb_dsa_inf_norm(const int32_t p[DSA_N]);
void    cerb_dsa_pack_t1(const int32_t t1[DSA_N], uint8_t out[320]);
void    cerb_dsa_pack_z(const int32_t z[DSA_N], uint8_t out[640]);
void    cerb_dsa_pack_w1(int32_t w1[DSA_K][DSA_N], uint8_t out[DSA_K * 128]);
void    cerb_dsa_sample_in_ball(const uint8_t c_tilde[DSA_CTILDE], int32_t c[DSA_N]);

/* ---- 3-of-5 Zero-Reconstruction Threshold ML-DSA-65 ---- */
typedef enum {
    BYZ_HONEST = 0,
    BYZ_EQUIVOCATE_R2 = 1,
    BYZ_FORGE_Z_R3 = 2,
    BYZ_CORRUPT_KEM_PARTIAL = 3
} cerb_byz_mode_t;

typedef struct {
    int32_t s1[DSA_L][DSA_N];
    int32_t s2[DSA_K][DSA_N];
    int32_t t_pub[DSA_K][DSA_N]; /* Public share commitment T_U = A*s1_U + s2_U mod q */
} cerb_dsa_subshare_t;

typedef struct {
    uint8_t  party_id;
    uint32_t epoch;
    uint8_t  rho[32];
    uint8_t  pk[DSA_PKBYTES];
    int32_t  t_full[DSA_K][DSA_N];
    int32_t  t0[DSA_K][DSA_N];
    bool     has_sub[THRESH_SUBSHARES];
    cerb_dsa_subshare_t subs[THRESH_SUBSHARES]; /* Only 6 of 10 populated per party! */
    int32_t  all_t_pub[THRESH_SUBSHARES][DSA_K][DSA_N]; /* Public commitments to all 10 shares */
    cerb_byz_mode_t byz_mode;
} cerb_tdsa_party_t;

typedef struct {
    uint8_t  pk[DSA_PKBYTES];
    uint32_t epoch;
    cerb_tdsa_party_t parties[THRESH_N];
} cerb_tdsa_cluster_t;

typedef struct {
    bool     ok;
    int      attempts;
    int      blamed_party;   /* -1 if none, else 0..4 */
    int32_t  blamed_norm;    /* observed ||w_i - (A z_i - c T_i)||_inf */
    char     detail[192];
    uint8_t  sig[DSA_SIGBYTES];
} cerb_tdsa_sign_result_t;

void cerb_rss_assign_quorum(const int quorum[THRESH_T], int owner_idx[THRESH_SUBSHARES]);
bool cerb_tdsa_dkg(cerb_tdsa_cluster_t *cl);
bool cerb_tdsa_proactive_refresh(cerb_tdsa_cluster_t *cl);
cerb_tdsa_sign_result_t cerb_tdsa_sign_quorum(const cerb_tdsa_cluster_t *cl,
                                              const int quorum[THRESH_T],
                                              const uint8_t *msg, size_t msg_len,
                                              const uint8_t *ctx, size_t ctx_len);
/* Automatic Byzantine identification + expulsion + failover to honest 3-of-5 quorum */
cerb_tdsa_sign_result_t cerb_tdsa_sign_with_failover(const cerb_tdsa_cluster_t *cl,
                                                     const int initial_quorum[THRESH_T],
                                                     const uint8_t *msg, size_t msg_len,
                                                     const uint8_t *ctx, size_t ctx_len,
                                                     int final_quorum_out[THRESH_T]);

/* ---- 3-of-5 Zero-Reconstruction Threshold ML-KEM-768 ---- */
typedef struct {
    int16_t s[KEM_K][KEM_N];
    int16_t e[KEM_K][KEM_N];
    int16_t t_pub[KEM_K][KEM_N];
} cerb_kem_subshare_t;

typedef struct {
    uint8_t party_id;
    uint8_t rho[32];
    uint8_t ek[KEM_EKBYTES];
    uint8_t h_ek[32];
    bool    has_sub[THRESH_SUBSHARES];
    cerb_kem_subshare_t subs[THRESH_SUBSHARES];
    cerb_byz_mode_t byz_mode;
} cerb_tkem_party_t;

typedef struct {
    uint8_t ek[KEM_EKBYTES];
    cerb_tkem_party_t parties[THRESH_N];
} cerb_tkem_cluster_t;

typedef struct {
    bool    ok;
    bool    ct_tampered;
    int     blamed_party;
    char    detail[192];
    uint8_t ss[KEM_SSBYTES];
} cerb_tkem_decap_result_t;

bool cerb_tkem_dkg(cerb_tkem_cluster_t *cl);
void cerb_tkem_party_partial(const cerb_tkem_party_t *p,
                             const int owner_idx[THRESH_SUBSHARES],
                             int16_t u_hat[KEM_K][KEM_N],
                             int16_t partial_out[KEM_N]);
cerb_tkem_decap_result_t cerb_tkem_decaps_with_blame(const cerb_tkem_cluster_t *cl,
                                                     const int initial_quorum[THRESH_T],
                                                     const uint8_t ct[KEM_CTBYTES]);

/* ---- Threshold-Signed ASN.1 DER PQ X.509v3 CA ---- */
size_t cerb_x509_mint_threshold_cert(const cerb_tdsa_cluster_t *ca_cluster,
                                     const int quorum[THRESH_T],
                                     const uint8_t subject_pk[DSA_PKBYTES],
                                     const char *issuer_cn,
                                     const char *subject_cn,
                                     bool is_ca,
                                     uint64_t serial,
                                     uint8_t *der_out,
                                     size_t der_cap);

/* ---- Live 5-Node POSIX TCP MPC Cluster ---- */
typedef struct {
    bool    ok;
    int     blamed_party;
    int     attempts;
    int     final_quorum[THRESH_T];
    char    detail[192];
    uint8_t sig[DSA_SIGBYTES];
} cerb_mpc_net_dsa_res_t;

typedef struct {
    bool    ok;
    int     blamed_party;
    char    detail[192];
    uint8_t ss[KEM_SSBYTES];
} cerb_mpc_net_kem_res_t;

cerb_mpc_net_dsa_res_t cerb_mpc_tcp_threshold_sign(const cerb_tdsa_cluster_t *cl,
                                                   const int initial_quorum[THRESH_T],
                                                   const uint8_t *msg, size_t msg_len);
cerb_mpc_net_kem_res_t cerb_mpc_tcp_threshold_decaps(const cerb_tkem_cluster_t *cl,
                                                     const int initial_quorum[THRESH_T],
                                                     const uint8_t ct[KEM_CTBYTES]);

/* ---- 16-Attack Chaos Suite, OpenSSL 3.6.5 Interop & Benchmarks ---- */
typedef struct {
    bool supported;
    char version[128];
    bool thresh_dsa_ok;
    bool thresh_kem_ok;
    bool thresh_x509_ok;
    bool std_bilateral_ok;
    char summary[256];
} cerb_ossl_report_t;

typedef struct {
    char   id[16];
    char   name[96];
    char   domain[32];
    char   description[160];
    bool   passed;
    char   detail[192];
    char   proof_hex[24];
    double elapsed_ms;
} cerb_chaos_case_t;

typedef struct {
    char   op[48];
    size_t iters;
    double avg_us;
    double ops_sec;
} cerb_bench_row_t;

typedef struct {
    cerb_chaos_case_t  cases[16];
    size_t             case_count;
    size_t             passed_count;
    cerb_ossl_report_t openssl;
    cerb_bench_row_t   benchmarks[8];
    size_t             bench_count;
    double             avx2_dsa_speedup;
    double             avx2_kem_speedup;
    char               audit_seal[32];
} cerb_suite_summary_t;

cerb_ossl_report_t cerb_run_openssl_interop(void);
void cerb_run_benchmarks(cerb_bench_row_t rows[8], size_t *count,
                         double *dsa_speedup_out, double *kem_speedup_out);
void cerb_run_chaos_suite(cerb_suite_summary_t *out);
bool cerb_write_html_report(const cerb_suite_summary_t *sum, const char *path);

#endif /* CERBERUS_PQ_H */
