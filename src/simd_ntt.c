#include "cerberus/cerberus.h"

#include <stdint.h>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#endif

static int g_tables_ready = 0;

/* ML-KEM-768 (q = 3329, R = 2^16, qinv = -3327 mod 2^16) */
static int16_t k_zetas[128];
static int16_t k_zetas_mont[128];
static int16_t k_zetas_qinv[128];

/* ML-DSA-65 (q = 8380417, R = 2^32, qinv = 58728449 mod 2^32) */
static int32_t d_zetas[256];
static int32_t d_zetas_mont[256];
static int32_t d_neg_zetas_mont[256];

static uint32_t pow_mod_u32(uint32_t base, uint32_t exp, uint32_t mod) {
    uint64_t r = 1, b = base;
    while (exp > 0) {
        if (exp & 1u) r = (r * b) % mod;
        b = (b * b) % mod;
        exp >>= 1;
    }
    return (uint32_t)r;
}

static uint32_t bitrev(uint32_t x, int bits) {
    uint32_t r = 0;
    for (int i = 0; i < bits; ++i) {
        r = (r << 1) | (x & 1u);
        x >>= 1;
    }
    return r;
}

static void init_tables(void) {
    if (g_tables_ready) return;
    for (uint32_t i = 0; i < 128; ++i) {
        int32_t z = (int32_t)pow_mod_u32(17u, bitrev(i, 7), KEM_Q);
        k_zetas[i] = (int16_t)z;
        int32_t zm = (int32_t)(((int64_t)z << 16) % KEM_Q);
        if (zm > KEM_Q / 2) zm -= KEM_Q;
        k_zetas_mont[i] = (int16_t)zm;
        k_zetas_qinv[i] = (int16_t)(zm * (-3327));
    }
    for (uint32_t i = 0; i < 256; ++i) {
        int32_t z = (int32_t)pow_mod_u32(1753u, bitrev(i, 8), DSA_Q);
        d_zetas[i] = z;
        int64_t zm = ((int64_t)z << 32) % DSA_Q;
        if (zm > DSA_Q / 2) zm -= DSA_Q;
        d_zetas_mont[i] = (int32_t)zm;
        int64_t nzm = ((int64_t)(DSA_Q - z) << 32) % DSA_Q;
        if (nzm > DSA_Q / 2) nzm -= DSA_Q;
        d_neg_zetas_mont[i] = (int32_t)nzm;
    }
    g_tables_ready = 1;
}

bool cerb_cpu_has_avx2(void) {
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    return __builtin_cpu_supports("avx2") != 0;
#else
    return false;
#endif
}

/* ---- Scalar ML-KEM-768 NTT / InvNTT ---- */
static inline int16_t kem_mod_q(int32_t x) {
    int32_t r = x % KEM_Q;
    return (int16_t)(r < 0 ? r + KEM_Q : r);
}

void cerb_kem_ntt_scalar(int16_t f[KEM_N]) {
    init_tables();
    size_t idx = 1;
    for (size_t len = 128; len >= 2; len >>= 1) {
        for (size_t st = 0; st < KEM_N; st += 2 * len) {
            int32_t z = k_zetas[idx++];
            for (size_t j = st; j < st + len; ++j) {
                int32_t t = (z * (int32_t)f[j + len]) % KEM_Q;
                f[j + len] = kem_mod_q((int32_t)f[j] - t);
                f[j]       = kem_mod_q((int32_t)f[j] + t);
            }
        }
    }
}

void cerb_kem_invntt_scalar(int16_t f[KEM_N]) {
    init_tables();
    size_t idx = 127;
    for (size_t len = 2; len <= 128; len <<= 1) {
        for (size_t st = 0; st < KEM_N; st += 2 * len) {
            int32_t z = k_zetas[idx--];
            for (size_t j = st; j < st + len; ++j) {
                int32_t t = f[j];
                f[j]       = kem_mod_q(t + (int32_t)f[j + len]);
                f[j + len] = kem_mod_q(z * (int32_t)kem_mod_q((int32_t)f[j + len] - t));
            }
        }
    }
    for (size_t j = 0; j < KEM_N; ++j) {
        f[j] = kem_mod_q((int32_t)f[j] * 3303);
    }
}

/* ---- 16-Wide 256-bit AVX2 Montgomery NTT for ML-KEM-768 (q = 3329) ---- */
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
__attribute__((target("avx2")))
static inline __m256i avx2_kem_fqmul(__m256i a, __m256i zm, __m256i zq, __m256i vq) {
    __m256i lo = _mm256_mullo_epi16(a, zq);
    __m256i hi = _mm256_mulhi_epi16(a, zm);
    __m256i tq = _mm256_mulhi_epi16(lo, vq);
    return _mm256_sub_epi16(hi, tq);
}

__attribute__((target("avx2")))
static inline __m256i avx2_kem_barrett(__m256i a, __m256i vq) {
    /* Barrett reduce int16 a -> [-1664, 1664]: v = 20159 ~ round(2^26 / 3329) */
    __m256i v  = _mm256_set1_epi16(20159);
    __m256i t  = _mm256_mulhi_epi16(a, v);
    t = _mm256_add_epi16(t, _mm256_set1_epi16(512));
    t = _mm256_srai_epi16(t, 10);
    t = _mm256_mullo_epi16(t, vq);
    return _mm256_sub_epi16(a, t);
}

__attribute__((target("avx2")))
void cerb_kem_ntt_avx2(int16_t f[KEM_N]) {
    init_tables();
    const __m256i vq = _mm256_set1_epi16(KEM_Q);
    size_t idx = 1;
    /* Layers len = 128, 64, 32, 16: pure 16-wide vertical SIMD! */
    for (size_t len = 128; len >= 16; len >>= 1) {
        for (size_t st = 0; st < KEM_N; st += 2 * len) {
            __m256i zm = _mm256_set1_epi16(k_zetas_mont[idx]);
            __m256i zq = _mm256_set1_epi16(k_zetas_qinv[idx]);
            ++idx;
            for (size_t j = st; j < st + len; j += 16) {
                __m256i a = _mm256_loadu_si256((const __m256i *)(f + j));
                __m256i b = _mm256_loadu_si256((const __m256i *)(f + j + len));
                __m256i t = avx2_kem_fqmul(b, zm, zq, vq);
                __m256i hi = avx2_kem_barrett(_mm256_add_epi16(a, t), vq);
                __m256i lo = avx2_kem_barrett(_mm256_sub_epi16(a, t), vq);
                _mm256_storeu_si256((__m256i *)(f + j), hi);
                _mm256_storeu_si256((__m256i *)(f + j + len), lo);
            }
        }
    }
    /* Remaining 3 intra-register layers (len = 8, 4, 2) */
    for (size_t len = 8; len >= 2; len >>= 1) {
        for (size_t st = 0; st < KEM_N; st += 2 * len) {
            int32_t z = k_zetas[idx++];
            for (size_t j = st; j < st + len; ++j) {
                int32_t t = (z * (int32_t)f[j + len]) % KEM_Q;
                f[j + len] = kem_mod_q((int32_t)f[j] - t);
                f[j]       = kem_mod_q((int32_t)f[j] + t);
            }
        }
    }
}

__attribute__((target("avx2")))
void cerb_kem_invntt_avx2(int16_t f[KEM_N]) {
    init_tables();
    const __m256i vq = _mm256_set1_epi16(KEM_Q);
    size_t idx = 127;
    /* Bottom 3 layers (len = 2, 4, 8) */
    for (size_t len = 2; len <= 8; len <<= 1) {
        for (size_t st = 0; st < KEM_N; st += 2 * len) {
            int32_t z = k_zetas[idx--];
            for (size_t j = st; j < st + len; ++j) {
                int32_t t = f[j];
                f[j]       = kem_mod_q(t + (int32_t)f[j + len]);
                f[j + len] = kem_mod_q(z * (int32_t)kem_mod_q((int32_t)f[j + len] - t));
            }
        }
    }
    /* Top 4 layers (len = 16, 32, 64, 128): pure 16-wide vertical SIMD! */
    for (size_t len = 16; len <= 128; len <<= 1) {
        for (size_t st = 0; st < KEM_N; st += 2 * len) {
            __m256i zm = _mm256_set1_epi16(k_zetas_mont[idx]);
            __m256i zq = _mm256_set1_epi16(k_zetas_qinv[idx]);
            --idx;
            for (size_t j = st; j < st + len; j += 16) {
                __m256i a = _mm256_loadu_si256((const __m256i *)(f + j));
                __m256i b = _mm256_loadu_si256((const __m256i *)(f + j + len));
                __m256i sum  = avx2_kem_barrett(_mm256_add_epi16(a, b), vq);
                __m256i diff = _mm256_sub_epi16(b, a);
                __m256i prod = avx2_kem_fqmul(diff, zm, zq, vq);
                _mm256_storeu_si256((__m256i *)(f + j), sum);
                _mm256_storeu_si256((__m256i *)(f + j + len), prod);
            }
        }
    }
    /* Multiply by (128^-1 * 2^16) mod 3329 = 512 & canonicalize [0, q-1] */
    const __m256i fm = _mm256_set1_epi16(512);
    const __m256i fq = _mm256_set1_epi16((int16_t)(512 * (-3327)));
    const __m256i zero = _mm256_setzero_si256();
    for (size_t j = 0; j < KEM_N; j += 16) {
        __m256i a = _mm256_loadu_si256((const __m256i *)(f + j));
        a = avx2_kem_fqmul(a, fm, fq, vq);
        /* Canonicalize a in [-q, q-1] -> [0, q-1] */
        __m256i neg_mask = _mm256_cmpgt_epi16(zero, a);
        a = _mm256_add_epi16(a, _mm256_and_si256(neg_mask, vq));
        __m256i geq_mask = _mm256_cmpgt_epi16(a, _mm256_set1_epi16(KEM_Q - 1));
        a = _mm256_sub_epi16(a, _mm256_and_si256(geq_mask, vq));
        _mm256_storeu_si256((__m256i *)(f + j), a);
    }
}
#else
void cerb_kem_ntt_avx2(int16_t f[KEM_N]) { cerb_kem_ntt_scalar(f); }
void cerb_kem_invntt_avx2(int16_t f[KEM_N]) { cerb_kem_invntt_scalar(f); }
#endif

void cerb_kem_ntt(int16_t a[KEM_N]) {
    if (cerb_cpu_has_avx2()) cerb_kem_ntt_avx2(a);
    else cerb_kem_ntt_scalar(a);
}

void cerb_kem_invntt(int16_t a[KEM_N]) {
    if (cerb_cpu_has_avx2()) cerb_kem_invntt_avx2(a);
    else cerb_kem_invntt_scalar(a);
}

/* ---- Scalar ML-DSA-65 NTT / InvNTT (q = 8380417) ---- */
static inline int32_t dsa_mod_q(int64_t x) {
    int64_t r = x % DSA_Q;
    return (int32_t)(r < 0 ? r + DSA_Q : r);
}

void cerb_dsa_ntt_scalar(int32_t w[DSA_N]) {
    init_tables();
    size_t m = 0;
    for (size_t len = 128; len >= 1; len >>= 1) {
        for (size_t st = 0; st < DSA_N; st += 2 * len) {
            int64_t z = d_zetas[++m];
            for (size_t j = st; j < st + len; ++j) {
                int32_t t = (int32_t)((z * (int64_t)w[j + len]) % DSA_Q);
                w[j + len] = dsa_mod_q((int64_t)w[j] - t);
                w[j]       = dsa_mod_q((int64_t)w[j] + t);
            }
        }
    }
}

void cerb_dsa_invntt_scalar(int32_t w[DSA_N]) {
    init_tables();
    size_t m = 256;
    for (size_t len = 1; len < DSA_N; len <<= 1) {
        for (size_t st = 0; st < DSA_N; st += 2 * len) {
            int64_t z = DSA_Q - d_zetas[--m];
            for (size_t j = st; j < st + len; ++j) {
                int32_t t = w[j];
                w[j]       = dsa_mod_q((int64_t)t + w[j + len]);
                w[j + len] = (int32_t)((z * (int64_t)dsa_mod_q((int64_t)t - w[j + len])) % DSA_Q);
            }
        }
    }
    for (size_t j = 0; j < DSA_N; ++j) {
        w[j] = (int32_t)(((int64_t)w[j] * 8347681LL) % DSA_Q);
    }
}

/* ---- 8-Wide 256-bit AVX2 Montgomery NTT for ML-DSA-65 (q = 8380417) ---- */
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
__attribute__((target("avx2")))
static inline __m256i avx2_dsa_montmul(__m256i va, __m256i vz, __m256i vqinv, __m256i vq) {
    /* Even lanes: 0, 2, 4, 6 */
    __m256i p0  = _mm256_mul_epi32(va, vz);
    __m256i t0  = _mm256_mul_epi32(p0, vqinv);
    __m256i tq0 = _mm256_mul_epi32(t0, vq);
    __m256i r0  = _mm256_srli_epi64(_mm256_sub_epi64(p0, tq0), 32);

    /* Odd lanes: 1, 3, 5, 7 */
    __m256i va1 = _mm256_srli_epi64(va, 32);
    __m256i p1  = _mm256_mul_epi32(va1, vz);
    __m256i t1  = _mm256_mul_epi32(p1, vqinv);
    __m256i tq1 = _mm256_mul_epi32(t1, vq);
    __m256i r1  = _mm256_sub_epi64(p1, tq1); /* High 32 bits already aligned in odd lanes! */

    return _mm256_blend_epi32(r0, r1, 0xAA);
}

__attribute__((target("avx2")))
static inline __m256i avx2_dsa_reduce32(__m256i a, __m256i vq) {
    /* Dilithium reduce32: t = (a + (1<<22)) >> 23; return a - t*q (keeps |a| < 4.2M) */
    __m256i t = _mm256_srai_epi32(_mm256_add_epi32(a, _mm256_set1_epi32(1 << 22)), 23);
    return _mm256_sub_epi32(a, _mm256_mullo_epi32(t, vq));
}

__attribute__((target("avx2")))
void cerb_dsa_ntt_avx2(int32_t w[DSA_N]) {
    init_tables();
    const __m256i vq    = _mm256_set1_epi32(DSA_Q);
    const __m256i vqinv = _mm256_set1_epi32(58728449);
    size_t m = 0;
    /* Top 5 layers (len = 128, 64, 32, 16, 8): pure 8-wide vertical AVX2! */
    for (size_t len = 128; len >= 8; len >>= 1) {
        for (size_t st = 0; st < DSA_N; st += 2 * len) {
            __m256i vz = _mm256_set1_epi32(d_zetas_mont[++m]);
            for (size_t j = st; j < st + len; j += 8) {
                __m256i a = _mm256_loadu_si256((const __m256i *)(w + j));
                __m256i b = _mm256_loadu_si256((const __m256i *)(w + j + len));
                __m256i t = avx2_dsa_montmul(b, vz, vqinv, vq);
                _mm256_storeu_si256((__m256i *)(w + j), avx2_dsa_reduce32(_mm256_add_epi32(a, t), vq));
                _mm256_storeu_si256((__m256i *)(w + j + len), avx2_dsa_reduce32(_mm256_sub_epi32(a, t), vq));
            }
        }
    }
    /* Bottom 3 layers (len = 4, 2, 1) + canonicalize [0, q-1] */
    for (size_t len = 4; len >= 1; len >>= 1) {
        for (size_t st = 0; st < DSA_N; st += 2 * len) {
            int64_t z = d_zetas[++m];
            for (size_t j = st; j < st + len; ++j) {
                int32_t t = (int32_t)((z * (int64_t)w[j + len]) % DSA_Q);
                w[j + len] = dsa_mod_q((int64_t)w[j] - t);
                w[j]       = dsa_mod_q((int64_t)w[j] + t);
            }
        }
    }
}

__attribute__((target("avx2")))
void cerb_dsa_invntt_avx2(int32_t w[DSA_N]) {
    init_tables();
    const __m256i vq    = _mm256_set1_epi32(DSA_Q);
    const __m256i vqinv = _mm256_set1_epi32(58728449);
    size_t m = 256;
    /* Bottom 3 layers (len = 1, 2, 4) */
    for (size_t len = 1; len <= 4; len <<= 1) {
        for (size_t st = 0; st < DSA_N; st += 2 * len) {
            int64_t z = DSA_Q - d_zetas[--m];
            for (size_t j = st; j < st + len; ++j) {
                int32_t t = w[j];
                w[j]       = dsa_mod_q((int64_t)t + w[j + len]);
                w[j + len] = (int32_t)((z * (int64_t)dsa_mod_q((int64_t)t - w[j + len])) % DSA_Q);
            }
        }
    }
    /* Top 5 layers (len = 8, 16, 32, 64, 128): pure 8-wide vertical AVX2! */
    for (size_t len = 8; len <= 128; len <<= 1) {
        for (size_t st = 0; st < DSA_N; st += 2 * len) {
            __m256i vz = _mm256_set1_epi32(d_neg_zetas_mont[--m]);
            for (size_t j = st; j < st + len; j += 8) {
                __m256i a = _mm256_loadu_si256((const __m256i *)(w + j));
                __m256i b = _mm256_loadu_si256((const __m256i *)(w + j + len));
                __m256i sum  = avx2_dsa_reduce32(_mm256_add_epi32(a, b), vq);
                __m256i diff = _mm256_sub_epi32(a, b);
                __m256i prod = avx2_dsa_montmul(diff, vz, vqinv, vq);
                _mm256_storeu_si256((__m256i *)(w + j), sum);
                _mm256_storeu_si256((__m256i *)(w + j + len), prod);
            }
        }
    }
    /* Multiply by (256^-1 * 2^32) mod 8380417 = 2^24 mod 8380417 = 16382, then canonicalize [0, q-1] */
    const __m256i vinv = _mm256_set1_epi32(16382);
    const __m256i zero = _mm256_setzero_si256();
    const __m256i vqm1 = _mm256_set1_epi32(DSA_Q - 1);
    for (size_t j = 0; j < DSA_N; j += 8) {
        __m256i a = _mm256_loadu_si256((const __m256i *)(w + j));
        a = avx2_dsa_montmul(a, vinv, vqinv, vq);
        __m256i neg = _mm256_cmpgt_epi32(zero, a);
        a = _mm256_add_epi32(a, _mm256_and_si256(neg, vq));
        __m256i geq = _mm256_cmpgt_epi32(a, vqm1);
        a = _mm256_sub_epi32(a, _mm256_and_si256(geq, vq));
        _mm256_storeu_si256((__m256i *)(w + j), a);
    }
}
#else
void cerb_dsa_ntt_avx2(int32_t w[DSA_N]) { cerb_dsa_ntt_scalar(w); }
void cerb_dsa_invntt_avx2(int32_t w[DSA_N]) { cerb_dsa_invntt_scalar(w); }
#endif

void cerb_dsa_ntt(int32_t a[DSA_N]) {
    if (cerb_cpu_has_avx2()) cerb_dsa_ntt_avx2(a);
    else cerb_dsa_ntt_scalar(a);
}

void cerb_dsa_invntt(int32_t a[DSA_N]) {
    if (cerb_cpu_has_avx2()) cerb_dsa_invntt_avx2(a);
    else cerb_dsa_invntt_scalar(a);
}
