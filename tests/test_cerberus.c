#include "cerberus/cerberus.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    printf("[1/4] Verifying FIPS 202 Keccak NIST vectors...\n");
    {
        uint8_t h[32];
        char hex[65];
        cerb_sha3_256(NULL, 0, h);
        cerb_to_hex(h, 32, hex);
        assert(strcmp(hex, "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a") == 0);
    }

    printf("[2/4] Verifying AVX2 vs Scalar bit-exact parity (ML-DSA-65 & ML-KEM-768)...\n");
    for (int t = 0; t < 16; ++t) {
        int32_t d1[DSA_N], d2[DSA_N];
        int16_t k1[KEM_N], k2[KEM_N];
        for (int i = 0; i < DSA_N; ++i) {
            d1[i] = d2[i] = (i * 51193 + t * 997) % DSA_Q;
            k1[i] = k2[i] = (int16_t)((i * 131 + t * 73) % KEM_Q);
        }
        cerb_dsa_ntt_scalar(d1); cerb_dsa_ntt_avx2(d2);
        assert(memcmp(d1, d2, sizeof(d1)) == 0);
        cerb_dsa_invntt_scalar(d1); cerb_dsa_invntt_avx2(d2);
        assert(memcmp(d1, d2, sizeof(d1)) == 0);
        for (int i = 0; i < DSA_N; ++i) assert(d1[i] == (i * 51193 + t * 997) % DSA_Q);

        cerb_kem_ntt_scalar(k1); cerb_kem_ntt_avx2(k2);
        assert(memcmp(k1, k2, sizeof(k1)) == 0);
        cerb_kem_invntt_scalar(k1); cerb_kem_invntt_avx2(k2);
        assert(memcmp(k1, k2, sizeof(k1)) == 0);
        for (int i = 0; i < KEM_N; ++i) assert(k1[i] == (int16_t)((i * 131 + t * 73) % KEM_Q));
    }

    printf("[3/4] Verifying standard FIPS 203 ML-KEM-768 & FIPS 204 ML-DSA-65...\n");
    {
        uint8_t ek[KEM_EKBYTES], dk[KEM_DKBYTES], ct[KEM_CTBYTES], ss1[32], ss2[32];
        assert(cerb_kem_keygen(ek, dk) == 0);
        assert(cerb_kem_encaps(ek, ct, ss1));
        cerb_kem_decaps(dk, ct, ss2);
        assert(cerb_ct_equal(ss1, ss2, 32) == 1u);

        uint8_t pk[DSA_PKBYTES], sk[DSA_SKBYTES], sig[DSA_SIGBYTES];
        const uint8_t m[] = "cerberus-pq-standard-check";
        assert(cerb_dsa_keygen(pk, sk) == 0);
        assert(cerb_dsa_sign(sk, m, sizeof(m) - 1, NULL, 0, sig));
        assert(cerb_dsa_verify(pk, m, sizeof(m) - 1, NULL, 0, sig));
    }

    printf("[4/4] Running full 16-Attack Threshold MPC, TCP & OpenSSL 3.6.5 Chaos Suite...\n");
    {
        cerb_suite_summary_t *sum = (cerb_suite_summary_t *)calloc(1, sizeof(*sum));
        assert(sum != NULL);
        cerb_run_chaos_suite(sum);
        for (size_t i = 0; i < sum->case_count; ++i) {
            if (!sum->cases[i].passed) {
                fprintf(stderr, "FAILED %s: %s -> %s\n",
                        sum->cases[i].id, sum->cases[i].name, sum->cases[i].detail);
            }
            assert(sum->cases[i].passed);
        }
        assert(sum->passed_count == 16);
        free(sum);
    }

    printf("ALL CERBERUS-PQ PURE-C11 TESTS PASSED (16/16 VERIFIED)!\n");
    return 0;
}
