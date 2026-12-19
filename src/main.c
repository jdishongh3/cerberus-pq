#include "cerberus/cerberus.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static void usage(void) {
    printf("cerberus-pq v%s — 100%% Pure C11 Zero-Dep 3-of-5 Threshold Post-Quantum MPC + AVX2\n\n"
           "Commands:\n"
           "  chaos [--report <path>]      Run 16-attack Threshold MPC, AVX2, TCP & OpenSSL suite\n"
           "  bench                        Run AVX2 vs Scalar NTT & 3-of-5 Threshold MPC benchmarks\n"
           "  openssl-interop              Run live 4-way OpenSSL 3.5+/3.6+ Threshold oracle proofs\n"
           "  mint-threshold-ca [--out d]  Mint 3-of-5 Threshold PQ X.509v3 Root CA & Leaf PEMs\n"
           "  version                      Print version & detected SIMD dispatch\n",
           CERBERUS_VERSION);
}

int main(int argc, char **argv) {
    if (argc < 2) { usage(); return 0; }
    const char *cmd = argv[1];

    if (strcmp(cmd, "version") == 0) {
        printf("cerberus-pq %s (Pure C11 | SIMD=%s | Zero External Crypto Libs)\n",
               CERBERUS_VERSION, cerb_cpu_has_avx2() ? "AVX2-256" : "SCALAR");
        return 0;
    }

    if (strcmp(cmd, "openssl-interop") == 0) {
        cerb_ossl_report_t rep = cerb_run_openssl_interop();
        printf("OpenSSL PQC Supported: %s\nSummary: %s\n",
               rep.supported ? "true" : "false", rep.summary);
        if (rep.supported && !(rep.thresh_dsa_ok && rep.thresh_kem_ok &&
                               rep.thresh_x509_ok && rep.std_bilateral_ok)) {
            return 1;
        }
        return 0;
    }

    if (strcmp(cmd, "mint-threshold-ca") == 0) {
        const char *out_dir = ".";
        for (int i = 2; i + 1 < argc; ++i) {
            if (strcmp(argv[i], "--out") == 0) out_dir = argv[i + 1];
        }
        mkdir(out_dir, 0755);
        cerb_tdsa_cluster_t *cl = (cerb_tdsa_cluster_t *)calloc(1, sizeof(*cl));
        if (!cl || !cerb_tdsa_dkg(cl)) { free(cl); return 1; }
        uint8_t leaf_pk[DSA_PKBYTES], leaf_sk[DSA_SKBYTES];
        cerb_dsa_keygen(leaf_pk, leaf_sk);
        int q1[THRESH_T] = {0, 2, 4}, q2[THRESH_T] = {1, 3, 4};
        uint8_t root_der[8192], leaf_der[8192];
        size_t rlen = cerb_x509_mint_threshold_cert(cl, q1, cl->pk,
                                                    "Cerberus 3-of-5 Threshold Root CA",
                                                    "Cerberus 3-of-5 Threshold Root CA",
                                                    true, 0x1001, root_der, sizeof(root_der));
        size_t llen = cerb_x509_mint_threshold_cert(cl, q2, leaf_pk,
                                                    "Cerberus 3-of-5 Threshold Root CA",
                                                    "mpc.cerberus-pq.local",
                                                    false, 0x2002, leaf_der, sizeof(leaf_der));
        char root_pem[16384], leaf_pem[16384];
        size_t rpn = cerb_encode_pem("CERTIFICATE", root_der, rlen, root_pem, sizeof(root_pem));
        size_t lpn = cerb_encode_pem("CERTIFICATE", leaf_der, llen, leaf_pem, sizeof(leaf_pem));
        char p1[256], p2[256];
        snprintf(p1, sizeof(p1), "%s/cerberus_threshold_ca.pem", out_dir);
        snprintf(p2, sizeof(p2), "%s/cerberus_threshold_leaf.pem", out_dir);
        FILE *f1 = fopen(p1, "wb"); if (f1) { fwrite(root_pem, 1, rpn, f1); fclose(f1); }
        FILE *f2 = fopen(p2, "wb"); if (f2) { fwrite(leaf_pem, 1, lpn, f2); fclose(f2); }
        printf("Minted Zero-Single-Key 3-of-5 Threshold PQ X.509v3 CA Chain:\n"
               "  Root CA (signed by {0,2,4}): %s (%zu B DER)\n"
               "  Leaf    (signed by {1,3,4}): %s (%zu B DER)\n"
               "Verify with OpenSSL 3.5+: openssl verify -CAfile %s %s\n",
               p1, rlen, p2, llen, p1, p2);
        cerb_secure_zero(leaf_sk, sizeof(leaf_sk));
        free(cl);
        return (rlen > 0 && llen > 0) ? 0 : 1;
    }

    if (strcmp(cmd, "bench") == 0) {
        cerb_bench_row_t rows[8];
        size_t n = 0;
        double dsa_sp = 1.0, kem_sp = 1.0;
        cerb_run_benchmarks(rows, &n, &dsa_sp, &kem_sp);
        printf("=== cerberus-pq Threshold Post-Quantum MPC & AVX2 Benchmarks (AVX2=%s) ===\n",
               cerb_cpu_has_avx2() ? "ON" : "OFF");
        printf("  AVX2 Montgomery NTT Speedup: ML-DSA-65 = %.2fx | ML-KEM-768 = %.2fx\n", dsa_sp, kem_sp);
        for (size_t i = 0; i < n; ++i) {
            printf("  %-34s | %9.1f ops/s | %9.1f us/op (%zu iters)\n",
                   rows[i].op, rows[i].ops_sec, rows[i].avg_us, rows[i].iters);
        }
        return 0;
    }

    if (strcmp(cmd, "chaos") == 0) {
        const char *report_path = NULL;
        for (int i = 2; i + 1 < argc; ++i) {
            if (strcmp(argv[i], "--report") == 0) report_path = argv[i + 1];
        }
        cerb_suite_summary_t *sum = (cerb_suite_summary_t *)calloc(1, sizeof(*sum));
        if (!sum) return 1;
        cerb_run_chaos_suite(sum);
        printf("=== cerberus-pq 16-Attack 3-of-5 Threshold PQ MPC, AVX2 & TCP Suite ===\n");
        for (size_t i = 0; i < sum->case_count; ++i) {
            const cerb_chaos_case_t *c = &sum->cases[i];
            printf("  [%s] %s %-52s | %s | sha3=%s\n",
                   c->passed ? "VERIFIED" : "FAILED  ", c->id, c->name, c->detail, c->proof_hex);
        }
        printf("Summary: %zu/%zu VERIFIED | AVX2 Speedup: DSA=%.2fx KEM=%.2fx | OpenSSL: %s | Seal=%s\n",
               sum->passed_count, sum->case_count, sum->avx2_dsa_speedup, sum->avx2_kem_speedup,
               sum->openssl.summary, sum->audit_seal);
        if (report_path) {
            if (cerb_write_html_report(sum, report_path)) {
                printf("HTML/SVG executive report written to: %s\n", report_path);
            }
        }
        bool ok = (sum->passed_count == sum->case_count);
        free(sum);
        return ok ? 0 : 1;
    }

    usage();
    return 1;
}
