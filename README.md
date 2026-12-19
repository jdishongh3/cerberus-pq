# Cerberus-PQ

[![CI](https://github.com/jdishongh3/cerberus-pq/actions/workflows/ci.yml/badge.svg)](https://github.com/jdishongh3/cerberus-pq/actions/workflows/ci.yml)
[![Language](https://img.shields.io/badge/Language-100%25%20Pure%20C11%20%2B%20AVX2-0284c7.svg)](https://github.com/jdishongh3/cerberus-pq)
[![Binary](https://img.shields.io/badge/Stripped%20ELF-143%20KB%20(libc%2Blibm%20only)-22c55e.svg)](https://github.com/jdishongh3/cerberus-pq)
[![OpenSSL 3.6.5](https://img.shields.io/badge/OpenSSL%203.6.5-4%2F4%20Live%20Verified-16a34a.svg)](https://jdishongh3.github.io/cerberus-pq/report.html)
[![Live MPC Studio](https://img.shields.io/badge/Live%20Browser%20MPC%20Lab-Interactive-6366f1.svg)](https://jdishongh3.github.io/cerberus-pq/lab.html)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **Zero-Dependency Pure C11 (`143 KB` stripped ELF, linking ONLY `libc` & `libm`) + Runtime-Dispatched 256-bit AVX2 Montgomery NTT engine for Zero-Reconstruction `3-of-5` Threshold Post-Quantum MPC across BOTH NIST FIPS 204 (`ML-DSA-65`) and NIST FIPS 203 (`ML-KEM-768`), complete with Identifiable Byzantine Abort, Proactive Epoch Share Refresh, Zero-Single-Key Threshold PQ X.509v3 CA, and a live 5-node POSIX TCP MPC cluster.**

- **Interactive Live 3-of-5 Browser MPC Studio (real FIPS 203/204 crypto, zero backend):** https://jdishongh3.github.io/cerberus-pq/lab.html
- **Auto-Generated 16/16 Chaos & AVX2 Telemetry Report:** https://jdishongh3.github.io/cerberus-pq/report.html
- **Project Overview & Benchmarks:** https://jdishongh3.github.io/cerberus-pq/

---

## Why Cerberus-PQ Exists

Even after migrating to NIST post-quantum standards (**FIPS 204 `ML-DSA-65`** and **FIPS 203 `ML-KEM-768`**), a single-host private key inside an enterprise HSM, Root CA, or agent signer remains a catastrophic single point of compromise. Existing threshold proposals either reconstruct the secret key at signing time (defeating MPC), emit non-standard signatures that OpenSSL cannot verify, or omit Byzantine fault identification and proactive share rotation.

**Cerberus-PQ** solves all four problems in **~2,900 lines of zero-dependency Pure C11** compiling to a **`143 KB` stripped ELF binary** (`ldd` links **only** `libc.so.6`, `libm.so.6`, and `ld-linux-x86-64.so.2` — zero OpenSSL, zero `libstdc++`, zero `liboqs`):

```
                    +---------------------------------------------------+
                    |  5-Node Combinatorial RSS MPC Cluster (t=3, n=5)  |
                    |  10 additive sub-shares • 6 per custodian         |
                    |  Every 2 colluding nodes miss 1 share (IT-secret) |
                    +-------------------------+-------------------------+
                                              |
           +----------------------------------+----------------------------------+
           |                                  |                                  |
           v                                  v                                  v
+----------------------+         +-------------------------+         +------------------------+
| 3-of-5 ML-DSA-65 MPC |         | 3-of-5 ML-KEM-768 Vault |         | Threshold PQ X.509v3   |
| • R1 SHA3-256 Commit |         | • OpenSSL 3.6.5 Encaps  |         | • Root CA by {0,2,4}   |
| • R2 Reveal Check    |         |   to 1,184B Joint EK    |         | • Leaf Cert by {1,3,4} |
| • R3 ||w-(Az-cT)||   |         | • Partial <s_i, u>      |         | • 0 Single CA Key      |
| • Proactive Refresh  |         | • FO Blame Isolation    |         | • `openssl verify` OK  |
| • 3,309B Std Sig     |         | • CCA2 Implicit Reject  |         |                        |
+----------+-----------+         +------------+------------+         +-----------+------------+
           |                                  |                                  |
           +----------------------------------+----------------------------------+
                                              |
                                              v
                    +---------------------------------------------------+
                    |  Runtime-Dispatched 256-Bit AVX2 Montgomery NTT   |
                    |  • 8-wide int32 (q=8380417): 2.26x vs Scalar      |
                    |  • 16-wide int16 (q=3329):   1.85x vs Scalar      |
                    |  • Live 5-Node POSIX TCP Cluster (TSan-Clean)     |
                    +---------------------------------------------------+
```

---

## Live OpenSSL 3.6.5 Cryptographic Proofs (Unmodified System OpenSSL)

Every threshold output produced by Cerberus-PQ is **wire-identical to NIST FIPS 204 / FIPS 203** and verified live against unmodified **OpenSSL 3.6.5**:

```text
$ ./cerberus-pq openssl-interop
OpenSSL 3.6.5 29 Sep 2026 | Thresh-MLDSA=OK Thresh-MLKEM=OK Thresh-X509=OK OSSL->C11=OK

$ ./cerberus-pq mint-threshold-ca --out /tmp/cerb_ca
Minted Zero-Single-Key 3-of-5 Threshold PQ X.509v3 Chain (NO single host holds CA SK!):
  Root CA (5562 B DER, signed by quorum {0,2,4}): /tmp/cerb_ca/threshold_ca.pem
  Leaf    (5581 B DER, signed by quorum {1,3,4}): /tmp/cerb_ca/threshold_leaf.pem

$ openssl verify -CAfile /tmp/cerb_ca/threshold_ca.pem /tmp/cerb_ca/threshold_leaf.pem
/tmp/cerb_ca/threshold_leaf.pem: OK
```

Zero external cryptographic libraries are linked into the binary:

```text
$ strip -s cerberus-pq -o /tmp/cerb_s && ls -lh /tmp/cerb_s && ldd /tmp/cerb_s
-rwxr-xr-x 1 jacob jacob 143K cerb_s
        linux-vdso.so.1
        libm.so.6 => /lib/x86_64-linux-gnu/libm.so.6
        libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6
        /lib64/ld-linux-x86-64.so.2
```

---

## Measured Performance (`GCC 16 -O3`, AVX2 Active, Linux `x86_64`)

| Benchmark Operation | Iterations | Avg Latency | Throughput | Notes |
| --- | ---: | ---: | ---: | --- |
| **ML-DSA-65 NTT + InvNTT (256-bit AVX2)** | 12,000 | **3.5 µs** | **287,548 ops/s** | **2.26×** vs scalar (0/16,384 coeff diff) |
| **ML-KEM-768 NTT + InvNTT (256-bit AVX2)** | 20,000 | **3.8 µs** | **261,668 ops/s** | **1.85×** vs scalar (0/16,384 coeff diff) |
| **3-of-5 Threshold ML-KEM-768 Decaps** | 200 | **93.1 µs** | **10,742 ops/s** | Zero key reconstruction + FO verified |
| **Standard ML-KEM-768 Encaps + Decaps (AVX2)** | 600 | **180.9 µs** | **5,527 ops/s** | Full NIST FIPS 203 |
| **3-of-5 Proactive Epoch Share Refresh** | 20 | **523.4 µs** | **1,911 ops/s** | Preserves exact 1,952B joint PK |
| **Standard ML-DSA-65 Sign + Verify (AVX2)** | 120 | **1.06 ms** | **942 ops/s** | Full NIST FIPS 204 |
| **3-of-5 Threshold ML-DSA-65 Sign (In-Process)** | 8 | **14.68 ms** | **68.1 ops/s** | 3-round Lyubashevsky rejection MPC |
| **Live 5-Node POSIX TCP Threshold ML-DSA-65** | 3 | **19.02 ms** | **52.6 ops/s** | `TCP_NODELAY`, concurrent `pthread` daemons |

---

## 16-Attack Adversarial Chaos Matrix (`CB-01`..`CB-16`)

Verified cleanly across **GCC 16 Release (`-O3 -Wall -Wextra -Wpedantic -Werror`)**, **GCC 16 ASan+UBSan**, **Clang 21 ASan+UBSan**, and **GCC 16 ThreadSanitizer (`-fsanitize=thread`)**:

| ID | Domain | Test / Adversarial Attack | Result |
| --- | --- | --- | --- |
| `CB-01` | `AVX2-SIMD` | 256-Bit AVX2 vs Scalar Montgomery NTT bit-exact parity (`0/16,384` coeff diffs) | **PASS** |
| `CB-02` | `THRESH-DSA` | 3-of-5 RSS DKG information-theoretic secrecy (all `C(5,2)=10` colluding pairs miss 1 share) | **PASS** |
| `CB-03` | `THRESH-DSA` | All `C(5,3)=10` distinct 3-of-5 quorums emit standard 3,309B FIPS 204 signatures | **PASS** |
| `CB-04` | `OPENSSL-3.6` | Live OpenSSL 3.6.5 `pkeyutl -verify` validates 3-of-5 Threshold ML-DSA-65 signature | **PASS** |
| `CB-05` | `BYZ-ABORT` | Byzantine R2 nonce equivocation caught via SHA3-256 commit + automatic failover | **PASS** |
| `CB-06` | `BYZ-ABORT` | Byzantine R3 1-unit `z_i` forgery norm explosion (`||w_i-(Az_i-cT_i)||_inf = 4,188,997 >= 384`) | **PASS** |
| `CB-07` | `BYZ-ABORT` | Dual-Byzantine expulsion (`#0` equivocates + `#1` forges) & surviving `{2,3,4}` commits | **PASS** |
| `CB-08` | `BYZ-ABORT` | Majority Byzantine corruption (`3 > n-t = 2`) cleanly triggers **SAFETY HALT** (`0` forged sigs) | **PASS** |
| `CB-09` | `PROACTIVE-MPC` | Proactive Epoch Share Refresh preserves exact 1,952B PK & rejects stale Epoch-1 shares | **PASS** |
| `CB-10` | `THRESH-PKI` | Zero-Single-Key Threshold PQ X.509v3 Root CA + Leaf Chain passes live `openssl verify` | **PASS** |
| `CB-11` | `THRESH-KEM` | Live OpenSSL 3.6.5 `pkeyutl -encap` decrypted to exact 32B by 3-of-5 Threshold ML-KEM-768 | **PASS** |
| `CB-12` | `THRESH-KEM` | Corrupt custodian `#2` partial inner product isolated via single-replacement FO check | **PASS** |
| `CB-13` | `THRESH-KEM` | 1-bit ML-KEM-768 ciphertext flip triggers CCA2 implicit rejection without falsely blaming nodes | **PASS** |
| `CB-14` | `TCP-MPC` | Live 5-node POSIX TCP `ML-DSA-65` cluster expels Byzantine node `#2` over wire & commits | **PASS** |
| `CB-15` | `TCP-MPC` | Live 5-node POSIX TCP `ML-KEM-768` cluster isolates corrupt node `#4` & recovers exact 32B | **PASS** |
| `CB-16` | `OPENSSL-3.6` | OpenSSL 3.6.5 → C11 bilateral verify + FIPS 203/204 §7.2 modulus (`4095`), hint & context guards | **PASS** |

---

## Quick Start

```bash
git clone https://github.com/jdishongh3/cerberus-pq.git
cd cerberus-pq

# Build optimized Release binary + run full unit & chaos test suite
make test

# Run all 4 compiler/sanitizer profiles (GCC Release, GCC ASan+UBSan, Clang ASan+UBSan, GCC TSan)
make check

# Run live 4-way OpenSSL 3.5+/3.6.5 verification
./cerberus-pq openssl-interop

# Generate standalone HTML/SVG Chaos & AVX2 telemetry report
./cerberus-pq chaos --report docs/report.html

# Mint a real Zero-Single-Key 3-of-5 Threshold PQ X.509v3 Root CA & Leaf Cert
./cerberus-pq mint-threshold-ca --out /tmp/threshold_ca_out
openssl verify -CAfile /tmp/threshold_ca_out/threshold_ca.pem /tmp/threshold_ca_out/threshold_leaf.pem
```

---

## Repository Layout

| Path | Purpose |
| --- | --- |
| [`include/cerberus/cerberus.h`](include/cerberus/cerberus.h) | Public C11 API & FIPS 203 / FIPS 204 / MPC / TCP / X.509 structs |
| [`src/keccak.c`](src/keccak.c) | FIPS 202 Keccak-f[1600] (SHA3-256/512, SHAKE128/256), constant-time helpers, PEM, CSPRNG |
| [`src/simd_ntt.c`](src/simd_ntt.c) | Runtime-dispatched 256-bit AVX2 Montgomery NTT (8-wide `ML-DSA-65`, 16-wide `ML-KEM-768`) + scalar fallback |
| [`src/mlkem768.c`](src/mlkem768.c) | Complete NIST FIPS 203 `ML-KEM-768` + SPKI DER/PEM |
| [`src/mldsa65.c`](src/mldsa65.c) | Complete NIST FIPS 204 `ML-DSA-65` + SPKI DER/PEM |
| [`src/threshold_dsa.c`](src/threshold_dsa.c) | 3-of-5 RSS DKG, Proactive Epoch Refresh, 3-round signing, Identifiable Byzantine Abort & failover |
| [`src/threshold_kem.c`](src/threshold_kem.c) | 3-of-5 RSS DKG, distributed decapsulation, single-replacement FO blame isolation & CCA2 guard |
| [`src/x509_pq.c`](src/x509_pq.c) | Clean-room RFC 5280 ASN.1 DER PQ X.509v3 CA signed by 3-of-5 quorums |
| [`src/mpc_net.c`](src/mpc_net.c) | Live 5-node POSIX TCP loopback MPC cluster (`pthread` + `TCP_NODELAY`, TSan-clean) |
| [`src/chaos.c`](src/chaos.c) | 16-attack chaos suite, live 4-way OpenSSL oracle, AVX2 benchmarks & HTML/SVG report generator |
| [`tests/test_cerberus.c`](tests/test_cerberus.c) | Standalone automated C11 unit, AVX2 parity, MPC, TCP, and OpenSSL test suite |
| [`docs/lab.html`](docs/lab.html) & [`docs/mpc_browser.js`](docs/mpc_browser.js) | Interactive real-crypto 3-of-5 Threshold MPC Studio running live in browser |

---

## Author

**Jacob William Dishongh** (`@jdishongh3`) — Principal AI Security Architect, Adversarial Systems Researcher & Author of *The Trajectory Gap: Hostile Context, Agent Boundaries, and the New Doctrine of Enterprise AI Security* (ISBN `979-8-1541-3749-9`).

Licensed under the [MIT License](LICENSE).
