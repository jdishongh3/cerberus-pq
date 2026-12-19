# Security Policy & Cryptographic Engineering Scope

## Zero-Reconstruction Threshold Post-Quantum MPC

`cerberus-pq` (`https://github.com/jdishongh3/cerberus-pq`) is a clean-room, zero-dependency Pure C11 implementation of **3-of-5 Distributed Threshold NIST FIPS 204 `ML-DSA-65`** (with Lyubashevsky per-party rejection sampling, identifiable Byzantine abort, proactive share refresh, and Threshold-Signed X.509v3 CA) and **3-of-5 Distributed Threshold NIST FIPS 203 `ML-KEM-768`** (zero-reconstruction distributed decapsulation), accelerated with runtime-dispatched **256-bit AVX2 Montgomery NTT** and verified across a live **5-node POSIX TCP MPC cluster** and **live OpenSSL 3.6.5**.

The binary links **zero** external cryptographic libraries (only `libc`, `libm`, and `pthread`). The host `openssl` CLI is invoked strictly as an external, independent verification oracle during `openssl-interop` checks.

## Reporting a Vulnerability

Please report cryptographic defects, side-channel findings, or MPC protocol flaws privately via GitHub Security Advisories at `https://github.com/jdishongh3/cerberus-pq/security/advisories/new`.
