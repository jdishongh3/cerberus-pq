#include "cerberus/cerberus.h"

#include <string.h>

/* Minimal clean-room ASN.1 DER buffer builder in Pure C11. */
typedef struct {
    uint8_t *buf;
    size_t   len;
    size_t   cap;
    bool     err;
} der_buf_t;

static void db_push(der_buf_t *d, const uint8_t *src, size_t n) {
    if (d->err || d->len + n > d->cap) { d->err = true; return; }
    memcpy(d->buf + d->len, src, n);
    d->len += n;
}

static void db_push1(der_buf_t *d, uint8_t b) { db_push(d, &b, 1); }

static size_t der_tlv_write(uint8_t *out, size_t cap, uint8_t tag,
                            const uint8_t *content, size_t clen) {
    der_buf_t d = {out, 0, cap, false};
    db_push1(&d, tag);
    if (clen < 128) {
        db_push1(&d, (uint8_t)clen);
    } else if (clen < 256) {
        db_push1(&d, 0x81u);
        db_push1(&d, (uint8_t)clen);
    } else {
        db_push1(&d, 0x82u);
        db_push1(&d, (uint8_t)(clen >> 8));
        db_push1(&d, (uint8_t)(clen & 0xFFu));
    }
    db_push(&d, content, clen);
    return d.err ? 0 : d.len;
}

static size_t der_alg_mldsa65(uint8_t *out, size_t cap) {
    /* SEQUENCE { OID 2.16.840.1.101.3.4.3.18 } */
    static const uint8_t kOid[] = {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12};
    return der_tlv_write(out, cap, 0x30u, kOid, sizeof(kOid));
}

static size_t der_dn(uint8_t *out, size_t cap, const char *cn, const char *org) {
    uint8_t tmp1[256], tmp2[256], set1[300], set2[300], inner[640];
    static const uint8_t kOidO[]  = {0x06, 0x03, 0x55, 0x04, 0x0a};
    static const uint8_t kOidCN[] = {0x06, 0x03, 0x55, 0x04, 0x03};

    der_buf_t a = {tmp1, 0, sizeof(tmp1), false};
    db_push(&a, kOidO, sizeof(kOidO));
    uint8_t u1[200];
    size_t u1n = der_tlv_write(u1, sizeof(u1), 0x0Cu, (const uint8_t *)org, strlen(org));
    db_push(&a, u1, u1n);
    uint8_t s1[256];
    size_t s1n = der_tlv_write(s1, sizeof(s1), 0x30u, a.buf, a.len);
    size_t r1n = der_tlv_write(set1, sizeof(set1), 0x31u, s1, s1n);

    der_buf_t b = {tmp2, 0, sizeof(tmp2), false};
    db_push(&b, kOidCN, sizeof(kOidCN));
    uint8_t u2[200];
    size_t u2n = der_tlv_write(u2, sizeof(u2), 0x0Cu, (const uint8_t *)cn, strlen(cn));
    db_push(&b, u2, u2n);
    uint8_t s2[256];
    size_t s2n = der_tlv_write(s2, sizeof(s2), 0x30u, b.buf, b.len);
    size_t r2n = der_tlv_write(set2, sizeof(set2), 0x31u, s2, s2n);

    der_buf_t all = {inner, 0, sizeof(inner), false};
    db_push(&all, set1, r1n);
    db_push(&all, set2, r2n);
    return der_tlv_write(out, cap, 0x30u, all.buf, all.len);
}

/* Mint an RFC 5280 PQ X.509v3 certificate signed jointly by 3-of-5 custodians (ZERO single CA secret key!). */
size_t cerb_x509_mint_threshold_cert(const cerb_tdsa_cluster_t *ca_cluster,
                                     const int quorum[THRESH_T],
                                     const uint8_t subject_pk[DSA_PKBYTES],
                                     const char *issuer_cn,
                                     const char *subject_cn,
                                     bool is_ca,
                                     uint64_t serial,
                                     uint8_t *der_out,
                                     size_t der_cap) {
    uint8_t tbs_inner[4096];
    der_buf_t tb = {tbs_inner, 0, sizeof(tbs_inner), false};

    /* [0] EXPLICIT INTEGER 2 (v3) */
    static const uint8_t kVer[] = {0xA0, 0x03, 0x02, 0x01, 0x02};
    db_push(&tb, kVer, sizeof(kVer));

    /* Serial INTEGER */
    uint8_t sb[10];
    sb[0] = (uint8_t)((serial >> 8) & 0x7Fu);
    sb[1] = (uint8_t)(serial & 0xFFu);
    uint8_t ser[16];
    size_t sern = der_tlv_write(ser, sizeof(ser), 0x02u, sb, 2);
    db_push(&tb, ser, sern);

    /* Signature AlgorithmIdentifier: ML-DSA-65 */
    uint8_t aid[32];
    size_t aidn = der_alg_mldsa65(aid, sizeof(aid));
    db_push(&tb, aid, aidn);

    /* Issuer DN */
    uint8_t dn_buf[512];
    size_t inn = der_dn(dn_buf, sizeof(dn_buf), issuer_cn, "Cerberus-PQ Threshold CA");
    db_push(&tb, dn_buf, inn);

    /* Validity { 250101000000Z, 350101000000Z } */
    uint8_t v1[32], v2[32], vcat[64], val[80];
    size_t v1n = der_tlv_write(v1, sizeof(v1), 0x17u, (const uint8_t *)"250101000000Z", 13);
    size_t v2n = der_tlv_write(v2, sizeof(v2), 0x17u, (const uint8_t *)"350101000000Z", 13);
    memcpy(vcat, v1, v1n); memcpy(vcat + v1n, v2, v2n);
    size_t valn = der_tlv_write(val, sizeof(val), 0x30u, vcat, v1n + v2n);
    db_push(&tb, val, valn);

    /* Subject DN */
    size_t subn = der_dn(dn_buf, sizeof(dn_buf), subject_cn, "Cerberus-PQ Threshold CA");
    db_push(&tb, dn_buf, subn);

    /* SubjectPublicKeyInfo (ML-DSA-65) */
    uint8_t spki[DSA_SPKI_LEN];
    cerb_dsa_encode_spki(subject_pk, spki);
    db_push(&tb, spki, sizeof(spki));

    /* Extensions [3] EXPLICIT SEQUENCE OF Extension */
    uint8_t exts_in[512];
    der_buf_t ex = {exts_in, 0, sizeof(exts_in), false};
    /* BasicConstraints */
    static const uint8_t kBcCA[]   = {0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff};
    static const uint8_t kBcLeaf[] = {0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00};
    if (is_ca) db_push(&ex, kBcCA, sizeof(kBcCA));
    else       db_push(&ex, kBcLeaf, sizeof(kBcLeaf));

    /* KeyUsage */
    static const uint8_t kKuCA[]   = {0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06};
    static const uint8_t kKuLeaf[] = {0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80};
    if (is_ca) db_push(&ex, kKuCA, sizeof(kKuCA));
    else       db_push(&ex, kKuLeaf, sizeof(kKuLeaf));

    if (!is_ca) {
        uint8_t gn[160], gns[180], oct[200], san_in[220], san[240];
        size_t gnn = der_tlv_write(gn, sizeof(gn), 0x82u, (const uint8_t *)subject_cn, strlen(subject_cn));
        size_t gsn = der_tlv_write(gns, sizeof(gns), 0x30u, gn, gnn);
        size_t ocn = der_tlv_write(oct, sizeof(oct), 0x04u, gns, gsn);
        static const uint8_t kOidSan[] = {0x06, 0x03, 0x55, 0x1d, 0x11};
        memcpy(san_in, kOidSan, sizeof(kOidSan));
        memcpy(san_in + sizeof(kOidSan), oct, ocn);
        size_t sann = der_tlv_write(san, sizeof(san), 0x30u, san_in, sizeof(kOidSan) + ocn);
        db_push(&ex, san, sann);
    }
    uint8_t ext_seq[540], ext_wrap[560];
    size_t esn = der_tlv_write(ext_seq, sizeof(ext_seq), 0x30u, ex.buf, ex.len);
    size_t ewn = der_tlv_write(ext_wrap, sizeof(ext_wrap), 0xA3u, ext_seq, esn);
    db_push(&tb, ext_wrap, ewn);
    if (tb.err) return 0;

    uint8_t tbs_der[4096];
    size_t tbs_len = der_tlv_write(tbs_der, sizeof(tbs_der), 0x30u, tb.buf, tb.len);
    if (tbs_len == 0) return 0;

    /* Sign TBSCertificate via 3-of-5 distributed Threshold ML-DSA-65 (NO SINGLE CA PRIVATE KEY!) */
    cerb_tdsa_sign_result_t sres = cerb_tdsa_sign_quorum(ca_cluster, quorum, tbs_der, tbs_len, NULL, 0);
    if (!sres.ok) return 0;

    uint8_t sig_bits_in[1 + DSA_SIGBYTES], sig_bits[16 + DSA_SIGBYTES];
    sig_bits_in[0] = 0x00u;
    memcpy(sig_bits_in + 1, sres.sig, DSA_SIGBYTES);
    size_t sbn = der_tlv_write(sig_bits, sizeof(sig_bits), 0x03u, sig_bits_in, sizeof(sig_bits_in));

    uint8_t cert_in[8192];
    der_buf_t cb = {cert_in, 0, sizeof(cert_in), false};
    db_push(&cb, tbs_der, tbs_len);
    db_push(&cb, aid, aidn);
    db_push(&cb, sig_bits, sbn);
    if (cb.err) return 0;

    return der_tlv_write(der_out, der_cap, 0x30u, cb.buf, cb.len);
}
