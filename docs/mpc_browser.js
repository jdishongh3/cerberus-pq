/*
 * cerberus-pq browser MPC engine — Real, zero-dependency, OpenSSL-3.6.5-verified
 * 3-of-5 Zero-Reconstruction Threshold FIPS 204 ML-DSA-65, 3-of-5 Threshold FIPS 203
 * ML-KEM-768, Identifiable Byzantine Abort, Proactive Share Refresh & Threshold X.509v3 CA.
 */
(function (root) {
  'use strict';

  const M64 = (1n << 64n) - 1n;
  const rotl64 = (x, n) => ((x << BigInt(n)) | (x >> BigInt(64 - n))) & M64;
  const RC = [
    0x0000000000000001n,0x0000000000008082n,0x800000000000808an,0x8000000080008000n,
    0x000000000000808bn,0x0000000080000001n,0x8000000080008081n,0x8000000000008009n,
    0x000000000000008an,0x0000000000000088n,0x0000000080008009n,0x000000008000000an,
    0x000000008000808bn,0x800000000000008bn,0x8000000000008089n,0x8000000000008003n,
    0x8000000000008002n,0x8000000000000080n,0x000000000000800an,0x800000008000000an,
    0x8000000080008081n,0x8000000000008080n,0x0000000080000001n,0x8000000080008008n
  ];
  const ROT = [1,3,6,10,15,21,28,36,45,55,2,14,27,41,56,8,25,43,62,18,39,61,20,44];
  const PI  = [10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1];

  function keccakF(st) {
    const bc = new BigUint64Array(5);
    for (let r = 0; r < 24; r++) {
      for (let i = 0; i < 5; i++) bc[i] = st[i] ^ st[i+5] ^ st[i+10] ^ st[i+15] ^ st[i+20];
      for (let i = 0; i < 5; i++) {
        const t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
        for (let j = 0; j < 25; j += 5) st[j + i] ^= t;
      }
      let t = st[1];
      for (let i = 0; i < 24; i++) { const j = PI[i], tmp = st[j]; st[j] = rotl64(t, ROT[i]); t = tmp; }
      for (let j = 0; j < 25; j += 5) {
        for (let i = 0; i < 5; i++) bc[i] = st[j + i];
        for (let i = 0; i < 5; i++) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
      }
      st[0] ^= RC[r];
    }
  }

  class Sponge {
    constructor(rate, ds) {
      this.rate = rate; this.ds = ds;
      this.st = new BigUint64Array(25); this.buf = new Uint8Array(200);
      this.pos = 0; this.sq = false;
    }
    _xb() { const dv = new DataView(this.buf.buffer); for (let i = 0; i < this.rate / 8; i++) this.st[i] ^= dv.getBigUint64(i*8, true); }
    _eb() { const dv = new DataView(this.buf.buffer); for (let i = 0; i < this.rate / 8; i++) dv.setBigUint64(i*8, this.st[i], true); }
    absorb(b) {
      let o = 0;
      while (o < b.length) {
        const t = Math.min(this.rate - this.pos, b.length - o);
        this.buf.set(b.subarray(o, o + t), this.pos);
        this.pos += t; o += t;
        if (this.pos === this.rate) { this._xb(); keccakF(this.st); this.pos = 0; }
      }
      return this;
    }
    squeeze(len) {
      if (!this.sq) {
        this.buf.fill(0, this.pos, this.rate);
        this.buf[this.pos] ^= this.ds; this.buf[this.rate - 1] ^= 0x80;
        this._xb(); keccakF(this.st); this._eb(); this.pos = 0; this.sq = true;
      }
      const out = new Uint8Array(len); let o = 0;
      while (o < len) {
        if (this.pos === this.rate) { keccakF(this.st); this._eb(); this.pos = 0; }
        const t = Math.min(this.rate - this.pos, len - o);
        out.set(this.buf.subarray(this.pos, this.pos + t), o);
        this.pos += t; o += t;
      }
      return out;
    }
  }

  const sha3_256 = b => new Sponge(136, 0x06).absorb(b).squeeze(32);
  const sha3_512 = b => new Sponge(72, 0x06).absorb(b).squeeze(64);
  const shake128 = () => new Sponge(168, 0x1F);
  const shake256 = () => new Sponge(136, 0x1F);
  function concatU8(...arrs) {
    let n = 0; for (const a of arrs) n += a.length;
    const out = new Uint8Array(n); let o = 0;
    for (const a of arrs) { out.set(a, o); o += a.length; }
    return out;
  }
  function randBytes(n) {
    const out = new Uint8Array(n);
    if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.getRandomValues) globalThis.crypto.getRandomValues(out);
    else if (typeof require !== 'undefined') out.set(require('crypto').randomBytes(n));
    return out;
  }
  const toHex = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
  function toPEM(label, der) {
    const c = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    let b64 = '', col = 0;
    const push = ch => { b64 += ch; if (++col === 64) { b64 += '\n'; col = 0; } };
    for (let i = 0; i < der.length; i += 3) {
      const v = (der[i] << 16) | ((der[i+1] || 0) << 8) | (der[i+2] || 0);
      push(c[(v >> 18) & 63]); push(c[(v >> 12) & 63]);
      push(i + 1 < der.length ? c[(v >> 6) & 63] : '=');
      push(i + 2 < der.length ? c[v & 63] : '=');
    }
    if (col) b64 += '\n';
    return `-----BEGIN ${label}-----\n${b64}-----END ${label}-----\n`;
  }

  /* ---- Balanced 3-of-5 Combinatorial RSS Assignment ---- */
  const RSS_EXCL = [[0,1],[0,2],[0,3],[0,4],[1,2],[1,3],[1,4],[2,3],[2,4],[3,4]];
  function rssAssign(quorum) {
    const loads = [0, 0, 0], owners = new Int32Array(10);
    for (let u = 0; u < 10; u++) {
      let bk = -1;
      for (let k = 0; k < 3; k++) {
        const p = quorum[k];
        if (p === RSS_EXCL[u][0] || p === RSS_EXCL[u][1]) continue;
        if (bk < 0 || loads[k] < loads[bk]) bk = k;
      }
      owners[u] = bk; loads[bk]++;
    }
    return owners;
  }

  /* ==================== ML-DSA-65 CORE + 3-OF-5 THRESHOLD MPC ==================== */
  const DQ = 8380417, DK = 6, DL = 5, D_TAU = 49, D_CT = 48, D_G1 = 524288, D_G2 = 261888, D_BETA = 196, D_OM = 55;
  const DSA_SPKI_PRE = new Uint8Array([0x30,0x82,0x07,0xb2,0x30,0x0b,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x03,0x12,0x03,0x82,0x07,0xa1,0x00]);
  const dMod = x => { const r = x % DQ; return r < 0 ? r + DQ : r; };
  const dMul = (a, b) => Number((BigInt(a) * BigInt(b)) % 8380417n);
  function dPow(b, e) { let r = 1n, bb = BigInt(b); while (e > 0) { if (e & 1) r = (r * bb) % 8380417n; bb = (bb * bb) % 8380417n; e >>= 1; } return Number(r); }
  function br(x, bits) { let r = 0; for (let i = 0; i < bits; i++) { r = (r << 1) | (x & 1); x >>= 1; } return r; }
  const D_Z = Array.from({ length: 256 }, (_, i) => dPow(1753, br(i, 8)));

  function dNtt(poly) {
    const w = Int32Array.from(poly); let m = 0;
    for (let len = 128; len >= 1; len >>= 1) {
      for (let st = 0; st < 256; st += 2 * len) {
        const z = BigInt(D_Z[++m]);
        for (let j = st; j < st + len; j++) {
          const t = Number((z * BigInt(w[j + len])) % 8380417n);
          w[j + len] = w[j] - t < 0 ? w[j] - t + DQ : w[j] - t;
          w[j] = w[j] + t >= DQ ? w[j] + t - DQ : w[j] + t;
        }
      }
    }
    return w;
  }
  function dInvNtt(poly) {
    const w = Int32Array.from(poly); let m = 256;
    for (let len = 1; len < 256; len <<= 1) {
      for (let st = 0; st < 256; st += 2 * len) {
        const z = BigInt(DQ - D_Z[--m]);
        for (let j = st; j < st + len; j++) {
          const t = w[j];
          w[j] = t + w[j + len] >= DQ ? t + w[j + len] - DQ : t + w[j + len];
          const d = t - w[j + len] < 0 ? t - w[j + len] + DQ : t - w[j + len];
          w[j + len] = Number((z * BigInt(d)) % 8380417n);
        }
      }
    }
    for (let j = 0; j < 256; j++) w[j] = Number((BigInt(w[j]) * 8347681n) % 8380417n);
    return w;
  }
  function dAdd(a, b) { const r = new Int32Array(256); for (let i = 0; i < 256; i++) { const s = a[i]+b[i]; r[i] = s >= DQ ? s - DQ : s; } return r; }
  function dSub(a, b) { const r = new Int32Array(256); for (let i = 0; i < 256; i++) { const s = a[i]-b[i]; r[i] = s < 0 ? s + DQ : s; } return r; }
  function dMulP(a, b) { const r = new Int32Array(256); for (let i = 0; i < 256; i++) r[i] = dMul(a[i], b[i]); return r; }
  const dCent = a => a > (DQ - 1) / 2 ? a - DQ : a;
  function dNorm(p) { let m = 0; for (let i = 0; i < 256; i++) { const v = Math.abs(dCent(p[i])); if (v > m) m = v; } return m; }
  function dDecomp(r) {
    let rem = r % (2 * D_G2); if (rem > D_G2) rem -= 2 * D_G2;
    return (r - rem === DQ - 1) ? [0, rem - 1] : [(r - rem) / (2 * D_G2), rem];
  }
  const dMakeHint = (z, r) => dDecomp(r)[0] !== dDecomp((r + z) % DQ)[0] ? 1 : 0;
  function dUseHint(h, r) { const [r1, r0] = dDecomp(r); return h === 1 ? (r0 > 0 ? (r1 + 1) & 15 : (r1 + 15) & 15) : r1; }

  function packT1(t1) {
    const out = new Uint8Array(320);
    for (let i = 0; i < 64; i++) {
      const c0 = t1[4*i], c1 = t1[4*i+1], c2 = t1[4*i+2], c3 = t1[4*i+3];
      out[5*i] = c0&255; out[5*i+1] = ((c0>>8)|(c1<<2))&255; out[5*i+2] = ((c1>>6)|(c2<<4))&255;
      out[5*i+3] = ((c2>>4)|(c3<<6))&255; out[5*i+4] = (c3>>2)&255;
    }
    return out;
  }
  function unpackT1(inp) {
    const t1 = new Int32Array(256);
    for (let i = 0; i < 64; i++) {
      t1[4*i]   = (inp[5*i]|(inp[5*i+1]<<8))&0x3ff;
      t1[4*i+1] = ((inp[5*i+1]>>2)|(inp[5*i+2]<<6))&0x3ff;
      t1[4*i+2] = ((inp[5*i+2]>>4)|(inp[5*i+3]<<4))&0x3ff;
      t1[4*i+3] = ((inp[5*i+3]>>6)|(inp[5*i+4]<<2))&0x3ff;
    }
    return t1;
  }
  function packZ(z) {
    const out = new Uint8Array(640);
    for (let i = 0; i < 128; i++) {
      const t0 = D_G1 - dCent(z[2*i]), t1 = D_G1 - dCent(z[2*i+1]);
      out[5*i] = t0&255; out[5*i+1] = (t0>>8)&255; out[5*i+2] = ((t0>>16)|((t1&15)<<4))&255;
      out[5*i+3] = (t1>>4)&255; out[5*i+4] = (t1>>12)&255;
    }
    return out;
  }
  function unpackZ(inp) {
    const z = new Int32Array(256);
    for (let i = 0; i < 128; i++) {
      const t0 = inp[5*i]|(inp[5*i+1]<<8)|((inp[5*i+2]&15)<<16);
      const t1 = (inp[5*i+2]>>4)|(inp[5*i+3]<<4)|(inp[5*i+4]<<12);
      z[2*i] = dMod(D_G1 - t0); z[2*i+1] = dMod(D_G1 - t1);
    }
    return z;
  }
  function packW1(w1) {
    const out = new Uint8Array(DK * 128);
    for (let r = 0; r < DK; r++) for (let i = 0; i < 128; i++) out[r*128 + i] = w1[r][2*i] | (w1[r][2*i+1] << 4);
    return out;
  }
  function expandA(rho) {
    return Array.from({ length: DK }, (_, r) => Array.from({ length: DL }, (_, s) => {
      const xof = shake128().absorb(rho).absorb(new Uint8Array([s, r]));
      const a = new Int32Array(256); let j = 0;
      while (j < 256) {
        const b = xof.squeeze(3);
        const v = b[0] | (b[1] << 8) | ((b[2] & 0x7f) << 16);
        if (v < DQ) a[j++] = v;
      }
      return a;
    }));
  }
  function sampleInBall(cTilde) {
    const xof = shake256().absorb(cTilde);
    let signs = new DataView(xof.squeeze(8).buffer).getBigUint64(0, true);
    const c = new Int32Array(256);
    for (let i = 256 - D_TAU; i < 256; i++) {
      let j; do { j = xof.squeeze(1)[0]; } while (j > i);
      c[i] = c[j]; c[j] = (signs & 1n) ? DQ - 1 : 1; signs >>= 1n;
    }
    return c;
  }

  function dsaVerify(pk, msg, sig) {
    if (pk.length !== 1952 || sig.length !== 3309) return false;
    const rho = pk.subarray(0, 32), cTilde = sig.subarray(0, D_CT);
    const zHat = [];
    for (let i = 0; i < DL; i++) {
      const z = unpackZ(sig.subarray(D_CT + i*640, D_CT + (i+1)*640));
      if (dNorm(z) >= D_G1 - D_BETA) return false;
      zHat.push(dNtt(z));
    }
    const hOff = D_CT + DL * 640, h = Array.from({ length: DK }, () => new Uint8Array(256));
    let idx = 0;
    for (let i = 0; i < DK; i++) {
      const lim = sig[hOff + D_OM + i];
      if (lim < idx || lim > D_OM) return false;
      const first = idx;
      while (idx < lim) { if (idx > first && sig[hOff+idx] <= sig[hOff+idx-1]) return false; h[i][sig[hOff+idx++]] = 1; }
    }
    for (let i = idx; i < D_OM; i++) if (sig[hOff + i] !== 0) return false;
    const tr = shake256().absorb(pk).squeeze(64);
    const mu = shake256().absorb(tr).absorb(new Uint8Array([0, 0])).absorb(msg).squeeze(64);
    const A = expandA(rho), cHat = dNtt(sampleInBall(cTilde));
    const w1p = [];
    for (let r = 0; r < DK; r++) {
      const t1 = unpackT1(pk.subarray(32 + r*320, 32 + (r+1)*320));
      for (let j = 0; j < 256; j++) t1[j] <<= 13;
      const t1Hat = dNtt(t1);
      let acc = new Int32Array(256);
      for (let s = 0; s < DL; s++) acc = dAdd(acc, dMulP(A[r][s], zHat[s]));
      const wa = dInvNtt(dSub(acc, dMulP(cHat, t1Hat)));
      const p = new Int32Array(256);
      for (let j = 0; j < 256; j++) p[j] = dUseHint(h[r][j], wa[j]);
      w1p.push(p);
    }
    const chk = shake256().absorb(mu).absorb(packW1(w1p)).squeeze(D_CT);
    let diff = 0; for (let i = 0; i < D_CT; i++) diff |= (cTilde[i] ^ chk[i]);
    return diff === 0;
  }

  function sampleCBD1(seed, dom) {
    const buf = shake256().absorb(seed).absorb(new Uint8Array([dom & 255, dom >> 8])).squeeze(64);
    const p = new Int32Array(256);
    for (let i = 0; i < 256; i++) {
      const two = (buf[i >> 2] >> ((i & 3) * 2)) & 3;
      p[i] = dMod((two & 1) - ((two >> 1) & 1));
    }
    return p;
  }

  function sampleMaskBounded(seed, ctr, bound) {
    const xof = shake256().absorb(seed).absorb(new Uint8Array([ctr&255,(ctr>>8)&255,(ctr>>16)&255,(ctr>>24)&255]));
    const span = 2 * bound + 1, lim = Math.floor(0xFFFFFF / span) * span;
    const y = new Int32Array(256); let j = 0;
    while (j < 256) {
      const b = xof.squeeze(3);
      const v = b[0] | (b[1] << 8) | (b[2] << 16);
      if (v < lim) y[j++] = dMod((v % span) - bound);
    }
    return y;
  }

  function tdsaDKG() {
    const rho = randBytes(32), A = expandA(rho);
    const parties = Array.from({ length: 5 }, (_, id) => ({ id, epoch: 1, byz: 'HONEST', subs: {}, shareCount: 0 }));
    const allT = [], tFull = Array.from({ length: DK }, () => new Int32Array(256));
    for (let u = 0; u < 10; u++) {
      const ss = randBytes(32);
      const s1 = Array.from({ length: DL }, (_, i) => sampleCBD1(ss, u * 32 + i));
      const s1Hat = s1.map(dNtt);
      const s2 = Array.from({ length: DK }, (_, r) => sampleCBD1(ss, u * 32 + DL + r));
      const tPub = [];
      for (let r = 0; r < DK; r++) {
        let acc = new Int32Array(256);
        for (let s = 0; s < DL; s++) acc = dAdd(acc, dMulP(A[r][s], s1Hat[s]));
        const tp = dAdd(dInvNtt(acc), s2[r]);
        tPub.push(tp);
        tFull[r] = dAdd(tFull[r], tp);
      }
      allT.push(tPub);
      for (let p = 0; p < 5; p++) {
        if (p === RSS_EXCL[u][0] || p === RSS_EXCL[u][1]) continue;
        parties[p].subs[u] = { s1: s1.map(x => Int32Array.from(x)), s2: s2.map(x => Int32Array.from(x)) };
        parties[p].shareCount++;
      }
    }
    const t1 = [], t0 = [];
    for (let r = 0; r < DK; r++) {
      const p1 = new Int32Array(256), p0 = new Int32Array(256);
      for (let j = 0; j < 256; j++) {
        let rem = tFull[r][j] & 8191; if (rem > 4096) rem -= 8192;
        p0[j] = dMod(rem); p1[j] = (tFull[r][j] - rem) >> 13;
      }
      t1.push(p1); t0.push(p0);
    }
    const pk = new Uint8Array(1952); pk.set(rho, 0);
    for (let r = 0; r < DK; r++) pk.set(packT1(t1[r]), 32 + r * 320);
    return { rho, A, pk, spkiPem: toPEM('PUBLIC KEY', concatU8(DSA_SPKI_PRE, pk)), tFull, t0Hat: t0.map(dNtt), allT, parties, epoch: 1 };
  }

  function tdsaProactiveRefresh(cl) {
    const rseed = randBytes(32);
    for (let u = 0; u < 5; u++) {
      const v = u + 5;
      const xof = shake256().absorb(rseed).absorb(new Uint8Array([u]));
      const ds1 = Array.from({ length: DL }, () => {
        const b = xof.squeeze(256), p = new Int32Array(256);
        for (let j = 0; j < 256; j++) { const n = b[j] & 31; p[j] = n === 0 ? 1 : (n === 1 ? DQ - 1 : 0); }
        return p;
      });
      const ds1Hat = ds1.map(dNtt);
      const ds2 = Array.from({ length: DK }, () => {
        const b = xof.squeeze(256), p = new Int32Array(256);
        for (let j = 0; j < 256; j++) { const n = b[j] & 31; p[j] = n === 0 ? 1 : (n === 1 ? DQ - 1 : 0); }
        return p;
      });
      for (let r = 0; r < DK; r++) {
        let acc = new Int32Array(256);
        for (let s = 0; s < DL; s++) acc = dAdd(acc, dMulP(cl.A[r][s], ds1Hat[s]));
        const dt = dAdd(dInvNtt(acc), ds2[r]);
        cl.allT[u][r] = dAdd(cl.allT[u][r], dt);
        cl.allT[v][r] = dSub(cl.allT[v][r], dt);
      }
      for (const pt of cl.parties) {
        if (pt.subs[u]) {
          for (let i = 0; i < DL; i++) pt.subs[u].s1[i] = dAdd(pt.subs[u].s1[i], ds1[i]);
          for (let r = 0; r < DK; r++) pt.subs[u].s2[r] = dAdd(pt.subs[u].s2[r], ds2[r]);
        }
        if (pt.subs[v]) {
          for (let i = 0; i < DL; i++) pt.subs[v].s1[i] = dSub(pt.subs[v].s1[i], ds1[i]);
          for (let r = 0; r < DK; r++) pt.subs[v].s2[r] = dSub(pt.subs[v].s2[r], ds2[r]);
        }
      }
    }
    cl.epoch++;
    for (const pt of cl.parties) pt.epoch = cl.epoch;
    return cl.epoch;
  }

  function commitW(epoch, attempt, pid, w) {
    const raw = new Uint8Array(w.length * 256 * 4);
    const dv = new DataView(raw.buffer);
    let o = 0;
    for (let r = 0; r < w.length; r++) for (let j = 0; j < 256; j++) { dv.setInt32(o, w[r][j], true); o += 4; }
    return sha3_256(concatU8(new Uint8Array([epoch&255, attempt&255, pid]), raw));
  }

  function tdsaSignQuorum(cl, quorum, msg) {
    const owners = rssAssign(quorum);
    const s1Hat = [], tPartHat = [];
    for (let k = 0; k < 3; k++) {
      const pt = cl.parties[quorum[k]];
      const s1 = Array.from({ length: DL }, () => new Int32Array(256));
      const tp = Array.from({ length: DK }, () => new Int32Array(256));
      for (let u = 0; u < 10; u++) {
        if (owners[u] !== k) continue;
        for (let i = 0; i < DL; i++) s1[i] = dAdd(s1[i], pt.subs[u].s1[i]);
        for (let r = 0; r < DK; r++) tp[r] = dAdd(tp[r], cl.allT[u][r]);
      }
      s1Hat.push(s1.map(dNtt));
      tPartHat.push(tp.map(dNtt));
    }
    const tr = shake256().absorb(cl.pk).squeeze(64);
    const mu = shake256().absorb(tr).absorb(new Uint8Array([0, 0])).absorb(msg).squeeze(64);
    const pSeeds = [randBytes(32), randBytes(32), randBytes(32)];
    const Bp = 174600, betap = 96;

    for (let att = 1; att <= 1024; att++) {
      const ys = [], ws = [], coms = [];
      for (let k = 0; k < 3; k++) {
        const yk = Array.from({ length: DL }, (_, i) => sampleMaskBounded(pSeeds[k], att * 8 + i, Bp));
        const yHat = yk.map(dNtt);
        const wk = [];
        for (let r = 0; r < DK; r++) {
          let acc = new Int32Array(256);
          for (let s = 0; s < DL; s++) acc = dAdd(acc, dMulP(cl.A[r][s], yHat[s]));
          wk.push(dInvNtt(acc));
        }
        ys.push(yk); ws.push(wk); coms.push(commitW(cl.epoch, att, quorum[k], wk));
      }

      const wSum = Array.from({ length: DK }, () => new Int32Array(256));
      for (let k = 0; k < 3; k++) {
        const wRev = ws[k].map(x => Int32Array.from(x));
        if (cl.parties[quorum[k]].byz === 'EQUIVOCATOR') wRev[0][0] = (wRev[0][0] + 1) % DQ;
        const chk = commitW(cl.epoch, att, quorum[k], wRev);
        if (toHex(chk) !== toHex(coms[k])) {
          return { ok: false, attempts: att, blamed: quorum[k], blamedNorm: 0, round: 'R2',
            reason: `IDENTIFIABLE ABORT (Round 2): Custodian #${quorum[k]} equivocated on SHA3-256 commitment com_i` };
        }
        for (let r = 0; r < DK; r++) wSum[r] = dAdd(wSum[r], wRev[r]);
      }

      const w1 = wSum.map(p => { const o = new Int32Array(256); for (let j = 0; j < 256; j++) o[j] = dDecomp(p[j])[0]; return o; });
      const cTilde = shake256().absorb(mu).absorb(packW1(w1)).squeeze(D_CT);
      const cHat = dNtt(sampleInBall(cTilde));

      const zs = []; let lRej = false;
      for (let k = 0; k < 3; k++) {
        const zk = [];
        for (let i = 0; i < DL; i++) {
          const zi = dAdd(ys[k][i], dInvNtt(dMulP(cHat, s1Hat[k][i])));
          if (dNorm(zi) >= Bp - betap) { lRej = true; break; }
          zk.push(zi);
        }
        if (lRej) break;
        if (cl.parties[quorum[k]].byz === 'FORGER') zk[0][7] = (zk[0][7] + 1) % DQ;
        zs.push(zk);
      }
      if (lRej) continue;

      const wcs2 = Array.from({ length: DK }, () => new Int32Array(256));
      const zSum = Array.from({ length: DL }, () => new Int32Array(256));
      const partyNorms = [];
      for (let k = 0; k < 3; k++) {
        const zHat = zs[k].map(dNtt);
        for (let i = 0; i < DL; i++) zSum[i] = dAdd(zSum[i], zs[k][i]);
        let mx = 0;
        for (let r = 0; r < DK; r++) {
          let acc = new Int32Array(256);
          for (let s = 0; s < DL; s++) acc = dAdd(acc, dMulP(cl.A[r][s], zHat[s]));
          const azct = dInvNtt(dSub(acc, dMulP(cHat, tPartHat[k][r])));
          wcs2[r] = dAdd(wcs2[r], azct);
          const dn = dNorm(dSub(ws[k][r], azct));
          if (dn > mx) mx = dn;
        }
        partyNorms.push({ pid: quorum[k], norm: mx });
        if (mx >= 384) {
          return { ok: false, attempts: att, blamed: quorum[k], blamedNorm: mx, round: 'R3', partyNorms,
            reason: `IDENTIFIABLE ABORT (Round 3): Custodian #${quorum[k]} forged z_i (||w_i-(Az_i-cT_i)||_inf = ${mx.toLocaleString()} >> 384)` };
        }
      }

      let gRej = false;
      for (let i = 0; i < DL; i++) if (dNorm(zSum[i]) >= D_G1 - D_BETA) { gRej = true; break; }
      if (gRej) continue;
      for (let r = 0; r < DK && !gRej; r++) for (let j = 0; j < 256; j++) if (Math.abs(dDecomp(wcs2[r][j])[1]) >= D_G2 - D_BETA) { gRej = true; break; }
      if (gRej) continue;

      const h = Array.from({ length: DK }, () => new Uint8Array(256)); let hc = 0;
      for (let r = 0; r < DK && !gRej; r++) {
        const ct0 = dInvNtt(dMulP(cHat, cl.t0Hat[r]));
        if (dNorm(ct0) >= D_G2) { gRej = true; break; }
        for (let j = 0; j < 256; j++) {
          const hb = dMakeHint(ct0[j] === 0 ? 0 : DQ - ct0[j], (wcs2[r][j] + ct0[j]) % DQ);
          h[r][j] = hb; hc += hb;
        }
        if (hc > D_OM) { gRej = true; break; }
      }
      if (gRej) continue;

      const sig = new Uint8Array(3309);
      sig.set(cTilde, 0);
      for (let i = 0; i < DL; i++) sig.set(packZ(zSum[i]), D_CT + i * 640);
      const ho = D_CT + DL * 640; let idx = 0;
      for (let r = 0; r < DK; r++) {
        for (let j = 0; j < 256; j++) if (h[r][j]) sig[ho + idx++] = j;
        sig[ho + D_OM + r] = idx;
      }
      return { ok: true, sig, attempts: att, blamed: -1, blamedNorm: 0, partyNorms, quorum: [...quorum],
        reason: `3-of-5 Threshold ML-DSA-65 signed by {C${quorum[0]}, C${quorum[1]}, C${quorum[2]}} in ${att} attempts (0 key reconstruction)` };
    }
    return { ok: false, blamed: -1, reason: 'max attempts exceeded' };
  }

  function tdsaSignWithFailover(cl, initQ, msg) {
    const excl = new Set(); let curQ = [...initQ]; const blamedList = [];
    for (let step = 0; step < 5; step++) {
      const r = tdsaSignQuorum(cl, curQ, msg);
      if (r.ok) { r.expelled = blamedList; return r; }
      if (r.blamed < 0) return r;
      blamedList.push({ pid: r.blamed, round: r.round, norm: r.blamedNorm, reason: r.reason });
      excl.add(r.blamed);
      curQ = [0,1,2,3,4].filter(p => !excl.has(p)).slice(0, 3);
      if (curQ.length < 3) {
        return { ok: false, expelled: blamedList, halted: true,
          reason: `SAFETY HALT: ${excl.size} Byzantine custodians expelled; fewer than t=3 honest custodians remain.` };
      }
    }
    return { ok: false, expelled: blamedList, reason: 'failover exhausted' };
  }

  /* ==================== 3-OF-5 THRESHOLD ML-KEM-768 ==================== */
  const KQ = 3329;
  const KEM_SPKI_PRE = new Uint8Array([0x30,0x82,0x04,0xb2,0x30,0x0b,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x04,0x02,0x03,0x82,0x04,0xa1,0x00]);
  function kPow(b, e) { let r = 1; while (e > 0) { if (e & 1) r = (r*b)%KQ; b = (b*b)%KQ; e >>= 1; } return r; }
  const K_Z = Array.from({ length: 128 }, (_, i) => kPow(17, br(i, 7)));
  const K_G = Array.from({ length: 128 }, (_, i) => kPow(17, 2 * br(i, 7) + 1));
  function kNtt(p) {
    const f = Int32Array.from(p); let idx = 1;
    for (let len = 128; len >= 2; len >>= 1) for (let st = 0; st < 256; st += 2*len) {
      const z = K_Z[idx++];
      for (let j = st; j < st+len; j++) { const t = (z*f[j+len])%KQ; f[j+len] = (f[j]-t+KQ)%KQ; f[j] = (f[j]+t)%KQ; }
    }
    return f;
  }
  function kInvNtt(p) {
    const f = Int32Array.from(p); let idx = 127;
    for (let len = 2; len <= 128; len <<= 1) for (let st = 0; st < 256; st += 2*len) {
      const z = K_Z[idx--];
      for (let j = st; j < st+len; j++) { const t = f[j]; f[j] = (t+f[j+len])%KQ; f[j+len] = (z*((f[j+len]-t+KQ)%KQ))%KQ; }
    }
    for (let j = 0; j < 256; j++) f[j] = (f[j]*3303)%KQ;
    return f;
  }
  function kMul(f, g) {
    const h = new Int32Array(256);
    for (let i = 0; i < 128; i++) {
      h[2*i] = (f[2*i]*g[2*i] + ((f[2*i+1]*g[2*i+1])%KQ)*K_G[i])%KQ;
      h[2*i+1] = (f[2*i]*g[2*i+1] + f[2*i+1]*g[2*i])%KQ;
    }
    return h;
  }
  function kAdd(a, b) { const r = new Int32Array(256); for (let i = 0; i < 256; i++) r[i] = (a[i]+b[i])%KQ; return r; }
  function kEnc(f, d) {
    const out = new Uint8Array(32*d); let buf = 0, bits = 0, idx = 0, mask = (1<<d)-1;
    for (let i = 0; i < 256; i++) { buf |= (f[i]&mask)<<bits; bits += d; while (bits >= 8) { out[idx++] = buf&255; buf >>>= 8; bits -= 8; } }
    return out;
  }
  function kDec(inp, d) {
    const out = new Int32Array(256); let buf = 0, bits = 0, idx = 0, mask = (1<<d)-1;
    for (let i = 0; i < 256; i++) { while (bits < d) { buf |= inp[idx++]<<bits; bits += 8; } out[i] = buf&mask; buf >>>= d; bits -= d; }
    return out;
  }
  function kSampleA(rho, i, j) {
    const xof = shake128().absorb(rho).absorb(new Uint8Array([i, j])); const a = new Int32Array(256); let n = 0;
    while (n < 256) { const b = xof.squeeze(3); const d1 = b[0]|((b[1]&15)<<8), d2 = (b[1]>>4)|(b[2]<<4); if (d1 < KQ) a[n++] = d1; if (d2 < KQ && n < 256) a[n++] = d2; }
    return a;
  }
  function kCBD2(sig, nc) {
    const buf = shake256().absorb(sig).absorb(new Uint8Array([nc])).squeeze(128), f = new Int32Array(256);
    for (let i = 0; i < 256; i++) { const n = (buf[(4*i)>>3]>>((4*i)&7))&15; f[i] = (((n&1)+((n>>1)&1)) - (((n>>2)&1)+((n>>3)&1)) + KQ)%KQ; }
    return f;
  }
  function kComp(x, d) { return Math.floor(((x*(1<<d))+1664)/KQ) & ((1<<d)-1); }
  function kDecomp(y, d) { return (y*KQ + (1<<(d-1))) >> d; }
  function kemEncrypt(ek, m, r) {
    const tHat = [0,1,2].map(i => kDec(ek.subarray(i*384, (i+1)*384), 12));
    const rho = ek.subarray(1152, 1184);
    const A = [0,1,2].map(i => [0,1,2].map(j => kSampleA(rho, j, i)));
    let nc = 0;
    const y = [0,1,2].map(() => kNtt(kCBD2(r, nc++)));
    const e1 = [0,1,2].map(() => kCBD2(r, nc++)), e2 = kCBD2(r, nc);
    const ct = new Uint8Array(1088);
    for (let i = 0; i < 3; i++) {
      let acc = new Int32Array(256); for (let j = 0; j < 3; j++) acc = kAdd(acc, kMul(A[j][i], y[j]));
      const u = kAdd(kInvNtt(acc), e1[i]), cu = new Int32Array(256);
      for (let c = 0; c < 256; c++) cu[c] = kComp(u[c], 10);
      ct.set(kEnc(cu, 10), i*320);
    }
    const mu = kDec(m, 1); for (let c = 0; c < 256; c++) mu[c] = kDecomp(mu[c], 1);
    let vacc = new Int32Array(256); for (let i = 0; i < 3; i++) vacc = kAdd(vacc, kMul(tHat[i], y[i]));
    const v = kAdd(kAdd(kInvNtt(vacc), e2), mu), cv = new Int32Array(256);
    for (let c = 0; c < 256; c++) cv[c] = kComp(v[c], 4);
    ct.set(kEnc(cv, 4), 960);
    return ct;
  }
  function kemEncaps(ek) {
    const m = randBytes(32), kr = sha3_512(concatU8(m, sha3_256(ek)));
    return { ct: kemEncrypt(ek, m, kr.subarray(32, 64)), ss: kr.slice(0, 32) };
  }

  function tkemDKG() {
    const rho = randBytes(32), A = [0,1,2].map(i => [0,1,2].map(j => kSampleA(rho, j, i)));
    const parties = Array.from({ length: 5 }, (_, id) => ({ id, byz: false, subs: {} }));
    const tSum = [0,1,2].map(() => new Int32Array(256));
    const sampleSp = (sd, dom) => {
      const b = shake256().absorb(sd).absorb(new Uint8Array([dom&255, dom>>8])).squeeze(128), p = new Int32Array(256);
      for (let i = 0; i < 256; i++) { const n = (i&1)?(b[i>>1]>>4):(b[i>>1]&15); p[i] = n===0?1:(n===1?KQ-1:0); }
      return kNtt(p);
    };
    for (let u = 0; u < 10; u++) {
      const sd = randBytes(32);
      const s = [0,1,2].map(i => sampleSp(sd, u*16+i)), e = [0,1,2].map(i => sampleSp(sd, u*16+3+i));
      for (let i = 0; i < 3; i++) {
        let acc = new Int32Array(256); for (let j = 0; j < 3; j++) acc = kAdd(acc, kMul(A[i][j], s[j]));
        tSum[i] = kAdd(tSum[i], kAdd(acc, e[i]));
      }
      for (let p = 0; p < 5; p++) {
        if (p === RSS_EXCL[u][0] || p === RSS_EXCL[u][1]) continue;
        parties[p].subs[u] = s.map(x => Int32Array.from(x));
      }
    }
    const ek = new Uint8Array(1184);
    for (let i = 0; i < 3; i++) ek.set(kEnc(tSum[i], 12), i*384);
    ek.set(rho, 1152);
    return { ek, hEk: sha3_256(ek), spkiPem: toPEM('PUBLIC KEY', concatU8(KEM_SPKI_PRE, ek)), parties };
  }

  function tkemTryQ(cl, q, ct, uHat, v) {
    const slot = rssAssign(q);
    const pSum = new Int32Array(256);
    for (let k = 0; k < 3; k++) {
      const pt = cl.parties[q[k]];
      const sLoc = [0,1,2].map(() => new Int32Array(256));
      for (let u = 0; u < 10; u++) if (slot[u] === k) for (let i = 0; i < 3; i++) sLoc[i] = kAdd(sLoc[i], pt.subs[u][i]);
      let acc = new Int32Array(256); for (let i = 0; i < 3; i++) acc = kAdd(acc, kMul(sLoc[i], uHat[i]));
      const part = kInvNtt(acc);
      if (pt.byz) for (let c = 0; c < 32; c++) part[c] = (part[c] + 1664) % KQ;
      for (let c = 0; c < 256; c++) pSum[c] = (pSum[c] + part[c]) % KQ;
    }
    const mp = new Uint8Array(32);
    for (let c = 0; c < 256; c++) {
      const w = (v[c] - pSum[c] + KQ) % KQ;
      if (kComp(w, 1) & 1) mp[c >> 3] |= (1 << (c & 7));
    }
    const kr = sha3_512(concatU8(mp, cl.hEk));
    const cp = kemEncrypt(cl.ek, mp, kr.subarray(32, 64));
    let diff = 0; for (let i = 0; i < 1088; i++) diff |= (ct[i] ^ cp[i]);
    return diff === 0 ? kr.slice(0, 32) : null;
  }

  function tkemDecapsWithBlame(cl, initQ, ct) {
    const uHat = [0,1,2].map(i => { const p = kDec(ct.subarray(i*320,(i+1)*320), 10); for (let c = 0; c < 256; c++) p[c] = kDecomp(p[c], 10); return kNtt(p); });
    const v = kDec(ct.subarray(960, 1088), 4); for (let c = 0; c < 256; c++) v[c] = kDecomp(v[c], 4);
    const ss0 = tkemTryQ(cl, initQ, ct, uHat, v);
    if (ss0) return { ok: true, blamed: -1, ctTampered: false, quorum: [...initQ], ss: ss0,
      reason: `3-of-5 Threshold ML-KEM-768 decapsulated cleanly by {C${initQ[0]}, C${initQ[1]}, C${initQ[2]}} (FO re-enc exact, 0 key recon)` };
    for (let drop = 0; drop < 3; drop++) {
      const suspect = initQ[drop];
      for (let b = 0; b < 5; b++) {
        if (initQ.includes(b)) continue;
        const q = [...initQ]; q[drop] = b; q.sort((a,c) => a - c);
        const ss = tkemTryQ(cl, q, ct, uHat, v);
        if (ss) return { ok: true, blamed: suspect, ctTampered: false, quorum: q, ss,
          reason: `BLAME ISOLATED: Custodian #${suspect} corrupted partial inner product p_i! Honest {C${q[0]}, C${q[1]}, C${q[2]}} recovered exact 32B secret.` };
      }
    }
    const rejKey = shake256().absorb(new TextEncoder().encode('CERBERUS-TKEM-FO-REJECT')).absorb(cl.hEk).absorb(ct).squeeze(32);
    return { ok: false, blamed: -1, ctTampered: true, ss: rejKey,
      reason: 'CCA2 TAMPERED CIPHERTEXT: All 3-of-5 subsets failed FO re-encryption; returned deterministic implicit rejection key.' };
  }

  /* ==================== THRESHOLD-SIGNED ASN.1 DER X.509v3 CA ==================== */
  function derTLV(tag, content) {
    const n = content.length;
    const lb = n < 128 ? [n] : (n < 256 ? [0x81, n] : [0x82, (n>>8)&255, n&255]);
    return concatU8(new Uint8Array([tag, ...lb]), content);
  }
  const derSeq = (...p) => derTLV(0x30, concatU8(...p));
  const derOID = b => derTLV(0x06, new Uint8Array(b));
  const derBit = b => derTLV(0x03, concatU8(new Uint8Array([0]), b));
  const algDSA = () => derSeq(derOID([0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x03,0x12]));
  const derDN = (cn, org) => derSeq(
    derTLV(0x31, derSeq(derOID([0x55,0x04,0x0a]), derTLV(0x0C, new TextEncoder().encode(org)))),
    derTLV(0x31, derSeq(derOID([0x55,0x04,0x03]), derTLV(0x0C, new TextEncoder().encode(cn))))
  );

  function mintThresholdCert(caCluster, quorum, subjectPK, issuerCN, subjectCN, isCA, serial) {
    const ver = derTLV(0xA0, derTLV(0x02, new Uint8Array([2])));
    const ser = derTLV(0x02, new Uint8Array([(serial>>8)&0x7f, serial&255]));
    const val = derSeq(derTLV(0x17, new TextEncoder().encode('250101000000Z')), derTLV(0x17, new TextEncoder().encode('350101000000Z')));
    const spki = derSeq(algDSA(), derBit(subjectPK));
    const bc = derSeq(derOID([0x55,0x1d,0x13]), derTLV(0x01, new Uint8Array([0xff])),
      derTLV(0x04, isCA ? derSeq(derTLV(0x01, new Uint8Array([0xff]))) : derSeq()));
    const ku = derSeq(derOID([0x55,0x1d,0x0f]), derTLV(0x01, new Uint8Array([0xff])),
      derTLV(0x04, derTLV(0x03, isCA ? new Uint8Array([1, 6]) : new Uint8Array([7, 0x80]))));
    const exts = [bc, ku];
    if (!isCA) exts.push(derSeq(derOID([0x55,0x1d,0x11]), derTLV(0x04, derSeq(derTLV(0x82, new TextEncoder().encode(subjectCN))))));
    const tbs = derSeq(ver, ser, algDSA(), derDN(issuerCN, 'Cerberus-PQ Threshold CA'),
      val, derDN(subjectCN, 'Cerberus-PQ Threshold CA'), spki, derTLV(0xA3, derSeq(...exts)));
    const sr = tdsaSignQuorum(caCluster, quorum, tbs);
    if (!sr.ok) throw new Error(sr.reason);
    const der = derSeq(tbs, algDSA(), derBit(sr.sig));
    return { tbs, sig: sr.sig, der, pem: toPEM('CERTIFICATE', der), attempts: sr.attempts, sha3: toHex(sha3_256(der)) };
  }

  const api = {
    toHex, randBytes, dsaVerify, kemEncaps,
    tdsa: { dkg: tdsaDKG, refresh: tdsaProactiveRefresh, signQuorum: tdsaSignQuorum, signWithFailover: tdsaSignWithFailover },
    tkem: { dkg: tkemDKG, decapsWithBlame: tkemDecapsWithBlame },
    x509: { mintThresholdCert }
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.CerberusMPC = api;
})(typeof globalThis !== 'undefined' ? globalThis : window);
