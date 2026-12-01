/* Encryption with publicly verifiable opening at the parameters of Appendix D (see eo.h for
 * what is faithful and what is a stand-in). Arithmetic in Z_q', q' < 2^34, with Montgomery
 * reduction (R = 2^64), and a negacyclic NTT of length 2048 (q' = 1 mod 4096). */
#include <stdlib.h>
#include <string.h>
#include "codec.h"
#include "eo.h"

static uint64_t QINV;          /* -q'^{-1} mod 2^64 */
static uint64_t R2;            /* 2^128 mod q' */
static uint64_t ZETA_M[EO_N];  /* psi^brv(k), Montgomery form */
static uint64_t NINV_M;        /* N'^{-1}, Montgomery form */
static int ready = 0;

static inline uint64_t e_add(uint64_t a, uint64_t b) { uint64_t s = a + b; return s >= EO_Q ? s - EO_Q : s; }
static inline uint64_t e_sub(uint64_t a, uint64_t b) { return a >= b ? a - b : a + EO_Q - b; }
static inline uint64_t e_redc(u128 T) {
    uint64_t m = (uint64_t)T * QINV;
    uint64_t t = (uint64_t)((T + (u128)m * EO_Q) >> 64);
    return t >= EO_Q ? t - EO_Q : t;
}
static inline uint64_t e_mulm(uint64_t a, uint64_t bm) { return e_redc((u128)a * bm); }   /* a b, b in Montgomery form */
static inline uint64_t e_tom(uint64_t a) { return e_redc((u128)a * R2); }
static uint64_t e_pow(uint64_t a, uint64_t e) {
    uint64_t r = 1;
    a %= EO_Q;
    while (e) { if (e & 1) r = (uint64_t)((u128)r * a % EO_Q); a = (uint64_t)((u128)a * a % EO_Q); e >>= 1; }
    return r;
}
static inline uint64_t e_from_int(int64_t x) { int64_t r = x % (int64_t)EO_Q; return (uint64_t)(r < 0 ? r + (int64_t)EO_Q : r); }
static inline int64_t e_centered(uint64_t a) { return a > EO_Q / 2 ? (int64_t)a - (int64_t)EO_Q : (int64_t)a; }

int eo_init(void) {
    if (ready) return 0;
    uint64_t inv = 1;                                   /* q'^{-1} mod 2^64 by Newton */
    for (int i = 0; i < 7; i++) inv *= 2 - EO_Q * inv;
    QINV = (uint64_t)0 - inv;
    R2 = (uint64_t)(((u128)1 << 64) % EO_Q);
    R2 = (uint64_t)((u128)R2 * R2 % EO_Q);
    uint64_t psi = 0;
    for (uint64_t x = 2; x < 1000; x++) {               /* a primitive 4096-th root of unity */
        uint64_t c = e_pow(x, (EO_Q - 1) / (2 * EO_N));
        if (e_pow(c, EO_N) == EO_Q - 1) { psi = c; break; }
    }
    if (!psi) return -1;
    for (int k = 0; k < EO_N; k++) {
        unsigned br = 0;
        for (int b = 0; b < 11; b++) br |= (unsigned)((k >> b) & 1) << (10 - b);
        ZETA_M[k] = e_tom(e_pow(psi, br));
    }
    NINV_M = e_tom(e_pow(EO_N, EO_Q - 2));
    ready = 1;
    return 0;
}

static void ntt(uint64_t *a) {
    int k = 0;
    for (int len = EO_N / 2; len > 0; len >>= 1)
        for (int start = 0; start < EO_N; start += 2 * len) {
            uint64_t z = ZETA_M[++k];
            for (int j = start; j < start + len; j++) {
                uint64_t t = e_mulm(a[j + len], z);
                a[j + len] = e_sub(a[j], t);
                a[j] = e_add(a[j], t);
            }
        }
}

static void invntt(uint64_t *a) {
    int k = EO_N;
    for (int len = 1; len < EO_N; len <<= 1)
        for (int start = 0; start < EO_N; start += 2 * len) {
            uint64_t z = EO_Q - ZETA_M[--k];             /* -zeta, Montgomery form */
            for (int j = start; j < start + len; j++) {
                uint64_t t = a[j];
                a[j] = e_add(t, a[j + len]);
                a[j + len] = e_mulm(e_sub(t, a[j + len]), z);
            }
        }
    for (int j = 0; j < EO_N; j++) a[j] = e_mulm(a[j], NINV_M);
}

/* r = invNTT(a_hat o b_hat_m), b_hat_m in Montgomery form */
static void pointwise_back(uint64_t *r, const uint64_t *a_hat, const uint64_t *b_hat_m) {
    for (int j = 0; j < EO_N; j++) r[j] = e_mulm(a_hat[j], b_hat_m[j]);
    invntt(r);
}

static void to_hat_m(eo_poly *out, const eo_poly *a) {
    memcpy(out, a, sizeof *out);
    ntt(out->c);
    for (int j = 0; j < EO_N; j++) out->c[j] = e_tom(out->c[j]);
}

void eo_mul(eo_poly *r, const eo_poly *a, const eo_poly *b) {
    eo_poly ah, bh;
    memcpy(&ah, a, sizeof ah);
    ntt(ah.c);
    to_hat_m(&bh, b);
    pointwise_back(r->c, ah.c, bh.c);
}

void eo_mul_ref(eo_poly *r, const eo_poly *a, const eo_poly *b) {
    static u128 acc[2 * EO_N];
    memset(acc, 0, sizeof acc);
    for (int i = 0; i < EO_N; i++)
        for (int j = 0; j < EO_N; j++) acc[i + j] += (u128)a->c[i] * b->c[j];
    for (int i = 0; i < EO_N; i++) {
        uint64_t lo = (uint64_t)(acc[i] % EO_Q), hi = (uint64_t)(acc[i + EO_N] % EO_Q);
        r->c[i] = e_sub(lo, hi);
    }
}

void eo_mpk_prepare(eo_mpk *pk) { to_hat_m(&pk->h_hat, &pk->h); }
void eo_lkey_prepare(eo_lkey *d) { to_hat_m(&d->d_hat, &d->d); }

void eo_keygen(eo_mpk *pk, eo_msk *sk, const uint8_t hseed[32], const uint8_t kseed[32]) {
    eo_init();
    prg g;
    prg_init(&g, 0x51, hseed, 32);
    for (int j = 0; j < EO_N; j++) {
        uint64_t x;
        do x = prg_u64(&g) & ((1ULL << EO_QBITS) - 1); while (x >= EO_Q);
        pk->h.c[j] = x;
    }
    eo_mpk_prepare(pk);
    shake256(sk->kkey, 32, kseed, 32);
}

int eo_user_key(int64_t *s1, int64_t *s2, eo_lkey *d, const eo_msk *sk, const eo_mpk *pk,
                const uint8_t par[32], uint64_t lb) {
    eo_init();
    gauss_sampler gs;
    gauss_init(&gs, gauss_round_sigma(EO_SIGMA_K));
    int tries = 0;
    for (uint32_t j = 1;; j++) {
        uint8_t in[15 + 32 + 32 + 8 + 4];
        memcpy(in, "T-EVOLVE/EO-key", 15);                  /* H_key(kappa_key, par, lb, j) */
        memcpy(in + 15, sk->kkey, 32);
        memcpy(in + 47, par, 32);
        for (int i = 0; i < 8; i++) in[79 + i] = (uint8_t)(lb >> (8 * i));
        for (int i = 0; i < 4; i++) in[87 + i] = (uint8_t)(j >> (8 * i));
        prg g;
        prg_init(&g, 0x52, in, sizeof in);
        gauss_vec(&gs, &g, s1, EO_N);
        gauss_vec(&gs, &g, s2, EO_N);
        tries++;
        i128 n2 = 0;
        for (int i = 0; i < EO_N; i++) { n2 = sat_madd(n2, s1[i], s1[i]); n2 = sat_madd(n2, s2[i], s2[i]); }
        if (n2 <= (i128)EO_BK * EO_BK) break;
    }
    gauss_free(&gs);
    if (d) {
        eo_poly t;
        for (int i = 0; i < EO_N; i++) t.c[i] = e_from_int(s2[i]);
        ntt(t.c);
        pointwise_back(d->d.c, t.c, pk->h_hat.c);
        for (int i = 0; i < EO_N; i++) d->d.c[i] = e_add(d->d.c[i], e_from_int(s1[i]));
        eo_lkey_prepare(d);
    }
    return tries;
}

static int ternary(prg *g) {
    uint8_t b;
    do prg_bytes(g, &b, 1); while (b >= 255);
    return (int)(b % 3) - 1;
}

void eo_poly_encode(uint8_t out[EO_POLY_BYTES], const eo_poly *a) {
    bitw w;
    bw_init(&w, out, EO_POLY_BYTES);
    for (int j = 0; j < EO_N; j++) bw_put(&w, a->c[j], EO_QBITS);
    bw_finish(&w);
}

int eo_poly_decode(eo_poly *a, const uint8_t in[EO_POLY_BYTES]) {
    bitr r;
    br_init(&r, in, EO_POLY_BYTES);
    int ok = 1;
    for (int j = 0; j < EO_N; j++) { a->c[j] = br_get(&r, EO_QBITS); ok &= a->c[j] < EO_Q; }
    return ok && !r.err ? 0 : -1;
}

void eo_enc(uint8_t ct[EO_CT_BYTES], const eo_mpk *pk, const eo_lkey *d, const uint8_t x[32], prg *coins) {
    eo_poly r, u, rd;
    for (int j = 0; j < EO_N; j++) r.c[j] = e_from_int(ternary(coins));
    ntt(r.c);
    pointwise_back(u.c, r.c, pk->h_hat.c);
    pointwise_back(rd.c, r.c, d->d_hat.c);
    for (int j = 0; j < EO_N; j++) u.c[j] = e_add(u.c[j], e_from_int(ternary(coins)));
    bitw w;
    bw_init(&w, ct, EO_CT_BYTES);
    for (int j = 0; j < EO_N; j++) bw_put(&w, u.c[j], EO_QBITS);
    for (int j = 0; j < EO_MSGBITS; j++) {
        uint64_t v = e_add(rd.c[j], e_from_int(ternary(coins)));
        if ((x[j >> 3] >> (j & 7)) & 1) v = e_add(v, EO_Q / 2);
        bw_put(&w, v, EO_QBITS);
    }
    bw_finish(&w);
}

int eo_dec(uint8_t x[32], const int64_t *s2, const uint8_t ct[EO_CT_BYTES]) {
    eo_poly u, sh, us;
    uint64_t v[EO_MSGBITS];
    bitr r;
    br_init(&r, ct, EO_CT_BYTES);
    int ok = 1;
    for (int j = 0; j < EO_N; j++) { u.c[j] = br_get(&r, EO_QBITS); ok &= u.c[j] < EO_Q; }
    for (int j = 0; j < EO_MSGBITS; j++) { v[j] = br_get(&r, EO_QBITS); ok &= v[j] < EO_Q; }
    if (!ok || r.err) return 0;                                  /* not in the ciphertext space */
    for (int j = 0; j < EO_N; j++) sh.c[j] = e_from_int(s2[j]);
    ntt(u.c);
    to_hat_m(&us, &sh);
    pointwise_back(sh.c, u.c, us.c);
    memset(x, 0, 32);
    for (int j = 0; j < EO_MSGBITS; j++) {
        int64_t t = e_centered(e_sub(v[j], sh.c[j]));
        if (t < 0) t = -t;
        if (4 * (u128)t >= EO_Q) x[j >> 3] |= (uint8_t)(1u << (j & 7));   /* |t| >= q'/4 */
    }
    return 1;
}

#define EO_RICE_K 18    /* floor(log2 sigma_K) */

size_t eo_open_encode(uint8_t *buf, size_t cap, const int64_t *s2) {
    bitw w;
    bw_init(&w, buf, cap);
    for (int j = 0; j < EO_N; j++) rice_put(&w, s2[j], EO_RICE_K);
    size_t n = bw_finish(&w);
    return w.err ? 0 : n;
}

int eo_judge(uint8_t x[32], const eo_mpk *pk, const eo_lkey *d, const uint8_t ct[EO_CT_BYTES],
             const uint8_t *ev, size_t evlen) {
    int64_t *s2 = malloc(sizeof(int64_t) * EO_N);
    bitr r;
    br_init(&r, ev, evlen);
    for (int j = 0; j < EO_N && !r.err; j++) s2[j] = rice_get(&r, EO_RICE_K);
    if (r.err || r.pos != evlen || r.acc != 0) { free(s2); return -1; }
    /* valid key: s1 = d - h s2, ||(s1, s2)|| <= B_K */
    eo_poly t, hs;
    for (int j = 0; j < EO_N; j++) t.c[j] = e_from_int(s2[j]);
    ntt(t.c);
    pointwise_back(hs.c, t.c, pk->h_hat.c);
    i128 n2 = 0;
    for (int j = 0; j < EO_N; j++) {
        int64_t s1 = e_centered(e_sub(d->d.c[j], hs.c[j]));
        n2 = sat_madd(n2, s1, s1);
        n2 = sat_madd(n2, s2[j], s2[j]);
    }
    int ret = -1;
    if (n2 <= (i128)EO_BK * EO_BK) ret = eo_dec(x, s2, ct);
    free(s2);
    return ret;
}
