/* Encryption of the seeds with publicly verifiable opening (EO, Section 3 and Appendix D of the
 * paper), at the concrete parameters of Appendix D: R' = Z[X]/(X^2048 + 1), q' = 9 123 495 937
 * (34 bits, q' = 1 mod 4096), plaintexts of 256 bits, user keys K = (s1, s2) with s1 + h s2 = d
 * and ||(s1, s2)|| <= B_K = 35 638 451, sigma_K = 506 228.
 *
 *   Enc(pk, lb, x):  r, e1 <- {-1,0,1}^N', e2 <- {-1,0,1}^256 uniform;
 *                    u = r h + e1,  v_j = (r d)_j + e2_j + floor(q'/2) x_j  (j < 256).
 *   Dec_K(e):        bot if a coefficient of e is >= q'; else x_j = 0 iff |v_j - (u s2)_j| < q'/4.
 *   Open(sk, lb, e): the user key of lb, encoded as s2 (Judge recomputes s1 = d - h s2).
 *   Judge(pk, lb, e, w): fail unless w is a valid key for d (s1 + h s2 = d, norm <= B_K);
 *                    otherwise Dec_w(e).
 *
 * Enc, Dec, Open, Judge, the validity of a key and the ciphertext (9792 bytes) are those of
 * Appendix D. What differs is how the label key d of a label lb is obtained. In Appendix D,
 * d = H_id(par, lb) and the authority extracts (s1, s2) with the NTRU trapdoor of h (GPV
 * preimage sampling, as in Ducas-Lyubashevsky-Prest 2014), which this repository does not have.
 * Here (STAND-IN) the authority samples (s1, s2) from D_{sigma_K} with the coins
 * H_key(kappa_key, par, lb, j), until the norm bound holds, and publishes d = s1 + h s2 for every
 * label on the electoral roll before the election; h is a uniform element expanded from a
 * public seed. The key of a label is still a deterministic function of sk and lb, and Dec,
 * Open and Judge are unchanged, so (E1)-(E3) hold with the proof of Proposition 15 (it uses only
 * s1 + h s2 = d and the norm bound, for every d). (E4) rests on RLWE for (h, u, v) and on the
 * label keys being independent per label. The cost of the stand-in that Appendix D does not
 * have is the publication of one d (8704 bytes) per label and authority. */
#ifndef TV_EO_H
#define TV_EO_H

#include <stddef.h>
#include <stdint.h>
#include "sample.h"

#define EO_N 2048
#define EO_Q 9123495937ULL
#define EO_QBITS 34
#define EO_MSGBITS 256
#define EO_POLY_BYTES (EO_N * EO_QBITS / 8)                     /* 8704 */
#define EO_CT_BYTES (EO_POLY_BYTES + EO_MSGBITS * EO_QBITS / 8)  /* 9792 */
#define EO_SIGMA_K 506228.0
#define EO_BK 35638451LL                                        /* floor(1.1 sigma_K sqrt(2 N')) */

typedef struct { uint64_t c[EO_N]; } eo_poly;   /* coefficients in [0, q') */

typedef struct {                /* master public key (published) */
    eo_poly h;
    eo_poly h_hat;              /* NTT, Montgomery form (local) */
} eo_mpk;

typedef struct { uint8_t kkey[32]; } eo_msk;    /* kappa_key */

typedef struct {                /* a label key: d (published) and its NTT (local) */
    eo_poly d;
    eo_poly d_hat;
} eo_lkey;

int eo_init(void);              /* NTT tables; 0 on success */

/* KGen: h uniform from hseed, kappa_key from kseed */
void eo_keygen(eo_mpk *pk, eo_msk *sk, const uint8_t hseed[32], const uint8_t kseed[32]);
/* the user key (s1, s2) of label lb under sk, deterministic; d = s1 + h s2 if d != NULL.
   Returns the number of samples drawn. */
int eo_user_key(int64_t *s1, int64_t *s2, eo_lkey *d, const eo_msk *sk, const eo_mpk *pk,
                const uint8_t par[32], uint64_t lb);
void eo_lkey_prepare(eo_lkey *d);   /* fills d_hat from d */
void eo_mpk_prepare(eo_mpk *pk);    /* fills h_hat from h */

void eo_enc(uint8_t ct[EO_CT_BYTES], const eo_mpk *pk, const eo_lkey *d, const uint8_t x[32], prg *coins);
/* Dec_K with K given by s2: 1 and x on success, 0 for bot */
int eo_dec(uint8_t x[32], const int64_t *s2, const uint8_t ct[EO_CT_BYTES]);
/* evidence w = s2, Golomb-Rice coded; encode with buf = NULL returns the length */
size_t eo_open_encode(uint8_t *buf, size_t cap, const int64_t *s2);
/* Judge: -1 fail, 0 bot, 1 and x */
int eo_judge(uint8_t x[32], const eo_mpk *pk, const eo_lkey *d, const uint8_t ct[EO_CT_BYTES],
             const uint8_t *ev, size_t evlen);

/* encodings of h and d (34 bits per coefficient); decode returns 0 iff canonical (VerKey) */
void eo_poly_encode(uint8_t out[EO_POLY_BYTES], const eo_poly *a);
int eo_poly_decode(eo_poly *a, const uint8_t in[EO_POLY_BYTES]);

/* r = a b in R'_{q'} (schoolbook reference for tests, and the NTT product) */
void eo_mul_ref(eo_poly *r, const eo_poly *a, const eo_poly *b);
void eo_mul(eo_poly *r, const eo_poly *a, const eo_poly *b);

#endif
