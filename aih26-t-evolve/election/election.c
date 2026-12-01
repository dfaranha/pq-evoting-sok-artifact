/* election.c
 *
 * A T-EVOLVE election end to end: NV voters each cast a 1-of-L vote; every ballot (n + 1 BDLOP
 * commitments to the vote and its Shamir shares, the seeds of the share randomness encrypted to
 * the n authorities, and the ballot proof) is published as bytes; the board decodes and verifies
 * each from its bytes and refuses malformed or replayed ones; each authority decrypts its seeds,
 * checks its shares against the published commitments and complains, with public evidence, about
 * any that does not open; anyone verifies the complaints, which fixes the accepted ballots; each
 * authority runs the two-round aggregation (Baum-Lyubashevsky amortized proofs, kappa committed
 * attempts, new tally rounds until t succeed) and publishes both messages as bytes; and anyone
 * decodes them, runs VerAgg on every authority's, combines every quorum of t and checks the tally
 * against the votes cast.
 *
 * Two dishonest voters take part: one encrypts a wrong seed to authority 2, one a ciphertext
 * outside the ciphertext space to authority 3. Their ballots pass the board (the ballot proof
 * does not cover what the ciphertexts contain), are found out by those authorities, and are
 * removed by their complaints, so the tally is that of the NV honest voters.
 *
 * Attacks, each of which must be rejected: a ballot copied to another voter or election, bytes
 * of a ballot altered after its proof, a second ballot or a replay, votes outside the 1-of-L set
 * (the prover refuses them; the verifier is tested with proofs forged by running the prover on
 * them anyway), false complaints, an authority's aggregation messages altered or moved, and a
 * tally from fewer than t authorities or with a changed count.
 *
 * The seeds are encrypted with the scheme of Appendix D of the paper (src/eo.c), with one
 * stand-in: the label keys are published by the authorities instead of being hashed from the
 * label and extracted with an NTRU trapdoor (see include/eo.h).
 *
 *   make election [MSGS=NV] [NCAND=L]; ./build/election [-nv NV] [-L L] [-seed S]
 *
 * Parameters: n = 4, t = 3, w = 1 (one candidate), d = 8, q = 2^41 - 111, signed second
 * challenge (the SoK's set). Single-threaded. Exits non-zero if any check fails. */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include "agg.h"
#include "ballot.h"
#include "codec.h"
#include "eo.h"
#include "shamir.h"
#include "tally.h"
#include "timer.h"

#ifndef MSGS
#define MSGS 32
#endif
#ifndef NCAND
#define NCAND 8
#endif

#define NA 4                        /* authorities */
#define TH 3                        /* threshold */
#define DIM 8                       /* module rank d */
#define QMOD 2199023255441ULL       /* 2^41 - 111 */
#define NCHEAT 2                    /* dishonest voters after the NV honest ones */
#define MAXL 16

/* ------------------------------------------------------------------ reporting */
static int checks = 0, failures = 0;

static void check(const char *what, int ok) {
    char line[512];
    snprintf(line, sizeof line, "Testing if %s...", what);
    printf("%-78s%s\n", line, ok ? "[PASS]" : "[FAIL]");
    failures += !ok;
    checks++;
}

static double peak_gb(void) {
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    return ru.ru_maxrss / 1048576.0;
}

static void derive(uint8_t out[32], const uint8_t seed[32], const char *label, uint64_t i) {
    uint8_t in[32 + 64 + 8];
    size_t ll = strlen(label);
    memcpy(in, seed, 32);
    memcpy(in + 32, label, ll);
    for (int b = 0; b < 8; b++) in[32 + ll + b] = (uint8_t)(i >> (8 * b));
    shake256(out, 32, in, 32 + ll + 8);
}

/* ------------------------------------------------------------------ election state */
typedef struct {
    tv_params prm;
    tv_pub pub;
    uint8_t eid[16];
    int nv, nr, L;                   /* honest voters, voters on the roll, candidates */
    /* authorities: secrets */
    eo_msk sk[NA];
    /* published keys, as everyone reads them from their bytes */
    uint8_t *pk_bytes[NA];           /* h */
    uint8_t *lk_bytes[NA];           /* d of every label on the roll */
    eo_mpk pk[NA];
    eo_lkey *lk[NA];                 /* [label] */
} election;

/* the seed encryption of a voter: EO to each authority, under the voter's label key */
typedef struct {
    const election *E;
    int cheat_k;                     /* 0: honest; else the authority that gets a bad ciphertext */
    int cheat_kind;                  /* 1: a wrong seed; 2: a ciphertext outside the space */
} enc_ctx;

static double t_enc_ms = 0;

static void seed_enc(uint8_t *ct, const void *vctx, int k, uint64_t id, const uint8_t seed[32], prg *coins) {
    const enc_ctx *c = vctx;
    double t0 = now_ms();
    uint8_t x[32];
    memcpy(x, seed, 32);
    if (c->cheat_k == k && c->cheat_kind == 1) x[0] ^= 1;
    eo_enc(ct, &c->E->pk[k - 1], &c->E->lk[k - 1][id], x, coins);
    if (c->cheat_k == k && c->cheat_kind == 2) for (int i = 0; i < 5; i++) ct[i] = 0xFF;   /* u_0 >= q' */
    t_enc_ms += now_ms() - t0;
}

/* ------------------------------------------------------------------ the board */
typedef struct {
    const tv_pub *pub;
    int nr;
    uint8_t **bytes;
    size_t *len;
    int *cast;                       /* voter has a ballot on the board */
    tv_ballot tmp;
} board;

static void board_init(board *B, const tv_pub *pub, int nr) {
    B->pub = pub;
    B->nr = nr;
    B->bytes = calloc((size_t)nr, sizeof(uint8_t *));
    B->len = calloc((size_t)nr, sizeof(size_t));
    B->cast = calloc((size_t)nr, sizeof(int));
    tv_ballot_alloc_ct(&B->tmp, &pub->prm, EO_CT_BYTES);
}
static void board_free(board *B) {
    for (int i = 0; i < B->nr; i++) free(B->bytes[i]);
    free(B->bytes); free(B->len); free(B->cast);
    tv_ballot_free(&B->tmp);
}

/* Valid: the sender is a voter on the roll who has not voted, the bytes decode canonically to a
   ballot of that voter, and its proof verifies. The board is authenticated: sender is who posted. */
static int board_cast(board *B, int sender, const uint8_t *buf, size_t len) {
    if (sender < 0 || sender >= B->nr || B->cast[sender]) return 0;
    if (tv_ballot_decode(&B->tmp, B->pub, buf, len) != 0) return 0;
    if (B->tmp.id != (uint64_t)sender) return 0;
    if (!tv_verify_ballot(B->pub, &B->tmp)) return 0;
    B->bytes[sender] = malloc(len);
    memcpy(B->bytes[sender], buf, len);
    B->len[sender] = len;
    B->cast[sender] = 1;
    return 1;
}

/* ------------------------------------------------------------------ complaints */
typedef struct { int k, entry; uint8_t *ev; size_t evlen; } complaint;

/* VerComplaint: Judge on the published key, and, if it yields a seed, the public share check */
static int ver_complaint(const election *E, const board *B, const complaint *c, int author) {
    if (c->k != author || c->k < 1 || c->k > NA) return 0;       /* posted by A_k */
    if (c->entry < 0 || c->entry >= B->nr || !B->cast[c->entry]) return 0;
    const tv_params *p = &E->prm;
    tv_ballot b;
    tv_ballot_alloc_ct(&b, p, EO_CT_BYTES);
    int ret = 0;
    if (tv_ballot_decode_head(&b, &E->pub, B->bytes[c->entry], B->len[c->entry]) == 0) {
        uint8_t x[32];
        int j = eo_judge(x, &E->pk[c->k - 1], &E->lk[c->k - 1][b.id], b.e + (size_t)(c->k - 1) * EO_CT_BYTES, c->ev, c->evlen);
        if (j == 0) ret = 1;                                      /* decrypts to bot */
        else if (j == 1) {
            poly *m = calloc((size_t)p->L, sizeof(poly));
            int64_t *r = malloc(sizeof(int64_t) * (size_t)p->mu * TV_N);
            ret = !tv_check_share_seed(&E->pub, c->k, &b, x, m, r);
            free(m); free(r);
        }
    }
    tv_ballot_free(&b);
    return ret;
}

/* ------------------------------------------------------------------ tally verification */
/* Verify(R, T): |T| = t distinct authorities, each with a contribution that passed VerAgg in
   the final tally round, and R = sum lambda_k V_k with every entry in [0, |Acc|] */
static int verify_tally(const tv_pub *pub, const long *R, const int *T, int nt, const agg_contrib *view,
                        const int *veragg_ok, long nacc) {
    const tv_params *p = &pub->prm;
    if (nt != p->t) return 0;
    for (int i = 0; i < nt; i++) {
        if (T[i] < 1 || T[i] > p->n || !veragg_ok[T[i] - 1]) return 0;
        for (int j = 0; j < i; j++) if (T[j] == T[i]) return 0;
    }
    const poly *V[MAXL];
    for (int i = 0; i < nt; i++) V[i] = view[T[i] - 1].V;
    long cnt[MAXL];
    if (tv_combine(cnt, pub, T, V, nacc) != 0) return 0;
    for (int a = 0; a < p->L; a++) if (cnt[a] != R[a]) return 0;
    return 1;
}

/* ------------------------------------------------------------------ main */
int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int NV = MSGS, L = NCAND;
    unsigned long long seedv = 1;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-nv") && i + 1 < argc) NV = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-L") && i + 1 < argc) L = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-seed") && i + 1 < argc) seedv = strtoull(argv[++i], NULL, 10);
        else { fprintf(stderr, "usage: %s [-nv NV] [-L L] [-seed S]\n", argv[0]); return 2; }
    }
    if (NV < 1 || L < 2 || L > MAXL) { fprintf(stderr, "need NV >= 1 and 2 <= L <= %d\n", MAXL); return 2; }
    double t_start = now_ms();
    uint8_t master[32] = {0};
    for (int i = 0; i < 8; i++) master[i] = (uint8_t)(seedv >> (8 * i));

    printf("\n** End-to-end test of T-EVOLVE (threshold, homomorphic tally):\n\n");
    printf("    %d voters (+%d dishonest), %d candidates, 1-of-L votes; n = %d authorities, t = %d\n",
           NV, NCHEAT, L, NA, TH);

    /* ============================================================== 1. setup */
    election E;
    memset(&E, 0, sizeof E);
    E.nv = NV; E.nr = NV + NCHEAT; E.L = L;
    uint8_t tmp32[32];
    derive(tmp32, master, "election id", 0);
    memcpy(E.eid, tmp32, 16);
    uint8_t crs[32];
    derive(crs, master, "public seed", 0);
    check("the parameters are the SoK's set (d = 8, q = 2^41 - 111)", tv_params_init(&E.prm, NA, TH, L, 1, DIM, QMOD) == 0);
    tv_pub_init(&E.pub, &E.prm, crs);
    tv_pub_bind(&E.pub, E.eid, sizeof E.eid);
    const tv_params *p = &E.prm;
    const size_t vn = (size_t)p->mu * TV_N;
    int rows = p->rows;
    printf("    d = %d, q = %llu (%u bits), mu = %d, sigma_J = 2^%.2f\n", p->d, (unsigned long long)p->q, RING.logq,
           p->mu, log2(p->sigma_J));

    /* EO self-checks: the NTT product of R' against the schoolbook product */
    check("the encryption's ring R'_{q'} (N' = 2048, q' = 9123495937) initializes", eo_init() == 0);
    {
        eo_poly a, b, r1, r2;
        prg g;
        prg_init(&g, 0x60, master, 32);
        for (int j = 0; j < EO_N; j++) { a.c[j] = prg_u64(&g) % EO_Q; b.c[j] = prg_u64(&g) % EO_Q; }
        a.c[0] = EO_Q - 1; b.c[EO_N - 1] = EO_Q - 1;
        eo_mul(&r1, &a, &b);
        eo_mul_ref(&r2, &a, &b);
        check("the NTT product in R'_{q'} equals the schoolbook product", memcmp(&r1, &r2, sizeof r1) == 0);
    }

    /* authorities' keys: master key h and kappa_key; the label key d of every voter on the roll */
    double t_keygen[NA];
    size_t pk_size = EO_POLY_BYTES, lk_size = (size_t)E.nr * EO_POLY_BYTES;
    int keytries = 0;
    {
        int64_t *s1 = malloc(sizeof(int64_t) * EO_N), *s2 = malloc(sizeof(int64_t) * EO_N);
        eo_lkey *dk = malloc(sizeof(eo_lkey));
        for (int k = 0; k < NA; k++) {
            double t0 = now_ms();
            uint8_t hs[32], ks[32];
            derive(hs, master, "EO h", (uint64_t)k);
            derive(ks, master, "EO kappa_key", (uint64_t)k);
            eo_mpk *own = malloc(sizeof(eo_mpk));
            eo_keygen(own, &E.sk[k], hs, ks);
            E.pk_bytes[k] = malloc(EO_POLY_BYTES);
            eo_poly_encode(E.pk_bytes[k], &own->h);
            E.lk_bytes[k] = malloc(lk_size);
            for (int id = 0; id < E.nr; id++) {
                keytries += eo_user_key(s1, s2, dk, &E.sk[k], own, E.pub.digest, (uint64_t)id);
                eo_poly_encode(E.lk_bytes[k] + (size_t)id * EO_POLY_BYTES, &dk->d);
            }
            free(own);
            t_keygen[k] = now_ms() - t0;
        }
        free(s1); free(s2); free(dk);
    }
    /* everyone reads the keys from their bytes (VerKey: canonical elements of R'_{q'}) */
    {
        int ok = 1;
        for (int k = 0; k < NA; k++) {
            ok &= eo_poly_decode(&E.pk[k].h, E.pk_bytes[k]) == 0;
            eo_mpk_prepare(&E.pk[k]);
            E.lk[k] = malloc(sizeof(eo_lkey) * (size_t)E.nr);
            for (int id = 0; id < E.nr; id++) {
                ok &= eo_poly_decode(&E.lk[k][id].d, E.lk_bytes[k] + (size_t)id * EO_POLY_BYTES) == 0;
                eo_lkey_prepare(&E.lk[k][id]);
            }
        }
        check("every authority's keys read back from their bytes (VerKey)", ok);
        uint8_t bad[EO_POLY_BYTES];
        memcpy(bad, E.pk_bytes[0], EO_POLY_BYTES);
        for (int i = 0; i < 5; i++) bad[i] = 0xFF;
        eo_poly tp;
        check("a key with a coefficient >= q' fails VerKey", eo_poly_decode(&tp, bad) != 0);
    }
    /* EO: decryption with the authority's key, and with no other */
    {
        int64_t *s1 = malloc(sizeof(int64_t) * EO_N), *s2 = malloc(sizeof(int64_t) * EO_N);
        uint8_t x[32], y[32], *ct = malloc(EO_CT_BYTES);
        prg g;
        prg_init(&g, 0x61, master, 32);
        prg_bytes(&g, x, 32);
        eo_enc(ct, &E.pk[0], &E.lk[0][0], x, &g);
        eo_user_key(s1, s2, NULL, &E.sk[0], &E.pk[0], E.pub.digest, 0);
        int ok = eo_dec(y, s2, ct) == 1 && memcmp(x, y, 32) == 0;
        check("a seed encrypted to authority 1 decrypts with its key", ok);
        eo_user_key(s1, s2, NULL, &E.sk[0], &E.pk[0], E.pub.digest, 1);
        ok = eo_dec(y, s2, ct) == 1 && memcmp(x, y, 32) != 0;
        check("it does not decrypt with the key of another label", ok);
        free(s1); free(s2); free(ct);
    }

    /* ============================================================== 2. casting */
    board B;
    board_init(&B, &E.pub, E.nr);
    long expected[MAXL] = {0};
    double t_vote = 0, t_board = 0, att = 0, t_enc_honest = 0;
    size_t ballot_max = tv_ballot_maxbytes_ct(p, EO_CT_BYTES);
    uint8_t *buf = malloc(ballot_max);
    tv_ballot b;
    tv_voter_secret sec;
    tv_ballot_alloc_ct(&b, p, EO_CT_BYTES);
    tv_secret_alloc(&sec, p);
    tv_sizes szsum = {0, 0, 0, 0};
    int all_made = 1, all_accepted = 1;
    prg vg;
    prg_init(&vg, 0x62, master, 32);
    for (int i = 0; i < E.nr; i++) {
        int v[MAXL] = {0};
        int cand = (int)(prg_u64(&vg) % (uint64_t)L);
        v[cand] = 1;
        enc_ctx ec = {&E, 0, 0};
        if (i == NV) { ec.cheat_k = 2; ec.cheat_kind = 1; }       /* wrong seed to authority 2 */
        if (i == NV + 1) { ec.cheat_k = 3; ec.cheat_kind = 2; }   /* ciphertext outside the space to authority 3 */
        tv_seed_enc se = {EO_CT_BYTES, seed_enc, &ec};
        uint8_t rs[32];
        derive(rs, master, "voter coins", (uint64_t)i);
        tv_prove_stats st;
        double t0 = now_ms();
        int ok = tv_vote_ex(&b, &sec, &st, &E.pub, &se, (uint64_t)i, v, rs, 0) == 0;
        tv_sizes sz;
        size_t len = ok ? tv_ballot_encode(buf, ballot_max, &E.pub, &b, &sz) : 0;
        double dt = now_ms() - t0;
        ok &= len > 0;
        t0 = now_ms();
        int acc = ok && board_cast(&B, i, buf, len);
        double db = now_ms() - t0;
        if (i == NV - 1) t_enc_honest = t_enc_ms;
        if (i < NV) {
            all_made &= ok; all_accepted &= acc;
            t_vote += dt; t_board += db; att += st.attempts;
            expected[cand]++;
            szsum.total += sz.total; szsum.commitments += sz.commitments; szsum.ciphertexts += sz.ciphertexts; szsum.proof += sz.proof;
        } else {
            check(i == NV ? "the ballot with a wrong seed for authority 2 passes the board (its proof does not cover the seed)"
                          : "the ballot with a bad ciphertext for authority 3 passes the board",
                  acc);
        }
    }
    check("every voter's ballot is made and published as bytes", all_made);
    check("the board accepts every voter's ballot from its bytes", all_accepted);

    /* ============================================================== 3. attacks on the board */
    {
        size_t len0 = B.len[0];
        uint8_t *b0 = malloc(len0 + 1);
        memcpy(b0, B.bytes[0], len0);
        board T;                                    /* an empty board of the same election */
        board_init(&T, &E.pub, E.nr);
        /* another election, same public seed and parameters */
        tv_pub pub2;
        tv_pub_init(&pub2, p, crs);
        uint8_t eid2[16];
        memcpy(eid2, E.eid, 16);
        eid2[0] ^= 1;
        tv_pub_bind(&pub2, eid2, 16);
        board O;
        board_init(&O, &pub2, E.nr);
        check("a ballot's bytes posted by another voter are refused", !board_cast(&T, 1, b0, len0));
        uint8_t *mv = malloc(len0);
        memcpy(mv, b0, len0);
        mv[0] ^= 1;                                 /* identity 0 -> 1 */
        check("a ballot moved to another voter (its identity rewritten) is refused", !board_cast(&T, 1, mv, len0));
        check("a ballot moved to another election (same seed and parameters) is refused", !board_cast(&O, 0, b0, len0));
        {
            /* the scheme alone: two elections with the same public seed and parameters have the
               same par, so a ballot of one verifies in the other */
            tv_pub pa, pb;
            tv_pub_init(&pa, p, crs);
            tv_pub_init(&pb, p, crs);
            int v[MAXL] = {0};
            v[0] = 1;
            enc_ctx ec = {&E, 0, 0};
            tv_seed_enc se = {EO_CT_BYTES, seed_enc, &ec};
            uint8_t rs[32];
            derive(rs, master, "unbound", 0);
            tv_vote_ex(&b, &sec, NULL, &pa, &se, 0, v, rs, 0);
            check("(without tv_pub_bind, a ballot of one election verifies in another with the same seed)",
                  tv_verify_ballot(&pb, &b));
            tv_pub_free(&pa); tv_pub_free(&pb);
        }
        size_t off_c = 8, off_e = 8 + (size_t)(p->n + 1) * rows * TV_N * RING.logq / 8;
        size_t off_z = off_e + (size_t)p->n * EO_CT_BYTES + TV_HASHBYTES;
        memcpy(mv, b0, len0); mv[off_c + 100] ^= 4;
        check("a ballot with a commitment altered after its proof is refused", !board_cast(&T, 0, mv, len0));
        memcpy(mv, b0, len0); mv[off_e + EO_CT_BYTES + 77] ^= 1;
        check("a ballot with a seed ciphertext altered after its proof is refused", !board_cast(&T, 0, mv, len0));
        memcpy(mv, b0, len0); mv[off_z + 1000] ^= 0x10;
        check("a ballot with a response altered after its proof is refused", !board_cast(&T, 0, mv, len0));
        b0[len0] = 0;
        check("a ballot with a byte appended is refused", !board_cast(&T, 0, b0, len0 + 1));
        check("a truncated ballot is refused", !board_cast(&T, 0, b0, len0 - 1));
        check("the unaltered ballot is accepted by the empty board", board_cast(&T, 0, b0, len0));
        check("a replay of the same ballot is refused", !board_cast(&T, 0, b0, len0));
        {
            int v[MAXL] = {0};
            v[1 % L] = 1;
            enc_ctx ec = {&E, 0, 0};
            tv_seed_enc se = {EO_CT_BYTES, seed_enc, &ec};
            uint8_t rs[32];
            derive(rs, master, "second ballot", 0);
            tv_vote_ex(&b, &sec, NULL, &E.pub, &se, 0, v, rs, 0);
            size_t len = tv_ballot_encode(buf, ballot_max, &E.pub, &b, NULL);
            check("a second, valid ballot from a voter who has voted is refused",
                  tv_verify_ballot(&E.pub, &b) && !board_cast(&B, 0, buf, len));
        }
        /* votes outside the 1-of-L set: the prover refuses; proofs forged by running it anyway */
        {
            struct { const char *what; int v[4]; } bad[] = {
                {"a vote for two candidates", {1, 1, 0, 0}},
                {"a blank vote (no candidate)", {0, 0, 0, 0}},
                {"a vote of 2 for one candidate and -1 for another (weight 1)", {2, -1, 0, 0}},
                {"a vote of -1, 1, 1 (weight 1, not binary)", {-1, 1, 1, 0}},
            };
            int voter = 2 % E.nr;
            for (size_t x = 0; x < sizeof bad / sizeof bad[0]; x++) {
                int v[MAXL] = {0};
                for (int a = 0; a < 4 && a < L; a++) v[a] = bad[x].v[a];
                enc_ctx ec = {&E, 0, 0};
                tv_seed_enc se = {EO_CT_BYTES, seed_enc, &ec};
                uint8_t rs[32];
                derive(rs, master, "forged", x);
                int refused = tv_vote_ex(&b, &sec, NULL, &E.pub, &se, (uint64_t)voter, v, rs, 0) != 0;
                int made = tv_vote_ex(&b, &sec, NULL, &E.pub, &se, (uint64_t)voter, v, rs, TV_VOTE_UNCHECKED) == 0;
                size_t len = made ? tv_ballot_encode(buf, ballot_max, &E.pub, &b, NULL) : 0;
                char what[256];
                snprintf(what, sizeof what, "%s is refused by the prover and its forged proof by the board", bad[x].what);
                check(what, refused && made && len > 0 && !board_cast(&T, voter, buf, len));
            }
        }
        free(b0); free(mv);
        board_free(&T); board_free(&O);
        tv_pub_free(&pub2);
    }

    /* ============================================================== 4. checking phase */
    /* each authority reads every ballot from the board, decrypts its seed, checks its share */
    poly *am[NA];
    int64_t *ar[NA];
    double t_check[NA], t_ukey[NA];
    complaint *cpl = calloc((size_t)NA * E.nr, sizeof(complaint));
    int ncpl = 0;
    {
        int64_t *s1 = malloc(sizeof(int64_t) * EO_N), *s2 = malloc(sizeof(int64_t) * EO_N);
        for (int k = 1; k <= NA; k++) {
            am[k - 1] = malloc(sizeof(poly) * (size_t)E.nr * L);
            ar[k - 1] = malloc(sizeof(int64_t) * (size_t)E.nr * vn);
            double t0 = now_ms();
            t_ukey[k - 1] = 0;
            for (int i = 0; i < E.nr; i++) {
                if (!B.cast[i]) continue;
                tv_ballot_decode_head(&b, &E.pub, B.bytes[i], B.len[i]);
                double t1 = now_ms();
                eo_user_key(s1, s2, NULL, &E.sk[k - 1], &E.pk[k - 1], E.pub.digest, b.id);
                t_ukey[k - 1] += now_ms() - t1;
                uint8_t x[32];
                int okd = eo_dec(x, s2, b.e + (size_t)(k - 1) * EO_CT_BYTES);
                int ok = okd && tv_check_share_seed(&E.pub, k, &b, x, am[k - 1] + (size_t)i * L, ar[k - 1] + (size_t)i * vn);
                if (!ok) {
                    complaint *c = &cpl[ncpl++];
                    c->k = k; c->entry = i;
                    c->evlen = eo_open_encode(NULL, 0, s2);
                    c->ev = malloc(c->evlen);
                    eo_open_encode(c->ev, c->evlen, s2);
                }
            }
            t_check[k - 1] = now_ms() - t0;
        }
        free(s1); free(s2);
    }
    /* anyone: VerComplaint on every complaint, then the accepted ballots */
    int *excluded = calloc((size_t)E.nr, sizeof(int));
    double t_vercpl = 0;
    size_t cpl_bytes = 0;
    {
        int expected_cpl = ncpl == 2 && cpl[0].k == 2 && cpl[0].entry == NV && cpl[1].k == 3 && cpl[1].entry == NV + 1;
        check("authority 2 complains about the wrong seed and 3 about the bad ciphertext, no one else", expected_cpl);
        int allv = 1;
        for (int c = 0; c < ncpl; c++) {
            double t0 = now_ms();
            int v = ver_complaint(&E, &B, &cpl[c], cpl[c].k);
            t_vercpl += now_ms() - t0;
            allv &= v;
            cpl_bytes += cpl[c].evlen;
            if (v) excluded[cpl[c].entry] = 1;
        }
        check("both complaints verify from their public evidence (Judge, then the share check)", allv && ncpl > 0);
        /* false complaints */
        int64_t *s1 = malloc(sizeof(int64_t) * EO_N), *s2 = malloc(sizeof(int64_t) * EO_N);
        eo_user_key(s1, s2, NULL, &E.sk[0], &E.pk[0], E.pub.digest, 0);
        complaint f = {1, 0, NULL, 0};
        f.evlen = eo_open_encode(NULL, 0, s2);
        f.ev = malloc(f.evlen + 16);
        eo_open_encode(f.ev, f.evlen, s2);
        check("a complaint of authority 1 against an honest ballot, with its true key, is rejected", !ver_complaint(&E, &B, &f, 1));
        s2[5] += 1;
        size_t l2 = eo_open_encode(NULL, 0, s2);
        free(f.ev); f.ev = malloc(l2); f.evlen = eo_open_encode(f.ev, l2, s2);
        check("a complaint with a key that is not valid for the label is rejected (Judge fails)", !ver_complaint(&E, &B, &f, 1));
        free(f.ev);
        if (ncpl > 0) {
            complaint moved = cpl[0];
            moved.k = 1;
            check("authority 2's complaint posted as authority 1's is rejected", !ver_complaint(&E, &B, &moved, 1));
            check("authority 2's complaint posted by authority 1 is rejected", !ver_complaint(&E, &B, &cpl[0], 1));
        }
        free(s1); free(s2);
    }
    int nacc = 0;
    int *accidx = malloc(sizeof(int) * (size_t)E.nr);
    for (int i = 0; i < E.nr; i++) if (B.cast[i] && !excluded[i]) accidx[nacc++] = i;
    check("the accepted ballots are exactly the NV honest ones", nacc == NV);
    /* the leaves of each authority: its share commitments of the accepted ballots, read from the
       board by everyone; the authority's messages and randomness from its check */
    poly *lc[NA];
    for (int k = 0; k < NA; k++) lc[k] = malloc(sizeof(poly) * (size_t)nacc * rows);
    for (int j = 0; j < nacc; j++) {
        int i = accidx[j];
        tv_ballot_decode_head(&b, &E.pub, B.bytes[i], B.len[i]);
        for (int k = 1; k <= NA; k++) memcpy(lc[k - 1] + (size_t)j * rows, b.c + (size_t)k * rows, sizeof(poly) * rows);
    }
    for (int k = 0; k < NA; k++)
        for (int j = 0; j < nacc; j++) {
            int i = accidx[j];
            if (i != j) {
                memmove(am[k] + (size_t)j * L, am[k] + (size_t)i * L, sizeof(poly) * L);
                memmove(ar[k] + (size_t)j * vn, ar[k] + (size_t)i * vn, sizeof(int64_t) * vn);
            }
        }
    uint8_t leafdig[NA][TV_HASHBYTES];
    for (int k = 0; k < NA; k++) agg_leaf_digest(leafdig[k], &E.pub, lc[k], nacc);

    /* ============================================================== 5. aggregation */
    agg_params ap;
    agg_params_init(&ap, p, nacc, C2_SIGNED, 64);
    printf("    ");
    agg_params_print(&ap, p);
    agg_state st[NA];
    agg_contrib own[NA];
    uint8_t *m1[NA] = {0}, *m2[NA] = {0};
    size_t m1len[NA] = {0}, m2len[NA] = {0};
    agg_contrib view[NA];
    memset(view, 0, sizeof view);
    memset(st, 0, sizeof st);
    memset(own, 0, sizeof own);
    double r1ms = 0, r2ms = 0;
    size_t by1 = 0, by2 = 0;
    int rounds = 0, nsucc = 0, succ[NA] = {0};
    uint8_t bb1[TV_HASHBYTES];
    int round1_ok = 1, decode1_ok = 1;
    while (nsucc < TH && rounds < 20) {
        rounds++;
        for (int k = 0; k < NA; k++) {
            agg_state_free(&st[k]); agg_contrib_free(&own[k]); agg_contrib_free(&view[k]);
            free(m1[k]); free(m2[k]); m1[k] = m2[k] = NULL;
            uint8_t as[32];
            derive(as, master, "aggregation coins", (uint64_t)(k + 100 * rounds));
            double t0 = now_ms();
            round1_ok &= agg_round1(&st[k], &own[k], NULL, &E.pub, &ap, k + 1, lc[k], am[k], ar[k], nacc, as) == 0;
            m1len[k] = agg_msg1_encode(NULL, 0, &own[k], &E.pub, &ap);
            m1[k] = malloc(m1len[k]);
            agg_msg1_encode(m1[k], m1len[k], &own[k], &E.pub, &ap);
            r1ms += now_ms() - t0;
            by1 += m1len[k];
        }
        /* BB_1, as everyone reads it */
        for (int k = 0; k < NA; k++) decode1_ok &= agg_msg1_decode(&view[k], &E.pub, &ap, k + 1, leafdig[k], m1[k], m1len[k]) == 0;
        agg_bb1_digest(bb1, &E.pub, view, NA);
        nsucc = 0;
        for (int k = 0; k < NA; k++) {
            double t0 = now_ms();
            succ[k] = agg_round2(&st[k], &own[k], NULL, &E.pub, &ap, bb1) == 0;
            m2len[k] = agg_msg2_encode(NULL, 0, &own[k], &E.pub, &ap);
            m2[k] = malloc(m2len[k]);
            agg_msg2_encode(m2[k], m2len[k], &own[k], &E.pub, &ap);
            r2ms += now_ms() - t0;
            free(own[k].Z1); free(own[k].Z2);           /* published; the bytes are what count */
            own[k].Z1 = own[k].Z2 = NULL;
            nsucc += succ[k];
        }
        printf("    tally round %d: authorities with a non-aborting attempt:", rounds);
        for (int k = 0; k < NA; k++) if (succ[k]) printf(" %d", k + 1);
        printf("\n");
    }
    for (int k = 0; k < NA; k++) if (succ[k]) by2 += m2len[k];
    check("every authority builds its tree and round-1 message", round1_ok);
    check("every round-1 message reads back from its bytes", decode1_ok);
    check("at least t authorities complete round 2", nsucc >= TH);
    for (int k = 0; k < NA; k++) agg_state_free(&st[k]);

    /* ============================================================== 6. verification */
    int veragg_ok[NA] = {0};
    double vms = 0;
    int nver = 0;
    {
        int read_ok = 1, all_ok = 1;
        for (int k = 0; k < NA; k++) {
            if (!succ[k]) continue;
            double t0 = now_ms();
            int rd = agg_msg2_decode(&view[k], &E.pub, &ap, m2[k], m2len[k]) == 0;
            veragg_ok[k] = rd && agg_verify(&E.pub, &ap, &view[k], lc[k], nacc, bb1);
            vms += now_ms() - t0;
            nver++;
            read_ok &= rd;
            all_ok &= veragg_ok[k];
            free(view[k].Z1); free(view[k].Z2); view[k].Z1 = view[k].Z2 = NULL;
        }
        check("every successful authority's round-2 message reads back from its bytes", read_ok);
        check("VerAgg accepts every successful authority's messages", all_ok && nver >= TH);
    }
    /* every quorum of t verified authorities, and the tally */
    long R[MAXL] = {0};
    int Tq[NA], nq = 0, quorums_ok = 1, nquorums = 0;
    double t_comb = 0;
    for (int mask = 0; mask < (1 << NA); mask++) {
        if (__builtin_popcount((unsigned)mask) != TH) continue;
        int T[NA], nt = 0, usable = 1;
        for (int k = 0; k < NA; k++) if (mask >> k & 1) { T[nt++] = k + 1; usable &= veragg_ok[k]; }
        if (!usable) continue;
        const poly *V[NA];
        for (int i = 0; i < nt; i++) V[i] = view[T[i] - 1].V;
        long cnt[MAXL];
        double t0 = now_ms();
        int ok = tv_combine(cnt, &E.pub, T, V, nacc) == 0;
        t_comb += now_ms() - t0;
        for (int a = 0; a < L; a++) ok &= cnt[a] == expected[a];
        quorums_ok &= ok;
        nquorums++;
        if (nq == 0) { memcpy(Tq, T, sizeof T); nq = nt; memcpy(R, cnt, sizeof(long) * L); }
    }
    check("every quorum of t verified authorities combines to the votes cast", quorums_ok && nquorums > 0);
    check("Verify accepts the tally with its quorum", nq == TH && verify_tally(&E.pub, R, Tq, nq, view, veragg_ok, nacc));

    /* ============================================================== 7. attacks on the tally */
    {
        int k = Tq[nq - 1] - 1;                /* an authority of the quorum */
        agg_contrib x;
        memset(&x, 0, sizeof x);
        /* round-2 responses altered, as decoded values and as bytes */
        int bad;
        agg_msg1_decode(&x, &E.pub, &ap, k + 1, leafdig[k], m1[k], m1len[k]);
        agg_msg2_decode(&x, &E.pub, &ap, m2[k], m2len[k]);
        x.Z1[12345 % ((size_t)(ap.nnodes + ap.ninner) * vn)] += 1;
        check("an authority's response Z1 with one entry changed is rejected by VerAgg", !agg_verify(&E.pub, &ap, &x, lc[k], nacc, bb1));
        x.Z1[12345 % ((size_t)(ap.nnodes + ap.ninner) * vn)] -= 1;
        x.Z2[777] -= 1;
        check("an authority's response Z2 with one entry changed is rejected by VerAgg", !agg_verify(&E.pub, &ap, &x, lc[k], nacc, bb1));
        x.Z2[777] += 1;
        x.rho_root[3] += 1;
        check("an authority's root opening changed is rejected by VerAgg", !agg_verify(&E.pub, &ap, &x, lc[k], nacc, bb1));
        x.rho_root[3] -= 1;
        x.iota = (x.iota + 1) % ap.kappa;
        check("an authority's announced attempt changed is rejected by VerAgg", !agg_verify(&E.pub, &ap, &x, lc[k], nacc, bb1));
        x.iota = (x.iota + ap.kappa - 1) % ap.kappa;
        check("the unaltered messages, decoded again, are accepted (control)", agg_verify(&E.pub, &ap, &x, lc[k], nacc, bb1));
        {
            uint8_t *mb = malloc(m2len[k]);
            memcpy(mb, m2[k], m2len[k]);
            mb[m2len[k] / 2] ^= 0x20;
            bad = agg_msg2_decode(&x, &E.pub, &ap, mb, m2len[k]) != 0 || !agg_verify(&E.pub, &ap, &x, lc[k], nacc, bb1);
            check("an authority's round-2 bytes with a bit flipped are refused or rejected", bad);
            free(mb);
            agg_msg2_decode(&x, &E.pub, &ap, m2[k], m2len[k]);
        }
        /* round-1 message altered: V (the column sum) or h; BB_1 recomputed from the altered board */
        {
            uint8_t *mb = malloc(m1len[k]);
            size_t offV = (size_t)ap.ninner * rows * TV_N * RING.logq / 8;
            memcpy(mb, m1[k], m1len[k]);
            mb[offV] ^= 1;                                     /* constant coefficient of V_1 */
            agg_contrib y;
            agg_msg1_decode(&y, &E.pub, &ap, k + 1, leafdig[k], mb, m1len[k]);
            agg_msg2_decode(&y, &E.pub, &ap, m2[k], m2len[k]);
            agg_contrib v2[NA];
            memcpy(v2, view, sizeof v2);
            v2[k] = y;
            uint8_t bb1x[TV_HASHBYTES];
            agg_bb1_digest(bb1x, &E.pub, v2, NA);
            check("an authority's column sum V changed (one vote moved) is rejected by VerAgg", !agg_verify(&E.pub, &ap, &y, lc[k], nacc, bb1x));
            /* and the same V used in the tally without VerAgg would change it */
            int vok[NA];
            memcpy(vok, veragg_ok, sizeof vok);
            long Rx[MAXL];
            const poly *V[NA];
            for (int i = 0; i < nq; i++) V[i] = (Tq[i] - 1 == k) ? y.V : view[Tq[i] - 1].V;
            int comb = tv_combine(Rx, &E.pub, Tq, V, nacc) == 0;
            int differs = !comb;
            for (int a = 0; a < L && comb; a++) differs |= Rx[a] != R[a];
            check("(that V would have changed the combined tally)", differs);
            agg_contrib_free(&y);
            memcpy(mb, m1[k], m1len[k]);
            mb[m1len[k] - (size_t)(ap.kappa - x.iota) * TV_HASHBYTES + 3] ^= 1;   /* a byte of h_iota */
            agg_msg1_decode(&y, &E.pub, &ap, k + 1, leafdig[k], mb, m1len[k]);
            agg_msg2_decode(&y, &E.pub, &ap, m2[k], m2len[k]);
            v2[k] = y;
            agg_bb1_digest(bb1x, &E.pub, v2, NA);
            check("an authority's committed first messages h changed are rejected by VerAgg", !agg_verify(&E.pub, &ap, &y, lc[k], nacc, bb1x));
            agg_contrib_free(&y);
            free(mb);
        }
        /* messages moved: to another authority, another BB_1, another set of ballots */
        {
            int k2 = (k + 1) % NA;
            agg_contrib y;
            agg_msg1_decode(&y, &E.pub, &ap, k2 + 1, leafdig[k2], m1[k], m1len[k]);
            agg_msg2_decode(&y, &E.pub, &ap, m2[k], m2len[k]);
            check("an authority's messages posted as another authority's are rejected by VerAgg", !agg_verify(&E.pub, &ap, &y, lc[k2], nacc, bb1));
            agg_contrib_free(&y);
            uint8_t bbx[TV_HASHBYTES];
            memcpy(bbx, bb1, TV_HASHBYTES);
            bbx[0] ^= 1;
            check("an authority's messages verified against another BB_1 (tally round) are rejected", !agg_verify(&E.pub, &ap, &x, lc[k], nacc, bbx));
            if (nacc > 1) {
                uint8_t ld[TV_HASHBYTES];
                agg_leaf_digest(ld, &E.pub, lc[k], nacc - 1);
                agg_msg1_decode(&y, &E.pub, &ap, k + 1, ld, m1[k], m1len[k]);
                agg_msg2_decode(&y, &E.pub, &ap, m2[k], m2len[k]);
                check("an aggregation checked against the board without its last ballot is rejected", !agg_verify(&E.pub, &ap, &y, lc[k], nacc - 1, bb1));
                agg_contrib_free(&y);
            }
        }
        agg_contrib_free(&x);
        /* the tally */
        long Rx[MAXL];
        memcpy(Rx, R, sizeof Rx);
        Rx[0] += 1;
        check("a tally with one count changed is rejected", !verify_tally(&E.pub, Rx, Tq, nq, view, veragg_ok, nacc));
        check("a tally from t - 1 authorities is rejected", !verify_tally(&E.pub, R, Tq, nq - 1, view, veragg_ok, nacc));
        {
            /* and t - 1 contributions interpolate to no valid tally */
            tv_pub weak = E.pub;
            weak.prm.t = TH - 1;
            const poly *V[NA];
            for (int i = 0; i < nq - 1; i++) V[i] = view[Tq[i] - 1].V;
            long cx[MAXL];
            int okx = tv_combine(cx, &weak, Tq, V, nacc) == 0;
            for (int a = 0; a < L && okx; a++) okx &= cx[a] == expected[a];
            check("(t - 1 column sums interpolate to no valid tally)", !okx);
        }
        int Tdup[NA];
        memcpy(Tdup, Tq, sizeof Tdup);
        Tdup[1] = Tdup[0];
        check("a tally from a quorum with a repeated authority is rejected", !verify_tally(&E.pub, R, Tdup, nq, view, veragg_ok, nacc));
        int vno[NA];
        memcpy(vno, veragg_ok, sizeof vno);
        vno[Tq[0] - 1] = 0;
        check("a tally whose quorum includes an authority that failed VerAgg is rejected", !verify_tally(&E.pub, R, Tq, nq, view, vno, nacc));
    }

    /* ============================================================== 8. report */
    double wall = (now_ms() - t_start) / 1000.0;
    printf("\n    tally:");
    for (int a = 0; a < L; a++) printf(" %ld", R[a]);
    printf(" (%d accepted ballots; votes cast:", nacc);
    for (int a = 0; a < L; a++) printf(" %ld", expected[a]);
    printf(")\n");
    double kb = 1024.0;
    printf("    setup, per authority: master key h %.1f KiB; label keys %.1f KiB per voter (stand-in, see eo.h), %.2f MiB for the roll;"
           " keys %.2f s (%.2f ms per voter, %.3f samples per key)\n",
           pk_size / kb, EO_POLY_BYTES / kb, lk_size / kb / kb, t_keygen[0] / 1000, t_keygen[0] / E.nr,
           (double)keytries / (NA * E.nr));
    printf("    sizes, per ballot: %.1f KiB = commitments %.1f + seed ciphertexts %.1f (%d x %d B) + proof %.1f + identity %.3f\n",
           szsum.total / kb / NV, szsum.commitments / kb / NV, szsum.ciphertexts / kb / NV, NA, EO_CT_BYTES,
           szsum.proof / kb / NV, 8 / kb);
    printf("    timing, per ballot: cast %.1f ms (of which seed encryption %.2f ms; %.2f attempts on average); board (decode, verify) %.1f ms\n",
           t_vote / NV, t_enc_honest / NV, att / NV, t_board / NV);
    double tc = 0, tu = 0;
    for (int k = 0; k < NA; k++) { tc += t_check[k]; tu += t_ukey[k]; }
    printf("    timing, checking phase per authority: %.2f s, %.2f ms per ballot (read c_k and e_k, user key %.2f ms, decrypt, check_share)\n",
           tc / NA / 1000, tc / NA / E.nr, tu / NA / E.nr);
    printf("    complaints: %d, evidence %.1f KiB each on average; VerComplaint %.1f ms each\n",
           ncpl, ncpl ? cpl_bytes / kb / ncpl : 0.0, ncpl ? t_vercpl / ncpl : 0.0);
    printf("    aggregation: %d tally round(s); %d of %d authorities succeeded in the last\n", rounds, nsucc, NA);
    printf("    timing, aggregation per authority per round: round 1 %.2f s, round 2 %.2f s (encoding included)\n",
           r1ms / (NA * rounds) / 1000, r2ms / (NA * rounds) / 1000);
    printf("    timing, VerAgg per authority (decoding included) %.2f s; combine %.3f ms per quorum (%d quorums)\n",
           vms / (nver ? nver : 1) / 1000, t_comb / (nquorums ? nquorums : 1), nquorums);
    double per_auth = ((double)by1 / (NA * rounds) + (double)by2 / (nsucc ? nsucc : 1)) / nacc / kb;
    printf("    sizes, per authority: round 1 %.1f KiB per round, round 2 %.1f KiB; %.1f KiB per ballot\n",
           (double)by1 / (NA * rounds) / kb, (double)by2 / (nsucc ? nsucc : 1) / kb, per_auth);
    double ballot_kib = (double)szsum.total / kb / NV;
    printf("    total per vote: ballot %.1f KiB + %d x %.1f KiB (authorities) = %.1f KiB\n",
           ballot_kib, NA, per_auth, ballot_kib + NA * per_auth);
    printf("    wall time %.1f s; peak memory %.2f GB\n\n", wall, peak_gb());
    printf("%s%d of %d\n", failures ? "FAILED: " : "All checks passed: ", checks - failures, checks);

    /* cleanup */
    for (int k = 0; k < NA; k++) {
        agg_contrib_free(&own[k]); agg_contrib_free(&view[k]);
        free(m1[k]); free(m2[k]); free(lc[k]); free(am[k]); free(ar[k]);
        free(E.pk_bytes[k]); free(E.lk_bytes[k]); free(E.lk[k]);
    }
    for (int c = 0; c < ncpl; c++) free(cpl[c].ev);
    free(cpl); free(excluded); free(accidx); free(buf);
    tv_ballot_free(&b); tv_secret_free(&sec);
    board_free(&B);
    tv_pub_free(&E.pub);
    return failures != 0;
}
