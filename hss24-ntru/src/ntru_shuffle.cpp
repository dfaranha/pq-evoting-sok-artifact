#include <math.h>
#include <stdlib.h>


#include "blake3.h"
#include "pibnd.h"
#include "pismall.h"
#include "serial.h"
#include "common.h"
#include "test.h"
#include "bench.h"
#include "assert.h"

/* Every hash here absorbs a ring element as 8 * NTRU_DEGREE bytes. That is the
 * whole element only while it is one 64-bit residue a coefficient; a second
 * modulus would leave half of each element out of every challenge, which is
 * how the 16 * DEGREE bug of SOUNDNESS.md section 8, item 5, arose. */
static_assert(8 * NTRU_DEGREE == sizeof(params::poly_q::value_type) *
              params::poly_q::nmoduli * params::poly_q::degree,
              "the hashes absorb 8 * NTRU_DEGREE bytes a ring element");
#include "sample_z_small.h"
#include <time.h>

/* Wall-clock time run() spends proving, verifying, and on what both parties
 * compute (the messages in NTT form), summed over its calls;
 * ntru_voting.cpp reports them per mix server. */
static double shuffle_t_prove, shuffle_t_verify, shuffle_t_shared;

static double shuffle_now(void) {
    struct timespec t;

    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

/*============================================================================*/
/* Private definitions                                                        */
/*============================================================================*/


/* An params::poly_q is 16 KiB, so anything dimensioned by MSGS is far too
 * large to be a local variable: at MSGS = 1000 the buffers below add up to
 * hundreds of megabytes, which gcc reported as stack frames of 295 MB for run()
 * and 328 MB for bench(). They are allocated on the heap by shuffle_alloc() and
 * the pointers index exactly like the arrays they replace; the functions that
 * take them as arguments keep their signatures, since an array parameter is a
 * pointer either way. inv_tmp is simul_inverse's scratch space and _r, theta
 * and inv are the prover's, all equally oversized. */
/* One pass of the product argument has soundness error at most MSGS / q. The
 * challenges are uniform over R_q and the ring is fully split, so a false
 * statement passes when the challenge vanishes in a slot where the identity
 * fails, which is a root of a degree-MSGS polynomial there. That is about
 * 2^-49 at MSGS = 1000, short of the LEVEL bits everything else is chosen for,
 * so the argument is repeated with independent challenges and the verifier
 * requires every pass.
 *
 * The errors multiply only if a prover who fails one pass has to start over.
 * tau and mu are hashed from the P_i, which are sent once for every pass, and
 * beta from every pass's D_i at once, so re-rolling either re-rolls them all. */
static constexpr int shuffle_ilog2(unsigned long long x) {
    return x <= 1 ? 0 : 1 + shuffle_ilog2(x >> 1);
}

static constexpr unsigned long long P_MIN = params::poly_q::get_modulus(0);
static constexpr int SHUFFLE_BITS =
        shuffle_ilog2(P_MIN) - shuffle_ilog2(2 * (unsigned long long) MSGS - 1);
static_assert(SHUFFLE_BITS > 0, "MSGS is too large for the modulus");
static constexpr int SHUFFLE_REPS = (LEVEL + SHUFFLE_BITS - 1) / SHUFFLE_BITS;

/* How many times each linear proof is run. Its final check reduces to
 * beta L = 0 for the residual L of the relation, so a prover whose committed
 * messages violate it passes exactly when beta vanishes in a slot where L does
 * not, which is 1 / q at best: the ring splits into DEGREE slots and the
 * challenge set is sparse, so no smaller bound is available here either. The
 * LIN_REPS challenges come from one hash of all LIN_REPS first messages, so
 * re-rolling any of them re-rolls all, and a forged relation has to survive
 * every one at once. */
static constexpr int LIN_REPS =
        (LEVEL + shuffle_ilog2(P_MIN) - 1) / shuffle_ilog2(P_MIN);
static_assert(LIN_REPS > 1, "one linear proof cannot reach LEVEL on its own");

static commit_t *com, *d;
static vector<params::poly_q> *r, *_r;
static params::poly_q *ms, *_ms, *s, *theta, *inv, *inv_tmp;
/* The commitments to the permutation elements sigma_i of Lemma 5, their
 * randomness, the sigma_i themselves in the NTT domain, and the factors
 * a_i = m_i + g(i) tau - mu and b_i = m'_i + sigma_i tau - mu the product
 * argument now runs over. */
static commit_t *pcom;
static vector<params::poly_q> *pr;
static params::poly_q *sg, *fa, *fb;
/* The proof that those openings are short, which is what pins the value of
 * each committed constant. It is produced with the P_i and consumed by the
 * verifier, so it is kept here rather than threaded through the argument
 * lists of the prover and the verifier. */
static pibnd_short_t *bnd;
/* And the proof that each of them is a ring constant, which is the other half
 * of the membership Lemma 5 asks for: short alone would leave a prover free to
 * commit to something that is not an index at all. */
static pismall_const_t *cst;
static params::poly_q (*y)[LIN_REPS][NTRU_WIDTH], (*w)[LIN_REPS][NTRU_WIDTH];
static params::poly_q (*_y)[LIN_REPS][NTRU_WIDTH];
/* What a linear proof publishes besides its responses: the hash its challenges
 * come from. The first messages are not sent -- each is determined by the
 * responses, the commitments and the challenge, so the verifier rebuilds them
 * and checks this hash instead. At three passes of three repetitions they were
 * 44% of the proof. */
static uint8_t (*lh)[BLAKE3_OUT_LEN];

static void shuffle_alloc(void) {
    com = new commit_t[MSGS];
    d = new commit_t[SHUFFLE_REPS * MSGS];
    r = new vector<params::poly_q>[MSGS];
    _r = new vector<params::poly_q>[SHUFFLE_REPS * MSGS];
    ms = new params::poly_q[MSGS];
    _ms = new params::poly_q[MSGS];
    s = new params::poly_q[MSGS];
    theta = new params::poly_q[SHUFFLE_REPS * MSGS];
    inv = new params::poly_q[MSGS];
    inv_tmp = new params::poly_q[MSGS];
    pcom = new commit_t[MSGS];
    pr = new vector<params::poly_q>[MSGS];
    sg = new params::poly_q[MSGS];
    fa = new params::poly_q[MSGS];
    fb = new params::poly_q[MSGS];
    y = new params::poly_q[MSGS][LIN_REPS][NTRU_WIDTH];
    w = new params::poly_q[MSGS][LIN_REPS][NTRU_WIDTH];
    _y = new params::poly_q[MSGS][LIN_REPS][NTRU_WIDTH];
    lh = new uint8_t[MSGS][BLAKE3_OUT_LEN];
}

static void shuffle_free(void) {
    delete[] com;
    delete[] d;
    delete[] r;
    delete[] _r;
    delete[] ms;
    delete[] _ms;
    delete[] s;
    delete[] theta;
    delete[] inv;
    delete[] inv_tmp;
    delete[] pcom;
    delete[] pr;
    delete[] sg;
    delete[] fa;
    delete[] fb;
    pibnd_short_free(bnd);
    bnd = NULL;
    pismall_const_free(cst);
    cst = NULL;
    pismall_const_clear();
    delete[] y;
    delete[] w;
    delete[] _y;
    delete[] lh;
}


/**
 * The map g : [MSGS] -> D of Lemma 5, instantiated as g(i) = i: the ring
 * constant with that value, in the coefficient domain.
 *
 * @param[out] out			- the constant.
 * @param[in] i				- its value.
 */
static void index_scalar(params::poly_q &out, size_t i) {
    array<mpz_t, params::poly_q::degree> coeffs;

    for (size_t k = 0; k < params::poly_q::degree; k++) {
        mpz_init2(coeffs[k], (params::poly_q::bits_in_moduli_product() << 2));
        mpz_set_ui(coeffs[k], k == 0 ? i : 0);
    }
    out.mpz2poly(coeffs);
    for (size_t k = 0; k < params::poly_q::degree; k++) {
        mpz_clear(coeffs[k]);
    }
}

/**
 * The prover's first message: commit to the permutation elements sigma_i. An
 * honest prover has sigma_i = g(pi(i)) for the permutation with m'_i = m_pi(i).
 * It precedes the challenges tau and mu, which is what stops a prover from
 * choosing the sigma_i once it knows them.
 *
 * @param[out] p			- the commitments.
 * @param[out] pr			- their randomness.
 * @param[in] sigma			- the permutation elements, coefficient domain.
 * @param[in] key			- the commitment key.
 */
static void shuffle_commit_sigma(commit_t p[MSGS], vector<params::poly_q> pr[MSGS],
                                 params::poly_q sigma[MSGS], comkey_t &key) {
    for (size_t i = 0; i < MSGS; i++) {
        pr[i].resize(NTRU_WIDTH);
        bdlop_sample_rand(pr[i]);
        bdlop_commit(p[i], {sigma[i]}, key, pr[i]);
        sg[i] = sigma[i];
        sg[i].ntt_pow_phi();
    }

    pismall_const_free(cst);
    cst = pismall_const_prove(key, p, pr, sigma, MSGS);
    pibnd_short_free(bnd);
    bnd = pibnd_short_prove(key, p, pr, sigma, MSGS);
}

/**
 * The challenges tau and mu of Lemma 5, hashed from the commitments they are
 * about so that the prover is bound to them.
 */
static void shuffle_chal_hash(params::poly_q &tau, params::poly_q &mu,
                              commit_t c[MSGS], commit_t p[MSGS],
                              params::poly_q _ms[MSGS], int rep) {
    uint8_t hash[BLAKE3_OUT_LEN];
    blake3_hasher hasher;

    blake3_hasher_init(&hasher);
    for (int i = 0; i < MSGS; i++) {
        blake3_hasher_update(&hasher, (const uint8_t *) c[i].c2[0].data(),
                             8 * NTRU_DEGREE);
        blake3_hasher_update(&hasher, (const uint8_t *) p[i].c1.data(),
                             8 * NTRU_DEGREE);
        blake3_hasher_update(&hasher, (const uint8_t *) p[i].c2[0].data(),
                             8 * NTRU_DEGREE);
        blake3_hasher_update(&hasher, (const uint8_t *) _ms[i].data(),
                             8 * NTRU_DEGREE);
    }
    blake3_hasher_update(&hasher, (const uint8_t *) &rep, sizeof(rep));
    blake3_hasher_finalize(&hasher, hash, BLAKE3_OUT_LEN);

    nfl::fastrandombytes_seed(hash);
    tau = nfl::uniform();
    mu = nfl::uniform();
    nfl::fastrandombytes_reseed();
}

/**
 * The factors of Lemma 5: a_i pairs the input with its index, b_i pairs the
 * output with the permutation element the prover committed to. A product
 * identity over these pairs is a permutation of pairs, which a list mixed
 * across the CRT components cannot satisfy -- the identity over the messages
 * alone can be, which is the attack of Section 4.1 of ePrint 2025/658.
 */
static void shuffle_factors(params::poly_q ms[MSGS], params::poly_q _ms[MSGS],
                            params::poly_q &tau, params::poly_q &mu) {
    params::poly_q gl;

    for (size_t i = 0; i < MSGS; i++) {
        index_scalar(gl, i);
        gl.ntt_pow_phi();
        fa[i] = ms[i] + gl * tau - mu;
        fb[i] = _ms[i] + sg[i] * tau - mu;
    }
}

/**
 * The coefficients of the l-th linear proof. b_l is no longer public, since
 * sigma_l is committed rather than sent, so the term that multiplies it splits
 * into a public part and one that multiplies the commitment P_l.
 */
static void shuffle_coeffs(params::poly_q coef[3], size_t l, params::poly_q s[MSGS],
                           params::poly_q _ms[MSGS], params::poly_q &beta,
                           params::poly_q &tau, params::poly_q &mu) {
    params::poly_q raw, gl, zero = 0;

    if (l == 0) {
        coef[0] = beta;
    } else {
        coef[0] = s[l - 1];
    }

    if (l < MSGS - 1) {
        raw = s[l];
    } else {
        if (MSGS & 1) {
            raw = zero - beta;
        } else {
            raw = beta;
        }
    }

    index_scalar(gl, l);
    gl.ntt_pow_phi();
    gl = gl * tau - mu;
    coef[2] = coef[0] * gl + raw * (_ms[l] - mu);
    coef[1] = raw * tau;
}

static void lin_hash(uint8_t h[BLAKE3_OUT_LEN], comkey_t &key, commit_t x,
                     commit_t p, commit_t y, params::poly_q coef[3],
                     params::poly_q u[LIN_REPS], params::poly_q t[LIN_REPS],
                     params::poly_q tp[LIN_REPS], params::poly_q _t[LIN_REPS]) {
    blake3_hasher hasher;

    blake3_hasher_init(&hasher);

    /* Hash public key. */
    for (size_t i = 0; i < NTRU_HEIGHT; i++) {
        for (int j = 0; j < NTRU_WIDTH - NTRU_HEIGHT; j++) {
            blake3_hasher_update(&hasher, (const uint8_t *) key.A1[i][j].data(),
                                 8 * NTRU_DEGREE);
        }
    }
    for (size_t j = 0; j < NTRU_WIDTH; j++) {
        blake3_hasher_update(&hasher, (const uint8_t *) key.A2[0][j].data(),
                             8 * NTRU_DEGREE);
    }

    /* Hash the coefficients of the linear relation. */
    for (size_t i = 0; i < 3; i++) {
        blake3_hasher_update(&hasher, (const uint8_t *) coef[i].data(),
                             8 * NTRU_DEGREE);
    }

    blake3_hasher_update(&hasher, (const uint8_t *) x.c1.data(), 8 * NTRU_DEGREE);
    blake3_hasher_update(&hasher, (const uint8_t *) p.c1.data(), 8 * NTRU_DEGREE);
    blake3_hasher_update(&hasher, (const uint8_t *) y.c1.data(), 8 * NTRU_DEGREE);
    blake3_hasher_update(&hasher, (const uint8_t *) x.c2[0].data(),
                         8 * NTRU_DEGREE);
    blake3_hasher_update(&hasher, (const uint8_t *) p.c2[0].data(),
                         8 * NTRU_DEGREE);
    blake3_hasher_update(&hasher, (const uint8_t *) y.c2[0].data(),
                         8 * NTRU_DEGREE);

    /* Every repetition's first message, so that re-rolling any of them moves
     * every challenge and a forged relation has to survive all of them. */
    for (int j = 0; j < LIN_REPS; j++) {
        blake3_hasher_update(&hasher, (const uint8_t *) u[j].data(),
                             8 * NTRU_DEGREE);
        blake3_hasher_update(&hasher, (const uint8_t *) t[j].data(),
                             8 * NTRU_DEGREE);
        blake3_hasher_update(&hasher, (const uint8_t *) tp[j].data(),
                             8 * NTRU_DEGREE);
        blake3_hasher_update(&hasher, (const uint8_t *) _t[j].data(),
                             8 * NTRU_DEGREE);
    }

    blake3_hasher_finalize(&hasher, h, BLAKE3_OUT_LEN);
}

/* The LIN_REPS challenges of one linear proof, all from that single hash. */
static void lin_chal(params::poly_q beta[LIN_REPS],
                     const uint8_t h[BLAKE3_OUT_LEN]) {
    nfl::fastrandombytes_seed(h);
    for (int j = 0; j < LIN_REPS; j++) {
        bdlop_sample_chal(beta[j]);
    }
    nfl::fastrandombytes_reseed();
}


static int simul_inverse(params::poly_q inv[MSGS], params::poly_q m[MSGS]) {
    params::poly_q u;
    inv[0] = m[0];
    inv_tmp[0] = m[0];

    for (size_t i = 1; i < MSGS; i++) {
        inv_tmp[i] = m[i];
        inv[i] = inv[i - 1] * m[i];
    }

    u = inv[MSGS - 1];
    if (!util::invert(u, u)) {
        return 0;
    }

    for (size_t i = MSGS - 1; i > 0; i--) {
        inv[i] = u * inv[i - 1];
        u = u * inv_tmp[i];
    }
    inv[0] = u;

    return 1;
}

/* The three openings of every repetition are masked from one Gaussian and
 * stand or fall together, since a fresh first message anywhere moves every
 * challenge. So the dot products and norms of all of them are accumulated
 * here and the decision is taken once, over the batch: testing each vector on
 * its own would multiply the rejection rate by the number of vectors. */
/* zc holds the mask y in the coefficient domain on entry and the response
 * z = y + v there on return, the form it is published in: v is transformed
 * back once, which the test needs anyway, and z, held in the NTT domain by the
 * caller, is not transformed at all. */
static void rej_accum(long double &dot, long double &norm,
                      params::poly_q zc[NTRU_WIDTH], params::poly_q v[NTRU_WIDTH]) {
    int64_t a[params::poly_q::degree], b[params::poly_q::degree];
    params::poly_q t;

    for (int i = 0; i < NTRU_WIDTH; i++) {
        t = v[i];
        t.invntt_pow_invphi();
        zc[i] = zc[i] + t;
        util::centred(a, zc[i]);
        util::centred(b, t);
        util::dot_norm(dot, norm, a, b, params::poly_q::degree);
    }
}

/* Set while a proof of shuffle is made to be published: lin_prover then
 * leaves its responses in the coefficient domain, the one they are published
 * in, rather than in the NTT domain. */
static int lin_coef_out;

/* Reject when <z, v> < 0, then accept with probability min(1, r) for
 * r = exp((-2<z, v> + ||v||^2) / 2 s2) / M: Figure 2 of the CCS 2023 paper
 * with b = 1, run on the concatenation of the openings, as
 * lattice-verifiable-mixnet's rej_decide. Inside the halfspace <z, v> >= 0 the
 * ratio D_s(z) / D_{s,v}(z) = exp((-2<z, v> + ||v||^2) / 2 s2) is at most
 * exp(||v||^2 / 2 s2), which is M, so the accepted z is distributed as D_s
 * restricted to that halfspace whatever v is: one bit leaks, the sign of
 * <z, v>. The fixed M = 1.75 this replaces does not dominate the two-sided
 * ratio, which at SIGMA_C = 2^10 and ||v|| ~ 1000 often exceeds 3, so the
 * responses it accepted were not independent of the witness.
 * SOUNDNESS.md, section 4. */
static int rej_decide(long double dot, long double norm, uint64_t s2) {
    double r;
    int64_t seed;
    mpf_t u;
    uint8_t buf[8];
    gmp_randstate_t state;
    int result;

    mpf_init(u);
    gmp_randinit_mt(state);
    if (getrandom(buf, sizeof(buf), 0) != sizeof(buf)) {
        fprintf(stderr, "ERROR: could not read entropy for rejection sampling\n");
        abort();
    }
    memcpy(&seed, buf, sizeof(buf));
    gmp_randseed_ui(state, seed);
    mpf_urandomb(u, state, mpf_get_default_prec());

    /* With M = exp(||v||^2 / 2 s2), r = exp((-2<z, v> + ||v||^2) / 2 s2) / M
     * is exp(-<z, v> / s2), and is computed in that form, which cannot
     * overflow into inf / inf = NaN for a long v (a NaN compares false and
     * would accept). */
    (void) norm;
    result = dot < 0;
    r = exp((double) (-dot / s2));
    result |= mpf_get_d(u) > r;

    mpf_clear(u);
    gmp_randclear(state);
    return result;
}

/* How many times lin_prover retries rejection sampling before giving up. The
 * openings of all LIN_REPS repetitions are tested as one, and that test
 * accepts 0.31 of attempts (measured: 2000 proofs at ||v|| ~ 1000, which makes
 * M ~ 1.63 and 1 / 2M ~ 0.31), so a proof takes about three; 256 leave 2^-137
 * for an honest prover. A prover whose witness is not short never
 * succeeds, and without a bound it would spin here forever.
 *
 * Returning whether it succeeded matters as much as the bound. Rejection
 * sampling is what makes the masked opening independent of the witness, not
 * what keeps it inside the norm bound, so the opening left behind by a prover
 * that gave up may well verify while leaking. It must not be published, which
 * is why the status is threaded back to the caller. As
 * lattice-verifiable-mixnet's LIN_TRIES. */
#define LIN_TRIES   256

static int lin_prover(params::poly_q y[LIN_REPS][NTRU_WIDTH],
                       params::poly_q w[LIN_REPS][NTRU_WIDTH],
                       params::poly_q _y[LIN_REPS][NTRU_WIDTH],
                       uint8_t h[BLAKE3_OUT_LEN], commit_t x, commit_t p,
                       commit_t _x, params::poly_q coef[3], comkey_t &key,
                       vector<params::poly_q> r, vector<params::poly_q> pr,
                       vector<params::poly_q> _r) {
    params::poly_q beta[LIN_REPS];
    params::poly_q t[LIN_REPS], tp[LIN_REPS], _t[LIN_REPS], u[LIN_REPS];
    params::poly_q tmp[NTRU_WIDTH], ptmp[NTRU_WIDTH], _tmp[NTRU_WIDTH];
    int64_t coeffs[params::poly_q::degree];
    /* The responses in the coefficient domain, as rej_accum leaves them. */
    static params::poly_q zc[3][LIN_REPS][NTRU_WIDTH];
    long double dot, norm;
    int rej, tries = 0;

    do {
        /* Prover samples y, w and y' from Gaussian, once per repetition. */
        for (int j = 0; j < LIN_REPS; j++) {
            for (int i = 0; i < NTRU_WIDTH; i++) {
                for (size_t k = 0; k < params::poly_q::degree; k++) {
                    coeffs[k] = sample_z(0.0, NTRU_SIGMA_C);
                }
                util::set_signed(zc[0][j][i], coeffs);
                y[j][i] = zc[0][j][i];
                y[j][i].ntt_pow_phi();
                for (size_t k = 0; k < params::poly_q::degree; k++) {
                    coeffs[k] = sample_z(0.0, NTRU_SIGMA_C);
                }
                util::set_signed(zc[1][j][i], coeffs);
                w[j][i] = zc[1][j][i];
                w[j][i].ntt_pow_phi();
                for (size_t k = 0; k < params::poly_q::degree; k++) {
                    coeffs[k] = sample_z(0.0, NTRU_SIGMA_C);
                }
                util::set_signed(zc[2][j][i], coeffs);
                _y[j][i] = zc[2][j][i];
                _y[j][i].ntt_pow_phi();
            }

            t[j] = y[j][0];
            tp[j] = w[j][0];
            _t[j] = _y[j][0];
            for (int i = 0; i < NTRU_HEIGHT; i++) {
                for (int k = 0; k < NTRU_WIDTH - NTRU_HEIGHT; k++) {
                    t[j] = t[j] + key.A1[i][k] * y[j][k + NTRU_HEIGHT];
                    tp[j] = tp[j] + key.A1[i][k] * w[j][k + NTRU_HEIGHT];
                    _t[j] = _t[j] + key.A1[i][k] * _y[j][k + NTRU_HEIGHT];
                }
            }

            u[j] = 0;
            for (int i = 0; i < NTRU_WIDTH; i++) {
                u[j] = u[j] + coef[0] * (key.A2[0][i] * y[j][i]);
                u[j] = u[j] + coef[1] * (key.A2[0][i] * w[j][i]);
                u[j] = u[j] - (key.A2[0][i] * _y[j][i]);
            }
        }

        /* Sample every challenge from one hash of every first message. */
        lin_hash(h, key, x, p, _x, coef, u, t, tp, _t);
        lin_chal(beta, h);

        /* Prover, and one rejection test over all of the openings. */
        dot = 0;
        norm = 0;
        for (int j = 0; j < LIN_REPS; j++) {
            for (int i = 0; i < NTRU_WIDTH; i++) {
                tmp[i] = beta[j] * r[i];
                ptmp[i] = beta[j] * pr[i];
                _tmp[i] = beta[j] * _r[i];
                y[j][i] = y[j][i] + tmp[i];
                w[j][i] = w[j][i] + ptmp[i];
                _y[j][i] = _y[j][i] + _tmp[i];
            }
            rej_accum(dot, norm, zc[0][j], tmp);
            rej_accum(dot, norm, zc[1][j], ptmp);
            rej_accum(dot, norm, zc[2][j], _tmp);
        }
        rej = rej_decide(dot, norm, NTRU_SIGMA_C * NTRU_SIGMA_C);
    } while (rej && ++tries < LIN_TRIES);
    for (int j = 0; j < LIN_REPS && lin_coef_out; j++) {
        for (int i = 0; i < NTRU_WIDTH; i++) {
            y[j][i] = zc[0][j][i];
            w[j][i] = zc[1][j][i];
            _y[j][i] = zc[2][j][i];
        }
    }

    return !rej;
}

static int lin_verifier(params::poly_q z[LIN_REPS][NTRU_WIDTH],
                        params::poly_q wz[LIN_REPS][NTRU_WIDTH],
                        params::poly_q _z[LIN_REPS][NTRU_WIDTH],
                        const uint8_t h[BLAKE3_OUT_LEN], commit_t x, commit_t p,
                        commit_t _x, params::poly_q coef[3], comkey_t &key,
                        int checked = 0) {
    params::poly_q beta[LIN_REPS], v, pv, _v, acc;
    params::poly_q t[LIN_REPS], tp[LIN_REPS], _t[LIN_REPS], u[LIN_REPS];
    uint8_t h2[BLAKE3_OUT_LEN];
    int result = 1;

    /* The challenges come from the published hash, and the first messages are
     * then whatever makes each verification equation hold: rebuilding them and
     * hashing them back is the same check as receiving them and testing the
     * equations, for a thirty-second of the bytes. */
    lin_chal(beta, h);

    for (int j = 0; j < LIN_REPS; j++) {
        /* Verifier checks norm, reconstruct from NTT representation, unless the
         * caller has (checked), in the coefficient domain it read them in. */
        for (int i = 0; i < NTRU_WIDTH && !checked; i++) {
            v = z[j][i];
            v.invntt_pow_invphi();
            result &= bdlop_test_norm(v, NTRU_SIGMA_C * NTRU_SIGMA_C);
            v = wz[j][i];
            v.invntt_pow_invphi();
            result &= bdlop_test_norm(v, NTRU_SIGMA_C * NTRU_SIGMA_C);
            v = _z[j][i];
            v.invntt_pow_invphi();
            result &= bdlop_test_norm(v, NTRU_SIGMA_C * NTRU_SIGMA_C);
        }

        /* Verifier computes A1z, A1w and A1z'. */
        v = z[j][0];
        pv = wz[j][0];
        _v = _z[j][0];
        for (int i = 0; i < NTRU_HEIGHT; i++) {
            for (int k = 0; k < NTRU_WIDTH - NTRU_HEIGHT; k++) {
                v = v + key.A1[i][k] * z[j][k + NTRU_HEIGHT];
                pv = pv + key.A1[i][k] * wz[j][k + NTRU_HEIGHT];
                _v = _v + key.A1[i][k] * _z[j][k + NTRU_HEIGHT];
            }
        }

        t[j] = v - beta[j] * x.c1;
        tp[j] = pv - beta[j] * p.c1;
        _t[j] = _v - beta[j] * _x.c1;

        v = 0;
        for (int i = 0; i < NTRU_WIDTH; i++) {
            v = v + coef[0] * (key.A2[0][i] * z[j][i]);
            v = v + coef[1] * (key.A2[0][i] * wz[j][i]);
            v = v - (key.A2[0][i] * _z[j][i]);
        }
        acc = (coef[0] * x.c2[0] + coef[1] * p.c2[0] + coef[2] - _x.c2[0])
                * beta[j];
        u[j] = v - acc;
    }

    lin_hash(h2, key, x, p, _x, coef, u, t, tp, _t);
    result &= (memcmp(h, h2, BLAKE3_OUT_LEN) == 0);

    return result;
}

/* Every pass's beta, from a single hash of every pass's first message. Drawing
 * them together is what makes the passes multiply: a prover who re-rolls one
 * D_i moves every beta, so it cannot settle the passes one at a time. */
static void shuffle_beta_hash(params::poly_q beta[SHUFFLE_REPS], commit_t c[MSGS],
                              commit_t p[MSGS], commit_t d[],
                              params::poly_q _ms[MSGS],
                              params::poly_q tau[SHUFFLE_REPS],
                              params::poly_q mu[SHUFFLE_REPS]) {
    uint8_t hash[BLAKE3_OUT_LEN];
    blake3_hasher hasher;

    blake3_hasher_init(&hasher);

    for (int i = 0; i < MSGS; i++) {
        blake3_hasher_update(&hasher, (const uint8_t *) _ms[i].data(),
                             8 * NTRU_DEGREE);
        blake3_hasher_update(&hasher, (const uint8_t *) c[i].c2[0].data(),
                             8 * NTRU_DEGREE);
        blake3_hasher_update(&hasher, (const uint8_t *) p[i].c2[0].data(),
                             8 * NTRU_DEGREE);
    }

    for (int rep = 0; rep < SHUFFLE_REPS; rep++) {
        blake3_hasher_update(&hasher, (const uint8_t *) tau[rep].data(),
                             8 * NTRU_DEGREE);
        blake3_hasher_update(&hasher, (const uint8_t *) mu[rep].data(),
                             8 * NTRU_DEGREE);
        for (int i = 0; i < MSGS; i++) {
            blake3_hasher_update(&hasher,
                                 (const uint8_t *) d[rep * MSGS + i].c2[0].data(),
                                 8 * NTRU_DEGREE);
        }
    }

    blake3_hasher_finalize(&hasher, hash, BLAKE3_OUT_LEN);

    /* Sample challenges from RNG seeded with hash. */
    nfl::fastrandombytes_seed(hash);
    for (int rep = 0; rep < SHUFFLE_REPS; rep++) {
        beta[rep] = nfl::uniform();
    }
    nfl::fastrandombytes_reseed();
}

/* How many times the prover rebuilds its first message when a pass turns out
 * unusable: the product of the b_i of some pass does not invert. Each b_i is
 * uniform in every NTT slot, mu being uniform, so that happens with
 * probability about DEGREE MSGS / q, 2^-38 a pass and 2^-36.5 a shuffle at
 * MSGS = 1000. The event depends on the sigma_i, so giving up on it would tell
 * an observer which permutations could have caused it; the prover restarts
 * instead with fresh P_i, which moves every pass's tau and mu, and with them
 * fresh sub-proofs and D_i. Eight attempts leave 2^-290. As
 * lattice-verifiable-mixnet's SHUFFLE_TRIES. */
#define SHUFFLE_TRIES 8

#ifdef MAIN
/* Tests only: the next this many passes report a singular product, so that
 * the restart can be exercised at a probability it otherwise never has. */
static int shuffle_force_singular;
#endif

static int shuffle_prover_commit(commit_t d[MSGS], vector<params::poly_q> _r[MSGS],
                                 params::poly_q theta[MSGS], params::poly_q ms[MSGS],
                                 params::poly_q _ms[MSGS], params::poly_q &tau,
                                 params::poly_q &mu, comkey_t &key);

/* The prover's whole first message: the P_i with both sub-proofs, then every
 * pass's tau, mu and D_i, rebuilt from scratch while a pass is unusable. Only
 * the attempt it returns with is ever published: the P_i, the sub-proofs and
 * the D_i of a failed attempt are overwritten, nothing of them having been
 * written out. Returns 0 if SHUFFLE_TRIES attempts all failed. */
static int shuffle_first_message(params::poly_q tau[SHUFFLE_REPS],
                                 params::poly_q mu[SHUFFLE_REPS], commit_t c[MSGS],
                                 vector<params::poly_q> &sigma, comkey_t &key) {
    int ready, tries = 0;

    do {
        ready = 1;
        shuffle_commit_sigma(pcom, pr, sigma.data(), key);
        for (int rep = 0; rep < SHUFFLE_REPS && ready; rep++) {
            shuffle_chal_hash(tau[rep], mu[rep], c, pcom, _ms, rep);
            ready = shuffle_prover_commit(&d[rep * MSGS], &_r[rep * MSGS],
                                          &theta[rep * MSGS], ms, _ms, tau[rep],
                                          mu[rep], key);
        }
    } while (!ready && ++tries < SHUFFLE_TRIES);

    return ready;
}

/* The half of a pass the prover can send before beta: its D_i, built from the
 * factors its own tau and mu fix. Every pass reaches this point before any
 * beta is drawn, which is what binds the passes to each other. */
static int shuffle_prover_commit(commit_t d[MSGS], vector<params::poly_q> _r[MSGS],
                                 params::poly_q theta[MSGS], params::poly_q ms[MSGS],
                                 params::poly_q _ms[MSGS], params::poly_q &tau,
                                 params::poly_q &mu, comkey_t &key) {
    params::poly_q t0;

    shuffle_factors(ms, _ms, tau, mu);

    /* The s_i divide by the b_i, so the pass is only usable if their product
     * inverts. Testing it here saves discovering it after the linear proofs
     * have been built. */
    if (!simul_inverse(inv, fb)) {
        return 0;
    }
#ifdef MAIN
    if (shuffle_force_singular > 0) {
        shuffle_force_singular--;
        return 0;
    }
#endif

    /* Prover samples theta_i and computes commitments D_i. Uniform, not short:
     * theta_i is the only mask on the s_i the prover publishes, and
     * s_0 = theta_0 - beta a_0 / b_0 with b_0 holding sigma_0 = g(pi(0)), so
     * a short theta_i lets anyone guess pi(0), rebuild b_0 and test whether
     * the theta_0 it implies is short (test `the published s_i do not reveal
     * the permutation`). Uniform theta_i make the MSGS - 1 published s_i
     * jointly uniform whatever the permutation. A uniform element is uniform
     * in either domain, so it is taken as the NTT form directly. */
    for (size_t i = 0; i < MSGS - 1; i++) {
        theta[i] = nfl::uniform();
        if (i == 0) {
            t0 = theta[0] * fb[0];
        } else {
            t0 = theta[i - 1] * fa[i] + theta[i] * fb[i];
        }
        t0.invntt_pow_invphi();
        _r[i].resize(NTRU_WIDTH);
        bdlop_sample_rand(_r[i]);
        bdlop_commit(d[i], {t0}, key, _r[i]);
    }
    t0 = theta[MSGS - 2] * fa[MSGS - 1];
    t0.invntt_pow_invphi();
    _r[MSGS - 1].resize(NTRU_WIDTH);
    bdlop_sample_rand(_r[MSGS - 1]);
    bdlop_commit(d[MSGS - 1], {t0}, key, _r[MSGS - 1]);

    return 1;
}

/* The second half, once beta is known. The factors and their inverses follow
 * from the pass's tau and mu, and recomputing them is cheaper than holding a
 * copy per pass. */
static int shuffle_prover_respond(params::poly_q y[MSGS][LIN_REPS][NTRU_WIDTH],
                           params::poly_q w[MSGS][LIN_REPS][NTRU_WIDTH],
                           params::poly_q _y[MSGS][LIN_REPS][NTRU_WIDTH],
                           uint8_t lh[MSGS][BLAKE3_OUT_LEN], commit_t d[MSGS],
                           commit_t p[MSGS],
                           vector<params::poly_q> pr[MSGS],
                           vector<params::poly_q> _r[MSGS],
                           params::poly_q theta[MSGS],
                           params::poly_q s[MSGS], commit_t c[MSGS], params::poly_q ms[MSGS],
                           params::poly_q _ms[MSGS], vector<params::poly_q> r[MSGS],
                           params::poly_q &beta, params::poly_q &tau,
                           params::poly_q &mu, comkey_t &key) {
    params::poly_q coef[3];

    shuffle_factors(ms, _ms, tau, mu);
    if (!simul_inverse(inv, fb)) {
        return 0;
    }

    for (size_t i = 0; i < MSGS - 1; i++) {
        if (i == 0) {
            s[0] = theta[0] * fb[0] - beta * fa[0];
        } else {
            s[i] = theta[i - 1] * fa[i] + theta[i] * fb[i] - s[i - 1] * fa[i];
        }
        s[i] = s[i] * inv[i];
    }

    /* Now run \Prod_LIN instances, one for each commitment. One that gives
     * up makes the whole pass unusable: its responses are not to be sent. */
    for (size_t l = 0; l < MSGS; l++) {
        shuffle_coeffs(coef, l, s, _ms, beta, tau, mu);
        if (!lin_prover(y[l], w[l], _y[l], lh[l], c[l], p[l], d[l], coef, key,
                        r[l], pr[l], _r[l])) {
            return 0;
        }
    }

    return 1;
}

static int shuffle_verifier(params::poly_q y[MSGS][LIN_REPS][NTRU_WIDTH],
                            params::poly_q w[MSGS][LIN_REPS][NTRU_WIDTH],
                            params::poly_q _y[MSGS][LIN_REPS][NTRU_WIDTH],
                            uint8_t lh[MSGS][BLAKE3_OUT_LEN], commit_t d[MSGS],
                            commit_t p[MSGS],
                            params::poly_q s[MSGS], commit_t c[MSGS], params::poly_q _ms[MSGS],
                            params::poly_q &beta, params::poly_q &tau,
                            params::poly_q &mu, comkey_t &key) {
    params::poly_q coef[3];
    int result = 1;

    for (size_t l = 0; l < MSGS; l++) {
        shuffle_coeffs(coef, l, s, _ms, beta, tau, mu);
        result &= lin_verifier(y[l], w[l], _y[l], lh[l], c[l], p[l], d[l],
                               coef, key);
    }

    return result;
}

/**
 * Executes the run function of a cryptographic protocol involving commitments.
 *
 * @param com Array of commitments of size MSGS.
 * @param m Vector of vectors containing polynomial values.
 * @param _m Vector of vectors containing adjusted polynomial values.
 * @param key Commitment key.
 * @param r Array of vectors containing polynomial values of size MSGS.
 *
 * @return Returns the result of the shuffle_verifier function.
 *
 * @note This function extends commitments, adjusts keys, and then invokes
 *       the shuffle_prover and shuffle_verifier functions.
 */
[[maybe_unused]] static int run(commit_t com[MSGS], vector<params::poly_q> m,
               vector<params::poly_q> _m, vector<params::poly_q> sigma,
               comkey_t &key, vector<params::poly_q> r[MSGS]) {
    // Declare local variables for the function
    params::poly_q tau[SHUFFLE_REPS], mu[SHUFFLE_REPS];
    params::poly_q beta[SHUFFLE_REPS], vbeta[SHUFFLE_REPS];
    int result = 1;
    double t0 = shuffle_now(), t1;

    for (size_t i = 0; i < MSGS; i++) {
        ms[i] = m[i];
        ms[i].ntt_pow_phi();
        _ms[i] = _m[i];
        _ms[i].ntt_pow_phi();
    }
    t1 = shuffle_now();
    shuffle_t_shared += t1 - t0;

    /* The first message: the commitments to the sigma_i and the two sub-proofs
     * that place them in D. They are sent once and shared by every pass, so
     * re-rolling them re-rolls every pass at once; a first message per pass
     * would let a prover settle the passes one at a time. Every pass commits
     * its D_i before any of them has a beta, for the same reason: beta is a
     * hash of all of them together. The whole of it is retried while a pass
     * is unusable (SHUFFLE_TRIES). */
    if (!shuffle_first_message(tau, mu, com, sigma, key)) {
        return 0;
    }
    t0 = shuffle_now();
    shuffle_t_prove += t0 - t1;

    /* The sub-proofs about the P_i are checked once, here: they are the first
     * message and do not belong to any one pass. */
    if (!pismall_const_verify(cst, key, pcom, MSGS)) {
        return 0;
    }
    if (!pibnd_short_verify(bnd, key, pcom, MSGS)) {
        return 0;
    }
    t1 = shuffle_now();
    shuffle_t_verify += t1 - t0;

    /* Twice, because the verifier derives its challenges from the transcript
     * rather than taking the prover's word for them; the two must agree. */
    shuffle_beta_hash(beta, com, pcom, d, _ms, tau, mu);
    t0 = shuffle_now();
    shuffle_t_prove += t0 - t1;
    shuffle_beta_hash(vbeta, com, pcom, d, _ms, tau, mu);
    t1 = shuffle_now();
    shuffle_t_verify += t1 - t0;

    for (int rep = 0; rep < SHUFFLE_REPS; rep++) {
        t0 = shuffle_now();
        if (!shuffle_prover_respond(y, w, _y, lh, &d[rep * MSGS],
                                    pcom, pr, &_r[rep * MSGS],
                                    &theta[rep * MSGS], s, com, ms, _ms, r,
                                    beta[rep], tau[rep], mu[rep], key)) {
            return 0;
        }
        t1 = shuffle_now();
        shuffle_t_prove += t1 - t0;
        result &= shuffle_verifier(y, w, _y, lh, &d[rep * MSGS], pcom, s, com,
                                   _ms, vbeta[rep], tau[rep], mu[rep], key);
        shuffle_t_verify += shuffle_now() - t1;
    }

    return result;
}

/*
 * The proof of shuffle as published bytes, which is how the election runs
 * it: shuffle_prove_bytes() writes the transcript and keeps nothing a verifier
 * reads, and shuffle_verify_bytes() checks it from those bytes, the
 * commitments c it is about (which the verifier builds from public data) and
 * the output messages _msv (from the published list, NTT domain). The order is
 * the order the verifier needs:
 *
 *   - the commitments P_i to the sigma_i, the proof that they are ring
 *     constants and the proof that they are short, sent once;
 *   - every pass's D_i, all committed before beta;
 *   - for each pass, s_0 .. s_{MSGS-2} (s_{MSGS-1} is never used), then for
 *     each relation its hash and its responses, coefficients Golomb-Rice coded
 *     about SIGMA_C.
 *
 * The verifier derives tau, mu and beta itself and checks each relation as it
 * reads it, with storage of its own: nothing the prover left behind reaches it.
 */
static int shuffle_prove_bytes(serial::bits &out, commit_t com[MSGS],
                               vector<params::poly_q> m, vector<params::poly_q> _m,
                               vector<params::poly_q> sigma, comkey_t &key,
                               vector<params::poly_q> r[MSGS]) {
    params::poly_q tau[SHUFFLE_REPS], mu[SHUFFLE_REPS], beta[SHUFFLE_REPS];
    double t0 = shuffle_now();
    const size_t start = out.nbits;
    int ok = 1;

    for (size_t i = 0; i < MSGS; i++) {
        ms[i] = m[i];
        ms[i].ntt_pow_phi();
        _ms[i] = _m[i];
        _ms[i].ntt_pow_phi();
    }
    /* The first message is settled, retries included, before any of it is
     * written: what a failed attempt computed never reaches the output. */
    if (!shuffle_first_message(tau, mu, com, sigma, key)) {
        shuffle_t_prove += shuffle_now() - t0;
        return 0;
    }
    for (size_t i = 0; i < MSGS; i++) {
        serial::put_commit(out, pcom[i]);
    }
    ok &= pismall_const_write(cst, out);
    ok &= pibnd_short_write(bnd, out);
    for (size_t i = 0; i < SHUFFLE_REPS * MSGS; i++) {
        serial::put_commit(out, d[i]);
    }
    shuffle_beta_hash(beta, com, pcom, d, _ms, tau, mu);
    for (int rep = 0; rep < SHUFFLE_REPS && ok; rep++) {
        lin_coef_out = 1;
        ok &= shuffle_prover_respond(y, w, _y, lh, &d[rep * MSGS], pcom, pr,
                                     &_r[rep * MSGS], &theta[rep * MSGS], s,
                                     com, ms, _ms, r, beta[rep], tau[rep],
                                     mu[rep], key);
        lin_coef_out = 0;
        if (!ok) {
            break;
        }
        for (size_t i = 0; i < MSGS - 1; i++) {
            serial::put_uniform(out, s[i]);
        }
        for (size_t l = 0; l < MSGS; l++) {
            serial::put_bytes(out, lh[l], BLAKE3_OUT_LEN);
            for (int j = 0; j < LIN_REPS; j++) {
                for (int k = 0; k < NTRU_WIDTH; k++) {
                    serial::put_gauss(out, y[l][j][k], NTRU_SIGMA_C);
                    serial::put_gauss(out, w[l][j][k], NTRU_SIGMA_C);
                    serial::put_gauss(out, _y[l][j][k], NTRU_SIGMA_C);
                }
            }
        }
    }
    /* A proof that failed past the first message is not published in part. */
    if (!ok) {
        out.truncate(start);
    }
    shuffle_t_prove += shuffle_now() - t0;
    return ok;
}

static int shuffle_verify_bytes(serial::bits &in, commit_t c[MSGS],
                                params::poly_q _msv[MSGS], comkey_t &key) {
    params::poly_q tau[SHUFFLE_REPS], mu[SHUFFLE_REPS], beta[SHUFFLE_REPS];
    params::poly_q coef[3];
    commit_t *vp = new commit_t[MSGS];
    commit_t *vd = new commit_t[SHUFFLE_REPS * MSGS];
    params::poly_q *vs = new params::poly_q[MSGS];
    params::poly_q (*z)[NTRU_WIDTH] = new params::poly_q[LIN_REPS][NTRU_WIDTH];
    params::poly_q (*wz)[NTRU_WIDTH] = new params::poly_q[LIN_REPS][NTRU_WIDTH];
    params::poly_q (*_z)[NTRU_WIDTH] = new params::poly_q[LIN_REPS][NTRU_WIDTH];
    uint8_t h[BLAKE3_OUT_LEN];
    double t0 = shuffle_now();
    pismall_const_t *vc;
    pibnd_short_t *vb;
    int ok;

    for (size_t i = 0; i < MSGS; i++) {
        serial::get_commit(in, vp[i], 1);
    }
    vc = pismall_const_read(in);
    ok = !in.bad && pismall_const_verify(vc, key, vp, MSGS);
    pismall_const_free(vc);
    vb = pibnd_short_read(in);
    ok &= !in.bad && pibnd_short_verify(vb, key, vp, MSGS);
    pibnd_short_free(vb);
    for (int rep = 0; rep < SHUFFLE_REPS; rep++) {
        shuffle_chal_hash(tau[rep], mu[rep], c, vp, _msv, rep);
    }
    for (size_t i = 0; i < SHUFFLE_REPS * MSGS; i++) {
        serial::get_commit(in, vd[i], 1);
    }
    shuffle_beta_hash(beta, c, vp, vd, _msv, tau, mu);
    for (int rep = 0; rep < SHUFFLE_REPS && ok && !in.bad; rep++) {
        for (size_t i = 0; i < MSGS - 1; i++) {
            serial::get_uniform(in, vs[i]);
        }
        vs[MSGS - 1] = 0;
        for (size_t l = 0; l < MSGS && ok && !in.bad; l++) {
            serial::get_bytes(in, h, BLAKE3_OUT_LEN);
            for (int j = 0; j < LIN_REPS; j++) {
                for (int k = 0; k < NTRU_WIDTH; k++) {
                    serial::get_gauss(in, z[j][k], NTRU_SIGMA_C);
                    serial::get_gauss(in, wz[j][k], NTRU_SIGMA_C);
                    serial::get_gauss(in, _z[j][k], NTRU_SIGMA_C);
                    /* The norms where the responses were read, so that each
                     * is transformed once, to the NTT domain. */
                    ok &= bdlop_test_norm(z[j][k], NTRU_SIGMA_C * NTRU_SIGMA_C)
                          && bdlop_test_norm(wz[j][k], NTRU_SIGMA_C * NTRU_SIGMA_C)
                          && bdlop_test_norm(_z[j][k], NTRU_SIGMA_C * NTRU_SIGMA_C);
                    z[j][k].ntt_pow_phi();
                    wz[j][k].ntt_pow_phi();
                    _z[j][k].ntt_pow_phi();
                }
            }
            shuffle_coeffs(coef, l, vs, _msv, beta[rep], tau[rep], mu[rep]);
            ok &= !in.bad && lin_verifier(z, wz, _z, h, c[l], vp[l],
                                          vd[rep * MSGS + l], coef, key, 1);
        }
    }
    delete[] vp;
    delete[] vd;
    delete[] vs;
    delete[] z;
    delete[] wz;
    delete[] _z;
    shuffle_t_verify += shuffle_now() - t0;
    return ok && !in.bad;
}

#ifdef MAIN
/* The prover alone, for the benchmarks. */
static void run2(commit_t com[MSGS], vector<params::poly_q> m,
               vector<params::poly_q> _m, vector<params::poly_q> sigma,
               comkey_t &key, vector<params::poly_q> r[MSGS]) {
    // Declare local variables for the function
    params::poly_q tau[SHUFFLE_REPS], mu[SHUFFLE_REPS], beta[SHUFFLE_REPS];

    for (size_t i = 0; i < MSGS; i++) {
        ms[i] = m[i];
        ms[i].ntt_pow_phi();
        _ms[i] = _m[i];
        _ms[i].ntt_pow_phi();
    }

    if (!shuffle_first_message(tau, mu, com, sigma, key)) {
        return;
    }
    shuffle_beta_hash(beta, com, pcom, d, _ms, tau, mu);
    for (int rep = 0; rep < SHUFFLE_REPS; rep++) {
        shuffle_prover_respond(y, w, _y, lh, &d[rep * MSGS], pcom, pr,
                               &_r[rep * MSGS], &theta[rep * MSGS], s, com,
                               ms, _ms, r, beta[rep], tau[rep], mu[rep], key);
    }
}

/**
 * Mix two ring elements by swapping half of their NTT slots. R_q splits into
 * DEGREE linear factors, since q = 1 mod 2d, so the result is a permutation of
 * the inputs inside each factor and not over the ring: the manipulation of
 * Section 4.1 of ePrint 2025/658. Both arguments are in the coefficient domain
 * on entry and on exit.
 *
 * @param[in,out] a			- the first element.
 * @param[in,out] b			- the second element.
 */
static void crt_mix(params::poly_q &a, params::poly_q &b) {
    a.ntt_pow_phi();
    b.ntt_pow_phi();
    for (size_t i = 0; i < params::poly_q::degree / 2; i++) {
        uint64_t t = a(0, i);
        a(0, i) = b(0, i);
        b(0, i) = t;
    }
    a.invntt_pow_invphi();
    b.invntt_pow_invphi();
}

/**
 * Neff's product, prod_i (v_i - chi), the identity the proof of shuffle checks.
 *
 * @param[out] out			- the product, in the NTT domain.
 * @param[in] v				- the list, in the NTT domain.
 * @param[in] chi			- the challenge, in the NTT domain.
 */
static void neff_product(params::poly_q &out, vector<params::poly_q> &v,
                         params::poly_q &chi) {
    params::poly_q acc = 1;

    acc.ntt_pow_phi();
    for (size_t i = 0; i < v.size(); i++) {
        acc = acc * (v[i] - chi);
    }
    out = acc;
}

static void test() {
    comkey_t key;
    vector<params::poly_q> m(MSGS), _m(MSGS), am(MSGS), sigma(MSGS);
    vector<params::poly_q> asigma(MSGS);

    /* Generate commitment key-> */
    bdlop_keygen(key);
    for (int i = 0; i < MSGS; i++) {
        m[i] = nfl::ZO_dist();
        r[i].resize(NTRU_WIDTH);
        bdlop_sample_rand(r[i]);
        bdlop_commit(com[i], {m[i]}, key, r[i]);
    }

    /* Prover shuffles messages (only a circular shift for simplicity), and
     * states the permutation as the elements sigma_i = g(pi(i)) of Lemma 5. */
    for (int i = 0; i < MSGS; i++) {
        _m[i] = m[(i + 1) % MSGS];
        index_scalar(sigma[i], (i + 1) % MSGS);
    }

    TEST_ONCE("polynomial inverse is correct")
    {
        params::poly_q alpha[2] = {nfl::uniform(), nfl::uniform()};

        params::poly_q one = 1, b, c;

        alpha[0].ntt_pow_phi();
        one.ntt_pow_phi();
        TEST_ASSERT(util::invert(alpha[1], alpha[0]) == 1, end);
        b = alpha[0] * alpha[1];
        TEST_ASSERT(util::equal(b, one), end);
        /* In place, as simul_inverse calls it. */
        b = alpha[0];
        TEST_ASSERT(util::invert(b, b) == 1 && util::equal(b, alpha[1]), end);
        /* A zero slot anywhere is a zero divisor, and inv is left alone. */
        b = alpha[0];
        b(0, params::poly_q::degree - 1) = 0;
        c = alpha[1];
        TEST_ASSERT(util::invert(c, b) == 0 && util::equal(c, alpha[1]), end);
    }
    TEST_END;

    TEST_ONCE("serialisation round-trips both encodings")
    {
        serial::bits bu, bg;
        params::poly_q a = nfl::uniform(), a2, g, g2;
        array<mpz_t, params::poly_q::degree> cf;

        for (size_t i = 0; i < params::poly_q::degree; i++) {
            mpz_init2(cf[i], (params::poly_q::bits_in_moduli_product() << 2));
            mpz_set_si(cf[i], sample_z(0.0, NTRU_SIGMA_C));
        }
        g.mpz2poly(cf);
        for (size_t i = 0; i < params::poly_q::degree; i++) {
            mpz_clear(cf[i]);
        }

        serial::put_uniform(bu, a);
        serial::get_uniform(bu, a2);
        TEST_ASSERT(util::equal(a, a2), end);

        serial::put_gauss(bg, g, NTRU_SIGMA_C);
        serial::get_gauss(bg, g2, NTRU_SIGMA_C);
        TEST_ASSERT(util::equal(g, g2), end);

        /* And it is smaller than writing the opening at full width. */
        TEST_ASSERT(bg.bytes() * 2 < bu.bytes(), end);
    }
    TEST_END;

    TEST_ONCE("native centring, norms and coefficients agree with GMP")
    {
        /* util::centred, norm2, dot_norm and set_signed replace poly2mpz,
         * center and mpz arithmetic in the rejection tests and the norm
         * check: compare them on full-range polynomials, on short ones, and
         * at the extremes, with both of dot_norm's arms. */
        params::poly_q a, b, c;
        array<mpz_t, params::poly_q::degree> ca, cb;
        mpz_t q2, d, n, tmp;
        int64_t va[params::poly_q::degree], vb[params::poly_q::degree];
        const int64_t q = (int64_t) params::poly_q::get_modulus(0);
        bool ok = true;

        mpz_inits(q2, d, n, tmp, nullptr);
        for (size_t i = 0; i < params::poly_q::degree; i++) {
            mpz_inits(ca[i], cb[i], nullptr);
        }
        mpz_fdiv_q_2exp(q2, params::poly_q::moduli_product(), 1);
        for (int trial = 0; trial < 4 && ok; trial++) {
            a = nfl::uniform();
            b = nfl::uniform();
            if (trial == 1) { /* short, for dot_norm's exact arm */
                for (size_t k = 0; k < params::poly_q::degree; k++) {
                    va[k] = sample_z(0.0, NTRU_SIGMA_C);
                    vb[k] = (int64_t) (k % 7) - 3;
                }
                util::set_signed(a, va);
                util::set_signed(b, vb);
            }
            if (trial == 2) { /* the extremes */
                for (size_t k = 0; k < params::poly_q::degree; k++) {
                    a(0, k) = (k & 1) ? (uint64_t) q / 2 : (uint64_t) q / 2 + 1;
                    b(0, k) = (k & 2) ? 1 : (uint64_t) q - 1;
                }
            }
            a.poly2mpz(ca);
            b.poly2mpz(cb);
            util::centred(va, a);
            util::centred(vb, b);
            mpz_set_ui(d, 0);
            mpz_set_ui(n, 0);
            for (size_t k = 0; k < params::poly_q::degree; k++) {
                util::center(ca[k], ca[k], params::poly_q::moduli_product(), q2);
                util::center(cb[k], cb[k], params::poly_q::moduli_product(), q2);
                ok &= mpz_cmp_si(ca[k], va[k]) == 0 && mpz_cmp_si(cb[k], vb[k]) == 0;
                mpz_mul(tmp, ca[k], cb[k]);
                mpz_add(d, d, tmp);
                mpz_mul(tmp, cb[k], cb[k]);
                mpz_add(n, n, tmp);
            }
            /* norm2 is exact: compare its two halves with GMP's. */
            unsigned __int128 n2 = util::norm2(b);
            mpz_set_ui(tmp, (uint64_t) (n2 >> 64));
            mpz_mul_2exp(tmp, tmp, 64);
            mpz_add_ui(tmp, tmp, (uint64_t) n2);
            ok &= mpz_cmp(tmp, n) == 0;
            /* dot_norm to a long double's precision. */
            long double ld = 0, ln = 0;
            util::dot_norm(ld, ln, va, vb, params::poly_q::degree);
            ok &= fabsl(ld - (long double) mpz_get_d(d)) <= 1e-15L * fabsl((long double) mpz_get_d(n)) + 1;
            ok &= fabsl(ln - (long double) mpz_get_d(n)) <= 1e-15L * fabsl((long double) mpz_get_d(n)) + 1;
            /* set_signed inverts centred, and reduces any int64. */
            util::set_signed(c, va);
            ok &= util::equal(a, c);
            va[0] = INT64_MIN;
            va[1] = INT64_MAX;
            util::set_signed(c, va);
            mpz_set_si(tmp, INT64_MIN);
            mpz_fdiv_r(tmp, tmp, params::poly_q::moduli_product());
            ok &= mpz_cmp_ui(tmp, c(0, 0)) == 0;
            mpz_set_si(tmp, INT64_MAX);
            mpz_fdiv_r(tmp, tmp, params::poly_q::moduli_product());
            ok &= mpz_cmp_ui(tmp, c(0, 1)) == 0;
        }
        for (size_t i = 0; i < params::poly_q::degree; i++) {
            mpz_clears(ca[i], cb[i], nullptr);
        }
        mpz_clears(q2, d, n, tmp, nullptr);
        TEST_ASSERT(ok, end);
    }
    TEST_END;

    TEST_ONCE("shuffle proof is consistent")
    {
        TEST_ASSERT(run(com, m, _m, sigma, key, r) == 1, end);
    }
    TEST_END;

    /* A singular pass makes the prover start its first message over; the
     * proof it then publishes is an ordinary one, and a prover that runs out
     * of attempts leaves the output as it found it. Both are forced, the event
     * being too rare to wait for. A byte already in the buffer stands for what
     * a mix server wrote before its proof of shuffle. */
    TEST_ONCE("a singular pass restarts the proof and publishes nothing of it")
    {
        static params::poly_q msv[MSGS];
        serial::bits out;
        int ok;

        for (int i = 0; i < MSGS; i++) {
            msv[i] = _m[i];
            msv[i].ntt_pow_phi();
        }
        out.put(0xa5, 8);
        shuffle_force_singular = SHUFFLE_TRIES - 1;
        ok = shuffle_prove_bytes(out, com, m, _m, sigma, key, r);
        TEST_ASSERT(ok == 1 && shuffle_force_singular == 0, end);
        serial::bits in(std::move(out.buf));
        TEST_ASSERT(in.get(8) == 0xa5, end);
        TEST_ASSERT(shuffle_verify_bytes(in, com, msv, key) == 1 && in.finish(),
                    end);

        serial::bits fail;
        fail.put(0xa5, 8);
        shuffle_force_singular = SHUFFLE_TRIES;
        ok = shuffle_prove_bytes(fail, com, m, _m, sigma, key, r);
        TEST_ASSERT(ok == 0 && shuffle_force_singular == 0, end);
        TEST_ASSERT(fail.nbits == 8 && fail.buf.size() == 1
                    && fail.buf[0] == 0xa5, end);
    }
    TEST_END;

    /* The attack a short theta_i allows, from public data only: an honest
     * proof of a random permutation as published bytes, the input
     * commitments and the output list. s_0 = theta_0 - beta a_0 / b_0, so for
     * each guess k = pi^-1(0) (which fixes a_0, the input being output k) and
     * j = pi(0) (which fixes b_0) the attacker rebuilds theta_0 and keeps the
     * guess if it is ternary; then on to theta_1 from s_1 and theta_0, and so
     * on. With ternary theta_i it recovers pi at every size tried; with
     * uniform ones no guess survives. Above 16 messages the search over all
     * MSGS^2 guesses a position is too slow for a test, so each position tries
     * the true pair and at most 15 others: an attacker helped by an oracle,
     * which can only do better than the real one. */
    /* LIN_TRIES attempts of a linear proof whose committed randomness is
     * uniform rather than ternary: rejection sampling cannot hide it, so the
     * prover must give up and say so rather than publish what it has. */
    TEST_ONCE("a linear proof with a long witness gives up")
    {
        vector<params::poly_q> lr(NTRU_WIDTH);
        params::poly_q coef[3] = {nfl::uniform(), nfl::uniform(), nfl::uniform()};

        for (int i = 0; i < NTRU_WIDTH; i++) {
            lr[i] = nfl::uniform();
        }
        TEST_ASSERT(lin_prover(y[0], w[0], _y[0], lh[0], com[0], com[1], com[2],
                               coef, key, lr, r[1], r[2]) == 0, end);
    }
    TEST_END;

    TEST_ONCE("the published s_i do not reveal the permutation")
    {
        static commit_t lcom[MSGS], vp[MSGS], vd[SHUFFLE_REPS * MSGS];
        static vector<params::poly_q> lr[MSGS];
        vector<params::poly_q> mm(MSGS), om(MSGS), sgm(MSGS);
        static params::poly_q vo[MSGS], vs[MSGS];
        params::poly_q tau[SHUFFLE_REPS], mu[SHUFFLE_REPS], beta[SHUFFLE_REPS];
        params::poly_q th, prev, t, a, b, gl;
        int pi[MSGS], pinv[MSGS], rec[MSGS], usedk[MSGS] = {0}, usedj[MSGS] = {0};
        int found_all = 1, match, ok;
        long tries = 0;
        serial::bits out;

        for (int i = 0; i < MSGS; i++) {
            pi[i] = i;
        }
        for (int i = MSGS - 1; i > 0; i--) {
            uint32_t rnd;
            if (getrandom(&rnd, sizeof(rnd), 0) != sizeof(rnd)) {
                abort();
            }
            int j = rnd % (i + 1), x = pi[i];
            pi[i] = pi[j];
            pi[j] = x;
        }
        for (int i = 0; i < MSGS; i++) {
            pinv[pi[i]] = i;
            mm[i] = nfl::uniform();
            lr[i].resize(NTRU_WIDTH);
            bdlop_sample_rand(lr[i]);
            bdlop_commit(lcom[i], {mm[i]}, key, lr[i]);
        }
        for (int i = 0; i < MSGS; i++) {
            om[i] = mm[pi[i]];
            index_scalar(sgm[i], pi[i]);
        }
        ok = shuffle_prove_bytes(out, lcom, mm, om, sgm, key, lr);
        TEST_ASSERT(ok == 1, end);

        /* The attacker: the bytes, lcom and om, nothing else. */
        serial::bits in(std::move(out.buf));
        for (int i = 0; i < MSGS; i++) {
            vo[i] = om[i];
            vo[i].ntt_pow_phi();
            serial::get_commit(in, vp[i], 1);
        }
        pismall_const_free(pismall_const_read(in));
        pibnd_short_free(pibnd_short_read(in));
        for (int rep = 0; rep < SHUFFLE_REPS; rep++) {
            shuffle_chal_hash(tau[rep], mu[rep], lcom, vp, vo, rep);
        }
        for (int i = 0; i < SHUFFLE_REPS * MSGS; i++) {
            serial::get_commit(in, vd[i], 1);
        }
        shuffle_beta_hash(beta, lcom, vp, vd, vo, tau, mu);
        for (int i = 0; i < MSGS - 1; i++) {
            serial::get_uniform(in, vs[i]);
        }
        TEST_ASSERT(!in.bad, end);

        for (int i = 0; i < MSGS - 1 && found_all; i++) {
            int found = 0, nk = 0;

            for (int k = 0; k < MSGS && !found; k++) {
                if (usedk[k] || (MSGS > 16 && k != pinv[i] && ++nk > 15)) {
                    continue;
                }
                index_scalar(gl, i);
                gl.ntt_pow_phi();
                a = vo[k] + gl * tau[0] - mu[0];
                for (int j = 0, nj = 0; j < MSGS && !found; j++) {
                    if (usedj[j] || (MSGS > 16 && j != pi[i] && ++nj > 15)) {
                        continue;
                    }
                    index_scalar(gl, j);
                    gl.ntt_pow_phi();
                    b = vo[i] + gl * tau[0] - mu[0];
                    if (!util::invert(b, b)) {
                        continue;
                    }
                    if (i == 0) {
                        th = vs[0] + beta[0] * a * b;
                    } else {
                        th = vs[i] - (prev - vs[i - 1]) * a * b;
                    }
                    t = th;
                    t.invntt_pow_invphi();
                    tries++;
                    int64_t c[params::poly_q::degree];
                    util::centred(c, t);
                    int tern = 1;
                    for (size_t x = 0; x < params::poly_q::degree && tern; x++) {
                        tern = (c[x] >= -1 && c[x] <= 1);
                    }
                    if (tern) {
                        found = 1;
                        rec[i] = j;
                        usedk[k] = 1;
                        usedj[j] = 1;
                        prev = th;
                    }
                }
            }
            found_all &= found;
        }
        match = found_all;
        for (int i = 0; i < MSGS - 1 && match; i++) {
            match = (rec[i] == pi[i]);
        }
        printf("\n    %ld guesses tried, permutation recovered: %s ", tries,
               match ? "yes" : "no");
        TEST_ASSERT(match == 0 && found_all == 0, end);
    }
    TEST_END;

    /* The attack of Section 4.1 of ePrint 2025/658. The output list is mixed
     * rather than permuted: two of its entries exchange half of their CRT
     * components, so the list is a permutation of the input inside each of the
     * DEGREE fields the ring splits into, and is not a permutation of it over
     * the ring. Neff's product is a product over the same ring, so it cannot
     * tell the two apart. */
    for (int i = 0; i < MSGS; i++) {
        am[i] = _m[i];
    }
    crt_mix(am[0], am[1]);

    TEST_ONCE("CRT-mixed list is not a permutation but passes Neff's product")
    {
        vector<params::poly_q> v(MSGS), av(MSGS);
        params::poly_q chi = nfl::uniform(), p0, p1;

        for (int i = 0; i < MSGS; i++) {
            v[i] = _m[i];
            v[i].ntt_pow_phi();
            av[i] = am[i];
            av[i].ntt_pow_phi();
        }
        TEST_ASSERT(!util::equal(am[0], _m[0]), end);
        TEST_ASSERT(!util::equal(am[0], _m[1]), end);
        neff_product(p0, v, chi);
        neff_product(p1, av, chi);
        TEST_ASSERT(util::equal(p0, p1), end);
    }
    TEST_END;

    TEST_ONCE("shuffle proof rejects the CRT-mixing attack")
    {
        TEST_ASSERT(run(com, m, am, sigma, key, r) == 0, end);
    }
    TEST_END;

    /* Second-order attack, on the membership half: the prover applies to the
     * permutation elements the same mix it applied to the messages, so the
     * pairs balance again in every slot. A mix of two constants across the NTT
     * slots is not a constant -- it is dense in the coefficient domain, with
     * coefficients the size of q -- so the norm bound rejects it. */
    for (int i = 0; i < MSGS; i++) {
        asigma[i] = sigma[i];
    }
    crt_mix(asigma[0], asigma[1]);

    TEST_ONCE("shuffle proof rejects CRT-mixed sigma")
    {
        TEST_ASSERT(run(com, m, am, asigma, key, r) == 0, end);
    }
    TEST_END;

    end:
    return;
}

/* The size of the transcript the last run() produced. The pass-local buffers
 * are reused across passes, so one pass is measured and multiplied; everything
 * else is measured as it stands. */
static void proof_size(void) {
    serial::bits pass, once;
    params::poly_q t0;

    for (size_t i = 0; i < MSGS; i++) {
        serial::put_uniform(pass, d[i].c1);
        serial::put_uniform(pass, d[i].c2[0]);
        serial::put_uniform(pass, s[i]);
        for (int j = 0; j < LIN_REPS; j++) {
            for (int k = 0; k < NTRU_WIDTH; k++) {
                t0 = y[i][j][k];
                t0.invntt_pow_invphi();
                serial::put_gauss(pass, t0, NTRU_SIGMA_C);
                t0 = w[i][j][k];
                t0.invntt_pow_invphi();
                serial::put_gauss(pass, t0, NTRU_SIGMA_C);
                t0 = _y[i][j][k];
                t0.invntt_pow_invphi();
                serial::put_gauss(pass, t0, NTRU_SIGMA_C);
            }
        }
        pass.put(0, 8 * BLAKE3_OUT_LEN);        /* the linear proof's hash */
        serial::put_uniform(once, pcom[i].c1);
        serial::put_uniform(once, pcom[i].c2[0]);
    }

    size_t per_pass = pass.bytes();
    size_t first = once.bytes() + pismall_const_bytes(cst)
            + pibnd_short_bytes(bnd);
    size_t total = SHUFFLE_REPS * per_pass + first;

    printf("\n** Proof size, measured, at MSGS = %d:\n\n", (int) MSGS);
    printf("  a pass                                = %8.1f KB/vote\n",
           per_pass / 1024.0 / MSGS);
    printf("  three passes                          = %8.1f KB/vote\n",
           SHUFFLE_REPS * per_pass / 1024.0 / MSGS);
    printf("  P_i, Pi_SMALL and Pi_BND, sent once   = %8.1f KB/vote\n",
           first / 1024.0 / MSGS);
    printf("    of which Pi_SMALL                   = %8.1f KB/vote\n",
           pismall_const_bytes(cst) / 1024.0 / MSGS);
    printf("    of which Pi_BND                     = %8.1f KB/vote\n",
           pibnd_short_bytes(bnd) / 1024.0 / MSGS);
    printf("  TOTAL                                 = %8.1f KB/vote\n",
           total / 1024.0 / MSGS);
}

static void microbench() {
    params::poly_q alpha[2] = {nfl::uniform(), nfl::uniform()};

    alpha[0].ntt_pow_phi();
    alpha[1].ntt_pow_phi();

    BENCH_BEGIN("Polynomial addition")
        {
            BENCH_ADD(alpha[0] = alpha[0] + alpha[1]);
        }
    BENCH_END;

    BENCH_BEGIN("Polynomial multiplication")
        {
            BENCH_ADD(alpha[0] = alpha[0] * alpha[1]);
        }
    BENCH_END;

    BENCH_BEGIN("Polynomial inverse")
        {
            BENCH_ADD(util::invert(alpha[1], alpha[0]));
        }
    BENCH_END;
}

static void bench() {
    comkey_t key;
    vector<params::poly_q> m(MSGS), _m(MSGS), sigma(MSGS);
    params::poly_q y[LIN_REPS][NTRU_WIDTH], w[LIN_REPS][NTRU_WIDTH];
    params::poly_q _y[LIN_REPS][NTRU_WIDTH];
    params::poly_q coef[3];
    uint8_t h[BLAKE3_OUT_LEN];

    /* Generate commitment key-> */
    bdlop_keygen(key);
    for (int i = 0; i < MSGS; i++) {
        m[i] = nfl::ZO_dist();
        r[i].resize(NTRU_WIDTH);
        bdlop_sample_rand(r[i]);
        bdlop_commit(com[i], {m[i]}, key, r[i]);
    }

    /* Prover shuffles messages (only a circular shift for simplicity). */
    for (int i = 0; i < MSGS; i++) {
        _m[i] = m[(i + 1) % MSGS];
        index_scalar(sigma[i], (i + 1) % MSGS);
    }

    for (int i = 0; i < 3; i++) {
        coef[i] = nfl::ZO_dist();
        coef[i].ntt_pow_phi();
    }
    params::poly_q beta[LIN_REPS];
    BENCH_BEGIN("linear challenges")
        {
            BENCH_ADD(lin_chal(beta, h));
        }
    BENCH_END;

    BENCH_BEGIN("linear proof")
        {
            BENCH_ADD(lin_prover(y, w, _y, h, com[0], com[1], com[2], coef,
                                 key, r[0], r[1], r[2]));
        }
    BENCH_END;

    BENCH_BEGIN("linear verifier")
        {
            BENCH_ADD(lin_verifier(y, w, _y, h, com[0], com[1], com[2], coef,
                                   key));
        }
    BENCH_END;

    BENCH_SMALL("shuffle-proof (N messages)", run(com, m, _m, sigma, key, r));
    BENCH_SMALL("shuffle proof (only proof)", run2(com, m, _m, sigma, key, r));
}

int main(int argc, char *argv[]) {
    shuffle_alloc();

    printf("\n** Tests for lattice-based shuffle proof:\n\n");
    test();

    proof_size();

    printf("\n** Microbenchmarks for polynomial arithmetic:\n\n");
    microbench();

    printf("\n** Benchmarks for lattice-based shuffle proof:\n\n");
    bench();

    shuffle_free();
}

#endif