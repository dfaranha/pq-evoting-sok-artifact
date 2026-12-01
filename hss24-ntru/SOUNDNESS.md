# Soundness of the repaired proof of shuffle (NTRU mix-net)

This codebase repairs the proof of shuffle with the same construction as the
CCS 2023 mix-net: Lemma 5 of ePrint 2025/658 with `g(i) = i`. The shared
soundness argument is in
[`../abgs23-complete/SOUNDNESS.md`](../abgs23-complete/SOUNDNESS.md): the attack
(Section 1), why a fully split ring defeats short-element arguments (Section 2),
the fix and the extraction argument (Sections 3 and 3.1), the binding of the
repetitions under Fiat-Shamir (Section 6.1) and the challenge set of the linear
proof (Section 7). That argument is for a prime modulus, which is the case here.
This document records only what differs: the ring, the parameters, the
membership sub-proofs, the repetition counts, the proofs of re-encryption
and decryption, and zero knowledge (Section 8), which follows Sections 4 and
8.1 of the shared document for the proof of shuffle and departs from it for
the proof of decryption. It is a draft argument, not a reviewed result.

Code: `src/ntru_shuffle.cpp`, `src/ntru_pismall.cpp` (`Pi_SMALL`),
`src/pibnd.cpp` (`Pi_BND`), `src/ntru_voting.cpp` (election).

## 1. The ring

`q = 576460752303439873 = 2^59 + 16385` is prime (`NTRU_PRIMEQ`), `d = 2048`
(`DEGREE`), and `q = 1 mod 2d` (`q - 1` is divisible by `2^14`), as the NTT
requires. So `R_q = Z_q[x]/(x^2048 + 1) ~= (Z_q)^2048`, and the attack of the
shared Section 1 applies unchanged. Tests: `CRT-mixed list is not a permutation
but passes Neff's product`, `shuffle proof rejects the CRT-mixing attack`.

## 2. The fix

As in the shared Section 3: `g(i) = i`, the ring constant (`index_scalar`);
`shuffle_commit_sigma` commits to the `sigma_i` and produces both sub-proofs as
the prover's first message, sent once for every pass; `tau` and `mu` are hashed
from it; the factors are `a_i = m_i + g(i) tau - mu`, `b_i = m'_i + sigma_i tau -
mu`; and each linear proof relates three commitments,
`coef[0] <msg of c_l> + coef[1] <msg of P_l> + coef[2] = <msg of D_l>` with
`coef[1] = raw * tau`.

A ciphertext is one ring element, so nothing is compressed and there is no
`rho` (shared Section 9). The original code's `rho`, a uniform shift subtracted
from every message and commitment, entered `a_i` and `b_i` only beside the
uniform `mu` and added nothing; it was removed.

## 3. Membership

### 3.1 Pi_SMALL: each sigma_i is a ring constant

`src/ntru_pismall.cpp` is the exact proof of Lemma 2 of the AEx paper on the
commitment equation (`R = HEIGHT + 1` rows, `V = WIDTH + 1` components),
amortized over the `MSGS` commitments padded to a power of two. The randomness
is `AEX_TER`, the message `AEX_SCALAR` (free at coefficient 0, zero elsewhere).

* **Challenge extension.** The algebraic term is `18 TAU / q^AEX_DEG`, with
  challenges in `GR(q, 4)` (`AEX_DEG = 4`): `2^-222` at `TAU = 1024`. The
  extension is `Y^4 - AEX_NR` with `AEX_NR = 5`. `3` does not work, being a
  square modulo this `q`; `5` is a non-residue and `-20` is not a fourth power,
  so `Y^4 - 5` is irreducible (checked by a test).
* **Opened columns.** The code length is `l = AEX_COLS = 4d = 8192`
  (`params::poly_big::degree`, with a `static_assert` that the message
  `g' = 2d + ETA` fits), half that of the CCS 2023 mix-net. Lemma 2's proximity
  term `2 max((g / (l - ETA))^ETA, (1 - 2 (g - g') / 3l)^ETA)`, minimized over
  `g' <= g <= l`, balances near `g = 6500` and crosses `2^-LEVEL` at
  `ETA = 549`; the code uses 550, for `2^-128.2` (the mix-net's `ETA = 452`
  would give only `2^-112` here).
* **One pass** (`AEX_REPS = 1`): no repetitions to bind.

Over the prime `q` the coefficient sets are exact: `f^3 - f` has exactly the
roots `-1, 0, 1`, `f (f - 1)` exactly two (test `the coefficient sets are exact
over Z_q`: a coefficient of 2 is rejected). `pismall_hash` absorbs the
statement, `A` and every `t_i`, after the Merkle root and the prover's
commitment.

### 3.2 Pi_BND: the openings are short

Unlike the CCS 2023 code, this shuffle also runs `Pi_BND` (`src/pibnd.cpp`,
`-DPIBND_SHORT`) on the same commitments, amortized over exactly `MSGS`, with
`NTI = 130 >= LEVEL + 2` columns. Its last witness row holds the `sigma_i`, up to
`MSGS`, so the instance sets `ANEX_E_INF = TAU`; sized for a ternary row,
`sigma-hat` would leave that row's rejection sampling accepting about once in
ninety attempts at `MSGS = 256`, and the honest prover would give up.

### 3.3 What each sub-proof catches

`shuffle proof rejects CRT-mixed sigma` swaps the `sigma_i`'s slots too. With
either verifier disabled, **the other rejects it alone**: a slot-mix of two constants is not a constant (`Pi_SMALL`), and it
is dense with coefficients the size of `q`, so its opening cannot pass
rejection sampling (`Pi_BND`). The test does not separate them.

`Pi_BND` is not load-bearing for the permutation argument (Section 5): the
norm of the linear proof's opening comes from that proof's own check, and
exactness from `Pi_SMALL` over a prime modulus. It still bounds what a committed
constant can be: a `v_i` outside `D` is ruled out by Section 5 only *given*
that every pass accepts, whereas the norm bound rules it out unconditionally.

## 4. Repetitions

Both counts are derived in `src/ntru_shuffle.cpp` from the modulus.

* **Product argument.** One pass has error at most `MSGS / q`: `2^-57` at
  `MSGS = 4`, `2^-51` at 256, `2^-49` at 1000, so `SHUFFLE_REPS = 3` at every
  supported size.
* **Linear proof.** A false relation passes when `beta` vanishes in a slot where
  the residual does not: about `1 / q = 2^-59`, heuristically, and no better,
  the challenge set being sparse. Hence `LIN_REPS = 3`.

They are bound as in the shared Section 6.1: the `P_i` and both sub-proofs are
sent once; each pass hashes its `tau, mu` from them and the pass index
(`shuffle_chal_hash`) and commits its `D_i` before `shuffle_beta_hash` draws all
three `beta` from one hash; `lin_hash` and `lin_chal` draw a linear proof's three
challenges from one hash of its three first messages, which are not sent (the
verifier rebuilds them). One rejection test covers a proof's nine openings.

## 5. The extraction argument

The Theorem of the shared Section 3.1 applies with these constants. In Lemma A
a challenge is a difference of two ternary polynomials of weight
`NTRU_NONZERO = 14`, so `||c||_1 <= 4 NTRU_NONZERO = 56` and `||c r||_inf <= 56`
for ternary `r`; the lemma assumes MSIS over `R_q` at norm `||c r|| + ||r'||`.
Because `Pi_SMALL` is exact over a single prime, `r` is ternary as an integer
polynomial and this step is the ordinary one. With `LIN_REPS` repetitions the
extractor gets one factor `c_j` per repetition, and the relations hold on the
union of the slots where some `c_j` is non-zero.

The one undischarged hypothesis is the same: that the extracted challenge
differences do not all vanish in some slot. In a ring splitting into `d` linear
factors a sparse ternary difference can be a zero divisor, and Corollary 1.2 of
the usual reference is vacuous at this splitting. A slot where every `c_j`
vanishes is one where the argument says nothing about the list, so this is a
hole of unknown size, not a loss of a few bits.

## 6. Parameters

| | | |
| --- | --- | --- |
| `q` | ciphertext and commitment modulus | `2^59 + 16385`, prime, `= 1 mod 2d` |
| `d` | ring dimension | 2048 slots |
| `WIDTH, HEIGHT, SIZE` | commitment shape | 4, 1, 2; hiding needs `WIDTH > HEIGHT + SIZE` |
| `NTRU_NONZERO`, `NTRU_SIGMA_C` | challenge weight, mask width | 14 (`binom(d, 14) 2^14 = 2^131.6`), `2^10` |
| `NTRU_SIGMA_D` | mask width of the proof of decryption | 74493 `~ 2^16.18` (Section 7.1) |
| `SHUFFLE_REPS`, `LIN_REPS` | passes, repetitions per linear proof | 3, 3 |
| `AEX_DEG`, `AEX_NR` | `Pi_SMALL` challenge extension | 4, over `Y^4 - 5` |
| `ETA`, `AEX_COLS` | opened columns, code length | 550 (`2^-128.2`), `4d = 8192` |
| `NTI`, `ANEX_E_INF` | `Pi_BND` columns, last-row bound | 130, `TAU` |

## 7. Proofs of re-encryption and decryption

Both `Pi_SMALL` instances are builds of `src/ntru_pismall.cpp` at
`ETA = 550` (`2^-128.2`), every coefficient set `{-1, 0, 1}`, exact over the
prime `q`.

**Re-encryption.** Each mix server publishes `P_i = [[c'_i]]` for the encryption
of zero `c'_i = p (h s'_i + e'_i)` it adds to input `i`, and one `Pi_SMALL`
(`pismall_mix_prove`, `-DPISMALL_MIX`) for the relation of Figure 5:

```
row 0    P_i.c1    = r_0 + sum_j A1[0][j] r_{j+1}
row 1    P_i.c2[0] = sum_j A2[0][j] r_j + p h s'_i + p e'_i
```

with `r, s'_i, e'_i` ternary (`V = WIDTH + 2`). The verifier forms the
shuffle's commitments `P_i + (0, c_i)` itself (`verifier_commitments`), so a
server cannot commit to `own - c_i` and open to a ciphertext of its choice (test
`a mix server that commits to other than a zero is rejected`).

**Decryption.** Trustee `j` publishes `[[dk_j]]` and, for ciphertext `c_i`,
`ds_ij = dk_j c_i + p E_ij` with `||E_ij||_inf <= B = B_Drown = 2^55`,
`Y_ij = [[E_ij]]`, and, as in Figure 6:

* a linear proof per ciphertext (`dlin_prove`) showing `c_i s + p E = ds_ij` for the openings
  of `[[dk_j]]` and `Y_ij`, the paper's `[[E_ij - p^-1 ds_ij]] = -p^-1 c_i
  [[dk_j]]` without the inverse: two openings, `LIN_REPS` challenges from one
  hash, so the hypothesis of Section 5, and its own mask width and rejection
  sampling (Section 7.1). Its hash binds the key, both commitments, `c_i`,
  `ds_ij`, `i` and `j`.
* one `Pi_Bnd` over its `Y_ij`, **exact, departing from the paper's
  decomposition.** The paper
  writes each coefficient in `zeta + 1 = 35` digits in `{0, 1, 2}`; their sums
  reach `3^35 - 1 ~ 2^55.5`, short of the `2^56 + 1` values of `[-B, B]`. One
  more plain digit proves only `(3^36 - 1) / 2 ~ 2^56.1`, twice `B`, and
  `B_Dec + p xi_2 B_Drown <= q/2` has no room for that (`include/common.h`). So
  each coefficient of `E_ij + B`, in `[0, 2B]`, is written against
  `w_k = 3^k` for `k < 35` and `w_35 = (2B - 3^35 + 1) / 2`, whose digit sums
  are exactly `[0, 2B]`. With `d'_k = d_k - 1` ternary and
  `C = sum_k w_k - B`:

```
row 0    Y_i.c1        = r_0 + sum_j A1[0][j] r_{j+1}
row 1    Y_i.c2[0] - C = sum_j A2[0][j] r_j + sum_k w_k D'_{i,k}
```

  (`pismall_dec_prove`, `-DPISMALL_DEC`, `V = WIDTH + 36`, all ternary). The
  extractor gets `||E_ij||_inf <= B` exactly, and the commitment randomness is
  bounded too. Test `a trustee whose noise is out of bounds is rejected` sets
  one coefficient to `B + 1` with a consistent share; the prover has no digits
  for it and the verifier rejects.

### 7.1 Rejection sampling of the proof of decryption

The witness of `dlin_prove` includes the randomness `r` of `[[dk_j]]`, which is
masked again in every one of the trustee's `MSGS` proofs. The halfspace test of
the proof of shuffle's linear proof leaks the sign of `<z, v>` per proof, and here
those would be `MSGS` signs of inner products with `beta r` for the same `r`:
they add up. `dlin_prove` therefore runs the two-sided rejection sampling of
Lyubashevsky (EUROCRYPT 2012, Figure 2 and Lemma 4.5) with a fixed `M`:
accept with probability `min(1, D_sigma(z) / (M D_{sigma,v}(z))) =
min(1, exp((-2 <z, v> + ||v||^2) / 2 sigma^2) / M)` (`dlin_rej_decide`), over
the concatenation `v` of its `2 LIN_REPS` openings.

* **Bound on `||v||`, worst case.** `v` concatenates `beta_j r` for the three
  challenges and the two openings, `WIDTH = 4` ternary polynomials each. A
  challenge is `c0 - c1` with `c0, c1` ternary of weight `NTRU_NONZERO = 14`,
  so `||beta_j||_1 <= 28` and `||beta_j r||_2 <= 28 ||r||_2 <= 28 sqrt(d)`
  per polynomial, and

  `T = 2 NTRU_NONZERO sqrt(2 LIN_REPS WIDTH d) = 28 sqrt(49152) = 6207.7`.

  An honest `||v||` is about 830; the worst case holds for every witness and
  challenge, so no tail bound on `||v||` is needed.
* **`sigma` and `M`.** For `z ~ D_sigma`, `|<z, v>| <= t sigma ||v||` except
  with probability `2 exp(-t^2 / 2)`, which is `2^-128` at
  `t = sqrt(2 ln 2^129) = 13.37`; there the ratio is at most
  `exp(t / alpha + 1 / 2 alpha^2)` for `sigma = alpha T`. `alpha = 12` gives
  `M = 3.06` and `sigma = NTRU_SIGMA_D = ceil(12 T) = 74493 ~ 2^16.18`
  (`include/common.h`; `static_assert` in `src/ntru_voting.cpp`). Each accepted
  response is within `2^-128` of `D_sigma` independently of the witness, so a
  trustee's `MSGS = 1000` proofs are within `2^-118` of simulated ones, and the
  election's `4000` within `2^-116`. With `12` in place of `t` this is CT-RSA
  2021's sizing (`lattice-voting-ctrsa21`, `param.h`: `2^-100` a proof).
  Acceptance is about `1 / M`; `DLIN_TRIES = 256` attempts fail with
  probability `(1 - 1/M)^256 = 2^-146`.
* **Verifier.** `bdlop_test_norm` at `NTRU_SIGMA_D`: each response polynomial
  has `||z||_2 < 4 sigma sqrt(d) = 2^23.7`, which an honest one exceeds with
  probability below `(4 e^-7.5)^d`.
* **Binding.** Two accepting transcripts on one first message give a relaxed
  opening `(z - z', beta - beta')` of `[[dk_j]]` and of `Y_ij` with
  `||z - z'||_2 <= 8 sigma sqrt(WIDTH d) = 2^25.7` and
  `||beta - beta'||_1 <= 56`. Two such openings to different messages give a
  non-zero `x` with `A1 x = 0` and `||x||_2 <= 2 * 56 * 2^25.7 = 2^32.5`: MSIS
  over `R_q` of rank `HEIGHT = 1`, `WIDTH = 4` columns, `q = 2^59`, i.e. SIS
  with `n = d = 2048`, `m = 8192`. The root Hermite factor that reaches
  `2^32.5` is `delta = 1.0016` (optimal sublattice dimension about 7250), BKZ
  block size about 1476, core-SVP `2^431` (at the proof of shuffle's
  `NTRU_SIGMA_C`, `2^26.3`, block size about 2568). Binding against the exact
  opening that `Pi_Bnd` uses for `Y_ij` is MSIS at the smaller
  `56 sqrt(WIDTH d) + 2^25.7`. Decryption correctness does not involve
  `sigma`: it bounds `E_ij` (exactly, through `Pi_Bnd`) and the masks are not
  part of a share.
* **Soundness.** Unchanged: the challenge set, `LIN_REPS = 3` and the `1/q`
  heuristic of Section 5 do not depend on `sigma`.
* **Size.** The responses are Golomb-Rice coded about `sigma`, at about
  `log2(sigma sqrt(2 pi e)) = 18.2` bits a coefficient against `12.0` at
  `NTRU_SIGMA_C`: `6.2` more bits on each of the `2 LIN_REPS WIDTH d = 49152`
  coefficients, about `37 KB` more a ballot and trustee.

A check of the rejection sampling, not in the suite: 3000 proofs of one
statement, so one witness, accumulating `sum_j beta_j^T z_j` coefficient-wise
and correlating it with the randomness `r` of `[[dk_j]]` over its `8192`
coefficients (null standard deviation `0.011`):

| rejection sampling | correlation with `r` | acceptance |
| --- | --- | --- |
| fixed `M = 1.75` at `NTRU_SIGMA_C` (before) | `0.109` | 0.49 |
| halfspace test at `NTRU_SIGMA_C` (the proof of shuffle's) | `0.322` | 0.36 |
| two-sided, fixed `M = 3.06`, at `NTRU_SIGMA_D` | `-0.007` | 0.33 |

Both earlier variants leak `r` at this many proofs, a trustee's count at
`MSGS = 1000`; the two-sided test is at the null level (the randomness of
`Y_ij`, reused in the same experiment, gives `0.012`).

## 8. Zero knowledge

No simulator is written; this is a review of what the prover publishes, as in
Section 4.2 of the shared document. The commitments `P_i`, `D_i`, `Y_ij` and
`[[dk_j]]` are BDLOP commitments, hiding under MLWE of rank
`WIDTH - HEIGHT - SIZE = 1`; challenges are hashes. What remains is each
masked value.

* **The `s_i`.** The prover publishes `s_0 = theta_0 - beta a_0 / b_0` and
  `s_i = theta_i + (theta_{i-1} - s_{i-1}) a_i / b_i`, and `b_i` contains
  `sigma_i = g(pi(i))`. The `theta_i` were ternary, which let anyone guess
  `pi^-1(0)` and `pi(0)`, rebuild `a_0` and `b_0` from public data, and keep
  the guess whose implied `theta_0` is ternary, then go on to `theta_1`: at
  `MSGS = 8` that recovered the whole permutation from about a hundred guesses.
  They are uniform now, as in the shared Section 4 and CT-RSA 2021, so the
  `MSGS - 1` published `s_i` are jointly uniform whatever the permutation,
  perfectly. Test `the published s_i do not reveal the permutation` runs the
  attack on an honest proof as published bytes and requires it to fail
  (above 16 messages it tries the true guess and 15 others a position).
* **Restarts of the first message.** `simul_inverse` needs the product of a
  pass's `b_i` invertible, which fails with probability about
  `d MSGS / q = 2^-38` a pass at `MSGS = 1000` and depends on the `sigma_i`.
  The prover used to give up, after writing the `P_i` and the sub-proofs.
  `shuffle_first_message` now rebuilds the whole first message (fresh `P_i`,
  so fresh `tau, mu` in every pass; fresh sub-proofs, `theta_i` and `D_i`) up
  to `SHUFFLE_TRIES = 8` times, as the shared Section 4.2, item 2, leaving
  `2^-290`; and `shuffle_prove_bytes` writes nothing before the first message
  is settled and truncates its output if anything later fails. Test `a
  singular pass restarts the proof and publishes nothing of it`.
* **The linear proofs of the shuffle.** `rej_decide` runs the halfspace
  rejection sampling of the shared Section 8.1 on the concatenation of a
  proof's `3 LIN_REPS = 9` openings: reject when `<z, v> < 0`, else accept with
  probability `exp((-2 <z, v> + ||v||^2) / 2 sigma^2) / M` for
  `M = exp(||v||^2 / 2 sigma^2)`. The responses are `D_sigma` restricted to the
  halfspace, independent of the witness but for one bit a proof. The code it
  replaces took a fixed `M = 1.75` without the halfspace test, which does not
  dominate the two-sided ratio at `NTRU_SIGMA_C = 2^10` and `||v|| ~ 1000`.
  Acceptance went from 0.45 to 0.31 of attempts (2000 proofs at `MSGS = 8`)
  and `lin_prover` gives up after `LIN_TRIES = 256` (`2^-137` for an honest
  prover), and its caller then publishes nothing (test `a linear proof with a
  long witness gives up`).

  The bits that leak are the shared Section 4.2's, item 1: each linear proof
  leaks the sign of `<z, v>`. The randomness of the commitment `c_i` to a
  re-encryption, and of `P_i`, is masked in the `l = i` relation of every
  pass, so `SHUFFLE_REPS = 3` such bits each; that of `D_i` in one. In this
  mix-net `c_i`'s randomness is the mix server's, fresh for each list, and
  also the witness of the proof of re-encryption. The bits are real: the
  experiment of Section 7.1 run on `lin_prover`, 3000 proofs of one witness,
  correlates with the randomness at `0.26` with the halfspace test (and
  `0.12` with the fixed `M` it replaces), against a null standard deviation of
  `0.011`. Three proofs a witness is what keeps it to three bits; a witness
  reused across many proofs needs the two-sided test, as below.
* **The linear proofs of decryption.** Here the halfspace test does not
  suffice: the randomness of `[[dk_j]]` is masked again in each of the
  trustee's `MSGS` proofs, so the bits would accumulate, and measurably do
  (Section 7.1). `dlin_prove` uses two-sided rejection sampling with a fixed
  `M = 3.06` at `NTRU_SIGMA_D = 74493`, sized from the worst case of `||v||`:
  each accepted response is within `2^-128` of `D_sigma` whatever the witness,
  `2^-116` over the election's `4 MSGS` proofs at `MSGS = 1000`, and nothing
  leaks bit by bit. Section 7.1 has the derivation and what it costs.
* **Sub-proofs.** `Pi_SMALL` (`src/ntru_pismall.cpp`) and `Pi_BND`
  (`src/pibnd.cpp`) are as in the shared Section 4.1: `aex_rand_init` seeds
  `Pi_SMALL`'s mask from the operating system, and `Pi_BND`'s two-sided
  rejection sampling, which leaks no halfspace bit, stops after
  `PIBND_TRIES = 64` with its proof marked incomplete and refused.
* **Aborts and timing.** What is not in the transcript: the number of
  attempts of each rejection sampling (it depends on `||v||`, hence on the
  witness, through the halfspace `M` and `Pi_BND`'s), and the restarts above.
  A side channel, not a transcript leak.

## 9. What is not established

* The zero-divisor hypothesis of Section 5.
* Zero knowledge has no simulator (Section 8); the halfspace bits of the
  shuffle's linear proofs are leaked by design, three a commitment.
* Key generation is a dealer (Section 3.1 of the paper assumes as much):
  nothing proves the `dk_j` sum to the key behind `h`.
* No hash takes an election identifier, and the proofs of re-encryption are not
  bound to the mix server's index beyond the statement they prove.
