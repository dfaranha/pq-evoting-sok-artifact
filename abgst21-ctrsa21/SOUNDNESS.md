# Soundness of the relaxed proof of `sigma_i in D`

This is a **draft argument, not a reviewed result**, for the implementation in
`shuffle.c`. It restates and modifies Lemma 5 of Bootle, Lyubashevsky and
Merino-Gallardo, *Efficient Verifiable Mixnets from Lattices, Revisited*
(ePrint 2025/658). Sections 9 and 10 list what is asserted without proof and
what a full write-up would still have to establish.

## 1. The gap this closes

Lemma 5 of that paper proves that

```
prod_{i=1..N} (a_i + g(i) * X1 - X2) = prod_{i=1..N} (b_i + sigma_i * X1 - X2)     (*)
```

over `R[X1, X2]` implies `(a_1, ..., a_N) ~P (b_1, ..., b_N)`, **provided** each
`sigma_i` lies in a set `D` whose pairwise differences are invertible. Protocol 1
of that paper enforces `sigma_i in D` with a sub-proof of `is_bin(sigma_i)`
delegated to a general-purpose proof system.

Without it the proof is broken: a prover that swaps the first CRT component of
two messages and applies the *same* swap to their index encodings obtains
`sigma_i` satisfying (\*) in each component, and the proof goes through (test
`shuffle proof rejects the CRT-mixing attack on sigma`, which succeeds without
the countermeasure below).

`is_bin` is stronger than Lemma 5 needs: it only needs `sigma_i - g(j)` never to
be a nonzero zero-divisor, which Lemma 1 supplies for any element of small norm.
So it is enough to prove `sigma_i` **short**, which Fiat-Shamir with aborts
proves natively; the guarantee is then *relaxed*, which Section 7 accommodates.

## 2. Notation and parameters

| symbol | meaning | value |
| --- | --- | --- |
| `q` | modulus (`MODP`) | 549755813869, `= 5 mod 8` |
| `n` | degree of `R = Z_q[x]/(x^n + 1)` (`DEGREE`) | 1024 |
| `k`; `p_1, p_2` | number of CRT factors; the irreducible factors of `x^n + 1` | 2; degree `n/2 = 512` |
| `sigma_C` | Gaussian width for commitment randomness (`SIGMA_C`) | 27501 |
| `sigma_S` | Gaussian width for the committed `sigma_i` (`SIGMA_S`) | 97 |
| `C_lin` | challenge set of the linear proof | `NONZERO = 20` coefficients of `+-1`, so `|C_lin| = 2^20 * C(n, 20) = 2^158.7` |
| `C` | challenge set for `alpha, beta, gamma, lambda, tau, rho` | `{p in R : deg p < n/2}` |

By Lemma 1 with `k = 2`, `R = R_1 x R_2` with `R_l = Z_q[x]/(p_l)` a field, and

> **(Inv)** any `y` with `0 < ||y||_2 < q^(1/2) ~ 741455.2` is invertible in `R`.

Two norm facts:

* For `d in C_lin`: coefficients in `{-1,0,1}`, exactly 20 nonzero, so
  `||d||_2 = sqrt(20) ~ 4.47` and `||d||_1 = 20`.
* For a difference `delta = d - d'` of two challenges: coefficients in
  `{-2,...,2}` and `||delta||_1 <= 40`, so `||delta||_2 <=
  sqrt(||delta||_oo ||delta||_1) <= sqrt(80) ~ 8.94`. By (Inv), **every nonzero
  challenge difference is invertible**, since `8.94 << 741455`.

For distinct `c, c'` in `C`, `c - c'` is nonzero of degree `< n/2 = deg p_l`,
hence nonzero modulo each `p_l` and invertible; hence the narrowed `C`.

## 3. Commitments and relaxed openings

The commitment is BDLOP-style: `Com(m; r) = (B1 r, <b2, r> + m)` with `r` short.

**Definition (relaxed opening).** A *relaxed opening* of `c = (c1, c2)` is a
triple `(mbar, zbar, delta)` where `delta` is a nonzero difference of two
challenges in `C_lin`, `||zbar||` is bounded as in Section 4, and
`delta * c1 = B1 zbar`, `delta * c2 = <b2, zbar> + mbar`. Since `delta` is
invertible, the **effective message** of the opening is `m* := delta^(-1) mbar`.

## 4. What two accepting transcripts yield

The linear proof of `shuffle.c` has first message `(t, t_p, t', v_sigma, u)`,
challenge `d`, and response `(z, z_p, z', z_sigma)`. The verifier checks

```
(1)  B1 z    = t     + d * x.c1
(2)  B1 z_p  = t_p   + d * p.c1
(3)  B1 z'   = t'    + d * _x.c1
(4)  <b2, z_p> + z_sigma = v_sigma + d * p.c2
(5)  alpha <b2,z> + gamma <b2,z_p> - <b2,z'>
         = u + d * (alpha * x.c2 + gamma * p.c2 - _x.c2 + beta)
```

and `||z||, ||z_p||, ||z'|| <= 2 sqrt(n) sigma_C`, `||z_sigma|| <= 2 sqrt(n)
sigma_S = 6208`.

Two accepting transcripts sharing the first message with challenges `d != d'`
give, writing `delta = d - d'` and `zbar = z - z'` etc., equations (1')-(5'):
(1)-(5) with the first-message terms gone, `d` replaced by `delta` and every
response by its difference, e.g.
`(4')  <b2, zbar_p> + zbar_sigma = delta * p.c2`. Each of the `WIDTH` elements
of `zbar` has norm at most `4 sqrt(n) sigma_C`, so
`||zbar|| <= 4 sqrt(WIDTH n) sigma_C`, and `||zbar_sigma|| <= 4 sqrt(n) sigma_S
= 12416`.

So `(mbar_x, zbar, delta)` with `mbar_x := delta * x.c2 - <b2, zbar>` is a
relaxed opening of `x`, and similarly for `p` and `_x`. (4') says more about `p`:

> **(Short)** Its relaxed opening has `mbar_sigma = zbar_sigma`, so
> `||delta * sigma*|| = ||zbar_sigma|| <= 12416` for its effective message
> `sigma* = delta^(-1) zbar_sigma`.

That is the relaxed form of `sigma_i in D`: `delta * sigma*` is short, for an
invertible `delta` the extractor holds.

## 5. Effective messages are well defined

The extractor obtains relaxed openings with *different* `delta`; the effective
message must not depend on which one is used.

**Claim.** Under MSIS, if `(mbar, zbar, delta)` and `(mbar', zbar', delta')` are
relaxed openings of the same `c`, then `delta^(-1) mbar = delta'^(-1) mbar'`.

*Proof.* Cross-multiplying `delta c1 = B1 zbar` and `delta' c1 = B1 zbar'`
gives `B1 (delta' zbar - delta zbar') = 0`. Multiplying by a ring element `a`
stretches an `l2` norm by at most `||a||_1`, so the vector
`delta' zbar - delta zbar'` has norm at most
`2 * 2 NONZERO * 4 sqrt(WIDTH n) sigma_C = 16 NONZERO sigma_C sqrt(WIDTH n)`,
and under MSIS at that bound it is zero, i.e. `delta' zbar = delta zbar'`.
(The paper's `16 sigma_C sqrt(nu n)` does not bound this vector: it charges a
challenge its `l2` norm, which does not bound the stretch of a product --
`(1 + x)` times the all-ones element already exceeds it -- and charges `zbar`
the norm of one element rather than of all `WIDTH`.) Then

```
delta' delta c2 = delta' <b2,zbar> + delta' mbar = delta <b2,zbar'> + delta mbar' ,
```

and cancelling the equal inner-product terms gives `delta' mbar = delta mbar'`.
Both `delta, delta'` are invertible, so `delta^(-1) mbar = delta'^(-1) mbar'`. QED

Write `m*` for this common value. The MSIS bound is driven by the
`sigma_C`-sized responses, not the much smaller `sigma_S`-sized one, so **the
countermeasure does not weaken the binding assumption.**

## 6. The linear relation holds exactly for effective messages

Substituting `delta * x.c2 = <b2,zbar> + mbar_x` and its analogues into (5'),
the inner-product terms cancel, leaving
`alpha * mbar_x + gamma * mbar_sigma - mbar__x + delta * beta = 0`, and dividing
by the invertible `delta`,

```
alpha * m*_x + gamma * sigma* - m*__x + beta = 0 .
```

**The relaxation does not degrade the linear relation:** every term is divided
by the same `delta`, so it is exact over effective messages, and the
determinant argument of the paper's Theorem 5 and its Schwartz-Zippel steps
apply verbatim, yielding (\*) over `R[X1, X2, X3]` for effective messages.

## 7. Relaxed Lemma 5

**Lemma 5' (relaxed).** Let `R = R_1 x ... x R_t` be a product of integral
domains, `N in N`, and `g : [N] -> R` injective. Let
`a_1..a_N, b_1..b_N, sigma_1..sigma_N in R` satisfy (\*) over `R[X1, X2]`.
Suppose there is an invertible `delta in R` such that for all `i, j in [N]`,

```
delta * (sigma_i - g(j))  is either zero or invertible.                      (H)
```

Then `(a_1,...,a_N) ~P (b_1,...,b_N)`, and `sigma_i = g(pi(i))` for the `pi`
with `b_i = a_{pi(i)}`.

*Proof.* Fix `j in [N]`. Reading (\*) as polynomials in `X2`, the element
`a_j + g(j) X1 in R[X1]` is a root of the left-hand side, hence of the right,
so `prod_i ((sigma_i - g(j)) X1 + (b_i - a_j)) = 0`. Fix `l in [t]`. Since
`R_l[X1]` is an integral domain, some factor vanishes over `R_l`: there is
`i = i_{j,l}` with `sigma_i = g(j)` and `b_i = a_j` over `R_l`. If
`sigma_i - g(j) != 0` over `R`, then `delta (sigma_i - g(j)) != 0`, so it is
invertible by (H), hence nonzero in *every* component, a contradiction. So
`sigma_i = g(j)` over `R`.

The rest is the original proof: this holds for every `l`, and `g` is injective,
so `i_{j,1} = ... = i_{j,t} =: i_j`; injectivity makes `j -> i_j` a permutation;
and `b_{i_j} = a_j` over every component, hence over `R`. QED

The only change from Lemma 5 is (H): the original's `sigma_i in D` is (H) with
`delta = 1`, and a general invertible `delta` accommodates a relaxed proof.

**Discharging (H).** By (Short), `||delta * sigma*_i|| <= 12416`, and
`g(j) = x^j` is a monomial, so `||delta * g(j)||_2 = ||delta||_2 <= 8.94`
(multiplication by a monomial is a signed rotation and preserves the l2-norm
exactly). Hence `||delta * (sigma*_i - g(j))||_2 <= 12416 + 8.94 ~ 12425 <
741455.2`, so by (Inv) it is zero or invertible, which is (H).

## 8. Parameter budget

The extracted norm `4 sqrt(n) sigma_S + ||delta||_2 ~ 12425` sits 59.7 times
below the ceiling `q^(1/2) = 741455.2`. `sigma_S` is constrained from both sides:

| bound | value | source |
| --- | --- | --- |
| `sigma_S <= (q^(1/2) - 8.94) / (4 sqrt n)` | 5792.5 | (H) via (Inv) |
| `sigma_S >= 21.485 * ||d * sigma_i||` | 96.1 | rejection sampling at `M = 1.75` |

The feasible window is roughly `[96.1, 5792.5]`, a factor of 60.3 wide; the
implementation uses 97, its lower end rounded up, which keeps the statistical
distance of the rejection sampling at `2^-100` and leaves the 59.7x margin
above to (H). **This window is the fragile part of the construction**: it is
this wide only because `q` was raised to `2^39` for binding (PARAMS.md). It is
bounded at all because `k = 2`, so (Inv) only reaches `q^(1/2)`, against
`n = 1024`-dimensional Gaussian responses.

This is why `g` maps to monomials rather than to the paper's binary index
representations. For a binary `g`, `||d * sigma_i||_2 <= ||d||_2 ||sigma_i||_1`
grows with the index's weight `w`, which needs `96.1 w <= sigma_S <=
(q^(1/2) - 8.94 w) / (4 sqrt n)`: `[384.3, 5792.3]` at `N = 25` (up to four bits
set), closing at weight 61. It would fit, with `sigma_S` four times wider and
growing with the bit-length of `N`. With monomials `||d * sigma_i||_2 = ||d||_2`
whatever `N`, `sigma_S` stays minimal, and `g` is injective up to `N = n`.

## 9. Completeness and zero-knowledge

*Completeness.* An honest `||z_sigma|| ~ sigma_S sqrt(n) = 3104`, against a
bound of 6208. The added rejection sampling runs at
`alpha = sigma_S / ||d sigma_i|| ~ 21.7`, needing
`M >= exp(12 / alpha + 1 / (2 alpha^2)) ~ 1.741` for statistical distance
`2^-100`, within the code's `M = 1.75`. The masks of the commitment randomness
(`WIDTH = 4` ternary ring elements) run at `alpha = sigma_C / (NONZERO
sqrt(4 n)) = 27501 / 1280 ~ 21.485`, exactly what `M = 1.75` needs: `sigma_C` is
that minimum, rounded up.

*Zero-knowledge.* For the one extra masked value the simulator picks `z_p`,
`z_sigma` from their distributions and sets `v_sigma = <b2, z_p> + z_sigma -
d * p.c2`, as for the existing ones. **This has been
sketched, not written out**, and the SHVZK proof of the paper's Theorem 4 would
need to be extended accordingly.

## 10. What is not established here

1. **Not reviewed** by anyone else; **zero-knowledge only sketched** (Section 9).
2. **Theorem 5 is not reproven.** Section 6 argues that its tree-of-transcripts
   bookkeeping carries over to effective messages; the knowledge-error
   accounting has not been redone.
3. **MSIS at the bound Section 5 needs is weaker than at the paper's.**
   Section 5 appeals to MSIS at `16 NONZERO sigma_C sqrt(WIDTH n)`: at
   `sigma_C = 27501`, `NONZERO = 20` and `WIDTH = 4` that is `2^29.07`, and
   the lattice-estimator (53da598, core-SVP) puts it at **131.1 bits** (157.7
   MATZOV) at `q = 549755813869`. The paper's `16 sigma_C sqrt(nu N)`,
   `2^25.91`, would give 181.0, but Section 5 explains why it does not bound
   the vector extraction builds. At `q = 2^37` this bound gave 121.8, hence
   `q = 2^39` (PARAMS.md). Binding sets the level, 131.1.
4. **The window in Section 8 depends on every parameter**: any change to `n`,
   `q`, `NONZERO`, `M` or the encoding `g` must be rechecked against it.

Both attacks are tested and each is rejected by the intended check (verified
by instrumenting the verifier); tests cannot establish the four points above.
