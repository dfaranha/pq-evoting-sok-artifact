# Cumulative voting with homomorphic tallying (four trustees)

Ballot proofs for cumulative voting and the end-to-end election, with the tally
decrypted by four trustees. The ring is `R_q = Z_q[X]/(X^4096 + 1)` with
`q = 2^88 - 25 * 2^16 + 1` (`include/zq.hpp`); the voters' side needs only GMP,
the trustees' bound proof also FLINT 3.1 or later.

## Build and run

The election measured in the paper (1000 voters, one vote for one of 8
candidates, four trustees):

    make CONFIG="-DMSGS=1000 -DNCAND=8 -DLC=1 -DLS=1 -DMIXERS=0 -DPARTIES=4" election
    ./election

The size is set in `include/sizes.hpp`: `NV` voters (alias `MSGS`), `NC`
candidates (alias `NCAND`), at most `LC` votes to one candidate, `LS` votes per
voter; `PARTIES` must be 4. Smaller elections: `-DMSGS=64` or `-DMSGS=256`.
The trustees' objects record `CONFIG`, the voters' do not: run `make clean`
(or `make -B`) after changing it. At the default `LC = 32` the proofs are large
and `ulimit -s unlimited` may be needed. The bounds below are computed from
`NV` and `LC` at compile time, and the build fails if `q` is too small for the
election (at `LC = 1`, up to about 1700 voters).

Other targets:

    make vericrypt && ./vericrypt          # the ballot proof on its own
    make CONFIG="..." trustees-test        # the trustees' BDLOP and bound proof; add TAU=8 for a larger amortization
    make test     # the single-decryptor proof of decryption (not used by election)
    make oracle   # that proof against its NTL original; needs NTL

## Output

`election` first prints the election size and the ballot proof's size, then one
line per check ending in `[PASS]` or `[FAIL]`:

- ballots: every proof published as bytes and accepted; a proof with a byte
  appended or a response past its bound refused; a proof moved to another
  voter or election rejected; a second ballot from one voter refused; ballots
  over the budget, over `LC` for a candidate, with a vote past the last
  candidate, or changed after their proof rejected;
- trustees: key-share commitments and publications read back from bytes; every
  linear proof and bound proof verifies; the combined tally is the votes cast;
  a wrong partial decryption (`t_j + 1`), noise past `B_Drown`, proofs moved to
  another trustee or ciphertext, and a publication with a byte appended are
  rejected.

It then prints the tally, the ballot timings and size, the bounds
(`B_e`, `B_Dec`, `B_Drown`, `ND`), and per trustee the proving and verification
time and the sizes of its partial decryption, noise commitment, linear proof
and bound proof. It ends with `All checks passed: N of N`, exiting non-zero
otherwise.

## Threshold decryption

`trustees/threshold.h` (code from `../../abgs23-complete` and
`../../hss24-ntru`):

1. A dealer shares the BGV key additively, `s = s_1 + ... + s_4`, and publishes
   a BDLOP commitment `[[s_j]]` to each share.
2. For the tally `(u, v)`, trustee `j` publishes `t_j = s_j u + p E_j` with
   `E_j` uniform in `[-B_Drown, B_Drown]`, a commitment `[[E_j]]`, a linear
   proof that the openings satisfy that equation, and an exact proof that
   `||E_j||_inf <= B_Drown`: `Pi_SMALL` on the base-3 digits of
   `E_j + B_Drown`, with a closing weight so that the digits cover exactly
   `[0, 2 B_Drown]` (as in `../../hss24-ntru`). It is amortized over `TAU = 2`,
   the smallest the engine supports, one statement padded.
3. Anyone verifies every publication from its bytes and computes
   `(v - sum_j t_j)` centred mod `q`, reduced mod `p`.

Bounds (`include/sizes.hpp`), worst case as in the mix-nets:
`B_Dec = p NV (2N + 1) + NV LC` (about `2^46.2` at 1000 voters),
`B_Drown = 2^40 B_Dec / (4 p)`, and correctness requires
`B_Dec + 4 p B_Drown <= (q - 1) / 2`, which is what sets `q` to 88 bits.
The relaxed `Pi_BND` of the mix-net was not used: its slack is multiplied by
`p` (about `2^23.3` here, against 2 in the mix-net) and would need `q` of at
least 102 bits. Neither was the paper's own l2 decryption proof, which would
need at least 109 bits. Neither fits `N = 4096` at 128 bits.

## What changed relative to the paper and the original code

- Threshold decryption as above, and `q` raised to 88 bits for it.
- Ballot proofs bound to the election and the voter (a context absorbed by the
  first Fiat-Shamir hash), and votes allowed only in the candidates'
  coefficients (a weighted sum: weight 1 on the candidates, `LS + 1` on the
  rest).
- In-repo arithmetic in place of NFLlib and NTL; serialization of every proof.
- Speed-ups, with every proof and transcript unchanged: those of
  `../fpsw25-one-decryptor` (Galois automorphisms as signed permutations,
  byte-wise serialization, no masks sampled and then overwritten), and the
  trustees' `Pi_SMALL` keeps its encoded rows instead of encoding them again.

## Known limitations

- The key is dealt by a trusted dealer, and BGV at this `q` is about 125 bits
  under core-SVP.
- Academic proof of concept; it has not received code review and is not for
  production use.
