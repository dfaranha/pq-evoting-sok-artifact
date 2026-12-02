# More Efficient Post-Quantum Electronic Voting from NTRU (CiC 2024), complete protocol

An implementation of the paper "More Efficient Post-Quantum Electronic Voting
from NTRU", IACR Communications in Cryptology, 2024: the mix-net of the CCS
2023 paper transposed to NTRU encryption (ring degree 2048, `q = 2^59 + 16385`).

This directory is the complete protocol as measured in the paper: the original
code, with its proof of shuffle repaired, plus every proof of the paper's
Figures 5 and 6 (ballot proofs, the mix servers' proofs of re-encryption, the
trustees' proofs of decryption) and `ntru_voting`, an election from the voters
to a verified tally. The measured program is `ntru_voting`.

The parameters are the paper's, kept for comparison. Under core-SVP (lattice
estimator), a ciphertext gives about 81 bits, and the NTRU key (`q` about
2^59 at degree 2048) is overstretched: a dense-sublattice attack recovers it
at block size 151.

## Build and run

Requirements: GCC, GMP, MPFR, libquadmath, the MPC header (`libmpc-dev`),
FLINT 3.1 or later, and CMake for LaZer's HEXL. The first build of
`ntru_voting` builds LaZer from `../lazer`. The proofs keep large ring elements
on the stack, so raise the stack limit first.

    ulimit -s unlimited
    make CONFIG="-DMSGS=1000 -DNCAND=8 -DMIXERS=4 -DPARTIES=4" ntru_voting
    ./ntru_voting

`MSGS` is the number of voters (1000 by default), `NCAND` the number of
candidates (at most 63), `MIXERS` the number of mix servers (1 to 4) and
`PARTIES` the number of trustees (only 4: the drowning bound and `q` are
derived for them). For a smaller election use `-DMSGS=64` or `-DMSGS=256`. The
Makefile records `CONFIG` in `obj/.config` and rebuilds the objects when it
changes.

`make` also builds `ntru_bdlop`, `ntru`, `ntru_pismall`, `ntru_pibnd` and
`ntru_shuffle`, which test and benchmark the commitment, the distributed NTRU
encryption, the exact proof of smallness, the amortized norm proof and the
shuffle on their own; `make CONFIG="-DMSGS=4 -DTAU=8 -DBENCH=1"` shrinks them
for a quick check (`TAU` must be a power of two).

## Output

`ntru_voting` prints `** End-to-end test of the mix-net`, then one line per
check ending in `[PASS]` or `[FAIL]`: the honest election (key-share
commitments, ballots and their proofs read from bytes, every mix server's
proofs of re-encryption and of shuffle, every trustee's proofs of decryption,
the tally), then the attacks (a ballot proof moved to another voter or kept for
a changed ciphertext, a vote for two candidates or past the last, a mix server
that changes an output, replaces a ballot or commits to something other than an
encryption of zero, a trustee with a wrong partial decryption or noise one past
`B_Drown`). It then prints the tally and

    ballot proof ... KB on average
    sizes, as published: key-share commitments ... KB in all; ballot ciphertext ... KB
    sizes, per mix server and ballot: ... KB in all = output ... + commitments ... + proof of re-encryption ... + proof of shuffle ...
    decryption, per ballot and trustee: share ... KB, proof ... KB
    timing, ... (voters, board, each mix server, each trustee, combining)

It exits non-zero if any check failed.

## What we changed

- **Proof of shuffle repaired** with Lemma 5 of Bootle, Lyubashevsky and
  Merino-Gallardo (ePrint 2025/658): the product pairs each message with
  `g(i) = i`, and the committed `sigma_i` are proven ring constants by
  `Pi_SMALL` and short by `Pi_BND`. Without this, a list permuted differently
  in each of the 2048 NTT slots passes; `ntru_shuffle` has tests that mount
  that attack and check its rejection.
- **`Pi_SMALL` verifier completed**: it checked only the amortized linear
  relation and the commitment opening, never the codewords or opened columns.
  Its hash now also binds the statement, and absorbs each polynomial at its
  actual length for degree 2048.
- **Added proofs:** a LaZer ballot proof per voter (a one-of-`NCAND` vote with
  short ternary randomness, bound to the election and the voter, at a root
  Hermite factor of 1.0036, parameters in `lazer/ntru_ballot.py`); the mix
  servers' proofs of re-encryption (amortized `Pi_SMALL` on the paper's
  relation); the trustees' proofs of decryption (a linear proof per ciphertext
  and an exact bound proof on the drowning noise).
- **Exact noise bound.** The paper's base-3 digit decomposition of the
  drowning noise does not cover its whole range `[-B_Drown, B_Drown]`; the last
  digit's weight is adjusted so that the digits cover exactly that range.
- **NFLlib replaced** by in-repo arithmetic (`include/zq.hpp`), with
  coefficient-wise equality fixed as in `../abgs23-complete`.
- **Serialization** of everything the board holds; every check reads only
  published bytes.
- **Speed-ups**, with every proof and transcript unchanged: those of
  `../abgs23-complete` (the `Pi_SMALL` prover's working space, rows and
  witness, responses in the coefficient domain, byte-wise serialization, one
  LaZer verifier for the election); in addition, `Pi_SMALL` accumulates in
  machine words with precomputed weights instead of multi-precision polynomial
  arithmetic, and norms are computed exactly in machine words.
- **Zero knowledge of the provers** (SOUNDNESS.md, Section 8). The masks
  `theta_i` of the proof of shuffle are uniform, so the published `s_i` are
  uniform whatever the permutation (`ntru_shuffle` tests that guessing
  positions recovers nothing from an honest proof). The shuffle's linear proofs
  use halfspace rejection sampling, which leaks one bit (the sign of
  `<z, v>`) per proof by design, and give up after `LIN_TRIES = 256`
  attempts. The trustees' proofs of decryption mask the same key-share
  randomness in every one of their `MSGS` proofs, so there one bit a proof
  would add up: they use two-sided rejection sampling at their own width
  `NTRU_SIGMA_D = 74493 ~ 2^16.18` (`M = 3.06`), each response within
  `2^-128` of the target distribution whatever the witness; this costs about
  37 KB more a ballot and trustee. When a pass of the shuffle has a singular
  product (probability about `2^-38`), the prover rebuilds the whole first
  message (up to 8 times) and publishes nothing of the failed attempt.

The soundness and zero-knowledge argument is in [SOUNDNESS.md](SOUNDNESS.md), which gives what
differs for the NTRU ring from `../abgs23-complete/SOUNDNESS.md`.

## Known limitations

- The trustees' key is dealt by a trusted dealer, as the paper assumes;
  nothing proves that the shares sum to the key behind the public key.
- Academic proof of concept; it has not received code review and is not for
  production use.
