# voting-from-lattices, one decryptor

An implementation of the paper "Lattice-Based Zero-Knowledge Proofs in Action:
Applications to Electronic Voting", Journal of Cryptology (Topical Collection
on Modern Zero-Knowledge Protocols), 2025.

This directory is the homomorphic-tallying scheme of the paper with its single
decryptor, at the paper's parameters (BGV, `N = 4096`,
`q = 4611686018326724609 < 2^62`). The measured program is
`cumulative_voting/election`: every voter encrypts a ballot and proves it
valid, the board checks every proof, the ciphertexts are added, and the
decryptor decrypts the sum and proves the decryption correct. At these
parameters, BGV gives about 198 bits under core-SVP (lattice estimator).
`../fpsw25-four-trustees` is the same with four trustees.

## Layout

- `cumulative_voting/`: ballot proofs for homomorphic tallying (cumulative
  votes) and the end-to-end `election`. Its README has the details.
- `verifiable-decryption-BGV/`: the paper's proof of correct decryption, in its
  original NTL form; `cumulative_voting` runs it reimplemented without NTL and
  keeps this code as the reference that `make oracle` checks against.
- `smile/`: the paper's generic ballot proof (SMILE set membership), not used
  by the election.

## Build and run

Requirements: GCC with C++17 and GMP (`gmpxx`). No LaZer, FLINT or NTL (NTL
only for `make oracle`).

    cd cumulative_voting
    make CONFIG="-DMSGS=1000 -DNCAND=8 -DLC=1 -DLS=1 -DMIXERS=0 -DPARTIES=1" election
    ./election

`MSGS` (or `NV`) is the number of voters and `NCAND` (or `NC`) the number of
candidates; `LC` is the most votes one candidate may get from a voter and `LS`
the votes each voter casts, so `LC = LS = 1` is a vote for one of `NCAND`
candidates. `MIXERS` and `PARTIES` are accepted only as 0 and 1. For a smaller
election use `-DMSGS=64` or `-DMSGS=256`. The Makefile does not track
`CONFIG`: run `make clean` before building with another one.

`election` prints one line per check ending in `[PASS]` or `[FAIL]`, then the
tally, sizes and timings, and ends with `All checks passed: N of N` (see
`cumulative_voting/README.md`).

## What we changed

- Fiat-Shamir challenges in the proofs of decryption (the prover used to pick
  them, which let it prove any statement), with every row of the shortness
  proof checked.
- Ballot proofs bound to the election and the voter, and votes allowed only in
  the candidates' coefficients.
- In-repo arithmetic in place of NFLlib and NTL, and serialization of every
  proof.
- The end-to-end `election`.

## Known limitations

- One decryptor holds the whole key (as in the paper, which rebuilds it in a
  ceremony); `../fpsw25-four-trustees` measures threshold decryption instead.
- Academic proof of concept; it has not received code review and is not for
  production use.
