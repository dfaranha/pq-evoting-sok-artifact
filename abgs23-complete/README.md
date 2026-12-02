# Lattice-based verifiable mix-net (CCS 2023), complete protocol

An implementation of the paper "Verifiable Mix-Nets and Distributed Decryption
for Voting from Lattice-Based Assumptions", ACM CCS 2023: BGV ballots, mix servers
that re-encrypt and shuffle with BDLOP commitments and amortized proofs, and
trustees that decrypt with noise drowning.

This directory is the complete protocol as measured in the paper: the original
code, with its proof of shuffle repaired, plus every proof the protocol needs
(ballot proofs, proofs of re-encryption, proofs of decryption) and `voting`,
an election from the voters to a verified tally. The measured program is
`voting`.

## Build and run

Requirements: GCC (the code is `gnu++17`, for `__float128` literals; the
generator uses AES-NI), GMP, MPFR, libquadmath, the MPC header (`libmpc-dev`),
FLINT 3.1 or later, and CMake for LaZer's HEXL. The first build of `voting`
builds LaZer from `../lazer`.

    make CONFIG="-DMSGS=1000 -DNCAND=8 -DMIXERS=4 -DPARTIES=4" voting
    ./voting

`MSGS` is the number of voters, `NCAND` the number of candidates (at most 63),
`MIXERS` the number of mix servers (1 to 4) and `PARTIES` the number of
trustees (only 4: `q` is sized for them). For a smaller election use `-DMSGS=64` or `-DMSGS=256`. The Makefile
records `CONFIG` and rebuilds the objects when it changes. The large buffers
are on the heap, so the stack limit need not be raised. Memory grows linearly
with `MSGS`: at 1000 voters the run peaks at about 10 GB.

`make` also builds `bdlop`, `bgv`, `pismall`, `pibnd` and `shuffle`, which test
and benchmark the commitment, the distributed BGV, the two amortized proofs and
the shuffle on their own. They exit non-zero if a test fails. Their sizes can
be shrunk for a quick check, e.g. `make CONFIG="-DTAU=8 -DNTI=8" pibnd`,
`make CONFIG=-DTAU=8 pismall`, `make CONFIG=-DMSGS=16 shuffle`.

## Output

`voting` prints `** End-to-end test of the mix-net`, then one line per check
ending in `[PASS]` or `[FAIL]`: key-share commitments and ballots read from
bytes, every ballot proof accepted, every mix server's proof of re-encryption
and of shuffle verified from bytes, every trustee's proofs of decryption
verified, the tally; then the attacks (a ballot proof moved to another voter or
kept for a changed ballot, a vote for two candidates or past the last, a mix
server that changes an output, replaces a ballot or commits to something other
than an encryption of zero, a trustee with a wrong partial decryption or noise
out of bounds). It then prints the tally and

    ballot proof ... KB on average
    sizes, as published: key-share commitments ... KB in all; ballot ciphertext ... KB
    sizes, per mix server and ballot: ... KB in all = output ... + commitments to the E_i ... + proof of re-encryption ... + proof of shuffle ...
    decryption, per ballot and trustee: share ... KB, proof ... KB
    timing, ... (voters, board, each mix server, each trustee, combining)

Sizes are measured on the serialized data, not estimated. The program exits
non-zero if any check failed.

## What we changed

- **Proof of shuffle repaired** (the CT-RSA 2021 shuffle it extends is not
  sound over a ring that is not a field; Bootle, Lyubashevsky and
  Merino-Gallardo, ePrint 2025/658). The product now follows their Lemma 5
  with `g(i) = i`, and `Pi_SMALL` proves each committed `sigma_i` a ring
  constant. The product argument and each linear proof are repeated (two
  passes) to reach 128 bits; the original passes were not bound to each other
  under Fiat-Shamir, which left the soundness of a single pass, and their
  challenges are now bound across them.
- **Equality checks fixed.** Every verifier equality used NFLlib's
  element-wise `operator==`, true as soon as one NTT slot agreed.
- **Linear proof completed**: it lacked a rejection-sampling step, and since
  its challenge differences can be zero divisors in the fully splitting ring,
  it is repeated twice with challenges bound across the repetitions.
- **`Pi_BND` challenge set** made to match the amortized proof it is used
  with.
- **One 88-bit prime `q = 2^88 - 25 * 2^16 + 1`** instead of two 44-bit
  primes and the paper's 78 bits: the paper's decryption budget omits a factor
  that the amortized proof's correctness needs. `N = 4096` stays; BGV is
  about 125 bits under core-SVP (lattice estimator, ternary secret and error,
  dual hybrid at block size 428), and so is the commitment's hiding, an
  instance of the same shape. NFLlib is replaced
  by in-repo arithmetic (`include/zq.hpp`).
- **Added proofs:** a LaZer ballot proof per voter (a one-of-`NCAND` vote
  under short ternary randomness, bound to the election and the voter, at a
  root Hermite factor of 1.0036, parameters in `lazer/ballot.py`); the mix
  servers' proofs of re-encryption (amortized `Pi_SMALL`); the trustees'
  proofs of decryption (a linear proof per ciphertext and an amortized
  `Pi_BND` on the drowning noise).
- **Serialization** of everything the board holds; every check reads only
  published bytes.
- **Speed-ups**, with every proof and transcript unchanged: the `Pi_SMALL`
  prover holds its working space only while it proves, builds its rows a block
  at a time and keeps the witness in the coefficient domain; the responses of
  the linear proofs are published and checked in the coefficient domain;
  serialization reads and writes bytes instead of bits; the LaZer ballot
  prover and verifier are set up once for the election instead of for every
  ballot.

The soundness argument for all of this is in [SOUNDNESS.md](SOUNDNESS.md),
which `../hss24-ntru` refers to.

## Known limitations

- `pismall` amortizes over a power of two (`TAU = 1024` rather than 1000),
  padding with zero witnesses.
- The trustees' key is dealt by a trusted dealer.
- Academic proof of concept; it has not received code review and is not for
  production use.
