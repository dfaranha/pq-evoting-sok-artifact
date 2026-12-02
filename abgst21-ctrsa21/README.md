# Lattice-based proof of shuffle and voting (CT-RSA 2021)

An implementation of the paper "Lattice-Based Proof of Shuffle and Applications
to Electronic Voting", CT-RSA 2021: a shuffle of known values, in which one
authority opens every voter's commitment, shuffles the votes and proves the
shuffle.

This directory is the version measured in the paper: the original code with
its proof of shuffle repaired, parameters raised to 128 bits under core-SVP,
a LaZer validity proof for every ballot, and `voting`, an election from the
voters to a verified tally. The measured program is `voting`.

## Build and run

Requirements: GCC, GMP, FLINT (3.x recommended; older than 2.8 will not build),
and, for LaZer in `../lazer`, MPFR and CMake. The first build of `voting`
builds LaZer.

    make CONFIG="-DMSGS=1000 -DNCAND=8 -DMIXERS=1 -DPARTIES=1" voting
    ./voting

`MSGS` is the number of voters (25 by default) and `NCAND` the number of
candidates (8 by default, at most 63). `MIXERS` and `PARTIES` are accepted only
as 1, since one authority shuffles and decrypts; they exist so that every
codebase takes the same knobs. For a smaller election use `-DMSGS=64` or
`-DMSGS=256`. The Makefile records `CONFIG` and rebuilds when it changes.

The other binaries test and benchmark the modules on their own: `commit`,
`encrypt`, `vericrypt` and `shuffle` (`make` builds them all). Each takes
`test` or `bench` as argument; `make test` runs every test, `voting` included,
and `make bench` every module benchmark.

## Output

`voting` prints `** End-to-end test of the voting protocol`, then one line per
check ending in `[PASS]` or `[FAIL]`: the honest election (every ballot and
validity proof read from bytes and accepted, the authority's openings, the
shuffle proof verified from bytes), then the attacks (a ballot with a byte
appended or a residue past q, a ballot copied to another voter, a validity
proof moved to another voter, a vote for two candidates or past the last, a
changed published vote, a corrupted proof, a substituted vote). It then prints

    1000 voters, 8 candidates; tally: ...
    shuffle proof ... bytes, ... KB per vote
    validity proof ... KB on average
    published ballot, besides the validity proof: ... KB on average (commitment ..., verifiable encryption ...)
    timing, wall clock: key generation ...; casting (and proving the vote valid) ...; board check ...
    timing: authority opens the ballots ...; shuffle prove ... s, verify ... s

The per-vote size is the published ballot, the validity proof and the shuffle
proof per vote. The program exits non-zero if any check failed.

## What we changed

- **Proof of shuffle repaired.** Bootle, Lyubashevsky and Merino-Gallardo
  (ePrint 2025/658) showed that Neff's product identity only implies a
  permutation inside each CRT component of `Z_p[x]/(x^N + 1)`, and attacked
  this code. `shuffle.c` now uses the two-variable product of their Lemma 5,
  with `g(i) = x^i` and committed `sigma_i = g(pi(i))`. Instead of the binary
  membership proof of their Protocol 1, the shortness of `sigma_i` is proven
  by a norm bound on a masked response (`SIGMA_S`), which is a relaxed
  statement; the adapted soundness and zero-knowledge arguments are in
  [SOUNDNESS.md](SOUNDNESS.md). Tests in `shuffle.c` mount both attacks and
  check that they are rejected. The repair adds commitments to the `sigma_i`,
  a second challenge and a third commitment in the linear proof: at the
  original parameters and 25 messages, the shuffle proof grew from 25.3 to
  41.2 KiB per message (+63%). It saves the separate binary proof of their
  Protocol 1.
- **Verifier checks are real checks.** Norm checks were `assert`s, which
  vanish under `NDEBUG`, and could overflow on a large response.
- **128-bit parameters.** The published parameters give 72 bits under
  core-SVP (commitment hiding); the new ones give 131.1, set by binding. `WIDTH`, `NONZERO`, `MODP` (now about 2^39),
  `SIGMA_C`, `SIGMA_S` and the encryption modulus were changed; derivation and
  estimates in [PARAMS.md](PARAMS.md).
- **Ballot validity proof** (`validity.c`, with LaZer's linear proofs): the
  commitment opens, under short ternary randomness, to a vote for one of
  `NCAND` candidates or a blank vote, bound to the election and the voter.
  Parameters are generated from `lazer/validity.py` by LaZer's
  `lin-codegen.sage` at a root Hermite factor of 1.0036 (about 136 bits
  core-SVP), not LaZer's default 1.0044.
- **Serialization** of everything the board holds, with canonical encodings;
  `make fuzz_serial` (Clang, libFuzzer) fuzzes the proof decoder.
- **SHA-256 length counter** fixed for inputs over 512 MB (no input here is
  that long).
- **Speed-ups**, with every proof and transcript unchanged: ring products in
  single-word arithmetic instead of GMP, since both moduli fit in a word, and
  a Fiat-Shamir hash that formats its input and fills its blocks without
  per-byte overhead.
- **`voting`**, the election end to end.

## Known limitations

- Only one authority: it learns the link between voters and votes while
  opening the commitments, as in the paper's protocol.
- Academic proof of concept; it has not received code review and is not for
  production use.

`vcl/` vendors Agner Fog's Vector Class Library, used by the constant-time
discrete Gaussian sampler `gaussian_ct.cpp` (by Raymond K. Zhao).
