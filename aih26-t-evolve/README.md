# T-EVOLVE — reference implementation

Research implementation of **T-EVOLVE**, a threshold (t-out-of-n) variant of the lattice-based
e-voting protocol EVOLVE, and of EVOLVE's ballot on the same code base, for the paper

> J. Alizadeh, Y. Imamverdiyev, A. Huseynli, *Threshold Post-Quantum E-Voting from Lattice Commitments*,
> Cryptology ePrint Archive, Paper 2026/2500, https://eprint.iacr.org/2026/2500.

Upstream repository: https://github.com/futures1mple/t-evolve-cryptoalg (the paper describes
release `v1.1`). Votes are Shamir-shared among `n` authorities inside BDLOP commitments; the
authorities aggregate the share commitments with amortized proofs, and `t` of them reconstruct the
tally (homomorphic tallying, no mix-net).

## This copy

The SoK measures T-EVOLVE in its configuration (1000 voters, a vote for one of 8 candidates,
`n = 4` authorities, threshold `t = 3`) at parameters chosen for 128 bits under **core-SVP**, the
cost model of the other codebases, rather than the paper's MATZOV model. Changes from upstream:

- `tools/chain_sok.py`: the parameter search of `tools/chain.py` with both M-LWE (hiding) and
  M-SIS (binding) estimated under core-SVP (classical ADPS16), at the SoK's configuration. It
  selects `d = 8`, `q = 2^41 - 111` (hiding 136.7 bits, binding 147.2;
  `results/params_chain_sok_coresvp.jsonl`; with a grinding bound of `2^128` the same set,
  `results/params_chain_sok_coresvp_Q128.jsonl`). `python3 tools/chain_sok.py calib`
  re-estimates the paper's set to check the estimator. Needs SageMath and the lattice estimator.
- `bench_protocol -L L`: the aggregation benchmark with 1-of-`L` votes (it had yes/no votes only).
- Benchmark accounting: round-2 sizes count only what is published; the responses of rounds
  that failed (fewer than `t` authorities announced) are reported on a separate row.
- Ballots bound to the election: the public parameters depended only on a public seed, so two
  elections with the same seed accepted each other's ballots; the election identifier is now
  bound into the parameters' digest.
- Speed-ups, with every proof and transcript unchanged: the base multiplication of the NTT uses
  two-level Karatsuba with exact 128-bit accumulation, the Keccak permutation is unrolled, and the
  samplers take a fast path for small values with the same consumption of randomness.
- Small fixes: memory leaks in the vote and first aggregation round, and a test of `test_core`.
- `build/election` (`make election`, `election/election.c`): an end-to-end election at that set,
  with the encryption of the seeds of the paper's Appendix D (`src/eo.c`); see below.

## Build and run

Requirements: a 64-bit C compiler with `__int128` (gcc or clang); no other library.

    make                 # builds build/test_core, test_protocol, exp_ballot_rej, bench_protocol, param_report
    make test            # core and protocol tests (5 to 10 minutes)
    Q=$((2**41 - 111))
    ./build/bench_protocol -ballot 4,3,8,1 -d 8 -q $Q -reps 30
    ./build/bench_protocol -only-agg -nv 1000 -L 8 -d 8 -q $Q

The first benchmark measures 30 ballots with `n = 4`, `t = 3`, `L = 8` candidates and weight
`w = 1`: voting (all rejection attempts included), decoding and verification, one authority's
share check, and the ballot size with its proof and commitments. The second runs the complete
tally of 1000 such ballots by all authorities, repeating rounds until `t` succeed: per-authority
times of rounds 1 and 2, `VerAgg`, `Combine`, the bytes published per ballot per authority, and
whether the tally is correct and every `VerAgg` passed. For a smaller election, use `-nv 64` or
`-nv 256`. Each row prints the median and interquartile range and is appended to
`results/bench.csv` (or the file given by `-out`).

## End-to-end election

    make election                    # build/election; MSGS=NV and NCAND=L set the defaults (32, 8)
    ./build/election -nv 1000 -L 8

An election at the SoK's set (`n = 4`, `t = 3`, 1-of-`L` votes, `d = 8`, `q = 2^41 - 111`),
single-threaded, in the style of the other codebases' election programs: every message is
published as bytes and read back from its bytes. Setup derives the public parameters from a seed
bound to an election identifier, and each authority publishes its key and a key for every voter
on the roll. Each voter casts a ballot (commitments to the vote and its Shamir shares, the share
seeds encrypted to the authorities, the ballot proof); the board verifies it and refuses ballots
of another voter or election, second ballots, replays and non-canonical encodings. Each authority
decrypts its seeds and checks its shares, posting a complaint with publicly verifiable opening
evidence for a share that does not open (two dishonest voters are removed this way). The
authorities run both aggregation rounds, with new tally rounds until `t` succeed; anyone runs
VerAgg on every message, combines every quorum of `t` and checks the tally. Then come the attacks,
each of which must be rejected (copied or altered ballots, votes outside the 1-of-`L` set, false
complaints, altered or moved aggregation messages, tallies from `t - 1` or unverified
authorities). It prints a `[PASS]`/`[FAIL]` line per check (58 checks), then sizes and times per
phase and the peak memory, and exits non-zero if a check failed. At 1000 voters it takes about
6.5 minutes on one core and 1.8 GB of memory.

Seed encryption follows Appendix D (Enc, Dec, Open, Judge, `N' = 2048`, `q' = 9 123 495 937`,
9792-byte ciphertexts) with one stand-in: instead of extracting user keys from the label with the
NTRU trapdoor of the master key (GPV preimage sampling, not implemented here), each authority
samples a short key pair per voter and publishes the corresponding public key for every voter on
the roll before the election (8.7 KB per voter and authority, counted in setup, not per vote).
Confidentiality then rests on RLWE instead of the NTRU assumption; correctness and the soundness
of openings are as in the paper. The benchmarks below (`bench_protocol`) still use the
placeholder of *Known limitations*.

## Which figures the paper uses

- The phases table and the cost per vote come from `build/election` at 1000 voters
  (`../paper-runs/aih26-t-evolve-1000.log`): means over the election, every message read back from its
  bytes, the seed ciphertexts included in the ballot.
- The before-and-after figures of the speed-ups come from the two `bench_protocol` commands of
  *Build and run*: medians, with the placeholder in place of the seed encryption, so a ballot is
  smaller and slightly faster to cast and check than in the election.
- `results/linux_cloud/` and `results/windows/` are upstream's measurements at the paper's own
  parameters; the SoK does not use them.

## Programs

| Program | What it does |
|---|---|
| `build/test_core` | SHAKE known-answer tests, NTT and products against a schoolbook reference, challenge permutations, chi-square tests of the Gaussian sampler |
| `build/test_protocol [-q]` | ballots (completeness, encoding round trip, 9 kinds of tampering rejected), share checks, interpolation, EVOLVE ballots, a complete aggregation and tally with tampering tests |
| `build/exp_ballot_rej [ballots] [seed] [outdir]` | the ballot proof's rejection experiment: attempts, goodness-of-fit of the accepted responses, witness independence |
| `build/bench_protocol [-nv N] [-reps R] [-d d -q q] [-L L] [-out f.csv] [-skip-agg / -only-agg] [-ballot n,t,L,w] [-seq]` | micro benchmarks, ballots and a complete tally (`-seq`: authorities one after another, low memory) |
| `build/election [-nv NV] [-L L] [-seed S]` | the end-to-end election above |
| `build/param_report NV n t L w d q mode logQ` | every quantity of the parameter chain as JSON |
| `tools/chain.py`, `tools/chain_sok.py` | parameter search with the lattice estimator (MATZOV; core-SVP) |

The paper's own measurements and scripts (`scripts/reproduce_paper.sh`, `scripts/run_linux.sh`,
`results/linux_cloud/`, `results/windows/`) are kept as upstream has them; the derivation of every
parameter is in `docs/PARAMETERS.md`.

## Implementation

| Part | Files |
|---|---|
| SHAKE128/256 (FIPS 202) | `src/keccak.c` |
| `R_q = Z_q[X]/(X^256+1)`, `q = 17 mod 32` prime, partial NTT, Montgomery arithmetic | `src/ring.c` |
| Discrete Gaussian samplers, exact rejection, challenges | `src/sample.c` |
| BDLOP commitments, Shamir sharing, Reed–Solomon parity checks, Lagrange | `src/bdlop.c`, `src/shamir.c` |
| Ballot with its proof (one joint rejection step, OR-proofs, weight proof) | `src/ballot.c` |
| Aggregation: recommitment tree, `Pi_open` and `Pi_zero` after Baum–Lyubashevsky 2017, `kappa` committed attempts | `src/agg.c` |
| Combine / Verify, EVOLVE ballot, encodings (sizes are those of real encodings) | `src/tally.c`, `src/evolve.c`, `src/codec.c` |
| Seed encryption with publicly verifiable opening (App. D): Enc, Dec, Open, Judge | `src/eo.c` |
| End-to-end election | `election/election.c` |

## Known limitations

- **Encryption of the seeds** in the tests and in `bench_protocol` is a placeholder
  (`seed xor SHAKE256(key || id)`), not the encryption with publicly verifiable opening the paper
  specifies; their sizes count each ciphertext as its 32-byte payload. `build/election` uses the
  scheme of Appendix D, with per-voter keys published by each authority in place of key
  extraction (see above). Ballot signatures are not implemented: the board is taken to be
  authenticated.
- **Not constant-time** (in particular the samplers' table lookups).
- **Single thread**; the aggregation's blocks are independent and would parallelize.
- Research code, not audited; do not use it to run elections.

MIT License (see `LICENSE`). Citation: `CITATION.cff`.
