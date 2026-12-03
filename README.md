# Artifact: lattice-based e-voting codebases

The codebases benchmarked in the paper, as measured. They share one copy of
LaZer in `lazer/`; their Makefiles use `../lazer` when it exists, so no
submodule is needed, and the first build of a program that needs it builds
LaZer too.

`lazer/` is upstream LaZer with the patches in `lazer-patches/` applied:
20 patches (correctness, security, performance, build and interface fixes),
each listed with a one-line summary in `lazer-patches/README.md`, which also
says how to apply them to upstream LaZer.

| Directory | Scheme | Build | Run |
|---|---|---|---|
| `lazer/` | LaZer, with the patches of `lazer-patches/` | `make liblazer.a` | (library) |
| `abgst21-ctrsa21/` | CT-RSA 2021 shuffle of known values, 128-bit parameters | `make CONFIG="-DMSGS=1000 -DNCAND=8 -DMIXERS=1 -DPARTIES=1" voting` | `./voting` |
| `abgs23-complete/` | CCS 2023 mix-net, complete protocol | `make CONFIG="-DMSGS=1000 -DNCAND=8 -DMIXERS=4 -DPARTIES=4" voting` | `./voting` |
| `abgs23-updated/` | CCS 2023 mix-net, updated scheme | `make CONFIG="-DMSGS=1000 -DNCAND=8" improved` | `./improved` |
| `hss24-ntru/` | CiC 2024 NTRU mix-net, complete protocol | `make CONFIG="-DMSGS=1000 -DNCAND=8 -DMIXERS=4 -DPARTIES=4" ntru_voting` | `./ntru_voting` |
| `blm25-evmlr/` | PKC 2025 decryption mix-net, complete protocol | `make evmlr_election.bin CONFIG="-DMSGS=1000 -DNCAND=8 -DMIXERS=4 -DPARTIES=0"` | `./evmlr_election.bin` |
| `fpsw25-one-decryptor/` | JoC 2025 homomorphic tallying, one decryptor | `cd cumulative_voting && make CONFIG="-DMSGS=1000 -DNCAND=8 -DLC=1 -DLS=1 -DMIXERS=0 -DPARTIES=1" election` | `./election` |
| `fpsw25-four-trustees/` | JoC 2025 homomorphic tallying, four trustees | `cd cumulative_voting && make CONFIG="-DMSGS=1000 -DNCAND=8 -DLC=1 -DLS=1 -DMIXERS=0 -DPARTIES=4" election` | `./election` |
| `aih26-t-evolve/` | T-EVOLVE, 128-bit core-SVP parameters | `make election` | `./build/election -nv 1000 -L 8` |

T-EVOLVE's benchmarks (`make`), with `Q=$((2**41 - 111))`:

    ./build/bench_protocol -ballot 4,3,8,1 -d 8 -q $Q -reps 30
    ./build/bench_protocol -only-agg -nv 1000 -L 8 -d 8 -q $Q

## What the programs print

Every election program runs a full election, from the voters to a verified
tally, as a sequence of checks: the honest protocol, then attacks that each
proof must reject. It prints one line per check, ending in `[PASS]` or
`[FAIL]`, then the tally, the sizes and the timings, and exits non-zero if any
check failed. Sizes are in KB of 1000 bytes, as in the paper. T-EVOLVE's `bench_protocol` prints one row per measurement
(median and interquartile range) and appends it to `results/bench.csv`; its
tests are `make test`.

The attacks on the proofs of shuffle themselves, including the swap of CRT
components of ePrint 2025/658, are tested by the shuffle programs, which print
their tests first and then benchmarks: `make CONFIG=-DMSGS=16 shuffle &&
./shuffle` in `abgs23-complete`, `make
CONFIG=-DMSGS=16 ntru_shuffle && ./ntru_shuffle` in `hss24-ntru`, and
`./shuffle test` in `abgst21-ctrsa21` (built by `make`).

Smaller elections: replace `MSGS=1000` (or `-nv 1000`) by 64 or 256. The
build-time constants are compiled in; after changing `CONFIG`, run `make clean`
first. The large proofs may need `ulimit -s unlimited` (`hss24-ntru` does). An election of 1000
votes can take several GB of memory and more than an hour. In `blm25-evmlr`,
casting 1000 ballots takes about 4 hours, so `EVMLR_BALLOT_CACHE=file` writes the
cast ballots to `file` on the first run and reads them on later runs, the board
still verifying every ballot proof. Its ballots are independent of each other,
so the paper's times to cast and to check a ballot come from an election of 64
freshly cast ballots (`MSGS=64`), and the servers' times from 1000 cached
ballots.

Measured on an Intel Xeon Silver 4314 (2.4 GHz, Turbo Boost off), GCC 15.2,
one core per program, vector instructions capped at AVX2. At 1000 voters, as in
the paper:

| Directory | Wall time | Peak memory |
|---|---|---|
| `abgst21-ctrsa21/` | 16 min | 1.2 GB |
| `abgs23-complete/` | 1 h 16 min | 10.5 GB |
| `abgs23-updated/` | 40 min | 2.5 GB |
| `hss24-ntru/` | 42 min | 6.1 GB |
| `blm25-evmlr/` | 2 h 8 min from cached ballots; about 4 h more to cast them | 7.0 GB (7.6 GB while casting) |
| `fpsw25-one-decryptor/` | 1 min 16 s | 0.15 GB |
| `fpsw25-four-trustees/` | 2 min 27 s | 0.39 GB |
| `aih26-t-evolve/` | 6 min 25 s | 1.8 GB |

## Requirements

GCC with C11 and C++17 support (x86-64; the code is built with
`-march=native`), GNU make, GMP and MPFR. LaZer's build also needs CMake (for
its bundled HEXL), `unzip` and `patch`. FLINT 3.1 or later is needed by `abgst21-ctrsa21`,
`abgs23-complete`, `hss24-ntru` and
`fpsw25-four-trustees`; `blm25-evmlr` needs FLINT 3.2 or later. The CCS 2023 and NTRU codebases also need libquadmath
(shipped with GCC) and the MPC header (`libmpc-dev`). SageMath is needed only to
regenerate the LaZer proof parameters or to rerun parameter searches.

## Docker

The `Dockerfile` gives a self-contained environment (Debian, FLINT, the
libraries above) that builds and runs every codebase offline:

    docker build -t pq-evoting-sok .
    docker run --rm -v "$PWD/results:/results" pq-evoting-sok                 # all, 64 voters
    docker run --rm -v "$PWD/results:/results" pq-evoting-sok ./run-all.sh 1000 abgs23-updated

`run-all.sh [VOTERS] [DIRECTORY ...]` builds LaZer, then builds and runs each
election with the commands of the table above, and writes the logs and a
summary to `results/`. Everything is compiled inside the container with
`-march=native` for the host CPU, capped at AVX2 as in the paper's
measurements (`-e AVX2_ONLY=0` lifts the cap); `-e CPU=N` pins the elections
to core N, and `-e EVMLR_BALLOT_CACHE=/results/ballots` keeps blm25-evmlr's
ballots between runs. At 1000 voters, give the container at least 12 GB.
Outside Docker, run `bash run-all.sh`, or first `chmod +x run-all.sh` if you
downloaded the repository as a ZIP, which drops file permissions.

## Directories

- `parameters/README.md`: the scripts that compute the parameters, security levels and sizes of the updated CCS 2023 scheme and of JoC 2025 over MLWE, with their caches and reference outputs.
- `abgst21-ctrsa21/README.md`: the CT-RSA 2021 shuffle, its soundness repair and 128-bit parameters.
- `abgs23-complete/README.md`: the CCS 2023 mix-net, complete protocol with every proof.
- `abgs23-updated/README.md`: the updated CCS 2023 scheme (`improved`), module lattices of degree 256 and LaZer proofs throughout.
- `hss24-ntru/README.md`: the CiC 2024 NTRU mix-net, complete protocol.
- `blm25-evmlr/README.md`: the PKC 2025 decryption mix-net, completed into an election; `SOUNDNESS.md` there specifies the servers' proof system.
- `fpsw25-one-decryptor/README.md` and `cumulative_voting/README.md` there: the JoC 2025 homomorphic tally with the paper's single decryptor.
- `fpsw25-four-trustees/README.md` and `cumulative_voting/README.md` there: the same with four trustees and threshold decryption.
- `aih26-t-evolve/README.md`: T-EVOLVE, the authors' README plus what this copy adds.
- `lazer/README.md`: LaZer's own documentation.
- `lazer-patches/README.md`: the patches that turn upstream LaZer into `lazer/`.
- `paper-runs/README.md`: the logs of the runs behind the paper's phases table, and how each table cell is read from them.
- `literature-review/README.md`: the search queries and the screening data of both rounds of the literature review, and the list of surveyed papers.

## Provenance and licences

Each directory starts from the original authors' code; what we added or
changed is listed in its README. Our additions follow the licence of the
original code, and are under Apache 2.0 where the original code came without
one. In short:

| Directory | Original code | Our additions | Licence of our additions |
|---|---|---|---|
| `lazer/` | LaZer (upstream `b958e24`) | the patches of `lazer-patches/` | MIT, as LaZer (`lazer/LICENSE`) |
| `abgst21-ctrsa21/` | CT-RSA 2021 shuffle | soundness repair, 128-bit parameters, LaZer ballot proofs, `voting` | Apache 2.0 (`LICENSE`); the original code came without a licence |
| `abgs23-complete/` | CCS 2023 shuffle and BGV/BDLOP primitives | soundness repair, ballot, re-encryption and decryption proofs, `voting` | Apache 2.0 (`LICENSE.txt`) |
| `abgs23-updated/` | ring arithmetic and samplers of `abgs23-complete/` | the updated scheme: `improved` and its LaZer proofs | Apache 2.0 (`LICENSE.txt`) |
| `hss24-ntru/` | CiC 2024 NTRU shuffle and primitives | soundness repair, ballot, re-encryption and decryption proofs, `ntru_voting` | Apache 2.0 (`LICENSE.txt`) |
| `blm25-evmlr/` | primitives and proof of shuffle of PKC 2025 | `ZK⋆`, the voters' LaZer proofs, serialization, `evmlr_election` | Apache 2.0 (`LICENSE`) |
| `fpsw25-one-decryptor/` | JoC 2025 homomorphic tallying (NTL) | in-repo arithmetic in place of NFLlib and NTL, serialization, `election` | Apache 2.0 (`LICENSE`); the original code came without a licence |
| `fpsw25-four-trustees/` | as `fpsw25-one-decryptor/` | as `fpsw25-one-decryptor/`, plus threshold decryption by four trustees | Apache 2.0 (`LICENSE`); the original code came without a licence |
| `aih26-t-evolve/` | T-EVOLVE | core-SVP parameter search, 1-of-`L` benchmarks, `election` (see "This copy" in its README) | MIT (`LICENSE`) |
| `parameters/` | — | all | Apache 2.0 (`LICENSE`) |

## Soundness arguments

The repaired proofs of shuffle are argued in `abgs23-complete/SOUNDNESS.md`;
`hss24-ntru/SOUNDNESS.md` gives what differs for the NTRU ring, and argues
the zero knowledge of that codebase's provers. The CT-RSA 2021
repair is argued in `abgst21-ctrsa21/SOUNDNESS.md`, the proof system of the
PKC 2025 servers (ZK⋆, joint decryption and shuffle) in
`blm25-evmlr/SOUNDNESS.md`, and the mixing proof of `improved` in
`abgs23-updated/README.md`.
