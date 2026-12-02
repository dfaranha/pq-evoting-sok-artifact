# The paper's runs

The logs of the runs behind the paper's phases table (1000 voters, 8
candidates), from the code in this artifact, named as `run-all.sh` names them:
for each directory `DIR`, `DIR-1000.build.log` (the build) and `DIR-1000.log`
(the election, followed by the output of `/usr/bin/time -v`). Every check
passed in every run. The programs print sizes in KB of 1000 bytes, as in the
paper.

**Setup.** Intel Xeon Silver 4314 (2.4 GHz, Turbo Boost off), Linux, GCC 15.2,
FLINT 3.6. The jobs ran at the same time, one per physical core (pinned with
`taskset`, the sibling hyperthread idle). Vector instructions were capped at
AVX2 as in the `Dockerfile` and `run-all.sh`: compiler wrappers appended `-mno-avx512f
-DBLAKE3_NO_AVX512` (so the flag does not appear in the build logs), and
`HEXL_DISABLE_AVX512DQ`, `GLIBC_TUNABLES` and `OPENSSL_ia32cap` were set as
`run-all.sh` sets them. The build commands are those of the top README. To reproduce:

    ./run-all.sh 1000                                  # or one DIRECTORY at a time, with CPU=N

`blm25-evmlr` ran twice: `blm25-evmlr-64` cast 64 fresh ballots (the ballot
column: casting and checking one ballot); `blm25-evmlr-1000` read 1000 ballots
from a cache (`EVMLR_BALLOT_CACHE`), so the casting time it prints is the one
recorded when the cache was made and is not used; its board still verified
every ballot, and the board's time per ballot and the servers' figures are
taken from it.

**Provers with rejection sampling.** A prover that restarts on rejection takes
a time that depends on its number of attempts, and varies from run to run:

- `fpsw25-one-decryptor` has a single proof of decryption per election. It took
  1.0 to 7.9 s over 20 elections (median 1.9 s); the log is the election
  closest to the median.
- `abgs23-complete`: each trustee's proof of decryption took 79 to 108 ms per
  ballot over three elections; the log is the last of them.
- `blm25-evmlr-1000`: the servers' mix and proof took 51 to 83 ms per ballot in
  two elections and up to 168 ms for one server in a third; the log is the
  last election.

Everything else agreed within about 2% between runs.

## From the logs to the table

Times are per ballot, in milliseconds; once-per-election times are divided by
the 1000 votes. "Per vote" is the ballot plus, for each of the 4 servers and 4
trustees, its share per ballot, plus the published key material (key shares and
their commitments or proofs) divided by the 1000 votes; T-EVOLVE's per-voter keys
are setup and are not counted. Sizes that the table gives as a sum (a ballot
and its proof, a share and its proof) are the sum of the printed parts.

| Row | Ballot (KB, prove, verify) | Shuffle, each server (KB, prove, verify) | Decryption, each trustee (KB, prove, verify) |
|---|---|---|---|
| `abgst21-ctrsa21` | validity proof + published ballot; `casting`, `board check` | `shuffle proof ... per vote`; `shuffle prove`, `verify` s / 1000 | `authority opens the ballots` (prove) |
| `abgs23-complete` | ballot proof + ballot ciphertext; `voting`, `board check` | `in all` per mix server and ballot; sum of the two `per mix server` prove and verify lines, s / 1000 | share + proof; `per trustee` lines |
| `abgs23-updated` | `ballot`; `cast`, `board check` | proof + ciphertext; mean over the 4 mixers of `prove` and `verify` per ballot | `per ballot`; mean over the 4 trustees of `prove` and `verify` per ballot |
| `hss24-ntru` | as `abgs23-complete` | as `abgs23-complete` | as `abgs23-complete` |
| `blm25-evmlr` | ballot + its proof; `casting` from `-64`, `board check` from `-1000` | `outputs and proof`; range of `mix` and mean of `verify`, s / 1000, from `-1000` | in the shuffle |
| `fpsw25-one-decryptor` | `ballot proof`; `voting`, `board check` | — | `decryption proof` / 1000; `its proof` prove and verify / 1000 |
| `fpsw25-four-trustees` | `ballot proof`; `voting`, `board check` | — | `in all` per trustee / 1000; `per trustee, mean` / 1000 |
| `aih26-t-evolve` | `sizes, per ballot`; `cast`, `board` | — | `per ballot` per authority; round 1 + round 2 of the aggregation / 1000 (prove), `VerAgg` / 1000 (verify) |

Wall time and peak memory, as in the top README, are the `Elapsed (wall
clock)` and `Maximum resident set size` lines (in KiB; the README gives GB of
10^9 bytes).
