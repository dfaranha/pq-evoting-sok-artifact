# The paper's runs

The logs of the runs behind the paper's phases table (1000 voters, 8
candidates), from the code in this artifact: for each directory `DIR`,
`DIR.build.log` (the build) and `DIR.log` (the election, followed by the
output of `/usr/bin/time -v`). Every check passed in every run.

**Setup.** Intel Xeon Silver 4314 (2.4 GHz, Turbo Boost off), Linux, GCC 15.2,
FLINT 3.6. All jobs ran at the same time, one per physical core (pinned with
`taskset`, the sibling hyperthread idle). Vector instructions were capped at
AVX2 as in `run-all.sh`: compiler wrappers appended `-mno-avx512f
-DBLAKE3_NO_AVX512` (so the flag does not appear in the build logs), and
`HEXL_DISABLE_AVX512DQ`, `GLIBC_TUNABLES` and `OPENSSL_ia32cap` were set as in
`run-all.sh`. The build commands are those of the top README. To reproduce:

    ./run-all.sh 1000                                  # or one DIRECTORY at a time, with CPU=N

`blm25-evmlr` ran twice: `blm25-evmlr-64` cast 64 fresh ballots (the ballot
column: casting and checking one ballot); `blm25-evmlr-1000` read 1000 ballots
from a cache (`EVMLR_BALLOT_CACHE`), so the casting time it prints is the one
recorded when the cache was made and is not used; its board still verified
every ballot, and the board's time per ballot is taken from it.

## From the logs to the table

The programs print sizes in KiB, except where they print bytes or KB; the
table gives KB (1 KiB = 1.024 KB). Times are per ballot, in milliseconds;
once-per-election times are divided by the 1000 votes. "Per vote" is the
ballot plus, for each of the 4 servers and 4 trustees, its share per ballot.

| Row | Ballot (KB, prove, verify) | Shuffle, each server (KB, prove, verify) | Decryption, each trustee (KB, prove, verify) |
|---|---|---|---|
| `abgst21-ctrsa21` | validity proof + published ballot (KiB); `casting`, `board check` | `shuffle proof` bytes / 1000; `shuffle prove`, `verify` s / 1000 | `authority opens the ballots` (prove) |
| `abgs23-complete` | ballot proof + ballot ciphertext (KiB); `voting`, `board check` | `in all` per mix server and ballot (KiB); sum of the two `per mix server` prove and verify lines, s / 1000 | share + proof (KiB); `per trustee` lines |
| `abgs23-updated` | `ballot` (KB); `cast`, `board check` | proof + ciphertext (KB); mean over the 4 mixers of `prove` and `verify` per ballot | `per ballot` (KB); mean over the 4 trustees of `prove` and `verify` per ballot |
| `hss24-ntru` | as `abgs23-complete` | as `abgs23-complete` | as `abgs23-complete` |
| `blm25-evmlr` | ballot + its proof (KiB); `casting` from `-64`, `board check` from `-1000` | `outputs and proof` (KiB); range of `mix` and mean of `verify`, s / 1000, from `-1000` | in the shuffle |
| `fpsw25-one-decryptor` | `ballot proof` (KiB); `voting`, `board check` | — | `decryption proof` (KiB) / 1000; `its proof` prove and verify / 1000 |
| `fpsw25-four-trustees` | `ballot proof` (KiB); `voting`, `board check` | — | `in all` per trustee (KiB) / 1000; `per trustee, mean` / 1000 |
| `aih26-t-evolve` | `sizes, per ballot` (KiB); `cast`, `board` | — | `per ballot` per authority (KiB); round 1 + round 2 of the aggregation / 1000 (prove), `VerAgg` / 1000 (verify) |

Wall time and peak memory, as in the top README, are the `Elapsed (wall
clock)` and `Maximum resident set size` lines.
