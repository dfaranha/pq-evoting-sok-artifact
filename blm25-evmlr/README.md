# Efficient Verifiable Mixnets from Lattices, Revisited (PKC 2025), complete protocol

An implementation of the paper "Efficient Verifiable Mixnets from Lattices,
Revisited" by Jonathan Bootle, Vadim Lyubashevsky and Antonio Merino-Gallardo,
PKC 2025 (ePrint 2025/658): a decryption mix-net over `R_q = Z_q[x]/(x^512 + 1)`,
`q = 3109`, in which each ballot is `k` nested layers of hybrid encryption
(MLPKE for a seed, one-time symmetric encryption for the payload), and each mix
server removes its layer, shuffles, and proves both.

The paper gives only size estimates. This directory builds on an existing
implementation of its primitives and proof of shuffle, and completes it into
`evmlr_election`, an election from the voters to a verified tally: each voter casts a `k`-layer ballot with a
LaZer proof of correct encryption, the board checks every proof, then each of
the `k` mix servers in turn decrypts its layer, shuffles, and publishes the
outputs with one zero-knowledge proof of shuffle and correct decryption, which
is verified before the next server runs; the last outputs are the votes. The
servers decrypt, so there are no trustees. The measured program is
`evmlr_election.bin`.

The parameters are the paper's. Under core-SVP (lattice estimator), the
encryption gives 173 bits, set by its MLWR layer (the rounding `round(H s)`),
and 244 bits for its MLWE encryption.

## Build and run

Requirements: GCC, GMP, MPFR, FLINT 3.2 or later, and CMake and `unzip` for
LaZer's HEXL; an x86-64 processor with AES-NI and AVX2. The first build
compiles LaZer from `../lazer`.

    make evmlr_election.bin CONFIG="-DMSGS=1000 -DNCAND=8 -DMIXERS=4 -DPARTIES=0"
    ./evmlr_election.bin

`MSGS` is the number of voters (25 by default), `NCAND` the number of
candidates (8 by default), `MIXERS` the number of mix servers (2 to 4, 3 by
default: the voter's proof has parameters for those) and `PARTIES` must be 0.
For a smaller election use `-DMSGS=64` or `-DMSGS=256`. The objects do not
track `CONFIG`: run `make clean` after changing it. LaZer's prover runs on a
thread of its own with a 1 GB stack, so the stack limit need not be raised.
`make election CONFIG=...` builds and runs in one step.

Casting dominates: about 15 s a ballot at four servers, so about 4 hours for
1000 ballots. With `EVMLR_BALLOT_CACHE=file ./evmlr_election.bin`, the first
run sets the election up from a fresh seed and writes the seed, the casting
time and every ballot and voter proof to `file`; later runs replay the setup
from that seed (the same keys and election identifier) and read the ballots
instead of casting them, reporting the casting time measured when the file was
made. Everything after casting runs as without the cache, the board's check of
every ballot proof included. A file made for another size is refused. Peak
memory is about 7 GB at 1000 voters.

`make test` builds the component binaries (`evmlr_<name>.bin` for `mlpke`,
`commit`, `otse`, `hpke`, `shuffle`, `voting`, `ballot`, `zk`, `zk_proof` and
`user_proof`) and runs their tests; `make bench` runs their benchmarks. The voting test runs at three
servers, where a voter's proof needs about 2 GB.

## Output

`evmlr_election.bin` prints one line per check ending in `[PASS]` or `[FAIL]`:
every ballot read back from its published bytes, every ballot proof accepted by
the board, every server's proof verified from its published bytes, every output
a valid vote, the tally equal to the votes cast; and the attacks (a ballot
changed after its proof, a ballot copied under another voter's ID, a server
that changes an output or replaces a ballot by a copy of another, a server
publication with a byte appended). It then prints

    <n> voters, <c> candidates, <k> servers; tally: ...
    timing, wall clock: setup ...; casting ..., ... ms per ballot; board check ..., ... ms per ballot
    sizes: ballot ... KiB and its proof ... KiB on average; per server, outputs and proof, KiB per ballot: ...
    timing, server <j>: mix ... s (decryption ... Gcycles, proof ... Gcycles), verify ... s

Sizes are measured on the serialized data. The program exits non-zero if any
check failed.

## What we changed

- **Proofs at a modulus above `q`.** The original linear and binary proofs
  worked modulo `q = 3109`, where the vector their extractor recovers is longer
  than `q` and MSIS is trivial. They are replaced by `ZK⋆`
  (`evmlr_zk_proof.c`, specified in `SOUNDNESS.md`), an LNP22-style proof
  that lifts the statement to `p = 2^52 - 395` with a carry; its parameters
  cover up to 1000 messages, and prover and verifier refuse a statement they
  do not cover.
- **One statement per server**: the proof of shuffle (Protocol 1) and the
  proof of correct decryption of Section 3.3, which the original code did not
  have, share the committed pad bits in one `ZK⋆` proof.
- **Voter's proof of correct encryption** (`evmlr_user_proof.c`): one LaZer
  linear proof across all layers of a ballot, mod `64 q`, which also shows the
  vote is `X^j` with `j < NCAND`, bound to the election and the voter, at a
  root Hermite factor of 1.0036 (parameters in `lazer/`, see
  `lazer/README.md`). It replaces the original per-layer proofs mod `q`,
  which were checked only after decryption. LaZer's prover and verifier state is set up once per
  election rather than per ballot.
- **Serialization** of ballots and of each server's publication; the verifier
  builds each server's statement from the previous list and the published
  bytes alone, and the next server takes the outputs as read.
- **Hashing and sampling**: transcripts hashed injectively and the shuffle's
  challenges bound to the public matrices; public matrices and secrets drawn
  uniformly from the operating system rather than from FLINT's test
  generator; SHA-256's length bookkeeping fixed for inputs over 512 MB.
- **Speed**: multiplication in `R_q` through CRT, an AVX2 NTT for `ZK⋆`,
  and the products the shuffle statement shares across columns computed once;
  the LaZer prover and verifier of the voter's proof set up once for the
  election (its statement matrix depends only on the servers' keys and the
  candidates) instead of for every ballot; the proof's codec reads and writes
  words instead of bits.
- **The election driver** (`evmlr_election.c`) with its attacks and the
  ballot cache.

## Known limitations

- The voter's proof has parameters for 2 to 4 servers, and `ZK⋆`'s for up to
  1000 ballots.
- Academic proof of concept; it has not received code review and is not for
  production use.
