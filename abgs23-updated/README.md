# Lattice-based verifiable mix-net (CCS 2023), updated scheme

The updated version of the mix-net of "Verifiable Mix-Nets and Distributed
Decryption for Voting from Lattice-Based Assumptions" (Aranha, Baum, Gjøsteen
and Silde, ACM CCS 2023) that this artifact's paper measures: module lattices of degree 256
instead of BGV at degree 4096, a key generated without a dealer, and every
proof made with LaZer. The measured program is **`improved`** (source in
`src/improved/` and `include/improved/`).

The other binaries (`voting`, `shuffle`, `bdlop`, `bgv`, `pismall`, `pibnd`)
are the complete protocol of `../abgs23-complete` with the trustees' noise
drowning replaced by Gaussian flooding (`q` of 61 bits); the paper does not
measure them. They build and run as described in `../abgs23-complete/README.md`,
whose SOUNDNESS.md covers their proof of shuffle (here at the 61-bit `q`, with
three passes and three repetitions per linear proof instead of two).

## Build and run

Requirements: GCC, GMP, MPFR, libquadmath, and CMake for LaZer's HEXL. The
first build of `improved` builds LaZer from `../lazer`. `improved` needs
neither FLINT nor BLAKE3.

    make CONFIG="-DMSGS=1000 -DNCAND=8" improved
    ./improved

`MSGS` is the number of voters (64 by default) and `NCAND` the number of
candidates (8 by default, at most 255). There are always 4 mix servers and 4
trustees. For a smaller election use `-DMSGS=64` or `-DMSGS=256`. The Makefile
records `CONFIG` and rebuilds the objects when it changes. At 1000 voters the
run takes about an hour on one core and about 2.5 GB of memory; the mixing
proofs dominate.

## Output

`improved` prints `** Tests of the improved scheme`, then 42 checks, each
ending in `[PASS]` or `[FAIL]`: arithmetic in `R_q`; key generation, casting,
mixing by 4 servers and threshold decryption by 4 trustees, each read from
bytes and verified, then attacked (proofs moved to another party, batch or
election, changed or replaced data, witnesses past their bounds, the
CRT-component swap of ePrint 2025/658, trailing bytes). It then prints the
tally and `timing` and `sizes` lines for the ballot (ciphertext plus proof),
the key proof per trustee, the partial decryption and its proof per ballot and
trustee, and the list and its proof per ballot and mixer; a line comparing the
mixing proof with the scheme description's estimate (11.11 KB per ballot per
mixer, for the re-encryption proof alone at LaZer's default security); peak
memory; and the decryption noise against `q/4`. It exits non-zero if any check
failed.

## Parameters

| | |
|---|---|
| ring, rank | `N = 256`, `k = 7` (MLWE dimension 1792) |
| `q` | 78029075837 (about 2^36.18), `q = 5 mod 8` |
| key, randomness, flooding | `sigma_s = 107.07` (shares `sigma_s / 2`), `sigma_r = 4.73`, `sigma_f = 2^27.43` |
| bounds | `R1 = 376.53`, `R = 5 R1`, `K = 6781.9`, `B_E = 26.99 sigma_f` |
| correctness | `2KR + R + 4 B_E <= q/4` (checked at compile time) |
| security | 155.3 bits core-SVP (key, randomness, virtual shares), 161.5 (fresh ciphertext) |
| LaZer proofs | root Hermite factor 1.0036 (above 128 bits core-SVP), not LaZer's default 1.0044 (about 102) |

## Design, and what differs from the scheme's description

- **Key generation without a dealer**: each trustee commits to `H(b_j)`, then
  publishes `b_j = A s_j + e_j` with a LaZer proof that `(s_j, e_j)` is short.
- **Ballots**: one LaZer proof per ballot, of exact l2 bounds on the
  randomness and a one-hot vote (bit `j` of `m` for candidate `j`, or blank),
  bound to the election and the voter.
- **Mixing** uses LaZer's LNP toolbox directly (`src/improved/mixlnp.c`),
  since the grand-product argument needs products of committed values and a
  compression that mixes the two CRT components of `R_q`, which linear proofs
  over `R_q` cannot express. One product argument over a field of size `q^64`
  replaces the seven repetitions over `Z_q` of the scheme's description (see
  below); re-encryption randomness is bounded by exact l2 proofs rather than
  bit decompositions.
- **Batches**: mixing proofs cover 16 ballots each (the toolbox's memory grows
  with the square of the batch), decryption proofs 64; a partial last batch is
  padded and costs a full proof.
- **Threshold decryption with flooding**: each trustee's noise `E'` is drawn
  from a PRF keyed per trustee, so a ciphertext decrypted twice gets the same
  share, and is proven below `B_E` in exact l2. Because `B_E^2 > 2^64`, the
  decryption proof uses a 128-bit proof-ring degree in `lazer/improved_dec.py`.
- **Prover status checked**: LaZer's proofs are not always complete on a
  single attempt; the patched LaZer in `../lazer` makes the proof again until
  it passes the verifier's bounds and returns whether it succeeded. Every
  prover here (key, ballot, decryption and mixing) checks that status and
  rejects a proof that failed or is longer than the codegen's size, so no
  proof that would not verify is published.
- No signatures and no return codes, as in the other codebases.

LaZer parameters are generated from `lazer/improved_{key,ballot,dec}.py` by
LaZer's `lin-codegen.sage`, and `lazer/improved_mix.py` by the local copy of
the toolbox code generator in `lazer/codegen/` (run from that directory),
which pins the proof modulus to `Q = q q'` with a 16-bit prime `q'`.

## Mixing proof: design and soundness

Mixer `t` publishes `L_t = (c'_i)`, `c'_i = c_pi(i) + Enc_0(r'_i)`. Each
ciphertext, viewed as 16 elements `C_k` of `R_q^(128) = Z_q[Y]/(Y^128 + 1)`,
is compressed to `comp(c) = sum_k gamma_k C_k + delta_k sigma(C_k)`, where the
automorphism `sigma` swaps the two fields `F_{q^64}` that `R_q^(128)` splits
into. The mixer first commits to the randomness of each batch (`tA1_b`), then
the challenges `(gamma, delta, rho)` are hashed from both lists and every
`tA1_b`. The running products `P_i = P_(i-1) (rho - comp(c''_i))`, with
`c''_i = c'_i - Enc_0(r'_i)`, are proven batch by batch, consecutive batches
linked by BDLOP commitments `C_b` to `P_(bB)`; the first starts at 1 and the
last must equal `prod_j (rho - comp(c_j))`, which the verifier computes.

Soundness: LaZer's knowledge soundness per batch (error `2^-127`) extracts the
`r'_i` and products; the `r'_i` are fixed by `tA1_b` before the challenges;
the boundary commitments are binding (a short MSIS solution otherwise), so the
chain gives equal products in `F_{q^64}`; by Schwartz-Zippel over the
compression coefficients and `rho`, the multisets `{c_j}` and `{c''_i}` agree
except with probability about `n / q^64`. The `P_(bB)` are never published in
the clear. This argument has not been peer reviewed.

## Known limitations

- Mixing dominates time and memory: a batch proof holds dense norm-selection
  matrices, which is why batches are 16 ballots, and batch sizes trade proof
  size against memory.
- Academic proof of concept; it has not received code review and is not for
  production use.
