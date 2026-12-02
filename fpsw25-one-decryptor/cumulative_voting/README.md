# Cumulative voting with homomorphic tallying (one decryptor)

Ballot proofs for cumulative voting and the end-to-end election of the paper,
with the paper's single decryptor. The ring is `R_q = Z_q[X]/(X^4096 + 1)` with
`q = 4611686018326724609`, implemented in `include/zq.hpp`; GMP is the only
library needed.

## Build and run

The election measured in the paper (1000 voters, one vote for one of 8
candidates):

    make CONFIG="-DMSGS=1000 -DNCAND=8 -DLC=1 -DLS=1 -DMIXERS=0 -DPARTIES=1" election
    ./election

The election size is set in `include/params.hpp`: `NV` voters (alias `MSGS`),
`NC` candidates (alias `NCAND`), at most `LC` votes to one candidate and `LS`
votes per voter. Smaller elections: `-DMSGS=64` or `-DMSGS=256`. The Makefile
does not track `CONFIG`, so run `make clean` (or `make -B`) after changing it.
At the defaults (`LC = 32`) the proofs are large and `ulimit -s unlimited` may
be needed.

Other targets:

    make vericrypt && ./vericrypt   # the ballot proof on its own
    make test     # the decryption proof: its ring, its sampler and the proof
    make oracle   # the decryption proof against the NTL code; needs NTL

## Output

`election` first prints the election size and the ballot proof's size, then one
line per check ending in `[PASS]` or `[FAIL]`:

- every ballot proof is published as bytes and accepted by the board; a proof
  with a byte appended or a response past its bound is refused; a proof moved
  to another voter or election is rejected; a second ballot from one voter is
  refused; ballots over the budget, over `LC` for a candidate, with a vote past
  the last candidate, or changed after their proof are rejected;
- the decrypted tally is the votes cast; the decryption proof is published as
  bytes and verifies; it does not verify for another tally or ciphertext, with
  a byte appended, with challenges of the prover's choosing (even when its
  verification equations hold), or with a long noise row in the shortness proof.

It then prints the tally, the log2 of the tally's noise, the timings (keys,
voting and board check per ballot, decryption and its proof) and the sizes:

    sizes: ballot proof (ciphertext included) ... KiB; decryption proof ... KiB

and ends with `All checks passed: N of N`, exiting non-zero otherwise.

## What we changed

- **Ballot proofs bound to the election and the voter.** `vericrypt` and
  `verify` take a context (the election identifier and voter index); the first
  Fiat-Shamir hash absorbs it with the BGV public key, the commitment key and
  the ciphertext.
- **Votes only in the candidates' coefficients.** The proof shows every
  coefficient in `[0, LC]` and a weighted sum equal to `LS`, weight 1 on the
  candidates' coefficients and `LS + 1` on the rest; the paper's plain sum of
  all coefficients left the others free.
- **Proof of correct decryption** (`../verifiable-decryption-BGV`) with
  Fiat-Shamir challenges, recomputed by the verifier, every row of the
  shortness proof checked, and the statement of the
  shortness proof rebuilt by the verifier from the public commitments. It is
  reimplemented without NTL in `src/verdec_bridge.cpp` (ring in
  `include/zq62.hpp`), with the same transcripts and encoding, so proofs from
  either implementation verify under the other. Its masks were rounded
  continuous Gaussians and the coins of its rejection sampling came from
  `rand()`; they now come from an exact discrete Gaussian sampler
  (`include/dgauss.hpp`) and SHAKE256.
- **Serialization.** The board decodes each ballot proof (`proof_encode`,
  `proof_decode` in `src/vericrypt.cpp`) and the decryption proof is checked as
  read back from its encoding (`encode`, `decode` in `src/verdec_bridge.cpp`).
- NFLlib and NTL are replaced by in-repo arithmetic.
- **Speed-ups**, with every proof and transcript unchanged: the Galois
  automorphisms of the ballot proof, which zeroed and added a whole polynomial
  for every coefficient, are applied as signed permutations, and in the NTT
  domain where possible; serialization reads and writes bytes instead of bits;
  the prover no longer samples masks it then overwrites.

## Known limitations

- One party decrypts the tally with the whole key.
- Academic proof of concept; it has not received code review and is not for
  production use.
