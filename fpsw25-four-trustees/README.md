# voting-from-lattices, four trustees

An implementation of the paper "Lattice-Based Zero-Knowledge Proofs in Action:
Applications to Electronic Voting", Journal of Cryptology (Topical Collection
on Modern Zero-Knowledge Protocols), 2025.

This directory is **our variant** of the paper's homomorphic-tallying scheme:
the tally is decrypted by four trustees with threshold decryption instead of
the paper's single decryptor. The paper keeps one decryptor because
distributed decryption adds bits to the modulus; this variant measures those
bits, with the trustees' decryption done as in the CCS 2023 mix-net
(`../abgs23-complete`), so that the schemes are compared like for like. The
voters' side is that of `../fpsw25-one-decryptor`, with the same fixes. The
measured program is `cumulative_voting/election`.

## Layout

- `cumulative_voting/`: ballot proofs, the trustees' threshold decryption
  (`trustees/`) and the end-to-end `election`. Its README has the details.
- `verifiable-decryption-BGV/`: the paper's single-decryptor proof of
  decryption, kept (NTL reference); the election does not run it.
- `smile/`: the paper's generic ballot proof, not used by the election.

## Build and run

Requirements: GCC with C++17, GMP (`gmpxx`) and FLINT 3.1 or later (for the
trustees' bound proof). No LaZer.

    cd cumulative_voting
    make CONFIG="-DMSGS=1000 -DNCAND=8 -DLC=1 -DLS=1 -DMIXERS=0 -DPARTIES=4" election
    ./election

The knobs are those of `../fpsw25-one-decryptor`, except that `PARTIES` must be
4. For a smaller election use `-DMSGS=64` or `-DMSGS=256`, and run `make clean`
before building with another `CONFIG` (the voters' objects do not track it).
`election` prints one line per check ending in `[PASS]` or `[FAIL]`, then the
tally, sizes and timings, and ends with `All checks passed: N of N`.

## What differs from the paper

- **Threshold decryption by four trustees** (dealer-shared key, commitments to
  the shares, partial decryptions with drowning noise, a linear proof and an
  exact bound proof per trustee); see `cumulative_voting/README.md`.
- **`q = 2^88 - 25 * 2^16 + 1`** instead of the paper's 62-bit prime, the
  modulus of `../abgs23-complete`, which leaves room for the drowning noise
  under the same worst-case bound. BGV at `N = 4096` is then about 125 bits
  under core-SVP. The ballot proof is unchanged, with its uniform elements
  published at 88 bits.
- The fixes of `../fpsw25-one-decryptor` (ballot proofs bound to the election
  and voter, votes only in the candidates' coefficients, in-repo arithmetic,
  serialization).

## Known limitations

- BGV is about 125 bits under core-SVP at this modulus, slightly below the
  128-bit target of the other codebases.
- The trustees' key is dealt by a trusted dealer.
- Academic proof of concept; it has not received code review and is not for
  production use.
