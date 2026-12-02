# Patches to LaZer

These 20 patches apply in order to LaZer `main` as of the paper's submission
(upstream commit `b958e24`); applied, they give exactly the tree in `../lazer`,
which every codebase of this artifact builds against.

    git am lazer-patches/*.patch          # in a git checkout of LaZer at b958e24
    # or, in a plain copy of that tree:
    for p in lazer-patches/*.patch; do git apply "$p"; done

| # | Title | Kind | Summary |
|---|---|---|---|
| 0001 | Remove an unused matrix allocation in the Schwartz-Zippel accumulation | performance | Drops a dense matrix that the z3/z4 accumulation allocated but no longer used, roughly halving those functions' peak memory on large statements. |
| 0002 | Use a 64-bit remainder in the CRT reduction when the high word is zero | performance | Replaces a 128-bit remainder by a 64-bit one in the CRT conversions when the high word is zero (always, for single-limb moduli). |
| 0003 | lnp-tbox: fix proofs without the approximate infinity-norm part, a leak, and speed-ups | correctness | Fixes three indexing and initialisation errors of the toolbox when there is no approximate infinity-norm part, frees a scratch vector leaked on every proof, and speeds up the norm and binary statements; proofs otherwise unchanged. |
| 0004 | Configure HEXL so that it builds with CMake 4 and lands in lib64 | build | Lets the bundled HEXL configure under CMake 4 and installs it into `lib64`, where the link lines look. |
| 0005 | int_mod: drop leading zero limbs of the modulus before mpn_sec_div_r | correctness | Strips zero top limbs of the divisor before `mpn_sec_div_r`, whose result was otherwise undefined (some multi-limb parameter sets failed to verify depending on the build). |
| 0006 | lnp-tbox: scan Ps and Es for zeros once per proof, skip them in z3/z4 and the automorphisms | performance | Caches the nonzero pattern of the sparse selection matrices once per proof and skips zero entries; proofs are bit for bit the same. |
| 0007 | lnp-tbox: do not copy uninitialised stack into z3/z4 of the proof | security | When a proof has no exact-norm (or no approximate infinity-norm) part, the unused `z3` (`z4`) field was filled from an uninitialised stack buffer; it is now set to zero. The verifier ignores these fields in that case, so proofs verify as before. |
| 0008 | lnp-tbox-codegen: let the parameter file set the target root Hermite factor | interface | A parameter file may set `DELTA_TARGET`; without it the target stays 1.0044. |
| 0009 | lin-proofs: free tmp_polyvec in __lnp_tbox_compute_z34 | correctness | Frees, in the linear-proof front end's copy of the toolbox prover, the scratch vector that patch 0003 frees in `lnp-tbox.c` (a memory leak per proof). |
| 0010 | lin-codegen: take the centred bound as floor(mod/2) | correctness | The centred coefficient bound is `floor(mod/2)`, correct for even moduli too; unchanged for odd moduli. |
| 0011 | codegen: pad pinv, inv2 and inv4 to the modulus's limbs | correctness | Emits these constants at the proof modulus's limb count, avoiding an out-of-bounds read for moduli just above 2^64. |
| 0012 | codegen: one spare bit in q's top limb | correctness | Gives a 64-bit (or 128-bit) `q` an extra limb so carry-free additions stay in range, and keeps `int_mod`'s one-limb path unsigned; output unchanged for other moduli. |
| 0013 | lnp-tbox, lin-proofs: per-repetition challenges for the evaluation equations | security | Each repetition of the evaluation equations now draws its own challenges, derived from the seed and the repetition index; repetition 0 keeps the caller's seed, so proofs with `lambda = 2` are byte for byte the same. |
| 0014 | Makefile: unzip -o for the bundled Falcon and HEXL | build | Rebuilds no longer stop at `unzip`'s overwrite prompt. |
| 0015 | codegen, int_binexp: refuse exact l2 bounds with B^2 >= 2^d | correctness | The code generator refuses an exact l2 bound whose square does not fit in one ring element, and `int_binexp` no longer writes past the element; valid bounds are unchanged. |
| 0016 | lin-proofs, lnp-tbox: retry toolbox proofs that fail the verifier's bounds | correctness | An honest proof failed verification with probability up to about 2^-3, unreported (6 of 60 honest proofs in a test, 0 of 200 after the patch). The provers check the norm bounds an honest proof can fail and redo the proof with derived coins until it passes (up to 128 attempts); `lnp_tbox_prove` returns whether it succeeded. A proof that passes at once is unchanged. |
| 0017 | lnp-tbox: size the accumulation scratch matrices by their content | performance | Sizes the sparse scratch matrices of the Schwartz-Zippel accumulation by their actual content instead of the full triangle; proofs unchanged. |
| 0018 | lin-proofs, lnp: return the prover's status | interface | `lin_prover_prove`, `lin_prover_prove_ctx` and `lnp_prover_prove` return 1 if the proof passes the verifier's norm checks and 0 if the prover gave up; the Python wrapper raises an error on 0. |
| 0019 | grandom: sample the coefficients of a vector independently for log2o >= 24 | security | For standard deviations of 2^24 and above, the coefficients of a sampled vector are now drawn from one RNG stream, as for smaller widths, so they are independent and follow the Gaussian distribution the analysis assumes; single samples are unchanged. |
| 0020 | lin-proofs: absorb the statement matrix into the statement hash once | performance | Keeps the hash state after the fixed statement matrix and absorbs only the per-proof part; the hashed bytes, and so the proofs, are unchanged. |
