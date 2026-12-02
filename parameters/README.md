# Parameter scripts

The scripts that compute the parameters, security levels and sizes of the
paper's updated schemes. Both run in under a second from their caches,
without Sage or the lattice estimator:

    python3 params.sage                                   # updated CCS 2023 scheme, both server-proof stacks
    python3 params.sage --proofs lnp --no-return-codes    # the stack the implementation (../abgs23-updated) uses
    python3 cybernetica_params.sage --voters 1000 --candidates 8   # JoC 2025 with MLWE (variant A)

| Script | Scheme | Reference output in `results/` |
|---|---|---|
| `params.sage` | updated CCS 2023 mix-net: MLWE, flooding analysed with adaptive hints, LNP and batched LaBRADOR stacks | `params.md` (default), `params_no_rc.md` (`--no-return-codes`), `params_t2.txt`, `params_t3.txt` (`--threshold 2`, `3`), `params_1e6.txt`, `params_1e7.txt` (`--voters 1000000`, `10000000`), `params_no_hints.txt` (`--no-hints`: trustees that decrypt in an MPC publishing no partial decryption); each also lists the security of the ranks it rejects |
| `cybernetica_params.sage` | JoC 2025 homomorphic tallying over MLWE, keeping the key ceremony | `cybernetica_1000.md` (`--voters 1000 --candidates 8`), `cybernetica_2e20.md` (default: 2^20 voters, 2 candidates) |

`--report FILE` writes a Markdown report; `--help` lists the options (number
of voters, servers, threshold, rounding, proof stack, security target).

## Caches, estimator and LaZer

- `estimates_cache.json` and `cybernetica_cache.json` hold every
  lattice-estimator result (core-SVP, `LWE.estimate.rough`) and LaZer proof
  size the reference outputs need, keyed by their inputs.
- For other inputs, run the scripts with Sage (`sage -python ...`) and the
  lattice estimator (https://github.com/malb/lattice-estimator, commit
  `f31b86f`) checked out as `./lattice-estimator`; new results are added to the
  cache. Without Sage, `./sage_shim` stands in for the few Sage functions the
  scripts use, but only cached estimates are available.
- LaZer proof sizes come from LaZer's `lin-codegen.sage` at a root Hermite factor
  of 1.0036 (`--delta`; LaZer's own default 1.0044 gives about 101 bits), found in `$LAZER`
  (default `../lazer`).

## Noise drowning

The paper's comparison says noise drowning, the technique of the CCS 2023
scheme, would need `q >= 2^59` at the parameters of the updated scheme. It is
not computed by `params.sage`, which implements flooding analysed with adaptive
hints instead. With drowning, each trustee's partial decryption carries noise
2^40 times the largest coefficient of the term it hides,
`h = <e_j, r2> - <s_j, r1> + r0`, and the four trustees' noise must fit, with
the decryption error `2KR + R`, below `q/4`:

    q >= 4 (2KR + R + 4 * 2^40 * |h|_inf)

The bound depends on how `|h|_inf` is estimated, and 2^59 lies within the range:

| `|h|_inf` from | widths | `|h|_inf` | `q` |
|---|---|---|---|
| Gaussian tail (`2^-128` over the 256 coefficients) | smallest that drowning allows: `sigma_s = 2 sigma_t`, `sigma_r = sqrt(2) sigma_t` | about `2^13.6` | `>= 2^57.6` |
| Gaussian tail | those of `results/params.md` (`sigma_s = 107.4`, set by the hint analysis) | about `2^17.6` | `>= 2^61.6` |
| worst case, `||(s_j, e_j)|| ||r||` | either | `2^18.4` to `2^22.4` | `>= 2^62` to `2^66` |

Every row is far above the `q ~ 2^36` of flooding with adaptive hints.
