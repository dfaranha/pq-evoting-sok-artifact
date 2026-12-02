# Parameter scripts

The scripts that compute the parameters, security levels and sizes of the
paper's updated schemes. Both run in under a second from their caches,
without Sage or the lattice estimator:

    python3 params.sage                                   # updated CCS 2023 scheme, both server-proof stacks
    python3 params.sage --proofs lnp --no-return-codes    # the stack the implementation (../abgs23-updated) uses
    python3 cybernetica_params.sage --voters 1000 --candidates 8   # JoC 2025 with MLWE (variant A)

| Script | Scheme | Reference output in `results/` |
|---|---|---|
| `params.sage` | updated CCS 2023 mix-net: MLWE, flooding analysed with adaptive hints, LNP and batched LaBRADOR stacks | `params.md` (default), `params_no_rc.md` (`--no-return-codes`), `params_t2.txt`, `params_t3.txt` (`--threshold 2`, `3`), `params_1e6.txt`, `params_1e7.txt` (`--voters 1000000`, `10000000`); each also lists the security of the ranks it rejects |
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
