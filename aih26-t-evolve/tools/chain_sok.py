#!/usr/bin/env python3
"""Parameter chain of T-EVOLVE at the SoK's sizes and cost model.

As tools/chain.py, with three differences: both M-LWE (hiding) and M-SIS (binding) are
estimated under core-SVP (RC.ADPS16, classical), the cost model of the SoK's other codebases,
instead of MATZOV; the configuration is the SoK's, N_V = 1000 voters with 1-of-8 ballots
(L = 8, w = 1), n = 4, t = 3; and d goes up to 12. With "calib" as first argument it only
re-estimates the paper's set for 10^4 voters (d = 7, q = 2^42 - 143, L = 1), whose core-SVP
figures the paper gives as 110.7 / 116.8 (results/quantum_models/), to check the estimator.

usage: python3 tools/chain_sok.py (from the repository root, with Sage and the estimator importable) [calib | out.jsonl] [logQ]
"""
import json, math, sys, time

# chain.py reads its output file, mode and logQ from sys.argv when imported; give it none of
# ours, and set the mode explicitly: the signed second challenge, as the implementation uses.
_argv, sys.argv = sys.argv, ["chain.py"]
import chain
sys.argv = _argv
chain.MODE = "signed"
from chain import report, prime_below, prime_above, rop_bits, N
from sage.all import log, oo
from estimator import LWE, SIS, ND, RC

TARGET = 128
DENY = ("arora-gb", "bkw")


def estimate(d, L, q, beta):
    t0 = time.time()
    lwe = LWE.estimate(LWE.Parameters(n=d * N, q=q, Xs=ND.DiscreteGaussian(1.0), Xe=ND.DiscreteGaussian(1.0), m=(d + L) * N),
                       red_cost_model=RC.ADPS16, deny_list=DENY, quiet=True)
    if beta >= q:
        sis_bits = {"trivial (beta >= q)": 0.0}
    else:
        sis = SIS.estimate(SIS.Parameters(n=d * N, q=q, length_bound=beta, m=(2 * d + L) * N, norm=2),
                           red_cost_model=RC.ADPS16, quiet=True)
        sis_bits = rop_bits(sis)
    lwe_bits = rop_bits(lwe)
    h = min(v for v in lwe_bits.values() if v is not None)
    b = min(v for v in sis_bits.values() if v is not None)
    return h, b, lwe_bits, sis_bits, time.time() - t0


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "calib":
        chain.LOGQ = "64"
        q = 2 ** 42 - 143
        r = report(10 ** 4, 4, 3, 1, -1, 7, q)
        h, b, lb, sb, dt = estimate(7, 1, q, r["beta_SIS"])
        print(f"calibration d=7 q=2^42-143 L=1: hiding 2^{h:.1f} binding 2^{b:.1f} (paper, core-SVP: 110.7 / 116.8), {dt:.0f} s")
        return
    out = sys.argv[1] if len(sys.argv) > 1 else "results/params_chain_sok_coresvp.jsonl"
    chain.LOGQ = sys.argv[2] if len(sys.argv) > 2 else "64"
    NV, n, t, L, w = 1000, 4, 3, 8, 1
    with open(out, "a") as f:
        f.write(json.dumps({"# chain": "T-EVOLVE, SoK", "NV": NV, "L": L, "w": w, "mode": chain.MODE, "logQ": chain.LOGQ,
                            "lwe_cost_model": "ADPS16", "sis_cost_model": "ADPS16", "target": TARGET, "time": time.ctime()}) + "\n")
        for d in range(7, 13):
            r0 = report(NV, n, t, L, w, d, prime_above(40))
            lq0 = math.floor(r0["log2beta"]) + 1
            for logq in range(lq0, min(lq0 + 4, 50)):
                q = prime_below(logq)
                r = report(NV, n, t, L, w, d, q)
                if r["beta_SIS"] >= q:
                    continue
                h, b, lb, sb, dt = estimate(d, L, q, r["beta_SIS"])
                f.write(json.dumps(dict(r, hiding_bits=h, binding_bits=b, lwe_attacks=lb, sis_attacks=sb, seconds=round(dt, 1))) + "\n")
                f.flush()
                print(f"d={d} logq={logq} q={q} beta=2^{r['log2beta']:.2f} hiding=2^{h:.1f} binding=2^{b:.1f} ({dt:.0f} s)", flush=True)
                if h >= TARGET and b >= TARGET:
                    f.write(json.dumps({"chosen": True, "d": d, "q": q, "hiding_bits": h, "binding_bits": b}) + "\n")
                    return
                if h < TARGET:
                    break


if __name__ == "__main__":
    main()
