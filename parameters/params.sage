#!/usr/bin/env python3
"""
Parameters, security levels and sizes for the improved [ABGS23] voting scheme.

Changes from [ABGS23]:
  * MLWE encryption instead of BGV over RLWE: N = 256, rank k, one ring element per vote;
  * LNP proofs (LaZer) for ballots, i.e. verifiable encryption of the vote;
  * threshold decryption with Gaussian flooding analysed with adaptive hints [HKMNS26],
    instead of super-polynomial noise drowning;
  * one shuffle of the whole list, with batched LaBRADOR proofs (1000 ballots per proof)
    on top of a zero-knowledge commit-and-prove layer, and a shuffle argument over the
    prime field Z_q, which avoids the split-ring flaw of [BLM25];
  * return codes from the same key (pre-code = m XOR a_V, one extra decryption per ballot);
  * rounding of partial decryptions and of the v part of mixed ciphertexts.

With --threshold t < n, the trustees use t-out-of-n Shamir sharing as in [HKMNS26, Thm. 3], with
the Lagrange bounds of [HKMNS26, Lem. 5] over the subring of degree 2^(ceil(log n) - 1) and an odd
plaintext modulus p = 3, since the clearing factor gamma = 2^ceil(log t) must be invertible mod p.
The pre-codes of the return codes are then not an XOR; this is not modelled.

Two proof stacks for the servers are computed:
  labrador : ZK layer + one LaBRADOR proof per batch of 1000 ballots (recommended);
  lnp      : plain LNP proofs (LaZer) per batch of 64 ballots, without LaBRADOR on top.
            Without LaBRADOR the noise bound is an exact l2 bound (bit decompositions of every
            coefficient would be too large in LNP), and nothing is rounded.

Run with `sage -python params.sage` (or `python3 params.sage`, which uses ./sage_shim if Sage is
missing). The lattice estimator is looked up in ./lattice-estimator, LaZer in $LAZER (default ../lazer).
All estimator and LaZer results are cached in estimates_cache.json.

    sage -python params.sage                      # both stacks, printed
    sage -python params.sage --report results/params.md
    sage -python params.sage --voters 1000000 --no-return-codes
"""

import argparse
import json
import math
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

# ----------------------------------------------------------------------------
# Lattice estimator (needs Sage, or the numeric stand-in in ./sage_shim)
# ----------------------------------------------------------------------------

for _cand in (os.path.join(HERE, "lattice-estimator"),
              os.path.join(HERE, "..", "..", "lattice-estimator")):
    if os.path.isdir(_cand) and _cand not in sys.path:
        sys.path.insert(0, _cand)

ESTIMATOR = False
try:
    from estimator import LWE, ND  # noqa: F401
    ESTIMATOR = True
except ImportError:
    _shim = os.path.join(HERE, "sage_shim")
    if os.path.isdir(_shim):
        sys.path.insert(0, _shim)
        for _m in [m for m in sys.modules if m == "estimator" or m.startswith("estimator.")]:
            del sys.modules[_m]
        try:
            from estimator import LWE, ND  # noqa: F401
            ESTIMATOR = True
        except Exception:
            pass
except Exception:
    pass

# ----------------------------------------------------------------------------
# Constants
# ----------------------------------------------------------------------------

N = 256                 # ring degree; one ring element = one 256-bit vote
ELL = 1                 # plaintext ring elements
E_QUARTER = math.exp(0.25)   # ||D_sigma^m||_2 <= e^{1/4} sigma sqrt(m) w.h.p. (rejection)
TREJ = 1.058            # key rejection factor: ||(s,e)||_2 <= 1.058 sqrt(2kN) sigma_s
KEY_SPLITS = (2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64)   # grid for sigma_s = ks * sigma_t

# Server proofs: one LaBRADOR proof per batch of 1000 ballots on top of a ZK layer.
# Measured with LaZer's LaBRADOR at log q = 36 (bench/labrador_bench*.c): 101.5-106.7 KiB.
# Estimate per batch: LaBRADOR scaled to a ~46-bit proof modulus, plus ~40 KB of public
# ZK-layer messages (Ajtai commitments, first messages, garbage terms, boundary commitments).
BATCH = 1000
BATCH_PROOF_KB = (150.0, 190.0)

# Without LaBRADOR: LNP proofs from LaZer's lin-codegen for b ballots, measured for b = 4 and 16
# at q ~ 2^35.8 (linear in b): size(b) = A + C*b KiB, at the root Hermite factor LNP_DELTA.
#   mix: re-encryption of b ciphertexts, exact l2 bound on each randomness (13 ring elements);
#        the grand-product part of the shuffle is not included (a few ring elements per proof).
#   dec: b partial decryptions with one share (s_j, e_j), exact l2 bound on each noise term.
LNP_BATCH = 64
LNP_SERVER = {1.0044: ((18.65, 10.562), (50.17, 2.002)),      # LaZer's default target
              1.0036: ((21.205, 10.5835), (55.089, 2.00277))}  # 128 bits or more under core-SVP

# Shuffle: T independent Schwartz-Zippel repetitions over Z_q; soundness (n/q)^T.
SHUFFLE_REPS = 7

# ML-DSA-44 (FIPS 204, NIST category 2): signature and public key in KB.
SIG_KB = 2.420
SIG_PK_KB = 1.312

LAZER_DIR = os.environ.get("LAZER", os.path.join(HERE, "..", "lazer"))
SAGE_BIN = os.environ.get("SAGE_BIN", "sage")
# Root Hermite factor of the LaZer proofs (set by --delta): 1.0036 gives 128 bits or
# more under core-SVP (lattice estimator: block size 463, 135 bits); LaZer's default
# 1.0044 gives about 101 (block size 346).
LNP_DELTA = 1.0036

# Published sizes per ballot (KB), as computed in [BLM25, Sec. 5] for 4 + 4 servers.
OTHERS = [("[ABGS23] (CCS 2023)", 2188.0, "RLWE/BGV, q ~ 2^78, noise drowning, shuffle unsound"),
          ("[HSS24] (NTRU)", 875.0, "NTRU key broken by DSD, shuffle unsound"),
          ("[BLM25] (decryption mix-net)", 444.0, "+343 KB voter proof; no threshold, no return codes")]


def log2(x):
    return math.log2(float(x))


# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------

def is_probable_prime(n, rounds=40):
    n = int(n)
    if n < 2:
        return False
    for sp in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % sp == 0:
            return n == sp
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    rng = random.Random(n)
    for a in [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] + [rng.randrange(2, n - 1) for _ in range(rounds)]:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def next_modulus(qmin):
    """Smallest prime q >= qmin with q = 5 mod 8: X^256+1 splits into exactly two factors
    mod q, so short challenge differences are invertible [LS18]."""
    q = int(math.ceil(qmin))
    q += (5 - q) % 8
    while not is_probable_prime(q):
        q += 8
    return q


def tail(eps, count):
    """sqrt(2 ln(2 N count / eps)): all N*count coefficients of D_sigma samples are below
    this times sigma, except with probability eps [HKMNS26, Lem. 2]."""
    return math.sqrt(2 * math.log(2 * N * count / eps))


def l2_tail(eps):
    """Smallest t >= 1 with (t e^{(1 - t^2)/2})^N <= eps [Banaszczyk]: ||D_sigma^N||_2 <= t sigma sqrt(N)
    except with probability eps."""
    lo, hi = 1.0, 10.0
    for _ in range(200):
        t = (lo + hi) / 2
        if N * (math.log(t) + (1 - t * t) / 2) <= math.log(eps):
            hi = t
        else:
            lo = t
    return hi


def smoothing_Z(eps):
    """eta_eps(Z^N) <= sqrt(ln(2N(1 + 1/eps)) / pi)."""
    return math.sqrt(math.log(2 * N * (1 + 1 / eps)) / math.pi)


def ahmlwe_sigma(sigma_x, sigma_y, B, Q):
    """[HKMNS26, Thm. 1]: AHMLWE(sigma_x, sigma_y, B, Q) is as hard as MLWE(sigma) with
    sigma^-2 = 2 (sigma_x^-2 + 2 B Q sigma_y^-2)."""
    return (2 * (sigma_x ** -2 + 2 * B * Q * sigma_y ** -2)) ** -0.5


def sigma1(sigma_f, eta, gamma=1):
    """[HKMNS26, Thm. 3]: width of the virtual share (gamma = 1 for additive sharing)."""
    arg = 1 - 2 * gamma ** 2 * eta ** 2 / (math.pi * sigma_f ** 2)
    return None if arg < 0 else math.sqrt(sigma_f ** 2 / (2 * gamma ** 2) * (1 + math.sqrt(arg)))


def lagrange_bounds(t, n):
    """[HKMNS26, Lem. 5] with evaluation points in the subring of degree N' = 2^(ceil(log n) - 1)
    [HKMNS26, App. C.1]: clearing factor gamma, B_lambda >= ||gamma lambda||_1, B_lambda_inv >= ||lambda^-1||_1."""
    Np = 2 ** max(0, math.ceil(math.log2(n)) - 1)
    lt = math.ceil(math.log2(t))
    gamma = 2 ** lt
    Bl = 2.0 ** (-t + lt + 1) * math.sqrt(Np)
    for k in range(1, t // 2 + 1):
        Bl *= math.sin(math.pi * k / (2 * Np)) ** -2
    Bli = 2.0 ** (t - 1) * math.sqrt(Np)
    for k in range(1, t // 2):
        Bli *= math.cos(math.pi * k / (2 * Np)) ** 2
    return gamma, Bl, Bli


def smallest(f, target, lo, hi, iters=200):
    """Smallest x in [lo, hi] with f(x) >= target, f increasing."""
    for _ in range(iters):
        mid = math.sqrt(lo * hi)
        if f(mid) >= target:
            hi = mid
        else:
            lo = mid
    return hi


# ----------------------------------------------------------------------------
# Cache, lattice estimator, LaZer
# ----------------------------------------------------------------------------

CACHE_FILE = os.path.join(HERE, "estimates_cache.json")
try:
    with open(CACHE_FILE) as _fh:
        CACHE = json.load(_fh)
except Exception:
    CACHE = {}


def _save_cache():
    try:
        try:
            with open(CACHE_FILE) as fh:
                disk = json.load(fh)
        except Exception:
            disk = {}
        disk.update(CACHE)
        CACHE.update(disk)
        tmp = "%s.%d.tmp" % (CACHE_FILE, os.getpid())
        with open(tmp, "w") as fh:
            json.dump(disk, fh, indent=1, sort_keys=True)
        os.replace(tmp, CACHE_FILE)
    except Exception:
        pass


def _summarise(res):
    """Cheapest attack: (attack, log2 rop, beta, d)."""
    best = None
    for k, v in res.items():
        try:
            r = log2(v["rop"])
        except Exception:
            continue
        if best is None or r < best[1]:
            best = (k, r, float(v.get("beta", float("nan"))), float(v.get("d", float("nan"))))
    return best


def estimate(n, q, sigma, m):
    """MLWE (as LWE of dimension n = kN) with Gaussian secret and error of width sigma,
    lattice estimator 'rough' (core-SVP, 0.292 beta). Returns (attack, bits, beta, d)."""
    key = "rlwe|N=%d|q=%d|s=%.6f|m=%s|rough" % (n, q, sigma, m)
    if key in CACHE:
        return CACHE[key]
    if not ESTIMATOR:
        return None
    from sage.all import oo
    P = LWE.Parameters(n=n, q=q, Xs=ND.DiscreteGaussian(sigma), Xe=ND.DiscreteGaussian(sigma),
                       m=(oo if m is None else m))
    CACHE[key] = _summarise(LWE.estimate.rough(P, quiet=True))
    _save_cache()
    return CACHE[key]


def lnp_relation(kind, q, k, bound):
    """LaZer lin-codegen input.
       ballot: u = A^T r2 + r1, v = <b, r2> + r0 + Delta m; ||(r2,r1,r0)||_2 <= bound, m binary
       key:    b_j = A s_j + e_j; ||(s_j, e_j)||_2 <= bound"""
    if kind == "ballot":
        nr = 2 * k + ELL
        dim, parts, l2, binv = (k + ELL, nr + ELL), [list(range(nr)), list(range(nr, nr + ELL))], [bound, 0], [0, 1]
    elif kind == "key":
        dim, parts, l2, binv = (k, 2 * k), [list(range(2 * k))], [bound], [0]
    else:
        raise ValueError(kind)
    return ('vname = "%s%d"\ndeg = %d\nmod = %d\ndim = %r\nwpart = %r\nwl2 = %r\nwbin = %r\nDELTA_TARGET = %r\n'
            % (kind, k, N, q, dim, parts, l2, binv, LNP_DELTA))


def lnp_kib(kind, q, k, bound):
    """LNP proof size in KiB from LaZer's lin-codegen (None if LaZer/Sage is unavailable)."""
    key = "lnp|%s|N=%d|q=%d|k=%d|%.1f" % (kind, N, q, k, bound)
    if LNP_DELTA != 1.0044:
        key += "|delta=%.4f" % LNP_DELTA
    if key in CACHE:
        return CACHE[key]
    script = os.path.join(LAZER_DIR, "scripts", "lin-codegen.sage")
    if not os.path.exists(script):
        return None
    import re
    import subprocess
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as fh:
        fh.write(lnp_relation(kind, q, k, bound))
        path = fh.name
    try:
        try:
            out = subprocess.run([SAGE_BIN, "lin-codegen.sage", path], cwd=os.path.dirname(script),
                                 capture_output=True, text=True, timeout=3600).stdout
        except (OSError, subprocess.SubprocessError):
            return None
        m = re.search(r"~\s*([0-9.]+)\s*KiB", out)
        if not m:
            return None
        CACHE[key] = float(m.group(1))
        _save_cache()
        return CACHE[key]
    finally:
        os.unlink(path)


# ----------------------------------------------------------------------------
# Parameter selection
# ----------------------------------------------------------------------------

def scheme(a, k, ks):
    """All parameters for module rank k and key split ks (sigma_s = ks * sigma_t).

    Threshold Regev as in [HKMNS26]: pk b = A s + e; ct u = A^T r2 + r1, v = <b, r2> + r0 + Delta m;
    partial decryption d_j = <u, s_j> + E_j with E_j <- D_{sigma_f} (PRF), truncated at B_E.
    Conditions (2), (3), (4) of [HKMNS26, App. C] must give width >= sigma_t."""
    n, V = a.servers, a.voters
    thr = a.threshold if a.threshold else n
    if thr < n:
        gamma, Bl, Bli = lagrange_bounds(thr, n)
        p = 3                                 # gamma = 2^ceil(log t) must be invertible mod p
    else:
        gamma, Bl, Bli, p = 1, 1.0, 1.0, 2
    Vdec = V * (2 if a.return_codes else 1)   # decryptions per server (votes + pre-codes)
    Q = n * Vdec                              # hint budget
    Qc = Vdec
    if a.no_hints:
        # --no-hints: the trustees decrypt jointly in an MPC that outputs only the rounded
        # plaintext, so no partial decryption is published: no hints, no flooding noise
        # (sigma_f = B_E = 0), no bound on the number of ballots, and the key and the
        # ballot randomness are plain MLWE instances (widths sigma_s and sigma_r, kept as
        # in the default so that only the hints differ). The MPC itself is not costed.
        Q = Qc = 0
    nr = 2 * k + ELL
    eps = 2.0 ** -a.lam / (ELL * (4 * Q + 4 + 4 * (n - 1) * Qc))
    eta = smoothing_Z(eps)
    sig_t = eta / math.sqrt(math.pi)          # smallest admissible width (q grows with sigma_t^2)
    sig_s = ks * sig_t
    sig_r = math.sqrt(2) * sig_t
    for _ in range(100):
        R1 = E_QUARTER * sig_r * math.sqrt(nr * N)          # one encryption (rejection)
        R = (1 + a.mixers) * R1                             # voter + mixers (>= 2 R1 for pre-codes)
        if a.no_hints:
            sig_f = sf2 = sf4 = 0.0
            K = TREJ * math.sqrt(2 * k * N) * sig_s
            B1 = B2 = B3 = 0.0
            break
        B1 = N * R ** 2 * Bli ** 2                          # hint coefficient bound
        B3 = N * R ** 2 * max(gamma, Bli * Bl) ** 2
        sf4 = smallest(lambda x: 0.0 if sigma1(x, eta, gamma) is None else
                       ahmlwe_sigma(sigma1(x, eta, gamma), x, B3, Q), sig_t, 1.0, 2.0 ** 200)   # (4)
        sf2 = smallest(lambda x: ahmlwe_sigma(sig_s, x, B1, Q), sig_t, 1.0, 2.0 ** 200)  # (2)
        sig_f = max(sf2, sf4)
        K = TREJ * math.sqrt(2 * k * N) * sig_s                # ||(s,e)||_2, honest key
        B2 = (1 + N * K ** 2) * Bli ** 2
        new = smallest(lambda x: ahmlwe_sigma(x, sig_f, B2, n), sig_t, sig_t, 1e9)       # (3)
        if abs(new - sig_r) <= 1e-12 * sig_r:
            break
        sig_r = new
    eps_t = 2.0 ** -a.lam / (n * Vdec * ELL)
    if a.proofs == "labrador":
        rho = tail(eps_t, 1)                 # exact l_inf bound, proven with bits
        rv, rd = a.round_v, a.round_d
    else:
        rho = l2_tail(eps_t) * math.sqrt(N)  # exact l2 bound (LNP); |coefficient| <= l2 norm
        rv, rd = 64, 64                      # rounding residuals would need bit proofs too
    B_E = math.ceil(rho * sig_f)
    if a.no_hints:
        rd = 64                              # no partial decryption is published
    # Rounding: each mixer rounds v to rv bits, each server rounds its share to rd bits.
    frac = (gamma * a.mixers / 2 ** (rv + 1) if rv < 64 else 0) + \
           (thr * Bl / 2 ** (rd + 1) if rd < 64 else 0)
    err0 = gamma * (2 * K * R + R) + thr * Bl * B_E   # 2K: proven bound on the sum of the shares
    q = next_modulus((err0 + p / 2) / (1 / (2 * p) - frac) + 1)   # [HKMNS26, App. C.1, (1)]: err < q/(2p) - p/2
    return dict(proofs=a.proofs, round_v=rv, round_d=rd, k=k, ks=ks, V=V, Vdec=Vdec, Q=Q, eps=eps, eta=eta, sig_t=sig_t, sig_s=sig_s,
                sig_r=sig_r, sig_f=sig_f, sf2=sf2, sf4=sf4, R1=R1, R=R, B1=B1, K=K, B2=B2,
                rho=rho, B_E=B_E, frac=frac, err=err0 + frac * q, q=q, logq=log2(q),
                sig2=sig_s if a.no_hints else ahmlwe_sigma(sig_s, sig_f, B1, Q),
                sig3=sig_r if a.no_hints else ahmlwe_sigma(sig_r, sig_f, B2, n),
                sig4=sig_s if a.no_hints else ahmlwe_sigma(sigma1(sig_f, eta, gamma), sig_f, B3, Q),
                thr=thr, gamma=gamma, Bl=Bl, Bli=Bli, p=p)


def security(o):
    k, q = o["k"], o["q"]
    o["est"] = {"(2) key": estimate(k * N, q, o["sig2"], k * N),
                "(3) ballot randomness": estimate(k * N, q, o["sig3"], (k + ELL) * N),
                "(4) virtual shares": estimate(k * N, q, o["sig4"], None),
                "fresh ciphertext": estimate(k * N, q, o["sig_r"], (k + ELL) * N)}
    bits = [e[1] for e in o["est"].values() if e is not None]
    o["bits"] = min(bits) if len(bits) == 4 else None
    return o


def search(a):
    """Smallest rank k (and best ks) with all instances >= lam bits; the ranks
    tried below it are kept, with their q and security, in o["rejected"]."""
    rejected = []
    for k in range(a.kmin, 16):
        cands = sorted((scheme(a, k, ks) for ks in KEY_SPLITS), key=lambda o: o["q"])
        o = security(cands[0])
        if o["bits"] is None or o["bits"] >= a.lam:
            break
        rejected.append((k, o["logq"], o["bits"]))
    o["rejected"] = rejected
    return o


def sizes(o, a):
    """Sizes in KB (1000 bytes); ring elements packed in base q."""
    k, lq = o["k"], o["logq"]
    ring = N * lq / 8000
    s = {}
    s["pk"] = k * ring + 0.032
    s["ct_voter"] = (k + ELL) * ring
    s["ct_mixed"] = k * ring + ELL * N * (min(o["round_v"], lq)) / 8000
    s["share"] = ELL * N * min(o["round_d"], lq) / 8000
    kib = lnp_kib("ballot", o["q"], k, o["R1"])
    s["ballot_proof"] = None if kib is None else kib * 1.024
    kib = lnp_kib("key", o["q"], k, o["K"] / 2)
    s["key_proof"] = None if kib is None else kib * 1.024
    s["sig"] = SIG_KB
    s["voter"] = s["ct_voter"] + (s["ballot_proof"] or 0) + SIG_KB
    n_dec = 2 if a.return_codes else 1
    if o["proofs"] == "labrador":
        s["batch_proof"] = BATCH_PROOF_KB
        s["mix_proof"] = tuple(x / BATCH for x in BATCH_PROOF_KB)
        s["dec_proof"] = s["mix_proof"]
    else:
        b = LNP_BATCH
        lnp_mix, lnp_dec = LNP_SERVER[LNP_DELTA]
        mix = (lnp_mix[0] + lnp_mix[1] * b) * 1.024 / b
        dec = (lnp_dec[0] + lnp_dec[1] * n_dec * b) * 1.024 / b
        s["batch_proof"] = None
        s["mix_proof"] = (mix, mix)
        s["dec_proof"] = (dec, dec)
    s["proofs_per_ballot"] = tuple(a.mixers * m + a.servers * d for m, d in zip(s["mix_proof"], s["dec_proof"]))
    base = s["voter"] + a.mixers * s["ct_mixed"] + a.servers * n_dec * s["share"]
    s["total"] = tuple(base + x for x in s["proofs_per_ballot"])
    s["rc_setup"] = (s["ct_voter"] + (s["ballot_proof"] or 0)) if a.return_codes else 0.0
    s["setup_voter"] = SIG_PK_KB + s["rc_setup"]
    s["bb_GB"] = tuple(t * a.voters / 1e6 for t in s["total"])
    return s


# ----------------------------------------------------------------------------
# Output
# ----------------------------------------------------------------------------

def fmt_est(e):
    return "n/a" if e is None else "%.1f (%s, beta = %d)" % (e[1], e[0], e[2])


STACKS = {"labrador": "ZK layer + batched LaBRADOR (1000 ballots per proof)",
          "lnp": "plain LNP proofs (LaZer, 64 ballots per proof), no LaBRADOR"}


def text(o, s, a):
    L = []
    w = L.append
    rng = lambda t: "%.1f" % t[0] if abs(t[0] - t[1]) < 0.05 else "%.1f-%.1f" % t
    rng2 = lambda t: "%.2f" % t[0] if abs(t[0] - t[1]) < 0.005 else "%.2f-%.2f" % t
    w("== Server proofs: %s ==" % STACKS[o["proofs"]])
    w("MLWE, N = %d, rank k = %d, %d mixers, %d decryption servers, V_max = %d ballots, return codes %s"
      % (N, o["k"], a.mixers, a.servers, a.voters, "on" if a.return_codes else "off"))
    w("")
    w("threshold   %d-of-%d, gamma = %d, B_lambda = %.3f, B_lambda^-1 = %.3f, plaintext modulus p = %d" % (o["thr"], a.servers, o["gamma"], o["Bl"], o["Bli"], o["p"]))
    w("modulus     q = %d (log2 q = %.3f), q = 5 mod 8 (X^256+1 splits into 2 factors)" % (o["q"], o["logq"]))
    if a.no_hints:
        w("hints       none: the trustees decrypt in an MPC that publishes only the rounded plaintext (not costed); eps = 2^%.1f, eta = %.3f" % (log2(o["eps"]), o["eta"]))
    else:
        w("hints       Q = %d (servers x %d decryptions), eps = 2^%.1f, eta = %.3f" % (o["Q"], o["Vdec"], log2(o["eps"]), o["eta"]))
    w("widths      sigma_t = %.4f  sigma_s = %.3f (= %g sigma_t, shares sigma_s/2)  sigma_r = %.4f" % (o["sig_t"], o["sig_s"], o["ks"], o["sig_r"]))
    if a.no_hints:
        w("flooding    none")
    else:
        w("flooding    sigma_f = %.6g (2^%.2f): (2) needs %.6g, (4) needs %.6g" % (o["sig_f"], log2(o["sig_f"]), o["sf2"], o["sf4"]))
    w("bounds      R1 = %.2f  R = %.2f  K = %.1f  B1 = N R^2 B_l^-1^2 = %.4g  B2 = (1 + N K^2) B_l^-1^2 = %.4g" % (o["R1"], o["R"], o["K"], o["B1"], o["B2"]))
    if not a.no_hints:
        w("noise bound B_E = %d = %.2f sigma_f (%s)" % (o["B_E"], o["rho"], "l_inf, bits" if o["proofs"] == "labrador" else "exact l2"))
    if o["round_v"] < 64 or o["round_d"] < 64:
        w("rounding    v to %d bits, shares to %d bits (%.2f%% of q/4)" % (o["round_v"], o["round_d"], 400 * o["frac"]))
    else:
        w("rounding    none")
    if o["thr"] < a.servers:
        w("correctness gamma (2KR + R) + %d B_lambda B_E%s = %.6g <= q/(2p) - p/2 = %.6g" % (o["thr"], " + rounding" if o["frac"] else "", o["err"], o["q"] / (2 * o["p"]) - o["p"] / 2))
    else:
        w("correctness 2KR + R + %d B_E%s = %.6g <= q/4 - 1 = %.6g" % (a.servers, " + rounding" if o["frac"] else "", o["err"], o["q"] / 4 - 1))
    w("shuffle     %d repetitions over Z_q: soundness (n/q)^%d = 2^%.1f" % (SHUFFLE_REPS, SHUFFLE_REPS, SHUFFLE_REPS * log2(a.voters / o["q"])))
    w("")
    w("security (core-SVP), MLWE of dimension %d:" % (o["k"] * N))
    for name, e in o["est"].items():
        w("  %-24s %s" % (name, fmt_est(e)))
    for k, lq, bits in o.get("rejected", []):
        w("  rank %d rejected           %.1f bits at its own q (log2 q = %.2f)" % (k, bits, lq))
    w("")
    w("sizes (KB = 1000 bytes; LaZer proofs at root Hermite factor %.4f):" % LNP_DELTA)
    w("  public key                 %.2f" % s["pk"])
    w("  key proof (per server)     %s" % ("n/a" if s["key_proof"] is None else "%.2f" % s["key_proof"]))
    w("  voter ciphertext           %.2f" % s["ct_voter"])
    w("  ballot proof (LNP)         %s" % ("n/a (LaZer not found)" if s["ballot_proof"] is None else "%.2f" % s["ballot_proof"]))
    w("  voter signature (ML-DSA-44) %.2f" % s["sig"])
    w("  sent by the voter          %.2f" % s["voter"])
    w("  mixed ciphertext           %.3f" % s["ct_mixed"])
    w("  partial decryption         %.3f%s" % (s["share"], " (x2 with return codes)" if a.return_codes else ""))
    if s["batch_proof"]:
        w("  batch proof (1000 ballots) %.0f-%.0f (estimate)" % s["batch_proof"])
    w("  mix proof per ballot       %s (per mixer)" % rng2(s["mix_proof"]))
    w("  dec proof per ballot       %s (per decryption server)" % rng2(s["dec_proof"]))
    w("  server proofs per ballot   %s (all servers)" % rng2(s["proofs_per_ballot"]))
    w("  setup per voter            %.2f (ML-DSA key%s, once)" % (s["setup_voter"], " + C_V and its proof" if a.return_codes else ""))
    w("  TOTAL per ballot           %s" % rng(s["total"]))
    w("  bulletin board             %s GB" % rng(s["bb_GB"]))
    return "\n".join(L)


def summary_rows(res, a):
    rows = []
    for o, s in res:
        rows.append("| this work, %s | %.2f | %s | %.1f | %.1f | %s |" % (
            "batched LaBRADOR" if o["proofs"] == "labrador" else "LNP only (no LaBRADOR)",
            o["logq"], "%.1f" % o["bits"] if o["bits"] else "n/a", s["voter"],
            sum(s["proofs_per_ballot"]) / 2, ("%.1f-%.1f" % s["total"]) if s["total"][1] - s["total"][0] > 0.05 else "%.1f" % s["total"][0]))
    return rows


def report(res, a, path):
    lines = ["# Parameters for the improved [ABGS23] scheme", "",
             "Generated by `params.sage`. Do not edit by hand.", ""]
    for o, s in res:
        lines += ["```", text(o, s, a), "```", ""]
    lines += ["## Comparison (per ballot, 4 mix + 4 decryption servers)", "",
              "| scheme | log2 q | bits | voter sends (KB) | server proofs (KB) | total (KB) |",
              "|---|---|---|---|---|---|"]
    lines += summary_rows(res, a)
    for name, kb, note in OTHERS:
        lines.append("| %s | | | | | %.0f (%s) |" % (name, kb, note))
    lines += ["", "The totals of [ABGS23], [HSS24] and [BLM25] are those computed in [BLM25, Sec. 5]; "
              "they do not include signatures or return codes."]
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w") as fh:
        fh.write("\n".join(lines) + "\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--voters", type=int, default=200000, help="maximum number of ballots (default 200000)")
    ap.add_argument("--servers", type=int, default=4, help="decryption servers, n-out-of-n (default 4)")
    ap.add_argument("--mixers", type=int, default=4, help="mix servers (default 4)")
    ap.add_argument("--threshold", type=int, default=0, help="t of t-out-of-n decryption (default n, additive)")
    ap.add_argument("--lam", type=int, default=128)
    ap.add_argument("--no-return-codes", dest="return_codes", action="store_false")
    ap.add_argument("--round-v", type=int, default=8, help="bits kept of v in mixed ciphertexts (64 = none)")
    ap.add_argument("--round-d", type=int, default=8, help="bits kept of partial decryptions (64 = none)")
    ap.add_argument("--proofs", choices=("both", "labrador", "lnp"), default="both")
    ap.add_argument("--kmin", type=int, default=4, help="smallest module rank to try")
    ap.add_argument("--no-hints", action="store_true",
                    help="trustees decrypt in an MPC that publishes no partial decryption (no hints, no flooding)")
    ap.add_argument("--delta", type=float, default=1.0036, choices=sorted(LNP_SERVER),
                    help="root Hermite factor of the LaZer proofs (default 1.0036; LaZer's own default is 1.0044)")
    ap.add_argument("--report", help="write a markdown report to this file")
    a = ap.parse_args()
    global LNP_DELTA
    LNP_DELTA = a.delta
    if not ESTIMATOR:
        print("note: no lattice estimator found; security is shown only for cached instances\n")
    res = []
    for mode in (("labrador", "lnp") if a.proofs == "both" else (a.proofs,)):
        a.proofs_mode = mode
        b = argparse.Namespace(**vars(a))
        b.proofs = mode
        o = search(b)
        res.append((o, sizes(o, b)))
        print(text(*res[-1], b))
        print()
    if a.report:
        report(res, a, a.report)
        print("written to %s" % a.report)


if __name__ == "__main__":
    main()
