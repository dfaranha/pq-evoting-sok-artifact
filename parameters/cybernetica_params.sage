#!/usr/bin/env python3
"""
Parameters, security levels and sizes for Variant A of the improved [FPSW25] voting scheme
(homomorphic tallying for cumulative voting, Farzaliyev, Parn, Saarse and Willemson, JoC 2025).

Variant A keeps the key ceremony of [FPSW25]: the secret key is reconstructed by its holders and
decrypts the aggregate ciphertext once per election. No partial decryptions are published, so no
hints on the key leak and plain MLWE suffices (no AHMLWE, no flooding). Changes from [FPSW25]:

  * MLWE Regev encryption over R_q = Z_q[X]/(X^256 + 1), module rank k, instead of BGV over
    RLWE with d = 4096 and q ~ 2^62. Candidate counts are stored in the coefficients of the
    plaintext m in R_p and encoded as Delta * m with Delta = round(q / p). Homomorphic
    addition works coefficient-wise, so the encryption needs no fully splitting ring.
  * q is a prime with q = 5 mod 8 (X^256 + 1 splits into two factors), as required by LNP
    proofs [LNP22] (LaZer). [FPSW25, Rem. 1] needed a fully splitting ring only for their
    NTT-based proofs, not for the encryption.
  * Discrete Gaussian key and randomness, with rejection: ||(s, e)||_2 <= K and ||r||_2 <= R1.
    The ballot proof proves ||r||_2 <= R1 exactly, so decryption of the aggregate never fails,
    even if every voter is malicious (default; see --malicious).
  * Ballot proof (LNP, LaZer lin-codegen): ciphertext relation with ||r||_2 <= R1, and the
    vote v = sum_j 2^j b_j with binary b_j, and l_c * 1_{N_c} - v = sum_j 2^j b'_j with binary
    b'_j. This gives v_i in [0, l_c] for i < N_c and v_i = 0 otherwise.
    NOT included in the LaZer size: the sum constraint sum_i v_i = l_s, a Z_q-linear relation on
    the coefficients (constant term of v * sum_i X^{-i}), which LNP supports but lin-codegen
    does not express directly (expected cost: a few ring elements).
  * Decryption proof (once per election): b = A s + e with ||(s, e)||_2 <= K, and
    v_agg - Delta m - <u_agg, s> = nu with nu + 2^(L-1) given in L bits per coefficient.
  * Re-randomisation proof for cast-as-intended [MT23, FPSW25 Sec. 4.3]: c* - c = Enc_0(r_s)
    with ||r_s||_2 <= R1, as an LNP proof instead of the honest-verifier proof of [ESLL19].
    Special decryption c* - Enc_0(r_v) = Delta m is exact, so it needs no noise budget.

Run with `sage -python cybernetica_params.sage` (or `python3 cybernetica_params.sage`, which uses
./sage_shim if Sage is missing). The lattice estimator is looked up in
./lattice-estimator, ../lattice-estimator or $ESTIMATOR; LaZer in $LAZER (default ../lazer).
Estimator and LaZer results are cached in cybernetica_cache.json.

    sage -python cybernetica_params.sage
    sage -python cybernetica_params.sage --candidates 100 --lc 8 --ls 100
    sage -python cybernetica_params.sage --lam 192 --report results/cybernetica.md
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

for _cand in [os.environ.get("ESTIMATOR", ""),
              os.path.join(HERE, "lattice-estimator"),
              os.path.join(HERE, "..", "lattice-estimator"),
              os.path.join(HERE, "..", "..", "lattice-estimator")]:
    if _cand and os.path.isdir(_cand) and _cand not in sys.path:
        sys.path.insert(0, _cand)

ESTIMATOR = False
try:
    from estimator import LWE, ND  # noqa: F401
    ESTIMATOR = True
except ImportError:
    for _shim in (os.path.join(HERE, "sage_shim"), os.path.join(HERE, "improved-scheme", "sage_shim")):
        if os.path.isdir(_shim):
            sys.path.insert(0, _shim)
            break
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

N = 256                      # ring degree
E_QUARTER = math.exp(0.25)   # ||D_sigma^m||_2 <= e^{1/4} sigma sqrt(m) (rejection)
TREJ = 1.058                 # key rejection: ||(s, e)||_2 <= 1.058 sqrt(2kN) sigma_s
SIGMAS = (3.2, 4.0, 5.0, 6.0, 8.0)   # grid for the key and randomness width

# ML-DSA-44 (FIPS 204): signature in KB (optional, for comparison with the [ABGS23] note).
SIG_KB = 2.420

LAZER_DIR = os.environ.get("LAZER", os.path.join(HERE, "..", "lazer"))
SAGE_BIN = os.environ.get("SAGE_BIN", "sage")
# Root Hermite factor of the LaZer proofs (set by --delta): 1.0036 gives 128 bits or
# more under core-SVP, as for every LaZer proof the paper measures; LaZer's default
# 1.0044 gives about 102.
LNP_DELTA = 1.0036

# [FPSW25, Table 1]: homomorphic tallying, N_c = 2, l_c = l_s = 1, 192-bit, d = 4096, q ~ 2^62.
FPSW25 = dict(ct_kib=64.0, ballot_kib=1120.0, note="ciphertext and ballot proof, 192-bit, "
              "d = 4096, q ~ 2^62, BGV, key ceremony")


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
    """Smallest prime q >= qmin with q = 5 mod 8: X^256 + 1 splits into exactly two factors."""
    q = int(math.ceil(qmin))
    q += (5 - q) % 8
    while not is_probable_prime(q):
        q += 8
    return q


# ----------------------------------------------------------------------------
# Cache, lattice estimator, LaZer
# ----------------------------------------------------------------------------

CACHE_FILE = os.path.join(HERE, "cybernetica_cache.json")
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
    """LWE of dimension n = kN with Gaussian secret and error of width sigma and m samples,
    lattice estimator 'rough' (core-SVP, 0.292 beta). Returns (attack, bits, beta, d)."""
    key = "mlwe|n=%d|q=%d|s=%.6f|m=%s|rough" % (n, q, sigma, m)
    if key in CACHE:
        return CACHE[key]
    if not ESTIMATOR:
        return None
    P = LWE.Parameters(n=n, q=q, Xs=ND.DiscreteGaussian(sigma), Xe=ND.DiscreteGaussian(sigma), m=m)
    CACHE[key] = _summarise(LWE.estimate.rough(P, quiet=True))
    _save_cache()
    return CACHE[key]


def lnp_relation(kind, q, k, o):
    """LaZer lin-codegen input. Witness columns and equations (rows) over R_q:
       ballot: [r (2k+ell) | b (L ell) | b' (L ell)];
               u = A^T r2 + r1;  v = <b, r2> + r0 + Delta sum_j 2^j b_j;
               sum_j 2^j b_j + sum_j 2^j b'_j = l_c 1_{N_c};  ||r||_2 <= R1, b, b' binary
       rerand: [r_s (2k+ell)]; c* - c = Enc_0(r_s); ||r_s||_2 <= R1
       dec:    [(s, e) (2k) | c (Ln ell)]; b = A s + e; v - Delta m = <u, s> + sum_j 2^j c_j - 2^(Ln-1);
               ||(s, e)||_2 <= K, c binary"""
    ell, L, Ln = o["ell"], o["L"], o["Lnu"]
    nr = 2 * k + ell
    if kind == "ballot":
        dim = (k + 2 * ell, nr + 2 * L * ell)
        parts = [list(range(nr)), list(range(nr, nr + L * ell)), list(range(nr + L * ell, nr + 2 * L * ell))]
        l2, binv, bound = [o["R1"], 0, 0], [0, 1, 1], o["R1"]
    elif kind == "rerand":
        dim, parts, l2, binv, bound = (k + ell, nr), [list(range(nr))], [o["R1"]], [0], o["R1"]
    elif kind == "dec":
        dim = (k + ell, 2 * k + Ln * ell)
        parts = [list(range(2 * k)), list(range(2 * k, 2 * k + Ln * ell))]
        l2, binv, bound = [o["K"], 0], [0, 1], o["K"]
    else:
        raise ValueError(kind)
    src = ('vname = "%s%d"\ndeg = %d\nmod = %d\ndim = %r\nwpart = %r\nwl2 = %r\nwbin = %r\nDELTA_TARGET = %r\n'
           % (kind, k, N, q, dim, parts, l2, binv, LNP_DELTA))
    return src, bound


def lnp_kib(kind, q, k, o):
    """LNP proof size in KiB from LaZer's lin-codegen (None if LaZer/Sage is unavailable)."""
    src, bound = lnp_relation(kind, q, k, o)
    key = "lnp|%s|N=%d|q=%d|k=%d|ell=%d|L=%d|Lnu=%d|%.1f" % (kind, N, q, k, o["ell"], o["L"], o["Lnu"], bound)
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
        fh.write(src)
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

def scheme(a, k, sigma):
    """All parameters for module rank k and width sigma (key and randomness).

    pk: b = A s + e;  ct: u = A^T r2 + r1, v = <b, r2> + r0 + Delta m, Delta = round(q / p).
    Aggregate of V ballots: u_A = A^T R2 + R1, v_A = <b, R2> + R0 + Delta M with R = sum_i r_i.
    v_A - <u_A, s> = Delta M + <e, R2> - <R1, s> + R0, and every coefficient of the noise is at
    most ||(R2, R1)||_2 ||(e, s)||_2 + ||R0||_inf <= R_agg (K + 1) (Cauchy-Schwarz, negacyclic).
    Decoding round(p (v_A - <u_A, s>) / q) mod p is correct if noise + p/2 < q / (2p)."""
    V = a.voters
    ell = max(1, math.ceil(a.candidates / N))          # plaintext ring elements
    p = a.p or (V * a.lc + 1)                           # every count < p
    L = max(1, math.ceil(log2(a.lc + 1)))               # bits per vote coefficient
    nr = 2 * k + ell
    sig_s = sig_r = sigma
    K = TREJ * math.sqrt(2 * k * N) * sig_s              # ||(s, e)||_2 after rejection
    R1 = E_QUARTER * sig_r * math.sqrt(nr * N)           # ||r||_2 of one ballot (proven)
    Vm = int(round(a.malicious * V))                    # voters whose randomness may be aligned
    Vh = V - Vm
    R_h = E_QUARTER * sig_r * math.sqrt(Vh * nr * N) if Vh else 0.0   # sum of honest Gaussians
    R_agg = R_h + Vm * R1
    noise = R_agg * (K + 1)
    q = next_modulus(2 * p * (noise + p / 2) + 1)
    Lnu = max(1, math.ceil(log2(q / p)))                 # bits of the decryption noise (|nu| < q/2p)
    return dict(k=k, sigma=sigma, ell=ell, p=p, L=L, Lnu=Lnu, nr=nr, K=K, R1=R1, Vm=Vm, Vh=Vh,
                R_agg=R_agg, noise=noise, q=q, logq=log2(q), delta=round(q / p))


def security(o):
    k, q, s = o["k"], o["q"], o["sigma"]
    o["est"] = {"public key (MLWE, secret s)": estimate(k * N, q, s, k * N),
                "ciphertext (MLWE, secret r2)": estimate(k * N, q, s, (k + o["ell"]) * N)}
    bits = [e[1] for e in o["est"].values() if e is not None]
    o["bits"] = min(bits) if len(bits) == len(o["est"]) else None
    return o


def search(a):
    """Smallest voter ciphertext (k + ell) N log q over k and sigma with all instances >= lam bits."""
    best = None
    for k in range(a.kmin, a.kmax + 1):
        for sigma in SIGMAS:
            o = security(scheme(a, k, sigma))
            if o["bits"] is None or o["bits"] < a.lam:
                continue
            size = (k + o["ell"]) * o["logq"]
            if best is None or size < best[0]:
                best = (size, o)
        if best is not None and k > best[1]["k"] + 1:
            break
    return None if best is None else best[1]


def sizes(o, a):
    """Sizes in KB (1000 bytes); ring elements packed in base q."""
    k, lq, ell = o["k"], o["logq"], o["ell"]
    ring = N * lq / 8000
    s = {"pk": k * ring + 0.032, "ct": (k + ell) * ring, "agg_dec": ell * ring}
    for kind in ("ballot", "rerand", "dec"):
        kib = lnp_kib(kind, o["q"], k, o)
        s[kind] = None if kib is None else kib * 1.024
    s["sig"] = SIG_KB if a.signature else 0.0
    s["voter"] = s["ct"] + (s["ballot"] or 0) + s["sig"]
    s["per_voter_dec"] = None if s["dec"] is None else (s["dec"] + s["agg_dec"]) / a.voters
    return s


# ----------------------------------------------------------------------------
# Output
# ----------------------------------------------------------------------------

def fmt_est(e):
    return "n/a" if e is None else "%.1f (%s, beta = %d)" % (e[1], e[0], e[2])


def fmt_kb(x, what="LaZer not found"):
    return "n/a (%s)" % what if x is None else "%.2f" % x


def text(o, s, a):
    L = []
    w = L.append
    w("== Variant A: MLWE Regev, key ceremony, LNP proofs ==")
    w("N = %d, rank k = %d, V_max = %d voters, N_c = %d candidates, l_c = %d, l_s = %d, lambda = %d"
      % (N, o["k"], a.voters, a.candidates, a.lc, a.ls, a.lam))
    w("")
    w("plaintext   p = %d (2^%.2f), ell = %d ring element(s), Delta = round(q/p)" % (o["p"], log2(o["p"]), o["ell"]))
    w("modulus     q = %d (log2 q = %.3f), q = 5 mod 8" % (o["q"], o["logq"]))
    w("widths      sigma_s = sigma_r = %.2f (discrete Gaussian, with rejection)" % o["sigma"])
    w("bounds      K = ||(s,e)||_2 <= %.1f   R1 = ||r||_2 <= %.2f (proven by the ballot proof)" % (o["K"], o["R1"]))
    w("aggregate   R_agg = %.4g (2^%.2f): %d voters aligned (worst case), %d honest (Gaussian sum)"
      % (o["R_agg"], log2(o["R_agg"]), o["Vm"], o["Vh"]))
    w("correctness noise <= R_agg (K + 1) = %.4g (2^%.2f); need noise + p/2 < q/(2p)" % (o["noise"], log2(o["noise"])))
    w("vote        %d bit(s) per coefficient; decryption noise in %d bits" % (o["L"], o["Lnu"]))
    w("")
    w("security (core-SVP), MLWE of dimension %d:" % (o["k"] * N))
    for name, e in o["est"].items():
        w("  %-30s %s" % (name, fmt_est(e)))
    w("")
    w("sizes (KB = 1000 bytes; LaZer proofs at root Hermite factor %.4f):" % LNP_DELTA)
    w("  public key                    %.2f" % s["pk"])
    w("  voter ciphertext              %.2f" % s["ct"])
    w("  ballot proof (LNP)            %s  (without the sum constraint)" % fmt_kb(s["ballot"]))
    if a.signature:
        w("  voter signature (ML-DSA-44)   %.2f" % s["sig"])
    w("  sent by the voter             %.2f%s" % (s["voter"], "" if s["ballot"] is not None else " + ballot proof"))
    w("  re-randomisation proof (LNP)  %s  (cast-as-intended, per audit)" % fmt_kb(s["rerand"]))
    w("  decryption proof (LNP)        %s  (once per election)" % fmt_kb(s["dec"]))
    if s["per_voter_dec"] is not None:
        w("  decryption, per voter         %.5f" % s["per_voter_dec"])
    w("")
    w("[FPSW25, Table 1]: %.0f KiB ciphertext, %.0f KiB per voter (%s)"
      % (FPSW25["ct_kib"], FPSW25["ballot_kib"], FPSW25["note"]))
    return "\n".join(L)


def report(o, s, a, path):
    lines = ["# Parameters for Variant A of the improved [FPSW25] scheme", "",
             "Generated by `cybernetica_params.sage`. Do not edit by hand.", "",
             "```", text(o, s, a), "```", ""]
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w") as fh:
        fh.write("\n".join(lines) + "\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--voters", type=int, default=2 ** 20, help="maximum number of ballots (default 2^20)")
    ap.add_argument("--candidates", type=int, default=2, help="N_c (default 2, as in [FPSW25, Table 1])")
    ap.add_argument("--lc", type=int, default=1, help="votes per candidate, l_c (default 1)")
    ap.add_argument("--ls", type=int, default=1, help="votes in total, l_s (default 1)")
    ap.add_argument("--p", type=int, default=0, help="plaintext modulus (default V * l_c + 1)")
    ap.add_argument("--malicious", type=float, default=1.0,
                    help="fraction of voters whose randomness may be aligned (default 1 = worst case)")
    ap.add_argument("--lam", type=int, default=128, help="target bits (core-SVP); [FPSW25] used 192")
    ap.add_argument("--no-signature", dest="signature", action="store_false",
                    help="omit the ML-DSA-44 ballot signature (not part of [FPSW25])")
    ap.add_argument("--kmin", type=int, default=4)
    ap.add_argument("--kmax", type=int, default=20)
    ap.add_argument("--delta", type=float, default=1.0036,
                    help="root Hermite factor of the LaZer proofs (default 1.0036; LaZer's own default is 1.0044)")
    ap.add_argument("--report", help="write a markdown report to this file")
    a = ap.parse_args()
    global LNP_DELTA
    LNP_DELTA = a.delta
    if a.candidates > N * 64:
        ap.error("too many candidates")
    if not ESTIMATOR:
        print("note: no lattice estimator found; security is shown only for cached instances\n")
    o = search(a)
    if o is None:
        print("no parameters reach %d bits for k <= %d (or no estimator)" % (a.lam, a.kmax))
        return
    s = sizes(o, a)
    print(text(o, s, a))
    if a.report:
        report(o, s, a, a.report)
        print("\nwritten to %s" % a.report)


if __name__ == "__main__":
    main()
