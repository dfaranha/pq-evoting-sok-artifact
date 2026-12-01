"""Minimal numeric stand-in for the parts of sage.all used by lattice-estimator.
Double precision only. NOT Sage: used to run the estimator where Sage is unavailable."""
import math, functools, operator
import mpmath
from scipy import optimize as _opt, special as _sp, stats as _st

def _wrap(x):
    if isinstance(x, bool):
        return x
    if isinstance(x, int):
        return SInt(x)
    if isinstance(x, float):
        return SFloat(x)
    return x

class SFloat(float):
    def n(self, *a, **k): return SFloat(self)
    def log(self, b=None): return log(self, b)
    def sqrt(self): return SFloat(math.sqrt(self))
    def exp(self): return exp(self)
    def round(self, mode=None):
        if mode == "down": return SInt(math.floor(self))
        if mode == "up": return SInt(math.ceil(self))
        return round(self)
    def prec(self): return 53
    def parent(self): return RR
    def is_infinity(self): return math.isinf(self)
    def is_NaN(self): return math.isnan(self)
    def __repr__(self): return float.__repr__(self)
    def __hash__(self): return float.__hash__(self)

class SInt(int):
    def n(self, *a, **k): return SFloat(self)
    def log(self, b=None): return log(self, b)
    def sqrt(self): return sqrt(self)
    def nbits(self): return int(self).bit_length()
    def round(self, mode=None): return self
    def parent(self): return ZZ
    def __hash__(self): return int.__hash__(self)
    def __truediv__(self, o):
        r = int.__truediv__(self, o) if not isinstance(o, float) else float(self) / o
        return _wrap(r) if r is not NotImplemented else r
    def __rtruediv__(self, o):
        return _wrap(float(o) / float(self))

def _binop(name):
    f = getattr(float, name)
    def g(self, *a):
        try:
            r = f(self, *a)
        except OverflowError:
            r = math.inf
        return _wrap(r) if r is not NotImplemented else r
    return g
for _n in ["__add__", "__radd__", "__sub__", "__rsub__", "__mul__", "__rmul__", "__truediv__",
           "__rtruediv__", "__pow__", "__rpow__", "__neg__", "__abs__", "__mod__", "__floordiv__"]:
    setattr(SFloat, _n, _binop(_n))

def _ibinop(name):
    f = getattr(int, name)
    def g(self, *a):
        r = f(self, *a)
        return _wrap(r) if r is not NotImplemented else r
    return g
for _n in ["__add__", "__radd__", "__sub__", "__rsub__", "__mul__", "__rmul__", "__pow__",
           "__neg__", "__abs__", "__mod__", "__floordiv__", "__rfloordiv__"]:
    setattr(SInt, _n, _ibinop(_n))

oo = SFloat(math.inf)
Infinity = oo
pi = SFloat(math.pi)
e = SFloat(math.e)
euler_gamma = SFloat(0.5772156649015329)

class _Field:
    def __init__(self, prec=53, integer=False):
        self._prec, self._int = prec, integer
    def __call__(self, x):
        if self._int:
            if isinstance(x, float) and math.isinf(x):
                raise TypeError("cannot coerce infinity to ZZ")
            return SInt(int(x))
        if self._prec > 53:
            mpmath.mp.prec = max(mpmath.mp.prec, self._prec)
            return mpmath.mpf(x if not isinstance(x, str) else x)
        if isinstance(x, str):
            x = float(x)
        try:
            return SFloat(float(x))
        except OverflowError:
            return SFloat(math.inf if x > 0 else -math.inf)
    def prec(self): return self._prec
    def pi(self): return pi
    def __repr__(self): return "ZZ" if self._int else "RealField(%d)" % self._prec
    def __eq__(self, o): return isinstance(o, _Field) and o._int == self._int
    def __hash__(self): return hash(self._int)

RR = _Field(53); RDF = RR; ZZ = _Field(integer=True)
def RealField(prec=53): return _Field(prec)
def QQ(x): return SFloat(float(x)) if not isinstance(x, int) else SInt(x)
def parent(x):
    if _ismp(x): return _Field(mpmath.mp.prec)
    if isinstance(x, int): return ZZ
    return RR

def _ismp(x): return isinstance(x, mpmath.mpf)
def log(x, b=None):
    if _ismp(x):
        return mpmath.log(x) if b is None else mpmath.log(x, b)
    try:
        if x == 0: return SFloat(-math.inf)
        if isinstance(x, float) and math.isinf(x): return oo
        r = math.log(x) if b is None else math.log(x, b)
    except (ValueError, TypeError):
        r = float(mpmath.log(x) if b is None else mpmath.log(x, b))
    return SFloat(r)
def exp(x):
    if _ismp(x): return mpmath.exp(x)
    try: return SFloat(math.exp(x))
    except OverflowError: return oo
def sqrt(x):
    if _ismp(x): return mpmath.sqrt(x)
    return SFloat(math.sqrt(x))
def floor(x):
    if _ismp(x): return SInt(int(mpmath.floor(x)))
    if isinstance(x, float) and math.isinf(x): return x
    return SInt(math.floor(x))
def ceil(x):
    if _ismp(x): return SInt(int(mpmath.ceil(x)))
    if isinstance(x, float) and math.isinf(x): return x
    return SInt(math.ceil(x))
_pyround = round
def round(x, ndigits=None):
    if ndigits is not None: return SFloat(_pyround(x, ndigits))
    if isinstance(x, float) and math.isinf(x): return x
    return SInt(math.floor(x + 0.5) if x >= 0 else -math.floor(-x + 0.5))
def binomial(n, k):
    if isinstance(n, int) and isinstance(k, int) and not isinstance(n, bool):
        if k < 0 or n < 0 or k > n: return SInt(0)
        return SInt(math.comb(int(n), int(k)))
    return SFloat(_sp.binom(float(n), float(k)))
def erf(x): return SFloat(math.erf(x))
def zeta(x): return SFloat(float(mpmath.zeta(x)))
def tanh(x): return SFloat(math.tanh(x))
def coth(x): return SFloat(1 / math.tanh(x))
def prod(xs, z=None):
    r = 1 if z is None else z
    for x in xs: r = r * x
    return _wrap(r)
def cached_function(f):
    c = functools.lru_cache(maxsize=None)(f)
    @functools.wraps(f)
    def g(*a, **k):
        try: return c(*a, **k)
        except TypeError: return f(*a, **k)
    return g

def find_root(f, a, b, xtol=1e-12, rtol=4.5e-16, maxiter=100, full_output=False):
    try:
        fa, fb = float(f(a)), float(f(b))
    except Exception as ex:
        raise RuntimeError(str(ex))
    if fa == 0: return SFloat(a)
    if fb == 0: return SFloat(b)
    if fa * fb > 0:
        raise RuntimeError("f appears to have no zero on the interval")
    try:
        return SFloat(_opt.brentq(lambda x: float(f(x)), a, b, xtol=xtol, rtol=max(rtol, 4.5e-16), maxiter=maxiter))
    except Exception as ex:
        raise RuntimeError(str(ex))

class RealDistribution:
    def __init__(self, kind, params):
        if kind == "chisquared": self.d = _st.chi2(params)
        elif kind == "beta": self.d = _st.beta(*params)
        elif kind == "gaussian": self.d = _st.norm(0, params)
        else: raise NotImplementedError(kind)
    def cum_distribution_function(self, x): return SFloat(self.d.cdf(float(x)))
    def distribution_function(self, x): return SFloat(self.d.pdf(float(x)))
    def cum_distribution_function_inv(self, x): return SFloat(self.d.ppf(float(x)))

def var(*a, **k): raise NotImplementedError("symbolics not available in shim")
def find_fit(*a, **k): raise NotImplementedError("find_fit not available in shim")
def line(*a, **k): raise NotImplementedError("plotting not available in shim")
def set_random_seed(*a, **k): pass
def PowerSeriesRing(*a, **k): raise NotImplementedError("PowerSeriesRing not available in shim")
