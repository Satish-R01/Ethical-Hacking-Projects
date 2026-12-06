"""Chi-square helpers without scipy."""
import math


def _gser(a, x):
    ap, s, d = a, 1.0 / a, 1.0 / a
    for _ in range(300):
        ap += 1
        d *= x / ap
        s += d
        if abs(d) < abs(s) * 1e-12:
            break
    return s * math.exp(-x + a * math.log(x) - math.lgamma(a))


def _gcf(a, x):
    tiny = 1e-300
    b = x + 1 - a
    c = 1 / tiny
    d = 1 / b
    h = d
    for i in range(1, 300):
        an = -i * (i - a)
        b += 2
        d = an * d + b
        d = tiny if abs(d) < tiny else d
        c = b + an / c
        c = tiny if abs(c) < tiny else c
        d = 1 / d
        de = d * c
        h *= de
        if abs(de - 1) < 1e-12:
            break
    return math.exp(-x + a * math.log(x) - math.lgamma(a)) * h


def chi2_sf(x, df):
    """P(chi2 >= x) for df degrees of freedom."""
    if df <= 0:
        return 1.0
    if x <= 0:
        return 1.0
    a, hx = df / 2.0, x / 2.0
    return 1 - _gser(a, hx) if hx < a + 1 else _gcf(a, hx)


def pov_chi(samples):
    """Westfeld pairs-of-values test. Returns p that the block is LSB-embedded (0..1)."""
    h = [0] * 256
    for v in samples:
        h[v] += 1
    chi, k = 0.0, 0
    for i in range(0, 256, 2):
        e = (h[i] + h[i + 1]) / 2.0
        if e >= 4:
            chi += (h[i] - e) ** 2 / e
            k += 1
    return chi2_sf(chi, k - 1) if k > 1 else 0.0
