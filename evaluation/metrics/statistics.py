"""Numerical summaries and binomial confidence intervals."""
import math
import statistics


def percentile(values: list[float], p: int) -> float | None:
    """p-th percentile with linear interpolation (statistics.quantiles, 'inclusive' = the usual definition)."""
    if not values:
        return None
    if len(values) == 1:
        return round(values[0], 2)
    return round(statistics.quantiles(values, n=100, method="inclusive")[p - 1], 2)


def summary(values: list[float]) -> dict:
    vals = [v for v in values if v is not None]
    return {"n": len(vals), "mean": round(statistics.fmean(vals), 2) if vals else None,
            "p50": percentile(vals, 50), "p95": percentile(vals, 95), "max": round(max(vals), 2) if vals else None}


def _binom_cdf(k: int, n: int, p: float) -> float:
    return sum(math.comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(k + 1))


def clopper_pearson(k: int, n: int, confidence: float = 0.95) -> tuple[float, float] | None:
    """Exact (Clopper-Pearson) confidence interval of a proportion k/n: the bounds solve
    P(X >= k | p_lo) = alpha/2 and P(X <= k | p_hi) = alpha/2 (Clopper & Pearson, Biometrika 26, 1934). Solved by
    bisection on the binomial CDF, so no statistics package is needed. With k = n the lower bound is (alpha/2)^(1/n):
    5/5 detections only show a rate >= 0.478 at 95 %."""
    if n <= 0 or not 0 <= k <= n:
        return None
    alpha = 1 - confidence

    def solve(f, lo=0.0, hi=1.0):
        for _ in range(80):
            mid = (lo + hi) / 2
            lo, hi = (mid, hi) if f(mid) else (lo, mid)
        return (lo + hi) / 2

    lower = 0.0 if k == 0 else solve(lambda p: 1 - _binom_cdf(k - 1, n, p) < alpha / 2)
    upper = 1.0 if k == n else solve(lambda p: _binom_cdf(k, n, p) > alpha / 2)
    return round(lower, 3), round(upper, 3)


def _with_intervals(b: dict, fp_key: str | tuple[str, ...] = "fp") -> dict:
    fp = b[fp_key] if isinstance(fp_key, str) else sum(b[k] for k in fp_key)
    # Use raw counts, never rounded rates. A missing denominator is not a measured zero.
    b["f1"] = (round(2 * b["tp"] / (2 * b["tp"] + fp + b["fn"]), 3)
               if b["precision"] is not None and b["recall"] is not None else None)
    b["recall_ci95"] = clopper_pearson(b["tp"], b["tp"] + b["fn"])
    b["precision_ci95"] = clopper_pearson(b["tp"], b["tp"] + fp)
    return b
