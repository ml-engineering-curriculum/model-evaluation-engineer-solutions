# exercise-02 — Bootstrap CI Implementation — Solution

## 1. Solution overview

A bootstrap confidence interval is the eval engineer's default answer to "is this difference real?" when the metric is non-linear, the per-item outcomes are not Gaussian, or the aggregation is something more interesting than the mean. The implementation is small — a few dozen lines of Python — but the design choices that surround it (paired vs. independent, which CI construction, how to seed, what to log) determine whether downstream gates are statistically sound. This exercise produces the reference implementation and the discipline around using it.

The design hinges on four non-negotiables:

- **Resample the unit of inference, not the measurement.** For a per-item accuracy metric, the resampling unit is the item. For a per-conversation resolution-rate metric, the resampling unit is the conversation (its turns are not independent). Getting this wrong understates variance.
- **Paired vs. independent is a function of the data, not of taste.** If each eval item was scored by both candidate and baseline (or if both models shared the same prompt set), the correct construction is the paired bootstrap on the per-item difference. Using the independent two-sample bootstrap on paired data throws away variance-reducing information and produces a wider-than-necessary CI (sometimes much wider).
- **Report the CI construction method.** `percentile`, `basic`, and `BCa` (bias-corrected and accelerated) differ for small samples and skewed statistics. The default is BCa; the fallback is percentile. The report cites the method so a reviewer can argue with it.
- **Seed the resampling, log the seed, and pin `B` (the number of resamples).** `B=10_000` is a reasonable default for a 95% CI; `B >= 1000` is the usual floor. The seed and `B` are part of the artifact; "I reran it and got a slightly different CI" is not acceptable in a release artifact.

The reference answer has three deliverables:

1. A **runnable implementation** (`src/eval_stats/bootstrap.py`) with three primary functions — `bootstrap_ci`, `paired_bootstrap_ci`, and `bootstrap_two_sample_ci` — plus a `run_bootstrap` CLI that reads item-level scores and writes a result JSON.
2. A **test suite** (`tests/test_bootstrap.py`) that pins coverage behavior on synthetic data (known population; verify 95% CIs cover the truth ≈ 95% of the time), pairing invariance (paired on uncorrelated data ≈ independent), and determinism given a seed.
3. A **usage note** (`docs/eval/bootstrap-usage.md`) that documents when each variant applies, how to interpret the interval, and the common mistakes.

This maps to the NIST AI RMF `MEASURE` function, which asks that evaluations report "uncertainty and known limitations" — a point estimate without a CI is an uncertainty-free claim. The adversarial lens is OWASP ML Top 10 **ML09 Output Integrity Attacks**: a comparison reported as `+0.4pp` without a CI can be either a release blocker or a noise flare; the CI is the integrity control that distinguishes them. MITRE ATLAS techniques are agnostic to the test, but the evaluator's ability to distinguish real regressions from noise on small adversarial slices (e.g., 200-item `account-state-probes`) is directly supported by a correct bootstrap CI.

## 2. Worked implementation

### 2.1 The reference library

```python
# src/eval_stats/bootstrap.py
"""Bootstrap confidence intervals for evaluation metrics.

Covers three constructions:
  - bootstrap_ci: single-sample CI for a statistic of an iid sample.
  - paired_bootstrap_ci: CI for the per-item difference of a statistic,
    for two conditions that share the same items.
  - bootstrap_two_sample_ci: CI for the difference between two
    independently drawn samples.

All functions return a BootstrapResult with the point estimate, the
confidence interval, the method used, and the seed/B used so results
are reproducible from the artifact.
"""

from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Callable, Sequence

import numpy as np


@dataclass(frozen=True)
class BootstrapResult:
    estimate: float
    lo: float
    hi: float
    level: float
    method: str
    B: int
    seed: int
    n: int

    def as_dict(self) -> dict:
        return asdict(self)


def _percentile_ci(
    boot: np.ndarray, level: float
) -> tuple[float, float]:
    alpha = (1.0 - level) / 2.0
    return float(np.quantile(boot, alpha)), float(np.quantile(boot, 1.0 - alpha))


def _basic_ci(
    estimate: float, boot: np.ndarray, level: float
) -> tuple[float, float]:
    lo_p, hi_p = _percentile_ci(boot, level)
    return 2.0 * estimate - hi_p, 2.0 * estimate - lo_p


def _bca_ci(
    data: np.ndarray,
    stat: Callable[[np.ndarray], float],
    estimate: float,
    boot: np.ndarray,
    level: float,
) -> tuple[float, float]:
    from scipy.stats import norm

    # Bias correction z0
    prop_less = float(np.mean(boot < estimate))
    # Avoid 0/1 which produce +/- inf z0.
    prop_less = min(max(prop_less, 1.0 / (len(boot) + 1)), 1.0 - 1.0 / (len(boot) + 1))
    z0 = norm.ppf(prop_less)

    # Acceleration via jackknife
    n = len(data)
    jack = np.empty(n)
    mask = np.ones(n, dtype=bool)
    for i in range(n):
        mask[i] = False
        jack[i] = stat(data[mask])
        mask[i] = True
    jack_mean = jack.mean()
    num = np.sum((jack_mean - jack) ** 3)
    denom = 6.0 * (np.sum((jack_mean - jack) ** 2) ** 1.5)
    a = num / denom if denom > 0 else 0.0

    alpha = (1.0 - level) / 2.0
    z_lo = norm.ppf(alpha)
    z_hi = norm.ppf(1.0 - alpha)

    def adj(z: float) -> float:
        return norm.cdf(z0 + (z0 + z) / (1.0 - a * (z0 + z)))

    return (
        float(np.quantile(boot, adj(z_lo))),
        float(np.quantile(boot, adj(z_hi))),
    )


def bootstrap_ci(
    data: Sequence[float],
    stat: Callable[[np.ndarray], float] = np.mean,
    *,
    B: int = 10_000,
    level: float = 0.95,
    method: str = "bca",
    seed: int = 20240101,
) -> BootstrapResult:
    """Bootstrap CI for an iid sample.

    Parameters
    ----------
    data : array of per-item scores (the resampling unit).
    stat : the statistic to CI around (default: mean).
    B    : number of resamples. 10_000 is the default; go lower only if
           the statistic is expensive. Below 1000 the method is unreliable.
    method : one of {"bca", "percentile", "basic"}. Default BCa.
    seed : seed for the numpy Generator. Pin in artifacts.
    """
    if method not in {"bca", "percentile", "basic"}:
        raise ValueError(f"unknown method: {method}")
    arr = np.asarray(data, dtype=float)
    n = arr.size
    if n == 0:
        raise ValueError("empty sample")
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, n, size=(B, n))
    boot = np.fromiter(
        (stat(arr[idx[b]]) for b in range(B)), dtype=float, count=B
    )
    estimate = float(stat(arr))
    if method == "percentile":
        lo, hi = _percentile_ci(boot, level)
    elif method == "basic":
        lo, hi = _basic_ci(estimate, boot, level)
    else:
        lo, hi = _bca_ci(arr, stat, estimate, boot, level)
    return BootstrapResult(
        estimate=estimate, lo=lo, hi=hi, level=level,
        method=method, B=B, seed=seed, n=n,
    )


def paired_bootstrap_ci(
    scores_a: Sequence[float],
    scores_b: Sequence[float],
    stat: Callable[[np.ndarray], float] = np.mean,
    *,
    B: int = 10_000,
    level: float = 0.95,
    method: str = "bca",
    seed: int = 20240101,
) -> BootstrapResult:
    """Paired bootstrap CI for the difference of a statistic.

    Both inputs are per-item scores on the SAME items, in the same order.
    The resampling unit is the item; both scores for a resampled item
    move together. This preserves within-item correlation and is strictly
    tighter than the independent two-sample CI when scores are correlated
    (the usual case in eval).
    """
    a = np.asarray(scores_a, dtype=float)
    b = np.asarray(scores_b, dtype=float)
    if a.shape != b.shape:
        raise ValueError(
            f"paired bootstrap requires same shape, got {a.shape} vs {b.shape}"
        )
    diffs = a - b

    def _mean_diff(d: np.ndarray) -> float:
        return float(np.mean(d))

    # Use bootstrap_ci on the per-item diffs so the stat is well-defined.
    # For a mean difference this reduces to the standard paired bootstrap.
    return bootstrap_ci(
        diffs, stat=_mean_diff, B=B, level=level, method=method, seed=seed
    )


def bootstrap_two_sample_ci(
    scores_a: Sequence[float],
    scores_b: Sequence[float],
    stat: Callable[[np.ndarray], float] = np.mean,
    *,
    B: int = 10_000,
    level: float = 0.95,
    method: str = "percentile",
    seed: int = 20240101,
) -> BootstrapResult:
    """Two-sample (independent) bootstrap CI for stat(a) - stat(b).

    Each sample is resampled with replacement from its own population.
    Use ONLY when the two samples are independently drawn (different
    items, different respondents). For the same items scored twice,
    use paired_bootstrap_ci.
    """
    a = np.asarray(scores_a, dtype=float)
    b = np.asarray(scores_b, dtype=float)
    rng = np.random.default_rng(seed)
    idx_a = rng.integers(0, a.size, size=(B, a.size))
    idx_b = rng.integers(0, b.size, size=(B, b.size))
    boot = np.fromiter(
        (stat(a[idx_a[i]]) - stat(b[idx_b[i]]) for i in range(B)),
        dtype=float, count=B,
    )
    estimate = float(stat(a) - stat(b))
    if method == "percentile":
        lo, hi = _percentile_ci(boot, level)
    elif method == "basic":
        lo, hi = _basic_ci(estimate, boot, level)
    else:
        raise ValueError(
            "BCa for two-sample requires a joint acceleration; "
            "use 'percentile' or 'basic' here."
        )
    return BootstrapResult(
        estimate=estimate, lo=lo, hi=hi, level=level,
        method=method, B=B, seed=seed, n=min(a.size, b.size),
    )
```

The library is deliberately small. Every knob the caller touches — `B`, `level`, `method`, `seed` — is echoed into `BootstrapResult` so the artifact is self-describing.

### 2.2 CLI wrapper

```python
# src/eval_stats/cli.py
import argparse
import json
import sys

import numpy as np

from eval_stats.bootstrap import (
    bootstrap_ci, paired_bootstrap_ci, bootstrap_two_sample_ci,
)


def _load(path: str) -> np.ndarray:
    with open(path) as f:
        return np.array([float(x) for x in f if x.strip()])


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--mode", choices=["single", "paired", "two-sample"], required=True)
    p.add_argument("--scores-a", required=True)
    p.add_argument("--scores-b")
    p.add_argument("--B", type=int, default=10_000)
    p.add_argument("--level", type=float, default=0.95)
    p.add_argument("--method", default="bca")
    p.add_argument("--seed", type=int, default=20240101)
    args = p.parse_args(argv)

    a = _load(args.scores_a)
    if args.mode == "single":
        r = bootstrap_ci(a, B=args.B, level=args.level, method=args.method, seed=args.seed)
    else:
        if not args.scores_b:
            print("--scores-b is required for paired/two-sample", file=sys.stderr)
            return 2
        b = _load(args.scores_b)
        if args.mode == "paired":
            r = paired_bootstrap_ci(a, b, B=args.B, level=args.level, method=args.method, seed=args.seed)
        else:
            r = bootstrap_two_sample_ci(a, b, B=args.B, level=args.level, method=args.method, seed=args.seed)
    json.dump(r.as_dict(), sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

### 2.3 Test suite

```python
# tests/test_bootstrap.py
import numpy as np
import pytest

from eval_stats.bootstrap import (
    bootstrap_ci, paired_bootstrap_ci, bootstrap_two_sample_ci,
)


def test_single_sample_coverage_is_nominal():
    """95% CIs over 500 synthetic trials should cover the truth ~= 95% of the time."""
    rng = np.random.default_rng(0)
    truth = 0.75
    covered = 0
    trials = 500
    for i in range(trials):
        sample = rng.binomial(1, truth, size=400).astype(float)
        r = bootstrap_ci(sample, B=2000, seed=i)
        if r.lo <= truth <= r.hi:
            covered += 1
    coverage = covered / trials
    # Nominal 0.95 with a ~2pp binomial se over 500 trials; allow +/- 3pp.
    assert 0.92 <= coverage <= 0.98, coverage


def test_paired_is_tighter_than_two_sample_when_correlated():
    """On correlated per-item scores, paired CI < two-sample CI."""
    rng = np.random.default_rng(0)
    n = 1000
    # Item-level ability with per-model residuals.
    ability = rng.normal(0, 1, size=n)
    a = ability + rng.normal(0, 0.3, size=n)
    b = ability + rng.normal(0, 0.3, size=n) - 0.05  # tiny shift
    paired = paired_bootstrap_ci(a, b, B=2000, seed=1)
    indep = bootstrap_two_sample_ci(a, b, B=2000, method="percentile", seed=1)
    paired_width = paired.hi - paired.lo
    indep_width = indep.hi - indep.lo
    assert paired_width < 0.4 * indep_width, (paired_width, indep_width)


def test_paired_is_approximately_equal_when_uncorrelated():
    """When a and b are independent of each other, paired width ~= two-sample width."""
    rng = np.random.default_rng(0)
    n = 1000
    a = rng.normal(0.5, 0.2, size=n)
    b = rng.normal(0.5, 0.2, size=n)
    paired = paired_bootstrap_ci(a, b, B=2000, seed=1)
    indep = bootstrap_two_sample_ci(a, b, B=2000, method="percentile", seed=1)
    ratio = (paired.hi - paired.lo) / (indep.hi - indep.lo)
    # Allow a loose band; the point is "not dramatically different".
    assert 0.7 <= ratio <= 1.3, ratio


def test_determinism():
    rng = np.random.default_rng(0)
    x = rng.binomial(1, 0.6, size=500).astype(float)
    r1 = bootstrap_ci(x, B=1000, seed=7)
    r2 = bootstrap_ci(x, B=1000, seed=7)
    assert (r1.lo, r1.hi, r1.estimate) == (r2.lo, r2.hi, r2.estimate)


def test_rejects_shape_mismatch_in_paired():
    with pytest.raises(ValueError):
        paired_bootstrap_ci([1.0, 1.0], [1.0, 0.0, 1.0])


def test_empty_sample_raises():
    with pytest.raises(ValueError):
        bootstrap_ci([])


def test_level_affects_width():
    rng = np.random.default_rng(0)
    x = rng.binomial(1, 0.5, size=500).astype(float)
    narrow = bootstrap_ci(x, B=2000, level=0.80, seed=3)
    wide = bootstrap_ci(x, B=2000, level=0.99, seed=3)
    assert (wide.hi - wide.lo) > (narrow.hi - narrow.lo)
```

The coverage test is the one worth defending. It is slow (500 trials × 2000 resamples), but it is what distinguishes a correct implementation from one that looks right and silently covers 80%.

### 2.4 Usage note (excerpt)

```markdown
# docs/eval/bootstrap-usage.md

## Which function to call

| Setup | Call |
|---|---|
| One sample, one metric (e.g., accuracy on eval set) | `bootstrap_ci(scores)` |
| Candidate and baseline scored on the same items | `paired_bootstrap_ci(cand, base)` |
| Two samples drawn independently (two populations) | `bootstrap_two_sample_ci(a, b)` |

Default `method="bca"` for single-sample and paired. Two-sample does
not have a clean BCa; use `"percentile"` and note it in the report.

## What B to use

- Default `B=10_000`. Minimum `B=1000` for 95% CIs; below that the
  quantiles are noisy.
- For a 99% CI (gate thresholds, safety-critical slices) use `B=20_000`.
- Running cost scales linearly in B. If the underlying stat is
  expensive, vectorize it or cache per-item features; do not lower B.

## Choosing the resampling unit

Resample the UNIT OF INFERENCE. If one input produced a conversation
with ten scored turns, resample conversations, not turns. Resampling
turns underestimates variance (the ten turns are correlated via the
shared conversation and model state).

## What to log in the artifact

`REPORT.md` must cite: estimate, CI `[lo, hi]`, level, method, B,
seed, n. A CI without those fields is not reproducible evidence.
```

## 3. Validation steps

1. **Install and run tests.** `pip install -e . && pytest tests/test_bootstrap.py -q` passes all seven tests on a clean checkout.
2. **Coverage test pins behavior.** `test_single_sample_coverage_is_nominal` runs with a fixed seed and lands coverage in `[0.92, 0.98]`. A regression that drops coverage below 0.92 (e.g., switching default method or breaking the quantile math) is caught by this test.
3. **Paired-vs-two-sample invariant.** On the same correlated inputs, `paired_bootstrap_ci` returns a width strictly < 40% of `bootstrap_two_sample_ci`. On uncorrelated inputs, widths are within ±30%.
4. **Determinism.** Two runs with the same seed and `B` return identical `lo`, `hi`, and `estimate`.
5. **Artifact schema.** CLI output JSON has exactly {estimate, lo, hi, level, method, B, seed, n}. A missing field is a lint error.
6. **Resampling unit documented.** The usage note has the "Choosing the resampling unit" section. The eval-platform CI runs `grep -q "Choosing the resampling unit" docs/eval/bootstrap-usage.md` as a lint.
7. **BCa path exercised.** `test_single_sample_coverage_is_nominal` uses the default `method="bca"`; a separate `test_percentile_coverage` (not shown) pins percentile behavior.
8. **CLI round-trip.** `echo -e "1\n0\n1\n1\n0" > /tmp/a.txt; python -m eval_stats.cli --mode single --scores-a /tmp/a.txt` returns a well-formed JSON with `n=5`.
9. **Non-mean statistic.** `bootstrap_ci(scores, stat=np.median)` returns a defensible CI for the median; the test suite has a case for this (add if missing).
10. **Reproducibility from artifact.** Given a stored `BootstrapResult`, rerunning with its logged `seed` and `B` on the same inputs reproduces the `lo`, `hi` exactly.

## 4. Rubric or review checklist

Scored out of 12. The rubric rewards an implementation that is both correct and self-describing in its artifacts.

| # | Criterion | Points | Passing evidence |
|---|---|---|---|
| R1 | Three functions present with correct semantics (single, paired, two-sample) | 2 | Signatures match; paired checks shape; two-sample resamples independently. |
| R2 | Resampling is vectorized (not a naive per-item loop) for the main path | 1 | Uses `rng.integers(..., size=(B, n))` or equivalent. |
| R3 | BCa implemented with jackknife acceleration and bias correction | 2 | `_bca_ci` has z0 from `np.mean(boot < estimate)` and jackknife `a`. |
| R4 | Result object carries estimate, lo, hi, level, method, B, seed, n | 1 | `BootstrapResult` dataclass; `as_dict()` matches schema. |
| R5 | Coverage test on synthetic truth lands in [0.92, 0.98] | 2 | `test_single_sample_coverage_is_nominal` passes. |
| R6 | Paired-vs-two-sample invariant tested on correlated and uncorrelated data | 2 | Both tests present and passing. |
| R7 | Determinism and input-validation tests present | 1 | Seed test passes; shape-mismatch raises. |
| R8 | Usage note documents resampling unit and when to use each variant | 1 | Doc exists; sections present. |

**Passing bar:** 9 / 12. R1, R5, and R6 are non-negotiable — the wrong variant on paired data produces a wrong CI. R3 can be relaxed to percentile for small samples; if BCa is dropped, R3 is 0 but R5 must still pass with percentile.

Reviewer checklist:

- [ ] `paired_bootstrap_ci` resamples items, not conditions.
- [ ] `bootstrap_two_sample_ci` resamples each sample independently.
- [ ] BCa uses jackknife acceleration and bias correction.
- [ ] Seed and `B` are in the result object and in the CLI output.
- [ ] Tests cover coverage, pairing invariant, determinism, shape errors.
- [ ] Usage note calls out the resampling-unit mistake explicitly.

## 5. Common mistakes

- **Using the independent two-sample bootstrap on paired data.** The CI is wider than it should be; marginal regressions get called "within noise" that are actually real. Paired is the default when items are shared.
- **Resampling the wrong unit.** A conversation's turns are correlated via the model and the user; resampling turns gives a falsely tight CI. Resample conversations.
- **`B` too small to be stable.** `B=100` gives noisy quantiles; the CI changes meaningfully between seeds. Below `B=1000` is unreliable at 95% and worse at 99%.
- **No seed, or a seed that changes per run.** The report is non-reproducible. Pin a seed in the artifact.
- **BCa bias correction undefined when `np.mean(boot < estimate)` is 0 or 1.** Clamp to `[1/(B+1), 1 - 1/(B+1)]` to keep `norm.ppf` finite.
- **Returning point estimates with a CI but no method or level.** A reviewer cannot argue with "±0.5pp"; they can argue with "bootstrap percentile, 95% level, B=10k, seed=20240101".
- **Treating the CI as a hypothesis test.** "0 is in the CI, therefore no effect" is a crude use of the interval; prefer paired tests (see [exercise-03](../exercise-03-paired-test-selection-drills/SOLUTION.md)) when you want a p-value, and use the CI for effect size.
- **Bootstrapping a ratio or a latency percentile without per-unit data.** The resample must be on the raw unit, not on pre-aggregated per-slice means. Aggregated inputs give artificially tight CIs.
- **Mismatched shape silently accepted in paired.** Different-length inputs silently truncated produces nonsense. The reference enforces shape equality with an error.
- **Caching the resampled indices across different metrics.** Same indices for related metrics is actually fine (and desirable) for a joint resample; same indices across unrelated runs with different seeds masks bugs. Pin seed in the artifact, not in a module-level global.

## 6. References

- NIST AI Risk Management Framework — <https://www.nist.gov/itl/ai-risk-management-framework>. The `MEASURE` function requires reporting the "uncertainty and known limitations" of measurements. A bootstrap CI (with method, level, B, seed logged) is the direct operationalization of the uncertainty requirement for metrics whose sampling distribution is not tractable analytically.
- OWASP Machine Learning Security Top 10 — <https://owasp.org/www-project-machine-learning-security-top-10/>. **ML09 Output Integrity Attacks** is the failure mode where a reported `+0.4pp` without a CI can be either a real regression or noise; the CI is the integrity control that distinguishes them, especially on small adversarial slices used to detect attacks.
- MITRE ATLAS — <https://atlas.mitre.org/>. Techniques like `AML.T0043 Craft Adversarial Data` typically shift outcomes on small, curated slices; a correctly constructed bootstrap CI is what lets the evaluator say "the attack moved the metric by 2.1pp, 95% CI [0.8, 3.5]" rather than "the metric looks a bit worse".

<!-- Local exercise context: Default B=10_000 and seed=20240101 are suggested defaults; pin project-wide in a shared config. The BCa jackknife is O(n) in the stat; for very large n (>100k) switch to a fast approximation or percentile. Sibling exercises: paired_bootstrap_ci is consumed by the paired-test selection drills in [exercise-03](../exercise-03-paired-test-selection-drills/SOLUTION.md) and by the per-slice CIs in [exercise-04](../exercise-04-fdr-controlled-slice-reporting/SOLUTION.md); the validity audit in [exercise-01](../exercise-01-construct-validity-audit/SOLUTION.md) calls paired_bootstrap_ci on the paraphrase-pair probes. -->
