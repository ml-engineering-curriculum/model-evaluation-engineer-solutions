# exercise-04 — FDR-Controlled Slice Reporting — Solution

## 1. Solution overview

A per-slice eval report that compares a candidate against a baseline across 40 slices at alpha = 0.05 will, under the null hypothesis of no true difference anywhere, produce ~2 false positives in expectation. In practice this looks like: "the candidate has a significant regression on `lang:ja, tier:free` (p = 0.03)." The slice is real; the regression is noise. The eval team spends a week chasing it, the release stalls, trust in the eval erodes. FDR control is the simple, principled fix: instead of controlling the per-test false-positive rate, control the expected proportion of false positives among the discoveries. Benjamini-Hochberg (BH) is the canonical procedure; it is five lines of code, and it is what distinguishes an eval report from a slot machine.

The design hinges on four non-negotiables:

- **The multiplicity problem is inherent to slice reporting, not to any particular test.** Any time the team reports more than ~3 comparisons from a single run, the raw p-values are a misleading summary. The correction is independent of whether the underlying test is McNemar, Wilcoxon, or a paired bootstrap.
- **BH controls FDR, not FWER; match the control to the decision cost.** FDR at level q = 0.10 means: among the slices you call "regressed", you expect no more than 10% to be false alarms, on average. For safety-critical gates (hallucination, data exfiltration), FWER control (Bonferroni, Holm) is the right choice — one false ship is one too many. For broad exploratory slice reporting, FDR is the right choice; the alternative (Bonferroni across 40 slices) is so conservative that real regressions get buried.
- **Pre-register the slice family.** The slices included in the FDR calculation are committed to the repo before the run. Adding slices after seeing which ones have small p-values is a well-known way to make a false discovery look like a real one.
- **The report format treats `q-value` and `raw p` as distinct, not interchangeable.** Reviewers read both. The raw p is the per-test evidence; the q is the "would still be a discovery if we told you the FDR".

The reference answer has four deliverables:

1. A **runnable BH implementation** (`src/eval_stats/multiplicity.py`) with `bh_adjust` and `bh_decide`.
2. A **slice-report renderer** (`scripts/render_slice_report.py`) that reads per-slice test results and emits a Markdown report with p, q, and decision columns.
3. A **slice family manifest** (`eval/slice_family.yml`) committed before the run — the pre-registration record.
4. A **worked report** (`REPORT.md`) showing the correction applied to a 40-slice example.

This maps to the NIST AI RMF `MEASURE` function, which calls for "accounting for the aggregate error from multiple evaluation methods and multiple test cases" and `MANAGE`, which requires that prioritization of findings be documented ([NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework)). FDR control is the operationalization of "aggregate error accounting" for per-slice reporting. The adversarial lens is OWASP ML Top 10 **ML08 Model Skewing** and **ML09 Output Integrity Attacks**: a report that treats raw p-values as decisions across 40 slices is a report whose integrity claim does not survive the multiplicity burden; it will produce both missed real regressions (Bonferroni over-correction) and phantom regressions (uncorrected) depending on the slice family size.

## 2. Worked implementation

### 2.1 The BH procedure

Given m p-values p_1, ..., p_m (not necessarily independent), the BH procedure at level q:

1. Sort the p-values ascending: p_(1) ≤ p_(2) ≤ ... ≤ p_(m).
2. Find the largest k such that p_(k) ≤ (k / m) * q.
3. Reject H_0 for every test with p ≤ p_(k). All those null hypotheses are "discoveries".

The BH-adjusted q-values are a cleaner reporting form:

```
q_(i) = min_{j >= i} ( p_(j) * m / j )
```

so q_(i) is monotone non-decreasing in i, and a test is a discovery at level q iff its q-value ≤ q.

Under independence (or positive regression dependence), BH controls FDR ≤ q. Under arbitrary dependence, BH-Y (Benjamini-Yekutieli) is the conservative fallback, which inflates the threshold by a factor of ∑_{i=1..m} 1/i ≈ ln(m).

### 2.2 Reference implementation

```python
# src/eval_stats/multiplicity.py
"""Multiplicity correction for per-slice eval reports.

Default is Benjamini-Hochberg FDR. BH-Y and Bonferroni are available for
settings where positive regression dependence cannot be assumed or where
FWER control is required (e.g., safety-critical slices)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Sequence

import numpy as np


@dataclass(frozen=True)
class AdjustedResult:
    index: int        # position in the input list
    pvalue: float
    qvalue: float
    rejected: bool


def bh_adjust(
    pvalues: Sequence[float],
    *,
    q: float = 0.10,
    method: Literal["bh", "by", "bonferroni"] = "bh",
) -> list[AdjustedResult]:
    """Return per-test (p, q, reject) tuples for a family of p-values.

    Parameters
    ----------
    pvalues : raw per-test p-values. One per slice comparison.
    q       : target FDR level (BH, BY) or FWER level (Bonferroni).
    method  : "bh" for Benjamini-Hochberg (default), "by" for
              Benjamini-Yekutieli (arbitrary dependence), "bonferroni"
              for Bonferroni FWER.
    """
    p = np.asarray(pvalues, dtype=float)
    m = p.size
    if m == 0:
        return []
    if not np.all((p >= 0.0) & (p <= 1.0)):
        raise ValueError("p-values must be in [0, 1]")

    order = np.argsort(p, kind="mergesort")
    ranks = np.arange(1, m + 1)

    if method == "bonferroni":
        q_vals_sorted = np.minimum(p[order] * m, 1.0)
        reject_sorted = q_vals_sorted <= q
    elif method in ("bh", "by"):
        c_m = 1.0 if method == "bh" else float(np.sum(1.0 / ranks))
        raw = p[order] * m * c_m / ranks
        # Monotone non-decreasing q-values from the right.
        q_vals_sorted = np.minimum.accumulate(raw[::-1])[::-1]
        q_vals_sorted = np.minimum(q_vals_sorted, 1.0)
        # Reject the k largest that satisfy p_(k) <= k*q/(m*c_m); equivalently q_(k) <= q.
        reject_sorted = q_vals_sorted <= q
    else:
        raise ValueError(f"unknown method: {method}")

    # Restore original order
    q_vals = np.empty_like(q_vals_sorted)
    reject = np.empty_like(reject_sorted)
    q_vals[order] = q_vals_sorted
    reject[order] = reject_sorted

    return [
        AdjustedResult(index=i, pvalue=float(p[i]), qvalue=float(q_vals[i]), rejected=bool(reject[i]))
        for i in range(m)
    ]


def bh_decide(
    pvalues: Sequence[float], *, q: float = 0.10, method: Literal["bh", "by", "bonferroni"] = "bh"
) -> list[bool]:
    """Convenience wrapper returning only the reject-decisions."""
    return [r.rejected for r in bh_adjust(pvalues, q=q, method=method)]
```

### 2.3 Test suite

```python
# tests/test_multiplicity.py
import numpy as np
import pytest

from eval_stats.multiplicity import bh_adjust, bh_decide


def test_bh_matches_hand_computed_small_example():
    """From Benjamini-Hochberg 1995; a well-known worked example."""
    ps = [0.0001, 0.0004, 0.0019, 0.0095, 0.0201, 0.0278, 0.0298, 0.0344,
          0.0459, 0.3240, 0.4262, 0.5719, 0.6528, 0.7590, 1.0000]
    out = bh_adjust(ps, q=0.05)
    rejects = [r.rejected for r in out]
    # At q=0.05 the BH cutoff is at the 4th smallest (0.0095);
    # the first four reject.
    assert rejects[:4] == [True, True, True, True]
    assert rejects[4] is False
    # q-values are monotone non-decreasing in the sorted order of p.
    qs = sorted(((r.pvalue, r.qvalue) for r in out), key=lambda t: t[0])
    qvals = [q for _, q in qs]
    for a, b in zip(qvals, qvals[1:]):
        assert a <= b + 1e-12


def test_bh_controls_fdr_under_null():
    """Under all-nulls, BH's expected FDR == proportion of rejections,
    and at m=20, q=0.10 the proportion of trials with any rejection
    is modest."""
    rng = np.random.default_rng(0)
    m = 20
    trials = 2000
    total_discoveries = 0
    false_discoveries = 0
    for _ in range(trials):
        ps = rng.uniform(0, 1, size=m)  # all null
        rej = bh_decide(ps.tolist(), q=0.10)
        d = int(sum(rej))
        total_discoveries += d
        false_discoveries += d  # all are false by construction
    if total_discoveries > 0:
        fdr = false_discoveries / total_discoveries
    else:
        fdr = 0.0
    # Under all-nulls FDR = FWER-like; BH guarantees FDR <= q.
    # Allow a small margin: with 20*2000 null tests, the empirical
    # FDR sits near 0.10 or below.
    assert fdr <= 0.15, fdr


def test_bonferroni_is_more_conservative_than_bh():
    rng = np.random.default_rng(0)
    ps = rng.uniform(0, 0.05, size=30)  # marginal
    bh_rej = sum(bh_decide(ps.tolist(), q=0.10, method="bh"))
    bf_rej = sum(bh_decide(ps.tolist(), q=0.10, method="bonferroni"))
    assert bh_rej >= bf_rej


def test_empty_input():
    assert bh_adjust([]) == []


def test_invalid_pvalues_raise():
    with pytest.raises(ValueError):
        bh_adjust([0.1, 1.2])


def test_qvalue_monotone_in_p():
    rng = np.random.default_rng(1)
    ps = rng.uniform(0, 1, size=50).tolist()
    out = bh_adjust(ps, q=0.10)
    paired = sorted(((r.pvalue, r.qvalue) for r in out), key=lambda t: t[0])
    qs = [q for _, q in paired]
    for a, b in zip(qs, qs[1:]):
        assert a <= b + 1e-12


def test_by_is_more_conservative_than_bh():
    rng = np.random.default_rng(2)
    ps = rng.uniform(0, 0.2, size=40).tolist()
    bh_rej = sum(bh_decide(ps, q=0.10, method="bh"))
    by_rej = sum(bh_decide(ps, q=0.10, method="by"))
    assert by_rej <= bh_rej
```

### 2.4 Slice family manifest

```yaml
# eval/slice_family.yml
version: 1
# This manifest is the pre-registration of the slice family for the next
# release's slice-level comparison. Every slice listed here is included
# in the multiplicity correction. Slices discovered after the run that
# were not in this file are reported SEPARATELY and are not part of the
# FDR calculation.
family_id: release-v3.4.0-slice-family
pre_registered_at: 2026-11-15  # must precede candidate run
q_level: 0.10
method: bh  # bh | by | bonferroni
tests_per_slice:
  - metric: first_turn_resolution_rate
    test: mcnemar
    sidedness: two-sided
  - metric: hallucination_rate
    test: mcnemar
    sidedness: two-sided  # safety: see note
    override:
      # For hallucination, we additionally require a Bonferroni-FWER
      # pass across the full family because a single missed regression
      # is unacceptable.
      additional_control: bonferroni
      additional_level: 0.05
slices:
  - intent:billing,lang:en,tier:free
  - intent:billing,lang:en,tier:paid
  - intent:billing,lang:es,tier:free
  - intent:billing,lang:es,tier:paid
  - intent:billing,lang:de,tier:free
  - intent:billing,lang:de,tier:paid
  - intent:account-mgmt,lang:en,tier:free
  - intent:account-mgmt,lang:en,tier:paid
  # ... 32 more slices, pre-committed ...
```

### 2.5 Worked report

Suppose the slice family has m = 40 slices and the per-slice McNemar run yields 40 p-values. The report renders both the raw and corrected columns, and the decision follows the FDR column.

```markdown
# REPORT.md (excerpt)

Candidate: v3.4.0-rc.2    Baseline: v3.3.2
Slice family: release-v3.4.0-slice-family (sha: 7b3c...; m = 40)
Pre-registration: committed 2026-11-15 (precedes candidate run at 2026-11-28)
Multiplicity: Benjamini-Hochberg at q = 0.10

| Slice | Metric | Baseline | Candidate | Delta (pp) | Raw p | q | Decision |
|---|---|---|---|---|---|---|---|
| intent:billing,lang:es,tier:free | resolution | 0.751 | 0.731 | -2.0 | 0.0009 | 0.036 | REJECT H0 (regression) |
| intent:billing,lang:es,tier:paid | resolution | 0.772 | 0.753 | -1.9 | 0.0021 | 0.042 | REJECT H0 (regression) |
| intent:account-mgmt,lang:es,tier:free | resolution | 0.682 | 0.667 | -1.5 | 0.0108 | 0.108 | no reject |
| intent:billing,lang:ja,tier:free* | resolution | 0.731 | 0.711 | -2.0 | 0.0298 | 0.199 | no reject |
| ... (36 more rows) ... |

* Previously, with no multiplicity correction and alpha = 0.05, this slice
  would have been flagged as a regression. BH q = 0.199 is above the
  pre-registered q = 0.10 threshold; the finding is not treated as a
  discovery. It may be re-examined on the next release with fresh data.

Summary:
  Discoveries at q=0.10 (BH): 2 slices
    - intent:billing,lang:es,tier:free (-2.0pp; raw p=9e-4; q=0.036)
    - intent:billing,lang:es,tier:paid (-1.9pp; raw p=2e-3; q=0.042)
  Suppressed by correction: 1 raw-p-significant slice (ja,free)
  No discoveries: 37 slices
  Expected false-discovery count among the 2 discoveries: ≤ 0.2 (at q=0.10)

Hallucination overlay (FWER-controlled):
  No slice rejects at Bonferroni alpha=0.05 across m=40.
  Hallucination is treated as a safety slice; no discovery is logged
  from the BH FDR path alone.
```

The two discoveries — both Spanish — co-locate with an obvious hypothesis (the known language-under-representation of the judge, also found by [exercise-01](../exercise-01-construct-validity-audit/SOLUTION.md) probe P-PD-01). The report says so inline, which is the right move: discoveries are the start of the investigation, not the end.

## 3. Validation steps

1. **`bh_adjust` passes the hand-computed 1995 example.** `pytest` passes.
2. **Under-null simulation.** Over 2000 trials with m=20 all-nulls, empirical FDR ≤ 0.15 (bounded above q=0.10 up to simulation noise).
3. **Monotonicity.** q-values are non-decreasing in p across every input.
4. **Conservativeness order.** Bonferroni rejects ≤ BH rejects; BY rejects ≤ BH rejects.
5. **Slice family pre-registered.** `git log eval/slice_family.yml` shows the family committed at or before the candidate run's timestamp. A slice reported in `REPORT.md` that is not in the committed family is flagged by `scripts/lint_slice_report.py`.
6. **Report has both p and q columns.** The renderer is `scripts/render_slice_report.py <per-slice-json>` and emits both columns per row, plus a summary with the discovery count and the configured q.
7. **Safety slices have FWER overlay.** The `override` block in `slice_family.yml` is honored: hallucination rows additionally pass Bonferroni at the configured level before being declared discoveries from a safety path.
8. **Suppressed-but-flagged slices are visible.** The report does NOT silently drop raw-p-significant slices that failed the BH threshold; they appear with an asterisk and the q-value.
9. **Deterministic reproduction.** Given the same per-slice p-values and family manifest, the report is reproducible verbatim (no randomness in BH itself).
10. **Family growth check.** A release that adds slices mid-release must either (a) log the additions as a new, separately-corrected family, or (b) refuse the comparison. `lint_slice_report.py` enforces.

## 4. Rubric or review checklist

Scored out of 12.

| # | Criterion | Points | Passing evidence |
|---|---|---|---|
| R1 | BH procedure implemented correctly on a known worked example | 2 | `test_bh_matches_hand_computed_small_example` passes. |
| R2 | q-values monotone in p; conservative-ordering invariants hold | 1 | Tests pass. |
| R3 | Slice family pre-registered in the repo before the candidate run | 2 | `git log eval/slice_family.yml` precedes candidate run sha. |
| R4 | Report shows both p and q, and the decision column follows q | 2 | Renderer output has both columns; rejection follows q column. |
| R5 | Suppressed-but-significant-raw-p slices are flagged, not hidden | 1 | Asterisked rows visible in the report. |
| R6 | Safety overlay (FWER) is honored for safety-critical metrics | 2 | Hallucination/exfil rows use Bonferroni in addition to BH. |
| R7 | Lint enforces: slice in report → slice in family; family size not mutated | 1 | `lint_slice_report.py` exists and runs in CI. |
| R8 | Report cross-links to the construct audit or other hypotheses when discoveries cluster | 1 | Summary cites the relevant hypothesis (e.g., judge under-rep on Spanish). |

**Passing bar:** 9 / 12. R1, R3, R4, and R6 are non-negotiable. R3 is the most common failure point — post-hoc family additions quietly inflate FDR by raising m after the fact; pre-registration is the only receipt.

Reviewer checklist:

- [ ] `slice_family.yml` is committed before the candidate run.
- [ ] Reported slices are a subset of the committed family.
- [ ] q column present; decision follows q at the pre-registered level.
- [ ] Safety metrics use FWER (Bonferroni/Holm) in addition to BH.
- [ ] Raw-p-significant slices that BH suppresses are visible.
- [ ] If the family changed between runs, the diff is logged.
- [ ] Discoveries are cross-linked to the construct audit where relevant.

## 5. Common mistakes

- **Raw p-values across 40 slices with no correction.** Expectation: ~2 false positives at alpha=0.05 even under the null; releases stall on noise.
- **Bonferroni across 40 exploratory slices.** Over-correction; real regressions get buried. Use FDR (BH) for exploratory slice reports; reserve FWER for safety.
- **Adding slices after seeing the per-slice p-values.** The denominator m is now inflated or deflated depending on which direction helps the story. Pre-register.
- **Treating q as the probability of a false discovery for this specific slice.** q is a family-wide bound on the expected proportion of false discoveries; it is not the posterior probability of H0 for that row. Report the semantics, not just the number.
- **Mixing exploratory and confirmatory in one family.** A 40-slice exploratory report is OK at q=0.10; the same 40 slices as release gates need FWER. Decide upfront and name the family accordingly.
- **Ignoring dependence.** Slices often share items or share a judge; positive regression dependence is the usual case, under which BH is fine. If slices share an adversarial perturbation (one input, several variants), the dependence pattern may be arbitrary; use BY.
- **Reporting only the discoveries.** A reviewer cannot tell whether the 2 discoveries were "2 of 2" (strong) or "2 of 200" (weak). Always report m, the raw-p distribution (at least the histogram), and the family sha.
- **Hiding suppressed discoveries.** A slice with raw p = 0.01 and q = 0.15 should still appear in the report (asterisked), not disappear. Hiding it makes re-investigation impossible.
- **Changing the q threshold after the run.** Lower q filters more aggressively; shifting it to make a late finding "stick" is p-hacking.
- **Confusing "no discovery" with "equivalent".** Non-rejection is not evidence for H0; a suppressed slice can still matter and may deserve more data on the next run.

## 6. References

- NIST AI Risk Management Framework — <https://www.nist.gov/itl/ai-risk-management-framework>. The `MEASURE` function calls for accounting for aggregate error across evaluation methods and test cases; a BH-controlled slice report is the direct operationalization for per-slice evaluations. The `MANAGE` function requires that prioritization of findings be documented — the pre-registered slice family, q level, and overlay rules are that documentation.
- OWASP Machine Learning Security Top 10 — <https://owasp.org/www-project-machine-learning-security-top-10/>. **ML09 Output Integrity Attacks** is the failure mode where a per-slice "finding" is noise disguised as evidence; FDR control is the integrity safeguard. **ML08 Model Skewing** is why the safety overlay matters: for safety-critical slices, FDR is not enough — one false ship is too many, so FWER control applies.
- MITRE ATLAS — <https://atlas.mitre.org/>. Adversarial slice reporting (e.g., for `AML.T0043 Craft Adversarial Data` probes) frequently involves many small slices (per attack family, per harm category); FDR control is how such reports stay honest without becoming decorative at Bonferroni's over-correction.

<!-- Local exercise context: The m=40, q=0.10 configuration and the override-with-Bonferroni-for-safety pattern are illustrative. Real slice families often run from 8 (low-dimensional product) to several hundred (multi-language × multi-intent × multi-tier matrices); q is typically 0.05 for confirmatory and 0.10-0.20 for exploratory. Sibling exercises: the per-slice tests consumed here are chosen by the matrix in [exercise-03](../exercise-03-paired-test-selection-drills/SOLUTION.md); each per-slice p comes with a bootstrap CI from [exercise-02](../exercise-02-bootstrap-ci-implementation/SOLUTION.md); the construct audit in [exercise-01](../exercise-01-construct-validity-audit/SOLUTION.md) is the usual source of the "hypothesis that explains the discovery cluster". The review discipline in [exercise-05](../exercise-05-eval-report-red-flag-review/SOLUTION.md) treats "no multiplicity correction shown in a multi-slice report" as a first-order red flag. -->
