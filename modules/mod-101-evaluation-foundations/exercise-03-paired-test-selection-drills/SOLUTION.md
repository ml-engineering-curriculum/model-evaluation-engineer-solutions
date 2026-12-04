# exercise-03 — Paired Test Selection Drills — Solution

## 1. Solution overview

When an eval engineer is handed two model runs and asked "is A better than B?", the single most consequential technical choice is **which statistical test** to apply. The wrong test does not merely give a wrong p-value; it produces a decision pipeline that looks principled and is quietly wrong — sometimes conservatively (missing real wins), sometimes liberally (shipping regressions). This exercise is a drill in picking the right test for the shape of the data you were handed, and in articulating the pairing rule in plain language so a reviewer can argue with it.

The design hinges on four non-negotiables:

- **"Paired" is a property of the data, not of the comparison.** Two models are paired when each eval item was scored under both conditions (same prompts, same transcripts, same judge, same seed where applicable). If each model saw a different item, the data are independent even if both were sampled from the same slice. Mis-identifying this is the single most common failure.
- **The test is chosen from a small matrix, not improvised.** Binary per-item outcomes → McNemar's test (paired) or Fisher's exact / two-proportion z (independent). Continuous per-item scores → paired t / Wilcoxon signed-rank (paired) or Welch's t / Mann-Whitney U (independent). Ranked lists → pairwise sign tests or permutation tests. The matrix is small; pick from it.
- **Effect size before p-value.** A p = 0.001 on a 0.05pp difference across 1M items is a statistically detectable but operationally irrelevant result. Report the effect size and its CI (see [exercise-02](../exercise-02-bootstrap-ci-implementation/SOLUTION.md)) first; the test answers "is it zero", the CI answers "how big".
- **Pre-register the test.** The test, the level, and the sidedness are committed to the repo before the run. Choosing between one-sided and two-sided after seeing the direction of the effect is a well-known way to halve your p-value for free.

The reference answer has three deliverables:

1. A **decision matrix** (`docs/eval/test-selection.md`) — the "which test" flowchart in table form.
2. A set of **worked drills** (`docs/eval/drills/*.md`) — five concrete scenarios with the right test, the wrong test (what breaks), and a written rationale.
3. A **small implementation** (`src/eval_stats/tests.py`) wrapping the recommended tests with a uniform interface, so the eval pipeline does not re-roll the test choice in each call site.

This maps to the NIST AI RMF `MEASURE` function, which asks that "the methods used to assess measurement uncertainty are documented and defensible." The adversarial lens is OWASP ML Top 10 **ML09 Output Integrity Attacks**: a comparison reported with the wrong test is a false integrity claim. MITRE ATLAS techniques underscore that adversarial-slice evaluations (small, curated) are exactly the setting where the test-choice error matters most — the usual Gaussian-asymptotic defaults fail on n = 200.

## 2. Decision matrix

### 2.1 The matrix

```markdown
# docs/eval/test-selection.md

## Step 1 — Are the two conditions scored on the SAME items?

- Yes → paired. Proceed to Step 2-Paired.
- No → independent. Proceed to Step 2-Indep.

## Step 2-Paired — What is the per-item outcome?

| Per-item outcome | Primary test | Effect size |
|---|---|---|
| Binary (correct / incorrect; resolved / not) | McNemar's test (exact for n<=25; chi-square w/ continuity otherwise) | Paired difference in proportions + paired bootstrap CI |
| Continuous, approximately symmetric | Paired t | Mean difference + paired t CI (or bootstrap) |
| Continuous, skewed or ordinal | Wilcoxon signed-rank | Median difference + bootstrap CI |
| Ranked lists (e.g., search results) | Permutation test on list-level metric | Mean per-query delta + paired bootstrap CI |
| Ties abundant on the diff (many zero per-item diffs) | Exact binomial sign test on nonzero diffs | Proportion of positive-direction items + Clopper-Pearson CI |

## Step 2-Indep — What is the per-item outcome?

| Per-item outcome | Primary test | Effect size |
|---|---|---|
| Binary | Fisher's exact (any n) or two-proportion z (n>=100) | Difference in proportions + two-sample bootstrap CI |
| Continuous, approximately symmetric, similar variance | Welch's t | Mean difference + Welch CI |
| Continuous, skewed | Mann-Whitney U | Hodges-Lehmann estimator + bootstrap CI |

## Step 3 — Pre-registered details

- Sidedness: two-sided by default. One-sided requires a committed
  hypothesis in docs/eval/<metric>/hypothesis.md written before the run.
- Level: alpha = 0.05 for exploratory; alpha = 0.01 for release-gate
  comparisons.
- Multiplicity: when more than ~3 comparisons are made from the same
  run, the slice-level comparisons must be FDR-controlled
  (see exercise-04).

## Step 4 — What always ships with the p-value

- The effect size estimate.
- Its 95% CI.
- The test name, the sidedness, and the level.
- n (per condition if independent; n of paired items if paired).
- The pre-registration commit sha of hypothesis.md (one-sided only).
```

The matrix is not a dogma; it is a default. Two-tailed McNemar is correct in the standard binary paired case; a reviewer who proposes a permutation test instead can do so, but the burden is on them to say why — and the pre-registered test name in the artifact records their reasoning.

### 2.2 Why "paired" tightens the inference

The intuition worth internalizing: paired tests subtract out the per-item difficulty. On a 1000-item set with a wide spread of per-item difficulty, independent-sample tests are asked to distinguish two population means in the presence of large per-item variance. Paired tests are asked to distinguish whether the per-item differences are different from zero — a much easier question when per-item difficulty is shared. On correlated data, the paired-test's standard error is √(1 − ρ) times the independent one, where ρ is the correlation between per-item scores across conditions. For eval data, ρ is routinely 0.7–0.95; the paired test is dramatically more powerful.

## 3. Worked drills

### Drill A — Candidate vs. baseline on the same 500 eval items, binary correctness

**Data.** For each of 500 items, a 0/1 score for the candidate and for the baseline, produced by running both models on the same prompts with the same judge.

**Pick.** Paired, binary → McNemar's test.

**Rationale.**

- Same items → paired. "Same prompts" is the test; whether the models share any weights is irrelevant.
- Binary outcome → McNemar is the direct paired analogue of the two-proportion z-test. It conditions on the discordant pairs (the items where exactly one of the two models was correct) and asks whether the direction of disagreement is 50/50.

**Wrong-test failure mode.** Using a two-proportion z on `p_candidate` and `p_baseline` treats the two 500-item samples as independent. If scores are highly correlated across models (ρ ~ 0.8), the independent-sample test can require 5x more items to detect the same real effect. In the other direction, if the eval set has deep per-item difficulty differences and the two models happen to agree on most, the independent test can call a small real regression "non-significant" that McNemar calls significant.

**Report shape.**

```markdown
Paired comparison on same 500 items.
  candidate accuracy: 0.812
  baseline accuracy:  0.804
  paired delta:       +0.008 (+0.8pp)
  95% paired bootstrap CI: [+0.2pp, +1.5pp]
  McNemar exact p-value: 0.018 (two-sided)
  Discordant pairs: 39 (b>c: 10, c>b: 29)
  Pre-registered test: McNemar's exact, two-sided, alpha=0.05
```

### Drill B — Two independent eval sets: candidate scored on 400 fresh items, baseline on a different 400 from the same slice

**Data.** Each model scored on its own 400-item sample from the same production slice; items are not shared.

**Pick.** Independent, binary → Fisher's exact (or two-proportion z given n >= 100 in both arms).

**Rationale.**

- Different items → independent. Even though both samples are from the same slice, there is no per-item pairing to exploit.
- Binary outcome → Fisher's exact is always valid; two-proportion z is a reasonable large-n approximation.

**Wrong-test failure mode.** Using McNemar on these data is undefined — McNemar needs discordant pairs, and there are no pairs. If the engineer "pairs by index" (item i from arm A with item i from arm B) they produce a nonsense pairing; the test will emit a number, but the number has no meaning.

**Report shape.**

```markdown
Independent-sample comparison, same slice, different draws.
  candidate: 332/400 correct (83.0%)
  baseline:  317/400 correct (79.3%)
  diff: +3.7pp
  95% two-sample bootstrap CI: [-1.8pp, +9.2pp]
  Fisher's exact p-value: 0.188 (two-sided)
  Pre-registered test: Fisher's exact, two-sided, alpha=0.05
```

Note how much wider the CI is than Drill A for a similar effect size — the independent sampling is paying the variance tax.

### Drill C — Paired continuous latency scores on 1000 queries

**Data.** For each of 1000 queries, latency_ms under the candidate and under the baseline (same queries, same hardware, interleaved runs). Latency is strongly right-skewed.

**Pick.** Paired, continuous and skewed → Wilcoxon signed-rank on the per-query differences, plus the paired bootstrap on the median (or mean, if the mean is what the SLO uses).

**Rationale.**

- Same queries → paired.
- Right-skewed → the paired t is less powerful than Wilcoxon here because the per-item diff distribution has heavy tails. The Wilcoxon operates on signed ranks of the diffs and does not require normality.

**Wrong-test failure mode.** Reporting only a mean delta with a paired t can have (a) a p-value dominated by a few outlier queries and (b) a CI that misrepresents typical behavior. Reporting only a Mann-Whitney U (unpaired rank test) throws away the pairing and can halve the detection power.

**Report shape.**

```markdown
Paired comparison on 1000 queries; latency_ms, right-skewed.
  candidate median: 142 ms
  baseline  median: 158 ms
  paired delta (median of diffs): -14 ms
  95% paired bootstrap CI on median diff: [-22, -7] ms
  Wilcoxon signed-rank p: 2.1e-11 (two-sided)
  Pre-registered test: Wilcoxon signed-rank, two-sided, alpha=0.01
```

### Drill D — Pairwise judgment: Which of two responses is better? 300 side-by-side judgments

**Data.** 300 prompts; for each prompt, a judge (human or LLM) marks `A better` / `B better` / `tie`.

**Pick.** Paired, binary-on-nonzero-diffs → exact binomial sign test on the non-tie items, with the proportion of A-wins as the effect size.

**Rationale.**

- Each item produces a direction (A or B) or a tie. The question is whether the direction is 50/50 among non-ties.
- The sign test ignores ties, which is correct here; alternatively, treat ties as half-wins (with a slight loss of power).

**Wrong-test failure mode.** Reporting "win rate" without a CI, or treating each judgment as an independent Bernoulli without acknowledging that the 300 prompts are one draw from a prompt-distribution and that intra-judge correlation exists.

**Report shape.**

```markdown
Pairwise judge preference, 300 prompts.
  A-wins: 174   B-wins: 96   Ties: 30
  A-win rate among non-ties: 174/270 = 64.4%
  95% Clopper-Pearson CI on A-win rate: [58.5%, 70.1%]
  Sign test p-value: 2.3e-6 (two-sided)
  Pre-registered test: exact binomial sign test, two-sided, alpha=0.01
```

### Drill E — "Our eval set changed" — same model, two different eval sets

**Data.** The model is fixed; eval set A (old) has 400 items, eval set B (new) has 450 items. The two sets overlap by 100 items.

**Pick.** This is a trap. The 100 overlapping items are paired across sets (same inputs, same model → paired comparison is of judging / set composition, not of model behavior, since the model is fixed). The non-overlapping items are drawn from two different populations.

The correct answer is to split the analysis:

1. On the 100 overlapping items, there is no model difference; any difference is sampling noise plus annotation difference, not a meaningful comparison.
2. On the non-overlapping items, the comparison answers "is the new eval set easier / harder than the old one for this model?", which is a set-property, not a model-property.
3. The question "did the model get better?" cannot be answered from these data alone, because the model did not change and the sets did. The right follow-up is to score the CANDIDATE model on set B and the BASELINE model on set B, and run the Drill-A paired analysis.

**Rationale.** The drill is not about picking a test; it is about recognizing that the pre-condition for a paired model comparison (same items, two models) is not met. The common mistake is to compare set-level accuracies as if they were model comparisons.

**Wrong-test failure mode.** Reporting "accuracy rose from 78% on set A to 81% on set B as a 3pp improvement" when set B is an easier set. This is how eval programs produce phantom wins.

**Report shape.** A one-paragraph memo that declines the comparison and names the correct follow-up. No p-value.

## 4. Small implementation

```python
# src/eval_stats/tests.py
"""Tiny wrappers around the recommended tests.

The point is not to re-implement scipy; it is to give one named function
per cell of the decision matrix so the choice is reviewable in diff and
no caller re-rolls the test choice."""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
from scipy import stats


@dataclass(frozen=True)
class TestResult:
    name: str
    statistic: float
    pvalue: float
    n: int
    sidedness: str  # "two-sided" | "greater" | "less"
    extra: dict


def mcnemar_paired_binary(a: np.ndarray, b: np.ndarray, *, sidedness: str = "two-sided") -> TestResult:
    """Paired binary. a, b are 0/1 per-item, same items, same order."""
    a = np.asarray(a).astype(int)
    b = np.asarray(b).astype(int)
    assert a.shape == b.shape, "paired: shape mismatch"
    b_gt_a = int(np.sum((b == 1) & (a == 0)))
    a_gt_b = int(np.sum((a == 1) & (b == 0)))
    n_disc = b_gt_a + a_gt_b
    # Exact binomial on discordant pairs (always valid).
    res = stats.binomtest(a_gt_b, n_disc, p=0.5, alternative=sidedness)
    return TestResult(
        name="McNemar (exact binomial on discordants)",
        statistic=float(a_gt_b),
        pvalue=float(res.pvalue),
        n=a.size,
        sidedness=sidedness,
        extra={"a>b_count": a_gt_b, "b>a_count": b_gt_a, "discordant_n": n_disc},
    )


def fisher_two_sample_binary(
    a_success: int, a_n: int, b_success: int, b_n: int, *, sidedness: str = "two-sided"
) -> TestResult:
    """Independent binary. Fisher's exact; valid at any n."""
    table = [[a_success, a_n - a_success], [b_success, b_n - b_success]]
    odds, p = stats.fisher_exact(table, alternative=sidedness)
    return TestResult(
        name="Fisher's exact",
        statistic=float(odds),
        pvalue=float(p),
        n=a_n + b_n,
        sidedness=sidedness,
        extra={"a_success": a_success, "a_n": a_n, "b_success": b_success, "b_n": b_n},
    )


def wilcoxon_paired_continuous(a: np.ndarray, b: np.ndarray, *, sidedness: str = "two-sided") -> TestResult:
    """Paired continuous (skewed/ordinal). Wilcoxon signed-rank on diffs."""
    a = np.asarray(a, dtype=float)
    b = np.asarray(b, dtype=float)
    assert a.shape == b.shape, "paired: shape mismatch"
    res = stats.wilcoxon(a, b, alternative=sidedness, zero_method="wilcox")
    return TestResult(
        name="Wilcoxon signed-rank",
        statistic=float(res.statistic),
        pvalue=float(res.pvalue),
        n=a.size,
        sidedness=sidedness,
        extra={"zero_method": "wilcox"},
    )


def paired_t_continuous(a: np.ndarray, b: np.ndarray, *, sidedness: str = "two-sided") -> TestResult:
    """Paired continuous, approximately symmetric. Paired t."""
    a = np.asarray(a, dtype=float)
    b = np.asarray(b, dtype=float)
    assert a.shape == b.shape, "paired: shape mismatch"
    res = stats.ttest_rel(a, b, alternative=sidedness)
    return TestResult(
        name="paired t",
        statistic=float(res.statistic),
        pvalue=float(res.pvalue),
        n=a.size,
        sidedness=sidedness,
        extra={},
    )


def welch_two_sample_continuous(a: np.ndarray, b: np.ndarray, *, sidedness: str = "two-sided") -> TestResult:
    """Independent continuous. Welch's t (unequal variance)."""
    a = np.asarray(a, dtype=float)
    b = np.asarray(b, dtype=float)
    res = stats.ttest_ind(a, b, equal_var=False, alternative=sidedness)
    return TestResult(
        name="Welch's t",
        statistic=float(res.statistic),
        pvalue=float(res.pvalue),
        n=a.size + b.size,
        sidedness=sidedness,
        extra={},
    )


def sign_test_pairwise_preference(
    a_wins: int, b_wins: int, *, sidedness: str = "two-sided"
) -> TestResult:
    """Pairwise preference (A vs B vs tie). Sign test on non-ties."""
    n_nonties = a_wins + b_wins
    res = stats.binomtest(a_wins, n_nonties, p=0.5, alternative=sidedness)
    return TestResult(
        name="Exact binomial sign test",
        statistic=float(a_wins),
        pvalue=float(res.pvalue),
        n=n_nonties,
        sidedness=sidedness,
        extra={"a_wins": a_wins, "b_wins": b_wins, "nonties": n_nonties},
    )
```

## 5. Validation steps

1. **Every drill picks a test in the matrix.** For each of A–E, the `Pick` matches a row in `docs/eval/test-selection.md`.
2. **Drill reports carry pre-registered test name, sidedness, and level.** A FAIL row in any drill's report that omits any of the three is a lint error.
3. **Paired / independent is correct across drills.** Drill A, C, D are paired; Drill B is independent; Drill E declines the comparison. A graded answer that reverses any of these is auto-wrong.
4. **Effect size + CI reported alongside every p-value.** `grep -c "95% ... CI" REPORT.md >= number_of_tests_reported`.
5. **Sidedness committed before result.** A one-sided drill has a pre-registration file in `docs/eval/<metric>/hypothesis.md` whose commit timestamp precedes the result's commit timestamp.
6. **Implementation smoke tests.** Each `tests.py` wrapper is exercised by a `pytest` case with a known answer (e.g., `mcnemar_paired_binary(all_tied_arrays)` returns `p = 1.0`; `fisher_two_sample_binary(5,100,10,100)` gives a sensible p-value).
7. **Decision matrix is referenced from the gate manifest.** A gate that cites a p-value also cites the test name; `scripts/lint_gates.py` enforces the field.
8. **Drill E is not silently skipped.** A review that produces 4 p-values and no mention of Drill E's lesson is incomplete; the rubric penalizes it.

## 6. Rubric or review checklist

Scored out of 12.

| # | Criterion | Points | Passing evidence |
|---|---|---|---|
| R1 | Decision matrix present with paired/independent split and per-outcome-type cells | 2 | `test-selection.md` has both tables. |
| R2 | Five drills, each with a single named test + rationale + what the wrong test would miss | 3 | Each drill has `Pick`, `Rationale`, `Wrong-test failure mode`, and a report shape. |
| R3 | At least one drill is a "trap" that declines a model comparison | 1 | Drill E or equivalent. |
| R4 | Every reported p-value is accompanied by an effect size and a CI | 2 | All `Report shape` blocks have both. |
| R5 | Implementation wraps the recommended tests with a uniform interface | 2 | `tests.py` has at least McNemar, Fisher, Wilcoxon, Welch, sign-test wrappers. |
| R6 | Pre-registered sidedness and level documented | 1 | Each drill names sidedness and alpha; one-sided drills cite a committed hypothesis file. |
| R7 | Multiplicity trigger documented (points to exercise-04 when >3 comparisons) | 1 | `test-selection.md` names the FDR trigger. |

**Passing bar:** 9 / 12. R1 and R2 are non-negotiable — without the matrix and the drills, the exercise is a vibe. R4 is the second-most-important: a p-value without an effect size is a common professional mistake, not just a student one.

Reviewer checklist:

- [ ] Each drill names paired or independent before anything else.
- [ ] McNemar is used (not two-proportion z) for same-items binary comparisons.
- [ ] Wilcoxon (not paired t) is used for skewed continuous paired data.
- [ ] Fisher's exact (or two-proportion z with n >= 100) is used for independent binary.
- [ ] Drill E's correct answer is "decline", not a fourth test.
- [ ] Effect size + 95% CI printed above or next to every p-value.
- [ ] One-sided tests have a committed hypothesis file dated before the run.

## 7. Common mistakes

- **Treating same-items data as independent.** Running Welch's t on paired data gives a wider CI and weaker test. The fix is cheap: use `paired_t` or `wilcoxon`.
- **Treating different-items data as paired.** McNemar on unpaired data is undefined; "pairing by index" is nonsense.
- **Using the paired t on strongly skewed per-item diffs.** The p-value is dominated by a handful of outliers; use Wilcoxon or a paired bootstrap.
- **One-sided chosen after seeing the direction.** The p-value halves for free; the committed hypothesis is the only receipt a reviewer accepts.
- **Reporting p without effect size.** On 100k items, a 0.03pp difference can have p<1e-10 and no operational meaning.
- **Multiple comparisons without correction.** Running five slice comparisons at alpha=0.05 and taking the lowest p is p-hacking; see [exercise-04](../exercise-04-fdr-controlled-slice-reporting/SOLUTION.md) for the BH control.
- **Mann-Whitney on paired data.** It ignores the pairing; same complaint as Welch's t above.
- **Chi-squared without continuity correction on small n.** On McNemar with n_disc < 25, prefer the exact binomial; chi-sq with Yates correction is a usable fallback.
- **Reporting "no significant difference" at p=0.08 as "models are equivalent".** Failing to reject H0 is not evidence for H0; an equivalence test (TOST) is the correct tool when you want to claim equivalence. For routine eval comparisons, state the CI and let the reader read.
- **"Trap" drill answered with a test.** When the comparison is ill-posed (model-fixed, set-varied), the answer is to name the problem and ask for the right data, not produce a p-value for the wrong question.
- **No pre-registration commit for one-sided tests.** The whole structural safeguard against direction-shopping goes away.

## 8. References

- NIST AI Risk Management Framework — <https://www.nist.gov/itl/ai-risk-management-framework>. The `MEASURE` function requires that "the methods used to assess measurement uncertainty are documented and defensible." Pre-registering the test, sidedness, and level (and committing the choice to the repo before the run) is the direct operationalization; the decision matrix is the "defensible method" artifact.
- OWASP Machine Learning Security Top 10 — <https://owasp.org/www-project-machine-learning-security-top-10/>. **ML09 Output Integrity Attacks** is the failure mode where a result reported with the wrong test is a false integrity claim. **ML08 Model Skewing** is why one-sided-after-looking (direction-shopping) is a risk: the metric and the test become part of the same optimization loop and stop being a check on it.
- MITRE ATLAS — <https://atlas.mitre.org/>. Adversarial-slice evaluations (e.g., `AML.T0043 Craft Adversarial Data`) typically run on small, curated sets; the exact tests (Fisher, McNemar, Wilcoxon, sign test) are the correct defaults at n = 200–500, where asymptotic tests misbehave.

<!-- Local exercise context: Drill specifics (500-item paired set, 1000-query latency comparison, 300 pairwise judgments) are illustrative and tuned to common eval shapes. Real exercises should substitute actual eval data and its item count. The implementation wraps scipy; the choice to re-wrap rather than call scipy directly is so each call site names the decision-matrix cell it is in. Sibling exercises: paired bootstrap CIs used for effect-size CIs here are implemented in [exercise-02](../exercise-02-bootstrap-ci-implementation/SOLUTION.md); the construct audit's paired-paraphrase probes in [exercise-01](../exercise-01-construct-validity-audit/SOLUTION.md) use Wilcoxon or paired bootstrap depending on the probe's outcome type; multiplicity control when more than three slice comparisons are run is in [exercise-04](../exercise-04-fdr-controlled-slice-reporting/SOLUTION.md); and the review posture for a report that reports a p-value without naming the test is in [exercise-05](../exercise-05-eval-report-red-flag-review/SOLUTION.md). -->
