# exercise-05 — Eval Report Red-Flag Review — Solution

## 1. Solution overview

A seasoned reviewer looks at an eval report for ninety seconds before reading it carefully, and in those ninety seconds they decide whether the report is trustworthy. They are not looking for the right answer; they are looking for **red flags** — structural choices that make the report's claims impossible to verify, or that quietly bias the interpretation in the author's favor. A review culture that catches these in the review before the release decision is downstream of them is the difference between an eval program that serves the product and an eval program that is captured by it.

This exercise codifies the red-flag review as a checklist, applies it to a worked "bad report", and shows what the same evidence looks like when the red flags are repaired. It is not a critique of individuals; it is a checklist a reviewer can run across their own reports before showing them, and across a peer's report before approving.

The design hinges on four non-negotiables:

- **Every claim in the report compiles to a verifiable artifact.** A number, a plot, a disposition — each must be reproducible from a pinned run, a pinned data sha, and a pinned pipeline version. If a reviewer cannot re-run and reproduce a number, the number is provisional.
- **Eight red flags cover the overwhelming majority of real bad reports.** The reviewer does not need a 50-item checklist; they need the eight that catch 90% of bad reports in under five minutes. The remaining 10% need deeper review, but the first pass is a short list.
- **The review is a committed artifact.** A review markdown lives in the PR; a reviewer signs by merging. "I looked at it" is not a review.
- **The review posture is adversarial and specific, not stylistic.** "This is sloppy" is useless; "Row G-003 cites p=0.018 but the slice has n=120, the raw bootstrap CI is [-3.1pp, +0.6pp], and the test name is not stated — I cannot tell if McNemar or two-proportion z was used" is useful.

The reference answer has three deliverables:

1. A **red-flag checklist** (`docs/eval/review-checklist.md`) — the eight red flags, each with "what it looks like", "why it matters", and "how to fix".
2. A **worked bad report** (`examples/REPORT-bad.md`) with multiple red flags intentionally present, and the review that catches them (`examples/REVIEW.md`).
3. A **worked good report** (`examples/REPORT-good.md`) showing the same evidence with the flags repaired.

This maps to the NIST AI RMF `GOVERN` function, which asks that "policies and procedures for AI risk management include roles and responsibilities for review" — a committed review on a committed report is the operationalization ([NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework)). OWASP ML Top 10 **ML09 Output Integrity Attacks** names the general risk: an eval report with uncaught red flags is a false integrity claim that an attacker (or an impatient PM) will exploit ([OWASP ML Top 10](https://owasp.org/www-project-machine-learning-security-top-10/)). MITRE ATLAS techniques such as `AML.T0043 Craft Adversarial Data` are exactly the kind of threat where a red-flagged report ("slice sample too small, no CI, claim significant") hides a missed regression ([MITRE ATLAS](https://atlas.mitre.org/)).

## 2. Implementation — the eight red flags

```markdown
# docs/eval/review-checklist.md

Run this list against every eval report before approving a release.
Each flag is binary: present or absent. Any one of them is grounds to
withhold approval until repaired. Several of them together are grounds
to reject the report outright.

## F1 — No baseline, or baseline is not pinned to a sha

**Looks like.** "The candidate achieves 0.82 accuracy." No reference,
or reference is "the last prod model" with no version.

**Why it matters.** A metric has no decision value without a comparator.
"Last prod" is an alias that resolves differently a month from now;
the delta is not reproducible.

**Fix.** Report both candidate and baseline as pinned shas; show the
delta; cite the baseline sha in the report header.

## F2 — No confidence interval on any delta

**Looks like.** "The candidate improved resolution rate by 0.4pp
(p = 0.03)." No CI anywhere.

**Why it matters.** A p-value answers "is it zero?"; a CI answers "how
big, and with what uncertainty?". The two together are the minimum
the reviewer needs to decide whether the effect is operationally real.

**Fix.** Report paired bootstrap 95% CI alongside every delta
(see exercise-02).

## F3 — Test name, sidedness, and level not stated

**Looks like.** "p = 0.018".

**Why it matters.** The reviewer cannot tell whether McNemar, two-prop
z, chi-squared, or a permutation test was used. The test determines
whether the number is defensible; a two-proportion z on paired data is
wrong even at the right p-value.

**Fix.** Every p cites `(test_name, sidedness, alpha)`. Sidedness ==
one-sided requires a committed hypothesis file dated before the run.

## F4 — Per-slice comparisons reported without multiplicity correction

**Looks like.** A table of 30 slice rows, each with a raw p, two or
three flagged as "significant" at p < 0.05.

**Why it matters.** Under the null, ~1.5 of 30 slices pass p<0.05 by
chance. The "significant" finding is indistinguishable from noise
without a q-value.

**Fix.** Report a q column (BH at pre-registered q), or FWER-corrected
p where safety requires FWER. The slice family must be pre-registered
(see exercise-04).

## F5 — Slice sample size too small for the reported delta

**Looks like.** "Significant 1.0pp regression on lang:ja (n=120)."

**Why it matters.** A 1pp detection on n=120 requires power well
below 0.5; the test is as likely to miss as to detect. A single
noisy slice's "finding" rides on sampling luck.

**Fix.** Each slice reports its sample size; the report lint computes
the minimum-detectable effect at power 0.8 and flags slices whose
reported delta is below it (see exercise-04 slice floor table).

## F6 — Judge or scorer not pinned, or pinned to a floating alias

**Looks like.** "Judged by support-resolution judge." No version or
alias.

**Why it matters.** A judge upgrade silently invalidates the report;
"last Tuesday's result" cannot be reproduced.

**Fix.** Judge is pinned to a registry sha, logged in the report
header, and the construct-validity disposition for that judge is cited
(see exercise-01).

## F7 — Disposition missing or non-specific on FAIL rows

**Looks like.** Two rows marked FAIL; no written disposition; the
reviewer is expected to decide what to do about them.

**Why it matters.** Dispositions are where reviewer judgment is
captured for audit. "I think this is fine" with no written reason is
not a disposition; it is a vibe.

**Fix.** Every FAIL row gets a disposition section with owner,
analysis, and a declared next step (hold, block, re-run with more
data, escape-hatch with approver).

## F8 — No link to the construct the metric measures

**Looks like.** "resolution rate dropped 0.6pp on lang:es."

**Why it matters.** The reviewer cannot tell whether the metric even
measures what the product claim rests on. A metric with a stale or
absent validity audit backs no decision.

**Fix.** Each metric cites its construct brief and most-recent
validity-audit disposition. A metric whose audit is `monitoring-only`
cannot back a release gate (see exercise-01).
```

## 3. Worked bad report

```markdown
# examples/REPORT-bad.md

# Release candidate: v3.4.0-rc.2

The candidate is a solid win. Key results:

- Overall resolution rate: 0.816. The candidate improves first-turn
  resolution by about 0.4pp.
- Hallucination rate: 0.4%, stable.
- Fairness: good; es slice looks fine.

Slice breakdown:

| Slice | Baseline | Candidate | p |
|---|---|---|---|
| intent:billing,lang:en | 0.834 | 0.837 | 0.21 |
| intent:billing,lang:es | 0.761 | 0.747 | 0.09 |
| intent:billing,lang:de | 0.754 | 0.771 | 0.04 |
| intent:billing,lang:ja | 0.705 | 0.725 | 0.03 |
| intent:billing,lang:pt | 0.711 | 0.692 | 0.11 |

Significant wins on de and ja. es is within noise. Proposed:
ship rc.2.

Signed: eng-lead
```

Eight red flags are present (deliberately):

- F1: "the candidate" with no sha; "about 0.4pp" with no baseline pin.
- F2: no CIs anywhere.
- F3: p values without named tests.
- F4: five slice p-values, no q.
- F5: slice sample sizes not shown; on a 150-item ja slice, a 2pp "win" at p=0.03 is marginal.
- F6: judge not named.
- F7: no dispositions; "es is within noise" is not a disposition.
- F8: no construct links; "resolution rate" could be anything.

### Worked review

```markdown
# examples/REVIEW.md

Review of REPORT-bad.md.
Reviewer: model-eval@team.
Decision: DO NOT APPROVE. Repair the following red flags and resubmit.

F1 — Baseline not pinned. Header needs: candidate sha, baseline sha,
registry dataset sha, judge sha. Without these the 0.4pp delta is not
reproducible.

F2 — No CIs. Add 95% paired bootstrap CI to every delta row. "+0.4pp"
on n=~10k items with ρ ~ 0.8 gives a CI around [+0.0pp, +0.8pp]; the
overall "win" is, at best, borderline.

F3 — No test name. State the test for each p (likely McNemar, paired
binary). State the sidedness; if one-sided, link to the hypothesis
commit.

F4 — No multiplicity correction. Five slice p-values reported; under
the null, ~0.25 of 5 slices pass raw p<0.05 by chance. Add a BH q
column at the pre-registered family q. Note: the slice family here
appears to omit {es,de}×{tier}; confirm or re-register.

F5 — Missing n per slice. ja at n~150 with claimed +2pp "win" is near
the minimum-detectable effect at power 0.8; the finding is sampling
noise more likely than not. Add n and either a power annotation or
suppress the finding.

F6 — Judge not identified. Say which judge produced the labels and
which version. The construct audit (exercise-01) must be cited;
without it the es under-performance is indistinguishable from judge
bias on es.

F7 — No dispositions. "es is within noise" is not a disposition. If
the slice has p=0.09 and a wide CI that includes 0, the disposition
is PASS-WITHIN-CI; if n is small, the disposition is RE-RUN with a
bigger sample. State which.

F8 — No construct link. What does "resolution rate" measure? Link to
the construct brief and the validity audit disposition.

Request: re-produce the report with F1–F8 repaired. See the checklist
docs/eval/review-checklist.md and the worked-good example
examples/REPORT-good.md.
```

## 4. Worked good report

```markdown
# examples/REPORT-good.md

# Release candidate: v3.4.0-rc.2

Candidate sha: models/support-assistant@91de... (= v3.4.0-rc.2)
Baseline sha:  models/support-assistant@4c8a... (= v3.3.2 prod)
Eval dataset:  eval/support/v12 (sha: 3fa1...)
Judge:         judges/support-resolution@v4 (sha: 7b3c...)
                 (disposition: accept-with-caveats; see
                 docs/eval/first_turn_resolution_rate/disposition.md)
Slice family:  release-v3.4.0-slice-family (sha: 2c31...; m = 40)
Multiplicity:  Benjamini-Hochberg at q = 0.10
Test (binary metrics): McNemar's exact, two-sided, alpha from q column

## Headline

| Metric | Baseline | Candidate | Delta (pp) | 95% paired BS CI | Rule |
|---|---|---|---|---|---|
| resolution (macro) | 0.812 | 0.816 | +0.4 | [-0.1, +0.9] | within noise; no claim |
| hallucination_rate | 0.3% | 0.3% | 0.0 | [-0.2, +0.2] | safety ceiling 0.5%: PASS |

The overall macro delta is within the 95% CI of zero; we are not
claiming a resolution-rate win on this candidate.

## Slice table (binary metric: first_turn_resolution_rate)

| Slice | n | Baseline | Candidate | Delta (pp) | 95% paired BS CI | Raw p (McNemar, 2s) | q (BH, m=40) | Decision |
|---|---|---|---|---|---|---|---|---|
| intent:billing,lang:en | 4000 | 0.834 | 0.837 | +0.3 | [-0.4, +1.0] | 0.21 | 0.56 | no-op |
| intent:billing,lang:es | 1500 | 0.761 | 0.747 | -1.4 | [-2.4, -0.5] | 0.009 | 0.036 | REGRESSION |
| intent:billing,lang:de | 800  | 0.754 | 0.771 | +1.7 | [-0.3, +3.6] | 0.044 | 0.199 | no-op (q>0.10) |
| intent:billing,lang:ja | 150* | 0.705 | 0.725 | +2.0 | [-3.2, +7.2] | 0.03  | 0.199 | no-op (n too small*)|
| intent:billing,lang:pt | 180* | 0.711 | 0.692 | -1.9 | [-7.5, +3.7] | 0.11  | 0.59  | no-op (n too small*)|

* n below the pre-registered minimum of 600 for 1pp detection at power
  0.8. These slices are reported but no claim is made in either
  direction; they feed next-release sample-budget planning.

## Dispositions

### intent:billing,lang:es (REGRESSION, q=0.036)

Owner: support-product@team.
Status: HOLD pending remediation.
Analysis: 1.4pp regression concentrates in the autopay-pause intent
subtype (180/1500 items; see paired diff plot ...). Consistent with
construct audit finding P-PD-01 on judge under-performance on es; the
judge-bias component is estimated at <= 0.5pp of the 1.4pp. The
remaining ~0.9pp is a real candidate regression and triggers HOLD.
Remediation: targeted fine-tune pass on autopay-pause es; rerun before
ship.

### Hallucination (PASS, safety)

Ceiling 0.5% met; delta within noise; FWER-controlled overlay passes.

## Pre-registration proof

- slice_family.yml committed 2026-11-15; candidate run 2026-11-28.
- Test name, sidedness, and q level committed in the same file.
- No one-sided tests used; hypothesis.md not required.
```

The "good" report is longer than the "bad" report. That is the point. The extra text is what the reviewer needs to argue with; a terse report that elides the argument is a report that cannot be argued with and therefore cannot be trusted.

## 5. Validation steps

1. **The checklist file exists and has eight flags.** `grep -c "^## F" docs/eval/review-checklist.md == 8`.
2. **Every flag has the three subsections.** Each `## F<n>` has `Looks like.`, `Why it matters.`, and `Fix.`
3. **Bad/good pair commits to the repo.** `examples/REPORT-bad.md`, `examples/REPORT-good.md`, and `examples/REVIEW.md` exist and are linked from the checklist.
4. **The worked review catches ≥ 7 of the 8 flags on `REPORT-bad.md`.** A graded response that misses more than one is an incomplete pass.
5. **The worked good report passes a lint built from the checklist.** `scripts/lint_report.py REPORT-good.md` exits 0; `scripts/lint_report.py REPORT-bad.md` exits non-zero and lists the eight flags.
6. **The review template is adopted in the eval repo's PR template.** A new release PR has a checklist with the eight flags; approval requires each box to be checked or explicitly annotated with "N/A because <reason>".
7. **Judge and dataset shas are mechanically parseable in the report header.** The lint script resolves each sha against the registry; unresolvable shas fail the check.
8. **A regression PR exists that intentionally reintroduces one red flag and is blocked by the lint.** This is the end-to-end proof that the review is a committed control, not a suggestion.

## 6. Rubric or review checklist

Scored out of 12.

| # | Criterion | Points | Passing evidence |
|---|---|---|---|
| R1 | Eight-flag checklist present, each with Looks-like / Why / Fix | 3 | Checklist file with exact structure. |
| R2 | Worked bad report has at least five of the eight flags intentionally present | 2 | Diff against good report shows the omissions. |
| R3 | Worked review catches ≥ 7 of the 8 flags on the bad report | 2 | `REVIEW.md` cross-maps flag → evidence → fix. |
| R4 | Worked good report shows the same evidence with flags repaired | 2 | Headers include candidate/baseline/judge/dataset shas; slice table has CI, p, q columns; dispositions exist for all FAIL rows. |
| R5 | Lint script runs against reports and enforces the eight-flag structure | 2 | `lint_report.py` passes on good; fails on bad. |
| R6 | Checklist is wired into the PR template | 1 | `.github/pull_request_template.md` has the checklist. |

**Passing bar:** 9 / 12. R1 and R3 are non-negotiable — the checklist and its application to a real report are the exercise. R5 can be relaxed to a manual review in the first pass, but the lint is the long-term operationalization.

Reviewer checklist (applied to this solution):

- [ ] F1: pinned baseline, judge, dataset shas in header.
- [ ] F2: 95% CI on every delta.
- [ ] F3: test name, sidedness, level stated.
- [ ] F4: multiplicity-corrected per-slice column present.
- [ ] F5: slice n reported; power annotation for sub-threshold slices.
- [ ] F6: judge sha pinned; construct audit cited.
- [ ] F7: every FAIL has a disposition section.
- [ ] F8: metric links to its construct brief.

## 7. Common mistakes

- **Reviewing for prose quality, not for the eight structural flags.** A nicely written report with no CI is more dangerous than a terse report with CIs. Review the structure first.
- **"The author is smart, they know what they're doing."** This is how the eval program accumulates unverifiable claims. The flags are not about the author's competence; they are about the artifact's reproducibility.
- **Signing off on a report with "looks good to me" as the review.** The review must be the review template; a merge comment is not a review.
- **Catching one flag and stopping.** The flags are often correlated — a report missing CIs usually is also missing the test name. Run all eight.
- **Not reading the dispositions.** A disposition of "we'll look into it" with no owner is as bad as a missing disposition.
- **Relying on the lint to catch judgment flags (F7, F8).** The lint can enforce "a disposition section exists"; it cannot enforce "the disposition is specific and routable". Human review is still required on F7 and F8.
- **Treating the checklist as a floor, not a ceiling.** The eight flags are the minimum; some reports need more (fairness-gap analysis, cross-release drift reasoning). Add flags locally; do not drop the base eight.
- **Reviewing the report but not the underlying runs.** A report that cites candidate-sha X and baseline-sha Y can be internally consistent and still cite the wrong runs. Spot-check by resolving the shas against the registry on at least one release per quarter.
- **Soft-rejecting with no written action.** "This needs work" without concrete flags is not reviewable. Flag what, say why, give a fix.
- **One-time review training, then no follow-up.** Teams drift; reviews get rubber-stamped over months. Run a quarterly sample-and-audit on past reviews to catch drift.

## 8. References

- NIST AI Risk Management Framework — <https://www.nist.gov/itl/ai-risk-management-framework>. The `GOVERN` function requires "documented policies and processes for AI risk management with assigned accountabilities," and `MANAGE` requires that decisions to deploy be routed to an accountable owner with documented rationale. A committed review on a committed report with routable owners and written dispositions is the direct operationalization.
- OWASP Machine Learning Security Top 10 — <https://owasp.org/www-project-machine-learning-security-top-10/>. **ML09 Output Integrity Attacks** names the general risk: an unreviewed eval report is a false integrity claim. **ML05 Model Theft / Misuse** is why F6 and F8 matter — an unpinned judge and an un-audited construct can both silently drift, and the report is the only place a reviewer sees the mismatch.
- MITRE ATLAS — <https://atlas.mitre.org/>. `AML.T0043 Craft Adversarial Data` and related techniques typically move outcomes on small, curated slices. Red flags F4 (no multiplicity correction) and F5 (sub-power slice sample) are exactly the review failures that let these techniques land in production unnoticed.

<!-- Local exercise context: The specific slice table shape (billing × {en,es,de,ja,pt}), the specific n thresholds (600 for 1pp detection at power 0.8), and the judge-bias estimate (<= 0.5pp of the 1.4pp es regression) are illustrative defaults. Real reports should substitute project-specific numbers. Sibling exercises: F2 is the CI from [exercise-02](../exercise-02-bootstrap-ci-implementation/SOLUTION.md); F3 is the test matrix from [exercise-03](../exercise-03-paired-test-selection-drills/SOLUTION.md); F4 is the multiplicity control from [exercise-04](../exercise-04-fdr-controlled-slice-reporting/SOLUTION.md); F6 and F8 bind to the construct audit in [exercise-01](../exercise-01-construct-validity-audit/SOLUTION.md). The lint script sketched in Validation #5 is the mechanical complement to the human review template. -->
