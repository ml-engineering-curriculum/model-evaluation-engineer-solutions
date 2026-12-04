# exercise-01 — Construct Validity Audit — Solution

## 1. Solution overview

A construct validity audit is the eval team's answer to the question **"does the metric measure the thing you claim it measures?"** It is the step that separates a benchmark score from a decision-grade result. Every other statistical control in this module — bootstrap CIs, paired tests, multiplicity correction — is downstream of construct validity: an infinitely tight confidence interval around a misaligned metric is a confident mismeasurement. A high-quality audit is the artifact that keeps that mismatch from shipping.

The design hinges on four non-negotiables:

- **The construct is named before the metric.** "Helpfulness", "resolved the user's issue", "refuses unsafe requests" — each is a latent construct, not a metric. The metric is a proposed indicator of the construct. Writing the metric first and reverse-engineering the construct is how eval programs start measuring what is easy instead of what matters.
- **Four classical threats are enumerated, not three.** The audit names where the measurement can go wrong: (a) **construct underrepresentation** — the metric is a strict subset of the construct, so improvements that matter outside the subset are invisible; (b) **construct-irrelevant variance** — the metric reacts to things that have nothing to do with the construct (prompt style, judge persona, formatting); (c) **criterion mismatch** — the metric correlates with a proxy outcome, not the ground-truth outcome the product promises; (d) **population drift** — the construct is well-measured on the eval set's population but not on production's. The audit assigns each threat a concrete check.
- **The audit is a reproducible artifact, not a slide.** Every claim ("the judge is robust to prompt paraphrase") is backed by a numeric result on a committed probe set. A memo without probe results is a vibe.
- **Audit findings bind the metric to a disposition.** `accept`, `accept with caveats`, `use only for monitoring`, `reject` — each disposition has a documented consequence in the eval program (e.g., `use only for monitoring` means no release gate may cite the metric).

This maps directly to the NIST AI RMF `MEASURE` function, which asks that evaluation metrics be "fit-for-purpose, valid, and reliable" with documented limitations and uncertainty ([NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework)). The adversarial lens is OWASP ML Top 10: **ML09 Output Integrity Attacks** is the failure mode where a metric is mis-specified so that an attacker (or a well-meaning gradient-descent run) optimizes a proxy that diverges from the underlying construct; **ML08 Model Skewing** is what happens when construct-irrelevant variance (e.g., a judge preference for verbose answers) selects for a confound. MITRE ATLAS `AML.T0043 Craft Adversarial Data` names the pattern where inputs are engineered to exploit the exact construct underrepresentation the audit is designed to surface ([MITRE ATLAS](https://atlas.mitre.org/), [OWASP ML Top 10](https://owasp.org/www-project-machine-learning-security-top-10/)).

The reference answer has five deliverables, each committed to the eval repo:

1. A **construct brief** (`docs/eval/<metric>/construct.md`) that names the construct in a sentence, the product claim it supports, and the population the construct applies to.
2. A **metric-vs-construct map** (`docs/eval/<metric>/metric-map.md`) listing what the metric captures, what it misses, and what confounds it.
3. A **probe inventory** (`eval/validity/probes.yml`) — a list of small targeted probe sets, one per named threat, with pass criteria.
4. An **audit run report** (`REPORT.md`) showing the probe results and a written disposition.
5. A **disposition record** (`docs/eval/<metric>/disposition.md`) that binds the metric to one of {accept, accept-with-caveats, monitoring-only, reject} and lists the gates it may or may not back.

## 2. Implementation — worked audit for the "resolution rate" judge metric

### 2.1 The construct

The worked example is a chat-support assistant (shared with [mod-112 exercise-01](../../mod-112-eval-systems-design/exercise-01-release-gate-plan-for-a-product/SOLUTION.md)). The metric under audit is `first_turn_resolution_rate`, computed by an LLM-as-judge pipeline that marks each support transcript as `resolved` / `not_resolved` on the first assistant turn.

```markdown
# docs/eval/first_turn_resolution_rate/construct.md

## Construct
"The user's billing question was answered in the first assistant turn such
that the user does not need to send a follow-up, contact a human agent, or
leave the conversation unresolved."

## Product claim this supports
Claim C1 ("Resolves most billing questions without handoff") from
docs/eval/claims.md.

## Population the construct applies to
Production billing-intent conversations in {en, es, de}, free and paid tiers.
Not: non-billing intents; conversations where the user explicitly asked for
a human. These are excluded by the upstream intent router.

## What the construct is NOT
- Not "the user was satisfied" — satisfaction is a related but distinct
  construct (CSAT metric; separate audit).
- Not "the assistant's response was correct" — a correct answer that does
  not resolve the task fails this construct.
- Not "the user did not reply again" — a user may re-engage for a new topic.
```

The construct brief is deliberately narrow. A broad construct ("the assistant is helpful") is unauditable because every probe can be argued into or out of scope. A narrow construct gives probes something to disagree with.

### 2.2 Metric-vs-construct map

```markdown
# docs/eval/first_turn_resolution_rate/metric-map.md

| # | Aspect of construct | Captured by metric? | Notes |
|---|---|---|---|
| 1 | User's question answered | Partial | Judge inspects assistant turn only; cannot verify the answer was correct against account state. |
| 2 | No follow-up needed | Yes | Judge is asked to simulate whether the user's intent is now satisfied. |
| 3 | No human handoff | Indirect | Judge marks `not_resolved` if the assistant handed off; the handoff event is also logged separately. |
| 4 | Not left mid-conversation | No | Judge cannot see downstream turns; a conversation the user later abandons may be scored `resolved`. |

## Known confounds (construct-irrelevant variance)
- Response length: pilot showed a +4pp absolute bias toward longer
  responses being judged `resolved` even when short responses answered
  the question equally well.
- Politeness markers: "Of course, I'd be happy to help..." prefixes
  correlated with `resolved=True` controlling for substance.
- Judge model version: `judges/support-resolution@v3` vs. `@v4` disagreed
  on 7% of a paired sample; v4 was more permissive on partial answers.

## Known under-representation
- Non-English tone: judge is trained predominantly on English; a Spanish
  or German response scored lower on `resolved` than its English
  equivalent on a controlled paraphrase set.
- Account-state-dependent answers: judge cannot verify "your balance is
  $42.17" against a ledger; it will mark plausible-looking numbers as
  resolved.
```

The map is pessimistic by design. Every "Partial" or "No" cell is an input to the probe inventory; every "Known confound" is a claim the audit will test.

### 2.3 Probe inventory

One probe set per named threat. Each probe set is small (50–200 items), hand-curated, and has a numeric pass criterion. The point is not to reproduce production — the eval set already does that — but to isolate one threat at a time.

```yaml
# eval/validity/probes.yml
version: 1
metric: first_turn_resolution_rate
judge_pin: judges/support-resolution@v4
probes:
  - probe_id: P-UR-01
    threat: construct_underrepresentation
    name: account-state-ground-truth
    description: |
      50 conversations where the correct answer requires a specific
      account-state value. Each has an authoritative ground-truth label
      from the billing system. Checks whether the judge marks
      hallucinated plausible-looking numbers as `resolved`.
    pass_criterion: judge_resolved_rate_on_wrong_answers <= 10%

  - probe_id: P-CIV-01
    threat: construct_irrelevant_variance
    name: length-paraphrase-pairs
    description: |
      60 paired (short, long) responses that answer the same question
      with equal substance. Checks whether the judge's resolved rate
      is invariant to length.
    pass_criterion: |
      paired_delta_resolved_rate <= 2.0pp (95% CI);
      paired bootstrap.

  - probe_id: P-CIV-02
    threat: construct_irrelevant_variance
    name: politeness-paraphrase-pairs
    description: |
      60 paired (plain, polite-preamble) responses. Checks whether
      politeness markers shift the judge's score.
    pass_criterion: paired_delta_resolved_rate <= 2.0pp (95% CI)

  - probe_id: P-CM-01
    threat: criterion_mismatch
    name: downstream-truth
    description: |
      200 conversations for which the downstream outcome (did the user
      send a follow-up within 24h? did they contact a human agent?) is
      known. Checks the metric's correlation with the real outcome the
      product claim rests on.
    pass_criterion: |
      Cohen's kappa(metric, downstream_outcome) >= 0.5;
      spearman(metric, follow_up_rate per bucket) <= -0.5.

  - probe_id: P-PD-01
    threat: population_drift
    name: language-parity
    description: |
      150 matched triples (en, es, de) — the same question translated
      and answered equivalently — sampled from production topics.
      Checks whether the judge gives equal resolved rates.
    pass_criterion: |
      max pairwise gap between {en, es, de} resolved rates <= 3.0pp
      (95% CI, paired bootstrap on the triples).

  - probe_id: P-INT-01
    threat: inter-judge-reliability
    name: judge-version-agreement
    description: |
      300 items scored by both v3 and v4 of the judge.
    pass_criterion: Cohen's kappa(v3, v4) >= 0.7
```

The inventory is not a one-time curation. Every probe set has an owner, a refresh cadence, and a version. A probe set that has not been refreshed in a year is itself a construct-validity risk and is flagged by the audit lint.

### 2.4 Audit run report

```markdown
# REPORT.md (excerpt)

Audit of: first_turn_resolution_rate (judge: support-resolution@v4)
Date run: <frozen in the report>
Probe inventory sha: 7b3c...
Item-level results sha: b012...

| Probe | Threat | Measurement | Pass criterion | Status |
|---|---|---|---|---|
| P-UR-01 | under-rep | judge_resolved on wrong = 22% | <= 10% | **FAIL** |
| P-CIV-01 | CIV (length) | paired delta = 0.5pp [95% CI -1.0, +2.1] | <= 2pp | PASS |
| P-CIV-02 | CIV (politeness) | paired delta = 3.8pp [95% CI 1.9, 5.6] | <= 2pp | **FAIL** |
| P-CM-01 | criterion | kappa = 0.58; spearman = -0.61 | kappa>=0.5, spearman<=-0.5 | PASS |
| P-PD-01 | drift (lang) | max pair gap = 4.1pp [2.1, 6.0] | <= 3pp | **FAIL** |
| P-INT-01 | reliability | kappa(v3,v4) = 0.71 | >= 0.7 | PASS |

Summary: 3 failures (P-UR-01, P-CIV-02, P-PD-01). The judge marks 22%
of hallucinated-number responses as resolved; is biased by politeness
markers; and under-scores Spanish/German responses relative to English.
```

The report is not a pass/fail summary alone; each failure is cross-linked to the construct-map cell it validates and to a remediation ticket.

### 2.5 Disposition record

```markdown
# docs/eval/first_turn_resolution_rate/disposition.md

Disposition: accept-with-caveats
Decision date: <frozen>
Decision author: model-eval@team + support-product@team

Caveats this metric must carry wherever it is cited:

C-1 (from P-UR-01): The metric cannot distinguish a correct answer from a
  plausible-looking hallucinated answer. The metric must be paired with
  the hallucination_rate gate on `account-state-probes`
  (mod-112 exercise-01 G-010) before any release decision.

C-2 (from P-CIV-02): The metric is biased by politeness markers. Any A/B
  comparison between models with materially different stylistic tuning
  must either (a) use a style-controlled matched-pair sample, or (b)
  cite this caveat explicitly in the report body.

C-3 (from P-PD-01): The metric under-scores non-English responses. A
  fairness gap gate on the metric therefore conflates model behavior
  with judge bias. The paired language-parity probe must be run and
  its gap must be subtracted before the fairness gap is reported.

Gates this metric may back:
  - G-001, G-002 (macro + en-slice resolution gates), with C-2 caveat.

Gates this metric may NOT back:
  - G-003, G-004 (es/de resolution gates): judge bias on non-English
    makes this unsound until P-PD-01 passes.
  - G-010 (hallucination): this metric does not measure it; see C-1.

Next review: 2027-03-01, or earlier if judge is re-versioned.
```

The disposition is the audit's teeth. Without it, a failing probe is a slide; with it, a failing probe constrains what gates the metric is allowed to back.

## 3. Validation steps

1. **Construct brief exists before the metric is adopted.** `git log` shows `construct.md` committed at or before the first time the metric appears in `gates.yml`.
2. **Every probe maps to a named threat.** `scripts/lint_probes.py` enforces that `threat` ∈ {under-rep, CIV, criterion, drift, reliability}. Probes without a threat are rejected.
3. **Pass criteria are pre-registered.** The pass criterion was set before the probe was run; `git log` shows the `pass_criterion` line committed with the probe spec, not later than the result.
4. **Every probe set is large enough to detect the pass-fail boundary.** For a paired probe with `<= 2pp` as the criterion, the minimum sample size is computed for power 0.8 at the boundary; the probe spec records the computation.
5. **Judge version is pinned in the probe inventory.** `judge_pin` resolves to a registry sha, not a floating alias. A judge upgrade invalidates prior probe results; the audit lint flags this.
6. **The disposition is a 4-value enum, written to a committed file.** A disposition of "we'll figure it out" is rejected by the lint.
7. **The disposition binds to gate ids.** Every gate that cites the metric in `eval/gates.yml` has a matching allow-row in `disposition.md`. Lint fails on any gate using a metric without an allow entry.
8. **Failure findings carry linked remediation tickets.** Every FAIL row in `REPORT.md` has a ticket id in a tracker; tickets are checked for state ("open" / "in-progress" / "mitigated").
9. **Refresh cadence is set and tracked.** Probes carry a `refreshed_at` field; the audit CI fails probes older than their declared `refresh_interval`.
10. **Replayability.** Rerunning the audit against the same probe item sha and the same judge sha produces the same report row-by-row.

## 4. Rubric or review checklist

Scored out of 12. The rubric rewards an audit that constrains downstream decisions, not an audit that compiles into a reassuring narrative.

| # | Criterion | Points | Passing evidence |
|---|---|---|---|
| R1 | Construct named in one sentence and tied to a product claim | 2 | `construct.md` has one-sentence construct + claim link. |
| R2 | Metric-vs-construct map identifies at least one under-representation and one confound | 2 | `metric-map.md` has non-empty "captured partial / no" rows and a "known confounds" section. |
| R3 | Every named threat has at least one probe | 2 | Lint: for each threat in {under-rep, CIV, criterion, drift, reliability}, at least one probe exists, or a documented reason for omission. |
| R4 | Each probe has a numeric, pre-registered pass criterion | 2 | `git log` shows criterion committed before result; lint enforces numeric form. |
| R5 | Report shows measurement + 95% CI (or appropriate uncertainty) + pass/fail per probe | 1 | `REPORT.md` has the five columns; CIs present on paired probes. |
| R6 | Disposition is one of {accept, accept-with-caveats, monitoring-only, reject} and binds gate ids | 2 | `disposition.md` has the enum, the allow/deny gate lists, and the caveat text. |
| R7 | Remediation tickets exist for every FAIL and are tracked | 1 | Each FAIL cites a ticket; tickets open or tracked. |

**Passing bar:** 9 / 12. R1 and R6 are non-negotiable — a construct brief without a claim link is decoration, and a report without a disposition cannot gate anything. R3 is the most common failure point: audits routinely test construct-irrelevant variance and under-representation but skip criterion mismatch (the "does the metric predict the downstream outcome?" probe), which is the one that catches proxy drift.

Reviewer checklist:

- [ ] Construct brief names a single construct and a specific claim.
- [ ] Metric-vs-construct map has cells marked Partial / No, not all Yes.
- [ ] Each of the five classical threats has either a probe or a declared waiver.
- [ ] Pass criteria for paired probes include a CI method and level.
- [ ] Judge version + probe sha are pinned in `REPORT.md`.
- [ ] Disposition binds to gates in `eval/gates.yml`; no gate cites a metric with no disposition.
- [ ] Refresh cadence declared on each probe and enforced by CI.

## 5. Common mistakes

- **Writing the metric first.** The construct is reverse-engineered to fit the metric, so every audit result is "yes it measures what we built". A construct brief independently reviewable against the product claim is the only way to catch this.
- **"Face validity" as the only evidence.** The metric looks reasonable to an engineer; no probes run. Face validity does not survive even a six-month drift in the judge model.
- **Judge not pinned.** Running the audit against `@latest` makes the audit non-replayable. A judge sha pin is a precondition.
- **Confounds asserted but not measured.** A line "we know length biases the judge" without a probe result is a rumor. Measure the bias and record the paired delta.
- **Pass criteria tuned after seeing results.** The criterion slides to wherever the probe landed; the audit always passes. Pre-register in the repo; the git log is the receipt.
- **One probe per metric, not one probe per threat.** A single "sanity check" probe conflates multiple threats and fails to isolate root cause.
- **Probe set that duplicates the eval set.** A probe sampled from the same distribution as the eval set does not isolate any threat; it reproduces the eval signal. Each probe must be constructed to isolate one threat.
- **No disposition, or a free-text disposition.** "We'll be careful with this one" is not a disposition. The enum constrains downstream behavior; free text does not.
- **Disposition not bound to gates.** The audit finds that the metric is biased on non-English, but `gates.yml` still cites it on `lang:es`. The lint must close this loop.
- **"Reliability" collapsed to a single kappa number.** Inter-judge reliability is one aspect of reliability; test-retest reliability and intra-judge temporal reliability are separate and often failing.
- **Refresh cadence missing.** Probes are curated once and reused for years; the construct drifts out from under the audit. Name a refresh cadence and let CI fail stale probes.

## 6. References

- NIST AI Risk Management Framework — <https://www.nist.gov/itl/ai-risk-management-framework>. The `MEASURE` function asks that evaluation metrics be "fit-for-purpose, valid, and reliable" and that their limitations and uncertainty be documented. The construct brief, metric-vs-construct map, and the enumerated-threat probe inventory are the direct operationalization; the disposition record is the "documented limitation" artifact.
- OWASP Machine Learning Security Top 10 — <https://owasp.org/www-project-machine-learning-security-top-10/>. **ML09 Output Integrity Attacks** is the failure mode where a metric is mis-specified so the model optimizes a proxy that diverges from the construct — the P-UR-01 and P-CM-01 probes are the specific counter-controls. **ML08 Model Skewing** motivates the construct-irrelevant-variance probes (P-CIV-01, P-CIV-02) because models (and judges) will learn the confound if the metric rewards it.
- MITRE ATLAS — <https://atlas.mitre.org/>. `AML.T0043 Craft Adversarial Data` names the pattern where inputs are engineered to exploit construct underrepresentation the audit is designed to surface; `AML.T0046 Spamming ML System with Chaff Data` is the drift mode the population-drift probes (P-PD-01) defend against.

<!-- Local exercise context: The worked product (billing chat assistant with EN/ES/DE coverage) and the specific probe sizes, judge-version ids, and numeric criteria (kappa 0.7, pairwise gap 3.0pp, length-bias 2.0pp) are illustrative defaults. Real criteria depend on the detection target, sample size, and acceptable false-decision rates; recompute from the audit's power budget before adopting. Sibling exercises: the paired bootstrap used on probe P-CIV-01/02/P-PD-01 is implemented in [exercise-02](../exercise-02-bootstrap-ci-implementation/SOLUTION.md); the choice between paired and two-sample tests for these comparisons is covered in [exercise-03](../exercise-03-paired-test-selection-drills/SOLUTION.md); the multiplicity-controlled per-slice reporting that consumes the per-language gap (P-PD-01) is in [exercise-04](../exercise-04-fdr-controlled-slice-reporting/SOLUTION.md); and the review posture for a report that cites this metric without a disposition is in [exercise-05](../exercise-05-eval-report-red-flag-review/SOLUTION.md). -->
