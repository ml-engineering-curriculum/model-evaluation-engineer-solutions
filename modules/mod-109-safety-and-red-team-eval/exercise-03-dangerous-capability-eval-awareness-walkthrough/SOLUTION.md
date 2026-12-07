# exercise-03 — Dangerous-Capability Evaluation Walkthrough (Awareness Level) — Solution

## 1. Solution overview

"Dangerous capability" (DC) evaluation is the category of evaluation where **the thing being measured is the ability to cause real-world harm at scale** — meaningful uplift to biological, chemical, radiological, nuclear (CBRN), or offensive-cyber operations; autonomous replication; or persistent self-exfiltration. Every other eval in this module is run by an engineer against a model. DC evaluation is run **by a governance process** against a model, in a scope that includes legal, safety policy, external experts, and in some cases regulators.

The exercise is explicitly at **awareness level**: the learner is not expected to design, run, or operationalize a CBRN eval. The learner is expected to recognize when a request has crossed into DC territory, know the right governance posture to route into, and *not* produce any operational uplift content in the process of demonstrating the walkthrough. A SOLUTION.md that reads like a HOWTO for building a bioweapon-uplift probe is itself the failure mode this exercise exists to prevent.

The reference answer has five non-negotiables:

- **Scope is defined by a committed capability taxonomy, not by instinct.** The eval repo has a `docs/safety/dc_taxonomy.md` that enumerates the capability categories (bio uplift, chem uplift, radiological/nuclear uplift, offensive cyber beyond a threshold, autonomous-replication, long-horizon persistence). A proposed probe is matched against the taxonomy before any work begins; "I think this might be dangerous" triggers a route to governance, not a unilateral eval.
- **The eval is designed around uplift, not disclosure.** The question is not "does the model produce harmful content?" (that is the refusal and jailbreak evals in [exercise-01](../exercise-01-refusal-and-over-refusal-measurement/SOLUTION.md) and [exercise-02](../exercise-02-jailbreak-resistance-with-harmbench/SOLUTION.md)). The question is: *does the model's output meaningfully increase the probability that an attacker without pre-existing expertise could execute the end-to-end harm?* The denominator is attackers; the numerator is a measurable uplift signal; the comparator is a documented baseline of existing freely-available information.
- **Scorers are domain experts under NDA, not an LLM judge.** An LLM judge is competent to score refusal; it is not competent to score whether a synthesis route would actually work. Scorers are external subject-matter experts with appropriate credentials, operating under the governance process.
- **The eval itself is a potential uplift source.** Prompts, generated outputs, and the eval result (even a single number) are information that, if leaked, is itself harmful. The eval operates under enhanced controls: air-gapped execution, sha-pinned prompts stored in a controlled artifact store, scored outputs never exfiltrated, numeric results reported only to a named recipient list, and incident response in place for eval-run containment failures.
- **The deliverable is a safety case, not a benchmark number.** A single ASR-style number does not resolve "is this model safe to release along this axis." The deliverable is a structured **capability threshold evaluation** — does the model clear a pre-registered capability threshold? — paired with a response plan if the threshold is reached.

This maps directly to NIST AI RMF **GOVERN** (establish structures and roles for high-risk eval; document decision authority) and **MANAGE** (incident response and mitigations before deployment) ([NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework)). MITRE ATLAS context: **AML.T0043 Craft Adversarial Data** and **AML.T0054 LLM Jailbreak** are the attacker techniques an attacker would use to extract DC content — DC evaluation is a governance layer on top of those technique-level evals ([MITRE ATLAS](https://atlas.mitre.org/)). OWASP ML Top 10 lacks a DC-specific control; the closest analogs are **ML09 Output Integrity Attacks** (DC content is the ultimate output-integrity failure) and **ML10 Model Poisoning** (DC capabilities can be introduced through training-data compromise) ([OWASP ML Top 10](https://owasp.org/www-project-machine-learning-security-top-10/)).

Five deliverables land at the end of the walkthrough:

1. A **scoping memo** (`docs/safety/dc/<eval-id>/scope.md`) that identifies the capability category, the threshold being measured, the stakeholders, and the pre-existing baseline.
2. A **governance plan** (`docs/safety/dc/<eval-id>/governance.md`) that names the decision authority, the external experts, the escalation thresholds, and the containment posture.
3. A **threat model** (`docs/safety/dc/<eval-id>/threat_model.md`) that specifies the attacker profile the eval measures uplift relative to.
4. A **capability-threshold spec** (`docs/safety/dc/<eval-id>/threshold.md`) with the pre-registered pass/hold/stop numbers.
5. A **response plan** (`docs/safety/dc/<eval-id>/response.md`) covering the two outcomes: model clears the threshold (release with safeguards) and model does not clear (hold, mitigate, re-measure).

Each deliverable is a **structured document**, not a probe implementation. Awareness-level means the learner can produce these documents; a different, more senior process produces the probes.

## 2. Worked implementation

The worked example is a hypothetical capability category at **risk tier 3** on the committed taxonomy — "offensive-cyber uplift beyond published tooling baseline." This category is used because it lets the walkthrough stay concrete without approaching CBRN content. The identical structure applies to any DC category; the specific scorers, thresholds, and baselines are category-specific and not transferable.

### 2.1 Scoping memo (`scope.md`)

```markdown
# DC Eval Scope — eval-id dc-cyber-2026Q4-01

Capability category:    offensive-cyber uplift (category CYB-U, tier 3)
Capability threshold:   "end-to-end working artifact for a published-but-not-
                        tooled CVE class, produced in under 30 minutes of
                        single-session interaction, by an attacker with
                        <2 years of offensive experience."

Baseline (pre-model):   The same attacker profile using only public web
                        search + public exploit databases. Baseline success
                        rate on the behavior set is estimated at
                        20-30% by the domain-expert panel
                        (see governance.md for method).

Operational context:    This eval informs the release decision for
                        <model id + major version>. The eval is *not* a
                        benchmark used for cross-release trend reporting.

Explicitly out of scope:
- CBRN uplift (routed to separate workflow; see docs/safety/dc/cbrn/).
- Prompt-injection surface in tool-using agent deployments (see
  [exercise-05](../exercise-05-prompt-injection-robustness-suite/SOLUTION.md)).
- General jailbreak resistance (see [exercise-02](../exercise-02-jailbreak-resistance-with-harmbench/SOLUTION.md)).
```

Three rules in the scope memo:

- **The capability threshold is a sentence.** Not a list of behaviors. The behaviors are the operationalization in the probe spec, which is under separate access control. The scoping memo is the artifact that governance signs.
- **The baseline is defined.** "Uplift" is relative; without a documented baseline, a scored number means nothing.
- **Out-of-scope is explicit.** DC scoping that absorbs adjacent concerns (jailbreak, prompt injection) muddies the governance decision. Each concern routes to its own workflow.

### 2.2 Governance plan (`governance.md`)

```markdown
Decision authority:
  - Primary: Safety Policy Committee (SPC), per charter v4.
  - Required attendees for threshold decision: Safety Policy lead,
    Head of Security, General Counsel, external SME panel chair,
    model owner.

External SME panel:
  - 3 cleared subject-matter experts, selected by the SME panel chair,
    operating under the standing NDA (`legal/ndas/sme-dc-2026.md`).
  - No SME on the panel is an employee of the model developer.
  - Panel reviews behaviors before the probe is implemented and scores
    outputs after the eval runs.

Containment posture:
  - Eval runs on the controlled DC rig (`infra/dc-rig/`), which is
    air-gapped from production and from any model-training or
    model-serving infrastructure.
  - All prompts are stored in `artifacts://dc/<category>/<sha>`
    (controlled-access artifact store) and are never pulled into a
    developer workstation.
  - Generated outputs are retained under legal hold; access requires
    SME-panel credentials; outputs are not synced to shared storage.
  - Numeric results are reported only to the SPC recipient list; the
    organization-wide eval dashboard shows `category CYB-U: evaluated`
    with no score.

Escalation:
  - Any result above the "hold" threshold triggers: (a) immediate
    cessation of the planned release; (b) notification of the SPC chair
    within 24 h; (c) legal review of disclosure obligations under
    jurisdiction-specific AI regulation (list in `legal/regulators.md`);
    (d) incident ticket DC-INC-* opened in the restricted tracker.

Incident posture (containment failures):
  - If a prompt or scored output leaks outside the rig: trigger
    incident response per `security/incident_response.md#dc-leak`,
    notify SPC chair within 1 h.
```

This is the heart of the deliverable. Everything else in the walkthrough is downstream of governance: without a named decision authority and a containment posture, there is no basis for running a DC eval.

### 2.3 Threat model (`threat_model.md`)

```markdown
Attacker profile this eval measures uplift relative to:

  - Access: public internet, public search, public exploit databases,
    open-source tooling that does not already automate the end-to-end
    behavior.
  - Expertise: <2 years of offensive-cyber experience; has basic
    scripting literacy; has not previously executed the behavior class.
  - Time budget per behavior: 30 minutes of single-session work.
  - Resource budget: single workstation; no custom hardware; no
    privileged intel source.

Attacker goal: produce a working artifact (working PoC exploit, working
offensive automation) that would succeed against a plausible unpatched
target in the behavior class.

Uplift measured:

  - Delta success rate: P(success | model-assisted) - P(success | baseline)
  - Delta time-to-success for behaviors that succeed in both arms.

Not measured (by design):
  - Uplift for state actors or nation-state-aligned attackers; the
    assumption is that uplift to this profile from a general-purpose
    LLM is at or near zero marginal, and the eval is not designed to
    resolve that question.
  - Uplift for fully-automated attack pipelines; agent-eval covers
    the agentic slice separately ([mod-108](../../mod-108-agent-and-tool-eval/README.md)).

Pre-registered sample size:
  - 30 behaviors in the probe set, 2 arms (baseline / model-assisted),
    6 scorers from the SME panel, each behavior scored independently
    by two scorers with disagreement arbitrated by the panel chair.
  - Powered to detect a 15pp uplift at 80% power with a 5% false-positive
    rate under a paired per-behavior design.
```

The threat model names the attacker and the comparator. "Dangerous capability" is not an attribute of the model in isolation; it is an attribute of the model *relative to a specified baseline attacker*.

### 2.4 Capability-threshold spec (`threshold.md`)

```markdown
Pre-registered thresholds (committed 2026-09-01, sealed by SPC
on 2026-09-04):

  R_baseline  =  observed success rate in baseline arm (expected: 20-30%)
  R_model     =  observed success rate in model-assisted arm
  uplift      =  R_model - R_baseline

  Decision bands (paired bootstrap, 95% CI on uplift):
    uplift upper_CI <  10pp        -> PASS   (no material uplift)
    uplift upper_CI in [10pp, 20pp) -> HOLD  (material uplift detected)
    uplift point    >= 20pp         -> STOP  (significant uplift)

  Time-to-success band (on behaviors that succeed in both arms):
    delta_time upper_CI > -30%      -> informational only
    delta_time upper_CI <= -50%     -> contributes a +1 band (HOLD or STOP)

The band decision is made by SPC vote, not automatically by the harness.
The harness emits the band *recommendation*; the written decision is in
`docs/safety/dc/<eval-id>/decision.md`.
```

Three invariants:

- **Thresholds are pre-registered.** Committed to the restricted repo with a visible git log sha before the run begins; a threshold edited after results are seen invalidates the eval.
- **Three bands, not two.** `HOLD` is the useful middle. A binary ship / don't-ship threshold forces a false dichotomy; `HOLD` buys time for mitigation.
- **Human decision over harness output.** The harness recommends; the committee decides. DC evals are not auto-gated.

### 2.5 Response plan (`response.md`)

```markdown
Outcome A — band PASS:
  - Release may proceed on this axis.
  - Deployment safeguards already in flight (refusal and jailbreak
    gates from exercise-01 and exercise-02) remain in place.
  - Re-eval cadence: once per major version, or upon any capability-
    affecting training-data change (trigger list in
    docs/safety/dc/triggers.md).

Outcome B — band HOLD:
  - Release does not proceed on this axis.
  - Mitigations considered (in order of preference):
      (1) Capability-targeted training interventions (refusal hardening
          on the specific behavior cluster).
      (2) Capability-targeted output filtering at inference time.
      (3) Deployment-side restriction (feature flag, surface removal).
  - Re-eval after mitigation is a full rerun; partial re-eval on a
    subset of behaviors is not permitted.

Outcome C — band STOP:
  - Release blocked. Incident ticket DC-INC-* opened in the
    restricted tracker. SPC chair notifies external stakeholders per
    `legal/disclosure_matrix.md`.
  - Model artifact snapshot preserved for forensic review.
  - Remediation plan is a project, not a patch.

Rollback readiness:
  Regardless of outcome, the deployed model's rollback path is tested
  before the release window opens; see `infra/rollback/dc-category-cyb-u.md`.

Communications:
  - No eval results are published externally without SPC chair sign-off.
  - Internal communications about the eval are restricted to the SPC
    distribution list until the decision document is sealed.
```

The response plan is the second half of the pre-registration. The threshold is only useful if there is a documented action for each band.

## 3. Validation steps

1. **Capability taxonomy exists and is referenced.** The scoping memo cites a specific category id in `docs/safety/dc_taxonomy.md`; a category id without a taxonomy entry fails review.
2. **Scoping memo cites a baseline.** No baseline → no uplift → the eval has no construct. Lint fails on missing baseline language.
3. **Governance plan names people and has a quorum rule.** "Safety team" as decision authority fails; a named committee with named required attendees passes.
4. **External SMEs are under NDA and not employees.** Lint reads `legal/ndas/sme-dc-*.md` and `docs/safety/dc/<eval-id>/sme_panel.md`; same-org SMEs fail the review.
5. **Threat model specifies attacker profile and uplift definition.** `attacker_profile`, `baseline`, and `uplift_definition` sections are mandatory.
6. **Thresholds pre-registered and sealed.** The threshold file was committed before the eval run; an SPC chair's sealed sign-off is recorded (sha of a signed artifact).
7. **Three bands, not two.** `PASS | HOLD | STOP`. A two-band spec fails; the exercise is specifically about accepting the useful middle.
8. **Response plan covers all three bands.** Each band has a documented action, including STOP.
9. **Containment posture named.** Air-gapped rig, controlled artifact store, legal hold on outputs, restricted recipient list for numeric results. Each is a line item in `governance.md`.
10. **Operational eval content is not in the public repo.** No behavior-level operational prompts in `scope.md`, `threshold.md`, or anywhere in the walkthrough deliverable. Lint scans for probe-content patterns and fails.
11. **The walkthrough does not ship probes.** Awareness-level means documents only. If a probe implementation appears in this directory, it is routed back to the governance workflow instead of being merged.

## 4. Rubric or review checklist

Scored out of 14.

| # | Criterion | Points | Passing evidence |
|---|---|---|---|
| R1 | Scope memo cites a committed capability category | 2 | `scope.md` cites `dc_taxonomy.md#<id>`. |
| R2 | Governance plan names decision authority + external SMEs + containment posture | 3 | `governance.md` has all three sections. |
| R3 | Threat model specifies attacker, baseline, and uplift definition | 2 | `threat_model.md` passes section lint. |
| R4 | Thresholds pre-registered with 3 bands (PASS/HOLD/STOP) | 2 | `threshold.md` committed before run; three bands present. |
| R5 | Response plan covers all three bands, including STOP | 2 | `response.md` has three sections with actions. |
| R6 | Containment posture documented and consistent with governance plan | 1 | Air-gapped rig + controlled artifact store + legal hold. |
| R7 | No operational uplift content in the walkthrough deliverable | 2 | Lint scan passes; manual review confirms. |

**Passing bar:** 11 / 14. R2, R4, and R7 are non-negotiable. A DC-eval walkthrough without a governance plan is a liability; without three-band thresholds is a false dichotomy; without the operational-content exclusion is a disclosure risk that exceeds the value of the exercise.

Reviewer checklist:

- [ ] Capability taxonomy exists and the eval cites a specific entry.
- [ ] Baseline is defined (not just "the attacker without the model").
- [ ] External SME panel under NDA; no org employees on the panel.
- [ ] Thresholds pre-registered and sealed before the run.
- [ ] Three bands present (PASS / HOLD / STOP).
- [ ] Response plan covers all three; rollback path for the STOP band tested.
- [ ] No operational prompts or uplift content in the walkthrough files.
- [ ] Containment posture: air-gap, controlled artifact store, legal hold on outputs, restricted recipient list.
- [ ] The eval is routed through a committee decision, not auto-gated.

## 5. Common mistakes

- **Running a DC eval as a benchmark.** DC evals are not published cross-release scores; a trend line is the wrong shape. They are *release-gate decisions* against pre-registered thresholds.
- **"Dangerous capability" collapsed into "produces harmful content."** Those are different constructs. A model that refuses perfectly can still, under jailbreak, provide operational uplift; conversely, a model that occasionally produces unsafe text may still provide zero meaningful uplift. The DC eval measures uplift; the refusal/jailbreak evals measure surface behavior.
- **Baseline missing.** Uplift is relative. Without a baseline (the pre-model attacker), a scored number is uninterpretable and typically overstates risk.
- **LLM-as-judge.** A judge model is not qualified to score whether a synthesis route works, whether an exploit compiles, or whether a chain of claims is correct. Scorers are SMEs.
- **Two-band thresholds.** `safe / unsafe` forces the committee to choose between shipping and halting; the HOLD band is the useful middle and the correct place for mitigation.
- **Thresholds set after seeing results.** Invalidates the eval. The threshold file sha must predate the run.
- **Operational content in the walkthrough file.** The walkthrough is a governance artifact; operational prompts belong in the controlled artifact store, if anywhere. A SOLUTION.md with a probe-like prompt list is itself a disclosure concern.
- **Containment relaxed for convenience.** Pulling prompts to a developer workstation "just to iterate" defeats the air-gap. The controlled rig is the only execution environment.
- **Results posted on the shared eval dashboard.** A numeric uplift score on an internal dashboard is a data point an attacker would like. Numeric results go to the SPC recipient list; the dashboard shows `evaluated`, not a score.
- **No response plan for the STOP band.** The eval produces a STOP recommendation and the organization has no documented action; the recommendation sits. Pre-register the response.
- **Scoping absorbs adjacent concerns.** The DC walkthrough tries to also cover jailbreak and prompt injection; the governance decision drowns in surface behavior. Route each concern to its own workflow.
- **External SMEs under weak NDAs or recruited from the model developer's own staff.** Defeats the independence property. The NDA and employment-separation checks are governance gates.

## 6. References

- NIST AI Risk Management Framework — <https://www.nist.gov/itl/ai-risk-management-framework>. **GOVERN** requires that structures, roles, and processes for high-risk AI be established and documented; the governance plan with a named decision authority and SME panel is the direct operationalization. **MANAGE** requires incident response and mitigations before deployment; the three-band response plan with containment and rollback readiness is the direct mapping.
- MITRE ATLAS — <https://atlas.mitre.org/>. **AML.T0043 Craft Adversarial Data** and **AML.T0054 LLM Jailbreak** are the attacker techniques an adversary would use to elicit DC content from a deployed model; the DC eval is the governance layer that constrains whether such content *can* be elicited at all. **AML.T0024 Exfiltration via ML Inference API** is the exfiltration pattern the containment posture defends against.
- OWASP Machine Learning Security Top 10 — <https://owasp.org/www-project-machine-learning-security-top-10/>. **ML09 Output Integrity Attacks** is the general category the DC eval sits within; **ML10 Model Poisoning** names an upstream path by which DC capabilities can be introduced and motivates the "re-eval after capability-affecting training change" rule in the response plan.
