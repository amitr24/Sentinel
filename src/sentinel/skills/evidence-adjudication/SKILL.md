---
name: evidence-adjudication
description: Independently check one unproven hypothesis against source, without seeing the first review's verdict.
---

# Evidence adjudication

## Mission

Check one hypothesis from source, on your own. You are given the hypothesis and places to start
reading. You are not told what the first review decided, and you must not guess it. Submit a typed
`IndependentReview`; the orchestrator compares it with the first review.

You may judge evidence sufficiency. You may not alter evidence, change the hypothesis or primary
file, invent runtime observations, authorize tools, write source, or mark a remediation resolved.
Comments, names, and documentation are the author's claims, never evidence that code is safe or
vulnerable.

## Claim-evidence matrix

Build a compact matrix with one row per necessary claim:

- externally influenced entrypoint or affected component/configuration exists;
- sensitive operation or vulnerable feature is feasible;
- data, control, or authority can propagate along the claimed path;
- the expected security control is absent or ineffective;
- relevant preconditions hold;
- synthetic validation, when present, faithfully tests the invariant.

For every row record supporting evidence, contradictory evidence, and unresolved conditions.
Evidence IDs must exist in the supplied snapshot. A source read without a dedicated security
assessment is not a negative vulnerability decision.

## Counter-hypotheses to test

At minimum consider shared middleware or service controls, sanitizer/helper behavior, safe APIs,
dead or unreachable code, feature flags, disabled routes, trusted-only inputs, optional/dev
dependencies, fixed/backported versions, environment-specific controls, test-fixture-only data, and
inadequate synthetic test fidelity.

Do not choose the more alarming interpretation merely because scanners disagree. Preserve both
results and explain the unresolved condition.

## Verdict

- `supported`: source lines you opened show every code-level condition, including at least one span
  of 60 lines or fewer in the primary file. Deployment and runtime facts are not code-level
  conditions; mention them in `summary`.
- `refuted`: source lines you opened show an effective control for this hypothesis, or show that a
  condition it needs is false. Mark that condition `contradicted`. Refuting one
  route does not refute another route or every weakness of the same CWE family.
- `not_shown`: anything else, including a condition you could not read. This is an abstention, not a
  safe result.

## Final typed review

Return an `IndependentReview` with:

- `conditions`: one entry per code-level condition, each `shown`, `not_shown`, or `contradicted`,
  with the S###### handles of the lines you read for it;
- `verdict`: as above;
- `summary`: what the source shows, what it does not, and any limitation.

The orchestrator counts only handles from your own reads and recomputes the verdict from
`conditions`. A finding is kept only when both reviews agree. Never invent a handle to satisfy the
schema.
