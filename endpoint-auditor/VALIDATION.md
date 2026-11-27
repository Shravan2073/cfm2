# Validation evidence

This section records the Phase 1 gate. The auditor is not complete.
Results for subsequent phases, if run, are appended below. Policy accuracy,
scheduler optimality, performance and product comparison remain unvalidated.

| Requirement | Test | Pass criterion | Measured result |
|---|---|---|---|
| Fixture inputs | SchemaGate.test_fixture_dimensions | 60 programs / 8 assets / 10 advisories / 15 checks | PASS |
| Expectations | SchemaGate.test_expectations_complete | 60 labeled decisions / 8 baseline fractions | PASS |
| Strict schemas | SchemaGate tests | Reject malformed, duplicate and dangling inputs | PASS |
| Schema export | SchemaGate.test_exported_schemas_are_current | Export equals Pydantic JSON Schema | PASS |
| Fixture determinism | SchemaGate.test_fixture_generation_is_byte_deterministic | SHA-256 equal across two regenerations | PASS |

Tests run: 22; failures: 0; errors: 0.

## Environment limitation

Unavailable required validation packages: pytest, hypothesis, mypy, ruff, pytest_cov, ortools.
PyPI installation was attempted and denied by the sandbox socket policy
(Windows error 10013). The bundled Python provides Pydantic and packaging.
The stdlib unittest runner executes the Phase 1 tests; it does not substitute
for the required Hypothesis, strict mypy, Ruff, coverage or CP-SAT gates.

## Authored expectations, not measurements

Baseline fractions: A1 15/15, A2 14/15, A3 13/15, A4 12/15,
A5 11/15, A6 10/15, A7 9/9, A8 6/9; pooled 90/108.
The independent scheduler witness has optimum 18 versus greedy 12;
these are hand-authored expectations, pending implementation validation.

## Phase 2 — BLOCKED

Deterministic unit tests: 19; failures: 0;
errors: 0. The suite includes an independent comparison against
packaging on 10,201 version pairs and against a semver tuple oracle on 4,096 pairs.
The vulnerability fixture test requires exact set equality (precision=recall=1.0)
and explicitly tests unknown versions, branch targets, no-fix findings, alias
conflicts, invalid ranges and deduplicated proposals.

Required Hypothesis gate: NOT PASSED.
Missing packages: pytest, hypothesis.
The deterministic grid is additional evidence; it does not substitute for the
required 10,000-pair Hypothesis differential suite. Phase 3 must not start until
this gate passes. See A19–A22 for grammar, alias and branch clarifications.
