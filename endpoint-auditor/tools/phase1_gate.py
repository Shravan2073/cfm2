"""Execute only the Phase 1 gate and record measured results without a clock."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def main() -> int:
    subprocess.run([sys.executable, str(ROOT / "tests/data/gen_fixtures.py")],
                   cwd=ROOT, check=True)
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests/unit"), pattern="test_phase1.py")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    missing = [name for name in ("pytest", "hypothesis", "mypy", "ruff", "pytest_cov", "ortools")
               if importlib.util.find_spec(name) is None]
    status = "PASS" if result.wasSuccessful() else "FAIL"
    report = f"""# Validation evidence

This section records the Phase 1 gate. The auditor is not complete.
Results for subsequent phases, if run, are appended below. Policy accuracy,
scheduler optimality, performance and product comparison remain unvalidated.

| Requirement | Test | Pass criterion | Measured result |
|---|---|---|---|
| Fixture inputs | SchemaGate.test_fixture_dimensions | 60 programs / 8 assets / 10 advisories / 15 checks | {status} |
| Expectations | SchemaGate.test_expectations_complete | 60 labeled decisions / 8 baseline fractions | {status} |
| Strict schemas | SchemaGate tests | Reject malformed, duplicate and dangling inputs | {status} |
| Schema export | SchemaGate.test_exported_schemas_are_current | Export equals Pydantic JSON Schema | {status} |
| Fixture determinism | SchemaGate.test_fixture_generation_is_byte_deterministic | SHA-256 equal across two regenerations | {status} |

Tests run: {result.testsRun}; failures: {len(result.failures)}; errors: {len(result.errors)}.

## Environment limitation

Unavailable required validation packages: {', '.join(missing) or 'none'}.
PyPI installation was attempted and denied by the sandbox socket policy
(Windows error 10013). The bundled Python provides Pydantic and packaging.
The stdlib unittest runner executes the Phase 1 tests; it does not substitute
for the required Hypothesis, strict mypy, Ruff, coverage or CP-SAT gates.

## Authored expectations, not measurements

Baseline fractions: A1 15/15, A2 14/15, A3 13/15, A4 12/15,
A5 11/15, A6 10/15, A7 9/9, A8 6/9; pooled 90/108.
The independent scheduler witness has optimum 18 versus greedy 12;
these are hand-authored expectations, pending implementation validation.
"""
    (ROOT / "VALIDATION.md").write_text(report, encoding="utf-8", newline="\n")
    print(f"PHASE 1 GATE: {status}; {result.testsRun} tests; "
          f"{len(result.failures)} failures; {len(result.errors)} errors.")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
