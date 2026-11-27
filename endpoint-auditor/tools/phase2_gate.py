"""Run deterministic Phase 2 checks; require the actual Hypothesis gate."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def main() -> int:
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests/unit"), pattern="test_phase2.py")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    missing = [name for name in ("pytest", "hypothesis")
               if importlib.util.find_spec(name) is None]
    property_result = None
    if not missing and result.wasSuccessful():
        property_result = subprocess.run(
            [sys.executable, "-m", "pytest", "tests/property/test_versions.py", "-q"],
            cwd=ROOT, check=False).returncode
    passed = result.wasSuccessful() and property_result == 0
    status = "PASS" if passed else "BLOCKED" if missing and result.wasSuccessful() else "FAIL"
    summary = f"""
## Phase 2 — {status}

Deterministic unit tests: {result.testsRun}; failures: {len(result.failures)};
errors: {len(result.errors)}. The suite includes an independent comparison against
packaging on 10,201 version pairs and against a semver tuple oracle on 4,096 pairs.
The vulnerability fixture test requires exact set equality (precision=recall=1.0)
and explicitly tests unknown versions, branch targets, no-fix findings, alias
conflicts, invalid ranges and deduplicated proposals.

Required Hypothesis gate: {'PASS' if property_result == 0 else 'NOT PASSED'}.
Missing packages: {', '.join(missing) or 'none'}.
The deterministic grid is additional evidence; it does not substitute for the
required 10,000-pair Hypothesis differential suite. Phase 3 must not start until
this gate passes. See A19–A22 for grammar, alias and branch clarifications.
"""
    phase1 = (ROOT / "VALIDATION.md").read_text("utf-8").split("\n## Phase 2 —")[0]
    (ROOT / "VALIDATION.md").write_text(phase1 + summary, encoding="utf-8", newline="\n")
    print(f"PHASE 2 GATE: {status}; {result.testsRun} deterministic tests; "
          f"Hypothesis {'passed' if property_result == 0 else 'not passed'}.")
    return 0 if passed else 2 if status == "BLOCKED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
