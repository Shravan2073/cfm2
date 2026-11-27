"""Validate the UI separately from the still-blocked core phase gates."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def main() -> int:
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests/unit"))
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    syntax = subprocess.run(["node", "--check", "src/auditor/web/app.js"], cwd=ROOT, check=False)
    browser = subprocess.run(["node", "tools/ui_smoke.cjs"], cwd=ROOT, check=False)
    passed = result.wasSuccessful() and syntax.returncode == 0 and browser.returncode == 0
    summary = json.loads((ROOT / "output/ui/smoke-results.json").read_text("utf-8")) \
        if browser.returncode == 0 else {"checks": 0, "console_errors": ["Browser check failed"]}
    report = f"""# UI validation

Result: {'PASS' if passed else 'FAIL'}.

This validates the separately requested local UI. It does not advance or replace
the core Hypothesis, typing, coverage, scheduler or full audit phase gates.

| Check | Measured result |
|---|---|
| Unit and HTTP tests | {result.testsRun} run; {len(result.failures)} failures; {len(result.errors)} errors |
| JavaScript syntax | {'PASS' if syntax.returncode == 0 else 'FAIL'} |
| Real Chromium browser checks | {summary['checks']} passed |
| Browser widths | 1440 px desktop; 390 px phone |
| Unexpected browser errors | {len(summary['console_errors'])} |

Browser checks exercise all seven views, filtering, search, evidence drawers,
invalid-import errors, successful matching imports, hostile signer text,
non-execution of injected scripts, JSON downloads, and mobile navigation.
HTTP tests cover deterministic responses, exact live matching counts (10 findings,
7 proposals), validation errors, duplicate rows, 50 MB request bounds, response
security headers, and rejection of cross-origin requests and arbitrary routes.

Screenshots: `output/ui/desktop.png` and `output/ui/mobile.png`.
Machine-readable browser results: `output/ui/smoke-results.json`.

## Scope and limits

Policy decisions and baseline scores are labeled reference expectations.
Imported datasets never receive fabricated policy decisions or baseline scores.
Patch proposals are live engine output, with optimization explicitly pending.
The UI is served on loopback only, uses no CDN or external service, escapes
untrusted values, and displays input errors. A23 records this UI scope.
"""
    (ROOT / "UI_VALIDATION.md").write_text(report, encoding="utf-8", newline="\n")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
