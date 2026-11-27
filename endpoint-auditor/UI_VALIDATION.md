# UI validation

Result: PASS.

This validates the separately requested local UI. It does not advance or replace
the core Hypothesis, typing, coverage, scheduler or full audit phase gates.

| Check | Measured result |
|---|---|
| Unit and HTTP tests | 49 run; 0 failures; 0 errors |
| JavaScript syntax | PASS |
| Real Chromium browser checks | 24 passed |
| Browser widths | 1440 px desktop; 390 px phone |
| Unexpected browser errors | 0 |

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
