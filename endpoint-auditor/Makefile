PYTHON ?= python

.PHONY: fixtures phase1 phase2 ui ui-check
fixtures:
	$(PYTHON) tests/data/gen_fixtures.py

phase1:
	$(PYTHON) tools/phase1_gate.py

phase2:
	$(PYTHON) tools/phase2_gate.py

ui:
	$(PYTHON) -m auditor.cli ui --as-of 2026-12-01 --data-dir tests/data

ui-check:
	$(PYTHON) tools/ui_check.py
