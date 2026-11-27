"""Phase 1 gate, runnable with stdlib unittest and with pytest."""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from auditor.models import (
    Advisory,
    AffectedRange,
    Asset,
    ChecklistItem,
    Control,
    DenyRule,
    FixtureInputs,
    Predicate,
    Program,
    Window,
    json_schemas,
)

ROOT = Path(__file__).resolve().parents[2]


def read(name: str) -> Any:
    return json.loads((ROOT / f"tests/data/{name}.json").read_text("utf-8"))


class SchemaGate(unittest.TestCase):
    def setUp(self) -> None:
        self.program: dict[str, Any] = read("inventory")[0]
        self.asset: dict[str, Any] = read("assets")[0]
        self.inputs = {key: read(key) for key in (
            "inventory", "assets", "approved", "advisories", "checklist", "schedule", "controls"
        )}

    def test_fixture_dimensions(self) -> None:
        actual = FixtureInputs.model_validate(self.inputs)
        self.assertEqual((len(actual.inventory), len(actual.assets), len(actual.advisories),
                          len(actual.checklist)), (60, 8, 10, 15))
        self.assertEqual(len(read("writable_paths")), 45)

    def test_expectations_complete(self) -> None:
        rows = read("expected/decisions")
        self.assertEqual([row["case_id"] for row in rows], [f"P{i:02}" for i in range(1, 61)])
        for row in rows:
            self.assertIn(row["decision"], ("ALLOW", "DENY"))
            self.assertTrue(row["reason_code"])
            self.assertTrue(row["rule_id_class"])
        self.assertEqual(len(read("expected/compliance")["assets"]), 8)

    def test_hand_baseline_fractions(self) -> None:
        expected = read("expected/compliance")
        self.assertEqual([(row["passed_weight"], row["total_weight"])
                          for row in expected["assets"]],
                         [(15, 15), (14, 15), (13, 15), (12, 15),
                          (11, 15), (10, 15), (9, 9), (6, 9)])
        self.assertEqual(expected["fleet"], {"passed_weight": 90, "total_weight": 108})
        self.assertEqual(sum(row["passed_weight"] for row in expected["assets"]), 90)
        self.assertEqual(sum(row["total_weight"] for row in expected["assets"]), 108)

    def test_strict_types(self) -> None:
        for key, value in (("version", 1), ("sig_valid", "true"),
                           ("writable_by_users", 1), ("asset_id", False)):
            with self.subTest(key=key), self.assertRaises(ValidationError):
                Program.model_validate({**self.program, key: value})
        for key, value in (("criticality", True), ("reboot_min", "10")):
            with self.subTest(key=key), self.assertRaises(ValidationError):
                Asset.model_validate({**self.asset, key: value})

    def test_unknown_fields_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            Program.model_validate({**self.program, "ignored": "must not disappear"})

    def test_hash_validation(self) -> None:
        good = self.program["sha256"]
        self.assertEqual(Program.model_validate({**self.program, "sha256": good.upper()}).sha256,
                         good)
        for value in ("a" * 63, "a" * 65, "z" * 64, "", 1):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                Program.model_validate({**self.program, "sha256": value})

    def test_signature_defaults_and_explicit_values(self) -> None:
        self.assertFalse(Program.model_validate(self.program).sig_valid)
        self.assertTrue(Program.model_validate({**self.program, "signer": "Asserted Inc"}).sig_valid)
        self.assertFalse(Program.model_validate({**self.program, "signer": "Asserted",
                                                "sig_valid": False}).sig_valid)

    def test_asset_defaults(self) -> None:
        actual = Asset.model_validate({"asset_id": "x", "hostname": "h", "os": "linux"})
        self.assertEqual((actual.criticality, actual.reboot_min, actual.window_ids,
                          actual.config), (2, 10, [], {}))
        with self.assertRaises(ValidationError):
            Asset.model_validate({"asset_id": "x", "hostname": "h"})

    def test_field_limits(self) -> None:
        Program.model_validate({**self.program, "path": "/" + "x" * 4095})
        for key, value in (("path", "x" * 4097), ("name", "n" * 257),
                           ("signer", "s" * 257), ("version", "v" * 129)):
            with self.subTest(key=key), self.assertRaises(ValidationError):
                Program.model_validate({**self.program, key: value})

    def test_hostile_text_preserved_but_nul_rejected(self) -> None:
        for text in ("<script>alert(1)</script>", "a|b`c\nd", "x\u202ey"):
            actual = Program.model_validate({**self.program, "name": text})
            self.assertEqual(actual.name, text)
        with self.assertRaises(ValidationError):
            Program.model_validate({**self.program, "path": "a\x00b"})

    def test_nesting_and_collection_limits(self) -> None:
        nested: object = "end"
        for _ in range(20):
            nested = [nested]
        with self.assertRaises(ValidationError):
            Asset.model_validate({**self.asset, "config": {"nested": nested}})
        with self.assertRaises(ValidationError):
            Asset.model_validate({**self.asset, "window_ids": ["x"] * 200_001})

    def test_numeric_limits(self) -> None:
        for value in (0, 4, -1):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                Asset.model_validate({**self.asset, "criticality": value})
        advisory = read("advisories")[0]
        for value in (-0.1, 10.1, float("nan"), float("inf")):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                Advisory.model_validate({**advisory, "cvss": value})

    def test_range_defaults_and_conflicting_bounds(self) -> None:
        self.assertEqual(AffectedRange.model_validate({"fixed": "2"}).introduced, "0")
        AffectedRange.model_validate({})
        with self.assertRaises(ValidationError):
            AffectedRange.model_validate({"fixed": "2", "last_affected": "1"})

    def test_predicate_operand_validation(self) -> None:
        Predicate.model_validate({"key": "x", "op": "exists"})
        Predicate.model_validate({"key": "x", "op": "in", "value": [1, 2]})
        for op, value in (("gte", True), ("lte", "10"), ("in", "x")):
            with self.subTest(op=op), self.assertRaises(ValidationError):
                Predicate.model_validate({"key": "x", "op": op, "value": value})

    def test_deny_selector_required(self) -> None:
        with self.assertRaises(ValidationError):
            DenyRule.model_validate({"id": "empty"})
        DenyRule.model_validate({"id": "ok", "sha256": "A" * 64, "publisher": "Publisher"})

    def test_duplicate_rows_and_ids_rejected(self) -> None:
        for key in ("inventory", "assets", "advisories", "checklist", "schedule", "controls"):
            data = copy.deepcopy(self.inputs)
            data[key].append(data[key][0])
            with self.subTest(key=key), self.assertRaises(ValidationError):
                FixtureInputs.model_validate(data)

    def test_unknown_references_rejected(self) -> None:
        for which in ("asset", "window", "dependency"):
            data = copy.deepcopy(self.inputs)
            if which == "asset":
                data["inventory"][0]["asset_id"] = "missing"
            elif which == "window":
                data["assets"][0]["window_ids"] = ["missing"]
            else:
                data["advisories"][0]["depends_on"] = ["missing"]
            with self.subTest(which=which), self.assertRaises(ValidationError):
                FixtureInputs.model_validate(data)

    def test_dependency_cycles_rejected(self) -> None:
        data = copy.deepcopy(self.inputs)
        data["advisories"][0]["depends_on"] = ["ADV02"]
        data["advisories"][1]["depends_on"] = ["ADV01"]
        with self.assertRaises(ValidationError):
            FixtureInputs.model_validate(data)

    def test_empty_ranges_and_bad_enums_rejected(self) -> None:
        advisory = read("advisories")[0]
        for key, value in (("ranges", []), ("exploitation", "maybe"),
                           ("attack_vector", "internet"), ("depends_on", ["ADV01"])):
            with self.subTest(key=key), self.assertRaises(ValidationError):
                Advisory.model_validate({**advisory, key: value})

    def test_all_individual_documents_validate(self) -> None:
        for name, contract in (("inventory", Program), ("assets", Asset),
                               ("advisories", Advisory), ("schedule", Window),
                               ("checklist", ChecklistItem), ("controls", Control)):
            for row in read(name):
                contract.model_validate_json(json.dumps(row))

    def test_exported_schemas_are_current(self) -> None:
        for name, schema in sorted(json_schemas().items()):
            actual = json.loads((ROOT / f"schemas/{name}.json").read_text("utf-8"))
            self.assertEqual(actual, schema)
            self.assertFalse(actual["additionalProperties"])

    def test_fixture_generation_is_byte_deterministic(self) -> None:
        def hashes() -> dict[str, str]:
            paths = sorted([*ROOT.glob("tests/data/*.json"),
                            *ROOT.glob("tests/data/expected/*.json"), *ROOT.glob("schemas/*.json")])
            return {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
                    for path in paths}

        before = hashes()
        for _ in range(2):
            subprocess.run([sys.executable, str(ROOT / "tests/data/gen_fixtures.py")],
                           cwd=ROOT, check=True, capture_output=True)
            self.assertEqual(hashes(), before)


if __name__ == "__main__":
    unittest.main()
