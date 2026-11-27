"""Independent matching labels and exhaustive deterministic version differentials."""

from __future__ import annotations

import itertools
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from packaging.version import Version as PackagingVersion

from auditor.models import Advisory, AffectedRange, Program
from auditor.versions import VersionParseError, compare, in_range, max_fixed, parse
from auditor.vulnmatch import alias_table, match, product_key, stable_id

ROOT = Path(__file__).resolve().parents[2]


class VersionTests(unittest.TestCase):
    def test_numeric_and_padding(self) -> None:
        for a, b in (("1.2", "1.2.0"), ("1.2.0", "1.2.0.0"), ("01.02", "1.2"),
                     ("1_2-3", "1.2.3"), ("v1.2", "1.2")):
            self.assertEqual(compare(a, b), 0)
        self.assertGreater(compare("1.10", "1.9"), 0)
        self.assertGreater(compare("1.0.0.1", "1.0"), 0)

    def test_pre_release_and_post_order(self) -> None:
        ordered = ["1.0dev1", "1.0alpha1", "1.0beta1", "1.0rc1", "1.0", "1.0post1"]
        for a, b in itertools.combinations(ordered, 2):
            self.assertLess(compare(a, b), 0)
        for a, b in (("1a1", "1alpha1"), ("1b1", "1beta1"), ("1c1", "1rc1"),
                     ("1p1", "1post1"), ("1a", "1a0")):
            self.assertEqual(compare(a, b), 0)

    def test_epoch_and_ignored_build(self) -> None:
        self.assertGreater(compare("2:0", "1:999"), 0)
        self.assertEqual(compare("2:1", "2!1"), 0)
        self.assertEqual(compare("1.0+build.456", "1.0+other"), 0)

    def test_bad_versions(self) -> None:
        for value in ("", "???", "1..2", "1?2", "1foo", "1rc1alpha1", "1+", "1+!", "1.",
                      "1\x00", "1\u202e", "1" * 129, ":1", "x:1", "1!2!3", "1a1a2"):
            with self.subTest(value=value), self.assertRaises(VersionParseError):
                parse(value)

    def test_ranges_and_invalid_bounds(self) -> None:
        half_open = AffectedRange(introduced="1.0", fixed="2.0")
        self.assertTrue(in_range("1.0", half_open))
        self.assertFalse(in_range("2.0", half_open))
        self.assertFalse(in_range("0.9", half_open))
        self.assertTrue(in_range("2.0", AffectedRange(last_affected="2.0")))
        self.assertTrue(in_range("99.0", AffectedRange()))
        for affected in (AffectedRange(introduced="2", fixed="1"),
                         AffectedRange(introduced="2", last_affected="1")):
            with self.assertRaises(VersionParseError):
                in_range("1", affected)

    def test_maximum_and_total_text_tie_break(self) -> None:
        self.assertIsNone(max_fixed([]))
        self.assertEqual(max_fixed(["1.9", "1.10", "1.0"]), "1.10")
        self.assertEqual(max_fixed(["1.2.0", "1.2"]), "1.2.0")

    def test_packaging_differential_10201_pairs(self) -> None:
        corpus = [f"{major}.{minor}.{micro}{suffix}"
                  for major, minor, micro, suffix in itertools.product(
                      range(3), range(3), range(2),
                      ("dev0", "a1", "b2", "rc1", "", ".post1", "rc1.post1.dev2"))][:101]
        self.assertEqual(len(corpus), 101)
        for a, b in itertools.product(corpus, repeat=2):
            pa, pb = PackagingVersion(a), PackagingVersion(b)
            self.assertEqual(compare(a, b), (pa > pb) - (pa < pb), (a, b))

    def test_semver_independent_oracle(self) -> None:
        # Shared subset excludes arbitrary SemVer identifiers, which are errors
        # under A19. This oracle uses only semver tuples, not production parsing.
        versions = []
        for major, minor, patch_num in itertools.product(range(2), repeat=3):
            for label in ("alpha", "beta", "rc", ""):
                for number in (1, 2):
                    text = f"{major}.{minor}.{patch_num}" + (f"-{label}.{number}" if label else "")
                    key = (major, minor, patch_num, 1 if not label else 0, label, number if label else 0)
                    versions.append((text, key))
        for (a, ka), (b, kb) in itertools.product(versions, repeat=2):
            self.assertEqual(compare(a, b), (ka > kb) - (ka < kb), (a, b))


class MatchingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.programs = [Program.model_validate(row) for row in self.read("inventory")]
        self.advisories = [Advisory.model_validate(row) for row in self.read("advisories")]

    @staticmethod
    def read(name: str) -> list[dict[str, object]]:
        return json.loads((ROOT / f"tests/data/{name}.json").read_text("utf-8"))

    def test_precision_recall_exact(self) -> None:
        result = match(self.programs, self.advisories)
        cases = { (program.asset_id, program.path): f"P{index:02}"
                  for index, program in enumerate(self.programs, 1) }
        actual = {(cases[(finding.asset_id, finding.install_path)], finding.asset_id,
                   finding.advisory_id) for finding in result.findings}
        expected = {(row["case_id"], row["asset_id"], row["advisory_id"])
                    for row in self.read("expected/vulnerabilities")}
        self.assertEqual(actual, expected)
        self.assertEqual(len(result.findings), len(expected))
        self.assertEqual(result.input_errors, ())

    def test_unknown_versions_not_safe_or_vulnerable(self) -> None:
        result = match(self.programs, self.advisories)
        self.assertEqual([(row.asset_id, row.advisory_id, row.reason_code)
                          for row in result.unknown_versions], [("A1", "ADV08", "UNKNOWN_VERSION")])
        self.assertFalse(any(row.advisory_id == "ADV08" for row in result.findings))

    def test_branch_targets_and_deduplication(self) -> None:
        result = match(self.programs, self.advisories)
        targets = {(row.asset_id, row.product): row for row in result.proposals}
        self.assertEqual(targets[("A5", "branch:server")].target_version, "2.4.58")
        self.assertEqual(targets[("A6", "branch:server")].target_version, "3.1.2")
        alpha = targets[("A1", "alpha:browser")]
        self.assertEqual((alpha.advisories, alpha.target_version, alpha.duration,
                          alpha.reboot_required, alpha.depends_on),
                         (["ADV01", "ADV02"], "2.1", 20, True, ["ADV03"]))

    def test_no_fix_and_negative_control(self) -> None:
        result = match(self.programs, self.advisories)
        self.assertEqual(sorted(row.advisory_id for row in result.findings if row.status == "NO_FIX"),
                         ["ADV07", "ADV09"])
        self.assertFalse(any(row.advisory_id == "ADV10" for row in result.findings))
        self.assertFalse(any(row.product == "legacy:daemon" for row in result.proposals))

    def test_one_no_fix_does_not_block_another_advisory_patch(self) -> None:
        nofix = self.advisories[0].model_copy(update={"id": "NOFIX", "fix_available": False})
        result = match(self.programs[:1], [*self.advisories, nofix])
        self.assertEqual(result.proposals[0].advisories, ["ADV01", "ADV02"])
        self.assertEqual(result.proposals[0].target_version, "2.1")
        self.assertEqual([row.status for row in result.findings if row.advisory_id == "NOFIX"],
                         ["NO_FIX"])

    def test_aliases_exact_and_conflicts_surface(self) -> None:
        alias = self.advisories[0].model_copy(update={"product_aliases": ["Other Browser"]})
        renamed = self.programs[0].model_copy(update={"name": " OTHER BROWSER "})
        self.assertEqual(len(match([renamed], [alias]).findings), 1)
        lookalike = renamed.model_copy(update={"name": "Other Browser Evil"})
        self.assertEqual(match([lookalike], [alias]).findings, ())
        conflict = self.advisories[1].model_copy(update={"product": "different",
                                                       "product_aliases": ["Other Browser"]})
        with self.assertRaises(ValueError):
            alias_table([alias, conflict], {})
        with self.assertRaises(ValueError):
            alias_table([], {"a": "b", "b": "c"})
        self.assertEqual(product_key("  ALPHA:Browser "), "alpha:browser")

    def test_malformed_range_is_reported(self) -> None:
        advisory = self.advisories[0].model_copy(update={"ranges": [AffectedRange(fixed="???")]})
        result = match(self.programs[:1], [advisory])
        self.assertEqual(result.findings, ())
        self.assertEqual(result.input_errors[0].reason_code, "INVALID_RANGE")

    def test_conflicting_product_durations_are_reported(self) -> None:
        changed = self.advisories[1].model_copy(update={"patch_min": 21})
        result = match(self.programs[:1], [self.advisories[0], changed])
        self.assertEqual(result.proposals, ())
        self.assertEqual(result.input_errors[0].reason_code, "CONFLICTING_PATCH_DURATION")
        self.assertEqual(len(result.findings), 2)

    def test_multiple_install_paths_stay_distinct(self) -> None:
        second = self.programs[0].model_copy(update={"path": r"C:\Second\browser.exe"})
        result = match([self.programs[0], second], [self.advisories[0]])
        self.assertEqual((len(result.findings), len(result.proposals)), (2, 2))
        self.assertNotEqual(result.findings[0].finding_id, result.findings[1].finding_id)

    def test_permutation_invariance_and_no_filesystem_access(self) -> None:
        with patch("builtins.open", side_effect=AssertionError("audited path must never be opened")):
            first = match(self.programs, self.advisories)
            second = match(list(reversed(self.programs)), list(reversed(self.advisories)))
        self.assertEqual(first, second)

    def test_stable_id_formula(self) -> None:
        import hashlib
        self.assertEqual(stable_id("A1", "kind", "subject"),
                         hashlib.sha1(b"A1|kind|subject").hexdigest()[:10])


if __name__ == "__main__":
    unittest.main()
