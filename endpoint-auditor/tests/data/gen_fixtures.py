"""Expand hand-authored JSON-subset YAML; never import audit decision engines.

Run from the repository root: python tests/data/gen_fixtures.py
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from auditor.models import FixtureInputs, json_schemas  # noqa: E402


def digest(row: dict[str, Any]) -> str:
    # A17: exact specification formula; no production output generates an expectation.
    text = f"{row['name']}|{row['version']}|{row['variant']}"
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
                    encoding="utf-8", newline="\n")


def generate() -> None:
    # A9: JSON syntax is valid YAML and avoids an extra dependency.
    data: dict[str, Any] = json.loads((ROOT / "tests/data/cases.yaml").read_text("utf-8"))
    cases = sorted(data["cases"], key=lambda row: row["id"])
    if [row["id"] for row in cases] != [f"P{i:02}" for i in range(1, 61)]:
        raise ValueError("cases must contain P01 through P60 exactly once")
    by_id = {row["id"]: row for row in cases}
    inventory = []
    for row in cases:
        program = {key: value for key, value in row.items()
                   if key not in {"id", "variant", "expected", "vulnerabilities", "note"}}
        program["sha256"] = digest(row)
        inventory.append(program)
    approved = dict(data["approved"])
    approved["allow_hashes"] = [{"name": by_id[key]["name"], "sha256": digest(by_id[key])}
                                for key in data["allow_hash_cases"]]
    approved["deny"] = [*approved["deny"], *[
        {"id": f"deny-{key}", "sha256": digest(by_id[key])}
        for key in data["deny_hash_cases"]
    ]]
    approved["pinned"] = [{"path": by_id[key]["path"],
                            "sha256": hashlib.sha256(f"original|{key}".encode()).hexdigest()}
                           for key in data["pinned_cases"]]
    inputs = {"inventory": inventory, "assets": data["assets"], "approved": approved,
              "advisories": data["advisories"], "checklist": data["checklist"],
              "schedule": data["schedule"], "controls": data["controls"]}
    FixtureInputs.model_validate(inputs)
    # Validate all inputs before writing any generated file.
    for key in sorted(inputs):
        write_json(ROOT / f"tests/data/{key}.json", inputs[key])
    write_json(ROOT / "tests/data/expected/decisions.json",
               [{"case_id": row["id"], **row["expected"]} for row in cases])
    write_json(ROOT / "tests/data/expected/vulnerabilities.json",
               [{"case_id": row["id"], "asset_id": row["asset_id"], "advisory_id": adv}
                for row in cases for adv in sorted(row["vulnerabilities"])])
    for name in ("compliance", "scheduler", "unknown_versions"):
        write_json(ROOT / f"tests/data/expected/{name}.json", data[f"expected_{name}"])
    write_json(ROOT / "tests/data/writable_paths.json", data["writable_paths"])
    for name, schema in sorted(json_schemas().items()):
        write_json(ROOT / f"schemas/{name}.json", schema)
    print(f"Generated {len(cases)} program expectations, {len(data['assets'])} asset scores, "
          f"{len(data['advisories'])} advisories and {len(data['checklist'])} checks.")


if __name__ == "__main__":
    generate()
