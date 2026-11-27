"""Strict, bounded input contracts. This module performs no I/O.

A9: JSON is also valid YAML; fixture generation needs no YAML runtime dependency.
A10: OS and window membership are explicit; absent asset records are input errors.
"""

from __future__ import annotations

import re
from typing import Annotated, Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    StringConstraints,
    field_validator,
    model_validator,
)

Text = Annotated[str, StringConstraints(min_length=1, max_length=256)]
Identifier = Annotated[str, StringConstraints(min_length=1, max_length=128)]
PathText = Annotated[str, StringConstraints(min_length=1, max_length=4096)]
VersionText = Annotated[str, StringConstraints(min_length=1, max_length=128)]
HashText = Annotated[str, StringConstraints(min_length=64, max_length=64)]
OS = Literal["windows", "linux"]
Scalar = bool | int | float | str | None


class Model(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True, allow_inf_nan=False)

    @field_validator("*", mode="before")
    @classmethod
    def bounded_strings(cls, value: object) -> object:
        # A11: preserve attacker text for escaped evidence; reject NUL and bound nesting.
        def check(item: object, depth: int) -> None:
            if depth > 16:
                raise ValueError("nested value exceeds 16 levels")
            if isinstance(item, str):
                if "\x00" in item:
                    raise ValueError("NUL is not permitted")
                if len(item) > 4096:
                    raise ValueError("string exceeds 4096 characters")
            elif isinstance(item, (list, tuple)):
                if len(item) > 200_000:
                    raise ValueError("collection exceeds 200000 rows")
                for child in item:
                    check(child, depth + 1)
            elif isinstance(item, dict):
                if len(item) > 200_000:
                    raise ValueError("mapping exceeds 200000 entries")
                for key, child in item.items():
                    check(key, depth + 1)
                    check(child, depth + 1)

        check(value, 0)
        return value


def checked_hash(value: str) -> str:
    if re.fullmatch(r"[0-9a-fA-F]{64}", value) is None:
        raise ValueError("sha256 must contain exactly 64 hexadecimal digits")
    return value.lower()


class Program(Model):
    asset_id: Identifier
    name: Text
    path: PathText
    signer: Annotated[str, StringConstraints(max_length=256)]
    sha256: HashText
    version: VersionText
    sig_valid: bool | None = None
    writable_by_users: bool | None = None

    _hash = field_validator("sha256")(checked_hash)

    @model_validator(mode="after")
    def asserted_signature(self) -> Self:
        # A3: an assertion only; this is never cryptographic verification.
        if self.sig_valid is None:
            return self.model_copy(update={"sig_valid": bool(self.signer.strip())})
        return self


class Asset(Model):
    asset_id: Identifier
    hostname: Text
    os: OS
    # A2: asset defaults; window_ids=[] means no eligible window (A10).
    criticality: Annotated[int, Field(ge=1, le=3)] = 2
    window_ids: Annotated[list[Identifier], Field(max_length=200_000)] = Field(default_factory=list)
    reboot_min: Annotated[int, Field(ge=0, le=100_000)] = 10
    config: dict[Identifier, JsonValue] = Field(default_factory=dict)

    @field_validator("window_ids")
    @classmethod
    def unique_windows(cls, value: list[str]) -> list[str]:
        if len(set(value)) != len(value):
            raise ValueError("duplicate window_ids")
        return sorted(value)


class HashAllow(Model):
    sha256: HashText
    name: Text

    _hash = field_validator("sha256")(checked_hash)


class PublisherRule(Model):
    name: Text
    min_version: VersionText | None = None
    require_valid_sig: bool = True


class PathRule(Model):
    pattern: PathText
    os: OS


class DenyRule(Model):
    id: Identifier
    sha256: HashText | None = None
    publisher: Text | None = None
    path_pattern: PathText | None = None

    @field_validator("sha256")
    @classmethod
    def hash_or_none(cls, value: str | None) -> str | None:
        return None if value is None else checked_hash(value)

    @model_validator(mode="after")
    def has_selector(self) -> Self:
        # A12: multiple deny selectors are OR, consistent with hash | publisher | path.
        if self.sha256 is None and self.publisher is None and self.path_pattern is None:
            raise ValueError("deny rule must have at least one selector")
        return self


class PinnedRule(Model):
    path: PathText
    sha256: HashText

    _hash = field_validator("sha256")(checked_hash)


class Approved(Model):
    allow_hashes: list[HashAllow] = Field(default_factory=list, max_length=200_000)
    publishers: list[PublisherRule] = Field(default_factory=list, max_length=200_000)
    paths: list[PathRule] = Field(default_factory=list, max_length=200_000)
    deny: list[DenyRule] = Field(default_factory=list, max_length=200_000)
    pinned: list[PinnedRule] = Field(default_factory=list, max_length=200_000)

    @model_validator(mode="after")
    def unique_deny_ids(self) -> Self:
        ids = [rule.id for rule in self.deny]
        if len(set(ids)) != len(ids):
            raise ValueError("duplicate deny rule id")
        return self


class AffectedRange(Model):
    # A4: half-open fixed boundary, inclusive last_affected boundary.
    introduced: VersionText = "0"
    fixed: VersionText | None = None
    last_affected: VersionText | None = None

    @model_validator(mode="after")
    def one_upper_boundary(self) -> Self:
        # A13: open-ended ranges are permitted; competing upper boundaries are not.
        if self.fixed is not None and self.last_affected is not None:
            raise ValueError("use fixed or last_affected, not both")
        return self


class Advisory(Model):
    id: Identifier
    aliases: list[Identifier] = Field(default_factory=list, max_length=200_000)
    product: Text
    product_aliases: list[Text] = Field(default_factory=list, max_length=200_000)
    ranges: list[AffectedRange] = Field(min_length=1, max_length=200_000)
    cvss: Annotated[float, Field(ge=0, le=10)]
    severity: Literal["low", "medium", "high", "critical"] | None = None
    exploitation: Literal["none", "poc", "active"]
    attack_vector: Literal["network", "adjacent", "local", "physical"]
    reboot_required: bool
    # A7: duration is per product, charged once for its deduplicated action.
    patch_min: Annotated[int, Field(ge=1, le=100_000)] = 15
    fix_available: bool
    depends_on: list[Identifier] = Field(default_factory=list, max_length=200_000)

    @model_validator(mode="after")
    def no_self_dependency(self) -> Self:
        if self.id in self.depends_on or len(set(self.depends_on)) != len(self.depends_on):
            raise ValueError("self or duplicate advisory dependency")
        return self


class Window(Model):
    window_id: Identifier
    start_day: Annotated[int, Field(ge=0, le=36_500)]
    capacity_min: Annotated[int, Field(ge=0, le=1_000_000)]


class Predicate(Model):
    key: Identifier
    op: Literal["eq", "ne", "gte", "lte", "in", "exists"]
    value: Scalar | list[Scalar] = None

    @model_validator(mode="after")
    def operation_operand(self) -> Self:
        if self.op == "in" and not isinstance(self.value, list):
            raise ValueError("in requires a list")
        if self.op in ("gte", "lte") and (
            isinstance(self.value, bool) or not isinstance(self.value, (int, float))
        ):
            raise ValueError("numeric comparison requires a number")
        return self


class ChecklistItem(Model):
    id: Identifier
    title: Text
    weight: Annotated[int, Field(ge=1, le=3)]
    # A5: an empty applies_to applies to both supported operating systems.
    applies_to: list[OS] = Field(default_factory=list, max_length=2)
    predicate: Predicate


class Control(Model):
    control_id: Identifier
    mitigates_vectors: list[Literal["network", "adjacent", "local", "physical", "any"]]
    effectiveness: Annotated[float, Field(ge=0, le=1)]
    assumption_note: Text


class FixtureInputs(Model):
    inventory: list[Program] = Field(max_length=200_000)
    assets: list[Asset] = Field(max_length=200_000)
    approved: Approved
    advisories: list[Advisory] = Field(max_length=200_000)
    checklist: list[ChecklistItem] = Field(max_length=200_000)
    schedule: list[Window] = Field(max_length=200_000)
    controls: list[Control] = Field(default_factory=list, max_length=200_000)

    @model_validator(mode="after")
    def references(self) -> Self:
        for rows, attribute in (
            (self.assets, "asset_id"),
            (self.advisories, "id"),
            (self.checklist, "id"),
            (self.schedule, "window_id"),
            (self.controls, "control_id"),
        ):
            ids = [getattr(row, attribute) for row in rows]
            if len(set(ids)) != len(ids):
                raise ValueError(f"duplicate {attribute}")
        assets = {asset.asset_id for asset in self.assets}
        windows = {window.window_id for window in self.schedule}
        advisory_ids = {advisory.id for advisory in self.advisories}
        installs: set[tuple[str, str]] = set()
        for row in self.inventory:
            if row.asset_id not in assets:
                raise ValueError(f"unknown asset {row.asset_id}")
            # A14: same asset + exact raw path is a duplicate; canonical conflicts
            # are checked after OS-specific normalization in the audit pipeline.
            key = (row.asset_id, row.path)
            if key in installs:
                raise ValueError(f"duplicate inventory install {key}")
            installs.add(key)
        for asset in self.assets:
            if any(window not in windows for window in asset.window_ids):
                raise ValueError(f"unknown window on asset {asset.asset_id}")
        graph = {row.id: sorted(row.depends_on) for row in self.advisories}
        for row in self.advisories:
            if any(dependency not in advisory_ids for dependency in row.depends_on):
                raise ValueError(f"unknown dependency on advisory {row.id}")
        # Iterative topological elimination avoids attacker-controlled recursion.
        remaining = set(graph)
        while remaining:
            ready = sorted(key for key in remaining if not (set(graph[key]) & remaining))
            if not ready:
                raise ValueError("advisory dependency cycle")
            remaining.difference_update(ready)
        return self


def json_schemas() -> dict[str, dict[str, JsonValue]]:
    """Return schema documents; caller owns all filesystem operations."""
    contracts = (
        Program, Asset, Approved, Advisory, Window, ChecklistItem, Control, FixtureInputs,
    )
    return {contract.__name__: contract.model_json_schema() for contract in contracts}
