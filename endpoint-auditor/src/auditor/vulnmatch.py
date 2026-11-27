"""Pure, indexed product matching with branch-aware patch proposals."""

from __future__ import annotations

import hashlib
import json
import unicodedata
from dataclasses import dataclass
from typing import Literal

from pydantic import Field

from auditor.models import Advisory, AffectedRange, Identifier, Model, Program, Text, VersionText
from auditor.versions import VersionParseError, in_range, max_fixed, parse


class VulnFinding(Model):
    finding_id: Identifier
    asset_id: Identifier
    program_key: Identifier
    advisory_id: Identifier
    product: Text
    install_path: str = Field(max_length=4096)
    installed: VersionText
    matched_range: AffectedRange
    fixed_in: VersionText | None
    exploitation: Literal["none", "poc", "active"]
    cvss: float
    status: Literal["PATCH_AVAILABLE", "NO_FIX"]
    evidence: str = Field(max_length=4096)


class UnknownVersion(Model):
    finding_id: Identifier
    asset_id: Identifier
    program_key: Identifier
    advisory_id: Identifier
    installed: VersionText
    reason_code: Literal["UNKNOWN_VERSION"] = "UNKNOWN_VERSION"
    evidence: str = Field(max_length=4096)


class MatchError(Model):
    subject: str = Field(max_length=4096)
    reason_code: Literal["INVALID_RANGE", "CONFLICTING_PATCH_DURATION"]
    evidence: str = Field(max_length=4096)


class PatchProposal(Model):
    action_id: Identifier
    asset_id: Identifier
    program_key: Identifier
    product: Text
    target_version: VersionText
    advisories: list[Identifier]
    duration: int
    reboot_required: bool
    depends_on: list[Identifier]
    evidence: str = Field(max_length=4096)


@dataclass(frozen=True)
class MatchResult:
    findings: tuple[VulnFinding, ...]
    proposals: tuple[PatchProposal, ...]
    unknown_versions: tuple[UnknownVersion, ...]
    input_errors: tuple[MatchError, ...]


def product_key(name: str) -> str:
    # A20: exact canonical product names; no fuzzy matching.
    return " ".join(unicodedata.normalize("NFKC", name).casefold().split())


def stable_id(asset_id: str, kind: str, subject: str) -> str:
    return hashlib.sha1(f"{asset_id}|{kind}|{subject}".encode("utf-8")).hexdigest()[:10]


def subject_key(*parts: str) -> str:
    # A21: canonical JSON avoids collisions between embedded separator characters.
    return json.dumps(parts, ensure_ascii=True, separators=(",", ":"))


def alias_table(advisories: list[Advisory], supplied: dict[str, str]) -> dict[str, str]:
    aliases: dict[str, str] = {}
    pairs = [(product_key(key), product_key(value)) for key, value in sorted(supplied.items())]
    for advisory in sorted(advisories, key=lambda row: row.id):
        canonical = product_key(advisory.product)
        pairs.extend((product_key(alias), canonical)
                     for alias in [advisory.product, *sorted(advisory.product_aliases)])
    for alias, canonical in sorted(pairs):
        if alias in aliases and aliases[alias] != canonical:
            raise ValueError(f"conflicting product alias: {alias!r}")
        aliases[alias] = canonical
    if any(canonical in aliases and aliases[canonical] != canonical
           for canonical in sorted(aliases.values())):
        raise ValueError("alias targets must be canonical, not alias chains")
    return aliases


def match(programs: list[Program], advisories: list[Advisory],
          aliases: dict[str, str] | None = None) -> MatchResult:
    table = alias_table(advisories, {} if aliases is None else aliases)
    by_product: dict[str, list[Advisory]] = {}
    errors: list[MatchError] = []
    invalid: set[tuple[str, str]] = set()
    for advisory in sorted(advisories, key=lambda row: row.id):
        key = product_key(advisory.product)
        by_product.setdefault(key, []).append(advisory)
        for affected in sorted(advisory.ranges, key=lambda r: r.model_dump_json()):
            try:
                in_range(affected.introduced, affected)
            except VersionParseError as error:
                marker = (advisory.id, affected.model_dump_json())
                invalid.add(marker)
                errors.append(MatchError(subject=subject_key(*marker),
                                         reason_code="INVALID_RANGE", evidence=str(error)))
    findings: list[VulnFinding] = []
    proposals: list[PatchProposal] = []
    unknowns: list[UnknownVersion] = []
    for program in sorted(programs, key=lambda p: (p.asset_id, p.path, p.name, p.version, p.sha256)):
        key = table.get(product_key(program.name), product_key(program.name))
        candidates = by_product.get(key, [])
        install_subject = subject_key(key, program.path)
        install_key = stable_id(program.asset_id, "install", install_subject)
        try:
            parse(program.version)
        except VersionParseError as error:
            for advisory in candidates:
                subject = subject_key(advisory.id, key, program.path)
                unknowns.append(UnknownVersion(
                    finding_id=stable_id(program.asset_id, "UNKNOWN_VERSION", subject),
                    asset_id=program.asset_id, program_key=install_key, advisory_id=advisory.id,
                    installed=program.version, evidence=str(error)))
            continue
        patchable: list[tuple[Advisory, str]] = []
        for advisory in candidates:
            containing = [affected for affected in sorted(advisory.ranges,
                          key=lambda r: r.model_dump_json())
                          if (advisory.id, affected.model_dump_json()) not in invalid
                          and in_range(program.version, affected)]
            if not containing:
                continue
            # A22: no fixed boundary in this branch means NO_FIX for this advisory.
            fixed = None if not advisory.fix_available or any(r.fixed is None for r in containing) \
                else max_fixed([r.fixed for r in containing if r.fixed is not None])
            subject = subject_key(advisory.id, key, program.path)
            evidence = subject_key(program.name, key, program.version,
                                   *[r.model_dump_json() for r in containing])
            findings.append(VulnFinding(
                finding_id=stable_id(program.asset_id, "VULNERABILITY", subject),
                asset_id=program.asset_id, program_key=install_key, advisory_id=advisory.id,
                product=key, install_path=program.path, installed=program.version,
                matched_range=containing[0], fixed_in=fixed, exploitation=advisory.exploitation,
                cvss=advisory.cvss, status="NO_FIX" if fixed is None else "PATCH_AVAILABLE",
                evidence=evidence))
            if fixed is not None:
                patchable.append((advisory, fixed))
        if not patchable:
            continue
        durations = sorted({advisory.patch_min for advisory, _ in patchable})
        if len(durations) != 1:
            errors.append(MatchError(subject=install_subject,
                                     reason_code="CONFLICTING_PATCH_DURATION",
                                     evidence=f"conflicting per-product patch_min: {durations}"))
            continue
        target = max_fixed([fixed for _, fixed in patchable])
        assert target is not None
        resolved = sorted({advisory.id for advisory, _ in patchable})
        proposals.append(PatchProposal(
            action_id=stable_id(program.asset_id, "PATCH", install_subject),
            asset_id=program.asset_id, program_key=install_key, product=key,
            target_version=target, advisories=resolved, duration=durations[0],
            reboot_required=any(advisory.reboot_required for advisory, _ in patchable),
            depends_on=sorted({dependency for advisory, _ in patchable
                               for dependency in advisory.depends_on if dependency not in resolved}),
            evidence=subject_key(program.version, target, *resolved)))
    return MatchResult(
        findings=tuple(sorted(findings, key=lambda row: (row.asset_id, row.program_key,
                                                         row.advisory_id, row.finding_id))),
        proposals=tuple(sorted(proposals, key=lambda row: row.action_id)),
        unknown_versions=tuple(sorted(unknowns, key=lambda row: (row.asset_id, row.program_key,
                                                               row.advisory_id))),
        input_errors=tuple(sorted(errors, key=lambda row: (row.subject, row.reason_code,
                                                          row.evidence))))
