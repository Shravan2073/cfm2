"""Bounded version parsing and comparison; no packaging runtime dependency."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import cmp_to_key

from auditor.models import AffectedRange


class VersionParseError(ValueError):
    """The feed or installed version is outside the documented grammar."""


@dataclass(frozen=True)
class Version:
    epoch: int
    release: tuple[int, ...]
    pre: tuple[int, int] | None
    post: int | None
    dev: int | None


def parse(value: str) -> Version:
    # A19: bounded tokenization, explicit suffix grammar, ignored build metadata.
    if not value or len(value) > 128 or not value.isascii():
        raise VersionParseError("version must be 1..128 ASCII characters")
    original = value
    if "+" in value:
        value, metadata = value.split("+", 1)
        if not metadata or any(not (c.isalnum() or c in ".-_") for c in metadata):
            raise VersionParseError(f"invalid build metadata: {original!r}")
    value = value.lower()
    if value.startswith("v"):
        value = value[1:]
    epoch = 0
    for marker in (":", "!"):
        if marker in value:
            head, value = value.split(marker, 1)
            if not head.isdigit():
                raise VersionParseError(f"invalid epoch: {original!r}")
            epoch = int(head)
            break
    if not value or not value[0].isdigit() or value[-1] in ".-_":
        raise VersionParseError(f"invalid release: {original!r}")
    tokens: list[str] = []
    position = 0
    for match in re.finditer(r"[0-9]+|[a-z]+", value):
        gap = value[position:match.start()]
        if any(char not in ".-_" for char in gap) or len(gap) > 1:
            raise VersionParseError(f"invalid version separator: {original!r}")
        tokens.append(match.group())
        position = match.end()
    if position != len(value) or not tokens:
        raise VersionParseError(f"invalid version syntax: {original!r}")
    release: list[int] = []
    index = 0
    while index < len(tokens) and tokens[index].isdigit():
        release.append(int(tokens[index]))
        index += 1
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    pre: tuple[int, int] | None = None
    post: int | None = None
    dev: int | None = None
    last_stage = -1
    while index < len(tokens):
        label = tokens[index]
        index += 1
        number = 0
        if index < len(tokens) and tokens[index].isdigit():
            number = int(tokens[index])
            index += 1
        if label in ("a", "alpha", "b", "beta", "rc", "c"):
            stage = 0
            rank = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "rc": 2, "c": 2}[label]
            pre = (rank, number)
        elif label in ("p", "post"):
            stage = 1
            post = number
        elif label == "dev":
            stage = 2
            dev = number
        else:
            raise VersionParseError(f"unknown suffix: {original!r}")
        if stage <= last_stage:
            raise VersionParseError(f"invalid suffix ordering: {original!r}")
        last_stage = stage
    return Version(epoch, tuple(release), pre, post, dev)


def compare(left: str, right: str) -> int:
    a, b = parse(left), parse(right)

    def key(version: Version) -> tuple[int, tuple[int, ...], tuple[int, int, int],
                                       tuple[int, int], tuple[int, int]]:
        if version.pre is not None:
            pre = (0, *version.pre)
        elif version.dev is not None and version.post is None:
            pre = (-1, 0, 0)
        else:
            pre = (1, 0, 0)
        post = (-1, 0) if version.post is None else (0, version.post)
        dev = (1, 0) if version.dev is None else (0, version.dev)
        return version.epoch, version.release, pre, post, dev

    ka, kb = key(a), key(b)
    return (ka > kb) - (ka < kb)


def in_range(installed: str, affected: AffectedRange) -> bool:
    # A4: the fixed boundary is excluded; last_affected is included.
    if affected.fixed is not None and compare(affected.introduced, affected.fixed) >= 0:
        raise VersionParseError("fixed must be greater than introduced")
    if affected.last_affected is not None and compare(affected.introduced,
                                                     affected.last_affected) > 0:
        raise VersionParseError("last_affected must be at least introduced")
    lower = compare(installed, affected.introduced) >= 0
    if affected.fixed is not None:
        return lower and compare(installed, affected.fixed) < 0
    if affected.last_affected is not None:
        return lower and compare(installed, affected.last_affected) <= 0
    return lower


def max_fixed(values: list[str]) -> str | None:
    """Maximum version, breaking equivalent-version ties by exact text."""
    for value in values:
        parse(value)
    if not values:
        return None

    def total_compare(a: str, b: str) -> int:
        return compare(a, b) or ((a > b) - (a < b))

    return sorted(values, key=cmp_to_key(total_compare))[-1]
