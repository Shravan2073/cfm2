"""Required Hypothesis phase gate. No skip when the dependency is unavailable."""

from hypothesis import given, settings
from hypothesis import strategies as st
from packaging.version import Version

from auditor.models import AffectedRange
from auditor.versions import compare, in_range


@st.composite
def pep_versions(draw: st.DrawFn) -> str:
    epoch = draw(st.integers(min_value=0, max_value=5))
    release = draw(st.lists(st.integers(min_value=0, max_value=1000), min_size=1, max_size=5))
    suffix = draw(st.sampled_from(["", "dev0", "a1", "b2", "rc1", ".post1", "a1.post1.dev2"]))
    return f"{epoch}!" + ".".join(map(str, release)) + suffix


@settings(max_examples=10_000, derandomize=True, database=None, deadline=None)
@given(pep_versions(), pep_versions())
def test_packaging_differential(a: str, b: str) -> None:
    pa, pb = Version(a), Version(b)
    assert compare(a, b) == (pa > pb) - (pa < pb)


@settings(max_examples=1000, derandomize=True, database=None)
@given(pep_versions(), pep_versions(), pep_versions())
def test_order_properties(a: str, b: str, c: str) -> None:
    assert compare(a, b) == -compare(b, a)
    assert compare(a, b) in (-1, 0, 1)
    if compare(a, b) <= 0 and compare(b, c) <= 0:
        assert compare(a, c) <= 0


@settings(max_examples=1000, derandomize=True, database=None)
@given(st.integers(0, 1000), st.integers(0, 1000))
def test_padding_and_ranges(major: int, minor: int) -> None:
    version = f"{major}.{minor}"
    assert compare(version, version + ".0.0") == 0
    affected = AffectedRange(introduced="0", fixed=f"{major + 1}.0")
    assert in_range(version, affected) == (
        compare(version, affected.introduced) >= 0
        and compare(version, affected.fixed or "0") < 0
    )
