"""Tests for detection profiles: strict loading, rule merging and classification."""

from __future__ import annotations

import re
from pathlib import Path

import pyrsistencesniper
import pytest
from pyrsistencesniper.core.models import FilterRule, Finding, Severity
from pyrsistencesniper.core.profile import (
    CheckPolicy,
    DetectionProfile,
    ProfileError,
)

_PACKAGE_ROOT = Path(pyrsistencesniper.__file__).parent


def _write_profile(tmp_path: Path, yaml_content: str) -> Path:
    """Write a profile file under tmp_path and return its path."""
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(yaml_content, encoding="utf-8")
    return profile_path


def _load_profile(tmp_path: Path, yaml_content: str) -> DetectionProfile:
    """Write a profile file and load it."""
    return DetectionProfile.load(_write_profile(tmp_path, yaml_content))


def _pattern(source: str) -> re.Pattern[str]:
    """Compile a rule pattern with the flags a loaded profile gives it."""
    return re.compile(source, re.IGNORECASE)


def test_load_reads_global_and_per_check_rules(tmp_path: Path) -> None:
    """Every rule field of every section arrives in the rule it was written for."""
    profile = _load_profile(
        tmp_path,
        """\
allow:
  - reason: 'Known good'
    value_matches: '^explorer\\.exe$'
    signer: 'Microsoft'
block:
  - reason: 'Runs from a temp folder'
    path_matches: '\\\\Temp\\\\'
checks:
  my_check:
    allow:
      - hash: 'abc123'
    block:
      - value_matches: 'evil'
""",
    )

    assert profile == DetectionProfile(
        allow=(
            FilterRule(
                reason="Known good",
                value_matches=_pattern(r"^explorer\.exe$"),
                signer="Microsoft",
            ),
        ),
        block=(
            FilterRule(
                reason="Runs from a temp folder", path_matches=_pattern(r"\\Temp\\")
            ),
        ),
        checks={
            "my_check": CheckPolicy(
                allow=(FilterRule(hash="abc123"),),
                block=(FilterRule(value_matches=_pattern("evil")),),
            )
        },
    )


def test_loaded_patterns_ignore_case(tmp_path: Path) -> None:
    """Windows spells one path many ways, so a rule matches whatever the casing."""
    profile = _load_profile(
        tmp_path,
        """\
allow:
  - value_matches: '^explorer\\.exe$'
    path_matches: '^HKLM\\\\Software\\\\Run$'
""",
    )
    finding = Finding(value="EXPLORER.EXE", path="hklm\\software\\run")

    assert profile.policy_for("any_check").classify(finding) is Severity.INFO


def test_load_check_override_disabled(tmp_path: Path) -> None:
    """Disabling one check leaves every other check running."""
    profile = _load_profile(
        tmp_path,
        """\
checks:
  noisy_check:
    enabled: false
""",
    )

    assert profile.policy_for("noisy_check").enabled is False
    assert profile.policy_for("other_check").enabled is True


@pytest.mark.parametrize("content", ["", "# only a comment\n", "---\n"])
def test_file_without_content_is_an_empty_profile(tmp_path: Path, content: str) -> None:
    """A profile file that states nothing loads as an empty profile."""
    assert _load_profile(tmp_path, content) == DetectionProfile()


def test_shipped_linux_profile_states_no_rules() -> None:
    """The Linux defaults load, and hide nothing until package provenance is read."""
    profile = DetectionProfile.load(_PACKAGE_ROOT / "linux" / "profile.yaml")

    assert profile == DetectionProfile()


def test_shipped_windows_profile_loads_and_applies_its_rules() -> None:
    """The Windows defaults pass the strict loader and classify a known default."""
    profile = DetectionProfile.load(_PACKAGE_ROOT / "windows" / "profile.yaml")
    default_shell = Finding(value="explorer.exe", signer="Microsoft Windows")

    assert profile.policy_for("winlogon_shell").classify(default_shell) is Severity.INFO


def test_missing_file_is_refused(tmp_path: Path) -> None:
    """A mistyped --profile stops the scan with an error naming the path."""
    missing = tmp_path / "missing.yaml"

    with pytest.raises(ProfileError) as refusal:
        DetectionProfile.load(missing)

    assert str(refusal.value) == f"Detection profile not found: {missing}"


def test_unreadable_file_is_refused(tmp_path: Path) -> None:
    """A path that cannot be opened as a file is refused, naming the path."""
    with pytest.raises(ProfileError) as refusal:
        DetectionProfile.load(tmp_path)

    assert str(refusal.value).startswith(f"Detection profile {tmp_path} is unreadable:")


def test_malformed_yaml_is_refused(tmp_path: Path) -> None:
    """Text that is not YAML is refused, naming the file and the parser's reason."""
    profile_path = _write_profile(tmp_path, "not: [valid: yaml: {{{")

    with pytest.raises(ProfileError) as refusal:
        DetectionProfile.load(profile_path)

    assert str(refusal.value).startswith(
        f"Detection profile {profile_path} is unreadable:"
    )


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        pytest.param(
            "- item1\n- item2\n",
            "profile must be a mapping, got list",
            id="top level is a list",
        ),
        pytest.param(
            "just text\n",
            "profile must be a mapping, got str",
            id="top level is a scalar",
        ),
        pytest.param(
            "allows: []\n",
            "profile has unknown key(s) allows; known keys are allow, block, checks",
            id="unknown top-level key",
        ),
        pytest.param(
            "allow: {}\n",
            "allow must be a list, got dict",
            id="global rule list is a mapping",
        ),
        pytest.param(
            "block: 'evil'\n",
            "block must be a list, got str",
            id="global rule list is text",
        ),
        pytest.param(
            "allow:\n  - 'explorer.exe'\n",
            "allow[0] must be a mapping, got str",
            id="rule is text",
        ),
        pytest.param(
            "allow:\n  - value_matches: 'a'\n  - signer_matches: 'Microsoft'\n",
            "allow[1] has unknown key(s) signer_matches; "
            "known keys are hash, path_matches, reason, signer, value_matches",
            id="unknown rule key",
        ),
        pytest.param(
            "allow:\n  - signer: 'Microsoft'\n    not_lolbin: true\n",
            "allow[0] has unknown key(s) not_lolbin; "
            "known keys are hash, path_matches, reason, signer, value_matches",
            id="retired not_lolbin field",
        ),
        pytest.param(
            "block:\n  - path_matches: 42\n",
            "block[0].path_matches must be text; quote a value YAML reads as a number",
            id="pattern is a number",
        ),
        pytest.param(
            "allow:\n  - hash: 1234\n",
            "allow[0].hash must be text; quote a value YAML reads as a number",
            id="hash is a number",
        ),
        pytest.param(
            "allow:\n  - signer:\n",
            "allow[0].signer must be text that is not empty",
            id="rule field has no value",
        ),
        pytest.param(
            "allow:\n  - value_matches: ''\n    signer: 'Microsoft'\n",
            "allow[0].value_matches must be text that is not empty",
            id="condition is an empty string",
        ),
        pytest.param(
            "checks:\n  - item1\n",
            "checks must be a mapping, got list",
            id="checks is a list",
        ),
        pytest.param(
            "checks:\n  my_check:\n",
            "checks.my_check must be a mapping, got NoneType",
            id="check is empty",
        ),
        pytest.param(
            "checks:\n  my_check:\n    enable: false\n",
            "checks.my_check has unknown key(s) enable; "
            "known keys are allow, block, enabled",
            id="unknown check key",
        ),
        pytest.param(
            "checks:\n  my_check:\n    enabled: 'false'\n",
            "checks.my_check.enabled must be true or false",
            id="enabled is text",
        ),
        pytest.param(
            "checks:\n  my_check:\n    enabled: 0\n",
            "checks.my_check.enabled must be true or false",
            id="enabled is a number",
        ),
        pytest.param(
            "checks:\n  my_check:\n    allow: 'safe'\n",
            "checks.my_check.allow must be a list, got str",
            id="check rule list is text",
        ),
        pytest.param(
            "checks:\n  my_check:\n    block:\n      - value_matches: 'a'\n      - 7\n",
            "checks.my_check.block[1] must be a mapping, got int",
            id="check rule is a number",
        ),
    ],
)
def test_profile_that_cannot_be_applied_as_written_is_refused(
    tmp_path: Path, content: str, reason: str
) -> None:
    """Each refusal names the file and the place in it that cannot be applied."""
    profile_path = _write_profile(tmp_path, content)

    with pytest.raises(ProfileError) as refusal:
        DetectionProfile.load(profile_path)

    assert str(refusal.value) == f"Detection profile {profile_path}: {reason}"


@pytest.mark.parametrize(
    ("content", "place"),
    [
        ("allow:\n  - value_matches: '([unclosed'\n", "allow[0].value_matches"),
        ("block:\n  - path_matches: '*'\n", "block[0].path_matches"),
        (
            "checks:\n  my_check:\n    allow:\n      - value_matches: '(?P<a'\n",
            "checks.my_check.allow[0].value_matches",
        ),
    ],
)
def test_pattern_that_does_not_compile_is_refused(
    tmp_path: Path, content: str, place: str
) -> None:
    """A rule that could never match is refused at load, naming its place."""
    profile_path = _write_profile(tmp_path, content)

    with pytest.raises(ProfileError) as refusal:
        DetectionProfile.load(profile_path)

    # The rest of the message is the regex compiler's wording, which differs
    # between Python versions.
    assert str(refusal.value).startswith(
        f"Detection profile {profile_path}: {place} is not a valid regex: "
    )


def test_policy_for_unknown_check_returns_globals() -> None:
    """Global rules reach checks the profile never names, including new plugins."""
    allow = FilterRule(value_matches=_pattern("global"))
    block = FilterRule(path_matches=_pattern("Temp"))
    profile = DetectionProfile(allow=(allow,), block=(block,))

    assert profile.policy_for("unknown_check") == CheckPolicy(
        enabled=True, allow=(allow,), block=(block,)
    )


def test_policy_for_merges_global_and_check_rules() -> None:
    """Check rules are appended to the global rules, globals first."""
    global_allow = FilterRule(value_matches=_pattern("global_allow"))
    global_block = FilterRule(path_matches=_pattern("global_block"))
    check_allow = FilterRule(value_matches=_pattern("check_allow"))
    check_block = FilterRule(path_matches=_pattern("check_block"))
    profile = DetectionProfile(
        allow=(global_allow,),
        block=(global_block,),
        checks={
            "my_check": CheckPolicy(
                enabled=False, allow=(check_allow,), block=(check_block,)
            )
        },
    )

    assert profile.policy_for("my_check") == CheckPolicy(
        enabled=False,
        allow=(global_allow, check_allow),
        block=(global_block, check_block),
    )


_EVIL = FilterRule(value_matches=_pattern("evil"))
_SIGNED_EVIL = FilterRule(value_matches=_pattern("evil"), signer="Evil Corp")
_SIGNED_SHELL = FilterRule(value_matches=_pattern("explorer"), signer="Microsoft")
_ANY_SHELL = FilterRule(value_matches=_pattern("explorer"))


@pytest.mark.parametrize(
    ("policy", "finding", "expected"),
    [
        pytest.param(
            CheckPolicy(),
            Finding(value="explorer.exe"),
            Severity.MEDIUM,
            id="no rule applies",
        ),
        pytest.param(
            CheckPolicy(block=(_EVIL,)),
            Finding(value="evil.exe"),
            Severity.HIGH,
            id="block rule holds",
        ),
        pytest.param(
            CheckPolicy(block=(_SIGNED_EVIL,)),
            Finding(value="evil.exe", signer=""),
            Severity.MEDIUM,
            id="block rule holds only in part",
        ),
        pytest.param(
            CheckPolicy(allow=(_SIGNED_SHELL,)),
            Finding(value="explorer.exe", signer="Microsoft Windows"),
            Severity.INFO,
            id="allow rule holds",
        ),
        pytest.param(
            CheckPolicy(allow=(_SIGNED_SHELL,)),
            Finding(value="explorer.exe", signer=""),
            Severity.LOW,
            id="allow rule holds except for the signer",
        ),
        pytest.param(
            CheckPolicy(allow=(_SIGNED_SHELL, _ANY_SHELL)),
            Finding(value="explorer.exe", signer=""),
            Severity.INFO,
            id="a later allow rule holds in full",
        ),
        pytest.param(
            CheckPolicy(allow=(_ANY_SHELL,), block=(_ANY_SHELL,)),
            Finding(value="explorer.exe"),
            Severity.HIGH,
            id="block outranks allow",
        ),
    ],
)
def test_classify_assigns_severity_from_block_then_allow_rules(
    policy: CheckPolicy, finding: Finding, expected: Severity
) -> None:
    """A full block match is HIGH; allow rules lower the default to LOW or INFO."""
    assert policy.classify(finding) is expected
