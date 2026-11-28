"""Tests for detection profiles: strict loading, rule merging and classification."""

from __future__ import annotations

import os
import re
from pathlib import Path

import pytest
from pyrsistencesniper.core.models import FilterRule, Finding, Severity
from pyrsistencesniper.core.profile import CheckPolicy, DetectionProfile, ProfileError
from pyrsistencesniper.linux.context import LINUX
from pyrsistencesniper.windows.context import WINDOWS

from ..conftest import remove_over_length_tree

_UNREADABLE_PREFIX = "Detection profile {} is unreadable: "
_INVALID_PREFIX = "Detection profile {}: "
_INVALID_REGEX_PREFIX = _INVALID_PREFIX + "{} is an invalid regex: "
_EMPTY_FILE_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
_DIGIT_COUNT_PAST_THE_LIMIT = 5000
_DECIMAL_PAST_THE_DIGIT_LIMIT = "9" * _DIGIT_COUNT_PAST_THE_LIMIT
_HEX_PAST_THE_DIGIT_LIMIT = "0x" + "f" * _DIGIT_COUNT_PAST_THE_LIMIT
_REPEAT_PAST_THE_DIGIT_LIMIT = "a{" + _DECIMAL_PAST_THE_DIGIT_LIMIT + "}"
_REPEAT_PAST_MAXREPEAT = "a{4294967296}"
_DEPTH_PAST_THE_RECURSION_LIMIT = 600
_MAX_PATH = 260
_LONG_PATH_PREFIX = "\\\\?\\"
_WIN32_ONLY = pytest.mark.skipif(os.name != "nt", reason="MAX_PATH is a Win32 limit")


def _write_profile(
    tmp_path: Path, yaml_content: str, *, encoding: str = "utf-8"
) -> Path:
    """Write a profile file under tmp_path in an encoding, and return its path."""
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(yaml_content, encoding=encoding)
    return profile_path


def _write_profile_past_max_path(tmp_path: Path, content: bytes) -> Path:
    """Write a profile in folders nested past MAX_PATH, and return its plain path."""
    folder = tmp_path
    while len(str(folder)) <= _MAX_PATH:
        folder /= "d" * 40
        Path(_LONG_PATH_PREFIX + str(folder)).mkdir()
    profile_path = folder / "profile.yaml"
    Path(_LONG_PATH_PREFIX + str(profile_path)).write_bytes(content)
    return profile_path


def _load_profile(tmp_path: Path, yaml_content: str) -> DetectionProfile:
    """Write a profile file and load it."""
    return DetectionProfile.load(_write_profile(tmp_path, yaml_content))


def _refusal(profile_path: Path) -> str:
    """Load a profile the loader refuses, and return the message it refuses with."""
    with pytest.raises(ProfileError) as refusal:
        DetectionProfile.load(profile_path)
    return str(refusal.value)


def _pattern(source: str) -> re.Pattern[str]:
    """Compile a rule pattern with the flags a loaded profile gives it."""
    return re.compile(source, re.IGNORECASE)


def test_load_reads_global_and_per_check_rules(tmp_path: Path) -> None:
    """Every rule field of every section arrives in the rule it was written for."""
    profile = _load_profile(
        tmp_path,
        f"""\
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
      - hash: '{_EMPTY_FILE_SHA256}'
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
                allow=(FilterRule(hash=_EMPTY_FILE_SHA256),),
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


def test_hash_written_in_upper_case_matches_the_file_hash(tmp_path: Path) -> None:
    """A SHA-256 in upper-case hex loads and matches the lower-case hash of a file."""
    profile = _load_profile(
        tmp_path, f"allow:\n  - hash: '{_EMPTY_FILE_SHA256.upper()}'\n"
    )
    finding = Finding(value="empty.exe", sha256=_EMPTY_FILE_SHA256)

    assert profile.policy_for("any_check").classify(finding) is Severity.INFO


def test_disabling_one_check_leaves_the_others_enabled(tmp_path: Path) -> None:
    """A check set to enabled false is off, and a check the profile leaves out is on."""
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


def test_anchors_and_merge_keys_keep_their_yaml_meaning(tmp_path: Path) -> None:
    """Merged sections load, and a key beside the merge overrides the merged key."""
    profile = _load_profile(
        tmp_path,
        """\
checks:
  run_keys: &signed_shell
    allow:
      - value_matches: '^explorer\\.exe$'
        signer: 'Microsoft'
  winlogon_shell:
    <<: *signed_shell
    enabled: false
  winlogon_userinit:
    <<: *signed_shell
    allow:
      - value_matches: '^userinit\\.exe$'
""",
    )
    signed_shell = FilterRule(
        value_matches=_pattern(r"^explorer\.exe$"), signer="Microsoft"
    )
    userinit = FilterRule(value_matches=_pattern(r"^userinit\.exe$"))

    assert profile.checks == {
        "run_keys": CheckPolicy(allow=(signed_shell,)),
        "winlogon_shell": CheckPolicy(enabled=False, allow=(signed_shell,)),
        "winlogon_userinit": CheckPolicy(allow=(userinit,)),
    }


@pytest.mark.parametrize("content", ["", "# only a comment\n", "---\n"])
def test_file_without_content_is_an_empty_profile(tmp_path: Path, content: str) -> None:
    """A profile file that states nothing loads as an empty profile."""
    assert _load_profile(tmp_path, content) == DetectionProfile()


def test_profile_in_utf16_with_a_byte_order_mark_loads(tmp_path: Path) -> None:
    """A UTF-16 profile led by a byte order mark loads, as YAML's encodings allow."""
    profile_path = _write_profile(
        tmp_path, "allow:\n  - signer: 'Café GmbH'\n", encoding="utf-16"
    )

    assert DetectionProfile.load(profile_path) == DetectionProfile(
        allow=(FilterRule(signer="Café GmbH"),)
    )


@_WIN32_ONLY
def test_profile_past_max_path_loads(tmp_path: Path) -> None:
    """A profile past MAX_PATH loads, as the CLI's check of --profile finds it."""
    profile_path = _write_profile_past_max_path(tmp_path, b"block: []\n")

    try:
        assert DetectionProfile.load(profile_path) == DetectionProfile()
    finally:
        remove_over_length_tree(profile_path, tmp_path)


@_WIN32_ONLY
def test_yaml_error_past_max_path_marks_the_long_path_form(tmp_path: Path) -> None:
    """A YAML error past MAX_PATH names the given path; its marks name the long form."""
    profile_path = _write_profile_past_max_path(tmp_path, b"allow: []\nallow: []\n")

    try:
        refusal = _refusal(profile_path)
    finally:
        remove_over_length_tree(profile_path, tmp_path)

    assert refusal.startswith(_UNREADABLE_PREFIX.format(profile_path))
    assert refusal.endswith(f'in "{_LONG_PATH_PREFIX}{profile_path}", line 2, column 1')


def test_shipped_linux_profile_states_no_rules() -> None:
    """The Linux defaults load as an empty profile."""
    assert DetectionProfile.load(LINUX.default_profile) == DetectionProfile()


def test_shipped_windows_profile_loads_and_applies_its_rules() -> None:
    """The Windows defaults pass the strict loader and classify a known default."""
    profile = DetectionProfile.load(WINDOWS.default_profile)
    default_shell = Finding(value="explorer.exe", signer="Microsoft Windows")

    assert profile.policy_for("winlogon_shell").classify(default_shell) is Severity.INFO


def test_missing_file_is_refused(tmp_path: Path) -> None:
    """A missing profile file is refused with an error naming the path."""
    missing = tmp_path / "missing.yaml"

    assert _refusal(missing) == f"Detection profile not found: {missing}"


def test_directory_in_place_of_the_file_is_refused(tmp_path: Path) -> None:
    """A directory given as the profile is refused as unreadable, naming the path."""
    assert _refusal(tmp_path).startswith(_UNREADABLE_PREFIX.format(tmp_path))


def test_malformed_yaml_is_refused(tmp_path: Path) -> None:
    """A syntax error is refused as unreadable, naming the file, line and column."""
    profile_path = _write_profile(tmp_path, "not: [valid: yaml: {{{")

    refusal = _refusal(profile_path)

    assert refusal.startswith(_UNREADABLE_PREFIX.format(profile_path))
    assert refusal.endswith(f'in "{profile_path}", line 1, column 18')


def test_text_in_a_legacy_code_page_is_refused(tmp_path: Path) -> None:
    """Bytes outside UTF-8 and UTF-16 are refused as unreadable, naming the file."""
    profile_path = _write_profile(
        tmp_path, "allow:\n  - signer: 'Café GmbH'\n", encoding="cp1252"
    )

    assert _refusal(profile_path).startswith(_UNREADABLE_PREFIX.format(profile_path))


@pytest.mark.parametrize(
    "content",
    [
        pytest.param(
            "allow:\n  - signer: 'Microsoft'\n    reason: 2024-06-31\n",
            id="impossible date",
        ),
        pytest.param(
            "allow:\n  - signer: 'Microsoft'\n    reason: !!timestamp later\n",
            id="timestamp tag on text",
        ),
        pytest.param(
            "allow:\n  - signer: 'Microsoft'\n    reason: !!timestamp {=: later}\n",
            id="timestamp tag on a value-key mapping",
        ),
        pytest.param(
            f"allow:\n  - signer: {_DECIMAL_PAST_THE_DIGIT_LIMIT}\n",
            id="integer past 4300 digits",
        ),
        pytest.param("allow:\n  - signer: !!int ''\n", id="int tag on empty text"),
        pytest.param("allow:\n  - signer: !!float ''\n", id="float tag on empty text"),
        pytest.param(
            f"allow:\n  - signer: 1{':0' * 200}.5\n",
            id="sexagesimal float past the float range",
        ),
        pytest.param(
            "checks:\n  run_keys:\n    enabled: !!bool maybe\n",
            id="bool tag on an unknown word",
        ),
        pytest.param(
            'allow:\n  - signer: "\\UFFFFFFFF"\n', id="escape of code point FFFFFFFF"
        ),
        pytest.param(
            f"allow: {'[' * _DEPTH_PAST_THE_RECURSION_LIMIT}"
            f"{']' * _DEPTH_PAST_THE_RECURSION_LIMIT}\n",
            id="nesting past the recursion limit",
        ),
    ],
)
def test_document_that_fails_to_build_is_refused(tmp_path: Path, content: str) -> None:
    """A document PyYAML fails to build is refused as unreadable, naming the file."""
    profile_path = _write_profile(tmp_path, content)

    assert _refusal(profile_path).startswith(_UNREADABLE_PREFIX.format(profile_path))


@pytest.mark.parametrize(
    ("content", "key", "line", "column"),
    [
        pytest.param(
            "allow: []\nblock: []\nallow: []\n",
            "allow",
            3,
            1,
            id="section stated twice",
        ),
        pytest.param(
            "checks:\n  run_keys:\n    enabled: false\n  run_keys:\n    allow: []\n",
            "run_keys",
            4,
            3,
            id="check stated twice",
        ),
        pytest.param(
            "allow:\n  - value_matches: 'a'\n    value_matches: 'b'\n",
            "value_matches",
            3,
            5,
            id="rule field stated twice",
        ),
        pytest.param(
            "checks:\n  a: &x {enabled: false}\n  b: &y {allow: []}\n"
            "  c:\n    <<: *x\n    <<: *y\n",
            "<<",
            6,
            5,
            id="merge key stated twice",
        ),
    ],
)
def test_key_stated_twice_in_one_mapping_is_refused(
    tmp_path: Path, content: str, key: str, line: int, column: int
) -> None:
    """YAML keys are unique within a mapping, so a repeat is refused at its place."""
    profile_path = _write_profile(tmp_path, content)

    refusal = _refusal(profile_path)

    assert refusal.startswith(_UNREADABLE_PREFIX.format(profile_path))
    assert f"found duplicate key {key!r}\n" in refusal
    assert refusal.endswith(f'in "{profile_path}", line {line}, column {column}')


def test_mapping_key_that_is_a_list_is_refused(tmp_path: Path) -> None:
    """A complex key, such as a list, is refused as unreadable."""
    profile_path = _write_profile(tmp_path, "? [allow]\n: []\n")

    refusal = _refusal(profile_path)

    assert refusal.startswith(_UNREADABLE_PREFIX.format(profile_path))
    assert "found unhashable key" in refusal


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
            "block[0].path_matches must be text, got int",
            id="pattern is a number",
        ),
        pytest.param(
            "allow:\n  - hash: 1234\n",
            "allow[0].hash must be text, got int",
            id="hash is a number",
        ),
        pytest.param(
            "allow:\n  - signer: yes\n",
            "allow[0].signer must be text, got bool",
            id="field YAML parses as a boolean",
        ),
        pytest.param(
            "allow:\n  - signer: ['Microsoft', 'Google']\n",
            "allow[0].signer must be text, got list",
            id="field is a list",
        ),
        pytest.param(
            "allow:\n  - signer:\n",
            "allow[0].signer is blank",
            id="rule field has no value",
        ),
        pytest.param(
            "allow:\n  - value_matches: ''\n    signer: 'Microsoft'\n",
            "allow[0].value_matches is blank",
            id="condition is an empty string",
        ),
        pytest.param(
            "allow:\n  - value_matches: '   '\n",
            "allow[0].value_matches is blank",
            id="condition holds only spaces",
        ),
        pytest.param(
            "allow:\n  - reason: 'Known good'\n  - signer: 'Microsoft'\n",
            "allow[0] needs one of hash, path_matches, signer, value_matches",
            id="fields of one rule split by a dash each",
        ),
        pytest.param(
            "block:\n  - {}\n",
            "block[0] needs one of hash, path_matches, signer, value_matches",
            id="rule is an empty mapping",
        ),
        pytest.param(
            "allow:\n  - hash: 'd41d8cd98f00b204e9800998ecf8427e'\n",
            "allow[0].hash must be the 64 hex digits of a SHA-256",
            id="hash of another algorithm",
        ),
        pytest.param(
            f"allow:\n  - hash: ' {_EMPTY_FILE_SHA256}'\n",
            "allow[0].hash must be the 64 hex digits of a SHA-256",
            id="hash led by a space",
        ),
        pytest.param(
            "checks:\n  - item1\n",
            "checks must be a mapping, got list",
            id="checks is a list",
        ),
        pytest.param(
            "checks:\n  my_check:\n",
            "checks.my_check must be a mapping, got NoneType",
            id="check has no value",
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
def test_profile_outside_the_schema_is_refused(
    tmp_path: Path, content: str, reason: str
) -> None:
    """Each refusal names the file and the place in it that breaks the schema."""
    profile_path = _write_profile(tmp_path, content)

    assert _refusal(profile_path) == _INVALID_PREFIX.format(profile_path) + reason


@pytest.mark.parametrize(
    "content",
    [
        pytest.param(f"? {_HEX_PAST_THE_DIGIT_LIMIT}\n: []\n", id="unknown key"),
        pytest.param(
            f"checks:\n  ? {_HEX_PAST_THE_DIGIT_LIMIT}\n  : {{}}\n", id="check id"
        ),
    ],
)
def test_integer_key_of_over_4300_digits_is_refused(
    tmp_path: Path, content: str
) -> None:
    """An integer key of over 4300 decimal digits is refused, naming the file."""
    profile_path = _write_profile(tmp_path, content)

    assert _refusal(profile_path).startswith(_INVALID_PREFIX.format(profile_path))


@pytest.mark.parametrize(
    ("content", "place", "source"),
    [
        pytest.param(
            "allow:\n  - value_matches: '([unclosed'\n",
            "allow[0].value_matches",
            "([unclosed",
            id="unclosed set",
        ),
        pytest.param(
            "block:\n  - path_matches: '*'\n",
            "block[0].path_matches",
            "*",
            id="nothing to repeat",
        ),
        pytest.param(
            "checks:\n  my_check:\n    allow:\n      - value_matches: '(?P<a'\n",
            "checks.my_check.allow[0].value_matches",
            "(?P<a",
            id="unfinished group name",
        ),
        pytest.param(
            f"allow:\n  - value_matches: '{_REPEAT_PAST_MAXREPEAT}'\n",
            "allow[0].value_matches",
            _REPEAT_PAST_MAXREPEAT,
            id="repeat count past MAXREPEAT",
        ),
        pytest.param(
            f"allow:\n  - value_matches: '{_REPEAT_PAST_THE_DIGIT_LIMIT}'\n",
            "allow[0].value_matches",
            _REPEAT_PAST_THE_DIGIT_LIMIT,
            id="repeat count past 4300 digits",
        ),
    ],
)
def test_invalid_pattern_is_refused(
    tmp_path: Path, content: str, place: str, source: str
) -> None:
    """A pattern the regex compiler rejects is refused with the compiler's reason."""
    profile_path = _write_profile(tmp_path, content)
    with pytest.raises((re.error, ValueError, OverflowError)) as compile_error:
        _pattern(source)

    assert _refusal(profile_path) == (
        _INVALID_REGEX_PREFIX.format(profile_path, place) + str(compile_error.value)
    )


def test_pattern_nested_past_the_recursion_limit_is_refused(tmp_path: Path) -> None:
    """Groups nested past the recursion limit are refused as an invalid regex."""
    groups = (
        "(" * _DEPTH_PAST_THE_RECURSION_LIMIT
        + "a"
        + ")" * _DEPTH_PAST_THE_RECURSION_LIMIT
    )
    profile_path = _write_profile(tmp_path, f"allow:\n  - value_matches: '{groups}'\n")

    assert _refusal(profile_path).startswith(
        _INVALID_REGEX_PREFIX.format(profile_path, "allow[0].value_matches")
    )


def test_check_without_a_section_gets_the_global_rules() -> None:
    """A check the profile leaves unnamed runs with the global rules alone."""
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
            CheckPolicy(
                block=(FilterRule(value_matches=_pattern("evil"), signer="Evil Corp"),)
            ),
            Finding(value="evil.exe", signer=""),
            Severity.MEDIUM,
            id="block rule holds only in part",
        ),
        pytest.param(
            CheckPolicy(allow=(_ANY_SHELL,)),
            Finding(value="evil.exe"),
            Severity.MEDIUM,
            id="allow rule fails",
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
            CheckPolicy(allow=(_EVIL, _SIGNED_SHELL)),
            Finding(value="explorer.exe", signer=""),
            Severity.LOW,
            id="allow rules after a failed one still apply",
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
