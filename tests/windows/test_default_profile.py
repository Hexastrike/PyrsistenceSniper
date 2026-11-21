"""Tests for the profile shipped in windows/profile.yaml, taken as a whole."""

from __future__ import annotations

import re

from pyrsistencesniper.core.profile import DetectionProfile
from pyrsistencesniper.windows.context import WINDOWS

from ..plugins.windows.conftest import shipped_profile, windows_checks

_CHECK_BLOCK = re.compile(r"^  ([a-z0-9_]+):$", re.MULTILINE)

# A value pattern names a file when its regex source holds an escaped path
# separator or an escaped dot before an extension a program is stored under.
_NAMES_A_FILE = re.compile(
    r"\\\\|\\\.\(?(?:exe|dll|sys|ocx|scr|bat|cmd|ps1)\b", re.IGNORECASE
)

# The files these rules name carry no signature a scan could resolve: 7-Zip
# ships unsigned, Office generates its forms cache per user, and the ARM64
# KnownDLLs entries name files a default installation does not hold.
_UNSIGNED_BY_NATURE = {
    ("explorer_context_menu", "7-Zip context menu handler"),
    ("typelib_hijack", "Office forms type library cache"),
    ("known_dlls", "Default Windows KnownDLL entry for ARM64 emulation on x64"),
}


# YAML keeps the last of two blocks under one key and says nothing, so the
# check ids are read from the text and compared with what the loader kept.
def test_shipped_profile_loads_with_every_check_block_it_states() -> None:
    """The strict loader accepts the file, and no check is configured twice."""
    text = WINDOWS.default_profile.read_text(encoding="utf-8")

    profile = DetectionProfile.load(WINDOWS.default_profile)

    assert sorted(profile.checks) == sorted(_CHECK_BLOCK.findall(text))


def test_every_configured_check_exists() -> None:
    """No block of the profile names a check that is not registered."""
    unknown = sorted(set(shipped_profile().checks) - set(windows_checks()))

    assert unknown == []


def test_every_rule_states_its_reason_and_at_least_one_condition() -> None:
    """A rule with no condition can never fire, and one without a reason hides why."""
    incomplete = sorted(
        (check_id, kind, index)
        for check_id, policy in shipped_profile().checks.items()
        for kind, rules in (("allow", policy.allow), ("block", policy.block))
        for index, rule in enumerate(rules)
        if not rule.reason
        or not (rule.value_matches or rule.path_matches or rule.signer or rule.hash)
    )

    assert incomplete == []


# Without a signer a rule that matches a file suppresses whatever bears the
# name, a planted or altered binary included. With one, an unsigned match
# drops only to LOW and stays reviewable.
def test_allow_rule_matching_a_file_value_also_names_a_signer() -> None:
    """Only the rules listed as unsigned by nature allow a file without a signer."""
    unsigned = {
        (check_id, rule.reason)
        for check_id, policy in shipped_profile().checks.items()
        for rule in policy.allow
        if rule.value_matches is not None
        and _NAMES_A_FILE.search(rule.value_matches.pattern)
        and not rule.signer
    }

    assert unsigned == _UNSIGNED_BY_NATURE
