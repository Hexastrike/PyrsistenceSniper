"""Tests for the shipped Windows profile and the severities it gives findings."""

from __future__ import annotations

import re
import time

import pytest
from pyrsistencesniper.core.models import Finding, Severity
from pyrsistencesniper.windows.context import WINDOWS

from ..plugins.windows.conftest import shipped_profile, windows_checks

_CHECK_BLOCK = re.compile(r"^  ([a-z0-9_]+):$")
_TECHNIQUE_HEADING = re.compile(r"^  # (T\d{4}) - ")
_ESCAPED_SEPARATOR_OR_PROGRAM_SUFFIX = re.compile(
    r"\\\\|\\\.\(?(?:exe|dll|sys|ocx|scr|bat|cmd|ps1)\b", re.IGNORECASE
)
_HOSTILE_VALUE_LENGTH = 400_000
_CLASSIFY_TIME_LIMIT_SECONDS = 2.0


def _listed_checks() -> list[tuple[str, str]]:
    """Return each check id the profile text lists, with the technique heading above."""
    listed: list[tuple[str, str]] = []
    technique = ""
    for line in WINDOWS.default_profile.read_text(encoding="utf-8").splitlines():
        if heading := _TECHNIQUE_HEADING.match(line):
            technique = heading.group(1)
        elif block := _CHECK_BLOCK.match(line):
            listed.append((technique, block.group(1)))
    return listed


def test_shipped_profile_loads_with_every_check_block_it_states() -> None:
    """The strict loader keeps every check block the text states, so none repeats."""
    stated = sorted(check_id for _technique, check_id in _listed_checks())

    assert sorted(shipped_profile().checks) == stated


def test_every_configured_check_exists() -> None:
    """Every block of the profile names a registered Windows check."""
    unknown = sorted(set(shipped_profile().checks) - set(windows_checks()))

    assert unknown == []


def test_checks_are_listed_under_their_technique_in_id_order() -> None:
    """Each check block follows the heading of its own technique, in check id order."""
    techniques = {
        check_id: check.definition.mitre_id.partition(".")[0]
        for check_id, check in windows_checks().items()
    }
    listed = _listed_checks()

    assert listed == sorted(
        (techniques.get(check_id, ""), check_id) for _technique, check_id in listed
    )


def test_every_rule_states_its_reason_and_at_least_one_condition() -> None:
    """Each rule gives the reason it exists and a condition a finding can meet."""
    incomplete = sorted(
        (check_id, kind, index)
        for check_id, policy in shipped_profile().checks.items()
        for kind, rules in (("allow", policy.allow), ("block", policy.block))
        for index, rule in enumerate(rules)
        if not rule.reason
        or not (rule.value_matches or rule.path_matches or rule.signer or rule.hash)
    )

    assert incomplete == []


def test_allow_rule_matching_a_path_also_names_a_signer() -> None:
    """Rules that allow a path require a signer, apart from those unsigned by nature."""
    unsigned = {
        (check_id, rule.reason)
        for check_id, policy in shipped_profile().checks.items()
        for rule in policy.allow
        if rule.value_matches is not None
        and _ESCAPED_SEPARATOR_OR_PROGRAM_SUFFIX.search(rule.value_matches.pattern)
        and not rule.signer
    }

    assert unsigned == {
        ("explorer_context_menu", "7-Zip context menu handler, shipped unsigned"),
        (
            "known_dlls",
            "Default KnownDLL entry of a Windows on ARM emulator, absent on x64",
        ),
        ("shell_launcher", "Default shell launcher IniFileMapping"),
        (
            "typelib_hijack",
            "Office forms type library cache, generated unsigned per user",
        ),
    }


@pytest.mark.parametrize(
    ("signer", "severity"),
    [("VMware, Inc.", Severity.INFO), ("", Severity.LOW)],
    ids=["vmware-signed", "unsigned"],
)
def test_vmware_shared_folders_provider_is_allowed_only_when_vmware_signed(
    signer: str, severity: Severity
) -> None:
    """The VMware Tools provider DLL rates INFO only with a VMware signature."""
    policy = shipped_profile().policy_for("network_provider_dll")
    finding = Finding(
        value=r"%SystemRoot%\System32\vmhgfs.dll",
        signer=signer,
        check_id="network_provider_dll",
    )

    assert policy.classify(finding) is severity


@pytest.mark.parametrize(
    ("check_id", "prefix"),
    [
        ("active_setup", "Google\\Chrome\\Application\\"),
        ("active_setup", "Microsoft\\Edge\\Application\\"),
        ("run_keys", "Microsoft\\EdgeWebView\\Application\\"),
        ("service_failure_command", "NVIDIA Corporation\\"),
        ("windows_service_image_path", "Google\\Chrome\\Application\\"),
        ("windows_service_image_path", "Google\\GoogleUpdater\\"),
        ("windows_service_image_path", "Microsoft\\Edge\\Application\\"),
    ],
    ids=[
        "chrome-user-setup",
        "edge-user-setup",
        "edge-webview-cleanup",
        "nvidia-recovery",
        "chrome-elevation-service",
        "google-updater-service",
        "edge-elevation-service",
    ],
)
def test_value_repeating_a_rule_prefix_is_rated_within_the_time_limit(
    check_id: str, prefix: str
) -> None:
    """A value repeating a rule's fixed prefix rates MEDIUM within the time limit."""
    value = prefix * (_HOSTILE_VALUE_LENGTH // len(prefix))
    policy = shipped_profile().policy_for(check_id)
    finding = Finding(value=value, check_id=check_id)

    started = time.perf_counter()
    severity = policy.classify(finding)
    elapsed = time.perf_counter() - started

    assert elapsed < _CLASSIFY_TIME_LIMIT_SECONDS
    assert severity is Severity.MEDIUM
