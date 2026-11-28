"""Tests for the service_failure_command check (T1543.003)."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.plugins.windows.T1543.service_failure_command import (
    ServiceFailureCommand,
)

from .conftest import make_node, make_plugin, setup_keys, shipped_profile

if TYPE_CHECKING:
    from pathlib import Path

    from pyrsistencesniper.windows.registry import RegistryNode

_EVIL_COMMAND = r"C:\evil.exe -x"
_NVIDIA_RECOVERY = (
    r"C:\Program Files\NVIDIA Corporation\Display.NvContainer\NvContainerRecovery.bat"
)

_NO_ACTION = 0
_RESTART = 1
_REBOOT = 2
_RUN_COMMAND = 3
_FAILURE_ACTIONS_HEADER = struct.Struct("<5I")
_SC_ACTION = struct.Struct("<2I")
_RESET_PERIOD_SECONDS = 86_400
_RESET_AT_EVERY_FAILURE = 0
_INFINITE_RESET_PERIOD = 0xFFFF_FFFF
_ACTION_DELAY_MILLISECONDS = 60_000
_STORED_STRING_MARK = 1


def _failure_actions(
    *action_types: int,
    reset_period: int = _RESET_PERIOD_SECONDS,
    action_count: int | None = None,
) -> bytes:
    """Build FailureActions as the SCM stores them, one SC_ACTION per action type."""
    header = _FAILURE_ACTIONS_HEADER.pack(
        reset_period,
        _STORED_STRING_MARK,
        _STORED_STRING_MARK,
        len(action_types) if action_count is None else action_count,
        _FAILURE_ACTIONS_HEADER.size,
    )
    actions = (
        _SC_ACTION.pack(action_type, _ACTION_DELAY_MILLISECONDS)
        for action_type in action_types
    )
    return header + b"".join(actions)


def _as_reg_sz(failure_actions: bytes) -> str:
    """Return the text libregf reads from FailureActions bytes stored as REG_SZ."""
    return failure_actions.decode("utf-16-le").partition("\0")[0]


def _failing_service(
    failure_actions: object, command: str = _EVIL_COMMAND
) -> RegistryNode:
    """Build a service key carrying a FailureCommand and the given FailureActions."""
    return make_node(
        values={
            "ImagePath": r"C:\svc.exe",
            "FailureCommand": command,
            "FailureActions": failure_actions,
        }
    )


def _scan(tmp_path: Path, services: dict[str, RegistryNode]) -> list[Finding]:
    """Run the check over a SYSTEM hive whose Services key holds these service keys."""
    plugin = make_plugin(ServiceFailureCommand, tmp_path)
    setup_keys(plugin, {r"ControlSet001\Services": make_node(children=services)})
    return plugin.run()


def test_failure_command_run_by_a_failure_action_is_reported(tmp_path: Path) -> None:
    """A run-command action reports FailureCommand; a plain service yields no row."""
    planted = _failing_service(_failure_actions(_RUN_COMMAND))
    plain = make_node(values={"ImagePath": r"C:\svc.exe"})

    findings = _scan(tmp_path, {"EvilSvc": planted, "NormalSvc": plain})

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            r"HKLM\SYSTEM\ControlSet001\Services\EvilSvc\FailureCommand",
            _EVIL_COMMAND,
            AccessLevel.SYSTEM,
        )
    ]


@pytest.mark.parametrize(
    "reset_period",
    [_RESET_PERIOD_SECONDS, _INFINITE_RESET_PERIOD],
    ids=["one-day", "infinite"],
)
@pytest.mark.parametrize(
    "action_types",
    [(_RESTART, _REBOOT, _RUN_COMMAND), (_RUN_COMMAND, _NO_ACTION)],
    ids=["after-a-restart-and-a-reboot", "before-a-no-action"],
)
def test_run_command_in_any_place_is_reported_under_a_nonzero_reset_period(
    tmp_path: Path, action_types: tuple[int, ...], reset_period: int
) -> None:
    """Failures within a nonzero reset period climb the list, so any entry can run."""
    failure_actions = _failure_actions(*action_types, reset_period=reset_period)

    findings = _scan(tmp_path, {"EvilSvc": _failing_service(failure_actions)})

    assert [finding.value for finding in findings] == [_EVIL_COMMAND]


@pytest.mark.parametrize(
    ("action_types", "expected"),
    [((_RUN_COMMAND, _RESTART), [_EVIL_COMMAND]), ((_RESTART, _RUN_COMMAND), [])],
    ids=["run-command-first", "run-command-second"],
)
def test_only_the_first_entry_counts_under_a_zero_reset_period(
    tmp_path: Path, action_types: tuple[int, ...], expected: list[str]
) -> None:
    """Under a zero reset period every failure takes the first entry alone."""
    failure_actions = _failure_actions(
        *action_types, reset_period=_RESET_AT_EVERY_FAILURE
    )

    findings = _scan(tmp_path, {"EvilSvc": _failing_service(failure_actions)})

    assert [finding.value for finding in findings] == expected


@pytest.mark.parametrize(
    "failure_actions",
    [
        _as_reg_sz(_failure_actions(_RUN_COMMAND)),
        _as_reg_sz(
            _failure_actions(_RUN_COMMAND, reset_period=_RESET_AT_EVERY_FAILURE)
        ),
        [_as_reg_sz(_failure_actions(_RUN_COMMAND))],
        _failure_actions(_RUN_COMMAND).hex(),
    ],
    ids=["reg-sz", "empty-reg-sz", "reg-multi-sz", "hex-text"],
)
def test_failure_command_is_reported_when_failure_actions_decode_as_text(
    tmp_path: Path, failure_actions: object
) -> None:
    """Decoded text hides the FailureActions bytes, so FailureCommand is reported."""
    findings = _scan(tmp_path, {"EvilSvc": _failing_service(failure_actions)})

    assert [finding.value for finding in findings] == [_EVIL_COMMAND]


def test_inbox_failure_command_of_restart_actions_yields_no_row(tmp_path: Path) -> None:
    """Inbox MSiSCSI pairs customScript.cmd with restarts alone, so it yields no row."""
    failure_actions = bytes.fromhex(
        "504600000100000001000000030000001400000001000000"
        "c0d4010001000000e09304000000000000000000"
    )
    service = _failing_service(failure_actions, command="customScript.cmd")

    assert _scan(tmp_path, {"MSiSCSI": service}) == []


@pytest.mark.parametrize(
    "failure_actions",
    [
        _failure_actions(_RUN_COMMAND)[: _FAILURE_ACTIONS_HEADER.size - 1],
        _RUN_COMMAND,
        _failure_actions(_RUN_COMMAND, action_count=3),
        _failure_actions(_RESTART, _RUN_COMMAND, action_count=1),
        _failure_actions(_RUN_COMMAND, action_count=0),
        _failure_actions(_RUN_COMMAND) + bytes(_SC_ACTION.size // 2),
        _failure_actions(_RESTART, action_count=2)
        + _SC_ACTION.pack(_RUN_COMMAND, 0)[: _SC_ACTION.size // 2],
    ],
    ids=[
        "short-header",
        "dword",
        "count-past-the-stored-entries",
        "entries-past-the-count",
        "no-entry-counted",
        "trailing-bytes",
        "truncated-entry",
    ],
)
def test_failure_actions_the_scm_discards_yield_no_row(
    tmp_path: Path, failure_actions: object
) -> None:
    """The SCM acts on FailureActions of exactly 20 bytes plus 8 per counted action."""
    assert _scan(tmp_path, {"EvilSvc": _failing_service(failure_actions)}) == []


@pytest.mark.parametrize(
    "failure_actions",
    [None, _failure_actions(), _failure_actions(_RESTART, _REBOOT)],
    ids=["missing", "no-actions", "restart-and-reboot"],
)
def test_failure_actions_without_a_run_command_yield_no_row(
    tmp_path: Path, failure_actions: bytes | None
) -> None:
    """FailureActions listing no run-command entry, or none at all, yield no row."""
    assert _scan(tmp_path, {"EvilSvc": _failing_service(failure_actions)}) == []


def test_blank_failure_command_yields_no_row(tmp_path: Path) -> None:
    """A blank FailureCommand gives the run-command action nothing to run."""
    service = _failing_service(_failure_actions(_RUN_COMMAND), command="  ")

    assert _scan(tmp_path, {"EvilSvc": service}) == []


@pytest.mark.parametrize(
    ("value", "signer", "expected"),
    [
        ("not used", "", Severity.INFO),
        ("not used at all", "", Severity.MEDIUM),
        (_NVIDIA_RECOVERY, "NVIDIA Corporation", Severity.INFO),
        (_NVIDIA_RECOVERY, "", Severity.LOW),
        (_EVIL_COMMAND, "Microsoft Windows", Severity.MEDIUM),
    ],
    ids=[
        "inbox-placeholder",
        "placeholder-is-anchored",
        "signed-nvidia-recovery",
        "unsigned-nvidia-recovery",
        "unknown-command",
    ],
)
def test_shipped_rules_allow_the_placeholder_and_a_signed_nvidia_recovery(
    value: str, signer: str, expected: Severity
) -> None:
    """The placeholder inbox services ship and NVIDIA's signed recovery are allowed."""
    finding = Finding(value=value, signer=signer, check_id="service_failure_command")
    policy = shipped_profile().policy_for("service_failure_command")

    assert policy.classify(finding) is expected
