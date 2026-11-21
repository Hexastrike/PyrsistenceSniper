"""Tests for the service_failure_command check (T1543.003)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.core.profile import DetectionProfile
from pyrsistencesniper.plugins.windows.T1543.service_failure_command import (
    ServiceFailureCommand,
)
from pyrsistencesniper.windows.context import WINDOWS

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_POLICY = DetectionProfile.load(WINDOWS.default_profile).policy_for(
    "service_failure_command"
)
_SERVICES_KEY = r"ControlSet001\Services"
_NVIDIA_RECOVERY = (
    r"C:\Program Files\NVIDIA Corporation\Display.NvContainer\NvContainerRecovery.bat"
)


def test_failure_command_of_a_service_is_reported(tmp_path: Path) -> None:
    """The SCM runs FailureCommand as SYSTEM when the service exits abnormally."""
    planted = make_node(
        name="EvilSvc",
        values={"FailureCommand": r"C:\evil.exe -x", "ImagePath": r"C:\svc.exe"},
    )
    plain = make_node(name="NormalSvc", values={"ImagePath": r"C:\svc.exe"})
    plugin = make_plugin(ServiceFailureCommand, tmp_path)
    setup_keys(
        plugin,
        {_SERVICES_KEY: make_node(children={"EvilSvc": planted, "NormalSvc": plain})},
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            r"HKLM\SYSTEM\ControlSet001\Services\EvilSvc\FailureCommand",
            r"C:\evil.exe -x",
            AccessLevel.SYSTEM,
        )
    ]


@pytest.mark.parametrize(
    ("value", "signer", "expected"),
    [
        ("not used", "", Severity.INFO),
        ("not used at all", "", Severity.MEDIUM),
        (_NVIDIA_RECOVERY, "NVIDIA Corporation", Severity.INFO),
        (_NVIDIA_RECOVERY, "", Severity.LOW),
        (r"C:\evil.exe -x", "Microsoft Windows", Severity.MEDIUM),
    ],
    ids=[
        "scm-placeholder",
        "placeholder-is-anchored",
        "signed-nvidia-recovery",
        "unsigned-nvidia-recovery",
        "unknown-command",
    ],
)
def test_shipped_rules(value: str, signer: str, expected: Severity) -> None:
    """Only the placeholder the SCM writes and a signed known recovery are allowed."""
    finding = Finding(value=value, signer=signer, check_id="service_failure_command")

    assert _POLICY.classify(finding) is expected
