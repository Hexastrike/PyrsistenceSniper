"""Tests for the network_provider_dll check (T1556.008)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.core.profile import DetectionProfile
from pyrsistencesniper.plugins.windows.T1556.network_provider_dll import (
    NetworkProviderDll,
)
from pyrsistencesniper.windows.context import WINDOWS

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_POLICY = DetectionProfile.load(WINDOWS.default_profile).policy_for(
    "network_provider_dll"
)
_SERVICES_KEY = r"ControlSet001\Services"


def _services_plugin(tmp_path: Path, services: dict[str, object]) -> NetworkProviderDll:
    """Build the check over a SYSTEM hive answering only the literal Services key."""
    plugin = make_plugin(NetworkProviderDll, tmp_path)
    setup_keys(plugin, {_SERVICES_KEY: make_node(children=services)})
    return plugin


def _provider_service(name: str, provider_values: dict[str, object]) -> object:
    """Build a service key whose NetworkProvider subkey holds the given values."""
    provider = make_node(name="NetworkProvider", values=provider_values)
    return make_node(name=name, children={"NetworkProvider": provider})


def test_provider_path_of_a_service_is_reported(tmp_path: Path) -> None:
    """A ProviderPath DLL loads into the logon path, so it is a SYSTEM-level row."""
    plugin = _services_plugin(
        tmp_path,
        {
            "EvilSvc": _provider_service(
                "EvilSvc", {"ProviderPath": r"C:\evil_np.dll", "Name": "Evil"}
            ),
            "PlainSvc": make_node(name="PlainSvc", values={"ImagePath": "svc.exe"}),
            "Unfinished": _provider_service("Unfinished", {"Name": "No DLL yet"}),
        },
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            r"HKLM\SYSTEM\ControlSet001\Services\EvilSvc\NetworkProvider\ProviderPath",
            r"C:\evil_np.dll",
            AccessLevel.SYSTEM,
        )
    ]


def test_provider_path_on_the_service_key_itself_stays_quiet(tmp_path: Path) -> None:
    """A ProviderPath set on the service key itself is ignored."""
    service = make_node(name="Svc", values={"ProviderPath": r"C:\evil_np.dll"})

    assert _services_plugin(tmp_path, {"Svc": service}).run() == []


def test_image_without_a_system_hive_reports_nothing(tmp_path: Path) -> None:
    """A missing SYSTEM hive yields no findings."""
    plugin = _services_plugin(
        tmp_path,
        {"EvilSvc": _provider_service("EvilSvc", {"ProviderPath": r"C:\evil_np.dll"})},
    )
    plugin.context.hive_path.return_value = None

    assert plugin.run() == []


@pytest.mark.parametrize(
    ("value", "signer", "expected"),
    [
        (r"%SystemRoot%\System32\ntlanman.dll", "Microsoft Windows", Severity.INFO),
        (r"%SystemRoot%\System32\drprov.dll", "Microsoft Windows", Severity.INFO),
        (r"%SystemRoot%\System32\ntlanman.dll", "", Severity.LOW),
        (r"C:\evil.dll", "Microsoft Windows", Severity.MEDIUM),
    ],
    ids=["signed-ntlanman", "signed-drprov", "unsigned-default", "unknown-provider"],
)
def test_shipped_rule(value: str, signer: str, expected: Severity) -> None:
    """A stock provider DLL is allowed by name, and only when signed."""
    finding = Finding(value=value, signer=signer, check_id="network_provider_dll")

    assert _POLICY.classify(finding) is expected
