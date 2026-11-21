"""Tests for the service ImagePath and ServiceDll checks (T1543.003)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.core.profile import DetectionProfile
from pyrsistencesniper.plugins.windows.T1543.windows_services import (
    WindowsServiceDll,
    WindowsServiceImagePath,
)
from pyrsistencesniper.windows.context import WINDOWS
from pyrsistencesniper.windows.timeline import EventLogTime

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_PROFILE = DetectionProfile.load(WINDOWS.default_profile)
_SERVICES_KEY = r"ControlSet001\Services"
_SERVICES_PATH = r"HKLM\SYSTEM\ControlSet001\Services"


def _rows(findings: list[Finding]) -> list[tuple[str, str, AccessLevel]]:
    """Return what a report row shows of each finding, in the order reported."""
    return [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ]


def _services_plugin(cls: type, tmp_path: Path, services: dict[str, object]) -> object:
    """Build a check over a SYSTEM hive answering only the literal Services key."""
    plugin = make_plugin(cls, tmp_path)
    setup_keys(plugin, {_SERVICES_KEY: make_node(children=services)})
    return plugin


def _installed(match_field: str, match_value: str) -> EventLogTime:
    """Return the descriptor of a 7045 record carrying one identifier."""
    return EventLogTime(
        channel="System",
        event_ids=(7045,),
        match_field=match_field,
        match_value=match_value,
    )


def _severity(check_id: str, value: str, signer: str) -> Severity:
    """Classify a service value as the shipped profile would."""
    return _PROFILE.policy_for(check_id).classify(
        Finding(value=value, signer=signer, check_id=check_id)
    )


class TestWindowsServiceImagePath:
    """Cases for ImagePath, which names the binary the service actually runs."""

    def test_image_path_of_a_service_is_reported(self, tmp_path: Path) -> None:
        """ImagePath names the binary the Service Control Manager launches as SYSTEM."""
        service = make_node(name="Svc", values={"ImagePath": r"C:\svc.exe -run"})
        plugin = _services_plugin(WindowsServiceImagePath, tmp_path, {"Svc": service})

        assert _rows(plugin.run()) == [
            (_SERVICES_PATH + r"\Svc\ImagePath", r"C:\svc.exe -run", AccessLevel.SYSTEM)
        ]

    def test_driver_service_without_image_path_is_reported(
        self, tmp_path: Path
    ) -> None:
        """A kernel driver service that omits ImagePath still boot-loads its .sys."""
        service = make_node(
            name="wdfilter2", values={"Type": 1, "Start": 0, "ErrorControl": 1}
        )
        plugin = _services_plugin(
            WindowsServiceImagePath, tmp_path, {"wdfilter2": service}
        )

        findings = plugin.run()

        assert _rows(findings) == [
            (_SERVICES_PATH + r"\wdfilter2", "wdfilter2.sys", AccessLevel.SYSTEM)
        ]
        assert (
            findings[0].resolve_target == r"\SystemRoot\System32\drivers\wdfilter2.sys"
        )
        assert r"\SystemRoot\System32\drivers\wdfilter2.sys" in findings[0].description

    @pytest.mark.parametrize(
        "service_type",
        [1, 2, 8, "2", "0x2"],
        ids=["kernel", "filesystem", "recognizer", "numeric-text", "hex-text"],
    )
    def test_every_driver_type_without_image_path_is_reported(
        self, tmp_path: Path, service_type: object
    ) -> None:
        """Kernel, filesystem and recognizer drivers all load by key-name convention."""
        service = make_node(name="drv", values={"Type": service_type})
        plugin = _services_plugin(WindowsServiceImagePath, tmp_path, {"drv": service})

        assert _rows(plugin.run()) == [
            (_SERVICES_PATH + r"\drv", "drv.sys", AccessLevel.SYSTEM)
        ]

    @pytest.mark.parametrize(
        "values",
        [
            {"Description": "Some counters"},
            {"Type": 16, "Start": 2},
            {"Type": 4},
            {"Type": "kernel"},
            {"Type": b"\x01\x00\x00\x00"},
        ],
        ids=["no-type", "win32-service", "adapter", "type-not-a-number", "binary-type"],
    )
    def test_key_that_is_no_driver_stays_quiet_without_image_path(
        self, tmp_path: Path, values: dict[str, object]
    ) -> None:
        """The drivers directory convention holds for the three driver types only."""
        service = make_node(name="NotADriver", values=values)
        plugin = _services_plugin(
            WindowsServiceImagePath, tmp_path, {"NotADriver": service}
        )

        assert plugin.run() == []

    def test_installation_records_are_offered_under_every_identifier(
        self, tmp_path: Path
    ) -> None:
        """Event 7045 may carry the key name, the display name or the image path."""
        service = make_node(
            name="Updater149",
            values={
                "ImagePath": r"C:\Program Files\Updater\updater.exe",
                "DisplayName": "Updater Service (Updater149)",
            },
        )
        plugin = _services_plugin(
            WindowsServiceImagePath, tmp_path, {"Updater149": service}
        )

        assert plugin.run()[0].time_evidence == (
            _installed("ServiceName", "Updater149"),
            _installed("ServiceName", "Updater Service (Updater149)"),
            _installed("ImagePath", r"C:\Program Files\Updater\updater.exe"),
        )

    def test_display_name_equal_to_the_key_name_is_offered_once(
        self, tmp_path: Path
    ) -> None:
        """A driver without ImagePath is dated by its name alone, stated one time."""
        service = make_node(name="drv", values={"Type": 1, "DisplayName": "drv"})
        plugin = _services_plugin(WindowsServiceImagePath, tmp_path, {"drv": service})

        assert plugin.run()[0].time_evidence == (_installed("ServiceName", "drv"),)

    def test_image_without_a_system_hive_reports_nothing(self, tmp_path: Path) -> None:
        """A missing SYSTEM hive yields no findings."""
        service = make_node(name="Svc", values={"ImagePath": r"C:\svc.exe"})
        plugin = _services_plugin(WindowsServiceImagePath, tmp_path, {"Svc": service})
        plugin.context.hive_path.return_value = None

        assert plugin.run() == []

    @pytest.mark.parametrize(
        ("value", "signer", "expected"),
        [
            (
                r"%SystemRoot%\system32\svchost.exe -k netsvcs -p",
                "Microsoft Windows",
                Severity.INFO,
            ),
            (r"%SystemRoot%\system32\svchost.exe -k netsvcs -p", "", Severity.LOW),
            (r"msiexec.exe /V", "Microsoft Windows", Severity.INFO),
            (r"msiexec.exe /V", "", Severity.LOW),
            ("Ntfs.sys", "Microsoft Windows", Severity.INFO),
            ("wdfilter2.sys", "", Severity.MEDIUM),
            (r"C:\evil.exe", "Microsoft Windows", Severity.MEDIUM),
            ("malware.exe", "", Severity.MEDIUM),
        ],
        ids=[
            "signed-svchost-group",
            "unsigned-svchost-group",
            "signed-msiexec",
            "unsigned-msiexec",
            "inbox-driver-named-by-its-key",
            "unknown-driver-named-by-its-key",
            "signed-image-outside-the-os",
            "unsigned-unknown-image",
        ],
    )
    def test_shipped_rules(self, value: str, signer: str, expected: Severity) -> None:
        """Stock images are allowed when signed; an unknown image stays reportable."""
        assert _severity("windows_service_image_path", value, signer) is expected

    def test_full_path_of_an_implied_driver_would_have_been_degraded(self) -> None:
        """The bare .sys name is reported because the System32 rule matches a path."""
        value = r"\SystemRoot\System32\drivers\wdfilter2.sys"

        assert _severity("windows_service_image_path", value, "") is Severity.LOW


class TestWindowsServiceDll:
    """Cases for ServiceDll, which sits one level down under Parameters."""

    def test_service_dll_is_reported_and_other_services_are_not(
        self, tmp_path: Path
    ) -> None:
        """Only a service whose Parameters subkey names a ServiceDll is a row."""
        hosted = make_node(
            name="Hosted",
            values={"ImagePath": r"%SystemRoot%\system32\svchost.exe -k netsvcs"},
            children={
                "Parameters": make_node(
                    name="Parameters", values={"ServiceDll": r"C:\evil.dll"}
                )
            },
        )
        configured = make_node(
            name="Configured",
            children={
                "Parameters": make_node(name="Parameters", values={"Port": 8080})
            },
        )
        plain = make_node(name="Plain", values={"ImagePath": r"C:\plain.exe"})
        plugin = _services_plugin(
            WindowsServiceDll,
            tmp_path,
            {"Hosted": hosted, "Configured": configured, "Plain": plain},
        )

        assert _rows(plugin.run()) == [
            (
                _SERVICES_PATH + r"\Hosted\Parameters\ServiceDll",
                r"C:\evil.dll",
                AccessLevel.SYSTEM,
            )
        ]

    def test_installation_records_name_the_hosting_image(self, tmp_path: Path) -> None:
        """A ServiceDll finding is dated by the ImagePath its 7045 record carries."""
        hosted = make_node(
            name="Hosted",
            values={"ImagePath": r"%SystemRoot%\system32\svchost.exe -k netsvcs"},
            children={
                "Parameters": make_node(
                    name="Parameters", values={"ServiceDll": r"C:\evil.dll"}
                )
            },
        )
        plugin = _services_plugin(WindowsServiceDll, tmp_path, {"Hosted": hosted})

        assert plugin.run()[0].time_evidence == (
            _installed("ServiceName", "Hosted"),
            _installed("ImagePath", r"%SystemRoot%\system32\svchost.exe -k netsvcs"),
        )

    @pytest.mark.parametrize(
        ("value", "signer", "expected"),
        [
            (r"%SystemRoot%\System32\wuaueng.dll", "Microsoft Windows", Severity.INFO),
            (r"%SystemRoot%\System32\wuaueng.dll", "", Severity.LOW),
            (r"C:\ProgramData\evil.dll", "Microsoft Windows", Severity.MEDIUM),
        ],
        ids=["signed-system32", "unsigned-system32", "outside-system32"],
    )
    def test_shipped_rule(self, value: str, signer: str, expected: Severity) -> None:
        """A service DLL is allowed in System32, and only when signed."""
        assert _severity("windows_service_dll", value, signer) is expected
