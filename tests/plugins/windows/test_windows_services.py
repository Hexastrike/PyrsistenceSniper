"""Tests for the service ImagePath and ServiceDll checks (T1543.003)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.plugins.windows.T1543.windows_services import (
    WindowsServiceDll,
    WindowsServiceImagePath,
)
from pyrsistencesniper.windows.timeline import EventLogTime

from .conftest import make_node, make_plugin, setup_keys, shipped_profile

if TYPE_CHECKING:
    from pathlib import Path

    from pyrsistencesniper.plugins.windows.base import WindowsPlugin
    from pyrsistencesniper.windows.registry import RegistryNode

_SERVICES_REPORT_KEY = r"HKLM\SYSTEM\ControlSet001\Services"
_NETSVCS_HOST = r"%SystemRoot%\system32\svchost.exe -k netsvcs -p"


def _plugin(
    check: type[WindowsPlugin], tmp_path: Path, services: dict[str, RegistryNode]
) -> WindowsPlugin:
    """Build a check over a SYSTEM hive whose Services key holds these service keys."""
    plugin = make_plugin(check, tmp_path)
    setup_keys(plugin, {r"ControlSet001\Services": make_node(children=services)})
    return plugin


def _rows(findings: list[Finding]) -> list[tuple[str, str, AccessLevel]]:
    """Return the path, value and access of each finding, in the order reported."""
    return [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ]


def _installed(match_field: str, match_value: str) -> EventLogTime:
    """Return the evidence of a 7045 record carrying one identifier."""
    return EventLogTime(
        channel="System",
        event_ids=(7045,),
        match_field=match_field,
        match_value=match_value,
    )


def _hosted(service_dll: str, image_path: str = _NETSVCS_HOST) -> RegistryNode:
    """Build a svchost service key whose Parameters subkey names a ServiceDll."""
    return make_node(
        values={"ImagePath": image_path},
        children={"Parameters": make_node(values={"ServiceDll": service_dll})},
    )


def _severity(check_id: str, value: str, signer: str) -> Severity:
    """Classify a service value as the shipped profile does."""
    finding = Finding(value=value, signer=signer, check_id=check_id)
    return shipped_profile().policy_for(check_id).classify(finding)


def test_image_path_of_a_service_is_reported(tmp_path: Path) -> None:
    """ImagePath names the binary the service control manager starts for a service."""
    service = make_node(values={"ImagePath": r"C:\svc.exe -run"})

    findings = _plugin(WindowsServiceImagePath, tmp_path, {"Svc": service}).run()

    assert _rows(findings) == [
        (
            rf"{_SERVICES_REPORT_KEY}\Svc\ImagePath",
            r"C:\svc.exe -run",
            AccessLevel.SYSTEM,
        )
    ]


def test_driver_service_without_image_path_is_reported(tmp_path: Path) -> None:
    """A kernel driver service without ImagePath loads the .sys its key name implies."""
    service = make_node(values={"Type": 1, "Start": 0, "ErrorControl": 1})

    findings = _plugin(WindowsServiceImagePath, tmp_path, {"wdfilter2": service}).run()

    assert _rows(findings) == [
        (
            rf"{_SERVICES_REPORT_KEY}\wdfilter2",
            "wdfilter2.sys",
            AccessLevel.SYSTEM,
        )
    ]
    assert findings[0].resolve_target == r"\SystemRoot\System32\drivers\wdfilter2.sys"


def test_implied_driver_description_holds_for_a_demand_start_driver(
    tmp_path: Path,
) -> None:
    """Inbox fastfat starts on demand, so its row says the image loads as it starts."""
    service = make_node(values={"Type": 2, "Start": 3, "ErrorControl": 1})

    (finding,) = _plugin(WindowsServiceImagePath, tmp_path, {"fastfat": service}).run()

    assert finding.description == (
        "Driver service without an ImagePath value. When the driver starts, Windows "
        r"loads \SystemRoot\System32\drivers\fastfat.sys, "
        "the image its key name implies."
    )


@pytest.mark.parametrize(
    "service_type",
    [1, 2, 8, "2", "0x2", "0X8", b"\x01\x00\x00\x00", b"\x02"],
    ids=[
        "kernel",
        "file-system",
        "recognizer",
        "decimal-text",
        "hex-text",
        "upper-case-hex-text",
        "four-raw-bytes",
        "one-raw-byte",
    ],
)
def test_every_driver_type_without_image_path_is_reported(
    tmp_path: Path, service_type: object
) -> None:
    """Type 1, 2 or 8 marks a driver as a DWORD, as raw bytes or as reg add text."""
    service = make_node(values={"Type": service_type})

    findings = _plugin(WindowsServiceImagePath, tmp_path, {"drv": service}).run()

    assert _rows(findings) == [
        (rf"{_SERVICES_REPORT_KEY}\drv", "drv.sys", AccessLevel.SYSTEM)
    ]


@pytest.mark.parametrize(
    "values",
    [
        {"Description": "Some counters"},
        {"Type": 16, "Start": 2},
        {"Type": 4},
        {"Type": "kernel"},
        {"Type": b"\x01\x00\x00\x00\x00"},
    ],
    ids=["no-type", "win32-service", "adapter", "word", "five-raw-bytes"],
)
def test_service_of_no_driver_type_without_image_path_yields_no_row(
    tmp_path: Path, values: dict[str, object]
) -> None:
    """The drivers directory convention holds for the three driver types alone."""
    service = make_node(values=values)

    assert _plugin(WindowsServiceImagePath, tmp_path, {"Svc": service}).run() == []


@pytest.mark.parametrize(
    "service_type",
    ["\N{ARABIC-INDIC DIGIT ONE}", "+1", "0o1", "0b1", "0x000000001", "01"],
    ids=[
        "arabic-indic-digit",
        "plus-sign",
        "octal-prefix",
        "binary-prefix",
        "nine-hex-digits",
        "zero-padded",
    ],
)
def test_type_text_beyond_an_ascii_dword_number_yields_no_row(
    tmp_path: Path, service_type: str
) -> None:
    """Type text counts as 0x hex or unpadded ASCII decimal of DWORD length alone."""
    service = make_node(values={"Type": service_type})

    assert _plugin(WindowsServiceImagePath, tmp_path, {"drv": service}).run() == []


def test_installation_records_are_offered_under_every_identifier(
    tmp_path: Path,
) -> None:
    """Event 7045 may carry the key name, the display name or the image path."""
    service = make_node(
        values={
            "ImagePath": r"C:\Program Files\Updater\updater.exe",
            "DisplayName": "Updater Service (Updater149)",
        }
    )

    (finding,) = _plugin(
        WindowsServiceImagePath, tmp_path, {"Updater149": service}
    ).run()

    assert finding.time_evidence == (
        _installed("ServiceName", "Updater149"),
        _installed("ServiceName", "Updater Service (Updater149)"),
        _installed("ImagePath", r"C:\Program Files\Updater\updater.exe"),
    )


@pytest.mark.parametrize(
    "display_name", ["drv", "DRV"], ids=["same-case", "other-case"]
)
def test_display_name_equal_to_the_key_name_is_offered_once(
    tmp_path: Path, display_name: str
) -> None:
    """Matching ignores case, so a display name equal to the key name counts once."""
    service = make_node(values={"Type": 1, "DisplayName": display_name})

    (finding,) = _plugin(WindowsServiceImagePath, tmp_path, {"drv": service}).run()

    assert finding.time_evidence == (_installed("ServiceName", "drv"),)


@pytest.mark.parametrize(
    "check", [WindowsServiceImagePath, WindowsServiceDll], ids=["image-path", "dll"]
)
@pytest.mark.parametrize(
    "other_host",
    [
        _NETSVCS_HOST,
        r"%SystemRoot%\System32\svchost.exe -k netsvcs -p",
        rf"\{_NETSVCS_HOST}",
    ],
    ids=["same-spelling", "other-case", "leading-backslash"],
)
def test_shared_image_path_is_left_out_of_the_installation_records(
    tmp_path: Path, check: type[WindowsPlugin], other_host: str
) -> None:
    """A shared ImagePath names no single service, so each row offers its name alone."""
    services = {
        "Hosted": _hosted(r"C:\evil.dll"),
        "wuauserv": _hosted(
            r"%SystemRoot%\System32\wuaueng.dll", image_path=other_host
        ),
    }

    findings = _plugin(check, tmp_path, services).run()

    assert [finding.time_evidence for finding in findings] == [
        (_installed("ServiceName", "Hosted"),),
        (_installed("ServiceName", "wuauserv"),),
    ]


def test_image_without_a_system_hive_yields_no_row(tmp_path: Path) -> None:
    """A scan whose image lacks the SYSTEM hive yields no row."""
    service = make_node(values={"ImagePath": r"C:\svc.exe -run"})
    plugin = _plugin(WindowsServiceImagePath, tmp_path, {"Svc": service})
    plugin.context.hive_path.return_value = None

    assert plugin.run() == []


@pytest.mark.parametrize(
    ("value", "signer", "expected"),
    [
        (_NETSVCS_HOST, "Microsoft Windows", Severity.INFO),
        (_NETSVCS_HOST, "", Severity.LOW),
        ("msiexec.exe /V", "Microsoft Windows", Severity.INFO),
        ("msiexec.exe /V", "", Severity.LOW),
        ("Ntfs.sys", "Microsoft Windows", Severity.INFO),
        ("wdfilter2.sys", "", Severity.MEDIUM),
        (r"C:\evil.exe", "Microsoft Windows", Severity.MEDIUM),
        (r"C:\ProgramData\TrustedInstaller.exe", "Microsoft Windows", Severity.MEDIUM),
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
        "trustedinstaller-outside-servicing",
        "unsigned-unknown-image",
    ],
)
def test_shipped_image_path_rules_allow_signed_stock_images(
    value: str, signer: str, expected: Severity
) -> None:
    """Stock images are allowed when signed, and an unknown image stays reportable."""
    assert _severity("windows_service_image_path", value, signer) is expected


@pytest.mark.parametrize(
    "value",
    [
        r"%systemroot%\Microsoft.NET\Framework64\v4.0.30319\aspnet_state.exe",
        r"%systemroot%\Microsoft.NET\Framework64\v4.0.30319\SMSvcHost.exe",
        r"%systemroot%\Microsoft.Net\Framework64\v3.0\WPF\PresentationFontCache.exe",
        r"%SystemRoot%\servicing\TrustedInstaller.exe",
    ],
    ids=["aspnet-state", "smsvchost", "presentation-font-cache", "trustedinstaller"],
)
@pytest.mark.parametrize(
    ("signer", "expected"),
    [("Microsoft Windows", Severity.INFO), ("", Severity.LOW)],
    ids=["signed", "file-absent"],
)
def test_server_2019_stock_image_is_info_signed_and_low_without_its_file(
    value: str, signer: str, expected: Severity
) -> None:
    """A Server 2019 stock image is INFO when Microsoft-signed and LOW when absent."""
    assert _severity("windows_service_image_path", value, signer) is expected


@pytest.mark.parametrize(
    ("value", "signer"),
    [
        (
            r'"C:\Program Files\Google\Chrome\Application\150.0.7871.129'
            r'\elevation_service.exe"',
            "Google LLC",
        ),
        (
            r'"C:\Program Files (x86)\Microsoft\Edge\Application\151.0.4129.107'
            r'\elevation_service.exe"',
            "Microsoft Corporation",
        ),
        (
            r'"C:\Program Files (x86)\Google\GoogleUpdater\152.0.7933.0\updater.exe"'
            " --system --windows-service --service=update",
            "Google LLC",
        ),
    ],
    ids=["chrome-elevation-service", "edge-elevation-service", "google-updater"],
)
def test_browser_service_below_its_version_folder_is_info_signed_by_its_vendor(
    value: str, signer: str
) -> None:
    """A browser or updater service below its version folder rates INFO when signed."""
    assert _severity("windows_service_image_path", value, signer) is Severity.INFO


def test_full_path_of_an_implied_driver_would_match_the_system32_rule() -> None:
    """The row shows the bare .sys name, as its full path matches the System32 rule."""
    assert (
        _severity(
            "windows_service_image_path",
            r"\SystemRoot\System32\drivers\wdfilter2.sys",
            "",
        )
        is Severity.LOW
    )


def test_service_dll_of_the_parameters_key_is_reported(tmp_path: Path) -> None:
    """A Parameters ServiceDll yields a row; services that name none yield no row."""
    configured = make_node(children={"Parameters": make_node(values={"Port": 8080})})
    plain = make_node(values={"ImagePath": r"C:\plain.exe"})
    services = {
        "Hosted": _hosted(r"C:\evil.dll"),
        "Configured": configured,
        "Plain": plain,
    }

    findings = _plugin(WindowsServiceDll, tmp_path, services).run()

    assert _rows(findings) == [
        (
            rf"{_SERVICES_REPORT_KEY}\Hosted\Parameters\ServiceDll",
            r"C:\evil.dll",
            AccessLevel.SYSTEM,
        )
    ]


def test_service_dll_of_the_service_key_is_reported(tmp_path: Path) -> None:
    """Inbox DoSvc names its DLL in the service key alone, where svchost reads it."""
    service = make_node(
        values={
            "ImagePath": r"%SystemRoot%\System32\svchost.exe -k NetworkService -p",
            "ServiceDll": r"%SystemRoot%\system32\dosvc.dll",
            "ServiceDllUnloadOnStop": 1,
        }
    )

    findings = _plugin(WindowsServiceDll, tmp_path, {"DoSvc": service}).run()

    assert _rows(findings) == [
        (
            rf"{_SERVICES_REPORT_KEY}\DoSvc\ServiceDll",
            r"%SystemRoot%\system32\dosvc.dll",
            AccessLevel.SYSTEM,
        )
    ]


@pytest.mark.parametrize(
    "parameters_values",
    [{"Port": 8080}, {"ServiceDll": ""}, {"ServiceDll": "  "}],
    ids=["no-service-dll", "empty-service-dll", "blank-service-dll"],
)
def test_service_key_dll_beside_a_parameters_subkey_yields_no_row(
    tmp_path: Path, parameters_values: dict[str, object]
) -> None:
    """With a Parameters subkey present, svchost reads ServiceDll from it alone."""
    service = make_node(
        values={"ServiceDll": r"C:\evil.dll"},
        children={"Parameters": make_node(values=parameters_values)},
    )

    assert _plugin(WindowsServiceDll, tmp_path, {"Svc": service}).run() == []


def test_parameters_service_dll_is_reported_over_the_service_key_one(
    tmp_path: Path,
) -> None:
    """With a ServiceDll in both places, the Parameters one is the row."""
    service = make_node(
        values={"ImagePath": _NETSVCS_HOST, "ServiceDll": r"C:\other.dll"},
        children={"Parameters": make_node(values={"ServiceDll": r"C:\evil.dll"})},
    )

    findings = _plugin(WindowsServiceDll, tmp_path, {"Hosted": service}).run()

    assert [finding.path for finding in findings] == [
        rf"{_SERVICES_REPORT_KEY}\Hosted\Parameters\ServiceDll"
    ]


def test_installation_records_name_the_hosting_image(tmp_path: Path) -> None:
    """A ServiceDll row is dated by the 7045 record naming its service or host image."""
    services = {"Hosted": _hosted(r"C:\evil.dll")}

    (finding,) = _plugin(WindowsServiceDll, tmp_path, services).run()

    assert finding.time_evidence == (
        _installed("ServiceName", "Hosted"),
        _installed("ImagePath", _NETSVCS_HOST),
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
def test_shipped_service_dll_rule_allows_a_signed_system32_dll(
    value: str, signer: str, expected: Severity
) -> None:
    """A service DLL is allowed in System32, and only when signed."""
    assert _severity("windows_service_dll", value, signer) is expected
