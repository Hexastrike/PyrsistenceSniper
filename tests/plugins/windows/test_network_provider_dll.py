"""Tests for the network_provider_dll check (T1556.008)."""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, MatchResult, Severity
from pyrsistencesniper.plugins.windows.T1556.network_provider_dll import (
    NetworkProviderDll,
)
from pyrsistencesniper.windows.paths import ascii_lower
from pyrsistencesniper.windows.registry import RegistryNode
from pyrsistencesniper.windows.resolver import WindowsResolver

from .conftest import (
    make_node,
    make_plugin,
    setup_filesystem,
    setup_keys,
    shipped_profile,
)

if TYPE_CHECKING:
    from pathlib import Path

_CHECK_ID = NetworkProviderDll.definition.id
_POLICY = shipped_profile().policy_for(_CHECK_ID)


def _services_plugin(
    tmp_path: Path,
    services: dict[str, RegistryNode],
    order_values: dict[str, object] | None = None,
) -> NetworkProviderDll:
    """Build the check over these services, their keys named as the hive lists them."""
    if order_values is None:
        order_values = {"ProviderOrder": ",".join(services)}
    for service_name, service in services.items():
        service.name = service_name
    services_key = RegistryNode(
        "Services",
        {},
        {ascii_lower(name): service for name, service in services.items()},
    )
    plugin = make_plugin(NetworkProviderDll, tmp_path)
    setup_keys(
        plugin,
        {
            r"ControlSet001\Services": services_key,
            r"ControlSet001\Control\NetworkProvider\Order": make_node(
                values=order_values
            ),
        },
    )
    return plugin


def _provider_service(provider_values: dict[str, object]) -> RegistryNode:
    """Build a service key whose NetworkProvider subkey holds the given values."""
    return make_node(children={"NetworkProvider": make_node(values=provider_values)})


def _provider_plugin(tmp_path: Path, provider_dll: str) -> NetworkProviderDll:
    """Build the check over one service registering this ProviderPath."""
    return _services_plugin(
        tmp_path, {"EvilSvc": _provider_service({"ProviderPath": provider_dll})}
    )


def _reported_services(findings: list[Finding]) -> list[str]:
    """Return the service name in the path of each row, in row order."""
    return [finding.path.split("\\")[-3] for finding in findings]


def test_provider_path_of_a_service_is_reported(tmp_path: Path) -> None:
    """A ProviderPath in a service's NetworkProvider subkey is a SYSTEM-level row."""
    plugin = _services_plugin(
        tmp_path,
        {
            "EvilSvc": _provider_service(
                {"ProviderPath": r"C:\evilnp.dll", "Name": "Evil"}
            ),
            "PlainSvc": make_node(values={"ImagePath": "svc.exe"}),
            "Unfinished": _provider_service({"Name": "No DLL yet"}),
        },
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            r"HKLM\SYSTEM\ControlSet001\Services\EvilSvc\NetworkProvider\ProviderPath",
            r"C:\evilnp.dll",
            AccessLevel.SYSTEM,
        )
    ]


def test_provider_path_on_the_service_key_itself_is_left_out(tmp_path: Path) -> None:
    """A ProviderPath outside the NetworkProvider subkey names no provider DLL."""
    service = make_node(values={"ProviderPath": r"C:\evilnp.dll"})

    assert _services_plugin(tmp_path, {"Svc": service}).run() == []


def test_provider_service_missing_from_provider_order_yields_no_row(
    tmp_path: Path,
) -> None:
    """A provider service that ProviderOrder leaves out yields no row."""
    plugin = _services_plugin(
        tmp_path,
        {
            "RDPNP": _provider_service({"ProviderPath": "rdpnp.dll"}),
            "EvilSvc": _provider_service({"ProviderPath": r"C:\evilnp.dll"}),
        },
        {"ProviderOrder": "RDPNP"},
    )

    assert _reported_services(plugin.run()) == ["RDPNP"]


def test_provider_order_names_match_in_any_case_and_keep_their_order(
    tmp_path: Path,
) -> None:
    """ProviderOrder names match services in any case, blanks and repeats count once."""
    plugin = _services_plugin(
        tmp_path,
        {
            "LanmanWorkstation": _provider_service(
                {"ProviderPath": r"%SystemRoot%\System32\ntlanman.dll"}
            ),
            "EvilSvc": _provider_service({"ProviderPath": r"C:\evilnp.dll"}),
        },
        {"ProviderOrder": " evilsvc ,, lanmanworkstation,EVILSVC,MissingSvc"},
    )

    assert _reported_services(plugin.run()) == ["EvilSvc", "LanmanWorkstation"]


def test_first_listed_of_case_duplicate_services_is_reported(tmp_path: Path) -> None:
    """Of two service keys equal under A-Z folding, the first listed one is read."""
    provider = make_node(
        name="EvilSvc",
        children={
            "NetworkProvider": make_node(values={"ProviderPath": r"C:\evil.dll"})
        },
    )
    plain = make_node(name="EVILSVC", values={"ImagePath": "svc.exe"})
    plugin = make_plugin(NetworkProviderDll, tmp_path)
    setup_keys(
        plugin,
        {
            r"ControlSet001\Services": RegistryNode._from_listed_entries(
                "Services", [], lambda: [provider, plain]
            ),
            r"ControlSet001\Control\NetworkProvider\Order": make_node(
                values={"ProviderOrder": "EvilSvc"}
            ),
        },
    )

    assert [(finding.path, finding.value) for finding in plugin.run()] == [
        (
            r"HKLM\SYSTEM\ControlSet001\Services\EvilSvc\NetworkProvider\ProviderPath",
            r"C:\evil.dll",
        )
    ]


@pytest.mark.parametrize(
    ("services", "provider_order", "reported"),
    [
        (
            {
                "Strasse": _provider_service({"ProviderPath": r"C:\evil.dll"}),
                "Straße": make_node(values={"ImagePath": "svc.exe"}),
            },
            "Strasse",
            ["Strasse"],
        ),
        (
            {
                "Evilk": _provider_service({"ProviderPath": r"C:\evil.dll"}),
                "Evil\u212a": make_node(values={"ImagePath": "svc.exe"}),
            },
            "Evilk",
            ["Evilk"],
        ),
        (
            {"Strasse": _provider_service({"ProviderPath": r"C:\evil.dll"})},
            "Straße",
            [],
        ),
    ],
    ids=["sharp-s-look-alike", "kelvin-sign-look-alike", "sharp-s-in-order"],
)
def test_provider_names_match_only_letters_windows_folds(
    tmp_path: Path,
    services: dict[str, RegistryNode],
    provider_order: str,
    reported: list[str],
) -> None:
    """Names equal only under Unicode case folding name different services."""
    plugin = _services_plugin(tmp_path, services, {"ProviderOrder": provider_order})

    assert _reported_services(plugin.run()) == reported


@pytest.mark.parametrize(
    "order_values",
    [{}, {"ProviderOrder": ""}, {"ProviderOrder": " , "}],
    ids=["missing-value", "empty-value", "blank-names"],
)
def test_provider_order_without_names_yields_no_row(
    tmp_path: Path, order_values: dict[str, object]
) -> None:
    """A ProviderOrder that names no service yields no row."""
    plugin = _services_plugin(
        tmp_path,
        {"EvilSvc": _provider_service({"ProviderPath": r"C:\evilnp.dll"})},
        order_values,
    )

    assert plugin.run() == []


def test_missing_order_key_yields_no_row(tmp_path: Path) -> None:
    """A control set without the NetworkProvider Order key yields no row."""
    plugin = make_plugin(NetworkProviderDll, tmp_path)
    service = _provider_service({"ProviderPath": r"C:\evilnp.dll"})
    setup_keys(
        plugin, {r"ControlSet001\Services": make_node(children={"EvilSvc": service})}
    )

    assert plugin.run() == []


def test_image_without_a_system_hive_yields_no_row(tmp_path: Path) -> None:
    """An image without a SYSTEM hive yields no row."""
    plugin = _provider_plugin(tmp_path, r"C:\evilnp.dll")
    plugin.context.hive_path.return_value = None

    assert plugin.run() == []


@pytest.mark.parametrize(
    ("provider_dll", "loaded_dll"),
    [
        (
            r"%SystemRoot%\System32\ntlanman.dll",
            r"Windows\System32\ntlanman.dll",
        ),
        (r"%SystemRoot%\System32\evilnp", r"Windows\System32\evilnp.dll"),
        (r"C:\ProgramData\evilnp", r"C:\ProgramData\evilnp.dll"),
        ("C:/ProgramData/evilnp", r"C:\ProgramData\evilnp.dll"),
        (r"C:\evilnp.np", r"C:\evilnp.np"),
        (r"C:\np.d\evilnp", r"C:\np.d\evilnp.dll"),
        (r"\\server\share\evilnp", r"\\server\share\evilnp.dll"),
        (r"\SystemRoot\System32\evilnp.dll", r"C:\SystemRoot\System32\evilnp.dll"),
        (r"\??\C:\evilnp.dll", r"C:\??\C:\evilnp.dll"),
        ("evilnp", r"Windows\System32\evilnp.dll"),
        ("evilnp.dll", r"Windows\System32\evilnp.dll"),
        (r"sub\evilnp", r"Windows\System32\sub\evilnp.dll"),
        (r'"C:\evilnp.dll"', r'Windows\System32\"C:\evilnp.dll"'),
        (r"%Unknown%\evilnp", r"Windows\System32\%Unknown%\evilnp.dll"),
    ],
    ids=[
        "expanded-variable",
        "extension-added",
        "full-path-extension-added",
        "forward-slashes",
        "own-extension",
        "dotted-folder",
        "share",
        "rooted",
        "nt-device-prefix",
        "bare-name",
        "bare-name-with-extension",
        "relative-folder",
        "quoted-full-path",
        "unknown-variable",
    ],
)
def test_provider_path_maps_to_the_file_loadlibrary_opens(
    tmp_path: Path, provider_dll: str, loaded_dll: str
) -> None:
    """A ProviderPath is expanded, given .dll when its last name has no period."""
    (finding,) = _provider_plugin(tmp_path, provider_dll).run()

    assert finding.resolve_target == loaded_dll


def test_extensionless_provider_path_resolves_to_its_dll(tmp_path: Path) -> None:
    """LoadLibraryW adds .dll to a last name without a period, so that file is read."""
    plugin = _provider_plugin(tmp_path, r"%SystemRoot%\System32\evilnp")
    setup_filesystem(plugin, {r"Windows\System32\evilnp.dll": b"MZ payload"})

    (finding,) = plugin.run()

    assert WindowsResolver(plugin.filesystem).resolve(finding).exists is True


def test_rooted_systemroot_path_resolves_on_the_drive(tmp_path: Path) -> None:
    """LoadLibraryW reads a rooted SystemRoot as a folder of the drive."""
    plugin = _provider_plugin(tmp_path, r"\SystemRoot\System32\evilnp.dll")
    rooted_payload = b"MZ rooted"
    setup_filesystem(
        plugin,
        {
            r"Windows\System32\evilnp.dll": b"MZ payload",
            r"SystemRoot\System32\evilnp.dll": rooted_payload,
        },
    )

    (finding,) = plugin.run()
    resolved = WindowsResolver(plugin.filesystem).resolve(finding)

    assert resolved.sha256 == hashlib.sha256(rooted_payload).hexdigest()


def test_relative_folder_resolves_below_system32(tmp_path: Path) -> None:
    """A relative name with a folder is sought below System32 and misses the root."""
    plugin = _provider_plugin(tmp_path, r"sub\evilnp")
    setup_filesystem(plugin, {r"sub\evilnp.dll": b"MZ payload"})

    (finding,) = plugin.run()

    assert WindowsResolver(plugin.filesystem).resolve(finding).exists is False


def test_provider_path_is_given_no_launcher(tmp_path: Path) -> None:
    """mpnotify loads a ProviderPath as a DLL, so a command shape has no launcher."""
    plugin = _provider_plugin(tmp_path, "rundll32 evilnp,Run")

    (finding,) = plugin.run()
    resolved = WindowsResolver(plugin.filesystem).resolve(finding)

    assert (resolved.launcher, resolved.is_lolbin) == ("", False)


@pytest.mark.parametrize(
    ("provider_dll", "signer", "severity"),
    [
        (r"%SystemRoot%\System32\ntlanman.dll", "Microsoft Windows", Severity.INFO),
        (r"%SystemRoot%\System32\drprov.dll", "Microsoft Windows", Severity.INFO),
        (r"%SystemRoot%\System32\ntlanman.dll", "", Severity.LOW),
        (r"%SystemRoot%\System32\ntlanman.dll", "Contoso Ltd", Severity.LOW),
        (r"C:\evilnp.dll", "Microsoft Windows", Severity.MEDIUM),
    ],
    ids=[
        "signed-ntlanman",
        "signed-drprov",
        "unsigned-default",
        "other-signer",
        "unknown-provider",
    ],
)
def test_stock_provider_dll_is_allowed_by_name_when_microsoft_signed(
    provider_dll: str, signer: str, severity: Severity
) -> None:
    """A stock provider DLL is allowed by name, and only with a Microsoft signature."""
    finding = Finding(value=provider_dll, signer=signer, check_id=_CHECK_ID)

    assert _POLICY.classify(finding) is severity


def test_vmware_shared_folders_provider_has_a_rule_of_its_own() -> None:
    """The VMware Tools provider DLL matches the one rule that names VMware Tools."""
    finding = Finding(value=r"%SystemRoot%\System32\vmhgfs.dll", check_id=_CHECK_ID)

    matched = [
        rule.reason
        for rule in _POLICY.allow
        if rule.match_result(finding) is not MatchResult.NONE
    ]

    assert matched == ["VMware Tools shared folders network provider"]
