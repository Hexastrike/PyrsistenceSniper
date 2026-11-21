"""Tests for the seventeen declarative T1574.001 checks in T1574/dll_loading.py."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.core.profile import DetectionProfile
from pyrsistencesniper.plugins.windows.T1574.dll_loading import (
    AutodialDll,
    ChmHelperDll,
    CryptoExpoOffloadDll,
    DiagTrackListenerTraceFile,
    Direct3dDll,
    GpExtensionDlls,
    HhctrlOcxDll,
    KnownManagedDebuggingDlls,
    LsaExtensionDlls,
    Mapi32Dlls,
    MiniDumpAuxiliaryDlls,
    MsdtcXaDlls,
    NldpDll,
    RdpTestDvcPluginDll,
    SearchIndexerDll,
    ServerLevelPluginDll,
    WinsockNamespaceProviderDlls,
)
from pyrsistencesniper.windows.context import WINDOWS

from .conftest import (
    make_node,
    make_plugin,
    make_user_profiles,
    setup_keys,
    setup_usrclass_only,
)

if TYPE_CHECKING:
    from pathlib import Path

_PROFILE = DetectionProfile.load(WINDOWS.default_profile)
_PAYLOAD = r"C:\ProgramData\evil.dll"
_HHCTRL_CLSID = "{adb880a6-d8ff-11cf-9377-00aa003b7a11}"
_UNRELATED_CLSID = "{00000000-1111-2222-3333-444444444444}"
_MINIDUMP_KEY = r"Microsoft\Windows NT\CurrentVersion\MiniDumpAuxiliaryDlls"
_MINIDUMP_PATH = (
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\MiniDumpAuxiliaryDlls"
)
_GP_EXTENSIONS_KEY = r"Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions"
_WINSOCK_NAMESPACE_KEY = (
    r"ControlSet001\Services\WinSock2\Parameters\NameSpace_Catalog5"
)
_WINSOCK_NAMESPACE_PATH = (
    r"HKLM\SYSTEM\ControlSet001\Services\WinSock2\Parameters\NameSpace_Catalog5"
)

_SINGLE_VALUE_CASES: list[tuple[type, str, str, str]] = [
    (
        NldpDll,
        "SOFTWARE",
        r"Microsoft\Windows NT\CurrentVersion\NlsData",
        "DllOverridePath",
    ),
    (ChmHelperDll, "SOFTWARE", r"Microsoft\HtmlHelp Author", "Location"),
    (
        AutodialDll,
        "SYSTEM",
        r"ControlSet001\Services\WinSock2\Parameters",
        "AutodialDLL",
    ),
    (
        LsaExtensionDlls,
        "SYSTEM",
        r"ControlSet001\Control\LsaExtensionConfig\LsaSrv",
        "Extensions",
    ),
    (
        ServerLevelPluginDll,
        "SYSTEM",
        r"ControlSet001\Services\DNS\Parameters",
        "ServerLevelPluginDll",
    ),
    (
        CryptoExpoOffloadDll,
        "SOFTWARE",
        r"Microsoft\Cryptography\Offload",
        "ExpoOffload",
    ),
    (Direct3dDll, "SOFTWARE", r"Microsoft\Direct3D\Drivers", "SoftwareRasterizer"),
    (
        DiagTrackListenerTraceFile,
        "SYSTEM",
        r"ControlSet001\Control\WMI\Autologger\DiagTrack-Listener",
        "FileName",
    ),
    (
        RdpTestDvcPluginDll,
        "SOFTWARE",
        r"Microsoft\Terminal Server Client",
        "TestDVCPlugin",
    ),
    (SearchIndexerDll, "SOFTWARE", r"Microsoft\Windows Search", "DllPath"),
    (
        KnownManagedDebuggingDlls,
        "SOFTWARE",
        r"Microsoft\.NETFramework",
        "KnownManagedDebuggingDlls",
    ),
]


def _rows(findings: list[Finding]) -> list[tuple[str, str, AccessLevel]]:
    """Return what a report row shows of each finding, in the order reported."""
    return [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ]


def _severity(check_id: str, value: str, signer: str) -> Severity:
    """Classify a value of one check as the shipped profile would."""
    return _PROFILE.policy_for(check_id).classify(
        Finding(value=value, signer=signer, check_id=check_id)
    )


@pytest.mark.parametrize(
    ("check", "hive", "key_path", "value_name"),
    _SINGLE_VALUE_CASES,
    ids=[case[0].definition.id for case in _SINGLE_VALUE_CASES],
)
def test_single_value_check_reports_only_its_declared_value(
    tmp_path: Path, check: type, hive: str, key_path: str, value_name: str
) -> None:
    """Each check reports the one value it declares, under the key it declares."""
    plugin = make_plugin(check, tmp_path)
    setup_keys(
        plugin,
        {
            key_path: make_node(
                values={value_name: _PAYLOAD, "Unrelated": r"C:\other.dll"}
            )
        },
    )

    assert _rows(plugin.run()) == [
        (rf"HKLM\{hive}\{key_path}\{value_name}", _PAYLOAD, AccessLevel.SYSTEM)
    ]


def test_each_lsa_extension_is_its_own_finding(tmp_path: Path) -> None:
    """Extensions is a list, and every DLL in it is loaded into lsass.exe."""
    plugin = make_plugin(LsaExtensionDlls, tmp_path)
    setup_keys(
        plugin,
        {
            r"ControlSet001\Control\LsaExtensionConfig\LsaSrv": make_node(
                values={"Extensions": ["lsasrv.dll", "evil.dll"]}
            )
        },
    )
    path = r"HKLM\SYSTEM\ControlSet001\Control\LsaExtensionConfig\LsaSrv\Extensions"

    assert _rows(plugin.run()) == [
        (path, "lsasrv.dll", AccessLevel.SYSTEM),
        (path, "evil.dll", AccessLevel.SYSTEM),
    ]


@pytest.mark.parametrize(
    ("value", "signer", "expected"),
    [
        ("lsasrv.dll", "Microsoft Windows", Severity.INFO),
        ("lsasrv.dll", "", Severity.LOW),
        (r"C:\ProgramData\lsasrv.dll", "Microsoft Windows", Severity.MEDIUM),
    ],
    ids=["signed-default", "unsigned-default", "default-name-elsewhere"],
)
def test_lsa_extension_rule_allows_only_the_bare_signed_default(
    value: str, signer: str, expected: Severity
) -> None:
    """Only lsasrv.dll by its bare name is the default, and only when signed."""
    assert _severity("lsa_extensions", value, signer) is expected


def test_both_msdtc_oracle_libraries_are_reported(tmp_path: Path) -> None:
    """OracleXaLib and OracleOciLib are two DLLs MSDTC loads, each its own row."""
    plugin = make_plugin(MsdtcXaDlls, tmp_path)
    setup_keys(
        plugin,
        {
            r"Microsoft\MSDTC\MTxOCI": make_node(
                values={
                    "OracleOciLib": "evil_oci.dll",
                    "OracleXaLib": "evil_xa.dll",
                    "OracleSqlLib": "orasql8.dll",
                }
            )
        },
    )

    assert _rows(plugin.run()) == [
        (
            r"HKLM\SOFTWARE\Microsoft\MSDTC\MTxOCI\OracleXaLib",
            "evil_xa.dll",
            AccessLevel.SYSTEM,
        ),
        (
            r"HKLM\SOFTWARE\Microsoft\MSDTC\MTxOCI\OracleOciLib",
            "evil_oci.dll",
            AccessLevel.SYSTEM,
        ),
    ]


@pytest.mark.parametrize(
    ("value", "signer", "expected"),
    [
        ("oci.dll", "Oracle America, Inc.", Severity.INFO),
        ("xa80.dll", "", Severity.LOW),
        ("oci.dll", "", Severity.LOW),
        ("oci.dll", "Contoso Ltd", Severity.LOW),
        (r"C:\ProgramData\oci.dll", "Oracle America, Inc.", Severity.MEDIUM),
    ],
    ids=[
        "oracle-signed-default",
        "absent-xa",
        "absent-or-unsigned-oci",
        "default-name-signed-by-another",
        "default-name-elsewhere",
    ],
)
def test_msdtc_rule_allows_only_an_oracle_signed_default(
    value: str, signer: str, expected: Severity
) -> None:
    """Windows ships neither DLL, so only a file Oracle signed is the stock one."""
    assert _severity("msdtc_xa_dll", value, signer) is expected


class TestHhctrlOcxDll:
    """Cases for the hhctrl.ocx COM registration, which a user can override."""

    def test_machine_registration_is_reported(self, tmp_path: Path) -> None:
        """The 64-bit machine class registration is the baseline HKLM read."""
        plugin = make_plugin(HhctrlOcxDll, tmp_path)
        setup_keys(
            plugin,
            {
                rf"Classes\CLSID\{_HHCTRL_CLSID}\InprocServer32": make_node(
                    values={"(Default)": _PAYLOAD}
                )
            },
        )

        assert _rows(plugin.run()) == [
            (
                rf"HKLM\SOFTWARE\Classes\CLSID\{_HHCTRL_CLSID}\InprocServer32",
                _PAYLOAD,
                AccessLevel.SYSTEM,
            )
        ]

    def test_wow6432node_registration_is_reported(self, tmp_path: Path) -> None:
        """A 32-bit HTML Help host reads the redirected machine class registration."""
        plugin = make_plugin(HhctrlOcxDll, tmp_path)
        setup_keys(
            plugin,
            {
                rf"Classes\Wow6432Node\CLSID\{_HHCTRL_CLSID}"
                r"\InprocServer32": make_node(values={"(Default)": _PAYLOAD})
            },
        )

        assert _rows(plugin.run()) == [
            (
                rf"HKLM\SOFTWARE\Classes\Wow6432Node\CLSID\{_HHCTRL_CLSID}"
                r"\InprocServer32",
                _PAYLOAD,
                AccessLevel.SYSTEM,
            )
        ]

    def test_per_user_registration_is_read_from_usrclass(self, tmp_path: Path) -> None:
        """A user's own registration overrides the machine's and needs no rights."""
        plugin = make_plugin(
            HhctrlOcxDll, tmp_path, user_profiles=make_user_profiles("alice")
        )
        setup_usrclass_only(
            plugin,
            {
                rf"CLSID\{_HHCTRL_CLSID}\InprocServer32": make_node(
                    values={"(Default)": r"C:\Users\alice\AppData\Roaming\evil.dll"}
                )
            },
        )

        assert _rows(plugin.run()) == [
            (
                rf"HKU\alice\SOFTWARE\Classes\CLSID\{_HHCTRL_CLSID}\InprocServer32",
                r"C:\Users\alice\AppData\Roaming\evil.dll",
                AccessLevel.USER,
            )
        ]

    def test_per_user_wow6432node_registration_is_reported(
        self, tmp_path: Path
    ) -> None:
        """The 32-bit per-user registration is the same hijack for WOW64 hosts."""
        plugin = make_plugin(
            HhctrlOcxDll, tmp_path, user_profiles=make_user_profiles("alice")
        )
        setup_usrclass_only(
            plugin,
            {
                rf"Wow6432Node\CLSID\{_HHCTRL_CLSID}\InprocServer32": make_node(
                    values={"(Default)": r"C:\Users\alice\AppData\Roaming\evil32.dll"}
                )
            },
        )

        assert _rows(plugin.run()) == [
            (
                rf"HKU\alice\SOFTWARE\Classes\Wow6432Node\CLSID\{_HHCTRL_CLSID}"
                r"\InprocServer32",
                r"C:\Users\alice\AppData\Roaming\evil32.dll",
                AccessLevel.USER,
            )
        ]

    def test_another_per_user_class_stays_quiet(self, tmp_path: Path) -> None:
        """Another class registered in UsrClass.dat yields no finding."""
        plugin = make_plugin(
            HhctrlOcxDll, tmp_path, user_profiles=make_user_profiles("alice")
        )
        setup_usrclass_only(
            plugin,
            {
                rf"CLSID\{_UNRELATED_CLSID}\InprocServer32": make_node(
                    values={"(Default)": r"C:\Users\alice\AppData\Local\OneDrive.dll"}
                )
            },
        )

        assert plugin.run() == []

    @pytest.mark.parametrize(
        ("value", "signer", "expected"),
        [
            (r"C:\Windows\System32\hhctrl.ocx", "Microsoft Windows", Severity.INFO),
            (r"C:\Windows\SysWOW64\hhctrl.ocx", "Microsoft Windows", Severity.INFO),
            (r"C:\Windows\System32\hhctrl.ocx", "", Severity.LOW),
            (r"C:\ProgramData\hhctrl.ocx", "Microsoft Windows", Severity.MEDIUM),
        ],
        ids=["signed-native", "signed-wow64", "unsigned-default", "moved-control"],
    )
    def test_rule_allows_only_the_signed_system_control(
        self, value: str, signer: str, expected: Severity
    ) -> None:
        """The stock control is allowed in both system directories when signed."""
        assert _severity("hhctrl_ocx_dll", value, signer) is expected


class TestMiniDumpAuxiliaryDlls:
    """Cases for MiniDumpAuxiliaryDlls, where the value name is the trigger module."""

    _TRIGGER = r"C:\Windows\System32\chakra.dll"

    def test_auxiliary_dll_is_the_value_and_the_trigger_ends_the_path(
        self, tmp_path: Path
    ) -> None:
        """The data is the DLL dbghelp loads; the signed trigger only names the row."""
        plugin = make_plugin(MiniDumpAuxiliaryDlls, tmp_path)
        setup_keys(
            plugin,
            {
                _MINIDUMP_KEY: make_node(
                    values={self._TRIGGER: r"C:\Users\Public\evil.dll"}
                )
            },
        )

        assert _rows(plugin.run()) == [
            (
                rf"{_MINIDUMP_PATH}\{self._TRIGGER}",
                r"C:\Users\Public\evil.dll",
                AccessLevel.SYSTEM,
            )
        ]

    def test_entry_naming_no_auxiliary_dll_stays_quiet(self, tmp_path: Path) -> None:
        """An entry with blank data loads nothing and yields no finding."""
        plugin = make_plugin(MiniDumpAuxiliaryDlls, tmp_path)
        setup_keys(plugin, {_MINIDUMP_KEY: make_node(values={self._TRIGGER: "  "})})

        assert plugin.run() == []

    def test_unnamed_value_is_reported_under_the_key_itself(
        self, tmp_path: Path
    ) -> None:
        """A DLL stored without a trigger name is still shown, at the key's path."""
        plugin = make_plugin(MiniDumpAuxiliaryDlls, tmp_path)
        setup_keys(
            plugin,
            {
                _MINIDUMP_KEY: make_node(
                    values={"(Default)": r"C:\Users\Public\evil.dll"}
                )
            },
        )

        assert _rows(plugin.run()) == [
            (_MINIDUMP_PATH, r"C:\Users\Public\evil.dll", AccessLevel.SYSTEM)
        ]

    def test_parent_key_is_not_the_key_read(self, tmp_path: Path) -> None:
        """A value set on the parent CurrentVersion key yields no finding."""
        plugin = make_plugin(MiniDumpAuxiliaryDlls, tmp_path)
        setup_keys(
            plugin,
            {
                r"Microsoft\Windows NT\CurrentVersion": make_node(
                    values={self._TRIGGER: r"C:\Users\Public\evil.dll"}
                )
            },
        )

        assert plugin.run() == []

    @pytest.mark.parametrize(
        ("value", "signer", "expected"),
        [
            (r"C:\Windows\System32\Chakradiag.dll", "Microsoft", Severity.INFO),
            (r"C:\Windows\System32\Chakradiag.dll", "", Severity.LOW),
            (r"C:\Users\Public\Chakradiag.dll", "Microsoft", Severity.MEDIUM),
        ],
        ids=["signed-default", "unsigned-default", "default-name-elsewhere"],
    )
    def test_rule_allows_only_a_signed_runtime_companion(
        self, value: str, signer: str, expected: Severity
    ) -> None:
        """A stock auxiliary DLL is allowed beside its runtime, and only when signed."""
        assert _severity("minidump_auxiliary_dlls", value, signer) is expected


class TestMapi32Dlls:
    """Cases for MAPI providers, registered one subkey per mail client."""

    def test_both_values_of_a_client_are_reported(self, tmp_path: Path) -> None:
        """DLLPathEx and the legacy DLLPath each name a DLL the MAPI stub loads."""
        client = make_node(
            name="Microsoft Outlook",
            values={
                "DLLPath": r"C:\ProgramData\legacy.dll",
                "DLLPathEx": _PAYLOAD,
                "LocalizedString": "@mapi32.dll,-203",
            },
        )
        plugin = make_plugin(Mapi32Dlls, tmp_path)
        setup_keys(
            plugin,
            {r"Clients\Mail": make_node(children={"Microsoft Outlook": client})},
        )

        assert _rows(plugin.run()) == [
            (
                r"HKLM\SOFTWARE\Clients\Mail\Microsoft Outlook\DLLPathEx",
                _PAYLOAD,
                AccessLevel.SYSTEM,
            ),
            (
                r"HKLM\SOFTWARE\Clients\Mail\Microsoft Outlook\DLLPath",
                r"C:\ProgramData\legacy.dll",
                AccessLevel.SYSTEM,
            ),
        ]

    def test_wow6432node_client_is_reported(self, tmp_path: Path) -> None:
        """A 32-bit MAPI application resolves its provider from the redirected view."""
        client = make_node(name="Hotmail", values={"DLLPathEx": _PAYLOAD})
        plugin = make_plugin(Mapi32Dlls, tmp_path)
        setup_keys(
            plugin,
            {r"Wow6432Node\Clients\Mail": make_node(children={"Hotmail": client})},
        )

        assert _rows(plugin.run()) == [
            (
                r"HKLM\SOFTWARE\Wow6432Node\Clients\Mail\Hotmail\DLLPathEx",
                _PAYLOAD,
                AccessLevel.SYSTEM,
            )
        ]

    def test_value_on_the_parent_key_stays_quiet(self, tmp_path: Path) -> None:
        """Clients\\Mail itself registers no provider, so a value there is ignored."""
        plugin = make_plugin(Mapi32Dlls, tmp_path)
        setup_keys(plugin, {r"Clients\Mail": make_node(values={"DLLPath": _PAYLOAD})})

        assert plugin.run() == []

    def test_client_without_a_provider_dll_stays_quiet(self, tmp_path: Path) -> None:
        """A mail client registering no MAPI provider loads nothing and is not shown."""
        client = make_node(
            name="Hotmail", values={"LocalizedString": "@hmmapi.dll,-203"}
        )
        plugin = make_plugin(Mapi32Dlls, tmp_path)
        setup_keys(plugin, {r"Clients\Mail": make_node(children={"Hotmail": client})})

        assert plugin.run() == []

    @pytest.mark.parametrize(
        "value",
        [
            r"%ProgramFiles%\Internet Explorer\hmmapi.dll",
            r"%ProgramFiles(x86)%\Internet Explorer\hmmapi.dll",
            r"C:\Program Files\Internet Explorer\hmmapi.dll",
            r"C:\Program Files (x86)\Internet Explorer\hmmapi.dll",
        ],
    )
    def test_rule_allows_the_signed_default_hotmail_provider(self, value: str) -> None:
        """Windows registers hmmapi.dll under Program Files on every installation."""
        assert _severity("mapi32_dll_path", value, "Microsoft") is Severity.INFO
        assert _severity("mapi32_dll_path", value, "") is Severity.LOW

    @pytest.mark.parametrize(
        "value",
        [
            r"C:\Users\alice\AppData\Roaming\Internet Explorer\hmmapi.dll",
            r"C:\ProgramData\Internet Explorer\hmmapi.dll",
        ],
    )
    def test_rule_is_anchored_to_program_files(self, value: str) -> None:
        """A signed hmmapi.dll outside Program Files stays MEDIUM."""
        assert _severity("mapi32_dll_path", value, "Microsoft") is Severity.MEDIUM


class TestGpExtensionDlls:
    """Cases for Group Policy extension DLLs, one GUID subkey per extension."""

    def test_dll_of_every_extension_is_reported(self, tmp_path: Path) -> None:
        """The DllName under a GUID subkey is loaded at every policy refresh."""
        planted = make_node(name="{evil-guid}", values={"DllName": r"C:\evil_gp.dll"})
        unnamed = make_node(name="{other-guid}", values={"DisplayName": "No DLL"})
        plugin = make_plugin(GpExtensionDlls, tmp_path)
        setup_keys(
            plugin,
            {
                _GP_EXTENSIONS_KEY: make_node(
                    children={"{evil-guid}": planted, "{other-guid}": unnamed}
                )
            },
        )

        assert _rows(plugin.run()) == [
            (
                rf"HKLM\SOFTWARE\{_GP_EXTENSIONS_KEY}\{{evil-guid}}\DllName",
                r"C:\evil_gp.dll",
                AccessLevel.SYSTEM,
            )
        ]

    @pytest.mark.parametrize(
        ("value", "signer", "expected"),
        [
            ("gptext.dll", "Microsoft Windows", Severity.INFO),
            (r"C:\Windows\System32\scecli.dll", "Microsoft Windows", Severity.INFO),
            ("gptext.dll", "", Severity.LOW),
            (r"C:\ProgramData\gptext.dll", "Microsoft Windows", Severity.MEDIUM),
        ],
        ids=["signed-bare-name", "signed-system32", "unsigned", "moved-extension"],
    )
    def test_rule_allows_only_signed_built_in_extensions(
        self, value: str, signer: str, expected: Severity
    ) -> None:
        """A built-in extension is allowed by bare name or in System32, when signed."""
        assert _severity("gp_extension_dlls", value, signer) is expected


class TestWinsockNamespaceProviderDlls:
    """Cases for the two Winsock namespace catalogs, keyed by catalog index."""

    def test_providers_of_both_catalogs_are_reported(self, tmp_path: Path) -> None:
        """Catalog_Entries serves 32-bit processes and Catalog_Entries64 the rest."""
        entry = make_node(
            name="000000000006",
            values={"LibraryPath": _PAYLOAD, "DisplayString": "Evil provider"},
        )
        plugin = make_plugin(WinsockNamespaceProviderDlls, tmp_path)
        setup_keys(
            plugin,
            {
                rf"{_WINSOCK_NAMESPACE_KEY}\Catalog_Entries": make_node(
                    children={"000000000006": entry}
                ),
                rf"{_WINSOCK_NAMESPACE_KEY}\Catalog_Entries64": make_node(
                    children={"000000000006": entry}
                ),
            },
        )

        assert _rows(plugin.run()) == [
            (
                rf"{_WINSOCK_NAMESPACE_PATH}\Catalog_Entries\000000000006\LibraryPath",
                _PAYLOAD,
                AccessLevel.SYSTEM,
            ),
            (
                rf"{_WINSOCK_NAMESPACE_PATH}\Catalog_Entries64\000000000006"
                r"\LibraryPath",
                _PAYLOAD,
                AccessLevel.SYSTEM,
            ),
        ]

    def test_protocol_catalog_stays_quiet(self, tmp_path: Path) -> None:
        """An entry in the transport provider catalog beside it yields no finding."""
        entry = make_node(name="000000000001", values={"LibraryPath": _PAYLOAD})
        plugin = make_plugin(WinsockNamespaceProviderDlls, tmp_path)
        setup_keys(
            plugin,
            {
                r"ControlSet001\Services\WinSock2\Parameters"
                r"\Protocol_Catalog9\Catalog_Entries64": make_node(
                    children={"000000000001": entry}
                )
            },
        )

        assert plugin.run() == []

    @pytest.mark.parametrize(
        ("value", "signer", "expected"),
        [
            (r"%SystemRoot%\System32\mswsock.dll", "Microsoft Windows", Severity.INFO),
            (r"%SystemRoot%\System32\mswsock.dll", "", Severity.LOW),
            (_PAYLOAD, "Microsoft Windows", Severity.MEDIUM),
        ],
        ids=["signed-default", "unsigned-default", "unknown-provider"],
    )
    def test_rule_allows_only_signed_default_providers(
        self, value: str, signer: str, expected: Severity
    ) -> None:
        """A stock namespace provider is allowed by name, and only when signed."""
        assert _severity("winsock_auto_proxy", value, signer) is expected
