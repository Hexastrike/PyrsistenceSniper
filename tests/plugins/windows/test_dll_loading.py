"""Tests for the T1574.001 checks of T1574/dll_loading.py."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pyregf
import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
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

from .conftest import (
    make_node,
    make_plugin,
    make_user_profiles,
    setup_keys,
    setup_usrclass_only,
    shipped_profile,
    stored_data,
)

if TYPE_CHECKING:
    from pathlib import Path

_PAYLOAD = r"C:\ProgramData\evil.dll"
_USER_PAYLOAD = r"C:\Users\alice\AppData\Roaming\evil.dll"
_DUMP_PAYLOAD = r"C:\Users\Public\evil.dll"

_CURRENT_VERSION_KEY = r"Microsoft\Windows NT\CurrentVersion"
_WINSOCK_PARAMETERS_KEY = r"ControlSet001\Services\WinSock2\Parameters"
_LSA_SRV_KEY = r"ControlSet001\Control\LsaExtensionConfig\LsaSrv"

_HTML_HELP_AUTHOR_KEY = r"Software\Microsoft\HtmlHelp Author"
_HH_EXE_CLASS = "{52A2AAAE-085D-4187-97EA-8C30DB990436}"
_HHCTRL_OBJECT_CLASS = "{adb880a6-d8ff-11cf-9377-00aa003b7a11}"
_EACH_HTML_HELP_CLASS = pytest.mark.parametrize(
    "html_help_class",
    [_HH_EXE_CLASS, _HHCTRL_OBJECT_CLASS],
    ids=["hh-exe-class", "hhctrl-object-class"],
)

_OFFLOAD_KEY = r"Microsoft\Cryptography\Offload"

_MTXOCI_KEY = r"Microsoft\MSDTC\MTxOCI"
_MTXOCI_PATH = rf"HKLM\SOFTWARE\{_MTXOCI_KEY}"
_SERVER_2019_MTXOCI_VALUES: dict[str, object] = {
    "OracleOciLib": "oci.dll",
    "OracleOciLibPath": r"%systemroot%\system32",
    "OracleSqlLib": "SQLLib80.dll",
    "OracleSqlLibPath": r"%systemroot%\system32",
    "OracleXaLib": "xa80.dll",
    "OracleXaLibPath": r"%systemroot%\system32",
}
_STOCK_XA_FILE = r"%systemroot%\system32\xa80.dll"
_STOCK_SQL_FILE = r"%systemroot%\system32\SQLLib80.dll"
_STOCK_OCI_FILE = r"%systemroot%\system32\oci.dll"
_ORACLE_NAME_BUFFER_SIZE = 0x101
_ORACLE_NAME_MAX_BYTES = _ORACLE_NAME_BUFFER_SIZE - 1
_ORACLE_LIBRARY_PATH_MAX = 260

_AUTOLOGGER_KEY = r"ControlSet001\Control\WMI\Autologger"
_SERVER_2019_DIAGTRACK_SESSION = "AutoLogger-Diagtrack-Listener"
_SERVER_2019_TRACE_FILE = (
    r"%systemroot%\System32\LogFiles\WMI\AutoLogger-Diagtrack-Listener.etl"
)

_KNOWN_MANAGED_DEBUGGING_KEY = rf"{_CURRENT_VERSION_KEY}\KnownManagedDebuggingDlls"
_KNOWN_MANAGED_DEBUGGING_PATH = rf"HKLM\SOFTWARE\{_KNOWN_MANAGED_DEBUGGING_KEY}"
_STOCK_DATA_ACCESS_DLL = (
    r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\mscordacwks.dll"
)
_NET_CORE_DATA_ACCESS_DLL = (
    r"C:\Program Files\dotnet\shared\Microsoft.NETCore.App\10.0.7\mscordaccore.dll"
)
_NET_DATA_ACCESS_SIGNER = ".NET DAC"

_MINIDUMP_KEY = rf"{_CURRENT_VERSION_KEY}\MiniDumpAuxiliaryDlls"
_MINIDUMP_PATH = rf"HKLM\SOFTWARE\{_MINIDUMP_KEY}"
_MINIDUMP_TRIGGER = r"C:\Windows\System32\chakra.dll"

_MAIL_CLIENTS_KEY = r"Clients\Mail"

_GP_EXTENSIONS_KEY = rf"{_CURRENT_VERSION_KEY}\Winlogon\GPExtensions"
_WINSOCK_NAMESPACE_KEY = rf"{_WINSOCK_PARAMETERS_KEY}\NameSpace_Catalog5"
_WINSOCK_NAMESPACE_PATH = rf"HKLM\SYSTEM\{_WINSOCK_NAMESPACE_KEY}"
_CATALOG_ENTRY = "000000000006"

_SINGLE_VALUE_CASES: list[tuple[type, str, str, str]] = [
    (NldpDll, "SOFTWARE", rf"{_CURRENT_VERSION_KEY}\NlsData", "DllOverridePath"),
    (AutodialDll, "SYSTEM", _WINSOCK_PARAMETERS_KEY, "AutodialDLL"),
    (LsaExtensionDlls, "SYSTEM", _LSA_SRV_KEY, "Extensions"),
    (
        ServerLevelPluginDll,
        "SYSTEM",
        r"ControlSet001\Services\DNS\Parameters",
        "ServerLevelPluginDll",
    ),
    (CryptoExpoOffloadDll, "SOFTWARE", _OFFLOAD_KEY, "ExpoOffload"),
    (Direct3dDll, "SOFTWARE", r"Microsoft\Direct3D\Drivers", "SoftwareRasterizer"),
    (
        DiagTrackListenerTraceFile,
        "SYSTEM",
        rf"{_AUTOLOGGER_KEY}\DiagTrack-Listener",
        "FileName",
    ),
    (
        RdpTestDvcPluginDll,
        "SOFTWARE",
        r"Microsoft\Terminal Server Client",
        "TestDVCPlugin",
    ),
    (SearchIndexerDll, "SOFTWARE", r"Microsoft\Windows Search", "DllPath"),
]


def _rows(findings: list[Finding]) -> list[tuple[str, str, AccessLevel]]:
    """Return what a report row shows of each finding, in the order reported."""
    return [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ]


def _severity(check_id: str, value: str, signer: str) -> Severity:
    """Classify a value of one check as the shipped profile would."""
    return (
        shipped_profile()
        .policy_for(check_id)
        .classify(Finding(value=value, signer=signer, check_id=check_id))
    )


def _mtxoci_values(**changes: object) -> dict[str, object]:
    """Return the Server 2019 MTxOCI values with changes, None dropping a value."""
    values = {**_SERVER_2019_MTXOCI_VALUES, **changes}
    return {name: data for name, data in values.items() if data is not None}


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
        {_LSA_SRV_KEY: make_node(values={"Extensions": ["lsasrv.dll", "evil.dll"]})},
    )
    path = rf"HKLM\SYSTEM\{_LSA_SRV_KEY}\Extensions"

    assert _rows(plugin.run()) == [
        (path, "lsasrv.dll", AccessLevel.SYSTEM),
        (path, "evil.dll", AccessLevel.SYSTEM),
    ]


@pytest.mark.parametrize(
    ("value", "signer", "expected"),
    [
        ("lsasrv.dll", "Microsoft Windows", Severity.INFO),
        ("efslsaext.dll", "Microsoft Windows", Severity.INFO),
        ("lsasrv.dll", "", Severity.LOW),
        ("efslsaext.dll", "", Severity.LOW),
        (r"C:\ProgramData\lsasrv.dll", "Microsoft Windows", Severity.MEDIUM),
    ],
    ids=[
        "signed-lsasrv",
        "signed-efslsaext",
        "lsasrv-file-absent",
        "efslsaext-file-absent",
        "default-name-elsewhere",
    ],
)
def test_lsa_extension_rule_allows_the_bare_stock_names_when_microsoft_signed(
    value: str, signer: str, expected: Severity
) -> None:
    """efslsaext.dll and lsasrv.dll by bare name are the defaults when signed."""
    assert _severity("lsa_extensions", value, signer) is expected


def test_html_help_author_location_of_a_user_is_reported_for_that_user(
    tmp_path: Path,
) -> None:
    """hhctrl.ocx reads the location value from the user's own hive."""
    plugin = make_plugin(
        ChmHelperDll, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin,
        {
            _HTML_HELP_AUTHOR_KEY: make_node(
                values={"location": _USER_PAYLOAD, "Unrelated": r"C:\other.dll"}
            )
        },
    )

    assert _rows(plugin.run()) == [
        (
            rf"HKU\alice\{_HTML_HELP_AUTHOR_KEY}\location",
            _USER_PAYLOAD,
            AccessLevel.USER,
        )
    ]


def test_html_help_author_key_of_the_machine_yields_no_row(tmp_path: Path) -> None:
    """The machine's copy of the key is left out, as hhctrl.ocx reads the user's."""
    plugin = make_plugin(ChmHelperDll, tmp_path)
    setup_keys(
        plugin,
        {r"Microsoft\HtmlHelp Author": make_node(values={"Location": _PAYLOAD})},
    )

    assert plugin.run() == []


@_EACH_HTML_HELP_CLASS
def test_machine_registration_of_an_html_help_class_is_reported(
    tmp_path: Path, html_help_class: str
) -> None:
    """The 64-bit machine registration of each HHCtrl class is reported as SYSTEM."""
    plugin = make_plugin(HhctrlOcxDll, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Classes\CLSID\{html_help_class}\InprocServer32": make_node(
                values={"(Default)": _PAYLOAD}
            )
        },
    )

    assert _rows(plugin.run()) == [
        (
            rf"HKLM\SOFTWARE\Classes\CLSID\{html_help_class}\InprocServer32",
            _PAYLOAD,
            AccessLevel.SYSTEM,
        )
    ]


@_EACH_HTML_HELP_CLASS
def test_wow6432node_registration_of_an_html_help_class_is_reported(
    tmp_path: Path, html_help_class: str
) -> None:
    """A 32-bit HTML Help host reads the redirected machine class registration."""
    plugin = make_plugin(HhctrlOcxDll, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Classes\Wow6432Node\CLSID\{html_help_class}"
            r"\InprocServer32": make_node(values={"(Default)": _PAYLOAD})
        },
    )

    assert _rows(plugin.run()) == [
        (
            rf"HKLM\SOFTWARE\Classes\Wow6432Node\CLSID\{html_help_class}"
            r"\InprocServer32",
            _PAYLOAD,
            AccessLevel.SYSTEM,
        )
    ]


@_EACH_HTML_HELP_CLASS
def test_user_registration_of_an_html_help_class_is_read_from_usrclass(
    tmp_path: Path, html_help_class: str
) -> None:
    """A user's own registration overrides the machine's and needs no rights."""
    plugin = make_plugin(
        HhctrlOcxDll, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_usrclass_only(
        plugin,
        {
            rf"CLSID\{html_help_class}\InprocServer32": make_node(
                values={"(Default)": _USER_PAYLOAD}
            )
        },
    )

    assert _rows(plugin.run()) == [
        (
            rf"HKU\alice\SOFTWARE\Classes\CLSID\{html_help_class}\InprocServer32",
            _USER_PAYLOAD,
            AccessLevel.USER,
        )
    ]


@_EACH_HTML_HELP_CLASS
def test_user_wow6432node_registration_of_an_html_help_class_is_reported(
    tmp_path: Path, html_help_class: str
) -> None:
    """The 32-bit per-user registration is the same hijack for WOW64 hosts."""
    plugin = make_plugin(
        HhctrlOcxDll, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_usrclass_only(
        plugin,
        {
            rf"Wow6432Node\CLSID\{html_help_class}\InprocServer32": make_node(
                values={"(Default)": r"C:\Users\alice\AppData\Roaming\evil32.dll"}
            )
        },
    )

    assert _rows(plugin.run()) == [
        (
            rf"HKU\alice\SOFTWARE\Classes\Wow6432Node\CLSID\{html_help_class}"
            r"\InprocServer32",
            r"C:\Users\alice\AppData\Roaming\evil32.dll",
            AccessLevel.USER,
        )
    ]


def test_another_class_of_a_user_yields_no_hhctrl_row(tmp_path: Path) -> None:
    """Another class registered in UsrClass.dat yields no finding."""
    plugin = make_plugin(
        HhctrlOcxDll, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_usrclass_only(
        plugin,
        {
            r"CLSID\{00000000-1111-2222-3333-444444444444}\InprocServer32": make_node(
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
def test_hhctrl_rule_allows_only_the_signed_system_control(
    value: str, signer: str, expected: Severity
) -> None:
    """The stock control is allowed in both system directories when signed."""
    assert _severity("hhctrl_ocx_dll", value, signer) is expected


def test_32_bit_view_of_the_offload_key_is_reported(tmp_path: Path) -> None:
    """The 32-bit cryptographic providers read the key's Wow6432Node copy."""
    plugin = make_plugin(CryptoExpoOffloadDll, tmp_path)
    setup_keys(
        plugin,
        {rf"Wow6432Node\{_OFFLOAD_KEY}": make_node(values={"ExpoOffload": _PAYLOAD})},
    )

    assert _rows(plugin.run()) == [
        (
            rf"HKLM\SOFTWARE\Wow6432Node\{_OFFLOAD_KEY}\ExpoOffload",
            _PAYLOAD,
            AccessLevel.SYSTEM,
        )
    ]


def test_each_oracle_library_is_reported_as_the_file_mtxoci_loads(
    tmp_path: Path,
) -> None:
    """mtxoci.dll joins each name value with the folder its LibPath value names."""
    plugin = make_plugin(MsdtcXaDlls, tmp_path)
    setup_keys(plugin, {_MTXOCI_KEY: make_node(values=_SERVER_2019_MTXOCI_VALUES)})

    assert _rows(plugin.run()) == [
        (rf"{_MTXOCI_PATH}\OracleXaLib", _STOCK_XA_FILE, AccessLevel.SYSTEM),
        (rf"{_MTXOCI_PATH}\OracleSqlLib", _STOCK_SQL_FILE, AccessLevel.SYSTEM),
        (rf"{_MTXOCI_PATH}\OracleOciLib", _STOCK_OCI_FILE, AccessLevel.SYSTEM),
    ]


def test_planted_folder_value_moves_the_oracle_library_mtxoci_loads(
    tmp_path: Path,
) -> None:
    """A changed OracleOciLibPath makes mtxoci.dll load oci.dll from that folder."""
    plugin = make_plugin(MsdtcXaDlls, tmp_path)
    setup_keys(
        plugin,
        {
            _MTXOCI_KEY: make_node(
                values=_mtxoci_values(OracleOciLibPath=r"C:\Users\Public")
            )
        },
    )

    assert [finding.value for finding in plugin.run()] == [
        _STOCK_XA_FILE,
        _STOCK_SQL_FILE,
        r"C:\Users\Public\oci.dll",
    ]


def test_absent_name_value_falls_back_to_the_name_mtxoci_builds_in(
    tmp_path: Path,
) -> None:
    """Without OracleSqlLib, mtxoci.dll loads SQLLib18.dll from the folder."""
    plugin = make_plugin(MsdtcXaDlls, tmp_path)
    setup_keys(
        plugin, {_MTXOCI_KEY: make_node(values=_mtxoci_values(OracleSqlLib=None))}
    )

    assert [finding.value for finding in plugin.run()] == [
        _STOCK_XA_FILE,
        r"%systemroot%\system32\SQLLib18.dll",
        _STOCK_OCI_FILE,
    ]


@pytest.mark.parametrize(
    ("oci_name", "loaded_name"),
    [
        (b"evil.dll\0junk", "evil.dll"),
        (b"\xe9vil.dll", "\xe9vil.dll"),
        (b"a" * _ORACLE_NAME_BUFFER_SIZE, "a" * _ORACLE_NAME_MAX_BYTES),
        (b"a" * (_ORACLE_NAME_BUFFER_SIZE + 1), "ociw32.dll"),
        (["evil.dll", "other.dll"], "evil.dll"),
        (["a" * (_ORACLE_NAME_BUFFER_SIZE - 1)], "ociw32.dll"),
        ([], ""),
        (0x6C6C642E, ".dll"),
        (-0x7FFFFFD2, "."),
        (stored_data(pyregf.value_types.INTEGER_32BIT_BIG_ENDIAN, b"e\0\0\0"), "e"),
        ("a" * _ORACLE_NAME_MAX_BYTES, "a" * _ORACLE_NAME_MAX_BYTES),
        ("evil.dll\0junk", "evil.dll"),
        ("a" * _ORACLE_NAME_BUFFER_SIZE, "ociw32.dll"),
    ],
    ids=[
        "binary-cut-at-nul",
        "binary-ansi",
        "binary-filling-the-buffer",
        "binary-over-the-buffer",
        "multi-string-first-name",
        "multi-string-over-the-buffer",
        "empty-multi-string",
        "dword-bytes",
        "signed-dword-bytes",
        "big-endian-dword-bytes",
        "string-of-256-characters",
        "string-cut-at-nul",
        "string-of-257-characters",
    ],
)
def test_name_value_is_read_as_the_bytes_mtxoci_buffer_holds(
    tmp_path: Path, oci_name: object, loaded_name: str
) -> None:
    """mtxoci.dll reads any type into 257 bytes and keeps at most 256 of them."""
    plugin = make_plugin(MsdtcXaDlls, tmp_path)
    values = _mtxoci_values(
        OracleXaLibPath="C:",
        OracleSqlLibPath="C:",
        OracleOciLibPath="C:",
        OracleOciLib=oci_name,
    )
    setup_keys(plugin, {_MTXOCI_KEY: make_node(values=values)})

    assert plugin.run()[-1].value == rf"C:\{loaded_name}"


@pytest.mark.parametrize(
    ("joined_length", "row_count"),
    [
        (_ORACLE_LIBRARY_PATH_MAX, 3),
        (_ORACLE_LIBRARY_PATH_MAX + 1, 0),
    ],
    ids=["joined-260-characters", "joined-261-characters"],
)
def test_joined_path_over_260_characters_stops_every_oracle_load(
    tmp_path: Path, joined_length: int, row_count: int
) -> None:
    """mtxoci.dll loads none of the DLLs when a folder and name join past 260."""
    plugin = make_plugin(MsdtcXaDlls, tmp_path)
    oci_name = "a" * (joined_length - len("C:\\Oracle\\"))
    values = _mtxoci_values(OracleOciLibPath=r"C:\Oracle", OracleOciLib=oci_name)
    setup_keys(plugin, {_MTXOCI_KEY: make_node(values=values)})

    findings = plugin.run()

    assert len(findings) == row_count
    assert all(len(finding.value) == joined_length for finding in findings[2:])


def test_stock_folder_with_a_256_character_name_stops_every_oracle_load(
    tmp_path: Path,
) -> None:
    """A 256-character OracleOciLib joins %systemroot%\\system32 past 260 characters."""
    plugin = make_plugin(MsdtcXaDlls, tmp_path)
    oci_name = "a" * _ORACLE_NAME_MAX_BYTES
    setup_keys(
        plugin, {_MTXOCI_KEY: make_node(values=_mtxoci_values(OracleOciLib=oci_name))}
    )

    assert plugin.run() == []


@pytest.mark.parametrize("xa_folder", [None, 1], ids=["absent", "dword"])
def test_folder_value_without_a_string_stops_every_oracle_load(
    tmp_path: Path, xa_folder: object
) -> None:
    """mtxoci.dll loads none of the DLLs when a LibPath value holds no string."""
    plugin = make_plugin(MsdtcXaDlls, tmp_path)
    setup_keys(
        plugin,
        {_MTXOCI_KEY: make_node(values=_mtxoci_values(OracleXaLibPath=xa_folder))},
    )

    assert plugin.run() == []


def test_32_bit_view_of_mtxoci_is_reported(tmp_path: Path) -> None:
    """The 32-bit mtxoci.dll reads the key's Wow6432Node copy."""
    plugin = make_plugin(MsdtcXaDlls, tmp_path)
    setup_keys(
        plugin,
        {rf"Wow6432Node\{_MTXOCI_KEY}": make_node(values=_SERVER_2019_MTXOCI_VALUES)},
    )

    assert [finding.path for finding in plugin.run()] == [
        rf"HKLM\SOFTWARE\Wow6432Node\{_MTXOCI_KEY}\OracleXaLib",
        rf"HKLM\SOFTWARE\Wow6432Node\{_MTXOCI_KEY}\OracleSqlLib",
        rf"HKLM\SOFTWARE\Wow6432Node\{_MTXOCI_KEY}\OracleOciLib",
    ]


@pytest.mark.parametrize(
    ("value", "signer", "expected"),
    [
        (_STOCK_XA_FILE, "Oracle America, Inc.", Severity.INFO),
        (_STOCK_SQL_FILE, "Oracle America, Inc.", Severity.INFO),
        (_STOCK_OCI_FILE, "Oracle America, Inc.", Severity.INFO),
        (_STOCK_XA_FILE, "", Severity.LOW),
        (_STOCK_OCI_FILE, "", Severity.LOW),
        (_STOCK_OCI_FILE, "Contoso Ltd", Severity.LOW),
        (r"C:\ProgramData\oci.dll", "Oracle America, Inc.", Severity.MEDIUM),
    ],
    ids=[
        "oracle-signed-xa",
        "oracle-signed-sql",
        "oracle-signed-oci",
        "absent-xa",
        "absent-or-unsigned-oci",
        "default-name-signed-by-another",
        "default-name-elsewhere",
    ],
)
def test_msdtc_rule_allows_only_an_oracle_signed_default(
    value: str, signer: str, expected: Severity
) -> None:
    """Windows ships none of the three DLLs, so only an Oracle-signed one rates INFO."""
    assert _severity("msdtc_xa_dll", value, signer) is expected


def test_diagtrack_session_key_of_server_2019_is_reported(tmp_path: Path) -> None:
    """Windows Server 2019 keeps the session under AutoLogger-Diagtrack-Listener."""
    plugin = make_plugin(DiagTrackListenerTraceFile, tmp_path)
    setup_keys(
        plugin,
        {
            rf"{_AUTOLOGGER_KEY}\{_SERVER_2019_DIAGTRACK_SESSION}": make_node(
                values={"FileName": _SERVER_2019_TRACE_FILE, "Start": 1}
            )
        },
    )

    assert _rows(plugin.run()) == [
        (
            rf"HKLM\SYSTEM\{_AUTOLOGGER_KEY}\{_SERVER_2019_DIAGTRACK_SESSION}"
            r"\FileName",
            _SERVER_2019_TRACE_FILE,
            AccessLevel.SYSTEM,
        )
    ]


def test_diagtrack_rule_allows_the_stock_trace_log_of_server_2019() -> None:
    """The trace log the Server 2019 session writes by default rates INFO."""
    assert (
        _severity("diagtrack_listener_dll", _SERVER_2019_TRACE_FILE, "")
        is Severity.INFO
    )


def test_each_dll_the_known_managed_debugging_key_lists_is_reported(
    tmp_path: Path,
) -> None:
    """Each value name is a DLL path and a row; the DWORD 0 it holds is left out."""
    plugin = make_plugin(KnownManagedDebuggingDlls, tmp_path)
    setup_keys(
        plugin,
        {
            _KNOWN_MANAGED_DEBUGGING_KEY: make_node(
                values={_STOCK_DATA_ACCESS_DLL: 0, _PAYLOAD: 0}
            )
        },
    )

    assert _rows(plugin.run()) == [
        (
            rf"{_KNOWN_MANAGED_DEBUGGING_PATH}\{_STOCK_DATA_ACCESS_DLL}",
            _STOCK_DATA_ACCESS_DLL,
            AccessLevel.SYSTEM,
        ),
        (
            rf"{_KNOWN_MANAGED_DEBUGGING_PATH}\{_PAYLOAD}",
            _PAYLOAD,
            AccessLevel.SYSTEM,
        ),
    ]


def test_32_bit_known_managed_debugging_dlls_are_reported(tmp_path: Path) -> None:
    """The 32-bit dbgcore.dll reads the key's Wow6432Node copy."""
    plugin = make_plugin(KnownManagedDebuggingDlls, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Wow6432Node\{_KNOWN_MANAGED_DEBUGGING_KEY}": make_node(
                values={_PAYLOAD: 0}
            )
        },
    )

    assert _rows(plugin.run()) == [
        (
            rf"HKLM\SOFTWARE\Wow6432Node\{_KNOWN_MANAGED_DEBUGGING_KEY}\{_PAYLOAD}",
            _PAYLOAD,
            AccessLevel.SYSTEM,
        )
    ]


def test_net_framework_value_named_known_managed_debugging_dlls_yields_no_row(
    tmp_path: Path,
) -> None:
    """A KnownManagedDebuggingDlls value of the .NETFramework key is left out."""
    plugin = make_plugin(KnownManagedDebuggingDlls, tmp_path)
    setup_keys(
        plugin,
        {
            r"Microsoft\.NETFramework": make_node(
                values={"KnownManagedDebuggingDlls": _PAYLOAD}
            )
        },
    )

    assert plugin.run() == []


@pytest.mark.parametrize(
    ("value", "signer", "expected"),
    [
        (_STOCK_DATA_ACCESS_DLL, "Microsoft Windows", Severity.INFO),
        (
            r"C:\Windows\Microsoft.NET\Framework\v2.0.50727\mscordacwks.dll",
            "Microsoft Windows",
            Severity.INFO,
        ),
        (r"C:\Windows\System32\mrt_map.dll", "Microsoft Windows", Severity.INFO),
        (r"C:\Windows\SysWOW64\mrt_map.dll", "Microsoft Windows", Severity.INFO),
        (
            r"C:\Program Files\dotnet\shared\Microsoft.NETCore.App\8.0.11"
            r"\mscordaccore.dll",
            "Microsoft Corporation",
            Severity.INFO,
        ),
        (_NET_CORE_DATA_ACCESS_DLL, _NET_DATA_ACCESS_SIGNER, Severity.INFO),
        (_STOCK_DATA_ACCESS_DLL, _NET_DATA_ACCESS_SIGNER, Severity.INFO),
        (
            r"C:\Windows\System32\mscordacwks.dll",
            _NET_DATA_ACCESS_SIGNER,
            Severity.LOW,
        ),
        (_STOCK_DATA_ACCESS_DLL, "", Severity.LOW),
        (_NET_CORE_DATA_ACCESS_DLL, "", Severity.LOW),
        (r"C:\ProgramData\mscordacwks.dll", "Microsoft Windows", Severity.MEDIUM),
        (r"C:\ProgramData\mscordacwks.dll", _NET_DATA_ACCESS_SIGNER, Severity.MEDIUM),
        (_PAYLOAD, "Microsoft Windows", Severity.MEDIUM),
    ],
    ids=[
        "framework64-data-access",
        "framework-data-access",
        "system32-mrt-map",
        "syswow64-mrt-map",
        "net-core-data-access",
        "net-core-data-access-signed-by-net",
        "framework64-data-access-signed-by-net",
        "system32-data-access-signed-by-net",
        "unsigned-data-access",
        "unsigned-net-core-data-access",
        "data-access-name-elsewhere",
        "net-signed-data-access-elsewhere",
        "unknown-dll",
    ],
)
def test_known_managed_debugging_rule_allows_signed_runtime_data_access_dlls(
    value: str, signer: str, expected: Severity
) -> None:
    """A runtime folder's data access DLL rates INFO signed by Microsoft or .NET."""
    assert _severity("known_managed_debugging_dlls", value, signer) is expected


def test_minidump_auxiliary_dll_is_the_value_and_the_trigger_ends_the_path(
    tmp_path: Path,
) -> None:
    """The data is the DLL dbgcore.dll loads; the signed trigger names the row."""
    plugin = make_plugin(MiniDumpAuxiliaryDlls, tmp_path)
    setup_keys(
        plugin,
        {_MINIDUMP_KEY: make_node(values={_MINIDUMP_TRIGGER: _DUMP_PAYLOAD})},
    )

    assert _rows(plugin.run()) == [
        (rf"{_MINIDUMP_PATH}\{_MINIDUMP_TRIGGER}", _DUMP_PAYLOAD, AccessLevel.SYSTEM)
    ]


def test_32_bit_minidump_auxiliary_dll_is_reported(tmp_path: Path) -> None:
    """The 32-bit dbgcore.dll reads the auxiliary DLLs of the Wow6432Node copy."""
    plugin = make_plugin(MiniDumpAuxiliaryDlls, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Wow6432Node\{_MINIDUMP_KEY}": make_node(
                values={_MINIDUMP_TRIGGER: _DUMP_PAYLOAD}
            )
        },
    )

    assert _rows(plugin.run()) == [
        (
            rf"HKLM\SOFTWARE\Wow6432Node\{_MINIDUMP_KEY}\{_MINIDUMP_TRIGGER}",
            _DUMP_PAYLOAD,
            AccessLevel.SYSTEM,
        )
    ]


def test_minidump_entry_naming_no_auxiliary_dll_stays_quiet(tmp_path: Path) -> None:
    """An entry with blank data loads nothing and yields no finding."""
    plugin = make_plugin(MiniDumpAuxiliaryDlls, tmp_path)
    setup_keys(plugin, {_MINIDUMP_KEY: make_node(values={_MINIDUMP_TRIGGER: "  "})})

    assert plugin.run() == []


def test_unnamed_minidump_value_is_reported_under_the_key_itself(
    tmp_path: Path,
) -> None:
    """A DLL stored without a trigger name is still shown, at the key's path."""
    plugin = make_plugin(MiniDumpAuxiliaryDlls, tmp_path)
    setup_keys(plugin, {_MINIDUMP_KEY: make_node(values={"(Default)": _DUMP_PAYLOAD})})

    assert _rows(plugin.run()) == [(_MINIDUMP_PATH, _DUMP_PAYLOAD, AccessLevel.SYSTEM)]


def test_value_of_the_parent_current_version_key_yields_no_minidump_row(
    tmp_path: Path,
) -> None:
    """A value set on the parent CurrentVersion key yields no finding."""
    plugin = make_plugin(MiniDumpAuxiliaryDlls, tmp_path)
    setup_keys(
        plugin,
        {_CURRENT_VERSION_KEY: make_node(values={_MINIDUMP_TRIGGER: _DUMP_PAYLOAD})},
    )

    assert plugin.run() == []


@pytest.mark.parametrize(
    ("value", "signer", "expected"),
    [
        (r"C:\Windows\System32\Chakradiag.dll", "Microsoft", Severity.INFO),
        (r"C:\Windows\System32\Chakradiag.dll", "", Severity.LOW),
        (r"C:\Users\Public\Chakradiag.dll", "Microsoft", Severity.MEDIUM),
        (_NET_CORE_DATA_ACCESS_DLL, _NET_DATA_ACCESS_SIGNER, Severity.INFO),
        (_STOCK_DATA_ACCESS_DLL, _NET_DATA_ACCESS_SIGNER, Severity.INFO),
        (_NET_CORE_DATA_ACCESS_DLL, "", Severity.LOW),
        (
            r"C:\Windows\System32\Chakradiag.dll",
            _NET_DATA_ACCESS_SIGNER,
            Severity.LOW,
        ),
        (r"C:\Users\Public\mscordaccore.dll", _NET_DATA_ACCESS_SIGNER, Severity.MEDIUM),
    ],
    ids=[
        "signed-default",
        "unsigned-default",
        "default-name-elsewhere",
        "net-core-data-access-signed-by-net",
        "framework64-data-access-signed-by-net",
        "unsigned-net-core-data-access",
        "system32-companion-signed-by-net",
        "net-signed-data-access-elsewhere",
    ],
)
def test_minidump_rule_allows_only_a_signed_runtime_companion(
    value: str, signer: str, expected: Severity
) -> None:
    """A stock auxiliary DLL is allowed beside its runtime, signed by its vendor."""
    assert _severity("minidump_auxiliary_dlls", value, signer) is expected


def test_both_provider_values_of_a_mail_client_are_reported(tmp_path: Path) -> None:
    """DLLPathEx and the legacy DLLPath each name a DLL the MAPI stub loads."""
    client = make_node(
        values={
            "DLLPath": r"C:\ProgramData\legacy.dll",
            "DLLPathEx": _PAYLOAD,
            "LocalizedString": "@mapi32.dll,-203",
        }
    )
    plugin = make_plugin(Mapi32Dlls, tmp_path)
    setup_keys(
        plugin,
        {_MAIL_CLIENTS_KEY: make_node(children={"Microsoft Outlook": client})},
    )

    assert _rows(plugin.run()) == [
        (
            rf"HKLM\SOFTWARE\{_MAIL_CLIENTS_KEY}\Microsoft Outlook\DLLPathEx",
            _PAYLOAD,
            AccessLevel.SYSTEM,
        ),
        (
            rf"HKLM\SOFTWARE\{_MAIL_CLIENTS_KEY}\Microsoft Outlook\DLLPath",
            r"C:\ProgramData\legacy.dll",
            AccessLevel.SYSTEM,
        ),
    ]


def test_wow6432node_mail_client_yields_no_row(tmp_path: Path) -> None:
    """Clients is shared under WOW64, so a provider under Wow6432Node is left out."""
    client = make_node(values={"DLLPathEx": _PAYLOAD})
    plugin = make_plugin(Mapi32Dlls, tmp_path)
    setup_keys(
        plugin,
        {rf"Wow6432Node\{_MAIL_CLIENTS_KEY}": make_node(children={"Hotmail": client})},
    )

    assert plugin.run() == []


def test_provider_value_on_the_clients_mail_key_itself_stays_quiet(
    tmp_path: Path,
) -> None:
    """Clients\\Mail itself registers no provider, so a value there is ignored."""
    plugin = make_plugin(Mapi32Dlls, tmp_path)
    setup_keys(plugin, {_MAIL_CLIENTS_KEY: make_node(values={"DLLPath": _PAYLOAD})})

    assert plugin.run() == []


def test_mail_client_without_a_provider_dll_stays_quiet(tmp_path: Path) -> None:
    """A mail client registering no MAPI provider loads nothing and yields no row."""
    client = make_node(values={"LocalizedString": "@hmmapi.dll,-203"})
    plugin = make_plugin(Mapi32Dlls, tmp_path)
    setup_keys(plugin, {_MAIL_CLIENTS_KEY: make_node(children={"Hotmail": client})})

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
def test_mapi_rule_allows_the_signed_default_hotmail_provider(value: str) -> None:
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
def test_mapi_rule_is_anchored_to_program_files(value: str) -> None:
    """A signed hmmapi.dll outside Program Files stays MEDIUM."""
    assert _severity("mapi32_dll_path", value, "Microsoft") is Severity.MEDIUM


def test_dll_of_every_group_policy_extension_is_reported(tmp_path: Path) -> None:
    """The DllName under a GUID subkey is loaded at every policy refresh."""
    planted = make_node(values={"DllName": _PAYLOAD})
    unnamed = make_node(values={"DisplayName": "No DLL"})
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
            _PAYLOAD,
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
def test_group_policy_rule_allows_only_signed_built_in_extensions(
    value: str, signer: str, expected: Severity
) -> None:
    """A built-in extension is allowed by bare name or in System32, when signed."""
    assert _severity("gp_extension_dlls", value, signer) is expected


def test_namespace_providers_of_both_catalogs_are_reported(tmp_path: Path) -> None:
    """Catalog_Entries serves 32-bit processes and Catalog_Entries64 the rest."""
    entry = make_node(
        values={"LibraryPath": _PAYLOAD, "DisplayString": "Evil provider"}
    )
    plugin = make_plugin(WinsockNamespaceProviderDlls, tmp_path)
    setup_keys(
        plugin,
        {
            rf"{_WINSOCK_NAMESPACE_KEY}\Catalog_Entries": make_node(
                children={_CATALOG_ENTRY: entry}
            ),
            rf"{_WINSOCK_NAMESPACE_KEY}\Catalog_Entries64": make_node(
                children={_CATALOG_ENTRY: entry}
            ),
        },
    )

    assert _rows(plugin.run()) == [
        (
            rf"{_WINSOCK_NAMESPACE_PATH}\Catalog_Entries\{_CATALOG_ENTRY}\LibraryPath",
            _PAYLOAD,
            AccessLevel.SYSTEM,
        ),
        (
            rf"{_WINSOCK_NAMESPACE_PATH}\Catalog_Entries64\{_CATALOG_ENTRY}"
            r"\LibraryPath",
            _PAYLOAD,
            AccessLevel.SYSTEM,
        ),
    ]


def test_protocol_catalog_beside_the_namespace_catalogs_stays_quiet(
    tmp_path: Path,
) -> None:
    """An entry in the transport provider catalog beside it yields no finding."""
    entry = make_node(values={"LibraryPath": _PAYLOAD})
    plugin = make_plugin(WinsockNamespaceProviderDlls, tmp_path)
    setup_keys(
        plugin,
        {
            rf"{_WINSOCK_PARAMETERS_KEY}\Protocol_Catalog9"
            r"\Catalog_Entries64": make_node(children={"000000000001": entry})
        },
    )

    assert plugin.run() == []


@pytest.mark.parametrize(
    ("value", "signer", "expected"),
    [
        (r"%SystemRoot%\System32\mswsock.dll", "Microsoft Windows", Severity.INFO),
        (r"%SystemRoot%\system32\NLAapi.dll", "Microsoft Windows", Severity.INFO),
        (r"%SystemRoot%\System32\mswsock.dll", "", Severity.LOW),
        (r"%SystemRoot%\system32\NLAapi.dll", "", Severity.LOW),
        (_PAYLOAD, "Microsoft Windows", Severity.MEDIUM),
    ],
    ids=[
        "signed-default",
        "signed-server-2019-nlaapi",
        "unsigned-default",
        "server-2019-nlaapi-file-absent",
        "unknown-provider",
    ],
)
def test_winsock_rule_allows_only_signed_default_providers(
    value: str, signer: str, expected: Severity
) -> None:
    """A stock namespace provider is allowed by name, and only when signed."""
    assert _severity("winsock_auto_proxy", value, signer) is expected
