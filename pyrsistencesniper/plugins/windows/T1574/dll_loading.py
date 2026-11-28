"""T1574.001 checks of the registry values naming a file one Windows component uses."""

from __future__ import annotations

from typing import NamedTuple

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget
from pyrsistencesniper.windows.registry import RegistryNode

_CURRENT_VERSION_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
_WINSOCK_PARAMETERS_KEY = r"SYSTEM\{controlset}\Services\WinSock2\Parameters"

_HH_EXE_CLASS = "{52A2AAAE-085D-4187-97EA-8C30DB990436}"
_HHCTRL_OBJECT_CLASS = "{adb880a6-d8ff-11cf-9377-00aa003b7a11}"

_MTXOCI_KEY = r"Microsoft\MSDTC\MTxOCI"
_ORACLE_NAME_BUFFER_SIZE = 0x101
_ORACLE_NAME_MAX_BYTES = _ORACLE_NAME_BUFFER_SIZE - 1
_ORACLE_LIBRARY_PATH_MAX = 260
_DWORD_SIZE = 4


class _OracleLibrary(NamedTuple):
    """An MTxOCI Oracle client DLL: its name value, folder value and fallback name."""

    name_value: str
    folder_value: str
    fallback_name: str


_ORACLE_LIBRARIES: tuple[_OracleLibrary, ...] = (
    _OracleLibrary("OracleXaLib", "OracleXaLibPath", "xa73.dll"),
    _OracleLibrary("OracleSqlLib", "OracleSqlLibPath", "SQLLib18.dll"),
    _OracleLibrary("OracleOciLib", "OracleOciLibPath", "ociw32.dll"),
)


def _oracle_file_name(name_data: object) -> str | None:
    """Return the name mtxoci.dll keeps of a 257-byte read, None for a failed read."""
    if isinstance(name_data, int):
        name_data = name_data.to_bytes(_DWORD_SIZE, "little", signed=name_data < 0)
    if isinstance(name_data, bytes):
        if len(name_data) > _ORACLE_NAME_BUFFER_SIZE:
            return None
        kept_bytes = name_data[:_ORACLE_NAME_MAX_BYTES]
        name_bytes = kept_bytes.split(b"\0", 1)[0]
        return name_bytes.decode("cp1252", errors="replace")
    if isinstance(name_data, list):
        names = [str(name) for name in name_data]
        terminated = "\0".join([*names, "", ""])
        if len(terminated) > _ORACLE_NAME_BUFFER_SIZE:
            return None
        return names[0] if names else ""
    if isinstance(name_data, str) and len(name_data) < _ORACLE_NAME_BUFFER_SIZE:
        return name_data.split("\0", 1)[0]
    return None


def _oracle_library_files(mtxoci: RegistryNode) -> list[tuple[str, str]]:
    """Return the file mtxoci.dll loads per name value, none if folder or join fails."""
    library_files: list[tuple[str, str]] = []
    for library in _ORACLE_LIBRARIES:
        folder = mtxoci.get(library.folder_value)
        if not isinstance(folder, str):
            return []
        file_name = _oracle_file_name(mtxoci.get(library.name_value))
        if file_name is None:
            file_name = library.fallback_name
        library_file = f"{folder}\\{file_name}"
        if len(library_file) > _ORACLE_LIBRARY_PATH_MAX:
            return []
        library_files.append((library.name_value, library_file))
    return library_files


@register_plugin
class NldpDll(WindowsPlugin):
    """Reports the DllOverridePath value of the NlsData key."""

    definition = CheckDefinition(
        id="nldp_dll",
        technique="NLDP DLL Override",
        mitre_id="T1574.001",
        description=(
            "The NlsData DllOverridePath value names a custom DLL the natural language "
            "processing subsystem loads."
        ),
        targets=(
            RegistryTarget(
                path=rf"{_CURRENT_VERSION_KEY}\NlsData",
                values="DllOverridePath",
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class ChmHelperDll(WindowsPlugin):
    """Reports the location value of each user's HtmlHelp Author key."""

    definition = CheckDefinition(
        id="chm_helper_dll",
        technique="CHM Helper DLL",
        mitre_id="T1574.001",
        description=(
            "The location value of a user's HtmlHelp Author key names a DLL that "
            "hhctrl.ocx, the HTML Help control, loads into that user's HTML Help "
            "viewer when a compiled HTML help (.chm) file is opened."
        ),
        targets=(
            RegistryTarget(
                path=r"Software\Microsoft\HtmlHelp Author",
                values="location",
                scope=HiveScope.HKU,
            ),
        ),
    )


@register_plugin
class HhctrlOcxDll(WindowsPlugin):
    """Reports the InprocServer32 of both HHCtrl classes, machine and per user."""

    definition = CheckDefinition(
        id="hhctrl_ocx_dll",
        technique="hhctrl.ocx DLL Override",
        mitre_id="T1574.001",
        description=(
            f"hh.exe loads the InprocServer32 DLL of the HHCtrl class {_HH_EXE_CLASS} "
            "to open every compiled HTML help (.chm) file, and a help page embedding "
            f"the HHCtrl ActiveX control loads that of {_HHCTRL_OBJECT_CLASS}."
        ),
        targets=tuple(
            RegistryTarget(
                path=rf"SOFTWARE\Classes\CLSID\{html_help_class}\InprocServer32",
                values="(Default)",
                scope=HiveScope.BOTH,
                include_wow64=True,
            )
            for html_help_class in (_HH_EXE_CLASS, _HHCTRL_OBJECT_CLASS)
        ),
    )


@register_plugin
class AutodialDll(WindowsPlugin):
    """Reports the AutodialDLL value of the WinSock2 service parameters."""

    definition = CheckDefinition(
        id="autodial_dll",
        technique="AutodialDLL Override",
        mitre_id="T1574.001",
        description=(
            "The AutodialDLL value names a DLL the WinSock auto-dial feature loads "
            "into any process that uses WinSock."
        ),
        targets=(
            RegistryTarget(
                path=_WINSOCK_PARAMETERS_KEY,
                values="AutodialDLL",
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class LsaExtensionDlls(WindowsPlugin):
    """Reports each DLL the LsaSrv Extensions value lists."""

    definition = CheckDefinition(
        id="lsa_extensions",
        technique="LSA Extensions DLL",
        mitre_id="T1574.001",
        description=(
            "LSA Extensions are DLLs the Local Security Authority loads into lsass.exe "
            "during system startup."
        ),
        targets=(
            RegistryTarget(
                path=r"SYSTEM\{controlset}\Control\LsaExtensionConfig\LsaSrv",
                values="Extensions",
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class ServerLevelPluginDll(WindowsPlugin):
    """Reports the ServerLevelPluginDll value of the DNS server service."""

    definition = CheckDefinition(
        id="server_level_plugin_dll",
        technique="DNS Server Level Plugin DLL",
        mitre_id="T1574.001",
        description=(
            "The DNS Server ServerLevelPluginDll value names a DLL the DNS service "
            "loads at startup, as SYSTEM, typically on a domain controller."
        ),
        targets=(
            RegistryTarget(
                path=r"SYSTEM\{controlset}\Services\DNS\Parameters",
                values="ServerLevelPluginDll",
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class CryptoExpoOffloadDll(WindowsPlugin):
    """Reports the ExpoOffload value of the Cryptography Offload key, in both views."""

    definition = CheckDefinition(
        id="crypto_expo_offload",
        technique="Crypto ExpoOffload DLL",
        mitre_id="T1574.001",
        description=(
            "The ExpoOffload value names a DLL the Microsoft RSA and DSS cryptographic "
            "providers load to offload modular exponentiation. A 32-bit process reads "
            "the key's Wow6432Node copy."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Cryptography\Offload",
                values="ExpoOffload",
                scope=HiveScope.HKLM,
                include_wow64=True,
            ),
        ),
    )


@register_plugin
class Direct3dDll(WindowsPlugin):
    """Reports the SoftwareRasterizer value of the Direct3D Drivers key."""

    definition = CheckDefinition(
        id="direct3d_dll",
        technique="Direct3D Software Rasterizer DLL",
        mitre_id="T1574.001",
        description=(
            "The Direct3D SoftwareRasterizer value names the DLL loaded as the "
            "software rasterizer by any process that initializes Direct3D."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Direct3D\Drivers",
                values="SoftwareRasterizer",
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class MsdtcXaDlls(WindowsPlugin):
    """Reports the Oracle XA, SQL and OCI DLLs mtxoci.dll loads, in both views."""

    definition = CheckDefinition(
        id="msdtc_xa_dll",
        technique="MSDTC XA DLL",
        mitre_id="T1574.001",
        description=(
            "mtxoci.dll loads the Oracle client DLLs that the MTxOCI key's "
            "OracleXaLib, OracleSqlLib and OracleOciLib values name, each from the "
            "folder of its LibPath value, into the MSDTC service, which runs as "
            "Network Service by default, and into each process using Oracle in a "
            "distributed transaction. Windows ships none of the default files. A "
            "32-bit process reads the key's Wow6432Node copy."
        ),
    )

    def run(self) -> list[Finding]:
        """Report the file mtxoci.dll loads for each Oracle name value, in each view."""
        findings: list[Finding] = []
        for view_key in (_MTXOCI_KEY, rf"Wow6432Node\{_MTXOCI_KEY}"):
            mtxoci = self.context.machine_key("SOFTWARE", view_key)
            if mtxoci is None:
                continue
            findings.extend(
                self.make_finding(
                    path=rf"HKLM\SOFTWARE\{view_key}\{name_value}",
                    value=library_file,
                    access=AccessLevel.SYSTEM,
                )
                for name_value, library_file in _oracle_library_files(mtxoci)
            )
        return findings


@register_plugin
class DiagTrackListenerTraceFile(WindowsPlugin):
    """Reports the trace file the DiagTrack-Listener Autologger session writes."""

    definition = CheckDefinition(
        id="diagtrack_listener_dll",
        technique="DiagTrack Listener Trace File",
        mitre_id="T1574.001",
        description=(
            "The DiagTrack-Listener Autologger FileName value names the file the "
            "boot-time telemetry trace session writes its events to, as SYSTEM. It is "
            "a trace log: a changed value redirects that write and loads no code."
        ),
        targets=tuple(
            RegistryTarget(
                path=rf"SYSTEM\{{controlset}}\Control\WMI\Autologger\{session}",
                values="FileName",
                scope=HiveScope.HKLM,
            )
            for session in ("DiagTrack-Listener", "AutoLogger-Diagtrack-Listener")
        ),
    )


@register_plugin
class RdpTestDvcPluginDll(WindowsPlugin):
    """Reports the TestDVCPlugin value of the Terminal Server Client key."""

    definition = CheckDefinition(
        id="rdp_test_dvc_plugin",
        technique="RDP TestDVCPlugin DLL",
        mitre_id="T1574.001",
        description=(
            "The TestDVCPlugin value names a DLL the RDP client loads for Dynamic "
            "Virtual Channel testing."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Terminal Server Client",
                values="TestDVCPlugin",
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class SearchIndexerDll(WindowsPlugin):
    """Reports the DllPath value of the Windows Search key."""

    definition = CheckDefinition(
        id="search_indexer_dll",
        technique="Search Indexer DLL Override",
        mitre_id="T1574.001",
        description=(
            "The Windows Search DllPath value names a DLL the search indexer loads "
            "during indexing, as SYSTEM."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Windows Search",
                values="DllPath",
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class KnownManagedDebuggingDlls(WindowsPlugin):
    """Reports each DLL the KnownManagedDebuggingDlls key lists, in both views."""

    definition = CheckDefinition(
        id="known_managed_debugging_dlls",
        technique="Known Managed Debugging DLLs",
        mitre_id="T1574.001",
        description=(
            "Each value name of the KnownManagedDebuggingDlls key is a .NET data "
            "access DLL that dbgcore.dll and dbgeng.dll trust to load into a process "
            "dumping or debugging managed code, such as Windows Error Reporting after "
            "a crash. A 32-bit process reads the key's Wow6432Node copy."
        ),
        targets=(
            RegistryTarget(
                path=rf"{_CURRENT_VERSION_KEY}\KnownManagedDebuggingDlls",
                scope=HiveScope.HKLM,
                include_wow64=True,
                report_names=True,
            ),
        ),
    )


@register_plugin
class MiniDumpAuxiliaryDlls(WindowsPlugin):
    """Reports the auxiliary DLL of every MiniDumpAuxiliaryDlls trigger, both views."""

    definition = CheckDefinition(
        id="minidump_auxiliary_dlls",
        technique="MiniDump Auxiliary DLLs",
        mitre_id="T1574.001",
        description=(
            "Each MiniDumpAuxiliaryDlls value pairs a trigger module, the value name "
            "that ends the reported path, with the auxiliary DLL that dbgcore.dll "
            "loads into any process writing a dump of a process holding that module, "
            "such as Windows Error Reporting after a crash. A 32-bit process reads the "
            "key's Wow6432Node copy."
        ),
        targets=(
            RegistryTarget(
                path=rf"{_CURRENT_VERSION_KEY}\MiniDumpAuxiliaryDlls",
                scope=HiveScope.HKLM,
                include_wow64=True,
            ),
        ),
    )


@register_plugin
class Mapi32Dlls(WindowsPlugin):
    """Reports the DLLPathEx and DLLPath of every mail client."""

    definition = CheckDefinition(
        id="mapi32_dll_path",
        technique="MAPI32 DLL Path Override",
        mitre_id="T1574.001",
        description=(
            "Every mail client registers its MAPI provider in a subkey of "
            "Clients\\Mail, where DLLPathEx (or the legacy DLLPath) names the DLL "
            "loaded by every process that initializes MAPI with that client, such as "
            "Outlook or any application that sends mail."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Clients\Mail",
                values=("DLLPathEx", "DLLPath"),
                scope=HiveScope.HKLM,
                recurse=True,
            ),
        ),
    )


@register_plugin
class GpExtensionDlls(WindowsPlugin):
    """Reports the DllName of every Group Policy extension."""

    definition = CheckDefinition(
        id="gp_extension_dlls",
        technique="Group Policy Extension DLLs",
        mitre_id="T1574.001",
        description=(
            "Group Policy extension DLLs are loaded by the Group Policy engine at "
            "every policy refresh, as SYSTEM."
        ),
        targets=(
            RegistryTarget(
                path=rf"{_CURRENT_VERSION_KEY}\Winlogon\GPExtensions",
                values="DllName",
                scope=HiveScope.HKLM,
                recurse=True,
            ),
        ),
    )


@register_plugin
class WinsockNamespaceProviderDlls(WindowsPlugin):
    """Reports the LibraryPath of every Winsock namespace provider, both catalogs."""

    definition = CheckDefinition(
        id="winsock_auto_proxy",
        technique="Winsock Namespace Provider DLL",
        mitre_id="T1574.001",
        description=(
            "Winsock NameSpace_Catalog5 provider DLLs, in the 32-bit and the 64-bit "
            "catalog, are loaded for name resolution into any process that uses the "
            "network."
        ),
        targets=tuple(
            RegistryTarget(
                path=rf"{_WINSOCK_PARAMETERS_KEY}\NameSpace_Catalog5\{catalog}",
                values="LibraryPath",
                scope=HiveScope.HKLM,
                recurse=True,
            )
            for catalog in ("Catalog_Entries", "Catalog_Entries64")
        ),
    )
