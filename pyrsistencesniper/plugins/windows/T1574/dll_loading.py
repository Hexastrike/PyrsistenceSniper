"""T1574.001 checks that only declare the value naming a file one component uses."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget

# A check belongs here when it is filed under T1574.001 and is nothing but the
# registry targets of one Windows component. A family with a subject of its own
# (the KnownDLLs list, the .NET profilers) has its own module, and so has each
# check filed under the parent technique (content_index_dll.py, snmp_extension.py).
#
# A class ends in Dll when its value names one module and in Dlls when the check
# can report several. DiagTrackListenerTraceFile is named for the trace file
# its value holds, although its id says dll.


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
                path=r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\NlsData",
                values="DllOverridePath",
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class ChmHelperDll(WindowsPlugin):
    """Reports the Location value of the HtmlHelp Author key."""

    definition = CheckDefinition(
        id="chm_helper_dll",
        technique="CHM Helper DLL",
        mitre_id="T1574.001",
        description=(
            "The HtmlHelp Author Location value names a DLL loaded when a compiled "
            "HTML help (.chm) file is opened."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\HtmlHelp Author",
                values="Location",
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class HhctrlOcxDll(WindowsPlugin):
    """Reports the InprocServer32 of the hhctrl.ocx class, machine and per user."""

    definition = CheckDefinition(
        id="hhctrl_ocx_dll",
        technique="hhctrl.ocx DLL Override",
        mitre_id="T1574.001",
        description=(
            "The InprocServer32 of the hhctrl.ocx CLSID names the DLL loaded whenever "
            "HTML Help content is rendered."
        ),
        targets=(
            RegistryTarget(
                path=(
                    r"SOFTWARE\Classes\CLSID"
                    r"\{adb880a6-d8ff-11cf-9377-00aa003b7a11}\InprocServer32"
                ),
                values="(Default)",
                scope=HiveScope.BOTH,
                include_wow64=True,
            ),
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
                path=r"SYSTEM\{controlset}\Services\WinSock2\Parameters",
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
    """Reports the ExpoOffload value of the Cryptography Offload key."""

    definition = CheckDefinition(
        id="crypto_expo_offload",
        technique="Crypto ExpoOffload DLL",
        mitre_id="T1574.001",
        description=(
            "The ExpoOffload value names a DLL the cryptography subsystem loads for "
            "exponentiation offloading."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Cryptography\Offload",
                values="ExpoOffload",
                scope=HiveScope.HKLM,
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
    """Reports the OracleXaLib and OracleOciLib values of the MSDTC MTxOCI key."""

    definition = CheckDefinition(
        id="msdtc_xa_dll",
        technique="MSDTC XA DLL",
        mitre_id="T1574.001",
        description=(
            "The OracleXaLib and OracleOciLib values name the XA DLLs the Distributed "
            "Transaction Coordinator loads into the MSDTC service, which runs as "
            "Network Service by default."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\MSDTC\MTxOCI",
                values=("OracleXaLib", "OracleOciLib"),
                scope=HiveScope.HKLM,
            ),
        ),
    )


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
        targets=(
            RegistryTarget(
                path=r"SYSTEM\{controlset}\Control\WMI\Autologger\DiagTrack-Listener",
                values="FileName",
                scope=HiveScope.HKLM,
            ),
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
    """Reports the KnownManagedDebuggingDlls value of the .NETFramework key."""

    definition = CheckDefinition(
        id="known_managed_debugging_dlls",
        technique="Known Managed Debugging DLLs",
        mitre_id="T1574.001",
        description=(
            "KnownManagedDebuggingDlls lists DLLs loaded whenever .NET managed "
            "debugging is started."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\.NETFramework",
                values="KnownManagedDebuggingDlls",
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class MiniDumpAuxiliaryDlls(WindowsPlugin):
    """Reports the auxiliary DLL registered for every MiniDumpAuxiliaryDlls module."""

    definition = CheckDefinition(
        id="minidump_auxiliary_dlls",
        technique="MiniDump Auxiliary DLLs",
        mitre_id="T1574.001",
        description=(
            "Each MiniDumpAuxiliaryDlls value pairs a trigger module, the value name "
            "that ends the reported path, with the auxiliary DLL dbghelp loads into "
            "the dumping process when that module is present. The auxiliary DLL runs "
            "during every crash dump, so registering one here provides code "
            "execution."
        ),
        targets=(
            RegistryTarget(
                path=(
                    r"SOFTWARE\Microsoft\Windows NT"
                    r"\CurrentVersion\MiniDumpAuxiliaryDlls"
                ),
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class Mapi32Dlls(WindowsPlugin):
    """Reports the DLLPathEx and DLLPath of every mail client, in both views."""

    definition = CheckDefinition(
        id="mapi32_dll_path",
        technique="MAPI32 DLL Path Override",
        mitre_id="T1574.001",
        description=(
            "Every mail client registers its MAPI provider in a subkey of "
            "Clients\\Mail, where DLLPathEx (or the legacy DLLPath) names the DLL "
            "loaded by every process that initializes MAPI, such as Outlook or any "
            "application that sends mail."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Clients\Mail",
                values=("DLLPathEx", "DLLPath"),
                scope=HiveScope.HKLM,
                recurse=True,
                include_wow64=True,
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
                path=(
                    r"SOFTWARE\Microsoft\Windows NT"
                    r"\CurrentVersion\Winlogon\GPExtensions"
                ),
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
        targets=(
            RegistryTarget(
                path=(
                    r"SYSTEM\{controlset}\Services\WinSock2\Parameters"
                    r"\NameSpace_Catalog5\Catalog_Entries"
                ),
                values="LibraryPath",
                scope=HiveScope.HKLM,
                recurse=True,
            ),
            RegistryTarget(
                path=(
                    r"SYSTEM\{controlset}\Services\WinSock2\Parameters"
                    r"\NameSpace_Catalog5\Catalog_Entries64"
                ),
                values="LibraryPath",
                scope=HiveScope.HKLM,
                recurse=True,
            ),
        ),
    )
