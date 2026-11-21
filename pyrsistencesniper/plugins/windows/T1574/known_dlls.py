"""Checks for the KnownDLLs list and the settings that weaken the DLL search order."""

from __future__ import annotations

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget

_SESSION_MANAGER_KEY = r"Control\Session Manager"
_SEARCH_ORDER_FLAGS = ("SafeDllSearchMode", "CWDIllegalInDllSearch")
_FLAG_CLEARED = 0


# Both flags are documented as DWORD values, and only zero weakens the search
# order. Another number hardens it and a value of another type does not set
# the flag, so neither is reported.
def _is_cleared(flag: object) -> bool:
    """Report whether a search-order flag holds the zero that weakens the search."""
    return isinstance(flag, int) and flag == _FLAG_CLEARED


@register_plugin
class KnownDlls(WindowsPlugin):
    """Reports every value of the KnownDLLs key: the DLL names and their directory."""

    definition = CheckDefinition(
        id="known_dlls",
        technique="Known DLLs",
        mitre_id="T1574.001",
        description=(
            "The KnownDLLs key makes Windows load the listed DLLs from System32 for "
            "every process that imports them, and its DllDirectory values name that "
            "directory."
        ),
        targets=(
            RegistryTarget(
                path=r"SYSTEM\{controlset}\Control\Session Manager\KnownDLLs",
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class ExcludeFromKnownDlls(WindowsPlugin):
    """Reports each DLL name ExcludeFromKnownDlls takes out of the KnownDLLs list."""

    definition = CheckDefinition(
        id="exclude_from_known_dlls",
        technique="KnownDLLs Exclusion",
        mitre_id="T1574.001",
        description=(
            "ExcludeFromKnownDlls drops a DLL out of the KnownDLLs section "
            "namespace, so the loader stops mapping the System32 copy and searches "
            "the application directory for it. Every name listed here "
            "is a DLL that search-order hijacking has been re-enabled for. "
            "Windows ships the value empty."
        ),
        targets=(
            RegistryTarget(
                path=r"SYSTEM\{controlset}\Control\Session Manager",
                values="ExcludeFromKnownDlls",
                scope=HiveScope.HKLM,
            ),
        ),
        references=(
            "https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order",
        ),
    )


@register_plugin
class DllSearchMode(WindowsPlugin):
    """Reports SafeDllSearchMode and CWDIllegalInDllSearch when either is set to 0."""

    definition = CheckDefinition(
        id="dll_search_mode",
        technique="DLL Search Order Weakening",
        mitre_id="T1574.001",
        description=(
            "SafeDllSearchMode set to 0 moves the current directory ahead of "
            "System32 in the DLL search order, and CWDIllegalInDllSearch set "
            "to 0 restores the current directory as a search location. Both "
            "are the enabling half of search-order hijacking and leave no "
            "other registry trace. Windows ships neither value set."
        ),
        references=(
            "https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-security",
        ),
    )

    def run(self) -> list[Finding]:
        """Report each search-order flag the Session Manager key sets to zero."""
        session_manager = self.context.control_set_key(_SESSION_MANAGER_KEY)
        if session_manager is None:
            return []
        return [
            self.make_finding(
                path=self.context.control_set_path(
                    f"{_SESSION_MANAGER_KEY}\\{flag_name}"
                ),
                value=str(_FLAG_CLEARED),
                access=AccessLevel.SYSTEM,
            )
            for flag_name in _SEARCH_ORDER_FLAGS
            if _is_cleared(session_manager.get(flag_name))
        ]
