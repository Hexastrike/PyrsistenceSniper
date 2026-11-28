"""Check for the CLR profiler values stored in the .NETFramework registry key."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.plugins.windows.T1574.profiler_env_vars import (
    COR_PROFILER_VARIABLES,
)
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget


@register_plugin
class DotNetFrameworkProfiler(WindowsPlugin):
    """Reports the COR_ profiler values of the .NETFramework key, in every view."""

    definition = CheckDefinition(
        id="dotnet_framework_profiler",
        technique=".NET Framework COR_PROFILER Registry Key",
        mitre_id="T1574.012",
        description=(
            "COR_PROFILER, COR_PROFILER_PATH, COR_PROFILER_PATH_32, "
            "COR_PROFILER_PATH_64 and COR_ENABLE_PROFILING in the .NETFramework "
            "registry key make the .NET Framework CLR load a profiler DLL into .NET "
            "Framework processes. The per-user copy of the key needs no administrator "
            "rights."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\.NETFramework",
                values=COR_PROFILER_VARIABLES,
                scope=HiveScope.BOTH,
                include_wow64=True,
            ),
        ),
    )
