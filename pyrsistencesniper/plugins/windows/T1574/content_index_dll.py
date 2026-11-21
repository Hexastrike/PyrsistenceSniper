"""Check for the DLL override of the NL6 content indexing languages."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget


@register_plugin
class ContentIndexDll(WindowsPlugin):
    """Reports the DLLOverridePath of every ContentIndex language key."""

    definition = CheckDefinition(
        id="content_index_dll",
        technique="NL6 ContentIndex DLL Override",
        mitre_id="T1574",
        description=(
            "DLLOverridePath under a ContentIndex\\Language subkey names a DLL the "
            "Windows Search indexer loads in place of the default NL6 content indexing "
            "DLL. The value is normally absent."
        ),
        targets=(
            RegistryTarget(
                path=r"SYSTEM\{controlset}\Control\ContentIndex\Language",
                values="DLLOverridePath",
                recurse=True,
                scope=HiveScope.HKLM,
            ),
        ),
    )
