"""Check for the word breaker and stemmer DLL overrides of the NL6 languages."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget


@register_plugin
class ContentIndexDll(WindowsPlugin):
    """Reports the word breaker and stemmer DLL overrides of every language key."""

    definition = CheckDefinition(
        id="content_index_dll",
        technique="NL6 ContentIndex DLL Override",
        mitre_id="T1574",
        description=(
            "WBDLLPathOverride and StemmerDLLPathOverride under a "
            "ContentIndex\\Language subkey name the word breaker and stemmer DLLs the "
            "Windows Search language components load for that language in place of "
            "the servers its WBreakerClass and StemmerClass register. Both values are "
            "normally absent."
        ),
        targets=(
            RegistryTarget(
                path=r"SYSTEM\{controlset}\Control\ContentIndex\Language",
                values=("WBDLLPathOverride", "StemmerDLLPathOverride"),
                recurse=True,
                scope=HiveScope.HKLM,
            ),
        ),
    )
