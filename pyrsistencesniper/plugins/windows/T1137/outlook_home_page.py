"""Outlook folder home pages: the URL each WebView folder key opens in Outlook."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget
from pyrsistencesniper.windows.office import OFFICE_VERSIONS, USER_OFFICE_ROOT


@register_plugin
class OutlookHomePage(WindowsPlugin):
    """Reports the Home Page URL of every Outlook WebView folder of every user."""

    definition = CheckDefinition(
        id="outlook_home_page",
        technique="Outlook Home Page Attack",
        mitre_id="T1137.004",
        description=(
            "An Outlook folder Home Page URL loads as an embedded web page inside the "
            "folder view and runs arbitrary HTML, JavaScript and ActiveX. The feature "
            "is deprecated and unset in standard deployments."
        ),
        targets=tuple(
            RegistryTarget(
                path=rf"{USER_OFFICE_ROOT}\{version}\Outlook\WebView",
                values="URL",
                scope=HiveScope.HKU,
                recurse=True,
            )
            for version in OFFICE_VERSIONS
        ),
    )
