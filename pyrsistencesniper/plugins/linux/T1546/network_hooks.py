"""Detection for scripts run when a network interface changes state."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition, Finding
from pyrsistencesniper.linux.engine import FileTarget, read_targets
from pyrsistencesniper.linux.files import expand
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin

_ADMIN_AND_PACKAGE_ROOTS = ("/etc", "/usr/lib")
_NETWORK_MANAGER_FOLDERS = tuple(
    f"{root}/NetworkManager/dispatcher.d{stage}"
    for root in _ADMIN_AND_PACKAGE_ROOTS
    for stage in ("", "/pre-up.d", "/pre-down.d", "/no-wait.d")
)
_IFUPDOWN_FOLDERS = tuple(
    f"/etc/network/{stage}.d"
    for stage in ("if-pre-up", "if-up", "if-down", "if-post-down")
)
_NETWORKD_STATES = (
    "carrier",
    "configured",
    "configuring",
    "degraded",
    "degraded-carrier",
    "dormant",
    "enslaved",
    "failed",
    "initialized",
    "linger",
    "missing",
    "no-carrier",
    "off",
    "pending",
    "routable",
    "unmanaged",
)
_NETWORKD_DISPATCHER_FOLDERS = tuple(
    f"{root}/networkd-dispatcher/{state}.d"
    for root in _ADMIN_AND_PACKAGE_ROOTS
    for state in _NETWORKD_STATES
)
_DHCP_FOLDER = "/etc/dhcp"
_DHCLIENT_HOOKS = (
    f"{_DHCP_FOLDER}/dhclient-enter-hooks",
    f"{_DHCP_FOLDER}/dhclient-exit-hooks",
)
_DHCLIENT_HOOK_FOLDERS = tuple(f"{hook}.d" for hook in _DHCLIENT_HOOKS)
_RED_HAT_DHCLIENT_FOLDERS = (f"{_DHCP_FOLDER}/dhclient.d",)
_RED_HAT_DHCLIENT_HOOKS = (
    f"{_DHCP_FOLDER}/dhclient-up-hooks",
    f"{_DHCP_FOLDER}/dhclient-down-hooks",
)
_RED_HAT_INTERFACE_HOOK_PATTERNS = (
    f"{_DHCP_FOLDER}/dhclient-*-up-hooks",
    f"{_DHCP_FOLDER}/dhclient-*-down-hooks",
)
_SUSE_DHCLIENT_HOOKS = (
    "/etc/dhclient-enter-hooks",
    "/etc/dhclient-exit-hooks",
    "/etc/dhclient6-enter-hooks",
    "/etc/dhclient6-exit-hooks",
)
_PPP_FOLDER = "/etc/ppp"
_PPP_EVENTS = ("ip-up", "ip-down", "ipv6-up", "ipv6-down")
_PPPD_SCRIPTS = tuple(
    f"{_PPP_FOLDER}/{name}"
    for name in (
        "auth-up",
        "auth-down",
        "ip-pre-up",
        *_PPP_EVENTS,
        "net-init",
        "net-pre-up",
        "net-down",
    )
)
# SUSE's scripts under these four names run the files of a folder and a local
# script named after them, Debian's the folder and Red Hat's the local script.
_PPP_EVENT_SCRIPTS = tuple(
    f"{_PPP_FOLDER}/{event}{suffix}"
    for event in _PPP_EVENTS
    for suffix in (".d", ".local")
)


@register_plugin
class NetworkHookScript(LinuxPlugin):
    """Detects the hook scripts of the network configuration services."""

    definition = CheckDefinition(
        id="network_hook_script",
        technique="Network Hook Script",
        mitre_id="T1546",
        description=(
            "NetworkManager, ifupdown, networkd-dispatcher, dhclient and pppd run "
            "their hook scripts as root when an interface comes up, goes down or "
            "gets a lease."
        ),
        targets=(
            FileTarget(
                paths=(
                    *_NETWORK_MANAGER_FOLDERS,
                    *_IFUPDOWN_FOLDERS,
                    *_NETWORKD_DISPATCHER_FOLDERS,
                    *_DHCLIENT_HOOK_FOLDERS,
                    *_RED_HAT_DHCLIENT_FOLDERS,
                    *_DHCLIENT_HOOKS,
                    *_RED_HAT_DHCLIENT_HOOKS,
                    *_SUSE_DHCLIENT_HOOKS,
                    *_PPPD_SCRIPTS,
                    *_PPP_EVENT_SCRIPTS,
                ),
            ),
        ),
    )

    def run(self) -> list[Finding]:
        """Report every hook script, dhclient's hooks for one interface included."""
        interface_hooks = FileTarget(
            paths=tuple(
                path
                for pattern in _RED_HAT_INTERFACE_HOOK_PATTERNS
                for path in expand(self.filesystem, pattern)
            )
        )
        targets = (*self.definition.targets, interface_hooks)
        return [self._hit_finding(hit) for hit in read_targets(targets, self.context)]
