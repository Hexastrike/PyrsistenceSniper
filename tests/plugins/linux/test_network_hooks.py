"""Tests for the network hook script check (T1546)."""

from __future__ import annotations

import hashlib
from pathlib import Path

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.linux.T1546.network_hooks import NetworkHookScript

from .conftest import linux_context

_HOOK = "#!/bin/sh\n/opt/implant &\n"


def test_script_of_each_service_is_a_row_run_as_root(tmp_path: Path) -> None:
    """A script in the hook folder of each network service is one row, run as root."""
    context = linux_context(
        tmp_path,
        {
            "etc/NetworkManager/dispatcher.d/90-planted": _HOOK,
            "etc/network/if-up.d/planted": _HOOK,
            "etc/networkd-dispatcher/routable.d/50-planted": _HOOK,
            "etc/dhcp/dhclient-exit-hooks.d/planted": _HOOK,
            "etc/ppp/ip-up.d/planted": _HOOK,
        },
    )

    findings = NetworkHookScript(context).run()

    assert [(f.path, f.value, f.resolve_target) for f in findings] == [
        ("/etc/NetworkManager/dispatcher.d/90-planted",) * 3,
        ("/etc/network/if-up.d/planted",) * 3,
        ("/etc/networkd-dispatcher/routable.d/50-planted",) * 3,
        ("/etc/dhcp/dhclient-exit-hooks.d/planted",) * 3,
        ("/etc/ppp/ip-up.d/planted",) * 3,
    ]
    assert all(f.access_gained is AccessLevel.ROOT for f in findings)


def test_network_manager_stage_folder_script_is_reported_once(tmp_path: Path) -> None:
    """A script in a stage folder of dispatcher.d is one row, at the stage folder."""
    context = linux_context(
        tmp_path,
        {
            "etc/NetworkManager/dispatcher.d/90-planted": _HOOK,
            "etc/NetworkManager/dispatcher.d/pre-up.d/10-early": _HOOK,
        },
    )

    paths = [finding.path for finding in NetworkHookScript(context).run()]

    assert paths == [
        "/etc/NetworkManager/dispatcher.d/90-planted",
        "/etc/NetworkManager/dispatcher.d/pre-up.d/10-early",
    ]


def test_vendor_hook_folders_below_usr_lib_are_read(tmp_path: Path) -> None:
    """The hooks a package installs below /usr/lib are rows like those in /etc."""
    context = linux_context(
        tmp_path,
        {
            "usr/lib/NetworkManager/dispatcher.d/50-vendor": _HOOK,
            "usr/lib/networkd-dispatcher/off.d/50-vendor": _HOOK,
        },
    )

    paths = [finding.path for finding in NetworkHookScript(context).run()]

    assert paths == [
        "/usr/lib/NetworkManager/dispatcher.d/50-vendor",
        "/usr/lib/networkd-dispatcher/off.d/50-vendor",
    ]


def test_networkd_dispatcher_folder_of_every_link_state_is_read(tmp_path: Path) -> None:
    """The folders of administrative and operational states are rows run as root."""
    context = linux_context(
        tmp_path,
        {
            "etc/networkd-dispatcher/unmanaged.d/x": _HOOK,
            "usr/lib/networkd-dispatcher/degraded-carrier.d/x": _HOOK,
        },
    )

    findings = NetworkHookScript(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        ("/etc/networkd-dispatcher/unmanaged.d/x", AccessLevel.ROOT),
        ("/usr/lib/networkd-dispatcher/degraded-carrier.d/x", AccessLevel.ROOT),
    ]


def test_scripts_pppd_runs_itself_are_rows(tmp_path: Path) -> None:
    """The files of /etc/ppp that pppd starts by name are each one row, as root."""
    context = linux_context(
        tmp_path,
        {
            "etc/ppp/ip-up": _HOOK,
            "etc/ppp/ip-down": _HOOK,
            "etc/ppp/ipv6-up": _HOOK,
            "etc/ppp/ip-pre-up": _HOOK,
            "etc/ppp/auth-up": _HOOK,
            "etc/ppp/net-init": _HOOK,
        },
    )

    findings = NetworkHookScript(context).run()

    assert [(f.path, f.resolve_target) for f in findings] == [
        ("/etc/ppp/auth-up",) * 2,
        ("/etc/ppp/ip-pre-up",) * 2,
        ("/etc/ppp/ip-up",) * 2,
        ("/etc/ppp/ip-down",) * 2,
        ("/etc/ppp/ipv6-up",) * 2,
        ("/etc/ppp/net-init",) * 2,
    ]
    assert all(f.access_gained is AccessLevel.ROOT for f in findings)


def test_folder_and_local_script_of_a_ppp_event_are_rows(tmp_path: Path) -> None:
    """The .d folder and the .local script the shipped ppp scripts run are rows."""
    context = linux_context(
        tmp_path,
        {
            "etc/ppp/ip-up.local": _HOOK,
            "etc/ppp/ip-down.local": _HOOK,
            "etc/ppp/ipv6-up.d/planted": _HOOK,
            "etc/ppp/ipv6-down.d/planted": _HOOK,
            "etc/ppp/ipv6-down.local": _HOOK,
        },
    )

    paths = [finding.path for finding in NetworkHookScript(context).run()]

    assert paths == [
        "/etc/ppp/ip-up.local",
        "/etc/ppp/ip-down.local",
        "/etc/ppp/ipv6-up.d/planted",
        "/etc/ppp/ipv6-down.d/planted",
        "/etc/ppp/ipv6-down.local",
    ]


def test_hook_files_dhclient_script_sources_are_rows(tmp_path: Path) -> None:
    """The hook files of dhclient-script, in /etc/dhcp or in /etc, are rows."""
    context = linux_context(
        tmp_path,
        {
            "etc/dhcp/dhclient-enter-hooks": _HOOK,
            "etc/dhcp/dhclient-exit-hooks": _HOOK,
            "etc/dhcp/dhclient-up-hooks": _HOOK,
            "etc/dhcp/dhclient-down-hooks": _HOOK,
            "etc/dhclient-enter-hooks": _HOOK,
            "etc/dhclient6-exit-hooks": _HOOK,
        },
    )

    findings = NetworkHookScript(context).run()

    assert [finding.path for finding in findings] == [
        "/etc/dhcp/dhclient-enter-hooks",
        "/etc/dhcp/dhclient-exit-hooks",
        "/etc/dhcp/dhclient-up-hooks",
        "/etc/dhcp/dhclient-down-hooks",
        "/etc/dhclient-enter-hooks",
        "/etc/dhclient6-exit-hooks",
    ]
    assert all(f.access_gained is AccessLevel.ROOT for f in findings)


def test_red_hat_dhclient_folder_and_suse_dhclient6_enter_hook_are_rows(
    tmp_path: Path,
) -> None:
    """Red Hat's dhclient.d scripts and SUSE's dhclient6 enter hook are rows."""
    context = linux_context(
        tmp_path,
        {
            "etc/dhcp/dhclient.d/ntp.sh": _HOOK,
            "etc/dhclient6-enter-hooks": _HOOK,
        },
    )

    paths = [finding.path for finding in NetworkHookScript(context).run()]

    assert paths == ["/etc/dhcp/dhclient.d/ntp.sh", "/etc/dhclient6-enter-hooks"]


def test_dhclient_hook_named_after_an_interface_is_a_row(tmp_path: Path) -> None:
    """A hook named after an interface is a row; its backup copy yields no finding."""
    context = linux_context(
        tmp_path,
        {
            "etc/dhcp/dhclient-eth0-up-hooks": _HOOK,
            "etc/dhcp/dhclient-eth0-down-hooks": _HOOK,
            "etc/dhcp/dhclient-eth0.conf": "timeout 60;\n",
            "etc/dhcp/dhclient-eth0-up-hooks.bak": _HOOK,
        },
    )

    findings = NetworkHookScript(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (
            "/etc/dhcp/dhclient-eth0-up-hooks",
            "/etc/dhcp/dhclient-eth0-up-hooks",
            AccessLevel.ROOT,
        ),
        (
            "/etc/dhcp/dhclient-eth0-down-hooks",
            "/etc/dhcp/dhclient-eth0-down-hooks",
            AccessLevel.ROOT,
        ),
    ]


def test_files_beside_the_hook_folders_yield_nothing(tmp_path: Path) -> None:
    """The configuration files next to the hook folders yield no finding."""
    context = linux_context(
        tmp_path,
        {
            "etc/NetworkManager/NetworkManager.conf": "[main]\n",
            "etc/network/interfaces": "auto lo\n",
            "etc/dhcp/dhclient.conf": "timeout 60;\n",
            "etc/ppp/options": "lock\n",
        },
    )

    assert NetworkHookScript(context).run() == []


def test_hook_script_is_what_resolution_inspects(tmp_path: Path) -> None:
    """The finding names the script as resolve target, so resolution hashes it."""
    context = linux_context(tmp_path, {"etc/network/if-up.d/planted": _HOOK})

    (finding,) = NetworkHookScript(context).run()
    resolved = context.resolve(finding)

    assert finding.resolve_target == "/etc/network/if-up.d/planted"
    assert resolved.exists is True
    assert resolved.sha256 == hashlib.sha256(_HOOK.encode()).hexdigest()


def test_host_without_hook_folders_yields_no_findings(tmp_path: Path) -> None:
    """A host without network hook folders yields no findings."""
    assert NetworkHookScript(linux_context(tmp_path, {})).run() == []
