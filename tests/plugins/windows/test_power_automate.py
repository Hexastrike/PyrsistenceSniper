"""Tests for the PowerAutomate check."""

from __future__ import annotations

from pathlib import Path

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1546.power_automate import PowerAutomate

from ...windows.conftest import link_directory
from .conftest import make_plugin, make_user_profiles

_STORE = r"AppData\Local\Microsoft\Power Automate Desktop"


def _store_dir(tmp_path: Path, username: str, store: str) -> Path:
    """Return one Power Automate Desktop store folder of a user inside the image."""
    return (
        tmp_path
        / "Users"
        / username
        / "AppData"
        / "Local"
        / "Microsoft"
        / "Power Automate Desktop"
        / store
    )


def _run(tmp_path: Path, *usernames: str) -> list[tuple[str, str]]:
    """Run the check for these users and return each finding's path and value."""
    profiles = make_user_profiles(*usernames) if usernames else []
    plugin = make_plugin(PowerAutomate, tmp_path, user_profiles=profiles)
    return [(finding.path, finding.value) for finding in plugin.run()]


def test_flow_directory_is_reported_by_its_image_path(tmp_path: Path) -> None:
    """Each subdirectory under Flows is a flow the desktop agent can run."""
    (_store_dir(tmp_path, "alice", "Flows") / "MaliciousFlow").mkdir(parents=True)
    plugin = make_plugin(
        PowerAutomate, tmp_path, user_profiles=make_user_profiles("alice")
    )

    findings = plugin.run()

    assert len(findings) == 1
    assert findings[0].path == rf"Users\alice\{_STORE}\Flows\MaliciousFlow"
    assert findings[0].value == "MaliciousFlow"
    assert findings[0].access_gained is AccessLevel.USER


def test_script_directory_is_reported(tmp_path: Path) -> None:
    """The Scripts store is walked beside Flows."""
    (_store_dir(tmp_path, "alice", "Scripts") / "Helper").mkdir(parents=True)

    assert _run(tmp_path, "alice") == [
        (rf"Users\alice\{_STORE}\Scripts\Helper", "Helper")
    ]


def test_flow_name_is_not_resolved_as_a_command(tmp_path: Path) -> None:
    """A flow folder named like a program is reported with an empty command."""
    (_store_dir(tmp_path, "alice", "Flows") / "cmd.exe").mkdir(parents=True)
    plugin = make_plugin(
        PowerAutomate, tmp_path, user_profiles=make_user_profiles("alice")
    )

    (finding,) = plugin.run()

    assert finding.value == "cmd.exe"
    assert finding.command == ""


def test_profile_without_a_store_reports_nothing(tmp_path: Path) -> None:
    """A profile that never installed Power Automate has no Flows folder."""
    assert _run(tmp_path, "alice") == []


def test_files_in_a_store_are_not_flows(tmp_path: Path) -> None:
    """Only subdirectories of Flows are flows, so a regular file is skipped."""
    flows = _store_dir(tmp_path, "alice", "Flows")
    flows.mkdir(parents=True)
    (flows / "readme.txt").write_text("not a flow")

    assert _run(tmp_path, "alice") == []


def test_every_profile_is_walked(tmp_path: Path) -> None:
    """Each profile carries its own flows, so every profile is scanned."""
    (_store_dir(tmp_path, "alice", "Flows") / "FlowA").mkdir(parents=True)
    (_store_dir(tmp_path, "bob", "Flows") / "FlowB").mkdir(parents=True)

    assert _run(tmp_path, "alice", "bob") == [
        (rf"Users\alice\{_STORE}\Flows\FlowA", "FlowA"),
        (rf"Users\bob\{_STORE}\Flows\FlowB", "FlowB"),
    ]


def test_image_without_profiles_reports_nothing(tmp_path: Path) -> None:
    """An image with no collected profiles has no flow directory to walk."""
    assert _run(tmp_path) == []


def test_store_linked_out_of_the_image_is_not_walked(tmp_path: Path) -> None:
    """A Flows folder that is a link to the analyst's disk yields nothing from it."""
    image = tmp_path / "image"
    outside = tmp_path / "host" / "Flows"
    (outside / "HostFolder").mkdir(parents=True)
    flows = _store_dir(image, "alice", "Flows")
    flows.parent.mkdir(parents=True)
    link_directory(flows, outside)

    assert _run(image, "alice") == []


def test_flow_that_is_a_link_is_left_out(tmp_path: Path) -> None:
    """A link among the flows points wherever its author chose and is left out."""
    image = tmp_path / "image"
    outside = tmp_path / "host" / "elsewhere"
    outside.mkdir(parents=True)
    flows = _store_dir(image, "alice", "Flows")
    (flows / "RealFlow").mkdir(parents=True)
    link_directory(flows / "LinkedFlow", outside)

    assert _run(image, "alice") == [
        (rf"Users\alice\{_STORE}\Flows\RealFlow", "RealFlow")
    ]
