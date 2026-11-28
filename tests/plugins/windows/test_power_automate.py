"""Tests for the PowerAutomate check."""

from __future__ import annotations

from pathlib import Path, PureWindowsPath
from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1546.power_automate import PowerAutomate

from ...conftest import link_directory
from .conftest import make_plugin, make_user_profiles

if TYPE_CHECKING:
    from pyrsistencesniper.core.models import Finding

_STORE_ROOT = r"AppData\Local\Microsoft\Power Automate Desktop"


def _store(image: Path, username: str, store_folder: str) -> Path:
    """Return the host path of one Power Automate Desktop store folder of a user."""
    return image / PureWindowsPath(rf"Users\{username}\{_STORE_ROOT}\{store_folder}")


def _findings(image: Path, *usernames: str) -> list[Finding]:
    """Run the check over an image whose user profiles are these users'."""
    profiles = make_user_profiles(*usernames) if usernames else []
    return make_plugin(PowerAutomate, image, user_profiles=profiles).run()


def _rows(image: Path, *usernames: str) -> list[tuple[str, str]]:
    """Return the path and value of every row the check reports for these users."""
    return [(finding.path, finding.value) for finding in _findings(image, *usernames)]


def test_flow_folder_is_reported_by_its_image_path(tmp_path: Path) -> None:
    """Each folder under Flows is a flow the desktop agent runs as its user."""
    (_store(tmp_path, "alice", "Flows") / "MaliciousFlow").mkdir(parents=True)

    findings = _findings(tmp_path, "alice")

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            rf"Users\alice\{_STORE_ROOT}\Flows\MaliciousFlow",
            "MaliciousFlow",
            AccessLevel.USER,
        )
    ]


def test_script_folder_is_reported(tmp_path: Path) -> None:
    """The Scripts store is walked beside Flows."""
    (_store(tmp_path, "alice", "Scripts") / "Helper").mkdir(parents=True)

    assert _rows(tmp_path, "alice") == [
        (rf"Users\alice\{_STORE_ROOT}\Scripts\Helper", "Helper")
    ]


def test_flow_named_like_a_program_carries_an_empty_command(tmp_path: Path) -> None:
    """A flow folder named cmd.exe is reported with an empty command to resolve."""
    (_store(tmp_path, "alice", "Flows") / "cmd.exe").mkdir(parents=True)

    findings = _findings(tmp_path, "alice")

    assert [(finding.value, finding.command) for finding in findings] == [
        ("cmd.exe", "")
    ]


def test_profile_without_a_store_yields_no_row(tmp_path: Path) -> None:
    """A profile without Power Automate Desktop has no Flows folder to report."""
    assert _rows(tmp_path, "alice") == []


def test_file_in_a_store_yields_no_row(tmp_path: Path) -> None:
    """A flow is a folder, so a regular file in the Flows store is skipped."""
    flows = _store(tmp_path, "alice", "Flows")
    flows.mkdir(parents=True)
    (flows / "readme.txt").write_text("notes")

    assert _rows(tmp_path, "alice") == []


def test_every_profile_is_walked(tmp_path: Path) -> None:
    """Each profile carries its own flows, so every profile is scanned."""
    (_store(tmp_path, "alice", "Flows") / "FlowA").mkdir(parents=True)
    (_store(tmp_path, "bob", "Flows") / "FlowB").mkdir(parents=True)

    assert _rows(tmp_path, "alice", "bob") == [
        (rf"Users\alice\{_STORE_ROOT}\Flows\FlowA", "FlowA"),
        (rf"Users\bob\{_STORE_ROOT}\Flows\FlowB", "FlowB"),
    ]


def test_image_without_profiles_yields_no_row(tmp_path: Path) -> None:
    """An image with no collected profiles has no flow folder to walk."""
    assert _rows(tmp_path) == []


def test_store_linked_out_of_the_image_is_left_out(tmp_path: Path) -> None:
    """A Flows folder that is a link to the analyst's disk yields nothing from it."""
    image = tmp_path / "image"
    outside = tmp_path / "host" / "Flows"
    (outside / "HostFolder").mkdir(parents=True)
    flows = _store(image, "alice", "Flows")
    flows.parent.mkdir(parents=True)
    link_directory(flows, outside)

    assert _rows(image, "alice") == []


def test_flow_that_is_a_link_is_left_out(tmp_path: Path) -> None:
    """A link among the flows points wherever its author chose and is left out."""
    image = tmp_path / "image"
    outside = tmp_path / "host" / "elsewhere"
    outside.mkdir(parents=True)
    flows = _store(image, "alice", "Flows")
    (flows / "RealFlow").mkdir(parents=True)
    link_directory(flows / "LinkedFlow", outside)

    assert _rows(image, "alice") == [
        (rf"Users\alice\{_STORE_ROOT}\Flows\RealFlow", "RealFlow")
    ]
