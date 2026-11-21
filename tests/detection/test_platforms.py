"""Tests for the supported platforms and the choice between them for a target."""

from __future__ import annotations

from pathlib import Path

import pyrsistencesniper
import pytest
from pyrsistencesniper.detection.platforms import (
    PLATFORMS,
    UnknownPlatformError,
    detect_platform,
)
from pyrsistencesniper.plugins import PLUGIN_REGISTRY, discover_plugins

from ..posix.conftest import make_tree

_PACKAGE_ROOT = Path(pyrsistencesniper.__file__).parent
_LINUX_TREE = {"etc/passwd": "root:x:0:0:root:/root:/bin/bash\n"}
_WINDOWS_TREE = {"Windows/System32/config/SOFTWARE": "regf"}


@pytest.mark.parametrize(
    ("tree", "expected"),
    [(_LINUX_TREE, "linux"), (_WINDOWS_TREE, "windows")],
    ids=["account list under etc", "hive under the config directory"],
)
def test_platform_is_detected_from_the_layout_of_the_target(
    tmp_path: Path, tree: dict[str, str], expected: str
) -> None:
    """The files a target holds say which system's checks apply to it."""
    assert detect_platform(make_tree(tmp_path, tree)).name == expected


@pytest.mark.parametrize(
    ("tree", "forced"),
    [({}, "linux"), (_LINUX_TREE, "windows"), (_WINDOWS_TREE, "linux")],
    ids=["empty target", "linux layout", "windows layout"],
)
def test_named_platform_overrides_detection(
    tmp_path: Path, tree: dict[str, str], forced: str
) -> None:
    """The analyst can name the system when the layout does not say, or says wrong."""
    assert detect_platform(make_tree(tmp_path, tree), forced).name == forced


def test_unrecognised_target_is_refused_not_guessed(tmp_path: Path) -> None:
    """Scanning with the wrong checks would report silence as a clean host."""
    with pytest.raises(UnknownPlatformError) as refusal:
        detect_platform(tmp_path)

    assert str(refusal.value) == (
        f"Cannot tell which operating system '{tmp_path}' holds. Pass the "
        "directory that contains the filesystem root, or name the system with "
        "--os (windows, linux)."
    )


def test_unsupported_platform_name_is_refused(tmp_path: Path) -> None:
    """A name no platform carries is an error even where the layout is clear."""
    with pytest.raises(UnknownPlatformError) as refusal:
        detect_platform(make_tree(tmp_path, _LINUX_TREE), "macos")

    assert str(refusal.value) == (
        "Unsupported operating system: macos (supported: windows, linux)"
    )


def test_every_check_runs_on_a_supported_platform_and_each_has_checks() -> None:
    """A check naming no platform would never be selected for any image."""
    discover_plugins()

    assert {plugin.platform for plugin in PLUGIN_REGISTRY.values()} == {
        platform.name for platform in PLATFORMS
    }


@pytest.mark.parametrize(
    ("name", "metadata_option", "path_key"),
    [("windows", "mft", "etc/cron.d/job"), ("linux", "bodyfile", "Etc/Cron.d/Job")],
)
def test_platform_states_its_metadata_option_and_how_it_compares_paths(
    tmp_path: Path, name: str, metadata_option: str, path_key: str
) -> None:
    """Windows folds case where Linux keeps two spellings as two artifacts."""
    platform = detect_platform(tmp_path, name)

    context = platform.build_context(tmp_path, "", None)

    assert (platform.metadata_option, context.platform) == (metadata_option, name)
    assert context.path_key("Etc/Cron.d/Job") == path_key
    assert platform.default_profile == _PACKAGE_ROOT / name / "profile.yaml"
