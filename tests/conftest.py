"""Fixtures and builders shared by the whole suite."""

from __future__ import annotations

import contextlib
import json
import logging
from collections.abc import Iterator
from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core import ledger, reference
from pyrsistencesniper.core.filesystem import io_path

if TYPE_CHECKING:
    from pathlib import Path

# Short stand-ins for the lists a host downloads with --update-lolbins.
_LOLBAS_NAMES = ["certutil.exe", "mshta.exe", "regsvr32.exe", "wab.exe"]
_GTFOBINS_NAMES = ["R", "bash", "curl", "python", "sh"]


@pytest.fixture(autouse=True)
def _clean_scan_ledger() -> Iterator[None]:
    """Empty the scan ledger around every test so entries cannot leak forward."""
    ledger.reset()
    yield
    ledger.reset()


@pytest.fixture(scope="session")
def reference_cache(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Create a user cache that holds a short LOLBin list for each system."""
    cache = tmp_path_factory.mktemp("reference-cache")
    for file_name, names in (
        ("lolbins.json", _LOLBAS_NAMES),
        ("gtfobins.json", _GTFOBINS_NAMES),
    ):
        (cache / file_name).write_text(json.dumps(names), encoding="utf-8")
    return cache


# Without this a test would read the developer's own cache, or find none.
@pytest.fixture(autouse=True)
def _downloaded_lists(reference_cache: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Point the user cache at the prepared lists for every test."""
    monkeypatch.setattr(reference, "_CACHE_DIR", reference_cache)


@pytest.fixture
def empty_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the user cache at a folder that does not exist yet, and return it."""
    cache = tmp_path / "cache"
    monkeypatch.setattr(reference, "_CACHE_DIR", cache)
    return cache


@pytest.fixture
def restored_package_logger() -> Iterator[None]:
    """Undo setup_logging after a test, so its stderr handler cannot leak forward."""
    package_logger = logging.getLogger("pyrsistencesniper")
    handlers, level = package_logger.handlers[:], package_logger.level
    yield
    package_logger.handlers[:] = handlers
    package_logger.setLevel(level)


def remove_over_length_tree(leaf_path: Path, stop_dir: Path) -> None:
    """Delete an over-length tree bottom-up, which rmtree cannot reach."""
    io_path(leaf_path).unlink(missing_ok=True)
    folder = leaf_path.parent
    while folder != stop_dir:
        with contextlib.suppress(OSError):
            io_path(folder).rmdir()
        folder = folder.parent
