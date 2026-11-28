"""Fixtures and builders shared by the whole suite."""

from __future__ import annotations

import contextlib
import json
import logging
import os
import urllib.request
from collections.abc import Iterator
from typing import TYPE_CHECKING
from unittest.mock import MagicMock

import pytest
from pyrsistencesniper.core import ledger, reference
from pyrsistencesniper.core.filesystem import io_path

if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture(autouse=True)
def _clean_scan_ledger() -> Iterator[None]:
    """Empty the scan ledger before and after every test."""
    ledger.reset()
    yield
    ledger.reset()


@pytest.fixture(scope="session")
def reference_cache(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Create a user cache with a short stand-in for each system's downloaded list."""
    cache = tmp_path_factory.mktemp("reference-cache")
    for file_name, names in (
        ("lolbins.json", ["certutil.exe", "mshta.exe", "regsvr32.exe", "wab.exe"]),
        ("gtfobins.json", ["R", "bash", "curl", "python", "sh"]),
    ):
        (cache / file_name).write_text(json.dumps(names), encoding="utf-8")
    return cache


@pytest.fixture(autouse=True)
def _downloaded_lists(reference_cache: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Point the user cache at the prepared lists, away from the developer's own."""
    monkeypatch.setattr(reference, "_CACHE_DIR", reference_cache)


@pytest.fixture
def empty_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the user cache at a folder that is yet to be created, and return it."""
    cache = tmp_path / "cache"
    monkeypatch.setattr(reference, "_CACHE_DIR", cache)
    return cache


def serve_download(monkeypatch: pytest.MonkeyPatch, body: bytes) -> MagicMock:
    """Answer the download with a fixed body, and return the opener."""
    response = MagicMock()
    response.__enter__.return_value.read.side_effect = lambda limit: body[:limit]
    urlopen = MagicMock(return_value=response)
    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    return urlopen


@pytest.fixture
def restored_package_logger() -> Iterator[None]:
    """Restore the package logger's handlers and level after a test."""
    package_logger = logging.getLogger("pyrsistencesniper")
    handlers, level = package_logger.handlers[:], package_logger.level
    yield
    package_logger.handlers[:] = handlers
    package_logger.setLevel(level)


def remove_over_length_tree(leaf_path: Path, stop_dir: Path) -> None:
    """Delete a file and its empty parent folders up to a stop folder, past MAX_PATH."""
    io_path(leaf_path).unlink(missing_ok=True)
    folder = leaf_path.parent
    while folder != stop_dir:
        with contextlib.suppress(OSError):
            io_path(folder).rmdir()
        folder = folder.parent


def link_directory(link: Path, target: Path) -> None:
    """Make a directory link, else a junction on Windows, else skip the test."""
    try:
        link.symlink_to(target, target_is_directory=True)
        return
    except (OSError, NotImplementedError):
        if os.name != "nt":
            pytest.skip("this host creates no symbolic link")
    import _winapi

    try:
        _winapi.CreateJunction(str(target), str(link))
    except OSError:
        pytest.skip("this host creates neither a symbolic link nor a junction")
