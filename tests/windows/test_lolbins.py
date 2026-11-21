"""Tests for the Windows LOLBin names: the LOLBAS download and the cached list."""

from __future__ import annotations

import json
import re
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from pyrsistencesniper.core import reference
from pyrsistencesniper.windows.lolbins import download_lolbins, load_lolbin_names


def _serve(monkeypatch: pytest.MonkeyPatch, payload: object) -> MagicMock:
    """Answer the LOLBAS download with a payload, and return the opener."""
    body = json.dumps(payload).encode()
    response = MagicMock()
    response.__enter__.return_value.read.side_effect = lambda limit: body[:limit]
    urlopen = MagicMock(return_value=response)
    monkeypatch.setattr(reference.urllib.request, "urlopen", urlopen)
    return urlopen


def test_host_that_never_downloaded_has_no_list(empty_cache: Path) -> None:
    """Nothing ships with the tool, so the list is unknown before a download."""
    assert load_lolbin_names() is None


def test_cached_names_are_matched_in_lower_case(empty_cache: Path) -> None:
    """Windows file names compare without case, so the list is lower-cased."""
    empty_cache.mkdir()
    (empty_cache / "lolbins.json").write_text('["Custom.EXE"]', encoding="utf-8")

    assert load_lolbin_names() == frozenset({"custom.exe"})


def test_download_stores_the_names_lower_cased_and_says_so(
    empty_cache: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A fetched list is cached as plain names, so the next scan reads it offline."""
    payload = [{"Name": "Mshta.exe"}, {"Name": " Certutil.exe "}, {"Name": " "}, "x"]
    urlopen = _serve(monkeypatch, payload)

    summary = download_lolbins()

    cache_file = empty_cache / "lolbins.json"
    assert summary == f"LOLBAS: 2 names saved to {cache_file}"
    assert json.loads(cache_file.read_text(encoding="utf-8")) == [
        "certutil.exe",
        "mshta.exe",
    ]
    assert load_lolbin_names() == frozenset({"certutil.exe", "mshta.exe"})
    urlopen.assert_called_once_with(
        "https://lolbas-project.github.io/api/lolbas.json", timeout=30.0
    )


def test_download_that_fails_leaves_no_cache(
    empty_cache: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A dropped connection reaches the caller and writes nothing."""
    urlopen = MagicMock(side_effect=OSError("connection reset"))
    monkeypatch.setattr(reference.urllib.request, "urlopen", urlopen)

    with pytest.raises(OSError, match="connection reset"):
        download_lolbins()

    assert not empty_cache.exists()


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        pytest.param(
            {"Name": "mshta.exe"},
            "Unexpected LOLBAS payload type: <class 'dict'> (expected list)",
            id="not_a_list",
        ),
        pytest.param(
            [{"Name": " "}, {"Other": "mshta.exe"}, "mshta.exe"],
            "LOLBAS payload contained no usable 'Name' entries",
            id="no_usable_name",
        ),
    ],
)
def test_download_refuses_a_payload_that_names_no_binary(
    empty_cache: Path, monkeypatch: pytest.MonkeyPatch, payload: object, message: str
) -> None:
    """A payload of another shape is an error, and an existing cache is kept."""
    empty_cache.mkdir()
    (empty_cache / "lolbins.json").write_text('["kept.exe"]', encoding="utf-8")
    _serve(monkeypatch, payload)

    with pytest.raises(ValueError, match=f"^{re.escape(message)}$"):
        download_lolbins()

    assert load_lolbin_names() == frozenset({"kept.exe"})
