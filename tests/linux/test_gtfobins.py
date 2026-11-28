"""Tests for the Linux LOLBin names: the GTFOBins download and the cached list."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from pyrsistencesniper.linux.gtfobins import download_gtfobins, load_gtfobin_names

from ..conftest import serve_download

_CACHE_FILE_NAME = "gtfobins.json"


def test_list_is_unknown_before_a_download(empty_cache: Path) -> None:
    """Nothing ships with the tool, so the list is unknown before a download."""
    assert load_gtfobin_names() is None


def test_download_stores_the_executable_names_and_says_so(
    empty_cache: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The names are the keys of the executables object, kept in their own case."""
    payload = {
        "functions": {"shell": {}},
        "executables": {"bash": {"functions": {}}, "R": {}, " curl ": {}, " ": {}},
    }
    urlopen = serve_download(monkeypatch, json.dumps(payload).encode())

    summary = download_gtfobins()

    cache_file = empty_cache / _CACHE_FILE_NAME
    assert summary == f"GTFOBins: 3 names saved to {cache_file}"
    assert json.loads(cache_file.read_text(encoding="utf-8")) == ["R", "bash", "curl"]
    assert load_gtfobin_names() == frozenset({"R", "bash", "curl"})
    assert urlopen.call_args.args == ("https://gtfobins.org/api.json",)


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        pytest.param(
            ["bash"],
            "Unexpected GTFOBins payload: no 'executables' object",
            id="not_an_object",
        ),
        pytest.param(
            {"executables": ["bash"]},
            "Unexpected GTFOBins payload: no 'executables' object",
            id="executables_is_a_list",
        ),
        pytest.param(
            {"executables": {" ": {}}},
            "GTFOBins payload named no executable",
            id="no_usable_name",
        ),
    ],
)
def test_download_refuses_a_payload_that_names_no_executable(
    empty_cache: Path, monkeypatch: pytest.MonkeyPatch, payload: object, message: str
) -> None:
    """A payload of another shape is an error, and an existing cache is kept."""
    empty_cache.mkdir()
    (empty_cache / _CACHE_FILE_NAME).write_text('["kept"]', encoding="utf-8")
    serve_download(monkeypatch, json.dumps(payload).encode())

    with pytest.raises(ValueError, match=f"^{re.escape(message)}$"):
        download_gtfobins()

    assert load_gtfobin_names() == frozenset({"kept"})
