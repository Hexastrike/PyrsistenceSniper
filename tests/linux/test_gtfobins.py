"""Tests for the Linux LOLBin names: the GTFOBins download and the cached list."""

from __future__ import annotations

import json
import re
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from pyrsistencesniper.core import reference
from pyrsistencesniper.linux.gtfobins import download_gtfobins, load_gtfobin_names


def _serve(monkeypatch: pytest.MonkeyPatch, payload: object) -> MagicMock:
    """Answer the GTFOBins download with a payload, and return the opener."""
    body = json.dumps(payload).encode()
    response = MagicMock()
    response.__enter__.return_value.read.side_effect = lambda limit: body[:limit]
    urlopen = MagicMock(return_value=response)
    monkeypatch.setattr(reference.urllib.request, "urlopen", urlopen)
    return urlopen


def test_host_that_never_downloaded_has_no_list(empty_cache: Path) -> None:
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
    urlopen = _serve(monkeypatch, payload)

    summary = download_gtfobins()

    cache_file = empty_cache / "gtfobins.json"
    assert summary == f"GTFOBins: 3 names saved to {cache_file}"
    assert json.loads(cache_file.read_text(encoding="utf-8")) == ["R", "bash", "curl"]
    assert load_gtfobin_names() == frozenset({"R", "bash", "curl"})
    urlopen.assert_called_once_with("https://gtfobins.org/api.json", timeout=30.0)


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
    (empty_cache / "gtfobins.json").write_text('["kept"]', encoding="utf-8")
    _serve(monkeypatch, payload)

    with pytest.raises(ValueError, match=f"^{re.escape(message)}$"):
        download_gtfobins()

    assert load_gtfobin_names() == frozenset({"kept"})
