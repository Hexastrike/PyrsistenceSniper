"""Tests for the downloaded name lists: the fetch, the user cache and its reading."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from pyrsistencesniper.core import reference
from pyrsistencesniper.core.reference import fetch_json, load_names, store_names

_URL = "https://lists.example/names.json"


def _serve(monkeypatch: pytest.MonkeyPatch, body: bytes) -> MagicMock:
    """Answer the download with a fixed body, and return the opener."""
    response = MagicMock()
    response.__enter__.return_value.read.side_effect = lambda limit: body[:limit]
    urlopen = MagicMock(return_value=response)
    monkeypatch.setattr(reference.urllib.request, "urlopen", urlopen)
    return urlopen


def test_fetch_decodes_the_document_and_sets_a_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A download is one request with a timeout, returned as decoded JSON."""
    urlopen = _serve(monkeypatch, b'{"names": ["a"]}')

    assert fetch_json(_URL) == {"names": ["a"]}
    urlopen.assert_called_once_with(_URL, timeout=30.0)


def test_fetch_refuses_an_oversized_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    """The response is read to a cap, so a hostile mirror cannot fill memory."""
    monkeypatch.setattr(reference, "_MAX_PAYLOAD_BYTES", 8)
    _serve(monkeypatch, b'["a.exe"]')

    with pytest.raises(ValueError, match=rf"^Download of {_URL} exceeds 8 bytes$"):
        fetch_json(_URL)


def test_fetch_passes_a_failed_request_to_the_caller(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A dropped connection is raised after one attempt."""
    urlopen = MagicMock(side_effect=OSError("connection reset"))
    monkeypatch.setattr(reference.urllib.request, "urlopen", urlopen)

    with pytest.raises(OSError, match="connection reset"):
        fetch_json(_URL)

    assert urlopen.call_count == 1


def test_stored_names_are_sorted_and_load_back(empty_cache: Path) -> None:
    """A stored list creates the cache folder and is what the next load returns."""
    cache_file = store_names("names.json", {"b", "a"})

    assert cache_file == empty_cache / "names.json"
    assert json.loads(cache_file.read_text(encoding="utf-8")) == ["a", "b"]
    assert load_names("names.json") == frozenset({"a", "b"})


def test_list_that_was_never_stored_loads_as_none(empty_cache: Path) -> None:
    """A host that never downloaded a list has none."""
    assert load_names("names.json") is None


def test_empty_names_in_a_cached_list_are_dropped(empty_cache: Path) -> None:
    """A blank entry in the cache file matches no program, so it is left out."""
    empty_cache.mkdir()
    (empty_cache / "names.json").write_text('["a", ""]', encoding="utf-8")

    assert load_names("names.json") == frozenset({"a"})


@pytest.mark.parametrize(
    "content",
    [
        pytest.param("not json", id="not_json"),
        pytest.param('{"a": true}', id="not_a_list"),
        pytest.param('["a", 7]', id="list_holding_a_non_string"),
    ],
)
def test_damaged_cache_loads_as_none(empty_cache: Path, content: str) -> None:
    """A cache file of another shape is passed over whole."""
    empty_cache.mkdir()
    (empty_cache / "names.json").write_text(content, encoding="utf-8")

    assert load_names("names.json") is None
