"""Tests for the downloaded name lists: the fetch, the user cache and its reading."""

from __future__ import annotations

import json
import re
import urllib.request
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from pyrsistencesniper.core import reference
from pyrsistencesniper.core.reference import fetch_json, load_names, store_names

from ..conftest import serve_download

_URL = "https://lists.example/names.json"
_BODY_AT_THE_BOUND = b'["abcd"]'
_PAYLOAD_BOUND = len(_BODY_AT_THE_BOUND)


def test_fetch_decodes_the_document_and_sets_a_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A download is one request with a timeout, returned as decoded JSON."""
    urlopen = serve_download(monkeypatch, b'{"names": ["a"]}')

    assert fetch_json(_URL) == {"names": ["a"]}
    urlopen.assert_called_once_with(_URL, timeout=30.0)


def test_fetch_accepts_a_body_as_long_as_the_bound(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A body of exactly the bound is decoded whole."""
    monkeypatch.setattr(reference, "_MAX_PAYLOAD_BYTES", _PAYLOAD_BOUND)
    serve_download(monkeypatch, _BODY_AT_THE_BOUND)

    assert fetch_json(_URL) == ["abcd"]


def test_fetch_refuses_a_body_past_the_bound(monkeypatch: pytest.MonkeyPatch) -> None:
    """The body is read to one byte past the bound, and a longer one is refused."""
    monkeypatch.setattr(reference, "_MAX_PAYLOAD_BYTES", _PAYLOAD_BOUND)
    urlopen = serve_download(monkeypatch, b'["abcde"]')
    refusal = rf"^Download of {re.escape(_URL)} exceeds {_PAYLOAD_BOUND} bytes$"

    with pytest.raises(ValueError, match=refusal):
        fetch_json(_URL)

    reader = urlopen.return_value.__enter__.return_value.read
    reader.assert_called_once_with(_PAYLOAD_BOUND + 1)


def test_fetch_passes_a_failed_request_to_the_caller(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A dropped connection is raised after one attempt."""
    reset = ConnectionResetError()
    urlopen = MagicMock(side_effect=reset)
    monkeypatch.setattr(urllib.request, "urlopen", urlopen)

    with pytest.raises(ConnectionResetError) as raised:
        fetch_json(_URL)

    assert raised.value is reset
    assert urlopen.call_count == 1


def test_stored_names_are_sorted_and_load_back(empty_cache: Path) -> None:
    """A stored list creates the cache folder and is what the next load returns."""
    cache_file = store_names("names.json", {"b", "a"})

    assert cache_file == empty_cache / "names.json"
    assert json.loads(cache_file.read_text(encoding="utf-8")) == ["a", "b"]
    assert load_names("names.json") == frozenset({"a", "b"})


def test_list_absent_from_the_cache_loads_as_none(empty_cache: Path) -> None:
    """A host without a downloaded list has none to load."""
    assert load_names("names.json") is None


def test_empty_names_in_a_cached_list_are_dropped(empty_cache: Path) -> None:
    """An empty entry in the cache file matches no program, so it is left out."""
    empty_cache.mkdir()
    (empty_cache / "names.json").write_text('["a", ""]', encoding="utf-8")

    assert load_names("names.json") == frozenset({"a"})


@pytest.mark.parametrize(
    "content",
    [
        pytest.param(b"not json", id="not_json"),
        pytest.param(b'{"a": true}', id="not_a_list"),
        pytest.param(b'["a", 7]', id="list_holding_a_non_string"),
        pytest.param(b'["caf\xe9"]', id="text_outside_utf_8"),
        pytest.param(b"[" + b"1" * 5000 + b"]", id="integer_past_4300_digits"),
        pytest.param(
            b"[" * 100_000 + b"]" * 100_000, id="nesting_past_the_recursion_limit"
        ),
    ],
)
def test_damaged_cache_loads_as_none(empty_cache: Path, content: bytes) -> None:
    """A cache file of another shape or encoding is passed over whole."""
    empty_cache.mkdir()
    (empty_cache / "names.json").write_bytes(content)

    assert load_names("names.json") is None
