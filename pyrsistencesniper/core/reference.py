"""Name lists downloaded into the user cache: fetch a source, store and load names."""

from __future__ import annotations

import json
import logging
import urllib.request
from collections.abc import Iterable
from pathlib import Path

import platformdirs

logger = logging.getLogger(__name__)

_CACHE_DIR = Path(platformdirs.user_cache_dir("pyrsistencesniper"))

_TIMEOUT_S = 30.0

_MAX_PAYLOAD_BYTES = 16 << 20


def fetch_json(url: str) -> object:
    """Download a JSON document, refusing one past the payload bound."""
    # Every caller passes a constant https address.
    with urllib.request.urlopen(url, timeout=_TIMEOUT_S) as response:  # noqa: S310
        body = response.read(_MAX_PAYLOAD_BYTES + 1)
    if len(body) > _MAX_PAYLOAD_BYTES:
        raise ValueError(f"Download of {url} exceeds {_MAX_PAYLOAD_BYTES} bytes")
    return json.loads(body)


def store_names(file_name: str, names: Iterable[str]) -> Path:
    """Write a name list to the user cache, sorted, and return the file written."""
    _CACHE_DIR.mkdir(parents=True, exist_ok=True)
    cache_file = _CACHE_DIR / file_name
    cache_file.write_text(json.dumps(sorted(names)), encoding="utf-8")
    return cache_file


def load_names(file_name: str) -> frozenset[str] | None:
    """Return a cached name list, or None when none is stored or it is damaged."""
    cache_file = _CACHE_DIR / file_name
    if not cache_file.is_file():
        return None
    try:
        data = json.loads(cache_file.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        logger.debug("Cache file unreadable, ignoring", exc_info=True)
        return None
    if not isinstance(data, list) or not all(isinstance(name, str) for name in data):
        return None
    return frozenset(name for name in data if name)
