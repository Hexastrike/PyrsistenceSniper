"""LOLBin names for Windows: the LOLBAS list, downloaded into the user cache."""

from __future__ import annotations

from pyrsistencesniper.core.reference import fetch_json, load_names, store_names

LOLBAS_URL = "https://lolbas-project.github.io/api/lolbas.json"

_CACHE_NAME = "lolbins.json"


def download_lolbins() -> str:
    """Download the LOLBAS names into the user cache and say what was stored."""
    payload = fetch_json(LOLBAS_URL)
    if not isinstance(payload, list):
        raise ValueError(
            f"Unexpected LOLBAS payload type: {type(payload)!r} (expected list)"
        )

    names = {
        name.strip().lower()
        for entry in payload
        if isinstance(entry, dict)
        and isinstance((name := entry.get("Name")), str)
        and name.strip()
    }
    if not names:
        raise ValueError("LOLBAS payload contained no usable 'Name' entries")

    cache_file = store_names(_CACHE_NAME, names)
    return f"LOLBAS: {len(names)} names saved to {cache_file}"


def load_lolbin_names() -> frozenset[str] | None:
    """Return the downloaded LOLBin names in lower case, or None without a list."""
    names = load_names(_CACHE_NAME)
    return None if names is None else frozenset(name.lower() for name in names)
