"""LOLBin names for Linux: the GTFOBins list, downloaded into the user cache."""

from __future__ import annotations

from pyrsistencesniper.core.reference import fetch_json, load_names, store_names

_CACHE_NAME = "gtfobins.json"


def download_gtfobins() -> str:
    """Cache the downloaded GTFOBins names, case kept, and say what was stored."""
    payload = fetch_json("https://gtfobins.org/api.json")
    executables = payload.get("executables") if isinstance(payload, dict) else None
    if not isinstance(executables, dict):
        raise ValueError("Unexpected GTFOBins payload: no 'executables' object")

    names = {name.strip() for name in executables} - {""}
    if not names:
        raise ValueError("GTFOBins payload named no executable")

    cache_file = store_names(_CACHE_NAME, names)
    return f"GTFOBins: {len(names)} names saved to {cache_file}"


def load_gtfobin_names() -> frozenset[str] | None:
    """Return the downloaded GTFOBins names, or None without a list."""
    return load_names(_CACHE_NAME)
