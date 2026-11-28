"""Image paths: splitting, joining and following links by their recorded targets."""

from __future__ import annotations

from collections.abc import Callable

MAX_SYMLINKS = 40
NAME_MAX = 255
PATH_MAX = 4096


def split_path(image_path: str) -> list[str]:
    """Split an image path into its components, dropping empty and '.' parts."""
    return [part for part in image_path.split("/") if part and part != "."]


def join_path(components: list[str]) -> str:
    """Return the absolute image path of a component list."""
    return "/" + "/".join(components)


def raw_bytes(text: str) -> bytes:
    """Return the bytes of an image path or name, a lone surrogate as three bytes."""
    try:
        return text.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return text.encode("utf-8", "surrogatepass")


def byte_length(text: str) -> int:
    """Return a path's byte length, a raw byte as one, a lone surrogate as three."""
    return len(text) if text.isascii() else len(raw_bytes(text))


def follow_links(image_path: str, link_target: Callable[[str], str]) -> str:
    """Return the path an image path names once its links are followed, 40 at most."""
    if byte_length(image_path) >= PATH_MAX:
        return image_path
    pending = split_path(image_path)[::-1]
    walked = ""
    hops = 0
    while pending:
        part = pending.pop()
        if part == "..":
            walked = walked.rpartition("/")[0]
            continue
        walked = f"{walked}/{part}"
        if hops == MAX_SYMLINKS:
            continue
        target = link_target(walked)
        if not target or byte_length(target) >= PATH_MAX:
            continue
        hops += 1
        walked = walked.rpartition("/")[0]
        if target.startswith("/"):
            walked = ""
        pending.extend(reversed(split_path(target)))
    return walked or "/"
