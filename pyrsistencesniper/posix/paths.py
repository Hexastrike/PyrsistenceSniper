"""Image paths: splitting, joining and following links by their recorded targets."""

from __future__ import annotations

from collections.abc import Callable

# The kernel refuses a path that crosses more symbolic links than this.
_MAX_LINK_HOPS = 40


def split_path(image_path: str) -> list[str]:
    """Split an image path into its components, dropping empty and '.' parts."""
    return [part for part in image_path.split("/") if part and part != "."]


def join_path(components: list[str]) -> str:
    """Return the absolute image path of a component list."""
    return "/" + "/".join(components)


# Links are followed here, on the path text, so an absolute link target lands
# inside the image and the host follows nothing. Past the hop limit a link is
# left standing as the plain name it is.
def follow_links(image_path: str, link_target: Callable[[str], str]) -> str:
    """Return the path an image path names once every link on it is followed."""
    pending = split_path(image_path)
    real: list[str] = []
    hops = 0
    while pending:
        part = pending.pop(0)
        if part == "..":
            if real:
                real.pop()
            continue
        target = link_target(join_path([*real, part])) if hops < _MAX_LINK_HOPS else ""
        if not target:
            real.append(part)
            continue
        hops += 1
        if target.startswith("/"):
            real = []
        pending = split_path(target) + pending
    return join_path(real)
