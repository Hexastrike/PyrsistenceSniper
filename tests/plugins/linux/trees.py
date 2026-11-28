"""Builder for Linux trees whose symbolic links a bodyfile records."""

from __future__ import annotations

from pathlib import Path

from pyrsistencesniper.linux.context import LinuxContext

from ...posix.conftest import body_line
from .conftest import linux_context


def _ancestors(image_path: str) -> list[str]:
    """Return every directory above an image path, nearest first."""
    parts = image_path.strip("/").split("/")[:-1]
    return ["/" + "/".join(parts[:count]) for count in range(len(parts), 0, -1)]


def linked_context(
    tmp_path: Path, files: dict[str, str], links: dict[str, str]
) -> LinuxContext:
    """Build a context whose bodyfile lists the given files, their folders and links."""
    recorded = [f"/{relative}" for relative in files]
    directories = sorted(
        {parent for path in (*recorded, *links) for parent in _ancestors(path)}
    )
    lines = [
        *(body_line(path) for path in recorded),
        *(body_line(directory, "drwxr-xr-x") for directory in directories),
        *(
            body_line(link, "lrwxrwxrwx", target=target)
            for link, target in links.items()
        ),
    ]
    bodyfile = tmp_path / "body.txt"
    bodyfile.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return linux_context(tmp_path, files, metadata_file=bodyfile)
