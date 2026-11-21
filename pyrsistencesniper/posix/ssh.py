"""OpenSSH authorized_keys parsing shared by the POSIX platforms."""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from dataclasses import dataclass

# The key type is the first fixed point of a line: options before it are free
# text that may hold quoted spaces, and the comment after the key is free text too.
_KEY = re.compile(
    r"(?:^|\s)"
    r"(?P<type>(?:sk-)?(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp(?:256|384|521))"
    r"(?:@openssh\.com)?(?:-cert-v01@openssh\.com)?)"
    r"\s+(?P<blob>[A-Za-z0-9+/]+={0,3})(?:\s+(?P<comment>.*))?$"
)
_COMMAND_OPTION = re.compile(r'(?:^|,)command="((?:[^"\\]|\\.)*)"')


@dataclass(frozen=True, slots=True)
class AuthorizedKey:
    """One key a file authorizes, and what its options attach to a login."""

    key_type: str
    # The key's SHA-256 fingerprint as ssh-keygen prints it, empty if undecodable
    fingerprint: str
    comment: str = ""
    # The options written before the key, as they appear in the file
    options: str = ""

    @property
    def forced_command(self) -> str:
        """Return the command a login with this key is forced to run, or empty."""
        match = _COMMAND_OPTION.search(self.options)
        return match.group(1).replace('\\"', '"') if match else ""

    @property
    def summary(self) -> str:
        """Describe the key on one line: options, type, fingerprint, comment."""
        parts = (self.options, self.key_type, self.fingerprint, self.comment)
        return " ".join(part for part in parts if part)


def _fingerprint(blob: str) -> str:
    """Return the SHA256 fingerprint of a base64 key blob."""
    try:
        raw = base64.b64decode(blob, validate=True)
    except (binascii.Error, ValueError):
        return ""
    digest = base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii")
    return "SHA256:" + digest.rstrip("=")


def parse_authorized_keys(text: str) -> list[AuthorizedKey]:
    """Return the keys an authorized_keys file lists, skipping other lines."""
    keys: list[AuthorizedKey] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = _KEY.search(line)
        if match is None:
            continue
        keys.append(
            AuthorizedKey(
                key_type=match.group("type"),
                fingerprint=_fingerprint(match.group("blob")),
                comment=(match.group("comment") or "").strip(),
                options=line[: match.start("type")].strip(),
            )
        )
    return keys
