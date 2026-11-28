"""OpenSSH authorized_keys parsing shared by the POSIX platforms."""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from collections.abc import Iterator
from dataclasses import dataclass

_BLANK = re.compile("[ \t]")
_SKIPPED_BLOB_BLANKS = str.maketrans("", "", "\v\f\r")
_KEY_TYPES: frozenset[str] = frozenset(
    {
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp384-cert-v01@openssh.com",
        "ecdsa-sha2-nistp521",
        "ecdsa-sha2-nistp521-cert-v01@openssh.com",
        "rsa-sha2-256",
        "rsa-sha2-256-cert-v01@openssh.com",
        "rsa-sha2-512",
        "rsa-sha2-512-cert-v01@openssh.com",
        "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "sk-ssh-ed25519-cert-v01@openssh.com",
        "sk-ssh-ed25519@openssh.com",
        "ssh-dss",
        "ssh-dss-cert-v01@openssh.com",
        "ssh-ed25519",
        "ssh-ed25519-cert-v01@openssh.com",
        "ssh-rsa",
        "ssh-rsa-cert-v01@openssh.com",
        "webauthn-sk-ecdsa-sha2-nistp256@openssh.com",
    }
)
_BASE64 = re.compile(r"[A-Za-z0-9+/]+={0,3}")
_OPTION = re.compile(
    r'(?P<name>[^,="]*)(?:="(?P<value>(?:[^"\\]|\\"|\\(?!"))*)")?(?:,|\Z)'
)


@dataclass(frozen=True, slots=True)
class AuthorizedKey:
    """A key a line grants, fingerprinted as ssh-keygen prints it, with its options."""

    key_type: str
    fingerprint: str
    comment: str = ""
    options: str = ""

    @property
    def forced_command(self) -> str:
        """Return the command a login with this key is forced to run, or empty."""
        for name, value in _options(self.options):
            if name.lower() == "command" and value is not None:
                return value.replace('\\"', '"')
        return ""

    @property
    def summary(self) -> str:
        """Describe the key on one line: options, type, fingerprint, comment."""
        parts = (self.options, self.key_type, self.fingerprint, self.comment)
        return " ".join(part for part in parts if part)


def _options(field: str) -> Iterator[tuple[str, str | None]]:
    """Yield each option's name and quoted value, walking the field as sshd does."""
    position = 0
    while position < len(field):
        option = _OPTION.match(field, position)
        if option is None:
            return
        yield option["name"], option["value"]
        position = option.end()


def _fingerprint(blob: str) -> str:
    """Return the SHA256 fingerprint of a key blob, or empty if sshd refuses it."""
    try:
        raw = base64.b64decode(blob)
    except binascii.Error:
        return ""
    # sshd's b64_pton refuses padding past the last quad and spare bits left set.
    if base64.b64encode(raw).decode("ascii") != blob:
        return ""
    digest = base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii")
    return "SHA256:" + digest.rstrip("=")


def _first_word(text: str) -> tuple[str, str]:
    """Return the word text starts with and the text after the blanks following it."""
    blank = _BLANK.search(text)
    if blank is None:
        return text, ""
    return text[: blank.start()], text[blank.start() :].lstrip(" \t")


def _read_key(text: str, options: str) -> AuthorizedKey | None:
    """Read the key text opens with: a key type, a base64 blob, then a comment."""
    key_type, rest = _first_word(text)
    blob_word, comment = _first_word(rest)
    blob = blob_word.translate(_SKIPPED_BLOB_BLANKS)
    if key_type not in _KEY_TYPES or _BASE64.fullmatch(blob) is None:
        return None
    return AuthorizedKey(
        key_type=key_type,
        fingerprint=_fingerprint(blob),
        comment=comment.strip(),
        options=options,
    )


def _options_field(line: str) -> tuple[str, str] | None:
    """Split a line into its options field and the rest, None for an unclosed quote."""
    quoted = False
    end = 0
    while end < len(line) and (quoted or line[end] not in " \t"):
        if line.startswith('\\"', end):
            end += 1
        elif line[end] == '"':
            quoted = not quoted
        end += 1
    if quoted:
        return None
    return line[:end], line[end:].lstrip(" \t")


def _line_key(line: str) -> AuthorizedKey | None:
    """Read the key a line grants: at its start, or after the options field it opens."""
    key = _read_key(line, options="")
    if key is not None:
        return key
    split = _options_field(line)
    if split is None:
        return None
    options, rest = split
    return _read_key(rest, options=options)


def parse_authorized_keys(text: str) -> list[AuthorizedKey]:
    """Return the keys an authorized_keys file grants, reading lines as sshd does."""
    keys: list[AuthorizedKey] = []
    for raw in text.split("\n"):
        line = raw.partition("\0")[0].lstrip(" \t")
        if not line or line.startswith("#"):
            continue
        key = _line_key(line)
        if key is not None:
            keys.append(key)
    return keys
