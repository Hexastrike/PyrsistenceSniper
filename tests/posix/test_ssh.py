"""Tests for posix/ssh.py: authorized_keys lines, options and fingerprints."""

from __future__ import annotations

import base64
import hashlib

from pyrsistencesniper.posix.ssh import parse_authorized_keys

_BLOB = base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519" + bytes(36)).decode("ascii")
_FINGERPRINT = "SHA256:" + base64.b64encode(
    hashlib.sha256(base64.b64decode(_BLOB)).digest()
).decode("ascii").rstrip("=")


def test_plain_key_yields_type_fingerprint_and_comment() -> None:
    """The fingerprint is the form ssh-keygen prints, so it can be searched for."""
    (key,) = parse_authorized_keys(f"ssh-ed25519 {_BLOB} alice@laptop\n")

    assert key.key_type == "ssh-ed25519"
    assert key.fingerprint == _FINGERPRINT
    assert key.comment == "alice@laptop"
    assert key.options == ""
    assert key.forced_command == ""


def test_forced_command_is_read_from_the_options() -> None:
    """A command= option runs on every login with the key and must be surfaced."""
    options = 'no-pty,command="/usr/local/bin/hook --user \\"a b\\""'
    line = f"{options} ssh-ed25519 {_BLOB} planted"

    (key,) = parse_authorized_keys(line)

    assert key.forced_command == '/usr/local/bin/hook --user "a b"'
    assert key.summary.startswith("no-pty,command=")
    assert key.summary.endswith(f"ssh-ed25519 {_FINGERPRINT} planted")


def test_comments_blank_lines_and_junk_are_not_keys() -> None:
    """Only a line holding a key type and a key blob authorizes anything."""
    text = f"# header\n\nnot a key line\necdsa-sha2-nistp256 {_BLOB}\n"

    keys = parse_authorized_keys(text)

    assert [key.key_type for key in keys] == ["ecdsa-sha2-nistp256"]


def test_undecodable_blob_keeps_the_key_without_a_fingerprint() -> None:
    """A damaged key is still reported; only its fingerprint is left empty."""
    (key,) = parse_authorized_keys("ssh-rsa AAAA=== broken\n")

    assert key.fingerprint == ""
    assert key.comment == "broken"
