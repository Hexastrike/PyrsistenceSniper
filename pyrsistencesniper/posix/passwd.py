"""The account record and user ID test shared by the POSIX platforms."""

from __future__ import annotations

from dataclasses import dataclass

_SUPERUSER_ID = 0
_UNKNOWN_USER_ID = -1
_UINT32_MAX = 2**32 - 1
_MAX_USER_ID_DIGITS = len(str(_UINT32_MAX))


@dataclass(frozen=True, slots=True)
class Account:
    """A user of the scanned host: name, user ID or -1 if unknown, home directory."""

    name: str
    uid: int = _UNKNOWN_USER_ID
    home: str = ""

    @property
    def is_superuser(self) -> bool:
        """Report whether the account holds user ID 0."""
        return self.uid == _SUPERUSER_ID


def is_user_id(text: str) -> bool:
    """Report whether text is a run of ASCII digits short enough for a user ID."""
    return text.isascii() and text.isdigit() and len(text) <= _MAX_USER_ID_DIGITS
