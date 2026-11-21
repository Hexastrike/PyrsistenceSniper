"""Account database parsing shared by the POSIX platforms."""

from __future__ import annotations

from dataclasses import dataclass

_FIELDS = 7


@dataclass(frozen=True, slots=True)
class Account:
    """One user of the scanned host and where its files live."""

    name: str
    # The numeric user ID, or -1 for a home directory no account entry lists
    uid: int = -1
    home: str = ""

    @property
    def is_superuser(self) -> bool:
        """Report whether the account holds user ID 0."""
        return self.uid == 0


def parse_passwd(text: str) -> list[Account]:
    """Read the accounts an /etc/passwd lists, skipping comments and broken lines."""
    accounts: list[Account] = []
    for line in text.splitlines():
        fields = line.split(":")
        if len(fields) != _FIELDS or not fields[0] or line.startswith("#"):
            continue
        name, _password, uid, _gid, _comment, home, _shell = fields
        accounts.append(
            Account(name=name, uid=int(uid) if uid.isdigit() else -1, home=home)
        )
    return accounts
