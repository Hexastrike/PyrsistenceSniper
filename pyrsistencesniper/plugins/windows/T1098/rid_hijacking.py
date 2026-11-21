"""Detect RID hijacking persistence in the SAM hive (T1098)."""

from __future__ import annotations

from collections.abc import Iterator

from pyrsistencesniper.core.ledger import record_artifact_failure
from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.registry import RegistryNode
from pyrsistencesniper.windows.sam import USERS_PATH, dword_at, user_rid_nodes

_F_VALUE_RID_OFFSET = 0x30


@register_plugin
class RidHijacking(WindowsPlugin):
    """Reports each account whose F value RID differs from its SAM subkey name."""

    definition = CheckDefinition(
        id="rid_hijacking",
        technique="RID Hijacking",
        mitre_id="T1098",
        description=(
            "RID Hijacking rewrites the binary F value in the SAM hive to "
            "change an account's effective RID. A subkey RID that disagrees "
            "with the F value RID (usually set to 500, Administrator) grants "
            "admin privileges to a low-privilege account. The Suborner technique "
            "gives its hidden account RID 500 the same way."
        ),
    )

    def run(self) -> list[Finding]:
        """Report every account whose F value RID differs from its subkey RID."""
        users_tree = self.context.machine_key("SAM", USERS_PATH)
        if users_tree is None:
            return []

        return [
            self.make_finding(
                path=f"HKLM\\{USERS_PATH}\\{subkey_name}\\F",
                value=(
                    f"RID mismatch: subkey=0x{subkey_rid:X} "
                    f"({subkey_rid}), F value=0x{f_value_rid:X} ({f_value_rid})"
                ),
                access=AccessLevel.SYSTEM,
                command="",
            )
            for subkey_name, subkey_rid, f_value_rid in self._account_rids(users_tree)
            if f_value_rid != subkey_rid
        ]

    # An account whose F value holds no RID cannot be compared, so it is
    # recorded as an artifact the check could not read.
    def _account_rids(self, users_tree: RegistryNode) -> Iterator[tuple[str, int, int]]:
        """Yield (subkey name, subkey RID, F value RID) for every readable user key."""
        for subkey_name, subkey_rid, user_node in user_rid_nodes(users_tree):
            f_value = user_node.get("F")
            f_value_rid = (
                dword_at(f_value, _F_VALUE_RID_OFFSET)
                if isinstance(f_value, bytes)
                else None
            )
            if f_value_rid is None:
                record_artifact_failure(
                    self.definition.id,
                    rf"HKLM\{USERS_PATH}\{subkey_name}\F",
                    "value is missing or too short to hold the account's RID",
                )
                continue
            yield subkey_name, subkey_rid, f_value_rid
