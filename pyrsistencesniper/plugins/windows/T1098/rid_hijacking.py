"""Detect RID hijacking persistence in the SAM hive (T1098)."""

from __future__ import annotations

from collections.abc import Iterator

from pyrsistencesniper.core.ledger import record_artifact_failure
from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.registry import RegistryNode
from pyrsistencesniper.windows.sam import USERS_KEY, dword_at, rid_subkeys

_F_VALUE_RID_OFFSET = 0x30


@register_plugin
class RidHijacking(WindowsPlugin):
    """Reports each account whose F value RID differs from its SAM subkey name."""

    definition = CheckDefinition(
        id="rid_hijacking",
        technique="RID Hijacking",
        mitre_id="T1098",
        description=(
            "RID hijacking rewrites the RID stored in an account's binary F value "
            "in the SAM. Windows builds the account's logon token from that RID, "
            "so its sessions carry the identity of the account the RID names, "
            "usually the built-in Administrator (500). The Suborner technique "
            "gives its hidden account RID 500 the same way."
        ),
    )

    def run(self) -> list[Finding]:
        """Report every account whose F value RID differs from its subkey RID."""
        users = self.context.machine_key("SAM", USERS_KEY)
        if users is None:
            return []
        return [
            self.make_finding(
                path=f_value_path,
                value=(
                    f"RID mismatch: subkey=0x{subkey_rid:X} ({subkey_rid}), "
                    f"F value=0x{f_value_rid:X} ({f_value_rid})"
                ),
                access=AccessLevel.SYSTEM,
                command="",
            )
            for f_value_path, subkey_rid, f_value_rid in self._account_rids(users)
            if f_value_rid != subkey_rid
        ]

    def _account_rids(self, users: RegistryNode) -> Iterator[tuple[str, int, int]]:
        """Yield each account's F value path and RIDs, recording an F without a RID."""
        for subkey_name, subkey_rid, user_node in rid_subkeys(users):
            f_value_path = rf"HKLM\SAM\{USERS_KEY}\{subkey_name}\F"
            f_value = user_node.get("F")
            f_value_rid = (
                dword_at(f_value, _F_VALUE_RID_OFFSET)
                if isinstance(f_value, bytes)
                else None
            )
            if f_value_rid is None:
                record_artifact_failure(
                    self.definition.id,
                    f_value_path,
                    "value is missing or too short to hold the account's RID",
                )
                continue
            yield f_value_path, subkey_rid, f_value_rid
