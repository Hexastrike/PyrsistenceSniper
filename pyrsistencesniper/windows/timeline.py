"""Windows time sources: $MFT records and event log channels."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

from pyrsistencesniper.core.models import FileWriteTime, Finding, TimeEvidence
from pyrsistencesniper.core.timeline import Precision, TimeCandidate, format_ts
from pyrsistencesniper.windows.evtx_index import EvtxIndex
from pyrsistencesniper.windows.filesystem import WindowsImage
from pyrsistencesniper.windows.mft_index import MftIndex

_TIMESTOMP_SLACK = timedelta(seconds=60)

_SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
_SYSMON_REGISTRY_SET = (13,)

_HKU_PREFIX = "HKU\\"
_SID_PREFIX = "S-1-"
_NUMBERED_CONTROLSET = re.compile(r"\\ControlSet\d{3}\\", re.IGNORECASE)
_CURRENT_CONTROLSET = "\\CurrentControlSet\\"


@dataclass(frozen=True, slots=True)
class EventLogTime(TimeEvidence):
    """Time evidence: matching records in an event log channel."""

    channel: str = ""
    event_ids: tuple[int, ...] = ()
    match_field: str = ""
    match_value: str = ""


# Sysmon names the key as the running system saw it, which differs from what an
# offline scan reads: a per-user hive appears under the account's SID, and the
# SYSTEM hive's numbered control set appears as CurrentControlSet. match_value
# holds one string, so each spelling becomes its own descriptor.
def sysmon_target_candidates(
    finding_path: str, sid_by_username: Mapping[str, str], active_controlset: str
) -> tuple[str, ...]:
    """Return the spellings of a finding path a Sysmon record could carry."""
    rooted = _with_sid(finding_path, sid_by_username)
    if rooted is None:
        return ()
    return tuple(dict.fromkeys(_controlset_spellings(rooted, active_controlset)))


# None when no SID is known. A descriptor that cannot match would report the
# artifact as read and unmatched.
def _with_sid(finding_path: str, sid_by_username: Mapping[str, str]) -> str | None:
    """Rewrite an HKU path onto the owner's SID, or None if no SID is known."""
    if not finding_path.upper().startswith(_HKU_PREFIX):
        return finding_path
    owner, separator, remainder = finding_path[len(_HKU_PREFIX) :].partition("\\")
    if owner.upper().startswith(_SID_PREFIX):
        return finding_path
    sid = sid_by_username.get(owner.casefold(), "")
    if not sid:
        return None
    return f"{_HKU_PREFIX}{sid}{separator}{remainder}"


def _controlset_spellings(path: str, active_controlset: str) -> list[str]:
    """Return the path under both the numbered and the current control set."""
    # The replacement is a function: re.sub reads backslashes in a literal one.
    swapped = _NUMBERED_CONTROLSET.sub(lambda _match: _CURRENT_CONTROLSET, path)
    if swapped != path:
        return [path, swapped]
    lowered = path.casefold()
    marker = _CURRENT_CONTROLSET.casefold()
    if marker not in lowered:
        return [path]
    start = lowered.index(marker)
    return [path, f"{path[:start]}\\{active_controlset}\\{path[start + len(marker) :]}"]


class WindowsEvidence:
    """The time sources of a Windows image, as the timeline stage reads them."""

    tie_preference = ("$MFT", "event log")

    def __init__(
        self,
        filesystem: WindowsImage,
        profile_sids: Mapping[str, str],
        active_controlset: str,
        mft_path: Path | None = None,
    ) -> None:
        self._events = EvtxIndex(filesystem)
        self._mft = MftIndex(filesystem, explicit_path=mft_path)
        self._profile_sids = profile_sids
        self._active_controlset = active_controlset

    # A hive timestamps whole keys and the executed binary's own mtime dates
    # the payload, so a registry finding can only be dated from outside the
    # hive. Sysmon event 13 records the write itself, which serves every
    # registry finding from this one place.
    def fallback(self, finding: Finding) -> tuple[TimeEvidence, ...]:
        """Return baseline evidence for a finding whose plugin declared none."""
        if not finding.path.upper().startswith(("HKLM\\", "HKU\\")):
            return (FileWriteTime(path=finding.resolve_target or finding.path),)
        return tuple(
            EventLogTime(
                channel=_SYSMON_CHANNEL,
                event_ids=_SYSMON_REGISTRY_SET,
                match_field="TargetObject",
                match_value=candidate,
            )
            for candidate in sysmon_target_candidates(
                finding.path, self._profile_sids, self._active_controlset
            )
        )

    def available(self, descriptor: TimeEvidence) -> bool:
        """Report whether the artifact this descriptor reads was usable at all."""
        if isinstance(descriptor, EventLogTime):
            return self._events.channel_available(
                descriptor.channel, descriptor.event_ids
            )
        return self._mft.available

    def candidates(self, descriptor: TimeEvidence) -> list[TimeCandidate]:
        """Turn one evidence descriptor into the candidates its artifact yields."""
        if isinstance(descriptor, FileWriteTime):
            return self._file_candidates(descriptor)
        if not isinstance(descriptor, EventLogTime):
            return []
        return [
            TimeCandidate(
                when=record.when,
                source="event log",
                detail=(
                    f"{descriptor.channel} event {record.event_id} "
                    f"(record {record.record_number}) matched "
                    f"{descriptor.match_field}={descriptor.match_value}"
                ),
                precision=Precision.EXACT,
            )
            for record in self._events.matches(
                descriptor.channel,
                descriptor.event_ids,
                descriptor.match_field,
                descriptor.match_value,
            )
        ]

    # Only the $MFT is consulted: its timestamps live inside the parsed record
    # and survive collection intact. Filesystem mtimes are never used because a
    # repacked collection may carry copy times indistinguishable from originals.
    def _file_candidates(self, evidence: FileWriteTime) -> list[TimeCandidate]:
        """Return the $MFT $SI write candidate for a declared artifact file."""
        entry = self._mft.lookup(evidence.path)
        if entry is None or entry.si_modified is None:
            return []

        detail = f"$MFT $SI Modified of {evidence.path} (record {entry.record_number})"
        if (
            entry.fn_modified is not None
            and entry.si_modified < entry.fn_modified - _TIMESTOMP_SLACK
        ):
            delta = entry.fn_modified - entry.si_modified
            detail += (
                f"; timestomping hint: $SI predates $FN by {delta} "
                f"($FN Modified {format_ts(entry.fn_modified)})"
            )
        return [
            TimeCandidate(
                when=entry.si_modified,
                source="$MFT",
                detail=detail,
                precision=Precision.WEAK if evidence.weak else Precision.EXACT,
            )
        ]
