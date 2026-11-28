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

_MFT_SOURCE = "$MFT"
_EVENT_LOG_SOURCE = "event log"
_TIMESTOMP_SLACK = timedelta(seconds=60)

_SYSMON_VALUE_SET_EVENTS = (13,)

_MACHINE_PREFIX = "HKLM\\"
_USERS_PREFIX = "HKU\\"
_CLASSES_KEY = re.compile(r"Software\\Classes(?=\\|\Z)", re.IGNORECASE)
_MACHINE_CLASSES_KEY = re.compile(
    re.escape(_MACHINE_PREFIX) + _CLASSES_KEY.pattern, re.IGNORECASE
)
_SYSTEM_SUBKEY = re.compile(
    re.escape(_MACHINE_PREFIX) + r"SYSTEM\\([^\\]+)", re.IGNORECASE
)
_NUMBERED_CONTROLSET = re.compile(r"ControlSet[0-9]{3}", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class EventLogTime(TimeEvidence):
    """Time evidence: matching records in an event log channel."""

    channel: str = ""
    event_ids: tuple[int, ...] = ()
    match_field: str = ""
    match_value: str = ""


def sysmon_target_spellings(
    finding_path: str, profile_sids: Mapping[str, str]
) -> tuple[str, ...]:
    """Return the spellings Sysmon logs for a path, none for a user of unknown SID."""
    live_path = _live_user_path(finding_path, profile_sids)
    if live_path is None:
        return ()
    return tuple(
        spelling
        for controlset_spelling in _controlset_spellings(live_path)
        for classes_spelling in _classes_root_spellings(controlset_spelling)
        for spelling in _unnamed_value_spellings(classes_spelling)
    )


def _live_user_path(finding_path: str, profile_sids: Mapping[str, str]) -> str | None:
    """Name a user's key as the running system does, None when its SID is unknown."""
    if not finding_path.upper().startswith(_USERS_PREFIX):
        return finding_path
    owner, separator, remainder = finding_path[len(_USERS_PREFIX) :].partition("\\")
    if owner.upper() == ".DEFAULT":
        return finding_path
    sid = profile_sids.get(owner.casefold(), "")
    if not sid:
        return finding_path if owner.upper().startswith("S-1-") else None
    classes = _CLASSES_KEY.match(remainder)
    if classes is not None:
        return f"{_USERS_PREFIX}{sid}_Classes{remainder[classes.end() :]}"
    return f"{_USERS_PREFIX}{sid}{separator}{remainder}"


def _controlset_spellings(path: str) -> tuple[str, ...]:
    """Return the path, then with a numbered control set of SYSTEM as the current."""
    subkey = _SYSTEM_SUBKEY.match(path)
    if subkey is None or not _NUMBERED_CONTROLSET.fullmatch(subkey[1]):
        return (path,)
    start, end = subkey.span(1)
    return (path, f"{path[:start]}CurrentControlSet{path[end:]}")


def _classes_root_spellings(path: str) -> tuple[str, ...]:
    """Return the path, then a machine class key under the HKCR abbreviation."""
    classes = _MACHINE_CLASSES_KEY.match(path)
    if classes is None:
        return (path,)
    return (path, f"HKCR{path[classes.end() :]}")


def _unnamed_value_spellings(path: str) -> tuple[str, ...]:
    """Return the path, then the (Default) value below it unless the path names one."""
    if path.endswith("\\(Default)"):
        return (path,)
    return (path, f"{path}\\(Default)")


class WindowsEvidence:
    """The time sources of a Windows image, as the timeline stage reads them."""

    tie_preference = (_MFT_SOURCE, _EVENT_LOG_SOURCE)

    def __init__(
        self,
        filesystem: WindowsImage,
        profile_sids: Mapping[str, str],
        mft_path: Path | None = None,
    ) -> None:
        self._event_logs = EvtxIndex(filesystem)
        self._mft = MftIndex(filesystem, explicit_path=mft_path)
        self._profile_sids = profile_sids

    def fallback(self, finding: Finding) -> tuple[TimeEvidence, ...]:
        """Date an undeclared finding by its file's $MFT record, or a key by Sysmon."""
        if not finding.path.upper().startswith((_MACHINE_PREFIX, _USERS_PREFIX)):
            return (FileWriteTime(path=finding.path),)
        return tuple(
            EventLogTime(
                channel="Microsoft-Windows-Sysmon/Operational",
                event_ids=_SYSMON_VALUE_SET_EVENTS,
                match_field="TargetObject",
                match_value=spelling,
            )
            for spelling in sysmon_target_spellings(finding.path, self._profile_sids)
        )

    def available(self, descriptor: TimeEvidence) -> bool:
        """Report whether the artifact this descriptor reads was usable."""
        if isinstance(descriptor, EventLogTime):
            return self._event_logs.channel_available(
                descriptor.channel, descriptor.event_ids
            )
        return isinstance(descriptor, FileWriteTime) and self._mft.available

    def candidates(self, descriptor: TimeEvidence) -> list[TimeCandidate]:
        """Turn one evidence descriptor into the candidates its artifact yields."""
        if isinstance(descriptor, FileWriteTime):
            return self._mft_candidates(descriptor)
        if isinstance(descriptor, EventLogTime):
            return self._event_log_candidates(descriptor)
        return []

    def _mft_candidates(self, descriptor: FileWriteTime) -> list[TimeCandidate]:
        """Return a file's $SI write time from the $MFT, with any timestomping hint."""
        entry = self._mft.lookup(descriptor.path)
        if entry is None or entry.si_modified is None:
            return []
        detail = (
            f"{_MFT_SOURCE} $SI Modified of {descriptor.path} "
            f"(record {entry.record_number})"
        )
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
                source=_MFT_SOURCE,
                detail=detail,
                precision=Precision.WEAK if descriptor.weak else Precision.EXACT,
            )
        ]

    def _event_log_candidates(self, descriptor: EventLogTime) -> list[TimeCandidate]:
        """Return one candidate for each channel record the descriptor matches."""
        return [
            TimeCandidate(
                when=record.when,
                source=_EVENT_LOG_SOURCE,
                detail=(
                    f"{descriptor.channel} event {record.event_id} "
                    f"(record {record.record_number}) matched "
                    f"{descriptor.match_field}={descriptor.match_value}"
                ),
                precision=Precision.EXACT,
            )
            for record in self._event_logs.matches(
                descriptor.channel,
                descriptor.event_ids,
                descriptor.match_field,
                descriptor.match_value,
            )
        ]
