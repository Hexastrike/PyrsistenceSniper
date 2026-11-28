"""Tests for the base class of every check: the findings it builds."""

from __future__ import annotations

import dataclasses
from typing import Any

from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckDefinition,
    FileWriteTime,
    Finding,
    SourceRecord,
)
from pyrsistencesniper.core.platform import ScanContext
from pyrsistencesniper.plugins.base import PersistencePlugin

_HOSTNAME = "TESTHOST"
_CHECK_ID = "stub_logon_script"
_TECHNIQUE = "Stub Logon Script"
_MITRE_ID = "T1037.001"
_DESCRIPTION = "The script runs at every logon."
_REFERENCE = "https://example.com/logon-scripts"
_SCRIPT = "/etc/stub/logon.sh"
_PAYLOAD = "/opt/implant"


class _StubContext(ScanContext):
    """Context of a platform that exists only in these tests."""

    platform = "stub"
    hostname = _HOSTNAME

    def inventory(self) -> tuple[SourceRecord, ...]:
        """Report no sources: the stub platform expects none."""
        return ()

    def resolve(self, finding: Finding) -> Finding:
        """Return the finding unresolved."""
        return finding

    def timestamp(self, finding: Finding) -> Finding:
        """Return the finding undated."""
        return finding


class _LogonScriptCheck(PersistencePlugin):
    """A check of the stub platform whose findings the tests build with make_finding."""

    definition = CheckDefinition(
        id=_CHECK_ID,
        technique=_TECHNIQUE,
        mitre_id=_MITRE_ID,
        description=_DESCRIPTION,
        references=(_REFERENCE,),
    )
    platform = _StubContext.platform

    def run(self) -> list[Finding]:
        """Report no entry."""
        return []


def _script_finding(**changes: Any) -> Finding:
    """Return the logon script's finding as the definition fills it, with changes."""
    return dataclasses.replace(
        Finding(
            path=_SCRIPT,
            value=_PAYLOAD,
            technique=_TECHNIQUE,
            mitre_id=_MITRE_ID,
            description=_DESCRIPTION,
            access_gained=AccessLevel.ROOT,
            hostname=_HOSTNAME,
            check_id=_CHECK_ID,
            references=("https://attack.mitre.org/techniques/T1037/001/", _REFERENCE),
        ),
        **changes,
    )


def test_finding_carries_the_check_metadata_and_the_hostname() -> None:
    """The check's definition and the context's hostname fill in the finding."""
    check = _LogonScriptCheck(_StubContext())

    finding = check.make_finding(_SCRIPT, _PAYLOAD, AccessLevel.ROOT)

    assert finding == _script_finding()


def test_finding_keeps_what_the_check_states_about_it() -> None:
    """A description, command, resolve target and time evidence given are kept."""
    check = _LogonScriptCheck(_StubContext())
    description = "Runs at every logon of root."
    command = f"{_PAYLOAD} --quiet"
    evidence = (FileWriteTime(path=_SCRIPT),)

    finding = check.make_finding(
        _SCRIPT,
        _PAYLOAD,
        AccessLevel.ROOT,
        description=description,
        command=command,
        resolve_target=_PAYLOAD,
        time_evidence=evidence,
    )

    assert finding == _script_finding(
        description=description,
        command=command,
        resolve_target=_PAYLOAD,
        time_evidence=evidence,
    )
