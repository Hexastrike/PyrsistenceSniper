"""Tests for linux/resolver.py and linux/timeline.py: enrichment of Linux findings."""

from __future__ import annotations

from pathlib import Path

import pytest
from pyrsistencesniper.core.models import ChangeEvidence, FileWriteTime, Finding
from pyrsistencesniper.core.timeline import timestamp
from pyrsistencesniper.linux.resolver import LinuxResolver
from pyrsistencesniper.linux.timeline import LinuxEvidence
from pyrsistencesniper.posix.filesystem import PosixImage

from ..posix.conftest import body_line, make_bodyfile, make_tree

_LOLBIN = "Runs through a program on the GTFOBins list"
_OUTSIDE_OS = "File runs from outside the system directories"


def _full_image(tmp_path: Path, files: dict[str, str]) -> PosixImage:
    """Return a tree that holds a shell, so a missing file is known to be missing."""
    return PosixImage(make_tree(tmp_path / "image", {"bin/sh": "elf", **files}))


def test_program_in_a_system_directory_is_hashed_and_classified(
    tmp_path: Path,
) -> None:
    """A present system binary gets its hash and carries no triage note."""
    image = _full_image(tmp_path, {"usr/sbin/cron": "elf"})

    resolved = LinuxResolver(image).resolve(Finding(value="/usr/sbin/cron -f"))

    assert resolved.exists is True
    assert len(resolved.sha256) == 64
    assert resolved.is_in_os_directory is True
    assert resolved.triage_notes == ""
    assert resolved.launcher == ""


def test_script_run_through_a_shell_names_both(tmp_path: Path) -> None:
    """The script is what gets inspected; the shell is recorded as its launcher."""
    image = _full_image(tmp_path, {"opt/app/run.sh": "#!/bin/sh\n"})

    resolved = LinuxResolver(image).resolve(Finding(value="/bin/sh /opt/app/run.sh"))

    assert resolved.launcher == "/bin/sh"
    assert resolved.exists is True
    assert resolved.is_in_os_directory is False
    assert resolved.triage_notes == f"{_LOLBIN}; {_OUTSIDE_OS}"


def test_hidden_file_in_a_temporary_directory_is_noted(tmp_path: Path) -> None:
    """Both facts a responder would otherwise derive by hand are stated."""
    image = _full_image(tmp_path, {"tmp/.cache/update": "x"})

    resolved = LinuxResolver(image).resolve(Finding(value="/tmp/.cache/update"))  # noqa: S108

    assert resolved.triage_notes == (
        "File runs from a world-writable temporary directory; "
        "Path contains a hidden file or directory"
    )


def test_missing_program_is_reported_only_where_absence_is_known(
    tmp_path: Path,
) -> None:
    """A whole filesystem proves absence; a triage tree leaves the cell blank."""
    whole = _full_image(tmp_path, {})
    triage = PosixImage(make_tree(tmp_path / "triage", {"etc/crontab": ""}))
    finding = Finding(value="/usr/local/bin/gone")

    assert LinuxResolver(whole).resolve(finding).exists is False
    assert "not found" in LinuxResolver(whole).resolve(finding).triage_notes
    assert LinuxResolver(triage).resolve(finding).exists is None
    assert LinuxResolver(triage).resolve(finding).triage_notes == ""


def test_bare_command_is_found_on_the_search_path(tmp_path: Path) -> None:
    """A name without a directory resolves the way a shell would find it."""
    image = _full_image(tmp_path, {"usr/bin/curl": "elf"})

    resolved = LinuxResolver(image).resolve(Finding(value="curl -s http://192.0.2.1/"))

    assert resolved.exists is True
    assert resolved.is_in_os_directory is True


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        pytest.param("/usr/bin/curl -s http://192.0.2.1/", True, id="listed_program"),
        pytest.param("bash -c '/opt/app/run'", True, id="listed_launcher"),
        pytest.param("/usr/bin/python3 /opt/job.py", True, id="versioned_interpreter"),
        pytest.param("/usr/sbin/cron -f", False, id="ordinary_program"),
        pytest.param("/etc/cron.daily/curl", False, id="script_named_like_a_binary"),
    ],
)
def test_lolbin_is_set_from_the_program_and_its_launcher(
    tmp_path: Path, value: str, expected: bool
) -> None:
    """An entry is flagged when what it runs, or what runs it, is on GTFOBins."""
    resolved = LinuxResolver(_full_image(tmp_path, {})).resolve(Finding(value=value))

    assert resolved.is_lolbin is expected
    assert (_LOLBIN in resolved.triage_notes) is expected


def test_lolbin_column_stays_empty_before_a_list_is_downloaded(
    tmp_path: Path, empty_cache: Path
) -> None:
    """Without a downloaded list no LOLBin claim is made."""
    finding = Finding(value="/usr/bin/curl -s http://192.0.2.1/")

    resolved = LinuxResolver(_full_image(tmp_path, {})).resolve(finding)

    assert resolved.is_lolbin is None
    assert _LOLBIN not in resolved.triage_notes


def test_entry_that_runs_nothing_gets_no_lolbin_answer(tmp_path: Path) -> None:
    """A finding whose check says nothing is executed leaves the column empty."""
    finding = Finding(value="ssh-ed25519 AAAA key", command="")

    assert LinuxResolver(_full_image(tmp_path, {})).resolve(finding).is_lolbin is None


def test_resolve_target_overrides_the_value(tmp_path: Path) -> None:
    """A check that flags a file itself has that file inspected."""
    image = _full_image(tmp_path, {"etc/cron.daily/job": "#!/bin/sh\n"})
    finding = Finding(value="anything", resolve_target="/etc/cron.daily/job")

    assert LinuxResolver(image).resolve(finding).exists is True


def test_value_that_is_no_command_is_not_looked_up_as_a_program(
    tmp_path: Path,
) -> None:
    """A finding that says nothing is executed gets no file facts and no notes."""
    image = _full_image(tmp_path, {"usr/bin/ssh-ed25519": "elf"})
    finding = Finding(value="ssh-ed25519 SHA256:abc alice@laptop", command="")

    resolved = LinuxResolver(image).resolve(finding)

    assert (resolved.exists, resolved.sha256, resolved.is_in_os_directory) == (
        None,
        "",
        None,
    )
    assert (resolved.launcher, resolved.triage_notes) == ("", "")


def test_named_command_is_parsed_in_place_of_the_value(tmp_path: Path) -> None:
    """A command a check names is split into the program it runs and its launcher."""
    image = _full_image(tmp_path, {"opt/backup.sh": "#!/bin/sh\n"})
    finding = Finding(
        value="ssh-ed25519 SHA256:abc backup", command="/bin/sh /opt/backup.sh --all"
    )

    resolved = LinuxResolver(image).resolve(finding)

    assert resolved.exists is True
    assert resolved.launcher == "/bin/sh"
    assert resolved.triage_notes == f"{_LOLBIN}; {_OUTSIDE_OS}"


def test_finding_is_dated_from_the_bodyfile(tmp_path: Path) -> None:
    """The recorded content time of the artifact becomes the last change."""
    bodyfile = make_bodyfile(
        tmp_path,
        [body_line("/etc/cron.d/job", modified=1_750_000_000, born=1_750_000_000)],
    )
    evidence = LinuxEvidence(PosixImage(tmp_path / "i", bodyfile))
    finding = Finding(
        path="/etc/cron.d/job", time_evidence=(FileWriteTime(path="/etc/cron.d/job"),)
    )

    dated = timestamp(finding, evidence)

    assert dated.change_evidence is ChangeEvidence.RESOLVED
    assert dated.last_change == "2025-06-15 15:06:40"
    assert dated.change_source == "bodyfile"


def test_content_time_before_creation_carries_a_backdating_hint(
    tmp_path: Path,
) -> None:
    """A file cannot be written before it exists, so that gap is called out."""
    bodyfile = make_bodyfile(
        tmp_path,
        [body_line("/etc/cron.d/job", modified=1_640_995_200, born=1_750_000_000)],
    )
    evidence = LinuxEvidence(PosixImage(tmp_path / "i", bodyfile))

    dated = timestamp(Finding(path="/etc/cron.d/job"), evidence)

    assert dated.last_change == "2022-01-01 00:00:00"
    assert any("backdating hint" in line for line in dated.change_candidates)


def test_without_a_bodyfile_nothing_is_dated(tmp_path: Path) -> None:
    """Without a bodyfile a finding stays undated. The copy's own time is not used."""
    make_tree(tmp_path / "i", {"etc/cron.d/job": "x"})
    evidence = LinuxEvidence(PosixImage(tmp_path / "i"))

    dated = timestamp(Finding(path="/etc/cron.d/job"), evidence)

    assert dated.last_change == ""
    assert dated.change_evidence is ChangeEvidence.NO_ARTIFACT
