"""Tests for linux/resolver.py: file facts and classification of Linux findings."""

from __future__ import annotations

import hashlib
import time
from pathlib import Path

import pytest
from pyrsistencesniper.core.models import Finding
from pyrsistencesniper.linux.resolver import LinuxResolver
from pyrsistencesniper.posix.filesystem import PosixImage

from ..posix.conftest import body_line, make_bodyfile, make_tree

_READ_TIME_LIMIT_SECONDS = 10.0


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
    assert resolved.sha256 == hashlib.sha256(b"elf").hexdigest()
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
    assert resolved.triage_notes == (
        "Runs through a program on the GTFOBins list; "
        "File runs from outside the system directories"
    )


def test_hidden_file_in_a_temporary_directory_is_noted(tmp_path: Path) -> None:
    """A hidden file in /tmp gets both the temporary-directory and hidden-path notes."""
    hidden_file = "tmp/.cache/update"
    image = _full_image(tmp_path, {hidden_file: "x"})

    resolved = LinuxResolver(image).resolve(Finding(value=f"/{hidden_file}"))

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

    from_whole = LinuxResolver(whole).resolve(finding)
    from_triage = LinuxResolver(triage).resolve(finding)

    assert (from_whole.exists, from_whole.triage_notes) == (
        False,
        "Referenced file was not found at the resolved path",
    )
    assert (from_triage.exists, from_triage.triage_notes) == (None, "")


def test_each_target_file_is_inspected_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two findings that run one program have its file hashed a single time."""
    image = _full_image(tmp_path, {"usr/sbin/cron": "elf"})
    hashed: list[str] = []
    sha256 = image.sha256
    monkeypatch.setattr(
        image, "sha256", lambda path: hashed.append(path) or sha256(path)
    )
    resolver = LinuxResolver(image)

    first = resolver.resolve(Finding(value="/usr/sbin/cron -f"))
    second = resolver.resolve(Finding(value="/usr/sbin/cron -n"))

    assert hashed == ["/usr/sbin/cron"]
    assert first.sha256 == second.sha256 != ""


def test_bare_command_is_found_on_the_search_path(tmp_path: Path) -> None:
    """A name without a directory resolves the way a shell would find it."""
    image = _full_image(tmp_path, {"usr/bin/curl": "elf"})

    resolved = LinuxResolver(image).resolve(Finding(value="curl -s http://192.0.2.1/"))

    assert resolved.exists is True
    assert resolved.is_in_os_directory is True


@pytest.mark.parametrize(
    "value",
    [
        pytest.param("cd / && run-parts --report /etc/cron.hourly", id="shell_builtin"),
        pytest.param("./run.sh --now", id="relative_path"),
    ],
)
def test_target_of_unknown_location_leaves_the_os_directory_cell_empty(
    tmp_path: Path, value: str
) -> None:
    """A bare name off the search path, or a relative path, has no directory answer."""
    resolved = LinuxResolver(_full_image(tmp_path, {})).resolve(Finding(value=value))

    assert (resolved.exists, resolved.is_in_os_directory, resolved.triage_notes) == (
        None,
        None,
        "",
    )


def test_long_run_of_version_digits_is_read_within_the_time_limit(
    tmp_path: Path,
) -> None:
    """A program name of fifty thousand digits and a letter is matched in time."""
    resolver = LinuxResolver(_full_image(tmp_path, {}))
    finding = Finding(value="", command="", resolve_target="7" * 50_000 + "x")

    started = time.perf_counter()
    resolved = resolver.resolve(finding)

    assert time.perf_counter() - started < _READ_TIME_LIMIT_SECONDS
    assert resolved.is_lolbin is False


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        pytest.param("/usr/bin/curl -s http://192.0.2.1/", True, id="listed_program"),
        pytest.param("bash -c '/opt/app/run'", True, id="listed_launcher"),
        pytest.param("/usr/bin/python3 /opt/job.py", True, id="versioned_interpreter"),
        pytest.param("/usr/bin//curl -s", True, id="doubled_slash"),
        pytest.param("/usr/./bin/curl -s", True, id="dot_component"),
        pytest.param("//usr/bin/curl -s", True, id="leading_doubled_slash"),
        pytest.param("/usr/sbin/../bin/curl -s", True, id="parent_component"),
        pytest.param("/opt/../usr/bin/curl -s", True, id="parent_of_another_tree"),
        pytest.param("/usr/bin/../curl -s", False, id="parent_out_of_the_path"),
        pytest.param("/bin//sh /opt/app/run", True, id="launcher_with_doubled_slash"),
        pytest.param("/usr/sbin/cron -f", False, id="ordinary_program"),
        pytest.param("/etc/cron.daily/curl", False, id="script_named_like_a_binary"),
        pytest.param("/curl -s", False, id="program_in_the_root_directory"),
        pytest.param("usr/bin/curl -s", False, id="relative_path"),
    ],
)
def test_lolbin_is_set_from_the_program_and_its_launcher(
    tmp_path: Path, value: str, expected: bool
) -> None:
    """An entry is flagged when what it runs, or what runs it, is on GTFOBins."""
    resolved = LinuxResolver(_full_image(tmp_path, {})).resolve(Finding(value=value))

    assert resolved.is_lolbin is expected
    assert ("GTFOBins" in resolved.triage_notes) is expected


def test_parent_part_after_a_linked_directory_leaves_the_link_target(
    tmp_path: Path,
) -> None:
    """A '..' after a linked directory climbs out of the link's target directory."""
    bodyfile = make_bodyfile(
        tmp_path,
        [
            body_line("/bin/sh"),
            body_line("/usr/sbin", "lrwxrwxrwx", target="/opt/tools/sbin"),
            body_line("/opt/tools/bin/curl"),
        ],
    )
    image = PosixImage(make_tree(tmp_path / "image", {"bin/sh": "elf"}), bodyfile)

    finding = Finding(value="/usr/sbin/../bin/curl -s")

    assert LinuxResolver(image).resolve(finding).is_lolbin is False


def test_lolbin_column_stays_empty_before_a_list_is_downloaded(
    tmp_path: Path, empty_cache: Path
) -> None:
    """Without a downloaded list no LOLBin claim is made."""
    finding = Finding(value="/usr/bin/curl -s http://192.0.2.1/")

    resolved = LinuxResolver(_full_image(tmp_path, {})).resolve(finding)

    assert resolved.is_lolbin is None
    assert "GTFOBins" not in resolved.triage_notes


def test_entry_that_runs_nothing_gets_no_lolbin_answer(tmp_path: Path) -> None:
    """A finding whose check says nothing is executed leaves the column empty."""
    finding = Finding(value="ssh-ed25519 AAAA key", command="")

    assert LinuxResolver(_full_image(tmp_path, {})).resolve(finding).is_lolbin is None


def test_resolve_target_overrides_the_value(tmp_path: Path) -> None:
    """A check that flags a file itself has that file inspected."""
    image = _full_image(tmp_path, {"etc/cron.daily/job": "#!/bin/sh\n"})
    finding = Finding(value="anything", resolve_target="/etc/cron.daily/job")

    assert LinuxResolver(image).resolve(finding).exists is True


def test_value_of_a_finding_that_runs_nothing_gets_no_file_facts(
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


def test_command_a_check_names_is_split_into_program_and_launcher(
    tmp_path: Path,
) -> None:
    """A command a check names is split into the program it runs and its launcher."""
    image = _full_image(tmp_path, {"opt/backup.sh": "#!/bin/sh\n"})
    finding = Finding(
        value="ssh-ed25519 SHA256:abc backup", command="/bin/sh /opt/backup.sh --all"
    )

    resolved = LinuxResolver(image).resolve(finding)

    assert resolved.exists is True
    assert resolved.launcher == "/bin/sh"
    assert resolved.triage_notes == (
        "Runs through a program on the GTFOBins list; "
        "File runs from outside the system directories"
    )
