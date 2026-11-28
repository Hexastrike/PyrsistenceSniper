"""Tests for the CLI: argument checks, scan wiring, exit codes and what it prints."""

from __future__ import annotations

import csv
import errno
import os
import runpy
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path
from unittest.mock import ANY, MagicMock, call, patch

import pytest
from pyrsistencesniper.cli import main
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import (
    CheckFailure,
    Finding,
    ScanReport,
    Severity,
    SourceRecord,
    SourceStatus,
)
from pyrsistencesniper.core.platform import Platform, ScanContext
from pyrsistencesniper.core.profile import CheckPolicy, DetectionProfile
from pyrsistencesniper.detection.platforms import UnknownPlatformError, detect_platform
from pyrsistencesniper.plugins import PLUGIN_REGISTRY

from .posix.conftest import make_tree

pytestmark = pytest.mark.usefixtures("restored_package_logger")

_TASK_XML = r"C:\Windows\System32\Tasks\Microsoft\Windows\Foo\Bar"
_SOFTWARE = SourceRecord(name="SOFTWARE", status=SourceStatus.OPENED)
_TRACEBACK_HINT = "Re-run with -v for a full traceback.\n"
_NAME_WITH_CONTROLS = "evil\x1b[2J\nforged line"

_CLOSED_PIPE_ERRNO = errno.EINVAL if os.name == "nt" else errno.EPIPE
_CLOSED_PIPE_FAILURE = (
    f"Error: [Errno {_CLOSED_PIPE_ERRNO}] {os.strerror(_CLOSED_PIPE_ERRNO)}\n"
    f"{_TRACEBACK_HINT}"
)
_LINE_BUFFERED = 1
_BUFFERED_UNTIL_THE_LAST_FLUSH = 1 << 20


def _lose_nothing() -> None:
    """Lose no coverage, as a scan that reads every source does."""


class _StubContext(ScanContext):
    """Context of a platform that exists only in these tests."""

    platform = "stub"

    def __init__(self, hostname: str, records: tuple[SourceRecord, ...]) -> None:
        self.reads: list[str] = []
        self._hostname = hostname
        self._records = records

    @property
    def hostname(self) -> str:
        """Return the host name the test gave the scan, noting the read."""
        self.reads.append("hostname")
        return self._hostname

    def inventory(self) -> tuple[SourceRecord, ...]:
        """Return the source records the test gave the scan, noting the read."""
        self.reads.append("inventory")
        return self._records

    def resolve(self, finding: Finding) -> Finding:
        """Hand the finding on unchanged; the pipeline is a stand-in here."""
        return finding

    def timestamp(self, finding: Finding) -> Finding:
        """Hand the finding on unchanged; the pipeline is a stand-in here."""
        return finding


@dataclass
class _StubScan:
    """A scan whose platform, pipeline and renderer are stand-ins a test arranges."""

    target: Path
    default_profile: Path
    hostname: str = ""
    inventory: tuple[SourceRecord, ...] = (_SOFTWARE,)
    findings: tuple[Finding, ...] = ()
    while_building_context: Callable[[], None] = _lose_nothing
    while_scanning: Callable[[], None] = _lose_nothing
    built_with: tuple[Path, str, Path | None] | None = None
    context: _StubContext | None = None
    detect: MagicMock = field(default_factory=MagicMock)
    pipeline: MagicMock = field(default_factory=MagicMock)
    render: MagicMock = field(default_factory=MagicMock)
    refresh: MagicMock = field(default_factory=MagicMock)
    other_refresh: MagicMock = field(default_factory=MagicMock)

    def platforms(self) -> tuple[Platform, Platform]:
        """Return the scanned stub platform and a second one that owns --bodyfile."""
        scanned = Platform(
            name="stub",
            default_profile=self.default_profile,
            detects=lambda _path: True,
            build_context=self._build_context,
            metadata_option="mft",
            change_basis="Dated by the stub.",
            change_artifacts="stub log",
            refresh_data=self.refresh,
        )
        other = Platform(
            name="other",
            default_profile=self.default_profile,
            detects=lambda _path: False,
            build_context=self._build_context,
            metadata_option="bodyfile",
            change_basis="",
            change_artifacts="",
            refresh_data=self.other_refresh,
        )
        return scanned, other

    def _build_context(
        self, path: Path, hostname: str, metadata_file: Path | None
    ) -> ScanContext:
        """Note what the CLI asked for and return the arranged context."""
        self.built_with = (path, hostname, metadata_file)
        self.while_building_context()
        self.context = _StubContext(self.hostname, self.inventory)
        return self.context

    def run_pipeline(self, _context: ScanContext, **_options: object) -> list[Finding]:
        """Stand in for the pipeline: lose what the test arranged, then report."""
        self.while_scanning()
        return list(self.findings)

    @property
    def report(self) -> ScanReport:
        """Return the report the CLI handed to the renderer."""
        report: ScanReport = self.render.call_args.args[0]
        return report


@pytest.fixture
def scan(tmp_path: Path) -> Iterator[_StubScan]:
    """Stand in for the platform, the pipeline and the renderer of a CLI scan."""
    target = tmp_path / "image"
    target.mkdir()
    default_profile = tmp_path / "default_profile.yaml"
    default_profile.write_text("", encoding="utf-8")
    stub = _StubScan(target.resolve(), default_profile)
    scanned, other = stub.platforms()
    stub.detect.return_value = scanned
    stub.pipeline.side_effect = stub.run_pipeline
    with (
        patch("pyrsistencesniper.cli.PLATFORMS", (scanned, other)),
        patch("pyrsistencesniper.cli.detect_platform", stub.detect),
        patch("pyrsistencesniper.cli.run_pipeline", stub.pipeline),
        patch("pyrsistencesniper.cli.render", stub.render),
    ):
        yield stub


@pytest.fixture
def banner() -> Iterator[MagicMock]:
    """Stand in for the banner, so a test sees whether the CLI showed it."""
    with patch("pyrsistencesniper.cli.print_banner") as print_banner:
        yield print_banner


def _run(*arguments: object) -> int:
    """Run the CLI with the given arguments and return the number it exits with."""
    with patch("sys.argv", ["pyrsistencesniper", *map(str, arguments)]):
        try:
            main()
        except SystemExit as stop:
            return int(stop.code or 0)
    return 0


def _run_into_a_closed_pipe(
    *arguments: object, buffering: int = _BUFFERED_UNTIL_THE_LAST_FLUSH
) -> int:
    """Run the CLI into a closed pipe, then flush its stdout as Python does at exit."""
    read_end, write_end = os.pipe()
    os.close(read_end)
    with os.fdopen(write_end, "w", encoding="utf-8", buffering=buffering) as stdout:
        with patch("sys.stdout", stdout):
            exit_code = _run(*arguments)
        stdout.flush()
    return exit_code


def _file(directory: Path, name: str, content: str = "") -> Path:
    """Write a small file an option can name and return its path."""
    path = directory / name
    path.write_text(content, encoding="utf-8")
    return path


def _linux_root(tmp_path: Path) -> Path:
    """Build a minimal Linux tree with one system cron entry."""
    return make_tree(
        tmp_path / "image",
        {
            "etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
            "etc/hostname": "web01\n",
            "etc/cron.d/agent": "*/5 * * * * root /usr/local/bin/agent\n",
        },
    )


def test_scan_with_no_options_uses_the_documented_defaults(
    scan: _StubScan, banner: MagicMock
) -> None:
    """A bare scan detects the system, loads its profile and prints to the console."""
    assert _run(scan.target) == 0

    assert scan.detect.call_args == call(scan.target, "")
    assert scan.built_with == (scan.target, "", None)
    assert scan.pipeline.call_args == call(
        scan.context,
        profile=DetectionProfile(),
        technique_filter=(),
        min_severity=Severity.MEDIUM,
        timeline=True,
        progress=ANY,
    )
    assert scan.render.call_args == call(ANY, "console", None)
    banner.assert_called_once_with()


def test_scan_hands_every_option_to_the_stage_it_belongs_to(
    scan: _StubScan, tmp_path: Path
) -> None:
    """Each option reaches the platform choice, the context, the pipeline or render."""
    mft = _file(tmp_path, "mft.bin")
    profile = _file(tmp_path, "custom.yaml", "checks:\n  noisy:\n    enabled: false\n")
    output = tmp_path / "out.csv"

    options: list[object] = ["--os", "stub", "--hostname", "HOST1", "--mft", mft]
    options += ["--profile", profile, "--technique", "T1547", "run_keys"]
    options += ["--min-severity", "info", "--format", "csv", "--output", output]

    assert _run(scan.target, *options) == 0

    assert scan.detect.call_args == call(scan.target, "stub")
    assert scan.built_with == (scan.target, "HOST1", mft)
    assert scan.pipeline.call_args == call(
        scan.context,
        profile=DetectionProfile(checks={"noisy": CheckPolicy(enabled=False)}),
        technique_filter=("T1547", "run_keys"),
        min_severity=Severity.INFO,
        timeline=True,
        progress=ANY,
    )
    assert scan.render.call_args == call(ANY, "csv", output)


@pytest.mark.parametrize(
    ("name", "level"),
    [
        ("info", Severity.INFO),
        ("low", Severity.LOW),
        ("medium", Severity.MEDIUM),
        ("high", Severity.HIGH),
    ],
)
def test_min_severity_names_the_level_the_pipeline_gates_on(
    scan: _StubScan, name: str, level: Severity
) -> None:
    """Each accepted name selects its own level."""
    assert _run(scan.target, "--min-severity", name) == 0

    assert scan.pipeline.call_args.kwargs["min_severity"] is level


def test_no_timeline_switches_the_timeline_stage_off(scan: _StubScan) -> None:
    """The flag reaches the pipeline, which then consults no time source."""
    assert _run(scan.target, "--no-timeline") == 0

    assert scan.pipeline.call_args.kwargs["timeline"] is False


def test_report_carries_what_the_scan_found_read_and_how_it_dates(
    scan: _StubScan,
) -> None:
    """Findings, inventory, host name and the platform's change texts reach render."""
    scan.hostname = "HOST1"
    scan.findings = (Finding(path="HKLM\\Run", value="evil.exe"),)

    assert _run(scan.target) == 0

    assert scan.report == ScanReport(
        findings=(Finding(path="HKLM\\Run", value="evil.exe"),),
        inventory=(_SOFTWARE,),
        failures=(),
        hostname="HOST1",
        change_basis="Dated by the stub.",
        change_artifacts="stub log",
    )


def test_hostname_is_read_before_the_inventory_is_taken(scan: _StubScan) -> None:
    """The inventory comes last, so it records the source the hostname is read from."""
    assert _run(scan.target) == 0

    assert scan.context is not None
    assert scan.context.reads == ["hostname", "inventory"]


@pytest.mark.parametrize(
    "records",
    [
        (_SOFTWARE,),
        (SourceRecord(name="SAM", status=SourceStatus.NOT_COLLECTED), _SOFTWARE),
        (
            SourceRecord(
                name="SYSTEM",
                status=SourceStatus.REPAIRED,
                caveat="Uncommitted transactions",
            ),
        ),
    ],
    ids=["every source read", "optional source absent", "source repaired"],
)
def test_scan_that_lost_no_coverage_exits_zero_and_stays_quiet(
    scan: _StubScan,
    capsys: pytest.CaptureFixture[str],
    records: tuple[SourceRecord, ...],
) -> None:
    """An absent optional source or a repaired one leaves the exit code at zero."""
    scan.inventory = records

    assert _run(scan.target) == 0

    assert capsys.readouterr().err == ""


def test_lost_source_exits_two_and_is_named(
    scan: _StubScan, capsys: pytest.CaptureFixture[str]
) -> None:
    """Each lost source is named, and the run exits 2 after its report is written."""
    scan.inventory = (
        _SOFTWARE,
        SourceRecord(
            name="NTUSER.DAT",
            owner="alice",
            status=SourceStatus.OPEN_FAILED,
            error="OSError: bad",
        ),
        SourceRecord(name="SYSTEM", status=SourceStatus.NOT_COLLECTED, essential=True),
    )

    assert _run(scan.target) == 2

    assert capsys.readouterr().err == (
        "Scan incomplete: 2 source(s) could not be read\n"
        "  NTUSER.DAT [alice]: OPEN_FAILED: OSError: bad\n"
        "  SYSTEM: NOT_COLLECTED\n"
    )
    assert scan.render.call_count == 1


def _fail_a_check() -> None:
    """Lose a whole check, as the pipeline does when one raises."""
    ledger.record_check_failure("run_keys", RuntimeError("boom"))


def _read_a_key_in_part() -> None:
    """Lose part of a named source, as the registry reader does on a bad cell."""
    ledger.record_partial_read("registry key Run", OSError("bad cell"))


def _lose_an_artifact() -> None:
    """Lose one artifact of one check, as a parser does on a damaged file."""
    ledger.record_artifact_failure("ghost_task", _TASK_XML, ValueError("no element"))


@pytest.mark.parametrize(
    ("lose", "failure"),
    [
        (_fail_a_check, CheckFailure(check_id="run_keys", error="RuntimeError: boom")),
        (
            _read_a_key_in_part,
            CheckFailure(artifact="registry key Run", error="OSError: bad cell"),
        ),
        (
            _lose_an_artifact,
            CheckFailure(
                check_id="ghost_task",
                artifact=_TASK_XML,
                error="ValueError: no element",
            ),
        ),
    ],
    ids=["failed check", "source read in part", "lost artifact"],
)
def test_coverage_lost_during_the_scan_exits_two_and_reaches_the_report(
    scan: _StubScan,
    capsys: pytest.CaptureFixture[str],
    lose: Callable[[], None],
    failure: CheckFailure,
) -> None:
    """What a check failed to read is rendered with the report and fails the run."""
    scan.while_scanning = lose

    assert _run(scan.target) == 2

    assert scan.report.failures == (failure,)
    assert capsys.readouterr().err.endswith(
        "Scan incomplete: 1 check(s) or artifact(s) failed\n"
        f"  {failure.label}: {failure.error}\n"
    )


def test_coverage_lost_while_the_context_is_built_is_kept(scan: _StubScan) -> None:
    """The ledger is emptied before the context is built, so a loss there is kept."""
    scan.while_building_context = _lose_an_artifact

    assert _run(scan.target) == 2

    assert [failure.label for failure in scan.report.failures] == [
        f"ghost_task artifact {_TASK_XML}"
    ]


def test_scan_starts_with_an_empty_ledger(
    scan: _StubScan, capsys: pytest.CaptureFixture[str]
) -> None:
    """What an earlier scan recorded is left out of this scan's report."""
    ledger.record_check_failure("stale_check", "left by an earlier scan")
    ledger.record_skip(Path("stale.lnk"), OSError("left by an earlier scan"))

    assert _run(scan.target) == 0

    assert scan.report.failures == ()
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize(
    ("skipped", "listed"),
    [
        (["b", "a"], "2 path(s) could not be read and were skipped: a, b"),
        (
            ["g", "f", "e", "d", "c", "b", "a"],
            "7 path(s) could not be read and were skipped: a, b, c, d, e (+2 more)",
        ),
    ],
    ids=["few", "more than are listed"],
)
def test_skipped_paths_are_warned_about_without_failing_the_scan(
    scan: _StubScan,
    capsys: pytest.CaptureFixture[str],
    skipped: list[str],
    listed: str,
) -> None:
    """Skipped paths are named in a warning, and a long list is cut short."""

    def skip_paths() -> None:
        """Record each path as one the host refused to read."""
        for name in skipped:
            ledger.record_skip(Path(name), OSError("unreadable"))

    scan.while_scanning = skip_paths

    assert _run(scan.target) == 0

    assert capsys.readouterr().err == f"Warning: {listed}\n"


def test_warning_and_summary_escape_the_controls_of_names_from_the_image(
    scan: _StubScan, capsys: pytest.CaptureFixture[str]
) -> None:
    """The warning and summary print an image name escaped, each on one line."""

    def lose_named_sources() -> None:
        """Skip a path and lose an artifact, both named with terminal controls."""
        ledger.record_skip(Path(_NAME_WITH_CONTROLS), OSError("unreadable"))
        ledger.record_artifact_failure(
            "ghost_task", _NAME_WITH_CONTROLS, ValueError("bad")
        )

    scan.inventory = (
        SourceRecord(
            name="NTUSER.DAT",
            owner=_NAME_WITH_CONTROLS,
            status=SourceStatus.OPEN_FAILED,
        ),
    )
    scan.while_scanning = lose_named_sources

    assert _run(scan.target) == 2

    escaped = "evil\\x1b[2J\\nforged line"
    assert capsys.readouterr().err.endswith(
        f"Warning: 1 path(s) could not be read and were skipped: {escaped}\n"
        "Scan incomplete: 1 source(s) could not be read\n"
        f"  NTUSER.DAT [{escaped}]: OPEN_FAILED\n"
        "Scan incomplete: 1 check(s) or artifact(s) failed\n"
        f"  ghost_task artifact {escaped}: ValueError: bad\n"
    )


def test_interrupted_scan_exits_130_without_a_report(scan: _StubScan) -> None:
    """Ctrl-C ends the run with the shell's interrupt code and renders nothing."""

    def interrupt() -> None:
        """Stand in for the analyst pressing Ctrl-C mid-scan."""
        raise KeyboardInterrupt

    scan.while_scanning = interrupt

    assert _run(scan.target) == 130

    scan.render.assert_not_called()


@pytest.mark.parametrize(
    ("verbosity", "hint"), [((), _TRACEBACK_HINT), (("-v",), "")], ids=["quiet", "-v"]
)
def test_scan_that_raises_exits_one_with_the_error_on_stderr(
    scan: _StubScan,
    capsys: pytest.CaptureFixture[str],
    verbosity: tuple[str, ...],
    hint: str,
) -> None:
    """A fatal error is one line, with a pointer to -v unless -v was given."""

    def crash() -> None:
        """Fail the way an unexpected defect in a stage would."""
        raise RuntimeError("stage blew up")

    scan.while_scanning = crash

    assert _run(scan.target, *verbosity) == 1

    assert capsys.readouterr().err.endswith(f"Error: stage blew up\n{hint}")
    scan.render.assert_not_called()


def test_fatal_error_without_a_message_is_named_by_its_type(
    scan: _StubScan, capsys: pytest.CaptureFixture[str]
) -> None:
    """An exception that carries no text is reported under the name of its class."""

    def run_out_of_memory() -> None:
        """Fail the way an exhausted host does, with no message."""
        raise MemoryError

    scan.while_scanning = run_out_of_memory

    assert _run(scan.target) == 1

    assert capsys.readouterr().err == f"Error: MemoryError\n{_TRACEBACK_HINT}"


def test_fatal_error_reaches_stderr_with_its_controls_escaped(
    scan: _StubScan, capsys: pytest.CaptureFixture[str]
) -> None:
    """A fatal error naming a file of the image with an ESC in it shows the escape."""

    def fail_on_a_crafted_name() -> None:
        """Fail with a message that carries a name taken from the image."""
        raise ValueError(f"bad header in {_NAME_WITH_CONTROLS}")

    scan.while_scanning = fail_on_a_crafted_name

    assert _run(scan.target) == 1

    assert capsys.readouterr().err == (
        r"Error: bad header in evil\x1b[2J\nforged line" + f"\n{_TRACEBACK_HINT}"
    )


@pytest.mark.parametrize("option", ["profile", "mft", "bodyfile"])
def test_option_naming_a_missing_file_exits_one_before_scanning(
    scan: _StubScan,
    banner: MagicMock,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    option: str,
) -> None:
    """A mistyped path stops the run before the scan starts."""
    missing = tmp_path / "mistyped"

    assert _run(scan.target, f"--{option}", missing) == 1

    assert capsys.readouterr().err == (
        f"Error: --{option} file does not exist: {missing}\n{_TRACEBACK_HINT}"
    )
    assert scan.built_with is None
    scan.pipeline.assert_not_called()
    banner.assert_not_called()


def test_directory_given_as_a_profile_is_refused(
    scan: _StubScan, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """An option that must name a file is refused when it names a folder."""
    assert _run(scan.target, "--profile", tmp_path) == 1

    assert capsys.readouterr().err.startswith(
        f"Error: --profile file does not exist: {tmp_path}\n"
    )
    scan.pipeline.assert_not_called()


def test_output_naming_a_folder_exits_one_before_scanning(
    scan: _StubScan, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """A report path that is a folder stops the run before the scan starts."""
    assert _run(scan.target, "--format", "csv", "--output", tmp_path) == 1

    assert capsys.readouterr().err == (
        f"Error: --output is a directory: {tmp_path}\n{_TRACEBACK_HINT}"
    )
    assert scan.built_with is None


def test_output_in_a_missing_folder_exits_one_before_scanning(
    scan: _StubScan, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """A report path whose folder is missing stops the run before the scan."""
    output = tmp_path / "missing" / "report.csv"

    assert _run(scan.target, "--output", output) == 1

    assert capsys.readouterr().err == (
        f"Error: --output directory does not exist: {output.parent}\n{_TRACEBACK_HINT}"
    )
    assert scan.built_with is None


def _access_denying(path: Path, mode: int) -> Callable[[Path, int], bool]:
    """Return a stand-in for os.access that denies one path the access named."""

    def access(asked_path: Path, asked_mode: int) -> bool:
        """Deny the arranged access to the arranged path and grant every other."""
        return not (asked_path == path and asked_mode & mode)

    return access


@pytest.mark.parametrize(
    "access_mode", [os.W_OK, os.X_OK], ids=["write denied", "search denied"]
)
def test_output_in_an_unwritable_folder_exits_one_before_scanning(
    scan: _StubScan,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    access_mode: int,
) -> None:
    """A report path whose folder is unwritable stops the run before the scan."""
    output = tmp_path / "report.csv"

    with patch.object(os, "access", side_effect=_access_denying(tmp_path, access_mode)):
        assert _run(scan.target, "--output", output) == 1

    assert capsys.readouterr().err == (
        f"Error: --output directory is unwritable: {tmp_path}\n{_TRACEBACK_HINT}"
    )
    assert scan.built_with is None


def test_output_naming_an_unwritable_file_exits_one_before_scanning(
    scan: _StubScan, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """A report path that is an unwritable file stops the run before the scan."""
    output = _file(tmp_path, "report.csv")

    with patch.object(os, "access", side_effect=_access_denying(output, os.W_OK)):
        assert _run(scan.target, "--output", output) == 1

    assert capsys.readouterr().err == (
        f"Error: --output file is unwritable: {output}\n{_TRACEBACK_HINT}"
    )
    assert scan.built_with is None


def test_writable_output_file_in_an_unwritable_folder_is_accepted(
    scan: _StubScan, tmp_path: Path
) -> None:
    """Overwriting an existing report file needs write access to that file alone."""
    output = _file(tmp_path, "report.csv", "an earlier report\n")

    with patch.object(os, "access", side_effect=_access_denying(tmp_path, os.W_OK)):
        assert _run(scan.target, "--format", "csv", "--output", output) == 0

    assert scan.render.call_args == call(ANY, "csv", output)


@pytest.mark.skipif(
    sys.version_info >= (3, 14), reason="Path.is_dir() returns False for any OSError"
)
def test_report_path_the_host_refuses_exits_one_before_scanning(
    scan: _StubScan, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """A report path the host refuses to look up stops the run before the scan."""
    output = tmp_path / "locked" / "report.csv"
    output.parent.mkdir()
    refusal = PermissionError(errno.EACCES, "Permission denied", str(output))
    look_up = Path.stat

    def refuse_the_report_path(path: Path, **options: bool) -> os.stat_result:
        """Refuse the report path, as a folder without search permission does."""
        if path == output:
            raise refusal
        return look_up(path, **options)

    with patch.object(Path, "stat", autospec=True, side_effect=refuse_the_report_path):
        assert _run(scan.target, "--output", output) == 1

    assert capsys.readouterr().err == f"Error: {refusal}\n{_TRACEBACK_HINT}"
    assert scan.built_with is None


def test_workbook_without_an_output_file_exits_one_before_scanning(
    scan: _StubScan, capsys: pytest.CaptureFixture[str]
) -> None:
    """A workbook needs an output file, which is checked before the scan runs."""
    assert _run(scan.target, "--format", "xlsx") == 1

    assert capsys.readouterr().err == (
        f"Error: the xlsx format requires --output <file>\n{_TRACEBACK_HINT}"
    )
    assert scan.built_with is None


def test_mft_with_the_timeline_switched_off_exits_one_before_scanning(
    scan: _StubScan, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """An $MFT only dates findings, so giving one with no timeline is refused."""
    mft = _file(tmp_path, "mft.bin")

    assert _run(scan.target, "--mft", mft, "--no-timeline") == 1

    assert capsys.readouterr().err == (
        "Error: --mft needs the timeline, which --no-timeline switches off\n"
        f"{_TRACEBACK_HINT}"
    )
    assert scan.built_with is None


def test_metadata_file_of_another_platform_is_refused(
    scan: _StubScan, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """A metadata file of another platform is refused before the context is built."""
    bodyfile = _file(tmp_path, "bodyfile.txt")

    assert _run(scan.target, "--bodyfile", bodyfile) == 1

    assert capsys.readouterr().err == (
        f"Error: --bodyfile does not apply to a stub image\n{_TRACEBACK_HINT}"
    )
    assert scan.built_with is None


def test_metadata_option_shared_by_two_platforms_is_accepted_for_each(
    scan: _StubScan, tmp_path: Path
) -> None:
    """Every POSIX system reads a bodyfile, so a shared option is accepted for each."""
    scanned: Platform = scan.detect.return_value
    sibling = replace(scanned, name="sibling")
    mft = _file(tmp_path, "mft.bin")

    with patch("pyrsistencesniper.cli.PLATFORMS", (scanned, sibling)):
        assert _run(scan.target, "--mft", mft) == 0

    assert scan.built_with == (scan.target, "", mft)


def test_missing_scan_target_exits_one(
    scan: _StubScan, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """A missing target is refused before any platform is asked."""
    missing = tmp_path / "no_such_image"

    assert _run(missing) == 1

    assert capsys.readouterr().err == (
        f"Error: Scan target does not exist or is unreadable: {missing}\n"
        f"{_TRACEBACK_HINT}"
    )
    scan.detect.assert_not_called()


@pytest.mark.parametrize(
    "error", [OSError("refused"), RuntimeError("Symlink loop")], ids=["os", "loop"]
)
def test_target_whose_links_fail_to_resolve_is_probed_by_the_name_given(
    scan: _StubScan, error: Exception
) -> None:
    """A target whose links resolve to an error is probed by the name given."""
    with patch.object(Path, "resolve", side_effect=error):
        assert _run(scan.target) == 0

    assert scan.detect.call_args == call(scan.target, "")


def test_scan_target_in_a_link_loop_exits_one(
    scan: _StubScan, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """A target link that points at itself is refused as an unreadable target."""
    loop = tmp_path / "loop"
    try:
        loop.symlink_to(loop)
    except OSError:
        pytest.skip("this host refuses to create symbolic links")

    assert _run(loop) == 1

    assert capsys.readouterr().err == (
        f"Error: Scan target does not exist or is unreadable: {loop}\n{_TRACEBACK_HINT}"
    )
    scan.detect.assert_not_called()


def test_scan_without_a_target_is_a_usage_error(
    scan: _StubScan, capsys: pytest.CaptureFixture[str]
) -> None:
    """With nothing to scan the parser explains the usage and exits 1."""
    assert _run() == 1

    assert (
        "error: the following arguments are required: path" in capsys.readouterr().err
    )
    scan.pipeline.assert_not_called()


def test_mistyped_option_is_a_usage_error_that_exits_one(
    scan: _StubScan, capsys: pytest.CaptureFixture[str]
) -> None:
    """Exit code 2 is kept for a report that was written but is incomplete."""
    assert _run(scan.target, "--bogus") == 1

    printed = capsys.readouterr().err
    assert printed.startswith("usage: pyrsistencesniper ")
    assert "error: unrecognized arguments: --bogus" in printed
    scan.pipeline.assert_not_called()
    scan.render.assert_not_called()


@pytest.mark.parametrize("format_name", ["console", "csv", "html", "xlsx"])
def test_every_report_format_can_be_chosen(
    scan: _StubScan, tmp_path: Path, format_name: str
) -> None:
    """Each format the output package writes is a choice of --format."""
    output = tmp_path / "report.out"

    assert _run(scan.target, "--format", format_name, "--output", output) == 0

    assert scan.render.call_args == call(ANY, format_name, output)


def test_unknown_report_format_is_a_usage_error(
    scan: _StubScan, capsys: pytest.CaptureFixture[str]
) -> None:
    """A format nothing writes is refused by the parser, before any scan."""
    assert _run(scan.target, "--format", "pdf") == 1

    assert "argument --format: invalid choice: 'pdf'" in capsys.readouterr().err
    scan.pipeline.assert_not_called()


def test_help_is_shown_without_a_banner_or_a_scan(
    scan: _StubScan, banner: MagicMock, capsys: pytest.CaptureFixture[str]
) -> None:
    """Asking for the usage prints the usage alone, also on a terminal."""
    assert _run("--help") == 0

    assert capsys.readouterr().out.startswith("usage: pyrsistencesniper ")
    banner.assert_not_called()
    scan.pipeline.assert_not_called()


def test_package_runs_the_cli_as_a_module(capsys: pytest.CaptureFixture[str]) -> None:
    """Running python -m pyrsistencesniper starts the same command line."""
    with (
        patch("sys.argv", ["pyrsistencesniper", "--help"]),
        pytest.raises(SystemExit) as stop,
    ):
        runpy.run_module("pyrsistencesniper", run_name="__main__")

    assert stop.value.code == 0
    assert capsys.readouterr().out.startswith("usage: pyrsistencesniper ")


def test_update_lolbins_refreshes_reference_data_and_exits_without_a_scan(
    scan: _StubScan, banner: MagicMock, capsys: pytest.CaptureFixture[str]
) -> None:
    """Each platform downloads its reference data and every result is printed."""
    scan.refresh.return_value = "Stub list: 3 names saved"
    scan.other_refresh.return_value = "Other list: 5 names saved"

    assert _run("--update-lolbins") == 0

    assert capsys.readouterr().out == (
        "Stub list: 3 names saved\nOther list: 5 names saved\n"
    )
    scan.refresh.assert_called_once_with()
    scan.other_refresh.assert_called_once_with()
    scan.pipeline.assert_not_called()
    banner.assert_not_called()


def test_failed_reference_data_refresh_exits_one(
    scan: _StubScan, capsys: pytest.CaptureFixture[str]
) -> None:
    """A download that fails is reported as an error and exits one."""
    scan.refresh.side_effect = OSError("LOLBAS is unreachable")

    assert _run("--update-lolbins") == 1

    assert capsys.readouterr().err == (
        f"Error: LOLBAS is unreachable\n{_TRACEBACK_HINT}"
    )


def test_list_checks_prints_every_check_once_and_no_banner(
    banner: MagicMock, capsys: pytest.CaptureFixture[str]
) -> None:
    """The listing is sorted, names each check's technique and platform, then stops."""
    assert _run("--list-checks") == 0

    lines = capsys.readouterr().out.splitlines()
    assert [line.split()[0] for line in lines] == sorted(PLUGIN_REGISTRY)
    assert (
        "cron_system_table              [T1053.003] Cron System Table (linux)" in lines
    )
    banner.assert_not_called()


@pytest.mark.parametrize(
    "buffering",
    [_LINE_BUFFERED, _BUFFERED_UNTIL_THE_LAST_FLUSH],
    ids=["a line fails to write", "the last flush fails"],
)
def test_check_listing_written_to_a_closed_pipe_exits_one(
    capsys: pytest.CaptureFixture[str], buffering: int
) -> None:
    """A listing written to a closed pipe exits like every other fatal error."""
    assert _run_into_a_closed_pipe("--list-checks", buffering=buffering) == 1

    assert capsys.readouterr().err == _CLOSED_PIPE_FAILURE


def test_interrupted_check_listing_exits_130() -> None:
    """Ctrl-C during the check listing exits with the shell's interrupt code."""
    with patch("pyrsistencesniper.cli.discover_plugins", side_effect=KeyboardInterrupt):
        assert _run("--list-checks") == 130


def _print_a_report(*_arguments: object) -> None:
    """Write a report line to stdout, as rendering without --output does."""
    sys.stdout.write("No findings.\n")


def test_report_written_to_a_closed_pipe_exits_one(
    scan: _StubScan, capsys: pytest.CaptureFixture[str]
) -> None:
    """A report written to a closed pipe exits like every other fatal error."""
    scan.render.side_effect = _print_a_report

    assert _run_into_a_closed_pipe(scan.target) == 1

    assert capsys.readouterr().err == _CLOSED_PIPE_FAILURE


def test_refresh_result_written_to_a_closed_pipe_exits_one(
    scan: _StubScan, capsys: pytest.CaptureFixture[str]
) -> None:
    """A refresh result written to a closed pipe exits like every other fatal error."""
    scan.refresh.return_value = "Stub list: 3 names saved"

    assert _run_into_a_closed_pipe("--update-lolbins") == 1

    assert capsys.readouterr().err == _CLOSED_PIPE_FAILURE


def test_scan_reporting_into_a_file_runs_without_a_stdout(
    scan: _StubScan, tmp_path: Path
) -> None:
    """A run started with stdout closed writes its report into a file and exits 0."""
    output = tmp_path / "out.csv"

    with patch("sys.stdout", None):
        assert _run(scan.target, "--format", "csv", "--output", output) == 0

    assert scan.render.call_args == call(ANY, "csv", output)


def test_linux_image_is_scanned_end_to_end_into_a_csv_file(tmp_path: Path) -> None:
    """A Linux image is reported under its own hostname, the missing programs first."""
    root = _linux_root(tmp_path)
    report = tmp_path / "out.csv"

    assert _run(root, "--format", "csv", "--output", report) == 0

    with report.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert [
        (row["Severity"], row["Check ID"], row["Value"], row["Hostname"])
        for row in rows
    ] == [
        ("ERROR", "", "Programs were not collected", "web01"),
        ("MEDIUM", "cron_system_table", "/usr/local/bin/agent", "web01"),
    ]
    assert (rows[1]["Access Gained"], rows[1]["Exists"]) == ("ROOT", "")


def test_mft_is_refused_for_a_linux_image(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An $MFT says nothing about a Linux tree, so passing one is an error."""
    mft = _file(tmp_path, "mft.bin")

    assert _run(_linux_root(tmp_path), "--mft", mft) == 1

    assert capsys.readouterr().err == (
        f"Error: --mft does not apply to a linux image\n{_TRACEBACK_HINT}"
    )


def test_target_of_no_known_system_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An empty directory exits 1 with the platform choice's refusal as its error."""
    with pytest.raises(UnknownPlatformError) as refusal:
        detect_platform(tmp_path)

    assert _run(tmp_path) == 1

    assert capsys.readouterr().err == f"Error: {refusal.value}\n{_TRACEBACK_HINT}"


def test_empty_windows_image_exits_two_with_each_machine_hive_named(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An empty image exits 2, which tells a mistyped path apart from a clean host."""
    assert _run(tmp_path, "--os", "windows", "--format", "csv") == 2

    captured = capsys.readouterr()
    assert captured.err == (
        "Scan incomplete: 4 source(s) could not be read\n"
        "  DEFAULT: NOT_COLLECTED\n"
        "  SAM: NOT_COLLECTED\n"
        "  SOFTWARE: NOT_COLLECTED\n"
        "  SYSTEM: NOT_COLLECTED\n"
    )
    rows = list(csv.DictReader(captured.out.splitlines()))
    assert [(row["Severity"], row["Path"]) for row in rows] == [
        ("ERROR", "DEFAULT"),
        ("ERROR", "SAM"),
        ("ERROR", "SOFTWARE"),
        ("ERROR", "SYSTEM"),
    ]
