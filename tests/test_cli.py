"""Tests for the CLI: argument checks, scan wiring, exit codes and what it prints."""

from __future__ import annotations

import csv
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
from pyrsistencesniper.plugins import PLUGIN_REGISTRY

from .posix.conftest import make_tree

pytestmark = pytest.mark.usefixtures("restored_package_logger")

_TASK_XML = r"C:\Windows\System32\Tasks\Microsoft\Windows\Foo\Bar"
_SOFTWARE = SourceRecord(name="SOFTWARE", status=SourceStatus.OPENED)
_TRACEBACK_HINT = "Re-run with -v for a full traceback.\n"


def _nothing() -> None:
    """Lose no coverage: the default for a scan that reads everything."""


class _StubContext(ScanContext):
    """Context of a platform that exists only in these tests."""

    platform = "stub"

    def __init__(self, hostname: str, records: tuple[SourceRecord, ...]) -> None:
        self.root = Path()
        self._hostname = hostname
        self._records = records

    @property
    def hostname(self) -> str:
        """Return the host name the test gave the scan."""
        return self._hostname

    def inventory(self) -> tuple[SourceRecord, ...]:
        """Return the source records the test gave the scan."""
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
    # Run while the context is built and while the pipeline runs, so a test can
    # lose coverage at the moment a real scan would.
    while_building: Callable[[], None] = _nothing
    while_scanning: Callable[[], None] = _nothing
    built_with: tuple[Path, str, Path | None] | None = None
    context: ScanContext | None = None
    detect: MagicMock = field(default_factory=MagicMock)
    pipeline: MagicMock = field(default_factory=MagicMock)
    render: MagicMock = field(default_factory=MagicMock)
    refresh: MagicMock = field(default_factory=MagicMock)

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
        )
        return scanned, other

    def _build_context(
        self, path: Path, hostname: str, metadata_file: Path | None
    ) -> ScanContext:
        """Note what the CLI asked for and return the arranged context."""
        self.built_with = (path, hostname, metadata_file)
        self.while_building()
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
    """Stand in for the banner, which the tests' captured stderr would never show."""
    with patch("pyrsistencesniper.cli.print_banner") as print_banner:
        yield print_banner


def _run(*arguments: object) -> int:
    """Run the CLI with the given arguments and return its exit code."""
    with patch("sys.argv", ["pyrsistencesniper", *map(str, arguments)]):
        try:
            main()
        except SystemExit as stop:
            # A message in place of a code is a defect, and int() fails on one.
            return int(stop.code or 0)
    return 0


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
    """A source that would not open fails the run without being a fatal error."""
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
    """What a check could not read is rendered with the report and fails the run."""
    scan.while_scanning = lose

    assert _run(scan.target) == 2

    assert scan.report.failures == (failure,)
    assert capsys.readouterr().err.endswith(
        "Scan incomplete: 1 check(s) or artifact(s) produced nothing\n"
        f"  {failure.label}: {failure.error}\n"
    )


def test_coverage_lost_while_the_context_is_built_is_kept(scan: _StubScan) -> None:
    """The ledger is emptied before the context is built, so a loss there is kept."""
    scan.while_building = _lose_an_artifact

    assert _run(scan.target) == 2

    assert [failure.label for failure in scan.report.failures] == [
        f"ghost_task artifact {_TASK_XML}"
    ]


def test_scan_starts_with_an_empty_ledger(
    scan: _StubScan, capsys: pytest.CaptureFixture[str]
) -> None:
    """What an earlier scan lost is never reported as this scan's loss."""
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
    ids=["few", "more than are shown"],
)
def test_skipped_paths_are_warned_about_without_failing_the_scan(
    scan: _StubScan,
    capsys: pytest.CaptureFixture[str],
    skipped: list[str],
    listed: str,
) -> None:
    """Skipped paths are named in a warning, and a long list is cut short."""

    def skip_paths() -> None:
        """Record each path as one the scan could not read."""
        for name in skipped:
            ledger.record_skip(Path(name), OSError("unreadable"))

    scan.while_scanning = skip_paths

    assert _run(scan.target) == 0

    assert capsys.readouterr().err == f"Warning: {listed}\n"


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


@pytest.mark.parametrize("option", ["profile", "mft", "bodyfile"])
def test_option_naming_a_missing_file_exits_one_and_does_not_scan(
    scan: _StubScan,
    banner: MagicMock,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    option: str,
) -> None:
    """A mistyped path stops the scan."""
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


def test_workbook_without_an_output_file_exits_one_and_does_not_scan(
    scan: _StubScan, capsys: pytest.CaptureFixture[str]
) -> None:
    """A workbook cannot go to the console, which is said before the scan runs."""
    assert _run(scan.target, "--format", "xlsx") == 1

    assert capsys.readouterr().err == (
        f"Error: the xlsx format requires --output <file>\n{_TRACEBACK_HINT}"
    )
    assert scan.built_with is None


def test_mft_for_a_timeline_that_is_switched_off_exits_one_and_does_not_scan(
    scan: _StubScan, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """An $MFT only dates findings, so giving one with no timeline is refused."""
    mft = _file(tmp_path, "mft.bin")

    assert _run(scan.target, "--mft", mft, "--no-timeline") == 1

    assert capsys.readouterr().err == (
        f"Error: --mft cannot be combined with --no-timeline\n{_TRACEBACK_HINT}"
    )
    assert scan.built_with is None


def test_metadata_file_of_another_platform_is_refused(
    scan: _StubScan, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """A metadata file that does not apply to the scanned platform is an error."""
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
    """A target that is not there is refused before any platform is asked."""
    missing = tmp_path / "no_such_image"

    assert _run(missing) == 1

    assert capsys.readouterr().err == (
        f"Error: Scan target does not exist or cannot be read: {missing}\n"
        f"{_TRACEBACK_HINT}"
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


def test_update_lolbins_refreshes_reference_data_and_does_not_scan(
    scan: _StubScan, banner: MagicMock, capsys: pytest.CaptureFixture[str]
) -> None:
    """Each platform with reference data downloads it and the result is printed."""
    scan.refresh.return_value = "Stub list: 3 names saved"

    assert _run("--update-lolbins") == 0

    assert capsys.readouterr().out == "Stub list: 3 names saved\n"
    scan.refresh.assert_called_once_with()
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


def test_linux_image_is_scanned_end_to_end_into_a_csv_file(tmp_path: Path) -> None:
    """A Linux image yields Linux findings, under the hostname the image states."""
    root = _linux_root(tmp_path)
    report = tmp_path / "out.csv"

    assert _run(root, "--format", "csv", "--output", report) == 0

    with report.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    # The tree holds no programs, which the report states ahead of the finding.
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
    """An empty directory is not guessed at; the analyst is told to name the system."""
    assert _run(tmp_path) == 1

    assert capsys.readouterr().err.startswith(
        f"Error: Cannot tell which operating system '{tmp_path}' holds."
    )


def test_empty_windows_image_is_an_incomplete_scan_not_a_clean_host(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Nothing was read, so success would let a mistyped path pass for a clean host."""
    assert _run(tmp_path, "--os", "windows", "--format", "csv") == 2

    captured = capsys.readouterr()
    assert captured.err == (
        "Scan incomplete: 2 source(s) could not be read\n"
        "  SOFTWARE: NOT_COLLECTED\n"
        "  SYSTEM: NOT_COLLECTED\n"
    )
    rows = list(csv.DictReader(captured.out.splitlines()))
    assert [(row["Severity"], row["Path"]) for row in rows] == [
        ("ERROR", "SOFTWARE"),
        ("ERROR", "SYSTEM"),
    ]
