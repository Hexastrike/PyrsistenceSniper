"""Command line entry point: argument parsing, logging, and scan dispatch."""

from __future__ import annotations

import argparse
import contextlib
import logging
import os
import signal
import sys
from pathlib import Path
from typing import NoReturn

from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.filesystem import io_path, safe_exists
from pyrsistencesniper.core.log import escape_controls, setup_logging
from pyrsistencesniper.core.models import ScanReport, Severity
from pyrsistencesniper.core.platform import Platform
from pyrsistencesniper.core.profile import DetectionProfile
from pyrsistencesniper.detection.pipeline import run_pipeline
from pyrsistencesniper.detection.platforms import PLATFORMS, detect_platform
from pyrsistencesniper.output import FORMATS, render, requires_file
from pyrsistencesniper.plugins import PLUGIN_REGISTRY, discover_plugins
from pyrsistencesniper.ui.banner import print_banner
from pyrsistencesniper.ui.progress import make_progress_bar

logger = logging.getLogger(__name__)

_MAX_SKIPPED_PATHS_LISTED = 5
_CHECK_ID_COLUMN_WIDTH = 30

_EXIT_CODE_FATAL_ERROR = 1
_EXIT_CODE_REPORT_INCOMPLETE = 2
_EXIT_CODE_SIGNAL_BASE = 128
_EXIT_CODE_INTERRUPTED = _EXIT_CODE_SIGNAL_BASE + signal.SIGINT


class _Parser(argparse.ArgumentParser):
    """An argument parser whose usage errors exit like every other fatal error."""

    def error(self, message: str) -> NoReturn:
        """Print the usage and error, then exit 1, as 2 means an incomplete report."""
        self.print_usage(sys.stderr)
        self.exit(_EXIT_CODE_FATAL_ERROR, f"{self.prog}: error: {message}\n")


def build_parser() -> argparse.ArgumentParser:
    """Return the parser of the command line options."""
    parser = _Parser(
        prog="pyrsistencesniper",
        description=(
            "Detect Windows and Linux persistence mechanisms "
            "from offline forensic artifacts."
        ),
    )
    parser.add_argument(
        "path",
        nargs="?",
        type=Path,
        help="Image root directory or standalone artifact file",
    )
    parser.add_argument(
        "--hostname",
        default="",
        help="Override hostname (otherwise read from the image)",
    )
    parser.add_argument(
        "--os",
        choices=[platform.name for platform in PLATFORMS],
        default="",
        help="Operating system of the image (default: detected from its layout)",
    )
    parser.add_argument(
        "--format",
        choices=list(FORMATS),
        default="console",
        help="Output format (default: %(default)s)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Output file path (default: stdout)",
    )
    parser.add_argument(
        "--profile",
        type=Path,
        help="YAML detection profile that replaces the built-in allow/block rules",
    )
    parser.add_argument(
        "--technique",
        nargs="+",
        default=[],
        help="Filter by MITRE ATT&CK IDs or check IDs",
    )
    parser.add_argument(
        "--list-checks",
        action="store_true",
        help="List all available checks and exit",
    )
    parser.add_argument(
        "--update-lolbins",
        action="store_true",
        help=(
            "Download the LOLBin lists (LOLBAS for Windows, GTFOBins for Linux) "
            "into the user cache and exit"
        ),
    )
    parser.add_argument(
        "--min-severity",
        choices=[level.name.lower() for level in Severity],
        default="medium",
        help="Minimum severity to include in output (default: %(default)s)",
    )
    parser.add_argument(
        "--mft",
        type=Path,
        help=(
            "Externally collected $MFT file for change timestamps "
            "(default: auto-discover in or around the image root)"
        ),
    )
    parser.add_argument(
        "--bodyfile",
        type=Path,
        help=(
            "Bodyfile of a Linux image for file existence, link targets and "
            "change timestamps (default: auto-discover beside the image root)"
        ),
    )
    parser.add_argument(
        "--no-timeline",
        action="store_true",
        help="Skip last-change timestamp resolution",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable debug logging to stderr",
    )
    return parser


def main() -> None:
    """Run the command line: list the checks, download the LOLBin lists or scan."""
    parser = build_parser()
    args = parser.parse_args()
    setup_logging(level=logging.DEBUG if args.verbose else logging.WARNING)
    try:
        if args.list_checks:
            _list_checks()
            return
        if args.update_lolbins:
            _refresh_reference_data()
            return
        if args.path is None:
            parser.error("the following arguments are required: path")
        _validate(args)
        print_banner()
        report = _scan(args)
        render(report, args.format, args.output)
        _flush_stdout()
    except KeyboardInterrupt:
        sys.exit(_EXIT_CODE_INTERRUPTED)
    except Exception as error:
        _fail(error)

    _warn_on_skipped_paths()
    _exit_on_incomplete_scan(report)


def _fail(error: Exception) -> NoReturn:
    """Write the error to stderr, its traceback under -v or else a hint, and exit 1."""
    with contextlib.suppress(OSError):
        _flush_stdout()
    logger.debug("Fatal error details:", exc_info=error)
    _write_escaped_line(f"Error: {str(error) or type(error).__name__}")
    if not logger.isEnabledFor(logging.DEBUG):
        sys.stderr.write("Re-run with -v for a full traceback.\n")
    sys.exit(_EXIT_CODE_FATAL_ERROR)


def _flush_stdout() -> None:
    """Flush stdout, or raise with it pointed at the null device for the exit flush."""
    if sys.stdout is None:
        return
    try:
        sys.stdout.flush()
    except OSError:
        null_device = os.open(os.devnull, os.O_WRONLY)
        os.dup2(null_device, sys.stdout.fileno())
        os.close(null_device)
        raise


def _validate(args: argparse.Namespace) -> None:
    """Refuse conflicting options and unusable paths before the scan starts."""
    if requires_file(args.format) and args.output is None:
        raise ValueError(f"the {args.format} format requires --output <file>")
    if args.mft is not None and args.no_timeline:
        raise ValueError("--mft needs the timeline, which --no-timeline switches off")
    for option in ("profile", "mft", "bodyfile"):
        given = getattr(args, option)
        if given is not None and not io_path(given).is_file():
            raise ValueError(f"--{option} file does not exist: {given}")
    if args.output is None:
        return
    report_file = io_path(args.output)
    report_folder = io_path(args.output.parent)
    if report_file.is_dir():
        raise ValueError(f"--output is a directory: {args.output}")
    if not report_folder.is_dir():
        raise ValueError(f"--output directory does not exist: {args.output.parent}")
    if report_file.exists():
        if not os.access(report_file, os.W_OK):
            raise ValueError(f"--output file is unwritable: {args.output}")
    elif not os.access(report_folder, os.W_OK | os.X_OK):
        raise ValueError(f"--output directory is unwritable: {args.output.parent}")


def _refresh_reference_data() -> None:
    """Download the reference data of every platform and print what each stored."""
    for platform in PLATFORMS:
        sys.stdout.write(f"{platform.refresh_data()}\n")
    _flush_stdout()


def _scan_target(path: Path) -> Path:
    """Return the target with links resolved where possible, refusing a missing one."""
    try:
        target = path.resolve()
    except (OSError, RuntimeError):
        target = path
    if not safe_exists(target):
        raise FileNotFoundError(f"Scan target does not exist or is unreadable: {path}")
    return target


def _metadata_file(args: argparse.Namespace, platform: Platform) -> Path | None:
    """Return the $MFT or bodyfile given for this platform, refusing another's."""
    own_option = platform.metadata_option
    foreign_options = {other.metadata_option for other in PLATFORMS} - {own_option}
    for option in sorted(foreign_options):
        if getattr(args, option) is not None:
            raise ValueError(f"--{option} does not apply to a {platform.name} image")
    given: Path | None = getattr(args, own_option)
    return given


def _scan(args: argparse.Namespace) -> ScanReport:
    """Build the context of the scan target, run the pipeline and gather the report."""
    ledger.reset()
    target = _scan_target(args.path)
    platform = detect_platform(target, args.os)
    profile = DetectionProfile.load(args.profile or platform.default_profile)
    context = platform.build_context(
        target, args.hostname, _metadata_file(args, platform)
    )

    progress_bar, on_progress = make_progress_bar()
    with progress_bar:
        findings = run_pipeline(
            context,
            profile=profile,
            technique_filter=tuple(args.technique),
            min_severity=Severity[args.min_severity.upper()],
            timeline=not args.no_timeline,
            progress=on_progress,
        )
    hostname = context.hostname
    return ScanReport(
        findings=tuple(findings),
        inventory=context.inventory(),
        failures=ledger.failures(),
        hostname=hostname,
        change_basis=platform.change_basis,
        change_artifacts=platform.change_artifacts,
    )


def _warn_on_skipped_paths() -> None:
    """Name the first skipped paths in one warning on stderr and count the rest."""
    skipped = ledger.skipped_paths()
    if not skipped:
        return
    listed = sorted(skipped)[:_MAX_SKIPPED_PATHS_LISTED]
    unlisted = len(skipped) - len(listed)
    more = f" (+{unlisted} more)" if unlisted else ""
    _write_escaped_line(
        f"Warning: {len(skipped)} path(s) could not be read and were "
        f"skipped: {', '.join(listed)}{more}"
    )


def _exit_on_incomplete_scan(report: ScanReport) -> None:
    """Name lost sources and failed checks or artifacts on stderr, exiting 2 if any."""
    lost = report.lost_sources
    if lost:
        _write_escaped_line(f"Scan incomplete: {len(lost)} source(s) could not be read")
        for record in lost:
            _write_escaped_line(f"  {record.label}: {record.outcome}")

    if report.failures:
        _write_escaped_line(
            f"Scan incomplete: {len(report.failures)} check(s) or artifact(s) failed"
        )
        for failure in report.failures:
            _write_escaped_line(f"  {failure.label}: {failure.error}")

    if lost or report.failures:
        sys.exit(_EXIT_CODE_REPORT_INCOMPLETE)


def _write_escaped_line(text: str) -> None:
    """Write text to stderr as one line, every control character but tab escaped."""
    sys.stderr.write(f"{escape_controls(text)}\n")


def _list_checks() -> None:
    """Print the id, MITRE id, technique and platform of every check, sorted by id."""
    discover_plugins()
    for check_id, plugin_cls in sorted(PLUGIN_REGISTRY.items()):
        definition = plugin_cls.definition
        sys.stdout.write(
            f"{check_id:<{_CHECK_ID_COLUMN_WIDTH}} [{definition.mitre_id}] "
            f"{definition.technique} ({plugin_cls.platform})\n"
        )
    _flush_stdout()
