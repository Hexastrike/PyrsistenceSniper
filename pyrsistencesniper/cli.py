"""Command line entry point: argument parsing, logging, and scan dispatch."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path
from typing import NoReturn

from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.filesystem import io_path, safe_exists
from pyrsistencesniper.core.log import setup_logging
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

_SEVERITY_CHOICES = tuple(level.name.lower() for level in Severity)

# Cap the skipped-path list so a long one cannot bury the report.
_MAX_SKIPPED_SHOWN = 5

# Process exit codes. 130 is the shell convention for Ctrl+C: 128 plus SIGINT (2).
_EXIT_FAILED = 1
_EXIT_INCOMPLETE = 2
_EXIT_INTERRUPTED = 130


class _Parser(argparse.ArgumentParser):
    """An argument parser whose usage errors exit like every other fatal error."""

    # argparse exits 2 on a usage error, the code that here means a report was
    # written but is incomplete. A mistyped option writes no report at all.
    def error(self, message: str) -> NoReturn:
        """Print the usage and the error on stderr, then exit as a fatal error."""
        self.print_usage(sys.stderr)
        self.exit(_EXIT_FAILED, f"{self.prog}: error: {message}\n")


def build_parser() -> argparse.ArgumentParser:
    """Construct and return the argparse parser for the pyrsistencesniper CLI."""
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
        type=str,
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
        help="Output format (default: console)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output file path (default: stdout)",
    )
    parser.add_argument(
        "--profile",
        type=Path,
        default=None,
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
        choices=_SEVERITY_CHOICES,
        default="medium",
        help="Minimum severity to include in output (default: medium)",
    )
    parser.add_argument(
        "--mft",
        type=Path,
        default=None,
        help=(
            "Externally collected $MFT file for change timestamps "
            "(default: auto-discover in or around the image root)"
        ),
    )
    parser.add_argument(
        "--bodyfile",
        type=Path,
        default=None,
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
    """Parse arguments, dispatch early-exit commands, or run the scan."""
    parser = build_parser()
    args = parser.parse_args()
    setup_logging(level=logging.DEBUG if args.verbose else logging.WARNING)

    if args.list_checks:
        _list_checks()
        return
    try:
        if args.update_lolbins:
            _refresh_reference_data()
            return
        if not args.path:
            parser.error("the following arguments are required: path")
        _validate(args)
        print_banner()
        report = _scan(args)
        render(report, args.format, args.output)
    except KeyboardInterrupt:
        sys.exit(_EXIT_INTERRUPTED)
    except Exception as exc:
        _fail(exc)

    _warn_on_skipped_paths()
    _exit_on_incomplete_scan(report)


def _fail(exc: Exception) -> None:
    """Report a fatal error on stderr and exit non-zero."""
    logger.debug("Fatal error details:", exc_info=True)
    sys.stderr.write(f"Error: {exc}\n")
    if not logger.isEnabledFor(logging.DEBUG):
        sys.stderr.write("Re-run with -v for a full traceback.\n")
    sys.exit(_EXIT_FAILED)


def _validate(args: argparse.Namespace) -> None:
    """Refuse option combinations and paths that cannot produce the scan asked for."""
    if requires_file(args.format) and not args.output:
        raise ValueError(f"the {args.format} format requires --output <file>")
    if args.mft is not None and args.no_timeline:
        raise ValueError("--mft cannot be combined with --no-timeline")
    # A mistyped path must stop the scan. Scanning without the profile the
    # analyst wrote, or without the timestamps they asked for, would report
    # the result of a different scan than the one requested.
    for option in ("profile", "mft", "bodyfile"):
        given = getattr(args, option)
        if given is not None and not io_path(given).is_file():
            raise ValueError(f"--{option} file does not exist: {given}")
    # Checked before the scan, because a report that cannot be written costs
    # the whole run.
    if args.output is not None and not io_path(args.output.parent).is_dir():
        raise ValueError(f"--output directory does not exist: {args.output.parent}")


def _refresh_reference_data() -> None:
    """Download the reference data of every platform and print what each stored."""
    for platform in PLATFORMS:
        if platform.refresh_data is not None:
            sys.stdout.write(f"{platform.refresh_data()}\n")


def _scan_target(path: Path) -> Path:
    """Return the scan target with links followed, refusing one that is not there."""
    try:
        resolved = path.resolve()
    except OSError:
        # A target the host will not resolve is still worth probing by the
        # name the analyst gave; safe_exists decides whether it is there.
        resolved = path
    if not safe_exists(resolved):
        raise FileNotFoundError(f"Scan target does not exist or cannot be read: {path}")
    return resolved


# Each platform has one file that records what the collected copies cannot:
# the $MFT of a Windows volume, the bodyfile of a POSIX one. The option names
# are compared because every POSIX system shares the bodyfile.
def _metadata_file(args: argparse.Namespace, platform: Platform) -> Path | None:
    """Return the metadata file given for this platform, refusing another's."""
    for other in PLATFORMS:
        option = other.metadata_option
        if option != platform.metadata_option and getattr(args, option) is not None:
            raise ValueError(f"--{option} does not apply to a {platform.name} image")
    given: Path | None = getattr(args, platform.metadata_option)
    return given


def _scan(args: argparse.Namespace) -> ScanReport:
    """Build the context of the scan target, run the pipeline and gather the report."""
    # A scan starts here, and so does the record of what it could not read.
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
    return ScanReport(
        findings=tuple(findings),
        inventory=context.inventory(),
        failures=ledger.failures(),
        hostname=context.hostname,
        change_basis=platform.change_basis,
        change_artifacts=platform.change_artifacts,
    )


def _warn_on_skipped_paths() -> None:
    """Warn on stderr about the paths the scan could not read."""
    skipped = ledger.skipped_paths()
    if not skipped:
        return
    shown = sorted(skipped)[:_MAX_SKIPPED_SHOWN]
    hidden = len(skipped) - _MAX_SKIPPED_SHOWN
    more = f" (+{hidden} more)" if hidden > 0 else ""
    sys.stderr.write(
        f"Warning: {len(skipped)} path(s) could not be read and were "
        f"skipped: {', '.join(shown)}{more}\n"
    )


def _exit_on_incomplete_scan(report: ScanReport) -> None:
    """Name each source, check or artifact that produced nothing, then exit non-zero."""
    lost = report.lost_sources
    if lost:
        sys.stderr.write(f"Scan incomplete: {len(lost)} source(s) could not be read\n")
        for record in lost:
            sys.stderr.write(f"  {record.label}: {record.outcome}\n")

    if report.failures:
        sys.stderr.write(
            f"Scan incomplete: {len(report.failures)} check(s) or artifact(s) "
            "produced nothing\n"
        )
        for failure in report.failures:
            sys.stderr.write(f"  {failure.label}: {failure.error}\n")

    if lost or report.failures:
        sys.exit(_EXIT_INCOMPLETE)


def _list_checks() -> None:
    """Discover all plugins and print their IDs, MITRE mappings, and technique names."""
    discover_plugins()
    for check_id in sorted(PLUGIN_REGISTRY):
        plugin_cls = PLUGIN_REGISTRY[check_id]
        definition = plugin_cls.definition
        sys.stdout.write(
            f"{check_id:<30s} [{definition.mitre_id}] {definition.technique}"
            f" ({plugin_cls.platform})\n"
        )
