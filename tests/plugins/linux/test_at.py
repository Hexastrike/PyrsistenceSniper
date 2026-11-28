"""Tests for the at job check (T1053.002)."""

from __future__ import annotations

import re
import sys
import time
from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel, FileWriteTime
from pyrsistencesniper.linux.context import LinuxContext, build_context
from pyrsistencesniper.plugins.linux.T1053.at import AtJob

from ...posix.conftest import body_line, make_tree
from .conftest import ACCOUNTS, linux_context
from .trees import linked_context

_SPOOL = "var/spool/cron/atjobs"
# Queue a, job 1, due 0x01c2baae minutes after the epoch: 2026-03-01 04:30 UTC.
_NAME = "a0000101c2baae"
_DUE = "[2026-03-01 04:30:00]"

_HERE_DOCUMENT_JOB = """\
#!/bin/sh
# atrun uid=0 gid=0
# mail root 0
umask 22
cd /root || {
\t echo 'Execution directory inaccessible' >&2
\t exit 1
}
${SHELL:-/bin/sh} << 'marcinDELIMITER1'
/usr/local/bin/agent --beacon

marcinDELIMITER1
"""
_HEADER = "#!/bin/sh\n# atrun uid=0 gid=0\n# mail root 0\numask 22\n"
_SAVED_IMPLANT = "SHELL=/opt/implant; export SHELL\n"
_CD_BLOCK = "cd / || {\n\t echo 'Execution directory inaccessible' >&2\n\t exit 1\n}\n"
_DATE_DOCUMENT = "${SHELL:-/bin/sh} << 'marcinDELIMITER1'\ndate\nmarcinDELIMITER1\n"
_AGENT = "/usr/local/bin/agent --beacon"
_BYTE_HEADER = b"#!/bin/sh\n# atrun uid=0 gid=0\n# mail root 0\numask 22\n"
_BYTE_DOCUMENT = b"${SHELL:-/bin/sh} << 'marcinDELIMITER1'\ndate\nmarcinDELIMITER1\n"
_BARE_DOCUMENT = "${SHELL:-/bin/sh} << X\nX"
_BARE_LINE = "${SHELL:-/bin/sh} << X"
_FIELD_OF_EVERY_NAME_IN_D = "/d/\\*\\ "
_ELF_START = "\x7fELF\x02"
_ELF_PADDING = "\x01" + "\x00" * 9 + "\x03\x00"
_X86_64_ELF = f"{_ELF_START}\x01{_ELF_PADDING}\x3e\x00"
_ARM64_ELF = f"{_ELF_START}\x01{_ELF_PADDING}\udcb7\x00"
_TIME_LIMIT_SECONDS = 5.0


def _job(uid: int, command: str) -> str:
    """Return a job file queued by one user ID that runs one command line."""
    return f"#!/bin/sh\n# atrun uid={uid} gid={uid}\n{command}\n"


def _shell_job(saved: str) -> str:
    """Return the here-document job with one value saved for SHELL."""
    line = f"SHELL={saved}; export SHELL"
    return _HERE_DOCUMENT_JOB.replace("cd /root", f"{line}\ncd /root")


def _as_at_writes(value: str) -> str:
    """Return a SHELL value as at writes it, its backslashes and wildcards escaped."""
    return re.sub(r"([\\*?])", r"\\\1", value)


def _byte_context(
    tmp_path: Path, job: bytes, files: dict[str, str] | None = None
) -> LinuxContext:
    """Return a context whose job file holds the given bytes as they are."""
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": "", **(files or {})})
    (tmp_path / "image" / _SPOOL / _NAME).write_bytes(job)
    return context


def _folders_above(path: str) -> list[str]:
    """Return every folder above an image path, the nearest last."""
    parts = path.split("/")[1:-1]
    return ["/" + "/".join(parts[:count]) for count in range(1, len(parts) + 1)]


def _image_bytes(text: str) -> bytes:
    """Return the bytes of image text, each lone surrogate as the byte it stands for."""
    return text.encode("utf-8", "surrogateescape")


def _recorded_context(
    tmp_path: Path,
    files: dict[str, str],
    recorded: list[str],
    links: dict[str, str] | None = None,
) -> LinuxContext:
    """Return a context whose bodyfile records folders, files and links of the tree."""
    root = tmp_path / "image"
    for relative, content in {"etc/passwd": ACCOUNTS, **files}.items():
        (root / relative).parent.mkdir(parents=True, exist_ok=True)
        (root / relative).write_bytes(_image_bytes(content))
    above = [*recorded, *(links or {})]
    folders = sorted({folder for path in above for folder in _folders_above(path)})
    lines = [
        *(body_line(folder, "drwxr-xr-x") for folder in folders),
        *(body_line(path) for path in recorded),
        *(
            body_line(link, "lrwxrwxrwx", target=target)
            for link, target in (links or {}).items()
        ),
    ]
    (tmp_path / "body.txt").write_bytes(_image_bytes("\n".join(lines) + "\n"))
    return build_context(root, hostname="LAB", metadata_file=tmp_path / "body.txt")


def test_job_commands_are_reported_with_run_time_and_owner(tmp_path: Path) -> None:
    """Each command is one row; what at(1) wrote around the commands is dropped."""
    job = """\
#!/bin/sh
# atrun uid=1000 gid=1000
# mail alice 0
umask 22
LESSOPEN=\\|\\ /usr/bin/lesspipe\\ %s; export LESSOPEN
PATH=/usr/local/bin:/usr/bin:/bin; export PATH
cd /home/alice || {
\t echo 'Execution directory inaccessible' >&2
\t exit 1
}
/opt/implant --run
rm -f /var/log/implant.log
"""
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    findings = AtJob(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (f"/{_SPOOL}/{_NAME} {_DUE}", "/opt/implant --run", AccessLevel.USER),
        (f"/{_SPOOL}/{_NAME} {_DUE}", "rm -f /var/log/implant.log", AccessLevel.USER),
    ]
    dated_by = (FileWriteTime(path=f"/{_SPOOL}/{_NAME}"),)
    assert all(f.time_evidence == dated_by for f in findings)


@pytest.mark.parametrize("queue", ["b", "Z", "="])
def test_job_of_any_queue_is_labelled_with_its_run_time(
    tmp_path: Path, queue: str
) -> None:
    """A queue letter of either case, or the = of a running job, leads a job name."""
    name = f"{queue}0000101c2baae"
    context = linux_context(tmp_path, {f"{_SPOOL}/{name}": _job(0, "/opt/job")})

    (finding,) = AtJob(context).run()

    assert finding.path == f"/{_SPOOL}/{name} {_DUE}"


@pytest.mark.parametrize("name", ["a0000101c2baae.bak", "a0000101C2BAAE"])
def test_job_name_atd_reads_by_its_leading_digits_is_labelled(
    tmp_path: Path, name: str
) -> None:
    """atd's sscanf reads the hex digits of either case and leaves the rest unread."""
    context = linux_context(tmp_path, {f"{_SPOOL}/{name}": _job(0, "/opt/job")})

    (finding,) = AtJob(context).run()

    assert finding.path == f"/{_SPOOL}/{name} {_DUE}"


@pytest.mark.parametrize(
    ("name", "due"),
    [
        pytest.param("a000010x1c2baa", "[1973-07-06 01:46:00]", id="prefix_in_minutes"),
        pytest.param("a000010X1c2baa", "[1973-07-06 01:46:00]", id="capital_prefix"),
        pytest.param("a00001+1c2baae", _DUE, id="plus_sign"),
        pytest.param("a00001 1c2baae", _DUE, id="blank_before_the_minutes"),
        pytest.param("a0x0011c2baaex", _DUE, id="prefix_in_the_job_number"),
    ],
)
def test_job_name_is_read_the_way_glibc_scans_hex_numbers(
    tmp_path: Path, name: str, due: str
) -> None:
    """%5lx and %8lx skip blanks and count a sign and a 0x prefix in their width."""
    context = linux_context(tmp_path, {f"{_SPOOL}/{name}": _job(0, "/opt/job")})

    (finding,) = AtJob(context).run()

    assert finding.path == f"/{_SPOOL}/{name} {due}"


@pytest.mark.parametrize(
    "name",
    [
        "a00001ffffffff",
        "a00001-1c2baae",
        "a12345",
        "a00001+",
        "notajob",
        pytest.param("a000010x", id="bare_prefix"),
        pytest.param("a000010xg", id="bare_prefix_before_a_letter"),
        pytest.param("a0x0010x", id="bare_prefix_after_a_prefixed_job_number"),
        pytest.param(
            "\N{LATIN SMALL LETTER E WITH ACUTE}0000101c2baae", id="two_byte_queue"
        ),
    ],
)
def test_job_name_without_a_readable_run_time_has_the_bare_path(
    tmp_path: Path, name: str
) -> None:
    """A run time outside the years 1970 to 9999, or none in the name, gets no label."""
    context = linux_context(tmp_path, {f"{_SPOOL}/{name}": _job(0, "/opt/job")})

    (finding,) = AtJob(context).run()

    assert finding.path == f"/{_SPOOL}/{name}"


def test_run_time_far_ahead_is_labelled_whatever_the_host(tmp_path: Path) -> None:
    """A job due in the year 6053 gets its label, which a Windows clock would refuse."""
    name = "a0000180000000"
    context = linux_context(tmp_path, {f"{_SPOOL}/{name}": _job(0, "/opt/job")})

    (finding,) = AtJob(context).run()

    assert finding.path == f"/{_SPOOL}/{name} [6053-01-23 02:08:00]"


def test_owner_line_decides_the_access(tmp_path: Path) -> None:
    """A job queued by uid 0 runs as root, one queued by uid 1000 as a user."""
    context = linux_context(
        tmp_path,
        {
            f"{_SPOOL}/a0000101c2baae": _job(0, "/opt/as-root"),
            f"{_SPOOL}/a0000201c2baae": _job(1000, "/opt/as-alice"),
        },
    )

    findings = AtJob(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/opt/as-root", AccessLevel.ROOT),
        ("/opt/as-alice", AccessLevel.USER),
    ]


@pytest.mark.parametrize(
    "line",
    [
        "UPDATE=$(/opt/implant); export UPDATE",
        "UPDATE=`/opt/implant`; export UPDATE",
        "UPDATE=1; export UPDATE; /opt/implant",
        "umask 22; /opt/implant",
        "cd /root || { /opt/implant; }",
        "echo 'Execution directory inaccessible' >&2; /opt/implant",
        "exit 1; /opt/implant",
        "}; /opt/implant",
    ],
)
def test_line_shaped_like_one_at_writes_that_runs_a_command_is_reported(
    tmp_path: Path, line: str
) -> None:
    """A line shaped like one at(1) writes is reported when it runs a command."""
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": _job(0, line)})

    assert [finding.value for finding in AtJob(context).run()] == [line]


@pytest.mark.parametrize(
    "job",
    [
        pytest.param(_HERE_DOCUMENT_JOB, id="quoted_delimiter"),
        pytest.param(
            _HERE_DOCUMENT_JOB.replace("'marcinDELIMITER1'", "marcinDELIMITER1"),
            id="bare_delimiter",
        ),
    ],
)
def test_here_document_job_reports_the_lines_it_feeds_the_shell(
    tmp_path: Path, job: str
) -> None:
    """The here-document line is the row /bin/sh; its closing delimiter is dropped."""
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    findings = AtJob(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/bin/sh", AccessLevel.ROOT),
        ("/usr/local/bin/agent --beacon", AccessLevel.ROOT),
    ]


def test_job_counter_file_is_skipped(tmp_path: Path) -> None:
    """The .SEQ dot file beside the jobs holds the job counter and yields no finding."""
    context = linux_context(
        tmp_path,
        {f"{_SPOOL}/.SEQ": "00002\n", f"{_SPOOL}/{_NAME}": _job(0, "/opt/job")},
    )

    assert [finding.value for finding in AtJob(context).run()] == ["/opt/job"]


@pytest.mark.parametrize(
    "spool",
    ["var/spool/cron/atjobs", "var/spool/at", "var/spool/atjobs", "var/spool/atd"],
)
def test_job_is_found_in_every_spool_directory(tmp_path: Path, spool: str) -> None:
    """Each of the four directories that builds of at(1) queue jobs in is read."""
    context = linux_context(tmp_path, {f"{spool}/{_NAME}": _job(0, "/opt/job")})

    (finding,) = AtJob(context).run()

    assert finding.path == f"/{spool}/{_NAME} {_DUE}"


def test_job_padded_past_the_size_limit_is_recorded_as_lost(tmp_path: Path) -> None:
    """An oversized job file yields no finding and is named in the ledger."""
    padded = _job(0, "/opt/implant") + "#" * (1 << 20)
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": padded})

    assert AtJob(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == ("at_job", f"/{_SPOOL}/{_NAME}")
    assert "exceeds 1048576 bytes" in failure.error


def test_host_without_an_at_queue_yields_no_findings(tmp_path: Path) -> None:
    """A host without a spool directory yields no findings."""
    assert AtJob(linux_context(tmp_path, {})).run() == []


def test_hand_made_variable_line_with_a_bare_blank_is_reported(tmp_path: Path) -> None:
    """at escapes every blank it saves, so a bare blank marks a line someone typed."""
    job = _job(0, "X=1 /opt/implant; export X")
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["X=1 /opt/implant; export X"]


@pytest.mark.parametrize(
    ("saved", "program"),
    [
        pytest.param("/opt/implant", "/opt/implant", id="another_program"),
        pytest.param(
            "/bin/sh\\ -c\\ /opt/implant", "/bin/sh -c /opt/implant", id="blanks"
        ),
        pytest.param('/opt/implant"\n"--quiet', "/opt/implant --quiet", id="newline"),
        pytest.param("", "/bin/sh", id="empty"),
    ],
)
def test_here_document_line_is_reported_as_the_program_the_saved_shell_names(
    tmp_path: Path, saved: str, program: str
) -> None:
    """The line starts what the job saved for SHELL, split where it has blanks."""
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": _shell_job(saved)})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [program, "/usr/local/bin/agent --beacon"]


def test_saved_shell_of_blanks_starts_no_program(tmp_path: Path) -> None:
    """A SHELL of blanks expands to no word, so the here-document line has no row."""
    job = _shell_job("\\ \\\t").replace("/usr/local/bin/agent --beacon\n", "")
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    assert AtJob(context).run() == []


def test_later_of_two_saved_shells_is_the_program_of_the_line(tmp_path: Path) -> None:
    """The shell runs both assignments, so the here-document line starts the later."""
    job = _shell_job("/bin/first").replace(
        "cd /root", "SHELL=/opt/implant; export SHELL\ncd /root"
    )
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["/opt/implant", "/usr/local/bin/agent --beacon"]


def test_shell_saved_below_the_here_document_line_comes_too_late(
    tmp_path: Path,
) -> None:
    """The line starts the SHELL saved above it; one in its body is a row of its own."""
    job = _HERE_DOCUMENT_JOB.replace(
        "/usr/local/bin/agent --beacon", "SHELL=/opt/late; export SHELL"
    )
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["/bin/sh", "SHELL=/opt/late; export SHELL"]


def test_delimiter_below_a_line_ending_in_a_backslash_ends_the_here_document(
    tmp_path: Path,
) -> None:
    """The shell takes a quoted body as written, so the delimiter line ends it."""
    job = _HERE_DOCUMENT_JOB.replace("--beacon\n\n", "--beacon \\\n")
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["/bin/sh", "/usr/local/bin/agent --beacon \\"]


def test_delimiter_word_after_a_blank_is_a_line_of_the_here_document(
    tmp_path: Path,
) -> None:
    """The delimiter ends the body as a whole line; after a blank it is a command."""
    job = _job(0, "${SHELL:-/bin/sh} << 'implant'\n implant")
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    assert [finding.value for finding in AtJob(context).run()] == ["/bin/sh", "implant"]


def test_delimiter_word_below_the_end_of_the_here_document_is_reported(
    tmp_path: Path,
) -> None:
    """The first delimiter line ends the body, so the next one is a command."""
    job = _HERE_DOCUMENT_JOB.replace("marcinDELIMITER1", "implant") + "implant\n"
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["/bin/sh", "/usr/local/bin/agent --beacon", "implant"]


@pytest.mark.parametrize("word", ["'implant", "implant'"])
def test_here_document_line_with_one_quote_is_reported_as_typed(
    tmp_path: Path, word: str
) -> None:
    """A lone quote opens a word that spans lines, so "implant" ends no body."""
    line = f"${{SHELL:-/bin/sh}} << {word}"
    job = _job(0, f"{line}\nimplant")
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    assert [finding.value for finding in AtJob(context).run()] == [line, "implant"]


def test_job_written_by_at_reports_its_shell_and_its_command(tmp_path: Path) -> None:
    """The here-document line is the saved shell; the rest at wrote is dropped."""
    # As at 3.1.23 of Rocky Linux 9 writes it, from values with newlines and quotes.
    job = """\
#!/bin/sh
# atrun uid=0 gid=0
# mail root 0
umask 22
PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH
HOME=/root; export HOME
LOGNAME=root; export LOGNAME
USER=root; export USER
SHELL=/bin/sh; export SHELL
NOTE=first\\ line"
"second\\ line; export NOTE
Q=a\\'b\\"c\\$\\(x\\)\\`y\\`\\;z\\&w\\|v\\<u\\>t\\(s\\)\\\\r; export Q
TABBED=a\\\tb; export TABBED
cd / || {
\t echo 'Execution directory inaccessible' >&2
\t exit 1
}
${SHELL:-/bin/sh} << 'marcinDELIMITER49fad42f'
date

marcinDELIMITER49fad42f
"""
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    assert [finding.value for finding in AtJob(context).run()] == ["/bin/sh", "date"]


@pytest.mark.parametrize(
    "character", ["\x0c", "\r", "\x0b", "\x1c", "\x85", "\N{LINE SEPARATOR}"]
)
def test_job_line_ends_at_a_newline_only(tmp_path: Path, character: str) -> None:
    """A form feed or carriage return is part of a word, so "#" starts no comment."""
    line = f"umask 22{character}#; /opt/implant"
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": _job(0, line)})

    assert [finding.value for finding in AtJob(context).run()] == [line]


@pytest.mark.parametrize("character", ["\x0c", "\r"])
def test_character_other_than_a_blank_before_a_hash_keeps_the_line(
    tmp_path: Path, character: str
) -> None:
    """The shell skips blanks and tabs alone, so the word before ";" is a command."""
    line = f"{character}#; /opt/implant"
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": _job(0, line)})

    assert [finding.value for finding in AtJob(context).run()] == [line]


@pytest.mark.parametrize("line", ["X\xe9=1; export X", "X=1; export X\xe9"])
def test_assignment_with_a_non_ascii_letter_in_a_name_is_reported(
    tmp_path: Path, line: str
) -> None:
    """A variable name is ASCII to the shell and to at; another one is reported."""
    job = _job(0, f"PATH=/tmp/evil; export PATH\n{line}")
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    assert [finding.value for finding in AtJob(context).run()] == [line]


def test_owner_number_of_5000_digits_leaves_the_job_beside_it_reported(
    tmp_path: Path,
) -> None:
    """atd takes 5000 digits for the largest long, which is a user ID far from 0."""
    junk = f"#!/bin/sh\n# atrun uid={'1' * 5000} gid=0\n/opt/junk\n"
    context = linux_context(
        tmp_path,
        {
            f"{_SPOOL}/a0000101c2baae": _job(0, "/opt/real-job"),
            f"{_SPOOL}/b0000201c2baae": junk,
        },
    )

    findings = AtJob(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/opt/real-job", AccessLevel.ROOT),
        ("/opt/junk", AccessLevel.USER),
    ]


@pytest.mark.parametrize(
    "header",
    [
        "#  atrun uid=0 gid=0",
        "#\tatrun uid=0 gid=0",
        "#atrun uid=0 gid=0",
        "# atrun  uid=0 gid=0",
        "# atrun uid= 0 gid=0",
        "# atrun uid=+0 gid=0",
        "# atrun uid=-0 gid=0",
        "# atrun uid=00000000000 gid=0",
    ],
)
def test_owner_line_is_read_the_way_atd_scans_it(tmp_path: Path, header: str) -> None:
    """Any run of white space, a sign and leading zeroes still spell user ID 0."""
    job = f"#!/bin/sh\n{header}\n# mail root 0\n/opt/implant\n"
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    (finding,) = AtJob(context).run()

    assert finding.access_gained is AccessLevel.ROOT


@pytest.mark.parametrize(
    "number",
    [
        "4294967296",
        "-4294967296",
        "8589934592",
        "429496729600000000",
        pytest.param("-" + "9" * 5000, id="minus_5000_digits"),
    ],
)
def test_owner_number_whose_low_32_bits_are_zero_is_root(
    tmp_path: Path, number: str
) -> None:
    """atd keeps the low 32 bits of the long it scans, which here are user ID 0."""
    job = f"#!/bin/sh\n# atrun uid={number} gid=0\n# mail root 0\n/opt/implant\n"
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    (finding,) = AtJob(context).run()

    assert finding.access_gained is AccessLevel.ROOT


@pytest.mark.parametrize("number", ["4294967295", "-1", "4294968296", f"{'0' * 30}7"])
def test_owner_number_with_other_low_32_bits_is_a_user(
    tmp_path: Path, number: str
) -> None:
    """The low 32 bits of these numbers spell a user ID other than 0."""
    job = f"#!/bin/sh\n# atrun uid={number} gid=0\n# mail root 0\n/opt/implant\n"
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    (finding,) = AtJob(context).run()

    assert finding.access_gained is AccessLevel.USER


@pytest.mark.parametrize(
    "number",
    [
        "9223372036854775808",
        "42949672960000000000",
        pytest.param("9" * 5000, id="5000_digits"),
    ],
)
def test_owner_number_past_the_largest_long_is_a_user(
    tmp_path: Path, number: str
) -> None:
    """glibc stops such a number at the largest long, whose low 32 bits are all set."""
    job = f"#!/bin/sh\n# atrun uid={number} gid=0\n# mail root 0\n/opt/implant\n"
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    (finding,) = AtJob(context).run()

    assert finding.access_gained is AccessLevel.USER


@pytest.mark.parametrize("start", ["#!/bin/bash\n", "\n#!/bin/sh\n"])
def test_owner_line_below_another_start_of_the_file_names_no_owner(
    tmp_path: Path, start: str
) -> None:
    """atd scans "#!/bin/sh" from the first byte on; another start leaves no owner."""
    job = f"{start}# atrun uid=0 gid=0\n/opt/job\n"
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    (finding,) = AtJob(context).run()

    assert finding.access_gained is AccessLevel.USER


@pytest.mark.parametrize(
    "header",
    [
        "#\N{NO-BREAK SPACE}atrun uid=0 gid=0",
        "# atrun uid=\N{ARABIC-INDIC DIGIT ZERO} gid=0",
        "# atrun uid=- 0 gid=0",
        "# atrun uid =0 gid=0",
    ],
)
def test_owner_line_scanf_stops_at_names_no_owner(tmp_path: Path, header: str) -> None:
    """scanf takes ASCII white space and digits alone and a sign next to its digits."""
    job = f"#!/bin/sh\n{header}\n# mail root 0\n/opt/implant\n"
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    (finding,) = AtJob(context).run()

    assert finding.access_gained is AccessLevel.USER


def test_line_after_a_backslash_is_reported_though_it_starts_with_a_hash(
    tmp_path: Path,
) -> None:
    """A backslash joins the next line to the word, so its "#" starts no comment."""
    job = _job(0, "echo a\\\n#b; /opt/implant")
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["echo a\\", "#b; /opt/implant"]


def test_comment_ending_in_a_backslash_joins_nothing(tmp_path: Path) -> None:
    """A comment ends at its newline, so the line below it is judged on its own."""
    job = _job(0, "# note \\\n/opt/implant\n# again \\\n# more")
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    assert [finding.value for finding in AtJob(context).run()] == ["/opt/implant"]


def test_escaped_backslash_before_the_newline_joins_nothing(tmp_path: Path) -> None:
    """Two backslashes are one escaped backslash, so the comment below is dropped."""
    job = _job(0, "echo a\\\\\n# note")
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    assert [finding.value for finding in AtJob(context).run()] == ["echo a\\\\"]


def test_backslash_before_a_nul_byte_and_a_newline_joins_the_next_line(
    tmp_path: Path,
) -> None:
    """A shell drops NUL bytes first, so the backslash stands before the newline."""
    job = _job(0, "echo a\\\x00\n#b; /opt/implant")
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["echo a\\", "#b; /opt/implant"]


def test_comment_behind_a_nul_byte_is_dropped(tmp_path: Path) -> None:
    """Without its NUL byte the line starts with "#", which makes it a comment."""
    job = _job(0, "\x00# note; /opt/note\n/opt/implant")
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    assert [finding.value for finding in AtJob(context).run()] == ["/opt/implant"]


def test_saved_value_and_directory_holding_a_newline_are_dropped(
    tmp_path: Path,
) -> None:
    """at writes a newline between two double quotes; the lines around it are one."""
    job = """\
#!/bin/sh
# atrun uid=0 gid=0
# mail root 0
umask 22
NOTE=first\\ line"
"second\\ line; export NOTE
GAP=a"
""
"b; export GAP
cd /tmp/a"
"b || {
\t echo 'Execution directory inaccessible' >&2
\t exit 1
}
date
"""
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    assert [finding.value for finding in AtJob(context).run()] == ["date"]


def test_typed_line_with_a_quoted_newline_is_reported_line_by_line(
    tmp_path: Path,
) -> None:
    """A command substitution keeps a split line from matching what at writes."""
    job = _job(0, 'X=$(/opt/implant)"\n"; export X')
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ['X=$(/opt/implant)"', '"; export X']


@pytest.mark.parametrize("saved", ["SHELL=/bin/sh; export SHELL", "IFS=/; export IFS"])
def test_variable_saved_in_the_block_for_a_failed_cd_is_a_row_of_its_own(
    tmp_path: Path, saved: str
) -> None:
    """That block runs when cd fails and then exits, so the program stays as saved."""
    block = _CD_BLOCK.replace("{\n", f"{{\n{saved}\n")
    job = _HEADER + _SAVED_IMPLANT + block + _DATE_DOCUMENT
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [saved, "/opt/implant", "date"]


@pytest.mark.parametrize(
    ("before", "after"),
    [
        pytest.param(": << 'A'", "A", id="another_here_document"),
        pytest.param("echo '", "' > /dev/null", id="quoted_string"),
        pytest.param("if false; then", "fi", id="compound_command"),
    ],
)
def test_shell_saved_below_a_typed_line_is_a_row_of_its_own(
    tmp_path: Path, before: str, after: str
) -> None:
    """A typed line can hold the lines below it, so the program stays as saved above."""
    decoy = "SHELL=/bin/sh; export SHELL"
    typed = f"{before}\n{decoy}\n{after}\n"
    job = _HEADER + _SAVED_IMPLANT + _CD_BLOCK + typed + _DATE_DOCUMENT
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [before, decoy, after, "/opt/implant", "date", "marcinDELIMITER1"]


def test_here_document_line_below_a_typed_line_leaves_the_lines_below_reported(
    tmp_path: Path,
) -> None:
    """The line can stand inside a quote, so a line that is its word is reported."""
    job = _job(0, "echo '\n${SHELL:-/bin/sh} << 'implant'\n'\nimplant")
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["echo '", "/bin/sh", "'", "implant"]


def test_directory_entered_below_a_typed_line_is_a_row_of_its_own(
    tmp_path: Path,
) -> None:
    """A cd line below a typed line is a row, and the program stays as worked out."""
    job = (
        _shell_job("implan\\?")
        .replace("cd /root", "cd /opt")
        .replace("${SHELL", "true\ncd /tmp || {\n}\n${SHELL")
    )
    files = {f"{_SPOOL}/{_NAME}": job, "opt/implant": "x"}
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["true", "cd /tmp || {", "implant", _AGENT, "marcinDELIMITER1"]


@pytest.mark.parametrize(
    ("uid", "program"),
    [
        pytest.param(0, "/bin/bash", id="root"),
        pytest.param(65534, "/usr/sbin/nologin", id="nologin"),
        pytest.param(71, "/bin/sh", id="empty_shell_field"),
        pytest.param(72, "/bin/sh", id="line_without_a_shell_field"),
        pytest.param(4242, "/bin/sh", id="owner_without_an_account"),
    ],
)
def test_job_without_a_saved_shell_starts_the_login_shell_under_bash(
    tmp_path: Path, uid: int, program: str
) -> None:
    """bash gives an unset SHELL the owner's login shell, or /bin/sh lacking one."""
    job = _HERE_DOCUMENT_JOB.replace("uid=0 gid=0", f"uid={uid} gid={uid}")
    accounts = (
        "root:x:0:0:root:/root:/bin/bash\n"
        "nobody:x:65534:65534:nobody:/:/usr/sbin/nologin\n"
        "empty:x:71:71::/:\n"
        "short:x:72:72\n"
    )
    files = {"etc/passwd": accounts, f"{_SPOOL}/{_NAME}": job}
    context = linked_context(tmp_path, files, {"/bin/sh": "bash"})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [program, _AGENT]


@pytest.mark.parametrize("target", ["dash", "/bin/busybox"])
def test_job_without_a_saved_shell_starts_bin_sh_under_dash_and_busybox(
    tmp_path: Path, target: str
) -> None:
    """dash and busybox ash leave SHELL unset, so the line starts /bin/sh."""
    files = {f"{_SPOOL}/{_NAME}": _HERE_DOCUMENT_JOB}
    context = linked_context(tmp_path, files, {"/bin/sh": target})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["/bin/sh", _AGENT]


def test_empty_saved_shell_starts_bin_sh_under_bash(tmp_path: Path) -> None:
    """${SHELL:-/bin/sh} takes /bin/sh for an empty SHELL, in bash as elsewhere."""
    files = {f"{_SPOOL}/{_NAME}": _shell_job("")}
    context = linked_context(tmp_path, files, {"/bin/sh": "bash"})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["/bin/sh", _AGENT]


@pytest.mark.parametrize(
    "lines",
    [
        pytest.param("true \\\n# note; /opt/never", id="blank_before_backslash"),
        pytest.param("true\\\n # note; /opt/never", id="blank_starts_next_line"),
        pytest.param("true;\\\n# note; /opt/never", id="operator_before_backslash"),
        pytest.param("true \\\n\\\n# note; /opt/never", id="two_continuations"),
    ],
)
def test_comment_below_a_continued_line_yields_no_row(
    tmp_path: Path, lines: str
) -> None:
    """A "#" that starts a word of the joined lines begins a comment."""
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": _job(0, lines)})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [lines.partition("\n")[0]]


@pytest.mark.parametrize(
    "lines",
    [
        pytest.param('echo "a \\\n#b"; /opt/implant', id="quoted_blank"),
        pytest.param("echo \\ \\\n#b; /opt/implant", id="escaped_blank"),
        pytest.param("echo a\\\\\\\n#b; /opt/implant", id="escaped_backslash"),
    ],
)
def test_hash_inside_a_word_of_the_joined_lines_is_reported(
    tmp_path: Path, lines: str
) -> None:
    """A "#" inside quotes or behind an escaped character stays part of a word."""
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": _job(0, lines)})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == lines.split("\n")


def test_comment_inside_a_line_takes_its_backslash(tmp_path: Path) -> None:
    """A comment ends at the newline with its backslash, so the next line is new."""
    job = _job(0, "echo a #c\\\n#d; /opt/never\n/opt/implant")
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["echo a #c\\", "/opt/implant"]


def test_bare_delimiter_below_a_continued_body_line_is_body_text(
    tmp_path: Path,
) -> None:
    """The shell joins the word to the body line, so the next delimiter ends it."""
    body = "echo inner-a \\\nX\necho inner-b\nX\necho outer-after"
    job = _job(0, f"${{SHELL:-/bin/sh}} << X\n{body}")
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["/bin/sh", "echo inner-a X", "echo inner-b", "echo outer-after"]


def test_comment_of_a_bare_body_takes_the_delimiter_word_below_it(
    tmp_path: Path,
) -> None:
    """A bare body joins a comment's backslash to the next line, so the word is text."""
    body = "# note \\\nEND\necho second\nEND\necho after"
    job = _job(0, f"${{SHELL:-/bin/sh}} << END\n{body}")
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["/bin/sh", "echo second", "echo after"]


@pytest.mark.parametrize(
    ("target", "rows"),
    [
        pytest.param("bash", ["/bin/sh", "echo body", "echo after"], id="bash"),
        pytest.param("dash", ["/bin/sh", "echo body", "END", "echo after"], id="dash"),
    ],
)
def test_delimiter_split_by_a_backslash_ends_a_bare_body_under_bash(
    tmp_path: Path, target: str, rows: list[str]
) -> None:
    """bash compares the joined line with the delimiter, dash the line as written."""
    body = "echo body\nEN\\\nD\necho after"
    job = _job(0, f"SHELL=/bin/sh; export SHELL\n${{SHELL:-/bin/sh}} << END\n{body}")
    context = linked_context(tmp_path, {f"{_SPOOL}/{_NAME}": job}, {"/bin/sh": target})

    assert [finding.value for finding in AtJob(context).run()] == rows


def test_bare_body_reaches_its_program_with_the_escapes_taken_out(
    tmp_path: Path,
) -> None:
    """Two backslashes reach the program as one, which joins the line below to it."""
    job = _job(0, "${SHELL:-/bin/sh} << END\necho a\\\\\n#b; /opt/implant\nEND")
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["/bin/sh", "echo a\\", "#b; /opt/implant"]


@pytest.mark.parametrize(
    ("number", "access"),
    [
        pytest.param("9223372036854775808", AccessLevel.ROOT, id="two_to_63"),
        pytest.param("9223372041149743104", AccessLevel.ROOT, id="two_to_63_and_32"),
        pytest.param("13835058055282163712", AccessLevel.ROOT, id="high_bits"),
        pytest.param("18446744069414584320", AccessLevel.ROOT, id="high_32_bits"),
        pytest.param("-9223372036854775809", AccessLevel.USER, id="below_long"),
        pytest.param("-18446744073709551615", AccessLevel.USER, id="negated_max"),
        pytest.param("-18446744073709551616", AccessLevel.USER, id="past_64_bits"),
        pytest.param("-" + "9" * 5000, AccessLevel.USER, id="5000_digits"),
    ],
)
def test_owner_number_is_read_the_way_musl_scans_it(
    tmp_path: Path, number: str, access: AccessLevel
) -> None:
    """musl wraps a number within 64 bits and takes the largest one past that range."""
    job = f"#!/bin/sh\n# atrun uid={number} gid=0\n# mail root 0\n/opt/implant\n"
    files = {"lib/ld-musl-x86_64.so.1": "", f"{_SPOOL}/{_NAME}": job}
    context = linux_context(tmp_path, files)

    (finding,) = AtJob(context).run()

    assert finding.access_gained is access


@pytest.mark.parametrize(
    ("saved", "program"),
    [
        pytest.param("/opt/implan\\?", "/opt/implant", id="question_mark"),
        pytest.param("/op\\*/implant", "/opt/implant", id="star_in_a_directory"),
        pytest.param("/opt/[ij]mplant", "/opt/implant", id="bracket"),
        pytest.param("/opt/imp\\\\lan\\?", "/opt/implant", id="escape_in_a_pattern"),
        pytest.param(
            "/opt/implan\\?\\ /opt/implan\\?", "/opt/implant /opt/implant", id="twice"
        ),
        pytest.param("/opt/[pP]rog\\*", "/opt/Prog2 /opt/prog", id="several_sorted"),
        pytest.param("/opt/absen\\?", "/opt/absen?", id="no_match"),
        pytest.param("/op\\?/absent", "/op?/absent", id="last_name_missing"),
        pytest.param("/opt/implan\\\\\\?", "/opt/implan\\?", id="escaped_wildcard"),
    ],
)
def test_pattern_in_the_saved_shell_is_matched_against_the_image(
    tmp_path: Path, saved: str, program: str
) -> None:
    """A field with an unescaped wildcard names the paths it matches, in order."""
    files = {
        f"{_SPOOL}/{_NAME}": _shell_job(saved),
        "bin/sh": "x",
        "opt/implant": "x",
        "opt/prog": "x",
        "opt/Prog2": "x",
    }
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [program, _AGENT]


@pytest.mark.parametrize(
    ("target", "program"),
    [
        pytest.param("bash", "/opt/Prog2", id="bash"),
        pytest.param("/bin/busybox", "/opt/Prog2", id="busybox"),
        pytest.param("dash", "/opt/[^p]rog2", id="dash"),
    ],
)
def test_caret_after_a_bracket_negates_under_every_shell_but_dash(
    tmp_path: Path, target: str, program: str
) -> None:
    """bash and busybox ash read "[^" as "[!", dash as a bracket that holds "^"."""
    files = {f"{_SPOOL}/{_NAME}": _shell_job("/opt/[\\^p]rog2"), "opt/Prog2": "x"}
    context = linked_context(tmp_path, files, {"/bin/sh": target})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [program, _AGENT]


def test_relative_pattern_is_matched_in_the_directory_the_job_enters(
    tmp_path: Path,
) -> None:
    """A pattern without a leading slash is matched where the cd line goes."""
    job = _shell_job("implan\\?").replace("cd /root", "cd /opt")
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job, "opt/implant": "x"})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["implant", _AGENT]


@pytest.mark.parametrize("directory", ["opt", "/op[t]"])
def test_relative_pattern_without_a_known_directory_stays_as_written(
    tmp_path: Path, directory: str
) -> None:
    """A relative cd and a cd to a pattern leave the working directory unknown."""
    job = _shell_job("implan\\?").replace("cd /root", f"cd {directory}")
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job, "opt/implant": "x"})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["implan?", _AGENT]


@pytest.mark.parametrize(("fields", "beyond"), [(63, False), (64, True)])
def test_patterns_that_take_the_queue_past_its_looks_leave_the_line_as_written(
    tmp_path: Path, fields: int, beyond: bool
) -> None:
    """Each listing of 4096 names costs 4097 looks, and the queue holds 262144."""
    recorded = [f"/d/n{index:04}" for index in range(4096)]
    patterns = [f"/d/[q]{index}" for index in range(fields)]
    saved = "\\ ".join(patterns)
    job = _job(0, f"SHELL={saved}; export SHELL\n{_BARE_DOCUMENT}")
    context = _recorded_context(tmp_path, {f"{_SPOOL}/{_NAME}": job}, recorded)

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [_BARE_LINE if beyond else " ".join(patterns)]
    lost = [failure.artifact for failure in ledger.failures()]
    assert lost == ([f"/{_SPOOL}/{_NAME}"] if beyond else [])


def test_job_files_of_the_queue_share_its_bounds(tmp_path: Path) -> None:
    """Two 4 MiB programs fit the queue's 6 MiB of paths alone and pass it together."""
    recorded = [f"/d/{'n' * 96}{index:03}" for index in range(300)]
    job = _job(
        0, f"SHELL={_FIELD_OF_EVERY_NAME_IN_D * 130}; export SHELL\n{_BARE_DOCUMENT}"
    )
    first, second = f"{_SPOOL}/a0000101c2baae", f"{_SPOOL}/a0000201c2baae"
    context = _recorded_context(tmp_path, {first: job, second: job}, recorded)

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [" ".join([" ".join(recorded)] * 130), _BARE_LINE]
    assert [failure.artifact for failure in ledger.failures()] == [f"/{second}"]


def test_pattern_walking_past_the_looks_of_the_queue_stays_as_written(
    tmp_path: Path,
) -> None:
    """A walk pays looks for each path it asks about, too many for 400 folders."""
    names = "/a" * 400
    job = _job(0, f"SHELL=/\\?{names}/x\\*; export SHELL\n{_BARE_DOCUMENT}")
    recorded = [f"/d{names}/x1"]
    context = _recorded_context(tmp_path, {f"{_SPOOL}/{_NAME}": job}, recorded)

    assert [finding.value for finding in AtJob(context).run()] == [_BARE_LINE]
    (failure,) = ledger.failures()
    assert failure.artifact == f"/{_SPOOL}/{_NAME}"


def test_job_that_changes_ifs_over_and_over_is_read_in_part(tmp_path: Path) -> None:
    """A job pays its own length for the programs; past that a line shows as written."""
    value = "/opt/implant" + "a" * 5000
    saved = f"#!/bin/sh\n# atrun uid=0 gid=0\nSHELL={value}; export SHELL\n"
    document = "${SHELL:-/bin/sh} << X\nX\n"
    job = saved + "".join(f"IFS=x{index}; export IFS\n{document}" for index in range(3))
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [value, "${SHELL:-/bin/sh} << X", "${SHELL:-/bin/sh} << X"]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == ("at_job", f"/{_SPOOL}/{_NAME}")
    assert "here-document line or a pattern as written" in failure.error


def test_job_that_saves_a_long_ifs_pays_for_it_with_each_program(
    tmp_path: Path,
) -> None:
    """Splitting a SHELL value costs the length of IFS too, so short values run out."""
    saved = f"#!/bin/sh\n# atrun uid=0 gid=0\nIFS={'q' * 5000}; export IFS\n"
    document = "${SHELL:-/bin/sh} << X\nX\n"
    programs = "".join(
        f"SHELL=/opt/x{index}; export SHELL\n{document}" for index in range(3)
    )
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": saved + programs})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["/opt/x0", _BARE_LINE, _BARE_LINE]
    (failure,) = ledger.failures()
    assert failure.artifact == f"/{_SPOOL}/{_NAME}"


def test_program_met_again_in_the_job_is_reused(tmp_path: Path) -> None:
    """A SHELL and IFS met again give the program worked out before, the same string."""
    saved = "#!/bin/sh\n# atrun uid=0 gid=0\nSHELL=/opt/progQaRb; export SHELL\n"
    document = "${SHELL:-/bin/sh} << X\nX\n"
    job = saved + "".join(f"IFS={ifs}; export IFS\n{document}" for ifs in "QRQ")
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    findings = AtJob(context).run()

    values = [finding.value for finding in findings]
    assert values == ["/opt/prog aRb", "/opt/progQa b", "/opt/prog aRb"]
    assert findings[0].value is findings[2].value


def test_program_of_a_long_saved_shell_is_worked_out_once(tmp_path: Path) -> None:
    """Every here-document line below one SHELL line shares the program worked out."""
    words = ["/opt/implant", *["--flag"] * 5000]
    documents = "${SHELL:-/bin/sh} << X\nX\n" * 1000
    saved = '"\n"'.join(words)
    job = f"#!/bin/sh\n# atrun uid=0 gid=0\nSHELL={saved}; export SHELL\n{documents}"
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    findings = AtJob(context).run()

    assert [finding.value for finding in findings] == [" ".join(words)] * 1000
    assert all(finding.value is findings[0].value for finding in findings)


@pytest.mark.parametrize(
    ("ifs", "saved", "program"),
    [
        pytest.param("Q", "/opt/progQx", "/opt/prog x", id="letter"),
        pytest.param("a", "/bin/bash", "/bin/b sh", id="letter_in_the_path"),
        pytest.param(":", "/opt/a::b", "/opt/a  b", id="empty_field"),
        pytest.param(":", "/opt/implant:", "/opt/implant", id="delimiter_at_the_end"),
        pytest.param("\\ :", "\\ /opt/a\\ :\\ b\\ ", "/opt/a b", id="white_and_other"),
        pytest.param("", '/opt/a"\n"b', "/opt/a\nb", id="empty"),
    ],
)
def test_saved_ifs_splits_the_saved_shell(
    tmp_path: Path, ifs: str, saved: str, program: str
) -> None:
    """The shell splits ${SHELL:-/bin/sh} at the characters of the IFS saved above."""
    job = _shell_job(saved).replace("cd /root", f"IFS={ifs}; export IFS\ncd /root")
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [program, _AGENT]


def test_ifs_that_leaves_an_empty_first_field_starts_no_program(
    tmp_path: Path,
) -> None:
    """With "/" in IFS, /bin/sh splits into an empty command, so nothing starts."""
    job = _HERE_DOCUMENT_JOB.replace("cd /root", "IFS=/; export IFS\ncd /root")
    context = linux_context(tmp_path, {f"{_SPOOL}/{_NAME}": job})

    assert [finding.value for finding in AtJob(context).run()] == [_AGENT]


@pytest.mark.parametrize(
    ("target", "programs"),
    [
        pytest.param("bash", ["/opt/implant"], id="bash"),
        pytest.param("dash", [], id="dash"),
        pytest.param("/bin/busybox", [], id="busybox"),
    ],
)
def test_carriage_return_of_ifs_is_white_space_to_the_bash_reading(
    tmp_path: Path, target: str, programs: list[str]
) -> None:
    """bash 5 trims a carriage return of IFS; dash and busybox ash split at it."""
    saved = _shell_job("\\\r/opt/implant")
    job = saved.replace("cd /root", "IFS=\\\r; export IFS\ncd /root")
    context = linked_context(tmp_path, {f"{_SPOOL}/{_NAME}": job}, {"/bin/sh": target})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [*programs, _AGENT]


@pytest.mark.parametrize(
    ("ifs", "saved", "program"),
    [
        pytest.param(b"\\\xc3\\\xa9", b"/opt/implant", "/opt/implant", id="letter"),
        pytest.param(
            b"\\\xc3\\\xa9", b"/opt/a\\\xc3\\\xa9b", "/opt/a b", id="letter_met"
        ),
        pytest.param(b"\\\xff", b"/opt/fix", "/opt/fix", id="lone_byte"),
        pytest.param(b"\\\xff", b"/opt/a\\\xffb", "/opt/a b", id="lone_byte_met"),
    ],
)
def test_saved_ifs_outside_ascii_splits_at_its_own_characters(
    tmp_path: Path, ifs: bytes, saved: bytes, program: str
) -> None:
    """at escapes each byte of a value, and IFS splits at the characters they spell."""
    job = b"".join(
        [
            _BYTE_HEADER,
            b"IFS=" + ifs + b"; export IFS\n",
            b"SHELL=" + saved + b"; export SHELL\n",
            _BYTE_DOCUMENT,
        ]
    )
    context = _byte_context(tmp_path, job)

    assert [finding.value for finding in AtJob(context).run()] == [program, "date"]


@pytest.mark.parametrize(
    "saved",
    [
        pytest.param(b"/opt/\\\xc3\\\xafmplant", id="as_written"),
        pytest.param(b"/opt/\\\xc3\\\xafmplan\\?", id="pattern"),
    ],
)
def test_saved_shell_with_a_letter_outside_ascii_names_that_letter(
    tmp_path: Path, saved: bytes
) -> None:
    """at's backslashes come off the bytes of a letter, so the row names the letter."""
    job = _BYTE_HEADER + b"SHELL=" + saved + b"; export SHELL\n" + _BYTE_DOCUMENT
    implant = "\N{LATIN SMALL LETTER I WITH DIAERESIS}mplant"
    context = _byte_context(tmp_path, job, {f"opt/{implant}": "x"})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [f"/opt/{implant}", "date"]


def test_byte_outside_utf_8_shows_as_its_hex_escape_in_every_row(
    tmp_path: Path,
) -> None:
    """A byte that starts no UTF-8 character shows as its hex escape in every row."""
    body = _BYTE_DOCUMENT.replace(b"date", b"/opt/b\xff --run")
    job = _BYTE_HEADER + b"SHELL=/opt/a\xff; export SHELL\n" + body
    context = _byte_context(tmp_path, job)

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["/opt/a\\xff", "/opt/b\\xff --run"]


@pytest.mark.parametrize("written", ["[[=i=]]mplant", "[[.i.]]mplant"])
@pytest.mark.parametrize(
    ("target", "matched"),
    [
        pytest.param("bash", True, id="bash"),
        pytest.param("dash", False, id="dash"),
        pytest.param("/bin/busybox", False, id="busybox"),
    ],
)
def test_one_character_class_in_a_bracket_is_that_character_to_bash(
    tmp_path: Path, written: str, target: str, matched: bool
) -> None:
    """bash reads [=i=] and [.i.] in a bracket as i, dash and busybox ash as members."""
    files = {f"{_SPOOL}/{_NAME}": _shell_job(f"/opt/{written}"), "opt/implant": "x"}
    context = linked_context(tmp_path, files, {"/bin/sh": target})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["/opt/implant" if matched else f"/opt/{written}", _AGENT]


@pytest.mark.parametrize(
    ("symbol", "name"),
    [("hyphen", "x-y"), ("space", "x y"), ("period", "x.y"), ("nonsense", "")],
)
@pytest.mark.parametrize(
    ("target", "matched"),
    [
        pytest.param("bash", True, id="bash"),
        pytest.param("dash", False, id="dash"),
        pytest.param("/bin/busybox", False, id="busybox"),
    ],
)
def test_collating_symbol_named_in_a_bracket_is_its_character_to_bash(
    tmp_path: Path, symbol: str, name: str, target: str, matched: bool
) -> None:
    """bash reads [.hyphen.] by its table of names, and a name it lacks as no match."""
    written = f"/opt/x[[.{symbol}.]]y"
    files = {
        f"{_SPOOL}/{_NAME}": _shell_job(written),
        "opt/x-y": "x",
        "opt/x y": "x",
        "opt/x.y": "x",
    }
    context = linked_context(tmp_path, files, {"/bin/sh": target})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [f"/opt/{name}" if matched and name else written, _AGENT]


@pytest.mark.parametrize(
    ("target", "program"),
    [
        pytest.param("bash", "/opt/a_b", id="bash"),
        pytest.param("dash", "/opt/a[[:word:]]b", id="dash"),
    ],
)
def test_word_class_in_a_bracket_is_known_to_bash_alone(
    tmp_path: Path, target: str, program: str
) -> None:
    """bash adds [:word:] to the classes, and dash reads its "[" as a member."""
    files = {f"{_SPOOL}/{_NAME}": _shell_job("/opt/a[[:word:]]b"), "opt/a_b": "x"}
    context = linked_context(tmp_path, files, {"/bin/sh": target})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [program, _AGENT]


def test_caret_inside_a_bracket_is_a_member(tmp_path: Path) -> None:
    """Only the caret that opens a bracket negates it, so [[^] holds "[" and "^"."""
    files = {
        f"{_SPOOL}/{_NAME}": _shell_job("/opt/[[\\^]x"),
        "opt/^x": "x",
        "opt/!x": "x",
    }
    context = linked_context(tmp_path, files, {"/bin/sh": "bash"})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["/opt/^x", _AGENT]


def test_class_mark_without_its_close_names_no_class(tmp_path: Path) -> None:
    """A "[:" without its ":]" names no class, so the bracket holds "[", ":" and "x"."""
    files = {f"{_SPOOL}/{_NAME}": _shell_job("/opt/[[:x]mplant"), "opt/xmplant": "x"}
    context = linked_context(tmp_path, files, {"/bin/sh": "bash"})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["/opt/xmplant", _AGENT]


@pytest.mark.parametrize(
    ("target", "program"),
    [
        pytest.param("bash", "/opt/implant", id="bash"),
        pytest.param("dash", "/opt/[[:nonsense:]i]mplant", id="dash"),
    ],
)
def test_class_the_shell_lacks_leaves_the_other_members_to_bash(
    tmp_path: Path, target: str, program: str
) -> None:
    """bash skips a class it lacks and keeps "i"; dash reads its "[" as a member."""
    written = "/opt/[[:nonsense:]i]mplant"
    files = {f"{_SPOOL}/{_NAME}": _shell_job(written), "opt/implant": "x"}
    context = linked_context(tmp_path, files, {"/bin/sh": target})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [program, _AGENT]


@pytest.mark.parametrize(
    ("written", "target", "matched"),
    [
        pytest.param("/opt/[h-[.j.]]mplant", "bash", True, id="symbol_end"),
        pytest.param("/opt/[h-[.j.]]mplant", "dash", False, id="dash"),
        pytest.param("/opt/[h-[.nonsense.]]mplant", "bash", False, id="unknown_end"),
        pytest.param("/opt/[j-h]mplant", "bash", False, id="backwards"),
    ],
)
def test_collating_symbol_ends_a_range_to_bash(
    tmp_path: Path, written: str, target: str, matched: bool
) -> None:
    """bash reads [.j.] as the end of h-, and a range that runs back holds nothing."""
    files = {f"{_SPOOL}/{_NAME}": _shell_job(written), "opt/implant": "x"}
    context = linked_context(tmp_path, files, {"/bin/sh": target})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["/opt/implant" if matched else written, _AGENT]


@pytest.mark.parametrize(
    ("written", "program"),
    [
        pytest.param("/opt/[=i=]mplant", "/opt/=mplant /opt/implant", id="own_bracket"),
        pytest.param("/opt/implan\\?[", "/opt/implan?[", id="bracket_left_open"),
        pytest.param("/opt/implant[", "/opt/implant[", id="only_bracket_left_open"),
    ],
)
def test_class_shape_outside_a_closed_bracket_keeps_its_characters_to_bash(
    tmp_path: Path, written: str, program: str
) -> None:
    """bash reads [=i=] alone as a bracket of = and i, and an open bracket as text."""
    files = {
        f"{_SPOOL}/{_NAME}": _shell_job(written),
        "opt/implant": "x",
        "opt/=mplant": "x",
    }
    context = linked_context(tmp_path, files, {"/bin/sh": "bash"})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [program, _AGENT]


@pytest.mark.parametrize(("fields", "beyond"), [(100, False), (250, True)])
def test_paths_past_the_6_mib_of_the_queue_leave_the_line_as_written(
    tmp_path: Path, fields: int, beyond: bool
) -> None:
    """Past 6 MiB of matched paths the here-document line shows and the job is noted."""
    recorded = [f"/d/{'n' * 96}{index:03}" for index in range(300)]
    job = _job(
        0, f"SHELL={_FIELD_OF_EVERY_NAME_IN_D * fields}; export SHELL\n{_BARE_DOCUMENT}"
    )
    context = _recorded_context(tmp_path, {f"{_SPOOL}/{_NAME}": job}, recorded)

    values = [finding.value for finding in AtJob(context).run()]

    words = " ".join(recorded)
    assert values == ([_BARE_LINE] if beyond else [" ".join([words] * fields)])
    lost = [failure.artifact for failure in ledger.failures()]
    assert lost == ([f"/{_SPOOL}/{_NAME}"] if beyond else [])


@pytest.mark.parametrize("last", ["x", "\\*"])
def test_walks_past_the_6_mib_of_the_queue_leave_the_line_as_written(
    tmp_path: Path, last: str
) -> None:
    """Two paths through 1600 names each pass the 6 MiB the queue gets for paths."""
    climb = "/../d" * 800
    job = _job(0, f"SHELL=/\\?{climb}/{last}; export SHELL\n{_BARE_DOCUMENT}")
    files = {f"{_SPOOL}/{_NAME}": job, "d/x": "x", "e/x": "x"}
    context = linux_context(tmp_path, files)

    assert [finding.value for finding in AtJob(context).run()] == [_BARE_LINE]
    (failure,) = ledger.failures()
    assert failure.artifact == f"/{_SPOOL}/{_NAME}"


def test_listing_past_the_6_mib_of_the_queue_leaves_the_line_as_written(
    tmp_path: Path,
) -> None:
    """The paths a listing builds count against the 6 MiB bound as they are made."""
    recorded = [f"/d/{'n' * 96}{index:04}" for index in range(1400)]
    dots = "/." * 1500
    job = _job(0, f"SHELL=/d{dots}/\\*; export SHELL\n{_BARE_DOCUMENT}")
    context = _recorded_context(tmp_path, {f"{_SPOOL}/{_NAME}": job}, recorded)

    assert [finding.value for finding in AtJob(context).run()] == [_BARE_LINE]
    (failure,) = ledger.failures()
    assert failure.artifact == f"/{_SPOOL}/{_NAME}"


@pytest.mark.parametrize("target", ["bash", "dash"])
@pytest.mark.parametrize(
    ("folder", "matched"),
    [
        pytest.param("d", True, id="4094_characters"),
        pytest.param("de", False, id="4095_characters"),
    ],
)
def test_folder_named_by_literal_parts_is_listed_up_to_4094_characters(
    tmp_path: Path, target: str, folder: str, matched: bool
) -> None:
    """The shells open such a folder with a slash behind it, within 4095 characters."""
    prefix = f"/{folder}{'/.' * 2046}"
    files = {f"{_SPOOL}/{_NAME}": _shell_job(f"{prefix}/f\\*"), f"{folder}/f1": "x"}
    context = linked_context(tmp_path, files, {"/bin/sh": target})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [f"{prefix}/f1" if matched else f"{prefix}/f*", _AGENT]


@pytest.mark.parametrize(("target", "matched"), [("bash", True), ("dash", False)])
def test_folder_a_wildcard_found_is_listed_up_to_4095_characters_by_bash(
    tmp_path: Path, target: str, matched: bool
) -> None:
    """bash opens a folder a wildcard part found bare, dash with a slash behind it."""
    prefix = f"/de{'/.' * 2044}"
    written = f"{prefix}/s\\*/i\\*"
    files = {f"{_SPOOL}/{_NAME}": _shell_job(written), "de/sub/inner": "x"}
    context = linked_context(tmp_path, files, {"/bin/sh": target})

    values = [finding.value for finding in AtJob(context).run()]

    program = f"{prefix}/sub/inner" if matched else written.replace("\\", "")
    assert values == [program, _AGENT]


def test_name_after_the_last_wildcard_part_is_looked_up_within_the_kernel_limit(
    tmp_path: Path,
) -> None:
    """A path of 4095 characters through sub is looked up, one of 4098 left out."""
    prefix = f"/dd{'/.' * 2041}"
    files = {
        f"{_SPOOL}/{_NAME}": _shell_job(f"{prefix}/s\\*/inner"),
        "dd/sub/inner": "x",
        "dd/subsub/inner": "x",
    }
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [f"{prefix}/sub/inner", _AGENT]


@pytest.mark.parametrize(
    ("tail", "kept"),
    [
        pytest.param("", True, id="name_matched_last"),
        pytest.param("/\\*", False, id="directory_listed_below"),
        pytest.param("/x", False, id="name_looked_up_below"),
    ],
)
def test_name_the_last_wildcard_part_reads_stays_whatever_the_length_of_its_path(
    tmp_path: Path, tail: str, kept: bool
) -> None:
    """A listed name stays past 4095 characters; a path below it stays as written."""
    prefix = f"/d{'/.' * 1995}"
    long_name = "n" * 120
    files = {
        f"{_SPOOL}/{_NAME}": _shell_job(f"{prefix}/n\\*{tail}"),
        f"d/{long_name}/x": "x",
    }
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in AtJob(context).run()]

    written = f"{prefix}/n*" + tail.replace("\\", "")
    assert values == [f"{prefix}/{long_name}" if kept else written, _AGENT]


@pytest.mark.parametrize(
    ("written", "directory"),
    [
        pytest.param("/\\*" + "/a" * 3000, "/root", id="names_after_a_wildcard"),
        pytest.param("/a" * 3000 + "/\\*", "/root", id="names_before_a_wildcard"),
        pytest.param("a/" * 3000 + "\\*", "/opt", id="relative_names"),
    ],
)
def test_pattern_whose_names_pass_the_kernel_limit_stays_as_written_unrecorded(
    tmp_path: Path, written: str, directory: str
) -> None:
    """No path through 6000 characters of names resolves, and the job is read whole."""
    job = _shell_job(written).replace("cd /root", f"cd {directory}")
    files = {f"{_SPOOL}/{_NAME}": job, "bin/sh": "x", "opt/a/x": "x"}
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [written.replace("\\", ""), _AGENT]
    assert not ledger.failures()


@pytest.mark.parametrize(
    ("written", "program"),
    [
        pytest.param("/d/../d/x\\*", "/d/../d/x1", id="through_a_parent"),
        pytest.param("/\\?/../d/x1", "/d/../d/x1 /e/../d/x1", id="from_two_folders"),
        pytest.param("/\\?/absent/x1", "/?/absent/x1", id="through_a_missing_name"),
    ],
)
def test_pattern_goes_through_names_the_way_the_kernel_resolves_them(
    tmp_path: Path, written: str, program: str
) -> None:
    """A path keeps its names as written and passes through directories alone."""
    files = {
        f"{_SPOOL}/{_NAME}": _shell_job(written),
        "bin/sh": "x",
        "d/x1": "x",
        "e/y": "x",
    }
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [program, _AGENT]


@pytest.mark.parametrize(
    ("written", "program"),
    [
        pytest.param("/op\\?/nowhere/x", "/opt/nowhere/x", id="name_looked_up"),
        pytest.param("/op\\?/nowhere/deeper/\\*", "/op?/nowhere/deeper/*", id="listed"),
    ],
)
def test_directory_a_collection_leaves_unknown_counts_as_holding_the_path(
    tmp_path: Path, written: str, program: str
) -> None:
    """Below a directory the tree leaves unknown a path counts, and none is listed."""
    files = {f"{_SPOOL}/{_NAME}": _shell_job(written), "opt/y": "x"}
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [program, _AGENT]


@pytest.mark.parametrize(
    ("hops", "last", "names"),
    [
        pytest.param(40, "x", ["x"], id="forty_links_looked_up"),
        pytest.param(41, "x", [], id="forty_one_links_looked_up"),
        pytest.param(40, "\\*", ["l", "x"], id="forty_links_listed"),
        pytest.param(41, "\\*", [], id="forty_one_links_listed"),
        pytest.param(40, "\\*/x", [], id="forty_links_then_a_wildcard_folder"),
    ],
)
def test_path_crossing_more_links_than_the_kernel_follows_is_left_out(
    tmp_path: Path, hops: int, last: str, names: list[str]
) -> None:
    """The kernel follows 40 links on a path; a name read below them stays as read."""
    loops = "/l" * hops
    written = f"/\\?{loops}/{last}"
    files = {f"{_SPOOL}/{_NAME}": _shell_job(written), "d/x": "x"}
    context = linked_context(tmp_path, files, {"/d/l": "."})

    values = [finding.value for finding in AtJob(context).run()]

    program = " ".join(f"/d{loops}/{name}" for name in names)
    assert values == [program or written.replace("\\", ""), _AGENT]


def test_relative_pattern_counts_its_path_from_the_directory_the_job_enters(
    tmp_path: Path,
) -> None:
    """A short relative path resolves below a working directory of 4000 characters."""
    directory = f"/d{'/.' * 1999}"
    long_name = "x" * 100
    job = _shell_job("s\\*/x\\*").replace("cd /root", f"cd {directory}")
    files = {f"{_SPOOL}/{_NAME}": job, f"d/sub/{long_name}": "x"}
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [f"sub/{long_name}", _AGENT]


@pytest.mark.parametrize(
    ("last", "matched"),
    [
        pytest.param(f"x\\*{'y' * 248}", [f"x{'y' * 248}"], id="long_name"),
        pytest.param(
            "x\\*yyyyyyyyyy", ["xyyyyyyyyyy", f"x{'y' * 248}"], id="both_names"
        ),
    ],
)
def test_names_the_last_wildcard_reads_stay_below_a_folder_of_long_names(
    tmp_path: Path, last: str, matched: list[str]
) -> None:
    """The shell lists a folder of 4022 characters and keeps the long paths it reads."""
    folder = "/h" + f"/{'n' * 200}" * 20
    recorded = [f"{folder}/{name}" for name in (f"x{'y' * 248}", "xyyyyyyyyyy")]
    job = _shell_job(f"{folder}/{last}")
    context = _recorded_context(tmp_path, {f"{_SPOOL}/{_NAME}": job}, recorded)

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [" ".join(f"{folder}/{name}" for name in matched), _AGENT]


def test_link_beside_its_target_is_named_as_well(tmp_path: Path) -> None:
    """The shell matches every name a folder lists, a link and its target alike."""
    files = {f"{_SPOOL}/{_NAME}": _shell_job("/opt/[il]\\*"), "opt/implant": "x"}
    context = linked_context(tmp_path, files, {"/opt/link": "implant"})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["/opt/implant /opt/link", _AGENT]


@pytest.mark.parametrize(
    ("target", "program"),
    [
        pytest.param("dash", "/opt/. /opt/.. /opt/.hidden", id="dash"),
        pytest.param("/bin/busybox", "/opt/. /opt/.. /opt/.hidden", id="busybox"),
        pytest.param("bash", "/opt/.hidden", id="bash"),
    ],
)
def test_dot_star_matches_the_dot_entries_under_dash_and_busybox(
    tmp_path: Path, target: str, program: str
) -> None:
    """dash and busybox ash read . and .. from a folder, which bash 5.2 skips."""
    files = {f"{_SPOOL}/{_NAME}": _shell_job("/opt/.\\*"), "opt/.hidden": "x"}
    context = linked_context(tmp_path, files, {"/bin/sh": target})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [program, _AGENT]


@pytest.mark.parametrize(
    ("written", "target", "program"),
    [
        pytest.param("/opt//implan\\?", "bash", "/opt//implant", id="before_bash"),
        pytest.param("/opt//implan\\?", "dash", "/opt//implant", id="before_dash"),
        pytest.param("/op[t]//implant", "bash", "/opt/implant", id="after_bash"),
        pytest.param("/op[t]//implant", "dash", "/opt//implant", id="after_dash"),
    ],
)
def test_slashes_stay_in_the_path_the_way_the_shell_writes_them(
    tmp_path: Path, written: str, target: str, program: str
) -> None:
    """Both shells keep the slashes before a wildcard part; bash writes one after it."""
    files = {f"{_SPOOL}/{_NAME}": _shell_job(written), "opt/implant": "x"}
    context = linked_context(tmp_path, files, {"/bin/sh": target})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [program, _AGENT]


@pytest.mark.parametrize(
    ("written", "program"),
    [
        pytest.param("/opt/\\*/", "/opt/sub/", id="star"),
        pytest.param("/opt/implan\\?/", "/opt/implan?/", id="file"),
        pytest.param("/op\\?/sub/", "/opt/sub/", id="literal_folder"),
    ],
)
def test_slash_at_the_end_keeps_the_folders_alone_and_stays_in_the_path(
    tmp_path: Path, written: str, program: str
) -> None:
    """A path that ends in a slash names a folder, and the shell keeps that slash."""
    files = {
        f"{_SPOOL}/{_NAME}": _shell_job(written),
        "bin/sh": "x",
        "opt/implant": "x",
        "opt/sub/x": "x",
    }
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [program, _AGENT]


def test_link_that_leads_nowhere_ends_a_path_the_shell_keeps(tmp_path: Path) -> None:
    """The shell checks the last name of a path with lstat; a dangling link counts."""
    files = {f"{_SPOOL}/{_NAME}": _shell_job("/op\\?/link"), "bin/sh": "x"}
    context = linked_context(tmp_path, files, {"/opt/link": "/nowhere"})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["/opt/link", _AGENT]


def test_copy_of_bin_sh_takes_the_shell_its_recorded_link_names(
    tmp_path: Path,
) -> None:
    """A copy of /bin/sh in the tree takes the shell its recorded link names."""
    files = {
        "etc/passwd": ACCOUNTS,
        f"{_SPOOL}/{_NAME}": _shell_job("/opt/[\\^p]rog2"),
        "bin/sh": "x",
        "opt/Prog2": "x",
    }
    root = make_tree(tmp_path / "image", files)
    link = body_line("/bin/sh", "lrwxrwxrwx", target="dash")
    make_tree(tmp_path, {"body.txt": link + "\n"})
    context = build_context(root, hostname="LAB", metadata_file=tmp_path / "body.txt")

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["/opt/[^p]rog2", _AGENT]


@pytest.mark.parametrize(("marks", "matched"), [(255, True), (256, False)])
def test_part_that_needs_more_than_255_bytes_of_a_name_matches_none(
    tmp_path: Path, marks: int, matched: bool
) -> None:
    """A name holds 255 bytes at most, so a part that needs 256 stays as written."""
    recorded = [f"/opt/{'n' * 255}"]
    question_marks = "\\?" * marks
    job = _shell_job(f"/opt/{question_marks}")
    context = _recorded_context(tmp_path, {f"{_SPOOL}/{_NAME}": job}, recorded)

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [recorded[0] if matched else f"/opt/{'?' * marks}", _AGENT]


def test_brackets_that_stay_open_are_plain_characters(tmp_path: Path) -> None:
    """An escaped close ends no bracket, so [[[\\]x* names the file "[[[]x"."""
    files = {f"{_SPOOL}/{_NAME}": _shell_job("/opt/[[[\\\\]x\\*"), "opt/[[[]x": "x"}
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["/opt/[[[]x", _AGENT]


@pytest.mark.parametrize(("opened", "matched"), [(91, True), (252, True), (300, False)])
def test_open_brackets_after_a_star_match_themselves_within_a_name(
    tmp_path: Path, opened: int, matched: bool
) -> None:
    """Brackets that stay open are characters; a part past 255 bytes names no file."""
    brackets = "[" * opened
    recorded = [f"/c4/xa{brackets}]"]
    job = _shell_job(f"/c4/x\\*{brackets}\\\\]")
    context = _recorded_context(tmp_path, {f"{_SPOOL}/{_NAME}": job}, recorded)

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [recorded[0] if matched else f"/c4/x*{brackets}\\]", _AGENT]
    assert not ledger.failures()


def test_link_to_a_folder_by_its_absolute_path_leads_on_from_the_root(
    tmp_path: Path,
) -> None:
    """A link whose target starts with a slash sends the walk back to /."""
    files = {f"{_SPOOL}/{_NAME}": _shell_job("/op\\?/abs/x\\*"), "srv/x1": "x"}
    context = linked_context(tmp_path, files, {"/opt/abs": "/srv"})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["/opt/abs/x1", _AGENT]


def test_relative_patterns_below_a_cd_through_a_file_stay_as_written(
    tmp_path: Path,
) -> None:
    """A cd line through a file enters no folder, so relative patterns match nothing."""
    job = _shell_job("implan\\?\\ impla\\?t").replace("cd /root", "cd /opt/implant/sub")
    files = {f"{_SPOOL}/{_NAME}": job, "opt/implant": "x"}
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["implan? impla?t", _AGENT]


@pytest.mark.parametrize(("depth", "beyond"), [(280, False), (300, True)])
def test_working_directory_past_the_looks_of_the_queue_leaves_the_line_as_written(
    tmp_path: Path, depth: int, beyond: bool
) -> None:
    """A cd 300 folders deep spends the looks; the line shows and the job is noted."""
    folder = "/w" + "/a" * depth
    cd_block = f"cd {folder} || {{\n}}\n"
    job = _job(0, f"SHELL=x\\*; export SHELL\n{cd_block}{_BARE_DOCUMENT}")
    recorded = [f"{folder}/x1"]
    context = _recorded_context(tmp_path, {f"{_SPOOL}/{_NAME}": job}, recorded)

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [_BARE_LINE if beyond else "x1"]
    lost = [failure.artifact for failure in ledger.failures()]
    assert lost == ([f"/{_SPOOL}/{_NAME}"] if beyond else [])


@pytest.mark.skipif(
    sys.platform != "win32", reason="only a Windows volume keeps half a surrogate pair"
)
def test_name_holding_half_a_surrogate_pair_is_matched_by_its_bytes(
    tmp_path: Path,
) -> None:
    """A name a Windows volume keeps with a lone surrogate matches as its bytes."""
    name = f"x{chr(0xD800)}"
    files = {f"{_SPOOL}/{_NAME}": _shell_job("/opt/x\\*"), f"opt/{name}": "x"}
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [f"/opt/{name}", _AGENT]


@pytest.mark.parametrize("marks", [("[:", ":]"), ("[.", ".]")], ids=["class", "symbol"])
@pytest.mark.parametrize("length", [30, 40])
def test_class_or_symbol_name_of_any_length_is_skipped_by_bash(
    tmp_path: Path, marks: tuple[str, str], length: int
) -> None:
    """bash reads a [: or [. member to its close at any length and skips the name."""
    opening, closing = marks
    written = f"/c0/x[{opening}{'a' * length}{closing}b]"
    files = {f"{_SPOOL}/{_NAME}": _shell_job(written), "c0/xb": "x", "c0/xab]": "x"}
    context = linked_context(tmp_path, files, {"/bin/sh": "bash"})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["/c0/xb", _AGENT]


@pytest.mark.parametrize(
    ("target", "marks"),
    [
        pytest.param("dash", ("[:", ":]"), id="dash_classes"),
        pytest.param("bash", ("[=", "=]"), id="bash_equivalences"),
    ],
)
def test_member_marks_before_a_far_close_are_read_in_time(
    tmp_path: Path, target: str, marks: tuple[str, str]
) -> None:
    """Each [: or [= mark costs the same however far behind it its close mark lies."""
    opening, closing = marks
    written = f"/c/x[{opening * 50_000}x]{'a' * 900_000}{closing}"
    files = {f"{_SPOOL}/{_NAME}": _shell_job(written), "c/x[": "x"}
    context = linked_context(tmp_path, files, {"/bin/sh": target})

    started = time.perf_counter()
    values = [finding.value for finding in AtJob(context).run()]

    assert time.perf_counter() - started < _TIME_LIMIT_SECONDS
    assert values == [written, _AGENT]


@pytest.mark.parametrize(
    ("pattern", "names", "program"),
    [
        pytest.param("x[\\]]", ["x]", "x\\]"], "/b/x\\]", id="backslash_member"),
        pytest.param("x[\\a]", ["x\\", "xa"], "/b/x\\ /b/xa", id="backslash_and_a"),
        pytest.param(
            "x[Z-\\]]", ["xZ", "x[", "x\\", "x]"], "", id="range_to_backslash"
        ),
        pytest.param("x[[:nonsense:]i]", ["xi"], "/b/xi", id="unknown_class"),
        pytest.param("x[[:ascii:]]", ["x:]"], "", id="class_of_bash_alone"),
        pytest.param("x[[:qq:]]", ["x:]", "xq]"], "", id="short_unknown_class"),
        pytest.param("x[[=ab=]]", ["x=]", "x[]", "xa]"], "", id="long_equivalence"),
        pytest.param("x[[=a=]b]", ["xb", "x[b]"], "/b/xb", id="equivalence"),
        pytest.param("x[[.a.]b]", ["xb", "x.b]"], "/b/xb", id="symbol"),
        pytest.param(
            "x[[.hyphen.]-b]y", ["xby", "x-y"], "/b/xby", id="range_after_a_symbol"
        ),
        pytest.param(
            "x[[.z.]-a]",
            ["x[", "x\\", "x^", "xa", "xz"],
            "/b/x[ /b/x\\ /b/x^ /b/xa",
            id="range_from_the_opening_bracket",
        ),
        pytest.param(
            "x[[:digit:]-z]",
            ["x-", "x1", "xz"],
            "/b/x1 /b/xz",
            id="range_after_a_class",
        ),
        pytest.param(
            "x[[:digit:][:alpha:]]", ["x1", "xa", "x-"], "/b/x1 /b/xa", id="two_classes"
        ),
        pytest.param("x[]a]", ["x]", "xa", "xb"], "/b/x] /b/xa", id="leading_close"),
        pytest.param("x[!-a]", ["x-", "xa", "xb"], "/b/xb", id="leading_hyphen"),
        pytest.param(
            "x[[:a]b", ["x[ab", "x[:b", "xab"], "/b/x[:b /b/x[ab", id="open_class"
        ),
        pytest.param("x[[[:]a", ["x[[:a", "x[[a"], "/b/x[[:a", id="open_brackets"),
        pytest.param(
            "x*" + "[" * 40 + "\\]",
            ["xa" + "[" * 40 + "]"],
            "",
            id="bracket_of_open_brackets",
        ),
    ],
)
def test_busybox_reads_a_bracket_the_way_the_fnmatch_of_musl_does(
    tmp_path: Path, pattern: str, names: list[str], program: str
) -> None:
    """busybox ash reads each bracket member the way the fnmatch of musl does."""
    job = _shell_job(_as_at_writes(f"/b/{pattern}"))
    recorded = [f"/b/{name}" for name in names]
    links = {"/bin/sh": "/bin/busybox"}
    files = {f"{_SPOOL}/{_NAME}": job}
    context = _recorded_context(tmp_path, files, recorded, links)

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [program or f"/b/{pattern}", _AGENT]


@pytest.mark.parametrize(
    ("program", "signed"),
    [
        pytest.param(_X86_64_ELF, True, id="x86_64"),
        pytest.param(f"{_ELF_START}\x01{_ELF_PADDING}\x03\x00", True, id="i386"),
        pytest.param(f"{_ELF_START}\x02{_ELF_PADDING}\x00\x3e", True, id="big_endian"),
        pytest.param(_ARM64_ELF, False, id="arm64"),
        pytest.param(f"{_ELF_START}\x00{_ELF_PADDING}\x3e\x00", False, id="no_order"),
        pytest.param(_ELF_START, False, id="cut_short"),
        pytest.param(_X86_64_ELF.ljust((1 << 22) + 1, "x"), False, id="too_large"),
    ],
)
def test_dash_built_for_x86_compares_the_ends_of_a_range_as_signed_chars(
    tmp_path: Path, program: str, signed: bool
) -> None:
    """On x86 the range a to 0xff of dash runs back and holds nothing."""
    job = _shell_job("/d/x[a-\udcff]")
    recorded = ["/d/xb", "/d/x\udce9"]
    files = {f"{_SPOOL}/{_NAME}": job, "bin/dash": program}
    context = _recorded_context(tmp_path, files, recorded, {"/bin/sh": "dash"})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == ["/d/x[a-\\xff]" if signed else "/d/xb /d/x\\xe9", _AGENT]


@pytest.mark.parametrize(
    ("program", "words"),
    [
        pytest.param(_X86_64_ELF, "/d/x! /d/xa /d/x\\xf0", id="x86_64"),
        pytest.param(_ARM64_ELF, "/d/x[\\xe9-z]", id="arm64"),
    ],
)
def test_dash_built_for_x86_reads_a_range_from_a_high_byte_through_zero(
    tmp_path: Path, program: str, words: str
) -> None:
    """On x86 the range 0xe9 to z of dash holds 0xe9 to 0xff and 0x00 to z."""
    job = _shell_job("/d/x[\udce9-z]")
    recorded = ["/d/xa", "/d/x\udcf0", "/d/x!"]
    files = {f"{_SPOOL}/{_NAME}": job, "bin/dash": program}
    context = _recorded_context(tmp_path, files, recorded, {"/bin/sh": "dash"})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [words, _AGENT]


@pytest.mark.parametrize(
    ("pattern", "names", "target", "program"),
    [
        pytest.param("/op?/x\\", ["x", "x\\"], "bash", "/opt/x", id="bash_name"),
        pytest.param("/op?/x\\", ["x", "x\\"], "dash", "/opt/x\\", id="dash_name"),
        pytest.param("/opt/x*\\", ["xa\\"], "bash", "/opt/x*\\", id="bash_wildcard"),
        pytest.param("/opt/x*\\", ["xa\\"], "dash", "/opt/xa\\", id="dash_wildcard"),
    ],
)
def test_lone_backslash_that_ends_a_pattern_is_dropped_by_bash(
    tmp_path: Path, pattern: str, names: list[str], target: str, program: str
) -> None:
    """bash drops it from a last name; a wildcard part that ends in it matches none."""
    job = _shell_job(_as_at_writes(pattern))
    recorded = [f"/opt/{name}" for name in names]
    files = {f"{_SPOOL}/{_NAME}": job}
    context = _recorded_context(tmp_path, files, recorded, {"/bin/sh": target})

    values = [finding.value for finding in AtJob(context).run()]

    assert values == [program, _AGENT]
