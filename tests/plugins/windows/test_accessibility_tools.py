"""Tests for AccessibilityTools signature and PE-identity comparison."""

from __future__ import annotations

from contextlib import AbstractContextManager
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1546.accessibility_tools import (
    AccessibilityTools,
)
from pyrsistencesniper.windows.context import WindowsContext
from pyrsistencesniper.windows.signer import Signature

from .conftest import make_plugin, setup_filesystem

_MODULE = "pyrsistencesniper.plugins.windows.T1546.accessibility_tools"
_MICROSOFT = Signature("Microsoft Windows")
_CATALOG_REFERENCE = r"Windows\System32\cmd.exe"
_SETHC = r"Windows\System32\sethc.exe"
_UNSIGNED = "Not the Microsoft-signed original (signer: none)"
_LOCK_SCREEN_TOOLS = (
    r"Windows\System32\sethc.exe",
    r"Windows\System32\osk.exe",
    r"Windows\System32\Narrator.exe",
    r"Windows\System32\Magnify.exe",
    r"Windows\System32\utilman.exe",
    r"Windows\System32\AtBroker.exe",
    r"Windows\System32\DisplaySwitch.exe",
)


def _signatures(signatures: dict[str, Signature]) -> AbstractContextManager[Any]:
    """Replace the scan's signature lookup with wired-in answers."""
    wired = {path.casefold(): signature for path, signature in signatures.items()}

    def _signature(_context: WindowsContext, windows_path: str) -> Signature:
        """Return the signature wired for a path, or an empty one when none was."""
        return wired.get(windows_path.casefold(), Signature())

    return patch.object(WindowsContext, "signature", _signature)


def _original_names(names: dict[str, str]) -> AbstractContextManager[Any]:
    """Replace the version-resource read with a file-name to recorded-name map."""
    recorded = {name.casefold(): value for name, value in names.items()}
    return patch(
        f"{_MODULE}._original_filename",
        lambda host_path: recorded.get(host_path.name.casefold(), ""),
    )


class TestAccessibilityToolsReplacement:
    """An accessibility binary that was replaced is reported."""

    def test_unsigned_binary_is_reported(self, tmp_path: Path) -> None:
        """An accessibility EXE with no Microsoft signature is a replacement."""
        plugin = make_plugin(AccessibilityTools, tmp_path)
        setup_filesystem(plugin, {_SETHC: b"implant"})

        with _signatures({_CATALOG_REFERENCE: _MICROSOFT}):
            findings = plugin.run()

        assert len(findings) == 1
        assert findings[0].path == _SETHC
        assert findings[0].value == _UNSIGNED
        assert findings[0].resolve_target == _SETHC
        assert findings[0].access_gained is AccessLevel.SYSTEM

    def test_foreign_signer_is_named_in_the_value(self, tmp_path: Path) -> None:
        """A tool another publisher verifiably signed is reported with that name."""
        plugin = make_plugin(AccessibilityTools, tmp_path)
        setup_filesystem(plugin, {_SETHC: b"vendor-tool"})
        signers = {_CATALOG_REFERENCE: _MICROSOFT, _SETHC: Signature("Example Corp")}

        with _signatures(signers):
            findings = plugin.run()

        assert [finding.value for finding in findings] == [
            "Not the Microsoft-signed original (signer: Example Corp)"
        ]

    def test_signature_that_does_not_verify_is_reported(self, tmp_path: Path) -> None:
        """A copied Microsoft signature block names no signer, so the tool is shown."""
        plugin = make_plugin(AccessibilityTools, tmp_path)
        setup_filesystem(plugin, {_SETHC: b"implant-with-copied-signature"})
        signers = {_CATALOG_REFERENCE: _MICROSOFT, _SETHC: Signature(invalid=True)}

        with _signatures(signers):
            findings = plugin.run()

        assert [(finding.path, finding.value) for finding in findings] == [
            (_SETHC, _UNSIGNED)
        ]

    def test_signed_binary_planted_under_another_name_is_reported(
        self, tmp_path: Path
    ) -> None:
        """A Microsoft-signed cmd.exe copied over sethc.exe is a replacement."""
        plugin = make_plugin(AccessibilityTools, tmp_path)
        setup_filesystem(plugin, {_SETHC: b"cmd-bytes"})
        signers = {_CATALOG_REFERENCE: _MICROSOFT, _SETHC: _MICROSOFT}

        with _signatures(signers), _original_names({"sethc.exe": "Cmd.Exe"}):
            findings = plugin.run()

        assert len(findings) == 1
        assert findings[0].path == _SETHC
        assert findings[0].value == (
            "Microsoft-signed binary planted under another name "
            "(original filename: Cmd.Exe)"
        )

    def test_every_lock_screen_tool_is_inspected(self, tmp_path: Path) -> None:
        """All seven binaries reachable from the lock screen are checked."""
        plugin = make_plugin(AccessibilityTools, tmp_path)
        setup_filesystem(plugin, dict.fromkeys(_LOCK_SCREEN_TOOLS, b"implant"))

        with _signatures({_CATALOG_REFERENCE: _MICROSOFT}):
            findings = plugin.run()

        assert [finding.path for finding in findings] == list(_LOCK_SCREEN_TOOLS)
        assert {finding.value for finding in findings} == {_UNSIGNED}


class TestAccessibilityToolsBenign:
    """An untampered Windows installation produces nothing."""

    def test_signed_original_stays_quiet(self, tmp_path: Path) -> None:
        """A Microsoft-signed sethc.exe that identifies as sethc.exe is original."""
        plugin = make_plugin(AccessibilityTools, tmp_path)
        setup_filesystem(plugin, {_SETHC: b"real-sethc"})
        signers = {_CATALOG_REFERENCE: _MICROSOFT, _SETHC: _MICROSOFT}

        with _signatures(signers), _original_names({"sethc.exe": "sethc.exe"}):
            findings = plugin.run()

        assert findings == []

    @pytest.mark.parametrize(
        ("tool_path", "original_name"),
        [
            (r"Windows\System32\utilman.exe", "utilman2.exe"),
            (r"Windows\System32\Magnify.exe", "ScreenMagnifier.exe"),
            (r"Windows\System32\Narrator.exe", "SR.exe"),
            (r"Windows\System32\AtBroker.exe", "ATBroker.exe"),
        ],
    )
    def test_shipped_internal_name_stays_quiet(
        self, tmp_path: Path, tool_path: str, original_name: str
    ) -> None:
        """Tools whose internal name differs from their file name yield no finding."""
        plugin = make_plugin(AccessibilityTools, tmp_path)
        setup_filesystem(plugin, {tool_path: b"real-binary"})
        signers = {_CATALOG_REFERENCE: _MICROSOFT, tool_path: _MICROSOFT}
        file_name = Path(tool_path).name

        with _signatures(signers), _original_names({file_name: original_name}):
            findings = plugin.run()

        assert findings == []

    def test_signed_binary_without_version_resource_stays_quiet(
        self, tmp_path: Path
    ) -> None:
        """A signed file without a version resource yields no finding and no failure."""
        plugin = make_plugin(AccessibilityTools, tmp_path)
        setup_filesystem(plugin, {_SETHC: b"real-sethc"})
        signers = {_CATALOG_REFERENCE: _MICROSOFT, _SETHC: _MICROSOFT}

        with _signatures(signers):
            findings = plugin.run()

        assert findings == []
        assert ledger.failures() == ()

    def test_absent_tools_produce_nothing(self, tmp_path: Path) -> None:
        """A collection holding none of the tools yields no findings and no loss."""
        plugin = make_plugin(AccessibilityTools, tmp_path)

        with _signatures({_CATALOG_REFERENCE: _MICROSOFT}):
            findings = plugin.run()

        assert findings == []
        assert ledger.failures() == ()


class TestAccessibilityToolsWithoutSignatureData:
    """Without the catalog store the check reports nothing and says it could not run."""

    def test_catalog_less_collection_is_recorded_not_reported(
        self, tmp_path: Path
    ) -> None:
        """Seven unresolvable signatures are recorded as one missing catalog."""
        plugin = make_plugin(AccessibilityTools, tmp_path)
        setup_filesystem(plugin, dict.fromkeys(_LOCK_SCREEN_TOOLS, b"real-binary"))

        with _signatures({}):
            findings = plugin.run()

        assert findings == []
        (failure,) = ledger.failures()
        assert failure.check_id == "accessibility_tools"
        assert failure.artifact == r"Windows\System32\CatRoot"
        assert failure.error == (
            "no catalog signature resolves for any of winlogon.exe, cmd.exe, "
            "notepad.exe, so the 7 accessibility binaries collected could not "
            "be compared with the originals"
        )

    def test_embedded_signature_alone_does_not_open_the_check(
        self, tmp_path: Path
    ) -> None:
        """kernel32.dll resolves without a catalog, so it cannot vouch for one."""
        plugin = make_plugin(AccessibilityTools, tmp_path)
        setup_filesystem(plugin, {_SETHC: b"real-sethc"})

        with _signatures({r"Windows\System32\kernel32.dll": _MICROSOFT}):
            findings = plugin.run()

        assert findings == []
        assert [failure.artifact for failure in ledger.failures()] == [
            r"Windows\System32\CatRoot"
        ]


class TestAccessibilityToolsHostileBinary:
    """A crafted tool costs its own verdict, is recorded, and never reaches the host."""

    def test_oversized_tool_is_not_parsed_and_is_recorded(self, tmp_path: Path) -> None:
        """A tool past the size bound is never handed to the PE parser."""
        plugin = make_plugin(AccessibilityTools, tmp_path)
        setup_filesystem(plugin, {_SETHC: b"x" * 64})
        signers = {_CATALOG_REFERENCE: _MICROSOFT, _SETHC: _MICROSOFT}

        with _signatures(signers), patch(f"{_MODULE}._MAX_TOOL_BYTES", 16):
            findings = plugin.run()

        assert findings == []
        (failure,) = ledger.failures()
        assert failure.check_id == "accessibility_tools"
        assert failure.artifact == _SETHC
        assert failure.error == "ValueError: file exceeds 16 bytes"

    def test_file_content_is_never_opened_as_a_host_path(self, tmp_path: Path) -> None:
        """A tool whose bytes spell a host path is handed to the parser as content."""
        plugin = make_plugin(AccessibilityTools, tmp_path)
        decoy = tmp_path / "decoy.bin"
        decoy.write_bytes(b"MZ")
        setup_filesystem(plugin, {_SETHC: str(decoy).encode()})
        signers = {_CATALOG_REFERENCE: _MICROSOFT, _SETHC: _MICROSOFT}

        with (
            _signatures(signers),
            patch(f"{_MODULE}.lief.PE.parse", return_value=None) as parse,
        ):
            findings = plugin.run()

        assert findings == []
        (stream,) = parse.call_args.args
        assert stream.read() == str(decoy).encode()
