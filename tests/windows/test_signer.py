"""Tests for windows/signer.py: embedded signatures, catalogs and the signer index."""

from __future__ import annotations

import shutil
import struct
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import lief
import pytest
from asn1crypto import keys, x509
from pyrsistencesniper.windows import signer as signer_module
from pyrsistencesniper.windows.filesystem import WindowsImage
from pyrsistencesniper.windows.signer import (
    Signature,
    SignerExtractor,
    _iter_der,
    _parse_ctl_entries,
)

from .conftest import link_directory

_SIGNED_SYSTEM_FILE = Path(r"C:\Windows\System32\kernel32.dll")
_DOS_STUB_TEXT = b"This program cannot be run in DOS mode"
CATROOT = r"Windows\System32\CatRoot\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}"
_TOOL = r"C:\Tools\tool.exe"
_SIGNED_DATA_OID = bytes.fromhex("06092a864886f70d010702")
_TRUST_LIST_OID = bytes.fromhex("06092b0601040182370a01")
_BAD_DIGEST = lief.PE.Signature.VERIFICATION_FLAGS.BAD_DIGEST
_VERIFIED = lief.PE.Signature.VERIFICATION_FLAGS.OK


def _der(tag: int, body: bytes) -> bytes:
    """Wrap a body in a DER header, using the long form when it is needed."""
    if len(body) < 0x80:
        return bytes([tag, len(body)]) + body
    length = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length)]) + length + body


def _subject(identifier: bytes) -> bytes:
    """Build one trusted-subject SEQUENCE: an identifier and an attribute set."""
    return _der(0x30, _der(0x04, identifier) + _der(0x31, b""))


def _trust_list(identifiers: list[bytes]) -> bytes:
    """Build the fields of a certificate trust list ending in its subject list."""
    subjects = b"".join(_subject(identifier) for identifier in identifiers)
    return (
        _der(0x30, _der(0x06, bytes([0x2B, 0x06, 0x01, 0x04])))
        + _der(0x04, b"listid")
        + _der(0x30, subjects)
    )


def _certificate(common_name: str, organization: str) -> bytes:
    """Build an X.509 certificate that states a subject and proves nothing."""
    subject = {"common_name": common_name}
    if organization:
        subject["organization_name"] = organization
    body = x509.TbsCertificate(
        {
            "version": "v3",
            "serial_number": 1,
            "signature": {"algorithm": "sha256_rsa"},
            "issuer": x509.Name.build({"common_name": "Test Issuer"}),
            "validity": {
                "not_before": x509.Time({"utc_time": datetime(2020, 1, 1, tzinfo=UTC)}),
                "not_after": x509.Time({"utc_time": datetime(2030, 1, 1, tzinfo=UTC)}),
            },
            "subject": x509.Name.build(subject),
            "subject_public_key_info": {
                "algorithm": {"algorithm": "rsa"},
                "public_key": keys.RSAPublicKey(
                    {"modulus": 0xC0FFEE, "public_exponent": 65537}
                ),
            },
        }
    )
    certificate = x509.Certificate(
        {
            "tbs_certificate": body,
            "signature_algorithm": {"algorithm": "sha256_rsa"},
            "signature_value": b"\x00",
        }
    )
    return bytes(certificate.dump())


# The layout of a Microsoft catalog: PKCS#7 signed data whose content is a
# certificate trust list, with the member hashes as its trusted subjects.
def build_catalog(member_hashes: list[bytes], *subjects: tuple[str, str]) -> bytes:
    """Build a catalog vouching for these hashes, signed under these subjects."""
    certificates = b"".join(_certificate(name, org) for name, org in subjects)
    content = _der(
        0x30, _TRUST_LIST_OID + _der(0xA0, _der(0x30, _trust_list(member_hashes)))
    )
    signed_data = _der(0x02, b"\x01") + _der(0x31, b"") + content
    if certificates:
        signed_data += _der(0xA0, certificates)
    signed_data += _der(0x31, b"")
    return _der(0x30, _SIGNED_DATA_OID + _der(0xA0, _der(0x30, signed_data)))


def unsigned_pe(code: bytes = b"\xc3") -> bytes:
    """Build the smallest 64-bit executable lief parses, carrying no signature."""
    dos_header = bytearray(0x40)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, 0x40)
    file_header = struct.pack("<4sHHIIIHH", b"PE\0\0", 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    optional = bytearray(0xF0)
    struct.pack_into("<HBBI", optional, 0, 0x20B, 14, 0, 0x200)
    struct.pack_into("<II", optional, 16, 0x1000, 0x1000)
    struct.pack_into("<QII", optional, 24, 0x140000000, 0x1000, 0x200)
    struct.pack_into("<HHHH", optional, 40, 6, 0, 0, 0)
    struct.pack_into("<HH", optional, 48, 6, 0)
    struct.pack_into("<II", optional, 56, 0x2000, 0x200)
    struct.pack_into("<H", optional, 68, 3)
    struct.pack_into("<QQQQ", optional, 72, 0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into("<I", optional, 108, 16)
    section = struct.pack(
        "<8sIIIIIIHHI", b".text", 0x1000, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020
    )
    headers = bytes(dos_header) + file_header + bytes(optional) + section
    return headers.ljust(0x200, b"\0") + code.ljust(0x200, b"\0")


def _write(root: Path, windows_path: str, content: bytes) -> Path:
    """Write a file of the image at its Windows path, creating its folder."""
    path = root / windows_path.removeprefix("C:\\").replace("\\", "/")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return path


def _tool(root: Path, code: bytes = b"\xc3") -> tuple[bytes, bytes]:
    """Place an unsigned executable in the image and return its two authentihashes."""
    tool = _write(root, _TOOL, unsigned_pe(code))
    parsed = lief.PE.parse(str(tool))
    assert parsed is not None
    return bytes(parsed.authentihash_sha256), bytes(parsed.authentihash_sha1)


def _extract(root: Path, windows_path: str = _TOOL) -> Signature:
    """Read the signature of an image file with a fresh extractor."""
    return SignerExtractor(WindowsImage(root)).extract(windows_path)


class _StubPe:
    """A parsed executable whose signature state a test decides."""

    def __init__(
        self,
        program_names: tuple[str, ...] | None,
        verification: object = _VERIFIED,
        sha256: bytes = b"",
        sha1: bytes = b"",
    ) -> None:
        """Hold one signature naming these programs, or none when given None."""
        self.signatures = []
        if program_names is not None:
            signers = [
                SimpleNamespace(get_auth_attribute=self._opus(name))
                for name in program_names
            ]
            self.signatures.append(SimpleNamespace(signers=signers))
        self._verification = verification
        self.authentihash_sha256 = sha256
        self.authentihash_sha1 = sha1
        self.checks: list[object] = []

    @staticmethod
    def _opus(program_name: str):
        """Return the attribute lookup of a signer stating this program name."""
        attribute = SimpleNamespace(program_name=program_name) if program_name else None
        return lambda attribute_type: attribute

    def verify_signature(self, checks: object) -> object:
        """Answer the verification the test chose, recording the checks asked for."""
        self.checks.append(checks)
        return self._verification


def _stub_parse(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, parsed: object
) -> None:
    """Place a file in the image and have lief answer for it as the test decides."""
    _write(tmp_path, _TOOL, b"MZ")
    monkeypatch.setattr(signer_module.lief.PE, "parse", lambda path: parsed)


@pytest.fixture
def signed_system_file(tmp_path: Path) -> Path:
    """Copy a system file carrying an embedded signature into the image."""
    if not _SIGNED_SYSTEM_FILE.is_file():
        pytest.skip(f"{_SIGNED_SYSTEM_FILE} is not on this host")
    parsed = lief.PE.parse(str(_SIGNED_SYSTEM_FILE))
    if parsed is None or not parsed.signatures:
        pytest.skip(f"{_SIGNED_SYSTEM_FILE} carries no embedded signature here")
    copy = tmp_path / "Windows" / "System32" / "kernel32.dll"
    copy.parent.mkdir(parents=True)
    shutil.copyfile(_SIGNED_SYSTEM_FILE, copy)
    return copy


@pytest.mark.parametrize(
    "windows_path",
    [
        pytest.param(r"C:\Tools\missing.exe", id="missing_file"),
        pytest.param(r"C:\Tools", id="directory"),
        pytest.param(r"\\server\share\tool.exe", id="network_share"),
        pytest.param("", id="empty_path"),
        pytest.param(r"C:\Tools\notes.exe", id="file_that_is_not_an_executable"),
    ],
)
def test_file_that_cannot_be_parsed_has_no_signature(
    tmp_path: Path, windows_path: str
) -> None:
    """Nothing verifiable is nothing signed: no signer, and no invalid signature."""
    _write(tmp_path, r"C:\Tools\notes.exe", b"MZ is all this file has of a program")

    assert _extract(tmp_path, windows_path) == Signature(signer="", invalid=False)


def test_embedded_signature_of_a_system_file_names_its_signer(
    tmp_path: Path, signed_system_file: Path
) -> None:
    """A signature that verifies against the file reports who signed it."""
    assert _extract(tmp_path, r"C:\Windows\System32\kernel32.dll") == Signature(
        signer="Microsoft Windows", invalid=False
    )


# S2: the signer was read from the signature block without checking that the
# block covers the file, so a copied or altered binary kept the publisher's name.
def test_tampered_signed_file_reports_no_signer_and_an_invalid_signature(
    tmp_path: Path, signed_system_file: Path
) -> None:
    """Four changed bytes void the signature: no signer, and the file says so."""
    content = bytearray(signed_system_file.read_bytes())
    stub_text = content.find(_DOS_STUB_TEXT)
    assert stub_text > 0
    content[stub_text : stub_text + 4] = b"EVIL"
    signed_system_file.write_bytes(bytes(content))

    assert _extract(tmp_path, r"C:\Windows\System32\kernel32.dll") == Signature(
        signer="", invalid=True
    )


@pytest.mark.parametrize(
    ("over_the_bound", "expected"),
    [
        pytest.param(0, Signature(signer="Microsoft Windows"), id="at_the_bound"),
        pytest.param(1, Signature(), id="one_byte_over"),
    ],
)
def test_file_over_the_size_bound_is_not_parsed(
    tmp_path: Path,
    signed_system_file: Path,
    monkeypatch: pytest.MonkeyPatch,
    over_the_bound: int,
    expected: Signature,
) -> None:
    """The image chooses a file's size, so one past the bound is never read whole."""
    size = signed_system_file.stat().st_size
    monkeypatch.setattr(signer_module, "_MAX_PE_BYTES", size - over_the_bound)

    assert _extract(tmp_path, r"C:\Windows\System32\kernel32.dll") == expected


def test_oversized_file_is_not_handed_to_the_parser(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Past the bound the parser is not called at all, on any host."""
    parsed: list[str] = []
    _write(tmp_path, _TOOL, bytes(33))
    monkeypatch.setattr(signer_module, "_MAX_PE_BYTES", 32)
    monkeypatch.setattr(signer_module.lief.PE, "parse", parsed.append)

    assert _extract(tmp_path) == Signature()
    assert parsed == []


def test_verified_embedded_signature_names_the_program_it_states(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first signer that states a program name is the signer reported."""
    parsed = _StubPe(program_names=("", "Acme Corp", "Other Corp"))
    _stub_parse(monkeypatch, tmp_path, parsed)

    assert _extract(tmp_path) == Signature(signer="Acme Corp")
    # Certificate time checks are skipped because an image may be years old.
    assert parsed.checks == [lief.PE.Signature.VERIFICATION_CHECKS.SKIP_CERT_TIME]


def test_embedded_signature_that_does_not_verify_is_never_vouched_for(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A copied signature block names nobody, even where a catalog knows the hash."""
    sha256 = bytes([0xAA]) * 32
    _write(
        tmp_path, rf"{CATROOT}\vendor.cat", build_catalog([sha256], ("Acme Corp", ""))
    )
    parsed = _StubPe(("Microsoft Windows",), verification=_BAD_DIGEST, sha256=sha256)
    _stub_parse(monkeypatch, tmp_path, parsed)

    assert _extract(tmp_path) == Signature(signer="", invalid=True)


def test_verified_signature_stating_no_program_falls_back_to_the_catalogs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A signature without a program name leaves the catalog to name the signer."""
    sha256 = bytes([0xAA]) * 32
    _write(
        tmp_path, rf"{CATROOT}\vendor.cat", build_catalog([sha256], ("Acme Corp", ""))
    )
    _stub_parse(monkeypatch, tmp_path, _StubPe(program_names=("",), sha256=sha256))

    assert _extract(tmp_path) == Signature(signer="Acme Corp")


@pytest.mark.parametrize(
    "parse",
    [
        pytest.param(lambda path: None, id="parser_gives_nothing"),
        pytest.param(lambda path: 1 / 0, id="parser_raises"),
    ],
)
def test_file_the_parser_cannot_read_has_no_signature(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, parse: object
) -> None:
    """A file that will not parse yields an empty signature and raises nothing."""
    _write(tmp_path, _TOOL, b"MZ")
    monkeypatch.setattr(signer_module.lief.PE, "parse", parse)

    assert _extract(tmp_path) == Signature()


@pytest.mark.parametrize("hash_index", [0, 1], ids=["sha256", "sha1"])
def test_unsigned_file_is_named_by_the_catalog_that_holds_its_hash(
    tmp_path: Path, hash_index: int
) -> None:
    """A catalog vouches for a file by either authentihash of the file itself."""
    member_hash = _tool(tmp_path)[hash_index]
    catalog = build_catalog([bytes(32), member_hash], ("Acme Publishing", ""))
    _write(tmp_path, rf"{CATROOT}\vendor.cat", catalog)

    assert _extract(tmp_path) == Signature(signer="Acme Publishing", invalid=False)


def test_altered_file_is_no_longer_covered_by_its_catalog(tmp_path: Path) -> None:
    """The hash is computed from the file, so a changed file loses its signer."""
    sha256, sha1 = _tool(tmp_path)
    _write(
        tmp_path, rf"{CATROOT}\vendor.cat", build_catalog([sha256, sha1], ("Acme", ""))
    )
    _tool(tmp_path, code=b"\xcc\xc3")

    assert _extract(tmp_path) == Signature()


@pytest.mark.parametrize(
    ("subjects", "expected"),
    [
        pytest.param(
            (
                ("Microsoft Root Certificate Authority 2010", "Microsoft Corporation"),
                ("Microsoft Windows Production PCA 2011", "Microsoft Corporation"),
                ("Microsoft Windows", "Microsoft Corporation"),
            ),
            Signature(signer="Microsoft Windows"),
            id="leaf_after_its_root_and_intermediate",
        ),
        pytest.param(
            (("Acme Root CA", "Acme Org"), ("Acme PCA", "Other Org")),
            Signature(signer="Acme Org"),
            id="organization_when_no_leaf_is_told_apart",
        ),
        pytest.param((("Acme Root CA", ""),), Signature(), id="no_usable_subject"),
        pytest.param((), Signature(), id="no_certificate"),
    ],
)
def test_catalog_signer_is_the_subject_of_its_leaf_certificate(
    tmp_path: Path, subjects: tuple[tuple[str, str], ...], expected: Signature
) -> None:
    """A catalog names its signer by certificate, and one naming nobody is unused."""
    sha256, _sha1 = _tool(tmp_path)
    _write(tmp_path, rf"{CATROOT}\vendor.cat", build_catalog([sha256], *subjects))

    assert _extract(tmp_path) == expected


def test_damaged_catalogs_cost_only_themselves(tmp_path: Path) -> None:
    """Catalogs that will not parse are passed over and a sound one still answers."""
    sha256, _sha1 = _tool(tmp_path)
    sound = build_catalog([sha256], ("Acme Publishing", ""))
    _write(tmp_path, rf"{CATROOT}\a_garbage.cat", b"garbage-not-a-valid-cms-blob")
    _write(tmp_path, rf"{CATROOT}\b_empty.cat", b"")
    _write(tmp_path, rf"{CATROOT}\c_truncated.cat", sound[: len(sound) // 2])
    _write(tmp_path, rf"{CATROOT}\d_sound.CAT", sound)

    assert _extract(tmp_path) == Signature(signer="Acme Publishing")


def test_only_catalog_files_of_the_catalog_folder_are_read(tmp_path: Path) -> None:
    """A catalog under another name or in a subfolder vouches for nothing."""
    sha256, _sha1 = _tool(tmp_path)
    catalog = build_catalog([sha256], ("Acme Publishing", ""))
    _write(tmp_path, rf"{CATROOT}\vendor.cat.bak", catalog)
    _write(tmp_path, rf"{CATROOT}\nested\vendor.cat", catalog)
    _write(tmp_path, r"Windows\System32\CatRoot\vendor.cat", catalog)

    assert _extract(tmp_path) == Signature()


def test_first_catalog_by_name_wins_a_hash_two_catalogs_hold(tmp_path: Path) -> None:
    """One hash keeps one signer, chosen the same way on every host."""
    sha256, _sha1 = _tool(tmp_path)
    _write(
        tmp_path, rf"{CATROOT}\B.cat", build_catalog([sha256], ("Second Signer", ""))
    )
    _write(tmp_path, rf"{CATROOT}\a.cat", build_catalog([sha256], ("First Signer", "")))

    assert _extract(tmp_path) == Signature(signer="First Signer")


def test_oversized_catalog_is_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A catalog past the size bound is skipped, and vouches for nothing."""
    sha256, _sha1 = _tool(tmp_path)
    catalog = build_catalog([sha256], ("Acme Publishing", ""))
    _write(tmp_path, rf"{CATROOT}\vendor.cat", catalog)
    monkeypatch.setattr(signer_module, "_MAX_CATALOG_BYTES", len(catalog) - 1)

    assert _extract(tmp_path) == Signature()


def test_catalog_folder_behind_a_link_that_leaves_the_image_is_not_read(
    tmp_path: Path,
) -> None:
    """The catalog folder is resolved through the image, so the host's is never used."""
    root = tmp_path / "image"
    sha256, _sha1 = _tool(root)
    outside = tmp_path / "outside"
    _write(
        outside,
        r"{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\vendor.cat",
        build_catalog([sha256], ("Host Signer", "")),
    )
    (root / "Windows" / "System32").mkdir(parents=True)
    link_directory(root / "Windows" / "System32" / "CatRoot", outside)

    assert _extract(root) == Signature()


def test_catalog_folder_is_found_whatever_case_the_image_stores_it_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A collection that lower-cased its folders still yields its catalogs."""
    monkeypatch.setattr(
        "pyrsistencesniper.windows.filesystem.on_windows", lambda: False
    )
    sha256, _sha1 = _tool(tmp_path)
    _write(
        tmp_path,
        CATROOT.lower() + r"\vendor.cat",
        build_catalog([sha256], ("Acme Publishing", "")),
    )

    assert _extract(tmp_path) == Signature(signer="Acme Publishing")


def test_signer_index_is_built_once(tmp_path: Path) -> None:
    """The catalogs are parsed for the first file and never read again."""
    sha256, _sha1 = _tool(tmp_path)
    catalog = _write(
        tmp_path, rf"{CATROOT}\vendor.cat", build_catalog([sha256], ("Acme", ""))
    )
    extractor = SignerExtractor(WindowsImage(tmp_path))

    assert extractor.extract(_TOOL) == Signature(signer="Acme")
    catalog.unlink()

    assert extractor.extract(_TOOL) == Signature(signer="Acme")


@pytest.mark.parametrize(
    ("identifiers", "expected"),
    [
        pytest.param(
            [bytes([0xAA]) * 20, bytes([0xBB]) * 32],
            [bytes([0xAA]) * 20, bytes([0xBB]) * 32],
            id="sha1_and_sha256",
        ),
        pytest.param([bytes([0xCC]) * 8, bytes([0xDD]) * 33], [], id="other_widths"),
        pytest.param([], [], id="no_subject"),
    ],
)
def test_trust_list_yields_the_identifiers_of_hash_width(
    identifiers: list[bytes], expected: list[bytes]
) -> None:
    """Member hashes of either width are recovered; other widths are skipped."""
    assert _parse_ctl_entries(_trust_list(identifiers)) == expected


def test_trust_list_cut_mid_element_yields_no_hash() -> None:
    """A body cut inside an element stops the walk and yields no hash."""
    body = _trust_list([bytes([0xAA]) * 32])

    assert _parse_ctl_entries(body[: len(body) // 2]) == []
    assert _parse_ctl_entries(b"") == []


def test_richest_sequence_of_a_trust_list_is_its_subject_list() -> None:
    """The subject list is the SEQUENCE holding the most hashes, wherever it sits."""
    decoy = _der(0x30, _subject(bytes([0xDD]) * 20))
    hashes = [bytes([index]) * 32 for index in range(4)]
    subject_list = _der(0x30, b"".join(_subject(member) for member in hashes))

    assert _parse_ctl_entries(decoy + subject_list) == hashes


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        pytest.param(
            _der(0x04, b"aa") + _der(0x30, b"bb"),
            [(0x04, b"aa"), (0x30, b"bb")],
            id="consecutive_elements",
        ),
        pytest.param(
            _der(0x04, bytes(200)), [(0x04, bytes(200))], id="long_form_length"
        ),
        pytest.param(bytes([0x04, 0x40]) + b"short", [], id="length_past_the_buffer"),
        pytest.param(bytes([0x04, 0x82, 0x01]), [], id="length_bytes_cut_off"),
        pytest.param(bytes([0x04, 0x80]) + b"body", [], id="indefinite_length"),
        pytest.param(bytes([0x04]), [], id="tag_without_a_length"),
        pytest.param(
            _der(0x04, b"aa") + bytes([0x04, 0x7F]),
            [(0x04, b"aa")],
            id="walk_stops_at_the_first_bad_element",
        ),
    ],
)
def test_der_walk(data: bytes, expected: list[tuple[int, bytes]]) -> None:
    """Elements are yielded in order until the data ends or stops making sense."""
    assert list(_iter_der(data)) == expected
