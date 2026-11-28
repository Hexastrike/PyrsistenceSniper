"""Tests for windows/signer.py: embedded signatures, catalogs and the signer index."""

from __future__ import annotations

import hashlib
import io
import secrets
import struct
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace
from typing import Any

import lief
import pytest
from asn1crypto import algos, cms, core, keys, x509
from pyrsistencesniper.windows import signer as signer_module
from pyrsistencesniper.windows.filesystem import WindowsImage
from pyrsistencesniper.windows.signer import (
    _MICROSOFT_ROOTS,
    Signature,
    SignerExtractor,
    _iter_der,
    _parse_catalog,
    _rsa_signature_holds,
    _shown_name,
    _trust_list_hashes,
)

from ..conftest import link_directory

_CATROOT = r"Windows\System32\CatRoot\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}"
_CATALOG_NAME = "vendor.cat"
VENDOR_CATALOG = rf"{_CATROOT}\{_CATALOG_NAME}"
_TOOL = r"C:\Tools\tool.exe"
_NON_EXECUTABLE = r"C:\Tools\notes.exe"
_SYSTEM_FILE = r"C:\Windows\System32\kernel32.dll"
_SIGNED_SYSTEM_FILE = Path(_SYSTEM_FILE)
_SYSTEM_FILE_SIGNER = "Microsoft Windows"

_SHA1_BYTES = 20
_SHA256_BYTES = 32
_SHA1_DIGEST = bytes([0xAA]) * _SHA1_BYTES
_SHA256_DIGEST = bytes([0xBB]) * _SHA256_BYTES
_UNPAIRED_SURROGATE = b"\x00\xd8"

_SIGNED_DATA_OID = bytes.fromhex("06092a864886f70d010702")
_TRUST_LIST_OID = bytes.fromhex("06092b0601040182370a01")
_SUBJECT_USAGE_OID = bytes.fromhex("06042b060104")
_RSA_ALGORITHM_IDENTIFIER = bytes.fromhex("06092a864886f70d0101010500")
_INTEGER = 0x02
_BIT_STRING = 0x03
_OCTET_STRING = 0x04
_SEQUENCE = 0x30
_SET = 0x31
_EXPLICIT_TAG_0 = 0xA0
_LONG_FORM = 0x80
_SIGNED_DATA_VERSION = b"\x01"
_UNVERIFIABLE_SIGNATURE = b"\x00"
_ISSUER = x509.Name.build({"common_name": "Test Issuer"})
_UNKNOWN_OID = "1.2.3.4"
_ALTERNATIVE_EMAIL = "signer@acme.test"
_EMAIL_ALTERNATIVE_NAME = ("rfc822_name", _ALTERNATIVE_EMAIL)
_DNS_ALTERNATIVE_NAME = ("dns_name", "signing.acme.test")

_DOS_MAGIC = b"MZ"
_DOS_HEADER_SIZE = 0x40
_PE_HEADER_POINTER_OFFSET = 0x3C
_MACHINE_AMD64 = 0x8664
_SECTION_COUNT = 1
_OPTIONAL_HEADER_SIZE = 0xF0
_IMAGE_CHARACTERISTICS = 0x22
_PE32_PLUS_MAGIC = 0x20B
_LINKER_VERSION = 14
_IMAGE_BASE = 0x140000000
_WINDOWS_VERSION = 6
_SUBSYSTEM_CONSOLE = 3
_STACK_AND_HEAP_RESERVE = 0x100000
_DATA_DIRECTORY_COUNT = 16
_PAGE_SIZE = 0x1000
_FILE_ALIGNMENT = 0x200
_CODE_SECTION_FLAGS = 0x60000020
_MAGIC_OFFSET = 0
_ENTRY_POINT_OFFSET = 16
_IMAGE_BASE_OFFSET = 24
_OS_VERSION_OFFSET = 40
_SUBSYSTEM_VERSION_OFFSET = 48
_IMAGE_SIZE_OFFSET = 56
_SUBSYSTEM_OFFSET = 68
_STACK_RESERVE_OFFSET = 72
_DATA_DIRECTORY_COUNT_OFFSET = 108
_RETURN_INSTRUCTION = b"\xc3"
_BREAKPOINT_INSTRUCTION = b"\xcc"

_MICROSOFT_ROOT_THUMBPRINTS = frozenset(
    {
        "f38406e540d7a9d90cb4a9479299640ffb6df9e224ecc7a01c0d9558d8dad77d",
        "885de64c340e3ea70658f01e1145f957fcda27aabeea1ab9faa9fdb0102d4077",
        "df545bf919a2439c36983b54cdfc903dfa4f37d3996d8d84b4c31eec6f3c163e",
        "847df6a78497943f27fc72eb93f9a637320a02b561d0a91b09e87a7807ed7c61",
    }
)
_HOST_CATROOT = Path("C:/", *PureWindowsPath(_CATROOT).parts)
_MICROSOFT_PACKAGE_CATALOGS = "*~31bf3856ad364e35~*.cat"
_TRUST_LIST_CONTENT_TYPE = "1.3.6.1.4.1.311.10.1"
_KEY_PRIME_BITS = 512
_PUBLIC_EXPONENT = 65537
_MILLER_RABIN_ROUNDS = 20


def _der(tag: int, body: bytes) -> bytes:
    """Wrap a body in a DER header, using the long form when it is needed."""
    if len(body) < _LONG_FORM:
        return bytes([tag, len(body)]) + body
    length = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([tag, _LONG_FORM | len(length)]) + length + body


def _trusted_subject(identifier: bytes) -> bytes:
    """Build one trusted-subject SEQUENCE: an identifier and an attribute set."""
    return _der(_SEQUENCE, _der(_OCTET_STRING, identifier) + _der(_SET, b""))


def _trust_list(identifiers: list[bytes]) -> bytes:
    """Build the fields of a certificate trust list ending in its subject list."""
    subjects = b"".join(_trusted_subject(identifier) for identifier in identifiers)
    return (
        _der(_SEQUENCE, _SUBJECT_USAGE_OID)
        + _der(_OCTET_STRING, b"listid")
        + _der(_SEQUENCE, subjects)
    )


def _hash_text(digest: bytes) -> bytes:
    """Write a hash as the NUL-ended UTF-16 hex text a driver catalog tags it by."""
    return f"{digest.hex().upper()}\x00".encode("utf-16-le")


def _key_identifier(serial: int) -> bytes:
    """Return the key identifier the certificate of a serial number carries."""
    return bytes([serial]) * _SHA1_BYTES


def _attribute_value(kind: str, text: str) -> object:
    """Wrap text in the string type a subject attribute of this kind holds."""
    if kind == "email_address":
        return x509.EmailAddress(text)
    return x509.DirectoryString({"utf8_string": text})


def _name(*relative_names: list[tuple[str, str]]) -> x509.Name:
    """Build a subject from its RDNs in encoding order, each (attribute, text) pairs."""
    sequence = x509.RDNSequence(
        [
            x509.RelativeDistinguishedName(
                [
                    {"type": kind, "value": _attribute_value(kind, text)}
                    for kind, text in relative_name
                ]
            )
            for relative_name in relative_names
        ]
    )
    return x509.Name.load(x509.Name(name="", value=sequence).dump())


def _signer_name(common_name: str, organization: str) -> x509.Name:
    """Build a signer's subject from the common name and organization it states."""
    subject = {"common_name": common_name, "organization_name": organization}
    return x509.Name.build({kind: name for kind, name in subject.items() if name})


@dataclass(frozen=True)
class _RsaKey:
    """An RSA key pair a test signs certificates and catalogs with."""

    modulus: int
    private_exponent: int

    @property
    def public_key(self) -> keys.PublicKeyInfo:
        """Return the subject public key info a certificate of this key carries."""
        return _rsa_public_key(self.modulus, _PUBLIC_EXPONENT)


def _rsa_public_key(modulus: int, exponent: int) -> keys.PublicKeyInfo:
    """Build the subject public key info of an RSA modulus and public exponent."""
    return keys.PublicKeyInfo(
        {
            "algorithm": {"algorithm": "rsa"},
            "public_key": keys.RSAPublicKey(
                {"modulus": modulus, "public_exponent": exponent}
            ),
        }
    )


def _is_probable_prime(candidate: int) -> bool:
    """Run Miller-Rabin rounds on an odd candidate."""
    odd_part, halvings = candidate - 1, 0
    while odd_part % 2 == 0:
        odd_part //= 2
        halvings += 1
    for _ in range(_MILLER_RABIN_ROUNDS):
        base = 2 + secrets.randbelow(candidate - 3)
        witness = pow(base, odd_part, candidate)
        if witness in (1, candidate - 1):
            continue
        for _ in range(halvings - 1):
            witness = pow(witness, 2, candidate)
            if witness == candidate - 1:
                break
        else:
            return False
    return True


def _prime() -> int:
    """Draw a prime of the key prime size that the public exponent is coprime to."""
    while True:
        candidate = secrets.randbits(_KEY_PRIME_BITS)
        candidate |= 1 << (_KEY_PRIME_BITS - 1) | 1
        if candidate % _PUBLIC_EXPONENT != 1 and _is_probable_prime(candidate):
            return candidate


def _rsa_key() -> _RsaKey:
    """Generate an RSA key pair for a test to sign with."""
    first, second = _prime(), _prime()
    totient = (first - 1) * (second - 1)
    return _RsaKey(first * second, pow(_PUBLIC_EXPONENT, -1, totient))


def _digest_info(hash_name: str, message: bytes, *, null_parameters: bool) -> bytes:
    """Encode the DigestInfo of a message, with or without NULL parameters."""
    algorithm: dict[str, object] = {"algorithm": hash_name}
    if null_parameters:
        algorithm["parameters"] = core.Null()
    digest = hashlib.new(hash_name, message).digest()
    return bytes(
        algos.DigestInfo({"digest_algorithm": algorithm, "digest": digest}).dump()
    )


def _signature_block(
    size: int,
    message: bytes,
    hash_name: str = "sha256",
    *,
    null_parameters: bool = True,
) -> bytes:
    """Pad the DigestInfo of a message to a PKCS#1 v1.5 block of this many bytes."""
    info = _digest_info(hash_name, message, null_parameters=null_parameters)
    return b"\x00\x01" + b"\xff" * (size - len(info) - 3) + b"\x00" + info


def _rsa_sign(
    key: _RsaKey,
    message: bytes,
    hash_name: str = "sha256",
    *,
    null_parameters: bool = True,
) -> bytes:
    """Sign a message with RSA PKCS#1 v1.5 the way a code signing tool does."""
    size = (key.modulus.bit_length() + 7) // 8
    block = _signature_block(size, message, hash_name, null_parameters=null_parameters)
    signature = pow(int.from_bytes(block, "big"), key.private_exponent, key.modulus)
    return signature.to_bytes(size, "big")


def _certificate(
    subject: x509.Name,
    serial: int,
    alternative_names: tuple[tuple[str, str], ...] = (),
    *,
    key: _RsaKey | None = None,
    issuer: x509.Name = _ISSUER,
    issuer_key: _RsaKey | None = None,
    ca: bool = False,
    hash_name: str = "sha256",
    signature_algorithm: str = "",
) -> bytes:
    """Build an X.509 certificate, signed by the issuer key given, else unverifiable."""
    extensions = [
        {
            "extn_id": "key_identifier",
            "critical": False,
            "extn_value": _key_identifier(serial),
        }
    ]
    if ca:
        extensions.append(
            {
                "extn_id": "basic_constraints",
                "critical": True,
                "extn_value": {"ca": True},
            }
        )
    if alternative_names:
        general_names = [
            x509.GeneralName(name=kind, value=text) for kind, text in alternative_names
        ]
        extensions.append(
            {
                "extn_id": "subject_alt_name",
                "critical": False,
                "extn_value": x509.GeneralNames(general_names),
            }
        )
    algorithm = {"algorithm": signature_algorithm or f"{hash_name}_rsa"}
    public_key = (
        _rsa_public_key(0xC0FFEE, _PUBLIC_EXPONENT) if key is None else key.public_key
    )
    body = x509.TbsCertificate(
        {
            "version": "v3",
            "serial_number": serial,
            "signature": algorithm,
            "issuer": issuer,
            "validity": {
                "not_before": x509.Time({"utc_time": datetime(2020, 1, 1, tzinfo=UTC)}),
                "not_after": x509.Time({"utc_time": datetime(2030, 1, 1, tzinfo=UTC)}),
            },
            "subject": subject,
            "subject_public_key_info": public_key,
            "extensions": extensions,
        }
    )
    signature = (
        _UNVERIFIABLE_SIGNATURE
        if issuer_key is None
        else _rsa_sign(issuer_key, body.dump(), hash_name)
    )
    certificate = x509.Certificate(
        {
            "tbs_certificate": body,
            "signature_algorithm": algorithm,
            "signature_value": signature,
        }
    )
    return bytes(certificate.dump())


def _signer_info(serial: int, *, by_key_identifier: bool) -> bytes:
    """Build the SignerInfo naming the certificate of a serial number as the signer."""
    if by_key_identifier:
        signer_id = {"subject_key_identifier": _key_identifier(serial)}
    else:
        signer_id = {
            "issuer_and_serial_number": {"issuer": _ISSUER, "serial_number": serial}
        }
    signer_info = cms.SignerInfo(
        {
            "version": "v3" if by_key_identifier else "v1",
            "sid": cms.SignerIdentifier(signer_id),
            "digest_algorithm": {"algorithm": "sha256"},
            "signature_algorithm": {"algorithm": "rsassa_pkcs1v15"},
            "signature": _UNVERIFIABLE_SIGNATURE,
        }
    )
    return bytes(signer_info.dump())


def _signed_signer_info(
    members: list[bytes],
    key: _RsaKey,
    serial: int,
    issuer: x509.Name,
    *,
    hash_name: str = "sha256",
    stated_content: bytes | None = None,
    with_attributes: bool = True,
    signature_algorithm: str = "rsassa_pkcs1v15",
) -> bytes:
    """Build a SignerInfo whose key signs attributes digesting a catalog's members."""
    content = _trust_list(members) if stated_content is None else stated_content
    attributes = cms.CMSAttributes(
        [
            {"type": "content_type", "values": [_TRUST_LIST_CONTENT_TYPE]},
            {
                "type": "message_digest",
                "values": [hashlib.new(hash_name, content).digest()],
            },
        ]
    )
    signed = attributes.dump() if with_attributes else content
    fields: dict[str, object] = {
        "version": "v1",
        "sid": cms.SignerIdentifier(
            {"issuer_and_serial_number": {"issuer": issuer, "serial_number": serial}}
        ),
        "digest_algorithm": {"algorithm": hash_name},
        "signature_algorithm": {"algorithm": signature_algorithm},
        "signature": _rsa_sign(key, signed, hash_name),
    }
    if with_attributes:
        fields["signed_attrs"] = attributes
    return bytes(cms.SignerInfo(fields).dump())


def _catalog(members: list[bytes], certificates: bytes, signer_info: bytes) -> bytes:
    """Build a catalog vouching for members, carrying these certificates and signer."""
    trust_list = _der(_EXPLICIT_TAG_0, _der(_SEQUENCE, _trust_list(members)))
    signed_data = (
        _der(_INTEGER, _SIGNED_DATA_VERSION)
        + _der(_SET, b"")
        + _der(_SEQUENCE, _TRUST_LIST_OID + trust_list)
    )
    if certificates:
        signed_data += _der(_EXPLICIT_TAG_0, certificates)
    signed_data += _der(_SET, signer_info)
    content = _der(_EXPLICIT_TAG_0, _der(_SEQUENCE, signed_data))
    return _der(_SEQUENCE, _SIGNED_DATA_OID + content)


def build_catalog(
    members: list[bytes],
    *subjects: tuple[str, str],
    by_key_identifier: bool = False,
    with_signer_info: bool = True,
) -> bytes:
    """Build a catalog vouching for these members, signed by the last subject given."""
    certificates = b"".join(
        _certificate(_signer_name(name, organization), serial)
        for serial, (name, organization) in enumerate(subjects, start=1)
    )
    signer_info = (
        _signer_info(len(subjects), by_key_identifier=by_key_identifier)
        if with_signer_info
        else b""
    )
    return _catalog(members, certificates, signer_info)


_TEST_ROOT_KEY = _rsa_key()
_PCA_KEY = _rsa_key()
_LEAF_KEY = _rsa_key()
_TEST_ROOT_NAME = _signer_name("Test Root Authority", "")
_PCA_NAME = _signer_name("Test Code Signing PCA", "")
_MICROSOFT_LEAF_NAME = _signer_name("Microsoft Windows", "Microsoft Corporation")
_NET_SIGNER = ".NET DAC"
_TEST_ROOT = x509.Certificate.load(
    _certificate(
        _TEST_ROOT_NAME,
        1,
        key=_TEST_ROOT_KEY,
        issuer=_TEST_ROOT_NAME,
        issuer_key=_TEST_ROOT_KEY,
        ca=True,
    )
)
_PCA = _certificate(
    _PCA_NAME,
    2,
    key=_PCA_KEY,
    issuer=_TEST_ROOT_NAME,
    issuer_key=_TEST_ROOT_KEY,
    ca=True,
)
_MICROSOFT_LEAF = _certificate(
    _MICROSOFT_LEAF_NAME, 3, key=_LEAF_KEY, issuer=_PCA_NAME, issuer_key=_PCA_KEY
)


def unsigned_pe(code: bytes = _RETURN_INSTRUCTION) -> bytes:
    """Build the smallest 64-bit executable lief parses, carrying no signature."""
    dos_header = bytearray(_DOS_HEADER_SIZE)
    dos_header[: len(_DOS_MAGIC)] = _DOS_MAGIC
    struct.pack_into("<I", dos_header, _PE_HEADER_POINTER_OFFSET, _DOS_HEADER_SIZE)
    file_header = struct.pack(
        "<4sHHIIIHH",
        b"PE\0\0",
        _MACHINE_AMD64,
        _SECTION_COUNT,
        0,
        0,
        0,
        _OPTIONAL_HEADER_SIZE,
        _IMAGE_CHARACTERISTICS,
    )
    optional = bytearray(_OPTIONAL_HEADER_SIZE)
    struct.pack_into(
        "<HBBI",
        optional,
        _MAGIC_OFFSET,
        _PE32_PLUS_MAGIC,
        _LINKER_VERSION,
        0,
        _FILE_ALIGNMENT,
    )
    struct.pack_into("<II", optional, _ENTRY_POINT_OFFSET, _PAGE_SIZE, _PAGE_SIZE)
    struct.pack_into(
        "<QII", optional, _IMAGE_BASE_OFFSET, _IMAGE_BASE, _PAGE_SIZE, _FILE_ALIGNMENT
    )
    struct.pack_into("<HHHH", optional, _OS_VERSION_OFFSET, _WINDOWS_VERSION, 0, 0, 0)
    struct.pack_into("<HH", optional, _SUBSYSTEM_VERSION_OFFSET, _WINDOWS_VERSION, 0)
    struct.pack_into(
        "<II", optional, _IMAGE_SIZE_OFFSET, 2 * _PAGE_SIZE, _FILE_ALIGNMENT
    )
    struct.pack_into("<H", optional, _SUBSYSTEM_OFFSET, _SUBSYSTEM_CONSOLE)
    struct.pack_into(
        "<QQQQ",
        optional,
        _STACK_RESERVE_OFFSET,
        _STACK_AND_HEAP_RESERVE,
        _PAGE_SIZE,
        _STACK_AND_HEAP_RESERVE,
        _PAGE_SIZE,
    )
    struct.pack_into(
        "<I", optional, _DATA_DIRECTORY_COUNT_OFFSET, _DATA_DIRECTORY_COUNT
    )
    section = struct.pack(
        "<8sIIIIIIHHI",
        b".text",
        _PAGE_SIZE,
        _PAGE_SIZE,
        _FILE_ALIGNMENT,
        _FILE_ALIGNMENT,
        0,
        0,
        0,
        0,
        _CODE_SECTION_FLAGS,
    )
    headers = bytes(dos_header) + file_header + bytes(optional) + section
    return headers.ljust(_FILE_ALIGNMENT, b"\0") + code.ljust(_FILE_ALIGNMENT, b"\0")


def write_image_file(root: Path, windows_path: str, content: bytes) -> Path:
    """Write a file of the image at its Windows path, creating its folder."""
    parts = windows_path.removeprefix("C:\\").split("\\")
    path = root.joinpath(*filter(None, parts))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return path


def authentihashes(executable: Path) -> tuple[bytes, bytes]:
    """Return the SHA-256 and SHA-1 authentihashes of an executable on disk."""
    parsed = lief.PE.parse(io.BytesIO(executable.read_bytes()))
    assert parsed is not None
    return bytes(parsed.authentihash_sha256), bytes(parsed.authentihash_sha1)


def _tool(root: Path, code: bytes = _RETURN_INSTRUCTION) -> tuple[bytes, bytes]:
    """Place an unsigned executable in the image and return its two authentihashes."""
    return authentihashes(write_image_file(root, _TOOL, unsigned_pe(code)))


def _extract(root: Path, windows_path: str = _TOOL) -> Signature:
    """Read the signature of an image file with a fresh extractor."""
    return SignerExtractor(WindowsImage(root)).extract(windows_path)


class _StubPe:
    """A parsed executable whose signature state a test decides."""

    def __init__(
        self,
        certificate: bytes | None = None,
        chain: tuple[bytes, ...] = (),
        verification: object = lief.PE.Signature.VERIFICATION_FLAGS.OK,
        sha256: bytes = b"",
        sha1: bytes = b"",
        program_name: str = "",
    ) -> None:
        """Hold one signature by a signer of this certificate, embedding the chain."""
        program = SimpleNamespace(program_name=program_name) if program_name else None
        signer = SimpleNamespace(
            cert=None if certificate is None else SimpleNamespace(raw=certificate),
            get_auth_attribute=lambda attribute_type: program,
        )
        self.signatures = [
            SimpleNamespace(
                signers=[signer],
                certificates=[SimpleNamespace(raw=cert) for cert in chain],
            )
        ]
        self._verification = verification
        self.authentihash_sha256 = sha256
        self.authentihash_sha1 = sha1
        self.checks: list[object] = []

    def verify_signature(self, checks: object) -> object:
        """Answer the verification the test chose, recording the checks asked for."""
        self.checks.append(checks)
        return self._verification


def _stub_parse(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, parsed: object
) -> None:
    """Place a file in the image and have lief answer for it as the test decides."""
    write_image_file(tmp_path, _TOOL, _DOS_MAGIC)
    monkeypatch.setattr(signer_module.lief.PE, "parse", lambda executable: parsed)


@pytest.fixture
def signed_system_file(tmp_path: Path) -> Path:
    """Copy a system file carrying an embedded signature into the image."""
    if not _SIGNED_SYSTEM_FILE.is_file():
        pytest.skip(f"{_SIGNED_SYSTEM_FILE} is absent from this host")
    content = _SIGNED_SYSTEM_FILE.read_bytes()
    parsed = lief.PE.parse(io.BytesIO(content))
    if parsed is None or not parsed.signatures:
        pytest.skip(f"{_SIGNED_SYSTEM_FILE} carries no embedded signature here")
    return write_image_file(tmp_path, _SYSTEM_FILE, content)


@pytest.mark.parametrize(
    "windows_path",
    [
        pytest.param(r"C:\Tools\missing.exe", id="missing_file"),
        pytest.param(r"C:\Tools", id="directory"),
        pytest.param(r"\\server\share\tool.exe", id="network_share"),
        pytest.param("", id="empty_path"),
        pytest.param(_NON_EXECUTABLE, id="file_that_is_no_executable"),
    ],
)
def test_path_naming_no_executable_has_no_signature(
    tmp_path: Path, windows_path: str
) -> None:
    """A path naming no parseable executable yields an empty signature."""
    write_image_file(tmp_path, _NON_EXECUTABLE, _DOS_MAGIC + b" is all this file has")

    assert _extract(tmp_path, windows_path) == Signature(signer="", invalid=False)


def test_embedded_signature_of_a_system_file_names_its_signer(
    tmp_path: Path, signed_system_file: Path
) -> None:
    """A signature that verifies against the file reports who signed it."""
    assert _extract(tmp_path, _SYSTEM_FILE) == Signature(
        signer=_SYSTEM_FILE_SIGNER, invalid=False
    )


@pytest.mark.parametrize(
    ("image_folder", "folder"),
    [
        pytest.param("F\u00e4lle", r"Windows\System32", id="collection_root"),
        pytest.param("image", "Users\\Jos\u00e9", id="profile_folder"),
        pytest.param("image", "\u041f\u0440\u043e", id="cyrillic_folder"),
        pytest.param("image", "\u738b", id="ideographic_folder"),
    ],
)
def test_signature_below_folders_named_outside_ascii_is_read(
    tmp_path: Path, signed_system_file: Path, image_folder: str, folder: str
) -> None:
    """A signed file keeps its signer whatever characters the folders above it hold."""
    root = tmp_path / image_folder
    windows_path = rf"C:\{folder}\{signed_system_file.name}"
    write_image_file(root, windows_path, signed_system_file.read_bytes())

    assert _extract(root, windows_path) == Signature(signer=_SYSTEM_FILE_SIGNER)


def test_tampered_signed_file_reports_no_signer_and_an_invalid_signature(
    tmp_path: Path, signed_system_file: Path
) -> None:
    """Four changed bytes void the signature: no signer, and it is marked invalid."""
    content = bytearray(signed_system_file.read_bytes())
    stub_text = content.find(b"This program cannot be run in DOS mode")
    assert stub_text > 0
    tampered = b"EVIL"
    content[stub_text : stub_text + len(tampered)] = tampered
    signed_system_file.write_bytes(bytes(content))

    assert _extract(tmp_path, _SYSTEM_FILE) == Signature(signer="", invalid=True)


@pytest.mark.parametrize(
    ("over_the_bound", "expected"),
    [
        pytest.param(0, Signature(signer=_SYSTEM_FILE_SIGNER), id="at_the_bound"),
        pytest.param(1, Signature(), id="one_byte_over"),
    ],
)
def test_file_past_the_size_bound_is_left_unparsed(
    tmp_path: Path,
    signed_system_file: Path,
    monkeypatch: pytest.MonkeyPatch,
    over_the_bound: int,
    expected: Signature,
) -> None:
    """A file at the bound is parsed, and one a byte larger is skipped."""
    size = signed_system_file.stat().st_size
    monkeypatch.setattr(signer_module, "_MAX_PE_BYTES", size - over_the_bound)

    assert _extract(tmp_path, _SYSTEM_FILE) == expected


def test_parser_is_skipped_for_an_oversized_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A file past the bound is passed over before the parser runs, on any host."""
    bound = 32
    parse_calls: list[object] = []
    write_image_file(tmp_path, _TOOL, bytes(bound + 1))
    monkeypatch.setattr(signer_module, "_MAX_PE_BYTES", bound)
    monkeypatch.setattr(signer_module.lief.PE, "parse", parse_calls.append)

    assert _extract(tmp_path) == Signature()
    assert parse_calls == []


def test_verified_embedded_signature_is_named_by_its_certificate_over_its_program(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The program name a signer states is passed over for its certificate's name."""
    certificate = _certificate(_signer_name("Acme Corp", ""), 1)
    parsed = _StubPe(certificate, program_name="Acme Product")
    _stub_parse(monkeypatch, tmp_path, parsed)

    assert _extract(tmp_path) == Signature(signer="Acme Corp")


def test_embedded_signature_is_verified_past_its_certificate_lifetime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Certificate lifetimes are skipped, as an image is verified long after signing."""
    parsed = _StubPe(_certificate(_signer_name("Acme Corp", ""), 1))
    _stub_parse(monkeypatch, tmp_path, parsed)

    _extract(tmp_path)

    assert parsed.checks == [lief.PE.Signature.VERIFICATION_CHECKS.SKIP_CERT_TIME]


def test_embedded_signature_failing_verification_outranks_a_catalog(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A copied signature block names nobody, even where a catalog knows the hash."""
    catalog = build_catalog([_SHA256_DIGEST], ("Acme Corp", ""))
    write_image_file(tmp_path, VENDOR_CATALOG, catalog)
    certificate = _certificate(_signer_name("Acme Corp", ""), 1)
    parsed = _StubPe(
        certificate,
        verification=lief.PE.Signature.VERIFICATION_FLAGS.BAD_DIGEST,
        sha256=_SHA256_DIGEST,
    )
    _stub_parse(monkeypatch, tmp_path, parsed)

    assert _extract(tmp_path) == Signature(signer="", invalid=True)


def test_verified_signature_a_catalog_knows_takes_the_catalog_signer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A catalog holding the file's hash names the signer ahead of its certificate."""
    catalog = build_catalog([_SHA256_DIGEST], ("Acme Corp", ""))
    write_image_file(tmp_path, VENDOR_CATALOG, catalog)
    certificate = _certificate(_signer_name("Certificate Subject", ""), 1)
    parsed = _StubPe(certificate, sha256=_SHA256_DIGEST)
    _stub_parse(monkeypatch, tmp_path, parsed)

    assert _extract(tmp_path) == Signature(signer="Acme Corp")


@pytest.mark.parametrize(
    ("certificate", "expected"),
    [
        pytest.param(
            _certificate(
                _signer_name("ACCESSDATA GROUP, INC.", "AccessData Group, Inc."), 1
            ),
            Signature(signer="ACCESSDATA GROUP, INC."),
            id="signing_certificate",
        ),
        pytest.param(
            _certificate(
                _name([("country_name", "DE")], [("locality_name", "Berlin")]), 1
            ),
            Signature(signer="Berlin"),
            id="certificate_without_common_name",
        ),
        pytest.param(None, Signature(), id="signer_without_certificate"),
    ],
)
def test_verified_signature_no_catalog_knows_takes_its_certificate_name(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    certificate: bytes | None,
    expected: Signature,
) -> None:
    """With no catalog holding the file, the signing certificate names the signer."""
    _stub_parse(monkeypatch, tmp_path, _StubPe(certificate))

    assert _extract(tmp_path) == expected


def test_pinned_roots_are_the_four_microsoft_code_signing_roots() -> None:
    """The pinned roots carry the thumbprints of the host's Microsoft roots."""
    thumbprints = {hashlib.sha256(root.dump()).hexdigest() for root in _MICROSOFT_ROOTS}

    assert thumbprints == _MICROSOFT_ROOT_THUMBPRINTS


@pytest.mark.parametrize(
    "common_name", ["Microsoft Corporation", _NET_SIGNER], ids=["microsoft", "net"]
)
def test_self_signed_microsoft_certificate_names_nobody(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, common_name: str
) -> None:
    """A signature by a self-made Microsoft or .NET certificate names nobody."""
    name = _signer_name(common_name, "")
    self_signed = _certificate(
        name, 1, key=_LEAF_KEY, issuer=name, issuer_key=_LEAF_KEY, ca=True
    )
    _stub_parse(monkeypatch, tmp_path, _StubPe(self_signed, chain=(self_signed,)))

    assert _extract(tmp_path) == Signature(signer="", invalid=False)


def _intermediates(count: int) -> tuple[bytes, ...]:
    """Build a run of CA certificates below the test root, the deepest last."""
    issuer, issuer_key = _TEST_ROOT_NAME, _TEST_ROOT_KEY
    certificates = []
    for depth in range(count - 1):
        subject = _signer_name(f"Test Intermediate {depth}", "")
        certificates.append(
            _certificate(
                subject,
                20 + depth,
                key=_PCA_KEY,
                issuer=issuer,
                issuer_key=issuer_key,
                ca=True,
            )
        )
        issuer, issuer_key = subject, _PCA_KEY
    certificates.append(
        _certificate(
            _PCA_NAME, 2, key=_PCA_KEY, issuer=issuer, issuer_key=issuer_key, ca=True
        )
    )
    return tuple(certificates)


def _unrelated_certificates(count: int) -> tuple[bytes, ...]:
    """Build certificates that a signature carries beside its chain."""
    return tuple(
        _certificate(_signer_name(f"Unrelated {index}", ""), 100 + index)
        for index in range(count)
    )


_NET_LEAF = _certificate(
    _signer_name(_NET_SIGNER, ""),
    3,
    key=_LEAF_KEY,
    issuer=_PCA_NAME,
    issuer_key=_PCA_KEY,
)


@pytest.mark.parametrize(
    ("leaf", "chain", "expected"),
    [
        pytest.param(
            _MICROSOFT_LEAF, (_PCA,), "Microsoft Windows", id="leaf_below_a_ca"
        ),
        pytest.param(_NET_LEAF, (_PCA,), _NET_SIGNER, id="net_leaf_below_a_ca"),
        pytest.param(_NET_LEAF, (), "", id="net_leaf_without_its_ca"),
        pytest.param(
            _MICROSOFT_LEAF,
            (_PCA, *_unrelated_certificates(signer_module._MAX_CHAIN_CERTIFICATES - 1)),
            "Microsoft Windows",
            id="certificates_at_the_bound",
        ),
        pytest.param(
            _MICROSOFT_LEAF,
            (_PCA, *_unrelated_certificates(signer_module._MAX_CHAIN_CERTIFICATES)),
            "",
            id="certificates_past_the_bound",
        ),
        pytest.param(
            _certificate(
                _MICROSOFT_LEAF_NAME,
                3,
                key=_LEAF_KEY,
                issuer=_TEST_ROOT_NAME,
                issuer_key=_TEST_ROOT_KEY,
            ),
            (),
            "Microsoft Windows",
            id="leaf_issued_by_the_root",
        ),
        pytest.param(
            _MICROSOFT_LEAF,
            _intermediates(signer_module._MAX_CHAIN_DEPTH - 1),
            "Microsoft Windows",
            id="chain_at_the_depth_bound",
        ),
        pytest.param(
            _MICROSOFT_LEAF,
            _intermediates(signer_module._MAX_CHAIN_DEPTH),
            "",
            id="chain_past_the_depth_bound",
        ),
        pytest.param(_MICROSOFT_LEAF, (), "", id="intermediate_left_out"),
        pytest.param(
            _MICROSOFT_LEAF,
            (
                _certificate(
                    _PCA_NAME,
                    2,
                    key=_PCA_KEY,
                    issuer=_TEST_ROOT_NAME,
                    issuer_key=_TEST_ROOT_KEY,
                ),
            ),
            "",
            id="intermediate_without_ca_flag",
        ),
        pytest.param(
            _certificate(
                _MICROSOFT_LEAF_NAME,
                3,
                key=_LEAF_KEY,
                issuer=_PCA_NAME,
                issuer_key=_LEAF_KEY,
            ),
            (_PCA,),
            "",
            id="leaf_signed_by_another_key",
        ),
        pytest.param(
            _certificate(
                _MICROSOFT_LEAF_NAME,
                3,
                key=_LEAF_KEY,
                issuer=_TEST_ROOT_NAME,
                issuer_key=_TEST_ROOT_KEY,
                hash_name="md5",
            ),
            (),
            "",
            id="leaf_signed_over_md5",
        ),
        pytest.param(
            _certificate(
                _MICROSOFT_LEAF_NAME,
                3,
                key=_LEAF_KEY,
                issuer=_TEST_ROOT_NAME,
                issuer_key=_TEST_ROOT_KEY,
                signature_algorithm=_UNKNOWN_OID,
            ),
            (),
            "",
            id="leaf_signed_by_an_unknown_algorithm",
        ),
    ],
)
def test_microsoft_name_is_kept_only_on_a_chain_to_a_pinned_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    leaf: bytes,
    chain: tuple[bytes, ...],
    expected: str,
) -> None:
    """A Microsoft signer needs CA certificates that chain it to a pinned root."""
    monkeypatch.setattr(signer_module, "_MICROSOFT_ROOTS", (_TEST_ROOT,))
    _stub_parse(monkeypatch, tmp_path, _StubPe(leaf, chain=chain))

    assert _extract(tmp_path) == Signature(signer=expected)


def test_self_issued_ca_of_a_chain_is_tried_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A CA that issued itself ends the chain walk after one step through it."""
    self_issued = _certificate(
        _PCA_NAME, 2, key=_PCA_KEY, issuer=_PCA_NAME, issuer_key=_PCA_KEY, ca=True
    )
    issued_by = signer_module._issued_by
    steps_through_the_ca: list[x509.Certificate] = []

    def recording_issued_by(
        certificate: x509.Certificate, issuer: x509.Certificate
    ) -> bool:
        """Record each check of a certificate against the self-issued CA."""
        if issuer.dump() == self_issued:
            steps_through_the_ca.append(certificate)
        return issued_by(certificate, issuer)

    monkeypatch.setattr(signer_module, "_issued_by", recording_issued_by)
    _stub_parse(monkeypatch, tmp_path, _StubPe(_MICROSOFT_LEAF, chain=(self_issued,)))

    assert _extract(tmp_path) == Signature()
    assert len(steps_through_the_ca) == 1


@pytest.mark.parametrize(
    "parse",
    [
        pytest.param(lambda executable: None, id="parser_gives_nothing"),
        pytest.param(lambda executable: 1 / 0, id="parser_raises"),
    ],
)
def test_file_the_parser_rejects_has_no_signature(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, parse: object
) -> None:
    """A file the parser refuses or fails on yields an empty signature and no error."""
    write_image_file(tmp_path, _TOOL, _DOS_MAGIC)
    monkeypatch.setattr(signer_module.lief.PE, "parse", parse)

    assert _extract(tmp_path) == Signature()


@pytest.mark.parametrize("hash_index", [0, 1], ids=["sha256", "sha1"])
def test_unsigned_file_is_named_by_the_catalog_that_holds_its_hash(
    tmp_path: Path, hash_index: int
) -> None:
    """A catalog vouches for a file by either authentihash of the file itself."""
    member_hash = _tool(tmp_path)[hash_index]
    catalog = build_catalog(
        [bytes(_SHA256_BYTES), member_hash], ("Acme Publishing", "")
    )
    write_image_file(tmp_path, VENDOR_CATALOG, catalog)

    assert _extract(tmp_path) == Signature(signer="Acme Publishing", invalid=False)


def test_driver_catalog_vouches_for_members_tagged_by_hash_text(tmp_path: Path) -> None:
    """A catalog tagging members by the UTF-16 hex text of their hash names them too."""
    _sha256, sha1 = _tool(tmp_path)
    catalog = build_catalog([_hash_text(sha1)], ("Acme Drivers", ""))
    write_image_file(tmp_path, rf"{_CATROOT}\oem7.cat", catalog)

    assert _extract(tmp_path) == Signature(signer="Acme Drivers")


def test_altered_file_loses_the_signer_of_its_catalog(tmp_path: Path) -> None:
    """The hash is computed from the file, so a changed file loses its signer."""
    sha256, sha1 = _tool(tmp_path)
    write_image_file(
        tmp_path, VENDOR_CATALOG, build_catalog([sha256, sha1], ("Acme", ""))
    )
    _tool(tmp_path, code=_BREAKPOINT_INSTRUCTION + _RETURN_INSTRUCTION)

    assert _extract(tmp_path) == Signature()


@pytest.mark.parametrize(
    ("subjects", "by_key_identifier", "expected"),
    [
        pytest.param(
            (
                (
                    "DigiCert Trusted G4 RSA4096 SHA256 TimeStamping CA",
                    "DigiCert, Inc.",
                ),
                ("AnyDesk Software GmbH", "AnyDesk Software GmbH"),
            ),
            False,
            Signature(signer="AnyDesk Software GmbH"),
            id="signer_after_a_timestamping_ca",
        ),
        pytest.param(
            (
                ("Microsoft Root Certificate Authority 2010", "Microsoft Corporation"),
                ("Microsoft Windows Production PCA 2011", "Microsoft Corporation"),
                ("Microsoft Windows", "Microsoft Corporation"),
            ),
            False,
            Signature(),
            id="unverified_microsoft_chain",
        ),
        pytest.param(
            (("Acme Root CA", "Acme Org"), ("Acme Code Signing", "Acme Org")),
            True,
            Signature(signer="Acme Code Signing"),
            id="signer_named_by_key_identifier",
        ),
        pytest.param(
            (("", "Acme Org"),),
            False,
            Signature(signer="Acme Org"),
            id="organization_of_a_signer_without_common_name",
        ),
        pytest.param((("", ""),), False, Signature(), id="signer_naming_nobody"),
        pytest.param((), False, Signature(), id="no_certificate"),
    ],
)
def test_catalog_signer_is_the_certificate_its_signer_info_names(
    tmp_path: Path,
    subjects: tuple[tuple[str, str], ...],
    by_key_identifier: bool,
    expected: Signature,
) -> None:
    """The SignerInfo picks the signing certificate out of every one a catalog holds."""
    sha256, _sha1 = _tool(tmp_path)
    catalog = build_catalog([sha256], *subjects, by_key_identifier=by_key_identifier)
    write_image_file(tmp_path, VENDOR_CATALOG, catalog)

    assert _extract(tmp_path) == expected


@pytest.mark.parametrize(
    "by_key_identifier", [False, True], ids=["issuer_and_serial", "key_identifier"]
)
def test_malformed_certificate_ahead_of_the_signer_is_passed_over(
    tmp_path: Path, by_key_identifier: bool
) -> None:
    """A certificate that fails to parse is skipped while the signer is looked up."""
    sha256, _sha1 = _tool(tmp_path)
    serial_alone = _der(_SEQUENCE, _der(_INTEGER, b"\x05"))
    malformed = _der(
        _SEQUENCE, serial_alone + _der(_SEQUENCE, b"") + _der(_BIT_STRING, b"\x00")
    )
    signer = _certificate(_signer_name("Acme Code Signing", ""), 1)
    signer_info = _signer_info(1, by_key_identifier=by_key_identifier)
    catalog = _catalog([sha256], malformed + signer, signer_info)
    write_image_file(tmp_path, VENDOR_CATALOG, catalog)

    assert _extract(tmp_path) == Signature(signer="Acme Code Signing")


def test_catalog_signer_with_two_common_names_is_the_last_one(tmp_path: Path) -> None:
    """Of two common names in a signing certificate, the last one names the signer."""
    sha256, _sha1 = _tool(tmp_path)
    subject = _name(
        [("common_name", "Microsoft Windows")], [("common_name", "Evil Corp")]
    )
    signer_info = _signer_info(1, by_key_identifier=False)
    catalog = _catalog([sha256], _certificate(subject, 1), signer_info)
    write_image_file(tmp_path, VENDOR_CATALOG, catalog)

    assert _extract(tmp_path) == Signature(signer="Evil Corp")


@pytest.mark.parametrize(
    ("relative_names", "expected"),
    [
        pytest.param(
            ([("common_name", "First CN")], [("common_name", "Second CN")]),
            "Second CN",
            id="last_of_two_common_names",
        ),
        pytest.param(
            ([("common_name", "First CN"), ("common_name", "Second CN")],),
            "First CN",
            id="first_common_name_of_one_rdn",
        ),
        pytest.param(
            ([("organization_name", "Acme Org")], [("common_name", "Acme Signing")]),
            "Acme Signing",
            id="common_name_before_organization",
        ),
        pytest.param(
            (
                [("organization_name", "Acme Org")],
                [("organizational_unit_name", "Acme Unit")],
            ),
            "Acme Unit",
            id="unit_before_organization",
        ),
        pytest.param(
            ([("organization_name", "First O")], [("organization_name", "Second O")]),
            "Second O",
            id="last_of_two_organizations",
        ),
        pytest.param(
            ([("organization_name", "Acme Org")], [("email_address", "a@acme.test")]),
            "Acme Org",
            id="organization_before_email",
        ),
        pytest.param(
            ([("email_address", "a@acme.test")],), "a@acme.test", id="email_alone"
        ),
        pytest.param(
            ([("organization_name", "Acme Org")], [("common_name", "")]),
            "",
            id="empty_common_name",
        ),
        pytest.param(
            ([("common_name", "Acme Signing")], [("locality_name", "Berlin")]),
            "Acme Signing",
            id="locality_passed_over",
        ),
        pytest.param(
            ([("country_name", "DE")], [("locality_name", "Berlin")]),
            "Berlin",
            id="locality_of_the_last_rdn",
        ),
        pytest.param(
            ([("locality_name", "Berlin")], [("country_name", "DE")]),
            "DE",
            id="country_of_the_last_rdn",
        ),
        pytest.param(
            ([(_UNKNOWN_OID, "Custom Text")],),
            "Custom Text",
            id="attribute_of_an_unknown_type",
        ),
    ],
)
def test_subject_is_named_as_windows_shows_it(
    relative_names: tuple[list[tuple[str, str]], ...], expected: str
) -> None:
    """Windows names a subject by its last CN, OU, O or email, else by its last RDN."""
    certificate = x509.Certificate.load(_certificate(_name(*relative_names), 1))

    assert _shown_name(certificate) == expected


def test_last_rdn_holding_no_text_names_nobody() -> None:
    """An attribute whose value is of no string type gives an empty name."""
    attribute = {"type": _UNKNOWN_OID, "value": core.OctetString(b"\x01")}
    relative_name = x509.RelativeDistinguishedName([attribute])
    subject = x509.Name(name="", value=x509.RDNSequence([relative_name]))
    certificate = x509.Certificate.load(_certificate(subject, 1))

    assert _shown_name(certificate) == ""


@pytest.mark.parametrize(
    ("relative_names", "alternative_names", "expected"),
    [
        pytest.param(
            (), (_EMAIL_ALTERNATIVE_NAME,), _ALTERNATIVE_EMAIL, id="email_alone"
        ),
        pytest.param(
            (),
            (_DNS_ALTERNATIVE_NAME, _EMAIL_ALTERNATIVE_NAME),
            _ALTERNATIVE_EMAIL,
            id="email_after_a_dns_name",
        ),
        pytest.param((), (_DNS_ALTERNATIVE_NAME,), "", id="dns_name_alone"),
        pytest.param(
            ([("locality_name", "Berlin")],),
            (_EMAIL_ALTERNATIVE_NAME,),
            "Berlin",
            id="subject_attribute_before_the_email",
        ),
    ],
)
def test_empty_subject_is_named_by_the_first_alternative_email(
    relative_names: tuple[list[tuple[str, str]], ...],
    alternative_names: tuple[tuple[str, str], ...],
    expected: str,
) -> None:
    """Only a subject with no attribute is named by its first alternative e-mail."""
    certificate = x509.Certificate.load(
        _certificate(_name(*relative_names), 1, alternative_names)
    )

    assert _shown_name(certificate) == expected


def test_catalog_signer_with_an_empty_subject_is_its_alternative_email(
    tmp_path: Path,
) -> None:
    """A catalog whose signing certificate has no subject names its signer by e-mail."""
    sha256, _sha1 = _tool(tmp_path)
    certificate = _certificate(_name(), 1, (_EMAIL_ALTERNATIVE_NAME,))
    signer_info = _signer_info(1, by_key_identifier=False)
    write_image_file(
        tmp_path, VENDOR_CATALOG, _catalog([sha256], certificate, signer_info)
    )

    assert _extract(tmp_path) == Signature(signer=_ALTERNATIVE_EMAIL)


@pytest.mark.parametrize(
    "common_name", ["Microsoft Corporation", ".NET"], ids=["microsoft", "net"]
)
def test_self_signed_microsoft_catalog_vouches_for_nothing(
    tmp_path: Path, common_name: str
) -> None:
    """A soundly signed catalog of a self-made Microsoft or .NET signer names nobody."""
    sha256, _sha1 = _tool(tmp_path)
    name = _signer_name(common_name, "")
    self_signed = _certificate(
        name, 1, key=_LEAF_KEY, issuer=name, issuer_key=_LEAF_KEY, ca=True
    )
    signer_info = _signed_signer_info([sha256], _LEAF_KEY, 1, name)
    write_image_file(
        tmp_path, VENDOR_CATALOG, _catalog([sha256], self_signed, signer_info)
    )

    assert _extract(tmp_path) == Signature()


@pytest.mark.parametrize(
    ("signer_info_changes", "certificates", "expected"),
    [
        pytest.param(
            {}, _PCA + _MICROSOFT_LEAF, "Microsoft Windows", id="sound_catalog"
        ),
        pytest.param({}, _PCA + _NET_LEAF, _NET_SIGNER, id="sound_net_catalog"),
        pytest.param({}, _NET_LEAF, "", id="net_intermediate_left_out"),
        pytest.param({}, _MICROSOFT_LEAF, "", id="intermediate_left_out"),
        pytest.param(
            {"stated_content": b"other members"},
            _PCA + _MICROSOFT_LEAF,
            "",
            id="digest_of_other_content",
        ),
        pytest.param(
            {"key": _PCA_KEY}, _PCA + _MICROSOFT_LEAF, "", id="signed_by_another_key"
        ),
        pytest.param({"hash_name": "md5"}, _PCA + _MICROSOFT_LEAF, "", id="md5_digest"),
        pytest.param(
            {"with_attributes": False},
            _PCA + _MICROSOFT_LEAF,
            "",
            id="no_signed_attributes",
        ),
        pytest.param(
            {"signature_algorithm": _UNKNOWN_OID},
            _PCA + _MICROSOFT_LEAF,
            "",
            id="unknown_signature_algorithm",
        ),
    ],
)
def test_microsoft_catalog_needs_a_sound_signature_and_a_pinned_chain(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    signer_info_changes: dict[str, Any],
    certificates: bytes,
    expected: str,
) -> None:
    """A Microsoft catalog counts when its signature holds and its signer chains."""
    monkeypatch.setattr(signer_module, "_MICROSOFT_ROOTS", (_TEST_ROOT,))
    sha256, _sha1 = _tool(tmp_path)
    changes = dict(signer_info_changes)
    key = changes.pop("key", _LEAF_KEY)
    signer_info = _signed_signer_info([sha256], key, 3, _PCA_NAME, **changes)
    write_image_file(
        tmp_path, VENDOR_CATALOG, _catalog([sha256], certificates, signer_info)
    )

    assert _extract(tmp_path) == Signature(signer=expected)


@pytest.fixture
def host_microsoft_catalog() -> bytes:
    """Read a catalog of a Windows package from the host's catalog folder."""
    catalog = next(_HOST_CATROOT.glob(_MICROSOFT_PACKAGE_CATALOGS), None)
    if catalog is None:
        pytest.skip(f"{_HOST_CATROOT} holds no Windows package catalog on this host")
    return catalog.read_bytes()


def test_microsoft_catalog_of_this_host_keeps_its_signer(
    host_microsoft_catalog: bytes,
) -> None:
    """A Windows package catalog verifies to a pinned root and lists its members."""
    signer, hashes = _parse_catalog(host_microsoft_catalog)

    assert signer.startswith("Microsoft")
    assert hashes


@pytest.mark.parametrize(
    ("public_key", "hash_name", "signature", "expected"),
    [
        pytest.param(
            _LEAF_KEY.public_key,
            "sha256",
            _rsa_sign(_LEAF_KEY, b"message"),
            True,
            id="sound_signature",
        ),
        pytest.param(
            _LEAF_KEY.public_key,
            "sha256",
            _rsa_sign(_LEAF_KEY, b"message", null_parameters=False),
            True,
            id="digest_info_without_null_parameters",
        ),
        pytest.param(
            _LEAF_KEY.public_key,
            "sha256",
            _rsa_sign(_LEAF_KEY, b"other message"),
            False,
            id="signature_over_another_message",
        ),
        pytest.param(
            _LEAF_KEY.public_key,
            "md5",
            _rsa_sign(_LEAF_KEY, b"message", "md5"),
            False,
            id="md5_digest",
        ),
        pytest.param(
            _LEAF_KEY.public_key,
            "sha256",
            _rsa_sign(_LEAF_KEY, b"message")[1:],
            False,
            id="signature_one_byte_short",
        ),
        pytest.param(
            _LEAF_KEY.public_key,
            "sha256",
            _LEAF_KEY.modulus.to_bytes(
                (_LEAF_KEY.modulus.bit_length() + 7) // 8, "big"
            ),
            False,
            id="signature_past_the_modulus",
        ),
        pytest.param(
            _rsa_public_key(1 << 4095 | 1, 1),
            "sha256",
            _signature_block(512, b"message"),
            True,
            id="modulus_of_4096_bits",
        ),
        pytest.param(
            _rsa_public_key(1 << 4096 | 1, 1),
            "sha256",
            _signature_block(513, b"message"),
            False,
            id="modulus_of_4097_bits",
        ),
        pytest.param(
            _rsa_public_key(
                _LEAF_KEY.modulus, 1 << signer_module._MAX_RSA_EXPONENT_BITS
            ),
            "sha256",
            _rsa_sign(_LEAF_KEY, b"message"),
            False,
            id="exponent_past_the_bound",
        ),
        pytest.param(
            _rsa_public_key(_LEAF_KEY.modulus, -1),
            "sha256",
            _rsa_sign(_LEAF_KEY, b"message"),
            False,
            id="negative_exponent",
        ),
        pytest.param(
            keys.PublicKeyInfo.load(
                _der(
                    _SEQUENCE,
                    _der(_SEQUENCE, _RSA_ALGORITHM_IDENTIFIER)
                    + _der(_BIT_STRING, b"\x00\x01\x02"),
                )
            ),
            "sha256",
            b"\x01",
            False,
            id="malformed_rsa_key",
        ),
        pytest.param(
            keys.PublicKeyInfo(
                {
                    "algorithm": {
                        "algorithm": "ec",
                        "parameters": ("named", "secp256r1"),
                    },
                    "public_key": b"\x04" + bytes(64),
                }
            ),
            "sha256",
            b"\x01",
            False,
            id="elliptic_curve_key",
        ),
    ],
)
def test_rsa_signature_holds_only_for_the_signed_message_and_a_bounded_key(
    public_key: keys.PublicKeyInfo, hash_name: str, signature: bytes, expected: bool
) -> None:
    """An RSA PKCS#1 v1.5 signature verifies for its message under a bounded key."""
    assert (
        _rsa_signature_holds(public_key, hash_name, b"message", signature) is expected
    )


def test_catalog_without_signer_info_vouches_for_nothing(tmp_path: Path) -> None:
    """Signed data that names no signer leaves its members without one."""
    sha256, _sha1 = _tool(tmp_path)
    catalog = build_catalog([sha256], ("Acme Publishing", ""), with_signer_info=False)
    write_image_file(tmp_path, VENDOR_CATALOG, catalog)

    assert _extract(tmp_path) == Signature()


def test_damaged_catalogs_cost_only_themselves(tmp_path: Path) -> None:
    """Catalogs that fail to parse are passed over and a sound one still answers."""
    sha256, _sha1 = _tool(tmp_path)
    sound = build_catalog([sha256], ("Acme Publishing", ""))
    write_image_file(tmp_path, rf"{_CATROOT}\a_garbage.cat", b"garbage-cms-blob")
    write_image_file(tmp_path, rf"{_CATROOT}\b_empty.cat", b"")
    write_image_file(tmp_path, rf"{_CATROOT}\c_truncated.cat", sound[: len(sound) // 2])
    write_image_file(tmp_path, rf"{_CATROOT}\d_sound.CAT", sound)

    assert _extract(tmp_path) == Signature(signer="Acme Publishing")


def test_only_catalog_files_of_the_catalog_folder_are_read(tmp_path: Path) -> None:
    """A catalog under another name or in a subfolder vouches for nothing."""
    sha256, _sha1 = _tool(tmp_path)
    catalog = build_catalog([sha256], ("Acme Publishing", ""))
    catalog_store = PureWindowsPath(_CATROOT).parent
    write_image_file(tmp_path, f"{VENDOR_CATALOG}.bak", catalog)
    write_image_file(tmp_path, rf"{_CATROOT}\nested\{_CATALOG_NAME}", catalog)
    write_image_file(tmp_path, rf"{catalog_store}\{_CATALOG_NAME}", catalog)

    assert _extract(tmp_path) == Signature()


def test_first_catalog_by_name_wins_a_hash_two_catalogs_hold(tmp_path: Path) -> None:
    """One hash keeps one signer, chosen the same way on every host."""
    sha256, _sha1 = _tool(tmp_path)
    write_image_file(
        tmp_path, rf"{_CATROOT}\B.cat", build_catalog([sha256], ("Second Signer", ""))
    )
    write_image_file(
        tmp_path, rf"{_CATROOT}\a.cat", build_catalog([sha256], ("First Signer", ""))
    )

    assert _extract(tmp_path) == Signature(signer="First Signer")


def test_oversized_catalog_is_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A catalog past the size bound is skipped, and vouches for nothing."""
    sha256, _sha1 = _tool(tmp_path)
    catalog = build_catalog([sha256], ("Acme Publishing", ""))
    write_image_file(tmp_path, VENDOR_CATALOG, catalog)
    monkeypatch.setattr(signer_module, "_MAX_CATALOG_BYTES", len(catalog) - 1)

    assert _extract(tmp_path) == Signature()


def test_catalog_folder_linked_out_of_the_image_is_ignored(tmp_path: Path) -> None:
    """The catalog folder is resolved through the image, so a link out is ignored."""
    root = tmp_path / "image"
    sha256, _sha1 = _tool(root)
    outside = tmp_path / "outside"
    catalog_folder = PureWindowsPath(_CATROOT)
    write_image_file(
        outside,
        rf"{catalog_folder.name}\{_CATALOG_NAME}",
        build_catalog([sha256], ("Host Signer", "")),
    )
    link = root.joinpath(*catalog_folder.parent.parts)
    link.parent.mkdir(parents=True)
    link_directory(link, outside)

    assert _extract(root) == Signature()


def test_catalog_folder_is_found_whatever_case_the_image_stores_it_in(
    tmp_path: Path,
) -> None:
    """A collection that lower-cased its folders still yields its catalogs."""
    sha256, _sha1 = _tool(tmp_path)
    write_image_file(
        tmp_path,
        VENDOR_CATALOG.lower(),
        build_catalog([sha256], ("Acme Publishing", "")),
    )

    assert _extract(tmp_path) == Signature(signer="Acme Publishing")


def test_signer_index_is_built_once(tmp_path: Path) -> None:
    """The catalogs are parsed for the first file and kept for every later one."""
    sha256, _sha1 = _tool(tmp_path)
    catalog_file = write_image_file(
        tmp_path, VENDOR_CATALOG, build_catalog([sha256], ("Acme", ""))
    )
    extractor = SignerExtractor(WindowsImage(tmp_path))

    assert extractor.extract(_TOOL) == Signature(signer="Acme")
    catalog_file.unlink()

    assert extractor.extract(_TOOL) == Signature(signer="Acme")


@pytest.mark.parametrize(
    ("identifiers", "expected"),
    [
        pytest.param(
            [_SHA1_DIGEST, _SHA256_DIGEST],
            [_SHA1_DIGEST, _SHA256_DIGEST],
            id="sha1_and_sha256",
        ),
        pytest.param(
            [_hash_text(_SHA1_DIGEST), _hash_text(_SHA256_DIGEST)],
            [_SHA1_DIGEST, _SHA256_DIGEST],
            id="sha1_and_sha256_as_text",
        ),
        pytest.param(
            [_SHA1_DIGEST.hex().upper().encode("utf-16-le")],
            [_SHA1_DIGEST],
            id="text_without_its_terminator",
        ),
        pytest.param(
            [_hash_text(_SHA1_DIGEST).lower()],
            [],
            id="lowercase_digits",
        ),
        pytest.param(
            [f"{_SHA1_DIGEST.hex().upper()[1:]}\x00".encode("utf-16-le")],
            [],
            id="one_digit_short",
        ),
        pytest.param(
            [f"{'AG' * _SHA1_BYTES}\x00".encode("utf-16-le")],
            [],
            id="non_hex_digit",
        ),
        pytest.param(
            [_UNPAIRED_SURROGATE * (2 * _SHA1_BYTES)], [], id="unpaired_surrogates"
        ),
        pytest.param(
            [bytes([0xCC]) * (_SHA1_BYTES - 1), bytes([0xDD]) * (_SHA256_BYTES + 1)],
            [],
            id="other_widths",
        ),
        pytest.param([], [], id="no_subject"),
    ],
)
def test_trust_list_yields_the_hashes_its_identifiers_hold(
    identifiers: list[bytes], expected: list[bytes]
) -> None:
    """Member hashes are read raw or from their hex text; anything else is skipped."""
    assert _trust_list_hashes(_trust_list(identifiers)) == expected


def test_trusted_subject_identified_by_another_type_yields_no_hash() -> None:
    """A subject whose identifier is absent or of another type names no hash."""
    integer_subject = _der(_SEQUENCE, _der(_INTEGER, b"\x01") + _der(_SET, b""))
    empty_subject = _der(_SEQUENCE, b"")
    subject_list = _der(_SEQUENCE, integer_subject + empty_subject)

    assert _trust_list_hashes(subject_list) == []


def test_trust_list_cut_mid_element_yields_no_hash() -> None:
    """A body cut inside an element stops the walk and yields no hash."""
    body = _trust_list([_SHA256_DIGEST])

    assert _trust_list_hashes(body[: len(body) // 2]) == []
    assert _trust_list_hashes(b"") == []


def test_richest_sequence_of_a_trust_list_is_its_subject_list() -> None:
    """The subject list is the SEQUENCE holding the most hashes, wherever it sits."""
    decoy = _der(_SEQUENCE, _trusted_subject(_SHA1_DIGEST))
    hashes = [bytes([index]) * _SHA256_BYTES for index in range(4)]
    subject_list = _der(_SEQUENCE, b"".join(map(_trusted_subject, hashes)))

    assert _trust_list_hashes(decoy + subject_list) == hashes


@pytest.mark.parametrize(
    ("der", "expected"),
    [
        pytest.param(
            _der(_OCTET_STRING, b"aa") + _der(_SEQUENCE, b"bb"),
            [(_OCTET_STRING, b"aa"), (_SEQUENCE, b"bb")],
            id="consecutive_elements",
        ),
        pytest.param(
            _der(_OCTET_STRING, bytes(_LONG_FORM)),
            [(_OCTET_STRING, bytes(_LONG_FORM))],
            id="long_form_length",
        ),
        pytest.param(
            bytes([_OCTET_STRING, len(b"short") + 1]) + b"short",
            [],
            id="length_past_the_buffer",
        ),
        pytest.param(
            bytes([_OCTET_STRING, _LONG_FORM | 2, 0x01]), [], id="length_bytes_cut_off"
        ),
        pytest.param(
            bytes([_OCTET_STRING, _LONG_FORM]) + b"body", [], id="indefinite_length"
        ),
        pytest.param(bytes([_OCTET_STRING]), [], id="tag_without_a_length"),
        pytest.param(
            _der(_OCTET_STRING, b"aa") + bytes([_OCTET_STRING, _LONG_FORM - 1]),
            [(_OCTET_STRING, b"aa")],
            id="walk_stops_at_the_first_bad_element",
        ),
    ],
)
def test_der_elements_are_yielded_until_the_input_ends_or_breaks(
    der: bytes, expected: list[tuple[int, bytes]]
) -> None:
    """Elements are yielded in order until the input ends or one is malformed."""
    assert list(_iter_der(der)) == expected
