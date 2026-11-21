"""Authenticode signer extraction and Windows catalog (.cat) parsing."""

from __future__ import annotations

import logging
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import lief
from asn1crypto import cms

from pyrsistencesniper.core.filesystem import io_path, read_bounded, safe_is_file
from pyrsistencesniper.windows.filesystem import WindowsImage

logger = logging.getLogger(__name__)

_CATROOT_DIRECTORY = (
    "Windows\\System32\\CatRoot\\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}"
)
_CATALOG_SUFFIX = ".cat"

_MAX_CATALOG_BYTES = 64 << 20
# The parser reads a whole file into memory, and the image chooses its size.
_MAX_PE_BYTES = 512 << 20

_SIGNATURE_OK = lief.PE.Signature.VERIFICATION_FLAGS.OK
# Certificate lifetimes are left unchecked: an image may be years old, and its
# files were signed when their certificates were valid.
_SIGNATURE_CHECKS = lief.PE.Signature.VERIFICATION_CHECKS.SKIP_CERT_TIME

_HASH_LENGTHS = frozenset({20, 32})
_DER_SEQUENCE = 0x30
_DER_OCTET_STRING = 0x04
_DER_LONG_FORM = 0x80
_DER_LENGTH_MASK = 0x7F


@dataclass(frozen=True, slots=True)
class Signature:
    """Who signed a file, as far as the file's own content bears the claim out."""

    signer: str = ""
    # The file carries a signature that does not verify against its content
    invalid: bool = False


def _iter_der(data: bytes) -> Iterator[tuple[int, bytes]]:
    """Yield (tag, body) for each DER element, stopping at malformed data."""
    offset = 0
    while offset < len(data):
        tag = data[offset]
        cursor = offset + 1
        if cursor >= len(data):
            return
        length = data[cursor]
        cursor += 1
        if length & _DER_LONG_FORM:
            count = length & _DER_LENGTH_MASK
            if count == 0 or cursor + count > len(data):
                return
            length = int.from_bytes(data[cursor : cursor + count], "big")
            cursor += count
        if cursor + length > len(data):
            return
        yield tag, data[cursor : cursor + length]
        offset = cursor + length


def _subject_hashes(trusted_subjects: bytes) -> list[bytes]:
    """Return the member hash of every trusted subject in a CTL subject list."""
    hashes: list[bytes] = []
    for tag, entry in _iter_der(trusted_subjects):
        if tag != _DER_SEQUENCE:
            continue
        for field_tag, field in _iter_der(entry):
            if field_tag == _DER_OCTET_STRING and len(field) in _HASH_LENGTHS:
                hashes.append(field)
            break
    return hashes


def _parse_ctl_entries(ctl_body: bytes) -> list[bytes]:
    """Walk a Microsoft CertTrustList body and return all member identifier hashes."""
    # Parsed by hand: asn1crypto cannot walk Microsoft's structure generically,
    # and a catalog that fails to parse costs only its own hashes.
    best: list[bytes] = []
    for tag, body in _iter_der(ctl_body):
        if tag != _DER_SEQUENCE:
            continue
        hashes = _subject_hashes(body)
        if len(hashes) > len(best):
            best = hashes
    return best


def _signer_from_certificates(signed_data: Any) -> str:  # noqa: ANN401
    """Return the leaf certificate subject of a catalog, which names its signer."""
    # Skipping a common name containing PCA or Root picks the leaf out of a
    # Microsoft catalog chain, where those name the intermediate and the root.
    # The heuristic holds for those chains only.
    best = ""
    for cert in signed_data["certificates"]:
        try:
            subject = cert.chosen["tbs_certificate"]["subject"].native
        except Exception:
            logger.debug("Certificate subject unreadable", exc_info=True)
            continue
        common_name = subject.get("common_name") or ""
        if common_name and "PCA" not in common_name and "Root" not in common_name:
            return str(common_name)
        if not best:
            best = str(subject.get("organization_name") or "")
    return best


def _parse_catalog(data: bytes) -> tuple[str, list[bytes]]:
    """Return (signer_name, member_hashes) for a .cat blob. Empty on failure."""
    try:
        content_info = cms.ContentInfo.load(data)
        signed_data = content_info["content"]
    except Exception:
        logger.debug("Catalog outer parse failed", exc_info=True)
        return "", []
    signer = ""
    try:
        signer = _signer_from_certificates(signed_data)
    except Exception:
        logger.debug("Certificate subject parse failed", exc_info=True)
    hashes: list[bytes] = []
    try:
        econtent = signed_data["encap_content_info"]["content"]
        hashes = _parse_ctl_entries(econtent.contents)
    except Exception:
        logger.debug("Catalog CTL parse failed", exc_info=True)
    return signer, hashes


# A signer name is reported only when the file's own content bears it out. An
# embedded signature must verify against the file: a signature block copied
# from another binary names that binary's publisher and covers none of this
# one. A catalog vouches for a hash computed from the file itself. What is not
# checked, because an offline image carries no trust store to check against,
# is whether the signing certificate chains to a trusted root.
class SignerExtractor:
    """Extracts Authenticode signer names from PE files."""

    def __init__(self, filesystem: WindowsImage) -> None:
        self._fs = filesystem
        self._signer_index: dict[bytes, str] | None = None

    def extract(self, windows_path: str) -> Signature:
        """Return who signed a file of the image, empty when nobody verifiably did."""
        host_path = self._fs.resolve(windows_path)
        if host_path is None or not safe_is_file(host_path):
            return Signature()
        try:
            if io_path(host_path).stat().st_size > _MAX_PE_BYTES:
                logger.warning("Not reading the signature of oversized %s", host_path)
                return Signature()
            pe = lief.PE.parse(str(io_path(host_path)))
            return Signature() if pe is None else self._signature_of(pe)
        except Exception:
            logger.debug("Signer extraction failed for %s", host_path, exc_info=True)
            return Signature()

    def _signature_of(self, pe: lief.PE.Binary) -> Signature:
        """Read the verified embedded signer of a parsed file, else its catalog's."""
        # Embedded Authenticode first, catalog index second: a file carrying
        # its own signature names its publisher, while the catalog only names
        # whatever package vouches for the hash.
        if pe.signatures:
            if pe.verify_signature(_SIGNATURE_CHECKS) != _SIGNATURE_OK:
                return Signature(invalid=True)
            for signature in pe.signatures:
                for signer in signature.signers:
                    opus = signer.get_auth_attribute(
                        lief.PE.Attribute.TYPE.SPC_SP_OPUS_INFO
                    )
                    if opus is not None and opus.program_name:  # type: ignore[attr-defined]
                        return Signature(str(opus.program_name))  # type: ignore[attr-defined]
        index = self._get_signer_index()
        for authentihash in (pe.authentihash_sha256, pe.authentihash_sha1):
            catalog_signer = index.get(bytes(authentihash))
            if catalog_signer:
                return Signature(catalog_signer)
        return Signature()

    def _get_signer_index(self) -> dict[bytes, str]:
        """Return the cached {hash: signer_name} index, building on first call."""
        if self._signer_index is None:
            self._signer_index = self._load_signer_index()
        return self._signer_index

    def _load_signer_index(self) -> dict[bytes, str]:
        """Parse all .cat files and return {member_hash: signer_name}."""
        # Memory holds one entry per unique hash. The catalog bytes are released.
        index: dict[bytes, str] = {}
        catalog_directory = self._fs.resolve(_CATROOT_DIRECTORY)
        if catalog_directory is None:
            return index
        catalogs = [
            entry
            for entry in self._fs.files(catalog_directory)
            if entry.name.lower().endswith(_CATALOG_SUFFIX)
        ]
        if not catalogs:
            return index
        logger.info("Building signer index from %d catalogs ...", len(catalogs))
        for catalog in catalogs:
            try:
                data = read_bounded(catalog, _MAX_CATALOG_BYTES)
            except (OSError, ValueError):
                logger.debug("Cannot read catalog: %s", catalog, exc_info=True)
                continue
            signer, hashes = _parse_catalog(data)
            if not signer or not hashes:
                continue
            for member_hash in hashes:
                index.setdefault(member_hash, signer)
        logger.info("Signer index contains %d hashes", len(index))
        return index
