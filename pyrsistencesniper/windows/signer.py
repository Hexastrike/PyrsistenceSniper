"""Authenticode signer extraction and Windows catalog (.cat) parsing."""

from __future__ import annotations

import base64
import functools
import hashlib
import logging
from collections.abc import Iterator
from dataclasses import dataclass

import lief
from asn1crypto import algos, cms, core, keys, x509

from pyrsistencesniper.core.filesystem import io_path, read_bounded
from pyrsistencesniper.windows.filesystem import WindowsImage

logger = logging.getLogger(__name__)

_CATROOT_DIRECTORY = (
    "Windows\\System32\\CatRoot\\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}"
)
_MAX_CATALOG_BYTES = 64 << 20
_MAX_PE_BYTES = 512 << 20

_MICROSOFT_ROOTS: tuple[x509.Certificate, ...] = tuple(
    x509.Certificate.load(base64.b64decode(encoded))
    for encoded in (
        "MIIEEjCCAvqgAwIBAgIPAMEAizw8iBHRPvZj7N9AMA0GCSqGSIb3DQEBBAUAMHAxKzApBgNVBAsT"
        "IkNvcHlyaWdodCAoYykgMTk5NyBNaWNyb3NvZnQgQ29ycC4xHjAcBgNVBAsTFU1pY3Jvc29mdCBD"
        "b3Jwb3JhdGlvbjEhMB8GA1UEAxMYTWljcm9zb2Z0IFJvb3QgQXV0aG9yaXR5MB4XDTk3MDExMDA3"
        "MDAwMFoXDTIwMTIzMTA3MDAwMFowcDErMCkGA1UECxMiQ29weXJpZ2h0IChjKSAxOTk3IE1pY3Jv"
        "c29mdCBDb3JwLjEeMBwGA1UECxMVTWljcm9zb2Z0IENvcnBvcmF0aW9uMSEwHwYDVQQDExhNaWNy"
        "b3NvZnQgUm9vdCBBdXRob3JpdHkwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCpAr3B"
        "cOY78k4bKJ+XeF4w6qKpjSVf+P6VTKO3/p2iID58UaKboo9gMmvRQmR57qx2yVTa8uuchhyPn4Rm"
        "s8VremIj1h083g8BkuiWxL8tZpqaaCaZ0Dosvwy1WCbBRucKPjiWLKkoOajsSYNC44QPu5psVWGs"
        "gnyhYC13TOmZtGQ7mlAcMQgkFJ+p55ErGOY9mGMUYFgFZZ8dN1KH96fvlALGG9O/VUWziYC/OuxU"
        "lE6u/ad6bXROrxjMlgkoIQBXkGBpN7tLEgc8Vv9b+6RmCgim0oFWV++2O14WgXcE2va+roCV/rDN"
        "f9anGnJcPMq88AijIjCzBoXJsyB3E4XfAgMBAAGjgagwgaUwgaIGA1UdAQSBmjCBl4AQW9Bw72ly"
        "niNRfhSyTY7/y6FyMHAxKzApBgNVBAsTIkNvcHlyaWdodCAoYykgMTk5NyBNaWNyb3NvZnQgQ29y"
        "cC4xHjAcBgNVBAsTFU1pY3Jvc29mdCBDb3Jwb3JhdGlvbjEhMB8GA1UEAxMYTWljcm9zb2Z0IFJv"
        "b3QgQXV0aG9yaXR5gg8AwQCLPDyIEdE+9mPs30AwDQYJKoZIhvcNAQEEBQADggEBAJXoC8CN85cY"
        "Ne24ASTYdxHzXGAyn54Lyz4FkYiPyTrmIfLwV5MstaBHyGLv/NfMOztaqTZUaf4kbT/JzKreBXzd"
        "MY09nxBwarv+Ek8YacD80EPjEVogT+pie6+qGcgrNyUtvmWhEoolD2Oj91Qc+SHJ1hXzUqxuQzIH"
        "/YIX+OVnbA1R9r3xUse958Qw/CAxCYgdlSkaTdUdAqXxgOADtFv0sd3IV+5lScdSVLa0AygS/5DW"
        "8AiPfriXxas3LOR65Kh343agANBqP8HSNorgQRKoNWobats14dQcBOSoRQTIWjM4bk0cDWK3CqKM"
        "09VUP0bNHFWmcNsSOoeTdZ+n0qA=",
        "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"
        "nUr90aGdmUN3P7Da",
        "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",
    )
)
_MAX_CHAIN_DEPTH = 8
_MAX_CHAIN_CERTIFICATES = 16
_SIGNATURE_HASHES = frozenset({"sha1", "sha256", "sha384", "sha512"})
_MAX_RSA_MODULUS_BITS = 4096
_MAX_RSA_EXPONENT_BITS = 32

_SHA1_BYTES = 20
_SHA256_BYTES = 32
_HASH_LENGTHS = frozenset({_SHA1_BYTES, _SHA256_BYTES})
_HASH_TEXT_LENGTHS = frozenset(2 * length for length in _HASH_LENGTHS)

_DER_SEQUENCE = 0x30
_DER_SET = 0x31
_DER_OCTET_STRING = 0x04
_DER_LONG_FORM = 0x80
_DER_LENGTH_MASK = 0x7F


@dataclass(frozen=True, slots=True)
class Signature:
    """Who signed a file, and whether a signature on it fails to verify."""

    signer: str = ""
    invalid: bool = False


def _iter_der(der: bytes) -> Iterator[tuple[int, bytes]]:
    """Yield (tag, body) for each DER element, stopping at a malformed one."""
    offset = 0
    while offset < len(der):
        tag = der[offset]
        cursor = offset + 1
        if cursor >= len(der):
            return
        length = der[cursor]
        cursor += 1
        if length & _DER_LONG_FORM:
            count = length & _DER_LENGTH_MASK
            if count == 0 or cursor + count > len(der):
                return
            length = int.from_bytes(der[cursor : cursor + count], "big")
            cursor += count
        if cursor + length > len(der):
            return
        yield tag, der[cursor : cursor + length]
        offset = cursor + length


def _sequences(der: bytes) -> Iterator[bytes]:
    """Yield the body of each SEQUENCE among a run of DER elements."""
    return (body for tag, body in _iter_der(der) if tag == _DER_SEQUENCE)


def _member_hash(trusted_subject: bytes) -> bytes | None:
    """Return the hash a trusted subject's identifier holds, raw or as UTF-16 hex."""
    tag, identifier = next(_iter_der(trusted_subject), (None, b""))
    if tag != _DER_OCTET_STRING:
        return None
    if len(identifier) in _HASH_LENGTHS:
        return identifier
    digits = identifier.decode("utf-16-le", errors="replace").removesuffix("\x00")
    if len(digits) in _HASH_TEXT_LENGTHS and all(
        digit in "0123456789ABCDEF" for digit in digits
    ):
        return bytes.fromhex(digits)
    return None


def _subject_hashes(subject_list: bytes) -> list[bytes]:
    """Return the member hash of each trusted subject in a trust list's subject list."""
    member_hashes = (_member_hash(subject) for subject in _sequences(subject_list))
    return [member_hash for member_hash in member_hashes if member_hash is not None]


def _trust_list_hashes(trust_list: bytes) -> list[bytes]:
    """Return the member hashes of a trust list, from its SEQUENCE holding the most."""
    return max(map(_subject_hashes, _sequences(trust_list)), key=len, default=[])


def _rsa_signature_holds(
    public_key: keys.PublicKeyInfo, hash_name: str, message: bytes, signature: bytes
) -> bool:
    """Report whether an RSA PKCS#1 v1.5 signature of a message verifies under a key."""
    try:
        if public_key.algorithm != "rsa" or hash_name not in _SIGNATURE_HASHES:
            return False
        numbers = public_key["public_key"].parsed
        modulus = numbers["modulus"].native
        exponent = numbers["public_exponent"].native
    except ValueError:
        return False
    if not (
        0 < modulus < 1 << _MAX_RSA_MODULUS_BITS
        and 0 < exponent < 1 << _MAX_RSA_EXPONENT_BITS
    ):
        return False
    size = (modulus.bit_length() + 7) // 8
    value = int.from_bytes(signature, "big")
    if len(signature) != size or value >= modulus:
        return False
    block = pow(value, exponent, modulus).to_bytes(size, "big")
    digest = hashlib.new(hash_name, message).digest()
    return any(
        block == b"\x00\x01" + b"\xff" * (size - len(info) - 3) + b"\x00" + info
        for info in (
            algos.DigestInfo({"digest_algorithm": algorithm, "digest": digest}).dump()
            for algorithm in (
                {"algorithm": hash_name, "parameters": core.Null()},
                {"algorithm": hash_name},
            )
        )
    )


def _issued_by(certificate: x509.Certificate, issuer: x509.Certificate) -> bool:
    """Report whether a certificate names an issuer whose key signed it."""
    algorithm = certificate["signature_algorithm"]
    try:
        return (
            certificate.issuer == issuer.subject
            and algorithm.signature_algo == "rsassa_pkcs1v15"
            and _rsa_signature_holds(
                issuer.public_key,
                algorithm.hash_algo,
                certificate["tbs_certificate"].dump(),
                certificate["signature_value"].native,
            )
        )
    except ValueError:
        logger.debug("Certificate signature unreadable", exc_info=True)
        return False


def _chains_to_microsoft_root(
    signer: x509.Certificate, certificates: list[x509.Certificate]
) -> bool:
    """Report whether a signer chains through CA certificates to a Microsoft root."""
    if len(certificates) > _MAX_CHAIN_CERTIFICATES:
        return False
    untried = [cert for cert in certificates if cert.ca]
    current = signer
    for _ in range(_MAX_CHAIN_DEPTH):
        if any(_issued_by(current, root) for root in _MICROSOFT_ROOTS):
            return True
        issuer = next((cert for cert in untried if _issued_by(current, cert)), None)
        if issuer is None:
            return False
        untried.remove(issuer)
        current = issuer
    return False


def _claims_microsoft(name: str) -> bool:
    """Report whether a signer name claims Microsoft or its .NET brand."""
    folded = name.casefold()
    return "microsoft" in folded or ".net" in folded


def _names_certificate(
    signer_id: cms.SignerIdentifier, certificate: x509.Certificate
) -> bool:
    """Report whether a SignerInfo identifier names a certificate that parses."""
    try:
        if signer_id.name == "subject_key_identifier":
            return bool(certificate.key_identifier == signer_id.native)
        issuer_and_serial = signer_id.chosen
        return bool(
            certificate.issuer.dump() == issuer_and_serial["issuer"].dump()
            and certificate.serial_number == issuer_and_serial["serial_number"].native
        )
    except ValueError:
        logger.debug("Catalog certificate unreadable", exc_info=True)
        return False


def _signer_info_holds(
    signer_info: cms.SignerInfo, certificate: x509.Certificate, content: bytes
) -> bool:
    """Report whether a SignerInfo's signed attributes digest and sign the content."""
    try:
        hash_name = signer_info["digest_algorithm"]["algorithm"].native
        attributes = signer_info["signed_attrs"]
        if hash_name not in _SIGNATURE_HASHES or isinstance(attributes, core.Void):
            return False
        stated_digests = [
            digest.native
            for attribute in attributes
            if attribute["type"].native == "message_digest"
            for digest in attribute["values"]
        ]
        return (
            stated_digests == [hashlib.new(hash_name, content).digest()]
            and signer_info["signature_algorithm"].signature_algo == "rsassa_pkcs1v15"
            and _rsa_signature_holds(
                certificate.public_key,
                hash_name,
                bytes([_DER_SET]) + attributes.dump()[1:],
                signer_info["signature"].native,
            )
        )
    except ValueError:
        logger.debug("Catalog signature unreadable", exc_info=True)
        return False


def _alternative_email(certificate: x509.Certificate) -> str:
    """Return the first e-mail address among a certificate's alternative names."""
    for alternative_name in certificate.subject_alt_name_value or ():
        if alternative_name.name == "rfc822_name":
            address: str = alternative_name.native
            return address
    return ""


def _shown_name(certificate: x509.Certificate) -> str:
    """Return the name Windows shows: last CN, OU, O, email, last RDN, SAN email."""
    attributes = [
        attribute
        for relative_name in reversed(certificate.subject.chosen)
        for attribute in relative_name
    ]
    if not attributes:
        return _alternative_email(certificate)
    shown = next(
        (
            attribute
            for kind in (
                "common_name",
                "organizational_unit_name",
                "organization_name",
                "email_address",
            )
            for attribute in attributes
            if attribute["type"].native == kind
        ),
        attributes[0],
    )
    name = shown["value"].native
    return name if isinstance(name, str) else ""


def _signing_certificate(
    signer_info: cms.SignerInfo, certificates: list[x509.Certificate]
) -> x509.Certificate | None:
    """Return the certificate a SignerInfo names among a catalog's certificates."""
    return next(
        (cert for cert in certificates if _names_certificate(signer_info["sid"], cert)),
        None,
    )


def _parse_catalog(catalog: bytes) -> tuple[str, list[bytes]]:
    """Return a catalog's signer and hashes, empty when broken or unproven Microsoft."""
    try:
        signed_data = cms.ContentInfo.load(catalog)["content"]
        signer_info = next(iter(signed_data["signer_infos"]), None)
        if signer_info is None:
            return "", []
        certificates = [
            choice.chosen
            for choice in signed_data["certificates"]
            if choice.name == "certificate"
        ]
        certificate = _signing_certificate(signer_info, certificates)
        if certificate is None:
            return "", []
        trust_list = signed_data["encap_content_info"]["content"].contents
        signer = _shown_name(certificate)
        if _claims_microsoft(signer) and not (
            _signer_info_holds(signer_info, certificate, trust_list)
            and _chains_to_microsoft_root(certificate, certificates)
        ):
            return "", []
        return signer, _trust_list_hashes(trust_list)
    except Exception:
        logger.debug("Catalog parse failed", exc_info=True)
        return "", []


def _certificate_name(pe: lief.PE.Binary) -> str:
    """Return a file's signer certificate name; a Microsoft one needs a pinned chain."""
    signature = pe.signatures[0]
    signer = signature.signers[0].cert
    if signer is None:
        return ""
    certificate = x509.Certificate.load(signer.raw)
    name = _shown_name(certificate)
    if _claims_microsoft(name):
        chain = [x509.Certificate.load(cert.raw) for cert in signature.certificates]
        if not _chains_to_microsoft_root(certificate, chain):
            return ""
    return name


class SignerExtractor:
    """Name who signed an image file, from its verified signature or a catalog."""

    def __init__(self, filesystem: WindowsImage) -> None:
        self._filesystem = filesystem

    def extract(self, windows_path: str) -> Signature:
        """Return who signed an image file, by its verified signature or a catalog."""
        host_path = self._filesystem.resolve_file(windows_path)
        if host_path is None:
            return Signature()
        file_path = io_path(host_path)
        try:
            if file_path.stat().st_size > _MAX_PE_BYTES:
                logger.warning(
                    "Signature of %s left unread: the file exceeds %d bytes",
                    host_path,
                    _MAX_PE_BYTES,
                )
                return Signature()
            with file_path.open("rb") as executable:
                pe = lief.PE.parse(executable)
            return Signature() if pe is None else self._signature_of(pe)
        except Exception:
            logger.debug("Signer extraction failed for %s", host_path, exc_info=True)
            return Signature()

    def _signature_of(self, pe: lief.PE.Binary) -> Signature:
        """Name a parsed file's signer by a catalog, else by its signing certificate."""
        if not pe.signatures:
            return Signature(self._catalog_signer(pe))
        verification = pe.verify_signature(
            lief.PE.Signature.VERIFICATION_CHECKS.SKIP_CERT_TIME
        )
        if verification != lief.PE.Signature.VERIFICATION_FLAGS.OK:
            return Signature(invalid=True)
        return Signature(self._catalog_signer(pe) or _certificate_name(pe))

    def _catalog_signer(self, pe: lief.PE.Binary) -> str:
        """Return the signer a catalog names for either authentihash, SHA-256 first."""
        for authentihash in (pe.authentihash_sha256, pe.authentihash_sha1):
            signer = self._signer_index.get(bytes(authentihash), "")
            if signer:
                return signer
        return ""

    @functools.cached_property
    def _signer_index(self) -> dict[bytes, str]:
        """Map each hash the image's catalogs list to its signer, the first by name."""
        catalog_directory = self._filesystem.resolve(_CATROOT_DIRECTORY)
        if catalog_directory is None:
            return {}
        catalogs = [
            path
            for path in self._filesystem.files(catalog_directory)
            if path.name.lower().endswith(".cat")
        ]
        if not catalogs:
            return {}
        logger.info("Building signer index from %d catalogs ...", len(catalogs))
        index: dict[bytes, str] = {}
        for path in catalogs:
            try:
                catalog = read_bounded(path, _MAX_CATALOG_BYTES)
            except (OSError, ValueError):
                logger.debug("Catalog unreadable: %s", path, exc_info=True)
                continue
            signer, hashes = _parse_catalog(catalog)
            if signer:
                for member_hash in hashes:
                    index.setdefault(member_hash, signer)
        logger.info("Signer index contains %d hashes", len(index))
        return index
