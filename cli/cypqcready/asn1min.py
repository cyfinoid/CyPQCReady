"""Minimal X.509/PEM reading with a hand-rolled DER walk (stdlib-only).

CERT-In Table 9 requires certificate elements (subject, issuer, validity,
signature algorithm, subject public key) and key elements (size) that the
regex scanner cannot see. Adding a real crypto/ASN.1 dependency would break
the package's stdlib-only contract, so this module implements just enough
DER to read the fields the CBOM needs, and deliberately fails closed:
anything it cannot parse returns None and the emitters simply omit the
fields (documented as a limitation, never fabricated).

Scope (on purpose):
- PEM CERTIFICATE blocks (X.509 v3), PEM PRIVATE KEY (PKCS#8, unencrypted),
  PEM RSA PRIVATE KEY (PKCS#1), PEM EC PRIVATE KEY (RFC 5915).
- Encrypted PEM keys ("ENCRYPTED PRIVATE KEY", legacy "Proc-Type:" headers)
  are recognized and reported as encrypted, not parsed.

console/js/core.js mirrors this module function-for-function; parity tests
assert both implementations produce identical fields for the same inputs.
"""

from __future__ import annotations

import base64
import re

# ---------------------------------------------------------------- DER walk

# Universal tags we need.
TAG_INTEGER = 0x02
TAG_BIT_STRING = 0x03
TAG_OCTET_STRING = 0x04
TAG_OID = 0x06
TAG_UTF8 = 0x0C
TAG_PRINTABLE = 0x13
TAG_IA5 = 0x16
TAG_UTC = 0x17
TAG_GENERALIZED = 0x18
TAG_SEQUENCE = 0x30
TAG_SET = 0x31

_STRING_TAGS = {TAG_UTF8, TAG_PRINTABLE, TAG_IA5, TAG_UTC, TAG_GENERALIZED}


class DerError(ValueError):
    """Raised when bytes are not the DER this module understands."""


def _read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """Return (tag, content, next_offset) for the TLV at data[offset:]."""
    if offset + 2 > len(data):
        raise DerError("truncated TLV header")
    tag = data[offset]
    first = data[offset + 1]
    pos = offset + 2
    if first & 0x80:
        n = first & 0x7F
        if n == 0 or n > 4 or pos + n > len(data):
            raise DerError("unsupported DER length")
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    else:
        length = first
    end = pos + length
    if end > len(data):
        raise DerError("truncated TLV content")
    return tag, data[pos:end], end


def _iter_sequence(content: bytes) -> list[tuple[int, bytes]]:
    """All top-level TLVs of a SEQUENCE/SET body, as (tag, content)."""
    out = []
    pos = 0
    while pos < len(content):
        tag, body, pos = _read_tlv(content, pos)
        out.append((tag, body))
    return out


def decode_oid(content: bytes) -> str:
    """Decode an OBJECT IDENTIFIER's content bytes to dotted notation."""
    if not content:
        raise DerError("empty OID")
    # First byte encodes the first two arcs: X*40+Y (X<2 in practice).
    first = content[0]
    arcs = [first // 40 if first < 80 else 2, first % 40 if first < 80 else first - 80]
    value = 0
    seen = False
    for byte in content[1:]:
        value = (value << 7) | (byte & 0x7F)
        seen = True
        if not byte & 0x80:
            arcs.append(value)
            value = 0
            seen = False
    if seen:  # trailing continuation nibble
        raise DerError("truncated OID arc")
    return ".".join(str(a) for a in arcs)


def _decode_string(tag: int, content: bytes) -> str:
    encoding = "utf-8" if tag == TAG_UTF8 else "latin-1"
    try:
        return content.decode(encoding)
    except (UnicodeDecodeError, ValueError):
        return content.decode("latin-1", errors="replace")


def _decode_time(tag: int, content: bytes) -> str:
    """UTCTime/GeneralizedTime -> RFC-3339 'YYYY-MM-DDTHH:MM:SSZ'."""
    text = content.decode("ascii", errors="replace")
    digits = re.match(r"^(\d+)", text)
    if not digits:
        raise DerError("malformed time")
    if tag == TAG_UTC:
        # Two-digit year per RFC 5280: 00-49 => 20xx, 50-99 => 19xx.
        yy = digits.group(1)
        year = int(yy[:2])
        year += 2000 if year < 50 else 1900
        rest = yy[2:]
    elif tag == TAG_GENERALIZED:
        rest = digits.group(1)[4:]
        year = int(digits.group(1)[:4])
    else:
        raise DerError("not a time tag")
    if len(rest) < 10:
        raise DerError("short time body")
    month, day, hour, minute = (int(rest[i:i + 2]) for i in range(0, 8, 2))
    seconds = int(rest[8:10])
    if not (1 <= month <= 12 and 1 <= day <= 31 and hour <= 24
            and minute <= 59 and seconds <= 60):
        raise DerError("time out of range")
    return f"{year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{seconds:02d}Z"


# ------------------------------------------------------- known OID labels
# Only the OIDs that appear in normal TLS certificates / keys; anything
# else is reported as its dotted OID string (never guessed).

_OID_NAMES = {
    "1.2.840.113549.1.1.1": "rsaEncryption",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.10": "rsassaPss",
    "1.2.840.10045.2.1": "id-ecPublicKey",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
    "1.3.132.0.10": "secp256k1",
}

# Distinguished-name component OIDs (RFC 4514 short names).
_DN_NAMES = {
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "2.5.4.12": "title",
    "1.2.840.113549.1.9.1": "emailAddress",
}

_EC_BITS = {"P-256": 256, "secp256k1": 256, "P-384": 384, "P-521": 521}


def oid_name(oid: str) -> str:
    """Registry label for an OID, or the dotted OID itself (never guessed)."""
    return _OID_NAMES.get(oid, oid)


def _dn_name(content: bytes) -> str:
    """One RDN SET -> 'CN=example' (raw value, DER order preserved)."""
    for tag, seq in _iter_sequence(content):
        if tag != TAG_SEQUENCE:
            continue
        parts = _iter_sequence(seq)
        if len(parts) == 2 and parts[0][0] == TAG_OID:
            oid = decode_oid(parts[0][1])
            label = _DN_NAMES.get(oid, oid)
            value = _decode_string(parts[1][0], parts[1][1]) \
                if parts[1][0] in _STRING_TAGS else "<binary>"
            return f"{label}={value}"
    raise DerError("malformed RDN")


def _dn(content: bytes) -> str:
    """Name (SEQUENCE of RDN SETs) -> 'CN=a, O=b' joined in DER order."""
    rdns = [_dn_name(set_body) for tag, set_body in _iter_sequence(content)
            if tag == TAG_SET]
    if not rdns:
        raise DerError("empty name")
    return ", ".join(rdns)


def _bits_from_rsa_public_key(bitstring: bytes) -> int:
    """RSA modulus bit length from the RSAPublicKey DER inside a BIT STRING."""
    body = bitstring[1:] if bitstring and bitstring[0] == 0 else bitstring
    tag, seq, _ = _read_tlv(body, 0)
    if tag != TAG_SEQUENCE:
        raise DerError("RSAPublicKey must be a SEQUENCE")
    ints = [c for t, c in _iter_sequence(seq) if t == TAG_INTEGER]
    if not ints:
        raise DerError("RSAPublicKey without modulus")
    modulus = ints[0]
    stripped = modulus.lstrip(b"\x00")
    if not stripped:
        raise DerError("zero modulus")
    return (len(stripped) - 1) * 8 + stripped[0].bit_length()


def _spki(content: bytes) -> dict:
    """SubjectPublicKeyInfo -> {algorithm, keyBits}."""
    parts = _iter_sequence(content)
    if len(parts) != 2 or parts[0][0] != TAG_SEQUENCE:
        raise DerError("malformed SPKI")
    alg_parts = _iter_sequence(parts[0][1])
    if not alg_parts or alg_parts[0][0] != TAG_OID:
        raise DerError("SPKI without algorithm OID")
    alg_oid = decode_oid(alg_parts[0][1])
    alg = oid_name(alg_oid)
    if alg_oid == "1.2.840.113549.1.1.1":  # rsaEncryption
        return {"algorithm": alg,
                "keyBits": _bits_from_rsa_public_key(parts[1][1])}
    if alg_oid == "1.2.840.10045.2.1":  # id-ecPublicKey: params = curve OID
        if len(alg_parts) > 1 and alg_parts[1][0] == TAG_OID:
            curve = oid_name(decode_oid(alg_parts[1][1]))
            return {"algorithm": curve,
                    "keyBits": _EC_BITS.get(curve)}
        return {"algorithm": alg, "keyBits": None}
    if alg in ("Ed25519", "Ed448"):
        return {"algorithm": alg, "keyBits": 256 if alg == "Ed25519" else 448}
    return {"algorithm": alg, "keyBits": None}


def _parse_tbs(tbs: bytes) -> dict:
    """tbsCertificate -> the Table 9 certificate fields."""
    fields = _iter_sequence(tbs)
    out: dict = {}
    idx = 0
    # [0] EXPLICIT version INTEGER (optional).
    if fields and fields[idx][0] == 0xA0:
        idx += 1
    # serialNumber
    if idx < len(fields) and fields[idx][0] == TAG_INTEGER:
        idx += 1
    # signature AlgorithmIdentifier
    if idx < len(fields) and fields[idx][0] == TAG_SEQUENCE:
        sig_parts = _iter_sequence(fields[idx][1])
        if sig_parts and sig_parts[0][0] == TAG_OID:
            sig_oid = decode_oid(sig_parts[0][1])
            out["signatureAlgorithm"] = oid_name(sig_oid)
            out["signatureAlgorithmOid"] = sig_oid
        idx += 1
    # issuer Name
    if idx < len(fields) and fields[idx][0] == TAG_SEQUENCE:
        out["issuer"] = _dn(fields[idx][1])
        idx += 1
    # validity SEQUENCE { notBefore, notAfter }
    if idx < len(fields) and fields[idx][0] == TAG_SEQUENCE:
        times = _iter_sequence(fields[idx][1])
        if len(times) == 2:
            out["notValidBefore"] = _decode_time(*times[0])
            out["notValidAfter"] = _decode_time(*times[1])
        idx += 1
    # subject Name
    if idx < len(fields) and fields[idx][0] == TAG_SEQUENCE:
        out["subject"] = _dn(fields[idx][1])
        idx += 1
    # subjectPublicKeyInfo
    if idx < len(fields) and fields[idx][0] == TAG_SEQUENCE:
        out.update(_spki(fields[idx][1]))
    return out


def parse_certificate_der(data: bytes) -> dict | None:
    """Certificate DER bytes -> Table 9 fields, or None when not parseable."""
    try:
        tag, body, _ = _read_tlv(data, 0)
        if tag != TAG_SEQUENCE:
            return None
        parts = _iter_sequence(body)
        if not parts or parts[0][0] != TAG_SEQUENCE:
            return None
        fields = _parse_tbs(parts[0][1])
        return fields or None
    except DerError:
        return None


_PEM_BLOCK = re.compile(
    r"-----BEGIN (?P<label>[A-Z0-9 ]+)-----(?P<body>.*?)-----END (?P=label)-----",
    re.DOTALL,
)


def pem_blocks(text: str) -> list[tuple[str, str]]:
    """(label, base64 body) for every PEM block in text, in order."""
    out = []
    for m in _PEM_BLOCK.finditer(text):
        label = m.group("label")
        body = re.sub(r"\s+", "", m.group("body"))
        if body:
            out.append((label, body))
    return out


def _b64(body: str) -> bytes | None:
    try:
        return base64.b64decode(body, validate=True)
    except (base64.binascii.Error, ValueError):
        return None


def parse_certificate_pem(text: str) -> dict | None:
    """First parseable CERTIFICATE block in text -> fields, else None."""
    for label, body in pem_blocks(text):
        if label != "CERTIFICATE":
            continue
        der = _b64(body)
        if der is None:
            continue
        fields = parse_certificate_der(der)
        if fields:
            return fields
    return None


def _key_bits_from_pkcs1(seq: bytes) -> dict:
    ints = [c for t, c in _iter_sequence(seq) if t == TAG_INTEGER]
    if len(ints) < 2:
        raise DerError("PKCS#1 RSA key without modulus")
    modulus = ints[1].lstrip(b"\x00")  # ints[0] is the version
    if not modulus:
        raise DerError("zero modulus")
    return {"algorithm": "rsaEncryption",
            "keyBits": (len(modulus) - 1) * 8 + modulus[0].bit_length()}


def _key_bits_from_ec(seq: bytes) -> dict:
    parts = _iter_sequence(seq)
    curve = None
    for tag, body in parts:
        if tag == 0xA0:  # [0] parameters = curve OID
            tag2, oid_body, _ = _read_tlv(body, 0)
            if tag2 == TAG_OID:
                curve = oid_name(decode_oid(oid_body))
    return {"algorithm": curve or "id-ecPublicKey",
            "keyBits": _EC_BITS.get(curve) if curve else None}


def parse_private_key_pem(text: str) -> dict | None:
    """First parseable private-key block -> {algorithm, keyBits, encrypted}.

    Encrypted keys are reported (encrypted=true) without parsing; anything
    else that cannot be read returns None (never fabricated).
    """
    for label, body in pem_blocks(text):
        if "ENCRYPTED" in label or label.startswith("EC PRIVATE KEY ENCRYPTED"):
            return {"encrypted": True}
        der = _b64(body)
        if der is None:
            continue
        try:
            if label == "PRIVATE KEY":  # PKCS#8
                tag, seq, _ = _read_tlv(der, 0)
                if tag != TAG_SEQUENCE:
                    continue
                parts = _iter_sequence(seq)
                # version INTEGER, algorithm SEQUENCE, key OCTET STRING
                if len(parts) < 3 or parts[0][0] != TAG_INTEGER \
                        or parts[1][0] != TAG_SEQUENCE:
                    continue
                alg_parts = _iter_sequence(parts[1][1])
                if not alg_parts or alg_parts[0][0] != TAG_OID:
                    continue
                alg_oid = decode_oid(alg_parts[0][1])
                if alg_oid == "1.2.840.113549.1.1.1":
                    inner_tag, inner, _ = _read_tlv(parts[2][1], 0)
                    if inner_tag != TAG_SEQUENCE:
                        continue
                    out = _key_bits_from_pkcs1(inner)
                    out["encrypted"] = False
                    return out
                if alg_oid == "1.2.840.10045.2.1":
                    # RFC 5959: the curve lives in the outer
                    # AlgorithmIdentifier parameters; fall back to the
                    # RFC 5915 inner structure when absent.
                    curve = None
                    if len(alg_parts) > 1 and alg_parts[1][0] == TAG_OID:
                        curve = oid_name(decode_oid(alg_parts[1][1]))
                    if curve:
                        out = {"algorithm": curve,
                               "keyBits": _EC_BITS.get(curve),
                               "encrypted": False}
                        return out
                    inner_tag, inner, _ = _read_tlv(parts[2][1], 0)
                    if inner_tag != TAG_SEQUENCE:
                        continue
                    out = _key_bits_from_ec(inner)
                    out["encrypted"] = False
                    return out
                out = {"algorithm": oid_name(alg_oid), "keyBits": None,
                       "encrypted": False}
                return out
            if label == "RSA PRIVATE KEY":  # PKCS#1
                tag, seq, _ = _read_tlv(der, 0)
                if tag != TAG_SEQUENCE:
                    continue
                out = _key_bits_from_pkcs1(seq)
                out["encrypted"] = False
                return out
            if label == "EC PRIVATE KEY":  # RFC 5915
                tag, seq, _ = _read_tlv(der, 0)
                if tag != TAG_SEQUENCE:
                    continue
                out = _key_bits_from_ec(seq)
                out["encrypted"] = False
                return out
        except DerError:
            continue
    return None


# ------------------------------------------------- line-scoped lookup
# The scanner reports findings per line; a PEM block is multi-line. These
# helpers map a finding's line number to *its* block so multi-block files
# attach the right fields to the right finding. Mirrored in core.js.

_KEY_LABELS = {"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"}


def _block_line_span(text: str, start: int, end: int) -> tuple[int, int]:
    first_line = text.count("\n", 0, start) + 1
    last_line = first_line + text.count("\n", start, end)
    return first_line, last_line


def cert_fields_for_line(text: str, line_no: int) -> dict | None:
    """Table 9 certificate fields of the PEM block containing line_no."""
    for m in _PEM_BLOCK.finditer(text):
        if m.group("label") != "CERTIFICATE":
            continue
        first, last = _block_line_span(text, m.start(), m.end())
        if first <= line_no <= last:
            der = _b64(re.sub(r"\s+", "", m.group("body")))
            return parse_certificate_der(der) if der else None
    return None


def key_fields_for_line(text: str, line_no: int) -> dict | None:
    """Key fields (algorithm/keyBits/encrypted) of the PEM block at line_no."""
    for m in _PEM_BLOCK.finditer(text):
        label = m.group("label")
        first, last = _block_line_span(text, m.start(), m.end())
        if not (first <= line_no <= last):
            continue
        if "ENCRYPTED" in label:
            return {"encrypted": True}
        if label not in _KEY_LABELS:
            continue
        der = _b64(re.sub(r"\s+", "", m.group("body")))
        if der is None:
            return None
        block = (f"-----BEGIN {label}-----\n"
                 + m.group("body").strip("\n")
                 + f"\n-----END {label}-----")
        return parse_private_key_pem(block)
    return None
