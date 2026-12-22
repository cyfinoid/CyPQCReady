"""Deterministic helpers shared across emitters.

fnv1a32 is implemented identically in console/js/core.js (see there for the
JS version); parity tests assert byte-identical output. UUIDs derived from
it are format-compliant deterministic pseudo-UUIDs (version/variant nibbles
set to 5/8) — suitable for CycloneDX serialNumber stability across runs on
identical inputs, not for uniqueness guarantees.
"""

from __future__ import annotations

import re
import unicodedata

_FNV_OFFSET = 0x811C9DC5
_FNV_PRIME = 0x01000193


def fnv1a32(text: str) -> str:
    """32-bit FNV-1a hash, hex-encoded. Mirrored in console/js/core.js."""
    h = _FNV_OFFSET
    for b in text.encode("utf-8"):
        h ^= b
        h = (h * _FNV_PRIME) & 0xFFFFFFFF
    return f"{h:08x}"


def uuid_from_hash(hex32: str) -> str:
    """Deterministic format-compliant UUID from an 8-hex-char hash."""
    h32 = (hex32 * 4)[:32]
    variant_nibble = (int(h32[16], 16) & 0x3) | 0x8
    return (
        f"{h32[0:8]}-{h32[8:12]}-5{h32[13:16]}-"
        f"{variant_nibble:x}{h32[17:20]}-{h32[20:32]}"
    )


def slugify(text: str) -> str:
    """Lowercase, ASCII, [a-z0-9-] slug for bom-refs and SPDX ids."""
    text = unicodedata.normalize("NFKD", text)
    text = text.encode("ascii", "ignore").decode("ascii")
    text = re.sub(r"[^A-Za-z0-9]+", "-", text).strip("-").lower()
    return text or "asset"


def truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def rel_posix(path: str) -> str:
    return path.replace("\\", "/")


UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
