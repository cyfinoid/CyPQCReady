"""Scan engine: rule matching, classification, readiness scoring, roadmap.

This module is the canonical implementation. console/js/core.js mirrors it
function-for-function; parity tests (tests/e2e) assert both engines produce
identical inventories for the same corpus and timestamp.
"""

from __future__ import annotations

import datetime as _dt
import os
import re
from pathlib import Path

from . import INVENTORY_SCHEMA, TOOL_NAME, __version__
from . import asn1min
from . import pact as _pact
from .util import fnv1a32, truncate, uuid_from_hash

SEVERITY_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

# Canonical TLS protocol labels (CERT-In Table 9 protocols: Version).
_TLS_VERSION_CANON = {
    "sslv2": "SSLv2", "sslv3": "SSLv3",
    "tlsv1": "TLS 1.0", "tlsv1.0": "TLS 1.0",
    "tlsv1.1": "TLS 1.1", "tlsv1.2": "TLS 1.2", "tlsv1.3": "TLS 1.3",
}
_TLS_VERSION_RE = re.compile(r"\b(SSLv[23]|TLSv1(?:\.[0-3])?)\b", re.IGNORECASE)


def tls_versions_in(text: str) -> list[str]:
    """Sorted unique canonical TLS/SSL protocol labels mentioned in text."""
    found = set()
    for m in _TLS_VERSION_RE.finditer(text or ""):
        canon = _TLS_VERSION_CANON.get(m.group(1).lower())
        if canon:
            found.add(canon)
    return sorted(found)

PSEUDO_ASSET_NAMES = {
    "@certificate": "X.509 certificates (PEM)",
    "@private-key": "Private key material",
    "@keystore": "Key stores",
    "@tls-config": "TLS protocol / cipher configuration",
    "@material": "Other cryptographic material",
}

# Per-phase urgency defaults (plan Phase C): urgency derives from the
# phase's protection role, overridable per phase via programme timing.
# Quantum-threat dates are approved planning assumptions, not predictions.
ROADMAP_URGENCY = {
    0: "low",
    1: "critical",
    2: "high",
    3: "high",
    4: "medium",
}

ROADMAP = [
    {
        "phase": 0,
        "title": "Phase 0 — Discovery & inventory",
        "deadline": "continuous",
        "deadlineDate": None,
        "summary": (
            "Maintain a complete crypto inventory (this scan, CBOM export, "
            "CI gate). Inventory is the prerequisite for every deadline below."
        ),
    },
    {
        "phase": 1,
        "title": "Phase 1 — Critical cleanup (immediately)",
        "deadline": "now; SHA-1 and 112-bit symmetric (TDEA) disallowed by 2030 (IR 8547)",
        "deadlineDate": None,
        "summary": (
            "Remove classically broken / deprecated primitives (MD5, SHA-1, "
            "DES/3DES, RC4, export suites, ECB mode, legacy TLS). These are "
            "broken regardless of quantum risk and block later PQ work."
        ),
    },
    {
        "phase": 2,
        "title": "Phase 2 — Quantum-safe key establishment",
        "deadline": "2030-12-31 for federal high-value assets (EO 14412 / OMB M-26-15); deprecation for everyone after 2030",
        "deadlineDate": "2030-12-31",
        "summary": (
            "Replace RSA/DH/ECDH key establishment with ML-KEM-768 (hybrid "
            "X25519MLKEM768 during transition). 'Harvest now, decrypt later' "
            "makes confidentiality the first deadline."
        ),
    },
    {
        "phase": 3,
        "title": "Phase 3 — Quantum-safe signatures",
        "deadline": "2031-12-31 for federal high-value assets; disallowed after 2035 (IR 8547)",
        "deadlineDate": "2031-12-31",
        "summary": (
            "Migrate RSA/ECDSA/EdDSA/DSA signatures to ML-DSA-65 (default), "
            "ML-DSA-87 or SLH-DSA (high assurance / long-lived). Plan PKI "
            "re-issuance chains now — they are the slowest path."
        ),
    },
    {
        "phase": 4,
        "title": "Phase 4 — Symmetric hardening & decommission",
        "deadline": "by 2035",
        "deadlineDate": "2035-12-31",
        "summary": (
            "Move long-lived confidentiality to AES-256 (category 5), keep "
            "SHA-384/512 for new designs, and decommission all classical "
            "public-key material before the 2035 disallowance."
        ),
    },
]


# Evidence record (plan Phase E): every scan carries a formal, dated
# evidence record — method, coverage, limitations — so consumers can judge
# what the findings establish. The strings are mirrored byte-for-byte in
# console/js/core.js. PACT Core's philosophy applies: omitted facts mean
# unknown, never absent, safe or passed.
EVIDENCE_METHOD_STATIC = ("static analysis (regex rules over source and "
                          "configuration files)")
EVIDENCE_METHOD_SEMGREP = "semgrep import (higher-precision rules)"
EVIDENCE_LIMITATIONS = [
    ("Static analysis finds usage in code and configuration, not runtime "
     "negotiation; negotiated outcomes require network monitoring "
     "(e.g. CryptoMon)."),
    ("Regex detection has inherent false positives and negatives; the "
     "semgrep mode offers higher precision on supported languages."),
    ("Files skipped by extension or size remain unexamined; omitted "
     "facts mean unknown, never absent, safe or passed."),
    ("Evidence relates to the state examined at collection time; "
     "component, configuration or provider changes can invalidate "
     "earlier findings."),
]


class Engine:
    """Rule-driven scan engine over an algorithm registry."""

    def __init__(self, registry: dict, rules: dict, vulndb: dict | None = None):
        self.registry = registry
        self.rules = rules
        self.vulndb = vulndb or {"entries": []}
        self._vuln_suite_res: dict = {}
        self.algorithms = {a["id"]: a for a in registry["algorithms"]}
        # Alias keys are normalized the same way as lookup text (strip
        # [-_ ], lowercase) so "hmac-sha1" and "hmacsha1" behave alike.
        self.aliases = {}
        for key, target in sorted(registry.get("aliases", {}).items()):
            if target:
                norm = re.sub(r"[-_ ]+", "", key.lower())
                self.aliases.setdefault(norm, target)
        self.alias_keys = sorted(self.aliases, key=len, reverse=True)
        self.rules_by_id = {r["id"]: r for r in rules["rules"]}
        self._compiled: dict[str, list] = {}
        self._kinds: dict[str, str] = {}
        for kind, exts in rules["meta"]["fileKinds"].items():
            for e in exts:
                self._kinds[e.lower()] = kind
        self._file_names: dict[str, str] = {
            name.lower(): kind
            for name, kind in rules["meta"].get("fileNames", {}).items()
        }
        # Normalized cipher-token tables: strip non-alphanumerics so
        # TLS_RSA_WITH_AES_256_GCM_SHA384's "AES_256_GCM" matches the
        # "AES256-GCM" table key (underscore/dash variance across stacks).
        self._enc_norm = {
            re.sub(r"[^A-Z0-9]", "", k): v
            for k, v in self.registry.get("cipherSuiteTokens", {}).get("enc", {}).items()
        }
        self._mac_norm = {
            re.sub(r"[^A-Z0-9]", "", k): v
            for k, v in self.registry.get("cipherSuiteTokens", {}).get("mac", {}).items()
        }

    # ------------------------------------------------------------------ data

    def kind_for(self, ext: str) -> str | None:
        return self._kinds.get(ext.lower().lstrip("."))

    def kind_for_path(self, path: str) -> str | None:
        """Kind by exact filename first (sshd_config has no extension),
        then by extension."""
        name = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
        if name in self._file_names:
            return self._file_names[name]
        ext = name.rsplit(".", 1)[-1] if "." in name else ""
        return self.kind_for(ext)

    def rules_for_kind(self, kind: str) -> list[dict]:
        return [
            r for r in self.rules["rules"]
            if r["target"] == "any" or r["target"] == kind
        ]

    def entry(self, algorithm_id: str | None) -> dict | None:
        if not algorithm_id:
            return None
        return self.algorithms.get(algorithm_id)

    def resolve_alias(self, text: str) -> str | None:
        """Map free text to a registry algorithm id via aliases.

        Normalizes by removing [-_ ] and lowercasing, then longest-first
        substring match (so 'x25519mlkem768' beats 'mlkem768').
        """
        norm = re.sub(r"[-_ ]+", "", text.lower())
        for key in self.alias_keys:
            if key in norm:
                return self.aliases[key]
        return None

    def resolve_ecc(self, line: str) -> str:
        """Pick the most specific ECC registry id mentioned in a line."""
        low = line.lower()
        if "x448" in low:
            return "ECDH-X448"
        if "x25519" in low or "curve25519" in low:
            return "ECDH-X25519"
        if "ed448" in low:
            return "Ed448"
        if "ed25519" in low:
            return "Ed25519"
        if re.search(r"ecdh", low):
            base = "ECDH"
        else:
            base = "ECDSA"
        if re.search(r"p[-_]?521|secp521r1|nistp521", low):
            return f"{base}-P521"
        if re.search(r"p[-_]?384|secp384r1|nistp384", low):
            return f"{base}-P384"
        if re.search(r"p[-_]?224|secp224r1", low):
            return f"{base}-P224"
        if re.search(r"p[-_]?192|secp192r1|prime192v1", low):
            return f"{base}-P192"
        if re.search(r"p[-_]?256|secp256r1|prime256v1|nistp256|brainpool", low):
            return f"{base}-P256"
        return f"{base}-Generic"

    def classify(self, entry: dict | None) -> str:
        if entry is None:
            return "material"
        if entry.get("status") in ("broken", "disallowed"):
            return "classical-broken"
        if entry.get("deprecated") is True:
            return "classical-broken"
        if entry.get("pqc") and entry.get("hybrid"):
            return "hybrid"
        if entry.get("pqc"):
            return "quantum-ready"
        if entry.get("impact") == "shor":
            return "quantum-vulnerable"
        if entry.get("impact") == "grover":
            return "grover-weakened"
        return "acceptable"

    # -------------------------------------------------------------- matching

    def _patterns(self, rule: dict) -> list:
        cached = self._compiled.get(rule["id"])
        if cached is None:
            cached = []
            for p in rule["patterns"]:
                flags = re.IGNORECASE if p.get("ci") else 0
                if p.get("m"):
                    flags |= re.MULTILINE
                cached.append((re.compile(p["re"], flags), p.get("group")))
            self._compiled[rule["id"]] = cached
        return cached

    def _make_finding(self, rule: dict, file: str, line_no: int,
                      line: str, m: re.Match, group_hint: int | None) -> list[dict]:
        """Turn one rule hit into one or more findings."""
        captured = None
        if group_hint:
            try:
                captured = m.group(group_hint)
            except (IndexError, re.error):
                captured = None
        match_text = truncate(m.group(0).strip(), 160)

        if rule.get("analyzer"):
            entries = ANALYZERS[rule["analyzer"]](self, rule, captured, line, match_text)
        else:
            entries = [{}]

        findings = []
        for extra in entries:
            sev = extra.get("severity", rule["severity"])
            algorithm = extra.get("algorithm", rule.get("algorithm"))
            note = extra.get("note", "")

            if rule.get("algorithm") == "ECC":
                algorithm = self.resolve_ecc(line)
            if rule.get("category") in ("pq", "hybrid"):
                resolved = self.resolve_alias(line)
                if resolved:
                    algorithm = resolved

            bits = None
            if rule.get("extract") and rule.get("bitsVariants"):
                em = re.search(rule["extract"]["re"], line)
                if em:
                    bits = int(em.group(rule["extract"]["group"]))
                    algorithm = rule["bitsVariants"].get(str(bits), algorithm)
                if rule.get("escalate") and bits is not None \
                        and bits < rule["escalate"]["lt"]:
                    sev = rule["escalate"]["severity"]

            if rule["id"] == "CQR-PRIVATE-KEY" and "ENCRYPTED" in match_text:
                sev = "info"

            fid = f"{rule['id']}|{file}|{line_no}|{fnv1a32(match_text + note)}"
            finding = {
                "id": fid,
                "ruleId": rule["id"],
                "severity": sev,
                "category": rule.get("category", "other"),
                "label": rule["label"],
                "file": file,
                "line": line_no,
                "match": match_text,
                "snippet": truncate(line.strip(), 200),
                "note": truncate(note, 200),
                "algorithm": algorithm,
                "assetType": extra.get("assetType", rule.get("assetType", "algorithm")),
                "role": extra.get("role", rule.get("role", "implement")),
                "cipherSuite": extra.get("cipherSuite"),
                "recommendation": rule["recommendation"],
                "phase": rule.get("phase", 2),
                "ref": rule.get("ref", ""),
                "engine": "builtin",
            }
            # Table 9 protocol Version: analyzers emit the canonical list
            # (tls-protocols); legacy-TLS findings scan the *whole line* so
            # multi-token directives ("SSLv3 TLSv1 TLSv1.1") keep every
            # version, not just the first regex hit.
            tls_versions = extra.get("tlsVersions")
            if rule["id"] == "CQR-TLS-LEGACY":
                tls_versions = tls_versions_in(line)
            if tls_versions:
                finding["tlsVersions"] = tls_versions
            # CERT-In 7.1.7 / 8.4.1.7: attach the curated vulndb CVEs whose
            # conditions this finding actually matches (algorithm prefix,
            # TLS version, cipher-suite token). Advisory context only —
            # each entry's condition text travels with it.
            vulns = self.match_vulndb(
                algorithm=algorithm,
                tls_versions=tls_versions or [],
                suite_text=(finding.get("cipherSuite") or "") + " " + match_text,
            )
            if vulns:
                finding["vulnerabilityIds"] = vulns
            findings.append(finding)
        return findings

    def match_vulndb(self, algorithm: str | None, tls_versions: list,
                     suite_text: str) -> list[str]:
        """Vulndb entry ids whose condition matches this finding, in the
        data file's (curated) order. suite_text = suite token + match."""
        matched: list[str] = []
        cache = self._vuln_suite_res
        for entry in self.vulndb.get("entries", []):
            hit = False
            prefixes = entry.get("algorithmPrefixes") or []
            if algorithm and any(algorithm.startswith(p) for p in prefixes):
                hit = True
            if not hit and entry.get("tlsVersions") \
                    and set(entry["tlsVersions"]) & set(tls_versions):
                hit = True
            if not hit and entry.get("suiteRegex"):
                pattern = cache.get(entry["id"])
                if pattern is None:
                    try:
                        pattern = re.compile(entry["suiteRegex"])
                    except re.error:
                        pattern = False
                    cache[entry["id"]] = pattern
                if pattern and pattern.search(suite_text):
                    hit = True
            if hit:
                matched.append(entry["id"])
        return matched

    def scan_text(self, file: str, text: str, kind: str) -> list[dict]:
        findings: list[dict] = []
        applicable = self.rules_for_kind(kind)
        for line_no, line in enumerate(text.split("\n"), start=1):
            if not line.strip():
                continue
            for rule in applicable:
                hit = None
                hint = None
                for pattern, group in self._patterns(rule):
                    m = pattern.search(line)
                    if m:
                        hit = m
                        hint = group
                        break
                if hit is not None:
                    findings.extend(
                        self._make_finding(rule, file, line_no, line, hit, hint)
                    )
        self._attach_material(text, findings)
        return findings

    @staticmethod
    def _attach_material(text: str, findings: list[dict]) -> None:
        """Attach CERT-In Table 9 material fields to material findings.

        Certificates gain subject/issuer/validity/signature-algorithm/public
        key (parsed via asn1min); private keys gain algorithm and size.
        Unparseable blocks stay untouched — the emitters then omit the
        fields instead of fabricating them. Cipher-suite and TLS-version
        context is attached the same way for protocol findings.
        """
        for f in findings:
            if f["ruleId"] == "CQR-CERTIFICATE":
                cert = asn1min.cert_fields_for_line(text, f["line"])
                if cert:
                    f["cert"] = cert
            elif f["ruleId"] == "CQR-PRIVATE-KEY":
                key = asn1min.key_fields_for_line(text, f["line"])
                if key:
                    f["key"] = key

    # -------------------------------------------------------------- scanning

    def scan_root(self, root: str, excludes: list[str] | None = None,
                  followlinks: bool = False) -> tuple[list[dict], dict]:
        excludes = list(self.rules["meta"].get("defaultExcludes", [])) + list(excludes or [])
        # A trailing "/" marks a directory name; a dot-prefixed term without
        # a slash is a filename suffix (e.g. ".min.js"). This keeps ".git/"
        # and ".venv/" in the directory bucket.
        exclude_dirs = {
            e.rstrip("/") for e in excludes
            if e.endswith("/") or not e.startswith(".")
        }
        exclude_suffixes = tuple(
            e for e in excludes if not e.endswith("/") and e.startswith(".")
        )
        stats = {
            "target": str(root),
            "filesScanned": 0,
            "filesSkipped": 0,
            "binaryFiles": 0,
            "bytes": 0,
            "skippedExts": {},
            "excludes": excludes,
        }
        findings: list[dict] = []
        root_path = Path(root)
        if not root_path.exists():
            stats["filesSkipped"] += 1
            return findings, stats
        if root_path.is_file():
            file = root_path.name
            kind = self.kind_for_path(root_path.name) or "code"
            _, text, reason = self._read_file(root_path)
            if text is None:
                stats["filesSkipped"] += 1
                stats["binaryFiles"] += 1
                return findings, stats
            stats["filesScanned"] += 1
            stats["bytes"] += len(text.encode("utf-8"))
            return self.scan_text(file, text, kind), stats

        for dirpath, dirnames, filenames in os.walk(root_path, followlinks=followlinks):
            dirnames[:] = sorted(d for d in dirnames if d not in exclude_dirs)
            for name in sorted(filenames):
                rel = (Path(dirpath) / name).relative_to(root_path).as_posix()
                if name.endswith(exclude_suffixes):
                    stats["filesSkipped"] += 1
                    continue
                path = Path(dirpath) / name
                kind = self.kind_for_path(name)
                if kind is None:
                    ext = path.suffix.lower().lstrip(".") or "<none>"
                    stats["skippedExts"][ext] = stats["skippedExts"].get(ext, 0) + 1
                    stats["filesSkipped"] += 1
                    continue
                _, text, reason = self._read_file(path)
                if text is None:
                    stats["binaryFiles"] += 1
                    stats["filesSkipped"] += 1
                    continue
                stats["filesScanned"] += 1
                stats["bytes"] += len(text.encode("utf-8"))
                findings.extend(self.scan_text(rel, text, kind))
        return findings, stats

    @staticmethod
    def _read_file(path: Path) -> tuple[str, str | None, str | None]:
        try:
            raw = path.read_bytes()
        except OSError:
            return str(path), None, "unreadable"
        if b"\x00" in raw[:8192]:
            return str(path), None, "binary"
        try:
            return str(path), raw.decode("utf-8", errors="replace"), None
        except Exception:  # pragma: no cover - decode with replace cannot fail
            return str(path), None, "decode"

    # ------------------------------------------------------------- inventory

    def build_assets(self, findings: list[dict]) -> list[dict]:
        findings = sorted(findings, key=lambda f: (
            f["file"], f["line"], f["ruleId"], f["match"], f["severity"]))
        groups: dict[str, dict] = {}
        for f in findings:
            if f.get("algorithm"):
                key = f["algorithm"]
            elif f.get("assetType") == "certificate":
                key = "@certificate"
            elif f.get("assetType") == "related-crypto-material":
                key = "@private-key" if "PRIVATE KEY" in f["match"] else "@keystore"
            else:
                key = "@tls-config"
            g = groups.setdefault(key, {
                "id": key, "occurrences": 0, "files": set(),
                "maxSeverity": "info", "findingIds": [],
                "roles": set(), "versions": set(), "suites": set(),
                "vulnerabilityIds": set(),
            })
            g["occurrences"] += 1
            g["files"].add(f["file"])
            g["findingIds"].append(f["id"])
            if f.get("role"):
                g["roles"].add(f["role"])
            if f.get("tlsVersions"):
                g["versions"].update(f["tlsVersions"])
            if f.get("vulnerabilityIds"):
                g["vulnerabilityIds"].update(f["vulnerabilityIds"])
            # Table 9 protocols: cipher suites belong to the protocol
            # asset, even when the finding itself groups by algorithm
            # (e.g. an AES-128-GCM suite token in a cipher list). A
            # finding that already groups into @tls-config (NULL suites)
            # is counted once via its own group; others contribute one
            # protocol-config occurrence each.
            if f.get("cipherSuite"):
                g["suites"].add(f["cipherSuite"])
                if key != "@tls-config":
                    tg = groups.get("@tls-config")
                    if tg is None:
                        tg = groups["@tls-config"] = {
                            "id": "@tls-config", "occurrences": 0,
                            "files": set(), "maxSeverity": "info",
                            "findingIds": [], "roles": set(),
                            "versions": set(), "suites": set(),
                            "vulnerabilityIds": set(),
                        }
                    tg["suites"].add(f["cipherSuite"])
                    tg["occurrences"] += 1
                    tg["files"].add(f["file"])
                    if SEVERITY_ORDER.get(f["severity"], 0) > \
                            SEVERITY_ORDER.get(tg["maxSeverity"], 0):
                        tg["maxSeverity"] = f["severity"]
            # First (deterministic) parsed material wins for the asset.
            if f.get("cert") and "cert" not in g:
                g["cert"] = f["cert"]
            if f.get("key") and "key" not in g:
                g["key"] = f["key"]
            if SEVERITY_ORDER.get(f["severity"], 0) > SEVERITY_ORDER.get(g["maxSeverity"], 0):
                g["maxSeverity"] = f["severity"]

        assets = []
        for key, g in groups.items():
            entry = self.entry(key) if not key.startswith("@") else None
            classification = self.classify(entry)
            asset = {
                "id": key,
                "name": entry["name"] if entry else PSEUDO_ASSET_NAMES.get(key, key),
                "classification": classification,
                "severity": g["maxSeverity"] if g["maxSeverity"] != "info" else None,
                "occurrences": g["occurrences"],
                "files": sorted(g["files"]),
                "findingIds": g["findingIds"],
                "roles": sorted(g["roles"]),
                "vulnerabilityIds": sorted(g["vulnerabilityIds"]),
            }
            if entry:
                asset.update({
                    "algorithm": {
                        "primitive": entry["primitive"],
                        "family": entry.get("family"),
                        "mode": entry.get("mode"),
                        "oid": entry.get("oid"),
                        "calId": entry.get("calId"),
                        "classicalBits": entry.get("classicalBits"),
                        "nistCategory": entry.get("nistCategory"),
                        "status": entry.get("status"),
                        "transition": entry.get("transition"),
                        "replacement": entry.get("replacement"),
                        "pqc": entry.get("pqc", False),
                        "hybrid": entry.get("hybrid", False),
                    },
                })
            if "cert" in g:
                asset["cert"] = g["cert"]
                exts = {Path(f["file"]).suffix.lower() or "none"
                        for f in findings if f["id"] in g["findingIds"]}
                asset["certExts"] = sorted(exts)
            if "key" in g:
                asset["key"] = g["key"]
            if key == "@tls-config":
                asset["protocol"] = {
                    "versions": sorted(g["versions"]),
                    "cipherSuites": sorted(g["suites"]),
                }
            assets.append(asset)
        assets.sort(key=lambda a: (
            -SEVERITY_ORDER.get(a["severity"] or "info", 0),
            -a["occurrences"], a["id"],
        ))
        return assets

    def build_readiness(self, findings: list[dict], stats: dict) -> dict:
        counts = {s: 0 for s in SEVERITY_ORDER}
        for f in findings:
            counts[f["severity"]] += 1
        penalty = sum(counts[s] * w for s, w
                      in self.rules["meta"]["severityWeights"].items())
        score = max(0, 100 - penalty)
        grade = next(g for g in self.rules["meta"]["grades"]
                     if score >= g["min"])
        class_counts: dict[str, int] = {}
        pq_present = False
        for a in self.build_assets(findings):
            class_counts[a["classification"]] = class_counts.get(a["classification"], 0) + 1
            if a["classification"] in ("quantum-ready", "hybrid"):
                pq_present = True
        return {
            "score": score,
            "grade": grade["grade"],
            "gradeLabel": grade["label"],
            "severityCounts": counts,
            "classificationCounts": class_counts,
            "pqPresent": pq_present,
            "filesScanned": stats.get("filesScanned", 0),
            "filesSkipped": stats.get("filesSkipped", 0),
            "findingsCount": len(findings),
            "assetsCount": len(class_counts),
        }

    def build_evidence(self, findings: list[dict], stats: dict,
                       now_iso: str) -> dict:
        """Formal evidence record (plan Phase E). The fingerprint is the
        same uuid_from_hash(fnv1a32(...)) the CBOM serial uses — a
        deterministic content fingerprint, not a cryptographic digest."""
        content = "".join(
            f"{f['ruleId']}|{f['file']}|{f['line']}|{f['match']}"
            for f in findings)
        is_semgrep = any(f.get("engine") == "semgrep" for f in findings)
        return {
            "method": EVIDENCE_METHOD_SEMGREP if is_semgrep else \
                EVIDENCE_METHOD_STATIC,
            "coverage": {
                "filesScanned": stats.get("filesScanned", 0),
                "filesSkipped": stats.get("filesSkipped", 0),
                "binaryFiles": stats.get("binaryFiles", 0),
                "skippedExtensions": dict(sorted(
                    (stats.get("skippedExts") or {}).items())),
            },
            "limitations": list(EVIDENCE_LIMITATIONS),
            "collectedAt": now_iso,
            "fingerprint": uuid_from_hash(fnv1a32(content)),
        }

    def build_roadmap(self, findings: list[dict],
                      timing: dict | None = None) -> list[dict]:
        # Timing model (plan Phase C): required_start = deadlineDate
        # − migrationDays − contingencyDays. "calculated" requires both a
        # deadline and a migration estimate; contingency defaults to 0 but
        # is always shown explicitly — estimates are never silently zero.
        # Urgency is per-phase (ROADMAP_URGENCY), overridable via
        # timing.phases[phase].urgency. Quantum-threat dates stay
        # documented planning assumptions (timing.threatScenarioDate).
        phases = []
        for ph in ROADMAP:
            deadline_date = ph.get("deadlineDate")
            urgency = ROADMAP_URGENCY.get(ph["phase"], "medium")
            migration = None
            contingency = 0
            if timing:
                g_migration = timing.get("migrationDays")
                if isinstance(g_migration, int) and \
                        not isinstance(g_migration, bool):
                    migration = g_migration
                g_cont = timing.get("contingencyDays")
                if isinstance(g_cont, int) and not isinstance(g_cont, bool):
                    contingency = g_cont
                ph_timing = (timing.get("phases") or {}).get(
                    str(ph["phase"])) or {}
                p_migration = ph_timing.get("migrationDays")
                if isinstance(p_migration, int) and \
                        not isinstance(p_migration, bool):
                    migration = p_migration
                p_cont = ph_timing.get("contingencyDays")
                if isinstance(p_cont, int) and not isinstance(p_cont, bool):
                    contingency = p_cont
                if ph_timing.get("urgency") in _pact.URGENCY_VALUES:
                    urgency = ph_timing["urgency"]
            if deadline_date and migration is not None:
                start = (_dt.date.fromisoformat(deadline_date)
                         - _dt.timedelta(days=migration + contingency))
                required_start = start.isoformat()
                resolution = "calculated"
                timing_echo = {"migrationDays": migration,
                               "contingencyDays": contingency}
            else:
                required_start = None
                resolution = "unresolved"
                timing_echo = None
            actions_map: dict[str, dict] = {}
            for f in findings:
                if f["phase"] != ph["phase"]:
                    continue
                if SEVERITY_ORDER.get(f["severity"], 0) <= 1:
                    continue  # info-level findings are inventory, not work items
                entry = self.entry(f.get("algorithm"))
                key = f["algorithm"] or f["label"]
                action = actions_map.setdefault(key, {
                    "algorithm": f.get("algorithm"),
                    "label": f["label"],
                    "count": 0,
                    "severity": "info",
                    "files": [],
                    "action": f["recommendation"],
                    "replacement": entry.get("replacement") if entry else None,
                    "ref": f.get("ref", ""),
                })
                action["count"] += 1
                if f["file"] not in action["files"] and len(action["files"]) < 3:
                    action["files"].append(f["file"])
                if SEVERITY_ORDER.get(f["severity"], 0) > SEVERITY_ORDER.get(action["severity"], 0):
                    action["severity"] = f["severity"]
            actions = sorted(actions_map.values(), key=lambda a: (
                -SEVERITY_ORDER.get(a["severity"], 0), -a["count"],
                a["algorithm"] or a["label"],
            ))[:12]
            hidden = len(actions_map) - len(actions)
            phases.append({
                "phase": ph["phase"],
                "title": ph["title"],
                "deadline": ph["deadline"],
                "deadlineDate": deadline_date,
                "summary": ph["summary"],
                "urgency": urgency,
                "resolution": resolution,
                "requiredStart": required_start,
                "timing": timing_echo,
                "actions": actions,
                "moreActions": hidden if hidden > 0 else 0,
            })
        return phases

    def build_inventory(self, findings: list[dict], stats: dict,
                        now_iso: str, org: dict | None = None,
                        bom: dict | None = None,
                        programme: dict | None = None) -> dict:
        # Global deterministic order: independent of file-walk order, and
        # mirrored by core.js so both engines emit identical documents.
        findings = sorted(findings, key=lambda f: (
            f["file"], f["line"], f["ruleId"], f["match"], f["severity"]))
        assets = self.build_assets(findings)
        readiness = self.build_readiness(findings, stats)
        return {
            "tool": TOOL_NAME,
            "toolVersion": __version__,
            "schema": INVENTORY_SCHEMA,
            "generated": now_iso,
            "meta": {
                "target": stats.get("target", ""),
                "filesScanned": stats.get("filesScanned", 0),
                "filesSkipped": stats.get("filesSkipped", 0),
                "binaryFiles": stats.get("binaryFiles", 0),
                "bytes": stats.get("bytes", 0),
                "skippedExts": dict(sorted(stats.get("skippedExts", {}).items())),
                "excludes": stats.get("excludes", []),
                "org": org or {},
                "bom": bom or {},
            },
            "readiness": readiness,
            "assets": assets,
            "findings": findings,
            "roadmap": self.build_roadmap(
                findings, programme.get("timing") if programme else None),
            "timeline": self.registry.get("ir8547Timeline", []),
            "vulndb": self.vulndb,
            # PACT programme context (docs/pact-plan.md Phase B): summary
            # block when a programme file is loaded, null otherwise. Both
            # engines build it identically so emitters stay pure functions
            # of the inventory. Exception status is recorded as of the
            # scan date; the CI gate evaluates at its own run time.
            "pact": _pact.build_pact_block(programme, findings, assets,
                                           today=now_iso[:10])
            if programme else None,
            # Formal evidence record (plan Phase E): method, coverage,
            # limitations, collection time, content fingerprint.
            "evidence": self.build_evidence(findings, stats, now_iso),
        }


# --------------------------------------------------------------- analyzers
# Each analyzer returns a list of {severity?, algorithm?, note?, assetType?}
# dicts; entries are merged into the parent rule's findings.

_WEAK_TOKEN_RE = re.compile(
    r"(^|[^A-Z])(NULL|EXP|EXPORT|RC4|MD5|3DES|DES-CBC|IDEA)", re.IGNORECASE
)


def _tok(value: str) -> list[str]:
    return [t for t in re.split(r"[,\s:;]+", (value or "").strip().strip("\"'")) if t]


def _an_tls_protocols(eng, rule, captured, line, match_text):
    low_tokens = [t.lstrip("+-").lower() for t in _tok(captured)]
    versions = tls_versions_in(" ".join(low_tokens))
    out = []
    if any(t in ("sslv2", "sslv3") for t in low_tokens):
        out.append({"severity": "critical", "note": "SSLv2/SSLv3 protocol enabled",
                    "tlsVersions": versions or ["SSLv3"]})
    elif any(t in ("tlsv1", "tlsv1.0", "tlsv1.1") for t in low_tokens):
        out.append({"severity": "medium", "tlsVersions": versions or ["TLS 1.0"],
                    "note": "TLS 1.0/1.1 enabled - cannot negotiate PQ key exchange"})
    if any(t == "all" for t in low_tokens):
        out.append({"severity": "low",
                    "note": "protocol 'all' in use - verify negotiated floor"})
    if not out:
        out = [{"severity": "low",
                "note": "protocol list present - verify floor >= TLS 1.3"}]
    if versions and not any(e.get("tlsVersions") for e in out):
        out[0]["tlsVersions"] = versions
    return out


def _suite_parts(token: str):
    """Parse one cipher-suite token into (kex, enc, mac) upper-case strings."""
    t = token.upper()
    if "_WITH_" in t:
        head, rest = t.split("_WITH_", 1)
        kex = head[4:].replace("_", "-")  # strip "TLS_"
        segs = rest.rsplit("_", 1)
        if len(segs) == 2:
            return kex, segs[0], segs[1]
        return kex, segs[0], None
    segs = t.split("-")
    mac_names = {"SHA", "SHA256", "SHA384", "MD5"}
    if len(segs) >= 2 and segs[-1] in mac_names:
        mac = segs[-1]
        rest = segs[:-1]
    else:
        mac = None
        rest = segs
    kex_names = {"ECDHE-RSA", "ECDHE-ECDSA", "ECDHE-PSK", "DHE-RSA", "DHE-DSS",
                 "ECDH-RSA", "ECDH-ECDSA", "DH-RSA", "DH-DSS", "DH-ANON", "AECDH",
                 "ADH", "RSA-PSK", "RSA", "PSK"}
    kex = None
    if rest and "-".join(rest[:2]) in kex_names:
        kex = "-".join(rest[:2])
        rest = rest[2:]
    elif rest and rest[0] in kex_names:
        kex = rest[0]
        rest = rest[1:]
    return kex, "-".join(rest), mac


def _an_cipher_string(eng, rule, captured, line, match_text):
    tokens = _tok(captured)[:24]
    out = []
    cdx = eng.registry.get("cipherSuiteTokens", {})
    tls13 = cdx.get("tls13", {})
    for tok in tokens:
        up = tok.upper()
        m = re.search(r"@SECLEVEL\s*=\s*([0-5])", up)
        if m:
            out.extend(_an_seclevel(eng, rule, m.group(1), line, tok))
            continue
        if _WEAK_TOKEN_RE.search(up):
            algorithm = None
            if "3DES" in up or "DES-CBC3" in up:
                algorithm = "3DES-TDEA"
            elif "RC4" in up:
                algorithm = "RC4"
            elif "MD5" in up:
                algorithm = "MD5"
            elif "EXP" in up:
                algorithm = "RC4" if "RC4" in up else "DES"
            elif "DES" in up:
                algorithm = "DES"
            out.append({"severity": "critical", "algorithm": algorithm,
                        "cipherSuite": tok,
                        "note": f"broken/export suite in cipher list: {tok}"})
            continue
        if up in tls13:
            enc_id = tls13[up].get("enc")
            mac_id = tls13[up].get("mac")
            out.append({"severity": "medium" if enc_id == "AES-128-GCM" else "info",
                        "algorithm": enc_id, "cipherSuite": tok,
                        "note": f"TLS 1.3 suite {tok}"})
            if mac_id:
                out.append({"severity": "info", "algorithm": mac_id,
                            "note": f"TLS 1.3 suite hash {tok}"})
            out.append({"severity": "info", "algorithm": "ECDH-Generic",
                        "note": f"TLS 1.3 (EC)DHE key exchange {tok}"})
            continue
        kex, enc, mac = _suite_parts(tok)
        cdx_kex = cdx.get("kex", {}).get(kex or "")
        if kex == "RSA":
            out.append({"severity": "medium", "algorithm": "RSA-Generic",
                        "note": f"static RSA key exchange in {tok}"})
        elif cdx_kex and cdx_kex.get("algorithm"):
            out.append({"severity": "info", "algorithm": cdx_kex["algorithm"],
                        "note": f"cipher suite {tok}"})
        enc_norm_key = re.sub(r"[^A-Z0-9]", "", enc or "")
        enc_id = eng._enc_norm.get(enc_norm_key) if enc_norm_key else None
        if enc_id is not None:
            if enc_id in ("3DES-TDEA", "DES", "RC4"):
                out.append({"severity": "critical", "algorithm": enc_id,
                            "cipherSuite": tok,
                            "note": f"broken cipher in {tok}"})
            elif enc_id.startswith("AES-128"):
                out.append({"severity": "medium", "algorithm": enc_id,
                            "cipherSuite": tok,
                            "note": f"AES-128 (category 1) in {tok}"})
            else:
                out.append({"severity": "info", "algorithm": enc_id,
                            "cipherSuite": tok,
                            "note": f"cipher in {tok}"})
        elif enc == "NULL":
            out.append({"severity": "critical", "algorithm": None,
                        "cipherSuite": tok,
                        "note": f"NULL encryption suite {tok}"})
        mac_norm_key = re.sub(r"[^A-Z0-9]", "", mac or "")
        mac_map = eng._mac_norm.get(mac_norm_key) if mac_norm_key else None
        if mac_map and mac_map.get("algorithm"):
            mid = mac_map["algorithm"]
            if mid == "SHA-1":
                out.append({"severity": "medium", "algorithm": mid,
                            "note": f"SHA-1 MAC in {tok}"})
            elif mid == "MD5":
                out.append({"severity": "critical", "algorithm": mid,
                            "note": f"MD5 MAC in {tok}"})
            else:
                out.append({"severity": "info", "algorithm": mid,
                            "note": f"MAC in {tok}"})
    return out


def _an_ssh_kex(eng, rule, captured, line, match_text):
    out = []
    low = (captured or "").lower()
    for tok in _tok(captured.replace(",", " "))[:24]:
        t = tok.lower()
        if "mlkem768" in t:
            out.append({"severity": "info", "algorithm": "X25519MLKEM768",
                        "note": f"PQ hybrid KEX {tok}"})
        elif "sntrup761" in t:
            out.append({"severity": "info", "algorithm": "sntrup761x25519-OpenSSH",
                        "note": f"PQ hybrid KEX {tok} (not NIST-approved)"})
        elif "group1" in t and "sha1" in t:
            out.append({"severity": "critical", "algorithm": "FFDH-1024",
                        "note": f"weak group {tok} (1024-bit + SHA-1)"})
        elif "group14" in t and "sha1" in t:
            out.append({"severity": "medium", "algorithm": "FFDH-2048",
                        "note": f"SHA-1 MAC on {tok}"})
        elif "group" in t and "sha256" in t:
            out.append({"severity": "low", "algorithm": "FFDH-2048",
                        "note": f"classical FFDH group {tok}"})
        elif "curve25519" in t:
            out.append({"severity": "info", "algorithm": "ECDH-X25519",
                        "note": f"classical KEX {tok}"})
        elif "ecdh-sha2-nistp" in t:
            curve = t.rsplit("nistp", 1)[-1]
            alg = {"256": "ECDH-P256", "384": "ECDH-P384", "521": "ECDH-P521"}.get(
                curve, "ECDH-Generic")
            out.append({"severity": "info", "algorithm": alg,
                        "note": f"classical KEX {tok}"})
        elif "rsa1024" in t:
            out.append({"severity": "critical", "algorithm": "RSA-1024",
                        "note": f"weak host key {tok}"})
        elif "rsa2048" in t:
            out.append({"severity": "low", "algorithm": "RSA-2048",
                        "note": f"RSA host key {tok}"})
    if out and not any("mlkem" in t or "sntrup" in t for t in [low]):
        out.append({"severity": "medium", "algorithm": "ML-KEM-768",
                    "note": "no PQ hybrid KEX configured"})
    return out


def _an_ssh_ciphers(eng, rule, captured, line, match_text):
    out = []
    for tok in _tok(captured.replace(",", " "))[:24]:
        t = tok.lower()
        if "3des" in t:
            out.append({"severity": "critical", "algorithm": "3DES-TDEA",
                        "note": f"broken cipher {tok}"})
        elif "arcfour" in t:
            out.append({"severity": "critical", "algorithm": "RC4",
                        "note": f"broken cipher {tok}"})
        elif t.startswith("aes128-cbc"):
            out.append({"severity": "medium", "algorithm": "AES-128-CBC",
                        "note": f"AES-128 + CBC {tok}"})
        elif t.startswith("aes128"):
            out.append({"severity": "medium", "algorithm": "AES-128-Generic",
                        "note": f"AES-128 (category 1) {tok}"})
        elif t.startswith("aes256-gcm"):
            out.append({"severity": "info", "algorithm": "AES-256-GCM",
                        "note": f"strong AEAD {tok}"})
        elif t.startswith("aes256"):
            out.append({"severity": "info", "algorithm": "AES-256-Generic",
                        "note": f"strong cipher {tok}"})
        elif "chacha20-poly1305" in t:
            out.append({"severity": "info", "algorithm": "ChaCha20-Poly1305",
                        "note": f"strong AEAD {tok}"})
        elif "hmac-sha1" in t:
            out.append({"severity": "medium", "algorithm": "HMAC-SHA1",
                        "note": f"deprecated MAC {tok}"})
        elif "hmac-md5" in t:
            out.append({"severity": "critical", "algorithm": "MD5",
                        "note": f"broken MAC {tok}"})
        elif "hmac-sha2" in t:
            bits = "384" if "384" in t else ("512" if "512" in t else "256")
            out.append({"severity": "info", "algorithm": f"HMAC-SHA{bits}",
                        "note": f"MAC {tok}"})
    return out


def _an_ipsec_ike(eng, rule, captured, line, match_text):
    out = []
    proposals = [p for p in (captured or "").split(",") if p.strip()][:8]
    for prop in proposals:
        segs = re.split(r"[-_\s]+", prop.strip())
        for seg in segs[:12]:
            s = seg.lower()
            m = re.search(r"aes[_-]?gcm.*?(128|192|256)|\baes(128|192|256)\b", s)
            if m:
                bits = m.group(1) or m.group(2)
                alg = f"AES-{bits}-GCM" if "gcm" in s else f"AES-{bits}-Generic"
                out.append({"severity": "medium" if bits == "128" else "info",
                            "algorithm": alg, "note": f"IPsec proposal {prop.strip()}"})
                continue
            if "3des" in s:
                out.append({"severity": "critical", "algorithm": "3DES-TDEA",
                            "note": f"broken cipher in proposal {prop.strip()}"})
            elif s in ("null", "enc_null"):
                out.append({"severity": "critical", "algorithm": None,
                            "note": f"NULL encryption in proposal {prop.strip()}"})
            elif re.fullmatch(r"sha1|sha-1|sha_1", s):
                out.append({"severity": "medium", "algorithm": "SHA-1",
                            "note": f"deprecated PRF/integrity {prop.strip()}"})
            elif re.fullmatch(r"md5", s):
                out.append({"severity": "critical", "algorithm": "MD5",
                            "note": f"broken PRF {prop.strip()}"})
            elif re.fullmatch(r"sha2?(256|384|512)", s):
                out.append({"severity": "info",
                            "algorithm": f"SHA-{re.fullmatch(r'sha2?(256|384|512)', s).group(1)}",
                            "note": f"integrity {prop.strip()}"})
            elif re.fullmatch(r"modp(768|1024|1536)|dh[125]\b", s):
                alg = "FFDH-1024" if "1024" in s or s in ("dh1", "dh2", "dh5") else "FFDH-Generic"
                out.append({"severity": "critical", "algorithm": alg,
                            "note": f"weak DH group {seg} in {prop.strip()}"})
            elif re.fullmatch(r"modp(2048|3072|4096)|dh(14|15|16|17|18)\b", s):
                digits = re.search(r"(2048|3072|4096)", s)
                alg = f"FFDH-{digits.group(1)}" if digits else "FFDH-2048"
                out.append({"severity": "low", "algorithm": alg,
                            "note": f"classical DH group {seg} in {prop.strip()}"})
            elif re.fullmatch(r"dh(19|20|21)\b", s):
                alg = {"19": "ECDH-P256", "20": "ECDH-P384", "21": "ECDH-P521"}[s[2:]]
                out.append({"severity": "info", "algorithm": alg,
                            "note": f"classical EC group {seg} in {prop.strip()}"})
            elif "mlkem" in s or "kyber" in s:
                out.append({"severity": "info", "algorithm": "ML-KEM-768",
                            "note": f"PQ group in proposal {prop.strip()}"})
    return out


def _an_openssl_groups(eng, rule, captured, line, match_text):
    low = (captured or "").lower()
    out = []
    for tok in _tok(captured.replace(":", " "))[:24]:
        t = tok.lower()
        if "x25519mlkem768" in t:
            out.append({"severity": "info", "algorithm": "X25519MLKEM768",
                        "note": "PQ hybrid group configured"})
        elif "mlkem" in t or "kyber" in t:
            alg = "ML-KEM-1024" if "1024" in t else ("ML-KEM-512" if "512" in t else "ML-KEM-768")
            out.append({"severity": "info", "algorithm": alg,
                        "note": f"PQ group {tok}"})
        elif "x448" in t:
            out.append({"severity": "info", "algorithm": "ECDH-X448",
                        "note": f"classical group {tok}"})
        elif "x25519" in t or "curve25519" in t:
            out.append({"severity": "info", "algorithm": "ECDH-X25519",
                        "note": f"classical group {tok}"})
        elif re.search(r"p-?(256|prime256v1|secp256r1)", t):
            out.append({"severity": "info", "algorithm": "ECDH-P256",
                        "note": f"classical group {tok}"})
        elif re.search(r"p-?384|secp384r1", t):
            out.append({"severity": "info", "algorithm": "ECDH-P384",
                        "note": f"classical group {tok}"})
        elif re.search(r"p-?521|secp521r1", t):
            out.append({"severity": "info", "algorithm": "ECDH-P521",
                        "note": f"classical group {tok}"})
        elif "ffdhe" in t:
            digits = re.search(r"(2048|3072|4096)", t)
            out.append({"severity": "info",
                        "algorithm": f"FFDH-{digits.group(1)}" if digits else "FFDH-Generic",
                        "note": f"classical group {tok}"})
    if out and "mlkem" not in low and "kyber" not in low:
        out.append({"severity": "medium", "algorithm": "ML-KEM-768",
                    "note": "no PQ group configured - add X25519MLKEM768"})
    return out


def _an_seclevel(eng, rule, captured, line, match_text):
    level = int(captured or "2")
    if level <= 1:
        return [{"severity": "critical",
                 "note": f"@SECLEVEL={level} disables hardening (allows 80-bit primitives)"}]
    if level == 2:
        return [{"severity": "low",
                 "note": "@SECLEVEL=2 floor (112-bit); consider 3 during migration"}]
    return []


ANALYZERS = {
    "tls-protocols": _an_tls_protocols,
    "cipher-string": _an_cipher_string,
    "ssh-kex": _an_ssh_kex,
    "ssh-ciphers": _an_ssh_ciphers,
    "ipsec-ike": _an_ipsec_ike,
    "openssl-groups": _an_openssl_groups,
    "seclevel": _an_seclevel,
}
