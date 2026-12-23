/*
 * CyPQCReady core engine (browser mirror of cli/cypqcready/engine.py + emitters).
 *
 * Pure logic, no DOM access at module load: everything hangs off the
 * `CQR` namespace so tests can drive it directly (see test/selftest.html
 * and tests/e2e). Regexes in window.CQR_DATA.rules are written to be
 * compatible with both Python `re` and JavaScript RegExp.
 */
(function () {
  "use strict";

  var CQR = {};
// Release version — injected from cli/pyproject.toml by
// scripts/sync_data.py (single source of truth; the Python CLI resolves
// the same file at runtime). Never hardcode a version in this file.
CQR.VERSION = (window.CQR_DATA && window.CQR_DATA.version) || "0.0.0+unknown";

  // ------------------------------------------------------------ utilities

  CQR.SEVERITY_ORDER = {
    critical: 5, high: 4, medium: 3, low: 2, info: 1,
  };

  CQR.KNOWN_SEVERITIES = ["critical", "high", "medium", "low", "info"];

  CQR.sanitizeSeverity = function (value, fallback) {
    var v = String(value == null ? "" : value).toLowerCase();
    return CQR.KNOWN_SEVERITIES.indexOf(v) !== -1 ? v : (fallback || "low");
  };

  // CERT-In 8.4.2.4 implement-vs-use role; mirror of
  // semgrep_import.sanitize_role (unknown metadata -> implement).
  CQR.sanitizeRole = function (value) {
    var v = String(value == null ? "" : value).toLowerCase();
    return v === "implement" || v === "use" ? v : "implement";
  };

  CQR.PSEUDO_ASSET_NAMES = {
    "@certificate": "X.509 certificates (PEM)",
    "@private-key": "Private key material",
    "@keystore": "Key stores",
    "@tls-config": "TLS protocol / cipher configuration",
    "@material": "Other cryptographic material",
  };

  // Per-phase urgency defaults (mirror of engine.ROADMAP_URGENCY,
  // plan Phase C). Quantum-threat dates are approved planning assumptions,
  // not predictions.
  CQR.ROADMAP_URGENCY = { 0: "low", 1: "critical", 2: "high", 3: "high",
    4: "medium" };
  CQR.ROADMAP_URGENCY_VALUES = ["critical", "high", "medium", "low"];

  CQR.ROADMAP = [
    {
      phase: 0,
      title: "Phase 0 — Discovery & inventory",
      deadline: "continuous",
      deadlineDate: null,
      summary: "Maintain a complete crypto inventory (this scan, CBOM export, CI gate). Inventory is the prerequisite for every deadline below.",
    },
    {
      phase: 1,
      title: "Phase 1 — Critical cleanup (immediately)",
      deadline: "now; SHA-1 and 112-bit symmetric (TDEA) disallowed by 2030 (IR 8547)",
      deadlineDate: null,
      summary: "Remove classically broken / deprecated primitives (MD5, SHA-1, DES/3DES, RC4, export suites, ECB mode, legacy TLS). These are broken regardless of quantum risk and block later PQ work.",
    },
    {
      phase: 2,
      title: "Phase 2 — Quantum-safe key establishment",
      deadline: "2030-12-31 for federal high-value assets (EO 14412 / OMB M-26-15); deprecation for everyone after 2030",
      deadlineDate: "2030-12-31",
      summary: "Replace RSA/DH/ECDH key establishment with ML-KEM-768 (hybrid X25519MLKEM768 during transition). 'Harvest now, decrypt later' makes confidentiality the first deadline.",
    },
    {
      phase: 3,
      title: "Phase 3 — Quantum-safe signatures",
      deadline: "2031-12-31 for federal high-value assets; disallowed after 2035 (IR 8547)",
      deadlineDate: "2031-12-31",
      summary: "Migrate RSA/ECDSA/EdDSA/DSA signatures to ML-DSA-65 (default), ML-DSA-87 or SLH-DSA (high assurance / long-lived). Plan PKI re-issuance chains now — they are the slowest path.",
    },
    {
      phase: 4,
      title: "Phase 4 — Symmetric hardening & decommission",
      deadline: "by 2035",
      deadlineDate: "2035-12-31",
      summary: "Move long-lived confidentiality to AES-256 (category 5), keep SHA-384/512 for new designs, and decommission all classical public-key material before the 2035 disallowance.",
    },
  ];

  // fnv1a32 — must match cli/cypqcready/util.py byte for byte.
  CQR.fnv1a32 = function (text) {
    var h = 0x811c9dc5;
    var bytes = new TextEncoder().encode(text);
    for (var i = 0; i < bytes.length; i++) {
      h = ((h ^ bytes[i]) >>> 0);
      h = Math.imul(h, 0x01000193) >>> 0;
    }
    var hex = ("00000000" + (h >>> 0).toString(16)).slice(-8);
    return hex;
  };

  CQR.uuidFromHash = function (hex32) {
    var h32 = "";
    for (var i = 0; i < 4; i++) h32 += hex32;
    h32 = h32.slice(0, 32);
    var variant = ((parseInt(h32[16], 16) & 0x3) | 0x8).toString(16);
    return h32.slice(0, 8) + "-" + h32.slice(8, 12) + "-5" + h32.slice(13, 16) +
      "-" + variant + h32.slice(17, 20) + "-" + h32.slice(20, 32);
  };

  CQR.slugify = function (text) {
    var s = String(text == null ? "" : text)
      .normalize("NFKD")
      // strip combining marks then everything non-ASCII, mirroring
      // Python's NFKD + ASCII-ignore in util.py
      .replace(/[\u0300-\u036f]/g, "")
      .replace(/[^\x00-\x7F]/g, "")
      .replace(/[^A-Za-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .toLowerCase();
    return s || "asset";
  };

  CQR.truncate = function (text, limit) {
    text = String(text == null ? "" : text);
    return text.length <= limit ? text : text.slice(0, limit - 1) + "…";
  };

  function cmpStr(a, b) {
    return a < b ? -1 : a > b ? 1 : 0;
  }

  CQR.compareFindings = function (a, b) {
    var c1 = cmpStr(a.file, b.file);
    if (c1) return c1;
    var c2 = a.line - b.line;
    if (c2) return c2;
    var c3 = cmpStr(a.ruleId, b.ruleId);
    if (c3) return c3;
    var c4 = cmpStr(a.match, b.match);
    if (c4) return c4;
    return cmpStr(a.severity, b.severity);
  };

  CQR.sortFindings = function (findings) {
    return findings.slice().sort(CQR.compareFindings);
  };

  // --------------------------------------------------------------- engine

  function Engine(registry, rules, vulndb) {
    this.registry = registry;
    this.rules = rules;
    this.vulndb = vulndb || { entries: [] };
    this._vulnSuiteRes = {};
    this.algorithms = {};
    (registry.algorithms || []).forEach(function (a) {
      this.algorithms[a.id] = a;
    }, this);
    var aliases = {};
    Object.keys(registry.aliases || {}).forEach(function (k) {
      if (!registry.aliases[k]) return;
      // normalize keys exactly like lookup text (strip [-_ ], lowercase),
      // mirroring engine.py so "hmac-sha1" and "hmacsha1" behave alike
      var norm = k.toLowerCase().replace(/[-_ ]+/g, "");
      if (!(norm in aliases)) aliases[norm] = registry.aliases[k];
    });
    this.aliases = aliases;
    this.aliasKeys = Object.keys(aliases).sort(function (a, b) {
      return b.length - a.length;
    });
    this.rulesById = {};
    rules.rules.forEach(function (r) { this.rulesById[r.id] = r; }, this);
    this._compiled = {};
    this._kinds = {};
    var kinds = rules.meta.fileKinds;
    Object.keys(kinds).forEach(function (kind) {
      kinds[kind].forEach(function (ext) {
        this._kinds[String(ext).toLowerCase()] = kind;
      }, this);
    }, this);
    this._fileNames = {};
    Object.keys(rules.meta.fileNames || {}).forEach(function (name) {
      this._fileNames[name.toLowerCase()] = rules.meta.fileNames[name];
    }, this);

    function normTable(tbl) {
      var out = {};
      Object.keys(tbl || {}).forEach(function (k) {
        out[k.replace(/[^A-Z0-9]/g, "")] = tbl[k];
      });
      return out;
    }
    var cst = registry.cipherSuiteTokens || {};
    this._encNorm = normTable(cst.enc);
    this._macNorm = normTable(cst.mac);
  }

  Engine.prototype.kindFor = function (ext) {
    if (!ext) return null;
    return this._kinds[String(ext).toLowerCase().replace(/^\./, "")] || null;
  };

  Engine.prototype.kindForPath = function (path) {
    var name = String(path).replace(/\\/g, "/").split("/").pop().toLowerCase();
    if (this._fileNames[name]) return this._fileNames[name];
    var ext = name.indexOf(".") !== -1 ? name.split(".").pop() : "";
    return this.kindFor(ext);
  };

  Engine.prototype.rulesForKind = function (kind) {
    return this.rules.rules.filter(function (r) {
      return r.target === "any" || r.target === kind;
    });
  };

  Engine.prototype.entry = function (algorithmId) {
    if (!algorithmId) return null;
    return this.algorithms[algorithmId] || null;
  };

  Engine.prototype.resolveAlias = function (text) {
    var norm = String(text == null ? "" : text).toLowerCase()
      .replace(/[-_ ]+/g, "");
    for (var i = 0; i < this.aliasKeys.length; i++) {
      if (norm.indexOf(this.aliasKeys[i]) !== -1) {
        return this.aliases[this.aliasKeys[i]];
      }
    }
    return null;
  };

  Engine.prototype.resolveEcc = function (line) {
    var low = String(line == null ? "" : line).toLowerCase();
    var base;
    if (low.indexOf("x448") !== -1) return "ECDH-X448";
    if (low.indexOf("x25519") !== -1 || low.indexOf("curve25519") !== -1) return "ECDH-X25519";
    if (low.indexOf("ed448") !== -1) return "Ed448";
    if (low.indexOf("ed25519") !== -1) return "Ed25519";
    if (/ecdh/.test(low)) base = "ECDH"; else base = "ECDSA";
    if (/p[-_]?521|secp521r1|nistp521/.test(low)) return base + "-P521";
    if (/p[-_]?384|secp384r1|nistp384/.test(low)) return base + "-P384";
    if (/p[-_]?224|secp224r1/.test(low)) return base + "-P224";
    if (/p[-_]?192|secp192r1|prime192v1/.test(low)) return base + "-P192";
    if (/p[-_]?256|secp256r1|prime256v1|nistp256|brainpool/.test(low)) return base + "-P256";
    return base + "-Generic";
  };

  Engine.prototype.classify = function (entry) {
    if (!entry) return "material";
    if (entry.status === "broken" || entry.status === "disallowed") return "classical-broken";
    if (entry.pqc && entry.hybrid) return "hybrid";
    if (entry.pqc) return "quantum-ready";
    if (entry.impact === "shor") return "quantum-vulnerable";
    if (entry.impact === "grover") return "grover-weakened";
    return "acceptable";
  };

  Engine.prototype._patterns = function (rule) {
    var cached = this._compiled[rule.id];
    if (!cached) {
      cached = rule.patterns.map(function (p) {
        var flags = p.ci ? "i" : "";
        if (p.m) flags += "m";
        // nosemgrep: detect-non-literal-regexp — patterns come from the
        // trusted bundled CQR_DATA registry, never from user input
        return [new RegExp(p.re, flags), p.group || null]; // nosemgrep
      });
      this._compiled[rule.id] = cached;
    }
    return cached;
  };

  Engine.prototype._makeFindings = function (rule, file, lineNo, line, m, groupHint) {
    var captured = null;
    if (groupHint) {
      try { captured = m.group ? m.group(groupHint) : m[groupHint]; } catch (e) { captured = null; }
    }
    var matchText = CQR.truncate(String(m[0]).trim(), 160);

    var entries;
    if (rule.analyzer && CQR.ANALYZERS[rule.analyzer]) {
      entries = CQR.ANALYZERS[rule.analyzer](this, rule, captured, line, matchText);
    } else {
      entries = [{}];
    }

    var self = this;
    var findings = [];
    entries.forEach(function (extra) {
      var sev = extra.severity || rule.severity;
      var algorithm = ("algorithm" in extra) ? extra.algorithm : rule.algorithm;
      var note = extra.note || "";

      if (rule.algorithm === "ECC") {
        algorithm = self.resolveEcc(line);
      }
      if (rule.category === "pq" || rule.category === "hybrid") {
        var resolved = self.resolveAlias(line);
        if (resolved) algorithm = resolved;
      }

      var bits = null;
      if (rule.extract && rule.bitsVariants) {
        // nosemgrep: detect-non-literal-regexp — same trusted data source
        var em = new RegExp(rule.extract.re).exec(line); // nosemgrep
        if (em) {
          bits = parseInt(em[rule.extract.group], 10);
          algorithm = rule.bitsVariants[String(bits)] || algorithm;
        }
        if (rule.escalate && bits !== null && bits < rule.escalate.lt) {
          sev = rule.escalate.severity;
        }
      }

      if (rule.id === "CQR-PRIVATE-KEY" && matchText.indexOf("ENCRYPTED") !== -1) {
        sev = "info";
      }

      var fid = rule.id + "|" + file + "|" + lineNo + "|" +
        CQR.fnv1a32(matchText + note);
      var finding = {
        id: fid,
        ruleId: rule.id,
        severity: sev,
        category: rule.category || "other",
        label: rule.label,
        file: file,
        line: lineNo,
        match: matchText,
        snippet: CQR.truncate(line.trim(), 200),
        note: CQR.truncate(note, 200),
        algorithm: algorithm,
        assetType: extra.assetType || rule.assetType || "algorithm",
        role: extra.role || rule.role || "implement",
        cipherSuite: extra.cipherSuite || null,
        recommendation: rule.recommendation,
        phase: rule.phase != null ? rule.phase : 2,
        ref: rule.ref || "",
        engine: "builtin",
      };
      // Table 9 protocol Version: analyzers emit the canonical list;
      // legacy-TLS findings scan the *whole line* so multi-token
      // directives keep every version, not just the first regex hit.
      var tlsVersions = extra.tlsVersions;
      if (rule.id === "CQR-TLS-LEGACY") tlsVersions = CQR.tlsVersionsIn(line);
      if (tlsVersions && tlsVersions.length) finding.tlsVersions = tlsVersions;
      // CERT-In 7.1.7 / 8.4.1.7: curated vulndb attachment (mirror of
      // engine.py match_vulndb).
      var vulns = self.matchVulndb(
        algorithm, tlsVersions || [],
        (finding.cipherSuite || "") + " " + matchText);
      if (vulns.length) finding.vulnerabilityIds = vulns;
      findings.push(finding);
    });
    return findings;
  };

  Engine.prototype.matchVulndb = function (algorithm, tlsVersions, suiteText) {
    // Mirror of engine.py match_vulndb — curated order preserved.
    var matched = [];
    var cache = this._vulnSuiteRes;
    (this.vulndb.entries || []).forEach(function (entry) {
      var hit = false;
      (entry.algorithmPrefixes || []).forEach(function (p) {
        if (algorithm && algorithm.indexOf(p) === 0) hit = true;
      });
      if (!hit && entry.tlsVersions && entry.tlsVersions.length) {
        (tlsVersions || []).forEach(function (v) {
          if (entry.tlsVersions.indexOf(v) !== -1) hit = true;
        });
      }
      if (!hit && entry.suiteRegex) {
        var re = cache[entry.id];
        if (re === undefined) {
          // nosemgrep: detect-non-literal-regexp — same trusted synced-data
          // source as the rule.extract regex above (data/vulndb.json, the
          // curated offline map; not user-controlled input).
          try { re = new RegExp(entry.suiteRegex); } // nosemgrep
          catch (e) { re = false; }
          cache[entry.id] = re;
        }
        if (re && re.test(suiteText)) hit = true;
      }
      if (hit) matched.push(entry.id);
    });
    return matched;
  };

  var TLS_VERSION_CANON = {
    "sslv2": "SSLv2", "sslv3": "SSLv3",
    "tlsv1": "TLS 1.0", "tlsv1.0": "TLS 1.0",
    "tlsv1.1": "TLS 1.1", "tlsv1.2": "TLS 1.2", "tlsv1.3": "TLS 1.3",
  };
  var TLS_VERSION_RE = /\b(SSLv[23]|TLSv1(?:\.[0-3])?)\b/gi;

  CQR.tlsVersionsIn = function (text) {
    var found = {};
    var m;
    var re = new RegExp(TLS_VERSION_RE.source, "gi");
    while ((m = re.exec(String(text || ""))) !== null) {
      var canon = TLS_VERSION_CANON[m[1].toLowerCase()];
      if (canon) found[canon] = true;
    }
    return Object.keys(found).sort();
  };

  Engine.prototype.scanText = function (file, text, kind) {
    var findings = [];
    var applicable = this.rulesForKind(kind);
    var lines = String(text).split("\n");
    for (var lineNo = 1; lineNo <= lines.length; lineNo++) {
      var line = lines[lineNo - 1];
      if (!line || !line.trim()) continue;
      for (var i = 0; i < applicable.length; i++) {
        var rule = applicable[i];
        var pats = this._patterns(rule);
        var hit = null, hint = null;
        for (var j = 0; j < pats.length; j++) {
          var m = pats[j][0].exec(line);
          if (m) { hit = m; hint = pats[j][1]; break; }
        }
        if (hit) {
          var fs = this._makeFindings(rule, file, lineNo, line, hit, hint);
          fs.forEach(function (f) { findings.push(f); });
        }
      }
    }
    this._attachMaterial(text, findings);
    return findings;
  };

  Engine.prototype._attachMaterial = function (text, findings) {
    // Mirror of engine.py _attach_material: CERT-In Table 9 material
    // fields; unparseable blocks stay untouched.
    findings.forEach(function (f) {
      if (f.ruleId === "CQR-CERTIFICATE") {
        var cert = CQR.certFieldsForLine(text, f.line);
        if (cert) f.cert = cert;
      } else if (f.ruleId === "CQR-PRIVATE-KEY") {
        var key = CQR.keyFieldsForLine(text, f.line);
        if (key) f.key = key;
      }
    });
  };

  Engine.prototype.scanFiles = function (files) {
    // files: [{path, text}] — relative posix paths.
    // Exclusion semantics mirror engine.py scan_root: a trailing "/" marks
    // a directory name; a dot-prefixed term without slash is a suffix.
    var excludes = (this.rules.meta.defaultExcludes || []).slice();
    var dirs = {};
    var suffixes = [];
    excludes.forEach(function (e) {
      if (e.slice(-1) === "/" || e.charAt(0) !== ".") {
        dirs[e.replace(/\/+$/, "")] = true;
      } else {
        suffixes.push(e);
      }
    });
    var stats = {
      target: files.target || "(browser)",
      filesScanned: 0, filesSkipped: 0, binaryFiles: 0, bytes: 0,
      skippedExts: {}, excludes: excludes,
    };
    var findings = [];
    var self = this;
    (files || []).forEach(function (entry) {
      var parts = entry.path.split("/");
      var name = parts[parts.length - 1];
      var inExcludedDir = parts.slice(0, -1).some(function (p) { return dirs[p]; });
      var suffixHit = suffixes.some(function (s) {
        return name.slice(-s.length) === s;
      });
      if (inExcludedDir || suffixHit) {
        stats.filesSkipped++;
        return;
      }
      var ext = (name.match(/\.([A-Za-z0-9]+)$/) || [])[1] || "";
      var kind = self.kindForPath(entry.path);
      if (!kind) {
        var e2 = (ext || "<none>").toLowerCase();
        stats.skippedExts[e2] = (stats.skippedExts[e2] || 0) + 1;
        stats.filesSkipped++;
        return;
      }
      stats.filesScanned++;
      stats.bytes += new TextEncoder().encode(entry.text).length;
      findings.push.apply(findings, self.scanText(entry.path, entry.text, kind));
    });
    return { findings: findings, stats: stats };
  };

  // ------------------------------------------------------------ inventory

  Engine.prototype.buildAssets = function (findingsArg) {
    var findings = CQR.sortFindings(findingsArg);
    var groups = {};
    findings.forEach(function (f) {
      var key;
      if (f.algorithm) key = f.algorithm;
      else if (f.assetType === "certificate") key = "@certificate";
      else if (f.assetType === "related-crypto-material") {
        key = f.match.indexOf("PRIVATE KEY") !== -1 ? "@private-key" : "@keystore";
      } else key = "@tls-config";
      var g = groups[key];
      if (!g) {
        g = groups[key] = {
          id: key, occurrences: 0, filesMap: {}, maxSeverity: "info",
          findingIds: [], roles: {}, versions: {}, suites: {},
          vulnerabilityIds: {},
        };
      }
      g.occurrences++;
      g.filesMap[f.file] = true;
      g.findingIds.push(f.id);
      if (f.role) g.roles[f.role] = true;
      (f.tlsVersions || []).forEach(function (v) { g.versions[v] = true; });
      (f.vulnerabilityIds || []).forEach(function (v) {
        g.vulnerabilityIds[v] = true;
      });
      // Table 9 protocols: cipher suites belong to the protocol asset,
      // even when the finding itself groups by algorithm. A finding that
      // already groups into @tls-config (NULL suites) is counted once
      // via its own group; others contribute one protocol-config
      // occurrence each.
      if (f.cipherSuite) {
        g.suites[f.cipherSuite] = true;
        if (key !== "@tls-config") {
          var tg = groups["@tls-config"];
          if (!tg) {
            tg = groups["@tls-config"] = {
              id: "@tls-config", occurrences: 0, filesMap: {},
              maxSeverity: "info", findingIds: [], roles: {}, versions: {},
              suites: {}, vulnerabilityIds: {},
            };
          }
          tg.suites[f.cipherSuite] = true;
          tg.occurrences++;
          tg.filesMap[f.file] = true;
          if ((CQR.SEVERITY_ORDER[f.severity] || 0) >
              (CQR.SEVERITY_ORDER[tg.maxSeverity] || 0)) {
            tg.maxSeverity = f.severity;
          }
        }
      }
      if (f.cert && !g.cert) g.cert = f.cert;
      if (f.key && !g.key) g.key = f.key;
      if ((CQR.SEVERITY_ORDER[f.severity] || 0) >
          (CQR.SEVERITY_ORDER[g.maxSeverity] || 0)) {
        g.maxSeverity = f.severity;
      }
    });

    var assets = [];
    Object.keys(groups).forEach(function (key) {
      var g = groups[key];
      var entry = key.charAt(0) === "@" ? null : this.entry(key);
      var asset = {
        id: key,
        name: entry ? entry.name : (CQR.PSEUDO_ASSET_NAMES[key] || key),
        classification: this.classify(entry),
        severity: g.maxSeverity !== "info" ? g.maxSeverity : null,
        occurrences: g.occurrences,
        files: Object.keys(g.filesMap).sort(),
        findingIds: g.findingIds,
        roles: Object.keys(g.roles).sort(),
        vulnerabilityIds: Object.keys(g.vulnerabilityIds).sort(),
      };
      if (entry) {
        asset.algorithm = {
          primitive: entry.primitive,
          family: entry.family || null,
          mode: entry.mode || null,
          oid: entry.oid || null,
          calId: entry.calId || null,
          classicalBits: entry.classicalBits != null ? entry.classicalBits : null,
          nistCategory: entry.nistCategory != null ? entry.nistCategory : null,
          status: entry.status || null,
          transition: entry.transition || null,
          replacement: entry.replacement || null,
          pqc: !!entry.pqc,
          hybrid: !!entry.hybrid,
        };
      }
      if (g.cert) {
        asset.cert = g.cert;
        var extMap = {};
        findings.forEach(function (f) {
          if (g.findingIds.indexOf(f.id) !== -1) {
            // Mirror Path.suffix semantics: no leading-dot or trailing-dot
            // suffix, else the last ".ext" lowercased.
            var name = f.file.split("/").pop();
            var ext = "none";
            var dot = name.lastIndexOf(".");
            if (dot > 0 && dot < name.length - 1) {
              ext = name.slice(dot).toLowerCase();
            }
            extMap[ext] = true;
          }
        });
        asset.certExts = Object.keys(extMap).sort();
      }
      if (g.key) asset.key = g.key;
      if (key === "@tls-config") {
        asset.protocol = {
          versions: Object.keys(g.versions).sort(),
          cipherSuites: Object.keys(g.suites).sort(),
        };
      }
      assets.push(asset);
    }, this);
    assets.sort(function (a, b) {
      var sa = CQR.SEVERITY_ORDER[a.severity || "info"] || 0;
      var sb = CQR.SEVERITY_ORDER[b.severity || "info"] || 0;
      if (sa !== sb) return sb - sa;
      if (a.occurrences !== b.occurrences) return b.occurrences - a.occurrences;
      return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
    });
    return assets;
  };

  Engine.prototype.buildReadiness = function (findings, stats) {
    var counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    findings.forEach(function (f) { counts[f.severity]++; });
    var weights = this.rules.meta.severityWeights;
    var penalty = 0;
    Object.keys(weights).forEach(function (s) {
      penalty += counts[s] * weights[s];
    });
    var score = Math.max(0, 100 - penalty);
    var grade = this.rules.meta.grades.find(function (g) { return score >= g.min; });
    var classCounts = {};
    var pqPresent = false;
    this.buildAssets(findings).forEach(function (a) {
      classCounts[a.classification] = (classCounts[a.classification] || 0) + 1;
      if (a.classification === "quantum-ready" || a.classification === "hybrid") {
        pqPresent = true;
      }
    });
    return {
      score: score,
      grade: grade.grade,
      gradeLabel: grade.label,
      severityCounts: counts,
      classificationCounts: classCounts,
      pqPresent: pqPresent,
      filesScanned: (stats && stats.filesScanned) || 0,
      filesSkipped: (stats && stats.filesSkipped) || 0,
      findingsCount: findings.length,
      assetsCount: Object.keys(classCounts).length,
    };
  };

  // Mirror of Python: datetime.date.fromisoformat(d) - timedelta(days=n).
  // UTC arithmetic avoids DST/timezone drift; output is YYYY-MM-DD.
  CQR.isoDateMinus = function (isoDate, days) {
    var y = parseInt(isoDate.slice(0, 4), 10);
    var m = parseInt(isoDate.slice(5, 7), 10);
    var d = parseInt(isoDate.slice(8, 10), 10);
    var dt = new Date(Date.UTC(y, m - 1, d) - days * 86400000);
    return dt.getUTCFullYear() + "-" +
      String(dt.getUTCMonth() + 1).padStart(2, "0") + "-" +
      String(dt.getUTCDate()).padStart(2, "0");
  };

  Engine.prototype.buildRoadmap = function (findings, timing) {
    var self = this;
    // Timing model (mirror of engine.build_roadmap, plan Phase C):
    // required_start = deadlineDate − migrationDays − contingencyDays;
    // "calculated" needs deadline + migration estimate; contingency
    // defaults to 0 but is always echoed explicitly. Urgency is
    // per-phase (CQR.ROADMAP_URGENCY), overridable via
    // timing.phases[phase].urgency.
    return CQR.ROADMAP.map(function (ph) {
      var deadlineDate = ph.deadlineDate || null;
      var urgency = CQR.ROADMAP_URGENCY[ph.phase] || "medium";
      var migration = null, contingency = 0;
      if (timing) {
        var gM = timing.migrationDays;
        if (typeof gM === "number" && isFinite(gM) && gM % 1 === 0) {
          migration = gM;
        }
        var gC = timing.contingencyDays;
        if (typeof gC === "number" && isFinite(gC) && gC % 1 === 0) {
          contingency = gC;
        }
        var phTiming = ((timing.phases || {})[String(ph.phase)]) || {};
        var pM = phTiming.migrationDays;
        if (typeof pM === "number" && isFinite(pM) && pM % 1 === 0) {
          migration = pM;
        }
        var pC = phTiming.contingencyDays;
        if (typeof pC === "number" && isFinite(pC) && pC % 1 === 0) {
          contingency = pC;
        }
        if (CQR.ROADMAP_URGENCY_VALUES.indexOf(phTiming.urgency) !== -1) {
          urgency = phTiming.urgency;
        }
      }
      var requiredStart = null, resolution = "unresolved", timingEcho = null;
      if (deadlineDate && migration !== null) {
        requiredStart = CQR.isoDateMinus(deadlineDate,
          migration + contingency);
        resolution = "calculated";
        timingEcho = { migrationDays: migration, contingencyDays: contingency };
      }
      var actionsMap = {};
      findings.forEach(function (f) {
        if (f.phase !== ph.phase) return;
        if ((CQR.SEVERITY_ORDER[f.severity] || 0) <= 1) return;
        var entry = self.entry(f.algorithm);
        var key = f.algorithm || f.label;
        var action = actionsMap[key];
        if (!action) {
          action = actionsMap[key] = {
            algorithm: f.algorithm || null,
            label: f.label,
            count: 0,
            severity: "info",
            files: [],
            action: f.recommendation,
            replacement: entry ? entry.replacement : null,
            ref: f.ref || "",
          };
        }
        action.count++;
        if (action.files.indexOf(f.file) === -1 && action.files.length < 3) {
          action.files.push(f.file);
        }
        if ((CQR.SEVERITY_ORDER[f.severity] || 0) >
            (CQR.SEVERITY_ORDER[action.severity] || 0)) {
          action.severity = f.severity;
        }
      });
      var actions = Object.keys(actionsMap).map(function (k) {
        return actionsMap[k];
      }).sort(function (a, b) {
        var sa = CQR.SEVERITY_ORDER[a.severity] || 0;
        var sb = CQR.SEVERITY_ORDER[b.severity] || 0;
        if (sa !== sb) return sb - sa;
        if (a.count !== b.count) return b.count - a.count;
        return (a.algorithm || a.label) < (b.algorithm || b.label) ? -1 : 1;
      }).slice(0, 12);
      var hidden = Object.keys(actionsMap).length - actions.length;
      return {
        phase: ph.phase,
        title: ph.title,
        deadline: ph.deadline,
        deadlineDate: deadlineDate,
        summary: ph.summary,
        urgency: urgency,
        resolution: resolution,
        requiredStart: requiredStart,
        timing: timingEcho,
        actions: actions,
        moreActions: hidden > 0 ? hidden : 0,
      };
    });
  };

  // Evidence record (mirror of engine.py, plan Phase E): every scan
  // carries a formal, dated evidence record. Strings are mirrored
  // byte-for-byte.
  var EVIDENCE_METHOD_STATIC = "static analysis (regex rules over source and configuration files)";
  var EVIDENCE_METHOD_SEMGREP = "semgrep import (higher-precision rules)";
  var EVIDENCE_LIMITATIONS = [
    "Static analysis finds usage in code and configuration, not runtime negotiation; negotiated outcomes require network monitoring (e.g. CryptoMon).",
    "Regex detection has inherent false positives and negatives; the semgrep mode offers higher precision on supported languages.",
    "Files skipped by extension or size remain unexamined; omitted facts mean unknown, never absent, safe or passed.",
    "Evidence relates to the state examined at collection time; component, configuration or provider changes can invalidate earlier findings.",
  ];

  Engine.prototype.buildEvidence = function (findings, stats, nowIso) {
    var content = findings.map(function (f) {
      return f.ruleId + "|" + f.file + "|" + f.line + "|" + f.match;
    }).join("");
    var isSemgrep = findings.some(function (f) {
      return f.engine === "semgrep";
    });
    var skipped = (stats && stats.skippedExts) || {};
    var skippedSorted = Object.keys(skipped).sort().reduce(
      function (acc, k) { acc[k] = skipped[k]; return acc; }, {});
    return {
      method: isSemgrep ? EVIDENCE_METHOD_SEMGREP : EVIDENCE_METHOD_STATIC,
      coverage: {
        filesScanned: (stats && stats.filesScanned) || 0,
        filesSkipped: (stats && stats.filesSkipped) || 0,
        binaryFiles: (stats && stats.binaryFiles) || 0,
        skippedExtensions: skippedSorted,
      },
      limitations: EVIDENCE_LIMITATIONS.slice(),
      collectedAt: nowIso,
      fingerprint: CQR.uuidFromHash(CQR.fnv1a32(content)),
    };
  };

  Engine.prototype.buildInventory = function (findings, stats, nowIso,
                                              org, bom, programme) {
    var sorted = CQR.sortFindings(findings);
    var assets = this.buildAssets(sorted);
    var readiness = this.buildReadiness(sorted, stats);
    var skipped = stats && stats.skippedExts ? stats.skippedExts : {};
    var skippedSorted = Object.keys(skipped).sort().reduce(function (acc, k) {
      acc[k] = skipped[k];
      return acc;
    }, {});
    return {
      tool: "cypqcready",
      toolVersion: CQR.VERSION,
      schema: "cypqcready.inventory/2",
      generated: nowIso,
      meta: {
        target: (stats && stats.target) || "",
        filesScanned: (stats && stats.filesScanned) || 0,
        filesSkipped: (stats && stats.filesSkipped) || 0,
        binaryFiles: (stats && stats.binaryFiles) || 0,
        bytes: (stats && stats.bytes) || 0,
        skippedExts: skippedSorted,
        excludes: (stats && stats.excludes) || [],
        org: org || {},
        bom: bom || {},
      },
      readiness: readiness,
      assets: assets,
      findings: sorted,
      roadmap: this.buildRoadmap(sorted,
        (programme && programme.timing) || null),
      timeline: (this.registry && this.registry.ir8547Timeline) || [],
      vulndb: this.vulndb || { entries: [] },
      // PACT programme context (plan Phase B): mirror of engine.py.
      pact: programme ? CQR.pactBuildBlock(programme, sorted, assets,
        nowIso.slice(0, 10)) : null,
      // Formal evidence record (plan Phase E).
      evidence: this.buildEvidence(sorted, stats, nowIso),
    };
  };

  // Analyzers are added to CQR.ANALYZERS below, then attached to the
  // Engine prototype's namespace reference (kept on CQR for testability).

  // ------------------------------------------------------------- emitters

  var STATUS_LABEL = {
    "approved": "NIST-approved",
    "approved-note": "NIST-approved (with caveats)",
    "deprecated-2030": "deprecated after 2030, disallowed after 2035 (IR 8547)",
    "disallowed-2030": "disallowed in 2030 (IR 8547 112-bit symmetric)",
    "deprecated": "deprecated by NIST",
    "disallowed": "disallowed by NIST",
    "broken": "classically broken",
    "pending": "pending standardization",
    "not-nist": "not a NIST standard",
  };

  // ----------------------------------------------------- CERT-In tables
  // Mirror of cli/cypqcready/certin.py (CERT-In v2.0 Tables 5/9, §4.2).

  var CERTIN_UNKNOWN = "unknown";
  var CERTIN_EOL_BY_STATUS = {
    "approved": "unknown",
    "approved-note": "unknown",
    "deprecated-2030": "2035-12-31",
    "disallowed-2030": "2030-12-31",
    "deprecated": "overdue",
    "disallowed": "overdue",
    "broken": "immediate",
    "pending": "unknown",
    "not-nist": "unknown",
  };
  var CERTIN_CRITICALITY = {
    "critical": "critical", "high": "high",
    "medium": "medium", "low": "low", "info": "low",
  };
  var CERTIN_FUNCTIONS = {
    "hash": ["digest"],
    "mac": ["mac"],
    "block-cipher": ["encryption", "decryption"],
    "stream-cipher": ["encryption", "decryption"],
    "ae": ["encryption", "decryption", "authentication-tag-generation"],
    "signature": ["signing", "verification"],
    "pke": ["encryption", "decryption"],
    "kem": ["key-encapsulation", "key-decapsulation"],
    "key-agree": ["key-agreement"],
    "kdf": ["key-derivation"],
    "drbg": ["random-generation"],
    "combiner": ["combining"],
  };
  var CERTIN_MODE_TOKEN = {
    "GCM": "gcm", "CBC": "cbc", "CCM": "ccm", "CCM8": "ccm",
    "ECB": "ecb", "CTR": "ctr", "CFB": "cfb", "OFB": "ofb",
    "POLY1305": "aead",
  };
  var CERTIN_MODE_RE = /-(GCM|CBC|CCM8|CCM|ECB|CTR|CFB|OFB|POLY1305)$/;
  var CERTIN_RESTRICTIONS = {
    "deprecated-2030": "deprecated after 2030; disallowed after 2035 (IR 8547)",
    "disallowed-2030": "disallowed after 2030 (IR 8547)",
    "deprecated": "deprecated by NIST - do not use in new designs",
    "disallowed": "disallowed by NIST",
    "broken": "classically broken - remove immediately",
  };
  var CERTIN_LIFECYCLE = {
    "design": "design", "source": "pre-build", "build": "build",
    "analyzed": "post-build", "deployed": "operations",
    "runtime": "operations",
  };
  var CERTIN_SIG_ALG_ASSET = {
    "md5WithRSAEncryption": "MD5",
    "sha1WithRSAEncryption": "SHA-1",
    "sha256WithRSAEncryption": "SHA-256",
    "sha384WithRSAEncryption": "SHA-384",
    "sha512WithRSAEncryption": "SHA-512",
  };

  CQR.certinModeForId = function (algorithmId, mode) {
    if (mode) return mode;
    var m = CERTIN_MODE_RE.exec(algorithmId || "");
    if (!m) return null;
    return CERTIN_MODE_TOKEN[m[1]] || null;
  };
  CQR.certinCryptoFunctions = function (primitive) {
    var fns = CERTIN_FUNCTIONS[primitive || ""] || [];
    return fns.length ? fns.slice() : [CERTIN_UNKNOWN];
  };
  CQR.certinEolDate = function (status) {
    return CERTIN_EOL_BY_STATUS[status || ""] || CERTIN_UNKNOWN;
  };
  CQR.certinCriticality = function (severity) {
    return CERTIN_CRITICALITY[severity || "info"] || "low";
  };
  CQR.certinPatchStatus = function (replacement) {
    return replacement ? "update-available" : "none-known";
  };
  CQR.certinUsageRestriction = function (status) {
    return CERTIN_RESTRICTIONS[status || ""] || CERTIN_UNKNOWN;
  };
  CQR.certinSplitIdVersion = function (algorithmId) {
    var id = algorithmId || "";
    var idx = id.lastIndexOf("-");
    if (idx !== -1 && /^\d+$/.test(id.slice(idx + 1))) {
      return [id.slice(0, idx), id.slice(idx + 1)];
    }
    return [id, null];
  };
  CQR.certinEnc = function (text) {
    // encodeURIComponent parity with certin.py _enc (same safe set).
    return encodeURIComponent(String(text == null ? "" : text).trim());
  };
  CQR.certinPurl = function (namespace, name, version, qualifiers) {
    var ns = String(namespace || CERTIN_UNKNOWN).trim().replace(/\s+/g, "");
    var pkg = String(name || CERTIN_UNKNOWN).trim().replace(/\s+/g, "");
    var purl = "pkg:supplier/" + CQR.certinEnc(ns) + "/" + CQR.certinEnc(pkg);
    if (version) purl += "@" + CQR.certinEnc(version);
    var keys = Object.keys(qualifiers || {}).filter(function (k) {
      return qualifiers[k];
    }).sort();
    if (keys.length) {
      purl += "?" + keys.map(function (k) {
        return CQR.certinEnc(k) + "=" + CQR.certinEnc(String(qualifiers[k]));
      }).join("&");
    }
    return purl;
  };
  CQR.certinProperties = function (asset, org) {
    org = org || {};
    var entry = asset.algorithm || {};
    var supplier = org.supplier || {};
    var author = org.author || {};
    var status = entry.status;
    var vulns = (asset.vulnerabilityIds || []).slice().sort();
    var props = [
      { name: "cypqcready:certin:supplier",
        value: (supplier && supplier.name) || CERTIN_UNKNOWN },
      { name: "cypqcready:certin:license", value: CERTIN_UNKNOWN },
      { name: "cypqcready:certin:origin", value: CERTIN_UNKNOWN },
      { name: "cypqcready:certin:dependencies", value: CERTIN_UNKNOWN },
      { name: "cypqcready:certin:vulnerabilities",
        value: vulns.length ? vulns.join(", ")
          : "none-mapped-by-vulndb (see data/vulndb.json policy)" },
      { name: "cypqcready:certin:patchStatus",
        value: CQR.certinPatchStatus(entry.replacement) },
      { name: "cypqcready:certin:releaseDate", value: CERTIN_UNKNOWN },
      { name: "cypqcready:certin:eolDate",
        value: CQR.certinEolDate(status) },
      { name: "cypqcready:certin:criticality",
        value: CQR.certinCriticality(asset.severity) },
      { name: "cypqcready:certin:usageRestrictions",
        value: CQR.certinUsageRestriction(status) },
      { name: "cypqcready:certin:checksums", value: CERTIN_UNKNOWN },
      { name: "cypqcready:certin:comments", value: CERTIN_UNKNOWN },
      { name: "cypqcready:certin:authorOfData",
        value: (author && author.name) || CERTIN_UNKNOWN },
      { name: "cypqcready:certin:executable", value: CERTIN_UNKNOWN },
      { name: "cypqcready:certin:archive", value: CERTIN_UNKNOWN },
      { name: "cypqcready:certin:structured", value: CERTIN_UNKNOWN },
    ];
    var roles = (asset.roles || []).slice().sort();
    if (roles.length) {
      props.push({ name: "cypqcready:certin:role", value: roles.join(",") });
    }
    var ns = org.namespace || (supplier && supplier.name);
    if (ns) {
      var nv = CQR.certinSplitIdVersion(asset.id);
      props.push({ name: "cypqcready:certin:uniqueIdentifier",
        value: CQR.certinPurl(ns, nv[0], nv[1], {
          classification: asset.classification,
          oid: entry.oid,
        }) });
    }
    return props;
  };

  // ------------------------------------------------------- asn1min mirror
  // Mirror of cli/cypqcready/asn1min.py — hand-rolled DER walk over PEM
  // CERTIFICATE / private-key blocks, used to fill CERT-In Table 9
  // certificate and key elements. Fails closed: anything unparseable
  // returns null and the emitters omit (never fabricate) the fields.

  // (JS regex has no DOTALL-on-group trick like Python's; pemBlocks scans
  // with a global regex below instead.)

  function pemBlocks(text) {
    var out = [];
    var re = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;
    var m;
    while ((m = re.exec(String(text))) !== null) {
      var body = m[2].replace(/\s+/g, "");
      if (body) out.push({ label: m[1], body: body, start: m.index, end: m.index + m[0].length });
    }
    return out;
  }

  function b64Bytes(body) {
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(body) || body.length % 4 !== 0) {
      return null;
    }
    try {
      var bin = atob(body);
      var bytes = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return bytes;
    } catch (e) {
      return null;
    }
  }

  var TAG_INTEGER = 0x02, TAG_BIT_STRING = 0x03, TAG_OCTET_STRING = 0x04,
    TAG_OID = 0x06, TAG_UTF8 = 0x0c, TAG_PRINTABLE = 0x13, TAG_IA5 = 0x16,
    TAG_UTC = 0x17, TAG_GENERALIZED = 0x18, TAG_SEQUENCE = 0x30, TAG_SET = 0x31;
  var STRING_TAGS = [TAG_UTF8, TAG_PRINTABLE, TAG_IA5, TAG_UTC, TAG_GENERALIZED];

  function readTlv(data, offset) {
    if (offset + 2 > data.length) throw new Error("truncated TLV header");
    var tag = data[offset];
    var first = data[offset + 1];
    var pos = offset + 2;
    var length;
    if (first & 0x80) {
      var n = first & 0x7f;
      if (n === 0 || n > 4 || pos + n > data.length) {
        throw new Error("unsupported DER length");
      }
      length = 0;
      for (var i = 0; i < n; i++) length = length * 256 + data[pos + i];
      pos += n;
    } else {
      length = first;
    }
    var end = pos + length;
    if (end > data.length) throw new Error("truncated TLV content");
    return [tag, data.slice(pos, end), end];
  }

  function iterSequence(content) {
    var out = [];
    var pos = 0;
    while (pos < content.length) {
      var tlv = readTlv(content, pos);
      out.push([tlv[0], tlv[1]]);
      pos = tlv[2];
    }
    return out;
  }

  function decodeOid(content) {
    if (!content.length) throw new Error("empty OID");
    var first = content[0];
    var arcs = first < 80 ? [Math.floor(first / 40), first % 40]
      : [2, first - 80];
    var value = 0, seen = false;
    for (var i = 1; i < content.length; i++) {
      value = (value << 7) | (content[i] & 0x7f);
      seen = true;
      if (!(content[i] & 0x80)) { arcs.push(value); value = 0; seen = false; }
    }
    if (seen) throw new Error("truncated OID arc");
    return arcs.join(".");
  }

  var OID_NAMES = {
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
  };
  var DN_NAMES = {
    "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST",
    "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.12": "title",
    "1.2.840.113549.1.9.1": "emailAddress",
  };
  var EC_BITS = { "P-256": 256, "secp256k1": 256, "P-384": 384, "P-521": 521 };

  function oidName(oid) { return OID_NAMES[oid] || oid; }

  function decodeString(tag, content) {
    // Mirror of asn1min._decode_string: UTF-8 for UTF8String, latin-1
    // for the rest (with the same replace-on-failure fallback).
    var s = "";
    for (var i = 0; i < content.length; i++) s += String.fromCharCode(content[i]);
    if (tag === TAG_UTF8) {
      try {
        return decodeURIComponent(escape(s));
      } catch (e) {
        return s;
      }
    }
    return s;
  }

  function decodeTime(tag, content) {
    var text = "";
    for (var i = 0; i < content.length; i++) {
      text += String.fromCharCode(content[i]);
    }
    var m = /^(\d+)/.exec(text);
    if (!m) throw new Error("malformed time");
    var year, rest;
    if (tag === TAG_UTC) {
      var yy = m[1];
      var y2 = parseInt(yy.slice(0, 2), 10);
      year = y2 + (y2 < 50 ? 2000 : 1900);
      rest = yy.slice(2);
    } else if (tag === TAG_GENERALIZED) {
      year = parseInt(m[1].slice(0, 4), 10);
      rest = m[1].slice(4);
    } else {
      throw new Error("not a time tag");
    }
    if (rest.length < 10) throw new Error("short time body");
    var month = parseInt(rest.slice(0, 2), 10),
      day = parseInt(rest.slice(2, 4), 10),
      hour = parseInt(rest.slice(4, 6), 10),
      minute = parseInt(rest.slice(6, 8), 10),
      seconds = parseInt(rest.slice(8, 10), 10);
    if (!(month >= 1 && month <= 12 && day >= 1 && day <= 31 && hour <= 24 &&
        minute <= 59 && seconds <= 60)) {
      throw new Error("time out of range");
    }
    var pad = function (n) { return (n < 10 ? "0" : "") + n; };
    return year + "-" + pad(month) + "-" + pad(day) + "T" + pad(hour) + ":" +
      pad(minute) + ":" + pad(seconds) + "Z";
  }

  function dnName(content) {
    var seqs = iterSequence(content);
    for (var i = 0; i < seqs.length; i++) {
      if (seqs[i][0] !== TAG_SEQUENCE) continue;
      var parts = iterSequence(seqs[i][1]);
      if (parts.length === 2 && parts[0][0] === TAG_OID) {
        var oid = decodeOid(parts[0][1]);
        var label = DN_NAMES[oid] || oid;
        var value = STRING_TAGS.indexOf(parts[1][0]) !== -1
          ? decodeString(parts[1][0], parts[1][1]) : "<binary>";
        return label + "=" + value;
      }
    }
    throw new Error("malformed RDN");
  }

  function dn(content) {
    var rdns = [];
    iterSequence(content).forEach(function (pair) {
      if (pair[0] === TAG_SET) rdns.push(dnName(pair[1]));
    });
    if (!rdns.length) throw new Error("empty name");
    return rdns.join(", ");
  }

  function rsaBits(bitstring) {
    var body = bitstring.length && bitstring[0] === 0
      ? bitstring.slice(1) : bitstring;
    var tlv = readTlv(body, 0);
    if (tlv[0] !== TAG_SEQUENCE) throw new Error("RSAPublicKey must be a SEQUENCE");
    var ints = iterSequence(tlv[1]).filter(function (p) {
      return p[0] === TAG_INTEGER;
    });
    if (!ints.length) throw new Error("RSAPublicKey without modulus");
    var modulus = ints[0][1];
    while (modulus.length && modulus[0] === 0) modulus = modulus.slice(1);
    if (!modulus.length) throw new Error("zero modulus");
    return (modulus.length - 1) * 8 + bitLength(modulus[0]);
  }

  function bitLength(b) {
    var n = 0;
    while (b) { n++; b >>= 1; }
    return n;
  }

  function spki(content) {
    var parts = iterSequence(content);
    if (parts.length !== 2 || parts[0][0] !== TAG_SEQUENCE) {
      throw new Error("malformed SPKI");
    }
    var algParts = iterSequence(parts[0][1]);
    if (!algParts.length || algParts[0][0] !== TAG_OID) {
      throw new Error("SPKI without algorithm OID");
    }
    var algOid = decodeOid(algParts[0][1]);
    var alg = oidName(algOid);
    if (algOid === "1.2.840.113549.1.1.1") {
      return { algorithm: alg, keyBits: rsaBits(parts[1][1]) };
    }
    if (algOid === "1.2.840.10045.2.1") {
      if (algParts.length > 1 && algParts[1][0] === TAG_OID) {
        var curve = oidName(decodeOid(algParts[1][1]));
        return { algorithm: curve, keyBits: EC_BITS[curve] || null };
      }
      return { algorithm: alg, keyBits: null };
    }
    if (alg === "Ed25519" || alg === "Ed448") {
      return { algorithm: alg, keyBits: alg === "Ed25519" ? 256 : 448 };
    }
    return { algorithm: alg, keyBits: null };
  }

  function parseTbs(tbs) {
    var fields = iterSequence(tbs);
    var out = {};
    var idx = 0;
    if (fields.length && fields[idx][0] === 0xa0) idx++;
    if (idx < fields.length && fields[idx][0] === TAG_INTEGER) idx++;
    if (idx < fields.length && fields[idx][0] === TAG_SEQUENCE) {
      var sigParts = iterSequence(fields[idx][1]);
      if (sigParts.length && sigParts[0][0] === TAG_OID) {
        var sigOid = decodeOid(sigParts[0][1]);
        out.signatureAlgorithm = oidName(sigOid);
        out.signatureAlgorithmOid = sigOid;
      }
      idx++;
    }
    if (idx < fields.length && fields[idx][0] === TAG_SEQUENCE) {
      out.issuer = dn(fields[idx][1]);
      idx++;
    }
    if (idx < fields.length && fields[idx][0] === TAG_SEQUENCE) {
      var times = iterSequence(fields[idx][1]);
      if (times.length === 2) {
        out.notValidBefore = decodeTime(times[0][0], times[0][1]);
        out.notValidAfter = decodeTime(times[1][0], times[1][1]);
      }
      idx++;
    }
    if (idx < fields.length && fields[idx][0] === TAG_SEQUENCE) {
      out.subject = dn(fields[idx][1]);
      idx++;
    }
    if (idx < fields.length && fields[idx][0] === TAG_SEQUENCE) {
      var pk = spki(fields[idx][1]);
      out.algorithm = pk.algorithm;
      out.keyBits = pk.keyBits;
    }
    return out;
  }

  function parseCertificateDer(data) {
    try {
      var tlv = readTlv(data, 0);
      if (tlv[0] !== TAG_SEQUENCE) return null;
      var parts = iterSequence(tlv[1]);
      if (!parts.length || parts[0][0] !== TAG_SEQUENCE) return null;
      var fields = parseTbs(parts[0][1]);
      return Object.keys(fields).length ? fields : null;
    } catch (e) {
      return null;
    }
  }

  function parseCertificatePemText(text) {
    var blocks = pemBlocks(text);
    for (var i = 0; i < blocks.length; i++) {
      if (blocks[i].label !== "CERTIFICATE") continue;
      var der = b64Bytes(blocks[i].body);
      if (!der) continue;
      var fields = parseCertificateDer(der);
      if (fields) return fields;
    }
    return null;
  }

  function keyBitsFromPkcs1(seq) {
    var ints = iterSequence(seq).filter(function (p) {
      return p[0] === TAG_INTEGER;
    });
    if (ints.length < 2) throw new Error("PKCS#1 RSA key without modulus");
    var modulus = ints[1][1];
    while (modulus.length && modulus[0] === 0) modulus = modulus.slice(1);
    if (!modulus.length) throw new Error("zero modulus");
    return { algorithm: "rsaEncryption",
      keyBits: (modulus.length - 1) * 8 + bitLength(modulus[0]) };
  }

  function keyBitsFromEc(seq) {
    var curve = null;
    iterSequence(seq).forEach(function (pair) {
      if (pair[0] === 0xa0) {
        try {
          var tlv = readTlv(pair[1], 0);
          if (tlv[0] === TAG_OID) curve = oidName(decodeOid(tlv[1]));
        } catch (e) { /* fall through */ }
      }
    });
    return { algorithm: curve || "id-ecPublicKey",
      keyBits: curve ? (EC_BITS[curve] || null) : null };
  }

  function parsePrivateKeyPem(text) {
    var blocks = pemBlocks(text);
    for (var i = 0; i < blocks.length; i++) {
      var label = blocks[i].label;
      if (label.indexOf("ENCRYPTED") !== -1) return { encrypted: true };
      var der = b64Bytes(blocks[i].body);
      if (!der) continue;
      try {
        if (label === "PRIVATE KEY") {
          var tlv = readTlv(der, 0);
          if (tlv[0] !== TAG_SEQUENCE) continue;
          var parts = iterSequence(tlv[1]);
          if (parts.length < 3 || parts[0][0] !== TAG_INTEGER ||
              parts[1][0] !== TAG_SEQUENCE) continue;
          var algParts = iterSequence(parts[1][1]);
          if (!algParts.length || algParts[0][0] !== TAG_OID) continue;
          var algOid = decodeOid(algParts[0][1]);
          if (algOid === "1.2.840.113549.1.1.1") {
            var inner = readTlv(parts[2][1], 0);
            if (inner[0] !== TAG_SEQUENCE) continue;
            var out = keyBitsFromPkcs1(inner[1]);
            out.encrypted = false;
            return out;
          }
          if (algOid === "1.2.840.10045.2.1") {
            var curve = null;
            if (algParts.length > 1 && algParts[1][0] === TAG_OID) {
              curve = oidName(decodeOid(algParts[1][1]));
            }
            if (curve) {
              return { algorithm: curve, keyBits: EC_BITS[curve] || null,
                encrypted: false };
            }
            var inner2 = readTlv(parts[2][1], 0);
            if (inner2[0] !== TAG_SEQUENCE) continue;
            var out2 = keyBitsFromEc(inner2[1]);
            out2.encrypted = false;
            return out2;
          }
          return { algorithm: oidName(algOid), keyBits: null, encrypted: false };
        }
        if (label === "RSA PRIVATE KEY") {
          var tlv3 = readTlv(der, 0);
          if (tlv3[0] !== TAG_SEQUENCE) continue;
          var out3 = keyBitsFromPkcs1(tlv3[1]);
          out3.encrypted = false;
          return out3;
        }
        if (label === "EC PRIVATE KEY") {
          var tlv4 = readTlv(der, 0);
          if (tlv4[0] !== TAG_SEQUENCE) continue;
          var out4 = keyBitsFromEc(tlv4[1]);
          out4.encrypted = false;
          return out4;
        }
      } catch (e) { continue; }
    }
    return null;
  }

  function blockLineSpan(text, start, end) {
    var firstLine = 1;
    for (var i = 0; i < start; i++) {
      if (text.charAt(i) === "\n") firstLine++;
    }
    var newlines = 0;
    for (var j = start; j < end; j++) {
      if (text.charAt(j) === "\n") newlines++;
    }
    return [firstLine, firstLine + newlines];
  }

  var KEY_LABELS = ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"];

  CQR.certFieldsForLine = function (text, lineNo) {
    var blocks = pemBlocks(String(text));
    for (var i = 0; i < blocks.length; i++) {
      if (blocks[i].label !== "CERTIFICATE") continue;
      var span = blockLineSpan(text, blocks[i].start, blocks[i].end);
      if (span[0] <= lineNo && lineNo <= span[1]) {
        var der = b64Bytes(blocks[i].body);
        return der ? parseCertificateDer(der) : null;
      }
    }
    return null;
  };

  CQR.keyFieldsForLine = function (text, lineNo) {
    var blocks = pemBlocks(String(text));
    for (var i = 0; i < blocks.length; i++) {
      var label = blocks[i].label;
      var span = blockLineSpan(text, blocks[i].start, blocks[i].end);
      if (!(span[0] <= lineNo && lineNo <= span[1])) continue;
      if (label.indexOf("ENCRYPTED") !== -1) return { encrypted: true };
      if (KEY_LABELS.indexOf(label) === -1) continue;
      var der = b64Bytes(blocks[i].body);
      if (!der) return null;
      var block = "-----BEGIN " + label + "-----\n" +
        String(text).slice(blocks[i].start, blocks[i].end)
          .replace(/^-----BEGIN [A-Z0-9 ]+-----/, "")
          .replace(/-----END [A-Z0-9 ]+-----$/, "").replace(/^\n+|\n+$/g, "") +
        "\n-----END " + label + "-----";
      return parsePrivateKeyPem(block);
    }
    return null;
  };

  // ----------------------------------------------------- PACT programme
  // Mirror of cli/cypqcready/pact.py (plan Phase B): glob matching,
  // attribution, inventory block. The two engines must emit identical
  // documents, so every default and ordering rule is mirrored here.
  //
  // Glob semantics: `**` spans path segments, `*` and `?` stay within one;
  // matching is case-sensitive. Matching rules: a use claims a finding
  // when the finding satisfies every dimension the use constrains; a use
  // without match rules claims nothing. Unmatched findings stay
  // unassigned — never guessed onto an estate.

  CQR.pactGlobEscape = function (text) {
    return String(text).replace(/[^A-Za-z0-9_]/g, function (ch) {
      return "\\" + ch;
    });
  };

  CQR.pactGlobToRegex = function (pattern) {
    var out = [];
    for (var i = 0; i < pattern.length; i++) {
      var ch = pattern[i];
      out.push((ch === "*" || ch === "?") ? ch : CQR.pactGlobEscape(ch));
    }
    // collapse star runs: ** → any, * → within-segment, ? → one char
    var src = out.join("").split("**").join("\x00")
      .split("*").join("[^/]*").split("?").join("[^/]")
      .split("\x00").join(".*");
    return new RegExp("^" + src + "$");
  };

  CQR.pactPathMatches = function (patterns, path) {
    return patterns.some(function (p) {
      return CQR.pactGlobToRegex(p).test(path);
    });
  };

  CQR.pactConstrainedMatch = function (rules, finding) {
    // Shared dimension semantics for use match rules and exception
    // scopes (mirror of pact._constrained_match): the subject satisfies
    // every constrained dimension; a rule set constraining nothing
    // matches nothing.
    var paths = rules.paths || [];
    var ruleIds = rules.ruleIds || [];
    if (!paths.length && !ruleIds.length) return false;
    if (paths.length &&
        !CQR.pactPathMatches(paths, String(finding.file || ""))) {
      return false;
    }
    if (ruleIds.length && ruleIds.indexOf(finding.ruleId) === -1) {
      return false;
    }
    return true;
  };

  CQR.pactUseMatches = function (use, finding) {
    var match = use && use.match;
    if (!match || typeof match !== "object") return false;
    return CQR.pactConstrainedMatch(match, finding);
  };

  CQR.pactExceptionCovers = function (exc, finding) {
    var scope = exc && exc.scope;
    if (!scope || typeof scope !== "object") return false;
    return CQR.pactConstrainedMatch(scope, finding);
  };

  CQR.pactExceptionStatus = function (exc, today) {
    // Mirror of pact.exception_status: active = dated and not yet
    // expired; expired = dated but past; undated = no expiry. Only
    // active exceptions suppress the CI gate.
    var expires = exc && exc.expiresAt;
    if (typeof expires !== "string" || !CQR.pactValidDate(expires)) {
      return "undated";
    }
    return expires >= today ? "active" : "expired";
  };

  CQR.pactActiveExceptions = function (programme, today) {
    return ((programme && programme.exceptions) || []).filter(function (e) {
      return e && typeof e === "object" &&
        CQR.pactExceptionStatus(e, today) === "active";
    });
  };

  CQR.pactAttributeFindings = function (programme, findings) {
    var uses = (programme && programme.uses) || [];
    var estateOf = {}, usesById = {};
    uses.forEach(function (u) {
      if (u && u.id != null) {
        estateOf[u.id] = u.estateRef;
        usesById[u.id] = u;
      }
    });
    var result = {};
    (findings || []).forEach(function (f) {
      var hitUses = [];
      uses.forEach(function (u) {
        if (u && CQR.pactUseMatches(u, f) &&
            hitUses.indexOf(u.id) === -1) {
          hitUses.push(u.id);
        }
      });
      if (!hitUses.length) return;
      var estates = [];
      hitUses.forEach(function (uid) {
        var ref = estateOf[uid];
        if (ref && estates.indexOf(ref) === -1) estates.push(ref);
      });
      var outcomes = [];
      hitUses.forEach(function (uid) {
        (((usesById[uid] || {}).outcomeRefs) || []).forEach(function (ref) {
          if (outcomes.indexOf(ref) === -1) outcomes.push(ref);
        });
      });
      result[f.id] = { uses: hitUses, estates: estates, outcomes: outcomes };
    });
    return result;
  };

  CQR.pactAssetAttributions = function (programme, assets, byFinding,
                                        findings) {
    if (!byFinding) byFinding = CQR.pactAttributeFindings(programme,
      findings || []);
    var out = {};
    (assets || []).forEach(function (a) {
      var estates = [], uses = [], outcomes = [];
      (a.findingIds || []).forEach(function (fid) {
        var att = byFinding[fid];
        if (!att) return;
        [["estates", estates], ["uses", uses],
         ["outcomes", outcomes]].forEach(function (pair) {
          att[pair[0]].forEach(function (v) {
            if (pair[1].indexOf(v) === -1) pair[1].push(v);
          });
        });
      });
      if (estates.length || uses.length || outcomes.length) {
        out[a.id] = { estates: estates, uses: uses, outcomes: outcomes };
      }
    });
    return out;
  };

  CQR.pactValidDate = function (value) {
    if (typeof value !== "string" ||
        !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
    var y = parseInt(value.slice(0, 4), 10);
    var m = parseInt(value.slice(5, 7), 10);
    var d = parseInt(value.slice(8, 10), 10);
    if (m < 1 || m > 12 || d < 1) return false;
    var dim = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][m - 1];
    if (m === 2 && ((y % 4 === 0 && y % 100 !== 0) || y % 400 === 0)) {
      dim = 29;
    }
    return d <= dim;
  };

  // Mirror of pact._timing_echo: normalised timing inputs for the
  // inventory pact block (defensive against unvalidated console drops).
  CQR.pactTimingEcho = function (timing) {
    if (!timing || typeof timing !== "object") return null;
    function intOrNull(v) {
      return (typeof v === "number" && isFinite(v) && v % 1 === 0) ? v
        : null;
    }
    var phasesOut = {};
    var phases = timing.phases;
    if (phases && typeof phases === "object") {
      Object.keys(phases).sort().forEach(function (key) {
        var value = phases[key];
        if (!value || typeof value !== "object") return;
        phasesOut[key] = {
          migrationDays: intOrNull(value.migrationDays),
          contingencyDays: intOrNull(value.contingencyDays),
          urgency: CQR.ROADMAP_URGENCY_VALUES.indexOf(value.urgency) !== -1
            ? value.urgency : null,
        };
      });
    }
    var threat = timing.threatScenarioDate;
    return {
      migrationDays: intOrNull(timing.migrationDays),
      contingencyDays: intOrNull(timing.contingencyDays),
      threatScenarioDate: (typeof threat === "string" &&
        /^\d{4}-\d{2}-\d{2}$/.test(threat)) ? threat : null,
      phases: phasesOut,
    };
  };

  CQR.pactBuildBlock = function (programme, findings, assets, today) {
    var byFinding = CQR.pactAttributeFindings(programme, findings);
    var perAsset = CQR.pactAssetAttributions(programme, assets, byFinding);
    function nn(v) { return v === undefined ? null : v; }
    var estatesOut = (((programme && programme.estates) || [])).map(
      function (est) {
        var eid = est.id;
        var estFindings = findings.filter(function (f) {
          var att = byFinding[f.id];
          return att && att.estates.indexOf(eid) !== -1;
        });
        var estAssets = (assets || []).filter(function (a) {
          var att = perAsset[a.id];
          return att && att.estates.indexOf(eid) !== -1;
        });
        var counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
        estFindings.forEach(function (f) {
          if (counts[f.severity] != null) counts[f.severity]++;
        });
        return {
          id: nn(eid), title: nn(est.title), owner: nn(est.owner),
          findings: estFindings.length, assets: estAssets.length,
          severityCounts: counts,
        };
      });
    var usesOut = (((programme && programme.uses) || [])).map(function (u) {
      return {
        id: nn(u.id), title: nn(u.title), estateRef: nn(u.estateRef),
        outcomeRefs: (u.outcomeRefs || []).slice(),
        findings: findings.filter(function (f) {
          var att = byFinding[f.id];
          return att && att.uses.indexOf(u.id) !== -1;
        }).length,
      };
    });
    var outcomesOut = (((programme && programme.outcomes) || [])).map(
      function (out) {
        return {
          id: nn(out.id), title: nn(out.title), owner: nn(out.owner),
          uses: (((programme && programme.uses) || [])).filter(function (u) {
            return u && (u.outcomeRefs || []).indexOf(out.id) !== -1;
          }).map(function (u) { return u.id; }),
        };
      });
    var depsOut = (((programme && programme.dependencies) || [])).map(
      function (dep) {
        var lag = null;
        var req = dep.requiredBy, fc = dep.supplierForecastBy;
        if (CQR.pactValidDate(req) && CQR.pactValidDate(fc)) {
          lag = Math.round(
            (Date.UTC(parseInt(fc.slice(0, 4), 10),
              parseInt(fc.slice(5, 7), 10) - 1, parseInt(fc.slice(8, 10), 10))
              - Date.UTC(parseInt(req.slice(0, 4), 10),
                parseInt(req.slice(5, 7), 10) - 1,
                parseInt(req.slice(8, 10), 10))) / 86400000);
        }
        return {
          id: nn(dep.id), title: nn(dep.title),
          useRefs: (dep.useRefs || []).slice(),
          controller: nn(dep.controller),
          internalOwner: nn(dep.internalOwner),
          requiredCapability: nn(dep.requiredCapability),
          requiredBy: nn(req), supplierForecastBy: nn(fc),
          supplierCommittedBy: nn(dep.supplierCommittedBy),
          forecastLagDays: lag,
          updates: (dep.updates || []).slice(),
        };
      });
    var assigned = Object.keys(byFinding).length;
    var unassignedAssets = (assets || []).filter(function (a) {
      return !perAsset[a.id];
    }).length;
    // Exceptions (plan Phase D), mirror of pact._exceptions_block /
    // _asset_covering_ids. Status as of `today` (scan date); the CI gate
    // evaluates at its own run time.
    var rawExceptions = ((programme && programme.exceptions) || [])
      .filter(function (e) { return e && typeof e === "object"; });
    var activeExceptions = rawExceptions.filter(function (e) {
      return CQR.pactExceptionStatus(e, today) === "active";
    });
    var activeByFinding = {};
    if (today !== null && today !== undefined) {
      findings.forEach(function (f) {
        var ids = [];
        activeExceptions.forEach(function (e) {
          if (CQR.pactExceptionCovers(e, f)) ids.push(e.id);
        });
        if (ids.length) activeByFinding[f.id] = ids;
      });
    }
    var coveringByAsset = {};
    (assets || []).forEach(function (a) {
      var fids = a.findingIds || [];
      if (!fids.length) return;
      var ids = [];
      activeExceptions.forEach(function (e) {
        var all = fids.every(function (fid) {
          return (activeByFinding[fid] || []).indexOf(e.id) !== -1;
        });
        if (all) ids.push(e.id);
      });
      if (ids.length) coveringByAsset[a.id] = ids;
    });
    function scopeEcho(scope) {
      function strList(v) {
        return Array.isArray(v) && v.every(function (x) {
          return typeof x === "string" && x.trim();
        }) ? v.slice() : [];
      }
      if (!scope || typeof scope !== "object") {
        return { paths: [], ruleIds: [] };
      }
      return { paths: strList(scope.paths),
               ruleIds: strList(scope.ruleIds) };
    }
    var exceptionsOut = null;
    if (rawExceptions.length && today !== null && today !== undefined) {
      exceptionsOut = { active: [], expired: [], undated: [] };
      rawExceptions.forEach(function (exc) {
        var status = CQR.pactExceptionStatus(exc, today);
        var fN = findings.filter(function (f) {
          return (activeByFinding[f.id] || []).indexOf(exc.id) !== -1;
        }).length;
        var aN = (assets || []).filter(function (a) {
          return (coveringByAsset[a.id] || []).indexOf(exc.id) !== -1;
        }).length;
        exceptionsOut[status].push({
          id: exc.id === undefined ? null : exc.id,
          title: exc.title === undefined ? null : exc.title,
          owner: exc.owner === undefined ? null : exc.owner,
          scope: scopeEcho(exc.scope),
          safeguards: (exc.safeguards || []).slice(),
          expiresAt: exc.expiresAt === undefined ? null : exc.expiresAt,
          decisionRef: exc.decisionRef === undefined
            ? null : exc.decisionRef,
          findings: fN, assets: aN,
        });
      });
    }
    var assetsOut = (assets || []).filter(function (a) {
      return !!perAsset[a.id];
    }).map(function (a) {
      var att = perAsset[a.id];
      return { id: a.id, estates: att.estates, uses: att.uses,
        outcomes: att.outcomes,
        exceptions: (coveringByAsset[a.id] || []) };
    });
    return {
      programme: {
        datasetId: nn(programme && programme.datasetId),
        title: nn(programme && programme.title),
        provenance: (programme && programme.provenance) || "operational",
        classification: nn(programme && programme.classification),
      },
      estates: estatesOut,
      outcomes: outcomesOut,
      uses: usesOut,
      unassigned: {
        findings: findings.length - assigned,
        assets: unassignedAssets,
      },
      dependencies: depsOut,
      // Timing inputs (plan Phase C), normalised — mirror of
      // pact._timing_echo. Resolved required-starts live on the phases.
      timing: (programme && programme.timing !== null &&
        programme.timing !== undefined)
        ? CQR.pactTimingEcho(programme.timing) : null,
      exceptions: exceptionsOut,
      assets: assetsOut,
    };
  };

  CQR.emitCdx = function (inventory, specVersion) {
    specVersion = specVersion || "1.7";
    var is16 = specVersion === "1.6";
    var meta = inventory.meta || {};
    var org = meta.org || {};
    var bom = meta.bom || {};
    var content = inventory.findings.map(function (f) {
      return f.ruleId + "|" + f.file + "|" + f.line + "|" + f.match;
    }).join("");
    var serial = CQR.uuidFromHash(CQR.fnv1a32(content));
    var refByAsset = {};
    inventory.assets.forEach(function (a) {
      refByAsset["cqr:crypto:" + CQR.slugify(a.id)] = a.id;
    });

    function assetDescription(asset) {
      var entry = asset.algorithm || {};
      var head = asset.name + " \u2014 " + asset.classification;
      if (entry.status) {
        head += " (" + (STATUS_LABEL[entry.status] || entry.status) + ")";
      }
      if (entry.classicalBits != null) {
        head += "; classical security " + entry.classicalBits + " bits";
      }
      return CQR.truncate(head, 512);
    }

    function pubkeyAssetId(alg, bits) {
      if (alg === "rsaEncryption" && bits) return "RSA-" + bits;
      if (alg && alg.indexOf("P-") === 0) return "ECDSA-" + alg.slice(2);
      return null;
    }

    // Per-asset PACT attribution precomputed in the inventory's pact
    // block (mirror of emit_cdx.build_components).
    var perAssetPact = {};
    ((inventory.pact && inventory.pact.assets) || []).forEach(function (a) {
      perAssetPact[a.id] = a;
    });

    var refs = [];
    var components = inventory.assets.map(function (asset) {
      var ref = "cqr:crypto:" + CQR.slugify(asset.id);
      refs.push(ref);
      var entry = asset.algorithm || {};
      var algProps = { primitive: entry.primitive || "unknown" };
      if (asset.id.charAt(0) !== "@") algProps.parameterSetIdentifier = asset.id;
      if (entry.classicalBits != null) algProps.classicalSecurityLevel = entry.classicalBits;
      if (entry.nistCategory != null) algProps.nistQuantumSecurityLevel = entry.nistCategory;
      if (!is16 && entry.family) algProps.algorithmFamily = entry.family;

      var extraProps = [];
      var crypto;
      if (asset.id === "@certificate") {
        var cert = asset.cert || {};
        var certProps = { certificateFormat: "X.509" };
        certProps.subjectName = cert.subject || CERTIN_UNKNOWN;
        certProps.issuerName = cert.issuer || CERTIN_UNKNOWN;
        certProps.notValidBefore = cert.notValidBefore || CERTIN_UNKNOWN;
        certProps.notValidAfter = cert.notValidAfter || CERTIN_UNKNOWN;
        var sigId = CERTIN_SIG_ALG_ASSET[cert.signatureAlgorithm];
        if (sigId && refByAsset["cqr:crypto:" + CQR.slugify(sigId)]) {
          certProps.signatureAlgorithmRef = "cqr:crypto:" + CQR.slugify(sigId);
        }
        var pkId = pubkeyAssetId(cert.algorithm, cert.keyBits);
        if (pkId && refByAsset["cqr:crypto:" + CQR.slugify(pkId)]) {
          certProps.subjectPublicKeyRef = "cqr:crypto:" + CQR.slugify(pkId);
        }
        crypto = { assetType: "certificate", certificateProperties: certProps };
        extraProps.push({
          name: "cypqcready:certin:signatureAlgorithm",
          value: (cert.signatureAlgorithm || CERTIN_UNKNOWN) +
            (cert.signatureAlgorithmOid ? " (" + cert.signatureAlgorithmOid + ")" : ""),
        });
        extraProps.push({
          name: "cypqcready:certin:subjectPublicKey",
          value: (cert.algorithm || CERTIN_UNKNOWN) +
            (cert.keyBits != null ? ", " + cert.keyBits + " bits" : ""),
        });
        extraProps.push({
          name: "cypqcready:certin:certificateExtension",
          value: (asset.certExts || []).length
            ? asset.certExts.join(", ") : CERTIN_UNKNOWN,
        });
      } else if (asset.id === "@private-key") {
        var key = asset.key || {};
        var keyProps = { type: "private-key", format: "PEM" };
        if (key.encrypted === false && key.keyBits) keyProps.size = key.keyBits;
        crypto = { assetType: "related-crypto-material",
          relatedCryptoMaterialProperties: keyProps };
        extraProps.push({ name: "cypqcready:certin:keyId",
          value: CQR.fnv1a32(asset.findingIds.slice(0, 4).join("|")) });
        extraProps.push({ name: "cypqcready:certin:keyState",
          value: CERTIN_UNKNOWN });
        extraProps.push({ name: "cypqcready:certin:keyAlgorithm",
          value: key.algorithm || CERTIN_UNKNOWN });
        extraProps.push({ name: "cypqcready:certin:keySize",
          value: key.keyBits ? String(key.keyBits) : CERTIN_UNKNOWN });
        extraProps.push({ name: "cypqcready:certin:keyCreationDate",
          value: CERTIN_UNKNOWN });
        extraProps.push({ name: "cypqcready:certin:keyActivationDate",
          value: CERTIN_UNKNOWN });
      } else if (asset.id === "@keystore" || asset.id === "@material") {
        crypto = { assetType: "related-crypto-material",
          relatedCryptoMaterialProperties: { type: "other" } };
      } else if (asset.id === "@tls-config") {
        crypto = { assetType: "protocol", protocolProperties: { type: "tls" } };
        var proto = asset.protocol || {};
        extraProps.push({ name: "cypqcready:certin:protocolVersions",
          value: (proto.versions || []).length
            ? proto.versions.join(", ") : CERTIN_UNKNOWN });
        extraProps.push({ name: "cypqcready:certin:cipherSuites",
          value: (proto.cipherSuites || []).length
            ? proto.cipherSuites.join(", ") : CERTIN_UNKNOWN });
        extraProps.push({ name: "cypqcready:certin:protocolOid",
          value: CERTIN_UNKNOWN });
      } else {
        crypto = { assetType: "algorithm", algorithmProperties: algProps };
        var mode = entry.mode || CQR.certinModeForId(asset.id);
        extraProps.push({ name: "cypqcready:certin:mode",
          value: mode || CERTIN_UNKNOWN });
        extraProps.push({ name: "cypqcready:certin:cryptoFunctions",
          value: CQR.certinCryptoFunctions(entry.primitive).join(", ") });
      }

      var properties = [
        { name: "cypqcready:classification", value: asset.classification },
        { name: "cypqcready:occurrences", value: String(asset.occurrences) },
      ];
      if (entry.status) {
        properties.push({ name: "cypqcready:status",
          value: STATUS_LABEL[entry.status] || entry.status });
      }
      if (entry.transition) {
        properties.push({ name: "cypqcready:transition", value: entry.transition });
      }
      if (entry.replacement) {
        properties.push({ name: "cypqcready:replacement", value: entry.replacement });
      }
      if (entry.calId) properties.push({ name: "cypqcready:calId", value: entry.calId });
      if (asset.algorithm) {
        properties.push({ name: "cypqcready:oid",
          value: entry.oid || CERTIN_UNKNOWN });
      }

      properties = properties.concat(CQR.certinProperties(asset, org));
      // cypqcready:pact:* attribution properties (mirror of
      // emit_cdx._pact_properties; empty when unassigned).
      var pactAtt = perAssetPact[asset.id];
      if (pactAtt) {
        if (pactAtt.estates.length) {
          properties.push({ name: "cypqcready:pact:estate",
            value: pactAtt.estates.join(", ") });
        }
        if (pactAtt.uses.length) {
          properties.push({ name: "cypqcready:pact:use",
            value: pactAtt.uses.join(", ") });
        }
        if (pactAtt.outcomes.length) {
          properties.push({ name: "cypqcready:pact:outcomes",
            value: pactAtt.outcomes.join(", ") });
        }
        if (pactAtt.exceptions && pactAtt.exceptions.length) {
          properties.push({ name: "cypqcready:pact:exception",
            value: pactAtt.exceptions.join(", ") });
        }
      }
      properties = properties.concat(extraProps);

      var occ = [];
      var findingsForAsset = CQR.sortFindings(inventory.findings).filter(function (f) {
        return asset.findingIds.indexOf(f.id) !== -1;
      });
      for (var i = 0; i < findingsForAsset.length && occ.length < 32; i++) {
        var f = findingsForAsset[i];
        occ.push({
          location: f.file + ":" + f.line,
          line: f.line,
          additionalContext: CQR.truncate((f.note || f.match || ""), 512),
        });
      }
      var comp = {
        type: "cryptographic-asset",
        "bom-ref": ref,
        name: asset.name,
        description: assetDescription(asset),
        cryptoProperties: crypto,
        properties: properties,
      };
      if (occ.length) comp.evidence = { occurrences: occ };
      return comp;
    });

    // CERT-In 7.1.7/8.4.1.7: curated CVEs mapped from vulndb (mirror of
    // emit_cdx._vuln_entries). Sorted by first appearance in curated
    // order; each entry lists every asset that matched it.
    var vulndbEntries = {};
    ((inventory.vulndb || {}).entries || []).forEach(function (e) {
      vulndbEntries[e.id] = e;
    });
    var vulnOrder = [], vulnAffects = {};
    inventory.assets.forEach(function (asset) {
      var aRef = "cqr:crypto:" + CQR.slugify(asset.id);
      (asset.vulnerabilityIds || []).forEach(function (vid) {
        if (!vulnAffects[vid]) { vulnAffects[vid] = []; vulnOrder.push(vid); }
        if (vulnAffects[vid].indexOf(aRef) === -1) vulnAffects[vid].push(aRef);
      });
    });
    var vulnerabilities = [];
    vulnOrder.forEach(function (vid) {
      var e = vulndbEntries[vid];
      if (!e) return; // unknown id in asset data — never fabricate details
      vulnerabilities.push({
        "bom-ref": "cqr:vuln:" + CQR.slugify(vid),
        id: vid,
        source: { name: "NVD", url: e.ref },
        description: e.note + " Applies when: " + e.condition + ".",
        ratings: [{ severity: e.severity }],
        affects: vulnAffects[vid].map(function (r) { return { ref: r }; }),
      });
    });

    var supplier = org.supplier || {};
    var author = org.author || {};
    var bclass = bom.level ? bom.level : null;
    var bomClass = bom["class"] || "analyzed";
    var lifecycle = CERTIN_LIFECYCLE[bomClass] || "post-build";
    var targetName = meta.target || "scan-target";
    var targetProps = [
      { name: "cypqcready:readinessScore", value: String(inventory.readiness.score) },
      { name: "cypqcready:readinessGrade", value: inventory.readiness.grade },
      { name: "cypqcready:certin:bomLevel",
        value: bom.level || CERTIN_UNKNOWN },
      { name: "cypqcready:certin:bomClass", value: bomClass },
      { name: "cypqcready:certin:authorOfData",
        value: (author && author.name) || CERTIN_UNKNOWN },
    ];
    if (inventory.pact && inventory.pact.programme) {
      targetProps.push({ name: "cypqcready:pact:dataset",
        value: inventory.pact.programme.datasetId });
      // Dated roadmap state (mirror of emit_cdx._target_component).
      var timingEntries = (inventory.roadmap || []).filter(function (ph) {
        return !!ph.deadlineDate;
      }).map(function (ph) {
        return "p" + ph.phase + ":" + ph.resolution + ":" +
          (ph.requiredStart || "-") + ":" + ph.urgency;
      });
      if (timingEntries.length) {
        targetProps.push({ name: "cypqcready:pact:roadmapTiming",
          value: timingEntries.join("; ") });
      }
      if (inventory.pact.timing &&
          inventory.pact.timing.threatScenarioDate) {
        targetProps.push({ name: "cypqcready:pact:threatScenarioDate",
          value: inventory.pact.timing.threatScenarioDate });
      }
      var excBlock = inventory.pact.exceptions;
      if (excBlock) {
        ["active", "expired", "undated"].forEach(function (key) {
          targetProps.push({
            name: "cypqcready:pact:exceptions" +
              key.charAt(0).toUpperCase() + key.slice(1),
            value: String(excBlock[key].length) });
        });
        var expiredIds = excBlock.expired.map(function (e) {
          return e.id;
        }).filter(function (id) { return id !== null; });
        if (expiredIds.length) {
          targetProps.push({ name: "cypqcready:pact:exceptionsExpiredIds",
            value: expiredIds.join(", ") });
        }
      }
    }
    // Evidence record annotations (plan Phase E) — always present
    // (mirror of emit_cdx._target_component); the review gate reads
    // these from the CBOMs to date the supersession.
    var ev = inventory.evidence || {};
    targetProps.push({ name: "cypqcready:pact:evidenceMethod",
      value: ev.method || CERTIN_UNKNOWN });
    targetProps.push({ name: "cypqcready:pact:evidenceCollected",
      value: ev.collectedAt || CERTIN_UNKNOWN });
    targetProps.push({ name: "cypqcready:pact:evidenceFingerprint",
      value: ev.fingerprint || CERTIN_UNKNOWN });
    var targetComp = {
      type: "application",
      "bom-ref": "cqr:target",
      name: targetName,
      properties: targetProps,
    };
    if (org.componentVersion) targetComp.version = org.componentVersion;
    if (supplier && supplier.name) targetComp.supplier = { name: supplier.name };
    var ns = org.namespace || (supplier && supplier.name);
    if (ns) {
      targetComp.purl = CQR.certinPurl(ns,
        targetName.split("/").pop(), org.componentVersion);
    }
    if (org.license) targetComp.licenses = [{ expression: org.license }];

    var metadata = {
      timestamp: inventory.generated,
      tools: { components: [{ type: "application", name: "cypqcready",
        version: CQR.VERSION,
        description: "Post-quantum readiness scanner (CBOM emitter)" }] },
      component: targetComp,
    };
    if (supplier && supplier.name) metadata.supplier = { name: supplier.name };
    metadata.lifecycles = [{ phase: lifecycle }];
    var doc = {
      "$schema": "https://cyclonedx.org/schema/bom-" + specVersion + ".schema.json",
      bomFormat: "CycloneDX",
      specVersion: specVersion,
      serialNumber: "urn:uuid:" + serial,
      version: 1,
      metadata: metadata,
      components: components,
      dependencies: [{ ref: "cqr:target", dependsOn: refs }],
    };
    if (vulnerabilities.length) doc.vulnerabilities = vulnerabilities;
    return doc;
  };

  CQR.emitSpdx = function (inventory) {
    var base = "urn:cypqcready:" + CQR.fnv1a32(
      inventory.findings.map(function (f) { return f.id; }).join(""));
    var toolId = base + ":tool";
    var docId = base + ":document";
    var sbomId = base + ":sbom";
    var meta = inventory.meta || {};
    var org = meta.org || {};
    var bom = meta.bom || {};
    var targetName = meta.target || "scan-target";
    var targetId = base + ":target";

    function propEntries(asset) {
      var entry = asset.algorithm || {};
      var pairs = [
        ["cypqcready:classification", asset.classification],
        ["cypqcready:occurrences", String(asset.occurrences)],
      ];
      if (entry.primitive) {
        pairs.push(["cypqcready:assetType", "algorithm"]);
        pairs.push(["cypqcready:primitive", entry.primitive || "unknown"]);
        if (entry.family) pairs.push(["cypqcready:algorithmFamily", entry.family]);
        if (entry.classicalBits != null) pairs.push(["cypqcready:classicalSecurityLevel", String(entry.classicalBits)]);
        if (entry.nistCategory != null) pairs.push(["cypqcready:nistQuantumSecurityLevel", String(entry.nistCategory)]);
        if (entry.status) {
          pairs.push(["cypqcready:status", entry.status]);
          pairs.push(["cypqcready:statusLabel", STATUS_LABEL[entry.status] || entry.status]);
        }
        if (entry.transition) pairs.push(["cypqcready:transition", entry.transition]);
        if (entry.replacement) pairs.push(["cypqcready:replacement", entry.replacement]);
        if (entry.calId) pairs.push(["cypqcready:calId", entry.calId]);
        pairs.push(["cypqcready:oid", entry.oid || CERTIN_UNKNOWN]);
        var mode = entry.mode || CQR.certinModeForId(asset.id);
        pairs.push(["cypqcready:certin:mode", mode || CERTIN_UNKNOWN]);
        pairs.push(["cypqcready:certin:cryptoFunctions",
          CQR.certinCryptoFunctions(entry.primitive).join(", ")]);
      } else {
        var pseudoType = {
          "@certificate": "certificate",
          "@private-key": "related-crypto-material",
          "@keystore": "related-crypto-material",
          "@material": "related-crypto-material",
          "@tls-config": "protocol",
        }[asset.id] || "other";
        pairs.push(["cypqcready:assetType", pseudoType]);
        var cert = asset.cert || {};
        if (Object.keys(cert).length) {
          pairs.push(["cypqcready:certin:subjectName",
            cert.subject || CERTIN_UNKNOWN]);
          pairs.push(["cypqcready:certin:issuerName",
            cert.issuer || CERTIN_UNKNOWN]);
          pairs.push(["cypqcready:certin:notValidBefore",
            cert.notValidBefore || CERTIN_UNKNOWN]);
          pairs.push(["cypqcready:certin:notValidAfter",
            cert.notValidAfter || CERTIN_UNKNOWN]);
          pairs.push(["cypqcready:certin:signatureAlgorithm",
            cert.signatureAlgorithm || CERTIN_UNKNOWN]);
          pairs.push(["cypqcready:certin:subjectPublicKey",
            (cert.algorithm || CERTIN_UNKNOWN) +
            (cert.keyBits != null ? ", " + cert.keyBits + " bits" : "")]);
        }
        var key = asset.key || {};
        if (Object.keys(key).length) {
          pairs.push(["cypqcready:certin:keyAlgorithm",
            key.algorithm || CERTIN_UNKNOWN]);
          pairs.push(["cypqcready:certin:keySize",
            key.keyBits ? String(key.keyBits) : CERTIN_UNKNOWN]);
          pairs.push(["cypqcready:certin:keyState", CERTIN_UNKNOWN]);
        }
        if (asset.id === "@tls-config") {
          var proto = asset.protocol || {};
          pairs.push(["cypqcready:certin:protocolVersions",
            (proto.versions || []).length
              ? proto.versions.join(", ") : CERTIN_UNKNOWN]);
          pairs.push(["cypqcready:certin:cipherSuites",
            (proto.cipherSuites || []).length
              ? proto.cipherSuites.join(", ") : CERTIN_UNKNOWN]);
          pairs.push(["cypqcready:certin:protocolOid", CERTIN_UNKNOWN]);
        }
      }
      CQR.certinProperties(asset, org).forEach(function (p) {
        pairs.push([p.name, p.value]);
      });
      var files = asset.files.slice(0, 16).join(";");
      if (files) pairs.push(["cypqcready:files", files]);
      return pairs.map(function (p) {
        return {
          type: "extension_CdxPropertyEntry",
          cdxPropName: p[0],
          cdxPropValue: p[1],
        };
      });
    }

    var supplier = org.supplier || {};
    var ns = org.namespace || (supplier && supplier.name);

    var assetIds = [];
    var assetElements = inventory.assets.map(function (asset) {
      var aid = base + ":asset:" + CQR.slugify(asset.id);
      assetIds.push(aid);
      var pkg = {
        type: "software_Package",
        spdxId: aid,
        creationInfo: "_:creationinfo",
        name: asset.name,
        software_primaryPurpose: "other",
        extension: [{
          type: "extension_CdxPropertiesExtension",
          cdxProperty: propEntries(asset),
        }],
      };
      if (ns) {
        var nv = CQR.certinSplitIdVersion(asset.id);
        pkg.software_packageUrl = CQR.certinPurl(ns, nv[0], nv[1]);
      }
      return pkg;
    });

    var relationships = assetIds.map(function (aid, i) {
      return {
        type: "Relationship",
        spdxId: base + ":relationship:contains:" + (i + 1),
        creationInfo: "_:creationinfo",
        from: targetId,
        relationshipType: "contains",
        to: [aid],
      };
    });

    var targetPkg = {
      type: "software_Package",
      spdxId: targetId,
      creationInfo: "_:creationinfo",
      name: targetName,
      software_downloadLocation: "NOASSERTION",
      software_primaryPurpose: "application",
      software_copyrightText: "NOASSERTION",
    };
    if (org.componentVersion) targetPkg.software_packageVersion = org.componentVersion;
    if (supplier && supplier.name) targetPkg.software_supplier = supplier.name;
    if (ns) targetPkg.software_packageUrl =
      CQR.certinPurl(ns, targetName.split("/").pop(), org.componentVersion);

    return {
      "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
      "@graph": [
        {
          type: "CreationInfo",
          "@id": "_:creationinfo",
          createdBy: [toolId],
          specVersion: "3.0.1",
          created: inventory.generated,
        },
        { type: "Tool", spdxId: toolId, creationInfo: "_:creationinfo",
          name: "cypqcready-" + CQR.VERSION },
        {
          type: "SpdxDocument",
          spdxId: docId,
          creationInfo: "_:creationinfo",
          rootElement: [sbomId],
          element: [toolId, sbomId, targetId].concat(assetIds)
            .concat(relationships.map(function (r) { return r.spdxId; })),
          profileConformance: ["core", "software", "extension"],
        },
        {
          type: "software_Sbom",
          spdxId: sbomId,
          creationInfo: "_:creationinfo",
          rootElement: [targetId],
          element: [targetId].concat(assetIds),
          software_sbomType: [bom["class"] || "analyzed"],
        },
        targetPkg,
      ].concat(assetElements).concat(relationships),
    };
  };

  // ------------------------------------------------------------- VEX
  // CERT-In 7.1.6/8.4.1.6 statuses; CycloneDX analysis.state enum mapped
  // per the official CycloneDX↔VEX mapping (mirror of certin.py).
  var VEX_STATUS_BY_CLASS = {
    "quantum-vulnerable": "affected",
    "classical-broken": "affected",
    "grover-weakened": "affected",
    "acceptable": "not_affected",
    "quantum-ready": "not_affected",
    "hybrid": "not_affected",
    "material": "under_investigation",
  };
  var CDX_ANALYSIS_STATE = {
    "affected": "exploitable",
    "fixed": "resolved",
    "not_affected": "not_affected",
    "under_investigation": "in_triage",
  };
  var VEX_RATING_BY_SEVERITY = {
    "critical": "critical", "high": "high", "medium": "medium",
    "low": "low", "info": "info",
  };
  var VEX_SOURCE = {
    name: "NIST IR 8547 transition status (post-quantum exposure)",
    url: "https://doi.org/10.6028/NIST.IR.8547",
  };

  CQR.vexStatus = function (asset) {
    // Mirror of certin.py vex_status: no affected→fixed upgrade — a
    // replacement elsewhere in the corpus does not remediate live usage.
    var aid = asset.id || "";
    if (aid === "@tls-config") return "affected";
    var classification = asset.classification || "material";
    var status = VEX_STATUS_BY_CLASS[classification] || "under_investigation";
    if (status === "under_investigation" &&
        (aid === "@certificate" || aid === "@private-key")) {
      var parsed = asset.cert || asset.key || {};
      var alg = parsed.algorithm || "";
      if (alg.indexOf("rsa") === 0 || alg.indexOf("ecdsa") === 0 ||
          alg.indexOf("id-ec") === 0 || alg.indexOf("P-") === 0 ||
          (aid === "@private-key" && alg)) {
        status = "affected";
      }
    }
    return status;
  };

  function vexDetail(asset) {
    var entry = asset.algorithm || {};
    var parts = ["Classification: " + asset.classification];
    if (entry.status) parts.push("NIST status: " + entry.status);
    if (entry.transition) parts.push(entry.transition);
    return CQR.truncate(parts.join("; "), 512);
  }

  // -------------------------------------------------- PACT Core export
  // Mirror of emit_pactcore.py (plan Phase F): a urn:pact:core:1.0-shaped
  // dataset built purely from the inventory. Every mapping decision —
  // synthesized owner parties, attribution always "proposed", "Not
  // recorded" placeholders, dated-exceptions-only issues, slugified ids
  // with collision suffixes — is mirrored exactly.

  CQR.PACT_CORE_SCHEMA = "urn:pact:core:1.0";
  CQR.PACT_CORE_VERSION = "1.0";
  CQR.PACT_TOOL_PARTY_ID = "party-cypqcready";
  CQR.PACT_EVIDENCE_ID = "evidence-scan";
  CQR.PACT_PROGRAMME_ID = "programme";
  CQR.PACT_NOT_RECORDED = "Not recorded";

  CQR.pactCorePartyId = function (owner, used, suffixes) {
    var slug = CQR.slugify("party-" + (owner || "unknown"));
    if (!used[slug]) {
      used[slug] = true;
      suffixes[owner] = 1;
      return slug;
    }
    suffixes[owner] = (suffixes[owner] || 1) + 1;
    slug = slug + "-" + suffixes[owner];
    used[slug] = true;
    return slug;
  };

  CQR.pactCoreCryptoFor = function (asset) {
    // Mirror of emit_pactcore._crypto_for: PACT Core crypto object per
    // asset (same assetType mapping as the CBOM emitter).
    var aid = asset.id;
    if (aid === "@tls-config") {
      var proto = asset.protocol || {};
      var versions = (proto.versions || []).join(", ");
      var out = { asset_type: "protocol" };
      if (versions) out.protocol = { version: versions };
      return out;
    }
    if (aid === "@certificate") {
      var cert = asset.cert || {};
      var certOut = {};
      [["subject", "subject"], ["issuer", "issuer"],
       ["notValidBefore", "not_before"], ["notValidAfter", "not_after"]]
        .forEach(function (pair) {
          if (cert[pair[0]]) certOut[pair[1]] = cert[pair[0]];
        });
      return { asset_type: "certificate", certificate: certOut };
    }
    if (aid === "@private-key" || aid === "@keystore" || aid === "@material") {
      var mt = aid === "@private-key" ? "private-key"
        : (aid === "@keystore" ? "keystore" : "other");
      return { asset_type: "related_crypto_material",
        related_crypto_material: { material_type: mt } };
    }
    var entry = asset.algorithm || {};
    var alg = {};
    if (entry.primitive) alg.primitive = entry.primitive;
    if (aid.charAt(0) !== "@") alg.parameter_set = aid;
    if (entry.oid) alg.oid = entry.oid;
    return { asset_type: "algorithm", algorithm: alg };
  };

  CQR.emitPactCore = function (inventory) {
    var meta = inventory.meta || {};
    var org = meta.org || {};
    var target = meta.target || "scan-target";
    var now = inventory.generated;
    var pact = inventory.pact || {};
    var programme = pact.programme || {};
    var evidence = inventory.evidence || {};
    var findings = inventory.findings || [];
    var assets = inventory.assets || [];
    var estatesIn = pact.estates || [];
    var outcomesIn = pact.outcomes || [];
    var usesIn = pact.uses || [];
    var depsIn = pact.dependencies || [];
    var exceptions = pact.exceptions || { active: [], expired: [],
      undated: [] };
    var NR = CQR.PACT_NOT_RECORDED;

    var parties = [{
      id: CQR.PACT_TOOL_PARTY_ID,
      title: "cypqcready (automated scanner)",
      kind: "organisation",
      roles: ["Evidence collection (static analysis)"],
    }];
    var usedIds = {};
    usedIds[CQR.PACT_TOOL_PARTY_ID] = true;
    var suffixes = {};
    var partyByOwner = {};

    function ownerParty(owner, role) {
      if (typeof owner !== "string" || !owner.trim()) {
        return CQR.PACT_TOOL_PARTY_ID;
      }
      if (!partyByOwner[owner]) {
        var pid = CQR.pactCorePartyId(owner, usedIds, suffixes);
        partyByOwner[owner] = pid;
        parties.push({ id: pid, title: owner, kind: "team", roles: [role] });
      } else {
        parties.forEach(function (party) {
          if (party.id === partyByOwner[owner] &&
              party.roles.indexOf(role) === -1) {
            party.roles.push(role);
          }
        });
      }
      return partyByOwner[owner];
    }

    var estateParties = estatesIn.map(function (est) {
      return ownerParty(est.owner, "Cryptographic estate owner");
    });
    outcomesIn.forEach(function (out) {
      ownerParty(out.owner, "Protected outcome owner");
    });
    depsIn.forEach(function (dep) {
      ownerParty(dep.internalOwner, "Internal dependency owner");
      ownerParty(dep.controller, "External dependency controller");
    });

    var programmeOwner = estateParties.length ? estateParties[0]
      : CQR.PACT_TOOL_PARTY_ID;

    var undatedCount = (exceptions.undated || []).length;
    var activeCount = (exceptions.active || []).length;
    var expiredCount = (exceptions.expired || []).length;
    var methodDisp = evidence.method || "static analysis";
    var description = "Cryptographic inventory and programme context " +
      "exported from a cypqcready scan of " + target + " (" + methodDisp +
      "). " + findings.length + " finding(s) across " + assets.length +
      " crypto asset(s). " +
      (activeCount + expiredCount + undatedCount
        ? (activeCount + expiredCount + undatedCount) +
          " accepted exception(s) (" + activeCount + " active / " +
          expiredCount + " expired / " + undatedCount + " undated) are " +
          "recorded in the programme file and the cypqcready outputs; " +
          "they are not exported as PACT Core issues because that model " +
          "requires accept-decision and criterion links. " : "") +
      "Decisions, approvals and governance remain with the organisation; " +
      "this export carries scanner evidence only.";
    var programmeRec = {
      id: CQR.PACT_PROGRAMME_ID,
      title: programme.title || ("cypqcready scan programme for " + target),
      institution: ((org.supplier || {}).name) || NR,
      owner_ref: programmeOwner,
      scope: "Scanned target " + target + ": " +
        ((evidence.coverage || {}).filesScanned || 0) + " file(s) scanned, " +
        ((evidence.coverage || {}).filesSkipped || 0) + " skipped.",
      exclusions: Object.keys(((evidence.coverage || {}).skippedExtensions)
        || {}),
      governance: "Decisions and approvals remain with the organisation's " +
        "own governance records; this export carries scanner evidence only.",
      review: "Re-scan and compare with `cypqcready review` at least " +
        "quarterly, and after material changes.",
      requirements: [],
    };

    var estatesOut = estatesIn.map(function (est, i) {
      return {
        id: est.id === undefined ? null : est.id,
        title: est.title || est.id,
        owner_ref: estateParties[i],
        scope: est.scope || est.title || NR,
        exclusions: (est.exclusions || []).slice(),
      };
    });

    var outcomesOut = outcomesIn.map(function (out) {
      return {
        id: out.id === undefined ? null : out.id,
        title: out.title || out.id,
        owner_ref: ownerParty(out.owner, "Protected outcome owner"),
        protection: out.protection || NR,
        consequences: out.consequences || NR,
        protection_period: out.protectionPeriod || NR,
      };
    });

    var usesOut = usesIn.map(function (use) {
      return {
        id: use.id === undefined ? null : use.id,
        title: use.title || use.id,
        estate_ref: use.estateRef === undefined ? null : use.estateRef,
        outcome_refs: (use.outcomeRefs || []).slice(),
        purpose: use.purpose || use.title || NR,
        scope: "Match rules are applied at scan time; see the inventory's " +
          "pact block for per-use counts.",
      };
    });

    var depsOut = depsIn.map(function (dep) {
      var depRec = {
        id: dep.id === undefined ? null : dep.id,
        title: dep.title || dep.id,
        use_refs: (dep.useRefs || []).slice(),
        controller_ref: ownerParty(dep.controller,
          "External dependency controller"),
        internal_owner_ref: ownerParty(dep.internalOwner,
          "Internal dependency owner"),
        required_capability: dep.requiredCapability || NR,
        constraints: (dep.constraints || []).slice(),
        // updates are not exported: PACT Core items are `readiness`
        // records requiring their own ids/evidence links (see
        // emit_pactcore.py).
      };
      // Date fields are strings-or-absent in the PACT Core model; an
      // absent commitment stays absent (never null, never invented).
      [["requiredBy", "required_by"],
       ["supplierForecastBy", "supplier_forecast_by"],
       ["supplierCommittedBy", "supplier_committed_by"]].forEach(
        function (pair) {
          if (dep[pair[0]]) depRec[pair[1]] = dep[pair[0]];
        });
      return depRec;
    });

    var componentsOut = [];
    var stateByAsset = {};
    assets.forEach(function (asset) {
      var cid = "component-" + CQR.slugify(asset.id);
      var stateId = "state-" + CQR.slugify(asset.id);
      stateByAsset[asset.id] = stateId;
      componentsOut.push({
        id: cid,
        title: asset.name || asset.id,
        kind: "cryptographic_asset",
        crypto: CQR.pactCoreCryptoFor(asset),
        external_ids: [{ system: "cypqcready", value: asset.id }],
        states: [{
          id: stateId,
          title: (asset.name || asset.id) + " \u2014 as scanned",
          instance: "as-scanned",
          recorded_at: now,
          context: {
            environment: "static analysis scan",
            path: "primary",
            boundary: "source and configuration files of the scan target",
          },
          configuration: "as recorded by the scan at " + now,
        }],
      });
    });

    var fidToAsset = {};
    assets.forEach(function (asset) {
      (asset.findingIds || []).forEach(function (fid) {
        fidToAsset[fid] = asset.id;
      });
    });
    var occurrencesOut = [];
    findings.forEach(function (f) {
      var assetId = fidToAsset[f.id];
      if (assetId === undefined) return; // never fabricate an asset link
      occurrencesOut.push({
        id: "occ-" + CQR.slugify(f.id),
        title: (f.label || f.ruleId) + " in " + f.file + ":" + f.line,
        asset_ref: "component-" + CQR.slugify(assetId),
        host_state_ref: stateByAsset[assetId],
        role: f.role || "use",
        location: f.file + ":" + f.line,
        attribution: "proposed",
        assertions: [{
          id: "assert-" + CQR.slugify(f.id),
          kind: "present",
          result: "positive",
          evidence_refs: [CQR.PACT_EVIDENCE_ID],
          rationale: "Matched by rule " + f.ruleId + " at " + f.file + ":" +
            f.line + ".",
        }],
      });
    });

    var cov = evidence.coverage || {};
    var skipped = cov.skippedExtensions || {};
    var extDisp = Object.keys(skipped).map(function (k) {
      return k + " (" + skipped[k] + ")";
    }).join(", ") || "none";
    var evidenceRec = {
      id: CQR.PACT_EVIDENCE_ID,
      title: "cypqcready scan evidence for " + target,
      source: {
        name: "cypqcready scan",
        owner_ref: CQR.PACT_TOOL_PARTY_ID,
        document_id: "cypqcready-inventory",
        version: CQR.VERSION,
        format: "cypqcready inventory JSON",
        refresh: "Regenerate on every scan; compare with " +
          "`cypqcready review`.",
        confidence_basis: "Static analysis of the scanned files at " +
          "collection time; standing limitations are listed on this record.",
      },
      collected_at: evidence.collectedAt || now,
      period_start: evidence.collectedAt || now,
      period_end: evidence.collectedAt || now,
      method: evidence.method || NR,
      subject_refs: componentsOut.map(function (c) { return c.id; }),
      coverage: (cov.filesScanned || 0) + " file(s) scanned, " +
        (cov.filesSkipped || 0) + " skipped (" + (cov.binaryFiles || 0) +
        " binary); skipped extensions: " + extDisp,
      limitations: (evidence.limitations || []).slice(),
      // The evidence content is the inventory itself (see source); the
      // fingerprint identifies it deterministically. The PACT Core
      // evidence model requires content or uri.
      content: evidence.fingerprint || NR,
    };

    // Issues deliberately not exported — the PACT Core issue model
    // requires accept-decision and criterion links for kind "exception"
    // (schema allOf + semantic rule R10); see emit_pactcore.py.

    return {
      "$schema": CQR.PACT_CORE_SCHEMA,
      schema_version: CQR.PACT_CORE_VERSION,
      dataset_id: programme.datasetId || ("cypqcready-" +
        CQR.slugify(target)),
      exported_at: now,
      provenance: programme.provenance || "operational",
      description: description,
      programme: programmeRec,
      parties: parties,
      estates: estatesOut,
      outcomes: outcomesOut,
      uses: usesOut,
      dependencies: depsOut,
      components: componentsOut,
      occurrences: occurrencesOut,
      evidence: [evidenceRec],
    };
  };

  CQR.emitVex = function (inventory, specVersion) {
    specVersion = specVersion || "1.7";
    var serial = CQR.uuidFromHash(CQR.fnv1a32(
      inventory.findings.map(function (f) { return f.id; }).join("") +
      "|vex"));
    var assetIds = inventory.assets.map(function (a) { return a.id; });
    var components = CQR.emitCdx(inventory, specVersion).components;
    var statements = [];
    inventory.assets.forEach(function (asset) {
      var ref = "cqr:crypto:" + CQR.slugify(asset.id);
      var status = CQR.vexStatus(asset);
      var entry = asset.algorithm || {};
      var recommendation = entry.replacement ||
        "Review this cryptographic asset for post-quantum migration.";
      if (asset.id === "@tls-config") {
        recommendation = "Migrate to TLS 1.3 with PQ key exchange " +
          "(X25519MLKEM768 hybrid); remove SSLv2/v3 and TLS 1.0/1.1.";
      }
      statements.push({
        "bom-ref": "cqr:vex:" + CQR.slugify(asset.id),
        id: asset.id.charAt(0) === "@" ? asset.id.slice(1) : asset.id,
        source: {
          name: VEX_SOURCE.name, url: VEX_SOURCE.url,
        },
        ratings: [{ severity: VEX_RATING_BY_SEVERITY[asset.severity] || "unknown" }],
        description: vexDetail(asset),
        recommendation: CQR.truncate(recommendation, 512),
        analysis: {
          state: CDX_ANALYSIS_STATE[status],
          detail: CQR.truncate("CERT-In VEX status: " + status + ". " +
            vexDetail(asset), 512),
        },
        affects: [{ ref: ref }],
        properties: [{ name: "cypqcready:vex:status", value: status }],
      });
    });
    // Curated CVEs ride along without analysis statements (mirror).
    var vulndbEntries = {};
    ((inventory.vulndb || {}).entries || []).forEach(function (e) {
      vulndbEntries[e.id] = e;
    });
    var vulnOrder = [], vulnAffects = {};
    inventory.assets.forEach(function (asset) {
      var aRef = "cqr:crypto:" + CQR.slugify(asset.id);
      (asset.vulnerabilityIds || []).forEach(function (vid) {
        if (!vulnAffects[vid]) { vulnAffects[vid] = []; vulnOrder.push(vid); }
        if (vulnAffects[vid].indexOf(aRef) === -1) vulnAffects[vid].push(aRef);
      });
    });
    var cves = [];
    vulnOrder.forEach(function (vid) {
      var e = vulndbEntries[vid];
      if (!e) return;
      cves.push({
        "bom-ref": "cqr:vuln:" + CQR.slugify(vid),
        id: vid,
        source: { name: "NVD", url: e.ref },
        description: e.note + " Applies when: " + e.condition + ".",
        ratings: [{ severity: e.severity }],
        affects: vulnAffects[vid].map(function (r) { return { ref: r }; }),
      });
    });
    return {
      "$schema": "https://cyclonedx.org/schema/bom-" + specVersion + ".schema.json",
      bomFormat: "CycloneDX",
      specVersion: specVersion,
      serialNumber: "urn:uuid:" + serial,
      version: 1,
      metadata: {
        timestamp: inventory.generated,
        tools: { components: [{ type: "application", name: "cypqcready",
          version: CQR.VERSION,
          description: "Post-quantum readiness scanner (VEX emitter)" }] },
        component: {
          type: "application",
          "bom-ref": "cqr:target",
          name: (inventory.meta && inventory.meta.target) || "scan-target",
          properties: [{ name: "cypqcready:vex:profile",
            value: "cert-in-2.0" }],
        },
      },
      components: components,
      vulnerabilities: statements.concat(cves),
    };
  };

  // ------------------------------------------------------------- QBOM
  // CERT-In §8.3 Table 8 (mirror of emit_qbom.py).
  var QBOM_ELEMENTS = ["modelName", "version", "vendorOrigin",
    "licenseInformation", "communicationProtocol", "hardware",
    "softwareDependencies", "environmentalImpact"];

  CQR.emitQbom = function (inventory, meta, specVersion) {
    meta = meta || {};
    specVersion = specVersion || "1.7";
    var org = (inventory.meta || {}).org || {};
    var supplier = org.supplier || {};
    var vendor = meta.vendorOrigin || (supplier && supplier.name) || "";
    var serial = CQR.uuidFromHash(CQR.fnv1a32(
      inventory.findings.map(function (f) {
        return f.ruleId + "|" + f.file + "|" + f.line + "|" + f.match;
      }).join("") + "|qbom"));
    var vulns = [];
    inventory.assets.forEach(function (a) {
      (a.vulnerabilityIds || []).forEach(function (v) {
        if (vulns.indexOf(v) === -1) vulns.push(v);
      });
    });
    vulns.sort();
    var properties = QBOM_ELEMENTS.map(function (k) {
      return { name: "cypqcready:qbom:" + k,
        value: meta[k] || CERTIN_UNKNOWN };
    });
    properties.push({ name: "cypqcready:qbom:vulnerabilities",
      value: vulns.length ? vulns.join(", ")
        : "none-mapped-by-vulndb (see data/vulndb.json policy)" });
    properties.push({ name: "cypqcready:qbom:attestations",
      value: "unsigned (run `cypqcready sign` to attach a SHA-256 " +
        "digest manifest and optional detached signature)" });
    properties.push({ name: "cypqcready:qbom:profile",
      value: "cert-in-2.0" });
    var system = {
      type: "device",
      "bom-ref": "cqr:qbom:system",
      name: meta.modelName || CERTIN_UNKNOWN,
      properties: properties,
    };
    if (meta.version) system.version = meta.version;
    if (vendor) system.supplier = { name: vendor };
    var components = CQR.emitCdx(inventory, specVersion).components;
    var refs = components.map(function (c) { return c["bom-ref"]; });
    var doc = {
      "$schema": "https://cyclonedx.org/schema/bom-" + specVersion + ".schema.json",
      bomFormat: "CycloneDX",
      specVersion: specVersion,
      serialNumber: "urn:uuid:" + serial,
      version: 1,
      metadata: {
        timestamp: inventory.generated,
        tools: { components: [{ type: "application", name: "cypqcready",
          version: CQR.VERSION,
          description: "Post-quantum readiness scanner (QBOM emitter)" }] },
        component: system,
      },
      components: components,
      dependencies: [{ ref: "cqr:qbom:system", dependsOn: refs }],
    };
    var vulndbEntries = {};
    ((inventory.vulndb || {}).entries || []).forEach(function (e) {
      vulndbEntries[e.id] = e;
    });
    var vulnOrder = [], vulnAffects = {};
    inventory.assets.forEach(function (asset) {
      var aRef = "cqr:crypto:" + CQR.slugify(asset.id);
      (asset.vulnerabilityIds || []).forEach(function (vid) {
        if (!vulnAffects[vid]) { vulnAffects[vid] = []; vulnOrder.push(vid); }
        if (vulnAffects[vid].indexOf(aRef) === -1) vulnAffects[vid].push(aRef);
      });
    });
    var vulns = [];
    vulnOrder.forEach(function (vid) {
      var e = vulndbEntries[vid];
      if (!e) return;
      vulns.push({
        "bom-ref": "cqr:vuln:" + CQR.slugify(vid),
        id: vid,
        source: { name: "NVD", url: e.ref },
        description: e.note + " Applies when: " + e.condition + ".",
        ratings: [{ severity: e.severity }],
        affects: vulnAffects[vid].map(function (r) { return { ref: r }; }),
      });
    });
    if (vulns.length) doc.vulnerabilities = vulns;
    return doc;
  };

  // ------------------------------------------------------------- CSAF
  // CERT-In 7.1.6 / 8.4.1.5 best-effort advisory (mirror of
  // emit_csaf.py). Canonical CSAFPID-#### product ids; product_status
  // buckets mirror the VEX statuses.
  var CSAF_SCHEMA_URL =
    "https://docs.oasis-open.org/csaf/csaf/v2.0/csaf_json_schema.json";
  var CSAF_IR8547_REF = {
    category: "external",
    summary: "NIST IR 8547 transition to post-quantum cryptography standards",
    url: "https://doi.org/10.6028/NIST.IR.8547",
  };
  var CSAF_BUCKET_BY_STATUS = {
    "affected": "known_affected",
    "not_affected": "known_not_affected",
    "under_investigation": "under_investigation",
  };

  CQR.emitCsaf = function (inventory, specVersion) {
    specVersion = specVersion || "1.7"; // CSAF is CycloneDX-spec independent
    var meta = inventory.meta || {};
    var org = meta.org || {};
    var supplier = org.supplier || {};
    var target = meta.target || "scan-target";
    var generated = inventory.generated;
    var year = (generated || "").slice(0, 4) || "1970";
    var namespaceSeed = org.namespace || (supplier && supplier.name) || target;
    var seedSlug = (String(namespaceSeed).toLowerCase()
      .replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "")) || "unknown";
    var publisherName = (supplier && supplier.name) || CERTIN_UNKNOWN;
    var hash8 = CQR.fnv1a32(inventory.findings.map(function (f) {
      return f.id;
    }).join("") + "|csaf").toUpperCase();
    var trackingId = "CQR-" + hash8;

    var productNames = [];
    var pidByAsset = {};
    // The scanned target is the advisory's subject product (CSAFPID-0001)
    // — also satisfies the schema's minItems for empty scans (mirror).
    productNames.push({
      product_id: "CSAFPID-0001",
      name: target + " (scanned target)",
    });
    inventory.assets.forEach(function (asset, index) {
      var pid = "CSAFPID-" + String(index + 2).padStart(4, "0");
      pidByAsset[asset.id] = pid;
      productNames.push({
        product_id: pid,
        name: asset.name + " (" + (asset.id.charAt(0) === "@"
          ? asset.id.slice(1) : asset.id) + ")",
      });
    });

    var statements = [];
    if (!inventory.assets.length) {
      statements.push({
        ids: [{ system_name: "cypqcready",
          text: "no-crypto-assets-inventoried" }],
        title: "No cryptographic assets inventoried",
        notes: [{ category: "description",
          text: "Static analysis found no inventoriable cryptographic " +
            "assets; the exposure assessment is incomplete and requires " +
            "manual review." }],
        product_status: { under_investigation: ["CSAFPID-0001"] },
        references: [{
          category: CSAF_IR8547_REF.category,
          summary: CSAF_IR8547_REF.summary,
          url: CSAF_IR8547_REF.url,
        }],
      });
    }
    inventory.assets.forEach(function (asset) {
      var status = CQR.vexStatus(asset);
      var bucket = CSAF_BUCKET_BY_STATUS[status];
      var pid = pidByAsset[asset.id];
      var entry = asset.algorithm || {};
      var recommendation = entry.replacement ||
        "Review this cryptographic asset for post-quantum migration.";
      if (asset.id === "@tls-config") {
        recommendation = "Migrate to TLS 1.3 with PQ key exchange " +
          "(X25519MLKEM768 hybrid); remove SSLv2/v3 and TLS 1.0/1.1.";
      }
      var vulnerability = {
        ids: [{ system_name: "cypqcready", text: asset.id }],
        title: "Post-quantum exposure: " + asset.name,
        // CSAF has no `description` on vulnerabilities — prose goes
        // through notes with the description category (spec-enforced).
        notes: [{ category: "description",
          text: "Classification " + asset.classification + ". " +
            (entry.transition || "Static-analysis exposure assessment.") }],
        product_status: (function () {
          var ps = {};
          ps[bucket] = [pid];
          return ps;
        })(),
        references: [{
          category: CSAF_IR8547_REF.category,
          summary: CSAF_IR8547_REF.summary,
          url: CSAF_IR8547_REF.url,
        }],
      };
      if (status === "affected") {
        vulnerability.remediations = [{
          category: "mitigation",
          details: CQR.truncate(recommendation, 512),
          product_ids: [pid],
        }];
      }
      statements.push(vulnerability);
    });

    // Curated CVEs ride along as their own advisories (mirror).
    var vulndbEntries = {};
    ((inventory.vulndb || {}).entries || []).forEach(function (e) {
      vulndbEntries[e.id] = e;
    });
    var cveSeen = {};
    inventory.assets.forEach(function (asset) {
      var pid = pidByAsset[asset.id];
      (asset.vulnerabilityIds || []).forEach(function (vid) {
        if (cveSeen[vid] === undefined) cveSeen[vid] = [];
        if (cveSeen[vid].indexOf(pid) === -1) cveSeen[vid].push(pid);
      });
    });
    Object.keys(cveSeen).forEach(function (vid) {
      var e = vulndbEntries[vid];
      if (!e) return;
      statements.push({
        cve: vid,
        title: e.condition,
        notes: [{ category: "description", text: e.note }],
        product_status: { known_affected: cveSeen[vid].slice().sort() },
        references: [{
          category: "external",
          summary: "NVD entry for " + vid,
          url: e.ref,
        }],
      });
    });

    return {
      "$schema": CSAF_SCHEMA_URL,
      document: {
        category: "csaf_security_advisory",
        csaf_version: "2.0",
        lang: "en",
        publisher: {
          category: "other",
          issuing_authority: "Auto-generated by cypqcready " + CQR.VERSION +
            " from " +
            "static analysis of the scanned target; advisory context " +
            "for CERT-In 7.1.6 / 8.4.1.5.",
          name: publisherName,
          namespace: "tag:" + seedSlug + "," + year + ":csaf",
        },
        title: "Cryptographic exposure advisory \u2014 " + target,
        tracking: {
          current_release_date: generated,
          generator: {
            date: generated,
            engine: { name: "cypqcready", version: CQR.VERSION },
          },
          id: trackingId,
          initial_release_date: generated,
          revision_history: [{
            date: generated,
            number: "1",
            summary: "Initial auto-generated advisory.",
          }],
          status: "draft",
          version: "1",
        },
      },
      product_tree: { full_product_names: productNames },
      vulnerabilities: statements,
    };
  };

  CQR.emitSarif = function (inventory) {
    var SARIF_LEVEL = { critical: "error", high: "error", medium: "warning", low: "note", info: "note" };
    var SECURITY_SEVERITY = { critical: "9.5", high: "8.0", medium: "5.5", low: "3.0", info: "1.0" };
    var rulesMap = {};
    inventory.findings.forEach(function (f) {
      if (!rulesMap[f.ruleId]) {
        rulesMap[f.ruleId] = {
          id: f.ruleId,
          name: f.label,
          shortDescription: { text: f.label },
          fullDescription: { text: f.recommendation },
          helpUri: "https://github.com/cyfinoid/CyPQCReady",
          properties: {
            "security-severity": SECURITY_SEVERITY[f.severity] || "3.0",
            "cypqcready-category": f.category,
            "cypqcready-phase": String(f.phase),
          },
        };
      }
    });
    var ruleIds = Object.keys(rulesMap).sort();
    var results = inventory.findings.map(function (f) {
      var message = f.label;
      if (f.note) message += " — " + f.note;
      return {
        ruleId: f.ruleId,
        ruleIndex: ruleIds.indexOf(f.ruleId),
        level: SARIF_LEVEL[f.severity] || "note",
        message: { text: message },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: f.file },
            region: { startLine: f.line },
          },
        }],
        partialFingerprints: { cqrFindingId: f.id },
        properties: {
          "cypqcready-algorithm": f.algorithm || null,
          "cypqcready-severity": f.severity,
        },
      };
    });
    return {
      "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [{
        tool: {
          driver: {
            name: "cypqcready",
            version: CQR.VERSION,
            informationUri: "https://github.com/cyfinoid/CyPQCReady",
            rules: ruleIds.map(function (k) { return rulesMap[k]; }),
          },
        },
        invocations: [{
          executionSuccessful: true,
          endTimeUtc: inventory.generated,
          properties: {
            "cypqcready-target": (inventory.meta && inventory.meta.target) || "",
            "cypqcready-readinessScore": inventory.readiness.score,
            "cypqcready-readinessGrade": inventory.readiness.grade,
          },
        }],
        results: results,
      }],
    };
  };

  var CLASS_LABEL = {
    "quantum-vulnerable": "Quantum-vulnerable (Shor)",
    "grover-weakened": "Grover-weakened",
    "quantum-ready": "Quantum-ready (PQC)",
    "hybrid": "Hybrid PQ+classical",
    "acceptable": "Acceptable",
    "classical-broken": "Classically broken/deprecated",
    "material": "Key material / certificates",
  };

  function certinReportSection(inventory, L) {
    // Mirror of emit_report.py _certin_section.
    var meta = inventory.meta || {};
    var org = meta.org || {};
    var bom = meta.bom || {};
    var lines = [];
    lines.push("## CERT-In conformance (v2.0, 09.07.2025)");
    lines.push("");
    lines.push("Formats (7.1.5 / 8.4.1.5): CycloneDX (`--format cbom`) and " +
      "SPDX (`--format spdx`). VEX (\u00a76 / 7.1.6) emission is " +
      "planned (plan Phase 2); the migration-roadmap statuses " +
      "below already correspond to the four VEX states " +
      "(*not affected / affected / fixed / under " +
      "investigation*).");
    lines.push("");
    var supplier = (org.supplier || {}).name;
    var author = (org.author || {}).name;
    var ns = org.namespace || supplier;
    var supplierDisp = supplier || "not set \u2014 add a cypqcready.json or pass --supplier";
    var authorDisp = author || "not set \u2014 pass --author";
    var nsDisp = ns || "not set \u2014 pass --namespace";
    var levelDisp = bom.level || "not set \u2014 pass --bom-level";
    var classDisp = bom["class"] || "analyzed (default)";
    lines.push("| \u00a74.2 organization field | Value |");
    lines.push("|---|---|");
    lines.push("| Supplier (\u00a74.2.4) | " + supplierDisp + " |");
    lines.push("| Author of SBOM data (\u00a74.2.16) | " + authorDisp + " |");
    lines.push("| Unique-identifier namespace (Table 3) | " + nsDisp + " |");
    lines.push("| SBOM level (\u00a73.1) | " + levelDisp + " |");
    lines.push("| SBOM classification (\u00a73.2) | " + classDisp + " |");
    lines.push("");
    var cmap = (window.CQR_DATA && window.CQR_DATA.certinMap) || null;
    if (cmap) {
      lines.push("### Table 9 crypto-asset element coverage");
      lines.push("");
      lines.push("Emitted with every CBOM (`cypqcready:certin:*` " +
        "properties / native cryptoProperties fields); values " +
        "static analysis cannot know are recorded as explicit " +
        "`unknown` (\u00a77.1.4 requires presence, not invention).");
      lines.push("");
      Object.keys(cmap.cryptoAssetElements).forEach(function (atype) {
        var ids = cmap.cryptoAssetElements[atype].map(function (e) {
          return e.id;
        }).join(", ");
        lines.push("- **" + atype + "**: " + ids);
      });
      lines.push("");
      lines.push("### Table 5 data-field emission (\u00a74.2)");
      lines.push("");
      var fields = cmap.sbomDataFields.map(function (f) { return f.id; })
        .join(", ");
      lines.push("All 21 fields: " + fields);
      lines.push("");
    }
    lines.push("Run `cypqcready validate <cbom.json> --profile cert-in` " +
      "to enforce the minimum-element conformance in CI " +
      "(exit 1 on missing fields; unique identifiers additionally " +
      "require supplier/namespace). See " +
      "docs/cert-in-compliance-plan.md for the clause map.");
    lines.push("");
    return lines;
  }

  function pactReportSection(inventory, L) {
    // Mirror of emit_report.py _pact_section.
    var pmap = (window.CQR_DATA && window.CQR_DATA.pactMap) || null;
    L.push("## PACT programme contribution");
    L.push("");
    if (!pmap) {
      L.push("PACT activity map (`data/pact-map.json`) is not " +
        "available in this installation.");
      L.push("");
      return;
    }
    var pillars = pmap.pillars;
    var activities = pmap.activities;
    var contributing = activities.filter(function (a) {
      return a.contributes && a.contributes.length;
    });
    var total = activities.length;
    L.push("The PACT Reference Manual (PQC Accountability and Controlled " +
      "Transition, HKUST + HKMA, November 2026) organises a bank's " +
      "post-quantum transition into " + total + " workstream activities " +
      "across four pillars. This tool contributes machine-verifiable " +
      "evidence to " + contributing.length + " of them; governance, approvals " +
      "and delivery remain with the organisation's own records. " +
      "Not a conformance claim \u2014 see the framework's own disclaimer.");
    L.push("");
    Object.keys(pillars).forEach(function (pillarKey) {
      var label = pillars[pillarKey];
      var rows = contributing.filter(function (a) {
        return a.pillar === pillarKey;
      });
      if (!rows.length) return;
      L.push("### " + label);
      L.push("");
      L.push("| Activity (\u00a7) | Evidence this tool contributes |");
      L.push("|---|---|");
      rows.forEach(function (a) {
        L.push("| " + a.title + " (" + a.section + ") " +
          "| " + a.contributes.join(", ") + " |");
      });
      L.push("");
    });
    L.push("Feature key and per-activity details: `data/pact-map.json` " +
      "\u00b7 adoption plan: `docs/pact-plan.md` \u00b7 guide: " +
      "`docs/pact-companion.md`.");
    L.push("");
  }

  function pactProgrammeSection(inventory, L) {
    // Mirror of emit_report.py _pact_programme_section.
    var pact = inventory.pact;
    if (!pact || !pact.programme) return;
    var prog = pact.programme;
    function scopeDisp(scope) {
      var parts = [];
      if (scope.ruleIds && scope.ruleIds.length) {
        parts.push("rules: " + scope.ruleIds.join(", "));
      }
      if (scope.paths && scope.paths.length) {
        parts.push("paths: " + scope.paths.join(", "));
      }
      return parts.join(" \u00b7 ") || "\u2014";
    }
    L.push("## PACT programme context");
    L.push("");
    L.push("- Programme: " + prog.title + " (`" + prog.datasetId +
      "`) \u2014 provenance: " + prog.provenance +
      ", classification: " + (prog.classification || "\u2014") + "");
    var findingsTotal = (inventory.findings || []).length;
    var assigned = findingsTotal - pact.unassigned.findings;
    var assetsTotal = (inventory.assets || []).length;
    L.push("- " + pact.estates.length + " estate(s) \u00b7 " +
      pact.outcomes.length + " outcome(s) \u00b7 " + pact.uses.length +
      " use(s) \u00b7 " + pact.dependencies.length +
      " dependency(ies) \u2014 attribution: " + assigned + " of " +
      findingsTotal + " finding(s) assigned to estates (" +
      pact.unassigned.assets + " of " + assetsTotal +
      " asset(s) unassigned)");
    L.push("");
    if (pact.estates.length) {
      L.push("### Estates");
      L.push("");
      L.push("| Estate | Owner | Findings | Assets | crit | high | med | low | info |");
      L.push("|---|---|---:|---:|---:|---:|---:|---:|---:|");
      pact.estates.forEach(function (est) {
        var sc = est.severityCounts;
        L.push("| " + est.title + " (" + est.id + ") | " +
          (est.owner || "\u2014") + " | " + est.findings + " | " +
          est.assets + " | " + sc.critical + " | " + sc.high + " | " +
          sc.medium + " | " + sc.low + " | " + sc.info + " |");
      });
      L.push("");
    }
    if (pact.dependencies.length) {
      L.push("### Dependencies");
      L.push("");
      L.push("Three dates stay separate (PACT discipline): what the " +
        "bank needs, the supplier's forecast, and an agreed commitment.");
      L.push("");
      L.push("| Dependency | Controller | Internal owner | Required by | Forecast | Committed | Lag |");
      L.push("|---|---|---|---|---|---|---:|");
      pact.dependencies.forEach(function (dep) {
        var lag = dep.forecastLagDays;
        var lagDisp = lag === null || lag === undefined
          ? "\u2014"
          : (lag >= 0 ? "+" : "") + lag + "d";
        L.push("| " + dep.title + " (" + dep.id + ") | " +
          (dep.controller || "\u2014") + " | " +
          (dep.internalOwner || "\u2014") + " | " +
          (dep.requiredBy || "\u2014") + " | " +
          (dep.supplierForecastBy || "\u2014") + " | " +
          (dep.supplierCommittedBy || "\u2014") + " | " + lagDisp + " |");
      });
      L.push("");
    }
    var excBlock = pact.exceptions;
    if (excBlock) {
      L.push("### Exceptions");
      L.push("");
      L.push("Accepted departures; the decision reference points at " +
        "your own governance records. Expired or undated exceptions " +
        "do not suppress the CI gate.");
      L.push("");
      L.push("| Exception | Owner | Scope | Expires | Status | Findings | Assets |");
      L.push("|---|---|---|---|---|---:|---:|");
      ["active", "expired", "undated"].forEach(function (status) {
        excBlock[status].forEach(function (exc) {
          L.push("| " + exc.title + " (" + exc.id + ") | " +
            (exc.owner || "\u2014") + " | " + scopeDisp(exc.scope) + " | " +
            (exc.expiresAt || "\u2014") + " | " + status + " | " +
            exc.findings + " | " + exc.assets + " |");
        });
      });
      L.push("");
    }
    L.push("Programme file format and examples: " +
      "docs/pact-companion.md \u00b7 example: " +
      "examples/pact-programme.example.json.");
    L.push("");
  }

  CQR.emitReport = function (inventory) {
    var r = inventory.readiness;
    var L = [];
    L.push("# CyPQCReady readiness report");
    L.push("");
    L.push("- **Target:** `" + ((inventory.meta && inventory.meta.target) || "") + "`");
    L.push("- **Generated:** " + inventory.generated);
    L.push("- **Tool:** " + inventory.tool + " " + inventory.toolVersion +
      " (inventory schema " + inventory.schema + ")");
    L.push("");
    L.push("## Readiness");
    L.push("");
    L.push("| Score | Grade | Meaning |");
    L.push("|------:|:-----:|---------|");
    L.push("| " + r.score + " | **" + r.grade + "** | " + r.gradeLabel + " |");
    L.push("");
    var sc = r.severityCounts;
    L.push("Findings: **" + r.findingsCount + "** (critical " + sc.critical +
      ", high " + sc.high + ", medium " + sc.medium + ", low " + sc.low +
      ", info " + sc.info + ") · files scanned " + r.filesScanned +
      " (skipped " + r.filesSkipped + ") · PQC present: " + (r.pqPresent ? "yes" : "no"));
    L.push("");
    L.push("## Crypto asset inventory");
    L.push("");
    L.push("| Asset | Classification | Occurrences | Classical bits | NIST cat | IR 8547 status |");
    L.push("|---|---|---:|---:|---:|---|");
    inventory.assets.forEach(function (a) {
      var e = a.algorithm || {};
      L.push("| " + a.name + " | " + (CLASS_LABEL[a.classification] || a.classification) +
        " | " + a.occurrences + " | " + (e.classicalBits != null ? e.classicalBits : "—") +
        " | " + (e.nistCategory != null ? e.nistCategory : "—") + " | " +
        (e.status || "—") + " |");
    });
    L.push("");
    L.push("## Migration roadmap (NIST IR 8547)");
    L.push("");
    inventory.roadmap.forEach(function (ph) {
      L.push("### " + ph.title);
      L.push("");
      L.push("*Deadline: " + ph.deadline + "*");
      // Required-start line (mirror of emit_report._phase_timing_line).
      if (ph.deadlineDate) {
        if (ph.resolution === "calculated") {
          L.push("*Required start: " + ph.requiredStart +
            " (urgency: " + ph.urgency + "; migration " +
            ph.timing.migrationDays + "d + contingency " +
            ph.timing.contingencyDays + "d)*");
        } else {
          L.push("*Required start: unresolved \u2014 add migration " +
            "estimates to the programme file (deadline " +
            ph.deadlineDate + ", urgency: " + ph.urgency + ")*");
        }
      }
      L.push("");
      L.push(ph.summary);
      L.push("");
      if (!ph.actions.length) {
        L.push("_No action items from this scan._");
        L.push("");
        return;
      }
      L.push("| Action items | Count | Top files | Replacement |");
      L.push("|---|---:|---|---|");
      ph.actions.forEach(function (act) {
        var files = act.files.map(function (f) { return "`" + f + "`"; }).join(", ");
        L.push("| " + act.label + " — " + CQR.truncate(act.action, 140) + " | " +
          act.count + " | " + (files || "—") + " | " + (act.replacement || "—") + " |");
      });
      if (ph.moreActions) {
        L.push("| _…and " + ph.moreActions + " more distinct action items_ | | | |");
      }
      L.push("");
    });
    L.push("## Key findings");
    L.push("");
    var sevRank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    var ordered = inventory.findings.slice().sort(function (a, b) {
      return (sevRank[a.severity] - sevRank[b.severity]) ||
        (a.file < b.file ? -1 : a.file > b.file ? 1 : 0) || (a.line - b.line);
    });
    ordered.slice(0, 50).forEach(function (f) {
      var note = f.note ? " — " + f.note : "";
      L.push("- **[" + f.severity.toUpperCase() + "] " + f.ruleId + "** `" + f.file + ":" + f.line +
        "` — " + f.label + note + " · `" + CQR.truncate(f.match, 80) + "`");
    });
    if (inventory.findings.length > 50) {
      L.push("- _…and " + (inventory.findings.length - 50) + " more findings (see JSON/SARIF outputs)_");
    }
    L.push("");
    L.push("## NIST IR 8547 transition timeline");
    L.push("");
    (inventory.timeline || []).forEach(function (t) {
      L.push("- **" + t.date + "** — " + t.event);
    });
    L.push("");
    // Scan evidence section (mirror of emit_report._evidence_section).
    (function () {
      var ev = inventory.evidence || {};
      var cov = ev.coverage || {};
      var skipped = cov.skippedExtensions || {};
      var extDisp = Object.keys(skipped).map(function (k) {
        return k + " (" + skipped[k] + ")";
      }).join(", ") || "none";
      L.push("## Scan evidence (PACT activity 4.1 / 6.1)");
      L.push("");
      L.push("- Method: " + (ev.method || "\u2014"));
      L.push("- Collected: " + (ev.collectedAt || "\u2014") +
        " \u00b7 fingerprint: " + (ev.fingerprint || "\u2014"));
      L.push("- Coverage: " + (cov.filesScanned || 0) +
        " file(s) scanned, " + (cov.filesSkipped || 0) + " skipped (" +
        (cov.binaryFiles || 0) + " binary); skipped extensions: " +
        extDisp);
      L.push("- Limitations:");
      (ev.limitations || []).forEach(function (lim) {
        L.push("  - " + lim);
      });
      L.push("- Supersession: a newer scan of the same target supersedes " +
        "this record (see `cypqcready review`).");
      L.push("");
    })();
    certinReportSection(inventory, L).forEach(function (line) { L.push(line); });
    pactReportSection(inventory, L);
    pactProgrammeSection(inventory, L);
    L.push("## Methodology & limitations");
    L.push("");
    L.push("Scoring: `score = max(0, 100 - (25·critical + 10·high + 4·medium + 1·low))`; " +
      "info findings are inventory-only. Regex-based detection finds *usage* in " +
      "code and configuration, not runtime negotiation — pair with traffic " +
      "monitoring (e.g. CryptoMon) for ground truth. Statuses and deadlines are " +
      "from NIST IR 8547 (final, October 2026); OIDs from NIST CSOR. " +
      "See docs/readiness-methodology.md for the full model.");
    L.push("");
    return L.join("\n");
  };

  // ------------------------------------------------------------ validators

  var UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
  var ISO_TS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;
  var CDX_ASSET_TYPES = ["algorithm", "certificate", "protocol", "related-crypto-material"];
  var CDX_PRIMITIVES = ["drbg", "mac", "block-cipher", "stream-cipher", "signature",
    "hash", "pke", "xof", "kdf", "key-agree", "kem", "ae", "combiner", "key-wrap",
    "other", "unknown"];

  CQR.validateCdx = function (doc) {
    var issues = [];
    if (doc.bomFormat !== "CycloneDX" && doc.bomFormat !== "CBOM") {
      issues.push("bomFormat must be CycloneDX or CBOM, got " + JSON.stringify(doc.bomFormat));
    }
    var spec = doc.specVersion;
    if (["1.7", "1.6", "1.4-cbom-1.0"].indexOf(spec) === -1) {
      issues.push("unsupported specVersion " + JSON.stringify(spec));
    }
    var serial = doc.serialNumber || "";
    if (!/^urn:uuid:[0-9a-f-]{36}$/.test(serial) || !UUID_RE.test(serial.slice(9))) {
      issues.push("serialNumber must match urn:uuid:<uuid>");
    }
    var ts = ((doc.metadata || {}).timestamp) || "";
    if (!ISO_TS_RE.test(ts)) issues.push("metadata.timestamp must be ISO-8601");
    var refs = {};
    (doc.components || []).forEach(function (comp, i) {
      var where = "components[" + i + "]";
      var ref = comp["bom-ref"];
      if (!ref) issues.push(where + ": missing bom-ref");
      else if (refs[ref]) issues.push(where + ": duplicate bom-ref " + JSON.stringify(ref));
      else refs[ref] = true;
      if (comp.type !== "cryptographic-asset") {
        issues.push(where + ": type should be 'cryptographic-asset' for CBOM components");
      }
      var cp = comp.cryptoProperties;
      if (!cp) { issues.push(where + ": missing cryptoProperties"); return; }
      if (CDX_ASSET_TYPES.indexOf(cp.assetType) === -1) {
        issues.push(where + ": cryptoProperties.assetType " + JSON.stringify(cp.assetType));
      }
      var ap = cp.algorithmProperties || {};
      if (ap.primitive != null && CDX_PRIMITIVES.indexOf(ap.primitive) === -1) {
        issues.push(where + ": primitive " + JSON.stringify(ap.primitive));
      }
      if (ap.classicalSecurityLevel != null &&
          (typeof ap.classicalSecurityLevel !== "number" || ap.classicalSecurityLevel < 0)) {
        issues.push(where + ": classicalSecurityLevel must be a non-negative integer");
      }
      if (ap.nistQuantumSecurityLevel != null &&
          (typeof ap.nistQuantumSecurityLevel !== "number" ||
           ap.nistQuantumSecurityLevel < 0 || ap.nistQuantumSecurityLevel > 6)) {
        issues.push(where + ": nistQuantumSecurityLevel must be an integer 0-6");
      }
      ((comp.evidence || {}).occurrences || []).forEach(function (occ, j) {
        if (!occ.location) {
          issues.push(where + ".evidence.occurrences[" + j + "]: missing location");
        }
      });
    });
    return issues;
  };

  // -------------------------------------------------------------- importers

  CQR.detectFormat = function (doc) {
    if (!doc || typeof doc !== "object") return "unknown";
    if (doc.bomFormat === "CycloneDX" || doc.bomFormat === "CBOM") return "cbom";
    if (String(doc.$schema || "").indexOf("cypqcready.pact-programme") === 0) {
      return "pact-programme";
    }
    if (doc["@graph"]) return "spdx";
    if (Array.isArray(doc.results) && doc.results.length &&
        doc.results[0].check_id !== undefined) return "semgrep";
    if (Array.isArray(doc.runs) && doc.runs.length) return "sarif";
    if (String(doc.schema || "").indexOf("cypqcready.inventory") === 0) return "inventory";
    return "unknown";
  };

  CQR.fromSemgrep = function (data, engine) {
    var findings = [];
    (data.results || []).forEach(function (res) {
      var extra = res.extra || {};
      var meta = ((extra.metadata || {}).cypqcready) || {};
      var checkId = res.check_id || "unknown";
      var path = res.path || "<unknown>";
      var line = (res.start && res.start.line) || 0;
      var rawLines = (extra.lines || "").replace(/^\n+|\n+$/g, "");
      var matchedLine = (!rawLines || rawLines.trim() === "requires login") ? "" : rawLines;
      var matchText = CQR.truncate(matchedLine.trim(), 160);
      var algorithm = meta.algorithm || engine.resolveAlias(matchedLine);
      var entry = engine.entry(algorithm);
      var category = meta.category ||
        ({ shor: "shor", grover: "grover", none: "pq" }[(entry || {}).impact] || "material");
      var fid = checkId + "|" + path + "|" + line + "|" + CQR.fnv1a32(matchText);
      findings.push({
        id: fid,
        ruleId: meta.ruleId || checkId,
        severity: CQR.sanitizeSeverity(meta.severity ||
          ({ ERROR: "high", WARNING: "medium", INFO: "low" }[String(extra.severity || "INFO").toUpperCase()] || "low")),
        category: category,
        label: meta.label || ("Semgrep finding (" + checkId + ")"),
        file: path,
        line: line,
        match: matchText,
        snippet: CQR.truncate(matchedLine, 200),
        note: "",
        algorithm: algorithm || null,
        assetType: "algorithm",
        role: CQR.sanitizeRole(meta.role),
        recommendation: meta.recommendation || (entry || {}).transition ||
          "Review this cryptographic usage for post-quantum migration.",
        phase: meta.phase != null ? parseInt(meta.phase, 10) : 2,
        ref: meta.ref || "semgrep",
        engine: "semgrep",
      });
    });
    var paths = {};
    findings.forEach(function (f) { paths[f.file] = true; });
    var stats = {
      target: "semgrep-import", filesScanned: Object.keys(paths).length,
      filesSkipped: 0, binaryFiles: 0, bytes: 0, skippedExts: {}, excludes: [],
    };
    return engine.buildInventory(findings, stats, CQR.nowIso());
  };

  CQR.fromSarif = function (data, engine) {
    var findings = [];
    (data.runs || []).forEach(function (run) {
      (run.results || []).forEach(function (res) {
        var loc = ((res.locations || [])[0] || {}).physicalLocation || {};
        var file = (loc.artifactLocation || {}).uri || "<unknown>";
        var line = ((loc.region || {}).startLine) || 0;
        var ruleId = res.ruleId || "unknown";
        var text = (res.message || {}).text || "";
        var fp = ((res.partialFingerprints || {}).cqrFindingId) ||
          (ruleId + "|" + file + "|" + line + "|" + CQR.fnv1a32(text));
        var ourRule = engine.rulesById[ruleId];
        var algorithm = engine.resolveAlias(text);
        var entry = engine.entry(algorithm);
        var severity = ourRule ? ourRule.severity :
          ({ error: "high", warning: "medium", note: "low" }[res.level] || "low");
        var category = ourRule ? ourRule.category :
          ({ shor: "shor", grover: "grover", none: "pq" }[(entry || {}).impact] || "material");
        findings.push({
          id: fp,
          ruleId: ruleId,
          severity: severity,
          category: category,
          label: ourRule ? ourRule.label : ruleId,
          file: file,
          line: line,
          match: CQR.truncate(text, 160),
          snippet: CQR.truncate(text, 200),
          note: "",
          algorithm: ourRule && ourRule.algorithm !== "ECC" ? ourRule.algorithm : algorithm,
          assetType: ourRule && ourRule.assetType ? ourRule.assetType : "algorithm",
          role: (ourRule && ourRule.role) || "implement",
          recommendation: ourRule ? ourRule.recommendation :
            ((entry || {}).transition || "Review this cryptographic usage for post-quantum migration."),
          phase: ourRule && ourRule.phase != null ? ourRule.phase : 2,
          ref: ourRule ? ourRule.ref : "sarif",
          engine: "sarif",
        });
      });
    });
    var stats = {
      target: "sarif-import", filesScanned: 0, filesSkipped: 0,
      binaryFiles: 0, bytes: 0, skippedExts: {}, excludes: [],
    };
    stats.filesScanned = Object.keys(findings.reduce(function (acc, f) {
      acc[f.file] = 1; return acc;
    }, {})).length;
    return engine.buildInventory(findings, stats, CQR.nowIso());
  };

  // Approximate view-only conversion: CBOM components → assets. Score is
  // derived from classification (documented approximation; scores from a
  // real scan should come from the CLI or the SARIF/semgrep importers).
  CQR.fromCbom = function (doc) {
    var CLASS_TO_SEV = {
      "quantum-vulnerable": "high", "classical-broken": "critical",
      "grover-weakened": "medium", "hybrid": "info", "quantum-ready": "info",
      "acceptable": "info", "material": "info",
    };
    var SEV_WEIGHT = { critical: 25, high: 10, medium: 4, low: 1, info: 0 };
    var pseudoTypes = {
      certificate: "@certificate",
      "related-crypto-material": "@material",
      protocol: "@tls-config",
    };
    var assets = [];
    var findings = [];
    (doc.components || []).forEach(function (comp, i) {
      var cp = comp.cryptoProperties || {};
      var classification = "material";
      var name = comp.name || ("component-" + i);
      var props = {};
      (comp.properties || []).forEach(function (p) {
        props[p.name] = p.value;
      });
      var entry = null;
      var assetId = null;
      if (props["cypqcready:classification"]) {
        classification = props["cypqcready:classification"];
      }
      if (cp.assetType === "algorithm") {
        var psi = (cp.algorithmProperties || {}).parameterSetIdentifier || name;
        assetId = psi;
        entry = window.CQR_ENGINE && window.CQR_ENGINE.entry(psi);
        if (!entry) entry = window.CQR_ENGINE &&
          window.CQR_ENGINE.entry(window.CQR_ENGINE.resolveAlias(psi));
        if (!entry) entry = window.CQR_ENGINE &&
          window.CQR_ENGINE.entry(window.CQR_ENGINE.resolveAlias(name));
        if (entry) assetId = entry.id;
        if (!classification || classification === "material") {
          classification = entry ? window.CQR_ENGINE.classify(entry) : "material";
        }
      } else {
        assetId = pseudoTypes[cp.assetType] || "@material";
      }
      var occs = ((comp.evidence || {}).occurrences || []).map(function (o) {
        return o.location || "";
      }).filter(Boolean);
      var files = occs.map(function (l) { return String(l).replace(/:\d+$/, ""); });
      var alg = entry ? {
        primitive: entry.primitive, family: entry.family || null,
        oid: entry.oid || null, calId: entry.calId || null,
        classicalBits: entry.classicalBits != null ? entry.classicalBits : null,
        nistCategory: entry.nistCategory != null ? entry.nistCategory : null,
        status: entry.status || null, transition: entry.transition || null,
        replacement: entry.replacement || null,
        pqc: !!entry.pqc, hybrid: !!entry.hybrid,
      } : null;
      var sev = CLASS_TO_SEV[classification] || "info";
      var fid = "cbom|" + (comp["bom-ref"] || name) + "|" + CQR.fnv1a32(name);
      findings.push({
        id: fid, ruleId: "CBOM-IMPORT", severity: sev,
        category: classification === "material" ? "material" : "other",
        label: "Imported CBOM component",
        file: files[0] || (comp["bom-ref"] || name), line: 0,
        match: name, snippet: name, note: "",
        algorithm: entry ? entry.id : null,
        assetType: cp.assetType === "algorithm" ? "algorithm" : "other",
        recommendation: (entry || {}).transition ||
          "Imported CBOM component — verify in source inventory.",
        phase: 0, ref: "cbom-import", engine: "cbom-import",
      });
      var filesUniq = [];
      files.forEach(function (f) {
        if (filesUniq.indexOf(f) === -1) filesUniq.push(f);
      });
      assets.push({
        id: assetId || name,
        name: name,
        classification: classification,
        severity: sev !== "info" ? sev : null,
        occurrences: occs.length || 1,
        files: filesUniq,
        findingIds: [fid],
        algorithm: alg,
      });
    });
    var penalty = 0;
    findings.forEach(function (f) { penalty += SEV_WEIGHT[f.severity] || 0; });
    var score = Math.max(0, 100 - penalty);
    var grade = (window.CQR_DATA.rules.meta.grades.find(function (g) {
      return score >= g.min;
    }));
    var classCounts = {};
    assets.forEach(function (a) {
      classCounts[a.classification] = (classCounts[a.classification] || 0) + 1;
    });
    return {
      tool: "cypqcready", toolVersion: CQR.VERSION,
      schema: "cypqcready.inventory/2",
      generated: CQR.nowIso(),
      meta: {
        target: (doc.metadata && doc.metadata.component &&
          doc.metadata.component.name) || "cbom-import",
        filesScanned: 0, filesSkipped: 0, binaryFiles: 0, bytes: 0,
        skippedExts: {}, excludes: [],
        imported: "cyclonedx " + doc.specVersion,
      },
      readiness: {
        score: score, grade: grade.grade, gradeLabel: grade.label,
        severityCounts: findings.reduce(function (acc, f) {
          acc[f.severity] = (acc[f.severity] || 0) + 1; return acc;
        }, { critical: 0, high: 0, medium: 0, low: 0, info: 0 }),
        classificationCounts: classCounts,
        pqPresent: Object.keys(classCounts).some(function (k) {
          return k === "quantum-ready" || k === "hybrid";
        }),
        filesScanned: 0, filesSkipped: 0,
        findingsCount: findings.length, assetsCount: assets.length,
      },
      assets: assets,
      findings: findings,
      roadmap: (window.CQR_ENGINE &&
        window.CQR_ENGINE.buildRoadmap(findings)) || [],
      timeline: (window.CQR_DATA.registry.ir8547Timeline) || [],
    };
  };

  CQR.nowIso = function () {
    return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  };

  // ------------------------------------------- GitHub repo targeting
  // Pure helpers only — every network call lives in js/github.js so the
  // console still loads (and scans local files) fully offline.

  var GH_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]*$/;

  /*
   * Parse a GitHub repository pointer into {owner, repo, branch, subpath}.
   * Accepts: `owner/repo`, `https://github.com/owner/repo`,
   * `…/owner/repo/tree/branch[/sub/path]`, optional `.git` suffix.
   * Returns null when the input does not identify a repository tree
   * (single segment, blob/file URLs, `.`/`..` traversal, bad characters).
   * Slash-named branches resolve to their first segment + rest as subpath
   * (documented limitation; enter shorter branch names or rely on the
   * default branch instead).
   */
  CQR.parseGithubTarget = function (input) {
    var s = String(input == null ? "" : input).trim();
    if (!s) return null;
    s = s.replace(/^https?:\/\//i, "").replace(/^www\./i, "");
    if (/^github\.com\//i.test(s)) s = s.slice("github.com/".length);
    s = s.replace(/\/+$/, "").replace(/\.git$/i, "").replace(/\/+$/, "");
    var seg;
    try {
      seg = s.split("/").filter(Boolean).map(decodeURIComponent);
    } catch (e) {
      return null; // malformed % escape
    }
    if (seg.length < 2) return null;
    var owner = seg[0], repo = seg[1];
    if (!GH_NAME_RE.test(owner) || !GH_NAME_RE.test(repo)) return null;
    var branch = null, subpath = null;
    if (seg.length > 2) {
      if (seg[2] === "tree" && seg.length > 3) {
        branch = seg[3];
        if (seg.length > 4) subpath = seg.slice(4).join("/");
      } else {
        return null; // blob/commit/issues/... URLs don't identify a tree
      }
    }
    var dotSegment = [branch].concat(subpath ? subpath.split("/") : [])
      .some(function (p) { return p === "." || p === ".."; });
    if (dotSegment) return null;
    return { owner: owner, repo: repo, branch: branch || null, subpath: subpath };
  };

  /*
   * Turn a recursive git-tree API response into a fetch plan: only the
   * files the rule engine would actually scan (plus importable JSON
   * documents, which are a config kind). Applies the same exclusion
   * semantics as Engine.scanFiles — defaultExcludes entries with a
   * trailing "/" are directory names, dot-prefixed entries without a
   * slash are filename suffixes — so nothing is fetched that the scan
   * would throw away. Dedupe happens later, per blob SHA, in github.js.
   */
  var CRYPTO_PATH_RE = /(crypt|cipher|ssl|tls|pki|secur|auth|jwt|sso|token|keystore|key-exch|credential|sign|hash|hmac|cert)/i;

  /*
   * Plan which repository files to fetch. Pure and deterministic: same
   * tree + options always yield the same selection (stable sort, index
   * tiebreak). Selection is a RANKED CAP, never "everything":
   *   tier "boosted" — paths GitHub code search confirmed contain
   *                    crypto-relevant text (passed in via boostedPaths)
   *   tier "config"  — configuration files (high-signal, tiny)
   *   tier "path"    — path looks crypto-related (dir/file name)
   *   tier "general" — remaining scannable files (fill)
   * When more scannable files exist than maxFiles, only the top-ranked
   * slice is selected and plan.capped / plan.unfetched say so — callers
   * must surface that instead of silently downloading a whole repository.
   */
  CQR.planRepoScan = function (tree, engine, opts) {
    opts = opts || {};
    var subpath = opts.subpath
      ? String(opts.subpath).replace(/\/+$/, "") : null;
    var maxBytes = opts.maxFileBytes || 262144;
    var maxFiles = opts.maxFiles != null && isFinite(parseInt(opts.maxFiles, 10))
      ? Math.max(1, parseInt(opts.maxFiles, 10)) : null;
    var boostedSet = {};
    (opts.boostedPaths || []).forEach(function (p) {
      if (p) boostedSet[String(p)] = true;
    });
    var excludes = (engine.rules.meta.defaultExcludes || []).slice();
    var dirs = {}, suffixes = [];
    excludes.forEach(function (e) {
      if (e.slice(-1) === "/" || e.charAt(0) !== ".") {
        dirs[e.replace(/\/+$/, "")] = true;
      } else {
        suffixes.push(e);
      }
    });
    var plan = {
      files: [], skippedExts: {}, excluded: 0, tooBig: 0,
      truncated: !!tree.truncated, trees: 0,
      scannableCount: 0, capped: false, unfetched: 0,
      tiers: { boosted: 0, config: 0, path: 0, general: 0 },
    };
    var idx = 0;
    (tree.tree || []).forEach(function (node) {
      if (node.type === "tree") { plan.trees++; return; }
      if (node.type !== "blob") return;
      var path = String(node.path);
      if (subpath && path !== subpath && path.indexOf(subpath + "/") !== 0) {
        plan.excluded++;
        return;
      }
      var parts = path.split("/");
      var name = parts[parts.length - 1];
      var inExcludedDir = parts.slice(0, -1).some(function (p) {
        return dirs[p];
      });
      var suffixHit = suffixes.some(function (s) {
        return name.slice(-s.length) === s;
      });
      if (inExcludedDir || suffixHit) { plan.excluded++; return; }
      var kind = engine.kindForPath(path);
      if (!kind) {
        var ext = ((name.match(/\.([A-Za-z0-9]+)$/) || [])[1] || "<none>")
          .toLowerCase();
        plan.skippedExts[ext] = (plan.skippedExts[ext] || 0) + 1;
        return;
      }
      if (node.size != null && node.size > maxBytes) {
        plan.tooBig++;
        return;
      }
      var boosted = !!boostedSet[path];
      var isConfig = kind === "config";
      var pathSignal = CRYPTO_PATH_RE.test(path);
      var tier = boosted ? "boosted" : isConfig ? "config" :
        pathSignal ? "path" : "general";
      var score = (boosted ? 1000 : 0) + (isConfig ? 400 : 0) +
        (pathSignal ? 600 : 0);
      plan.files.push({
        path: path, sha: node.sha, size: node.size,
        score: score, tier: tier, idx: idx,
      });
      idx++;
    });
    plan.scannableCount = plan.files.length;
    plan.files.sort(function (a, b) {
      if (a.score !== b.score) return b.score - a.score;
      return a.idx - b.idx; // stable: tree order for equal scores
    });
    if (maxFiles != null && plan.files.length > maxFiles) {
      plan.capped = true;
      plan.unfetched = plan.files.length - maxFiles;
      plan.files = plan.files.slice(0, maxFiles);
    }
    plan.files.forEach(function (f) { plan.tiers[f.tier]++; });
    return plan;
  };

  // -------------------------------------------------------------- analyzers

  function tok(value) {
    return String(value == null ? "" : value).trim()
      .replace(/^["']|["']$/g, "")
      .split(/[,;\s:]+/).filter(Boolean);
  }

  var WEAK_TOKEN_RE = /(^|[^A-Z])(NULL|EXP|EXPORT|RC4|MD5|3DES|DES-CBC|IDEA)/;

  function anTlsProtocols(eng, rule, captured, line, matchText) {
    var lowTokens = tok(captured).map(function (t) {
      return t.replace(/^[+-]/, "").toLowerCase();
    });
    var versions = CQR.tlsVersionsIn(lowTokens.join(" "));
    var out = [];
    if (lowTokens.some(function (t) { return t === "sslv2" || t === "sslv3"; })) {
      out.push({ severity: "critical", note: "SSLv2/SSLv3 protocol enabled",
        tlsVersions: versions.length ? versions : ["SSLv3"] });
    } else if (lowTokens.some(function (t) {
      return t === "tlsv1" || t === "tlsv1.0" || t === "tlsv1.1";
    })) {
      out.push({ severity: "medium",
        tlsVersions: versions.length ? versions : ["TLS 1.0"],
        note: "TLS 1.0/1.1 enabled - cannot negotiate PQ key exchange" });
    }
    if (lowTokens.some(function (t) { return t === "all"; })) {
      out.push({ severity: "low",
        note: "protocol 'all' in use - verify negotiated floor" });
    }
    if (!out.length) {
      out.push({ severity: "low",
        note: "protocol list present - verify floor >= TLS 1.3" });
    }
    var hasVersions = out.some(function (e) { return e.tlsVersions; });
    if (versions.length && !hasVersions) out[0].tlsVersions = versions;
    return out;
  }

  function suiteParts(token) {
    var t = token.toUpperCase();
    if (t.indexOf("_WITH_") !== -1) {
      var idx = t.indexOf("_WITH_");
      var kex = t.slice(4, idx).replace(/_/g, "-");
      var rest = t.slice(idx + 6).split("_");
      if (rest.length >= 2) {
        return [kex, rest.slice(0, -1).join("_"), rest[rest.length - 1]];
      }
      return [kex, rest[0], null];
    }
    var segs = t.split("-");
    var macNames = ["SHA", "SHA256", "SHA384", "MD5"];
    var mac = null;
    if (segs.length >= 2 && macNames.indexOf(segs[segs.length - 1]) !== -1) {
      mac = segs.pop();
    }
    var kexNames = ["ECDHE-RSA", "ECDHE-ECDSA", "ECDHE-PSK", "DHE-RSA", "DHE-DSS",
      "ECDH-RSA", "ECDH-ECDSA", "DH-RSA", "DH-DSS", "DH-ANON", "AECDH", "ADH",
      "RSA-PSK", "RSA", "PSK"];
    var kex = null;
    if (segs.length >= 2 && kexNames.indexOf(segs.slice(0, 2).join("-")) !== -1) {
      kex = segs.slice(0, 2).join("-");
      segs = segs.slice(2);
    } else if (segs.length && kexNames.indexOf(segs[0]) !== -1) {
      kex = segs.shift();
    }
    return [kex, segs.join("-"), mac];
  }

  function anSeclevel(eng, rule, captured, line, matchText) {
    var level = parseInt(captured || "2", 10);
    if (level <= 1) {
      return [{ severity: "critical",
        note: "@SECLEVEL=" + level + " disables hardening (allows 80-bit primitives)" }];
    }
    if (level === 2) {
      return [{ severity: "low",
        note: "@SECLEVEL=2 floor (112-bit); consider 3 during migration" }];
    }
    return [];
  }

  function anCipherString(eng, rule, captured, line, matchText) {
    var tokens = tok(captured).slice(0, 24);
    var out = [];
    var cdx = eng.registry.cipherSuiteTokens || {};
    var tls13 = cdx.tls13 || {};
    tokens.forEach(function (tokn) {
      var up = tokn.toUpperCase();
      var m = /@SECLEVEL\s*=\s*([0-5])/.exec(up);
      if (m) {
        out.push.apply(out, anSeclevel(eng, rule, m[1], line, tokn));
        return;
      }
      if (WEAK_TOKEN_RE.test(up)) {
        var algorithm = null;
        if (up.indexOf("3DES") !== -1 || up.indexOf("DES-CBC3") !== -1) algorithm = "3DES-TDEA";
        else if (up.indexOf("RC4") !== -1) algorithm = "RC4";
        else if (up.indexOf("MD5") !== -1) algorithm = "MD5";
        else if (up.indexOf("EXP") !== -1) algorithm = up.indexOf("RC4") !== -1 ? "RC4" : "DES";
        else if (up.indexOf("DES") !== -1) algorithm = "DES";
        out.push({ severity: "critical", algorithm: algorithm,
          cipherSuite: tokn,
          note: "broken/export suite in cipher list: " + tokn });
        return;
      }
      if (tls13[up]) {
        var encId = tls13[up].enc;
        var macId = tls13[up].mac;
        out.push({ severity: encId === "AES-128-GCM" ? "medium" : "info",
          algorithm: encId, cipherSuite: tokn, note: "TLS 1.3 suite " + tokn });
        if (macId) {
          out.push({ severity: "info", algorithm: macId,
            note: "TLS 1.3 suite hash " + tokn });
        }
        out.push({ severity: "info", algorithm: "ECDH-Generic",
          note: "TLS 1.3 (EC)DHE key exchange " + tokn });
        return;
      }
      var parts = suiteParts(tokn);
      var kex = parts[0], enc = parts[1], mac = parts[2];
      var cdxKex = (cdx.kex || {})[kex || ""];
      if (kex === "RSA") {
        out.push({ severity: "medium", algorithm: "RSA-Generic",
          note: "static RSA key exchange in " + tokn });
      } else if (cdxKex && cdxKex.algorithm) {
        out.push({ severity: "info", algorithm: cdxKex.algorithm,
          note: "cipher suite " + tokn });
      }
      var encNormKey = (enc || "").replace(/[^A-Z0-9]/g, "");
      var encId2 = encNormKey ? eng._encNorm[encNormKey] : undefined;
      if (encId2 !== undefined && encId2 !== null) {
        if (encId2 === "3DES-TDEA" || encId2 === "DES" || encId2 === "RC4") {
          out.push({ severity: "critical", algorithm: encId2,
            cipherSuite: tokn, note: "broken cipher in " + tokn });
        } else if (encId2.indexOf("AES-128") === 0) {
          out.push({ severity: "medium", algorithm: encId2,
            cipherSuite: tokn, note: "AES-128 (category 1) in " + tokn });
        } else {
          out.push({ severity: "info", algorithm: encId2,
            cipherSuite: tokn, note: "cipher in " + tokn });
        }
      } else if (enc === "NULL") {
        out.push({ severity: "critical", algorithm: null,
          cipherSuite: tokn, note: "NULL encryption suite " + tokn });
      }
      var macNormKey = (mac || "").replace(/[^A-Z0-9]/g, "");
      var macMap = macNormKey ? eng._macNorm[macNormKey] : null;
      if (macMap && macMap.algorithm) {
        var mid = macMap.algorithm;
        if (mid === "SHA-1") {
          out.push({ severity: "medium", algorithm: mid, note: "SHA-1 MAC in " + tokn });
        } else if (mid === "MD5") {
          out.push({ severity: "critical", algorithm: mid, note: "MD5 MAC in " + tokn });
        } else {
          out.push({ severity: "info", algorithm: mid, note: "MAC in " + tokn });
        }
      }
    });
    return out;
  }

  function anSshKex(eng, rule, captured, line, matchText) {
    var out = [];
    var low = String(captured || "").toLowerCase();
    String(captured || "").replace(/,/g, " ").split(/\s+/).slice(0, 24)
      .forEach(function (tokn) {
        if (!tokn) return;
        var t = tokn.toLowerCase();
        if (t.indexOf("mlkem768") !== -1) {
          out.push({ severity: "info", algorithm: "X25519MLKEM768",
            note: "PQ hybrid KEX " + tokn });
        } else if (t.indexOf("sntrup761") !== -1) {
          out.push({ severity: "info", algorithm: "sntrup761x25519-OpenSSH",
            note: "PQ hybrid KEX " + tokn + " (not NIST-approved)" });
        } else if (t.indexOf("group1") !== -1 && t.indexOf("sha1") !== -1) {
          out.push({ severity: "critical", algorithm: "FFDH-1024",
            note: "weak group " + tokn + " (1024-bit + SHA-1)" });
        } else if (t.indexOf("group14") !== -1 && t.indexOf("sha1") !== -1) {
          out.push({ severity: "medium", algorithm: "FFDH-2048",
            note: "SHA-1 MAC on " + tokn });
        } else if (t.indexOf("group") !== -1 && t.indexOf("sha256") !== -1) {
          out.push({ severity: "low", algorithm: "FFDH-2048",
            note: "classical FFDH group " + tokn });
        } else if (t.indexOf("curve25519") !== -1) {
          out.push({ severity: "info", algorithm: "ECDH-X25519",
            note: "classical KEX " + tokn });
        } else if (t.indexOf("ecdh-sha2-nistp") !== -1) {
          var curve = t.split("nistp").pop();
          var alg = { "256": "ECDH-P256", "384": "ECDH-P384", "521": "ECDH-P521" }[curve]
            || "ECDH-Generic";
          out.push({ severity: "info", algorithm: alg, note: "classical KEX " + tokn });
        } else if (t.indexOf("rsa1024") !== -1) {
          out.push({ severity: "critical", algorithm: "RSA-1024",
            note: "weak host key " + tokn });
        } else if (t.indexOf("rsa2048") !== -1) {
          out.push({ severity: "low", algorithm: "RSA-2048",
            note: "RSA host key " + tokn });
        }
      });
    if (out.length && low.indexOf("mlkem") === -1 && low.indexOf("sntrup") === -1) {
      out.push({ severity: "medium", algorithm: "ML-KEM-768",
        note: "no PQ hybrid KEX configured" });
    }
    return out;
  }

  function anSshCiphers(eng, rule, captured, line, matchText) {
    var out = [];
    String(captured || "").replace(/,/g, " ").split(/\s+/).slice(0, 24)
      .forEach(function (tokn) {
        if (!tokn) return;
        var t = tokn.toLowerCase();
        if (t.indexOf("3des") !== -1) {
          out.push({ severity: "critical", algorithm: "3DES-TDEA",
            note: "broken cipher " + tokn });
        } else if (t.indexOf("arcfour") !== -1) {
          out.push({ severity: "critical", algorithm: "RC4",
            note: "broken cipher " + tokn });
        } else if (t.indexOf("aes128-cbc") === 0) {
          out.push({ severity: "medium", algorithm: "AES-128-CBC",
            note: "AES-128 + CBC " + tokn });
        } else if (t.indexOf("aes128") === 0) {
          out.push({ severity: "medium", algorithm: "AES-128-Generic",
            note: "AES-128 (category 1) " + tokn });
        } else if (t.indexOf("aes256-gcm") === 0) {
          out.push({ severity: "info", algorithm: "AES-256-GCM",
            note: "strong AEAD " + tokn });
        } else if (t.indexOf("aes256") === 0) {
          out.push({ severity: "info", algorithm: "AES-256-Generic",
            note: "strong cipher " + tokn });
        } else if (t.indexOf("chacha20-poly1305") !== -1) {
          out.push({ severity: "info", algorithm: "ChaCha20-Poly1305",
            note: "strong AEAD " + tokn });
        } else if (t.indexOf("hmac-sha1") !== -1) {
          out.push({ severity: "medium", algorithm: "HMAC-SHA1",
            note: "deprecated MAC " + tokn });
        } else if (t.indexOf("hmac-md5") !== -1) {
          out.push({ severity: "critical", algorithm: "MD5",
            note: "broken MAC " + tokn });
        } else if (t.indexOf("hmac-sha2") !== -1) {
          var bits = t.indexOf("384") !== -1 ? "384" : (t.indexOf("512") !== -1 ? "512" : "256");
          out.push({ severity: "info", algorithm: "HMAC-SHA" + bits, note: "MAC " + tokn });
        }
      });
    return out;
  }

  function anIpsecIke(eng, rule, captured, line, matchText) {
    var out = [];
    var proposals = String(captured || "").split(",").filter(function (p) {
      return p.trim();
    }).slice(0, 8);
    proposals.forEach(function (prop) {
      var propTrim = prop.trim();
      var segs = propTrim.split(/[-_\s]+/).slice(0, 12);
      segs.forEach(function (seg) {
        var s = seg.toLowerCase();
        var m = /aes[_-]?gcm.*?(128|192|256)|\baes(128|192|256)\b/.exec(s);
        if (m) {
          var bits = m[1] || m[2];
          var alg = /gcm/.test(s) ? "AES-" + bits + "-GCM" : "AES-" + bits + "-Generic";
          out.push({ severity: bits === "128" ? "medium" : "info", algorithm: alg,
            note: "IPsec proposal " + propTrim });
          return;
        }
        if (s.indexOf("3des") !== -1) {
          out.push({ severity: "critical", algorithm: "3DES-TDEA",
            note: "broken cipher in proposal " + propTrim });
        } else if (s === "null" || s === "enc_null") {
          out.push({ severity: "critical", algorithm: null,
            note: "NULL encryption in proposal " + propTrim });
        } else if (/^sha1$|^sha-1$|^sha_1$/.test(s)) {
          out.push({ severity: "medium", algorithm: "SHA-1",
            note: "deprecated PRF/integrity " + propTrim });
        } else if (/^md5$/.test(s)) {
          out.push({ severity: "critical", algorithm: "MD5",
            note: "broken PRF " + propTrim });
        } else if (/^sha2?(256|384|512)$/.test(s)) {
          out.push({ severity: "info",
            algorithm: "SHA-" + /^sha2?(256|384|512)$/.exec(s)[1],
            note: "integrity " + propTrim });
        } else if (/^modp(768|1024|1536)$|^dh[125]$/.test(s)) {
          var alg2 = (s.indexOf("1024") !== -1 || s === "dh1" || s === "dh2" || s === "dh5")
            ? "FFDH-1024" : "FFDH-Generic";
          out.push({ severity: "critical", algorithm: alg2,
            note: "weak DH group " + seg + " in " + propTrim });
        } else if (/^modp(2048|3072|4096)$|^dh(14|15|16|17|18)$/.test(s)) {
          var digits = /(\d{4})/.exec(s);
          var alg3 = digits ? "FFDH-" + digits[1] : "FFDH-2048";
          out.push({ severity: "low", algorithm: alg3,
            note: "classical DH group " + seg + " in " + propTrim });
        } else if (/^dh(19|20|21)$/.test(s)) {
          var alg4 = { "19": "ECDH-P256", "20": "ECDH-P384", "21": "ECDH-P521" }[s.slice(2)];
          out.push({ severity: "info", algorithm: alg4,
            note: "classical EC group " + seg + " in " + propTrim });
        } else if (s.indexOf("mlkem") !== -1 || s.indexOf("kyber") !== -1) {
          out.push({ severity: "info", algorithm: "ML-KEM-768",
            note: "PQ group in proposal " + propTrim });
        }
      });
    });
    return out;
  }

  function anOpensslGroups(eng, rule, captured, line, matchText) {
    var low = String(captured || "").toLowerCase();
    var out = [];
    String(captured || "").replace(/:/g, " ").split(/\s+/).slice(0, 24)
      .forEach(function (tokn) {
        if (!tokn) return;
        var t = tokn.toLowerCase();
        if (t.indexOf("x25519mlkem768") !== -1) {
          out.push({ severity: "info", algorithm: "X25519MLKEM768",
            note: "PQ hybrid group configured" });
        } else if (t.indexOf("mlkem") !== -1 || t.indexOf("kyber") !== -1) {
          var alg = t.indexOf("1024") !== -1 ? "ML-KEM-1024"
            : (t.indexOf("512") !== -1 ? "ML-KEM-512" : "ML-KEM-768");
          out.push({ severity: "info", algorithm: alg, note: "PQ group " + tokn });
        } else if (t.indexOf("x448") !== -1) {
          out.push({ severity: "info", algorithm: "ECDH-X448",
            note: "classical group " + tokn });
        } else if (t.indexOf("x25519") !== -1 || t.indexOf("curve25519") !== -1) {
          out.push({ severity: "info", algorithm: "ECDH-X25519",
            note: "classical group " + tokn });
        } else if (/p-?(256|prime256v1|secp256r1)/.test(t)) {
          out.push({ severity: "info", algorithm: "ECDH-P256",
            note: "classical group " + tokn });
        } else if (/p-?384|secp384r1/.test(t)) {
          out.push({ severity: "info", algorithm: "ECDH-P384",
            note: "classical group " + tokn });
        } else if (/p-?521|secp521r1/.test(t)) {
          out.push({ severity: "info", algorithm: "ECDH-P521",
            note: "classical group " + tokn });
        } else if (t.indexOf("ffdhe") !== -1) {
          var digits = /(2048|3072|4096)/.exec(t);
          out.push({ severity: "info",
            algorithm: digits ? "FFDH-" + digits[1] : "FFDH-Generic",
            note: "classical group " + tokn });
        }
      });
    if (out.length && low.indexOf("mlkem") === -1 && low.indexOf("kyber") === -1) {
      out.push({ severity: "medium", algorithm: "ML-KEM-768",
        note: "no PQ group configured - add X25519MLKEM768" });
    }
    return out;
  }

  CQR.ANALYZERS = {
    "tls-protocols": anTlsProtocols,
    "cipher-string": anCipherString,
    "ssh-kex": anSshKex,
    "ssh-ciphers": anSshCiphers,
    "ipsec-ike": anIpsecIke,
    "openssl-groups": anOpensslGroups,
    "seclevel": anSeclevel,
  };

  CQR.Engine = Engine;

  // ------------------------------------------------------------ bootstrap

  CQR.boot = function () {
    var data = window.CQR_DATA;
    CQR.engine = new Engine(data.registry, data.rules, data.vulndb);
    window.CQR_ENGINE = CQR.engine;
    return CQR;
  };

  window.CQR = CQR;
})();
