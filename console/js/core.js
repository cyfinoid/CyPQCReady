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

  // ------------------------------------------------------------ utilities

  CQR.SEVERITY_ORDER = {
    critical: 5, high: 4, medium: 3, low: 2, info: 1,
  };

  CQR.KNOWN_SEVERITIES = ["critical", "high", "medium", "low", "info"];

  CQR.sanitizeSeverity = function (value, fallback) {
    var v = String(value == null ? "" : value).toLowerCase();
    return CQR.KNOWN_SEVERITIES.indexOf(v) !== -1 ? v : (fallback || "low");
  };

  CQR.PSEUDO_ASSET_NAMES = {
    "@certificate": "X.509 certificates (PEM)",
    "@private-key": "Private key material",
    "@keystore": "Key stores",
    "@tls-config": "TLS protocol / cipher configuration",
    "@material": "Other cryptographic material",
  };

  CQR.ROADMAP = [
    {
      phase: 0,
      title: "Phase 0 — Discovery & inventory",
      deadline: "continuous",
      summary: "Maintain a complete crypto inventory (this scan, CBOM export, CI gate). Inventory is the prerequisite for every deadline below.",
    },
    {
      phase: 1,
      title: "Phase 1 — Critical cleanup (immediately)",
      deadline: "now; SHA-1 and 112-bit symmetric (TDEA) disallowed by 2030 (IR 8547)",
      summary: "Remove classically broken / deprecated primitives (MD5, SHA-1, DES/3DES, RC4, export suites, ECB mode, legacy TLS). These are broken regardless of quantum risk and block later PQ work.",
    },
    {
      phase: 2,
      title: "Phase 2 — Quantum-safe key establishment",
      deadline: "2030-12-31 for federal high-value assets (EO 14412 / OMB M-26-15); deprecation for everyone after 2030",
      summary: "Replace RSA/DH/ECDH key establishment with ML-KEM-768 (hybrid X25519MLKEM768 during transition). 'Harvest now, decrypt later' makes confidentiality the first deadline.",
    },
    {
      phase: 3,
      title: "Phase 3 — Quantum-safe signatures",
      deadline: "2031-12-31 for federal high-value assets; disallowed after 2035 (IR 8547)",
      summary: "Migrate RSA/ECDSA/EdDSA/DSA signatures to ML-DSA-65 (default), ML-DSA-87 or SLH-DSA (high assurance / long-lived). Plan PKI re-issuance chains now — they are the slowest path.",
    },
    {
      phase: 4,
      title: "Phase 4 — Symmetric hardening & decommission",
      deadline: "by 2035",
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

  function Engine(registry, rules) {
    this.registry = registry;
    this.rules = rules;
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
      findings.push({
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
        recommendation: rule.recommendation,
        phase: rule.phase != null ? rule.phase : 2,
        ref: rule.ref || "",
        engine: "builtin",
      });
    });
    return findings;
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
    return findings;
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
          findingIds: [],
        };
      }
      g.occurrences++;
      g.filesMap[f.file] = true;
      g.findingIds.push(f.id);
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
      };
      if (entry) {
        asset.algorithm = {
          primitive: entry.primitive,
          family: entry.family || null,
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

  Engine.prototype.buildRoadmap = function (findings) {
    var self = this;
    return CQR.ROADMAP.map(function (ph) {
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
        summary: ph.summary,
        actions: actions,
        moreActions: hidden > 0 ? hidden : 0,
      };
    });
  };

  Engine.prototype.buildInventory = function (findings, stats, nowIso) {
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
      toolVersion: "0.1.0",
      schema: "cypqcready.inventory/1",
      generated: nowIso,
      meta: {
        target: (stats && stats.target) || "",
        filesScanned: (stats && stats.filesScanned) || 0,
        filesSkipped: (stats && stats.filesSkipped) || 0,
        binaryFiles: (stats && stats.binaryFiles) || 0,
        bytes: (stats && stats.bytes) || 0,
        skippedExts: skippedSorted,
        excludes: (stats && stats.excludes) || [],
      },
      readiness: readiness,
      assets: assets,
      findings: sorted,
      roadmap: this.buildRoadmap(sorted),
      timeline: (this.registry && this.registry.ir8547Timeline) || [],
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

  CQR.emitCdx = function (inventory, specVersion) {
    specVersion = specVersion || "1.7";
    var is16 = specVersion === "1.6";
    var targetName = (inventory.meta && inventory.meta.target) || "scan-target";
    var content = inventory.findings.map(function (f) {
      return f.ruleId + "|" + f.file + "|" + f.line + "|" + f.match;
    }).join("");
    var serial = CQR.uuidFromHash(CQR.fnv1a32(content));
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

      var crypto;
      if (asset.id === "@certificate") {
        crypto = { assetType: "certificate", certificateProperties: { certificateFormat: "X.509" } };
      } else if (asset.id === "@private-key") {
        crypto = { assetType: "related-crypto-material",
          relatedCryptoMaterialProperties: { type: "private-key", format: "PEM" } };
      } else if (asset.id === "@keystore" || asset.id === "@material") {
        crypto = { assetType: "related-crypto-material",
          relatedCryptoMaterialProperties: { type: "other" } };
      } else if (asset.id === "@tls-config") {
        crypto = { assetType: "protocol", protocolProperties: { type: "tls" } };
      } else {
        crypto = { assetType: "algorithm", algorithmProperties: algProps };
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
      if (entry.oid) properties.push({ name: "cypqcready:oid", value: entry.oid });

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
        cryptoProperties: crypto,
        properties: properties,
      };
      if (occ.length) comp.evidence = { occurrences: occ };
      return comp;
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
          version: "0.1.0",
          description: "Post-quantum readiness scanner (CBOM emitter)" }] },
        component: {
          type: "application",
          "bom-ref": "cqr:target",
          name: targetName,
          properties: [
            { name: "cypqcready:readinessScore", value: String(inventory.readiness.score) },
            { name: "cypqcready:readinessGrade", value: inventory.readiness.grade },
          ],
        },
      },
      components: components,
      dependencies: [{ ref: "cqr:target", dependsOn: refs }],
    };
  };

  CQR.emitSpdx = function (inventory) {
    var base = "urn:cypqcready:" + CQR.fnv1a32(
      inventory.findings.map(function (f) { return f.id; }).join(""));
    var toolId = base + ":tool";
    var docId = base + ":document";
    var sbomId = base + ":sbom";
    var targetName = (inventory.meta && inventory.meta.target) || "scan-target";
    var targetId = base + ":target";

    function propEntries(asset) {
      var entry = asset.algorithm || {};
      var pairs = [
        ["cypqcready:classification", asset.classification],
        ["cypqcready:occurrences", String(asset.occurrences)],
      ];
      if (entry.primitive) {
        pairs.push(["cypqcready:assetType", "algorithm"]);
        pairs.push(["cypqcready:primitive", entry.primitive]);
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
        if (entry.oid) pairs.push(["cypqcready:oid", entry.oid]);
      } else {
        var pseudoType = {
          "@certificate": "certificate",
          "@private-key": "related-crypto-material",
          "@keystore": "related-crypto-material",
          "@material": "related-crypto-material",
          "@tls-config": "protocol",
        }[asset.id] || "other";
        pairs.push(["cypqcready:assetType", pseudoType]);
      }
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

    var assetIds = [];
    var assetElements = inventory.assets.map(function (asset) {
      var aid = base + ":asset:" + CQR.slugify(asset.id);
      assetIds.push(aid);
      return {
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
          name: "cypqcready-0.1.0" },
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
          software_sbomType: ["analyzed"],
        },
        {
          type: "software_Package",
          spdxId: targetId,
          creationInfo: "_:creationinfo",
          name: targetName,
          software_downloadLocation: "NOASSERTION",
          software_primaryPurpose: "application",
          software_copyrightText: "NOASSERTION",
        },
      ].concat(assetElements).concat(relationships),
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
            version: "0.1.0",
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
      tool: "cypqcready", toolVersion: "0.1.0",
      schema: "cypqcready.inventory/1",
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
    var out = [];
    if (lowTokens.some(function (t) { return t === "sslv2" || t === "sslv3"; })) {
      out.push({ severity: "critical", note: "SSLv2/SSLv3 protocol enabled" });
    } else if (lowTokens.some(function (t) {
      return t === "tlsv1" || t === "tlsv1.0" || t === "tlsv1.1";
    })) {
      out.push({ severity: "medium",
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
          note: "broken/export suite in cipher list: " + tokn });
        return;
      }
      if (tls13[up]) {
        var encId = tls13[up].enc;
        var macId = tls13[up].mac;
        out.push({ severity: encId === "AES-128-GCM" ? "medium" : "info",
          algorithm: encId, note: "TLS 1.3 suite " + tokn });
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
            note: "broken cipher in " + tokn });
        } else if (encId2.indexOf("AES-128") === 0) {
          out.push({ severity: "medium", algorithm: encId2,
            note: "AES-128 (category 1) in " + tokn });
        } else {
          out.push({ severity: "info", algorithm: encId2, note: "cipher in " + tokn });
        }
      } else if (enc === "NULL") {
        out.push({ severity: "critical", algorithm: null,
          note: "NULL encryption suite " + tokn });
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
    CQR.engine = new Engine(data.registry, data.rules);
    window.CQR_ENGINE = CQR.engine;
    return CQR;
  };

  window.CQR = CQR;
})();
