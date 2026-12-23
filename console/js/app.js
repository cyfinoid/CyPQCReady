/*
 * CyPQCReady console UI. Vanilla JS + DOM, no dependencies.
 * All crypto/inventory logic lives in core.js (CQR namespace).
 */
(function () {
  "use strict";

  var CQR = window.CQR;
  var engine = null;
  var state = { inventory: null, source: null };

  // ------------------------------------------------------------- utilities

  function $(sel) { return document.querySelector(sel); }
  function $$(sel) { return Array.prototype.slice.call(document.querySelectorAll(sel)); }

  function esc(text) {
    return String(text == null ? "" : text)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  // DOM builder: preferred over innerHTML string-building for anything
  // that renders scan/import data — textContent nodes are inert by
  // construction (and keep CodeQL's "DOM text reinterpreted as HTML"
  // clean). className/text are set only when provided.
  function elt(tag, className, text) {
    var n = document.createElement(tag);
    if (className) n.className = className;
    if (text != null) n.textContent = text;
    return n;
  }

  function toast(msg, kind) {
    var el = $("#toast");
    el.textContent = msg;
    el.className = "toast show " + (kind || "ok");
    setTimeout(function () { el.className = "toast"; }, 4200);
  }

  function download(name, content, mime) {
    var blob = new Blob([content], { type: mime || "application/json" });
    var a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = name;
    document.body.appendChild(a);
    a.click();
    setTimeout(function () {
      URL.revokeObjectURL(a.href);
      a.remove();
    }, 300);
  }

  // -------------------------------------------------------------- loaders

  function acceptInventory(inventory, sourceLabel) {
    state.inventory = inventory;
    state.source = sourceLabel;
    renderAll();
    // Explicit "data is on screen" marker for tests and keyboard flows.
    document.body.dataset.loaded = "1";
    toast("Loaded " + sourceLabel + " — " + inventory.readiness.findingsCount +
      " findings, grade " + inventory.readiness.grade);
  }

  function loadFromFiles(fileEntries, label, binaries, programme) {
    // fileEntries: [{path, text}] — run the builtin scan in the browser.
    var result = engine.scanFiles(fileEntries);
    result.stats.target = label || "(browser selection)";
    result.stats.binaryFiles = binaries || 0;
    if (binaries) result.stats.filesSkipped += binaries;
    var inventory = engine.buildInventory(
      result.findings, result.stats, CQR.nowIso(), {}, {}, programme);
    acceptInventory(inventory,
      (programme ? "programme scan: " : "browser scan: ") +
      result.stats.target);
  }

  function isProbablyBinary(text) {
    if (!text) return false;
    var head = text.slice(0, 8192);
    return head.indexOf("\u0000") !== -1;
  }

  function handleFileList(fileList) {
    var entries = [];
    var files = Array.prototype.slice.call(fileList);
    if (!files.length) return;
    var done = 0;
    files.forEach(function (file) {
      var path = file.webkitRelativePath || file.name;
      var reader = new FileReader();
      reader.onload = function () {
        entries.push({ path: path, text: String(reader.result) });
        done++;
        if (done === files.length) ingestEntries(entries);
      };
      reader.onerror = function () {
        done++;
        if (done === files.length) ingestEntries(entries);
      };
      reader.readAsText(file);
    });
  }

  /*
   * Shared ingest path for locally dropped/selected files and files
   * pulled from a GitHub repository. JSON files that parse to an
   * importable document take the import path (first one wins — merging
   * a scan with an imported document is not supported); everything else
   * goes through the builtin scanner. Probable binaries are counted,
   * never scanned.
   */
  function ingestEntries(entries, labelOverride) {
    var scanSet = [];
    var imports = [];
    var programmeDoc = null;
    var binaries = 0;
    entries.forEach(function (entry) {
      if (/\.json$/i.test(entry.path)) {
        var doc = null;
        try { doc = JSON.parse(entry.text); } catch (e) { doc = null; }
        var fmt = doc ? CQR.detectFormat(doc) : "unknown";
        if (fmt === "pact-programme") {
          programmeDoc = doc;
          return;
        }
        if (fmt === "inventory" || fmt === "semgrep" || fmt === "sarif" ||
            fmt === "cbom") {
          imports.push({ doc: doc, fmt: fmt, name: entry.path });
          return;
        }
        // Not an importable document: scanned as source, no binary check
        // (pre-refactor semantics — same rule for local and repo files).
        scanSet.push({ path: entry.path, text: entry.text });
        return;
      }
      if (isProbablyBinary(entry.text)) {
        binaries++;
        return;
      }
      scanSet.push({ path: entry.path, text: entry.text });
    });
    if (imports.length) {
      importDoc(imports[0].doc, imports[0].fmt, imports[0].name);
      if (imports.length > 1 || scanSet.length) {
        toast("Imported " + imports[0].name +
          (imports.length > 1 ? " (first of " + imports.length + ")" : "") +
          (scanSet.length ? " — " + scanSet.length +
            " dropped source file(s) ignored (import one corpus at a time)" : ""),
          "warn");
      }
      if (programmeDoc) {
        toast("PACT programme file ignored for imports — it applies to "
          + "scans (CLI: --programme)", "warn");
      }
      return;
    }
    if (scanSet.length) {
      loadFromFiles(scanSet, labelOverride || entryTarget(scanSet),
        binaries, programmeDoc);
      return;
    }
    if (programmeDoc) {
      toast("PACT programme loaded — drop the source files to scan in the "
        + "same batch, or use the CLI (--programme)", "warn");
      return;
    }
    toast("No scannable files found (unknown types are skipped)", "warn");

    function entryTarget(scanSet) {
      var dir = scanSet[0].path.split("/")[0];
      return dir === scanSet[0].path ? scanSet[0].path : dir + "/…";
    }
  }

  function importDoc(doc, fmt, name) {
    var inventory;
    if (fmt === "inventory") {
      inventory = doc;
      if (!inventory.readiness || !inventory.findings) {
        toast("That JSON does not look like a cypqcready inventory", "err");
        return;
      }
    } else if (fmt === "semgrep") {
      inventory = CQR.fromSemgrep(doc, engine);
    } else if (fmt === "sarif") {
      inventory = CQR.fromSarif(doc, engine);
    } else if (fmt === "cbom") {
      inventory = CQR.fromCbom(doc);
    } else {
      toast("Unsupported document format", "err");
      return;
    }
    acceptInventory(inventory, fmt + ": " + name);
  }

  function loadDemo() {
    if (!window.CQR_DEMO || !window.CQR_DEMO.files) {
      toast("Demo data not loaded", "err");
      return;
    }
    loadFromFiles(window.CQR_DEMO.files, "demo corpus (examples/demo-app)");
  }

  function loadPastedJson() {
    var text = $("#paste-area").value.trim();
    if (!text) {
      toast("Paste some JSON first", "warn");
      return;
    }
    var doc;
    try { doc = JSON.parse(text); } catch (e) {
      toast("Invalid JSON: " + e.message, "err");
      return;
    }
    var fmt = CQR.detectFormat(doc);
    if (fmt === "unknown") {
      toast("Unrecognized document: not inventory/semgrep/SARIF/CycloneDX", "err");
      return;
    }
    importDoc(doc, fmt, "pasted JSON");
  }

  // --------------------------------------------------------- github loader

  function setGhStatus(msg, kind) {
    var el = $("#gh-status");
    if (!el) return;
    el.textContent = msg || "";
    el.className = "gh-status small" + (kind ? " " + kind : "");
  }

  function setGhQuota(rate) {
    var el = $("#gh-quota");
    if (!el || !rate) return;
    el.textContent = "API quota " +
      (rate.remaining != null ? rate.remaining : "?") + "/" +
      (rate.limit != null ? rate.limit : "?") +
      (rate.authenticated ? " (token)" : " (no token)");
  }

  function loadFromGithub() {
    var input = $("#gh-input").value.trim();
    if (!input) {
      toast("Point at a repository first: owner/repo or a github.com URL", "warn");
      return;
    }
    var token = $("#gh-token").value.trim();
    if (!token) {
      setGhStatus("✗ GitHub token is required for pointed scans (see 'GitHub token' below).", "err");
      toast("A GitHub token is required for pointed scans — no scopes " +
        "needed; it stays in memory and is sent only to api.github.com.", "warn");
      $("#gh-token").focus();
      return;
    }
    CQR_GITHUB.setToken(token);
    var maxFiles = parseInt($("#gh-max").value, 10);
    if (!isFinite(maxFiles)) maxFiles = 300;
    maxFiles = Math.min(1000, Math.max(25, maxFiles));
    var btn = $("#gh-btn");
    btn.disabled = true;
    $("#gh-cancel").style.display = "";
    $("#gh-confirm").style.display = "none";
    setGhStatus("starting…");
    CQR_GITHUB.scanRepo(input, {
      engine: engine,
      onStatus: setGhStatus,
      onQuota: setGhQuota,
      maxFiles: maxFiles,
      onPlan: function (info, resolve) {
        btn.disabled = false;
        $("#gh-cancel").style.display = "none";
        $("#gh-plan-text").textContent =
          "repo holds " + info.scannable + " scannable files — pointed " +
          "search confirmed " + info.boosted + " crypto-relevant path(s). " +
          "Fetching the top " + info.selected + " by relevance: search hits " +
          info.tiers.boosted + " · crypto-named " + info.tiers.path +
          " · configs " + info.tiers.config + " · general fill " +
          info.tiers.general + " (" + info.unfetched + " lower-ranked files " +
          "stay unfetched).";
        $("#gh-confirm").style.display = "";
        $("#gh-go").onclick = function () {
          $("#gh-confirm").style.display = "none";
          btn.disabled = true;
          resolve(true);
        };
        $("#gh-stop").onclick = function () {
          $("#gh-confirm").style.display = "none";
          resolve(false);
        };
      },
    }).then(function (res) {
      var allFailed = res.stats.failedPaths.length === res.stats.total;
      setGhStatus((allFailed ? "⚠ " : "✓ ") + res.stats.fetched + "/" +
        res.stats.total + " files fetched" +
        (res.plan.capped ? " (capped at " + res.stats.total + " of " +
          (res.plan.scannableCount + " scannable — raise the limit or " +
            "scan a subdirectory for deeper coverage)") : "") +
        (res.plan.truncated ? " · tree truncated by GitHub (partial scan)" : "") +
        (res.plan.tooBig ? " · " + res.plan.tooBig + " large file(s) skipped" : "") +
        (res.stats.failedPaths.length ? " · " + res.stats.failedPaths.length +
          " file(s) failed" : ""));
      if (res.stats.failedPaths.length) {
        toast(res.stats.failedPaths.length + " file(s) could not be retrieved: " +
          res.stats.failedPaths[0], "warn");
      }
      ingestEntries(res.entries, res.label);
    }).catch(function (e) {
      setGhStatus("✗ " + e.message, "err");
      toast(e.message, "err");
    }).finally(function () {
      btn.disabled = false;
      $("#gh-cancel").style.display = "none";
      $("#gh-confirm").style.display = "none";
    });
  }

  function cancelGithub() {
    CQR_GITHUB.requestCancel();
    setGhStatus("cancelling…");
  }

  function checkGithubQuota() {
    CQR_GITHUB.setToken($("#gh-token").value.trim());
    setGhStatus("checking quota…");
    CQR_GITHUB.checkQuota().then(function (res) {
      setGhStatus((res.ok ? "✓ " : "✗ ") + res.message, res.ok ? "" : "err");
    });
  }

  var KNOWN_CLASSIFICATIONS = ["quantum-vulnerable", "grover-weakened",
    "quantum-ready", "hybrid", "acceptable", "classical-broken", "material"];
  var KNOWN_SEVERITIES = ["critical", "high", "medium", "low", "info"];
  var KNOWN_TIMELINE_KINDS = ["now", "deadline"];

  function safeToken(value, allowlist) {
    // For CSS class names built from data: only allowlist values pass.
    return allowlist.indexOf(value) !== -1 ? value : "";
  }

  function sevBadge(severity) {
    var s = KNOWN_SEVERITIES.indexOf(severity) !== -1 ? severity : "";
    if (!s) return '<span class="dim">—</span>';
    return '<span class="sev-badge sev-' + s + '">' + esc(s) + "</span>";
  }

  // -------------------------------------------------------------- rendering

  // Sections live on one page (sbomplay-style); the header nav scrolls to
  // them. Every section stays rendered, so anchors are just scroll targets.
  var TABS = ["overview", "inventory", "findings", "roadmap", "outputs"];

  function showTab(tab) {
    $$(".tabbar button").forEach(function (b) {
      b.classList.toggle("active", b.dataset.tab === tab);
    });
    var target = document.getElementById("tab-" + tab);
    if (target && TABS.indexOf(tab) !== -1) {
      target.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }

  function renderAll() {
    var inv = state.inventory;
    if (!inv) return;
    renderOverview(inv);
    renderInventory(inv);
    renderFindings(inv);
    renderRoadmap(inv);
    renderOutputs(inv);
  }

  function renderOverview(inv) {
    var r = inv.readiness;
    $("#ov-score").textContent = r.score;
    $("#ov-grade").textContent = r.grade;
    $("#ov-grade-label").textContent = r.gradeLabel;
    var arc = $("#score-arc");
    arc.style.strokeDashoffset = String(326.7 * (1 - r.score / 100));
    arc.className.baseVal = "ring-fg grade-" + r.grade;
    $("#ov-meta").textContent =
      "target: " + (inv.meta.target || "—") + " · files: " + r.filesScanned +
      " scanned / " + r.filesSkipped + " skipped · findings: " + r.findingsCount +
      " · generated: " + inv.generated + " · source: " + (state.source || "—");

    var sc = r.severityCounts;
    var sevRows = [["critical", sc.critical], ["high", sc.high],
      ["medium", sc.medium], ["low", sc.low], ["info", sc.info]];
    var maxSev = Math.max.apply(null, sevRows.map(function (x) { return x[1]; })) || 1;
    var sevEl = $("#ov-severity");
    sevEl.textContent = "";
    sevRows.forEach(function (row) {
      var pct = Math.round(100 * row[1] / maxSev);
      var rowEl = elt("div", "sev-row");
      rowEl.appendChild(elt("span", "sev-label sev-" + row[0], row[0]));
      var bar = elt("div", "sev-bar");
      var fill = elt("div", "sev-fill sev-" + row[0]);
      fill.style.width = pct + "%";
      bar.appendChild(fill);
      rowEl.appendChild(bar);
      rowEl.appendChild(elt("span", "sev-count", row[1]));
      sevEl.appendChild(rowEl);
    });

    var cc = r.classificationCounts;
    var chips = Object.keys(cc).map(function (k) {
      var cls = safeToken(k, KNOWN_CLASSIFICATIONS);
      return '<span class="chip' + (cls ? " chip-" + cls : "") + '">' +
        esc(k) + " · " + esc(String(cc[k])) + "</span>";
    }).join(" ");
    $("#ov-classifications").innerHTML = chips ||
      '<span class="chip">no assets yet — load data</span>';

    var banner = $("#ov-banner");
    if (!r.pqPresent && r.findingsCount > 0) {
      banner.textContent =
        "No post-quantum primitives detected. 'Harvest now, decrypt later' " +
        "means confidentiality data captured today can be decrypted by a " +
        "future quantum computer — key establishment is the first deadline " +
        "(2030 for federal high-value assets).";
      banner.className = "banner warn";
      banner.style.display = "";
    } else if (r.pqPresent) {
      banner.textContent =
        "Post-quantum primitives detected in this corpus. Verify parameter " +
        "sets are FIPS 203/204/205 conformant and plan the classical " +
        "decommission timeline.";
      banner.className = "banner ok";
      banner.style.display = "";
    } else {
      banner.style.display = "none";
    }

    $("#ov-timeline").innerHTML = (inv.timeline || []).map(function (t) {
      var kind = safeToken(t.kind, KNOWN_TIMELINE_KINDS);
      return '<div class="timeline-item kind-' + kind + '"><span class="tl-date">' +
        esc(t.date) + "</span><span>" + esc(t.event) + "</span></div>";
    }).join("");
  }

  function renderInventory(inv) {
    var filter = ($("#inv-filter").value || "").toLowerCase();
    var rows = inv.assets.filter(function (a) {
      if (!filter) return true;
      return (a.id + " " + a.name + " " + a.classification).toLowerCase()
        .indexOf(filter) !== -1;
    });
    $("#inv-count").textContent = rows.length + " / " + inv.assets.length + " assets";
    // DOM-built rows (not innerHTML strings): classicalBits / nistCategory
    // arrive from imported JSON, so every cell must be a text node —
    // fixes CodeQL "DOM text reinterpreted as HTML" and a real injection
    // vector the string version had on those two unescaped fields.
    var invBody = $("#inv-body");
    invBody.textContent = "";
    if (!rows.length) {
      var empty = invBody.insertRow();
      var emptyCell = empty.insertCell();
      emptyCell.colSpan = 10;
      emptyCell.className = "dim";
      emptyCell.textContent = "no matching assets";
      return;
    }
    rows.forEach(function (a) {
      var e = a.algorithm || {};
      var files = a.files.slice(0, 3).join(", ") +
        (a.files.length > 3 ? " +" + (a.files.length - 3) + " more" : "");
      var tr = invBody.insertRow();

      var cName = tr.insertCell();
      cName.appendChild(elt("strong", null, a.name));
      cName.appendChild(document.createElement("br"));
      cName.appendChild(elt("span", "mono dim", a.id));

      var cls = safeToken(a.classification, KNOWN_CLASSIFICATIONS);
      tr.insertCell().appendChild(
        elt("span", "chip" + (cls ? " chip-" + cls : ""), a.classification));

      var sev = KNOWN_SEVERITIES.indexOf(a.severity) !== -1 ? a.severity : "";
      tr.insertCell().appendChild(sev
        ? elt("span", "sev-badge sev-" + sev, sev)
        : elt("span", "dim", "—"));

      tr.insertCell().textContent = String(a.occurrences);
      tr.insertCell().textContent =
        e.classicalBits != null ? String(e.classicalBits) : "—";
      tr.insertCell().textContent =
        e.nistCategory != null ? "cat " + e.nistCategory : "—";

      var cOid = tr.insertCell();
      if (e.oid) cOid.appendChild(elt("span", "mono", e.oid));
      else cOid.textContent = "—";

      tr.insertCell().textContent = files || "—";
      tr.insertCell().textContent = e.status || "—";
      tr.insertCell().textContent = e.replacement || "—";
    });
  }

  function renderFindings(inv) {
    var sev = $("#fnd-severity").value;
    var rows = inv.findings.filter(function (f) {
      return !sev || f.severity === sev;
    });
    $("#fnd-count").textContent = rows.length + " / " + inv.findings.length + " findings";
    $("#fnd-body").innerHTML = rows.slice(0, 400).map(function (f) {
      var loc = f.file + ":" + f.line;
      return "<tr><td>" + esc(String(f.line)) + "</td>" +
        "<td>" + sevBadge(f.severity) + "</td>" +
        "<td>" + esc(f.ruleId) + "</td>" +
        "<td>" + esc(f.label) + (f.note ? '<br><span class="dim">' + esc(f.note) + "</span>" : "") +
        "</td><td class='mono'>" + esc(loc) + "</td>" +
        "<td class='mono'><code>" + esc(CQR.truncate(f.match, 100)) + "</code></td>" +
        "<td class='mono'>" + esc(f.algorithm || "—") + "</td></tr>";
    }).join("") ||
      '<tr><td colspan="7" class="dim">no findings' + (sev ? " at " + esc(sev) : "") + "</td></tr>";
    if (rows.length > 400) {
      $("#fnd-body").innerHTML += '<tr><td colspan="7" class="dim">… ' +
        (rows.length - 400) + " more (export JSON for the full set)</td></tr>";
    }
  }

  function renderRoadmap(inv) {
    $("#roadmap").innerHTML = inv.roadmap.map(function (ph) {
      var phaseNo = parseInt(ph.phase, 10);
      phaseNo = isFinite(phaseNo) && phaseNo >= 0 && phaseNo <= 4 ? phaseNo : 0;
      var actions = ph.actions.map(function (a) {
        var files = a.files.map(function (f) { return "<code>" + esc(f) + "</code>"; })
          .join(", ");
        return '<div class="action"><div class="action-head">' +
          sevBadge(a.severity) + " " +
          "<strong>" + esc(a.label) + "</strong> <span class='dim'>×" +
          esc(String(a.count)) + "</span></div>" +
          '<div class="action-body">' + esc(CQR.truncate(a.action, 220)) + "</div>" +
          (files ? '<div class="action-files">e.g. ' + files + "</div>" : "") +
          (a.replacement ? '<div class="action-repl">→ replacement: <strong>' +
            esc(a.replacement) + "</strong>" +
            (a.ref ? ' <span class="dim">(' + esc(a.ref) + ")</span>" : "") + "</div>" : "") +
          "</div>";
      }).join("");
      return '<div class="phase phase-' + phaseNo + '">' +
        '<div class="phase-head"><h3>' + esc(ph.title) + "</h3>" +
        '<span class="deadline">⏱ ' + esc(ph.deadline) + "</span></div>" +
        (ph.deadlineDate ? (ph.resolution === "calculated"
          ? '<div class="phase-timing">⏱ required start: <strong>' +
            esc(ph.requiredStart) + "</strong> (urgency: " + esc(ph.urgency) +
            "; migration " + ph.timing.migrationDays + "d + contingency " +
            ph.timing.contingencyDays + "d)</div>"
          : '<div class="phase-timing dim">⏱ required start: unresolved ' +
            "\u2014 add migration estimates to the programme file " +
            "(deadline " + esc(ph.deadlineDate) + ", urgency: " +
            esc(ph.urgency) + ")</div>") : "") +
        "<p>" + esc(ph.summary) + "</p>" +
        (actions || '<p class="dim">No action items from this scan.</p>') +
        (ph.moreActions ? '<p class="dim">…and ' + esc(String(ph.moreActions)) +
          " more distinct action items (see report export).</p>" : "") +
        "</div>";
    }).join("");
  }

  var OUTPUT_SPECS = [
    { key: "json", label: "Inventory JSON", file: "cypqcready.json",
      fn: function (inv) { return JSON.stringify(inv, null, 2) + "\n"; } },
    { key: "cbom17", label: "CycloneDX 1.7 CBOM", file: "cypqcready.cyclonedx-1.7.json",
      fn: function (inv) { return JSON.stringify(CQR.emitCdx(inv, "1.7"), null, 2); } },
    { key: "cbom16", label: "CycloneDX 1.6 CBOM", file: "cypqcready.cyclonedx-1.6.json",
      fn: function (inv) { return JSON.stringify(CQR.emitCdx(inv, "1.6"), null, 2); } },
    { key: "spdx", label: "SPDX 3.0.1 (crypto extension)", file: "cypqcready.spdx.json",
      fn: function (inv) { return JSON.stringify(CQR.emitSpdx(inv), null, 2); } },
    { key: "pactcore", label: "PACT Core 1.0 (HKMA/HKUST-shaped)", file: "cypqcready.pact-core.json",
      fn: function (inv) { return JSON.stringify(CQR.emitPactCore(inv), null, 2); } },
    { key: "vex", label: "VEX 1.7 (CERT-In §6)", file: "cypqcready.vex.json",
      fn: function (inv) { return JSON.stringify(CQR.emitVex(inv, "1.7"), null, 2); } },
    { key: "csaf", label: "CSAF 2.0 advisory", file: "cypqcready.csaf.json",
      fn: function (inv) { return JSON.stringify(CQR.emitCsaf(inv, "1.7"), null, 2); } },
    { key: "qbom", label: "QBOM 1.7 (CERT-In Table 8)", file: "cypqcready.qbom.json",
      fn: function (inv) {
        // System-level facts are operator metadata; the console export
        // emits the scaffold with explicit unknowns (see
        // examples/qbom-meta.example.json for the cypqcready CLI input).
        return JSON.stringify(CQR.emitQbom(inv, {}, "1.7"), null, 2);
      } },
    { key: "sarif", label: "SARIF 2.1.0", file: "cypqcready.sarif.json",
      fn: function (inv) { return JSON.stringify(CQR.emitSarif(inv), null, 2); } },
    { key: "report", label: "Readiness report (MD)", file: "cypqcready.report.md",
      fn: function (inv) { return CQR.emitReport(inv); }, mime: "text/markdown" },
  ];

  function renderOutputs(inv) {
    $("#outputs-buttons").innerHTML = OUTPUT_SPECS.map(function (s) {
      return '<button class="btn" data-out="' + s.key + '">⬇ ' + s.label + "</button>";
    }).join("");
    $$("#outputs-buttons button").forEach(function (b) {
      b.addEventListener("click", function () {
        var spec = OUTPUT_SPECS.find(function (s) { return s.key === b.dataset.out; });
        download(spec.file, spec.fn(state.inventory), spec.mime);
        toast("Downloaded " + spec.file);
      });
    });
    // default preview: CycloneDX 1.7
    setPreview("cbom17");
    $$("#outputs-buttons button").forEach(function (b) {
      b.addEventListener("dblclick", function () { setPreview(b.dataset.out); });
    });
  }

  function setPreview(key) {
    var spec = OUTPUT_SPECS.find(function (s) { return s.key === key; });
    if (!spec || !state.inventory) return;
    $("#output-preview").textContent = spec.fn(state.inventory);
    $("#output-preview-label").textContent = spec.label + " — preview (double-click a button to switch)";
  }

  function validateCurrent() {
    if (!state.inventory) return;
    var doc = CQR.emitCdx(state.inventory, "1.7");
    var issues = CQR.validateCdx(doc);
    var el = $("#validate-result");
    if (issues.length === 0) {
      el.textContent = "✓ Emitted CycloneDX 1.7 CBOM passes structural validation (" +
        doc.components.length + " cryptographic-asset components)";
      el.className = "validate ok";
    } else {
      el.innerHTML = "✗ " + issues.length + " issue(s):<br>" +
        issues.map(function (i) { return "· " + esc(i); }).join("<br>");
      el.className = "validate err";
    }
  }

  // ---------------------------------------------------------------- wiring

  function wire() {
    engine = CQR.boot().engine;

    $$(".tabbar button[data-tab]").forEach(function (b) {
      b.addEventListener("click", function () { showTab(b.dataset.tab); });
    });

    // Light/dark theme toggle (sbomplay's data-theme approach). Choice
    // persists in localStorage; scan data is never stored.
    var themeBtn = $("#theme-toggle");
    if (themeBtn) {
      var setThemeLabel = function () {
        var dark = document.documentElement.getAttribute("data-theme") ===
          "dark";
        themeBtn.textContent = dark ? "☀️ Light" : "🌙 Dark";
      };
      setThemeLabel();
      themeBtn.addEventListener("click", function () {
        var next = document.documentElement.getAttribute("data-theme") ===
          "dark" ? "light" : "dark";
        document.documentElement.setAttribute("data-theme", next);
        try {
          localStorage.setItem("cqr-theme", next);
        } catch (e) {
          /* private mode: theme just won't persist */
        }
        setThemeLabel();
      });
    }

    // (both input paths stay visible — no hidden panes, no source tabs)

    var drop = $("#dropzone");
    ["dragover", "dragenter"].forEach(function (ev) {
      drop.addEventListener(ev, function (e) {
        e.preventDefault();
        drop.classList.add("over");
      });
    });
    ["dragleave", "drop"].forEach(function (ev) {
      drop.addEventListener(ev, function (e) {
        e.preventDefault();
        drop.classList.remove("over");
      });
    });
    drop.addEventListener("drop", function (e) {
      if (!e.dataTransfer) return;
      // Folder drop: we no longer ingest local trees — point at the
      // GitHub repo instead.
      var hasDir = false;
      if (e.dataTransfer.items && e.dataTransfer.items.length) {
        for (var i = 0; i < e.dataTransfer.items.length; i++) {
          var entry = e.dataTransfer.items[i].webkitGetAsEntry &&
            e.dataTransfer.items[i].webkitGetAsEntry();
          if (entry && entry.isDirectory) { hasDir = true; break; }
        }
      }
      if (hasDir) {
        toast("Folder upload is gone — point at the repository's GitHub URL above instead", "warn");
        $("#gh-input").focus();
        return;
      }
      if (e.dataTransfer.files.length) {
        handleFileList(e.dataTransfer.files);
      }
    });

    $("#file-input").addEventListener("change", function (e) {
      handleFileList(e.target.files);
    });
    $("#demo-btn").addEventListener("click", loadDemo);
    $("#paste-btn").addEventListener("click", loadPastedJson);
    $("#gh-btn").addEventListener("click", loadFromGithub);
    $("#gh-input").addEventListener("keydown", function (e) {
      if (e.key === "Enter") loadFromGithub();
    });
    $("#gh-cancel").addEventListener("click", cancelGithub);
    $("#gh-token-check").addEventListener("click", checkGithubQuota);

    // Footer version comes from the synced bundle (cli/pyproject.toml is
    // the single source of truth) — never hardcoded here.
    var footerVersion = $("#footer-version");
    if (footerVersion) {
      footerVersion.textContent = "CyPQCReady " +
        ((window.CQR_DATA && window.CQR_DATA.version) || CQR.VERSION);
    }

    $("#inv-filter").addEventListener("input", function () {
      if (state.inventory) renderInventory(state.inventory);
    });
    $("#fnd-severity").addEventListener("change", function () {
      if (state.inventory) renderFindings(state.inventory);
    });
    $("#validate-btn").addEventListener("click", validateCurrent);
  }

  document.addEventListener("DOMContentLoaded", wire);
})();
