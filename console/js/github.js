/*
 * CyPQCReady GitHub repository loader — the only console module that
 * performs network I/O. Everything here is opt-in: nothing runs until the
 * user points at a GitHub repository, and nothing is uploaded anywhere —
 * sources are fetched from GitHub and scanned in-tab by core.js.
 *
 * Model (mirrors sbomplay's client):
 *   - token is optional, needs no scopes, lives in memory only
 *     (never localStorage) and is sent exclusively to api.github.com;
 *   - quota is read from X-RateLimit-* response headers on every API
 *     call so the UI can show a live counter;
 *   - file contents come from raw.githubusercontent.com (which does not
 *     count against the API quota); the git-blob API is the per-file
 *     fallback when raw is unavailable — identical blobs are fetched
 *     once and shared (dedupe by SHA).
 */
(function () {
  "use strict";

  var API = "https://api.github.com";
  var RAW = "https://raw.githubusercontent.com";
  var MAX_FILE_BYTES = 262144; // skip minified bundles / lockfiles
  var POOL = 6;                // parallel content fetches

  var gh = {};

  gh.token = null; // memory only, never persisted
  gh.lastRate = null;

  gh.setToken = function (t) {
    gh.token = t ? String(t).trim() : null;
  };

  // --------------------------------------------------------- low level

  function apiHeaders() {
    var h = {
      "Accept": "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
    };
    if (gh.token) h["Authorization"] = "Bearer " + gh.token;
    return h;
  }

  function enc(part) {
    return encodeURIComponent(String(part));
  }

  function resetIn(resetEpochSec) {
    var s = parseInt(resetEpochSec, 10);
    if (!isFinite(s)) return "";
    var mins = Math.max(1, Math.round((s - Date.now() / 1000) / 60));
    return " (resets in ~" + mins + " min)";
  }

  gh.rateFromResponse = function (resp) {
    if (!resp || !resp.headers) return null;
    var limit = resp.headers.get("x-ratelimit-limit");
    var remaining = resp.headers.get("x-ratelimit-remaining");
    if (limit === null && remaining === null) return null;
    return {
      limit: limit === null ? null : parseInt(limit, 10),
      remaining: remaining === null ? null : parseInt(remaining, 10),
      reset: resp.headers.get("x-ratelimit-reset"),
      authenticated: !!gh.token,
    };
  };

  function fetchWithTimeout(url, options, timeoutMs) {
    var ctrl = new AbortController();
    var timer = setTimeout(function () { ctrl.abort(); },
      timeoutMs || 20000);
    return fetch(url, Object.assign({}, options || {},
      { signal: ctrl.signal })).finally(function () {
        clearTimeout(timer);
      });
  }

  /*
   * GET a JSON document from api.github.com with quota tracking and
   * friendly errors. `notFoundMsg` lets callers give context-specific
   * 404 explanations. Throws Error with a user-facing message.
   */
  async function apiGetJson(path, notFoundMsg, timeoutMs) {
    var resp;
    try {
      resp = await fetchWithTimeout(API + path,
        { headers: apiHeaders() }, timeoutMs);
    } catch (e) {
      throw new Error("Cannot reach api.github.com" +
        (e && e.name === "AbortError" ? " (timed out)" : "") +
        " — check your network or try again.");
    }
    var rate = gh.rateFromResponse(resp);
    if (rate) {
      gh.lastRate = rate;
      if (gh.onQuota) gh.onQuota(rate);
    }
    if (resp.status === 403 &&
        resp.headers.get("x-ratelimit-remaining") === "0") {
      throw new Error("GitHub API quota exhausted" + resetIn(
        resp.headers.get("x-ratelimit-reset")) +
        " — add a token (no scopes needed) for 5,000 requests/hour, or try again later.");
    }
    if (resp.status === 401) {
      throw new Error("GitHub rejected the token (401) — check it or clear the field.");
    }
    if (resp.status === 404) {
      throw new Error(notFoundMsg || "Not found on GitHub (404).");
    }
    if (!resp.ok) {
      throw new Error("GitHub API error " + resp.status +
        (resp.statusText ? " " + resp.statusText : "") + ".");
    }
    try {
      return await resp.json();
    } catch (e) {
      throw new Error("GitHub API returned malformed JSON.");
    }
  }

  function b64ToText(b64) {
    var bin = atob(String(b64).replace(/\s+/g, ""));
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder("utf-8").decode(bytes);
  }

  /*
   * One file: raw.githubusercontent.com first (no API quota), git-blob
   * API as fallback (1 quota unit, benefits from the token).
   */
  async function fetchFileText(owner, repo, branch, file, timeoutMs) {
    var rawUrl = RAW + "/" + enc(owner) + "/" + enc(repo) + "/" +
      enc(branch) + "/" + file.path.split("/").map(enc).join("/");
    try {
      var resp = await fetchWithTimeout(rawUrl, {}, timeoutMs);
      if (resp.ok) return await resp.text();
    } catch (e) { /* fall through to the blob API */ }
    if (!/^[0-9a-f]{40,64}$/i.test(String(file.sha || ""))) {
      throw new Error("Cannot retrieve " + file.path + " (no valid blob SHA).");
    }
    var doc = await apiGetJson(
      "/repos/" + enc(owner) + "/" + enc(repo) + "/git/blobs/" + enc(file.sha),
      "Blob not found: " + file.path, timeoutMs);
    if (doc.encoding !== "base64" || typeof doc.content !== "string") {
      throw new Error("Unsupported blob encoding for " + file.path + ".");
    }
    return b64ToText(doc.content);
  }

  // --------------------------------------------------------- orchestration

  function label(target, branch) {
    var l = target.owner + "/" + target.repo + "@" + branch;
    if (target.subpath) l += "/" + target.subpath;
    return l;
  }

  /*
   * Point at a repository, fetch the files worth scanning, return
   * {label, entries, plan, stats}. Never throws on individual file
   * failures (they are collected in stats.failedPaths) — only repo
   * discovery, quota and network errors throw.
   */
  gh.scanRepo = async function (input, opts) {
    opts = opts || {};
    var engine = opts.engine;
    var onStatus = opts.onStatus || function () {};
    gh.onQuota = opts.onQuota || null;
    var timeoutMs = opts.timeoutMs || 20000;
    var maxFiles = opts.maxFiles != null &&
      isFinite(parseInt(opts.maxFiles, 10))
      ? Math.max(1, parseInt(opts.maxFiles, 10)) : 300;
    gh._cancelRequested = false;

    // Token is mandatory: pointed scans need the trees API, the code
    // search API and (on raw failures) the blob API. Unauthenticated
    // quota (60 requests/hour) cannot support any of that.
    if (!gh.token) {
      throw new Error("A GitHub token is required for pointed repository " +
        "scans — no scopes needed, it stays in memory, and it is sent only " +
        "to api.github.com.");
    }

    var target = window.CQR.parseGithubTarget(input);
    if (!target) {
      throw new Error("Not a GitHub repository pointer — use owner/repo or a github.com URL.");
    }

    onStatus("resolving " + target.owner + "/" + target.repo + "…");
    var branch = target.branch;
    if (!branch) {
      var repoDoc = await apiGetJson(
        "/repos/" + enc(target.owner) + "/" + enc(target.repo),
        "Repository " + target.owner + "/" + target.repo +
        " not found (404) — check the name, or it is private (a no-scope token cannot see private repos).",
        timeoutMs);
      branch = repoDoc.default_branch;
      if (!branch) throw new Error("Repository has no default branch.");
    }

    onStatus("listing tree " + label(target, branch) + "…");
    var treeUrl = "/repos/" + enc(target.owner) + "/" + enc(target.repo) +
      "/git/trees/" + enc(branch) + "?recursive=1";
    var tree = await apiGetJson(treeUrl,
      "Branch " + branch + " not found (404) on " +
      target.owner + "/" + target.repo + ".", timeoutMs);

    // Pass 1 (pure): count scannable files with no cap applied.
    var full = window.CQR.planRepoScan(tree, engine, {
      subpath: target.subpath, maxFileBytes: MAX_FILE_BYTES,
      maxFiles: null,
    });
    if (full.truncated) {
      onStatus("⚠ repository tree truncated by GitHub — considering the first " +
        tree.tree.length + " entries only");
    }
    if (!full.files.length) {
      throw new Error("No scannable files in " + label(target, branch) +
        " (unsupported types are skipped" +
        (full.tooBig ? "; " + full.tooBig + " file(s) over " +
          Math.round(MAX_FILE_BYTES / 1024) + " KB" : "") + ").");
    }

    // Pass 2 (pointed search): when the repo holds more scannable files
    // than the cap, use the code-search API (token, separate rate bucket)
    // to find files that actually contain crypto-relevant text, and boost
    // those into the selection.
    var boostedPaths = [];
    if (full.scannableCount > maxFiles) {
      boostedPaths = await gh.searchCryptoPaths(
        target.owner, target.repo, onStatus);
    }

    // Pass 3 (pure): ranked, capped selection with boosts applied.
    var plan = window.CQR.planRepoScan(tree, engine, {
      subpath: target.subpath, maxFileBytes: MAX_FILE_BYTES,
      maxFiles: maxFiles, boostedPaths: boostedPaths,
    });

    // Pointed, never surprising: when the cap engages, pause and let the
    // user confirm exactly what will be fetched before a single byte moves.
    if (plan.capped && typeof opts.onPlan === "function") {
      var proceed = await new Promise(function (resolve) {
        opts.onPlan({
          selected: plan.files.length,
          scannable: full.scannableCount,
          unfetched: plan.unfetched,
          tiers: plan.tiers,
          boosted: boostedPaths.length,
          label: label(target, branch),
        }, resolve);
      });
      if (!proceed) throw new Error("Cancelled — no files were fetched.");
    }

    var queue = plan.files.slice();
    var bySha = {};   // identical blobs fetched once, shared per path
    var entries = [];
    var stats = {
      total: plan.files.length, fetched: 0, uniqueBlobs: 0,
      blobFallbacks: 0, failedPaths: [], boosted: boostedPaths.length,
    };

    onStatus("fetching 0/" + stats.total + " files…");
    async function worker() {
      while (queue.length) {
        if (gh._cancelRequested) {
          throw new Error("__cancelled__");
        }
        var file = queue.shift();
        // Cache the in-flight promise, not the text: two workers picking
        // the same blob SHA concurrently must share one request.
        var mine = false;
        if (!Object.prototype.hasOwnProperty.call(bySha, file.sha)) {
          mine = true;
          bySha[file.sha] = fetchFileText(target.owner, target.repo,
            branch, file, timeoutMs).catch(function (e) {
              delete bySha[file.sha]; // let later files retry
              throw e;
            });
        }
        var text;
        try {
          text = await bySha[file.sha];
        } catch (e) {
          stats.failedPaths.push(file.path + ": " + e.message);
          continue;
        }
        if (mine) stats.uniqueBlobs++;
        entries.push({ path: file.path, text: text });
        stats.fetched++;
        if (stats.fetched % 10 === 0 || stats.fetched === stats.total ||
            !queue.length) {
          onStatus("fetching " + stats.fetched + "/" + stats.total +
            " files…");
        }
      }
    }
    await Promise.all(Array.apply(null, Array(POOL)).map(worker))
      .catch(function (e) {
        if (e && e.message === "__cancelled__") {
          throw new Error("Cancelled — fetch stopped early; partial results discarded.");
        }
        throw e;
      });
    if (gh.onQuota && gh.lastRate) gh.onQuota(gh.lastRate);

    return {
      label: label(target, branch),
      target: Object.assign({}, target, { branch: branch }),
      plan: plan,
      entries: entries,
      stats: stats,
    };
  };

  // ------------------------------------------------- pointed code search

  /*
   * Pointed search: find files that actually contain crypto-relevant
   * text, so the ranked cap spends its budget on confirmed hits instead
   * of blind path guesses. Uses the code-search API (token-gated, its
   * own rate bucket) with a small fixed query budget. Best-effort: on
   * any search error we return what we have — the planner's path
   * ranking still applies.
   */
  gh.SEARCH_QUERIES = [
    "language:java RSA OR ECDSA OR AES OR DiffieHellman OR javax.crypto",
    "language:python rsa OR ecdsa OR hashlib OR ssl OR pycryptodome",
    "language:javascript OR language:typescript rsa OR createHash OR jose OR tls",
    "language:go rsa OR ecdsa OR crypto/tls OR x509",
    "language:c OR language:cpp EVP_PKEY OR RSA_generate_key OR AES_set_encrypt_key",
    "ssl_ciphers OR ssl_protocols OR KexAlgorithms OR \"BEGIN CERTIFICATE\" OR \"PRIVATE KEY\"",
  ];

  gh.searchCryptoPaths = async function (owner, repo, onStatus) {
    var paths = {};
    var i, q, doc;
    for (i = 0; i < gh.SEARCH_QUERIES.length; i++) {
      if (gh._cancelRequested) {
        throw new Error("__cancelled__");
      }
      q = "repo:" + owner + "/" + repo + " " + gh.SEARCH_QUERIES[i];
      onStatus("pointed search " + (i + 1) + "/" + gh.SEARCH_QUERIES.length + "…");
      try {
        doc = await apiGetJson("/search/code?q=" + enc(q) + "&per_page=100",
          null, timeoutMsDefault());
      } catch (e) {
        // Search is a boost, not a requirement: a rate-limited or
        // unindexed query just means we fall back to path ranking.
        onStatus("⚠ pointed search unavailable (" + e.message +
          ") — continuing with path-ranked selection");
        break;
      }
      (doc.items || []).forEach(function (item) {
        if (item && item.path) paths[item.path] = true;
      });
    }
    return Object.keys(paths);
  };

  function timeoutMsDefault() { return 20000; }

  gh.requestCancel = function () {
    gh._cancelRequested = true;
  };

  /*
   * Token sanity probe for the "check" button: one /rate_limit call.
   * Returns {ok, message} — never throws.
   */
  gh.checkQuota = async function (timeoutMs) {
    gh.onQuota = null;
    try {
      var doc = await apiGetJson("/rate_limit", null, timeoutMs);
      var core = (doc && doc.resources && doc.resources.core) || {};
      var n = core.limit != null ? core.limit : "?";
      return {
        ok: true,
        message: (gh.token ? "token accepted — " : "no token — ") +
          n + " requests/hour quota (" +
          (core.remaining != null ? core.remaining : "?") + " left)",
      };
    } catch (e) {
      return { ok: false, message: e.message };
    }
  };

  window.CQR_GITHUB = gh;
})();
