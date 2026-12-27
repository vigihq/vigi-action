const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const { PROD_BASE_URL, fetchAndVerifySeat } = require("./fetch-verify");
const { classifyLockfile, diffAddedDeps, isRemoteRiskSource } = require("./lockfiles");
const { isWorkflowFile, auditWorkflow } = require("./workflows");
const { buildSarif, buildPrComment, normUri } = require("./sarif");

const BADGE_ECOS = new Set(["npm", "pypi", "go", "huggingface"]);
const MAX_BADGE_QUERIES = 60;
const BADGE_CONCURRENCY = 6;
const MAX_CI_EVENT_FINDINGS = 25;
const MAX_CI_EVENT_BYTES = 8192;

function isTrustedCheckOrigin(urlObj) {
  return urlObj.protocol === "https:" && urlObj.hostname === "check.vigihq.com" && !urlObj.port && !urlObj.username && !urlObj.password;
}

function ciLicenseError(status) {
  if (status === 401) {
    return new Error("Vigilance CI license key was not recognized (HTTP 401). Generate or verify your key at https://app.vigihq.com -> Settings -> CI Keys.");
  }
  if (status === 403) {
    return new Error("Vigilance private repository scanning requires an active Standard, Managed, or Enterprise license (HTTP 403). Manage your license at https://app.vigihq.com.");
  }
  return new Error(`Vigilance license pre-flight check failed (HTTP ${status}).`);
}

function safeRelInside(rootDir, rel) {
  const clean = String(rel || "").replace(/\\/g, "/");
  if (!clean || clean.includes("\0") || clean.startsWith("/") || clean.split("/").includes("..")) return null;
  const resolved = path.resolve(rootDir, clean);
  if (resolved !== rootDir && !resolved.startsWith(rootDir + path.sep)) return null;
  return { rel: clean, abs: resolved };
}

function readGitChangedFiles(scanDir, eventObj, overrideBaseRef) {
  let baseRef = (overrideBaseRef || "").trim();
  if (!baseRef && eventObj?.pull_request?.base?.sha) baseRef = String(eventObj.pull_request.base.sha);
  if (!baseRef && eventObj?.before && !/^0+$/.test(String(eventObj.before))) baseRef = String(eventObj.before);
  if (!baseRef) {
    try {
      execFileSync("git", ["-C", scanDir, "rev-parse", "--verify", "HEAD~1"], { stdio: "ignore" });
      baseRef = "HEAD~1";
    } catch {
      return { baseRef: "", files: null };
    }
  }
  if (!/^[0-9A-Za-z._/@~^+-]+$/.test(baseRef) || baseRef.startsWith("-")) {
    return { baseRef: "", files: null };
  }
  try {
    const out = execFileSync("git", ["-c", "safe.directory=*", "-c", "core.quotePath=false", "-C", scanDir, "diff", "--name-only", "--diff-filter=ACMR", baseRef, "HEAD", "--"], {
      encoding: "utf8",
      maxBuffer: 4 * 1024 * 1024
    });
    const files = out.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    return { baseRef, files };
  } catch {
    return { baseRef: "", files: null };
  }
}

function readGitFileAt(scanDir, ref, relPath) {
  if (!ref) return "";
  try {
    return execFileSync("git", ["-c", "safe.directory=*", "-c", "core.quotePath=false", "-C", scanDir, "show", `${ref}:${relPath}`], {
      encoding: "utf8",
      maxBuffer: 8 * 1024 * 1024,
      stdio: ["ignore", "pipe", "ignore"]
    });
  } catch {
    return "";
  }
}

function walkRepoTargets(scanDir) {
  const results = [];
  const skipDirs = new Set([".git", "node_modules", ".venv", "venv", "dist", "build", "target"]);
  function walk(dir, relPrefix) {
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const ent of entries) {
      if (ent.isSymbolicLink()) continue;
      const rel = relPrefix ? `${relPrefix}/${ent.name}` : ent.name;
      if (ent.isDirectory()) {
        if (skipDirs.has(ent.name) && ent.name !== ".github") continue;
        walk(path.join(dir, ent.name), rel);
      } else if (ent.isFile()) {
        if (classifyLockfile(rel) || isWorkflowFile(rel)) results.push(rel);
      }
    }
  }
  walk(scanDir, "");
  return results;
}

async function preflightCiLicense({ badgeBaseUrl = PROD_BASE_URL, vigiKey, isForkPr = false, isPrivateRepo = false, fetchFn = fetch }) {
  if (!vigiKey || isForkPr) return { licensed: false };
  const u = new URL(`${badgeBaseUrl}/v1/ci/badge`);
  u.searchParams.set("ping", "1");
  if (!isTrustedCheckOrigin(u)) {
    throw new Error(`Refusing to transmit VIGI_KEY to untrusted host ${u.hostname}.`);
  }
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 5000);
  try {
    const res = await fetchFn(u.toString(), {
      method: "GET",
      redirect: "error",
      headers: { Accept: "application/json", "X-Vigi-Key": vigiKey },
      signal: ctrl.signal
    });
    if (res.status === 401 || res.status === 403 || (isPrivateRepo && !res.ok)) {
      throw ciLicenseError(res.status);
    }
    return { licensed: res.ok };
  } catch (err) {
    if (isPrivateRepo || /HTTP 40[13]|untrusted host/.test(err.message)) throw err;
    return { licensed: false };
  } finally {
    clearTimeout(t);
  }
}

async function queryBadgesBatch(deps, { badgeBaseUrl = PROD_BASE_URL, vigiKey = "", isForkPr = false, fetchFn = fetch } = {}) {
  const results = [];
  const unique = [];
  const seen = new Set();
  for (const d of deps) {
    if (!BADGE_ECOS.has(d.eco) || !d.name) continue;
    const k = `${d.eco}:${d.name}@${d.version || ""}`;
    if (!seen.has(k)) {
      seen.add(k);
      unique.push(d);
    }
    if (unique.length >= MAX_BADGE_QUERIES) break;
  }

  const useAuth = Boolean(vigiKey && !isForkPr);
  const routePath = useAuth ? "/v1/ci/badge" : "/v1/badge";
  let authErr = null;
  let idx = 0;

  async function worker() {
    while (idx < unique.length && !authErr) {
      const cur = unique[idx++];
      try {
        const u = new URL(`${badgeBaseUrl}${routePath}`);
        if (!isTrustedCheckOrigin(u) && !(u.hostname === "127.0.0.1" || u.hostname === "localhost")) continue;
        u.searchParams.set("eco", cur.eco);
        u.searchParams.set("name", cur.name);
        if (cur.version) u.searchParams.set("version", cur.version);
        const headers = { Accept: "application/json" };
        // Never transmit org CI keys on fork PRs or to non-check.vigihq.com hosts.
        if (useAuth && isTrustedCheckOrigin(u)) {
          headers["X-Vigi-Key"] = vigiKey;
        }
        const ctrl = new AbortController();
        const t = setTimeout(() => ctrl.abort(), 4000);
        try {
          const res = await fetchFn(u.toString(), { method: "GET", redirect: "error", headers, signal: ctrl.signal });
          if (useAuth && (res.status === 401 || res.status === 403)) {
            authErr = ciLicenseError(res.status);
            return;
          }
          if (res.ok) {
            const body = await res.json();
            if (body && (body.status === "attack" || body.status === "held")) {
              results.push({ dep: cur, verdict: body, overridden: body.override_allowed === true });
            }
          }
        } finally {
          clearTimeout(t);
        }
      } catch {
        // Public/optional lookup fails open on transient timeouts; static checks and licensing remain enforced.
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(BADGE_CONCURRENCY, unique.length || 1) }, worker));
  if (authErr) throw authErr;
  return results;
}

async function postCiEvent({ badgeBaseUrl = PROD_BASE_URL, vigiKey = "", isForkPr = false, repoName = "", findings = [], fetchFn = fetch }) {
  if (!vigiKey || isForkPr) return { sent: false, reason: "no key" };
  const blocking = findings.filter((f) => f.level === "error");
  if (blocking.length === 0) return { sent: false, reason: "no blocking findings" };

  const u = new URL(`${badgeBaseUrl}/v1/ci/event`);
  if (!isTrustedCheckOrigin(u)) return { sent: false, reason: "untrusted host" };

  const safeFindings = blocking.slice(0, MAX_CI_EVENT_FINDINGS).map((f) => ({
    rule_id: String(f.ruleId || "VIGI-REPO-CHECK").slice(0, 48),
    severity: "high",
    eco: String(f.eco || "repo").slice(0, 32),
    name: String(f.pkgName || path.posix.basename(normUri(f.file) || ".")).slice(0, 128),
    version: String(f.pkgVersion || "").slice(0, 64)
  }));

  const payloadObj = {
    repo: String(repoName || "unknown").slice(0, 128),
    event_type: "ci_block",
    findings: safeFindings
  };

  let bodyStr = JSON.stringify(payloadObj);
  while (Buffer.byteLength(bodyStr, "utf8") > MAX_CI_EVENT_BYTES && payloadObj.findings.length > 1) {
    payloadObj.findings.pop();
    bodyStr = JSON.stringify(payloadObj);
  }

  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 4000);
  try {
    const res = await fetchFn(u.toString(), {
      method: "POST",
      redirect: "error",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        "X-Vigi-Key": vigiKey
      },
      body: bodyStr,
      signal: ctrl.signal
    });
    return { sent: res.ok, status: res.status };
  } catch (err) {
    return { sent: false, reason: err.message };
  } finally {
    clearTimeout(t);
  }
}

function runSeatCheck(binPath, scanDir) {
  const scratchHome = fs.mkdtempSync(path.join(os.tmpdir(), "vigi-seat-home-"));
  const scratchTmp = fs.mkdtempSync(path.join(os.tmpdir(), "vigi-seat-tmp-"));
  try {
    // Strip all runner secrets (GITHUB_TOKEN, VIGI_KEY, AWS_*) from child process environment.
    const cleanEnv = {
      PATH: process.env.PATH || "/usr/local/bin:/usr/bin:/bin",
      HOME: scratchHome,
      TMPDIR: scratchTmp,
      LANG: "C.UTF-8"
    };
    let stdout = "";
    let exitCode = 0;
    try {
      stdout = execFileSync(binPath, ["check", "--json", scanDir], {
        env: cleanEnv,
        encoding: "utf8",
        maxBuffer: 4 * 1024 * 1024
      });
    } catch (err) {
      exitCode = typeof err.status === "number" ? err.status : 1;
      stdout = String(err.stdout || "");
      if (exitCode !== 2 || !stdout.trim().startsWith("{")) {
        throw new Error(`vigi-seat check failed (exit ${exitCode}): ${err.stderr || err.message}`);
      }
    }
    return JSON.parse(stdout);
  } finally {
    fs.rmSync(scratchHome, { recursive: true, force: true });
    fs.rmSync(scratchTmp, { recursive: true, force: true });
  }
}

async function upsertPrComment({ apiUrl, repo, prNumber, token, body, fetchFn = fetch }) {
  if (!repo || !prNumber || !token) return { posted: false, reason: "missing context" };
  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: "application/vnd.github+json",
    "User-Agent": "vigihq-vigi-action/2",
    "Content-Type": "application/json"
  };
  const listUrl = `${apiUrl}/repos/${repo}/issues/${prNumber}/comments?per_page=50`;
  const listRes = await fetchFn(listUrl, { headers });
  if (!listRes.ok) return { posted: false, reason: `HTTP ${listRes.status}` };
  const comments = await listRes.json();
  const existing = Array.isArray(comments)
    ? comments.find((c) => typeof c?.body === "string" && c.body.includes("<!-- vigilance-pr-summary -->"))
    : null;

  if (existing?.id) {
    const patchRes = await fetchFn(`${apiUrl}/repos/${repo}/issues/comments/${existing.id}`, {
      method: "PATCH",
      headers,
      body: JSON.stringify({ body })
    });
    return { posted: patchRes.ok, updated: true, status: patchRes.status };
  }
  const createRes = await fetchFn(`${apiUrl}/repos/${repo}/issues/${prNumber}/comments`, {
    method: "POST",
    headers,
    body: JSON.stringify({ body })
  });
  return { posted: createRes.ok, updated: false, status: createRes.status };
}

function appendGithubFile(fileEnvPath, content) {
  if (!fileEnvPath) return;
  fs.appendFileSync(fileEnvPath, `${content}\n`, "utf8");
}

async function runAction(opts = {}) {
  const env = opts.env || process.env;
  const workspaceRoot = path.resolve(opts.workspaceDir || env.GITHUB_WORKSPACE || process.cwd());
  const scanDir = path.resolve(workspaceRoot, opts.path ?? env.VIGI_INPUT_PATH ?? ".");
  const scanPrefix = normUri(path.relative(workspaceRoot, scanDir));
  const toWorkspaceRel = (p) => {
    const n = normUri(p);
    if (!scanPrefix || scanPrefix === "." || scanPrefix.startsWith("..")) return n;
    return n === "." ? scanPrefix : `${scanPrefix}/${n}`;
  };
  const versionInput = opts.version ?? env.VIGI_INPUT_VERSION ?? "latest";
  const scope = (opts.scope ?? env.VIGI_INPUT_SCOPE ?? "changed").toLowerCase();
  const failOnFindings = String(opts.failOnFindings ?? env.VIGI_INPUT_FAIL_ON_FINDINGS ?? "true") !== "false";
  const commentPr = String(opts.commentPr ?? env.VIGI_INPUT_COMMENT_PR ?? "true") !== "false";
  const sarifOutPath = path.resolve(workspaceRoot, opts.sarifFile ?? env.VIGI_INPUT_SARIF_FILE ?? "vigi.sarif");

  let eventObj = {};
  if (env.GITHUB_EVENT_PATH && fs.existsSync(env.GITHUB_EVENT_PATH)) {
    try { eventObj = JSON.parse(fs.readFileSync(env.GITHUB_EVENT_PATH, "utf8")); } catch {}
  }
  const isForkPr = env.VIGI_IS_FORK_PR === "true" || eventObj?.pull_request?.head?.repo?.fork === true;
  const isPrivateRepo = String(opts.isPrivateRepo ?? env.VIGI_REPO_PRIVATE ?? (eventObj?.repository?.private === true ? "true" : "false")) === "true";
  const repoName = String(opts.repoName ?? env.VIGI_REPO_NAME ?? env.GITHUB_REPOSITORY ?? eventObj?.repository?.full_name ?? "").trim();
  const rawCandidate = String(opts.vigiKey ?? (env.VIGI_INPUT_KEY || env.VIGI_KEY || "")).trim();
  if (/[\r\n\0]/.test(rawCandidate)) {
    throw new Error("Invalid VIGI_KEY format.");
  }
  const vigiKey = isForkPr ? "" : rawCandidate;
  if (vigiKey && env.GITHUB_ACTIONS === "true") {
    console.log(`::add-mask::${vigiKey}`);
  }
  const badgeBaseUrl = opts.badgeBaseUrl || PROD_BASE_URL;
  const fetchFn = opts.fetchFn || fetch;

  if (isPrivateRepo && !vigiKey) {
    throw new Error(
      "Vigilance scan on private repositories requires an org CI license key (included at no extra charge with Standard, Managed, and Enterprise plans). Generate a key at https://app.vigihq.com -> Settings -> CI Keys and pass it via vigi-key or VIGI_KEY. Public repositories remain free with zero key required."
    );
  }

  if (vigiKey) {
    await preflightCiLicense({ badgeBaseUrl, vigiKey, isForkPr, isPrivateRepo, fetchFn });
  }

  // 1. Acquire and cryptographically verify vigi-seat binary (or inject test verifier).
  const seatToolDir = fs.mkdtempSync(path.join(os.tmpdir(), "vigi-seat-bin-"));
  let exitAfterCleanup = 0;
  try {
    const fetchSeat = opts.fetchSeat || fetchAndVerifySeat;
    const seat = await fetchSeat({ destDir: seatToolDir, version: versionInput });

    // 2. Discover changed targets vs full scan targets
    const gitDiff = scope === "changed" ? readGitChangedFiles(scanDir, eventObj, opts.baseRef ?? env.VIGI_INPUT_BASE_REF) : { baseRef: "", files: null };
    const changedSet = gitDiff.files ? new Set(gitDiff.files.map(normUri)) : null;
    const candidateFiles = gitDiff.files ? gitDiff.files : walkRepoTargets(scanDir);

    const findings = [];
    const depsForBadge = [];
    const depFileMap = new Map();

    // 3. Scan changed lockfiles and modified .github/workflows/*.yml
    for (const relRaw of candidateFiles) {
      const safe = safeRelInside(scanDir, relRaw);
      if (!safe || !fs.existsSync(safe.abs) || fs.lstatSync(safe.abs).isSymbolicLink()) continue;
      const lockKind = classifyLockfile(safe.rel);
      const wfFile = isWorkflowFile(safe.rel);
      if (!lockKind && !wfFile) continue;

      const headContent = fs.readFileSync(safe.abs, "utf8");
      const baseContent = gitDiff.baseRef ? readGitFileAt(scanDir, gitDiff.baseRef, safe.rel) : "";

      if (lockKind) {
        const deps = diffAddedDeps(lockKind, baseContent, headContent);
        for (const dep of deps) {
          const remoteRisk = isRemoteRiskSource(dep.source);
          if (remoteRisk) {
            findings.push({
              ruleId: "VIGI-LOCK-REMOTE",
              level: remoteRisk.level,
              eco: dep.eco,
              pkgName: dep.name,
              pkgVersion: dep.version || "",
              file: toWorkspaceRel(safe.rel),
              line: 1,
              message: `${dep.name}${dep.version ? `@${dep.version}` : ""}: ${remoteRisk.message}`
            });
          }
          if (BADGE_ECOS.has(dep.eco) && dep.name) {
            depsForBadge.push(dep);
            depFileMap.set(`${dep.eco}:${dep.name}@${dep.version || ""}`, toWorkspaceRel(safe.rel));
          }
        }
      }

      if (wfFile) {
        const wfFindings = auditWorkflow(toWorkspaceRel(safe.rel), baseContent, headContent, { diffOnly: scope === "changed" && Boolean(baseContent) });
        findings.push(...wfFindings);
      }
    }

    // 4. Batch query Vigilance verdict endpoint (/v1/ci/badge when licensed, /v1/badge for public free)
    if (depsForBadge.length > 0) {
      const badgeHits = await queryBadgesBatch(depsForBadge, {
        badgeBaseUrl,
        vigiKey,
        isForkPr,
        fetchFn
      });
      for (const { dep, verdict, overridden } of badgeHits) {
        const fileRel = depFileMap.get(`${dep.eco}:${dep.name}@${dep.version || ""}`) || ".";
        if (overridden) {
          findings.push({
            ruleId: "VIGI-PKG-OVERRIDDEN",
            level: "note",
            eco: dep.eco,
            pkgName: dep.name,
            pkgVersion: dep.version || "",
            file: fileRel,
            line: 1,
            message: `${dep.eco}/${dep.name}${dep.version ? `@${dep.version}` : ""}: ${verdict.label || "Flagged"} allowed by company override in app.vigihq.com.`
          });
          continue;
        }
        const isAttack = verdict.status === "attack";
        const detail = verdict.reason || (Array.isArray(verdict.powers) && verdict.powers.length ? `Capabilities: ${verdict.powers.join(", ")}` : "");
        findings.push({
          ruleId: isAttack ? "VIGI-PKG-MALWARE" : "VIGI-PKG-HELD",
          level: "error",
          eco: dep.eco,
          pkgName: dep.name,
          pkgVersion: dep.version || "",
          file: fileRel,
          line: 1,
          message: `${dep.eco}/${dep.name}${dep.version ? `@${dep.version}` : ""}: ${verdict.label || (isAttack ? "Confirmed Malware (Blocked)" : "Held (Power Gain)")}${detail ? ` (${detail})` : ""}`
        });
      }
    }

    // 5. Run verified vigi-seat check --json (repoguard) with scrubbed secret-free environment
    const checkRes = runSeatCheck(seat.binPath, scanDir);
    const repoFindings = Array.isArray(checkRes.findings) ? checkRes.findings : [];
    for (const rf of repoFindings) {
      const rel = normUri(rf.file || ".");
      if (scope === "changed" && changedSet && !changedSet.has(rel)) {
        const dir = path.posix.dirname(rel);
        const dirTouched = Array.from(changedSet).some((c) => c === rel || (dir !== "." && c.startsWith(`${dir}/`)));
        if (!dirTouched) continue;
      }
      findings.push({
        ruleId: "VIGI-REPO-CHECK",
        level: "error",
        eco: "repo",
        file: toWorkspaceRel(rel),
        line: 1,
        message: rf.summary || `Vigilance check flagged ${rel} (${(rf.powers || rf.gates || []).join(", ")})`
      });
    }
    if (checkRes.escalated && repoFindings.length === 0) {
      findings.push({
        ruleId: "VIGI-REPO-CHECK",
        level: "error",
        eco: "repo",
        file: toWorkspaceRel("."),
        line: 1,
        message: `vigi-seat check escalated on workspace (gates: ${(checkRes.gates || []).join(", ")})`
      });
    }

    // 6. Emit SARIF 2.1.0 + org CI telemetry (zero source code) + PR summary comment
    const sarif = buildSarif(findings, seat.version);
    fs.mkdirSync(path.dirname(sarifOutPath), { recursive: true });
    fs.writeFileSync(sarifOutPath, JSON.stringify(sarif, null, 2) + "\n", "utf8");

    const errorsCount = findings.filter((f) => f.level === "error").length;
    if (vigiKey && !isForkPr && errorsCount > 0) {
      await postCiEvent({ badgeBaseUrl, vigiKey, isForkPr, repoName, findings, fetchFn });
    }

    const summaryMd = buildPrComment({
      findings,
      version: seat.version,
      scope: gitDiff.files ? "changed" : "all",
      filesScanned: checkRes.files_scanned || 0,
      errorsCount
    });

    appendGithubFile(env.GITHUB_STEP_SUMMARY, summaryMd);

    const prNum = eventObj?.pull_request?.number;
    if (commentPr && prNum && env.GITHUB_REPOSITORY) {
      if (isForkPr) {
        console.log("Notice: fork PR detected; skipping PR comment write to keep token read-only.");
      } else if (env.GITHUB_TOKEN) {
        await upsertPrComment({
          apiUrl: env.GITHUB_API_URL || "https://api.github.com",
          repo: env.GITHUB_REPOSITORY,
          prNumber: prNum,
          token: env.GITHUB_TOKEN,
          body: summaryMd,
          fetchFn
        }).catch((e) => console.warn(`PR comment skipped: ${e.message}`));
      }
    }

    const outRel = normUri(path.relative(workspaceRoot, sarifOutPath) || path.basename(sarifOutPath));
    appendGithubFile(env.GITHUB_OUTPUT, `findings-count=${findings.length}`);
    appendGithubFile(env.GITHUB_OUTPUT, `errors-count=${errorsCount}`);
    appendGithubFile(env.GITHUB_OUTPUT, `sarif-file=${outRel}`);
    appendGithubFile(env.GITHUB_OUTPUT, `vigi-version=${seat.version}`);

    console.log(`Vigilance scan complete (vigi-seat ${seat.version}): ${findings.length} finding(s), ${errorsCount} error(s).`);
    if (failOnFindings && errorsCount > 0) exitAfterCleanup = 1;
    return { findings, errorsCount, sarif, sarifOutPath, version: seat.version, summaryMd };
  } finally {
    fs.rmSync(seatToolDir, { recursive: true, force: true });
    if (exitAfterCleanup && opts.exitOnFail !== false) process.exitCode = exitAfterCleanup;
  }
}

if (require.main === module) {
  runAction().catch((err) => {
    console.error(`Vigilance action error: ${err.message}`);
    process.exit(1);
  });
}

module.exports = {
  preflightCiLicense,
  readGitChangedFiles,
  queryBadgesBatch,
  postCiEvent,
  runSeatCheck,
  upsertPrComment,
  runAction
};
