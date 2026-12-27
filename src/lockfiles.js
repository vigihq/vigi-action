const LOCKFILE_MATCHERS = [
  { re: /(^|\/)package-lock\.json$/, kind: "package-lock" },
  { re: /(^|\/)pnpm-lock\.yaml$/, kind: "pnpm-lock" },
  { re: /(^|\/)yarn\.lock$/, kind: "yarn-lock" },
  { re: /(^|\/)bun\.lock$/, kind: "bun-lock" },
  { re: /(^|\/)poetry\.lock$/, kind: "poetry-lock" },
  { re: /(^|\/)uv\.lock$/, kind: "uv-lock" },
  { re: /(^|\/)requirements[^/]*\.txt$/, kind: "requirements" },
  { re: /(^|\/)go\.sum$/, kind: "go-sum" },
  { re: /(^|\/)Cargo\.lock$/, kind: "cargo-lock" },
  { re: /(^|\/)composer\.lock$/, kind: "composer-lock" },
  { re: /(^|\/)Gemfile\.lock$/, kind: "gemfile-lock" }
];

const OFFICIAL_REGISTRY_HOSTS = new Set([
  "registry.npmjs.org",
  "registry.yarnpkg.com",
  "pypi.org",
  "files.pythonhosted.org",
  "proxy.golang.org",
  "crates.io",
  "static.crates.io",
  "rubygems.org",
  "repo.packagist.org",
  "codeload.github.com"
]);

function classifyLockfile(relPath) {
  const norm = String(relPath || "").replace(/\\/g, "/");
  for (const m of LOCKFILE_MATCHERS) {
    if (m.re.test(norm)) return m.kind;
  }
  return null;
}

function stripJsonCommentsAndCommas(raw) {
  let out = "", inStr = false, esc = false, lineCmt = false, blkCmt = false;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i], nx = raw[i + 1];
    if (lineCmt) { if (ch === "\n") { lineCmt = false; out += ch; } continue; }
    if (blkCmt) { if (ch === "*" && nx === "/") { blkCmt = false; i++; } continue; }
    if (inStr) {
      out += ch;
      if (esc) esc = false;
      else if (ch === "\\") esc = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === "/" && nx === "/") { lineCmt = true; i++; continue; }
    if (ch === "/" && nx === "*") { blkCmt = true; i++; continue; }
    if (ch === '"') inStr = true;
    out += ch;
  }
  return out.replace(/,\s*([}\]])/g, "$1");
}

function pkgNameFromNpmKey(key) {
  const idx = key.lastIndexOf("node_modules/");
  return idx >= 0 ? key.slice(idx + "node_modules/".length) : key;
}

function parseNpmLock(text) {
  const out = [];
  let doc;
  try { doc = JSON.parse(text); } catch { return out; }
  if (doc.packages && typeof doc.packages === "object") {
    for (const [k, info] of Object.entries(doc.packages)) {
      if (!k || !info || typeof info !== "object") continue;
      const name = info.name || pkgNameFromNpmKey(k);
      if (name && info.version) out.push({ eco: "npm", name, version: String(info.version), source: info.resolved || "" });
    }
    return out;
  }
  function walkV1(deps) {
    if (!deps || typeof deps !== "object") return;
    for (const [name, info] of Object.entries(deps)) {
      if (!info || typeof info !== "object") continue;
      if (info.version) out.push({ eco: "npm", name, version: String(info.version), source: info.resolved || "" });
      walkV1(info.dependencies);
    }
  }
  walkV1(doc.dependencies);
  return out;
}

function parsePnpmLock(text) {
  const out = [];
  const lines = text.split(/\r?\n/);
  let inPkgSection = false;
  for (let i = 0; i < lines.length; i++) {
    const ln = lines[i];
    if (/^(packages|snapshots):\s*$/.test(ln)) { inPkgSection = true; continue; }
    if (/^[A-Za-z0-9_-]+:/.test(ln) && !/^\s/.test(ln)) { inPkgSection = false; continue; }
    if (!inPkgSection) continue;
    const m = /^\s{2}['"]?\/?(@[^/'"]+\/[^@'"]+?|[^@'"/\s]+)@([^('"\s:]+)/.exec(ln);
    if (m) {
      const src = /^https?:\/\/|^git\+/.test(m[2]) ? m[2] : "";
      out.push({ eco: "npm", name: m[1], version: src ? "" : m[2], source: src });
    }
  }
  return out;
}

function parseYarnLock(text) {
  const out = [];
  const blocks = text.split(/\r?\n\r?\n+/);
  for (const blk of blocks) {
    const first = blk.split(/\r?\n/).find((l) => l.trim() && !l.trim().startsWith("#"));
    if (!first || !first.trim().endsWith(":")) continue;
    const header = first.trim().replace(/^["']/, "").replace(/:$/, "");
    const verMatch = /\bversion[:\s]+"?([^"\s]+)"?/m.exec(blk);
    if (!verMatch) continue;
    const resMatch = /\bresolved[:\s]+"?([^"\s]+)"?/m.exec(blk);
    let name = header.split(",")[0].trim().replace(/^["']|["']$/g, "");
    const at = name.startsWith("@") ? name.indexOf("@", 1) : name.indexOf("@");
    if (at > 0) name = name.slice(0, at);
    if (name && verMatch[1]) out.push({ eco: "npm", name, version: verMatch[1], source: resMatch ? resMatch[1] : "" });
  }
  return out;
}

function parseBunLock(text) {
  const out = [];
  let doc;
  try { doc = JSON.parse(stripJsonCommentsAndCommas(text)); } catch { return out; }
  if (!doc.packages || typeof doc.packages !== "object") return out;
  for (const [key, entry] of Object.entries(doc.packages)) {
    const spec = Array.isArray(entry) ? entry[0] : "";
    if (typeof spec !== "string" || !spec.includes("@")) continue;
    const at = spec.lastIndexOf("@");
    const name = spec.slice(0, at) || key;
    const version = spec.slice(at + 1);
    if (name && version) out.push({ eco: "npm", name, version, source: "" });
  }
  return out;
}

function parseTomlPackageBlocks(text, eco) {
  const out = [];
  const lines = text.split(/\r?\n/);
  let cur = null;
  function flush() {
    if (cur && cur.name) out.push({ eco, name: cur.name, version: cur.version || "", source: cur.source || "" });
  }
  for (const ln of lines) {
    if (/^\[\[package\]\]\s*$/.test(ln)) { flush(); cur = {}; continue; }
    if (/^\[/.test(ln) && !/^\[\[package\]\]/.test(ln) && !/^\[package\./.test(ln)) { flush(); cur = null; continue; }
    if (!cur) continue;
    const inlineSrc = /^\s*source\s*=\s*\{[^}]*\b(git|url)\s*=\s*"([^"]+)"/.exec(ln);
    if (inlineSrc && !cur.source) {
      cur.source = inlineSrc[1] === "git" && !inlineSrc[2].startsWith("git+") ? `git+${inlineSrc[2]}` : inlineSrc[2];
      continue;
    }
    const kv = /^\s*([A-Za-z0-9_.-]+)\s*=\s*"([^"]*)"/.exec(ln);
    if (!kv) continue;
    if (kv[1] === "name") cur.name = kv[2];
    else if (kv[1] === "version") cur.version = kv[2];
    else if ((kv[1] === "source" || kv[1] === "url" || kv[1] === "git") && !cur.source) cur.source = kv[2];
  }
  flush();
  return out;
}

function parseRequirementsTxt(text) {
  const out = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\s+#.*$/, "").trim();
    if (!line || line.startsWith("#") || line.startsWith("-") || line.startsWith("--")) continue;
    const urlDirect = /^([A-Za-z0-9_.-]+)\s*@\s*(\S+)/.exec(line);
    if (urlDirect) {
      out.push({ eco: "pypi", name: urlDirect[1].toLowerCase(), version: "", source: urlDirect[2] });
      continue;
    }
    if (/^(git\+|https?:\/\/|ssh:\/\/)/.test(line)) {
      out.push({ eco: "pypi", name: line.slice(0, 80), version: "", source: line });
      continue;
    }
    const pin = /^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9.+_-]+)/.exec(line);
    if (pin) out.push({ eco: "pypi", name: pin[1].toLowerCase(), version: pin[2], source: "" });
  }
  return out;
}

function parseGoSum(text) {
  const out = [];
  const seen = new Set();
  for (const ln of text.split(/\r?\n/)) {
    const parts = ln.trim().split(/\s+/);
    if (parts.length < 3) continue;
    const mod = parts[0];
    const ver = parts[1].replace(/\/go\.mod$/, "");
    const key = `${mod}@${ver}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push({ eco: "go", name: mod, version: ver, source: "" });
    }
  }
  return out;
}

function parseComposerLock(text) {
  const out = [];
  let doc;
  try { doc = JSON.parse(text); } catch { return out; }
  for (const list of [doc.packages || [], doc["packages-dev"] || []]) {
    for (const p of list) {
      if (p && p.name && p.version) {
        out.push({ eco: "composer", name: p.name, version: String(p.version), source: p.dist?.url || p.source?.url || "" });
      }
    }
  }
  return out;
}

function parseGemfileLock(text) {
  const out = [];
  const lines = text.split(/\r?\n/);
  let inSpecs = false;
  let remoteSrc = "";
  for (const ln of lines) {
    if (/^GIT\b|^PATH\b|^GEM\b/.test(ln)) { inSpecs = false; remoteSrc = ""; continue; }
    const rem = /^\s{2}remote:\s+(\S+)/.exec(ln);
    if (rem) { remoteSrc = rem[1]; continue; }
    if (/^\s{2}specs:\s*$/.test(ln)) { inSpecs = true; continue; }
    if (inSpecs && /^\s{4}([A-Za-z0-9_.-]+)\s+\(([^)]+)\)/.test(ln)) {
      const m = /^\s{4}([A-Za-z0-9_.-]+)\s+\(([^)]+)\)/.exec(ln);
      out.push({ eco: "rubygems", name: m[1], version: m[2], source: remoteSrc });
    }
  }
  return out;
}

function parseLockfile(kind, content) {
  if (!content) return [];
  if (kind === "package-lock") return parseNpmLock(content);
  if (kind === "pnpm-lock") return parsePnpmLock(content);
  if (kind === "yarn-lock") return parseYarnLock(content);
  if (kind === "bun-lock") return parseBunLock(content);
  if (kind === "poetry-lock" || kind === "uv-lock") return parseTomlPackageBlocks(content, "pypi");
  if (kind === "requirements") return parseRequirementsTxt(content);
  if (kind === "go-sum") return parseGoSum(content);
  if (kind === "cargo-lock") return parseTomlPackageBlocks(content, "cargo");
  if (kind === "composer-lock") return parseComposerLock(content);
  if (kind === "gemfile-lock") return parseGemfileLock(content);
  return [];
}

function depKey(d) {
  return `${d.eco}:${d.name}@${d.version}|${d.source || ""}`;
}

function diffAddedDeps(kind, baseContent, headContent) {
  const baseKeys = new Set(parseLockfile(kind, baseContent || "").map(depKey));
  const added = [];
  const seen = new Set();
  for (const dep of parseLockfile(kind, headContent || "")) {
    const k = depKey(dep);
    if (!baseKeys.has(k) && !seen.has(k)) {
      seen.add(k);
      added.push(dep);
    }
  }
  return added;
}

function isRemoteRiskSource(source) {
  if (!source || typeof source !== "string") return null;
  const s = source.trim();
  if (/^(git\+|ssh:\/\/|git:\/\/)/.test(s)) {
    return { level: "warning", message: `Direct VCS dependency source (${s.slice(0, 100)}) bypasses standard registry verification.` };
  }
  if (/^http:\/\//.test(s)) {
    return { level: "error", message: `Cleartext HTTP dependency source (${s.slice(0, 100)}) permits in-transit tampering.` };
  }
  if (/^https:\/\//.test(s)) {
    try {
      const host = new URL(s).hostname.toLowerCase();
      if (!OFFICIAL_REGISTRY_HOSTS.has(host) && !host.endsWith(".yarnpkg.com")) {
        return { level: "warning", message: `Direct archive URL from third-party host ${host} requires review.` };
      }
    } catch {
      return { level: "warning", message: `Malformed dependency URL: ${s.slice(0, 100)}` };
    }
  }
  return null;
}

module.exports = {
  classifyLockfile,
  parseLockfile,
  diffAddedDeps,
  isRemoteRiskSource
};
