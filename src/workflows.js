const HEX_SHA_RE = /^[0-9a-f]{40}([0-9a-f]{24})?$/i;

function isWorkflowFile(relPath) {
  const norm = String(relPath || "").replace(/\\/g, "/");
  return /(^|\/)\.github\/workflows\/[^/]+\.(yml|yaml)$/i.test(norm);
}

function extractUsesEntries(content) {
  const entries = [];
  const lines = String(content || "").split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const m = /^\s*(?:-\s*)?uses:\s*(.+)$/.exec(raw);
    if (!m) continue;
    const val = m[1].replace(/\s+#.*$/, "").trim().replace(/^["']|["']$/g, "");
    if (!val || val.startsWith("./") || val.startsWith("../") || val.startsWith("${{")) continue;
    entries.push({ ref: val, line: i + 1 });
  }
  return entries;
}

function collectAddedLines(baseContent, headContent) {
  const baseSet = new Set(String(baseContent || "").split(/\r?\n/).map((l) => l.trim()));
  const headLines = String(headContent || "").split(/\r?\n/);
  const added = [];
  for (let i = 0; i < headLines.length; i++) {
    if (!baseSet.has(headLines[i].trim())) added.push({ text: headLines[i], line: i + 1 });
  }
  return added;
}

function auditWorkflow(relPath, baseContent, headContent, { diffOnly = false } = {}) {
  const findings = [];
  const normPath = String(relPath || "").replace(/\\/g, "/");
  const head = String(headContent || "");
  const baseUses = new Set(diffOnly && baseContent ? extractUsesEntries(baseContent).map((e) => e.ref) : []);

  // 1. Check uses: pinning on newly added/modified refs (or all refs if full scan)
  for (const entry of extractUsesEntries(head)) {
    if (diffOnly && baseContent && baseUses.has(entry.ref)) continue;
    if (entry.ref.startsWith("docker://")) {
      if (!/@sha256:[0-9a-f]{64}$/i.test(entry.ref)) {
        findings.push({
          ruleId: "VIGI-WF-UNPINNED",
          level: "warning",
          file: normPath,
          line: entry.line,
          message: `Docker workflow reference ${entry.ref} is not pinned to an immutable @sha256 digest.`
        });
      }
      continue;
    }
    const at = entry.ref.lastIndexOf("@");
    const ver = at > 0 ? entry.ref.slice(at + 1) : "";
    if (!ver || !HEX_SHA_RE.test(ver)) {
      findings.push({
        ruleId: "VIGI-WF-UNPINNED",
        level: "warning",
        file: normPath,
        line: entry.line,
        message: `Workflow action ${entry.ref} uses a mutable ref instead of a 40-character commit SHA pin.`
      });
    }
  }

  // 2. Check unsafe pull_request_target + PR head checkout in workflow (block, inline array, object)
  const lines = head.split(/\r?\n/);
  const prtIdx = lines.findIndex((l) => {
    const noCmt = l.replace(/#.*$/, "");
    return /^\s*(?:-\s*)?pull_request_target\b/i.test(noCmt) || /^\s*on\s*:\s*.*\bpull_request_target\b/i.test(noCmt);
  });
  const headRefIdx = lines.findIndex((l) => /github\.event\.pull_request\.head\.(sha|ref)/.test(l));
  if (prtIdx >= 0 && headRefIdx >= 0) {
    findings.push({
      ruleId: "VIGI-WF-PRT",
      level: "error",
      file: normPath,
      line: headRefIdx + 1,
      message: "Workflow uses pull_request_target alongside PR head checkout, which allows untrusted PR code to access workflow secrets."
    });
  }

  // 3. Check newly added curl/wget/irm pipe-to-shell commands in workflow run blocks
  const inspectLines = diffOnly && baseContent
    ? collectAddedLines(baseContent, head)
    : lines.map((text, idx) => ({ text, line: idx + 1 }));
  for (const ln of inspectLines) {
    if (/(curl|wget)\b[^#\n]*\|\s*(sudo\s+)?(sh|bash|zsh|dash)\b/i.test(ln.text) ||
        /\b(irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^#\n]*\|\s*(iex|Invoke-Expression)\b/i.test(ln.text)) {
      findings.push({
        ruleId: "VIGI-WF-PIPE-EXEC",
        level: "error",
        file: normPath,
        line: ln.line,
        message: "Workflow executes unverified remote script directly from shell pipe."
      });
    }
  }

  return findings;
}

module.exports = {
  isWorkflowFile,
  extractUsesEntries,
  auditWorkflow
};
