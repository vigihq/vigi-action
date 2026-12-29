const SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-2.1.0-rtm.5.json";

const RULES = {
  "VIGI-PKG-MALWARE": {
    id: "VIGI-PKG-MALWARE",
    name: "ConfirmedMalwarePackage",
    shortDescription: { text: "Confirmed malicious package detected by Vigilance" },
    helpUri: "https://vigihq.com/attacks"
  },
  "VIGI-PKG-HELD": {
    id: "VIGI-PKG-HELD",
    name: "HeldPackagePowerGain",
    shortDescription: { text: "Package update held due to newly gained dangerous capabilities" },
    helpUri: "https://vigihq.com/attacks"
  },
  "VIGI-PKG-OVERRIDDEN": {
    id: "VIGI-PKG-OVERRIDDEN",
    name: "OverriddenPackageVerdict",
    shortDescription: { text: "Flagged package allowed by company version override in app.vigihq.com" },
    helpUri: "https://vigihq.com/github-action"
  },
  "VIGI-LOCK-REMOTE": {
    id: "VIGI-LOCK-REMOTE",
    name: "RemoteLockfileSource",
    shortDescription: { text: "Lockfile dependency resolves outside standard package registries" },
    helpUri: "https://vigihq.com/github-action"
  },
  "VIGI-WF-UNPINNED": {
    id: "VIGI-WF-UNPINNED",
    name: "UnpinnedWorkflowAction",
    shortDescription: { text: "GitHub workflow action uses mutable ref instead of commit SHA" },
    helpUri: "https://vigihq.com/github-action"
  },
  "VIGI-WF-PRT": {
    id: "VIGI-WF-PRT",
    name: "UnsafePullRequestTarget",
    shortDescription: { text: "Workflow pairs pull_request_target with untrusted PR head checkout" },
    helpUri: "https://vigihq.com/github-action"
  },
  "VIGI-WF-PIPE-EXEC": {
    id: "VIGI-WF-PIPE-EXEC",
    name: "WorkflowRemotePipeExec",
    shortDescription: { text: "Workflow runs remote downloaded script directly in shell pipe" },
    helpUri: "https://vigihq.com/github-action"
  },
  "VIGI-REPO-CHECK": {
    id: "VIGI-REPO-CHECK",
    name: "RepositorySecurityRisk",
    shortDescription: { text: "Risky autorun, install script, or hidden agent instruction detected by Vigilance" },
    helpUri: "https://vigihq.com/github-action"
  }
};

function normUri(p) {
  const clean = String(p || ".")
    .replace(/\\/g, "/")
    .replace(/^\/+/, "")
    .replace(/^\.\//, "");
  return clean || ".";
}

function buildSarif(findings, toolVersion = "2.6.1") {
  const usedRules = new Map();
  const results = [];

  for (const f of findings) {
    const ruleId = RULES[f.ruleId] ? f.ruleId : "VIGI-REPO-CHECK";
    if (!usedRules.has(ruleId)) usedRules.set(ruleId, RULES[ruleId]);
    const level = (f.level === "error" || f.level === "warning" || f.level === "note") ? f.level : "warning";
    const startLine = Number.isInteger(f.line) && f.line >= 1 ? f.line : 1;

    results.push({
      ruleId,
      level,
      message: { text: String(f.message || "Vigilance flagged a security finding.") },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: normUri(f.file),
              uriBaseId: "%SRCROOT%"
            },
            region: {
              startLine
            }
          }
        }
      ]
    });
  }

  return {
    $schema: SARIF_SCHEMA,
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Vigilance",
            organization: "Phended Security Inc.",
            informationUri: "https://vigihq.com/github-action",
            semanticVersion: String(toolVersion || "2.6.1"),
            rules: Array.from(usedRules.values())
          }
        },
        results
      }
    ]
  };
}

function buildPrComment({ findings, version, scope, filesScanned, errorsCount }) {
  const marker = "<!-- vigilance-pr-summary -->";
  const statusLine = errorsCount > 0
    ? `Found **${errorsCount}** blocking issue(s) and **${findings.length - errorsCount}** advisory item(s)`
    : findings.length > 0
      ? `Found **${findings.length}** advisory item(s) with zero blocking errors`
      : "No risky dependencies, unpinned workflow refs, or autorun issues detected";

  const lines = [
    marker,
    "### Vigilance Supply-Chain Scan",
    "",
    `${statusLine} using verified \`Vigilance ${version}\` (scope: \`${scope}\`, repository files scanned: \`${filesScanned}\`).`,
    ""
  ];

  if (findings.length > 0) {
    lines.push("| Severity | Rule | Location | Details |", "|---|---|---|---|");
    const shown = findings.slice(0, 25);
    const escCell = (s) => String(s || "").replace(/[|`\\[\]<>]/g, "\\$&").replace(/\r?\n/g, " ");
    for (const f of shown) {
      const sev = f.level === "error" ? "High" : f.level === "note" ? "Info" : "Medium";
      const loc = `\`${escCell(normUri(f.file))}:${f.line || 1}\``;
      const msg = escCell(f.message).slice(0, 180);
      lines.push(`| ${sev} | \`${escCell(f.ruleId)}\` | ${loc} | ${msg} |`);
    }
    if (findings.length > shown.length) {
      lines.push("", `_Showing first ${shown.length} of ${findings.length} findings. See the Security tab for complete SARIF results._`);
    }
    lines.push("");
  }

  lines.push("Powered by [Vigilance](https://vigihq.com/github-action) from **Phended Security Inc.** · [View recent advisories](https://vigihq.com/attacks)");
  return lines.join("\n");
}

module.exports = {
  SARIF_SCHEMA,
  RULES,
  normUri,
  buildSarif,
  buildPrComment
};
