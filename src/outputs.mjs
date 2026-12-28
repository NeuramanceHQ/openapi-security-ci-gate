import { createHash } from 'node:crypto';
import { appendFileSync, writeFileSync } from 'node:fs';

export function buildSarif(findings) {
  const rulesMap = new Map();
  const results = [];
  for (const f of findings) {
    if (!rulesMap.has(f.id)) {
      rulesMap.set(f.id, {
        id: f.id,
        shortDescription: { text: f.id },
        fullDescription: { text: f.message },
        defaultConfiguration: { level: f.severity === 'warning' ? 'warning' : 'error' },
        properties: { tags: ['security', 'openapi', 'owasp-api', f.category] },
      });
    }
    results.push({
      ruleId: f.id,
      level: f.severity === 'warning' ? 'warning' : 'error',
      message: { text: f.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: f.file },
            region: { startLine: Math.max(1, Number(f.line) || 1) },
          },
        },
      ],
    });
  }
  return {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'Neuramance OpenAPI Security CI Gate',
            informationUri: 'https://verify.neuramance.com',
            version: '1.0.0',
            rules: [...rulesMap.values()],
          },
        },
        results,
      },
    ],
  };
}

export function computeReceiptSha256(core) {
  return createHash('sha256').update(JSON.stringify(core), 'utf-8').digest('hex');
}

export function buildMarkdownSummary(report) {
  const lines = [
    `## OpenAPI Security CI Gate — ${report.decision} (Score: ${report.score}/100, Grade ${report.grade})`,
    '',
    `- **Verdict Reason:** \`${report.reason}\``,
    `- **Specs Audited:** ${report.specs_scanned} | **HTTP Endpoints:** ${report.endpoints_audited}`,
    `- **Counts:** Poison=${report.counts.poison}, Secrets=${report.counts.secrets}, HighRisk=${report.counts.dangerousExec}, Contract=${report.counts.contractIssues}`,
    `- **Formal Wasm64 Kernel:** \`mcp_sec_kernel.wasm\` (${report.kernel.size_bytes} B, \`imports: 0\`, \`totality: total\`, SHA-256 \`${report.kernel.sha256.slice(0, 16)}...\`)`,
    `- **Receipt SHA-256:** \`${report.receipt_sha256}\``,
    '',
  ];
  if (report.findings.length > 0) {
    lines.push('| Rule | Severity | Location | Finding |');
    lines.push('| --- | --- | --- | --- |');
    for (const f of report.findings.slice(0, 30)) {
      lines.push(`| \`${f.id}\` | ${f.severity} | \`${f.file}:${f.line}\` | ${f.message} |`);
    }
    lines.push('');
  }
  lines.push('Want instant in-editor OpenAPI + MCP linting in VS Code / Cursor / Windsurf? Install **[Neuramance OpenAPI & MCP Guard](https://github.com/NeuramanceHQ/vscode-openapi-mcp-guard)**. Need continuous regulatory compliance receipts and verified MCP gateways? Visit **[verify.neuramance.com](https://verify.neuramance.com)**.');
  lines.push('');
  return lines.join('\n');
}

export function writeGitHubOutputs(report, sarifPath, reportPath) {
  const outFile = process.env.GITHUB_OUTPUT;
  if (outFile) {
    const pairs = {
      decision: report.decision,
      reason: report.reason,
      score: String(report.score),
      grade: report.grade,
      'specs-scanned': String(report.specs_scanned),
      'endpoints-audited': String(report.endpoints_audited),
      'findings-count': String(report.findings.length),
      'receipt-sha256': report.receipt_sha256,
      'sarif-path': sarifPath,
      'report-path': reportPath,
    };
    appendFileSync(outFile, Object.entries(pairs).map(([k, v]) => `${k}=${v}`).join('\n') + '\n', 'utf-8');
  }
  const summaryFile = process.env.GITHUB_STEP_SUMMARY;
  if (summaryFile) {
    appendFileSync(summaryFile, buildMarkdownSummary(report), 'utf-8');
  }
}

export function writeJsonFile(filePath, obj) {
  writeFileSync(filePath, JSON.stringify(obj, null, 2) + '\n', 'utf-8');
}
