import { readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

import { analyzeOpenApiContent, scanLocalFile } from './analyzer.mjs';
import { buildSarif, computeReceiptSha256, writeGitHubOutputs, writeJsonFile } from './outputs.mjs';
import { FormalPolicyWasmKernel } from './wasm_kernel.mjs';

const SKIP_DIRS = new Set(['.git', 'node_modules', 'dist', 'build', 'target', '.next', '.venv', 'venv', '__pycache__']);
const ALLOWED_EXTS = new Set(['.json', '.yaml', '.yml']);

function parseBool(raw, fallback) {
  if (raw === undefined || raw === null || raw === '') {
    return fallback;
  }
  return String(raw).trim().toLowerCase() !== 'false';
}

function parseIntBounded(raw, fallback, lo, hi) {
  if (raw === undefined || raw === null || raw === '') {
    return fallback;
  }
  const n = Number.parseInt(String(raw).trim(), 10);
  if (Number.isNaN(n)) {
    return fallback;
  }
  return Math.max(lo, Math.min(hi, n));
}

function parseUrlList(raw) {
  if (!raw) {
    return [];
  }
  if (Array.isArray(raw)) {
    return raw.map((u) => String(u).trim()).filter(Boolean);
  }
  return String(raw)
    .split(/[\r\n,]+/)
    .map((u) => u.trim())
    .filter(Boolean);
}

function collectCandidates(targetPath, excludeAbs) {
  if (!targetPath) {
    return [];
  }
  const rootAbs = path.resolve(targetPath);
  const st = statSync(rootAbs);
  const files = [];

  function consider(absFile, baseRoot) {
    if (excludeAbs.has(absFile)) {
      return;
    }
    const ext = path.extname(absFile).toLowerCase();
    if (!ALLOWED_EXTS.has(ext)) {
      return;
    }
    const rel = path.relative(baseRoot, absFile).split(path.sep).join('/') || path.basename(absFile);
    files.push({ abs: absFile, rel });
  }

  if (st.isFile()) {
    consider(rootAbs, path.dirname(rootAbs));
    return files;
  }

  function walk(dir) {
    const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of entries) {
      if (ent.isDirectory()) {
        if (!SKIP_DIRS.has(ent.name)) {
          walk(path.join(dir, ent.name));
        }
      } else if (ent.isFile()) {
        consider(path.join(dir, ent.name), rootAbs);
      }
    }
  }

  walk(rootAbs);
  return files;
}

export async function fetchRemoteSpec(rawUrl, timeoutMs = 10000) {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`Unsupported URL protocol: ${parsed.protocol}`);
  }
  const boundedTimeout = Math.min(Math.max(Number(timeoutMs) || 10000, 1000), 30000);
  const resp = await fetch(parsed.toString(), {
    method: 'GET',
    headers: {
      Accept: 'application/json, application/yaml, text/plain;q=0.9',
      'User-Agent': 'NeuramanceOpenApiGate/1.0',
    },
    signal: AbortSignal.timeout(boundedTimeout),
  });
  const bodyText = await resp.text();
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status} fetching ${parsed.toString()}`);
  }
  return {
    url: parsed.toString(),
    status: resp.status,
    contentType: resp.headers.get('content-type') || '',
    acao: resp.headers.get('access-control-allow-origin') || '',
    bodyText,
  };
}

export async function runAudit(opts = {}) {
  const targetPath = opts.path !== undefined ? opts.path : (process.env.INPUT_PATH ?? '.');
  const remoteUrls = parseUrlList(opts.urls !== undefined ? opts.urls : process.env.INPUT_URLS);
  const limits = {
    maxPoison: parseIntBounded(opts.maxPoison ?? process.env['INPUT_MAX-POISON'], 0, 0, 1000),
    maxSecrets: parseIntBounded(opts.maxSecrets ?? process.env['INPUT_MAX-SECRETS'], 0, 0, 1000),
    maxDangerousExec: parseIntBounded(opts.maxDangerousExec ?? process.env['INPUT_MAX-DANGEROUS-EXEC'], 0, 0, 1000),
    maxContractIssues: parseIntBounded(opts.maxContractIssues ?? process.env['INPUT_MAX-CONTRACT-ISSUES'], 5, 0, 1000),
  };
  const sarifOut = opts.sarifOut !== undefined ? opts.sarifOut : (process.env['INPUT_SARIF-OUT'] ?? 'openapi-security-audit.sarif');
  const reportOut = opts.reportOut !== undefined ? opts.reportOut : (process.env['INPUT_REPORT-OUT'] ?? 'openapi-security-audit.json');
  const failOnPolicy = parseBool(opts.failOnPolicy ?? process.env['INPUT_FAIL-ON-POLICY'], true);

  const excludeAbs = new Set([sarifOut, reportOut].filter(Boolean).map((p) => path.resolve(p)));
  const candidates = collectCandidates(targetPath, excludeAbs);

  let specsScanned = 0;
  let endpointsAudited = 0;
  const specs = [];
  const findings = [];

  for (const { abs, rel } of candidates) {
    const res = scanLocalFile(abs, rel);
    if (!res) {
      continue;
    }
    specsScanned += 1;
    endpointsAudited += res.endpointsCount;
    specs.push({ source: rel, meta: res.meta, findings_count: res.findings.length });
    findings.push(...res.findings);
  }

  for (const rawUrl of remoteUrls) {
    const fetched = await fetchRemoteSpec(rawUrl, opts.timeoutMs);
    const res = analyzeOpenApiContent(fetched.bodyText, fetched.url);
    specsScanned += 1;
    endpointsAudited += res.endpointsCount;
    specs.push({
      source: fetched.url,
      http_status: fetched.status,
      content_type: fetched.contentType,
      acao: fetched.acao,
      meta: res.meta,
      findings_count: res.findings.length,
    });
    findings.push(...res.findings);
  }

  const counts = {
    poison: findings.filter((f) => f.category === 'poison').length,
    secrets: findings.filter((f) => f.category === 'secrets').length,
    dangerousExec: findings.filter((f) => f.category === 'dangerousExec').length,
    contractIssues: findings.filter((f) => f.category === 'contractIssues').length,
  };

  const kernel = new FormalPolicyWasmKernel();
  const pagesBefore = kernel.memoryPages();
  const verdict = kernel.evaluate(counts, limits);
  const pagesAfter = kernel.memoryPages();

  const receiptCore = {
    kernel_sha256: kernel.sha256,
    limits,
    counts,
    decision: verdict.decision,
    reason: verdict.reason,
    score: verdict.score,
    findings: findings.map((f) => ({ id: f.id, file: f.file, line: f.line })),
  };
  const receiptSha256 = computeReceiptSha256(receiptCore);

  const report = {
    ok: true,
    decision: verdict.decision,
    reason: verdict.reason,
    score: verdict.score,
    grade: verdict.grade,
    specs_scanned: specsScanned,
    endpoints_audited: endpointsAudited,
    counts,
    limits,
    kernel: {
      file: 'wasm/mcp_sec_kernel.wasm',
      size_bytes: kernel.sizeBytes,
      sha256: kernel.sha256,
      imports: 0,
      idrc_section_bytes: kernel.idrcSectionBytes,
      memory_pages_before: pagesBefore,
      memory_pages_after: pagesAfter,
      proof_erased: verdict.proof_erased,
      totality: verdict.totality,
    },
    receipt_sha256: receiptSha256,
    specs,
    findings,
  };

  if (sarifOut) {
    writeJsonFile(sarifOut, buildSarif(findings));
  }
  if (reportOut) {
    writeJsonFile(reportOut, report);
  }
  writeGitHubOutputs(report, sarifOut || '', reportOut || '');

  return { report, failOnPolicy };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  runAudit()
    .then(({ report, failOnPolicy }) => {
      console.log(JSON.stringify({
        ok: report.ok,
        decision: report.decision,
        reason: report.reason,
        score: report.score,
        grade: report.grade,
        specs_scanned: report.specs_scanned,
        endpoints_audited: report.endpoints_audited,
        findings_count: report.findings.length,
        receipt_sha256: report.receipt_sha256,
        kernel_pages: `${report.kernel.memory_pages_before}->${report.kernel.memory_pages_after}`,
      }, null, 2));
      if (failOnPolicy && report.decision === 'FAIL') {
        process.exit(1);
      }
    })
    .catch((err) => {
      console.error(JSON.stringify({ ok: false, error: err instanceof Error ? err.message : String(err) }));
      process.exit(1);
    });
}
