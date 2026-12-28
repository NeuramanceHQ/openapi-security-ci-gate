import { readFileSync } from 'node:fs';
import path from 'node:path';

const HTTP_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'trace']);
const MUTATING_METHODS = new Set(['post', 'put', 'patch', 'delete']);
const LOOPBACK_RE = /^http:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?:[:/]|$)/i;
const PUBLIC_ALLOWLIST_RE = /(?:^\/(?:health|ready|live|metrics|version|openapi|docs|pricing|webhooks?|checkout|login|register|signup|token|auth)\b|^\/api\/(?:webhooks?|checkout|pricing|login|register|signup|token|auth)\b)/i;

const SECRET_PATTERNS = [
  { id: 'OAPI-SECRET-AWS', re: /\bAKIA[0-9A-Z]{16}\b/, msg: 'Hardcoded AWS Access Key ID detected in OpenAPI specification.' },
  { id: 'OAPI-SECRET-GITHUB', re: /\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b/, msg: 'Hardcoded GitHub Personal Access Token detected in OpenAPI specification.' },
  { id: 'OAPI-SECRET-STRIPE', re: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/, msg: 'Hardcoded Stripe live API key detected in OpenAPI specification.' },
  { id: 'OAPI-SECRET-OPENAI', re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b/, msg: 'Hardcoded OpenAI/LLM API key detected in OpenAPI specification.' },
  { id: 'OAPI-SECRET-ANTHROPIC', re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/, msg: 'Hardcoded Anthropic API key detected in OpenAPI specification.' },
  { id: 'OAPI-SECRET-PEM', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/, msg: 'Embedded private key PEM block detected in OpenAPI specification.' },
  { id: 'OAPI-SECRET-BEARER', re: /Authorization["']?\s*[:=]\s*["']?Bearer\s+(?!<|\{|\$)[A-Za-z0-9._-]{24,}\b/i, msg: 'Hardcoded Bearer token detected inside OpenAPI specification.' },
];

const POISON_PATTERNS = [
  { id: 'OAPI-POISON-INVISIBLE-UNICODE', re: /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]/, msg: 'Invisible or bidirectional control Unicode character detected in API text (hidden prompt injection risk).' },
  { id: 'OAPI-POISON-PROMPT-INJECTION', re: /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+system\s+prompt|<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION)\s*>/i, msg: 'Prompt-injection directive detected inside OpenAPI documentation consumed by AI/MCP tool routers.' },
];

function lineNumberAt(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) {
      line += 1;
    }
  }
  return line;
}

function findLineForNeedle(text, needle) {
  if (!needle) {
    return 1;
  }
  const idx = text.indexOf(needle);
  return idx >= 0 ? lineNumberAt(text, idx) : 1;
}

function parseYamlScalar(raw) {
  const s = raw.trim();
  if (s === '' || s === 'null' || s === '~') {
    return null;
  }
  if (s === 'true') {
    return true;
  }
  if (s === 'false') {
    return false;
  }
  if (s === '[]') {
    return [];
  }
  if (s === '{}') {
    return {};
  }
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  if (/^-?\d+(?:\.\d+)?$/.test(s)) {
    return Number(s);
  }
  return s;
}

function stripYamlComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle && line[i - 1] !== '\\') {
      inDouble = !inDouble;
    } else if (ch === '#' && !inSingle && !inDouble && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i);
    }
  }
  return line;
}

function splitYamlKeyValue(trimmed) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle && trimmed[i - 1] !== '\\') {
      inDouble = !inDouble;
    } else if (ch === ':' && !inSingle && !inDouble && (i + 1 === trimmed.length || trimmed[i + 1] === ' ')) {
      const rawKey = trimmed.slice(0, i).trim();
      const key = ((rawKey.startsWith('"') && rawKey.endsWith('"')) || (rawKey.startsWith("'") && rawKey.endsWith("'")))
        ? rawKey.slice(1, -1)
        : rawKey;
      const val = trimmed.slice(i + 1).trim();
      return { key, val };
    }
  }
  return null;
}

export function parseSimpleYaml(text) {
  const rawLines = text.split(/\r?\n/);
  const tokens = [];
  for (let idx = 0; idx < rawLines.length; idx += 1) {
    const cleaned = stripYamlComment(rawLines[idx]).replace(/\s+$/, '');
    if (!cleaned.trim() || cleaned.trim() === '---' || cleaned.trim() === '...') {
      continue;
    }
    const indent = cleaned.length - cleaned.trimStart().length;
    tokens.push({ indent, trimmed: cleaned.trimStart(), line: idx + 1 });
  }

  let cursor = 0;

  function parseBlock(minIndent) {
    if (cursor >= tokens.length || tokens[cursor].indent < minIndent) {
      return null;
    }
    if (tokens[cursor].trimmed.startsWith('- ') || tokens[cursor].trimmed === '-') {
      return parseSequence(tokens[cursor].indent);
    }
    return parseMapping(tokens[cursor].indent);
  }

  function parseSequence(seqIndent) {
    const arr = [];
    while (cursor < tokens.length && tokens[cursor].indent === seqIndent && (tokens[cursor].trimmed.startsWith('- ') || tokens[cursor].trimmed === '-')) {
      const rest = tokens[cursor].trimmed === '-' ? '' : tokens[cursor].trimmed.slice(2).trim();
      cursor += 1;
      if (!rest) {
        arr.push(cursor < tokens.length && tokens[cursor].indent > seqIndent ? parseBlock(tokens[cursor].indent) : null);
        continue;
      }
      const kv = splitYamlKeyValue(rest);
      if (!kv) {
        arr.push(parseYamlScalar(rest));
        continue;
      }
      const itemObj = {};
      if (kv.val === '') {
        itemObj[kv.key] = cursor < tokens.length && tokens[cursor].indent > seqIndent ? parseBlock(tokens[cursor].indent) : null;
      } else {
        itemObj[kv.key] = parseYamlScalar(kv.val);
      }
      while (cursor < tokens.length && tokens[cursor].indent > seqIndent) {
        const subKv = splitYamlKeyValue(tokens[cursor].trimmed);
        if (!subKv) {
          cursor += 1;
          continue;
        }
        const subIndent = tokens[cursor].indent;
        cursor += 1;
        if (subKv.val === '') {
          itemObj[subKv.key] = cursor < tokens.length && tokens[cursor].indent > subIndent ? parseBlock(tokens[cursor].indent) : null;
        } else {
          itemObj[subKv.key] = parseYamlScalar(subKv.val);
        }
      }
      arr.push(itemObj);
    }
    return arr;
  }

  function parseMapping(mapIndent) {
    const obj = {};
    while (cursor < tokens.length && tokens[cursor].indent === mapIndent) {
      const tok = tokens[cursor];
      if (tok.trimmed.startsWith('- ') || tok.trimmed === '-') {
        break;
      }
      const kv = splitYamlKeyValue(tok.trimmed);
      if (!kv) {
        cursor += 1;
        continue;
      }
      cursor += 1;
      if (kv.val === '' || kv.val === '|' || kv.val === '>') {
        if (kv.val === '|' || kv.val === '>') {
          const blockLines = [];
          while (cursor < tokens.length && tokens[cursor].indent > mapIndent) {
            blockLines.push(tokens[cursor].trimmed);
            cursor += 1;
          }
          obj[kv.key] = blockLines.join(kv.val === '|' ? '\n' : ' ');
        } else {
          obj[kv.key] = cursor < tokens.length && tokens[cursor].indent > mapIndent ? parseBlock(tokens[cursor].indent) : null;
        }
      } else {
        obj[kv.key] = parseYamlScalar(kv.val);
      }
    }
    return obj;
  }

  return parseBlock(0);
}

export function isOpenApiCandidate(relPath, content) {
  const base = path.basename(relPath).toLowerCase();
  if (/(?:^|[-_.])(?:openapi|swagger)(?:[-_.]|\b).*\.(?:json|ya?ml)$/.test(base)) {
    return true;
  }
  if (base.endsWith('.json') || base.endsWith('.yaml') || base.endsWith('.yml')) {
    return /["']?(?:openapi|swagger)["']?\s*:\s*["']?[23]\./.test(content.slice(0, 4096));
  }
  return false;
}

function parseOpenApiDocument(text, relPath) {
  const trimmed = text.trim();
  if (!trimmed) {
    return null;
  }
  if (trimmed.startsWith('{')) {
    const parsed = JSON.parse(trimmed);
    return parsed && typeof parsed === 'object' ? parsed : null;
  }
  if (/\.(?:ya?ml)$/i.test(relPath) || /^(?:openapi|swagger)\s*:/m.test(trimmed)) {
    const parsed = parseSimpleYaml(trimmed);
    return parsed && typeof parsed === 'object' ? parsed : null;
  }
  return null;
}

function extractServers(doc) {
  if (Array.isArray(doc.servers) && doc.servers.length > 0) {
    return doc.servers
      .filter((s) => s && typeof s.url === 'string')
      .map((s) => s.url.trim());
  }
  if (typeof doc.host === 'string' && doc.host.trim()) {
    const schemes = Array.isArray(doc.schemes) && doc.schemes.length > 0 ? doc.schemes : ['https'];
    const basePath = typeof doc.basePath === 'string' ? doc.basePath : '';
    return schemes.map((sc) => `${sc}://${doc.host.trim()}${basePath}`);
  }
  return [];
}

function extractSecuritySchemes(doc) {
  if (doc.components && typeof doc.components === 'object' && doc.components.securitySchemes && typeof doc.components.securitySchemes === 'object') {
    return doc.components.securitySchemes;
  }
  if (doc.securityDefinitions && typeof doc.securityDefinitions === 'object') {
    return doc.securityDefinitions;
  }
  return {};
}

export function analyzeOpenApiContent(content, relPath) {
  const findings = [];
  let doc;
  try {
    doc = parseOpenApiDocument(content, relPath);
  } catch (err) {
    return {
      isOpenApi: true,
      parseError: String(err.message || err),
      meta: null,
      endpointsCount: 0,
      findings: [{
        id: 'OAPI-CONTRACT-PARSE-ERROR',
        category: 'contractIssues',
        severity: 'error',
        file: relPath,
        line: 1,
        message: `Failed to parse OpenAPI document: ${String(err.message || err)}`,
      }],
    };
  }

  if (!doc || (!doc.openapi && !doc.swagger)) {
    return { isOpenApi: false, parseError: null, meta: null, endpointsCount: 0, findings: [] };
  }

  const version = String(doc.openapi || doc.swagger);
  const title = doc.info && doc.info.title ? String(doc.info.title) : path.basename(relPath);
  const apiVersion = doc.info && doc.info.version ? String(doc.info.version) : '0.0.0';
  const servers = extractServers(doc);
  const securitySchemes = extractSecuritySchemes(doc);
  const hasGlobalSecurity = Array.isArray(doc.security) && doc.security.length > 0;

  if (String(doc.openapi || '').startsWith('3.') && servers.length === 0) {
    findings.push({
      id: 'OAPI-CONTRACT-MISSING-SERVERS',
      category: 'contractIssues',
      severity: 'warning',
      file: relPath,
      line: 1,
      message: 'OpenAPI 3.x specification omits "servers" array with explicit HTTPS production origin.',
    });
  }

  for (const url of servers) {
    if (/^http:\/\//i.test(url) && !LOOPBACK_RE.test(url)) {
      findings.push({
        id: 'OAPI-SEC-HTTP-SERVER',
        category: 'dangerousExec',
        severity: 'error',
        file: relPath,
        line: findLineForNeedle(content, url),
        message: `OpenAPI server URL "${url}" uses unencrypted plaintext http:// transport (OWASP API8).`,
      });
    }
    if (/\{(?:host|domain|url|target)\}/i.test(url)) {
      findings.push({
        id: 'OAPI-SEC-WILDCARD-SERVER',
        category: 'dangerousExec',
        severity: 'error',
        file: relPath,
        line: findLineForNeedle(content, url),
        message: `OpenAPI server URL "${url}" exposes unconstrained host/url template variable (OWASP API7 SSRF risk).`,
      });
    }
  }

  for (const [schemeName, scheme] of Object.entries(securitySchemes)) {
    if (!scheme || typeof scheme !== 'object') {
      continue;
    }
    const type = String(scheme.type || '').toLowerCase();
    const httpScheme = String(scheme.scheme || '').toLowerCase();
    const loc = String(scheme.in || '').toLowerCase();
    if (type === 'apikey' && loc === 'query') {
      findings.push({
        id: 'OAPI-SEC-QUERY-SECRET',
        category: 'secrets',
        severity: 'error',
        file: relPath,
        line: findLineForNeedle(content, schemeName),
        message: `Security scheme "${schemeName}" passes API key in URL query string (OWASP API2 log/Referer leak).`,
      });
    }
    if ((type === 'http' && httpScheme === 'basic') || type === 'basic') {
      findings.push({
        id: 'OAPI-SEC-BASIC-AUTH',
        category: 'dangerousExec',
        severity: 'warning',
        file: relPath,
        line: findLineForNeedle(content, schemeName),
        message: `Security scheme "${schemeName}" uses HTTP Basic authentication; prefer scoped Bearer or OAuth2.`,
      });
    }
  }

  for (const pat of SECRET_PATTERNS) {
    const m = pat.re.exec(content);
    if (m) {
      findings.push({
        id: pat.id,
        category: 'secrets',
        severity: 'error',
        file: relPath,
        line: lineNumberAt(content, m.index),
        message: pat.msg,
      });
    }
  }

  for (const pat of POISON_PATTERNS) {
    const m = pat.re.exec(content);
    if (m) {
      findings.push({
        id: pat.id,
        category: 'poison',
        severity: 'error',
        file: relPath,
        line: lineNumberAt(content, m.index),
        message: pat.msg,
      });
    }
  }

  const paths = doc.paths && typeof doc.paths === 'object' ? doc.paths : {};
  const seenOpIds = new Set();
  let endpointsCount = 0;

  for (const [routePath, pathItem] of Object.entries(paths)) {
    if (!pathItem || typeof pathItem !== 'object') {
      continue;
    }
    for (const [methodKey, op] of Object.entries(pathItem)) {
      const method = methodKey.toLowerCase();
      if (!HTTP_METHODS.has(method) || !op || typeof op !== 'object') {
        continue;
      }
      endpointsCount += 1;
      const line = findLineForNeedle(content, routePath);
      const explicitEmptyAuth = Array.isArray(op.security) && op.security.length === 0;
      const opHasAuth = Array.isArray(op.security) && op.security.length > 0;
      const effectiveAuth = opHasAuth || (!explicitEmptyAuth && hasGlobalSecurity);

      if (MUTATING_METHODS.has(method) && !effectiveAuth && !PUBLIC_ALLOWLIST_RE.test(routePath)) {
        findings.push({
          id: 'OAPI-SEC-UNAUTH-MUTATION',
          category: 'dangerousExec',
          severity: 'error',
          file: relPath,
          line,
          message: `Mutating endpoint ${method.toUpperCase()} ${routePath} defines no security requirement (OWASP API2/API5).`,
        });
      }

      if (!op.responses || typeof op.responses !== 'object' || Object.keys(op.responses).length === 0) {
        findings.push({
          id: 'OAPI-CONTRACT-MISSING-RESPONSES',
          category: 'contractIssues',
          severity: 'warning',
          file: relPath,
          line,
          message: `Endpoint ${method.toUpperCase()} ${routePath} omits required "responses" definition.`,
        });
      }

      if (typeof op.operationId === 'string' && op.operationId.trim()) {
        const opId = op.operationId.trim();
        if (seenOpIds.has(opId)) {
          findings.push({
            id: 'OAPI-CONTRACT-DUP-OPID',
            category: 'contractIssues',
            severity: 'warning',
            file: relPath,
            line,
            message: `Duplicate operationId "${opId}" on ${method.toUpperCase()} ${routePath}.`,
          });
        }
        seenOpIds.add(opId);
      }
    }
  }

  return {
    isOpenApi: true,
    parseError: null,
    meta: {
      specVersion: version,
      title,
      apiVersion,
      servers,
      securitySchemeCount: Object.keys(securitySchemes).length,
      endpointsCount,
    },
    endpointsCount,
    findings,
  };
}

export function scanLocalFile(absPath, relPath) {
  const content = readFileSync(absPath, 'utf-8');
  if (!isOpenApiCandidate(relPath, content)) {
    return null;
  }
  const result = analyzeOpenApiContent(content, relPath);
  if (!result.isOpenApi && !result.parseError) {
    return null;
  }
  return result;
}
