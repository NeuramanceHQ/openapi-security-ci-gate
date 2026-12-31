# OpenAPI & Swagger Security CI Gate (Formal Wasm64 + SARIF 2.1.0)

Zero-dependency GitHub Action and CLI security gate for **OpenAPI 3.0 / 3.1** and **Swagger 2.0** specifications (JSON & YAML) plus live remote HTTPS `/openapi.json` endpoints.

Policy verdicts (`PASS` / `FAIL`, 0–100 score, A–F grade) are computed deterministically by a bundled freestanding **0-import zero-GMP `0BSD` Wasm64** formal proof kernel (`wasm/mcp_sec_kernel.wasm`, `59,635 B`) compiled from `%default total` Idris 2 via `idris-llvm f78178b2`.

## Security Checks (OWASP API Security Top 10 & AI/MCP Tool Safety)

- **Transport & SSRF (`OAPI-SEC-HTTP-SERVER`, `OAPI-SEC-WILDCARD-SERVER`):** Flags unencrypted non-loopback `http://` servers and unconstrained `{host}`/`{url}` server template variables.
- **Auth & Secret Hygiene (`OAPI-SEC-QUERY-SECRET`, `OAPI-SEC-BASIC-AUTH`, `OAPI-SEC-UNAUTH-MUTATION`, `OAPI-SECRET-*`):** Flags API keys passed in query strings, HTTP Basic auth schemes, unauthenticated `POST`/`PUT`/`PATCH`/`DELETE` routes, and hardcoded credentials embedded in specs/examples.
- **AI/MCP Prompt Injection (`OAPI-POISON-*`):** Flags hidden zero-width Unicode characters and prompt-injection payloads inside `summary`/`description` fields consumed by OpenAPI-to-MCP or LLM tool routers.
- **Contract Integrity (`OAPI-CONTRACT-*`):** Flags parse errors, missing `responses`, missing `servers` in OpenAPI 3.x, and duplicate `operationId` values.
- **GitHub Code Scanning Native:** Emits valid **SARIF 2.1.0**, deterministic SHA-256 attestation receipts, and rich GitHub Job Summaries.

## Quickstart Workflow

```yaml
name: OpenAPI Security CI Gate
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  openapi-security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: NeuramanceHQ/openapi-security-ci-gate@v1
        id: gate
        with:
          path: '.'
          sarif-out: openapi-security-audit.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: ${{ steps.gate.outputs.sarif-path }}
```

## Live Remote OpenAPI Auditing

```yaml
- uses: NeuramanceHQ/openapi-security-ci-gate@v1
  with:
    path: ''
    urls: |
      https://verify.neuramance.com/openapi.json
      https://filingpulse.neuramance.com/openapi.json
```

## Companion Tools & Instant Pass

- **IDE Live Linter & Endpoint Preview:** [Neuramance OpenAPI & MCP Guard for VS Code / Cursor / Windsurf](https://github.com/NeuramanceHQ/vscode-openapi-mcp-guard)
- **$19 30-Day Instant All-Access Pass (Stripe — one-time, zero auto-renewal, unlocks all 9 APIs/MCP & 14 OpenVSX extensions):** [verify.neuramance.com/go/pass](https://verify.neuramance.com/go/pass) ([Whop](https://verify.neuramance.com/go/all-access))
- **Continuous Compliance Receipts & Verified MCP Gateways:** [verify.neuramance.com](https://verify.neuramance.com)

## Managed Cloud API (Pay-Per-Event, Zero Setup)

Need a hosted REST/MCP API without setting up CI runners? Run this exact `0`-import Idris 2 Wasm64 OpenAPI OWASP API Top 10 auditor on demand (`$0.004`/audit, SARIF 2.1.0 + SHA-256 receipts) via **[Neuramance Security/ADA Wasm64 API on Apify](https://apify.com/neuramance/domain-rdap-dns-whois-mcp)** (`mode: "openapi_security_audit"`).
