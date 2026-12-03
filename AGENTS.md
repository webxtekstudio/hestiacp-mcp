# HestiaCP MCP - AI Agent Instructions

> **PUBLIC REPOSITORY WARNING (CRITICAL):**
> This repository is **100% public** under the MIT license (`@webxtekstudio/hestiacp-mcp`).
> **NEVER** commit real server IP addresses, personal domains, real usernames, private company/client names, or credentials anywhere in code, tests, docs, comments, or commit messages. Always use generic documentation examples (`example.com`, `192.0.2.10`, `admin`, `user1`).

---

## 1. Repository Overview & Default Language

- **Default Language:** English for all source code, tests, documentation, comments, and commit messages.
- **Purpose:** Clean-room TypeScript MCP (Model Context Protocol) server (`Node >= 22`, ESM) for HestiaCP and Linux host administration over `stdio` or optional Streamable HTTP, connecting outbound via OpenSSH (`execFile`, `shell: false`) or the HestiaCP REST API.

---

## 2. Directory Map

| Path | Description |
|---|---|
| [`src/`](./src/) | Modular TypeScript source (`config/`, `catalog/`, `transport/`, `security/`, `platform/`, `advisor/`, `tools/`, `resources/`, `prompts/`, `protocol/`, `ui/`, `cli/`, `server.ts`, `index.ts`) |
| [`scripts/`](./scripts/) | Maintenance and verification scripts (`generate-catalog.ts`, `check-catalog-drift.ts`, `sync-knowledge.ts`, `run-platform-compat.mjs`) |
| [`knowledge/`](./knowledge/) | 16 bundled HestiaCP operational guides + `manifest.json`, synced from `hestiacp-toolkit/AI/knowledge/` |
| [`docs/`](./docs/) | Modular manuals (`tools-reference.md`, `security-and-sudoers.md`, `platform-compatibility.md`, `multi-server-and-overlays.md`) and SVG assets (`docs/assets/`) |
| [`examples/`](./examples/) | Generic client configs, `servers.example.json`, `sudoers.hestiacp-mcp.example`, overlay, and systemd examples |
| [`tests/`](./tests/) | Vitest unit, security, transport, protocol, advisor, and platform-compatibility suites |
| [`.github/workflows/`](./.github/workflows/) | `ci.yml`, `platform-compat.yml`, and tag-triggered OIDC `release.yml` |

---

## 3. Security & Architecture Rules

1. **Fail-Closed Defaults:**
   - Keep `HESTIACP_ALLOW_WRITE`, `HESTIACP_ALLOW_DESTRUCTIVE`, `HESTIACP_ALLOW_SYSTEM`, `HESTIACP_ALLOW_UNVERIFIED_VERSION`, `HESTIACP_ALLOW_INSECURE_HTTP`, and `HESTIACP_HTTP_ENABLED` defaulting to `false`.
   - Never expose blocked internal auth/arbitrary-execution `v-*` commands or weaken 2-step confirmation / Elicitation gates.
2. **Zero Shell Interpolation:**
   - Outbound SSH calls must use `execFile('ssh', ..., { shell: false })` with strict POSIX single-quoting and validated `PlatformProfile` binary and `binDir` paths.
3. **Literal Sudoers Only (`sudo >= 1.9.9` and `sudo-rs`):**
   - Never introduce wildcard (`*`) argument rules on privileged commands in generated or example sudoers policies.
4. **Output Hygiene & Untrusted Framing:**
   - Force `json` output on secret-bearing `v-list-*` reads, preserve MD5 mailbox hash and SSL private-key redaction across all read surfaces, and retain `[UNTRUSTED DATA]` framing on remote/log outputs.
5. **Sandboxed `ui://` MCP Apps:**
   - Maintain empty CSP allowlists, inline `<meta http-equiv="Content-Security-Policy">`, and zero `innerHTML` in `src/ui/`.
6. **Private Host Overlays Stay External:**
   - Custom host scripts, private status files, and environment-specific operational guides must attach externally at runtime via `HESTIACP_OVERLAY_DIR`, never inside this public npm package.

---

## 4. Verification, Sync & Release Hygiene

1. **Pre-Commit Checks:**
   - Run `npm run typecheck`, `npm run lint`, `npm test`, `npm run build`, and `npm run check:knowledge` before committing.
2. **Upstream Catalog & Knowledge Sync:**
   - Check upstream HestiaCP CLI changes with `npm run check:catalog -- --hestia-root <path>` (and run `npm run generate:catalog` if `bin/v-*` scripts or flags changed).
   - Keep `knowledge/*.md` synchronized from upstream `hestiacp-toolkit/AI/knowledge/` via `npm run sync:knowledge` rather than hand-editing synced guides.
3. **Release Synchronization:**
   - Keep versions aligned across `package.json`, `package-lock.json`, `server.json`, and `CHANGELOG.md`. Pushing a signed `v*.*.*` tag triggers `.github/workflows/release.yml` (npm OIDC, GHCR, GitHub Release, Official MCP Registry).
4. **Diagram Guardrail (`docs/assets/*.svg`):**
   - Leave `architecture-flow.svg` and `security-flow.svg` untouched during routine fixes; only update counts or labels when a release changes tool counts, transports, or security layers, and keep pure vector SVG (zero `<script>`, `<foreignObject>`, or external URLs) so GitHub renders them safely.
5. **Privacy Check Before Every Commit:**
   - Inspect `git diff` to ensure zero private IPs, real domains, usernames, or credentials are introduced.
