# Security Policy

## Threat Model & Design Principles

`hestiacp-mcp` is designed to mediate administrative access to HestiaCP servers from MCP clients without exposing unrestricted shell execution or secret material.

### 1. Fail-Closed Execution Policy

- **Read-only by default:** All mutating risk classes (`write`, `destructive`, `system`) are denied unless explicitly enabled on the target policy (`HESTIACP_ALLOW_WRITE`, `HESTIACP_ALLOW_DESTRUCTIVE`, `HESTIACP_ALLOW_SYSTEM`).
- **Risk-isolated surfaces:** Default registration exposes only the 17 curated read tools and 4 read/catalog meta-tools. Opt-in mutation tools (`hestia_run_write`, `hestia_run_destructive`, `hestia_run_system`, and 14 curated mutation tools) are registered only when their corresponding risk flag is enabled, and the executor re-checks `expectedRisk` on every call.
- **Human-in-the-loop confirmation (`destructive` / `system`):** High-risk operations require MCP form elicitation approval with single-use HMAC-sealed `requestState` bound to the exact target, command, risk, and validated arguments. Clients without elicitation support are denied (`ELICITATION_REQUIRED`) unless `HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM=true`, which enforces a 2-step single-use HMAC `confirmationToken` (5-minute TTL, bounded pending capacity).
- **Unconditional blocklist:** Commands that execute arbitrary binaries (`v-run-cli-cmd`), verify or probe credentials/hashes (`v-check-api-key`, `v-check-access-key`, `v-check-user-password`, `v-check-mail-account-hash`, `v-check-user-2fa`, `v-get-user-salt`, `v-check-user-hash`, `v-generate-password-hash`), manipulate internal temp files (`v-make-tmp-file`), or install unverified panel code (`v-update-sys-hestia-git`, `v-add-sys-dependencies`) are permanently blocked (`BLOCKED_COMMAND`).

### 2. Command & Argument Hardening

- **Catalog-bound dispatch:** Every executed command must exist in the 526-command catalog verified against HestiaCP `1.10.10`.
- **No shell interpolation:**
  - API transport issues direct `POST <apiUrl>/api/` requests via `fetch` with `redirect: 'error'` and an `AbortController` timeout.
  - SSH transport spawns `ssh` via `execFile` with `shell: false`, `--` option termination, `BatchMode=yes`, `StrictHostKeyChecking=yes` (default), optional `known_hosts` pinning, and POSIX single-quoted arguments.
  - Remote binary paths must match `^/usr/local/hestia/bin/v-[a-z0-9-]+$`.
- **Argument type validation:** All arguments pass strict Zod schemas rejecting NUL bytes, control characters (`\x00-\x1f`, `\x7f`), newlines, leading `-` flag injection, path traversal (`..`), and non-canonical IPv4 formats (octal/hex/shortened/integer forms).
- **Prototype-pollution safe JSON parsing:** Parsed JSON responses reject `__proto__`, `constructor`, and `prototype` keys.

### 3. Transport & Credential Hygiene

- **TLS by default for API:** `HESTIACP_API_URL` requires `https://`. Plain `http://` is permitted only if `HESTIACP_ALLOW_INSECURE_HTTP=true` and the target host is loopback (`127.0.0.1`, `localhost`, `::1`).
- **Output bounding:** Transport responses are capped at `HESTIACP_MAX_OUTPUT_BYTES` (default 1 MiB) and marked `truncated: true` if exceeded.
- **Secret redaction:** `accessKey`, `secretKey`, secret-typed arguments, PEM private key blocks, `Bearer` tokens, `Authorization` headers, and `access_key=`/`secret_key=` pairs are redacted from stdout, stderr, and thrown errors.
- **Least-privilege SSH:** Prefer `HESTIACP_SSH_EXEC_MODE=sudo` with a dedicated non-root SSH account and an explicit `/etc/sudoers.d/` allowlist scoped to read-only `/usr/local/hestia/bin/v-list-*` commands rather than direct `root` SSH login.

### 4. Version Drift Guard

- Every execution pipeline tracks the expected HestiaCP version (`1.10.10` by default).
- When a detected panel version differs from the expected version, read operations attach a version drift warning banner, and non-read operations are blocked (`UNVERIFIED_VERSION`) unless `HESTIACP_ALLOW_UNVERIFIED_VERSION=true`.

## Reporting a Vulnerability

If you discover a security vulnerability in `hestiacp-mcp`, please report it privately to the repository maintainers with reproduction steps and impact details before opening a public issue.
