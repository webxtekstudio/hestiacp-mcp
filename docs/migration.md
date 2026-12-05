# Upgrade & Migration Guide

Use this guide when upgrading `@webxtekstudio/hestiacp-mcp` across `1.0.x / 1.1.x -> 1.2.x -> 1.3.0`.

After any upgrade, run:

```bash
npx @webxtekstudio/hestiacp-mcp doctor --probe --security
```

---

## Upgrading from `1.0.x` / `1.1.x` to `1.2.x`

### 1. Explicit `HESTIACP_MODE` Onboarding & Conflict Guard

- `HESTIACP_MODE` (`basic`, `medium`, `pro`, `ultra`) is now the primary policy selector and is marked required in `server.json` and `hestiacp-mcp init`.
- Running `hestiacp-mcp init` without `--mode` opens an interactive numbered TTY picker (`1..4`) in terminals and fails closed in non-TTY / `--json` / `--non-interactive` runs.
- Startup rejects conflicting `HESTIACP_MODE` + `HESTIACP_ALLOW_*` combinations (for example, `HESTIACP_MODE=basic` combined with `HESTIACP_ALLOW_WRITE=true`). Remove redundant `HESTIACP_ALLOW_*` flags when migrating to `HESTIACP_MODE` (or per-target `policy.mode` in `servers.json`).
- Set `HESTIACP_REQUIRE_MODE=true` if you want startup to fail closed whenever `HESTIACP_MODE` is omitted.

### 2. Default `HESTIACP_TOOLSETS` Changed to `dynamic` in `basic` Mode

- In `1.2.4+`, when `HESTIACP_TOOLSETS` is unset and the effective policy is read-only (`basic`), the server defaults to `HESTIACP_TOOLSETS=dynamic` (starter `core` + `knowledge` + `hestia_manage_toolsets`) instead of exposing all read-only toolsets at once.
- `medium`, `pro`, and `ultra` modes still default to `all` when `HESTIACP_TOOLSETS` is unset.
- **Action required for clients without `notifications/tools/list_changed` support:** Set `HESTIACP_TOOLSETS=ops` (read-only SRE + diagnostics + forensics + host) or `HESTIACP_TOOLSETS=all` explicitly in your client config.

### 3. `hestia_backup_retention_apply` Moved from `medium` to `ultra`

- Starting in `1.2.2`, `hestia_backup_retention_apply` (`v-prune-backups --apply`) is classified as `destructive` and gated behind `allowDestructive` (`HESTIACP_MODE=ultra`) plus human confirmation (`confirmationToken` / MCP elicitation).
- Read-only `hestia_backup_retention_preview` (`v-prune-backups --dry-run`) remains available in `basic` mode.

### 4. Literal Sudoers & Overlay Validation Updates

- Zero-argument rules in `doctor --print-sudoers` use explicit `""` (for example `v-add-sys-roundcube ""`) and opt-in toolkit literals include `v-restic-manager --export-tar *` and `v-prune-backups *`.
- Overlay arguments in `HESTIACP_OVERLAY_DIR/commands.json` must match `/^[A-Za-z0-9._:/=+-]+$/`.
- **Action required:** Regenerate `/etc/sudoers.d/hestiacp-mcp` on target hosts with `hestiacp-mcp doctor --print-sudoers --probe --mode <mode>` and validate with `sudo visudo -cf /etc/sudoers.d/hestiacp-mcp`.

---

## Upgrading from `1.2.x` to `1.3.0`

### 1. Shared `--http` Runtime, CORS & Concurrency Hardening

- `hestiacp-mcp --http` now creates **one shared** `HestiaExecutor`, `ConfirmationManager`, `DynamicToolsetManager` toolset state, and `AuditLogger` ring buffer across incoming Streamable HTTP requests.
  - 2-step `confirmationToken` flows, `hestia_manage_toolsets` enable/disable toggles, and `hestia_recent_audit_events` / `hestia://audit/recent` now persist across independent HTTP `POST /mcp` calls within the running server.
  - `OPTIONS /mcp` CORS preflight and response CORS headers are enabled for origins listed in `HESTIACP_HTTP_ALLOWED_ORIGINS`.
  - HTTP `requestTimeout` increases to `360_000` ms so 300s long-running tools complete cleanly, alongside max in-flight request limits (`503`) and per-IP `401` throttling (`429 Retry-After: 60`).
  - MCP Tasks (`tasks/create`) remain disabled in stateless `--http` mode.

### 2. Per-User & Per-Domain RBAC Scoping (`SCOPE_DENIED`)

- Optional RBAC scoping controls can now restrict which HestiaCP users and domains a target may touch:
  - Env vars: `HESTIACP_ALLOWED_USERS`, `HESTIACP_DENIED_USERS`, `HESTIACP_ALLOWED_DOMAINS`, `HESTIACP_PROTECT_ADMIN`.
  - Per-target `servers.json` `policy` fields: `allowedUsers`, `deniedUsers`, `allowedDomains`, `protectAdminUser`.
- Out-of-scope invocations fail closed with `reasonCode: "SCOPE_DENIED"`.

### 3. Audit Log Hash Chain, Rotation & `hestiacp-mcp audit` CLI

- `HESTIACP_AUDIT_LOG` JSONL entries now include SHA-256 `prevHash` and `entryHash` fields for tamper-evident chaining and rotate automatically at 10 MiB (`${logPath}.1`).
- Inspect logs and verify chain integrity from the terminal using:
  ```bash
  hestiacp-mcp audit --tail 50
  hestiacp-mcp audit --tail 100 --json
  ```
- Note: Existing pre-1.3.0 JSONL log files without `entryHash` remain readable; you may archive or rotate old logs cleanly if you want an unbroken `entryHash` chain from line 1.

### 4. `hestia_toolkit_manage` Ref Pinning & Real Integrity Verification

- `hestia_toolkit_manage` (`install` / `update`) now accepts an optional `ref` argument (and defaults to `HESTIACP_TOOLKIT_GIT_REF` when set) to pin `hestiacp-toolkit` to an exact commit SHA or tag via `git checkout --detach`.
- `verify_integrity` now runs `git rev-parse HEAD`, `git status --porcelain`, and `sha256sum` checks instead of directory listing alone.

### 5. `init` Defaults & New Curated Tools

- `hestiacp-mcp init --mode basic` now emits `HESTIACP_TOOLSETS=dynamic` by default (matching the runtime default) and supports `--client antigravity`, `--client windsurf`, and `--http` client configuration output.
- REST API targets (`HESTIACP_TRANSPORT=api`) gain bounded concurrency, 1 read retry on transient 502/503/504/network errors, and REST fallback for domain access/error logs (`v-list-web-domain-accesslog` / `v-list-web-domain-errorlog`).
- Curated tools expand with backup host listing, DNSSEC public key / toggle / cluster sync, metadata-only access key listing (`hestia_list_access_keys`), granular web/database Restic restores, backup exclusion updates, per-domain webmail toggles, user 2FA add/delete, and pre-flight blast-radius `dryRun` summaries on `hestia_delete_user` and `hestia_delete_web_domain`.
