# Security Policy

## Threat Model & Design Principles

`hestiacp-mcp` (`v0.6.0`) is designed to mediate administrative access to HestiaCP servers from MCP clients over `stdio` without exposing unrestricted shell execution or secret material.

### 1. Fail-Closed Execution Policy

- **Read-only by default:** All mutating risk classes (`write`, `destructive`, `system`) are denied unless explicitly enabled on the target policy (`HESTIACP_ALLOW_WRITE`, `HESTIACP_ALLOW_DESTRUCTIVE`, `HESTIACP_ALLOW_SYSTEM`).
- **Risk-isolated surfaces:** Default registration exposes 56 read-only tools (28 curated read tools, 4 read/catalog meta-tools, 4 diagnostic tools, 8 forensics and security posture tools, 9 companion toolkit status/audit tools, 2 upgrade diagnostic tools, and `hestia_get_guide`). Opt-in mutation tools (`hestia_run_write`, `hestia_run_destructive`, `hestia_run_system`, 26 curated mutation tools, and 13 toolkit mutation wrappers) are registered only when their corresponding risk flag is enabled, and the executor re-checks `expectedRisk` on every call.
- **Human-in-the-loop confirmation (`destructive` / `system`):** High-risk operations require MCP form elicitation approval (`inputRequired` / `elicitation/create`) with single-use HMAC-sealed `requestState` bound to the exact target, command, risk, and validated arguments. Request-level 2026-era `clientCapabilities` envelopes are evaluated strictly without falling back to session-level elicitation capabilities, and `elicitation.form` must be a non-null plain object. Clients without elicitation support are denied (`ELICITATION_REQUIRED`) unless `HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM=true`, which enforces a 2-step single-use HMAC `confirmationToken` (5-minute TTL, bounded pending capacity).
- **Unconditional blocklist:** 15 internal, credential-probing, arbitrary-execution, or raw filesystem/secret-exposing commands (`v-run-cli-cmd`, `v-check-api-key`, `v-check-access-key`, `v-check-user-password`, `v-check-mail-account-hash`, `v-check-user-2fa`, `v-get-user-salt`, `v-check-user-hash`, `v-generate-password-hash`, `v-make-tmp-file`, `v-update-sys-hestia-git`, `v-add-sys-dependencies`, `v-list-access-key`, `v-open-fs-config`, and `v-open-fs-file`) are permanently blocked (`BLOCKED_COMMAND`).
- **Sensitive key lookup filtering:** Single-value lookup commands (`v-get-user-value`, `v-get-mail-account-value`, `v-get-mail-domain-value`, `v-get-dns-domain-value`) reject secret-bearing keys (`RKEY`, `TWOFA`, `QRCODE`, `MD5`, `PASSWORD`, `PASSWD`, `HASH`, `SALT`, `SECRET*`, `TOKEN*`, `*_KEY`, etc.).

### 2. Command, Argument, Overlay & Toolkit Hardening

- **Catalog-bound dispatch:** Every core command must exist in the 526-command catalog verified against HestiaCP `1.10.10`.
- **No shell interpolation:**
  - API transport issues direct `POST <apiUrl>/api/` requests via `fetch` with `redirect: 'error'` and an `AbortController` timeout.
  - SSH transport spawns `ssh` via `execFile` with `shell: false`, `--` option termination, `BatchMode=yes`, `StrictHostKeyChecking=yes` (default), optional `known_hosts` pinning (rejecting whitespace, quotes, and `%` tokens), and POSIX single-quoted arguments.
  - Core remote binary paths must match `^/usr/local/hestia/bin/v-[a-z0-9-]+$` (even if `HESTIACP_BIN_DIR` is set).
- **Argument & prompt validation:** All command arguments pass strict Zod schemas rejecting NUL bytes, control characters (`\x00-\x1f`, `\x7f`), newlines, leading `-` flag injection, path traversal (`..`), non-canonical IPv4 literals, and zone-scoped IPv6 `%` identifiers. MCP prompt arguments (`user`, `domain`, `targetId`) enforce matching strict character and length constraints.
- **Multi-server profiles (`HESTIACP_SERVERS_FILE`) & overlays (`HESTIACP_OVERLAY_DIR`):**
  - Config files, overlay files, and bundled knowledge files are opened via `O_RDONLY | O_NOFOLLOW` with `fstatSync` regular-file/size/permission verification and realpath containment checks, rejecting symlinks and prototype-pollution JSON keys (`__proto__`, `constructor`, `prototype`).
  - `HESTIACP_SERVERS_FILE` rejects group/other permissions (`0600`/`0400` required on POSIX).
  - `HESTIACP_OVERLAY_DIR` rejects group/world-writable directories and files (`(mode & 0o022) === 0` on POSIX), and overlay commands are forbidden at load time and execution time from shadowing `v-*` commands, blocked/catalog/toolkit commands, `/usr/local/hestia/bin/`, or OS shells/interpreters.
- **Companion toolkit wrapper boundaries:** Wrappers for `webxtekstudio/hestiacp-useful-tools` execute only an explicit allowlist of 12 `v-*` scripts (`v-verify-backups`, `v-security-audit` excluding `--pentest`, `v-system-report`, `v-mail-forward-policy`, `v-optimize-fail2ban`, `v-optimize-logrotate`, `v-patch-nginx-txt-nocache`, `v-github-mirror`, `v-restic-manager`, `v-harden-server`, `v-fix-web-permissions`, `v-clean-garbage`) over SSH with fixed flag sets and validated arguments. Toolkit mutation wrappers (`hestia_fix_web_permissions` prohibiting global `--all`, `hestia_restic_export_tar` requiring validated `user` and strict `latest` or hex snapshot ID, `hestia_clean_garbage`, `hestia_harden_heal`, `hestia_harden_apply`, `hestia_harden_unban`, `hestia_harden_whitelist`, `hestia_fail2ban_optimize`, `hestia_fail2ban_unban`, `hestia_logrotate_optimize`, `hestia_restic_run_daily`, `hestia_patch_nginx_txt_nocache`, `hestia_github_mirror_sync`) enforce risk flags, version drift checks, `dryRun` previews, and mandatory human confirmation for `system`-tier actions.
- **Diagnostic log, forensics & SSL hygiene:** `hestia_tail_log` and `hestia_search_logs` enforce a hardcoded 17-entry `logId` allowlist (never accepting arbitrary paths), clamp `lines` (`1..200`) and `maxMatchesPerLog` (`1..100`), search strictly with fixed-string `grep -F -i` (never regex `-E`/`-P`), reject control/newline/NUL characters in queries, validate `domain-error`/`domain-access` domains without traversal or wildcards, and restrict `phpVersion` to `7.4` or `8.0-8.6`. `hestia_fail2ban_jails` validates jail names against `^[a-z0-9][a-z0-9_-]{0,63}$`. `hestia_wordpress_audit` inspects only filesystem metadata (`test`, `stat`, `find`) and never reads `wp-config.php` or `.htaccess` contents. `hestia_get_web_domain_ssl`, `hestia_get_mail_domain_ssl`, and `hestia_ssl_expiry_audit` strip or redact private keys (`KEY` / `PRIVATE_KEY` / PEM blocks), while `hestia_get_mail_account` and `hestia_list_mail_accounts` automatically redact `MD5` password hashes.
- **Prototype-pollution safe JSON parsing:** Parsed JSON responses and manifests reject `__proto__`, `constructor`, and `prototype` keys at any depth.

### 3. Transport, Output & Credential Hygiene

- **Stdio-only transport:** `stdio` is the only supported MCP transport (`stdout` carries JSON-RPC exclusively; diagnostics go to `stderr`). Any future local HTTP transport must bind strictly to loopback (`127.0.0.1` / `::1`) and enforce `Host` and `Origin` header validation, returning HTTP `403` on mismatch.
- **TLS by default for API:** `HESTIACP_API_URL` requires `https://`, rejects embedded URL credentials (`user:pass@`), and strips query/fragment parameters. Plain `http://` is permitted only if `HESTIACP_ALLOW_INSECURE_HTTP=true` and the target host is loopback (`127.0.0.1`, `localhost`, `::1`).
- **Output bounding & untrusted-data framing:** Transport responses are capped at `HESTIACP_MAX_OUTPUT_BYTES` (default 1 MiB, max 16 MiB) and marked `truncated: true` if exceeded; stderr buffer overflows on SSH report a non-zero exit status; remote stdout/stderr text is framed inside explicit `[UNTRUSTED DATA]` boundary markers.
- **Secret redaction:** `accessKey`, `secretKey`, secret-typed arguments (plus URL/form-encoded and JSON-escaped variants), PEM private key blocks, `otpauth://` URIs, `Bearer`/`Basic`/`Token` `Authorization` headers (including JSON-serialized headers), and quoted or colon/equals-delimited secret fields (`access_key`, `secret_key`, `secret_access_key`, `server_smtp_passwd`, `phpmyadmin_key`, `password`, `passwd`, `api_key`, `token`, `hash`, `md5`, `rkey`, `twofa`, `qrcode`) are scrubbed from stdout, stderr, and thrown errors.
- **Least-privilege SSH:** Prefer `HESTIACP_SSH_EXEC_MODE=sudo` with a dedicated non-root SSH account and an explicit `/etc/sudoers.d/` allowlist scoped to read-only `/usr/local/hestia/bin/v-list-*` commands rather than direct `root` SSH login.

### 4. Version Drift Guard

- Every execution pipeline tracks the expected HestiaCP version (`1.10.10` by default).
- When a detected panel version differs from the expected version, read operations attach a version drift warning banner, and non-read operations are blocked (`UNVERIFIED_VERSION`) unless `HESTIACP_ALLOW_UNVERIFIED_VERSION=true`. When version probing is unavailable (`null`), drift cannot be determined and operations fall back to configured policy flags.

## Reporting a Vulnerability

If you discover a security vulnerability in `hestiacp-mcp`, please report it privately to the repository maintainers with reproduction steps and impact details before opening a public issue.
