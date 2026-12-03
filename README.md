# @webxtekstudio/hestiacp-mcp

Clean-room TypeScript MCP (Model Context Protocol) server (`v0.8.0`, pre-1.0 hardened release) for HestiaCP server administration over `stdio`.

Built for HestiaCP `1.10.10` with a fail-closed, read-only security posture by default.

## Architecture: 2-Layer 526-Command Design

1. **Layer 1 - Curated Tools (28 read-only by default, up to 54 when mutations enabled):** Ergonomic, strongly typed MCP tools for everyday operations across system health, services, database status, PHP versions, firewall, users, packages, stats, web domains, web/backend templates, SSL metadata, DNS, mail accounts/domains, databases, cron jobs, backup exclusions, and classic/Restic backups. Read tools automatically request JSON output (`json`) when supported and return structured JSON alongside readable summaries, with automatic private key (`KEY`) redaction on SSL inspection tools and automatic `MD5` password hash redaction on mailbox inspection tools.
2. **Layer 2 - Catalog & Risk-Tiered Runners (4 read meta-tools by default, up to 7 when mutations enabled):** Full visibility into all **526** HestiaCP `1.10.10` CLI commands across **13** domains and **5** risk classes (`read`, `write`, `destructive`, `system`, `blocked`):
   - `hestia_search_commands`: Filter commands by keyword, domain, risk class, or blocked status.
   - `hestia_describe_command`: Inspect exact positional arguments, types, JSON support, long-running flag, risk class, and policy executability.
   - `hestia_run_read`: Execute any `read`-classified HestiaCP command with strict per-argument validation and policy enforcement.
   - `hestia_get_capabilities`: Inspect configured targets, active policy flags, catalog metadata, client elicitation support, and transport mode (with all secrets redacted).
   - `hestia_run_write` (when `HESTIACP_ALLOW_WRITE=true`): Execute `write`-classified commands with optional `dryRun` preview.
   - `hestia_run_destructive` (when `HESTIACP_ALLOW_DESTRUCTIVE=true`): Execute `destructive`-classified commands behind mandatory human elicitation (or gated 2-step HMAC confirmation).
   - `hestia_run_system` (when `HESTIACP_ALLOW_SYSTEM=true`): Execute `system`-classified commands behind mandatory human elicitation (or gated 2-step HMAC confirmation).
3. **Diagnostics, Security Forensics, ServerOps SRE, Companion Toolkit, Upgrade Assistant & 3-Layer Knowledge (34 additional default read tools, up to 13 toolkit mutation tools, 19 static MCP Resources + 1 template with native `completion/complete`, 10 MCP Prompts, and best-effort `notifications/progress`):**
   - **Read-Only Server Diagnostics (4 tools):** `hestia_tail_log` (17 allowlisted service, toolkit, and domain error/access logs over SSH), `hestia_exim_queue_status` (SSH Exim queue count and bounded summary), `hestia_health_snapshot` (uptime, root disk, memory, failed systemd units, Hestia services, firewall bans), and `hestia_ssl_expiry_audit` (web and mail SSL certificate expiry audit with private keys/certificates stripped).
   - **Read-Only Forensics & Security Posture (8 tools):** `hestia_search_logs` (bounded `grep -F -i` fixed-string search across allowlisted logs), `hestia_cross_log_correlate` (correlate an IP, domain, or query across web, mail, fail2ban, Hestia logs, and active bans), `hestia_security_posture` (sshd, sysctl, IPv6 guard, pending APT security upgrades), `hestia_crowdsec_status` (CrowdSec decisions, bouncers, and alerts), `hestia_fail2ban_jails` (active Fail2Ban jails and per-jail banned IPs), `hestia_php_fpm_status` (PHP-FPM services, worker counts, and INI limits), `hestia_web_attack_digest` (5xx spikes, `wp-login.php`/`xmlrpc.php` probes, top source IPs), and `hestia_wordpress_audit` (metadata-only permissions, template, and exposed archive audit without reading file contents).
   - **Read-Only ServerOps Deep SRE & Fleet Tools (10 tools):** `hestia_deep_host_diagnostics` (inodes, read-only mount detection, Linux PSI pressure, NTP sync, reboot-required state, 24h OOM kills, `/var/log` disk size), `hestia_threat_hunt_snapshot` (metadata-only listening sockets, exposed internal ports, fileless/deleted executables, kernel-thread masquerade check, `/etc/ld.so.preload` stat, `/tmp` executables, PHP in `wp-content/uploads`, 48h persistence changes), `hestia_mail_deliverability_audit` (Exim paniclog, frozen/queued counts, ClamAV signature freshness, SPF/DMARC/DKIM/MX, and IPv4 DNSBL checks), `hestia_vhost_http_probe` (batched, nonce-isolated loopback-pinned `curl --resolve` HTTPS health check across up to 40 domains without following redirects), `hestia_mariadb_health` (daemon liveness, connection utilization, slow queries, uptime, 24h crash markers), `hestia_fleet_health_matrix` (batched SSH / parallel API multi-target reachability, version drift, service states, and firewall bans), `hestia_recent_audit_events` (in-memory redacted security audit ledger), `hestia_host_scorecard` (0-100 deterministic SRE health/security scorecard with static hardcoded remediations and graceful `api-partial` fallback), `hestia_ops_snapshot` (stateless, redacted host baseline digest under 128 KiB), and `hestia_ops_diff` (pure-local change-window regression detector comparing two snapshots with prototype-pollution rejection and 256 KiB cap).
   - **Companion Toolkit (`webxtekstudio/hestiacp-useful-tools`):** `hestia_useful_tools_status`, 8 read-only wrappers (`hestia_verify_backups`, `hestia_backup_verify_status`, `hestia_security_audit`, `hestia_system_report`, `hestia_mail_forward_audit`, `hestia_fail2ban_status`, `hestia_restic_status`, `hestia_harden_status`), and 13 opt-in SSH mutation wrappers (`hestia_fix_web_permissions` and `hestia_restic_export_tar` under `allowWrite`; `hestia_clean_garbage`, `hestia_harden_heal`, `hestia_harden_apply`, `hestia_harden_unban`, `hestia_harden_whitelist`, `hestia_fail2ban_optimize`, `hestia_fail2ban_unban`, `hestia_logrotate_optimize`, `hestia_restic_run_daily`, `hestia_patch_nginx_txt_nocache`, and `hestia_github_mirror_sync` under `allowSystem` + human confirmation).
   - **Upgrade Assistant (2 read-only tools):** `hestia_upgrade_check` and `hestia_upgrade_verify_post` for upgrade readiness, version-hold checks, and post-upgrade service syntax checks.
   - **Knowledge, Resources, Completions & Prompts:** `hestia_get_guide`, 19 static MCP Resources (`hestia://capabilities`, `hestia://audit/recent`, `hestia://targets`, and 16 bundled `hestia://knowledge/{topic}` guides) plus 1 `hestia://knowledge/{topic}` resource template (and optional overlay guides), native MCP `completion/complete` on knowledge `{topic}` slugs and prompt `targetId` names (capped at 100, control-char filtered, zero host/secret leakage), best-effort `notifications/progress` on slow/long-running tools, and 10 operational MCP Prompts (`hestia_diagnose_exim`, `hestia_diagnose_backups`, `hestia_diagnose_web_php`, `hestia_diagnose_ssl_dns`, `hestia_post_upgrade_checklist`, `hestia_routine_maintenance`, `hestia_wordpress_security_checklist`, `hestia_incident_triage`, `hestia_full_sre_audit`, `hestia_compromise_triage`).

## Security Posture (Fail-Closed by Default)

- **Read-only out of the box:** `HESTIACP_ALLOW_WRITE`, `HESTIACP_ALLOW_DESTRUCTIVE`, `HESTIACP_ALLOW_SYSTEM`, and `HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM` all default to `false` (66 read-only tools registered by default; 87 when `allowWrite=true`; up to 108 when all mutation tiers are enabled).
- **Context budget & toolset filtering (`HESTIACP_TOOLSETS`):** Defaults to `all`. Set `HESTIACP_TOOLSETS=minimal` (33 tools: `core`, `knowledge`, plus the 4 read meta-tools), `ops` (57 tools: `core`, `diagnostics`, `forensics`, `serverops`, `upgrade`, `knowledge`, plus read meta-tools), or a comma-separated subset of `core,diagnostics,forensics,serverops,toolkit,upgrade,knowledge,overlay,mutations`.
- **Structured JSONL audit ledger (`HESTIACP_AUDIT_LOG`):** Maintains a bounded 200-entry redacted ring buffer in memory (`hestia_recent_audit_events` and `hestia://audit/recent`) and optionally appends symlink-safe JSONL records (`O_NOFOLLOW`, `0600`, SHA-256 `argsHash`, zero raw secrets) to `HESTIACP_AUDIT_LOG`.
- **Human-in-the-loop confirmation for high risk:** `destructive` and `system` tools support dual-era MCP form elicitation approval (`inputRequired` / `elicitation/create` across 2025-era initialize capabilities and 2026-era request envelopes) with HMAC-sealed single-use `requestState`. Non-elicitation clients are denied (`ELICITATION_REQUIRED`) unless `HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM=true`, which enforces a 2-step single-use HMAC `confirmationToken` bound to the exact target, command, risk, and arguments (5-minute TTL).
- **Blocked internal and secret-exposing helpers:** 15 internal, auth, arbitrary-execution, or raw filesystem/secret-reading commands (including `v-run-cli-cmd`, `v-check-api-key`, `v-check-user-password`, `v-make-tmp-file`, `v-list-access-key`, `v-open-fs-file`, and `v-open-fs-config`) are unconditionally blocked and cannot be enabled via policy flags. Sensitive single-value lookup keys (`RKEY`, `TWOFA`, `QRCODE`, `MD5`, `PASSWORD`, `HASH`, `SECRET*`, `*_KEY`) are also blocked on `v-get-user-value` and `v-get-mail-account-value`.
- **Strict argument validation:** Every command argument is validated against its catalog type (`user`, `domain`, `ip`, `email`, `dbName`, `path`, `format`, `yesno`, `port`, `protocol`, `snapshotId`, `identifier`, `secret`, `textSafe`), rejecting control characters, newlines, path traversal (`..`), non-canonical IPv4 literals, zone-scoped IPv6 `%` identifiers, and flag injection.
- **Version drift guard:** Compares any detected panel version against `HESTIACP_EXPECTED_VERSION` (default `1.10.10`), surfacing a clear drift warning on read operations and blocking non-read operations (`UNVERIFIED_VERSION`) whenever a detected version differs unless `HESTIACP_ALLOW_UNVERIFIED_VERSION=true`.
- **Automatic secret redaction & untrusted-output framing:** Access keys, secret keys, passwords, PEM private keys, `otpauth://` URIs, `Authorization` headers, and quoted or colon-delimited HestiaCP secrets are scrubbed from stdout, stderr, and thrown errors, while remote output text is wrapped in explicit `[UNTRUSTED DATA]` boundary markers.
- **Transport isolation (`stdio`-only):** `stdio` is the only supported MCP transport (`stdout` is reserved exclusively for JSON-RPC frames; operational diagnostics go to `stderr`). Any future local HTTP transport must bind strictly to loopback (`127.0.0.1` / `::1`) and enforce `Host` and `Origin` header validation, returning HTTP `403` on mismatch.

See [SECURITY.md](./SECURITY.md) for the full threat model and hardening checklist.

## Requirements

- Node.js `>= 22.0.0`
- Either:
  - HestiaCP REST API access (`HESTIACP_API_URL`, `HESTIACP_ACCESS_KEY`, `HESTIACP_SECRET_KEY`), or
  - OpenSSH client (`ssh`) with key-based authentication to the HestiaCP host.

## Installation, Build & CLI Onboarding / Diagnostics (`init` & `doctor`)

```bash
npm install
npm run build
node dist/index.js --version
node dist/index.js --help
node dist/index.js init --client claude --transport ssh --toolsets ops
node dist/index.js doctor --json
node dist/index.js doctor --probe --security
```

- `hestiacp-mcp init`: Generates ready-to-paste MCP client snippets (`claude`, `cursor`, `vscode`, `codex`, `generic`) and `servers.json` profiles to `stdout` only (zero disk writes, never reads environment secrets or `~/.ssh`, emits `*Env` secret placeholders and `StrictHostKeyChecking=yes`).
- `hestiacp-mcp doctor`: Validates Node `>=22.0.0`, the 526-command catalog, 16 bundled knowledge guides, `HESTIACP_TOOLSETS`, `HESTIACP_AUDIT_LOG` path/permission safety, and redacted target definitions before starting an MCP session. Add `--probe` for strictly read-only target version checks, and `--security` for offline security posture checks (symlinks, file/dir modes on POSIX with clean skip on `win32`, inline secrets, `sshExecMode=direct`, `strictHostKeyChecking=accept-new`, risky policy flags).

## Configuration

### Option A: HestiaCP REST API Transport

```bash
export HESTIACP_TRANSPORT=api
export HESTIACP_API_URL=https://panel.example.com:8083
export HESTIACP_ACCESS_KEY=your_access_key
export HESTIACP_SECRET_KEY=your_secret_key
```

HTTPS is enforced by default, embedded URL credentials and query/fragment tokens are rejected, and redirects are disallowed (`redirect: 'error'`). `http://` is rejected unless `HESTIACP_ALLOW_INSECURE_HTTP=true` AND the hostname is loopback (`127.0.0.1`, `localhost`, `::1`).

### Option B: SSH Transport (`direct` or `sudo`)

```bash
export HESTIACP_TRANSPORT=ssh
export HESTIACP_SSH_HOST=panel.example.com
export HESTIACP_SSH_PORT=22
export HESTIACP_SSH_USER=hestia-mcp
export HESTIACP_SSH_PRIVATE_KEY_PATH=/path/to/id_ed25519
export HESTIACP_SSH_KNOWN_HOSTS_PATH=/path/to/known_hosts
export HESTIACP_SSH_EXEC_MODE=sudo
export HESTIACP_SSH_STRICT_HOST_KEY_CHECKING=yes
```

- `HESTIACP_SSH_EXEC_MODE=direct`: Runs `/usr/local/hestia/bin/v-...` directly as `HESTIACP_SSH_USER` (typically `root`).
- `HESTIACP_SSH_EXEC_MODE=sudo`: Connects as a dedicated unprivileged user and runs `sudo -n /usr/local/hestia/bin/v-...`.

#### Example `/etc/sudoers.d/hestiacp-mcp` (Least-Privilege Read-Only)

For read-only inspection via SSH `sudo` mode, restrict a dedicated `hestia-mcp` OS user to specific `/usr/local/hestia/bin/v-list-*` binaries:

```sudoers
Defaults:hestia-mcp !requiretty
hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-list-sys-info *
hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-list-sys-services *
hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-list-sys-config *
hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-list-sys-ips *
hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-list-firewall *
hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-list-firewall-ban *
hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-list-users *
hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-list-user *
hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-list-web-domains *
hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-list-web-domain *
hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-list-dns-domains *
hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-list-dns-records *
hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-list-mail-domains *
hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-list-mail-accounts *
hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-list-databases *
hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-list-cron-jobs *
hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-list-user-backups *
```

Validate with `visudo -cf /etc/sudoers.d/hestiacp-mcp` and set permissions to `0440`.

### Environment Variables Reference

| Variable | Default | Description |
| :--- | :--- | :--- |
| `HESTIACP_TARGET_ID` | `default` | Target identifier in registry |
| `HESTIACP_TRANSPORT` | Auto-inferred | `api` or `ssh` |
| `HESTIACP_SERVERS_FILE` | Unset | Optional multi-server JSON profile path (`0600`/`0400` on POSIX) |
| `HESTIACP_OVERLAY_DIR` | Unset | Optional custom overlay directory (`commands.json`, `status-files.json`, `knowledge/*.md`) |
| `HESTIACP_TOOLSETS` | `all` | Toolset filter preset (`all`, `minimal`, `ops`) or comma-separated toolset names |
| `HESTIACP_AUDIT_LOG` | Unset | Optional symlink-safe JSONL audit ledger path (`0600` on POSIX) |
| `HESTIACP_EXPECTED_VERSION` | `1.10.10` | Expected HestiaCP version for drift checks |
| `HESTIACP_ALLOW_WRITE` | `false` | Policy opt-in for `write` risk commands |
| `HESTIACP_ALLOW_DESTRUCTIVE` | `false` | Policy opt-in for `destructive` risk commands |
| `HESTIACP_ALLOW_SYSTEM` | `false` | Policy opt-in for `system` risk commands |
| `HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM` | `false` | Allow 2-step HMAC token confirmation when client lacks elicitation |
| `HESTIACP_ALLOW_UNVERIFIED_VERSION` | `false` | Allow non-read commands if detected version differs |
| `HESTIACP_ALLOW_INSECURE_HTTP` | `false` | Allow `http://` only for loopback hosts |
| `HESTIACP_TIMEOUT_MS` | `30000` | Standard command timeout in milliseconds (max `3600000`) |
| `HESTIACP_LONG_RUNNING_TIMEOUT_MS` | `300000` | Timeout for long-running catalog commands (max `3600000`) |
| `HESTIACP_MAX_OUTPUT_BYTES` | `1048576` | Max buffered output bytes before truncation (max `16777216`) |
| `HESTIACP_SSH_PORT` | `22` | SSH server port |
| `HESTIACP_SSH_EXEC_MODE` | `direct` | `direct` or `sudo` (`sudo -n`) |
| `HESTIACP_SSH_STRICT_HOST_KEY_CHECKING` | `yes` | `yes` or `accept-new` |
| `HESTIACP_SSH_MAX_CONCURRENT` | `4` | Per-target SSH concurrency semaphore limit (clamped `1..16`, bounded queue cap `64`) |
| `HESTIACP_SSH_READ_RETRIES` | `1` | Strictly read-only SSH exit-`255` retry attempts (clamped `0..2`, `0` disables) |
| `HESTIACP_BIN_DIR` | `/usr/local/hestia/bin` | Remote HestiaCP CLI directory (execution strictly requires `/usr/local/hestia/bin/v-[a-z0-9-]+`) |

### Option C: Multi-Server Profiles (`HESTIACP_SERVERS_FILE`)

Manage multiple isolated HestiaCP servers with per-server risk policies and env-referenced API secrets (POSIX file permissions must be `0600` or `0400`):

```json
{
  "defaultTarget": "prod",
  "targets": {
    "prod": {
      "transport": "ssh",
      "host": "prod.example.com",
      "user": "hestia-mcp",
      "sshExecMode": "sudo"
    },
    "staging": {
      "transport": "api",
      "apiUrl": "https://staging.example.com:8083",
      "accessKeyEnv": "STAGING_HESTIA_ACCESS_KEY",
      "secretKeyEnv": "STAGING_HESTIA_SECRET_KEY",
      "policy": { "allowWrite": true }
    }
  }
}
```

### Option D: Custom Admin Overlay (`HESTIACP_OVERLAY_DIR`)

Standard installations need zero configuration beyond API or SSH env vars. Advanced administrators with custom host scripts or local runbooks can point `HESTIACP_OVERLAY_DIR` to a local directory (not group/world-writable on POSIX) containing optional `commands.json`, `status-files.json`, and `knowledge/*.md`. Package upgrades never overwrite external overlays. Overlay commands cannot shadow `v-*` binaries, catalog/blocked/toolkit commands, or OS shells/interpreters.

## Curated Tools

### Read-Only (Always Registered, 28 tools)

- System & Network: `hestia_get_system_overview`, `hestia_list_services`, `hestia_get_sys_config`, `hestia_list_sys_ips`, `hestia_list_php_versions`
- Firewall: `hestia_list_firewall_rules`, `hestia_list_firewall_bans`
- Users: `hestia_list_users`, `hestia_get_user`, `hestia_list_user_packages`, `hestia_get_user_stats`
- Web & SSL: `hestia_list_web_domains`, `hestia_get_web_domain`, `hestia_get_web_domain_ssl`, `hestia_list_web_templates`, `hestia_list_web_backend_templates`
- DNS: `hestia_list_dns_domains`, `hestia_list_dns_records`
- Mail & SSL: `hestia_list_mail_domains`, `hestia_list_mail_accounts`, `hestia_get_mail_account` (MD5 redacted), `hestia_get_mail_domain_ssl`
- Databases, Cron & Backups: `hestia_list_databases`, `hestia_get_db_status`, `hestia_list_cron_jobs`, `hestia_list_backups`, `hestia_list_restic_backups`, `hestia_list_backup_exclusions`

### Diagnostic, Forensics & ServerOps SRE Tools (Always Registered by Default, 22 tools)

- Diagnostics (4 tools): `hestia_tail_log` (17 allowlisted service, toolkit, and domain error/access logs over SSH), `hestia_exim_queue_status`, `hestia_health_snapshot`, `hestia_ssl_expiry_audit`
- Forensics & Security Posture (8 tools): `hestia_search_logs`, `hestia_cross_log_correlate`, `hestia_security_posture`, `hestia_crowdsec_status`, `hestia_fail2ban_jails`, `hestia_php_fpm_status`, `hestia_web_attack_digest`, `hestia_wordpress_audit`
- ServerOps Deep SRE & Fleet (10 tools): `hestia_deep_host_diagnostics`, `hestia_threat_hunt_snapshot`, `hestia_mail_deliverability_audit`, `hestia_vhost_http_probe`, `hestia_mariadb_health`, `hestia_fleet_health_matrix`, `hestia_recent_audit_events`, `hestia_host_scorecard`, `hestia_ops_snapshot`, `hestia_ops_diff`

### Controlled Mutations (Opt-In Only, 26 curated tools + 13 toolkit wrappers)

- Write (`HESTIACP_ALLOW_WRITE=true`): `hestia_add_web_domain`, `hestia_add_web_domain_alias`, `hestia_add_letsencrypt_domain`, `hestia_rebuild_web_domain`, `hestia_suspend_web_domain`, `hestia_unsuspend_web_domain`, `hestia_change_web_domain_php`, `hestia_change_web_domain_tpl`, `hestia_add_dns_record`, `hestia_change_dns_record`, `hestia_add_mail_domain`, `hestia_add_mail_account`, `hestia_change_mail_account_quota`, `hestia_add_database`, `hestia_add_cron_job`, `hestia_backup_user`, `hestia_backup_user_restic`, `hestia_rebuild_user`, plus toolkit `hestia_fix_web_permissions` and `hestia_restic_export_tar`
- Destructive (`HESTIACP_ALLOW_DESTRUCTIVE=true` + human confirmation): `hestia_delete_web_domain`, `hestia_delete_dns_record`, `hestia_delete_database`
- System (`HESTIACP_ALLOW_SYSTEM=true` + human confirmation): `hestia_restart_service`, `hestia_delete_firewall_ban`, `hestia_add_firewall_ban`, `hestia_update_firewall`, `hestia_update_letsencrypt_ssl`, plus toolkit `hestia_clean_garbage`, `hestia_harden_heal`, `hestia_harden_apply`, `hestia_harden_unban`, `hestia_harden_whitelist`, `hestia_fail2ban_optimize`, `hestia_fail2ban_unban`, `hestia_logrotate_optimize`, `hestia_restic_run_daily`, `hestia_patch_nginx_txt_nocache`, and `hestia_github_mirror_sync`

## Configuration Examples

Ready-to-adapt multi-server, overlay, `sudoers`, `systemd` unit, and MCP client templates are shipped in [`examples/`](./examples/README.md), including [`examples/systemd/hestiacp-mcp.service.example`](./examples/systemd/hestiacp-mcp.service.example).

## Recommended Companion Repository

For production HestiaCP hardening scripts, PHP/MariaDB tuning guides, backup verification helpers, and curated operational knowledge bases, pair this MCP server with:

- **[webxtekstudio/hestiacp-useful-tools](https://github.com/webxtekstudio/hestiacp-useful-tools)**

When installed on an SSH-managed host, `hestiacp-mcp` detects its scripts automatically (with short-TTL probe caching) and enables:
- Dedicated read-only tools: `hestia_useful_tools_status`, `hestia_verify_backups`, `hestia_backup_verify_status`, `hestia_security_audit`, `hestia_system_report`, `hestia_mail_forward_audit`, `hestia_fail2ban_status`, `hestia_restic_status`, `hestia_harden_status`
- Opt-in SSH mutation wrappers: `hestia_fix_web_permissions` and `hestia_restic_export_tar` (`allowWrite`); `hestia_clean_garbage`, `hestia_harden_heal`, `hestia_harden_apply`, `hestia_harden_unban`, `hestia_harden_whitelist`, `hestia_fail2ban_optimize`, `hestia_fail2ban_unban`, `hestia_logrotate_optimize`, `hestia_restic_run_daily`, `hestia_patch_nginx_txt_nocache`, and `hestia_github_mirror_sync` (`allowSystem` + confirmation)
- Read-only HestiaCP upgrade diagnostics: `hestia_upgrade_check` and `hestia_upgrade_verify_post` (`nginx -t`, `apache2ctl -t`, `fail2ban-client ping`, `crowdsec -t`, `sshd -t`, and toolkit status)
- Bundled 3-layer knowledge guides (`hestia_get_guide`, 19 static MCP Resources including `hestia://capabilities`, `hestia://audit/recent`, `hestia://targets`, and `hestia://knowledge/{topic}` plus 1 resource template) and 10 diagnostic MCP Prompts (`hestia_diagnose_*`, `hestia_post_upgrade_checklist`, `hestia_routine_maintenance`, `hestia_wordpress_security_checklist`, `hestia_incident_triage`, `hestia_full_sre_audit`, `hestia_compromise_triage`).

## Development & Verification

```bash
npm run typecheck
npm run lint
npm test
npm run build
npm run check:knowledge
```

To verify catalog parity against an upstream HestiaCP source tree:

```bash
npm run check:catalog -- --hestia-root /path/to/hestiacp
```

## License

MIT
