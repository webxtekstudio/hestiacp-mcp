# Security & Least-Privilege Sudoers Guide

`@webxtekstudio/hestiacp-mcp` is designed around fail-closed defaults, zero shell interpolation, and strict least-privilege remote execution.

## Fail-Closed Defaults

- **Read-only (`basic` mode) out of the box:** `HESTIACP_MODE` defaults to `basic` (`47` starter tools via `dynamic`, `106` tools under `all`), and `HESTIACP_ALLOW_WRITE`, `HESTIACP_ALLOW_DESTRUCTIVE`, `HESTIACP_ALLOW_SYSTEM`, `HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM`, `HESTIACP_ALLOW_UNVERIFIED_VERSION`, `HESTIACP_ALLOW_INSECURE_HTTP`, and `HESTIACP_HTTP_ENABLED` all default to `false`.
- **4-tier access modes & conflict guard:** Setting `HESTIACP_MODE` (or per-target `policy.mode`) to `basic` (`47` starter / `106` `all`), `medium` (`160`, `allowWrite`), `pro` (`203`, recommended for sysadmins, `allowWrite` + `allowSystem`), or `ultra` (`229`, `allowWrite` + `allowSystem` + `allowDestructive`) resolves the tier's policy flags deterministically. If explicit `HESTIACP_ALLOW_*` flags conflict with the selected mode, startup fails closed with a configuration error. Set `HESTIACP_REQUIRE_MODE=true` to require an explicit mode on startup. In `hestiacp-mcp init`, omitting `--mode` launches an interactive numbered TTY picker (`1`..`4`) in terminals and fails closed with exit `1` in non-TTY, `--json`, or `--non-interactive` contexts; `server.json` marks `HESTIACP_MODE` as `isRequired: true` with explicit `choices`.
- **Two-gate mutation registration:** Mutating tools register only when BOTH the `mutations` toolset is enabled in `HESTIACP_TOOLSETS` AND the target's effective policy enables the matching risk flag (`allowWrite`, `allowDestructive`, or `allowSystem`). `hestia_backup_retention_apply` (`v-prune-backups --apply`) requires `allowDestructive` (`ultra`) + `confirmationToken` / MCP elicitation, and `hestia_ultra_apt_security_upgrade` / `hestia_ultra_bulk_cleanup` require BOTH `allowDestructive` and `allowSystem` (`ultra` mode) and never register in `basic`, `medium`, or `pro`.
- **Dynamic toolset fail-closed boundary:** When `HESTIACP_TOOLSETS=dynamic` or `HESTIACP_DYNAMIC_TOOLSETS=true` is active, `hestia_manage_toolsets` can only `enable()` or `disable()` tool handles lawfully registered at startup. If `allowWrite`, `allowDestructive`, and `allowSystem` are all `false`, the `mutations` toolset registers `0` tools; requesting `enable` on `mutations` leaves `mutationsEnabledCount: 0` (`mutationsBlockedByPolicy: true`). Calling `enable` or `disable` when dynamic mode is inactive fails closed (`DYNAMIC_TOOLSETS_DISABLED`).
- **Human-in-the-loop confirmation:** `destructive` (`ultra`) and `system` (`pro`+) operations require MCP form elicitation approval (`elicitation/create`) with HMAC-sealed single-use `requestState`. Non-elicitation clients fail closed (`ELICITATION_REQUIRED`) unless `HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM=true` enables the 2-step single-use HMAC `confirmationToken` workflow (5-minute TTL, bound to exact target, command, risk, and arguments). The `Pro` and `Ultra` power-ops tools (`hestia_guided_hardening_apply`, `hestia_apply_profile_firewall`, `hestia_host_sysctl_apply`, `hestia_toolkit_manage`, `hestia_ultra_apt_security_upgrade`, `hestia_ultra_bulk_cleanup`) also default `dry_run: true` and require explicit `confirm: true` to execute mutations.
- **Advisor vs mutation boundary:** `hestia_host_hardening_advisor`, `hestia_guided_hardening_plan`, `hestia_port_exposure_audit`, and `hestia_upgrade_impact_plan` are strictly read-only (`basic` mode) with zero unlisted `sudo -n` calls and never modify system state. Applying automated hardening or profile firewall changes requires `pro`+ opt-in (`hestia_guided_hardening_apply`, `hestia_apply_profile_firewall`, `hestia_host_sysctl_apply`, `hestia_toolkit_manage`, `hestia_harden_apply`) with `dry_run` preview, anti-lockout guards (protecting active SSH and panel `8083` ports), and human confirmation.
- **Non-extracting archive & metadata-only template inspection:** `hestia_backup_archive_inspect` validates archive names strictly against `^[a-zA-Z0-9._-]{3,128}\.tar(?:\.(?:gz|zst|bz2|xz))?$` (rejecting `/`, `\`, `..`, and leading `-`) and executes `tar -tf <archive> | head -n 200` (`--list` mode only, never extracting files or writing to disk). `hestia_web_template_audit` inspects only directory/filename listings via `find` (maxdepth 2) and never reads vhost configuration file contents.
- **Unconditional blocklist:** 15 internal, auth, arbitrary-execution, and raw filesystem helpers (including `v-run-cli-cmd`, `v-check-api-key`, `v-check-user-password`, `v-list-access-key`, `v-open-fs-file`, and `v-open-fs-config`) are permanently blocked (`BLOCKED_COMMAND`). Sensitive single-value lookup keys (`RKEY`, `TWOFA`, `QRCODE`, `MD5`, `PASSWORD`, `HASH`, `SECRET*`, `*_KEY`) are rejected as well.

## Stateless Streamable HTTP & MCP Apps Isolation

- **Stateless Streamable HTTP (`--http` / `HESTIACP_HTTP_ENABLED`):**
  - Binds `127.0.0.1:3100` by default (`HESTIACP_HTTP_HOST`, `HESTIACP_HTTP_PORT`) using `createMcpHandler` in stateless mode (`{ legacy: 'stateless' }`), providing dual-era MCP Streamable HTTP compatibility (`2025-11-25` and `2026-07-28`), returning `405 Method Not Allowed` (`Allow: POST, OPTIONS`) on `GET` and `DELETE` requests to `/mcp`, and disabling `capabilities.tasks` since each HTTP request closes its server instance upon completion.
  - Refuses to start unless `HESTIACP_HTTP_AUTH_TOKEN` contains at least `32` non-whitespace characters; `/mcp` requests verify `Authorization: Bearer <token>` via SHA-256 + `timingSafeEqual` (`401 Unauthorized` with `WWW-Authenticate: Bearer` on failure).
  - Enforces `validateHostHeader` and `validateOriginHeader` (`403 Forbidden` on mismatch; supports extra origins via `HESTIACP_HTTP_ALLOWED_ORIGINS`), caps request bodies at `1 MiB` (`413 Payload Too Large`), sets `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`, bounds `requestTimeout` (`360s`, enforced alongside per-request `AbortController` execution deadlines) / `headersTimeout` (`15s`), and exposes secret-free `GET /healthz`.
  - Reverse-proxy client IP attribution (`HESTIACP_HTTP_TRUSTED_PROXIES`): when unset or when the socket peer is not in the configured IP/CIDR allowlist, `X-Forwarded-For` is ignored and auth-failure throttling uses the direct socket peer address. When a request arrives from an allowlisted proxy IP/CIDR, `X-Forwarded-For` is required to carry a single valid IP literal (missing, comma-separated multi-IP, or malformed values fail closed with `400 Bad Request` instead of falling back to the shared proxy IP).
- **MCP Apps CSP & DOM isolation (`ui://hestiacp/*.html`):**
  - All 3 `text/html;profile=mcp-app` resources declare empty CSP allowlists (`connectDomains: []`, `resourceDomains: []`, `frameDomains: []`, `baseUriDomains: []`) with zero external network requests or remote fonts/scripts.
  - Client scripts construct all DOM nodes exclusively via `document.createElement`, `textContent`, and `document.createTextNode` (zero `innerHTML` usage), validate `event.source === window.parent` on `postMessage` notifications, and sanitize host-supplied CSS custom property values.

## SSH Transport & Concurrency Guardrails

- **No shell interpolation:** OpenSSH is invoked via `execFile('ssh', ..., { shell: false })` with `--` option termination, `BatchMode=yes`, `StrictHostKeyChecking=yes` (default), optional pinned `knownHostsPath`, and POSIX single-quoted arguments.
- **Per-target concurrency & safe retries:** `SshHestiaTransport` bounds concurrent SSH calls via a semaphore (`HESTIACP_SSH_MAX_CONCURRENT`, default `4`, clamped `1..16`, queue cap `64`) and restricts transient exit-`255` retries (`HESTIACP_SSH_READ_RETRIES`, default `1`, clamped `0..2`) strictly to verified read-only methods (never mutations, toolkit/overlay executions, `SIGTERM` timeouts, or buffer overflows).
- **Optional SSH ControlMaster (POSIX only):** Set `HESTIACP_SSH_CONTROL_MASTER=true` (or `"sshControlMaster": true` in `servers.json`) to reuse a private `0700` control socket under `os.tmpdir()`, reducing SSH handshake latency during multi-probe sweeps. Automatically disabled on `win32`.

## 100% Literal Least-Privilege Sudoers (`doctor --print-sudoers`)

Prefer `HESTIACP_SSH_EXEC_MODE=sudo` with a dedicated unprivileged OS account (`hestia-mcp`) instead of direct `root` SSH login.

Ubuntu 22.04 ships `sudo 1.9.9` (no PCRE regex support) and Ubuntu 26.04 ships `sudo-rs` (rejects regexes, mid-argument wildcards, and `Defaults !requiretty`). To ensure portability across all 5 official HestiaCP 1.10.10 distributions, `hestiacp-mcp` uses **100% literal sudoers rules** (see [Platform Compatibility Matrix](./platform-compatibility.md)):

- **Generate per host and mode:** Run `hestiacp-mcp doctor --print-sudoers --probe --mode <basic|medium|pro|ultra>` (optionally `--target <id>`, `--user <name>`, `--include-mutations`, `--include-write`, `--include-toolkit-ops`, `--include-overlay`, or `--json`). `--mode basic` emits read-only rules, `--mode medium` enables `--include-write`, and `--mode pro` / `--mode ultra` enable `--include-write`, `--include-mutations`, and `--include-toolkit-ops`. The generator tailors rules to detected binaries, web/mail/DB/FTP stack, PHP-FPM versions, companion toolkit presence, and optional `HESTIACP_OVERLAY_DIR` entries.
- **Reference drop-in:** [`examples/sudoers.hestiacp-mcp.example`](../examples/sudoers.hestiacp-mcp.example) is generated for a reference Debian 12 HestiaCP stack.

### Sudoers Hardening Rules

1. **Zero PCRE regexes or mid-argument globs:**
   - Never use `^...$` PCRE rules or mid-argument `*` globs.
   - All zero-argument commands append explicit `""` so `sudo >= 1.9.9` and `sudo-rs` reject unexpected arguments or flags.
   - Standalone trailing `*` appears ONLY on allowlisted variable-argument `/usr/local/hestia/bin/v-*` commands (fixed-format reads are pinned to `json`).
   - Never use `NOPASSWD: ALL`, `/bin/sh`, `/usr/bin/mariadb`, or wildcard `/usr/sbin/sysctl *`. Sysctl reads use explicit per-key `/usr/sbin/sysctl -n <key>` literals.
   - Log tailing (`hestia_tail_log`, `hestia_search_logs`) and `journalctl` (`hestia_host_journal_read`) round line counts up to fixed buckets (`50 | 100 | 200 | 500` for `tail`, `50 | 100 | 200` for `journalctl`) so every invocation maps to an exact literal rule.
   - IPv6 firewall guard detection uses `/usr/sbin/ip6tables -S INPUT` and `/usr/sbin/nft list tables ip6`.
2. **Read-only journald access:** Add `hestia-mcp` to the `systemd-journal` group (`usermod -aG systemd-journal hestia-mcp`) so `hestia_host_journal_read` avoids unnecessary `sudo` overhead.
3. **Variable-IP IDS mutations (`SUDO_LITERAL_UNSUPPORTED`):**
   - `fail2ban-client set <jail> unbanip <ip>` and `cscli decisions add/delete --ip <ip>` take arbitrary IP arguments that cannot be represented in literal sudoers without wildcards.
   - When `HESTIACP_SSH_EXEC_MODE=sudo` is active, `hestia_host_ids_ban_control` fails closed with `reasonCode: "SUDO_LITERAL_UNSUPPORTED"` and directs operators to either `hestia_harden_unban` (`v-harden-server --unban` when companion `hestiacp-toolkit` is installed for CrowdSec unbans), `HESTIACP_SSH_EXEC_MODE=direct`, or HestiaCP's own `hestia_delete_firewall_ban` (`v-delete-firewall-ban`) / `hestia_add_firewall_ban` (`v-add-firewall-ban`).
   - Similarly, per-message Exim queue actions (`thaw_message`, `deliver_message`, `remove_message`) require `direct` mode, while `flush_queue` (`exim4 -qff`) has a literal rule.
4. **Opt-in Host & HestiaCP System Control mutations:** Commented out by default (uncommented with `--include-mutations` or `--mode pro` / `--mode ultra`). Uses explicit `/usr/bin/systemctl <verb> <unit>` literals (omitting `ssh`/`sshd`/`systemd-journald`/`rsyslog`, omitting `stop` on `hestia`/`fail2ban`/`crowdsec`/`cron`, and omitting `reload` on non-reloadable services), exact `journalctl --vacuum-*` literals, `/usr/bin/apt-get update` (`refresh_package_lists`), `/usr/bin/apt-get clean`, and HestiaCP PHP/webmail/update literals (`v-add-web-php *`, `v-delete-web-php *`, `v-change-sys-php *`, `v-add-sys-roundcube ""`, `v-add-sys-snappymail ""`, `v-delete-sys-snappymail ""`, `v-add-sys-pma-sso ""`, `v-delete-sys-pma-sso ""`, `v-update-sys-hestia-all ""`).

5. **Opt-in Curated Write, Destructive, Pro/Ultra & Direct-Only Addons:**
   - Pass `--include-write` to uncomment the `54` curated `write`-tier HestiaCP CLI rules (excluding cron-creation, `destructive`, and `system` commands).
   - Pass `--include-toolkit-ops` to uncomment companion toolkit parameterized literals (`v-fix-web-permissions *`, `v-harden-server --unban *`, `v-harden-server --whitelist *`, `v-optimize-fail2ban --unban *`, `v-restic-manager --export-tar *`, `v-prune-backups *`).
   - Pass `--include-overlay` alongside `HESTIACP_OVERLAY_DIR` to emit 100% literal rules for configured overlay binaries and bounded `head -c` status files, validating every argument strictly against `/^[A-Za-z0-9._:/=+-]+$/` (preventing `Cmnd_List` comma/wildcard injection).
   - `hestia_guided_hardening_apply` and `hestia_apply_profile_firewall` delegate to allowlisted toolkit and HestiaCP firewall CLI binaries (`v-harden-server`, `v-optimize-fail2ban`, `v-optimize-logrotate`, `v-add-exim-limit`, `v-add-firewall-rule`, `v-delete-firewall-rule`, `v-update-firewall`) covered under `--mode pro` / `--mode ultra` literal sudoers.
   - `hestia_wp_block_xmlrpc`, `hestia_wp_rotate_salts`, `hestia_quarantine_docroot_artifacts`, `hestia_host_hygiene_cleanup`, `hestia_host_sysctl_apply`, `hestia_toolkit_manage`, `hestia_ultra_apt_security_upgrade`, and `hestia_ultra_bulk_cleanup` perform system file writes, git/package lifecycle operations, or multi-target cleanups that require `sshExecMode: "direct"` (failing closed with `SUDO_LITERAL_UNSUPPORTED` in `sudo` mode to avoid granting broad root shell/apt/tee wildcards in sudoers).

### Installation & Validation

```bash
# Generate host-tailored literal sudoers via SSH probe (recommended)
node dist/index.js doctor --print-sudoers --probe --mode basic > /tmp/hestiacp-mcp.sudoers

# Or start from the reference example
sudo install -m 0440 -o root -g root /tmp/hestiacp-mcp.sudoers /etc/sudoers.d/hestiacp-mcp
sudo visudo -cf /etc/sudoers.d/hestiacp-mcp
```

Run `hestiacp-mcp doctor --security` locally after configuring SSH keys, `known_hosts`, `servers.json`, or `HESTIACP_AUDIT_LOG`. See [SECURITY.md](../SECURITY.md) for the complete threat model.
