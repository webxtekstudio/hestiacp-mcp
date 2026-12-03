# Tools, Resources & Prompts Reference

`@webxtekstudio/hestiacp-mcp` organizes its MCP surface into selectable toolsets (`HESTIACP_TOOLSETS`) and strict risk tiers (`read`, `write`, `destructive`, `system`, `blocked`).

## Surface Profiles & Tool Counts

| Profile / Env | Enabled Toolsets | Policy Flags | Total Tools |
| :--- | :--- | :--- | :--- |
| `HESTIACP_TOOLSETS=minimal` | `core`, `knowledge` (+ read meta-tools) | Read-only | `33` |
| `HESTIACP_TOOLSETS=ops` | `core`, `diagnostics`, `forensics`, `serverops`, `host`, `upgrade`, `knowledge` (+ read meta-tools) | Read-only | `68` |
| Default (`all`) | All toolsets (mutations gated off by default) | Read-only | `79` |
| Default + `HESTIACP_ALLOW_WRITE=true` | All toolsets | `write` enabled | `101` |
| Full Opt-In (`all`) | All toolsets | `write` + `destructive` + `system` | `127` |

Note: `overlay` registers up to `3` additional tools (`hestia_list_overlay_commands`, `hestia_run_overlay_command`, `hestia_read_overlay_status`) only when `HESTIACP_OVERLAY_DIR` defines commands or status files.

---

## Toolsets Overview

### 1. `core` + Meta-Tools (28 Read, 26 Curated Mutations, 4+3 Meta-Tools)

**Curated Read-Only (`28` tools, always enabled in `minimal`, `ops`, `all`):**
- **System & Network (7):** `hestia_get_system_overview`, `hestia_list_services`, `hestia_get_sys_config`, `hestia_list_sys_ips`, `hestia_list_firewall_rules`, `hestia_list_firewall_bans`, `hestia_list_php_versions`
- **Users (4):** `hestia_list_users`, `hestia_get_user`, `hestia_list_user_packages`, `hestia_get_user_stats`
- **Web & SSL (5):** `hestia_list_web_domains`, `hestia_get_web_domain`, `hestia_get_web_domain_ssl`, `hestia_list_web_templates`, `hestia_list_web_backend_templates`
- **DNS (2):** `hestia_list_dns_domains`, `hestia_list_dns_records`
- **Mail & SSL (4):** `hestia_list_mail_domains`, `hestia_list_mail_accounts`, `hestia_get_mail_account` (`MD5` hash redacted), `hestia_get_mail_domain_ssl` (private key redacted)
- **Databases & Cron (3):** `hestia_list_databases`, `hestia_get_db_status`, `hestia_list_cron_jobs`
- **Backups (3):** `hestia_list_backups`, `hestia_list_restic_backups`, `hestia_list_backup_exclusions`

**Catalog Meta-Tools (`4` read always registered; `3` mutation runners opt-in):**
- `hestia_search_commands`: Search the 526-command HestiaCP catalog by keyword, domain, risk class, or blocked status.
- `hestia_describe_command`: Inspect exact positional arguments, types, JSON support, long-running flag, risk class, and policy executability.
- `hestia_run_read`: Execute any `read`-classified catalog command with strict argument validation and redaction.
- `hestia_get_capabilities`: Inspect catalog stats, surface tool counts, active policy flags, client elicitation support, redacted target summaries, and per-target `platform` compatibility summaries (cached `PlatformProfile` metadata when probed, or clean `unprobed` status with zero added latency).
- `hestia_run_write` (`allowWrite`): Execute `write`-classified catalog commands with optional `dryRun` preview.
- `hestia_run_destructive` (`allowDestructive` + human confirmation): Execute `destructive`-classified catalog commands.
- `hestia_run_system` (`allowSystem` + human confirmation): Execute `system`-classified catalog commands.

**Curated Mutations (`26` tools, requires `mutations` toolset + matching policy flag):**
- **Write (`18`, `allowWrite`):** `hestia_add_web_domain`, `hestia_add_web_domain_alias`, `hestia_add_letsencrypt_domain`, `hestia_rebuild_web_domain`, `hestia_suspend_web_domain`, `hestia_unsuspend_web_domain`, `hestia_change_web_domain_php`, `hestia_change_web_domain_tpl`, `hestia_add_dns_record`, `hestia_change_dns_record`, `hestia_add_mail_domain`, `hestia_add_mail_account`, `hestia_change_mail_account_quota`, `hestia_add_database`, `hestia_add_cron_job`, `hestia_backup_user`, `hestia_backup_user_restic`, `hestia_rebuild_user`
- **Destructive (`3`, `allowDestructive` + confirmation):** `hestia_delete_web_domain`, `hestia_delete_dns_record`, `hestia_delete_database`
- **System (`5`, `allowSystem` + confirmation):** `hestia_restart_service`, `hestia_delete_firewall_ban`, `hestia_add_firewall_ban`, `hestia_update_firewall`, `hestia_update_letsencrypt_ssl`

---

### 2. `host` (Linux Host Intelligence & Control Plane: 9 Read + 4 System)

Typed, shell-safe SSH tools for general Linux host administration and cross-signal host intelligence alongside HestiaCP.

**Read-Only (`9` tools, included in `ops` and `all`):**
- `hestia_host_systemd_inspect`: Inspect core Hestia/Linux unit summaries, failed units, timers, bounded `systemctl show -p` properties (never dumps `Environment=`), or `view: "security"` (`systemd-analyze security <unit> --no-pager`) returning exposure score and top missing hardening directives for allowlisted units (degrades cleanly when PID 1 systemd is absent).
- `hestia_host_journal_read`: Read bounded `journalctl` entries by allowlisted unit, `kernel`, or `system_errors`, with optional fixed-string `grep -F -i` filtering. Requested `lines` are rounded up to literal sudoers-safe buckets (`50 | 100 | 200`, returning `linesBucket`; overall line bucketing across log/journal tools uses `50 | 100 | 200 | 500`).
- `hestia_host_resources_inspect`: Inspect top CPU/memory processes (`ps` `comm` only, zero `args`/`environ`), filesystem mounts (`df -hP`), and allowlisted directory disk hotspots (`du -x -m`). Tolerates both GNU and Ubuntu `26.04` `uutils` coreutils output.
- `hestia_host_network_inspect`: Inspect interfaces (`ip -br addr`), routes (`ip route`), listening sockets (`ss -tuln` without `-p`), and filtered `/etc/resolv.conf` (`nameserver`/`search`/`domain` lines).
- `hestia_host_schedule_and_apt_inspect`: Inspect cron directory `stat` metadata (never raw cron contents), simulated `apt-get -s upgrade` counts, `apt-mark showhold`, last APT `End-Date`, and `/var/run/reboot-required` state.
- `hestia_host_tls_audit`: Inspect local service TLS certificates on `:8083`, `:465`, `:587` (`-starttls smtp`), `:993`, and optional `:443` for a verified hosted domain using server-validated IP resolution (`127.0.0.1` fallback).
- `hestia_host_hardening_advisor`: Native read-only hardening advisor evaluating correlated effective-state checks (`HX-<CAT>-NNN` across `SSH`, `KRN`, `FW`, `FS`, `PATCH`, `WEB`) using the target's `PlatformProfile` and `advisor.acceptedChecks`. Returns findings sorted by descending deterministic `riskScore` (`severity x exposure x exploitability`), evidence, `lockoutRisk` warnings, and 2-way remediations (toolkit command when `v-harden-server` is installed, else distro-specific manual steps).
- `hestia_host_access_inventory`: Audit login-shell accounts (`/etc/passwd`), `UID 0` accounts, `sudo`/`adm` group members, SSH `authorized_keys` SHA-256 fingerprints (`ssh-keygen -lf`, never raw key material), cross-user key reuse, keys missing `from=` restrictions, non-Hestia shell accounts, inactive accounts (`> 90` days), and top auth-failure source IPs cross-referenced against active Fail2Ban/CrowdSec bans.
- `hestia_host_tuning_advisor`: Measure per-version PHP-FPM average RSS and `pm.max_children` exhaustion hits, calculate recommended `max_children` with memory headroom, compare MariaDB `innodb_buffer_pool_size` against data footprint, inspect swap/`vm.swappiness` and recent OOM kills, and check NTP sync (`timedatectl`).

**System Mutations (`4` tools, requires `host` + `mutations` + `HESTIACP_ALLOW_SYSTEM=true` + SSH + human confirmation):**
- `hestia_host_service_control`: Run `start`, `stop`, `restart`, or `reload` on allowlisted service units (`ssh`/`sshd`/`systemd-journald`/`rsyslog` excluded; critical security units block `stop`; non-reloadable units block `reload`). Enforces pre-flight syntax checks (`nginx -t`, `apache2ctl -t`, `named-checkconf`, `crowdsec -t`, `exim4 -bV`, `doveconf -n`, `php-fpmX.Y -t`) before `reload`/`restart`.
- `hestia_host_ids_ban_control`: Unban IPs in Fail2Ban (`fail2ban-client set <jail> unbanip <ip>`) or add/delete CrowdSec IP bans (`cscli decisions add|delete`). In SSH `sudo` mode, fails closed with `SUDO_LITERAL_UNSUPPORTED` because variable-IP CLI arguments cannot be expressed in literal sudoers (use `direct` mode or `hestia_delete_firewall_ban` / `hestia_add_firewall_ban`).
- `hestia_host_exim_queue_control`: Flush the Exim queue (`-qff`) or thaw (`-Mt`), deliver (`-M`), or remove (`-Mrm`) up to 20 validated Exim message IDs (per-message actions require `direct` mode; `flush_queue` works in both `sudo` and `direct`).
- `hestia_host_maintenance_cleanup`: Run bounded `journalctl --vacuum-time=<1d..30d>`, `journalctl --vacuum-size=<100M..2G>`, `apt_clean` (`apt-get clean`), or `refresh_package_lists` (`apt-get update`).

---

### 3. `diagnostics`, `forensics` & `serverops` (24 Read-Only Tools)

- **`diagnostics` (`5` tools):**
  - `hestia_tail_log`: Tail logs from 17 allowlisted service, toolkit, and domain logs over SSH, rounding `lines` up to fixed literal buckets (`50 | 100 | 200 | 500`, returning `linesBucket`).
  - `hestia_exim_queue_status`: Inspect Exim queue count and bounded summary (`-bpc` / `-bp | head -n 50`).
  - `hestia_health_snapshot`: Collect uptime, root disk, memory, failed systemd units, Hestia services, and firewall bans.
  - `hestia_ssl_expiry_audit`: Audit web and mail TLS certificate expiration dates with private keys stripped.
  - `hestia_backup_freshness`: Analyze per-user backup RPO age from `v-list-user-backups`, highlight users with zero backups, classify local vs off-host/remote/B2/Restic backups, check latest Restic snapshot/verification state when toolkit scripts exist, and forecast days until `/backup` fills.
- **`forensics` (`9` tools):**
  - `hestia_search_logs`: Bounded fixed-string (`grep -F -i`) search across allowlisted logs with line bucketing (`50 | 100 | 200 | 500`, returning `linesBucket`).
  - `hestia_cross_log_correlate`: Correlate an IP, domain, or fixed query across logs, firewall bans, CrowdSec, and Fail2Ban.
  - `hestia_security_posture`: Inspect `sshd -T`, explicit `sysctl -n` parameters, IPv6 firewall guard, and pending APT security upgrades.
  - `hestia_crowdsec_status`: Retrieve CrowdSec active decisions, bouncers, and recent alerts (`json`).
  - `hestia_fail2ban_jails`: Inspect active Fail2Ban jails and per-jail banned IPs.
  - `hestia_php_fpm_status`: Inspect active PHP-FPM services, worker `comm` counts, and INI limits.
  - `hestia_web_attack_digest`: Aggregate 5xx spikes, `wp-login.php`/`xmlrpc.php` probes, and top source IPs from access logs.
  - `hestia_wordpress_audit`: Metadata-only permissions, XML-RPC Nginx guard, exposed archive check, and server-side SHA-256 `duplicateSalts` detection (computes SHA-256 of `wp-config.php` salt lines on-host so zero salt secrets leave the server).
  - `hestia_docroot_exposure_scan`: Bounded metadata scan across user docroots for `.env*`, `.git/`, `*.sql`, `*.bak*`, `*.zip`/`*.tar.gz`, private keys, `root:root` files, and world-writable `.htaccess`, plus pinned-IP HTTP `HEAD` confirmation (`exposed` vs `present-but-blocked` vs `not-probed`, zero body reads, zero caller-supplied IPs).
- **`serverops` (`10` tools):**
  - `hestia_deep_host_diagnostics`: Inodes, mount flags, Linux PSI pressure, NTP sync, reboot-required state, 24h OOM kills, and `/var/log` size.
  - `hestia_threat_hunt_snapshot`: Metadata-only sockets, fileless/deleted executables, kernel-thread masquerade check, `/etc/ld.so.preload` stat, `/tmp` executables, PHP in `wp-content/uploads`, and 48h persistence changes.
  - `hestia_mail_deliverability_audit`: Exim paniclog size, frozen/queued counts, ClamAV signature freshness, SPF/DMARC/DKIM/MX, and IPv4 DNSBL checks.
  - `hestia_vhost_http_probe`: Batched, nonce-isolated HTTPS vhost probes (`VHOST_BATCH_SIZE = 8`, max 40 domains) pinning `--resolve <domain>:443:<verifiedHostIp>` (`127.0.0.1` fallback) without following redirects.
  - `hestia_mariadb_health`: Daemon liveness, connection utilization, slow queries, uptime, and 24h crash markers.
  - `hestia_fleet_health_matrix`: Bounded-concurrency multi-target reachability, version drift, services, and firewall bans.
  - `hestia_recent_audit_events`: Inspect the bounded 200-entry redacted in-memory audit ledger.
  - `hestia_host_scorecard`: 0-100 deterministic health and hardening scorecard (`healthy` / `degraded` / `critical`) powered by the shared `hestia_host_hardening_advisor` engine + live service/resource telemetry (preserving `api-partial` fallback).
  - `hestia_ops_snapshot`: Stateless, redacted host baseline digest (`<= 128 KiB`, `schemaVersion: 2` with optional `hardening` check summaries).
  - `hestia_ops_diff`: Pure-local change-window regression detector comparing two snapshots (`<= 256 KiB` cap, supporting both `v1` and `v2` snapshots, reporting `hardeningRegressions` and `hardeningFixes` while respecting `advisor.acceptedChecks`).

---

### 4. `toolkit`, `upgrade` & `knowledge`

- **`toolkit` (`webxtekstudio/hestiacp-useful-tools`, `11` read + `15` opt-in mutations):**
  - **Read (`11`):** `hestia_useful_tools_status`, `hestia_verify_backups`, `hestia_backup_verify_status`, `hestia_security_audit`, `hestia_system_report`, `hestia_mail_forward_audit`, `hestia_fail2ban_status`, `hestia_restic_status`, `hestia_harden_status`, `hestia_backup_retention_preview` (`v-prune-backups --dry-run`), `hestia_exim_limit_status` (native Exim template marker, `exim -bP message_size_limit`, and monitor cron inspection)
  - **Write (`3`, `allowWrite`):** `hestia_fix_web_permissions` (`--all` forbidden), `hestia_restic_export_tar`, `hestia_backup_retention_apply` (`v-prune-backups --apply` with `dryRun` + confirmation)
  - **System (`12`, `allowSystem` + confirmation):** `hestia_clean_garbage`, `hestia_harden_heal`, `hestia_harden_apply`, `hestia_harden_unban`, `hestia_harden_whitelist`, `hestia_fail2ban_optimize`, `hestia_fail2ban_unban`, `hestia_logrotate_optimize`, `hestia_restic_run_daily`, `hestia_patch_nginx_txt_nocache`, `hestia_github_mirror_sync`, `hestia_exim_limit_apply` (`v-add-exim-limit` with MCP-side `dryRun` diff/backup preview + confirmation)
- **`upgrade` (`2` read):** `hestia_upgrade_check`, `hestia_upgrade_verify_post`
- **`knowledge` (`1` read):** `hestia_get_guide`

---

## MCP Resources, Completions & Prompts

- **Static Resources (`19`) + Template (`1`):**
  - `hestia://capabilities`, `hestia://audit/recent`, `hestia://targets`
  - `16` bundled operational knowledge guides exposed both statically (`hestia://knowledge/<slug>`) and via `hestia://knowledge/{topic}` (plus any overlay guides)
  - Native `completion/complete` on knowledge `{topic}` slugs and prompt `targetId` names (100-item cap, control-character filtered, offline, zero secret leakage)
- **Operational Prompts (`12`):**
  - `hestia_diagnose_exim`, `hestia_diagnose_backups`, `hestia_diagnose_web_php`, `hestia_diagnose_ssl_dns`, `hestia_post_upgrade_checklist`, `hestia_routine_maintenance`, `hestia_wordpress_security_checklist`, `hestia_incident_triage`, `hestia_full_sre_audit`, `hestia_compromise_triage`, `hestia_host_triage` (starts with `hestia_host_hardening_advisor` and `hestia_host_access_inventory`), `hestia_hardening_review` (runs `hestia_host_hardening_advisor`, prioritizes risk score, previews `v-harden-server --dry-run` or distro manual steps, and recommends `hestia_ops_snapshot` v2 before/after)
