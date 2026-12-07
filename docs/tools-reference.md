# Tools, Resources & Prompts Reference

`@webxtekstudio/hestiacp-mcp` organizes its MCP surface into selectable toolsets (`HESTIACP_TOOLSETS`) and strict risk tiers (`read`, `write`, `destructive`, `system`, `blocked`).

## Surface Profiles & Tool Counts

| Profile / Env | Enabled Toolsets | Policy Mode / Flags | Total Tools |
| :--- | :--- | :--- | :--- |
| `HESTIACP_TOOLSETS=compact` | Layer 2 meta-tools only (`[]` curated toolsets) | `basic` (Read-only) | `5` (`6` with `dynamic`) |
| `HESTIACP_TOOLSETS=minimal` | `core`, `knowledge` (+ read meta-tools) | `basic` (Read-only) | `46` |
| `HESTIACP_TOOLSETS=dynamic` | Starter: `core`, `knowledge` (+ `hestia_manage_toolsets`) | `basic` (Read-only) | `47` initial (`46` + `hestia_manage_toolsets`, toggles up to `107`) |
| `HESTIACP_TOOLSETS=ops` | `core`, `diagnostics`, `forensics`, `serverops`, `host`, `upgrade`, `knowledge` (+ read meta-tools) | `basic` (Read-only) | `94` |
| Default (`all`, `HESTIACP_MODE=basic`) | All toolsets (mutations gated off by default) | `basic` (Read-only) | `106` |
| `HESTIACP_MODE=medium` (`all`) | All toolsets | `write` enabled (`allowWrite=true`) | `160` |
| `HESTIACP_MODE=pro` (`all`) | All toolsets | `write` + `system` enabled (recommended for sysadmins) | `203` |
| `HESTIACP_MODE=ultra` (`all`) | All toolsets | `write` + `system` + `destructive` enabled | `229` |

Note: `overlay` registers up to `3` additional tools (`hestia_list_overlay_commands`, `hestia_run_overlay_command`, `hestia_read_overlay_status`) only when `HESTIACP_OVERLAY_DIR` defines commands or status files. In `dynamic` mode (`HESTIACP_TOOLSETS=dynamic` or `HESTIACP_DYNAMIC_TOOLSETS=true`), `hestia_manage_toolsets` is registered alongside `tools.listChanged: true` and can toggle pre-registered non-mutation toolsets at runtime without ever bypassing policy flags for `mutations`.

---

## Toolsets Overview

### 1. `core` + Meta-Tools (Curated Read, Curated Mutations, Meta-Tools, +1 Dynamic Control)

**Curated Read-Only (always enabled in `minimal`, `dynamic`, `ops`, `all`):**
- **System & Network (10):** `hestia_get_system_overview`, `hestia_list_services`, `hestia_get_sys_config`, `hestia_list_sys_ips`, `hestia_list_firewall_rules`, `hestia_list_firewall_bans`, `hestia_list_firewall_ipsets`, `hestia_list_sys_hestia_updates`, `hestia_list_php_versions`, `hestia_list_access_keys` (`v-list-access-keys` metadata list only; `v-list-access-key` stays permanently blocked)
- **Users (6):** `hestia_list_users`, `hestia_get_user`, `hestia_list_user_packages`, `hestia_get_user_stats`, `hestia_list_user_ssh_keys`, `hestia_list_user_log`
- **Web & SSL (6):** `hestia_list_web_domains`, `hestia_get_web_domain`, `hestia_get_web_domain_ssl`, `hestia_list_web_templates`, `hestia_list_web_backend_templates`, `hestia_list_web_proxy_templates`
- **DNS (3):** `hestia_list_dns_domains`, `hestia_list_dns_records`, `hestia_list_dnssec_public_key` (`v-list-dnssec-public-key`)
- **Mail & SSL (5):** `hestia_list_mail_domains`, `hestia_list_mail_accounts`, `hestia_get_mail_account` (`MD5` hash redacted), `hestia_get_mail_domain_ssl` (private key redacted), `hestia_get_mail_domain_dkim_dns`
- **Databases & Cron (4):** `hestia_list_databases`, `hestia_list_database_hosts`, `hestia_get_db_status`, `hestia_list_cron_jobs`
- **Backups (6):** `hestia_list_backups`, `hestia_list_restic_backups`, `hestia_list_restic_files`, `hestia_list_backup_exclusions`, `hestia_list_backup_hosts` (`v-list-backup-host`), `hestia_list_backup_hosts_restic` (`v-list-backup-host-restic`)

**Catalog & Runtime Meta-Tools (`5` read always registered; `hestia_manage_toolsets` in dynamic mode; `3` mutation runners opt-in):**
- `hestia_search_commands`: Search the 526-command HestiaCP catalog by keyword, domain, risk class, or blocked status.
- `hestia_describe_command`: Inspect exact positional arguments, types, JSON support, long-running flag, risk class, and policy executability.
- `hestia_run_read`: Execute any `read`-classified catalog command with strict argument validation and redaction.
- `hestia_run_batch_read`: Execute up to `10` `read`-classified catalog commands sequentially in one MCP turn with fail-closed prechecks and redaction.
- `hestia_get_capabilities`: Inspect catalog stats, surface tool counts, active policy flags, client elicitation support, redacted target summaries, and per-target `platform` compatibility summaries (cached `PlatformProfile` metadata when probed, or clean `unprobed` status with zero added latency).
- `hestia_manage_toolsets` (`HESTIACP_TOOLSETS=dynamic` or `HESTIACP_DYNAMIC_TOOLSETS=true`): List, enable, or disable pre-registered toolsets at runtime (`action: "list" | "enable" | "disable"`, `toolsets: [...]`) and emit `notifications/tools/list_changed`. Fails closed on `mutations` when `allowWrite`, `allowDestructive`, and `allowSystem` are disabled.
- `hestia_run_write` (`allowWrite`): Execute `write`-classified catalog commands with optional `dryRun` preview.
- `hestia_run_destructive` (`allowDestructive` + human confirmation): Execute `destructive`-classified catalog commands.
- `hestia_run_system` (`allowSystem` + human confirmation): Execute `system`-classified catalog commands.

**Curated Mutations (requires `mutations` toolset + matching policy flag):**
- **Write (`allowWrite` / `medium`+):** `hestia_add_user`, `hestia_set_user_suspension`, `hestia_change_user_package`, `hestia_change_user_password`, `hestia_add_user_ssh_key`, `hestia_enable_user_sftp_jail`, `hestia_add_user_2fa` (`v-add-user-2fa`), `hestia_add_web_domain`, `hestia_add_web_domain_alias`, `hestia_add_letsencrypt_domain`, `hestia_rebuild_web_domain`, `hestia_suspend_web_domain`, `hestia_unsuspend_web_domain`, `hestia_change_web_domain_php`, `hestia_change_web_domain_tpl`, `hestia_change_web_domain_proxy_tpl`, `hestia_enable_web_domain_ssl_policy`, `hestia_enable_fastcgi_cache`, `hestia_purge_nginx_cache`, `hestia_add_web_domain_redirect`, `hestia_add_web_domain_ftp`, `hestia_change_web_domain_ftp_password`, `hestia_add_dns_domain`, `hestia_set_dns_domain_suspension`, `hestia_add_dns_record`, `hestia_change_dns_record`, `hestia_change_dns_domain_dnssec` (`v-change-dns-domain-dnssec`), `hestia_add_mail_domain`, `hestia_set_mail_domain_suspension`, `hestia_change_mail_domain_catchall`, `hestia_enable_mail_domain_dkim`, `hestia_add_mail_domain_webmail` (`v-add-mail-domain-webmail`), `hestia_add_mail_account`, `hestia_add_mail_account_alias`, `hestia_add_mail_account_forward`, `hestia_add_mail_account_autoreply`, `hestia_change_mail_account_password`, `hestia_change_mail_account_quota`, `hestia_set_mail_account_suspension`, `hestia_add_database`, `hestia_set_database_suspension`, `hestia_change_database_password`, `hestia_dump_database`, `hestia_set_cron_job_suspension`, `hestia_backup_user`, `hestia_backup_user_restic`, `hestia_schedule_user_backup`, `hestia_update_backup_exclusions` (`v-update-user-backup-exclusions`), `hestia_rebuild_user`
- **Destructive (`allowDestructive` / `ultra` + confirmation):** `hestia_delete_user` (with pre-flight blast-radius `dryRun` summary), `hestia_delete_web_domain` (with pre-flight blast-radius `dryRun` summary), `hestia_delete_web_domain_alias`, `hestia_delete_web_domain_ssl`, `hestia_disable_web_domain_ssl_policy`, `hestia_delete_web_domain_redirect`, `hestia_disable_fastcgi_cache`, `hestia_delete_web_domain_ftp`, `hestia_delete_dns_domain`, `hestia_delete_dns_record`, `hestia_delete_mail_domain`, `hestia_delete_mail_domain_webmail` (`v-delete-mail-domain-webmail`), `hestia_delete_mail_account_alias`, `hestia_delete_mail_account_forward`, `hestia_delete_mail_account_autoreply`, `hestia_delete_mail_account`, `hestia_delete_database`, `hestia_delete_user_ssh_key`, `hestia_disable_user_sftp_jail`, `hestia_delete_user_2fa` (`v-delete-user-2fa`), `hestia_delete_cron_job`, `hestia_delete_user_backup`
- **System (`allowSystem` / `pro`+ + confirmation):** `hestia_restart_service`, `hestia_delete_firewall_ban`, `hestia_add_firewall_ban`, `hestia_add_firewall_rule`, `hestia_delete_firewall_rule`, `hestia_add_cron_job`, `hestia_change_user_shell`, `hestia_update_firewall`, `hestia_update_letsencrypt_ssl`, `hestia_restore_user`, `hestia_restore_user_restic`, `hestia_restore_web_domain` (`v-restore-web-domain`), `hestia_restore_web_domain_restic` (`v-restore-web-domain-restic`), `hestia_restore_database_restic` (`v-restore-database-restic`), `hestia_sync_dns_cluster` (`v-sync-dns-cluster`), `hestia_manage_web_php` (`v-add-web-php` / `v-delete-web-php`), `hestia_change_sys_php` (`v-change-sys-php`), `hestia_manage_webmail_client` (`v-add-sys-roundcube` / `v-add-sys-snappymail` / `v-delete-sys-snappymail`), `hestia_set_pma_sso` (`v-add-sys-pma-sso` / `v-delete-sys-pma-sso`), `hestia_update_sys_hestia_all` (`v-update-sys-hestia-all`)

---

### 2. `host` (Linux Host Intelligence & Control Plane: 11 Read + 1 Write + 8 System + 2 Ultra)

Typed, shell-safe SSH tools for general Linux host administration, hygiene, guided hardening, OS lifecycle, and cross-signal host intelligence alongside HestiaCP.

**Read-Only (`11` tools, included in `ops` and `all`):**
- `hestia_host_systemd_inspect`: Inspect core Hestia/Linux unit summaries, failed units, timers, bounded `systemctl show -p` properties (never dumps `Environment=`), or `view: "security"` (`systemd-analyze security <unit> --no-pager`) returning exposure score and top missing hardening directives for allowlisted units (degrades cleanly when PID 1 systemd is absent).
- `hestia_host_journal_read`: Read bounded `journalctl` entries by allowlisted unit, `kernel`, or `system_errors`, with optional fixed-string `grep -F -i` filtering. Requested `lines` are rounded up to literal sudoers-safe buckets (`50 | 100 | 200`, returning `linesBucket`; overall line bucketing across log/journal tools uses `50 | 100 | 200 | 500`).
- `hestia_host_resources_inspect`: Inspect top CPU/memory processes (`ps` `comm` only, zero `args`/`environ`), filesystem mounts (`df -hP`), and allowlisted directory disk hotspots (`du -x -m`). Tolerates both GNU and Ubuntu `26.04` `uutils` coreutils output.
- `hestia_host_network_inspect`: Inspect interfaces (`ip -br addr`), routes (`ip route`), listening sockets (`ss -tuln` without `-p`), and filtered `/etc/resolv.conf` (`nameserver`/`search`/`domain` lines).
- `hestia_host_schedule_and_apt_inspect`: Inspect cron directory `stat` metadata (never raw cron contents), simulated `apt-get -s upgrade` counts, `apt-mark showhold`, last APT `End-Date`, and `/var/run/reboot-required` state.
- `hestia_host_tls_audit`: Inspect local service TLS certificates on `:8083`, `:465`, `:587` (`-starttls smtp`), `:993`, and optional `:443` for a verified hosted domain using server-validated IP resolution (`127.0.0.1` fallback).
- `hestia_host_hardening_advisor`: Native read-only hardening advisor evaluating correlated effective-state checks (`HX-<CAT>-NNN` across `SSH`, `KRN`, `FW`, `FS`, `PATCH`, `WEB`, including `HX-WEB-007` proxy real-IP / Cloudflare origin trust hygiene) using the target's `PlatformProfile` and `advisor.acceptedChecks`. Returns findings sorted by descending deterministic `riskScore` (`severity x exposure x exploitability`), evidence, `lockoutRisk` warnings, and 2-way remediations (toolkit command when `v-harden-server` is installed, else distro-specific manual steps). Linked to MCP App `ui://hestiacp/hardening-advisor.html`.
- `hestia_host_access_inventory`: Audit login-shell accounts (`/etc/passwd`), `UID 0` accounts, `sudo`/`adm` group members, SSH `authorized_keys` SHA-256 fingerprints (`ssh-keygen -lf`, never raw key material), cross-user key reuse, keys missing `from=` restrictions, non-Hestia shell accounts, inactive accounts (`> 90` days), and top auth-failure source IPs cross-referenced against active Fail2Ban/CrowdSec bans.
- `hestia_host_tuning_advisor`: Measure per-version PHP-FPM average RSS and `pm.max_children` exhaustion hits, calculate recommended `max_children` with memory headroom, compare MariaDB `innodb_buffer_pool_size` against data footprint, inspect swap/`vm.swappiness` and recent OOM kills, and check NTP sync (`timedatectl`).
- `hestia_host_hygiene_audit`: Detect defunct/zombie processes, orphaned `/home/<user>/web` and `conf/web` directories without active HestiaCP domains, stale backup/SSL `tmp.*` staging folders, expired PHP sessions (>24h), oversized logs, 0-byte `wp-content/debug.log` files, world-readable `*.log` files in `public_html`, APT cache bloat, and `/root/hst_backups` leftovers.
- `hestia_guided_hardening_plan`: Build a 3-phase guided hardening plan (`phase1_safe`, `phase2_network`, `phase3_lockout_guarded`) tailored to a selected security profile (`public_hosting`, `cloudflare_origin`, `wordpress_agency`, `web_only_no_mail`, `private_panel`), combining `runHardeningAdvisor`, `evaluatePortExposure`, and `PlatformProfile.toolkit` detection with `why`/`how`/`rollback`/`lockoutRisk` guidance and automated toolkit workflow steps (`hestia_ops_snapshot` -> `dryRun` -> `apply` -> `hestia_ops_diff`) or distro manual steps.

**Write Hygiene (`1` tool, requires `host` + `mutations` + `HESTIACP_ALLOW_WRITE=true` + direct SSH):**
- `hestia_quarantine_docroot_artifacts`: Safely move exposed top-level docroot backup/dump artifacts (`wp-config.php.bak*`, `*.sql`, `*.bak`, `*.old`, `*.zip`, `*.tar.gz`) from `public_html` into `/home/<user>/private_backups/quarantine-<UTC>/` (`0700`/`0600`, never deleting files).

**System Mutations (`8` tools, requires `host` + `mutations` + `HESTIACP_ALLOW_SYSTEM=true` / `pro`+ + SSH + human confirmation):**
- `hestia_host_service_control`: Run `start`, `stop`, `restart`, or `reload` on allowlisted service units (`ssh`/`sshd`/`systemd-journald`/`rsyslog` excluded; critical security units block `stop`; non-reloadable units block `reload`). Enforces pre-flight syntax checks (`nginx -t`, `apache2ctl -t`, `named-checkconf`, `crowdsec -t`, `exim4 -bV`, `doveconf -n`, `php-fpmX.Y -t`) before `reload`/`restart`.
- `hestia_host_ids_ban_control`: Unban IPs in Fail2Ban (`fail2ban-client set <jail> unbanip <ip>`) or add/delete CrowdSec IP bans (`cscli decisions add|delete`). In SSH `sudo` mode, fails closed with `SUDO_LITERAL_UNSUPPORTED` because variable-IP CLI arguments cannot be expressed in literal sudoers (use `direct` mode or `hestia_delete_firewall_ban` / `hestia_add_firewall_ban`).
- `hestia_host_exim_queue_control`: Flush the Exim queue (`-qff`) or thaw (`-Mt`), deliver (`-M`), or remove (`-Mrm`) up to 20 validated Exim message IDs (per-message actions require `direct` mode; `flush_queue` works in both `sudo` and `direct`).
- `hestia_host_maintenance_cleanup`: Run bounded `journalctl --vacuum-time=<1d..30d>`, `journalctl --vacuum-size=<100M..2G>`, `apt_clean` (`apt-get clean`), or `refresh_package_lists` (`apt-get update`).
- `hestia_host_hygiene_cleanup`: Bounded cleanup of `stale_backup_tmp`, `stale_ssl_tmp`, `stale_php_sessions`, `empty_wp_debug_logs`, and `clamp_public_logs` (`direct` SSH mode; fails closed in `sudo` mode recommending `hestia_clean_garbage` where toolkit is installed).
- `hestia_guided_hardening_apply`: Bridge `hestia_guided_hardening_plan` recommendations to `hestiacp-toolkit` wrappers (`v-harden-server`, `v-optimize-fail2ban`, `v-optimize-logrotate`, `v-add-exim-limit`). Defaults `dry_run: true` and requires explicit `confirm: true` plus human confirmation to apply (`LONG_RUNNING_TASK_TOOLS`).
- `hestia_apply_profile_firewall`: Bridge `hestia_port_exposure_audit` to `v-add-firewall-rule`, `v-delete-firewall-rule`, and `v-update-firewall`. Enforces anti-lockout guards protecting active SSH (`22` or custom SSH port) and panel (`8083`) ports, defaults `dry_run: true`, and requires `confirm: true`.
- `hestia_host_sysctl_apply`: Write, update, or roll back `/etc/sysctl.d/99-hestiacp-mcp-hardening.conf` and apply allowlisted kernel/network sysctl keys via `sysctl --system` over direct SSH. Defaults `dry_run: true` and requires `confirm: true`.

**Ultra-Only OS Lifecycle Mutations (`2` tools, strictly gated on `allowDestructive` + `allowSystem` / `ultra`; never registered in `basic`, `medium`, or `pro`):**
- `hestia_ultra_apt_security_upgrade`: Run `dpkg --audit` pre-check, `apt-get update`, non-interactive APT security/safe upgrade (`DEBIAN_FRONTEND=noninteractive`, `--force-confdef --force-confold`), and post-upgrade service health checks. Defaults `dry_run: true`, requires `confirm: true` (`LONG_RUNNING_TASK_TOOLS`).
- `hestia_ultra_bulk_cleanup`: Bounded host hygiene cleanup (`apt-get clean`, optional `autoremove`, `journalctl --vacuum-time=7d`, `/backup/tmp.*`, stale session/temp files, 0-byte `debug.log`, `/root/hst_backups` retention) with strictly validated paths. Defaults `dry_run: true`, requires `confirm: true` (`LONG_RUNNING_TASK_TOOLS`).

---

### 3. `diagnostics`, `forensics` & `serverops` (34 Read-Only Tools)

- **`diagnostics` (`6` tools):**
  - `hestia_tail_log`: Tail logs from 17 allowlisted service, toolkit, and domain logs over SSH, rounding `lines` up to fixed literal buckets (`50 | 100 | 200 | 500`, returning `linesBucket`).
  - `hestia_exim_queue_status`: Inspect mail queue count and bounded summary over SSH. Uses `exim -bpc` / `exim -bp | head -n 50` on Exim4 hosts, and automatically switches to Postfix (`postqueue -p | tail -n 60`, returning `mailSystem: "postfix"`) when `PlatformProfile` detects `hestiaStack.mail === "postfix"`.
  - `hestia_health_snapshot`: Collect uptime, root disk, memory, failed systemd units, Hestia services, and firewall bans.
  - `hestia_ssl_expiry_audit`: Audit web and mail TLS certificate expiration dates with private keys stripped.
  - `hestia_backup_freshness`: Analyze per-user backup RPO age from `v-list-user-backups`, highlight users with zero backups, classify local vs off-host/remote/B2/Restic backups, check latest Restic snapshot/verification state when toolkit scripts exist, and forecast days until `/backup` fills.
  - `hestia_backup_archive_inspect`: Inspect restore-readiness of a `/backup/<archiveName>` tarball (`tar` mode via `stat` and `tar -tf` bounded to 200 entries, never extracting files to disk) or `v-restic-manager --status` (`restic` mode, returning `RESTIC_NOT_INSTALLED` when absent). Reports `hasWebFiles`, `hasDatabaseDumps`, `hasMailData`, `hasCronData`, `hasDnsData`, `hasUserConfig`, and `restoreReady`.
- **`forensics` (`11` tools):**
  - `hestia_search_logs`: Bounded fixed-string (`grep -F -i`) search across allowlisted logs with line bucketing (`50 | 100 | 200 | 500`, returning `linesBucket`).
  - `hestia_cross_log_correlate`: Correlate an IP, domain, or fixed query across logs, firewall bans, CrowdSec, and Fail2Ban.
  - `hestia_security_posture`: Inspect `sshd -T`, explicit `sysctl -n` parameters, IPv6 firewall guard, and pending APT security upgrades.
  - `hestia_crowdsec_status`: Retrieve CrowdSec active decisions, bouncers, and recent alerts (`json`).
  - `hestia_fail2ban_jails`: Inspect active Fail2Ban jails and per-jail banned IPs.
  - `hestia_php_fpm_status`: Inspect active PHP-FPM services, worker `comm` counts, and INI limits.
  - `hestia_web_attack_digest`: Aggregate 5xx spikes, `wp-login.php`/`xmlrpc.php` probes, and top source IPs from access logs.
  - `hestia_php_error_digest`: Aggregate PHP-FPM `pm.max_children` hits, PHP fatal/parse errors, `memory_limit` exhaustion, and FastCGI/execution timeouts across PHP-FPM and recent domain error logs over SSH using nonced probe markers and client IP redaction.
  - `hestia_wordpress_audit`: Metadata-only permissions, XML-RPC Nginx guard, exposed archive check, and server-side SHA-256 `duplicateSalts` detection (computes SHA-256 of `wp-config.php` salt lines on-host so zero salt secrets leave the server).
  - `hestia_docroot_exposure_scan`: Bounded metadata scan across user docroots for `.env*`, `.git/`, `*.sql`, `*.bak*`, `*.zip`/`*.tar.gz`, private keys, `root:root` files, and world-writable `.htaccess`, plus pinned-IP HTTP `HEAD` confirmation (`exposed` vs `present-but-blocked` vs `not-probed`, zero body reads, zero caller-supplied IPs).
  - `hestia_web_template_audit`: Audit per-domain `TPL`, `BACKEND`, and `PROXY` assignments against `/usr/local/hestia/data/templates/web`, list metadata-only custom Nginx/Apache/Snginx drop-in filenames under `/home/<user>/conf/web` (`find` maxdepth 2, never reading file contents), and classify `rebuildRisk` (`high` / `medium` / `low`).
- **`serverops` (`17` tools):**
  - `hestia_deep_host_diagnostics`: Inodes, mount flags, Linux PSI pressure, NTP sync, reboot-required state, 24h OOM kills, and `/var/log` size.
  - `hestia_threat_hunt_snapshot`: Metadata-only sockets, fileless/deleted executables, kernel-thread masquerade check, `/etc/ld.so.preload` stat, `/tmp` executables, PHP in `wp-content/uploads`, and 48h persistence changes.
  - `hestia_mail_deliverability_audit`: Exim paniclog size, frozen/queued counts, ClamAV signature freshness, SPF/DMARC/DKIM/MX, and IPv4 DNSBL checks.
  - `hestia_vhost_http_probe`: Batched, nonce-isolated HTTPS vhost probes (`VHOST_BATCH_SIZE = 8`, max 40 domains) pinning `--resolve <domain>:443:<verifiedHostIp>` (`127.0.0.1` fallback) without following redirects.
  - `hestia_http_security_audit`: Audit per-domain HTTPS security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Server/X-Powered-By), HTTP-to-HTTPS redirect, and `/xmlrpc.php` block status over local loopback (`--resolve`).
  - `hestia_mariadb_health`: Daemon liveness, connection utilization, slow queries, uptime, and 24h crash markers.
  - `hestia_db_size_breakdown`: Inspect MariaDB/MySQL per-database sizes, top 20 tables, `>=50 MB` InnoDB fragmentation overhead, and legacy MyISAM tables via read-only `information_schema` SQL.
  - `hestia_php_fpm_pool_config`: Inspect installed PHP versions, pool process manager settings (`pm`, `pm.max_children`), and safe allowlisted `php.ini` runtime limits (OPcache, `memory_limit`, `max_execution_time`) without reading pool environment secrets.
  - `hestia_postgres_health`: Check `pg_isready`, PostgreSQL version, active/total/`max_connections`, buffer cache hit ratio, and top 50 database sizes over SSH, or return `status: "not_installed"` (`POSTGRES_NOT_INSTALLED`) cleanly on MariaDB-only hosts.
  - `hestia_disk_usage_breakdown`: Attribute server disk usage across HestiaCP users (web, DB, mail, home dirs, quotas), top mailboxes, and (over SSH) root filesystem, system directories (`/backup`, `/var/log`, MariaDB/PostgreSQL), `/home/*/backup` staging leftovers, and top backup archives.
  - `hestia_dns_alignment_audit`: Cross-check hosted HestiaCP web/mail domains against public DNS (`A`, `AAAA`, `MX` exchange targets, `mail.<domain>` `A`/`AAAA`, and RFC 8659 `issue`/`issuewild` `CAA` with parent-zone fallback) and canonicalized server IPs to flag external/orphan records, partial dual-stack mismatches, Cloudflare IPv4/IPv6-proxied mail targets, DNS lookup errors (`ETIMEOUT`/`ESERVFAIL` distinguished from `NXDOMAIN`), and Let's Encrypt CAA blockers. Supports bounded enumeration concurrency, early `maxDomains` stop, and per-audit `dns.Resolver` cancellation via `AbortSignal` / `longRunningTimeoutMs`.
  - `hestia_fleet_health_matrix`: Bounded-concurrency multi-target reachability, version drift, services, and firewall bans. Linked to MCP App `ui://hestiacp/fleet-matrix.html`.
  - `hestia_recent_audit_events`: Inspect the bounded 200-entry redacted in-memory audit ledger.
  - `hestia_host_scorecard`: 0-100 deterministic health and hardening scorecard (`healthy` / `degraded` / `critical`) powered by the shared `hestia_host_hardening_advisor` engine + live service/resource telemetry (preserving `api-partial` fallback). Linked to MCP App `ui://hestiacp/scorecard.html`.
  - `hestia_ops_snapshot`: Stateless, redacted host baseline digest (`<= 128 KiB`, `schemaVersion: 2` with optional `hardening` check summaries).
  - `hestia_ops_diff`: Pure-local change-window regression detector comparing two snapshots (`<= 256 KiB` cap, supporting both `v1` and `v2` snapshots, reporting `hardeningRegressions` and `hardeningFixes` while respecting `advisor.acceptedChecks`).
  - `hestia_port_exposure_audit`: Cross-check live `ss -tuln` listening sockets, global IPv6 addresses, and directly readable nftables/ip6tables rules against `v-list-firewall` and `v-list-sys-config` for a chosen security profile (`public_hosting`, `cloudflare_origin`, `wordpress_agency`, `web_only_no_mail`, `private_panel`), returning `exposureScore` (0-100), `grade` (`secure` | `needs_review` | `exposed`), `listeningPorts`, `findings`, and `recommendations`.

---

### 4. `toolkit`, `wordpress`, `upgrade` & `knowledge`

- **`toolkit` (`webxtekstudio/hestiacp-toolkit`, `11` read + `16` opt-in mutations):**
  - **Read (`11`):** `hestia_useful_tools_status`, `hestia_verify_backups`, `hestia_backup_verify_status`, `hestia_security_audit`, `hestia_system_report`, `hestia_mail_forward_audit`, `hestia_fail2ban_status`, `hestia_restic_status`, `hestia_harden_status`, `hestia_backup_retention_preview` (`v-prune-backups --dry-run`), `hestia_exim_limit_status` (native Exim template marker, `exim -bP message_size_limit`, and monitor cron inspection)
  - **Write (`2`, `allowWrite`):** `hestia_fix_web_permissions` (`--all` forbidden), `hestia_restic_export_tar`
  - **System (`13`, `allowSystem` + confirmation):** `hestia_clean_garbage`, `hestia_harden_heal`, `hestia_harden_apply`, `hestia_harden_unban`, `hestia_harden_whitelist`, `hestia_fail2ban_optimize`, `hestia_fail2ban_unban`, `hestia_logrotate_optimize`, `hestia_restic_run_daily`, `hestia_patch_nginx_txt_nocache`, `hestia_github_mirror_sync`, `hestia_exim_limit_apply` (`v-add-exim-limit` with MCP-side `dryRun` diff/backup preview + confirmation), `hestia_toolkit_manage` (`install`, `update`, or `verify_integrity` of `hestiacp-toolkit` pinned strictly to `https://github.com/webxtekstudio/hestiacp-toolkit.git`, defaulting `dry_run: true` and requiring `confirm: true`)
  - **Destructive (`1`, `allowDestructive` / `ultra` + confirmation):** `hestia_backup_retention_apply` (`v-prune-backups --apply` with `confirm` + `confirmationToken` / MCP elicitation)
- **`wordpress` (`1` read + `2` opt-in mutations):**
  - **Read (`1`):** `hestia_wp_cli_inspect` (nonced SSH probe inspecting `wp-config.php` permissions/owner, WP version, `nginx.ssl.conf_xmlrpc` + `nginx.conf_xmlrpc` status, exposed docroot archives/backups, plugins, and optional direct-mode WP-CLI metadata; degrades to metadata-only in `sudo` mode)
  - **Write (`1`, `allowWrite`):** `hestia_wp_block_xmlrpc` (writes static `return 444` fragments across domain + aliases, validates `nginx -t` with rollback, reloads Nginx; requires `direct` SSH mode)
  - **System (`1`, `allowSystem` + confirmation):** `hestia_wp_rotate_salts` (backs up `wp-config.php` to `/home/<user>/private_backups/` with `0700`/`0600`, rotates all 8 salts server-side, checks `php -l`; requires `direct` SSH mode)
- **`upgrade` (`3` read):** `hestia_upgrade_check`, `hestia_upgrade_verify_post`, `hestia_upgrade_impact_plan` (combines `apt-get -s upgrade`, `apt-mark showhold`, `dpkg --audit`, `force-confold` guard check, `/boot` space, and `reboot-required` with `v-list-sys-hestia-updates` and `v-list-sys-php` to classify package risk and generate a phased pre-upgrade checklist)
- **`knowledge` (`1` read):** `hestia_get_guide`

---

### 5. `overlay` (Custom Admin Overlays: up to `3` Tools)

Registered **only** when `HESTIACP_OVERLAY_DIR` defines at least one custom command (`commands.json`) or read-only status file (`status-files.json`):

- `hestia_list_overlay_commands`: List administrator-defined custom commands from `commands.json` (read-only).
- `hestia_run_overlay_command`: Execute an allowlisted custom command from `commands.json` over SSH only, enforcing the command's configured `risk` tier, optional `dryRun` preview, and human confirmation/elicitation for `destructive` or `system` commands. Fails closed with `SCOPE_DENIED` whenever target RBAC user or domain scope restrictions (`allowedUsers`, `deniedUsers`, `allowedDomains`, or `protectAdminUser`) are active, because overlay definitions have no declared subject scope. Overlay binaries are forbidden from shadowing `v-*` binaries, catalog/blocked/toolkit commands, `/usr/local/hestia/bin/`, or OS shells/interpreters.
- `hestia_read_overlay_status`: Read a bounded (`maxBytes`) status or log summary file declared in `status-files.json` with automatic secret redaction.

---

## `hestia_run_*` Risk Contracts & Permanently Blocked Commands

### `hestia_run_*` Meta-Runner Contracts

| Tool | Required Policy Flag | Confirmation Gate | Notes |
| :--- | :--- | :--- | :--- |
| `hestia_run_read` | Always enabled (`basic`+) | None | Appends `json` automatically when `autoJson` is true and supported; enforces `read` risk class and redacts secrets |
| `hestia_run_write` | `allowWrite` (`medium`+) | None (`dryRun` supported) | Enforces `write` risk class, `UNVERIFIED_VERSION` parity check, and `SCOPE_DENIED` RBAC scoping |
| `hestia_run_system` | `allowSystem` (`pro`+) | Form elicitation or 2-step HMAC `confirmationToken` | Enforces `system` risk class, `UNVERIFIED_VERSION`, and `SCOPE_DENIED` |
| `hestia_run_destructive` | `allowDestructive` (`ultra`) | Form elicitation or 2-step HMAC `confirmationToken` | Enforces `destructive` risk class, `UNVERIFIED_VERSION`, and `SCOPE_DENIED` |

### Permanently Blocked Commands (`BLOCKED_COMMAND`)

The following internal, authentication-probing, arbitrary-execution, and raw filesystem HestiaCP helpers (`14` classified `blocked` in the generated 526-command catalog, `15` enforced unconditionally in `BLOCKED_COMMANDS` at runtime) are permanently blocked and can never be executed through any curated or `hestia_run_*` tool:

- `v-make-tmp-file`: Internal API temporary file helper
- `v-get-user-salt`: Internal password salt lookup helper
- `v-check-user-hash`: Internal password hash verification helper
- `v-check-api-key`: Internal API key verification helper
- `v-check-access-key`: Internal access key verification helper
- `v-check-user-password`: Internal user password verification helper
- `v-check-mail-account-hash`: Internal mail account password hash verifier
- `v-check-user-2fa`: Internal two-factor token verification helper
- `v-generate-password-hash`: Internal password hash generator accepting raw secrets via CLI arguments
- `v-add-sys-dependencies`: Internal panel Composer dependency bootstrapper
- `v-update-sys-hestia-git`: Installs unverified panel code directly from arbitrary Git branches
- `v-run-cli-cmd`: Executes arbitrary CLI binaries with unquoted arguments
- `v-list-access-key`: Exposes plaintext `SECRET_ACCESS_KEY` values (`hestia_list_access_keys` uses `v-list-access-keys` for metadata only)
- `v-open-fs-config`: Reads arbitrary service configuration files under `/etc` and `/var/lib`
- `v-open-fs-file`: Reads arbitrary user home or `/tmp` files on the host filesystem

Sensitive single-value lookup keys (`RKEY`, `TWOFA`, `QRCODE`, `MD5`, `HASH`, `SALT`, `PASSWORD`, `SECRET*`, `TOKEN*`, `*_KEY`) are also rejected on `v-get-*-value` commands.

---

## MCP Protocol v1.0 Capabilities

- **Typed `outputSchema` (`TOOL_OUTPUT_SCHEMAS`, `36` tools):** Key JSON-returning tools (`hestia_get_capabilities`, `hestia_search_commands`, `hestia_describe_command`, `hestia_run_batch_read`, `hestia_manage_toolsets`, `hestia_get_guide`, `hestia_threat_hunt_snapshot`, `hestia_host_scorecard`, `hestia_host_hardening_advisor`, `hestia_guided_hardening_plan`, `hestia_ops_snapshot`, `hestia_ops_diff`, `hestia_fleet_health_matrix`, `hestia_docroot_exposure_scan`, `hestia_host_access_inventory`, `hestia_host_tuning_advisor`, `hestia_host_hygiene_audit`, `hestia_backup_freshness`, `hestia_backup_archive_inspect`, `hestia_web_template_audit`, `hestia_postgres_health`, `hestia_health_snapshot`, `hestia_ssl_expiry_audit`, `hestia_mail_deliverability_audit`, `hestia_mariadb_health`, `hestia_db_size_breakdown`, `hestia_php_fpm_pool_config`, `hestia_vhost_http_probe`, `hestia_http_security_audit`, `hestia_port_exposure_audit`, `hestia_web_attack_digest`, `hestia_disk_usage_breakdown`, `hestia_dns_alignment_audit`, `hestia_php_error_digest`, `hestia_wp_cli_inspect`, `hestia_upgrade_impact_plan`) expose Zod `outputSchema` definitions matching their `structuredContent`.
- **MCP Tasks (`McpTaskManager`):** Supports `tasks/create`, `tasks/get`, `tasks/list`, `tasks/result`, and `tasks/cancel` on stateful `stdio` sessions (disabled in stateless per-request `--http` mode) for bounded asynchronous operation tracking (`MAX_TASKS = 32`, `TASK_TTL_MS = 15m`) with `AbortSignal` cancellation propagation, `32_768` input element bounds, automatic secret redaction on task payloads and errors, synchronous input validation before task creation, and `execution: { taskSupport: "optional" }` advertised on 27 long-running tools (`LONG_RUNNING_TASK_TOOLS`: `hestia_backup_user`, `hestia_backup_user_restic`, `hestia_schedule_user_backup`, `hestia_delete_user_backup`, `hestia_restore_user`, `hestia_restore_user_restic`, `hestia_update_letsencrypt_ssl`, `hestia_rebuild_user`, `hestia_dump_database`, `hestia_list_restic_files`, `hestia_verify_backups`, `hestia_security_audit`, `hestia_system_report`, `hestia_restic_export_tar`, `hestia_restic_run_daily`, `hestia_vhost_http_probe`, `hestia_fleet_health_matrix`, `hestia_disk_usage_breakdown`, `hestia_dns_alignment_audit`, `hestia_php_error_digest`, `hestia_manage_web_php`, `hestia_manage_webmail_client`, `hestia_update_sys_hestia_all`, `hestia_guided_hardening_apply`, `hestia_toolkit_manage`, `hestia_ultra_apt_security_upgrade`, `hestia_ultra_bulk_cleanup`).
- **MCP Logging (`McpLogBridge`):** Implements `logging/setLevel` across RFC 5424 levels (`debug`, `info`, `notice`, `warning`, `error`, `critical`, `alert`, `emergency`; default `warning`) and emits secret-redacted `notifications/message` events.

---

## MCP Resources, Completions, MCP Apps & Prompts

- **Static Resources (`22`: `19` Core/Guides + `3` MCP Apps) + Template (`1`):**
  - `hestia://capabilities`, `hestia://audit/recent`, `hestia://targets`
  - `16` bundled operational knowledge guides exposed both statically (`hestia://knowledge/<slug>`) and via `hestia://knowledge/{topic}` (plus any overlay guides)
  - `3` self-contained SEP-1865 MCP Apps (`text/html;profile=mcp-app`) linked via tool `_meta.ui.resourceUri`:
    - `ui://hestiacp/scorecard.html` (`hestia-ui-scorecard`): Interactive 0-100 posture ring, 6-pillar breakdown, and sorted findings for `hestia_host_scorecard`.
    - `ui://hestiacp/hardening-advisor.html` (`hestia-ui-hardening-advisor`): Severity/accepted filter pills, risk-sorted `HX-*` table, evidence, 2-way remediations, and lockout warnings for `hestia_host_hardening_advisor`.
    - `ui://hestiacp/fleet-matrix.html` (`hestia-ui-fleet-matrix`): Multi-server reachability, version drift, service health, and ban matrix for `hestia_fleet_health_matrix`.
  - Native `completion/complete` on knowledge `{topic}` slugs and prompt `targetId` names (100-item cap, control-character filtered, offline, zero secret leakage)
- **Operational Prompts (`14`):**
  - `hestia_diagnose_exim`, `hestia_diagnose_backups`, `hestia_diagnose_web_php`, `hestia_diagnose_ssl_dns`, `hestia_post_upgrade_checklist`, `hestia_routine_maintenance`, `hestia_wordpress_security_checklist`, `hestia_incident_triage`, `hestia_full_sre_audit`, `hestia_compromise_triage`, `hestia_host_triage` (starts with `hestia_host_hardening_advisor` and `hestia_host_access_inventory`), `hestia_hardening_review` (runs `hestia_host_hardening_advisor`, prioritizes risk score, previews `v-harden-server --dry-run` or distro manual steps, and recommends `hestia_ops_snapshot` v2 before/after), `hestia_guided_hardening_wizard` (guides profile selection, runs `hestia_guided_hardening_plan`, `hestia_port_exposure_audit`, and `hestia_upgrade_impact_plan`, and steps through `hestia_ops_snapshot` -> `dryRun` -> confirm/apply -> `hestia_ops_diff`), `hestia_diagnose_site_down` (one-shot triage combining `hestia_vhost_http_probe`, `hestia_tail_log`, `hestia_php_error_digest`, `hestia_php_fpm_status`, `hestia_host_systemd_inspect`, and `hestia_disk_usage_breakdown`)
