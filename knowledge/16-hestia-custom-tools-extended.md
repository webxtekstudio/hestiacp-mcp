<!-- hestiacp-knowledge: scope=toolkit verified_hestia=1.10.10 -->
# HestiaCP Custom Tools - Extended Reference

This document covers custom tools from `hestiacp-toolkit` (installed on some hosts under legacy checkout `/root/hestiacp-useful-tools`) that are deployed alongside HestiaCP (summarized in `01-hestia-system-paths.md` §9). These tools should be registered with `v-log-action` and installed as root-owned (`0755 root:root`) binaries in `/usr/local/hestia/bin/`.

## v-fix-web-permissions

Resets file ownership and permissions to HestiaCP defaults for all or specific domains. CMS-aware: detects WordPress, Laravel, Drupal, Joomla, Magento, PrestaShop, OpenCart, Symfony, and generic PHP.

| Component | Path | Description |
| :--- | :--- | :--- |
| **Script** | `/usr/local/hestia/bin/v-fix-web-permissions` | Installed CLI binary (`0755 root:root`) |
| **Source** | `/root/hestiacp-toolkit/scripts/fix-web-permissions/v-fix-web-permissions` | Repo source (legacy `/root/hestiacp-useful-tools`) |
| **Log Dir** | `/var/log/hestia/fix-permissions/` | Change logs per execution |
| **Sentinel** | `/home/[USER]/web/[DOMAIN]/public_html/.no-fix-permissions` | Skip domain (custom perms) |

### Usage

```bash
v-fix-web-permissions USER DOMAIN         # Fix a single domain
v-fix-web-permissions USER                # Fix all domains for a user
v-fix-web-permissions --all               # Fix all users + domains
v-fix-web-permissions --all --audit       # Audit only (no changes)
v-fix-web-permissions --all --dry         # Dry-run (preview changes)
v-fix-web-permissions --all --email       # Run and email report to admin
v-fix-web-permissions --all --filter-wordpress  # Only fix WordPress sites
v-fix-web-permissions admin example.com --drupal # Force Drupal CMS mode
```

### CMS-Specific Behavior

| CMS | Config File Perm | Writable Dirs |
| :--- | :--- | :--- |
| WordPress | `wp-config.php` → 640 | `wp-content/uploads`, `cache`, `w3tc-config`, `upgrade`, `wc-logs` |
| Laravel | `.env` → 640, `artisan` → 755 | `storage/`, `bootstrap/cache/` |
| Drupal | `settings.php` → 444, `sites/default` → 555 | `sites/default/files`, `private` |
| Joomla | `configuration.php` → 640 | `cache`, `tmp`, `logs`, `images`, `media` |
| Magento | `app/etc/env.php` → 640, `bin/magento` → 755 | `var/`, `generated/`, `pub/media/` |
| PrestaShop | `config/settings.inc.php` → 640 | `cache`, `log`, `img`, `upload`, `download` |
| OpenCart | `config.php` → 640, `admin/config.php` → 640 | `system/storage`, `image/cache` |

### Default Permissions Applied

- Directories: `755`
- Files: `644`
- Ownership: `[USER]:[USER]` (matches FPM pool user)

### Built-in Security Scan

Each domain run also checks for:
- `.git` directory in public_html
- `.env` in public_html
- `install/`, `setup/` directories
- `phpinfo.php`, `test.php`, `debug.php`
- `composer.json` / `composer.lock` in public_html

---

## v-security-audit

Comprehensive security auditing tool. Performs read-only scans across 4 layers: system, backend (file-level), frontend (HTTP), and pentest (offensive). Produces scored reports with actionable findings.

| Component | Path | Description |
| :--- | :--- | :--- |
| **Script** | `/usr/local/hestia/bin/v-security-audit` | Installed CLI binary (`0755 root:root`) |
| **Source** | `/root/hestiacp-toolkit/scripts/security-audit/v-security-audit` | Repo source (legacy `/root/hestiacp-useful-tools`) |
| **Lib Dir** | `/root/hestiacp-toolkit/scripts/security-audit/lib/` | Modular check libraries |
| **Log Dir** | `/var/log/hestia/security-audit/` | Execution logs |
| **YARA Rules** | `lib/backend/webshells.yar` (bundled) or `mktemp` fallback | Malware detection rules |

### Usage

```bash
v-security-audit --system                           # OS & services only
v-security-audit --backend                          # All users, all domains
v-security-audit --backend johndoe                  # All domains for one user
v-security-audit --backend johndoe example.com      # Single domain
v-security-audit --frontend https://example.com     # External scan
v-security-audit --pentest https://example.com      # Offensive self-attack
v-security-audit --all                              # Full audit (all 4 layers)
v-security-audit --all --json --quiet               # JSON output, only FAIL/CRITICAL
v-security-audit --all --html                       # HTML dashboard report
v-security-audit --all --md                         # Markdown report
v-security-audit --all --email                      # Email report to admin (or --email addr)
v-security-audit --system --verbose --no-color      # Show PASS checks, disable ANSI colors
v-security-audit --all --skip-ssl --skip-malware    # Skip SSL/TLS or PHP malware scan
```

### Flags

| Flag | Description |
| :--- | :--- |
| `--json` / `--html` / `--md` | Output report as JSON, HTML, or Markdown |
| `--email [ADDR]` | Email report to auto-detected admin or explicit address |
| `--quiet` / `--verbose` | `--quiet`: show only FAIL/CRITICAL; `--verbose`: show all checks including PASS |
| `--no-color` | Disable ANSI color output |
| `--skip-ssl` | Skip SSL/TLS checks |
| `--skip-malware` | Skip PHP malware signature scan |

### Module Architecture

| Layer | Dir | Checks |
| :--- | :--- | :--- |
| System | `lib/system/` | OS, SSH, firewall, Fail2Ban, HestiaCP panel, DB, mail, kernel hardening, PHP-FPM, Nginx, user accounts |
| Backend | `lib/backend/` | File exposure, malware (YARA/ClamAV), CMS hardening (WP/Laravel/Drupal/Joomla/Magento/PrestaShop/OpenCart/Moodle/generic), permissions |
| Frontend | `lib/frontend/` | SSL/TLS, security headers, cookies, redirects, info disclosure, security.txt, SRI |
| Pentest | `lib/pentest/` | SQLi, XSS, LFI, RCE, XXE, auth brute-force, HTTP methods, SSRF, rate limiting, WAF evasion, DNS attacks, cache poisoning, exposed services |

### Scoring

| Severity | Points | Grade Range |
| :--- | :--- | :--- |
| CRITICAL | -10 | A: 90-100 |
| FAIL | -5 | B: 75-89 |
| WARN | -2 | C: 60-74 |
| INFO | 0 | D: 40-59 |
| PASS | 0 | F: 0-39 |

### Optional Dependencies

| Tool | Purpose | Install |
| :--- | :--- | :--- |
| `dig` | DNS checks (SPF, DKIM, Zone transfers) | `apt install dnsutils` |
| `jq` | JSON formatting | `apt install jq` |
| `yara` | Advanced Web-Shell heuristics | `apt install yara` |
| `clamav` | Malware signatures | `apt install clamav` |
| `wp-cli` | WordPress user audit | Manual install |

### Key Paths Referenced

All paths align with `01-hestia-system-paths.md`:
- `/usr/local/hestia/conf/hestia.conf` - panel config
- `/usr/local/hestia/data/users/` - user database
- `/usr/local/hestia/data/firewall/` - firewall rules
- `/usr/local/hestia/data/keys/` - API access keys
- `/usr/local/hestia/data/sessions/` - panel sessions
- `/usr/local/hestia/ssl/certificate.crt` - panel SSL cert
- `/etc/php/[VER]/fpm/pool.d/` - PHP-FPM pools
- `/etc/nginx/nginx.conf` - Nginx global config
- `/etc/ssh/sshd_config` - SSH configuration
- `/home/[USER]/web/[DOMAIN]/public_html/` - document roots
- `/home/[USER]/conf/web/` - per-user web configs

---

## v-harden-server

6-pillar server hardening, IPv6 firewall parity guard (`hestia-ipv6-guard.service`), and CrowdSec IPS manager (`127.0.0.1:8099` LAPI + `crowdsec-firewall-bouncer-nftables` with SSH port anti-lockout exemption).

| Component | Path | Description |
| :--- | :--- | :--- |
| **Script** | `/usr/local/hestia/bin/v-harden-server` | Installed CLI binary (`0755 root:root`) |
| **Source** | `/root/hestiacp-toolkit/scripts/server-hardening/v-harden-server` | Repo source (legacy `/root/hestiacp-useful-tools`) |
| **Log File** | `/var/log/hestia/server-hardening.log` | Hardening & heal execution log |
| **Sysctl Config** | `/etc/sysctl.d/99-hestiacp-hardening.conf` | Kernel & network hardening |
| **SSH Config** | `/etc/ssh/sshd_config.d/00-hardening.conf` | SSH key-only auth & `MaxAuthTries 3` |

### Usage

```bash
v-harden-server                   # Apply Pillars 1-5 (same as --apply)
v-harden-server --apply           # Apply Pillars 1-5 (Kernel, APT, safe SSH, IPv6 Guard, WP/RC Fail2Ban)
v-harden-server --crowdsec        # Install & configure Pillar 6 (CrowdSec IPS + nftables bouncer)
v-harden-server --all             # Apply all 6 hardening pillars idempotently
v-harden-server --status          # Read-only audit of all 6 pillars
v-harden-server --dry-run         # Preview planned changes without modifying files
v-harden-server --cron-heal       # Quiet post-update sync (IPv6, Fail2Ban desync, Nginx hardening, CrowdSec SSH)
v-harden-server --whitelist CIDR  # Whitelist IP/CIDR in CrowdSec (hestia_trusted) & Fail2Ban (99-custom-whitelist.local)
v-harden-server --unban <IP>      # Unban an IP across CrowdSec, HestiaCP firewall, and all Fail2Ban jails
```

---

## v-github-mirror and v-github-mirror-ctl (Zero-Trust Pull-Only Architecture)

Fetches configured Git repositories into inert `.zip` archives inside each account's exclusive private directory (`/home/<user>/git/<repo>.zip`, mode `0600`, outside `web/` and PHP-FPM `open_basedir`) so HestiaCP user backups (`v-backup-users` / Restic) include up-to-date source code snapshots with zero unpacked files on tenant disks and without granting HestiaCP users access to GitHub credentials or network Git remotes. Includes a standalone **Backups -> GitHub Mirrors** Web UI (`/list/backup/github/`) with no HestiaCP core file patches, an AES-256-CBC + HMAC-SHA256 encrypted credential vault, live GitHub repository search/picking, per-repo schedules (`daily`, `12h`, `6h`, `weekly`, `manual`, `cron:<m>_<h>_<d>_<mo>_<w>`), instant `.zip` mirror downloads (`v-github-mirror-ctl export`), inline `i` info popovers, and hybrid Admin + User self-service isolation (`Admin Managed` mirrors are strictly read-only to non-admin users).

| Component | Path | Description |
| :--- | :--- | :--- |
| **Sync Engine** | `/usr/local/hestia/bin/v-github-mirror` | Installed CLI binary (`0755 root:root`) |
| **Control Plane** | `/usr/local/hestia/bin/v-github-mirror-ctl` | Hybrid RBAC, CRUD, live GitHub catalog, vault & logs CLI (`0755 root:root`) |
| **Vault Library** | `/usr/local/hestia/bin/v-github-mirror.d/vault.py` | Root-only AES-256-CBC + HMAC-SHA256 credential store (`0600 root:root`) |
| **Admin Config** | `/etc/hestiacp-github-mirror.conf` | Admin-managed mirror definitions (`0600 root:root`, 7th field `SCHEDULE`) |
| **User Configs** | `/etc/hestiacp-github-mirror.d/users/<user>.conf` | User self-service mirror definitions (`0600 root:root`) |
| **Encrypted Vault** | `/etc/hestiacp-github-mirror.d/vault/*.enc` | Encrypted Admin/User PATs and Admin SSH deploy key (`0400 root:root`) |
| **Runtime State** | `/var/lib/hestiacp-github-mirror/state.json` | Atomic JSON status, commit SHA/date, size, errors, and drift warnings (`0640`) |
| **Web UI** | `/usr/local/hestia/web/list/backup/github/` | Standalone Backups -> GitHub Mirrors panel page & custom script hook |
| **Log File** | `/var/log/hestia/github-mirror.log` | Execution log (`0640`, tagged with `[user=...][scope=...][id=...]`) |

### Usage & Drift Audit

```bash
v-github-mirror                      # Sync all configured repos + run API drift audit (exits 1 on sync failure)
v-github-mirror --scheduled          # Sync only due mirrors based on state.json and schedule
v-github-mirror --audit              # Read-only GitHub API drift & PAT expiry audit (exits 0 clean, 2 warnings)
v-github-mirror --test-email         # Send test HTML report (OK/WARN/FAIL sections) to admin
v-github-mirror --force-notification # Sync and send HTML report even when status is SUCCESS
v-github-mirror-ctl list --json      # Structured JSON status for panel UI and automation
v-github-mirror-ctl export --id ID   # Stream inert mirror .zip archive to stdout
```

When `GITHUB_API_AUDIT="true"` in `/etc/hestiacp-github-mirror.settings` (with an encrypted vault PAT or legacy `/etc/hestiacp-github-mirror.token` and `python3` available), `v-github-mirror` warns on renamed/transferred URLs, archived/disabled repos, unmirrored active non-fork organization repos (`AUDIT_UNMIRRORED_ORG_REPOS`, excluding `AUDIT_IGNORE_REPOS`), and PATs expiring within `TOKEN_EXPIRY_WARN_DAYS` (default `14`), emailing a `WARNING` report when `NOTIFY_ON_WARNINGS="true"`. Failure alerts include concise sanitized Git error summaries.

### Security Model

1. **Pull-Only Root Staging:** Network `git ls-remote` / `git fetch --no-tags --depth 1` runs exclusively as `root` inside `/var/lib/hestiacp-github-mirror` using encrypted vault credentials (`GIT_CONFIG_VALUE_0` HTTP header or ephemeral `0600` stage SSH key) with `core.hooksPath=/dev/null`, `core.fsmonitor=false`, and `core.symlinks=false`.
2. **Inert `.zip` Archive Publishing (`0600`):** `git archive --format=zip` builds the archive cleanly from Git's object store, validates CRCs with `zipfile.testzip()`, embeds the 40-char commit SHA as the ZIP comment for unchanged-commit skipping, and installs `/home/<user>/git/<repo>.zip` (or `<repo>_YYYYMMDD_HHMMSS.zip`) atomically via descriptor-pinned `O_NOFOLLOW` calls (`0600 <user>:<user>`).
3. **Zero Unpacked Tenant Files:** No checked-out source files, `.git` folders, hooks, or symlinks are written inside `/home/<user>/git/`.

## v-restic-manager and v-verify-backups

`v-restic-manager` orchestrates snapshots, secondary recovery-password enrollment and TAR export. Exports are serialized per user and published atomically; retained exports consume local disk until removed. The recovery password has a server copy for enrollment and requires a separate offline copy.

`v-verify-backups` publishes presence/size/freshness metadata atomically. It does not read every backup block or prove application recovery. Failed or malformed Restic listings must not replace a previously known snapshot count with zero.

See [backup operations and the recovery drill](11-hestia-backups.md), and the [module installation guide](https://github.com/webxtekstudio/hestiacp-toolkit/blob/main/scripts/backup-core-patches/README.md), for current flags, provider permissions and verification limits.

---

## v-mail-forward-policy

Prevents non-admin HestiaCP users (and non-admin REST API keys) from adding external email forwards or external Catch-All redirects that forward incoming spam off-server and damage shared IP reputation. Administrators (`ROLE='admin'` or `$_SESSION['userContext'] === 'admin'` during "Log in as ..." user impersonation) and `:blackhole:` targets remain permitted.

| Component | Path | Description |
| :--- | :--- | :--- |
| **CLI Script** | `/usr/local/hestia/bin/v-mail-forward-policy` | Hook patcher, status check, policy tester, and redirect auditor |
| **Config** | `/etc/hestiacp-mail-forward-policy.conf` | Policy toggles (`0644 root:root` so `hestiaweb` reads it; zero secrets) |
| **Helper PHP** | `/usr/local/hestia/web/inc/mail_forward_policy.php` | Shared web & API validator (fails closed on unreadable config) |
| **UI Hint PHP** | `/usr/local/hestia/web/js/custom_scripts/mail-forward-policy-ui.php` | Informational banner for non-admin users in Add/Edit Mail screens |
| **APT Hook (standalone)** | `/etc/apt/apt.conf.d/99hestia-mail-forward-policy` | Auto-heals hooks after APT updates when `99hestia-custom-patches` is absent |

### Usage

```bash
v-mail-forward-policy --status              # Check config, helper files, and add/edit/api anchors
v-mail-forward-policy --audit               # Scan mail.conf, mail/<domain>.conf, ~/.forward, and Sieve
v-mail-forward-policy --audit --json        # Machine-readable audit output (exit 2 if external found)
v-mail-forward-policy --check user1 a@b.com # Test policy decision for a non-admin user (0=allow, 1=block)
v-mail-forward-policy --apply               # Re-apply version-gated PHP hook anchors
v-mail-forward-policy --disable             # Remove hooks, helpers, and standalone APT hook (keeps config)
```

### Configuration & Operational Hardening

- **Scope modes (`SCOPE`):** `"user"` (default) permits only active non-suspended mail domains owned by that same HestiaCP user; `"server"` queries active (non-suspended) users and mail domains via `v-list-users` + `v-list-mail-domains` first and falls back to `/etc/exim4/domains/` only when CLI enumeration is unavailable. Unreadable configs or invalid `ENABLED` values fail closed, `:blackhole:` is permitted on account forwards and rejected on Catch-All redirects, and `ALLOWLIST_DOMAINS` adds optional comma-separated external exceptions.
- **Preserving existing exceptions:** Non-admin mailbox edits compute newly added targets against `$data[$v_account]["FWD"]`; pre-existing admin-configured external forwards can be kept or removed while adding new external targets is blocked.
- **Quota hardening (`MAIL_DOMAINS`):** HestiaCP's `v-add-mail-domain` does not verify public DNS/MX ownership. Set non-admin `MAIL_DOMAINS` quotas to match each account's real domain count (never `unlimited`) so a user cannot temporarily add `gmail.com`, create a forward, and delete the domain.
- **Monitoring & APT safety:** `v-security-audit --system` reports active external account forwards, Catch-All redirects, `~/.forward` files, and Dovecot Sieve redirect rules as check `S67` (skipping suspended users/domains and symlinks). Core PHP hook updates follow `scripts/lib/version-gate.sh` (holding automatically during untested HestiaCP APT upgrades) and preserve native `hst_validate_mail_forward_policy` helpers on `HestiaCP 1.11.0+` upgrades while removing obsolete `mail-forward-policy-ui.php`.

---

## v-add-exim-limit

Configures Exim4 attachment size enforcement and header `From:` / HELO anti-spoofing rules in `/etc/exim4/exim4.conf.template`, backed up to `/var/backups/hestiacp-useful-tools/` and validated with `update-exim4.conf` + `/usr/sbin/exim4 -bV` (with automatic rollback on error) before restarting `exim4`.

| Component | Path | Description |
| :--- | :--- | :--- |
| **CLI Script** | `/usr/local/hestia/bin/v-add-exim-limit` | Applies/updates `acl_smtp_dkim` (`acl_check_dkim`) + `acl_check_data:` rules and repairs upstream `#5798` brace bug |
| **Monitor Helper** | `/usr/local/hestia/bin/monitor_large_emails.py` | Tails `/var/log/exim4/mainlog` hourly and emails admin on rejections (`--test` supported) |
| **Config** | `/etc/hestiacp-exim-limit.conf` | `MAX_MESSAGE_SIZE_MB` (default `25`), `LIMIT_OUTGOING_ONLY` (`TRUE`), `BLOCK_HEADER_FROM_SPOOF` (`TRUE`), `ALLOW_DKIM_ALIGNED_LOCAL_FROM` (`TRUE`) |
| **Cron** | `/etc/cron.d/exim-large-monitor` | Hourly root cron running `monitor_large_emails.py` |

Re-run `v-add-exim-limit` after editing `/etc/hestiacp-exim-limit.conf`. With `ALLOW_DKIM_ALIGNED_LOCAL_FROM="TRUE"`, legitimate external ESPs (Resend, SES, Postmark, SendGrid, Mailgun, Brevo) delivering into local mailboxes with a local `From:` domain are permitted automatically when a single `From:` header matches a passing `d=<From-domain>` DKIM signature; unsigned/unaligned external senders require `/etc/exim4/white-blocks.conf`.

---

## v-optimize-fail2ban

Balances Fail2Ban email jail thresholds (`dovecot-iptables` and `exim-iptables`) by writing `/etc/fail2ban/jail.d/99-hestiacp-email-hardening.local` (`maxretry = 5`, `findtime = 600`, `bantime = 7200`), taking `.local` precedence over `/etc/fail2ban/jail.local` across HestiaCP updates and removing legacy `.conf` overrides.

```bash
v-optimize-fail2ban              # Apply configuration and reload Fail2Ban
v-optimize-fail2ban --status     # Inspect live maxretry, findtime, bantime, and ban counts
v-optimize-fail2ban --dry-run    # Preview target .local configuration without writing
v-optimize-fail2ban --unban <IP> # Unban an IP across dovecot-iptables, exim-iptables, and recidive
```

---

## v-optimize-logrotate

Upgrades `/etc/logrotate.d/apache2` and `/etc/logrotate.d/nginx` from `weekly` (`rotate 4`) to `daily` (`rotate 14`, `compress`, `delaycompress`), backing up originals to `/var/backups/hestiacp-useful-tools/logrotate-optimize/` and validating with `logrotate -d` before forcing an immediate rotation.

```bash
v-optimize-logrotate             # Apply daily/rotate-14 configs and run logrotate -f
v-optimize-logrotate --dry-run   # Show current logrotate state and planned changes only
v-optimize-logrotate --no-force  # Apply configs without forcing immediate rotation
```

---

## v-patch-nginx-txt-nocache

Prevents Nginx from serving `.txt` files (`robots.txt`, `llms.txt`, `ads.txt`, `security.txt`) with `expires max` long-term caching. Strips `|txt|` from `/usr/local/hestia/data/templates/web/nginx/*.{tpl,stpl}` and `nginx/php-fpm/*.{tpl,stpl}`, active `/home/*/conf/web/*/nginx*.conf` files (reloading Nginx only if `nginx -t` passes), and `PROXY_EXT` / `default_extensions` in `data/users/*/web.conf`, `v-add-web-domain`, `v-add-web-domain-proxy`, `v-change-web-domain-proxy-tpl`, and `edit_web.php`. Version-gated and persisted across HestiaCP APT updates via `/etc/apt/apt.conf.d/99hestia-custom-patches`.

```bash
v-patch-nginx-txt-nocache        # Patch templates, active domain configs, and PROXY_EXT definitions
```

---

## Backup Hooks (`backup-core-patches`)

Installed as `0755 root:root` binaries in `/usr/local/hestia/bin/` by `scripts/backup-core-patches/install.sh` and invoked by patched `v-backup-user` / `v-backup-users`:

| Hook | Arguments / Config | Function |
| :--- | :--- | :--- |
| `v-backup-user-hook` | `USER TARBALL` | Organizes local `.tar` and log into `/backup/YYYY/MM_MONTH/USER/` with root `/backup/` symlinks; cleans orphaned logs in remote-only mode |
| `v-backup-user-notify-hook` | `USER SUBJ ADMIN_EMAIL NOTIFY LOG_FILE` | Sends multipart HTML single-user backup email with status (`SUCCESS`, `WARNING`, `FAILED`) and log attachment |
| `v-backup-users-notify-hook` | `/usr/local/hestia/log/backup.log` | Compiles global daily/batch HTML backup report and uploads the batch log to B2 when configured |
| `v-backup-users-retention-hook` | `/etc/hestiacp-backup-retention.conf` | Executes `v-prune-backups --dry-run` or `--apply` after `v-backup-users` when `RETENTION_ENABLED="TRUE"` and `RETENTION_AUTO_RUN="TRUE"`, logging to `/usr/local/hestia/log/backup-retention.log` |
