# Platform Compatibility Matrix

`@webxtekstudio/hestiacp-mcp` targets the official **HestiaCP 1.10.10** supported Linux distribution matrix and probes each SSH target once per session (10-minute TTL cache, invalidated on SSH transport errors) to adapt binary paths (across 39 resolved system binaries), sudoers compatibility, stack detection (`hestiaStack.mail` / `hestiaStack.db`), and output parsers.

## Official HestiaCP 1.10.10 Matrix

| Distribution | Version / Codename | Sudo Flavour | PCRE Regex in Sudoers | Coreutils | Firewall Default | Compatibility |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Debian | `12` (`bookworm`) | Classic `sudo >= 1.9.13` | Supported (not used) | `gnu` | `nftables` / `iptables-nft` | `supported` |
| Debian | `13` (`trixie`) | Classic `sudo >= 1.9.16` | Supported (not used) | `gnu` | `nftables` | `supported` |
| Ubuntu | `22.04` (`jammy`) | Classic `sudo 1.9.9` | **Unsupported** (`< 1.9.10`) | `gnu` | `iptables-nft` | `supported` |
| Ubuntu | `24.04` (`noble`) | Classic `sudo >= 1.9.15` | Supported (not used) | `gnu` | `nftables` | `supported` |
| Ubuntu | `26.04` (`resolute`) | **`sudo-rs`** (default) | **Unsupported** | **`uutils`** (Rust) | `nftables` | `supported` |

Any distribution outside this 5-OS matrix reports `compatibility: "untested"` (`os.supported: false`) with a clear warning in `hestiacp-mcp doctor --probe` and platform diagnostics, while degrading cleanly instead of failing.

## Known Cross-Distro & Stack Differences

### 1. Classic `sudo 1.9.9` vs `sudo >= 1.9.10` vs `sudo-rs`

- **Ubuntu 22.04** ships `sudo 1.9.9`, which lacks PCRE `^...$` regex matching support (introduced in `sudo 1.9.10`).
- **Ubuntu 26.04** ships `sudo-rs` by default, which rejects both PCRE `^...$` regexes and mid-argument `*` wildcards (for example `/usr/bin/tail -n * -- /var/log/...`), as well as `Defaults !requiretty`.
- To support all 5 distributions uniformly without wildcards or regexes, `hestiacp-mcp` generates **100% literal sudoers rules** via `hestiacp-mcp doctor --print-sudoers` and [`examples/sudoers.hestiacp-mcp.example`](../examples/sudoers.hestiacp-mcp.example).
- Variable line counts for `hestia_tail_log`, `hestia_search_logs`, and `hestia_host_journal_read` are rounded up to fixed buckets (`50 | 100 | 200 | 500`, or `50 | 100 | 200` for journald) so every permitted command matches a literal `sudoers` line.
- Variable-IP IDS mutations (`hestia_host_ids_ban_control` for Fail2Ban/CrowdSec) cannot be expressed literally without wildcards, so they fail closed with `SUDO_LITERAL_UNSUPPORTED` in SSH `sudo` mode and direct the operator to `direct` mode or `v-delete-firewall-ban` (`hestia_delete_firewall_ban`).

### 2. GNU Coreutils vs Rust `uutils` Coreutils

- **Ubuntu 26.04** replaces GNU coreutils with Rust `uutils` by default. Minor formatting differences in `df`, `du`, `stat`, `sort`, and `ps` are handled by tolerant parsers and recorded in `PlatformProfile.coreutils` (`gnu | uutils | unknown`).
- The CI `platform-compat` workflow validates real SSH execution in both `direct` and `sudo` modes across all 5 container images (`debian:12`, `debian:13`, `ubuntu:22.04`, `ubuntu:24.04`, `ubuntu:26.04`), verifying `visudo -cf` on generated sudoers files on both classic `sudo` and `sudo-rs`.

### 3. Mail & Database Stack Detection (Exim4 / Postfix, MariaDB / PostgreSQL)

- `PlatformProfile` resolves 39 binaries including `pg_isready`, `psql`, `postqueue`, and `tar`, and inspects HestiaCP stack configuration (`hestiaStack.mail` as `exim4 | postfix | none` and `hestiaStack.db` as `mariadb | mysql | pgsql`).
- **`hestia_exim_queue_status`:** Automatically switches to Postfix (`postqueue -p | tail -n 60`, returning `mailSystem: "postfix"`) when `hestiaStack.mail === "postfix"`, while keeping standard `exim -bpc` / `exim -bp` behavior on Exim4 hosts.
- **`hestia_postgres_health`:** Inspects `pg_isready`, PostgreSQL version, connection utilization, buffer cache hit ratio, and top 50 database sizes when PostgreSQL is installed, and degrades cleanly with `status: "not_installed"` (`reasonCode: "POSTGRES_NOT_INSTALLED"`) on MariaDB-only hosts.

### 4. Container and Non-Systemd Behavior

- In minimal containers without PID 1 `systemd` or without `/usr/local/hestia/conf/hestia.conf`:
  - `hestiaStack.installed` is recorded as `false`, and Hestia-specific commands/checks degrade cleanly (`skipped` in advisor checks or structured errors on `v-*` CLI calls).
  - `hestia_host_systemd_inspect` (including `view: "security"` via `systemd-analyze security`) tolerates absent `systemd` D-Bus/PID 1 cleanly without crashing or returning `NaN`.
  - Unrecognized container OS images or non-matrix versions report `compatibility: "untested"` with an informational warning while continuing to run standard Linux host inspection tools.
