# Security & Least-Privilege Sudoers Guide

`@webxtekstudio/hestiacp-mcp` is designed around fail-closed defaults, zero shell interpolation, and strict least-privilege remote execution.

## Fail-Closed Defaults

- **Read-only out of the box:** `HESTIACP_ALLOW_WRITE`, `HESTIACP_ALLOW_DESTRUCTIVE`, `HESTIACP_ALLOW_SYSTEM`, `HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM`, `HESTIACP_ALLOW_UNVERIFIED_VERSION`, and `HESTIACP_ALLOW_INSECURE_HTTP` all default to `false`.
- **Two-gate mutation registration:** Mutating tools register only when BOTH the `mutations` toolset is enabled in `HESTIACP_TOOLSETS` AND the target's effective policy enables the matching risk flag (`allowWrite`, `allowDestructive`, or `allowSystem`).
- **Human-in-the-loop confirmation:** `destructive` and `system` operations require MCP form elicitation approval (`elicitation/create`) with HMAC-sealed single-use `requestState`. Non-elicitation clients fail closed (`ELICITATION_REQUIRED`) unless `HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM=true` enables the 2-step single-use HMAC `confirmationToken` workflow (5-minute TTL, bound to exact target, command, risk, and arguments).
- **Advisor vs mutation boundary:** `hestia_host_hardening_advisor` is strictly read-only and never modifies system state. Applying automated HestiaCP hardening pillars requires explicit opt-in via `hestia_harden_apply` (`v-harden-server`, `system`-tier with `allowSystem`, `dryRun`, and human confirmation) or operator-executed distro commands.
- **Unconditional blocklist:** 15 internal, auth, arbitrary-execution, and raw filesystem helpers (including `v-run-cli-cmd`, `v-check-api-key`, `v-check-user-password`, `v-list-access-key`, `v-open-fs-file`, and `v-open-fs-config`) are permanently blocked (`BLOCKED_COMMAND`). Sensitive single-value lookup keys (`RKEY`, `TWOFA`, `QRCODE`, `MD5`, `PASSWORD`, `HASH`, `SECRET*`, `*_KEY`) are rejected as well.

## SSH Transport & Concurrency Guardrails

- **No shell interpolation:** OpenSSH is invoked via `execFile('ssh', ..., { shell: false })` with `--` option termination, `BatchMode=yes`, `StrictHostKeyChecking=yes` (default), optional pinned `knownHostsPath`, and POSIX single-quoted arguments.
- **Per-target concurrency & safe retries:** `SshHestiaTransport` bounds concurrent SSH calls via a semaphore (`HESTIACP_SSH_MAX_CONCURRENT`, default `4`, clamped `1..16`, queue cap `64`) and restricts transient exit-`255` retries (`HESTIACP_SSH_READ_RETRIES`, default `1`, clamped `0..2`) strictly to verified read-only methods (never mutations, toolkit/overlay executions, `SIGTERM` timeouts, or buffer overflows).
- **Optional SSH ControlMaster (POSIX only):** Set `HESTIACP_SSH_CONTROL_MASTER=true` (or `"sshControlMaster": true` in `servers.json`) to reuse a private `0700` control socket under `os.tmpdir()`, reducing SSH handshake latency during multi-probe sweeps. Automatically disabled on `win32`.

## 100% Literal Least-Privilege Sudoers (`doctor --print-sudoers`)

Prefer `HESTIACP_SSH_EXEC_MODE=sudo` with a dedicated unprivileged OS account (`hestia-mcp`) instead of direct `root` SSH login.

Ubuntu 22.04 ships `sudo 1.9.9` (no PCRE regex support) and Ubuntu 26.04 ships `sudo-rs` (rejects regexes, mid-argument wildcards, and `Defaults !requiretty`). To ensure portability across all 5 official HestiaCP 1.10.10 distributions, `hestiacp-mcp` uses **100% literal sudoers rules** (see [Platform Compatibility Matrix](./platform-compatibility.md)):

- **Generate per host:** Run `hestiacp-mcp doctor --print-sudoers --probe` (optionally `--target <id>`, `--user <name>`, `--include-mutations`, or `--json`). The generator tailors rules to detected binaries, web/mail/DB/FTP stack, PHP-FPM versions, and toolkit presence.
- **Reference drop-in:** [`examples/sudoers.hestiacp-mcp.example`](../examples/sudoers.hestiacp-mcp.example) is generated for a reference Debian 12 HestiaCP stack.

### Sudoers Hardening Rules

1. **Zero PCRE regexes or mid-argument globs:**
   - Never use `^...$` PCRE rules or mid-argument `*` globs.
   - Standalone trailing `*` appears ONLY on allowlisted `/usr/local/hestia/bin/v-*` commands.
   - Never use `NOPASSWD: ALL`, `/bin/sh`, `/usr/bin/mariadb`, or wildcard `/usr/sbin/sysctl *`. Sysctl reads use explicit per-key `/usr/sbin/sysctl -n <key>` literals.
   - Log tailing (`hestia_tail_log`, `hestia_search_logs`) and `journalctl` (`hestia_host_journal_read`) round line counts up to fixed buckets (`50 | 100 | 200 | 500` for `tail`, `50 | 100 | 200` for `journalctl`) so every invocation maps to an exact literal rule.
   - IPv6 firewall guard detection uses `/usr/sbin/ip6tables -S INPUT` and `/usr/sbin/nft list tables ip6`.
2. **Read-only journald access:** Add `hestia-mcp` to the `systemd-journal` group (`usermod -aG systemd-journal hestia-mcp`) so `hestia_host_journal_read` avoids unnecessary `sudo` overhead.
3. **Variable-IP IDS mutations (`SUDO_LITERAL_UNSUPPORTED`):**
   - `fail2ban-client set <jail> unbanip <ip>` and `cscli decisions add/delete --ip <ip>` take arbitrary IP arguments that cannot be represented in literal sudoers without wildcards.
   - When `HESTIACP_SSH_EXEC_MODE=sudo` is active, `hestia_host_ids_ban_control` fails closed with `reasonCode: "SUDO_LITERAL_UNSUPPORTED"` and directs operators to either `HESTIACP_SSH_EXEC_MODE=direct` or HestiaCP's own `hestia_delete_firewall_ban` (`v-delete-firewall-ban`) / `hestia_add_firewall_ban` (`v-add-firewall-ban`).
   - Similarly, per-message Exim queue actions (`thaw_message`, `deliver_message`, `remove_message`) require `direct` mode, while `flush_queue` (`exim4 -qff`) has a literal rule.
4. **Opt-in Host Control mutations:** Commented out by default (uncommented with `--include-mutations`). Uses explicit `/usr/bin/systemctl <verb> <unit>` literals (omitting `ssh`/`sshd`/`systemd-journald`/`rsyslog`, omitting `stop` on `hestia`/`fail2ban`/`crowdsec`/`cron`, and omitting `reload` on non-reloadable services), exact `journalctl --vacuum-*` literals, `/usr/bin/apt-get update` (`refresh_package_lists`), and `/usr/bin/apt-get clean`.

### Installation & Validation

```bash
# Generate host-tailored literal sudoers via SSH probe (recommended)
node dist/index.js doctor --print-sudoers --probe > /tmp/hestiacp-mcp.sudoers

# Or start from the reference example
sudo install -m 0440 -o root -g root /tmp/hestiacp-mcp.sudoers /etc/sudoers.d/hestiacp-mcp
sudo visudo -cf /etc/sudoers.d/hestiacp-mcp
```

Run `hestiacp-mcp doctor --security` locally after configuring SSH keys, `known_hosts`, `servers.json`, or `HESTIACP_AUDIT_LOG`. See [SECURITY.md](../SECURITY.md) for the complete threat model.
