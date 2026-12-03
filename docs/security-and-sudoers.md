# Security & Least-Privilege Sudoers Guide

`@webxtekstudio/hestiacp-mcp` is designed around fail-closed defaults, zero shell interpolation, and strict least-privilege remote execution.

## Fail-Closed Defaults

- **Read-only out of the box:** `HESTIACP_ALLOW_WRITE`, `HESTIACP_ALLOW_DESTRUCTIVE`, `HESTIACP_ALLOW_SYSTEM`, `HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM`, `HESTIACP_ALLOW_UNVERIFIED_VERSION`, and `HESTIACP_ALLOW_INSECURE_HTTP` all default to `false`.
- **Two-gate mutation registration:** Mutating tools register only when BOTH the `mutations` toolset is enabled in `HESTIACP_TOOLSETS` AND the target's effective policy enables the matching risk flag (`allowWrite`, `allowDestructive`, or `allowSystem`).
- **Human-in-the-loop confirmation:** `destructive` and `system` operations require MCP form elicitation approval (`elicitation/create`) with HMAC-sealed single-use `requestState`. Non-elicitation clients fail closed (`ELICITATION_REQUIRED`) unless `HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM=true` enables the 2-step single-use HMAC `confirmationToken` workflow (5-minute TTL, bound to exact target, command, risk, and arguments).
- **Unconditional blocklist:** 15 internal, auth, arbitrary-execution, and raw filesystem helpers (including `v-run-cli-cmd`, `v-check-api-key`, `v-check-user-password`, `v-list-access-key`, `v-open-fs-file`, and `v-open-fs-config`) are permanently blocked (`BLOCKED_COMMAND`). Sensitive single-value lookup keys (`RKEY`, `TWOFA`, `QRCODE`, `MD5`, `PASSWORD`, `HASH`, `SECRET*`, `*_KEY`) are rejected as well.

## SSH Transport & Concurrency Guardrails

- **No shell interpolation:** OpenSSH is invoked via `execFile('ssh', ..., { shell: false })` with `--` option termination, `BatchMode=yes`, `StrictHostKeyChecking=yes` (default), optional pinned `knownHostsPath`, and POSIX single-quoted arguments.
- **Per-target concurrency & safe retries:** `SshHestiaTransport` bounds concurrent SSH calls via a semaphore (`HESTIACP_SSH_MAX_CONCURRENT`, default `4`, clamped `1..16`, queue cap `64`) and restricts transient exit-`255` retries (`HESTIACP_SSH_READ_RETRIES`, default `1`, clamped `0..2`) strictly to verified read-only methods (never mutations, toolkit/overlay executions, `SIGTERM` timeouts, or buffer overflows).
- **Optional SSH ControlMaster (POSIX only):** Set `HESTIACP_SSH_CONTROL_MASTER=true` (or `"sshControlMaster": true` in `servers.json`) to reuse a private `0700` control socket under `os.tmpdir()`, reducing SSH handshake latency during multi-probe sweeps. Automatically disabled on `win32`.

## Least-Privilege Sudoers (`examples/sudoers.hestiacp-mcp.example`)

Prefer `HESTIACP_SSH_EXEC_MODE=sudo` with a dedicated unprivileged OS account (`hestia-mcp`) instead of direct `root` SSH login.

### Sudoers Hardening Rules

1. **Requires `sudo >= 1.9.10`** (standard on Debian 12+ and Ubuntu 24.04+) for anchored PCRE argument matching (`^...$`).
2. **Zero unsafe wildcards:**
   - Never use `NOPASSWD: ALL`, `/bin/sh`, `/usr/bin/mariadb`, or wildcard `/usr/sbin/sysctl *` (which allows `sysctl -w` kernel writes). The example ships explicit per-key `/usr/sbin/sysctl -n <key>` rules only.
   - Never use `tail -n * -- /var/log/...` (whitespace + extra arguments can append `/etc/shadow`). The optional `hestia_tail_log` block uses anchored `^-n [0-9]{1,4} -- /var/log/...$` patterns.
   - IPv6 firewall guard detection uses standard `/usr/sbin/ip6tables -S INPUT` and `/usr/sbin/nft list tables ip6`.
3. **Read-only journald access:** Add `hestia-mcp` to the `systemd-journal` group (`usermod -aG systemd-journal hestia-mcp`) so `hestia_host_journal_read` works without granting root `journalctl` sudo rules.
4. **Opt-in Host Control mutations:** Commented out by default in [`examples/sudoers.hestiacp-mcp.example`](../examples/sudoers.hestiacp-mcp.example). Uses explicit `/usr/bin/systemctl <verb> <unit>` literals (omitting `ssh`/`sshd`/`systemd-journald`/`rsyslog`, omitting `stop` on `hestia`/`fail2ban`/`crowdsec`/`cron`, and omitting `reload` on non-reloadable services), exact `journalctl --vacuum-*` and `apt-get clean` literals, and anchored PCRE rules for `fail2ban-client`, `cscli decisions`, and `exim4`.

### Installation & Validation

```bash
sudo install -m 0440 -o root -g root examples/sudoers.hestiacp-mcp.example /etc/sudoers.d/hestiacp-mcp
sudo visudo -cf /etc/sudoers.d/hestiacp-mcp
```

Run `hestiacp-mcp doctor --security` locally after configuring SSH keys, `known_hosts`, `servers.json`, or `HESTIACP_AUDIT_LOG`. See [SECURITY.md](../SECURITY.md) for the complete threat model.
