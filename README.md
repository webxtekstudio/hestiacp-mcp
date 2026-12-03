# @webxtekstudio/hestiacp-mcp

Clean-room TypeScript MCP (Model Context Protocol) server for HestiaCP server administration over `stdio`.

Built for HestiaCP `1.10.10` with a fail-closed, read-only security posture by default.

## Architecture: 2-Layer 526-Command Design

1. **Layer 1 - Curated Read-Only Tools (17 tools):** Ergonomic, strongly typed MCP tools for everyday inspection across system health, services, firewall, users, web domains, DNS, mail, databases, cron jobs, and backups. All curated tools automatically request JSON output (`json`) when supported and return structured JSON alongside readable summaries.
2. **Layer 2 - Catalog & Generic Read Runner (4 meta-tools):** Full visibility into all **526** HestiaCP `1.10.10` CLI commands across **13** domains and **5** risk classes (`read`, `write`, `destructive`, `system`, `blocked`):
   - `hestia_search_commands`: Filter commands by keyword, domain, risk class, or blocked status.
   - `hestia_describe_command`: Inspect exact positional arguments, types, JSON support, long-running flag, risk class, and policy executability.
   - `hestia_run_read`: Execute any `read`-classified HestiaCP command with strict per-argument validation and policy enforcement.
   - `hestia_get_capabilities`: Inspect configured targets, active policy flags, catalog metadata, and transport mode (with all secrets redacted).

## Security Posture (Fail-Closed by Default)

- **Read-only out of the box:** `HESTIACP_ALLOW_WRITE`, `HESTIACP_ALLOW_DESTRUCTIVE`, and `HESTIACP_ALLOW_SYSTEM` all default to `false`.
- **Blocked internal helpers:** 12 internal/auth/arbitrary-execution commands (such as `v-run-cli-cmd`, `v-check-api-key`, `v-check-user-password`, `v-make-tmp-file`) are unconditionally blocked and cannot be enabled via policy flags.
- **Strict argument validation:** Every command argument is validated against its catalog type (`user`, `domain`, `ip`, `email`, `dbName`, `path`, `format`, `yesno`, `port`, `protocol`, `snapshotId`, `identifier`, `secret`, `textSafe`), rejecting control characters, newlines, path traversal (`..`), non-canonical IPv4 literals, and flag injection.
- **Version drift detection:** Compares detected server version against `HESTIACP_EXPECTED_VERSION` (default `1.10.10`), surfacing a clear drift warning on read operations and blocking non-read operations unless `HESTIACP_ALLOW_UNVERIFIED_VERSION=true`.
- **Automatic secret redaction:** Access keys, secret keys, passwords, PEM private keys, and bearer tokens are scrubbed from tool outputs and error messages.
- **Stdout isolation:** MCP JSON-RPC frames use `stdout` exclusively; operational diagnostics go strictly to `stderr`.

See [SECURITY.md](./SECURITY.md) for the full threat model and hardening checklist.

## Requirements

- Node.js `>= 22.0.0`
- Either:
  - HestiaCP REST API access (`HESTIACP_API_URL`, `HESTIACP_ACCESS_KEY`, `HESTIACP_SECRET_KEY`), or
  - OpenSSH client (`ssh`) with key-based authentication to the HestiaCP host.

## Installation & Build

```bash
npm install
npm run build
```

## Configuration

### Option A: HestiaCP REST API Transport

```bash
export HESTIACP_TRANSPORT=api
export HESTIACP_API_URL=https://panel.example.com:8083
export HESTIACP_ACCESS_KEY=your_access_key
export HESTIACP_SECRET_KEY=your_secret_key
```

HTTPS is enforced by default. `http://` is rejected unless `HESTIACP_ALLOW_INSECURE_HTTP=true` AND the hostname is loopback (`127.0.0.1`, `localhost`, `::1`).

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
| `HESTIACP_EXPECTED_VERSION` | `1.10.10` | Expected HestiaCP version for drift checks |
| `HESTIACP_ALLOW_WRITE` | `false` | Policy opt-in for `write` risk commands |
| `HESTIACP_ALLOW_DESTRUCTIVE` | `false` | Policy opt-in for `destructive` risk commands |
| `HESTIACP_ALLOW_SYSTEM` | `false` | Policy opt-in for `system` risk commands |
| `HESTIACP_ALLOW_UNVERIFIED_VERSION` | `false` | Allow non-read commands if version drifts |
| `HESTIACP_ALLOW_INSECURE_HTTP` | `false` | Allow `http://` only for loopback hosts |
| `HESTIACP_TIMEOUT_MS` | `30000` | Standard command timeout in milliseconds |
| `HESTIACP_LONG_RUNNING_TIMEOUT_MS` | `300000` | Timeout for long-running catalog commands |
| `HESTIACP_MAX_OUTPUT_BYTES` | `1048576` | Max buffered output bytes before truncation |
| `HESTIACP_SSH_PORT` | `22` | SSH server port |
| `HESTIACP_SSH_EXEC_MODE` | `direct` | `direct` or `sudo` (`sudo -n`) |
| `HESTIACP_SSH_STRICT_HOST_KEY_CHECKING` | `yes` | `yes` or `accept-new` |
| `HESTIACP_BIN_DIR` | `/usr/local/hestia/bin` | Remote HestiaCP CLI directory |

## Curated Tools

- System & Network: `hestia_get_system_overview`, `hestia_list_services`, `hestia_get_sys_config`, `hestia_list_sys_ips`
- Firewall: `hestia_list_firewall_rules`, `hestia_list_firewall_bans`
- Users: `hestia_list_users`, `hestia_get_user`
- Web: `hestia_list_web_domains`, `hestia_get_web_domain`
- DNS: `hestia_list_dns_domains`, `hestia_list_dns_records`
- Mail: `hestia_list_mail_domains`, `hestia_list_mail_accounts`
- Databases, Cron & Backups: `hestia_list_databases`, `hestia_list_cron_jobs`, `hestia_list_backups`

## Recommended Companion Repository

For production HestiaCP hardening scripts, PHP/MariaDB tuning guides, backup verification helpers, and curated operational knowledge bases, pair this MCP server with:

- **[webxtekstudio/hestiacp-useful-tools](https://github.com/webxtekstudio/hestiacp-useful-tools)**

## Development & Verification

```bash
npm run typecheck
npm run lint
npm test
npm run build
```

To verify catalog parity against an upstream HestiaCP source tree:

```bash
npm run check:catalog -- --hestia-root /path/to/hestiacp
```

## License

MIT
