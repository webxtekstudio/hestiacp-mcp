# @webxtekstudio/hestiacp-mcp

Clean-room TypeScript MCP (Model Context Protocol) server (`v0.8.0`) for **HestiaCP** (`1.10.10`) and **Linux host administration** over `stdio`.

Fail-closed and read-only by default: zero shell interpolation, strict Zod validation, automatic secret redaction, human-in-the-loop confirmation for destructive/system actions, and full observability across HestiaCP and underlying Debian/Ubuntu services.

## Quick Start in 30 Seconds

**Requirements:** Node.js `>= 22.0.0`, plus either OpenSSH (`ssh`) with key auth or HestiaCP REST API credentials.

```bash
npm install
npm run build

# Generate a ready-to-paste client snippet (stdout-only, never reads secrets or writes disk)
node dist/index.js init --client claude --transport ssh --toolsets ops

# Verify config, catalog, knowledge guides, and security posture
node dist/index.js doctor --security --json
```

### Choose a Context Budget (`HESTIACP_TOOLSETS`)

| Preset | Tools (Read-Only) | Best For |
| :--- | :--- | :--- |
| `ops` **(recommended)** | `63` | Everyday SRE, diagnostics, forensics, ServerOps, Linux host control plane, upgrades, and guides |
| `minimal` | `33` | Lean LLM context budgets (`core` HestiaCP read tools, `knowledge`, and 4 catalog meta-tools) |
| `all` (default) | `72` (`93` `allowWrite`, `118` full opt-in) | Full surface including companion toolkit wrappers (`webxtekstudio/hestiacp-useful-tools`) |

Set `HESTIACP_TOOLSETS=ops` or `HESTIACP_TOOLSETS=minimal` in your MCP client config to keep LLM token usage lean.

## What You Get

- **526-Command HestiaCP Catalog + Curated Tools (`core` + meta-tools):** 28 curated read-only tools across users, web, SSL, DNS, mail, databases, cron, and classic/Restic backups, plus `hestia_search_commands`, `hestia_describe_command`, `hestia_run_read`, and `hestia_get_capabilities`.
- **Linux Host Control Plane (`host`):** 6 read-only SSH inspection tools (`hestia_host_systemd_inspect`, `hestia_host_journal_read`, `hestia_host_resources_inspect`, `hestia_host_network_inspect`, `hestia_host_schedule_and_apt_inspect`, `hestia_host_tls_audit`) plus 4 opt-in `allowSystem` control tools (`hestia_host_service_control`, `hestia_host_ids_ban_control`, `hestia_host_exim_queue_control`, `hestia_host_maintenance_cleanup`).
- **Diagnostics, Forensics & Deep SRE (`diagnostics`, `forensics`, `serverops`):** 22 read-only tools for allowlisted log tailing/fixed-string search, cross-log correlation, CrowdSec/Fail2Ban inspection, PHP-FPM/MariaDB health, metadata-only threat hunting and WordPress audits, host-IP-validated `hestia_vhost_http_probe`, `hestia_host_scorecard`, `hestia_ops_snapshot`, `hestia_ops_diff`, and multi-target `hestia_fleet_health_matrix`.
- **Knowledge, Resources, Completions & Prompts:** `hestia_get_guide`, 19 static MCP Resources (`hestia://capabilities`, `hestia://audit/recent`, `hestia://targets`, and 16 bundled guides) + `hestia://knowledge/{topic}` template with native `completion/complete`, best-effort `notifications/progress`, and 11 diagnostic MCP Prompts (`hestia_host_triage`, `hestia_full_sre_audit`, `hestia_incident_triage`, `hestia_compromise_triage`, and more).
- **Companion Toolkit (`toolkit` & `upgrade`):** Auto-detects [webxtekstudio/hestiacp-useful-tools](https://github.com/webxtekstudio/hestiacp-useful-tools) on SSH hosts for backup verification, security audits, Restic management, and upgrade readiness/post-upgrade syntax checks.

## Transport Configuration

### Option A: OpenSSH (`HESTIACP_SSH_EXEC_MODE=sudo` recommended)

```json
{
  "mcpServers": {
    "hestiacp": {
      "command": "npx",
      "args": ["-y", "@webxtekstudio/hestiacp-mcp"],
      "env": {
        "HESTIACP_TRANSPORT": "ssh",
        "HESTIACP_SSH_HOST": "203.0.113.10",
        "HESTIACP_SSH_USER": "hestia-mcp",
        "HESTIACP_SSH_EXEC_MODE": "sudo",
        "HESTIACP_SSH_STRICT_HOST_KEY_CHECKING": "yes",
        "HESTIACP_SSH_PRIVATE_KEY_PATH": "/etc/hestiacp-mcp/keys/id_ed25519",
        "HESTIACP_SSH_KNOWN_HOSTS_PATH": "/etc/hestiacp-mcp/known_hosts",
        "HESTIACP_TOOLSETS": "ops"
      }
    }
  }
}
```

### Option B: HestiaCP REST API

```bash
export HESTIACP_TRANSPORT=api
export HESTIACP_API_URL=https://panel.example.com:8083
export HESTIACP_ACCESS_KEY=your_access_key
export HESTIACP_SECRET_KEY=your_secret_key
export HESTIACP_TOOLSETS=ops
```

## Security Posture (Fail-Closed by Default)

- **Read-only by default:** `HESTIACP_ALLOW_WRITE`, `HESTIACP_ALLOW_DESTRUCTIVE`, and `HESTIACP_ALLOW_SYSTEM` all default to `false` (mutations also require `mutations` in `HESTIACP_TOOLSETS`).
- **Human confirmation for high risk:** `destructive` and `system` tools enforce MCP form elicitation (`elicitation/create`) or an opt-in 2-step single-use HMAC `confirmationToken` (`HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM=true`), plus `dryRun` previews and syntax pre-flight checks before service restarts/reloads.
- **No shell injection or secret leaks:** SSH spawns via `execFile(..., { shell: false })` with POSIX single-quoting, 15 auth/raw-fs commands are permanently blocked, SSL private keys and `MD5` mailbox hashes are redacted, remote stdout is framed with `[UNTRUSTED DATA]`, and decisions log to `HESTIACP_AUDIT_LOG` (JSONL with `O_NOFOLLOW` and `0600`).

## Documentation

- [Tools, Resources & Prompts Reference](./docs/tools-reference.md): Full tool inventory, toolset breakdown, and surface counts (`33` / `63` / `72` / `93` / `118`).
- [Security & Least-Privilege Sudoers Guide](./docs/security-and-sudoers.md): Fail-closed policy gates, SSH ControlMaster, and `sudo >= 1.9.10` setup.
- [Multi-Server Profiles & Overlays](./docs/multi-server-and-overlays.md): Full environment variables table, `HESTIACP_SERVERS_FILE`, and `HESTIACP_OVERLAY_DIR`.
- [Security Policy](./SECURITY.md) and [Configuration Examples](./examples/README.md) (`examples/sudoers.hestiacp-mcp.example`, `servers.example.json`, `systemd/`, `mcp-clients.example.json`).

## Development & Verification

```bash
npm run typecheck
npm run lint
npm test
npm run build
npm run check:knowledge
npm run check:catalog -- --hestia-root /path/to/hestiacp
```

## License

MIT
