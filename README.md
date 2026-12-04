<p>
  <img src="./docs/assets/icon.svg" alt="hestiacp-mcp logo" width="80" height="80" />
</p>

# @webxtekstudio/hestiacp-mcp

[![CI](https://github.com/webxtekstudio/hestiacp-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/webxtekstudio/hestiacp-mcp/actions/workflows/ci.yml)
[![Platform Compatibility](https://github.com/webxtekstudio/hestiacp-mcp/actions/workflows/platform-compat.yml/badge.svg)](https://github.com/webxtekstudio/hestiacp-mcp/actions/workflows/platform-compat.yml)
[![npm](https://img.shields.io/npm/v/@webxtekstudio/hestiacp-mcp?style=flat-square&labelColor=080c09&color=54ff8a)](https://www.npmjs.com/package/@webxtekstudio/hestiacp-mcp)
[![GHCR](https://img.shields.io/badge/ghcr.io-hestiacp--mcp-5cf6ff?style=flat-square&labelColor=080c09&logo=docker&logoColor=5cf6ff)](https://github.com/webxtekstudio/hestiacp-mcp/pkgs/container/hestiacp-mcp)
[![Glama MCP Directory](https://img.shields.io/badge/glama-mcp%20directory-5cf6ff?style=flat-square&labelColor=080c09)](https://glama.ai/mcp/servers/josuetrindade/hestiacp-mcp)
[![Node.js >= 22](https://img.shields.io/badge/node-%3E%3D22-54ff8a?style=flat-square&labelColor=080c09&logo=node.js&logoColor=54ff8a)](https://nodejs.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-ffd24a?style=flat-square&labelColor=080c09)](./LICENSE)

Clean-room TypeScript MCP (Model Context Protocol) server (`v1.1.2`) for **HestiaCP** (`1.10.10`) and **Linux host administration** over `stdio` (plus optional stateless Streamable HTTP via `--http`).

Fail-closed and read-only by default: zero shell interpolation, strict Zod validation, automatic secret redaction, human-in-the-loop confirmation for destructive/system actions, and multi-distro host intelligence across Debian and Ubuntu.

## Quick Start in 30 Seconds

**Requirements:** Node.js `>= 22.0.0` (or `ghcr.io/webxtekstudio/hestiacp-mcp:1.1.2`), plus OpenSSH (`ssh`) with key auth or HestiaCP REST API credentials.

```bash
npm install && npm run build

# Generate a ready-to-paste client snippet (stdout-only, never reads secrets or writes disk)
node dist/index.js init --client claude --transport ssh --toolsets ops

# Generate a 100% literal sudoers drop-in tailored to your SSH target
node dist/index.js doctor --print-sudoers --probe

# Verify config, catalog, knowledge guides, and security posture
node dist/index.js doctor --security --json
```

Distributed on npm (`@webxtekstudio/hestiacp-mcp`), GHCR (`ghcr.io/webxtekstudio/hestiacp-mcp:1.1.2`), the Official MCP Registry (`server.json`, `io.github.webxtekstudio/hestiacp-mcp`), and indexed on [Glama](https://glama.ai/mcp/servers/josuetrindade/hestiacp-mcp).

### Choose a Context Budget (`HESTIACP_TOOLSETS`)

| Preset | Tools (Read-Only) | Best For |
| :--- | :--- | :--- |
| `ops` **(recommended)** | `86` | Everyday SRE, diagnostics, forensics, ServerOps, host intelligence, upgrades, guides |
| `minimal` | `41` | Lean LLM context budgets (`core` HestiaCP read tools, `knowledge`, and 4 meta-tools) |
| `dynamic` | `41` + `hestia_manage_toolsets` (`42` total) | Starts lean (`core`, `knowledge`) and toggles non-mutation toolsets at runtime |
| `all` (default) | `98` (`149` `allowWrite`, `200` full opt-in) | Full surface including companion `toolkit` wrappers (`webxtekstudio/hestiacp-toolkit`) & `wordpress` addon |

Set `HESTIACP_TOOLSETS=ops`, `minimal`, or `dynamic` in your MCP client config to keep LLM token usage lean.

## What You Get

- **526-Command Catalog + Curated Tools (`core` + meta-tools):** 36 curated read-only tools and 76 full-lifecycle mutation wrappers across users, web, FastCGI cache, FTP, SFTP jail, SSH keys, SSL, DNS, mail (forwards/autoreply/catchall/DKIM), databases, cron, and classic/Restic backups, plus `hestia_search_commands`, `hestia_describe_command`, `hestia_run_read`, `hestia_get_capabilities`, and `hestia_manage_toolsets` (`dynamic` mode).
- **Host Intelligence & Hygiene (`host`, `diagnostics`, `forensics`):** Probes target OS (`Debian 12/13`, `Ubuntu 22.04/24.04/26.04`), `sudo` vs `sudo-rs`, GNU vs `uutils` coreutils, mail/DB stack, and 39 binaries once per session. Includes `hestia_host_hardening_advisor` (`HX-*` risk scoring including `HX-WEB-007` proxy real-IP hygiene, `acceptedChecks`, 2-way remediations), `hestia_host_access_inventory`, `hestia_host_tuning_advisor`, `hestia_host_hygiene_audit` (zombie processes, orphan docroots/vhosts, stale staging folders, empty debug logs, world-readable public logs), `hestia_docroot_exposure_scan`, `hestia_backup_freshness`, `hestia_backup_archive_inspect` (non-extracting `tar -tf` / Restic), `hestia_web_template_audit`, `hestia_php_error_digest`, and `systemd-analyze security`.
- **Linux Host Control Plane (`host`):** 10 read-only SSH inspection/advisor tools (`systemd`, `journalctl`, `resources`, `network`, `schedule/apt`, `tls`, hardening advisor, access inventory, tuning advisor, hygiene audit) plus 6 opt-in control tools (`service_control`, `ids_ban_control`, `exim_queue_control`, `maintenance_cleanup`, `quarantine_docroot_artifacts`, `host_hygiene_cleanup`).
- **Diagnostics, Forensics & SRE (`diagnostics`, `forensics`, `serverops`):** 33 read-only tools for bucketed (`50|100|200|500`) log tailing/fixed-string search, cross-log correlation, Exim4 & Postfix mail queues, CrowdSec/Fail2Ban, PHP-FPM/MariaDB/PostgreSQL health (`hestia_postgres_health`, `hestia_db_size_breakdown`, `hestia_php_fpm_pool_config`), metadata-only threat hunting and WordPress audits (`duplicateSalts`), `hestia_http_security_audit`, `hestia_vhost_http_probe`, `hestia_disk_usage_breakdown`, `hestia_dns_alignment_audit`, `hestia_host_scorecard`, `hestia_ops_snapshot` (v2), `hestia_ops_diff`, and `hestia_fleet_health_matrix`.
- **Protocol v1.0, MCP Apps UI & Knowledge:** 27 typed `outputSchema` definitions, MCP Tasks (`tasks/create`, `tasks/get`, `tasks/list`, `tasks/result`, `tasks/cancel` with `execution.taskSupport: "optional"` on 20 long-running tools), RFC 5424 Logging (`logging/setLevel`), 3 sandboxed SEP-1865 `ui://` MCP Apps (Scorecard, Hardening Advisor, Fleet Matrix), `hestia_get_guide`, 22 static MCP Resources (`19` core/guides + `3` MCP Apps) + `hestia://knowledge/{topic}` template with `completion/complete`, `notifications/progress`, and 12 Prompts.
- **Optional Addons (`toolkit`, `wordpress`, `upgrade`, `overlay`):** Auto-detects [webxtekstudio/hestiacp-toolkit](https://github.com/webxtekstudio/hestiacp-toolkit) over SSH, adds WordPress site inspection/xmlrpc/salt rotation (`wordpress`), checks upgrades (`upgrade`), and mounts private scripts/status files (`HESTIACP_OVERLAY_DIR`).

## Architecture & Security Flows

### End-to-End Architecture & Transports

![End-to-End Architecture and Transports](./docs/assets/architecture-flow.svg)

### Fail-Closed Execution & Approval Flow

![Fail-Closed Execution and Approval Flow](./docs/assets/security-flow.svg)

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

### Option C: Optional Stateless Streamable HTTP (`--http`) & Docker

Use `--http` (or `HESTIACP_HTTP_ENABLED=true`) for local HTTP clients; requires `HESTIACP_HTTP_AUTH_TOKEN` (`>= 32` chars), binds `127.0.0.1:3100`, validates `Host`/`Origin`, and exposes `GET /healthz`:

```bash
export HESTIACP_HTTP_ENABLED=true
export HESTIACP_HTTP_AUTH_TOKEN="$(openssl rand -hex 32)"
node dist/index.js --http

# Or run the OCI image with read-only mounted SSH material
docker run --rm -i \
  -e HESTIACP_TRANSPORT=ssh -e HESTIACP_SSH_HOST=203.0.113.10 -e HESTIACP_SSH_USER=hestia-mcp \
  -e HESTIACP_SSH_EXEC_MODE=sudo -e HESTIACP_SSH_PRIVATE_KEY_PATH=/keys/id_ed25519 \
  -e HESTIACP_SSH_KNOWN_HOSTS_PATH=/keys/known_hosts \
  -v /etc/hestiacp-mcp/keys:/keys:ro ghcr.io/webxtekstudio/hestiacp-mcp:1.1.2
```

## Security Posture (Fail-Closed by Default)

- **Read-only by default:** `HESTIACP_ALLOW_WRITE`, `HESTIACP_ALLOW_DESTRUCTIVE`, and `HESTIACP_ALLOW_SYSTEM` default to `false` (mutations require `mutations` in `HESTIACP_TOOLSETS`, and `dynamic` mode never enables unapproved mutations).
- **Human confirmation for high risk:** `destructive` and `system` tools enforce MCP form elicitation (`elicitation/create`) or opt-in 2-step single-use HMAC `confirmationToken` (`HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM=true`), plus `dryRun` previews and syntax pre-flight checks.
- **No shell injection or secret leaks:** SSH uses `execFile(..., { shell: false })` with POSIX single-quoting, 15 auth/raw-fs commands are blocked, SSL private keys and `MD5` hashes are redacted, remote output uses `[UNTRUSTED DATA]` framing, `ui://` MCP Apps enforce empty CSP + zero `innerHTML`, and decisions log to `HESTIACP_AUDIT_LOG` (`O_NOFOLLOW`, `0600`).

## Documentation

- [Tools, Resources & Prompts Reference](./docs/tools-reference.md): Full tool inventory, protocol v1.0, MCP Apps, and surface counts (`41` / `42` / `86` / `98` / `149` / `200`).
- [Platform Compatibility Matrix](./docs/platform-compatibility.md): HestiaCP `1.10.10` 5-distro matrix (`Debian 12/13`, `Ubuntu 22.04/24.04/26.04`), `sudo-rs`, `uutils`, Postfix, PostgreSQL.
- [Security & Least-Privilege Sudoers Guide](./docs/security-and-sudoers.md): Policy gates, Streamable HTTP auth, MCP Apps CSP, `doctor --print-sudoers`, literal sudoers.
- [Multi-Server Profiles & Overlays](./docs/multi-server-and-overlays.md): Environment variables, `HESTIACP_SERVERS_FILE`, `advisor.acceptedChecks`, `HESTIACP_OVERLAY_DIR`.
- [Security Policy](./SECURITY.md) and [Configuration Examples](./examples/README.md).

## Development & Verification

```bash
npm run typecheck && npm run lint && npm test && npm run build && npm run check:knowledge
npm run check:catalog -- --hestia-root /path/to/hestiacp
```

## License

MIT
