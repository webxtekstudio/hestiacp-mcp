# @webxtekstudio/hestiacp-mcp

[![CI](https://github.com/webxtekstudio/hestiacp-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/webxtekstudio/hestiacp-mcp/actions/workflows/ci.yml)
[![Platform Compatibility](https://github.com/webxtekstudio/hestiacp-mcp/actions/workflows/platform-compat.yml/badge.svg)](https://github.com/webxtekstudio/hestiacp-mcp/actions/workflows/platform-compat.yml)
[![npm](https://img.shields.io/npm/v/@webxtekstudio/hestiacp-mcp)](https://www.npmjs.com/package/@webxtekstudio/hestiacp-mcp)
[![GHCR](https://img.shields.io/badge/ghcr.io-hestiacp--mcp-2496ED?logo=docker&logoColor=white)](https://github.com/webxtekstudio/hestiacp-mcp/pkgs/container/hestiacp-mcp)
[![Node.js >= 22](https://img.shields.io/badge/node-%3E%3D22-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

Clean-room TypeScript MCP (Model Context Protocol) server (`v1.0.0`) for **HestiaCP** (`1.10.10`) and **Linux host administration** over `stdio` (plus optional stateless Streamable HTTP via `--http`).

Fail-closed and read-only by default: zero shell interpolation, strict Zod validation, automatic secret redaction, human-in-the-loop confirmation for destructive/system actions, and multi-distro host intelligence across Debian and Ubuntu.

## Quick Start in 30 Seconds

**Requirements:** Node.js `>= 22.0.0` (or `ghcr.io/webxtekstudio/hestiacp-mcp:1.0.0`), plus OpenSSH (`ssh`) with key auth or HestiaCP REST API credentials.

```bash
npm install && npm run build

# Generate a ready-to-paste client snippet (stdout-only, never reads secrets or writes disk)
node dist/index.js init --client claude --transport ssh --toolsets ops

# Generate a 100% literal sudoers drop-in tailored to your SSH target
node dist/index.js doctor --print-sudoers --probe

# Verify config, catalog, knowledge guides, and security posture
node dist/index.js doctor --security --json
```

Distributed on npm (`@webxtekstudio/hestiacp-mcp`), GHCR (`ghcr.io/webxtekstudio/hestiacp-mcp:1.0.0`), and the Official MCP Registry (`server.json`, `io.github.webxtekstudio/hestiacp-mcp`).

### Choose a Context Budget (`HESTIACP_TOOLSETS`)

| Preset | Tools (Read-Only) | Best For |
| :--- | :--- | :--- |
| `ops` **(recommended)** | `71` | Everyday SRE, diagnostics, forensics, ServerOps, host intelligence, upgrades, guides |
| `minimal` | `33` | Lean LLM context budgets (`core` HestiaCP read tools, `knowledge`, and 4 meta-tools) |
| `dynamic` | `33` + `hestia_manage_toolsets` | Starts lean (`core`, `knowledge`) and toggles non-mutation toolsets at runtime |
| `all` (default) | `82` (`104` `allowWrite`, `130` full opt-in) | Full surface including companion toolkit wrappers (`webxtekstudio/hestiacp-useful-tools`) |

Set `HESTIACP_TOOLSETS=ops`, `minimal`, or `dynamic` in your MCP client config to keep LLM token usage lean.

## What You Get

- **526-Command Catalog + Curated Tools (`core` + meta-tools):** 28 curated read-only tools across users, web, SSL, DNS, mail, databases, cron, and classic/Restic backups, plus `hestia_search_commands`, `hestia_describe_command`, `hestia_run_read`, `hestia_get_capabilities`, and `hestia_manage_toolsets` (`dynamic` mode).
- **Host Intelligence & Multi-Distro (`host`, `diagnostics`, `forensics`):** Probes target OS (`Debian 12/13`, `Ubuntu 22.04/24.04/26.04`), `sudo` vs `sudo-rs`, GNU vs `uutils` coreutils, mail/DB stack, and 39 binaries once per session. Includes `hestia_host_hardening_advisor` (`HX-*` risk scoring, `acceptedChecks`, 2-way remediations), `hestia_host_access_inventory`, `hestia_host_tuning_advisor`, `hestia_docroot_exposure_scan`, `hestia_backup_freshness`, `hestia_backup_archive_inspect` (non-extracting `tar -tf` / Restic), `hestia_web_template_audit`, and `systemd-analyze security`.
- **Linux Host Control Plane (`host`):** 6 read-only SSH inspection tools (`systemd`, `journalctl`, `resources`, `network`, `schedule/apt`, `tls`) plus 4 opt-in `allowSystem` control tools (`service_control`, `ids_ban_control`, `exim_queue_control`, `maintenance_cleanup`).
- **Diagnostics, Forensics & SRE (`diagnostics`, `forensics`, `serverops`):** 27 read-only tools for bucketed (`50|100|200|500`) log tailing/fixed-string search, cross-log correlation, Exim4 & Postfix mail queues, CrowdSec/Fail2Ban, PHP-FPM/MariaDB/PostgreSQL health (`hestia_postgres_health`), metadata-only threat hunting and WordPress audits (`duplicateSalts`), `hestia_vhost_http_probe`, `hestia_host_scorecard`, `hestia_ops_snapshot` (v2), `hestia_ops_diff`, and `hestia_fleet_health_matrix`.
- **Protocol v1.0, MCP Apps UI & Knowledge:** Typed `outputSchema`, MCP Tasks (`tasks/*`), RFC 5424 Logging (`logging/setLevel`), 3 sandboxed SEP-1865 `ui://` MCP Apps (Scorecard, Hardening Advisor, Fleet Matrix), `hestia_get_guide`, 22 static MCP Resources (`19` core/guides + `3` MCP Apps) + `hestia://knowledge/{topic}` template with `completion/complete`, `notifications/progress`, and 12 Prompts.
- **Companion Toolkit (`toolkit` & `upgrade`):** Auto-detects [webxtekstudio/hestiacp-useful-tools](https://github.com/webxtekstudio/hestiacp-useful-tools) over SSH for backup verification/pruning, Exim limits, security audits, Restic, and upgrade checks.

## Architecture & Security Flows

### End-to-End Architecture & Transports

```mermaid
flowchart LR
  subgraph Clients["MCP Clients"]
    C1["Claude, Cursor, VS Code, Antigravity"]
    C2["Local HTTP or Docker Clients"]
  end

  subgraph Inbound["Inbound MCP Transport"]
    T1["stdio (default)"]
    T2["Streamable HTTP (Bearer + Host/Origin)"]
  end

  subgraph Core["@webxtekstudio/hestiacp-mcp"]
    S1["Toolset Filter (ops / minimal / dynamic / all)"]
    S2["Zod Input Validation + Fail-Closed Policy Gate"]
    S3["526-Cmd Catalog, Host Intel, 16 Guides, ui:// Apps"]
    S4["Secret Redaction + Untrusted Framing + JSONL Audit"]
    S1 --> S2 --> S3 --> S4
  end

  subgraph Outbound["Outbound Transport"]
    O1["OpenSSH (execFile, shell:false, literal sudo -n)"]
    O2["HestiaCP REST API (HTTPS /api/, no redirects)"]
  end

  subgraph Host["HestiaCP & Linux Host"]
    H1["HestiaCP v-* CLI (526 commands)"]
    H2["Linux Host (systemd, logs, TLS, DB)"]
    H3["hestiacp-useful-tools (optional)"]
    H4["Local Overlay (HESTIACP_OVERLAY_DIR)"]
  end

  C1 --> T1 --> S1
  C2 --> T2 --> S1
  S4 --> O1
  S4 --> O2
  O1 --> H1
  O1 --> H2
  O1 --> H3
  O1 --> H4
  O2 --> H1
```

### Fail-Closed Execution & Approval Flow

```mermaid
flowchart TD
  REQ["Tool Call (args + target)"] --> VAL["Zod Schema & Blocklist Check (15 blocked internal cmds)"]
  VAL -->|Invalid or blocked| DENY1["Reject + Log Denial"]
  VAL -->|Valid| TIER{"Risk Tier?"}

  TIER -->|read| EXEC["Execute Read-Only via SSH or REST API"]

  TIER -->|write| WFLAG{"HESTIACP_ALLOW_WRITE=true & mutations toolset?"}
  WFLAG -->|No| DENY2["Fail-Closed Denial"]
  WFLAG -->|Yes| EXECW["Execute Write Action"]

  TIER -->|destructive or system| DFLAG{"Opt-In Flag Enabled? (ALLOW_DESTRUCTIVE / ALLOW_SYSTEM)"}
  DFLAG -->|No| DENY3["Fail-Closed Denial"]
  DFLAG -->|Yes| DRY{"dryRun=true?"}
  DRY -->|Yes| PREV["Return Preview + Pre-Flight Checks (zero mutations)"]
  DRY -->|No| CONF{"Human Approval (MCP Elicitation or 2-Step HMAC Token)"}
  CONF -->|Declined or missing| DENY4["Abort (Zero Side Effects)"]
  CONF -->|Approved| EXECD["Execute High-Risk Action"]

  EXEC --> OUT["Redact Secrets + Untrusted Data Framing + JSONL Audit"]
  EXECW --> OUT
  EXECD --> OUT
```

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
  -v /etc/hestiacp-mcp/keys:/keys:ro ghcr.io/webxtekstudio/hestiacp-mcp:1.0.0
```

## Security Posture (Fail-Closed by Default)

- **Read-only by default:** `HESTIACP_ALLOW_WRITE`, `HESTIACP_ALLOW_DESTRUCTIVE`, and `HESTIACP_ALLOW_SYSTEM` default to `false` (mutations require `mutations` in `HESTIACP_TOOLSETS`, and `dynamic` mode never enables unapproved mutations).
- **Human confirmation for high risk:** `destructive` and `system` tools enforce MCP form elicitation (`elicitation/create`) or opt-in 2-step single-use HMAC `confirmationToken` (`HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM=true`), plus `dryRun` previews and syntax pre-flight checks.
- **No shell injection or secret leaks:** SSH uses `execFile(..., { shell: false })` with POSIX single-quoting, 15 auth/raw-fs commands are blocked, SSL private keys and `MD5` hashes are redacted, remote output uses `[UNTRUSTED DATA]` framing, `ui://` MCP Apps enforce empty CSP + zero `innerHTML`, and decisions log to `HESTIACP_AUDIT_LOG` (`O_NOFOLLOW`, `0600`).

## Documentation

- [Tools, Resources & Prompts Reference](./docs/tools-reference.md): Full tool inventory, protocol v1.0, MCP Apps, and surface counts (`33` / `71` / `82` / `104` / `130`).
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
