# Multi-Server Profiles, Environment Variables & Overlays

`@webxtekstudio/hestiacp-mcp` supports single-target environment configuration, isolated multi-server profiles (`HESTIACP_SERVERS_FILE`), per-target advisor check waivers (`advisor.acceptedChecks`), and upgrade-safe administrator overlays (`HESTIACP_OVERLAY_DIR`).

## Environment Variables Reference

| Variable | Default | Description |
| :--- | :--- | :--- |
| `HESTIACP_TARGET_ID` | `default` | Target identifier in registry |
| `HESTIACP_TRANSPORT` | Auto-inferred | `api` or `ssh` |
| `HESTIACP_SERVERS_FILE` | Unset | Multi-server JSON profile path (`0600`/`0400` on POSIX) |
| `HESTIACP_OVERLAY_DIR` | Unset | Custom admin overlay directory (`commands.json`, `status-files.json`, `knowledge/*.md`) |
| `HESTIACP_TOOLSETS` | `dynamic` (`basic`) / `all` (`medium`+) | Preset (`all`, `minimal`, `ops`, `dynamic`) or comma-separated toolset names |
| `HESTIACP_DYNAMIC_TOOLSETS` | `false` | Enable runtime toolset toggling via `hestia_manage_toolsets` |
| `HESTIACP_AUDIT_LOG` | Unset | Optional symlink-safe JSONL audit ledger path (`0600` on POSIX, 10 MiB rotation to `.1`, SHA-256 hash chain) |
| `HESTIACP_EXPECTED_VERSION` | `1.10.10` | Expected HestiaCP version for drift checks |
| `HESTIACP_ADVISOR_ACCEPTED_CHECKS` | Unset | Comma-separated accepted hardening check IDs (`HX-<AREA>-<NNN>`, max `100`) |
| `HESTIACP_HTTP_ENABLED` | `false` | Enable optional Streamable HTTP transport (`--http`) |
| `HESTIACP_HTTP_HOST` | `127.0.0.1` | Bind address for Streamable HTTP transport |
| `HESTIACP_HTTP_PORT` | `3100` | Listening TCP port (`1..65535`) for Streamable HTTP transport |
| `HESTIACP_HTTP_AUTH_TOKEN` | Unset | Required Bearer token (`>= 32` non-whitespace chars) when HTTP is enabled |
| `HESTIACP_HTTP_ALLOWED_ORIGINS` | Unset | Comma-separated extra `http://`, `https://`, `chrome-extension://*`, or `moz-extension://*` Origin allowlist entries |
| `HESTIACP_MODE` | `basic` | Access mode preset (`basic`, `medium`, `pro`, `ultra`); conflicts with `HESTIACP_ALLOW_*` reject startup |
| `HESTIACP_REQUIRE_MODE` | `false` | Require explicit `HESTIACP_MODE` or per-target `policy.mode` on startup (`true` or `false`) |
| `HESTIACP_QUIET` | `false` | Suppress the unset-`HESTIACP_MODE` startup warning on `stderr` (equivalent to `--quiet`) |
| `HESTIACP_ALLOW_WRITE` | `false` | Policy opt-in for `write` risk tools |
| `HESTIACP_ALLOW_DESTRUCTIVE` | `false` | Policy opt-in for `destructive` risk tools |
| `HESTIACP_ALLOW_SYSTEM` | `false` | Policy opt-in for `system` risk tools |
| `HESTIACP_ALLOWED_USERS` | Unset | Comma-separated HestiaCP username allowlist enforced with `SCOPE_DENIED` |
| `HESTIACP_DENIED_USERS` | Unset | Comma-separated HestiaCP username denylist enforced with `SCOPE_DENIED` |
| `HESTIACP_ALLOWED_DOMAINS` | Unset | Comma-separated domain allowlist enforced with `SCOPE_DENIED` |
| `HESTIACP_PROTECT_ADMIN` | `false` | Protect the `admin` HestiaCP account against mutating operations (`SCOPE_DENIED`) |
| `HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM` | `false` | Enable 2-step HMAC `confirmationToken` fallback when client lacks elicitation |
| `HESTIACP_ALLOW_UNVERIFIED_VERSION` | `false` | Allow mutations if detected panel version differs |
| `HESTIACP_ALLOW_INSECURE_HTTP` | `false` | Allow `http://` only for loopback hosts (`127.0.0.1`, `localhost`, `::1`) |
| `HESTIACP_TOOLKIT_GIT_REF` | Unset | Optional pinned Git commit SHA, tag, or branch ref for `hestia_toolkit_manage` |
| `HESTIACP_TIMEOUT_MS` | `30000` | Standard command timeout in ms (max `3600000`) |
| `HESTIACP_LONG_RUNNING_TIMEOUT_MS` | `300000` | Timeout for long-running catalog commands in ms (max `3600000`) |
| `HESTIACP_MAX_OUTPUT_BYTES` | `1048576` | Max buffered output bytes before truncation (max `16777216`) |
| `HESTIACP_SSH_HOST` | Unset | SSH hostname or IP |
| `HESTIACP_SSH_PORT` | `22` | SSH port |
| `HESTIACP_SSH_USER` | Unset | SSH username |
| `HESTIACP_SSH_PRIVATE_KEY_PATH` | Unset | Optional private key file path |
| `HESTIACP_SSH_KNOWN_HOSTS_PATH` | Unset | Optional pinned `known_hosts` path |
| `HESTIACP_SSH_EXEC_MODE` | `direct` | `direct` or `sudo` (`sudo -n`) |
| `HESTIACP_SSH_STRICT_HOST_KEY_CHECKING` | `yes` | `yes` or `accept-new` |
| `HESTIACP_SSH_MAX_CONCURRENT` | `4` | Per-target SSH concurrency limit (`1..16`, queue cap `64`) |
| `HESTIACP_SSH_READ_RETRIES` | `1` | Strictly read-only SSH exit-`255` retry attempts (`0..2`) |
| `HESTIACP_SSH_CONTROL_MASTER` | `false` | Reuse SSH ControlMaster sockets on POSIX (`false` on `win32`) |
| `HESTIACP_BIN_DIR` | `/usr/local/hestia/bin` | Remote HestiaCP CLI directory |

## Multi-Server Profiles (`HESTIACP_SERVERS_FILE`)

Manage multiple HestiaCP servers with isolated per-target policies, environment-variable secret indirection (`accessKeyEnv` / `secretKeyEnv`), and optional `advisor.acceptedChecks`:

```json
{
  "defaultTarget": "prod-ssh",
  "targets": {
    "prod-ssh": {
      "transport": "ssh",
      "host": "203.0.113.10",
      "user": "hestia-mcp",
      "privateKeyPath": "/etc/hestiacp-mcp/keys/id_ed25519",
      "knownHostsPath": "/etc/hestiacp-mcp/known_hosts",
      "sshExecMode": "sudo",
      "sshControlMaster": true,
      "policy": {
        "mode": "basic",
        "allowWrite": false,
        "allowDestructive": false,
        "allowSystem": false
      },
      "advisor": {
        "acceptedChecks": ["HX-FS-005"]
      }
    },
    "staging-api": {
      "transport": "api",
      "apiUrl": "https://panel.example.com:8083",
      "accessKeyEnv": "STAGING_HESTIA_ACCESS_KEY",
      "secretKeyEnv": "STAGING_HESTIA_SECRET_KEY",
      "policy": {
        "mode": "medium",
        "allowWrite": true
      }
    }
  }
}
```

- On POSIX, `HESTIACP_SERVERS_FILE` must be a regular non-symlink file with permissions `0600` or `0400`.
- Up to `64` targets are supported; inspect health and version drift across all targets at once with `hestia_fleet_health_matrix`.
- Per-target `policy` blocks also support RBAC scoping fields (`allowedUsers`, `deniedUsers`, `allowedDomains`, `protectAdminUser`) matching `HESTIACP_ALLOWED_USERS`, `HESTIACP_DENIED_USERS`, `HESTIACP_ALLOWED_DOMAINS`, and `HESTIACP_PROTECT_ADMIN`.

### Inspecting and Verifying Audit Logs (`hestiacp-mcp audit`)

When `HESTIACP_AUDIT_LOG` is enabled, every tool execution and policy denial is appended with a SHA-256 `prevHash`/`entryHash` chain and rotated automatically at 10 MiB (`${logPath}.1`). Inspect recent entries and verify hash-chain integrity from the CLI:

```bash
hestiacp-mcp audit --tail 50
hestiacp-mcp audit --tail 100 --json
```

### Accepted Advisor Checks (`advisor.acceptedChecks`)

When an administrator intentionally accepts a specific hardening trade-off on a host (for example, omitting `noexec` on `/tmp` or enabling `ip_forward` for an intentional tunnel), list its catalog ID (`HX-<AREA>-<NNN>`, max `100` per target) under `advisor.acceptedChecks` in `servers.json` or via `HESTIACP_ADVISOR_ACCEPTED_CHECKS`:

- Accepted checks remain visible in `hestia_host_hardening_advisor` with `status: "accepted"` for full auditability.
- They incur **zero score penalty** in `hestia_host_hardening_advisor` and `hestia_host_scorecard`.
- They are excluded from `hardeningRegressions` in `hestia_ops_diff` (`OpsSnapshot` v2).

## Custom Admin Overlays (`HESTIACP_OVERLAY_DIR`)

Standard deployments need no overlay. Administrators with site-specific host scripts or runbooks can point `HESTIACP_OVERLAY_DIR` to a local directory (non-symlink, not group/world-writable on POSIX) containing optional files:

- `commands.json`: Custom allowlisted SSH commands (`hestia_list_overlay_commands`, `hestia_run_overlay_command`). Overlay commands are forbidden at load time and execution time from shadowing `v-*` binaries, catalog/blocked/toolkit commands, `/usr/local/hestia/bin/`, or OS shells/interpreters.
- `status-files.json`: Read-only bounded status/log files (`hestia_read_overlay_status`).
- `knowledge/*.md`: Local operational runbooks surfaced in `hestia_get_guide` and `hestia://knowledge/{topic}` without modifying package files.
- **Sudoers generation:** Run `hestiacp-mcp doctor --print-sudoers --include-overlay` to emit 100% literal, wildcard-free `sudoers` rules matching `commands.json` and bounded `head -c` rules matching `status-files.json`.

See [`examples/`](../examples/README.md) for copy-ready templates (`servers.example.json`, `overlay/`, `mcp-clients.example.json`, `systemd/hestiacp-mcp.service.example`).
