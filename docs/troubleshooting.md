# Troubleshooting Guide

This guide covers common startup, authorization, SSH, Streamable HTTP, and host-diagnostic issues in `@webxtekstudio/hestiacp-mcp`.

Run the built-in pre-flight diagnostic first to verify configuration, `ssh` availability, host reachability, and security posture:

```bash
npx @webxtekstudio/hestiacp-mcp doctor --probe --security
```

---

## 1. Policy & Authorization Errors

### `ELICITATION_REQUIRED` / `ELICITATION_UNSUPPORTED_IN_TASK`

- **Cause:** A `system` (`pro`) or `destructive` (`ultra`) tool was invoked from an MCP client that does not advertise interactive form elicitation (`elicitation/create`), or was invoked inside an asynchronous MCP Task (`tasks/create`) where interactive prompts are unavailable.
- **Resolution:**
  1. In interactive clients (VS Code, Claude Desktop, Cursor, Antigravity), invoke the tool synchronously via `tools/call` instead of wrapping it in `tasks/create`.
  2. For explicitly supervised non-interactive automation, set `HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM=true` (or `"allowNonInteractiveConfirm": true` per target in `servers.json`). Run the tool once (or with `dryRun: true`) to receive a single-use 5-minute HMAC `confirmationToken`, then call it again with `confirm: true` and `confirmationToken` matching the exact target, command, and arguments.

### `UNVERIFIED_VERSION`

- **Cause:** A mutating command (`write`, `system`, or `destructive`) was blocked because the target's detected HestiaCP version could not be read or differs from `HESTIACP_EXPECTED_VERSION` (default `1.10.10`). Read-only operations still succeed.
- **Resolution:**
  1. Run `hestiacp-mcp doctor --probe` to inspect `detectedVersion` vs `expectedVersion`.
  2. If your server runs another HestiaCP version, set `HESTIACP_EXPECTED_VERSION=<version>` (or per-target `expectedVersion` in `servers.json`).
  3. Only if you have verified command compatibility, set `HESTIACP_ALLOW_UNVERIFIED_VERSION=true` (not recommended for production).

### `SUDO_LITERAL_UNSUPPORTED`

- **Cause:** The requested operation requires arbitrary arguments or system file writes that cannot be represented safely using 100% literal, wildcard-free `sudoers` rules when `HESTIACP_SSH_EXEC_MODE=sudo`:
  - `hestia_host_ids_ban_control` (variable IP arguments to `fail2ban-client` / `cscli`)
  - `hestia_host_exim_queue_control` per-message actions (`thaw_message`, `deliver_message`, `remove_message`; `flush_queue` works in `sudo` mode)
  - `hestia_wp_block_xmlrpc`, `hestia_wp_rotate_salts`, `hestia_quarantine_docroot_artifacts`, `hestia_host_hygiene_cleanup`, `hestia_host_sysctl_apply`, `hestia_toolkit_manage`, `hestia_ultra_apt_security_upgrade`, and `hestia_ultra_bulk_cleanup`
- **Resolution:**
  - Use HestiaCP-native or toolkit literal equivalents where available: `hestia_delete_firewall_ban` / `hestia_add_firewall_ban`, `hestia_harden_unban` (CrowdSec via `v-harden-server --unban`), or `hestia_clean_garbage`.
  - For operations that strictly require root file writes or package/git lifecycle access, configure a dedicated break-glass target with `HESTIACP_SSH_EXEC_MODE=direct` (`sshExecMode: "direct"`).

### `SCOPE_DENIED`

- **Cause:** Target-level RBAC scoping (`HESTIACP_ALLOWED_USERS`, `HESTIACP_DENIED_USERS`, `HESTIACP_ALLOWED_DOMAINS`, or `HESTIACP_PROTECT_ADMIN`) blocked the command because the requested user or domain falls outside the allowed scope, or a mutation targeted the protected `admin` account.
- **Resolution:**
  - Inspect the target's `allowedUsers`, `deniedUsers`, `allowedDomains`, and `protectAdminUser` settings via `hestiacp-mcp doctor` or `hestia_get_capabilities`.
  - Ensure the tool arguments belong to an authorized user/domain, or update the scoping allowlist/denylist in your environment or `servers.json`. Set `HESTIACP_PROTECT_ADMIN=false` only when `admin`-account mutations are intentionally required.

---

## 2. SSH, Windows & Docker `known_hosts` Issues

- **Symptom:** SSH fails with `Host key verification failed`, `Permission denied (publickey)`, or `ssh` binary not found.
- **Pin `known_hosts` explicitly:** Always set `HESTIACP_SSH_KNOWN_HOSTS_PATH` (or `knownHostsPath` in `servers.json`). Do not rely on ambient `~/.ssh/known_hosts`, especially in Docker containers (`USER node`, `/home/node`), `systemd` units (`ProtectHome=true`), or Windows service accounts (`%USERPROFILE%\.ssh\known_hosts`).
  ```bash
  ssh-keyscan -H -p 22 203.0.113.10 > /etc/hestiacp-mcp/known_hosts
  ssh-keygen -l -f /etc/hestiacp-mcp/known_hosts   # verify fingerprint out-of-band
  chmod 0644 /etc/hestiacp-mcp/known_hosts
  ```
- **Docker container mounts:** The official OCI image runs as non-root `node` (UID `1000`). Mount keys and `known_hosts` read-only with readable ownership and `0400`/`0600` permissions on the private key.
- **Windows clients:**
  - Verify OpenSSH Client (`ssh.exe`) is on `PATH` by running `hestiacp-mcp doctor`.
  - Avoid NTFS group/world permissions on private keys (`icacls id_ed25519 /inheritance:r /grant:r "%USERNAME%:R"`).
  - `HESTIACP_SSH_CONTROL_MASTER` is automatically disabled on `win32` because OpenSSH on Windows does not support Unix domain control sockets.

---

## 3. `systemd` and Streamable HTTP (`--http`) Pitfalls

- **`systemd` service exits or client hangs in `stdio` mode:** [`examples/systemd/hestiacp-mcp.service.example`](../examples/systemd/hestiacp-mcp.service.example) uses `stdio` by default. Background `systemd` services serving remote or local HTTP MCP clients must enable Streamable HTTP by passing `--http` to `ExecStart` (or setting `HESTIACP_HTTP_ENABLED=true`) and setting `HESTIACP_HTTP_AUTH_TOKEN` (`>= 32` non-whitespace characters).
- **HTTP server refuses to start:** Verify `HESTIACP_HTTP_AUTH_TOKEN` has at least 32 non-whitespace characters, `HESTIACP_HTTP_PORT` is `1..65535`, and any `HESTIACP_HTTP_ALLOWED_ORIGINS` entries are valid `http://`, `https://`, `chrome-extension://*`, or `moz-extension://*` origins. Run `hestiacp-mcp doctor` to validate HTTP settings.
- **`401 Unauthorized`, `403 Forbidden`, or `429 Too Many Requests`:**
  - `401`: Missing or mismatched `Authorization: Bearer <token>` header.
  - `403`: Host header DNS-rebinding rejection or `Origin` header not listed in `HESTIACP_HTTP_ALLOWED_ORIGINS` (also applies to `OPTIONS /mcp` CORS preflight).
  - `429`: Per-IP authentication failure throttling triggered after repeated `401` responses; wait for `Retry-After: 60` seconds.
- **Noisy `stderr` warning in `stdio` clients:** When `HESTIACP_MODE` is unset, `hestiacp-mcp` writes one startup notice to `stderr`. Set `HESTIACP_MODE=basic` (recommended) or pass `--quiet` / `HESTIACP_QUIET=true` to suppress the notice. Never redirect logs to `stdout` in `stdio` mode.
- **Stateless HTTP capabilities:** Check liveness with `GET /healthz`. Note that asynchronous MCP Tasks (`tasks/create`) are disabled in stateless `--http` mode, while v1.3.0 shares the executor, dynamic toolset state, confirmation tokens, and recent audit ring buffer across `--http` requests within the server process.

---

## 4. Distro & Stack Diagnostics (PostgreSQL, Postfix, `sudo-rs`, CrowdSec)

- **PostgreSQL (`POSTGRES_NOT_INSTALLED`):** `hestia_postgres_health` checks `pg_isready` and `psql`. On MariaDB-only hosts it returns `status: "not_installed"` cleanly rather than failing. If PostgreSQL is installed, verify `pg_isready` responds locally and regenerate sudoers with `hestiacp-mcp doctor --print-sudoers --probe`.
- **Postfix (`mailSystem: "postfix"`):** `hestia_exim_queue_status` automatically switches to `postqueue -p | tail -n 60` when `PlatformProfile` detects `hestiaStack.mail === "postfix"`. Regenerate `/etc/sudoers.d/hestiacp-mcp` with `--probe` if `postqueue` prompts for a password.
- **Ubuntu 26.04 (`sudo-rs` / `uutils`) & Ubuntu 22.04 (`sudo 1.9.9`):**
  - `sudo-rs` rejects PCRE regexes, mid-argument `*` globs, and `Defaults !requiretty`. Always generate rules with `hestiacp-mcp doctor --print-sudoers --probe` and verify with `sudo visudo -cf /etc/sudoers.d/hestiacp-mcp`.
  - Add the service user to `systemd-journal` (`sudo usermod -aG systemd-journal hestia-mcp`) so `hestia_host_journal_read` avoids extra `sudo` calls.
- **CrowdSec (`cscli`):** `hestia_crowdsec_status` requires `cscli` access in `sudoers` (detected automatically by `doctor --print-sudoers --probe`). If `hestia_host_ids_ban_control` returns `SUDO_LITERAL_UNSUPPORTED` in `sudo` mode, use `hestia_harden_unban` (when `hestiacp-toolkit` is installed) or a `direct`-mode target.
- **Inspecting audit history:** When `HESTIACP_AUDIT_LOG` is configured, run `hestiacp-mcp audit --tail 50` (or `--json`) to inspect recent events and verify the SHA-256 `prevHash`/`entryHash` chain integrity.
