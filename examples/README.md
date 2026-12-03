# HestiaCP MCP Configuration Examples

This directory contains ready-to-adapt, least-privilege example configurations for `@webxtekstudio/hestiacp-mcp`.

All examples use documentation placeholders (`example.com`, `192.0.2.x`, `203.0.113.x`, `admin`, `alice`) and fail-closed defaults.

## Files

- `servers.example.json`: Multi-target profile configuration (`HESTIACP_SERVERS_FILE`) combining an SSH `sudo` production target (read-only by default) and an API staging target using environment-variable secret indirection (`accessKeyEnv` / `secretKeyEnv`).
- `overlay/commands.example.json`: Custom admin overlay command definitions (`HESTIACP_OVERLAY_DIR/commands.json`) pointing to dedicated scripts outside `/usr/local/hestia/bin/`.
- `overlay/status-files.example.json`: Custom read-only status file definitions (`HESTIACP_OVERLAY_DIR/status-files.json`).
- `sudoers.hestiacp-mcp.example`: Least-privilege `/etc/sudoers.d/hestiacp-mcp` drop-in (`sudo >= 1.9.10`) for SSH `sudo` mode covering core `v-list-*` commands, Exim queue inspection, socket/MariaDB/journal checks, explicit per-key `sysctl -n` reads, IPv6 `ip6tables`/`nft` checks, service config syntax checks (`nginx -t`, `apache2ctl -t`, `named-checkconf`, `doveconf -n`, `crowdsec -t`, `php-fpm* -t`), anchored PCRE `fail2ban-client` and `tail` templates (zero unsafe wildcard globs), and a commented opt-in Host Control Plane mutation block.
- `mcp-clients.example.json`: Copy-ready MCP client configuration snippets (`stdio` transport) including `HESTIACP_TOOLSETS` and `HESTIACP_AUDIT_LOG` examples (or generate one via `hestiacp-mcp init`).
- `systemd/hestiacp-mcp.service.example`: Hardened `systemd` service unit template with `ProtectSystem=strict`, `ProtectHome=true`, `NoNewPrivileges=true`, `PrivateTmp=true`, empty `CapabilityBoundingSet`, dedicated `hestia-mcp` service user, `HESTIACP_TOOLSETS`, and `HESTIACP_AUDIT_LOG`.

## Security Reminders

1. Set restrictive permissions on `HESTIACP_SERVERS_FILE` (`chmod 0600 /etc/hestiacp-mcp/servers.json`) and `HESTIACP_OVERLAY_DIR` (`chmod 0750`, files `0640`).
2. Keep `HESTIACP_AUDIT_LOG` in a dedicated `0750` directory owned by the service account with `0600` file permissions (symlinks and group/world-writable log files are rejected).
3. Never store plaintext API keys inside `servers.json` or MCP client files that may be committed to version control; prefer `accessKeyEnv` and `secretKeyEnv`.
4. Keep `allowWrite`, `allowDestructive`, `allowSystem`, and `allowNonInteractiveConfirm` set to `false` unless an environment explicitly requires controlled mutations.
5. Validate `sudoers` drop-ins with `visudo -cf /etc/sudoers.d/hestiacp-mcp` and apply `chmod 0440`.
