# Changelog

All notable changes to this project will be documented in this file.

## [0.3.0] - 2026-12-03

### Added

- Multi-server hybrid profile loader (`HESTIACP_SERVERS_FILE`) with per-target isolated policies, env-var secret indirection (`accessKeyEnv` / `secretKeyEnv`), POSIX permission checks, and prototype-pollution guards.
- Optional custom admin overlay loader (`HESTIACP_OVERLAY_DIR`) supporting `commands.json`, `status-files.json`, and `knowledge/*.md` with strict symlink and realpath containment checks.
- Companion `webxtekstudio/hestiacp-useful-tools` auto-detection and read-only wrappers (`hestia_useful_tools_status`, `hestia_verify_backups`, `hestia_security_audit`, `hestia_system_report`, `hestia_mail_forward_audit`, `hestia_fail2ban_status`, `hestia_restic_status`, `hestia_harden_status`) with clean degradation when absent or in REST API mode.
- Read-only HestiaCP upgrade assistant (`hestia_upgrade_check`, `hestia_upgrade_verify_post`) checking version drift, `hestia-tools-version-hold.state`, remote binary drift, and post-upgrade service syntax checks.
- Bundled 16-guide 3-layer operational knowledge base (`scripts/sync-knowledge.ts`, `hestia_get_guide`), MCP Resources (`hestia://capabilities`, `hestia://knowledge/{topic}`), and 5 diagnostic MCP Prompts.

## [0.2.0] - 2026-12-03

### Added

- Risk-tiered mutation execution (`hestia_run_write`, `hestia_run_destructive`, `hestia_run_system`) and 14 curated mutation tools (`9` write, `3` destructive, `2` system) registered conditionally only when `HESTIACP_ALLOW_WRITE`, `HESTIACP_ALLOW_DESTRUCTIVE`, or `HESTIACP_ALLOW_SYSTEM` is enabled.
- Dual-era MCP human-in-the-loop elicitation (`inputRequired.elicit` + HMAC-sealed single-use `requestState`) for `destructive` and `system` commands, failing closed (`ELICITATION_REQUIRED`) on non-elicitation clients unless `HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM=true` enables the 2-step HMAC `confirmationToken` fallback.
- Cryptographic `ConfirmationManager` (`SHA-256` canonical operation binding, `timingSafeEqual` HMAC verification, 5-minute TTL, bounded pending map) and optional empty-string (`""`) CLI placeholder support in `validateCommandArgs`.
- Comprehensive confirmation unit tests and end-to-end MCP elicitation / 2-step confirmation protocol tests.

## [0.1.0] - 2026-12-03

### Added

- Generated 526-command catalog verified against HestiaCP `1.10.10` across 13 domains and 5 risk classes (`read`, `write`, `destructive`, `system`, `blocked`), with 21 mapped Hestia exit codes.
- Fail-closed security policy engine (`evaluatePolicy`, `evaluateAndValidateInvocation`), strict per-argument Zod v4 validators, POSIX single-quote builder, and automatic secret redaction.
- REST API transport (`POST /api/` with HTTPS enforcement, `redirect: 'error'`, timeouts, byte-capped streaming, and safe JSON parsing) and hardened OpenSSH transport (`execFile` with `shell: false`, `BatchMode=yes`, `direct` and `sudo -n` modes, and static read-only health checks).
- Shared execution pipeline with version drift detection banner and unified structured/text output formatting.
- 4 catalog and policy meta-tools (`hestia_search_commands`, `hestia_describe_command`, `hestia_run_read`, `hestia_get_capabilities`) and 17 curated read-only tools across system, firewall, users, web, DNS, mail, databases, cron, and backups.
- MCP SDK v2 `stdio` server entrypoint (`src/index.ts`) with stderr-only logging and clean `SIGINT`/`SIGTERM` shutdown.
- Unit and integration test suites covering the 526-command catalog, security validators/policy/redaction, API and SSH transports, and full MCP client-server `InMemoryTransport` flows.
