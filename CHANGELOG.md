# Changelog

All notable changes to this project will be documented in this file.

## [1.3.7] - 2026-12-18

### Security & Fixes
- **RBAC Scope Enforcement on Global Read Commands (`src/security/policy.ts`):** Added `v-list-sys-inventory`, `v-list-sys-mail-queue`, `v-list-sys-users`, and `v-list-web-domain-backendtpl-all` to `GLOBAL_SCOPED_READ_DENY_COMMANDS` so targets with user or domain RBAC scope restrictions fail closed with `SCOPE_DENIED`.
- **Narrower Remote Binary Drift Filter (`src/tools/useful-tools/detect.ts`):** Restricted exclusion in `/usr/local/hestia/bin` detection strictly to `*.original` backups and `*.d` helper directories so unexpected scripts (such as `v-*.sh` or `v-*_*`) remain visible in `hestia_upgrade_check`.
- **Single-Argument Arity for `v-delete-sys-mail-queue` (`scripts/generate-catalog.ts`, `src/catalog/generated-catalog.ts`):** Only mark an option token variadic when the unwrapped token ends with `...`, fixing `v-delete-sys-mail-queue` (`[ID[,ID...]|bounces|all]`) to enforce `maxArgs: 1` while preserving genuinely variadic commands.

## [1.3.6] - 2026-12-18

### Added
- **HestiaCP `1.10.11` Catalog & Knowledge Sync (`src/catalog/generated-catalog.ts`, `knowledge/`):** Regenerated the deterministic command catalog to `528` commands verified against HestiaCP `1.10.11` (adding `v-list-sys-inventory` and `v-list-sys-mail-queue`, updating `v-delete-sys-mail-queue` options), added both new read commands to `CORE_HESTIA_READ_COMMANDS` in `src/cli/sudoers.ts`, and synced all 16 bundled `knowledge/*.md` manuals from `hestiacp-toolkit`.

### Fixed
- **Least-Privilege `sudo` Reads for Toolkit Hold & Backup Verify Status (`src/transport/ssh/command-builders.ts`, `src/cli/sudoers.ts`):** Updated `toolkit_version_hold` (`/var/log/hestia/hestia-tools-version-hold.state`) and `toolkit_backup_verify_status` (`/var/log/hestia/backup-verify.status`) to execute via literal `sudo -n /usr/bin/head -c ...` in SSH `sudo` mode (matching `0750 root:root` `/var/log/hestia` permissions so `hestia_upgrade_check` and `hestia_useful_tools_status` never falsely report `clear` while a version-gate hold is active).
- **Accurate Remote Binary Drift Filtering (`src/tools/useful-tools/detect.ts`):** Filtered `/usr/local/hestia/bin` entries strictly to `/^v-[a-z0-9-]+$/i` so `*.original` backup snapshots and `*.d` helper directories are no longer reported as uncataloged remote binaries.

## [1.3.5] - 2026-12-15

### Security & Fixes
- **RBAC Scope Enforcement (`src/tools/executor.ts`, `src/tools/host-ops.ts`):** Denied `hestia_read_overlay_status` with `SCOPE_DENIED` when target user or domain scope restrictions are active, and enforced `enforceDomainLogScope` on `hestia_host_tls_audit` when a `domain` argument is supplied.
- **WordPress `xmlrpc` Symlink Hardening (`src/transport/ssh/host-commands.ts`):** Added ancestor and target symlink checks (`assert_no_symlink_ancestors`, `realpath -e`, `umask 077 && mktemp -d`) before writing Nginx `xmlrpc` drop-in files.
- **API URL Cloud Metadata & Zoned IPv6 Rejection (`src/transport/api-transport.ts`):** Rejected cloud metadata, link-local, IPv4-mapped metadata, and `%`-zoned IPv6 hosts (`169.254.0.0/16`, `100.100.100.200`, `fd00:ec2::254`, `fe80::/10`) in `validateHestiaApiUrl` while preserving LAN panel addresses.
- **POSIX SSH `SIGTERM -> SIGKILL` Escalation (`src/transport/ssh/semaphore.ts`):** Added `SIGKILL` escalation after `SIGKILL_ESCALATION_GRACE_MS` on timeout and abort in `defaultSshCommandRunner`, checking actual child exit state (`exitCode`/`signalCode`) instead of `childRef.killed` so POSIX child processes ignoring `SIGTERM` are terminated reliably.

## [1.3.4] - 2026-12-13

### Changed & Hardened
- **MCP SDK Upgrade (`@modelcontextprotocol/server@^2.5.0`, `package.json`, `package-lock.json`):** Upgraded `@modelcontextprotocol/server`, `@modelcontextprotocol/client`, and `@modelcontextprotocol/core` to `^2.5.0` (keeping opt-in `openTelemetry` disabled by default; zero `npm audit` vulnerabilities).
- **Redacted `stderr`-Only `SdkLogger` Wiring (`src/protocol/logging.ts`, `src/server.ts`, `src/transport/http-server.ts`, `src/index.ts`):** Added `formatSdkLogArgs` and `createStderrSdkLogger` and wired `logger` into both `McpServer` and `createMcpHandler` so SDK warnings are secret-redacted, newline-normalized, and routed strictly to `stderr` (or the configured HTTP logger) while SDK `debug` diagnostics are omitted by default instead of falling back to `console.debug` (`stdout`) in `stdio` transport mode.

## [1.3.3] - 2026-12-10

### Added
- **Dovecot IMAP Concurrency Telemetry in `hestia_host_tuning_advisor` (`src/transport/ssh/ops-probes.ts`, `src/tools/host/tuning-advisor.ts`, `src/protocol/output-schemas.ts`):**
  - Inspects active `mail_max_userip_connections` via `doveconf -f protocol=imap` and recent `Maximum number of connections from user+IP exceeded` rejections in `/var/log/dovecot.log`.
  - Emits upgrade-safe `/etc/dovecot/conf.d/99-hestiacp-imap-limits.conf` tuning recommendations (`area: 'dovecot'`) when multi-device NAT clients exceed the default limit.
- **Synced Dovecot Knowledge Guide (`knowledge/14-hestia-dovecot-guide.md`, `knowledge/16-hestia-custom-tools-extended.md`):** Updated bundled manuals via `npm run sync:knowledge` with Dovecot `mail_max_userip_connections` diagnostics and drop-in remediation.

### Fixed
- **Least-Privilege `sudo` Log Search (`src/transport/ssh/command-builders.ts`):** Updated `buildDiagnosticLogSearchCommand` (`hestia_search_logs`) in `sudo` mode to run unprivileged `grep -F -i` when the log is directly readable or fall back to literal `sudo -n /usr/bin/tail -n 500 -- <log> | /usr/bin/grep -F -i` (avoiding `sudo -n /usr/bin/grep` password prompts on restricted logs such as `/var/log/dovecot.log` without adding sudoers wildcards).

## [1.3.2] - 2026-12-07

### Added
- **`compact` Toolset Preset & Batched Read Execution (`src/config/toolsets.ts`, `src/tools/meta-tools.ts`, `src/protocol/output-schemas.ts`):**
  - Added `HESTIACP_TOOLSETS=compact` (5 Layer 2 meta-tools in static mode / 6 in dynamic mode, >95% context reduction vs full surface while preserving `all`, `dynamic`, `ops`, and `minimal` presets).
  - Added `hestia_run_batch_read` (1 to 10 read-classified catalog commands in one MCP turn with upfront fail-closed `precheckCatalogRisk(cmd, 'read')`, `stopOnError`, `[UNTRUSTED DATA]` framing, and `TOOL_OUTPUT_SCHEMAS` coverage: `35` -> `36`).
  - Updated SVG diagrams (`docs/assets/architecture-flow.svg`, `modes-flow.svg`, `security-flow.svg`) and `tests/docs-version-parity.test.ts` (`basic` `47/106`, `medium` `160`, `pro` `203`, `ultra` `229`).

### Security & Fixes
- **Host, Toolkit & Transport Hardening (`src/tools/`, `src/security/`, `src/transport/`):** Expanded toolkit/host/RBAC scoping, audit log durability, disk-usage breakdown, tuning advisor, pro/ultra host operations, SSH/HTTP transport resilience, and added `tests/v132-toolkit-host.test.ts` + `tests/compact-and-batch-read.test.ts` coverage.

## [1.3.1] - 2026-12-05

### Security & RBAC Hardening
- **Subject Scoping & Fail-Closed Collections (`src/security/policy.ts`, `src/tools/executor.ts`, `src/tools/useful-tools/tools.ts`, `src/tools/host-ops.ts`, `src/tools/wordpress.ts`):** Enforced `evaluateSubjectScope` across `executeToolkitMutation` (`hestia_backup_retention_apply`, `hestia_fix_web_permissions`, `hestia_restic_export_tar`, including global-all denial when scope is active) and `executeHostMutationWithGates` (`hestia_wp_block_xmlrpc`, `hestia_wp_rotate_salts`), added comma-separated `ALIASES` domain validation, denied `v-change-domain-owner` under user scope/`protectAdminUser`, denied whole-account mutations under `allowedDomains`, denied opaque overlay execution when RBAC scope is active, and filtered `content` + `structuredContent.data` fail-closed on `v-list-users`, `v-list-web-domains`, `v-list-mail-domains`, `v-list-dns-domains`, and `hestia_ssl_expiry_audit` (adding bounded concurrency and `maxDomains` early-stop).
- **REST & SSH Domain Log Scope Parity (`src/transport/api-transport.ts`, `src/tools/diagnostics.ts`, `src/tools/forensics.ts`):** Routed both `domain-access` and `domain-error` through `hestia_tail_log` for REST and SSH targets while validating `allowedDomains` and resolved owner authorization before invoking log reads (zero log reads on denied owners).
- **Composite Approval Binding & Firewall Drift Guard (`src/tools/host/pro-ultra-ops.ts`, `src/tools/mcp-context.ts`):** Added per-target serialization (`withTargetCompositeLock`), canonical SHA-256 plan fingerprinting inside `OperationBinding`, live pre-delete `v-list-firewall` verification (`FIREWALL_DRIFT_DETECTED`), and `!isTask` gating on `clientSupportsElicitation` so form-capable clients execute Tasks using non-interactive confirmation tokens cleanly.
- **Toolkit Provenance & `verify_integrity` Execution (`src/transport/ssh/host-commands.ts`, `src/tools/useful-tools/tools.ts`):** Enforced strict `HESTIACP_TOOLKIT_GIT_REF` operator precedence (`TOOLKIT_REF_PIN_CONFLICT`), exposed optional `ref` on `hestia_toolkit_manage`, verified `FETCH_HEAD` SHA matches + mandatory `install.sh`, and wrapped `verify_integrity` in explicit `bash -euo pipefail` with `find -print0`, failing on dirty worktrees, missing installed scripts, checksum mismatches, or zero verified files.

### Fixed
- **Dual-Era Stateless HTTP & Reverse-Proxy Rate Limiting (`src/transport/http-server.ts`, `src/config/env.ts`, `src/server.ts`):** Migrated `/mcp` dispatch to SDK `createMcpHandler` (`{ legacy: 'stateless' }`) supporting both `2025-11-25` and `2026-07-28`, returned `405` (`Allow: POST, OPTIONS`) for `GET`/`DELETE`, added `MCP-Protocol-Version`, `Mcp-Method`, and `Mcp-Name` CORS allow-headers, wired per-request `AbortController` deadline/disconnect cancellation, added opt-in `HESTIACP_HTTP_TRUSTED_PROXIES` (`net.BlockList` + `net.isIP`), and removed per-request `setLogBridge` mutation on `sharedExecutor`.
- **Audit Continuity & Segment Verification (`src/security/audit-log.ts`, `src/index.ts`):** Added full-buffer write loops, persisted `diskLastHash` tracking advancing only after successful writes, `.1` tail recovery across interrupted rotations, write-recovery loss alerts, and `verifyAuditLogSegments` (`hestiacp-mcp audit` verifying `.1 -> active` continuity and reporting `valid_complete`, `valid_partial`, `legacy`, `broken`, or `empty`).
- **REST Exit Check, Version TTL, SSH & Capabilities (`src/transport/api-transport.ts`, `src/tools/executor.ts`, `src/tools/serverops/probes.ts`, `src/transport/ssh-transport.ts`, `src/transport/ssh/command-builders.ts`, `src/config/target-registry.ts`):** Required valid numeric `Hestia-Exit-Code` on HTTP `2xx` (`MissingHestiaExitCodeError`), caught stream aborts before EOF with uncertain-outcome notices on interrupted mutations, added 5-min version cache TTL + post-upgrade invalidation, computed `hestia_fleet_health_matrix` `reachable` strictly from live probes, propagated `remainingTimeoutMs` and `ConnectTimeout` per SSH retry, isolated ControlMaster socket keys by key/known_hosts/host-key with `lstatSync` validation before `chmodSync`, computed per-target `hasProTarget`/`hasUltraTarget` capabilities, consolidated `.github/workflows/release.yml` onto a single packed tarball, and added stub-fixture `visudo`/`sudo-rs` checks in `.github/workflows/platform-compat.yml`.

## [1.3.0] - 2026-12-05

### Added
- **Per-User / Per-Domain RBAC Scoping (`src/security/types.ts`, `src/security/policy.ts`, `src/config/env.ts`, `src/config/servers-file.ts`):**
  - Added `allowedUsers`, `deniedUsers`, `allowedDomains`, and `protectAdminUser` to `TargetPolicy` (configured via `HESTIACP_ALLOWED_USERS`, `HESTIACP_DENIED_USERS`, `HESTIACP_ALLOWED_DOMAINS`, `HESTIACP_PROTECT_ADMIN`, or per-target `policy` in `servers.json`) with `'SCOPE_DENIED'` policy enforcement across catalog `USER`, `DOMAIN`, `DNS_USER`, `TARGET_DOMAIN`, `NEW_DOMAIN`, and `ALIAS` parameters (protecting `admin` on mutations when `protectAdminUser` is enabled).
- **Tamper-Evident Audit Hash Chain & CLI (`src/security/audit-log.ts`, `src/index.ts`):**
  - Added SHA-256 `prevHash`/`entryHash` chaining (`GENESIS_AUDIT_HASH`, `computeAuditEntryHash`, `verifyAuditLogChain`), `maxFileBytes` rotation (`10 MiB` default), and bounded disk-tail reads in `AuditLogger.getRecent(limit)`, plus the `hestiacp-mcp audit [--tail <N>] [--json]` CLI subcommand with `O_NOFOLLOW`, symlink, and 20 MiB file guards.
- **Shared `--http` Runtime, CORS & Abuse Controls (`src/server.ts`, `src/index.ts`, `src/transport/http-server.ts`, `src/protocol/toolset-manager.ts`):**
  - Shared one `HestiaExecutor` and `sharedToolsetState` across independent Streamable HTTP requests so 2-step `confirmationToken`, `hestia://audit/recent`, cached `PlatformProfile`, and dynamic toolset toggles persist across stateless HTTP POST requests.
  - Added `OPTIONS /mcp` CORS preflight and response headers strictly for validated origins (`validateRequestOrigin`), bounded concurrency (`maxConcurrentRequests = 64`, returning `503`), extended `requestTimeoutMs` (`360_000`), and per-IP `401` auth-failure throttling (`>20` failures in 60s -> `429 Retry-After: 60`).
- **HestiaCP Curated Tools, Elicitation/Progress & REST API Parity (`src/tools/curated/`, `src/tools/host/`, `src/tools/useful-tools/`, `src/transport/api-transport.ts`):**
  - Added `4` curated read-only tools (`CURATED_TOOL_COUNT` `36` -> `40`, keeping `basic` default `dynamic` starter surface at `46` tools and `basic` `all` at `105`): `hestia_list_backup_hosts`, `hestia_list_backup_hosts_restic`, `hestia_list_dnssec_public_key`, and `hestia_list_access_keys` (metadata only; `v-list-access-key` stays permanently blocked).
  - Added `10` curated mutations (`WRITE` `45` -> `49`, `DESTRUCTIVE` `20` -> `22`, `SYSTEM` `16` -> `20`; `131` curated tools total): `hestia_update_backup_exclusions`, `hestia_change_dns_domain_dnssec`, `hestia_add_mail_domain_webmail`, `hestia_add_user_2fa`, `hestia_delete_mail_domain_webmail`, `hestia_delete_user_2fa`, `hestia_restore_web_domain`, `hestia_restore_web_domain_restic`, `hestia_restore_database_restic`, and `hestia_sync_dns_cluster`.
  - Added pre-flight `blastRadius` summaries to `dryRun` previews on `hestia_delete_user` and `hestia_delete_web_domain`.
  - Wired shared `executor.confirmations`, consistent MCP form elicitation, and `notifications/progress` across host/toolkit/curated tools, and added `ApiConcurrencySemaphore`, bounded read-only retries, and `tailLog`/`readDiagnosticLog` parity for `domain-access`/`domain-error` on `ApiHestiaTransport`.
- **Protocol Schemas, Prompt Completions & CLI DX (`src/protocol/output-schemas.ts`, `src/prompts/register-prompts.ts`, `src/cli/{init,doctor}.ts`):**
  - Expanded `TOOL_OUTPUT_SCHEMAS` (`30` -> `35`) with `hestia_search_commands`, `hestia_describe_command`, `hestia_manage_toolsets`, `hestia_get_guide`, and `hestia_threat_hunt_snapshot`, and wrapped `HOST_SYSTEMD_UNITS`, `PromptFocusSchema`, and `PromptServerProfileSchema` with `completable(...)`.
  - Updated `hestiacp-mcp init` to default `--mode basic` toolsets to `dynamic`, added `--client antigravity`, `--client windsurf`, and `--http` snippet generation, and expanded `doctor --security` / `--probe` checks for `HESTIACP_HTTP_*`, local `ssh` binary availability, and `sudo -n` readiness.
- **CI Supply-Chain Hardening & OSS Governance (`.github/`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `docs/`):**
  - Pinned all GitHub Actions across workflows to 40-char commit SHAs, added `npm audit --omit=dev --audit-level=high` in CI, added `.github/workflows/codeql.yml` and `.github/dependabot.yml`, enabled Docker `sbom` + `provenance: mode=max` and `SHA256SUMS.txt` release checksums, and added `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, GitHub issue/PR templates, `docs/troubleshooting.md`, `docs/migration.md`, and `vitest.config.ts` v8 coverage.

### Security & Fixes
- **Toolkit Git Pinning & Integrity Verification (`src/transport/ssh/host-commands.ts`):** Added validated `ref` / `HESTIACP_TOOLKIT_GIT_REF` detached-HEAD pinning and SHA-256 integrity checks (`TOOLKIT_CHECKSUM_MISMATCH`) to `hestia_toolkit_manage`.
- **Redaction, SSH Keepalive & Confirmation Eviction (`src/security/redact.ts`, `src/security/confirmation.ts`, `src/transport/ssh/command-builders.ts`, `src/transport/ssh/semaphore.ts`, `src/tools/executor.ts`):** Added `v-list-sys-hestia-ssl` to `SSL_PRIVATE_KEY_COMMANDS`, expanded hyphenated/short/encoded secret redaction, added `ServerAliveInterval=30` / `ServerAliveCountMax=3` to SSH argv, raised `DEFAULT_MAX_PENDING_CONFIRMATIONS` to `512` (evicting expired and token entries before active elicitations), wired `McpLogBridge` into `HestiaExecutor` and `HTTP` auth tokens into `collectAllSecrets`, and updated `hestia_manage_toolsets` to fail closed (`ok: false`, `rejectedToolsets: ['mutations']`) when `mutations` is disallowed by policy.

## [1.2.4] - 2026-12-04

### Added & Changed
- **Glama Quality & Context-Budget Default (`src/config/toolsets.ts`, `src/config/env.ts`, `src/config/target-registry.ts`):**
  - Defaulted unset `HESTIACP_TOOLSETS` in read-only `basic` mode (`allowWrite=false && allowSystem=false && allowDestructive=false`) to `'dynamic'` (`42` starter tools: `core`, `knowledge`, and `hestia_manage_toolsets`) via `loadEnvConfig` / `TargetRegistry.fromEnv`, while keeping `'all'` as the default for `medium`/`pro`/`ultra` and preserving explicit `HESTIACP_TOOLSETS` values (`all`, `ops`, `minimal`, `dynamic`).
  - Sharpened tool descriptions with clear purpose, `'Use when...; prefer X for...'` disambiguation, and return shape summaries on `hestia_system_report`, `hestia_mail_forward_audit`, `hestia_restic_status`, `hestia_deep_host_diagnostics`, and overlapping core read tools (list vs get, classic vs Restic backups).
- **Evergreen Versionless SVGs (`docs/assets/architecture-flow.svg`, `modes-flow.svg`, `security-flow.svg`):**
  - Removed hardcoded `V1.2.x` package patch versions from diagram SVGs and updated `tests/docs-version-parity.test.ts` to assert SVGs remain versionless and em-dash-free while tracking live tool counts (`42` starter / `101` `all` in `basic`, `151` `medium`, `190` `pro`, `214` `ultra`).
- **Release, Docker, CI & Documentation Hardening (`Dockerfile`, `.dockerignore`, `.github/workflows/*.yml`, `README.md`, `examples/`):**
  - Removed `COPY docs` from `Dockerfile`, added `docs` to `.dockerignore` (trimming ~41.5 MB of unused media from OCI images), and switched `Dockerfile` `npm ci` to `npm ci --ignore-scripts`.
  - Updated `.github/workflows/release.yml` to enforce tag/manifest version parity (`GITHUB_REF_NAME === v+package.json === v+server.json`), pin `npm@11`, extend npm propagation polling to `60 * 10s` (`600s`) with `--connect-timeout 5 --max-time 15 -H 'Cache-Control: no-cache'` and `dist.tarball` HTTP 200 verification, and check the Official MCP Registry idempotently before publishing.
  - Added top-level `permissions: contents: read` to `.github/workflows/ci.yml` and `.github/workflows/platform-compat.yml`.
  - Converted relative `./` links in `README.md` to canonical `https://github.com/webxtekstudio/hestiacp-mcp/blob/main/...` URLs and updated `examples/README.md` (`:1.2.4`) and `examples/*.json` (`HESTIACP_MODE` / `policy.mode`).

## [1.2.3] - 2026-12-04

### Added & Changed
- **npm & Glama Asset Compatibility (`README.md`):** Switched top-level logo, animated `demo.gif`, and architecture/modes/security SVG diagram links in `README.md` to absolute `raw.githubusercontent.com` URLs so visuals render reliably on `npmjs.com`, Glama, and GitHub.
- **GitHub Inline Full HD Video Player (`README.md`):** Embedded a collapsible `<details>` inline video player (`user-attachments`) inside `README.md` featuring full English voiceover and audio, while keeping direct links to `docs/assets/demo.mp4`.
- **Lean npm Tarball (`package.json`):** Excluded `docs/assets/*.mp4` and `docs/assets/*.gif` from `package.json` `"files"` so `npx` and registry installs stay lightweight without bundling ~42 MB of promo media.

## [1.2.2] - 2026-12-04

### Added
- **Mandatory First-Install Mode Onboarding (`server.json`, `src/config/modes.ts`, `src/cli/init.ts`):**
  - Updated `server.json` (`npm` and `oci` package manifests) to mark `HESTIACP_MODE` as `"isRequired": true` with explicit `"choices": ["basic", "medium", "pro", "ultra"]` and plain-English descriptions (`basic` safest default, `medium` daily hosting writes, `pro` recommended for sysadmins, `ultra` full lifecycle).
  - Enriched `ACCESS_MODES` metadata in `src/config/modes.ts` with plain-English purpose, risk profile, and audience guidance.
  - Added an interactive numbered TTY mode picker (`1`..`4`) to `hestiacp-mcp init` when `--mode` is omitted in an interactive terminal, plus `--non-interactive` support while preserving fail-closed exit `1` when `--mode` is omitted in non-TTY, `--json`, or `--non-interactive` contexts.
- **`Pro` & `Ultra` Toolkit-Linked Power Ops (`src/tools/host/pro-ultra-ops.ts`, `src/tools/useful-tools/tools.ts`, `src/protocol/tasks.ts`):**
  - Added `4` new `Pro`-tier (`allowWrite && allowSystem`) tools (`pro` surface `187` + `4` new - `1` moved to `ultra` = `190`), all defaulting `dry_run: true` and requiring explicit `confirm: true` plus human confirmation:
    - `hestia_guided_hardening_apply`: bridges `hestia_guided_hardening_plan` recommendations to `hestiacp-toolkit` wrappers (`v-harden-server`, `v-optimize-fail2ban`, `v-optimize-logrotate`, `v-add-exim-limit`).
    - `hestia_apply_profile_firewall`: bridges `hestia_port_exposure_audit` to `v-add-firewall-rule`, `v-delete-firewall-rule`, and `v-update-firewall` with anti-lockout guards protecting active SSH (`22` / custom port) and panel (`8083`) ports.
    - `hestia_host_sysctl_apply`: writes, updates, or rolls back `/etc/sysctl.d/99-hestiacp-mcp-hardening.conf` and applies allowlisted kernel/network sysctl keys via `sysctl --system` over direct SSH.
    - `hestia_toolkit_manage` (`TOOLKIT_SYSTEM_TOOL_COUNT` `12` -> `13`): manages `hestiacp-toolkit` (`install`, `update`, `verify_integrity`) pinned strictly to `https://github.com/webxtekstudio/hestiacp-toolkit.git`.
  - Added `2` new `Ultra`-only (`allowDestructive && allowSystem`) OS lifecycle tools (`ultra` surface `208` -> `214`, alongside `hestia_backup_retention_apply` moved into `ultra`; never registered in `basic`, `medium`, or `pro`), defaulting `dry_run: true` and requiring `confirm: true`:
    - `hestia_ultra_apt_security_upgrade`: runs `dpkg --audit` pre-check, `apt-get update`, non-interactive APT security/safe upgrade (`--force-confdef --force-confold`), and post-upgrade service health verification.
    - `hestia_ultra_bulk_cleanup`: bounded bulk hygiene cleanup (`apt-get clean`, optional `autoremove`, `journalctl --vacuum-time=7d`, `/backup/tmp.*`, stale session/temp files, 0-byte `debug.log`, `/root/hst_backups` retention) with validated paths.
  - Expanded `LONG_RUNNING_TASK_TOOLS` (`23` -> `27`) with `hestia_guided_hardening_apply`, `hestia_toolkit_manage`, `hestia_ultra_apt_security_upgrade`, and `hestia_ultra_bulk_cleanup` (while keeping `30` `outputSchema` and `13` prompts).
- **Updated Visuals & Documentation (`docs/assets/modes-flow.svg`, `docs/assets/security-flow.svg`, `README.md`, `docs/tools-reference.md`, `docs/security-and-sudoers.md`):**
  - Updated `modes-flow.svg` and `security-flow.svg` with verified `v1.2.2` surface counts (`101` `basic` / `151` `medium` / `190` `pro` / `214` `ultra`), mandatory install-time mode onboarding, and `Pro`/`Ultra` hardening & OS lifecycle gates.
  - Updated `README.md`, `docs/tools-reference.md`, and `docs/security-and-sudoers.md` with the 6 new tools, `hestia_backup_retention_apply` promotion to `ultra`, sudoers/direct-SSH boundaries, and `v1.2.2` quickstart.

### Security & Fixes
- **Sudoers Zero-Arg Parity (`src/cli/sudoers.ts`):** Replaced `v-add-sys-roundcube *`, `v-add-sys-snappymail *`, `v-add-sys-pma-sso *`, and `v-delete-sys-pma-sso *` in `OPT_IN_SYSTEM_HESTIA_LITERALS` with explicit zero-arg `""` rules (`v-add-sys-roundcube ""`, `v-add-sys-snappymail ""`, `v-add-sys-pma-sso ""`, `v-delete-sys-pma-sso ""`) to match `curated/mutations.ts` and classic `sudo` semantics, and added `v-restic-manager --export-tar *` and `v-prune-backups *` under `OPT_IN_TOOLKIT_PARAMETERIZED_LITERALS`.
- **Overlay Sudoers Injection Guard (`src/cli/sudoers.ts`, `src/config/overlay.ts`):** Enforced `/^[A-Za-z0-9._:/=+-]+$/` in both `sanitizeLiteralOverlayArg` and `OverlayArgSchema` (blocking `Cmnd_List` commas, wildcards, and shell characters) and expanded `FORBIDDEN_OVERLAY_BINARIES` to cover versioned interpreters (`python*`, `php*`, `perl*`, `ruby*`, `node*`) and process/service wrappers (`timeout`, `nice`, `nohup`, `systemctl`, `ssh`, `sudo`, `su`, `doas`, `env`).
- **Destructive Backup Pruning Gate (`src/tools/useful-tools/tools.ts`, `src/protocol/tasks.ts`):** Moved `hestia_backup_retention_apply` (`v-prune-backups --apply`) from `allowWrite` (`medium`) to `allowDestructive` (`ultra`) with `risk: 'destructive'` and `handleHighRiskGate` (`confirmationToken` + MCP elicitation), shifting `medium` (`152` -> `151`) and `pro` (`191` -> `190`), and updated `HIGH_RISK_TASK_TOOLS` to verify `allowDestructive` for destructive tasks.
- **Off-Docroot `wp_rotate_salts` & Fail-Closed Probes (`src/transport/ssh/host-commands.ts`, `src/transport/ssh/ext-probes.ts`, `src/tools/shared.ts`):** Moved `wp_rotate_salts` staging temp files off-docroot into `qBackupDir` (`umask 077`, `0600` before `php -r`/`php -l`, atomic `mv -f`), enforced fail-closed checks (`probeRes.ok && !probeRes.truncated` and strict `parsedNonce === markerNonce`) across `port-exposure-audit`, `upgrade-impact`, `guided-hardening`, `hygiene`, and `pro-ultra-ops`, and reused `formatCurlResolveArg` for IPv6 bracketing in `ext.http_security_audit`.
- **Config Validation Hardening (`src/config/env.ts`, `src/config/servers-file.ts`, `src/config/target-registry.ts`):** Aligned `parseAllowedOriginsEnv` with `http-server.ts` schemes (`http:`, `https:`, `chrome-extension:`, `moz-extension:`), rejected invalid boolean strings and conflicting `HESTIACP_SERVERS_FILE` + single-target env variables, and validated `binDir` and SSH target configs at load time.

## [1.2.1] - 2026-12-04

### Added
- **4-Tier Access Modes & Mandatory Onboarding (`src/config/modes.ts`, `src/config/env.ts`, `src/config/servers-file.ts`, `src/config/target-registry.ts`, `src/cli/init.ts`, `src/cli/doctor.ts`):**
  - Added `ACCESS_MODES` (`basic`, `medium`, `pro`, `ultra`) with `resolveModePolicy()`, `deriveAccessModeFromPolicy()`, and `formatAccessModesTable()`:
    - `basic` (`101` tools, default): Read-only auditing, SRE diagnostics, port exposure, upgrade impact plan, guided hardening advisor; zero host mutations.
    - `medium` (`152` tools): `basic` + `51` non-destructive `write` tools (web, mail, DNS, DB, FastCGI cache, quarantine, SSL, backups); excludes `system` and permanent deletions.
    - `pro` (`187` tools): `medium` + `35` `system` SRE control tools (services, firewall, Fail2Ban, CrowdSec, PHP/webmail lifecycle, hardening apply) behind human confirmation; excludes irreversible `delete_*` operations.
    - `ultra` (`208` tools): `pro` + `21` `destructive` tools for full lifecycle deletions, guarded by Zod, confirmation tokens/elicitation, and the 15 blocked internal commands.
  - Added `HESTIACP_MODE`, `HESTIACP_REQUIRE_MODE`, and per-target `policy.mode` in `servers.json`, with a fail-closed conflict guard that rejects startup if `HESTIACP_MODE` conflicts with explicit `HESTIACP_ALLOW_*` flags, plus `accessMode` / `accessModeExplicit` reporting in `TargetRegistry` and `hestia_get_capabilities`.
  - Made `--mode <basic|medium|pro|ultra>` mandatory on `hestiacp-mcp init` (exiting `1` with the 4-mode permission table when omitted), added `--mode` support to `doctor --print-sudoers`, and added `security:accessMode` checks to `doctor --security`.
- **Port Exposure, Guided Hardening & Upgrade Impact Planning (`src/transport/ssh/ext-probes.ts`, `src/tools/serverops/port-exposure-audit.ts`, `src/tools/host/guided-hardening.ts`, `src/tools/useful-tools/upgrade-impact.ts`):**
  - Added `hestia_port_exposure_audit` (`serverops` read-only, `TOOL_OUTPUT_SCHEMAS`, `ext.port_exposure_audit` probe): cross-checks `ss -tuln`, global IPv6 addresses, and readable nft/ip6tables rules against `v-list-firewall` and `v-list-sys-config` across 5 security profiles (`public_hosting`, `cloudflare_origin`, `wordpress_agency`, `web_only_no_mail`, `private_panel`) with zero unlisted `sudo -n` calls.
  - Added `hestia_guided_hardening_plan` (`host` read-only, `TOOL_OUTPUT_SCHEMAS`): combines `runHardeningAdvisor`, `evaluatePortExposure`, and companion `hestiacp-toolkit` detection into a 3-phase plan (`phase1_safe`, `phase2_network`, `phase3_lockout_guarded`) with `lockoutRisk` warnings, rollback notes, and toolkit vs manual remediation steps.
  - Added `hestia_upgrade_impact_plan` (`upgrade` read-only, `TOOL_OUTPUT_SCHEMAS`, `ext.upgrade_impact_probe` probe): combines `apt-get -s upgrade`, `apt-mark showhold`, `dpkg --audit`, `force-confold` guard check, `/boot` space, and `reboot-required` with `v-list-sys-hestia-updates` and `v-list-sys-php` to classify package risk (`high` / `medium` / `low`) and generate a phased upgrade checklist.
- **Curated HestiaCP PHP, Webmail & Panel Lifecycle Tools (`src/tools/curated/mutations.ts`, `src/cli/sudoers.ts`, `src/protocol/tasks.ts`, `src/protocol/output-schemas.ts`, `src/prompts/register-prompts.ts`):**
  - Added `5` curated `system`-tier tools (`SYSTEM_CURATED_TOOL_COUNT` `11` -> `16`): `hestia_manage_web_php` (`v-add-web-php` / `v-delete-web-php`), `hestia_change_sys_php` (`v-change-sys-php`), `hestia_manage_webmail_client` (`v-add-sys-roundcube` / `v-add-sys-snappymail` / `v-delete-sys-snappymail`), `hestia_set_pma_sso` (`v-add-sys-pma-sso` / `v-delete-sys-pma-sso`), and `hestia_update_sys_hestia_all` (`v-update-sys-hestia-all`), plus matching literal rules under `OPT_IN_SYSTEM_HESTIA_LITERALS` in `src/cli/sudoers.ts`.
  - Expanded `TOOL_OUTPUT_SCHEMAS` (`27` -> `30`), `LONG_RUNNING_TASK_TOOLS` (`20` -> `23`, adding `hestia_manage_web_php`, `hestia_manage_webmail_client`, `hestia_update_sys_hestia_all`), and operational prompts (`12` -> `13`, adding `hestia_guided_hardening_wizard`).
  - Added `docs/assets/modes-flow.svg`, refreshed `docs/assets/security-flow.svg` tool counts (`101` read / `51` write / `56` system+destructive), and updated surface totals to `41` (`minimal`), `42` (`dynamic` initial, toggling up to `102` read-only), `89` (`ops`), `101` (`basic` default read-only), `152` (`medium` write), `187` (`pro` write+system), and `208` (`ultra` full).

## [1.1.2] - 2026-12-04

### Added
- **Optional `wordpress` Addon Toolset (`src/tools/wordpress.ts`, `src/config/toolsets.ts`, `src/transport/ssh/ext-probes.ts`, `src/transport/ssh/host-commands.ts`):**
  - Added `'wordpress'` to `TOOLSET_NAMES` (`11` toolsets total; included in `all` or enabled explicitly via `HESTIACP_TOOLSETS=...,wordpress` and `dynamic` toggling).
  - Added `hestia_wp_cli_inspect` (`wordpress` read-only, nonced `ext.wp_cli_inspect` probe, `TOOL_OUTPUT_SCHEMAS`): inspects `wp-config.php` mode/owner, WordPress version, `nginx.ssl.conf_xmlrpc` + `nginx.conf_xmlrpc` status, exposed archives/backups inside `public_html`, plugin slugs/updates, and optional direct-mode WP-CLI metadata (`siteurl`, `home`, `whl_page`), degrading cleanly to metadata-only in `sudo` mode without wildcards.
  - Added `hestia_wp_block_xmlrpc` (`allowWrite`): writes `nginx.ssl.conf_xmlrpc` and `nginx.conf_xmlrpc` (`return 444`) across domain and optional aliases, tests `nginx -t` with automatic rollback on syntax failure, and reloads Nginx (`direct` SSH mode; fails closed with `SUDO_LITERAL_UNSUPPORTED` in `sudo` mode).
  - Added `hestia_wp_rotate_salts` (`allowSystem` + human confirmation): backs up `wp-config.php` into `/home/<user>/private_backups/` (`0700`/`0600`), rotates all 8 cryptographic salts/keys server-side via `random_bytes` without ever printing secrets, and verifies syntax via `php -l` (`direct` SSH mode; fails closed in `sudo` mode).
- **Full Curated Lifecycle Coverage (`src/tools/curated/`, `src/protocol/tasks.ts`):**
  - Added `5` curated read-only tools (`CURATED_TOOL_COUNT` `31` -> `36`): `hestia_list_firewall_ipsets` (`v-list-firewall-ipset`), `hestia_list_sys_hestia_updates` (`v-list-sys-hestia-updates`), `hestia_list_user_ssh_keys` (`v-list-user-ssh-key`), `hestia_list_user_log` (`v-list-user-log`), and `hestia_list_database_hosts` (`v-list-database-hosts`).
  - Added `15` curated `write` tools (`WRITE_CURATED_TOOL_COUNT` `30` -> `45`): mail forwards/autoreplies/catchall/DKIM/domain suspension, Nginx FastCGI caching (`v-add-fastcgi-cache`), domain FTP creation & password rotation, user SSH key addition, SFTP jail enablement, user password rotation, DNS/DB/cron suspension toggles, and async tar/Restic backup scheduling (`hestia_schedule_user_backup`).
  - Added `13` curated `destructive` tools (`DESTRUCTIVE_CURATED_TOOL_COUNT` `7` -> `20`): `hestia_delete_user`, `hestia_delete_dns_domain`, `hestia_delete_mail_domain`, `hestia_delete_mail_account_forward`, `hestia_delete_mail_account_autoreply`, `hestia_delete_web_domain_alias`, `hestia_delete_web_domain_ssl`, `hestia_disable_fastcgi_cache`, `hestia_delete_web_domain_ftp`, `hestia_delete_user_ssh_key`, `hestia_disable_user_sftp_jail`, `hestia_delete_cron_job`, and `hestia_delete_user_backup` (`tar` / `restic`).
  - Added `4` curated `system` tools (`SYSTEM_CURATED_TOOL_COUNT` `7` -> `11`): `hestia_add_firewall_rule`, `hestia_delete_firewall_rule`, `hestia_change_user_shell`, and `hestia_restore_user_restic`.
- **Host Hygiene, Zombie Detection & Safe Cleanup (`src/tools/host/hygiene.ts`, `src/transport/ssh/host-commands.ts`):**
  - Added `hestia_host_hygiene_audit` (`host` read-only, `TOOL_OUTPUT_SCHEMAS`, zero unlisted `sudo -n` calls): detects defunct/zombie processes, orphaned `/home/<user>/web` and `conf/web` directories with no active HestiaCP web domain, stale backup/SSL `tmp.*` staging folders, expired PHP sessions (`>24h`), oversized logs, 0-byte `wp-content/debug.log` files, world-readable `*.log` files in `public_html`, APT cache bloat, and `/root/hst_backups` snapshots.
  - Added `hestia_quarantine_docroot_artifacts` (`allowWrite`, `direct` SSH mode / fail-closed in `sudo` mode): safely moves exposed top-level docroot backup/dump artifacts into `/home/<user>/private_backups/quarantine-<UTC>/` (`0700`/`0600`) without deleting files.
  - Added `hestia_host_hygiene_cleanup` (`allowSystem` + human confirmation, `direct` SSH mode / fail-closed in `sudo` mode): bounded safe cleanup for `stale_backup_tmp`, `stale_ssl_tmp`, `stale_php_sessions`, `empty_wp_debug_logs`, and `clamp_public_logs`.
- **Deep SRE Inspection Tools (`src/tools/serverops/`, `SERVEROPS_TOOL_COUNT` `13` -> `16`, `TOOL_OUTPUT_SCHEMAS` `23` -> `27`):**
  - Added `hestia_http_security_audit` (local loopback HTTPS security headers HSTS/CSP/XFO/XCTO/Referrer-Policy/Permissions-Policy, HTTP-to-HTTPS redirect, and `/xmlrpc.php` probe), `hestia_db_size_breakdown` (MariaDB per-DB footprint, top 20 tables, `>=50 MB` overhead fragmentation, and legacy MyISAM detection), and `hestia_php_fpm_pool_config` (effective `pm`, `pm.max_children`, memory/execution limits, and OPcache settings without reading pool environment secrets).
- **Opt-In Sudoers Generator CLI Flags (`src/cli/sudoers.ts`, `src/cli/doctor.ts`, `src/index.ts`):**
  - Added `--include-write` (uncomments the `54` safe curated `write`-tier HestiaCP CLI rules while keeping cron-creation/destructive/system commands excluded), `--include-toolkit-ops` (uncomments companion toolkit parameterized literals such as `v-fix-web-permissions *`, `v-harden-server --unban *`, `v-harden-server --whitelist *`, and `v-optimize-fail2ban --unban *`), and `--include-overlay` (generates 100% literal rules for `HESTIACP_OVERLAY_DIR` `commands.json` and bounded `head -c` `status-files.json` entries).
  - Added `v-update-firewall ""`, `v-add-firewall-ban *`, `v-delete-firewall-ban *`, `v-add-firewall-rule *`, `v-delete-firewall-rule *`, `v-update-letsencrypt-ssl ""`, `v-change-user-shell *`, and `v-restore-user-restic *` under `--include-mutations`, expanded `CORE_HESTIA_READ_COMMANDS` with the 5 new read commands, and expanded `LONG_RUNNING_TASK_TOOLS` to `20` tools.
  - Updated default surface totals to `41` (`minimal`), `42` (`dynamic` initial, toggling up to `99` read-only), `86` (`ops`), `98` (default read-only), `149` (`allowWrite`), and `200` (full opt-in).

## [1.1.0] - 2026-12-04

### Added
- **Async MCP Task Execution & Typed Output Schemas (`src/protocol/tasks.ts`, `src/protocol/output-schemas.ts`, `src/server.ts`, `src/transport/http-server.ts`):**
  - Wired `McpTaskManager` via `wrapServer(server)` and `tasks/create` (`tasks/list`, `tasks/get`, `tasks/result`, `tasks/cancel`) across `16` long-running tools (`LONG_RUNNING_TASK_TOOLS`), automatically advertising `execution: { taskSupport: "optional" }` on stateful `stdio` (disabled in stateless per-request `--http`), enforcing `32_768` input element bounds, propagating `AbortSignal` cancellation into SSH/API transports with unsettled-runner capacity accounting, restricting TTL pruning to terminal tasks, preventing pre-task elicitation side effects, and guarding `onFulfilled` rejections.
  - Expanded `TOOL_OUTPUT_SCHEMAS` from `13` to `22` tools by adding typed Zod `outputSchema` definitions for `hestia_health_snapshot`, `hestia_ssl_expiry_audit`, `hestia_mail_deliverability_audit`, `hestia_mariadb_health`, `hestia_vhost_http_probe`, `hestia_web_attack_digest`, `hestia_disk_usage_breakdown`, `hestia_dns_alignment_audit`, and `hestia_php_error_digest`.
- **Curated HestiaCP Lifecycle, Web, Mail, DNS, DB & Restore Tools (`src/tools/curated/`, `src/security/validators.ts`, `src/security/redact.ts`, `src/cli/sudoers.ts`):**
  - Added `3` curated read-only tools (`CURATED_TOOL_COUNT` `28` -> `31`): `hestia_list_web_proxy_templates` (`v-list-web-templates-proxy`), `hestia_get_mail_domain_dkim_dns` (`v-list-mail-domain-dkim-dns`), and `hestia_list_restic_files` (`v-list-user-files-restic`), plus matching literal entries in `generateLiteralSudoers()` and `examples/sudoers.hestiacp-mcp.example` (including explicit `""` on zero-argument rules and tightened read formats).
  - Added `13` curated write tools (`WRITE_CURATED_TOOL_COUNT` `17` -> `30`): `hestia_add_user`, `hestia_set_user_suspension`, `hestia_change_user_package`, `hestia_change_web_domain_proxy_tpl`, `hestia_enable_web_domain_ssl_policy`, `hestia_purge_nginx_cache`, `hestia_add_web_domain_redirect`, `hestia_add_mail_account_alias`, `hestia_change_mail_account_password`, `hestia_set_mail_account_suspension`, `hestia_add_dns_domain`, `hestia_change_database_password`, and `hestia_dump_database` (with strict basename/compression, redirect/extensions, alias/package/template, and POSIX-escaped secret redaction hardening).
  - Added `4` curated destructive tools (`DESTRUCTIVE_CURATED_TOOL_COUNT` `3` -> `7`): `hestia_disable_web_domain_ssl_policy`, `hestia_delete_web_domain_redirect`, `hestia_delete_mail_account_alias`, and `hestia_delete_mail_account`.
  - Added `1` curated system tool (`SYSTEM_CURATED_TOOL_COUNT` `6` -> `7`): `hestia_restore_user` (`v-schedule-user-restore` / `v-restore-user`) with hardened archive filename and `udir` validation plus confirmation gating.
- **SRE & Forensics Extensions + Hardening Advisor (`src/tools/serverops/`, `src/tools/host/php-error-digest.ts`, `src/advisor/`):**
  - Added `hestia_disk_usage_breakdown` (`serverops` read-only: user/quota/mailbox attribution + SSH root FS, `/backup`, `/var/log`, MariaDB/PostgreSQL, `/home/*/backup` staging leftovers, and symlink-safe top backup archives with `du -x` / `timeout`).
  - Added `hestia_dns_alignment_audit` (`serverops` read-only: public `A`/`AAAA`/`MX` exchange/`mail.<domain>` `A`+`AAAA`/RFC 8659 `issue`+`issuewild` `CAA` with parent-zone fallback cross-check against canonicalized host IPs and Cloudflare IPv4+IPv6 ranges, dual-stack mismatch detection, `lookup_error` vs `NXDOMAIN` separation, bounded enumeration concurrency, and per-audit `dns.Resolver` cancellation).
  - Added `hestia_php_error_digest` (`forensics` read-only: PHP-FPM `pm.max_children` and domain PHP fatal/parse/memory/timeout digest over SSH with nonced markers, `set -f`, narrowed FastCGI timeout matching, and Apache `[client ...]` IP redaction).
  - Added `HX-WEB-007` to `hestia_host_hardening_advisor` auditing reverse-proxy / Cloudflare real-IP trust (`set_real_ip_from`, `real_ip_header`, `real_ip_recursive`, `mod_remoteip` including `RemoteIPTrustedProxyList`) with semantic IPv4/IPv6 CIDR and split-world checks across Nginx and Apache independently.
  - Updated surface totals to `36` (`minimal`), `37` (`dynamic` initial: `36` + `hestia_manage_toolsets`), `77` (`ops`), `88` (default read-only), `122` (`allowWrite`), and `154` (full opt-in).

### Changed
- Improved `SUDO_LITERAL_UNSUPPORTED` guidance in `hestia_host_ids_ban_control` to surface `hestia_harden_unban` (`v-harden-server --unban`) when unbanning CrowdSec decisions in SSH `sudo` mode.

## [1.0.2] - 2026-12-03

### Security & Fixes
- **Strict binary/binDir path validation & quoting (`C1`):** Validated `PlatformProfile.binaries` and `binDir` strictly against `^\/[a-zA-Z0-9._+/=-]+$` (forbidding `..`, `//`, whitespace, quotes, and shell metacharacters) in `profile.ts`, `command-builders.ts`, `host-commands.ts`, and `sudoers.ts`.
- **Reclassified `v-add-cron-job` and `v-change-cron-job` to `system` risk (`C1`):** Moved `hestia_add_cron_job` out of `allowWrite` into `HESTIACP_ALLOW_SYSTEM=true` + human elicitation/confirmation gating so cron command scheduling never runs under `allowWrite` alone.
- **Least-privilege literal sudoers & zero Fail2Ban sudo denials (`C2` / `M4`):** Removed `v-restic-manager *` and toolkit `*` wildcards from `generateLiteralSudoers()` in favor of explicit literal subcommands (excluding `--init-master-key`, `--print`, `--dump-tar`, `--web-download`, and `--pentest`), locked format-only `v-list-*` rules to `json` (plus `v-list-users plain`), expanded `COMMON_FAIL2BAN_JAILS` to cover all 15 HestiaCP and toolkit jails (`wordpress-xmlrpc`, `phpmyadmin-auth`, `roundcube-auth`, `ssh-iptables`, etc.), and removed unlisted `sudo -n` calls in `sudo` mode inside `wp_salt_hashes`, `threat_hunt_snapshot`, `web_attack_digest`, and `mail_deliverability_host`.
- **Fail-closed version verification (`H1`):** Stopped caching `null` in `detectedVersions` on transient probe failures, enforced fail-closed `UNVERIFIED_VERSION` denials when `detectedVersion` is `null` or empty unless `allowUnverifiedVersion=true`, and removed trailing `|| true` from `hestia_conf_version`.
- **Forced JSON redaction & shared SSL scrubbing (`H2`):** Enforced `'json'` format on secret-bearing `v-list-*` commands (`v-list-sys-config`, `v-list-user`, `v-list-mail-account`, `v-list-mail-accounts`, `v-list-web-domain-ssl`, `v-list-mail-domain-ssl`) regardless of `plain`/`shell` overrides, moved `scrubSslResultPrivateKeys()` into `redact.ts` and executed it in the shared executor path (covering `hestia_run_read`), and expanded `SECRET_KEY_NAMES` (`salt`, `private_key`, `secret`, `auth_key`, `cookie_secret`).
- **Streamable HTTP, `binDir`, Restic probe, CSP & audit log hardening (`M1`/`M2`/`M3`/`L1`/`L2`):** Enforced exact `parsed.origin` matching on configured `http:`/`https:` origins, trimmed `HESTIACP_HTTP_AUTH_TOKEN`, added `<meta http-equiv="Content-Security-Policy">` to all 3 `ui://` MCP Apps, validated POSIX audit log parent directories (non-symlink, no world-write without sticky bit), replaced hardcoded `/usr/local/hestia/bin/` in compound probes with quoted `binDir`, checked `v-restic-manager --status` fallback for `RESTIC_CONF` in `sudo` mode, scoped `release.yml` job permissions, pinned `mcp-publisher` `v1.8.21` with SHA-256 verification, and passed `platform-compat.yml` matrix metadata via `env:`.
- Synchronized all 16 bundled `knowledge/*.md` guides with `webxtekstudio/hestiacp-toolkit` `v1.1.1`.

## [1.0.1] - 2026-12-03

### Fixed
- **Least-privilege SSH `sudo` fallback for restricted `/usr/local/hestia/conf`:** Upstream HestiaCP sets `/usr/local/hestia/conf` to `0750 root:root` because files like `mysql.conf` and `hestia.conf` store panel secrets (`PHPMYADMIN_KEY`, `SERVER_SMTP_PASSWD`). Instead of requiring `chmod`/`setfacl` on `/usr/local/hestia/conf`, `buildPlatformProfileProbeCommand`, `buildHestiaVersionReadCommand` (`detectVersion`, `host_scorecard_probe`, `ops_snapshot_probe`, `probeFleetHostSummary`, `buildAdvisorPatchCommand`), and `buildBackupFreshnessCommand` now automatically fall back in `sshExecMode='sudo'` to already-allowlisted `sudo -n v-list-sys-info json` / `v-list-sys-config json` filtered strictly on non-secret keys (`VERSION`, `WEB_SYSTEM`, `PROXY_SYSTEM`, `WEB_RPROXY`, `MAIL_SYSTEM`, `FTP_SYSTEM`, `DB_SYSTEM`, `BACKUP_SYSTEM`, `BACKUP_GZIP`, `BACKUP_MODE`, `BACKUP_INCREMENTAL`).

### Changed
- Synchronized all 16 bundled `knowledge/*.md` manuals with `webxtekstudio/hestiacp-toolkit` `v1.1.0`.
- Added `glama.json` maintainer manifest, Glama directory backlink in `README.md`, and square Obsidian CRT icon assets (`docs/assets/icon.svg` and `docs/assets/icon.png`).

## [1.0.0] - 2026-12-03

### Added

- **Platform Compatibility & Multi-Distro Foundation (`src/platform/profile.ts`, `src/transport/ssh/probe-registry.ts`, `src/cli/sudoers.ts`, `docs/platform-compatibility.md`):**
  - Added per-target session-cached `PlatformProfile` probe (10-minute TTL, invalidated on SSH errors) detecting the official HestiaCP `1.10.10` 5-distro matrix (`Debian 12/13`, `Ubuntu 22.04/24.04/26.04`), `sudo` vs `sudo-rs` (`supportsRegex`), `gnu` vs `uutils` coreutils, `usrMerged`, firewall backend, IPv6 global addressing, HestiaCP stack, PHP-FPM versions, 35 resolved binaries, and companion toolkit status; unsupported OSes mark `compatibility: "untested"` with clean degradation.
  - Added extensible read-only `probe-registry.ts`, `doctor --probe` platform metadata, `hestia_get_capabilities` cached per-target `platform` summaries (zero added latency when unprobed), and CI `platform-compat` workflow + fixtures across all 5 distributions.
  - Added `hestiacp-mcp doctor --print-sudoers` generating 100% literal sudoers drop-ins compatible with classic `sudo 1.9.9+` and `sudo-rs` (zero PCRE regexes, zero mid-argument wildcards, zero `Defaults !requiretty`), plus regenerated `examples/sudoers.hestiacp-mcp.example`.
- **Host Hardening Advisor & Unified Posture (`src/advisor/*`, `src/tools/serverops/scorecard.ts`, `src/tools/serverops/snapshot-diff.ts`):**
  - Added `hestia_host_hardening_advisor` (`host` toolset, read-only) evaluating correlated effective-state `HX-<CAT>-NNN` checks (`SSH`, `KRN`, `FW`, `FS`, `PATCH`, `WEB`) with deterministic `riskScore` ranking, `lockoutRisk` guards, 2-way toolkit/distro remediation, and per-target `advisor.acceptedChecks` (`HESTIACP_ADVISOR_ACCEPTED_CHECKS` / `servers.json`).
  - Unified `hestia_host_scorecard` onto the shared advisor engine + live operational telemetry, and upgraded `hestia_ops_snapshot` (`schemaVersion: 2`) / `hestia_ops_diff` with `hardeningRegressions` and `hardeningFixes`.
- **Operational Host Intelligence & Toolkit Wrappers:**
  - Added `hestia_host_access_inventory` (`host` read), `hestia_host_tuning_advisor` (`host` read), `hestia_docroot_exposure_scan` (`forensics` read, with pinned-IP HTTP `HEAD` confirmation), and `hestia_backup_freshness` (`diagnostics` read, RPO + `/backup` fill-rate forecast).
  - Added `view: "security"` (`systemd-analyze security`) to `hestia_host_systemd_inspect`, server-side SHA-256 `duplicateSalts` check to `hestia_wordpress_audit`, and `action: "refresh_package_lists"` (`apt-get update`) to `hestia_host_maintenance_cleanup`.
  - Added `hestia_backup_retention_preview` (`v-prune-backups --dry-run`), `hestia_backup_retention_apply` (`v-prune-backups --apply`), `hestia_exim_limit_status`, and `hestia_exim_limit_apply` (`v-add-exim-limit` with MCP-side `dryRun` preview) to `toolkit`.
- **Backup, Web Template, PostgreSQL & Postfix Extensions:**
  - Added `hestia_backup_archive_inspect` (`diagnostics` read-only: non-extracting `tar -tf` bounded to 200 entries for `/backup/*.tar*` archives and `v-restic-manager --status` mode).
  - Added `hestia_web_template_audit` (`forensics` read-only: per-domain `TPL`/`BACKEND`/`PROXY` verification against `/usr/local/hestia/data/templates/web` and metadata-only custom Nginx/Apache/Snginx drop-in filename detection with `rebuildRisk` classification).
  - Added `hestia_postgres_health` (`serverops` read-only: `pg_isready`, version, connection utilization, buffer cache hit ratio, and top 50 database sizes, or clean `POSTGRES_NOT_INSTALLED` degradation on MariaDB-only hosts).
  - Added automatic Postfix mail queue inspection (`postqueue -p | tail -n 60`, `mailSystem: "postfix"`) in `hestia_exim_queue_status` when `PlatformProfile` detects Postfix, and expanded `PlatformProfile` binary probing from `35` to `39` binaries (`pg_isready`, `psql`, `postqueue`, `tar`).
- **MCP Protocol v1.0, Streamable HTTP & MCP Apps UI:**
  - Added dynamic toolset runtime management (`HESTIACP_TOOLSETS=dynamic` or `HESTIACP_DYNAMIC_TOOLSETS=true`, `tools.listChanged: true`, and `hestia_manage_toolsets`) that toggles pre-registered non-mutation toolsets without exposing unapproved `mutations`.
  - Added typed Zod `outputSchema` definitions (`TOOL_OUTPUT_SCHEMAS`) across high-value structured JSON tools, bounded MCP Tasks (`tasks/get`, `tasks/list`, `tasks/result`, `tasks/cancel` with secret redaction), and RFC 5424 MCP Logging (`logging/setLevel`, `notifications/message` with secret redaction).
  - Added optional stateless Streamable HTTP transport (`--http` / `HESTIACP_HTTP_ENABLED=true`, `HESTIACP_HTTP_HOST`, `HESTIACP_HTTP_PORT`, `HESTIACP_HTTP_AUTH_TOKEN`, `HESTIACP_HTTP_ALLOWED_ORIGINS`) with `>= 32`-character Bearer `timingSafeEqual` auth, `Host`/`Origin` validation, `1 MiB` body cap, and secret-free `GET /healthz`.
  - Added 3 sandboxed SEP-1865 MCP Apps (`ui://hestiacp/scorecard.html`, `ui://hestiacp/hardening-advisor.html`, `ui://hestiacp/fleet-matrix.html`) with empty CSP allowlists and zero `innerHTML`, bringing static resources to `22` (`19` core/guides + `3` MCP Apps) plus `1` resource template.
- **Distribution, Registry & Container Packaging:**
  - Added `server.json` (Official MCP Registry manifest for `io.github.webxtekstudio/hestiacp-mcp` covering `@webxtekstudio/hestiacp-mcp` `1.0.0` and `ghcr.io/webxtekstudio/hestiacp-mcp:1.0.0`), `"mcpName"` and `"server.json"` in `package.json`, multi-stage `Dockerfile` (`node:22-bookworm-slim`, `openssh-client`, non-root `USER node`) + `.dockerignore`, CI `docker-build` verification job, and `.github/workflows/release.yml` (GHCR multi-arch push, conditional npm provenance publish, and GitHub Release).
- **Linux Host Control Plane (`'host'` toolset, `src/tools/host-ops.ts`, `9` read + `4` system tools):**
  - Baseline read-only tools (enabled in `ops` and `all`): `hestia_host_systemd_inspect`, `hestia_host_journal_read`, `hestia_host_resources_inspect`, `hestia_host_network_inspect`, `hestia_host_schedule_and_apt_inspect`, and `hestia_host_tls_audit`.
  - Opt-in system mutation tools (gated on `'host'` + `'mutations'` + `HESTIACP_ALLOW_SYSTEM=true` + SSH + version parity + `dryRun` + dual-era human confirmation): `hestia_host_service_control` (with pre-flight syntax checks and `ssh`/`sshd`/`systemd-journald`/`rsyslog` excluded), `hestia_host_ids_ban_control` (Fail2Ban unban + CrowdSec ban/unban; fails closed with `SUDO_LITERAL_UNSUPPORTED` in SSH `sudo` mode), `hestia_host_exim_queue_control`, and `hestia_host_maintenance_cleanup`.
  - Updated `hestia_get_capabilities` with surface counts `33` (`minimal`), `71` (`ops`), `82` (`all` default read-only), `104` (`allowWrite`), and `130` (full opt-in).
  - Updated `hestia_host_triage` and added `hestia_hardening_review` (`10` -> `12` prompts total).
- **Modular Documentation & Cross-Platform CI:**
  - Refactored `README.md` into a lean landing page with dedicated `docs/tools-reference.md`, `docs/platform-compatibility.md`, `docs/security-and-sudoers.md`, and `docs/multi-server-and-overlays.md` (included in `package.json` `"files"`).
  - Expanded `.github/workflows/ci.yml` to verify both `ubuntu-latest` and `windows-latest` on Node 22, and added `.github/workflows/platform-compat.yml` for the 5 official distros.
  - Added optional POSIX SSH ControlMaster support (`HESTIACP_SSH_CONTROL_MASTER` / `sshControlMaster`).

### Fixed & Security

- **Host-Validated Vhost HTTP Probe Resolution (`hestia_vhost_http_probe`):** Resolved each domain's assigned IP from `v-list-sys-ips` + `v-list-web-domains` with strict canonical IPv4/IPv6 validation and `127.0.0.1` fallback instead of hardcoding `127.0.0.1`, eliminating `httpCode: 0` failures on interface-bound vhosts without accepting caller-supplied `--resolve` IPs.
- **100% Literal Sudoers & Bucketed Arguments (`examples/sudoers.hestiacp-mcp.example`):** Replaced PCRE `^...$` regexes and wildcards with 100% literal rules and fixed line buckets (`50 | 100 | 200 | 500` on `hestia_tail_log` and `hestia_search_logs`; `50 | 100 | 200` on `hestia_host_journal_read`), added explicit per-key `/usr/sbin/sysctl -n <key>` reads, IPv6 `/usr/sbin/ip6tables -S INPUT` and `/usr/sbin/nft list tables ip6`, and fail-closed `SUDO_LITERAL_UNSUPPORTED` on variable-IP IDS actions in `sudo` mode.
- **Single Version Source:** Centralized `1.10.10` inside `src/catalog/generated-catalog.ts` via `VERIFIED_HESTIA_VERSION` and refactored `src/tools/serverops/` and `src/transport/ssh/` into modular files with shared helpers (`src/tools/shared.ts`).

## [0.8.0] - 2026-12-03

### Added

- **Transport Resiliency & Batched SSH Probes (`src/transport/ssh-transport.ts`, `src/config/env.ts`, `src/security/types.ts`):**
  - Added shared per-target SSH concurrency semaphore (`HESTIACP_SSH_MAX_CONCURRENT`, default `4`, clamped `1..16`) across all `SshHestiaTransport` execution methods with a bounded `64`-waiter queue (fail-closed on overflow), `Math.min(timeoutMs, 30_000)` acquire timeout, and clean `close()` waiter rejection.
  - Added strictly read-only SSH exit-`255` retries (`HESTIACP_SSH_READ_RETRIES`, default `1`, clamped `0..2`, releasing the semaphore slot before jittered backoff) that never retry mutations, toolkit/overlay executions, non-255 exits, `SIGTERM` timeouts, or `MAXBUFFER` overflows.
  - Expanded `STATIC_HEALTH_CHECK_IDS` (`22` -> `24`) with `host_scorecard_probe` and `ops_snapshot_probe`, and added nonce-isolated batched probes (`probeVhostHttpBatch` with `VHOST_BATCH_SIZE = 8` for `hestia_vhost_http_probe`, and `probeFleetHostSummary` for `hestia_fleet_health_matrix`).
- **Executive SRE Triage & Change-Window Diffing (`src/tools/serverops.ts`, `SERVEROPS_TOOL_COUNT` `7` -> `10`, expanding surface to `57` `ops` / `66` default read-only / `87` `allowWrite` / `108` full-optin tools; `minimal` remains `33`):**
  - `hestia_host_scorecard`: 0-100 deterministic health and hardening scorecard (`healthy` / `degraded` / `critical`) with static hardcoded remediations and graceful `api-partial` REST API fallback.
  - `hestia_ops_snapshot`: Stateless, redacted host baseline digest (`<= 128 KiB`) capturing services, listening sockets (`ss -tuln` without `-p`/cmdlines), `sshd -T`/sysctl subset, Fail2Ban jail ban counts, CrowdSec bouncer summary, domain PHP/SSL summary, and pending APT/reboot state.
  - `hestia_ops_diff`: Pure-local change-window regression detector comparing `before` and `after` (or live `targetId`) snapshots (`<= 256 KiB` cap, strict Zod schema, `safeJsonParse` prototype-pollution guard) returning `critical | warn | info` findings.
- **MCP SDK v2.4.0 Protocol Ergonomics:**
  - Native `completion/complete` on `hestia://knowledge/{topic}` (`src/resources/register-resources.ts`) and prompt `targetId` (`src/prompts/register-prompts.ts`, `completable(...).optional()`), capped at `100` items with control-character filtering, zero network I/O, and zero host/user/secret leakage.
  - Best-effort `notifications/progress` (`reportToolProgress` in `src/tools/mcp-context.ts`, wired across `src/tools/executor.ts`, `meta-tools.ts`, `diagnostics.ts`, `forensics.ts`, and `serverops.ts`) emitting static redacted phase messages when `progressToken` is present and safely no-oping otherwise.
- **Zero-Friction CLI Onboarding & Security Posture Gate (`src/cli/init.ts`, `src/cli/doctor.ts`, `src/index.ts`, `examples/`):**
  - Added stdout-only `hestiacp-mcp init` supporting `--client claude|cursor|vscode|codex|generic`, `--transport ssh|api`, `--toolsets minimal|ops|all|<list>`, `--target <id>`, and `--json` (zero disk writes, never reads `process.env` secrets or `~/.ssh`, emits `*Env` placeholders and `StrictHostKeyChecking=yes`).
  - Added additive `hestiacp-mcp doctor --security` auditing symlinks, regular-file checks, POSIX mode bits (`0600`/`0400` on `servers.json`/keys, `0o022` on audit log/overlay dir, clean `OK` NTFS ACL skip on `win32`), inline plaintext secrets, `sshExecMode=direct`, `strictHostKeyChecking=accept-new`, enabled risky flags, and unset `HESTIACP_AUDIT_LOG` when mutations are enabled.
  - Added Debian 12 / HestiaCP 1.10.10 least-privilege sudoers entries to `examples/sudoers.hestiacp-mcp.example` (`/usr/sbin/sshd -T`, `/usr/sbin/sysctl *`, `/usr/sbin/nft list table ip6 hestia_ipv6_guard`, `/usr/bin/stat -c %s /var/log/exim4/paniclog`, `/usr/bin/ss -tuln`).

## [0.7.1] - 2026-12-03

### Fixed

- Removed `--` before the validated jail name in `inspectFail2banJail` (`src/transport/ssh-transport.ts`) so `hestia_fail2ban_jails({ jail })` works with real `fail2ban-client status <jail>` while continuing to enforce strict `[a-z0-9][a-z0-9_-]{0,63}` validation against leading-hyphen flags.
- Added semantic non-zero exit code support (`allowedExitCodes` and `policyOutcome`) in `hestia_mail_forward_audit` (`src/tools/useful-tools/tools.ts`) so `v-mail-forward-policy --audit --json` (exit `2` when external forwards exist) and `--check` (exit `1` when blocked) return structured `ok: true` findings instead of misclassifying them as `E_INVALID` errors.
- Aligned `ALLOWED_CMS_PRESETS` in `hestia_fix_web_permissions` (`src/tools/useful-tools/tools.ts`) with `v-fix-web-permissions` flags (adding `laravel` and `static`, removing `generic`).

## [0.7.0] - 2026-12-03

### Added

- Read-only ServerOps deep SRE & fleet tools (`src/tools/serverops.ts`, `7` tools, expanding surface to `63` default read-only tools and `105` full opt-in tools): `hestia_deep_host_diagnostics` (inodes, read-only mount check, Linux PSI pressure, NTP sync, reboot-required state, 24h OOM kills, `/var/log` size), `hestia_threat_hunt_snapshot` (metadata-only listening sockets, exposed internal ports, fileless/deleted executables, kernel-thread masquerade detection, `/etc/ld.so.preload` stat, `/tmp` executables, PHP in `wp-content/uploads`, 48h persistence changes), `hestia_mail_deliverability_audit` (Exim paniclog, frozen/queued counts, ClamAV signature freshness, SPF/DMARC/DKIM/MX, and IPv4 DNSBL checks), `hestia_vhost_http_probe` (loopback-pinned `curl --resolve` HTTPS probe across up to 40 domains without redirect following), `hestia_mariadb_health` (liveness, connection utilization, slow queries, uptime, 24h crash markers), `hestia_fleet_health_matrix` (bounded-concurrency API/SSH multi-target health and version drift matrix), and `hestia_recent_audit_events`.
- Structured JSONL audit ledger (`src/security/audit-log.ts`, `HESTIACP_AUDIT_LOG`) wired into `HestiaExecutor` with a bounded 200-entry redacted ring buffer, SHA-256 `argsHash`, and symlink-safe (`O_NOFOLLOW`, `0600`) disk persistence.
- Context-budget toolset filtering (`src/config/toolsets.ts`, `HESTIACP_TOOLSETS`) supporting `all` (default), `minimal` (`33` tools), `ops`, and explicit comma-separated subsets (`core`, `diagnostics`, `forensics`, `serverops`, `toolkit`, `upgrade`, `knowledge`, `overlay`, `mutations`).
- CLI pre-flight diagnostics (`src/cli/doctor.ts`, `hestiacp-mcp doctor [--json] [--probe]`, `--version`, `--help`) validating Node `>=22`, the 526-command catalog, 16 knowledge guides, `HESTIACP_TOOLSETS`, `HESTIACP_AUDIT_LOG` safety, and optional read-only target probes before starting MCP `stdio`.
- 2 new static MCP Resources (`17` -> `19` static resources + `1` template): `hestia://audit/recent` and `hestia://targets`.
- 2 new operational MCP Prompts (`8` -> `10` total): `hestia_full_sre_audit` and `hestia_compromise_triage`.
- Hardened systemd unit template (`examples/systemd/hestiacp-mcp.service.example`) plus updated `examples/README.md`, `examples/mcp-clients.example.json`, and `examples/sudoers.hestiacp-mcp.example`.

### Security

- Expanded `STATIC_HEALTH_CHECK_IDS` (`18` -> `22`) with strictly zero-argument read-only probes (`deep_host_diagnostics`, `threat_hunt_snapshot`, `mail_deliverability_host`, `mariadb_health`).
- Added strict loopback-only `--resolve <domain>:443:127.0.0.1` pinning (zero redirect follow) for `probeVhostHttp` and strict `isIPv4` validation plus hardcoded DNSBL zone allowlisting for `checkMailDnsDeliverability`.
- Enforced `mutations` toolset gating across both curated/toolkit mutation tools and meta mutation runners (`hestia_run_write`, `hestia_run_destructive`, `hestia_run_system`).

## [0.6.0] - 2026-12-03

### Added

- Read-only forensics, log search, and security posture tools (`src/tools/forensics.ts`, `8` tools): `hestia_search_logs` (bounded `grep -F -i` fixed-string search across `17` allowlisted logs), `hestia_cross_log_correlate` (correlate IP, domain, or query across logs and active bans), `hestia_security_posture` (sshd, sysctl, IPv6 guard, pending APT security upgrades), `hestia_crowdsec_status` (CrowdSec decisions, bouncers, and alerts), `hestia_fail2ban_jails` (active Fail2Ban jails and per-jail banned IP lookup), `hestia_php_fpm_status` (PHP-FPM services, worker processes, and INI limits), `hestia_web_attack_digest` (5xx counts, `wp-login.php`/`xmlrpc.php` probes, top source IPs), and `hestia_wordpress_audit` (metadata-only permissions, template, and exposed archive checks without reading file contents).
- Expanded `DIAGNOSTIC_LOG_IDS` (`10` -> `17` allowlisted logs, adding `hestia-error`, `hestia-backup`, `restic-daily`, `server-hardening`, `clean-garbage`, `github-mirror`, and `domain-access`) and `STATIC_HEALTH_CHECK_IDS` (`12` -> `18`).
- 5 new curated read-only tools (`CURATED_TOOL_COUNT` `23` -> `28`): `hestia_list_backup_exclusions` (`v-list-user-backup-exclusions`), `hestia_list_web_templates` (`v-list-web-templates`), `hestia_list_web_backend_templates` (`v-list-web-templates-backend`), `hestia_get_db_status` (`v-list-sys-db-status`), and `hestia_get_mail_account` (`v-list-mail-account` with automatic `MD5` hash redaction).
- 6 new curated mutation tools (`20` -> `26` total): write-tier `hestia_backup_user_restic`, `hestia_rebuild_user`, `hestia_change_dns_record`, `hestia_add_mail_domain`, and `hestia_add_web_domain_alias` (`13` -> `18`), plus system-tier `hestia_update_firewall` (`4` -> `5`) behind human confirmation.
- Expanded companion `hestiacp-useful-tools` coverage (`9` read tools and `13` opt-in mutation tools): added read-only `hestia_backup_verify_status`, `frontend` + `quiet`/`verbose` options on `hestia_security_audit`, write-tier `hestia_restic_export_tar`, and system-tier `hestia_harden_apply`, `hestia_harden_unban`, `hestia_harden_whitelist`, `hestia_fail2ban_optimize`, `hestia_fail2ban_unban`, `hestia_logrotate_optimize`, `hestia_restic_run_daily`, `hestia_patch_nginx_txt_nocache`, and `hestia_github_mirror_sync`.
- 1 new operational MCP Prompt (`7` -> `8` total): `hestia_incident_triage`, alongside `17` MCP Resources (`hestia://capabilities` + `16` bundled guides).
- Updated `examples/sudoers.hestiacp-mcp.example` with least-privilege rules for the new HestiaCP read commands, `cscli` JSON inspection, and `fail2ban-client status`.

### Security

- Added `md5` to `SECRET_KEY_NAMES` in `src/security/redact.ts` so `v-list-mail-account` and `v-list-mail-accounts` automatically redact mailbox password hashes across text and structured output.

## [0.5.0] - 2026-12-03

### Added

- Read-only SSH/API diagnostic tools (`src/tools/diagnostics.ts`): `hestia_tail_log` (hardcoded 10-log allowlist, `1..200` lines, `128 KiB` cap, strict `domain-error` and `phpVersion` validation), `hestia_exim_queue_status` (SSH `exim -bpc` and bounded `exim -bp | head -n 50`), `hestia_health_snapshot` (uptime, disk, memory, failed systemd units, Hestia services, active firewall bans), and `hestia_ssl_expiry_audit` (web and mail certificate expiry audit with private keys and certificates stripped).
- 6 new curated read-only tools (`CURATED_TOOL_COUNT` `17` -> `23`): `hestia_list_restic_backups` (`v-list-user-backups-restic`), `hestia_get_web_domain_ssl` (`v-list-web-domain-ssl` with private key redaction), `hestia_get_mail_domain_ssl` (`v-list-mail-domain-ssl` with private key redaction), `hestia_list_php_versions` (`v-list-sys-php`), `hestia_list_user_packages` (`v-list-user-packages`), and `hestia_get_user_stats` (`v-list-user-stats`).
- 6 new curated mutation tools (`14` -> `20` total): write-tier `hestia_change_web_domain_php`, `hestia_change_web_domain_tpl`, `hestia_change_mail_account_quota`, and `hestia_add_cron_job` (`9` -> `13`), plus system-tier `hestia_add_firewall_ban` and `hestia_update_letsencrypt_ssl` (`2` -> `4`) behind dual-era elicitation and HMAC confirmation.
- 3 opt-in companion toolkit mutation wrappers (`HestiaExecutor.executeToolkitMutation` + `registerUsefulMutationTools`): write-tier `hestia_fix_web_permissions` (`v-fix-web-permissions`, single-user scoped with `--all` disallowed, `audit`/`dry`/`apply` modes, `dryRun` preview) and system-tier `hestia_clean_garbage` (`v-clean-garbage`) and `hestia_harden_heal` (`v-harden-server --cron-heal`) behind human confirmation.
- 2 new operational MCP Prompts (`5` -> `7` total): `hestia_routine_maintenance` and `hestia_wordpress_security_checklist`.
- Public `examples/` directory packaged with the distribution (`README.md`, `servers.example.json`, `overlay/commands.example.json`, `overlay/status-files.example.json`, `sudoers.hestiacp-mcp.example`, `mcp-clients.example.json`).

## [0.4.0] - 2026-12-03

### Security & Hardening

- Blocked `v-list-access-key`, `v-open-fs-config`, and `v-open-fs-file` in `BLOCKED_COMMANDS` (`15` blocked commands total) and blocked sensitive secret keys (`RKEY`, `TWOFA`, `QRCODE`, `MD5`, `PASSWORD`, `HASH`, `SECRET*`, `*_KEY`) on `v-get-user-value`, `v-get-mail-account-value`, `v-get-mail-domain-value`, and `v-get-dns-domain-value`.
- Hardened `HESTIACP_OVERLAY_DIR` loading and execution to reject `v-*` names, catalog/blocked/toolkit shadowing, `/usr/local/hestia/bin/` targets, and OS shells/interpreters, and added POSIX `0o022` write-permission checks plus `O_NOFOLLOW` + `fstatSync` file descriptor reading across overlay, servers-file, and knowledge loaders.
- Hardened secret redaction across `redactText`, `redactError`, toolkit transport errors, and version-hold output (`otpauth://`, quoted and colon-delimited HestiaCP fields, JSON-serialized `Authorization`, form-encoded `+` and JSON-escaped variants, and multi-level `Error.cause` chains).
- Fixed 2026-era MCP request-envelope `clientCapabilities` scoping and `elicitation.form` plain-object validation, added `[UNTRUSTED DATA]` remote output framing, enforced strict prompt argument schemas, and returned standard MCP `ResourceNotFoundError` (`-32602`) on malformed or missing knowledge URIs.
- Validated and sanitized API URLs during config load and `TargetRegistry.listRedactedSummaries()`, bounded env timeouts (`3,600,000` ms max), rejected IPv6 zone IDs (`%`), hardened SSH `knownHostsPath` and `maxOutputBytes` guards, and preserved non-zero exit codes on SSH `stderr` `maxBuffer` overflows.
- Added short-TTL caching for companion toolkit capability probes, bounded post-upgrade static check concurrency (`<= 2`), and added comprehensive security regression tests in `tests/security-hardening.test.ts`.
- Added `npm run check:knowledge` and `npm pack --dry-run` to `.github/workflows/ci.yml` and updated release documentation for `v0.4.0` (`stdio`-only transport, companion `webxtekstudio/hestiacp-useful-tools`, and future HTTP loopback/`Host`/`Origin` requirements).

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
