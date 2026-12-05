import { randomBytes } from 'node:crypto';
import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import type { EffectiveSurfaceCapabilities, TargetRegistry } from '../../config/target-registry.js';
import { TOOL_OUTPUT_SCHEMAS } from '../../protocol/output-schemas.js';
import { ConfirmationManager } from '../../security/confirmation.js';
import { redactError, redactText } from '../../security/redact.js';
import { ARG_VALIDATORS, validateArgValue } from '../../security/validators.js';
import { EXT_PROBE_IDS, registerExtProbes } from '../../transport/ssh/ext-probes.js';
import { QUARANTINE_BASENAME_REGEX } from '../../transport/ssh/host-commands.js';
import { HOST_HYGIENE_CLEANUP_ACTIONS } from '../../transport/types.js';
import type { HestiaExecutor } from '../executor.js';
import { executeHostMutationWithGates } from '../host-ops.js';
import {
  executeCatalogRead,
  extractParsedRecord,
  failClosedProbeResult,
  invalidArgsResult,
  sshRequiredResult,
  targetIdField,
  transportErrorResult,
  wrapUntrustedOutput,
} from '../shared.js';

registerExtProbes();

export const HOST_HYGIENE_READ_TOOL_COUNT = 1;
export const HOST_HYGIENE_WRITE_TOOL_COUNT = 1;
export const HOST_HYGIENE_SYSTEM_TOOL_COUNT = 1;

export function countHostHygieneMutationTools(caps: EffectiveSurfaceCapabilities): number {
  return (
    (caps.allowWrite ? HOST_HYGIENE_WRITE_TOOL_COUNT : 0) +
    (caps.allowSystem ? HOST_HYGIENE_SYSTEM_TOOL_COUNT : 0)
  );
}

const HYGIENE_READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

const HYGIENE_WRITE_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: false,
  idempotentHint: false,
  openWorldHint: false,
};

const HYGIENE_SYSTEM_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: true,
  idempotentHint: false,
  openWorldHint: false,
};

export interface ZombieProcessEntry {
  readonly pid: number;
  readonly ppid: number;
  readonly stat: string;
  readonly user: string;
  readonly command: string;
}

export interface StaleArtifactEntry {
  readonly path: string;
  readonly sizeBytes: number;
  readonly mtimeEpoch: number;
  readonly ageHours: number;
}

export interface DiskDirEntry {
  readonly user: string;
  readonly domain: string;
  readonly path: string;
}

export interface LargeLogEntry {
  readonly path: string;
  readonly sizeBytes: number;
  readonly sizeMb: number;
}

export interface WorldReadableLogEntry {
  readonly path: string;
  readonly mode: string;
  readonly sizeBytes: number;
}

export interface ParsedHostHygieneAudit {
  readonly execMode: string;
  readonly nonceMatched: boolean;
  readonly zombieProcesses: readonly ZombieProcessEntry[];
  readonly staleBackupTmp: readonly StaleArtifactEntry[];
  readonly staleSslTmp: readonly StaleArtifactEntry[];
  readonly webDirsOnDisk: readonly DiskDirEntry[];
  readonly confDirsOnDisk: readonly DiskDirEntry[];
  readonly stalePhpSessions: {
    readonly systemTotal: number | null;
    readonly systemStale: number | null;
    readonly userStale: number;
  };
  readonly largeLogs: readonly LargeLogEntry[];
  readonly emptyWpDebugLogs: readonly string[];
  readonly worldReadablePublicLogs: readonly WorldReadableLogEntry[];
  readonly aptCacheMb: number | null;
  readonly hstBackupCount: number | null;
}

function extractUserDomainFromPath(rawPath: string): { readonly user: string; readonly domain: string } | null {
  const match = rawPath.match(/^\/home\/([^/]+)\/(?:web|conf\/web)\/([^/]+)$/);
  if (!match?.[1] || !match[2]) {
    return null;
  }
  return { user: match[1], domain: match[2] };
}

function parseStatEntry(rawLine: string, nowEpochSec: number): StaleArtifactEntry | null {
  const parts = rawLine.split('|');
  if (parts.length < 4) return null;
  const sizeBytes = Number.parseInt(parts[0] ?? '0', 10);
  const mtimeEpoch = Number.parseInt(parts[1] ?? '0', 10);
  const path = parts.slice(3).join('|').trim();
  if (!path || !Number.isFinite(sizeBytes) || !Number.isFinite(mtimeEpoch)) {
    return null;
  }
  const ageHours = Math.max(0, Math.round(((nowEpochSec - mtimeEpoch) / 3600) * 10) / 10);
  return { path, sizeBytes, mtimeEpoch, ageHours };
}

/**
 * Parses nonced `ext.host_hygiene_audit` SSH probe output into structured hygiene telemetry.
 */
export function parseHostHygieneAuditOutput(
  rawStdout: string,
  markerNonce?: string,
  secrets: readonly string[] = [],
  nowMs: number = Date.now(),
): ParsedHostHygieneAudit {
  const redacted = redactText(rawStdout, secrets);
  const sfx = markerNonce ? `:${markerNonce}` : '';
  const markers = new Map<string, string>([
    [`---HYGIENE_META${sfx}---`, 'meta'],
    [`---HYGIENE_ZOMBIES${sfx}---`, 'zombies'],
    [`---HYGIENE_BACKUP_TMP${sfx}---`, 'backup_tmp'],
    [`---HYGIENE_SSL_TMP${sfx}---`, 'ssl_tmp'],
    [`---HYGIENE_WEB_DIRS${sfx}---`, 'web_dirs'],
    [`---HYGIENE_CONF_DIRS${sfx}---`, 'conf_dirs'],
    [`---HYGIENE_PHP_SESSIONS${sfx}---`, 'php_sessions'],
    [`---HYGIENE_LARGE_LOGS${sfx}---`, 'large_logs'],
    [`---HYGIENE_EMPTY_WP_DEBUG${sfx}---`, 'empty_wp_debug'],
    [`---HYGIENE_PUBLIC_LOGS${sfx}---`, 'public_logs'],
    [`---HYGIENE_APT_AND_HST${sfx}---`, 'apt_hst'],
  ]);

  let section = 'meta';
  const nowEpochSec = Math.floor(nowMs / 1000);
  const kv = new Map<string, string>();
  const zombieProcesses: ZombieProcessEntry[] = [];
  const staleBackupTmp: StaleArtifactEntry[] = [];
  const staleSslTmp: StaleArtifactEntry[] = [];
  const webDirsOnDisk: DiskDirEntry[] = [];
  const confDirsOnDisk: DiskDirEntry[] = [];
  const largeLogs: LargeLogEntry[] = [];
  const emptyWpDebugLogs: string[] = [];
  const worldReadablePublicLogs: WorldReadableLogEntry[] = [];

  for (const rawLine of redacted.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const nextSection = markers.get(line);
    if (nextSection) {
      section = nextSection;
      continue;
    }

    const eqIdx = line.indexOf('=');
    if (
      eqIdx > 0 &&
      /^[A-Z0-9_]+$/.test(line.slice(0, eqIdx)) &&
      (section === 'meta' || section === 'php_sessions' || section === 'apt_hst')
    ) {
      kv.set(line.slice(0, eqIdx), line.slice(eqIdx + 1));
      continue;
    }

    if (section === 'zombies') {
      const m = line.match(/^(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(.+)$/);
      if (m?.[1] && m[2] && m[3] && m[4] && m[5]) {
        zombieProcesses.push({
          pid: Number.parseInt(m[1], 10),
          ppid: Number.parseInt(m[2], 10),
          stat: m[3],
          user: m[4],
          command: m[5],
        });
      }
    } else if (section === 'backup_tmp') {
      const entry = parseStatEntry(line, nowEpochSec);
      if (entry) staleBackupTmp.push(entry);
    } else if (section === 'ssl_tmp') {
      const entry = parseStatEntry(line, nowEpochSec);
      if (entry) staleSslTmp.push(entry);
    } else if (section === 'web_dirs') {
      const parsed = extractUserDomainFromPath(line);
      if (parsed) {
        webDirsOnDisk.push({ ...parsed, path: line });
      }
    } else if (section === 'conf_dirs') {
      const parsed = extractUserDomainFromPath(line);
      if (parsed) {
        confDirsOnDisk.push({ ...parsed, path: line });
      }
    } else if (section === 'large_logs') {
      const pipe = line.indexOf('|');
      if (pipe > 0) {
        const sizeBytes = Number.parseInt(line.slice(0, pipe), 10);
        const path = line.slice(pipe + 1).trim();
        if (Number.isFinite(sizeBytes) && path) {
          largeLogs.push({
            path,
            sizeBytes,
            sizeMb: Math.round((sizeBytes / 1_048_576) * 10) / 10,
          });
        }
      }
    } else if (section === 'empty_wp_debug') {
      if (line.startsWith('/')) {
        emptyWpDebugLogs.push(line);
      }
    } else if (section === 'public_logs') {
      const parts = line.split('|');
      if (parts.length >= 3) {
        const mode = parts[0] ?? 'unknown';
        const sizeBytes = Number.parseInt(parts[1] ?? '0', 10);
        const path = parts.slice(2).join('|').trim();
        if (path && Number.isFinite(sizeBytes)) {
          worldReadablePublicLogs.push({ path, mode, sizeBytes });
        }
      }
    }
  }

  const parseIntOrNull = (key: string): number | null => {
    const raw = kv.get(key);
    if (!raw || !/^\d+$/.test(raw.trim())) return null;
    return Number.parseInt(raw.trim(), 10);
  };

  const nonceVal = kv.get('HYGIENE_AUDIT_NONCE');
  const nonceMatched = markerNonce ? nonceVal === markerNonce : true;

  return {
    execMode: kv.get('EXEC_MODE') ?? 'unknown',
    nonceMatched,
    zombieProcesses,
    staleBackupTmp,
    staleSslTmp,
    webDirsOnDisk,
    confDirsOnDisk,
    stalePhpSessions: {
      systemTotal: parseIntOrNull('SYS_TOTAL'),
      systemStale: parseIntOrNull('SYS_STALE'),
      userStale: parseIntOrNull('USER_STALE') ?? 0,
    },
    largeLogs,
    emptyWpDebugLogs,
    worldReadablePublicLogs,
    aptCacheMb: parseIntOrNull('APT_CACHE_MB'),
    hstBackupCount: parseIntOrNull('HST_BACKUP_COUNT'),
  };
}

/**
 * Registers the read-only host hygiene and zombie detection tool.
 */
export function registerHostHygieneReadTools(server: McpServer, executor: HestiaExecutor): void {
  server.registerTool(
    'hestia_host_hygiene_audit',
    {
      title: 'Audit Host Hygiene and Zombie Artifacts',
      description:
        'Audit host and tenant hygiene over SSH: detect defunct/zombie processes, orphaned /home/<user>/web and conf/web directories without active HestiaCP records, stale backup/SSL tmp.* staging folders, stale PHP sessions (>24h), oversized logs, 0-byte wp-content/debug.log files, world-readable *.log files in public_html, APT cache bloat, and leftover /root/hst_backups snapshots.',
      inputSchema: z.object({
        user: z
          .string()
          .min(1)
          .max(64)
          .optional()
          .describe('Optional HestiaCP username to scope tenant hygiene checks.'),
        minLogSizeMb: z
          .number()
          .int()
          .min(10)
          .max(10240)
          .optional()
          .describe('Minimum log file size threshold in MB (default 100).'),
        targetId: targetIdField,
      }),
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_host_hygiene_audit,
      annotations: HYGIENE_READ_ANNOTATIONS,
    },
    async ({ user, minLogSizeMb, targetId }) => {
      if (user !== undefined) {
        const uCheck = ARG_VALIDATORS.user.safeParse(user);
        if (!uCheck.success || uCheck.data.includes('..') || uCheck.data.includes('/')) {
          return invalidArgsResult(
            uCheck.success ? 'Invalid HestiaCP username.' : (uCheck.error.issues[0]?.message ?? 'Invalid username.'),
          );
        }
      }

      const resolved = await executor.resolveTargetTransport(targetId, 'hestia_host_hygiene_audit');
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.executeRegisteredProbe) {
        return sshRequiredResult(
          target.id,
          'hestia_host_hygiene_audit requires an SSH target to inspect processes and filesystem hygiene.',
        );
      }

      try {
        const effectiveMinLogMb = minLogSizeMb ?? 100;
        const nonce = randomBytes(8).toString('hex');
        const probeRes = await transport.executeRegisteredProbe({
          targetId: target.id,
          probeId: EXT_PROBE_IDS.hostHygieneAudit,
          params: {
            ...(user ? { user } : {}),
            minLogSizeMb: effectiveMinLogMb,
            nonce,
          },
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: target.policy.maxOutputBytes,
        });
        const earlyProbeFail = failClosedProbeResult({
          targetId: target.id,
          probeName: 'Host hygiene audit probe',
          probeResult: probeRes,
          secrets,
        });
        if (earlyProbeFail) {
          return earlyProbeFail;
        }

        const parsed = parseHostHygieneAuditOutput(probeRes.stdout, nonce, secrets);
        const nonceFail = failClosedProbeResult({
          targetId: target.id,
          probeName: 'Host hygiene audit probe',
          probeResult: probeRes,
          nonceMatched: parsed.nonceMatched,
          secrets,
        });
        if (nonceFail) {
          return nonceFail;
        }

        const activeDomainsByUser = new Map<string, Set<string>>();
        const enumerationErrors: string[] = [];
        let catalogEnumerated = false;

        try {
          let usersToCheck: string[] = [];
          if (user) {
            usersToCheck = [user];
          } else {
            const usersRes = await executeCatalogRead({
              transport,
              target,
              commandName: 'v-list-users',
              args: ['json'],
            });
            const usersMap = usersRes.ok ? extractParsedRecord(usersRes, secrets) : undefined;
            if (usersRes.ok && usersMap) {
              usersToCheck = Object.keys(usersMap).filter((u) => validateArgValue('user', u).ok);
            } else {
              enumerationErrors.push(
                `v-list-users: ${redactText(usersRes.stderr.trim() || `exit ${usersRes.exitCode}`, secrets)}`,
              );
            }
          }

          if (usersToCheck.length > 0) {
            let anySuccess = false;
            for (const acct of usersToCheck.slice(0, 50)) {
              const webRes = await executeCatalogRead({
                transport,
                target,
                commandName: 'v-list-web-domains',
                args: [acct, 'json'],
              });
              const webMap = webRes.ok ? extractParsedRecord(webRes, secrets) : undefined;
              if (webRes.ok && webMap) {
                anySuccess = true;
                activeDomainsByUser.set(
                  acct,
                  new Set(Object.keys(webMap).map((d) => d.toLowerCase())),
                );
              }
            }
            catalogEnumerated = anySuccess || usersToCheck.length > 0;
          }
        } catch (err) {
          enumerationErrors.push(`catalog: ${redactError(err, secrets)}`);
        }

        const orphanWebDirs: DiskDirEntry[] = [];
        const orphanConfDirs: DiskDirEntry[] = [];
        if (catalogEnumerated) {
          for (const entry of parsed.webDirsOnDisk) {
            const known = activeDomainsByUser.get(entry.user);
            if (known && !known.has(entry.domain.toLowerCase())) {
              orphanWebDirs.push(entry);
            }
          }
          for (const entry of parsed.confDirsOnDisk) {
            const known = activeDomainsByUser.get(entry.user);
            if (known && !known.has(entry.domain.toLowerCase())) {
              orphanConfDirs.push(entry);
            }
          }
        }

        let score = 100;
        const warnings: string[] = [];
        const recommendations: string[] = [];

        if (!parsed.nonceMatched) {
          warnings.push('Hygiene probe marker nonce mismatch; output may be truncated.');
          score -= 10;
        }
        if (parsed.zombieProcesses.length > 0) {
          score -= Math.min(20, parsed.zombieProcesses.length * 5);
          warnings.push(`${parsed.zombieProcesses.length} zombie/defunct process(es) detected.`);
          recommendations.push('Inspect parent PPIDs of defunct processes and restart affected workers/daemons.');
        }
        if (orphanWebDirs.length > 0 || orphanConfDirs.length > 0) {
          score -= Math.min(20, (orphanWebDirs.length + orphanConfDirs.length) * 5);
          warnings.push(
            `Detected ${orphanWebDirs.length} orphan web dir(s) and ${orphanConfDirs.length} orphan conf dir(s) without active HestiaCP web domains.`,
          );
          recommendations.push('Verify orphan directories against backups before archiving or removing leftover tenant directories.');
        }
        const staleBackupCount = parsed.staleBackupTmp.filter((e) => e.ageHours >= 24).length;
        const staleSslCount = parsed.staleSslTmp.filter((e) => e.ageHours >= 168).length;
        if (staleBackupCount > 0 || staleSslCount > 0) {
          score -= Math.min(15, (staleBackupCount + staleSslCount) * 3);
          recommendations.push('Run hestia_host_hygiene_cleanup with stale_backup_tmp / stale_ssl_tmp (or hestia_clean_garbage) to reclaim stale staging folders.');
        }
        const totalStaleSessions =
          (parsed.stalePhpSessions.systemStale ?? 0) + parsed.stalePhpSessions.userStale;
        if (totalStaleSessions >= 500) {
          score -= 10;
          recommendations.push('Run hestia_host_hygiene_cleanup with stale_php_sessions to prune expired PHP session files (>24h).');
        }
        if (parsed.worldReadablePublicLogs.length > 0) {
          score -= Math.min(15, parsed.worldReadablePublicLogs.length * 5);
          warnings.push(`${parsed.worldReadablePublicLogs.length} world-readable *.log file(s) inside public_html.`);
          recommendations.push('Clamp permissions via hestia_host_hygiene_cleanup (clamp_public_logs) or relocate logs out of public_html.');
        }
        if (parsed.emptyWpDebugLogs.length > 0) {
          score -= 3;
          recommendations.push('Remove empty 0-byte wp-content/debug.log files via hestia_host_hygiene_cleanup (empty_wp_debug_logs).');
        }
        if (parsed.largeLogs.length > 0) {
          score -= Math.min(10, parsed.largeLogs.length * 3);
          recommendations.push('Verify logrotate policies or run hestia_host_maintenance_cleanup (journal vacuum).');
        }
        if (parsed.aptCacheMb !== null && parsed.aptCacheMb >= 500) {
          score -= 5;
          recommendations.push(`APT archive cache is ${parsed.aptCacheMb} MB; run hestia_host_maintenance_cleanup (apt_clean).`);
        }

        const hygieneScore = Math.max(0, Math.min(100, score));
        const grade: 'clean' | 'needs_attention' | 'dirty' =
          hygieneScore >= 85 ? 'clean' : hygieneScore >= 60 ? 'needs_attention' : 'dirty';

        const payload = {
          ok: true,
          targetId: target.id,
          transport: 'ssh' as const,
          execMode: parsed.execMode,
          detectedVersion,
          ...(versionDriftWarning ? { versionDriftWarning } : {}),
          hygieneScore,
          grade,
          zombieProcesses: parsed.zombieProcesses,
          orphanWebDirs,
          orphanConfDirs,
          staleBackupTmp: parsed.staleBackupTmp,
          staleSslTmp: parsed.staleSslTmp,
          stalePhpSessions: parsed.stalePhpSessions,
          largeLogs: parsed.largeLogs,
          emptyWpDebugLogs: parsed.emptyWpDebugLogs,
          worldReadablePublicLogs: parsed.worldReadablePublicLogs,
          aptCacheMb: parsed.aptCacheMb,
          hstBackupCount: parsed.hstBackupCount,
          warnings,
          recommendations,
          ...(enumerationErrors.length > 0 ? { enumerationErrors } : {}),
        };

        const lines = [
          ...(versionDriftWarning ? [`[VERSION DRIFT WARNING] ${versionDriftWarning}`] : []),
          `Host Hygiene Audit (${target.id}) | score=${hygieneScore}/100 | grade=${grade}`,
          `Zombies=${parsed.zombieProcesses.length} | OrphanWeb=${orphanWebDirs.length} | OrphanConf=${orphanConfDirs.length} | StaleBackupTmp=${staleBackupCount} | StaleSslTmp=${staleSslCount}`,
          `LargeLogs>=${effectiveMinLogMb}MB=${parsed.largeLogs.length} | EmptyWpDebug=${parsed.emptyWpDebugLogs.length} | WorldReadablePublicLogs=${parsed.worldReadablePublicLogs.length} | AptCacheMB=${parsed.aptCacheMb ?? 'n/a'}`,
          wrapUntrustedOutput('hygiene_audit', redactText(probeRes.stdout, secrets).trim() || '(no output)'),
        ];

        return {
          content: [{ type: 'text', text: lines.join('\n\n') }],
          structuredContent: payload,
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );
}

/**
 * Registers host hygiene mutation tools (quarantine & bounded cleanup), gated by policy.
 */
export function registerHostHygieneMutationTools(
  server: McpServer,
  registry: TargetRegistry,
  executor: HestiaExecutor,
  confirmationManager: ConfirmationManager = (
    executor as { readonly confirmations?: ConfirmationManager }
  ).confirmations ?? new ConfirmationManager(),
): void {
  const caps = registry.getEffectiveSurfaceCapabilities();

  if (caps.allowWrite) {
    server.registerTool(
      'hestia_quarantine_docroot_artifacts',
      {
        title: 'Quarantine Exposed Docroot Artifacts',
        description:
          'Safely move exposed top-level docroot backup/dump artifacts (wp-config.php.bak*, *.sql, *.bak, *.old, *.zip, *.tar.gz) from public_html into /home/<user>/private_backups/quarantine-<UTC>/ (chmod 0700/0600, never deleting data). Requires HESTIACP_ALLOW_WRITE=true and direct SSH mode.',
        inputSchema: z.object({
          user: z.string().min(1).max(64).describe('HestiaCP username.'),
          domain: z.string().min(1).max(255).describe('Hosted web domain.'),
          filenames: z
            .array(z.string().min(1).max(128))
            .max(20)
            .optional()
            .describe('Optional list of specific top-level basenames in public_html to quarantine (omit to scan safe artifact patterns).'),
          dryRun: z.boolean().optional().describe('Preview without moving files.'),
          targetId: targetIdField,
        }),
        annotations: HYGIENE_WRITE_ANNOTATIONS,
      },
      async ({ user, domain, filenames, dryRun, targetId }, ctx) => {
        const uCheck = ARG_VALIDATORS.user.safeParse(user);
        if (!uCheck.success || uCheck.data.includes('..') || uCheck.data.includes('/')) {
          return invalidArgsResult('Invalid HestiaCP username.');
        }
        const dCheck = validateArgValue('domain', domain);
        if (!dCheck.ok || dCheck.value.includes('*') || dCheck.value.includes('..') || dCheck.value.includes('/')) {
          return invalidArgsResult(dCheck.ok ? 'Wildcard or traversal domains are not allowed.' : dCheck.error);
        }
        if (filenames !== undefined) {
          if (filenames.length === 0) {
            return invalidArgsResult('filenames must not be an empty array; omit it to quarantine matching artifacts.');
          }
          for (const fname of filenames) {
            if (
              !QUARANTINE_BASENAME_REGEX.test(fname) ||
              fname.includes('..') ||
              fname.includes('/') ||
              fname.includes('\\')
            ) {
              return invalidArgsResult(`Invalid safe basename "${fname}" in filenames.`);
            }
          }
        }

        return executeHostMutationWithGates({
          server,
          registry,
          executor,
          confirmationManager,
          ctx,
          toolName: 'hestia_quarantine_docroot_artifacts',
          commandLabel: `host:hygiene:quarantine:${dCheck.value}`,
          risk: 'write',
          targetId,
          dryRun,
          canonicalArgs: [uCheck.data, dCheck.value, ...(filenames ?? [])],
          checkTargetUnsupported: (target) =>
            target.transport === 'ssh' && target.sshExecMode === 'sudo'
              ? {
                  reasonCode: 'SUDO_LITERAL_UNSUPPORTED',
                  reason:
                    'hestia_quarantine_docroot_artifacts moves tenant files into /home/<user>/private_backups/, which requires sshExecMode="direct" (sudo mode intentionally forbids generic mv/find wildcards).',
                }
              : undefined,
          buildRequest: (target) => ({
            kind: 'quarantine_docroot_artifacts',
            targetId: target.id,
            user: uCheck.data,
            domain: dCheck.value,
            ...(filenames !== undefined ? { filenames } : {}),
            timeoutMs: target.policy.timeoutMs,
            maxOutputBytes: target.policy.maxOutputBytes,
          }),
        });
      },
    );
  }

  if (caps.allowSystem) {
    server.registerTool(
      'hestia_host_hygiene_cleanup',
      {
        title: 'Run Bounded Host Hygiene Cleanup',
        description:
          'Safely clean stale backup/SSL tmp.* staging folders, expired PHP sessions (>24h), 0-byte wp-content/debug.log files, and world-readable *.log permissions in public_html. Requires HESTIACP_ALLOW_SYSTEM=true, human confirmation, and direct SSH mode (in sudo mode use hestia_clean_garbage if toolkit is installed).',
        inputSchema: z.object({
          actions: z
            .array(z.enum(HOST_HYGIENE_CLEANUP_ACTIONS))
            .min(1)
            .max(5)
            .describe('Bounded hygiene cleanup actions to execute.'),
          user: z
            .string()
            .min(1)
            .max(64)
            .optional()
            .describe('Optional HestiaCP username to scope cleanup to one tenant.'),
          dryRun: z.boolean().optional().describe('Preview without deleting or modifying files.'),
          confirm: z.boolean().optional().describe('Non-interactive 2-step confirmation flag.'),
          confirmationToken: z.string().min(1).max(256).optional().describe('Single-use HMAC token.'),
          targetId: targetIdField,
        }),
        annotations: HYGIENE_SYSTEM_ANNOTATIONS,
      },
      async ({ actions, user, dryRun, confirm, confirmationToken, targetId }, ctx) => {
        if (user !== undefined) {
          const uCheck = ARG_VALIDATORS.user.safeParse(user);
          if (!uCheck.success || uCheck.data.includes('..') || uCheck.data.includes('/')) {
            return invalidArgsResult('Invalid HestiaCP username.');
          }
        }
        const dedupedActions = [...new Set(actions)];
        return executeHostMutationWithGates({
          server,
          registry,
          executor,
          confirmationManager,
          ctx,
          toolName: 'hestia_host_hygiene_cleanup',
          commandLabel: `host:hygiene:cleanup:${dedupedActions.join(',')}`,
          risk: 'system',
          targetId,
          dryRun,
          confirm,
          confirmationToken,
          canonicalArgs: [...dedupedActions, ...(user ? [user] : [])],
          checkTargetUnsupported: (target) =>
            target.transport === 'ssh' && target.sshExecMode === 'sudo'
              ? {
                  reasonCode: 'SUDO_LITERAL_UNSUPPORTED',
                  reason:
                    'hestia_host_hygiene_cleanup removes stale staging files across /home and /backup, which requires sshExecMode="direct" (sudo mode intentionally forbids find -delete/rm wildcards; use hestia_clean_garbage for toolkit-enabled sudo hosts).',
                }
              : undefined,
          buildRequest: (target) => ({
            kind: 'hygiene_cleanup',
            targetId: target.id,
            actions: dedupedActions,
            ...(user ? { user } : {}),
            timeoutMs: target.policy.timeoutMs,
            maxOutputBytes: target.policy.maxOutputBytes,
          }),
        });
      },
    );
  }
}
