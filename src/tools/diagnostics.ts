import type { CallToolResult, McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import type { TargetConfig } from '../config/env.js';
import type { HestiaTransport } from '../transport/types.js';
import { getHestiaExitCode } from '../catalog/exit-codes.js';
import { TOOL_OUTPUT_SCHEMAS } from '../protocol/output-schemas.js';
import {
  hasActiveUserScope,
  isDomainAllowedByScope,
  isUserAllowedByScope,
} from '../security/policy.js';
import { redactError, redactText } from '../security/redact.js';
import { DIAGNOSTIC_LOG_IDS } from '../security/types.js';
import { validateArgValue } from '../security/validators.js';
import { EXT_PROBE_IDS, registerExtProbes } from '../transport/ssh/ext-probes.js';
import type { ExecutionResult } from '../transport/types.js';
import type { HestiaExecutor } from './executor.js';
import {
  BACKUP_ARCHIVE_INSPECT_TOOL_COUNT,
  registerBackupArchiveInspectTool,
} from './host/backup-archive-inspect.js';
import {
  BACKUP_FRESHNESS_TOOL_COUNT,
  registerBackupFreshnessTool,
} from './host/backup-freshness.js';
import { reportToolProgress } from './mcp-context.js';
import {
  executeCatalogRead,
  extractParsedRecord,
  FORBIDDEN_JSON_KEYS,
  parseMarkerSections,
  roundToLineBucket,
  runWithConcurrency,
  safeJsonParse,
  targetIdField,
  wrapUntrustedOutput,
} from './shared.js';

registerExtProbes();

export const DIAGNOSTIC_TOOL_COUNT =
  4 + BACKUP_FRESHNESS_TOOL_COUNT + BACKUP_ARCHIVE_INSPECT_TOOL_COUNT;

const DIAGNOSTIC_READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

const PHP_FPM_VERSION_REGEX = /^(?:7\.4|8\.[0-6])$/;
const STRIPPED_SSL_KEYS = new Set(['CRT', 'KEY', 'CA', 'PRIVATE_KEY', 'PRIV_KEY']);
const SSL_AUDIT_CONCURRENCY = 3;
const MS_PER_DAY = 86_400_000;

function parseHostResources(rawStdout: string, secrets: readonly string[]): {
  readonly uptime: string | null;
  readonly disk: Record<string, unknown> | null;
  readonly memory: Record<string, unknown> | null;
  readonly failedServices: readonly string[];
} {
  const sections = parseMarkerSections(rawStdout, /^---([A-Z_]+)---$/);

  const uptimeLines = (sections['UPTIME'] ?? [])
    .map((line) => redactText(line.trim(), secrets))
    .filter((line) => line.length > 0);
  const uptime = uptimeLines.length > 0 ? uptimeLines.join(' ') : null;

  const diskLines = (sections['DISK'] ?? [])
    .map((line) => redactText(line.trim(), secrets))
    .filter((line) => line.length > 0);
  let disk: Record<string, unknown> | null = null;
  if (diskLines.length > 0) {
    const dataLine = diskLines.find((line) => !/^Filesystem\b/i.test(line)) ?? diskLines[0]!;
    const parts = dataLine.split(/\s+/);
    if (parts.length >= 6) {
      disk = {
        filesystem: parts[0],
        size: parts[1],
        used: parts[2],
        available: parts[3],
        usePercent: parts[4],
        mount: parts[5],
        raw: dataLine,
      };
    } else {
      disk = { raw: dataLine };
    }
  }

  const memLines = (sections['MEMORY'] ?? [])
    .map((line) => redactText(line.trim(), secrets))
    .filter((line) => line.length > 0);
  let memory: Record<string, unknown> | null = null;
  if (memLines.length > 0) {
    const memRow = memLines.find((line) => /^Mem:/i.test(line));
    const swapRow = memLines.find((line) => /^Swap:/i.test(line));
    const parsed: Record<string, unknown> = { raw: memLines.join('\n') };
    if (memRow) {
      const cols = memRow.split(/\s+/);
      const total = Number(cols[1]);
      const used = Number(cols[2]);
      const free = Number(cols[3]);
      const available = Number(cols[6]);
      if (Number.isFinite(total)) parsed['totalMb'] = total;
      if (Number.isFinite(used)) parsed['usedMb'] = used;
      if (Number.isFinite(free)) parsed['freeMb'] = free;
      if (Number.isFinite(available)) parsed['availableMb'] = available;
    }
    if (swapRow) {
      const cols = swapRow.split(/\s+/);
      const swapTotal = Number(cols[1]);
      const swapUsed = Number(cols[2]);
      if (Number.isFinite(swapTotal)) parsed['swapTotalMb'] = swapTotal;
      if (Number.isFinite(swapUsed)) parsed['swapUsedMb'] = swapUsed;
    }
    memory = parsed;
  }

  const failedServices = (sections['FAILED_UNITS'] ?? [])
    .map((line) => redactText(line.trim(), secrets))
    .filter((line) => line.length > 0)
    .map((line) => line.split(/\s+/)[0] ?? line);

  return { uptime, disk, memory, failedServices };
}

type SslExpiryStatus = 'expired' | 'expiring_soon' | 'valid' | 'unknown';

interface SslAuditEntry {
  readonly user: string;
  readonly domain: string;
  readonly kind: 'web' | 'mail';
  readonly subject: string | null;
  readonly issuer: string | null;
  readonly aliases?: string;
  readonly notBefore: string | null;
  readonly notAfter: string | null;
  readonly daysRemaining: number | null;
  readonly status: SslExpiryStatus;
  readonly error?: string;
}

function parseSslExpiry(
  notAfterRaw: string | null,
  warnDays: number,
  nowMs: number,
): {
  readonly daysRemaining: number | null;
  readonly status: SslExpiryStatus;
  readonly sortKey: number;
} {
  if (!notAfterRaw || notAfterRaw.trim().length === 0) {
    return {
      daysRemaining: null,
      status: 'unknown',
      sortKey: Number.POSITIVE_INFINITY,
    };
  }
  const normalized = notAfterRaw.trim().replace(/\s+/g, ' ');
  const parsedMs = Date.parse(normalized);
  if (!Number.isFinite(parsedMs)) {
    return {
      daysRemaining: null,
      status: 'unknown',
      sortKey: Number.POSITIVE_INFINITY,
    };
  }

  const diffMs = parsedMs - nowMs;
  const daysRemaining = Math.floor(diffMs / MS_PER_DAY);
  if (diffMs <= 0) {
    return { daysRemaining, status: 'expired', sortKey: parsedMs };
  }
  if (diffMs <= warnDays * MS_PER_DAY) {
    return { daysRemaining, status: 'expiring_soon', sortKey: parsedMs };
  }
  return { daysRemaining, status: 'valid', sortKey: parsedMs };
}

function stripSensitiveSslFields(
  record: Record<string, unknown>,
  secrets: readonly string[],
): Record<string, string> {
  const safe: Record<string, string> = {};
  for (const [key, value] of Object.entries(record)) {
    const upper = key.toUpperCase();
    if (
      STRIPPED_SSL_KEYS.has(upper) ||
      upper.includes('PRIVATE') ||
      upper.endsWith('_KEY')
    ) {
      continue;
    }
    if (typeof value === 'string') {
      safe[key] = redactText(value, secrets);
    } else if (value !== null && value !== undefined) {
      safe[key] = redactText(String(value), secrets);
    }
  }
  return safe;
}

/**
 * Enforces allowedDomains and domain-owner user scope fail-closed before reading domain logs.
 */
export async function enforceDomainLogScope(options: {
  readonly target: TargetConfig;
  readonly transport: HestiaTransport;
  readonly domain: string;
  readonly logContextLabel: string;
  readonly logId?: string;
}): Promise<CallToolResult | undefined> {
  const { target, transport, domain, logContextLabel, logId } = options;

  if (
    target.policy.allowedDomains !== undefined &&
    !isDomainAllowedByScope(domain, target.policy.allowedDomains)
  ) {
    const reason = `Domain "${domain}" is outside allowedDomains scope on target "${target.id}".`;
    return {
      content: [{ type: 'text', text: reason }],
      structuredContent: {
        ok: false,
        targetId: target.id,
        ...(logId !== undefined ? { logId } : {}),
        domain,
        reasonCode: 'SCOPE_DENIED',
        reason,
      },
      isError: true,
    };
  }

  if (
    transport.kind === 'ssh' &&
    hasActiveUserScope(target.policy) &&
    (target.policy.allowedUsers !== undefined || target.policy.deniedUsers !== undefined)
  ) {
    let resolvedOwner: string | undefined;
    try {
      const ownerRes = await executeCatalogRead({
        transport,
        target,
        commandName: 'v-search-domain-owner',
        args: [domain, 'web'],
      });
      const candidateOwner = ownerRes.stdout.trim().split(/\s+/)[0] ?? '';
      const ownerCheck = validateArgValue('user', candidateOwner);
      if (ownerRes.ok && ownerCheck.ok) {
        resolvedOwner = ownerCheck.value;
      }
    } catch {
      resolvedOwner = undefined;
    }

    if (!resolvedOwner) {
      const reason = `Unable to verify owner of domain "${domain}" for ${logContextLabel} against user scope on target "${target.id}".`;
      return {
        content: [{ type: 'text', text: reason }],
        structuredContent: {
          ok: false,
          targetId: target.id,
          ...(logId !== undefined ? { logId } : {}),
          domain,
          reasonCode: 'SCOPE_DENIED',
          reason,
        },
        isError: true,
      };
    }

    const userAllowed = isUserAllowedByScope(target.policy, resolvedOwner, false);
    if (!userAllowed.ok) {
      return {
        content: [{ type: 'text', text: userAllowed.reason }],
        structuredContent: {
          ok: false,
          targetId: target.id,
          ...(logId !== undefined ? { logId } : {}),
          domain,
          reasonCode: 'SCOPE_DENIED',
          reason: userAllowed.reason,
        },
        isError: true,
      };
    }
  }

  return undefined;
}

/**
 * Registers read-only SSH/API diagnostic tools for log tailing, Exim queue inspection,
 * host health snapshots, and SSL expiry auditing.
 */
export function registerDiagnosticTools(
  server: McpServer,
  executor: HestiaExecutor,
): void {
  server.registerTool(
    'hestia_tail_log',
    {
      title: 'Tail Allowlisted Server Log',
      description:
        'Read the trailing lines (1-500, rounded up to sudoers-safe buckets 50/100/200/500) of an allowlisted service or domain log (over SSH, or domain-access/domain-error via REST API) with byte capping and secret redaction.',
      inputSchema: z.object({
        logId: z.enum(DIAGNOSTIC_LOG_IDS).describe('Allowlisted log identifier.'),
        lines: z
          .number()
          .int()
          .min(1)
          .max(500)
          .optional()
          .describe('Number of trailing lines to fetch (1-500, default 50; bucketed to 50/100/200/500).'),
        domain: z
          .string()
          .max(255)
          .optional()
          .describe('Domain name (required when logId is "domain-error" or "domain-access").'),
        phpVersion: z
          .string()
          .max(16)
          .optional()
          .describe('Optional PHP-FPM version (7.4 or 8.0-8.6) when logId is "php-fpm".'),
        targetId: targetIdField,
      }),
      annotations: DIAGNOSTIC_READ_ANNOTATIONS,
    },
    async ({ logId, lines, domain, phpVersion, targetId }) => {
      const effectiveLines = lines ?? 50;
      const linesBucket = roundToLineBucket(effectiveLines);

      let validatedDomain: string | undefined;
      if (logId === 'domain-error' || logId === 'domain-access') {
        const domainCheck = validateArgValue('domain', domain ?? '');
        if (!domainCheck.ok || domainCheck.value.startsWith('*.')) {
          const msg = domainCheck.ok
            ? `Wildcard domains are not allowed for ${logId} log inspection.`
            : `Invalid domain: ${domainCheck.error}`;
          return {
            content: [{ type: 'text', text: msg }],
            structuredContent: { ok: false, reasonCode: 'INVALID_ARGUMENTS', reason: msg },
            isError: true,
          };
        }
        validatedDomain = domainCheck.value;
      }

      if (phpVersion !== undefined && logId === 'php-fpm') {
        if (!PHP_FPM_VERSION_REGEX.test(phpVersion)) {
          const msg = `Invalid phpVersion "${phpVersion}". Expected 7.4 or 8.0-8.6.`;
          return {
            content: [{ type: 'text', text: msg }],
            structuredContent: { ok: false, reasonCode: 'INVALID_ARGUMENTS', reason: msg },
            isError: true,
          };
        }
      }

      const resolved = await executor.resolveTargetTransport(targetId, 'hestia_tail_log');
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      const supportsApiDomainLog =
        (logId === 'domain-access' || logId === 'domain-error') &&
        Boolean(transport.readDiagnosticLog);
      if ((transport.kind !== 'ssh' && !supportsApiDomainLog) || !transport.readDiagnosticLog) {
        const reason =
          'Reading server log files requires an SSH target transport (REST API transport supports domain-access and domain-error logs only).';
        return {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            logId,
            reasonCode: 'SSH_TRANSPORT_REQUIRED',
            reason,
          },
          isError: true,
        };
      }

      if (validatedDomain !== undefined) {
        const domainScopeDenied = await enforceDomainLogScope({
          target,
          transport,
          domain: validatedDomain,
          logContextLabel: `${logId} log inspection`,
          logId,
        });
        if (domainScopeDenied) {
          return domainScopeDenied;
        }
      }

      try {
        const cappedBytes = Math.min(target.policy.maxOutputBytes, 131_072);
        const result = await transport.readDiagnosticLog({
          targetId: target.id,
          logId,
          lines: linesBucket,
          ...(validatedDomain !== undefined ? { domain: validatedDomain } : {}),
          ...(phpVersion !== undefined && logId === 'php-fpm' ? { phpVersion } : {}),
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: cappedBytes,
        });

        const failedEmptyWithStderr =
          result.ok && result.stdout.trim().length === 0 && result.stderr.trim().length > 0;
        const normalizedResult: ExecutionResult = failedEmptyWithStderr
          ? {
              ...result,
              ok: false,
              exitCode: 1,
              exitCodeInfo: getHestiaExitCode(1),
            }
          : result;

        const formatted = executor.formatExternalResult({
          result: normalizedResult,
          secrets,
          maxOutputBytes: cappedBytes,
          detectedVersion,
          versionDriftWarning,
          supportsJson: false,
        });

        return {
          ...formatted,
          structuredContent: {
            ...(formatted.structuredContent ?? {}),
            logId,
            lines: effectiveLines,
            linesBucket,
            ...(validatedDomain ? { domain: validatedDomain } : {}),
          },
        };
      } catch (error) {
        const reason = redactError(error, secrets);
        const reasonCode =
          (error as { readonly reasonCode?: unknown } | null)?.reasonCode === 'SCOPE_DENIED' ||
          reason.startsWith('SCOPE_DENIED:')
            ? 'SCOPE_DENIED'
            : 'TRANSPORT_ERROR';
        return {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            logId,
            reasonCode,
            reason,
          },
          isError: true,
        };
      }
    },
  );

  server.registerTool(
    'hestia_exim_queue_status',
    {
      title: 'Inspect Exim Mail Queue Status',
      description:
        'Check Exim mail queue message count (exim -bpc) and bounded queue summary (exim -bp | head -n 50) over SSH.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      annotations: DIAGNOSTIC_READ_ANNOTATIONS,
    },
    async ({ targetId }) => {
      const resolved = await executor.resolveTargetTransport(
        targetId,
        'hestia_exim_queue_status',
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.runStaticHealthCheck) {
        const reason =
          'Inspecting the Exim mail queue requires an SSH target transport (REST API transport does not expose Exim queue state).';
        return {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            reasonCode: 'SSH_TRANSPORT_REQUIRED',
            reason,
          },
          isError: true,
        };
      }

      try {
        const profile = transport.getPlatformProfile
          ? await transport.getPlatformProfile(target.policy.timeoutMs).catch(() => undefined)
          : undefined;

        if (profile?.hestiaStack.mail === 'postfix' && transport.executeRegisteredProbe) {
          const pqRes = await transport.executeRegisteredProbe({
            targetId: target.id,
            probeId: EXT_PROBE_IDS.postfixQueue,
            timeoutMs: target.policy.timeoutMs,
            maxOutputBytes: Math.min(target.policy.maxOutputBytes, 65_536),
          });
          const redactedSummary = redactText(pqRes.stdout, secrets).trim();
          const summaryStderr = redactText(pqRes.stderr, secrets).trim();

          let queueCount: number | null = null;
          if (/Mail queue is empty/i.test(redactedSummary)) {
            queueCount = 0;
          } else {
            const footerMatch = redactedSummary.match(
              /--\s+\d+\s+[KMGT]?bytes\s+in\s+(\d+)\s+Requests?\./i,
            );
            if (footerMatch?.[1]) {
              queueCount = Number.parseInt(footerMatch[1], 10);
            }
          }

          const ok = pqRes.ok && queueCount !== null;
          const textLines: string[] = [];
          if (versionDriftWarning) {
            textLines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
          }
          textLines.push(
            `Postfix Queue Status (${target.id}): ${queueCount !== null ? `${queueCount} queued message(s)` : 'count unavailable'}`,
          );
          if (redactedSummary.length > 0) {
            textLines.push(wrapUntrustedOutput('postfix_queue_summary', redactedSummary));
          } else if (ok && queueCount === 0) {
            textLines.push('Queue is empty.');
          }
          if (summaryStderr.length > 0) {
            textLines.push(wrapUntrustedOutput('postfix_queue_summary:stderr', summaryStderr));
          }

          return {
            content: [{ type: 'text', text: textLines.join('\n\n') }],
            structuredContent: {
              ok,
              targetId: target.id,
              transport: 'ssh',
              mailSystem: 'postfix',
              queueCount,
              summary: redactedSummary,
              truncated: pqRes.truncated,
              detectedVersion,
              ...(versionDriftWarning ? { versionDriftWarning } : {}),
              ...(summaryStderr.length > 0 ? { summaryStderr } : {}),
            },
            ...(ok ? {} : { isError: true }),
          };
        }

        const countCheck = await transport.runStaticHealthCheck({
          targetId: target.id,
          checkId: 'exim_queue_count',
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: 4096,
        });
        const summaryCheck = await transport.runStaticHealthCheck({
          targetId: target.id,
          checkId: 'exim_queue_summary',
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: Math.min(target.policy.maxOutputBytes, 65_536),
        });

        const rawCount = countCheck.stdout.trim();
        const queueCount =
          countCheck.ok && /^[0-9]+$/.test(rawCount)
            ? Number.parseInt(rawCount, 10)
            : null;
        const redactedSummary = redactText(summaryCheck.stdout, secrets).trim();
        const countStderr = redactText(countCheck.stderr, secrets).trim();
        const summaryStderr = redactText(summaryCheck.stderr, secrets).trim();

        const ok = countCheck.ok && queueCount !== null;
        const textLines: string[] = [];
        if (versionDriftWarning) {
          textLines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        textLines.push(
          `Exim Queue Status (${target.id}): ${queueCount !== null ? `${queueCount} queued message(s)` : 'count unavailable'}`,
        );
        if (redactedSummary.length > 0) {
          textLines.push(wrapUntrustedOutput('exim_queue_summary', redactedSummary));
        } else if (ok && queueCount === 0) {
          textLines.push('Queue is empty.');
        }
        if (countStderr.length > 0) {
          textLines.push(wrapUntrustedOutput('exim_queue_count:stderr', countStderr));
        }
        if (summaryStderr.length > 0) {
          textLines.push(wrapUntrustedOutput('exim_queue_summary:stderr', summaryStderr));
        }

        const result: CallToolResult = {
          content: [{ type: 'text', text: textLines.join('\n\n') }],
          structuredContent: {
            ok,
            targetId: target.id,
            transport: 'ssh',
            queueCount,
            summary: redactedSummary,
            truncated: summaryCheck.truncated,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
            ...(countStderr.length > 0 ? { countStderr } : {}),
            ...(summaryStderr.length > 0 ? { summaryStderr } : {}),
          },
          ...(ok ? {} : { isError: true }),
        };
        return result;
      } catch (error) {
        const reason = redactError(error, secrets);
        return {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            reasonCode: 'TRANSPORT_ERROR',
            reason,
          },
          isError: true,
        };
      }
    },
  );

  server.registerTool(
    'hestia_health_snapshot',
    {
      title: 'Server Health Snapshot',
      description:
        'Aggregate host resource metrics (uptime, disk, memory, failed systemd units over SSH), HestiaCP service states, and active firewall ban count into a single structured snapshot.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_health_snapshot,
      annotations: DIAGNOSTIC_READ_ANNOTATIONS,
    },
    async ({ targetId }) => {
      const resolved = await executor.resolveTargetTransport(targetId, 'hestia_health_snapshot');
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      const partialErrors: Array<{ readonly source: string; readonly error: string }> = [];

      let uptime: string | null = null;
      let disk: Record<string, unknown> | null = null;
      let memory: Record<string, unknown> | null = null;
      let failedServices: readonly string[] = [];
      let hostDetails: Record<string, unknown>;
      let hostOk = false;

      if (transport.kind === 'ssh' && transport.runStaticHealthCheck) {
        try {
          const res = await transport.runStaticHealthCheck({
            targetId: target.id,
            checkId: 'host_resources',
            timeoutMs: target.policy.timeoutMs,
            maxOutputBytes: 65_536,
          });
          if (res.ok) {
            const parsed = parseHostResources(res.stdout, secrets);
            uptime = parsed.uptime;
            disk = parsed.disk;
            memory = parsed.memory;
            failedServices = parsed.failedServices;
            hostOk = true;
            hostDetails = {
              available: true,
              uptime,
              disk,
              memory,
              failedServices,
            };
          } else {
            const errMsg = redactText(res.stderr.trim() || res.summary, secrets);
            partialErrors.push({ source: 'host_resources', error: errMsg });
            hostDetails = { available: false, error: errMsg };
          }
        } catch (error) {
          const errMsg = redactError(error, secrets);
          partialErrors.push({ source: 'host_resources', error: errMsg });
          hostDetails = { available: false, error: errMsg };
        }
      } else {
        hostDetails = {
          available: false,
          unavailable: 'SSH transport required',
        };
      }

      let servicesSummary: Record<string, unknown> | null = null;
      let servicesOk = false;
      try {
        const servicesRes = await executeCatalogRead({
          transport,
          target,
          commandName: 'v-list-sys-services',
          args: ['json'],
        });
        const servicesMap = servicesRes.ok
          ? extractParsedRecord(servicesRes, secrets)
          : undefined;
        if (servicesRes.ok && servicesMap) {
          servicesOk = true;
          const entries = Object.entries(servicesMap);
          const stoppedServices: string[] = [];
          let running = 0;
          for (const [svcName, svcData] of entries) {
            const state =
              svcData !== null && typeof svcData === 'object'
                ? String((svcData as Record<string, unknown>)['STATE'] ?? '').toLowerCase()
                : '';
            if (state === 'running') {
              running += 1;
            } else {
              stoppedServices.push(svcName);
            }
          }
          servicesSummary = {
            total: entries.length,
            running,
            stopped: entries.length - running,
            stoppedServices,
            services: servicesMap,
          };
        } else {
          const errMsg = redactText(
            servicesRes.stderr.trim() ||
              `v-list-sys-services exited ${servicesRes.exitCode}`,
            secrets,
          );
          partialErrors.push({ source: 'v-list-sys-services', error: errMsg });
          servicesSummary = { error: errMsg };
        }
      } catch (error) {
        const errMsg = redactError(error, secrets);
        partialErrors.push({ source: 'v-list-sys-services', error: errMsg });
        servicesSummary = { error: errMsg };
      }

      let activeBansCount: number | null = null;
      let bansOk = false;
      try {
        const bansRes = await executeCatalogRead({
          transport,
          target,
          commandName: 'v-list-firewall-ban',
          args: ['json'],
        });
        if (bansRes.ok) {
          const rawParsed =
            bansRes.parsedJson !== undefined
              ? bansRes.parsedJson
              : safeJsonParse(bansRes.stdout);
          if (Array.isArray(rawParsed)) {
            activeBansCount = rawParsed.length;
            bansOk = true;
          } else if (rawParsed !== null && typeof rawParsed === 'object') {
            activeBansCount = Object.keys(rawParsed as Record<string, unknown>).filter(
              (k) => k.trim().length > 0 && !FORBIDDEN_JSON_KEYS.has(k),
            ).length;
            bansOk = true;
          } else if (bansRes.stdout.trim().length === 0) {
            activeBansCount = 0;
            bansOk = true;
          } else {
            partialErrors.push({
              source: 'v-list-firewall-ban',
              error: 'Unable to parse firewall ban JSON output.',
            });
          }
        } else {
          const errMsg = redactText(
            bansRes.stderr.trim() || `v-list-firewall-ban exited ${bansRes.exitCode}`,
            secrets,
          );
          partialErrors.push({ source: 'v-list-firewall-ban', error: errMsg });
        }
      } catch (error) {
        partialErrors.push({
          source: 'v-list-firewall-ban',
          error: redactError(error, secrets),
        });
      }

      const overallOk = hostOk || servicesOk || bansOk;
      const lines: string[] = [];
      if (versionDriftWarning) {
        lines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
      }
      lines.push(`Health Snapshot (${target.id}, transport=${transport.kind}):`);
      if (uptime) {
        lines.push(`- Uptime: ${uptime}`);
      } else if (hostDetails['unavailable']) {
        lines.push(`- Host Resources: unavailable (${String(hostDetails['unavailable'])})`);
      }
      if (disk && typeof disk['usePercent'] === 'string') {
        lines.push(
          `- Root Disk (/): ${String(disk['used'])} / ${String(disk['size'])} (${String(disk['usePercent'])}, avail ${String(disk['available'])})`,
        );
      }
      if (memory && typeof memory['totalMb'] === 'number') {
        lines.push(
          `- Memory (MB): used=${String(memory['usedMb'])}, free=${String(memory['freeMb'])}, available=${String(memory['availableMb'])}, total=${String(memory['totalMb'])}`,
        );
      }
      if (hostOk) {
        lines.push(
          `- Failed systemd units: ${failedServices.length === 0 ? 'none' : failedServices.join(', ')}`,
        );
      }
      if (servicesOk && servicesSummary) {
        lines.push(
          `- Hestia Services: ${String(servicesSummary['running'])}/${String(servicesSummary['total'])} running` +
            ((servicesSummary['stoppedServices'] as string[]).length > 0
              ? ` (stopped: ${(servicesSummary['stoppedServices'] as string[]).join(', ')})`
              : ''),
        );
      }
      lines.push(
        `- Active Firewall Bans: ${activeBansCount !== null ? String(activeBansCount) : 'unavailable'}`,
      );
      if (partialErrors.length > 0) {
        lines.push(
          `- Partial Errors: ${partialErrors.map((e) => `${e.source}: ${e.error}`).join('; ')}`,
        );
      }

      return {
        content: [{ type: 'text', text: lines.join('\n') }],
        structuredContent: {
          ok: overallOk,
          targetId: target.id,
          transport: transport.kind,
          detectedVersion,
          ...(versionDriftWarning ? { versionDriftWarning } : {}),
          uptime,
          disk,
          memory,
          failedServices,
          servicesSummary,
          activeBansCount,
          hostDetails,
          ...(partialErrors.length > 0 ? { partialErrors } : {}),
        },
        ...(overallOk ? {} : { isError: true }),
      };
    },
  );

  server.registerTool(
    'hestia_ssl_expiry_audit',
    {
      title: 'Audit Web & Mail SSL Certificate Expiry',
      description:
        'Audit SSL-enabled web and mail domains across one or all HestiaCP users (API or SSH), stripping private keys and certificates and sorting soonest-expiring domains first.',
      inputSchema: z.object({
        user: z
          .string()
          .max(64)
          .optional()
          .describe('Optional HestiaCP username to scope the audit to one user.'),
        warnDays: z
          .number()
          .int()
          .min(1)
          .max(90)
          .optional()
          .describe('Threshold in days to flag certificates as expiring_soon (1-90, default 14).'),
        includeMail: z
          .boolean()
          .optional()
          .describe('Include SSL-enabled mail domains in addition to web domains (default true).'),
        maxDomains: z
          .number()
          .int()
          .min(1)
          .max(100)
          .optional()
          .describe('Maximum number of SSL-enabled domains to inspect (1-100, default 50).'),
        targetId: targetIdField,
      }),
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_ssl_expiry_audit,
      annotations: DIAGNOSTIC_READ_ANNOTATIONS,
    },
    async ({ user, warnDays, includeMail, maxDomains, targetId }, ctx) => {
      let scopedUser: string | undefined;
      if (user !== undefined) {
        const userCheck = validateArgValue('user', user);
        if (!userCheck.ok) {
          return {
            content: [{ type: 'text', text: userCheck.error }],
            structuredContent: {
              ok: false,
              reasonCode: 'INVALID_ARGUMENTS',
              reason: userCheck.error,
            },
            isError: true,
          };
        }
        scopedUser = userCheck.value;
      }

      const effectiveWarnDays = warnDays ?? 14;
      const effectiveIncludeMail = includeMail ?? true;
      const effectiveMaxDomains = maxDomains ?? 50;

      const resolved = await executor.resolveTargetTransport(targetId, 'hestia_ssl_expiry_audit');
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      const errors: string[] = [];

      let targetUsers: string[];
      if (scopedUser) {
        const userScope = isUserAllowedByScope(target.policy, scopedUser, false);
        if (!userScope.ok) {
          return {
            content: [{ type: 'text', text: userScope.reason }],
            structuredContent: {
              ok: false,
              targetId: target.id,
              reasonCode: 'SCOPE_DENIED',
              reason: userScope.reason,
            },
            isError: true,
          };
        }
        targetUsers = [scopedUser];
      } else {
        try {
          const usersRes = await executeCatalogRead({
            transport,
            target,
            commandName: 'v-list-users',
            args: ['json'],
          });
          const usersMap = usersRes.ok ? extractParsedRecord(usersRes, secrets) : undefined;
          if (!usersRes.ok || !usersMap) {
            const msg = redactText(
              usersRes.stderr.trim() || `v-list-users exited ${usersRes.exitCode}`,
              secrets,
            );
            return {
              content: [{ type: 'text', text: msg }],
              structuredContent: {
                ok: false,
                targetId: target.id,
                reasonCode: 'TRANSPORT_ERROR',
                reason: msg,
              },
              isError: true,
            };
          }
          targetUsers = Object.keys(usersMap).filter(
            (name) =>
              validateArgValue('user', name).ok &&
              isUserAllowedByScope(target.policy, name, false).ok,
          );
        } catch (error) {
          const msg = redactError(error, secrets);
          return {
            content: [{ type: 'text', text: msg }],
            structuredContent: {
              ok: false,
              targetId: target.id,
              reasonCode: 'TRANSPORT_ERROR',
              reason: msg,
            },
            isError: true,
          };
        }
      }

      interface DomainTarget {
        readonly user: string;
        readonly domain: string;
        readonly kind: 'web' | 'mail';
      }

      const isDomainInScope = (domainName: string): boolean =>
        target.policy.allowedDomains === undefined ||
        isDomainAllowedByScope(domainName, target.policy.allowedDomains);

      let totalFoundCandidates = 0;
      const perAccountResults = await runWithConcurrency(
        targetUsers,
        SSL_AUDIT_CONCURRENCY,
        async (
          account,
        ): Promise<{ readonly items: DomainTarget[]; readonly errs: string[] }> => {
          if (totalFoundCandidates > effectiveMaxDomains) {
            return { items: [], errs: [] };
          }

          const items: DomainTarget[] = [];
          const errs: string[] = [];

          try {
            const webRes = await executeCatalogRead({
              transport,
              target,
              commandName: 'v-list-web-domains',
              args: [account, 'json'],
            });
            const webMap = webRes.ok ? extractParsedRecord(webRes, secrets) : undefined;
            if (webMap) {
              for (const [domainName, rawEntry] of Object.entries(webMap)) {
                const entry =
                  rawEntry !== null && typeof rawEntry === 'object'
                    ? (rawEntry as Record<string, unknown>)
                    : undefined;
                if (
                  String(entry?.['SSL'] ?? '').toLowerCase() === 'yes' &&
                  validateArgValue('domain', domainName).ok &&
                  isDomainInScope(domainName)
                ) {
                  items.push({ user: account, domain: domainName, kind: 'web' });
                  totalFoundCandidates += 1;
                }
              }
            } else if (!webRes.ok) {
              errs.push(
                `web-domains(${account}): ${redactText(webRes.stderr.trim() || `exit ${webRes.exitCode}`, secrets)}`,
              );
            }
          } catch (error) {
            errs.push(`web-domains(${account}): ${redactError(error, secrets)}`);
          }

          if (effectiveIncludeMail && totalFoundCandidates <= effectiveMaxDomains) {
            try {
              const mailRes = await executeCatalogRead({
                transport,
                target,
                commandName: 'v-list-mail-domains',
                args: [account, 'json'],
              });
              const mailMap = mailRes.ok ? extractParsedRecord(mailRes, secrets) : undefined;
              if (mailMap) {
                for (const [domainName, rawEntry] of Object.entries(mailMap)) {
                  const entry =
                    rawEntry !== null && typeof rawEntry === 'object'
                      ? (rawEntry as Record<string, unknown>)
                      : undefined;
                  if (
                    String(entry?.['SSL'] ?? '').toLowerCase() === 'yes' &&
                    validateArgValue('domain', domainName).ok &&
                    isDomainInScope(domainName)
                  ) {
                    items.push({ user: account, domain: domainName, kind: 'mail' });
                    totalFoundCandidates += 1;
                  }
                }
              } else if (!mailRes.ok) {
                errs.push(
                  `mail-domains(${account}): ${redactText(mailRes.stderr.trim() || `exit ${mailRes.exitCode}`, secrets)}`,
                );
              }
            } catch (error) {
              errs.push(`mail-domains(${account}): ${redactError(error, secrets)}`);
            }
          }

          return { items, errs };
        },
      );

      const candidates: DomainTarget[] = [];
      for (const accountResult of perAccountResults) {
        candidates.push(...accountResult.items);
        errors.push(...accountResult.errs);
      }

      const truncatedByLimit = candidates.length > effectiveMaxDomains;
      const toInspect = candidates.slice(0, effectiveMaxDomains);
      const nowMs = Date.now();
      const totalToInspect = toInspect.length;
      let inspectedDone = 0;

      if (totalToInspect > 0) {
        await reportToolProgress(
          ctx,
          0,
          totalToInspect,
          `Inspecting ${totalToInspect} SSL certificate(s)`,
          secrets,
        );
      }

      const inspectedWithSort = await runWithConcurrency(
        toInspect,
        SSL_AUDIT_CONCURRENCY,
        async (item): Promise<{ readonly entry: SslAuditEntry; readonly sortKey: number }> => {
          const commandName =
            item.kind === 'web' ? 'v-list-web-domain-ssl' : 'v-list-mail-domain-ssl';
          try {
            const sslRes = await executeCatalogRead({
              transport,
              target,
              commandName,
              args: [item.user, item.domain, 'json'],
            });
            const sslMap = sslRes.ok ? extractParsedRecord(sslRes, secrets) : undefined;
            if (!sslRes.ok || !sslMap) {
              const errMsg = redactText(
                sslRes.stderr.trim() || `${commandName} exited ${sslRes.exitCode}`,
                secrets,
              );
              return {
                entry: {
                  user: item.user,
                  domain: item.domain,
                  kind: item.kind,
                  subject: null,
                  issuer: null,
                  notBefore: null,
                  notAfter: null,
                  daysRemaining: null,
                  status: 'unknown',
                  error: errMsg,
                },
                sortKey: Number.POSITIVE_INFINITY,
              };
            }

            const rawDomainObj =
              sslMap[item.domain] ??
              Object.values(sslMap).find(
                (val) => val !== null && typeof val === 'object' && !Array.isArray(val),
              );

            if (!rawDomainObj || typeof rawDomainObj !== 'object' || Array.isArray(rawDomainObj)) {
              return {
                entry: {
                  user: item.user,
                  domain: item.domain,
                  kind: item.kind,
                  subject: null,
                  issuer: null,
                  notBefore: null,
                  notAfter: null,
                  daysRemaining: null,
                  status: 'unknown',
                },
                sortKey: Number.POSITIVE_INFINITY,
              };
            }

            const safeFields = stripSensitiveSslFields(
              rawDomainObj as Record<string, unknown>,
              secrets,
            );
            const subject = safeFields['SUBJECT'] || null;
            const issuer = safeFields['ISSUER'] || null;
            const aliases = safeFields['ALIASES'] || undefined;
            const notBefore = safeFields['NOT_BEFORE'] || null;
            const notAfter = safeFields['NOT_AFTER'] || null;
            const expiry = parseSslExpiry(notAfter, effectiveWarnDays, nowMs);

            return {
              entry: {
                user: item.user,
                domain: item.domain,
                kind: item.kind,
                subject,
                issuer,
                ...(aliases ? { aliases } : {}),
                notBefore,
                notAfter,
                daysRemaining: expiry.daysRemaining,
                status: expiry.status,
              },
              sortKey: expiry.sortKey,
            };
          } catch (error) {
            return {
              entry: {
                user: item.user,
                domain: item.domain,
                kind: item.kind,
                subject: null,
                issuer: null,
                notBefore: null,
                notAfter: null,
                daysRemaining: null,
                status: 'unknown',
                error: redactError(error, secrets),
              },
              sortKey: Number.POSITIVE_INFINITY,
            };
          } finally {
            inspectedDone += 1;
            await reportToolProgress(
              ctx,
              inspectedDone,
              totalToInspect,
              `Inspected ${inspectedDone}/${totalToInspect} SSL certificate(s)`,
              secrets,
            );
          }
        },
      );

      if (totalToInspect === 0) {
        await reportToolProgress(ctx, 1, 1, 'Completed SSL expiry audit (0 certificates)', secrets);
      }

      inspectedWithSort.sort((a, b) => a.sortKey - b.sortKey);
      const domains = inspectedWithSort.map((item) => item.entry);

      let expiredCount = 0;
      let expiringSoonCount = 0;
      let validCount = 0;
      let unknownCount = 0;
      for (const item of domains) {
        if (item.status === 'expired') expiredCount += 1;
        else if (item.status === 'expiring_soon') expiringSoonCount += 1;
        else if (item.status === 'valid') validCount += 1;
        else unknownCount += 1;
      }

      const lines: string[] = [];
      if (versionDriftWarning) {
        lines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
      }
      lines.push(
        `SSL Expiry Audit (${target.id}, warnDays=${effectiveWarnDays}, includeMail=${effectiveIncludeMail}): inspected=${domains.length}, expired=${expiredCount}, expiringSoon=${expiringSoonCount}, valid=${validCount}, unknown=${unknownCount}${truncatedByLimit ? ` (truncated at maxDomains=${effectiveMaxDomains})` : ''}`,
      );
      for (const item of domains) {
        const remainingLabel =
          item.daysRemaining !== null ? `${item.daysRemaining}d` : 'unknown';
        lines.push(
          `- [${item.status.toUpperCase()}] ${item.kind}:${item.domain} (user=${item.user}, remaining=${remainingLabel}, notAfter=${item.notAfter ?? 'unknown'})`,
        );
      }
      if (errors.length > 0) {
        lines.push(`Enumeration notes: ${errors.join('; ')}`);
      }

      return {
        content: [{ type: 'text', text: lines.join('\n') }],
        structuredContent: {
          ok: true,
          targetId: target.id,
          transport: transport.kind,
          detectedVersion,
          ...(versionDriftWarning ? { versionDriftWarning } : {}),
          warnDays: effectiveWarnDays,
          includeMail: effectiveIncludeMail,
          maxDomains: effectiveMaxDomains,
          totalInspected: domains.length,
          expiredCount,
          expiringSoonCount,
          validCount,
          unknownCount,
          truncatedByLimit,
          domains,
          ...(errors.length > 0 ? { enumerationErrors: errors } : {}),
        },
      };
    },
  );

  registerBackupFreshnessTool(server, executor);
  registerBackupArchiveInspectTool(server, executor);
}
