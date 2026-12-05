import { isIPv4 } from 'node:net';
import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import type { TargetRegistry } from '../../config/target-registry.js';
import { TOOL_OUTPUT_SCHEMAS } from '../../protocol/output-schemas.js';
import { redactText } from '../../security/redact.js';
import type { StaticHealthCheckId } from '../../security/types.js';
import { validateArgValue } from '../../security/validators.js';
import type { HestiaExecutor } from '../executor.js';
import { reportToolProgress } from '../mcp-context.js';
import {
  invalidArgsResult,
  parseMarkerSections,
  sshRequiredResult,
  targetIdField,
  transportErrorResult,
  wrapUntrustedOutput,
} from '../shared.js';
import {
  isPublicCandidateIpv4,
  parseDeepHostDiagnostics,
  parseMailDnsResult,
  parseMariaDbHealth,
  parseOptionalInt,
  parseThreatHuntSnapshot,
  type RblCheckEntry,
} from './parsers.js';
import {
  DB_SIZE_BREAKDOWN_TOOL_COUNT,
  registerDbSizeBreakdownTool,
} from './db-size-breakdown.js';
import {
  DISK_USAGE_BREAKDOWN_TOOL_COUNT,
  registerDiskUsageBreakdownTool,
} from './disk-usage-breakdown.js';
import {
  DNS_ALIGNMENT_AUDIT_TOOL_COUNT,
  registerDnsAlignmentAuditTool,
} from './dns-alignment-audit.js';
import {
  HTTP_SECURITY_AUDIT_TOOL_COUNT,
  registerHttpSecurityAuditTool,
} from './http-security-audit.js';
import {
  PHP_FPM_POOL_CONFIG_TOOL_COUNT,
  registerPhpFpmPoolConfigTool,
} from './php-fpm-pool-config.js';
import {
  PORT_EXPOSURE_AUDIT_TOOL_COUNT,
  registerPortExposureAuditTool,
} from './port-exposure-audit.js';
import { registerProbeTools } from './probes.js';
import {
  POSTGRES_HEALTH_TOOL_COUNT,
  registerPostgresHealthTool,
} from './postgres-health.js';
import { registerScorecardTools } from './scorecard.js';
import { registerSnapshotDiffTools } from './snapshot-diff.js';

export const SERVEROPS_TOOL_COUNT =
  10 +
  POSTGRES_HEALTH_TOOL_COUNT +
  DISK_USAGE_BREAKDOWN_TOOL_COUNT +
  DNS_ALIGNMENT_AUDIT_TOOL_COUNT +
  HTTP_SECURITY_AUDIT_TOOL_COUNT +
  DB_SIZE_BREAKDOWN_TOOL_COUNT +
  PHP_FPM_POOL_CONFIG_TOOL_COUNT +
  PORT_EXPOSURE_AUDIT_TOOL_COUNT;

const SECONDS_PER_DAY = 86_400;

const SERVEROPS_READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

interface StaticCheckToolConfig<TParsed extends Record<string, unknown>> {
  readonly toolName: string;
  readonly title: string;
  readonly description: string;
  readonly checkId: StaticHealthCheckId;
  readonly sshRequiredMessage: string;
  readonly maxOutputBytes: (targetMaxBytes: number) => number;
  readonly parse: (stdout: string, secrets: readonly string[]) => TParsed;
  readonly formatSummary: (targetId: string, parsed: TParsed) => string;
  readonly formatWarnings?: (parsed: TParsed) => string | undefined;
  readonly includeTruncated?: boolean;
  readonly outputSchema?: (typeof TOOL_OUTPUT_SCHEMAS)[keyof typeof TOOL_OUTPUT_SCHEMAS];
}

function registerStaticCheckTool<TParsed extends Record<string, unknown>>(
  server: McpServer,
  executor: HestiaExecutor,
  config: StaticCheckToolConfig<TParsed>,
): void {
  server.registerTool(
    config.toolName,
    {
      title: config.title,
      description: config.description,
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      ...(config.outputSchema ? { outputSchema: config.outputSchema } : {}),
      annotations: SERVEROPS_READ_ANNOTATIONS,
    },
    async ({ targetId }) => {
      const resolved = await executor.resolveTargetTransport(targetId, config.toolName);
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.runStaticHealthCheck) {
        return sshRequiredResult(target.id, config.sshRequiredMessage);
      }

      try {
        const res = await transport.runStaticHealthCheck({
          targetId: target.id,
          checkId: config.checkId,
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: config.maxOutputBytes(target.policy.maxOutputBytes),
        });
        const redactedStdout = redactText(res.stdout, secrets);
        const redactedStderr = redactText(res.stderr, secrets).trim();
        const parsed = config.parse(redactedStdout, secrets);

        const lines: string[] = [];
        if (versionDriftWarning) {
          lines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        lines.push(config.formatSummary(target.id, parsed));
        const warningsLine = config.formatWarnings?.(parsed);
        if (warningsLine) {
          lines.push(warningsLine);
        }
        if (redactedStdout.trim().length > 0) {
          lines.push(wrapUntrustedOutput(config.checkId, redactedStdout));
        }
        if (redactedStderr.length > 0) {
          lines.push(wrapUntrustedOutput(`${config.checkId}:stderr`, redactedStderr));
        }

        return {
          content: [{ type: 'text', text: lines.join('\n\n') }],
          structuredContent: {
            ok: res.ok,
            targetId: target.id,
            transport: 'ssh',
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
            ...parsed,
            ...(config.includeTruncated ? { truncated: res.truncated } : {}),
          },
          ...(res.ok ? {} : { isError: true }),
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );
}

/**
 * Registers deep SRE, threat-hunting, mail deliverability, vhost HTTP probing,
 * database health, fleet matrix, scorecard, ops snapshot/diff, and audit log inspection tools.
 */
export function registerServerOpsTools(
  server: McpServer,
  registry: TargetRegistry,
  executor: HestiaExecutor,
): void {
  registerStaticCheckTool(server, executor, {
    toolName: 'hestia_deep_host_diagnostics',
    title: 'Deep Host Diagnostics',
    description:
      'Run a read-only deep SRE host diagnostic over SSH covering filesystem inodes, mount options (read-only mount detection), Linux PSI CPU/memory/IO pressure, NTP clock sync, reboot-required state, 24h OOM kills, and /var/log disk usage. Use when diagnosing host-level resource saturation, filesystem errors, or OOM events; prefer hestia_get_system_overview for quick HestiaCP panel uptime/load or hestia_host_scorecard for an overall weighted health grade. Returns { ok, targetId, inodes, mounts, readOnlyMountsCount, psi, ntpSynchronized, timezone, rebootRequired, rebootPackages, oomKills24hCount, oomKills, varLogSizeMb, warnings, truncated }.',
    checkId: 'deep_host_diagnostics',
    sshRequiredMessage: 'Deep host diagnostics require an SSH target transport.',
    maxOutputBytes: (targetMaxBytes) => Math.min(targetMaxBytes, 65_536),
    parse: parseDeepHostDiagnostics,
    formatSummary: (id, parsed) =>
      `Deep Host Diagnostics (${id}): readOnlyMounts=${parsed.readOnlyMountsCount}, ntpSynchronized=${String(parsed.ntpSynchronized)}, rebootRequired=${String(parsed.rebootRequired)}, oomKills24h=${parsed.oomKills24hCount}, varLogSizeMb=${String(parsed.varLogSizeMb)}`,
    formatWarnings: (parsed) =>
      parsed.warnings.length > 0 ? `Warnings: ${parsed.warnings.join('; ')}` : undefined,
    includeTruncated: true,
  });

  registerStaticCheckTool(server, executor, {
    toolName: 'hestia_threat_hunt_snapshot',
    title: 'Metadata-Only Threat Hunt Snapshot',
    description:
      'Perform a strictly metadata-only post-compromise inspection over SSH: listening sockets and exposed internal ports, fileless/deleted executables, kernel-thread masquerading, /etc/ld.so.preload stat, executables in tmp/shm, PHP files in wp-content/uploads, and 48h cron/systemd unit changes.',
    checkId: 'threat_hunt_snapshot',
    sshRequiredMessage: 'Threat hunt snapshot requires an SSH target transport.',
    maxOutputBytes: (targetMaxBytes) => Math.min(targetMaxBytes, 65_536),
    parse: parseThreatHuntSnapshot,
    formatSummary: (id, parsed) =>
      `Threat Hunt Snapshot (${id}): listeningSockets=${parsed.listeningSocketsCount}, findings=${parsed.findingsCount}, publicInternalPorts=${parsed.publicInternalPortBindings.length}, fileless=${parsed.filelessExecutables.length}, kthreadMasquerades=${parsed.kernelThreadMasquerades.length}, ldSoPreload=${String(parsed.ldSoPreloadPresent)}, tmpExecs=${parsed.tmpExecutables.length}, uploadsPhp=${parsed.uploadsPhpFiles.length}, persistence48h=${parsed.recentPersistenceChanges.length}`,
    includeTruncated: true,
    outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_threat_hunt_snapshot,
  });

  registerStaticCheckTool(server, executor, {
    toolName: 'hestia_mariadb_health',
    title: 'MariaDB Health Check',
    description:
      'Check MariaDB/MySQL daemon liveness, active/max connections, connection utilization percentage, slow queries, uptime, and 24-hour crash or corruption log markers over SSH.',
    checkId: 'mariadb_health',
    sshRequiredMessage: 'MariaDB health check requires an SSH target transport.',
    maxOutputBytes: () => 32_768,
    parse: parseMariaDbHealth,
    formatSummary: (id, parsed) =>
      `MariaDB Health (${id}): alive=${String(parsed.alive)}, threads=${String(parsed.threadsConnected)}/${String(parsed.maxConnections)} (${parsed.connectionUtilizationPct !== null ? `${parsed.connectionUtilizationPct}%` : 'n/a'}), slowQueries=${String(parsed.slowQueries)}, uptimeSeconds=${String(parsed.uptimeSeconds)}, crashMarkers24h=${parsed.crashMarkers24h.length}`,
    formatWarnings: (parsed) =>
      parsed.warnings.length > 0 ? `Warnings: ${parsed.warnings.join('; ')}` : undefined,
    includeTruncated: false,
    outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_mariadb_health,
  });

  registerProbeTools(server, registry, executor, SERVEROPS_READ_ANNOTATIONS);

  server.registerTool(
    'hestia_mail_deliverability_audit',
    {
      title: 'Mail Deliverability Audit',
      description:
        'Audit Exim paniclog, frozen/queued message counts, ClamAV signature freshness, and optional domain DNS (SPF/DMARC/DKIM/MX) plus IPv4 DNSBL status over SSH.',
      inputSchema: z.object({
        domain: z
          .string()
          .max(255)
          .optional()
          .describe('Optional domain name to verify SPF, DMARC, DKIM, and MX records.'),
        checkRbl: z
          .boolean()
          .optional()
          .describe('Query hardcoded DNSBL zones for the host or provided IPv4 (default true).'),
        ip: z
          .string()
          .max(64)
          .optional()
          .describe('Optional explicit IPv4 address for RBL checks (defaults to primary host IPv4).'),
        targetId: targetIdField,
      }),
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_mail_deliverability_audit,
      annotations: SERVEROPS_READ_ANNOTATIONS,
    },
    async ({ domain, checkRbl, ip, targetId }, ctx) => {
      let validatedDomain: string | undefined;
      if (domain !== undefined) {
        const domainCheck = validateArgValue('domain', domain);
        if (!domainCheck.ok || domainCheck.value.startsWith('*.')) {
          return invalidArgsResult(
            domainCheck.ok
              ? 'Wildcard domains are not allowed for mail deliverability audit.'
              : `Invalid domain: ${domainCheck.error}`,
          );
        }
        validatedDomain = domainCheck.value;
      }

      if (ip !== undefined && !isIPv4(ip)) {
        return invalidArgsResult('Invalid ip: must be a canonical IPv4 address.');
      }

      const effectiveCheckRbl = checkRbl ?? true;
      const resolved = await executor.resolveTargetTransport(
        targetId,
        'hestia_mail_deliverability_audit',
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.runStaticHealthCheck) {
        return sshRequiredResult(
          target.id,
          'Mail deliverability audit requires an SSH target transport.',
        );
      }

      try {
        await reportToolProgress(
          ctx,
          0,
          2,
          'Checking host mail queue, paniclog, and ClamAV freshness',
          secrets,
        );
        const hostCheck = await transport.runStaticHealthCheck({
          targetId: target.id,
          checkId: 'mail_deliverability_host',
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: 32_768,
        });

        const hostStdout = redactText(hostCheck.stdout, secrets);
        const sections = parseMarkerSections(hostStdout);

        const parseNonNegativeOptionalInt = (raw: string | undefined): number | null => {
          const parsed = parseOptionalInt(raw);
          return parsed !== null && parsed >= 0 ? parsed : null;
        };

        const paniclogBytes = parseNonNegativeOptionalInt(sections['PANICLOG_BYTES']?.[0]);
        const eximFrozenCount = parseNonNegativeOptionalInt(sections['EXIM_FROZEN']?.[0]);
        const eximQueueCount = parseNonNegativeOptionalInt(sections['EXIM_QUEUE']?.[0]);
        const clamavMtimeEpoch = parseNonNegativeOptionalInt(sections['CLAMAV_MTIME']?.[0]);
        const clamavDbAgeDays =
          clamavMtimeEpoch !== null && clamavMtimeEpoch > 0
            ? Number(
                (Math.max(0, Date.now() / 1000 - clamavMtimeEpoch) / SECONDS_PER_DAY).toFixed(2),
              )
            : null;

        const hostIps = (sections['HOST_IPS'] ?? [])
          .join(' ')
          .split(/\s+/)
          .map((tok) => tok.trim())
          .filter((tok) => tok.length > 0 && isIPv4(tok));
        const detectedHostIpv4 =
          hostIps.find((addr) => isPublicCandidateIpv4(addr)) ??
          hostIps.find((addr) => !addr.startsWith('127.')) ??
          hostIps[0];

        const targetIpv4 = effectiveCheckRbl ? (ip ?? detectedHostIpv4) : undefined;
        await reportToolProgress(
          ctx,
          1,
          2,
          validatedDomain || targetIpv4
            ? 'Checking mail DNS records and RBL status'
            : 'Completed mail deliverability check',
          secrets,
        );

        let dnsSummary: {
          readonly domain: string;
          readonly spfPresent: boolean;
          readonly dmarcPresent: boolean;
          readonly dkimPresent: boolean;
          readonly mxPresent: boolean;
          readonly spfRecords: readonly string[];
          readonly dmarcRecords: readonly string[];
          readonly dkimRecords: readonly string[];
          readonly mxRecords: readonly string[];
        } | null = null;
        let rblResults: readonly RblCheckEntry[] = [];
        let dnsRawOutput = '';

        if ((validatedDomain || targetIpv4) && transport.checkMailDnsDeliverability) {
          const dnsRes = await transport.checkMailDnsDeliverability({
            targetId: target.id,
            ...(validatedDomain ? { domain: validatedDomain } : {}),
            ...(targetIpv4 ? { ipv4: targetIpv4 } : {}),
            timeoutMs: target.policy.timeoutMs,
            maxOutputBytes: 32_768,
          });
          dnsRawOutput = redactText(dnsRes.stdout, secrets).trim();
          const parsedDns = parseMailDnsResult(dnsRes, secrets);
          rblResults = parsedDns.rbl;

          if (validatedDomain) {
            dnsSummary = {
              domain: validatedDomain,
              spfPresent: parsedDns.spf.some((line) => /v=spf1\b/i.test(line)),
              dmarcPresent: parsedDns.dmarc.some((line) => /v=DMARC1\b/i.test(line)),
              dkimPresent: parsedDns.dkim.some((line) => /v=DKIM1|p=/i.test(line)),
              mxPresent: parsedDns.mx.length > 0,
              spfRecords: parsedDns.spf,
              dmarcRecords: parsedDns.dmarc,
              dkimRecords: parsedDns.dkim,
              mxRecords: parsedDns.mx,
            };
          }
        }

        const rblListedZones = rblResults.filter((r) => r.status === 'listed').map((r) => r.zone);
        const rblRateLimitedZones = rblResults
          .filter((r) => r.status === 'rate_limited_skipped')
          .map((r) => r.zone);
        const rblCleanZones = rblResults.filter((r) => r.status === 'clean').map((r) => r.zone);

        const warnings: string[] = [];
        let status: 'ok' | 'warning' | 'critical' = 'ok';

        if (rblListedZones.length > 0) {
          status = 'critical';
          warnings.push(`IPv4 ${targetIpv4 ?? ''} is listed on RBL(s): ${rblListedZones.join(', ')}.`);
        }
        if (paniclogBytes !== null && paniclogBytes > 0) {
          status = 'critical';
          warnings.push(`Exim paniclog is non-empty (${paniclogBytes} bytes).`);
        }
        if (eximQueueCount !== null && eximQueueCount >= 100) {
          status = 'critical';
          warnings.push(`Exim mail queue is critically high (${eximQueueCount} messages).`);
        } else if (eximQueueCount !== null && eximQueueCount >= 20) {
          if (status === 'ok') status = 'warning';
          warnings.push(`Exim mail queue is elevated (${eximQueueCount} messages).`);
        }
        if (eximFrozenCount !== null && eximFrozenCount >= 20) {
          status = 'critical';
          warnings.push(`Exim frozen message count is critically high (${eximFrozenCount}).`);
        } else if (eximFrozenCount !== null && eximFrozenCount > 0) {
          if (status === 'ok') status = 'warning';
          warnings.push(`Exim has ${eximFrozenCount} frozen message(s).`);
        }
        if (clamavDbAgeDays !== null && clamavDbAgeDays > 7) {
          if (status === 'ok') status = 'warning';
          warnings.push(`ClamAV signature DB is ${clamavDbAgeDays} days old.`);
        }
        if (dnsSummary) {
          if (!dnsSummary.spfPresent) {
            if (status === 'ok') status = 'warning';
            warnings.push(`Missing SPF TXT record for ${dnsSummary.domain}.`);
          }
          if (!dnsSummary.dmarcPresent) {
            if (status === 'ok') status = 'warning';
            warnings.push(`Missing DMARC TXT record for _dmarc.${dnsSummary.domain}.`);
          }
          if (!dnsSummary.dkimPresent) {
            if (status === 'ok') status = 'warning';
            warnings.push(`Missing mail._domainkey DKIM TXT record for ${dnsSummary.domain}.`);
          }
          if (!dnsSummary.mxPresent) {
            if (status === 'ok') status = 'warning';
            warnings.push(`Missing MX record for ${dnsSummary.domain}.`);
          }
        }
        if (rblRateLimitedZones.length > 0) {
          warnings.push(
            `RBL zone(s) skipped due to open-resolver rate limit (127.255.255.*): ${rblRateLimitedZones.join(', ')}.`,
          );
        }

        const lines: string[] = [];
        if (versionDriftWarning) {
          lines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        lines.push(
          `Mail Deliverability Audit (${target.id}): status=${status}, paniclogBytes=${String(paniclogBytes)}, queue=${String(eximQueueCount)}, frozen=${String(eximFrozenCount)}, clamavAgeDays=${String(clamavDbAgeDays)}, rblListed=${rblListedZones.length}, rblRateLimited=${rblRateLimitedZones.length}`,
        );
        if (warnings.length > 0) {
          lines.push(`Findings: ${warnings.join('; ')}`);
        }
        if (hostStdout.trim().length > 0) {
          lines.push(wrapUntrustedOutput('mail_deliverability_host', hostStdout));
        }
        if (dnsRawOutput.length > 0) {
          lines.push(wrapUntrustedOutput('mail_dns_deliverability', dnsRawOutput));
        }

        await reportToolProgress(ctx, 2, 2, 'Completed mail deliverability audit', secrets);

        return {
          content: [{ type: 'text', text: lines.join('\n\n') }],
          structuredContent: {
            ok: hostCheck.ok,
            status,
            targetId: target.id,
            transport: 'ssh',
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
            paniclogBytes,
            eximFrozenCount,
            eximQueueCount,
            clamavDbAgeDays,
            checkedIpv4: targetIpv4 ?? null,
            dns: dnsSummary,
            rbl: rblResults,
            rblListedZones,
            rblRateLimitedZones,
            rblCleanZones,
            warnings,
          },
          ...(hostCheck.ok ? {} : { isError: true }),
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );

  server.registerTool(
    'hestia_recent_audit_events',
    {
      title: 'Recent Redacted Audit Events',
      description:
        'Retrieve recent redacted policy and command execution audit events from the in-memory security ledger, optionally filtered by targetId or decision.',
      inputSchema: z.object({
        limit: z
          .number()
          .int()
          .min(1)
          .max(200)
          .optional()
          .describe('Maximum number of audit events to return (1-200, default 25).'),
        targetId: targetIdField,
        decision: z
          .enum([
            'allow',
            'deny',
            'dry_run',
            'confirm_required',
            'elicitation_required',
            'declined',
            'error',
          ])
          .optional()
          .describe('Optional filter by audit decision.'),
      }),
      annotations: SERVEROPS_READ_ANNOTATIONS,
    },
    async ({ limit, targetId, decision }) => {
      const effectiveLimit = limit ?? 25;
      const allRecent = executor.getRecentAuditEvents(200);
      const filtered = allRecent
        .filter((ev) => {
          if (targetId && ev.targetId !== targetId.trim()) return false;
          if (decision && ev.decision !== decision) return false;
          return true;
        })
        .slice(-effectiveLimit);

      const lines = [
        `Recent Audit Events: returned=${filtered.length} (limit=${effectiveLimit}${targetId ? `, targetId=${targetId}` : ''}${decision ? `, decision=${decision}` : ''})`,
      ];
      for (const ev of filtered) {
        lines.push(
          `- [${ev.timestamp}] ${ev.targetId} ${ev.tool}/${ev.command} decision=${ev.decision} ok=${String(ev.ok)} durationMs=${ev.durationMs}`,
        );
      }

      return {
        content: [{ type: 'text', text: lines.join('\n') }],
        structuredContent: {
          ok: true,
          count: filtered.length,
          limit: effectiveLimit,
          ...(targetId ? { targetId: targetId.trim() } : {}),
          ...(decision ? { decision } : {}),
          events: filtered,
        },
      };
    },
  );

  registerScorecardTools(server, executor, SERVEROPS_READ_ANNOTATIONS);
  registerSnapshotDiffTools(server, executor, SERVEROPS_READ_ANNOTATIONS);
  registerPostgresHealthTool(server, executor);
  registerDiskUsageBreakdownTool(server, executor);
  registerDnsAlignmentAuditTool(server, executor);
  registerHttpSecurityAuditTool(server, executor);
  registerDbSizeBreakdownTool(server, executor);
  registerPhpFpmPoolConfigTool(server, executor);
  registerPortExposureAuditTool(server, executor);
}
