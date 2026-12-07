import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { TOOL_OUTPUT_SCHEMAS } from '../protocol/output-schemas.js';
import {
  evaluateSubjectScope,
  hasActiveUserScope,
  isDomainAllowedByScope,
  isUserAllowedByScope,
} from '../security/policy.js';
import { redactError, redactText } from '../security/redact.js';
import { DIAGNOSTIC_LOG_IDS, type DiagnosticLogId, type TargetPolicy } from '../security/types.js';
import { validateArgValue } from '../security/validators.js';
import { OPS_PROBE_IDS, registerOpsProbes } from '../transport/ssh/ops-probes.js';
import type { ExecutionResult } from '../transport/types.js';
import { enforceDomainLogScope } from './diagnostics.js';
import type { HestiaExecutor } from './executor.js';
import {
  DOCROOT_EXPOSURE_TOOL_COUNT,
  registerDocrootExposureTool,
} from './host/docroot-exposure.js';
import {
  PHP_ERROR_DIGEST_TOOL_COUNT,
  registerPhpErrorDigestTool,
} from './host/php-error-digest.js';
import {
  registerWebTemplateAuditTool,
  WEB_TEMPLATE_AUDIT_TOOL_COUNT,
} from './host/web-template-audit.js';
import { reportToolProgress } from './mcp-context.js';
import {
  executeCatalogRead,
  hasIpv6FirewallGuard,
  invalidArgsResult,
  parseMarkerSections as parseSharedMarkerSections,
  redactJsonValue,
  roundToLineBucket,
  runWithConcurrency,
  safeJsonParse,
  sshRequiredResult,
  targetIdField,
  transportErrorResult,
  wrapUntrustedOutput,
} from './shared.js';

registerOpsProbes();

export const FORENSICS_TOOL_COUNT =
  8 +
  DOCROOT_EXPOSURE_TOOL_COUNT +
  WEB_TEMPLATE_AUDIT_TOOL_COUNT +
  PHP_ERROR_DIGEST_TOOL_COUNT;

const FORENSICS_READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;
const PHP_FPM_VERSION_REGEX = /^(?:7\.4|8\.[0-6])$/;
const FAIL2BAN_JAIL_REGEX = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const MAX_SEARCH_CONCURRENCY = 3;

const LOG_CATEGORY_MAP: Readonly<
  Record<'web' | 'mail' | 'security' | 'scripts' | 'all', readonly DiagnosticLogId[]>
> = {
  web: ['nginx-error', 'apache-error', 'php-fpm'],
  mail: ['exim-main', 'exim-reject', 'dovecot'],
  security: ['fail2ban', 'hestia-system', 'hestia-error'],
  scripts: [
    'hestia-backup',
    'restic-daily',
    'server-hardening',
    'clean-garbage',
    'github-mirror',
  ],
  all: [
    'nginx-error',
    'apache-error',
    'php-fpm',
    'exim-main',
    'exim-reject',
    'dovecot',
    'fail2ban',
    'hestia-system',
  ],
};

function parseMarkerSections(rawStdout: string): Record<string, string[]> {
  return parseSharedMarkerSections(rawStdout, /^---([A-Z0-9_]+)---$/);
}

function parseKeyValuePairs(lines: readonly string[]): Record<string, string> {
  const result: Record<string, string> = {};
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    const eqIndex = trimmed.indexOf('=');
    if (eqIndex <= 0) continue;
    const key = trimmed.slice(0, eqIndex).trim();
    const value = trimmed.slice(eqIndex + 1).trim();
    if (key.length > 0) {
      result[key] = value;
    }
  }
  return result;
}

function summarizeAccessLogLines(
  lines: readonly string[],
  secrets: readonly string[],
): {
  readonly totalLines: number;
  readonly status5xx: number;
  readonly wpLoginHits: number;
  readonly xmlrpcHits: number;
  readonly topIps: ReadonlyArray<{ readonly ip: string; readonly count: number }>;
} {
  let totalLines = 0;
  let status5xx = 0;
  let wpLoginHits = 0;
  let xmlrpcHits = 0;
  const ipCounts = new Map<string, number>();

  for (const rawLine of lines) {
    const line = redactText(rawLine.trim(), secrets);
    if (line.length === 0) continue;
    totalLines += 1;
    if (/" 5\d\d /.test(line)) {
      status5xx += 1;
    }
    if (line.includes('wp-login.php')) {
      wpLoginHits += 1;
    }
    if (line.includes('xmlrpc.php')) {
      xmlrpcHits += 1;
    }
    const firstToken = line.split(/\s+/, 1)[0] ?? '';
    if (/^[0-9a-fA-F.:]+$/.test(firstToken)) {
      ipCounts.set(firstToken, (ipCounts.get(firstToken) ?? 0) + 1);
    }
  }

  const topIps = [...ipCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([ip, count]) => ({ ip, count }));

  return { totalLines, status5xx, wpLoginHits, xmlrpcHits, topIps };
}

function extractStdoutLines(result: ExecutionResult, secrets: readonly string[]): string[] {
  return redactText(result.stdout, secrets)
    .split(/\r?\n/)
    .map((line) => line.trimEnd())
    .filter((line) => line.trim().length > 0);
}

function parseTopIpsFromDigest(lines: readonly string[], secrets: readonly string[]): Array<{ ip: string; count: number }> {
  const out: Array<{ ip: string; count: number }> = [];
  for (const rawLine of lines) {
    const line = redactText(rawLine.trim(), secrets);
    if (!line) continue;
    const match = line.match(/^(\d+)\s+([0-9a-fA-F.:]+)$/);
    if (match?.[1] && match[2]) {
      out.push({
        count: Number.parseInt(match[1], 10),
        ip: match[2],
      });
    }
  }
  return out;
}

function isPermissionsSafe(
  statValue: string,
  expectedUser: string,
  allowGroupRead: boolean,
  allowWorldRead: boolean,
): { readonly present: boolean; readonly ok: boolean; readonly detail: string } {
  if (!statValue || statValue === 'missing') {
    return { present: false, ok: false, detail: 'missing' };
  }
  if (statValue === 'unknown') {
    return { present: true, ok: false, detail: 'unknown' };
  }
  const parts = statValue.trim().split(/\s+/);
  const modeStr = parts[0] ?? '';
  const ownerGroup = parts[1] ?? '';
  const owner = ownerGroup.split(':')[0] ?? '';
  if (!/^[0-7]{3,4}$/.test(modeStr)) {
    return { present: true, ok: false, detail: statValue };
  }
  const mode = Number.parseInt(modeStr, 8);
  const worldWriteOrExec = (mode & 0o003) !== 0;
  const worldRead = (mode & 0o004) !== 0;
  const groupWrite = (mode & 0o020) !== 0;
  const groupRead = (mode & 0o040) !== 0;
  const ownerOk = owner === expectedUser && owner !== 'root';
  const modeOk =
    !worldWriteOrExec &&
    !groupWrite &&
    (allowWorldRead || !worldRead) &&
    (allowGroupRead || !groupRead);

  return {
    present: true,
    ok: ownerOk && modeOk,
    detail: statValue,
  };
}

const SHA256_HEX_REGEX = /^[a-f0-9]{64}$/i;

function parseWpSaltDuplicateSummary(options: {
  readonly rawStdout: string;
  readonly targetUser: string;
  readonly targetDomain: string;
  readonly policy: TargetPolicy;
  readonly secrets: readonly string[];
}): {
  readonly checked: boolean;
  readonly saltHash: string | null;
  readonly hasDuplicates: boolean;
  readonly duplicateDomains: readonly string[];
} {
  const sections = parseMarkerSections(redactText(options.rawStdout, options.secrets));
  const lines = sections['WP_SALTS'] ?? [];
  if (lines.length === 0) {
    return { checked: false, saltHash: null, hasDuplicates: false, duplicateDomains: [] };
  }

  const targetKey = `${options.targetUser}/${options.targetDomain}`;
  const hashToSites = new Map<
    string,
    Array<{ readonly user: string; readonly domain: string; readonly siteKey: string }>
  >();
  let targetHash: string | null = null;

  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const parts = trimmed.split('|');
    if (parts.length !== 3) continue;
    const u = parts[0]!.trim();
    const d = parts[1]!.trim();
    const hash = parts[2]!.trim().toLowerCase();
    if (!SHA256_HEX_REGEX.test(hash)) continue;
    const siteKey = `${u}/${d}`;
    if (siteKey === targetKey) {
      targetHash = hash;
    }
    const list = hashToSites.get(hash) ?? [];
    list.push({ user: u, domain: d, siteKey });
    hashToSites.set(hash, list);
  }

  if (!targetHash) {
    return { checked: true, saltHash: null, hasDuplicates: false, duplicateDomains: [] };
  }

  const peers = (hashToSites.get(targetHash) ?? [])
    .filter((entry) => {
      if (entry.siteKey === targetKey) {
        return false;
      }
      if (!isUserAllowedByScope(options.policy, entry.user, false).ok) {
        return false;
      }
      if (
        options.policy.allowedDomains !== undefined &&
        !isDomainAllowedByScope(entry.domain, options.policy.allowedDomains)
      ) {
        return false;
      }
      return true;
    })
    .map((entry) => entry.siteKey);
  return {
    checked: true,
    saltHash: targetHash,
    hasDuplicates: peers.length > 0,
    duplicateDomains: peers,
  };
}

/**
 * Registers 9 read-only forensics, log correlation, security posture, docroot exposure, and WordPress audit tools.
 */
export function registerForensicsTools(
  server: McpServer,
  executor: HestiaExecutor,
): void {
  server.registerTool(
    'hestia_search_logs',
    {
      title: 'Search Allowlisted Server Logs',
      description:
        'Perform fixed-string (grep -F -i) search across one or more allowlisted server or domain logs over SSH with bounded concurrency, byte capping, and secret redaction.',
      inputSchema: z.object({
        query: z
          .string()
          .min(2)
          .max(120)
          .describe('Fixed search string (2-120 characters, no control or newline characters).'),
        logIds: z
          .array(z.enum(DIAGNOSTIC_LOG_IDS))
          .min(1)
          .max(8)
          .optional()
          .describe('Specific allowlisted log IDs to search (1-8 entries).'),
        category: z
          .enum(['web', 'mail', 'security', 'scripts', 'all'])
          .optional()
          .describe('Optional log category preset when logIds is omitted.'),
        maxMatchesPerLog: z
          .number()
          .int()
          .min(1)
          .max(100)
          .optional()
          .describe('Maximum matching lines per log file (1-100, default 25).'),
        domain: z
          .string()
          .max(255)
          .optional()
          .describe('Domain name (required for domain-error or domain-access logs).'),
        phpVersion: z
          .string()
          .max(16)
          .optional()
          .describe('Optional PHP-FPM version (7.4 or 8.0-8.6) when searching php-fpm.'),
        targetId: targetIdField,
      }),
      annotations: FORENSICS_READ_ANNOTATIONS,
    },
    async ({ query, logIds, category, maxMatchesPerLog, domain, phpVersion, targetId }) => {
      if (query.length < 2 || query.length > 120 || CONTROL_CHAR_REGEX.test(query)) {
        return invalidArgsResult(
          'Invalid search query: must be 2 to 120 characters without control, newline, or NUL characters.',
        );
      }

      let validatedDomain: string | undefined;
      if (domain !== undefined) {
        const domainCheck = validateArgValue('domain', domain);
        if (!domainCheck.ok || domainCheck.value.startsWith('*.')) {
          return invalidArgsResult(
            domainCheck.ok
              ? 'Wildcard domains are not allowed for domain log search.'
              : `Invalid domain: ${domainCheck.error}`,
          );
        }
        validatedDomain = domainCheck.value;
      }

      if (phpVersion !== undefined && !PHP_FPM_VERSION_REGEX.test(phpVersion)) {
        return invalidArgsResult(`Invalid phpVersion "${phpVersion}". Expected 7.4 or 8.0-8.6.`);
      }

      let selectedLogIds: DiagnosticLogId[];
      if (logIds && logIds.length > 0) {
        selectedLogIds = [...new Set(logIds)].slice(0, 8);
      } else if (category) {
        const base = [...LOG_CATEGORY_MAP[category]];
        if (category === 'web' && validatedDomain) {
          base.push('domain-error', 'domain-access');
        }
        selectedLogIds = base.slice(0, 8);
      } else {
        selectedLogIds = ['nginx-error', 'apache-error', 'exim-reject', 'fail2ban', 'hestia-system'];
      }

      if (
        (selectedLogIds.includes('domain-error') || selectedLogIds.includes('domain-access')) &&
        !validatedDomain
      ) {
        return invalidArgsResult(
          'domain is required when searching "domain-error" or "domain-access".',
        );
      }

      const resolved = await executor.resolveTargetTransport(targetId, 'hestia_search_logs');
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.searchDiagnosticLog) {
        return sshRequiredResult(
          target.id,
          'Searching server log files requires an SSH target transport.',
        );
      }

      if (validatedDomain !== undefined) {
        const domainScopeDenied = await enforceDomainLogScope({
          target,
          transport,
          domain: validatedDomain,
          logContextLabel: 'hestia_search_logs',
        });
        if (domainScopeDenied) {
          return domainScopeDenied;
        }
      }

      const effectiveMax = maxMatchesPerLog ?? 25;
      const linesBucket = roundToLineBucket(effectiveMax);
      const perLogBytes = Math.min(target.policy.maxOutputBytes, 32_768);

      try {
        const entries = await runWithConcurrency(
          selectedLogIds,
          MAX_SEARCH_CONCURRENCY,
          async (logId) => {
            try {
              const res = await transport.searchDiagnosticLog!({
                targetId: target.id,
                logId,
                query,
                maxMatches: effectiveMax,
                ...(validatedDomain ? { domain: validatedDomain } : {}),
                ...(phpVersion && logId === 'php-fpm' ? { phpVersion } : {}),
                timeoutMs: target.policy.timeoutMs,
                maxOutputBytes: perLogBytes,
              });
              const lines = extractStdoutLines(res, secrets).slice(-effectiveMax);
              const stderr = redactText(res.stderr.trim(), secrets);
              const hasReadError = !res.ok || (lines.length === 0 && stderr.length > 0);
              return {
                logId,
                ok: !hasReadError,
                matchCount: lines.length,
                matches: lines,
                truncated: res.truncated,
                ...(stderr.length > 0 ? { error: stderr } : {}),
              };
            } catch (error) {
              return {
                logId,
                ok: false,
                matchCount: 0,
                matches: [] as string[],
                truncated: false,
                error: redactError(error, secrets),
              };
            }
          },
        );

        const anyOk = entries.some((entry) => entry.ok);
        const totalMatches = entries.reduce((sum, entry) => sum + entry.matchCount, 0);
        const textLines: string[] = [];
        if (versionDriftWarning) {
          textLines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        textLines.push(
          `Log Search (${target.id}, query=${JSON.stringify(query)}, logs=${selectedLogIds.length}): ${totalMatches} matching line(s).`,
        );

        for (const entry of entries) {
          if (entry.matchCount > 0) {
            textLines.push(
              wrapUntrustedOutput(`search:${entry.logId}`, entry.matches.join('\n')),
            );
          } else if (!entry.ok && entry.error) {
            textLines.push(`- ${entry.logId}: unavailable (${entry.error})`);
          }
        }

        return {
          content: [{ type: 'text', text: textLines.join('\n\n') }],
          structuredContent: {
            ok: anyOk,
            targetId: target.id,
            query,
            maxMatchesPerLog: effectiveMax,
            linesBucket,
            totalMatches,
            searchedLogs: entries,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          ...(anyOk ? {} : { isError: true }),
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );

  server.registerTool(
    'hestia_cross_log_correlate',
    {
      title: 'Correlate Activity Across Logs & Bans',
      description:
        'Correlate an IP address, domain, or fixed query string across security, mail, and web logs plus live firewall bans, CrowdSec decisions, and Fail2Ban status.',
      inputSchema: z.object({
        ip: z.string().max(64).optional().describe('Canonical IPv4 or IPv6 address to correlate.'),
        domain: z.string().max(255).optional().describe('Domain name to correlate (also checks domain logs).'),
        query: z
          .string()
          .min(2)
          .max(120)
          .optional()
          .describe('Additional fixed-string query (2-120 characters, no control chars).'),
        maxMatchesPerLog: z
          .number()
          .int()
          .min(1)
          .max(50)
          .optional()
          .describe('Maximum matches per log file (1-50, default 15).'),
        targetId: targetIdField,
      }),
      annotations: FORENSICS_READ_ANNOTATIONS,
    },
    async ({ ip, domain, query, maxMatchesPerLog, targetId }, ctx) => {
      if (ip === undefined && domain === undefined && query === undefined) {
        return invalidArgsResult(
          'At least one of ip, domain, or query is required for cross-log correlation.',
        );
      }

      let validatedIp: string | undefined;
      if (ip !== undefined) {
        const ipCheck = validateArgValue('ip', ip);
        if (!ipCheck.ok) {
          return invalidArgsResult(`Invalid IP: ${ipCheck.error}`);
        }
        validatedIp = ipCheck.value;
      }

      let validatedDomain: string | undefined;
      if (domain !== undefined) {
        const domainCheck = validateArgValue('domain', domain);
        if (!domainCheck.ok || domainCheck.value.startsWith('*.')) {
          return invalidArgsResult(
            domainCheck.ok
              ? 'Wildcard domains are not allowed for cross-log correlation.'
              : `Invalid domain: ${domainCheck.error}`,
          );
        }
        validatedDomain = domainCheck.value;
      }

      if (query !== undefined && (query.length < 2 || query.length > 120 || CONTROL_CHAR_REGEX.test(query))) {
        return invalidArgsResult(
          'Invalid query: must be 2 to 120 characters without control, newline, or NUL characters.',
        );
      }

      const resolved = await executor.resolveTargetTransport(targetId, 'hestia_cross_log_correlate');
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.searchDiagnosticLog) {
        return sshRequiredResult(
          target.id,
          'Cross-log correlation requires an SSH target transport.',
        );
      }

      if (validatedDomain !== undefined) {
        const domainScopeDenied = await enforceDomainLogScope({
          target,
          transport,
          domain: validatedDomain,
          logContextLabel: 'hestia_cross_log_correlate',
        });
        if (domainScopeDenied) {
          return domainScopeDenied;
        }
      }

      const searchTerm = validatedIp ?? query ?? validatedDomain!;
      const effectiveMax = maxMatchesPerLog ?? 15;
      const perLogBytes = Math.min(target.policy.maxOutputBytes, 24_576);
      const logIds: DiagnosticLogId[] = [
        'fail2ban',
        'exim-reject',
        'exim-main',
        'dovecot',
        'nginx-error',
        'apache-error',
        ...(validatedDomain ? (['domain-error', 'domain-access'] as const) : []),
      ];

      const partialErrors: Array<{ readonly source: string; readonly error: string }> = [];
      const totalSteps = logIds.length + 3;
      let completedSteps = 0;

      await reportToolProgress(
        ctx,
        0,
        totalSteps,
        `Correlating across ${logIds.length} log(s) and security controls`,
        secrets,
      );

      const logHits = await runWithConcurrency(logIds, MAX_SEARCH_CONCURRENCY, async (logId) => {
        try {
          const res = await transport.searchDiagnosticLog!({
            targetId: target.id,
            logId,
            query: searchTerm,
            maxMatches: effectiveMax,
            ...(validatedDomain ? { domain: validatedDomain } : {}),
            timeoutMs: target.policy.timeoutMs,
            maxOutputBytes: perLogBytes,
          });
          const matches = extractStdoutLines(res, secrets);
          const stderr = redactText(res.stderr.trim(), secrets);
          if (!res.ok || (matches.length === 0 && stderr.length > 0)) {
            partialErrors.push({
              source: `log:${logId}`,
              error: stderr || `Exit code ${res.exitCode}`,
            });
          }
          return {
            logId,
            matchCount: matches.length,
            matches,
          };
        } catch (error) {
          const msg = redactError(error, secrets);
          partialErrors.push({ source: `log:${logId}`, error: msg });
          return {
            logId,
            matchCount: 0,
            matches: [] as string[],
          };
        } finally {
          completedSteps += 1;
          await reportToolProgress(
            ctx,
            completedSteps,
            totalSteps,
            `Checked ${completedSteps}/${totalSteps} correlation sources`,
            secrets,
          );
        }
      });

      const firewallBan: {
        checked: boolean;
        totalBans: number;
        matched: boolean;
      } = { checked: false, totalBans: 0, matched: false };

      try {
        const fwResult = await executor.execute({
          targetId: target.id,
          commandName: 'v-list-firewall-ban',
          rawArgs: ['json'],
          autoJson: false,
        });
        if ('structuredContent' in fwResult && fwResult.structuredContent) {
          const sc = fwResult.structuredContent as Record<string, unknown>;
          if (sc['ok'] === true && sc['data'] && typeof sc['data'] === 'object') {
            firewallBan.checked = true;
            const records = Object.entries(sc['data'] as Record<string, unknown>);
            firewallBan.totalBans = records.length;
            firewallBan.matched = records.some(([key, val]) => {
              const serialized = redactText(JSON.stringify(val ?? ''), secrets);
              return key.includes(searchTerm) || serialized.includes(searchTerm);
            });
          } else {
            partialErrors.push({
              source: 'v-list-firewall-ban',
              error: String(sc['reason'] ?? 'Unable to inspect firewall ban list.'),
            });
          }
        }
      } catch (error) {
        partialErrors.push({
          source: 'v-list-firewall-ban',
          error: redactError(error, secrets),
        });
      } finally {
        completedSteps += 1;
        await reportToolProgress(
          ctx,
          completedSteps,
          totalSteps,
          `Checked ${completedSteps}/${totalSteps} correlation sources`,
          secrets,
        );
      }

      const crowdsec: {
        installed: boolean;
        totalDecisions: number;
        matchedDecisions: unknown[];
      } = { installed: false, totalDecisions: 0, matchedDecisions: [] };

      if (transport.runStaticHealthCheck) {
        try {
          const csRes = await transport.runStaticHealthCheck({
            targetId: target.id,
            checkId: 'crowdsec_status',
            timeoutMs: target.policy.timeoutMs,
            maxOutputBytes: 65_536,
          });
          if (csRes.ok && !csRes.stdout.includes('CROWDSEC_NOT_INSTALLED')) {
            crowdsec.installed = true;
            const sections = parseMarkerSections(csRes.stdout);
            const rawDecisions = safeJsonParse((sections['DECISIONS'] ?? []).join('\n'));
            if (Array.isArray(rawDecisions)) {
              const cleanDecisions = redactJsonValue(rawDecisions, secrets) as unknown[];
              crowdsec.totalDecisions = cleanDecisions.length;
              crowdsec.matchedDecisions = cleanDecisions.filter((entry) =>
                JSON.stringify(entry).includes(searchTerm),
              );
            }
          }
        } catch (error) {
          partialErrors.push({
            source: 'crowdsec_status',
            error: redactError(error, secrets),
          });
        }
      }
      completedSteps += 1;
      await reportToolProgress(
        ctx,
        completedSteps,
        totalSteps,
        `Checked ${completedSteps}/${totalSteps} correlation sources`,
        secrets,
      );

      const fail2ban: {
        available: boolean;
        jails: string[];
      } = { available: false, jails: [] };

      if (transport.runStaticHealthCheck) {
        try {
          const f2bRes = await transport.runStaticHealthCheck({
            targetId: target.id,
            checkId: 'fail2ban_status',
            timeoutMs: target.policy.timeoutMs,
            maxOutputBytes: 16_384,
          });
          if (f2bRes.ok && !f2bRes.stdout.includes('FAIL2BAN_UNAVAILABLE')) {
            fail2ban.available = true;
            const jailMatch = f2bRes.stdout.match(/Jail list:\s*(.+)/i);
            if (jailMatch?.[1]) {
              fail2ban.jails = jailMatch[1]
                .split(',')
                .map((j) => redactText(j.trim(), secrets))
                .filter((j) => j.length > 0);
            }
          }
        } catch (error) {
          partialErrors.push({
            source: 'fail2ban_status',
            error: redactError(error, secrets),
          });
        }
      }
      completedSteps += 1;
      await reportToolProgress(
        ctx,
        completedSteps,
        totalSteps,
        'Completed cross-log correlation',
        secrets,
      );

      const totalLogMatches = logHits.reduce((sum, hit) => sum + hit.matchCount, 0);
      const textLines: string[] = [];
      if (versionDriftWarning) {
        textLines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
      }
      textLines.push(
        `Cross-Log Correlation (${target.id}, term=${JSON.stringify(searchTerm)}): ${totalLogMatches} log hit(s), firewallBanMatched=${firewallBan.matched}, crowdsecMatched=${crowdsec.matchedDecisions.length}.`,
      );
      for (const hit of logHits) {
        if (hit.matchCount > 0) {
          textLines.push(
            wrapUntrustedOutput(`correlate:${hit.logId}`, hit.matches.join('\n')),
          );
        }
      }
      if (partialErrors.length > 0) {
        textLines.push(
          `Partial Errors: ${partialErrors.map((e) => `${e.source}: ${e.error}`).join('; ')}`,
        );
      }

      return {
        content: [{ type: 'text', text: textLines.join('\n\n') }],
        structuredContent: {
          ok: true,
          targetId: target.id,
          searchTerm,
          criteria: {
            ...(validatedIp ? { ip: validatedIp } : {}),
            ...(validatedDomain ? { domain: validatedDomain } : {}),
            ...(query ? { query } : {}),
          },
          totalLogMatches,
          logHits,
          firewallBan,
          crowdsec,
          fail2ban,
          ...(partialErrors.length > 0 ? { partialErrors } : {}),
          detectedVersion,
          ...(versionDriftWarning ? { versionDriftWarning } : {}),
        },
      };
    },
  );

  server.registerTool(
    'hestia_security_posture',
    {
      title: 'Inspect Host Security Posture',
      description:
        'Collect live SSHD effective settings, kernel sysctl hardening parameters, IPv6 nftables guard presence, and pending APT security/package upgrade counts over SSH.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      annotations: FORENSICS_READ_ANNOTATIONS,
    },
    async ({ targetId }) => {
      const resolved = await executor.resolveTargetTransport(targetId, 'hestia_security_posture');
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.runStaticHealthCheck) {
        return sshRequiredResult(
          target.id,
          'Inspecting host security posture requires an SSH target transport.',
        );
      }

      try {
        const res = await transport.runStaticHealthCheck({
          targetId: target.id,
          checkId: 'security_posture',
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: 65_536,
        });

        const sections = parseMarkerSections(res.stdout);
        const sshd: Record<string, string> = {};
        for (const rawLine of sections['SSHD'] ?? []) {
          const line = redactText(rawLine.trim(), secrets);
          if (!line) continue;
          const idx = line.search(/\s+/);
          if (idx > 0) {
            sshd[line.slice(0, idx).toLowerCase()] = line.slice(idx).trim();
          }
        }

        const sysctl: Record<string, string> = {};
        for (const rawLine of sections['SYSCTL'] ?? []) {
          const line = redactText(rawLine.trim(), secrets);
          const eqIndex = line.indexOf('=');
          if (eqIndex > 0) {
            sysctl[line.slice(0, eqIndex).trim()] = line.slice(eqIndex + 1).trim();
          }
        }

        const ipv6GuardPresent = hasIpv6FirewallGuard(sections['IPV6_GUARD'] ?? [], secrets);

        const aptKv = parseKeyValuePairs(sections['APT_UPGRADES'] ?? []);
        const aptPendingUpgrades =
          aptKv['pending'] && /^\d+$/.test(aptKv['pending'])
            ? Number.parseInt(aptKv['pending'], 10)
            : null;
        const aptSecurityUpgrades =
          aptKv['security'] && /^\d+$/.test(aptKv['security'])
            ? Number.parseInt(aptKv['security'], 10)
            : null;

        const textLines: string[] = [];
        if (versionDriftWarning) {
          textLines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        textLines.push(
          [
            `Security Posture (${target.id}):`,
            `- SSHD settings collected: ${Object.keys(sshd).length}`,
            `- Sysctl parameters collected: ${Object.keys(sysctl).length}`,
            `- IPv6 Guard (hestia_ipv6_guard): ${ipv6GuardPresent ? 'present' : 'absent'}`,
            `- APT pending upgrades: ${aptPendingUpgrades ?? 'unknown'} (security: ${aptSecurityUpgrades ?? 'unknown'})`,
          ].join('\n'),
        );

        return {
          content: [{ type: 'text', text: textLines.join('\n\n') }],
          structuredContent: {
            ok: res.ok,
            targetId: target.id,
            sshd,
            sysctl,
            ipv6GuardPresent,
            aptPendingUpgrades,
            aptSecurityUpgrades,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          ...(res.ok ? {} : { isError: true }),
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );

  server.registerTool(
    'hestia_crowdsec_status',
    {
      title: 'Inspect CrowdSec Decisions, Bouncers & Alerts',
      description:
        'Retrieve CrowdSec active decisions, registered bouncers, and recent alerts (JSON) over SSH, degrading gracefully if CrowdSec is not installed.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      annotations: FORENSICS_READ_ANNOTATIONS,
    },
    async ({ targetId }) => {
      const resolved = await executor.resolveTargetTransport(targetId, 'hestia_crowdsec_status');
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.runStaticHealthCheck) {
        return sshRequiredResult(
          target.id,
          'Inspecting CrowdSec status requires an SSH target transport.',
        );
      }

      try {
        const res = await transport.runStaticHealthCheck({
          targetId: target.id,
          checkId: 'crowdsec_status',
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: 131_072,
        });

        const trimmed = res.stdout.trim();
        if (trimmed === 'CROWDSEC_NOT_INSTALLED' || (!trimmed.includes('---DECISIONS---') && trimmed.includes('CROWDSEC_NOT_INSTALLED'))) {
          return {
            content: [
              {
                type: 'text',
                text: `CrowdSec Status (${target.id}): CrowdSec (cscli) is not installed on this host.`,
              },
            ],
            structuredContent: {
              ok: true,
              targetId: target.id,
              installed: false,
              decisions: [],
              bouncers: [],
              alerts: [],
              detectedVersion,
              ...(versionDriftWarning ? { versionDriftWarning } : {}),
            },
          };
        }

        const sections = parseMarkerSections(res.stdout);
        const parseArraySection = (name: string): unknown[] => {
          const parsed = safeJsonParse((sections[name] ?? []).join('\n'));
          const clean = redactJsonValue(parsed, secrets);
          return Array.isArray(clean) ? clean : [];
        };

        const decisions = parseArraySection('DECISIONS');
        const bouncers = parseArraySection('BOUNCERS');
        const alerts = parseArraySection('ALERTS');

        const textLines: string[] = [];
        if (versionDriftWarning) {
          textLines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        textLines.push(
          `CrowdSec Status (${target.id}): decisions=${decisions.length}, bouncers=${bouncers.length}, alerts=${alerts.length}.`,
        );

        return {
          content: [{ type: 'text', text: textLines.join('\n\n') }],
          structuredContent: {
            ok: res.ok,
            targetId: target.id,
            installed: true,
            decisionsCount: decisions.length,
            bouncersCount: bouncers.length,
            alertsCount: alerts.length,
            decisions,
            bouncers,
            alerts,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          ...(res.ok ? {} : { isError: true }),
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );

  server.registerTool(
    'hestia_fail2ban_jails',
    {
      title: 'Inspect Fail2Ban Jails & Bans',
      description:
        'List all active Fail2Ban jails or inspect a single jail status and banned IP list over SSH.',
      inputSchema: z.object({
        jail: z
          .string()
          .min(1)
          .max(64)
          .optional()
          .describe('Optional Fail2Ban jail name (lowercase alphanumeric, "_" or "-").'),
        targetId: targetIdField,
      }),
      annotations: FORENSICS_READ_ANNOTATIONS,
    },
    async ({ jail, targetId }) => {
      if (jail !== undefined && !FAIL2BAN_JAIL_REGEX.test(jail)) {
        return invalidArgsResult(
          'Invalid Fail2Ban jail name (must match /^[a-z0-9][a-z0-9_-]{0,63}$/).',
        );
      }

      const resolved = await executor.resolveTargetTransport(targetId, 'hestia_fail2ban_jails');
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh') {
        return sshRequiredResult(
          target.id,
          'Inspecting Fail2Ban jails requires an SSH target transport.',
        );
      }

      try {
        if (jail !== undefined) {
          if (!transport.inspectFail2banJail) {
            return sshRequiredResult(
              target.id,
              'Fail2Ban jail inspection requires an SSH target transport.',
            );
          }

          const res = await transport.inspectFail2banJail({
            targetId: target.id,
            jail,
            timeoutMs: target.policy.timeoutMs,
            maxOutputBytes: 65_536,
          });
          const cleanOut = redactText(res.stdout, secrets).trim();
          const cleanErr = redactText(res.stderr, secrets).trim();

          const numMatch = (pattern: RegExp): number | null => {
            const m = cleanOut.match(pattern);
            return m?.[1] ? Number.parseInt(m[1], 10) : null;
          };
          const currentlyFailed = numMatch(/Currently failed:\s*(\d+)/i);
          const totalFailed = numMatch(/Total failed:\s*(\d+)/i);
          const currentlyBanned = numMatch(/Currently banned:\s*(\d+)/i);
          const totalBanned = numMatch(/Total banned:\s*(\d+)/i);
          const bannedMatch = cleanOut.match(/Banned IP list:\s*(.*)/i);
          const bannedIps = bannedMatch?.[1]
            ? bannedMatch[1]
                .trim()
                .split(/\s+/)
                .filter((ip) => ip.length > 0)
            : [];

          const textLines: string[] = [];
          if (versionDriftWarning) {
            textLines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
          }
          textLines.push(
            `Fail2Ban Jail "${jail}" (${target.id}): currentlyBanned=${currentlyBanned ?? 'unknown'}, totalBanned=${totalBanned ?? 'unknown'}.`,
          );
          if (cleanOut.length > 0) {
            textLines.push(wrapUntrustedOutput(`fail2ban:${jail}`, cleanOut));
          }

          return {
            content: [{ type: 'text', text: textLines.join('\n\n') }],
            structuredContent: {
              ok: res.ok,
              targetId: target.id,
              available: res.ok,
              jail,
              currentlyFailed,
              totalFailed,
              currentlyBanned,
              totalBanned,
              bannedIps,
              ...(cleanErr.length > 0 ? { stderr: cleanErr } : {}),
              detectedVersion,
              ...(versionDriftWarning ? { versionDriftWarning } : {}),
            },
            ...(res.ok ? {} : { isError: true }),
          };
        }

        if (!transport.runStaticHealthCheck) {
          return sshRequiredResult(
            target.id,
            'Listing Fail2Ban jails requires an SSH target transport.',
          );
        }

        const res = await transport.runStaticHealthCheck({
          targetId: target.id,
          checkId: 'fail2ban_status',
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: 16_384,
        });
        const cleanOut = redactText(res.stdout, secrets).trim();
        if (cleanOut === 'FAIL2BAN_UNAVAILABLE') {
          return {
            content: [
              {
                type: 'text',
                text: `Fail2Ban Status (${target.id}): Fail2Ban service is unavailable on this host.`,
              },
            ],
            structuredContent: {
              ok: true,
              targetId: target.id,
              available: false,
              jails: [],
              detectedVersion,
              ...(versionDriftWarning ? { versionDriftWarning } : {}),
            },
          };
        }

        const jailListMatch = cleanOut.match(/Jail list:\s*(.+)/i);
        const jails = jailListMatch?.[1]
          ? jailListMatch[1]
              .split(',')
              .map((entry) => entry.trim())
              .filter((entry) => entry.length > 0)
          : [];

        return {
          content: [
            {
              type: 'text',
              text: `Fail2Ban Jails (${target.id}, count=${jails.length}): ${jails.join(', ') || 'none'}`,
            },
          ],
          structuredContent: {
            ok: res.ok,
            targetId: target.id,
            available: res.ok,
            jailCount: jails.length,
            jails,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          ...(res.ok ? {} : { isError: true }),
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );

  server.registerTool(
    'hestia_php_fpm_status',
    {
      title: 'Inspect PHP-FPM Pools & INI Limits',
      description:
        'Check installed PHP-FPM service states, running worker counts, and key php.ini limits (disable_functions, memory_limit, max_execution_time) over SSH.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      annotations: FORENSICS_READ_ANNOTATIONS,
    },
    async ({ targetId }) => {
      const resolved = await executor.resolveTargetTransport(targetId, 'hestia_php_fpm_status');
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.runStaticHealthCheck) {
        return sshRequiredResult(
          target.id,
          'Inspecting PHP-FPM status requires an SSH target transport.',
        );
      }

      try {
        const res = await transport.runStaticHealthCheck({
          targetId: target.id,
          checkId: 'php_fpm_status',
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: 65_536,
        });

        const sections = parseMarkerSections(res.stdout);
        const services: Array<{ service: string; state: string }> = [];
        for (const rawLine of sections['SERVICES'] ?? []) {
          const line = redactText(rawLine.trim(), secrets);
          if (!line) continue;
          const [service, state] = line.split(/\s+/, 2);
          if (service) {
            services.push({ service, state: state ?? 'unknown' });
          }
        }

        const processes: Array<{ count: number; command: string }> = [];
        let totalWorkers = 0;
        for (const rawLine of sections['PROCESSES'] ?? []) {
          const line = redactText(rawLine.trim(), secrets);
          const match = line.match(/^(\d+)\s+(.+)$/);
          if (match?.[1] && match[2]) {
            const count = Number.parseInt(match[1], 10);
            totalWorkers += count;
            processes.push({ count, command: match[2].trim() });
          }
        }

        const iniSettings: Array<{ file: string; directive: string; value: string }> = [];
        for (const rawLine of sections['INI'] ?? []) {
          const line = redactText(rawLine.trim(), secrets);
          const colonIdx = line.indexOf(':');
          if (colonIdx <= 0) continue;
          const file = line.slice(0, colonIdx).trim();
          const rest = line.slice(colonIdx + 1).trim();
          const eqIdx = rest.indexOf('=');
          if (eqIdx > 0) {
            iniSettings.push({
              file,
              directive: rest.slice(0, eqIdx).trim(),
              value: rest.slice(eqIdx + 1).trim(),
            });
          }
        }

        const textLines: string[] = [];
        if (versionDriftWarning) {
          textLines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        textLines.push(
          [
            `PHP-FPM Status (${target.id}):`,
            `- Services: ${services.map((s) => `${s.service}=${s.state}`).join(', ') || 'none detected'}`,
            `- Total worker processes: ${totalWorkers}`,
            `- INI entries collected: ${iniSettings.length}`,
          ].join('\n'),
        );

        return {
          content: [{ type: 'text', text: textLines.join('\n\n') }],
          structuredContent: {
            ok: res.ok,
            targetId: target.id,
            services,
            processes,
            totalWorkers,
            iniSettings,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          ...(res.ok ? {} : { isError: true }),
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );

  server.registerTool(
    'hestia_web_attack_digest',
    {
      title: 'Web Access Attack Digest',
      description:
        'Summarize HTTP 5xx responses, wp-login.php and xmlrpc.php hits, and top source IPs from domain access logs (single domain or server-wide) over SSH.',
      inputSchema: z.object({
        domain: z
          .string()
          .max(255)
          .optional()
          .describe('Optional domain to summarize (otherwise aggregates recent lines across domain access logs).'),
        targetId: targetIdField,
      }),
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_web_attack_digest,
      annotations: FORENSICS_READ_ANNOTATIONS,
    },
    async ({ domain, targetId }) => {
      let validatedDomain: string | undefined;
      if (domain !== undefined) {
        const domainCheck = validateArgValue('domain', domain);
        if (!domainCheck.ok || domainCheck.value.startsWith('*.')) {
          return invalidArgsResult(
            domainCheck.ok
              ? 'Wildcard domains are not allowed for web attack digest.'
              : `Invalid domain: ${domainCheck.error}`,
          );
        }
        validatedDomain = domainCheck.value;
      }

      const resolved = await executor.resolveTargetTransport(targetId, 'hestia_web_attack_digest');
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh') {
        return sshRequiredResult(
          target.id,
          'Generating a web attack digest requires an SSH target transport.',
        );
      }

      try {
        if (validatedDomain) {
          if (!transport.readDiagnosticLog) {
            return sshRequiredResult(
              target.id,
              'Reading domain access logs requires an SSH target transport.',
            );
          }

          if (
            target.policy.allowedDomains !== undefined &&
            !isDomainAllowedByScope(validatedDomain, target.policy.allowedDomains)
          ) {
            const reason = `Domain "${validatedDomain}" is outside allowedDomains scope on target "${target.id}".`;
            return {
              content: [{ type: 'text', text: reason }],
              structuredContent: {
                ok: false,
                targetId: target.id,
                scope: 'domain',
                domain: validatedDomain,
                reasonCode: 'SCOPE_DENIED',
                reason,
              },
              isError: true,
            };
          }

          if (
            hasActiveUserScope(target.policy) &&
            (target.policy.allowedUsers !== undefined || target.policy.deniedUsers !== undefined)
          ) {
            let resolvedOwner: string | undefined;
            try {
              const ownerRes = await executeCatalogRead({
                transport,
                target,
                commandName: 'v-search-domain-owner',
                args: [validatedDomain, 'web'],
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
              const reason = `Unable to verify owner of domain "${validatedDomain}" against user scope on target "${target.id}".`;
              return {
                content: [{ type: 'text', text: reason }],
                structuredContent: {
                  ok: false,
                  targetId: target.id,
                  scope: 'domain',
                  domain: validatedDomain,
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
                  scope: 'domain',
                  domain: validatedDomain,
                  reasonCode: 'SCOPE_DENIED',
                  reason: userAllowed.reason,
                },
                isError: true,
              };
            }
          }

          const [accessRes, errorRes] = await Promise.all([
            transport.readDiagnosticLog({
              targetId: target.id,
              logId: 'domain-access',
              domain: validatedDomain,
              lines: 200,
              timeoutMs: target.policy.timeoutMs,
              maxOutputBytes: 131_072,
            }),
            transport
              .readDiagnosticLog({
                targetId: target.id,
                logId: 'domain-error',
                domain: validatedDomain,
                lines: 100,
                timeoutMs: target.policy.timeoutMs,
                maxOutputBytes: 65_536,
              })
              .catch(() => undefined),
          ]);

          const accessLines = extractStdoutLines(accessRes, secrets);
          const errorLines = errorRes && errorRes.ok ? extractStdoutLines(errorRes, secrets) : [];
          const summary = summarizeAccessLogLines(accessLines, secrets);

          return {
            content: [
              {
                type: 'text',
                text: `Web Attack Digest (${target.id}, domain=${validatedDomain}): lines=${summary.totalLines}, 5xx=${summary.status5xx}, wp-login=${summary.wpLoginHits}, xmlrpc=${summary.xmlrpcHits}, errorLines=${errorLines.length}, topIps=${summary.topIps.length}.`,
              },
            ],
            structuredContent: {
              ok: accessRes.ok,
              targetId: target.id,
              scope: 'domain',
              domain: validatedDomain,
              ...summary,
              errorLinesCount: errorLines.length,
              detectedVersion,
              ...(versionDriftWarning ? { versionDriftWarning } : {}),
            },
            ...(accessRes.ok ? {} : { isError: true }),
          };
        }

        if (!transport.runStaticHealthCheck) {
          return sshRequiredResult(
            target.id,
            'Running the web attack digest requires an SSH target transport.',
          );
        }

        const res = await transport.runStaticHealthCheck({
          targetId: target.id,
          checkId: 'web_attack_digest',
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: 65_536,
        });

        const topMarker = '---TOP_IPS---';
        const markerIndex = res.stdout.indexOf(topMarker);
        const headerPart = markerIndex >= 0 ? res.stdout.slice(0, markerIndex) : res.stdout;
        const topIpsPart = markerIndex >= 0 ? res.stdout.slice(markerIndex + topMarker.length) : '';
        const kv = parseKeyValuePairs(headerPart.split(/\r?\n/));

        const parseIntOrZero = (val: string | undefined): number =>
          val && /^\d+$/.test(val) ? Number.parseInt(val, 10) : 0;

        const totalLines = parseIntOrZero(kv['total_lines']);
        const status5xx = parseIntOrZero(kv['status_5xx']);
        const wpLoginHits = parseIntOrZero(kv['wp_login_hits']);
        const xmlrpcHits = parseIntOrZero(kv['xmlrpc_hits']);
        const topIps = parseTopIpsFromDigest(topIpsPart.split(/\r?\n/), secrets);

        return {
          content: [
            {
              type: 'text',
              text: `Web Attack Digest (${target.id}, server-wide): lines=${totalLines}, 5xx=${status5xx}, wp-login=${wpLoginHits}, xmlrpc=${xmlrpcHits}, topIps=${topIps.length}.`,
            },
          ],
          structuredContent: {
            ok: res.ok,
            targetId: target.id,
            scope: 'global',
            totalLines,
            status5xx,
            wpLoginHits,
            xmlrpcHits,
            topIps,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          ...(res.ok ? {} : { isError: true }),
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );

  server.registerTool(
    'hestia_wordpress_audit',
    {
      title: 'Audit WordPress Domain Metadata',
      description:
        'Audit WordPress domain filesystem security metadata over SSH (XML-RPC block templates, wp-config.php and .htaccess permissions, exposed backup/archive filenames, and root-owned entries) without ever reading file contents.',
      inputSchema: z.object({
        user: z.string().min(1).max(64).describe('HestiaCP username owning the domain.'),
        domain: z.string().max(255).describe('Domain name to audit.'),
        targetId: targetIdField,
      }),
      annotations: FORENSICS_READ_ANNOTATIONS,
    },
    async ({ user, domain, targetId }, ctx) => {
      const userCheck = validateArgValue('user', user);
      if (!userCheck.ok) {
        return invalidArgsResult(`Invalid user: ${userCheck.error}`);
      }
      const domainCheck = validateArgValue('domain', domain);
      if (!domainCheck.ok || domainCheck.value.startsWith('*.')) {
        return invalidArgsResult(
          domainCheck.ok
            ? 'Wildcard domains are not allowed for WordPress audit.'
            : `Invalid domain: ${domainCheck.error}`,
        );
      }

      const resolved = await executor.resolveTargetTransport(targetId, 'hestia_wordpress_audit');
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      const scopeDenied = evaluateSubjectScope({
        target,
        commandName: 'hestia_wordpress_audit',
        risk: 'read',
        users: [userCheck.value],
        domains: [domainCheck.value],
      });
      if (scopeDenied) {
        return {
          content: [{ type: 'text', text: scopeDenied.reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            user: userCheck.value,
            domain: domainCheck.value,
            reasonCode: 'SCOPE_DENIED',
            reason: scopeDenied.reason,
          },
          isError: true,
        };
      }
      if (transport.kind !== 'ssh' || !transport.auditWordPressDomain) {
        return sshRequiredResult(
          target.id,
          'WordPress filesystem metadata audit requires an SSH target transport.',
        );
      }

      try {
        await reportToolProgress(ctx, 0, 2, 'Auditing WordPress domain metadata', secrets);
        const res = await transport.auditWordPressDomain({
          targetId: target.id,
          user: userCheck.value,
          domain: domainCheck.value,
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: 65_536,
        });
        await reportToolProgress(ctx, 2, 2, 'Completed WordPress metadata audit', secrets);

        if (res.stdout.trim() === 'PUBLIC_HTML_MISSING') {
          return {
            content: [
              {
                type: 'text',
                text: `WordPress Audit (${userCheck.value}/${domainCheck.value}): public_html directory was not found.`,
              },
            ],
            structuredContent: {
              ok: true,
              targetId: target.id,
              user: userCheck.value,
              domain: domainCheck.value,
              publicHtmlExists: false,
              xmlrpcBlocked: false,
              wpConfigPermsOk: false,
              htaccessPermsOk: false,
              exposedFiles: [],
              exposedFilesCount: 0,
              rootOwnedFilesCount: 0,
              duplicateSalts: {
                checked: false,
                saltHash: null,
                hasDuplicates: false,
                duplicateDomains: [],
              },
              issues: ['public_html directory was not found'],
              detectedVersion,
              ...(versionDriftWarning ? { versionDriftWarning } : {}),
            },
          };
        }

        const sections = parseMarkerSections(res.stdout);
        const xmlrpcKv = parseKeyValuePairs(sections['XMLRPC'] ?? []);
        const statKv = parseKeyValuePairs(sections['STAT'] ?? []);
        const xmlrpcSslBlocked = xmlrpcKv['ssl_xmlrpc'] === '1';
        const xmlrpcPlainBlocked = xmlrpcKv['plain_xmlrpc'] === '1';
        const xmlrpcBlocked = xmlrpcSslBlocked || xmlrpcPlainBlocked;

        const wpConfigCheck = isPermissionsSafe(
          statKv['wp_config'] ?? 'missing',
          userCheck.value,
          true,
          false,
        );
        const htaccessRaw = statKv['htaccess'] ?? 'missing';
        const htaccessCheck =
          htaccessRaw === 'missing'
            ? { present: false, ok: true, detail: 'missing' }
            : isPermissionsSafe(htaccessRaw, userCheck.value, true, true);

        const exposedFiles = (sections['EXPOSED_FILES'] ?? [])
          .map((line) => redactText(line.trim(), secrets))
          .filter((line) => line.length > 0)
          .slice(0, 30);

        const exposedCountRaw = (sections['EXPOSED_COUNT'] ?? []).join('').trim();
        const exposedFilesCount = /^\d+$/.test(exposedCountRaw)
          ? Number.parseInt(exposedCountRaw, 10)
          : exposedFiles.length;

        const rootCountRaw = (sections['ROOT_OWNED_COUNT'] ?? []).join('').trim();
        const rootOwnedFilesCount = /^\d+$/.test(rootCountRaw)
          ? Number.parseInt(rootCountRaw, 10)
          : 0;

        const issues: string[] = [];
        if (!xmlrpcBlocked) {
          issues.push('XML-RPC Nginx block template (nginx.ssl.conf_xmlrpc / nginx.conf_xmlrpc) is missing.');
        }
        if (!wpConfigCheck.present) {
          issues.push('wp-config.php was not found in public_html.');
        } else if (!wpConfigCheck.ok) {
          issues.push(`wp-config.php permissions/ownership need hardening (${wpConfigCheck.detail}).`);
        }
        if (htaccessCheck.present && !htaccessCheck.ok) {
          issues.push(`.htaccess permissions/ownership need hardening (${htaccessCheck.detail}).`);
        }
        if (exposedFilesCount > 0) {
          issues.push(`Found ${exposedFilesCount} exposed backup/archive file(s) under public_html.`);
        }
        if (rootOwnedFilesCount > 0) {
          issues.push(`Found ${rootOwnedFilesCount} root-owned entry/entries under public_html.`);
        }

        let duplicateSalts: {
          readonly checked: boolean;
          readonly saltHash: string | null;
          readonly hasDuplicates: boolean;
          readonly duplicateDomains: readonly string[];
        } = {
          checked: false,
          saltHash: null,
          hasDuplicates: false,
          duplicateDomains: [],
        };

        if (transport.executeRegisteredProbe) {
          try {
            const saltProbeRes = await transport.executeRegisteredProbe({
              targetId: target.id,
              probeId: OPS_PROBE_IDS.wpSaltHashes,
              timeoutMs: target.policy.timeoutMs,
              maxOutputBytes: 65_536,
            });
            if (saltProbeRes.ok) {
              duplicateSalts = parseWpSaltDuplicateSummary({
                rawStdout: saltProbeRes.stdout,
                targetUser: userCheck.value,
                targetDomain: domainCheck.value,
                policy: target.policy,
                secrets,
              });
            }
          } catch {
            // Degrade cleanly if probe or OS profile check is unavailable in limited mocks.
          }
        }

        if (duplicateSalts.hasDuplicates) {
          issues.push(
            `wp-config.php shares identical WordPress salt hashes with: ${duplicateSalts.duplicateDomains.join(', ')}.`,
          );
        }

        const textLines: string[] = [];
        if (versionDriftWarning) {
          textLines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        textLines.push(
          [
            `WordPress Audit (${userCheck.value}/${domainCheck.value} on ${target.id}):`,
            `- xmlrpcBlocked: ${xmlrpcBlocked} (ssl=${xmlrpcSslBlocked}, plain=${xmlrpcPlainBlocked})`,
            `- wpConfigPermsOk: ${wpConfigCheck.ok} (${wpConfigCheck.detail})`,
            `- htaccessPermsOk: ${htaccessCheck.ok} (${htaccessCheck.detail})`,
            `- exposedFilesCount: ${exposedFilesCount}`,
            `- rootOwnedFilesCount: ${rootOwnedFilesCount}`,
            `- duplicateSalts: checked=${duplicateSalts.checked}, hasDuplicates=${duplicateSalts.hasDuplicates}${duplicateSalts.duplicateDomains.length > 0 ? ` (${duplicateSalts.duplicateDomains.join(', ')})` : ''}`,
            `- Issues (${issues.length}): ${issues.join(' | ') || 'none'}`,
          ].join('\n'),
        );

        return {
          content: [{ type: 'text', text: textLines.join('\n\n') }],
          structuredContent: {
            ok: res.ok,
            targetId: target.id,
            user: userCheck.value,
            domain: domainCheck.value,
            publicHtmlExists: true,
            xmlrpcBlocked,
            xmlrpcSslBlocked,
            xmlrpcPlainBlocked,
            wpConfigPermsOk: wpConfigCheck.ok,
            wpConfigStat: wpConfigCheck.detail,
            htaccessPermsOk: htaccessCheck.ok,
            htaccessStat: htaccessCheck.detail,
            exposedFiles,
            exposedFilesCount,
            rootOwnedFilesCount,
            duplicateSalts,
            issues,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          ...(res.ok ? {} : { isError: true }),
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );

  registerDocrootExposureTool(server, executor);
  registerWebTemplateAuditTool(server, executor);
  registerPhpErrorDigestTool(server, executor);
}
