import { isIPv6 } from 'node:net';
import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import type { TargetConfig } from '../../config/env.js';
import { TOOL_OUTPUT_SCHEMAS } from '../../protocol/output-schemas.js';
import { redactError, redactText } from '../../security/redact.js';
import { isValidCanonicalIpv4, validateArgValue } from '../../security/validators.js';
import { OPS_PROBE_IDS, registerOpsProbes } from '../../transport/ssh/ops-probes.js';
import type { HestiaTransport } from '../../transport/types.js';
import type { HestiaExecutor } from '../executor.js';
import { reportToolProgress } from '../mcp-context.js';
import {
  executeCatalogRead,
  extractParsedRecord,
  invalidArgsResult,
  parseMarkerSections,
  sshRequiredResult,
  targetIdField,
  transportErrorResult,
  wrapUntrustedOutput,
} from '../shared.js';

registerOpsProbes();

export const DOCROOT_EXPOSURE_TOOL_COUNT = 1;

const MAX_HTTP_HEAD_CHECKS = 15;

const DOCROOT_READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

export type ExposureSeverity = 'critical' | 'high' | 'medium';
export type ExposureHttpStatus = 'exposed' | 'present-but-blocked' | 'not-probed';

export interface DocrootExposureFinding {
  readonly user: string;
  readonly domain: string;
  readonly path: string;
  readonly kind:
    | 'env_file'
    | 'git_metadata'
    | 'private_key'
    | 'wp_config_backup'
    | 'sql_dump'
    | 'backup_file'
    | 'archive_file'
    | 'root_owned'
    | 'writable_htaccess';
  readonly severity: ExposureSeverity;
  readonly mode: string;
  readonly ownerGroup: string;
  readonly sizeBytes: number;
  readonly httpStatus: ExposureHttpStatus;
  readonly httpCode: number | null;
  readonly resolvedIp: string;
  readonly fallbackUsed: boolean;
}

interface ScannedTargetDomain {
  readonly user: string;
  readonly domain: string;
  readonly resolvedIp: string;
  readonly fallbackUsed: boolean;
}

function isCanonicalHostIp(ip: string): boolean {
  return isValidCanonicalIpv4(ip) || (isIPv6(ip) && !ip.includes('%'));
}

function resolveIpFromDomainEntry(
  rawEntry: unknown,
  allowedHostIps: ReadonlySet<string>,
): { readonly resolvedIp: string; readonly fallbackUsed: boolean } {
  if (rawEntry !== null && typeof rawEntry === 'object' && !Array.isArray(rawEntry)) {
    const rawIp = (rawEntry as Record<string, unknown>)['IP'];
    if (typeof rawIp === 'string') {
      const candidate = rawIp.trim();
      if (isCanonicalHostIp(candidate) && allowedHostIps.has(candidate)) {
        return { resolvedIp: candidate, fallbackUsed: false };
      }
    }
  }
  return { resolvedIp: '127.0.0.1', fallbackUsed: true };
}

function classifyFileKind(relPath: string): {
  readonly kind: DocrootExposureFinding['kind'];
  readonly severity: ExposureSeverity;
  readonly webReachable: boolean;
} {
  const lower = relPath.toLowerCase();
  const base = lower.split('/').pop() ?? lower;

  if (base === '.env' || base.startsWith('.env.')) {
    return { kind: 'env_file', severity: 'critical', webReachable: true };
  }
  if (lower.includes('.git/') || lower.endsWith('/.git') || base === '.git') {
    return {
      kind: 'git_metadata',
      severity: 'critical',
      webReachable: !lower.endsWith('/.git') && base !== '.git',
    };
  }
  if (base.endsWith('.key') || base.endsWith('.pem')) {
    return { kind: 'private_key', severity: 'critical', webReachable: true };
  }
  if (base.startsWith('wp-config.php.bak') || base === 'wp-config.php~') {
    return { kind: 'wp_config_backup', severity: 'critical', webReachable: true };
  }
  if (base.endsWith('.sql') || base.endsWith('.sql.gz')) {
    return { kind: 'sql_dump', severity: 'high', webReachable: true };
  }
  if (
    base.endsWith('.bak') ||
    base.includes('.bak.') ||
    base.includes('.backup') ||
    base.endsWith('.old')
  ) {
    return { kind: 'backup_file', severity: 'high', webReachable: true };
  }
  return { kind: 'archive_file', severity: 'medium', webReachable: true };
}

/**
 * Classifies an HTTP HEAD status code into exposed, present-but-blocked, or not-probed.
 */
export function classifyHttpHeadExposure(httpCode: number | null): ExposureHttpStatus {
  if (httpCode === null || !Number.isFinite(httpCode) || httpCode <= 0) {
    return 'not-probed';
  }
  if (httpCode >= 200 && httpCode < 300) {
    return 'exposed';
  }
  return 'present-but-blocked';
}

function parseHttpHeadCode(lines: readonly string[]): number | null {
  for (const raw of lines) {
    const match = raw.match(/__HTTP_CODE__(\d{3})/);
    if (match?.[1]) {
      const code = Number.parseInt(match[1], 10);
      return Number.isFinite(code) ? code : null;
    }
  }
  for (const raw of lines) {
    const statusMatch = raw.match(/^HTTP\/\S+\s+(\d{3})\b/i);
    if (statusMatch?.[1]) {
      const code = Number.parseInt(statusMatch[1], 10);
      return Number.isFinite(code) ? code : null;
    }
  }
  return null;
}

async function enumerateTargets(options: {
  readonly transport: HestiaTransport;
  readonly target: TargetConfig;
  readonly secrets: readonly string[];
  readonly user?: string;
  readonly domain?: string;
  readonly maxDomains: number;
}): Promise<{
  readonly targets: readonly ScannedTargetDomain[];
  readonly errors: readonly string[];
  readonly truncated: boolean;
}> {
  const { transport, target, secrets, user, domain, maxDomains } = options;
  const errors: string[] = [];
  const allowedHostIps = new Set<string>();

  try {
    const sysIpsRes = await executeCatalogRead({
      transport,
      target,
      commandName: 'v-list-sys-ips',
      args: ['json'],
    });
    const sysIpsMap = sysIpsRes.ok ? extractParsedRecord(sysIpsRes, secrets) : undefined;
    if (sysIpsMap) {
      for (const rawIp of Object.keys(sysIpsMap)) {
        const candidate = rawIp.trim();
        if (isCanonicalHostIp(candidate)) {
          allowedHostIps.add(candidate);
        }
      }
    }
  } catch (error) {
    errors.push(`v-list-sys-ips: ${redactError(error, secrets)}`);
  }

  let users: string[] = [];
  if (user) {
    users = [user];
  } else {
    try {
      const usersRes = await executeCatalogRead({
        transport,
        target,
        commandName: 'v-list-users',
        args: ['json'],
      });
      const usersMap = usersRes.ok ? extractParsedRecord(usersRes, secrets) : undefined;
      if (usersRes.ok && usersMap) {
        users = Object.keys(usersMap).filter((u) => validateArgValue('user', u).ok);
      } else {
        errors.push(
          `v-list-users: ${redactText(usersRes.stderr.trim() || `exit ${usersRes.exitCode}`, secrets)}`,
        );
      }
    } catch (error) {
      errors.push(`v-list-users: ${redactError(error, secrets)}`);
    }
  }

  const collected: ScannedTargetDomain[] = [];
  let truncated = false;

  for (const account of users) {
    if (!domain && collected.length >= maxDomains) {
      truncated = true;
      break;
    }
    try {
      const webRes = await executeCatalogRead({
        transport,
        target,
        commandName: 'v-list-web-domains',
        args: [account, 'json'],
      });
      const webMap = webRes.ok ? extractParsedRecord(webRes, secrets) : undefined;
      if (!webMap) {
        if (!webRes.ok) {
          errors.push(
            `v-list-web-domains(${account}): ${redactText(webRes.stderr.trim() || `exit ${webRes.exitCode}`, secrets)}`,
          );
        }
        continue;
      }

      for (const [domainName, rawEntry] of Object.entries(webMap)) {
        if (!validateArgValue('domain', domainName).ok || domainName.startsWith('*.')) {
          continue;
        }
        if (domain && domainName !== domain) {
          continue;
        }
        const resolved = resolveIpFromDomainEntry(rawEntry, allowedHostIps);
        collected.push({
          user: account,
          domain: domainName,
          resolvedIp: resolved.resolvedIp,
          fallbackUsed: resolved.fallbackUsed,
        });
        if (domain) {
          return { targets: collected, errors, truncated: false };
        }
        if (collected.length >= maxDomains) {
          truncated = Object.keys(webMap).length > collected.length || users.indexOf(account) < users.length - 1;
          break;
        }
      }
    } catch (error) {
      errors.push(`v-list-web-domains(${account}): ${redactError(error, secrets)}`);
    }
  }

  if (user && domain && collected.length === 0) {
    collected.push({
      user,
      domain,
      resolvedIp: '127.0.0.1',
      fallbackUsed: true,
    });
  }

  return { targets: collected, errors, truncated };
}

/**
 * Registers the read-only `hestia_docroot_exposure_scan` forensics tool.
 */
export function registerDocrootExposureTool(
  server: McpServer,
  executor: HestiaExecutor,
): void {
  server.registerTool(
    'hestia_docroot_exposure_scan',
    {
      title: 'Scan Docroots for Exposed Secrets & Backups',
      description:
        'Scan HestiaCP domain public_html directories using metadata/filenames only (never reads file contents) for .env, .git, SQL dumps, backups, archives, keys, root-owned files, or world-writable .htaccess, and confirm critical/high exposure via pinned HTTP HEAD.',
      inputSchema: z.object({
        user: z
          .string()
          .min(1)
          .max(64)
          .optional()
          .describe('Optional HestiaCP username to scope the scan.'),
        domain: z
          .string()
          .max(255)
          .optional()
          .describe('Optional non-wildcard domain name to scan.'),
        maxDomains: z
          .number()
          .int()
          .min(1)
          .max(30)
          .optional()
          .describe('Maximum number of web domains to scan (1-30, default 10).'),
        confirmHttp: z
          .boolean()
          .optional()
          .describe('Run pinned local HTTP HEAD checks on critical/high findings (default true).'),
        targetId: targetIdField,
      }),
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_docroot_exposure_scan,
      annotations: DOCROOT_READ_ANNOTATIONS,
    },
    async ({ user, domain, maxDomains, confirmHttp, targetId }, ctx) => {
      let validatedUser: string | undefined;
      if (user !== undefined) {
        const check = validateArgValue('user', user);
        if (!check.ok) {
          return invalidArgsResult(`Invalid user: ${check.error}`);
        }
        validatedUser = check.value;
      }

      let validatedDomain: string | undefined;
      if (domain !== undefined) {
        const check = validateArgValue('domain', domain);
        if (!check.ok || check.value.startsWith('*.')) {
          return invalidArgsResult(
            check.ok
              ? 'Wildcard domains are not allowed for docroot exposure scan.'
              : `Invalid domain: ${check.error}`,
          );
        }
        validatedDomain = check.value;
      }

      const effectiveMax = maxDomains ?? 10;
      const shouldConfirmHttp = confirmHttp ?? true;

      const resolved = await executor.resolveTargetTransport(
        targetId,
        'hestia_docroot_exposure_scan',
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.executeRegisteredProbe) {
        return sshRequiredResult(
          target.id,
          'Docroot exposure scanning requires an SSH target transport.',
        );
      }

      try {
        await reportToolProgress(ctx, 0, 3, 'Enumerating target web domains', secrets);
        const enumeration = await enumerateTargets({
          transport,
          target,
          secrets,
          user: validatedUser,
          domain: validatedDomain,
          maxDomains: effectiveMax,
        });

        if (enumeration.targets.length === 0) {
          await reportToolProgress(ctx, 3, 3, 'No matching web domains found', secrets);
          return {
            content: [
              {
                type: 'text',
                text: `Docroot Exposure Scan (${target.id}): 0 matching web domain(s) found.`,
              },
            ],
            structuredContent: {
              ok: true,
              targetId: target.id,
              scannedDomains: [],
              totalDomains: 0,
              findings: [],
              summary: { total: 0, critical: 0, high: 0, medium: 0, exposed: 0, blocked: 0 },
              ...(enumeration.errors.length > 0 ? { enumerationErrors: enumeration.errors } : {}),
              detectedVersion,
              ...(versionDriftWarning ? { versionDriftWarning } : {}),
            },
          };
        }

        await reportToolProgress(
          ctx,
          1,
          3,
          `Scanning metadata for ${enumeration.targets.length} domain(s)`,
          secrets,
        );

        const scanResult = await transport.executeRegisteredProbe({
          targetId: target.id,
          probeId: OPS_PROBE_IDS.docrootExposureScan,
          params: {
            targets: enumeration.targets.map((entry) => `${entry.user}:${entry.domain}`),
          },
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: Math.min(target.policy.maxOutputBytes, 262_144),
        });

        const sections = parseMarkerSections(
          redactText(scanResult.stdout, secrets),
          /^---([A-Za-z0-9_.:-]+)---$/,
        );

        const findings: DocrootExposureFinding[] = [];
        const scannedDomains: Array<{
          readonly user: string;
          readonly domain: string;
          readonly publicHtmlExists: boolean;
          readonly resolvedIp: string;
          readonly fallbackUsed: boolean;
        }> = [];

        const headCandidates: Array<{
          findingIndex: number;
          domain: string;
          resolveIp: string;
          relPath: string;
        }> = [];

        for (const item of enumeration.targets) {
          const sectionLines = sections[`DOCROOT:${item.user}:${item.domain}`] ?? [];
          const exists = !sectionLines.some((l) => l.trim() === 'EXISTS=0');
          scannedDomains.push({
            user: item.user,
            domain: item.domain,
            publicHtmlExists: exists,
            resolvedIp: item.resolvedIp,
            fallbackUsed: item.fallbackUsed,
          });
          if (!exists) {
            continue;
          }

          const seenPaths = new Set<string>();
          for (const rawLine of sectionLines) {
            const line = rawLine.trim();
            if (!line || line.startsWith('EXISTS=')) continue;
            const parts = line.split('|');
            if (parts.length < 5) continue;
            const tag = parts[0]!;
            const relPath = parts[1]!;
            const mode = parts[2] || 'unknown';
            const ownerGroup = parts[3] || 'unknown';
            const parsedSize = Number.parseInt(parts[4]!, 10);
            const sizeBytes = Number.isFinite(parsedSize) ? parsedSize : 0;
            const dedupeKey = `${tag}:${relPath}`;
            if (seenPaths.has(dedupeKey)) continue;
            seenPaths.add(dedupeKey);

            if (tag === 'FILE' || tag === 'GITDIR') {
              const classified = classifyFileKind(relPath);
              const idx = findings.length;
              findings.push({
                user: item.user,
                domain: item.domain,
                path: relPath,
                kind: classified.kind,
                severity: classified.severity,
                mode,
                ownerGroup,
                sizeBytes,
                httpStatus: 'not-probed',
                httpCode: null,
                resolvedIp: item.resolvedIp,
                fallbackUsed: item.fallbackUsed,
              });

              if (
                shouldConfirmHttp &&
                classified.webReachable &&
                (classified.severity === 'critical' || classified.severity === 'high') &&
                headCandidates.length < MAX_HTTP_HEAD_CHECKS &&
                !relPath.includes('..')
              ) {
                headCandidates.push({
                  findingIndex: idx,
                  domain: item.domain,
                  resolveIp: item.resolvedIp,
                  relPath: relPath.replace(/^\/+/, ''),
                });
              }
            } else if (tag === 'ROOT') {
              findings.push({
                user: item.user,
                domain: item.domain,
                path: relPath,
                kind: 'root_owned',
                severity: 'medium',
                mode,
                ownerGroup,
                sizeBytes,
                httpStatus: 'not-probed',
                httpCode: null,
                resolvedIp: item.resolvedIp,
                fallbackUsed: item.fallbackUsed,
              });
            } else if (tag === 'HTACCESS') {
              findings.push({
                user: item.user,
                domain: item.domain,
                path: relPath,
                kind: 'writable_htaccess',
                severity: 'high',
                mode,
                ownerGroup,
                sizeBytes,
                httpStatus: 'not-probed',
                httpCode: null,
                resolvedIp: item.resolvedIp,
                fallbackUsed: item.fallbackUsed,
              });
            }
          }
        }

        if (shouldConfirmHttp && headCandidates.length > 0) {
          await reportToolProgress(
            ctx,
            2,
            3,
            `Verifying ${headCandidates.length} critical/high finding(s) via pinned HTTP HEAD`,
            secrets,
          );
          const headRes = await transport.executeRegisteredProbe({
            targetId: target.id,
            probeId: OPS_PROBE_IDS.docrootHttpHead,
            params: {
              checks: headCandidates.map((c) => `${c.domain}|${c.resolveIp}|${c.relPath}`),
            },
            timeoutMs: target.policy.timeoutMs,
            maxOutputBytes: 65_536,
          });
          const headSections = parseMarkerSections(
            redactText(headRes.stdout, secrets),
            /^---([A-Za-z0-9_.:-]+)---$/,
          );

          for (let i = 0; i < headCandidates.length; i += 1) {
            const candidate = headCandidates[i]!;
            const code = parseHttpHeadCode(headSections[`HEAD:${i}`] ?? []);
            const httpStatus = classifyHttpHeadExposure(code);
            const current = findings[candidate.findingIndex]!;
            findings[candidate.findingIndex] = {
              ...current,
              httpStatus,
              httpCode: code,
            };
          }
        }

        await reportToolProgress(ctx, 3, 3, 'Completed docroot exposure scan', secrets);

        const severityOrder: Readonly<Record<ExposureSeverity, number>> = {
          critical: 3,
          high: 2,
          medium: 1,
        };
        const statusOrder: Readonly<Record<ExposureHttpStatus, number>> = {
          exposed: 3,
          'not-probed': 2,
          'present-but-blocked': 1,
        };
        const sortedFindings = [...findings].sort((a, b) => {
          const statusDiff = statusOrder[b.httpStatus] - statusOrder[a.httpStatus];
          if (statusDiff !== 0) return statusDiff;
          return severityOrder[b.severity] - severityOrder[a.severity];
        });

        const summary = {
          total: sortedFindings.length,
          critical: sortedFindings.filter((f) => f.severity === 'critical').length,
          high: sortedFindings.filter((f) => f.severity === 'high').length,
          medium: sortedFindings.filter((f) => f.severity === 'medium').length,
          exposed: sortedFindings.filter((f) => f.httpStatus === 'exposed').length,
          blocked: sortedFindings.filter((f) => f.httpStatus === 'present-but-blocked').length,
        };

        const textLines: string[] = [];
        if (versionDriftWarning) {
          textLines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        textLines.push(
          `Docroot Exposure Scan (${target.id}): domains=${scannedDomains.length}, findings=${summary.total} (critical=${summary.critical}, high=${summary.high}, medium=${summary.medium}), httpExposed=${summary.exposed}, httpBlocked=${summary.blocked}.`,
        );
        if (sortedFindings.length > 0) {
          const preview = sortedFindings
            .slice(0, 25)
            .map(
              (f) =>
                `[${f.severity.toUpperCase()}][${f.httpStatus}${f.httpCode !== null ? `:${f.httpCode}` : ''}] ${f.user}/${f.domain}: ${f.path} (${f.kind}, mode=${f.mode}, owner=${f.ownerGroup})`,
            )
            .join('\n');
          textLines.push(wrapUntrustedOutput('docroot-exposure', preview));
        }

        return {
          content: [{ type: 'text', text: textLines.join('\n\n') }],
          structuredContent: {
            ok: scanResult.ok,
            targetId: target.id,
            totalDomains: scannedDomains.length,
            truncatedByLimit: enumeration.truncated,
            confirmHttp: shouldConfirmHttp,
            scannedDomains,
            summary,
            findings: sortedFindings,
            ...(enumeration.errors.length > 0 ? { enumerationErrors: enumeration.errors } : {}),
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          ...(scanResult.ok ? {} : { isError: true }),
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );
}
