import { isIPv6 } from 'node:net';
import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import type { TargetConfig } from '../../config/env.js';
import type { TargetRegistry } from '../../config/target-registry.js';
import { TOOL_OUTPUT_SCHEMAS } from '../../protocol/output-schemas.js';
import { redactError, redactText } from '../../security/redact.js';
import { isValidCanonicalIpv4, validateArgValue } from '../../security/validators.js';
import type { HestiaTransport } from '../../transport/types.js';
import { getToolUiMeta, MCP_APP_URIS } from '../../ui/mcp-apps.js';
import type { HestiaExecutor } from '../executor.js';
import { reportToolProgress } from '../mcp-context.js';
import {
  executeCatalogRead,
  extractParsedRecord,
  FORBIDDEN_JSON_KEYS,
  invalidArgsResult,
  redactJsonValue,
  runWithConcurrency,
  safeJsonParse,
  sshRequiredResult,
  targetIdField,
} from '../shared.js';

const VHOST_PROBE_CONCURRENCY = 3;
const VHOST_BATCH_SIZE = 8;
const FLEET_MATRIX_CONCURRENCY = 4;

interface ResolvedDomainIp {
  readonly resolvedIp: string;
  readonly fallbackUsed: boolean;
}

interface VhostProbeEntry {
  readonly domain: string;
  readonly resolvedIp: string;
  readonly fallbackUsed: boolean;
  readonly healthy: boolean;
  readonly httpCode: number;
  readonly latencyMs: number | null;
  readonly hasFatalError: boolean;
  readonly hasDbConnectionError: boolean;
  readonly cmsErrorMarkers: readonly string[];
  readonly error?: string;
}

function isCanonicalHostIp(ip: string): boolean {
  return isValidCanonicalIpv4(ip) || (isIPv6(ip) && !ip.includes('%'));
}

function resolveIpFromDomainEntry(
  rawEntry: unknown,
  allowedHostIps: ReadonlySet<string>,
): ResolvedDomainIp {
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

async function fetchAllowedHostIps(
  transport: HestiaTransport,
  target: TargetConfig,
  secrets: readonly string[],
): Promise<Set<string>> {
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
  } catch {
    // Fall back safely to 127.0.0.1 if v-list-sys-ips is unavailable.
  }
  return allowedHostIps;
}

async function listTargetUsers(
  transport: HestiaTransport,
  target: TargetConfig,
  secrets: readonly string[],
): Promise<
  | { readonly ok: true; readonly users: string[] }
  | { readonly ok: false; readonly reason: string }
> {
  try {
    const usersRes = await executeCatalogRead({
      transport,
      target,
      commandName: 'v-list-users',
      args: ['json'],
    });
    const usersMap = usersRes.ok ? extractParsedRecord(usersRes, secrets) : undefined;
    if (!usersRes.ok || !usersMap) {
      return {
        ok: false,
        reason: redactText(
          usersRes.stderr.trim() || `v-list-users exited ${usersRes.exitCode}`,
          secrets,
        ),
      };
    }
    return {
      ok: true,
      users: Object.keys(usersMap).filter((u) => validateArgValue('user', u).ok),
    };
  } catch (error) {
    return {
      ok: false,
      reason: redactError(error, secrets),
    };
  }
}

function toVhostProbeEntry(
  targetDomain: string,
  resolvedIpInfo: ResolvedDomainIp,
  rawOk: boolean,
  parsed: Record<string, unknown> | undefined,
  stderrNote: string,
): VhostProbeEntry {
  const httpCode = typeof parsed?.['httpCode'] === 'number' ? parsed['httpCode'] : 0;
  const latencyMs = typeof parsed?.['latencyMs'] === 'number' ? parsed['latencyMs'] : null;
  const hasFatalError = parsed?.['hasFatalError'] === true;
  const hasDbConnectionError = parsed?.['hasDbConnectionError'] === true;
  const missingMarker = parsed?.['missingMarker'] === true;
  const cmsErrorMarkers = Array.isArray(parsed?.['cmsErrorMarkers'])
    ? parsed['cmsErrorMarkers'].map((m) => String(m))
    : [];

  const healthy =
    rawOk &&
    !missingMarker &&
    httpCode >= 200 &&
    httpCode < 400 &&
    !hasFatalError &&
    !hasDbConnectionError;

  return {
    domain: targetDomain,
    resolvedIp: resolvedIpInfo.resolvedIp,
    fallbackUsed: resolvedIpInfo.fallbackUsed,
    healthy,
    httpCode,
    latencyMs,
    hasFatalError,
    hasDbConnectionError,
    cmsErrorMarkers,
    ...((!rawOk || missingMarker) && stderrNote.length > 0 ? { error: stderrNote } : {}),
  };
}

/**
 * Registers vhost HTTP probe and fleet health matrix tools.
 */
export function registerProbeTools(
  server: McpServer,
  registry: TargetRegistry,
  executor: HestiaExecutor,
  readAnnotations: ToolAnnotations,
): void {
  server.registerTool(
    'hestia_vhost_http_probe',
    {
      title: 'Loopback Vhost HTTP Probe',
      description:
        'Probe one or all HestiaCP web domains over local HTTPS (--resolve domain:443:<host-ip> validated via v-list-sys-ips with 127.0.0.1 fallback, no redirects) via SSH, checking HTTP status, latency, and CMS fatal/database error markers without returning raw HTML.',
      inputSchema: z.object({
        domain: z
          .string()
          .max(255)
          .optional()
          .describe('Optional single web domain to probe.'),
        user: z
          .string()
          .max(64)
          .optional()
          .describe('Optional HestiaCP username to scope web domain enumeration.'),
        maxDomains: z
          .number()
          .int()
          .min(1)
          .max(40)
          .optional()
          .describe('Maximum number of domains to probe when enumerating (1-40, default 15).'),
        targetId: targetIdField,
      }),
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_vhost_http_probe,
      annotations: readAnnotations,
    },
    async ({ domain, user, maxDomains, targetId }, ctx) => {
      let validatedDomain: string | undefined;
      if (domain !== undefined) {
        const domainCheck = validateArgValue('domain', domain);
        if (!domainCheck.ok || domainCheck.value.startsWith('*.')) {
          return invalidArgsResult(
            domainCheck.ok
              ? 'Wildcard domains are not allowed for vhost HTTP probe.'
              : `Invalid domain: ${domainCheck.error}`,
          );
        }
        validatedDomain = domainCheck.value;
      }

      let validatedUser: string | undefined;
      if (user !== undefined) {
        const userCheck = validateArgValue('user', user);
        if (!userCheck.ok) {
          return invalidArgsResult(`Invalid user: ${userCheck.error}`);
        }
        validatedUser = userCheck.value;
      }

      const effectiveMaxDomains = maxDomains ?? 15;
      const resolved = await executor.resolveTargetTransport(
        targetId,
        'hestia_vhost_http_probe',
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (
        transport.kind !== 'ssh' ||
        (!transport.probeVhostHttpBatch && !transport.probeVhostHttp)
      ) {
        return sshRequiredResult(
          target.id,
          'Loopback vhost HTTP probing requires an SSH target transport.',
        );
      }

      const allowedHostIps = await fetchAllowedHostIps(transport, target, secrets);
      const enumerationErrors: string[] = [];
      const resolvedIpMap = new Map<string, ResolvedDomainIp>();
      let domainsToProbe: string[] = [];
      let truncatedByLimit = false;

      if (validatedDomain) {
        domainsToProbe = [validatedDomain];
        let usersToScan: string[] = [];
        if (validatedUser) {
          usersToScan = [validatedUser];
        } else {
          const usersResult = await listTargetUsers(transport, target, secrets);
          if (usersResult.ok) {
            usersToScan = usersResult.users;
          } else {
            enumerationErrors.push(`users: ${usersResult.reason}`);
          }
        }

        for (const account of usersToScan) {
          try {
            const webRes = await executeCatalogRead({
              transport,
              target,
              commandName: 'v-list-web-domains',
              args: [account, 'json'],
            });
            const webMap = webRes.ok ? extractParsedRecord(webRes, secrets) : undefined;
            if (webMap) {
              const matched = Object.entries(webMap).find(
                ([domainName]) => domainName === validatedDomain,
              );
              if (matched) {
                resolvedIpMap.set(
                  validatedDomain,
                  resolveIpFromDomainEntry(matched[1], allowedHostIps),
                );
                break;
              }
            } else if (!webRes.ok) {
              enumerationErrors.push(
                `web-domains(${account}): ${redactText(webRes.stderr.trim() || `exit ${webRes.exitCode}`, secrets)}`,
              );
            }
          } catch (error) {
            enumerationErrors.push(`web-domains(${account}): ${redactError(error, secrets)}`);
          }
        }

        if (!resolvedIpMap.has(validatedDomain)) {
          resolvedIpMap.set(validatedDomain, { resolvedIp: '127.0.0.1', fallbackUsed: true });
        }
      } else {
        let targetUsers: string[];
        if (validatedUser) {
          targetUsers = [validatedUser];
        } else {
          const usersResult = await listTargetUsers(transport, target, secrets);
          if (!usersResult.ok) {
            return {
              content: [{ type: 'text', text: usersResult.reason }],
              structuredContent: {
                ok: false,
                targetId: target.id,
                reasonCode: 'TRANSPORT_ERROR',
                reason: usersResult.reason,
              },
              isError: true,
            };
          }
          targetUsers = usersResult.users;
        }

        const collected: string[] = [];
        const seen = new Set<string>();
        for (const account of targetUsers) {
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
                const check = validateArgValue('domain', domainName);
                if (check.ok && !check.value.startsWith('*.') && !seen.has(check.value)) {
                  seen.add(check.value);
                  collected.push(check.value);
                  resolvedIpMap.set(
                    check.value,
                    resolveIpFromDomainEntry(rawEntry, allowedHostIps),
                  );
                }
              }
            } else if (!webRes.ok) {
              enumerationErrors.push(
                `web-domains(${account}): ${redactText(webRes.stderr.trim() || `exit ${webRes.exitCode}`, secrets)}`,
              );
            }
          } catch (error) {
            enumerationErrors.push(`web-domains(${account}): ${redactError(error, secrets)}`);
          }
        }

        truncatedByLimit = collected.length > effectiveMaxDomains;
        domainsToProbe = collected.slice(0, effectiveMaxDomains);
      }

      const getResolvedInfo = (targetDomain: string): ResolvedDomainIp =>
        resolvedIpMap.get(targetDomain) ?? { resolvedIp: '127.0.0.1', fallbackUsed: true };

      let results: VhostProbeEntry[];
      if (transport.probeVhostHttpBatch) {
        const chunks: string[][] = [];
        for (let i = 0; i < domainsToProbe.length; i += VHOST_BATCH_SIZE) {
          chunks.push(domainsToProbe.slice(i, i + VHOST_BATCH_SIZE));
        }
        results = [];
        if (chunks.length > 0) {
          await reportToolProgress(
            ctx,
            0,
            chunks.length,
            `Probing ${domainsToProbe.length} vhost(s) across ${chunks.length} batch(es)`,
            secrets,
          );
        }
        for (let chunkIdx = 0; chunkIdx < chunks.length; chunkIdx += 1) {
          const chunk = chunks[chunkIdx]!;
          const chunkResolveIps: Record<string, string> = {};
          for (const targetDomain of chunk) {
            chunkResolveIps[targetDomain] = getResolvedInfo(targetDomain).resolvedIp;
          }
          try {
            const batchRes = await transport.probeVhostHttpBatch({
              targetId: target.id,
              domains: chunk,
              resolveIps: chunkResolveIps,
              timeoutMs: target.policy.timeoutMs,
              maxOutputBytes: Math.max(target.policy.maxOutputBytes, chunk.length * 70_000),
            });
            const batchParsed =
              batchRes.parsedJson !== null && typeof batchRes.parsedJson === 'object'
                ? (batchRes.parsedJson as Record<string, unknown>)
                : (safeJsonParse(batchRes.stdout) as Record<string, unknown> | undefined);
            const rawList = Array.isArray(batchParsed?.['results'])
              ? (batchParsed['results'] as Array<Record<string, unknown>>)
              : [];
            const stderrNote = redactText(batchRes.stderr, secrets).trim();
            for (const targetDomain of chunk) {
              const matched = rawList.find((item) => item?.['domain'] === targetDomain);
              results.push(
                toVhostProbeEntry(
                  targetDomain,
                  getResolvedInfo(targetDomain),
                  batchRes.ok,
                  matched,
                  stderrNote,
                ),
              );
            }
          } catch (error) {
            const errMsg = redactError(error, secrets);
            for (const targetDomain of chunk) {
              const resolvedInfo = getResolvedInfo(targetDomain);
              results.push({
                domain: targetDomain,
                resolvedIp: resolvedInfo.resolvedIp,
                fallbackUsed: resolvedInfo.fallbackUsed,
                healthy: false,
                httpCode: 0,
                latencyMs: null,
                hasFatalError: false,
                hasDbConnectionError: false,
                cmsErrorMarkers: [],
                error: errMsg,
              });
            }
          }
          await reportToolProgress(
            ctx,
            chunkIdx + 1,
            chunks.length,
            `Completed vhost probe batch ${chunkIdx + 1}/${chunks.length}`,
            secrets,
          );
        }
      } else {
        let probedDone = 0;
        if (domainsToProbe.length > 0) {
          await reportToolProgress(
            ctx,
            0,
            domainsToProbe.length,
            `Probing ${domainsToProbe.length} vhost(s)`,
            secrets,
          );
        }
        results = await runWithConcurrency(
          domainsToProbe,
          VHOST_PROBE_CONCURRENCY,
          async (targetDomain): Promise<VhostProbeEntry> => {
            const resolvedInfo = getResolvedInfo(targetDomain);
            try {
              const probeRes = await transport.probeVhostHttp!({
                targetId: target.id,
                domain: targetDomain,
                resolveIp: resolvedInfo.resolvedIp,
                timeoutMs: target.policy.timeoutMs,
                maxOutputBytes: 8192,
              });
              const parsed =
                probeRes.parsedJson !== null && typeof probeRes.parsedJson === 'object'
                  ? (probeRes.parsedJson as Record<string, unknown>)
                  : (safeJsonParse(probeRes.stdout) as Record<string, unknown> | undefined);
              const stderrNote = redactText(probeRes.stderr, secrets).trim();
              return toVhostProbeEntry(targetDomain, resolvedInfo, probeRes.ok, parsed, stderrNote);
            } catch (error) {
              return {
                domain: targetDomain,
                resolvedIp: resolvedInfo.resolvedIp,
                fallbackUsed: resolvedInfo.fallbackUsed,
                healthy: false,
                httpCode: 0,
                latencyMs: null,
                hasFatalError: false,
                hasDbConnectionError: false,
                cmsErrorMarkers: [],
                error: redactError(error, secrets),
              };
            } finally {
              probedDone += 1;
              await reportToolProgress(
                ctx,
                probedDone,
                domainsToProbe.length,
                `Probed ${probedDone}/${domainsToProbe.length} vhost(s)`,
                secrets,
              );
            }
          },
        );
      }

      const probedCount = results.length;
      const healthyCount = results.filter((r) => r.healthy).length;
      const failingCount = probedCount - healthyCount;

      const lines: string[] = [];
      if (versionDriftWarning) {
        lines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
      }
      lines.push(
        `Vhost HTTP Probe (${target.id}): probed=${probedCount}, healthy=${healthyCount}, failing=${failingCount}${truncatedByLimit ? ` (truncated at maxDomains=${effectiveMaxDomains})` : ''}`,
      );
      for (const item of results) {
        const markerNote =
          item.cmsErrorMarkers.length > 0
            ? `, markers=[${item.cmsErrorMarkers.join(', ')}]`
            : '';
        const ipNote = `ip=${item.resolvedIp}${item.fallbackUsed ? ' (fallback)' : ''}`;
        lines.push(
          `- ${item.domain} [${ipNote}]: ${item.healthy ? 'HEALTHY' : 'FAILING'} (http=${item.httpCode}, latencyMs=${String(item.latencyMs)}${markerNote}${item.error ? `, error=${item.error}` : ''})`,
        );
      }
      if (enumerationErrors.length > 0) {
        lines.push(`Enumeration notes: ${enumerationErrors.join('; ')}`);
      }

      return {
        content: [{ type: 'text', text: lines.join('\n') }],
        structuredContent: {
          ok: true,
          targetId: target.id,
          transport: 'ssh',
          detectedVersion,
          ...(versionDriftWarning ? { versionDriftWarning } : {}),
          probedCount,
          healthyCount,
          failingCount,
          truncatedByLimit,
          results,
          ...(enumerationErrors.length > 0 ? { enumerationErrors } : {}),
        },
      };
    },
  );

  server.registerTool(
    'hestia_fleet_health_matrix',
    {
      title: 'Fleet Health Matrix',
      description:
        'Probe up to 20 configured HestiaCP targets (API or SSH) concurrently to compare reachability, detected version drift, service states, and active firewall bans.',
      inputSchema: z.object({
        targetIds: z
          .array(z.string().min(1).max(64))
          .max(20)
          .optional()
          .describe('Optional target IDs to probe (max 20, defaults to all configured targets).'),
      }),
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_fleet_health_matrix,
      _meta: getToolUiMeta(MCP_APP_URIS.fleetMatrix),
      annotations: readAnnotations,
    },
    async ({ targetIds }, ctx) => {
      const requestedRaw = targetIds ?? registry.listTargetIds();
      const dedupedIds: string[] = [];
      const seen = new Set<string>();
      for (const rawId of requestedRaw) {
        const trimmed = rawId.trim();
        if (trimmed.length > 0 && !seen.has(trimmed)) {
          seen.add(trimmed);
          dedupedIds.push(trimmed);
        }
        if (dedupedIds.length >= 20) break;
      }

      const totalTargetsCount = dedupedIds.length;
      let completedTargetsCount = 0;
      if (totalTargetsCount > 0) {
        await reportToolProgress(
          ctx,
          0,
          totalTargetsCount,
          `Probing ${totalTargetsCount} fleet target(s)`,
        );
      }

      const targets = await runWithConcurrency(
        dedupedIds,
        FLEET_MATRIX_CONCURRENCY,
        async (tid) => {
          let resolvedSecrets: readonly string[] = [];
          try {
            const resolved = await executor.resolveTargetTransport(
              tid,
              'hestia_fleet_health_matrix',
            );
            if (!resolved.ok) {
              const errData = resolved.errorResult.structuredContent as
                | { reason?: string }
                | undefined;
              return {
                targetId: tid,
                reachable: false,
                transport: null,
                detectedVersion: null,
                expectedVersion: null,
                versionDrift: false,
                servicesTotal: null,
                servicesRunning: null,
                stoppedServices: [] as string[],
                activeBansCount: null,
                error: errData?.reason ?? `Target "${tid}" could not be resolved.`,
              };
            }

            const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
            resolvedSecrets = secrets;
            const errors: string[] = [];

            let effectiveVersion = detectedVersion;
            let liveVersionDetected = false;
            let servicesTotal: number | null = null;
            let servicesRunning: number | null = null;
            const stoppedServices: string[] = [];
            let servicesOk = false;
            let activeBansCount: number | null = null;
            let bansOk = false;

            const processServicesMap = (svcMap: Record<string, unknown>) => {
              servicesOk = true;
              const entries = Object.entries(svcMap);
              servicesTotal = entries.length;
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
              servicesRunning = running;
            };

            if (transport.kind === 'ssh' && transport.probeFleetHostSummary) {
              try {
                const batchRes = await transport.probeFleetHostSummary({
                  targetId: target.id,
                  timeoutMs: target.policy.timeoutMs,
                  maxOutputBytes: target.policy.maxOutputBytes,
                });
                const summary =
                  batchRes.parsedJson !== null && typeof batchRes.parsedJson === 'object'
                    ? (batchRes.parsedJson as Record<string, unknown>)
                    : (safeJsonParse(batchRes.stdout) as Record<string, unknown> | undefined);
                if (
                  typeof summary?.['detectedVersion'] === 'string' &&
                  summary['detectedVersion'].trim().length > 0
                ) {
                  liveVersionDetected = true;
                  if (!effectiveVersion) {
                    effectiveVersion = summary['detectedVersion'].trim();
                  }
                }
                const svcObj = summary?.['services'];
                if (
                  summary?.['servicesOk'] === true &&
                  svcObj !== null &&
                  typeof svcObj === 'object' &&
                  !Array.isArray(svcObj)
                ) {
                  const cleanSvc = redactJsonValue(svcObj, secrets) as Record<string, unknown>;
                  processServicesMap(cleanSvc);
                } else if (!batchRes.ok) {
                  errors.push(
                    redactText(
                      batchRes.stderr.trim() || `fleet summary exited ${batchRes.exitCode}`,
                      secrets,
                    ),
                  );
                }
                if (summary?.['bansOk'] === true && typeof summary?.['activeBansCount'] === 'number') {
                  activeBansCount = summary['activeBansCount'];
                  bansOk = true;
                }
              } catch (error) {
                errors.push(redactError(error, secrets));
              }
            } else {
              try {
                const svcRes = await executeCatalogRead({
                  transport,
                  target,
                  commandName: 'v-list-sys-services',
                  args: ['json'],
                });
                const svcMap = svcRes.ok ? extractParsedRecord(svcRes, secrets) : undefined;
                if (svcRes.ok && svcMap) {
                  processServicesMap(svcMap);
                } else {
                  errors.push(
                    redactText(
                      svcRes.stderr.trim() || `v-list-sys-services exited ${svcRes.exitCode}`,
                      secrets,
                    ),
                  );
                }
              } catch (error) {
                errors.push(redactError(error, secrets));
              }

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
                  }
                } else {
                  errors.push(
                    redactText(
                      bansRes.stderr.trim() || `v-list-firewall-ban exited ${bansRes.exitCode}`,
                      secrets,
                    ),
                  );
                }
              } catch (error) {
                errors.push(redactError(error, secrets));
              }
            }

            const reachable = servicesOk || bansOk || liveVersionDetected;
            const reportedVersion = reachable ? effectiveVersion : null;
            const versionDrift = Boolean(
              reachable &&
                (versionDriftWarning ||
                  (reportedVersion !== null && reportedVersion !== target.expectedVersion)),
            );

            return {
              targetId: target.id,
              reachable,
              transport: transport.kind,
              detectedVersion: reportedVersion,
              expectedVersion: target.expectedVersion,
              versionDrift,
              ...(reachable && versionDriftWarning ? { versionDriftWarning } : {}),
              servicesTotal,
              servicesRunning,
              stoppedServices,
              activeBansCount,
              ...(errors.length > 0 ? { error: errors.join('; ') } : {}),
            };
          } catch (error) {
            return {
              targetId: tid,
              reachable: false,
              transport: null,
              detectedVersion: null,
              expectedVersion: null,
              versionDrift: false,
              servicesTotal: null,
              servicesRunning: null,
              stoppedServices: [] as string[],
              activeBansCount: null,
              error: redactError(error, resolvedSecrets),
            };
          } finally {
            completedTargetsCount += 1;
            await reportToolProgress(
              ctx,
              completedTargetsCount,
              totalTargetsCount,
              `Probed ${completedTargetsCount}/${totalTargetsCount} fleet target(s)`,
              resolvedSecrets,
            );
          }
        },
      );

      if (totalTargetsCount === 0) {
        await reportToolProgress(ctx, 1, 1, 'Completed fleet health matrix (0 targets)');
      }

      const totalTargets = targets.length;
      const reachableCount = targets.filter((t) => t.reachable).length;
      const unreachableCount = totalTargets - reachableCount;
      const versionDriftCount = targets.filter((t) => t.versionDrift).length;

      const lines = [
        `Fleet Health Matrix: total=${totalTargets}, reachable=${reachableCount}, unreachable=${unreachableCount}, versionDrift=${versionDriftCount}`,
      ];
      for (const t of targets) {
        lines.push(
          `- ${t.targetId} (${t.transport ?? 'unknown'}): reachable=${String(t.reachable)}, version=${t.detectedVersion ?? 'unknown'}, services=${t.servicesRunning !== null ? `${t.servicesRunning}/${String(t.servicesTotal)}` : 'n/a'}, bans=${String(t.activeBansCount)}${t.error ? `, error=${t.error}` : ''}`,
        );
      }

      return {
        content: [{ type: 'text', text: lines.join('\n') }],
        structuredContent: {
          ok: true,
          totalTargets,
          reachableCount,
          unreachableCount,
          versionDriftCount,
          targets,
        },
      };
    },
  );
}
