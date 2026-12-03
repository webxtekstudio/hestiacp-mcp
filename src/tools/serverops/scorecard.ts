import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { runHardeningAdvisor } from '../../advisor/engine.js';
import type { AdvisorFinding, AdvisorSeverity } from '../../advisor/types.js';
import { TOOL_OUTPUT_SCHEMAS } from '../../protocol/output-schemas.js';
import { redactText } from '../../security/redact.js';
import { getToolUiMeta, MCP_APP_URIS } from '../../ui/mcp-apps.js';
import type { HestiaExecutor } from '../executor.js';
import { reportToolProgress } from '../mcp-context.js';
import {
  executeCatalogRead,
  extractParsedRecord,
  FORBIDDEN_JSON_KEYS,
  parseMarkerSections,
  safeJsonParse,
  targetIdField,
  transportErrorResult,
} from '../shared.js';
import {
  hasIpv6FirewallGuard,
  INTERNAL_SENSITIVE_PORTS,
  parseCrowdsecBouncersList,
  parseKeyValueLines,
  parseOptionalInt,
  parseServicesStatusMap,
  parseSocketsList,
  parseSshdKv,
  parseSysctlKv,
} from './parsers.js';

type ScorecardPillarId =
  | 'services'
  | 'resources'
  | 'ssh_kernel'
  | 'firewall_ids'
  | 'mail_health'
  | 'patch_posture';

type ScorecardSeverity = 'critical' | 'warn' | 'info';

interface ScorecardFindingTemplate {
  readonly pillar: ScorecardPillarId;
  readonly severity: ScorecardSeverity;
  readonly title: string;
  readonly remediation: string;
}

const SCORECARD_TELEMETRY_CATALOG = {
  SERVICES_STOPPED: {
    pillar: 'services',
    severity: 'critical',
    title: 'One or more HestiaCP managed services are not running.',
    remediation: 'Inspect service status with `v-list-sys-services json` and restart stopped daemons via HestiaCP service controls.',
  },
  SERVICES_UNAVAILABLE: {
    pillar: 'services',
    severity: 'warn',
    title: 'Unable to enumerate HestiaCP managed service states.',
    remediation: 'Verify HestiaCP CLI permissions and run `v-list-sys-services json` on the target host.',
  },
  MARIADB_UNREACHABLE: {
    pillar: 'services',
    severity: 'critical',
    title: 'MariaDB/MySQL daemon did not respond to ping.',
    remediation: 'Check `hestia_mariadb_health` and inspect `/var/log/mysql/error.log` before restarting the database service.',
  },
  DISK_CRITICAL: {
    pillar: 'resources',
    severity: 'critical',
    title: 'Root filesystem disk utilization is critically high (>= 95%).',
    remediation: 'Free disk space under `/var/log` and backup staging directories; inspect usage with `hestia_deep_host_diagnostics`.',
  },
  DISK_HIGH: {
    pillar: 'resources',
    severity: 'warn',
    title: 'Root filesystem disk utilization is elevated (>= 85%).',
    remediation: 'Review log rotation and domain backups to keep root filesystem usage below 85%.',
  },
  MEMORY_LOW: {
    pillar: 'resources',
    severity: 'warn',
    title: 'Available host memory is below 10% of total RAM.',
    remediation: 'Inspect PHP-FPM worker counts and database buffer settings to reduce memory pressure.',
  },
  SYSTEMD_FAILED_UNITS: {
    pillar: 'resources',
    severity: 'warn',
    title: 'One or more systemd service units are in failed state.',
    remediation: 'Run `hestia_health_snapshot` or `systemctl --failed` over SSH to inspect failed units.',
  },
  REBOOT_REQUIRED: {
    pillar: 'resources',
    severity: 'info',
    title: 'Host indicates a pending reboot is required for kernel or library updates.',
    remediation: 'Schedule a maintenance window and perform a controlled host reboot when ready.',
  },
  EXIM_PANICLOG_NONEMPTY: {
    pillar: 'mail_health',
    severity: 'critical',
    title: 'Exim paniclog is non-empty.',
    remediation: 'Inspect `/var/log/exim4/paniclog` via `hestia_mail_deliverability_audit` and resolve MTA configuration errors.',
  },
  EXIM_QUEUE_CRITICAL: {
    pillar: 'mail_health',
    severity: 'critical',
    title: 'Exim mail queue depth is critically high (>= 100 messages).',
    remediation: 'Inspect queued messages with `hestia_exim_queue_status` to check for spam or relay failures.',
  },
  EXIM_QUEUE_ELEVATED: {
    pillar: 'mail_health',
    severity: 'warn',
    title: 'Exim mail queue depth is elevated (>= 20 messages).',
    remediation: 'Monitor queue delivery via `hestia_exim_queue_status` and verify mail DNS/RBL posture.',
  },
  APT_PENDING_UPDATES: {
    pillar: 'patch_posture',
    severity: 'info',
    title: 'Multiple non-security APT package updates are pending (>= 20).',
    remediation: 'Review pending package upgrades and schedule routine OS patching.',
  },
  HESTIA_VERSION_DRIFT: {
    pillar: 'patch_posture',
    severity: 'warn',
    title: 'Detected HestiaCP version differs from configured expectedVersion.',
    remediation: 'Verify the target HestiaCP release and align target `expectedVersion` configuration.',
  },
} as const satisfies Record<string, ScorecardFindingTemplate>;

type TelemetryFindingId = keyof typeof SCORECARD_TELEMETRY_CATALOG;

interface ScorecardFinding {
  readonly id: string;
  readonly pillar: ScorecardPillarId;
  readonly severity: ScorecardSeverity;
  readonly title: string;
  readonly remediation: string;
  readonly count?: number;
}

interface ScorecardPillarResult {
  readonly status: 'evaluated' | 'skipped_ssh_required';
  readonly score: number | null;
  readonly maxScore: number;
  readonly details: Record<string, number | boolean | null>;
}

const ADVISOR_PENALTY_BY_SEVERITY: Readonly<Record<AdvisorSeverity, number>> = {
  critical: 8,
  high: 6,
  medium: 3,
  low: 2,
  info: 1,
};

function mapAdvisorSeverity(severity: AdvisorSeverity): ScorecardSeverity {
  if (severity === 'critical' || severity === 'high') return 'critical';
  if (severity === 'medium' || severity === 'low') return 'warn';
  return 'info';
}

type AdvisorScorecardPillarId = 'ssh_kernel' | 'firewall_ids' | 'patch_posture';

function mapAdvisorCheckToPillar(finding: AdvisorFinding): AdvisorScorecardPillarId {
  if (finding.id === 'HX-FW-001') {
    return 'ssh_kernel';
  }
  if (finding.category === 'SSH' || finding.category === 'KRN') {
    return 'ssh_kernel';
  }
  if (finding.category === 'FW') {
    return 'firewall_ids';
  }
  return 'patch_posture';
}

/**
 * Registers the host security & reliability scorecard tool.
 */
export function registerScorecardTools(
  server: McpServer,
  executor: HestiaExecutor,
  readAnnotations: ToolAnnotations,
): void {
  server.registerTool(
    'hestia_host_scorecard',
    {
      title: 'Host Security & Reliability Scorecard',
      description:
        'Compute a deterministic 0-100 posture score and grade across 6 pillars (services, resources, ssh_kernel, firewall_ids, mail_health, patch_posture) using the shared Hardening Advisor engine plus live operational telemetry or graceful api-partial fallback.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_host_scorecard,
      _meta: getToolUiMeta(MCP_APP_URIS.scorecard),
      annotations: readAnnotations,
    },
    async ({ targetId }, ctx) => {
      const resolved = await executor.resolveTargetTransport(targetId, 'hestia_host_scorecard');
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      const findings: ScorecardFinding[] = [];
      const addTelemetryFinding = (id: TelemetryFindingId, count?: number) => {
        const tpl = SCORECARD_TELEMETRY_CATALOG[id];
        findings.push({
          id,
          pillar: tpl.pillar,
          severity: tpl.severity,
          title: tpl.title,
          remediation: tpl.remediation,
          ...(count !== undefined ? { count } : {}),
        });
      };

      const pillars: Record<ScorecardPillarId, ScorecardPillarResult> = {
        services: { status: 'skipped_ssh_required', score: null, maxScore: 20, details: {} },
        resources: { status: 'skipped_ssh_required', score: null, maxScore: 20, details: {} },
        ssh_kernel: { status: 'skipped_ssh_required', score: null, maxScore: 20, details: {} },
        firewall_ids: { status: 'skipped_ssh_required', score: null, maxScore: 15, details: {} },
        mail_health: { status: 'skipped_ssh_required', score: null, maxScore: 10, details: {} },
        patch_posture: { status: 'skipped_ssh_required', score: null, maxScore: 15, details: {} },
      };

      let scope: 'ssh-full' | 'api-partial';
      let effectiveVersion = detectedVersion;

      try {
        await reportToolProgress(ctx, 0, 3, 'Collecting host scorecard signals', secrets);

        if (transport.kind === 'ssh' && transport.runStaticHealthCheck) {
          scope = 'ssh-full';
          const res = await transport.runStaticHealthCheck({
            targetId: target.id,
            checkId: 'host_scorecard_probe',
            timeoutMs: target.policy.timeoutMs,
            maxOutputBytes: Math.min(target.policy.maxOutputBytes, 131_072),
          });
          const redactedStdout = redactText(res.stdout, secrets);
          const sections = parseMarkerSections(redactedStdout);

          const verLine = (sections['VERSION'] ?? []).join('\n');
          const verMatch = verLine.match(
            /VERSION=['"]?([0-9]+\.[0-9]+\.[0-9]+[a-zA-Z0-9._-]*)['"]?/,
          );
          if (verMatch?.[1] && !effectiveVersion) {
            effectiveVersion = verMatch[1];
          }

          await reportToolProgress(ctx, 1, 3, 'Running shared hardening advisor checks', secrets);

          const advisorResult = await runHardeningAdvisor({
            target,
            transport,
            categories: ['SSH', 'KRN', 'FW', 'PATCH'],
            includePassed: true,
            detectedVersion: effectiveVersion,
            secrets,
            fallbackSections: sections,
          });

          await reportToolProgress(ctx, 2, 3, 'Scoring host posture pillars', secrets);

          // 1. Services (max 20)
          const svcMap = parseServicesStatusMap(sections['SERVICES'] ?? [], secrets);
          const mariadbAlive = (sections['MARIADB'] ?? []).some((l) => /alive/i.test(l));
          let svcScore = 20;
          let stoppedCount = 0;
          let svcTotal = 0;
          if (svcMap) {
            const entries = Object.values(svcMap);
            svcTotal = entries.length;
            stoppedCount = entries.filter((s) => s !== 'running').length;
            if (stoppedCount > 0) {
              svcScore -= Math.min(15, stoppedCount * 5);
              addTelemetryFinding('SERVICES_STOPPED', stoppedCount);
            }
          } else {
            svcScore -= 10;
            addTelemetryFinding('SERVICES_UNAVAILABLE');
          }
          if (!mariadbAlive) {
            svcScore -= 10;
            addTelemetryFinding('MARIADB_UNREACHABLE');
          }
          pillars.services = {
            status: 'evaluated',
            score: Math.max(0, svcScore),
            maxScore: 20,
            details: {
              servicesTotal: svcTotal,
              stoppedCount,
              mariadbAlive,
            },
          };

          // 2. Resources (max 20)
          let resScore = 20;
          let diskPct: number | null = null;
          const dfLine = (sections['RESOURCES'] ?? []).find(
            (l) => l.trim().length > 0 && !/^Filesystem\b/i.test(l.trim()),
          );
          if (dfLine) {
            const pctMatch = dfLine.match(/(\d+)%/);
            if (pctMatch?.[1]) {
              diskPct = Number.parseInt(pctMatch[1], 10);
              if (diskPct >= 95) {
                resScore -= 15;
                addTelemetryFinding('DISK_CRITICAL', diskPct);
              } else if (diskPct >= 85) {
                resScore -= 8;
                addTelemetryFinding('DISK_HIGH', diskPct);
              }
            }
          }
          let memAvailPct: number | null = null;
          const memRow = (sections['MEMORY'] ?? []).find((l) => /^Mem:/i.test(l.trim()));
          if (memRow) {
            const cols = memRow.trim().split(/\s+/);
            const totalMb = Number(cols[1]);
            const availMb = Number(cols[6] ?? cols[3]);
            if (Number.isFinite(totalMb) && totalMb > 0 && Number.isFinite(availMb)) {
              memAvailPct = Math.round((availMb / totalMb) * 100);
              if (memAvailPct < 10) {
                resScore -= 8;
                addTelemetryFinding('MEMORY_LOW', memAvailPct);
              }
            }
          }
          const failedUnitsCount = (sections['FAILED_UNITS'] ?? []).filter(
            (l) => l.trim().length > 0,
          ).length;
          if (failedUnitsCount > 0) {
            resScore -= Math.min(10, failedUnitsCount * 5);
            addTelemetryFinding('SYSTEMD_FAILED_UNITS', failedUnitsCount);
          }
          const rebootRequired = (sections['REBOOT'] ?? []).some((l) =>
            l.includes('REBOOT_REQUIRED=yes'),
          );
          if (rebootRequired) {
            resScore -= 3;
            addTelemetryFinding('REBOOT_REQUIRED');
          }
          pillars.resources = {
            status: 'evaluated',
            score: Math.max(0, resScore),
            maxScore: 20,
            details: {
              diskUsePct: diskPct,
              memoryAvailablePct: memAvailPct,
              failedUnitsCount,
              rebootRequired,
            },
          };

          // Shared advisor-backed hardening pillars (ssh_kernel, firewall_ids, patch_posture)
          const pillarBudgets: Record<'ssh_kernel' | 'firewall_ids' | 'patch_posture', number> = {
            ssh_kernel: 20,
            firewall_ids: 15,
            patch_posture: 15,
          };
          const advisorCounts: Record<
            'ssh_kernel' | 'firewall_ids' | 'patch_posture',
            { evaluated: number; failed: number }
          > = {
            ssh_kernel: { evaluated: 0, failed: 0 },
            firewall_ids: { evaluated: 0, failed: 0 },
            patch_posture: { evaluated: 0, failed: 0 },
          };

          const isLegacyScope = advisorResult.scope === 'legacy-probe';
          const fail2banAvailable = !(sections['FAIL2BAN'] ?? []).some((l) =>
            l.includes('FAIL2BAN_UNAVAILABLE'),
          );

          for (const check of advisorResult.allEvaluations) {
            const targetPillar = mapAdvisorCheckToPillar(check);
            if (check.status !== 'skip') {
              advisorCounts[targetPillar].evaluated += 1;
            }
            if (check.status !== 'fail') {
              continue;
            }

            // In legacy-probe mode, match legacy host_scorecard_probe behavior without
            // false-failing sub-checks that host_scorecard_probe does not collect.
            if (isLegacyScope) {
              if (check.id === 'HX-FW-004' && fail2banAvailable) {
                continue;
              }
              if (check.id === 'HX-FW-006' && check.severity === 'info') {
                continue;
              }
            }

            // Reboot state is already scored in `resources` pillar via REBOOT_REQUIRED.
            if (check.id === 'HX-PATCH-003') {
              continue;
            }

            advisorCounts[targetPillar].failed += 1;
            const penalty = ADVISOR_PENALTY_BY_SEVERITY[check.severity];
            pillarBudgets[targetPillar] -= penalty;
            findings.push({
              id: check.id,
              pillar: targetPillar,
              severity: mapAdvisorSeverity(check.severity),
              title: check.title,
              remediation: check.remediation.command,
            });
          }

          const sshd = parseSshdKv(sections['SSHD'] ?? [], secrets);
          const sysctl = parseSysctlKv(sections['SYSCTL'] ?? [], secrets);
          const ipv6GuardPresent = hasIpv6FirewallGuard(sections['IPV6_GUARD'] ?? [], secrets);
          pillars.ssh_kernel = {
            status: 'evaluated',
            score: Math.max(0, pillarBudgets.ssh_kernel),
            maxScore: 20,
            details: {
              sshdCollectedCount: Object.keys(sshd).length,
              sysctlCollectedCount: Object.keys(sysctl).length,
              ipv6GuardPresent,
              advisorEvaluated: advisorCounts.ssh_kernel.evaluated,
              advisorFailed: advisorCounts.ssh_kernel.failed,
            },
          };

          // 4. Firewall & IDS telemetry details + advisor score (max 15)
          const sockets = parseSocketsList(sections['SOCKETS'] ?? [], secrets);
          const exposedPorts = sockets.filter((s) => {
            const wildcard =
              s.localAddress === '0.0.0.0' ||
              s.localAddress === '[::]' ||
              s.localAddress === '::' ||
              s.localAddress === '*';
            return wildcard && INTERNAL_SENSITIVE_PORTS.has(s.port);
          });
          const csRaw = (sections['CROWDSEC'] ?? []).join('\n').trim();
          const crowdsecInstalled = csRaw.length > 0 && !csRaw.includes('CROWDSEC_NOT_INSTALLED');
          const csBouncers = parseCrowdsecBouncersList(sections['CROWDSEC'] ?? [], secrets);
          const validBouncersCount = csBouncers.filter((b) => b.valid).length;
          const bansRaw = safeJsonParse((sections['BANS'] ?? []).join('\n'));
          const activeBansCount = Array.isArray(bansRaw)
            ? bansRaw.length
            : bansRaw !== null && typeof bansRaw === 'object'
              ? Object.keys(bansRaw as Record<string, unknown>).filter(
                  (k) => !FORBIDDEN_JSON_KEYS.has(k),
                ).length
              : 0;
          pillars.firewall_ids = {
            status: 'evaluated',
            score: Math.max(0, pillarBudgets.firewall_ids),
            maxScore: 15,
            details: {
              listeningSocketsCount: sockets.length,
              exposedInternalPortsCount: exposedPorts.length,
              fail2banAvailable,
              crowdsecInstalled,
              validCrowdsecBouncers: validBouncersCount,
              activeBansCount,
              advisorEvaluated: advisorCounts.firewall_ids.evaluated,
              advisorFailed: advisorCounts.firewall_ids.failed,
            },
          };

          // 5. Mail Health (max 10)
          let mailScore = 10;
          const eximKv = parseKeyValueLines(sections['EXIM'] ?? [], secrets);
          const paniclogBytes = parseOptionalInt(eximKv['paniclog_bytes']) ?? 0;
          const queueCount = parseOptionalInt(eximKv['queue_count']) ?? 0;
          if (paniclogBytes > 0) {
            mailScore -= 6;
            addTelemetryFinding('EXIM_PANICLOG_NONEMPTY', paniclogBytes);
          }
          if (queueCount >= 100) {
            mailScore -= 6;
            addTelemetryFinding('EXIM_QUEUE_CRITICAL', queueCount);
          } else if (queueCount >= 20) {
            mailScore -= 3;
            addTelemetryFinding('EXIM_QUEUE_ELEVATED', queueCount);
          }
          pillars.mail_health = {
            status: 'evaluated',
            score: Math.max(0, mailScore),
            maxScore: 10,
            details: {
              paniclogBytes,
              queueCount,
            },
          };

          // 6. Patch & Version Posture (max 15)
          const aptKv = parseKeyValueLines(sections['APT'] ?? [], secrets);
          const aptPending = parseOptionalInt(aptKv['pending']) ?? 0;
          const aptSecurity = parseOptionalInt(aptKv['security']) ?? 0;
          const hasVersionDrift = Boolean(
            versionDriftWarning ||
              (effectiveVersion !== null && effectiveVersion !== target.expectedVersion),
          );
          let patchScore = pillarBudgets.patch_posture;
          if (aptPending >= 20) {
            patchScore -= 3;
            addTelemetryFinding('APT_PENDING_UPDATES', aptPending);
          }
          if (hasVersionDrift && !findings.some((f) => f.id === 'HX-PATCH-006')) {
            patchScore -= 4;
            addTelemetryFinding('HESTIA_VERSION_DRIFT');
          }
          pillars.patch_posture = {
            status: 'evaluated',
            score: Math.max(0, patchScore),
            maxScore: 15,
            details: {
              aptPendingUpgrades: aptPending,
              aptSecurityUpgrades: aptSecurity,
              versionDrift: hasVersionDrift,
              advisorEvaluated: advisorCounts.patch_posture.evaluated,
              advisorFailed: advisorCounts.patch_posture.failed,
            },
          };
        } else {
          // Graceful api-partial fallback
          scope = 'api-partial';
          await reportToolProgress(ctx, 1, 2, 'Scoring API-accessible service posture', secrets);

          let svcScore = 20;
          let svcTotal = 0;
          let stoppedCount = 0;
          try {
            const svcRes = await executeCatalogRead({
              transport,
              target,
              commandName: 'v-list-sys-services',
              args: ['json'],
            });
            const svcMap = svcRes.ok ? extractParsedRecord(svcRes, secrets) : undefined;
            if (svcRes.ok && svcMap) {
              const entries = Object.values(svcMap);
              svcTotal = entries.length;
              for (const svcData of entries) {
                const state =
                  svcData !== null && typeof svcData === 'object'
                    ? String((svcData as Record<string, unknown>)['STATE'] ?? '').toLowerCase()
                    : '';
                if (state !== 'running') {
                  stoppedCount += 1;
                }
              }
              if (stoppedCount > 0) {
                svcScore -= Math.min(20, stoppedCount * 5);
                addTelemetryFinding('SERVICES_STOPPED', stoppedCount);
              }
            } else {
              svcScore -= 10;
              addTelemetryFinding('SERVICES_UNAVAILABLE');
            }
          } catch {
            svcScore -= 10;
            addTelemetryFinding('SERVICES_UNAVAILABLE');
          }

          pillars.services = {
            status: 'evaluated',
            score: Math.max(0, svcScore),
            maxScore: 20,
            details: {
              servicesTotal: svcTotal,
              stoppedCount,
              mariadbAlive: null,
            },
          };
        }

        let totalEarned = 0;
        let totalPossible = 0;
        for (const pillar of Object.values(pillars)) {
          if (pillar.status === 'evaluated' && pillar.score !== null) {
            totalEarned += pillar.score;
            totalPossible += pillar.maxScore;
          }
        }
        const score = totalPossible > 0 ? Math.round((totalEarned / totalPossible) * 100) : 0;
        const grade: 'healthy' | 'degraded' | 'critical' =
          score >= 80 ? 'healthy' : score >= 50 ? 'degraded' : 'critical';

        await reportToolProgress(
          ctx,
          scope === 'ssh-full' ? 3 : 2,
          scope === 'ssh-full' ? 3 : 2,
          'Completed host scorecard',
          secrets,
        );

        const textLines: string[] = [];
        if (versionDriftWarning) {
          textLines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        textLines.push(
          `Host Scorecard (${target.id}, scope=${scope}): score=${score}/100, grade=${grade}, findings=${findings.length}`,
        );
        for (const f of findings) {
          textLines.push(`- [${f.severity.toUpperCase()}] ${f.id}: ${f.title} Remediation: ${f.remediation}`);
        }

        return {
          content: [{ type: 'text', text: textLines.join('\n') }],
          structuredContent: {
            ok: true,
            targetId: target.id,
            scope,
            transport: transport.kind,
            detectedVersion: effectiveVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
            score,
            grade,
            pillars,
            findings,
          },
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );
}
