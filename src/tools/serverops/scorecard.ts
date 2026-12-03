import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { redactText } from '../../security/redact.js';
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

const SCORECARD_FINDINGS_CATALOG = {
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
  SSHD_ROOT_LOGIN: {
    pillar: 'ssh_kernel',
    severity: 'critical',
    title: 'OpenSSH permits password/unrestricted root login (`PermitRootLogin yes`).',
    remediation: 'Set `PermitRootLogin prohibit-password` or `no` in `/etc/ssh/sshd_config` and validate with `sshd -t`.',
  },
  SSHD_PASSWORD_AUTH: {
    pillar: 'ssh_kernel',
    severity: 'warn',
    title: 'OpenSSH allows password authentication (`PasswordAuthentication yes`).',
    remediation: 'Prefer SSH key-based authentication and set `PasswordAuthentication no` in `/etc/ssh/sshd_config`.',
  },
  SSHD_MAX_AUTH_TRIES: {
    pillar: 'ssh_kernel',
    severity: 'warn',
    title: 'OpenSSH `MaxAuthTries` exceeds recommended hardening limit (> 6).',
    remediation: 'Lower `MaxAuthTries` to 3-6 in `/etc/ssh/sshd_config` and reload `sshd`.',
  },
  SYSCTL_SYNCOOKIES: {
    pillar: 'ssh_kernel',
    severity: 'warn',
    title: 'Kernel TCP SYN cookies (`net.ipv4.tcp_syncookies`) are not enabled.',
    remediation: 'Enable `net.ipv4.tcp_syncookies = 1` in sysctl configuration.',
  },
  SYSCTL_RP_FILTER: {
    pillar: 'ssh_kernel',
    severity: 'warn',
    title: 'Kernel reverse-path filtering (`net.ipv4.conf.all.rp_filter`) is disabled.',
    remediation: 'Set `net.ipv4.conf.all.rp_filter = 1` in sysctl configuration.',
  },
  SYSCTL_SUID_DUMPABLE: {
    pillar: 'ssh_kernel',
    severity: 'warn',
    title: 'Kernel SUID core dumps (`fs.suid_dumpable`) are not disabled.',
    remediation: 'Set `fs.suid_dumpable = 0` in sysctl configuration.',
  },
  IPV6_GUARD_ABSENT: {
    pillar: 'ssh_kernel',
    severity: 'info',
    title: 'IPv6 firewall guard policy (nftables/ip6tables) was not detected.',
    remediation: 'Review host IPv6 firewall policy or toolkit hardening rules if IPv6 is enabled.',
  },
  EXPOSED_INTERNAL_PORTS: {
    pillar: 'firewall_ids',
    severity: 'critical',
    title: 'Sensitive internal database/cache port(s) are bound to wildcard addresses.',
    remediation: 'Bind internal services (MariaDB, Redis, Memcached, Postgres) to `127.0.0.1` or block external access via firewall.',
  },
  FAIL2BAN_UNAVAILABLE: {
    pillar: 'firewall_ids',
    severity: 'warn',
    title: 'Fail2Ban daemon is unavailable or did not respond.',
    remediation: 'Verify `fail2ban` service status and jail configuration using `hestia_fail2ban_jails`.',
  },
  CROWDSEC_NO_BOUNCERS: {
    pillar: 'firewall_ids',
    severity: 'warn',
    title: 'CrowdSec is installed but no valid firewall bouncer is registered.',
    remediation: 'Check CrowdSec bouncer registration and service state via `hestia_crowdsec_status`.',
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
  APT_SECURITY_UPDATES: {
    pillar: 'patch_posture',
    severity: 'warn',
    title: 'Pending APT security upgrades are available on the host.',
    remediation: 'Review pending security patches and apply OS updates during a maintenance window.',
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

type ScorecardFindingId = keyof typeof SCORECARD_FINDINGS_CATALOG;

interface ScorecardFinding {
  readonly id: ScorecardFindingId;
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
        'Compute a deterministic 0-100 posture score and grade across 6 pillars (services, resources, ssh_kernel, firewall_ids, mail_health, patch_posture) using batched SSH probes or graceful api-partial fallback with strictly static remediations.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      annotations: readAnnotations,
    },
    async ({ targetId }, ctx) => {
      const resolved = await executor.resolveTargetTransport(targetId, 'hestia_host_scorecard');
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      const findings: ScorecardFinding[] = [];
      const addFinding = (id: ScorecardFindingId, count?: number) => {
        const tpl = SCORECARD_FINDINGS_CATALOG[id];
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
        await reportToolProgress(ctx, 0, 2, 'Collecting host scorecard signals', secrets);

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

          await reportToolProgress(ctx, 1, 2, 'Scoring host posture pillars', secrets);

          const verLine = (sections['VERSION'] ?? []).join('\n');
          const verMatch = verLine.match(
            /VERSION=['"]?([0-9]+\.[0-9]+\.[0-9]+[a-zA-Z0-9._-]*)['"]?/,
          );
          if (verMatch?.[1] && !effectiveVersion) {
            effectiveVersion = verMatch[1];
          }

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
              addFinding('SERVICES_STOPPED', stoppedCount);
            }
          } else {
            svcScore -= 10;
            addFinding('SERVICES_UNAVAILABLE');
          }
          if (!mariadbAlive) {
            svcScore -= 10;
            addFinding('MARIADB_UNREACHABLE');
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
                addFinding('DISK_CRITICAL', diskPct);
              } else if (diskPct >= 85) {
                resScore -= 8;
                addFinding('DISK_HIGH', diskPct);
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
                addFinding('MEMORY_LOW', memAvailPct);
              }
            }
          }
          const failedUnitsCount = (sections['FAILED_UNITS'] ?? []).filter(
            (l) => l.trim().length > 0,
          ).length;
          if (failedUnitsCount > 0) {
            resScore -= Math.min(10, failedUnitsCount * 5);
            addFinding('SYSTEMD_FAILED_UNITS', failedUnitsCount);
          }
          const rebootRequired = (sections['REBOOT'] ?? []).some((l) =>
            l.includes('REBOOT_REQUIRED=yes'),
          );
          if (rebootRequired) {
            resScore -= 3;
            addFinding('REBOOT_REQUIRED');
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

          // 3. SSH & Kernel Hardening (max 20)
          let sshScore = 20;
          const sshd = parseSshdKv(sections['SSHD'] ?? [], secrets);
          const sysctl = parseSysctlKv(sections['SYSCTL'] ?? [], secrets);
          const ipv6GuardPresent = hasIpv6FirewallGuard(sections['IPV6_GUARD'] ?? [], secrets);
          if (sshd['permitrootlogin']?.toLowerCase() === 'yes') {
            sshScore -= 8;
            addFinding('SSHD_ROOT_LOGIN');
          }
          if (sshd['passwordauthentication']?.toLowerCase() === 'yes') {
            sshScore -= 6;
            addFinding('SSHD_PASSWORD_AUTH');
          }
          const maxAuthTries = parseOptionalInt(sshd['maxauthtries']);
          if (maxAuthTries !== null && maxAuthTries > 6) {
            sshScore -= 3;
            addFinding('SSHD_MAX_AUTH_TRIES', maxAuthTries);
          }
          if (sysctl['net.ipv4.tcp_syncookies'] !== undefined && sysctl['net.ipv4.tcp_syncookies'] !== '1') {
            sshScore -= 4;
            addFinding('SYSCTL_SYNCOOKIES');
          }
          if (sysctl['net.ipv4.conf.all.rp_filter'] === '0') {
            sshScore -= 3;
            addFinding('SYSCTL_RP_FILTER');
          }
          if (sysctl['fs.suid_dumpable'] !== undefined && sysctl['fs.suid_dumpable'] !== '0') {
            sshScore -= 3;
            addFinding('SYSCTL_SUID_DUMPABLE');
          }
          if (!ipv6GuardPresent) {
            sshScore -= 3;
            addFinding('IPV6_GUARD_ABSENT');
          }
          pillars.ssh_kernel = {
            status: 'evaluated',
            score: Math.max(0, sshScore),
            maxScore: 20,
            details: {
              sshdCollectedCount: Object.keys(sshd).length,
              sysctlCollectedCount: Object.keys(sysctl).length,
              ipv6GuardPresent,
            },
          };

          // 4. Firewall & IDS (max 15)
          let fwScore = 15;
          const sockets = parseSocketsList(sections['SOCKETS'] ?? [], secrets);
          const exposedPorts = sockets.filter((s) => {
            const wildcard =
              s.localAddress === '0.0.0.0' ||
              s.localAddress === '[::]' ||
              s.localAddress === '::' ||
              s.localAddress === '*';
            return wildcard && INTERNAL_SENSITIVE_PORTS.has(s.port);
          });
          if (exposedPorts.length > 0) {
            fwScore -= 10;
            addFinding('EXPOSED_INTERNAL_PORTS', exposedPorts.length);
          }
          const fail2banAvailable = !(sections['FAIL2BAN'] ?? []).some((l) =>
            l.includes('FAIL2BAN_UNAVAILABLE'),
          );
          if (!fail2banAvailable) {
            fwScore -= 5;
            addFinding('FAIL2BAN_UNAVAILABLE');
          }
          const csRaw = (sections['CROWDSEC'] ?? []).join('\n').trim();
          const crowdsecInstalled = csRaw.length > 0 && !csRaw.includes('CROWDSEC_NOT_INSTALLED');
          const csBouncers = parseCrowdsecBouncersList(sections['CROWDSEC'] ?? [], secrets);
          const validBouncersCount = csBouncers.filter((b) => b.valid).length;
          if (crowdsecInstalled && validBouncersCount === 0) {
            fwScore -= 3;
            addFinding('CROWDSEC_NO_BOUNCERS');
          }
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
            score: Math.max(0, fwScore),
            maxScore: 15,
            details: {
              listeningSocketsCount: sockets.length,
              exposedInternalPortsCount: exposedPorts.length,
              fail2banAvailable,
              crowdsecInstalled,
              validCrowdsecBouncers: validBouncersCount,
              activeBansCount,
            },
          };

          // 5. Mail Health (max 10)
          let mailScore = 10;
          const eximKv = parseKeyValueLines(sections['EXIM'] ?? [], secrets);
          const paniclogBytes = parseOptionalInt(eximKv['paniclog_bytes']) ?? 0;
          const queueCount = parseOptionalInt(eximKv['queue_count']) ?? 0;
          if (paniclogBytes > 0) {
            mailScore -= 6;
            addFinding('EXIM_PANICLOG_NONEMPTY', paniclogBytes);
          }
          if (queueCount >= 100) {
            mailScore -= 6;
            addFinding('EXIM_QUEUE_CRITICAL', queueCount);
          } else if (queueCount >= 20) {
            mailScore -= 3;
            addFinding('EXIM_QUEUE_ELEVATED', queueCount);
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
          let patchScore = 15;
          const aptKv = parseKeyValueLines(sections['APT'] ?? [], secrets);
          const aptPending = parseOptionalInt(aptKv['pending']) ?? 0;
          const aptSecurity = parseOptionalInt(aptKv['security']) ?? 0;
          const hasVersionDrift = Boolean(
            versionDriftWarning ||
              (effectiveVersion !== null && effectiveVersion !== target.expectedVersion),
          );
          if (aptSecurity > 0) {
            patchScore -= Math.min(8, aptSecurity >= 5 ? 8 : 5);
            addFinding('APT_SECURITY_UPDATES', aptSecurity);
          }
          if (aptPending >= 20) {
            patchScore -= 3;
            addFinding('APT_PENDING_UPDATES', aptPending);
          }
          if (hasVersionDrift) {
            patchScore -= 4;
            addFinding('HESTIA_VERSION_DRIFT');
          }
          pillars.patch_posture = {
            status: 'evaluated',
            score: Math.max(0, patchScore),
            maxScore: 15,
            details: {
              aptPendingUpgrades: aptPending,
              aptSecurityUpgrades: aptSecurity,
              versionDrift: hasVersionDrift,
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
                addFinding('SERVICES_STOPPED', stoppedCount);
              }
            } else {
              svcScore -= 10;
              addFinding('SERVICES_UNAVAILABLE');
            }
          } catch {
            svcScore -= 10;
            addFinding('SERVICES_UNAVAILABLE');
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

        await reportToolProgress(ctx, 2, 2, 'Completed host scorecard', secrets);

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
