import { randomBytes } from 'node:crypto';
import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { ADVISOR_CATALOG_BY_ID } from '../../advisor/catalog.js';
import { runHardeningAdvisor } from '../../advisor/engine.js';
import type { AdvisorFinding, AdvisorResult } from '../../advisor/types.js';
import type { PlatformOsId } from '../../platform/profile.js';
import { getToolOutputSchema } from '../../protocol/output-schemas.js';
import { redactError, redactText } from '../../security/redact.js';
import { EXT_PROBE_IDS, registerExtProbes } from '../../transport/ssh/ext-probes.js';
import type { HestiaExecutor } from '../executor.js';
import { reportToolProgress } from '../mcp-context.js';
import {
  evaluatePortExposure,
  parsePortExposureOutput,
  SERVER_SECURITY_PROFILES,
  type PortExposureEvaluation,
  type PortExposureFinding,
  type ServerSecurityProfile,
} from '../serverops/port-exposure-audit.js';
import {
  executeCatalogRead,
  extractParsedRecord,
  failClosedProbeResult,
  sshRequiredResult,
  targetIdField,
  transportErrorResult,
  wrapUntrustedOutput,
} from '../shared.js';

registerExtProbes();

export const GUIDED_HARDENING_TOOL_COUNT = 1;

export type ToolkitAutomatedToolName =
  | 'hestia_harden_apply'
  | 'hestia_fail2ban_optimize'
  | 'hestia_logrotate_optimize'
  | 'hestia_exim_limit_apply'
  | 'hestia_clean_garbage';

export type GuidedHardeningPhaseKey =
  | 'phase1_safe'
  | 'phase2_network'
  | 'phase3_lockout_guarded';

export interface ToolkitOptionHint {
  readonly repository: 'webxtekstudio/hestiacp-toolkit';
  readonly automatedTools: readonly ToolkitAutomatedToolName[];
  readonly note: string;
}

export interface GuidedHardeningStep {
  readonly id: string;
  readonly title: string;
  readonly phase: GuidedHardeningPhaseKey;
  readonly severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  readonly source: 'advisor' | 'port_exposure' | 'profile_baseline';
  readonly why: string;
  readonly how: string;
  readonly rollback: string;
  readonly lockoutRisk: boolean;
  readonly lockoutWarning?: string;
  readonly automatedTool?: ToolkitAutomatedToolName;
  readonly automatedWorkflow?: readonly string[];
  readonly toolkitOption?: ToolkitOptionHint;
}

export interface GuidedHardeningPlan {
  readonly profile: ServerSecurityProfile;
  readonly toolkitInstalled: boolean;
  readonly includeToolkitGuidance: boolean;
  readonly osId: PlatformOsId;
  readonly osVersion: string;
  readonly score: number;
  readonly advisorScore: number;
  readonly portExposureScore: number;
  readonly portExposureGrade: PortExposureEvaluation['grade'];
  readonly phases: {
    readonly phase1_safe: readonly GuidedHardeningStep[];
    readonly phase2_network: readonly GuidedHardeningStep[];
    readonly phase3_lockout_guarded: readonly GuidedHardeningStep[];
  };
  readonly workflow: {
    readonly mode: 'toolkit-automated' | 'manual-distro-guided';
    readonly steps: readonly string[];
    readonly recommendedAutomatedTools: readonly ToolkitAutomatedToolName[];
    readonly toolkitOption?: ToolkitOptionHint;
  };
  readonly summary: {
    readonly totalSteps: number;
    readonly phase1SafeCount: number;
    readonly phase2NetworkCount: number;
    readonly phase3LockoutGuardedCount: number;
    readonly lockoutGuardedCount: number;
    readonly automatedStepsCount: number;
  };
  readonly warnings: readonly string[];
}

export interface BuildGuidedHardeningPlanInput {
  readonly profile: ServerSecurityProfile;
  readonly includeToolkitGuidance: boolean;
  readonly advisorResult: AdvisorResult;
  readonly portExposure: PortExposureEvaluation;
}

const TOOLKIT_WORKFLOW_STEPS = [
  'hestia_ops_snapshot',
  'dryRun',
  'apply',
  'hestia_ops_diff',
] as const;

const MANUAL_WORKFLOW_STEPS = [
  'hestia_ops_snapshot',
  'manual_apply',
  'verify_services',
  'hestia_ops_diff',
] as const;

const GUIDED_HARDENING_READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

const PROFILE_WHY_CONTEXT: Readonly<Record<ServerSecurityProfile, string>> = {
  public_hosting:
    'Multi-tenant public hosting requires strict tenant isolation, Fail2Ban/CrowdSec protection, and minimal internal port exposure.',
  cloudflare_origin:
    'Cloudflare origin hosts must prevent direct-to-origin bypass on ports 80/443 and trust only published Cloudflare CIDRs for real-IP logging.',
  wordpress_agency:
    'WordPress agency servers are primary targets for xmlrpc/wp-login brute force, open_basedir escapes, and exposed legacy FTP or backup files.',
  web_only_no_mail:
    'Web-only servers without local mail/FTP/DNS should eliminate unused service attack surfaces and avoid Exim/Dovecot exposure.',
  private_panel:
    'Private panel servers should keep HestiaCP :8083 and administrative services restricted exclusively to trusted VPN or bastion CIDRs.',
};

function mapAdvisorIdToToolkitTool(checkId: string): ToolkitAutomatedToolName | undefined {
  if (checkId === 'HX-FW-004') {
    return 'hestia_fail2ban_optimize';
  }
  if (
    checkId.startsWith('HX-SSH-') ||
    checkId.startsWith('HX-KRN-') ||
    checkId === 'HX-FW-001' ||
    checkId === 'HX-FW-005' ||
    checkId === 'HX-FW-006' ||
    checkId === 'HX-PATCH-001' ||
    checkId === 'HX-PATCH-004'
  ) {
    return 'hestia_harden_apply';
  }
  return undefined;
}

function mapPortFindingToToolkitTool(findingId: string): ToolkitAutomatedToolName | undefined {
  if (findingId === 'PORT-IPV6-WILDCARD-UNGUARDED') {
    return 'hestia_harden_apply';
  }
  return undefined;
}

function resolveDistroManualCommand(
  finding: AdvisorFinding,
  osId: PlatformOsId,
): string {
  const entry = ADVISOR_CATALOG_BY_ID.get(finding.id);
  if (!entry) {
    return finding.remediation.command;
  }
  if (osId === 'debian') {
    return entry.remediation.manual.debian;
  }
  if (osId === 'ubuntu') {
    return entry.remediation.manual.ubuntu;
  }
  return entry.remediation.manual.fallback;
}

function buildAdvisorRollback(finding: AdvisorFinding): string {
  switch (finding.category) {
    case 'SSH':
      return 'Keep an active root/sudo SSH session open; revert /etc/ssh/sshd_config.d/99-hardening.conf, run "sshd -t", and run "systemctl reload ssh".';
    case 'KRN':
      return 'Remove or adjust the modified key in /etc/sysctl.d/99-hardening.conf and re-apply defaults with "sysctl --system".';
    case 'FW':
      if (finding.id === 'HX-FW-003') {
        return 'Restore previous HestiaCP firewall rule for port 8083 via console/SSH ("v-add-firewall-rule ACCEPT 0.0.0.0/0 8083 TCP") if admin access is blocked.';
      }
      if (finding.id === 'HX-FW-001') {
        return 'Flush or restore previous ip6tables/nftables IPv6 policy ("ip6tables -P INPUT ACCEPT" or "nft flush table ip6 hestia_ipv6_guard") via console if IPv6 traffic breaks.';
      }
      return 'Restore previous Fail2Ban/CrowdSec or firewall rules from hestia_ops_snapshot and restart affected security services.';
    case 'FS':
      return 'Restore prior file permissions/ownership recorded in hestia_ops_snapshot or visudo backup before the change.';
    case 'PATCH':
      if (finding.id === 'HX-PATCH-003') {
        return 'Boot the previous kernel entry from the GRUB menu if a kernel reboot fails, or restore /etc/apt/apt.conf.d/99-keep-custom-configs.';
      }
      return 'Remove /etc/apt/apt.conf.d/99-keep-custom-configs or revert /etc/apt/apt.conf.d/20auto-upgrades to restore previous APT behavior.';
    case 'WEB':
      return 'Restore the backed-up Nginx/Apache/PHP-FPM config file, validate with "nginx -t" / "php-fpm -t", and reload the service.';
  }
}

function buildPortFindingRollback(finding: PortExposureFinding): string {
  switch (finding.id) {
    case 'PORT-DB-CACHE-EXPOSED':
      return 'Restore previous bind-address in MariaDB/PostgreSQL/Redis config and reload the database/cache service.';
    case 'PORT-PANEL-8083-OPEN':
      return 'Re-add temporary panel rule from SSH/console ("v-add-firewall-rule ACCEPT <your-ip>/32 8083 TCP") or restore prior rule from hestia_ops_snapshot.';
    case 'PORT-CLOUDFLARE-ORIGIN-BYPASS':
      return 'Restore standard 80/443 ACCEPT rules with v-add-firewall-rule if Cloudflare proxy routing is temporarily disabled.';
    case 'PORT-UNUSED-SERVICE-EXPOSED':
    case 'PORT-FTP-EXPOSED':
    case 'PORT-PRIVATE-PANEL-PUBLIC-SURFACE':
    case 'PORT-SSH-OPEN':
      return 'Re-enable the disabled systemd unit or re-add the firewall rule from hestia_ops_snapshot.';
    case 'PORT-IPV6-WILDCARD-UNGUARDED':
      return 'Remove the added ip6tables/nftables IPv6 guard table or flush rules if IPv6 connectivity is disrupted.';
    default:
      return 'Compare against hestia_ops_snapshot using hestia_ops_diff and revert modified service or firewall rules.';
  }
}

function classifyAdvisorPhase(finding: AdvisorFinding): GuidedHardeningPhaseKey {
  if (finding.lockoutRisk) {
    return 'phase3_lockout_guarded';
  }
  if (finding.category === 'FW' || finding.id === 'HX-WEB-007') {
    return 'phase2_network';
  }
  return 'phase1_safe';
}

function classifyPortFindingPhase(finding: PortExposureFinding): GuidedHardeningPhaseKey {
  if (finding.lockoutRisk) {
    return 'phase3_lockout_guarded';
  }
  return 'phase2_network';
}

function makeToolkitOption(
  tools: readonly ToolkitAutomatedToolName[],
  note: string,
): ToolkitOptionHint {
  return {
    repository: 'webxtekstudio/hestiacp-toolkit',
    automatedTools: tools,
    note,
  };
}

function buildManualDistroBaselineCommand(
  kind: 'logrotate' | 'garbage' | 'exim',
  osId: PlatformOsId,
): string {
  const pkgHint = osId === 'ubuntu' || osId === 'debian' ? 'apt/systemd' : 'Linux';
  if (kind === 'logrotate') {
    return `Configure daily 14-day rotation in /etc/logrotate.d/nginx and /etc/logrotate.d/apache2 (${pkgHint}) and validate with "logrotate -d /etc/logrotate.conf".`;
  }
  if (kind === 'garbage') {
    return 'Prune expired backup/SSL tmp.* staging files, stale /var/lib/php/sessions, and old rotated logs (or use hestia_host_hygiene_cleanup dryRun first).';
  }
  return 'Set message_size_limit and outbound ratelimit ACLs in /etc/exim4/exim4.conf.template, back up the file first, and reload exim4.';
}

/**
 * Combines Host Hardening Advisor findings, Port Exposure Audit findings, and
 * companion toolkit capability detection into a 3-phase guided hardening plan.
 */
export function buildGuidedHardeningPlan(
  input: BuildGuidedHardeningPlanInput,
): GuidedHardeningPlan {
  const { profile, includeToolkitGuidance, advisorResult, portExposure } = input;
  const toolkitInstalled = advisorResult.platform.toolkitInstalled;
  const osId = advisorResult.platform.osId;
  const osVersion = advisorResult.platform.versionId;
  const profileContext = PROFILE_WHY_CONTEXT[profile];

  const phase1: GuidedHardeningStep[] = [];
  const phase2: GuidedHardeningStep[] = [];
  const phase3: GuidedHardeningStep[] = [];

  const pushStep = (step: GuidedHardeningStep): void => {
    if (step.phase === 'phase1_safe') {
      phase1.push(step);
    } else if (step.phase === 'phase2_network') {
      phase2.push(step);
    } else {
      phase3.push(step);
    }
  };

  // 1. Materialize failing advisor findings
  for (const finding of advisorResult.findings) {
    if (finding.status !== 'fail') continue;
    const phase = classifyAdvisorPhase(finding);
    const mappedTool = mapAdvisorIdToToolkitTool(finding.id);
    const manualHow = resolveDistroManualCommand(finding, osId);
    const how =
      toolkitInstalled && mappedTool
        ? `Run ${mappedTool} (preview with dryRun=true / scriptDryRun=true) or execute ${finding.remediation.command}.`
        : manualHow;

    const toolkitOption =
      !toolkitInstalled && includeToolkitGuidance && mappedTool
        ? makeToolkitOption(
            [mappedTool],
            `Optional: install webxtekstudio/hestiacp-toolkit on the host to automate this check via ${mappedTool}.`,
          )
        : undefined;

    pushStep({
      id: finding.id,
      title: finding.title,
      phase,
      severity: finding.severity,
      source: 'advisor',
      why: `${finding.rationale} (${profileContext})`,
      how,
      rollback: buildAdvisorRollback(finding),
      lockoutRisk: finding.lockoutRisk,
      ...(finding.remediation.lockoutWarning
        ? { lockoutWarning: finding.remediation.lockoutWarning }
        : {}),
      ...(toolkitInstalled && mappedTool
        ? {
            automatedTool: mappedTool,
            automatedWorkflow: [...TOOLKIT_WORKFLOW_STEPS],
          }
        : {}),
      ...(toolkitOption ? { toolkitOption } : {}),
    });
  }

  // 2. Materialize port exposure findings (avoiding duplicate IPv6/8083 noise only by keeping distinct IDs)
  for (const pf of portExposure.findings) {
    if (pf.id === 'PORT-FIREWALL-UNAVAILABLE') continue;
    const phase = classifyPortFindingPhase(pf);
    const mappedTool = mapPortFindingToToolkitTool(pf.id);
    const how =
      toolkitInstalled && mappedTool
        ? `Run ${mappedTool} (preview with dryRun=true) or apply: ${pf.recommendation}`
        : pf.recommendation;
    const toolkitOption =
      !toolkitInstalled && includeToolkitGuidance && mappedTool
        ? makeToolkitOption(
            [mappedTool],
            `Optional: install webxtekstudio/hestiacp-toolkit to automate IPv6/firewall parity via ${mappedTool}.`,
          )
        : undefined;

    pushStep({
      id: pf.id,
      title: pf.title,
      phase,
      severity: pf.severity,
      source: 'port_exposure',
      why: `${pf.detail} (${profileContext})`,
      how,
      rollback: buildPortFindingRollback(pf),
      lockoutRisk: pf.lockoutRisk,
      ...(pf.lockoutRisk
        ? {
            lockoutWarning:
              'Verify an active secondary admin/VPN allow rule before restricting or dropping existing access.',
          }
        : {}),
      ...(toolkitInstalled && mappedTool
        ? {
            automatedTool: mappedTool,
            automatedWorkflow: [...TOOLKIT_WORKFLOW_STEPS],
          }
        : {}),
      ...(toolkitOption ? { toolkitOption } : {}),
    });
  }

  // 3. Profile baseline & toolkit automation recommendations
  if (includeToolkitGuidance) {
    const existingTools = new Set(
      [...phase1, ...phase2, ...phase3]
        .map((s) => s.automatedTool)
        .filter((t): t is ToolkitAutomatedToolName => t !== undefined),
    );

    if (!existingTools.has('hestia_harden_apply')) {
      const hardenWhy = `Ensure baseline SSH, sysctl, IPv6, and CrowdSec/APT hardening pillars align with ${profile}.`;
      pushStep({
        id: 'PROFILE-BASELINE-HARDEN',
        title: `Verify baseline hardening pillars for ${profile}`,
        phase: 'phase1_safe',
        severity: 'info',
        source: 'profile_baseline',
        why: hardenWhy,
        how: toolkitInstalled
          ? 'Run hestia_harden_apply with profile="base" (or "all") following the snapshot -> dryRun -> apply -> diff workflow.'
          : `Review /etc/sysctl.d/99-hardening.conf, /etc/ssh/sshd_config.d/99-hardening.conf, and /etc/apt/apt.conf.d/99-keep-custom-configs for ${osId === 'unknown' ? 'Linux' : osId}.`,
        rollback: 'Revert modified config drop-ins from hestia_ops_snapshot and reload services.',
        lockoutRisk: false,
        ...(toolkitInstalled
          ? {
              automatedTool: 'hestia_harden_apply',
              automatedWorkflow: [...TOOLKIT_WORKFLOW_STEPS],
            }
          : {
              toolkitOption: makeToolkitOption(
                ['hestia_harden_apply'],
                'Optional: install webxtekstudio/hestiacp-toolkit to run idempotent multi-pillar hardening via hestia_harden_apply.',
              ),
            }),
      });
    }

    if (!existingTools.has('hestia_fail2ban_optimize')) {
      pushStep({
        id: 'PROFILE-BASELINE-FAIL2BAN',
        title: 'Optimize Fail2Ban thresholds and jail coverage',
        phase: 'phase2_network',
        severity: 'low',
        source: 'profile_baseline',
        why: `Balanced Fail2Ban ban times and recidive thresholds curb repeated brute-force probes on ${profile} hosts.`,
        how: toolkitInstalled
          ? 'Run hestia_fail2ban_optimize (with scriptDryRun=true first) to apply balanced Fail2Ban jail thresholds.'
          : 'Review /etc/fail2ban/jail.local bantime, findtime, maxretry, and recidive jail settings, then run "fail2ban-client reload".',
        rollback: 'Restore previous /etc/fail2ban/jail.local backup and run "systemctl restart fail2ban".',
        lockoutRisk: false,
        ...(toolkitInstalled
          ? {
              automatedTool: 'hestia_fail2ban_optimize',
              automatedWorkflow: [...TOOLKIT_WORKFLOW_STEPS],
            }
          : {
              toolkitOption: makeToolkitOption(
                ['hestia_fail2ban_optimize'],
                'Optional: install webxtekstudio/hestiacp-toolkit to automate Fail2Ban tuning via hestia_fail2ban_optimize.',
              ),
            }),
      });
    }

    pushStep({
      id: 'PROFILE-BASELINE-LOGROTATE',
      title: 'Enforce daily Apache/Nginx log rotation (14-day retention)',
      phase: 'phase1_safe',
      severity: 'low',
      source: 'profile_baseline',
      why: 'Unbounded web logs exhaust root disk space during traffic spikes or HTTP scans.',
      how: toolkitInstalled
        ? 'Run hestia_logrotate_optimize (preview with scriptDryRun=true) to standardize daily 14-day web log rotation.'
        : buildManualDistroBaselineCommand('logrotate', osId),
      rollback: 'Restore previous /etc/logrotate.d/nginx and /etc/logrotate.d/apache2 files from backup.',
      lockoutRisk: false,
      ...(toolkitInstalled
        ? {
            automatedTool: 'hestia_logrotate_optimize',
            automatedWorkflow: [...TOOLKIT_WORKFLOW_STEPS],
          }
        : {
            toolkitOption: makeToolkitOption(
              ['hestia_logrotate_optimize'],
              'Optional: install webxtekstudio/hestiacp-toolkit to configure web log rotation via hestia_logrotate_optimize.',
            ),
          }),
    });

    if (profile !== 'web_only_no_mail') {
      pushStep({
        id: 'PROFILE-BASELINE-EXIM-LIMIT',
        title: 'Apply Exim4 outbound rate and message size limits',
        phase: 'phase1_safe',
        severity: 'low',
        source: 'profile_baseline',
        why: 'Outbound rate limiting prevents a single compromised mailbox or PHP script from exhausting server IP reputation.',
        how: toolkitInstalled
          ? 'Run hestia_exim_limit_apply (preview with dryRun=true first) to enforce Exim4 outbound ratelimits and message_size_limit.'
          : buildManualDistroBaselineCommand('exim', osId),
        rollback: 'Restore /etc/exim4/exim4.conf.template.bak to /etc/exim4/exim4.conf.template and reload exim4.',
        lockoutRisk: false,
        ...(toolkitInstalled
          ? {
              automatedTool: 'hestia_exim_limit_apply',
              automatedWorkflow: [...TOOLKIT_WORKFLOW_STEPS],
            }
          : {
              toolkitOption: makeToolkitOption(
                ['hestia_exim_limit_apply'],
                'Optional: install webxtekstudio/hestiacp-toolkit to configure Exim4 outbound rate limits via hestia_exim_limit_apply.',
              ),
            }),
      });
    }

    pushStep({
      id: 'PROFILE-BASELINE-CLEAN-GARBAGE',
      title: 'Purge stale temporary artifacts and rotated log buildup',
      phase: 'phase1_safe',
      severity: 'info',
      source: 'profile_baseline',
      why: 'Periodic cleanup of expired staging folders, PHP sessions, and old rotated logs preserves / and /var headroom.',
      how: toolkitInstalled
        ? 'Run hestia_clean_garbage (preview with dryRun=true) to reclaim stale temporary and log storage.'
        : buildManualDistroBaselineCommand('garbage', osId),
      rollback: 'Cleanup targets expired temporary/rotated artifacts only; verify backups exist before purging.',
      lockoutRisk: false,
      ...(toolkitInstalled
        ? {
            automatedTool: 'hestia_clean_garbage',
            automatedWorkflow: [...TOOLKIT_WORKFLOW_STEPS],
          }
        : {
            toolkitOption: makeToolkitOption(
              ['hestia_clean_garbage'],
              'Optional: install webxtekstudio/hestiacp-toolkit to automate stale artifact cleanup via hestia_clean_garbage.',
            ),
          }),
    });
  }

  const allSteps = [...phase1, ...phase2, ...phase3];
  const recommendedAutomatedTools = [
    ...new Set(
      allSteps
        .map((s) => s.automatedTool)
        .filter((t): t is ToolkitAutomatedToolName => t !== undefined),
    ),
  ];

  const allToolkitOptions: ToolkitAutomatedToolName[] = [
    'hestia_harden_apply',
    'hestia_fail2ban_optimize',
    'hestia_logrotate_optimize',
    ...(profile !== 'web_only_no_mail' ? (['hestia_exim_limit_apply'] as const) : []),
    'hestia_clean_garbage',
  ];

  const combinedScore = Math.round(
    (advisorResult.summary.postureScore + portExposure.exposureScore) / 2,
  );

  return {
    profile,
    toolkitInstalled,
    includeToolkitGuidance,
    osId,
    osVersion,
    score: combinedScore,
    advisorScore: advisorResult.summary.postureScore,
    portExposureScore: portExposure.exposureScore,
    portExposureGrade: portExposure.grade,
    phases: {
      phase1_safe: phase1,
      phase2_network: phase2,
      phase3_lockout_guarded: phase3,
    },
    workflow: {
      mode: toolkitInstalled ? 'toolkit-automated' : 'manual-distro-guided',
      steps: toolkitInstalled ? [...TOOLKIT_WORKFLOW_STEPS] : [...MANUAL_WORKFLOW_STEPS],
      recommendedAutomatedTools,
      ...(!toolkitInstalled && includeToolkitGuidance
        ? {
            toolkitOption: makeToolkitOption(
              allToolkitOptions,
              'Install webxtekstudio/hestiacp-toolkit on the host to unlock automated dryRun/apply hardening workflows.',
            ),
          }
        : {}),
    },
    summary: {
      totalSteps: allSteps.length,
      phase1SafeCount: phase1.length,
      phase2NetworkCount: phase2.length,
      phase3LockoutGuardedCount: phase3.length,
      lockoutGuardedCount: allSteps.filter((s) => s.lockoutRisk).length,
      automatedStepsCount: allSteps.filter((s) => s.automatedTool !== undefined).length,
    },
    warnings: [...advisorResult.warnings],
  };
}

/**
 * Registers the read-only `hestia_guided_hardening_plan` MCP tool.
 */
export function registerGuidedHardeningTool(
  server: McpServer,
  executor: HestiaExecutor,
): void {
  const outputSchema = getToolOutputSchema('hestia_guided_hardening_plan');

  server.registerTool(
    'hestia_guided_hardening_plan',
    {
      title: 'Build Guided 3-Phase Hardening Plan',
      description:
        'Combine host hardening advisor checks, live port/IPv6 exposure audit, and toolkit detection into a 3-phase guided hardening plan (phase1_safe, phase2_network, phase3_lockout_guarded) tailored to a server security profile, with automated MCP workflow mappings when webxtekstudio/hestiacp-toolkit is installed or distro-specific manual commands when absent.',
      inputSchema: z.object({
        profile: z
          .enum(SERVER_SECURITY_PROFILES)
          .optional()
          .describe(
            'Server security posture profile (public_hosting, cloudflare_origin, wordpress_agency, web_only_no_mail, private_panel). Defaults to public_hosting.',
          ),
        includeToolkitGuidance: z
          .boolean()
          .optional()
          .describe('Include companion toolkit automated workflows or optional toolkit hints (default true).'),
        targetId: targetIdField,
      }),
      ...(outputSchema ? { outputSchema } : {}),
      annotations: GUIDED_HARDENING_READ_ANNOTATIONS,
    },
    async ({ profile, includeToolkitGuidance, targetId }, ctx) => {
      const selectedProfile: ServerSecurityProfile = profile ?? 'public_hosting';
      const shouldIncludeToolkit = includeToolkitGuidance ?? true;

      const resolved = await executor.resolveTargetTransport(
        targetId,
        'hestia_guided_hardening_plan',
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.executeRegisteredProbe) {
        return sshRequiredResult(
          target.id,
          'Guided hardening planning requires an SSH target transport.',
        );
      }

      try {
        await reportToolProgress(ctx, 0, 3, 'Running host hardening advisor probes', secrets);
        const advisorResult = await runHardeningAdvisor({
          target,
          transport,
          includePassed: false,
          detectedVersion,
          secrets,
        });

        await reportToolProgress(ctx, 1, 3, 'Auditing live listening ports and firewall rules', secrets);
        const nonce = randomBytes(6).toString('hex');
        const portProbeRes = await transport.executeRegisteredProbe({
          targetId: target.id,
          probeId: EXT_PROBE_IDS.portExposureAudit,
          params: { nonce },
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: Math.min(target.policy.maxOutputBytes, 131_072),
        });
        const earlyProbeFail = failClosedProbeResult({
          targetId: target.id,
          probeName: 'Port exposure probe',
          probeResult: portProbeRes,
          secrets,
        });
        if (earlyProbeFail) {
          return earlyProbeFail;
        }

        let firewallRules: Record<string, unknown> | null = null;
        let firewallQueryError: string | undefined;
        try {
          const fwRes = await executeCatalogRead({
            transport,
            target,
            commandName: 'v-list-firewall',
            args: ['json'],
          });
          if (fwRes.ok) {
            firewallRules = extractParsedRecord(fwRes, secrets) ?? null;
            if (!firewallRules) {
              firewallQueryError = 'v-list-firewall returned non-JSON or empty output.';
            }
          } else {
            firewallQueryError = redactText(
              fwRes.stderr.trim() || `v-list-firewall exited ${fwRes.exitCode}`,
              secrets,
            );
          }
        } catch (error) {
          firewallQueryError = redactError(error, secrets);
        }

        let sysConfig: Record<string, unknown> | null = null;
        try {
          const cfgRes = await executeCatalogRead({
            transport,
            target,
            commandName: 'v-list-sys-config',
            args: ['json'],
          });
          if (cfgRes.ok) {
            sysConfig = extractParsedRecord(cfgRes, secrets) ?? null;
          }
        } catch {
          // Non-fatal fallback.
        }

        await reportToolProgress(ctx, 2, 3, 'Synthesizing 3-phase hardening plan', secrets);
        const redactedPortStdout = redactText(portProbeRes.stdout, secrets);
        const parsedPortProbe = parsePortExposureOutput(redactedPortStdout, nonce, secrets);
        const nonceFail = failClosedProbeResult({
          targetId: target.id,
          probeName: 'Port exposure probe',
          probeResult: portProbeRes,
          nonceMatched: parsedPortProbe.nonceMatched,
          secrets,
        });
        if (nonceFail) {
          return nonceFail;
        }
        const portExposure = evaluatePortExposure({
          profile: selectedProfile,
          parsedProbe: parsedPortProbe,
          firewallRules,
          sysConfig,
          ...(firewallQueryError ? { firewallQueryError } : {}),
        });

        const plan = buildGuidedHardeningPlan({
          profile: selectedProfile,
          includeToolkitGuidance: shouldIncludeToolkit,
          advisorResult,
          portExposure,
        });

        await reportToolProgress(ctx, 3, 3, 'Completed guided hardening plan', secrets);

        const lines: string[] = [];
        if (versionDriftWarning) {
          lines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        lines.push(
          `Guided Hardening Plan (${target.id}, profile=${plan.profile}, toolkitInstalled=${String(plan.toolkitInstalled)}, score=${plan.score}/100): phase1_safe=${plan.summary.phase1SafeCount}, phase2_network=${plan.summary.phase2NetworkCount}, phase3_lockout_guarded=${plan.summary.phase3LockoutGuardedCount}.`,
        );
        lines.push(`Workflow (${plan.workflow.mode}): ${plan.workflow.steps.join(' -> ')}`);

        for (const [phaseName, steps] of Object.entries(plan.phases)) {
          if (steps.length === 0) continue;
          lines.push(
            `${phaseName}:\n${steps
              .map(
                (s) =>
                  `- [${s.severity.toUpperCase()}] ${s.id}: ${s.title}${s.automatedTool ? ` [tool=${s.automatedTool}]` : ''}${s.lockoutRisk ? ' [LOCKOUT RISK]' : ''}`,
              )
              .join('\n')}`,
          );
        }

        const evidenceBlocks: string[] = [];
        if (advisorResult.untrustedOutput) {
          evidenceBlocks.push(advisorResult.untrustedOutput);
        }
        if (redactedPortStdout.trim().length > 0) {
          evidenceBlocks.push(wrapUntrustedOutput('port_exposure_probe', redactedPortStdout));
        }
        if (evidenceBlocks.length > 0) {
          lines.push(evidenceBlocks.join('\n\n'));
        }

        return {
          content: [{ type: 'text', text: lines.join('\n\n') }],
          structuredContent: {
            ok: true,
            targetId: target.id,
            transport: transport.kind,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
            ...plan,
            portExposure: {
              exposureScore: portExposure.exposureScore,
              grade: portExposure.grade,
              findingsCount: portExposure.findings.length,
              hasGlobalIpv6: portExposure.hasGlobalIpv6,
              hasIpv6Guard: portExposure.hasIpv6Guard,
            },
            advisorSummary: advisorResult.summary,
          },
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );
}
