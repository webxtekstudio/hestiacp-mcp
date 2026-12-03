import { randomBytes } from 'node:crypto';
import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import type { TargetConfig } from '../config/env.js';
import {
  createDefaultPlatformProfile,
  getPlatformCompatibility,
  type PlatformProfile,
} from '../platform/profile.js';
import { redactText } from '../security/redact.js';
import { TOOL_OUTPUT_SCHEMAS } from '../protocol/output-schemas.js';
import type { HestiaExecutor } from '../tools/executor.js';
import { reportToolProgress } from '../tools/mcp-context.js';
import {
  runWithConcurrency,
  sshRequiredResult,
  targetIdField,
  transportErrorResult,
  wrapUntrustedOutput,
} from '../tools/shared.js';
import {
  ADVISOR_PROBE_IDS,
  parseAdvisorProbeSections,
  registerAdvisorProbes,
} from '../transport/ssh/advisor-probes.js';
import type { HestiaTransport } from '../transport/types.js';
import { getToolUiMeta, MCP_APP_URIS } from '../ui/mcp-apps.js';
import { ADVISOR_CATALOG_BY_ID } from './catalog.js';
import { evaluateFirewallChecks } from './checks/firewall-ids.js';
import { evaluateFilesystemChecks } from './checks/fs-privileges.js';
import { evaluatePatchChecks, evaluateWebChecks } from './checks/patches-web.js';
import { evaluateKernelChecks, evaluateSshChecks } from './checks/ssh-kernel.js';
import {
  ADVISOR_CATEGORIES,
  ADVISOR_SEVERITIES,
  ADVISOR_SEVERITY_WEIGHTS,
  type AdvisorCategory,
  type AdvisorCategorySummary,
  type AdvisorCheckEvaluation,
  type AdvisorFinding,
  type AdvisorResult,
  type AdvisorSelectedRemediation,
  type AdvisorSeverity,
} from './types.js';

export const ADVISOR_TOOL_COUNT = 1;

const ADVISOR_READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

const CATEGORY_TO_PROBE_ID: Readonly<Record<AdvisorCategory, string>> = {
  SSH: ADVISOR_PROBE_IDS.SSH,
  KRN: ADVISOR_PROBE_IDS.KRN,
  FW: ADVISOR_PROBE_IDS.FW,
  FS: ADVISOR_PROBE_IDS.FS,
  PATCH: ADVISOR_PROBE_IDS.PATCH,
  WEB: ADVISOR_PROBE_IDS.WEB,
};

export interface RunHardeningAdvisorOptions {
  readonly target: TargetConfig;
  readonly transport: HestiaTransport;
  readonly categories?: readonly AdvisorCategory[];
  readonly minSeverity?: AdvisorSeverity;
  readonly includePassed?: boolean;
  readonly detectedVersion?: string | null;
  readonly secrets?: readonly string[];
  readonly fallbackSections?: Readonly<Record<string, readonly string[]>>;
  readonly onProgress?: (progress: number, total: number, message: string) => Promise<void>;
}

function selectRemediation(
  checkId: string,
  profile: PlatformProfile,
  lockoutWarning?: string,
): AdvisorSelectedRemediation {
  const entry = ADVISOR_CATALOG_BY_ID.get(checkId);
  if (!entry) {
    return {
      mode: 'manual',
      command: 'Inspect system configuration and apply least-privilege hardening.',
      ...(lockoutWarning ? { lockoutWarning } : {}),
    };
  }

  if (profile.toolkit.installed && entry.remediation.toolkit) {
    return {
      mode: 'toolkit',
      command: entry.remediation.toolkit,
      ...(entry.toolkitRef ? { toolkitRef: entry.toolkitRef } : {}),
      ...(lockoutWarning ? { lockoutWarning } : {}),
    };
  }

  const manualCommand =
    profile.os.id === 'debian'
      ? entry.remediation.manual.debian
      : profile.os.id === 'ubuntu'
        ? entry.remediation.manual.ubuntu
        : entry.remediation.manual.fallback;

  return {
    mode: 'manual',
    command: manualCommand,
    ...(entry.toolkitRef ? { toolkitRef: entry.toolkitRef } : {}),
    ...(lockoutWarning ? { lockoutWarning } : {}),
  };
}

function materializeFinding(
  evalItem: AdvisorCheckEvaluation,
  profile: PlatformProfile,
  acceptedSet: ReadonlySet<string>,
): AdvisorFinding | undefined {
  const entry = ADVISOR_CATALOG_BY_ID.get(evalItem.id);
  if (!entry) {
    return undefined;
  }

  const isAccepted = evalItem.status === 'fail' && acceptedSet.has(evalItem.id);
  const status = isAccepted ? 'accepted' : evalItem.status;
  const severity = evalItem.severityOverride ?? entry.severity;
  const exposure = evalItem.exposureOverride ?? entry.exposureWeight;
  const riskScore =
    status === 'fail'
      ? ADVISOR_SEVERITY_WEIGHTS[severity] * exposure * entry.exploitabilityWeight
      : 0;

  return {
    id: entry.id,
    category: entry.category,
    title: entry.title,
    status,
    severity,
    riskScore,
    rationale: entry.rationale,
    lockoutRisk: entry.lockoutRisk,
    ...(entry.toolkitRef ? { toolkitRef: entry.toolkitRef } : {}),
    evidence: evalItem.evidence,
    remediation: selectRemediation(entry.id, profile, evalItem.lockoutWarning),
    ...(evalItem.notes ? { notes: evalItem.notes } : {}),
  };
}

function compareFindings(a: AdvisorFinding, b: AdvisorFinding): number {
  if (b.riskScore !== a.riskScore) {
    return b.riskScore - a.riskScore;
  }
  const sevDiff = ADVISOR_SEVERITY_WEIGHTS[b.severity] - ADVISOR_SEVERITY_WEIGHTS[a.severity];
  if (sevDiff !== 0) {
    return sevDiff;
  }
  return a.id.localeCompare(b.id);
}

function buildEffectiveProfile(
  probedProfile: PlatformProfile | undefined,
  fallbackSections?: Readonly<Record<string, readonly string[]>>,
): { readonly profile: PlatformProfile; readonly wasProbed: boolean } {
  if (probedProfile && probedProfile.os.id !== 'unknown') {
    return { profile: probedProfile, wasProbed: true };
  }

  if (probedProfile && !fallbackSections) {
    return { profile: probedProfile, wasProbed: true };
  }

  const base = createDefaultPlatformProfile();
  const hasHestiaVersion = Boolean(
    fallbackSections?.['VERSION']?.some((l) => /VERSION=/.test(l)),
  );
  return {
    profile: {
      ...base,
      hestiaStack: {
        ...base.hestiaStack,
        installed: hasHestiaVersion,
      },
      toolkit: {
        installed: probedProfile?.toolkit.installed ?? false,
        version: probedProfile?.toolkit.version ?? null,
      },
    },
    wasProbed: false,
  };
}

/**
 * Runs the host hardening advisor engine (`HX-*`) across requested categories,
 * executing batched read-only SSH probes (with graceful legacy section fallback),
 * applying `target.advisor?.acceptedChecks`, and sorting strictly by `riskScore` descending.
 */
export async function runHardeningAdvisor(
  options: RunHardeningAdvisorOptions,
): Promise<AdvisorResult> {
  registerAdvisorProbes();

  const {
    target,
    transport,
    categories = ADVISOR_CATEGORIES,
    minSeverity,
    includePassed = false,
    detectedVersion = null,
    secrets = [],
    fallbackSections,
    onProgress,
  } = options;

  if (transport.kind !== 'ssh') {
    throw new Error('Hardening advisor requires an SSH target transport.');
  }

  const uniqueCategories = [...new Set(categories)];
  const totalSteps = uniqueCategories.length + 1;

  let rawProfile: PlatformProfile | undefined;
  if (transport.getPlatformProfile) {
    try {
      rawProfile = await transport.getPlatformProfile(target.policy.timeoutMs);
    } catch {
      if (!fallbackSections) {
        throw new Error('Failed to probe target platform profile over SSH.');
      }
    }
  }

  const { profile, wasProbed } = buildEffectiveProfile(rawProfile, fallbackSections);
  const warnings: string[] = [];

  if (wasProbed) {
    const compat = getPlatformCompatibility(profile);
    warnings.push(...compat.warnings);
  }

  const probePayloads: Record<AdvisorCategory, { sections: Record<string, string[]>; raw: string }> = {
    SSH: { sections: {}, raw: '' },
    KRN: { sections: {}, raw: '' },
    FW: { sections: {}, raw: '' },
    FS: { sections: {}, raw: '' },
    PATCH: { sections: {}, raw: '' },
    WEB: { sections: {}, raw: '' },
  };

  let usedRegisteredProbes = false;

  if (transport.executeRegisteredProbe) {
    let completed = 0;
    const probeResults = await runWithConcurrency(uniqueCategories, 3, async (category) => {
      const nonce = randomBytes(6).toString('hex');
      const res = await transport.executeRegisteredProbe!({
        targetId: target.id,
        probeId: CATEGORY_TO_PROBE_ID[category],
        params: { nonce },
        timeoutMs: target.policy.timeoutMs,
        maxOutputBytes: Math.min(target.policy.maxOutputBytes, 131_072),
      });
      completed += 1;
      if (onProgress) {
        await onProgress(completed, totalSteps, `Evaluated ${category} hardening probe`);
      }
      const redacted = redactText(res.stdout, secrets);
      const parsed = parseAdvisorProbeSections(redacted, nonce, secrets);
      return { category, raw: redacted, sections: parsed };
    });

    for (const item of probeResults) {
      if (Object.keys(item.sections).length > 0) {
        usedRegisteredProbes = true;
      }
      probePayloads[item.category] = {
        sections: item.sections,
        raw: item.raw,
      };
    }
  }

  const scope: 'ssh-full' | 'legacy-probe' =
    usedRegisteredProbes || !fallbackSections ? 'ssh-full' : 'legacy-probe';

  const getCategorySections = (category: AdvisorCategory): Readonly<Record<string, readonly string[]>> => {
    const primary = probePayloads[category].sections;
    if (Object.keys(primary).length > 0 || !fallbackSections) {
      return primary;
    }
    return fallbackSections;
  };

  const evaluations: AdvisorCheckEvaluation[] = [];
  for (const category of uniqueCategories) {
    const sec = getCategorySections(category);
    switch (category) {
      case 'SSH':
        evaluations.push(...evaluateSshChecks(sec, secrets));
        break;
      case 'KRN':
        evaluations.push(...evaluateKernelChecks(sec, profile, secrets));
        break;
      case 'FW':
        evaluations.push(...evaluateFirewallChecks(sec, profile, secrets));
        break;
      case 'FS':
        evaluations.push(...evaluateFilesystemChecks(sec, profile, secrets));
        break;
      case 'PATCH':
        evaluations.push(
          ...evaluatePatchChecks(
            sec,
            profile,
            {
              expectedVersion: target.expectedVersion,
              detectedVersion,
            },
            secrets,
          ),
        );
        break;
      case 'WEB':
        evaluations.push(...evaluateWebChecks(sec, profile, secrets));
        break;
    }
  }

  const acceptedChecks = [...(target.advisor?.acceptedChecks ?? [])];
  const acceptedSet = new Set(acceptedChecks);

  const allEvaluations = evaluations
    .map((ev) => materializeFinding(ev, profile, acceptedSet))
    .filter((f): f is AdvisorFinding => f !== undefined)
    .sort(compareFindings);

  const minSeverityWeight = minSeverity ? ADVISOR_SEVERITY_WEIGHTS[minSeverity] : 0;
  const findings = allEvaluations.filter((f) => {
    if (!includePassed && f.status !== 'fail' && f.status !== 'accepted') {
      return false;
    }
    if (minSeverity && ADVISOR_SEVERITY_WEIGHTS[f.severity] < minSeverityWeight) {
      return false;
    }
    return true;
  });

  const byCategory: AdvisorCategorySummary[] = uniqueCategories.map((category) => {
    const catItems = allEvaluations.filter((f) => f.category === category);
    const maxRiskScore = catItems.reduce((max, item) => Math.max(max, item.riskScore), 0);
    return {
      category,
      total: catItems.length,
      passed: catItems.filter((f) => f.status === 'pass').length,
      failed: catItems.filter((f) => f.status === 'fail').length,
      accepted: catItems.filter((f) => f.status === 'accepted').length,
      skipped: catItems.filter((f) => f.status === 'skip').length,
      maxRiskScore,
    };
  });

  let earnedWeight = 0;
  let possibleWeight = 0;
  for (const item of allEvaluations) {
    if (item.status === 'skip') continue;
    const weight = ADVISOR_SEVERITY_WEIGHTS[item.severity];
    possibleWeight += weight;
    if (item.status === 'pass' || item.status === 'accepted') {
      earnedWeight += weight;
    }
  }
  const postureScore =
    possibleWeight > 0 ? Math.round((earnedWeight / possibleWeight) * 100) : 100;

  const failedItems = allEvaluations.filter((f) => f.status === 'fail');
  const summary = {
    totalChecks: allEvaluations.length,
    passed: allEvaluations.filter((f) => f.status === 'pass').length,
    failed: failedItems.length,
    accepted: allEvaluations.filter((f) => f.status === 'accepted').length,
    skipped: allEvaluations.filter((f) => f.status === 'skip').length,
    criticalFailed: failedItems.filter((f) => f.severity === 'critical').length,
    highFailed: failedItems.filter((f) => f.severity === 'high').length,
    mediumFailed: failedItems.filter((f) => f.severity === 'medium').length,
    lowFailed: failedItems.filter((f) => f.severity === 'low').length,
    infoFailed: failedItems.filter((f) => f.severity === 'info').length,
    postureScore,
  };

  const evidenceDigestLines = allEvaluations
    .filter((f) => f.status === 'fail' || f.status === 'accepted')
    .map((f) => `${f.id} [${f.status}/${f.severity}] ${f.evidence.command} => ${f.evidence.actual}`);
  const untrustedOutput =
    evidenceDigestLines.length > 0
      ? wrapUntrustedOutput('advisor_evidence', evidenceDigestLines.join('\n'))
      : '';

  if (onProgress) {
    await onProgress(totalSteps, totalSteps, 'Completed hardening advisor evaluation');
  }

  return {
    ok: true,
    targetId: target.id,
    scope,
    platform: {
      osId: profile.os.id,
      versionId: profile.os.versionId,
      supported: profile.os.supported,
      coreutils: profile.coreutils,
      toolkitInstalled: profile.toolkit.installed,
      hestiaInstalled: profile.hestiaStack.installed,
    },
    acceptedChecks,
    summary,
    byCategory,
    findings,
    allEvaluations,
    warnings,
    untrustedOutput,
  };
}

/**
 * Registers the `hestia_host_hardening_advisor` MCP tool (read-only, SSH-backed).
 */
export function registerHostHardeningAdvisorTool(
  server: McpServer,
  executor: HestiaExecutor,
): void {
  registerAdvisorProbes();

  server.registerTool(
    'hestia_host_hardening_advisor',
    {
      title: 'Host Hardening Advisor',
      description:
        'Evaluate deterministic host hardening checks (HX-SSH, HX-KRN, HX-FW, HX-FS, HX-PATCH, HX-WEB) over batched SSH probes with signal correlation, anti-lockout checks, acceptedChecks support, riskScore prioritization, and 2-way toolkit/distro remediation.',
      inputSchema: z.object({
        categories: z
          .array(z.enum(ADVISOR_CATEGORIES))
          .min(1)
          .max(6)
          .optional()
          .describe('Optional category filter (SSH, KRN, FW, FS, PATCH, WEB). Defaults to all.'),
        minSeverity: z
          .enum(ADVISOR_SEVERITIES)
          .optional()
          .describe('Optional minimum severity filter (info, low, medium, high, critical).'),
        includePassed: z
          .boolean()
          .optional()
          .describe('Include passed and skipped checks alongside failed and accepted checks (default: false).'),
        targetId: targetIdField,
      }),
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_host_hardening_advisor,
      _meta: getToolUiMeta(MCP_APP_URIS.hardeningAdvisor),
      annotations: ADVISOR_READ_ANNOTATIONS,
    },
    async ({ categories, minSeverity, includePassed, targetId }, ctx) => {
      const resolved = await executor.resolveTargetTransport(
        targetId,
        'hestia_host_hardening_advisor',
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh') {
        return sshRequiredResult(
          target.id,
          'Host hardening advisor requires an SSH target transport.',
        );
      }

      try {
        await reportToolProgress(ctx, 0, (categories?.length ?? 6) + 1, 'Starting host hardening advisor', secrets);

        const result = await runHardeningAdvisor({
          target,
          transport,
          ...(categories ? { categories } : {}),
          ...(minSeverity ? { minSeverity } : {}),
          ...(includePassed !== undefined ? { includePassed } : {}),
          detectedVersion,
          secrets,
          onProgress: (progress, total, message) =>
            reportToolProgress(ctx, progress, total, message, secrets),
        });

        const textLines: string[] = [];
        if (versionDriftWarning) {
          textLines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        for (const w of result.warnings) {
          textLines.push(`[PLATFORM WARNING] ${w}`);
        }
        textLines.push(
          `Host Hardening Advisor (${result.targetId}, os=${result.platform.osId} ${result.platform.versionId || 'unknown'}, score=${result.summary.postureScore}/100): failed=${result.summary.failed} (critical=${result.summary.criticalFailed}, high=${result.summary.highFailed}), accepted=${result.summary.accepted}, passed=${result.summary.passed}, skipped=${result.summary.skipped}`,
        );

        for (const f of result.findings) {
          const lockoutTag = f.remediation.lockoutWarning ? ' [LOCKOUT RISK]' : '';
          textLines.push(
            `- [${f.status.toUpperCase()}][${f.severity.toUpperCase()}][risk=${f.riskScore}] ${f.id}: ${f.title}${lockoutTag} | Remediation (${f.remediation.mode}): ${f.remediation.command}`,
          );
        }

        if (result.untrustedOutput) {
          textLines.push(result.untrustedOutput);
        }

        return {
          content: [{ type: 'text', text: textLines.join('\n\n') }],
          structuredContent: {
            ok: result.ok,
            targetId: result.targetId,
            scope: result.scope,
            transport: transport.kind,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
            platform: result.platform,
            acceptedChecks: result.acceptedChecks,
            summary: result.summary,
            byCategory: result.byCategory,
            findings: result.findings,
            warnings: result.warnings,
          },
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );
}
