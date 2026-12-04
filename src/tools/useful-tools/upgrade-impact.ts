import { randomBytes } from 'node:crypto';
import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { getToolOutputSchema } from '../../protocol/output-schemas.js';
import { redactError, redactText } from '../../security/redact.js';
import { EXT_PROBE_IDS, registerExtProbes } from '../../transport/ssh/ext-probes.js';
import type { HestiaExecutor } from '../executor.js';
import { reportToolProgress } from '../mcp-context.js';
import {
  executeCatalogRead,
  extractParsedRecord,
  failClosedProbeResult,
  FORBIDDEN_JSON_KEYS,
  safeJsonParse,
  sshRequiredResult,
  targetIdField,
  transportErrorResult,
  wrapUntrustedOutput,
} from '../shared.js';

registerExtProbes();

export const UPGRADE_IMPACT_TOOL_COUNT = 1;

export type UpgradeRiskTier = 'high' | 'medium' | 'low';
export type OverallUpgradeRisk = 'critical' | 'high' | 'medium' | 'low';

const NONCE_REGEX = /^[0-9a-f]{8,32}$/;
const BOOT_LOW_SPACE_MB = 250;
const ROOT_LOW_SPACE_MB = 1024;

const UPGRADE_IMPACT_READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

export interface PendingUpgradePackage {
  readonly name: string;
  readonly currentVersion: string | null;
  readonly candidateVersion: string;
  readonly origin: string;
  readonly isSecurity: boolean;
  readonly riskTier: UpgradeRiskTier;
  readonly reason: string;
}

export interface FilesystemDfEntry {
  readonly filesystem: string;
  readonly mount: string;
  readonly totalMb: number;
  readonly usedMb: number;
  readonly availableMb: number;
  readonly usePercent: number | null;
}

export interface ParsedUpgradeImpact {
  readonly nonceMatched: boolean;
  readonly aptAvailable: boolean;
  readonly packages: readonly PendingUpgradePackage[];
  readonly heldPackages: readonly string[];
  readonly dpkgAuditLines: readonly string[];
  readonly dpkgBroken: boolean;
  readonly keepCustomConfigsPresent: boolean;
  readonly forceConfoldFiles: readonly string[];
  readonly forceConfoldPresent: boolean;
  readonly filesystems: readonly FilesystemDfEntry[];
  readonly rootAvailableMb: number | null;
  readonly bootAvailableMb: number | null;
  readonly hasSeparateBootMount: boolean;
  readonly lowBootSpace: boolean;
  readonly rebootRequired: boolean;
  readonly rebootRequiredPackages: readonly string[];
}

export interface HestiaUpdateEntry {
  readonly package: string;
  readonly version: string | null;
  readonly release: string | null;
  readonly updated: boolean;
  readonly description: string | null;
}

export interface UpgradeChecklistPhase {
  readonly phase: 'pre_upgrade' | 'controlled_upgrade' | 'post_upgrade_verify';
  readonly title: string;
  readonly steps: readonly string[];
}

export interface UpgradeImpactPlan {
  readonly overallRisk: OverallUpgradeRisk;
  readonly summary: {
    readonly totalPendingPackages: number;
    readonly highRiskCount: number;
    readonly mediumRiskCount: number;
    readonly lowRiskCount: number;
    readonly securityUpdatesCount: number;
    readonly heldPackagesCount: number;
    readonly dpkgBroken: boolean;
    readonly keepCustomConfigsPresent: boolean;
    readonly forceConfoldPresent: boolean;
    readonly lowBootSpace: boolean;
    readonly bootAvailableMb: number | null;
    readonly rootAvailableMb: number | null;
    readonly rebootRequired: boolean;
    readonly hestiaUpdatesPendingCount: number;
    readonly phpVersionsCount: number;
  };
  readonly packages: readonly PendingUpgradePackage[];
  readonly heldPackages: readonly string[];
  readonly hestiaUpdates: readonly HestiaUpdateEntry[];
  readonly phpVersions: readonly string[];
  readonly preflightWarnings: readonly string[];
  readonly checklist: readonly UpgradeChecklistPhase[];
}

const HIGH_RISK_PACKAGE_REGEX =
  /^(?:hestia(?:-[a-z0-9._-]+)?|linux-image-[a-z0-9._-]+|linux-headers-[a-z0-9._-]+|linux-modules-[a-z0-9._-]+|openssh-(?:server|client|sftp-server)|fail2ban|crowdsec(?:-[a-z0-9._-]+)?)$/;

const MEDIUM_RISK_PACKAGE_REGEX =
  /^(?:nginx(?:-[a-z0-9._-]+)?|apache2(?:-[a-z0-9._-]+)?|mariadb-server(?:-[a-z0-9._-]+)?|mysql-server(?:-[a-z0-9._-]+)?|php(?:\d+\.\d+)?-fpm|exim4(?:-[a-z0-9._-]+)?|dovecot(?:-[a-z0-9._-]+)?)$/;

/**
 * Classifies an APT package upgrade into `high`, `medium`, or `low` operational impact risk.
 */
export function classifyUpgradeRisk(packageName: string): UpgradeRiskTier {
  const normalized = packageName.trim().toLowerCase().split(':')[0] ?? '';
  if (!normalized) return 'low';
  if (HIGH_RISK_PACKAGE_REGEX.test(normalized)) {
    return 'high';
  }
  if (MEDIUM_RISK_PACKAGE_REGEX.test(normalized)) {
    return 'medium';
  }
  return 'low';
}

function describeRiskReason(pkgName: string, tier: UpgradeRiskTier): string {
  const lower = pkgName.toLowerCase();
  if (tier === 'high') {
    if (lower.startsWith('linux-image') || lower.startsWith('linux-headers') || lower.startsWith('linux-modules')) {
      return 'Kernel package upgrade requires /boot headroom and scheduled reboot.';
    }
    if (lower.startsWith('openssh')) {
      return 'OpenSSH upgrade affects remote administrative access; verify active session and sshd -t.';
    }
    if (lower === 'hestia' || lower.startsWith('hestia-')) {
      return 'Control plane package upgrade can modify panel templates, services, or CLI wrappers.';
    }
    return 'Intrusion prevention daemon upgrade (Fail2Ban/CrowdSec) can reload active firewall chains.';
  }
  if (tier === 'medium') {
    return 'Core hosting daemon upgrade (web/DB/PHP-FPM/mail) restarts production request handlers.';
  }
  return 'Standard library or utility package upgrade.';
}

function parseInstLine(line: string): PendingUpgradePackage | null {
  // Matches:
  //   Inst pkg [1.0-1] (1.0-2 Debian:12/stable-security [amd64])
  //   Inst pkg (1.0-2 Debian:12/stable [amd64])
  const match = line.match(
    /^Inst\s+(\S+)\s+(?:\[([^\]]+)\]\s+)?\(([^\s)]+)(?:\s+([^)]+))?\)/,
  );
  if (!match?.[1] || !match[3]) {
    return null;
  }
  const name = match[1].trim();
  const currentVersion = match[2]?.trim() || null;
  const candidateVersion = match[3].trim();
  const origin = match[4]?.trim() || '';
  const isSecurity = /security/i.test(origin);
  const riskTier = classifyUpgradeRisk(name);

  return {
    name,
    currentVersion,
    candidateVersion,
    origin,
    isSecurity,
    riskTier,
    reason: describeRiskReason(name, riskTier),
  };
}

function parseDfLine(line: string): FilesystemDfEntry | null {
  if (!line || /^Filesystem\b/i.test(line)) return null;
  const cols = line.trim().split(/\s+/);
  if (cols.length < 6) return null;
  const totalMb = Number.parseInt(cols[1] ?? '', 10);
  const usedMb = Number.parseInt(cols[2] ?? '', 10);
  const availableMb = Number.parseInt(cols[3] ?? '', 10);
  const pctMatch = (cols[4] ?? '').match(/^(\d+)%$/);
  const usePercent = pctMatch?.[1] ? Number.parseInt(pctMatch[1], 10) : null;
  const mount = cols.slice(5).join(' ').trim();
  if (
    !mount ||
    !Number.isFinite(totalMb) ||
    !Number.isFinite(usedMb) ||
    !Number.isFinite(availableMb)
  ) {
    return null;
  }
  return {
    filesystem: cols[0]!,
    mount,
    totalMb,
    usedMb,
    availableMb,
    usePercent,
  };
}

/**
 * Parses nonced `ext.upgrade_impact_probe` SSH probe output into structured APT,
 * dpkg, config-preservation, disk headroom, and reboot state.
 */
export function parseUpgradeImpactOutput(
  rawStdout: string,
  markerNonce?: string,
  secrets: readonly string[] = [],
): ParsedUpgradeImpact {
  if (markerNonce !== undefined && !NONCE_REGEX.test(markerNonce)) {
    throw new Error('Invalid markerNonce format.');
  }

  const redacted = redactText(rawStdout, secrets);
  const sfx = markerNonce ? `:${markerNonce}` : '';
  const aptSimMarker = `---UPGRADE_APT_SIM${sfx}---`;
  const holdsMarker = `---UPGRADE_HOLDS${sfx}---`;
  const dpkgMarker = `---UPGRADE_DPKG_AUDIT${sfx}---`;
  const confMarker = `---UPGRADE_APT_CONF${sfx}---`;
  const dfMarker = `---UPGRADE_DISK_DF${sfx}---`;
  const rebootMarker = `---UPGRADE_REBOOT${sfx}---`;

  let section: 'none' | 'apt_sim' | 'holds' | 'dpkg' | 'conf' | 'df' | 'reboot' | 'tail' =
    markerNonce ? 'none' : 'apt_sim';

  let aptAvailable = true;
  let parsedNonce: string | undefined;
  const packages: PendingUpgradePackage[] = [];
  const heldPackages: string[] = [];
  const dpkgAuditLines: string[] = [];
  let keepCustomConfigsPresent = false;
  const forceConfoldFiles: string[] = [];
  const filesystems: FilesystemDfEntry[] = [];
  const seenMounts = new Set<string>();
  let rebootRequired = false;
  const rebootRequiredPackages: string[] = [];

  for (const rawLine of redacted.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;

    if (trimmed === aptSimMarker) {
      section = 'apt_sim';
      continue;
    }
    if (trimmed === holdsMarker) {
      section = 'holds';
      continue;
    }
    if (trimmed === dpkgMarker) {
      section = 'dpkg';
      continue;
    }
    if (trimmed === confMarker) {
      section = 'conf';
      continue;
    }
    if (trimmed === dfMarker) {
      section = 'df';
      continue;
    }
    if (trimmed === rebootMarker) {
      section = 'reboot';
      continue;
    }
    if (trimmed.startsWith('UPGRADE_IMPACT_NONCE=')) {
      parsedNonce = trimmed.slice('UPGRADE_IMPACT_NONCE='.length).trim();
      section = 'tail';
      continue;
    }

    if (section === 'apt_sim') {
      if (trimmed === 'APT_AVAILABLE=no') {
        aptAvailable = false;
        continue;
      }
      if (trimmed === 'APT_AVAILABLE=yes') {
        aptAvailable = true;
        continue;
      }
      const pkg = parseInstLine(trimmed);
      if (pkg) {
        packages.push(pkg);
      }
    } else if (section === 'holds') {
      heldPackages.push(trimmed);
    } else if (section === 'dpkg') {
      dpkgAuditLines.push(trimmed);
    } else if (section === 'conf') {
      if (trimmed === 'KEEP_CUSTOM_FILE=yes') {
        keepCustomConfigsPresent = true;
      } else if (trimmed === 'KEEP_CUSTOM_FILE=no') {
        keepCustomConfigsPresent = false;
      } else if (trimmed.startsWith('/')) {
        forceConfoldFiles.push(trimmed);
      }
    } else if (section === 'df') {
      const dfEntry = parseDfLine(trimmed);
      if (dfEntry && !seenMounts.has(dfEntry.mount)) {
        seenMounts.add(dfEntry.mount);
        filesystems.push(dfEntry);
      }
    } else if (section === 'reboot') {
      if (trimmed === 'REBOOT_REQUIRED=yes') {
        rebootRequired = true;
      } else if (trimmed === 'REBOOT_REQUIRED=no') {
        rebootRequired = false;
      } else {
        rebootRequiredPackages.push(trimmed);
      }
    }
  }

  const riskRank: Readonly<Record<UpgradeRiskTier, number>> = {
    high: 3,
    medium: 2,
    low: 1,
  };
  packages.sort((a, b) => riskRank[b.riskTier] - riskRank[a.riskTier] || a.name.localeCompare(b.name));

  const rootMount = filesystems.find((fs) => fs.mount === '/') ?? null;
  const bootMount = filesystems.find((fs) => fs.mount === '/boot') ?? null;
  const rootAvailableMb = rootMount?.availableMb ?? null;
  const bootAvailableMb = bootMount?.availableMb ?? rootMount?.availableMb ?? null;
  const lowBootSpace = bootAvailableMb !== null && bootAvailableMb < BOOT_LOW_SPACE_MB;
  const nonceMatched = markerNonce ? parsedNonce === markerNonce : true;

  return {
    nonceMatched,
    aptAvailable,
    packages,
    heldPackages,
    dpkgAuditLines,
    dpkgBroken: dpkgAuditLines.length > 0,
    keepCustomConfigsPresent,
    forceConfoldFiles,
    forceConfoldPresent: forceConfoldFiles.length > 0,
    filesystems,
    rootAvailableMb,
    bootAvailableMb,
    hasSeparateBootMount: bootMount !== null,
    lowBootSpace,
    rebootRequired,
    rebootRequiredPackages,
  };
}

function extractHestiaUpdates(
  rawRecord: Readonly<Record<string, unknown>> | null | undefined,
): HestiaUpdateEntry[] {
  if (!rawRecord) return [];
  const entries: HestiaUpdateEntry[] = [];
  for (const [pkgName, rawVal] of Object.entries(rawRecord)) {
    if (FORBIDDEN_JSON_KEYS.has(pkgName) || !pkgName) continue;
    const obj =
      rawVal && typeof rawVal === 'object' && !Array.isArray(rawVal)
        ? (rawVal as Record<string, unknown>)
        : {};
    const updatedRaw = String(obj['UPDATED'] ?? '').trim().toLowerCase();
    entries.push({
      package: pkgName,
      version: typeof obj['VERSION'] === 'string' ? obj['VERSION'].trim() : null,
      release: typeof obj['RELEASE'] === 'string' ? obj['RELEASE'].trim() : null,
      updated: updatedRaw === 'yes' || updatedRaw === 'true' || updatedRaw === '1',
      description: typeof obj['DESCR'] === 'string' ? obj['DESCR'].trim() : null,
    });
  }
  entries.sort((a, b) => a.package.localeCompare(b.package));
  return entries;
}

function extractPhpVersions(rawParsed: unknown): string[] {
  if (!rawParsed) return [];
  if (Array.isArray(rawParsed)) {
    return rawParsed
      .map((item) => (typeof item === 'string' ? item.trim() : ''))
      .filter((v) => v.length > 0)
      .sort();
  }
  if (typeof rawParsed === 'object') {
    return Object.keys(rawParsed as Record<string, unknown>)
      .filter((k) => !FORBIDDEN_JSON_KEYS.has(k) && k.trim().length > 0)
      .sort();
  }
  return [];
}

/**
 * Combines parsed APT/dpkg/disk/reboot probe output with HestiaCP update and PHP metadata
 * into a preflight risk assessment and phased upgrade checklist.
 */
export function buildUpgradeImpactPlan(options: {
  readonly parsedProbe: ParsedUpgradeImpact;
  readonly hestiaUpdatesRecord?: Readonly<Record<string, unknown>> | null;
  readonly phpRaw?: unknown;
  readonly catalogErrors?: readonly string[];
}): UpgradeImpactPlan {
  const { parsedProbe, hestiaUpdatesRecord, phpRaw, catalogErrors = [] } = options;

  const highRiskCount = parsedProbe.packages.filter((p) => p.riskTier === 'high').length;
  const mediumRiskCount = parsedProbe.packages.filter((p) => p.riskTier === 'medium').length;
  const lowRiskCount = parsedProbe.packages.filter((p) => p.riskTier === 'low').length;
  const securityUpdatesCount = parsedProbe.packages.filter((p) => p.isSecurity).length;

  const hestiaUpdates = extractHestiaUpdates(hestiaUpdatesRecord);
  const hestiaPendingCount = hestiaUpdates.filter((u) => !u.updated).length;
  const phpVersions = extractPhpVersions(phpRaw);

  const preflightWarnings: string[] = [];
  if (parsedProbe.dpkgBroken) {
    preflightWarnings.push(
      `CRITICAL: dpkg --audit reported ${parsedProbe.dpkgAuditLines.length} unconfigured or broken package entry(ies). Repair dpkg state before running upgrades.`,
    );
  }
  if (!parsedProbe.forceConfoldPresent) {
    preflightWarnings.push(
      'Missing APT force-confold option in /etc/apt/apt.conf.d/ (and /etc/apt/apt.conf.d/99-keep-custom-configs is absent or unguarded): non-interactive upgrades may overwrite custom daemon configurations.',
    );
  } else if (!parsedProbe.keepCustomConfigsPresent) {
    preflightWarnings.push(
      'force-confold is configured outside /etc/apt/apt.conf.d/99-keep-custom-configs; verify Dpkg::Options includes --force-confdef and --force-confold.',
    );
  }
  if (parsedProbe.lowBootSpace) {
    preflightWarnings.push(
      `Low free space on ${parsedProbe.hasSeparateBootMount ? '/boot' : '/'} (${String(parsedProbe.bootAvailableMb)} MB available; recommend >= ${BOOT_LOW_SPACE_MB} MB before kernel upgrades).`,
    );
  } else if (
    parsedProbe.rootAvailableMb !== null &&
    parsedProbe.rootAvailableMb < ROOT_LOW_SPACE_MB
  ) {
    preflightWarnings.push(
      `Low root filesystem / headroom (${parsedProbe.rootAvailableMb} MB available; recommend >= ${ROOT_LOW_SPACE_MB} MB before upgrades).`,
    );
  }
  if (parsedProbe.rebootRequired) {
    const pkgsSuffix =
      parsedProbe.rebootRequiredPackages.length > 0
        ? ` (${parsedProbe.rebootRequiredPackages.slice(0, 8).join(', ')})`
        : '';
    preflightWarnings.push(
      `Host already requires a reboot (/var/run/reboot-required)${pkgsSuffix}; schedule a clean reboot before or immediately after upgrading.`,
    );
  }
  if (parsedProbe.heldPackages.length > 0) {
    preflightWarnings.push(
      `APT hold(s) active via apt-mark showhold: ${parsedProbe.heldPackages.join(', ')}. Review holds before upgrading dependent packages.`,
    );
  }
  if (highRiskCount > 0) {
    const highNames = parsedProbe.packages
      .filter((p) => p.riskTier === 'high')
      .map((p) => p.name);
    preflightWarnings.push(
      `High-risk package upgrade(s) pending (${highNames.join(', ')}): perform in a maintenance window with verified backups and console access.`,
    );
  }
  if (!parsedProbe.aptAvailable) {
    preflightWarnings.push('apt-get binary was not detected on target PATH.');
  }
  for (const err of catalogErrors) {
    preflightWarnings.push(`Catalog query notice: ${err}`);
  }

  let overallRisk: OverallUpgradeRisk = 'low';
  if (
    parsedProbe.dpkgBroken ||
    (highRiskCount > 0 && (parsedProbe.lowBootSpace || !parsedProbe.forceConfoldPresent))
  ) {
    overallRisk = 'critical';
  } else if (highRiskCount > 0 || parsedProbe.lowBootSpace || parsedProbe.rebootRequired) {
    overallRisk = 'high';
  } else if (
    mediumRiskCount > 0 ||
    !parsedProbe.forceConfoldPresent ||
    parsedProbe.heldPackages.length > 0 ||
    hestiaPendingCount > 0
  ) {
    overallRisk = 'medium';
  }

  const preSteps: string[] = [
    'Capture pre-upgrade state with hestia_ops_snapshot and verify recent backup freshness with hestia_backup_freshness.',
  ];
  if (parsedProbe.dpkgBroken) {
    preSteps.push('Resolve broken/unconfigured packages on host ("dpkg --configure -a" and "apt-get -f install") until "dpkg --audit" returns empty.');
  }
  if (!parsedProbe.forceConfoldPresent) {
    preSteps.push(
      'Create /etc/apt/apt.conf.d/99-keep-custom-configs with Dpkg::Options { "--force-confdef"; "--force-confold"; }; before upgrading.',
    );
  }
  if (parsedProbe.lowBootSpace) {
    preSteps.push(
      'Reclaim /boot space by removing superseded kernel packages ("apt-get autoremove --purge") after confirming the running kernel ("uname -r").',
    );
  }
  if (parsedProbe.heldPackages.length > 0) {
    preSteps.push(
      `Verify intentional package holds (${parsedProbe.heldPackages.join(', ')}) and check v-harden-server / toolkit compatibility.`,
    );
  }

  const upgradeSteps: string[] = [
    'Run OS upgrades inside a persistent terminal multiplexer (tmux/screen) during the maintenance window: "apt-get update && apt-get upgrade".',
  ];
  if (hestiaPendingCount > 0) {
    upgradeSteps.push(
      'Apply pending HestiaCP package updates via hestia_update_sys_hestia_all (preview dryRun=true first) and review changelog.',
    );
  }
  if (phpVersions.length > 0) {
    upgradeSteps.push(
      `Monitor active PHP-FPM pools (${phpVersions.join(', ')}) for service restarts during PHP or web stack upgrades.`,
    );
  }

  const postSteps: string[] = [
    'Run hestia_upgrade_verify_post to validate nginx -t, apache2ctl -t, sshd -t, fail2ban-client ping, crowdsec -t, and hardening status.',
    'Compare post-upgrade system state against the pre-upgrade snapshot with hestia_ops_diff.',
    'If /var/run/reboot-required is present or a linux-image kernel was upgraded, schedule a controlled reboot and re-run hestia_health_snapshot.',
  ];

  return {
    overallRisk,
    summary: {
      totalPendingPackages: parsedProbe.packages.length,
      highRiskCount,
      mediumRiskCount,
      lowRiskCount,
      securityUpdatesCount,
      heldPackagesCount: parsedProbe.heldPackages.length,
      dpkgBroken: parsedProbe.dpkgBroken,
      keepCustomConfigsPresent: parsedProbe.keepCustomConfigsPresent,
      forceConfoldPresent: parsedProbe.forceConfoldPresent,
      lowBootSpace: parsedProbe.lowBootSpace,
      bootAvailableMb: parsedProbe.bootAvailableMb,
      rootAvailableMb: parsedProbe.rootAvailableMb,
      rebootRequired: parsedProbe.rebootRequired,
      hestiaUpdatesPendingCount: hestiaPendingCount,
      phpVersionsCount: phpVersions.length,
    },
    packages: parsedProbe.packages,
    heldPackages: parsedProbe.heldPackages,
    hestiaUpdates,
    phpVersions,
    preflightWarnings,
    checklist: [
      {
        phase: 'pre_upgrade',
        title: 'Phase 1: Pre-Upgrade Safety Gates',
        steps: preSteps,
      },
      {
        phase: 'controlled_upgrade',
        title: 'Phase 2: Controlled Upgrade Execution',
        steps: upgradeSteps,
      },
      {
        phase: 'post_upgrade_verify',
        title: 'Phase 3: Post-Upgrade Verification & Reboot',
        steps: postSteps,
      },
    ],
  };
}

/**
 * Registers the read-only `hestia_upgrade_impact_plan` tool.
 */
export function registerUpgradeImpactTool(
  server: McpServer,
  executor: HestiaExecutor,
): void {
  const outputSchema = getToolOutputSchema('hestia_upgrade_impact_plan');

  server.registerTool(
    'hestia_upgrade_impact_plan',
    {
      title: 'Simulate Upgrade Impact & Preflight Plan',
      description:
        'Simulate pending OS/HestiaCP upgrades over SSH (apt-get -s upgrade, apt-mark showhold, dpkg --audit, force-confold guards, /boot disk space, reboot-required) combined with v-list-sys-hestia-updates and v-list-sys-php, classifying package risk tiers (high/medium/low) and returning a phased safe checklist.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      ...(outputSchema ? { outputSchema } : {}),
      annotations: UPGRADE_IMPACT_READ_ANNOTATIONS,
    },
    async ({ targetId }, ctx) => {
      const resolved = await executor.resolveTargetTransport(
        targetId,
        'hestia_upgrade_impact_plan',
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.executeRegisteredProbe) {
        return sshRequiredResult(
          target.id,
          'Upgrade impact simulation requires an SSH target transport.',
        );
      }

      try {
        await reportToolProgress(ctx, 0, 3, 'Running APT upgrade simulation and preflight probe', secrets);
        const nonce = randomBytes(6).toString('hex');
        const probeRes = await transport.executeRegisteredProbe({
          targetId: target.id,
          probeId: EXT_PROBE_IDS.upgradeImpactProbe,
          params: { nonce },
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: Math.min(target.policy.maxOutputBytes, 131_072),
        });
        const earlyProbeFail = failClosedProbeResult({
          targetId: target.id,
          probeName: 'Upgrade impact probe',
          probeResult: probeRes,
          secrets,
        });
        if (earlyProbeFail) {
          return earlyProbeFail;
        }

        await reportToolProgress(ctx, 1, 3, 'Checking HestiaCP updates and PHP versions', secrets);
        const catalogErrors: string[] = [];

        let hestiaUpdatesRecord: Record<string, unknown> | null = null;
        try {
          const updRes = await executeCatalogRead({
            transport,
            target,
            commandName: 'v-list-sys-hestia-updates',
            args: ['json'],
          });
          if (updRes.ok) {
            hestiaUpdatesRecord = extractParsedRecord(updRes, secrets) ?? null;
          } else {
            catalogErrors.push(
              redactText(
                updRes.stderr.trim() || `v-list-sys-hestia-updates exited ${updRes.exitCode}`,
                secrets,
              ),
            );
          }
        } catch (error) {
          catalogErrors.push(`v-list-sys-hestia-updates: ${redactError(error, secrets)}`);
        }

        let phpRaw: unknown;
        try {
          const phpRes = await executeCatalogRead({
            transport,
            target,
            commandName: 'v-list-sys-php',
            args: ['json'],
          });
          if (phpRes.ok) {
            phpRaw = phpRes.parsedJson ?? safeJsonParse(redactText(phpRes.stdout, secrets));
          } else {
            catalogErrors.push(
              redactText(phpRes.stderr.trim() || `v-list-sys-php exited ${phpRes.exitCode}`, secrets),
            );
          }
        } catch (error) {
          catalogErrors.push(`v-list-sys-php: ${redactError(error, secrets)}`);
        }

        await reportToolProgress(ctx, 2, 3, 'Classifying package risks and building checklist', secrets);
        const redactedStdout = redactText(probeRes.stdout, secrets);
        const parsedProbe = parseUpgradeImpactOutput(redactedStdout, nonce, secrets);
        const nonceFail = failClosedProbeResult({
          targetId: target.id,
          probeName: 'Upgrade impact probe',
          probeResult: probeRes,
          nonceMatched: parsedProbe.nonceMatched,
          secrets,
        });
        if (nonceFail) {
          return nonceFail;
        }
        const plan = buildUpgradeImpactPlan({
          parsedProbe,
          hestiaUpdatesRecord,
          phpRaw,
          catalogErrors,
        });

        await reportToolProgress(ctx, 3, 3, 'Completed upgrade impact plan', secrets);

        const lines: string[] = [];
        if (versionDriftWarning) {
          lines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        lines.push(
          `Upgrade Impact Plan (${target.id}, overallRisk=${plan.overallRisk}): pendingPackages=${plan.summary.totalPendingPackages} (high=${plan.summary.highRiskCount}, medium=${plan.summary.mediumRiskCount}, low=${plan.summary.lowRiskCount}), dpkgBroken=${String(plan.summary.dpkgBroken)}, forceConfold=${String(plan.summary.forceConfoldPresent)}, bootAvailableMb=${String(plan.summary.bootAvailableMb)}, rebootRequired=${String(plan.summary.rebootRequired)}, hestiaPending=${plan.summary.hestiaUpdatesPendingCount}.`,
        );
        if (plan.preflightWarnings.length > 0) {
          lines.push(
            `Preflight Warnings:\n${plan.preflightWarnings.map((w) => `- ${w}`).join('\n')}`,
          );
        }
        if (redactedStdout.trim().length > 0) {
          lines.push(wrapUntrustedOutput('upgrade_impact_probe', redactedStdout));
        }

        return {
          content: [{ type: 'text', text: lines.join('\n\n') }],
          structuredContent: {
            ok: true,
            targetId: target.id,
            transport: transport.kind,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
            nonceMatched: parsedProbe.nonceMatched,
            ...plan,
          },
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );
}
