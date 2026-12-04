import type { TargetPolicy } from '../security/types.js';

export const ACCESS_MODES = ['basic', 'medium', 'pro', 'ultra'] as const;

export type AccessMode = (typeof ACCESS_MODES)[number];
export type DerivedAccessMode = AccessMode | 'custom';

export interface ModeRiskFlags {
  readonly allowWrite: boolean;
  readonly allowDestructive: boolean;
  readonly allowSystem: boolean;
}

export interface AccessModeSpec {
  readonly mode: AccessMode;
  readonly label: string;
  readonly recommended: boolean;
  readonly riskFlags: ModeRiskFlags;
  readonly purpose: string;
  readonly description: string;
  readonly capabilities: readonly string[];
  readonly excluded: readonly string[];
  readonly riskSummary: string;
  readonly riskProfile: string;
  readonly recommendedFor: string;
  readonly recommendedUseCase: string;
  readonly confirmationNotes: string;
  readonly recommendedToolsets: string;
}

const VALID_ACCESS_MODE_SET = new Set<string>(ACCESS_MODES);

export const ACCESS_MODE_SPECS: Readonly<Record<AccessMode, AccessModeSpec>> = {
  basic: {
    mode: 'basic',
    label: 'Basic (Read-Only Audit)',
    recommended: false,
    riskFlags: {
      allowWrite: false,
      allowDestructive: false,
      allowSystem: false,
    },
    purpose: 'Read-only audit, diagnostics, port exposure checks, and upgrade planning with zero server changes.',
    description:
      'Fail-closed read-only audit posture for diagnostics, forensics, port exposure checks, guided hardening plans, and upgrade planning with zero server mutations.',
    capabilities: [
      'Read-only HestiaCP queries (users, web, DNS, mail, databases, cron, backups, firewall status)',
      'SRE diagnostics, log inspection, hardening advisor, port exposure audit, and upgrade impact planning',
      'Knowledge base guides, catalog search, and custom read-only overlays',
    ],
    excluded: [
      'All write-tier resource mutations (allowWrite=false)',
      'All system-tier control plane changes (allowSystem=false)',
      'All destructive deletions (allowDestructive=false)',
    ],
    riskSummary: 'Lowest risk: strictly read-only inspection; cannot modify HestiaCP or host state.',
    riskProfile:
      'Lowest risk (read-only): cannot create, modify, restart, or delete any hosting or OS resources.',
    recommendedFor:
      'First-time onboarding, security auditors, monitoring agents, and read-only production visibility.',
    recommendedUseCase:
      'Initial onboarding, security audits, monitoring agents, and read-only production visibility.',
    confirmationNotes: 'No mutation confirmation gates needed because all mutation tools are disabled.',
    recommendedToolsets: 'ops',
  },
  medium: {
    mode: 'medium',
    label: 'Medium (Daily Hosting Writes)',
    recommended: false,
    riskFlags: {
      allowWrite: true,
      allowDestructive: false,
      allowSystem: false,
    },
    purpose: 'Daily hosting writes for sites, SSL, DNS, mail, databases, FastCGI cache, and backups.',
    description:
      'Enables routine daily hosting writes (creating or updating web domains, SSL, DNS records, mail accounts, databases, backups, and FastCGI cache) while blocking OS system control and permanent deletions.',
    capabilities: [
      'Everything in basic (all read-only audit and diagnostic tools)',
      'Safe curated daily hosting writes (web domains, aliases, SSL, DNS records, mail accounts, databases, backups, FastCGI cache)',
      'Supports dryRun previews on write commands before applying changes',
    ],
    excluded: [
      'System-tier host/firewall/PHP/service control mutations (allowSystem=false)',
      'Destructive permanent deletions such as delete_user or delete_web_domain (allowDestructive=false)',
    ],
    riskSummary:
      'Moderate risk: can create, suspend, and update hosting resources, but cannot alter host services or permanently delete data.',
    riskProfile:
      'Moderate risk (write-only): can provision, suspend, and update hosting resources with dryRun previews; host services and deletions stay locked off.',
    recommendedFor:
      'Web agencies, hosting operators, and support workflows managing routine tenant sites, mailboxes, and DNS.',
    recommendedUseCase:
      'Day-to-day agency/hosting automation for provisioning sites, mailboxes, DNS records, and backups.',
    confirmationNotes:
      'Write tools support dryRun previews; system and destructive confirmation gates remain locked off.',
    recommendedToolsets: 'all',
  },
  pro: {
    mode: 'pro',
    label: 'Pro (Recommended for Sysadmins: SRE System Control)',
    recommended: true,
    riskFlags: {
      allowWrite: true,
      allowDestructive: false,
      allowSystem: true,
    },
    purpose:
      'Recommended for sysadmins: daily hosting writes plus SRE system control, firewall profiles, sysctl tuning, toolkit ops, and guided hardening with confirmation.',
    description:
      'Recommended for sysadmins: combines daily hosting writes with SRE system control (services, firewall profiles, Fail2Ban, CrowdSec, PHP/webmail lifecycle, sysctl tuning, toolkit management, and guided hardening apply) with human confirmation while still blocking permanent deletions.',
    capabilities: [
      'Everything in medium (read + curated daily hosting write operations)',
      'SRE system control plane: firewall rules and profile apply, host service start/restart/reload, sysctl tuning, PHP/webmail lifecycle, toolkit management, guided hardening apply, and backup restores',
    ],
    excluded: [
      'Destructive permanent deletions (delete_user, delete_web_domain, delete_database, delete_mail_domain, etc.; allowDestructive=false)',
      'Ultra-only OS APT security upgrades and bulk cleanup',
      'All 15 permanently blocked internal HestiaCP helpers',
    ],
    riskSummary:
      'Elevated risk: can modify host services, firewall rules, sysctl parameters, PHP versions, and system hardening; permanent deletions remain disabled.',
    riskProfile:
      'Elevated risk (write + system): can alter host services, firewall profiles, sysctl tuning, PHP versions, and hardening settings behind confirmation; permanent deletions remain blocked.',
    recommendedFor:
      'Recommended for sysadmins and SREs managing production servers who need full remediation and hardening without deletion exposure.',
    recommendedUseCase:
      'Sysadmin and SRE infrastructure administration requiring service, firewall, and guided hardening remediation without deletion exposure.',
    confirmationNotes:
      'Every system-tier mutation enforces MCP human elicitation or single-use HMAC confirmationToken approval before execution.',
    recommendedToolsets: 'all',
  },
  ultra: {
    mode: 'ultra',
    label: 'Ultra (Full Unrestricted Lifecycle)',
    recommended: false,
    riskFlags: {
      allowWrite: true,
      allowDestructive: true,
      allowSystem: true,
    },
    purpose:
      'Full unrestricted lifecycle including irreversible deletions, bulk cleanup, and safe APT security upgrades.',
    description:
      'Full unrestricted lifecycle across read, write, system, and destructive deletion tiers, including safe APT security upgrades and bulk hygiene cleanup, guarded by Zod validation, human confirmation, and blocked-command invariants.',
    capabilities: [
      'Everything in pro (read + write + SRE system control & guided hardening)',
      'Destructive lifecycle deletions (users, web/DNS/mail domains, databases, cron jobs, SSH keys, backups), bulk cleanup, and safe APT security upgrades',
    ],
    excluded: [
      'All 15 permanently blocked internal HestiaCP helpers and raw shell interpolation',
    ],
    riskSummary:
      'Highest risk: permits irreversible deletions of accounts, websites, mailboxes, DNS zones, databases, and backups, plus safe APT security upgrades.',
    riskProfile:
      'Highest risk (write + system + destructive): permits irreversible deletions of accounts, websites, mailboxes, DNS zones, databases, and backups alongside OS APT security upgrades.',
    recommendedFor:
      'Senior operators in break-glass, decommissioning, or full-lifecycle workflows with human confirmation and HESTIACP_AUDIT_LOG enabled.',
    recommendedUseCase:
      'Break-glass or full-lifecycle admin workflows with interactive human confirmation and disk audit logging (HESTIACP_AUDIT_LOG).',
    confirmationNotes:
      'Both system and destructive tiers require explicit human elicitation or single-use HMAC confirmationToken approval.',
    recommendedToolsets: 'all',
  },
};

/**
 * Type guard checking whether a value is a valid AccessMode.
 */
export function isAccessMode(value: unknown): value is AccessMode {
  return typeof value === 'string' && VALID_ACCESS_MODE_SET.has(value);
}

/**
 * Parses and validates an access mode string (case-insensitive) or throws a fail-closed error.
 */
export function parseAccessMode(raw: string, sourceLabel = 'HESTIACP_MODE'): AccessMode {
  const normalized = raw.trim().toLowerCase();
  if (!isAccessMode(normalized)) {
    throw new Error(
      `Invalid ${sourceLabel} "${raw}". Expected one of: ${ACCESS_MODES.join(', ')}.`,
    );
  }
  return normalized;
}

/**
 * Resolves an AccessMode into its exact fail-closed boolean policy flags.
 */
export function resolveModePolicy(mode: AccessMode): ModeRiskFlags {
  switch (mode) {
    case 'basic':
      return { allowWrite: false, allowDestructive: false, allowSystem: false };
    case 'medium':
      return { allowWrite: true, allowDestructive: false, allowSystem: false };
    case 'pro':
      return { allowWrite: true, allowDestructive: false, allowSystem: true };
    case 'ultra':
      return { allowWrite: true, allowDestructive: true, allowSystem: true };
  }
}

/**
 * Derives the canonical AccessMode from boolean policy flags, or 'custom' for mixed legacy combinations.
 */
export function deriveAccessModeFromPolicy(
  policy: Pick<TargetPolicy, 'allowWrite' | 'allowDestructive' | 'allowSystem'>,
): DerivedAccessMode {
  if (!policy.allowWrite && !policy.allowDestructive && !policy.allowSystem) {
    return 'basic';
  }
  if (policy.allowWrite && !policy.allowDestructive && !policy.allowSystem) {
    return 'medium';
  }
  if (policy.allowWrite && !policy.allowDestructive && policy.allowSystem) {
    return 'pro';
  }
  if (policy.allowWrite && policy.allowDestructive && policy.allowSystem) {
    return 'ultra';
  }
  return 'custom';
}

/**
 * Formats a clear CLI reference table describing all four access modes.
 */
export function formatAccessModesTable(): string {
  const lines: string[] = [
    'Access Modes (HESTIACP_MODE / --mode):',
    '  Mode    | Write | System | Destructive | Summary',
    '  --------+-------+--------+-------------+----------------------------------------------------------------',
    '  basic   |  no   |   no   |     no      | Read-only audit, diagnostics, port exposure, and upgrade plans',
    '  medium  |  yes  |   no   |     no      | Daily hosting writes (web, mail, DNS, DB, SSL, cache, backups)',
    '  pro     |  yes  |  yes   |     no      | Recommended for sysadmins: SRE system control & guided hardening',
    '  ultra   |  yes  |  yes   |    yes      | Full unrestricted lifecycle, deletions & safe APT upgrades',
    '',
    'Mode Details:',
  ];

  for (const mode of ACCESS_MODES) {
    const spec = ACCESS_MODE_SPECS[mode];
    lines.push(`  - ${spec.mode} (${spec.label}): ${spec.description}`);
    lines.push(`      Purpose: ${spec.purpose}`);
    lines.push(`      Risk profile: ${spec.riskProfile}`);
    lines.push(`      Recommended for: ${spec.recommendedFor}`);
    lines.push(`      Confirmation: ${spec.confirmationNotes}`);
  }

  return lines.join('\n');
}
