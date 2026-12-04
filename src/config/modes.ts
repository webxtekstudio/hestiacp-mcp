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
  readonly riskFlags: ModeRiskFlags;
  readonly description: string;
  readonly capabilities: readonly string[];
  readonly excluded: readonly string[];
  readonly riskSummary: string;
  readonly recommendedUseCase: string;
  readonly confirmationNotes: string;
  readonly recommendedToolsets: string;
}

const VALID_ACCESS_MODE_SET = new Set<string>(ACCESS_MODES);

export const ACCESS_MODE_SPECS: Readonly<Record<AccessMode, AccessModeSpec>> = {
  basic: {
    mode: 'basic',
    label: 'Basic (Read-Only)',
    riskFlags: {
      allowWrite: false,
      allowDestructive: false,
      allowSystem: false,
    },
    description:
      'Fail-closed read-only posture for auditing, diagnostics, forensics, port exposure checks, and upgrade planning with zero mutations.',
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
    recommendedUseCase:
      'Initial onboarding, security audits, monitoring agents, and read-only production visibility.',
    confirmationNotes: 'No mutation confirmation gates needed because all mutation tools are disabled.',
    recommendedToolsets: 'ops',
  },
  medium: {
    mode: 'medium',
    label: 'Medium (Safe Daily Ops)',
    riskFlags: {
      allowWrite: true,
      allowDestructive: false,
      allowSystem: false,
    },
    description:
      'Enables routine day-to-day hosting operations (creating or updating web, DNS, mail, DB, SSL, backups, and FastCGI cache) while blocking system and destructive operations.',
    capabilities: [
      'Everything in basic (all read-only tools)',
      'Safe curated write-tier mutations (web domains, aliases, SSL, DNS records, mail accounts, databases, backups)',
      'Supports dryRun previews on write commands before applying changes',
    ],
    excluded: [
      'System-tier host/firewall/PHP/service control mutations (allowSystem=false)',
      'Destructive permanent deletions such as delete_user or delete_web_domain (allowDestructive=false)',
    ],
    riskSummary:
      'Moderate risk: can create, suspend, and update hosting resources, but cannot alter host services or permanently delete data.',
    recommendedUseCase:
      'Day-to-day agency/hosting automation for provisioning sites, mailboxes, DNS records, and backups.',
    confirmationNotes:
      'Write tools support dryRun previews; system and destructive confirmation gates remain locked off.',
    recommendedToolsets: 'all',
  },
  pro: {
    mode: 'pro',
    label: 'Pro (Ops + System Control)',
    riskFlags: {
      allowWrite: true,
      allowDestructive: false,
      allowSystem: true,
    },
    description:
      'Combines daily hosting write operations with system-level SRE control plane tools (services, firewall, Fail2Ban, CrowdSec, PHP/webmail lifecycle, hardening apply) while still blocking permanent deletions.',
    capabilities: [
      'Everything in medium (read + curated write operations)',
      'System-tier control plane: firewall reloads/bans, host service start/restart/reload, PHP/webmail lifecycle, hardening apply, and backup restores',
    ],
    excluded: [
      'Destructive permanent deletions (delete_user, delete_web_domain, delete_database, delete_mail_domain, etc.; allowDestructive=false)',
      'All 15 permanently blocked internal HestiaCP helpers',
    ],
    riskSummary:
      'Elevated risk: can modify host services, firewall rules, PHP versions, and system hardening; permanent deletions remain disabled.',
    recommendedUseCase:
      'Senior SRE / infrastructure administration requiring service, firewall, and hardening remediation without deletion exposure.',
    confirmationNotes:
      'Every system-tier mutation enforces MCP human elicitation or single-use HMAC confirmationToken approval before execution.',
    recommendedToolsets: 'all',
  },
  ultra: {
    mode: 'ultra',
    label: 'Ultra (Full Lifecycle)',
    riskFlags: {
      allowWrite: true,
      allowDestructive: true,
      allowSystem: true,
    },
    description:
      'Unrestricted full-lifecycle access across read, write, system, and destructive deletion tiers, guarded by Zod validation, human confirmation, and blocked-command invariants.',
    capabilities: [
      'Everything in pro (read + write + system control plane)',
      'Destructive lifecycle deletions: users, web/DNS/mail domains, databases, cron jobs, SSH keys, and backups',
    ],
    excluded: [
      'All 15 permanently blocked internal HestiaCP helpers and raw shell interpolation',
    ],
    riskSummary:
      'Highest risk: permits irreversible deletions of accounts, websites, mailboxes, DNS zones, databases, and backups.',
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
    '  --------+-------+--------+-------------+------------------------------------------------------------',
    '  basic   |  no   |   no   |     no      | Read-only auditing, SRE diagnostics, advisor, and plans',
    '  medium  |  yes  |   no   |     no      | Basic + safe daily hosting ops (web/mail/DNS/DB/SSL/cache)',
    '  pro     |  yes  |  yes   |     no      | Medium + system control plane (firewall/services/PHP/harden)',
    '  ultra   |  yes  |  yes   |    yes      | Full lifecycle including irreversible delete_* operations',
    '',
    'Mode Details:',
  ];

  for (const mode of ACCESS_MODES) {
    const spec = ACCESS_MODE_SPECS[mode];
    lines.push(`  - ${spec.mode} (${spec.label}): ${spec.description}`);
    lines.push(`      Risk: ${spec.riskSummary}`);
    lines.push(`      Use case: ${spec.recommendedUseCase}`);
    lines.push(`      Confirmation: ${spec.confirmationNotes}`);
  }

  return lines.join('\n');
}
