export const KNOWN_TOOLKIT_SCRIPTS = [
  'v-add-exim-limit',
  'v-backup-user-hook',
  'v-backup-user-notify-hook',
  'v-backup-users-notify-hook',
  'v-backup-users-retention-hook',
  'v-clean-garbage',
  'v-fix-web-permissions',
  'v-github-mirror',
  'v-github-mirror-ctl',
  'v-harden-server',
  'v-mail-forward-policy',
  'v-optimize-fail2ban',
  'v-optimize-logrotate',
  'v-patch-nginx-txt-nocache',
  'v-prune-backups',
  'v-restic-manager',
  'v-security-audit',
  'v-system-report',
  'v-verify-backups',
] as const;

export type ToolkitScriptName = (typeof KNOWN_TOOLKIT_SCRIPTS)[number];

export interface ToolkitWrapperSpec {
  readonly scriptName: ToolkitScriptName;
  readonly risk: 'read' | 'write' | 'system';
  readonly summary: string;
  readonly longRunning: boolean;
  readonly supportsJson: boolean;
}

export const TOOLKIT_WRAPPERS: readonly ToolkitWrapperSpec[] = [
  {
    scriptName: 'v-verify-backups',
    risk: 'read',
    summary: 'Verify local/remote TAR archives and Restic snapshot freshness/metadata.',
    longRunning: true,
    supportsJson: false,
  },
  {
    scriptName: 'v-security-audit',
    risk: 'read',
    summary: 'Run non-intrusive system, backend, or frontend security audit layers (read-only).',
    longRunning: true,
    supportsJson: true,
  },
  {
    scriptName: 'v-system-report',
    risk: 'read',
    summary: 'Generate a point-in-time system health report.',
    longRunning: true,
    supportsJson: false,
  },
  {
    scriptName: 'v-mail-forward-policy',
    risk: 'read',
    summary: 'Check mail forward policy status, audit existing redirects, or test an address decision.',
    longRunning: false,
    supportsJson: true,
  },
  {
    scriptName: 'v-optimize-fail2ban',
    risk: 'system',
    summary: 'Inspect Fail2Ban email hardening (--status), apply balanced thresholds, preview (--dry-run), or unban an IP.',
    longRunning: false,
    supportsJson: false,
  },
  {
    scriptName: 'v-optimize-logrotate',
    risk: 'system',
    summary: 'Upgrade Apache and Nginx log rotation to daily (14 days) with optional --dry-run and --no-force.',
    longRunning: false,
    supportsJson: false,
  },
  {
    scriptName: 'v-patch-nginx-txt-nocache',
    risk: 'system',
    summary: 'Remove static .txt caching rules across HestiaCP Nginx templates and domain configs.',
    longRunning: false,
    supportsJson: false,
  },
  {
    scriptName: 'v-github-mirror',
    risk: 'system',
    summary: 'Run configured GitHub mirror synchronization jobs and retention backups.',
    longRunning: true,
    supportsJson: false,
  },
  {
    scriptName: 'v-restic-manager',
    risk: 'write',
    summary: 'Inspect Restic status (--status), export user tar snapshots (--export-tar), or run daily backups (--run-daily).',
    longRunning: true,
    supportsJson: false,
  },
  {
    scriptName: 'v-harden-server',
    risk: 'system',
    summary: 'Inspect 6-pillar hardening (--status), apply pillars (--apply/--crowdsec/--all), heal (--cron-heal), whitelist, or unban.',
    longRunning: true,
    supportsJson: false,
  },
  {
    scriptName: 'v-fix-web-permissions',
    risk: 'write',
    summary: 'Audit, preview (--dry), or fix web ownership and CMS-aware permissions for a single user/domain.',
    longRunning: true,
    supportsJson: false,
  },
  {
    scriptName: 'v-clean-garbage',
    risk: 'system',
    summary: 'Run bounded HestiaCP temporary file and log cleanup via v-clean-garbage.',
    longRunning: true,
    supportsJson: false,
  },
  {
    scriptName: 'v-prune-backups',
    risk: 'write',
    summary: 'Preview (--dry-run) or apply (--apply) HestiaCP backup retention pruning via v-prune-backups.',
    longRunning: true,
    supportsJson: false,
  },
  {
    scriptName: 'v-add-exim-limit',
    risk: 'system',
    summary: 'Apply Exim4 outbound rate limits, message_size_limit, and queue monitor cron via v-add-exim-limit.',
    longRunning: false,
    supportsJson: false,
  },
];
