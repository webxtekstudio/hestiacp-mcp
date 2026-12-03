export const KNOWN_TOOLKIT_SCRIPTS = [
  'v-add-exim-limit',
  'v-backup-user-hook',
  'v-backup-user-notify-hook',
  'v-backup-users-notify-hook',
  'v-backup-users-retention-hook',
  'v-clean-garbage',
  'v-fix-web-permissions',
  'v-github-mirror',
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
  readonly summary: string;
  readonly longRunning: boolean;
  readonly supportsJson: boolean;
}

export const TOOLKIT_WRAPPERS: readonly ToolkitWrapperSpec[] = [
  {
    scriptName: 'v-verify-backups',
    summary: 'Verify local/remote TAR archives and Restic snapshot freshness/metadata.',
    longRunning: true,
    supportsJson: false,
  },
  {
    scriptName: 'v-security-audit',
    summary: 'Run non-intrusive system or backend security audit layers (read-only).',
    longRunning: true,
    supportsJson: true,
  },
  {
    scriptName: 'v-system-report',
    summary: 'Generate a point-in-time system health report.',
    longRunning: true,
    supportsJson: false,
  },
  {
    scriptName: 'v-mail-forward-policy',
    summary: 'Check mail forward policy status, audit existing redirects, or test an address decision.',
    longRunning: false,
    supportsJson: true,
  },
  {
    scriptName: 'v-optimize-fail2ban',
    summary: 'Inspect Fail2Ban email hardening jail thresholds and status.',
    longRunning: false,
    supportsJson: false,
  },
  {
    scriptName: 'v-restic-manager',
    summary: 'Inspect Restic incremental backup enrollment, key setup, and repository status.',
    longRunning: true,
    supportsJson: false,
  },
  {
    scriptName: 'v-harden-server',
    summary: 'Inspect 6-pillar server hardening, IPv6 guard, Fail2Ban parity, and CrowdSec IPS status.',
    longRunning: false,
    supportsJson: false,
  },
];
