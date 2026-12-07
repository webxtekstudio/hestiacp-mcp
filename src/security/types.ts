import type { AccessMode } from '../config/modes.js';
import type { ArgSpec, CommandDomain, CommandSpec, RiskClass } from '../catalog/types.js';

export const STATIC_HEALTH_CHECK_IDS = [
  'nginx_test',
  'apache_test',
  'fail2ban_test',
  'crowdsec_test',
  'sshd_test',
  'hestia_conf_version',
  'hestia_bin_list',
  'toolkit_hold_state',
  'toolkit_version_hold',
  'toolkit_checkout_state',
  'host_resources',
  'exim_queue_count',
  'exim_queue_summary',
  'toolkit_backup_verify_status',
  'security_posture',
  'crowdsec_status',
  'fail2ban_status',
  'php_fpm_status',
  'web_attack_digest',
  'deep_host_diagnostics',
  'threat_hunt_snapshot',
  'mail_deliverability_host',
  'mariadb_health',
  'host_scorecard_probe',
  'ops_snapshot_probe',
] as const;

export type StaticHealthCheckId = (typeof STATIC_HEALTH_CHECK_IDS)[number];

export const DIAGNOSTIC_LOG_IDS = [
  'nginx-error',
  'apache-error',
  'php-fpm',
  'exim-main',
  'exim-reject',
  'dovecot',
  'fail2ban',
  'mariadb',
  'hestia-system',
  'hestia-error',
  'hestia-backup',
  'restic-daily',
  'server-hardening',
  'clean-garbage',
  'github-mirror',
  'domain-error',
  'domain-access',
] as const;

export type DiagnosticLogId = (typeof DIAGNOSTIC_LOG_IDS)[number];

export interface TargetPolicy {
  readonly mode?: AccessMode;
  readonly allowWrite: boolean;
  readonly allowDestructive: boolean;
  readonly allowSystem: boolean;
  readonly allowNonInteractiveConfirm: boolean;
  readonly allowUnverifiedVersion: boolean;
  readonly allowInsecureHttp: boolean;
  readonly timeoutMs: number;
  readonly longRunningTimeoutMs: number;
  readonly maxOutputBytes: number;
  readonly sshMaxConcurrent?: number;
  readonly sshReadRetries?: number;
  readonly allowedUsers?: readonly string[];
  readonly deniedUsers?: readonly string[];
  readonly allowedDomains?: readonly string[];
  readonly protectAdminUser?: boolean;
}

export type PolicyDenialReason =
  | 'UNKNOWN_COMMAND'
  | 'BLOCKED_COMMAND'
  | 'RISK_NOT_ALLOWED'
  | 'SCOPE_DENIED'
  | 'UNVERIFIED_VERSION'
  | 'INVALID_ARGUMENTS'
  | 'TARGET_NOT_CONFIGURED'
  | 'ELICITATION_REQUIRED'
  | 'ELICITATION_DECLINED'
  | 'CONFIRMATION_REQUIRED'
  | 'INVALID_CONFIRMATION_TOKEN';

export type PolicyDecision =
  | {
      readonly allowed: true;
      readonly command: CommandSpec;
      readonly effectiveTimeoutMs: number;
      readonly maxOutputBytes: number;
    }
  | {
      readonly allowed: false;
      readonly reasonCode: PolicyDenialReason;
      readonly reason: string;
      readonly command?: CommandSpec;
    };

export interface ValidatedArg {
  readonly spec: ArgSpec;
  readonly rawValue: string;
  readonly redactedValue: string;
  readonly isSecret: boolean;
}

export interface ValidatedInvocation {
  readonly targetId: string;
  readonly command: CommandSpec;
  readonly args: readonly string[];
  readonly validatedArgs: readonly ValidatedArg[];
  readonly redactedArgs: readonly string[];
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
  readonly dryRun?: boolean;
}

export interface DryRunPreview {
  readonly targetId: string;
  readonly command: string;
  readonly risk: RiskClass;
  readonly domain: CommandDomain;
  readonly redactedArgs: readonly string[];
  readonly posixCommandPreview: string;
  readonly timeoutMs: number;
}
