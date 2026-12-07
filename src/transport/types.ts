import type { HestiaExitCodeInfo } from '../catalog/exit-codes.js';
import type { CommandSpec } from '../catalog/types.js';
import type { PlatformProfile } from '../platform/profile.js';
import type { DiagnosticLogId, StaticHealthCheckId } from '../security/types.js';

export const LINE_BUCKETS = [50, 100, 200, 500] as const;
export type LineBucket = (typeof LINE_BUCKETS)[number];

/**
 * Rounds a requested line count up to the nearest literal sudoers-safe bucket (50, 100, 200, or 500).
 */
export function roundToLineBucket(lines: number): LineBucket {
  if (!Number.isFinite(lines) || lines <= 50) {
    return 50;
  }
  const truncated = Math.trunc(lines);
  if (truncated <= 50) return 50;
  if (truncated <= 100) return 100;
  if (truncated <= 200) return 200;
  return 500;
}

export type RegisteredProbeParamValue =
  | string
  | number
  | boolean
  | readonly string[];

export type RegisteredProbeParams = Readonly<Record<string, RegisteredProbeParamValue>>;

export interface RegisteredProbeRequest {
  readonly targetId: string;
  readonly probeId: string;
  readonly params?: RegisteredProbeParams;
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export type TransportKind = 'api' | 'ssh';

export interface ExecutionRequest {
  readonly targetId: string;
  readonly command: CommandSpec;
  readonly args: readonly string[];
  readonly redactedArgs: readonly string[];
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export interface ToolkitExecutionRequest {
  readonly targetId: string;
  readonly scriptName: string;
  readonly args: readonly string[];
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export interface OverlayExecutionRequest {
  readonly targetId: string;
  readonly name: string;
  readonly binaryPath: string;
  readonly args: readonly string[];
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export interface OverlayStatusReadRequest {
  readonly targetId: string;
  readonly name: string;
  readonly path: string;
  readonly maxBytes: number;
  readonly timeoutMs: number;
}

export interface StaticHealthCheckRequest {
  readonly targetId: string;
  readonly checkId: StaticHealthCheckId;
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export interface DiagnosticLogRequest {
  readonly targetId: string;
  readonly logId: DiagnosticLogId;
  readonly lines: number;
  readonly domain?: string;
  readonly phpVersion?: string;
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export interface DiagnosticLogSearchRequest {
  readonly targetId: string;
  readonly logId: DiagnosticLogId;
  readonly query: string;
  readonly maxMatches: number;
  readonly domain?: string;
  readonly phpVersion?: string;
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export interface Fail2banJailRequest {
  readonly targetId: string;
  readonly jail: string;
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export interface WordPressAuditRequest {
  readonly targetId: string;
  readonly user: string;
  readonly domain: string;
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export interface VhostHttpProbeRequest {
  readonly targetId: string;
  readonly domain: string;
  readonly resolveIp?: string;
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export interface VhostHttpProbeBatchRequest {
  readonly targetId: string;
  readonly domains: readonly string[];
  readonly resolveIps?: Readonly<Record<string, string>>;
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export interface FleetHostSummaryRequest {
  readonly targetId: string;
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export interface MailDnsDeliverabilityRequest {
  readonly targetId: string;
  readonly domain?: string;
  readonly ipv4?: string;
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export const HOST_SYSTEMD_UNITS = [
  'nginx',
  'apache2',
  'mariadb',
  'mysql',
  'exim4',
  'dovecot',
  'clamav-daemon',
  'clamav-freshclam',
  'spamassassin',
  'spamd',
  'fail2ban',
  'crowdsec',
  'crowdsec-firewall-bouncer',
  'hestia',
  'named',
  'bind9',
  'vsftpd',
  'proftpd',
  'redis-server',
  'memcached',
  'cron',
  'rsyslog',
  'systemd-journald',
  'ssh',
  'sshd',
  'php7.4-fpm',
  'php8.0-fpm',
  'php8.1-fpm',
  'php8.2-fpm',
  'php8.3-fpm',
  'php8.4-fpm',
  'php8.5-fpm',
  'php8.6-fpm',
] as const;

export type HostSystemdUnit = (typeof HOST_SYSTEMD_UNITS)[number];

export const HOST_MUTABLE_SERVICES = [
  'nginx',
  'apache2',
  'mariadb',
  'mysql',
  'exim4',
  'dovecot',
  'clamav-daemon',
  'clamav-freshclam',
  'spamassassin',
  'spamd',
  'fail2ban',
  'crowdsec',
  'crowdsec-firewall-bouncer',
  'hestia',
  'named',
  'bind9',
  'vsftpd',
  'proftpd',
  'redis-server',
  'memcached',
  'cron',
  'php7.4-fpm',
  'php8.0-fpm',
  'php8.1-fpm',
  'php8.2-fpm',
  'php8.3-fpm',
  'php8.4-fpm',
  'php8.5-fpm',
  'php8.6-fpm',
] as const;

export type HostMutableService = (typeof HOST_MUTABLE_SERVICES)[number];

export const HOST_DU_ROOTS = [
  '/var/log',
  '/var/cache',
  '/var/backups',
  '/backup',
  '/home',
  '/tmp',
  '/var/tmp',
  '/usr/local/hestia',
  '/var/lib/mysql',
] as const;

export type HostDuRoot = (typeof HOST_DU_ROOTS)[number];

export const HOST_TLS_PORTS = ['8083', '465', '587', '993'] as const;
export type HostTlsPort = (typeof HOST_TLS_PORTS)[number];

export type HostSystemdInspectView = 'summary' | 'unit_status' | 'timers' | 'failed' | 'security';
export type HostJournalSince = '15m' | '1h' | '6h' | '24h' | '7d';
export type HostJournalPriority =
  | 'emerg'
  | 'alert'
  | 'crit'
  | 'err'
  | 'warning'
  | 'notice'
  | 'info';
export type HostJournalScope = HostSystemdUnit | 'kernel' | 'system_errors';
export type HostResourcesView =
  | 'all'
  | 'processes_cpu'
  | 'processes_mem'
  | 'mounts'
  | 'disk_hotspots';
export type HostNetworkView = 'all' | 'interfaces' | 'routes' | 'sockets' | 'resolv';
export type HostScheduleAptView = 'all' | 'cron_metadata' | 'apt_status' | 'reboot_state';

export type HostReadRequest =
  | {
      readonly kind: 'systemd_inspect';
      readonly targetId: string;
      readonly view: HostSystemdInspectView;
      readonly unit?: HostSystemdUnit;
      readonly timeoutMs: number;
      readonly maxOutputBytes: number;
    }
  | {
      readonly kind: 'journal_read';
      readonly targetId: string;
      readonly scope: HostJournalScope;
      readonly since: HostJournalSince;
      readonly priority?: HostJournalPriority;
      readonly lines: number;
      readonly grep?: string;
      readonly timeoutMs: number;
      readonly maxOutputBytes: number;
    }
  | {
      readonly kind: 'resources_inspect';
      readonly targetId: string;
      readonly view: HostResourcesView;
      readonly duRoot?: HostDuRoot;
      readonly duDepth: number;
      readonly limit: number;
      readonly timeoutMs: number;
      readonly maxOutputBytes: number;
    }
  | {
      readonly kind: 'network_inspect';
      readonly targetId: string;
      readonly view: HostNetworkView;
      readonly timeoutMs: number;
      readonly maxOutputBytes: number;
    }
  | {
      readonly kind: 'schedule_and_apt_inspect';
      readonly targetId: string;
      readonly view: HostScheduleAptView;
      readonly timeoutMs: number;
      readonly maxOutputBytes: number;
    }
  | {
      readonly kind: 'tls_audit';
      readonly targetId: string;
      readonly ports: readonly HostTlsPort[];
      readonly domain?: string;
      readonly domainResolveIp?: string;
      readonly timeoutMs: number;
      readonly maxOutputBytes: number;
    }
  | {
      readonly kind: 'service_config_test';
      readonly targetId: string;
      readonly unit: HostMutableService;
      readonly timeoutMs: number;
      readonly maxOutputBytes: number;
    }
  | {
      readonly kind: 'toolkit_resolve_ref';
      readonly targetId: string;
      readonly ref?: string;
      readonly timeoutMs: number;
      readonly maxOutputBytes: number;
    };

export type HostServiceAction = 'start' | 'stop' | 'restart' | 'reload';
export type HostIdsBanAction = 'ban' | 'unban';
export type HostEximQueueAction =
  | 'flush_queue'
  | 'thaw_message'
  | 'deliver_message'
  | 'remove_message';
export type HostVacuumTime = '1d' | '3d' | '7d' | '14d' | '30d';
export type HostVacuumSize = '100M' | '250M' | '500M' | '1G' | '2G';

export const HOST_HYGIENE_CLEANUP_ACTIONS = [
  'stale_backup_tmp',
  'stale_ssl_tmp',
  'stale_php_sessions',
  'empty_wp_debug_logs',
  'clamp_public_logs',
] as const;

export type HostHygieneCleanupAction = (typeof HOST_HYGIENE_CLEANUP_ACTIONS)[number];

export const HOST_SYSCTL_PROFILES = [
  'baseline_hardening',
  'network_bbr',
  'strict_kernel',
] as const;

export type HostSysctlProfile = (typeof HOST_SYSCTL_PROFILES)[number];

export const HOST_TOOLKIT_MANAGE_ACTIONS = [
  'install',
  'update',
  'verify_integrity',
] as const;

export type HostToolkitManageAction = (typeof HOST_TOOLKIT_MANAGE_ACTIONS)[number];

export const HOST_APT_UPGRADE_MODES = ['security_only', 'safe_upgrade'] as const;

export type HostAptUpgradeMode = (typeof HOST_APT_UPGRADE_MODES)[number];

export const HOST_ULTRA_BULK_CLEANUP_ACTIONS = [
  'apt_clean',
  'apt_autoremove',
  'journal_vacuum',
  'stale_backup_tmp',
  'stale_ssl_tmp',
  'stale_php_sessions',
  'empty_wp_debug_logs',
  'hst_backups_retention',
] as const;

export type HostUltraBulkCleanupAction = (typeof HOST_ULTRA_BULK_CLEANUP_ACTIONS)[number];

export type HostMutationRequest = (
  | {
      readonly kind: 'service_control';
      readonly targetId: string;
      readonly unit: HostMutableService;
      readonly action: HostServiceAction;
      readonly timeoutMs: number;
      readonly maxOutputBytes: number;
    }
  | {
      readonly kind: 'ids_ban_control';
      readonly targetId: string;
      readonly provider: 'fail2ban' | 'crowdsec';
      readonly action: HostIdsBanAction;
      readonly ip: string;
      readonly jail?: string;
      readonly duration?: string;
      readonly reason?: string;
      readonly timeoutMs: number;
      readonly maxOutputBytes: number;
    }
  | {
      readonly kind: 'exim_queue_control';
      readonly targetId: string;
      readonly action: HostEximQueueAction;
      readonly messageIds?: readonly string[];
      readonly timeoutMs: number;
      readonly maxOutputBytes: number;
    }
    | {
        readonly kind: 'maintenance_cleanup';
        readonly targetId: string;
        readonly action:
          | 'journal_vacuum_time'
          | 'journal_vacuum_size'
          | 'apt_clean'
          | 'refresh_package_lists';
        readonly vacuumTime?: HostVacuumTime;
        readonly vacuumSize?: HostVacuumSize;
        readonly timeoutMs: number;
        readonly maxOutputBytes: number;
      }
    | {
        readonly kind: 'quarantine_docroot_artifacts';
        readonly targetId: string;
        readonly user: string;
        readonly domain: string;
        readonly filenames?: readonly string[];
        readonly timeoutMs: number;
        readonly maxOutputBytes: number;
      }
    | {
        readonly kind: 'hygiene_cleanup';
        readonly targetId: string;
        readonly actions: readonly HostHygieneCleanupAction[];
        readonly user?: string;
        readonly timeoutMs: number;
        readonly maxOutputBytes: number;
      }
    | {
        readonly kind: 'wp_block_xmlrpc';
        readonly targetId: string;
        readonly user: string;
        readonly domain: string;
        readonly aliases?: readonly string[];
        readonly reloadNginx?: boolean;
        readonly timeoutMs: number;
        readonly maxOutputBytes: number;
      }
    | {
        readonly kind: 'wp_rotate_salts';
        readonly targetId: string;
        readonly user: string;
        readonly domain: string;
        readonly timeoutMs: number;
        readonly maxOutputBytes: number;
      }
    | {
        readonly kind: 'sysctl_apply';
        readonly targetId: string;
        readonly action: 'apply' | 'rollback';
        readonly profile?: HostSysctlProfile;
        readonly settings?: Readonly<Record<string, string>>;
        readonly timeoutMs: number;
        readonly maxOutputBytes: number;
      }
    | {
        readonly kind: 'toolkit_manage';
        readonly targetId: string;
        readonly action: HostToolkitManageAction;
        readonly setupCrons?: boolean;
        readonly ref?: string;
        readonly resolvedSha?: string;
        readonly binDir?: string;
        readonly timeoutMs: number;
        readonly maxOutputBytes: number;
      }
    | {
        readonly kind: 'apt_security_upgrade';
        readonly targetId: string;
        readonly mode: HostAptUpgradeMode;
        readonly timeoutMs: number;
        readonly maxOutputBytes: number;
      }
    | {
        readonly kind: 'ultra_bulk_cleanup';
        readonly targetId: string;
        readonly actions: readonly HostUltraBulkCleanupAction[];
        readonly user?: string;
        readonly vacuumTime?: HostVacuumTime;
        readonly hstBackupsKeep?: number;
        readonly timeoutMs: number;
        readonly maxOutputBytes: number;
      }
) & { readonly signal?: AbortSignal };

export interface ExecutionResult {
  readonly ok: boolean;
  readonly transport: TransportKind;
  readonly targetId: string;
  readonly command: string;
  readonly exitCode: number;
  readonly exitCodeInfo: HestiaExitCodeInfo;
  readonly stdout: string;
  readonly stderr: string;
  readonly parsedJson?: unknown;
  readonly truncated: boolean;
  readonly durationMs: number;
}

export interface HealthCheckResult {
  readonly ok: boolean;
  readonly checkId: StaticHealthCheckId;
  readonly targetId: string;
  readonly transport: TransportKind;
  readonly exitCode: number;
  readonly summary: string;
  readonly stdout: string;
  readonly stderr: string;
  readonly truncated: boolean;
  readonly durationMs: number;
}

export interface HestiaTransport {
  readonly kind: TransportKind;
  readonly targetId: string;
  execute(request: ExecutionRequest): Promise<ExecutionResult>;
  executeToolkitCommand?(request: ToolkitExecutionRequest): Promise<ExecutionResult>;
  executeOverlayCommand?(request: OverlayExecutionRequest): Promise<ExecutionResult>;
  readOverlayStatusFile?(request: OverlayStatusReadRequest): Promise<ExecutionResult>;
  detectVersion?(timeoutMs?: number): Promise<string | null>;
  runStaticHealthCheck?(request: StaticHealthCheckRequest): Promise<HealthCheckResult>;
  readDiagnosticLog?(request: DiagnosticLogRequest): Promise<ExecutionResult>;
  searchDiagnosticLog?(request: DiagnosticLogSearchRequest): Promise<ExecutionResult>;
  inspectFail2banJail?(request: Fail2banJailRequest): Promise<ExecutionResult>;
  auditWordPressDomain?(request: WordPressAuditRequest): Promise<ExecutionResult>;
  probeVhostHttp?(request: VhostHttpProbeRequest): Promise<ExecutionResult>;
  probeVhostHttpBatch?(request: VhostHttpProbeBatchRequest): Promise<ExecutionResult>;
  checkMailDnsDeliverability?(request: MailDnsDeliverabilityRequest): Promise<ExecutionResult>;
  probeFleetHostSummary?(request: FleetHostSummaryRequest): Promise<ExecutionResult>;
  executeHostRead?(request: HostReadRequest): Promise<ExecutionResult>;
  executeHostMutation?(request: HostMutationRequest): Promise<ExecutionResult>;
  getPlatformProfile?(timeoutMs?: number): Promise<PlatformProfile>;
  getCachedPlatformProfile?(): PlatformProfile | undefined;
  executeRegisteredProbe?(request: RegisteredProbeRequest): Promise<ExecutionResult>;
  close?(): Promise<void>;
}
