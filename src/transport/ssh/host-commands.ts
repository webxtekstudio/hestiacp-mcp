import { isIPv6 } from 'node:net';
import type { SshExecMode } from '../../config/env.js';
import {
  isSafeAbsoluteBinaryPath,
  resolvePlatformBinary,
  type PlatformBinaryName,
  type PlatformProfile,
} from '../../platform/profile.js';
import { DEFAULT_HESTIA_BIN_DIR, posixQuote } from '../../security/posix-quote.js';
import { ARG_VALIDATORS, isValidCanonicalIpv4, validateArgValue } from '../../security/validators.js';
import {
  HOST_APT_UPGRADE_MODES,
  HOST_DU_ROOTS,
  HOST_HYGIENE_CLEANUP_ACTIONS,
  HOST_MUTABLE_SERVICES,
  HOST_SYSCTL_PROFILES,
  HOST_SYSTEMD_UNITS,
  HOST_TLS_PORTS,
  HOST_TOOLKIT_MANAGE_ACTIONS,
  HOST_ULTRA_BULK_CLEANUP_ACTIONS,
  roundToLineBucket,
  type HostDuRoot,
  type HostHygieneCleanupAction,
  type HostJournalPriority,
  type HostJournalSince,
  type HostMutableService,
  type HostMutationRequest,
  type HostReadRequest,
  type HostSysctlProfile,
  type HostSystemdUnit,
  type HostTlsPort,
  type HostUltraBulkCleanupAction,
  type HostVacuumSize,
  type HostVacuumTime,
} from '../types.js';
import {
  CONTROL_CHAR_REGEX,
  FAIL2BAN_JAIL_REGEX,
  MAX_DIAGNOSTIC_LOG_BYTES,
  normalizeMaxOutputBytes,
  validateProbeResolveIp,
} from './command-builders.js';

export const QUARANTINE_BASENAME_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._~-]{0,127}$/;
export const TOOLKIT_GIT_REF_REGEX = /^(?:[a-f0-9]{40}|[A-Za-z0-9._/-]{1,80})$/;

/**
 * Validates an optional git ref (40-char commit SHA, tag, or branch) for toolkit pinning.
 */
export function validateToolkitGitRef(rawRef: string): string {
  if (typeof rawRef !== 'string') {
    throw new Error('Invalid toolkit git ref.');
  }
  const trimmed = rawRef.trim();
  if (
    trimmed.length === 0 ||
    trimmed.startsWith('-') ||
    trimmed.includes('..') ||
    trimmed.startsWith('/') ||
    trimmed.endsWith('/') ||
    trimmed.includes('//') ||
    CONTROL_CHAR_REGEX.test(trimmed) ||
    !TOOLKIT_GIT_REF_REGEX.test(trimmed)
  ) {
    throw new Error(
      `Invalid toolkit git ref "${String(rawRef)}": expected a 40-char SHA or [A-Za-z0-9._/-]{1,80} without leading "-" or "..".`,
    );
  }
  return trimmed;
}

const HYGIENE_CLEANUP_ACTION_SET = new Set<string>(HOST_HYGIENE_CLEANUP_ACTIONS);
const ULTRA_BULK_CLEANUP_ACTION_SET = new Set<string>(HOST_ULTRA_BULK_CLEANUP_ACTIONS);
const TOOLKIT_MANAGE_ACTION_SET = new Set<string>(HOST_TOOLKIT_MANAGE_ACTIONS);
const APT_UPGRADE_MODE_SET = new Set<string>(HOST_APT_UPGRADE_MODES);

export const HESTIACP_TOOLKIT_REPO_URL = 'https://github.com/webxtekstudio/hestiacp-toolkit.git';
export const HESTIACP_TOOLKIT_INSTALL_DIR = '/usr/local/hestiacp-toolkit';
export const HESTIA_MCP_SYSCTL_CONF_PATH = '/etc/sysctl.d/99-hestiacp-mcp-hardening.conf';
export const HESTIA_MCP_SYSCTL_BACKUP_PATH = '/etc/sysctl.d/99-hestiacp-mcp-hardening.conf.bak';

type SysctlValueRule =
  | { readonly kind: 'enum'; readonly values: readonly string[] }
  | { readonly kind: 'int'; readonly min: number; readonly max: number };

const SYSCTL_BINARY_RULE: SysctlValueRule = { kind: 'enum', values: ['0', '1'] };
const SYSCTL_TRI_RULE: SysctlValueRule = { kind: 'enum', values: ['0', '1', '2'] };

export const HOST_SYSCTL_ALLOWLIST: Readonly<Record<string, SysctlValueRule>> = {
  'net.ipv4.tcp_syncookies': SYSCTL_BINARY_RULE,
  'net.ipv4.conf.all.rp_filter': SYSCTL_TRI_RULE,
  'net.ipv4.conf.default.rp_filter': SYSCTL_TRI_RULE,
  'net.ipv4.conf.all.accept_redirects': SYSCTL_BINARY_RULE,
  'net.ipv4.conf.default.accept_redirects': SYSCTL_BINARY_RULE,
  'net.ipv4.conf.all.send_redirects': SYSCTL_BINARY_RULE,
  'net.ipv4.conf.default.send_redirects': SYSCTL_BINARY_RULE,
  'net.ipv4.conf.all.accept_source_route': SYSCTL_BINARY_RULE,
  'net.ipv4.conf.default.accept_source_route': SYSCTL_BINARY_RULE,
  'net.ipv6.conf.all.accept_redirects': SYSCTL_BINARY_RULE,
  'net.ipv6.conf.default.accept_redirects': SYSCTL_BINARY_RULE,
  'net.ipv6.conf.all.accept_source_route': SYSCTL_BINARY_RULE,
  'net.ipv6.conf.default.accept_source_route': SYSCTL_BINARY_RULE,
  'net.ipv4.conf.all.log_martians': SYSCTL_BINARY_RULE,
  'net.ipv4.conf.default.log_martians': SYSCTL_BINARY_RULE,
  'net.ipv4.ip_forward': SYSCTL_BINARY_RULE,
  'net.ipv4.icmp_echo_ignore_broadcasts': SYSCTL_BINARY_RULE,
  'net.ipv4.icmp_ignore_bogus_error_responses': SYSCTL_BINARY_RULE,
  'net.ipv4.tcp_congestion_control': { kind: 'enum', values: ['bbr', 'cubic', 'reno'] },
  'net.core.default_qdisc': { kind: 'enum', values: ['fq', 'fq_codel', 'pfifo_fast'] },
  'fs.suid_dumpable': SYSCTL_TRI_RULE,
  'kernel.randomize_va_space': SYSCTL_TRI_RULE,
  'kernel.kptr_restrict': SYSCTL_TRI_RULE,
  'kernel.dmesg_restrict': SYSCTL_BINARY_RULE,
  'kernel.panic': { kind: 'int', min: 0, max: 300 },
  'vm.swappiness': { kind: 'int', min: 0, max: 100 },
};

export const HOST_SYSCTL_PROFILE_PRESETS: Readonly<
  Record<HostSysctlProfile, Readonly<Record<string, string>>>
> = {
  baseline_hardening: {
    'kernel.randomize_va_space': '2',
    'net.ipv4.tcp_syncookies': '1',
    'net.ipv4.conf.all.rp_filter': '1',
    'net.ipv4.conf.default.rp_filter': '1',
    'net.ipv4.conf.all.accept_redirects': '0',
    'net.ipv4.conf.default.accept_redirects': '0',
    'net.ipv4.conf.all.send_redirects': '0',
    'net.ipv4.conf.default.send_redirects': '0',
    'net.ipv6.conf.all.accept_redirects': '0',
    'net.ipv6.conf.default.accept_redirects': '0',
    'net.ipv4.conf.all.accept_source_route': '0',
    'net.ipv6.conf.all.accept_source_route': '0',
    'fs.suid_dumpable': '0',
    'net.ipv4.conf.all.log_martians': '1',
  },
  network_bbr: {
    'net.core.default_qdisc': 'fq',
    'net.ipv4.tcp_congestion_control': 'bbr',
    'net.ipv4.tcp_syncookies': '1',
    'net.ipv4.conf.all.rp_filter': '1',
    'net.ipv4.conf.default.rp_filter': '1',
  },
  strict_kernel: {
    'kernel.randomize_va_space': '2',
    'kernel.kptr_restrict': '2',
    'kernel.dmesg_restrict': '1',
    'kernel.panic': '10',
    'vm.swappiness': '10',
    'fs.suid_dumpable': '0',
    'net.ipv4.tcp_syncookies': '1',
    'net.ipv4.conf.all.rp_filter': '1',
    'net.ipv4.conf.default.rp_filter': '1',
    'net.ipv4.conf.all.accept_redirects': '0',
    'net.ipv4.conf.default.accept_redirects': '0',
    'net.ipv4.conf.all.send_redirects': '0',
    'net.ipv4.conf.default.send_redirects': '0',
    'net.ipv6.conf.all.accept_redirects': '0',
    'net.ipv6.conf.default.accept_redirects': '0',
    'net.ipv4.conf.all.accept_source_route': '0',
    'net.ipv6.conf.all.accept_source_route': '0',
    'net.ipv4.conf.all.log_martians': '1',
    'net.ipv4.icmp_echo_ignore_broadcasts': '1',
    'net.ipv4.icmp_ignore_bogus_error_responses': '1',
  },
};

function validateSysctlEntry(key: string, rawValue: string | number): string {
  if (!Object.prototype.hasOwnProperty.call(HOST_SYSCTL_ALLOWLIST, key)) {
    throw new Error(`Disallowed sysctl key "${key}": not in HOST_SYSCTL_ALLOWLIST.`);
  }
  const rule = HOST_SYSCTL_ALLOWLIST[key]!;
  const strVal = typeof rawValue === 'number' ? String(rawValue) : rawValue.trim();
  if (strVal.length === 0 || strVal.length > 32 || CONTROL_CHAR_REGEX.test(strVal)) {
    throw new Error(`Invalid sysctl value for "${key}".`);
  }
  if (rule.kind === 'enum') {
    if (!rule.values.includes(strVal)) {
      throw new Error(
        `Invalid sysctl value "${strVal}" for "${key}" (expected one of: ${rule.values.join(', ')}).`,
      );
    }
    return strVal;
  }
  if (!/^\d+$/.test(strVal)) {
    throw new Error(`Invalid integer sysctl value "${strVal}" for "${key}".`);
  }
  const num = Number.parseInt(strVal, 10);
  if (num < rule.min || num > rule.max) {
    throw new Error(
      `Out-of-range sysctl value ${num} for "${key}" (expected ${rule.min}..${rule.max}).`,
    );
  }
  return String(num);
}

/**
 * Resolves and validates sysctl hardening settings from an allowlisted profile and/or overrides.
 */
export function validateAndResolveSysctlSettings(
  profile?: HostSysctlProfile,
  overrides?: Readonly<Record<string, string | number>>,
): Readonly<Record<string, string>> {
  const resolved: Record<string, string> = {};
  if (profile !== undefined) {
    if (!HOST_SYSCTL_PROFILES.includes(profile)) {
      throw new Error(`Unsupported sysctl profile "${String(profile)}".`);
    }
    const preset = HOST_SYSCTL_PROFILE_PRESETS[profile];
    for (const [k, v] of Object.entries(preset)) {
      resolved[k] = validateSysctlEntry(k, v);
    }
  }
  if (overrides !== undefined) {
    for (const [k, v] of Object.entries(overrides)) {
      resolved[k] = validateSysctlEntry(k, v);
    }
  }
  if (Object.keys(resolved).length === 0) {
    throw new Error('At least one sysctl profile or allowlisted setting must be provided.');
  }
  return resolved;
}

function validateSafeUserAndDomainForMutation(userRaw: string, domainRaw: string): {
  readonly user: string;
  readonly domain: string;
} {
  const userCheck = ARG_VALIDATORS.user.safeParse(userRaw);
  if (!userCheck.success || userCheck.data.includes('..') || userCheck.data.includes('/')) {
    throw new Error('Invalid HestiaCP username.');
  }
  const domainCheck = validateArgValue('domain', domainRaw);
  if (
    !domainCheck.ok ||
    domainCheck.value.includes('*') ||
    domainCheck.value.includes('..') ||
    domainCheck.value.includes('/')
  ) {
    throw new Error(
      domainCheck.ok ? 'Wildcard or traversal domains are not allowed.' : domainCheck.error,
    );
  }
  return { user: userCheck.data, domain: domainCheck.value };
}

export const HOST_CORE_SUMMARY_UNITS: readonly HostSystemdUnit[] = [
  'nginx',
  'apache2',
  'mariadb',
  'mysql',
  'exim4',
  'dovecot',
  'fail2ban',
  'crowdsec',
  'crowdsec-firewall-bouncer',
  'hestia',
  'named',
  'bind9',
  'clamav-daemon',
  'spamassassin',
  'redis-server',
  'cron',
  'ssh',
] as const;

export const HOST_STOP_FORBIDDEN_UNITS: ReadonlySet<HostMutableService> = new Set([
  'hestia',
  'fail2ban',
  'crowdsec',
  'crowdsec-firewall-bouncer',
  'cron',
]);

export const HOST_RELOADABLE_UNITS: ReadonlySet<HostMutableService> = new Set([
  'nginx',
  'apache2',
  'php7.4-fpm',
  'php8.0-fpm',
  'php8.1-fpm',
  'php8.2-fpm',
  'php8.3-fpm',
  'php8.4-fpm',
  'php8.5-fpm',
  'php8.6-fpm',
  'exim4',
  'dovecot',
  'named',
  'bind9',
  'crowdsec',
  'cron',
]);

export const EXIM_MESSAGE_ID_REGEX = /^[a-zA-Z0-9]{6}-[a-zA-Z0-9]{6,8}-[a-zA-Z0-9]{2,4}$/;
export const CROWDSEC_DURATION_REGEX = /^(?:[1-9]|[1-9][0-9]|1[0-6][0-8])h$/;
export const CROWDSEC_REASON_REGEX = /^[a-zA-Z0-9 .,:_-]{3,120}$/;

const SYSTEMD_SHOW_SAFE_PROPS =
  'Id,Description,LoadState,ActiveState,SubState,UnitFileState,NeedDaemonReload,Wants,After,MainPID,ExecMainCode,ExecMainStatus,ActiveEnterTimestamp,MemoryCurrent,TasksCurrent';

export const JOURNAL_SINCE_MAP: Readonly<Record<HostJournalSince, string>> = {
  '15m': '15 minutes ago',
  '1h': '1 hour ago',
  '6h': '6 hours ago',
  '24h': '24 hours ago',
  '7d': '7 days ago',
};

const JOURNAL_PRIORITIES: ReadonlySet<HostJournalPriority> = new Set([
  'emerg',
  'alert',
  'crit',
  'err',
  'warning',
  'notice',
  'info',
]);

export const HOST_VACUUM_TIMES: readonly HostVacuumTime[] = ['1d', '3d', '7d', '14d', '30d'];
export const HOST_VACUUM_SIZES: readonly HostVacuumSize[] = [
  '100M',
  '250M',
  '500M',
  '1G',
  '2G',
];

const VACUUM_TIMES: ReadonlySet<HostVacuumTime> = new Set(HOST_VACUUM_TIMES);
const VACUUM_SIZES: ReadonlySet<HostVacuumSize> = new Set(HOST_VACUUM_SIZES);

const HOST_SYSTEMD_UNIT_SET: ReadonlySet<string> = new Set(HOST_SYSTEMD_UNITS);
const HOST_MUTABLE_SERVICE_SET: ReadonlySet<string> = new Set(HOST_MUTABLE_SERVICES);
const HOST_DU_ROOT_SET: ReadonlySet<string> = new Set(HOST_DU_ROOTS);
const HOST_TLS_PORT_SET: ReadonlySet<string> = new Set(HOST_TLS_PORTS);

function bin(name: PlatformBinaryName, profile?: PlatformProfile): string {
  return resolvePlatformBinary(name, profile);
}

function withSudo(execMode: SshExecMode, binaryPath: string): string {
  return execMode === 'sudo' ? `sudo -n ${binaryPath}` : binaryPath;
}

function ipBinaryExpr(args: string, profile?: PlatformProfile): string {
  const fromProfile = profile?.binaries.ip;
  if (isSafeAbsoluteBinaryPath(fromProfile)) {
    return `${fromProfile} ${args}`;
  }
  return `(if [ -x /usr/sbin/ip ]; then /usr/sbin/ip ${args}; elif [ -x /sbin/ip ]; then /sbin/ip ${args}; else /usr/bin/ip ${args}; fi)`;
}

function clampBoundedInt(value: number, min: number, max: number, fallback: number): number {
  if (!Number.isFinite(value)) {
    return fallback;
  }
  return Math.max(min, Math.min(max, Math.trunc(value)));
}

function buildSymlinkAndPrivDropHelpers(statBin: string): string[] {
  return [
    'assert_no_symlink_ancestors() {',
    '  _p="$1"',
    '  while [ "$_p" != "/" ] && [ -n "$_p" ]; do',
    '    if [ -L "$_p" ]; then',
    '      echo "SYMLINK_ANCESTOR_REFUSED=$_p" >&2',
    '      return 1',
    '    fi',
    '    _p=${_p%/*}',
    '    [ -n "$_p" ] || _p="/"',
    '  done',
    '}',
    'resolve_nonroot_uid() {',
    '  _u="$1"',
    '  case "$_u" in \'\'|*[!a-zA-Z0-9._-]*|root) return 1 ;; esac',
    '  _uid=$(id -u "$_u" 2>/dev/null || true)',
    '  [ -n "$_uid" ] && [ "$_uid" -gt 0 ] 2>/dev/null || return 1',
    '  printf \'%s\' "$_uid"',
    '}',
    'run_as_user_script() {',
    '  _u="$1"',
    '  _script="$2"',
    '  resolve_nonroot_uid "$_u" >/dev/null || { echo "INVALID_TARGET_UID=$_u" >&2; return 1; }',
    '  if command -v runuser >/dev/null 2>&1; then',
    '    runuser -u "$_u" -- /bin/sh -c "$_script"',
    '  elif [ -x /sbin/runuser ]; then',
    '    /sbin/runuser -u "$_u" -- /bin/sh -c "$_script"',
    '  elif [ -x /usr/sbin/runuser ]; then',
    '    /usr/sbin/runuser -u "$_u" -- /bin/sh -c "$_script"',
    '  else',
    '    su -s /bin/sh "$_u" -c "$_script"',
    '  fi',
    '}',
    'run_as_user_path_op() {',
    '  _u="$1"',
    '  _target="$2"',
    '  _script="$3"',
    '  resolve_nonroot_uid "$_u" >/dev/null || return 1',
    '  case "$_target" in /*) ;; *) return 1 ;; esac',
    '  case "$_target" in *[!a-zA-Z0-9/._-]*|*..*) return 1 ;; esac',
    '  if command -v runuser >/dev/null 2>&1; then',
    '    runuser -u "$_u" -- /bin/sh -c "$_script" _ "$_target"',
    '  elif [ -x /sbin/runuser ]; then',
    '    /sbin/runuser -u "$_u" -- /bin/sh -c "$_script" _ "$_target"',
    '  elif [ -x /usr/sbin/runuser ]; then',
    '    /usr/sbin/runuser -u "$_u" -- /bin/sh -c "$_script" _ "$_target"',
    '  else',
    '    su -s /bin/sh "$_u" -c "set -- \'$_target\'; $_script"',
    '  fi',
    '}',
    'resolve_safe_home_user_path() {',
    '  _p="$1"',
    '  [ -d /home ] && [ ! -L /home ] || return 1',
    '  case "$_p" in /home/*) ;; *) return 1 ;; esac',
    '  case "$_p" in *[!a-zA-Z0-9/._-]*|*..*) return 1 ;; esac',
    '  _rest=${_p#/home/}',
    '  _u=${_rest%%/*}',
    '  resolve_nonroot_uid "$_u" >/dev/null || return 1',
    '  assert_no_symlink_ancestors "$_p" || return 1',
    '  _canon=$(realpath -e -- "$_p" 2>/dev/null || readlink -f -- "$_p" 2>/dev/null || true)',
    '  if [ -n "$_canon" ] && [ "$_canon" != "$_p" ]; then',
    '    echo "CANONICAL_PATH_MISMATCH=$_p" >&2',
    '    return 1',
    '  fi',
    '  printf \'%s\' "$_u"',
    '}',
    'ensure_user_private_dir() {',
    '  _u="$1"',
    '  _pdir="$2"',
    '  _uid=$(resolve_nonroot_uid "$_u") || { echo "INVALID_TARGET_UID=$_u" >&2; return 1; }',
    '  assert_no_symlink_ancestors "$_pdir" || return 1',
    '  _uhome="/home/$_u"',
    '  [ -d "$_uhome" ] && [ ! -L "$_uhome" ] || { echo "USER_HOME_MISSING=$_uhome" >&2; return 1; }',
    '  _canon_home=$(realpath -e -- "$_uhome" 2>/dev/null || readlink -f -- "$_uhome" 2>/dev/null || true)',
    '  if [ -n "$_canon_home" ] && [ "$_canon_home" != "$_uhome" ]; then echo "USER_HOME_SYMLINK_REFUSED" >&2; return 1; fi',
    '  if [ -L "$_pdir" ]; then echo "PRIVATE_DIR_SYMLINK_REFUSED" >&2; return 1; fi',
    '  if [ ! -e "$_pdir" ]; then',
    '    (umask 077 && mkdir -- "$_pdir")',
    '    chown -h "${_u}:${_u}" -- "$_pdir"',
    '  elif [ ! -d "$_pdir" ]; then',
    '    echo "PRIVATE_DIR_NOT_DIR" >&2; return 1',
    '  fi',
    `  _owner_uid=$(${statBin} -c '%u' -- "$_pdir" 2>/dev/null || true)`,
    '  if [ -z "$_owner_uid" ] || [ "$_owner_uid" != "$_uid" ]; then',
    '    echo "PRIVATE_DIR_OWNER_MISMATCH" >&2; return 1',
    '  fi',
    '}',
  ];
}

function buildSharedTenantHygieneChunks(options: {
  readonly bannerPrefix: 'CLEAN_' | 'BULK_';
  readonly actions: readonly string[];
  readonly targetUser: string | undefined;
  readonly homeScope: string;
  readonly statBin: string;
}): string[] {
  const { bannerPrefix, actions, targetUser, homeScope, statBin } = options;
  const chunks: string[] = [];

  if (actions.includes('stale_backup_tmp')) {
    chunks.push(`echo "---${bannerPrefix}STALE_BACKUP_TMP---"`);
    if (!targetUser) {
      chunks.push(
        'if [ -d /backup ] && [ ! -L /backup ]; then find /backup -maxdepth 1 -mindepth 1 -type d -name \'tmp.*\' -mtime +0 -print -execdir rm -rf -- {} + 2>/dev/null || true; find /backup -maxdepth 1 -type f -name \'*.log\' -mtime +1 -print -delete 2>/dev/null || true; fi',
      );
    }
    chunks.push(
      `for bdir in ${homeScope}/backup; do _u=$(resolve_safe_home_user_path "$bdir" || true); [ -n "$_u" ] && [ -d "$bdir" ] || continue; _buid=$(${statBin} -c '%u' -- "$bdir" 2>/dev/null || true); _tuid=$(resolve_nonroot_uid "$_u" || true); if [ -n "$_tuid" ] && [ "$_buid" = "$_tuid" ]; then run_as_user_path_op "$_u" "$bdir" 'find "$1" -maxdepth 1 -mindepth 1 -type d -name "tmp.*" -mtime +0 -print -execdir rm -rf -- {} + 2>/dev/null || true'; elif [ "$_buid" = "0" ]; then find "$bdir" -maxdepth 1 -mindepth 1 -type d -name 'tmp.*' -mtime +0 -print -execdir rm -rf -- {} + 2>/dev/null || true; fi; done`,
    );
  }

  if (actions.includes('stale_ssl_tmp')) {
    chunks.push(`echo "---${bannerPrefix}STALE_SSL_TMP---"`);
    chunks.push(
      `for pdir in ${homeScope}/web/*/private; do _u=$(resolve_safe_home_user_path "$pdir" || true); [ -n "$_u" ] && [ -d "$pdir" ] || continue; run_as_user_path_op "$_u" "$pdir" 'find "$1" -maxdepth 1 -mindepth 1 -type d -name "tmp.*" -mtime +6 -print -execdir rm -rf -- {} + 2>/dev/null || true'; done`,
    );
  }

  if (actions.includes('stale_php_sessions')) {
    chunks.push(`echo "---${bannerPrefix}STALE_PHP_SESSIONS---"`);
    if (!targetUser) {
      chunks.push(
        'if [ -d /var/lib/php/sessions ] && [ ! -L /var/lib/php/sessions ]; then find /var/lib/php/sessions -maxdepth 1 -type f -name \'sess_*\' -mmin +1440 -print -delete 2>/dev/null | tail -n 50 || true; fi',
      );
    }
    chunks.push(
      `for tdir in ${homeScope}/tmp; do _u=$(resolve_safe_home_user_path "$tdir" || true); [ -n "$_u" ] && [ -d "$tdir" ] || continue; run_as_user_path_op "$_u" "$tdir" 'find "$1" -maxdepth 1 -type f -name "sess_*" -mmin +1440 -print -delete 2>/dev/null | tail -n 50 || true'; done`,
    );
  }

  if (actions.includes('empty_wp_debug_logs')) {
    chunks.push(`echo "---${bannerPrefix}EMPTY_WP_DEBUG_LOGS---"`);
    chunks.push(
      `for dlog in ${homeScope}/web/*/public_html/wp-content/debug.log; do _u=$(resolve_safe_home_user_path "$dlog" || true); [ -n "$_u" ] && [ -f "$dlog" ] && [ ! -L "$dlog" ] && [ ! -s "$dlog" ] || continue; run_as_user_path_op "$_u" "$dlog" '[ -f "$1" ] && [ ! -L "$1" ] && [ ! -s "$1" ] && rm -f -- "$1" && echo "$1"'; done`,
    );
  }

  return chunks;
}

/**
 * Validates a canonical single IPv4 or IPv6 address (no CIDR, no IPv6 zone ID).
 */
export function isCanonicalSingleHostIp(value: string): boolean {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > 128 ||
    CONTROL_CHAR_REGEX.test(value) ||
    value.startsWith('-') ||
    value.includes('%') ||
    value.includes('/')
  ) {
    return false;
  }
  return isValidCanonicalIpv4(value) || isIPv6(value);
}

/**
 * Returns the mandatory pre-flight syntax check command for a mutable service, if any.
 */
export function getServicePreflightCommand(
  unit: HostMutableService,
  execMode: SshExecMode,
  profile?: PlatformProfile,
): string | undefined {
  if (!HOST_MUTABLE_SERVICE_SET.has(unit)) {
    throw new Error(`Service "${String(unit)}" is not in HOST_MUTABLE_SERVICES.`);
  }

  if (unit === 'nginx') {
    return `${withSudo(execMode, bin('nginx', profile))} -t`;
  }
  if (unit === 'apache2') {
    return `${withSudo(execMode, bin('apache2ctl', profile))} -t`;
  }
  if (unit === 'named' || unit === 'bind9') {
    return withSudo(execMode, bin('named-checkconf', profile));
  }
  if (unit === 'crowdsec') {
    return `${withSudo(execMode, bin('crowdsec', profile))} -t`;
  }
  if (unit === 'exim4') {
    const exim4Bin = bin('exim4', profile);
    const eximBin = bin('exim', profile);
    if (execMode === 'sudo') {
      return `(${withSudo(execMode, exim4Bin)} -bV 2>/dev/null || ${exim4Bin} -bV 2>/dev/null || ${withSudo(execMode, eximBin)} -bV 2>/dev/null || ${eximBin} -bV)`;
    }
    return `(${exim4Bin} -bV 2>/dev/null || ${eximBin} -bV)`;
  }
  if (unit === 'dovecot') {
    return `${withSudo(execMode, bin('doveconf', profile))} -n >/dev/null`;
  }
  const phpMatch = unit.match(/^php(7\.4|8\.[0-6])-fpm$/);
  if (phpMatch?.[1]) {
    const phpFpmBin = `/usr/sbin/php-fpm${phpMatch[1]}`;
    return `${withSudo(execMode, phpFpmBin)} -t`;
  }
  return undefined;
}

/**
 * Builds an allowlisted read-only Linux host command for SshHestiaTransport.
 */
export function buildHostReadCommand(
  request: HostReadRequest,
  execMode: SshExecMode,
  profile?: PlatformProfile,
): { readonly commandLabel: string; readonly command: string; readonly boundedBytes: number } {
  const defaultBoundedBytes = Math.min(
    normalizeMaxOutputBytes(request.maxOutputBytes),
    MAX_DIAGNOSTIC_LOG_BYTES,
  );
  const systemctlBin = bin('systemctl', profile);
  const journalctlBin = bin('journalctl', profile);
  const grepBin = bin('grep', profile);
  const headBin = bin('head', profile);
  const tailBin = bin('tail', profile);
  const psBin = bin('ps', profile);
  const dfBin = bin('df', profile);
  const duBin = bin('du', profile);
  const sortBin = bin('sort', profile);
  const statBin = bin('stat', profile);
  const ssBin = bin('ss', profile);
  const aptGetBin = bin('apt-get', profile);
  const aptMarkBin = bin('apt-mark', profile);
  const timeoutBin = bin('timeout', profile);
  const opensslBin = bin('openssl', profile);
  const systemdAnalyzeBin = bin('systemd-analyze', profile);

  switch (request.kind) {
    case 'systemd_inspect': {
      const { view, unit } = request;
      if (view === 'summary') {
        const quotedUnits = HOST_CORE_SUMMARY_UNITS.map((u) => posixQuote(u)).join(' ');
        const command = [
          "echo '---UNITS---'",
          `${systemctlBin} show ${quotedUnits} -p Id,LoadState,ActiveState,SubState,UnitFileState,NeedDaemonReload --no-pager 2>/dev/null || true`,
          "echo '---FAILED---'",
          `${systemctlBin} --failed --no-pager --plain --no-legend 2>/dev/null || true`,
          "echo '---TIMERS_SUMMARY---'",
          `${systemctlBin} list-timers --all --no-pager --plain 2>/dev/null | ${headBin} -n 15 || true`,
        ].join('; ');
        return { commandLabel: 'host:systemd:summary', command, boundedBytes: defaultBoundedBytes };
      }
      if (view === 'unit_status') {
        if (!unit || !HOST_SYSTEMD_UNIT_SET.has(unit)) {
          throw new Error(`Invalid or missing systemd unit for unit_status: ${String(unit)}`);
        }
        const quotedUnit = posixQuote(unit);
        const command = [
          "echo '---SHOW---'",
          `${systemctlBin} show ${quotedUnit} -p ${SYSTEMD_SHOW_SAFE_PROPS} --no-pager 2>/dev/null || true`,
          "echo '---STATUS---'",
          `${systemctlBin} status ${quotedUnit} --no-pager -n 0 2>/dev/null || true`,
        ].join('; ');
        return {
          commandLabel: `host:systemd:unit_status:${unit}`,
          command,
          boundedBytes: defaultBoundedBytes,
        };
      }
      if (view === 'timers') {
        return {
          commandLabel: 'host:systemd:timers',
          command: `${systemctlBin} list-timers --all --no-pager --plain 2>/dev/null || true`,
          boundedBytes: defaultBoundedBytes,
        };
      }
      if (view === 'failed') {
        return {
          commandLabel: 'host:systemd:failed',
          command: `${systemctlBin} --failed --no-pager --plain --no-legend 2>/dev/null || true`,
          boundedBytes: defaultBoundedBytes,
        };
      }
      if (view === 'security') {
        if (!unit || !HOST_SYSTEMD_UNIT_SET.has(unit)) {
          throw new Error(`Invalid or missing systemd unit for security: ${String(unit)}`);
        }
        const quotedUnit = posixQuote(unit);
        const command = [
          "if [ ! -d /run/systemd/system ]; then echo 'SYSTEMD_UNAVAILABLE';",
          `elif [ -x ${posixQuote(systemdAnalyzeBin)} ] || command -v systemd-analyze >/dev/null 2>&1; then`,
          `(${systemdAnalyzeBin} security ${quotedUnit} --no-pager 2>&1 || echo 'SYSTEMD_ANALYZE_FAILED');`,
          "else echo 'SYSTEMD_ANALYZE_UNAVAILABLE'; fi",
        ].join(' ');
        return {
          commandLabel: `host:systemd:security:${unit}`,
          command,
          boundedBytes: defaultBoundedBytes,
        };
      }
      throw new Error(`Unsupported systemd inspect view: ${String(view)}`);
    }

    case 'journal_read': {
      const mappedSince = JOURNAL_SINCE_MAP[request.since];
      if (!mappedSince) {
        throw new Error(`Invalid journal since window: ${String(request.since)}`);
      }
      const boundedLines = roundToLineBucket(clampBoundedInt(request.lines, 1, 200, 50));

      let scopeFlag: string;
      if (request.scope === 'kernel') {
        scopeFlag = '-k';
      } else if (request.scope === 'system_errors') {
        scopeFlag = '-p err';
      } else if (HOST_SYSTEMD_UNIT_SET.has(request.scope)) {
        scopeFlag = `-u ${posixQuote(request.scope)}`;
      } else {
        throw new Error(`Invalid journal scope: ${String(request.scope)}`);
      }

      let priorityFlag = '';
      if (request.scope !== 'system_errors' && request.priority !== undefined) {
        if (!JOURNAL_PRIORITIES.has(request.priority)) {
          throw new Error(`Invalid journal priority: ${String(request.priority)}`);
        }
        priorityFlag = ` -p ${posixQuote(request.priority)}`;
      }

      const journalArgs = `--no-pager --output=short-iso -n ${boundedLines} --since ${posixQuote(mappedSince)} ${scopeFlag}${priorityFlag}`;
      const journalBase =
        execMode === 'sudo'
          ? `((${withSudo(execMode, journalctlBin)} ${journalArgs} 2>/dev/null) || ${journalctlBin} ${journalArgs})`
          : `${journalctlBin} ${journalArgs}`;

      let command = journalBase;
      if (request.grep !== undefined) {
        if (
          typeof request.grep !== 'string' ||
          request.grep.length < 2 ||
          request.grep.length > 120 ||
          CONTROL_CHAR_REGEX.test(request.grep)
        ) {
          throw new Error(
            'Invalid journal grep query: must be 2 to 120 characters without control chars.',
          );
        }
        command = `${journalBase} | ${grepBin} -F -i -- ${posixQuote(request.grep)}`;
      }

      command = `${command} | ${headBin} -c ${defaultBoundedBytes}`;
      return {
        commandLabel: `host:journal:${request.scope}`,
        command,
        boundedBytes: defaultBoundedBytes,
      };
    }

    case 'resources_inspect': {
      const { view } = request;
      const limit = clampBoundedInt(request.limit, 5, 50, 20);
      const duDepth = clampBoundedInt(request.duDepth, 1, 3, 2);
      const effectiveDuRoot: HostDuRoot | undefined =
        view === 'all' ? (request.duRoot ?? '/var/log') : request.duRoot;

      if (view === 'disk_hotspots' && !effectiveDuRoot) {
        throw new Error('duRoot is required when view is "disk_hotspots".');
      }
      if (effectiveDuRoot !== undefined && !HOST_DU_ROOT_SET.has(effectiveDuRoot)) {
        throw new Error(`Disallowed duRoot path: ${String(effectiveDuRoot)}`);
      }

      const parts: string[] = [];
      if (view === 'all' || view === 'processes_cpu') {
        parts.push(
          "echo '---PROCESSES_CPU---'",
          `${psBin} -eo pid,ppid,user:20,%cpu,%mem,rss:10,etime,comm --sort=-%cpu | ${headBin} -n ${limit + 1}`,
        );
      }
      if (view === 'all' || view === 'processes_mem') {
        parts.push(
          "echo '---PROCESSES_MEM---'",
          `${psBin} -eo pid,ppid,user:20,%cpu,%mem,rss:10,etime,comm --sort=-rss | ${headBin} -n ${limit + 1}`,
        );
      }
      if (view === 'all' || view === 'mounts') {
        parts.push("echo '---MOUNTS---'", `${dfBin} -hP`);
      }
      if (view === 'all' || view === 'disk_hotspots') {
        const quotedRoot = posixQuote(effectiveDuRoot!);
        parts.push(
          "echo '---DISK_HOTSPOTS---'",
          `(${duBin} -x -m --max-depth=${duDepth} -- ${quotedRoot} 2>/dev/null || true) | ${sortBin} -rn | ${headBin} -n 50`,
        );
      }

      if (parts.length === 0) {
        throw new Error(`Unsupported resources inspect view: ${String(view)}`);
      }

      return {
        commandLabel: `host:resources:${view}`,
        command: parts.join('; '),
        boundedBytes: defaultBoundedBytes,
      };
    }

    case 'network_inspect': {
      const { view } = request;
      const parts: string[] = [];
      if (view === 'all' || view === 'interfaces') {
        parts.push("echo '---INTERFACES---'", `${ipBinaryExpr('-br addr', profile)} 2>/dev/null || true`);
      }
      if (view === 'all' || view === 'routes') {
        parts.push("echo '---ROUTES---'", `${ipBinaryExpr('route', profile)} 2>/dev/null || true`);
      }
      if (view === 'all' || view === 'sockets') {
        parts.push("echo '---SOCKETS---'", `${ssBin} -tuln 2>/dev/null || true`);
      }
      if (view === 'all' || view === 'resolv') {
        parts.push(
          "echo '---RESOLV---'",
          `${grepBin} -E '^(nameserver|search|domain)[[:space:]]' /etc/resolv.conf 2>/dev/null || true`,
        );
      }

      if (parts.length === 0) {
        throw new Error(`Unsupported network inspect view: ${String(view)}`);
      }

      return {
        commandLabel: `host:network:${view}`,
        command: parts.join('; '),
        boundedBytes: defaultBoundedBytes,
      };
    }

    case 'schedule_and_apt_inspect': {
      const { view } = request;
      const parts: string[] = [];
      if (view === 'all' || view === 'cron_metadata') {
        parts.push(
          "echo '---CRON_METADATA---'",
          `for p in /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/*; do [ -e "$p" ] || continue; ${statBin} -c '%n|%U:%G|%a|%s|%Y' -- "$p" 2>/dev/null || true; done`,
        );
      }
      if (view === 'all' || view === 'apt_status') {
        parts.push(
          "echo '---APT_UPGRADES---'",
          `${aptGetBin} -s upgrade 2>/dev/null | ${grepBin} -E '^Inst ' | ${headBin} -n 100 || true`,
          "echo '---APT_HOLDS---'",
          `${aptMarkBin} showhold 2>/dev/null || true`,
          "echo '---APT_LAST_HISTORY---'",
          `${grepBin} -E '^End-Date:' /var/log/apt/history.log 2>/dev/null | ${tailBin} -n 5 || true`,
        );
      }
      if (view === 'all' || view === 'reboot_state') {
        parts.push(
          "echo '---REBOOT_STATE---'",
          "[ -f /var/run/reboot-required ] && echo 'REBOOT_REQUIRED=yes' || echo 'REBOOT_REQUIRED=no'",
          `${headBin} -n 50 -- /var/run/reboot-required.pkgs 2>/dev/null || true`,
        );
      }

      if (parts.length === 0) {
        throw new Error(`Unsupported schedule/apt inspect view: ${String(view)}`);
      }

      return {
        commandLabel: `host:schedule_apt:${view}`,
        command: parts.join('; '),
        boundedBytes: defaultBoundedBytes,
      };
    }

    case 'tls_audit': {
      const ports: HostTlsPort[] = [];
      const seenPorts = new Set<HostTlsPort>();
      for (const p of request.ports) {
        if (!HOST_TLS_PORT_SET.has(p)) {
          throw new Error(`Disallowed TLS audit port: ${String(p)}`);
        }
        if (!seenPorts.has(p)) {
          seenPorts.add(p);
          ports.push(p);
        }
      }

      let validatedDomain: string | undefined;
      let connectTarget: string | undefined;
      if (request.domain !== undefined) {
        const domainCheck = validateArgValue('domain', request.domain);
        if (!domainCheck.ok || domainCheck.value.startsWith('*.')) {
          throw new Error(
            domainCheck.ok
              ? 'Wildcard domains are not allowed for TLS audit.'
              : `Invalid domain for TLS audit: ${domainCheck.error}`,
          );
        }
        validatedDomain = domainCheck.value;
        const resolveIp = validateProbeResolveIp(request.domainResolveIp);
        connectTarget = isIPv6(resolveIp) ? `[${resolveIp}]:443` : `${resolveIp}:443`;
      }

      if (ports.length === 0 && !validatedDomain) {
        throw new Error('At least one local TLS port or domain must be specified for TLS audit.');
      }

      const parts: string[] = [];
      for (const port of ports) {
        const starttlsFlag = port === '587' ? ' -starttls smtp' : '';
        parts.push(
          `echo ${posixQuote(`---PORT:${port}---`)}`,
          `(${timeoutBin} 5 ${opensslBin} s_client -connect ${posixQuote(`127.0.0.1:${port}`)}${starttlsFlag} </dev/null 2>/dev/null | ${opensslBin} x509 -noout -subject -issuer -dates -fingerprint -sha256 2>/dev/null || echo 'UNAVAILABLE')`,
        );
      }

      if (validatedDomain && connectTarget) {
        parts.push(
          "echo '---DOMAIN_443---'",
          `(${timeoutBin} 5 ${opensslBin} s_client -connect ${posixQuote(connectTarget)} -servername ${posixQuote(validatedDomain)} </dev/null 2>/dev/null | ${opensslBin} x509 -noout -subject -issuer -dates -fingerprint -sha256 2>/dev/null || echo 'UNAVAILABLE')`,
        );
      }

      return {
        commandLabel: `host:tls_audit:${validatedDomain ?? ports.join(',')}`,
        command: parts.join('; '),
        boundedBytes: defaultBoundedBytes,
      };
    }

    case 'service_config_test': {
      const preflight = getServicePreflightCommand(request.unit, execMode, profile);
      if (!preflight) {
        throw new Error(`Service "${request.unit}" does not define a pre-flight syntax check.`);
      }
      return {
        commandLabel: `host:preflight:${request.unit}`,
        command: preflight,
        boundedBytes: defaultBoundedBytes,
      };
    }

    case 'toolkit_resolve_ref': {
      const refToResolve =
        request.ref !== undefined ? validateToolkitGitRef(request.ref) : 'HEAD';
      const qRepo = posixQuote(HESTIACP_TOOLKIT_REPO_URL);
      const qRef = posixQuote(refToResolve);
      const lsTargets =
        refToResolve === 'HEAD'
          ? 'HEAD'
          : `${posixQuote(`refs/tags/${refToResolve}^{}`)} ${posixQuote(`refs/tags/${refToResolve}`)} ${posixQuote(`refs/heads/${refToResolve}`)} ${qRef}`;
      const script = [
        'set -euo pipefail',
        'set -f',
        'git_bin=$(command -v git 2>/dev/null || true)',
        'if [ -z "$git_bin" ]; then echo \'GIT_REQUIRED\' >&2; exit 127; fi',
        `out=$("$git_bin" ls-remote -- ${qRepo} ${lsTargets} 2>/dev/null || true)`,
        ...(refToResolve === 'HEAD'
          ? [
              'sha=$(printf \'%s\\n\' "$out" | awk \'$2 == "HEAD" && $1 ~ /^[0-9a-fA-F]+$/ && length($1) == 40 { print tolower($1); exit }\')',
            ]
          : [
              `tref=${qRef}`,
              'sha=$(printf \'%s\\n\' "$out" | awk -v r="$tref" \'$1 ~ /^[0-9a-fA-F]+$/ && length($1) == 40 { if ($2 == "refs/tags/" r "^{}") { peeled=tolower($1); exit } if ($2 == "refs/tags/" r && !tag) tag=tolower($1); if ($2 == "refs/heads/" r && !br) br=tolower($1); if ($2 == r && !raw) raw=tolower($1) } END { if (peeled != "") print peeled; else if (tag != "") print tag; else if (br != "") print br; else if (raw != "") print raw }\')',
            ]),
        'if [ -z "$sha" ]; then echo \'TOOLKIT_REF_RESOLUTION_FAILED\' >&2; exit 1; fi',
        'printf \'TOOLKIT_RESOLVED_SHA=%s\\n\' "$sha"',
        'set +f',
      ].join('; ');
      return {
        commandLabel: `toolkit:resolve_ref:${refToResolve}`,
        command: `bash -euo pipefail -c ${posixQuote(script)}`,
        boundedBytes: 4_096,
      };
    }
  }
}

/**
 * Validates a HostMutationRequest and returns both its execution command and redacted preview string.
 */
export function buildHostMutationCommand(
  request: HostMutationRequest,
  execMode: SshExecMode,
  profile?: PlatformProfile,
): {
  readonly commandLabel: string;
  readonly command: string;
  readonly preview: string;
  readonly boundedBytes: number;
} {
  const boundedBytes = Math.min(
    normalizeMaxOutputBytes(request.maxOutputBytes),
    MAX_DIAGNOSTIC_LOG_BYTES,
  );
  const systemctlBin = bin('systemctl', profile);
  const fail2banBin = bin('fail2ban-client', profile);
  const cscliBin = bin('cscli', profile);
  const exim4Bin = bin('exim4', profile);
  const eximBin = bin('exim', profile);
  const journalctlBin = bin('journalctl', profile);
  const aptGetBin = bin('apt-get', profile);

  switch (request.kind) {
    case 'service_control': {
      if (!HOST_MUTABLE_SERVICE_SET.has(request.unit)) {
        throw new Error(`Service "${String(request.unit)}" is excluded from host service control.`);
      }
      if (!['start', 'stop', 'restart', 'reload'].includes(request.action)) {
        throw new Error(`Invalid service control action: ${String(request.action)}`);
      }
      if (request.action === 'stop' && HOST_STOP_FORBIDDEN_UNITS.has(request.unit)) {
        throw new Error(`Action "stop" is forbidden for protected service "${request.unit}".`);
      }
      if (request.action === 'reload' && !HOST_RELOADABLE_UNITS.has(request.unit)) {
        throw new Error(`Action "reload" is not permitted for service "${request.unit}".`);
      }

      const quotedUnit = posixQuote(request.unit);
      const systemctlCmd = `${withSudo(execMode, systemctlBin)} ${request.action} ${quotedUnit}`;
      const preflight =
        request.action === 'reload' || request.action === 'restart'
          ? getServicePreflightCommand(request.unit, execMode, profile)
          : undefined;
      const command =
        request.action === 'reload' || request.action === 'restart'
          ? `${systemctlCmd} && { post_show=$(${systemctlBin} show ${quotedUnit} -p ActiveState,SubState --no-pager 2>/dev/null || true); post_state=$(printf '%s\\n' "$post_show" | sed -n 's/^ActiveState=//p' | head -n 1 || true); post_sub=$(printf '%s\\n' "$post_show" | sed -n 's/^SubState=//p' | head -n 1 || true); echo "POST_ACTION_STATE=\${post_state:-unknown}"; echo "POST_ACTION_SUBSTATE=\${post_sub:-unknown}"; if ! ${systemctlBin} is-active --quiet ${quotedUnit}; then echo 'SERVICE_RECOVERY_FAILED' >&2; exit 1; fi; }`
          : systemctlCmd;
      const preview = preflight ? `${preflight} && ${systemctlCmd}` : systemctlCmd;

      return {
        commandLabel: `host:service:${request.action}:${request.unit}`,
        command,
        preview,
        boundedBytes,
      };
    }

    case 'ids_ban_control': {
      if (!isCanonicalSingleHostIp(request.ip)) {
        throw new Error('Invalid IP address: must be a canonical single IPv4 or IPv6 (no CIDR, no zone ID).');
      }

      if (request.provider === 'fail2ban') {
        if (request.action !== 'unban') {
          throw new Error('Fail2Ban host control only supports "unban".');
        }
        if (!request.jail || !FAIL2BAN_JAIL_REGEX.test(request.jail)) {
          throw new Error('Valid Fail2Ban jail name is required.');
        }
        if (request.duration !== undefined || request.reason !== undefined) {
          throw new Error('duration and reason are not allowed for Fail2Ban unban.');
        }

        const f2bCmd = `${withSudo(execMode, fail2banBin)} set ${posixQuote(request.jail)} unbanip ${posixQuote(request.ip)}`;
        const command = `if [ -x ${fail2banBin} ] || command -v fail2ban-client >/dev/null 2>&1; then ${f2bCmd}; else echo 'FAIL2BAN_UNAVAILABLE' >&2; exit 127; fi`;
        return {
          commandLabel: `host:fail2ban:unban:${request.jail}`,
          command,
          preview: f2bCmd,
          boundedBytes,
        };
      }

      if (request.provider === 'crowdsec') {
        if (request.jail !== undefined) {
          throw new Error('jail is not valid for CrowdSec decisions.');
        }
        const cscliPrefix = withSudo(execMode, cscliBin);
        if (request.action === 'ban') {
          const duration = request.duration ?? '4h';
          if (!CROWDSEC_DURATION_REGEX.test(duration)) {
            throw new Error('Invalid CrowdSec ban duration (expected 1h to 168h).');
          }
          const reason = request.reason ?? 'hestiacp-mcp manual ban';
          if (!CROWDSEC_REASON_REGEX.test(reason) || reason.startsWith('-')) {
            throw new Error('Invalid CrowdSec ban reason.');
          }
          const cscliCmd = `${cscliPrefix} decisions add --ip ${posixQuote(request.ip)} --duration ${posixQuote(duration)} --type ban --reason ${posixQuote(reason)}`;
          const command = `if [ -x ${cscliBin} ] || command -v cscli >/dev/null 2>&1; then ${cscliCmd}; else echo 'CROWDSEC_NOT_INSTALLED' >&2; exit 127; fi`;
          return {
            commandLabel: 'host:crowdsec:ban',
            command,
            preview: cscliCmd,
            boundedBytes,
          };
        }

        if (request.action === 'unban') {
          if (request.duration !== undefined || request.reason !== undefined) {
            throw new Error('duration and reason are only valid for CrowdSec ban.');
          }
          const cscliCmd = `${cscliPrefix} decisions delete --ip ${posixQuote(request.ip)}`;
          const command = `if [ -x ${cscliBin} ] || command -v cscli >/dev/null 2>&1; then ${cscliCmd}; else echo 'CROWDSEC_NOT_INSTALLED' >&2; exit 127; fi`;
          return {
            commandLabel: 'host:crowdsec:unban',
            command,
            preview: cscliCmd,
            boundedBytes,
          };
        }

        throw new Error(`Invalid CrowdSec action: ${String(request.action)}`);
      }

      throw new Error(`Invalid IDS provider: ${String(request.provider)}`);
    }

    case 'exim_queue_control': {
      const exim4Cmd = withSudo(execMode, exim4Bin);
      const eximCmd = withSudo(execMode, eximBin);

      if (request.action === 'flush_queue') {
        if (request.messageIds !== undefined && request.messageIds.length > 0) {
          throw new Error('messageIds must not be provided for flush_queue.');
        }
        return {
          commandLabel: 'host:exim:flush_queue',
          command: `if [ -x ${exim4Bin} ]; then ${exim4Cmd} -qff; else ${eximCmd} -qff; fi`,
          preview: `${exim4Cmd} -qff`,
          boundedBytes,
        };
      }

      const flagMap: Readonly<Record<'thaw_message' | 'deliver_message' | 'remove_message', string>> = {
        thaw_message: '-Mt',
        deliver_message: '-M',
        remove_message: '-Mrm',
      };
      const flag = flagMap[request.action];
      if (!flag) {
        throw new Error(`Invalid Exim queue action: ${String(request.action)}`);
      }

      const ids = request.messageIds;
      if (!Array.isArray(ids) || ids.length < 1 || ids.length > 20) {
        throw new Error('messageIds must contain 1 to 20 Exim message IDs.');
      }
      for (const id of ids) {
        if (typeof id !== 'string' || !EXIM_MESSAGE_ID_REGEX.test(id)) {
          throw new Error(`Invalid Exim message ID: ${String(id)}`);
        }
      }

      const quotedIds = ids.map((id) => posixQuote(id)).join(' ');
      return {
        commandLabel: `host:exim:${request.action}`,
        command: `if [ -x ${exim4Bin} ]; then ${exim4Cmd} ${flag} ${quotedIds}; else ${eximCmd} ${flag} ${quotedIds}; fi`,
        preview: `${exim4Cmd} ${flag} ${quotedIds}`,
        boundedBytes,
      };
    }

    case 'maintenance_cleanup': {
      if (request.action === 'journal_vacuum_time') {
        if (!request.vacuumTime || !VACUUM_TIMES.has(request.vacuumTime)) {
          throw new Error('Invalid vacuumTime (expected 1d, 3d, 7d, 14d, or 30d).');
        }
        if (request.vacuumSize !== undefined) {
          throw new Error('vacuumSize is not allowed when action is journal_vacuum_time.');
        }
        const cmd = `${withSudo(execMode, journalctlBin)} --vacuum-time=${request.vacuumTime}`;
        return {
          commandLabel: `host:maintenance:journal_vacuum_time:${request.vacuumTime}`,
          command: cmd,
          preview: cmd,
          boundedBytes,
        };
      }

      if (request.action === 'journal_vacuum_size') {
        if (!request.vacuumSize || !VACUUM_SIZES.has(request.vacuumSize)) {
          throw new Error('Invalid vacuumSize (expected 100M, 250M, 500M, 1G, or 2G).');
        }
        if (request.vacuumTime !== undefined) {
          throw new Error('vacuumTime is not allowed when action is journal_vacuum_size.');
        }
        const cmd = `${withSudo(execMode, journalctlBin)} --vacuum-size=${request.vacuumSize}`;
        return {
          commandLabel: `host:maintenance:journal_vacuum_size:${request.vacuumSize}`,
          command: cmd,
          preview: cmd,
          boundedBytes,
        };
      }

      if (request.action === 'apt_clean') {
        if (request.vacuumTime !== undefined || request.vacuumSize !== undefined) {
          throw new Error('vacuumTime and vacuumSize are not allowed when action is apt_clean.');
        }
        const cmd = `${withSudo(execMode, aptGetBin)} clean`;
        return {
          commandLabel: 'host:maintenance:apt_clean',
          command: cmd,
          preview: cmd,
          boundedBytes,
        };
      }

      if (request.action === 'refresh_package_lists') {
        if (request.vacuumTime !== undefined || request.vacuumSize !== undefined) {
          throw new Error(
            'vacuumTime and vacuumSize are not allowed when action is refresh_package_lists.',
          );
        }
        const cmd = `${withSudo(execMode, aptGetBin)} update`;
        return {
          commandLabel: 'host:maintenance:refresh_package_lists',
          command: cmd,
          preview: cmd,
          boundedBytes,
        };
      }

      throw new Error(`Invalid maintenance cleanup action: ${String(request.action)}`);
    }

    case 'quarantine_docroot_artifacts': {
      const { user, domain } = validateSafeUserAndDomainForMutation(request.user, request.domain);
      const statBin = bin('stat', profile);
      const docroot = `/home/${user}/web/${domain}/public_html`;
      const qUser = posixQuote(user);
      const qDocroot = posixQuote(docroot);
      const qPrivDir = posixQuote(`/home/${user}/private_backups`);

      const explicitNames: string[] = [];
      if (request.filenames !== undefined) {
        if (!Array.isArray(request.filenames) || request.filenames.length === 0 || request.filenames.length > 20) {
          throw new Error('filenames must contain 1-20 safe basenames when provided.');
        }
        const seen = new Set<string>();
        for (const raw of request.filenames) {
          if (
            typeof raw !== 'string' ||
            !QUARANTINE_BASENAME_REGEX.test(raw) ||
            raw.includes('..') ||
            raw.includes('/') ||
            raw.includes('\\')
          ) {
            throw new Error(`Invalid quarantine filename "${String(raw)}".`);
          }
          if (!seen.has(raw)) {
            seen.add(raw);
            explicitNames.push(raw);
          }
        }
      }

      const targetLoop =
        explicitNames.length > 0
          ? [
              `for fname in ${explicitNames.map((n) => posixQuote(n)).join(' ')}; do`,
              'src="$docroot/$fname";',
              'if [ -L "$src" ]; then echo "SKIPPED_SYMLINK=$fname"; continue; fi;',
              'if [ ! -f "$src" ]; then echo "SKIPPED_MISSING=$fname"; continue; fi;',
              'dst="$qdir/${domain_safe}__$fname";',
              'if [ -e "$dst" ] || [ -L "$dst" ]; then echo "SKIPPED_EXISTS=$fname"; continue; fi;',
              'mv -n -- "$src" "$dst";',
              'if [ -L "$dst" ] || [ ! -f "$dst" ]; then echo "QUARANTINE_MOVE_FAILED=$fname" >&2; exit 1; fi;',
              'chmod 0600 -- "$dst";',
              'echo "QUARANTINED=$src->$dst";',
              'moved=$((moved+1));',
              'done',
            ].join(' ')
          : [
              'find "$docroot" -maxdepth 1 -type f \\( -name \'wp-config.php.bak*\' -o -name \'wp-config.php~\' -o -name \'*.sql\' -o -name \'*.sql.gz\' -o -name \'*.bak\' -o -name \'*.old\' -o -name \'*.zip\' -o -name \'*.tar.gz\' \\) -exec sh -c \'qdir="$1"; dom="$2"; shift 2; for src in "$@"; do [ -n "$src" ] || continue; [ -L "$src" ] && continue; fname=$(basename -- "$src"); dst="$qdir/${dom}__$fname"; [ -e "$dst" ] || [ -L "$dst" ] && continue; mv -n -- "$src" "$dst"; [ -L "$dst" ] && exit 1; [ -f "$dst" ] || exit 1; chmod 0600 -- "$dst"; echo "QUARANTINED=$src->$dst"; done\' _ "$qdir" "$domain_safe" {} + 2>/dev/null || true',
              'moved=$(find "$qdir" -mindepth 1 -maxdepth 1 | wc -l | tr -d \' \')',
            ].join('; ');

      const innerQuarantineScript = [
        'set -eu',
        'set -f',
        'umask 077',
        `docroot=${qDocroot}`,
        `privdir=${qPrivDir}`,
        `domain_safe=${posixQuote(domain)}`,
        'chmod 0700 -- "$privdir"',
        'qdir=$(mktemp -d "$privdir/quarantine-$(date -u +%Y%m%d%H%M%SZ).XXXXXX")',
        'moved=0',
        targetLoop,
        'if [ "$moved" -eq 0 ]; then rmdir "$qdir" 2>/dev/null || true; echo "QUARANTINE_DIR=none"; else echo "QUARANTINE_DIR=$qdir"; fi',
        'echo "QUARANTINED_COUNT=$moved"',
      ].join('; ');

      const preview = `${execMode === 'direct' ? '' : 'sudo -n '}quarantine exposed top-level docroot artifacts in ${docroot} to /home/${user}/private_backups/quarantine-<UTC>/`;
      const command = [
        'set -euo pipefail',
        'set -f',
        ...buildSymlinkAndPrivDropHelpers(statBin),
        `docroot=${qDocroot}`,
        `privdir=${qPrivDir}`,
        'assert_no_symlink_ancestors "$docroot"',
        'if [ -L "$docroot" ] || [ ! -d "$docroot" ]; then echo \'DOCROOT_MISSING\' >&2; exit 1; fi',
        'real_docroot=$(realpath -e -- "$docroot" 2>/dev/null || readlink -f -- "$docroot" 2>/dev/null || true)',
        'if [ -n "$real_docroot" ] && [ "$real_docroot" != "$docroot" ]; then echo \'DOCROOT_SYMLINK_REFUSED\' >&2; exit 1; fi',
        `ensure_user_private_dir ${qUser} "$privdir"`,
        `run_as_user_script ${qUser} ${posixQuote(innerQuarantineScript)}`,
        'set +f',
      ].join('\n');

      return {
        commandLabel: `host:hygiene:quarantine:${domain}`,
        command,
        preview,
        boundedBytes,
      };
    }

    case 'hygiene_cleanup': {
      let targetUser: string | undefined;
      if (request.user !== undefined) {
        const u = ARG_VALIDATORS.user.safeParse(request.user);
        if (!u.success || u.data.includes('..') || u.data.includes('/')) {
          throw new Error('Invalid HestiaCP username for hygiene cleanup.');
        }
        targetUser = u.data;
      }
      if (!Array.isArray(request.actions) || request.actions.length === 0) {
        throw new Error('At least one hygiene cleanup action must be specified.');
      }
      const actions: HostHygieneCleanupAction[] = [];
      for (const act of request.actions) {
        if (!HYGIENE_CLEANUP_ACTION_SET.has(act)) {
          throw new Error(`Unsupported hygiene cleanup action "${String(act)}".`);
        }
        if (!actions.includes(act)) {
          actions.push(act);
        }
      }

      const statBin = bin('stat', profile);
      const homeScope = targetUser ? posixQuote(`/home/${targetUser}`) : '/home/*';
      const chunks: string[] = [
        'set -euo pipefail',
        ...buildSymlinkAndPrivDropHelpers(statBin),
        ...buildSharedTenantHygieneChunks({
          bannerPrefix: 'CLEAN_',
          actions,
          targetUser,
          homeScope,
          statBin,
        }),
      ];

      if (actions.includes('clamp_public_logs')) {
        chunks.push('echo "---CLAMP_PUBLIC_LOGS---"');
        chunks.push(
          `for pubdir in ${homeScope}/web/*/public_html; do _u=$(resolve_safe_home_user_path "$pubdir" || true); [ -n "$_u" ] && [ -d "$pubdir" ] || continue; run_as_user_path_op "$_u" "$pubdir" 'find "$1" -maxdepth 3 -type f -name "*.log" -perm -0004 -print -execdir chmod 0640 -- {} + 2>/dev/null | tail -n 50 || true'; done`,
        );
      }

      const command = chunks.join('\n');
      const preview = `${execMode === 'direct' ? '' : 'sudo -n '}hygiene_cleanup [${actions.join(', ')}] scope=${targetUser ?? 'all-users'}`;

      return {
        commandLabel: `host:hygiene:cleanup:${actions.join(',')}`,
        command,
        preview,
        boundedBytes,
      };
    }

    case 'wp_block_xmlrpc': {
      const userCheck = ARG_VALIDATORS.user.safeParse(request.user);
      if (!userCheck.success || userCheck.data.includes('..') || userCheck.data.includes('/')) {
        throw new Error('Invalid HestiaCP username for WordPress xmlrpc block.');
      }
      const domainCheck = validateArgValue('domain', request.domain);
      if (
        !domainCheck.ok ||
        domainCheck.value.includes('*') ||
        domainCheck.value.includes('..') ||
        domainCheck.value.includes('/')
      ) {
        throw new Error(
          domainCheck.ok ? 'Wildcard or traversal domains are not allowed.' : domainCheck.error,
        );
      }

      const targetDomains: string[] = [domainCheck.value];
      const seenDomains = new Set<string>([domainCheck.value.toLowerCase()]);
      for (const rawAlias of request.aliases ?? []) {
        const aliasCheck = validateArgValue('domain', rawAlias);
        if (
          !aliasCheck.ok ||
          aliasCheck.value.includes('*') ||
          aliasCheck.value.includes('..') ||
          aliasCheck.value.includes('/')
        ) {
          throw new Error(
            aliasCheck.ok
              ? `Invalid alias domain "${aliasCheck.value}" for xmlrpc block.`
              : aliasCheck.error,
          );
        }
        const norm = aliasCheck.value.toLowerCase();
        if (!seenDomains.has(norm)) {
          seenDomains.add(norm);
          targetDomains.push(aliasCheck.value);
        }
        if (targetDomains.length > 21) {
          throw new Error('At most 20 aliases may be supplied per xmlrpc block call.');
        }
      }

      const reload = request.reloadNginx !== false;
      const statBin = bin('stat', profile);
      const nginxBin = bin('nginx', profile);
      const qUser = posixQuote(userCheck.data);
      const domainsLiteral = targetDomains.map((d) => posixQuote(d)).join(' ');
      const primaryDir = `/home/${userCheck.data}/conf/web/${domainCheck.value}`;
      const qPrimaryDir = posixQuote(primaryDir);

      const snippet = [
        'location = /xmlrpc.php {',
        '    deny all;',
        '    access_log off;',
        '    log_not_found off;',
        '    return 444;',
        '}',
        '',
        'location ~* /xmlrpc\\.php$ {',
        '    deny all;',
        '    access_log off;',
        '    log_not_found off;',
        '    return 444;',
        '}',
      ].join('\n');

      const preview = `${execMode === 'direct' ? '' : 'sudo -n '}write nginx.ssl.conf_xmlrpc + nginx.conf_xmlrpc (return 444) for ${targetDomains.join(', ')} + ${nginxBin} -t${reload ? ` && ${systemctlBin} reload nginx` : ''}`;
      const command = [
        'set -euo pipefail',
        'set -f',
        ...buildSymlinkAndPrivDropHelpers(statBin),
        `u=${qUser}`,
        `assert_no_symlink_ancestors ${qPrimaryDir}`,
        `if [ -L ${qPrimaryDir} ] || [ ! -d ${qPrimaryDir} ]; then echo 'CONF_DIR_MISSING' >&2; exit 1; fi`,
        `real_primary=$(realpath -e -- ${qPrimaryDir} 2>/dev/null || readlink -f -- ${qPrimaryDir} 2>/dev/null || true)`,
        `if [ -n "$real_primary" ] && [ "$real_primary" != ${qPrimaryDir} ]; then echo 'CONF_DIR_SYMLINK_REFUSED' >&2; exit 1; fi`,
        'written_files=""',
        'backup_dir=$(umask 077 && mktemp -d /tmp/hestia-xmlrpc.XXXXXX)',
        'rollback() { for wf in $written_files; do b="$backup_dir/$(echo "$wf" | tr \'/\' \'_\')"; if [ -f "$b" ]; then cp -p "$b" "$wf"; else rm -f "$wf"; fi; done; }',
        'cleanup() { rm -rf "$backup_dir"; }',
        'trap cleanup EXIT',
        `for d in ${domainsLiteral}; do`,
        '  cdir="/home/$u/conf/web/$d"',
        '  if ! assert_no_symlink_ancestors "$cdir"; then rollback; exit 1; fi',
        '  if [ -L "$cdir" ] || [ ! -d "$cdir" ]; then echo "ALIAS_CONF_SKIPPED=$d"; continue; fi',
        '  real_cdir=$(realpath -e -- "$cdir" 2>/dev/null || readlink -f -- "$cdir" 2>/dev/null || true)',
        '  if [ -n "$real_cdir" ] && [ "$real_cdir" != "$cdir" ]; then echo "SYMLINK_REFUSED=$cdir" >&2; rollback; exit 1; fi',
        '  for fname in nginx.ssl.conf_xmlrpc nginx.conf_xmlrpc; do',
        '    fpath="$cdir/$fname"',
        '    if [ -L "$fpath" ]; then echo "SYMLINK_REFUSED=$fpath" >&2; rollback; exit 1; fi',
        '    if [ -f "$fpath" ]; then cp -p "$fpath" "$backup_dir/$(echo "$fpath" | tr \'/\' \'_\')"; fi',
        '    cat > "$fpath" << \'EOF_XMLRPC\'',
        snippet,
        'EOF_XMLRPC',
        '    chmod 0644 "$fpath"',
        '    written_files="$written_files $fpath"',
        '    echo "WRITTEN=$fpath"',
        '  done',
        'done',
        `if ! ${nginxBin} -t; then rollback; echo 'NGINX_CONFIG_TEST_FAILED' >&2; exit 1; fi`,
        ...(reload ? [`${systemctlBin} reload nginx`, 'echo "NGINX_RELOADED=yes"'] : ['echo "NGINX_RELOADED=no"']),
        'set +f',
      ].join('\n');

      return {
        commandLabel: `wp:block_xmlrpc:${domainCheck.value}`,
        command,
        preview,
        boundedBytes,
      };
    }

    case 'wp_rotate_salts': {
      const userCheck = ARG_VALIDATORS.user.safeParse(request.user);
      if (!userCheck.success || userCheck.data.includes('..') || userCheck.data.includes('/')) {
        throw new Error('Invalid HestiaCP username for WordPress salt rotation.');
      }
      const domainCheck = validateArgValue('domain', request.domain);
      if (
        !domainCheck.ok ||
        domainCheck.value.includes('*') ||
        domainCheck.value.includes('..') ||
        domainCheck.value.includes('/')
      ) {
        throw new Error(
          domainCheck.ok ? 'Wildcard or traversal domains are not allowed.' : domainCheck.error,
        );
      }

      const statBin = bin('stat', profile);
      const docroot = `/home/${userCheck.data}/web/${domainCheck.value}/public_html`;
      const cfgPath = `${docroot}/wp-config.php`;
      const backupDir = `/home/${userCheck.data}/private_backups`;
      const qUser = posixQuote(userCheck.data);
      const qDocroot = posixQuote(docroot);
      const qCfg = posixQuote(cfgPath);
      const qBackupDir = posixQuote(backupDir);

      const phpRotateCode = [
        '$path = $argv[1];',
        '$raw = file_get_contents($path);',
        'if ($raw === false) { fwrite(STDERR, "READ_FAILED\\n"); exit(1); }',
        '$keys = ["AUTH_KEY","SECURE_AUTH_KEY","LOGGED_IN_KEY","NONCE_KEY","AUTH_SALT","SECURE_AUTH_SALT","LOGGED_IN_SALT","NONCE_SALT"];',
        '$count = 0;',
        'foreach ($keys as $k) {',
        '  $secret = bin2hex(random_bytes(32));',
        '  $pattern = "/^(\\\\s*define\\\\s*\\\\(\\\\s*[\\x27\\"]" . preg_quote($k, "/") . "[\\x27\\"]\\\\s*,\\\\s*)[\\x27\\"][^\\x27\\"]*[\\x27\\"](\\\\s*\\\\)\\\\s*;)/m";',
        '  $replaced = 0;',
        '  $next = preg_replace($pattern, "${1}\\x27" . $secret . "\\x27${2}", $raw, 1, $replaced);',
        '  if ($next !== null && $replaced > 0) { $raw = $next; $count += $replaced; }',
        '}',
        'if ($count === 0) { fwrite(STDERR, "NO_SALT_KEYS_FOUND\\n"); exit(2); }',
        'if (file_put_contents($path, $raw) === false) { fwrite(STDERR, "WRITE_FAILED\\n"); exit(1); }',
        'echo "ROTATED_KEYS=$count\\n";',
      ].join(' ');

      const backupInnerScript = [
        'set -eu',
        'umask 077',
        `chmod 0700 -- ${qBackupDir}`,
        `if [ -L ${qCfg} ] || [ ! -f ${qCfg} ]; then echo 'WP_CONFIG_MISSING' >&2; exit 1; fi`,
        `bak_file=$(mktemp ${posixQuote(`${backupDir}/wp-config.php.bak.`)}XXXXXX)`,
        `cp -p -- ${qCfg} "$bak_file"`,
        'chmod 0600 -- "$bak_file"',
        'printf \'%s\' "$bak_file"',
      ].join('; ');

      const readInnerScript = [
        'set -eu',
        `if [ -L ${qCfg} ] || [ ! -f ${qCfg} ]; then echo 'WP_CONFIG_MISSING' >&2; exit 1; fi`,
        `cat -- ${qCfg}`,
      ].join('; ');

      const installBodyScript = [
        'set -eu',
        'umask 077',
        `if [ -L ${qCfg} ] || [ ! -f ${qCfg} ]; then echo 'WP_CONFIG_MISSING' >&2; exit 1; fi`,
        `inst=$(mktemp ${posixQuote(`${backupDir}/wp-config.php.install.XXXXXX`)})`,
        'cleanup_inst() { rm -f -- "$inst"; }',
        'trap cleanup_inst EXIT',
        'cat > "$inst"',
        'chmod "$mode" -- "$inst"',
        `mv -f -- "$inst" ${qCfg}`,
      ].join('; ');

      const preview = `${execMode === 'direct' ? '' : 'sudo -n '}backup wp-config.php to ${backupDir}/ & rotate 8 WordPress salts in ${cfgPath} + php -l`;
      const command = [
        'set -euo pipefail',
        'set -f',
        ...buildSymlinkAndPrivDropHelpers(statBin),
        'php_bin=$(command -v php 2>/dev/null || true)',
        'if [ -z "$php_bin" ] && [ -x /usr/bin/php ]; then php_bin=/usr/bin/php; fi',
        'if [ -z "$php_bin" ]; then echo \'PHP_CLI_REQUIRED\' >&2; exit 1; fi',
        `assert_no_symlink_ancestors ${qDocroot}`,
        `assert_no_symlink_ancestors ${qCfg}`,
        `if [ -L ${qDocroot} ] || [ ! -d ${qDocroot} ]; then echo 'DOCROOT_MISSING' >&2; exit 1; fi`,
        `if [ -L ${qCfg} ] || [ ! -f ${qCfg} ]; then echo 'WP_CONFIG_MISSING' >&2; exit 1; fi`,
        `real_cfg=$(realpath -e -- ${qCfg} 2>/dev/null || readlink -f -- ${qCfg} 2>/dev/null || true)`,
        `if [ -n "$real_cfg" ] && [ "$real_cfg" != ${qCfg} ]; then echo 'WP_CONFIG_SYMLINK_REFUSED' >&2; exit 1; fi`,
        `ensure_user_private_dir ${qUser} ${qBackupDir}`,
        `target_uid=$(resolve_nonroot_uid ${qUser})`,
        `orig_mode=$(${statBin} -c '%a' -- ${qCfg})`,
        `orig_uid=$(${statBin} -c '%u' -- ${qCfg})`,
        'if [ -z "$orig_uid" ] || [ "$orig_uid" != "$target_uid" ]; then echo \'WP_CONFIG_OWNER_MISMATCH\' >&2; exit 1; fi',
        'case "$orig_mode" in [0-7][0-7][0-7]|[0-7][0-7][0-7][0-7]) ;; *) echo \'INVALID_ORIG_MODE\' >&2; exit 1 ;; esac',
        'stage_base=/run',
        'if [ ! -d "$stage_base" ] || [ ! -w "$stage_base" ]; then stage_base=/tmp; fi',
        'stage_dir=$(umask 077 && mktemp -d "${stage_base}/hestia-mcp-salts.XXXXXX")',
        'cleanup() { rm -rf -- "$stage_dir"; }',
        'trap cleanup EXIT',
        'chmod 0700 -- "$stage_dir"',
        'tmpcfg=$(umask 077 && mktemp "${stage_dir}/wp-config.php.mcp.XXXXXX")',
        'chmod 0600 "$tmpcfg"',
        `bak_file=$(run_as_user_script ${qUser} ${posixQuote(backupInnerScript)})`,
        `run_as_user_script ${qUser} ${posixQuote(readInnerScript)} > "$tmpcfg"`,
        `"$php_bin" -r ${posixQuote(phpRotateCode)} -- "$tmpcfg"`,
        '"$php_bin" -l "$tmpcfg" >/dev/null',
        `install_script=$(printf 'mode=%s; %s' "$orig_mode" ${posixQuote(installBodyScript)})`,
        `run_as_user_script ${qUser} "$install_script" < "$tmpcfg"`,
        'echo "BACKUP_PATH=$bak_file"',
        'set +f',
      ].join('\n');

      return {
        commandLabel: `wp:rotate_salts:${domainCheck.value}`,
        command,
        preview,
        boundedBytes,
      };
    }

    case 'sysctl_apply': {
      const sysctlBin = bin('sysctl', profile);
      const qConf = posixQuote(HESTIA_MCP_SYSCTL_CONF_PATH);
      const qBak = posixQuote(HESTIA_MCP_SYSCTL_BACKUP_PATH);
      const sysctlApplyCmd = `${withSudo(execMode, sysctlBin)} --system`;

      if (request.action === 'rollback') {
        if (request.profile !== undefined || request.settings !== undefined) {
          throw new Error('profile and settings must not be provided when action is "rollback".');
        }
        const preview = `${execMode === 'direct' ? '' : 'sudo -n '}restore ${HESTIA_MCP_SYSCTL_BACKUP_PATH} -> ${HESTIA_MCP_SYSCTL_CONF_PATH} (or remove drop-in) && ${sysctlApplyCmd}`;
        const command = [
          'set -euo pipefail',
          'set -f',
          `if [ -L ${qConf} ] || [ -L ${qBak} ]; then echo 'SYSCTL_SYMLINK_REFUSED' >&2; exit 1; fi`,
          `if [ -f ${qBak} ]; then mv -f -- ${qBak} ${qConf}; chmod 0644 ${qConf}; echo "SYSCTL_RESTORED=from_backup"; elif [ -f ${qConf} ]; then rm -f -- ${qConf}; echo "SYSCTL_RESTORED=removed_dropin"; else echo "SYSCTL_RESTORED=noop"; fi`,
          sysctlApplyCmd,
          'set +f',
        ].join('\n');
        return {
          commandLabel: 'host:sysctl:rollback',
          command,
          preview,
          boundedBytes,
        };
      }

      if (request.action !== 'apply') {
        throw new Error(`Invalid sysctl action: ${String(request.action)}`);
      }

      const resolvedSettings = validateAndResolveSysctlSettings(
        request.profile ?? (!request.settings ? 'baseline_hardening' : undefined),
        request.settings,
      );
      const sortedEntries = Object.entries(resolvedSettings).sort(([a], [b]) => a.localeCompare(b));
      const confBody = [
        '# Managed by hestiacp-mcp (HESTIA_MCP_SYSCTL_HARDENING)',
        ...sortedEntries.map(([k, v]) => `${k} = ${v}`),
      ].join('\n');

      const preview = `${execMode === 'direct' ? '' : 'sudo -n '}write ${HESTIA_MCP_SYSCTL_CONF_PATH} (${sortedEntries.length} key(s)) && ${sysctlApplyCmd}`;
      const command = [
        'set -euo pipefail',
        'set -f',
        'if [ -L /etc/sysctl.d ]; then echo \'SYSCTL_DIR_SYMLINK_REFUSED\' >&2; exit 1; fi',
        'mkdir -p /etc/sysctl.d',
        `if [ -L ${qConf} ] || [ -L ${qBak} ]; then echo 'SYSCTL_SYMLINK_REFUSED' >&2; exit 1; fi`,
        'had_prev=0',
        `if [ -f ${qConf} ]; then cp -p -- ${qConf} ${qBak}; chmod 0644 ${qBak}; had_prev=1; fi`,
        'tmp_conf=$(mktemp /etc/sysctl.d/.99-hestiacp-mcp-hardening.XXXXXX)',
        'cleanup() { rm -f -- "$tmp_conf"; }',
        'trap cleanup EXIT',
        'cat > "$tmp_conf" << \'EOF_HESTIA_MCP_SYSCTL\'',
        confBody,
        'EOF_HESTIA_MCP_SYSCTL',
        'chmod 0644 "$tmp_conf"',
        `mv -f -- "$tmp_conf" ${qConf}`,
        `if ! ${sysctlApplyCmd}; then if [ "$had_prev" -eq 1 ] && [ -f ${qBak} ]; then cp -p -- ${qBak} ${qConf}; else rm -f -- ${qConf}; fi; ${sysctlApplyCmd} || true; echo 'SYSCTL_APPLY_ROLLED_BACK' >&2; exit 1; fi`,
        `echo "SYSCTL_APPLIED_COUNT=${sortedEntries.length}"`,
        `echo "SYSCTL_CONF_PATH=${HESTIA_MCP_SYSCTL_CONF_PATH}"`,
        'set +f',
      ].join('\n');

      return {
        commandLabel: `host:sysctl:apply:${request.profile ?? 'custom'}`,
        command,
        preview,
        boundedBytes,
      };
    }

    case 'toolkit_manage': {
      if (!TOOLKIT_MANAGE_ACTION_SET.has(request.action)) {
        throw new Error(`Invalid toolkit management action: ${String(request.action)}`);
      }
      if (execMode === 'sudo' && (request.action === 'install' || request.action === 'update')) {
        throw new Error(
          `SUDO_LITERAL_UNSUPPORTED: toolkit_manage action="${request.action}" requires SSH direct mode.`,
        );
      }
      const rawBinDir = (request as { readonly binDir?: string }).binDir;
      const normalizedBinDir =
        rawBinDir !== undefined && rawBinDir.trim().length > 0
          ? rawBinDir.trim().replace(/\/+$/, '') || '/'
          : DEFAULT_HESTIA_BIN_DIR;
      if (!isSafeAbsoluteBinaryPath(normalizedBinDir) || normalizedBinDir === '/') {
        throw new Error(
          `Invalid toolkit binDir "${String(rawBinDir)}": expected a safe absolute directory path.`,
        );
      }
      const qRepo = posixQuote(HESTIACP_TOOLKIT_REPO_URL);
      const qDir = posixQuote(HESTIACP_TOOLKIT_INSTALL_DIR);
      const installArgs = request.setupCrons ? ' --setup-crons' : '';
      const sudoPrefix = execMode === 'sudo' ? 'sudo -n ' : '';
      const rawEnvRef = process.env.HESTIACP_TOOLKIT_GIT_REF?.trim();
      const envPinnedRef =
        rawEnvRef && rawEnvRef.length > 0 ? validateToolkitGitRef(rawEnvRef) : undefined;
      const requestPinnedRef =
        request.ref !== undefined ? validateToolkitGitRef(request.ref) : undefined;
      if (
        envPinnedRef !== undefined &&
        requestPinnedRef !== undefined &&
        requestPinnedRef !== envPinnedRef
      ) {
        throw new Error(
          `TOOLKIT_REF_PIN_CONFLICT: requested ref "${requestPinnedRef}" conflicts with operator-pinned HESTIACP_TOOLKIT_GIT_REF ("${envPinnedRef}").`,
        );
      }
      const pinnedRef = envPinnedRef ?? requestPinnedRef;
      const rawResolvedSha = request.resolvedSha?.trim().toLowerCase();
      const shaPinnedRef =
        pinnedRef !== undefined && /^[0-9a-f]{40}$/i.test(pinnedRef)
          ? pinnedRef.toLowerCase()
          : undefined;
      if (rawResolvedSha !== undefined && !/^[0-9a-f]{40}$/.test(rawResolvedSha)) {
        throw new Error('TOOLKIT_SHA_REQUIRED: resolvedSha must be a 40-character hexadecimal git commit SHA.');
      }
      if (rawResolvedSha !== undefined && shaPinnedRef !== undefined && rawResolvedSha !== shaPinnedRef) {
        throw new Error(
          `TOOLKIT_REF_MISMATCH: resolvedSha "${rawResolvedSha}" conflicts with pinned commit SHA "${shaPinnedRef}".`,
        );
      }
      const concreteSha = rawResolvedSha ?? shaPinnedRef;
      const cronDisclosure = request.setupCrons
        ? '; installs/updates /etc/cron.d/hestiacp-custom and replaces .tar backup cron schedule when Restic daily is detected'
        : '';
      const installSideEffects = ` [installs toolkit modules into $HESTIA/bin, configures APT/server-hardening hooks${cronDisclosure}]`;
      const acquireToolkitLock = [
        'tk_lock_dir="${LOCK_DIR_OVERRIDE:-/run}"',
        '[ -d "$tk_lock_dir" ] || tk_lock_dir="/var/lock"',
        'tk_lock_held=0',
        'tk_mcp_lock_held=0',
        'if command -v flock >/dev/null 2>&1 && [ -d "$tk_lock_dir" ] && [ ! -L "$tk_lock_dir" ]; then',
        '  tk_mcp_lock_file="$tk_lock_dir/hestiacp-mcp-toolkit.lock"',
        '  if [ -L "$tk_mcp_lock_file" ]; then echo \'TOOLKIT_SYMLINK_REFUSED\' >&2; exit 1; fi',
        '  (umask 077 && : >> "$tk_mcp_lock_file")',
        '  if [ -L "$tk_mcp_lock_file" ]; then echo \'TOOLKIT_SYMLINK_REFUSED\' >&2; exit 1; fi',
        '  exec 8>"$tk_mcp_lock_file"',
        '  if ! flock -n 8; then exec 8>&-; echo \'TOOLKIT_LOCK_BUSY: Another MCP toolkit lifecycle operation is already in progress.\' >&2; exit 75; fi',
        '  tk_mcp_lock_held=1',
        '  tk_lock_file="$tk_lock_dir/hestiacp-useful-tools.lock"',
        '  if [ -L "$tk_lock_file" ]; then echo \'TOOLKIT_SYMLINK_REFUSED\' >&2; exit 1; fi',
        '  (umask 077 && : >> "$tk_lock_file")',
        '  if [ -L "$tk_lock_file" ]; then echo \'TOOLKIT_SYMLINK_REFUSED\' >&2; exit 1; fi',
        '  exec 9>"$tk_lock_file"',
        '  if ! flock -n 9; then exec 9>&-; exec 8>&-; echo \'TOOLKIT_LOCK_BUSY: Another HestiaCP tools installation is already in progress.\' >&2; exit 75; fi',
        '  tk_lock_held=1',
        'fi',
      ];
      const stageSetupLines = (targetSha: string): string[] => [
        'stage_parent="/var/tmp"',
        '[ -d "$stage_parent" ] && [ ! -L "$stage_parent" ] || { echo \'TOOLKIT_SYMLINK_REFUSED\' >&2; exit 1; }',
        'stage_dir=$(mktemp -d "$stage_parent/hestiacp-toolkit-stage.XXXXXX")',
        'prev_dir=""',
        'cleanup_stage() { rm -rf -- "$stage_dir" ${prev_dir:+"$prev_dir"} 2>/dev/null || true; [ "${tk_lock_held:-0}" -eq 1 ] && exec 9>&- 2>/dev/null || true; [ "${tk_mcp_lock_held:-0}" -eq 1 ] && exec 8>&- 2>/dev/null || true; }',
        'trap cleanup_stage EXIT',
        'chmod 0700 -- "$stage_dir"',
        `${sudoPrefix}"$git_bin" clone --no-checkout ${qRepo} "$stage_dir"`,
        `origin_url=$("$git_bin" -C "$stage_dir" remote get-url origin 2>/dev/null || true)`,
        `if [ "$origin_url" != ${qRepo} ]; then echo 'TOOLKIT_ORIGIN_MISMATCH' >&2; exit 1; fi`,
        `(${sudoPrefix}"$git_bin" -C "$stage_dir" fetch --depth 1 origin ${posixQuote(targetSha)} || ${sudoPrefix}"$git_bin" -C "$stage_dir" fetch origin ${posixQuote(targetSha)})`,
        `resolved_sha=$("$git_bin" -C "$stage_dir" rev-parse FETCH_HEAD)`,
        `if [ "$resolved_sha" != ${posixQuote(targetSha)} ]; then echo 'TOOLKIT_REF_MISMATCH' >&2; exit 1; fi`,
        `${sudoPrefix}"$git_bin" -C "$stage_dir" checkout --detach "$resolved_sha"`,
        `head_check=$("$git_bin" -C "$stage_dir" rev-parse HEAD)`,
        `if [ "$head_check" != ${posixQuote(targetSha)} ]; then echo 'TOOLKIT_REF_MISMATCH' >&2; exit 1; fi`,
        'if [ -L "$stage_dir/install.sh" ] || [ ! -f "$stage_dir/install.sh" ]; then echo \'TOOLKIT_INSTALLER_MISSING\' >&2; exit 1; fi',
        'inst_rc=0',
        `if grep -q 'HESTIA_TOOLS_LOCK_FD' "$stage_dir/install.sh" && [ "\${tk_lock_held:-0}" -eq 1 ]; then HESTIA_TOOLS_LOCK_FD=9 ${sudoPrefix}bash "$stage_dir/install.sh"${installArgs} || inst_rc=$?; else if [ "\${tk_lock_held:-0}" -eq 1 ]; then exec 9>&-; tk_lock_held=0; fi; ${sudoPrefix}bash "$stage_dir/install.sh"${installArgs} || inst_rc=$?; fi`,
        'if [ "$inst_rc" -eq 75 ]; then echo \'TOOLKIT_LOCK_BUSY\' >&2; exit 75; elif [ "$inst_rc" -ne 0 ]; then exit "$inst_rc"; fi',
        `if [ -L "$(dirname -- ${qDir})" ] || [ -L ${qDir} ]; then echo 'TOOLKIT_SYMLINK_REFUSED' >&2; exit 1; fi`,
        'chmod 0755 -- "$stage_dir"',
      ];

      if (request.action === 'install') {
        if (!concreteSha) {
          throw new Error(
            'TOOLKIT_SHA_REQUIRED: toolkit_manage action="install" requires a concrete 40-character resolvedSha or pinned commit SHA.',
          );
        }
        const preview = `${sudoPrefix}mktemp -d /var/tmp/hestiacp-toolkit-stage.* && git clone --no-checkout ${HESTIACP_TOOLKIT_REPO_URL} && git checkout --detach ${concreteSha} && bash $STAGE/install.sh${installArgs} && mv $STAGE ${HESTIACP_TOOLKIT_INSTALL_DIR}${installSideEffects}`;
        const command = [
          'set -euo pipefail',
          'set -f',
          'git_bin=$(command -v git 2>/dev/null || true)',
          'if [ -z "$git_bin" ]; then echo \'GIT_REQUIRED\' >&2; exit 127; fi',
          `if [ -L ${qDir} ]; then echo 'TOOLKIT_SYMLINK_REFUSED' >&2; exit 1; fi`,
          `if [ -d ${qDir}/.git ] || [ -L ${qDir}/.git ] || [ -e ${qDir} ]; then echo 'TOOLKIT_ALREADY_INSTALLED' >&2; exit 1; fi`,
          ...acquireToolkitLock,
          ...stageSetupLines(concreteSha).filter((line) => !line.startsWith('git_parent=')),
          `mv -- "$stage_dir" ${qDir}`,
          `head_sha=$("$git_bin" -c "safe.directory=${HESTIACP_TOOLKIT_INSTALL_DIR}" -C ${qDir} rev-parse HEAD 2>/dev/null || echo unknown)`,
          'echo "TOOLKIT_ACTION=install"',
          'echo "TOOLKIT_HEAD=$head_sha"',
          `echo "TOOLKIT_PINNED=${pinnedRef !== undefined ? 'true' : 'false'}"`,
          ...(pinnedRef !== undefined ? [`echo ${posixQuote(`TOOLKIT_PINNED_REF=${pinnedRef}`)}`] : []),
          'set +f',
        ].join('\n');
        return {
          commandLabel: 'toolkit:manage:install',
          command,
          preview,
          boundedBytes,
        };
      }

      if (request.action === 'update') {
        if (!concreteSha) {
          throw new Error(
            'TOOLKIT_SHA_REQUIRED: toolkit_manage action="update" requires a concrete 40-character resolvedSha or pinned commit SHA.',
          );
        }
        const preview = `${sudoPrefix}mktemp -d /var/tmp/hestiacp-toolkit-stage.* && git clone --no-checkout ${HESTIACP_TOOLKIT_REPO_URL} && git checkout --detach ${concreteSha} && bash $STAGE/install.sh${installArgs} && atomic-swap ${HESTIACP_TOOLKIT_INSTALL_DIR}${installSideEffects}`;
        const command = [
          'set -euo pipefail',
          'set -f',
          'git_bin=$(command -v git 2>/dev/null || true)',
          'if [ -z "$git_bin" ]; then echo \'GIT_REQUIRED\' >&2; exit 127; fi',
          `if [ -L ${qDir} ] || [ -L ${qDir}/.git ]; then echo 'TOOLKIT_SYMLINK_REFUSED' >&2; exit 1; fi`,
          `if [ ! -d ${qDir}/.git ]; then echo 'TOOLKIT_NOT_INSTALLED' >&2; exit 1; fi`,
          ...acquireToolkitLock,
          `origin_url=$(GIT_OPTIONAL_LOCKS=0 "$git_bin" -c "safe.directory=${HESTIACP_TOOLKIT_INSTALL_DIR}" -C ${qDir} remote get-url origin 2>/dev/null || true)`,
          `if [ "$origin_url" != ${qRepo} ]; then echo 'TOOLKIT_ORIGIN_MISMATCH' >&2; exit 1; fi`,
          ...stageSetupLines(concreteSha).filter((line) => !line.startsWith('git_parent=')),
          `prev_dir=$(mktemp -u ${qDir}.prev.XXXXXX)`,
          `mv -- ${qDir} "$prev_dir"`,
          `if ! mv -- "$stage_dir" ${qDir}; then mv -- "$prev_dir" ${qDir} 2>/dev/null || true; exit 1; fi`,
          'rm -rf -- "$prev_dir" 2>/dev/null || true',
          'prev_dir=""',
          `head_sha=$("$git_bin" -c "safe.directory=${HESTIACP_TOOLKIT_INSTALL_DIR}" -C ${qDir} rev-parse HEAD 2>/dev/null || echo unknown)`,
          'echo "TOOLKIT_ACTION=update"',
          'echo "TOOLKIT_HEAD=$head_sha"',
          `echo "TOOLKIT_PINNED=${pinnedRef !== undefined ? 'true' : 'false'}"`,
          ...(pinnedRef !== undefined ? [`echo ${posixQuote(`TOOLKIT_PINNED_REF=${pinnedRef}`)}`] : []),
          'set +f',
        ].join('\n');
        return {
          commandLabel: 'toolkit:manage:update',
          command,
          preview,
          boundedBytes,
        };
      }

      const preview = `bash -euo pipefail verify_integrity: git -C ${HESTIACP_TOOLKIT_INSTALL_DIR} rev-parse HEAD, status --porcelain, fsck, origin check (${HESTIACP_TOOLKIT_REPO_URL}), and sha256sum comparison/inventory`;
      const manifestParserAwk =
        '\'BEGIN{RS="}"}function gf(r,k,p,s,i,v){p="\\""k"\\"";i=index(r,p);if(!i)return "";s=substr(r,i+length(p));if(!sub(/^[ \\t\\r\\n]*:[ \\t\\r\\n]*"/,"",s))return "__BAD__";i=index(s,"\\"");if(!i)return "__BAD__";v=substr(s,1,i-1);if(v==""||v~/[\\r\\n|]/||index(v,"\\\\")>0)return "__BAD__";return v}function gb(r,k,d,p,s,i){p="\\""k"\\"";i=index(r,p);if(!i)return d;s=substr(r,i+length(p));if(!sub(/^[ \\t\\r\\n]*:[ \\t\\r\\n]*/,"",s))return "__BAD__";if(s~/^true([ \\t\\r\\n,}]|$)/)return "true";if(s~/^false([ \\t\\r\\n,}]|$)/)return "false";return "__BAD__"}{if($0~/"schemaVersion"[ \\t\\r\\n]*:/){if($0~/"schemaVersion"[ \\t\\r\\n]*:[ \\t\\r\\n]*1([ \\t\\r\\n,}]|$)/)ok=1;else bad=1}src=gf($0,"source");dst=gf($0,"destRelativeToHestia");sha=gf($0,"sha256");ex=gb($0,"executable","__BAD__");op=gb($0,"optional","false");if(src!=""||dst!=""||sha!=""||index($0,"\\"executable\\"")>0||index($0,"\\"optional\\"")>0){if(src==""||src=="__BAD__"||dst==""||dst=="__BAD__"||sha==""||sha=="__BAD__"||ex=="__BAD__"||op=="__BAD__")printf "INVALID|b|b|b|false|false\\n";else if(seen[dst]++)printf "DUP_DEST|%s|%s|%s|%s|%s\\n",src,dst,tolower(sha),op,ex;else printf "ENTRY|%s|%s|%s|%s|%s\\n",src,dst,tolower(sha),op,ex}}END{if(ok!=1||bad==1)printf "INVALID|s|s|s|false|false\\n"}\'';
      const manifestLoopBody = [
        '[ "$m_kind" != "DUP_DEST" ] || die "TOOLKIT_MANIFEST_DUPLICATE_DEST=$m_dest"',
        '[ -z "${m_extra:-}" ] && [ "$m_kind" = "ENTRY" ] || die TOOLKIT_MANIFEST_INVALID_ENTRY',
        'chk_rel "$m_src" && case "$m_src" in scripts/*) ;; *) false ;; esac || die "TOOLKIT_MANIFEST_INVALID_ENTRY=$m_src"',
        'chk_rel "$m_dest" && case "$m_dest" in bin/*|web/*) ;; *) false ;; esac || die "TOOLKIT_MANIFEST_INVALID_ENTRY=$m_dest"',
        'case "$m_sha" in *[!0-9a-f]*) false ;; *) [ "${#m_sha}" -eq 64 ] ;; esac || die "TOOLKIT_MANIFEST_INVALID_ENTRY=$m_src"',
        'case "$m_opt" in true|false) ;; *) die "TOOLKIT_MANIFEST_INVALID_ENTRY=$m_src" ;; esac',
        'case "$m_exe" in true|false) ;; *) die "TOOLKIT_MANIFEST_INVALID_ENTRY=$m_src" ;; esac',
        'rf="$tk_dir/$m_src"; no_sym "$rf"',
        'if [ -L "$rf" ] || [ ! -f "$rf" ]; then printf \'MISSING_REPO %s\\n\' "$rf"; mismatch=1; continue; fi',
        'chk_real "$rf"',
        'repo_sum=$("$sha_bin" -- "$rf" | awk \'{print $1}\')',
        '[ "$repo_sum" = "$m_sha" ] || { printf \'MISMATCH repo=%s manifest=%s %s\\n\' "$repo_sum" "$m_sha" "$rf"; mismatch=1; }',
        'inst="$hestia_root/$m_dest"; no_sym "$inst"',
        'if [ ! -e "$inst" ]; then if [ "$m_opt" = "true" ]; then printf \'OPTIONAL_MISSING %s %s\\n\' "$rf" "$inst"; else printf \'MISSING_INSTALLED %s %s\\n\' "$rf" "$inst"; missing=1; fi; continue; fi',
        '[ -f "$inst" ] || { printf \'NOT_REGULAR_FILE %s %s\\n\' "$rf" "$inst"; mismatch=1; continue; }',
        'chk_real "$inst"',
        'if [ "$m_exe" = "true" ]; then [ -x "$inst" ] || { printf \'NOT_EXECUTABLE %s\\n\' "$inst"; mismatch=1; }; elif [ -x "$inst" ]; then printf \'UNEXPECTED_EXECUTABLE %s\\n\' "$inst"; mismatch=1; fi',
        'compared=$((compared + 1))',
        'inst_sum=$("$sha_bin" -- "$inst" | awk \'{print $1}\')',
        '[ "$inst_sum" = "$repo_sum" ] && [ "$inst_sum" = "$m_sha" ] && printf \'MATCH %s %s\\n\' "$inst_sum" "$inst" || { printf \'MISMATCH installed=%s repo=%s manifest=%s %s\\n\' "$inst_sum" "$repo_sum" "$m_sha" "$inst"; mismatch=1; }',
      ].join('; ');
      const manifestBranch = [
        `LC_ALL=C awk ${manifestParserAwk} "$manifest_file" > "$tmp_list"`,
        `while IFS='|' read -r m_kind m_src m_dest m_sha m_opt m_exe m_extra; do ${manifestLoopBody}; done < "$tmp_list"`,
      ].join('; ');
      const fallbackBranch = [
        'rc=0; find "$hestia_bin" -maxdepth 1 -type f -name \'v-*\' -print0 > "$tmp_list" || rc=$?; [ "$rc" -eq 0 ] || die TOOLKIT_FIND_FAILED "$rc"',
        'while IFS= read -r -d \'\' f; do [ -n "$f" ] || continue; no_sym "$f"; b=$(basename -- "$f"); inst_sum=$("$sha_bin" -- "$f" | awk \'{print $1}\'); rf=""; for c in "$tk_dir/bin/$b" "$tk_dir/scripts/$b" "$tk_dir/$b"; do [ -f "$c" ] && [ ! -L "$c" ] && { rf="$c"; break; }; done; if [ -z "$rf" ] && [ -d "$tk_dir/scripts" ]; then rf=$(find "$tk_dir/scripts" -maxdepth 3 -type f -name "$b" 2>/dev/null | head -n 1 || true); [ ! -L "$rf" ] || rf=""; fi; if [ -n "$rf" ]; then no_sym "$rf"; compared=$((compared+1)); rs=$("$sha_bin" -- "$rf" | awk \'{print $1}\'); [ "$inst_sum" = "$rs" ] && printf \'MATCH %s %s\\n\' "$inst_sum" "$f" || { printf \'MISMATCH installed=%s repo=%s %s\\n\' "$inst_sum" "$rs" "$f"; mismatch=1; }; else printf \'HOST_SCRIPT %s %s\\n\' "$inst_sum" "$f"; fi; done < "$tmp_list"',
        'for rs in "$tk_dir/bin:1" "$tk_dir/scripts:3" "$tk_dir:1"; do sub="${rs%:*}"; dep="${rs#*:}"; [ -d "$sub" ] || continue; : > "$tmp_list"; rc=0; find "$sub" -maxdepth "$dep" -type f -name \'v-*\' -print0 > "$tmp_list" || rc=$?; [ "$rc" -eq 0 ] || die TOOLKIT_FIND_FAILED "$rc"; while IFS= read -r -d \'\' rf; do [ -n "$rf" ] || continue; no_sym "$rf"; it="$hestia_bin/$(basename -- "$rf")"; no_sym "$it"; [ -f "$it" ] && [ ! -L "$it" ] || { printf \'MISSING_INSTALLED %s %s\\n\' "$rf" "$it"; missing=1; }; done < "$tmp_list"; done',
      ].join('; ');
      const ownershipCheck =
        execMode === 'sudo'
          ? '[ "$dir_uid" = "0" ] || die TOOLKIT_OWNERSHIP_UNSAFE'
          : '[ -n "$dir_uid" ] && { [ "$dir_uid" = "0" ] || [ "$dir_uid" = "$cur_uid" ]; } || die TOOLKIT_OWNERSHIP_UNSAFE';
      const headPinChecks =
        pinnedRef !== undefined
          ? /^[0-9a-f]{40}$/i.test(pinnedRef)
            ? [
                `[ "$head_sha" = ${posixQuote(pinnedRef.toLowerCase())} ] || die "TOOLKIT_HEAD_PIN_MISMATCH expected=${pinnedRef.toLowerCase()} actual=$head_sha"`,
              ]
            : [
                `pin_sha=$(tk_git rev-parse --verify ${posixQuote(`${pinnedRef}^{commit}`)} 2>/dev/null || true)`,
                `[ -n "$pin_sha" ] && [ "$head_sha" = "$pin_sha" ] || die "TOOLKIT_HEAD_PIN_MISMATCH ref=${pinnedRef} expected=\${pin_sha:-missing} actual=$head_sha"`,
              ]
          : [];
      const verifyScript = [
        'export LC_ALL=C',
        'set -f',
        'die() { printf \'%s\\n\' "$1" >&2; exit "${2:-1}"; }',
        'no_sym() { _p="$1"; while [ "$_p" != "/" ] && [ -n "$_p" ]; do [ ! -L "$_p" ] || die "TOOLKIT_SYMLINK_REFUSED=$_p"; _p=${_p%/*}; [ -n "$_p" ] || _p="/"; done; }',
        'chk_rel() { case "$1" in ""|/*|*/|./*|*//*|*/./*|*/.|*..*|*[!a-zA-Z0-9._/-]*) return 1 ;; esac; }',
        'chk_real() { _r=$(realpath -e -- "$1" 2>/dev/null || readlink -f -- "$1" 2>/dev/null || true); [ -z "$_r" ] || [ "$_r" = "$1" ] || die "TOOLKIT_SYMLINK_REFUSED=$1"; }',
        'tk_git() { GIT_OPTIONAL_LOCKS=0 "$git_bin" -c "safe.directory=$tk_dir" -C "$tk_dir" "$@"; }',
        'git_bin=$(command -v git 2>/dev/null || true); [ -n "$git_bin" ] || die GIT_REQUIRED 127',
        'sha_bin=$(command -v sha256sum 2>/dev/null || true); [ -n "$sha_bin" ] || die SHA256SUM_REQUIRED 127',
        `tk_dir=${qDir}`,
        'no_sym "$tk_dir"',
        '[ ! -L "$tk_dir" ] && [ ! -L "$tk_dir/.git" ] || die TOOLKIT_SYMLINK_REFUSED',
        '[ -d "$tk_dir/.git" ] || die TOOLKIT_NOT_INSTALLED',
        'dir_uid=$(stat -c \'%u\' -- "$tk_dir" 2>/dev/null || true)',
        'cur_uid=$(id -u 2>/dev/null || true)',
        'dir_mode=$(stat -c \'%a\' -- "$tk_dir" 2>/dev/null || true)',
        ownershipCheck,
        'case "$dir_mode" in ""|*[2367]?|*[2367]) die TOOLKIT_PERMISSIONS_UNSAFE ;; esac',
        'origin_url=$(tk_git remote get-url origin 2>/dev/null || true)',
        `[ "$origin_url" = ${qRepo} ] || die TOOLKIT_ORIGIN_MISMATCH`,
        `default_hestia_bin=${posixQuote(normalizedBinDir)}`,
        'if [ -n "${HESTIA:-}" ]; then hestia_root="$HESTIA"; hestia_bin=""; else hestia_bin="$default_hestia_bin"; hestia_root="${hestia_bin%/bin}"; fi',
        'while [ "${hestia_root%/}" != "$hestia_root" ] && [ "$hestia_root" != "/" ]; do hestia_root="${hestia_root%/}"; done',
        'case "$hestia_root" in ""|"/"|*[!a-zA-Z0-9._/-]*|*//*|*/./*|*/.|./*|*..*) die TOOLKIT_INVALID_HESTIA_ROOT ;; esac',
        'case "$hestia_root" in /*) ;; *) die TOOLKIT_INVALID_HESTIA_ROOT ;; esac',
        '[ -n "$hestia_bin" ] || hestia_bin="$hestia_root/bin"',
        'no_sym "$hestia_root"',
        'no_sym "$hestia_bin"',
        'echo "TOOLKIT_ACTION=verify_integrity"',
        'echo "TOOLKIT_ORIGIN=$origin_url"',
        'head_sha=$(tk_git rev-parse HEAD)',
        'echo "TOOLKIT_HEAD=$head_sha"',
        ...headPinChecks,
        'echo "---GIT_STATUS---"',
        'dirty_out=$(tk_git status --porcelain)',
        '[ -z "$dirty_out" ] || { printf \'%s\\n\' "$dirty_out"; die TOOLKIT_DIRTY_WORKTREE; }',
        'echo "---GIT_FSCK---"',
        'tk_git fsck --no-progress',
        'echo "---INSTALLED_SHA256---"',
        'tmp_list=$(mktemp); trap \'rm -f -- "$tmp_list"\' EXIT',
        'mismatch=0; compared=0; missing=0',
        'manifest_file="$tk_dir/toolkit-manifest.json"',
        '[ ! -L "$manifest_file" ] || die TOOLKIT_SYMLINK_REFUSED',
        `if [ -f "$manifest_file" ]; then ${manifestBranch}; else ${fallbackBranch}; fi`,
        '[ "$mismatch" -eq 0 ] || die TOOLKIT_CHECKSUM_MISMATCH',
        '[ "$missing" -eq 0 ] || die TOOLKIT_MISSING_INSTALLED_SCRIPT',
        '[ "$compared" -gt 0 ] || die TOOLKIT_ZERO_FILES_VERIFIED',
        'echo "TOOLKIT_VERIFIED_COUNT=$compared"',
        'set +f',
      ].join('; ');
      const command = `bash -euo pipefail -c ${posixQuote(verifyScript)}`;

      return {
        commandLabel: 'toolkit:manage:verify_integrity',
        command,
        preview,
        boundedBytes,
      };
    }

    case 'apt_security_upgrade': {
      if (!APT_UPGRADE_MODE_SET.has(request.mode)) {
        throw new Error(`Invalid APT upgrade mode: ${String(request.mode)}`);
      }
      if (execMode === 'sudo') {
        throw new Error(
          'DIRECT_REQUIRED (SUDO_LITERAL_UNSUPPORTED): apt_security_upgrade requires SSH direct mode because sudo env_reset and literal sudoers cannot run apt-get upgrade or unattended-upgrade safely.',
        );
      }
      const dpkgOpts = '-y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold';
      const originPolicyAwk =
        '\'BEGIN { count = 0; bad = 0 } /::[[:space:]]*"/ { p = index($0, "\\""); if (!p) { bad = 1; next } s = substr($0, p + 1); q = index(s, "\\""); if (!q || substr(s, q + 1) !~ /^[[:space:]]*;[[:space:]]*$/) { bad = 1; next } v = tolower(substr($0, p + 1, q - 1)); count++; has_vendor = (v ~ /(debian|ubuntu|\\$\\{distro_id\\}|\\$distro_id)/); has_sec = (v ~ /-security|debian-security/); has_extra = (v ~ /(updates|backports|proposed|ppa|testing|unstable|experimental)/); if (!has_vendor || !has_sec || has_extra) bad = 1 } END { if (bad || count == 0) exit 1 }\'';
      const unattendedPrecheck =
        request.mode === 'security_only'
          ? [
              'unattended_bin=""',
              'if [ -x /usr/bin/unattended-upgrade ]; then unattended_bin="/usr/bin/unattended-upgrade"; elif command -v unattended-upgrade >/dev/null 2>&1; then unattended_bin=$(command -v unattended-upgrade); fi',
              'if [ -z "$unattended_bin" ]; then echo \'UNATTENDED_UPGRADE_REQUIRED\' >&2; exit 2; fi',
              'apt_cfg_dump=$(apt-config dump Unattended-Upgrade::Allowed-Origins Unattended-Upgrade::Origins-Pattern 2>/dev/null || true)',
              `if ! printf '%s\\n' "$apt_cfg_dump" | LC_ALL=C awk ${originPolicyAwk}; then echo 'APT_SECURITY_POLICY_UNSUPPORTED' >&2; exit 2; fi`,
            ]
          : [];
      const upgradeExpr =
        request.mode === 'security_only'
          ? 'DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none "$unattended_bin" -o Unattended-Upgrade::Automatic-Reboot=false -o Unattended-Upgrade::Automatic-Reboot-WithUsers=false </dev/null'
          : `DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none ${aptGetBin} ${dpkgOpts} upgrade </dev/null`;

      const preview = `dpkg --audit && ${aptGetBin} update && ${
        request.mode === 'security_only'
          ? '/usr/bin/unattended-upgrade -o Unattended-Upgrade::Automatic-Reboot=false -o Unattended-Upgrade::Automatic-Reboot-WithUsers=false (security-only origin check)'
          : `DEBIAN_FRONTEND=noninteractive ${aptGetBin} ${dpkgOpts} upgrade`
      } && dpkg --audit && ${systemctlBin} is-active ...`;
      const command = [
        'set -euo pipefail',
        'dpkg_bin=$(command -v dpkg 2>/dev/null || echo /usr/bin/dpkg)',
        'echo "---PRE_DPKG_AUDIT---"',
        'pre_audit=$("$dpkg_bin" --audit 2>&1 || true)',
        'if [ -n "$pre_audit" ]; then echo \'DPKG_AUDIT_FAILED\' >&2; printf \'%s\\n\' "$pre_audit" >&2; exit 2; fi',
        'echo "DPKG_AUDIT=clean"',
        ...unattendedPrecheck,
        'echo "---PRE_SERVICE_HEALTH---"',
        'pre_active_svcs=""',
        'for svc in nginx apache2 mariadb mysql exim4 dovecot hestia fail2ban ssh; do',
        `  st=$(${systemctlBin} is-active "$svc" 2>/dev/null || true)`,
        '  if [ -n "$st" ]; then echo "$svc=$st"; fi',
        '  if [ "$st" = "active" ]; then pre_active_svcs="$pre_active_svcs $svc"; fi',
        'done',
        'echo "---APT_UPDATE---"',
        `${aptGetBin} update </dev/null`,
        'echo "---APT_UPGRADE---"',
        upgradeExpr,
        'echo "---POST_DPKG_AUDIT---"',
        'post_audit=$("$dpkg_bin" --audit 2>&1 || true)',
        'if [ -n "$post_audit" ]; then echo \'POST_DPKG_AUDIT_FAILED\' >&2; printf \'%s\\n\' "$post_audit" >&2; exit 3; fi',
        'echo "POST_DPKG_AUDIT=clean"',
        'echo "---SERVICE_HEALTH---"',
        'degraded_svcs=0',
        'for svc in nginx apache2 mariadb mysql exim4 dovecot hestia fail2ban ssh; do',
        `  st=$(${systemctlBin} is-active "$svc" 2>/dev/null || true)`,
        '  if [ -n "$st" ]; then echo "$svc=$st"; fi',
        '  case " $pre_active_svcs " in',
        '    *" $svc "*)',
        '      if [ "$st" != "active" ]; then',
        '        echo "DEGRADED_SERVICE=$svc:${st:-unknown}"',
        '        degraded_svcs=1',
        '      fi',
        '      ;;',
        '  esac',
        'done',
        'if [ -f /var/run/reboot-required ]; then echo \'REBOOT_REQUIRED=yes\'; echo \'---REBOOT_REQUIRED_PKGS---\'; head -n 30 -- /var/run/reboot-required.pkgs 2>/dev/null || true; else echo \'REBOOT_REQUIRED=no\'; fi',
        'if [ "$degraded_svcs" -ne 0 ]; then echo \'POST_UPGRADE_SERVICE_DEGRADED\' >&2; exit 4; fi',
      ].join('\n');

      return {
        commandLabel: `host:apt:${request.mode}`,
        command,
        preview,
        boundedBytes,
      };
    }

    case 'ultra_bulk_cleanup': {
      if (execMode === 'sudo') {
        throw new Error(
          'SUDO_LITERAL_UNSUPPORTED: ultra_bulk_cleanup requires SSH direct mode because sudoers, env_reset, and unprivileged tenant cleanup cannot safely execute in sudo mode.',
        );
      }
      let targetUser: string | undefined;
      if (request.user !== undefined) {
        const u = ARG_VALIDATORS.user.safeParse(request.user);
        if (!u.success || u.data.includes('..') || u.data.includes('/')) {
          throw new Error('Invalid HestiaCP username for bulk cleanup.');
        }
        targetUser = u.data;
      }
      if (!Array.isArray(request.actions) || request.actions.length === 0) {
        throw new Error('At least one bulk cleanup action must be specified.');
      }
      const actions: HostUltraBulkCleanupAction[] = [];
      for (const act of request.actions) {
        if (!ULTRA_BULK_CLEANUP_ACTION_SET.has(act)) {
          throw new Error(`Unsupported bulk cleanup action "${String(act)}".`);
        }
        if (!actions.includes(act)) {
          actions.push(act);
        }
      }

      const vacuumTime = request.vacuumTime ?? '7d';
      if (!VACUUM_TIMES.has(vacuumTime)) {
        throw new Error('Invalid vacuumTime (expected 1d, 3d, 7d, 14d, or 30d).');
      }
      const hstBackupsKeep = clampBoundedInt(request.hstBackupsKeep ?? 3, 1, 20, 3);
      const statBin = bin('stat', profile);
      const homeScope = targetUser ? posixQuote(`/home/${targetUser}`) : '/home/*';
      const chunks: string[] = ['set -euo pipefail', ...buildSymlinkAndPrivDropHelpers(statBin)];

      if (actions.includes('apt_clean')) {
        chunks.push('echo "---BULK_APT_CLEAN---"');
        chunks.push(`${withSudo(execMode, aptGetBin)} clean`);
      }

      if (actions.includes('apt_autoremove')) {
        chunks.push('echo "---BULK_APT_AUTOREMOVE---"');
        chunks.push(
          `DEBIAN_FRONTEND=noninteractive ${withSudo(execMode, aptGetBin)} -y autoremove </dev/null`,
        );
      }

      if (actions.includes('journal_vacuum')) {
        chunks.push('echo "---BULK_JOURNAL_VACUUM---"');
        chunks.push(`${withSudo(execMode, journalctlBin)} --vacuum-time=${vacuumTime}`);
      }

      chunks.push(
        ...buildSharedTenantHygieneChunks({
          bannerPrefix: 'BULK_',
          actions,
          targetUser,
          homeScope,
          statBin,
        }),
      );

      if (actions.includes('hst_backups_retention')) {
        chunks.push('echo "---BULK_HST_BACKUPS_RETENTION---"');
        chunks.push(
          [
            'if [ -d /root/hst_backups ] && [ ! -L /root/hst_backups ]; then',
            '  count=0',
            '  while IFS= read -r -d \'\' entry; do',
            '    [ -n "$entry" ] || continue',
            '    [ -L "$entry" ] && continue',
            '    case "$entry" in /root/hst_backups/*) ;; *) continue ;; esac',
            '    count=$((count + 1))',
            `    if [ "$count" -gt ${hstBackupsKeep} ]; then`,
            '      rm -rf -- "$entry" && echo "REMOVED_HST_BACKUP=$entry"',
            '    fi',
            '  done < <(find /root/hst_backups -maxdepth 1 -mindepth 1 -printf \'%T@\\t%p\\0\' 2>/dev/null | sort -z -rn -k1,1 | cut -z -f2-)',
            'fi',
          ].join('\n'),
        );
      }

      const command = chunks.join('\n');
      const preview = `${execMode === 'direct' ? '' : 'sudo -n '}ultra_bulk_cleanup [${actions.join(', ')}] scope=${targetUser ?? 'all-users'} vacuum=${vacuumTime} hstBackupsKeep=${hstBackupsKeep}`;

      return {
        commandLabel: `host:ultra_bulk_cleanup:${actions.join(',')}`,
        command,
        preview,
        boundedBytes,
      };
    }
  }
}
