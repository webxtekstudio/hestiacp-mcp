import { randomBytes } from 'node:crypto';
import { isIPv6 } from 'node:net';
import type { PlatformProfile } from '../../platform/profile.js';
import { ARG_VALIDATORS, isValidCanonicalIpv4, validateArgValue } from '../../security/validators.js';
import { roundToLineBucket, type LineBucket } from '../../tools/shared.js';
import type { RegisteredProbeParams } from '../types.js';
import { formatCurlResolveArg } from './command-builders.js';
import {
  formatProbePrivilegeCommand,
  posixQuote,
  registerSshProbe,
  resolveProbeBinary,
  type SshProbeBuildContext,
} from './probe-registry.js';

export const EXT_PROBE_IDS = {
  backupArchiveInspect: 'ext.backup_archive_inspect',
  webTemplateAudit: 'ext.web_template_audit',
  postgresHealth: 'ext.postgres_health',
  postfixQueue: 'ext.postfix_queue',
  diskUsageBreakdown: 'ext.disk_usage_breakdown',
  phpErrorDigest: 'ext.php_error_digest',
  wpCliInspect: 'ext.wp_cli_inspect',
  hostHygieneAudit: 'ext.host_hygiene_audit',
  httpSecurityAudit: 'ext.http_security_audit',
  mariadbSizeBreakdown: 'ext.mariadb_size_breakdown',
  phpFpmPoolConfig: 'ext.php_fpm_pool_config',
  portExposureAudit: 'ext.port_exposure_audit',
  upgradeImpactProbe: 'ext.upgrade_impact_probe',
} as const;

const NONCE_REGEX = /^[0-9a-f]{8,32}$/;
const PHP_VERSION_REGEX = /^(?:7\.4|8\.[0-6])$/;
const PHP_FPM_GREP_PATTERN = 'max_children|PHP Fatal error|WARNING:|PHP (Warning|Notice|Deprecated)';
const PHP_ERROR_GREP_PATTERN =
  'PHP (Fatal|Parse|Warning|Notice|Deprecated)|Allowed memory size|Maximum execution time|max_children|upstream timed out|upstream prematurely closed|mod_fcgid|timeout specified has expired|FastCGI: (comm with|incomplete headers)';

export const BACKUP_ARCHIVE_NAME_REGEX =
  /^[a-zA-Z0-9._-]{3,128}\.tar(?:\.(?:gz|zst|bz2|xz))?$/;

export type BackupInspectMode = 'tar' | 'restic';

export interface BackupArchiveInspectParams {
  readonly mode: BackupInspectMode;
  readonly archiveName?: string;
  readonly user?: string;
}

export interface WebTemplateAuditParams {
  readonly user?: string;
}

export interface DiskUsageBreakdownParams {
  readonly user?: string;
}

export interface PhpErrorDigestParams {
  readonly phpVersion?: string;
  readonly domain?: string;
  readonly linesBucket: LineBucket;
  readonly nonce: string;
}

export interface WpCliInspectParams {
  readonly user: string;
  readonly domain: string;
  readonly includePlugins: boolean;
  readonly nonce: string;
}

export interface HostHygieneAuditParams {
  readonly user?: string;
  readonly minLogSizeMb: number;
  readonly nonce: string;
}

export interface HttpSecurityAuditParams {
  readonly domain: string;
  readonly resolveIp: string;
  readonly nonce: string;
}

export interface MariadbSizeBreakdownParams {
  readonly nonce: string;
}

export interface PhpFpmPoolConfigParams {
  readonly nonce: string;
}

export interface PortExposureAuditParams {
  readonly nonce: string;
}

export interface UpgradeImpactProbeParams {
  readonly nonce: string;
}

/**
 * Validates a backup archive filename strictly against traversal, slashes, and flag prefixes.
 */
export function validateBackupArchiveName(
  raw: unknown,
): { readonly ok: true; readonly value: string } | { readonly ok: false; readonly error: string } {
  if (typeof raw !== 'string') {
    return { ok: false, error: 'archiveName must be a string.' };
  }
  if (raw.includes('..') || raw.includes('/') || raw.includes('\\') || raw.startsWith('-')) {
    return {
      ok: false,
      error: 'archiveName must not contain path traversal, directory separators, or leading "-".',
    };
  }
  if (!BACKUP_ARCHIVE_NAME_REGEX.test(raw)) {
    return {
      ok: false,
      error:
        'archiveName must match ^[a-zA-Z0-9._-]{3,128}\\.tar(?:\\.(?:gz|zst|bz2|xz))?$.',
    };
  }
  return { ok: true, value: raw };
}

function unprivOrSudo(context: SshProbeBuildContext, cmd: string): string {
  if (context.execMode !== 'sudo') {
    return cmd;
  }
  return `(${formatProbePrivilegeCommand('sudo', cmd)} 2>/dev/null || ${cmd} 2>/dev/null || true)`;
}

function parseBackupArchiveInspectParams(
  raw: RegisteredProbeParams,
): BackupArchiveInspectParams {
  const mode = raw['mode'];
  if (mode !== 'tar' && mode !== 'restic') {
    throw new Error('mode must be "tar" or "restic".');
  }

  let user: string | undefined;
  if (raw['user'] !== undefined) {
    const userCheck = ARG_VALIDATORS.user.safeParse(raw['user']);
    if (!userCheck.success) {
      throw new Error(userCheck.error.issues[0]?.message ?? 'Invalid HestiaCP username.');
    }
    user = userCheck.data;
  }

  if (mode === 'tar') {
    const archiveCheck = validateBackupArchiveName(raw['archiveName']);
    if (!archiveCheck.ok) {
      throw new Error(archiveCheck.error);
    }
    return {
      mode,
      archiveName: archiveCheck.value,
      ...(user ? { user } : {}),
    };
  }

  return {
    mode,
    ...(user ? { user } : {}),
  };
}

function buildBackupArchiveInspectCommand(
  params: BackupArchiveInspectParams,
  profile: PlatformProfile,
  context: SshProbeBuildContext,
): string {
  if (params.mode === 'tar') {
    const archiveName = params.archiveName ?? '';
    const archivePath = `/backup/${archiveName}`;
    const quotedPath = posixQuote(archivePath);
    const statBin = resolveProbeBinary(profile, 'stat');
    const tarBin = resolveProbeBinary(profile, 'tar');
    const headBin = resolveProbeBinary(profile, 'head');

    const statCmd = formatProbePrivilegeCommand(
      context.execMode,
      `${statBin} -c '%s|%Y|%a|%U:%G' -- ${quotedPath}`,
    );
    const tarCmd = formatProbePrivilegeCommand(context.execMode, `${tarBin} -tf ${quotedPath}`);

    return [
      "echo '---ARCHIVE_META---'",
      `if meta=$(${statCmd} 2>/dev/null); then echo 'EXISTS=1'; printf '%s\\n' "$meta"; echo '---TAR_ENTRIES---'; ${tarCmd} | ${headBin} -n 200; else echo 'EXISTS=0'; fi`,
    ].join('; ');
  }

  const binDir = context.binDir.replace(/\/+$/, '') || '/usr/local/hestia/bin';
  const resticBin = `${binDir}/v-restic-manager`;
  const resticArgs = params.user ? `--status ${posixQuote(params.user)}` : '--status';
  const resticCmd = formatProbePrivilegeCommand(
    context.execMode,
    `${posixQuote(resticBin)} ${resticArgs}`,
  );

  return [
    "echo '---RESTIC_STATUS---'",
    `if [ -x ${posixQuote(resticBin)} ]; then echo 'RESTIC_INSTALLED=1'; (${resticCmd} 2>&1 || true); else echo 'RESTIC_INSTALLED=0'; fi`,
  ].join('; ');
}

function parseWebTemplateAuditParams(raw: RegisteredProbeParams): WebTemplateAuditParams {
  if (raw['user'] === undefined) {
    return {};
  }
  const parsed = ARG_VALIDATORS.user.safeParse(raw['user']);
  if (!parsed.success) {
    throw new Error(parsed.error.issues[0]?.message ?? 'Invalid HestiaCP username.');
  }
  return { user: parsed.data };
}

function buildWebTemplateAuditCommand(
  params: WebTemplateAuditParams,
  profile: PlatformProfile,
  context: SshProbeBuildContext,
): string {
  const headBin = resolveProbeBinary(profile, 'head');
  const confRoot = params.user ? posixQuote(`/home/${params.user}/conf/web`) : '/home/*/conf/web';

  // Metadata-only directory listing; never reads vhost configuration file contents.
  const findConfCmd = `find ${confRoot} -maxdepth 2 -type f \\( -name 'nginx.*' -o -name 'apache2.*' -o -name 'snginx.*' \\)`;
  const findTemplatesCmd =
    "find /usr/local/hestia/data/templates/web -maxdepth 3 -type f \\( -name '*.tpl' -o -name '*.stpl' \\)";

  return [
    "echo '---CONF_FILES---'",
    `${unprivOrSudo(context, findConfCmd)} | ${headBin} -n 500 || true`,
    "echo '---WEB_TEMPLATES---'",
    `${unprivOrSudo(context, findTemplatesCmd)} | ${headBin} -n 500 || true`,
  ].join('; ');
}

function buildPostgresQueryExpr(
  execMode: SshProbeBuildContext['execMode'],
  psqlDefaultBin: string,
  sql: string,
): string {
  const quotedSql = posixQuote(sql);
  if (execMode === 'sudo') {
    return `(sudo -n -u postgres "$PSQL_BIN" -X -A -t -F '|' -c ${quotedSql} 2>/dev/null || true)`;
  }
  const inner = `${psqlDefaultBin} -X -A -t -F '|' -c ${quotedSql}`;
  return `(su -s /bin/sh postgres -c ${posixQuote(inner)} 2>/dev/null || "$PSQL_BIN" -X -A -t -F '|' -c ${quotedSql} 2>/dev/null || true)`;
}

function buildPostgresHealthCommand(
  _params: RegisteredProbeParams,
  profile: PlatformProfile,
  context: SshProbeBuildContext,
): string {
  const pgIsReadyBin = resolveProbeBinary(profile, 'pg_isready');
  const psqlBin = resolveProbeBinary(profile, 'psql');

  const metricsSql = [
    'SELECT',
    "current_setting('max_connections'),",
    "(SELECT count(*) FROM pg_stat_activity WHERE state = 'active'),",
    '(SELECT count(*) FROM pg_stat_activity),',
    'coalesce(sum(blks_hit), 0),',
    'coalesce(sum(blks_read), 0),',
    'CASE WHEN coalesce(sum(blks_hit) + sum(blks_read), 0) = 0 THEN 100.0',
    'ELSE round((sum(blks_hit)::numeric / (sum(blks_hit) + sum(blks_read))) * 100, 2) END',
    'FROM pg_stat_database;',
  ].join(' ');

  const databasesSql =
    'SELECT datname, pg_database_size(datname) FROM pg_database WHERE NOT datistemplate ORDER BY pg_database_size(datname) DESC LIMIT 50;';

  const versionExpr = buildPostgresQueryExpr(context.execMode, psqlBin, 'SELECT version();');
  const metricsExpr = buildPostgresQueryExpr(context.execMode, psqlBin, metricsSql);
  const databasesExpr = buildPostgresQueryExpr(context.execMode, psqlBin, databasesSql);

  return [
    'PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"',
    `PG_READY_BIN=$(command -v pg_isready 2>/dev/null || { [ -x ${posixQuote(pgIsReadyBin)} ] && printf '%s' ${posixQuote(pgIsReadyBin)}; } || true)`,
    `PSQL_BIN=$(command -v psql 2>/dev/null || { [ -x ${posixQuote(psqlBin)} ] && printf '%s' ${posixQuote(psqlBin)}; } || true)`,
    'if [ -z "$PG_READY_BIN" ] && [ -z "$PSQL_BIN" ]; then echo \'POSTGRES_STATUS=not_installed\'; else echo \'POSTGRES_STATUS=installed\'; echo \'---PG_ISREADY---\'; if [ -n "$PG_READY_BIN" ]; then ("$PG_READY_BIN" 2>&1 || true); else echo \'PG_ISREADY_ABSENT\'; fi; if [ -n "$PSQL_BIN" ]; then echo \'---PG_VERSION---\'; ' +
      `${versionExpr}; echo '---PG_METRICS---'; ${metricsExpr}; echo '---PG_DATABASES---'; ${databasesExpr}; fi; fi`,
  ].join('; ');
}

function buildPostfixQueueCommand(
  _params: RegisteredProbeParams,
  profile: PlatformProfile,
  context: SshProbeBuildContext,
): string {
  const postqueueBin = resolveProbeBinary(profile, 'postqueue');
  const tailBin = resolveProbeBinary(profile, 'tail');
  const pqExpr =
    context.execMode === 'sudo'
      ? `(${formatProbePrivilegeCommand('sudo', `${postqueueBin} -p`)} 2>/dev/null || ${postqueueBin} -p)`
      : `${postqueueBin} -p`;
  return `${pqExpr} | ${tailBin} -n 60`;
}

function parseDiskUsageBreakdownParams(raw: RegisteredProbeParams): DiskUsageBreakdownParams {
  if (raw['user'] === undefined) {
    return {};
  }
  const parsed = ARG_VALIDATORS.user.safeParse(raw['user']);
  if (!parsed.success) {
    throw new Error(parsed.error.issues[0]?.message ?? 'Invalid HestiaCP username.');
  }
  return { user: parsed.data };
}

function buildDiskUsageBreakdownCommand(
  params: DiskUsageBreakdownParams,
  profile: PlatformProfile,
): string {
  const dfBin = resolveProbeBinary(profile, 'df');
  const duBin = resolveProbeBinary(profile, 'du');
  const grepBin = resolveProbeBinary(profile, 'grep');
  const statBin = resolveProbeBinary(profile, 'stat');
  const sortBin = resolveProbeBinary(profile, 'sort');
  const headBin = resolveProbeBinary(profile, 'head');
  const timeoutBin = resolveProbeBinary(profile, 'timeout');

  const stagingBlock = params.user
    ? `if [ -d ${posixQuote(`/home/${params.user}/backup`)} ] && [ ! -L ${posixQuote(`/home/${params.user}/backup`)} ]; then (${timeoutBin} 5 ${duBin} -x -sm -- ${posixQuote(`/home/${params.user}/backup`)} 2>/dev/null || true); fi`
    : `for d in /home/*/backup; do [ -d "$d" ] && [ ! -L "$d" ] || continue; (${timeoutBin} 5 ${duBin} -x -sm -- "$d" 2>/dev/null || true); done | ${headBin} -n 100`;

  return [
    "echo '---ROOT_FS---'",
    `(${timeoutBin} 5 ${dfBin} -lPm / 2>/dev/null || true)`,
    "echo '---SYSTEM_DIRS---'",
    `for d in /backup /var/log /var/lib/mysql /var/lib/postgresql; do if [ -d "$d" ] && [ ! -L "$d" ]; then (${timeoutBin} 5 ${duBin} -x -sm -- "$d" 2>/dev/null || true); fi; done`,
    "echo '---USER_BACKUP_STAGING---'",
    stagingBlock,
    "echo '---TOP_BACKUP_ARCHIVES---'",
    `(find /backup -maxdepth 1 -type f -name '*.tar*' -exec ${statBin} -c '%s|%n' {} + 2>/dev/null | ${sortBin} -t'|' -k1 -nr | ${headBin} -n 20 || true)`,
    "echo '---MOUNTS---'",
    `(${timeoutBin} 5 ${dfBin} -lPT -m -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null | ${headBin} -n 100 || true)`,
    "echo '---INODES---'",
    `(${timeoutBin} 5 ${dfBin} -lPTi -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null | ${headBin} -n 100 || true)`,
    "echo '---LVM---'",
    `if command -v lvs >/dev/null 2>&1; then ${timeoutBin} 5 lvs --noheadings --units m -o vg_name,lv_name,lv_size 2>/dev/null | ` +
      `${headBin} -n 20 || true; else echo 'LVM_UNAVAILABLE'; fi`,
    "echo '---SMART---'",
    `if command -v smartctl >/dev/null 2>&1; then for dev in /dev/sd[a-z] /dev/nvme[0-9]n[0-9] /dev/vd[a-z]; do [ -e "$dev" ] || continue; h=$(${timeoutBin} 5 smartctl -H "$dev" 2>/dev/null | ${grepBin} -iE '(overall-health self-assessment test result|SMART Health Status):' | ${headBin} -n 1 || true); [ -n "$h" ] && echo "$dev|$h" || echo "$dev|unavailable"; done; else echo 'SMARTCTL_UNAVAILABLE'; fi`,
    "echo '---DELETED_OPEN_FILES---'",
    `if command -v lsof >/dev/null 2>&1; then ${timeoutBin} 5 lsof +L1 -nPb -w 2>/dev/null | ${headBin} -n 20 || true; else ${timeoutBin} 5 find /proc/[0-9]*/fd -lname '* (deleted)' 2>/dev/null | ${headBin} -n 20 || true; fi`,
  ].join('; ');
}

function parsePhpErrorDigestParams(raw: RegisteredProbeParams): PhpErrorDigestParams {
  let phpVersion: string | undefined;
  if (raw['phpVersion'] !== undefined) {
    if (typeof raw['phpVersion'] !== 'string' || !PHP_VERSION_REGEX.test(raw['phpVersion'])) {
      throw new Error('phpVersion must match ^(?:7\\.4|8\\.[0-6])$.');
    }
    phpVersion = raw['phpVersion'];
  }

  let domain: string | undefined;
  if (raw['domain'] !== undefined) {
    const domCheck = validateArgValue('domain', raw['domain']);
    if (!domCheck.ok || domCheck.value.startsWith('*.')) {
      throw new Error(domCheck.ok ? 'Wildcard domains are not allowed.' : domCheck.error);
    }
    domain = domCheck.value;
  }

  const rawLines = raw['lines'];
  const linesBucket = roundToLineBucket(
    typeof rawLines === 'number' && Number.isFinite(rawLines) ? rawLines : 200,
  );

  const rawNonce = raw['nonce'];
  const nonce =
    typeof rawNonce === 'string' && NONCE_REGEX.test(rawNonce)
      ? rawNonce
      : randomBytes(6).toString('hex');

  return {
    ...(phpVersion ? { phpVersion } : {}),
    ...(domain ? { domain } : {}),
    linesBucket,
    nonce,
  };
}

function buildPhpErrorDigestCommand(
  params: PhpErrorDigestParams,
  profile: PlatformProfile,
  context: SshProbeBuildContext,
): string {
  const tailBin = resolveProbeBinary(profile, 'tail');
  const grepBin = resolveProbeBinary(profile, 'grep');
  const headBin = resolveProbeBinary(profile, 'head');
  const statBin = resolveProbeBinary(profile, 'stat');
  const sortBin = resolveProbeBinary(profile, 'sort');

  const versions = params.phpVersion
    ? [params.phpVersion]
    : profile.phpVersions.filter((v) => PHP_VERSION_REGEX.test(v));
  const targetVersions = versions.length > 0 ? versions : ['8.2', '8.3', '8.4'];

  const quotedNonce = posixQuote(params.nonce);
  const quotedFpmPattern = posixQuote(PHP_FPM_GREP_PATTERN);
  const phpFpmBlocks = targetVersions.map((ver) => {
    const logPath = `/var/log/php${ver}-fpm.log`;
    const tailCmd = `${tailBin} -n ${params.linesBucket} -- ${posixQuote(logPath)}`;
    const readExpr = unprivOrSudo(context, tailCmd);
    return `if [ -e ${posixQuote(logPath)} ] && [ ! -L ${posixQuote(logPath)} ]; then printf '__PHP_VER__:%s=%s\\n' ${quotedNonce} ${posixQuote(ver)}; (${readExpr} | ${grepBin} -E -i ${quotedFpmPattern} | ${headBin} -n 100 | ${headBin} -c 8192 || true); fi`;
  });

  const quotedPattern = posixQuote(PHP_ERROR_GREP_PATTERN);
  let domainBlock: string;
  if (params.domain) {
    const apachePath = `/var/log/apache2/domains/${params.domain}.error.log`;
    const nginxPath = `/var/log/nginx/domains/${params.domain}.error.log`;
    const readFileExpr = (pathVal: string) =>
      `if [ ! -L ${posixQuote(pathVal)} ] && [ -r ${posixQuote(pathVal)} ]; then printf '__DOMAIN_LOG__:%s=%s\\n' ${quotedNonce} ${posixQuote(params.domain!)}; (${tailBin} -n ${params.linesBucket} -- ${posixQuote(pathVal)} 2>/dev/null | ${grepBin} -E -i ${quotedPattern} | ${headBin} -n 100 | ${headBin} -c 16384 || true); elif [ -e ${posixQuote(pathVal)} ]; then unreadable=$((unreadable+1)); fi`;
    domainBlock = `unreadable=0; ${readFileExpr(apachePath)}; ${readFileExpr(nginxPath)}; printf 'UNREADABLE_DOMAIN_LOGS:%s=%d\\n' ${quotedNonce} "$unreadable"`;
  } else {
    domainBlock = [
      'unreadable=0',
      `recent_logs=$(for f in /var/log/apache2/domains/*.error.log /var/log/nginx/domains/*.error.log; do [ -e "$f" ] && [ ! -L "$f" ] || continue; ${statBin} -c '%Y|%n' -- "$f" 2>/dev/null || true; done | ${sortBin} -t'|' -k1 -nr | ${headBin} -n 15 | cut -d'|' -f2-)`,
      'set -f',
      'IFS=\'\n\'',
      `for f in $recent_logs; do [ -n "$f" ] || continue; if [ ! -L "$f" ] && [ -r "$f" ]; then b=$(basename "$f" .error.log); printf '__DOMAIN_LOG__:%s=%s\\n' ${quotedNonce} "$b"; ` +
        `(${tailBin} -n ${params.linesBucket} -- "$f" 2>/dev/null | ${grepBin} -E -i ${quotedPattern} | ${headBin} -n 60 | ${headBin} -c 4096 || true); else unreadable=$((unreadable+1)); fi; done`,
      'unset IFS',
      'set +f',
      `printf 'UNREADABLE_DOMAIN_LOGS:%s=%d\\n' ${quotedNonce} "$unreadable"`,
    ].join('; ');
  }

  return [
    `echo ${posixQuote(`---PHP_FPM_LOGS:${params.nonce}---`)}`,
    ...phpFpmBlocks,
    `echo ${posixQuote(`---DOMAIN_ERROR_LOGS:${params.nonce}---`)}`,
    domainBlock,
  ].join('; ');
}

function parseWpCliInspectParams(raw: RegisteredProbeParams): WpCliInspectParams {
  const userCheck = ARG_VALIDATORS.user.safeParse(raw['user']);
  if (!userCheck.success || userCheck.data.includes('..') || userCheck.data.includes('/')) {
    throw new Error('Invalid HestiaCP username.');
  }
  const domainCheck = validateArgValue('domain', raw['domain']);
  if (
    !domainCheck.ok ||
    domainCheck.value.includes('*') ||
    domainCheck.value.includes('..') ||
    domainCheck.value.includes('/')
  ) {
    throw new Error(domainCheck.ok ? 'Wildcard or path-like domains are not allowed.' : domainCheck.error);
  }
  const includePlugins = raw['includePlugins'] !== false;
  const rawNonce = raw['nonce'];
  const nonce =
    typeof rawNonce === 'string' && NONCE_REGEX.test(rawNonce)
      ? rawNonce
      : randomBytes(6).toString('hex');

  return {
    user: userCheck.data,
    domain: domainCheck.value,
    includePlugins,
    nonce,
  };
}

function buildWpCliInspectCommand(
  params: WpCliInspectParams,
  profile: PlatformProfile,
  context: SshProbeBuildContext,
): string {
  const statBin = resolveProbeBinary(profile, 'stat');
  const grepBin = resolveProbeBinary(profile, 'grep');
  const headBin = resolveProbeBinary(profile, 'head');
  const sortBin = resolveProbeBinary(profile, 'sort');
  const findBin = 'find';

  const docroot = `/home/${params.user}/web/${params.domain}/public_html`;
  const confDir = `/home/${params.user}/conf/web/${params.domain}`;
  const qUser = posixQuote(params.user);
  const qDocroot = posixQuote(docroot);
  const qWpCfg = posixQuote(`${docroot}/wp-config.php`);
  const qWpVer = posixQuote(`${docroot}/wp-includes/version.php`);
  const qSslXml = posixQuote(`${confDir}/nginx.ssl.conf_xmlrpc`);
  const qPlainXml = posixQuote(`${confDir}/nginx.conf_xmlrpc`);
  const qNonce = posixQuote(params.nonce);

  const ancestorChecks = [
    posixQuote('/home'),
    posixQuote(`/home/${params.user}`),
    posixQuote(`/home/${params.user}/web`),
    posixQuote(`/home/${params.user}/web/${params.domain}`),
    qDocroot,
  ]
    .map((p) => `[ -L ${p} ]`)
    .join(' || ');

  const wpCliChecks =
    context.execMode === 'direct'
      ? [
          `wp_user=${qUser}`,
          'wp_uid=$(id -u "$wp_user" 2>/dev/null || true)',
          'cur_uid=$(id -u 2>/dev/null || true)',
          'wp_runuser=$(command -v runuser 2>/dev/null || true)',
          'if [ -z "$wp_runuser" ] && [ -x /sbin/runuser ]; then wp_runuser=/sbin/runuser; fi',
          'if [ -z "$wp_runuser" ] && [ -x /usr/sbin/runuser ]; then wp_runuser=/usr/sbin/runuser; fi',
          'wp_su=$(command -v su 2>/dev/null || true)',
          'if [ -z "$wp_su" ] && [ -x /bin/su ]; then wp_su=/bin/su; fi',
          'if [ -z "$wp_su" ] && [ -x /usr/bin/su ]; then wp_su=/usr/bin/su; fi',
          'case "$wp_bin" in /*) ;; *) wp_bin=\'\' ;; esac',
          'case "$wp_bin" in *[!a-zA-Z0-9._+/=-]*) wp_bin=\'\' ;; esac',
          'wp_can_drop=no',
          'if [ -n "$wp_bin" ] && [ -n "$wp_uid" ] && [ "$wp_uid" -gt 0 ] 2>/dev/null; then ' +
            'if [ -n "$cur_uid" ] && [ "$cur_uid" -eq "$wp_uid" ] 2>/dev/null; then wp_can_drop=self; ' +
            'elif [ -n "$cur_uid" ] && [ "$cur_uid" -eq 0 ] 2>/dev/null && [ -n "$wp_runuser" ]; then wp_can_drop=runuser; ' +
            'elif [ -n "$cur_uid" ] && [ "$cur_uid" -eq 0 ] 2>/dev/null && [ -n "$wp_su" ]; then wp_can_drop=su; ' +
            'fi; fi',
          'run_wp_safe() { ' +
            'case "$wp_can_drop" in ' +
            'self) "$wp_bin" --path="$docroot" --skip-plugins --skip-themes "$@" ;; ' +
            'runuser) "$wp_runuser" -u "$wp_user" -- "$wp_bin" --path="$docroot" --skip-plugins --skip-themes "$@" ;; ' +
            'su) "$wp_su" -s /bin/sh "$wp_user" -c "\'$wp_bin\' --path=\'$docroot\' --skip-plugins --skip-themes $*" ;; ' +
            '*) return 1 ;; ' +
            'esac; }',
          'if [ -z "$wp_bin" ]; then echo "WP_CLI_MODE=wp-cli-absent"',
          'elif [ "$wp_can_drop" = "no" ]; then echo "WP_CLI_MODE=sudo-metadata-only"',
          'else echo "WP_CLI_MODE=direct-wp-cli"',
          'echo "CORE_VER=$(run_wp_safe core version 2>/dev/null | head -n 1 || true)"',
          'echo "SITEURL=$(run_wp_safe option get siteurl 2>/dev/null | head -n 1 || true)"',
          'echo "HOMEURL=$(run_wp_safe option get home 2>/dev/null | head -n 1 || true)"',
          'echo "WHL_PAGE=$(run_wp_safe option get whl_page 2>/dev/null | head -n 1 || true)"',
          ...(params.includePlugins
            ? [
                `printf '%s\\n' "---WP_PLUGINS:${params.nonce}---"`,
                'run_wp_safe plugin list --format=json --fields=name,status,update,version 2>/dev/null | ' +
                  `${headBin} -c 32768 || echo "[]"`,
              ]
            : []),
          'fi',
        ].join('; ')
      : 'if [ -n "$wp_bin" ]; then echo "WP_CLI_MODE=sudo-metadata-only"; else echo "WP_CLI_MODE=wp-cli-absent"; fi';

  return [
    'set -f',
    `docroot=${qDocroot}`,
    `printf '%s\\n' "---WP_INSPECT:${params.nonce}---"`,
    `if ${ancestorChecks} || [ ! -d "$docroot" ]; then echo "DOCROOT_OK=no"; printf '%s\\n' "---WP_INSPECT_END:${params.nonce}---"; exit 0; fi`,
    'echo "DOCROOT_OK=yes"',
    `if [ -e ${qWpCfg} ] && [ ! -L ${qWpCfg} ]; then echo "WP_DETECTED=yes"; echo "WP_CFG_STAT=$(${statBin} -c '%a|%U:%G' -- ${qWpCfg} 2>/dev/null || echo 'unknown|unknown')"; else echo "WP_DETECTED=no"; fi`,
    `if [ -r ${qWpVer} ] && [ ! -L ${qWpVer} ]; then echo "WP_VER_FILE=$(${grepBin} -E "^\\$wp_version\\s*=" ${qWpVer} 2>/dev/null | ${headBin} -n 1 | cut -d"'" -f2 || true)"; fi`,
    `if [ -e ${qSslXml} ] && [ ! -L ${qSslXml} ]; then echo "XMLRPC_SSL_CONF=yes"; else echo "XMLRPC_SSL_CONF=no"; fi`,
    `if [ -e ${qPlainXml} ] && [ ! -L ${qPlainXml} ]; then echo "XMLRPC_PLAIN_CONF=yes"; else echo "XMLRPC_PLAIN_CONF=no"; fi`,
    'wp_bin=$(command -v wp 2>/dev/null || true)',
    'if [ -z "$wp_bin" ] && [ -x /usr/local/bin/wp ]; then wp_bin=/usr/local/bin/wp; fi',
    'echo "WP_CLI_BIN=${wp_bin:-none}"',
    wpCliChecks,
    `printf '%s\\n' "---WP_EXPOSED:${params.nonce}---"`,
    `${findBin} "$docroot" -maxdepth 3 -type f \\( -name "*.sql" -o -name "*.tar.gz" -o -name "*.zip" -o -name "wp-config.php.bak*" -o -name "*.old" \\) 2>/dev/null | ${headBin} -n 25 || true`,
    `printf '%s\\n' "---WP_PLUGIN_DIRS:${params.nonce}---"`,
    `${findBin} "$docroot/wp-content/plugins" -maxdepth 1 -mindepth 1 -type d -printf '%f\\n' 2>/dev/null | ${sortBin} | ${headBin} -n 60 || true`,
    `printf 'WP_INSPECT_NONCE=%s\\n' ${qNonce}`,
    'set +f',
  ].join('; ');
}

function parseHostHygieneAuditParams(raw: RegisteredProbeParams): HostHygieneAuditParams {
  let user: string | undefined;
  if (raw['user'] !== undefined) {
    const userCheck = ARG_VALIDATORS.user.safeParse(raw['user']);
    if (!userCheck.success || userCheck.data.includes('..') || userCheck.data.includes('/')) {
      throw new Error(userCheck.success ? 'Invalid HestiaCP username.' : (userCheck.error.issues[0]?.message ?? 'Invalid HestiaCP username.'));
    }
    user = userCheck.data;
  }

  const rawMin = raw['minLogSizeMb'];
  let minLogSizeMb = 100;
  if (rawMin !== undefined) {
    if (typeof rawMin !== 'number' || !Number.isInteger(rawMin) || rawMin < 10 || rawMin > 10240) {
      throw new Error('minLogSizeMb must be an integer between 10 and 10240.');
    }
    minLogSizeMb = rawMin;
  }

  const nonce = raw['nonce'];
  if (typeof nonce !== 'string' || !NONCE_REGEX.test(nonce)) {
    throw new Error('nonce must be 8-32 lowercase hex characters.');
  }

  return { user, minLogSizeMb, nonce };
}

function buildHostHygieneAuditCommand(
  params: HostHygieneAuditParams,
  profile: PlatformProfile,
  context: SshProbeBuildContext,
): string {
  const headBin = resolveProbeBinary(profile, 'head');
  const sortBin = resolveProbeBinary(profile, 'sort');
  const statBin = resolveProbeBinary(profile, 'stat');
  const duBin = resolveProbeBinary(profile, 'du');
  const psBin = resolveProbeBinary(profile, 'ps');
  const timeoutBin = resolveProbeBinary(profile, 'timeout');
  const findBin = 'find';

  const homeScope = params.user ? posixQuote(`/home/${params.user}`) : '/home/*';
  const qNonce = posixQuote(params.nonce);

  return [
    `printf '%s\\n' "---HYGIENE_META:${params.nonce}---"`,
    `echo "EXEC_MODE=${context.execMode}"`,
    `printf '%s\\n' "---HYGIENE_ZOMBIES:${params.nonce}---"`,
    `(${psBin} -eo pid=,ppid=,stat=,user=,comm= 2>/dev/null | awk '$3 ~ /Z/' | ${headBin} -n 50 || true)`,
    `printf '%s\\n' "---HYGIENE_BACKUP_TMP:${params.nonce}---"`,
    `(for d in ${!params.user ? '/backup ' : ''}${homeScope}/backup; do [ -d "$d" ] && [ ! -L "$d" ] || continue; ${findBin} "$d" -maxdepth 1 -mindepth 1 \\( -type d -name 'tmp.*' -o -type f -name '*.log' -mtime +1 \\) -exec ${statBin} -c '%s|%Y|%y|%n' {} + 2>/dev/null || true; done) | ${headBin} -n 100 || true`,
    `printf '%s\\n' "---HYGIENE_SSL_TMP:${params.nonce}---"`,
    `(for d in ${homeScope}/web/*/private; do [ -d "$d" ] && [ ! -L "$d" ] || continue; ${findBin} "$d" -maxdepth 1 -mindepth 1 -type d -name 'tmp.*' -exec ${statBin} -c '%s|%Y|%y|%n' {} + 2>/dev/null || true; done) | ${headBin} -n 100 || true`,
    `printf '%s\\n' "---HYGIENE_WEB_DIRS:${params.nonce}---"`,
    `(for d in ${homeScope}/web/*; do [ -d "$d" ] && [ ! -L "$d" ] || continue; echo "$d"; done | ${sortBin} | ${headBin} -n 200 || true)`,
    `printf '%s\\n' "---HYGIENE_CONF_DIRS:${params.nonce}---"`,
    `(for d in ${homeScope}/conf/web/*; do [ -d "$d" ] && [ ! -L "$d" ] || continue; echo "$d"; done | ${sortBin} | ${headBin} -n 200 || true)`,
    `printf '%s\\n' "---HYGIENE_PHP_SESSIONS:${params.nonce}---"`,
    `(${!params.user ? `if [ -d /var/lib/php/sessions ] && [ ! -L /var/lib/php/sessions ]; then echo "SYS_TOTAL=$(${findBin} /var/lib/php/sessions -maxdepth 1 -type f -name 'sess_*' 2>/dev/null | wc -l)"; echo "SYS_STALE=$(${findBin} /var/lib/php/sessions -maxdepth 1 -type f -name 'sess_*' -mmin +1440 2>/dev/null | wc -l)"; fi; ` : ''}user_stale=0; for td in ${homeScope}/tmp; do [ -d "$td" ] && [ ! -L "$td" ] || continue; c=$(${findBin} "$td" -maxdepth 1 -type f -name 'sess_*' -mmin +1440 2>/dev/null | wc -l || echo 0); user_stale=$((user_stale+c)); done; echo "USER_STALE=$user_stale")`,
    `printf '%s\\n' "---HYGIENE_LARGE_LOGS:${params.nonce}---"`,
    `(${timeoutBin} 5 ${findBin} /var/log ${homeScope}/web/*/logs -type f -size +${params.minLogSizeMb}M -exec ${statBin} -c '%s|%n' {} + 2>/dev/null | ${sortBin} -t'|' -k1 -nr | ${headBin} -n 50 || true)`,
    `printf '%s\\n' "---HYGIENE_EMPTY_WP_DEBUG:${params.nonce}---"`,
    `(for f in ${homeScope}/web/*/public_html/wp-content/debug.log; do [ -f "$f" ] && [ ! -L "$f" ] && [ ! -s "$f" ] || continue; echo "$f"; done | ${headBin} -n 50 || true)`,
    `printf '%s\\n' "---HYGIENE_PUBLIC_LOGS:${params.nonce}---"`,
    `(${timeoutBin} 5 ${findBin} ${homeScope}/web/*/public_html -maxdepth 3 -type f -name '*.log' -perm -0004 -exec ${statBin} -c '%a|%s|%n' {} + 2>/dev/null | ${headBin} -n 50 || true)`,
    `printf '%s\\n' "---HYGIENE_APT_AND_HST:${params.nonce}---"`,
    `(apt_mb=0; if [ -d /var/cache/apt/archives ] && [ ! -L /var/cache/apt/archives ]; then apt_mb=$(${duBin} -sm /var/cache/apt/archives 2>/dev/null | cut -f1 || echo 0); fi; echo "APT_CACHE_MB=${'${apt_mb:-0}'}"; hst_cnt=0; if [ -d /root/hst_backups ] && [ ! -L /root/hst_backups ]; then hst_cnt=$(${findBin} /root/hst_backups -maxdepth 1 -mindepth 1 2>/dev/null | wc -l || echo 0); fi; echo "HST_BACKUP_COUNT=${'${hst_cnt:-0}'}")`,
    `printf 'HYGIENE_AUDIT_NONCE=%s\\n' ${qNonce}`,
  ].join('; ');
}

function parseHttpSecurityAuditParams(raw: RegisteredProbeParams): HttpSecurityAuditParams {
  const domainCheck = validateArgValue('domain', raw['domain']);
  if (!domainCheck.ok || domainCheck.value.startsWith('*.') || domainCheck.value.includes('/') || domainCheck.value.includes('..')) {
    throw new Error(domainCheck.ok ? 'Wildcard or path-like domains are not allowed.' : domainCheck.error);
  }
  const resolveIp = raw['resolveIp'];
  if (typeof resolveIp !== 'string' || (!isValidCanonicalIpv4(resolveIp) && !(isIPv6(resolveIp) && !resolveIp.includes('%')))) {
    throw new Error('resolveIp must be a valid canonical IPv4 or IPv6 address.');
  }
  const nonce = raw['nonce'];
  if (typeof nonce !== 'string' || !NONCE_REGEX.test(nonce)) {
    throw new Error('nonce must be 8-32 lowercase hex characters.');
  }
  return { domain: domainCheck.value, resolveIp, nonce };
}

function buildHttpSecurityAuditCommand(
  params: HttpSecurityAuditParams,
  profile: PlatformProfile,
): string {
  const curlBin = 'curl';
  const headBin = resolveProbeBinary(profile, 'head');
  const qDomain = posixQuote(params.domain);
  const qResolveHttps = posixQuote(formatCurlResolveArg(params.domain, params.resolveIp, 443));
  const qResolveHttp = posixQuote(formatCurlResolveArg(params.domain, params.resolveIp, 80));
  const qHttpsUrl = posixQuote(`https://${params.domain}/`);
  const qXmlrpcUrl = posixQuote(`https://${params.domain}/xmlrpc.php`);
  const qHttpUrl = posixQuote(`http://${params.domain}/`);
  const qNonce = posixQuote(params.nonce);

  return [
    'set -f',
    `printf '%s\\n' "---HTTP_SEC_HTTPS:${params.nonce}---"`,
    `(${curlBin} -sS -D - -o /dev/null -k --max-time 6 --max-redirs 0 --resolve ${qResolveHttps} -w '__CURL_META__%{http_code}|%{ssl_verify_result}\\n' ${qHttpsUrl} 2>&1 || true) | ${headBin} -n 60`,
    `printf '%s\\n' "---HTTP_SEC_XMLRPC:${params.nonce}---"`,
    `(${curlBin} -sS -o /dev/null -k --max-time 5 --max-redirs 0 --resolve ${qResolveHttps} -w '__XMLRPC_CODE__%{http_code}\\n' ${qXmlrpcUrl} 2>&1 || true) | ${headBin} -n 10`,
    `printf '%s\\n' "---HTTP_SEC_HTTP_REDIR:${params.nonce}---"`,
    `(${curlBin} -sS -D - -o /dev/null --max-time 5 --max-redirs 0 --resolve ${qResolveHttp} -w '__HTTP_CODE__%{http_code}\\n' ${qHttpUrl} 2>&1 || true) | ${headBin} -n 30`,
    `echo "TARGET_DOMAIN=${qDomain}"`,
    `printf 'HTTP_SEC_NONCE=%s\\n' ${qNonce}`,
    'set +f',
  ].join('; ');
}

function parseNonceOnlyParams(raw: RegisteredProbeParams): { readonly nonce: string } {
  const nonce = raw['nonce'];
  if (typeof nonce !== 'string' || !NONCE_REGEX.test(nonce)) {
    throw new Error('nonce must be 8-32 lowercase hex characters.');
  }
  return { nonce };
}

function buildMariadbSizeBreakdownCommand(
  params: MariadbSizeBreakdownParams,
  profile: PlatformProfile,
  context: SshProbeBuildContext,
): string {
  const headBin = resolveProbeBinary(profile, 'head');
  const qNonce = posixQuote(params.nonce);
  const dbSql =
    'SELECT table_schema, COUNT(*) AS tbls, ROUND(SUM(data_length + index_length)/1048576, 2) AS total_mb, ROUND(SUM(data_free)/1048576, 2) AS free_mb FROM information_schema.TABLES WHERE table_schema NOT IN (\'information_schema\',\'performance_schema\',\'mysql\',\'sys\') GROUP BY table_schema ORDER BY total_mb DESC LIMIT 30;';
  const tblSql =
    'SELECT table_schema, table_name, engine, IFNULL(table_rows,0), ROUND((data_length + index_length)/1048576, 2) AS total_mb, ROUND(data_free/1048576, 2) AS free_mb FROM information_schema.TABLES WHERE table_schema NOT IN (\'information_schema\',\'performance_schema\',\'mysql\',\'sys\') ORDER BY (data_length + index_length) DESC LIMIT 20;';
  const myisamSql =
    'SELECT table_schema, table_name, ROUND((data_length + index_length)/1048576, 2) AS total_mb FROM information_schema.TABLES WHERE engine = \'MyISAM\' AND table_schema NOT IN (\'information_schema\',\'performance_schema\',\'mysql\',\'sys\') ORDER BY (data_length + index_length) DESC LIMIT 20;';

  return [
    'set -f',
    `printf '%s\\n' "---DB_SIZE_META:${params.nonce}---"`,
    `echo "EXEC_MODE=${context.execMode}"`,
    'db_bin=$(command -v mariadb 2>/dev/null || command -v mysql 2>/dev/null || true)',
    'echo "DB_BIN=${db_bin:-none}"',
    'if [ -n "$db_bin" ]; then',
    `  printf '%s\\n' "---DB_SIZE_DBS:${params.nonce}---"`,
    `  ("$db_bin" --batch --skip-column-names -e ${posixQuote(dbSql)} 2>&1 || true) | ${headBin} -n 35`,
    `  printf '%s\\n' "---DB_SIZE_TABLES:${params.nonce}---"`,
    `  ("$db_bin" --batch --skip-column-names -e ${posixQuote(tblSql)} 2>&1 || true) | ${headBin} -n 25`,
    `  printf '%s\\n' "---DB_SIZE_MYISAM:${params.nonce}---"`,
    `  ("$db_bin" --batch --skip-column-names -e ${posixQuote(myisamSql)} 2>&1 || true) | ${headBin} -n 25`,
    'fi',
    `printf 'DB_SIZE_NONCE=%s\\n' ${qNonce}`,
    'set +f',
  ].join('; ');
}

function buildPhpFpmPoolConfigCommand(
  params: PhpFpmPoolConfigParams,
  profile: PlatformProfile,
): string {
  const grepBin = resolveProbeBinary(profile, 'grep');
  const headBin = resolveProbeBinary(profile, 'head');
  const sortBin = resolveProbeBinary(profile, 'sort');
  const findBin = 'find';
  const qNonce = posixQuote(params.nonce);

  const poolFilterRegex =
    '^\\[|^pm(\\.[a-z_]+)?\\s*=|^php_(admin_)?value\\[(memory_limit|max_execution_time|upload_max_filesize|post_max_size|max_input_vars|opcache\\.enable)\\]';
  const iniFilterRegex =
    '^(memory_limit|max_execution_time|upload_max_filesize|post_max_size|max_input_vars|opcache\\.enable|opcache\\.memory_consumption|opcache\\.max_accelerated_files)\\s*=';

  return [
    `printf '%s\\n' "---PHP_FPM_VERSIONS:${params.nonce}---"`,
    `(${findBin} /etc/php -maxdepth 1 -mindepth 1 -type d -printf '%f\\n' 2>/dev/null | ${sortBin} | ${headBin} -n 20 || true)`,
    `printf '%s\\n' "---PHP_FPM_POOLS:${params.nonce}---"`,
    `(for f in /etc/php/*/fpm/pool.d/*.conf; do [ -r "$f" ] && [ ! -L "$f" ] || continue; echo "FILE=$f"; ${grepBin} -E ${posixQuote(poolFilterRegex)} "$f" 2>/dev/null | ${headBin} -n 40 || true; done) | ${headBin} -n 400 || true`,
    `printf '%s\\n' "---PHP_FPM_INI:${params.nonce}---"`,
    `(for f in /etc/php/*/fpm/php.ini; do [ -r "$f" ] && [ ! -L "$f" ] || continue; echo "FILE=$f"; ${grepBin} -E ${posixQuote(iniFilterRegex)} "$f" 2>/dev/null | ${headBin} -n 30 || true; done) | ${headBin} -n 200 || true`,
    `printf 'PHP_FPM_CFG_NONCE=%s\\n' ${qNonce}`,
  ].join('; ');
}

function buildPortExposureAuditCommand(
  params: PortExposureAuditParams,
  profile: PlatformProfile,
  context: SshProbeBuildContext,
): string {
  const ssBin = resolveProbeBinary(profile, 'ss');
  const ipBin = resolveProbeBinary(profile, 'ip');
  const ip6tablesBin = resolveProbeBinary(profile, 'ip6tables');
  const nftBin = resolveProbeBinary(profile, 'nft');
  const headBin = resolveProbeBinary(profile, 'head');
  const qNonce = posixQuote(params.nonce);

  // Only ip6tables -S INPUT and nft list tables ip6 are listed in literal sudoers;
  // all other reads run unprivileged with 2>/dev/null || true to avoid denied sudo emails.
  const ip6tablesCmd = formatProbePrivilegeCommand(context.execMode, `${ip6tablesBin} -S INPUT`);
  const nftIp6Cmd = formatProbePrivilegeCommand(context.execMode, `${nftBin} list tables ip6`);

  return [
    `printf '%s\\n' "---PORT_EXPOSURE_META:${params.nonce}---"`,
    `echo "EXEC_MODE=${context.execMode}"`,
    `printf '%s\\n' "---PORT_EXPOSURE_SOCKETS:${params.nonce}---"`,
    `(${ssBin} -tuln 2>/dev/null || true) | ${headBin} -n 250`,
    `printf '%s\\n' "---PORT_EXPOSURE_IPV6_ADDR:${params.nonce}---"`,
    `(${ipBin} -6 -o addr show scope global 2>/dev/null | ${headBin} -n 20 || true)`,
    `printf '%s\\n' "---PORT_EXPOSURE_IPV6_GUARD:${params.nonce}---"`,
    `(${ip6tablesCmd} 2>/dev/null | ${headBin} -n 40 || true); (${nftIp6Cmd} 2>/dev/null | ${headBin} -n 20 || true); (${nftBin} list tables inet 2>/dev/null | ${headBin} -n 20 || true)`,
    `printf 'PORT_EXPOSURE_NONCE=%s\\n' ${qNonce}`,
  ].join('; ');
}

function buildUpgradeImpactProbeCommand(
  params: UpgradeImpactProbeParams,
  profile: PlatformProfile,
): string {
  const aptGetBin = resolveProbeBinary(profile, 'apt-get');
  const aptMarkBin = resolveProbeBinary(profile, 'apt-mark');
  const grepBin = resolveProbeBinary(profile, 'grep');
  const headBin = resolveProbeBinary(profile, 'head');
  const dfBin = resolveProbeBinary(profile, 'df');
  const qNonce = posixQuote(params.nonce);

  // Zero sudo -n calls and no set -f so /etc/apt/apt.conf.d/ reads work unprivileged.
  return [
    `printf '%s\\n' "---UPGRADE_APT_SIM:${params.nonce}---"`,
    `if [ -x ${posixQuote(aptGetBin)} ] || command -v apt-get >/dev/null 2>&1; then echo "APT_AVAILABLE=yes"; (${aptGetBin} -s upgrade 2>/dev/null | ${grepBin} -E '^(Inst |[0-9]+ upgraded)' | ${headBin} -n 300 || true); else echo "APT_AVAILABLE=no"; fi`,
    `printf '%s\\n' "---UPGRADE_HOLDS:${params.nonce}---"`,
    `(${aptMarkBin} showhold 2>/dev/null | ${headBin} -n 100 || true)`,
    `printf '%s\\n' "---UPGRADE_DPKG_AUDIT:${params.nonce}---"`,
    `(dpkg --audit 2>&1 | ${headBin} -n 50 || true)`,
    `printf '%s\\n' "---UPGRADE_APT_CONF:${params.nonce}---"`,
    `if [ -f /etc/apt/apt.conf.d/99-keep-custom-configs ] && [ ! -L /etc/apt/apt.conf.d/99-keep-custom-configs ]; then echo "KEEP_CUSTOM_FILE=yes"; else echo "KEEP_CUSTOM_FILE=no"; fi; (${grepBin} -rlE 'force-confold' /etc/apt/apt.conf.d/ 2>/dev/null | ${headBin} -n 20 || true)`,
    `printf '%s\\n' "---UPGRADE_DISK_DF:${params.nonce}---"`,
    `(${dfBin} -Pm / /boot 2>/dev/null || ${dfBin} -Pm / 2>/dev/null || true)`,
    `printf '%s\\n' "---UPGRADE_REBOOT:${params.nonce}---"`,
    `([ -f /var/run/reboot-required ] && echo "REBOOT_REQUIRED=yes" || echo "REBOOT_REQUIRED=no"); if [ -r /var/run/reboot-required.pkgs ] && [ ! -L /var/run/reboot-required.pkgs ]; then ${headBin} -n 50 /var/run/reboot-required.pkgs 2>/dev/null || true; fi`,
    `printf 'UPGRADE_IMPACT_NONCE=%s\\n' ${qNonce}`,
  ].join('; ');
}

let registered = false;

/**
 * Idempotently registers extensible read-only operational SSH probes.
 */
export function registerExtProbes(): void {
  if (registered) {
    return;
  }
  registered = true;

  registerSshProbe<BackupArchiveInspectParams>({
    id: EXT_PROBE_IDS.backupArchiveInspect,
    description:
      'Inspect backup tar metadata/entries (without extracting) or read-only Restic manager status',
    readOnly: true,
    allowRetry: true,
    parseParams: parseBackupArchiveInspectParams,
    buildCommand: buildBackupArchiveInspectCommand,
  });

  registerSshProbe<WebTemplateAuditParams>({
    id: EXT_PROBE_IDS.webTemplateAudit,
    description:
      'List HestiaCP domain web config filenames and installed web templates (metadata-only)',
    readOnly: true,
    allowRetry: true,
    parseParams: parseWebTemplateAuditParams,
    buildCommand: buildWebTemplateAuditCommand,
  });

  registerSshProbe({
    id: EXT_PROBE_IDS.postgresHealth,
    description:
      'Check PostgreSQL readiness, version, connection utilization, database sizes, and buffer cache hit ratio',
    readOnly: true,
    allowRetry: true,
    buildCommand: buildPostgresHealthCommand,
  });

  registerSshProbe({
    id: EXT_PROBE_IDS.postfixQueue,
    description: 'Inspect Postfix mail queue tail (postqueue -p | tail -n 60)',
    readOnly: true,
    allowRetry: true,
    buildCommand: buildPostfixQueueCommand,
  });

  registerSshProbe<DiskUsageBreakdownParams>({
    id: EXT_PROBE_IDS.diskUsageBreakdown,
    description: 'Inspect root filesystem, system directory disk usage, backup staging, and top archives',
    readOnly: true,
    allowRetry: true,
    parseParams: parseDiskUsageBreakdownParams,
    buildCommand: buildDiskUsageBreakdownCommand,
  });

  registerSshProbe<PhpErrorDigestParams>({
    id: EXT_PROBE_IDS.phpErrorDigest,
    description: 'Tail PHP-FPM logs and scan recent domain error logs for PHP fatals and resource hits',
    readOnly: true,
    allowRetry: true,
    parseParams: parsePhpErrorDigestParams,
    buildCommand: buildPhpErrorDigestCommand,
  });

  registerSshProbe<WpCliInspectParams>({
    id: EXT_PROBE_IDS.wpCliInspect,
    description: 'Inspect WordPress metadata, xmlrpc block configs, exposed docroot files, and optional direct WP-CLI facts',
    readOnly: true,
    allowRetry: true,
    parseParams: parseWpCliInspectParams,
    buildCommand: buildWpCliInspectCommand,
  });

  registerSshProbe<HostHygieneAuditParams>({
    id: EXT_PROBE_IDS.hostHygieneAudit,
    description: 'Inspect zombie processes, stale backup/SSL temp dirs, PHP sessions, oversized logs, and empty debug logs',
    readOnly: true,
    allowRetry: true,
    parseParams: parseHostHygieneAuditParams,
    buildCommand: buildHostHygieneAuditCommand,
  });

  registerSshProbe<HttpSecurityAuditParams>({
    id: EXT_PROBE_IDS.httpSecurityAudit,
    description: 'Inspect domain security headers, HTTP-to-HTTPS redirect, and /xmlrpc.php response locally over loopback',
    readOnly: true,
    allowRetry: true,
    parseParams: parseHttpSecurityAuditParams,
    buildCommand: buildHttpSecurityAuditCommand,
  });

  registerSshProbe<MariadbSizeBreakdownParams>({
    id: EXT_PROBE_IDS.mariadbSizeBreakdown,
    description: 'Inspect per-database size, largest tables, overhead fragmentation, and MyISAM tables via read-only SQL',
    readOnly: true,
    allowRetry: true,
    parseParams: parseNonceOnlyParams,
    buildCommand: buildMariadbSizeBreakdownCommand,
  });

  registerSshProbe<PhpFpmPoolConfigParams>({
    id: EXT_PROBE_IDS.phpFpmPoolConfig,
    description: 'Inspect safe allowlisted PHP-FPM pool sizing and php.ini runtime limits without reading environment secrets',
    readOnly: true,
    allowRetry: true,
    parseParams: parseNonceOnlyParams,
    buildCommand: buildPhpFpmPoolConfigCommand,
  });

  registerSshProbe<PortExposureAuditParams>({
    id: EXT_PROBE_IDS.portExposureAudit,
    description: 'Inspect listening sockets (ss -tuln), global IPv6 addresses, and directly readable nft/ip6tables IPv6 firewall state',
    readOnly: true,
    allowRetry: true,
    parseParams: parseNonceOnlyParams,
    buildCommand: buildPortExposureAuditCommand,
  });

  registerSshProbe<UpgradeImpactProbeParams>({
    id: EXT_PROBE_IDS.upgradeImpactProbe,
    description: 'Simulate APT upgrades, inspect dpkg audit, package holds, force-confold guards, /boot disk space, and reboot-required state',
    readOnly: true,
    allowRetry: true,
    parseParams: parseNonceOnlyParams,
    buildCommand: buildUpgradeImpactProbeCommand,
  });
}

registerExtProbes();

export { validateArgValue };
