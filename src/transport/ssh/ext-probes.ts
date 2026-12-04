import { randomBytes } from 'node:crypto';
import type { PlatformProfile } from '../../platform/profile.js';
import { ARG_VALIDATORS, validateArgValue } from '../../security/validators.js';
import { roundToLineBucket, type LineBucket } from '../../tools/shared.js';
import type { RegisteredProbeParams } from '../types.js';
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
  const statBin = resolveProbeBinary(profile, 'stat');
  const sortBin = resolveProbeBinary(profile, 'sort');
  const headBin = resolveProbeBinary(profile, 'head');
  const timeoutBin = resolveProbeBinary(profile, 'timeout');

  const stagingBlock = params.user
    ? `if [ -d ${posixQuote(`/home/${params.user}/backup`)} ] && [ ! -L ${posixQuote(`/home/${params.user}/backup`)} ]; then (${timeoutBin} 5 ${duBin} -x -sm -- ${posixQuote(`/home/${params.user}/backup`)} 2>/dev/null || true); fi`
    : `for d in /home/*/backup; do [ -d "$d" ] && [ ! -L "$d" ] || continue; (${timeoutBin} 5 ${duBin} -x -sm -- "$d" 2>/dev/null || true); done | ${headBin} -n 100`;

  return [
    "echo '---ROOT_FS---'",
    `(${dfBin} -Pm / 2>/dev/null || true)`,
    "echo '---SYSTEM_DIRS---'",
    `for d in /backup /var/log /var/lib/mysql /var/lib/postgresql; do if [ -d "$d" ] && [ ! -L "$d" ]; then (${timeoutBin} 5 ${duBin} -x -sm -- "$d" 2>/dev/null || true); fi; done`,
    "echo '---USER_BACKUP_STAGING---'",
    stagingBlock,
    "echo '---TOP_BACKUP_ARCHIVES---'",
    `(find /backup -maxdepth 1 -type f -name '*.tar*' -exec ${statBin} -c '%s|%n' {} + 2>/dev/null | ${sortBin} -t'|' -k1 -nr | ${headBin} -n 20 || true)`,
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
}

registerExtProbes();

export { validateArgValue };
