import type { PlatformProfile } from '../../platform/profile.js';
import { ARG_VALIDATORS, validateArgValue } from '../../security/validators.js';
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
} as const;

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
}

registerExtProbes();

export { validateArgValue };
