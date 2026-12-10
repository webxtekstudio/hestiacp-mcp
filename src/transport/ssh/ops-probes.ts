import { isIPv6 } from 'node:net';
import type { PlatformProfile } from '../../platform/profile.js';
import { validateArgValue } from '../../security/validators.js';
import type { RegisteredProbeParams } from '../types.js';
import { formatCurlResolveArg, validateProbeResolveIp } from './command-builders.js';
import {
  formatProbePrivilegeCommand,
  posixQuote,
  registerSshProbe,
  resolveProbeBinary,
  type SshProbeBuildContext,
} from './probe-registry.js';

export const OPS_PROBE_IDS = {
  docrootExposureScan: 'ops.docroot_exposure_scan',
  docrootHttpHead: 'ops.docroot_http_head',
  accessInventory: 'ops.access_inventory',
  tuningAdvisor: 'ops.tuning_advisor',
  backupFreshness: 'ops.backup_freshness',
  wpSaltHashes: 'ops.wp_salt_hashes',
  eximLimitStatus: 'ops.exim_limit_status',
} as const;

const REL_WEB_PATH_REGEX = /^[a-zA-Z0-9._/@+-]{1,255}$/;
const MAX_DOCROOT_TARGETS = 30;
const MAX_HTTP_HEAD_CHECKS = 15;

interface DocrootScanTarget {
  readonly user: string;
  readonly domain: string;
}

interface DocrootHttpCheck {
  readonly domain: string;
  readonly resolveIp: string;
  readonly relPath: string;
}

function parseUserDomainPairs(rawTargets: unknown, maxItems: number): readonly DocrootScanTarget[] {
  if (!Array.isArray(rawTargets) || rawTargets.length === 0) {
    throw new Error('At least one user:domain target is required.');
  }
  if (rawTargets.length > maxItems) {
    throw new Error(`At most ${maxItems} targets are allowed per scan.`);
  }
  const targets: DocrootScanTarget[] = [];
  for (const item of rawTargets) {
    if (typeof item !== 'string') {
      throw new Error('Target entry must be a "user:domain" string.');
    }
    const sep = item.indexOf(':');
    if (sep <= 0) {
      throw new Error(`Invalid user:domain entry "${item}".`);
    }
    const userRaw = item.slice(0, sep);
    const domainRaw = item.slice(sep + 1);
    const userCheck = validateArgValue('user', userRaw);
    if (!userCheck.ok) {
      throw new Error(`Invalid user in target: ${userCheck.error}`);
    }
    const domainCheck = validateArgValue('domain', domainRaw);
    if (!domainCheck.ok || domainCheck.value.startsWith('*.')) {
      throw new Error(
        domainCheck.ok
          ? 'Wildcard domains are not allowed for docroot scan.'
          : `Invalid domain in target: ${domainCheck.error}`,
      );
    }
    targets.push({ user: userCheck.value, domain: domainCheck.value });
  }
  return targets;
}

function parseHttpHeadChecks(rawChecks: unknown): readonly DocrootHttpCheck[] {
  if (!Array.isArray(rawChecks) || rawChecks.length === 0) {
    throw new Error('At least one HTTP HEAD check is required.');
  }
  if (rawChecks.length > MAX_HTTP_HEAD_CHECKS) {
    throw new Error(`At most ${MAX_HTTP_HEAD_CHECKS} HTTP HEAD checks are allowed.`);
  }

  const checks: DocrootHttpCheck[] = [];
  for (const entry of rawChecks) {
    if (typeof entry !== 'string') {
      throw new Error('HTTP HEAD check entry must be a string.');
    }
    const parts = entry.split('|');
    if (parts.length !== 3) {
      throw new Error('HTTP HEAD check entry must be formatted as domain|resolveIp|relPath.');
    }
    const domainCheck = validateArgValue('domain', parts[0] ?? '');
    if (!domainCheck.ok || domainCheck.value.startsWith('*.')) {
      throw new Error(
        domainCheck.ok
          ? 'Wildcard domains are not allowed for HTTP HEAD check.'
          : `Invalid domain for HTTP HEAD check: ${domainCheck.error}`,
      );
    }
    const resolveIp = validateProbeResolveIp(parts[1]);
    const relPath = (parts[2] ?? '').replace(/^\/+/, '');
    if (
      relPath.length === 0 ||
      relPath.includes('..') ||
      relPath.includes('//') ||
      !REL_WEB_PATH_REGEX.test(relPath)
    ) {
      throw new Error(`Invalid relative web path for HTTP HEAD check: ${String(parts[2])}`);
    }
    checks.push({
      domain: domainCheck.value,
      resolveIp,
      relPath,
    });
  }
  return checks;
}

function unprivOrSudo(
  context: SshProbeBuildContext,
  cmd: string,
): string {
  if (context.execMode !== 'sudo') {
    return cmd;
  }
  return `(${formatProbePrivilegeCommand('sudo', cmd)} 2>/dev/null || ${cmd} 2>/dev/null || true)`;
}

function buildDocrootScanCommand(
  params: { readonly targets: readonly DocrootScanTarget[] },
  profile: PlatformProfile,
  context: SshProbeBuildContext,
): string {
  const headBin = resolveProbeBinary(profile, 'head');
  const snippets = params.targets.map(({ user, domain }) => {
    const pubDir = `/home/${user}/web/${domain}/public_html`;
    const pubQuoted = posixQuote(pubDir);
    const marker = `---DOCROOT:${user}:${domain}---`;
    const findSensitive =
      `find ${pubQuoted} -maxdepth 4 -type f \\( ` +
      "-name '.env' -o -name '.env.*' -o -path '*/.git/HEAD' -o -path '*/.git/config' " +
      "-o -name '*.sql' -o -name '*.sql.gz' -o -name '*.bak' -o -name '*.bak.*' " +
      "-o -name '*.backup*' -o -name '*.old' -o -name 'wp-config.php.bak*' " +
      "-o -name 'wp-config.php~' -o -name '*.zip' -o -name '*.tar.gz' -o -name '*.tgz' " +
      "-o -name '*.key' -o -name '*.pem' " +
      "\\) -printf 'FILE|%P|%m|%u:%g|%s\\n' 2>/dev/null | " +
      `${headBin} -n 40 || true`;
    const findGitDirs =
      `find ${pubQuoted} -maxdepth 4 -type d -name '.git' -printf 'GITDIR|%P/.git|%m|%u:%g|0\\n' 2>/dev/null | ${headBin} -n 10 || true`;
    const findRootOwned =
      `find ${pubQuoted} -maxdepth 4 -user root -printf 'ROOT|%P|%m|%u:%g|%s\\n' 2>/dev/null | ${headBin} -n 25 || true`;
    const findWritableHtaccess =
      `find ${pubQuoted} -maxdepth 4 -name '.htaccess' -perm -002 -printf 'HTACCESS|%P|%m|%u:%g|%s\\n' 2>/dev/null | ${headBin} -n 15 || true`;

    const scanBody =
      context.execMode === 'sudo'
        ? [
            `(${findSensitive})`,
            `(${findGitDirs})`,
            `(${findRootOwned})`,
            `(${findWritableHtaccess})`,
          ].join('; ')
        : [findSensitive, findGitDirs, findRootOwned, findWritableHtaccess].join('; ');

    return [
      `printf '%s\\n' ${posixQuote(marker)}`,
      `if [ -d ${pubQuoted} ]; then echo 'EXISTS=1'; ${scanBody}; else echo 'EXISTS=0'; fi`,
    ].join('; ');
  });

  return snippets.join('; ');
}

function buildDocrootHttpHeadCommand(
  params: { readonly checks: readonly DocrootHttpCheck[] },
): string {
  const parts = params.checks.map((check, index) => {
    const resolveArg = formatCurlResolveArg(check.domain, check.resolveIp);
    const url = `https://${check.domain}/${check.relPath}`;
    return [
      `printf '%s\\n' ${posixQuote(`---HEAD:${index}---`)}`,
      `curl -sS -I -k --max-time 3 --connect-timeout 2 --max-redirs 0 --resolve ${posixQuote(resolveArg)} -o /dev/null -w '__HTTP_CODE__%{http_code}\\n' ${posixQuote(url)} 2>&1 || true`,
    ].join('; ');
  });
  return parts.join('; ');
}

function buildAccessInventoryCommand(
  _params: RegisteredProbeParams,
  profile: PlatformProfile,
  context: SshProbeBuildContext,
): string {
  const sshKeygenBin = resolveProbeBinary(profile, 'ssh-keygen');
  const grepBin = resolveProbeBinary(profile, 'grep');
  const headBin = resolveProbeBinary(profile, 'head');
  const journalctlBin = resolveProbeBinary(profile, 'journalctl');
  const fail2banBin = resolveProbeBinary(profile, 'fail2ban-client');
  const cscliBin = resolveProbeBinary(profile, 'cscli');

  const f2bCmd = formatProbePrivilegeCommand(context.execMode, fail2banBin);
  const cscliCmd = formatProbePrivilegeCommand(context.execMode, cscliBin);
  const journalCmd = unprivOrSudo(
    context,
    `${journalctlBin} -u ssh -u sshd --since '24 hours ago' --no-pager`,
  );

  // Compute SHA-256 fingerprints on-host via ssh-keygen -lf without ever emitting raw key material.
  const sshKeysSnippet = [
    'for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do',
    '[ -r "$f" ] || continue;',
    'u=$(printf "%s" "$f" | awk -F/ \'{ if ($2 == "root") print "root"; else print $3 }\');',
    'while IFS= read -r line || [ -n "$line" ]; do',
    'case "$line" in ""|\\#*) continue ;; esac;',
    'hf=0; case "$line" in *"from=\\""*|from=*) hf=1 ;; esac;',
    `fp=$(printf '%s\\n' "$line" | ${sshKeygenBin} -lf - 2>/dev/null | ${headBin} -n 1 || true);`,
    'if [ -n "$fp" ]; then printf "%s|%s|%s\\n" "$u" "$hf" "$fp"; fi;',
    'done < "$f";',
    'done',
  ].join(' ');

  const failedAuthSnippet = [
    '(',
    `if [ -r /var/log/auth.log ]; then ${grepBin} -E 'Failed password|Invalid user|authenticating user' /var/log/auth.log 2>/dev/null;`,
    `else ${journalCmd} | ${grepBin} -E 'Failed password|Invalid user|authenticating user' 2>/dev/null; fi`,
    ') | awk \'{ for (i=1; i<=NF; i++) { if ($i=="from" && (i+1)<=NF) { ip=$(i+1); if (ip ~ /^[0-9a-fA-F.:]+$/) cnt[ip]++ } } } END { for (ip in cnt) printf "%d %s\\n", cnt[ip], ip }\' | sort -rn | head -n 15 || true',
  ].join(' ');

  const fail2banSnippet = [
    `if ${f2bCmd} status >/dev/null 2>&1; then`,
    `jails=$(${f2bCmd} status 2>/dev/null | awk -F: '/Jail list:/ {print $2}' | tr ',' ' ');`,
    'for j in $jails; do',
    '[ -n "$j" ] || continue;',
    `banned=$(${f2bCmd} status "$j" 2>/dev/null | awk -F: '/Banned IP list:/ {print $2}' | xargs 2>/dev/null || true);`,
    'printf "%s=%s\\n" "$j" "$banned";',
    'done;',
    'else echo "FAIL2BAN_UNAVAILABLE"; fi',
  ].join(' ');

  const crowdsecSnippet = `if [ -x ${posixQuote(cscliBin)} ] || command -v cscli >/dev/null 2>&1; then (${cscliCmd} decisions list -o json 2>/dev/null || echo '[]'); else echo 'CROWDSEC_NOT_INSTALLED'; fi`;

  return [
    "echo '---PASSWD---'",
    '(while IFS= read -r line; do printf "%s\\n" "$line"; done < /etc/passwd) 2>/dev/null || true',
    "echo '---GROUPS---'",
    "(getent group sudo adm wheel 2>/dev/null || grep -E '^(sudo|adm|wheel):' /etc/group 2>/dev/null || true)",
    "echo '---LASTLOG---'",
    '(if command -v lastlog >/dev/null 2>&1; then lastlog 2>/dev/null; elif command -v lastlog2 >/dev/null 2>&1; then lastlog2 2>/dev/null; else echo "LASTLOG_UNAVAILABLE"; fi)',
    "echo '---SSH_KEYS---'",
    sshKeysSnippet,
    "echo '---FAILED_AUTH_IPS---'",
    failedAuthSnippet,
    "echo '---FAIL2BAN_BANS---'",
    fail2banSnippet,
    "echo '---CROWDSEC_DECISIONS---'",
    crowdsecSnippet,
  ].join('; ');
}

function buildTuningAdvisorCommand(
  _params: RegisteredProbeParams,
  profile: PlatformProfile,
  context: SshProbeBuildContext,
): string {
  const psBin = resolveProbeBinary(profile, 'ps');
  const grepBin = resolveProbeBinary(profile, 'grep');
  const tailBin = resolveProbeBinary(profile, 'tail');
  const headBin = resolveProbeBinary(profile, 'head');
  const duBin = resolveProbeBinary(profile, 'du');
  const sysctlBin = resolveProbeBinary(profile, 'sysctl');
  const systemctlBin = resolveProbeBinary(profile, 'systemctl');
  const journalctlBin = resolveProbeBinary(profile, 'journalctl');
  const timedatectlBin = resolveProbeBinary(profile, 'timedatectl');
  const mariadbAdminBin = resolveProbeBinary(profile, 'mariadb-admin');
  const mysqlAdminBin = resolveProbeBinary(profile, 'mysqladmin');
  const doveconfBin = resolveProbeBinary(profile, 'doveconf');

  const mariadbAdminCmd = formatProbePrivilegeCommand(context.execMode, mariadbAdminBin);
  const mysqlAdminCmd = formatProbePrivilegeCommand(context.execMode, mysqlAdminBin);
  const sysctlCmd = formatProbePrivilegeCommand(context.execMode, sysctlBin);
  const journalCmd = formatProbePrivilegeCommand(context.execMode, journalctlBin);

  const phpLogs = profile.phpVersions
    .filter((v) => /^(?:7\.4|8\.[0-6])$/.test(v))
    .map((v) => `/var/log/php${v}-fpm.log`);

  const phpLogHitsExpr =
    phpLogs.length > 0
      ? phpLogs
          .map((logPath) => {
            const quoted = posixQuote(logPath);
            const tailCmd = formatProbePrivilegeCommand(context.execMode, `${tailBin} -n 500 -- ${quoted}`);
            return `if [ -e ${quoted} ]; then c=$(${tailCmd} 2>/dev/null | ${grepBin} -c 'server reached pm.max_children' || true); printf '%s=%s\\n' ${quoted} "\${c:-0}"; fi`;
          })
          .join('; ')
      : "for f in /var/log/php*-fpm.log; do [ -r \"$f\" ] || continue; c=$(grep -c 'server reached pm.max_children' \"$f\" 2>/dev/null || true); printf '%s=%s\\n' \"$f\" \"${c:-0}\"; done";

  const mariadbStatsExpr =
    context.execMode === 'direct'
      ? `(mariadb -NBe "SHOW GLOBAL VARIABLES WHERE Variable_name IN ('innodb_buffer_pool_size','max_connections'); SHOW GLOBAL STATUS WHERE Variable_name IN ('Innodb_buffer_pool_read_requests','Innodb_buffer_pool_reads','Threads_connected','Max_used_connections');" 2>/dev/null || mysql -NBe "SHOW GLOBAL VARIABLES WHERE Variable_name IN ('innodb_buffer_pool_size','max_connections'); SHOW GLOBAL STATUS WHERE Variable_name IN ('Innodb_buffer_pool_read_requests','Innodb_buffer_pool_reads','Threads_connected','Max_used_connections');" 2>/dev/null || true)`
      : `((${mariadbAdminCmd} extended-status 2>/dev/null || ${mysqlAdminCmd} extended-status 2>/dev/null || true) | ${grepBin} -E 'Innodb_buffer_pool_read_requests|Innodb_buffer_pool_reads|Threads_connected|Max_used_connections' || true)`;

  const dovecotLog = '/var/log/dovecot.log';
  const dovecotTailCmd = formatProbePrivilegeCommand(
    context.execMode,
    `${tailBin} -n 500 -- ${posixQuote(dovecotLog)}`,
  );
  const dovecotExceededExpr = `if [ -e ${posixQuote(dovecotLog)} ]; then c=$(${dovecotTailCmd} 2>/dev/null | ${grepBin} -c 'Maximum number of connections from user+IP exceeded' || true); printf 'USERIP_EXCEEDED_HITS=%s\\n' "\${c:-0}"; fi`;

  return [
    "echo '---MEM---'",
    'free -m 2>/dev/null || true',
    "echo '---MEMINFO---'",
    `${headBin} -n 16 -- /proc/meminfo 2>/dev/null || true`,
    "echo '---PHP_RSS---'",
    `${psBin} -eo rss=,comm= 2>/dev/null | awk '/php-fpm/ { sum[$2]+=$1; cnt[$2]++ } END { for (k in cnt) printf "%s|%d|%d\\n", k, cnt[k], sum[k] }' || true`,
    "echo '---PHP_POOLS---'",
    'for d in /etc/php/*/fpm/pool.d; do [ -d "$d" ] || continue; ver=$(basename "$(dirname "$(dirname "$d")")"); cnt=$(ls -1 "$d"/*.conf 2>/dev/null | wc -l || echo 0); printf "VERSION_POOLS|%s|%s\\n" "$ver" "$cnt"; done',
    `${grepBin} -H -E '^[[:space:]]*pm\\.max_children[[:space:]]*=' /etc/php/*/fpm/pool.d/*.conf 2>/dev/null | ${headBin} -n 500 || true`,
    "echo '---PHP_LOG_HITS---'",
    phpLogHitsExpr,
    "echo '---MARIADB_CONFIG---'",
    `${grepBin} -h -E '^[[:space:]]*(innodb_buffer_pool_size|max_connections)[[:space:]]*=' /etc/mysql/my.cnf /etc/mysql/mariadb.conf.d/*.cnf 2>/dev/null | ${headBin} -n 20 || true`,
    "echo '---MARIADB_DATA_MB---'",
    `(${duBin} -sm /var/lib/mysql 2>/dev/null | ${headBin} -n 1 || true)`,
    "echo '---MARIADB_STATUS---'",
    mariadbStatsExpr,
    "echo '---SWAPPINESS---'",
    `(${headBin} -n 1 -- /proc/sys/vm/swappiness 2>/dev/null || ${sysctlCmd} -n vm.swappiness 2>/dev/null || true)`,
    "echo '---OOM---'",
    `(${journalCmd} -k --since '24 hours ago' --no-pager 2>/dev/null | ${grepBin} -iE 'out of memory|killed process|oom-killer' | ${tailBin} -n 15 || true)`,
    "echo '---TIME---'",
    `(${timedatectlBin} show -p NTPSynchronized -p Timezone 2>/dev/null || ${timedatectlBin} status 2>/dev/null | ${headBin} -n 12 || echo 'TIMEDATECTL_UNAVAILABLE')`,
    `(${timedatectlBin} show -p NTP 2>/dev/null || true)`,
    `for u in chrony systemd-timesyncd ntpsec ntp ntpd; do st=$(${systemctlBin} is-active "$u" 2>/dev/null || true); if [ "$st" = "active" ]; then printf 'NTP_UNIT=%s\\n' "$u"; break; fi; done`,
    "echo '__CHRONY_TRACKING__'",
    `(chronyc tracking 2>/dev/null | ${headBin} -n 20 || true)`,
    "echo '__TIMESYNC_STATUS__'",
    `(${timedatectlBin} timesync-status 2>/dev/null | ${headBin} -n 20 || true)`,
    "echo '---DOVECOT---'",
    `(if [ -x ${posixQuote(doveconfBin)} ] || command -v doveconf >/dev/null 2>&1; then ${doveconfBin} -f protocol=imap mail_max_userip_connections 2>/dev/null || true; fi)`,
    dovecotExceededExpr,
  ].join('; ');
}

function buildBackupFreshnessCommand(
  _params: RegisteredProbeParams,
  profile: PlatformProfile,
  context: SshProbeBuildContext,
): string {
  const dfBin = resolveProbeBinary(profile, 'df');
  const grepBin = resolveProbeBinary(profile, 'grep');
  const headBin = resolveProbeBinary(profile, 'head');
  const binDir = context.binDir.replace(/\/+$/, '') || '/usr/local/hestia/bin';

  const backupConfCmd =
    context.execMode === 'sudo'
      ? `(if [ -r /usr/local/hestia/conf/hestia.conf ]; then ${grepBin} -E '^(BACKUP_SYSTEM|BACKUP_GZIP|BACKUP_MODE|BACKUP_INCREMENTAL)=' /usr/local/hestia/conf/hestia.conf 2>/dev/null; else sudo -n ${posixQuote(binDir)}/v-list-sys-config json 2>/dev/null | sed -n -E 's/.*"(BACKUP_SYSTEM|BACKUP_GZIP|BACKUP_MODE|BACKUP_INCREMENTAL)"[[:space:]]*:[[:space:]]*"([^"]*)".*/\\1=\\2/p'; fi || true)`
      : `${grepBin} -E '^(BACKUP_SYSTEM|BACKUP_GZIP|BACKUP_MODE|BACKUP_INCREMENTAL)=' /usr/local/hestia/conf/hestia.conf 2>/dev/null || true`;

  const resticConfCheck =
    context.execMode === 'sudo'
      ? `([ -r /usr/local/hestia/conf/restic.conf ] || [ -f /etc/hestia/restic.env ] || (sudo -n ${posixQuote(binDir)}/v-restic-manager --status 2>/dev/null | grep -qiE 'BACKUP_INCREMENTAL[[:space:]]*:[[:space:]]*yes|REPO[[:space:]]*:[[:space:]]*[^<]')) && echo 'RESTIC_CONF=1' || echo 'RESTIC_CONF=0'`
      : "([ -f /usr/local/hestia/conf/restic.conf ] || [ -f /etc/hestia/restic.env ]) && echo 'RESTIC_CONF=1' || echo 'RESTIC_CONF=0'";

  return [
    "echo '---BACKUP_CONF---'",
    backupConfCmd,
    "echo '---BACKUP_DF---'",
    `if [ -d /backup ]; then ${dfBin} -Pm /backup 2>/dev/null || true; else echo 'BACKUP_DIR_MISSING'; ${dfBin} -Pm / 2>/dev/null || true; fi`,
    "echo '---BACKUP_VERIFY_STATUS---'",
    `${headBin} -c 8192 -- /var/log/hestia/backup-verify.status 2>/dev/null || true`,
    "echo '---TOOLKIT_FLAGS---'",
    `[ -x ${posixQuote(`${binDir}/v-restic-manager`)} ] && echo 'RESTIC_MANAGER=1' || echo 'RESTIC_MANAGER=0'`,
    `[ -x ${posixQuote(`${binDir}/v-verify-backups`)} ] && echo 'VERIFY_BACKUPS=1' || echo 'VERIFY_BACKUPS=0'`,
    resticConfCheck,
  ].join('; ');
}

function buildWpSaltHashesCommand(
  _params: RegisteredProbeParams,
  profile: PlatformProfile,
  _context: SshProbeBuildContext,
): string {
  const headBin = resolveProbeBinary(profile, 'head');
  const grepBin = resolveProbeBinary(profile, 'grep');
  const sortBin = resolveProbeBinary(profile, 'sort');
  const saltPattern =
    "define\\s*\\(\\s*['\"](AUTH_KEY|SECURE_AUTH_KEY|LOGGED_IN_KEY|NONCE_KEY|AUTH_SALT|SECURE_AUTH_SALT|LOGGED_IN_SALT|NONCE_SALT)['\"]";
  const grepExpr = `([ -r "$f" ] && ${grepBin} -E ${posixQuote(saltPattern)} "$f" 2>/dev/null || true)`;

  // Hash the 8 salt lines directly on the remote host; never emit raw salt lines.
  return [
    "echo '---WP_SALTS---';",
    `c=0; for f in /home/*/web/*/public_html/wp-config.php; do`,
    `[ -e "$f" ] || continue;`,
    'c=$((c+1)); [ "$c" -gt 100 ] && break;',
    'u=$(printf "%s" "$f" | awk -F/ \'{print $3}\');',
    'd=$(printf "%s" "$f" | awk -F/ \'{print $5}\');',
    `salts=$(${grepExpr} | ${sortBin} || true);`,
    'if [ -n "$salts" ]; then',
    'h=$(printf "%s\\n" "$salts" | sha256sum | awk \'{print $1}\');',
    'printf "%s|%s|%s\\n" "$u" "$d" "$h";',
    'else printf "%s|%s|NONE\\n" "$u" "$d"; fi;',
    `done | ${headBin} -n 100`,
  ].join(' ');
}

function buildEximLimitStatusCommand(
  _params: RegisteredProbeParams,
  profile: PlatformProfile,
  context: SshProbeBuildContext,
): string {
  const grepBin = resolveProbeBinary(profile, 'grep');
  const headBin = resolveProbeBinary(profile, 'head');
  const exim4Bin = resolveProbeBinary(profile, 'exim4');
  const eximBin = resolveProbeBinary(profile, 'exim');
  const exim4Cmd = formatProbePrivilegeCommand(context.execMode, exim4Bin);
  const eximCmd = formatProbePrivilegeCommand(context.execMode, eximBin);
  const binDir = context.binDir.replace(/\/+$/, '') || '/usr/local/hestia/bin';

  const templateCheck = [
    'if [ -f /etc/exim4/exim4.conf.template ]; then echo "TEMPLATE_EXISTS=yes"',
    `${grepBin} -n -E '(ratelimit|message_size_limit|HESTIA_EXIM_LIMIT|exim[-_]limit|per_addr|acl_check_)' /etc/exim4/exim4.conf.template 2>/dev/null | ${headBin} -n 30 || true`,
    'else echo "TEMPLATE_EXISTS=no"; fi',
  ].join('; ');

  return [
    "echo '---TEMPLATE---'",
    templateCheck,
    "echo '---MESSAGE_SIZE_LIMIT---'",
    `(${exim4Cmd} -bP message_size_limit 2>/dev/null || ${eximCmd} -bP message_size_limit 2>/dev/null || echo 'EXIM_BP_UNAVAILABLE')`,
    "echo '---CRON---'",
    `(${grepBin} -l -E '(exim[-_]limit|v-add-exim-limit)' /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* 2>/dev/null || true)`,
    "echo '---TOOLKIT---'",
    `[ -x ${posixQuote(`${binDir}/v-add-exim-limit`)} ] && echo 'TOOLKIT_EXIM_LIMIT=1' || echo 'TOOLKIT_EXIM_LIMIT=0'`,
  ].join('; ');
}

let registered = false;

/**
 * Idempotently registers all read-only operational SSH probes.
 */
export function registerOpsProbes(): void {
  if (registered) {
    return;
  }
  registered = true;

  registerSshProbe<{ readonly targets: readonly DocrootScanTarget[] }>({
    id: OPS_PROBE_IDS.docrootExposureScan,
    description: 'Scan HestiaCP domain public_html metadata for exposed sensitive filenames',
    readOnly: true,
    allowRetry: true,
    parseParams: (raw) => ({
      targets: parseUserDomainPairs(raw['targets'], MAX_DOCROOT_TARGETS),
    }),
    buildCommand: buildDocrootScanCommand,
  });

  registerSshProbe<{ readonly checks: readonly DocrootHttpCheck[] }>({
    id: OPS_PROBE_IDS.docrootHttpHead,
    description: 'Verify web reachability of critical/high docroot findings via pinned HTTP HEAD',
    readOnly: true,
    allowRetry: true,
    parseParams: (raw) => ({
      checks: parseHttpHeadChecks(raw['checks']),
    }),
    buildCommand: buildDocrootHttpHeadCommand,
  });

  registerSshProbe({
    id: OPS_PROBE_IDS.accessInventory,
    description: 'Collect interactive accounts, SSH key SHA-256 fingerprints, and failed-auth IP ban cross-refs',
    readOnly: true,
    allowRetry: true,
    buildCommand: buildAccessInventoryCommand,
  });

  registerSshProbe({
    id: OPS_PROBE_IDS.tuningAdvisor,
    description: 'Collect PHP-FPM RSS/pool stats, MariaDB buffer metrics, swap/OOM, and NTP sync',
    readOnly: true,
    allowRetry: true,
    buildCommand: buildTuningAdvisorCommand,
  });

  registerSshProbe({
    id: OPS_PROBE_IDS.backupFreshness,
    description: 'Collect HestiaCP backup configuration, /backup mount space, and verify status metadata',
    readOnly: true,
    allowRetry: true,
    buildCommand: buildBackupFreshnessCommand,
  });

  registerSshProbe({
    id: OPS_PROBE_IDS.wpSaltHashes,
    description: 'Compute on-host SHA-256 hashes of WordPress wp-config.php salt lines',
    readOnly: true,
    allowRetry: true,
    buildCommand: buildWpSaltHashesCommand,
  });

  registerSshProbe({
    id: OPS_PROBE_IDS.eximLimitStatus,
    description: 'Inspect Exim4 template rate-limit markers, message_size_limit, and monitor cron',
    readOnly: true,
    allowRetry: true,
    buildCommand: buildEximLimitStatusCommand,
  });
}

registerOpsProbes();

/**
 * Checks whether an IP string is a canonical IPv4 or zone-free IPv6 address.
 */
export function isCanonicalIpAddress(ip: string): boolean {
  try {
    validateProbeResolveIp(ip);
    return true;
  } catch {
    return isIPv6(ip) && !ip.includes('%');
  }
}
