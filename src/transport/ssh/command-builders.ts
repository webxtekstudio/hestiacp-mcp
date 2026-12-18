import { createHash, randomBytes } from 'node:crypto';
import { chmodSync, lstatSync, mkdirSync } from 'node:fs';
import { isIPv4, isIPv6 } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { SshExecMode, SshTargetConfig } from '../../config/env.js';
import { assertSafeOverlayCommandDefinition } from '../../config/overlay.js';
import {
  isSafeAbsoluteBinaryPath,
  resolvePlatformBinary,
  type PlatformProfile,
} from '../../platform/profile.js';
import {
  buildRemoteHestiaCommand,
  DEFAULT_HESTIA_BIN_DIR,
  posixQuote,
} from '../../security/posix-quote.js';
import {
  DIAGNOSTIC_LOG_IDS,
  STATIC_HEALTH_CHECK_IDS,
  type DiagnosticLogId,
  type StaticHealthCheckId,
} from '../../security/types.js';
import { isValidCanonicalIpv4, validateArgValue } from '../../security/validators.js';
import { redactError } from '../../security/redact.js';
import { safeJsonParse, UnsafeJsonKeyError } from '../api-transport.js';
import {
  roundToLineBucket,
  type DiagnosticLogRequest,
  type DiagnosticLogSearchRequest,
  type Fail2banJailRequest,
  type MailDnsDeliverabilityRequest,
  type OverlayExecutionRequest,
  type OverlayStatusReadRequest,
  type ToolkitExecutionRequest,
  type VhostHttpProbeBatchRequest,
  type VhostHttpProbeRequest,
  type WordPressAuditRequest,
} from '../types.js';

export { buildRemoteHestiaCommand, posixQuote, isValidCanonicalIpv4 };

export const OVERLAY_ABS_PATH_REGEX = /^\/[a-zA-Z0-9._/-]+$/;
export const PHP_FPM_VERSION_REGEX = /^(?:7\.4|8\.[0-6])$/;
export const FAIL2BAN_JAIL_REGEX = /^[a-z0-9][a-z0-9_-]{0,63}$/;
export const MAX_DIAGNOSTIC_LOG_BYTES = 131_072;
export const VHOST_BATCH_MAX_DOMAINS = 8;

export const HARDCODED_DNSBL_ZONES = [
  'zen.spamhaus.org',
  'bl.spamcop.net',
  'b.barracudacentral.org',
] as const;

// eslint-disable-next-line no-control-regex
export const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;

export const FIXED_DIAGNOSTIC_LOG_PATHS: Readonly<Partial<Record<DiagnosticLogId, string>>> = {
  'nginx-error': '/var/log/nginx/error.log',
  'apache-error': '/var/log/apache2/error.log',
  'exim-main': '/var/log/exim4/mainlog',
  'exim-reject': '/var/log/exim4/rejectlog',
  dovecot: '/var/log/dovecot.log',
  fail2ban: '/var/log/fail2ban.log',
  mariadb: '/var/log/mysql/error.log',
  'hestia-system': '/usr/local/hestia/log/system.log',
  'hestia-error': '/usr/local/hestia/log/error.log',
  'hestia-backup': '/usr/local/hestia/log/backup.log',
  'restic-daily': '/var/log/hestia/restic-daily.log',
  'server-hardening': '/var/log/hestia/server-hardening.log',
  'clean-garbage': '/var/log/hestia/clean-garbage.log',
  'github-mirror': '/var/log/hestia/github-mirror.log',
};

export const ALLOWED_TOOLKIT_SCRIPTS: ReadonlySet<string> = new Set([
  'v-add-exim-limit',
  'v-verify-backups',
  'v-security-audit',
  'v-system-report',
  'v-mail-forward-policy',
  'v-optimize-fail2ban',
  'v-optimize-logrotate',
  'v-patch-nginx-txt-nocache',
  'v-github-mirror',
  'v-prune-backups',
  'v-restic-manager',
  'v-harden-server',
  'v-fix-web-permissions',
  'v-clean-garbage',
]);

export const SUDO_BINARY_PATHS = {
  sshd: '/usr/sbin/sshd',
  exim4: '/usr/sbin/exim4',
  exim: '/usr/sbin/exim',
  'fail2ban-client': '/usr/bin/fail2ban-client',
  cscli: '/usr/bin/cscli',
  ss: '/usr/bin/ss',
  sysctl: '/usr/sbin/sysctl',
  journalctl: '/usr/bin/journalctl',
  systemctl: '/usr/bin/systemctl',
  nginx: '/usr/sbin/nginx',
  apache2ctl: '/usr/sbin/apache2ctl',
  'mariadb-admin': '/usr/bin/mariadb-admin',
  mysqladmin: '/usr/bin/mysqladmin',
  stat: '/usr/bin/stat',
  tail: '/usr/bin/tail',
  grep: '/usr/bin/grep',
  crowdsec: '/usr/bin/crowdsec',
  ip6tables: '/usr/sbin/ip6tables',
  nft: '/usr/sbin/nft',
  head: '/usr/bin/head',
} as const;

type SudoBinaryName = keyof typeof SUDO_BINARY_PATHS;

function sudoPrefix(execMode: SshExecMode): string {
  return execMode === 'sudo' ? 'sudo -n ' : '';
}

function privCmd(
  execMode: SshExecMode,
  binary: SudoBinaryName,
  profile?: PlatformProfile,
): string {
  if (execMode === 'sudo') {
    return `sudo -n ${resolvePlatformBinary(binary, profile)}`;
  }
  const fromProfile = profile?.binaries[binary];
  return isSafeAbsoluteBinaryPath(fromProfile) ? posixQuote(fromProfile) : binary;
}

function buildExplicitSysctlChecks(
  execMode: SshExecMode,
  keys: readonly string[],
  profile?: PlatformProfile,
): string {
  const sysctlBin = privCmd(execMode, 'sysctl', profile);
  const perKeyCalls = keys.map(
    (key) => `v=$(${sysctlBin} -n ${key} 2>/dev/null) && printf '%s = %s\\n' '${key}' "$v"`,
  );
  return `(${perKeyCalls.join('; ')}; true)`;
}

function buildIpv6FirewallCheck(
  execMode: SshExecMode,
  ip6tablesLines = 40,
  nftLines = 20,
  profile?: PlatformProfile,
): string {
  const ip6tablesBin = privCmd(execMode, 'ip6tables', profile);
  const nftBin = privCmd(execMode, 'nft', profile);
  return [
    `(${ip6tablesBin} -S INPUT 2>/dev/null | head -n ${ip6tablesLines} || true)`,
    `(${nftBin} list tables ip6 2>/dev/null | head -n ${nftLines} || true)`,
  ].join('; ');
}

function buildMariaDbStatusCommand(
  execMode: SshExecMode,
  profile?: PlatformProfile,
): string {
  if (execMode === 'direct') {
    return '(mariadb -NBe "SHOW GLOBAL STATUS WHERE Variable_name IN (\'Threads_connected\',\'Max_used_connections\',\'Slow_queries\',\'Uptime\',\'Questions\',\'Aborted_connects\'); SHOW VARIABLES WHERE Variable_name=\'max_connections\';" 2>/dev/null || mysql -NBe "SHOW GLOBAL STATUS WHERE Variable_name IN (\'Threads_connected\',\'Max_used_connections\',\'Slow_queries\',\'Uptime\',\'Questions\',\'Aborted_connects\'); SHOW VARIABLES WHERE Variable_name=\'max_connections\';" 2>/dev/null || true)';
  }

  const mariadbAdmin = privCmd(execMode, 'mariadb-admin', profile);
  const mysqlAdmin = privCmd(execMode, 'mysqladmin', profile);
  const awkNormalizer = [
    "awk -F'|' '",
    '/Uptime:/ && /Threads:/ {',
    'if (match($0, /Uptime:[ ]*[0-9]+/)) { s=substr($0, RSTART, RLENGTH); sub(/Uptime:[ ]*/, "", s); st["Uptime"]=s }',
    'if (match($0, /Threads:[ ]*[0-9]+/)) { s=substr($0, RSTART, RLENGTH); sub(/Threads:[ ]*/, "", s); st["Threads_connected"]=s }',
    'if (match($0, /Questions:[ ]*[0-9]+/)) { s=substr($0, RSTART, RLENGTH); sub(/Questions:[ ]*/, "", s); st["Questions"]=s }',
    'if (match($0, /Slow queries:[ ]*[0-9]+/)) { s=substr($0, RSTART, RLENGTH); sub(/Slow queries:[ ]*/, "", s); st["Slow_queries"]=s }',
    'next }',
    'NF >= 3 {',
    'k=$2; v=$3;',
    'gsub(/^[ \\t]+|[ \\t]+$/, "", k); gsub(/^[ \\t]+|[ \\t]+$/, "", v);',
    'if (k ~ /^(Threads_connected|Max_used_connections|Slow_queries|Uptime|Questions|Aborted_connects)$/ && v ~ /^[0-9]+$/) { ext[k]=v }',
    '}',
    'END { for (k in ext) st[k]=ext[k]; for (k in st) printf "%s\\t%s\\n", k, st[k] }',
    "'",
  ].join(' ');

  return `((${mariadbAdmin} status 2>/dev/null || ${mysqlAdmin} status 2>/dev/null || true); (${mariadbAdmin} extended-status 2>/dev/null || ${mysqlAdmin} extended-status 2>/dev/null || true)) | ${awkNormalizer}`;
}

export function buildHestiaVersionReadCommand(
  execMode: SshExecMode,
  binDir: string = DEFAULT_HESTIA_BIN_DIR,
  grepBin: string = 'grep',
  allowEmptyFallback = false,
): string {
  const normalizedBinDir = binDir.replace(/\/+$/, '') || DEFAULT_HESTIA_BIN_DIR;
  const quotedBinDir = posixQuote(normalizedBinDir);
  const safeGrep = isSafeAbsoluteBinaryPath(grepBin) ? grepBin : 'grep';
  const suffix = allowEmptyFallback ? ' || true' : '';
  if (execMode === 'sudo') {
    return `(if [ -r /usr/local/hestia/conf/hestia.conf ]; then ${safeGrep} -E '^VERSION=' /usr/local/hestia/conf/hestia.conf 2>/dev/null; else sudo -n ${quotedBinDir}/v-list-sys-info json 2>/dev/null | sed -n -E 's/.*"HESTIA"[[:space:]]*:[[:space:]]*"([^"]+)".*/VERSION=\\1/p'; fi${suffix})`;
  }
  return `(${safeGrep} -E '^VERSION=' /usr/local/hestia/conf/hestia.conf 2>/dev/null${suffix})`;
}

export function normalizeMaxOutputBytes(maxBytes: number): number {
  return Number.isFinite(maxBytes) && maxBytes >= 1 ? Math.trunc(maxBytes) : 1_048_576;
}

interface StaticHealthCheckDefinition {
  readonly command:
    | string
    | ((execMode: SshExecMode, profile?: PlatformProfile, binDir?: string) => string);
  readonly needsSudo: boolean;
  readonly label: string;
}

const STATIC_HEALTH_CHECKS: Readonly<Record<StaticHealthCheckId, StaticHealthCheckDefinition>> = {
  nginx_test: {
    command: (execMode, profile) => `${privCmd(execMode, 'nginx', profile)} -t`,
    needsSudo: true,
    label: 'Nginx configuration syntax check',
  },
  apache_test: {
    command: (execMode, profile) => `${privCmd(execMode, 'apache2ctl', profile)} -t`,
    needsSudo: true,
    label: 'Apache configuration syntax check',
  },
  fail2ban_test: {
    command: (execMode, profile) => `${privCmd(execMode, 'fail2ban-client', profile)} ping`,
    needsSudo: true,
    label: 'Fail2ban daemon responsiveness check',
  },
  crowdsec_test: {
    command: (execMode, profile) => `${privCmd(execMode, 'crowdsec', profile)} -t`,
    needsSudo: true,
    label: 'CrowdSec configuration syntax check',
  },
  sshd_test: {
    command: (execMode, profile) => `${privCmd(execMode, 'sshd', profile)} -t`,
    needsSudo: true,
    label: 'OpenSSH daemon configuration check',
  },
  hestia_conf_version: {
    command: (execMode, _profile, binDir) => buildHestiaVersionReadCommand(execMode, binDir),
    needsSudo: false,
    label: 'HestiaCP configuration version check',
  },
  hestia_bin_list: {
    command: 'ls -1 /usr/local/hestia/bin',
    needsSudo: false,
    label: 'HestiaCP CLI binary listing',
  },
  toolkit_hold_state: {
    command: 'apt-mark showhold',
    needsSudo: false,
    label: 'APT package hold state check',
  },
  toolkit_version_hold: {
    command: (execMode, profile) =>
      `${privCmd(execMode, 'head', profile)} -c 4096 -- /var/log/hestia/hestia-tools-version-hold.state 2>/dev/null || true`,
    needsSudo: true,
    label: 'Toolkit version-gate hold file check',
  },
  toolkit_checkout_state: {
    command: (_execMode, _profile, binDir) => {
      const normalizedBinDir =
        (binDir ?? DEFAULT_HESTIA_BIN_DIR).replace(/\/+$/, '') || DEFAULT_HESTIA_BIN_DIR;
      const quotedBinDir = posixQuote(normalizedBinDir);
      return [
        'repo_path=""',
        'git_head=""',
        'has_manifest="no"',
        'cur_uid=$(id -u 2>/dev/null || true)',
        'for d in /usr/local/hestiacp-toolkit /root/hestiacp-toolkit; do [ -d "$d" ] && [ ! -L "$d" ] || continue; if ( [ -d "$d/.git" ] && [ ! -L "$d/.git" ] ) || ( [ -f "$d/toolkit-manifest.json" ] && [ ! -L "$d/toolkit-manifest.json" ] ) || [ -z "$repo_path" ]; then repo_path="$d"; git_head=""; if [ -d "$d/.git" ] && [ ! -L "$d/.git" ]; then owner_uid=$(stat -c \'%u\' -- "$d" 2>/dev/null || true); dir_mode=$(stat -c \'%a\' -- "$d" 2>/dev/null || true); if [ -n "$owner_uid" ] && { [ "$owner_uid" = "0" ] || [ "$owner_uid" = "$cur_uid" ]; }; then case "$dir_mode" in ""|*[2367]?|*[2367]) ;; *) git_head=$(GIT_OPTIONAL_LOCKS=0 git -c "safe.directory=$d" -C "$d" rev-parse HEAD 2>/dev/null || true) ;; esac; fi; fi; if [ -f "$d/toolkit-manifest.json" ] && [ ! -L "$d/toolkit-manifest.json" ]; then has_manifest="yes"; else has_manifest="no"; fi; if [ -n "$git_head" ] || [ "$has_manifest" = "yes" ]; then break; fi; fi; done',
        'printf \'TOOLKIT_REPO_PATH=%s\\n\' "${repo_path:-none}"',
        'printf \'TOOLKIT_GIT_HEAD=%s\\n\' "${git_head:-none}"',
        'printf \'HAS_TOOLKIT_MANIFEST=%s\\n\' "$has_manifest"',
        'if [ -f /etc/cron.d/hestiacp-custom ] && [ ! -L /etc/cron.d/hestiacp-custom ]; then echo \'CRON_FILE_PRESENT=yes\'; else echo \'CRON_FILE_PRESENT=no\'; fi',
        'hooks=""',
        'hook_count=0',
        `for h in ${quotedBinDir}/v-backup-*-hook; do [ -f "$h" ] && [ ! -L "$h" ] || continue; b=$(basename -- "$h"); hooks="\${hooks:+$hooks,}$b"; hook_count=$((hook_count + 1)); [ "$hook_count" -ge 20 ] && break; done`,
        'printf \'INSTALLED_HOOKS=%s\\n\' "${hooks:-none}"',
        `sysrep_no_email="unknown"; if [ -f ${quotedBinDir}/v-system-report ] && [ ! -L ${quotedBinDir}/v-system-report ] && [ -r ${quotedBinDir}/v-system-report ]; then if grep -q -- '--no-email' ${quotedBinDir}/v-system-report && grep -q -- 'NO_EMAIL_MODE' ${quotedBinDir}/v-system-report; then sysrep_no_email="yes"; else sysrep_no_email="no"; fi; fi; printf 'SYSTEM_REPORT_NO_EMAIL_SUPPORT=%s\\n' "$sysrep_no_email"`,
      ].join('; ');
    },
    needsSudo: false,
    label: 'Toolkit checkout, manifest, cron, and backup hooks state check',
  },
  host_resources: {
    command:
      "echo '---UPTIME---'; uptime; echo '---DISK---'; df -hP /; echo '---MEMORY---'; free -m; echo '---FAILED_UNITS---'; systemctl list-units --type=service --state=failed --no-legend --no-pager 2>/dev/null || true",
    needsSudo: false,
    label: 'Host uptime, disk, memory, and failed systemd units check',
  },
  exim_queue_count: {
    command: (execMode, profile) =>
      `(${privCmd(execMode, 'exim4', profile)} -bpc 2>/dev/null || ${privCmd(execMode, 'exim', profile)} -bpc)`,
    needsSudo: true,
    label: 'Exim mail queue count check',
  },
  exim_queue_summary: {
    command: (execMode, profile) =>
      `(${privCmd(execMode, 'exim4', profile)} -bp 2>/dev/null || ${privCmd(execMode, 'exim', profile)} -bp) | head -n 50`,
    needsSudo: true,
    label: 'Exim mail queue summary check',
  },
  toolkit_backup_verify_status: {
    command: (execMode, profile) =>
      `${privCmd(execMode, 'head', profile)} -c 8192 -- /var/log/hestia/backup-verify.status 2>/dev/null || true`,
    needsSudo: true,
    label: 'Toolkit backup verification status file check',
  },
  security_posture: {
    command: (execMode, profile) =>
      [
        "echo '---SSHD---'",
        `(${privCmd(execMode, 'sshd', profile)} -T 2>/dev/null | grep -E '^(maxauthtries|passwordauthentication|permitrootlogin|pubkeyauthentication|clientaliveinterval)\\b' || true)`,
        "echo '---SYSCTL---'",
        buildExplicitSysctlChecks(
          execMode,
          [
            'net.ipv4.tcp_congestion_control',
            'net.ipv4.tcp_syncookies',
            'net.ipv4.conf.all.rp_filter',
            'net.ipv4.conf.all.accept_redirects',
            'net.ipv4.conf.all.send_redirects',
            'net.ipv4.conf.all.accept_source_route',
            'fs.suid_dumpable',
            'kernel.panic',
            'vm.swappiness',
          ],
          profile,
        ),
        "echo '---IPV6_GUARD---'",
        buildIpv6FirewallCheck(execMode, 40, 20, profile),
        "echo '---APT_UPGRADES---'",
        `apt_inst=$(apt-get -s upgrade 2>/dev/null | grep -E '^Inst ' || true); printf 'pending=%s\\nsecurity=%s\\n' "$(printf '%s\\n' "$apt_inst" | grep -c '^Inst ' || true)" "$(printf '%s\\n' "$apt_inst" | grep -ci security || true)"`,
      ].join('; '),
    needsSudo: true,
    label: 'Host SSHD, sysctl, IPv6 guard, and APT security posture check',
  },
  crowdsec_status: {
    command: (execMode, profile) => {
      const cscli = privCmd(execMode, 'cscli', profile);
      return `if [ -x /usr/bin/cscli ] || command -v cscli >/dev/null 2>&1; then echo '---DECISIONS---'; (${cscli} decisions list -o json 2>/dev/null || echo '[]'); echo '---BOUNCERS---'; (${cscli} bouncers list -o json 2>/dev/null || echo '[]'); echo '---ALERTS---'; (${cscli} alerts list -l 20 -o json 2>/dev/null || echo '[]'); else echo 'CROWDSEC_NOT_INSTALLED'; fi`;
    },
    needsSudo: true,
    label: 'CrowdSec decisions, bouncers, and alerts status check',
  },
  fail2ban_status: {
    command: (execMode, profile) =>
      `${privCmd(execMode, 'fail2ban-client', profile)} status 2>/dev/null || echo 'FAIL2BAN_UNAVAILABLE'`,
    needsSudo: true,
    label: 'Fail2Ban active jails status check',
  },
  php_fpm_status: {
    command: [
      "echo '---SERVICES---'",
      'for d in /etc/php/*/fpm; do [ -d "$d" ] || continue; v=$(basename "$(dirname "$d")"); printf \'php%s-fpm %s\\n\' "$v" "$(systemctl is-active "php${v}-fpm" 2>/dev/null || echo unknown)"; done',
      "echo '---PROCESSES---'",
      "(ps -eo comm= | grep -E '^php-fpm' | sort | uniq -c || true)",
      "echo '---INI---'",
      "(grep -H -E '^(disable_functions|memory_limit|max_execution_time)[[:space:]]*=' /etc/php/*/fpm/php.ini 2>/dev/null || true)",
    ].join('; '),
    needsSudo: false,
    label: 'PHP-FPM services, worker processes, and INI limits check',
  },
  web_attack_digest: {
    command: (execMode, profile) => {
      const tailExpr =
        execMode === 'sudo'
          ? `[ -r "$f" ] && ${resolvePlatformBinary('tail', profile)} -n 2000 -- "$f" 2>/dev/null || true`
          : `${privCmd(execMode, 'tail', profile)} -n 2000 -- "$f" 2>/dev/null || true`;
      return `(c=0; for f in /var/log/nginx/domains/*.log /var/log/apache2/domains/*.log; do case "$f" in *.error.log) continue;; esac; [ -f "$f" ] || continue; c=$((c+1)); [ "$c" -gt 50 ] && break; ${tailExpr}; done) | tail -n 2000 | awk '{ total++; if ($0 ~ /" 5[0-9][0-9] /) s5xx++; if ($0 ~ /wp-login\\.php/) wplogin++; if ($0 ~ /xmlrpc\\.php/) xmlrpc++; if ($1 ~ /^[0-9a-fA-F.:]+$/) ips[$1]++; } END { printf "total_lines=%d\\nstatus_5xx=%d\\nwp_login_hits=%d\\nxmlrpc_hits=%d\\n---TOP_IPS---\\n", total+0, s5xx+0, wplogin+0, xmlrpc+0; for (i=1; i<=10; i++) { max=0; best=""; for (ip in ips) { if (ips[ip] > max) { max=ips[ip]; best=ip; } } if (best == "") break; printf "%d %s\\n", max, best; delete ips[best]; } }'`;
    },
    needsSudo: true,
    label: 'Domain web access log attack digest check',
  },
  deep_host_diagnostics: {
    command: (execMode, profile) =>
      [
        "echo '---INODES---'",
        'df -iP / /home 2>/dev/null || true',
        "echo '---MOUNTS---'",
        "awk '$2==\"/\" || $2==\"/home\" {print $2,$4}' /proc/mounts 2>/dev/null || true",
        "echo '---PSI---'",
        'head -c 2048 /proc/pressure/cpu /proc/pressure/memory /proc/pressure/io 2>/dev/null || true',
        "echo '---TIME---'",
        'timedatectl show -p NTPSynchronized -p Timezone 2>/dev/null || true',
        "echo '---REBOOT---'",
        '[ -f /var/run/reboot-required ] && echo "REBOOT_REQUIRED=yes" || echo "REBOOT_REQUIRED=no"; head -c 1024 /var/run/reboot-required.pkgs 2>/dev/null || true',
        "echo '---OOM---'",
        `(${privCmd(execMode, 'journalctl', profile)} -k --since "24 hours ago" --no-pager 2>/dev/null | grep -iE 'out of memory|killed process' | tail -n 20 || true)`,
        "echo '---VARLOG---'",
        'du -sm /var/log 2>/dev/null || true',
      ].join('; '),
    needsSudo: true,
    label: 'Deep host diagnostics (inodes, mounts, PSI, NTP, reboot, OOM, var/log size)',
  },
  threat_hunt_snapshot: {
    command: (execMode, profile) => [
      "echo '---SOCKETS---'",
      `${privCmd(execMode, 'ss', profile)} -tulnp 2>/dev/null || true`,
      "echo '---FILELESS---'",
      `(readlink /proc/[0-9]*/exe 2>/dev/null | grep -E 'memfd:|/(tmp|var/tmp|dev/shm|run)/.*\\(deleted\\)' | head -n 30 || true)`,
      "echo '---KTHREAD_MASQ---'",
      `awk 'FNR==1 { if (name ~ /^\\[(kworker|kthreadd|rcu_|migration\\/)/ && ppid != 2 && pid != 2) { print pid, ppid, name; c++; if (c >= 20) { done=1; exit } } name=""; pid=""; ppid="" } /^Name:/ { v=$0; sub(/^Name:[ \\t]*/, "", v); name=v } /^Pid:/ { pid=$2 } /^PPid:/ { ppid=$2 } END { if (!done && c < 20 && name ~ /^\\[(kworker|kthreadd|rcu_|migration\\/)/ && ppid != 2 && pid != 2) { print pid, ppid, name } }' /proc/[0-9]*/status 2>/dev/null || true`,
      "echo '---LD_PRELOAD---'",
      `(test -e /etc/ld.so.preload && ${resolvePlatformBinary('stat', profile)} -c '%s %a %U:%G' /etc/ld.so.preload 2>/dev/null || echo 'NONE')`,
      "echo '---TMP_EXEC---'",
      `(find /tmp /var/tmp /dev/shm -maxdepth 3 -type f -executable 2>/dev/null | head -n 30 || true)`,
      "echo '---UPLOADS_PHP---'",
      `(find /home/*/web/*/public_html/wp-content/uploads -maxdepth 4 -type f -name '*.php' 2>/dev/null | head -n 50 || true)`,
      "echo '---PERSISTENCE_48H---'",
      `(find /etc/cron.d /etc/systemd/system -maxdepth 2 -mtime -2 -type f 2>/dev/null | head -n 30 || true)`,
    ].join('; '),
    needsSudo: true,
    label: 'Metadata-only threat hunt snapshot',
  },
  mail_deliverability_host: {
    command: (execMode, profile) => {
      const statBin = privCmd(execMode, 'stat', profile);
      const unprivStatBin = resolvePlatformBinary('stat', profile);
      const exim4Bin = privCmd(execMode, 'exim4', profile);
      const eximBin = privCmd(execMode, 'exim', profile);
      return [
        "echo '---PANICLOG_BYTES---'",
        `(${statBin} -c '%s' /var/log/exim4/paniclog 2>/dev/null || echo 0)`,
        "echo '---EXIM_FROZEN---'",
        `((${exim4Bin} -bpr 2>/dev/null || ${eximBin} -bpr 2>/dev/null || true) | grep -c '\\*\\*\\* frozen \\*\\*\\*' || true)`,
        "echo '---EXIM_QUEUE---'",
        `(${exim4Bin} -bpc 2>/dev/null || ${eximBin} -bpc 2>/dev/null || echo 0)`,
        "echo '---CLAMAV_MTIME---'",
        `clam=$(${unprivStatBin} -c '%Y' /var/lib/clamav/daily.cld /var/lib/clamav/daily.cvd 2>/dev/null | head -n 1); echo "\${clam:-0}"`,
        "echo '---HOST_IPS---'",
        'hostname -I 2>/dev/null || true',
      ].join('; ');
    },
    needsSudo: true,
    label: 'Mail deliverability host queue, paniclog, ClamAV, and IP check',
  },
  mariadb_health: {
    command: (execMode, profile) =>
      [
        "echo '---PING---'",
        `(${privCmd(execMode, 'mariadb-admin', profile)} ping 2>/dev/null || ${privCmd(execMode, 'mysqladmin', profile)} ping 2>/dev/null || true)`,
        "echo '---STATUS---'",
        buildMariaDbStatusCommand(execMode, profile),
        "echo '---CRASHES_24H---'",
        `(${privCmd(execMode, 'journalctl', profile)} -u mariadb -u mysql --since "24 hours ago" --no-pager 2>/dev/null | grep -iE 'marked as crashed|corrupt|InnoDB: Error|Too many connections' | tail -n 20 || true)`,
      ].join('; '),
    needsSudo: true,
    label: 'MariaDB/MySQL daemon health, connections, and crash log check',
  },
  host_scorecard_probe: {
    command: (execMode, profile, binDir) => {
      const prefix = sudoPrefix(execMode);
      const cscli = privCmd(execMode, 'cscli', profile);
      const quotedBinDir = posixQuote((binDir ?? DEFAULT_HESTIA_BIN_DIR).replace(/\/+$/, '') || DEFAULT_HESTIA_BIN_DIR);
      return [
        "echo '---VERSION---'",
        buildHestiaVersionReadCommand(execMode, binDir, 'grep', true),
        "echo '---RESOURCES---'",
        '(df -P / 2>/dev/null | tail -n 1 || true)',
        "echo '---MEMORY---'",
        '(free -m 2>/dev/null || true)',
        "echo '---FAILED_UNITS---'",
        '(systemctl list-units --type=service --state=failed --no-legend --no-pager 2>/dev/null || true)',
        "echo '---REBOOT---'",
        "([ -f /var/run/reboot-required ] && echo 'REBOOT_REQUIRED=yes' || echo 'REBOOT_REQUIRED=no')",
        "echo '---SSHD---'",
        `(${privCmd(execMode, 'sshd', profile)} -T 2>/dev/null | grep -E '^(maxauthtries|passwordauthentication|permitrootlogin|pubkeyauthentication|clientaliveinterval)\\b' || true)`,
        "echo '---SYSCTL---'",
        buildExplicitSysctlChecks(
          execMode,
          [
            'net.ipv4.tcp_syncookies',
            'net.ipv4.conf.all.rp_filter',
            'net.ipv4.conf.all.accept_redirects',
            'fs.suid_dumpable',
          ],
          profile,
        ),
        "echo '---IPV6_GUARD---'",
        buildIpv6FirewallCheck(execMode, 20, 10, profile),
        "echo '---APT---'",
        `(apt_inst=$(apt-get -s upgrade 2>/dev/null | grep -E '^Inst ' || true); printf 'pending=%s\\nsecurity=%s\\n' "$(printf '%s\\n' "$apt_inst" | grep -c '^Inst ' || true)" "$(printf '%s\\n' "$apt_inst" | grep -ci security || true)")`,
        "echo '---EXIM---'",
        `printf 'paniclog_bytes=%s\\n' "$(${privCmd(execMode, 'stat', profile)} -c '%s' /var/log/exim4/paniclog 2>/dev/null || echo 0)"`,
        `printf 'queue_count=%s\\n' "$(${privCmd(execMode, 'exim4', profile)} -bpc 2>/dev/null || ${privCmd(execMode, 'exim', profile)} -bpc 2>/dev/null || echo 0)"`,
        "echo '---SOCKETS---'",
        `(${privCmd(execMode, 'ss', profile)} -tuln 2>/dev/null || ss -tuln 2>/dev/null || true)`,
        "echo '---FAIL2BAN---'",
        `(${privCmd(execMode, 'fail2ban-client', profile)} status 2>/dev/null || echo 'FAIL2BAN_UNAVAILABLE')`,
        "echo '---CROWDSEC---'",
        `(if [ -x /usr/bin/cscli ] || command -v cscli >/dev/null 2>&1; then ${cscli} bouncers list -o json 2>/dev/null || echo '[]'; else echo 'CROWDSEC_NOT_INSTALLED'; fi)`,
        "echo '---MARIADB---'",
        `(${privCmd(execMode, 'mariadb-admin', profile)} ping 2>/dev/null || ${privCmd(execMode, 'mysqladmin', profile)} ping 2>/dev/null || true)`,
        "echo '---SERVICES---'",
        `(${prefix}${quotedBinDir}/v-list-sys-services json 2>/dev/null || true)`,
        "echo '---BANS---'",
        `(${prefix}${quotedBinDir}/v-list-firewall-ban json 2>/dev/null || true)`,
      ].join('; ');
    },
    needsSudo: true,
    label: 'Batched host scorecard posture and health probe',
  },
  ops_snapshot_probe: {
    command: (execMode, profile, binDir) => {
      const prefix = sudoPrefix(execMode);
      const fail2ban = privCmd(execMode, 'fail2ban-client', profile);
      const cscli = privCmd(execMode, 'cscli', profile);
      const quotedBinDir = posixQuote((binDir ?? DEFAULT_HESTIA_BIN_DIR).replace(/\/+$/, '') || DEFAULT_HESTIA_BIN_DIR);
      return [
        "echo '---VERSION---'",
        buildHestiaVersionReadCommand(execMode, binDir, 'grep', true),
        "echo '---SERVICES---'",
        `(${prefix}${quotedBinDir}/v-list-sys-services json 2>/dev/null || true)`,
        "echo '---SOCKETS---'",
        `(${privCmd(execMode, 'ss', profile)} -tuln 2>/dev/null || ss -tuln 2>/dev/null || true)`,
        "echo '---SSHD---'",
        `(${privCmd(execMode, 'sshd', profile)} -T 2>/dev/null | grep -E '^(maxauthtries|passwordauthentication|permitrootlogin|pubkeyauthentication|clientaliveinterval)\\b' || true)`,
        "echo '---SYSCTL---'",
        buildExplicitSysctlChecks(
          execMode,
          [
            'net.ipv4.tcp_congestion_control',
            'net.ipv4.tcp_syncookies',
            'net.ipv4.conf.all.rp_filter',
            'net.ipv4.conf.all.accept_redirects',
            'fs.suid_dumpable',
          ],
          profile,
        ),
        "echo '---FAIL2BAN_COUNTS---'",
        `(if ${fail2ban} status >/dev/null 2>&1; then jails=$(${fail2ban} status 2>/dev/null | awk -F: '/Jail list:/ {print $2}' | tr ',' ' '); for j in $jails; do [ -n "$j" ] || continue; cnt=$(${fail2ban} status "$j" 2>/dev/null | awk -F: '/Currently banned:/ {print $2}' | tr -d ' \\t\\r'); printf '%s=%s\\n' "$j" "\${cnt:-0}"; done; else echo 'FAIL2BAN_UNAVAILABLE'; fi)`,
        "echo '---CROWDSEC_BOUNCERS---'",
        `(if [ -x /usr/bin/cscli ] || command -v cscli >/dev/null 2>&1; then ${cscli} bouncers list -o json 2>/dev/null || echo '[]'; else echo 'CROWDSEC_NOT_INSTALLED'; fi)`,
        "echo '---DOMAINS---'",
        `(users=$(${prefix}${quotedBinDir}/v-list-users plain 2>/dev/null | awk '{print $1}' | head -n 50 || true); for u in $users; do [ -n "$u" ] || continue; printf '__USER__=%s\\n' "$u"; ${prefix}${quotedBinDir}/v-list-web-domains "$u" json 2>/dev/null || echo '{}'; done)`,
        "echo '---APT---'",
        `(apt_inst=$(apt-get -s upgrade 2>/dev/null | grep -E '^Inst ' || true); printf 'pending=%s\\nsecurity=%s\\n' "$(printf '%s\\n' "$apt_inst" | grep -c '^Inst ' || true)" "$(printf '%s\\n' "$apt_inst" | grep -ci security || true)")`,
        "echo '---REBOOT---'",
        "([ -f /var/run/reboot-required ] && echo 'REBOOT_REQUIRED=yes' || echo 'REBOOT_REQUIRED=no')",
      ].join('; ');
    },
    needsSudo: true,
    label: 'Batched baseline operations snapshot probe',
  },
};

export function buildStaticHealthCheckCommand(
  checkId: StaticHealthCheckId,
  execMode: SshExecMode,
  profile?: PlatformProfile,
  binDir?: string,
): { readonly command: string; readonly label: string } {
  if (!STATIC_HEALTH_CHECK_IDS.includes(checkId)) {
    throw new Error(`Unknown static health check: ${String(checkId)}`);
  }
  const def = STATIC_HEALTH_CHECKS[checkId];
  const command =
    typeof def.command === 'function'
      ? def.command(execMode, profile, binDir)
      : `${def.needsSudo ? sudoPrefix(execMode) : ''}${def.command}`;
  return { command, label: def.label };
}

export function buildToolkitCommand(
  request: ToolkitExecutionRequest,
  binDir: string,
  execMode: SshExecMode,
): string {
  if (!ALLOWED_TOOLKIT_SCRIPTS.has(request.scriptName)) {
    throw new Error(`Disallowed toolkit script: ${request.scriptName}`);
  }
  return buildRemoteHestiaCommand({
    commandName: request.scriptName,
    args: request.args,
    binDir,
    execMode,
  });
}

export function buildOverlayExecutionCommand(
  request: OverlayExecutionRequest,
  binDir: string,
  execMode: SshExecMode,
): string {
  if (
    !OVERLAY_ABS_PATH_REGEX.test(request.binaryPath) ||
    request.binaryPath.includes('..') ||
    request.binaryPath.includes('//')
  ) {
    throw new Error(`Disallowed overlay binary path: ${request.binaryPath}`);
  }
  assertSafeOverlayCommandDefinition(
    { name: request.name, binaryPath: request.binaryPath },
    [binDir],
  );
  const prefix = sudoPrefix(execMode);
  const quotedArgs = request.args.map((arg) => posixQuote(arg));
  return quotedArgs.length > 0
    ? `${prefix}${request.binaryPath} ${quotedArgs.join(' ')}`
    : `${prefix}${request.binaryPath}`;
}

export function buildOverlayStatusReadCommand(
  request: OverlayStatusReadRequest,
  execMode: SshExecMode,
): { readonly command: string; readonly boundedBytes: number } {
  if (
    !OVERLAY_ABS_PATH_REGEX.test(request.path) ||
    request.path.includes('..') ||
    request.path.includes('//')
  ) {
    throw new Error(`Disallowed overlay status path: ${request.path}`);
  }
  const rawMaxBytes = Number.isFinite(request.maxBytes) ? request.maxBytes : 16_384;
  const boundedBytes = Math.max(64, Math.min(65_536, Math.trunc(rawMaxBytes)));
  const prefix = sudoPrefix(execMode);
  return {
    command: `${prefix}head -c ${boundedBytes} -- ${posixQuote(request.path)}`,
    boundedBytes,
  };
}

type DiagnosticLogTarget =
  | { readonly kind: 'fixed'; readonly quotedPath: string }
  | {
      readonly kind: 'domain-pair';
      readonly nginxQuoted: string;
      readonly apacheQuoted: string;
      readonly allowMissing: boolean;
    }
  | { readonly kind: 'php-fpm-latest' };

function resolveDiagnosticLogTarget(request: {
  readonly logId: DiagnosticLogId;
  readonly domain?: string;
  readonly phpVersion?: string;
}): DiagnosticLogTarget {
  if (!DIAGNOSTIC_LOG_IDS.includes(request.logId)) {
    throw new Error(`Disallowed diagnostic log ID: ${String(request.logId)}`);
  }

  if (request.logId === 'domain-error' || request.logId === 'domain-access') {
    const domainCheck = validateArgValue('domain', request.domain ?? '');
    if (!domainCheck.ok || domainCheck.value.startsWith('*.')) {
      throw new Error(
        domainCheck.ok
          ? `Wildcard domains are not allowed for ${request.logId} log lookup.`
          : `Invalid domain for diagnostic log: ${domainCheck.error}`,
      );
    }
    const suffix = request.logId === 'domain-error' ? '.error.log' : '.log';
    return {
      kind: 'domain-pair',
      nginxQuoted: posixQuote(`/var/log/nginx/domains/${domainCheck.value}${suffix}`),
      apacheQuoted: posixQuote(`/var/log/apache2/domains/${domainCheck.value}${suffix}`),
      allowMissing: request.logId === 'domain-access',
    };
  }

  if (request.logId === 'php-fpm') {
    if (request.phpVersion !== undefined) {
      if (!PHP_FPM_VERSION_REGEX.test(request.phpVersion)) {
        throw new Error(`Invalid PHP-FPM version: ${request.phpVersion}`);
      }
      return {
        kind: 'fixed',
        quotedPath: posixQuote(`/var/log/php${request.phpVersion}-fpm.log`),
      };
    }
    return { kind: 'php-fpm-latest' };
  }

  const fixedPath = FIXED_DIAGNOSTIC_LOG_PATHS[request.logId];
  if (!fixedPath) {
    throw new Error(`No allowlisted log path configured for ${request.logId}`);
  }
  return { kind: 'fixed', quotedPath: posixQuote(fixedPath) };
}

export function buildDiagnosticLogReadCommand(
  request: DiagnosticLogRequest,
  execMode: SshExecMode,
  profile?: PlatformProfile,
): { readonly command: string; readonly boundedBytes: number } {
  const target = resolveDiagnosticLogTarget(request);
  const rawLines = Number.isFinite(request.lines) ? Math.trunc(request.lines) : 50;
  const boundedLines = roundToLineBucket(rawLines);
  const boundedBytes = Math.min(
    normalizeMaxOutputBytes(request.maxOutputBytes),
    MAX_DIAGNOSTIC_LOG_BYTES,
  );
  const tailCmd = privCmd(execMode, 'tail', profile);

  let command: string;
  if (target.kind === 'domain-pair') {
    const fallback = target.allowMissing
      ? `${tailCmd} -n ${boundedLines} -- ${target.apacheQuoted} 2>/dev/null || true`
      : `${tailCmd} -n ${boundedLines} -- ${target.apacheQuoted}`;
    command = `(${tailCmd} -n ${boundedLines} -- ${target.nginxQuoted} 2>/dev/null || ${fallback}) | head -c ${boundedBytes}`;
  } else if (target.kind === 'php-fpm-latest') {
    command = `log_file=$(ls -1t /var/log/php*-fpm.log 2>/dev/null | head -n 1); if [ -n "$log_file" ]; then ${tailCmd} -n ${boundedLines} -- "$log_file" | head -c ${boundedBytes}; else printf 'No PHP-FPM log file found under /var/log/php*-fpm.log.\\n' >&2; exit 1; fi`;
  } else {
    command = `${tailCmd} -n ${boundedLines} -- ${target.quotedPath} | head -c ${boundedBytes}`;
  }

  return { command, boundedBytes };
}

export function buildDiagnosticLogSearchCommand(
  request: DiagnosticLogSearchRequest,
  execMode: SshExecMode,
  profile?: PlatformProfile,
): { readonly command: string; readonly boundedBytes: number } {
  const target = resolveDiagnosticLogTarget(request);
  if (
    typeof request.query !== 'string' ||
    request.query.length < 2 ||
    request.query.length > 120 ||
    CONTROL_CHAR_REGEX.test(request.query)
  ) {
    throw new Error(
      'Invalid search query: must be 2 to 120 characters with no control, newline, or NUL characters.',
    );
  }

  const rawMax = Number.isFinite(request.maxMatches) ? Math.trunc(request.maxMatches) : 25;
  const boundedMatches = Math.max(1, Math.min(100, rawMax));
  const tailBucket = roundToLineBucket(boundedMatches);
  const boundedBytes = Math.min(
    normalizeMaxOutputBytes(request.maxOutputBytes),
    MAX_DIAGNOSTIC_LOG_BYTES,
  );
  const grepCmd = privCmd(execMode, 'grep', profile);
  const unprivGrep = execMode === 'sudo' ? resolvePlatformBinary('grep', profile) : grepCmd;
  const unprivTail = execMode === 'sudo' ? resolvePlatformBinary('tail', profile) : 'tail';
  const privTail500 = `${privCmd(execMode, 'tail', profile)} -n 500 --`;
  const quotedQuery = posixQuote(request.query);

  let command: string;
  if (target.kind === 'domain-pair') {
    const apacheTail = target.allowMissing
      ? `${unprivGrep} -F -i -- ${quotedQuery} ${target.apacheQuoted} 2>/dev/null || true`
      : `${unprivGrep} -F -i -- ${quotedQuery} ${target.apacheQuoted}`;
    command = `(${unprivGrep} -F -i -- ${quotedQuery} ${target.nginxQuoted} 2>/dev/null; rc=$?; if [ "$rc" -eq 2 ]; then ${apacheTail}; fi) | ${unprivTail} -n ${tailBucket} | head -c ${boundedBytes}`;
  } else if (target.kind === 'php-fpm-latest') {
    const searchPhp =
      execMode === 'sudo'
        ? `(if [ -r "$log_file" ]; then ${unprivGrep} -F -i -- ${quotedQuery} "$log_file"; else ${privTail500} "$log_file" | ${unprivGrep} -F -i -- ${quotedQuery}; fi)`
        : `${grepCmd} -F -i -- ${quotedQuery} "$log_file"`;
    command = `log_file=$(ls -1t /var/log/php*-fpm.log 2>/dev/null | head -n 1); if [ -n "$log_file" ]; then ${searchPhp} | ${unprivTail} -n ${tailBucket} | head -c ${boundedBytes}; else printf 'No PHP-FPM log file found under /var/log/php*-fpm.log.\\n' >&2; exit 1; fi`;
  } else if (execMode === 'sudo') {
    command = `(if [ -r ${target.quotedPath} ]; then ${unprivGrep} -F -i -- ${quotedQuery} ${target.quotedPath}; else ${privTail500} ${target.quotedPath} | ${unprivGrep} -F -i -- ${quotedQuery}; fi) | ${unprivTail} -n ${tailBucket} | head -c ${boundedBytes}`;
  } else {
    command = `${grepCmd} -F -i -- ${quotedQuery} ${target.quotedPath} | tail -n ${tailBucket} | head -c ${boundedBytes}`;
  }

  return { command, boundedBytes };
}

export function buildFail2banJailCommand(
  request: Fail2banJailRequest,
  execMode: SshExecMode,
  profile?: PlatformProfile,
): { readonly command: string; readonly boundedBytes: number } {
  if (typeof request.jail !== 'string' || !FAIL2BAN_JAIL_REGEX.test(request.jail)) {
    throw new Error('Invalid Fail2Ban jail name.');
  }
  const boundedBytes = Math.min(
    normalizeMaxOutputBytes(request.maxOutputBytes),
    MAX_DIAGNOSTIC_LOG_BYTES,
  );
  return {
    command: `${privCmd(execMode, 'fail2ban-client', profile)} status ${posixQuote(request.jail)}`,
    boundedBytes,
  };
}

export function buildWordPressAuditCommand(
  request: WordPressAuditRequest,
  execMode: SshExecMode,
  profile?: PlatformProfile,
): {
  readonly command: string;
  readonly user: string;
  readonly domain: string;
  readonly boundedBytes: number;
} {
  const userCheck = validateArgValue('user', request.user ?? '');
  if (!userCheck.ok) {
    throw new Error(`Invalid user for WordPress audit: ${userCheck.error}`);
  }
  const domainCheck = validateArgValue('domain', request.domain ?? '');
  if (!domainCheck.ok || domainCheck.value.startsWith('*.')) {
    throw new Error(
      domainCheck.ok
        ? 'Wildcard domains are not allowed for WordPress audit.'
        : `Invalid domain for WordPress audit: ${domainCheck.error}`,
    );
  }

  const prefix = sudoPrefix(execMode);
  const statCmd = privCmd(execMode, 'stat', profile);
  const confDir = `/home/${userCheck.value}/conf/web/${domainCheck.value}`;
  const pubDir = `/home/${userCheck.value}/web/${domainCheck.value}/public_html`;
  const pubQuoted = posixQuote(pubDir);
  const xmlrpcSsl = posixQuote(`${confDir}/nginx.ssl.conf_xmlrpc`);
  const xmlrpcPlain = posixQuote(`${confDir}/nginx.conf_xmlrpc`);
  const wpConfig = posixQuote(`${pubDir}/wp-config.php`);
  const htaccess = posixQuote(`${pubDir}/.htaccess`);

  const command = [
    `if ! ${prefix}test -d ${pubQuoted} 2>/dev/null; then`,
    "echo 'PUBLIC_HTML_MISSING';",
    'else',
    "echo '---XMLRPC---';",
    `(${prefix}test -e ${xmlrpcSsl} && echo 'ssl_xmlrpc=1' || echo 'ssl_xmlrpc=0');`,
    `(${prefix}test -e ${xmlrpcPlain} && echo 'plain_xmlrpc=1' || echo 'plain_xmlrpc=0');`,
    "echo '---STAT---';",
    `(${prefix}test -e ${wpConfig} && printf 'wp_config=%s\\n' "$(${statCmd} -c '%a %U:%G' -- ${wpConfig} 2>/dev/null || echo 'unknown')" || echo 'wp_config=missing');`,
    `(${prefix}test -e ${htaccess} && printf 'htaccess=%s\\n' "$(${statCmd} -c '%a %U:%G' -- ${htaccess} 2>/dev/null || echo 'unknown')" || echo 'htaccess=missing');`,
    "echo '---EXPOSED_FILES---';",
    `${prefix}find ${pubQuoted} -maxdepth 3 -type f \\( -name '*.bak' -o -name '*.backup*' -o -name '*.sql' -o -name '*.zip' -o -name '*.tar.gz' -o -name '*.old' \\) -printf '%P\\n' 2>/dev/null | head -n 30 || true;`,
    "echo '---EXPOSED_COUNT---';",
    `${prefix}find ${pubQuoted} -maxdepth 3 -type f \\( -name '*.bak' -o -name '*.backup*' -o -name '*.sql' -o -name '*.zip' -o -name '*.tar.gz' -o -name '*.old' \\) 2>/dev/null | wc -l || true;`,
    "echo '---ROOT_OWNED_COUNT---';",
    `${prefix}find ${pubQuoted} -maxdepth 4 -user root 2>/dev/null | wc -l || true;`,
    'fi',
  ].join(' ');

  const boundedBytes = Math.min(
    normalizeMaxOutputBytes(request.maxOutputBytes),
    MAX_DIAGNOSTIC_LOG_BYTES,
  );

  return {
    command,
    user: userCheck.value,
    domain: domainCheck.value,
    boundedBytes,
  };
}

/**
 * Validates and normalizes an optional vhost HTTP probe resolve IP.
 * Defaults to '127.0.0.1' when omitted; rejects non-canonical IPv4 and zoned/invalid IPv6.
 */
export function validateProbeResolveIp(resolveIp: string | undefined): string {
  if (resolveIp === undefined) {
    return '127.0.0.1';
  }
  if (
    typeof resolveIp !== 'string' ||
    !(isValidCanonicalIpv4(resolveIp) || (isIPv6(resolveIp) && !resolveIp.includes('%')))
  ) {
    throw new Error(
      'Invalid resolveIp for vhost HTTP probe: must be a canonical IPv4 or IPv6 address without zone ID.',
    );
  }
  return resolveIp;
}

export function formatCurlResolveArg(domain: string, resolveIp: string, port = 443): string {
  const formattedIp = isIPv6(resolveIp) ? `[${resolveIp}]` : resolveIp;
  return `${domain}:${port}:${formattedIp}`;
}

export function buildVhostHttpProbeCommand(request: VhostHttpProbeRequest): {
  readonly domain: string;
  readonly command: string;
  readonly boundedBytes: number;
} {
  const domainCheck = validateArgValue('domain', request.domain ?? '');
  if (!domainCheck.ok || domainCheck.value.startsWith('*.')) {
    throw new Error(
      domainCheck.ok
        ? 'Wildcard domains are not allowed for vhost HTTP probe.'
        : `Invalid domain for vhost HTTP probe: ${domainCheck.error}`,
    );
  }
  const domain = domainCheck.value;
  const resolveIp = validateProbeResolveIp(request.resolveIp);
  const command = `curl -sk --max-time 5 --max-filesize 65536 --resolve ${posixQuote(formatCurlResolveArg(domain, resolveIp))} -w '\\n__VHOST_META__%{http_code}|%{time_total}' ${posixQuote(`https://${domain}/`)}`;
  const boundedBytes = Math.min(
    Math.max(normalizeMaxOutputBytes(request.maxOutputBytes), 70_000),
    MAX_DIAGNOSTIC_LOG_BYTES,
  );

  return { domain, command, boundedBytes };
}

export function buildVhostHttpProbeBatchCommand(request: VhostHttpProbeBatchRequest): {
  readonly domains: readonly string[];
  readonly nonce: string;
  readonly command: string;
  readonly boundedBytes: number;
} {
  if (!Array.isArray(request.domains) || request.domains.length === 0) {
    throw new Error('At least one domain is required for vhost HTTP batch probe.');
  }
  if (request.domains.length > VHOST_BATCH_MAX_DOMAINS) {
    throw new Error(
      `Vhost HTTP batch probe supports at most ${VHOST_BATCH_MAX_DOMAINS} domains per call.`,
    );
  }

  const validatedDomains: string[] = [];
  for (const rawDomain of request.domains) {
    const domainCheck = validateArgValue('domain', rawDomain ?? '');
    if (!domainCheck.ok || domainCheck.value.startsWith('*.')) {
      throw new Error(
        domainCheck.ok
          ? 'Wildcard domains are not allowed for vhost HTTP probe.'
          : `Invalid domain for vhost HTTP probe: ${domainCheck.error}`,
      );
    }
    validatedDomains.push(domainCheck.value);
  }

  const nonce = randomBytes(12).toString('hex');
  const snippets = validatedDomains.map((domain, index) => {
    const rawResolveIp =
      request.resolveIps && Object.prototype.hasOwnProperty.call(request.resolveIps, domain)
        ? request.resolveIps[domain]
        : undefined;
    const resolveIp = validateProbeResolveIp(rawResolveIp);
    const startMarker = `__VHOST_BATCH_${nonce}_START_${index}__`;
    const metaMarker = `__VHOST_BATCH_${nonce}_META_${index}__`;
    const endMarker = `__VHOST_BATCH_${nonce}_END_${index}__`;
    return [
      `printf '\\n%s\\n' ${posixQuote(startMarker)}`,
      `curl -sk --max-time 3 --connect-timeout 2 --max-filesize 65536 --resolve ${posixQuote(formatCurlResolveArg(domain, resolveIp))} -w ${posixQuote(`\\n${metaMarker}%{http_code}|%{time_total}`)} ${posixQuote(`https://${domain}/`)} 2>/dev/null; rc=$?`,
      `printf '\\n%s%d__\\n' ${posixQuote(endMarker)} "$rc"`,
    ].join('; ');
  });

  const boundedBytes = Math.min(
    Math.max(normalizeMaxOutputBytes(request.maxOutputBytes), validatedDomains.length * 70_000),
    1_048_576,
  );

  return {
    domains: validatedDomains,
    nonce,
    command: snippets.join('; '),
    boundedBytes,
  };
}

export function buildFleetHostSummaryCommand(
  binDir: string,
  execMode: SshExecMode,
): {
  readonly verMarker: string;
  readonly svcMarker: string;
  readonly banMarker: string;
  readonly endMarker: string;
  readonly command: string;
} {
  const nonce = randomBytes(12).toString('hex');
  const verMarker = `__FLEET_VER_${nonce}__`;
  const svcMarker = `__FLEET_SVC_${nonce}__`;
  const banMarker = `__FLEET_BAN_${nonce}__`;
  const endMarker = `__FLEET_END_${nonce}__`;

  const svcCmd = buildRemoteHestiaCommand({
    commandName: 'v-list-sys-services',
    args: ['json'],
    binDir,
    execMode,
  });
  const banCmd = buildRemoteHestiaCommand({
    commandName: 'v-list-firewall-ban',
    args: ['json'],
    binDir,
    execMode,
  });

  const command = [
    `printf '%s\\n' ${posixQuote(verMarker)}`,
    buildHestiaVersionReadCommand(execMode, binDir),
    `printf '\\n%s\\n' ${posixQuote(svcMarker)}`,
    `(${svcCmd} 2>/dev/null || printf '__FLEET_CMD_ERR__')`,
    `printf '\\n%s\\n' ${posixQuote(banMarker)}`,
    `(${banCmd} 2>/dev/null || printf '__FLEET_CMD_ERR__')`,
    `printf '\\n%s\\n' ${posixQuote(endMarker)}`,
  ].join('; ');

  return { verMarker, svcMarker, banMarker, endMarker, command };
}

export function buildMailDnsDeliverabilityCommand(
  request: MailDnsDeliverabilityRequest,
): {
  readonly validatedDomain?: string;
  readonly validatedIpv4?: string;
  readonly command: string;
  readonly boundedBytes: number;
} {
  let validatedDomain: string | undefined;
  if (request.domain !== undefined) {
    const domainCheck = validateArgValue('domain', request.domain);
    if (!domainCheck.ok || domainCheck.value.startsWith('*.')) {
      throw new Error(
        domainCheck.ok
          ? 'Wildcard domains are not allowed for mail DNS deliverability check.'
          : `Invalid domain for mail DNS deliverability check: ${domainCheck.error}`,
      );
    }
    validatedDomain = domainCheck.value;
  }

  let validatedIpv4: string | undefined;
  if (request.ipv4 !== undefined) {
    if (!isIPv4(request.ipv4)) {
      throw new Error('Invalid IPv4 address for mail DNS deliverability check.');
    }
    validatedIpv4 = request.ipv4;
  }

  if (!validatedDomain && !validatedIpv4) {
    throw new Error('At least one of domain or ipv4 is required for mail DNS deliverability check.');
  }

  const parts: string[] = [];
  if (validatedDomain) {
    parts.push(
      "echo '---SPF---'",
      `dig +short +time=3 +tries=1 TXT ${posixQuote(validatedDomain)} 2>/dev/null || true`,
      "echo '---DMARC---'",
      `dig +short +time=3 +tries=1 TXT ${posixQuote(`_dmarc.${validatedDomain}`)} 2>/dev/null || true`,
      "echo '---DKIM---'",
      `dig +short +time=3 +tries=1 TXT ${posixQuote(`mail._domainkey.${validatedDomain}`)} 2>/dev/null || true`,
      "echo '---MX---'",
      `dig +short +time=3 +tries=1 MX ${posixQuote(validatedDomain)} 2>/dev/null || true`,
    );
  }

  if (validatedIpv4) {
    const reversedIp = validatedIpv4.split('.').reverse().join('.');
    for (const zone of HARDCODED_DNSBL_ZONES) {
      parts.push(
        `echo '---RBL:${zone}---'`,
        `dig +short +time=3 +tries=1 A ${posixQuote(`${reversedIp}.${zone}`)} 2>/dev/null || true`,
      );
    }
  }

  const boundedBytes = Math.min(
    normalizeMaxOutputBytes(request.maxOutputBytes),
    MAX_DIAGNOSTIC_LOG_BYTES,
  );

  return {
    ...(validatedDomain ? { validatedDomain } : {}),
    ...(validatedIpv4 ? { validatedIpv4 } : {}),
    command: parts.join('; '),
    boundedBytes,
  };
}

export function parseVhostProbePayload(
  domain: string,
  payload: string,
  metaMarker: string,
): {
  readonly domain: string;
  readonly httpCode: number;
  readonly timeTotalSec: number | null;
  readonly latencyMs: number | null;
  readonly hasFatalError: boolean;
  readonly hasDbConnectionError: boolean;
  readonly cmsErrorMarkers: readonly string[];
} {
  const markerIdx = payload.lastIndexOf(metaMarker);
  const body = markerIdx >= 0 ? payload.slice(0, markerIdx) : payload;
  const metaRaw = markerIdx >= 0 ? payload.slice(markerIdx + metaMarker.length).trim() : '';
  const metaMatch = metaRaw.match(/^(\d{3})\|([0-9.]+)/);
  const httpCode = metaMatch?.[1] ? Number.parseInt(metaMatch[1], 10) : 0;
  const timeTotalSec = metaMatch?.[2] ? Number.parseFloat(metaMatch[2]) : null;
  const latencyMs =
    timeTotalSec !== null && Number.isFinite(timeTotalSec)
      ? Math.round(timeTotalSec * 1000)
      : null;

  const hasFatalError = /Fatal error/i.test(body);
  const hasDbConnectionError = /Error establishing a database connection/i.test(body);
  const cmsErrorMarkers: string[] = [];
  if (hasFatalError) cmsErrorMarkers.push('Fatal error');
  if (hasDbConnectionError) cmsErrorMarkers.push('Error establishing a database connection');

  return {
    domain,
    httpCode,
    timeTotalSec,
    latencyMs,
    hasFatalError,
    hasDbConnectionError,
    cmsErrorMarkers,
  };
}

export function parseVhostHttpBatchOutput(
  domains: readonly string[],
  nonce: string,
  stdout: string,
) {
  return domains.map((domain, index) => {
    const startMarker = `__VHOST_BATCH_${nonce}_START_${index}__`;
    const metaMarker = `__VHOST_BATCH_${nonce}_META_${index}__`;
    const endPrefix = `__VHOST_BATCH_${nonce}_END_${index}__`;

    const startIdx = stdout.indexOf(startMarker);
    if (startIdx < 0) {
      return {
        domain,
        httpCode: 0,
        timeTotalSec: null,
        latencyMs: null,
        hasFatalError: false,
        hasDbConnectionError: false,
        cmsErrorMarkers: [] as string[],
        missingMarker: true,
      };
    }

    const afterStart = startIdx + startMarker.length;
    const endIdx = stdout.indexOf(endPrefix, afterStart);
    if (endIdx < 0) {
      return {
        domain,
        httpCode: 0,
        timeTotalSec: null,
        latencyMs: null,
        hasFatalError: false,
        hasDbConnectionError: false,
        cmsErrorMarkers: [] as string[],
        missingMarker: true,
      };
    }

    const slice = stdout.slice(afterStart, endIdx);
    return {
      ...parseVhostProbePayload(domain, slice, metaMarker),
      missingMarker: false,
    };
  });
}

export function parseFleetHostSummaryOutput(
  stdout: string,
  markers: {
    readonly verMarker: string;
    readonly svcMarker: string;
    readonly banMarker: string;
    readonly endMarker: string;
  },
  extraSecrets: readonly string[],
) {
  const extractBetween = (start: string, end: string): string | undefined => {
    const sIdx = stdout.indexOf(start);
    if (sIdx < 0) return undefined;
    const from = sIdx + start.length;
    const eIdx = stdout.indexOf(end, from);
    if (eIdx < 0) return undefined;
    return stdout.slice(from, eIdx).trim();
  };

  const verSection = extractBetween(markers.verMarker, markers.svcMarker) ?? '';
  const svcSection = extractBetween(markers.svcMarker, markers.banMarker);
  const banSection = extractBetween(markers.banMarker, markers.endMarker);

  const verMatch = verSection.match(
    /VERSION=['"]?([0-9]+\.[0-9]+\.[0-9]+[a-zA-Z0-9._-]*)['"]?/,
  );
  const detectedVersion = verMatch?.[1] ?? null;

  let services: Record<string, unknown> | null = null;
  let servicesOk = false;
  if (svcSection !== undefined && !svcSection.includes('__FLEET_CMD_ERR__') && svcSection.length > 0) {
    try {
      const parsed = safeJsonParse(svcSection);
      if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)) {
        services = parsed as Record<string, unknown>;
        servicesOk = true;
      }
    } catch (err) {
      if (err instanceof UnsafeJsonKeyError) {
        throw new Error(redactError(err, extraSecrets));
      }
    }
  }

  let activeBansCount: number | null = null;
  let bansOk = false;
  if (banSection !== undefined && !banSection.includes('__FLEET_CMD_ERR__')) {
    if (banSection.length === 0) {
      activeBansCount = 0;
      bansOk = true;
    } else {
      try {
        const parsed = safeJsonParse(banSection);
        if (Array.isArray(parsed)) {
          activeBansCount = parsed.length;
          bansOk = true;
        } else if (parsed !== null && typeof parsed === 'object') {
          activeBansCount = Object.keys(parsed as Record<string, unknown>).filter(
            (k) => k.trim().length > 0,
          ).length;
          bansOk = true;
        }
      } catch (err) {
        if (err instanceof UnsafeJsonKeyError) {
          throw new Error(redactError(err, extraSecrets));
        }
      }
    }
  }

  return {
    detectedVersion,
    servicesOk,
    services,
    bansOk,
    activeBansCount,
  };
}

export function parseMailDnsDeliverabilityOutput(
  stdout: string,
  validatedDomain?: string,
  validatedIpv4?: string,
) {
  const sections: Record<string, string[]> = {};
  let currentHeader: string | undefined;
  for (const rawLine of stdout.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    const match = trimmed.match(/^---([A-Za-z0-9_.:-]+)---$/);
    if (match?.[1]) {
      currentHeader = match[1];
      sections[currentHeader] = [];
      continue;
    }
    if (currentHeader && trimmed.length > 0) {
      sections[currentHeader]!.push(trimmed);
    }
  }

  const rbl = validatedIpv4
    ? HARDCODED_DNSBL_ZONES.map((zone) => {
        const answers = sections[`RBL:${zone}`] ?? [];
        let status: 'clean' | 'listed' | 'rate_limited_skipped' | 'unknown' = 'clean';
        if (answers.some((ans) => /^127\.255\.255\.\d+$/.test(ans))) {
          status = 'rate_limited_skipped';
        } else if (answers.some((ans) => /^127\.\d+\.\d+\.\d+$/.test(ans))) {
          status = 'listed';
        } else if (answers.length > 0) {
          status = 'unknown';
        }
        return { zone, status, answers };
      })
    : [];

  return {
    ...(validatedDomain ? { domain: validatedDomain } : {}),
    ...(validatedIpv4 ? { ipv4: validatedIpv4 } : {}),
    dns: {
      spf: sections['SPF'] ?? [],
      dmarc: sections['DMARC'] ?? [],
      dkim: sections['DKIM'] ?? [],
      mx: sections['MX'] ?? [],
    },
    rbl,
  };
}

const SSH_USER_REGEX = /^[a-zA-Z_][a-zA-Z0-9._-]{0,31}$/;
const SSH_HOST_REGEX = /^[a-zA-Z0-9:][a-zA-Z0-9._:-]{0,252}$/;
const MAX_CONTROL_SOCKET_PATH_CHARS = 64;

function isValidSafeOptionPath(value: string, rejectWhitespace = false): boolean {
  if (
    value.length === 0 ||
    CONTROL_CHAR_REGEX.test(value) ||
    value.startsWith('-') ||
    value.includes('%') ||
    value.includes('"') ||
    value.includes("'")
  ) {
    return false;
  }
  if (rejectWhitespace && /\s/.test(value)) {
    return false;
  }
  return true;
}

/**
 * Validates SSH target configuration against option injection and malformed fields.
 */
export function validateSshTargetConfig(target: SshTargetConfig): void {
  if (!SSH_USER_REGEX.test(target.user) || target.user.includes('..')) {
    throw new Error('Invalid SSH username.');
  }
  if (
    !SSH_HOST_REGEX.test(target.host) ||
    target.host.includes('..') ||
    CONTROL_CHAR_REGEX.test(target.host)
  ) {
    throw new Error('Invalid SSH host or alias.');
  }
  if (!Number.isInteger(target.port) || target.port < 1 || target.port > 65535) {
    throw new Error('Invalid SSH port.');
  }
  if (target.privateKeyPath !== undefined && !isValidSafeOptionPath(target.privateKeyPath, false)) {
    throw new Error('Invalid SSH privateKeyPath.');
  }
  if (target.knownHostsPath !== undefined && !isValidSafeOptionPath(target.knownHostsPath, true)) {
    throw new Error('Invalid SSH knownHostsPath.');
  }
}

/**
 * Derives a private directory and short SHA-256 ControlMaster socket path (<=64 chars)
 * under os.tmpdir().
 */
export function deriveControlMasterPaths(
  target: SshTargetConfig,
  baseTmpDir: string = tmpdir(),
): { readonly dir: string; readonly socketPath: string } {
  const uidSuffix = typeof process.getuid === 'function' ? String(process.getuid()) : 'u';
  const dirName = `hmcp-${uidSuffix}`;
  const candidateDir = path.join(baseTmpDir, dirName);
  const needsTmpFallback =
    process.platform !== 'win32' &&
    baseTmpDir.startsWith('/') &&
    candidateDir.length + 1 + 9 > MAX_CONTROL_SOCKET_PATH_CHARS;
  const effectiveBase = needsTmpFallback ? '/tmp' : baseTmpDir;
  const dir = path.join(effectiveBase, dirName);
  const hash = createHash('sha256')
    .update(
      `${target.id}\0${target.user}\0${target.host}\0${target.port}\0${target.privateKeyPath ?? ''}\0${target.knownHostsPath ?? ''}\0${target.strictHostKeyChecking}`,
    )
    .digest('hex');

  const availableNameChars = Math.max(9, MAX_CONTROL_SOCKET_PATH_CHARS - dir.length - 1);
  const hashLen = Math.max(6, Math.min(16, availableNameChars - 3));
  const socketPath = path.join(dir, `cm-${hash.slice(0, hashLen)}`);
  return { dir, socketPath };
}

export function ensureControlMasterSocketPath(
  target: SshTargetConfig,
  baseTmpDir: string = tmpdir(),
): string | undefined {
  if (target.sshControlMaster !== true || process.platform === 'win32') {
    return undefined;
  }

  const { dir, socketPath } = deriveControlMasterPaths(target, baseTmpDir);
  if (!isValidSafeOptionPath(socketPath, true) || socketPath.length > MAX_CONTROL_SOCKET_PATH_CHARS) {
    throw new Error('Derived SSH ControlMaster socket path is invalid or exceeds length cap.');
  }

  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const stat = lstatSync(dir);
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new Error('SSH ControlMaster socket directory is not a regular directory.');
  }
  if (typeof process.getuid === 'function' && stat.uid !== process.getuid()) {
    throw new Error('SSH ControlMaster socket directory has unexpected owner.');
  }
  chmodSync(dir, 0o700);

  return socketPath;
}

/**
 * Builds hardened OpenSSH argv without invoking a local shell.
 */
export function buildSshArgv(
  target: SshTargetConfig,
  remoteCommand: string,
  timeoutMs: number,
  controlPath?: string,
): string[] {
  const connectTimeoutSec = Math.max(1, Math.min(60, Math.ceil(timeoutMs / 1000)));
  const argv: string[] = [
    '-o',
    'BatchMode=yes',
    '-o',
    `StrictHostKeyChecking=${target.strictHostKeyChecking}`,
    '-o',
    `ConnectTimeout=${connectTimeoutSec}`,
    '-o',
    'ServerAliveInterval=30',
    '-o',
    'ServerAliveCountMax=3',
  ];

  if (target.privateKeyPath) {
    argv.push('-o', 'IdentitiesOnly=yes', '-i', target.privateKeyPath);
  }

  if (target.knownHostsPath) {
    argv.push('-o', `UserKnownHostsFile=${target.knownHostsPath}`);
  }

  if (target.sshControlMaster === true && process.platform !== 'win32') {
    const effectiveControlPath = controlPath ?? deriveControlMasterPaths(target).socketPath;
    if (!isValidSafeOptionPath(effectiveControlPath, true)) {
      throw new Error('Invalid SSH ControlPath.');
    }
    argv.push(
      '-o',
      'ControlMaster=auto',
      '-o',
      'ControlPersist=60',
      '-o',
      `ControlPath=${effectiveControlPath}`,
    );
  }

  argv.push('-p', String(target.port));
  argv.push('--', `${target.user}@${target.host}`, remoteCommand);

  return argv;
}

export function buildSshControlExitArgv(target: SshTargetConfig, controlPath: string): string[] {
  return [
    '-o',
    'BatchMode=yes',
    '-o',
    `ControlPath=${controlPath}`,
    '-O',
    'exit',
    '-p',
    String(target.port),
    '--',
    `${target.user}@${target.host}`,
  ];
}
