import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { isIPv4 } from 'node:net';
import { getHestiaExitCode } from '../catalog/exit-codes.js';
import type { SshTargetConfig } from '../config/env.js';
import { assertSafeOverlayCommandDefinition } from '../config/overlay.js';
import { buildRemoteHestiaCommand, posixQuote } from '../security/posix-quote.js';
import { collectTargetSecrets, redactError, redactText } from '../security/redact.js';
import {
  DIAGNOSTIC_LOG_IDS,
  STATIC_HEALTH_CHECK_IDS,
  type DiagnosticLogId,
  type StaticHealthCheckId,
} from '../security/types.js';
import { validateArgValue } from '../security/validators.js';
import { safeJsonParse, UnsafeJsonKeyError } from './api-transport.js';
import type {
  DiagnosticLogRequest,
  DiagnosticLogSearchRequest,
  ExecutionRequest,
  ExecutionResult,
  Fail2banJailRequest,
  FleetHostSummaryRequest,
  HealthCheckResult,
  HestiaTransport,
  MailDnsDeliverabilityRequest,
  OverlayExecutionRequest,
  OverlayStatusReadRequest,
  StaticHealthCheckRequest,
  ToolkitExecutionRequest,
  VhostHttpProbeBatchRequest,
  VhostHttpProbeRequest,
  WordPressAuditRequest,
} from './types.js';

const OVERLAY_ABS_PATH_REGEX = /^\/[a-zA-Z0-9._/-]+$/;
const PHP_FPM_VERSION_REGEX = /^(?:7\.4|8\.[0-6])$/;
const FAIL2BAN_JAIL_REGEX = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const MAX_DIAGNOSTIC_LOG_BYTES = 131_072;
const DEFAULT_SSH_MAX_CONCURRENT = 4;
const MAX_SSH_CONCURRENT = 16;
const DEFAULT_SSH_READ_RETRIES = 1;
const MAX_SSH_READ_RETRIES = 2;
const MAX_SSH_QUEUE_LENGTH = 64;
const MAX_SEMAPHORE_ACQUIRE_TIMEOUT_MS = 30_000;
const VHOST_BATCH_MAX_DOMAINS = 8;
const HARDCODED_DNSBL_ZONES = [
  'zen.spamhaus.org',
  'bl.spamcop.net',
  'b.barracudacentral.org',
] as const;
const FIXED_DIAGNOSTIC_LOG_PATHS: Readonly<Partial<Record<DiagnosticLogId, string>>> = {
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
const ALLOWED_TOOLKIT_SCRIPTS = new Set([
  'v-verify-backups',
  'v-security-audit',
  'v-system-report',
  'v-mail-forward-policy',
  'v-optimize-fail2ban',
  'v-optimize-logrotate',
  'v-patch-nginx-txt-nocache',
  'v-github-mirror',
  'v-restic-manager',
  'v-harden-server',
  'v-fix-web-permissions',
  'v-clean-garbage',
]);

// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;
const SSH_USER_REGEX = /^[a-zA-Z_][a-zA-Z0-9._-]{0,31}$/;
const SSH_HOST_REGEX = /^[a-zA-Z0-9:][a-zA-Z0-9._:-]{0,252}$/;

export interface SshProcessResult {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly truncated?: boolean;
}

export interface SshRunnerOptions {
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export type SshCommandRunner = (
  file: string,
  args: readonly string[],
  options: SshRunnerOptions,
) => Promise<SshProcessResult>;

interface StaticHealthCheckDefinition {
  readonly command: string | ((sudoPrefix: string) => string);
  readonly needsSudo: boolean;
  readonly label: string;
}

const STATIC_HEALTH_CHECKS: Readonly<Record<StaticHealthCheckId, StaticHealthCheckDefinition>> = {
  nginx_test: {
    command: 'nginx -t',
    needsSudo: true,
    label: 'Nginx configuration syntax check',
  },
  apache_test: {
    command: 'apache2ctl -t',
    needsSudo: true,
    label: 'Apache configuration syntax check',
  },
  fail2ban_test: {
    command: 'fail2ban-client ping',
    needsSudo: true,
    label: 'Fail2ban daemon responsiveness check',
  },
  crowdsec_test: {
    command: 'crowdsec -t',
    needsSudo: true,
    label: 'CrowdSec configuration syntax check',
  },
  sshd_test: {
    command: 'sshd -t',
    needsSudo: true,
    label: 'OpenSSH daemon configuration check',
  },
  hestia_conf_version: {
    command: "grep -E '^VERSION=' /usr/local/hestia/conf/hestia.conf",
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
    command: 'head -c 4096 -- /var/log/hestia/hestia-tools-version-hold.state 2>/dev/null || true',
    needsSudo: false,
    label: 'Toolkit version-gate hold file check',
  },
  host_resources: {
    command:
      "echo '---UPTIME---'; uptime; echo '---DISK---'; df -hP /; echo '---MEMORY---'; free -m; echo '---FAILED_UNITS---'; systemctl list-units --type=service --state=failed --no-legend --no-pager 2>/dev/null || true",
    needsSudo: false,
    label: 'Host uptime, disk, memory, and failed systemd units check',
  },
  exim_queue_count: {
    command: (sudoPrefix) => `(${sudoPrefix}exim -bpc 2>/dev/null || ${sudoPrefix}exim4 -bpc)`,
    needsSudo: true,
    label: 'Exim mail queue count check',
  },
  exim_queue_summary: {
    command: (sudoPrefix) =>
      `(${sudoPrefix}exim -bp 2>/dev/null || ${sudoPrefix}exim4 -bp) | head -n 50`,
    needsSudo: true,
    label: 'Exim mail queue summary check',
  },
  toolkit_backup_verify_status: {
    command: 'head -c 8192 -- /var/log/hestia/backup-verify.status 2>/dev/null || true',
    needsSudo: false,
    label: 'Toolkit backup verification status file check',
  },
  security_posture: {
    command: (sudoPrefix) =>
      [
        "echo '---SSHD---'",
        `(${sudoPrefix}sshd -T 2>/dev/null | grep -E '^(maxauthtries|passwordauthentication|permitrootlogin|pubkeyauthentication|clientaliveinterval)\\b' || true)`,
        "echo '---SYSCTL---'",
        `(${sudoPrefix}sysctl net.ipv4.tcp_congestion_control net.ipv4.tcp_syncookies net.ipv4.conf.all.rp_filter net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.all.accept_source_route fs.suid_dumpable kernel.panic vm.swappiness 2>/dev/null || true)`,
        "echo '---IPV6_GUARD---'",
        `(${sudoPrefix}nft list table ip6 hestia_ipv6_guard 2>/dev/null | head -n 40 || true)`,
        "echo '---APT_UPGRADES---'",
        `apt_inst=$(apt-get -s upgrade 2>/dev/null | grep -E '^Inst ' || true); printf 'pending=%s\\nsecurity=%s\\n' "$(printf '%s\\n' "$apt_inst" | grep -c '^Inst ' || true)" "$(printf '%s\\n' "$apt_inst" | grep -ci security || true)"`,
      ].join('; '),
    needsSudo: true,
    label: 'Host SSHD, sysctl, IPv6 guard, and APT security posture check',
  },
  crowdsec_status: {
    command: (sudoPrefix) =>
      `if command -v cscli >/dev/null 2>&1; then echo '---DECISIONS---'; (${sudoPrefix}cscli decisions list -o json 2>/dev/null || echo '[]'); echo '---BOUNCERS---'; (${sudoPrefix}cscli bouncers list -o json 2>/dev/null || echo '[]'); echo '---ALERTS---'; (${sudoPrefix}cscli alerts list -l 20 -o json 2>/dev/null || echo '[]'); else echo 'CROWDSEC_NOT_INSTALLED'; fi`,
    needsSudo: true,
    label: 'CrowdSec decisions, bouncers, and alerts status check',
  },
  fail2ban_status: {
    command: (sudoPrefix) => `${sudoPrefix}fail2ban-client status 2>/dev/null || echo 'FAIL2BAN_UNAVAILABLE'`,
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
    command: (sudoPrefix) =>
      `(c=0; for f in /var/log/nginx/domains/*.log /var/log/apache2/domains/*.log; do case "$f" in *.error.log) continue;; esac; [ -f "$f" ] || continue; c=$((c+1)); [ "$c" -gt 50 ] && break; ${sudoPrefix}tail -n 2000 -- "$f" 2>/dev/null || true; done) | tail -n 2000 | awk '{ total++; if ($0 ~ /" 5[0-9][0-9] /) s5xx++; if ($0 ~ /wp-login\\.php/) wplogin++; if ($0 ~ /xmlrpc\\.php/) xmlrpc++; if ($1 ~ /^[0-9a-fA-F.:]+$/) ips[$1]++; } END { printf "total_lines=%d\\nstatus_5xx=%d\\nwp_login_hits=%d\\nxmlrpc_hits=%d\\n---TOP_IPS---\\n", total+0, s5xx+0, wplogin+0, xmlrpc+0; for (i=1; i<=10; i++) { max=0; best=""; for (ip in ips) { if (ips[ip] > max) { max=ips[ip]; best=ip; } } if (best == "") break; printf "%d %s\\n", max, best; delete ips[best]; } }'`,
    needsSudo: true,
    label: 'Domain web access log attack digest check',
  },
  deep_host_diagnostics: {
    command: [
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
      "(journalctl -k --since \"24 hours ago\" --no-pager 2>/dev/null | grep -iE 'out of memory|killed process' | tail -n 20 || true)",
      "echo '---VARLOG---'",
      'du -sm /var/log 2>/dev/null || true',
    ].join('; '),
    needsSudo: false,
    label: 'Deep host diagnostics (inodes, mounts, PSI, NTP, reboot, OOM, var/log size)',
  },
  threat_hunt_snapshot: {
    command: (sudoPrefix) =>
      [
        "echo '---SOCKETS---'",
        `${sudoPrefix}ss -tulnp 2>/dev/null || true`,
        "echo '---FILELESS---'",
        `(${sudoPrefix}readlink /proc/[0-9]*/exe 2>/dev/null | grep -E 'memfd:|/(tmp|var/tmp|dev/shm|run)/.*\\(deleted\\)' | head -n 30 || true)`,
        "echo '---KTHREAD_MASQ---'",
        `${sudoPrefix}awk 'FNR==1 { if (name ~ /^\\[(kworker|kthreadd|rcu_|migration\\/)/ && ppid != 2 && pid != 2) { print pid, ppid, name; c++; if (c >= 20) { done=1; exit } } name=""; pid=""; ppid="" } /^Name:/ { v=$0; sub(/^Name:[ \\t]*/, "", v); name=v } /^Pid:/ { pid=$2 } /^PPid:/ { ppid=$2 } END { if (!done && c < 20 && name ~ /^\\[(kworker|kthreadd|rcu_|migration\\/)/ && ppid != 2 && pid != 2) { print pid, ppid, name } }' /proc/[0-9]*/status 2>/dev/null || true`,
        "echo '---LD_PRELOAD---'",
        `(${sudoPrefix}test -e /etc/ld.so.preload && ${sudoPrefix}stat -c '%s %a %U:%G' /etc/ld.so.preload || echo 'NONE')`,
        "echo '---TMP_EXEC---'",
        `(${sudoPrefix}find /tmp /var/tmp /dev/shm -maxdepth 3 -type f -executable 2>/dev/null | head -n 30 || true)`,
        "echo '---UPLOADS_PHP---'",
        `(${sudoPrefix}find /home/*/web/*/public_html/wp-content/uploads -maxdepth 4 -type f -name '*.php' 2>/dev/null | head -n 50 || true)`,
        "echo '---PERSISTENCE_48H---'",
        `(${sudoPrefix}find /etc/cron.d /etc/systemd/system -maxdepth 2 -mtime -2 -type f 2>/dev/null | head -n 30 || true)`,
      ].join('; '),
    needsSudo: true,
    label: 'Metadata-only threat hunt snapshot',
  },
  mail_deliverability_host: {
    command: (sudoPrefix) =>
      [
        "echo '---PANICLOG_BYTES---'",
        `(${sudoPrefix}stat -c '%s' /var/log/exim4/paniclog 2>/dev/null || echo 0)`,
        "echo '---EXIM_FROZEN---'",
        `((${sudoPrefix}exim -bpr 2>/dev/null || ${sudoPrefix}exim4 -bpr 2>/dev/null || true) | grep -c '\\*\\*\\* frozen \\*\\*\\*' || true)`,
        "echo '---EXIM_QUEUE---'",
        `(${sudoPrefix}exim -bpc 2>/dev/null || ${sudoPrefix}exim4 -bpc 2>/dev/null || echo 0)`,
        "echo '---CLAMAV_MTIME---'",
        `clam=$(${sudoPrefix}stat -c '%Y' /var/lib/clamav/daily.cld /var/lib/clamav/daily.cvd 2>/dev/null | head -n 1); echo "\${clam:-0}"`,
        "echo '---HOST_IPS---'",
        'hostname -I 2>/dev/null || true',
      ].join('; '),
    needsSudo: true,
    label: 'Mail deliverability host queue, paniclog, ClamAV, and IP check',
  },
  mariadb_health: {
    command: (sudoPrefix) =>
      [
        "echo '---PING---'",
        `(${sudoPrefix}mariadb-admin ping 2>/dev/null || ${sudoPrefix}mysqladmin ping 2>/dev/null || true)`,
        "echo '---STATUS---'",
        `(${sudoPrefix}mariadb -NBe "SHOW GLOBAL STATUS WHERE Variable_name IN ('Threads_connected','Max_used_connections','Slow_queries','Uptime','Questions','Aborted_connects'); SHOW VARIABLES WHERE Variable_name='max_connections';" 2>/dev/null || ${sudoPrefix}mysql -NBe "SHOW GLOBAL STATUS WHERE Variable_name IN ('Threads_connected','Max_used_connections','Slow_queries','Uptime','Questions','Aborted_connects'); SHOW VARIABLES WHERE Variable_name='max_connections';" 2>/dev/null || true)`,
        "echo '---CRASHES_24H---'",
        `(${sudoPrefix}journalctl -u mariadb -u mysql --since "24 hours ago" --no-pager 2>/dev/null | grep -iE 'marked as crashed|corrupt|InnoDB: Error|Too many connections' | tail -n 20 || true)`,
      ].join('; '),
    needsSudo: true,
    label: 'MariaDB/MySQL daemon health, connections, and crash log check',
  },
  host_scorecard_probe: {
    command: (sudoPrefix) =>
      [
        "echo '---VERSION---'",
        "(grep -E '^VERSION=' /usr/local/hestia/conf/hestia.conf 2>/dev/null || true)",
        "echo '---RESOURCES---'",
        '(df -P / 2>/dev/null | tail -n 1 || true)',
        "echo '---MEMORY---'",
        '(free -m 2>/dev/null || true)',
        "echo '---FAILED_UNITS---'",
        '(systemctl list-units --type=service --state=failed --no-legend --no-pager 2>/dev/null || true)',
        "echo '---REBOOT---'",
        "([ -f /var/run/reboot-required ] && echo 'REBOOT_REQUIRED=yes' || echo 'REBOOT_REQUIRED=no')",
        "echo '---SSHD---'",
        `(${sudoPrefix}sshd -T 2>/dev/null | grep -E '^(maxauthtries|passwordauthentication|permitrootlogin|pubkeyauthentication|clientaliveinterval)\\b' || true)`,
        "echo '---SYSCTL---'",
        `(${sudoPrefix}sysctl net.ipv4.tcp_syncookies net.ipv4.conf.all.rp_filter net.ipv4.conf.all.accept_redirects fs.suid_dumpable 2>/dev/null || true)`,
        "echo '---IPV6_GUARD---'",
        `(${sudoPrefix}nft list table ip6 hestia_ipv6_guard 2>/dev/null | head -n 5 || true)`,
        "echo '---APT---'",
        `(apt_inst=$(apt-get -s upgrade 2>/dev/null | grep -E '^Inst ' || true); printf 'pending=%s\\nsecurity=%s\\n' "$(printf '%s\\n' "$apt_inst" | grep -c '^Inst ' || true)" "$(printf '%s\\n' "$apt_inst" | grep -ci security || true)")`,
        "echo '---EXIM---'",
        `printf 'paniclog_bytes=%s\\n' "$(${sudoPrefix}stat -c '%s' /var/log/exim4/paniclog 2>/dev/null || echo 0)"`,
        `printf 'queue_count=%s\\n' "$(${sudoPrefix}exim -bpc 2>/dev/null || ${sudoPrefix}exim4 -bpc 2>/dev/null || echo 0)"`,
        "echo '---SOCKETS---'",
        `(${sudoPrefix}ss -tuln 2>/dev/null || ss -tuln 2>/dev/null || true)`,
        "echo '---FAIL2BAN---'",
        `(${sudoPrefix}fail2ban-client status 2>/dev/null || echo 'FAIL2BAN_UNAVAILABLE')`,
        "echo '---CROWDSEC---'",
        `(if command -v cscli >/dev/null 2>&1; then ${sudoPrefix}cscli bouncers list -o json 2>/dev/null || echo '[]'; else echo 'CROWDSEC_NOT_INSTALLED'; fi)`,
        "echo '---MARIADB---'",
        `(${sudoPrefix}mariadb-admin ping 2>/dev/null || ${sudoPrefix}mysqladmin ping 2>/dev/null || true)`,
        "echo '---SERVICES---'",
        `(${sudoPrefix}/usr/local/hestia/bin/v-list-sys-services json 2>/dev/null || true)`,
        "echo '---BANS---'",
        `(${sudoPrefix}/usr/local/hestia/bin/v-list-firewall-ban json 2>/dev/null || true)`,
      ].join('; '),
    needsSudo: true,
    label: 'Batched host scorecard posture and health probe',
  },
  ops_snapshot_probe: {
    command: (sudoPrefix) =>
      [
        "echo '---VERSION---'",
        "(grep -E '^VERSION=' /usr/local/hestia/conf/hestia.conf 2>/dev/null || true)",
        "echo '---SERVICES---'",
        `(${sudoPrefix}/usr/local/hestia/bin/v-list-sys-services json 2>/dev/null || true)`,
        "echo '---SOCKETS---'",
        `(${sudoPrefix}ss -tuln 2>/dev/null || ss -tuln 2>/dev/null || true)`,
        "echo '---SSHD---'",
        `(${sudoPrefix}sshd -T 2>/dev/null | grep -E '^(maxauthtries|passwordauthentication|permitrootlogin|pubkeyauthentication|clientaliveinterval)\\b' || true)`,
        "echo '---SYSCTL---'",
        `(${sudoPrefix}sysctl net.ipv4.tcp_congestion_control net.ipv4.tcp_syncookies net.ipv4.conf.all.rp_filter net.ipv4.conf.all.accept_redirects fs.suid_dumpable 2>/dev/null || true)`,
        "echo '---FAIL2BAN_COUNTS---'",
        `(if ${sudoPrefix}fail2ban-client status >/dev/null 2>&1; then jails=$(${sudoPrefix}fail2ban-client status 2>/dev/null | awk -F: '/Jail list:/ {print $2}' | tr ',' ' '); for j in $jails; do [ -n "$j" ] || continue; cnt=$(${sudoPrefix}fail2ban-client status "$j" 2>/dev/null | awk -F: '/Currently banned:/ {print $2}' | tr -d ' \\t\\r'); printf '%s=%s\\n' "$j" "\${cnt:-0}"; done; else echo 'FAIL2BAN_UNAVAILABLE'; fi)`,
        "echo '---CROWDSEC_BOUNCERS---'",
        `(if command -v cscli >/dev/null 2>&1; then ${sudoPrefix}cscli bouncers list -o json 2>/dev/null || echo '[]'; else echo 'CROWDSEC_NOT_INSTALLED'; fi)`,
        "echo '---DOMAINS---'",
        `(users=$(${sudoPrefix}/usr/local/hestia/bin/v-list-users plain 2>/dev/null | awk '{print $1}' | head -n 50 || true); for u in $users; do [ -n "$u" ] || continue; printf '__USER__=%s\\n' "$u"; ${sudoPrefix}/usr/local/hestia/bin/v-list-web-domains "$u" json 2>/dev/null || echo '{}'; done)`,
        "echo '---APT---'",
        `(apt_inst=$(apt-get -s upgrade 2>/dev/null | grep -E '^Inst ' || true); printf 'pending=%s\\nsecurity=%s\\n' "$(printf '%s\\n' "$apt_inst" | grep -c '^Inst ' || true)" "$(printf '%s\\n' "$apt_inst" | grep -ci security || true)")`,
        "echo '---REBOOT---'",
        "([ -f /var/run/reboot-required ] && echo 'REBOOT_REQUIRED=yes' || echo 'REBOOT_REQUIRED=no')",
      ].join('; '),
    needsSudo: true,
    label: 'Batched baseline operations snapshot probe',
  },
};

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

function normalizeMaxOutputBytes(maxBytes: number): number {
  return Number.isFinite(maxBytes) && maxBytes >= 1 ? Math.trunc(maxBytes) : 1_048_576;
}

function capBuffers(
  stdoutBuf: Buffer,
  stderrBuf: Buffer,
  maxBytes: number,
  forceTruncated = false,
): { readonly stdout: string; readonly stderr: string; readonly truncated: boolean } {
  const safeMaxBytes = normalizeMaxOutputBytes(maxBytes);
  const totalBytes = stdoutBuf.byteLength + stderrBuf.byteLength;
  if (!forceTruncated && totalBytes <= safeMaxBytes) {
    return {
      stdout: stdoutBuf.toString('utf8'),
      stderr: stderrBuf.toString('utf8'),
      truncated: false,
    };
  }

  const stdoutSlice = stdoutBuf.subarray(0, safeMaxBytes);
  const remaining = Math.max(0, safeMaxBytes - stdoutSlice.byteLength);
  const stderrSlice = stderrBuf.subarray(0, remaining);

  return {
    stdout: stdoutSlice.toString('utf8'),
    stderr: stderrSlice.toString('utf8'),
    truncated: true,
  };
}

export const defaultSshCommandRunner: SshCommandRunner = (
  file,
  args,
  options,
) => {
  const safeMaxBytes = normalizeMaxOutputBytes(options.maxOutputBytes);
  return new Promise((resolve, reject) => {
    execFile(
      file,
      [...args],
      {
        shell: false,
        timeout: options.timeoutMs,
        killSignal: 'SIGTERM',
        maxBuffer: Math.max(safeMaxBytes + 1024, 1024),
        encoding: 'buffer',
      },
      (error, stdoutBuf, stderrBuf) => {
        const out = Buffer.isBuffer(stdoutBuf) ? stdoutBuf : Buffer.from(stdoutBuf ?? '');
        const err = Buffer.isBuffer(stderrBuf) ? stderrBuf : Buffer.from(stderrBuf ?? '');

        if (!error) {
          const capped = capBuffers(out, err, safeMaxBytes, false);
          resolve({
            exitCode: 0,
            stdout: capped.stdout,
            stderr: capped.stderr,
            truncated: capped.truncated,
          });
          return;
        }

        const execErr = error as NodeJS.ErrnoException & {
          killed?: boolean;
          signal?: string | null;
          code?: string | number;
        };

        if (execErr.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') {
          const capped = capBuffers(out, err, safeMaxBytes, true);
          const stderrOverflowed =
            err.byteLength >= safeMaxBytes || (err.byteLength > 0 && out.byteLength === 0);
          resolve({
            exitCode: stderrOverflowed ? 1 : 0,
            stdout: capped.stdout,
            stderr: capped.stderr,
            truncated: true,
          });
          return;
        }

        if (execErr.killed && execErr.signal === 'SIGTERM') {
          reject(new Error(`SSH command timed out after ${options.timeoutMs}ms.`));
          return;
        }

        if (typeof execErr.code === 'number') {
          const capped = capBuffers(out, err, safeMaxBytes, false);
          resolve({
            exitCode: execErr.code,
            stdout: capped.stdout,
            stderr: capped.stderr,
            truncated: capped.truncated,
          });
          return;
        }

        reject(error);
      },
    );
  });
};

function collectRequestSecrets(
  target: SshTargetConfig,
  request: ExecutionRequest,
): string[] {
  const secrets = collectTargetSecrets(target);
  for (let i = 0; i < request.args.length; i += 1) {
    const raw = request.args[i];
    const redacted = request.redactedArgs[i];
    if (raw !== undefined && redacted !== undefined && raw !== redacted) {
      secrets.push(raw);
    }
  }
  return secrets;
}

function buildSshArgv(
  target: SshTargetConfig,
  remoteCommand: string,
  timeoutMs: number,
): string[] {
  const connectTimeoutSec = Math.max(1, Math.min(60, Math.ceil(timeoutMs / 1000)));
  const argv: string[] = [
    '-o',
    'BatchMode=yes',
    '-o',
    `StrictHostKeyChecking=${target.strictHostKeyChecking}`,
    '-o',
    `ConnectTimeout=${connectTimeoutSec}`,
  ];

  if (target.privateKeyPath) {
    argv.push('-o', 'IdentitiesOnly=yes', '-i', target.privateKeyPath);
  }

  if (target.knownHostsPath) {
    argv.push('-o', `UserKnownHostsFile=${target.knownHostsPath}`);
  }

  argv.push('-p', String(target.port));
  argv.push('--', `${target.user}@${target.host}`, remoteCommand);

  return argv;
}

function clampInt(value: number | undefined, fallback: number, min: number, max: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    return fallback;
  }
  return Math.max(min, Math.min(max, Math.trunc(value)));
}

function delayMs(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

interface SemaphoreWaiter {
  readonly resolve: () => void;
  readonly reject: (err: Error) => void;
  readonly timer: ReturnType<typeof setTimeout>;
}

export class SshHestiaTransport implements HestiaTransport {
  public readonly kind = 'ssh' as const;
  public readonly targetId: string;
  private readonly target: SshTargetConfig;
  private readonly runner: SshCommandRunner;
  private readonly maxConcurrent: number;
  private readonly readRetries: number;
  private activeCount = 0;
  private closed = false;
  private readonly waiters: SemaphoreWaiter[] = [];

  constructor(
    target: SshTargetConfig,
    runner: SshCommandRunner = defaultSshCommandRunner,
  ) {
    validateSshTargetConfig(target);
    this.target = target;
    this.targetId = target.id;
    this.runner = runner;
    this.maxConcurrent = clampInt(
      target.sshMaxConcurrent ?? target.policy.sshMaxConcurrent,
      DEFAULT_SSH_MAX_CONCURRENT,
      1,
      MAX_SSH_CONCURRENT,
    );
    this.readRetries = clampInt(
      target.sshReadRetries ?? target.policy.sshReadRetries,
      DEFAULT_SSH_READ_RETRIES,
      0,
      MAX_SSH_READ_RETRIES,
    );
  }

  private acquireSemaphoreSlot(timeoutMs: number): Promise<void> {
    if (this.closed) {
      return Promise.reject(new Error(`SSH transport for target "${this.targetId}" is closed.`));
    }
    if (this.activeCount < this.maxConcurrent) {
      this.activeCount += 1;
      return Promise.resolve();
    }
    if (this.waiters.length >= MAX_SSH_QUEUE_LENGTH) {
      return Promise.reject(
        new Error(
          `SSH concurrency queue limit (${MAX_SSH_QUEUE_LENGTH}) exceeded for target "${this.targetId}".`,
        ),
      );
    }

    const acquireTimeoutMs = Math.max(
      1,
      Math.min(
        Number.isFinite(timeoutMs) ? Math.trunc(timeoutMs) : MAX_SEMAPHORE_ACQUIRE_TIMEOUT_MS,
        MAX_SEMAPHORE_ACQUIRE_TIMEOUT_MS,
      ),
    );

    return new Promise<void>((resolve, reject) => {
      const waiter: SemaphoreWaiter = {
        resolve,
        reject,
        timer: setTimeout(() => {
          const idx = this.waiters.indexOf(waiter);
          if (idx >= 0) {
            this.waiters.splice(idx, 1);
          }
          reject(
            new Error(
              `Timed out waiting for SSH concurrency slot on target "${this.targetId}" after ${acquireTimeoutMs}ms.`,
            ),
          );
        }, acquireTimeoutMs),
      };
      this.waiters.push(waiter);
    });
  }

  private releaseSemaphoreSlot(): void {
    if (this.closed) {
      this.activeCount = Math.max(0, this.activeCount - 1);
      return;
    }
    const next = this.waiters.shift();
    if (next) {
      clearTimeout(next.timer);
      next.resolve();
      return;
    }
    this.activeCount = Math.max(0, this.activeCount - 1);
  }

  private async runRunnerWithPolicy(
    sshArgv: readonly string[],
    options: SshRunnerOptions,
    allowRetry: boolean,
  ): Promise<SshProcessResult> {
    const maxRetries = allowRetry ? this.readRetries : 0;
    let attempt = 0;

    while (true) {
      await this.acquireSemaphoreSlot(options.timeoutMs);
      let result: SshProcessResult;
      try {
        result = await this.runner('ssh', sshArgv, options);
      } finally {
        this.releaseSemaphoreSlot();
      }

      const canRetry =
        allowRetry &&
        attempt < maxRetries &&
        result.exitCode === 255 &&
        !result.truncated &&
        !this.closed;
      if (!canRetry) {
        return result;
      }

      const backoffMs =
        attempt === 0
          ? 150 + Math.floor(Math.random() * 151)
          : 350 + Math.floor(Math.random() * 251);
      attempt += 1;
      await delayMs(backoffMs);
      if (this.closed) {
        throw new Error(`SSH transport for target "${this.targetId}" is closed.`);
      }
    }
  }

  public async close(): Promise<void> {
    this.closed = true;
    while (this.waiters.length > 0) {
      const waiter = this.waiters.shift()!;
      clearTimeout(waiter.timer);
      waiter.reject(
        new Error(
          `SSH transport for target "${this.targetId}" was closed while waiting for an execution slot.`,
        ),
      );
    }
  }

  private async runRemoteAndFormat(options: {
    readonly commandLabel: string;
    readonly remoteCommand: string;
    readonly timeoutMs: number;
    readonly maxOutputBytes: number;
    readonly extraSecrets: readonly string[];
    readonly allowRetry?: boolean;
  }): Promise<ExecutionResult> {
    const startedAt = Date.now();
    const sshArgv = buildSshArgv(this.target, options.remoteCommand, options.timeoutMs);

    try {
      const result = await this.runRunnerWithPolicy(
        sshArgv,
        {
          timeoutMs: options.timeoutMs,
          maxOutputBytes: options.maxOutputBytes,
        },
        options.allowRetry === true,
      );

      const truncated = Boolean(result.truncated);
      const stdout = redactText(result.stdout, options.extraSecrets);
      const stderr = redactText(result.stderr, options.extraSecrets);
      const exitCode = result.exitCode;
      const exitCodeInfo = getHestiaExitCode(exitCode);
      const ok = exitCode === 0;

      let parsedJson: unknown;
      const trimmed = stdout.trim();
      if (!truncated && (trimmed.startsWith('{') || trimmed.startsWith('['))) {
        try {
          parsedJson = safeJsonParse(trimmed);
        } catch (err) {
          if (err instanceof UnsafeJsonKeyError) {
            throw err;
          }
          parsedJson = undefined;
        }
      }

      return {
        ok,
        transport: 'ssh',
        targetId: this.targetId,
        command: options.commandLabel,
        exitCode,
        exitCodeInfo,
        stdout,
        stderr,
        ...(parsedJson !== undefined ? { parsedJson } : {}),
        truncated,
        durationMs: Date.now() - startedAt,
      };
    } catch (err) {
      throw new Error(redactError(err, options.extraSecrets));
    }
  }

  public async execute(request: ExecutionRequest): Promise<ExecutionResult> {
    const extraSecrets = collectRequestSecrets(this.target, request);
    const remoteCommand = buildRemoteHestiaCommand({
      commandName: request.command.name,
      args: request.args,
      binDir: this.target.binDir,
      execMode: this.target.sshExecMode,
    });

    return this.runRemoteAndFormat({
      commandLabel: request.command.name,
      remoteCommand,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: request.maxOutputBytes,
      extraSecrets,
      allowRetry: request.command.risk === 'read',
    });
  }

  public async executeToolkitCommand(
    request: ToolkitExecutionRequest,
  ): Promise<ExecutionResult> {
    if (!ALLOWED_TOOLKIT_SCRIPTS.has(request.scriptName)) {
      throw new Error(`Disallowed toolkit script: ${request.scriptName}`);
    }
    const remoteCommand = buildRemoteHestiaCommand({
      commandName: request.scriptName,
      args: request.args,
      binDir: this.target.binDir,
      execMode: this.target.sshExecMode,
    });

    return this.runRemoteAndFormat({
      commandLabel: request.scriptName,
      remoteCommand,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: request.maxOutputBytes,
      extraSecrets: collectTargetSecrets(this.target),
    });
  }

  public async executeOverlayCommand(
    request: OverlayExecutionRequest,
  ): Promise<ExecutionResult> {
    if (
      !OVERLAY_ABS_PATH_REGEX.test(request.binaryPath) ||
      request.binaryPath.includes('..') ||
      request.binaryPath.includes('//')
    ) {
      throw new Error(`Disallowed overlay binary path: ${request.binaryPath}`);
    }
    assertSafeOverlayCommandDefinition(
      { name: request.name, binaryPath: request.binaryPath },
      [this.target.binDir],
    );
    const prefix = this.target.sshExecMode === 'sudo' ? 'sudo -n ' : '';
    const quotedArgs = request.args.map((arg) => posixQuote(arg));
    const remoteCommand =
      quotedArgs.length > 0
        ? `${prefix}${request.binaryPath} ${quotedArgs.join(' ')}`
        : `${prefix}${request.binaryPath}`;

    return this.runRemoteAndFormat({
      commandLabel: request.name,
      remoteCommand,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: request.maxOutputBytes,
      extraSecrets: collectTargetSecrets(this.target),
    });
  }

  public async readOverlayStatusFile(
    request: OverlayStatusReadRequest,
  ): Promise<ExecutionResult> {
    if (
      !OVERLAY_ABS_PATH_REGEX.test(request.path) ||
      request.path.includes('..') ||
      request.path.includes('//')
    ) {
      throw new Error(`Disallowed overlay status path: ${request.path}`);
    }
    const rawMaxBytes = Number.isFinite(request.maxBytes) ? request.maxBytes : 16_384;
    const boundedBytes = Math.max(64, Math.min(65_536, Math.trunc(rawMaxBytes)));
    const prefix = this.target.sshExecMode === 'sudo' ? 'sudo -n ' : '';
    const remoteCommand = `${prefix}head -c ${boundedBytes} -- ${posixQuote(request.path)}`;

    return this.runRemoteAndFormat({
      commandLabel: `read:${request.name}`,
      remoteCommand,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: boundedBytes,
      extraSecrets: collectTargetSecrets(this.target),
      allowRetry: true,
    });
  }

  public async runStaticHealthCheck(
    request: StaticHealthCheckRequest,
  ): Promise<HealthCheckResult> {
    if (!STATIC_HEALTH_CHECK_IDS.includes(request.checkId)) {
      throw new Error(`Unknown static health check: ${String(request.checkId)}`);
    }

    const def = STATIC_HEALTH_CHECKS[request.checkId];
    const sudoPrefix = this.target.sshExecMode === 'sudo' && def.needsSudo ? 'sudo -n ' : '';
    const remoteCommand =
      typeof def.command === 'function' ? def.command(sudoPrefix) : `${sudoPrefix}${def.command}`;

    const sshArgv = buildSshArgv(this.target, remoteCommand, request.timeoutMs);
    const startedAt = Date.now();
    const targetSecrets = collectTargetSecrets(this.target);

    try {
      const result = await this.runRunnerWithPolicy(
        sshArgv,
        {
          timeoutMs: request.timeoutMs,
          maxOutputBytes: request.maxOutputBytes,
        },
        true,
      );

      const stdout = redactText(result.stdout, targetSecrets);
      const stderr = redactText(result.stderr, targetSecrets);
      const ok = result.exitCode === 0;
      const statusText = ok ? 'passed' : `failed (exit ${result.exitCode})`;

      return {
        ok,
        checkId: request.checkId,
        targetId: this.targetId,
        transport: 'ssh',
        exitCode: result.exitCode,
        summary: `${def.label} ${statusText}.`,
        stdout,
        stderr,
        truncated: Boolean(result.truncated),
        durationMs: Date.now() - startedAt,
      };
    } catch (err) {
      throw new Error(redactError(err, targetSecrets));
    }
  }

  private resolveDiagnosticLogTarget(request: {
    readonly logId: DiagnosticLogId;
    readonly domain?: string;
    readonly phpVersion?: string;
  }):
    | { readonly kind: 'fixed'; readonly quotedPath: string }
    | {
        readonly kind: 'domain-pair';
        readonly nginxQuoted: string;
        readonly apacheQuoted: string;
        readonly allowMissing: boolean;
      }
    | { readonly kind: 'php-fpm-latest' } {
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

  public async readDiagnosticLog(
    request: DiagnosticLogRequest,
  ): Promise<ExecutionResult> {
    const target = this.resolveDiagnosticLogTarget(request);
    const rawLines = Number.isFinite(request.lines) ? Math.trunc(request.lines) : 50;
    const boundedLines = Math.max(1, Math.min(200, rawLines));
    const boundedBytes = Math.min(
      normalizeMaxOutputBytes(request.maxOutputBytes),
      MAX_DIAGNOSTIC_LOG_BYTES,
    );
    const prefix = this.target.sshExecMode === 'sudo' ? 'sudo -n ' : '';

    let remoteCommand: string;
    if (target.kind === 'domain-pair') {
      const fallback = target.allowMissing
        ? `${prefix}tail -n ${boundedLines} -- ${target.apacheQuoted} 2>/dev/null || true`
        : `${prefix}tail -n ${boundedLines} -- ${target.apacheQuoted}`;
      remoteCommand = `(${prefix}tail -n ${boundedLines} -- ${target.nginxQuoted} 2>/dev/null || ${fallback}) | head -c ${boundedBytes}`;
    } else if (target.kind === 'php-fpm-latest') {
      remoteCommand = `log_file=$(ls -1t /var/log/php*-fpm.log 2>/dev/null | head -n 1); if [ -n "$log_file" ]; then ${prefix}tail -n ${boundedLines} -- "$log_file" | head -c ${boundedBytes}; else printf 'No PHP-FPM log file found under /var/log/php*-fpm.log.\\n' >&2; exit 1; fi`;
    } else {
      remoteCommand = `${prefix}tail -n ${boundedLines} -- ${target.quotedPath} | head -c ${boundedBytes}`;
    }

    return this.runRemoteAndFormat({
      commandLabel: `log:${request.logId}`,
      remoteCommand,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: boundedBytes,
      extraSecrets: collectTargetSecrets(this.target),
      allowRetry: true,
    });
  }

  public async searchDiagnosticLog(
    request: DiagnosticLogSearchRequest,
  ): Promise<ExecutionResult> {
    const target = this.resolveDiagnosticLogTarget(request);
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
    const boundedBytes = Math.min(
      normalizeMaxOutputBytes(request.maxOutputBytes),
      MAX_DIAGNOSTIC_LOG_BYTES,
    );
    const prefix = this.target.sshExecMode === 'sudo' ? 'sudo -n ' : '';
    const quotedQuery = posixQuote(request.query);

    let remoteCommand: string;
    if (target.kind === 'domain-pair') {
      const apacheTail = target.allowMissing
        ? `${prefix}grep -F -i -- ${quotedQuery} ${target.apacheQuoted} 2>/dev/null || true`
        : `${prefix}grep -F -i -- ${quotedQuery} ${target.apacheQuoted}`;
      remoteCommand = `(${prefix}grep -F -i -- ${quotedQuery} ${target.nginxQuoted} 2>/dev/null; rc=$?; if [ "$rc" -eq 2 ]; then ${apacheTail}; fi) | tail -n ${boundedMatches} | head -c ${boundedBytes}`;
    } else if (target.kind === 'php-fpm-latest') {
      remoteCommand = `log_file=$(ls -1t /var/log/php*-fpm.log 2>/dev/null | head -n 1); if [ -n "$log_file" ]; then ${prefix}grep -F -i -- ${quotedQuery} "$log_file" | tail -n ${boundedMatches} | head -c ${boundedBytes}; else printf 'No PHP-FPM log file found under /var/log/php*-fpm.log.\\n' >&2; exit 1; fi`;
    } else {
      remoteCommand = `${prefix}grep -F -i -- ${quotedQuery} ${target.quotedPath} | tail -n ${boundedMatches} | head -c ${boundedBytes}`;
    }

    const result = await this.runRemoteAndFormat({
      commandLabel: `log-search:${request.logId}`,
      remoteCommand,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: boundedBytes,
      extraSecrets: collectTargetSecrets(this.target),
      allowRetry: true,
    });

    if (result.exitCode === 1 && result.stderr.trim().length === 0) {
      return {
        ...result,
        ok: true,
        exitCode: 0,
        exitCodeInfo: getHestiaExitCode(0),
        stdout: '',
      };
    }

    return result;
  }

  public async inspectFail2banJail(
    request: Fail2banJailRequest,
  ): Promise<ExecutionResult> {
    if (typeof request.jail !== 'string' || !FAIL2BAN_JAIL_REGEX.test(request.jail)) {
      throw new Error('Invalid Fail2Ban jail name.');
    }

    const prefix = this.target.sshExecMode === 'sudo' ? 'sudo -n ' : '';
    const remoteCommand = `${prefix}fail2ban-client status ${posixQuote(request.jail)}`;
    const boundedBytes = Math.min(
      normalizeMaxOutputBytes(request.maxOutputBytes),
      MAX_DIAGNOSTIC_LOG_BYTES,
    );

    return this.runRemoteAndFormat({
      commandLabel: `fail2ban:${request.jail}`,
      remoteCommand,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: boundedBytes,
      extraSecrets: collectTargetSecrets(this.target),
      allowRetry: true,
    });
  }

  public async auditWordPressDomain(
    request: WordPressAuditRequest,
  ): Promise<ExecutionResult> {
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

    const prefix = this.target.sshExecMode === 'sudo' ? 'sudo -n ' : '';
    const confDir = `/home/${userCheck.value}/conf/web/${domainCheck.value}`;
    const pubDir = `/home/${userCheck.value}/web/${domainCheck.value}/public_html`;
    const pubQuoted = posixQuote(pubDir);
    const xmlrpcSsl = posixQuote(`${confDir}/nginx.ssl.conf_xmlrpc`);
    const xmlrpcPlain = posixQuote(`${confDir}/nginx.conf_xmlrpc`);
    const wpConfig = posixQuote(`${pubDir}/wp-config.php`);
    const htaccess = posixQuote(`${pubDir}/.htaccess`);

    const remoteCommand = [
      `if ! ${prefix}test -d ${pubQuoted} 2>/dev/null; then`,
      "echo 'PUBLIC_HTML_MISSING';",
      'else',
      "echo '---XMLRPC---';",
      `(${prefix}test -e ${xmlrpcSsl} && echo 'ssl_xmlrpc=1' || echo 'ssl_xmlrpc=0');`,
      `(${prefix}test -e ${xmlrpcPlain} && echo 'plain_xmlrpc=1' || echo 'plain_xmlrpc=0');`,
      "echo '---STAT---';",
      `(${prefix}test -e ${wpConfig} && printf 'wp_config=%s\\n' "$(${prefix}stat -c '%a %U:%G' -- ${wpConfig} 2>/dev/null || echo 'unknown')" || echo 'wp_config=missing');`,
      `(${prefix}test -e ${htaccess} && printf 'htaccess=%s\\n' "$(${prefix}stat -c '%a %U:%G' -- ${htaccess} 2>/dev/null || echo 'unknown')" || echo 'htaccess=missing');`,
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

    return this.runRemoteAndFormat({
      commandLabel: `wp-audit:${userCheck.value}:${domainCheck.value}`,
      remoteCommand,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: boundedBytes,
      extraSecrets: collectTargetSecrets(this.target),
      allowRetry: true,
    });
  }

  private parseVhostProbePayload(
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

  public async probeVhostHttp(
    request: VhostHttpProbeRequest,
  ): Promise<ExecutionResult> {
    const domainCheck = validateArgValue('domain', request.domain ?? '');
    if (!domainCheck.ok || domainCheck.value.startsWith('*.')) {
      throw new Error(
        domainCheck.ok
          ? 'Wildcard domains are not allowed for vhost HTTP probe.'
          : `Invalid domain for vhost HTTP probe: ${domainCheck.error}`,
      );
    }

    const domain = domainCheck.value;
    const remoteCommand = `curl -sk --max-time 5 --max-filesize 65536 --resolve ${posixQuote(`${domain}:443:127.0.0.1`)} -w '\\n__VHOST_META__%{http_code}|%{time_total}' ${posixQuote(`https://${domain}/`)}`;
    const boundedBytes = Math.min(
      Math.max(normalizeMaxOutputBytes(request.maxOutputBytes), 70_000),
      MAX_DIAGNOSTIC_LOG_BYTES,
    );

    const raw = await this.runRemoteAndFormat({
      commandLabel: `vhost-probe:${domain}`,
      remoteCommand,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: boundedBytes,
      extraSecrets: collectTargetSecrets(this.target),
      allowRetry: true,
    });

    const summary = this.parseVhostProbePayload(domain, raw.stdout, '__VHOST_META__');

    return {
      ...raw,
      stdout: JSON.stringify(summary),
      parsedJson: summary,
    };
  }

  public async probeVhostHttpBatch(
    request: VhostHttpProbeBatchRequest,
  ): Promise<ExecutionResult> {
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
      const startMarker = `__VHOST_BATCH_${nonce}_START_${index}__`;
      const metaMarker = `__VHOST_BATCH_${nonce}_META_${index}__`;
      const endMarker = `__VHOST_BATCH_${nonce}_END_${index}__`;
      return [
        `printf '\\n%s\\n' ${posixQuote(startMarker)}`,
        `curl -sk --max-time 3 --connect-timeout 2 --max-filesize 65536 --resolve ${posixQuote(`${domain}:443:127.0.0.1`)} -w ${posixQuote(`\\n${metaMarker}%{http_code}|%{time_total}`)} ${posixQuote(`https://${domain}/`)} 2>/dev/null; rc=$?`,
        `printf '\\n%s%d__\\n' ${posixQuote(endMarker)} "$rc"`,
      ].join('; ');
    });

    const boundedBytes = Math.min(
      Math.max(normalizeMaxOutputBytes(request.maxOutputBytes), validatedDomains.length * 70_000),
      1_048_576,
    );

    const raw = await this.runRemoteAndFormat({
      commandLabel: `vhost-probe-batch:${validatedDomains.length}`,
      remoteCommand: snippets.join('; '),
      timeoutMs: request.timeoutMs,
      maxOutputBytes: boundedBytes,
      extraSecrets: collectTargetSecrets(this.target),
      allowRetry: true,
    });

    const results = validatedDomains.map((domain, index) => {
      const startMarker = `__VHOST_BATCH_${nonce}_START_${index}__`;
      const metaMarker = `__VHOST_BATCH_${nonce}_META_${index}__`;
      const endPrefix = `__VHOST_BATCH_${nonce}_END_${index}__`;

      const startIdx = raw.stdout.indexOf(startMarker);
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
      const endIdx = raw.stdout.indexOf(endPrefix, afterStart);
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

      const slice = raw.stdout.slice(afterStart, endIdx);
      const parsed = this.parseVhostProbePayload(domain, slice, metaMarker);
      return {
        ...parsed,
        missingMarker: false,
      };
    });

    const parsedJson = { results };
    return {
      ...raw,
      stdout: JSON.stringify(parsedJson),
      parsedJson,
    };
  }

  public async probeFleetHostSummary(
    request: FleetHostSummaryRequest,
  ): Promise<ExecutionResult> {
    const nonce = randomBytes(12).toString('hex');
    const verMarker = `__FLEET_VER_${nonce}__`;
    const svcMarker = `__FLEET_SVC_${nonce}__`;
    const banMarker = `__FLEET_BAN_${nonce}__`;
    const endMarker = `__FLEET_END_${nonce}__`;

    const svcCmd = buildRemoteHestiaCommand({
      commandName: 'v-list-sys-services',
      args: ['json'],
      binDir: this.target.binDir,
      execMode: this.target.sshExecMode,
    });
    const banCmd = buildRemoteHestiaCommand({
      commandName: 'v-list-firewall-ban',
      args: ['json'],
      binDir: this.target.binDir,
      execMode: this.target.sshExecMode,
    });

    const remoteCommand = [
      `printf '%s\\n' ${posixQuote(verMarker)}`,
      "grep -E '^VERSION=' /usr/local/hestia/conf/hestia.conf 2>/dev/null || true",
      `printf '\\n%s\\n' ${posixQuote(svcMarker)}`,
      `(${svcCmd} 2>/dev/null || printf '__FLEET_CMD_ERR__')`,
      `printf '\\n%s\\n' ${posixQuote(banMarker)}`,
      `(${banCmd} 2>/dev/null || printf '__FLEET_CMD_ERR__')`,
      `printf '\\n%s\\n' ${posixQuote(endMarker)}`,
    ].join('; ');

    const raw = await this.runRemoteAndFormat({
      commandLabel: 'fleet-host-summary',
      remoteCommand,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: normalizeMaxOutputBytes(request.maxOutputBytes),
      extraSecrets: collectTargetSecrets(this.target),
      allowRetry: true,
    });

    const extractBetween = (start: string, end: string): string | undefined => {
      const sIdx = raw.stdout.indexOf(start);
      if (sIdx < 0) return undefined;
      const from = sIdx + start.length;
      const eIdx = raw.stdout.indexOf(end, from);
      if (eIdx < 0) return undefined;
      return raw.stdout.slice(from, eIdx).trim();
    };

    const verSection = extractBetween(verMarker, svcMarker) ?? '';
    const svcSection = extractBetween(svcMarker, banMarker);
    const banSection = extractBetween(banMarker, endMarker);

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
          throw new Error(redactError(err, collectTargetSecrets(this.target)));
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
            throw new Error(redactError(err, collectTargetSecrets(this.target)));
          }
        }
      }
    }

    const summary = {
      detectedVersion,
      servicesOk,
      services,
      bansOk,
      activeBansCount,
    };

    return {
      ...raw,
      stdout: JSON.stringify(summary),
      parsedJson: summary,
    };
  }

  public async checkMailDnsDeliverability(
    request: MailDnsDeliverabilityRequest,
  ): Promise<ExecutionResult> {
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

    const raw = await this.runRemoteAndFormat({
      commandLabel: `mail-dns:${validatedDomain ?? validatedIpv4 ?? 'host'}`,
      remoteCommand: parts.join('; '),
      timeoutMs: request.timeoutMs,
      maxOutputBytes: boundedBytes,
      extraSecrets: collectTargetSecrets(this.target),
      allowRetry: true,
    });

    const sections: Record<string, string[]> = {};
    let currentHeader: string | undefined;
    for (const rawLine of raw.stdout.split(/\r?\n/)) {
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

    const parsedJson = {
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

    return {
      ...raw,
      parsedJson,
    };
  }

  public async detectVersion(timeoutMs = 10_000): Promise<string | null> {
    try {
      const result = await this.runStaticHealthCheck({
        targetId: this.targetId,
        checkId: 'hestia_conf_version',
        timeoutMs,
        maxOutputBytes: 4096,
      });

      if (!result.ok) {
        return null;
      }

      const match = result.stdout.match(
        /VERSION=['"]?([0-9]+\.[0-9]+\.[0-9]+[a-zA-Z0-9._-]*)['"]?/,
      );
      return match?.[1] ?? null;
    } catch {
      return null;
    }
  }
}
