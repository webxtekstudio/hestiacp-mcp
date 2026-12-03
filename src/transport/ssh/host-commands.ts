import { isIPv6 } from 'node:net';
import type { SshExecMode } from '../../config/env.js';
import { posixQuote } from '../../security/posix-quote.js';
import { isValidCanonicalIpv4, validateArgValue } from '../../security/validators.js';
import {
  HOST_DU_ROOTS,
  HOST_MUTABLE_SERVICES,
  HOST_SYSTEMD_UNITS,
  HOST_TLS_PORTS,
  type HostDuRoot,
  type HostJournalPriority,
  type HostJournalSince,
  type HostMutableService,
  type HostMutationRequest,
  type HostReadRequest,
  type HostSystemdUnit,
  type HostTlsPort,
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
  'Id,Description,LoadState,ActiveState,SubState,UnitFileState,MainPID,ExecMainCode,ExecMainStatus,ActiveEnterTimestamp,MemoryCurrent,TasksCurrent';

const JOURNAL_SINCE_MAP: Readonly<Record<HostJournalSince, string>> = {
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

const VACUUM_TIMES: ReadonlySet<HostVacuumTime> = new Set(['1d', '3d', '7d', '14d', '30d']);
const VACUUM_SIZES: ReadonlySet<HostVacuumSize> = new Set([
  '100M',
  '250M',
  '500M',
  '1G',
  '2G',
]);

const HOST_SYSTEMD_UNIT_SET: ReadonlySet<string> = new Set(HOST_SYSTEMD_UNITS);
const HOST_MUTABLE_SERVICE_SET: ReadonlySet<string> = new Set(HOST_MUTABLE_SERVICES);
const HOST_DU_ROOT_SET: ReadonlySet<string> = new Set(HOST_DU_ROOTS);
const HOST_TLS_PORT_SET: ReadonlySet<string> = new Set(HOST_TLS_PORTS);

const HOST_BINARIES = {
  systemctl: '/usr/bin/systemctl',
  journalctl: '/usr/bin/journalctl',
  ps: '/usr/bin/ps',
  df: '/usr/bin/df',
  du: '/usr/bin/du',
  sort: '/usr/bin/sort',
  head: '/usr/bin/head',
  tail: '/usr/bin/tail',
  grep: '/usr/bin/grep',
  stat: '/usr/bin/stat',
  ss: '/usr/bin/ss',
  aptGet: '/usr/bin/apt-get',
  aptMark: '/usr/bin/apt-mark',
  timeout: '/usr/bin/timeout',
  openssl: '/usr/bin/openssl',
  nginx: '/usr/sbin/nginx',
  apache2ctl: '/usr/sbin/apache2ctl',
  namedCheckconf: '/usr/sbin/named-checkconf',
  crowdsec: '/usr/bin/crowdsec',
  exim4: '/usr/sbin/exim4',
  exim: '/usr/sbin/exim',
  doveconf: '/usr/bin/doveconf',
  fail2banClient: '/usr/bin/fail2ban-client',
  cscli: '/usr/bin/cscli',
} as const;

function withSudo(execMode: SshExecMode, binaryPath: string): string {
  return execMode === 'sudo' ? `sudo -n ${binaryPath}` : binaryPath;
}

function ipBinaryExpr(args: string): string {
  return `(if [ -x /usr/sbin/ip ]; then /usr/sbin/ip ${args}; elif [ -x /sbin/ip ]; then /sbin/ip ${args}; else /usr/bin/ip ${args}; fi)`;
}

function clampBoundedInt(value: number, min: number, max: number, fallback: number): number {
  if (!Number.isFinite(value)) {
    return fallback;
  }
  return Math.max(min, Math.min(max, Math.trunc(value)));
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
): string | undefined {
  if (!HOST_MUTABLE_SERVICE_SET.has(unit)) {
    throw new Error(`Service "${String(unit)}" is not in HOST_MUTABLE_SERVICES.`);
  }

  if (unit === 'nginx') {
    return `${withSudo(execMode, HOST_BINARIES.nginx)} -t`;
  }
  if (unit === 'apache2') {
    return `${withSudo(execMode, HOST_BINARIES.apache2ctl)} -t`;
  }
  if (unit === 'named' || unit === 'bind9') {
    return withSudo(execMode, HOST_BINARIES.namedCheckconf);
  }
  if (unit === 'crowdsec') {
    return `${withSudo(execMode, HOST_BINARIES.crowdsec)} -t`;
  }
  if (unit === 'exim4') {
    if (execMode === 'sudo') {
      return `(${withSudo(execMode, HOST_BINARIES.exim4)} -bV 2>/dev/null || ${HOST_BINARIES.exim4} -bV 2>/dev/null || ${withSudo(execMode, HOST_BINARIES.exim)} -bV 2>/dev/null || ${HOST_BINARIES.exim} -bV)`;
    }
    return `(${HOST_BINARIES.exim4} -bV 2>/dev/null || ${HOST_BINARIES.exim} -bV)`;
  }
  if (unit === 'dovecot') {
    return `${withSudo(execMode, HOST_BINARIES.doveconf)} -n >/dev/null`;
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
): { readonly commandLabel: string; readonly command: string; readonly boundedBytes: number } {
  const defaultBoundedBytes = Math.min(
    normalizeMaxOutputBytes(request.maxOutputBytes),
    MAX_DIAGNOSTIC_LOG_BYTES,
  );

  switch (request.kind) {
    case 'systemd_inspect': {
      const { view, unit } = request;
      if (view === 'summary') {
        const quotedUnits = HOST_CORE_SUMMARY_UNITS.map((u) => posixQuote(u)).join(' ');
        const command = [
          "echo '---UNITS---'",
          `${HOST_BINARIES.systemctl} show ${quotedUnits} -p Id,LoadState,ActiveState,SubState,UnitFileState --no-pager 2>/dev/null || true`,
          "echo '---FAILED---'",
          `${HOST_BINARIES.systemctl} --failed --no-pager --plain --no-legend 2>/dev/null || true`,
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
          `${HOST_BINARIES.systemctl} show ${quotedUnit} -p ${SYSTEMD_SHOW_SAFE_PROPS} --no-pager 2>/dev/null || true`,
          "echo '---STATUS---'",
          `${HOST_BINARIES.systemctl} status ${quotedUnit} --no-pager -n 0 2>/dev/null || true`,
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
          command: `${HOST_BINARIES.systemctl} list-timers --all --no-pager --plain 2>/dev/null || true`,
          boundedBytes: defaultBoundedBytes,
        };
      }
      if (view === 'failed') {
        return {
          commandLabel: 'host:systemd:failed',
          command: `${HOST_BINARIES.systemctl} --failed --no-pager --plain --no-legend 2>/dev/null || true`,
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
      const boundedLines = clampBoundedInt(request.lines, 1, 200, 50);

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
          ? `((${withSudo(execMode, HOST_BINARIES.journalctl)} ${journalArgs} 2>/dev/null) || ${HOST_BINARIES.journalctl} ${journalArgs})`
          : `${HOST_BINARIES.journalctl} ${journalArgs}`;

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
        command = `${journalBase} | ${HOST_BINARIES.grep} -F -i -- ${posixQuote(request.grep)}`;
      }

      command = `${command} | ${HOST_BINARIES.head} -c ${defaultBoundedBytes}`;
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
          `${HOST_BINARIES.ps} -eo pid,ppid,user:20,%cpu,%mem,rss:10,etime,comm --sort=-%cpu | ${HOST_BINARIES.head} -n ${limit + 1}`,
        );
      }
      if (view === 'all' || view === 'processes_mem') {
        parts.push(
          "echo '---PROCESSES_MEM---'",
          `${HOST_BINARIES.ps} -eo pid,ppid,user:20,%cpu,%mem,rss:10,etime,comm --sort=-rss | ${HOST_BINARIES.head} -n ${limit + 1}`,
        );
      }
      if (view === 'all' || view === 'mounts') {
        parts.push("echo '---MOUNTS---'", `${HOST_BINARIES.df} -hP`);
      }
      if (view === 'all' || view === 'disk_hotspots') {
        const quotedRoot = posixQuote(effectiveDuRoot!);
        parts.push(
          "echo '---DISK_HOTSPOTS---'",
          `(${HOST_BINARIES.du} -x -m --max-depth=${duDepth} -- ${quotedRoot} 2>/dev/null || true) | ${HOST_BINARIES.sort} -rn | ${HOST_BINARIES.head} -n 50`,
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
        parts.push("echo '---INTERFACES---'", `${ipBinaryExpr('-br addr')} 2>/dev/null || true`);
      }
      if (view === 'all' || view === 'routes') {
        parts.push("echo '---ROUTES---'", `${ipBinaryExpr('route')} 2>/dev/null || true`);
      }
      if (view === 'all' || view === 'sockets') {
        parts.push("echo '---SOCKETS---'", `${HOST_BINARIES.ss} -tuln 2>/dev/null || true`);
      }
      if (view === 'all' || view === 'resolv') {
        parts.push(
          "echo '---RESOLV---'",
          `${HOST_BINARIES.grep} -E '^(nameserver|search|domain)[[:space:]]' /etc/resolv.conf 2>/dev/null || true`,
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
          `for p in /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/*; do [ -e "$p" ] || continue; ${HOST_BINARIES.stat} -c '%n|%U:%G|%a|%s|%Y' -- "$p" 2>/dev/null || true; done`,
        );
      }
      if (view === 'all' || view === 'apt_status') {
        parts.push(
          "echo '---APT_UPGRADES---'",
          `${HOST_BINARIES.aptGet} -s upgrade 2>/dev/null | ${HOST_BINARIES.grep} -E '^Inst ' | ${HOST_BINARIES.head} -n 100 || true`,
          "echo '---APT_HOLDS---'",
          `${HOST_BINARIES.aptMark} showhold 2>/dev/null || true`,
          "echo '---APT_LAST_HISTORY---'",
          `${HOST_BINARIES.grep} -E '^End-Date:' /var/log/apt/history.log 2>/dev/null | ${HOST_BINARIES.tail} -n 5 || true`,
        );
      }
      if (view === 'all' || view === 'reboot_state') {
        parts.push(
          "echo '---REBOOT_STATE---'",
          "[ -f /var/run/reboot-required ] && echo 'REBOOT_REQUIRED=yes' || echo 'REBOOT_REQUIRED=no'",
          `${HOST_BINARIES.head} -n 50 -- /var/run/reboot-required.pkgs 2>/dev/null || true`,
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
          `(${HOST_BINARIES.timeout} 5 ${HOST_BINARIES.openssl} s_client -connect ${posixQuote(`127.0.0.1:${port}`)}${starttlsFlag} </dev/null 2>/dev/null | ${HOST_BINARIES.openssl} x509 -noout -subject -issuer -dates -fingerprint -sha256 2>/dev/null || echo 'UNAVAILABLE')`,
        );
      }

      if (validatedDomain && connectTarget) {
        parts.push(
          "echo '---DOMAIN_443---'",
          `(${HOST_BINARIES.timeout} 5 ${HOST_BINARIES.openssl} s_client -connect ${posixQuote(connectTarget)} -servername ${posixQuote(validatedDomain)} </dev/null 2>/dev/null | ${HOST_BINARIES.openssl} x509 -noout -subject -issuer -dates -fingerprint -sha256 2>/dev/null || echo 'UNAVAILABLE')`,
        );
      }

      return {
        commandLabel: `host:tls_audit:${validatedDomain ?? ports.join(',')}`,
        command: parts.join('; '),
        boundedBytes: defaultBoundedBytes,
      };
    }

    case 'service_config_test': {
      const preflight = getServicePreflightCommand(request.unit, execMode);
      if (!preflight) {
        throw new Error(`Service "${request.unit}" does not define a pre-flight syntax check.`);
      }
      return {
        commandLabel: `host:preflight:${request.unit}`,
        command: preflight,
        boundedBytes: defaultBoundedBytes,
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

      const systemctlCmd = `${withSudo(execMode, HOST_BINARIES.systemctl)} ${request.action} ${posixQuote(request.unit)}`;
      const preflight =
        request.action === 'reload' || request.action === 'restart'
          ? getServicePreflightCommand(request.unit, execMode)
          : undefined;
      const preview = preflight ? `${preflight} && ${systemctlCmd}` : systemctlCmd;

      return {
        commandLabel: `host:service:${request.action}:${request.unit}`,
        command: systemctlCmd,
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

        const f2bCmd = `${withSudo(execMode, HOST_BINARIES.fail2banClient)} set ${posixQuote(request.jail)} unbanip ${posixQuote(request.ip)}`;
        const command = `if [ -x ${HOST_BINARIES.fail2banClient} ] || command -v fail2ban-client >/dev/null 2>&1; then ${f2bCmd}; else echo 'FAIL2BAN_UNAVAILABLE' >&2; exit 127; fi`;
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
        const cscliPrefix = withSudo(execMode, HOST_BINARIES.cscli);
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
          const command = `if [ -x ${HOST_BINARIES.cscli} ] || command -v cscli >/dev/null 2>&1; then ${cscliCmd}; else echo 'CROWDSEC_NOT_INSTALLED' >&2; exit 127; fi`;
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
          const command = `if [ -x ${HOST_BINARIES.cscli} ] || command -v cscli >/dev/null 2>&1; then ${cscliCmd}; else echo 'CROWDSEC_NOT_INSTALLED' >&2; exit 127; fi`;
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
      const exim4Cmd = withSudo(execMode, HOST_BINARIES.exim4);
      const eximCmd = withSudo(execMode, HOST_BINARIES.exim);

      if (request.action === 'flush_queue') {
        if (request.messageIds !== undefined && request.messageIds.length > 0) {
          throw new Error('messageIds must not be provided for flush_queue.');
        }
        return {
          commandLabel: 'host:exim:flush_queue',
          command: `if [ -x ${HOST_BINARIES.exim4} ]; then ${exim4Cmd} -qff; else ${eximCmd} -qff; fi`,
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
        command: `if [ -x ${HOST_BINARIES.exim4} ]; then ${exim4Cmd} ${flag} ${quotedIds}; else ${eximCmd} ${flag} ${quotedIds}; fi`,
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
        const cmd = `${withSudo(execMode, HOST_BINARIES.journalctl)} --vacuum-time=${request.vacuumTime}`;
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
        const cmd = `${withSudo(execMode, HOST_BINARIES.journalctl)} --vacuum-size=${request.vacuumSize}`;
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
        const cmd = `${withSudo(execMode, HOST_BINARIES.aptGet)} clean`;
        return {
          commandLabel: 'host:maintenance:apt_clean',
          command: cmd,
          preview: cmd,
          boundedBytes,
        };
      }

      throw new Error(`Invalid maintenance cleanup action: ${String(request.action)}`);
    }
  }
}
