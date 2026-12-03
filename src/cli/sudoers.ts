import {
  createDefaultPlatformProfile,
  getPlatformCompatibility,
  resolvePlatformBinary,
  type PlatformProfile,
} from '../platform/profile.js';
import { DEFAULT_HESTIA_BIN_DIR } from '../security/posix-quote.js';
import {
  ALLOWED_TOOLKIT_SCRIPTS,
  FIXED_DIAGNOSTIC_LOG_PATHS,
} from '../transport/ssh/command-builders.js';
import {
  HOST_RELOADABLE_UNITS,
  HOST_STOP_FORBIDDEN_UNITS,
  HOST_VACUUM_SIZES,
  HOST_VACUUM_TIMES,
  JOURNAL_SINCE_MAP,
} from '../transport/ssh/host-commands.js';
import type { HostMutableService, HostServiceAction } from '../transport/types.js';

const SUDOERS_USER_REGEX = /^[a-zA-Z_][a-zA-Z0-9._-]{0,31}$/;
const JOURNAL_LINE_BUCKETS = [50, 100, 200] as const;
const TAIL_LINE_BUCKETS = [50, 100, 200, 500] as const;

const CORE_HESTIA_READ_COMMANDS: readonly { readonly name: string; readonly hasArgs: boolean }[] = [
  { name: 'v-list-sys-info', hasArgs: true },
  { name: 'v-list-sys-services', hasArgs: true },
  { name: 'v-list-sys-config', hasArgs: true },
  { name: 'v-list-sys-ips', hasArgs: true },
  { name: 'v-list-sys-php', hasArgs: true },
  { name: 'v-list-sys-db-status', hasArgs: false },
  { name: 'v-list-firewall', hasArgs: true },
  { name: 'v-list-firewall-ban', hasArgs: true },
  { name: 'v-list-users', hasArgs: true },
  { name: 'v-list-user', hasArgs: true },
  { name: 'v-list-user-packages', hasArgs: true },
  { name: 'v-list-user-stats', hasArgs: true },
  { name: 'v-list-web-domains', hasArgs: true },
  { name: 'v-list-web-domain', hasArgs: true },
  { name: 'v-list-web-domain-ssl', hasArgs: true },
  { name: 'v-list-web-templates', hasArgs: true },
  { name: 'v-list-web-templates-backend', hasArgs: true },
  { name: 'v-list-dns-domains', hasArgs: true },
  { name: 'v-list-dns-records', hasArgs: true },
  { name: 'v-list-mail-domains', hasArgs: true },
  { name: 'v-list-mail-accounts', hasArgs: true },
  { name: 'v-list-mail-account', hasArgs: true },
  { name: 'v-list-mail-domain-ssl', hasArgs: true },
  { name: 'v-list-databases', hasArgs: true },
  { name: 'v-list-cron-jobs', hasArgs: true },
  { name: 'v-list-user-backups', hasArgs: true },
  { name: 'v-list-user-backups-restic', hasArgs: true },
  { name: 'v-list-user-backup-exclusions', hasArgs: true },
];

const SYSCTL_ALLOWLIST_KEYS = [
  'net.ipv4.tcp_congestion_control',
  'net.ipv4.tcp_syncookies',
  'net.ipv4.conf.all.rp_filter',
  'net.ipv4.conf.all.accept_redirects',
  'net.ipv4.conf.all.send_redirects',
  'net.ipv4.conf.all.accept_source_route',
  'fs.suid_dumpable',
  'kernel.panic',
  'vm.swappiness',
] as const;

const COMMON_FAIL2BAN_JAILS = [
  'sshd',
  'recidive',
  'exim-iptables',
  'dovecot-iptables',
  'vsftpd-iptables',
  'hestia-iptables',
  'mysqld-auth',
] as const;

export interface GenerateLiteralSudoersOptions {
  readonly user?: string;
  readonly profile?: PlatformProfile;
  readonly includeSystemMutations?: boolean;
  readonly binDir?: string;
}

function escapeSudoersSpaces(value: string): string {
  return value.replaceAll(' ', '\\ ');
}

function ruleLine(user: string, command: string, commented = false): string {
  const line = `${user} ALL=(root) NOPASSWD: ${command}`;
  return commented ? `# ${line}` : line;
}

function resolveTargetServiceUnits(profile: PlatformProfile): readonly HostMutableService[] {
  const units: HostMutableService[] = [];
  const add = (unit: HostMutableService): void => {
    if (!units.includes(unit)) {
      units.push(unit);
    }
  };

  if (profile.hestiaStack.installed) {
    add('nginx');
    if (profile.hestiaStack.web === 'nginx+apache2' || profile.hestiaStack.web === 'unknown') {
      add('apache2');
    }
    if (profile.hestiaStack.db.includes('mariadb') || profile.hestiaStack.db.length === 0) {
      add('mariadb');
    }
    if (profile.hestiaStack.db.includes('mysql')) {
      add('mysql');
    }
    if (profile.hestiaStack.mail === 'exim4') {
      add('exim4');
      add('dovecot');
      add('clamav-daemon');
      add('clamav-freshclam');
      add('spamassassin');
    }
    if (profile.hestiaStack.ftp === 'vsftpd') {
      add('vsftpd');
    } else if (profile.hestiaStack.ftp === 'proftpd') {
      add('proftpd');
    }
    add('hestia');
    add('named');
    add('bind9');
    add('fail2ban');
    if (profile.binaries['cscli'] || profile.binaries['crowdsec']) {
      add('crowdsec');
      add('crowdsec-firewall-bouncer');
    }
    add('cron');
  } else {
    if (profile.binaries['nginx']) add('nginx');
    if (profile.binaries['apache2ctl']) add('apache2');
    if (profile.binaries['mariadb-admin']) add('mariadb');
    if (profile.binaries['mysqladmin']) add('mysql');
    if (profile.binaries['exim4']) add('exim4');
    if (profile.binaries['doveconf']) add('dovecot');
    if (profile.binaries['named-checkconf']) {
      add('named');
      add('bind9');
    }
    if (profile.binaries['fail2ban-client']) add('fail2ban');
    if (profile.binaries['cscli'] || profile.binaries['crowdsec']) {
      add('crowdsec');
      add('crowdsec-firewall-bouncer');
    }
    add('cron');
  }

  for (const phpVer of profile.phpVersions) {
    if (/^(?:7\.4|8\.[0-6])$/.test(phpVer)) {
      add(`php${phpVer}-fpm` as HostMutableService);
    }
  }

  return units;
}

/**
 * Generates a 100% literal sudoers drop-in file compatible with classic sudo (including < 1.9.10)
 * and sudo-rs: zero ^...$ PCRE regexes, zero mid-argument * globs, and trailing * only on v-* scripts.
 */
export function generateLiteralSudoers(options: GenerateLiteralSudoersOptions = {}): string {
  const user = (options.user ?? 'hestia-mcp').trim();
  if (!SUDOERS_USER_REGEX.test(user) || user.includes('..')) {
    throw new Error(`Invalid sudoers service username: "${user}"`);
  }

  const profile = options.profile ?? createDefaultPlatformProfile();
  const compat = getPlatformCompatibility(profile);
  const binDir = (options.binDir ?? DEFAULT_HESTIA_BIN_DIR).replace(/\/+$/, '') || DEFAULT_HESTIA_BIN_DIR;
  const includeMutations = options.includeSystemMutations === true;

  const sudoDesc =
    profile.sudo.flavour === 'absent'
      ? 'absent (using standard Debian/Ubuntu paths)'
      : `${profile.sudo.flavour}${profile.sudo.version ? ` ${profile.sudo.version}` : ''} (supportsRegex=${String(profile.sudo.supportsRegex)})`;

  const tailBin = resolvePlatformBinary('tail', profile);
  const journalctlBin = resolvePlatformBinary('journalctl', profile);
  const systemctlBin = resolvePlatformBinary('systemctl', profile);
  const ssBin = resolvePlatformBinary('ss', profile);
  const mariadbAdminBin = resolvePlatformBinary('mariadb-admin', profile);
  const mysqlAdminBin = resolvePlatformBinary('mysqladmin', profile);
  const exim4Bin = resolvePlatformBinary('exim4', profile);
  const eximBin = resolvePlatformBinary('exim', profile);
  const sshdBin = resolvePlatformBinary('sshd', profile);
  const sysctlBin = resolvePlatformBinary('sysctl', profile);
  const ip6tablesBin = resolvePlatformBinary('ip6tables', profile);
  const nftBin = resolvePlatformBinary('nft', profile);
  const statBin = resolvePlatformBinary('stat', profile);
  const nginxBin = resolvePlatformBinary('nginx', profile);
  const apache2ctlBin = resolvePlatformBinary('apache2ctl', profile);
  const namedCheckconfBin = resolvePlatformBinary('named-checkconf', profile);
  const doveconfBin = resolvePlatformBinary('doveconf', profile);
  const fail2banClientBin = resolvePlatformBinary('fail2ban-client', profile);
  const crowdsecBin = resolvePlatformBinary('crowdsec', profile);
  const cscliBin = resolvePlatformBinary('cscli', profile);
  const aptGetBin = resolvePlatformBinary('apt-get', profile);
  const pgIsReadyBin = resolvePlatformBinary('pg_isready', profile);
  const postqueueBin = resolvePlatformBinary('postqueue', profile);

  const lines: string[] = [
    '# Least-privilege literal sudoers drop-in for hestiacp-mcp (SSH sudo mode)',
    '#',
    `# Target profile: ${profile.os.prettyName || `${profile.os.id} ${profile.os.versionId}`} (${compat.compatibility})`,
    `# Detected sudo: ${sudoDesc}`,
    `# Detected coreutils: ${profile.coreutils}`,
    '#',
    '# Compatibility & installation:',
    '#   - 100% literal rules: ZERO ^...$ PCRE regexes, ZERO mid-argument * globs.',
    '#   - Compatible with classic sudo (1.9.9+, 1.9.10+) AND sudo-rs (Ubuntu 26.04+).',
    '#   - Note: Defaults !requiretty is intentionally omitted (off by default on Debian/Ubuntu, unsupported in sudo-rs).',
    '#   - Install as /etc/sudoers.d/hestiacp-mcp with mode 0440 and ALWAYS validate first:',
    '#       visudo -cf /etc/sudoers.d/hestiacp-mcp',
    '#   - Recommended for unprivileged journald reads (avoids sudo overhead on journalctl):',
    `#       usermod -aG systemd-journal ${user}`,
    '#',
    '# Security policy:',
    '#   - Trailing standalone * is used ONLY on allowlisted HestiaCP v-* CLI scripts.',
    '#   - ZERO wildcard globs on Linux utilities (tail, journalctl, systemctl, sysctl, cscli, apt-get).',
    '#   - NEVER grant NOPASSWD ALL, /bin/sh, /usr/bin/mariadb, or systemctl access for ssh/sshd.',
    '',
    '# Core HestiaCP read-only CLI commands',
  ];

  for (const cmd of CORE_HESTIA_READ_COMMANDS) {
    lines.push(ruleLine(user, cmd.hasArgs ? `${binDir}/${cmd.name} *` : `${binDir}/${cmd.name}`));
  }

  lines.push(
    '',
    profile.toolkit.installed
      ? '# Companion hestiacp-useful-tools scripts (detected on host)'
      : '# Optional: uncomment only if companion hestiacp-useful-tools scripts are installed',
  );
  for (const scriptName of ALLOWED_TOOLKIT_SCRIPTS) {
    lines.push(ruleLine(user, `${binDir}/${scriptName} *`, !profile.toolkit.installed));
  }

  lines.push(
    '',
    '# Read-only Exim queue inspection',
    ruleLine(user, `${eximBin} -bpc`),
    ruleLine(user, `${eximBin} -bp`),
    ruleLine(user, `${eximBin} -bpr`),
    ruleLine(user, `${exim4Bin} -bpc`),
    ruleLine(user, `${exim4Bin} -bp`),
    ruleLine(user, `${exim4Bin} -bpr`),
  );

  const postfixDetected =
    profile.hestiaStack.mail === 'postfix' ||
    (!profile.hestiaStack.installed && Boolean(profile.binaries['postqueue']));
  if (postfixDetected) {
    lines.push(
      '',
      '# Read-only Postfix queue inspection',
      ruleLine(user, `${postqueueBin} -p`),
    );
  }

  lines.push(
    '',
    '# Read-only socket and database status',
    ruleLine(user, `${ssBin} -tuln`),
    ruleLine(user, `${ssBin} -tulnp`),
    ruleLine(user, `${mariadbAdminBin} ping`),
    ruleLine(user, `${mariadbAdminBin} status`),
    ruleLine(user, `${mariadbAdminBin} extended-status`),
    ruleLine(user, `${mysqlAdminBin} ping`),
    ruleLine(user, `${mysqlAdminBin} status`),
    ruleLine(user, `${mysqlAdminBin} extended-status`),
  );

  const postgresDetected =
    profile.hestiaStack.db.includes('pgsql') || Boolean(profile.binaries['pg_isready']);
  if (postgresDetected) {
    lines.push(ruleLine(user, pgIsReadyBin));
  }

  lines.push(
    '',
    '# Read-only host hardening & scorecard/snapshot probes (exact literals; zero wildcards)',
    ruleLine(user, `${sshdBin} -T`),
  );

  for (const key of SYSCTL_ALLOWLIST_KEYS) {
    lines.push(ruleLine(user, `${sysctlBin} -n ${key}`));
  }
  lines.push(
    ruleLine(user, `${ip6tablesBin} -S INPUT`),
    ruleLine(user, `${nftBin} list tables ip6`),
    ruleLine(user, `${statBin} -c %s /var/log/exim4/paniclog`),
    '',
    '# Read-only service configuration syntax checks',
    ruleLine(user, `${nginxBin} -t`),
  );

  if (
    !profile.hestiaStack.installed ||
    profile.hestiaStack.web !== 'nginx' ||
    profile.binaries['apache2ctl'] !== null
  ) {
    lines.push(ruleLine(user, `${apache2ctlBin} -t`));
  }

  lines.push(
    ruleLine(user, namedCheckconfBin),
    ruleLine(user, `${doveconfBin} -n`),
    ruleLine(user, `${exim4Bin} -bV`),
    ruleLine(user, `${eximBin} -bV`),
    ruleLine(user, `${fail2banClientBin} ping`),
    ruleLine(user, `${crowdsecBin} -t`),
    ruleLine(user, `${sshdBin} -t`),
  );

  for (const phpVer of profile.phpVersions) {
    if (/^(?:7\.4|8\.[0-6])$/.test(phpVer)) {
      lines.push(ruleLine(user, `/usr/sbin/php-fpm${phpVer} -t`));
    }
  }

  lines.push(
    '',
    '# Read-only CrowdSec & Fail2Ban status inspection (100% literal; zero PCRE regexes)',
    ruleLine(user, `${cscliBin} decisions list -o json`),
    ruleLine(user, `${cscliBin} bouncers list -o json`),
    ruleLine(user, `${cscliBin} alerts list -l 20 -o json`),
    ruleLine(user, `${fail2banClientBin} status`),
  );
  for (const jail of COMMON_FAIL2BAN_JAILS) {
    lines.push(ruleLine(user, `${fail2banClientBin} status ${jail}`));
  }

  lines.push(
    '',
    '# Read-only bucketed log tailing (50/100/200/500 lines; zero regexes or wildcards)',
    '# Note: per-domain logs (/var/log/nginx/domains/*) have dynamic filenames and require direct mode or explicit per-domain rules.',
  );
  const tailPaths: string[] = [];
  for (const logPath of Object.values(FIXED_DIAGNOSTIC_LOG_PATHS)) {
    if (logPath && !tailPaths.includes(logPath)) {
      tailPaths.push(logPath);
    }
  }
  for (const phpVer of profile.phpVersions) {
    if (/^(?:7\.4|8\.[0-6])$/.test(phpVer)) {
      tailPaths.push(`/var/log/php${phpVer}-fpm.log`);
    }
  }
  for (const logPath of tailPaths) {
    for (const bucket of TAIL_LINE_BUCKETS) {
      lines.push(ruleLine(user, `${tailBin} -n ${bucket} -- ${logPath}`));
    }
  }

  const serviceUnits = resolveTargetServiceUnits(profile);

  lines.push(
    '',
    '# Read-only bounded journald inspection (100% literal; add user to systemd-journal group to avoid sudo)',
    ruleLine(user, `${journalctlBin} -u mariadb -u mysql --since 24\\ hours\\ ago --no-pager`),
    ruleLine(user, `${journalctlBin} -k --since 24\\ hours\\ ago --no-pager`),
  );

  const journalScopes = ['-k', '-p err', ...serviceUnits.map((unit) => `-u ${unit}`)];
  const escapedSinceValues = Object.values(JOURNAL_SINCE_MAP).map(escapeSudoersSpaces);
  for (const scopeFlag of journalScopes) {
    for (const sinceVal of escapedSinceValues) {
      for (const bucket of JOURNAL_LINE_BUCKETS) {
        lines.push(
          ruleLine(
            user,
            `${journalctlBin} --no-pager --output=short-iso -n ${bucket} --since ${sinceVal} ${scopeFlag}`,
          ),
        );
      }
    }
  }

  lines.push(
    '',
    '# ==============================================================================',
    '# Optional Opt-In Host Control Plane Mutations (HESTIACP_ALLOW_SYSTEM=true)',
    '# Uncomment ONLY the exact operations authorized for your host (or pass --include-mutations).',
    '# Notice:',
    '#   - ssh, sshd, systemd-journald, and rsyslog are intentionally omitted.',
    '#   - Critical security/scheduler units (hestia, fail2ban, crowdsec, cron) omit stop.',
    '#   - Non-reloadable services omit reload.',
    '#   - Variable-IP fail2ban-client set / cscli decisions and per-ID Exim queue actions are',
    '#     intentionally omitted to avoid wildcards/PCRE; use direct mode or v-delete-firewall-ban.',
    '# ==============================================================================',
    '',
    '# --- hestia_host_service_control (explicit unit/verb literals) ---',
  );

  const allVerbs: readonly HostServiceAction[] = ['start', 'stop', 'restart', 'reload'];
  for (const unit of serviceUnits) {
    for (const verb of allVerbs) {
      if (verb === 'stop' && HOST_STOP_FORBIDDEN_UNITS.has(unit)) continue;
      if (verb === 'reload' && !HOST_RELOADABLE_UNITS.has(unit)) continue;
      lines.push(ruleLine(user, `${systemctlBin} ${verb} ${unit}`, !includeMutations));
    }
  }

  lines.push(
    '',
    '# --- hestia_host_exim_queue_control (queue flush literal; per-message actions require direct mode) ---',
    ruleLine(user, `${exim4Bin} -qff`, !includeMutations),
    ruleLine(user, `${eximBin} -qff`, !includeMutations),
    '',
    '# --- hestia_host_maintenance_cleanup & APT index refresh (exact literals; zero wildcards) ---',
  );

  for (const vt of HOST_VACUUM_TIMES) {
    lines.push(ruleLine(user, `${journalctlBin} --vacuum-time=${vt}`, !includeMutations));
  }
  for (const vs of HOST_VACUUM_SIZES) {
    lines.push(ruleLine(user, `${journalctlBin} --vacuum-size=${vs}`, !includeMutations));
  }
  lines.push(
    ruleLine(user, `${aptGetBin} update`, !includeMutations),
    ruleLine(user, `${aptGetBin} clean`, !includeMutations),
  );

  return `${lines.join('\n')}\n`;
}
