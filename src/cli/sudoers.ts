import type { OverlayConfig } from '../config/overlay.js';
import {
  createDefaultPlatformProfile,
  getPlatformCompatibility,
  isSafeAbsoluteBinaryPath,
  resolvePlatformBinary,
  type PlatformProfile,
} from '../platform/profile.js';
import { DEFAULT_HESTIA_BIN_DIR } from '../security/posix-quote.js';
import { FIXED_DIAGNOSTIC_LOG_PATHS } from '../transport/ssh/command-builders.js';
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

type ReadCommandArgsMode = 'none' | 'json' | 'json_and_plain' | 'wildcard';

const CORE_HESTIA_READ_COMMANDS: readonly {
  readonly name: string;
  readonly argsMode: ReadCommandArgsMode;
}[] = [
  { name: 'v-list-sys-info', argsMode: 'json' },
  { name: 'v-list-sys-inventory', argsMode: 'json' },
  { name: 'v-list-sys-mail-queue', argsMode: 'json' },
  { name: 'v-list-sys-services', argsMode: 'json' },
  { name: 'v-list-sys-config', argsMode: 'json' },
  { name: 'v-list-sys-ips', argsMode: 'json' },
  { name: 'v-list-sys-php', argsMode: 'json' },
  { name: 'v-list-sys-db-status', argsMode: 'none' },
  { name: 'v-list-firewall', argsMode: 'json' },
  { name: 'v-list-firewall-ban', argsMode: 'json' },
  { name: 'v-list-firewall-ipset', argsMode: 'json' },
  { name: 'v-list-sys-hestia-updates', argsMode: 'json' },
  { name: 'v-list-users', argsMode: 'json_and_plain' },
  { name: 'v-list-user', argsMode: 'wildcard' },
  { name: 'v-list-user-packages', argsMode: 'json' },
  { name: 'v-list-user-stats', argsMode: 'wildcard' },
  { name: 'v-list-user-ssh-key', argsMode: 'wildcard' },
  { name: 'v-list-user-log', argsMode: 'wildcard' },
  { name: 'v-list-web-domains', argsMode: 'wildcard' },
  { name: 'v-list-web-domain', argsMode: 'wildcard' },
  { name: 'v-list-web-domain-ssl', argsMode: 'wildcard' },
  { name: 'v-list-web-templates', argsMode: 'json' },
  { name: 'v-list-web-templates-backend', argsMode: 'json' },
  { name: 'v-list-web-templates-proxy', argsMode: 'json' },
  { name: 'v-list-dns-domains', argsMode: 'wildcard' },
  { name: 'v-list-dns-records', argsMode: 'wildcard' },
  { name: 'v-list-mail-domains', argsMode: 'wildcard' },
  { name: 'v-list-mail-accounts', argsMode: 'wildcard' },
  { name: 'v-list-mail-account', argsMode: 'wildcard' },
  { name: 'v-list-mail-domain-ssl', argsMode: 'wildcard' },
  { name: 'v-list-mail-domain-dkim-dns', argsMode: 'wildcard' },
  { name: 'v-list-databases', argsMode: 'wildcard' },
  { name: 'v-list-database-hosts', argsMode: 'json' },
  { name: 'v-list-cron-jobs', argsMode: 'wildcard' },
  { name: 'v-list-user-backups', argsMode: 'wildcard' },
  { name: 'v-list-user-backups-restic', argsMode: 'wildcard' },
  { name: 'v-list-user-files-restic', argsMode: 'wildcard' },
  { name: 'v-list-user-backup-exclusions', argsMode: 'wildcard' },
];

const READONLY_TOOLKIT_LITERALS: readonly string[] = [
  'v-verify-backups ""',
  'v-verify-backups --quiet',
  'v-security-audit --system --json',
  'v-security-audit --system --json --quiet',
  'v-security-audit --system --json --verbose',
  'v-security-audit --system --json --skip-ssl',
  'v-security-audit --system --json --skip-malware',
  'v-security-audit --backend --json',
  'v-security-audit --backend --json --quiet',
  'v-system-report --no-email',
  'v-mail-forward-policy --status',
  'v-mail-forward-policy --audit --json',
  'v-optimize-fail2ban --status',
  'v-restic-manager --status',
  'v-harden-server --status',
  'v-prune-backups --dry-run',
];

const OPT_IN_TOOLKIT_MUTATION_LITERALS: readonly string[] = [
  'v-restic-manager --run-daily',
  'v-harden-server --cron-heal',
  'v-harden-server --apply',
  'v-harden-server --apply --dry-run',
  'v-harden-server --crowdsec',
  'v-harden-server --crowdsec --dry-run',
  'v-harden-server --all',
  'v-harden-server --all --dry-run',
  'v-optimize-fail2ban ""',
  'v-optimize-fail2ban --dry-run',
  'v-optimize-logrotate ""',
  'v-optimize-logrotate --dry-run',
  'v-optimize-logrotate --no-force',
  'v-optimize-logrotate --dry-run --no-force',
  'v-patch-nginx-txt-nocache ""',
  'v-github-mirror ""',
  'v-clean-garbage ""',
  'v-clean-garbage --force-notification',
  'v-add-exim-limit ""',
  'v-prune-backups --apply',
];

const OPT_IN_TOOLKIT_PARAMETERIZED_LITERALS: readonly string[] = [
  'v-fix-web-permissions *',
  'v-harden-server --unban *',
  'v-harden-server --whitelist *',
  'v-optimize-fail2ban --unban *',
  'v-restic-manager --export-tar *',
];

const OPT_IN_SYSTEM_HESTIA_LITERALS: readonly string[] = [
  'v-update-firewall ""',
  'v-add-firewall-ban *',
  'v-delete-firewall-ban *',
  'v-add-firewall-rule *',
  'v-delete-firewall-rule *',
  'v-update-letsencrypt-ssl ""',
  'v-change-user-shell *',
  'v-restore-user-restic *',
  'v-add-web-php *',
  'v-delete-web-php *',
  'v-change-sys-php *',
  'v-add-sys-roundcube ""',
  'v-add-sys-snappymail ""',
  'v-delete-sys-snappymail ""',
  'v-add-sys-pma-sso ""',
  'v-delete-sys-pma-sso ""',
  'v-update-sys-hestia-all ""',
];

const CURATED_WRITE_HESTIA_COMMANDS: readonly string[] = [
  'v-add-user',
  'v-suspend-user',
  'v-unsuspend-user',
  'v-change-user-package',
  'v-change-user-password',
  'v-add-user-ssh-key',
  'v-add-user-sftp-jail',
  'v-add-web-domain',
  'v-add-web-domain-alias',
  'v-add-letsencrypt-domain',
  'v-rebuild-web-domain',
  'v-suspend-web-domain',
  'v-unsuspend-web-domain',
  'v-change-web-domain-php',
  'v-change-web-domain-tpl',
  'v-change-web-domain-backend-tpl',
  'v-change-web-domain-proxy-tpl',
  'v-add-web-domain-ssl-force',
  'v-add-web-domain-ssl-hsts',
  'v-add-fastcgi-cache',
  'v-purge-nginx-cache',
  'v-add-web-domain-redirect',
  'v-add-web-domain-ftp',
  'v-change-web-domain-ftp-password',
  'v-add-dns-domain',
  'v-suspend-dns-domain',
  'v-unsuspend-dns-domain',
  'v-add-dns-record',
  'v-change-dns-record',
  'v-add-mail-domain',
  'v-suspend-mail-domain',
  'v-unsuspend-mail-domain',
  'v-change-mail-domain-catchall',
  'v-add-mail-domain-dkim',
  'v-add-mail-account',
  'v-add-mail-account-alias',
  'v-add-mail-account-forward',
  'v-add-mail-account-autoreply',
  'v-change-mail-account-password',
  'v-suspend-mail-account',
  'v-unsuspend-mail-account',
  'v-change-mail-account-quota',
  'v-add-database',
  'v-suspend-database',
  'v-unsuspend-database',
  'v-change-database-password',
  'v-dump-database',
  'v-suspend-cron-job',
  'v-unsuspend-cron-job',
  'v-backup-user',
  'v-backup-user-restic',
  'v-schedule-user-backup',
  'v-schedule-user-backup-restic',
  'v-rebuild-user',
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
  'ssh-iptables',
  'sshd',
  'recidive',
  'exim-iptables',
  'dovecot-iptables',
  'vsftpd-iptables',
  'proftpd-iptables',
  'hestia-iptables',
  'phpmyadmin-auth',
  'roundcube-auth',
  'wordpress-xmlrpc',
  'wordpress-auth',
  'mysqld-auth',
  'nginx-http-auth',
  'apache-auth',
] as const;

export interface GenerateLiteralSudoersOptions {
  readonly user?: string;
  readonly profile?: PlatformProfile;
  readonly includeSystemMutations?: boolean;
  readonly includeCuratedWrite?: boolean;
  readonly includeToolkitParameterizedOps?: boolean;
  readonly includeOverlay?: boolean;
  readonly overlay?: OverlayConfig;
  readonly binDir?: string;
}

function escapeSudoersSpaces(value: string): string {
  return value.replaceAll(' ', '\\ ');
}

const LITERAL_OVERLAY_ARG_REGEX = /^[A-Za-z0-9._:/=+-]+$/;

function sanitizeLiteralOverlayArg(arg: string): string | null {
  if (!LITERAL_OVERLAY_ARG_REGEX.test(arg)) {
    return null;
  }
  return arg;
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
  if (!isSafeAbsoluteBinaryPath(binDir)) {
    throw new Error(`Invalid sudoers HestiaCP binDir: "${binDir}"`);
  }
  const includeMutations = options.includeSystemMutations === true;
  const includeCuratedWrite = options.includeCuratedWrite === true;
  const includeToolkitOps = options.includeToolkitParameterizedOps === true;
  const includeOverlay = options.includeOverlay === true;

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
  const headBin = resolvePlatformBinary('head', profile);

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
    '#   - Upgrading from older drop-ins: replace /etc/sudoers.d/hestiacp-mcp completely so',
    '#     legacy wildcard rules (v-prune-backups *) and unflagged v-system-report "" are removed.',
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
    if (cmd.argsMode === 'none') {
      lines.push(ruleLine(user, `${binDir}/${cmd.name} ""`));
    } else if (cmd.argsMode === 'json') {
      lines.push(ruleLine(user, `${binDir}/${cmd.name} json`));
    } else if (cmd.argsMode === 'json_and_plain') {
      lines.push(ruleLine(user, `${binDir}/${cmd.name} json`));
      lines.push(ruleLine(user, `${binDir}/${cmd.name} plain`));
    } else {
      // User-scoped read commands pass variable USER/DOMAIN/ACCOUNT before [FORMAT];
      // literal sudo (>= 1.9.9) and sudo-rs disallow mid-argument * globs, so trailing * stays final.
      lines.push(ruleLine(user, `${binDir}/${cmd.name} *`));
    }
  }

  lines.push(
    '',
    profile.toolkit.installed
      ? '# Companion hestiacp-toolkit read-only literals (detected on host; zero wildcards)'
      : '# Optional: uncomment only if companion hestiacp-toolkit read-only scripts are installed',
  );
  for (const spec of READONLY_TOOLKIT_LITERALS) {
    lines.push(ruleLine(user, `${binDir}/${spec}`, !profile.toolkit.installed));
  }
  lines.push(
    ruleLine(user, `${headBin} -c 4096 -- /var/log/hestia/hestia-tools-version-hold.state`),
    ruleLine(user, `${headBin} -c 8192 -- /var/log/hestia/backup-verify.status`),
  );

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
    lines.push(ruleLine(user, `${pgIsReadyBin} ""`));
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
    ruleLine(user, `${namedCheckconfBin} ""`),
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
    '',
    '# --- Optional Opt-In Companion Toolkit Mutations (100% literal; zero wildcards or key-recovery flags) ---',
    '# Parameterized toolkit scripts (e.g., per-user permission fixes or TAR exports) are omitted to avoid wildcards.',
  );

  for (const spec of OPT_IN_TOOLKIT_MUTATION_LITERALS) {
    lines.push(
      ruleLine(
        user,
        `${binDir}/${spec}`,
        !((includeMutations || includeToolkitOps) && profile.toolkit.installed),
      ),
    );
  }

  lines.push(
    '',
    '# --- Optional Opt-In Parameterized Companion Toolkit Ops (--include-toolkit-ops; trailing * on v-* only) ---',
  );
  for (const spec of OPT_IN_TOOLKIT_PARAMETERIZED_LITERALS) {
    lines.push(
      ruleLine(
        user,
        `${binDir}/${spec}`,
        !(includeToolkitOps && profile.toolkit.installed),
      ),
    );
  }

  lines.push(
    '',
    '# --- Optional Opt-In System HestiaCP Maintenance CLI (HESTIACP_ALLOW_SYSTEM=true / --include-mutations) ---',
  );
  for (const spec of OPT_IN_SYSTEM_HESTIA_LITERALS) {
    lines.push(ruleLine(user, `${binDir}/${spec}`, !includeMutations));
  }

  lines.push(
    '',
    '# --- Optional Safe Curated Write-Tier HestiaCP CLI (HESTIACP_ALLOW_WRITE=true / --include-write; excludes cron/destructive/system) ---',
  );
  for (const cmd of CURATED_WRITE_HESTIA_COMMANDS) {
    lines.push(ruleLine(user, `${binDir}/${cmd} *`, !includeCuratedWrite));
  }

  const overlay = options.overlay;
  if (overlay && (overlay.commands.length > 0 || overlay.statusFiles.length > 0)) {
    lines.push(
      '',
      '# --- Optional Custom Admin Overlay (HESTIACP_OVERLAY_DIR / --include-overlay; 100% literal, zero wildcards) ---',
    );
    for (const cmd of overlay.commands) {
      if (!isSafeAbsoluteBinaryPath(cmd.binaryPath)) continue;
      const fixed = cmd.fixedArgs ?? [];
      if (fixed.length === 0) {
        lines.push(ruleLine(user, `${cmd.binaryPath} ""`, !includeOverlay));
      } else {
        const sanitizedArgs = fixed.map(sanitizeLiteralOverlayArg);
        if (sanitizedArgs.some((a) => a === null)) {
          lines.push(
            `# Skipped overlay command "${cmd.name}" from literal sudoers (contains unsupported metacharacters in fixedArgs).`,
          );
          continue;
        }
        lines.push(
          ruleLine(user, `${cmd.binaryPath} ${sanitizedArgs.join(' ')}`, !includeOverlay),
        );
      }
    }
    for (const statusFile of overlay.statusFiles) {
      if (!isSafeAbsoluteBinaryPath(statusFile.path)) continue;
      const rawMaxBytes = Number.isFinite(statusFile.maxBytes) ? statusFile.maxBytes! : 16_384;
      const boundedBytes = Math.max(64, Math.min(65_536, Math.trunc(rawMaxBytes)));
      lines.push(
        ruleLine(
          user,
          `${headBin} -c ${boundedBytes} -- ${escapeSudoersSpaces(statusFile.path)}`,
          !includeOverlay,
        ),
      );
    }
  }

  return `${lines.join('\n')}\n`;
}
