import { VERIFIED_HESTIA_VERSION } from '../catalog/query.js';
import { DEFAULT_HESTIA_BIN_DIR, posixQuote } from '../security/posix-quote.js';

export const SAFE_ABS_PATH_REGEX = /^\/[a-zA-Z0-9._+/=-]+$/;

/**
 * Validates that a resolved binary or binDir path is an absolute POSIX path free of
 * traversal segments (`..`), double slashes, whitespace, quotes, or metacharacters.
 */
export function isSafeAbsoluteBinaryPath(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    SAFE_ABS_PATH_REGEX.test(value) &&
    !value.includes('..') &&
    !value.includes('//')
  );
}

export type PlatformOsId = 'debian' | 'ubuntu' | 'unknown';
export type PlatformCompatibility = 'supported' | 'untested';
export type SudoFlavour = 'sudo' | 'sudo-rs' | 'absent';
export type CoreutilsFlavour = 'gnu' | 'uutils' | 'unknown';
export type FirewallBackend = 'nftables' | 'iptables-nft' | 'iptables-legacy' | 'unknown';
export type HestiaWebStack = 'nginx' | 'nginx+apache2' | 'unknown';
export type HestiaMailStack = 'exim4' | 'postfix' | 'none';
export type HestiaFtpStack = 'vsftpd' | 'proftpd' | 'none';
export type HestiaDbEngine = 'mariadb' | 'mysql' | 'pgsql';

export const OFFICIAL_SUPPORTED_DISTROS: Readonly<Record<'debian' | 'ubuntu', readonly string[]>> = {
  debian: ['12', '13'],
  ubuntu: ['22.04', '24.04', '26.04'],
};

export const PLATFORM_BINARY_NAMES = [
  'systemctl',
  'journalctl',
  'nginx',
  'apache2ctl',
  'mariadb-admin',
  'mysqladmin',
  'exim4',
  'exim',
  'fail2ban-client',
  'cscli',
  'crowdsec',
  'sshd',
  'sysctl',
  'ip',
  'ss',
  'iptables',
  'ip6tables',
  'nft',
  'apt-get',
  'apt-mark',
  'openssl',
  'tail',
  'grep',
  'stat',
  'ps',
  'df',
  'du',
  'sort',
  'head',
  'ssh-keygen',
  'doveconf',
  'named-checkconf',
  'systemd-analyze',
  'timedatectl',
  'timeout',
  'pg_isready',
  'psql',
  'postqueue',
  'tar',
] as const;

export type PlatformBinaryName = (typeof PLATFORM_BINARY_NAMES)[number];

export const DEFAULT_PLATFORM_BINARIES: Readonly<Record<PlatformBinaryName, string>> = {
  systemctl: '/usr/bin/systemctl',
  journalctl: '/usr/bin/journalctl',
  nginx: '/usr/sbin/nginx',
  apache2ctl: '/usr/sbin/apache2ctl',
  'mariadb-admin': '/usr/bin/mariadb-admin',
  mysqladmin: '/usr/bin/mysqladmin',
  exim4: '/usr/sbin/exim4',
  exim: '/usr/sbin/exim',
  'fail2ban-client': '/usr/bin/fail2ban-client',
  cscli: '/usr/bin/cscli',
  crowdsec: '/usr/bin/crowdsec',
  sshd: '/usr/sbin/sshd',
  sysctl: '/usr/sbin/sysctl',
  ip: '/usr/sbin/ip',
  ss: '/usr/bin/ss',
  iptables: '/usr/sbin/iptables',
  ip6tables: '/usr/sbin/ip6tables',
  nft: '/usr/sbin/nft',
  'apt-get': '/usr/bin/apt-get',
  'apt-mark': '/usr/bin/apt-mark',
  openssl: '/usr/bin/openssl',
  tail: '/usr/bin/tail',
  grep: '/usr/bin/grep',
  stat: '/usr/bin/stat',
  ps: '/usr/bin/ps',
  df: '/usr/bin/df',
  du: '/usr/bin/du',
  sort: '/usr/bin/sort',
  head: '/usr/bin/head',
  'ssh-keygen': '/usr/bin/ssh-keygen',
  doveconf: '/usr/bin/doveconf',
  'named-checkconf': '/usr/sbin/named-checkconf',
  'systemd-analyze': '/usr/bin/systemd-analyze',
  timedatectl: '/usr/bin/timedatectl',
  timeout: '/usr/bin/timeout',
  pg_isready: '/usr/bin/pg_isready',
  psql: '/usr/bin/psql',
  postqueue: '/usr/sbin/postqueue',
  tar: '/usr/bin/tar',
};

export interface PlatformProfile {
  readonly os: {
    readonly id: PlatformOsId;
    readonly versionId: string;
    readonly codename: string;
    readonly prettyName: string;
    readonly supported: boolean;
  };
  readonly sudo: {
    readonly flavour: SudoFlavour;
    readonly version: string | null;
    readonly supportsRegex: boolean;
  };
  readonly coreutils: CoreutilsFlavour;
  readonly usrMerged: boolean;
  readonly firewall: {
    readonly backend: FirewallBackend;
    readonly ufwActive: boolean;
  };
  readonly ipv6: {
    readonly globalAddress: boolean;
  };
  readonly hestiaStack: {
    readonly installed: boolean;
    readonly web: HestiaWebStack;
    readonly mail: HestiaMailStack;
    readonly ftp: HestiaFtpStack;
    readonly db: readonly HestiaDbEngine[];
  };
  readonly phpVersions: readonly string[];
  readonly binaries: Readonly<Record<string, string | null>>;
  readonly toolkit: {
    readonly installed: boolean;
    readonly version: string | null;
  };
  readonly probedAt: string;
}

export interface PlatformCompatibilityReport {
  readonly compatibility: PlatformCompatibility;
  readonly warnings: readonly string[];
  readonly notes: readonly string[];
}

export function isOfficialSupportedOs(id: PlatformOsId, versionId: string): boolean {
  if (id === 'debian') {
    return OFFICIAL_SUPPORTED_DISTROS.debian.includes(versionId);
  }
  if (id === 'ubuntu') {
    return OFFICIAL_SUPPORTED_DISTROS.ubuntu.includes(versionId);
  }
  return false;
}

export function isSudoRegexSupported(flavour: SudoFlavour, version: string | null): boolean {
  if (flavour !== 'sudo' || !version) {
    return false;
  }
  const match = version.match(/^(\d+)\.(\d+)\.(\d+)/);
  if (!match) {
    return false;
  }
  const major = Number.parseInt(match[1]!, 10);
  const minor = Number.parseInt(match[2]!, 10);
  const patch = Number.parseInt(match[3]!, 10);
  if (major > 1) return true;
  if (major < 1) return false;
  if (minor > 9) return true;
  if (minor < 9) return false;
  return patch >= 10;
}

export function getPlatformCompatibility(profile: PlatformProfile): PlatformCompatibilityReport {
  const compatibility: PlatformCompatibility = profile.os.supported ? 'supported' : 'untested';
  const warnings: string[] = [];
  const notes: string[] = [];

  if (!profile.os.supported) {
    const label =
      profile.os.prettyName ||
      `${profile.os.id}${profile.os.versionId ? ` ${profile.os.versionId}` : ''}`.trim() ||
      'unknown OS';
    warnings.push(
      `Untested OS "${label}". Official HestiaCP ${VERIFIED_HESTIA_VERSION} matrix supports Debian 12/13 and Ubuntu 22.04/24.04/26.04; running in degraded compatibility mode.`,
    );
  }

  if (profile.sudo.flavour === 'sudo-rs') {
    notes.push(
      'sudo-rs detected: PCRE regex rules and mid-argument wildcards are unsupported; use literal-only sudoers.',
    );
  } else if (profile.sudo.flavour === 'sudo' && !profile.sudo.supportsRegex) {
    notes.push(
      `Classic sudo ${profile.sudo.version ?? ''} does not support PCRE ^...$ regex rules (< 1.9.10); use literal-only sudoers.`,
    );
  } else if (profile.sudo.flavour === 'absent') {
    notes.push('sudo binary was not found on target PATH.');
  }

  if (profile.coreutils === 'uutils') {
    notes.push('uutils coreutils detected.');
  }

  if (!profile.hestiaStack.installed) {
    notes.push('HestiaCP configuration not detected (/usr/local/hestia/conf/hestia.conf absent).');
  }

  return { compatibility, warnings, notes };
}

/**
 * Returns a reference Debian 12 PlatformProfile for offline defaults (e.g. sudoers generation).
 */
export function createDefaultPlatformProfile(): PlatformProfile {
  return {
    os: {
      id: 'debian',
      versionId: '12',
      codename: 'bookworm',
      prettyName: 'Debian GNU/Linux 12 (bookworm)',
      supported: true,
    },
    sudo: {
      flavour: 'sudo',
      version: '1.9.13p3',
      supportsRegex: true,
    },
    coreutils: 'gnu',
    usrMerged: true,
    firewall: {
      backend: 'nftables',
      ufwActive: false,
    },
    ipv6: {
      globalAddress: false,
    },
    hestiaStack: {
      installed: true,
      web: 'nginx+apache2',
      mail: 'exim4',
      ftp: 'vsftpd',
      db: ['mariadb'],
    },
    phpVersions: ['8.2', '8.3', '8.4'],
    binaries: { ...DEFAULT_PLATFORM_BINARIES },
    toolkit: {
      installed: false,
      version: null,
    },
    probedAt: '1970-01-01T00:00:00.000Z',
  };
}

/**
 * Resolves a binary path from a PlatformProfile, falling back to safe Debian/Ubuntu defaults.
 */
export function resolvePlatformBinary(
  binary: PlatformBinaryName,
  profile?: PlatformProfile,
): string {
  const fromProfile = profile?.binaries[binary];
  if (isSafeAbsoluteBinaryPath(fromProfile)) {
    return fromProfile;
  }
  return DEFAULT_PLATFORM_BINARIES[binary];
}

/**
 * Builds the batched single-call read-only SSH probe command to detect OS, sudo,
 * coreutils, usrmerge, firewall backend, IPv6, HestiaCP stack, PHP versions, binaries, and toolkit.
 */
export function buildPlatformProfileProbeCommand(
  binDir: string = DEFAULT_HESTIA_BIN_DIR,
  execMode: 'direct' | 'sudo' = 'direct',
): string {
  const normalizedBinDir = binDir.replace(/\/+$/, '') || DEFAULT_HESTIA_BIN_DIR;
  const quotedBinDir = posixQuote(normalizedBinDir);
  const binList = PLATFORM_BINARY_NAMES.join(' ');
  const hestiaConfProbe =
    execMode === 'sudo'
      ? `if [ -r /usr/local/hestia/conf/hestia.conf ]; then echo 'INSTALLED=yes'; grep -E '^(WEB_SYSTEM|PROXY_SYSTEM|WEB_RPROXY|MAIL_SYSTEM|FTP_SYSTEM|DB_SYSTEM|VERSION)=' /usr/local/hestia/conf/hestia.conf 2>/dev/null || true; else cfg=$(sudo -n ${quotedBinDir}/v-list-sys-config json 2>/dev/null | sed -n -E 's/.*"(WEB_SYSTEM|PROXY_SYSTEM|WEB_RPROXY|MAIL_SYSTEM|FTP_SYSTEM|DB_SYSTEM|VERSION)"[[:space:]]*:[[:space:]]*"([^"]*)".*/\\1=\\2/p' || true); if [ -n "$cfg" ]; then echo 'INSTALLED=yes'; printf '%s\\n' "$cfg"; else echo 'INSTALLED=no'; fi; fi`
      : "if [ -f /usr/local/hestia/conf/hestia.conf ]; then echo 'INSTALLED=yes'; grep -E '^(WEB_SYSTEM|PROXY_SYSTEM|WEB_RPROXY|MAIL_SYSTEM|FTP_SYSTEM|DB_SYSTEM|VERSION)=' /usr/local/hestia/conf/hestia.conf 2>/dev/null || true; else echo 'INSTALLED=no'; fi";

  return [
    'PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"',
    "echo '---OS_RELEASE---'",
    'cat /etc/os-release 2>/dev/null || true',
    "echo '---SUDO_VERSION---'",
    "if command -v sudo >/dev/null 2>&1; then (sudo -V 2>&1 | head -n 5 || true); else echo 'SUDO_ABSENT'; fi",
    "echo '---COREUTILS---'",
    '(ls --version 2>&1 || ls --help 2>&1 || true) | head -n 5',
    "echo '---USR_MERGED---'",
    "if [ -L /bin ]; then echo 'USR_MERGED=yes'; else stat -c '%F' /bin 2>/dev/null || echo 'USR_MERGED=no'; fi",
    "echo '---FIREWALL---'",
    'printf \'IPTABLES_VER=%s\\n\' "$(iptables --version 2>/dev/null | head -n 1 || true)"',
    'printf \'NFT_BIN=%s\\n\' "$(command -v nft 2>/dev/null || true)"',
    'printf \'NFT_ACTIVE=%s\\n\' "$(systemctl is-active nftables 2>/dev/null || true)"',
    'printf \'UFW_STATUS=%s\\n\' "$(ufw status 2>/dev/null | head -n 1 || systemctl is-active ufw 2>/dev/null || true)"',
    "echo '---IPV6---'",
    'ip -6 addr show scope global 2>/dev/null | head -n 20 || true',
    "echo '---HESTIA_CONF---'",
    hestiaConfProbe,
    "echo '---PHP_VERSIONS---'",
    'for d in /etc/php/*; do [ -d "$d/fpm" ] || [ -d "$d/cli" ] || continue; basename "$d"; done 2>/dev/null | sort -u || true',
    "echo '---BINARIES---'",
    `for b in ${binList}; do p=$(command -v "$b" 2>/dev/null || true); printf '%s=%s\\n' "$b" "$p"; done`,
    "echo '---TOOLKIT---'",
    `if [ -e ${quotedBinDir}/v-harden-server ] || [ -e ${quotedBinDir}/v-security-audit ]; then echo 'TOOLKIT_INSTALLED=yes'; grep -m1 -E '^VERSION=' ${quotedBinDir}/v-harden-server ${quotedBinDir}/v-security-audit 2>/dev/null || true; else echo 'TOOLKIT_INSTALLED=no'; fi`,
  ].join('; ');
}

function splitSections(rawStdout: string): Record<string, string[]> {
  const sections: Record<string, string[]> = {};
  let currentHeader: string | undefined;

  for (const rawLine of rawStdout.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    const match = trimmed.match(/^---([A-Z0-9_]+)---$/);
    if (match?.[1]) {
      currentHeader = match[1];
      sections[currentHeader] = [];
      continue;
    }
    if (currentHeader) {
      sections[currentHeader]!.push(rawLine);
    }
  }
  return sections;
}

function stripWrappingQuotes(value: string): string {
  const trimmed = value.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function parseKeyValues(lines: readonly string[]): Record<string, string> {
  const map: Record<string, string> = {};
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eqIndex = trimmed.indexOf('=');
    if (eqIndex <= 0) continue;
    const key = trimmed.slice(0, eqIndex).trim();
    const value = stripWrappingQuotes(trimmed.slice(eqIndex + 1));
    if (key.length > 0) {
      map[key] = value;
    }
  }
  return map;
}

function parseOsSection(lines: readonly string[]): PlatformProfile['os'] {
  const kv = parseKeyValues(lines);
  const rawId = (kv['ID'] ?? '').toLowerCase();
  const id: PlatformOsId = rawId === 'debian' ? 'debian' : rawId === 'ubuntu' ? 'ubuntu' : 'unknown';
  const versionId = kv['VERSION_ID'] ?? '';
  const codename = kv['VERSION_CODENAME'] ?? '';
  const prettyName = kv['PRETTY_NAME'] || `${rawId || 'unknown'} ${versionId}`.trim();
  const supported = isOfficialSupportedOs(id, versionId);

  return {
    id,
    versionId,
    codename,
    prettyName,
    supported,
  };
}

function parseSudoSection(lines: readonly string[]): PlatformProfile['sudo'] {
  const joined = lines.map((l) => l.trim()).filter(Boolean).join('\n');
  if (!joined || joined.includes('SUDO_ABSENT')) {
    return { flavour: 'absent', version: null, supportsRegex: false };
  }

  if (/sudo-rs/i.test(joined)) {
    const rsMatch = joined.match(/sudo-rs\s+(?:version\s+)?([0-9]+\.[0-9]+[^\s,]*)/i);
    return {
      flavour: 'sudo-rs',
      version: rsMatch?.[1] ?? null,
      supportsRegex: false,
    };
  }

  const classicMatch = joined.match(/Sudo\s+version\s+([0-9]+\.[0-9]+\.[0-9]+[^\s,]*)/i);
  if (classicMatch?.[1]) {
    const version = classicMatch[1];
    return {
      flavour: 'sudo',
      version,
      supportsRegex: isSudoRegexSupported('sudo', version),
    };
  }

  return { flavour: 'absent', version: null, supportsRegex: false };
}

function parseCoreutilsSection(lines: readonly string[]): CoreutilsFlavour {
  const joined = lines.join('\n');
  if (/uutils|rust-coreutils/i.test(joined)) {
    return 'uutils';
  }
  if (/GNU\s+coreutils/i.test(joined)) {
    return 'gnu';
  }
  return 'unknown';
}

function parseUsrMergedSection(lines: readonly string[]): boolean {
  const joined = lines.join('\n').toLowerCase();
  return joined.includes('usr_merged=yes') || joined.includes('symbolic link');
}

function parseFirewallSection(lines: readonly string[]): PlatformProfile['firewall'] {
  const kv = parseKeyValues(lines);
  const iptablesVer = kv['IPTABLES_VER'] ?? '';
  const nftBin = kv['NFT_BIN'] ?? '';
  const nftActive = (kv['NFT_ACTIVE'] ?? '').toLowerCase() === 'active';
  const ufwRaw = kv['UFW_STATUS'] ?? '';

  let backend: FirewallBackend = 'unknown';
  if (nftActive || (nftBin.length > 0 && iptablesVer.length === 0)) {
    backend = 'nftables';
  } else if (/nf_tables/i.test(iptablesVer)) {
    backend = 'iptables-nft';
  } else if (/legacy/i.test(iptablesVer)) {
    backend = 'iptables-legacy';
  } else if (nftBin.length > 0) {
    backend = 'nftables';
  }

  const ufwActive = /^(?:Status:\s*active|active)\b/i.test(ufwRaw);
  return { backend, ufwActive };
}

function parseIpv6Section(lines: readonly string[]): PlatformProfile['ipv6'] {
  const globalAddress = lines.some((line) => /\binet6\s+/i.test(line));
  return { globalAddress };
}

function parseBinariesSection(lines: readonly string[]): Readonly<Record<string, string | null>> {
  const kv = parseKeyValues(lines);
  const result: Record<string, string | null> = {};
  for (const name of PLATFORM_BINARY_NAMES) {
    const val = kv[name]?.trim() ?? '';
    result[name] = isSafeAbsoluteBinaryPath(val) ? val : null;
  }
  return result;
}

function parseHestiaStackSection(
  lines: readonly string[],
  binaries: Readonly<Record<string, string | null>>,
): PlatformProfile['hestiaStack'] {
  const kv = parseKeyValues(lines);
  if (kv['INSTALLED'] !== 'yes') {
    return {
      installed: false,
      web: 'unknown',
      mail: 'none',
      ftp: 'none',
      db: [],
    };
  }

  const webSystem = (kv['WEB_SYSTEM'] ?? '').trim().toLowerCase();
  const proxySystem = (
    kv['PROXY_SYSTEM']?.trim() ||
    kv['WEB_RPROXY']?.trim() ||
    ''
  ).toLowerCase();
  let web: HestiaWebStack = 'unknown';
  if ((proxySystem === 'nginx' && webSystem === 'apache2') || webSystem === 'nginx+apache2') {
    web = 'nginx+apache2';
  } else if (proxySystem === 'nginx' || webSystem === 'nginx') {
    web = 'nginx';
  }

  const mailSystem = (kv['MAIL_SYSTEM'] ?? '').trim().toLowerCase();
  let mail: HestiaMailStack = 'none';
  if (mailSystem === 'exim4') {
    mail = 'exim4';
  } else if (mailSystem === 'postfix' || Boolean(binaries['postqueue'])) {
    mail = 'postfix';
  }

  const ftpSystem = (kv['FTP_SYSTEM'] ?? '').toLowerCase();
  const ftp: HestiaFtpStack =
    ftpSystem === 'vsftpd' ? 'vsftpd' : ftpSystem === 'proftpd' ? 'proftpd' : 'none';

  const dbRaw = (kv['DB_SYSTEM'] ?? '').toLowerCase();
  const dbEngines: HestiaDbEngine[] = [];
  for (const token of dbRaw.split(',')) {
    const trimmed = token.trim();
    if (!trimmed) continue;
    if (trimmed === 'mariadb') {
      if (!dbEngines.includes('mariadb')) dbEngines.push('mariadb');
    } else if (trimmed === 'mysql') {
      const engine: HestiaDbEngine = binaries['mariadb-admin'] ? 'mariadb' : 'mysql';
      if (!dbEngines.includes(engine)) dbEngines.push(engine);
    } else if (trimmed === 'pgsql') {
      if (!dbEngines.includes('pgsql')) dbEngines.push('pgsql');
    }
  }

  return {
    installed: true,
    web,
    mail,
    ftp,
    db: dbEngines,
  };
}

function parsePhpVersionsSection(lines: readonly string[]): readonly string[] {
  const versions = new Set<string>();
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (/^\d+\.\d+$/.test(trimmed)) {
      versions.add(trimmed);
    }
  }
  return [...versions].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
}

function parseToolkitSection(lines: readonly string[]): PlatformProfile['toolkit'] {
  const kv = parseKeyValues(lines);
  const installed = kv['TOOLKIT_INSTALLED'] === 'yes';
  const rawVer = kv['VERSION']?.trim() ?? '';
  return {
    installed,
    version: installed && rawVer.length > 0 ? rawVer : null,
  };
}

/**
 * Pure parser for batched platform profile SSH probe output.
 */
export function parsePlatformProfile(rawStdout: string): PlatformProfile {
  const sections = splitSections(rawStdout);
  const binaries = parseBinariesSection(sections['BINARIES'] ?? []);

  return {
    os: parseOsSection(sections['OS_RELEASE'] ?? []),
    sudo: parseSudoSection(sections['SUDO_VERSION'] ?? []),
    coreutils: parseCoreutilsSection(sections['COREUTILS'] ?? []),
    usrMerged: parseUsrMergedSection(sections['USR_MERGED'] ?? []),
    firewall: parseFirewallSection(sections['FIREWALL'] ?? []),
    ipv6: parseIpv6Section(sections['IPV6'] ?? []),
    hestiaStack: parseHestiaStackSection(sections['HESTIA_CONF'] ?? [], binaries),
    phpVersions: parsePhpVersionsSection(sections['PHP_VERSIONS'] ?? []),
    binaries,
    toolkit: parseToolkitSection(sections['TOOLKIT'] ?? []),
    probedAt: new Date().toISOString(),
  };
}
