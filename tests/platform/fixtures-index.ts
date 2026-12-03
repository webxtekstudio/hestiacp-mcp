import { readFileSync } from 'node:fs';

export const SUPPORTED_DISTRO_IDS = [
  'debian-12',
  'debian-13',
  'ubuntu-22.04',
  'ubuntu-24.04',
  'ubuntu-26.04',
] as const;

export type SupportedDistroId = (typeof SUPPORTED_DISTRO_IDS)[number];

export interface DistroExpectedProfile {
  readonly osId: 'debian' | 'ubuntu';
  readonly versionId: string;
  readonly codename: string;
  readonly prettyName: string;
  readonly supported: boolean;
  readonly sudoFlavour: 'sudo' | 'sudo-rs' | 'absent';
  readonly sudoVersion: string | null;
  readonly sudoSupportsRegex: boolean;
  readonly coreutils: 'gnu' | 'uutils' | 'unknown';
  readonly usrMerged: boolean;
  readonly firewallBackend: 'nftables' | 'iptables-nft' | 'iptables-legacy' | 'unknown';
}

export interface DistroPlatformFixture {
  readonly id: SupportedDistroId;
  readonly expected: DistroExpectedProfile;
  readonly osRelease: string;
  readonly sudoVersion: string;
  readonly lsVersion: string;
  readonly dfOutput: string;
  readonly duOutput: string;
  readonly statCronOutput: string;
  readonly psOutput: string;
  readonly ipAddrOutput: string;
  readonly ssOutput: string;
  readonly sshdT: string;
  readonly sysctlOutput: string;
  readonly passwdLines: string;
  readonly aptUpgradable: string;
  readonly systemdAnalyze: string;
}

const FIXTURE_CACHE = new Map<SupportedDistroId, DistroPlatformFixture>();

/**
 * Loads and caches a captured command-output fixture for one of the 5 supported HestiaCP distros.
 */
export function loadDistroFixture(id: SupportedDistroId): DistroPlatformFixture {
  const cached = FIXTURE_CACHE.get(id);
  if (cached) {
    return cached;
  }

  const raw = readFileSync(new URL(`./fixtures/${id}.json`, import.meta.url), 'utf8');
  const parsed = JSON.parse(raw) as DistroPlatformFixture;
  FIXTURE_CACHE.set(id, parsed);
  return parsed;
}

/**
 * Returns captured fixtures for all 5 officially supported HestiaCP 1.10.10 distros.
 */
export function loadAllDistroFixtures(): readonly DistroPlatformFixture[] {
  return SUPPORTED_DISTRO_IDS.map((id) => loadDistroFixture(id));
}

/**
 * Map of all 5 distro fixtures keyed by canonical distro identifier.
 */
export const DISTRO_FIXTURES: Readonly<Record<SupportedDistroId, DistroPlatformFixture>> = {
  'debian-12': loadDistroFixture('debian-12'),
  'debian-13': loadDistroFixture('debian-13'),
  'ubuntu-22.04': loadDistroFixture('ubuntu-22.04'),
  'ubuntu-24.04': loadDistroFixture('ubuntu-24.04'),
  'ubuntu-26.04': loadDistroFixture('ubuntu-26.04'),
};

/**
 * Formats a captured distro fixture into the batched SSH probe stdout consumed by parsePlatformProfile().
 */
export function buildPlatformProbeOutput(fixture: DistroPlatformFixture): string {
  const ipv6Match = fixture.ipAddrOutput.match(/\b(2001:db8:[0-9a-f:]+(?:\/\d+)?)/i);
  const iptablesLine =
    fixture.expected.firewallBackend === 'iptables-nft'
      ? 'IPTABLES_VER=iptables v1.8.7 (nf_tables)'
      : 'IPTABLES_VER=';
  const nftActiveLine =
    fixture.expected.firewallBackend === 'nftables' ? 'NFT_ACTIVE=active' : 'NFT_ACTIVE=inactive';
  const phpMatches = [...fixture.psOutput.matchAll(/php-fpm(\d+\.\d+)/g)]
    .map((m) => m[1])
    .filter((v): v is string => typeof v === 'string');

  return [
    '---OS_RELEASE---',
    fixture.osRelease.trimEnd(),
    '---SUDO_VERSION---',
    fixture.sudoVersion.trimEnd(),
    '---COREUTILS---',
    fixture.lsVersion.trimEnd(),
    '---USR_MERGED---',
    fixture.expected.usrMerged ? 'USR_MERGED=yes' : 'USR_MERGED=no',
    '---FIREWALL---',
    iptablesLine,
    'NFT_BIN=/usr/sbin/nft',
    nftActiveLine,
    'UFW_STATUS=Status: inactive',
    '---IPV6---',
    ipv6Match?.[1] ? `    inet6 ${ipv6Match[1]} scope global dynamic` : '',
    '---HESTIA_CONF---',
    'INSTALLED=yes',
    "WEB_SYSTEM='apache2'",
    "WEB_RPROXY='nginx'",
    "MAIL_SYSTEM='exim4'",
    "FTP_SYSTEM='vsftpd'",
    "DB_SYSTEM='mysql'",
    "VERSION='1.10.10'",
    '---PHP_VERSIONS---',
    ...phpMatches,
    '---BINARIES---',
    'systemctl=/usr/bin/systemctl',
    'journalctl=/usr/bin/journalctl',
    'nginx=/usr/sbin/nginx',
    'apache2ctl=/usr/sbin/apache2ctl',
    'mariadb-admin=/usr/bin/mariadb-admin',
    'mysqladmin=/usr/bin/mysqladmin',
    'exim4=/usr/sbin/exim4',
    'exim=',
    'fail2ban-client=/usr/bin/fail2ban-client',
    'cscli=',
    'crowdsec=',
    'sshd=/usr/sbin/sshd',
    'sysctl=/usr/sbin/sysctl',
    'ip=/usr/sbin/ip',
    'ss=/usr/bin/ss',
    'iptables=/usr/sbin/iptables',
    'ip6tables=/usr/sbin/ip6tables',
    'nft=/usr/sbin/nft',
    'apt-get=/usr/bin/apt-get',
    'apt-mark=/usr/bin/apt-mark',
    'openssl=/usr/bin/openssl',
    'tail=/usr/bin/tail',
    'grep=/usr/bin/grep',
    'stat=/usr/bin/stat',
    'ps=/usr/bin/ps',
    'df=/usr/bin/df',
    'du=/usr/bin/du',
    'sort=/usr/bin/sort',
    'head=/usr/bin/head',
    'ssh-keygen=/usr/bin/ssh-keygen',
    'doveconf=/usr/bin/doveconf',
    'named-checkconf=/usr/sbin/named-checkconf',
    'systemd-analyze=/usr/bin/systemd-analyze',
    'timedatectl=/usr/bin/timedatectl',
    'timeout=/usr/bin/timeout',
    '---TOOLKIT---',
    'TOOLKIT_INSTALLED=no',
  ].join('\n');
}
