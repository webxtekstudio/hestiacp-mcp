import { randomBytes } from 'node:crypto';
import type { SshExecMode } from '../../config/env.js';
import type { PlatformBinaryName, PlatformProfile } from '../../platform/profile.js';
import { redactText } from '../../security/redact.js';
import { parseMarkerSections, safeJsonParse } from '../../tools/shared.js';
import { parseKeyValueLines } from '../../tools/serverops/parsers.js';
import {
  formatProbePrivilegeCommand,
  posixQuote,
  registerSshProbe,
  resolveProbeBinary,
  type SshProbeBuildContext,
} from './probe-registry.js';
import { buildHestiaVersionReadCommand } from './command-builders.js';
import type { RegisteredProbeParams } from '../types.js';

export const ADVISOR_PROBE_IDS = {
  SSH: 'advisor_ssh',
  KRN: 'advisor_krn',
  FW: 'advisor_fw',
  FS: 'advisor_fs',
  PATCH: 'advisor_patch',
  WEB: 'advisor_web',
} as const;

export type AdvisorProbeId = (typeof ADVISOR_PROBE_IDS)[keyof typeof ADVISOR_PROBE_IDS];

const NONCE_REGEX = /^[0-9a-f]{8,32}$/;

const SUDOERS_ALLOWLISTED_SYSCTL_KEYS = new Set([
  'net.ipv4.tcp_congestion_control',
  'net.ipv4.tcp_syncookies',
  'net.ipv4.conf.all.rp_filter',
  'net.ipv4.conf.all.accept_redirects',
  'net.ipv4.conf.all.send_redirects',
  'net.ipv4.conf.all.accept_source_route',
  'fs.suid_dumpable',
  'kernel.panic',
  'vm.swappiness',
]);

const ADVISOR_SYSCTL_KEYS = [
  'kernel.randomize_va_space',
  'net.ipv4.tcp_syncookies',
  'net.ipv4.conf.all.rp_filter',
  'net.ipv4.conf.default.rp_filter',
  'net.ipv4.conf.all.accept_redirects',
  'net.ipv4.conf.all.send_redirects',
  'net.ipv6.conf.all.accept_redirects',
  'net.ipv4.conf.all.accept_source_route',
  'net.ipv6.conf.all.accept_source_route',
  'fs.suid_dumpable',
  'net.ipv4.conf.all.log_martians',
  'net.ipv4.ip_forward',
] as const;

function parseProbeNonce(raw: RegisteredProbeParams): { readonly nonce: string } {
  const rawNonce = raw['nonce'];
  if (typeof rawNonce === 'string' && NONCE_REGEX.test(rawNonce)) {
    return { nonce: rawNonce };
  }
  return { nonce: randomBytes(6).toString('hex') };
}

function sectionEcho(nonce: string, name: string): string {
  return `echo ${posixQuote(`__ADV_${nonce}_${name}__`)}`;
}

function binExpr(
  execMode: SshExecMode,
  profile: PlatformProfile,
  binary: PlatformBinaryName,
  useSudo: boolean,
): string {
  const resolved = resolveProbeBinary(profile, binary);
  return useSudo ? formatProbePrivilegeCommand(execMode, resolved) : resolved;
}

function buildAdvisorSshCommand(
  params: { readonly nonce: string },
  profile: PlatformProfile,
  context: { readonly execMode: SshExecMode },
): string {
  const sshdPriv = binExpr(context.execMode, profile, 'sshd', true);
  const grepBin = resolveProbeBinary(profile, 'grep');

  return [
    sectionEcho(params.nonce, 'SSHD'),
    `(${sshdPriv} -T 2>/dev/null | ${grepBin} -E '^(permitrootlogin|passwordauthentication|maxauthtries|kbdinteractiveauthentication|challengeresponseauthentication|permitemptypasswords|pubkeyauthentication)\\b' || true)`,
    sectionEcho(params.nonce, 'AUTH_KEYS'),
    `readable=0; total=0; for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do [ -r "$f" ] || continue; readable=$((readable+1)); c=$(${grepBin} -cE '^(ssh-(rsa|ed25519|dss)|ecdsa-sha2-|sk-)' "$f" 2>/dev/null || true); total=$((total+\${c:-0})); done; printf 'readable_files=%d\\nkey_count=%d\\n' "$readable" "$total"`,
  ].join('; ');
}

function buildAdvisorKrnCommand(
  params: { readonly nonce: string },
  profile: PlatformProfile,
  context: { readonly execMode: SshExecMode },
): string {
  const sysctlBin = resolveProbeBinary(profile, 'sysctl');
  const sysctlPriv = binExpr(context.execMode, profile, 'sysctl', true);
  const ipBin = resolveProbeBinary(profile, 'ip');

  const sysctlChecks = ADVISOR_SYSCTL_KEYS.map((key) => {
    const procPath = `/proc/sys/${key.replaceAll('.', '/')}`;
    const reader =
      context.execMode === 'sudo' && SUDOERS_ALLOWLISTED_SYSCTL_KEYS.has(key)
        ? `v=$(${sysctlPriv} -n ${key} 2>/dev/null || ${sysctlBin} -n ${key} 2>/dev/null || cat ${procPath} 2>/dev/null || true)`
        : `v=$(${sysctlBin} -n ${key} 2>/dev/null || cat ${procPath} 2>/dev/null || true)`;
    return `${reader}; [ -n "$v" ] && printf '%s = %s\\n' '${key}' "$v"`;
  });

  return [
    sectionEcho(params.nonce, 'SYSCTL'),
    `(${sysctlChecks.join('; ')}; true)`,
    sectionEcho(params.nonce, 'NET_IFACES'),
    `(${ipBin} -o link show 2>/dev/null | awk -F': ' '{print $2}' | cut -d@ -f1 || ls -1 /sys/class/net 2>/dev/null || true)`,
  ].join('; ');
}

function buildAdvisorFwCommand(
  params: { readonly nonce: string },
  profile: PlatformProfile,
  context: { readonly execMode: SshExecMode; readonly binDir: string },
): string {
  const sudoPrefix = context.execMode === 'sudo' ? 'sudo -n ' : '';
  const normalizedBinDir = context.binDir.replace(/\/+$/, '') || '/usr/local/hestia/bin';
  const ipBin = resolveProbeBinary(profile, 'ip');
  const ip6tablesPriv = binExpr(context.execMode, profile, 'ip6tables', true);
  const nftBin = resolveProbeBinary(profile, 'nft');
  const nftPriv = binExpr(context.execMode, profile, 'nft', true);
  const ssBin = resolveProbeBinary(profile, 'ss');
  const ssPriv = binExpr(context.execMode, profile, 'ss', true);
  const f2bPriv = binExpr(context.execMode, profile, 'fail2ban-client', true);
  const cscliPriv = binExpr(context.execMode, profile, 'cscli', true);
  const systemctlBin = resolveProbeBinary(profile, 'systemctl');

  const hestiaFwCmd = profile.hestiaStack.installed
    ? `(${sudoPrefix}${posixQuote(`${normalizedBinDir}/v-list-firewall`)} json 2>/dev/null || echo 'FW_UNAVAILABLE')`
    : "echo 'HESTIA_NOT_INSTALLED'";
  const hestiaBanCmd = profile.hestiaStack.installed
    ? `(${sudoPrefix}${posixQuote(`${normalizedBinDir}/v-list-firewall-ban`)} json 2>/dev/null || echo 'BANS_UNAVAILABLE')`
    : "echo 'HESTIA_NOT_INSTALLED'";

  return [
    sectionEcho(params.nonce, 'IPV6_ADDR'),
    `(${ipBin} -6 addr show scope global 2>/dev/null | head -n 20 || true)`,
    sectionEcho(params.nonce, 'IPV6_GUARD'),
    `(${ip6tablesPriv} -S INPUT 2>/dev/null | head -n 40 || true); (${nftPriv} list tables ip6 2>/dev/null | head -n 20 || true); (${nftBin} list tables inet 2>/dev/null | head -n 20 || true)`,
    sectionEcho(params.nonce, 'SOCKETS'),
    `(${ssPriv} -tuln 2>/dev/null || ${ssBin} -tuln 2>/dev/null || true)`,
    sectionEcho(params.nonce, 'HESTIA_FW'),
    hestiaFwCmd,
    sectionEcho(params.nonce, 'HESTIA_BANS'),
    hestiaBanCmd,
    sectionEcho(params.nonce, 'FAIL2BAN'),
    `(if ${f2bPriv} status >/dev/null 2>&1; then ${f2bPriv} status 2>/dev/null; jails=$(${f2bPriv} status 2>/dev/null | awk -F: '/Jail list:/ {print $2}' | tr ',' ' '); for j in $jails; do [ -n "$j" ] || continue; cnt=$(${f2bPriv} status "$j" 2>/dev/null | awk -F: '/Currently banned:/ {print $2}' | tr -d ' \\t\\r' || true); printf 'JAIL_COUNT %s=%s\\n' "$j" "\${cnt:-unknown}"; done; else echo 'FAIL2BAN_UNAVAILABLE'; fi)`,
    sectionEcho(params.nonce, 'FW_BAN_CHAINS'),
    `(if iptables -L -n >/dev/null 2>&1; then echo 'FW_CHAINS_OK'; iptables -L -n 2>/dev/null | grep -cE '^(DROP|REJECT)\\b' || true; elif ${nftBin} list ruleset >/dev/null 2>&1; then echo 'FW_CHAINS_OK'; ${nftBin} list ruleset 2>/dev/null | grep -cE 'elements = \\{|drop|reject' || true; else echo 'FW_CHAINS_UNREADABLE'; fi)`,
    sectionEcho(params.nonce, 'CROWDSEC'),
    `(if [ -x /usr/bin/cscli ] || command -v cscli >/dev/null 2>&1; then printf 'LAPI_ACTIVE=%s\\n' "$(${systemctlBin} is-active crowdsec 2>/dev/null || (pgrep -x crowdsec >/dev/null 2>&1 && echo active) || echo unknown)"; (${cscliPriv} bouncers list -o json 2>/dev/null || echo '[]'); else echo 'CROWDSEC_NOT_INSTALLED'; fi)`,
  ].join('; ');
}

function buildAdvisorFsCommand(
  params: { readonly nonce: string },
  profile: PlatformProfile,
): string {
  const statBin = resolveProbeBinary(profile, 'stat');
  const grepBin = resolveProbeBinary(profile, 'grep');

  return [
    sectionEcho(params.nonce, 'FILE_MODES'),
    `for p in /etc/shadow /etc/passwd /etc/crontab /tmp; do if [ -e "$p" ]; then ${statBin} -c '%n|%a|%U:%G' "$p" 2>/dev/null || true; else printf '%s|ABSENT|-\\n' "$p"; fi; done`,
    sectionEcho(params.nonce, 'TMP_MOUNT'),
    `(awk '$2=="/tmp" {print $4}' /proc/mounts 2>/dev/null || echo 'NO_SEPARATE_MOUNT')`,
    sectionEcho(params.nonce, 'HESTIA_BIN_WW'),
    `if [ -d /usr/local/hestia/bin ]; then echo 'HESTIA_BIN_PRESENT'; find /usr/local/hestia/bin -maxdepth 1 -perm -0002 -print 2>/dev/null | head -n 20 || true; else echo 'HESTIA_BIN_ABSENT'; fi`,
    sectionEcho(params.nonce, 'SUID_BINS'),
    `(find /usr/bin /usr/sbin /bin /sbin -xdev -type f -perm -4000 2>/dev/null | sort -u | head -n 200 || true)`,
    sectionEcho(params.nonce, 'CAPS'),
    `(if command -v getcap >/dev/null 2>&1; then echo 'GETCAP_PRESENT'; getcap -r /usr/bin /usr/sbin /bin /sbin 2>/dev/null | head -n 100 || true; else echo 'GETCAP_ABSENT'; fi)`,
    sectionEcho(params.nonce, 'UID0'),
    `(awk -F: '$3 == 0 {print $1}' /etc/passwd 2>/dev/null || true)`,
    sectionEcho(params.nonce, 'LASTLOG'),
    `(lastlog 2>/dev/null | head -n 50 || true)`,
    sectionEcho(params.nonce, 'SUDOERS'),
    `readable=0; hits=''; for f in /etc/sudoers /etc/sudoers.d/*; do [ -f "$f" ] || continue; [ -r "$f" ] || continue; readable=$((readable+1)); if ${grepBin} -qE '^[[:space:]]*[^#[:space:]].*NOPASSWD:[[:space:]]*ALL([[:space:]]|$)' "$f" 2>/dev/null; then hits="$hits $f"; fi; done; printf 'readable=%d\\nhits=%s\\n' "$readable" "$hits"`,
  ].join('; ');
}

function buildAdvisorPatchCommand(
  params: { readonly nonce: string },
  profile: PlatformProfile,
  context: SshProbeBuildContext,
): string {
  const aptGetBin = resolveProbeBinary(profile, 'apt-get');
  const grepBin = resolveProbeBinary(profile, 'grep');
  const headBin = resolveProbeBinary(profile, 'head');
  const statBin = resolveProbeBinary(profile, 'stat');
  const sortBin = resolveProbeBinary(profile, 'sort');

  return [
    sectionEcho(params.nonce, 'AUTO_UPGRADES'),
    `if [ -f /etc/apt/apt.conf.d/20auto-upgrades ]; then cat /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null || true; else echo 'AUTO_UPGRADES_ABSENT'; fi`,
    sectionEcho(params.nonce, 'APT_UPGRADES'),
    `(apt_inst=$(${aptGetBin} -s upgrade 2>/dev/null | ${grepBin} -E '^Inst ' || true); printf 'pending=%s\\nsecurity=%s\\n' "$(printf '%s\\n' "$apt_inst" | ${grepBin} -c '^Inst ' || true)" "$(printf '%s\\n' "$apt_inst" | ${grepBin} -ci security || true)")`,
    sectionEcho(params.nonce, 'REBOOT'),
    `([ -f /var/run/reboot-required ] && echo 'REBOOT_REQUIRED=yes' || echo 'REBOOT_REQUIRED=no'); ${headBin} -c 1024 /var/run/reboot-required.pkgs 2>/dev/null || true`,
    sectionEcho(params.nonce, 'KEEP_CONFIGS'),
    `(${grepBin} -rlE 'force-confdef|force-confold' /etc/apt/apt.conf.d/ 2>/dev/null | ${headBin} -n 10 || true)`,
    sectionEcho(params.nonce, 'APT_FRESHNESS'),
    `(printf 'NOW=%s\\n' "$(date +%s 2>/dev/null || echo 0)"; newest=0; for f in /var/lib/apt/periodic/update-success-stamp /var/lib/apt/lists/*; do [ -e "$f" ] || continue; ts=$(${statBin} -c '%Y' "$f" 2>/dev/null || echo 0); case "$ts" in ''|*[!0-9]*) continue;; esac; [ "$ts" -gt "$newest" ] && newest="$ts"; done; printf 'NEWEST_MTIME=%s\\n' "$newest")`,
    sectionEcho(params.nonce, 'HESTIA_VERSION'),
    buildHestiaVersionReadCommand(context.execMode, context.binDir, grepBin),
    `(${sortBin} --version >/dev/null 2>&1 || true)`,
  ].join('; ');
}

function buildAdvisorWebCommand(
  params: { readonly nonce: string },
  profile: PlatformProfile,
): string {
  const grepBin = resolveProbeBinary(profile, 'grep');
  const headBin = resolveProbeBinary(profile, 'head');

  const nginxRealIpPaths =
    '/etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf /etc/nginx/conf.d/*.inc /etc/nginx/snippets/* /etc/nginx/sites-enabled/* /home/*/conf/web/*/nginx*.conf';
  const apacheRealIpPaths =
    '/etc/apache2/mods-enabled/remoteip.conf /etc/apache2/conf-enabled/*.conf /etc/apache2/sites-enabled/* /home/*/conf/web/*/apache2*.conf';
  const nginxRealIpCmd = `(${grepBin} -h -E '^[[:space:]]*(set_real_ip_from|real_ip_header|real_ip_recursive)[[:space:]]' ${nginxRealIpPaths} 2>/dev/null | ${headBin} -n 400 || true)`;
  const apacheRealIpCmd =
    `(apache_rip=$(${grepBin} -h -E '^[[:space:]]*(RemoteIPHeader|RemoteIPTrustedProxy|RemoteIPInternalProxy|RemoteIPTrustedProxyList|RemoteIPInternalProxyList)[[:space:]]' ${apacheRealIpPaths} 2>/dev/null | ${headBin} -n 400 || true); ` +
    `if [ -n "$apache_rip" ]; then printf '%s\\n' "$apache_rip"; ` +
    `printf '%s\\n' "$apache_rip" | awk '/^[[:space:]]*RemoteIP(Trusted|Internal)ProxyList[[:space:]]+/ { sub(/#.*/, ""); print $2 }' | tr -d "\\"';" | while IFS= read -r p; do ` +
    `case "$p" in *..*) continue;; /etc/apache2/*|/etc/nginx/*|/usr/local/hestia/*) if [ -r "$p" ] && [ -f "$p" ]; then ${grepBin} -h -E -v '^[[:space:]]*(#|$)' "$p" 2>/dev/null | ${headBin} -n 200 | sed 's/^/RemoteIPTrustedProxy /' || true; fi;; esac; done; fi)`;

  return [
    sectionEcho(params.nonce, 'NGINX_CFG'),
    `if [ -f /etc/nginx/nginx.conf ]; then echo 'NGINX_PRESENT'; ${grepBin} -h -E '^[[:space:]]*(server_tokens|ssl_protocols|limit_req_zone)[[:space:]]' /etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf 2>/dev/null | ${headBin} -n 50 || true; else echo 'NGINX_ABSENT'; fi`,
    sectionEcho(params.nonce, 'PHP_POOLS'),
    `for f in /etc/php/*/fpm/pool.d/*.conf; do [ -f "$f" ] || continue; printf '__POOL_FILE__=%s\\n' "$f"; ${grepBin} -h -E '^[[:space:]]*(\\[.*\\]|user[[:space:]]*=|php_admin_value\\[open_basedir\\][[:space:]]*=)' "$f" 2>/dev/null | ${headBin} -n 30 || true; done`,
    sectionEcho(params.nonce, 'PHP_INI'),
    `(${grepBin} -H -E '^[[:space:]]*disable_functions[[:space:]]*=' /etc/php/*/fpm/php.ini 2>/dev/null | ${headBin} -n 30 || true)`,
    sectionEcho(params.nonce, 'WP_DOCROOTS'),
    `(find /home/*/web/*/public_html -maxdepth 2 -name 'wp-config.php' 2>/dev/null | ${headBin} -n 50 || true)`,
    sectionEcho(params.nonce, 'WP_XMLRPC_BLOCKS'),
    `(${grepBin} -rlE 'location[[:space:]]+.*xmlrpc\\.php' /home/*/conf/web/*/nginx*.conf /etc/nginx/conf.d/*.conf /usr/local/hestia/data/templates/web/nginx/ 2>/dev/null | ${headBin} -n 100 || true)`,
    sectionEcho(params.nonce, 'REAL_IP_CFG'),
    `${nginxRealIpCmd}; ${apacheRealIpCmd}`,
  ].join('; ');
}

let registered = false;

/**
 * Idempotently registers all 6 read-only batched SSH advisor probes in the SSH probe registry.
 */
export function registerAdvisorProbes(): void {
  if (registered) {
    return;
  }

  registerSshProbe<{ readonly nonce: string }>({
    id: ADVISOR_PROBE_IDS.SSH,
    description: 'Batched read-only OpenSSH effective configuration and authorized_keys count probe',
    readOnly: true,
    allowRetry: true,
    parseParams: parseProbeNonce,
    buildCommand: buildAdvisorSshCommand,
  });

  registerSshProbe<{ readonly nonce: string }>({
    id: ADVISOR_PROBE_IDS.KRN,
    description: 'Batched read-only kernel sysctl and network interface probe',
    readOnly: true,
    allowRetry: true,
    parseParams: parseProbeNonce,
    buildCommand: buildAdvisorKrnCommand,
  });

  registerSshProbe<{ readonly nonce: string }>({
    id: ADVISOR_PROBE_IDS.FW,
    description: 'Batched read-only IPv4/IPv6 firewall, sockets, Fail2Ban, and CrowdSec probe',
    readOnly: true,
    allowRetry: true,
    parseParams: parseProbeNonce,
    buildCommand: buildAdvisorFwCommand,
  });

  registerSshProbe<{ readonly nonce: string }>({
    id: ADVISOR_PROBE_IDS.FS,
    description: 'Batched read-only filesystem permissions, SUID, capabilities, UID 0, and sudoers probe',
    readOnly: true,
    allowRetry: true,
    parseParams: parseProbeNonce,
    buildCommand: buildAdvisorFsCommand,
  });

  registerSshProbe<{ readonly nonce: string }>({
    id: ADVISOR_PROBE_IDS.PATCH,
    description: 'Batched read-only APT unattended-upgrades, security patches, reboot, and Hestia version probe',
    readOnly: true,
    allowRetry: true,
    parseParams: parseProbeNonce,
    buildCommand: buildAdvisorPatchCommand,
  });

  registerSshProbe<{ readonly nonce: string }>({
    id: ADVISOR_PROBE_IDS.WEB,
    description: 'Batched read-only Nginx, PHP-FPM pool isolation, and WordPress xmlrpc.php coverage probe',
    readOnly: true,
    allowRetry: true,
    parseParams: parseProbeNonce,
    buildCommand: buildAdvisorWebCommand,
  });

  registered = true;
}

// Self-register on module import.
registerAdvisorProbes();

/**
 * Parses nonce-isolated (`__ADV_<nonce>_<SECTION>__`) or standard (`---<SECTION>---`) sections.
 */
export function parseAdvisorProbeSections(
  rawStdout: string,
  nonce?: string,
  secrets: readonly string[] = [],
): Record<string, string[]> {
  const redacted = redactText(rawStdout, secrets);
  if (nonce && NONCE_REGEX.test(nonce)) {
    const pattern = new RegExp(`^__ADV_${nonce}_([A-Z0-9_]+)__$`);
    const sections = parseMarkerSections(redacted, pattern);
    if (Object.keys(sections).length > 0) {
      return sections;
    }
  }
  return parseMarkerSections(redacted, /^---([A-Z0-9_]+)---$/);
}

/**
 * Parses `readable_files` and `key_count` from the AUTH_KEYS section.
 */
export function parseAuthorizedKeysSummary(
  lines: readonly string[],
  secrets: readonly string[] = [],
): { readonly readableFiles: number; readonly keyCount: number } {
  const kv = parseKeyValueLines(
    lines.map((l) => redactText(l, secrets)),
    secrets,
  );
  const readableFiles = Number.parseInt(kv['readable_files'] ?? '0', 10);
  const keyCount = Number.parseInt(kv['key_count'] ?? '0', 10);
  return {
    readableFiles: Number.isFinite(readableFiles) && readableFiles >= 0 ? readableFiles : 0,
    keyCount: Number.isFinite(keyCount) && keyCount >= 0 ? keyCount : 0,
  };
}

/**
 * Parses network interface names from `ip -o link` or `/sys/class/net`.
 */
export function parseNetworkInterfaces(
  lines: readonly string[],
  secrets: readonly string[] = [],
): readonly string[] {
  const names = new Set<string>();
  for (const raw of lines) {
    const line = redactText(raw.trim(), secrets);
    if (!line) continue;
    const token = line.split(/[:\s@]+/)[0]?.trim();
    if (token && token.length > 0) {
      names.add(token);
    }
  }
  return [...names];
}

/**
 * Parses `stat -c '%n|%a|%U:%G'` lines tolerating GNU and uutils formatting.
 */
export function parseFileModesSection(
  lines: readonly string[],
  secrets: readonly string[] = [],
): ReadonlyMap<string, { readonly modeOctal: number | null; readonly modeStr: string; readonly owner: string }> {
  const result = new Map<
    string,
    { readonly modeOctal: number | null; readonly modeStr: string; readonly owner: string }
  >();
  for (const raw of lines) {
    const line = redactText(raw.trim(), secrets);
    if (!line) continue;
    const parts = line.split('|');
    if (parts.length < 3) continue;
    const filePath = parts[0]!.trim();
    const rawMode = parts[1]!.trim();
    const owner = parts[2]!.trim();
    if (!filePath.startsWith('/')) continue;
    if (rawMode === 'ABSENT') {
      result.set(filePath, { modeOctal: null, modeStr: 'ABSENT', owner });
      continue;
    }
    const cleanMode = rawMode.replace(/^0+(?=[0-7]{3,4}$)/, '');
    const modeOctal = /^[0-7]{1,4}$/.test(cleanMode) ? Number.parseInt(cleanMode, 8) : null;
    result.set(filePath, { modeOctal, modeStr: rawMode, owner });
  }
  return result;
}

/**
 * Parses `JAIL_COUNT <jail>=<count>` and `Jail list:` from Fail2Ban advisor output.
 */
export function parseAdvisorFail2banSection(
  lines: readonly string[],
  secrets: readonly string[] = [],
): {
  readonly available: boolean;
  readonly jails: readonly string[];
  readonly jailCounts: Readonly<Record<string, number | null>>;
} {
  const clean = lines.map((l) => redactText(l.trim(), secrets)).filter((l) => l.length > 0);
  if (clean.length === 0 || clean.some((l) => l.includes('FAIL2BAN_UNAVAILABLE'))) {
    return { available: false, jails: [], jailCounts: {} };
  }

  const jails = new Set<string>();
  const jailCounts: Record<string, number | null> = {};
  for (const line of clean) {
    const listMatch = line.match(/Jail list:\s*(.+)$/i);
    if (listMatch?.[1]) {
      for (const token of listMatch[1].split(/[,\s]+/)) {
        const trimmed = token.trim();
        if (trimmed) jails.add(trimmed);
      }
      continue;
    }
    const countMatch = line.match(/^JAIL_COUNT\s+([^=]+)=(.+)$/);
    if (countMatch?.[1]) {
      const jail = countMatch[1].trim();
      const rawCnt = countMatch[2]!.trim();
      jails.add(jail);
      jailCounts[jail] = /^\d+$/.test(rawCnt) ? Number.parseInt(rawCnt, 10) : null;
    }
  }

  return {
    available: true,
    jails: [...jails].sort(),
    jailCounts,
  };
}

/**
 * Parses CrowdSec LAPI status + bouncers JSON from the advisor FW probe.
 */
export function parseAdvisorCrowdsecSection(
  lines: readonly string[],
  secrets: readonly string[] = [],
): {
  readonly installed: boolean;
  readonly lapiActive: boolean | null;
  readonly validBouncers: number;
  readonly totalBouncers: number;
} {
  const clean = lines.map((l) => redactText(l.trim(), secrets)).filter((l) => l.length > 0);
  if (clean.length === 0 || clean.some((l) => l.includes('CROWDSEC_NOT_INSTALLED'))) {
    return { installed: false, lapiActive: null, validBouncers: 0, totalBouncers: 0 };
  }

  let lapiActive: boolean | null = null;
  const jsonLines: string[] = [];
  for (const line of clean) {
    if (line.startsWith('LAPI_ACTIVE=')) {
      const val = line.slice('LAPI_ACTIVE='.length).trim().toLowerCase();
      if (val === 'active') lapiActive = true;
      else if (val === 'inactive' || val === 'failed' || val === 'dead') lapiActive = false;
      continue;
    }
    jsonLines.push(line);
  }

  const parsed = safeJsonParse(jsonLines.join('\n'));
  const arr = Array.isArray(parsed) ? parsed : [];
  let validBouncers = 0;
  let totalBouncers = 0;
  for (const item of arr) {
    if (item && typeof item === 'object') {
      totalBouncers += 1;
      if ((item as Record<string, unknown>)['valid'] === true) {
        validBouncers += 1;
      }
    }
  }

  return {
    installed: true,
    lapiActive,
    validBouncers,
    totalBouncers,
  };
}

/**
 * Parses PHP-FPM pool sections for `open_basedir` and pool user correlation.
 */
export function parsePhpFpmPoolsSection(
  lines: readonly string[],
  secrets: readonly string[] = [],
): readonly {
  readonly file: string;
  readonly poolName: string;
  readonly user: string | null;
  readonly hasOpenBasedir: boolean;
}[] {
  const pools: Array<{
    readonly file: string;
    readonly poolName: string;
    readonly user: string | null;
    readonly hasOpenBasedir: boolean;
  }> = [];

  let currentFile = '';
  let currentPoolName = '';
  let currentUser: string | null = null;
  let hasOpenBasedir = false;

  const flush = () => {
    if (!currentFile) return;
    pools.push({
      file: currentFile,
      poolName: currentPoolName || currentFile.split('/').pop() || 'unknown',
      user: currentUser,
      hasOpenBasedir,
    });
  };

  for (const raw of lines) {
    const line = redactText(raw.trim(), secrets);
    if (!line) continue;
    if (line.startsWith('__POOL_FILE__=')) {
      flush();
      currentFile = line.slice('__POOL_FILE__='.length).trim();
      currentPoolName = '';
      currentUser = null;
      hasOpenBasedir = false;
      continue;
    }
    if (!currentFile) continue;
    const sectionMatch = line.match(/^\[([^\]]+)\]$/);
    if (sectionMatch?.[1]) {
      currentPoolName = sectionMatch[1].trim();
      continue;
    }
    const userMatch = line.match(/^user\s*=\s*(.+)$/i);
    if (userMatch?.[1]) {
      currentUser = userMatch[1].trim();
      continue;
    }
    if (/^php_admin_value\[open_basedir\]\s*=\s*\S+/i.test(line)) {
      hasOpenBasedir = true;
    }
  }
  flush();

  return pools;
}
