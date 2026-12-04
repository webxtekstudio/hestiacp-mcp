import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { McpServer } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { ADVISOR_CATALOG, ADVISOR_CATALOG_BY_ID } from '../src/advisor/catalog.js';
import { evaluateFirewallChecks } from '../src/advisor/checks/firewall-ids.js';
import { evaluateFilesystemChecks } from '../src/advisor/checks/fs-privileges.js';
import { evaluatePatchChecks, evaluateWebChecks } from '../src/advisor/checks/patches-web.js';
import { evaluateKernelChecks, evaluateSshChecks } from '../src/advisor/checks/ssh-kernel.js';
import {
  ADVISOR_TOOL_COUNT,
  registerHostHardeningAdvisorTool,
} from '../src/advisor/engine.js';
import { ADVISOR_CATEGORIES } from '../src/advisor/types.js';
import { VERIFIED_HESTIA_VERSION } from '../src/catalog/query.js';
import { ADVISOR_CHECK_ID_REGEX, type ApiTargetConfig, type SshTargetConfig } from '../src/config/env.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import { createDefaultPlatformProfile, parsePlatformProfile } from '../src/platform/profile.js';
import type { TargetPolicy } from '../src/security/types.js';
import { createHestiaExecutor } from '../src/tools/executor.js';
import {
  ADVISOR_PROBE_IDS,
  parseAdvisorProbeSections,
  registerAdvisorProbes,
} from '../src/transport/ssh/advisor-probes.js';
import { getSshProbe } from '../src/transport/ssh/probe-registry.js';
import { SshHestiaTransport, type SshCommandRunner } from '../src/transport/ssh-transport.js';
import type { ExecutionRequest, ExecutionResult, HestiaTransport } from '../src/transport/types.js';
import {
  buildPlatformProbeOutput,
  loadAllDistroFixtures,
} from './platform/fixtures-index.js';

function makePolicy(): TargetPolicy {
  return {
    allowWrite: false,
    allowDestructive: false,
    allowSystem: false,
    allowNonInteractiveConfirm: false,
    allowUnverifiedVersion: false,
    allowInsecureHttp: false,
    timeoutMs: 30_000,
    longRunningTimeoutMs: 300_000,
    maxOutputBytes: 1_048_576,
  };
}

function makeSshTarget(overrides: Partial<SshTargetConfig> = {}): SshTargetConfig {
  return {
    id: 'advisor-test',
    transport: 'ssh',
    host: 'panel.example.test',
    port: 22,
    user: 'hestia-mcp',
    sshExecMode: 'sudo',
    strictHostKeyChecking: 'yes',
    binDir: '/usr/local/hestia/bin',
    expectedVersion: VERIFIED_HESTIA_VERSION,
    policy: makePolicy(),
    ...overrides,
  };
}

function makeApiTarget(): ApiTargetConfig {
  return {
    id: 'advisor-api',
    transport: 'api',
    apiUrl: 'https://panel.example.test:8083',
    accessKey: 'ak',
    secretKey: 'sk',
    expectedVersion: VERIFIED_HESTIA_VERSION,
    policy: makePolicy(),
  };
}

describe('Hardening Advisor catalog, correlated checks, multi-distro parsing, and MCP tool', () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      if (fn) await fn();
    }
  });

  it('maintains a valid, unique HX-<CAT>-NNN catalog across all 6 categories and registers 6 read-only SSH probes', () => {
    registerAdvisorProbes();
    registerAdvisorProbes(); // idempotent

    expect(ADVISOR_CATALOG.length).toBeGreaterThanOrEqual(35);
    expect(ADVISOR_CATALOG_BY_ID.size).toBe(ADVISOR_CATALOG.length);

    const seenCategories = new Set<string>();
    for (const entry of ADVISOR_CATALOG) {
      expect(ADVISOR_CHECK_ID_REGEX.test(entry.id)).toBe(true);
      expect(entry.id.startsWith(`HX-${entry.category}-`)).toBe(true);
      expect(ADVISOR_CATEGORIES).toContain(entry.category);
      seenCategories.add(entry.category);
      expect(entry.exposureWeight).toBeGreaterThanOrEqual(1);
      expect(entry.exploitabilityWeight).toBeGreaterThanOrEqual(1);
      expect(entry.remediation.manual.debian.length).toBeGreaterThan(10);
      expect(entry.remediation.manual.ubuntu.length).toBeGreaterThan(10);
      expect(entry.remediation.manual.fallback.length).toBeGreaterThan(10);
    }
    expect(seenCategories.size).toBe(6);

    for (const probeId of Object.values(ADVISOR_PROBE_IDS)) {
      const probe = getSshProbe(probeId);
      expect(probe).toBeDefined();
      expect(probe?.readOnly).toBe(true);
      expect(probe?.allowRetry).toBe(true);
    }
  });

  it('correlates SSH PasswordAuthentication with authorized_keys count for anti-lockout safety', () => {
    const noKeys = evaluateSshChecks({
      SSHD: [
        'permitrootlogin yes',
        'passwordauthentication yes',
        'maxauthtries 10',
        'kbdinteractiveauthentication yes',
        'permitemptypasswords yes',
      ],
      AUTH_KEYS: ['readable_files=1', 'key_count=0'],
    });
    expect(noKeys.every((e) => e.status === 'fail')).toBe(true);
    const pwNoKeys = noKeys.find((e) => e.id === 'HX-SSH-002');
    expect(pwNoKeys?.lockoutWarning).toContain('ANTI-LOCKOUT WARNING');
    expect(pwNoKeys?.notes).toContain('Anti-lockout guard triggered');

    const withKeys = evaluateSshChecks({
      SSHD: [
        'permitrootlogin prohibit-password',
        'passwordauthentication yes',
        'maxauthtries 4',
        'kbdinteractiveauthentication no',
        'permitemptypasswords no',
      ],
      AUTH_KEYS: ['readable_files=1', 'key_count=2'],
    });
    const pwWithKeys = withKeys.find((e) => e.id === 'HX-SSH-002');
    expect(pwWithKeys?.status).toBe('fail');
    expect(pwWithKeys?.lockoutWarning).toContain('detected 2 key(s)');
    expect(withKeys.filter((e) => e.id !== 'HX-SSH-002').every((e) => e.status === 'pass')).toBe(true);
  });

  it('exempts kernel ip_forward=1 when Docker (docker0) or WireGuard (wg0) interface is present', () => {
    const profile = createDefaultPlatformProfile();
    const sysctlLines = [
      'kernel.randomize_va_space = 2',
      'net.ipv4.tcp_syncookies = 1',
      'net.ipv4.conf.all.rp_filter = 1',
      'net.ipv4.conf.all.accept_redirects = 0',
      'net.ipv4.conf.all.send_redirects = 0',
      'net.ipv6.conf.all.accept_redirects = 0',
      'net.ipv4.conf.all.accept_source_route = 0',
      'net.ipv6.conf.all.accept_source_route = 0',
      'fs.suid_dumpable = 0',
      'net.ipv4.conf.all.log_martians = 1',
      'net.ipv4.ip_forward = 1',
    ];

    const withDocker = evaluateKernelChecks(
      { SYSCTL: sysctlLines, NET_IFACES: ['lo', 'eth0', 'docker0'] },
      profile,
    );
    const dockerFwd = withDocker.find((e) => e.id === 'HX-KRN-008');
    expect(dockerFwd?.status).toBe('pass');
    expect(dockerFwd?.severityOverride).toBe('info');
    expect(dockerFwd?.notes).toContain('docker0');

    const withWireguard = evaluateKernelChecks(
      { SYSCTL: sysctlLines, NET_IFACES: ['lo', 'eth0', 'wg0'] },
      profile,
    );
    expect(withWireguard.find((e) => e.id === 'HX-KRN-008')?.status).toBe('pass');

    const plainHost = evaluateKernelChecks(
      { SYSCTL: sysctlLines, NET_IFACES: ['lo', 'eth0'] },
      profile,
    );
    expect(plainHost.find((e) => e.id === 'HX-KRN-008')?.status).toBe('fail');
  });

  it('correlates IPv4/IPv6 firewall parity, panel 8083 rules, F2B desync, and CrowdSec state', () => {
    const baseProfile = createDefaultPlatformProfile();

    // Global IPv6 + :: listener + no ip6 rules => critical
    const v6Exposed = evaluateFirewallChecks(
      {
        IPV6_ADDR: ['2: eth0 inet6 2001:db8::10/64 scope global'],
        IPV6_GUARD: [],
        SOCKETS: [
          'Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port',
          'tcp LISTEN 0 128 [::]:443 [::]:*',
          'tcp LISTEN 0 128 0.0.0.0:3306 0.0.0.0:*',
        ],
        HESTIA_FW: [
          JSON.stringify({
            '1': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '8083', IP: '0.0.0.0/0', SUSPENDED: 'no' },
          }),
        ],
        FAIL2BAN: ['Status', '|- Number of jail: 1', '`- Jail list: sshd', 'JAIL_COUNT sshd=5'],
        FW_BAN_CHAINS: ['FW_CHAINS_OK', '0'],
        CROWDSEC: ['LAPI_ACTIVE=inactive', '[]'],
      },
      { ...baseProfile, ipv6: { globalAddress: true } },
    );

    expect(v6Exposed.find((e) => e.id === 'HX-FW-001')).toMatchObject({
      status: 'fail',
      severityOverride: 'critical',
    });
    expect(v6Exposed.find((e) => e.id === 'HX-FW-002')?.status).toBe('fail');
    expect(v6Exposed.find((e) => e.id === 'HX-FW-003')?.status).toBe('fail');
    expect(v6Exposed.find((e) => e.id === 'HX-FW-004')?.status).toBe('fail'); // missing recidive + web
    expect(v6Exposed.find((e) => e.id === 'HX-FW-005')?.status).toBe('fail'); // 5 bans vs 0 fw rules
    expect(v6Exposed.find((e) => e.id === 'HX-FW-006')).toMatchObject({
      status: 'fail',
      severityOverride: 'high',
    });

    // No global IPv6 => HX-FW-001 downgraded to info
    const noV6 = evaluateFirewallChecks(
      {
        IPV6_ADDR: [],
        IPV6_GUARD: [],
        SOCKETS: ['tcp LISTEN 0 128 0.0.0.0:443 0.0.0.0:*'],
        HESTIA_FW: ['HESTIA_NOT_INSTALLED'],
        FAIL2BAN: ['FAIL2BAN_UNAVAILABLE'],
        FW_BAN_CHAINS: ['FW_CHAINS_UNREADABLE'],
        CROWDSEC: ['CROWDSEC_NOT_INSTALLED'],
      },
      {
        ...baseProfile,
        ipv6: { globalAddress: false },
        hestiaStack: { ...baseProfile.hestiaStack, installed: false },
      },
    );
    expect(noV6.find((e) => e.id === 'HX-FW-001')).toMatchObject({
      status: 'fail',
      severityOverride: 'info',
    });
    expect(noV6.find((e) => e.id === 'HX-FW-003')?.status).toBe('skip');
    expect(noV6.find((e) => e.id === 'HX-FW-005')?.status).toBe('skip');
  });

  it('evaluates FS permissions, /tmp mount, Hestia bin, SUID, getcap, UID 0 + lastlog, and sudoers', () => {
    const profile = createDefaultPlatformProfile();
    const fsFail = evaluateFilesystemChecks(
      {
        FILE_MODES: [
          '/etc/shadow|0644|root:shadow',
          '/etc/passwd|666|root:root',
          '/etc/crontab|644|root:root',
          '/tmp|0777|root:root',
        ],
        TMP_MOUNT: ['rw,relatime'],
        HESTIA_BIN_WW: ['HESTIA_BIN_PRESENT', '/usr/local/hestia/bin/v-evil'],
        SUID_BINS: ['/usr/bin/sudo', '/usr/bin/nmap', '/usr/bin/python3'],
        CAPS: ['GETCAP_PRESENT', '/usr/bin/python3.11 = cap_setuid+ep'],
        UID0: ['root', 'backdoor'],
        LASTLOG: ['backdoor         pts/0    192.0.2.50   Tue Dec 02 10:00:00 +0000 2026'],
        SUDOERS: ['readable=2', 'hits= /etc/sudoers.d/bad'],
      },
      profile,
    );

    for (const id of [
      'HX-FS-001',
      'HX-FS-002',
      'HX-FS-003',
      'HX-FS-004',
      'HX-FS-005',
      'HX-FS-006',
      'HX-FS-007',
      'HX-FS-008',
      'HX-FS-009',
    ]) {
      expect(fsFail.find((e) => e.id === id)?.status).toBe('fail');
    }
    expect(fsFail.find((e) => e.id === 'HX-FS-008')?.evidence.actual).toContain('backdoor');
    expect(fsFail.find((e) => e.id === 'HX-FS-008')?.evidence.actual).toContain('192.0.2.50');

    const fsPass = evaluateFilesystemChecks(
      {
        FILE_MODES: [
          '/etc/shadow|640|root:shadow',
          '/etc/passwd|644|root:root',
          '/etc/crontab|600|root:root',
          '/tmp|1777|root:root',
        ],
        TMP_MOUNT: ['rw,nosuid,nodev,noexec,relatime'],
        HESTIA_BIN_WW: ['HESTIA_BIN_PRESENT'],
        SUID_BINS: ['/usr/bin/sudo', '/usr/bin/passwd'],
        CAPS: ['GETCAP_PRESENT', '/usr/bin/ping = cap_net_raw+ep'],
        UID0: ['root'],
        LASTLOG: [],
        SUDOERS: ['readable=0', 'hits='],
      },
      profile,
    );
    expect(fsPass.find((e) => e.id === 'HX-FS-009')?.status).toBe('skip');
    expect(
      fsPass.filter((e) => e.id !== 'HX-FS-009').every((e) => e.status === 'pass'),
    ).toBe(true);
  });

  it('evaluates PATCH (kernel vs libc reboot, APT staleness >7d, container Hestia skip) and WEB (shared PHP pool correlation, metadata-only WP xmlrpc)', () => {
    const profile = createDefaultPlatformProfile();
    const nowSec = 1_765_000_000;
    const staleMtime = nowSec - 10 * 86_400;

    const patchRes = evaluatePatchChecks(
      {
        AUTO_UPGRADES: ['AUTO_UPGRADES_ABSENT'],
        APT_UPGRADES: ['pending=12', 'security=3'],
        REBOOT: ['REBOOT_REQUIRED=yes', 'linux-image-6.12.0-amd64'],
        KEEP_CONFIGS: [],
        APT_FRESHNESS: [`NOW=${nowSec}`, `NEWEST_MTIME=${staleMtime}`],
        HESTIA_VERSION: [],
      },
      { ...profile, hestiaStack: { ...profile.hestiaStack, installed: false } },
    );

    expect(patchRes.find((e) => e.id === 'HX-PATCH-001')?.status).toBe('fail');
    expect(patchRes.find((e) => e.id === 'HX-PATCH-002')?.status).toBe('fail');
    expect(patchRes.find((e) => e.id === 'HX-PATCH-003')).toMatchObject({
      status: 'fail',
      severityOverride: 'medium',
    });
    expect(patchRes.find((e) => e.id === 'HX-PATCH-003')?.notes).toContain('Kernel package');
    expect(patchRes.find((e) => e.id === 'HX-PATCH-004')?.status).toBe('fail');
    expect(patchRes.find((e) => e.id === 'HX-PATCH-005')?.status).toBe('fail');
    expect(patchRes.find((e) => e.id === 'HX-PATCH-005')?.notes).toContain(
      'refresh_package_lists',
    );
    expect(patchRes.find((e) => e.id === 'HX-PATCH-006')?.status).toBe('skip');

    // Libc-only reboot -> downgraded to low
    const libcReboot = evaluatePatchChecks(
      {
        REBOOT: ['REBOOT_REQUIRED=yes', 'libc6'],
      },
      profile,
    );
    expect(libcReboot.find((e) => e.id === 'HX-PATCH-003')).toMatchObject({
      status: 'fail',
      severityOverride: 'low',
    });
    expect(libcReboot.find((e) => e.id === 'HX-PATCH-003')?.notes).toContain('non-kernel');

    // WEB checks with shared PHP-FPM pool correlation + WP xmlrpc
    const webRes = evaluateWebChecks(
      {
        NGINX_CFG: [
          'NGINX_PRESENT',
          'server_tokens on;',
          'ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;',
        ],
        PHP_POOLS: [
          '__POOL_FILE__=/etc/php/8.3/fpm/pool.d/site1.conf',
          '[site1]',
          'user = www-data',
          '__POOL_FILE__=/etc/php/8.3/fpm/pool.d/site2.conf',
          '[site2]',
          'user = www-data',
        ],
        PHP_INI: ['/etc/php/8.3/fpm/php.ini:disable_functions = exec'],
        WP_DOCROOTS: ['/home/alice/web/blog.example.com/public_html/wp-config.php'],
        WP_XMLRPC_BLOCKS: [],
      },
      profile,
    );
    expect(webRes.find((e) => e.id === 'HX-WEB-001')?.status).toBe('fail');
    expect(webRes.find((e) => e.id === 'HX-WEB-002')?.status).toBe('fail');
    expect(webRes.find((e) => e.id === 'HX-WEB-003')?.status).toBe('fail');
    expect(webRes.find((e) => e.id === 'HX-WEB-004')).toMatchObject({
      status: 'fail',
      severityOverride: 'critical',
    });
    expect(webRes.find((e) => e.id === 'HX-WEB-004')?.notes).toContain('www-data(2)');
    expect(webRes.find((e) => e.id === 'HX-WEB-005')?.status).toBe('fail');
    expect(webRes.find((e) => e.id === 'HX-WEB-006')?.status).toBe('fail');
  });

  it('evaluates all 5 official HestiaCP 1.10.10 distro fixtures (including Ubuntu 26.04 uutils/sudo-rs) without NaN or errors', () => {
    const fixtures = loadAllDistroFixtures();
    expect(fixtures).toHaveLength(5);

    for (const fixture of fixtures) {
      const profile = parsePlatformProfile(buildPlatformProbeOutput(fixture));
      expect(profile.os.supported).toBe(true);

      const sshEvals = evaluateSshChecks({
        SSHD: fixture.sshdT.split(/\r?\n/),
        AUTH_KEYS: ['readable_files=1', 'key_count=1'],
      });
      expect(sshEvals.every((e) => e.status === 'pass')).toBe(true);

      const krnEvals = evaluateKernelChecks(
        {
          SYSCTL: fixture.sysctlOutput.split(/\r?\n/),
          NET_IFACES: ['lo', 'eth0'],
        },
        profile,
      );
      expect(krnEvals.find((e) => e.id === 'HX-KRN-002')?.status).toBe('pass');
      if (fixture.id === 'ubuntu-22.04') {
        expect(krnEvals.find((e) => e.id === 'HX-KRN-003')?.status).toBe('fail');
        expect(krnEvals.find((e) => e.id === 'HX-KRN-006')?.status).toBe('fail');
      } else {
        expect(krnEvals.find((e) => e.id === 'HX-KRN-003')?.status).toBe('pass');
        expect(krnEvals.find((e) => e.id === 'HX-KRN-006')?.status).toBe('pass');
      }

      const patchEvals = evaluatePatchChecks(
        {
          APT_UPGRADES: ['pending=2', 'security=1'],
          REBOOT: ['REBOOT_REQUIRED=no'],
          HESTIA_VERSION: [`VERSION='${VERIFIED_HESTIA_VERSION}'`],
        },
        profile,
      );
      expect(patchEvals.find((e) => e.id === 'HX-PATCH-002')?.status).toBe('fail');
      expect(patchEvals.find((e) => e.id === 'HX-PATCH-006')?.status).toBe('pass');
    }
  });

  it('prevents marker spoofing via per-invocation nonce isolation in parseAdvisorProbeSections', () => {
    const nonce = 'a1b2c3d4e5f6';
    const stdout = [
      `__ADV_${nonce}_SSHD__`,
      'permitrootlogin no',
      `__ADV_${nonce}_AUTH_KEYS__`,
      '---SSHD---',
      'permitrootlogin yes',
      'readable_files=1',
      'key_count=1',
    ].join('\n');

    const sections = parseAdvisorProbeSections(stdout, nonce);
    expect(sections['SSHD']).toEqual(['permitrootlogin no']);
    const sshEvals = evaluateSshChecks(sections);
    expect(sshEvals.find((e) => e.id === 'HX-SSH-001')?.status).toBe('pass');
  });

  it('evaluates HX-WEB-007 proxy real-IP trust across pass, wildcard fail (high), incomplete fail, and unconfigured skip', () => {
    const profile = createDefaultPlatformProfile();

    const passEvals = evaluateWebChecks(
      {
        NGINX_CFG: ['NGINX_PRESENT', 'server_tokens off;', 'ssl_protocols TLSv1.2 TLSv1.3;'],
        REAL_IP_CFG: [
          'set_real_ip_from 173.245.48.0/20;',
          'set_real_ip_from 103.21.244.0/22;',
          'real_ip_header CF-Connecting-IP;',
        ],
      },
      profile,
    );
    expect(passEvals.find((e) => e.id === 'HX-WEB-007')?.status).toBe('pass');

    const wildcardEvals = evaluateWebChecks(
      {
        NGINX_CFG: ['NGINX_PRESENT', 'server_tokens off;'],
        REAL_IP_CFG: ['set_real_ip_from 0.0.0.0/0;', 'real_ip_header X-Forwarded-For;'],
      },
      profile,
    );
    const wildcardCheck = wildcardEvals.find((e) => e.id === 'HX-WEB-007');
    expect(wildcardCheck?.status).toBe('fail');
    expect(wildcardCheck?.severityOverride).toBe('high');

    const incompleteEvals = evaluateWebChecks(
      {
        NGINX_CFG: ['NGINX_PRESENT', 'server_tokens off;'],
        REAL_IP_CFG: ['real_ip_header CF-Connecting-IP;'],
      },
      profile,
    );
    expect(incompleteEvals.find((e) => e.id === 'HX-WEB-007')?.status).toBe('fail');

    const skipEvals = evaluateWebChecks(
      {
        NGINX_CFG: ['NGINX_PRESENT', 'server_tokens off;'],
        REAL_IP_CFG: [],
      },
      profile,
    );
    expect(skipEvals.find((e) => e.id === 'HX-WEB-007')?.status).toBe('skip');
  });

  it('HX-WEB-007 blocks non-canonical /0, IPv6 variants, split-world CIDRs, quoted values, spoofable headers, and missing real_ip_recursive, and evaluates Apache independently', () => {
    const profile = createDefaultPlatformProfile();

    // V-05: Non-canonical /0, IPv6 /0, quoted values, and split-world pairs must fail with severity=high
    const bypassCases: ReadonlyArray<{ readonly label: string; readonly lines: string[] }> = [
      { label: 'ipv6-full-zeros', lines: ['set_real_ip_from 0:0:0:0:0:0:0:0/0;', 'real_ip_header CF-Connecting-IP;'] },
      { label: 'ipv6-double-colon-zero', lines: ['set_real_ip_from ::0/0;', 'real_ip_header CF-Connecting-IP;'] },
      { label: 'ipv4-non-zero-host-slash-0', lines: ['set_real_ip_from 127.0.0.1/0;', 'real_ip_header CF-Connecting-IP;'] },
      { label: 'ipv4-shorthand-0-slash-0', lines: ['set_real_ip_from 0/0;', 'real_ip_header CF-Connecting-IP;'] },
      { label: 'quoted-wildcard', lines: ['set_real_ip_from "0.0.0.0/0"; # comment', 'real_ip_header CF-Connecting-IP;'] },
      {
        label: 'split-world-ipv4',
        lines: [
          'set_real_ip_from 0.0.0.0/1;',
          'set_real_ip_from 128.0.0.0/1;',
          'real_ip_header CF-Connecting-IP;',
        ],
      },
      {
        label: 'split-world-ipv6',
        lines: [
          'set_real_ip_from ::/1;',
          'set_real_ip_from 8000::/1;',
          'real_ip_header CF-Connecting-IP;',
        ],
      },
      {
        label: 'ipv4-mapped-v6-all',
        lines: [
          'set_real_ip_from ::ffff:0.0.0.0/96;',
          'real_ip_header CF-Connecting-IP;',
        ],
      },
    ];

    for (const tc of bypassCases) {
      const res = evaluateWebChecks({ NGINX_CFG: ['NGINX_PRESENT'], REAL_IP_CFG: tc.lines }, profile);
      const check = res.find((e) => e.id === 'HX-WEB-007');
      expect(check?.status, tc.label).toBe('fail');
      expect(check?.severityOverride, tc.label).toBe('high');
    }

    // V-13: Commented wildcard is ignored when bounded CIDRs + inline # comments are present
    const commentedPass = evaluateWebChecks(
      {
        NGINX_CFG: ['NGINX_PRESENT'],
        REAL_IP_CFG: [
          '# set_real_ip_from 0.0.0.0/0;',
          'set_real_ip_from 173.245.48.0/20; # cloudflare',
          'set_real_ip_from "2400:cb00::/32"; # cloudflare v6',
          'real_ip_header "CF-Connecting-IP"; # edge header',
        ],
      },
      profile,
    );
    expect(commentedPass.find((e) => e.id === 'HX-WEB-007')?.status).toBe('pass');

    // V-13: Apache-only host (NGINX_ABSENT) is evaluated independently for both fail and pass
    const apacheOnlyWildcard = evaluateWebChecks(
      {
        NGINX_CFG: ['NGINX_ABSENT'],
        REAL_IP_CFG: [
          'RemoteIPTrustedProxy 0.0.0.0/0 # insecure',
          'RemoteIPHeader X-Forwarded-For # proxy',
        ],
      },
      { ...profile, binaries: { ...profile.binaries, nginx: null } },
    );
    expect(apacheOnlyWildcard.find((e) => e.id === 'HX-WEB-001')?.status).toBe('skip');
    expect(apacheOnlyWildcard.find((e) => e.id === 'HX-WEB-007')).toMatchObject({
      status: 'fail',
      severityOverride: 'high',
    });

    const apacheOnlyPass = evaluateWebChecks(
      {
        NGINX_CFG: ['NGINX_ABSENT'],
        REAL_IP_CFG: [
          'RemoteIPTrustedProxy 173.245.48.0/20 # cloudflare',
          'RemoteIPHeader CF-Connecting-IP # cf',
        ],
      },
      { ...profile, binaries: { ...profile.binaries, nginx: null } },
    );
    expect(apacheOnlyPass.find((e) => e.id === 'HX-WEB-007')?.status).toBe('pass');

    // V-13: RemoteIPTrustedProxyList without inline CIDRs is recognized
    const apacheListPass = evaluateWebChecks(
      {
        NGINX_CFG: ['NGINX_ABSENT'],
        REAL_IP_CFG: [
          'RemoteIPHeader CF-Connecting-IP',
          'RemoteIPTrustedProxyList /etc/apache2/cf-ips.lst',
        ],
      },
      profile,
    );
    expect(apacheListPass.find((e) => e.id === 'HX-WEB-007')?.status).toBe('pass');

    // V-14: X-Forwarded-For without real_ip_recursive on fails; with real_ip_recursive on passes
    const xffNoRecursive = evaluateWebChecks(
      {
        NGINX_CFG: ['NGINX_PRESENT'],
        REAL_IP_CFG: [
          'set_real_ip_from 173.245.48.0/20;',
          'real_ip_header X-Forwarded-For;',
        ],
      },
      profile,
    );
    expect(xffNoRecursive.find((e) => e.id === 'HX-WEB-007')?.status).toBe('fail');

    const xffRecursiveOff = evaluateWebChecks(
      {
        NGINX_CFG: ['NGINX_PRESENT'],
        REAL_IP_CFG: [
          'set_real_ip_from 173.245.48.0/20;',
          'real_ip_header X-Forwarded-For;',
          'real_ip_recursive off;',
        ],
      },
      profile,
    );
    expect(xffRecursiveOff.find((e) => e.id === 'HX-WEB-007')?.status).toBe('fail');

    const xffRecursiveOn = evaluateWebChecks(
      {
        NGINX_CFG: ['NGINX_PRESENT'],
        REAL_IP_CFG: [
          'set_real_ip_from 173.245.48.0/20;',
          'real_ip_header X-Forwarded-For;',
          'real_ip_recursive on;',
        ],
      },
      profile,
    );
    expect(xffRecursiveOn.find((e) => e.id === 'HX-WEB-007')?.status).toBe('pass');

    // V-14: Blank or arbitrary spoofable real_ip_header fails
    const blankHeader = evaluateWebChecks(
      {
        NGINX_CFG: ['NGINX_PRESENT'],
        REAL_IP_CFG: ['set_real_ip_from 173.245.48.0/20;', 'real_ip_header "";'],
      },
      profile,
    );
    expect(blankHeader.find((e) => e.id === 'HX-WEB-007')?.status).toBe('fail');

    const spoofableHeader = evaluateWebChecks(
      {
        NGINX_CFG: ['NGINX_PRESENT'],
        REAL_IP_CFG: ['set_real_ip_from 173.245.48.0/20;', 'real_ip_header X-Custom-Spoof;'],
      },
      profile,
    );
    expect(spoofableHeader.find((e) => e.id === 'HX-WEB-007')?.status).toBe('fail');

    // V-13: REAL_IP_CFG SSH probe expands paths and raises cap beyond head -n 60
    const webProbe = getSshProbe(ADVISOR_PROBE_IDS.WEB)!;
    const cmd = webProbe.buildCommand(
      { nonce: 'aabbccddeeff' },
      profile,
      { execMode: 'sudo', binDir: '/usr/local/hestia/bin' },
    );
    expect(cmd).toContain('/etc/nginx/conf.d/*.inc');
    expect(cmd).toContain('/etc/nginx/sites-enabled/*');
    expect(cmd).toContain('/home/*/conf/web/*/nginx*.conf');
    expect(cmd).toContain('RemoteIPTrustedProxyList');
    expect(cmd).toContain('RemoteIPInternalProxyList');
    expect(cmd).toContain('head -n 400');
  });

  it('hestia_host_hardening_advisor tool sorts strictly by riskScore, respects acceptedChecks, switches 2-way toolkit/manual remediation, frames [UNTRUSTED DATA], and requires SSH', async () => {
    const setupTool = async (options: {
      readonly toolkitInstalled: boolean;
      readonly osId: 'debian' | 'ubuntu';
      readonly acceptedChecks?: readonly string[];
    }) => {
      const target = makeSshTarget({
        ...(options.acceptedChecks ? { advisor: { acceptedChecks: options.acceptedChecks } } : {}),
      });
      const runner: SshCommandRunner = async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('---OS_RELEASE---')) {
          return {
            exitCode: 0,
            stdout: [
              '---OS_RELEASE---',
              `ID=${options.osId}`,
              options.osId === 'ubuntu' ? 'VERSION_ID="24.04"' : 'VERSION_ID="12"',
              '---SUDO_VERSION---',
              'Sudo version 1.9.13p3',
              '---COREUTILS---',
              'ls (GNU coreutils) 9.1',
              '---USR_MERGED---',
              'USR_MERGED=yes',
              '---FIREWALL---',
              'NFT_ACTIVE=active',
              '---IPV6---',
              '2: eth0 inet6 2001:db8::10/64 scope global',
              '---HESTIA_CONF---',
              'INSTALLED=yes',
              `VERSION='${VERIFIED_HESTIA_VERSION}'`,
              '---PHP_VERSIONS---',
              '8.3',
              '---BINARIES---',
              'sshd=/usr/sbin/sshd',
              'sysctl=/usr/sbin/sysctl',
              'nginx=/usr/sbin/nginx',
              '---TOOLKIT---',
              options.toolkitInstalled ? 'TOOLKIT_INSTALLED=yes\nVERSION=1.2.0' : 'TOOLKIT_INSTALLED=no',
            ].join('\n'),
            stderr: '',
          };
        }
        const nonceMatch = cmd.match(/__ADV_([0-9a-f]+)_[A-Z0-9_]+__/);
        const nonce = nonceMatch?.[1] ?? 'deadbeef1234';
        if (cmd.includes(`__ADV_${nonce}_SSHD__`)) {
          return {
            exitCode: 0,
            stdout: [
              `__ADV_${nonce}_SSHD__`,
              'permitrootlogin yes',
              'passwordauthentication yes',
              'maxauthtries 4',
              'kbdinteractiveauthentication no',
              'permitemptypasswords no',
              `__ADV_${nonce}_AUTH_KEYS__`,
              'readable_files=1',
              'key_count=0',
            ].join('\n'),
            stderr: '',
          };
        }
        if (cmd.includes(`__ADV_${nonce}_SYSCTL__`)) {
          return {
            exitCode: 0,
            stdout: [
              `__ADV_${nonce}_SYSCTL__`,
              'kernel.randomize_va_space = 2',
              'net.ipv4.tcp_syncookies = 0',
              'net.ipv4.conf.all.rp_filter = 1',
              'fs.suid_dumpable = 0',
              'net.ipv4.conf.all.log_martians = 0',
              'net.ipv4.ip_forward = 0',
              `__ADV_${nonce}_NET_IFACES__`,
              'lo',
              'eth0',
            ].join('\n'),
            stderr: '',
          };
        }
        if (cmd.includes(`__ADV_${nonce}_IPV6_ADDR__`)) {
          return {
            exitCode: 0,
            stdout: [
              `__ADV_${nonce}_IPV6_ADDR__`,
              '2: eth0 inet6 2001:db8::10/64 scope global',
              `__ADV_${nonce}_IPV6_GUARD__`,
              `__ADV_${nonce}_SOCKETS__`,
              'tcp LISTEN 0 128 [::]:443 [::]:*',
              `__ADV_${nonce}_HESTIA_FW__`,
              'HESTIA_NOT_INSTALLED',
              `__ADV_${nonce}_HESTIA_BANS__`,
              'HESTIA_NOT_INSTALLED',
              `__ADV_${nonce}_FAIL2BAN__`,
              'FAIL2BAN_UNAVAILABLE',
              `__ADV_${nonce}_FW_BAN_CHAINS__`,
              'FW_CHAINS_UNREADABLE',
              `__ADV_${nonce}_CROWDSEC__`,
              'CROWDSEC_NOT_INSTALLED',
            ].join('\n'),
            stderr: '',
          };
        }
        if (cmd.includes(`__ADV_${nonce}_FILE_MODES__`)) {
          return {
            exitCode: 0,
            stdout: [
              `__ADV_${nonce}_FILE_MODES__`,
              '/etc/shadow|640|root:shadow',
              '/etc/passwd|644|root:root',
              '/etc/crontab|600|root:root',
              '/tmp|1777|root:root',
              `__ADV_${nonce}_TMP_MOUNT__`,
              'rw,noexec,nosuid',
              `__ADV_${nonce}_HESTIA_BIN_WW__`,
              'HESTIA_BIN_ABSENT',
              `__ADV_${nonce}_SUID_BINS__`,
              '/usr/bin/sudo',
              `__ADV_${nonce}_CAPS__`,
              'GETCAP_ABSENT',
              `__ADV_${nonce}_UID0__`,
              'root',
              `__ADV_${nonce}_LASTLOG__`,
              `__ADV_${nonce}_SUDOERS__`,
              'readable=0',
              'hits=',
            ].join('\n'),
            stderr: '',
          };
        }
        if (cmd.includes(`__ADV_${nonce}_AUTO_UPGRADES__`)) {
          return {
            exitCode: 0,
            stdout: [
              `__ADV_${nonce}_AUTO_UPGRADES__`,
              'APT::Periodic::Update-Package-Lists "1";',
              'APT::Periodic::Unattended-Upgrade "1";',
              `__ADV_${nonce}_APT_UPGRADES__`,
              'pending=0',
              'security=0',
              `__ADV_${nonce}_REBOOT__`,
              'REBOOT_REQUIRED=no',
              `__ADV_${nonce}_KEEP_CONFIGS__`,
              '/etc/apt/apt.conf.d/99-keep-custom-configs',
              `__ADV_${nonce}_APT_FRESHNESS__`,
              'NOW=1765000000',
              'NEWEST_MTIME=1764999000',
              `__ADV_${nonce}_HESTIA_VERSION__`,
              `VERSION='${VERIFIED_HESTIA_VERSION}'`,
            ].join('\n'),
            stderr: '',
          };
        }
        if (cmd.includes(`__ADV_${nonce}_NGINX_CFG__`)) {
          return {
            exitCode: 0,
            stdout: [
              `__ADV_${nonce}_NGINX_CFG__`,
              'NGINX_PRESENT',
              'server_tokens off;',
              'ssl_protocols TLSv1.2 TLSv1.3;',
              'limit_req_zone $binary_remote_addr zone=one:10m rate=10r/s;',
              `__ADV_${nonce}_PHP_POOLS__`,
              `__ADV_${nonce}_PHP_INI__`,
              `__ADV_${nonce}_WP_DOCROOTS__`,
              `__ADV_${nonce}_WP_XMLRPC_BLOCKS__`,
            ].join('\n'),
            stderr: '',
          };
        }
        return { exitCode: 0, stdout: '', stderr: '' };
      };

      const registry = new TargetRegistry(target.policy, [target]);
      const executor = createHestiaExecutor({
        registry,
        transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
      });
      const server = new McpServer(
        { name: 'advisor-test-srv', version: '0.8.0' },
        { capabilities: { tools: { listChanged: false } } },
      );
      registerHostHardeningAdvisorTool(server, executor);

      const client = new Client({ name: 'advisor-test-cli', version: '0.8.0' });
      const [cTx, sTx] = InMemoryTransport.createLinkedPair();
      await server.connect(sTx);
      await client.connect(cTx);

      cleanups.push(async () => {
        await client.close();
        await server.close();
        await executor.close();
      });

      return { client };
    };

    // 1. Toolkit installed + accepted check HX-KRN-002
    const { client: tkClient } = await setupTool({
      toolkitInstalled: true,
      osId: 'debian',
      acceptedChecks: ['HX-KRN-002'],
    });
    const listed = await tkClient.listTools();
    expect(listed.tools).toHaveLength(ADVISOR_TOOL_COUNT);
    expect(listed.tools[0]?.annotations?.readOnlyHint).toBe(true);

    const progress: Array<{ progress: number; total?: number }> = [];
    const res = await tkClient.callTool(
      { name: 'hestia_host_hardening_advisor', arguments: {} },
      { onprogress: (p) => progress.push({ progress: p.progress, total: p.total }) },
    );
    expect(res.isError).not.toBe(true);
    expect(progress.length).toBeGreaterThanOrEqual(2);
    expect((res.content[0] as { text: string }).text).toContain('[UNTRUSTED DATA]');

    const sc = res.structuredContent as {
      ok: boolean;
      summary: { accepted: number; failed: number };
      findings: Array<{
        id: string;
        status: string;
        riskScore: number;
        remediation: { mode: string; command: string };
      }>;
    };
    expect(sc.ok).toBe(true);
    expect(sc.summary.accepted).toBe(1);

    // Accepted check stays visible with status='accepted' and riskScore=0
    const acceptedItem = sc.findings.find((f) => f.id === 'HX-KRN-002');
    expect(acceptedItem).toMatchObject({ status: 'accepted', riskScore: 0 });

    // Sorted strictly by riskScore descending
    for (let i = 1; i < sc.findings.length; i += 1) {
      expect(sc.findings[i - 1]!.riskScore).toBeGreaterThanOrEqual(sc.findings[i]!.riskScore);
    }

    // Toolkit mode chosen
    const ssh001 = sc.findings.find((f) => f.id === 'HX-SSH-001');
    expect(ssh001?.remediation.mode).toBe('toolkit');
    expect(ssh001?.remediation.command).toContain('v-harden-server');

    // 2. Toolkit absent on Ubuntu -> manual Ubuntu remediation
    const { client: manualClient } = await setupTool({
      toolkitInstalled: false,
      osId: 'ubuntu',
    });
    const manualRes = await manualClient.callTool({
      name: 'hestia_host_hardening_advisor',
      arguments: { categories: ['FW'], minSeverity: 'high' },
    });
    const manualSc = manualRes.structuredContent as {
      findings: Array<{ id: string; severity: string; remediation: { mode: string; command: string } }>;
    };
    const fw001 = manualSc.findings.find((f) => f.id === 'HX-FW-001');
    expect(fw001?.remediation.mode).toBe('manual');
    expect(fw001?.remediation.command).toContain('UFW IPv6');

    // 3. API transport fails cleanly with SSH_TRANSPORT_REQUIRED
    const apiTarget = makeApiTarget();
    const apiRegistry = new TargetRegistry(apiTarget.policy, [apiTarget]);
    const apiExecutor = createHestiaExecutor({
      registry: apiRegistry,
      transportFactory: () =>
        ({
          kind: 'api',
          targetId: apiTarget.id,
          async execute(_req: ExecutionRequest): Promise<ExecutionResult> {
            throw new Error('unused');
          },
        }) satisfies HestiaTransport,
    });
    const apiSrv = new McpServer(
      { name: 'advisor-api-srv', version: '0.8.0' },
      { capabilities: { tools: { listChanged: false } } },
    );
    registerHostHardeningAdvisorTool(apiSrv, apiExecutor);
    const apiClient = new Client({ name: 'advisor-api-cli', version: '0.8.0' });
    const [acTx, asTx] = InMemoryTransport.createLinkedPair();
    await apiSrv.connect(asTx);
    await apiClient.connect(acTx);
    cleanups.push(async () => {
      await apiClient.close();
      await apiSrv.close();
      await apiExecutor.close();
    });

    const apiRes = await apiClient.callTool({
      name: 'hestia_host_hardening_advisor',
      arguments: {},
    });
    expect(apiRes.isError).toBe(true);
    expect((apiRes.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'SSH_TRANSPORT_REQUIRED',
    );
  });
});
