import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { McpServer } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { VERIFIED_HESTIA_VERSION } from '../src/catalog/query.js';
import type { ApiTargetConfig, SshExecMode, SshTargetConfig } from '../src/config/env.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import { createDefaultPlatformProfile } from '../src/platform/profile.js';
import type { TargetPolicy } from '../src/security/types.js';
import { createHestiaExecutor } from '../src/tools/executor.js';
import {
  GUIDED_HARDENING_TOOL_COUNT,
  registerGuidedHardeningTool,
} from '../src/tools/host/guided-hardening.js';
import {
  evaluatePortExposure,
  parsePortExposureOutput,
  PORT_EXPOSURE_AUDIT_TOOL_COUNT,
  registerPortExposureAuditTool,
  SERVER_SECURITY_PROFILES,
} from '../src/tools/serverops/port-exposure-audit.js';
import {
  classifyUpgradeRisk,
  parseUpgradeImpactOutput,
  registerUpgradeImpactTool,
  UPGRADE_IMPACT_TOOL_COUNT,
} from '../src/tools/useful-tools/upgrade-impact.js';
import { EXT_PROBE_IDS, registerExtProbes } from '../src/transport/ssh/ext-probes.js';
import { getSshProbe } from '../src/transport/ssh/probe-registry.js';
import { SshHestiaTransport, type SshCommandRunner } from '../src/transport/ssh-transport.js';
import type { ExecutionRequest, ExecutionResult, HestiaTransport } from '../src/transport/types.js';

function makePolicy(overrides: Partial<TargetPolicy> = {}): TargetPolicy {
  return {
    allowWrite: false,
    allowDestructive: false,
    allowSystem: false,
    allowNonInteractiveConfirm: false,
    allowUnverifiedVersion: false,
    allowInsecureHttp: false,
    timeoutMs: 15_000,
    longRunningTimeoutMs: 60_000,
    maxOutputBytes: 1_048_576,
    ...overrides,
  };
}

function makeSshTarget(options: {
  readonly execMode?: SshExecMode;
  readonly secrets?: string;
} = {}): SshTargetConfig {
  return {
    id: 'v121-ssh',
    transport: 'ssh',
    host: '203.0.113.42',
    port: 22,
    user: options.execMode === 'direct' ? 'root' : 'hestia-mcp',
    sshExecMode: options.execMode ?? 'sudo',
    strictHostKeyChecking: 'yes',
    binDir: '/usr/local/hestia/bin',
    expectedVersion: VERIFIED_HESTIA_VERSION,
    policy: makePolicy(),
  };
}

function makeApiTarget(): ApiTargetConfig {
  return {
    id: 'v121-api',
    transport: 'api',
    apiUrl: 'https://panel.example.test:8083',
    accessKey: 'ak-v121-secret',
    secretKey: 'sk-v121-secret',
    expectedVersion: VERIFIED_HESTIA_VERSION,
    policy: makePolicy(),
  };
}

function makePlatformProbeStdout(options: {
  readonly osId?: 'debian' | 'ubuntu';
  readonly versionId?: string;
  readonly toolkitInstalled?: boolean;
  readonly hasGlobalIpv6?: boolean;
} = {}): string {
  const osId = options.osId ?? 'debian';
  const versionId = options.versionId ?? (osId === 'ubuntu' ? '24.04' : '12');
  const toolkitInstalled = options.toolkitInstalled ?? false;
  return [
    '---OS_RELEASE---',
    `ID=${osId}`,
    `VERSION_ID="${versionId}"`,
    `PRETTY_NAME="${osId === 'ubuntu' ? 'Ubuntu 24.04 LTS' : 'Debian GNU/Linux 12 (bookworm)'}"`,
    '---SUDO_VER---',
    'Sudo version 1.9.13p3',
    '---COREUTILS---',
    'gnu',
    '---USR_MERGED---',
    '1',
    '---FIREWALL---',
    'BACKEND=nftables',
    'UFW_ACTIVE=no',
    '---IPV6---',
    `GLOBAL_IPV6=${options.hasGlobalIpv6 ? 'yes' : 'no'}`,
    '---HESTIA_CONF---',
    'INSTALLED=yes',
    'WEB_SYSTEM=nginx',
    'PROXY_SYSTEM=',
    'MAIL_SYSTEM=exim4',
    'FTP_SYSTEM=vsftpd',
    'DB_SYSTEM=mysql',
    `VERSION='${VERIFIED_HESTIA_VERSION}'`,
    '---PHP_VERSIONS---',
    '8.2',
    '8.3',
    '---BINARIES---',
    'ss=/usr/bin/ss',
    'ip=/usr/sbin/ip',
    'ip6tables=/usr/sbin/ip6tables',
    'nft=/usr/sbin/nft',
    'apt-get=/usr/bin/apt-get',
    'apt-mark=/usr/bin/apt-mark',
    'df=/usr/bin/df',
    'grep=/usr/bin/grep',
    'head=/usr/bin/head',
    'sshd=/usr/sbin/sshd',
    'sysctl=/usr/sbin/sysctl',
    'stat=/usr/bin/stat',
    'sort=/usr/bin/sort',
    'fail2ban-client=/usr/bin/fail2ban-client',
    'cscli=/usr/bin/cscli',
    'systemctl=/usr/bin/systemctl',
    '---TOOLKIT---',
    `TOOLKIT_INSTALLED=${toolkitInstalled ? 'yes' : 'no'}`,
    `TOOLKIT_VERSION=${toolkitInstalled ? '1.4.0' : 'none'}`,
  ].join('\n');
}

describe('v1.2.1 port exposure audit, guided hardening plan, and upgrade impact plan', () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()?.();
    }
  });

  async function connectSshTools(options: {
    readonly execMode?: SshExecMode;
    readonly runner: SshCommandRunner;
  }) {
    const target = makeSshTarget({ execMode: options.execMode });
    const registry = new TargetRegistry(target.policy, [target]);
    const executor = createHestiaExecutor({
      registry,
      transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, options.runner),
    });
    const server = new McpServer({ name: 'v121-ssh-test', version: '1.2.1' });
    registerPortExposureAuditTool(server, executor);
    registerGuidedHardeningTool(server, executor);
    registerUpgradeImpactTool(server, executor);

    const [cTx, sTx] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'v121-client', version: '1.2.1' });
    await Promise.all([client.connect(cTx), server.connect(sTx)]);
    cleanups.push(async () => {
      await client.close();
      await server.close();
      await executor.close();
    });
    return { client, target };
  }

  async function connectApiTools() {
    const target = makeApiTarget();
    const registry = new TargetRegistry(target.policy, [target]);
    const executor = createHestiaExecutor({
      registry,
      transportFactory: () =>
        ({
          kind: 'api',
          targetId: target.id,
          async detectVersion() {
            return VERIFIED_HESTIA_VERSION;
          },
          async execute(_req: ExecutionRequest): Promise<ExecutionResult> {
            throw new Error('unused');
          },
        }) satisfies HestiaTransport,
    });
    const server = new McpServer({ name: 'v121-api-test', version: '1.2.1' });
    registerPortExposureAuditTool(server, executor);
    registerGuidedHardeningTool(server, executor);
    registerUpgradeImpactTool(server, executor);

    const [cTx, sTx] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'v121-api-client', version: '1.2.1' });
    await Promise.all([client.connect(cTx), server.connect(sTx)]);
    cleanups.push(async () => {
      await client.close();
      await server.close();
      await executor.close();
    });
    return { client };
  }

  it('registers read-only SSH probes with zero unlisted sudo -n calls and safe globbing', () => {
    registerExtProbes();
    const portProbe = getSshProbe(EXT_PROBE_IDS.portExposureAudit);
    const upgradeProbe = getSshProbe(EXT_PROBE_IDS.upgradeImpactProbe);

    expect(portProbe).toBeDefined();
    expect(portProbe?.readOnly).toBe(true);
    expect(portProbe?.allowRetry).toBe(true);
    expect(upgradeProbe).toBeDefined();
    expect(upgradeProbe?.readOnly).toBe(true);
    expect(upgradeProbe?.allowRetry).toBe(true);

    const profile = createDefaultPlatformProfile();
    const nonce = 'abcdef123456';

    const portSudoCmd = portProbe!.buildCommand(
      { nonce },
      profile,
      { execMode: 'sudo', binDir: '/usr/local/hestia/bin' },
    );
    expect(portSudoCmd).toContain(`---PORT_EXPOSURE_META:${nonce}---`);
    expect(portSudoCmd).toContain(`printf 'PORT_EXPOSURE_NONCE=%s\\n' '${nonce}'`);
    expect(portSudoCmd).toContain('ip -6 -o addr show scope global');
    // Only allowlisted ip6tables -S INPUT and nft list tables ip6 may carry sudo -n
    const sudoMatches = [...portSudoCmd.matchAll(/sudo -n ([^;)|]+?)(?=\s+2>|\s*[;)|])/g)].map(
      (m) => m[1]!.trim(),
    );
    expect(sudoMatches).toEqual([
      '/usr/sbin/ip6tables -S INPUT',
      '/usr/sbin/nft list tables ip6',
    ]);
    expect(portSudoCmd).not.toContain('sudo -n /usr/sbin/nft list tables inet');
    expect(portSudoCmd).not.toContain('sudo -n /usr/bin/ss');

    const portDirectCmd = portProbe!.buildCommand(
      { nonce },
      profile,
      { execMode: 'direct', binDir: '/usr/local/hestia/bin' },
    );
    expect(portDirectCmd).not.toContain('sudo -n');

    const upgradeSudoCmd = upgradeProbe!.buildCommand(
      { nonce },
      profile,
      { execMode: 'sudo', binDir: '/usr/local/hestia/bin' },
    );
    expect(upgradeSudoCmd).toContain(`---UPGRADE_APT_SIM:${nonce}---`);
    expect(upgradeSudoCmd).toContain(`printf 'UPGRADE_IMPACT_NONCE=%s\\n' '${nonce}'`);
    expect(upgradeSudoCmd).not.toContain('sudo -n');
    expect(upgradeSudoCmd).not.toContain('set -f');

    expect(() => portProbe!.parseParams!({ nonce: 'INVALID_NONCE' })).toThrow();
    expect(() => upgradeProbe!.parseParams!({ nonce: 'short' })).toThrow();
  });

  it('evaluates all 5 port exposure profiles accurately (DB/cache, 8083, Cloudflare origin, web_only_no_mail, IPv6)', () => {
    const nonce = '11223344aabb';
    const rawExposed = [
      `---PORT_EXPOSURE_META:${nonce}---`,
      'EXEC_MODE=sudo',
      `---PORT_EXPOSURE_SOCKETS:${nonce}---`,
      'Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process',
      'tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:*',
      'tcp LISTEN 0 511 0.0.0.0:443 0.0.0.0:*',
      'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*',
      'tcp LISTEN 0 128 0.0.0.0:25 0.0.0.0:*',
      'tcp LISTEN 0 128 0.0.0.0:21 0.0.0.0:*',
      'tcp LISTEN 0 128 0.0.0.0:53 0.0.0.0:*',
      'tcp LISTEN 0 128 0.0.0.0:3306 0.0.0.0:*',
      'tcp LISTEN 0 128 [::]:6379 [::]:*',
      'tcp LISTEN 0 128 0.0.0.0:8083 0.0.0.0:*',
      `---PORT_EXPOSURE_IPV6_ADDR:${nonce}---`,
      '2: eth0 inet6 2001:db8:10::5/64 scope global',
      `---PORT_EXPOSURE_IPV6_GUARD:${nonce}---`,
      `PORT_EXPOSURE_NONCE=${nonce}`,
    ].join('\n');

    const parsed = parsePortExposureOutput(rawExposed, nonce);
    expect(parsed.nonceMatched).toBe(true);
    expect(parsed.hasGlobalIpv6).toBe(true);
    expect(parsed.hasIpv6Guard).toBe(false);

    const openFw = {
      '1': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '80,443', IP: '0.0.0.0/0', SUSPENDED: 'no' },
      '2': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '8083', IP: '0.0.0.0/0', SUSPENDED: 'no' },
      '3': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '22', IP: '0.0.0.0/0', SUSPENDED: 'no' },
      '4': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '21,25,53', IP: '0.0.0.0/0', SUSPENDED: 'no' },
    };
    const sysCfg = { BACKEND_PORT: '8083', WEB_SYSTEM: 'nginx', MAIL_SYSTEM: 'exim4' };

    for (const profile of SERVER_SECURITY_PROFILES) {
      const ev = evaluatePortExposure({
        profile,
        parsedProbe: parsed,
        firewallRules: openFw,
        sysConfig: sysCfg,
      });
      expect(ev.grade).toBe('exposed');
      expect(ev.exposureScore).toBeLessThan(60);
      expect(ev.findings.some((f) => f.id === 'PORT-DB-CACHE-EXPOSED' && f.severity === 'critical')).toBe(true);
      expect(ev.findings.some((f) => f.id === 'PORT-PANEL-8083-OPEN')).toBe(true);
      expect(ev.findings.some((f) => f.id === 'PORT-IPV6-WILDCARD-UNGUARDED' && f.severity === 'critical')).toBe(true);

      if (profile === 'cloudflare_origin') {
        expect(ev.findings.some((f) => f.id === 'PORT-CLOUDFLARE-ORIGIN-BYPASS')).toBe(true);
      }
      if (profile === 'web_only_no_mail') {
        expect(ev.findings.some((f) => f.id === 'PORT-UNUSED-SERVICE-EXPOSED')).toBe(true);
      }
      if (profile === 'wordpress_agency') {
        expect(ev.findings.some((f) => f.id === 'PORT-FTP-EXPOSED')).toBe(true);
      }
      if (profile === 'private_panel') {
        expect(ev.findings.some((f) => f.id === 'PORT-PANEL-8083-OPEN' && f.severity === 'critical')).toBe(true);
        expect(ev.findings.some((f) => f.id === 'PORT-PRIVATE-PANEL-PUBLIC-SURFACE')).toBe(true);
        expect(ev.findings.some((f) => f.id === 'PORT-SSH-OPEN')).toBe(true);
      }
    }

    // Secure Cloudflare origin posture with loopback DBs, restricted 8083, CF IPs, and IPv6 guard
    const rawSecure = [
      `---PORT_EXPOSURE_META:${nonce}---`,
      'EXEC_MODE=sudo',
      `---PORT_EXPOSURE_SOCKETS:${nonce}---`,
      'tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:*',
      'tcp LISTEN 0 511 0.0.0.0:443 0.0.0.0:*',
      'tcp LISTEN 0 128 127.0.0.1:3306 0.0.0.0:*',
      'tcp LISTEN 0 128 [::1]:6379 [::]:*',
      'tcp LISTEN 0 128 0.0.0.0:8083 0.0.0.0:*',
      `---PORT_EXPOSURE_IPV6_ADDR:${nonce}---`,
      '2: eth0 inet6 2001:db8:10::5/64 scope global',
      `---PORT_EXPOSURE_IPV6_GUARD:${nonce}---`,
      'table ip6 hestia_ipv6_guard',
      `PORT_EXPOSURE_NONCE=${nonce}`,
    ].join('\n');
    const secureParsed = parsePortExposureOutput(rawSecure, nonce);
    const cfSecure = evaluatePortExposure({
      profile: 'cloudflare_origin',
      parsedProbe: secureParsed,
      firewallRules: {
        '1': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '80,443', IP: '173.245.48.0/20', SUSPENDED: 'no' },
        '2': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '80,443', IP: 'ipset:cloudflare_v4', SUSPENDED: 'no' },
        '3': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '8083', IP: '198.51.100.10/32', SUSPENDED: 'no' },
      },
      sysConfig: sysCfg,
    });
    expect(cfSecure.grade).toBe('secure');
    expect(cfSecure.exposureScore).toBe(100);
    expect(cfSecure.findings).toHaveLength(0);
  });

  it('hestia_port_exposure_audit executes via MCP with untrusted output wrapping and zero unlisted sudo -n', async () => {
    const seenCmds: string[] = [];
    const { client } = await connectSshTools({
      execMode: 'sudo',
      runner: async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        seenCmds.push(cmd);
        if (cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: makePlatformProbeStdout({ hasGlobalIpv6: true }), stderr: '' };
        }
        if (cmd.includes('v-list-sys-info')) {
          return { exitCode: 0, stdout: JSON.stringify({ sysinfo: { HESTIA: VERIFIED_HESTIA_VERSION } }), stderr: '' };
        }
        if (cmd.includes('v-list-firewall')) {
          return {
            exitCode: 0,
            stdout: JSON.stringify({
              '1': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '8083', IP: '0.0.0.0/0', SUSPENDED: 'no' },
              '2': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '25', IP: '0.0.0.0/0', SUSPENDED: 'no' },
            }),
            stderr: '',
          };
        }
        if (cmd.includes('v-list-sys-config')) {
          return { exitCode: 0, stdout: JSON.stringify({ config: { BACKEND_PORT: '8083', MAIL_SYSTEM: 'exim4' } }), stderr: '' };
        }
        const m = cmd.match(/---PORT_EXPOSURE_META:([a-f0-9]+)---/);
        if (m?.[1]) {
          const nonce = m[1];
          return {
            exitCode: 0,
            stdout: [
              `---PORT_EXPOSURE_META:${nonce}---`,
              'EXEC_MODE=sudo',
              `---PORT_EXPOSURE_SOCKETS:${nonce}---`,
              'tcp LISTEN 0 128 0.0.0.0:25 0.0.0.0:*',
              'tcp LISTEN 0 128 0.0.0.0:8083 0.0.0.0:*',
              `---PORT_EXPOSURE_IPV6_ADDR:${nonce}---`,
              '2: eth0 inet6 2001:db8::99/64 scope global',
              `---PORT_EXPOSURE_IPV6_GUARD:${nonce}---`,
              `PORT_EXPOSURE_NONCE=${nonce}`,
            ].join('\n'),
            stderr: '',
          };
        }
        return { exitCode: 0, stdout: '', stderr: '' };
      },
    });

    const listed = await client.listTools();
    expect(listed.tools).toHaveLength(
      PORT_EXPOSURE_AUDIT_TOOL_COUNT + GUIDED_HARDENING_TOOL_COUNT + UPGRADE_IMPACT_TOOL_COUNT,
    );

    const res = await client.callTool({
      name: 'hestia_port_exposure_audit',
      arguments: { profile: 'web_only_no_mail' },
    });
    expect(res.isError).not.toBe(true);
    const text = (res.content[0] as { text: string }).text;
    expect(text).toContain('[UNTRUSTED DATA]');

    const sc = res.structuredContent as {
      ok: boolean;
      profile: string;
      grade: string;
      exposureScore: number;
      findings: Array<{ id: string }>;
    };
    expect(sc.ok).toBe(true);
    expect(sc.profile).toBe('web_only_no_mail');
    expect(sc.grade).toBe('needs_review');
    expect(sc.findings.some((f) => f.id === 'PORT-UNUSED-SERVICE-EXPOSED')).toBe(true);
    expect(sc.findings.some((f) => f.id === 'PORT-PANEL-8083-OPEN')).toBe(true);

    const probeCmd = seenCmds.find((c) => c.includes('---PORT_EXPOSURE_META:'));
    expect(probeCmd).toBeDefined();
    expect(probeCmd).not.toContain('sudo -n /usr/bin/ss');
    expect(probeCmd).not.toContain('sudo -n /usr/sbin/nft list tables inet');
  });

  it('hestia_guided_hardening_plan adapts 3-phase plans for toolkit installed vs toolkit absent', async () => {
    const buildRunner = (options: {
      readonly toolkitInstalled: boolean;
      readonly osId: 'debian' | 'ubuntu';
    }): SshCommandRunner => {
      return async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('---OS_RELEASE---')) {
          return {
            exitCode: 0,
            stdout: makePlatformProbeStdout({
              osId: options.osId,
              toolkitInstalled: options.toolkitInstalled,
              hasGlobalIpv6: true,
            }),
            stderr: '',
          };
        }
        if (cmd.includes('v-list-sys-info')) {
          return { exitCode: 0, stdout: JSON.stringify({ sysinfo: { HESTIA: VERIFIED_HESTIA_VERSION } }), stderr: '' };
        }
        if (cmd.includes('v-list-firewall')) {
          return {
            exitCode: 0,
            stdout: JSON.stringify({
              '1': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '8083', IP: '0.0.0.0/0', SUSPENDED: 'no' },
              '2': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '80,443', IP: '0.0.0.0/0', SUSPENDED: 'no' },
            }),
            stderr: '',
          };
        }
        if (cmd.includes('v-list-sys-config')) {
          return { exitCode: 0, stdout: JSON.stringify({ config: { BACKEND_PORT: '8083' } }), stderr: '' };
        }

        const advMatch = cmd.match(/__ADV_([a-f0-9]+)_(SSHD|SYSCTL|IPV6_ADDR|FILE_MODES|AUTO_UPGRADES|NGINX_CFG)__/);
        if (advMatch?.[1] && advMatch[2]) {
          const n = advMatch[1];
          const tag = advMatch[2];
          if (tag === 'SSHD') {
            return {
              exitCode: 0,
              stdout: [
                `__ADV_${n}_SSHD__`,
                'permitrootlogin yes',
                'passwordauthentication yes',
                'maxauthtries 6',
                'kbdinteractiveauthentication no',
                'permitemptypasswords no',
                `__ADV_${n}_AUTH_KEYS__`,
                'readable_files=1',
                'key_count=1',
              ].join('\n'),
              stderr: '',
            };
          }
          if (tag === 'SYSCTL') {
            return {
              exitCode: 0,
              stdout: [
                `__ADV_${n}_SYSCTL__`,
                'kernel.randomize_va_space = 2',
                'net.ipv4.tcp_syncookies = 0',
                `__ADV_${n}_NET_IFACES__`,
                'eth0',
              ].join('\n'),
              stderr: '',
            };
          }
          if (tag === 'IPV6_ADDR') {
            return {
              exitCode: 0,
              stdout: [
                `__ADV_${n}_IPV6_ADDR__`,
                'inet6 2001:db8::5/64 scope global',
                `__ADV_${n}_IPV6_GUARD__`,
                `__ADV_${n}_SOCKETS__`,
                'tcp LISTEN 0 128 0.0.0.0:80 0.0.0.0:*',
                'tcp LISTEN 0 128 [::]:80 [::]:*',
                `__ADV_${n}_HESTIA_FW__`,
                JSON.stringify({
                  '1': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '8083', IP: '0.0.0.0/0', SUSPENDED: 'no' },
                }),
                `__ADV_${n}_HESTIA_BANS__`,
                '{}',
                `__ADV_${n}_FAIL2BAN__`,
                'FAIL2BAN_UNAVAILABLE',
                `__ADV_${n}_FW_BAN_CHAINS__`,
                'FW_CHAINS_UNREADABLE',
                `__ADV_${n}_CROWDSEC__`,
                'CROWDSEC_NOT_INSTALLED',
              ].join('\n'),
              stderr: '',
            };
          }
          if (tag === 'FILE_MODES') {
            return {
              exitCode: 0,
              stdout: [
                `__ADV_${n}_FILE_MODES__`,
                '/etc/shadow|640|root:shadow',
                '/etc/passwd|644|root:root',
                '/etc/crontab|600|root:root',
                '/tmp|1777|root:root',
                `__ADV_${n}_TMP_MOUNT__`,
                'rw,nosuid,nodev,noexec',
                `__ADV_${n}_HESTIA_BIN_WW__`,
                'HESTIA_BIN_PRESENT',
                `__ADV_${n}_SUID_BINS__`,
                '/usr/bin/sudo',
                `__ADV_${n}_CAPS__`,
                'GETCAP_ABSENT',
                `__ADV_${n}_UID0__`,
                'root',
                `__ADV_${n}_LASTLOG__`,
                `__ADV_${n}_SUDOERS__`,
                'readable=0',
                'hits=',
              ].join('\n'),
              stderr: '',
            };
          }
          if (tag === 'AUTO_UPGRADES') {
            return {
              exitCode: 0,
              stdout: [
                `__ADV_${n}_AUTO_UPGRADES__`,
                'AUTO_UPGRADES_ABSENT',
                `__ADV_${n}_APT_UPGRADES__`,
                'pending=0',
                'security=0',
                `__ADV_${n}_REBOOT__`,
                'REBOOT_REQUIRED=no',
                `__ADV_${n}_KEEP_CONFIGS__`,
                `__ADV_${n}_APT_FRESHNESS__`,
                'NOW=1765000000',
                'NEWEST_MTIME=1764999000',
                `__ADV_${n}_HESTIA_VERSION__`,
                `VERSION='${VERIFIED_HESTIA_VERSION}'`,
              ].join('\n'),
              stderr: '',
            };
          }
          if (tag === 'NGINX_CFG') {
            return {
              exitCode: 0,
              stdout: [
                `__ADV_${n}_NGINX_CFG__`,
                'NGINX_PRESENT',
                'server_tokens off;',
                'ssl_protocols TLSv1.2 TLSv1.3;',
                'limit_req_zone $binary_remote_addr zone=one:10m rate=10r/s;',
                `__ADV_${n}_PHP_POOLS__`,
                `__ADV_${n}_PHP_INI__`,
                `__ADV_${n}_WP_DOCROOTS__`,
                `__ADV_${n}_WP_XMLRPC_BLOCKS__`,
                `__ADV_${n}_REAL_IP_CFG__`,
              ].join('\n'),
              stderr: '',
            };
          }
        }

        const portMatch = cmd.match(/---PORT_EXPOSURE_META:([a-f0-9]+)---/);
        if (portMatch?.[1]) {
          const n = portMatch[1];
          return {
            exitCode: 0,
            stdout: [
              `---PORT_EXPOSURE_META:${n}---`,
              'EXEC_MODE=sudo',
              `---PORT_EXPOSURE_SOCKETS:${n}---`,
              'tcp LISTEN 0 128 0.0.0.0:80 0.0.0.0:*',
              'tcp LISTEN 0 128 0.0.0.0:8083 0.0.0.0:*',
              `---PORT_EXPOSURE_IPV6_ADDR:${n}---`,
              '2: eth0 inet6 2001:db8::5/64 scope global',
              `---PORT_EXPOSURE_IPV6_GUARD:${n}---`,
              `PORT_EXPOSURE_NONCE=${n}`,
            ].join('\n'),
            stderr: '',
          };
        }

        return { exitCode: 0, stdout: '', stderr: '' };
      };
    };

    // Case A: toolkit installed -> automatedTool mappings & workflow attached
    const { client: tkClient } = await connectSshTools({
      runner: buildRunner({ toolkitInstalled: true, osId: 'debian' }),
    });
    const tkRes = await tkClient.callTool({
      name: 'hestia_guided_hardening_plan',
      arguments: { profile: 'cloudflare_origin' },
    });
    expect(tkRes.isError).not.toBe(true);
    const tkSc = tkRes.structuredContent as {
      ok: boolean;
      profile: string;
      toolkitInstalled: boolean;
      workflow: { mode: string; steps: string[]; recommendedAutomatedTools: string[] };
      phases: {
        phase1_safe: Array<{
          id: string;
          why: string;
          how: string;
          rollback: string;
          lockoutRisk: boolean;
          automatedTool?: string;
          automatedWorkflow?: string[];
        }>;
        phase2_network: Array<{ id: string; automatedTool?: string }>;
        phase3_lockout_guarded: Array<{
          id: string;
          lockoutRisk: boolean;
          automatedTool?: string;
          automatedWorkflow?: string[];
        }>;
      };
    };
    expect(tkSc.ok).toBe(true);
    expect(tkSc.toolkitInstalled).toBe(true);
    expect(tkSc.workflow.mode).toBe('toolkit-automated');
    expect(tkSc.workflow.steps).toEqual([
      'hestia_ops_snapshot',
      'dryRun',
      'apply',
      'hestia_ops_diff',
    ]);
    expect(tkSc.workflow.recommendedAutomatedTools).toEqual(
      expect.arrayContaining([
        'hestia_harden_apply',
        'hestia_fail2ban_optimize',
        'hestia_logrotate_optimize',
        'hestia_exim_limit_apply',
        'hestia_clean_garbage',
      ]),
    );
    expect(tkSc.phases.phase1_safe.length).toBeGreaterThan(0);
    expect(tkSc.phases.phase2_network.some((s) => s.id === 'PORT-CLOUDFLARE-ORIGIN-BYPASS')).toBe(true);
    expect(tkSc.phases.phase3_lockout_guarded.every((s) => s.lockoutRisk)).toBe(true);
    const hardenStep = tkSc.phases.phase3_lockout_guarded.find((s) => s.id === 'HX-SSH-001');
    expect(hardenStep?.automatedTool).toBe('hestia_harden_apply');
    expect(hardenStep?.automatedWorkflow).toEqual([
      'hestia_ops_snapshot',
      'dryRun',
      'apply',
      'hestia_ops_diff',
    ]);

    // Case B: toolkit absent on Ubuntu -> manual distro guidance + optional webxtekstudio/hestiacp-toolkit hint
    const { client: manualClient } = await connectSshTools({
      runner: buildRunner({ toolkitInstalled: false, osId: 'ubuntu' }),
    });
    const manualRes = await manualClient.callTool({
      name: 'hestia_guided_hardening_plan',
      arguments: { profile: 'web_only_no_mail', includeToolkitGuidance: true },
    });
    expect(manualRes.isError).not.toBe(true);
    const manualSc = manualRes.structuredContent as {
      toolkitInstalled: boolean;
      workflow: { mode: string; toolkitOption?: { repository: string; automatedTools: string[] } };
      phases: {
        phase1_safe: Array<{ id: string; automatedTool?: string }>;
        phase3_lockout_guarded: Array<{ id: string; how: string; rollback: string; toolkitOption?: { repository: string } }>;
      };
    };
    expect(manualSc.toolkitInstalled).toBe(false);
    expect(manualSc.workflow.mode).toBe('manual-distro-guided');
    expect(manualSc.workflow.toolkitOption?.repository).toBe('webxtekstudio/hestiacp-toolkit');
    expect(manualSc.workflow.toolkitOption?.automatedTools).not.toContain('hestia_exim_limit_apply');
    const fw001 = manualSc.phases.phase3_lockout_guarded.find((s) => s.id === 'HX-FW-001');
    expect(fw001?.how).toContain('UFW IPv6');
    expect(fw001?.rollback.length).toBeGreaterThan(10);
    expect(fw001?.toolkitOption?.repository).toBe('webxtekstudio/hestiacp-toolkit');

    // Case C: includeToolkitGuidance=false omits toolkitOption
    const noHintRes = await manualClient.callTool({
      name: 'hestia_guided_hardening_plan',
      arguments: { profile: 'public_hosting', includeToolkitGuidance: false },
    });
    const noHintSc = noHintRes.structuredContent as {
      workflow: { toolkitOption?: unknown };
      phases: { phase1_safe: Array<{ id: string }> };
    };
    expect(noHintSc.workflow.toolkitOption).toBeUndefined();
    expect(noHintSc.phases.phase1_safe.some((s) => s.id === 'PROFILE-BASELINE-LOGROTATE')).toBe(false);
  });

  it('hestia_upgrade_impact_plan classifies package risk tiers and preflight blockers accurately', async () => {
    expect(classifyUpgradeRisk('hestia')).toBe('high');
    expect(classifyUpgradeRisk('linux-image-6.1.0-26-amd64')).toBe('high');
    expect(classifyUpgradeRisk('openssh-server')).toBe('high');
    expect(classifyUpgradeRisk('fail2ban')).toBe('high');
    expect(classifyUpgradeRisk('crowdsec')).toBe('high');
    expect(classifyUpgradeRisk('nginx')).toBe('medium');
    expect(classifyUpgradeRisk('apache2')).toBe('medium');
    expect(classifyUpgradeRisk('mariadb-server')).toBe('medium');
    expect(classifyUpgradeRisk('php8.3-fpm')).toBe('medium');
    expect(classifyUpgradeRisk('exim4')).toBe('medium');
    expect(classifyUpgradeRisk('dovecot-imapd')).toBe('medium');
    expect(classifyUpgradeRisk('tzdata')).toBe('low');

    const { client } = await connectSshTools({
      execMode: 'sudo',
      runner: async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: makePlatformProbeStdout(), stderr: '' };
        }
        if (cmd.includes('v-list-sys-info')) {
          return { exitCode: 0, stdout: JSON.stringify({ sysinfo: { HESTIA: VERIFIED_HESTIA_VERSION } }), stderr: '' };
        }
        if (cmd.includes('v-list-sys-hestia-updates')) {
          return {
            exitCode: 0,
            stdout: JSON.stringify({
              hestia: {
                VERSION: VERIFIED_HESTIA_VERSION,
                RELEASE: '1',
                UPDATED: 'no',
                DESCR: 'Hestia Control Panel',
              },
            }),
            stderr: '',
          };
        }
        if (cmd.includes('v-list-sys-php')) {
          return {
            exitCode: 0,
            stdout: JSON.stringify({ '8.2': {}, '8.3': {} }),
            stderr: '',
          };
        }
        const m = cmd.match(/---UPGRADE_APT_SIM:([a-f0-9]+)---/);
        if (m?.[1]) {
          const nonce = m[1];
          return {
            exitCode: 0,
            stdout: [
              `---UPGRADE_APT_SIM:${nonce}---`,
              'APT_AVAILABLE=yes',
              'Inst linux-image-6.1.0-26-amd64 (6.1.112-1 Debian:12/stable-security [amd64])',
              'Inst openssh-server [1:9.2p1-2] (1:9.2p1-2+deb12u3 Debian:12/stable-security [amd64])',
              'Inst nginx [1.22.1-9] (1.22.1-9+deb12u1 Debian:12/stable-security [amd64])',
              'Inst php8.3-fpm [8.3.10-1] (8.3.12-1 Sury:12/bookworm [amd64])',
              'Inst curl [7.88.1-10] (7.88.1-10+deb12u7 Debian:12/stable-security [amd64])',
              `---UPGRADE_HOLDS:${nonce}---`,
              'hestia',
              `---UPGRADE_DPKG_AUDIT:${nonce}---`,
              'The following packages are in a mess due to serious problems:',
              `---UPGRADE_APT_CONF:${nonce}---`,
              'KEEP_CUSTOM_FILE=no',
              `---UPGRADE_DISK_DF:${nonce}---`,
              'Filesystem 1M-blocks Used Available Capacity Mounted on',
              '/dev/vda1 40000 18000 22000 45% /',
              '/dev/vda2 480 390 90 82% /boot',
              `---UPGRADE_REBOOT:${nonce}---`,
              'REBOOT_REQUIRED=yes',
              'linux-image-6.1.0-25-amd64',
              `UPGRADE_IMPACT_NONCE=${nonce}`,
            ].join('\n'),
            stderr: '',
          };
        }
        return { exitCode: 0, stdout: '', stderr: '' };
      },
    });

    const res = await client.callTool({
      name: 'hestia_upgrade_impact_plan',
      arguments: {},
    });
    expect(res.isError).not.toBe(true);
    const text = (res.content[0] as { text: string }).text;
    expect(text).toContain('[UNTRUSTED DATA]');

    const sc = res.structuredContent as {
      ok: boolean;
      overallRisk: string;
      summary: {
        totalPendingPackages: number;
        highRiskCount: number;
        mediumRiskCount: number;
        lowRiskCount: number;
        securityUpdatesCount: number;
        heldPackagesCount: number;
        dpkgBroken: boolean;
        forceConfoldPresent: boolean;
        keepCustomConfigsPresent: boolean;
        lowBootSpace: boolean;
        bootAvailableMb: number;
        rebootRequired: boolean;
        hestiaUpdatesPendingCount: number;
        phpVersionsCount: number;
      };
      packages: Array<{ name: string; riskTier: string }>;
      heldPackages: string[];
      hestiaUpdates: Array<{ package: string; updated: boolean }>;
      phpVersions: string[];
      preflightWarnings: string[];
      checklist: Array<{ phase: string; steps: string[] }>;
    };

    expect(sc.ok).toBe(true);
    expect(sc.overallRisk).toBe('critical');
    expect(sc.summary).toMatchObject({
      totalPendingPackages: 5,
      highRiskCount: 2,
      mediumRiskCount: 2,
      lowRiskCount: 1,
      securityUpdatesCount: 4,
      heldPackagesCount: 1,
      dpkgBroken: true,
      forceConfoldPresent: false,
      keepCustomConfigsPresent: false,
      lowBootSpace: true,
      bootAvailableMb: 90,
      rebootRequired: true,
      hestiaUpdatesPendingCount: 1,
      phpVersionsCount: 2,
    });
    expect(sc.heldPackages).toEqual(['hestia']);
    expect(sc.phpVersions).toEqual(['8.2', '8.3']);
    expect(sc.hestiaUpdates).toEqual([
      expect.objectContaining({ package: 'hestia', updated: false }),
    ]);
    expect(sc.preflightWarnings.length).toBeGreaterThanOrEqual(5);
    expect(sc.checklist.map((c) => c.phase)).toEqual([
      'pre_upgrade',
      'controlled_upgrade',
      'post_upgrade_verify',
    ]);

    // Low-risk clean probe parse check
    const cleanParsed = parseUpgradeImpactOutput(
      [
        '---UPGRADE_APT_SIM:aabbcc11---',
        'APT_AVAILABLE=yes',
        '---UPGRADE_HOLDS:aabbcc11---',
        '---UPGRADE_DPKG_AUDIT:aabbcc11---',
        '---UPGRADE_APT_CONF:aabbcc11---',
        'KEEP_CUSTOM_FILE=yes',
        '/etc/apt/apt.conf.d/99-keep-custom-configs',
        '---UPGRADE_DISK_DF:aabbcc11---',
        'Filesystem 1M-blocks Used Available Capacity Mounted on',
        '/dev/vda1 40000 10000 30000 25% /',
        '---UPGRADE_REBOOT:aabbcc11---',
        'REBOOT_REQUIRED=no',
        'UPGRADE_IMPACT_NONCE=aabbcc11',
      ].join('\n'),
      'aabbcc11',
    );
    expect(cleanParsed.dpkgBroken).toBe(false);
    expect(cleanParsed.forceConfoldPresent).toBe(true);
    expect(cleanParsed.lowBootSpace).toBe(false);
    expect(cleanParsed.rebootRequired).toBe(false);

    // Fail-closed nonce verification: missing nonce must not match when markerNonce is supplied
    expect(parsePortExposureOutput('---PORT_EXPOSURE_META:aabbccdd---\nEXEC_MODE=sudo\n', 'aabbccdd').nonceMatched).toBe(false);
    expect(parseUpgradeImpactOutput('---UPGRADE_APT_SIM:aabbccdd---\nAPT_AVAILABLE=yes\n', 'aabbccdd').nonceMatched).toBe(false);
  });

  it('fails closed when port exposure, guided hardening, or upgrade impact probes fail, truncate, or drop nonces', async () => {
    const { client: truncatedClient } = await connectSshTools({
      execMode: 'sudo',
      runner: async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: makePlatformProbeStdout(), stderr: '' };
        }
        if (cmd.includes('v-list-sys-info')) {
          return { exitCode: 0, stdout: JSON.stringify({ sysinfo: { HESTIA: VERIFIED_HESTIA_VERSION } }), stderr: '' };
        }
        if (cmd.includes('---PORT_EXPOSURE_META:') || cmd.includes('---UPGRADE_APT_SIM:')) {
          // Omit completion nonce marker to simulate truncated/incomplete probe output
          return { exitCode: 0, stdout: 'PARTIAL_OUTPUT_WITHOUT_NONCE\n', stderr: '' };
        }
        if (cmd.includes('__ADV_')) {
          return { exitCode: 0, stdout: '', stderr: '' };
        }
        return { exitCode: 0, stdout: '', stderr: '' };
      },
    });

    for (const toolName of [
      'hestia_port_exposure_audit',
      'hestia_guided_hardening_plan',
      'hestia_upgrade_impact_plan',
    ]) {
      const res = await truncatedClient.callTool({ name: toolName, arguments: {} });
      expect(res.isError, toolName).toBe(true);
      expect((res.structuredContent as { reasonCode: string }).reasonCode).toBe(
        'PROBE_NONCE_MISMATCH',
      );
    }

    const { client: failedClient } = await connectSshTools({
      execMode: 'sudo',
      runner: async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: makePlatformProbeStdout(), stderr: '' };
        }
        if (cmd.includes('v-list-sys-info')) {
          return { exitCode: 0, stdout: JSON.stringify({ sysinfo: { HESTIA: VERIFIED_HESTIA_VERSION } }), stderr: '' };
        }
        if (cmd.includes('---PORT_EXPOSURE_META:') || cmd.includes('---UPGRADE_APT_SIM:')) {
          return { exitCode: 1, stdout: '', stderr: 'probe execution failed' };
        }
        return { exitCode: 0, stdout: '', stderr: '' };
      },
    });

    for (const toolName of [
      'hestia_port_exposure_audit',
      'hestia_guided_hardening_plan',
      'hestia_upgrade_impact_plan',
    ]) {
      const res = await failedClient.callTool({ name: toolName, arguments: {} });
      expect(res.isError, toolName).toBe(true);
      expect((res.structuredContent as { reasonCode: string }).reasonCode).toBe('PROBE_FAILED');
    }
  });

  it('requires SSH transport cleanly for all 3 tools when invoked on REST API target', async () => {
    const { client } = await connectApiTools();
    for (const toolName of [
      'hestia_port_exposure_audit',
      'hestia_guided_hardening_plan',
      'hestia_upgrade_impact_plan',
    ]) {
      const res = await client.callTool({ name: toolName, arguments: {} });
      expect(res.isError).toBe(true);
      expect((res.structuredContent as { reasonCode: string }).reasonCode).toBe(
        'SSH_TRANSPORT_REQUIRED',
      );
    }
  });
});
