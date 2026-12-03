import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { loadEnvConfig, type SshTargetConfig } from '../src/config/env.js';
import { loadServersFile } from '../src/config/servers-file.js';
import {
  buildPlatformProfileProbeCommand,
  getPlatformCompatibility,
  parsePlatformProfile,
} from '../src/platform/profile.js';
import type { TargetPolicy } from '../src/security/types.js';
import { roundToLineBucket } from '../src/tools/shared.js';
import { SshHestiaTransport, type SshCommandRunner } from '../src/transport/ssh-transport.js';
import {
  formatProbePrivilegeCommand,
  getSshProbe,
  listSshProbes,
  posixQuote,
  registerSshProbe,
  resolveProbeBinary,
  unregisterSshProbe,
} from '../src/transport/ssh/probe-registry.js';

function makePolicy(): TargetPolicy {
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
  };
}

function makeSshTarget(overrides: Partial<SshTargetConfig> = {}): SshTargetConfig {
  return {
    id: 'platform-test',
    transport: 'ssh',
    host: 'host.example.test',
    port: 22,
    user: 'hestia-mcp',
    sshExecMode: 'sudo',
    strictHostKeyChecking: 'yes',
    binDir: '/usr/local/hestia/bin',
    expectedVersion: '1.10.10',
    policy: makePolicy(),
    ...overrides,
  };
}

function makeProbeStdout(options: {
  readonly osId: string;
  readonly versionId: string;
  readonly codename: string;
  readonly prettyName: string;
  readonly sudoOutput: string;
  readonly coreutilsOutput: string;
  readonly usrMerged?: boolean;
  readonly iptablesVer?: string;
  readonly nftBin?: string;
  readonly nftActive?: string;
  readonly ufwStatus?: string;
  readonly ipv6Global?: boolean;
  readonly hestiaInstalled?: boolean;
  readonly phpVersions?: readonly string[];
  readonly toolkitInstalled?: boolean;
}): string {
  const binaries = [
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
  ];

  return [
    '---OS_RELEASE---',
    `ID=${options.osId}`,
    `VERSION_ID="${options.versionId}"`,
    `VERSION_CODENAME=${options.codename}`,
    `PRETTY_NAME="${options.prettyName}"`,
    '---SUDO_VERSION---',
    options.sudoOutput,
    '---COREUTILS---',
    options.coreutilsOutput,
    '---USR_MERGED---',
    options.usrMerged === false ? 'directory' : 'USR_MERGED=yes',
    '---FIREWALL---',
    `IPTABLES_VER=${options.iptablesVer ?? ''}`,
    `NFT_BIN=${options.nftBin ?? '/usr/sbin/nft'}`,
    `NFT_ACTIVE=${options.nftActive ?? 'active'}`,
    `UFW_STATUS=${options.ufwStatus ?? 'Status: inactive'}`,
    '---IPV6---',
    options.ipv6Global
      ? '2: eth0    inet6 2001:db8::10/64 scope global dynamic'
      : '',
    '---HESTIA_CONF---',
    ...(options.hestiaInstalled === false
      ? ['INSTALLED=no']
      : [
          'INSTALLED=yes',
          "WEB_SYSTEM='apache2'",
          "WEB_RPROXY='nginx'",
          "MAIL_SYSTEM='exim4'",
          "FTP_SYSTEM='vsftpd'",
          "DB_SYSTEM='mysql'",
          "VERSION='1.10.10'",
        ]),
    '---PHP_VERSIONS---',
    ...(options.phpVersions ?? []),
    '---BINARIES---',
    ...binaries,
    '---TOOLKIT---',
    options.toolkitInstalled ? 'TOOLKIT_INSTALLED=yes\nVERSION=1.2.0' : 'TOOLKIT_INSTALLED=no',
  ].join('\n');
}

describe('platform/profile, probe-registry, line-bucketing, and advisor config', () => {
  const tempDirs: string[] = [];
  const registeredIds: string[] = [];

  afterEach(() => {
    while (registeredIds.length > 0) {
      const id = registeredIds.pop();
      if (id) unregisterSshProbe(id);
    }
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop();
      if (dir) rmSync(dir, { recursive: true, force: true });
    }
  });

  it('parses all 5 official HestiaCP 1.10.10 distros and flags unsupported distros cleanly', () => {
    const debian12 = parsePlatformProfile(
      makeProbeStdout({
        osId: 'debian',
        versionId: '12',
        codename: 'bookworm',
        prettyName: 'Debian GNU/Linux 12 (bookworm)',
        sudoOutput: 'Sudo version 1.9.13p3',
        coreutilsOutput: 'ls (GNU coreutils) 9.1',
        phpVersions: ['8.2', '8.3'],
      }),
    );
    expect(debian12.os).toMatchObject({ id: 'debian', versionId: '12', supported: true });
    expect(debian12.sudo).toEqual({ flavour: 'sudo', version: '1.9.13p3', supportsRegex: true });
    expect(debian12.coreutils).toBe('gnu');
    expect(debian12.usrMerged).toBe(true);
    expect(debian12.hestiaStack).toEqual({
      installed: true,
      web: 'nginx+apache2',
      mail: 'exim4',
      ftp: 'vsftpd',
      db: ['mariadb'],
    });
    expect(debian12.phpVersions).toEqual(['8.2', '8.3']);
    expect(getPlatformCompatibility(debian12).compatibility).toBe('supported');

    const debian13 = parsePlatformProfile(
      makeProbeStdout({
        osId: 'debian',
        versionId: '13',
        codename: 'trixie',
        prettyName: 'Debian GNU/Linux 13 (trixie)',
        sudoOutput: 'Sudo version 1.9.16p2',
        coreutilsOutput: 'ls (GNU coreutils) 9.5',
      }),
    );
    expect(debian13.os.supported).toBe(true);
    expect(debian13.sudo.supportsRegex).toBe(true);

    const ubuntu2204 = parsePlatformProfile(
      makeProbeStdout({
        osId: 'ubuntu',
        versionId: '22.04',
        codename: 'jammy',
        prettyName: 'Ubuntu 22.04.5 LTS',
        sudoOutput: 'Sudo version 1.9.9',
        coreutilsOutput: 'ls (GNU coreutils) 8.32',
        iptablesVer: 'iptables v1.8.7 (nf_tables)',
        nftActive: 'inactive',
        ipv6Global: true,
      }),
    );
    expect(ubuntu2204.os.supported).toBe(true);
    expect(ubuntu2204.sudo).toEqual({ flavour: 'sudo', version: '1.9.9', supportsRegex: false });
    expect(ubuntu2204.firewall).toEqual({ backend: 'iptables-nft', ufwActive: false });
    expect(ubuntu2204.ipv6.globalAddress).toBe(true);
    expect(getPlatformCompatibility(ubuntu2204).notes.join(' ')).toContain('1.9.9');

    const ubuntu2404 = parsePlatformProfile(
      makeProbeStdout({
        osId: 'ubuntu',
        versionId: '24.04',
        codename: 'noble',
        prettyName: 'Ubuntu 24.04.2 LTS',
        sudoOutput: 'Sudo version 1.9.15p5',
        coreutilsOutput: 'ls (GNU coreutils) 9.4',
      }),
    );
    expect(ubuntu2404.os.supported).toBe(true);
    expect(ubuntu2404.sudo.supportsRegex).toBe(true);

    const ubuntu2604 = parsePlatformProfile(
      makeProbeStdout({
        osId: 'ubuntu',
        versionId: '26.04',
        codename: 'resolute',
        prettyName: 'Ubuntu 26.04 LTS',
        sudoOutput: 'sudo-rs 0.2.8',
        coreutilsOutput: 'ls (uutils coreutils) 0.2.0',
        hestiaInstalled: false,
      }),
    );
    expect(ubuntu2604.os.supported).toBe(true);
    expect(ubuntu2604.sudo).toEqual({ flavour: 'sudo-rs', version: '0.2.8', supportsRegex: false });
    expect(ubuntu2604.coreutils).toBe('uutils');
    expect(ubuntu2604.hestiaStack).toEqual({
      installed: false,
      web: 'unknown',
      mail: 'none',
      ftp: 'none',
      db: [],
    });
    expect(ubuntu2604.binaries['tail']).toBe('/usr/bin/tail');
    const compat26 = getPlatformCompatibility(ubuntu2604);
    expect(compat26.compatibility).toBe('supported');
    expect(compat26.notes.join(' ')).toContain('sudo-rs');
    expect(compat26.notes.join(' ')).toContain('uutils');

    const rocky9 = parsePlatformProfile(
      makeProbeStdout({
        osId: 'rocky',
        versionId: '9.5',
        codename: 'onyx',
        prettyName: 'Rocky Linux 9.5',
        sudoOutput: 'Sudo version 1.9.5p2',
        coreutilsOutput: 'ls (GNU coreutils) 8.32',
        hestiaInstalled: false,
      }),
    );
    expect(rocky9.os).toMatchObject({ id: 'unknown', versionId: '9.5', supported: false });
    const rockyCompat = getPlatformCompatibility(rocky9);
    expect(rockyCompat.compatibility).toBe('untested');
    expect(rockyCompat.warnings[0]).toContain('Rocky Linux 9.5');

    const probeCmd = buildPlatformProfileProbeCommand('/usr/local/hestia/bin');
    expect(probeCmd).toContain('---OS_RELEASE---');
    expect(probeCmd).toContain('---SUDO_VERSION---');
    expect(probeCmd).toContain('---BINARIES---');
  });

  it('caches PlatformProfile per target with 10m TTL and invalidates on SSH errors', async () => {
    let probeCalls = 0;
    let shouldFailNext = false;

    const runner: SshCommandRunner = async (_file, argv) => {
      const cmd = argv[argv.length - 1] ?? '';
      if (shouldFailNext) {
        shouldFailNext = false;
        return { exitCode: 255, stdout: '', stderr: 'Connection reset' };
      }
      if (cmd.includes('---OS_RELEASE---')) {
        probeCalls += 1;
        return {
          exitCode: 0,
          stdout: makeProbeStdout({
            osId: 'debian',
            versionId: '13',
            codename: 'trixie',
            prettyName: 'Debian GNU/Linux 13 (trixie)',
            sudoOutput: 'Sudo version 1.9.16p2',
            coreutilsOutput: 'ls (GNU coreutils) 9.5',
          }),
          stderr: '',
        };
      }
      return { exitCode: 0, stdout: 'OK', stderr: '' };
    };

    const transport = new SshHestiaTransport(makeSshTarget({ sshReadRetries: 0 }), runner);
    const [p1, p2] = await Promise.all([
      transport.getPlatformProfile(),
      transport.getPlatformProfile(),
    ]);
    expect(probeCalls).toBe(1);
    expect(p1.os.versionId).toBe('13');
    expect(p2.os.versionId).toBe('13');

    // Simulate SSH exit 255 error -> cache must invalidate so next getPlatformProfile re-probes
    shouldFailNext = true;
    const failedRes = await transport.runStaticHealthCheck({
      targetId: 'platform-test',
      checkId: 'nginx_test',
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    expect(failedRes.exitCode).toBe(255);

    await transport.getPlatformProfile();
    expect(probeCalls).toBe(2);
  });

  it('registers extensible read-only SSH probes and executes them safely', async () => {
    registeredIds.push('test_sysctl_probe');
    const spec = registerSshProbe<{ readonly key: string }>({
      id: 'test_sysctl_probe',
      description: 'Reads an allowlisted sysctl key',
      readOnly: true,
      allowRetry: false as unknown as boolean,
      parseParams: (raw) => {
        const key = String(raw.key ?? '');
        if (!/^[a-z0-9._]+$/.test(key)) {
          throw new Error('Invalid sysctl key');
        }
        return { key };
      },
      buildCommand: (params, profile, ctx) => {
        const sysctl = resolveProbeBinary(profile, 'sysctl');
        return formatProbePrivilegeCommand(ctx.execMode, `${sysctl} -n ${posixQuote(params.key)}`);
      },
    });
    expect(spec.allowRetry).toBe(true);
    expect(getSshProbe('test_sysctl_probe')).toBeDefined();
    expect(listSshProbes().some((p) => p.id === 'test_sysctl_probe')).toBe(true);

    expect(() =>
      registerSshProbe({
        id: 'bad_mut_probe',
        readOnly: false as unknown as true,
        buildCommand: () => 'true',
      }),
    ).toThrow(/read-only/i);

    const commands: string[] = [];
    const transport = new SshHestiaTransport(makeSshTarget(), async (_f, argv) => {
      const cmd = argv[argv.length - 1] ?? '';
      commands.push(cmd);
      if (cmd.includes('---OS_RELEASE---')) {
        return {
          exitCode: 0,
          stdout: makeProbeStdout({
            osId: 'ubuntu',
            versionId: '24.04',
            codename: 'noble',
            prettyName: 'Ubuntu 24.04.2 LTS',
            sudoOutput: 'Sudo version 1.9.15p5',
            coreutilsOutput: 'ls (GNU coreutils) 9.4',
          }),
          stderr: '',
        };
      }
      return { exitCode: 0, stdout: '1\n', stderr: '' };
    });

    const res = await transport.executeRegisteredProbe({
      targetId: 'platform-test',
      probeId: 'test_sysctl_probe',
      params: { key: 'net.ipv4.tcp_syncookies' },
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    expect(res.ok).toBe(true);
    expect(commands[1]).toBe("sudo -n /usr/sbin/sysctl -n 'net.ipv4.tcp_syncookies'");

    await expect(
      transport.executeRegisteredProbe({
        targetId: 'platform-test',
        probeId: 'nonexistent_probe',
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
    ).rejects.toThrow(/Unknown registered SSH probe/);
  });

  it('buckets line counts to 50/100/200/500 and parses advisor.acceptedChecks in env & servers.json', () => {
    expect(roundToLineBucket(-10)).toBe(50);
    expect(roundToLineBucket(1)).toBe(50);
    expect(roundToLineBucket(50)).toBe(50);
    expect(roundToLineBucket(51)).toBe(100);
    expect(roundToLineBucket(100)).toBe(100);
    expect(roundToLineBucket(101)).toBe(200);
    expect(roundToLineBucket(200)).toBe(200);
    expect(roundToLineBucket(201)).toBe(500);
    expect(roundToLineBucket(999)).toBe(500);

    const envCfg = loadEnvConfig({
      HESTIACP_SSH_HOST: 'panel.example.test',
      HESTIACP_SSH_USER: 'hestia-mcp',
      HESTIACP_ADVISOR_ACCEPTED_CHECKS: 'HX-SSH-001, HX-NET-002, HX-SSH-001',
    });
    expect(envCfg.defaultTarget?.advisor?.acceptedChecks).toEqual(['HX-SSH-001', 'HX-NET-002']);

    expect(() =>
      loadEnvConfig({
        HESTIACP_ADVISOR_ACCEPTED_CHECKS: 'BAD-CHECK',
      }),
    ).toThrow(/HX-/);

    const dir = mkdtempSync(path.join(tmpdir(), 'hestia-adv-cfg-'));
    tempDirs.push(dir);
    const srvPath = path.join(dir, 'servers.json');
    writeFileSync(
      srvPath,
      JSON.stringify({
        targets: {
          prod: {
            transport: 'ssh',
            host: 'panel.example.test',
            user: 'hestia-mcp',
            advisor: { acceptedChecks: ['HX-MAIL-001', 'HX-TLS-003'] },
          },
          api: {
            transport: 'api',
            apiUrl: 'https://panel.example.test:8083',
            accessKey: 'ak',
            secretKey: 'sk',
            advisor: { acceptedChecks: ['HX-WEB-002'] },
          },
        },
      }),
      'utf8',
    );
    const loaded = loadServersFile(srvPath, {
      basePolicy: makePolicy(),
      skipPosixPermissionCheck: true,
    });
    expect(loaded.targets.find((t) => t.id === 'prod')?.advisor?.acceptedChecks).toEqual([
      'HX-MAIL-001',
      'HX-TLS-003',
    ]);
    expect(loaded.targets.find((t) => t.id === 'api')?.advisor?.acceptedChecks).toEqual([
      'HX-WEB-002',
    ]);
  });

  it('detects hestiaStack.web from both PROXY_SYSTEM and WEB_RPROXY alongside WEB_SYSTEM', () => {
    const probeCmd = buildPlatformProfileProbeCommand();
    expect(probeCmd).toContain('PROXY_SYSTEM');
    expect(probeCmd).toContain('WEB_RPROXY');
    expect(probeCmd).toContain('WEB_SYSTEM');

    const baseProbe = makeProbeStdout({
      osId: 'debian',
      versionId: '12',
      codename: 'bookworm',
      prettyName: 'Debian GNU/Linux 12 (bookworm)',
      sudoOutput: 'Sudo version 1.9.13p3',
      coreutilsOutput: 'ls (GNU coreutils) 9.1',
    });

    const realNginxApache = parsePlatformProfile(
      baseProbe.replace("WEB_RPROXY='nginx'", "PROXY_SYSTEM='nginx'"),
    );
    expect(realNginxApache.hestiaStack.web).toBe('nginx+apache2');

    const proxyAndNginxWeb = parsePlatformProfile(
      baseProbe
        .replace("WEB_SYSTEM='apache2'", "WEB_SYSTEM='nginx'")
        .replace("WEB_RPROXY='nginx'", "PROXY_SYSTEM='nginx'"),
    );
    expect(proxyAndNginxWeb.hestiaStack.web).toBe('nginx');

    const standaloneNginx = parsePlatformProfile(
      baseProbe
        .replace("WEB_SYSTEM='apache2'", "WEB_SYSTEM='nginx'")
        .replace("WEB_RPROXY='nginx'", "PROXY_SYSTEM=''"),
    );
    expect(standaloneNginx.hestiaStack.web).toBe('nginx');

    const legacyRproxy = parsePlatformProfile(baseProbe);
    expect(legacyRproxy.hestiaStack.web).toBe('nginx+apache2');
  });

  it('uses filtered sudo v-list-sys-config fallback in sudo mode when hestia.conf is unreadable', () => {
    const directCmd = buildPlatformProfileProbeCommand('/usr/local/hestia/bin', 'direct');
    expect(directCmd).not.toContain('v-list-sys-config');

    const sudoCmd = buildPlatformProfileProbeCommand('/usr/local/hestia/bin', 'sudo');
    expect(sudoCmd).toContain("if [ -r /usr/local/hestia/conf/hestia.conf ]");
    expect(sudoCmd).toContain("sudo -n '/usr/local/hestia/bin'/v-list-sys-config json");
    expect(sudoCmd).toContain('WEB_SYSTEM|PROXY_SYSTEM|WEB_RPROXY|MAIL_SYSTEM|FTP_SYSTEM|DB_SYSTEM|VERSION');
    expect(sudoCmd).not.toContain('PHPMYADMIN_KEY');
    expect(sudoCmd).not.toContain('SERVER_SMTP_PASSWD');
  });

  it('rejects malicious or relative binary paths in parseBinariesSection', () => {
    const poisoned = makeProbeStdout({
      osId: 'debian',
      versionId: '12',
      codename: 'bookworm',
      prettyName: 'Debian GNU/Linux 12 (bookworm)',
      sudoOutput: 'Sudo version 1.9.13p3',
      coreutilsOutput: 'ls (GNU coreutils) 9.1',
    })
      .replace('stat=/usr/bin/stat', 'stat=/usr/bin/stat;id')
      .replace('tail=/usr/bin/tail', 'tail=/tmp/../usr/bin/tail')
      .replace('nginx=/usr/sbin/nginx', 'nginx=/usr/sbin/nginx -c /tmp/evil');

    const parsed = parsePlatformProfile(poisoned);
    expect(parsed.binaries['stat']).toBeNull();
    expect(parsed.binaries['tail']).toBeNull();
    expect(parsed.binaries['nginx']).toBeNull();
  });
});
