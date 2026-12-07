import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runDoctorCli, type DoctorReport, type DoctorSudoersReport } from '../src/cli/doctor.js';
import { generateLiteralSudoers } from '../src/cli/sudoers.js';
import type { SshTargetConfig } from '../src/config/env.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import { createDefaultPlatformProfile, type PlatformProfile } from '../src/platform/profile.js';
import type { TargetPolicy } from '../src/security/types.js';
import { SshHestiaTransport } from '../src/transport/ssh-transport.js';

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
    id: 'compat-node',
    transport: 'ssh',
    host: '127.0.0.1',
    port: 2222,
    user: 'root',
    sshExecMode: 'direct',
    strictHostKeyChecking: 'yes',
    binDir: '/usr/local/hestia/bin',
    expectedVersion: '1.10.10',
    policy: makePolicy(),
    ...overrides,
  };
}

function assertStrictlyLiteralSudoers(text: string): void {
  expect(text).not.toContain('\u2014');
  expect(text).not.toMatch(/^\s*Defaults\b/m);
  expect(text).not.toMatch(/^[^#\n]*requiretty/m);
  expect(text).not.toMatch(/systemctl\s+(?:start|stop|restart|reload)\s+sshd?\b/);

  const ruleLines = text
    .split(/\r?\n/)
    .map((line) => line.replace(/^#\s*/, '').trim())
    .filter((line) => line.includes('NOPASSWD:'));
  expect(ruleLines.length).toBeGreaterThan(20);
  expect(ruleLines.some((r) => r.includes('NOPASSWD: ALL'))).toBe(false);
  expect(ruleLines.some((r) => r.includes('fail2ban-client set'))).toBe(false);
  expect(ruleLines.some((r) => r.includes('cscli decisions add'))).toBe(false);
  expect(ruleLines.some((r) => r.includes('cscli decisions delete'))).toBe(false);

  for (const line of ruleLines) {
    const cmdSpec = line.split('NOPASSWD:')[1]?.trim() ?? '';
    expect(cmdSpec, `No PCRE ^ anchor allowed: ${line}`).not.toContain('^');
    expect(cmdSpec, `No PCRE $ anchor allowed: ${line}`).not.toContain('$');

    const tokens = cmdSpec.split(/\s+/);
    expect(
      tokens.length,
      `Every sudoers command must specify explicit args or "" for zero-arg commands: ${line}`,
    ).toBeGreaterThanOrEqual(2);
    const binPath = tokens[0] ?? '';
    const isHestiaCli = binPath.startsWith('/usr/local/hestia/bin/v-');

    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i]!;
      if (!tok.includes('*')) continue;
      expect(isHestiaCli, `Linux utility must have zero wildcards: ${line}`).toBe(true);
      expect(tok, `Only standalone trailing * allowed: ${line}`).toBe('*');
      expect(i, `Wildcard must be final token: ${line}`).toBe(tokens.length - 1);
    }
  }
}

describe('sudoers generator & doctor --print-sudoers / --probe', () => {
  it('generates 100% literal sudoers with filtered PHP/services and zero regexes or mid-arg globs', () => {
    const defaultText = generateLiteralSudoers();
    assertStrictlyLiteralSudoers(defaultText);
    expect(defaultText).toContain('/usr/sbin/php-fpm8.2 -t');
    expect(defaultText).toContain('/usr/sbin/php-fpm8.3 -t');
    expect(defaultText).toContain('/usr/sbin/php-fpm8.4 -t');
    expect(defaultText).not.toContain('/usr/sbin/php-fpm7.4 -t');
    expect(defaultText).toContain('/usr/bin/tail -n 50 -- /var/log/nginx/error.log');
    expect(defaultText).toContain('/usr/bin/tail -n 100 -- /var/log/nginx/error.log');
    expect(defaultText).toContain('/usr/bin/tail -n 200 -- /var/log/nginx/error.log');
    expect(defaultText).toContain('/usr/bin/tail -n 500 -- /var/log/nginx/error.log');
    expect(defaultText).toContain('/usr/bin/journalctl --vacuum-time=7d');
    expect(defaultText).toContain('/usr/bin/journalctl --vacuum-size=500M');
    expect(defaultText).toContain('/usr/bin/apt-get update');
    expect(defaultText).toContain('/usr/bin/apt-get clean');
    expect(defaultText).toContain('/usr/bin/pg_isready ""');
    expect(defaultText).toContain('/usr/sbin/named-checkconf ""');
    expect(defaultText).toContain('/usr/local/hestia/bin/v-list-sys-db-status ""');
    expect(defaultText).toContain('/usr/local/hestia/bin/v-verify-backups ""');
    expect(defaultText).not.toContain('/usr/local/hestia/bin/v-system-report ""');
    expect(defaultText).toContain('/usr/local/hestia/bin/v-system-report --no-email');
    expect(defaultText).toContain('/usr/local/hestia/bin/v-optimize-fail2ban ""');
    expect(defaultText).toContain('/usr/local/hestia/bin/v-optimize-logrotate ""');
    expect(defaultText).toContain('/usr/local/hestia/bin/v-patch-nginx-txt-nocache ""');
    expect(defaultText).toContain('/usr/local/hestia/bin/v-github-mirror ""');
    expect(defaultText).toContain('/usr/local/hestia/bin/v-clean-garbage ""');
    expect(defaultText).toContain('/usr/local/hestia/bin/v-add-exim-limit ""');
    expect(defaultText).not.toContain('/usr/sbin/postqueue -p');
    expect(defaultText).toContain('visudo -cf');
    expect(defaultText).toContain('systemd-journal');

    const postfixPgsqlProfile: PlatformProfile = {
      ...createDefaultPlatformProfile(),
      hestiaStack: {
        installed: true,
        web: 'nginx',
        mail: 'postfix',
        ftp: 'none',
        db: ['mariadb', 'pgsql'],
      },
    };
    const postfixPgsqlText = generateLiteralSudoers({ profile: postfixPgsqlProfile });
    assertStrictlyLiteralSudoers(postfixPgsqlText);
    expect(postfixPgsqlText).toContain('/usr/sbin/postqueue -p');
    expect(postfixPgsqlText).toContain('/usr/bin/pg_isready');

    const ubuntu26Profile: PlatformProfile = {
      ...createDefaultPlatformProfile(),
      os: {
        id: 'ubuntu',
        versionId: '26.04',
        codename: 'resolute',
        prettyName: 'Ubuntu 26.04 LTS',
        supported: true,
      },
      sudo: { flavour: 'sudo-rs', version: '0.2.8', supportsRegex: false },
      coreutils: 'uutils',
      hestiaStack: {
        installed: true,
        web: 'nginx',
        mail: 'exim4',
        ftp: 'none',
        db: ['mariadb'],
      },
      phpVersions: ['8.4'],
      binaries: {
        ...createDefaultPlatformProfile().binaries,
        apache2ctl: null,
        tail: '/usr/bin/tail',
      },
    };

    const customText = generateLiteralSudoers({
      user: 'ops_svc',
      profile: ubuntu26Profile,
      includeSystemMutations: true,
    });
    assertStrictlyLiteralSudoers(customText);
    expect(customText).toContain('# Detected sudo: sudo-rs 0.2.8 (supportsRegex=false)');
    expect(customText).toContain('/usr/sbin/php-fpm8.4 -t');
    expect(customText).not.toContain('/usr/sbin/php-fpm8.2 -t');
    expect(customText).not.toContain('apache2ctl');
    expect(customText).not.toContain('systemctl reload apache2');
    expect(customText).toContain('ops_svc ALL=(root) NOPASSWD: /usr/bin/systemctl restart nginx');
    expect(customText).toContain('ops_svc ALL=(root) NOPASSWD: /usr/bin/apt-get clean');

    expect(() => generateLiteralSudoers({ user: 'bad user' })).toThrow(/Invalid sudoers/);
    expect(() => generateLiteralSudoers({ binDir: '/usr/local/bin;id' })).toThrow(/Invalid sudoers/);
    expect(defaultText).not.toContain('v-restic-manager *');
    expect(defaultText).not.toContain('v-harden-server *');
    expect(defaultText).not.toContain('--init-master-key');
    expect(defaultText).toContain('/usr/local/hestia/bin/v-list-sys-info json');
    expect(defaultText).toContain('/usr/local/hestia/bin/v-list-users plain');
    expect(defaultText).toContain('/usr/local/hestia/bin/v-list-web-templates-proxy json');
    expect(defaultText).toContain('/usr/local/hestia/bin/v-list-mail-domain-dkim-dns *');
    expect(defaultText).toContain('/usr/local/hestia/bin/v-list-user-files-restic *');
    expect(defaultText).toContain('/usr/bin/fail2ban-client status wordpress-xmlrpc');
    expect(defaultText).toContain('/usr/bin/fail2ban-client status phpmyadmin-auth');
    expect(defaultText).toContain('/usr/bin/fail2ban-client status roundcube-auth');
    expect(defaultText).toContain('/usr/bin/fail2ban-client status ssh-iptables');
  });

  it('supports doctor --print-sudoers (offline & live --probe) and exposes platform + compatibility in doctor --probe --json', async () => {
    let rawOut = '';
    const rawCode = await runDoctorCli({
      argv: ['--print-sudoers'],
      env: {},
      serverVersion: '0.8.0',
      stdout: (s) => {
        rawOut += s;
      },
    });
    expect(rawCode).toBe(0);
    assertStrictlyLiteralSudoers(rawOut);

    const target = makeSshTarget();
    const registry = TargetRegistry.fromTargets(target.policy, [target]);

    const probeStdout = [
      '---OS_RELEASE---',
      'ID=ubuntu',
      'VERSION_ID="26.04"',
      'VERSION_CODENAME=resolute',
      'PRETTY_NAME="Ubuntu 26.04 LTS"',
      '---SUDO_VERSION---',
      'sudo-rs 0.2.8',
      '---COREUTILS---',
      'ls (uutils coreutils) 0.2.0',
      '---USR_MERGED---',
      'USR_MERGED=yes',
      '---FIREWALL---',
      'IPTABLES_VER=',
      'NFT_BIN=/usr/sbin/nft',
      'NFT_ACTIVE=inactive',
      'UFW_STATUS=',
      '---IPV6---',
      '',
      '---HESTIA_CONF---',
      'INSTALLED=no',
      '---PHP_VERSIONS---',
      '',
      '---BINARIES---',
      'systemctl=/usr/bin/systemctl',
      'tail=/usr/bin/tail',
      '---TOOLKIT---',
      'TOOLKIT_INSTALLED=no',
    ].join('\n');

    const transportFactory = () =>
      new SshHestiaTransport(target, async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: probeStdout, stderr: '' };
        }
        if (cmd.includes('hestia.conf')) {
          return { exitCode: 2, stdout: '', stderr: 'No such file or directory' };
        }
        return { exitCode: 0, stdout: '', stderr: '' };
      });

    let sudoersJsonOut = '';
    const sudoersJsonCode = await runDoctorCli({
      argv: ['--print-sudoers', '--target', 'compat-node', '--probe', '--json'],
      env: {},
      serverVersion: '0.8.0',
      registry,
      transportFactory,
      stdout: (s) => {
        sudoersJsonOut += s;
      },
    });
    expect(sudoersJsonCode).toBe(0);
    const sudoersReport = JSON.parse(sudoersJsonOut) as DoctorSudoersReport;
    expect(sudoersReport.ok).toBe(true);
    expect(sudoersReport.user).toBe('hestia-mcp');
    expect(sudoersReport.probed).toBe(true);
    expect(sudoersReport.compatibility).toBe('supported');
    expect(sudoersReport.platform.os).toMatchObject({ id: 'ubuntu', versionId: '26.04', supported: true });
    expect(sudoersReport.platform.sudo.flavour).toBe('sudo-rs');
    expect(sudoersReport.platform.coreutils).toBe('uutils');
    assertStrictlyLiteralSudoers(sudoersReport.sudoersText);

    let probeJsonOut = '';
    const probeJsonCode = await runDoctorCli({
      argv: ['--probe', '--json'],
      env: {},
      serverVersion: '0.8.0',
      registry,
      transportFactory,
      stdout: (s) => {
        probeJsonOut += s;
      },
    });
    expect(probeJsonCode).toBe(0);
    const doctorReport = JSON.parse(probeJsonOut) as DoctorReport;
    expect(doctorReport.ok).toBe(true);
    expect(doctorReport.targets[0]?.probe?.reachable).toBe(true);
    expect(doctorReport.targets[0]?.probe?.detectedVersion).toBeNull();
    expect(doctorReport.targets[0]?.probe?.compatibility).toBe('supported');
    expect(doctorReport.targets[0]?.probe?.platform?.os.id).toBe('ubuntu');
    expect(doctorReport.targets[0]?.probe?.platform?.sudo.flavour).toBe('sudo-rs');
    expect(doctorReport.targets[0]?.probe?.platform?.coreutils).toBe('uutils');
  });

  it('keeps examples/sudoers.hestiacp-mcp.example in UTF-8 BOM-free LF with exact parity to doctor --print-sudoers', async () => {
    const examplePath = path.resolve(
      import.meta.dirname,
      '..',
      'examples',
      'sudoers.hestiacp-mcp.example',
    );
    const exampleBuf = readFileSync(examplePath);
    // Reject UTF-8 BOM (EF BB BF) and CRLF line endings.
    expect(exampleBuf.subarray(0, 3).equals(Buffer.from([0xef, 0xbb, 0xbf]))).toBe(false);
    const exampleText = exampleBuf.toString('utf8');
    expect(exampleText).not.toContain('\r');

    let cliOut = '';
    const exitCode = await runDoctorCli({
      argv: ['--print-sudoers'],
      env: {},
      serverVersion: '1.1.2',
      stdout: (s) => {
        cliOut += s;
      },
    });
    expect(exitCode).toBe(0);
    expect(exampleText).toBe(cliOut);
    assertStrictlyLiteralSudoers(exampleText);
  });

  it('supports --include-write, --include-toolkit-ops, and --include-overlay with 100% literal rules', async () => {
    const profile: PlatformProfile = {
      ...createDefaultPlatformProfile(),
      toolkit: { installed: true, version: '1.1.1' },
    };
    const text = generateLiteralSudoers({
      user: 'hestia-mcp',
      profile,
      includeSystemMutations: true,
      includeCuratedWrite: true,
      includeToolkitParameterizedOps: true,
      includeOverlay: true,
      overlay: {
        rootDir: '/tmp/overlay',
        commands: [
          {
            name: 'upgrade_check',
            binaryPath: '/opt/admin-scripts/check-upgrades.sh',
            fixedArgs: ['--check'],
            risk: 'read',
            description: 'Check upgrades',
          },
          {
            name: 'verify_health',
            binaryPath: '/opt/admin-scripts/verify-health.sh',
            risk: 'read',
            description: 'Verify health',
          },
        ],
        statusFiles: [
          {
            name: 'custom_events',
            path: '/var/log/custom-ops/events.log',
            description: 'Custom events log',
            maxBytes: 16384,
          },
        ],
        guides: [],
      },
    });

    assertStrictlyLiteralSudoers(text);
    expect(text).toContain('\nhestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-list-firewall-ipset json\n');
    expect(text).toContain('\nhestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-add-web-domain *\n');
    expect(text).toContain('\nhestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-add-fastcgi-cache *\n');
    expect(text).toContain('\nhestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-delete-firewall-ban *\n');
    expect(text).toContain('\nhestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-add-firewall-rule *\n');
    expect(text).toContain('\nhestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-update-letsencrypt-ssl ""\n');
    expect(text).toContain('\nhestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-add-web-php *\n');
    expect(text).toContain('\nhestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-add-sys-roundcube ""\n');
    expect(text).toContain('\nhestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-add-sys-snappymail ""\n');
    expect(text).toContain('\nhestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-add-sys-pma-sso ""\n');
    expect(text).toContain('\nhestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-delete-sys-pma-sso ""\n');
    expect(text).not.toContain('v-add-sys-roundcube *');
    expect(text).not.toContain('v-add-sys-snappymail *');
    expect(text).not.toContain('v-add-sys-pma-sso *');
    expect(text).not.toContain('v-delete-sys-pma-sso *');
    expect(text).toContain('\nhestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-update-sys-hestia-all ""\n');
    expect(text).toContain('\nhestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-fix-web-permissions *\n');
    expect(text).toContain('\nhestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-harden-server --unban *\n');
    expect(text).not.toContain('NOPASSWD: /usr/local/hestia/bin/v-prune-backups *');
    expect(text).toContain('\nhestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-prune-backups --dry-run\n');
    expect(text).toContain('\nhestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-prune-backups --apply\n');
    expect(text).toContain('\nhestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-restic-manager --export-tar *\n');
    expect(text).toContain(
      '\nhestia-mcp ALL=(root) NOPASSWD: /opt/admin-scripts/check-upgrades.sh --check\n',
    );
    expect(text).toContain(
      '\nhestia-mcp ALL=(root) NOPASSWD: /opt/admin-scripts/verify-health.sh ""\n',
    );
    expect(text).toContain(
      '\nhestia-mcp ALL=(root) NOPASSWD: /usr/bin/head -c 16384 -- /var/log/custom-ops/events.log\n',
    );
  });

  it('maps doctor --print-sudoers --mode across basic, medium, and pro cleanly', async () => {
    const runMode = async (mode: 'basic' | 'medium' | 'pro') => {
      let out = '';
      const code = await runDoctorCli({
        argv: ['--print-sudoers', '--mode', mode],
        env: {},
        serverVersion: '1.2.1',
        stdout: (s) => {
          out += s;
        },
      });
      expect(code).toBe(0);
      assertStrictlyLiteralSudoers(out);
      return out;
    };

    const basicText = await runMode('basic');
    expect(basicText).toContain('# hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-add-web-domain *');
    expect(basicText).toContain('# hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-add-web-php *');
    expect(basicText).toContain('# hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-update-sys-hestia-all ""');

    const mediumText = await runMode('medium');
    expect(mediumText).toContain('\nhestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-add-web-domain *\n');
    expect(mediumText).toContain('# hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-add-web-php *');
    expect(mediumText).toContain('# hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-update-sys-hestia-all ""');

    const proText = await runMode('pro');
    expect(proText).toContain('\nhestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-add-web-domain *\n');
    expect(proText).toContain('\nhestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-add-web-php *\n');
    expect(proText).toContain('\nhestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-update-sys-hestia-all ""\n');
  });

  it('rejects Cmnd_List / wildcard / metacharacter injection in overlay fixedArgs', () => {
    const hostileArgs = ['x,ALL', 'arg?1', 'arg[0]', '!bad', '(sub)', '#comment', 'a b'];
    for (const badArg of hostileArgs) {
      const out = generateLiteralSudoers({
        includeOverlay: true,
        overlay: {
          rootDir: '/tmp/overlay',
          commands: [
            {
              name: 'hostile_cmd',
              binaryPath: '/opt/admin-scripts/tool.sh',
              fixedArgs: [badArg],
              risk: 'read',
              description: 'Hostile arg test',
            },
          ],
          statusFiles: [],
          guides: [],
        },
      });
      expect(out).toContain('Skipped overlay command "hostile_cmd"');
      expect(out).not.toContain('/opt/admin-scripts/tool.sh');
      expect(out).not.toMatch(/NOPASSWD:.*\bALL\b/);
    }
  });
});
