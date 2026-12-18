import { existsSync, lstatSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { describe, expect, it } from 'vitest';
import { getCommand } from '../src/catalog/query.js';
import { loadEnvConfig, type SshTargetConfig } from '../src/config/env.js';
import { REDACTED_MARKER, redactText } from '../src/security/redact.js';
import {
  DIAGNOSTIC_LOG_IDS,
  STATIC_HEALTH_CHECK_IDS,
  type StaticHealthCheckId,
  type TargetPolicy,
} from '../src/security/types.js';
import { createTransport } from '../src/transport/factory.js';
import {
  buildRemoteHestiaCommand,
  buildSshArgv,
  defaultSshCommandRunner,
  deriveControlMasterPaths,
  isValidCanonicalIpv4,
  SshHestiaTransport,
  type SshCommandRunner,
} from '../src/transport/ssh-transport.js';
import { buildStaticHealthCheckCommand } from '../src/transport/ssh/command-builders.js';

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
    maxOutputBytes: 4096,
    ...overrides,
  };
}

function makeSshTarget(overrides: Partial<SshTargetConfig> = {}): SshTargetConfig {
  return {
    id: 'prod-ssh',
    transport: 'ssh',
    host: 'panel.example.test',
    port: 2222,
    user: 'opsuser',
    privateKeyPath: '/home/runner/.ssh/hestia_ops',
    knownHostsPath: '/home/runner/.ssh/known_hosts',
    sshExecMode: 'sudo',
    strictHostKeyChecking: 'yes',
    binDir: '/usr/local/hestia/bin',
    expectedVersion: '1.10.10',
    policy: makePolicy(),
    ...overrides,
  };
}

describe('transport/ssh-transport', () => {
  it('validates SSH target configuration against option injection and bad ports', () => {
    expect(() => new SshHestiaTransport(makeSshTarget({ host: '-oProxyCommand=id' }))).toThrow();
    expect(() => new SshHestiaTransport(makeSshTarget({ host: 'host.example.test;id' }))).toThrow();
    expect(() => new SshHestiaTransport(makeSshTarget({ user: '-root' }))).toThrow();
    expect(() => new SshHestiaTransport(makeSshTarget({ port: 0 }))).toThrow();
    expect(() => new SshHestiaTransport(makeSshTarget({ port: 70_000 }))).toThrow();
    expect(
      () => new SshHestiaTransport(makeSshTarget({ privateKeyPath: '-badkey' })),
    ).toThrow();
  });

  it('passes hardened OpenSSH flags and POSIX-quoted remote commands', async () => {
    let capturedFile = '';
    let capturedArgs: readonly string[] = [];

    const runner: SshCommandRunner = async (file, args) => {
      capturedFile = file;
      capturedArgs = args;
      return {
        exitCode: 0,
        stdout: '{"opsuser":{"ROLE":"user"}}',
        stderr: '',
      };
    };

    const target = makeSshTarget();
    const transport = new SshHestiaTransport(target, runner);
    const cmd = getCommand('v-list-user')!;

    const result = await transport.execute({
      targetId: target.id,
      command: cmd,
      args: ['opsuser', 'json'],
      redactedArgs: ['opsuser', 'json'],
      timeoutMs: 15_000,
      maxOutputBytes: 4096,
    });

    expect(capturedFile).toBe('ssh');
    expect(capturedArgs).toEqual([
      '-o',
      'BatchMode=yes',
      '-o',
      'StrictHostKeyChecking=yes',
      '-o',
      'ConnectTimeout=15',
      '-o',
      'ServerAliveInterval=30',
      '-o',
      'ServerAliveCountMax=3',
      '-o',
      'IdentitiesOnly=yes',
      '-i',
      '/home/runner/.ssh/hestia_ops',
      '-o',
      'UserKnownHostsFile=/home/runner/.ssh/known_hosts',
      '-p',
      '2222',
      '--',
      'opsuser@panel.example.test',
      "sudo -n /usr/local/hestia/bin/v-list-user 'opsuser' 'json'",
    ]);
    expect(result.ok).toBe(true);
    expect(result.parsedJson).toEqual({ opsuser: { ROLE: 'user' } });
  });

  it('supports direct sshExecMode without sudo -n and omits -i when privateKeyPath is unset', async () => {
    let capturedArgs: readonly string[] = [];
    const runner: SshCommandRunner = async (_file, args) => {
      capturedArgs = args;
      return { exitCode: 0, stdout: 'OK', stderr: '' };
    };

    const target = makeSshTarget({
      sshExecMode: 'direct',
      strictHostKeyChecking: 'accept-new',
      privateKeyPath: undefined,
      knownHostsPath: undefined,
    });
    const transport = new SshHestiaTransport(target, runner);
    const cmd = getCommand('v-list-users')!;

    await transport.execute({
      targetId: target.id,
      command: cmd,
      args: ['plain'],
      redactedArgs: ['plain'],
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });

    expect(capturedArgs).not.toContain('IdentitiesOnly=yes');
    expect(capturedArgs).not.toContain('-i');
    expect(capturedArgs).toContain('StrictHostKeyChecking=accept-new');
    expect(capturedArgs[capturedArgs.length - 1]).toBe(
      "/usr/local/hestia/bin/v-list-users 'plain'",
    );
  });

  it('rejects tampered binDir outside /usr/local/hestia/bin', async () => {
    const runner: SshCommandRunner = async () => ({ exitCode: 0, stdout: '', stderr: '' });
    const target = makeSshTarget({ binDir: '/tmp/evil-bin' });
    const transport = new SshHestiaTransport(target, runner);
    const cmd = getCommand('v-list-users')!;

    await expect(
      transport.execute({
        targetId: target.id,
        command: cmd,
        args: ['json'],
        redactedArgs: ['json'],
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
    ).rejects.toThrow(/Disallowed HestiaCP binary path/);
  });

  it('redacts secret arguments and rejects unsafe JSON keys over SSH', async () => {
    const secretRunner: SshCommandRunner = async () => ({
      exitCode: 10,
      stdout: '',
      stderr: 'Denied while checking SecretPass!999 and Authorization: Bearer tok_999',
    });

    const target = makeSshTarget();
    const transport = new SshHestiaTransport(target, secretRunner);
    const changePass = getCommand('v-change-user-password')!;

    const res = await transport.execute({
      targetId: target.id,
      command: changePass,
      args: ['opsuser', 'SecretPass!999'],
      redactedArgs: ['opsuser', REDACTED_MARKER],
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });

    expect(res.ok).toBe(false);
    expect(res.exitCode).toBe(10);
    expect(res.exitCodeInfo.name).toBe('E_FORBIDEN');
    expect(res.stderr).not.toContain('SecretPass!999');
    expect(res.stderr).not.toContain('tok_999');
    expect(res.stderr).toContain(REDACTED_MARKER);

    const pollutedRunner: SshCommandRunner = async () => ({
      exitCode: 0,
      stdout: '{"__proto__":{"polluted":true}}',
      stderr: '',
    });
    const pollutedTransport = new SshHestiaTransport(target, pollutedRunner);
    await expect(
      pollutedTransport.execute({
        targetId: target.id,
        command: getCommand('v-list-users')!,
        args: ['json'],
        redactedArgs: ['json'],
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
    ).rejects.toThrow(/Unsafe JSON|__proto__/i);
  });

  it('executes all 25 static 0-arg health checks and detects version', async () => {
    const executedCommands: string[] = [];
    const runner: SshCommandRunner = async (_file, args) => {
      const cmd = args[args.length - 1] ?? '';
      executedCommands.push(cmd);
      if (cmd.includes('hestia.conf') && !cmd.includes('---SERVICES---')) {
        return { exitCode: 0, stdout: "VERSION='1.10.10'\n", stderr: '' };
      }
      return { exitCode: 0, stdout: 'ok', stderr: '' };
    };

    const transport = new SshHestiaTransport(makeSshTarget(), runner);

    for (const checkId of STATIC_HEALTH_CHECK_IDS) {
      const result = await transport.runStaticHealthCheck({
        targetId: 'prod-ssh',
        checkId,
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      });
      expect(result.ok).toBe(true);
      expect(result.checkId).toBe(checkId);
    }

    expect(executedCommands).toHaveLength(25);
    expect(executedCommands[0]).toBe('sudo -n /usr/sbin/nginx -t');
    expect(executedCommands[1]).toBe('sudo -n /usr/sbin/apache2ctl -t');
    expect(executedCommands[2]).toBe('sudo -n /usr/bin/fail2ban-client ping');
    expect(executedCommands[3]).toBe('sudo -n /usr/bin/crowdsec -t');
    expect(executedCommands[4]).toBe('sudo -n /usr/sbin/sshd -t');
    expect(executedCommands[5]).toContain("grep -E '^VERSION=' /usr/local/hestia/conf/hestia.conf");
    expect(executedCommands[5]).toContain("sudo -n '/usr/local/hestia/bin'/v-list-sys-info json");
    expect(executedCommands[6]).toBe('ls -1 /usr/local/hestia/bin');
    expect(executedCommands[7]).toBe('apt-mark showhold');
    expect(executedCommands[8]).toContain('/var/log/hestia/hestia-tools-version-hold.state');
    expect(executedCommands[9]).toContain('TOOLKIT_REPO_PATH=');
    expect(executedCommands[9]).toContain('TOOLKIT_GIT_HEAD=');
    expect(executedCommands[9]).toContain('HAS_TOOLKIT_MANIFEST=');
    expect(executedCommands[9]).toContain('CRON_FILE_PRESENT=');
    expect(executedCommands[9]).toContain('INSTALLED_HOOKS=');
    expect(executedCommands[10]).toContain('---UPTIME---');
    expect(executedCommands[10]).toContain('---FAILED_UNITS---');
    expect(executedCommands[11]).toBe(
      '(sudo -n /usr/sbin/exim4 -bpc 2>/dev/null || sudo -n /usr/sbin/exim -bpc)',
    );
    expect(executedCommands[12]).toBe(
      '(sudo -n /usr/sbin/exim4 -bp 2>/dev/null || sudo -n /usr/sbin/exim -bp) | head -n 50',
    );
    expect(executedCommands[13]).toContain('/var/log/hestia/backup-verify.status');
    expect(executedCommands[14]).toContain('---SSHD---');
    expect(executedCommands[14]).toContain('sudo -n /usr/sbin/sshd -T');
    expect(executedCommands[14]).toContain('sudo -n /usr/sbin/sysctl -n net.ipv4.tcp_syncookies');
    expect(executedCommands[14]).not.toContain('sysctl net.ipv4.');
    expect(executedCommands[14]).toContain('sudo -n /usr/sbin/ip6tables -S INPUT');
    expect(executedCommands[14]).toContain('sudo -n /usr/sbin/nft list tables ip6');
    expect(executedCommands[14]).not.toContain('hestia_ipv6_guard');
    expect(executedCommands[14]).toContain('---APT_UPGRADES---');
    expect(executedCommands[15]).toContain('CROWDSEC_NOT_INSTALLED');
    expect(executedCommands[15]).toContain('sudo -n /usr/bin/cscli');
    expect(executedCommands[16]).toContain('sudo -n /usr/bin/fail2ban-client status');
    expect(executedCommands[17]).toContain('---SERVICES---');
    expect(executedCommands[18]).toContain('---TOP_IPS---');
    expect(executedCommands[18]).toContain('[ -r "$f" ] && /usr/bin/tail -n 2000 -- "$f"');
    expect(executedCommands[18]).not.toContain('sudo -n /usr/bin/tail');
    expect(executedCommands[19]).toContain('---INODES---');
    expect(executedCommands[19]).toContain('---VARLOG---');
    expect(executedCommands[19]).toContain('sudo -n /usr/bin/journalctl -k --since "24 hours ago" --no-pager');
    expect(executedCommands[20]).toContain('---SOCKETS---');
    expect(executedCommands[20]).toContain('sudo -n /usr/bin/ss -tulnp');
    expect(executedCommands[20]).toContain("/usr/bin/stat -c '%s %a %U:%G' /etc/ld.so.preload");
    expect(executedCommands[20]).not.toContain('sudo -n /usr/bin/stat -c \'%s %a');
    expect(executedCommands[20]).toContain('---PERSISTENCE_48H---');
    expect(executedCommands[20]).not.toContain('/environ');
    expect(executedCommands[20]).not.toContain('cat ');
    expect(executedCommands[21]).toContain('---PANICLOG_BYTES---');
    expect(executedCommands[21]).toContain('---HOST_IPS---');
    expect(executedCommands[21]).toContain('sudo -n /usr/bin/stat -c \'%s\' /var/log/exim4/paniclog');
    expect(executedCommands[21]).toContain('sudo -n /usr/sbin/exim4');
    expect(executedCommands[22]).toContain('---PING---');
    expect(executedCommands[22]).toContain('sudo -n /usr/bin/mariadb-admin ping');
    expect(executedCommands[22]).toContain('sudo -n /usr/bin/mariadb-admin status');
    expect(executedCommands[22]).toContain('sudo -n /usr/bin/mariadb-admin extended-status');
    expect(executedCommands[22]).toContain('sudo -n /usr/bin/mysqladmin');
    expect(executedCommands[22]).not.toContain('sudo -n mariadb -NBe');
    expect(executedCommands[22]).toContain('---CRASHES_24H---');
    expect(executedCommands[22]).toContain('sudo -n /usr/bin/journalctl -u mariadb');
    expect(executedCommands[23]).toContain('---RESOURCES---');
    expect(executedCommands[23]).toContain('sudo -n /usr/bin/ss -tuln');
    expect(executedCommands[23]).not.toContain('ss -tulnp');
    expect(executedCommands[23]).toContain('sudo -n /usr/sbin/sysctl -n net.ipv4.tcp_syncookies');
    expect(executedCommands[23]).not.toContain('sysctl net.ipv4.');
    expect(executedCommands[23]).not.toContain('hestia_ipv6_guard');
    expect(executedCommands[24]).toContain('---FAIL2BAN_COUNTS---');
    expect(executedCommands[24]).toContain('sudo -n /usr/bin/ss -tuln');
    expect(executedCommands[24]).not.toContain('ss -tulnp');
    expect(executedCommands[24]).toContain('sudo -n /usr/sbin/sysctl -n net.ipv4.tcp_syncookies');
    expect(executedCommands[24]).not.toContain('sysctl net.ipv4.');

    expect(await transport.detectVersion()).toBe('1.10.10');

    await expect(
      transport.runStaticHealthCheck({
        targetId: 'prod-ssh',
        checkId: 'invalid_check' as StaticHealthCheckId,
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
    ).rejects.toThrow(/Unknown static health check/);
  });

  it('reads allowlisted diagnostic logs with clamping, domain/phpVersion guards, sudo mode, and redaction', async () => {
    const executedCommands: string[] = [];
    const runner: SshCommandRunner = async (_file, args) => {
      executedCommands.push(args[args.length - 1] ?? '');
      return {
        exitCode: 0,
        stdout: 'line1 Authorization: Bearer secret_token_123\n',
        stderr: '',
      };
    };

    const sudoTransport = new SshHestiaTransport(makeSshTarget({ sshExecMode: 'sudo' }), runner);
    const directTransport = new SshHestiaTransport(makeSshTarget({ sshExecMode: 'direct' }), runner);

    const nginxRes = await sudoTransport.readDiagnosticLog({
      targetId: 'prod-ssh',
      logId: 'nginx-error',
      lines: 999,
      timeoutMs: 5_000,
      maxOutputBytes: 500_000,
    });
    expect(nginxRes.ok).toBe(true);
    expect(nginxRes.stdout).not.toContain('secret_token_123');
    expect(nginxRes.stdout).toContain(REDACTED_MARKER);
    expect(executedCommands[0]).toBe(
      "sudo -n /usr/bin/tail -n 500 -- '/var/log/nginx/error.log' | head -c 131072",
    );

    await directTransport.readDiagnosticLog({
      targetId: 'prod-ssh',
      logId: 'hestia-system',
      lines: 0,
      timeoutMs: 5_000,
      maxOutputBytes: 2048,
    });
    expect(executedCommands[1]).toBe(
      "tail -n 50 -- '/usr/local/hestia/log/system.log' | head -c 2048",
    );

    await sudoTransport.readDiagnosticLog({
      targetId: 'prod-ssh',
      logId: 'php-fpm',
      lines: 25,
      phpVersion: '8.4',
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    expect(executedCommands[2]).toBe(
      "sudo -n /usr/bin/tail -n 50 -- '/var/log/php8.4-fpm.log' | head -c 4096",
    );

    await sudoTransport.readDiagnosticLog({
      targetId: 'prod-ssh',
      logId: 'php-fpm',
      lines: 25,
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    expect(executedCommands[3]).toContain('/var/log/php*-fpm.log');

    await sudoTransport.readDiagnosticLog({
      targetId: 'prod-ssh',
      logId: 'domain-error',
      lines: 120,
      domain: 'example.com',
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    expect(executedCommands[4]).toBe(
      "(sudo -n /usr/bin/tail -n 200 -- '/var/log/nginx/domains/example.com.error.log' 2>/dev/null || sudo -n /usr/bin/tail -n 200 -- '/var/log/apache2/domains/example.com.error.log') | head -c 4096",
    );

    await expect(
      sudoTransport.readDiagnosticLog({
        targetId: 'prod-ssh',
        logId: 'php-fpm',
        lines: 20,
        phpVersion: '9.1',
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
    ).rejects.toThrow(/Invalid PHP-FPM version/);

    await expect(
      sudoTransport.readDiagnosticLog({
        targetId: 'prod-ssh',
        logId: 'domain-error',
        lines: 20,
        domain: '../../etc/passwd',
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
    ).rejects.toThrow(/Invalid domain/);

    await expect(
      sudoTransport.readDiagnosticLog({
        targetId: 'prod-ssh',
        logId: 'domain-error',
        lines: 20,
        domain: '*.example.com',
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
    ).rejects.toThrow(/Wildcard/);

    await expect(
      sudoTransport.executeToolkitCommand({
        targetId: 'prod-ssh',
        scriptName: 'v-fix-web-permissions',
        args: ['opsuser', 'example.com', '--dry'],
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
    ).resolves.toMatchObject({ ok: true });

    await expect(
      sudoTransport.executeToolkitCommand({
        targetId: 'prod-ssh',
        scriptName: 'v-clean-garbage',
        args: [],
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
    ).resolves.toMatchObject({ ok: true });

    await expect(
      sudoTransport.executeToolkitCommand({
        targetId: 'prod-ssh',
        scriptName: 'v-unknown-script',
        args: [],
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
    ).rejects.toThrow(/Disallowed toolkit script/);

    for (const scriptName of ['v-optimize-logrotate', 'v-patch-nginx-txt-nocache', 'v-github-mirror']) {
      await expect(
        sudoTransport.executeToolkitCommand({
          targetId: 'prod-ssh',
          scriptName,
          args: [],
          timeoutMs: 5_000,
          maxOutputBytes: 4096,
        }),
      ).resolves.toMatchObject({ ok: true });
    }
  });

  it('supports expanded diagnostic logs, fixed-string log search, fail2ban jail inspection, WP metadata audit, and MD5 redaction', async () => {
    const executedCommands: string[] = [];
    const runner: SshCommandRunner = async (_file, args) => {
      const cmd = args[args.length - 1] ?? '';
      executedCommands.push(cmd);
      if (cmd.includes('no-matches-pattern')) {
        return { exitCode: 1, stdout: '', stderr: '' };
      }
      return { exitCode: 0, stdout: 'matched line', stderr: '' };
    };

    const transport = new SshHestiaTransport(makeSshTarget({ sshExecMode: 'sudo' }), runner);
    expect(DIAGNOSTIC_LOG_IDS).toHaveLength(17);

    await transport.readDiagnosticLog({
      targetId: 'prod-ssh',
      logId: 'restic-daily',
      lines: 20,
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    expect(executedCommands[0]).toBe(
      "sudo -n /usr/bin/tail -n 50 -- '/var/log/hestia/restic-daily.log' | head -c 4096",
    );

    await transport.readDiagnosticLog({
      targetId: 'prod-ssh',
      logId: 'domain-access',
      lines: 20,
      domain: 'example.com',
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    expect(executedCommands[1]).toBe(
      "(sudo -n /usr/bin/tail -n 50 -- '/var/log/nginx/domains/example.com.log' 2>/dev/null || sudo -n /usr/bin/tail -n 50 -- '/var/log/apache2/domains/example.com.log' 2>/dev/null || true) | head -c 4096",
    );

    const noMatchRes = await transport.searchDiagnosticLog({
      targetId: 'prod-ssh',
      logId: 'hestia-error',
      query: 'no-matches-pattern',
      maxMatches: 200,
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    expect(noMatchRes.ok).toBe(true);
    expect(noMatchRes.stdout).toBe('');
    expect(executedCommands[2]).toBe(
      "(if [ -r '/usr/local/hestia/log/error.log' ]; then /usr/bin/grep -F -i -- 'no-matches-pattern' '/usr/local/hestia/log/error.log'; else sudo -n /usr/bin/tail -n 500 -- '/usr/local/hestia/log/error.log' | /usr/bin/grep -F -i -- 'no-matches-pattern'; fi) | /usr/bin/tail -n 100 | head -c 4096",
    );

    await expect(
      transport.searchDiagnosticLog({
        targetId: 'prod-ssh',
        logId: 'hestia-error',
        query: 'x',
        maxMatches: 10,
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
    ).rejects.toThrow(/Invalid search query/);

    await expect(
      transport.searchDiagnosticLog({
        targetId: 'prod-ssh',
        logId: 'hestia-error',
        query: 'foo\nbar',
        maxMatches: 10,
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
    ).rejects.toThrow(/Invalid search query/);

    await transport.inspectFail2banJail({
      targetId: 'prod-ssh',
      jail: 'wordpress-xmlrpc',
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    expect(executedCommands[3]).toBe("sudo -n /usr/bin/fail2ban-client status 'wordpress-xmlrpc'");

    await expect(
      transport.inspectFail2banJail({
        targetId: 'prod-ssh',
        jail: '-h',
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
    ).rejects.toThrow(/Invalid Fail2Ban jail/);

    await expect(
      transport.inspectFail2banJail({
        targetId: 'prod-ssh',
        jail: 'BadJail!',
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
    ).rejects.toThrow(/Invalid Fail2Ban jail/);

    await transport.auditWordPressDomain({
      targetId: 'prod-ssh',
      user: 'opsuser',
      domain: 'example.com',
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    const wpCmd = executedCommands[4] ?? '';
    expect(wpCmd).toContain('nginx.ssl.conf_xmlrpc');
    expect(wpCmd).toContain("stat -c '%a %U:%G'");
    expect(wpCmd).toContain('wp-config.php');
    expect(wpCmd).not.toContain('cat ');

    await expect(
      transport.auditWordPressDomain({
        targetId: 'prod-ssh',
        user: '../root',
        domain: 'example.com',
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
    ).rejects.toThrow(/Invalid user/);

    const redactedJson = redactText('{"info":{"MD5":"$1$Salt$HashValue","QUOTA":"100"}}');
    expect(redactedJson).not.toContain('$1$Salt$HashValue');
    expect(redactedJson).toContain(`"MD5":"${REDACTED_MARKER}"`);
    const redactedKv = redactText('MD5: $1$Salt$OtherHash\nSTATUS: active');
    expect(redactedKv).not.toContain('$1$Salt$OtherHash');
    expect(redactedKv).toContain(`MD5: ${REDACTED_MARKER}`);
  });

  it('supports probeVhostHttp (loopback-only, no redirects, no raw HTML leak) and checkMailDnsDeliverability (strict IPv4 + RBL classification)', async () => {
    const executedCommands: string[] = [];
    const runner: SshCommandRunner = async (_file, args) => {
      const cmd = args[args.length - 1] ?? '';
      executedCommands.push(cmd);
      if (cmd.includes('__VHOST_META__')) {
        return {
          exitCode: 0,
          stdout:
            '<html><body><b>Fatal error</b>: Uncaught exception in secret.php</body></html>\n__VHOST_META__500|0.125',
          stderr: '',
        };
      }
      return {
        exitCode: 0,
        stdout: [
          '---SPF---',
          '"v=spf1 mx -all"',
          '---DMARC---',
          '"v=DMARC1; p=quarantine"',
          '---DKIM---',
          '"v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"',
          '---MX---',
          '10 mail.example.com.',
          '---RBL:zen.spamhaus.org---',
          '127.255.255.254',
          '---RBL:bl.spamcop.net---',
          '127.0.0.2',
          '---RBL:b.barracudacentral.org---',
        ].join('\n'),
        stderr: '',
      };
    };

    const transport = new SshHestiaTransport(makeSshTarget(), runner);

    const vhostRes = await transport.probeVhostHttp({
      targetId: 'prod-ssh',
      domain: 'example.com',
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    expect(vhostRes.ok).toBe(true);
    expect(executedCommands[0]).toContain("--resolve 'example.com:443:127.0.0.1'");
    expect(executedCommands[0]).toContain('--max-time 5 --max-filesize 65536');
    expect(executedCommands[0]).not.toMatch(/\s-L\b/);
    expect(vhostRes.stdout).not.toContain('<html>');
    expect(vhostRes.stdout).not.toContain('secret.php');
    expect(vhostRes.parsedJson).toEqual({
      domain: 'example.com',
      httpCode: 500,
      timeTotalSec: 0.125,
      latencyMs: 125,
      hasFatalError: true,
      hasDbConnectionError: false,
      cmsErrorMarkers: ['Fatal error'],
    });

    await expect(
      transport.probeVhostHttp({
        targetId: 'prod-ssh',
        domain: '*.example.com',
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
    ).rejects.toThrow(/Wildcard/);

    await expect(
      transport.probeVhostHttp({
        targetId: 'prod-ssh',
        domain: 'example.com;id',
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
    ).rejects.toThrow(/Invalid domain/);

    const dnsRes = await transport.checkMailDnsDeliverability({
      targetId: 'prod-ssh',
      domain: 'example.com',
      ipv4: '192.0.2.45',
      timeoutMs: 5_000,
      maxOutputBytes: 8192,
    });
    expect(dnsRes.ok).toBe(true);
    expect(executedCommands[1]).toContain("dig +short +time=3 +tries=1 TXT 'example.com'");
    expect(executedCommands[1]).toContain("dig +short +time=3 +tries=1 A '45.2.0.192.zen.spamhaus.org'");
    expect(executedCommands[1]).toContain("dig +short +time=3 +tries=1 A '45.2.0.192.bl.spamcop.net'");
    expect(executedCommands[1]).toContain(
      "dig +short +time=3 +tries=1 A '45.2.0.192.b.barracudacentral.org'",
    );
    expect(dnsRes.parsedJson).toMatchObject({
      domain: 'example.com',
      ipv4: '192.0.2.45',
      rbl: [
        { zone: 'zen.spamhaus.org', status: 'rate_limited_skipped', answers: ['127.255.255.254'] },
        { zone: 'bl.spamcop.net', status: 'listed', answers: ['127.0.0.2'] },
        { zone: 'b.barracudacentral.org', status: 'clean', answers: [] },
      ],
    });

    for (const badIp of ['2001:db8::1', 'not-an-ip', '999.0.0.1', '192.0.2.1;id', '*.example.com']) {
      await expect(
        transport.checkMailDnsDeliverability({
          targetId: 'prod-ssh',
          ipv4: badIp,
          timeoutMs: 5_000,
          maxOutputBytes: 4096,
        }),
      ).rejects.toThrow(/Invalid IPv4/);
    }

    await expect(
      transport.checkMailDnsDeliverability({
        targetId: 'prod-ssh',
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
    ).rejects.toThrow(/At least one/);
  });

  it('caps output bytes and sets truncated via defaultSshCommandRunner with shell: false', async () => {
    const transport = createTransport(makeSshTarget());
    expect(transport).toBeInstanceOf(SshHestiaTransport);

    const res = await defaultSshCommandRunner(
      process.execPath,
      ['-e', 'process.stdout.write("X".repeat(4000))'],
      { timeoutMs: 5_000, maxOutputBytes: 128 },
    );

    expect(res.truncated).toBe(true);
    expect(Buffer.byteLength(res.stdout, 'utf8')).toBeLessThanOrEqual(128);
  });

  it('loads and clamps HESTIACP_SSH_MAX_CONCURRENT (1..16, default 4) and HESTIACP_SSH_READ_RETRIES (0..2, default 1)', () => {
    const defaults = loadEnvConfig({});
    expect(defaults.defaultPolicy.sshMaxConcurrent).toBe(4);
    expect(defaults.defaultPolicy.sshReadRetries).toBe(1);

    const clampedLow = loadEnvConfig({
      HESTIACP_SSH_HOST: 'panel.example.com',
      HESTIACP_SSH_USER: 'opsuser',
      HESTIACP_SSH_MAX_CONCURRENT: '0',
      HESTIACP_SSH_READ_RETRIES: '-3',
    });
    expect(clampedLow.defaultPolicy.sshMaxConcurrent).toBe(1);
    expect(clampedLow.defaultPolicy.sshReadRetries).toBe(0);
    expect((clampedLow.defaultTarget as SshTargetConfig).sshMaxConcurrent).toBe(1);
    expect((clampedLow.defaultTarget as SshTargetConfig).sshReadRetries).toBe(0);

    const clampedHigh = loadEnvConfig({
      HESTIACP_SSH_MAX_CONCURRENT: '99',
      HESTIACP_SSH_READ_RETRIES: '7',
    });
    expect(clampedHigh.defaultPolicy.sshMaxConcurrent).toBe(16);
    expect(clampedHigh.defaultPolicy.sshReadRetries).toBe(2);
  });

  it('enforces shared per-target semaphore cap across mixed SSH ops, fails closed on >64 queue overflow, and cleans up waiters on close()', async () => {
    let active = 0;
    let maxSeen = 0;
    const releaseQueue: Array<() => void> = [];

    const gatedRunner: SshCommandRunner = () => {
      active += 1;
      maxSeen = Math.max(maxSeen, active);
      return new Promise((resolve) => {
        releaseQueue.push(() => {
          active -= 1;
          resolve({ exitCode: 0, stdout: '{}', stderr: '' });
        });
      });
    };

    const transport = new SshHestiaTransport(
      makeSshTarget({ sshMaxConcurrent: 2 }),
      gatedRunner,
    );
    const readCmd = getCommand('v-list-users')!;

    // Launch 6 mixed operations concurrently across different SSH methods
    const mixedPromises = [
      transport.execute({
        targetId: 'prod-ssh',
        command: readCmd,
        args: ['json'],
        redactedArgs: ['json'],
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
      transport.runStaticHealthCheck({
        targetId: 'prod-ssh',
        checkId: 'nginx_test',
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
      transport.readDiagnosticLog({
        targetId: 'prod-ssh',
        logId: 'nginx-error',
        lines: 10,
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
      transport.probeVhostHttpBatch({
        targetId: 'prod-ssh',
        domains: ['example.com'],
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
      transport.probeFleetHostSummary({
        targetId: 'prod-ssh',
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
      transport.inspectFail2banJail({
        targetId: 'prod-ssh',
        jail: 'sshd',
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
    ];

    // Wait microtasks so 2 slots are active and 4 are queued
    await new Promise((r) => setTimeout(r, 10));
    expect(maxSeen).toBe(2);
    expect(releaseQueue).toHaveLength(2);

    while (releaseQueue.length > 0) {
      const fn = releaseQueue.shift()!;
      fn();
      await new Promise((r) => setTimeout(r, 5));
    }
    await Promise.all(mixedPromises);
    expect(maxSeen).toBe(2);

    // Queue overflow (>64) fails closed immediately and close() rejects queued waiters cleanly
    const overflowTransport = new SshHestiaTransport(
      makeSshTarget({ sshMaxConcurrent: 1 }),
      gatedRunner,
    );
    const pending: Array<Promise<unknown>> = [];
    // 1 active + 64 queued = 65 accepted
    for (let i = 0; i < 65; i += 1) {
      pending.push(
        overflowTransport
          .execute({
            targetId: 'prod-ssh',
            command: readCmd,
            args: ['json'],
            redactedArgs: ['json'],
            timeoutMs: 5_000,
            maxOutputBytes: 4096,
          })
          .catch((e) => e),
      );
    }
    await new Promise((r) => setTimeout(r, 10));

    // 66th waiter exceeds queue cap of 64 -> fails closed immediately
    await expect(
      overflowTransport.execute({
        targetId: 'prod-ssh',
        command: readCmd,
        args: ['json'],
        redactedArgs: ['json'],
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
    ).rejects.toThrow(/queue limit \(64\) exceeded/);

    // close() rejects all 64 queued waiters cleanly
    await overflowTransport.close();
    while (releaseQueue.length > 0) {
      releaseQueue.shift()!();
    }
    const settled = await Promise.all(pending);
    const rejectedQueued = settled.filter(
      (item): item is Error => item instanceof Error && /closed while waiting/i.test(item.message),
    );
    expect(rejectedQueued).toHaveLength(64);
  });

  it('retries strictly read-only SSH calls on exit 255 and never retries mutations, toolkit, overlay, exit 1, SIGTERM, or MAXBUFFER', async () => {
    // 1. Read-only exit 255 retries once and succeeds
    let readAttempts = 0;
    const retryTransport = new SshHestiaTransport(
      makeSshTarget({ sshReadRetries: 1 }),
      async () => {
        readAttempts += 1;
        if (readAttempts === 1) {
          return { exitCode: 255, stdout: '', stderr: 'Connection reset by peer' };
        }
        return { exitCode: 0, stdout: '{"admin":{}}', stderr: '' };
      },
    );
    const readCmd = getCommand('v-list-users')!;
    const okRes = await retryTransport.execute({
      targetId: 'prod-ssh',
      command: readCmd,
      args: ['json'],
      redactedArgs: ['json'],
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    expect(okRes.ok).toBe(true);
    expect(readAttempts).toBe(2);

    // 2. Write command on exit 255 -> ZERO retries
    let writeAttempts = 0;
    const writeTransport = new SshHestiaTransport(
      makeSshTarget({ sshReadRetries: 2 }),
      async () => {
        writeAttempts += 1;
        return { exitCode: 255, stdout: '', stderr: 'Connection closed' };
      },
    );
    const writeCmd = getCommand('v-add-user')!;
    const writeRes = await writeTransport.execute({
      targetId: 'prod-ssh',
      command: writeCmd,
      args: ['opsuser', 'Pass123!', 'ops@example.com'],
      redactedArgs: ['opsuser', REDACTED_MARKER, 'ops@example.com'],
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    expect(writeRes.exitCode).toBe(255);
    expect(writeAttempts).toBe(1);

    // 3. Toolkit & Overlay on exit 255 -> ZERO retries
    let toolkitAttempts = 0;
    const tkTransport = new SshHestiaTransport(
      makeSshTarget({ sshReadRetries: 2 }),
      async () => {
        toolkitAttempts += 1;
        return { exitCode: 255, stdout: '', stderr: 'Connection closed' };
      },
    );
    await tkTransport.executeToolkitCommand({
      targetId: 'prod-ssh',
      scriptName: 'v-system-report',
      args: [],
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    expect(toolkitAttempts).toBe(1);

    let overlayAttempts = 0;
    const ovTransport = new SshHestiaTransport(
      makeSshTarget({ sshReadRetries: 2 }),
      async () => {
        overlayAttempts += 1;
        return { exitCode: 255, stdout: '', stderr: 'Connection closed' };
      },
    );
    await ovTransport.executeOverlayCommand({
      targetId: 'prod-ssh',
      name: 'custom-check',
      binaryPath: '/usr/local/bin/custom-check',
      args: [],
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    expect(overlayAttempts).toBe(1);

    // 4. Read-only exit 1 -> ZERO retries
    let exit1Attempts = 0;
    const exit1Transport = new SshHestiaTransport(
      makeSshTarget({ sshReadRetries: 2 }),
      async () => {
        exit1Attempts += 1;
        return { exitCode: 1, stdout: '', stderr: 'general error' };
      },
    );
    const exit1Res = await exit1Transport.execute({
      targetId: 'prod-ssh',
      command: readCmd,
      args: ['json'],
      redactedArgs: ['json'],
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    expect(exit1Res.exitCode).toBe(1);
    expect(exit1Attempts).toBe(1);

    // 5. Read-only SIGTERM timeout throw -> ZERO retries
    let timeoutAttempts = 0;
    const timeoutTransport = new SshHestiaTransport(
      makeSshTarget({ sshReadRetries: 2 }),
      async () => {
        timeoutAttempts += 1;
        throw new Error('SSH command timed out after 5000ms.');
      },
    );
    await expect(
      timeoutTransport.execute({
        targetId: 'prod-ssh',
        command: readCmd,
        args: ['json'],
        redactedArgs: ['json'],
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
    ).rejects.toThrow(/timed out/);
    expect(timeoutAttempts).toBe(1);

    // 6. Read-only truncated MAXBUFFER -> ZERO retries even if exitCode were 255
    let maxBufAttempts = 0;
    const maxBufTransport = new SshHestiaTransport(
      makeSshTarget({ sshReadRetries: 2 }),
      async () => {
        maxBufAttempts += 1;
        return { exitCode: 255, stdout: 'partial', stderr: '', truncated: true };
      },
    );
    const maxBufRes = await maxBufTransport.execute({
      targetId: 'prod-ssh',
      command: readCmd,
      args: ['json'],
      redactedArgs: ['json'],
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    expect(maxBufRes.truncated).toBe(true);
    expect(maxBufAttempts).toBe(1);
  });

  it('supports probeVhostHttpBatch with random per-call nonce isolation and probeFleetHostSummary', async () => {
    const commands: string[] = [];
    const runner: SshCommandRunner = async (_file, args) => {
      const cmd = args[args.length - 1] ?? '';
      commands.push(cmd);
      const batchMatch = cmd.match(/__VHOST_BATCH_([0-9a-f]+)_START_0__/);
      if (batchMatch?.[1]) {
        const nonce = batchMatch[1];
        return {
          exitCode: 0,
          stdout: [
            `__VHOST_BATCH_${nonce}_START_0__`,
            '<html>---DOMAIN--- __VHOST_META__500|9.999 Fatal error spoofed</html>',
            `__VHOST_BATCH_${nonce}_META_0__200|0.045`,
            `__VHOST_BATCH_${nonce}_END_0__0__`,
            `__VHOST_BATCH_${nonce}_START_1__`,
            '<html>Error establishing a database connection</html>',
            `__VHOST_BATCH_${nonce}_META_1__500|0.210`,
            `__VHOST_BATCH_${nonce}_END_1__0__`,
          ].join('\n'),
          stderr: '',
        };
      }
      const fleetMatch = cmd.match(/__FLEET_VER_([0-9a-f]+)__/);
      if (fleetMatch?.[1]) {
        const nonce = fleetMatch[1];
        return {
          exitCode: 0,
          stdout: [
            `__FLEET_VER_${nonce}__`,
            "VERSION='1.10.10'",
            `__FLEET_SVC_${nonce}__`,
            '{"nginx":{"STATE":"running"},"exim4":{"STATE":"stopped"}}',
            `__FLEET_BAN_${nonce}__`,
            '{"203.0.113.10":{"CHAIN":"SSH"}}',
            `__FLEET_END_${nonce}__`,
          ].join('\n'),
          stderr: '',
        };
      }
      return { exitCode: 0, stdout: '', stderr: '' };
    };

    const transport = new SshHestiaTransport(makeSshTarget(), runner);
    const batchRes = await transport.probeVhostHttpBatch({
      targetId: 'prod-ssh',
      domains: ['ok.example.com', 'db-down.example.com'],
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    expect(batchRes.ok).toBe(true);
    expect(commands[0]).toContain('--max-time 3 --connect-timeout 2 --max-filesize 65536');
    expect(commands[0]).not.toMatch(/\s-L\b/);
    const parsedBatch = batchRes.parsedJson as {
      results: Array<{
        domain: string;
        httpCode: number;
        latencyMs: number;
        hasFatalError: boolean;
        hasDbConnectionError: boolean;
      }>;
    };
    expect(parsedBatch.results).toHaveLength(2);
    expect(parsedBatch.results[0]).toMatchObject({
      domain: 'ok.example.com',
      httpCode: 200,
      latencyMs: 45,
      hasFatalError: true,
    });
    expect(parsedBatch.results[1]).toMatchObject({
      domain: 'db-down.example.com',
      httpCode: 500,
      latencyMs: 210,
      hasDbConnectionError: true,
    });

    const fleetRes = await transport.probeFleetHostSummary({
      targetId: 'prod-ssh',
      timeoutMs: 5_000,
      maxOutputBytes: 8192,
    });
    expect(fleetRes.ok).toBe(true);
    expect(fleetRes.parsedJson).toMatchObject({
      detectedVersion: '1.10.10',
      servicesOk: true,
      bansOk: true,
      activeBansCount: 1,
    });
  });

  it('preserves exported SSH transport helpers and direct-mode mariadb/journalctl behavior', async () => {
    expect(isValidCanonicalIpv4('203.0.113.5')).toBe(true);
    expect(isValidCanonicalIpv4('0127.0.0.1')).toBe(false);
    expect(
      buildRemoteHestiaCommand({
        commandName: 'v-list-users',
        args: ['json'],
        execMode: 'sudo',
      }),
    ).toBe("sudo -n /usr/local/hestia/bin/v-list-users 'json'");

    const executedCommands: string[] = [];
    const directTransport = new SshHestiaTransport(
      makeSshTarget({ sshExecMode: 'direct' }),
      async (_file, args) => {
        executedCommands.push(args[args.length - 1] ?? '');
        return { exitCode: 0, stdout: '', stderr: '' };
      },
    );

    await directTransport.runStaticHealthCheck({
      targetId: 'prod-ssh',
      checkId: 'mariadb_health',
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    expect(executedCommands[0]).toContain('SHOW GLOBAL STATUS');
    expect(executedCommands[0]).toContain("Variable_name='max_connections'");
    expect(executedCommands[0]).not.toContain('sudo -n');

    await directTransport.runStaticHealthCheck({
      targetId: 'prod-ssh',
      checkId: 'deep_host_diagnostics',
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    expect(executedCommands[1]).toContain('journalctl -k --since "24 hours ago" --no-pager');
    expect(executedCommands[1]).not.toContain('sudo -n');
  });

  it('validates resolveIp and brackets IPv6 addresses in probeVhostHttp and probeVhostHttpBatch', async () => {
    const commands: string[] = [];
    const runner: SshCommandRunner = async (_file, args) => {
      const cmd = args[args.length - 1] ?? '';
      commands.push(cmd);
      const batchMatch = cmd.match(/__VHOST_BATCH_([0-9a-f]+)_START_0__/);
      if (batchMatch?.[1]) {
        const nonce = batchMatch[1];
        return {
          exitCode: 0,
          stdout: [
            `__VHOST_BATCH_${nonce}_START_0__`,
            'ok',
            `__VHOST_BATCH_${nonce}_META_0__200|0.010`,
            `__VHOST_BATCH_${nonce}_END_0__0__`,
            `__VHOST_BATCH_${nonce}_START_1__`,
            'ok',
            `__VHOST_BATCH_${nonce}_META_1__200|0.015`,
            `__VHOST_BATCH_${nonce}_END_1__0__`,
            `__VHOST_BATCH_${nonce}_START_2__`,
            'ok',
            `__VHOST_BATCH_${nonce}_META_2__200|0.020`,
            `__VHOST_BATCH_${nonce}_END_2__0__`,
          ].join('\n'),
          stderr: '',
        };
      }
      return {
        exitCode: 0,
        stdout: 'ok\n__VHOST_META__200|0.025',
        stderr: '',
      };
    };

    const transport = new SshHestiaTransport(makeSshTarget(), runner);

    await transport.probeVhostHttp({
      targetId: 'prod-ssh',
      domain: 'v4.example.com',
      resolveIp: '203.0.113.10',
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    expect(commands[0]).toContain("--resolve 'v4.example.com:443:203.0.113.10'");

    await transport.probeVhostHttp({
      targetId: 'prod-ssh',
      domain: 'v6.example.com',
      resolveIp: '2001:db8::1',
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    expect(commands[1]).toContain("--resolve 'v6.example.com:443:[2001:db8::1]'");

    await transport.probeVhostHttpBatch({
      targetId: 'prod-ssh',
      domains: ['a.example.com', 'b.example.com', 'c.example.com'],
      resolveIps: {
        'a.example.com': '198.51.100.20',
        'b.example.com': '2001:db8::2',
      },
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    expect(commands[2]).toContain("--resolve 'a.example.com:443:198.51.100.20'");
    expect(commands[2]).toContain("--resolve 'b.example.com:443:[2001:db8::2]'");
    expect(commands[2]).toContain("--resolve 'c.example.com:443:127.0.0.1'");

    for (const badIp of ['0127.0.0.1', 'fe80::1%eth0', 'evil.example', '127.0.0.1;id', '']) {
      await expect(
        transport.probeVhostHttp({
          targetId: 'prod-ssh',
          domain: 'example.com',
          resolveIp: badIp,
          timeoutMs: 5_000,
          maxOutputBytes: 4096,
        }),
      ).rejects.toThrow(/Invalid resolveIp/);

      await expect(
        transport.probeVhostHttpBatch({
          targetId: 'prod-ssh',
          domains: ['example.com'],
          resolveIps: { 'example.com': badIp },
          timeoutMs: 5_000,
          maxOutputBytes: 4096,
        }),
      ).rejects.toThrow(/Invalid resolveIp/);
    }
  });

  it('supports optional POSIX SSH ControlMaster multiplexing and acts as a clean no-op on win32', async () => {
    const target = makeSshTarget({ sshControlMaster: true });
    const { dir, socketPath } = deriveControlMasterPaths(target, tmpdir());
    expect(socketPath.length).toBeLessThanOrEqual(64);
    expect(socketPath.length).toBeLessThan(104);
    expect(dir.startsWith(tmpdir())).toBe(true);

    const originalDescriptor = Object.getOwnPropertyDescriptor(process, 'platform');

    try {
      // 1. win32 must be a complete no-op
      Object.defineProperty(process, 'platform', { value: 'win32', configurable: true });
      const winCalls: Array<readonly string[]> = [];
      const winArgv = buildSshArgv(target, 'echo hi', 5_000);
      expect(winArgv.join(' ')).not.toContain('ControlMaster');
      expect(winArgv.join(' ')).not.toContain('ControlPath');

      const winTransport = new SshHestiaTransport(target, async (_file, args) => {
        winCalls.push(args);
        return { exitCode: 0, stdout: 'OK', stderr: '' };
      });
      await winTransport.runStaticHealthCheck({
        targetId: target.id,
        checkId: 'hestia_bin_list',
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      });
      await winTransport.close();
      expect(winCalls).toHaveLength(1);

      // 2. POSIX ('linux') creates 0700 dir, injects ControlMaster options, and sends best-effort -O exit on close()
      Object.defineProperty(process, 'platform', { value: 'linux', configurable: true });
      const posixArgv = buildSshArgv(target, 'echo hi', 5_000);
      expect(posixArgv).toContain('ControlMaster=auto');
      expect(posixArgv).toContain('ControlPersist=60');
      expect(posixArgv).toContain(`ControlPath=${socketPath}`);

      const posixCalls: Array<readonly string[]> = [];
      const posixTransport = new SshHestiaTransport(target, async (_file, args) => {
        posixCalls.push(args);
        if (args.includes('-O') && args.includes('exit')) {
          throw new Error('socket already gone');
        }
        return { exitCode: 0, stdout: 'OK', stderr: '' };
      });
      expect(existsSync(dir)).toBe(true);
      expect(lstatSync(dir).isDirectory()).toBe(true);

      await posixTransport.runStaticHealthCheck({
        targetId: target.id,
        checkId: 'hestia_bin_list',
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      });
      await posixTransport.close();
      expect(posixCalls).toHaveLength(2);
      expect(posixCalls[0]).toContain('ControlMaster=auto');
      expect(posixCalls[0]).toContain('ControlPersist=60');
      expect(posixCalls[0]).toContain(`ControlPath=${socketPath}`);
      expect(posixCalls[1]).toContain('-O');
      expect(posixCalls[1]).toContain('exit');
      expect(posixCalls[1]).toContain(`ControlPath=${socketPath}`);
    } finally {
      if (originalDescriptor) {
        Object.defineProperty(process, 'platform', originalDescriptor);
      }
    }

    const envCfg = loadEnvConfig({
      HESTIACP_SSH_HOST: 'panel.example.com',
      HESTIACP_SSH_USER: 'opsuser',
      HESTIACP_SSH_CONTROL_MASTER: 'true',
    });
    expect((envCfg.defaultTarget as SshTargetConfig).sshControlMaster).toBe(true);
  });

  it('retries executeHostRead on exit 255 but NEVER retries executeHostMutation', async () => {
    let readAttempts = 0;
    let mutationAttempts = 0;
    const runner: SshCommandRunner = async (_file, argv) => {
      const cmd = argv[argv.length - 1] ?? '';
      if (cmd.includes('systemctl restart')) {
        mutationAttempts += 1;
        return { exitCode: 255, stdout: '', stderr: 'Connection reset by peer' };
      }
      if (cmd.includes('systemctl show')) {
        readAttempts += 1;
        if (readAttempts === 1) {
          return { exitCode: 255, stdout: '', stderr: 'Connection reset by peer' };
        }
        return { exitCode: 0, stdout: 'Id=nginx.service\nActiveState=active\n', stderr: '' };
      }
      return { exitCode: 0, stdout: '', stderr: '' };
    };

    const transport = new SshHestiaTransport(makeSshTarget(), runner);

    const readRes = await transport.executeHostRead({
      kind: 'systemd_inspect',
      targetId: 'prod-ssh',
      view: 'unit_status',
      unit: 'nginx',
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    expect(readRes.ok).toBe(true);
    expect(readAttempts).toBe(2);

    const mutRes = await transport.executeHostMutation({
      kind: 'service_control',
      targetId: 'prod-ssh',
      unit: 'nginx',
      action: 'restart',
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    expect(mutRes.ok).toBe(false);
    expect(mutRes.exitCode).toBe(255);
    expect(mutationAttempts).toBe(1);
  });

  it('enforces defense-in-depth validation on direct executeHostRead and executeHostMutation calls', async () => {
    const runner: SshCommandRunner = async () => ({ exitCode: 0, stdout: 'OK', stderr: '' });
    const transport = new SshHestiaTransport(makeSshTarget(), runner);

    await expect(
      transport.executeHostRead({
        kind: 'resources_inspect',
        targetId: 'prod-ssh',
        view: 'disk_hotspots',
        duRoot: '/etc' as never,
        duDepth: 2,
        limit: 10,
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
    ).rejects.toThrow(/Disallowed duRoot/);

    await expect(
      transport.executeHostMutation({
        kind: 'service_control',
        targetId: 'prod-ssh',
        unit: 'ssh' as never,
        action: 'restart',
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
    ).rejects.toThrow(/excluded/);

    await expect(
      transport.executeHostMutation({
        kind: 'service_control',
        targetId: 'prod-ssh',
        unit: 'hestia',
        action: 'stop',
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
    ).rejects.toThrow(/forbidden/);

    await expect(
      transport.executeHostMutation({
        kind: 'ids_ban_control',
        targetId: 'prod-ssh',
        provider: 'crowdsec',
        action: 'ban',
        ip: '198.51.100.0/24',
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
    ).rejects.toThrow(/Invalid IP address/);

    const journalBucketRes = await transport.executeHostRead({
      kind: 'journal_read',
      targetId: 'prod-ssh',
      scope: 'nginx',
      since: '1h',
      lines: 75,
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    expect(journalBucketRes.ok).toBe(true);
  });

  it('buckets journal_read line arguments to 50, 100, and 200', async () => {
    const cmds: string[] = [];
    const transport = new SshHestiaTransport(makeSshTarget(), async (_f, argv) => {
      cmds.push(argv[argv.length - 1] ?? '');
      return { exitCode: 0, stdout: '', stderr: '' };
    });

    for (const [requested, expected] of [
      [1, 50],
      [50, 50],
      [51, 100],
      [120, 200],
      [999, 200],
    ] as const) {
      await transport.executeHostRead({
        kind: 'journal_read',
        targetId: 'prod-ssh',
        scope: 'nginx',
        since: '1h',
        lines: requested,
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      });
      expect(cmds[cmds.length - 1]).toContain(`-n ${expected} --since`);
    }
  });

  it('uses sudo v-list-sys-info fallback for hestia_conf_version and detectVersion in sudo mode', async () => {
    const direct = buildStaticHealthCheckCommand(
      'hestia_conf_version',
      'direct',
      undefined,
      '/usr/local/hestia/bin',
    );
    expect(direct.command).not.toContain('v-list-sys-info');

    const sudo = buildStaticHealthCheckCommand(
      'hestia_conf_version',
      'sudo',
      undefined,
      '/usr/local/hestia/bin',
    );
    expect(sudo.command).toContain("sudo -n '/usr/local/hestia/bin'/v-list-sys-info json");
    expect(sudo.command).not.toMatch(/\|\|\s*true\)$/);

    const scorecard = buildStaticHealthCheckCommand(
      'host_scorecard_probe',
      'sudo',
      undefined,
      '/opt/hestia/bin',
    );
    expect(scorecard.command).toContain("sudo -n '/opt/hestia/bin'/v-list-sys-services json");
    expect(scorecard.command).not.toContain('/usr/local/hestia/bin/v-list-sys-services');

    const opsSnap = buildStaticHealthCheckCommand(
      'ops_snapshot_probe',
      'sudo',
      undefined,
      '/opt/hestia/bin',
    );
    expect(opsSnap.command).toContain("sudo -n '/opt/hestia/bin'/v-list-users plain");

    const seenCommands: string[] = [];
    const transport = new SshHestiaTransport(
      makeSshTarget({ sshExecMode: 'sudo' }),
      async (_f, argv) => {
        seenCommands.push(argv[argv.length - 1] ?? '');
        return { exitCode: 0, stdout: 'VERSION=1.10.10\n', stderr: '' };
      },
    );
    const ver = await transport.detectVersion();
    expect(ver).toBe('1.10.10');
    expect(seenCommands[0]).toContain("sudo -n '/usr/local/hestia/bin'/v-list-sys-info json");

    const holdSudo = buildStaticHealthCheckCommand('toolkit_version_hold', 'sudo');
    expect(holdSudo.command).toBe(
      'sudo -n /usr/bin/head -c 4096 -- /var/log/hestia/hestia-tools-version-hold.state 2>/dev/null || true',
    );
    const bkpVerifySudo = buildStaticHealthCheckCommand('toolkit_backup_verify_status', 'sudo');
    expect(bkpVerifySudo.command).toBe(
      'sudo -n /usr/bin/head -c 8192 -- /var/log/hestia/backup-verify.status 2>/dev/null || true',
    );
  });
});
