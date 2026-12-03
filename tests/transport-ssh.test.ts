import { describe, expect, it } from 'vitest';
import { getCommand } from '../src/catalog/query.js';
import type { SshTargetConfig } from '../src/config/env.js';
import { REDACTED_MARKER } from '../src/security/redact.js';
import { STATIC_HEALTH_CHECK_IDS, type StaticHealthCheckId, type TargetPolicy } from '../src/security/types.js';
import { createTransport } from '../src/transport/factory.js';
import {
  defaultSshCommandRunner,
  SshHestiaTransport,
  type SshCommandRunner,
} from '../src/transport/ssh-transport.js';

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

  it('executes all 8 static 0-arg health checks and detects version', async () => {
    const executedCommands: string[] = [];
    const runner: SshCommandRunner = async (_file, args) => {
      const cmd = args[args.length - 1] ?? '';
      executedCommands.push(cmd);
      if (cmd.includes('hestia.conf')) {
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

    expect(executedCommands).toHaveLength(9);
    expect(executedCommands[0]).toBe('sudo -n nginx -t');
    expect(executedCommands[5]).toBe("grep -E '^VERSION=' /usr/local/hestia/conf/hestia.conf");
    expect(executedCommands[6]).toBe('ls -1 /usr/local/hestia/bin');
    expect(executedCommands[7]).toBe('apt-mark showhold');
    expect(executedCommands[8]).toContain('/var/log/hestia/hestia-tools-version-hold.state');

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
});
