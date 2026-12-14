import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { afterEach, describe, expect, it } from 'vitest';
import type { SshTargetConfig } from '../src/config/env.js';
import { loadOverlayDir } from '../src/config/overlay.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import { createHestiaMcpServer } from '../src/server.js';
import type { SshCommandRunner } from '../src/transport/ssh-transport.js';
import { SshHestiaTransport } from '../src/transport/ssh-transport.js';

function makeSshTarget(allowDestructive = false): SshTargetConfig {
  return {
    id: 'default',
    transport: 'ssh',
    host: 'panel.example.test',
    port: 22,
    user: 'hestia-mcp',
    sshExecMode: 'sudo',
    strictHostKeyChecking: 'yes',
    binDir: '/usr/local/hestia/bin',
    expectedVersion: '1.10.10',
    policy: {
      allowWrite: false,
      allowDestructive,
      allowSystem: false,
      allowNonInteractiveConfirm: true,
      allowUnverifiedVersion: false,
      allowInsecureHttp: false,
      timeoutMs: 30_000,
      longRunningTimeoutMs: 300_000,
      maxOutputBytes: 1_048_576,
    },
  };
}

describe('HESTIACP_OVERLAY_DIR custom admin overlay', () => {
  const dirs: string[] = [];
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      if (fn) await fn();
    }
    while (dirs.length > 0) {
      const dir = dirs.pop();
      if (dir) rmSync(dir, { recursive: true, force: true });
    }
  });

  function makeTempOverlay(): string {
    const dir = mkdtempSync(path.join(tmpdir(), 'hestia-overlay-'));
    dirs.push(dir);
    return dir;
  }

  it('loads commands.json, status-files.json, and knowledge/*.md and runs them safely over SSH', async () => {
    const dir = makeTempOverlay();
    writeFileSync(
      path.join(dir, 'commands.json'),
      JSON.stringify([
        {
          name: 'custom-health-check',
          binaryPath: '/opt/custom-scripts/check-health.sh',
          fixedArgs: ['--json'],
          risk: 'read',
          description: 'Run site custom health check',
        },
        {
          name: 'custom-purge-cache',
          binaryPath: '/opt/custom-scripts/purge-cache.sh',
          risk: 'destructive',
          description: 'Purge local cache directory',
        },
      ]),
      'utf8',
    );
    writeFileSync(
      path.join(dir, 'status-files.json'),
      JSON.stringify([
        {
          name: 'backup-verify-status',
          path: '/var/log/hestia/backup-verify.status',
          description: 'Backup verification status file',
          maxBytes: 4096,
        },
      ]),
      'utf8',
    );
    mkdirSync(path.join(dir, 'knowledge'));
    writeFileSync(
      path.join(dir, 'knowledge', 'custom-runbook.md'),
      '# Custom Host Runbook\n\nCustom maintenance notes.\n',
      'utf8',
    );
    if (process.platform !== 'win32') {
      chmodSync(dir, 0o700);
      chmodSync(path.join(dir, 'commands.json'), 0o600);
      chmodSync(path.join(dir, 'status-files.json'), 0o600);
      chmodSync(path.join(dir, 'knowledge'), 0o700);
      chmodSync(path.join(dir, 'knowledge', 'custom-runbook.md'), 0o600);
    }

    const overlay = loadOverlayDir(dir);
    expect(overlay.commands).toHaveLength(2);
    expect(overlay.statusFiles).toHaveLength(1);
    expect(overlay.guides).toHaveLength(1);
    expect(overlay.guides[0]?.topic).toBe('overlay-custom-runbook');

    const executed: string[] = [];
    const runner: SshCommandRunner = async (_file, argv) => {
      const remote = argv[argv.length - 1] ?? '';
      executed.push(remote);
      if (remote.includes('hestia.conf')) {
        return { exitCode: 0, stdout: "VERSION='1.10.10'\n", stderr: '' };
      }
      if (remote.includes('check-health.sh')) {
        return { exitCode: 0, stdout: 'HEALTH_OK\n', stderr: '' };
      }
      if (remote.includes('head -c 4096')) {
        return { exitCode: 0, stdout: 'status=OK\n', stderr: '' };
      }
      return { exitCode: 0, stdout: 'ok', stderr: '' };
    };

    const target = makeSshTarget(false);
    const registry = new TargetRegistry(target.policy, [target], { overlay });
    const server = createHestiaMcpServer({
      registry,
      transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
    });
    const client = new Client({ name: 'overlay-test', version: '0.3.0' });
    const [cTx, sTx] = InMemoryTransport.createLinkedPair();
    await server.connect(sTx);
    await client.connect(cTx);
    cleanups.push(async () => {
      await client.close();
      await server.close();
    });

    const list = await client.listTools();
    const names = list.tools.map((t) => t.name);
    expect(names).toContain('hestia_list_overlay_commands');
    expect(names).toContain('hestia_run_overlay_command');
    expect(names).toContain('hestia_read_overlay_status');

    const readCmd = await client.callTool({
      name: 'hestia_run_overlay_command',
      arguments: { name: 'custom-health-check' },
    });
    expect(readCmd.isError).not.toBe(true);
    expect(executed.some((c) => c === "sudo -n /opt/custom-scripts/check-health.sh '--json'")).toBe(
      true,
    );

    const deniedDestructive = await client.callTool({
      name: 'hestia_run_overlay_command',
      arguments: { name: 'custom-purge-cache' },
    });
    expect(deniedDestructive.isError).toBe(true);
    expect((deniedDestructive.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'RISK_NOT_ALLOWED',
    );

    const statusRead = await client.callTool({
      name: 'hestia_read_overlay_status',
      arguments: { name: 'backup-verify-status' },
    });
    expect(statusRead.isError).not.toBe(true);
    expect(
      executed.some((c) => c === "sudo -n head -c 4096 -- '/var/log/hestia/backup-verify.status'"),
    ).toBe(true);
  });

  it('rejects path traversal, invalid overlay paths, and escaping symlinks', () => {
    const dir = makeTempOverlay();
    writeFileSync(
      path.join(dir, 'commands.json'),
      JSON.stringify([
        {
          name: 'bad-cmd',
          binaryPath: '/opt/../bin/sh',
          risk: 'read',
          description: 'Invalid path',
        },
      ]),
      'utf8',
    );
    expect(() => loadOverlayDir(dir)).toThrow();

    const outsideDir = makeTempOverlay();
    const outsideFile = path.join(outsideDir, 'secret.md');
    writeFileSync(outsideFile, '# Secret\n', 'utf8');

    const cleanDir = makeTempOverlay();
    mkdirSync(path.join(cleanDir, 'knowledge'));
    if (process.platform !== 'win32') {
      chmodSync(outsideDir, 0o700);
      chmodSync(outsideFile, 0o600);
      chmodSync(cleanDir, 0o700);
      chmodSync(path.join(cleanDir, 'knowledge'), 0o700);
    }
    try {
      symlinkSync(outsideFile, path.join(cleanDir, 'knowledge', 'escape.md'));
      expect(() => loadOverlayDir(cleanDir)).toThrow(/non-symlink|escapes/i);
    } catch {
      // Symlink creation may require elevated privileges on some Windows setups.
    }
  });

  it('rejects sudoers/shell metacharacters in fixedArgs and versioned interpreters or wrappers', () => {
    const dir = makeTempOverlay();
    for (const badArg of ['x,ALL', 'arg?1', 'arg[0]', '!bang', '(sub)', '#hash', 'a b', '']) {
      writeFileSync(
        path.join(dir, 'commands.json'),
        JSON.stringify([
          {
            name: 'bad-arg-cmd',
            binaryPath: '/opt/custom-scripts/run.sh',
            fixedArgs: [badArg],
            risk: 'read',
            description: 'Bad arg test',
          },
        ]),
        'utf8',
      );
      expect(() => loadOverlayDir(dir, { skipPosixPermissionCheck: true })).toThrow();
    }

    for (const badBin of [
      '/usr/bin/python3.12',
      '/usr/bin/php8.3',
      '/usr/bin/perl5.38',
      '/usr/bin/ruby3.2',
      '/usr/bin/timeout',
      '/usr/bin/nice',
      '/usr/bin/nohup',
      '/usr/bin/systemctl',
      '/usr/bin/ssh',
    ]) {
      writeFileSync(
        path.join(dir, 'commands.json'),
        JSON.stringify([
          {
            name: 'bad-bin-cmd',
            binaryPath: badBin,
            fixedArgs: ['--version'],
            risk: 'read',
            description: 'Forbidden binary test',
          },
        ]),
        'utf8',
      );
      expect(() => loadOverlayDir(dir, { skipPosixPermissionCheck: true })).toThrow(
        /disallowed or reserved binary/i,
      );
    }
  });

  it('denies hestia_read_overlay_status with SCOPE_DENIED when user or domain scope is active', async () => {
    const dir = makeTempOverlay();
    writeFileSync(
      path.join(dir, 'status-files.json'),
      JSON.stringify([
        {
          name: 'backup-verify-status',
          path: '/var/log/hestia/backup-verify.status',
          description: 'Host-wide backup verification status',
          maxBytes: 4096,
        },
      ]),
      'utf8',
    );
    const overlay = loadOverlayDir(dir, { skipPosixPermissionCheck: true });

    for (const scopeOverride of [
      { allowedUsers: ['alice'] },
      { deniedUsers: ['root'] },
      { allowedDomains: ['alice.example.com'] },
    ]) {
      const executed: string[] = [];
      const baseTarget = makeSshTarget(false);
      const target: SshTargetConfig = {
        ...baseTarget,
        policy: { ...baseTarget.policy, ...scopeOverride },
      };
      const registry = new TargetRegistry(target.policy, [target], { overlay });
      const server = createHestiaMcpServer({
        registry,
        transportFactory: (cfg) =>
          new SshHestiaTransport(cfg as SshTargetConfig, async (_f, argv) => {
            const cmd = argv[argv.length - 1] ?? '';
            executed.push(cmd);
            if (cmd.includes('hestia.conf') || cmd.includes('v-list-sys-info')) {
              return { exitCode: 0, stdout: "VERSION='1.10.10'\n", stderr: '' };
            }
            return { exitCode: 0, stdout: 'SECRET_HOST_STATUS', stderr: '' };
          }),
      });
      const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
      const client = new Client({ name: 'overlay-scope-test', version: '1.0.0' });
      await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

      try {
        const res = await client.callTool({
          name: 'hestia_read_overlay_status',
          arguments: { name: 'backup-verify-status' },
        });
        expect(res.isError).toBe(true);
        expect((res.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');
        expect(executed.some((c) => c.includes('backup-verify.status'))).toBe(false);
      } finally {
        await client.close();
        await server.close();
      }
    }
  });
});
