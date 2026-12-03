import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { afterEach, describe, expect, it } from 'vitest';
import type { ApiTargetConfig, SshTargetConfig } from '../src/config/env.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import { createHestiaMcpServer } from '../src/server.js';
import type { SshCommandRunner } from '../src/transport/ssh-transport.js';
import { SshHestiaTransport } from '../src/transport/ssh-transport.js';
import type { ExecutionRequest, HestiaTransport } from '../src/transport/types.js';
import { getHestiaExitCode } from '../src/catalog/exit-codes.js';

function makeSshTarget(): SshTargetConfig {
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
      allowDestructive: false,
      allowSystem: false,
      allowNonInteractiveConfirm: false,
      allowUnverifiedVersion: false,
      allowInsecureHttp: false,
      timeoutMs: 30_000,
      longRunningTimeoutMs: 300_000,
      maxOutputBytes: 1_048_576,
    },
  };
}

function makeApiTarget(): ApiTargetConfig {
  return {
    id: 'default',
    transport: 'api',
    apiUrl: 'https://panel.example.test:8083',
    accessKey: 'k',
    secretKey: 's',
    expectedVersion: '1.10.10',
    policy: makeSshTarget().policy,
  };
}

describe('hestiacp-useful-tools integration & upgrade assistant', () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      if (fn) await fn();
    }
  });

  async function setupSsh(options: {
    readonly binaries: readonly string[];
    readonly version?: string;
    readonly holdState?: string;
    readonly customHandler?: (cmd: string) => { exitCode: number; stdout: string; stderr: string };
  }) {
    const executed: string[] = [];
    const runner: SshCommandRunner = async (_file, argv) => {
      const cmd = argv[argv.length - 1] ?? '';
      executed.push(cmd);

      if (cmd.includes('hestia.conf')) {
        return { exitCode: 0, stdout: `VERSION='${options.version ?? '1.10.10'}'\n`, stderr: '' };
      }
      if (cmd === 'ls -1 /usr/local/hestia/bin') {
        return { exitCode: 0, stdout: `${options.binaries.join('\n')}\n`, stderr: '' };
      }
      if (cmd.includes('hestia-tools-version-hold.state')) {
        return { exitCode: 0, stdout: options.holdState ?? '', stderr: '' };
      }
      if (cmd === 'apt-mark showhold') {
        return { exitCode: 0, stdout: '', stderr: '' };
      }
      if (options.customHandler) {
        return options.customHandler(cmd);
      }
      return { exitCode: 0, stdout: 'OK', stderr: '' };
    };

    const target = makeSshTarget();
    const registry = new TargetRegistry(target.policy, [target]);
    const server = createHestiaMcpServer({
      registry,
      transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
    });
    const client = new Client({ name: 'useful-tools-test', version: '0.3.0' });
    const [cTx, sTx] = InMemoryTransport.createLinkedPair();
    await server.connect(sTx);
    await client.connect(cTx);
    cleanups.push(async () => {
      await client.close();
      await server.close();
    });

    return { client, executed };
  }

  it('detects installed toolkit scripts, executes read-only wrappers, and rejects missing scripts gracefully', async () => {
    const { client, executed } = await setupSsh({
      binaries: [
        'v-list-users',
        'v-verify-backups',
        'v-security-audit',
        'v-mail-forward-policy',
        'v-harden-server',
      ],
      customHandler: (cmd) => {
        if (cmd.includes('v-security-audit')) {
          return { exitCode: 0, stdout: '{"grade":"A","score":96}', stderr: '' };
        }
        return { exitCode: 0, stdout: 'status=OK\n', stderr: '' };
      },
    });

    const status = await client.callTool({
      name: 'hestia_useful_tools_status',
      arguments: {},
    });
    expect(status.isError).not.toBe(true);
    const statusJson = status.structuredContent as {
      detectionMode: string;
      installedScripts: string[];
    };
    expect(statusJson.detectionMode).toBe('ssh-full');
    expect(statusJson.installedScripts).toEqual([
      'v-harden-server',
      'v-mail-forward-policy',
      'v-security-audit',
      'v-verify-backups',
    ]);

    const audit = await client.callTool({
      name: 'hestia_security_audit',
      arguments: { layer: 'system' },
    });
    expect(audit.isError).not.toBe(true);
    expect((audit.structuredContent as { data: { grade: string } }).data.grade).toBe('A');
    expect(
      executed.some((c) => c === "sudo -n /usr/local/hestia/bin/v-security-audit '--system' '--json'"),
    ).toBe(true);

    const mfpCheck = await client.callTool({
      name: 'hestia_mail_forward_audit',
      arguments: { mode: 'check', user: 'opsuser', email: 'external@example.net' },
    });
    expect(mfpCheck.isError).not.toBe(true);
    expect(
      executed.some(
        (c) =>
          c ===
          "sudo -n /usr/local/hestia/bin/v-mail-forward-policy '--check' 'opsuser' 'external@example.net'",
      ),
    ).toBe(true);

    const missingRestic = await client.callTool({
      name: 'hestia_restic_status',
      arguments: {},
    });
    expect(missingRestic.isError).toBe(true);
    expect((missingRestic.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'TOOLKIT_NOT_INSTALLED',
    );
  });

  it('degrades gracefully in REST API mode', async () => {
    const apiTarget = makeApiTarget();
    const registry = new TargetRegistry(apiTarget.policy, [apiTarget]);
    const apiMockFactory = (): HestiaTransport => ({
      kind: 'api',
      targetId: 'default',
      async detectVersion() {
        return '1.10.10';
      },
      async execute(req: ExecutionRequest) {
        return {
          ok: true,
          transport: 'api',
          targetId: req.targetId,
          command: req.command.name,
          exitCode: 0,
          exitCodeInfo: getHestiaExitCode(0),
          stdout: '{}',
          stderr: '',
          truncated: false,
          durationMs: 1,
        };
      },
    });
    const server = createHestiaMcpServer({ registry, transportFactory: apiMockFactory });
    const client = new Client({ name: 'api-degrade', version: '0.3.0' });
    const [cTx, sTx] = InMemoryTransport.createLinkedPair();
    await server.connect(sTx);
    await client.connect(cTx);
    cleanups.push(async () => {
      await client.close();
      await server.close();
    });

    const status = await client.callTool({ name: 'hestia_useful_tools_status', arguments: {} });
    expect(status.isError).not.toBe(true);
    expect((status.structuredContent as { detectionMode: string }).detectionMode).toBe(
      'api-limited',
    );

    const verifyPost = await client.callTool({ name: 'hestia_upgrade_verify_post', arguments: {} });
    expect(verifyPost.isError).toBe(true);
    expect((verifyPost.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'SSH_TRANSPORT_REQUIRED',
    );
  });

  it('detects upgrade hold state, uncataloged binaries, and runs post-upgrade checks', async () => {
    const { client } = await setupSsh({
      binaries: ['v-list-users', 'v-new-upstream-cmd', 'v-harden-server', 'v-verify-backups'],
      version: '1.10.11',
      holdState:
        'held_version=1.10.11\nsupported_version=1.10.10\nheld_at=2026-12-03T00:00:00Z\n',
    });

    const upgradeCheck = await client.callTool({ name: 'hestia_upgrade_check', arguments: {} });
    expect(upgradeCheck.isError).not.toBe(true);
    const checkData = upgradeCheck.structuredContent as {
      versionMatch: boolean;
      toolkitHoldState: { held: boolean; heldVersion: string };
      catalogDiff: { addedRemoteCommands: string[] };
      recommendedOperatorActions: string[];
    };
    expect(checkData.versionMatch).toBe(false);
    expect(checkData.toolkitHoldState.held).toBe(true);
    expect(checkData.toolkitHoldState.heldVersion).toBe('1.10.11');
    expect(checkData.catalogDiff.addedRemoteCommands).toEqual(['v-new-upstream-cmd']);
    expect(checkData.recommendedOperatorActions.length).toBeGreaterThan(0);

    const verifyPost = await client.callTool({
      name: 'hestia_upgrade_verify_post',
      arguments: { includeBackups: true },
    });
    expect(verifyPost.isError).not.toBe(true);
    const postData = verifyPost.structuredContent as {
      ok: boolean;
      checks: Array<{ checkId: string; ok: boolean }>;
      hardenStatus: { ok: boolean };
      backupVerify: { ok: boolean };
    };
    expect(postData.ok).toBe(true);
    expect(postData.checks).toHaveLength(5);
    expect(postData.hardenStatus.ok).toBe(true);
    expect(postData.backupVerify.ok).toBe(true);
  });
});
