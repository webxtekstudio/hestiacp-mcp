import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { afterEach, describe, expect, it } from 'vitest';
import { getHestiaExitCode } from '../src/catalog/exit-codes.js';
import type { TargetConfig } from '../src/config/env.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import { parseToolsetConfig, parseToolsets, TOOLSET_PRESETS } from '../src/config/toolsets.js';
import { REDACTED_MARKER } from '../src/security/redact.js';
import { createHestiaMcpServer } from '../src/server.js';
import type { ExecutionRequest, ExecutionResult, HestiaTransport } from '../src/transport/types.js';

function createApiTarget(overrides: Partial<TargetConfig> = {}): TargetConfig {
  return {
    id: 'default',
    transport: 'api',
    apiUrl: 'https://panel.example.com:8083',
    accessKey: 'compact-access-key-12345',
    secretKey: 'compact-secret-key-67890',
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
    ...overrides,
  } as TargetConfig;
}

describe('compact toolset preset and hestia_run_batch_read', () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      if (fn) {
        await fn();
      }
    }
  });

  async function setupCompactClient(options: {
    env?: NodeJS.ProcessEnv;
    target?: TargetConfig;
    handler?: (req: ExecutionRequest) => Partial<ExecutionResult>;
  } = {}) {
    const target = options.target ?? createApiTarget();
    const registry = TargetRegistry.fromTargets(target.policy, [target], {
      env: options.env ?? { HESTIACP_TOOLSETS: 'compact' },
    });
    const requests: ExecutionRequest[] = [];
    const server = createHestiaMcpServer({
      registry,
      serverVersion: '1.3.1-test',
      transportFactory: (cfg) => ({
        kind: cfg.transport,
        targetId: cfg.id,
        async detectVersion(): Promise<string | null> {
          return '1.10.10';
        },
        async execute(request: ExecutionRequest): Promise<ExecutionResult> {
          requests.push(request);
          const custom = options.handler?.(request);
          const exitCode = custom?.exitCode ?? 0;
          return {
            ok: custom?.ok ?? exitCode === 0,
            transport: cfg.transport,
            targetId: cfg.id,
            command: request.command.name,
            exitCode,
            exitCodeInfo: getHestiaExitCode(exitCode),
            stdout: custom?.stdout ?? JSON.stringify({ command: request.command.name, args: request.args }),
            stderr: custom?.stderr ?? '',
            parsedJson: custom?.parsedJson,
            truncated: custom?.truncated ?? false,
            durationMs: custom?.durationMs ?? 4,
          };
        },
      }),
    });

    const client = new Client({ name: 'compact-batch-test-client', version: '1.0.0' });
    const [cTx, sTx] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(sTx), client.connect(cTx)]);
    cleanups.push(async () => {
      await client.close();
      await server.close();
    });

    return { client, requests, registry };
  }

  it('registers <= 8 Layer-2 meta-tools under HESTIACP_TOOLSETS=compact in static mode and omits all curated tools', async () => {
    expect(TOOLSET_PRESETS.compact).toEqual([]);
    expect([...parseToolsets('compact')]).toEqual([]);
    expect(parseToolsetConfig('compact')).toEqual({
      enabledToolsets: new Set(),
      dynamicMode: false,
    });

    const fullPolicyTarget = createApiTarget({
      policy: {
        ...createApiTarget().policy,
        allowWrite: true,
        allowDestructive: true,
        allowSystem: true,
      },
    });
    const { client } = await setupCompactClient({
      target: fullPolicyTarget,
      env: { HESTIACP_TOOLSETS: 'compact' },
    });

    const listed = await client.listTools();
    const names = listed.tools.map((t) => t.name).sort();
    expect(listed.tools.length).toBeLessThanOrEqual(8);
    expect(names).toEqual([
      'hestia_describe_command',
      'hestia_get_capabilities',
      'hestia_run_batch_read',
      'hestia_run_read',
      'hestia_search_commands',
    ]);

    expect(names).not.toContain('hestia_list_users');
    expect(names).not.toContain('hestia_get_guide');
    expect(names).not.toContain('hestia_deep_host_diagnostics');
    expect(names).not.toContain('hestia_host_scorecard');
    expect(names).not.toContain('hestia_add_web_domain');
    expect(names).not.toContain('hestia_run_write');
    expect(names).not.toContain('hestia_run_destructive');
    expect(names).not.toContain('hestia_run_system');

    const capsRes = await client.callTool({ name: 'hestia_get_capabilities', arguments: {} });
    const caps = capsRes.structuredContent as {
      surface: {
        enabledToolsets: string[];
        metaTools: number;
        totalTools: number;
        curatedTools: number;
        readOnlySurfaceOnly: boolean;
      };
      protocolFeatures: { dynamicToolsets: boolean };
    };
    expect(caps.surface.enabledToolsets).toEqual([]);
    expect(caps.surface.metaTools).toBe(5);
    expect(caps.surface.totalTools).toBe(5);
    expect(caps.surface.curatedTools).toBe(0);
    expect(caps.surface.readOnlySurfaceOnly).toBe(true);
    expect(caps.protocolFeatures.dynamicToolsets).toBe(false);
  });

  it('supports HESTIACP_TOOLSETS=compact combined with HESTIACP_DYNAMIC_TOOLSETS=true', async () => {
    const dynCompactConfig = parseToolsetConfig('compact', true);
    expect([...dynCompactConfig.enabledToolsets]).toEqual([]);
    expect(dynCompactConfig.dynamicMode).toBe(true);

    const { client } = await setupCompactClient({
      env: { HESTIACP_TOOLSETS: 'compact', HESTIACP_DYNAMIC_TOOLSETS: 'true' },
    });

    const initial = await client.listTools();
    expect(initial.tools.length).toBeLessThanOrEqual(8);
    expect(initial.tools.map((t) => t.name).sort()).toEqual([
      'hestia_describe_command',
      'hestia_get_capabilities',
      'hestia_manage_toolsets',
      'hestia_run_batch_read',
      'hestia_run_read',
      'hestia_search_commands',
    ]);

    const initialCaps = (
      await client.callTool({ name: 'hestia_get_capabilities', arguments: {} })
    ).structuredContent as {
      surface: { enabledToolsets: string[]; metaTools: number; totalTools: number };
      protocolFeatures: { dynamicToolsets: boolean };
    };
    expect(initialCaps.surface.enabledToolsets).toEqual([]);
    expect(initialCaps.surface.metaTools).toBe(6);
    expect(initialCaps.surface.totalTools).toBe(6);
    expect(initialCaps.protocolFeatures.dynamicToolsets).toBe(true);

    const enableCore = await client.callTool({
      name: 'hestia_manage_toolsets',
      arguments: { action: 'enable', toolsets: ['core'] },
    });
    expect(enableCore.isError).not.toBe(true);
    const afterCore = await client.listTools();
    expect(afterCore.tools).toHaveLength(46);
    expect(afterCore.tools.some((t) => t.name === 'hestia_list_users')).toBe(true);
  });

  it('executes up to 10 read-classified commands in hestia_run_batch_read with autoJson and secret redaction', async () => {
    const { client, requests } = await setupCompactClient({
      handler: (req) => {
        if (req.command.name === 'v-list-sys-info') {
          return {
            stdout: JSON.stringify({
              sysinfo: {
                HOSTNAME: 'panel.example.com',
                SECRET: 'compact-secret-key-67890',
              },
            }),
          };
        }
        return {
          stdout: JSON.stringify({ ok: true, cmd: req.command.name, args: req.args }),
        };
      },
    });

    const happyRes = await client.callTool({
      name: 'hestia_run_batch_read',
      arguments: {
        calls: [
          { id: 'users', command: 'v-list-users' },
          { id: 'sys', command: 'v-list-sys-info' },
          { id: 'domains', command: 'v-list-web-domains', args: ['alice'], autoJson: true },
        ],
      },
    });

    expect(happyRes.isError).not.toBe(true);
    expect(requests).toHaveLength(3);
    expect(requests[0]?.command.name).toBe('v-list-users');
    expect(requests[0]?.args).toEqual(['json']);
    expect(requests[1]?.command.name).toBe('v-list-sys-info');
    expect(requests[1]?.args).toEqual(['json']);
    expect(requests[2]?.command.name).toBe('v-list-web-domains');
    expect(requests[2]?.args).toEqual(['alice', 'json']);

    const serialized = JSON.stringify(happyRes);
    expect(serialized).not.toContain('compact-secret-key-67890');
    expect(serialized).not.toContain('compact-access-key-12345');
    expect(serialized).toContain(REDACTED_MARKER);

    const sc = happyRes.structuredContent as {
      ok: boolean;
      totalCalls: number;
      executedCount: number;
      succeededCount: number;
      failedCount: number;
      stoppedEarly: boolean;
      results: Array<{
        index: number;
        id?: string;
        command: string;
        ok: boolean;
        data?: unknown;
      }>;
    };
    expect(sc.ok).toBe(true);
    expect(sc.totalCalls).toBe(3);
    expect(sc.executedCount).toBe(3);
    expect(sc.succeededCount).toBe(3);
    expect(sc.failedCount).toBe(0);
    expect(sc.stoppedEarly).toBe(false);
    expect(sc.results.map((r) => [r.index, r.id, r.command, r.ok])).toEqual([
      [0, 'users', 'v-list-users', true],
      [1, 'sys', 'v-list-sys-info', true],
      [2, 'domains', 'v-list-web-domains', true],
    ]);

    // Exactly 10 calls succeeds
    const tenCalls = Array.from({ length: 10 }, (_, idx) => ({
      id: `c${idx}`,
      command: 'v-list-users',
    }));
    const tenRes = await client.callTool({
      name: 'hestia_run_batch_read',
      arguments: { calls: tenCalls },
    });
    expect(tenRes.isError).not.toBe(true);
    expect((tenRes.structuredContent as { succeededCount: number }).succeededCount).toBe(10);
    expect(requests).toHaveLength(13);

    // 11 calls (> 10 max cap) is rejected before execution
    const elevenCalls = Array.from({ length: 11 }, (_, idx) => ({
      id: `c${idx}`,
      command: 'v-list-users',
    }));
    const elevenRes = await client.callTool({
      name: 'hestia_run_batch_read',
      arguments: { calls: elevenCalls },
    });
    expect(elevenRes.isError).toBe(true);
    expect(requests).toHaveLength(13);
  });

  it('rejects mixed read + write/destructive/system/blocked/unknown batches fail-closed with zero transport calls', async () => {
    const ultraTarget = createApiTarget({
      policy: {
        ...createApiTarget().policy,
        allowWrite: true,
        allowDestructive: true,
        allowSystem: true,
      },
    });
    const { client, requests } = await setupCompactClient({ target: ultraTarget });

    const rejectedCases = [
      { command: 'v-add-user', args: ['alice', 'Pass123!', 'a@example.com'], expectedCode: 'RISK_NOT_ALLOWED' },
      { command: 'v-delete-user', args: ['alice'], expectedCode: 'RISK_NOT_ALLOWED' },
      { command: 'v-update-sys-hestia', args: ['1.10.10'], expectedCode: 'RISK_NOT_ALLOWED' },
      { command: 'v-run-cli-cmd', args: ['id'], expectedCode: 'BLOCKED_COMMAND' },
      { command: 'v-list-access-key', args: ['key1'], expectedCode: 'BLOCKED_COMMAND' },
      { command: 'v-does-not-exist', args: [], expectedCode: 'UNKNOWN_COMMAND' },
    ];

    for (const tc of rejectedCases) {
      const res = await client.callTool({
        name: 'hestia_run_batch_read',
        arguments: {
          calls: [
            { id: 'safe-read', command: 'v-list-users' },
            { id: 'bad-cmd', command: tc.command, args: tc.args },
            { id: 'trailing-read', command: 'v-list-sys-info' },
          ],
          stopOnError: false,
        },
      });
      expect(res.isError).toBe(true);
      const sc = res.structuredContent as {
        ok: boolean;
        reasonCode: string;
        failedIndex: number;
        failedId: string;
        executedCount: number;
        results: Array<{ index: number; reasonCode: string; ok: boolean }>;
      };
      expect(sc.ok).toBe(false);
      expect(sc.reasonCode).toBe(tc.expectedCode);
      expect(sc.failedIndex).toBe(1);
      expect(sc.failedId).toBe('bad-cmd');
      expect(sc.executedCount).toBe(0);
      expect(sc.results).toHaveLength(3);
      expect(sc.results[0]?.reasonCode).toBe('BATCH_PRECHECK_ABORTED');
      expect(sc.results[1]?.reasonCode).toBe(tc.expectedCode);
      expect(sc.results[2]?.reasonCode).toBe('BATCH_PRECHECK_ABORTED');
    }

    expect(requests).toHaveLength(0);
  });

  it('honors stopOnError=false (continues) vs stopOnError=true (halts after first runtime failure)', async () => {
    const { client, requests } = await setupCompactClient({
      handler: (req) => {
        if (req.command.name === 'v-list-web-domains' && req.args[0] === 'missinguser') {
          return { ok: false, exitCode: 3, stdout: '', stderr: 'Error: user missinguser does not exist' };
        }
        return { ok: true, exitCode: 0, stdout: JSON.stringify({ cmd: req.command.name }) };
      },
    });

    const continueRes = await client.callTool({
      name: 'hestia_run_batch_read',
      arguments: {
        calls: [
          { id: 'step1', command: 'v-list-users' },
          { id: 'step2', command: 'v-list-web-domains', args: ['missinguser'] },
          { id: 'step3', command: 'v-list-sys-info' },
        ],
        stopOnError: false,
      },
    });
    expect(continueRes.isError).toBe(true);
    expect(requests).toHaveLength(3);
    const continueSc = continueRes.structuredContent as {
      ok: boolean;
      reasonCode: string;
      totalCalls: number;
      executedCount: number;
      succeededCount: number;
      failedCount: number;
      stoppedEarly: boolean;
      results: Array<{ id?: string; ok: boolean }>;
    };
    expect(continueSc.ok).toBe(false);
    expect(continueSc.reasonCode).toBe('BATCH_PARTIAL_FAILURE');
    expect(continueSc.executedCount).toBe(3);
    expect(continueSc.succeededCount).toBe(2);
    expect(continueSc.failedCount).toBe(1);
    expect(continueSc.stoppedEarly).toBe(false);
    expect(continueSc.results.map((r) => [r.id, r.ok])).toEqual([
      ['step1', true],
      ['step2', false],
      ['step3', true],
    ]);

    const stopRes = await client.callTool({
      name: 'hestia_run_batch_read',
      arguments: {
        calls: [
          { id: 'step1', command: 'v-list-users' },
          { id: 'step2', command: 'v-list-web-domains', args: ['missinguser'] },
          { id: 'step3', command: 'v-list-sys-info' },
        ],
        stopOnError: true,
      },
    });
    expect(stopRes.isError).toBe(true);
    // Only 2 additional calls executed (step3 skipped!)
    expect(requests).toHaveLength(5);
    const stopSc = stopRes.structuredContent as {
      ok: boolean;
      totalCalls: number;
      executedCount: number;
      succeededCount: number;
      failedCount: number;
      stoppedEarly: boolean;
      results: Array<{ id?: string; ok: boolean }>;
    };
    expect(stopSc.ok).toBe(false);
    expect(stopSc.executedCount).toBe(2);
    expect(stopSc.succeededCount).toBe(1);
    expect(stopSc.failedCount).toBe(1);
    expect(stopSc.stoppedEarly).toBe(true);
    expect(stopSc.results.map((r) => [r.id, r.ok])).toEqual([
      ['step1', true],
      ['step2', false],
    ]);
  });
});
