import { createServer as createHttpServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import {
  CancelTaskResultSchema,
  CreateTaskResultSchema,
  GetTaskPayloadResultSchema,
  GetTaskResultSchema,
  ListTasksResultSchema,
} from '@modelcontextprotocol/core';
import { type CallToolResult, McpServer } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import { getCommand } from '../src/catalog/query.js';
import { getHestiaExitCode } from '../src/catalog/exit-codes.js';
import { loadEnvConfig, type ApiTargetConfig, type SshTargetConfig } from '../src/config/env.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import {
  isDynamicToolsetMode,
  parseToolsetConfig,
  parseToolsets,
  TOOLSET_NAMES,
  TOOLSET_PRESETS,
} from '../src/config/toolsets.js';
import {
  collectAllSecrets,
  createStderrSdkLogger,
  McpLogBridge,
  RFC5424_LOG_LEVELS,
} from '../src/protocol/logging.js';
import {
  getToolOutputSchema,
  TOOL_OUTPUT_SCHEMAS,
} from '../src/protocol/output-schemas.js';
import {
  LONG_RUNNING_TASK_TOOLS,
  MAX_TASKS,
  McpTaskManager,
  MIN_TASK_TTL_MS,
  TASK_TTL_MS,
} from '../src/protocol/tasks.js';
import { DynamicToolsetManager } from '../src/protocol/toolset-manager.js';
import { ConfirmationManager } from '../src/security/confirmation.js';
import { REDACTED_MARKER } from '../src/security/redact.js';
import type { TargetPolicy } from '../src/security/types.js';
import { createHestiaMcpServer } from '../src/server.js';
import { createHestiaExecutor } from '../src/tools/executor.js';
import { ApiHestiaTransport } from '../src/transport/api-transport.js';
import { SshHestiaTransport } from '../src/transport/ssh-transport.js';
import {
  defaultSshCommandRunner,
  SshConcurrencySemaphore,
  type SshCommandRunner,
} from '../src/transport/ssh/semaphore.js';
import type { HestiaTransport } from '../src/transport/types.js';

function makePolicy(overrides: Partial<TargetPolicy> = {}): TargetPolicy {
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
    ...overrides,
  };
}

function makeApiTarget(overrides: Partial<ApiTargetConfig> = {}): ApiTargetConfig {
  return {
    id: 'default',
    transport: 'api',
    apiUrl: 'https://panel.example.com:8083',
    accessKey: 'secret-access-key-alpha',
    secretKey: 'secret-signing-key-omega',
    expectedVersion: '1.10.10',
    policy: makePolicy(),
    ...overrides,
  };
}

describe('protocol-v1: dynamic toolsets, logging, tasks, and output schemas', () => {
  const cleanups: Array<() => Promise<void> | void> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      if (fn) {
        await fn();
      }
    }
  });

  async function connectClientServer(server: McpServer) {
    const client = new Client({
      name: 'protocol-v1-test-client',
      version: '1.0.0',
    });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);
    await client.connect(clientTransport);
    cleanups.push(async () => {
      await client.close();
      await server.close();
    });
    return { client };
  }

  describe('toolsets & env config', () => {
    it('supports dynamic preset while keeping parseToolsets backward compatible', () => {
      expect(TOOLSET_PRESETS.dynamic).toEqual(['core', 'knowledge']);
      expect([...parseToolsets('dynamic')]).toEqual(['core', 'knowledge']);
      expect([...parseToolsets('all')]).toEqual([...TOOLSET_NAMES]);
      expect([...parseToolsets('minimal')]).toEqual(['core', 'knowledge']);
      expect(isDynamicToolsetMode('dynamic', false)).toBe(true);
      expect(isDynamicToolsetMode('all', true)).toBe(true);
      expect(isDynamicToolsetMode('all', false)).toBe(false);

      const dynamicConfig = parseToolsetConfig('dynamic');
      expect([...dynamicConfig.enabledToolsets]).toEqual(['core', 'knowledge']);
      expect(dynamicConfig.dynamicMode).toBe(true);

      const envConfig = parseToolsetConfig('core,diagnostics', true);
      expect([...envConfig.enabledToolsets]).toEqual(['core', 'diagnostics']);
      expect(envConfig.dynamicMode).toBe(true);
    });

    it('parses HESTIACP_DYNAMIC_TOOLSETS and HESTIACP_HTTP_* in loadEnvConfig', () => {
      const base = loadEnvConfig({});
      expect(base.dynamicToolsets).toBe(true);
      expect([...base.enabledToolsets]).toEqual(['core', 'knowledge']);
      expect(base.http).toBeUndefined();

      const explicitAllBasic = loadEnvConfig({ HESTIACP_TOOLSETS: 'all' });
      expect(explicitAllBasic.dynamicToolsets).toBe(false);
      expect([...explicitAllBasic.enabledToolsets]).toEqual([...TOOLSET_NAMES]);

      const mediumDefault = loadEnvConfig({ HESTIACP_MODE: 'medium' });
      expect(mediumDefault.dynamicToolsets).toBe(false);
      expect([...mediumDefault.enabledToolsets]).toEqual([...TOOLSET_NAMES]);

      const dynamicPreset = loadEnvConfig({ HESTIACP_TOOLSETS: 'dynamic' });
      expect(dynamicPreset.dynamicToolsets).toBe(true);
      expect([...dynamicPreset.enabledToolsets]).toEqual(['core', 'knowledge']);

      const withHttp = loadEnvConfig({
        HESTIACP_DYNAMIC_TOOLSETS: 'true',
        HESTIACP_HTTP_ENABLED: 'true',
        HESTIACP_HTTP_HOST: '0.0.0.0',
        HESTIACP_HTTP_PORT: '4200',
        HESTIACP_HTTP_AUTH_TOKEN: 'bearer-token-xyz',
        HESTIACP_HTTP_ALLOWED_ORIGINS: 'http://localhost:3000/, https://ops.example.com',
      });
      expect(withHttp.dynamicToolsets).toBe(true);
      expect(withHttp.http).toEqual({
        enabled: true,
        host: '0.0.0.0',
        port: 4200,
        authToken: 'bearer-token-xyz',
        allowedOrigins: ['http://localhost:3000', 'https://ops.example.com'],
      });

      const withExtOrigins = loadEnvConfig({
        HESTIACP_HTTP_ALLOWED_ORIGINS:
          'chrome-extension://*, moz-extension://*, chrome-extension://abcdefghijklmnop',
      });
      expect(withExtOrigins.http?.allowedOrigins).toEqual([
        'chrome-extension://*',
        'moz-extension://*',
        'chrome-extension://abcdefghijklmnop',
      ]);

      expect(() => loadEnvConfig({ HESTIACP_HTTP_PORT: '70000' })).toThrow();
      expect(() => loadEnvConfig({ HESTIACP_HTTP_PORT: '0' })).toThrow();
      expect(() => loadEnvConfig({ HESTIACP_HTTP_ALLOWED_ORIGINS: 'not-a-url' })).toThrow();
      expect(() =>
        loadEnvConfig({ HESTIACP_HTTP_ALLOWED_ORIGINS: 'ftp://files.example.com' }),
      ).toThrow(/Unsupported protocol/);
      expect(() =>
        TargetRegistry.fromTargets(makePolicy(), [], {
          env: { HESTIACP_DYNAMIC_TOOLSETS: 'maybe' },
        }),
      ).toThrow(/Invalid boolean value/);
    });
  });

  describe('DynamicToolsetManager', () => {
    it('toggles pre-registered toolsets, emits list_changed, and enforces fail-closed mutations', async () => {
      const registry = TargetRegistry.fromTargets(makePolicy(), [makeApiTarget()]);
      const server = new McpServer(
        { name: 'hestiacp-mcp-test', version: '1.0.0' },
        { capabilities: { tools: { listChanged: true } } },
      );

      const manager = new DynamicToolsetManager({ dynamicMode: true });
      const coreShim = manager.forToolset(server, 'core');
      const diagShim = manager.forToolset(server, 'diagnostics');
      const knowledgeShim = manager.forToolset(server, 'knowledge');

      coreShim.registerTool(
        'hestia_core_ping',
        { description: 'Core ping', inputSchema: z.object({}) },
        async () => ({ content: [{ type: 'text', text: 'pong' }] }),
      );
      diagShim.registerTool(
        'hestia_diag_check',
        { description: 'Diag check', inputSchema: z.object({}) },
        async () => ({ content: [{ type: 'text', text: 'diag-ok' }] }),
      );
      knowledgeShim.registerTool(
        'hestia_guide_lookup',
        { description: 'Guide lookup', inputSchema: z.object({}) },
        async () => ({ content: [{ type: 'text', text: 'guide-ok' }] }),
      );

      manager.registerManageToolsetsTool(server, registry, true);

      const { client } = await connectClientServer(server);
      let listChangedCount = 0;
      client.setNotificationHandler('notifications/tools/list_changed', () => {
        listChangedCount += 1;
      });

      const initialTools = await client.listTools();
      expect(initialTools.tools.map((t) => t.name).sort()).toEqual([
        'hestia_core_ping',
        'hestia_guide_lookup',
        'hestia_manage_toolsets',
      ]);

      // Attempt to enable mutations when policy disables all writes -> fail-closed!
      const enableMutationsRes = await client.callTool({
        name: 'hestia_manage_toolsets',
        arguments: { action: 'enable', toolsets: ['mutations'] },
      });
      const mutSc = enableMutationsRes.structuredContent as Record<string, unknown>;
      expect(mutSc['ok']).toBe(false);
      expect(mutSc['rejectedToolsets']).toEqual(['mutations']);
      expect(mutSc['mutationsBlockedByPolicy']).toBe(true);
      expect(mutSc['mutationsEnabledCount']).toBe(0);
      expect(listChangedCount).toBe(0);

      // Enable diagnostics -> becomes visible and triggers tools/list_changed
      const enableDiagRes = await client.callTool({
        name: 'hestia_manage_toolsets',
        arguments: { action: 'enable', toolsets: ['diagnostics'] },
      });
      expect((enableDiagRes.structuredContent as Record<string, unknown>)['changedTools']).toEqual([
        'hestia_diag_check',
      ]);
      expect(listChangedCount).toBeGreaterThanOrEqual(1);

      const afterEnableTools = await client.listTools();
      expect(afterEnableTools.tools.map((t) => t.name)).toContain('hestia_diag_check');

      // Disable diagnostics -> hidden again
      const countBeforeDisable = listChangedCount;
      await client.callTool({
        name: 'hestia_manage_toolsets',
        arguments: { action: 'disable', toolsets: ['diagnostics'] },
      });
      expect(listChangedCount).toBeGreaterThan(countBeforeDisable);
      const afterDisableTools = await client.listTools();
      expect(afterDisableTools.tools.map((t) => t.name)).not.toContain('hestia_diag_check');
    });

    it('refuses runtime toggle when dynamicMode is false', async () => {
      const registry = TargetRegistry.fromTargets(makePolicy(), [makeApiTarget()]);
      const server = new McpServer({ name: 'hestiacp-mcp-static', version: '1.0.0' });
      const manager = new DynamicToolsetManager({ dynamicMode: false });
      manager.registerManageToolsetsTool(server, registry, false);

      const { client } = await connectClientServer(server);
      const res = await client.callTool({
        name: 'hestia_manage_toolsets',
        arguments: { action: 'enable', toolsets: ['diagnostics'] },
      });
      expect(res.isError).toBe(true);
      expect((res.structuredContent as Record<string, unknown>)['reasonCode']).toBe(
        'DYNAMIC_TOOLSETS_DISABLED',
      );
    });

    it('enables only lawfully startup-registered mutation tools when allowWrite is enabled', async () => {
      const target = makeApiTarget({
        policy: makePolicy({ allowWrite: true }),
      });
      const registry = TargetRegistry.fromTargets(target.policy, [target]);
      const server = new McpServer(
        { name: 'hestiacp-mcp-mut', version: '1.0.0' },
        { capabilities: { tools: { listChanged: true } } },
      );

      const manager = new DynamicToolsetManager({ dynamicMode: true });
      const mutationsShim = manager.forToolset(server, 'mutations');
      mutationsShim.registerTool(
        'hestia_run_write',
        { description: 'Write tool', inputSchema: z.object({}) },
        async () => ({ content: [{ type: 'text', text: 'write-ok' }] }),
      );
      manager.registerManageToolsetsTool(server, registry, true);

      const { client } = await connectClientServer(server);
      const before = await client.listTools();
      expect(before.tools.map((t) => t.name)).toEqual(['hestia_manage_toolsets']);

      const enabledRes = await client.callTool({
        name: 'hestia_manage_toolsets',
        arguments: { action: 'enable', toolsets: ['mutations'] },
      });
      const sc = enabledRes.structuredContent as Record<string, unknown>;
      expect(sc['changedTools']).toEqual(['hestia_run_write']);

      const after = await client.listTools();
      expect(after.tools.map((t) => t.name).sort()).toEqual([
        'hestia_manage_toolsets',
        'hestia_run_write',
      ]);
    });
  });

  describe('McpLogBridge', () => {
    it('enforces RFC 5424 levels (default warning), supports setLevel, redacts secrets, and never throws disconnected', async () => {
      const target = makeApiTarget();
      const registry = TargetRegistry.fromTargets(makePolicy(), [target]);
      expect(collectAllSecrets(registry, ['extra-token-999'])).toEqual([
        target.accessKey,
        target.secretKey,
        'extra-token-999',
      ]);

      const server = new McpServer({ name: 'hestiacp-mcp-logs', version: '1.0.0' });
      const logBridge = new McpLogBridge(server, { registry });

      // Disconnected logging must never throw and must return false
      await expect(logBridge.error('disconnected error')).resolves.toBe(false);
      expect(logBridge.getLevel()).toBe('warning');

      const { client } = await connectClientServer(server);
      const received: Array<{ level: string; logger?: string; data: unknown }> = [];
      client.setNotificationHandler('notifications/message', (notification) => {
        received.push({
          level: notification.params.level,
          logger: notification.params.logger,
          data: notification.params.data,
        });
      });

      // Default minimum is warning -> info suppressed, warning delivered
      expect(await logBridge.info('ignored info')).toBe(false);
      expect(
        await logBridge.warning(
          {
            message: `Failed auth with ${target.secretKey} and password=supersecret`,
            header: 'Authorization: Bearer tok_live_abc123',
          },
          `worker:${target.accessKey}`,
        ),
      ).toBe(true);

      await new Promise((r) => setTimeout(r, 20));
      expect(received).toHaveLength(1);
      expect(received[0]!.level).toBe('warning');
      expect(received[0]!.logger).toBe(`worker:${REDACTED_MARKER}`);
      const serialized = JSON.stringify(received[0]!.data);
      expect(serialized).not.toContain(target.secretKey);
      expect(serialized).not.toContain(target.accessKey);
      expect(serialized).not.toContain('supersecret');
      expect(serialized).not.toContain('tok_live_abc123');

      // Lower threshold to debug -> all 8 RFC 5424 levels accepted
      await client.setLoggingLevel('debug');
      expect(logBridge.getLevel()).toBe('debug');
      for (const lvl of RFC5424_LOG_LEVELS) {
        expect(await logBridge.log(lvl, `msg-${lvl}`)).toBe(true);
      }
      await new Promise((r) => setTimeout(r, 20));
      expect(received.slice(1).map((r) => r.level)).toEqual([...RFC5424_LOG_LEVELS]);

      // Raise threshold to critical -> error suppressed, critical delivered
      await client.setLoggingLevel('critical');
      expect(await logBridge.error('suppressed error')).toBe(false);
      expect(await logBridge.critical('delivered critical')).toBe(true);
    });
  });

  describe('SdkLogger & stdio stdout hygiene', () => {
    it('redacts secrets, collapses newlines, omits debug by default, and never writes to stdout', () => {
      const target = makeApiTarget();
      const registry = TargetRegistry.fromTargets(makePolicy(), [target]);
      const stdoutSpy = vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
      const consoleDebugSpy = vi.spyOn(console, 'debug').mockImplementation(() => {});
      const lines: string[] = [];

      try {
        const defaultLogger = createStderrSdkLogger({
          registry,
          extraSecrets: ['http-bearer-secret-token-value'],
          write: (line) => lines.push(line),
        });

        expect(defaultLogger.debug).toBeUndefined();
        defaultLogger.warn?.(
          `SDK warning line 1\nline 2 with ${target.secretKey} and Bearer http-bearer-secret-token-value`,
          new Error(`Failed with ${target.accessKey}`),
        );

        expect(lines).toHaveLength(1);
        expect(lines[0]).toMatch(/^\[mcp-sdk\] /);
        expect(lines[0]).not.toContain('\n');
        expect(lines[0]).not.toContain('\r');
        expect(lines[0]).not.toContain(target.secretKey);
        expect(lines[0]).not.toContain(target.accessKey);
        expect(lines[0]).not.toContain('http-bearer-secret-token-value');
        expect(lines[0]).toContain(REDACTED_MARKER);

        const debugLogger = createStderrSdkLogger({
          registry,
          includeDebug: true,
          write: (line) => lines.push(line),
        });
        expect(typeof debugLogger.debug).toBe('function');
        debugLogger.debug?.(`debug trace for ${target.accessKey}`);
        expect(lines).toHaveLength(2);
        expect(lines[1]).toMatch(/^\[mcp-sdk:debug\] /);
        expect(lines[1]).not.toContain(target.accessKey);

        expect(stdoutSpy).not.toHaveBeenCalled();
        expect(consoleDebugSpy).not.toHaveBeenCalled();
      } finally {
        stdoutSpy.mockRestore();
        consoleDebugSpy.mockRestore();
      }
    });

    it('routes McpServer SDK warnings through stderr/sdkLogger with zero stdout writes', async () => {
      const target = makeApiTarget();
      const registry = TargetRegistry.fromTargets(makePolicy(), [target]);
      const stdoutSpy = vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
      const stderrChunks: string[] = [];
      const stderrSpy = vi.spyOn(process.stderr, 'write').mockImplementation((chunk) => {
        stderrChunks.push(String(chunk));
        return true;
      });

      try {
        const server = createHestiaMcpServer({
          registry,
          serverVersion: 'logger-test',
        });
        cleanups.push(async () => {
          await server.close();
        });

        // Register a non-conforming tool name to trigger SDK validateAndWarnToolName()
        server.registerTool(
          'invalid tool name',
          {
            description: 'Triggers SDK tool name warning',
            inputSchema: z.object({}),
          },
          async () => ({ content: [{ type: 'text', text: 'ok' }] }),
        );

        expect(stdoutSpy).not.toHaveBeenCalled();
        const combinedStderr = stderrChunks.join('');
        expect(combinedStderr).toContain('[hestiacp-mcp] [mcp-sdk]');
        expect(combinedStderr).toContain('invalid tool name');
      } finally {
        stdoutSpy.mockRestore();
        stderrSpy.mockRestore();
      }
    });
  });

  describe('McpTaskManager', () => {
    it('supports tasks/list, tasks/get, tasks/result with redaction, and tasks/cancel', async () => {
      expect(MAX_TASKS).toBe(32);
      expect(TASK_TTL_MS).toBe(15 * 60 * 1000);

      const target = makeApiTarget();
      const registry = TargetRegistry.fromTargets(makePolicy(), [target]);
      const server = new McpServer({ name: 'hestiacp-mcp-tasks', version: '1.0.0' });
      const taskManager = new McpTaskManager(server, { registry });
      cleanups.push(() => taskManager.close());

      const { client } = await connectClientServer(server);

      // 1. Successful task with secret redaction
      const { task: okTask } = await taskManager.runAsTask(
        async ({ updateStatus }) => {
          updateStatus(`Processing ${target.accessKey}`);
          await new Promise((r) => setTimeout(r, 15));
          return {
            content: [{ type: 'text', text: `Done using ${target.secretKey}` }],
            structuredContent: { ok: true, leaked: target.accessKey },
          };
        },
        { label: `Job for ${target.accessKey}` },
      );

      expect(okTask.status).toBe('working');
      expect(okTask.statusMessage).toBe(`Job for ${REDACTED_MARKER}`);

      const listed = await client.request({ method: 'tasks/list', params: {} }, ListTasksResultSchema);
      expect(listed.tasks.some((t) => t.taskId === okTask.taskId)).toBe(true);

      const payload = (await client.request(
        { method: 'tasks/result', params: { taskId: okTask.taskId } },
        GetTaskPayloadResultSchema,
      )) as unknown as CallToolResult;
      expect(payload.content[0]).toEqual({
        type: 'text',
        text: `Done using ${REDACTED_MARKER}`,
      });
      expect(payload.structuredContent).toEqual({ ok: true, leaked: REDACTED_MARKER });

      const fetchedOk = await client.request(
        { method: 'tasks/get', params: { taskId: okTask.taskId } },
        GetTaskResultSchema,
      );
      expect(fetchedOk.status).toBe('completed');

      // 2. Failing task redacts error secrets
      const failTask = taskManager.createTask(async () => {
        throw new Error(`SSH boom with ${target.secretKey}`);
      });
      const failPayload = (await client.request(
        { method: 'tasks/result', params: { taskId: failTask.taskId } },
        GetTaskPayloadResultSchema,
      )) as unknown as CallToolResult;
      expect(failPayload.isError).toBe(true);
      expect(JSON.stringify(failPayload)).not.toContain(target.secretKey);
      expect(JSON.stringify(failPayload)).toContain(REDACTED_MARKER);

      // 3. Cancellation aborts signal and transitions status to cancelled
      let signalAborted = false;
      const cancelableTask = taskManager.createTask(async ({ signal }) => {
        await new Promise<void>((resolve) => {
          signal.addEventListener(
            'abort',
            () => {
              signalAborted = true;
              resolve();
            },
            { once: true },
          );
        });
        return { content: [{ type: 'text', text: 'should not win' }] };
      });

      const cancelRes = await client.request(
        { method: 'tasks/cancel', params: { taskId: cancelableTask.taskId } },
        CancelTaskResultSchema,
      );
      expect(cancelRes.status).toBe('cancelled');
      expect(signalAborted).toBe(true);

      // Cancelling terminal task rejects
      await expect(
        client.request(
          { method: 'tasks/cancel', params: { taskId: cancelableTask.taskId } },
          CancelTaskResultSchema,
        ),
      ).rejects.toThrow();
    });

    it('enforces bounded task capacity by evicting oldest settled terminal task and never evicts unsettled cancelled runners (V-04)', async () => {
      const server = new McpServer({ name: 'hestiacp-mcp-cap', version: '1.0.0' });
      const taskManager = new McpTaskManager(server, { maxTasks: 2 });
      cleanups.push(() => taskManager.close());

      const t1 = taskManager.createTask(
        ({ signal }) =>
          new Promise((resolve) => {
            if (signal.aborted) {
              resolve({ content: [{ type: 'text', text: 'aborted' }] });
              return;
            }
            signal.addEventListener(
              'abort',
              () => resolve({ content: [{ type: 'text', text: 'aborted' }] }),
              { once: true },
            );
          }),
      );
      const t2 = taskManager.createTask(
        () => new Promise(() => {}),
      );
      await new Promise((r) => setTimeout(r, 10));
      expect(taskManager.activeTaskCount()).toBe(2);

      // All 2 working -> cannot evict
      expect(() =>
        taskManager.createTask(async () => ({ content: [{ type: 'text', text: 'x' }] })),
      ).toThrow(/Maximum active task limit/);

      // Cancel t1 -> while still unsettled synchronously, capacity remains enforced
      taskManager.cancelTask(t1.taskId);
      expect(() =>
        taskManager.createTask(async () => ({ content: [{ type: 'text', text: 'x' }] })),
      ).toThrow(/Maximum active task limit/);

      // Wait for t1's abort listener to settle -> t3 succeeds by evicting settled t1
      await new Promise((r) => setTimeout(r, 15));
      const t3 = taskManager.createTask(
        () => new Promise(() => {}),
      );
      expect(taskManager.listTasks().tasks.map((t) => t.taskId).sort()).toEqual(
        [t2.taskId, t3.taskId].sort(),
      );

      // Unsettled cancelled runner that ignores signal must still occupy capacity
      const uncooperativeManager = new McpTaskManager(
        new McpServer({ name: 'hestiacp-mcp-uncoop', version: '1.0.0' }),
        { maxTasks: 1 },
      );
      cleanups.push(() => uncooperativeManager.close());
      const hung = uncooperativeManager.createTask(() => new Promise(() => {}));
      await new Promise((r) => setTimeout(r, 10));
      uncooperativeManager.cancelTask(hung.taskId);
      await new Promise((r) => setTimeout(r, 10));
      expect(() =>
        uncooperativeManager.createTask(async () => ({ content: [{ type: 'text', text: 'y' }] })),
      ).toThrow(/Maximum active task limit/);
    });

    it('wires tasks/create and execution.taskSupport="optional" on LONG_RUNNING_TASK_TOOLS while keeping sync tools/call intact', async () => {
      const target = makeApiTarget({
        policy: makePolicy({ allowWrite: true }),
      });
      const registry = TargetRegistry.fromTargets(target.policy, [target]);

      const server = createHestiaMcpServer({
        registry,
        transportFactory: () =>
          ({
            kind: 'api',
            targetId: target.id,
            async detectVersion() {
              return '1.10.10';
            },
            async execute(req) {
              return {
                ok: true,
                transport: 'api',
                targetId: target.id,
                command: req.command.name,
                exitCode: 0,
                exitCodeInfo: getHestiaExitCode(0),
                stdout: `Executed ${req.command.name} using ${target.secretKey}`,
                stderr: '',
                truncated: false,
                durationMs: 5,
              };
            },
          }) satisfies HestiaTransport,
      });

      const { client } = await connectClientServer(server);
      const listed = await client.listTools();

      expect(LONG_RUNNING_TASK_TOOLS.size).toBe(27);
      expect(LONG_RUNNING_TASK_TOOLS.has('hestia_manage_web_php')).toBe(true);
      expect(LONG_RUNNING_TASK_TOOLS.has('hestia_manage_webmail_client')).toBe(true);
      expect(LONG_RUNNING_TASK_TOOLS.has('hestia_update_sys_hestia_all')).toBe(true);
      expect(LONG_RUNNING_TASK_TOOLS.has('hestia_guided_hardening_apply')).toBe(true);
      expect(LONG_RUNNING_TASK_TOOLS.has('hestia_toolkit_manage')).toBe(true);
      expect(LONG_RUNNING_TASK_TOOLS.has('hestia_ultra_apt_security_upgrade')).toBe(true);
      expect(LONG_RUNNING_TASK_TOOLS.has('hestia_ultra_bulk_cleanup')).toBe(true);

      for (const toolName of LONG_RUNNING_TASK_TOOLS) {
        const listedTool = listed.tools.find((t) => t.name === toolName);
        if (listedTool) {
          expect(
            listedTool.execution?.taskSupport,
            `Expected taskSupport="optional" on ${toolName}`,
          ).toBe('optional');
        }
      }

      const nonTaskTool = listed.tools.find((t) => t.name === 'hestia_list_users');
      expect(nonTaskTool?.execution?.taskSupport).toBeUndefined();

      // Launch eligible long-running tool asynchronously via tasks/create
      const created = await client.request(
        {
          method: 'tasks/create',
          params: {
            name: 'hestia_backup_user',
            arguments: { user: 'opsuser', notify: 'no' },
            ttl: 60_000,
          },
        } as never,
        CreateTaskResultSchema,
      );
      expect(created.task.taskId).toBeTruthy();

      const taskResult = (await client.request(
        { method: 'tasks/result', params: { taskId: created.task.taskId } },
        GetTaskPayloadResultSchema,
      )) as unknown as CallToolResult;
      expect(taskResult.isError).not.toBe(true);
      expect(JSON.stringify(taskResult)).not.toContain(target.secretKey);
      expect(JSON.stringify(taskResult)).toContain(REDACTED_MARKER);

      const finalStatus = await client.request(
        { method: 'tasks/get', params: { taskId: created.task.taskId } },
        GetTaskResultSchema,
      );
      expect(finalStatus.status).toBe('completed');

      // Sync tools/call continues working identically
      const syncRes = await client.callTool({
        name: 'hestia_backup_user',
        arguments: { user: 'opsuser', notify: 'no' },
      });
      expect(syncRes.isError).not.toBe(true);

      // Invalid args and non-eligible tools fail synchronously with InvalidParams
      await expect(
        client.request(
          {
            method: 'tasks/create',
            params: { name: 'hestia_backup_user', arguments: {} },
          } as never,
          CreateTaskResultSchema,
        ),
      ).rejects.toThrow();

      await expect(
        client.request(
          {
            method: 'tasks/create',
            params: { name: 'hestia_list_users', arguments: {} },
          } as never,
          CreateTaskResultSchema,
        ),
      ).rejects.toThrow();

      // Destructive high-risk task tool fails synchronously when allowDestructive=true and allowNonInteractiveConfirm=false
      const destTarget = makeApiTarget({
        policy: makePolicy({ allowDestructive: true, allowNonInteractiveConfirm: false }),
      });
      const destRegistry = TargetRegistry.fromTargets(destTarget.policy, [destTarget]);
      const destServer = createHestiaMcpServer({
        registry: destRegistry,
        transportFactory: () =>
          ({
            kind: 'api',
            targetId: destTarget.id,
            async detectVersion() {
              return '1.10.10';
            },
            async execute() {
              throw new Error('should not execute');
            },
          }) satisfies HestiaTransport,
      });
      const { client: destClient } = await connectClientServer(destServer);
      await expect(
        destClient.request(
          {
            method: 'tasks/create',
            params: {
              name: 'hestia_delete_user_backup',
              arguments: {
                mode: 'tar',
                user: 'opsuser',
                backup: 'opsuser.2026-12-04_01-00-00.tar',
              },
            },
          } as never,
          CreateTaskResultSchema,
        ),
      ).rejects.toThrow(/Interactive elicitation is not supported inside asynchronous tasks/);

      // Dynamic mode rejects disabled tools via tasks/create until enabled
      const dynRegistry = new TargetRegistry(makePolicy(), [makeApiTarget()], {
        env: { HESTIACP_TOOLSETS: 'dynamic' },
      });
      const dynServer = createHestiaMcpServer({
        registry: dynRegistry,
        transportFactory: () =>
          ({
            kind: 'api',
            targetId: 'default',
            async detectVersion() {
              return '1.10.10';
            },
            async execute() {
              return {
                ok: true,
                transport: 'api',
                targetId: 'default',
                command: 'v-list-sys-ips',
                exitCode: 0,
                exitCodeInfo: getHestiaExitCode(0),
                stdout: '{}',
                stderr: '',
                truncated: false,
                durationMs: 1,
              };
            },
          }) satisfies HestiaTransport,
      });
      const { client: dynClient } = await connectClientServer(dynServer);
      await expect(
        dynClient.request(
          {
            method: 'tasks/create',
            params: { name: 'hestia_fleet_health_matrix', arguments: {} },
          } as never,
          CreateTaskResultSchema,
        ),
      ).rejects.toThrow(/disabled/i);
    });

    it('propagates AbortSignal from tasks/cancel through executor, semaphore, SSH runner, and API fetch (V-04)', async () => {
      // 1. Semaphore acquire aborts cleanly while queued
      const semaphore = new SshConcurrencySemaphore('abort-test', 1);
      await semaphore.acquire(5_000);
      const waitCtrl = new AbortController();
      const waitPromise = semaphore.acquire(5_000, waitCtrl.signal);
      waitCtrl.abort(new Error('client cancelled'));
      await expect(waitPromise).rejects.toThrow(/aborted/i);
      semaphore.release();

      // 2. End-to-end tasks/cancel aborts SshCommandRunner via extra/AsyncLocalStorage
      const sshTarget: SshTargetConfig = {
        id: 'ssh-abort-target',
        transport: 'ssh',
        host: 'panel.example.test',
        port: 22,
        user: 'opsuser',
        sshExecMode: 'sudo',
        strictHostKeyChecking: 'yes',
        binDir: '/usr/local/hestia/bin',
        expectedVersion: '1.10.10',
        policy: makePolicy({ allowWrite: true }),
      };
      const sshRegistry = TargetRegistry.fromTargets(sshTarget.policy, [sshTarget]);
      let runnerAborted = false;
      const slowRunner: SshCommandRunner = (_file, args, options) => {
        const cmd = args[args.length - 1] ?? '';
        if (cmd.includes('hestia.conf')) {
          return Promise.resolve({ exitCode: 0, stdout: "VERSION='1.10.10'\n", stderr: '' });
        }
        return new Promise((_resolve, reject) => {
          if (options.signal?.aborted) {
            runnerAborted = true;
            reject(new Error('aborted'));
            return;
          }
          options.signal?.addEventListener(
            'abort',
            () => {
              runnerAborted = true;
              reject(new Error('SSH runner aborted'));
            },
            { once: true },
          );
        });
      };

      const sshServer = createHestiaMcpServer({
        registry: sshRegistry,
        transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, slowRunner),
      });
      const { client: sshClient } = await connectClientServer(sshServer);

      const createdSsh = await sshClient.request(
        {
          method: 'tasks/create',
          params: {
            name: 'hestia_backup_user',
            arguments: { user: 'opsuser', notify: 'no' },
          },
        } as never,
        CreateTaskResultSchema,
      );
      await new Promise((r) => setTimeout(r, 25));
      const cancelledSsh = await sshClient.request(
        { method: 'tasks/cancel', params: { taskId: createdSsh.task.taskId } },
        CancelTaskResultSchema,
      );
      expect(cancelledSsh.status).toBe('cancelled');
      expect(runnerAborted).toBe(true);

      // 3. ApiHestiaTransport aborts in-flight fetch when tasks/cancel fires
      let apiRequestClosed = false;
      let markBackupArrived!: () => void;
      const backupArrived = new Promise<void>((resolve) => {
        markBackupArrived = resolve;
      });
      const httpSrv = createHttpServer((req, res) => {
        if (req.url === '/api/') {
          let body = '';
          req.on('data', (chunk: Buffer) => {
            body += chunk.toString('utf8');
          });
          req.on('end', () => {
            if (body.includes('v-list-sys-config')) {
              res.statusCode = 200;
              res.setHeader('Content-Type', 'application/json');
              res.setHeader('Hestia-Exit-Code', '0');
              res.end(JSON.stringify({ config: { VERSION: '1.10.10' } }));
              return;
            }
            // Hold backup request open until aborted by client
            markBackupArrived();
            res.on('close', () => {
              if (!res.writableEnded) {
                apiRequestClosed = true;
              }
            });
          });
        }
      });
      await new Promise<void>((resolve) => httpSrv.listen(0, '127.0.0.1', () => resolve()));
      cleanups.push(
        () =>
          new Promise<void>((resolve) => {
            httpSrv.closeAllConnections?.();
            httpSrv.close(() => resolve());
          }),
      );
      const addr = httpSrv.address() as AddressInfo;
      const apiTarget = makeApiTarget({
        apiUrl: `http://127.0.0.1:${addr.port}`,
        policy: makePolicy({ allowWrite: true, allowInsecureHttp: true }),
      });
      const apiRegistry = TargetRegistry.fromTargets(apiTarget.policy, [apiTarget]);
      const apiServer = createHestiaMcpServer({
        registry: apiRegistry,
        transportFactory: (cfg) => new ApiHestiaTransport(cfg as ApiTargetConfig),
      });
      const { client: apiClient } = await connectClientServer(apiServer);
      const createdApi = await apiClient.request(
        {
          method: 'tasks/create',
          params: {
            name: 'hestia_backup_user',
            arguments: { user: 'opsuser', notify: 'no' },
          },
        } as never,
        CreateTaskResultSchema,
      );
      await backupArrived;
      const cancelledApi = await apiClient.request(
        { method: 'tasks/cancel', params: { taskId: createdApi.task.taskId } },
        CancelTaskResultSchema,
      );
      expect(cancelledApi.status).toBe('cancelled');
      await new Promise((r) => setTimeout(r, 40));
      expect(apiRequestClosed).toBe(true);
    });

    it('sanitizes raw execFile errors so SSH argv secrets are never leaked (V-07)', async () => {
      await expect(
        defaultSshCommandRunner(
          'nonexistent-ssh-binary-for-redteam-test',
          ['-o', 'BatchMode=yes', 'opsuser@host', "v-add-user 'ops' 'SuperSecretPass!99'"],
          { timeoutMs: 2_000, maxOutputBytes: 4096 },
        ),
      ).rejects.toSatisfy((err: Error) => {
        expect(err.message).not.toContain('SuperSecretPass!99');
        expect(err.message).not.toContain('v-add-user');
        expect(err.message).toContain('SSH process execution failed');
        return true;
      });
    });

    it('enforces minimum TTL floor and never prunes active working tasks mid-flight (V-09)', async () => {
      expect(MIN_TASK_TTL_MS).toBeGreaterThanOrEqual(1_000);
      const server = new McpServer({ name: 'hestiacp-mcp-ttl', version: '1.0.0' });
      const taskManager = new McpTaskManager(server);
      cleanups.push(() => taskManager.close());

      let releaseTask!: () => void;
      const workingTask = taskManager.createTask(
        () =>
          new Promise<CallToolResult>((resolve) => {
            releaseTask = () => resolve({ content: [{ type: 'text', text: 'finished' }] });
          }),
        { ttlMs: 10 },
      );
      expect(workingTask.ttl).toBe(MIN_TASK_TTL_MS);
      await new Promise((r) => setTimeout(r, 10));

      // Even if internal lastUpdatedAtMs is older than ttl, active working task is NOT pruned
      const tasksMap = (taskManager as unknown as { tasks: Map<string, { lastUpdatedAtMs: number }> }).tasks;
      const record = tasksMap.get(workingTask.taskId)!;
      record.lastUpdatedAtMs = Date.now() - (MIN_TASK_TTL_MS + 5_000);

      expect(taskManager.getTask(workingTask.taskId).status).toBe('working');
      expect(taskManager.listTasks().tasks.some((t) => t.taskId === workingTask.taskId)).toBe(true);

      // Once completed and expired, terminal task IS pruned
      releaseTask();
      await taskManager.getTaskResult(workingTask.taskId);
      record.lastUpdatedAtMs = Date.now() - (MIN_TASK_TTL_MS + 5_000);
      expect(() => taskManager.getTask(workingTask.taskId)).toThrow(/not found/i);
    });

    it('prevents pre-ELICITATION_UNSUPPORTED_IN_TASK side effects, blocks ctx replay, and supports 2-step confirmationToken in task mode (V-10)', async () => {
      let detectCalls = 0;
      const confirmationManager = new ConfirmationManager({ maxEntries: 4 });
      const target = makeApiTarget({
        policy: makePolicy({ allowSystem: true, allowNonInteractiveConfirm: false }),
      });
      const registry = TargetRegistry.fromTargets(target.policy, [target]);

      // Seed a legitimate pending token to verify it cannot be evicted by task calls
      const legitimate = confirmationManager.issueToken({
        targetId: target.id,
        commandName: 'v-delete-user',
        risk: 'destructive',
        args: ['alice'],
      });

      const executor = createHestiaExecutor({
        registry,
        confirmationManager,
        transportFactory: () =>
          ({
            kind: 'api',
            targetId: target.id,
            async detectVersion() {
              detectCalls += 1;
              return '1.10.10';
            },
            async execute(req) {
              return {
                ok: true,
                transport: 'api',
                targetId: target.id,
                command: req.command.name,
                exitCode: 0,
                exitCodeInfo: getHestiaExitCode(0),
                stdout: 'OK',
                stderr: '',
                truncated: false,
                durationMs: 1,
              };
            },
          }) satisfies HestiaTransport,
      });

      // Direct executor call in task mode with forged inputResponses + requestState
      const sealedState = confirmationManager.sealElicitationState({
        targetId: target.id,
        commandName: 'v-schedule-user-restore',
        risk: 'system',
        args: ['opsuser', 'opsuser.2026-12-03_01-00-00.tar'],
      });
      for (let i = 0; i < 10; i += 1) {
        const res = await executor.execute({
          targetId: target.id,
          commandName: 'v-schedule-user-restore',
          rawArgs: ['opsuser', 'opsuser.2026-12-03_01-00-00.tar'],
          expectedRisk: 'system',
          mcpContext: {
            clientSupportsElicitation: true,
            isTask: true,
            inputResponses: {
              confirm: { action: 'accept', content: { confirm: true } },
            },
            requestState: sealedState,
          },
        });
        expect((res as CallToolResult).isError).toBe(true);
        expect(
          ((res as CallToolResult).structuredContent as { reasonCode?: string })?.reasonCode,
        ).toBe('ELICITATION_UNSUPPORTED_IN_TASK');
      }

      // Zero detectVersion probes, zero elicitation audit pollution, legitimate token still valid
      expect(detectCalls).toBe(0);
      expect(
        executor.getRecentAuditEvents(50).some((e) => e.decision === 'elicitation_required'),
      ).toBe(false);
      expect(
        confirmationManager.consumeToken(legitimate.token, {
          targetId: target.id,
          commandName: 'v-delete-user',
          risk: 'destructive',
          args: ['alice'],
        }).ok,
      ).toBe(true);

      // End-to-end tasks/create on hestia_restore_user rejects synchronously when allowNonInteractiveConfirm=false
      const taskServerNoConfirm = createHestiaMcpServer({
        registry,
        transportFactory: () =>
          ({
            kind: 'api',
            targetId: target.id,
            async detectVersion() {
              detectCalls += 1;
              return '1.10.10';
            },
            async execute() {
              throw new Error('should not execute');
            },
          }) satisfies HestiaTransport,
      });
      const { client: noConfirmClient } = await connectClientServer(taskServerNoConfirm);
      await expect(
        noConfirmClient.request(
          {
            method: 'tasks/create',
            params: {
              name: 'hestia_restore_user',
              arguments: {
                user: 'opsuser',
                backup: 'opsuser.2026-12-03_01-00-00.tar',
              },
            },
          } as never,
          CreateTaskResultSchema,
        ),
      ).rejects.toThrow(/elicitation is not supported/i);
      expect(detectCalls).toBe(0);

      // When allowNonInteractiveConfirm=true, 2-step confirmationToken works inside tasks/create
      const nonInteractiveTarget = makeApiTarget({
        policy: makePolicy({ allowSystem: true, allowNonInteractiveConfirm: true }),
      });
      const nonInteractiveRegistry = TargetRegistry.fromTargets(nonInteractiveTarget.policy, [
        nonInteractiveTarget,
      ]);
      const taskServerConfirm = createHestiaMcpServer({
        registry: nonInteractiveRegistry,
        transportFactory: () =>
          ({
            kind: 'api',
            targetId: nonInteractiveTarget.id,
            async detectVersion() {
              return '1.10.10';
            },
            async execute(req) {
              return {
                ok: true,
                transport: 'api',
                targetId: nonInteractiveTarget.id,
                command: req.command.name,
                exitCode: 0,
                exitCodeInfo: getHestiaExitCode(0),
                stdout: 'Restore scheduled',
                stderr: '',
                truncated: false,
                durationMs: 2,
              };
            },
          }) satisfies HestiaTransport,
      });
      const { client: confirmClient } = await connectClientServer(taskServerConfirm);
      const dryRunRes = await confirmClient.callTool({
        name: 'hestia_restore_user',
        arguments: {
          user: 'opsuser',
          backup: 'opsuser.2026-12-03_01-00-00.tar',
          dryRun: true,
        },
      });
      const token = (dryRunRes.structuredContent as { confirmationToken?: string })
        ?.confirmationToken;
      expect(token).toBeTruthy();

      const confirmedTask = await confirmClient.request(
        {
          method: 'tasks/create',
          params: {
            name: 'hestia_restore_user',
            arguments: {
              user: 'opsuser',
              backup: 'opsuser.2026-12-03_01-00-00.tar',
              confirm: true,
              confirmationToken: token,
            },
          },
        } as never,
        CreateTaskResultSchema,
      );
      const confirmedPayload = (await confirmClient.request(
        { method: 'tasks/result', params: { taskId: confirmedTask.task.taskId } },
        GetTaskPayloadResultSchema,
      )) as unknown as CallToolResult;
      expect(confirmedPayload.isError).not.toBe(true);
      expect((confirmedPayload.structuredContent as { ok?: boolean })?.ok).toBe(true);
    });

    it('transitions task to failed instead of crashing with UnhandledPromiseRejection when onFulfilled throws (V-12)', async () => {
      const server = new McpServer({ name: 'hestiacp-mcp-v12', version: '1.0.0' });
      const taskManager = new McpTaskManager(server);
      cleanups.push(() => taskManager.close());

      const badTask = taskManager.createTask(async () => {
        const structuredContent: Record<string, unknown> = {};
        Object.defineProperty(structuredContent, 'boom', {
          enumerable: true,
          get() {
            throw new Error('throwing structuredContent getter');
          },
        });
        return {
          content: [{ type: 'text', text: 'ok' }],
          structuredContent,
        };
      });

      const result = await taskManager.getTaskResult(badTask.taskId);
      expect(result.isError).toBe(true);
      expect((result.structuredContent as { reasonCode?: string })?.reasonCode).toBe(
        'TASK_FAILED',
      );
      expect(taskManager.getTask(badTask.taskId).status).toBe('failed');
    });

    it('enforces maxToolInputElements=32768 and reads live RegisteredTool handle metadata dynamically in createToolTask (V-22)', async () => {
      const server = new McpServer(
        { name: 'hestiacp-mcp-v22', version: '1.0.0' },
        { maxToolInputElements: 32_768, capabilities: { tools: { listChanged: true } } },
      );
      const taskManager = new McpTaskManager(server);
      cleanups.push(() => taskManager.close());

      const wrapped = taskManager.wrapServer(server, new Set(['dynamic_task_tool']));
      const handle = wrapped.registerTool(
        'dynamic_task_tool',
        {
          description: 'Initial tool',
          inputSchema: z.object({ items: z.array(z.number()).optional() }),
        },
        async () => ({
          content: [{ type: 'text', text: 'v1' }],
        }),
      );

      // 1. Over 32,768 elements is rejected synchronously
      const oversizedItems = Array.from({ length: 32_770 }, (_, idx) => idx);
      await expect(
        taskManager.createToolTask('dynamic_task_tool', { items: oversizedItems }),
      ).rejects.toThrow(/32768/);

      // 2. Updating schema, outputSchema, and callback via handle.update() is observed dynamically
      handle.update({
        paramsSchema: z.object({ label: z.string().min(1) }),
        outputSchema: z.object({ ok: z.boolean(), updatedLabel: z.string() }),
        callback: async (args) => {
          const { label } = args as { label: string };
          return {
            content: [{ type: 'text', text: `v2:${label}` }],
            structuredContent: { ok: true, updatedLabel: label },
          };
        },
      });

      // Old schema fails, new schema + new callback + new outputSchema succeed
      await expect(taskManager.createToolTask('dynamic_task_tool', {})).rejects.toThrow(
        /Invalid arguments/,
      );
      const updatedTask = await taskManager.createToolTask('dynamic_task_tool', {
        label: 'hello-v2',
      });
      const updatedPayload = await taskManager.getTaskResult(updatedTask.task.taskId);
      expect(updatedPayload.isError).not.toBe(true);
      expect(updatedPayload.structuredContent).toEqual({ ok: true, updatedLabel: 'hello-v2' });

      // 3. Removing the tool handle causes createToolTask to reject
      handle.remove();
      await expect(
        taskManager.createToolTask('dynamic_task_tool', { label: 'after-remove' }),
      ).rejects.toThrow(/not registered/i);
    });
  });

  describe('TOOL_OUTPUT_SCHEMAS', () => {
    it('advertises valid outputSchema on McpServer and passes projectCallToolResult on ok=true and ok=false without stripping', async () => {
      const expectedTools = [
        'hestia_get_capabilities',
        'hestia_search_commands',
        'hestia_describe_command',
        'hestia_run_batch_read',
        'hestia_manage_toolsets',
        'hestia_get_guide',
        'hestia_threat_hunt_snapshot',
        'hestia_guided_hardening_plan',
        'hestia_host_scorecard',
        'hestia_host_hardening_advisor',
        'hestia_ops_snapshot',
        'hestia_ops_diff',
        'hestia_fleet_health_matrix',
        'hestia_docroot_exposure_scan',
        'hestia_host_access_inventory',
        'hestia_host_tuning_advisor',
        'hestia_backup_freshness',
        'hestia_backup_archive_inspect',
        'hestia_web_template_audit',
        'hestia_postgres_health',
        'hestia_health_snapshot',
        'hestia_ssl_expiry_audit',
        'hestia_mail_deliverability_audit',
        'hestia_mariadb_health',
        'hestia_vhost_http_probe',
        'hestia_web_attack_digest',
        'hestia_disk_usage_breakdown',
        'hestia_dns_alignment_audit',
        'hestia_php_error_digest',
        'hestia_wp_cli_inspect',
        'hestia_host_hygiene_audit',
        'hestia_http_security_audit',
        'hestia_db_size_breakdown',
        'hestia_php_fpm_pool_config',
        'hestia_port_exposure_audit',
        'hestia_upgrade_impact_plan',
      ] as const;

      expect(expectedTools).toHaveLength(36);
      expect(Object.keys(TOOL_OUTPUT_SCHEMAS).sort()).toEqual([...expectedTools].sort());

      const server = new McpServer({ name: 'hestiacp-mcp-schemas', version: '1.0.0' });
      for (const toolName of expectedTools) {
        const outputSchema = getToolOutputSchema(toolName);
        expect(outputSchema).toBeDefined();
        server.registerTool(
          toolName,
          {
            description: `Schema test for ${toolName}`,
            inputSchema: z.object({ simulateFail: z.boolean().optional() }),
            outputSchema,
          },
          async ({ simulateFail }) => {
            if (simulateFail) {
              return {
                content: [{ type: 'text', text: 'degraded' }],
                structuredContent: {
                  ok: false,
                  targetId: 'default',
                  reasonCode: 'SSH_TRANSPORT_REQUIRED',
                  reason: 'Degraded test payload',
                  customDegradedExtra: 'preserved',
                },
                isError: true,
              };
            }
            return {
              content: [{ type: 'text', text: 'ok' }],
              structuredContent: {
                ok: true,
                targetId: 'default',
                detectedVersion: '1.10.10',
                customExtraField: { nested: 42 },
              },
            };
          },
        );
      }

      const { client } = await connectClientServer(server);
      const listed = await client.listTools();
      expect(listed.tools).toHaveLength(expectedTools.length);
      for (const tool of listed.tools) {
        expect(tool.outputSchema).toBeDefined();
        expect(tool.outputSchema?.type).toBe('object');
      }

      // Verify both ok:true and ok:false through client.callTool and server.server.projectCallToolResult
      for (const toolName of expectedTools) {
        const okRes = await client.callTool({
          name: toolName,
          arguments: { simulateFail: false },
        });
        expect(okRes.structuredContent).toEqual({
          ok: true,
          targetId: 'default',
          detectedVersion: '1.10.10',
          customExtraField: { nested: 42 },
        });

        const failRes = await client.callTool({
          name: toolName,
          arguments: { simulateFail: true },
        });
        expect(failRes.isError).toBe(true);
        expect(failRes.structuredContent).toEqual({
          ok: false,
          targetId: 'default',
          reasonCode: 'SSH_TRANSPORT_REQUIRED',
          reason: 'Degraded test payload',
          customDegradedExtra: 'preserved',
        });

        const schema = getToolOutputSchema(toolName)!;
        const parsedNonErrorDegraded = schema.safeParse({
          ok: false,
          reasonCode: 'PARTIAL_FAILURE',
          reason: 'Non-isError degraded payload',
          extraNested: [1, 2],
        });
        expect(parsedNonErrorDegraded.success).toBe(true);

        const projected = server.server.projectCallToolResult(
          {
            content: [{ type: 'text', text: 'projected' }],
            structuredContent: { ok: false, reasonCode: 'CHECK', preserved: true },
          },
          listed.tools.find((t) => t.name === toolName)?.outputSchema as Record<string, unknown>,
        );
        expect(projected.structuredContent).toEqual({
          ok: false,
          reasonCode: 'CHECK',
          preserved: true,
        });
      }
    });
  });
});
