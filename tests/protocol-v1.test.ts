import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import {
  CancelTaskResultSchema,
  GetTaskPayloadResultSchema,
  GetTaskResultSchema,
  ListTasksResultSchema,
} from '@modelcontextprotocol/core';
import { type CallToolResult, McpServer } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { z } from 'zod';
import { loadEnvConfig, type ApiTargetConfig } from '../src/config/env.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import {
  isDynamicToolsetMode,
  parseToolsetConfig,
  parseToolsets,
  TOOLSET_NAMES,
  TOOLSET_PRESETS,
} from '../src/config/toolsets.js';
import { collectAllSecrets, McpLogBridge, RFC5424_LOG_LEVELS } from '../src/protocol/logging.js';
import {
  getToolOutputSchema,
  TOOL_OUTPUT_SCHEMAS,
} from '../src/protocol/output-schemas.js';
import { MAX_TASKS, McpTaskManager, TASK_TTL_MS } from '../src/protocol/tasks.js';
import { DynamicToolsetManager } from '../src/protocol/toolset-manager.js';
import { REDACTED_MARKER } from '../src/security/redact.js';
import type { TargetPolicy } from '../src/security/types.js';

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
      expect(base.dynamicToolsets).toBe(false);
      expect(base.http).toBeUndefined();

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

      expect(() => loadEnvConfig({ HESTIACP_HTTP_PORT: '70000' })).toThrow();
      expect(() => loadEnvConfig({ HESTIACP_HTTP_PORT: '0' })).toThrow();
      expect(() => loadEnvConfig({ HESTIACP_HTTP_ALLOWED_ORIGINS: 'not-a-url' })).toThrow();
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
      expect(mutSc['ok']).toBe(true);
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

    it('enforces bounded task capacity by evicting oldest terminal task first', () => {
      const server = new McpServer({ name: 'hestiacp-mcp-cap', version: '1.0.0' });
      const taskManager = new McpTaskManager(server, { maxTasks: 2 });
      cleanups.push(() => taskManager.close());

      const t1 = taskManager.createTask(
        () => new Promise(() => {}),
      );
      const t2 = taskManager.createTask(
        () => new Promise(() => {}),
      );
      expect(taskManager.activeTaskCount()).toBe(2);

      // All 2 working -> cannot evict
      expect(() =>
        taskManager.createTask(async () => ({ content: [{ type: 'text', text: 'x' }] })),
      ).toThrow(/Maximum active task limit/);

      // Cancel t1 (now terminal) -> t3 succeeds by evicting t1
      taskManager.cancelTask(t1.taskId);
      const t3 = taskManager.createTask(
        () => new Promise(() => {}),
      );
      expect(taskManager.listTasks().tasks.map((t) => t.taskId).sort()).toEqual(
        [t2.taskId, t3.taskId].sort(),
      );
    });
  });

  describe('TOOL_OUTPUT_SCHEMAS', () => {
    it('advertises valid outputSchema on McpServer and passes projectCallToolResult on ok=true and ok=false without stripping', async () => {
      const expectedTools = [
        'hestia_get_capabilities',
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
      ] as const;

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
