import {
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { afterEach, describe, expect, it } from 'vitest';
import { getHestiaExitCode } from '../src/catalog/exit-codes.js';
import { runDoctorCli, type DoctorReport } from '../src/cli/doctor.js';
import { runInitCli, type InitReport } from '../src/cli/init.js';
import type { ApiTargetConfig, SshTargetConfig } from '../src/config/env.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import type { ToolsetName } from '../src/config/toolsets.js';
import { runAuditCli } from '../src/index.js';
import { collectAllSecrets } from '../src/protocol/logging.js';
import { TOOL_OUTPUT_SCHEMAS } from '../src/protocol/output-schemas.js';
import { AuditLogger, computeArgsHash } from '../src/security/audit-log.js';
import { REDACTED_MARKER } from '../src/security/redact.js';
import type { TargetPolicy } from '../src/security/types.js';
import { createHestiaMcpServer } from '../src/server.js';
import { createHestiaExecutor } from '../src/tools/executor.js';
import {
  startHttpMcpServer,
  type RunningHttpMcpServer,
} from '../src/transport/http-server.js';
import { SshHestiaTransport } from '../src/transport/ssh-transport.js';
import type {
  ExecutionRequest,
  ExecutionResult,
  HestiaTransport,
} from '../src/transport/types.js';

const TEST_HTTP_TOKEN = 'v130-http-protocol-bearer-token-32chars-minimum-ok';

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
    accessKey: 'v130-access-key-secret',
    secretKey: 'v130-secret-key-value',
    expectedVersion: '1.10.10',
    policy: makePolicy(),
    ...overrides,
  };
}

function makeSshTarget(overrides: Partial<SshTargetConfig> = {}): SshTargetConfig {
  return {
    id: 'ssh-node',
    transport: 'ssh',
    host: '203.0.113.50',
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

function parseSseJsonMessages(sseText: string): Array<Record<string, unknown>> {
  const messages: Array<Record<string, unknown>> = [];
  for (const block of sseText.split(/\r?\n\r?\n/)) {
    const dataLines = block
      .split(/\r?\n/)
      .filter((line) => line.startsWith('data:'))
      .map((line) => line.slice('data:'.length).trimStart())
      .filter((line) => line.length > 0);
    if (dataLines.length > 0) {
      messages.push(JSON.parse(dataLines.join('\n')) as Record<string, unknown>);
    }
  }
  return messages;
}

async function postMcpRpc(
  url: string,
  id: number,
  method: string,
  params: Record<string, unknown>,
  token = TEST_HTTP_TOKEN,
): Promise<{ status: number; message: Record<string, unknown> | undefined }> {
  const res = await fetch(`${url}/mcp`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
  });
  const ct = res.headers.get('content-type') ?? '';
  const raw = await res.text();
  const msgs = ct.includes('text/event-stream')
    ? parseSseJsonMessages(raw)
    : [JSON.parse(raw) as Record<string, unknown>];
  return {
    status: res.status,
    message: msgs.find((m) => m['id'] === id),
  };
}

describe('v1.3.0 HTTP shared runtime, protocol schemas/completions, CLI DX, and audit', () => {
  const servers: RunningHttpMcpServer[] = [];
  const cleanups: Array<() => Promise<void> | void> = [];
  const tempDirs: string[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      const srv = servers.pop();
      if (srv) {
        await srv.close();
      }
    }
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      if (fn) {
        await fn();
      }
    }
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop();
      if (dir) {
        rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  function makeTempDir(prefix = 'hestia-v130-'): string {
    const dir = mkdtempSync(path.join(tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  describe('Shared --http runtime across independent POST requests', () => {
    it('supports E2E tools/call, 2-step confirmationToken across POST requests, and hestia://audit/recent persistence', async () => {
      const target = makeApiTarget({
        policy: makePolicy({
          allowWrite: true,
          allowDestructive: true,
          allowSystem: true,
          allowNonInteractiveConfirm: true,
        }),
      });
      const registry = TargetRegistry.fromTargets(target.policy, [target]);

      const executedCommands: string[] = [];
      let transportCloseCount = 0;

      const sharedExecutor = createHestiaExecutor({
        registry,
        transportFactory: () =>
          ({
            kind: 'api',
            targetId: target.id,
            async detectVersion() {
              return '1.10.10';
            },
            async execute(req: ExecutionRequest): Promise<ExecutionResult> {
              executedCommands.push(req.command.name);
              return {
                ok: true,
                transport: 'api',
                targetId: target.id,
                command: req.command.name,
                exitCode: 0,
                exitCodeInfo: getHestiaExitCode(0),
                stdout:
                  req.command.name === 'v-list-users'
                    ? '{"admin":{"STATUS":"active"}}'
                    : 'OK',
                stderr: '',
                truncated: false,
                durationMs: 3,
              };
            },
            async close() {
              transportCloseCount += 1;
            },
          }) satisfies HestiaTransport,
      });
      cleanups.push(() => sharedExecutor.close());

      const srv = await startHttpMcpServer({
        host: '127.0.0.1',
        port: 0,
        authToken: TEST_HTTP_TOKEN,
        createServer: () =>
          createHestiaMcpServer({
            registry,
            serverVersion: '1.3.0-test',
            sharedExecutor,
            closeExecutorOnServerClose: false,
          }),
      });
      servers.push(srv);

      // 1. E2E tools/call over HTTP
      const listUsersRpc = await postMcpRpc(srv.url, 1, 'tools/call', {
        name: 'hestia_list_users',
        arguments: {},
      });
      expect(listUsersRpc.status).toBe(200);
      const listResult = listUsersRpc.message?.['result'] as {
        isError?: boolean;
        structuredContent?: { ok?: boolean; command?: string };
      };
      expect(listResult.isError).not.toBe(true);
      expect(listResult.structuredContent?.ok).toBe(true);
      expect(listResult.structuredContent?.command).toBe('v-list-users');
      // Shared executor must stay open across requests
      expect(transportCloseCount).toBe(0);

      // 2. Step 1 of 2-step confirmationToken over HTTP POST #2
      const dryRunRpc = await postMcpRpc(srv.url, 2, 'tools/call', {
        name: 'hestia_delete_user',
        arguments: { user: 'alice', dryRun: true },
      });
      expect(dryRunRpc.status).toBe(200);
      const dryRunResult = dryRunRpc.message?.['result'] as {
        isError?: boolean;
        structuredContent?: { ok?: boolean; confirmationToken?: string };
      };
      expect(dryRunResult.isError).not.toBe(true);
      const token = dryRunResult.structuredContent?.confirmationToken;
      expect(typeof token).toBe('string');
      expect(token!.length).toBeGreaterThan(10);

      // 3. Step 2 of 2-step confirmationToken on independent HTTP POST #3
      const confirmRpc = await postMcpRpc(srv.url, 3, 'tools/call', {
        name: 'hestia_delete_user',
        arguments: {
          user: 'alice',
          confirm: true,
          confirmationToken: token,
        },
      });
      expect(confirmRpc.status).toBe(200);
      const confirmResult = confirmRpc.message?.['result'] as {
        isError?: boolean;
        structuredContent?: { ok?: boolean; command?: string };
      };
      expect(confirmResult.isError).not.toBe(true);
      expect(confirmResult.structuredContent?.ok).toBe(true);
      expect(executedCommands).toContain('v-delete-user');

      // 4. Replay of single-use confirmationToken on POST #4 must fail
      const replayRpc = await postMcpRpc(srv.url, 4, 'tools/call', {
        name: 'hestia_delete_user',
        arguments: {
          user: 'alice',
          confirm: true,
          confirmationToken: token,
        },
      });
      const replayResult = replayRpc.message?.['result'] as {
        isError?: boolean;
        structuredContent?: { ok?: boolean; reasonCode?: string };
      };
      expect(replayResult.isError).toBe(true);
      expect(replayResult.structuredContent?.ok).toBe(false);

      // 5. hestia://audit/recent persists events across all prior HTTP requests
      const auditResRpc = await postMcpRpc(srv.url, 5, 'resources/read', {
        uri: 'hestia://audit/recent',
      });
      expect(auditResRpc.status).toBe(200);
      const contents = (
        auditResRpc.message?.['result'] as {
          contents?: Array<{ text?: string }>;
        }
      )?.contents;
      expect(contents).toHaveLength(1);
      const parsedAudit = JSON.parse(contents![0]!.text!) as {
        ok: boolean;
        count: number;
        events: Array<{ command: string; decision: string }>;
      };
      expect(parsedAudit.ok).toBe(true);
      expect(parsedAudit.count).toBeGreaterThanOrEqual(4);
      expect(parsedAudit.events.some((e) => e.command === 'v-list-users' && e.decision === 'allow')).toBe(true);
      expect(parsedAudit.events.some((e) => e.command === 'v-delete-user' && e.decision === 'dry_run')).toBe(true);
      expect(parsedAudit.events.some((e) => e.command === 'v-delete-user' && e.decision === 'allow')).toBe(true);
    });

    it('persists hestia_manage_toolsets state across HTTP requests and returns ok=false with rejectedToolsets for blocked mutations', async () => {
      const registry = TargetRegistry.fromEnv({});
      const sharedExecutor = createHestiaExecutor({ registry });
      const sharedToolsetState = new Set<ToolsetName>(registry.getEnabledToolsets());
      cleanups.push(() => sharedExecutor.close());

      const srv = await startHttpMcpServer({
        host: '127.0.0.1',
        port: 0,
        authToken: TEST_HTTP_TOKEN,
        createServer: () =>
          createHestiaMcpServer({
            registry,
            serverVersion: '1.3.0-test',
            sharedExecutor,
            sharedToolsetState,
            closeExecutorOnServerClose: false,
          }),
      });
      servers.push(srv);

      // 1. Initial tools/list in dynamic basic mode excludes diagnostics
      const initialListRpc = await postMcpRpc(srv.url, 1, 'tools/list', {});
      const initialTools =
        (initialListRpc.message?.['result'] as { tools?: Array<{ name: string }> })?.tools ?? [];
      const initialNames = initialTools.map((t) => t.name);
      expect(initialNames).toContain('hestia_manage_toolsets');
      expect(initialNames).not.toContain('hestia_backup_archive_inspect');

      // 2. Enabling mutations under basic read-only policy returns ok=false and rejectedToolsets
      const mutRejectRpc = await postMcpRpc(srv.url, 2, 'tools/call', {
        name: 'hestia_manage_toolsets',
        arguments: { action: 'enable', toolsets: ['mutations'] },
      });
      const mutRejectRes = mutRejectRpc.message?.['result'] as {
        isError?: boolean;
        structuredContent?: {
          ok?: boolean;
          reasonCode?: string;
          rejectedToolsets?: string[];
          mutationsBlockedByPolicy?: boolean;
          mutationsEnabledCount?: number;
        };
      };
      expect(mutRejectRes.isError).toBe(true);
      expect(mutRejectRes.structuredContent?.ok).toBe(false);
      expect(mutRejectRes.structuredContent?.reasonCode).toBe('MUTATIONS_BLOCKED_BY_POLICY');
      expect(mutRejectRes.structuredContent?.rejectedToolsets).toEqual(['mutations']);
      expect(mutRejectRes.structuredContent?.mutationsBlockedByPolicy).toBe(true);
      expect(mutRejectRes.structuredContent?.mutationsEnabledCount).toBe(0);

      // 3. Enable diagnostics on HTTP POST #3 -> persists into sharedToolsetState
      const enableDiagRpc = await postMcpRpc(srv.url, 3, 'tools/call', {
        name: 'hestia_manage_toolsets',
        arguments: { action: 'enable', toolsets: ['diagnostics'] },
      });
      const enableDiagRes = enableDiagRpc.message?.['result'] as {
        isError?: boolean;
        structuredContent?: { ok?: boolean; changedTools?: string[] };
      };
      expect(enableDiagRes.isError).not.toBe(true);
      expect(enableDiagRes.structuredContent?.ok).toBe(true);
      expect(enableDiagRes.structuredContent?.changedTools).toContain('hestia_backup_archive_inspect');

      // 4. Subsequent HTTP POST #4 tools/list still exposes diagnostics tools
      const afterEnableListRpc = await postMcpRpc(srv.url, 4, 'tools/list', {});
      const afterEnableTools =
        (afterEnableListRpc.message?.['result'] as { tools?: Array<{ name: string }> })?.tools ?? [];
      expect(afterEnableTools).toHaveLength(initialTools.length + 6);
      expect(afterEnableTools.map((t) => t.name)).toContain('hestia_backup_archive_inspect');

      // 5. Disable diagnostics on HTTP POST #5 -> reverts on POST #6
      const disableDiagRpc = await postMcpRpc(srv.url, 5, 'tools/call', {
        name: 'hestia_manage_toolsets',
        arguments: { action: 'disable', toolsets: ['diagnostics'] },
      });
      expect((disableDiagRpc.message?.['result'] as { isError?: boolean })?.isError).not.toBe(true);

      const afterDisableListRpc = await postMcpRpc(srv.url, 6, 'tools/list', {});
      const afterDisableTools =
        (afterDisableListRpc.message?.['result'] as { tools?: Array<{ name: string }> })?.tools ?? [];
      expect(afterDisableTools).toHaveLength(initialTools.length);
      expect(afterDisableTools.map((t) => t.name)).not.toContain('hestia_backup_archive_inspect');
    });
  });

  describe('McpLogBridge, HTTP secret redaction, outputSchemas, and prompt completions', () => {
    it('redacts HESTIACP_HTTP_AUTH_TOKEN in collectAllSecrets and emits notifications/message via wired McpLogBridge', async () => {
      const registry = TargetRegistry.fromEnv({
        HESTIACP_API_URL: 'https://panel.example.com:8083',
        HESTIACP_ACCESS_KEY: 'api-access-secret-123',
        HESTIACP_SECRET_KEY: 'api-secret-value-456',
        HESTIACP_HTTP_ENABLED: 'true',
        HESTIACP_HTTP_AUTH_TOKEN: TEST_HTTP_TOKEN,
        HESTIACP_TOOLSETS: 'all',
      });

      const secrets = collectAllSecrets(registry);
      expect(secrets).toContain(TEST_HTTP_TOKEN);
      expect(secrets).toContain('api-access-secret-123');
      expect(secrets).toContain('api-secret-value-456');

      const server = createHestiaMcpServer({
        registry,
        serverVersion: '1.3.0-test',
        transportFactory: (target) => ({
          kind: 'api',
          targetId: target.id,
          async detectVersion() {
            return '1.10.10';
          },
          async execute() {
            throw new Error(`upstream failed with ${TEST_HTTP_TOKEN}`);
          },
        }),
      });
      const client = new Client({ name: 'log-bridge-test', version: '1.0.0' });
      const [cTransport, sTransport] = InMemoryTransport.createLinkedPair();
      await server.connect(sTransport);
      await client.connect(cTransport);
      cleanups.push(async () => {
        await client.close();
        await server.close();
      });

      const notifications: Array<{ level: string; logger?: string; data: unknown }> = [];
      client.setNotificationHandler('notifications/message', (notif) => {
        notifications.push({
          level: notif.params.level,
          logger: notif.params.logger,
          data: notif.params.data,
        });
      });

      await client.setLoggingLevel('info');

      // Target denial inside executor + transport error should emit redacted notifications/message
      await client.callTool({
        name: 'hestia_list_users',
        arguments: { targetId: 'missing-target' },
      });
      await client.callTool({
        name: 'hestia_list_users',
        arguments: {},
      });

      await new Promise((r) => setTimeout(r, 25));
      expect(notifications.length).toBeGreaterThanOrEqual(2);
      const serialized = JSON.stringify(notifications);
      expect(serialized).not.toContain(TEST_HTTP_TOKEN);
      expect(serialized).toContain(REDACTED_MARKER);
    });

    it('wires new TOOL_OUTPUT_SCHEMAS and completes HOST_SYSTEMD_UNITS, PromptFocusSchema, and PromptServerProfileSchema', async () => {
      const sshTarget = makeSshTarget();
      const registry = TargetRegistry.fromTargets(sshTarget.policy, [sshTarget], {
        env: { HESTIACP_TOOLSETS: 'all' },
      });
      const server = createHestiaMcpServer({
        registry,
        serverVersion: '1.3.0-test',
        transportFactory: () => ({
          kind: 'ssh',
          targetId: sshTarget.id,
          async detectVersion() {
            return '1.10.10';
          },
          async execute() {
            return {
              ok: true,
              transport: 'ssh',
              targetId: sshTarget.id,
              command: 'v-list-sys-info',
              exitCode: 0,
              exitCodeInfo: getHestiaExitCode(0),
              stdout: '{}',
              stderr: '',
              truncated: false,
              durationMs: 1,
            };
          },
          async runStaticHealthCheck(req) {
            return {
              ok: true,
              checkId: req.checkId,
              targetId: sshTarget.id,
              transport: 'ssh',
              exitCode: 0,
              summary: 'ok',
              stdout: [
                '---SOCKETS---',
                'tcp LISTEN 0 128 127.0.0.1:3306 0.0.0.0:* users:(("mariadbd",pid=100,fd=10))',
                '---FILELESS---',
                '---KTHREAD_MASQ---',
                '---LD_PRELOAD---',
                'NONE',
                '---TMP_EXEC---',
                '---UPLOADS_PHP---',
                '---PERSISTENCE_48H---',
              ].join('\n'),
              stderr: '',
              truncated: false,
              durationMs: 2,
            };
          },
        }),
      });

      const client = new Client({ name: 'schema-complete-test', version: '1.0.0' });
      const [cTransport, sTransport] = InMemoryTransport.createLinkedPair();
      await server.connect(sTransport);
      await client.connect(cTransport);
      cleanups.push(async () => {
        await client.close();
        await server.close();
      });

      const listed = await client.listTools();
      for (const toolName of [
        'hestia_search_commands',
        'hestia_describe_command',
        'hestia_get_guide',
        'hestia_threat_hunt_snapshot',
        'hestia_get_capabilities',
      ] as const) {
        const found = listed.tools.find((t) => t.name === toolName);
        expect(found?.outputSchema?.type, `${toolName} outputSchema`).toBe('object');
      }
      expect(TOOL_OUTPUT_SCHEMAS.hestia_manage_toolsets).toBeDefined();

      // Call each tool and verify MCP SDK structuredContent validation succeeds
      const searchRes = await client.callTool({
        name: 'hestia_search_commands',
        arguments: { query: 'users', limit: 5 },
      });
      expect(searchRes.isError).not.toBe(true);

      const describeOk = await client.callTool({
        name: 'hestia_describe_command',
        arguments: { command: 'v-list-users' },
      });
      expect(describeOk.isError).not.toBe(true);

      const describeErr = await client.callTool({
        name: 'hestia_describe_command',
        arguments: { command: 'v-does-not-exist' },
      });
      expect(describeErr.isError).toBe(true);

      const guideList = await client.callTool({
        name: 'hestia_get_guide',
        arguments: {},
      });
      expect(guideList.isError).not.toBe(true);

      const guideErr = await client.callTool({
        name: 'hestia_get_guide',
        arguments: { topic: 'nonexistent-guide-topic' },
      });
      expect(guideErr.isError).toBe(true);

      const threatHunt = await client.callTool({
        name: 'hestia_threat_hunt_snapshot',
        arguments: {},
      });
      expect(threatHunt.isError).not.toBe(true);
      expect((threatHunt.structuredContent as { findingsCount?: number })?.findingsCount).toBe(0);

      // Prompt completions for unit, focus, and profile
      const unitComplete = await client.complete({
        ref: { type: 'ref/prompt', name: 'hestia_host_triage' },
        argument: { name: 'unit', value: 'ng' },
      });
      expect(unitComplete.completion.values).toContain('nginx');

      const focusComplete = await client.complete({
        ref: { type: 'ref/prompt', name: 'hestia_hardening_review' },
        argument: { name: 'focus', value: 'SSH,' },
      });
      expect(focusComplete.completion.values).toContain('SSH,FW');
      expect(focusComplete.completion.values).not.toContain('SSH,SSH');

      const profileComplete = await client.complete({
        ref: { type: 'ref/prompt', name: 'hestia_guided_hardening_wizard' },
        argument: { name: 'profile', value: 'cloud' },
      });
      expect(profileComplete.completion.values).toEqual(['cloudflare_origin']);

      const ctrlComplete = await client.complete({
        ref: { type: 'ref/prompt', name: 'hestia_host_triage' },
        argument: { name: 'unit', value: 'nginx\n' },
      });
      expect(ctrlComplete.completion.values).toEqual([]);
    });
  });

  describe('CLI init, doctor, and audit subcommand', () => {
    it('init defaults basic to dynamic, supports --client antigravity and windsurf, and emits --http configs', () => {
      // basic defaults to dynamic
      let basicOut = '';
      expect(
        runInitCli({
          argv: ['--mode', 'basic', '--json'],
          serverVersion: '1.3.0',
          stdout: (s) => {
            basicOut += s;
          },
        }),
      ).toBe(0);
      const basicParsed = JSON.parse(basicOut) as InitReport;
      expect(basicParsed.toolsetsValue).toBe('dynamic');
      expect(basicParsed.toolsets).toEqual(['core', 'knowledge']);
      expect(basicParsed.http).toBe(false);

      // antigravity + --http
      let agHttpOut = '';
      expect(
        runInitCli({
          argv: ['--mode', 'pro', '--client', 'antigravity', '--http', '--json'],
          serverVersion: '1.3.0',
          stdout: (s) => {
            agHttpOut += s;
          },
        }),
      ).toBe(0);
      const agParsed = JSON.parse(agHttpOut) as InitReport;
      expect(agParsed.client).toBe('antigravity');
      expect(agParsed.http).toBe(true);
      expect(agParsed.envPlaceholders.HESTIACP_HTTP_ENABLED).toBe('true');
      expect(agParsed.envPlaceholders.HESTIACP_HTTP_AUTH_TOKEN).toBe('${HESTIACP_HTTP_AUTH_TOKEN}');
      expect(agParsed.mcpConfig).toEqual({
        mcpServers: {
          hestiacp: {
            type: 'http',
            url: 'http://127.0.0.1:3100/mcp',
            headers: {
              Authorization: 'Bearer ${HESTIACP_HTTP_AUTH_TOKEN}',
            },
          },
        },
      });

      // windsurf stdio + vscode --http + codex --http
      let wsOut = '';
      expect(
        runInitCli({
          argv: ['--mode', 'medium', '--client', 'windsurf', '--json'],
          serverVersion: '1.3.0',
          stdout: (s) => {
            wsOut += s;
          },
        }),
      ).toBe(0);
      const wsParsed = JSON.parse(wsOut) as InitReport;
      expect(wsParsed.client).toBe('windsurf');
      expect(wsParsed.mcpConfig).toHaveProperty('mcpServers.hestiacp.command', 'npx');

      let vsHttpOut = '';
      expect(
        runInitCli({
          argv: ['--mode', 'pro', '--client', 'vscode', '--http', '--json'],
          serverVersion: '1.3.0',
          stdout: (s) => {
            vsHttpOut += s;
          },
        }),
      ).toBe(0);
      const vsParsed = JSON.parse(vsHttpOut) as InitReport;
      expect(vsParsed.mcpConfig).toHaveProperty('servers.hestiacp.type', 'http');
      expect(vsParsed.mcpConfig).toHaveProperty('servers.hestiacp.url', 'http://127.0.0.1:3100/mcp');

      let codexHttpOut = '';
      expect(
        runInitCli({
          argv: ['--mode', 'pro', '--client', 'codex', '--http'],
          serverVersion: '1.3.0',
          stdout: (s) => {
            codexHttpOut += s;
          },
        }),
      ).toBe(0);
      expect(codexHttpOut).toContain('url = "http://127.0.0.1:3100/mcp"');
      expect(codexHttpOut).toContain('Authorization = "Bearer ${HESTIACP_HTTP_AUTH_TOKEN}"');
      expect(codexHttpOut).not.toContain('\u2014');
    });

    it('doctor validates HTTP config/token, SSH binary on PATH, and sudo -n readiness during --probe', async () => {
      // 1. Weak HTTP token fails doctor and security audit without leaking token
      let weakOut = '';
      const weakCode = await runDoctorCli({
        argv: ['--json', '--security'],
        env: {
          HESTIACP_HTTP_ENABLED: 'true',
          HESTIACP_HTTP_AUTH_TOKEN: 'too-short-secret-token',
        },
        serverVersion: '1.3.0',
        platform: 'win32',
        stdout: (s) => {
          weakOut += s;
        },
      });
      expect(weakCode).toBe(1);
      expect(weakOut).not.toContain('too-short-secret-token');
      const weakReport = JSON.parse(weakOut) as DoctorReport;
      expect(weakReport.checks.find((c) => c.name === 'http')?.ok).toBe(false);
      expect(
        weakReport.securityChecks?.find((c) => c.name === 'security:httpAuthToken')?.status,
      ).toBe('fail');

      // 2. Valid HTTP token on non-loopback warns on bind host and passes
      let validHttpOut = '';
      const validHttpCode = await runDoctorCli({
        argv: ['--json', '--security'],
        env: {
          HESTIACP_MODE: 'pro',
          HESTIACP_HTTP_ENABLED: 'true',
          HESTIACP_HTTP_HOST: '0.0.0.0',
          HESTIACP_HTTP_PORT: '3100',
          HESTIACP_HTTP_AUTH_TOKEN: TEST_HTTP_TOKEN,
        },
        serverVersion: '1.3.0',
        platform: 'win32',
        stdout: (s) => {
          validHttpOut += s;
        },
      });
      expect(validHttpCode).toBe(0);
      expect(validHttpOut).not.toContain(TEST_HTTP_TOKEN);
      const validHttpReport = JSON.parse(validHttpOut) as DoctorReport;
      expect(validHttpReport.checks.find((c) => c.name === 'http')?.ok).toBe(true);
      expect(
        validHttpReport.securityChecks?.find((c) => c.name === 'security:httpBindHost')?.status,
      ).toBe('warn');

      // 3. SSH binary PATH check fails when PATH is empty and passes when ssh binary exists
      const binDir = makeTempDir('hestia-bin-');
      const fakeSsh = path.join(binDir, process.platform === 'win32' ? 'ssh.exe' : 'ssh');
      writeFileSync(fakeSsh, '#!/bin/sh\nexit 0\n', { mode: 0o755 });

      const sshTarget = makeSshTarget();
      const sshRegistry = TargetRegistry.fromTargets(sshTarget.policy, [sshTarget]);

      let noPathOut = '';
      const noPathCode = await runDoctorCli({
        argv: ['--json'],
        env: { PATH: '' },
        registry: sshRegistry,
        serverVersion: '1.3.0',
        stdout: (s) => {
          noPathOut += s;
        },
      });
      expect(noPathCode).toBe(1);
      const noPathReport = JSON.parse(noPathOut) as DoctorReport;
      expect(noPathReport.checks.find((c) => c.name === 'sshBinary')?.ok).toBe(false);

      // 4. --probe verifies sudo -n readiness (ready vs not ready)
      let sudoFailOut = '';
      const sudoFailCode = await runDoctorCli({
        argv: ['--json', '--probe'],
        env: { PATH: binDir },
        registry: sshRegistry,
        serverVersion: '1.3.0',
        transportFactory: (cfg) =>
          new SshHestiaTransport(cfg as SshTargetConfig, async (_file, argv) => {
            const cmd = argv[argv.length - 1] ?? '';
            if (cmd.includes('hestia.conf')) {
              return { exitCode: 0, stdout: "VERSION='1.10.10'\n", stderr: '' };
            }
            if (cmd.includes('v-list-sys-info')) {
              return { exitCode: 1, stdout: '', stderr: 'sudo: a password is required' };
            }
            return { exitCode: 0, stdout: '', stderr: '' };
          }),
        stdout: (s) => {
          sudoFailOut += s;
        },
      });
      expect(sudoFailCode).toBe(0);
      const sudoFailReport = JSON.parse(sudoFailOut) as DoctorReport;
      expect(sudoFailReport.checks.find((c) => c.name === 'sshBinary')?.ok).toBe(true);
      expect(sudoFailReport.targets[0]?.probe?.sudoReady).toBe(false);
      expect(sudoFailReport.targets[0]?.probe?.sudoDetail).toContain('password is required');
      expect(sudoFailReport.targets[0]?.probe?.notes?.join(' ')).toContain('--print-sudoers');
    });

    it('runAuditCli inspects HESTIACP_AUDIT_LOG, supports --tail/--json, rejects symlinks, and detects chain tampering', () => {
      // 1. Missing HESTIACP_AUDIT_LOG fails
      let missingErr = '';
      expect(
        runAuditCli({
          argv: [],
          env: {},
          stderr: (s) => {
            missingErr += s;
          },
        }),
      ).toBe(1);
      expect(missingErr).toContain('HESTIACP_AUDIT_LOG');

      const dir = makeTempDir('hestia-audit-cli-');
      const logPath = path.join(dir, 'audit.jsonl');
      const logger = new AuditLogger({
        filePath: logPath,
        skipPosixPermissionCheck: true,
      });

      for (let i = 1; i <= 4; i += 1) {
        logger.record({
          timestamp: `2026-12-05T00:00:0${i}.000Z`,
          targetId: 'default',
          tool: `hestia_tool_${i}`,
          command: 'v-list-users',
          risk: 'read',
          decision: 'allow',
          argsHash: computeArgsHash(['json']),
          redactedArgs: ['json'],
          exitCode: 0,
          ok: true,
          durationMs: i * 10,
        });
      }

      // 2. --tail 2 --json verifies full 4-entry chain and returns last 2 entries
      let jsonOut = '';
      const okCode = runAuditCli({
        argv: ['--tail', '2', '--json'],
        env: { HESTIACP_AUDIT_LOG: logPath },
        stdout: (s) => {
          jsonOut += s;
        },
      });
      expect(okCode).toBe(0);
      const parsed = JSON.parse(jsonOut) as {
        ok: boolean;
        totalEvents: number;
        returnedEvents: number;
        chainIntegrity: { valid: boolean; checkedCount: number };
        events: Array<{ tool: string }>;
      };
      expect(parsed.ok).toBe(true);
      expect(parsed.totalEvents).toBe(4);
      expect(parsed.returnedEvents).toBe(2);
      expect(parsed.chainIntegrity.valid).toBe(true);
      expect(parsed.chainIntegrity.checkedCount).toBe(4);
      expect(parsed.events.map((e) => e.tool)).toEqual(['hestia_tool_3', 'hestia_tool_4']);

      // 3. Symlink audit log is rejected
      const linkPath = path.join(dir, 'audit-link.jsonl');
      let symlinkCreated = false;
      try {
        symlinkSync(logPath, linkPath);
        symlinkCreated = true;
      } catch {
        symlinkCreated = false;
      }
      if (symlinkCreated) {
        let symErr = '';
        expect(
          runAuditCli({
            argv: [],
            env: { HESTIACP_AUDIT_LOG: linkPath },
            stderr: (s) => {
              symErr += s;
            },
          }),
        ).toBe(1);
        expect(symErr).toContain('regular non-symlink file');
      }

      // 4. Tampered JSONL entry fails hash chain verification with exit 1
      const lines = readFileSync(logPath, 'utf8').trim().split('\n');
      const tamperedEntry = JSON.parse(lines[1]!) as Record<string, unknown>;
      tamperedEntry['tool'] = 'hestia_tampered_tool';
      lines[1] = JSON.stringify(tamperedEntry);
      writeFileSync(logPath, `${lines.join('\n')}\n`, 'utf8');

      let tamperJson = '';
      const tamperCode = runAuditCli({
        argv: ['--json'],
        env: { HESTIACP_AUDIT_LOG: logPath },
        stdout: (s) => {
          tamperJson += s;
        },
      });
      expect(tamperCode).toBe(1);
      const tamperParsed = JSON.parse(tamperJson) as {
        ok: boolean;
        chainIntegrity: { valid: boolean; brokenIndex?: number };
      };
      expect(tamperParsed.ok).toBe(false);
      expect(tamperParsed.chainIntegrity.valid).toBe(false);
      expect(tamperParsed.chainIntegrity.brokenIndex).toBe(1);
    });
  });
});
