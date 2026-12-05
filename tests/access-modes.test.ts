import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import type {
  CallToolResult,
  ElicitRequestFormParams,
  ElicitResult,
} from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { getHestiaExitCode } from '../src/catalog/exit-codes.js';
import {
  runDoctorCli,
  type DoctorReport,
  type DoctorSudoersReport,
} from '../src/cli/doctor.js';
import {
  formatInteractiveModePicker,
  parseInteractiveModeChoice,
  runInitCli,
  runInitCliAsync,
  type InitReport,
} from '../src/cli/init.js';
import { loadEnvConfig, type TargetConfig } from '../src/config/env.js';
import {
  ACCESS_MODES,
  ACCESS_MODE_SPECS,
  deriveAccessModeFromPolicy,
  formatAccessModesTable,
  parseAccessMode,
  resolveModePolicy,
  type AccessMode,
} from '../src/config/modes.js';
import { loadServersFile } from '../src/config/servers-file.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import { createDefaultPlatformProfile } from '../src/platform/profile.js';
import { createHestiaMcpServer } from '../src/server.js';
import { createHestiaExecutor } from '../src/tools/executor.js';
import type {
  ExecutionRequest,
  ExecutionResult,
  HestiaTransport,
} from '../src/transport/types.js';

function createMockTransport(options: {
  detectedVersion?: string | null;
  handler?: (req: ExecutionRequest) => Partial<ExecutionResult>;
} = {}): {
  readonly requests: ExecutionRequest[];
  readonly factory: (target: TargetConfig) => HestiaTransport;
} {
  const requests: ExecutionRequest[] = [];
  const factory = (target: TargetConfig): HestiaTransport => ({
    kind: target.transport,
    targetId: target.id,
    async detectVersion(): Promise<string | null> {
      return options.detectedVersion === undefined ? '1.10.10' : options.detectedVersion;
    },
    async getPlatformProfile() {
      const profile = createDefaultPlatformProfile();
      return {
        ...profile,
        toolkit: {
          installed: true,
          version: '1.0.0',
        },
      };
    },
    async execute(request: ExecutionRequest): Promise<ExecutionResult> {
      requests.push(request);
      const custom = options.handler?.(request);
      const exitCode = custom?.exitCode ?? 0;
      return {
        ok: custom?.ok ?? exitCode === 0,
        transport: target.transport,
        targetId: target.id,
        command: request.command.name,
        exitCode,
        exitCodeInfo: getHestiaExitCode(exitCode),
        stdout: custom?.stdout ?? '{"status":"ok"}',
        stderr: custom?.stderr ?? '',
        parsedJson: custom?.parsedJson,
        truncated: custom?.truncated ?? false,
        durationMs: custom?.durationMs ?? 5,
      };
    },
  });

  return { requests, factory };
}

function baseApiEnv(extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  return {
    HESTIACP_TRANSPORT: 'api',
    HESTIACP_API_URL: 'https://panel.example.com:8083',
    HESTIACP_ACCESS_KEY: 'mock-access-key-12345',
    HESTIACP_SECRET_KEY: 'mock-secret-key-67890',
    ...extra,
  };
}

describe('access modes (basic, medium, pro, ultra)', () => {
  const cleanups: Array<() => Promise<void>> = [];
  const tempDirs: string[] = [];

  afterEach(async () => {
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

  function makeTempDir(prefix = 'hestia-modes-'): string {
    const dir = mkdtempSync(path.join(tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  async function setupModeClient(options: {
    env: NodeJS.ProcessEnv;
    elicitationHandler?: (params: ElicitRequestFormParams) => ElicitResult;
  }) {
    const loaded = loadEnvConfig(options.env);
    const registry = TargetRegistry.fromEnv(options.env);
    const mock = createMockTransport();
    const server = createHestiaMcpServer({
      registry,
      transportFactory: mock.factory,
      serverVersion: '1.2.1-test',
    });

    const client = new Client(
      {
        name: 'hestiacp-modes-test-client',
        version: '1.2.1',
      },
      options.elicitationHandler
        ? {
            capabilities: {
              elicitation: { form: {} },
            },
          }
        : undefined,
    );

    if (options.elicitationHandler) {
      const elicitHandler = options.elicitationHandler;
      client.setRequestHandler('elicitation/create', async (request) =>
        elicitHandler(request.params as ElicitRequestFormParams),
      );
    }

    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);
    await client.connect(clientTransport);

    cleanups.push(async () => {
      await client.close();
      await server.close();
    });

    return { loaded, registry, mock, client };
  }

  describe('modes catalog and policy derivation', () => {
    it('resolves exact flags for all four modes and derives canonical or custom postures', () => {
      expect(ACCESS_MODES).toEqual(['basic', 'medium', 'pro', 'ultra']);
      expect(resolveModePolicy('basic')).toEqual({
        allowWrite: false,
        allowDestructive: false,
        allowSystem: false,
      });
      expect(resolveModePolicy('medium')).toEqual({
        allowWrite: true,
        allowDestructive: false,
        allowSystem: false,
      });
      expect(resolveModePolicy('pro')).toEqual({
        allowWrite: true,
        allowDestructive: false,
        allowSystem: true,
      });
      expect(resolveModePolicy('ultra')).toEqual({
        allowWrite: true,
        allowDestructive: true,
        allowSystem: true,
      });

      for (const mode of ACCESS_MODES) {
        const spec = ACCESS_MODE_SPECS[mode];
        expect(spec.mode).toBe(mode);
        expect(spec.riskFlags).toEqual(resolveModePolicy(mode));
        expect(deriveAccessModeFromPolicy(spec.riskFlags)).toBe(mode);
        expect(spec.purpose.length).toBeGreaterThan(20);
        expect(spec.riskProfile.length).toBeGreaterThan(20);
        expect(spec.recommendedFor.length).toBeGreaterThan(20);
        expect(spec.recommended).toBe(mode === 'pro');
        expect(spec.description).not.toContain('\u2014');
        expect(spec.purpose).not.toContain('\u2014');
        expect(spec.riskProfile).not.toContain('\u2014');
        expect(spec.recommendedFor).not.toContain('\u2014');
      }

      expect(ACCESS_MODE_SPECS.basic.purpose.toLowerCase()).toContain('read-only audit');
      expect(ACCESS_MODE_SPECS.medium.purpose.toLowerCase()).toContain('daily hosting writes');
      expect(ACCESS_MODE_SPECS.pro.description.toLowerCase()).toContain('recommended for sysadmins');
      expect(ACCESS_MODE_SPECS.pro.purpose.toLowerCase()).toContain('guided hardening');
      expect(ACCESS_MODE_SPECS.ultra.purpose.toLowerCase()).toContain('apt security upgrades');

      expect(
        deriveAccessModeFromPolicy({
          allowWrite: false,
          allowDestructive: true,
          allowSystem: false,
        }),
      ).toBe('custom');

      expect(parseAccessMode(' PRO ', '--mode')).toBe('pro');
      expect(() => parseAccessMode('root', 'HESTIACP_MODE')).toThrow(/basic, medium, pro, ultra/);

      const table = formatAccessModesTable();
      for (const mode of ACCESS_MODES) {
        expect(table).toContain(mode);
      }
      expect(table).toContain('Purpose:');
      expect(table).toContain('Risk profile:');
      expect(table).toContain('Recommended for:');
      expect(table).not.toContain('\u2014');
    });
  });

  describe('env, conflict detection, HESTIACP_REQUIRE_MODE, and servers.json policy.mode', () => {
    it('preserves fail-closed basic default when HESTIACP_MODE is unset and enforces HESTIACP_REQUIRE_MODE', () => {
      const unsetLoaded = loadEnvConfig(baseApiEnv());
      expect(unsetLoaded.accessMode).toBe('basic');
      expect(unsetLoaded.accessModeExplicit).toBe(false);
      expect(unsetLoaded.dynamicToolsets).toBe(true);
      expect([...unsetLoaded.enabledToolsets]).toEqual(['core', 'knowledge']);
      expect(unsetLoaded.defaultPolicy.allowWrite).toBe(false);
      expect(unsetLoaded.defaultPolicy.allowSystem).toBe(false);
      expect(unsetLoaded.defaultPolicy.allowDestructive).toBe(false);

      const unsetRegistry = TargetRegistry.fromEnv(baseApiEnv());
      expect(unsetRegistry.accessMode).toBe('basic');
      expect(unsetRegistry.accessModeExplicit).toBe(false);
      expect(unsetRegistry.getAccessMode()).toBe('basic');
      expect(unsetRegistry.isAccessModeExplicit()).toBe(false);

      expect(() =>
        loadEnvConfig(baseApiEnv({ HESTIACP_REQUIRE_MODE: 'true' })),
      ).toThrow(/HESTIACP_REQUIRE_MODE=true requires HESTIACP_MODE/i);

      const requiredOk = loadEnvConfig(
        baseApiEnv({ HESTIACP_REQUIRE_MODE: 'true', HESTIACP_MODE: 'medium' }),
      );
      expect(requiredOk.accessMode).toBe('medium');
      expect(requiredOk.accessModeExplicit).toBe(true);
      expect(requiredOk.defaultPolicy.allowWrite).toBe(true);
    });

    it('rejects conflicting HESTIACP_MODE and legacy HESTIACP_ALLOW_* flags', () => {
      expect(() =>
        loadEnvConfig(
          baseApiEnv({
            HESTIACP_MODE: 'basic',
            HESTIACP_ALLOW_WRITE: 'true',
          }),
        ),
      ).toThrow(/Configuration conflict.*HESTIACP_MODE=basic.*HESTIACP_ALLOW_WRITE=true/i);

      expect(() =>
        loadEnvConfig(
          baseApiEnv({
            HESTIACP_MODE: 'medium',
            HESTIACP_ALLOW_WRITE: 'false',
          }),
        ),
      ).toThrow(/Configuration conflict.*HESTIACP_MODE=medium.*HESTIACP_ALLOW_WRITE=false/i);

      expect(() =>
        loadEnvConfig(
          baseApiEnv({
            HESTIACP_MODE: 'pro',
            HESTIACP_ALLOW_DESTRUCTIVE: 'true',
          }),
        ),
      ).toThrow(/Configuration conflict.*HESTIACP_MODE=pro.*HESTIACP_ALLOW_DESTRUCTIVE=true/i);

      expect(() =>
        loadEnvConfig(
          baseApiEnv({
            HESTIACP_MODE: 'ultra',
            HESTIACP_ALLOW_SYSTEM: 'false',
          }),
        ),
      ).toThrow(/Configuration conflict.*HESTIACP_MODE=ultra.*HESTIACP_ALLOW_SYSTEM=false/i);

      // Agreeing legacy flags are permitted cleanly.
      const matching = loadEnvConfig(
        baseApiEnv({
          HESTIACP_MODE: 'medium',
          HESTIACP_ALLOW_WRITE: 'true',
          HESTIACP_ALLOW_SYSTEM: 'false',
        }),
      );
      expect(matching.accessMode).toBe('medium');
      expect(matching.accessModeExplicit).toBe(true);
    });

    it('resolves policy.mode in servers.json and rejects conflicting per-target flags', () => {
      const dir = makeTempDir();
      const filePath = path.join(dir, 'servers.json');
      writeFileSync(
        filePath,
        JSON.stringify({
          defaultTarget: 'ops-node',
          targets: {
            'ops-node': {
              transport: 'ssh',
              host: 'ops.example.test',
              user: 'hestia-mcp',
              sshExecMode: 'sudo',
              policy: {
                mode: 'pro',
              },
            },
            'ro-node': {
              transport: 'ssh',
              host: 'ro.example.test',
              user: 'hestia-mcp',
              sshExecMode: 'sudo',
            },
          },
        }),
        'utf8',
      );
      if (process.platform !== 'win32') {
        chmodSync(filePath, 0o600);
      }

      const loaded = loadServersFile(filePath, {
        basePolicy: loadEnvConfig({}).defaultPolicy,
        skipPosixPermissionCheck: true,
      });
      const opsTarget = loaded.targets.find((t) => t.id === 'ops-node')!;
      const roTarget = loaded.targets.find((t) => t.id === 'ro-node')!;

      expect(opsTarget.policy.mode).toBe('pro');
      expect(opsTarget.policy.allowWrite).toBe(true);
      expect(opsTarget.policy.allowSystem).toBe(true);
      expect(opsTarget.policy.allowDestructive).toBe(false);
      // Unset profile policy remains fail-closed.
      expect(roTarget.policy.allowWrite).toBe(false);
      expect(roTarget.policy.allowSystem).toBe(false);
      expect(roTarget.policy.allowDestructive).toBe(false);

      const conflictPath = path.join(dir, 'conflict.json');
      writeFileSync(
        conflictPath,
        JSON.stringify({
          targets: {
            bad: {
              transport: 'ssh',
              host: 'bad.example.test',
              user: 'hestia-mcp',
              policy: {
                mode: 'basic',
                allowWrite: true,
              },
            },
          },
        }),
        'utf8',
      );
      expect(() =>
        loadServersFile(conflictPath, {
          basePolicy: loadEnvConfig({}).defaultPolicy,
          skipPosixPermissionCheck: true,
        }),
      ).toThrow(/policy\.mode "basic".*allowWrite=true/i);
    });
  });

  describe('end-to-end MCP tool surface and policy enforcement across all 4 modes', () => {
    it('basic: blocks write/system/destructive tools and direct policy execution', async () => {
      const { loaded, registry, mock, client } = await setupModeClient({
        env: baseApiEnv({ HESTIACP_MODE: 'basic' }),
      });

      expect(loaded.accessMode).toBe('basic');
      expect(registry.accessMode).toBe('basic');
      expect(registry.accessModeExplicit).toBe(true);

      const tools = await client.listTools();
      const names = tools.tools.map((t) => t.name);

      expect(names).toContain('hestia_list_users');
      expect(names).not.toContain('hestia_add_web_domain');
      expect(names).not.toContain('hestia_update_firewall');
      expect(names).not.toContain('hestia_delete_user');
      expect(names).not.toContain('hestia_run_write');
      expect(names).not.toContain('hestia_run_system');
      expect(names).not.toContain('hestia_run_destructive');

      await expect(
        client.callTool({
          name: 'hestia_add_web_domain',
          arguments: { user: 'alice', domain: 'example.com', dryRun: true },
        }),
      ).rejects.toThrow();

      // Also prove executor policy enforcement directly rejects write/system/destructive.
      const executor = createHestiaExecutor({ registry, transportFactory: mock.factory });
      for (const [commandName, expectedRisk, rawArgs] of [
        ['v-add-web-domain', 'write', ['alice', 'example.com']],
        ['v-update-firewall', 'system', []],
        ['v-delete-user', 'destructive', ['alice']],
      ] as const) {
        const res = await executor.execute({
          commandName,
          rawArgs: [...rawArgs],
          expectedRisk,
          dryRun: true,
        });
        expect(res.isError).toBe(true);
        expect(JSON.stringify(res)).toContain('RISK_NOT_ALLOWED');
      }
      expect(mock.requests).toHaveLength(0);
    });

    it('medium: allows write dryRun (hestia_add_web_domain) and hides/blocks system & destructive', async () => {
      const { loaded, registry, mock, client } = await setupModeClient({
        env: baseApiEnv({ HESTIACP_MODE: 'medium' }),
      });

      expect(loaded.accessMode).toBe('medium');
      expect(registry.accessMode).toBe('medium');

      const names = (await client.listTools()).tools.map((t) => t.name);
      expect(names).toContain('hestia_add_web_domain');
      expect(names).toContain('hestia_run_write');
      expect(names).not.toContain('hestia_update_firewall');
      expect(names).not.toContain('hestia_delete_user');
      expect(names).not.toContain('hestia_run_system');
      expect(names).not.toContain('hestia_run_destructive');

      const dryRunResult = (await client.callTool({
        name: 'hestia_add_web_domain',
        arguments: {
          user: 'alice',
          domain: 'example.com',
          dryRun: true,
        },
      })) as CallToolResult;
      expect(dryRunResult.isError).not.toBe(true);
      expect(JSON.stringify(dryRunResult)).toContain('v-add-web-domain');
      expect(mock.requests).toHaveLength(0);

      await expect(
        client.callTool({
          name: 'hestia_update_firewall',
          arguments: { dryRun: true },
        }),
      ).rejects.toThrow();

      const executor = createHestiaExecutor({ registry, transportFactory: mock.factory });
      const sysBlocked = await executor.execute({
        commandName: 'v-update-firewall',
        rawArgs: [],
        expectedRisk: 'system',
        dryRun: true,
      });
      expect(sysBlocked.isError).toBe(true);
      expect(JSON.stringify(sysBlocked)).toContain('RISK_NOT_ALLOWED');

      const destBlocked = await executor.execute({
        commandName: 'v-delete-user',
        rawArgs: ['alice'],
        expectedRisk: 'destructive',
        dryRun: true,
      });
      expect(destBlocked.isError).toBe(true);
      expect(JSON.stringify(destBlocked)).toContain('RISK_NOT_ALLOWED');
    });

    it('pro: allows write + system (hestia_update_firewall with confirmation) and hides/blocks destructive (hestia_delete_user)', async () => {
      let elicitCalls = 0;
      const { loaded, registry, mock, client } = await setupModeClient({
        env: baseApiEnv({ HESTIACP_MODE: 'pro' }),
        elicitationHandler: () => {
          elicitCalls += 1;
          return {
            action: 'accept',
            content: { confirm: true },
          };
        },
      });

      expect(loaded.accessMode).toBe('pro');
      expect(registry.accessMode).toBe('pro');

      const names = (await client.listTools()).tools.map((t) => t.name);
      expect(names).toContain('hestia_add_web_domain');
      expect(names).toContain('hestia_update_firewall');
      expect(names).toContain('hestia_run_system');
      expect(names).not.toContain('hestia_delete_user');
      expect(names).not.toContain('hestia_run_destructive');

      const writeDryRun = (await client.callTool({
        name: 'hestia_add_web_domain',
        arguments: { user: 'alice', domain: 'example.com', dryRun: true },
      })) as CallToolResult;
      expect(writeDryRun.isError).not.toBe(true);

      const sysResult = (await client.callTool({
        name: 'hestia_update_firewall',
        arguments: {},
      })) as CallToolResult;
      expect(sysResult.isError).not.toBe(true);
      expect(elicitCalls).toBe(1);
      expect(mock.requests.some((r) => r.command.name === 'v-update-firewall')).toBe(true);

      await expect(
        client.callTool({
          name: 'hestia_delete_user',
          arguments: { user: 'alice', dryRun: true },
        }),
      ).rejects.toThrow();

      const executor = createHestiaExecutor({ registry, transportFactory: mock.factory });
      const destBlocked = await executor.execute({
        commandName: 'v-delete-user',
        rawArgs: ['alice'],
        expectedRisk: 'destructive',
        dryRun: true,
      });
      expect(destBlocked.isError).toBe(true);
      expect(JSON.stringify(destBlocked)).toContain('RISK_NOT_ALLOWED');
    });

    it('ultra: enables all tiers while preserving human confirmation gates on system and destructive tools', async () => {
      let allowElicit = false;
      const { loaded, registry, mock, client } = await setupModeClient({
        env: baseApiEnv({ HESTIACP_MODE: 'ultra' }),
        elicitationHandler: () =>
          allowElicit
            ? { action: 'accept', content: { confirm: true } }
            : { action: 'decline' },
      });

      expect(loaded.accessMode).toBe('ultra');
      expect(registry.accessMode).toBe('ultra');

      const names = (await client.listTools()).tools.map((t) => t.name);
      expect(names).toContain('hestia_add_web_domain');
      expect(names).toContain('hestia_update_firewall');
      expect(names).toContain('hestia_delete_user');
      expect(names).toContain('hestia_run_destructive');

      // Declining confirmation blocks destructive execution.
      const declined = (await client.callTool({
        name: 'hestia_delete_user',
        arguments: { user: 'alice' },
      })) as CallToolResult;
      expect(declined.isError).toBe(true);
      expect(mock.requests).toHaveLength(0);

      // Accepting confirmation permits execution.
      allowElicit = true;
      const accepted = (await client.callTool({
        name: 'hestia_delete_user',
        arguments: { user: 'alice' },
      })) as CallToolResult;
      expect(accepted.isError).not.toBe(true);
      expect(mock.requests.some((r) => r.command.name === 'v-delete-user')).toBe(true);

      // Non-interactive 2-step confirmation still enforces token gate without elicitation.
      const nonInteractiveClient = await setupModeClient({
        env: baseApiEnv({
          HESTIACP_MODE: 'ultra',
          HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM: 'true',
        }),
      });
      const missingConfirm = (await nonInteractiveClient.client.callTool({
        name: 'hestia_update_firewall',
        arguments: {},
      })) as CallToolResult;
      expect(missingConfirm.isError).toBe(true);
      expect(JSON.stringify(missingConfirm)).toContain('CONFIRMATION_REQUIRED');
      expect(nonInteractiveClient.mock.requests).toHaveLength(0);
    });
  });

  describe('hestiacp-mcp init mandatory --mode and doctor integration', () => {
    it('init without --mode exits 1 and prints descriptions of basic, medium, pro, and ultra', () => {
      let stdout = '';
      let stderr = '';
      const code = runInitCli({
        argv: ['--client', 'claude'],
        serverVersion: '1.2.1',
        stdout: (s) => {
          stdout += s;
        },
        stderr: (s) => {
          stderr += s;
        },
      });

      expect(code).toBe(1);
      expect(stdout).toBe('');
      expect(stderr).toContain('--mode');
      for (const mode of ACCESS_MODES) {
        expect(stderr).toContain(mode);
      }
      expect(stderr).toContain('hestiacp-mcp init --mode');
      expect(stderr).not.toContain('\u2014');
    });

    it('init --mode emits HESTIACP_MODE, matching servers.json policy.mode, mutations toolset for medium+, and sudoers guidance', () => {
      const checkMode = (mode: AccessMode) => {
        let jsonOut = '';
        const jsonCode = runInitCli({
          argv: ['--mode', mode, '--client', 'claude', '--json'],
          serverVersion: '1.2.1',
          stdout: (s) => {
            jsonOut += s;
          },
        });
        expect(jsonCode).toBe(0);
        const report = JSON.parse(jsonOut) as InitReport;
        expect(report.mode).toBe(mode);
        expect(report.envPlaceholders.HESTIACP_MODE).toBe(mode);
        if (mode === 'basic') {
          expect(report.toolsets).not.toContain('mutations');
        } else {
          expect(report.toolsets).toContain('mutations');
        }
        const snippetTarget = (
          report.serversFileSnippet.targets as Record<string, { policy: Record<string, unknown> }>
        ).default!;
        expect(snippetTarget.policy.mode).toBe(mode);
        expect(snippetTarget.policy.allowWrite).toBe(resolveModePolicy(mode).allowWrite);
        expect(snippetTarget.policy.allowSystem).toBe(resolveModePolicy(mode).allowSystem);
        expect(snippetTarget.policy.allowDestructive).toBe(
          resolveModePolicy(mode).allowDestructive,
        );

        let humanOut = '';
        const humanCode = runInitCli({
          argv: ['--mode', mode],
          serverVersion: '1.2.1',
          stdout: (s) => {
            humanOut += s;
          },
        });
        expect(humanCode).toBe(0);
        expect(humanOut).toContain(`doctor --print-sudoers --mode ${mode}`);
        expect(humanOut).not.toContain('\u2014');
      };

      for (const mode of ACCESS_MODES) {
        checkMode(mode);
      }
    });

    it('interactive TTY mode picker renders 1-4 options, validates selections, and defaults toolsets properly', async () => {
      const pickerText = formatInteractiveModePicker();
      expect(pickerText).toContain('1) basic');
      expect(pickerText).toContain('2) medium');
      expect(pickerText).toContain('3) pro');
      expect(pickerText).toContain('4) ultra');
      expect(pickerText).toContain('Recommended for sysadmins');
      expect(pickerText).not.toContain('\u2014');

      expect(parseInteractiveModeChoice('1')).toBe('basic');
      expect(parseInteractiveModeChoice('2')).toBe('medium');
      expect(parseInteractiveModeChoice('3')).toBe('pro');
      expect(parseInteractiveModeChoice('4')).toBe('ultra');
      expect(parseInteractiveModeChoice(' PRO ')).toBe('pro');
      expect(parseInteractiveModeChoice('')).toBeNull();
      expect(parseInteractiveModeChoice('5')).toBeNull();
      expect(parseInteractiveModeChoice('root')).toBeNull();

      // Invalid attempt followed by '3' (pro) should re-prompt and resolve 'pro' with toolsets=all.
      const stdinPro = new PassThrough();
      stdinPro.end('0\ninvalid\n3\n');
      let outPro = '';
      let errPro = '';
      const proCode = await runInitCliAsync({
        argv: ['--client', 'claude'],
        serverVersion: '1.2.2',
        isTTY: true,
        stdin: stdinPro,
        stdout: (s) => {
          outPro += s;
        },
        stderr: (s) => {
          errPro += s;
        },
      });
      expect(proCode).toBe(0);
      expect(errPro).toContain('Invalid selection "0"');
      expect(errPro).toContain('Invalid selection "invalid"');
      expect(outPro).toContain('1) basic');
      expect(outPro).toContain('3) pro');
      expect(outPro).toContain('hestiacp-mcp init v1.2.2 (mode=pro, client=claude, transport=ssh, http=false, target=default, toolsets=all)');
      expect(outPro).toContain('"HESTIACP_MODE": "pro"');
      expect(outPro).toContain('"HESTIACP_TOOLSETS": "all"');
      expect(outPro).not.toContain('\u2014');
      expect(errPro).not.toContain('\u2014');

      // Selecting '1' (basic) defaults toolsets to dynamic.
      const stdinBasic = new PassThrough();
      stdinBasic.end('1\n');
      let outBasic = '';
      const basicCode = await runInitCliAsync({
        argv: [],
        serverVersion: '1.2.2',
        isTTY: true,
        stdin: stdinBasic,
        stdout: (s) => {
          outBasic += s;
        },
      });
      expect(basicCode).toBe(0);
      expect(outBasic).toContain('mode=basic');
      expect(outBasic).toContain('toolsets=dynamic');
      expect(outBasic).toContain('"HESTIACP_MODE": "basic"');

      // EOF without valid selection fails closed with exit 1.
      const stdinEof = new PassThrough();
      stdinEof.end('9\n');
      let outEof = '';
      let errEof = '';
      const eofCode = await runInitCliAsync({
        argv: [],
        serverVersion: '1.2.2',
        isTTY: true,
        stdin: stdinEof,
        stdout: (s) => {
          outEof += s;
        },
        stderr: (s) => {
          errEof += s;
        },
      });
      expect(eofCode).toBe(1);
      expect(outEof).toContain('Enter choice');
      expect(errEof).toContain('Invalid selection "9"');
      expect(errEof).toContain('Missing required --mode');
      expect(errEof).not.toContain('\u2014');
    });

    it('runInitCliAsync fails closed when --mode is omitted in non-TTY, --non-interactive, or --json', async () => {
      const cases: Array<{ label: string; argv: string[]; isTTY: boolean; expectedReason: string }> = [
        {
          label: 'non-TTY',
          argv: [],
          isTTY: false,
          expectedReason: 'requires a TTY',
        },
        {
          label: '--non-interactive in TTY',
          argv: ['--non-interactive'],
          isTTY: true,
          expectedReason: '--non-interactive is set',
        },
        {
          label: '--json in TTY',
          argv: ['--json'],
          isTTY: true,
          expectedReason: '--json is set',
        },
      ];

      for (const testCase of cases) {
        let stdout = '';
        let stderr = '';
        const code = await runInitCliAsync({
          argv: testCase.argv,
          serverVersion: '1.2.2',
          isTTY: testCase.isTTY,
          stdout: (s) => {
            stdout += s;
          },
          stderr: (s) => {
            stderr += s;
          },
        });
        expect(code, testCase.label).toBe(1);
        expect(stdout, testCase.label).toBe('');
        expect(stderr, testCase.label).toContain(testCase.expectedReason);
        for (const mode of ACCESS_MODES) {
          expect(stderr, testCase.label).toContain(mode);
        }
        expect(stderr, testCase.label).not.toContain('\u2014');
      }

      // --non-interactive succeeds when --mode is explicitly supplied.
      let okOut = '';
      const okCode = await runInitCliAsync({
        argv: ['--mode', 'medium', '--non-interactive', '--json'],
        serverVersion: '1.2.2',
        isTTY: false,
        stdout: (s) => {
          okOut += s;
        },
      });
      expect(okCode).toBe(0);
      const parsed = JSON.parse(okOut) as InitReport;
      expect(parsed.mode).toBe('medium');
      expect(parsed.serverVersion).toBe('1.2.2');

      // --help documents --non-interactive and interactive TTY picker.
      let helpOut = '';
      const helpCode = await runInitCliAsync({
        argv: ['--help'],
        serverVersion: '1.2.2',
        stdout: (s) => {
          helpOut += s;
        },
      });
      expect(helpCode).toBe(0);
      expect(helpOut).toContain('--non-interactive');
      expect(helpOut).toContain('numbered mode picker');
      expect(helpOut).not.toContain('\u2014');
    });

    it('doctor --json reports accessMode/accessModeExplicit and doctor --security checks security:accessMode', async () => {
      let unsetOut = '';
      const unsetCode = await runDoctorCli({
        argv: ['--json', '--security'],
        env: baseApiEnv(),
        serverVersion: '1.2.1',
        platform: 'win32',
        stdout: (s) => {
          unsetOut += s;
        },
      });
      expect(unsetCode).toBe(0);
      const unsetReport = JSON.parse(unsetOut) as DoctorReport;
      expect(unsetReport.accessMode).toBe('basic');
      expect(unsetReport.accessModeExplicit).toBe(false);
      expect(
        unsetReport.securityChecks?.find((c) => c.name === 'security:accessMode')?.status,
      ).toBe('warn');

      let proOut = '';
      const proCode = await runDoctorCli({
        argv: ['--json', '--security'],
        env: baseApiEnv({ HESTIACP_MODE: 'pro' }),
        serverVersion: '1.2.1',
        platform: 'win32',
        stdout: (s) => {
          proOut += s;
        },
      });
      expect(proCode).toBe(0);
      const proReport = JSON.parse(proOut) as DoctorReport;
      expect(proReport.accessMode).toBe('pro');
      expect(proReport.accessModeExplicit).toBe(true);
      expect(
        proReport.securityChecks?.find((c) => c.name === 'security:accessMode')?.status,
      ).toBe('ok');

      let ultraOut = '';
      const ultraCode = await runDoctorCli({
        argv: ['--json', '--security'],
        env: baseApiEnv({ HESTIACP_MODE: 'ultra' }),
        serverVersion: '1.2.1',
        platform: 'win32',
        stdout: (s) => {
          ultraOut += s;
        },
      });
      expect(ultraCode).toBe(0);
      const ultraReport = JSON.parse(ultraOut) as DoctorReport;
      expect(ultraReport.accessMode).toBe('ultra');
      expect(ultraReport.accessModeExplicit).toBe(true);
      expect(
        ultraReport.securityChecks?.find((c) => c.name === 'security:accessMode')?.status,
      ).toBe('warn');
    });

    it('doctor --print-sudoers --mode maps cleanly across basic, medium, pro, and ultra', async () => {
      const mock = createMockTransport();
      const sshEnv: NodeJS.ProcessEnv = {
        HESTIACP_TRANSPORT: 'ssh',
        HESTIACP_SSH_HOST: '203.0.113.10',
        HESTIACP_SSH_USER: 'hestia-mcp',
        HESTIACP_SSH_EXEC_MODE: 'sudo',
      };

      const runSudoersMode = async (mode: AccessMode) => {
        let out = '';
        const code = await runDoctorCli({
          argv: ['--print-sudoers', '--probe', '--mode', mode, '--json'],
          env: sshEnv,
          serverVersion: '1.2.1',
          transportFactory: mock.factory,
          stdout: (s) => {
            out += s;
          },
        });
        expect(code).toBe(0);
        return JSON.parse(out) as DoctorSudoersReport;
      };

      const basicReport = await runSudoersMode('basic');
      expect(basicReport.mode).toBe('basic');
      expect(basicReport.sudoersText).toContain('# hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-add-web-domain *');
      expect(basicReport.sudoersText).toContain('# hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-update-firewall ""');
      expect(basicReport.sudoersText).toContain('# hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-fix-web-permissions *');

      const mediumReport = await runSudoersMode('medium');
      expect(mediumReport.mode).toBe('medium');
      expect(mediumReport.sudoersText).toContain('\nhestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-add-web-domain *\n');
      expect(mediumReport.sudoersText).toContain('# hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-update-firewall ""');
      expect(mediumReport.sudoersText).toContain('# hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-fix-web-permissions *');

      const proReport = await runSudoersMode('pro');
      expect(proReport.mode).toBe('pro');
      expect(proReport.sudoersText).toContain('\nhestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-add-web-domain *\n');
      expect(proReport.sudoersText).toContain('\nhestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-update-firewall ""\n');
      expect(proReport.sudoersText).toContain('\nhestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-fix-web-permissions *\n');

      const ultraReport = await runSudoersMode('ultra');
      expect(ultraReport.mode).toBe('ultra');
      expect(ultraReport.sudoersText).toBe(proReport.sudoersText);
    });
  });
});
