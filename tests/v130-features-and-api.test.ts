import { readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import {
  McpServer,
  type CallToolResult,
  type ElicitRequestFormParams,
  type ElicitResult,
} from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { getHestiaExitCode } from '../src/catalog/exit-codes.js';
import { getCommand } from '../src/catalog/query.js';
import type { ApiTargetConfig, SshExecMode, SshTargetConfig } from '../src/config/env.js';
import { resolveModePolicy } from '../src/config/modes.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import { parseToolsetConfig } from '../src/config/toolsets.js';
import { ConfirmationManager } from '../src/security/confirmation.js';
import { evaluatePolicy } from '../src/security/policy.js';
import type { TargetPolicy } from '../src/security/types.js';
import { createHestiaMcpServer } from '../src/server.js';
import {
  CURATED_TOOL_COUNT,
  DESTRUCTIVE_CURATED_TOOL_COUNT,
  SYSTEM_CURATED_TOOL_COUNT,
  WRITE_CURATED_TOOL_COUNT,
} from '../src/tools/curated/index.js';
import { createHestiaExecutor } from '../src/tools/executor.js';
import { registerHostMutationTools } from '../src/tools/host-ops.js';
import { registerHostHygieneMutationTools } from '../src/tools/host/hygiene.js';
import { registerHostProUltraMutationTools } from '../src/tools/host/pro-ultra-ops.js';
import { registerUsefulMutationTools, registerUsefulTools } from '../src/tools/useful-tools/tools.js';
import { registerWordpressMutationTools } from '../src/tools/wordpress.js';
import { ApiHestiaTransport } from '../src/transport/api-transport.js';
import { SshHestiaTransport, type SshCommandRunner } from '../src/transport/ssh-transport.js';
import type {
  ExecutionRequest,
  ExecutionResult,
  HestiaTransport,
} from '../src/transport/types.js';

function makePolicy(overrides: Partial<TargetPolicy> = {}): TargetPolicy {
  return {
    allowWrite: false,
    allowDestructive: false,
    allowSystem: false,
    allowNonInteractiveConfirm: false,
    allowUnverifiedVersion: false,
    allowInsecureHttp: true,
    timeoutMs: 10_000,
    longRunningTimeoutMs: 60_000,
    maxOutputBytes: 1_048_576,
    ...overrides,
  };
}

function makeApiTarget(
  apiUrl = 'https://panel.example.test:8083',
  policyOverrides: Partial<TargetPolicy> = {},
): ApiTargetConfig {
  return {
    id: 'default',
    transport: 'api',
    apiUrl,
    accessKey: 'v130-access-key',
    secretKey: 'v130-secret-key',
    expectedVersion: '1.10.10',
    policy: makePolicy(policyOverrides),
  };
}

function makeSshTarget(options: {
  readonly execMode?: SshExecMode;
  readonly policy?: Partial<TargetPolicy>;
} = {}): SshTargetConfig {
  return {
    id: 'default',
    transport: 'ssh',
    host: '203.0.113.77',
    port: 22,
    user: options.execMode === 'direct' ? 'root' : 'hestia-mcp',
    sshExecMode: options.execMode ?? 'direct',
    strictHostKeyChecking: 'yes',
    binDir: '/usr/local/hestia/bin',
    expectedVersion: '1.10.10',
    policy: makePolicy(options.policy),
  };
}

function makePlatformProbeStdout(): string {
  return [
    '---OS_RELEASE---',
    'ID=debian',
    'VERSION_ID="12"',
    'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"',
    '---SUDO_VER---',
    'Sudo version 1.9.13p3',
    '---COREUTILS---',
    'gnu',
    '---USR_MERGED---',
    '1',
    '---FIREWALL---',
    'BACKEND=nftables',
    'UFW_ACTIVE=no',
    '---IPV6---',
    'GLOBAL_IPV6=no',
    '---HESTIA_CONF---',
    'INSTALLED=yes',
    'WEB_SYSTEM=nginx',
    'PROXY_SYSTEM=',
    'MAIL_SYSTEM=exim4',
    'FTP_SYSTEM=vsftpd',
    'DB_SYSTEM=mysql',
    "VERSION='1.10.10'",
    '---PHP_VERSIONS---',
    '8.2',
    '8.3',
    '---BINARIES---',
    'ss=/usr/bin/ss',
    'ip=/usr/sbin/ip',
    'ip6tables=/usr/sbin/ip6tables',
    'nft=/usr/sbin/nft',
    'apt-get=/usr/bin/apt-get',
    'apt-mark=/usr/bin/apt-mark',
    'df=/usr/bin/df',
    'grep=/usr/bin/grep',
    'head=/usr/bin/head',
    'sshd=/usr/sbin/sshd',
    'sysctl=/usr/sbin/sysctl',
    'stat=/usr/bin/stat',
    'sort=/usr/bin/sort',
    'fail2ban-client=/usr/bin/fail2ban-client',
    'cscli=/usr/bin/cscli',
    'systemctl=/usr/bin/systemctl',
    '---TOOLKIT---',
    'TOOLKIT_INSTALLED=yes',
    'TOOLKIT_VERSION=1.5.0',
  ].join('\n');
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString('utf8');
}

describe('v1.3.0 features, elicitation, progress, and REST API transport resilience', () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()?.();
    }
  });

  async function startMockApiServer(
    handler: (req: IncomingMessage, res: ServerResponse, body: string) => void | Promise<void>,
  ): Promise<string> {
    const server = createServer((req, res) => {
      void (async () => {
        const body = await readBody(req);
        await handler(req, res, body);
      })();
    });
    cleanups.push(
      () =>
        new Promise<void>((resolve) => {
          server.close(() => resolve());
        }),
    );
    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = server.address() as AddressInfo;
    return `http://127.0.0.1:${addr.port}`;
  }

  it('shares executor.confirmations across separate server instances for all host/toolkit/wp modules', async () => {
    const policy = makePolicy({
      ...resolveModePolicy('ultra'),
      allowNonInteractiveConfirm: true,
    });
    const target = makeSshTarget({ execMode: 'direct', policy });
    const registry = new TargetRegistry(policy, [target]);
    const executed: string[] = [];

    const runner: SshCommandRunner = async (_file, argv) => {
      const cmd = argv[argv.length - 1] ?? '';
      executed.push(cmd);
      if (cmd.includes('hestia.conf')) {
        return { exitCode: 0, stdout: "VERSION='1.10.10'\n", stderr: '' };
      }
      if (cmd === 'ls -1 /usr/local/hestia/bin') {
        return { exitCode: 0, stdout: 'v-clean-garbage\n', stderr: '' };
      }
      return { exitCode: 0, stdout: 'OK', stderr: '' };
    };

    const sharedConfirmation = new ConfirmationManager();
    const executor = createHestiaExecutor({
      registry,
      confirmationManager: sharedConfirmation,
      transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
    });
    cleanups.push(() => executor.close());

    const registerAllOn = (srv: McpServer) => {
      registerHostMutationTools(srv, registry, executor);
      registerHostHygieneMutationTools(srv, registry, executor);
      registerHostProUltraMutationTools(srv, registry, executor);
      registerUsefulMutationTools(srv, registry, executor);
      registerWordpressMutationTools(srv, registry, executor);
    };

    const server1 = new McpServer({ name: 's1', version: '1.3.0' });
    const server2 = new McpServer({ name: 's2', version: '1.3.0' });
    registerAllOn(server1);
    registerAllOn(server2);

    const client1 = new Client({ name: 'c1', version: '1.3.0' });
    const client2 = new Client({ name: 'c2', version: '1.3.0' });
    const [c1Tx, s1Tx] = InMemoryTransport.createLinkedPair();
    const [c2Tx, s2Tx] = InMemoryTransport.createLinkedPair();
    await Promise.all([
      server1.connect(s1Tx),
      client1.connect(c1Tx),
      server2.connect(s2Tx),
      client2.connect(c2Tx),
    ]);
    cleanups.push(async () => {
      await client1.close();
      await client2.close();
      await server1.close();
      await server2.close();
    });

    // Issue tokens via server1, consume via server2 across every module.
    const dryHost = (await client1.callTool({
      name: 'hestia_host_service_control',
      arguments: { unit: 'nginx', action: 'reload', dryRun: true },
    })) as CallToolResult;
    const hostToken = (dryHost.structuredContent as { confirmationToken?: string }).confirmationToken;
    expect(hostToken).toBeTruthy();

    const execHost = (await client2.callTool({
      name: 'hestia_host_service_control',
      arguments: { unit: 'nginx', action: 'reload', confirm: true, confirmationToken: hostToken },
    })) as CallToolResult;
    expect(execHost.isError).not.toBe(true);

    const dryHygiene = (await client1.callTool({
      name: 'hestia_host_hygiene_cleanup',
      arguments: { actions: ['stale_ssl_tmp'], dryRun: true },
    })) as CallToolResult;
    const hygieneToken = (dryHygiene.structuredContent as { confirmationToken?: string })
      .confirmationToken;
    expect(hygieneToken).toBeTruthy();

    const execHygiene = (await client2.callTool({
      name: 'hestia_host_hygiene_cleanup',
      arguments: {
        actions: ['stale_ssl_tmp'],
        confirm: true,
        confirmationToken: hygieneToken,
      },
    })) as CallToolResult;
    expect(execHygiene.isError).not.toBe(true);

    const dryUltra = (await client1.callTool({
      name: 'hestia_ultra_apt_security_upgrade',
      arguments: { mode: 'security_only', dry_run: true },
    })) as CallToolResult;
    const ultraToken = (dryUltra.structuredContent as { confirmationToken?: string })
      .confirmationToken;
    expect(ultraToken).toBeTruthy();

    const execUltra = (await client2.callTool({
      name: 'hestia_ultra_apt_security_upgrade',
      arguments: {
        mode: 'security_only',
        dry_run: false,
        confirm: true,
        confirmationToken: ultraToken,
      },
    })) as CallToolResult;
    expect(execUltra.isError).not.toBe(true);

    const dryToolkit = (await client1.callTool({
      name: 'hestia_toolkit_manage',
      arguments: { action: 'verify_integrity', dry_run: true },
    })) as CallToolResult;
    const toolkitToken = (dryToolkit.structuredContent as { confirmationToken?: string })
      .confirmationToken;
    expect(toolkitToken).toBeTruthy();

    const execToolkit = (await client2.callTool({
      name: 'hestia_toolkit_manage',
      arguments: {
        action: 'verify_integrity',
        dry_run: false,
        confirm: true,
        confirmationToken: toolkitToken,
      },
    })) as CallToolResult;
    expect(execToolkit.isError).not.toBe(true);

    const dryWp = (await client1.callTool({
      name: 'hestia_wp_rotate_salts',
      arguments: { user: 'alice', domain: 'example.com', dryRun: true },
    })) as CallToolResult;
    const wpToken = (dryWp.structuredContent as { confirmationToken?: string }).confirmationToken;
    expect(wpToken).toBeTruthy();

    const execWp = (await client2.callTool({
      name: 'hestia_wp_rotate_salts',
      arguments: {
        user: 'alice',
        domain: 'example.com',
        confirm: true,
        confirmationToken: wpToken,
      },
    })) as CallToolResult;
    expect(execWp.isError).not.toBe(true);
    expect(executed.length).toBeGreaterThanOrEqual(5);
  });

  it('elicits via MCP form-mode on pro-ultra-ops and hestia_toolkit_manage and emits notifications/progress', async () => {
    const policy = makePolicy({
      ...resolveModePolicy('ultra'),
      allowNonInteractiveConfirm: false,
    });
    const target = makeSshTarget({ execMode: 'direct', policy });
    const registry = new TargetRegistry(policy, [target]);
    const executed: string[] = [];

    const runner: SshCommandRunner = async (_file, argv) => {
      const cmd = argv[argv.length - 1] ?? '';
      executed.push(cmd);
      if (cmd.includes('hestia.conf') && !cmd.includes('---OS_RELEASE---')) {
        return { exitCode: 0, stdout: "VERSION='1.10.10'\n", stderr: '' };
      }
      if (cmd.includes('---OS_RELEASE---')) {
        return { exitCode: 0, stdout: makePlatformProbeStdout(), stderr: '' };
      }
      if (cmd === 'ls -1 /usr/local/hestia/bin') {
        return {
          exitCode: 0,
          stdout: 'v-harden-server\nv-optimize-logrotate\nv-verify-backups\nv-restic-manager\n',
          stderr: '',
        };
      }
      if (cmd.includes('v-list-firewall')) {
        return { exitCode: 0, stdout: '{}', stderr: '' };
      }
      if (cmd.includes('v-list-sys-config')) {
        return { exitCode: 0, stdout: JSON.stringify({ config: { BACKEND_PORT: '8083' } }), stderr: '' };
      }
      const advMatch = cmd.match(/__ADV_([a-f0-9]+)_SYSCTL__/);
      if (advMatch?.[1]) {
        const n = advMatch[1];
        return {
          exitCode: 0,
          stdout: `__ADV_${n}_SYSCTL__\nnet.ipv4.tcp_syncookies = 0\n__ADV_${n}_NET_IFACES__\neth0\n`,
          stderr: '',
        };
      }
      const portMatch = cmd.match(/---PORT_EXPOSURE_META:([a-f0-9]+)---/);
      if (portMatch?.[1]) {
        const n = portMatch[1];
        return {
          exitCode: 0,
          stdout: [
            `---PORT_EXPOSURE_META:${n}---`,
            'EXEC_MODE=direct',
            `---PORT_EXPOSURE_SOCKETS:${n}---`,
            `---PORT_EXPOSURE_IPV6_ADDR:${n}---`,
            `---PORT_EXPOSURE_IPV6_GUARD:${n}---`,
            `PORT_EXPOSURE_NONCE=${n}`,
          ].join('\n'),
          stderr: '',
        };
      }
      return { exitCode: 0, stdout: 'OK', stderr: '' };
    };

    const executor = createHestiaExecutor({
      registry,
      transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
    });
    const server = new McpServer(
      { name: 'elicit-progress-test', version: '1.3.0' },
      { capabilities: { tools: {} } },
    );
    registerUsefulTools(server, executor);
    registerUsefulMutationTools(server, registry, executor);
    registerHostProUltraMutationTools(server, registry, executor);

    const elicitMessages: string[] = [];
    let decision: ElicitResult = { action: 'accept', content: { confirm: true } };
    const client = new Client(
      { name: 'elicit-client', version: '1.3.0' },
      { capabilities: { elicitation: { form: {} } } },
    );
    client.setRequestHandler('elicitation/create', async (req) => {
      const params = req.params as ElicitRequestFormParams;
      elicitMessages.push(params.message);
      return decision;
    });

    const progressUpdates: Array<{ progress: number; total?: number; message?: string }> = [];
    const [cTx, sTx] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(sTx), client.connect(cTx)]);
    cleanups.push(async () => {
      await client.close();
      await server.close();
      await executor.close();
    });

    const onprogress = (p: { progress: number; total?: number; message?: string }) => {
      progressUpdates.push(p);
    };

    // 1. Elicitation on hestia_ultra_apt_security_upgrade without confirm: true
    const aptRes = (await client.callTool(
      { name: 'hestia_ultra_apt_security_upgrade', arguments: { mode: 'security_only', dry_run: false } },
      { onprogress },
    )) as CallToolResult;
    expect(aptRes.isError).not.toBe(true);
    expect(elicitMessages.some((m) => m.includes('hestia_ultra_apt_security_upgrade'))).toBe(true);
    expect(progressUpdates.length).toBeGreaterThanOrEqual(2);

    // 2. Elicitation on hestia_ultra_bulk_cleanup without confirm: true
    const bulkRes = (await client.callTool({
      name: 'hestia_ultra_bulk_cleanup',
      arguments: { actions: ['apt_clean'], dry_run: false },
    })) as CallToolResult;
    expect(bulkRes.isError).not.toBe(true);
    expect(elicitMessages.some((m) => m.includes('hestia_ultra_bulk_cleanup'))).toBe(true);

    // 3. Elicitation on hestia_toolkit_manage without confirm: true
    const tkRes = (await client.callTool({
      name: 'hestia_toolkit_manage',
      arguments: { action: 'verify_integrity', dry_run: false },
    })) as CallToolResult;
    expect(tkRes.isError).not.toBe(true);
    expect(elicitMessages.some((m) => m.includes('hestia_toolkit_manage'))).toBe(true);

    // 4. Elicitation on hestia_guided_hardening_apply via enforceCompositeConfirmationGate
    const hardenRes = (await client.callTool({
      name: 'hestia_guided_hardening_apply',
      arguments: { profile: 'public_hosting', dry_run: false },
    })) as CallToolResult;
    expect(hardenRes.isError).not.toBe(true);
    expect(elicitMessages.some((m) => m.includes('hestia_guided_hardening_apply'))).toBe(true);

    // 5. Decline path returns ELICITATION_DECLINED cleanly
    decision = { action: 'decline' };
    const declinedRes = (await client.callTool({
      name: 'hestia_apply_profile_firewall',
      arguments: { profile: 'public_hosting', dry_run: false },
    })) as CallToolResult;
    expect(declinedRes.isError).toBe(true);
    expect((declinedRes.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'ELICITATION_DECLINED',
    );

    // 6. Progress notifications on executeCheckedToolkitScript & hestia_restic_export_tar
    const beforeVerifyCount = progressUpdates.length;
    const verifyRes = (await client.callTool(
      { name: 'hestia_verify_backups', arguments: { quiet: true } },
      { onprogress },
    )) as CallToolResult;
    expect(verifyRes.isError).not.toBe(true);
    expect(progressUpdates.length).toBeGreaterThanOrEqual(beforeVerifyCount + 2);

    const beforeExportCount = progressUpdates.length;
    const exportRes = (await client.callTool(
      { name: 'hestia_restic_export_tar', arguments: { user: 'alice', snapshot: 'latest' } },
      { onprogress },
    )) as CallToolResult;
    expect(exportRes.isError).not.toBe(true);
    expect(progressUpdates.length).toBeGreaterThanOrEqual(beforeExportCount + 2);
  });

  it('enforces ApiHestiaTransport concurrency semaphore, read-only bounded retry, and tailLog fallback', async () => {
    let inFlight = 0;
    let peakInFlight = 0;
    let readAttempts = 0;
    let writeAttempts = 0;
    const apiCalls: Array<{ cmd: string; args: string[] }> = [];

    const baseUrl = await startMockApiServer(async (_req, res, body) => {
      const params = new URLSearchParams(body);
      const cmd = params.get('cmd') ?? '';
      const args = [params.get('arg1'), params.get('arg2'), params.get('arg3')].filter(
        (v): v is string => v !== null,
      );
      apiCalls.push({ cmd, args });

      if (cmd === 'v-list-sys-ips') {
        inFlight += 1;
        peakInFlight = Math.max(peakInFlight, inFlight);
        await new Promise((r) => setTimeout(r, 35));
        inFlight -= 1;
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.setHeader('Hestia-Exit-Code', '0');
        res.end('{}');
        return;
      }

      if (cmd === 'v-list-users') {
        readAttempts += 1;
        if (readAttempts === 1) {
          res.statusCode = 503;
          res.end('Service Unavailable');
          return;
        }
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.setHeader('Hestia-Exit-Code', '0');
        res.end(JSON.stringify({ alice: { ROLE: 'user' } }));
        return;
      }

      if (cmd === 'v-add-user') {
        writeAttempts += 1;
        res.statusCode = 503;
        res.end('Service Unavailable');
        return;
      }

      if (cmd === 'v-search-domain-owner') {
        res.statusCode = 200;
        res.setHeader('Hestia-Exit-Code', '0');
        res.end('alice\n');
        return;
      }

      if (cmd === 'v-list-web-domain-accesslog' || cmd === 'v-list-web-domain-errorlog') {
        res.statusCode = 200;
        res.setHeader('Hestia-Exit-Code', '0');
        res.end(`[${cmd}] line1 token=v130-secret-key\n[${cmd}] line2\n`);
        return;
      }

      res.statusCode = 200;
      res.setHeader('Hestia-Exit-Code', '0');
      res.end('OK');
    });

    const target = makeApiTarget(baseUrl, { allowWrite: true });
    const transport = new ApiHestiaTransport(target, { maxConcurrent: 2, readRetries: 1 });
    cleanups.push(() => transport.close());
    expect(transport.maxConcurrent).toBe(2);
    expect(transport.readRetries).toBe(1);

    // 1. Concurrency semaphore caps concurrent requests at 2
    const ipsCmd = getCommand('v-list-sys-ips')!;
    await Promise.all(
      Array.from({ length: 8 }, () =>
        transport.execute({
          targetId: target.id,
          command: ipsCmd,
          args: ['json'],
          redactedArgs: ['json'],
          timeoutMs: 5_000,
          maxOutputBytes: 4096,
        }),
      ),
    );
    expect(peakInFlight).toBeLessThanOrEqual(2);
    expect(peakInFlight).toBeGreaterThanOrEqual(1);

    // 2. Bounded retry succeeds on 503 for read commands only
    const listUsersCmd = getCommand('v-list-users')!;
    const readRetryRes = await transport.execute({
      targetId: target.id,
      command: listUsersCmd,
      args: ['json'],
      redactedArgs: ['json'],
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    expect(readRetryRes.ok).toBe(true);
    expect(readAttempts).toBe(2);
    expect(readRetryRes.parsedJson).toEqual({ alice: { ROLE: 'user' } });

    // 3. Write commands do NOT retry on 503
    const addUserCmd = getCommand('v-add-user')!;
    const writeNoRetry = await transport.execute({
      targetId: target.id,
      command: addUserCmd,
      args: ['bob', 'Secret123!', 'bob@example.com'],
      redactedArgs: ['bob', '***', 'bob@example.com'],
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });
    expect(writeNoRetry.ok).toBe(false);
    expect(writeNoRetry.exitCode).toBe(503);
    expect(writeAttempts).toBe(1);

    // 4. tailLog REST fallback for domain-access (explicit user) and domain-error (owner lookup)
    const accessRes = await transport.tailLog({
      logId: 'domain-access',
      domain: 'example.com',
      user: 'alice',
      lines: 25,
    });
    expect(accessRes.ok).toBe(true);
    expect(accessRes.stdout).toContain('v-list-web-domain-accesslog');
    expect(accessRes.stdout).not.toContain('v130-secret-key');

    const errorRes = await transport.readDiagnosticLog({
      targetId: target.id,
      logId: 'domain-error',
      domain: 'example.com',
      lines: 100,
      timeoutMs: 5_000,
      maxOutputBytes: 65_536,
    });
    expect(errorRes.ok).toBe(true);
    expect(errorRes.stdout).toContain('v-list-web-domain-errorlog');
    expect(
      apiCalls.some(
        (c) => c.cmd === 'v-search-domain-owner' && c.args[0] === 'example.com',
      ),
    ).toBe(true);

    // 5. Host-only probes still fail with SSH_REQUIRED
    await expect(
      transport.tailLog({
        logId: 'nginx-error',
        lines: 50,
      }),
    ).rejects.toThrow(/SSH_REQUIRED/);
  });

  it('registers 4 new core read tools (basic dynamic <= 47, all <= 106), 10 mutations, and dryRun blast-radius preview', async () => {
    expect(CURATED_TOOL_COUNT).toBe(40);
    expect(WRITE_CURATED_TOOL_COUNT).toBe(49);
    expect(DESTRUCTIVE_CURATED_TOOL_COUNT).toBe(22);
    expect(SYSTEM_CURATED_TOOL_COUNT).toBe(20);

    // Verify basic dynamic starter count <= 46 and basic all <= 105
    const basicPolicy = resolveModePolicy('basic');
    const basicTarget = makeApiTarget('https://panel.example.test:8083', basicPolicy);

    const makeMockRegistry = (toolsetsRaw: string | undefined, policyOverrides: Partial<TargetPolicy> = {}) => {
      const fullPolicy = makePolicy(policyOverrides);
      const parsed = parseToolsetConfig(toolsetsRaw, undefined, {
        defaultToDynamicWhenUnset: toolsetsRaw === undefined,
      });
      return new TargetRegistry(fullPolicy, [{ ...basicTarget, policy: fullPolicy }], {
        enabledToolsets: parsed.enabledToolsets,
        dynamicToolsets: parsed.dynamicMode,
      });
    };

    const connectMockServer = async (
      registry: TargetRegistry,
      options: {
        readonly handler?: (req: ExecutionRequest) => Partial<ExecutionResult>;
      } = {},
    ) => {
      const calls: ExecutionRequest[] = [];
      const transport: HestiaTransport = {
        kind: 'api',
        targetId: 'default',
        async detectVersion() {
          return '1.10.10';
        },
        async execute(req) {
          calls.push(req);
          const custom = options.handler?.(req);
          const exitCode = custom?.exitCode ?? 0;
          return {
            ok: custom?.ok ?? exitCode === 0,
            transport: 'api',
            targetId: 'default',
            command: req.command.name,
            exitCode,
            exitCodeInfo: getHestiaExitCode(exitCode),
            stdout: custom?.stdout ?? '{}',
            stderr: custom?.stderr ?? '',
            parsedJson: custom?.parsedJson,
            truncated: false,
            durationMs: 2,
          };
        },
      };
      const srv = createHestiaMcpServer({
        registry,
        transportFactory: () => transport,
        serverVersion: '1.3.0-test',
      });
      const cli = new Client({ name: 'curated-v130', version: '1.3.0' });
      const [cTx, sTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([srv.connect(sTx), cli.connect(cTx)]);
      cleanups.push(async () => {
        await cli.close();
        await srv.close();
      });
      return { client: cli, calls };
    };

    const basicDynamic = await connectMockServer(makeMockRegistry(undefined));
    const basicDynamicTools = (await basicDynamic.client.listTools()).tools;
    expect(basicDynamicTools.length).toBeLessThanOrEqual(47);
    expect(basicDynamicTools).toHaveLength(47);

    const basicAll = await connectMockServer(makeMockRegistry('all'));
    const basicAllTools = (await basicAll.client.listTools()).tools;
    expect(basicAllTools.length).toBeLessThanOrEqual(106);
    expect(basicAllTools).toHaveLength(106);

    const basicNames = new Set(basicDynamicTools.map((t) => t.name));
    expect(basicNames.has('hestia_list_backup_hosts')).toBe(true);
    expect(basicNames.has('hestia_list_backup_hosts_restic')).toBe(true);
    expect(basicNames.has('hestia_list_dnssec_public_key')).toBe(true);
    expect(basicNames.has('hestia_list_access_keys')).toBe(true);

    // Ensure v-list-access-key remains blocked by policy
    const blockedKeyPolicy = evaluatePolicy({
      target: basicTarget,
      commandName: 'v-list-access-key',
      detectedVersion: '1.10.10',
    });
    expect(blockedKeyPolicy.allowed).toBe(false);
    if (!blockedKeyPolicy.allowed) {
      expect(blockedKeyPolicy.reasonCode).toBe('BLOCKED_COMMAND');
    }

    // Call the 4 new read tools and verify progress notifications on hestia_list_restic_files
    const progressEvents: number[] = [];
    const onprogress = (p: { progress: number }) => progressEvents.push(p.progress);
    await basicDynamic.client.callTool({
      name: 'hestia_list_backup_hosts',
      arguments: { type: 'sftp' },
    });
    expect(basicDynamic.calls.at(-1)?.command.name).toBe('v-list-backup-host');
    expect(basicDynamic.calls.at(-1)?.args).toEqual(['sftp', 'json']);

    await basicDynamic.client.callTool({
      name: 'hestia_list_backup_hosts_restic',
      arguments: { type: 'b2' },
    });
    expect(basicDynamic.calls.at(-1)?.command.name).toBe('v-list-backup-host-restic');
    expect(basicDynamic.calls.at(-1)?.args).toEqual(['b2', 'json']);

    await basicDynamic.client.callTool({
      name: 'hestia_list_dnssec_public_key',
      arguments: { user: 'alice', domain: 'example.com' },
    });
    expect(basicDynamic.calls.at(-1)?.command.name).toBe('v-list-dnssec-public-key');
    expect(basicDynamic.calls.at(-1)?.args).toEqual(['alice', 'example.com', 'json']);

    await basicDynamic.client.callTool({
      name: 'hestia_list_access_keys',
      arguments: { user: 'alice' },
    });
    expect(basicDynamic.calls.at(-1)?.command.name).toBe('v-list-access-keys');
    expect(basicDynamic.calls.at(-1)?.args).toEqual(['alice', 'json']);

    await basicDynamic.client.callTool(
      { name: 'hestia_list_restic_files', arguments: { user: 'alice', snapshot: 'latest' } },
      { onprogress },
    );
    expect(progressEvents.length).toBeGreaterThanOrEqual(2);

    // Ultra mode with blast-radius data available
    const ultraClient = await connectMockServer(
      makeMockRegistry('all', { ...resolveModePolicy('ultra'), allowNonInteractiveConfirm: true }),
      {
        handler: (req) => {
          if (req.command.name === 'v-list-web-domains') {
            return { stdout: JSON.stringify({ 'example.com': {}, 'blog.example.com': {} }) };
          }
          if (req.command.name === 'v-list-databases') {
            return { stdout: JSON.stringify({ alice_wp: {} }) };
          }
          if (req.command.name === 'v-list-mail-domains') {
            return { stdout: JSON.stringify({ 'example.com': {} }) };
          }
          if (req.command.name === 'v-list-dns-domains') {
            return { stdout: JSON.stringify({ 'example.com': {} }) };
          }
          if (req.command.name === 'v-list-user-backups') {
            return { stdout: JSON.stringify({ 'alice.2026-12-01_00-00-00.tar': {} }) };
          }
          if (req.command.name === 'v-list-web-domain') {
            return {
              stdout: JSON.stringify({
                'example.com': { ALIAS: 'www.example.com', SSL: 'yes', U_DISK: '420' },
              }),
            };
          }
          return { stdout: '{}' };
        },
      },
    );

    const dryDeleteUser = (await ultraClient.client.callTool({
      name: 'hestia_delete_user',
      arguments: { user: 'alice', backups: 'yes', dryRun: true },
    })) as CallToolResult;
    expect(dryDeleteUser.isError).not.toBe(true);
    expect(dryDeleteUser.structuredContent).toMatchObject({
      ok: true,
      dryRun: true,
      blastRadius: {
        available: true,
        webDomains: { count: 2, sample: ['example.com', 'blog.example.com'] },
        databases: { count: 1, sample: ['alice_wp'] },
        mailDomains: { count: 1 },
        dnsDomains: { count: 1 },
        backups: { count: 1 },
      },
    });

    const dryDeleteDomain = (await ultraClient.client.callTool({
      name: 'hestia_delete_web_domain',
      arguments: { user: 'alice', domain: 'example.com', dryRun: true },
    })) as CallToolResult;
    expect(dryDeleteDomain.isError).not.toBe(true);
    expect(dryDeleteDomain.structuredContent).toMatchObject({
      ok: true,
      dryRun: true,
      blastRadius: {
        available: true,
        aliases: ['www.example.com'],
        sslEnabled: true,
        diskMb: '420',
        backups: { count: 1 },
      },
    });

    // Fail-safe blast-radius when pre-flight reads fail
    const failingReadsClient = await connectMockServer(
      makeMockRegistry('all', { ...resolveModePolicy('ultra'), allowNonInteractiveConfirm: true }),
      {
        handler: () => ({ exitCode: 3, ok: false, stderr: 'not found', stdout: '' }),
      },
    );
    const safeDryDelete = (await failingReadsClient.client.callTool({
      name: 'hestia_delete_user',
      arguments: { user: 'ghost', dryRun: true },
    })) as CallToolResult;
    expect(safeDryDelete.isError).not.toBe(true);
    expect((safeDryDelete.structuredContent as { blastRadius: { available: boolean } }).blastRadius.available).toBe(
      false,
    );

    // Exercise all 10 new curated mutations (4 write + 2 destructive + 4 system)
    const callCurated = async (
      name: string,
      args: Record<string, unknown>,
      expectedCommand: string,
      needsConfirm: boolean,
    ) => {
      if (!needsConfirm) {
        const res = (await ultraClient.client.callTool({ name, arguments: args })) as CallToolResult;
        expect(res.isError, name).not.toBe(true);
        expect(ultraClient.calls.at(-1)?.command.name).toBe(expectedCommand);
        return;
      }
      const dry = (await ultraClient.client.callTool({
        name,
        arguments: { ...args, dryRun: true },
      })) as CallToolResult;
      const token = (dry.structuredContent as { confirmationToken?: string }).confirmationToken;
      expect(token, `${name} token`).toBeTruthy();
      const res = (await ultraClient.client.callTool({
        name,
        arguments: { ...args, confirm: true, confirmationToken: token },
      })) as CallToolResult;
      expect(res.isError, name).not.toBe(true);
      expect(ultraClient.calls.at(-1)?.command.name).toBe(expectedCommand);
    };

    await callCurated(
      'hestia_update_backup_exclusions',
      { user: 'alice', file: '/home/alice/conf/backup.conf' },
      'v-update-user-backup-exclusions',
      false,
    );
    await callCurated(
      'hestia_change_dns_domain_dnssec',
      { user: 'alice', domain: 'example.com', status: 'yes' },
      'v-change-dns-domain-dnssec',
      false,
    );
    await callCurated(
      'hestia_add_mail_domain_webmail',
      { user: 'alice', domain: 'example.com', webmail: 'roundcube', restart: 'yes' },
      'v-add-mail-domain-webmail',
      false,
    );
    await callCurated(
      'hestia_add_user_2fa',
      { user: 'alice' },
      'v-add-user-2fa',
      false,
    );
    await callCurated(
      'hestia_delete_mail_domain_webmail',
      { user: 'alice', domain: 'example.com' },
      'v-delete-mail-domain-webmail',
      true,
    );
    await callCurated(
      'hestia_delete_user_2fa',
      { user: 'alice' },
      'v-delete-user-2fa',
      true,
    );
    await callCurated(
      'hestia_restore_web_domain',
      { user: 'alice', backup: 'alice.2026-12-01_00-00-00.tar', domain: 'example.com' },
      'v-restore-web-domain',
      true,
    );
    await callCurated(
      'hestia_restore_web_domain_restic',
      { user: 'alice', snapshot: 'latest', domain: 'example.com' },
      'v-restore-web-domain-restic',
      true,
    );
    await callCurated(
      'hestia_restore_database_restic',
      { user: 'alice', snapshot: 'latest', database: 'alice_wp' },
      'v-restore-database-restic',
      true,
    );
    await callCurated(
      'hestia_sync_dns_cluster',
      { host: 'ns2.example.com' },
      'v-sync-dns-cluster',
      true,
    );

    // Check progress notifications on long-running curated write (hestia_backup_user)
    const backupProg: number[] = [];
    await ultraClient.client.callTool(
      { name: 'hestia_backup_user', arguments: { user: 'alice' } },
      { onprogress: (p: { progress: number }) => backupProg.push(p.progress) },
    );
    expect(backupProg.length).toBeGreaterThanOrEqual(2);
  });

  it('contains zero em-dashes in all owned v1.3.0 files', () => {
    const ownedFiles = [
      'src/transport/api-transport.ts',
      'src/tools/curated/backups.ts',
      'src/tools/curated/dns.ts',
      'src/tools/curated/mutations.ts',
      'src/tools/curated/index.ts',
      'src/tools/host-ops.ts',
      'src/tools/host/hygiene.ts',
      'src/tools/host/pro-ultra-ops.ts',
      'src/tools/useful-tools/tools.ts',
      'src/tools/wordpress.ts',
      'tests/v130-features-and-api.test.ts',
    ];
    for (const rel of ownedFiles) {
      const text = readFileSync(path.resolve(process.cwd(), rel), 'utf8');
      expect(text, rel).not.toContain('\u2014');
    }
  });
});
