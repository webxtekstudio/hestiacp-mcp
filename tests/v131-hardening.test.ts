import { spawnSync } from 'node:child_process';
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  rmdirSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { createServer as createHttpServer, request as httpRequest } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import {
  CreateTaskResultSchema,
  GetTaskPayloadResultSchema,
  GetTaskResultSchema,
} from '@modelcontextprotocol/core';
import { McpServer, type CallToolResult } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { getHestiaExitCode } from '../src/catalog/exit-codes.js';
import { getCommand, VERIFIED_HESTIA_VERSION } from '../src/catalog/query.js';
import { loadEnvConfig, type ApiTargetConfig, type SshTargetConfig } from '../src/config/env.js';
import { resolveModePolicy } from '../src/config/modes.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import { runAuditCli } from '../src/index.js';
import {
  AuditLogger,
  computeArgsHash,
  GENESIS_AUDIT_HASH,
  verifyAuditLogChain,
  verifyAuditLogSegments,
} from '../src/security/audit-log.js';
import type { TargetPolicy } from '../src/security/types.js';
import { createHestiaMcpServer } from '../src/server.js';
import { registerDiagnosticTools } from '../src/tools/diagnostics.js';
import { createHestiaExecutor, DEFAULT_VERSION_CACHE_TTL_MS } from '../src/tools/executor.js';
import { registerHostProUltraMutationTools } from '../src/tools/host/pro-ultra-ops.js';
import { registerOverlayTools } from '../src/tools/overlay-tools.js';
import { registerServerOpsTools } from '../src/tools/serverops.js';
import { registerUsefulMutationTools } from '../src/tools/useful-tools/tools.js';
import { registerWordpressMutationTools } from '../src/tools/wordpress.js';
import {
  ApiHestiaTransport,
  MissingHestiaExitCodeError,
} from '../src/transport/api-transport.js';
import {
  startHttpMcpServer,
  type RunningHttpMcpServer,
} from '../src/transport/http-server.js';
import {
  deriveControlMasterPaths,
  ensureControlMasterSocketPath,
} from '../src/transport/ssh/command-builders.js';
import {
  buildHostMutationCommand,
  HESTIACP_TOOLKIT_INSTALL_DIR,
  HESTIACP_TOOLKIT_REPO_URL,
} from '../src/transport/ssh/host-commands.js';
import {
  SshHestiaTransport,
  type SshCommandRunner,
} from '../src/transport/ssh-transport.js';

const TEST_HTTP_TOKEN = 'v131-hardening-test-bearer-token-32chars-minimum-ok';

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
    maxOutputBytes: 1_048_576,
    ...overrides,
  };
}

function makeApiTarget(overrides: Partial<ApiTargetConfig> = {}): ApiTargetConfig {
  return {
    id: 'default',
    transport: 'api',
    apiUrl: 'https://panel.example.test:8083',
    accessKey: 'v131-access-key-secret',
    secretKey: 'v131-secret-key-secret',
    expectedVersion: VERIFIED_HESTIA_VERSION,
    policy: makePolicy(),
    ...overrides,
  };
}

function makeSshTarget(overrides: Partial<SshTargetConfig> = {}): SshTargetConfig {
  return {
    id: 'default',
    transport: 'ssh',
    host: '203.0.113.50',
    port: 22,
    user: 'root',
    sshExecMode: 'direct',
    strictHostKeyChecking: 'yes',
    binDir: '/usr/local/hestia/bin',
    expectedVersion: VERIFIED_HESTIA_VERSION,
    policy: makePolicy(),
    ...overrides,
  };
}

function makePlatformProbeStdout(toolkitInstalled = true): string {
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
    `VERSION='${VERIFIED_HESTIA_VERSION}'`,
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
    `TOOLKIT_INSTALLED=${toolkitInstalled ? 'yes' : 'no'}`,
    `TOOLKIT_VERSION=${toolkitInstalled ? '1.5.0' : 'none'}`,
  ].join('\n');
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

function findRealBashExecutable(): string | undefined {
  if (process.platform === 'win32') {
    const candidates = [
      'C:\\Program Files\\Git\\bin\\bash.exe',
      'C:\\Program Files\\Git\\usr\\bin\\bash.exe',
      'C:\\Program Files (x86)\\Git\\bin\\bash.exe',
    ];
    for (const candidate of candidates) {
      if (existsSync(candidate)) {
        return candidate;
      }
    }
    return undefined;
  }
  const probe = spawnSync('bash', ['-c', 'command -v git sha256sum'], { encoding: 'utf8' });
  return probe.status === 0 ? 'bash' : undefined;
}

function toBashPath(fsPath: string): string {
  if (process.platform === 'win32') {
    return fsPath
      .replace(/^([A-Za-z]):/, (_, drive: string) => `/${drive.toLowerCase()}`)
      .replace(/\\/g, '/');
  }
  return fsPath;
}

function extractBashInnerScript(command: string): string {
  const prefix = "bash -euo pipefail -c '";
  if (!command.startsWith(prefix) || !command.endsWith("'")) {
    throw new Error(`Unexpected verify_integrity command wrapper: ${command.slice(0, 80)}`);
  }
  const body = command.slice(prefix.length, -1);
  return body.replaceAll("'\\''", "'");
}

function formatHttpClientHost(host: string): string {
  return host.includes(':') ? `[${host}]` : host;
}

async function rawHttpPost(options: {
  readonly host: string;
  readonly port: number;
  readonly path: string;
  readonly method?: string;
  readonly headers?: Record<string, string | string[]>;
  readonly body?: string;
}): Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: string }> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        host: formatHttpClientHost(options.host),
        port: options.port,
        path: options.path,
        method: options.method ?? 'POST',
        headers: options.headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );
    req.on('error', reject);
    if (options.body !== undefined) {
      req.write(options.body);
    }
    req.end();
  });
}

describe('v1.3.1 hardening suite', () => {
  const cleanups: Array<() => Promise<void> | void> = [];
  const tempDirs: string[] = [];

  function makeTempDir(prefix = 'hestiacp-v131-'): string {
    const dir = mkdtempSync(path.join(tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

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
    vi.restoreAllMocks();
  });

  describe('1. RBAC scoping and collection filtering', () => {
    it('denies toolkit user/globalAllUsers tools under user, domain, and protectAdminUser scope', async () => {
      const makeScopedToolkitClient = async (policyOverrides: Partial<TargetPolicy>) => {
        const target = makeSshTarget({
          policy: makePolicy({
            allowWrite: true,
            allowDestructive: true,
            allowSystem: true,
            allowNonInteractiveConfirm: true,
            ...policyOverrides,
          }),
        });
        const registry = TargetRegistry.fromTargets(target.policy, [target]);
        const dispatched: string[] = [];
        const runner: SshCommandRunner = async (_file, argv) => {
          const cmd = argv[argv.length - 1] ?? '';
          if (cmd.includes('hestia.conf')) {
            return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
          }
          dispatched.push(cmd);
          return { exitCode: 0, stdout: 'OK', stderr: '' };
        };
        const executor = createHestiaExecutor({
          registry,
          transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
        });
        const server = new McpServer({ name: 'rbac-tk', version: '1.0.0' }, { capabilities: { tools: {} } });
        registerUsefulMutationTools(server, registry, executor);
        const client = new Client({ name: 'rbac-tk-client', version: '1.0.0' });
        const [cTx, sTx] = InMemoryTransport.createLinkedPair();
        await Promise.all([client.connect(cTx), server.connect(sTx)]);
        cleanups.push(async () => {
          await client.close();
          await server.close();
          await executor.close();
        });
        return { client, dispatched };
      };

      const { client: allowUserClient, dispatched: allowDispatched } = await makeScopedToolkitClient({
        allowedUsers: ['alice'],
      });

      const outOfScopeFix = (await allowUserClient.callTool({
        name: 'hestia_fix_web_permissions',
        arguments: { user: 'bob', mode: 'apply', dryRun: false },
      })) as CallToolResult;
      expect(outOfScopeFix.isError).toBe(true);
      expect((outOfScopeFix.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');

      const outOfScopeRestic = (await allowUserClient.callTool({
        name: 'hestia_restic_export_tar',
        arguments: { user: 'bob', dryRun: false },
      })) as CallToolResult;
      expect(outOfScopeRestic.isError).toBe(true);
      expect((outOfScopeRestic.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');

      const globalRetention = (await allowUserClient.callTool({
        name: 'hestia_backup_retention_apply',
        arguments: { dryRun: false, confirm: true },
      })) as CallToolResult;
      expect(globalRetention.isError).toBe(true);
      expect((globalRetention.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');
      expect(allowDispatched).toEqual([]);

      const { client: denyAdminClient, dispatched: denyDispatched } = await makeScopedToolkitClient({
        deniedUsers: ['blocked'],
        protectAdminUser: true,
      });

      const deniedRetention = (await denyAdminClient.callTool({
        name: 'hestia_backup_retention_apply',
        arguments: { user: 'blocked', dryRun: false, confirm: true },
      })) as CallToolResult;
      expect(deniedRetention.isError).toBe(true);
      expect((deniedRetention.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');

      const adminFix = (await denyAdminClient.callTool({
        name: 'hestia_fix_web_permissions',
        arguments: { user: 'admin', mode: 'apply', dryRun: false },
      })) as CallToolResult;
      expect(adminFix.isError).toBe(true);
      expect((adminFix.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');
      expect(denyDispatched).toEqual([]);

      const { client: domainScopedClient } = await makeScopedToolkitClient({
        allowedDomains: ['allowed.com'],
      });
      const globalDomainRetention = (await domainScopedClient.callTool({
        name: 'hestia_backup_retention_apply',
        arguments: { dryRun: false, confirm: true },
      })) as CallToolResult;
      expect(globalDomainRetention.isError).toBe(true);
      expect((globalDomainRetention.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');
    });

    it('denies comma-separated ALIASES, v-change-domain-owner, v-suspend-user, WP tools, and overlay under RBAC scope', async () => {
      const target = makeSshTarget({
        policy: makePolicy({
          allowWrite: true,
          allowDestructive: true,
          allowSystem: true,
          allowNonInteractiveConfirm: true,
          allowedUsers: ['alice'],
          allowedDomains: ['allowed.com'],
          protectAdminUser: true,
        }),
      });
      const registry = TargetRegistry.fromTargets(target.policy, [target], {
        overlay: {
          rootDir: '/tmp/overlay',
          commands: [
            {
              name: 'custom-site-check',
              description: 'Overlay check',
              risk: 'read',
              binaryPath: '/usr/local/bin/custom-site-check',
              fixedArgs: ['--ok'],
            },
          ],
          statusFiles: [],
          guides: [],
        },
      });

      const executedCmds: string[] = [];
      const runner: SshCommandRunner = async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('hestia.conf')) {
          return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
        }
        executedCmds.push(cmd);
        return { exitCode: 0, stdout: 'OK', stderr: '' };
      };
      const executor = createHestiaExecutor({
        registry,
        transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
      });
      cleanups.push(() => executor.close());

      // 1. Comma-separated ALIASES containing evil.com -> SCOPE_DENIED
      const aliasDeny = (await executor.execute({
        commandName: 'v-add-web-domain-alias',
        rawArgs: ['alice', 'allowed.com', 'allowed.com,evil.com'],
      })) as CallToolResult;
      expect(aliasDeny.isError).toBe(true);
      expect((aliasDeny.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');

      // 2. v-change-domain-owner under active user scope -> SCOPE_DENIED
      const ownerDeny = (await executor.execute({
        commandName: 'v-change-domain-owner',
        rawArgs: ['allowed.com', 'alice'],
      })) as CallToolResult;
      expect(ownerDeny.isError).toBe(true);
      expect((ownerDeny.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');

      // 3. v-suspend-user when allowedDomains is configured -> SCOPE_DENIED
      const suspendDeny = (await executor.execute({
        commandName: 'v-suspend-user',
        rawArgs: ['alice'],
      })) as CallToolResult;
      expect(suspendDeny.isError).toBe(true);
      expect((suspendDeny.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');

      // 4. Overlay execution when user/domain scope is active -> SCOPE_DENIED
      const overlayServer = new McpServer({ name: 'ov-test', version: '1.0.0' }, { capabilities: { tools: {} } });
      registerOverlayTools(overlayServer, registry, executor);
      registerWordpressMutationTools(overlayServer, registry, executor);
      const ovClient = new Client({ name: 'ov-client', version: '1.0.0' });
      const [cTx, sTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([ovClient.connect(cTx), overlayServer.connect(sTx)]);
      cleanups.push(async () => {
        await ovClient.close();
        await overlayServer.close();
      });

      const ovRes = (await ovClient.callTool({
        name: 'hestia_run_overlay_command',
        arguments: { name: 'custom-site-check' },
      })) as CallToolResult;
      expect(ovRes.isError).toBe(true);
      expect((ovRes.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');

      // 5. WP tools: user, domain, and alias violations -> SCOPE_DENIED
      const wpBlockUser = (await ovClient.callTool({
        name: 'hestia_wp_block_xmlrpc',
        arguments: { user: 'bob', domain: 'allowed.com', dryRun: false },
      })) as CallToolResult;
      expect((wpBlockUser.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');

      const wpBlockDomain = (await ovClient.callTool({
        name: 'hestia_wp_block_xmlrpc',
        arguments: { user: 'alice', domain: 'evil.com', dryRun: false },
      })) as CallToolResult;
      expect((wpBlockDomain.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');

      const wpBlockAlias = (await ovClient.callTool({
        name: 'hestia_wp_block_xmlrpc',
        arguments: { user: 'alice', domain: 'allowed.com', aliases: ['evil.com'], dryRun: false },
      })) as CallToolResult;
      expect((wpBlockAlias.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');

      const wpSaltUser = (await ovClient.callTool({
        name: 'hestia_wp_rotate_salts',
        arguments: { user: 'bob', domain: 'allowed.com', dryRun: false, confirm: true },
      })) as CallToolResult;
      expect((wpSaltUser.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');

      const wpSaltDomain = (await ovClient.callTool({
        name: 'hestia_wp_rotate_salts',
        arguments: { user: 'alice', domain: 'evil.com', dryRun: false, confirm: true },
      })) as CallToolResult;
      expect((wpSaltDomain.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');

      expect(executedCmds).toEqual([]);
    });

    it('filters v-list-users, v-list-web/mail-domains, and hestia_ssl_expiry_audit in both text and structuredContent', async () => {
      const target = makeSshTarget({
        policy: makePolicy({
          allowedUsers: ['alice'],
          deniedUsers: ['charlie'],
          allowedDomains: ['allowed.com', '*.allowed.com'],
        }),
      });
      const registry = TargetRegistry.fromTargets(target.policy, [target]);

      const sslProbedDomains: string[] = [];
      const enumeratedUsersForDomains: string[] = [];

      const runner: SshCommandRunner = async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('hestia.conf')) {
          return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
        }
        if (cmd.includes('v-list-users')) {
          return {
            exitCode: 0,
            stdout: JSON.stringify({
              alice: { PACKAGE: 'default' },
              bob: { PACKAGE: 'secret-bob-pkg' },
              charlie: { PACKAGE: 'secret-charlie-pkg' },
            }),
            stderr: '',
          };
        }
        if (cmd.includes('v-list-web-domains')) {
          const match = cmd.match(/v-list-web-domains\s+'([^']+)'/);
          if (match?.[1]) {
            enumeratedUsersForDomains.push(match[1]);
          }
          return {
            exitCode: 0,
            stdout: JSON.stringify({
              'allowed.com': { SSL: 'yes', IP: '198.51.100.1' },
              'sub.allowed.com': { SSL: 'yes', IP: '198.51.100.2' },
              'evil.com': { SSL: 'yes', IP: '198.51.100.99' },
            }),
            stderr: '',
          };
        }
        if (cmd.includes('v-list-mail-domains')) {
          return {
            exitCode: 0,
            stdout: JSON.stringify({
              'allowed.com': { SSL: 'yes' },
              'forbidden-mail.org': { SSL: 'yes' },
            }),
            stderr: '',
          };
        }
        if (cmd.includes('v-list-web-domain-ssl') || cmd.includes('v-list-mail-domain-ssl')) {
          const parts = cmd.split(/\s+/);
          const domainArg = parts.find((p) => p.includes('.com') || p.includes('.org')) ?? 'unknown';
          sslProbedDomains.push(domainArg.replace(/'/g, ''));
          return {
            exitCode: 0,
            stdout: JSON.stringify({
              'allowed.com': {
                SUBJECT: 'allowed.com',
                ISSUER: 'R10',
                NOT_BEFORE: '2026-01-01',
                NOT_AFTER: '2030-01-01',
              },
              'sub.allowed.com': {
                SUBJECT: 'sub.allowed.com',
                ISSUER: 'R10',
                NOT_BEFORE: '2026-01-01',
                NOT_AFTER: '2030-01-01',
              },
            }),
            stderr: '',
          };
        }
        return { exitCode: 0, stdout: '{}', stderr: '' };
      };

      const executor = createHestiaExecutor({
        registry,
        transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
      });
      cleanups.push(() => executor.close());

      const usersRes = (await executor.execute({
        commandName: 'v-list-users',
        rawArgs: ['json'],
      })) as CallToolResult;
      const usersText = usersRes.content[0]?.type === 'text' ? usersRes.content[0].text : '';
      const usersData = (usersRes.structuredContent as { data: Record<string, unknown> }).data;
      expect(Object.keys(usersData)).toEqual(['alice']);
      expect(usersText).toContain('alice');
      expect(usersText).not.toContain('bob');
      expect(usersText).not.toContain('charlie');

      const webRes = (await executor.execute({
        commandName: 'v-list-web-domains',
        rawArgs: ['alice', 'json'],
      })) as CallToolResult;
      const webText = webRes.content[0]?.type === 'text' ? webRes.content[0].text : '';
      const webData = (webRes.structuredContent as { data: Record<string, unknown> }).data;
      expect(Object.keys(webData).sort()).toEqual(['allowed.com', 'sub.allowed.com']);
      expect(webText).not.toContain('evil.com');

      const mailRes = (await executor.execute({
        commandName: 'v-list-mail-domains',
        rawArgs: ['alice', 'json'],
      })) as CallToolResult;
      const mailText = mailRes.content[0]?.type === 'text' ? mailRes.content[0].text : '';
      const mailData = (mailRes.structuredContent as { data: Record<string, unknown> }).data;
      expect(Object.keys(mailData)).toEqual(['allowed.com']);
      expect(mailText).not.toContain('forbidden-mail.org');

      // Now test hestia_ssl_expiry_audit filtering + early-stop maxDomains=1
      enumeratedUsersForDomains.length = 0;
      const server = new McpServer({ name: 'ssl-audit-test', version: '1.0.0' }, { capabilities: { tools: {} } });
      registerDiagnosticTools(server, executor);
      const client = new Client({ name: 'ssl-audit-client', version: '1.0.0' });
      const [cTx, sTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([client.connect(cTx), server.connect(sTx)]);
      cleanups.push(async () => {
        await client.close();
        await server.close();
      });

      const sslAuditRes = (await client.callTool({
        name: 'hestia_ssl_expiry_audit',
        arguments: { maxDomains: 1, includeMail: true },
      })) as CallToolResult;
      expect(sslAuditRes.isError).not.toBe(true);
      expect(enumeratedUsersForDomains).toEqual(['alice']);
      expect(sslProbedDomains).not.toContain('evil.com');
      expect(sslProbedDomains).not.toContain('forbidden-mail.org');
      expect(sslProbedDomains).toHaveLength(1);
    });

    it('enforces RBAC on REST and SSH hestia_tail_log without reading denied owner logs', async () => {
      const restCommandsCalled: string[] = [];
      const httpSrv = createHttpServer((req, res) => {
        let body = '';
        req.on('data', (chunk: Buffer) => {
          body += chunk.toString('utf8');
        });
        req.on('end', () => {
          const params = new URLSearchParams(body);
          const cmd = params.get('cmd') ?? '';
          restCommandsCalled.push(cmd);
          res.statusCode = 200;
          res.setHeader('Hestia-Exit-Code', '0');
          if (cmd === 'v-list-sys-config') {
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({ config: { VERSION: VERIFIED_HESTIA_VERSION } }));
            return;
          }
          if (cmd === 'v-search-domain-owner') {
            const domain = params.get('arg1');
            res.end(domain === 'bob.allowed.com' ? 'bob\n' : 'alice\n');
            return;
          }
          res.end(`log line for ${cmd}`);
        });
      });
      await new Promise<void>((resolve) => httpSrv.listen(0, '127.0.0.1', () => resolve()));
      cleanups.push(
        () =>
          new Promise<void>((resolve) => {
            httpSrv.closeAllConnections?.();
            httpSrv.close(() => resolve());
          }),
      );

      const port = (httpSrv.address() as AddressInfo).port;
      const apiTarget = makeApiTarget({
        id: 'api-scoped',
        apiUrl: `http://127.0.0.1:${port}`,
        policy: makePolicy({
          allowInsecureHttp: true,
          allowedUsers: ['alice'],
          allowedDomains: ['*.allowed.com', 'allowed.com'],
        }),
      });
      const sshCalledCommands: string[] = [];
      const sshTarget = makeSshTarget({
        id: 'ssh-scoped',
        policy: makePolicy({
          allowedUsers: ['alice'],
          allowedDomains: ['*.allowed.com', 'allowed.com'],
        }),
      });
      const sshRunner: SshCommandRunner = async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('hestia.conf')) {
          return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
        }
        sshCalledCommands.push(cmd);
        if (cmd.includes('v-search-domain-owner')) {
          return { exitCode: 0, stdout: 'bob\n', stderr: '' };
        }
        return { exitCode: 0, stdout: 'ssh log line\n', stderr: '' };
      };

      const registry = TargetRegistry.fromTargets(apiTarget.policy, [apiTarget, sshTarget]);
      const executor = createHestiaExecutor({
        registry,
        transportFactory: (cfg) =>
          cfg.transport === 'api'
            ? new ApiHestiaTransport(cfg as ApiTargetConfig)
            : new SshHestiaTransport(cfg as SshTargetConfig, sshRunner),
      });
      const server = new McpServer({ name: 'tail-rbac', version: '1.0.0' }, { capabilities: { tools: {} } });
      registerDiagnosticTools(server, executor);
      const client = new Client({ name: 'tail-rbac-client', version: '1.0.0' });
      const [cTx, sTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([client.connect(cTx), server.connect(sTx)]);
      cleanups.push(async () => {
        await client.close();
        await server.close();
        await executor.close();
      });

      // REST domain-access + domain-error work for alice.allowed.com
      const restAccess = (await client.callTool({
        name: 'hestia_tail_log',
        arguments: { targetId: 'api-scoped', logId: 'domain-access', domain: 'alice.allowed.com', lines: 10 },
      })) as CallToolResult;
      expect(restAccess.isError).not.toBe(true);
      expect(restCommandsCalled).toContain('v-list-web-domain-accesslog');

      const restError = (await client.callTool({
        name: 'hestia_tail_log',
        arguments: { targetId: 'api-scoped', logId: 'domain-error', domain: 'alice.allowed.com', lines: 10 },
      })) as CallToolResult;
      expect(restError.isError).not.toBe(true);
      expect(restCommandsCalled).toContain('v-list-web-domain-errorlog');

      // Out-of-scope domain denied BEFORE v-search-domain-owner
      restCommandsCalled.length = 0;
      const outDomainRest = (await client.callTool({
        name: 'hestia_tail_log',
        arguments: { targetId: 'api-scoped', logId: 'domain-access', domain: 'evil.org' },
      })) as CallToolResult;
      expect(outDomainRest.isError).toBe(true);
      expect((outDomainRest.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');
      expect(restCommandsCalled).not.toContain('v-search-domain-owner');

      // In-scope domain owned by bob -> ZERO calls to v-list-web-domain-accesslog / errorlog
      restCommandsCalled.length = 0;
      const deniedOwnerRest = (await client.callTool({
        name: 'hestia_tail_log',
        arguments: { targetId: 'api-scoped', logId: 'domain-access', domain: 'bob.allowed.com' },
      })) as CallToolResult;
      expect(deniedOwnerRest.isError).toBe(true);
      expect((deniedOwnerRest.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');
      expect(restCommandsCalled).toEqual(['v-search-domain-owner']);
      expect(restCommandsCalled).not.toContain('v-list-web-domain-accesslog');
      expect(restCommandsCalled).not.toContain('v-list-web-domain-errorlog');

      // SSH: out-of-scope domain denied before v-search-domain-owner; denied owner produces ZERO log reads
      const outDomainSsh = (await client.callTool({
        name: 'hestia_tail_log',
        arguments: { targetId: 'ssh-scoped', logId: 'domain-error', domain: 'evil.org' },
      })) as CallToolResult;
      expect((outDomainSsh.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');
      expect(sshCalledCommands).toEqual([]);

      const deniedOwnerSsh = (await client.callTool({
        name: 'hestia_tail_log',
        arguments: { targetId: 'ssh-scoped', logId: 'domain-error', domain: 'bob.allowed.com' },
      })) as CallToolResult;
      expect((deniedOwnerSsh.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');
      expect(sshCalledCommands.some((c) => c.includes('v-search-domain-owner'))).toBe(true);
      expect(sshCalledCommands.some((c) => c.includes('access.log') || c.includes('error.log'))).toBe(false);
    });
  });

  describe('2. REST API transport fail-closed hardening', () => {
    it('fails closed when HTTP 200 omits or sends non-numeric Hestia-Exit-Code', async () => {
      let mode: 'missing' | 'non_numeric' = 'missing';
      const srv = createHttpServer((_req, res) => {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'text/plain');
        if (mode === 'non_numeric') {
          res.setHeader('Hestia-Exit-Code', 'zero');
        }
        res.end('OK');
      });
      await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', () => resolve()));
      cleanups.push(
        () =>
          new Promise<void>((resolve) => {
            srv.closeAllConnections?.();
            srv.close(() => resolve());
          }),
      );

      const port = (srv.address() as AddressInfo).port;
      const target = makeApiTarget({
        apiUrl: `http://127.0.0.1:${port}`,
        policy: makePolicy({ allowInsecureHttp: true }),
      });
      const transport = new ApiHestiaTransport(target, { readRetries: 0 });
      cleanups.push(() => transport.close());
      const readCmd = getCommand('v-list-users')!;

      mode = 'missing';
      await expect(
        transport.execute({
          targetId: target.id,
          command: readCmd,
          args: ['json'],
          redactedArgs: ['json'],
          timeoutMs: 5_000,
          maxOutputBytes: 65_536,
        }),
      ).rejects.toThrow(/Missing or malformed Hestia-Exit-Code/);
      expect(new MissingHestiaExitCodeError(200, null).name).toBe('MissingHestiaExitCodeError');

      mode = 'non_numeric';
      await expect(
        transport.execute({
          targetId: target.id,
          command: readCmd,
          args: ['json'],
          redactedArgs: ['json'],
          timeoutMs: 5_000,
          maxOutputBytes: 65_536,
        }),
      ).rejects.toThrow(/Hestia-Exit-Code/);
    });

    it('throws on aborted response stream and reports uncertain outcome on aborted/timed-out mutations', async () => {
      const readCmd = getCommand('v-list-users')!;
      const mutCmd = getCommand('v-add-user')!;

      // Mock fetch returning a stream whose read() aborts mid-stream before returning done: true
      const controller = new AbortController();
      const partialStream = new ReadableStream<Uint8Array>({
        pull(streamCtrl) {
          streamCtrl.enqueue(new TextEncoder().encode('partial-chunk'));
          queueMicrotask(() => {
            controller.abort(new Error('stream aborted mid-read'));
            streamCtrl.close();
          });
        },
      });
      vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
        new Response(partialStream, {
          status: 200,
          headers: { 'Hestia-Exit-Code': '0' },
        }),
      );

      const target = makeApiTarget({
        apiUrl: 'http://127.0.0.1:8083',
        policy: makePolicy({ allowInsecureHttp: true, allowWrite: true }),
      });
      const transport = new ApiHestiaTransport(target, { readRetries: 0 });
      cleanups.push(() => transport.close());

      await expect(
        transport.execute({
          targetId: target.id,
          command: readCmd,
          args: ['json'],
          redactedArgs: ['json'],
          timeoutMs: 5_000,
          maxOutputBytes: 65_536,
          signal: controller.signal,
        } as never),
      ).rejects.toThrow(/aborted/i);

      // Timed-out mutation surfaces uncertain-outcome wording
      const slowSrv = createHttpServer((_req, res) => {
        res.statusCode = 200;
        res.setHeader('Hestia-Exit-Code', '0');
        // Never finishes within short timeout
      });
      await new Promise<void>((resolve) => slowSrv.listen(0, '127.0.0.1', () => resolve()));
      cleanups.push(
        () =>
          new Promise<void>((resolve) => {
            slowSrv.closeAllConnections?.();
            slowSrv.close(() => resolve());
          }),
      );
      const slowPort = (slowSrv.address() as AddressInfo).port;
      const mutTarget = makeApiTarget({
        apiUrl: `http://127.0.0.1:${slowPort}`,
        policy: makePolicy({ allowInsecureHttp: true, allowWrite: true }),
      });
      const mutTransport = new ApiHestiaTransport(mutTarget, { readRetries: 0 });
      cleanups.push(() => mutTransport.close());

      await expect(
        mutTransport.execute({
          targetId: mutTarget.id,
          command: mutCmd,
          args: ['alice', 'pass123', 'a@example.com'],
          redactedArgs: ['alice', '[REDACTED]', 'a@example.com'],
          timeoutMs: 60,
          maxOutputBytes: 65_536,
        }),
      ).rejects.toThrow(/Outcome uncertain: remote mutation may have executed before timeout\/cancellation/);
    });
  });

  describe('3. Composite approval, serialization, and tasks', () => {
    it('rejects plan fingerprint drift, detects firewall drift, and serializes concurrent apply calls', async () => {
      let fwRules: Record<string, Record<string, string>> = {
        '1': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '22', IP: '0.0.0.0/0', SUSPENDED: 'no' },
        '2': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '8083', IP: '0.0.0.0/0', SUSPENDED: 'no' },
        '3': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '21', IP: '0.0.0.0/0', SUSPENDED: 'no' },
      };
      let toolkitInstalled = true;
      let driftAdvisorFinding = false;
      let driftRulesOnConfirm = false;
      let trackConcurrency = false;
      let activeConcurrentApplies = 0;
      let maxObservedConcurrency = 0;
      const deletedRuleCalls: string[] = [];

      const runner: SshCommandRunner = async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('hestia.conf') && !cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
        }
        if (cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: makePlatformProbeStdout(toolkitInstalled), stderr: '' };
        }
        if (cmd === 'ls -1 /usr/local/hestia/bin') {
          return {
            exitCode: 0,
            stdout: 'v-harden-server\nv-optimize-fail2ban\nv-optimize-logrotate\n',
            stderr: '',
          };
        }
        if (cmd.includes('hestia-tools-version-hold.state') || cmd === 'apt-mark showhold') {
          return { exitCode: 0, stdout: '', stderr: '' };
        }
        const advMatch = cmd.match(/__ADV_([a-f0-9]+)_SYSCTL__/);
        if (advMatch?.[1]) {
          const n = advMatch[1];
          return {
            exitCode: 0,
            stdout: [
              `__ADV_${n}_SYSCTL__`,
              driftAdvisorFinding ? 'net.ipv4.tcp_syncookies = 1' : 'net.ipv4.tcp_syncookies = 0',
              `__ADV_${n}_NET_IFACES__`,
              'eth0',
            ].join('\n'),
            stderr: '',
          };
        }
        const portMatch = cmd.match(/---PORT_EXPOSURE_META:([a-f0-9]+)---/);
        if (portMatch?.[1]) {
          if (trackConcurrency) {
            activeConcurrentApplies += 1;
            maxObservedConcurrency = Math.max(maxObservedConcurrency, activeConcurrentApplies);
            await new Promise((r) => setTimeout(r, 40));
          }
          const n = portMatch[1];
          const res = {
            exitCode: 0,
            stdout: [
              `---PORT_EXPOSURE_META:${n}---`,
              'EXEC_MODE=direct',
              `---PORT_EXPOSURE_SOCKETS:${n}---`,
              'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*',
              'tcp LISTEN 0 128 0.0.0.0:8083 0.0.0.0:*',
              'tcp LISTEN 0 128 0.0.0.0:3306 0.0.0.0:*',
              `---PORT_EXPOSURE_IPV6_ADDR:${n}---`,
              `---PORT_EXPOSURE_IPV6_GUARD:${n}---`,
              `PORT_EXPOSURE_NONCE=${n}`,
            ].join('\n'),
            stderr: '',
          };
          if (trackConcurrency) {
            activeConcurrentApplies -= 1;
          }
          return res;
        }
        if (cmd.includes('v-list-firewall')) {
          const rulesToReturn = driftRulesOnConfirm
            ? {
                ...fwRules,
                '3': { ACTION: 'DROP', PROTOCOL: 'UDP', PORT: '9999', IP: '10.0.0.0/8', SUSPENDED: 'no' },
              }
            : fwRules;
          if (driftRulesOnConfirm) {
            // Only drift on the second v-list-firewall call inside the execute phase (right before delete)
            driftRulesOnConfirm = false;
          }
          return { exitCode: 0, stdout: JSON.stringify(rulesToReturn), stderr: '' };
        }
        if (cmd.includes('v-list-sys-config')) {
          return { exitCode: 0, stdout: JSON.stringify({ config: { BACKEND_PORT: '8083' } }), stderr: '' };
        }
        if (cmd.includes('v-delete-firewall-rule')) {
          deletedRuleCalls.push(cmd);
        }
        return { exitCode: 0, stdout: 'OK', stderr: '' };
      };

      const target = makeSshTarget({
        policy: makePolicy({
          ...resolveModePolicy('pro'),
          allowNonInteractiveConfirm: true,
        }),
      });
      const registry = TargetRegistry.fromTargets(target.policy, [target]);
      const executor = createHestiaExecutor({
        registry,
        transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
      });
      const server = new McpServer({ name: 'comp-test', version: '1.0.0' }, { capabilities: { tools: {} } });
      registerHostProUltraMutationTools(server, registry, executor);
      const client = new Client({ name: 'comp-client', version: '1.0.0' });
      const [cTx, sTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([client.connect(cTx), server.connect(sTx)]);
      cleanups.push(async () => {
        await client.close();
        await server.close();
        await executor.close();
      });

      // A. Plan fingerprint drift in hestia_guided_hardening_apply
      const hardDry = (await client.callTool({
        name: 'hestia_guided_hardening_apply',
        arguments: { profile: 'public_hosting', hardenProfile: 'all', dry_run: true },
      })) as CallToolResult;
      const hardToken = (hardDry.structuredContent as { confirmationToken: string }).confirmationToken;
      driftAdvisorFinding = true; // Advisor sysctl finding resolves -> hestia_harden_apply drops out of plan
      const hardDriftExec = (await client.callTool({
        name: 'hestia_guided_hardening_apply',
        arguments: {
          profile: 'public_hosting',
          hardenProfile: 'all',
          dry_run: false,
          confirm: true,
          confirmationToken: hardToken,
        },
      })) as CallToolResult;
      expect(hardDriftExec.isError).toBe(true);
      expect((hardDriftExec.structuredContent as { reasonCode: string }).reasonCode).toBe(
        'INVALID_CONFIRMATION_TOKEN',
      );
      void toolkitInstalled;

      // B. Plan fingerprint drift in hestia_apply_profile_firewall
      const fwDry1 = (await client.callTool({
        name: 'hestia_apply_profile_firewall',
        arguments: { profile: 'wordpress_agency' },
      })) as CallToolResult;
      const fwToken1 = (fwDry1.structuredContent as { confirmationToken: string }).confirmationToken;
      // Mutate firewall state so plan changes (new world-open FTP rule on port 21)
      fwRules = {
        ...fwRules,
        '5': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '21', IP: '0.0.0.0/0', SUSPENDED: 'no' },
      };
      const fwPlanDriftExec = (await client.callTool({
        name: 'hestia_apply_profile_firewall',
        arguments: {
          profile: 'wordpress_agency',
          dry_run: false,
          confirm: true,
          confirmationToken: fwToken1,
        },
      })) as CallToolResult;
      expect(fwPlanDriftExec.isError).toBe(true);
      expect((fwPlanDriftExec.structuredContent as { reasonCode: string }).reasonCode).toBe(
        'INVALID_CONFIRMATION_TOKEN',
      );

      // C. Firewall live drift between confirm-preview and deletion aborts with FIREWALL_DRIFT_DETECTED
      const fwDry2 = (await client.callTool({
        name: 'hestia_apply_profile_firewall',
        arguments: { profile: 'wordpress_agency' },
      })) as CallToolResult;
      const fwToken2 = (fwDry2.structuredContent as { confirmationToken: string }).confirmationToken;
      // Wrap runner so the first v-list-firewall during apply matches preview, and the second (pre-delete) drifts
      let listFwCount = 0;
      const originalRules = { ...fwRules };
      const driftedRules = {
        ...fwRules,
        '3': { ACTION: 'DROP', PROTOCOL: 'UDP', PORT: '9999', IP: '10.0.0.0/8', SUSPENDED: 'no' },
      };
      fwRules = originalRules;
      // Use a fresh server with custom list counter for exact 2nd-read drift
      const driftRunner: SshCommandRunner = async (file, argv, opts) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('v-list-firewall')) {
          listFwCount += 1;
          // 1st call is inside dry-run or pre-gate check; 2nd call is pre-delete live check
          const payload = listFwCount >= 3 ? driftedRules : originalRules;
          return { exitCode: 0, stdout: JSON.stringify(payload), stderr: '' };
        }
        return runner(file, argv, opts);
      };
      const driftExec = createHestiaExecutor({
        registry,
        transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, driftRunner),
      });
      const driftServer = new McpServer({ name: 'drift-test', version: '1.0.0' }, { capabilities: { tools: {} } });
      registerHostProUltraMutationTools(driftServer, registry, driftExec);
      const driftClient = new Client({ name: 'drift-client', version: '1.0.0' });
      const [dcTx, dsTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([driftClient.connect(dcTx), driftServer.connect(dsTx)]);
      cleanups.push(async () => {
        await driftClient.close();
        await driftServer.close();
        await driftExec.close();
      });

      const dDry = (await driftClient.callTool({
        name: 'hestia_apply_profile_firewall',
        arguments: { profile: 'wordpress_agency' },
      })) as CallToolResult;
      const dToken = (dDry.structuredContent as { confirmationToken: string }).confirmationToken;
      deletedRuleCalls.length = 0;
      const dApply = (await driftClient.callTool({
        name: 'hestia_apply_profile_firewall',
        arguments: {
          profile: 'wordpress_agency',
          dry_run: false,
          confirm: true,
          confirmationToken: dToken,
        },
      })) as CallToolResult;
      expect(dApply.isError).toBe(true);
      expect((dApply.structuredContent as { reasonCode: string }).reasonCode).toBe('FIREWALL_DRIFT_DETECTED');
      expect(deletedRuleCalls).toEqual([]);

      // D. Concurrent calls on the same target serialize cleanly via per-target mutex
      trackConcurrency = true;
      await Promise.all([
        client.callTool({ name: 'hestia_apply_profile_firewall', arguments: { profile: 'wordpress_agency' } }),
        client.callTool({ name: 'hestia_apply_profile_firewall', arguments: { profile: 'wordpress_agency' } }),
      ]);
      trackConcurrency = false;
      expect(maxObservedConcurrency).toBe(1);
      void fwToken2;
    });

    it('runs task-eligible high-risk tools on a form-capable client in Task mode using confirmationToken', async () => {
      const target = makeSshTarget({
        policy: makePolicy({
          ...resolveModePolicy('ultra'),
          allowNonInteractiveConfirm: true,
        }),
      });
      const registry = TargetRegistry.fromTargets(target.policy, [target]);
      const runner: SshCommandRunner = async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('hestia.conf')) {
          return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
        }
        return { exitCode: 0, stdout: 'APT_UPGRADE_OK', stderr: '' };
      };
      const server = createHestiaMcpServer({
        registry,
        transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
      });
      const formClient = new Client(
        { name: 'form-capable-task-client', version: '1.0.0' },
        { capabilities: { elicitation: { form: {} } } },
      );
      const [cTx, sTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([formClient.connect(cTx), server.connect(sTx)]);
      cleanups.push(async () => {
        await formClient.close();
        await server.close();
      });

      const waitForTask = async (taskId: string) => {
        for (let i = 0; i < 40; i += 1) {
          const status = await formClient.request(
            { method: 'tasks/get', params: { taskId } },
            GetTaskResultSchema,
          );
          if (status.status !== 'working') {
            return formClient.request(
              { method: 'tasks/result', params: { taskId } },
              GetTaskPayloadResultSchema,
            );
          }
          await new Promise((r) => setTimeout(r, 15));
        }
        throw new Error(`Timed out waiting for task ${taskId}`);
      };

      const dryTask = await formClient.request(
        {
          method: 'tasks/create',
          params: {
            name: 'hestia_ultra_apt_security_upgrade',
            arguments: { mode: 'security_only', dry_run: true },
          },
        } as never,
        CreateTaskResultSchema,
      );
      const dryPayload = (await waitForTask(dryTask.task.taskId)) as CallToolResult;
      expect(dryPayload.isError).not.toBe(true);
      const token = (dryPayload.structuredContent as { confirmationToken: string }).confirmationToken;
      expect(token).toBeTruthy();

      const execTask = await formClient.request(
        {
          method: 'tasks/create',
          params: {
            name: 'hestia_ultra_apt_security_upgrade',
            arguments: {
              mode: 'security_only',
              dry_run: false,
              confirm: true,
              confirmationToken: token,
            },
          },
        } as never,
        CreateTaskResultSchema,
      );
      const execPayload = (await waitForTask(execTask.task.taskId)) as CallToolResult;
      expect(execPayload.isError).not.toBe(true);
      expect((execPayload.structuredContent as { reasonCode?: string }).reasonCode).not.toBe(
        'ELICITATION_UNSUPPORTED_IN_TASK',
      );
      expect((execPayload.structuredContent as { ok: boolean }).ok).toBe(true);
    });
  });

  describe('4. Toolkit provenance and real bash verify_integrity execution', () => {
    it('enforces HESTIACP_TOOLKIT_GIT_REF pin conflicts and accepts ref in hestia_toolkit_manage', async () => {
      const prevRef = process.env.HESTIACP_TOOLKIT_GIT_REF;
      const pinnedSha = '0123456789abcdef0123456789abcdef01234567';
      const otherSha = 'fedcba9876543210fedcba9876543210fedcba98';
      process.env.HESTIACP_TOOLKIT_GIT_REF = pinnedSha;
      cleanups.push(() => {
        if (prevRef === undefined) {
          delete process.env.HESTIACP_TOOLKIT_GIT_REF;
        } else {
          process.env.HESTIACP_TOOLKIT_GIT_REF = prevRef;
        }
      });

      expect(() =>
        buildHostMutationCommand(
          {
            kind: 'toolkit_manage',
            targetId: 'default',
            action: 'install',
            ref: otherSha,
            timeoutMs: 30_000,
            maxOutputBytes: 65_536,
          },
          'direct',
        ),
      ).toThrow(/TOOLKIT_REF_PIN_CONFLICT/);

      const matching = buildHostMutationCommand(
        {
          kind: 'toolkit_manage',
          targetId: 'default',
          action: 'install',
          ref: pinnedSha,
          timeoutMs: 30_000,
          maxOutputBytes: 65_536,
        },
        'direct',
      );
      expect(matching.command).toContain(`TOOLKIT_PINNED_REF=${pinnedSha}`);
      expect(matching.command).toContain('TOOLKIT_REF_MISMATCH');

      const target = makeSshTarget({
        policy: makePolicy({ ...resolveModePolicy('pro'), allowNonInteractiveConfirm: true }),
      });
      const registry = TargetRegistry.fromTargets(target.policy, [target]);
      const runner: SshCommandRunner = async () => ({
        exitCode: 0,
        stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`,
        stderr: '',
      });
      const executor = createHestiaExecutor({
        registry,
        transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
      });
      const server = new McpServer({ name: 'tk-pin-test', version: '1.0.0' }, { capabilities: { tools: {} } });
      registerUsefulMutationTools(server, registry, executor);
      const client = new Client({ name: 'tk-pin-client', version: '1.0.0' });
      const [cTx, sTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([client.connect(cTx), server.connect(sTx)]);
      cleanups.push(async () => {
        await client.close();
        await server.close();
        await executor.close();
      });

      const toolsList = await client.listTools();
      const tkTool = toolsList.tools.find((t) => t.name === 'hestia_toolkit_manage');
      const props = tkTool?.inputSchema.properties as Record<string, unknown> | undefined;
      expect(props?.['ref']).toBeDefined();

      const conflictRes = (await client.callTool({
        name: 'hestia_toolkit_manage',
        arguments: { action: 'update', ref: otherSha, dry_run: true },
      })) as CallToolResult;
      expect(conflictRes.isError).toBe(true);
      expect((conflictRes.structuredContent as { reasonCode: string }).reasonCode).toBe(
        'TOOLKIT_REF_PIN_CONFLICT',
      );
    });

    it('runs real bash verify_integrity against temp git/bin fixtures for all 5 failure/pass paths', () => {
      const built = buildHostMutationCommand(
        {
          kind: 'toolkit_manage',
          targetId: 'default',
          action: 'verify_integrity',
          timeoutMs: 30_000,
          maxOutputBytes: 65_536,
        },
        'direct',
      );
      expect(built.command.startsWith('bash -euo pipefail -c ')).toBe(true);

      const bashExe = findRealBashExecutable();
      if (!bashExe) {
        return;
      }

      const root = makeTempDir('hestiacp-verify-');
      const toolkitDir = path.join(root, 'toolkit');
      const binDir = path.join(root, 'hestia-bin');
      mkdirSync(path.join(toolkitDir, 'bin'), { recursive: true });
      mkdirSync(binDir, { recursive: true });

      const scriptContent = '#!/usr/bin/env bash\necho ok\n';
      const repoScriptPath = path.join(toolkitDir, 'bin', 'v-harden-server');
      const instScriptPath = path.join(binDir, 'v-harden-server');
      writeFileSync(repoScriptPath, scriptContent, 'utf8');
      writeFileSync(instScriptPath, scriptContent, 'utf8');

      const initGit = (args: string[]) => {
        const res = spawnSync('git', ['-C', toolkitDir, ...args], { encoding: 'utf8' });
        if (res.status !== 0) {
          throw new Error(`git ${args.join(' ')} failed: ${res.stderr}`);
        }
      };
      initGit(['init', '-q']);
      initGit(['config', 'user.email', 'test@example.com']);
      initGit(['config', 'user.name', 'Test User']);
      initGit(['remote', 'add', 'origin', HESTIACP_TOOLKIT_REPO_URL]);
      initGit(['add', '.']);
      initGit(['commit', '-q', '-m', 'init']);

      const innerScript = extractBashInnerScript(built.command)
        .replaceAll(HESTIACP_TOOLKIT_INSTALL_DIR, toBashPath(toolkitDir))
        .replaceAll('/usr/local/hestia/bin', toBashPath(binDir));

      const runVerifyBash = () =>
        spawnSync(bashExe, ['-euo', 'pipefail', '-c', innerScript], { encoding: 'utf8' });

      // (1) Clean matching files pass exit 0
      const cleanRes = runVerifyBash();
      expect(cleanRes.status).toBe(0);
      expect(cleanRes.stdout).toContain('TOOLKIT_VERIFIED_COUNT=1');

      // (2) Tampered installed script fails with TOOLKIT_CHECKSUM_MISMATCH
      writeFileSync(instScriptPath, '#!/usr/bin/env bash\necho tampered\n', 'utf8');
      const mismatchRes = runVerifyBash();
      expect(mismatchRes.status).not.toBe(0);
      expect(mismatchRes.stderr).toContain('TOOLKIT_CHECKSUM_MISMATCH');
      writeFileSync(instScriptPath, scriptContent, 'utf8');

      // (3) Dirty git worktree fails with TOOLKIT_DIRTY_WORKTREE
      writeFileSync(path.join(toolkitDir, 'untracked.tmp'), 'dirty', 'utf8');
      const dirtyRes = runVerifyBash();
      expect(dirtyRes.status).not.toBe(0);
      expect(dirtyRes.stderr).toContain('TOOLKIT_DIRTY_WORKTREE');
      rmSync(path.join(toolkitDir, 'untracked.tmp'));

      // (4) Missing installed script fails with TOOLKIT_MISSING_INSTALLED_SCRIPT
      rmSync(instScriptPath);
      const missingRes = runVerifyBash();
      expect(missingRes.status).not.toBe(0);
      expect(missingRes.stderr).toContain('TOOLKIT_MISSING_INSTALLED_SCRIPT');

      // (5) Zero scripts matched fails with TOOLKIT_ZERO_FILES_VERIFIED
      rmSync(repoScriptPath);
      initGit(['add', '-A']);
      initGit(['commit', '-q', '-m', 'remove script']);
      const zeroRes = runVerifyBash();
      expect(zeroRes.status).not.toBe(0);
      expect(zeroRes.stderr).toContain('TOOLKIT_ZERO_FILES_VERIFIED');
    });
  });

  describe('5. Audit log continuity, rotation recovery, and segment verification', () => {
    it('tracks diskLastHash across append failures, writes multi-byte UTF-8, and recovers from .1', () => {
      const dir = makeTempDir('hestiacp-audit-');
      const logFile = path.join(dir, 'audit.jsonl');
      const stderrMsgs: string[] = [];

      const logger = new AuditLogger({
        filePath: logFile,
        maxFileBytes: 10_000,
        skipPosixPermissionCheck: true,
        stderr: (msg) => stderrMsgs.push(msg),
      });

      const makeEvent = (n: number, toolSuffix = '') => ({
        timestamp: `2026-12-05T00:00:0${n}.000Z`,
        targetId: 'default',
        tool: `tool-${n}${toolSuffix}`,
        command: 'v-list-users',
        risk: 'read' as const,
        decision: 'allow' as const,
        argsHash: computeArgsHash([String(n)]),
        redactedArgs: [String(n), 'utf8-\u00e9-\u2603-\ud83d\ude80'],
        exitCode: 0,
        ok: true,
        durationMs: n,
      });

      // 1. Write multi-byte UTF-8 event cleanly
      logger.record(makeEvent(1));
      const savedBeforeFail = readFileSync(logFile, 'utf8');
      const event1 = JSON.parse(savedBeforeFail.trim());
      expect(event1.redactedArgs[1]).toBe('utf8-\u00e9-\u2603-\ud83d\ude80');

      // 2. Induce append failure by swapping file with a directory (fails openSync 'a' on all OSes)
      rmSync(logFile);
      mkdirSync(logFile);
      logger.record(makeEvent(2));
      expect(logger.getDroppedDiskEventCount()).toBe(1);
      expect(stderrMsgs.some((m) => m.includes('Audit log append failed'))).toBe(true);

      // 3. Restore file and record event 3 -> links cleanly to event 1's entryHash and logs recovery
      rmdirSync(logFile);
      writeFileSync(logFile, savedBeforeFail, 'utf8');
      logger.record(makeEvent(3));
      expect(logger.getDroppedDiskEventCount()).toBe(0);
      expect(stderrMsgs.some((m) => m.includes('Audit log disk persistence recovered after 1 dropped disk event(s)'))).toBe(true);

      const persisted = readFileSync(logFile, 'utf8')
        .trim()
        .split('\n')
        .map((l) => JSON.parse(l));
      expect(persisted).toHaveLength(2);
      expect(persisted[1].prevHash).toBe(persisted[0].entryHash);
      expect(verifyAuditLogChain(persisted)).toMatchObject({
        valid: true,
        status: 'valid_complete',
      });

      // 4. Restart recovery from .1 when active file is empty/missing
      const recoveryFile = path.join(dir, 'recover.jsonl');
      writeFileSync(`${recoveryFile}.1`, savedBeforeFail, 'utf8');
      writeFileSync(recoveryFile, '', 'utf8');
      const recoveredLogger = new AuditLogger({
        filePath: recoveryFile,
        skipPosixPermissionCheck: true,
      });
      expect(recoveredLogger.isDegraded()).toBe(false);
      recoveredLogger.record(makeEvent(4));
      const recoveredActive = JSON.parse(readFileSync(recoveryFile, 'utf8').trim());
      expect(recoveredActive.prevHash).toBe(event1.entryHash);

      // 5. Truncated tail line flagged as degraded / broken
      const corruptFile = path.join(dir, 'corrupt.jsonl');
      writeFileSync(corruptFile, `${savedBeforeFail}{"truncated":`, 'utf8');
      const corruptStderr: string[] = [];
      const corruptLogger = new AuditLogger({
        filePath: corruptFile,
        skipPosixPermissionCheck: true,
        stderr: (m) => corruptStderr.push(m),
      });
      expect(corruptLogger.isDegraded()).toBe(true);
      expect(corruptStderr.some((m) => m.includes('degraded'))).toBe(true);
      expect(verifyAuditLogSegments(corruptFile, { skipPosixPermissionCheck: true })).toMatchObject({
        valid: false,
        status: 'broken',
      });
    });

    it('distinguishes empty, valid_complete, valid_partial, legacy, and broken segments and runs audit --json', () => {
      const dir = makeTempDir('hestiacp-seg-');

      // empty
      const emptyPath = path.join(dir, 'empty.jsonl');
      writeFileSync(emptyPath, '', 'utf8');
      expect(verifyAuditLogSegments(emptyPath, { skipPosixPermissionCheck: true })).toMatchObject({
        valid: true,
        status: 'empty',
        startsAtGenesis: true,
        partialChain: false,
      });

      // legacy (pre-hash entries)
      const legacyPath = path.join(dir, 'legacy.jsonl');
      writeFileSync(
        legacyPath,
        `${JSON.stringify({
          timestamp: '2026-12-05T00:00:00.000Z',
          targetId: 'default',
          tool: 't',
          command: 'v-list-users',
          risk: 'read',
          decision: 'allow',
          argsHash: '0'.repeat(64),
          redactedArgs: [],
          ok: true,
          durationMs: 1,
        })}\n`,
        'utf8',
      );
      expect(verifyAuditLogSegments(legacyPath, { skipPosixPermissionCheck: true })).toMatchObject({
        valid: false,
        status: 'legacy',
      });

      // valid_complete + .1 -> active continuity via runAuditCli (rotates once so genesis stays in .1)
      const segPath = path.join(dir, 'rotated.jsonl');
      const rotLogger = new AuditLogger({
        filePath: segPath,
        maxFileBytes: 1400,
        skipPosixPermissionCheck: true,
      });
      for (let i = 1; i <= 5; i += 1) {
        rotLogger.record({
          timestamp: `2026-12-05T00:00:0${i}.000Z`,
          targetId: 'default',
          tool: `tool-${i}`,
          command: 'v-list-users',
          risk: 'read',
          decision: 'allow',
          argsHash: computeArgsHash([String(i)]),
          redactedArgs: [String(i)],
          exitCode: 0,
          ok: true,
          durationMs: i,
        });
      }
      expect(existsSync(`${segPath}.1`)).toBe(true);
      const completeRes = verifyAuditLogSegments(segPath, { skipPosixPermissionCheck: true });
      expect(completeRes).toMatchObject({
        valid: true,
        status: 'valid_complete',
        startsAtGenesis: true,
        partialChain: false,
        hasBackupSegment: true,
        hasActiveSegment: true,
      });

      // CLI audit --json reports .1 -> active continuity (skip permission check on win32 via dir; on POSIX ensure 0o600/0o700)
      if (process.platform !== 'win32') {
        chmodSync(dir, 0o700);
        chmodSync(segPath, 0o600);
        chmodSync(`${segPath}.1`, 0o600);
      }
      let cliOut = '';
      const cliCode = runAuditCli({
        argv: ['--json'],
        env: { HESTIACP_AUDIT_LOG: segPath },
        stdout: (s) => {
          cliOut += s;
        },
      });
      expect(cliCode).toBe(0);
      const cliJson = JSON.parse(cliOut);
      expect(cliJson.ok).toBe(true);
      expect(cliJson.segmentsRead).toEqual(['backup', 'active']);
      expect(cliJson.chainIntegrity).toMatchObject({
        valid: true,
        status: 'valid_complete',
        startsAtGenesis: true,
        partialChain: false,
      });

      // valid_partial when .1 is removed (active starts mid-chain)
      rmSync(`${segPath}.1`);
      const partialRes = verifyAuditLogSegments(segPath, { skipPosixPermissionCheck: true });
      expect(partialRes).toMatchObject({
        valid: true,
        status: 'valid_partial',
        startsAtGenesis: false,
        partialChain: true,
      });
    });
  });

  describe('6. HTTP dual-era, trusted proxies, logBridge, version cache, SSH, and capabilities', () => {
    it('supports 2025-11-25 and 2026-07-28 stateless HTTP, returns 405 on GET/DELETE, and exposes hardened CORS headers', async () => {
      const registry = TargetRegistry.fromEnv({});
      const srv = await startHttpMcpServer({
        host: '127.0.0.1',
        port: 0,
        authToken: TEST_HTTP_TOKEN,
        allowedOrigins: ['https://console.example.test'],
        createServer: () => createHestiaMcpServer({ registry }),
      });
      cleanups.push(() => srv.close());

      // CORS preflight
      const preflight = await fetch(`${srv.url}/mcp`, {
        method: 'OPTIONS',
        headers: {
          Origin: 'https://console.example.test',
          'Access-Control-Request-Method': 'POST',
        },
      });
      expect(preflight.status).toBe(204);
      expect(preflight.headers.get('access-control-allow-methods')).toBe('POST, OPTIONS');
      expect(preflight.headers.get('access-control-allow-headers')).toBe(
        'Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Method, Mcp-Name',
      );

      // GET and DELETE /mcp -> 405 with Allow: POST, OPTIONS
      for (const method of ['GET', 'DELETE'] as const) {
        const res = await fetch(`${srv.url}/mcp`, {
          method,
          headers: { Authorization: `Bearer ${TEST_HTTP_TOKEN}` },
        });
        expect(res.status).toBe(405);
        expect(res.headers.get('allow')).toBe('POST, OPTIONS');
      }

      const postRpc = async (
        id: number,
        method: string,
        params: Record<string, unknown>,
        protocolHeader?: string,
      ) => {
        const res = await fetch(`${srv.url}/mcp`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json, text/event-stream',
            Authorization: `Bearer ${TEST_HTTP_TOKEN}`,
            ...(protocolHeader
              ? { 'MCP-Protocol-Version': protocolHeader, 'Mcp-Method': method }
              : {}),
          },
          body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
        });
        const ct = res.headers.get('content-type') ?? '';
        const raw = await res.text();
        const msgs = ct.includes('text/event-stream')
          ? parseSseJsonMessages(raw)
          : [JSON.parse(raw) as Record<string, unknown>];
        return { status: res.status, message: msgs.find((m) => m['id'] === id) };
      };

      // Era 1: 2025-11-25 initialize + tools/list
      const init2025 = await postRpc(1, 'initialize', {
        protocolVersion: '2025-11-25',
        capabilities: {},
        clientInfo: { name: 'era-2025', version: '1.0.0' },
      });
      expect(init2025.status).toBe(200);
      expect((init2025.message?.['result'] as { protocolVersion?: string })?.protocolVersion).toBe('2025-11-25');

      const tools2025 = await postRpc(2, 'tools/list', {});
      expect(tools2025.status).toBe(200);
      expect(((tools2025.message?.['result'] as { tools?: unknown[] })?.tools ?? []).length).toBeGreaterThan(0);

      // Era 2: 2026-07-28 server/discover + tools/list
      const modernMeta = {
        'io.modelcontextprotocol/protocolVersion': '2026-07-28',
        'io.modelcontextprotocol/clientCapabilities': {},
      };
      const discover2026 = await postRpc(
        3,
        'server/discover',
        { _meta: modernMeta },
        '2026-07-28',
      );
      expect(discover2026.status).toBe(200);
      expect(discover2026.message?.['error']).toBeUndefined();

      const tools2026 = await postRpc(4, 'tools/list', { _meta: modernMeta }, '2026-07-28');
      expect(tools2026.status).toBe(200);
      expect(((tools2026.message?.['result'] as { tools?: unknown[] })?.tools ?? []).length).toBeGreaterThan(0);
    });

    it('enforces HESTIACP_HTTP_TRUSTED_PROXIES validation, 400 fail-closed checks, and per-client rate-limit isolation', async () => {
      const envCfg = loadEnvConfig({
        HESTIACP_HTTP_ENABLED: 'true',
        HESTIACP_HTTP_AUTH_TOKEN: TEST_HTTP_TOKEN,
        HESTIACP_HTTP_TRUSTED_PROXIES: '127.0.0.1, 10.0.0.0/8',
      });
      expect(envCfg.http?.trustedProxies).toEqual(['127.0.0.1', '10.0.0.0/8']);
      expect(() =>
        loadEnvConfig({ HESTIACP_HTTP_TRUSTED_PROXIES: 'not-an-ip' }),
      ).toThrow();

      const registry = TargetRegistry.fromEnv({});
      // 1. Untrusted peer ignores X-Forwarded-For (spoofed XFF does not bypass 429 or isolate IP)
      const untrustedSrv = await startHttpMcpServer({
        host: '127.0.0.1',
        port: 0,
        authToken: TEST_HTTP_TOKEN,
        trustedProxies: ['10.99.0.1'],
        authFailureMaxAttempts: 2,
        createServer: () => createHestiaMcpServer({ registry }),
      });
      cleanups.push(() => untrustedSrv.close());

      for (let i = 0; i < 2; i += 1) {
        const r = await rawHttpPost({
          host: untrustedSrv.host,
          port: untrustedSrv.port,
          path: '/mcp',
          headers: {
            Authorization: 'Bearer wrong-token-000000000000000000000000',
            'X-Forwarded-For': `198.51.100.${i + 10}`,
          },
          body: '{}',
        });
        expect(r.status).toBe(401);
      }
      // 3rd attempt with DIFFERENT spoofed XFF still hits 429 because peer 127.0.0.1 is untrusted
      const untrustedBlocked = await rawHttpPost({
        host: untrustedSrv.host,
        port: untrustedSrv.port,
        path: '/mcp',
        headers: {
          Authorization: 'Bearer wrong-token-000000000000000000000000',
          'X-Forwarded-For': '203.0.113.77',
        },
        body: '{}',
      });
      expect(untrustedBlocked.status).toBe(429);

      // 2. Trusted proxy (127.0.0.1): rejects missing/multi-value/invalid XFF with 400 and isolates rate limits
      const trustedSrv = await startHttpMcpServer({
        host: '127.0.0.1',
        port: 0,
        authToken: TEST_HTTP_TOKEN,
        trustedProxies: ['127.0.0.1'],
        authFailureMaxAttempts: 2,
        createServer: () => createHestiaMcpServer({ registry }),
      });
      cleanups.push(() => trustedSrv.close());

      const missingXff = await rawHttpPost({
        host: trustedSrv.host,
        port: trustedSrv.port,
        path: '/mcp',
        headers: { Authorization: `Bearer ${TEST_HTTP_TOKEN}` },
        body: '{}',
      });
      expect(missingXff.status).toBe(400);

      const multiXff = await rawHttpPost({
        host: trustedSrv.host,
        port: trustedSrv.port,
        path: '/mcp',
        headers: {
          Authorization: `Bearer ${TEST_HTTP_TOKEN}`,
          'X-Forwarded-For': '198.51.100.1, 198.51.100.2',
        },
        body: '{}',
      });
      expect(multiXff.status).toBe(400);

      const invalidXff = await rawHttpPost({
        host: trustedSrv.host,
        port: trustedSrv.port,
        path: '/mcp',
        headers: {
          Authorization: `Bearer ${TEST_HTTP_TOKEN}`,
          'X-Forwarded-For': 'not-an-ip',
        },
        body: '{}',
      });
      expect(invalidXff.status).toBe(400);

      // Exhaust rate limit for client A (198.51.100.10)
      for (let i = 0; i < 3; i += 1) {
        const res = await rawHttpPost({
          host: trustedSrv.host,
          port: trustedSrv.port,
          path: '/mcp',
          headers: {
            Authorization: 'Bearer wrong-token-000000000000000000000000',
            'X-Forwarded-For': '198.51.100.10',
          },
          body: '{}',
        });
        expect(res.status).toBe(i < 2 ? 401 : 429);
      }

      // Client B (198.51.100.20) behind the same trusted proxy succeeds cleanly!
      const clientB = await rawHttpPost({
        host: trustedSrv.host,
        port: trustedSrv.port,
        path: '/mcp',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          Authorization: `Bearer ${TEST_HTTP_TOKEN}`,
          'X-Forwarded-For': '198.51.100.20',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: {
            protocolVersion: '2025-11-25',
            capabilities: {},
            clientInfo: { name: 'client-b', version: '1.0.0' },
          },
        }),
      });
      expect(clientB.status).toBe(200);
    });

    it('preserves sharedExecutor logBridge across concurrent server creation and closure', async () => {
      const target = makeSshTarget();
      const registry = TargetRegistry.fromTargets(target.policy, [target]);
      const executor = createHestiaExecutor({
        registry,
        transportFactory: () => ({
          kind: 'ssh',
          targetId: 'default',
          execute: async () => ({
            ok: true,
            transport: 'ssh',
            targetId: 'default',
            command: 'v-list-users',
            exitCode: 0,
            exitCodeInfo: getHestiaExitCode(0),
            stdout: '{}',
            stderr: '',
            parsedJson: {},
            truncated: false,
            durationMs: 1,
          }),
          detectVersion: async () => VERIFIED_HESTIA_VERSION,
          close: async () => {},
        }),
      });
      cleanups.push(() => executor.close());

      const bridgeEvents: Array<{ level: string; logger: string }> = [];
      executor.setLogBridge?.({
        log: (level, logger) => {
          bridgeEvents.push({ level, logger });
        },
      });

      const srvA = createHestiaMcpServer({ registry, sharedExecutor: executor });
      const srvB = createHestiaMcpServer({ registry, sharedExecutor: executor });
      await srvA.close();
      await executor.execute({ commandName: 'v-add-user', rawArgs: ['alice', 'pass1234', 'a@example.com'] });
      await srvB.close();
      await executor.execute({ commandName: 'v-add-user', rawArgs: ['alice', 'pass1234', 'a@example.com'] });

      expect(bridgeEvents.length).toBeGreaterThanOrEqual(2);
    });

    it('expires/invalidates version cache and reports reachable=false in fleet matrix when live probes fail', async () => {
      let versionDetectCalls = 0;
      let liveProbesFail = false;

      const target = makeSshTarget({
        policy: makePolicy({ allowSystem: true, allowNonInteractiveConfirm: true }),
      });
      const registry = TargetRegistry.fromTargets(target.policy, [target]);
      const executor = createHestiaExecutor({
        registry,
        transportFactory: () => ({
          kind: 'ssh',
          targetId: 'default',
          detectVersion: async () => {
            versionDetectCalls += 1;
            return VERIFIED_HESTIA_VERSION;
          },
          execute: async (req) => ({
            ok: true,
            transport: 'ssh',
            targetId: 'default',
            command: req.command.name,
            exitCode: 0,
            exitCodeInfo: getHestiaExitCode(0),
            stdout: 'OK',
            stderr: '',
            truncated: false,
            durationMs: 1,
          }),
          probeFleetHostSummary: async () => {
            if (liveProbesFail) {
              return {
                ok: false,
                transport: 'ssh',
                targetId: 'default',
                command: 'probe:fleet_host_summary',
                exitCode: 255,
                exitCodeInfo: getHestiaExitCode(255),
                stdout: '',
                stderr: 'Connection timed out',
                truncated: false,
                durationMs: 5,
              };
            }
            return {
              ok: true,
              transport: 'ssh',
              targetId: 'default',
              command: 'probe:fleet_host_summary',
              exitCode: 0,
              exitCodeInfo: getHestiaExitCode(0),
              stdout: JSON.stringify({
                detectedVersion: VERIFIED_HESTIA_VERSION,
                servicesOk: true,
                services: { nginx: { STATE: 'running' } },
                bansOk: true,
                activeBansCount: 0,
              }),
              stderr: '',
              truncated: false,
              durationMs: 5,
            };
          },
          close: async () => {},
        }),
      });
      cleanups.push(() => executor.close());

      // Initial resolve populates cache
      await executor.resolveTargetTransport('default', 'test');
      expect(versionDetectCalls).toBe(1);

      // Cached resolve does not re-probe
      await executor.resolveTargetTransport('default', 'test');
      expect(versionDetectCalls).toBe(1);

      // Explicit invalidation clears cache
      executor.invalidateTargetVersion?.('default');
      await executor.resolveTargetTransport('default', 'test');
      expect(versionDetectCalls).toBe(2);

      // Post-v-update-sys-hestia invalidates cache
      const dryUpdate = (await executor.execute({
        commandName: 'v-update-sys-hestia',
        rawArgs: ['hestia'],
        dryRun: true,
      })) as CallToolResult;
      const updateToken = (dryUpdate.structuredContent as { confirmationToken: string })
        .confirmationToken;
      await executor.execute({
        commandName: 'v-update-sys-hestia',
        rawArgs: ['hestia'],
        confirm: true,
        confirmationToken: updateToken,
      });
      await executor.resolveTargetTransport('default', 'test');
      expect(versionDetectCalls).toBe(3);

      // TTL expiry triggers fresh detectVersion
      const nowSpy = vi.spyOn(Date, 'now').mockReturnValue(Date.now() + DEFAULT_VERSION_CACHE_TTL_MS + 10_000);
      await executor.resolveTargetTransport('default', 'test');
      expect(versionDetectCalls).toBe(4);
      nowSpy.mockRestore();

      // Fleet health matrix reports reachable: false when live probes fail despite cached version
      const server = new McpServer({ name: 'fleet-test', version: '1.0.0' }, { capabilities: { tools: {} } });
      registerServerOpsTools(server, registry, executor);
      const client = new Client({ name: 'fleet-client', version: '1.0.0' });
      const [cTx, sTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([client.connect(cTx), server.connect(sTx)]);
      cleanups.push(async () => {
        await client.close();
        await server.close();
      });

      liveProbesFail = true;
      const fleetRes = (await client.callTool({
        name: 'hestia_fleet_health_matrix',
        arguments: {},
      })) as CallToolResult;
      const targets = (fleetRes.structuredContent as {
        targets: Array<{ reachable: boolean; detectedVersion: string | null; versionDrift: boolean }>;
      }).targets;
      expect(targets[0]).toMatchObject({
        reachable: false,
        detectedVersion: null,
        versionDrift: false,
      });
    });

    it('propagates SSH remainingTimeoutMs, isolates ControlMaster paths, and enforces per-target Pro/Ultra capabilities and 46 basic tools', async () => {
      // 1. SSH runWithPolicy remainingTimeoutMs propagation to runnerOptions and ConnectTimeout
      const observedTimeouts: Array<{ runnerTimeout: number; connectTimeout: string | undefined }> = [];
      let attempt = 0;
      const retryRunner: SshCommandRunner = async (_file, argv, opts) => {
        attempt += 1;
        const ct = argv.find((a) => a.startsWith('ConnectTimeout='));
        observedTimeouts.push({ runnerTimeout: opts.timeoutMs, connectTimeout: ct });
        if (attempt === 1) {
          await new Promise((r) => setTimeout(r, 120));
          return { exitCode: 255, stdout: '', stderr: 'Connection reset' };
        }
        return { exitCode: 0, stdout: '{}', stderr: '' };
      };
      const sshTarget = makeSshTarget({
        sshReadRetries: 1,
        policy: makePolicy({ timeoutMs: 2_500 }),
      });
      const sshTransport = new SshHestiaTransport(sshTarget, retryRunner);
      cleanups.push(() => sshTransport.close());
      await sshTransport.execute({
        targetId: sshTarget.id,
        command: getCommand('v-list-users')!,
        args: ['json'],
        redactedArgs: ['json'],
        timeoutMs: 2_500,
        maxOutputBytes: 65_536,
      });
      expect(observedTimeouts).toHaveLength(2);
      expect(observedTimeouts[1]!.runnerTimeout).toBeLessThan(observedTimeouts[0]!.runnerTimeout);
      expect(observedTimeouts[0]!.connectTimeout).toBe('ConnectTimeout=3');

      // 2. deriveControlMasterPaths isolates by privateKeyPath/knownHostsPath/strictHostKeyChecking and preserves hmcp-<uid>
      const cmBase = makeSshTarget({
        sshControlMaster: true,
        privateKeyPath: '/home/ops/.ssh/key_a',
        knownHostsPath: '/home/ops/.ssh/kh_a',
        strictHostKeyChecking: 'yes',
      });
      const cmDiffKey = makeSshTarget({ ...cmBase, privateKeyPath: '/home/ops/.ssh/key_b' });
      const cmDiffKh = makeSshTarget({ ...cmBase, knownHostsPath: '/home/ops/.ssh/kh_b' });
      const cmDiffStrict = makeSshTarget({ ...cmBase, strictHostKeyChecking: 'accept-new' });

      const pBase = deriveControlMasterPaths(cmBase, '/very/long/custom/temporary/directory/prefix/for/testing');
      expect(path.basename(pBase.dir)).toMatch(/^hmcp-(?:\d+|u)$/);
      expect(deriveControlMasterPaths(cmDiffKey).socketPath).not.toBe(
        deriveControlMasterPaths(cmBase).socketPath,
      );
      expect(deriveControlMasterPaths(cmDiffKh).socketPath).not.toBe(
        deriveControlMasterPaths(cmBase).socketPath,
      );
      expect(deriveControlMasterPaths(cmDiffStrict).socketPath).not.toBe(
        deriveControlMasterPaths(cmBase).socketPath,
      );

      // ensureControlMasterSocketPath runs lstatSync before chmodSync (rejects symlink dir)
      const cmTmp = makeTempDir('hestiacp-cm-');
      const uidSuffix = typeof process.getuid === 'function' ? String(process.getuid()) : 'u';
      const cmDir = path.join(cmTmp, `hmcp-${uidSuffix}`);
      const victimDir = path.join(cmTmp, 'victim');
      mkdirSync(victimDir);
      let symlinkCreated = false;
      try {
        symlinkSync(victimDir, cmDir, 'dir');
        symlinkCreated = true;
      } catch {
        symlinkCreated = false;
      }
      if (symlinkCreated && process.platform !== 'win32') {
        expect(() => ensureControlMasterSocketPath(cmBase, cmTmp)).toThrow(/regular directory/i);
        expect(lstatSync(cmDir).isSymbolicLink()).toBe(true);
      }

      // 3. Per-target Pro/Ultra capabilities: mixed flags do NOT register Pro/Ultra composite tools
      const targetA = makeSshTarget({
        id: 'target-write-only',
        policy: makePolicy({ allowWrite: true, allowSystem: false }),
      });
      const targetB = makeSshTarget({
        id: 'target-system-only',
        policy: makePolicy({ allowWrite: false, allowSystem: true }),
      });
      const mixedRegistry = TargetRegistry.fromTargets(makePolicy(), [targetA, targetB]);
      const caps = mixedRegistry.getEffectiveSurfaceCapabilities();
      expect(caps.allowWrite).toBe(true);
      expect(caps.allowSystem).toBe(true);
      expect(caps.hasProTarget).toBe(false);
      expect(caps.hasUltraTarget).toBe(false);

      const mixedServer = createHestiaMcpServer({ registry: mixedRegistry });
      const mixedClient = new Client({ name: 'mixed-client', version: '1.0.0' });
      const [mcTx, msTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([mixedClient.connect(mcTx), mixedServer.connect(msTx)]);
      cleanups.push(async () => {
        await mixedClient.close();
        await mixedServer.close();
      });
      const mixedTools = (await mixedClient.listTools()).tools.map((t) => t.name);
      expect(mixedTools).not.toContain('hestia_guided_hardening_apply');
      expect(mixedTools).not.toContain('hestia_apply_profile_firewall');
      expect(mixedTools).not.toContain('hestia_host_sysctl_apply');
      expect(mixedTools).not.toContain('hestia_ultra_apt_security_upgrade');
      expect(mixedTools).not.toContain('hestia_ultra_bulk_cleanup');

      // 4. Default basic (dynamic) registered tool count remains exact 46
      const basicRegistry = TargetRegistry.fromEnv({});
      const basicServer = createHestiaMcpServer({ registry: basicRegistry });
      const basicClient = new Client({ name: 'basic-client', version: '1.0.0' });
      const [bcTx, bsTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([basicClient.connect(bcTx), basicServer.connect(bsTx)]);
      cleanups.push(async () => {
        await basicClient.close();
        await basicServer.close();
      });
      const basicListed = await basicClient.listTools();
      expect(basicListed.tools).toHaveLength(46);
    });
  });
});
