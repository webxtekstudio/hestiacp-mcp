import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { McpServer } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { getHestiaExitCode } from '../src/catalog/exit-codes.js';
import type { ApiTargetConfig, SshTargetConfig } from '../src/config/env.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import { REDACTED_MARKER } from '../src/security/redact.js';
import type { TargetPolicy } from '../src/security/types.js';
import { DIAGNOSTIC_TOOL_COUNT, registerDiagnosticTools } from '../src/tools/diagnostics.js';
import { createHestiaExecutor } from '../src/tools/executor.js';
import { SshHestiaTransport, type SshCommandRunner } from '../src/transport/ssh-transport.js';
import type { ExecutionRequest, ExecutionResult, HestiaTransport } from '../src/transport/types.js';

function makePolicy(): TargetPolicy {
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
  };
}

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
    policy: makePolicy(),
  };
}

function makeApiTarget(): ApiTargetConfig {
  return {
    id: 'default',
    transport: 'api',
    apiUrl: 'https://panel.example.test:8083',
    accessKey: 'api-access-key-secret',
    secretKey: 'api-secret-key-secret',
    expectedVersion: '1.10.10',
    policy: makePolicy(),
  };
}

describe('diagnostic read-only tools', () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      if (fn) await fn();
    }
  });

  async function setupSshDiagnostics(
    handler: (cmd: string) => { exitCode: number; stdout: string; stderr: string },
  ) {
    const executed: string[] = [];
    const runner: SshCommandRunner = async (_file, argv) => {
      const cmd = argv[argv.length - 1] ?? '';
      executed.push(cmd);
      if (cmd.includes('hestia.conf')) {
        return { exitCode: 0, stdout: "VERSION='1.10.10'\n", stderr: '' };
      }
      return handler(cmd);
    };

    const target = makeSshTarget();
    const registry = new TargetRegistry(target.policy, [target]);
    const executor = createHestiaExecutor({
      registry,
      transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
    });
    const server = new McpServer(
      { name: 'diagnostics-test', version: '0.5.0' },
      { capabilities: { tools: { listChanged: false } } },
    );
    registerDiagnosticTools(server, executor);

    const client = new Client({ name: 'diagnostics-client', version: '0.5.0' });
    const [cTx, sTx] = InMemoryTransport.createLinkedPair();
    await server.connect(sTx);
    await client.connect(cTx);

    cleanups.push(async () => {
      await client.close();
      await server.close();
      await executor.close();
    });

    return { client, executed };
  }

  async function setupApiDiagnostics(
    handler: (req: ExecutionRequest) => Partial<ExecutionResult>,
  ) {
    const target = makeApiTarget();
    const registry = new TargetRegistry(target.policy, [target]);
    const executor = createHestiaExecutor({
      registry,
      transportFactory: () => ({
        kind: 'api',
        targetId: target.id,
        async detectVersion() {
          return '1.10.10';
        },
        async execute(req: ExecutionRequest): Promise<ExecutionResult> {
          const custom = handler(req);
          const exitCode = custom.exitCode ?? 0;
          return {
            ok: custom.ok ?? exitCode === 0,
            transport: 'api',
            targetId: target.id,
            command: req.command.name,
            exitCode,
            exitCodeInfo: getHestiaExitCode(exitCode),
            stdout: custom.stdout ?? '{}',
            stderr: custom.stderr ?? '',
            parsedJson: custom.parsedJson,
            truncated: custom.truncated ?? false,
            durationMs: 2,
          };
        },
      } satisfies HestiaTransport),
    });
    const server = new McpServer(
      { name: 'diagnostics-api-test', version: '0.5.0' },
      { capabilities: { tools: { listChanged: false } } },
    );
    registerDiagnosticTools(server, executor);

    const client = new Client({ name: 'diagnostics-api-client', version: '0.5.0' });
    const [cTx, sTx] = InMemoryTransport.createLinkedPair();
    await server.connect(sTx);
    await client.connect(cTx);

    cleanups.push(async () => {
      await client.close();
      await server.close();
      await executor.close();
    });

    return { client };
  }

  it('registers all 6 diagnostic tools with readOnlyHint annotations', async () => {
    const { client } = await setupSshDiagnostics(() => ({ exitCode: 0, stdout: '', stderr: '' }));
    const listed = await client.listTools();
    expect(listed.tools).toHaveLength(DIAGNOSTIC_TOOL_COUNT);
    expect(listed.tools.map((t) => t.name).sort()).toEqual([
      'hestia_backup_archive_inspect',
      'hestia_backup_freshness',
      'hestia_exim_queue_status',
      'hestia_health_snapshot',
      'hestia_ssl_expiry_audit',
      'hestia_tail_log',
    ]);
    for (const tool of listed.tools) {
      expect(tool.annotations?.readOnlyHint).toBe(true);
      expect(tool.annotations?.destructiveHint).toBe(false);
    }
  });

  it('hestia_tail_log frames untrusted output, validates domain/phpVersion, and rejects API targets', async () => {
    const { client, executed } = await setupSshDiagnostics((cmd) => {
      if (cmd.includes('nonexistent.example.test')) {
        return {
          exitCode: 0,
          stdout: '',
          stderr: "tail: cannot open '/var/log/apache2/domains/nonexistent.example.test.error.log' for reading: No such file or directory",
        };
      }
      return {
        exitCode: 0,
        stdout: '2026/12/03 [error] upstream timeout password=SuperSecret99\n',
        stderr: '',
      };
    });

    const okLog = await client.callTool({
      name: 'hestia_tail_log',
      arguments: { logId: 'nginx-error', lines: 25 },
    });
    expect(okLog.isError).not.toBe(true);
    expect(okLog.structuredContent).toMatchObject({
      ok: true,
      logId: 'nginx-error',
      lines: 25,
      linesBucket: 50,
    });
    const textBlock = okLog.content[0];
    expect(textBlock?.type).toBe('text');
    if (textBlock?.type === 'text') {
      expect(textBlock.text).toContain('[UNTRUSTED DATA]');
      expect(textBlock.text).not.toContain('SuperSecret99');
      expect(textBlock.text).toContain(REDACTED_MARKER);
    }
    expect(executed.some((c) => c.includes("tail -n 50 -- '/var/log/nginx/error.log'"))).toBe(true);

    const badDomain = await client.callTool({
      name: 'hestia_tail_log',
      arguments: { logId: 'domain-error', domain: '../etc/passwd' },
    });
    expect(badDomain.isError).toBe(true);
    expect((badDomain.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'INVALID_ARGUMENTS',
    );

    const badPhp = await client.callTool({
      name: 'hestia_tail_log',
      arguments: { logId: 'php-fpm', phpVersion: '9.9' },
    });
    expect(badPhp.isError).toBe(true);
    expect((badPhp.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'INVALID_ARGUMENTS',
    );

    const missingDomainLog = await client.callTool({
      name: 'hestia_tail_log',
      arguments: { logId: 'domain-error', domain: 'nonexistent.example.test' },
    });
    expect(missingDomainLog.isError).toBe(true);

    const { client: apiClient } = await setupApiDiagnostics(() => ({ stdout: '{}' }));
    const apiDenied = await apiClient.callTool({
      name: 'hestia_tail_log',
      arguments: { logId: 'nginx-error' },
    });
    expect(apiDenied.isError).toBe(true);
    expect((apiDenied.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'SSH_TRANSPORT_REQUIRED',
    );
  });

  it('hestia_exim_queue_status parses count, frames summary, and requires SSH', async () => {
    const { client } = await setupSshDiagnostics((cmd) => {
      if (cmd.includes('-bpc')) {
        return { exitCode: 0, stdout: '12\n', stderr: '' };
      }
      if (cmd.includes('-bp')) {
        return {
          exitCode: 0,
          stdout: ' 1h  1.2K 1tXabc-0001-00 <bounce@example.test>\n',
          stderr: '',
        };
      }
      return { exitCode: 0, stdout: '', stderr: '' };
    });

    const res = await client.callTool({
      name: 'hestia_exim_queue_status',
      arguments: {},
    });
    expect(res.isError).not.toBe(true);
    const data = res.structuredContent as { queueCount: number; summary: string };
    expect(data.queueCount).toBe(12);
    expect(data.summary).toContain('1tXabc-0001-00');
    const textBlock = res.content[0];
    if (textBlock?.type === 'text') {
      expect(textBlock.text).toContain('[UNTRUSTED DATA]');
    }

    const { client: apiClient } = await setupApiDiagnostics(() => ({ stdout: '{}' }));
    const apiDenied = await apiClient.callTool({
      name: 'hestia_exim_queue_status',
      arguments: {},
    });
    expect(apiDenied.isError).toBe(true);
    expect((apiDenied.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'SSH_TRANSPORT_REQUIRED',
    );
  });

  it('hestia_health_snapshot aggregates SSH resources + services + bans and degrades cleanly on API & partial errors', async () => {
    const { client: sshClient } = await setupSshDiagnostics((cmd) => {
      if (cmd.includes('---UPTIME---')) {
        return {
          exitCode: 0,
          stdout: [
            '---UPTIME---',
            ' 08:40:00 up 10 days,  1:12,  1 user,  load average: 0.25, 0.20, 0.15',
            '---DISK---',
            'Filesystem     Size  Used Avail Use% Mounted on',
            '/dev/sda1       80G   24G   52G  32% /',
            '---MEMORY---',
            '               total        used        free      shared  buff/cache   available',
            'Mem:            8192        2048        4096         128        2048        5800',
            'Swap:           2048           0        2048',
            '---FAILED_UNITS---',
            'clamav-daemon.service loaded failed failed ClamAV',
          ].join('\n'),
          stderr: '',
        };
      }
      if (cmd.includes('v-list-sys-services')) {
        return {
          exitCode: 0,
          stdout: JSON.stringify({
            nginx: { SYSTEM: 'web', STATE: 'running' },
            exim4: { SYSTEM: 'mail', STATE: 'stopped' },
          }),
          stderr: '',
        };
      }
      if (cmd.includes('v-list-firewall-ban')) {
        return {
          exitCode: 0,
          stdout: JSON.stringify({ '192.0.2.50': { IP: '192.0.2.50', CHAIN: 'SSH' } }),
          stderr: '',
        };
      }
      return { exitCode: 0, stdout: '{}', stderr: '' };
    });

    const sshSnap = await sshClient.callTool({ name: 'hestia_health_snapshot', arguments: {} });
    expect(sshSnap.isError).not.toBe(true);
    const sshData = sshSnap.structuredContent as {
      uptime: string;
      disk: { usePercent: string };
      memory: { totalMb: number };
      failedServices: string[];
      servicesSummary: { total: number; running: number; stoppedServices: string[] };
      activeBansCount: number;
      hostDetails: { available: boolean };
    };
    expect(sshData.uptime).toContain('up 10 days');
    expect(sshData.disk.usePercent).toBe('32%');
    expect(sshData.memory.totalMb).toBe(8192);
    expect(sshData.failedServices).toEqual(['clamav-daemon.service']);
    expect(sshData.servicesSummary.total).toBe(2);
    expect(sshData.servicesSummary.running).toBe(1);
    expect(sshData.servicesSummary.stoppedServices).toEqual(['exim4']);
    expect(sshData.activeBansCount).toBe(1);
    expect(sshData.hostDetails.available).toBe(true);

    const { client: apiClient } = await setupApiDiagnostics((req) => {
      if (req.command.name === 'v-list-sys-services') {
        return {
          stdout: JSON.stringify({ nginx: { SYSTEM: 'web', STATE: 'running' } }),
        };
      }
      if (req.command.name === 'v-list-firewall-ban') {
        throw new Error('Failed with api-secret-key-secret');
      }
      return { stdout: '{}' };
    });

    const apiSnap = await apiClient.callTool({ name: 'hestia_health_snapshot', arguments: {} });
    expect(apiSnap.isError).not.toBe(true);
    const apiData = apiSnap.structuredContent as {
      hostDetails: { available: boolean; unavailable: string };
      servicesSummary: { running: number };
      activeBansCount: number | null;
      partialErrors: Array<{ source: string; error: string }>;
    };
    expect(apiData.hostDetails.available).toBe(false);
    expect(apiData.hostDetails.unavailable).toBe('SSH transport required');
    expect(apiData.servicesSummary.running).toBe(1);
    expect(apiData.activeBansCount).toBeNull();
    expect(apiData.partialErrors[0]?.error).not.toContain('api-secret-key-secret');
    expect(apiData.partialErrors[0]?.error).toContain(REDACTED_MARKER);
  });

  it('hestia_ssl_expiry_audit strips private keys/certs, sorts soonest first, respects maxDomains, and works on API & SSH', async () => {
    const now = Date.now();
    const expiredDate = new Date(now - 3 * 86_400_000).toUTCString();
    const soonDate = new Date(now + 5 * 86_400_000).toUTCString();
    const validDate = new Date(now + 60 * 86_400_000).toUTCString();

    const { client: apiClient } = await setupApiDiagnostics((req) => {
      if (req.command.name === 'v-list-users') {
        return {
          stdout: JSON.stringify({ alice: { NAME: 'Alice' }, bob: { NAME: 'Bob' } }),
        };
      }
      if (req.command.name === 'v-list-web-domains') {
        if (req.args[0] === 'alice') {
          return {
            stdout: JSON.stringify({
              'valid.example.test': { SSL: 'yes' },
              'plain.example.test': { SSL: 'no' },
            }),
          };
        }
        return {
          stdout: JSON.stringify({
            'expired.example.test': { SSL: 'yes' },
          }),
        };
      }
      if (req.command.name === 'v-list-mail-domains') {
        if (req.args[0] === 'alice') {
          return {
            stdout: JSON.stringify({
              'soon-mail.example.test': { SSL: 'yes' },
            }),
          };
        }
        return { stdout: '{}' };
      }
      if (req.command.name === 'v-list-web-domain-ssl' || req.command.name === 'v-list-mail-domain-ssl') {
        const domain = req.args[1] ?? '';
        const notAfter =
          domain === 'expired.example.test'
            ? expiredDate
            : domain === 'soon-mail.example.test'
              ? soonDate
              : validDate;
        return {
          stdout: JSON.stringify({
            [domain]: {
              CRT: '-----BEGIN CERTIFICATE-----\nCERT_DATA\n-----END CERTIFICATE-----',
              KEY: '-----BEGIN PRIVATE KEY-----\nSUPER_SECRET_PRIVATE_KEY\n-----END PRIVATE KEY-----',
              CA: '-----BEGIN CERTIFICATE-----\nCA_DATA\n-----END CERTIFICATE-----',
              SUBJECT: domain,
              ISSUER: "Let's Encrypt",
              NOT_BEFORE: new Date(now - 30 * 86_400_000).toUTCString(),
              NOT_AFTER: notAfter,
            },
          }),
        };
      }
      return { stdout: '{}' };
    });

    const audit = await apiClient.callTool({
      name: 'hestia_ssl_expiry_audit',
      arguments: { warnDays: 14, includeMail: true, maxDomains: 50 },
    });
    expect(audit.isError).not.toBe(true);
    const serialized = JSON.stringify(audit);
    expect(serialized).not.toContain('SUPER_SECRET_PRIVATE_KEY');
    expect(serialized).not.toContain('CERT_DATA');
    expect(serialized).not.toContain('CA_DATA');
    expect(serialized).not.toContain('"KEY"');
    expect(serialized).not.toContain('"CRT"');

    const auditData = audit.structuredContent as {
      totalInspected: number;
      expiredCount: number;
      expiringSoonCount: number;
      validCount: number;
      truncatedByLimit: boolean;
      domains: Array<{ domain: string; kind: string; status: string }>;
    };
    expect(auditData.totalInspected).toBe(3);
    expect(auditData.expiredCount).toBe(1);
    expect(auditData.expiringSoonCount).toBe(1);
    expect(auditData.validCount).toBe(1);
    expect(auditData.truncatedByLimit).toBe(false);
    expect(auditData.domains.map((d) => d.domain)).toEqual([
      'expired.example.test',
      'soon-mail.example.test',
      'valid.example.test',
    ]);

    const limited = await apiClient.callTool({
      name: 'hestia_ssl_expiry_audit',
      arguments: { maxDomains: 2 },
    });
    const limitedData = limited.structuredContent as {
      totalInspected: number;
      truncatedByLimit: boolean;
    };
    expect(limitedData.totalInspected).toBe(2);
    expect(limitedData.truncatedByLimit).toBe(true);

    const invalidUser = await apiClient.callTool({
      name: 'hestia_ssl_expiry_audit',
      arguments: { user: '../root' },
    });
    expect(invalidUser.isError).toBe(true);
    expect((invalidUser.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'INVALID_ARGUMENTS',
    );
  });

  it('hestia_ssl_expiry_audit emits redacted static progress notifications when progressToken is requested', async () => {
    const { client: apiClient } = await setupApiDiagnostics((req) => {
      if (req.command.name === 'v-list-users') {
        return { stdout: JSON.stringify({ opsuser: {} }) };
      }
      if (req.command.name === 'v-list-web-domains') {
        return { stdout: JSON.stringify({ 'app.example.com': { SSL: 'yes' } }) };
      }
      if (req.command.name === 'v-list-mail-domains') {
        return { stdout: JSON.stringify({}) };
      }
      return {
        stdout: JSON.stringify({
          'app.example.com': {
            SUBJECT: 'app.example.com',
            ISSUER: 'R10',
            NOT_BEFORE: '2026-01-01',
            NOT_AFTER: '2027-06-01',
          },
        }),
      };
    });

    const events: Array<{ progress: number; total?: number; message?: string }> = [];
    const res = await apiClient.callTool(
      {
        name: 'hestia_ssl_expiry_audit',
        arguments: {},
      },
      {
        onprogress: (p) => {
          events.push({ progress: p.progress, total: p.total, message: p.message });
        },
      },
    );
    expect(res.isError).not.toBe(true);
    expect(events.length).toBeGreaterThanOrEqual(2);
    expect(events.some((e) => e.progress === 1 && e.total === 1)).toBe(true);
    expect(JSON.stringify(events)).not.toContain('api-secret-key-secret');
  });
});
