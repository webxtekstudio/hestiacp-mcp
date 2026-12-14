import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import {
  McpServer,
  type ElicitRequestFormParams,
  type ElicitResult,
} from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { getHestiaExitCode } from '../src/catalog/exit-codes.js';
import type { ApiTargetConfig, SshTargetConfig } from '../src/config/env.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import { ConfirmationManager } from '../src/security/confirmation.js';
import { REDACTED_MARKER } from '../src/security/redact.js';
import type { TargetPolicy } from '../src/security/types.js';
import { createHestiaExecutor } from '../src/tools/executor.js';
import {
  countHostMutationTools,
  HOST_MUTABLE_SERVICES,
  HOST_MUTATION_TOOL_COUNT,
  HOST_READ_TOOL_COUNT,
  HOST_SYSTEMD_UNITS,
  registerHostMutationTools,
  registerHostReadTools,
} from '../src/tools/host-ops.js';
import { SshHestiaTransport, type SshCommandRunner } from '../src/transport/ssh-transport.js';
import type { ExecutionRequest, HestiaTransport } from '../src/transport/types.js';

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

function makeSshTarget(
  overrides: Partial<SshTargetConfig> = {},
  policyOverrides: Partial<TargetPolicy> = {},
): SshTargetConfig {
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
    policy: makePolicy(policyOverrides),
    ...overrides,
  };
}

function makeApiTarget(
  id = 'default',
  policyOverrides: Partial<TargetPolicy> = {},
): ApiTargetConfig {
  return {
    id,
    transport: 'api',
    apiUrl: 'https://panel.example.test:8083',
    accessKey: 'api-access-secret',
    secretKey: 'api-secret-secret',
    expectedVersion: '1.10.10',
    policy: makePolicy(policyOverrides),
  };
}

describe('host-ops control plane (read + system mutations)', () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      if (fn) await fn();
    }
  });

  async function setupHostSurface(options: {
    readonly policy?: Partial<TargetPolicy>;
    readonly detectedVersion?: string;
    readonly extraTargets?: readonly (SshTargetConfig | ApiTargetConfig)[];
    readonly includeMutations?: boolean;
    readonly confirmationManager?: ConfirmationManager;
    readonly elicitationHandler?: (params: ElicitRequestFormParams) => ElicitResult;
    readonly handler?: (cmd: string) => { exitCode: number; stdout: string; stderr: string };
  } = {}) {
    const executed: string[] = [];
    const runner: SshCommandRunner = async (_file, argv) => {
      const cmd = argv[argv.length - 1] ?? '';
      executed.push(cmd);
      if (cmd.includes('hestia.conf')) {
        return {
          exitCode: 0,
          stdout: `VERSION='${options.detectedVersion ?? '1.10.10'}'\n`,
          stderr: '',
        };
      }
      if (options.handler) {
        return options.handler(cmd);
      }
      return { exitCode: 0, stdout: 'OK', stderr: '' };
    };

    const primary = makeSshTarget({}, options.policy);
    const targets = [primary, ...(options.extraTargets ?? [])];
    const registry = new TargetRegistry(primary.policy, targets);
    const executor = createHestiaExecutor({
      registry,
      transportFactory: (cfg) => {
        if (cfg.transport === 'api') {
          return {
            kind: 'api',
            targetId: cfg.id,
            async detectVersion() {
              return options.detectedVersion ?? '1.10.10';
            },
            async execute(req: ExecutionRequest) {
              return {
                ok: true,
                transport: 'api',
                targetId: cfg.id,
                command: req.command.name,
                exitCode: 0,
                exitCodeInfo: getHestiaExitCode(0),
                stdout: '{}',
                stderr: '',
                truncated: false,
                durationMs: 1,
              };
            },
          } satisfies HestiaTransport;
        }
        return new SshHestiaTransport(cfg as SshTargetConfig, runner);
      },
    });

    const server = new McpServer(
      { name: 'host-ops-test', version: '0.8.0' },
      { capabilities: { tools: { listChanged: false } } },
    );
    registerHostReadTools(server, executor);
    if (options.includeMutations !== false) {
      registerHostMutationTools(server, registry, executor, options.confirmationManager);
    }

    const client = new Client(
      { name: 'host-ops-client', version: '0.8.0' },
      options.elicitationHandler
        ? { capabilities: { elicitation: { form: {} } } }
        : undefined,
    );
    if (options.elicitationHandler) {
      const handler = options.elicitationHandler;
      client.setRequestHandler('elicitation/create', async (req) =>
        handler(req.params as ElicitRequestFormParams),
      );
    }

    const [cTx, sTx] = InMemoryTransport.createLinkedPair();
    await server.connect(sTx);
    await client.connect(cTx);

    cleanups.push(async () => {
      await client.close();
      await server.close();
      await executor.close();
    });

    return { client, executed, executor, registry };
  }

  it('exports exact cross-track counts, units, and fail-closed mutation registration', async () => {
    expect(HOST_READ_TOOL_COUNT).toBe(6);
    expect(HOST_MUTATION_TOOL_COUNT).toBe(4);
    expect(HOST_SYSTEMD_UNITS).toHaveLength(33);
    expect(HOST_SYSTEMD_UNITS).toContain('ssh');
    expect(HOST_SYSTEMD_UNITS).toContain('sshd');
    expect(HOST_MUTABLE_SERVICES).not.toContain('ssh');
    expect(HOST_MUTABLE_SERVICES).not.toContain('sshd');
    expect(HOST_MUTABLE_SERVICES).not.toContain('systemd-journald');
    expect(HOST_MUTABLE_SERVICES).not.toContain('rsyslog');

    expect(
      countHostMutationTools({
        allowWrite: true,
        allowDestructive: true,
        allowSystem: false,
        allowNonInteractiveConfirm: false,
      }),
    ).toBe(0);
    expect(
      countHostMutationTools({
        allowWrite: false,
        allowDestructive: false,
        allowSystem: true,
        allowNonInteractiveConfirm: false,
      }),
    ).toBe(4);

    const readOnly = await setupHostSurface({ policy: { allowSystem: false } });
    const readOnlyList = (await readOnly.client.listTools()).tools.map((t) => t.name).sort();
    expect(readOnlyList).toEqual([
      'hestia_host_journal_read',
      'hestia_host_network_inspect',
      'hestia_host_resources_inspect',
      'hestia_host_schedule_and_apt_inspect',
      'hestia_host_systemd_inspect',
      'hestia_host_tls_audit',
    ]);

    const full = await setupHostSurface({ policy: { allowSystem: true } });
    const fullList = (await full.client.listTools()).tools.map((t) => t.name).sort();
    expect(fullList).toHaveLength(10);
    expect(fullList).toContain('hestia_host_service_control');
    expect(fullList).toContain('hestia_host_ids_ban_control');
    expect(fullList).toContain('hestia_host_exim_queue_control');
    expect(fullList).toContain('hestia_host_maintenance_cleanup');
  });

  it('executes all 6 read-only host tools with safe commands, progress events, and secret redaction', async () => {
    const progressEvents: Array<{ progress: number; total?: number; message?: string }> = [];

    const { client, executed } = await setupHostSurface({
      handler: (cmd) => {
        if (cmd.includes('---UNITS---')) {
          return {
            exitCode: 0,
            stdout: [
              '---UNITS---',
              'Id=nginx.service',
              'LoadState=loaded',
              'ActiveState=active',
              'SubState=running',
              'UnitFileState=enabled',
              '',
              'Id=fail2ban.service',
              'LoadState=loaded',
              'ActiveState=active',
              'SubState=running',
              'UnitFileState=enabled',
              '---FAILED---',
              'exim4.service loaded failed failed Exim Mail Transport Agent',
            ].join('\n'),
            stderr: '',
          };
        }
        if (cmd.includes('---SHOW---')) {
          return {
            exitCode: 0,
            stdout: [
              '---SHOW---',
              'Id=nginx.service',
              'ActiveState=active',
              'SubState=running',
              'MainPID=1234',
              '---STATUS---',
              '* nginx.service - A high performance web server',
              '   Active: active (running)',
            ].join('\n'),
            stderr: '',
          };
        }
        if (cmd.includes('journalctl')) {
          if (cmd.includes('nomatch-needle')) {
            return { exitCode: 1, stdout: '', stderr: '' };
          }
          return {
            exitCode: 0,
            stdout: '2026-12-03T12:00:00+0000 host nginx[1234]: Authorization: Bearer secret_token_abc\n',
            stderr: '',
          };
        }
        if (cmd.includes('---PROCESSES_CPU---')) {
          return {
            exitCode: 0,
            stdout: [
              '---PROCESSES_CPU---',
              '  PID  PPID USER                 %CPU %MEM        RSS     ELAPSED COMMAND',
              ' 1234     1 www-data             12.5  1.2      45120       01:22 nginx',
              '---PROCESSES_MEM---',
              '  PID  PPID USER                 %CPU %MEM        RSS     ELAPSED COMMAND',
              ' 2222     1 mysql                 2.1 14.0     512000       12:00 mariadbd',
              '---MOUNTS---',
              'Filesystem      Size  Used Avail Use% Mounted on',
              '/dev/vda1        80G   24G   52G  32% /',
              '---DISK_HOTSPOTS---',
              '1240\t/var/log',
              '420\t/var/log/nginx',
            ].join('\n'),
            stderr: '',
          };
        }
        if (cmd.includes('---INTERFACES---')) {
          return {
            exitCode: 0,
            stdout: [
              '---INTERFACES---',
              'lo               UNKNOWN        127.0.0.1/8 ::1/128',
              'eth0             UP             198.51.100.10/24',
              '---ROUTES---',
              'default via 198.51.100.1 dev eth0',
              '---SOCKETS---',
              'Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port',
              'tcp   LISTEN 0      511          0.0.0.0:443       0.0.0.0:*',
              '---RESOLV---',
              'nameserver 1.1.1.1',
            ].join('\n'),
            stderr: '',
          };
        }
        if (cmd.includes('---CRON_METADATA---')) {
          return {
            exitCode: 0,
            stdout: [
              '---CRON_METADATA---',
              '/etc/cron.d/hestia|root:root|644|256|1700000000',
              '---APT_UPGRADES---',
              'Inst libssl3 [3.0.11] (3.0.13 Debian-Security:12/bookworm-security)',
              'Inst curl [7.88.1] (7.88.2 Debian:12/bookworm)',
              '---APT_HOLDS---',
              'mariadb-server',
              '---APT_LAST_HISTORY---',
              'End-Date: 2026-12-01  04:12:11',
              '---REBOOT_STATE---',
              'REBOOT_REQUIRED=yes',
              'linux-image-6.1.0-28-amd64',
            ].join('\n'),
            stderr: '',
          };
        }
        return { exitCode: 0, stdout: '', stderr: '' };
      },
    });

    const sysSummary = await client.callTool(
      { name: 'hestia_host_systemd_inspect', arguments: { view: 'summary' } },
      {
        onprogress: (p) => progressEvents.push(p),
      },
    );
    expect(sysSummary.isError).not.toBe(true);
    expect(sysSummary.structuredContent).toMatchObject({
      ok: true,
      view: 'summary',
      failedCount: 1,
    });
    expect(progressEvents.length).toBeGreaterThanOrEqual(2);

    const sysUnit = await client.callTool({
      name: 'hestia_host_systemd_inspect',
      arguments: { view: 'unit_status', unit: 'nginx' },
    });
    expect(sysUnit.isError).not.toBe(true);
    expect(sysUnit.structuredContent).toMatchObject({
      ok: true,
      unit: 'nginx',
      properties: { Id: 'nginx.service', ActiveState: 'active' },
    });
    expect(executed.some((c) => c.includes('systemctl show') && c.includes(' -p '))).toBe(true);
    expect(executed.some((c) => /systemctl show\b(?![^;]*\s-p\s)/.test(c))).toBe(false);

    const journalOk = await client.callTool({
      name: 'hestia_host_journal_read',
      arguments: { scope: 'nginx', since: '1h', lines: 25, grep: 'Authorization' },
    });
    expect(journalOk.isError).not.toBe(true);
    expect(journalOk.structuredContent).toMatchObject({
      ok: true,
      linesRequested: 25,
      linesBucket: 50,
      lineCount: 1,
    });
    expect(executed.some((c) => c.includes('-n 50 --since'))).toBe(true);
    const journalText = (journalOk.content[0] as { text: string }).text;
    expect(journalText).toContain('[UNTRUSTED DATA]');
    expect(journalText).toContain(REDACTED_MARKER);
    expect(journalText).not.toContain('secret_token_abc');
    expect(executed.some((c) => c.includes('grep -F -i --') && !c.includes('--grep'))).toBe(true);

    const journalEmpty = await client.callTool({
      name: 'hestia_host_journal_read',
      arguments: { scope: 'system_errors', since: '24h', grep: 'nomatch-needle' },
    });
    expect(journalEmpty.isError).not.toBe(true);
    expect(journalEmpty.structuredContent).toMatchObject({
      ok: true,
      priority: 'err',
      lineCount: 0,
    });
    expect(executed.some((c) => c.includes('-p err'))).toBe(true);

    const resInspect = await client.callTool({
      name: 'hestia_host_resources_inspect',
      arguments: { view: 'all' },
    });
    expect(resInspect.isError).not.toBe(true);
    expect(resInspect.structuredContent).toMatchObject({
      ok: true,
      duRoot: '/var/log',
      processesCpu: [{ pid: 1234, comm: 'nginx' }],
      processesMem: [{ pid: 2222, comm: 'mariadbd' }],
      mounts: [{ mount: '/' }],
      diskHotspots: [
        { sizeMb: 1240, path: '/var/log' },
        { sizeMb: 420, path: '/var/log/nginx' },
      ],
    });
    const psCmds = executed.filter((c) => c.includes('/usr/bin/ps '));
    expect(psCmds.length).toBeGreaterThan(0);
    for (const cmd of psCmds) {
      expect(cmd).toContain('comm');
      expect(cmd).not.toContain(',args');
      expect(cmd).not.toContain(',cmd');
      expect(cmd).not.toContain('/environ');
    }

    const netInspect = await client.callTool({
      name: 'hestia_host_network_inspect',
      arguments: { view: 'all' },
    });
    expect(netInspect.isError).not.toBe(true);
    expect(netInspect.structuredContent).toMatchObject({
      ok: true,
      sockets: [{ proto: 'tcp', localAddress: '0.0.0.0:443' }],
      resolv: ['nameserver 1.1.1.1'],
    });
    expect(executed.some((c) => c.includes('/usr/bin/ss -tuln') && !c.includes('-tulnp'))).toBe(
      true,
    );

    const schedApt = await client.callTool({
      name: 'hestia_host_schedule_and_apt_inspect',
      arguments: { view: 'all' },
    });
    expect(schedApt.isError).not.toBe(true);
    expect(schedApt.structuredContent).toMatchObject({
      ok: true,
      cronMetadata: [{ path: '/etc/cron.d/hestia', mode: '644' }],
      aptStatus: {
        pendingCount: 2,
        securityCount: 1,
        heldPackages: ['mariadb-server'],
      },
      rebootState: {
        rebootRequired: true,
        packages: ['linux-image-6.1.0-28-amd64'],
      },
    });
  });

  it('enforces zero-SSRF IP resolution in hestia_host_tls_audit and handles unavailable ports gracefully', async () => {
    const executed: string[] = [];
    const { client } = await setupHostSurface({
      handler: (cmd) => {
        executed.push(cmd);
        if (cmd.includes('v-list-sys-ips')) {
          return {
            exitCode: 0,
            stdout: JSON.stringify({ '198.51.100.10': {}, '2001:db8::10': {} }),
            stderr: '',
          };
        }
        if (cmd.includes('v-list-users')) {
          return {
            exitCode: 0,
            stdout: JSON.stringify({ opsuser: {} }),
            stderr: '',
          };
        }
        if (cmd.includes('v-list-web-domains')) {
          return {
            exitCode: 0,
            stdout: JSON.stringify({
              'trusted.example.com': { IP: '198.51.100.10' },
              'evil-ssrf.example.com': { IP: '169.254.169.254' },
              'v6.example.com': { IP: '2001:db8::10' },
            }),
            stderr: '',
          };
        }
        if (cmd.includes('openssl s_client')) {
          return {
            exitCode: 0,
            stdout: [
              '---PORT:8083---',
              'subject=CN = panel.example.test',
              'issuer=C = US, O = Let\'s Encrypt, CN = R3',
              'notBefore=Jan  1 00:00:00 2026 GMT',
              'notAfter=Dec 31 23:59:59 2030 GMT',
              'sha256 Fingerprint=AA:BB:CC',
              '---PORT:465---',
              'UNAVAILABLE',
              '---PORT:587---',
              'UNAVAILABLE',
              '---PORT:993---',
              'UNAVAILABLE',
              '---DOMAIN_443---',
              'subject=CN = trusted.example.com',
              'issuer=C = US, O = Let\'s Encrypt, CN = R3',
              'notBefore=Jan  1 00:00:00 2026 GMT',
              'notAfter=Dec 31 23:59:59 2030 GMT',
              'sha256 Fingerprint=11:22:33',
            ].join('\n'),
            stderr: '',
          };
        }
        return { exitCode: 0, stdout: '', stderr: '' };
      },
    });

    const trusted = await client.callTool({
      name: 'hestia_host_tls_audit',
      arguments: { domain: 'trusted.example.com' },
    });
    expect(trusted.isError).not.toBe(true);
    expect(trusted.structuredContent).toMatchObject({
      ok: true,
      domain: 'trusted.example.com',
      resolvedIp: '198.51.100.10',
      fallbackUsed: false,
    });
    expect(executed.some((c) => c.includes("-connect '198.51.100.10:443' -servername 'trusted.example.com'"))).toBe(true);

    const evilFallback = await client.callTool({
      name: 'hestia_host_tls_audit',
      arguments: { domain: 'evil-ssrf.example.com', ports: ['8083'] },
    });
    expect(evilFallback.isError).not.toBe(true);
    expect(evilFallback.structuredContent).toMatchObject({
      ok: true,
      domain: 'evil-ssrf.example.com',
      resolvedIp: '127.0.0.1',
      fallbackUsed: true,
    });
    expect(executed.some((c) => c.includes('169.254.169.254'))).toBe(false);

    const v6Res = await client.callTool({
      name: 'hestia_host_tls_audit',
      arguments: { domain: 'v6.example.com', ports: [] },
    });
    expect(v6Res.isError).not.toBe(true);
    expect(v6Res.structuredContent).toMatchObject({
      ok: true,
      resolvedIp: '2001:db8::10',
      fallbackUsed: false,
    });
    expect(executed.some((c) => c.includes("-connect '[2001:db8::10]:443'"))).toBe(true);
  });

  it('enforces allowedDomains and domain-owner user scope in hestia_host_tls_audit before probing', async () => {
    const executedDomainScoped: string[] = [];
    const domainScoped = await setupHostSurface({
      policy: { allowedDomains: ['allowed.example.com'] },
      handler: (cmd) => {
        executedDomainScoped.push(cmd);
        return { exitCode: 0, stdout: '', stderr: '' };
      },
    });

    const deniedDomainRes = await domainScoped.client.callTool({
      name: 'hestia_host_tls_audit',
      arguments: { domain: 'forbidden.example.com', ports: [] },
    });
    expect(deniedDomainRes.isError).toBe(true);
    expect((deniedDomainRes.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');
    expect(executedDomainScoped.some((c) => c.includes('openssl'))).toBe(false);

    const executedUserScoped: string[] = [];
    const userScoped = await setupHostSurface({
      policy: { allowedUsers: ['alice'] },
      handler: (cmd) => {
        executedUserScoped.push(cmd);
        if (cmd.includes('v-search-domain-owner')) {
          return { exitCode: 0, stdout: 'bob\n', stderr: '' };
        }
        return { exitCode: 0, stdout: '', stderr: '' };
      },
    });

    const deniedOwnerRes = await userScoped.client.callTool({
      name: 'hestia_host_tls_audit',
      arguments: { domain: 'bob.example.com', ports: [] },
    });
    expect(deniedOwnerRes.isError).toBe(true);
    expect((deniedOwnerRes.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');
    expect(executedUserScoped.some((c) => c.includes('openssl'))).toBe(false);
  });

  it('rejects invalid schema inputs and API targets across read and mutation host tools', async () => {
    const apiTarget = makeApiTarget('api-only', { allowSystem: true });
    const { client } = await setupHostSurface({
      policy: { allowSystem: true },
      extraTargets: [apiTarget],
    });

    const invalidCases: Array<{ name: string; args: Record<string, unknown> }> = [
      { name: 'hestia_host_systemd_inspect', args: { view: 'unit_status' } },
      { name: 'hestia_host_journal_read', args: { scope: 'nginx', grep: 'bad\nline' } },
      { name: 'hestia_host_resources_inspect', args: { view: 'disk_hotspots' } },
      { name: 'hestia_host_tls_audit', args: { domain: '*.example.com' } },
      { name: 'hestia_host_tls_audit', args: { ports: [] } },
      { name: 'hestia_host_service_control', args: { unit: 'ssh', action: 'restart' } },
      { name: 'hestia_host_service_control', args: { unit: 'sshd', action: 'stop' } },
      { name: 'hestia_host_service_control', args: { unit: 'hestia', action: 'stop' } },
      { name: 'hestia_host_service_control', args: { unit: 'fail2ban', action: 'stop' } },
      { name: 'hestia_host_service_control', args: { unit: 'crowdsec', action: 'stop' } },
      { name: 'hestia_host_service_control', args: { unit: 'cron', action: 'stop' } },
      { name: 'hestia_host_service_control', args: { unit: 'mariadb', action: 'reload' } },
      { name: 'hestia_host_ids_ban_control', args: { provider: 'fail2ban', action: 'ban', ip: '198.51.100.5', jail: 'sshd' } },
      { name: 'hestia_host_ids_ban_control', args: { provider: 'fail2ban', action: 'unban', ip: '198.51.100.5' } },
      { name: 'hestia_host_ids_ban_control', args: { provider: 'crowdsec', action: 'ban', ip: '198.51.100.0/24' } },
      { name: 'hestia_host_ids_ban_control', args: { provider: 'crowdsec', action: 'ban', ip: 'fe80::1%eth0' } },
      { name: 'hestia_host_ids_ban_control', args: { provider: 'crowdsec', action: 'ban', ip: '198.51.100.5', reason: '-evil' } },
      { name: 'hestia_host_ids_ban_control', args: { provider: 'crowdsec', action: 'unban', ip: '198.51.100.5', duration: '4h' } },
      { name: 'hestia_host_exim_queue_control', args: { action: 'flush_queue', messageIds: ['1rAbCd-000123-45'] } },
      { name: 'hestia_host_exim_queue_control', args: { action: 'remove_message' } },
      { name: 'hestia_host_exim_queue_control', args: { action: 'remove_message', messageIds: ['bad-id'] } },
      { name: 'hestia_host_maintenance_cleanup', args: { action: 'journal_vacuum_time' } },
      { name: 'hestia_host_maintenance_cleanup', args: { action: 'journal_vacuum_size', vacuumTime: '7d' } },
      { name: 'hestia_host_maintenance_cleanup', args: { action: 'apt_clean', vacuumTime: '7d' } },
    ];

    for (const tc of invalidCases) {
      const res = await client.callTool({ name: tc.name, arguments: tc.args });
      expect(res.isError, `${tc.name} ${JSON.stringify(tc.args)}`).toBe(true);
    }

    const readApi = await client.callTool({
      name: 'hestia_host_systemd_inspect',
      arguments: { view: 'summary', targetId: 'api-only' },
    });
    expect(readApi.isError).toBe(true);
    expect((readApi.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'SSH_TRANSPORT_REQUIRED',
    );

    const mutApi = await client.callTool({
      name: 'hestia_host_maintenance_cleanup',
      arguments: { action: 'apt_clean', targetId: 'api-only', dryRun: true },
    });
    expect(mutApi.isError).toBe(true);
    expect((mutApi.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'SSH_TRANSPORT_REQUIRED',
    );
  });

  it('enforces allowSystem=false, UNVERIFIED_VERSION, elicitation, 2-step HMAC, dryRun, and audit logging on mutations', async () => {
    const lockedTarget = makeSshTarget({ id: 'locked-ssh' }, { allowSystem: false });
    const tokenSurface = await setupHostSurface({
      policy: { allowSystem: true, allowNonInteractiveConfirm: true },
      extraTargets: [lockedTarget],
    });

    // Multi-target fail-closed on allowSystem=false target
    const deniedTargetRes = await tokenSurface.client.callTool({
      name: 'hestia_host_maintenance_cleanup',
      arguments: { action: 'apt_clean', targetId: 'locked-ssh' },
    });
    expect(deniedTargetRes.isError).toBe(true);
    expect((deniedTargetRes.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'RISK_NOT_ALLOWED',
    );

    // dryRun mints single-use token without executing
    const dryRes = await tokenSurface.client.callTool({
      name: 'hestia_host_maintenance_cleanup',
      arguments: { action: 'journal_vacuum_time', vacuumTime: '7d', dryRun: true },
    });
    expect(dryRes.isError).not.toBe(true);
    const dryData = dryRes.structuredContent as {
      dryRun: boolean;
      posixCommandPreview: string;
      confirmationToken: string;
    };
    expect(dryData.dryRun).toBe(true);
    expect(dryData.posixCommandPreview).toBe('sudo -n /usr/bin/journalctl --vacuum-time=7d');
    expect(dryData.confirmationToken).toBeTruthy();
    expect(tokenSurface.executed.some((c) => c.includes('--vacuum-time=7d'))).toBe(false);

    // Mismatched args with dryRun token must fail
    const mismatchRes = await tokenSurface.client.callTool({
      name: 'hestia_host_maintenance_cleanup',
      arguments: {
        action: 'journal_vacuum_time',
        vacuumTime: '14d',
        confirm: true,
        confirmationToken: dryData.confirmationToken,
      },
    });
    expect(mismatchRes.isError).toBe(true);
    expect((mismatchRes.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'INVALID_CONFIRMATION_TOKEN',
    );

    // Step 1 without token issues CONFIRMATION_REQUIRED
    const step1 = await tokenSurface.client.callTool({
      name: 'hestia_host_maintenance_cleanup',
      arguments: { action: 'apt_clean' },
    });
    expect(step1.isError).toBe(true);
    const step1Data = step1.structuredContent as {
      reasonCode: string;
      confirmationToken: string;
    };
    expect(step1Data.reasonCode).toBe('CONFIRMATION_REQUIRED');

    // Step 2 with valid token executes
    const step2 = await tokenSurface.client.callTool({
      name: 'hestia_host_maintenance_cleanup',
      arguments: {
        action: 'apt_clean',
        confirm: true,
        confirmationToken: step1Data.confirmationToken,
      },
    });
    expect(step2.isError).not.toBe(true);
    expect(tokenSurface.executed).toContain('sudo -n /usr/bin/apt-get clean');

    // Replay of consumed token fails
    const replay = await tokenSurface.client.callTool({
      name: 'hestia_host_maintenance_cleanup',
      arguments: {
        action: 'apt_clean',
        confirm: true,
        confirmationToken: step1Data.confirmationToken,
      },
    });
    expect(replay.isError).toBe(true);
    expect((replay.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'INVALID_CONFIRMATION_TOKEN',
    );

    // Audit log recorded all outcomes
    const auditEvents = tokenSurface.executor.getRecentAuditEvents(20);
    expect(auditEvents.some((e) => e.decision === 'deny' && e.reasonCode === 'RISK_NOT_ALLOWED')).toBe(true);
    expect(auditEvents.some((e) => e.decision === 'dry_run')).toBe(true);
    expect(auditEvents.some((e) => e.decision === 'confirm_required')).toBe(true);
    expect(auditEvents.some((e) => e.decision === 'allow' && e.ok === true)).toBe(true);
    expect(auditEvents.some((e) => e.decision === 'deny' && e.reasonCode === 'INVALID_CONFIRMATION_TOKEN')).toBe(true);

    // Strict mode without elicitation or allowNonInteractiveConfirm rejects
    const strictSurface = await setupHostSurface({
      policy: { allowSystem: true, allowNonInteractiveConfirm: false },
    });
    const elicitReq = await strictSurface.client.callTool({
      name: 'hestia_host_maintenance_cleanup',
      arguments: { action: 'apt_clean' },
    });
    expect(elicitReq.isError).toBe(true);
    expect((elicitReq.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'ELICITATION_REQUIRED',
    );

    // Version drift blocks mutations when allowUnverifiedVersion=false
    const driftSurface = await setupHostSurface({
      policy: { allowSystem: true, allowNonInteractiveConfirm: true, allowUnverifiedVersion: false },
      detectedVersion: '1.9.9',
    });
    const driftRes = await driftSurface.client.callTool({
      name: 'hestia_host_maintenance_cleanup',
      arguments: { action: 'apt_clean', dryRun: true },
    });
    expect(driftRes.isError).toBe(true);
    expect((driftRes.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'UNVERIFIED_VERSION',
    );

    // Elicitation accept + decline flow
    let elicitDecision: ElicitResult = { action: 'accept', content: { confirm: true } };
    const elicitSurface = await setupHostSurface({
      policy: { allowSystem: true },
      elicitationHandler: () => elicitDecision,
    });
    const acceptRes = await elicitSurface.client.callTool({
      name: 'hestia_host_maintenance_cleanup',
      arguments: { action: 'journal_vacuum_size', vacuumSize: '500M' },
    });
    expect(acceptRes.isError).not.toBe(true);
    expect(elicitSurface.executed).toContain('sudo -n /usr/bin/journalctl --vacuum-size=500M');

    elicitDecision = { action: 'decline' };
    const declineRes = await elicitSurface.client.callTool({
      name: 'hestia_host_maintenance_cleanup',
      arguments: { action: 'journal_vacuum_size', vacuumSize: '500M' },
    });
    expect(declineRes.isError).toBe(true);
    expect((declineRes.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'ELICITATION_DECLINED',
    );
  });

  it('aborts reload/restart on pre-flight syntax failure and executes IDS/Exim controls safely', async () => {
    let failNginxTest = true;
    const directTarget = makeSshTarget(
      { id: 'direct-ssh', sshExecMode: 'direct', user: 'root' },
      { allowSystem: true },
    );
    const { client, executed, executor } = await setupHostSurface({
      policy: { allowSystem: true },
      extraTargets: [directTarget],
      elicitationHandler: () => ({ action: 'accept', content: { confirm: true } }),
      handler: (cmd) => {
        if (cmd === 'sudo -n /usr/sbin/nginx -t') {
          if (failNginxTest) {
            return {
              exitCode: 1,
              stdout: '',
              stderr: 'nginx: [emerg] unexpected "}" in /etc/nginx/nginx.conf:42',
            };
          }
          return { exitCode: 0, stdout: 'nginx: configuration file ok', stderr: '' };
        }
        if (cmd.includes('cscli')) {
          return { exitCode: 127, stdout: '', stderr: 'CROWDSEC_NOT_INSTALLED\n' };
        }
        return { exitCode: 0, stdout: 'OK', stderr: '' };
      },
    });

    // Pre-flight syntax failure aborts reload before systemctl runs
    const abortedReload = await client.callTool({
      name: 'hestia_host_service_control',
      arguments: { unit: 'nginx', action: 'reload' },
    });
    expect(abortedReload.isError).toBe(true);
    expect(abortedReload.structuredContent).toMatchObject({
      ok: false,
      reasonCode: 'PREFLIGHT_SYNTAX_FAILED',
      preflightFailed: true,
    });
    expect(executed.some((c) => c.includes('systemctl reload'))).toBe(false);

    // Passing pre-flight proceeds to systemctl reload with post-reload readiness check
    failNginxTest = false;
    const okReload = await client.callTool({
      name: 'hestia_host_service_control',
      arguments: { unit: 'nginx', action: 'reload' },
    });
    expect(okReload.isError).not.toBe(true);
    expect(
      executed.some(
        (c) =>
          c.startsWith("sudo -n /usr/bin/systemctl reload 'nginx' && ") &&
          c.includes("systemctl show 'nginx' -p ActiveState,SubState --no-pager") &&
          c.includes('POST_ACTION_STATE=${post_state:-unknown}') &&
          c.includes('POST_ACTION_SUBSTATE=${post_sub:-unknown}') &&
          c.includes("is-active --quiet 'nginx'") &&
          c.includes('SERVICE_RECOVERY_FAILED'),
      ),
    ).toBe(true);

    // Variable-IP IDS ban control fails closed in SSH sudo mode with SUDO_LITERAL_UNSUPPORTED
    const f2bSudoDenied = await client.callTool({
      name: 'hestia_host_ids_ban_control',
      arguments: { provider: 'fail2ban', action: 'unban', jail: 'sshd', ip: '198.51.100.77' },
    });
    expect(f2bSudoDenied.isError).toBe(true);
    expect(f2bSudoDenied.structuredContent).toMatchObject({
      ok: false,
      reasonCode: 'SUDO_LITERAL_UNSUPPORTED',
    });
    expect(
      executor
        .getRecentAuditEvents(10)
        .some((e) => e.decision === 'deny' && e.reasonCode === 'SUDO_LITERAL_UNSUPPORTED'),
    ).toBe(true);
    expect(executed.some((c) => c.includes('fail2ban-client set'))).toBe(false);

    // Fail2Ban unban works normally in SSH direct mode
    const f2b = await client.callTool({
      name: 'hestia_host_ids_ban_control',
      arguments: {
        provider: 'fail2ban',
        action: 'unban',
        jail: 'sshd',
        ip: '198.51.100.77',
        targetId: 'direct-ssh',
      },
    });
    expect(f2b.isError).not.toBe(true);
    expect(
      executed.some((c) =>
        c.includes("/usr/bin/fail2ban-client set 'sshd' unbanip '198.51.100.77'"),
      ),
    ).toBe(true);

    // CrowdSec graceful CROWDSEC_NOT_INSTALLED in SSH direct mode
    const csMissing = await client.callTool({
      name: 'hestia_host_ids_ban_control',
      arguments: {
        provider: 'crowdsec',
        action: 'ban',
        ip: '198.51.100.88',
        duration: '12h',
        targetId: 'direct-ssh',
      },
    });
    expect(csMissing.isError).toBe(true);
    expect((csMissing.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'CROWDSEC_NOT_INSTALLED',
    );

    // Exim queue remove_message
    const eximRm = await client.callTool({
      name: 'hestia_host_exim_queue_control',
      arguments: { action: 'remove_message', messageIds: ['1rAbCd-000123-45'] },
    });
    expect(eximRm.isError).not.toBe(true);
    expect(
      executed.some((c) => c.includes("sudo -n /usr/sbin/exim4 -Mrm '1rAbCd-000123-45'")),
    ).toBe(true);
  });

  it('supports systemd-analyze security view (including container degradation) and refresh_package_lists maintenance', async () => {
    let containerMode = false;
    const { client, executed, executor } = await setupHostSurface({
      policy: { allowSystem: true, allowNonInteractiveConfirm: true },
      elicitationHandler: () => ({ action: 'accept', content: { confirm: true } }),
      handler: (cmd) => {
        if (cmd.includes('systemd-analyze security')) {
          if (containerMode) {
            return { exitCode: 0, stdout: 'SYSTEMD_UNAVAILABLE\n', stderr: '' };
          }
          return {
            exitCode: 0,
            stdout: [
              'NAME                                       DESCRIPTION                               EXPOSURE',
              '✗ PrivateNetwork=                          Service has access to the host network         0.5',
              '✗ CapabilityBoundingSet=                   Service may retain capabilities                0.3',
              '✗ ProtectSystem=                           Service has writable root filesystem           0.4',
              '✗ NoNewPrivileges=                         Service processes can acquire new privileges   0.2',
              '✗ RestrictNamespaces=                      Service may create namespaces                  0.1',
              '✗ PrivateDevices=                          Service has access to physical devices         0.2',
              '✓ User=/DynamicUser=                       Service runs under non-root user               -',
              '→ Overall exposure level for nginx.service: 8.9 EXPOSED',
            ].join('\n'),
            stderr: '',
          };
        }
        return { exitCode: 0, stdout: 'Hit:1 https://deb.debian.org/debian bookworm InRelease\n', stderr: '' };
      },
    });

    const secOk = await client.callTool({
      name: 'hestia_host_systemd_inspect',
      arguments: { view: 'security', unit: 'nginx' },
    });
    expect(secOk.isError).not.toBe(true);
    expect(secOk.structuredContent).toMatchObject({
      ok: true,
      view: 'security',
      unit: 'nginx',
      available: true,
      exposureScore: 8.9,
      predicate: 'EXPOSED',
    });
    const secSc = secOk.structuredContent as {
      topMissingDirectives: Array<{ directive: string; exposure: number }>;
    };
    expect(secSc.topMissingDirectives).toHaveLength(5);
    expect(secSc.topMissingDirectives[0]).toMatchObject({ directive: 'PrivateNetwork=', exposure: 0.5 });

    containerMode = true;
    const secContainer = await client.callTool({
      name: 'hestia_host_systemd_inspect',
      arguments: { view: 'security', unit: 'nginx' },
    });
    expect(secContainer.isError).not.toBe(true);
    expect(secContainer.structuredContent).toMatchObject({
      ok: true,
      available: false,
      exposureScore: null,
      topMissingDirectives: [],
    });

    const missingUnit = await client.callTool({
      name: 'hestia_host_systemd_inspect',
      arguments: { view: 'security' },
    });
    expect(missingUnit.isError).toBe(true);

    const refreshDry = await client.callTool({
      name: 'hestia_host_maintenance_cleanup',
      arguments: { action: 'refresh_package_lists', dryRun: true },
    });
    expect(refreshDry.isError).not.toBe(true);
    expect(
      (refreshDry.structuredContent as { posixCommandPreview: string }).posixCommandPreview,
    ).toBe('sudo -n /usr/bin/apt-get update');
    expect(executed.some((c) => c.includes('apt-get update'))).toBe(false);

    const refreshExec = await client.callTool({
      name: 'hestia_host_maintenance_cleanup',
      arguments: { action: 'refresh_package_lists' },
    });
    expect(refreshExec.isError).not.toBe(true);
    expect(executed).toContain('sudo -n /usr/bin/apt-get update');
    expect(
      executor
        .getRecentAuditEvents(10)
        .some((e) => e.command === 'maintenance:refresh_package_lists' && e.ok === true),
    ).toBe(true);
  });
});
