import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { McpServer } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { getHestiaExitCode } from '../src/catalog/exit-codes.js';
import type { ApiTargetConfig, SshTargetConfig } from '../src/config/env.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import {
  buildPlatformProfileProbeCommand,
  createDefaultPlatformProfile,
  DEFAULT_PLATFORM_BINARIES,
  parsePlatformProfile,
  PLATFORM_BINARY_NAMES,
} from '../src/platform/profile.js';
import type { TargetPolicy } from '../src/security/types.js';
import { DIAGNOSTIC_TOOL_COUNT, registerDiagnosticTools } from '../src/tools/diagnostics.js';
import { createHestiaExecutor } from '../src/tools/executor.js';
import { FORENSICS_TOOL_COUNT, registerForensicsTools } from '../src/tools/forensics.js';
import { registerServerOpsTools, SERVEROPS_TOOL_COUNT } from '../src/tools/serverops/index.js';
import { SshHestiaTransport, type SshCommandRunner } from '../src/transport/ssh-transport.js';
import { EXT_PROBE_IDS, registerExtProbes } from '../src/transport/ssh/ext-probes.js';
import { getSshProbe } from '../src/transport/ssh/probe-registry.js';
import type { ExecutionRequest, ExecutionResult, HestiaTransport } from '../src/transport/types.js';
import { buildPlatformProbeOutput, DISTRO_FIXTURES } from './platform/fixtures-index.js';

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

function makeSshTarget(sshExecMode: 'sudo' | 'direct' = 'sudo'): SshTargetConfig {
  return {
    id: 'default',
    transport: 'ssh',
    host: 'panel.example.test',
    port: 22,
    user: sshExecMode === 'direct' ? 'root' : 'hestia-mcp',
    sshExecMode,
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
    accessKey: 'api-access',
    secretKey: 'api-secret',
    expectedVersion: '1.10.10',
    policy: makePolicy(),
  };
}

describe('Wave 4A ServerOps versatility extensions', () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      if (fn) await fn();
    }
  });

  async function setupFullSshTools(options: {
    readonly profileStdout?: string;
    readonly sshExecMode?: 'sudo' | 'direct';
    readonly handler: (cmd: string) => { exitCode: number; stdout: string; stderr: string };
  }) {
    const executed: string[] = [];
    const defaultProfileStdout =
      options.profileStdout ?? buildPlatformProbeOutput(DISTRO_FIXTURES['debian-12']);
    const runner: SshCommandRunner = async (_file, argv) => {
      const cmd = argv[argv.length - 1] ?? '';
      executed.push(cmd);
      if (cmd.includes('---OS_RELEASE---')) {
        return { exitCode: 0, stdout: defaultProfileStdout, stderr: '' };
      }
      if (cmd.includes('hestia.conf') && cmd.includes("grep -E '^VERSION='")) {
        return { exitCode: 0, stdout: "VERSION='1.10.10'\n", stderr: '' };
      }
      return options.handler(cmd);
    };

    const target = makeSshTarget(options.sshExecMode ?? 'sudo');
    const registry = new TargetRegistry(target.policy, [target]);
    const executor = createHestiaExecutor({
      registry,
      transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
    });

    const server = new McpServer(
      { name: 'serverops-ext-test', version: '1.0.0' },
      { capabilities: { tools: { listChanged: false } } },
    );
    registerDiagnosticTools(server, executor);
    registerForensicsTools(server, executor);
    registerServerOpsTools(server, registry, executor);

    const client = new Client({ name: 'serverops-ext-client', version: '1.0.0' });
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

  async function setupApiTools() {
    const target = makeApiTarget();
    const registry = new TargetRegistry(target.policy, [target]);
    const executor = createHestiaExecutor({
      registry,
      transportFactory: () =>
        ({
          kind: 'api',
          targetId: target.id,
          async detectVersion() {
            return '1.10.10';
          },
          async execute(req: ExecutionRequest): Promise<ExecutionResult> {
            return {
              ok: true,
              transport: 'api',
              targetId: target.id,
              command: req.command.name,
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

    const server = new McpServer(
      { name: 'serverops-ext-api-test', version: '1.0.0' },
      { capabilities: { tools: { listChanged: false } } },
    );
    registerDiagnosticTools(server, executor);
    registerForensicsTools(server, executor);
    registerServerOpsTools(server, registry, executor);

    const client = new Client({ name: 'serverops-ext-api-client', version: '1.0.0' });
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

  it('expands PlatformProfile with Postfix mail detection and pg_isready/psql/postqueue/tar binaries', () => {
    for (const bin of ['pg_isready', 'psql', 'postqueue', 'tar'] as const) {
      expect(PLATFORM_BINARY_NAMES).toContain(bin);
      expect(DEFAULT_PLATFORM_BINARIES[bin]).toMatch(/^\//);
    }

    const probeCmd = buildPlatformProfileProbeCommand();
    expect(probeCmd).toContain('pg_isready');
    expect(probeCmd).toContain('psql');
    expect(probeCmd).toContain('postqueue');
    expect(probeCmd).toContain('tar');

    const base = buildPlatformProbeOutput(DISTRO_FIXTURES['debian-12']);

    const postfixConf = parsePlatformProfile(
      base.replace("MAIL_SYSTEM='exim4'", "MAIL_SYSTEM='postfix'"),
    );
    expect(postfixConf.hestiaStack.mail).toBe('postfix');

    const postfixByBinary = parsePlatformProfile(
      base
        .replace("MAIL_SYSTEM='exim4'", "MAIL_SYSTEM=''")
        .replace('---BINARIES---', '---BINARIES---\npostqueue=/usr/sbin/postqueue'),
    );
    expect(postfixByBinary.hestiaStack.mail).toBe('postfix');

    const eximPrecedence = parsePlatformProfile(
      base.replace('---BINARIES---', '---BINARIES---\npostqueue=/usr/sbin/postqueue'),
    );
    expect(eximPrecedence.hestiaStack.mail).toBe('exim4');
  });

  it('registers all 4 ext.* read-only probes idempotently and rejects invalid archive/user params', () => {
    registerExtProbes();
    registerExtProbes();

    for (const probeId of Object.values(EXT_PROBE_IDS)) {
      const spec = getSshProbe(probeId);
      expect(spec, probeId).toBeDefined();
      expect(spec?.readOnly).toBe(true);
      expect(spec?.allowRetry).toBe(true);
    }

    const profile = createDefaultPlatformProfile();
    const archiveProbe = getSshProbe(EXT_PROBE_IDS.backupArchiveInspect)!;

    for (const badName of [
      '../etc/passwd.tar',
      'sub/dir.tar',
      'foo..bar.tar',
      '-evil.tar',
      'bad;id.tar',
      'bad$(whoami).tar',
      'archive.zip',
      'a.tar',
      'archive.tar.lz4',
    ]) {
      expect(() => archiveProbe.parseParams!({ mode: 'tar', archiveName: badName })).toThrow();
    }

    const tarParams = archiveProbe.parseParams!({
      mode: 'tar',
      archiveName: 'admin.2026-12-03_04-00-00.tar.zst',
    });
    const tarCmd = archiveProbe.buildCommand(tarParams, profile, {
      execMode: 'sudo',
      binDir: '/usr/local/hestia/bin',
    });
    expect(tarCmd).toContain("tar -tf '/backup/admin.2026-12-03_04-00-00.tar.zst'");
    expect(tarCmd).toContain('/usr/bin/head -n 200');
    expect(tarCmd).not.toContain(' -x');
    expect(tarCmd).not.toContain('--extract');

    const resticParams = archiveProbe.parseParams!({ mode: 'restic', user: 'alice' });
    const resticCmd = archiveProbe.buildCommand(resticParams, profile, {
      execMode: 'sudo',
      binDir: '/usr/local/hestia/bin',
    });
    expect(resticCmd).toContain("v-restic-manager' --status 'alice'");

    const tplProbe = getSshProbe(EXT_PROBE_IDS.webTemplateAudit)!;
    expect(() => tplProbe.parseParams!({ user: '../root' })).toThrow();

    const pgProbe = getSshProbe(EXT_PROBE_IDS.postgresHealth)!;
    const pgSudoCmd = pgProbe.buildCommand({}, profile, {
      execMode: 'sudo',
      binDir: '/usr/local/hestia/bin',
    });
    expect(pgSudoCmd).toContain('sudo -n -u postgres');
    expect(pgSudoCmd).toContain('POSTGRES_STATUS=not_installed');

    const pgDirectCmd = pgProbe.buildCommand({}, profile, {
      execMode: 'direct',
      binDir: '/usr/local/hestia/bin',
    });
    expect(pgDirectCmd).toContain('su -s /bin/sh postgres -c');
  });

  it('updates tool counts (+1 each) and exposes all 3 new read-only tools', async () => {
    expect(DIAGNOSTIC_TOOL_COUNT).toBe(6);
    expect(FORENSICS_TOOL_COUNT).toBe(11);
    expect(SERVEROPS_TOOL_COUNT).toBe(17);

    const { client } = await setupFullSshTools({
      handler: () => ({ exitCode: 0, stdout: '', stderr: '' }),
    });
    const listed = await client.listTools();
    const names = listed.tools.map((t) => t.name);
    expect(names).toContain('hestia_backup_archive_inspect');
    expect(names).toContain('hestia_web_template_audit');
    expect(names).toContain('hestia_postgres_health');
    expect(names).toContain('hestia_port_exposure_audit');

    for (const toolName of [
      'hestia_backup_archive_inspect',
      'hestia_web_template_audit',
      'hestia_postgres_health',
    ]) {
      const found = listed.tools.find((t) => t.name === toolName);
      expect(found?.annotations?.readOnlyHint).toBe(true);
      expect(found?.annotations?.destructiveHint).toBe(false);
    }
  });

  it('hestia_backup_archive_inspect validates inputs, inspects tar entries without extracting, and supports restic mode', async () => {
    const { client, executed } = await setupFullSshTools({
      handler: (cmd) => {
        if (cmd.includes('admin.2026-12-03_04-00-00.tar.gz')) {
          return {
            exitCode: 0,
            stdout: [
              '---ARCHIVE_META---',
              'EXISTS=1',
              '52428800|1733200000|640|root:root',
              '---TAR_ENTRIES---',
              './user.conf',
              './web/example.test/public_html/index.php',
              './db/admin_wp/admin_wp.sql',
              './mail/example.test/info/Maildir/',
              './cron/cron.conf',
              './dns/example.test.db',
            ].join('\n'),
            stderr: '',
          };
        }
        if (cmd.includes('missing.2026-12-01.tar')) {
          return {
            exitCode: 0,
            stdout: '---ARCHIVE_META---\nEXISTS=0\n',
            stderr: '',
          };
        }
        if (cmd.includes('v-restic-manager')) {
          return {
            exitCode: 0,
            stdout: [
              '---RESTIC_STATUS---',
              'RESTIC_INSTALLED=1',
              'latest_snapshot=a1b2c3d4',
              'snapshots=14',
              'status=healthy',
            ].join('\n'),
            stderr: '',
          };
        }
        return { exitCode: 0, stdout: '', stderr: '' };
      },
    });

    for (const malicious of ['../etc/shadow.tar', 'foo/bar.tar', 'bad;rm.tar', '-x.tar']) {
      const rejected = await client.callTool({
        name: 'hestia_backup_archive_inspect',
        arguments: { mode: 'tar', archiveName: malicious },
      });
      expect(rejected.isError, malicious).toBe(true);
      expect((rejected.structuredContent as { reasonCode: string }).reasonCode).toBe(
        'INVALID_ARGUMENTS',
      );
    }

    const tarRes = await client.callTool({
      name: 'hestia_backup_archive_inspect',
      arguments: { mode: 'tar', archiveName: 'admin.2026-12-03_04-00-00.tar.gz' },
    });
    expect(tarRes.isError).not.toBe(true);
    expect(tarRes.structuredContent).toMatchObject({
      ok: true,
      mode: 'tar',
      exists: true,
      archiveSizeBytes: 52_428_800,
      entryCount: 6,
      hasWebFiles: true,
      hasDatabaseDumps: true,
      hasMailData: true,
      hasCronData: true,
      hasDnsData: true,
      hasUserConfig: true,
      restoreReady: true,
    });
    const tarCmd = executed.find((c) => c.includes('admin.2026-12-03_04-00-00.tar.gz')) ?? '';
    expect(tarCmd).toContain('tar -tf');
    expect(tarCmd).not.toContain(' -x');

    const missingRes = await client.callTool({
      name: 'hestia_backup_archive_inspect',
      arguments: { mode: 'tar', archiveName: 'missing.2026-12-01.tar' },
    });
    expect(missingRes.isError).toBe(true);
    expect((missingRes.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'ARCHIVE_NOT_FOUND',
    );

    const resticRes = await client.callTool({
      name: 'hestia_backup_archive_inspect',
      arguments: { mode: 'restic', user: 'alice' },
    });
    expect(resticRes.isError).not.toBe(true);
    expect(resticRes.structuredContent).toMatchObject({
      ok: true,
      mode: 'restic',
      user: 'alice',
      installed: true,
      snapshotCount: 14,
      restoreReady: true,
    });
  });

  it('hestia_web_template_audit detects custom drop-ins, missing templates, and rebuild risk without reading file bodies', async () => {
    const { client, executed } = await setupFullSshTools({
      handler: (cmd) => {
        if (cmd.includes('---CONF_FILES---')) {
          return {
            exitCode: 0,
            stdout: [
              '---CONF_FILES---',
              '/home/alice/conf/web/app.example.test/nginx.conf',
              '/home/alice/conf/web/app.example.test/nginx.ssl.conf',
              '/home/alice/conf/web/app.example.test/nginx.conf_xmlrpc',
              '/home/alice/conf/web/app.example.test/nginx.ssl.conf_custom',
              '/home/alice/conf/web/clean.example.test/nginx.conf',
              '/home/bob/conf/web/broken.example.test/apache2.conf',
              '/home/bob/conf/web/broken.example.test/apache2.conf.bak',
              '---WEB_TEMPLATES---',
              '/usr/local/hestia/data/templates/web/apache2/default.tpl',
              '/usr/local/hestia/data/templates/web/nginx/hosting.tpl',
              '/usr/local/hestia/data/templates/web/nginx/php-fpm/default.tpl',
              '/usr/local/hestia/data/templates/web/php-fpm/PHP-8_3.tpl',
            ].join('\n'),
            stderr: '',
          };
        }
        if (cmd.includes('v-list-users')) {
          return {
            exitCode: 0,
            stdout: JSON.stringify({ alice: {}, bob: {} }),
            stderr: '',
          };
        }
        if (cmd.includes("v-list-web-domains 'alice'")) {
          return {
            exitCode: 0,
            stdout: JSON.stringify({
              'app.example.test': {
                TPL: 'default',
                PROXY: 'hosting',
                BACKEND: 'PHP-8_3',
                SSL: 'yes',
              },
              'clean.example.test': {
                TPL: 'default',
                PROXY: 'hosting',
                BACKEND: 'PHP-8_3',
                SSL: 'no',
              },
            }),
            stderr: '',
          };
        }
        if (cmd.includes("v-list-web-domains 'bob'")) {
          return {
            exitCode: 0,
            stdout: JSON.stringify({
              'broken.example.test': {
                TPL: 'removed-legacy-tpl',
                PROXY: 'hosting',
                BACKEND: 'PHP-7_4',
                SSL: 'no',
              },
            }),
            stderr: '',
          };
        }
        return { exitCode: 0, stdout: '{}', stderr: '' };
      },
    });

    const res = await client.callTool({
      name: 'hestia_web_template_audit',
      arguments: {},
    });
    expect(res.isError).not.toBe(true);
    const sc = res.structuredContent as {
      ok: boolean;
      summary: {
        totalDomains: number;
        domainsWithCustomDropIns: number;
        totalCustomDropIns: number;
        domainsWithMissingTemplates: number;
        rebuildRiskCounts: { high: number; medium: number; low: number };
      };
      domains: Array<{
        user: string;
        domain: string;
        customDropIns: Array<{ filename: string; kind: string }>;
        missingTemplates: string[];
        rebuildRisk: string;
      }>;
    };

    expect(sc.ok).toBe(true);
    expect(sc.summary).toMatchObject({
      totalDomains: 3,
      domainsWithCustomDropIns: 2,
      totalCustomDropIns: 3,
      domainsWithMissingTemplates: 1,
      rebuildRiskCounts: { high: 1, medium: 1, low: 1 },
    });

    const appDomain = sc.domains.find((d) => d.domain === 'app.example.test')!;
    expect(appDomain.rebuildRisk).toBe('medium');
    expect(appDomain.customDropIns.map((d) => d.filename)).toEqual([
      'nginx.conf_xmlrpc',
      'nginx.ssl.conf_custom',
    ]);

    const cleanDomain = sc.domains.find((d) => d.domain === 'clean.example.test')!;
    expect(cleanDomain.rebuildRisk).toBe('low');
    expect(cleanDomain.customDropIns).toEqual([]);

    const brokenDomain = sc.domains.find((d) => d.domain === 'broken.example.test')!;
    expect(brokenDomain.rebuildRisk).toBe('high');
    expect(brokenDomain.missingTemplates).toEqual([
      'web:removed-legacy-tpl',
      'backend:PHP-7_4',
    ]);
    expect(brokenDomain.customDropIns).toEqual([
      { filename: 'apache2.conf.bak', stack: 'apache2', kind: 'non_standard_file' },
    ]);

    const findCmd = executed.find((c) => c.includes('---CONF_FILES---')) ?? '';
    expect(findCmd).not.toContain('cat ');
    expect(findCmd).not.toContain('grep ');
  });

  it('hestia_postgres_health reports POSTGRES_NOT_INSTALLED cleanly and parses live PostgreSQL metrics', async () => {
    const { client: mariaClient } = await setupFullSshTools({
      handler: (cmd) => {
        if (cmd.includes('POSTGRES_STATUS=not_installed')) {
          return {
            exitCode: 0,
            stdout: 'POSTGRES_STATUS=not_installed\n',
            stderr: '',
          };
        }
        return { exitCode: 0, stdout: '', stderr: '' };
      },
    });

    const notInstalledRes = await mariaClient.callTool({
      name: 'hestia_postgres_health',
      arguments: {},
    });
    expect(notInstalledRes.isError).not.toBe(true);
    expect(notInstalledRes.structuredContent).toMatchObject({
      ok: true,
      status: 'not_installed',
      reasonCode: 'POSTGRES_NOT_INSTALLED',
      installed: false,
      alive: false,
    });

    const { client: pgClient } = await setupFullSshTools({
      handler: (cmd) => {
        if (cmd.includes('POSTGRES_STATUS=not_installed')) {
          return {
            exitCode: 0,
            stdout: [
              'POSTGRES_STATUS=installed',
              '---PG_ISREADY---',
              '/var/run/postgresql:5432 - accepting connections',
              '---PG_VERSION---',
              'PostgreSQL 16.4 (Debian 16.4-1.pgdg120+1) on x86_64-pc-linux-gnu',
              '---PG_METRICS---',
              '100|4|25|98500|1500|98.50',
              '---PG_DATABASES---',
              'app_prod|104857600',
              'postgres|8388608',
            ].join('\n'),
            stderr: '',
          };
        }
        return { exitCode: 0, stdout: '', stderr: '' };
      },
    });

    const pgRes = await pgClient.callTool({
      name: 'hestia_postgres_health',
      arguments: {},
    });
    expect(pgRes.isError).not.toBe(true);
    expect(pgRes.structuredContent).toMatchObject({
      ok: true,
      installed: true,
      alive: true,
      status: 'healthy',
      version: 'PostgreSQL 16.4 (Debian 16.4-1.pgdg120+1) on x86_64-pc-linux-gnu',
      activeConnections: 4,
      totalConnections: 25,
      maxConnections: 100,
      connectionUtilizationPct: 25,
      blksHit: 98_500,
      blksRead: 1500,
      cacheHitRatioPct: 98.5,
      databases: [
        { name: 'app_prod', sizeBytes: 104_857_600, sizeMb: 100 },
        { name: 'postgres', sizeBytes: 8_388_608, sizeMb: 8 },
      ],
      warnings: [],
    });
  });

  it('hestia_exim_queue_status transparently uses ext.postfix_queue when MAIL_SYSTEM is postfix', async () => {
    const postfixProfileStdout = buildPlatformProbeOutput(DISTRO_FIXTURES['debian-12']).replace(
      "MAIL_SYSTEM='exim4'",
      "MAIL_SYSTEM='postfix'",
    );

    const { client, executed } = await setupFullSshTools({
      profileStdout: postfixProfileStdout,
      handler: (cmd) => {
        if (cmd.includes('postqueue -p')) {
          return {
            exitCode: 0,
            stdout: [
              '-Queue ID-  --Size-- ----Arrival Time---- -Sender/Recipient-------',
              'A1B2C3D4E5*    2048 Thu Dec  3 16:00:00  sender@example.test',
              '                                         recipient@example.net',
              '',
              '-- 14 Kbytes in 3 Requests.',
            ].join('\n'),
            stderr: '',
          };
        }
        return { exitCode: 127, stdout: '', stderr: 'exim4: command not found' };
      },
    });

    const res = await client.callTool({
      name: 'hestia_exim_queue_status',
      arguments: {},
    });
    expect(res.isError).not.toBe(true);
    expect(res.structuredContent).toMatchObject({
      ok: true,
      mailSystem: 'postfix',
      queueCount: 3,
    });
    const textBlock = res.content[0];
    expect(textBlock?.type).toBe('text');
    if (textBlock?.type === 'text') {
      expect(textBlock.text).toContain('Postfix Queue Status');
      expect(textBlock.text).toContain('[UNTRUSTED DATA]');
    }
    expect(executed.some((c) => c.includes('postqueue -p'))).toBe(true);
    expect(executed.some((c) => c.includes('-bpc'))).toBe(false);
  });

  it('rejects API targets with SSH_TRANSPORT_REQUIRED on all 3 new SSH-only tools', async () => {
    const { client } = await setupApiTools();
    const cases: Array<{ name: string; args: Record<string, unknown> }> = [
      {
        name: 'hestia_backup_archive_inspect',
        args: { mode: 'tar', archiveName: 'admin.2026-12-03_04-00-00.tar' },
      },
      { name: 'hestia_web_template_audit', args: {} },
      { name: 'hestia_postgres_health', args: {} },
    ];
    for (const tc of cases) {
      const res = await client.callTool({ name: tc.name, arguments: tc.args });
      expect(res.isError, tc.name).toBe(true);
      expect((res.structuredContent as { reasonCode: string }).reasonCode).toBe(
        'SSH_TRANSPORT_REQUIRED',
      );
    }
  });

  it('brackets IPv6 resolveIp in ext.http_security_audit curl --resolve flags', async () => {
    const { client, executed } = await setupFullSshTools({
      handler: (cmd) => {
        if (cmd.includes('v-list-sys-ips')) {
          return {
            exitCode: 0,
            stdout: JSON.stringify({ '2001:db8::42': { INTERFACE: 'eth0' } }),
            stderr: '',
          };
        }
        if (cmd.includes('v-list-users')) {
          return {
            exitCode: 0,
            stdout: JSON.stringify({ alice: {} }),
            stderr: '',
          };
        }
        if (cmd.includes("v-list-web-domains 'alice'")) {
          return {
            exitCode: 0,
            stdout: JSON.stringify({ 'ipv6.example.test': { IP: '2001:db8::42' } }),
            stderr: '',
          };
        }
        const m = cmd.match(/---HTTP_SEC_HTTPS:([a-f0-9]+)---/);
        if (m?.[1]) {
          const n = m[1];
          return {
            exitCode: 0,
            stdout: [
              `---HTTP_SEC_HTTPS:${n}---`,
              'HTTP/2 200',
              '__CURL_META__200|0',
              `---HTTP_SEC_XMLRPC:${n}---`,
              '__XMLRPC_CODE__403',
              `---HTTP_SEC_HTTP_REDIR:${n}---`,
              'HTTP/1.1 301 Moved Permanently',
              '__HTTP_CODE__301',
              `HTTP_SEC_NONCE=${n}`,
            ].join('\n'),
            stderr: '',
          };
        }
        return { exitCode: 0, stdout: '', stderr: '' };
      },
    });

    const res = await client.callTool({
      name: 'hestia_http_security_audit',
      arguments: { domain: 'ipv6.example.test', user: 'alice' },
    });
    expect(res.isError).not.toBe(true);
    const probeCmd = executed.find((c) => c.includes('---HTTP_SEC_HTTPS:')) ?? '';
    expect(probeCmd).toContain("'ipv6.example.test:443:[2001:db8::42]'");
    expect(probeCmd).toContain("'ipv6.example.test:80:[2001:db8::42]'");
  });
});
