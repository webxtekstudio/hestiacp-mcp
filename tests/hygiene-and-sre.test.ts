import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { McpServer } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import type { SshExecMode, SshTargetConfig } from '../src/config/env.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import type { TargetPolicy } from '../src/security/types.js';
import { createHestiaMcpServer } from '../src/server.js';
import { createHestiaExecutor } from '../src/tools/executor.js';
import {
  registerHostHygieneMutationTools,
  registerHostHygieneReadTools,
} from '../src/tools/host/hygiene.js';
import { registerDbSizeBreakdownTool } from '../src/tools/serverops/db-size-breakdown.js';
import { registerHttpSecurityAuditTool } from '../src/tools/serverops/http-security-audit.js';
import { registerPhpFpmPoolConfigTool } from '../src/tools/serverops/php-fpm-pool-config.js';
import { SshHestiaTransport, type SshCommandRunner } from '../src/transport/ssh-transport.js';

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

function makeSshTarget(options: {
  readonly execMode?: SshExecMode;
  readonly policy?: Partial<TargetPolicy>;
} = {}): SshTargetConfig {
  return {
    id: 'hyg-ssh',
    transport: 'ssh',
    host: '203.0.113.20',
    port: 22,
    user: options.execMode === 'direct' ? 'root' : 'hestia-mcp',
    sshExecMode: options.execMode ?? 'direct',
    strictHostKeyChecking: 'yes',
    binDir: '/usr/local/hestia/bin',
    expectedVersion: '1.10.10',
    policy: makePolicy(options.policy),
  };
}

function defaultOsAndVersionStdout(): string {
  return '---OS_RELEASE---\nID=debian\nVERSION_ID="12"\n---HESTIA_CONF---\nINSTALLED=yes\nVERSION=\'1.10.10\'\n';
}

describe('v1.1.2 host hygiene, SRE deep inspection, and lifecycle tools', () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()?.();
    }
  });

  async function setupHygieneAndSre(options: {
    readonly execMode?: SshExecMode;
    readonly policy?: Partial<TargetPolicy>;
    readonly runner: SshCommandRunner;
  }) {
    const target = makeSshTarget({ execMode: options.execMode, policy: options.policy });
    const registry = TargetRegistry.fromTargets(target.policy, [target]);
    const executor = createHestiaExecutor({
      registry,
      transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, options.runner),
    });
    const server = new McpServer({ name: 'hestia-hyg-sre-test', version: '1.1.2' });
    registerHostHygieneReadTools(server, executor);
    registerHostHygieneMutationTools(server, registry, executor);
    registerHttpSecurityAuditTool(server, executor);
    registerDbSizeBreakdownTool(server, executor);
    registerPhpFpmPoolConfigTool(server, executor);

    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'hyg-client', version: '1.0.0' }, {});
    await Promise.all([client.connect(clientTransport), server.connect(serverTransport)]);
    cleanups.push(async () => {
      await client.close();
      await server.close();
      await executor.close();
    });
    return { client, target };
  }

  it('hestia_host_hygiene_audit detects zombie processes, orphan web/conf dirs, stale staging, and public logs without unlisted sudo -n', async () => {
    const seenCmds: string[] = [];
    const { client } = await setupHygieneAndSre({
      execMode: 'sudo',
      runner: async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        seenCmds.push(cmd);
        if (cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: defaultOsAndVersionStdout(), stderr: '' };
        }
        if (cmd.includes('v-list-sys-info')) {
          return { exitCode: 0, stdout: JSON.stringify({ sysinfo: { HESTIA: '1.10.10' } }), stderr: '' };
        }
        if (cmd.includes('v-list-users')) {
          return { exitCode: 0, stdout: JSON.stringify({ alice: { SUSPENDED: 'no' } }), stderr: '' };
        }
        if (cmd.includes('v-list-web-domains')) {
          return { exitCode: 0, stdout: JSON.stringify({ 'active.example': { IP: '203.0.113.20' } }), stderr: '' };
        }
        const m = cmd.match(/---HYGIENE_META:([a-f0-9]+)---/);
        if (m?.[1]) {
          const nonce = m[1];
          const oldEpoch = Math.floor(Date.now() / 1000) - 200 * 3600;
          return {
            exitCode: 0,
            stdout: [
              `---HYGIENE_META:${nonce}---`,
              'EXEC_MODE=sudo',
              `---HYGIENE_ZOMBIES:${nonce}---`,
              '4210 1 Zs alice defunct-worker',
              `---HYGIENE_BACKUP_TMP:${nonce}---`,
              `4096|${oldEpoch}|2026-11-25 00:00:00 +0000|/home/alice/backup/tmp.stale123`,
              `---HYGIENE_SSL_TMP:${nonce}---`,
              `4096|${oldEpoch}|2026-11-25 00:00:00 +0000|/home/alice/web/active.example/private/tmp.acme99`,
              `---HYGIENE_WEB_DIRS:${nonce}---`,
              '/home/alice/web/active.example',
              '/home/alice/web/orphan-site.example',
              `---HYGIENE_CONF_DIRS:${nonce}---`,
              '/home/alice/conf/web/active.example',
              '/home/alice/conf/web/orphan-site.example',
              `---HYGIENE_PHP_SESSIONS:${nonce}---`,
              'SYS_TOTAL=1200',
              'SYS_STALE=750',
              'USER_STALE=25',
              `---HYGIENE_LARGE_LOGS:${nonce}---`,
              '262144000|/var/log/nginx/huge.log',
              `---HYGIENE_EMPTY_WP_DEBUG:${nonce}---`,
              '/home/alice/web/active.example/public_html/wp-content/debug.log',
              `---HYGIENE_PUBLIC_LOGS:${nonce}---`,
              '644|12288|/home/alice/web/active.example/public_html/import.log',
              `---HYGIENE_APT_AND_HST:${nonce}---`,
              'APT_CACHE_MB=640',
              'HST_BACKUP_COUNT=2',
              `HYGIENE_AUDIT_NONCE=${nonce}`,
            ].join('\n'),
            stderr: '',
          };
        }
        return { exitCode: 0, stdout: '', stderr: '' };
      },
    });

    const res = await client.callTool({ name: 'hestia_host_hygiene_audit', arguments: {} });
    expect(res.isError).not.toBe(true);
    const sc = res.structuredContent as {
      ok: boolean;
      hygieneScore: number;
      grade: string;
      zombieProcesses: Array<{ pid: number }>;
      orphanWebDirs: Array<{ domain: string }>;
      orphanConfDirs: Array<{ domain: string }>;
      stalePhpSessions: { systemStale: number; userStale: number };
      emptyWpDebugLogs: string[];
      worldReadablePublicLogs: Array<{ mode: string }>;
      aptCacheMb: number;
      hstBackupCount: number;
    };
    expect(sc.ok).toBe(true);
    expect(sc.hygieneScore).toBeLessThan(85);
    expect(sc.zombieProcesses).toHaveLength(1);
    expect(sc.orphanWebDirs.map((d) => d.domain)).toEqual(['orphan-site.example']);
    expect(sc.orphanConfDirs.map((d) => d.domain)).toEqual(['orphan-site.example']);
    expect(sc.stalePhpSessions).toEqual({ systemTotal: 1200, systemStale: 750, userStale: 25 });
    expect(sc.emptyWpDebugLogs).toHaveLength(1);
    expect(sc.worldReadablePublicLogs).toHaveLength(1);
    expect(sc.aptCacheMb).toBe(640);
    expect(sc.hstBackupCount).toBe(2);

    const hygieneProbeCmd = seenCmds.find((c) => c.includes('---HYGIENE_META:'));
    expect(hygieneProbeCmd).toBeDefined();
    expect(hygieneProbeCmd).not.toContain('sudo -n');
    expect(hygieneProbeCmd).not.toContain('set -f');

    const { client: missingNonceClient } = await setupHygieneAndSre({
      execMode: 'sudo',
      runner: async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: defaultOsAndVersionStdout(), stderr: '' };
        }
        if (cmd.includes('v-list-sys-info')) {
          return { exitCode: 0, stdout: JSON.stringify({ sysinfo: { HESTIA: '1.10.10' } }), stderr: '' };
        }
        if (cmd.includes('---HYGIENE_META:')) {
          return { exitCode: 0, stdout: 'EXEC_MODE=sudo\n', stderr: '' };
        }
        return { exitCode: 0, stdout: '', stderr: '' };
      },
    });
    const missingNonceRes = await missingNonceClient.callTool({
      name: 'hestia_host_hygiene_audit',
      arguments: {},
    });
    expect(missingNonceRes.isError).toBe(true);
    expect((missingNonceRes.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'PROBE_NONCE_MISMATCH',
    );
  });

  it('hestia_quarantine_docroot_artifacts & hestia_host_hygiene_cleanup enforce validation, dryRun, confirmation, and sudo fail-closed', async () => {
    const executedCmds: string[] = [];
    const sudoSetup = await setupHygieneAndSre({
      execMode: 'sudo',
      policy: { allowWrite: true, allowSystem: true, allowNonInteractiveConfirm: true },
      runner: async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        executedCmds.push(cmd);
        if (cmd.includes('hestia.conf') || cmd.includes('v-list-sys-info')) {
          return { exitCode: 0, stdout: defaultOsAndVersionStdout(), stderr: '' };
        }
        return { exitCode: 0, stdout: '', stderr: '' };
      },
    });

    const sudoQuarantine = await sudoSetup.client.callTool({
      name: 'hestia_quarantine_docroot_artifacts',
      arguments: { user: 'alice', domain: 'site.example', dryRun: true },
    });
    expect(sudoQuarantine.isError).toBe(true);
    expect((sudoQuarantine.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'SUDO_LITERAL_UNSUPPORTED',
    );

    const sudoCleanup = await sudoSetup.client.callTool({
      name: 'hestia_host_hygiene_cleanup',
      arguments: { actions: ['empty_wp_debug_logs'], dryRun: true },
    });
    expect(sudoCleanup.isError).toBe(true);
    expect((sudoCleanup.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'SUDO_LITERAL_UNSUPPORTED',
    );

    const directSetup = await setupHygieneAndSre({
      execMode: 'direct',
      policy: { allowWrite: true, allowSystem: true, allowNonInteractiveConfirm: true },
      runner: async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        executedCmds.push(cmd);
        if (cmd.includes('---OS_RELEASE---') || cmd.includes('hestia.conf')) {
          return { exitCode: 0, stdout: defaultOsAndVersionStdout(), stderr: '' };
        }
        return { exitCode: 0, stdout: 'QUARANTINED_COUNT=1', stderr: '' };
      },
    });

    const badTraversal = await directSetup.client.callTool({
      name: 'hestia_quarantine_docroot_artifacts',
      arguments: { user: 'alice', domain: 'site.example', filenames: ['../wp-config.php'] },
    });
    expect(badTraversal.isError).toBe(true);
    expect((badTraversal.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'INVALID_ARGUMENTS',
    );

    const quarantinePreview = await directSetup.client.callTool({
      name: 'hestia_quarantine_docroot_artifacts',
      arguments: { user: 'alice', domain: 'site.example', filenames: ['db.sql'], dryRun: true },
    });
    expect(quarantinePreview.isError).not.toBe(true);
    expect((quarantinePreview.structuredContent as { dryRun: boolean }).dryRun).toBe(true);

    const cleanupStep1 = await directSetup.client.callTool({
      name: 'hestia_host_hygiene_cleanup',
      arguments: { actions: ['stale_backup_tmp', 'empty_wp_debug_logs'], user: 'alice' },
    });
    expect(cleanupStep1.isError).toBe(true);
    const token = (cleanupStep1.structuredContent as { confirmationToken: string }).confirmationToken;
    expect(token).toBeTruthy();

    const cleanupStep2 = await directSetup.client.callTool({
      name: 'hestia_host_hygiene_cleanup',
      arguments: {
        actions: ['stale_backup_tmp', 'empty_wp_debug_logs'],
        user: 'alice',
        confirm: true,
        confirmationToken: token,
      },
    });
    expect(cleanupStep2.isError).not.toBe(true);
    const cleanupCmd = executedCmds.find((c) => c.includes('---CLEAN_STALE_BACKUP_TMP---'));
    expect(cleanupCmd).toBeDefined();
    expect(cleanupCmd).not.toContain('set -f');
  });

  it('hestia_http_security_audit, hestia_db_size_breakdown, and hestia_php_fpm_pool_config parse probe payloads and degrade cleanly', async () => {
    const { client } = await setupHygieneAndSre({
      execMode: 'direct',
      runner: async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: defaultOsAndVersionStdout(), stderr: '' };
        }
        if (cmd.includes('v-list-sys-ips')) {
          return { exitCode: 0, stdout: JSON.stringify({ '203.0.113.20': { STATUS: 'active' } }), stderr: '' };
        }
        if (cmd.includes('v-list-users')) {
          return { exitCode: 0, stdout: JSON.stringify({ alice: {} }), stderr: '' };
        }
        if (cmd.includes('v-list-web-domains')) {
          return { exitCode: 0, stdout: JSON.stringify({ 'shop.example': { IP: '203.0.113.20' } }), stderr: '' };
        }

        const httpMatch = cmd.match(/---HTTP_SEC_HTTPS:([a-f0-9]+)---/);
        if (httpMatch?.[1]) {
          const n = httpMatch[1];
          return {
            exitCode: 0,
            stdout: [
              `---HTTP_SEC_HTTPS:${n}---`,
              'HTTP/2 200',
              'strict-transport-security: max-age=31536000',
              'x-content-type-options: nosniff',
              'x-frame-options: SAMEORIGIN',
              'referrer-policy: strict-origin-when-cross-origin',
              '__CURL_META__200|0',
              `---HTTP_SEC_XMLRPC:${n}---`,
              'curl: (52) Empty reply from server',
              '__XMLRPC_CODE__000',
              `---HTTP_SEC_HTTP_REDIR:${n}---`,
              'HTTP/1.1 301 Moved Permanently',
              'location: https://shop.example/',
              '__HTTP_CODE__301',
              'TARGET_DOMAIN=shop.example',
              `HTTP_SEC_NONCE=${n}`,
            ].join('\n'),
            stderr: '',
          };
        }

        const dbMatch = cmd.match(/---DB_SIZE_META:([a-f0-9]+)---/);
        if (dbMatch?.[1]) {
          const n = dbMatch[1];
          return {
            exitCode: 0,
            stdout: [
              `---DB_SIZE_META:${n}---`,
              'EXEC_MODE=direct',
              'DB_BIN=/usr/bin/mariadb',
              `---DB_SIZE_DBS:${n}---`,
              'alice_wp\t42\t512.5\t64.0',
              `---DB_SIZE_TABLES:${n}---`,
              'alice_wp\twp_options\tInnoDB\t150000\t220.4\t55.2',
              `---DB_SIZE_MYISAM:${n}---`,
              'alice_wp\twp_legacy_log\t12.0',
              `DB_SIZE_NONCE=${n}`,
            ].join('\n'),
            stderr: '',
          };
        }

        const fpmMatch = cmd.match(/---PHP_FPM_VERSIONS:([a-f0-9]+)---/);
        if (fpmMatch?.[1]) {
          const n = fpmMatch[1];
          return {
            exitCode: 0,
            stdout: [
              `---PHP_FPM_VERSIONS:${n}---`,
              '8.3',
              `---PHP_FPM_POOLS:${n}---`,
              'FILE=/etc/php/8.3/fpm/pool.d/shop.example.conf',
              '[shop.example]',
              'pm = ondemand',
              'pm.max_children = 4',
              'php_admin_value[memory_limit] = 256M',
              `---PHP_FPM_INI:${n}---`,
              'FILE=/etc/php/8.3/fpm/php.ini',
              'memory_limit = 128M',
              'opcache.enable = 1',
              'opcache.memory_consumption = 128',
              `PHP_FPM_CFG_NONCE=${n}`,
            ].join('\n'),
            stderr: '',
          };
        }

        return { exitCode: 0, stdout: '', stderr: '' };
      },
    });

    const httpRes = await client.callTool({
      name: 'hestia_http_security_audit',
      arguments: { domain: 'shop.example' },
    });
    expect(httpRes.isError).not.toBe(true);
    const httpSc = httpRes.structuredContent as {
      resolvedIp: string;
      fallbackUsed: boolean;
      grade: string;
      httpRedirectsToHttps: boolean;
      xmlrpcStatus: string;
    };
    expect(httpSc.resolvedIp).toBe('203.0.113.20');
    expect(httpSc.fallbackUsed).toBe(false);
    expect(httpSc.httpRedirectsToHttps).toBe(true);
    expect(httpSc.xmlrpcStatus).toBe('blocked');
    expect(httpSc.grade).toBe('A');

    const dbRes = await client.callTool({ name: 'hestia_db_size_breakdown', arguments: {} });
    expect(dbRes.isError).not.toBe(true);
    const dbSc = dbRes.structuredContent as {
      authAvailable: boolean;
      databaseCount: number;
      fragmentedTables: Array<{ table: string }>;
      myisamTables: Array<{ table: string }>;
    };
    expect(dbSc.authAvailable).toBe(true);
    expect(dbSc.databaseCount).toBe(1);
    expect(dbSc.fragmentedTables.map((t) => t.table)).toEqual(['wp_options']);
    expect(dbSc.myisamTables.map((t) => t.table)).toEqual(['wp_legacy_log']);

    const fpmRes = await client.callTool({ name: 'hestia_php_fpm_pool_config', arguments: {} });
    expect(fpmRes.isError).not.toBe(true);
    const fpmSc = fpmRes.structuredContent as {
      phpVersions: string[];
      poolCount: number;
      pools: Array<{ poolName: string; pmMaxChildren: number }>;
      findings: Array<{ message: string }>;
    };
    expect(fpmSc.phpVersions).toEqual(['8.3']);
    expect(fpmSc.poolCount).toBe(1);
    expect(fpmSc.pools[0]?.pmMaxChildren).toBe(4);
    expect(fpmSc.findings.some((f) => f.message.includes('pm.max_children=4'))).toBe(true);
  });

  it('registers new v1.1.2 curated lifecycle tools and enforces policy gating and validation', async () => {
    const target = makeSshTarget({
      execMode: 'sudo',
      policy: { allowWrite: true, allowDestructive: true, allowSystem: true },
    });
    const registry = TargetRegistry.fromTargets(target.policy, [target]);
    const server = createHestiaMcpServer({
      registry,
      transportFactory: (cfg) =>
        new SshHestiaTransport(cfg as SshTargetConfig, async (_file, argv) => {
          const cmd = argv[argv.length - 1] ?? '';
          if (cmd.includes('hestia.conf') || cmd.includes('v-list-sys-info')) {
            return { exitCode: 0, stdout: defaultOsAndVersionStdout(), stderr: '' };
          }
          return {
            exitCode: 0,
            stdout: JSON.stringify({ status: 'ok' }),
            stderr: '',
          };
        }),
      serverVersion: '1.1.2',
    });
    const client = new Client({ name: 'lifecycle-test', version: '1.0.0' });
    const [cTx, sTx] = InMemoryTransport.createLinkedPair();
    await Promise.all([client.connect(cTx), server.connect(sTx)]);
    cleanups.push(async () => {
      await client.close();
      await server.close();
    });

    const listed = await client.listTools();
    const names = new Set(listed.tools.map((t) => t.name));
    for (const expected of [
      'hestia_list_firewall_ipsets',
      'hestia_list_sys_hestia_updates',
      'hestia_list_user_ssh_keys',
      'hestia_list_user_log',
      'hestia_list_database_hosts',
      'hestia_add_mail_account_forward',
      'hestia_enable_fastcgi_cache',
      'hestia_schedule_user_backup',
      'hestia_delete_user',
      'hestia_delete_user_backup',
      'hestia_add_firewall_rule',
      'hestia_restore_user_restic',
    ]) {
      expect(names.has(expected), `Expected ${expected} to be registered`).toBe(true);
    }

    const dryWrite = await client.callTool({
      name: 'hestia_enable_fastcgi_cache',
      arguments: { user: 'alice', domain: 'site.example', duration: '30m', dryRun: true },
    });
    expect(dryWrite.isError).not.toBe(true);
    expect((dryWrite.structuredContent as { command: string }).command).toBe('v-add-fastcgi-cache');

    const badDeleteMode = await client.callTool({
      name: 'hestia_delete_user_backup',
      arguments: { user: 'alice', mode: 'tar', snapshot: 'latest' },
    });
    expect(badDeleteMode.isError).toBe(true);
    expect((badDeleteMode.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'INVALID_ARGUMENTS',
    );
  });
});
