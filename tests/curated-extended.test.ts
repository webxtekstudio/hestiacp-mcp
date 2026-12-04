import { Client, type ElicitResult, InMemoryTransport } from '@modelcontextprotocol/client';
import { afterEach, describe, expect, it } from 'vitest';
import { getHestiaExitCode } from '../src/catalog/exit-codes.js';
import type { ApiTargetConfig } from '../src/config/env.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import { REDACTED_MARKER } from '../src/security/redact.js';
import type { TargetPolicy } from '../src/security/types.js';
import { createHestiaMcpServer } from '../src/server.js';
import type { ExecutionRequest, ExecutionResult, HestiaTransport } from '../src/transport/types.js';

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

function makeApiTarget(policyOverrides: Partial<TargetPolicy> = {}): ApiTargetConfig {
  return {
    id: 'default',
    transport: 'api',
    apiUrl: 'https://panel.example.com:8083',
    accessKey: 'acc-key-curated',
    secretKey: 'sec-key-curated',
    expectedVersion: '1.10.10',
    policy: makePolicy(policyOverrides),
  };
}

describe('curated-extended: new curated read, write, destructive, and system tools', () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      if (fn) await fn();
    }
  });

  async function setupClient(options: {
    readonly policy?: Partial<TargetPolicy>;
    readonly elicitationResult?: ElicitResult;
  } = {}) {
    const target = makeApiTarget(options.policy);
    const registry = new TargetRegistry(target.policy, [target]);
    const calls: ExecutionRequest[] = [];

    const transport: HestiaTransport = {
      kind: 'api',
      targetId: target.id,
      async detectVersion() {
        return '1.10.10';
      },
      async execute(req): Promise<ExecutionResult> {
        calls.push(req);
        return {
          ok: true,
          transport: 'api',
          targetId: target.id,
          command: req.command.name,
          exitCode: 0,
          exitCodeInfo: getHestiaExitCode(0),
          stdout: JSON.stringify({ status: 'ok', command: req.command.name }),
          stderr: '',
          truncated: false,
          durationMs: 2,
        };
      },
    };

    const server = createHestiaMcpServer({
      registry,
      transportFactory: () => transport,
      serverVersion: '1.0.2',
    });

    const client = new Client(
      { name: 'curated-ext-client', version: '1.0.2' },
      options.elicitationResult ? { capabilities: { elicitation: { form: {} } } } : {},
    );
    if (options.elicitationResult) {
      const decision = options.elicitationResult;
      client.setRequestHandler('elicitation/create', async () => decision);
    }

    const [cTx, sTx] = InMemoryTransport.createLinkedPair();
    await server.connect(sTx);
    await client.connect(cTx);
    cleanups.push(async () => {
      await client.close();
      await server.close();
    });

    return { client, calls };
  }

  it('executes new curated read tools and validates Restic snapshot/folder inputs', async () => {
    const { client, calls } = await setupClient();

    const proxyTpls = await client.callTool({ name: 'hestia_list_web_proxy_templates', arguments: {} });
    expect(proxyTpls.isError).not.toBe(true);
    expect(calls.at(-1)?.command.name).toBe('v-list-web-templates-proxy');

    const dkimDns = await client.callTool({
      name: 'hestia_get_mail_domain_dkim_dns',
      arguments: { user: 'alice', domain: 'example.com' },
    });
    expect(dkimDns.isError).not.toBe(true);
    expect(calls.at(-1)?.command.name).toBe('v-list-mail-domain-dkim-dns');
    expect(calls.at(-1)?.args).toEqual(['alice', 'example.com', 'json']);

    const resticFiles = await client.callTool({
      name: 'hestia_list_restic_files',
      arguments: { user: 'alice', snapshot: 'latest', folder: 'web/example.com' },
    });
    expect(resticFiles.isError).not.toBe(true);
    expect(calls.at(-1)?.command.name).toBe('v-list-user-files-restic');
    expect(calls.at(-1)?.args).toEqual(['alice', 'latest', 'web/example.com']);

    const badRestic = await client.callTool({
      name: 'hestia_list_restic_files',
      arguments: { user: 'alice', folder: '../etc/passwd' },
    });
    expect(badRestic.isError).toBe(true);
  });

  it('executes all 13 new curated write tools, redacts passwords, and remains gated when allowWrite=false', async () => {
    const readOnly = await setupClient({ policy: { allowWrite: false } });
    const roList = await readOnly.client.listTools();
    const roToolNames = new Set(roList.tools.map((t) => t.name));
    for (const gatedTool of [
      'hestia_add_user',
      'hestia_set_user_suspension',
      'hestia_change_user_package',
      'hestia_change_web_domain_proxy_tpl',
      'hestia_enable_web_domain_ssl_policy',
      'hestia_purge_nginx_cache',
      'hestia_add_web_domain_redirect',
      'hestia_add_mail_account_alias',
      'hestia_change_mail_account_password',
      'hestia_set_mail_account_suspension',
      'hestia_add_dns_domain',
      'hestia_change_database_password',
      'hestia_dump_database',
      'hestia_disable_web_domain_ssl_policy',
      'hestia_delete_web_domain_redirect',
      'hestia_delete_mail_account_alias',
      'hestia_delete_mail_account',
      'hestia_restore_user',
      'hestia_restart_service',
      'hestia_update_firewall',
    ]) {
      expect(roToolNames.has(gatedTool), `${gatedTool} must be hidden when policy flags are false`).toBe(false);
    }

    const { client, calls } = await setupClient({ policy: { allowWrite: true } });

    const addUserDry = await client.callTool({
      name: 'hestia_add_user',
      arguments: { user: 'newbob', password: 'TopSecretUserPass!1', email: 'bob@example.com', dryRun: true },
    });
    expect(addUserDry.isError).not.toBe(true);
    expect(JSON.stringify(addUserDry)).not.toContain('TopSecretUserPass!1');
    expect(JSON.stringify(addUserDry)).toContain(REDACTED_MARKER);
    expect(calls).toHaveLength(0);

    const addUserExec = await client.callTool({
      name: 'hestia_add_user',
      arguments: { user: 'newbob', password: 'TopSecretUserPass!2', email: 'bob@example.com', pkg: 'default' },
    });
    expect(addUserExec.isError).not.toBe(true);
    expect(JSON.stringify(addUserExec)).not.toContain('TopSecretUserPass!2');
    expect(calls.at(-1)?.command.name).toBe('v-add-user');
    expect(calls.at(-1)?.args).toEqual(['newbob', 'TopSecretUserPass!2', 'bob@example.com', 'default']);

    const suspendRes = await client.callTool({
      name: 'hestia_set_user_suspension',
      arguments: { user: 'newbob', action: 'suspend', restart: 'yes' },
    });
    expect(suspendRes.isError).not.toBe(true);
    expect(calls.at(-1)?.command.name).toBe('v-suspend-user');
    expect(calls.at(-1)?.args).toEqual(['newbob', 'yes']);

    const unsuspendRes = await client.callTool({
      name: 'hestia_set_user_suspension',
      arguments: { user: 'newbob', action: 'unsuspend' },
    });
    expect(unsuspendRes.isError).not.toBe(true);
    expect(calls.at(-1)?.command.name).toBe('v-unsuspend-user');
    expect(calls.at(-1)?.args).toEqual(['newbob']);

    const pkgRes = await client.callTool({
      name: 'hestia_change_user_package',
      arguments: { user: 'newbob', pkg: 'pro', force: 'no' },
    });
    expect(pkgRes.isError).not.toBe(true);
    expect(calls.at(-1)?.command.name).toBe('v-change-user-package');
    expect(calls.at(-1)?.args).toEqual(['newbob', 'pro', 'no']);

    const proxyTplRes = await client.callTool({
      name: 'hestia_change_web_domain_proxy_tpl',
      arguments: { user: 'newbob', domain: 'example.com', template: 'caching', extensions: 'jpg,png' },
    });
    expect(proxyTplRes.isError).not.toBe(true);
    expect(calls.at(-1)?.command.name).toBe('v-change-web-domain-proxy-tpl');
    expect(calls.at(-1)?.args).toEqual(['newbob', 'example.com', 'caching', 'jpg,png']);

    const sslForceRes = await client.callTool({
      name: 'hestia_enable_web_domain_ssl_policy',
      arguments: { user: 'newbob', domain: 'example.com', policy: 'force_https' },
    });
    expect(sslForceRes.isError).not.toBe(true);
    expect(calls.at(-1)?.command.name).toBe('v-add-web-domain-ssl-force');
    expect(calls.at(-1)?.args).toEqual(['newbob', 'example.com']);

    const sslHstsRes = await client.callTool({
      name: 'hestia_enable_web_domain_ssl_policy',
      arguments: { user: 'newbob', domain: 'example.com', policy: 'hsts' },
    });
    expect(sslHstsRes.isError).not.toBe(true);
    expect(calls.at(-1)?.command.name).toBe('v-add-web-domain-ssl-hsts');
    expect(calls.at(-1)?.args).toEqual(['newbob', 'example.com']);

    const purgeRes = await client.callTool({
      name: 'hestia_purge_nginx_cache',
      arguments: { user: 'newbob', domain: 'example.com' },
    });
    expect(purgeRes.isError).not.toBe(true);
    expect(calls.at(-1)?.command.name).toBe('v-purge-nginx-cache');
    expect(calls.at(-1)?.args).toEqual(['newbob', 'example.com']);

    const redirectRes = await client.callTool({
      name: 'hestia_add_web_domain_redirect',
      arguments: { user: 'newbob', domain: 'example.com', redirect: 'www.example.com', httpCode: '301' },
    });
    expect(redirectRes.isError).not.toBe(true);
    expect(calls.at(-1)?.command.name).toBe('v-add-web-domain-redirect');
    expect(calls.at(-1)?.args).toEqual(['newbob', 'example.com', 'www.example.com', '301']);

    const aliasRes = await client.callTool({
      name: 'hestia_add_mail_account_alias',
      arguments: { user: 'newbob', domain: 'example.com', account: 'info', alias: 'sales' },
    });
    expect(aliasRes.isError).not.toBe(true);
    expect(calls.at(-1)?.command.name).toBe('v-add-mail-account-alias');
    expect(calls.at(-1)?.args).toEqual(['newbob', 'example.com', 'info', 'sales']);

    const mailPassRes = await client.callTool({
      name: 'hestia_change_mail_account_password',
      arguments: { user: 'newbob', domain: 'example.com', account: 'info', password: "Mail'RotatePass!88" },
    });
    expect(mailPassRes.isError).not.toBe(true);
    expect(JSON.stringify(mailPassRes)).not.toContain("Mail'RotatePass!88");
    expect(calls.at(-1)?.command.name).toBe('v-change-mail-account-password');
    expect(calls.at(-1)?.args).toEqual(['newbob', 'example.com', 'info', "Mail'RotatePass!88"]);

    const mailSuspRes = await client.callTool({
      name: 'hestia_set_mail_account_suspension',
      arguments: { user: 'newbob', domain: 'example.com', account: 'info', action: 'suspend' },
    });
    expect(mailSuspRes.isError).not.toBe(true);
    expect(calls.at(-1)?.command.name).toBe('v-suspend-mail-account');
    expect(calls.at(-1)?.args).toEqual(['newbob', 'example.com', 'info']);

    const addDnsRes = await client.callTool({
      name: 'hestia_add_dns_domain',
      arguments: {
        user: 'newbob',
        domain: 'example.com',
        ip: '203.0.113.10',
        nameservers: ['ns1.example.com', 'ns2.example.com'],
        restart: 'yes',
      },
    });
    expect(addDnsRes.isError).not.toBe(true);
    expect(calls.at(-1)?.command.name).toBe('v-add-dns-domain');
    expect(calls.at(-1)?.args).toEqual([
      'newbob',
      'example.com',
      '203.0.113.10',
      'ns1.example.com',
      'ns2.example.com',
      '',
      '',
      '',
      '',
      '',
      '',
      'yes',
    ]);

    const dbPassRes = await client.callTool({
      name: 'hestia_change_database_password',
      arguments: { user: 'newbob', database: 'newbob_app', dbPass: 'DbSecretPass!77' },
    });
    expect(dbPassRes.isError).not.toBe(true);
    expect(JSON.stringify(dbPassRes)).not.toContain('DbSecretPass!77');
    expect(calls.at(-1)?.command.name).toBe('v-change-database-password');
    expect(calls.at(-1)?.args).toEqual(['newbob', 'newbob_app', 'DbSecretPass!77']);

    const dumpDbRes = await client.callTool({
      name: 'hestia_dump_database',
      arguments: { user: 'newbob', database: 'newbob_app', file: 'newbob_app.sql.zst', compression: 'zstd' },
    });
    expect(dumpDbRes.isError).not.toBe(true);
    expect(calls.at(-1)?.command.name).toBe('v-dump-database');
    expect(calls.at(-1)?.args).toEqual(['newbob', 'newbob_app', 'newbob_app.sql.zst', 'zstd']);
  });

  it('enforces confirmation on new destructive tools and validates hestia_restore_user guards', async () => {
    const { client, calls } = await setupClient({
      policy: { allowWrite: true, allowDestructive: true, allowSystem: true },
      elicitationResult: { action: 'accept', content: { confirm: true } },
    });

    const disableForce = await client.callTool({
      name: 'hestia_disable_web_domain_ssl_policy',
      arguments: { user: 'alice', domain: 'example.com', policy: 'force_https' },
    });
    expect(disableForce.isError).not.toBe(true);
    expect(calls.at(-1)?.command.name).toBe('v-delete-web-domain-ssl-force');
    expect(calls.at(-1)?.args).toEqual(['alice', 'example.com']);

    const disableHsts = await client.callTool({
      name: 'hestia_disable_web_domain_ssl_policy',
      arguments: { user: 'alice', domain: 'example.com', policy: 'hsts' },
    });
    expect(disableHsts.isError).not.toBe(true);
    expect(calls.at(-1)?.command.name).toBe('v-delete-web-domain-ssl-hsts');
    expect(calls.at(-1)?.args).toEqual(['alice', 'example.com']);

    const delRedirect = await client.callTool({
      name: 'hestia_delete_web_domain_redirect',
      arguments: { user: 'alice', domain: 'example.com' },
    });
    expect(delRedirect.isError).not.toBe(true);
    expect(calls.at(-1)?.command.name).toBe('v-delete-web-domain-redirect');
    expect(calls.at(-1)?.args).toEqual(['alice', 'example.com']);

    const delAlias = await client.callTool({
      name: 'hestia_delete_mail_account_alias',
      arguments: { user: 'alice', domain: 'example.com', account: 'info', alias: 'sales' },
    });
    expect(delAlias.isError).not.toBe(true);
    expect(calls.at(-1)?.command.name).toBe('v-delete-mail-account-alias');
    expect(calls.at(-1)?.args).toEqual(['alice', 'example.com', 'info', 'sales']);

    const delAccount = await client.callTool({
      name: 'hestia_delete_mail_account',
      arguments: { user: 'alice', domain: 'example.com', account: 'info' },
    });
    expect(delAccount.isError).not.toBe(true);
    expect(calls.at(-1)?.command.name).toBe('v-delete-mail-account');
    expect(calls.at(-1)?.args).toEqual(['alice', 'example.com', 'info']);

    // hestia_restore_user rejects path traversal and notify on scheduled mode
    const badBackup = await client.callTool({
      name: 'hestia_restore_user',
      arguments: { user: 'alice', backup: '../evil.tar' },
    });
    expect(badBackup.isError).toBe(true);

    const badNotify = await client.callTool({
      name: 'hestia_restore_user',
      arguments: { user: 'alice', backup: 'alice.2026-12-03_01-00-00.tar', mode: 'scheduled', notify: 'yes' },
    });
    expect(badNotify.isError).toBe(true);

    const schedRestore = await client.callTool({
      name: 'hestia_restore_user',
      arguments: { user: 'alice', backup: 'alice.2026-12-03_01-00-00.tar', web: 'yes', db: 'yes', udir: 'Documents,tmp' },
    });
    expect(schedRestore.isError).not.toBe(true);
    expect(calls.at(-1)?.command.name).toBe('v-schedule-user-restore');
    expect(calls.at(-1)?.args).toEqual(['alice', 'alice.2026-12-03_01-00-00.tar', 'yes', '', '', 'yes', '', 'Documents,tmp']);

    const immRestore = await client.callTool({
      name: 'hestia_restore_user',
      arguments: {
        user: 'alice',
        backup: 'alice.2026-12-03_01-00-00.tar',
        mode: 'immediate',
        udir: 'no',
        notify: 'yes',
      },
    });
    expect(immRestore.isError).not.toBe(true);
    expect(calls.at(-1)?.command.name).toBe('v-restore-user');
    expect(calls.at(-1)?.args).toEqual(['alice', 'alice.2026-12-03_01-00-00.tar', '', '', '', '', '', 'no', 'yes']);

    // Declined elicitation blocks execution
    const declinedSetup = await setupClient({
      policy: { allowDestructive: true, allowSystem: true },
      elicitationResult: { action: 'decline' },
    });
    const declinedRes = await declinedSetup.client.callTool({
      name: 'hestia_delete_mail_account',
      arguments: { user: 'alice', domain: 'example.com', account: 'info' },
    });
    expect(declinedRes.isError).toBe(true);
    expect(declinedSetup.calls).toHaveLength(0);
  });

  it('rejects flag injection and V-01/V-02/V-06/V-08 security bypasses on curated and meta tools', async () => {
    const { client, calls } = await setupClient({
      policy: { allowWrite: true, allowDestructive: true, allowSystem: true },
      elicitationResult: { action: 'accept', content: { confirm: true } },
    });

    const rejectedCases: Array<{ readonly name: string; readonly arguments: Record<string, unknown> }> = [
      // Flag injection across curated arguments
      { name: 'hestia_change_user_package', arguments: { user: '-rf', pkg: 'default' } },
      { name: 'hestia_change_user_package', arguments: { user: 'alice', pkg: '--help' } },
      { name: 'hestia_change_web_domain_proxy_tpl', arguments: { user: 'alice', domain: '--evil.com', template: 'caching' } },
      { name: 'hestia_change_web_domain_proxy_tpl', arguments: { user: 'alice', domain: 'example.com', template: '-tpl' } },
      // V-01: arbitrary overwrite paths & unsafe compression
      { name: 'hestia_dump_database', arguments: { user: 'alice', database: 'alice_db', file: '/etc/cron.d/pwn' } },
      { name: 'hestia_dump_database', arguments: { user: 'alice', database: 'alice_db', file: '../escape.sql' } },
      { name: 'hestia_dump_database', arguments: { user: 'alice', database: 'alice_db', file: '.hidden.sql' } },
      { name: 'hestia_dump_database', arguments: { user: 'alice', database: 'alice_db', file: '-flag.sql' } },
      { name: 'hestia_dump_database', arguments: { user: 'alice', database: 'alice_db', file: 'dump.sql', compression: 'gzip; id' } },
      { name: 'hestia_dump_database', arguments: { user: 'alice', database: 'alice_db', file: 'dump.sql', compression: 'lz4' } },
      // V-02: Nginx/Apache directive injection via redirect & extensions
      {
        name: 'hestia_add_web_domain_redirect',
        arguments: { user: 'alice', domain: 'example.com', redirect: 'example.com; } location /x { alias /etc/; } #', httpCode: '301' },
      },
      {
        name: 'hestia_add_web_domain_redirect',
        arguments: { user: 'alice', domain: 'example.com', redirect: 'https://example.com/`id`', httpCode: '301' },
      },
      {
        name: 'hestia_add_web_domain_redirect',
        arguments: { user: 'alice', domain: 'example.com', redirect: 'https://example.com/a b', httpCode: '301' },
      },
      {
        name: 'hestia_change_web_domain_proxy_tpl',
        arguments: { user: 'alice', domain: 'example.com', template: 'caching', extensions: 'jpg) { return 200 ok; } location ~ (a' },
      },
      {
        name: 'hestia_change_web_domain_proxy_tpl',
        arguments: { user: 'alice', domain: 'example.com', template: 'caching', extensions: 'jpg, png' },
      },
      // V-06: ALIAS, ACCOUNT, TEMPLATE, pkg strictness
      {
        name: 'hestia_add_mail_account_alias',
        arguments: { user: 'alice', domain: 'example.com', account: 'info', alias: 'sales:root@localhost' },
      },
      {
        name: 'hestia_add_mail_account_alias',
        arguments: { user: 'alice', domain: 'example.com', account: 'info', alias: 'a,b' },
      },
      {
        name: 'hestia_add_mail_account_alias',
        arguments: { user: 'alice', domain: 'example.com', account: 'info', alias: '*' },
      },
      {
        name: 'hestia_add_mail_account_alias',
        arguments: { user: 'alice', domain: 'example.com', account: 'info', alias: '/etc/passwd' },
      },
      {
        name: 'hestia_delete_mail_account_alias',
        arguments: { user: 'alice', domain: 'example.com', account: '.info', alias: 'sales' },
      },
      {
        name: 'hestia_change_user_package',
        arguments: { user: 'alice', pkg: '/etc/passwd' },
      },
      {
        name: 'hestia_change_web_domain_tpl',
        arguments: { user: 'alice', domain: 'example.com', template: 'foo/bar' },
      },
      // V-08: archive traversal & udir abuse
      {
        name: 'hestia_restore_user',
        arguments: { user: 'alice', backup: '---.tar' },
      },
      {
        name: 'hestia_restore_user',
        arguments: { user: 'alice', backup: '..evil.tar' },
      },
      {
        name: 'hestia_restore_user',
        arguments: { user: 'alice', backup: '.hidden.tar' },
      },
      {
        name: 'hestia_restore_user',
        arguments: { user: 'alice', backup: 'alice.2026-12-03_01-00-00.tar', udir: '/etc; id' },
      },
      {
        name: 'hestia_restore_user',
        arguments: { user: 'alice', backup: 'alice.2026-12-03_01-00-00.tar', udir: '../etc' },
      },
      {
        name: 'hestia_restore_user',
        arguments: { user: 'alice', backup: 'alice.2026-12-03_01-00-00.tar', udir: '.ssh' },
      },
      // Meta-tool enforcement parity
      {
        name: 'hestia_run_write',
        arguments: { command: 'v-dump-database', args: ['alice', 'alice_db', '/etc/cron.d/pwn', 'gzip'] },
      },
      {
        name: 'hestia_run_system',
        arguments: { command: 'v-restore-user', args: ['alice', '.hidden.tar'] },
      },
      {
        name: 'hestia_run_system',
        arguments: { command: 'v-schedule-user-restore', args: ['alice', 'alice.2026-12-03_01-00-00.tar', 'yes', 'no', 'no', 'yes', 'no', '/etc/shadow'] },
      },
    ];

    for (const tc of rejectedCases) {
      const res = await client.callTool({ name: tc.name, arguments: tc.arguments });
      expect(res.isError, `Expected ${tc.name} with ${JSON.stringify(tc.arguments)} to fail`).toBe(true);
    }
    expect(calls).toHaveLength(0);
  });
});
