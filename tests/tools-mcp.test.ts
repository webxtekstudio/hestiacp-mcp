import { readFileSync } from 'node:fs';
import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import type {
  CallToolResult,
  ElicitRequestFormParams,
  ElicitResult,
} from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { getHestiaExitCode } from '../src/catalog/exit-codes.js';
import type { TargetConfig } from '../src/config/env.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import { parseToolsets } from '../src/config/toolsets.js';
import { createDefaultPlatformProfile, type PlatformProfile } from '../src/platform/profile.js';
import { TOOL_OUTPUT_SCHEMAS } from '../src/protocol/output-schemas.js';
import { REDACTED_MARKER } from '../src/security/redact.js';
import { createHestiaMcpServer } from '../src/server.js';
import { createHestiaExecutor } from '../src/tools/executor.js';
import { MCP_APP_URIS } from '../src/ui/mcp-apps.js';
import type {
  ExecutionRequest,
  ExecutionResult,
  HestiaTransport,
} from '../src/transport/types.js';

function loadFixture(name: string): string {
  return readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf8');
}

function createApiTarget(overrides: Partial<TargetConfig> = {}): TargetConfig {
  const basePolicy = {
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

  return {
    id: 'default',
    transport: 'api',
    apiUrl: 'https://panel.example.com:8083',
    accessKey: 'mock-access-key-12345',
    secretKey: 'mock-secret-key-67890',
    expectedVersion: '1.10.10',
    policy: basePolicy,
    ...overrides,
  } as TargetConfig;
}

interface MockTransportController {
  readonly requests: ExecutionRequest[];
  readonly factory: (target: TargetConfig) => HestiaTransport;
}

function createMockTransport(options: {
  detectedVersion?: string | null;
  handler?: (req: ExecutionRequest) => Partial<ExecutionResult>;
} = {}): MockTransportController {
  const requests: ExecutionRequest[] = [];
  const fixtureMap: Record<string, string> = {
    'v-list-sys-info': loadFixture('sys-info.json'),
    'v-list-sys-services': loadFixture('sys-services.json'),
    'v-list-users': loadFixture('users.json'),
    'v-list-web-domains': loadFixture('web-domains.json'),
    'v-list-dns-records': loadFixture('dns-records.json'),
  };

  const factory = (target: TargetConfig): HestiaTransport => ({
    kind: target.transport,
    targetId: target.id,
    async detectVersion(): Promise<string | null> {
      return options.detectedVersion === undefined ? '1.10.10' : options.detectedVersion;
    },
    async execute(request: ExecutionRequest): Promise<ExecutionResult> {
      requests.push(request);
      const custom = options.handler?.(request);
      const defaultStdout = fixtureMap[request.command.name] ?? '{"status":"ok"}';
      const exitCode = custom?.exitCode ?? 0;
      return {
        ok: custom?.ok ?? exitCode === 0,
        transport: target.transport,
        targetId: target.id,
        command: request.command.name,
        exitCode,
        exitCodeInfo: getHestiaExitCode(exitCode),
        stdout: custom?.stdout ?? defaultStdout,
        stderr: custom?.stderr ?? '',
        parsedJson: custom?.parsedJson,
        truncated: custom?.truncated ?? false,
        durationMs: custom?.durationMs ?? 5,
      };
    },
  });

  return { requests, factory };
}

describe('HestiaCP MCP server and tools', () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      if (fn) {
        await fn();
      }
    }
  });

  async function setupConnectedClient(options: {
    target?: TargetConfig | null;
    detectedVersion?: string | null;
    handler?: (req: ExecutionRequest) => Partial<ExecutionResult>;
    maxToolInputElements?: number;
    elicitationHandler?: (params: ElicitRequestFormParams) => ElicitResult;
  } = {}) {
    const target = options.target === undefined ? createApiTarget() : options.target;
    const registry = new TargetRegistry(createApiTarget().policy, target ? [target] : []);
    const mock = createMockTransport({
      detectedVersion: options.detectedVersion,
      handler: options.handler,
    });
    const server = createHestiaMcpServer({
      registry,
      transportFactory: mock.factory,
      serverVersion: '0.2.0-test',
      maxToolInputElements: options.maxToolInputElements,
    });

    const client = new Client(
      {
        name: 'hestiacp-mcp-test-client',
        version: '0.2.0',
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

    return { client, mock, registry };
  }

  it('lists all 106 default read-only tools with readOnlyHint annotations, outputSchemas, and MCP App _meta', async () => {
    const { client } = await setupConnectedClient();
    const result = await client.listTools();
    const names = result.tools.map((tool) => tool.name);

    expect(names).toHaveLength(106);
    expect(names).toEqual(
      expect.arrayContaining([
        'hestia_wp_cli_inspect',
        'hestia_host_hygiene_audit',
        'hestia_http_security_audit',
        'hestia_db_size_breakdown',
        'hestia_php_fpm_pool_config',
        'hestia_port_exposure_audit',
        'hestia_guided_hardening_plan',
        'hestia_upgrade_impact_plan',
        'hestia_list_firewall_ipsets',
        'hestia_list_sys_hestia_updates',
        'hestia_list_user_ssh_keys',
        'hestia_list_user_log',
        'hestia_list_database_hosts',
        'hestia_get_system_overview',
        'hestia_list_services',
        'hestia_get_sys_config',
        'hestia_list_sys_ips',
        'hestia_list_php_versions',
        'hestia_list_firewall_rules',
        'hestia_list_firewall_bans',
        'hestia_list_users',
        'hestia_get_user',
        'hestia_list_user_packages',
        'hestia_get_user_stats',
        'hestia_list_web_domains',
        'hestia_get_web_domain',
        'hestia_get_web_domain_ssl',
        'hestia_list_web_templates',
        'hestia_list_web_backend_templates',
        'hestia_list_web_proxy_templates',
        'hestia_list_dns_domains',
        'hestia_list_dns_records',
        'hestia_list_mail_domains',
        'hestia_list_mail_accounts',
        'hestia_get_mail_account',
        'hestia_get_mail_domain_ssl',
        'hestia_get_mail_domain_dkim_dns',
        'hestia_list_databases',
        'hestia_get_db_status',
        'hestia_list_cron_jobs',
        'hestia_list_backups',
        'hestia_list_restic_backups',
        'hestia_list_restic_files',
        'hestia_list_backup_exclusions',
        'hestia_tail_log',
        'hestia_exim_queue_status',
        'hestia_health_snapshot',
        'hestia_ssl_expiry_audit',
        'hestia_backup_freshness',
        'hestia_backup_archive_inspect',
        'hestia_search_logs',
        'hestia_cross_log_correlate',
        'hestia_security_posture',
        'hestia_crowdsec_status',
        'hestia_fail2ban_jails',
        'hestia_php_fpm_status',
        'hestia_web_attack_digest',
        'hestia_wordpress_audit',
        'hestia_docroot_exposure_scan',
        'hestia_web_template_audit',
        'hestia_deep_host_diagnostics',
        'hestia_threat_hunt_snapshot',
        'hestia_mail_deliverability_audit',
        'hestia_vhost_http_probe',
        'hestia_mariadb_health',
        'hestia_postgres_health',
        'hestia_fleet_health_matrix',
        'hestia_recent_audit_events',
        'hestia_host_scorecard',
        'hestia_ops_snapshot',
        'hestia_ops_diff',
        'hestia_host_systemd_inspect',
        'hestia_host_journal_read',
        'hestia_host_resources_inspect',
        'hestia_host_network_inspect',
        'hestia_host_schedule_and_apt_inspect',
        'hestia_host_tls_audit',
        'hestia_host_hardening_advisor',
        'hestia_host_access_inventory',
        'hestia_host_tuning_advisor',
        'hestia_backup_verify_status',
        'hestia_backup_retention_preview',
        'hestia_exim_limit_status',
        'hestia_search_commands',
        'hestia_describe_command',
        'hestia_run_read',
        'hestia_run_batch_read',
        'hestia_get_capabilities',
      ]),
    );

    for (const tool of result.tools) {
      expect(tool.annotations?.readOnlyHint).toBe(true);
      expect(tool.annotations?.destructiveHint).toBe(false);
    }

    for (const schemaToolName of Object.keys(TOOL_OUTPUT_SCHEMAS)) {
      if (schemaToolName === 'hestia_manage_toolsets') {
        continue;
      }
      const toolDef = result.tools.find((t) => t.name === schemaToolName);
      expect(toolDef, `Missing tool ${schemaToolName}`).toBeDefined();
      expect(toolDef?.outputSchema?.type, `Missing outputSchema on ${schemaToolName}`).toBe('object');
    }

    expect(result.tools.find((t) => t.name === 'hestia_host_scorecard')?._meta).toEqual({
      ui: { resourceUri: MCP_APP_URIS.scorecard },
    });
    expect(result.tools.find((t) => t.name === 'hestia_host_hardening_advisor')?._meta).toEqual({
      ui: { resourceUri: MCP_APP_URIS.hardeningAdvisor },
    });
    expect(result.tools.find((t) => t.name === 'hestia_fleet_health_matrix')?._meta).toEqual({
      ui: { resourceUri: MCP_APP_URIS.fleetMatrix },
    });
  });

  it('supports search, describe, and redacted capabilities meta-tools', async () => {
    const { client } = await setupConnectedClient();

    const searchRes = await client.callTool({
      name: 'hestia_search_commands',
      arguments: { query: 'dns', domain: 'dns', risk: 'read', limit: 10 },
    });
    expect(searchRes.isError).toBeFalsy();
    const searchStructured = searchRes.structuredContent as {
      ok: boolean;
      returned: number;
      commands: Array<{ name: string; risk: string }>;
    };
    expect(searchStructured.ok).toBe(true);
    expect(searchStructured.returned).toBeGreaterThan(0);
    expect(searchStructured.commands.some((cmd) => cmd.name === 'v-list-dns-records')).toBe(true);

    const describeValid = await client.callTool({
      name: 'hestia_describe_command',
      arguments: { command: 'v-list-web-domains' },
    });
    expect(describeValid.isError).toBeFalsy();
    expect((describeValid.structuredContent as { isExecutable: boolean }).isExecutable).toBe(true);

    const describeBlocked = await client.callTool({
      name: 'hestia_describe_command',
      arguments: { command: 'v-run-cli-cmd' },
    });
    expect(describeBlocked.isError).toBeFalsy();
    expect((describeBlocked.structuredContent as { isExecutable: boolean }).isExecutable).toBe(false);

    const describeMissing = await client.callTool({
      name: 'hestia_describe_command',
      arguments: { command: 'v-nonexistent-cmd' },
    });
    expect(describeMissing.isError).toBe(true);

    const capsRes = await client.callTool({
      name: 'hestia_get_capabilities',
      arguments: {},
    });
    const capsText = JSON.stringify(capsRes);
    expect(capsText).not.toContain('mock-access-key-12345');
    expect(capsText).not.toContain('mock-secret-key-67890');
    const capsData = capsRes.structuredContent as {
      catalog: { total: number; verifiedHestiaVersion: string };
      defaultPolicy: { allowWrite: boolean; allowDestructive: boolean; allowSystem: boolean };
    };
    expect(capsData.catalog.total).toBe(526);
    expect(capsData.catalog.verifiedHestiaVersion).toBe('1.10.10');
    expect(capsData.defaultPolicy.allowWrite).toBe(false);
    expect(capsData.defaultPolicy.allowDestructive).toBe(false);
    expect(capsData.defaultPolicy.allowSystem).toBe(false);
  });

  it('executes curated tools with auto-appended json and parses fixture responses', async () => {
    const { client, mock } = await setupConnectedClient();

    const sysRes = await client.callTool({
      name: 'hestia_get_system_overview',
      arguments: {},
    });
    expect(sysRes.isError).toBeFalsy();
    expect(mock.requests[0]?.command.name).toBe('v-list-sys-info');
    expect(mock.requests[0]?.args).toEqual(['json']);
    expect(
      (sysRes.structuredContent as { data: { sysinfo: { HOSTNAME: string } } }).data.sysinfo
        .HOSTNAME,
    ).toBe('panel.example.com');

    const dnsRes = await client.callTool({
      name: 'hestia_list_dns_records',
      arguments: { user: 'appuser', domain: 'example.com' },
    });
    expect(dnsRes.isError).toBeFalsy();
    expect(mock.requests[1]?.command.name).toBe('v-list-dns-records');
    expect(mock.requests[1]?.args).toEqual(['appuser', 'example.com', 'json']);
    expect(
      (dnsRes.structuredContent as { data: Record<string, { VALUE: string }> }).data['1']?.VALUE,
    ).toBe('192.0.2.10');

    const dbStatusRes = await client.callTool({
      name: 'hestia_get_db_status',
      arguments: {},
    });
    expect(dbStatusRes.isError).toBeFalsy();
    expect(mock.requests[2]?.command.name).toBe('v-list-sys-db-status');
    expect(mock.requests[2]?.args).toEqual([]);

    const mailAcctRes = await client.callTool({
      name: 'hestia_get_mail_account',
      arguments: { user: 'alice', domain: 'example.com', account: 'info' },
    });
    expect(mailAcctRes.isError).toBeFalsy();
    expect(mock.requests[3]?.command.name).toBe('v-list-mail-account');
    expect(mock.requests[3]?.args).toEqual(['alice', 'example.com', 'info', 'json']);
  });

  it('executes valid read commands through hestia_run_read and denies non-read/blocked/invalid commands', async () => {
    const { client, mock } = await setupConnectedClient();

    const okRead = await client.callTool({
      name: 'hestia_run_read',
      arguments: { command: 'v-list-web-domains', args: ['appuser'] },
    });
    expect(okRead.isError).toBeFalsy();
    expect(mock.requests).toHaveLength(1);
    expect(mock.requests[0]?.args).toEqual(['appuser', 'json']);

    const deniedCommands = [
      { command: 'v-add-user', expectedCode: 'RISK_NOT_ALLOWED' },
      { command: 'v-delete-user', expectedCode: 'RISK_NOT_ALLOWED' },
      { command: 'v-update-sys-hestia', expectedCode: 'RISK_NOT_ALLOWED' },
      { command: 'v-run-cli-cmd', expectedCode: 'BLOCKED_COMMAND' },
      { command: 'v-check-api-key', expectedCode: 'BLOCKED_COMMAND' },
      { command: 'v-does-not-exist', expectedCode: 'UNKNOWN_COMMAND' },
    ];

    for (const testCase of deniedCommands) {
      const res = await client.callTool({
        name: 'hestia_run_read',
        arguments: { command: testCase.command, args: ['appuser'] },
      });
      expect(res.isError).toBe(true);
      expect((res.structuredContent as { reasonCode: string }).reasonCode).toBe(
        testCase.expectedCode,
      );
    }

    const flagInjection = await client.callTool({
      name: 'hestia_list_web_domains',
      arguments: { user: '-rf' },
    });
    expect(flagInjection.isError).toBe(true);
    expect((flagInjection.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'INVALID_ARGUMENTS',
    );

    // Ensure no denied invocation reached the transport.
    expect(mock.requests).toHaveLength(1);
  });

  it('redacts target credentials, bearer tokens, and PEM keys from text and structuredContent', async () => {
    const { client } = await setupConnectedClient({
      handler: () => ({
        stdout: JSON.stringify({
          leakedKey: 'mock-secret-key-67890',
          leakedHeader: 'Authorization: Bearer super_secret_token_value',
          pem: '-----BEGIN PRIVATE KEY-----\nSECRET_BODY\n-----END PRIVATE KEY-----',
        }),
        stderr: 'debug access_key=mock-access-key-12345',
      }),
    });

    const res = await client.callTool({
      name: 'hestia_list_services',
      arguments: {},
    });
    const serialized = JSON.stringify(res);
    expect(serialized).not.toContain('mock-secret-key-67890');
    expect(serialized).not.toContain('mock-access-key-12345');
    expect(serialized).not.toContain('super_secret_token_value');
    expect(serialized).not.toContain('SECRET_BODY');
    expect(serialized).toContain(REDACTED_MARKER);
  });

  it('adds a version drift banner when detectedVersion differs from 1.10.10', async () => {
    const { client } = await setupConnectedClient({
      detectedVersion: '1.9.4',
    });

    const res = await client.callTool({
      name: 'hestia_list_users',
      arguments: {},
    });
    expect(res.isError).toBeFalsy();
    const structured = res.structuredContent as { versionDriftWarning?: string };
    expect(structured.versionDriftWarning).toContain('1.9.4');
    expect(structured.versionDriftWarning).toContain('1.10.10');

    const textBlock = res.content[0];
    expect(textBlock?.type).toBe('text');
    if (textBlock?.type === 'text') {
      expect(textBlock.text).toContain('[VERSION DRIFT WARNING]');
    }
  });

  it('fails closed for unconfigured targets and enforces maxToolInputElements', async () => {
    const { client } = await setupConnectedClient({ target: null });
    const missingTarget = await client.callTool({
      name: 'hestia_list_users',
      arguments: {},
    });
    expect(missingTarget.isError).toBe(true);
    expect((missingTarget.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'TARGET_NOT_CONFIGURED',
    );

    const bounded = await setupConnectedClient({ maxToolInputElements: 3 });
    const oversized = await bounded.client.callTool({
      name: 'hestia_run_read',
      arguments: {
        command: 'v-list-sys-info',
        args: ['a', 'b', 'c', 'd'],
      },
    });
    expect(oversized.isError).toBe(true);
  });

  it('enforces executor policy directly for write/destructive/system/unverified-version denials', async () => {
    const target = createApiTarget();
    const registry = new TargetRegistry(target.policy, [target]);
    const mock = createMockTransport({ detectedVersion: '1.9.4' });
    const executor = createHestiaExecutor({
      registry,
      transportFactory: mock.factory,
    });

    const writeDenied = (await executor.execute({
      commandName: 'v-add-user',
      rawArgs: ['appuser', 'SecretPass123!', 'user@example.com'],
    })) as CallToolResult;
    expect(writeDenied.isError).toBe(true);
    expect((writeDenied.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'RISK_NOT_ALLOWED',
    );
    expect(JSON.stringify(writeDenied)).not.toContain('SecretPass123!');

    const optInTarget = createApiTarget({
      policy: {
        ...target.policy,
        allowWrite: true,
        allowUnverifiedVersion: false,
      },
    });
    const optInRegistry = new TargetRegistry(optInTarget.policy, [optInTarget]);
    const optInExecutor = createHestiaExecutor({
      registry: optInRegistry,
      transportFactory: mock.factory,
    });
    const driftDenied = (await optInExecutor.execute({
      commandName: 'v-add-user',
      rawArgs: ['appuser', 'SecretPass123!', 'user@example.com'],
    })) as CallToolResult;
    expect(driftDenied.isError).toBe(true);
    expect((driftDenied.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'UNVERIFIED_VERSION',
    );
    expect(mock.requests).toHaveLength(0);

    await executor.close();
    await optInExecutor.close();
  });

  it('registers write tools when allowWrite=true, supports dryRun, redacts secrets, and blocks cross-risk calls', async () => {
    const base = createApiTarget();
    const target = createApiTarget({
      policy: {
        ...base.policy,
        allowWrite: true,
      },
    });
    const { client, mock } = await setupConnectedClient({ target });
    const listed = await client.listTools();
    const names = listed.tools.map((tool) => tool.name);

    expect(names).toContain('hestia_run_write');
    expect(names).toContain('hestia_add_web_domain');
    expect(names).toContain('hestia_add_mail_account');
    expect(names).toContain('hestia_change_web_domain_php');
    expect(names).toContain('hestia_change_web_domain_tpl');
    expect(names).toContain('hestia_change_mail_account_quota');
    expect(names).not.toContain('hestia_add_cron_job');
    expect(names).toContain('hestia_backup_user_restic');
    expect(names).toContain('hestia_rebuild_user');
    expect(names).toContain('hestia_change_dns_record');
    expect(names).toContain('hestia_add_mail_domain');
    expect(names).toContain('hestia_add_web_domain_alias');
    expect(names).toContain('hestia_fix_web_permissions');
    expect(names).toContain('hestia_restic_export_tar');
    expect(names).not.toContain('hestia_backup_retention_apply');
    expect(names).toContain('hestia_wp_block_xmlrpc');
    expect(names).toContain('hestia_quarantine_docroot_artifacts');
    expect(names).not.toContain('hestia_wp_rotate_salts');
    expect(names).not.toContain('hestia_host_hygiene_cleanup');
    expect(names).not.toContain('hestia_run_destructive');
    expect(names).not.toContain('hestia_delete_web_domain');
    expect(names).not.toContain('hestia_run_system');
    expect(names).not.toContain('hestia_update_firewall');
    expect(names).not.toContain('hestia_clean_garbage');
    expect(names).not.toContain('hestia_patch_nginx_txt_nocache');
    expect(names).not.toContain('hestia_github_mirror_sync');
    expect(names).not.toContain('hestia_exim_limit_apply');
    expect(names).not.toContain('hestia_host_service_control');
    expect(names).not.toContain('hestia_host_ids_ban_control');
    expect(names).not.toContain('hestia_host_exim_queue_control');
    expect(names).not.toContain('hestia_host_maintenance_cleanup');
    expect(listed.tools).toHaveLength(160);

    const preview = await client.callTool({
      name: 'hestia_add_mail_account',
      arguments: {
        user: 'opsuser',
        domain: 'site.example.test',
        account: 'info',
        password: 'MailSecretPassword!99',
        dryRun: true,
      },
    });
    expect(preview.isError).not.toBe(true);
    expect(JSON.stringify(preview)).not.toContain('MailSecretPassword!99');
    expect((preview.structuredContent as { posixCommandPreview: string }).posixCommandPreview).toContain(
      '[REDACTED]',
    );
    expect(mock.requests).toHaveLength(0);

    const execRes = await client.callTool({
      name: 'hestia_run_write',
      arguments: {
        command: 'v-add-web-domain',
        args: ['opsuser', 'site.example.test'],
      },
    });
    expect(execRes.isError).not.toBe(true);
    expect(mock.requests).toHaveLength(1);
    expect(mock.requests[0]?.command.name).toBe('v-add-web-domain');

    const crossRisk = await client.callTool({
      name: 'hestia_run_write',
      arguments: {
        command: 'v-delete-web-domain',
        args: ['opsuser', 'site.example.test'],
      },
    });
    expect(crossRisk.isError).toBe(true);
    expect((crossRisk.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'RISK_NOT_ALLOWED',
    );

    const blocked = await client.callTool({
      name: 'hestia_run_write',
      arguments: {
        command: 'v-run-cli-cmd',
        args: ['id'],
      },
    });
    expect(blocked.isError).toBe(true);
    expect((blocked.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'BLOCKED_COMMAND',
    );
    expect(mock.requests).toHaveLength(1);
  });

  it('requires human elicitation approval for destructive/system tools when client supports elicitation', async () => {
    const base = createApiTarget();
    const target = createApiTarget({
      policy: {
        ...base.policy,
        allowWrite: true,
        allowDestructive: true,
        allowSystem: true,
      },
    });

    const prompts: string[] = [];
    let nextDecision: ElicitResult = { action: 'accept', content: { confirm: true } };

    const { client, mock } = await setupConnectedClient({
      target,
      elicitationHandler: (params) => {
        prompts.push(params.message);
        return nextDecision;
      },
    });

    const listed = await client.listTools();
    const fullNames = listed.tools.map((tool) => tool.name);
    expect(listed.tools).toHaveLength(229);
    expect(fullNames).toEqual(
      expect.arrayContaining([
        'hestia_port_exposure_audit',
        'hestia_guided_hardening_plan',
        'hestia_upgrade_impact_plan',
        'hestia_manage_web_php',
        'hestia_change_sys_php',
        'hestia_manage_webmail_client',
        'hestia_set_pma_sso',
        'hestia_update_sys_hestia_all',
        'hestia_wp_cli_inspect',
        'hestia_wp_block_xmlrpc',
        'hestia_wp_rotate_salts',
        'hestia_host_hygiene_audit',
        'hestia_quarantine_docroot_artifacts',
        'hestia_host_hygiene_cleanup',
        'hestia_add_firewall_ban',
        'hestia_update_firewall',
        'hestia_update_letsencrypt_ssl',
        'hestia_backup_user_restic',
        'hestia_rebuild_user',
        'hestia_change_dns_record',
        'hestia_add_mail_domain',
        'hestia_add_web_domain_alias',
        'hestia_fix_web_permissions',
        'hestia_restic_export_tar',
        'hestia_backup_retention_apply',
        'hestia_clean_garbage',
        'hestia_harden_heal',
        'hestia_harden_apply',
        'hestia_harden_unban',
        'hestia_harden_whitelist',
        'hestia_fail2ban_optimize',
        'hestia_fail2ban_unban',
        'hestia_logrotate_optimize',
        'hestia_restic_run_daily',
        'hestia_patch_nginx_txt_nocache',
        'hestia_github_mirror_sync',
        'hestia_exim_limit_apply',
        'hestia_host_service_control',
        'hestia_host_ids_ban_control',
        'hestia_host_exim_queue_control',
        'hestia_host_maintenance_cleanup',
      ]),
    );

    const approvedDelete = await client.callTool({
      name: 'hestia_delete_web_domain',
      arguments: {
        user: 'opsuser',
        domain: 'site.example.test',
      },
    });
    expect(approvedDelete.isError).not.toBe(true);
    expect(prompts).toHaveLength(1);
    expect(prompts[0]).toContain('DESTRUCTIVE');
    expect(prompts[0]).toContain('v-delete-web-domain');
    expect(mock.requests).toHaveLength(1);

    nextDecision = { action: 'decline' };
    const declinedService = await client.callTool({
      name: 'hestia_restart_service',
      arguments: {
        service: 'nginx',
      },
    });
    expect(declinedService.isError).toBe(true);
    expect((declinedService.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'ELICITATION_DECLINED',
    );
    expect(mock.requests).toHaveLength(1);

    nextDecision = { action: 'accept', content: { confirm: false } };
    const rejectedConfirmFalse = await client.callTool({
      name: 'hestia_run_system',
      arguments: {
        command: 'v-delete-firewall-ban',
        args: ['192.0.2.10', 'SSH'],
      },
    });
    expect(rejectedConfirmFalse.isError).toBe(true);
    expect((rejectedConfirmFalse.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'ELICITATION_DECLINED',
    );
    expect(mock.requests).toHaveLength(1);
  });

  it('denies non-elicitation clients by default and enforces single-use HMAC tokens when opted in', async () => {
    const base = createApiTarget();
    const strictTarget = createApiTarget({
      policy: {
        ...base.policy,
        allowDestructive: true,
        allowNonInteractiveConfirm: false,
      },
    });
    const strictSetup = await setupConnectedClient({ target: strictTarget });
    const noElicit = await strictSetup.client.callTool({
      name: 'hestia_delete_database',
      arguments: {
        user: 'opsuser',
        database: 'opsuser_app',
      },
    });
    expect(noElicit.isError).toBe(true);
    expect((noElicit.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'ELICITATION_REQUIRED',
    );
    expect(strictSetup.mock.requests).toHaveLength(0);

    const nonInteractiveTarget = createApiTarget({
      policy: {
        ...base.policy,
        allowDestructive: true,
        allowNonInteractiveConfirm: true,
      },
    });
    const fallbackSetup = await setupConnectedClient({ target: nonInteractiveTarget });

    const step1 = await fallbackSetup.client.callTool({
      name: 'hestia_delete_dns_record',
      arguments: {
        user: 'opsuser',
        domain: 'site.example.test',
        id: '42',
      },
    });
    expect(step1.isError).toBe(true);
    const step1Data = step1.structuredContent as {
      reasonCode: string;
      confirmationToken: string;
    };
    expect(step1Data.reasonCode).toBe('CONFIRMATION_REQUIRED');
    expect(step1Data.confirmationToken).toBeTruthy();
    expect(fallbackSetup.mock.requests).toHaveLength(0);

    // Tampered args with valid token must fail without consuming token or calling transport.
    const tampered = await fallbackSetup.client.callTool({
      name: 'hestia_delete_dns_record',
      arguments: {
        user: 'opsuser',
        domain: 'site.example.test',
        id: '99',
        confirm: true,
        confirmationToken: step1Data.confirmationToken,
      },
    });
    expect(tampered.isError).toBe(true);
    expect((tampered.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'INVALID_CONFIRMATION_TOKEN',
    );
    expect(fallbackSetup.mock.requests).toHaveLength(0);

    // Matching args + token succeed once.
    const step2 = await fallbackSetup.client.callTool({
      name: 'hestia_delete_dns_record',
      arguments: {
        user: 'opsuser',
        domain: 'site.example.test',
        id: '42',
        confirm: true,
        confirmationToken: step1Data.confirmationToken,
      },
    });
    expect(step2.isError).not.toBe(true);
    expect(fallbackSetup.mock.requests).toHaveLength(1);

    // Token replay must fail.
    const replay = await fallbackSetup.client.callTool({
      name: 'hestia_delete_dns_record',
      arguments: {
        user: 'opsuser',
        domain: 'site.example.test',
        id: '42',
        confirm: true,
        confirmationToken: step1Data.confirmationToken,
      },
    });
    expect(replay.isError).toBe(true);
    expect((replay.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'INVALID_CONFIRMATION_TOKEN',
    );
    expect(fallbackSetup.mock.requests).toHaveLength(1);
  });

  it('filters tool registration to 46 tools under HESTIACP_TOOLSETS=minimal even when allowWrite=true', async () => {
    const base = createApiTarget();
    const writeTarget = createApiTarget({
      policy: {
        ...base.policy,
        allowWrite: true,
        allowDestructive: true,
        allowSystem: true,
      },
    });
    const registry = new TargetRegistry(writeTarget.policy, [writeTarget], {
      enabledToolsets: parseToolsets('minimal'),
    });
    const mock = createMockTransport();
    const server = createHestiaMcpServer({
      registry,
      transportFactory: mock.factory,
      serverVersion: '0.7.0',
    });

    const client = new Client({ name: 'toolset-minimal-test', version: '0.7.0' });
    const [cTx, sTx] = InMemoryTransport.createLinkedPair();
    await server.connect(sTx);
    await client.connect(cTx);
    cleanups.push(async () => {
      await client.close();
      await server.close();
    });

    const listed = await client.listTools();
    const names = listed.tools.map((tool) => tool.name);
    expect(names).toHaveLength(46);
    expect(names).toContain('hestia_list_users');
    expect(names).toContain('hestia_get_guide');
    expect(names).toContain('hestia_search_commands');
    expect(names).toContain('hestia_describe_command');
    expect(names).toContain('hestia_run_read');
    expect(names).toContain('hestia_run_batch_read');
    expect(names).toContain('hestia_get_capabilities');
    expect(names).not.toContain('hestia_run_write');
    expect(names).not.toContain('hestia_add_web_domain');
    expect(names).not.toContain('hestia_deep_host_diagnostics');
    expect(names).not.toContain('hestia_tail_log');
    expect(names).not.toContain('hestia_host_systemd_inspect');
    expect(names).not.toContain('hestia_host_hardening_advisor');
    expect(names).not.toContain('hestia_host_access_inventory');
    expect(names).not.toContain('hestia_host_tuning_advisor');
    expect(names).not.toContain('hestia_docroot_exposure_scan');
    expect(names).not.toContain('hestia_backup_freshness');

    const minimalCaps = await client.callTool({ name: 'hestia_get_capabilities', arguments: {} });
    const minimalSurface = (
      minimalCaps.structuredContent as {
        surface: {
          totalTools: number;
          readOnlySurfaceOnly: boolean;
          diagnosticTools: number;
          serverOpsTools: number;
          hostReadTools: number;
          hostMutationTools: number;
          hostTools: number;
        };
      }
    ).surface;
    expect(minimalSurface.totalTools).toBe(46);
    expect(minimalSurface.readOnlySurfaceOnly).toBe(true);
    expect(minimalSurface.diagnosticTools).toBe(0);
    expect(minimalSurface.serverOpsTools).toBe(0);
    expect(minimalSurface.hostReadTools).toBe(0);
    expect(minimalSurface.hostMutationTools).toBe(0);
    expect(minimalSurface.hostTools).toBe(0);
  });

  it('matches hestia_get_capabilities surface.totalTools across minimal (46), dynamic (47), ops (94), default/basic (106), medium/allowWrite (160), pro (203), and ultra/full-optin (229)', async () => {
    const defaultSetup = await setupConnectedClient();
    const defaultListed = await defaultSetup.client.listTools();
    const defaultCaps = await defaultSetup.client.callTool({
      name: 'hestia_get_capabilities',
      arguments: {},
    });
    const defaultCapsData = defaultCaps.structuredContent as {
      targets: Array<{ id: string; platform: { probed: boolean; compatibility: string } }>;
      surface: {
        accessMode: string;
        accessModeExplicit: boolean;
        prompts: number;
        totalTools: number;
        curatedReadTools: number;
        readOnlySurfaceOnly: boolean;
        diagnosticTools: number;
        forensicsTools: number;
        serverOpsTools: number;
        hostReadTools: number;
        hostMutationTools: number;
        hostTools: number;
        toolkitReadTools: number;
        toolkitMutationTools: number;
        upgradeTools: number;
      };
      protocolFeatures: {
        dynamicToolsets: boolean;
        mcpApps: number;
        outputSchemas: number;
        logging: boolean;
        tasks: boolean;
        streamableHttp: boolean;
      };
    };
    const defaultSurface = defaultCapsData.surface;
    expect(defaultSurface.accessMode).toBe('basic');
    expect(defaultSurface.accessModeExplicit).toBe(false);
    expect(defaultSurface.prompts).toBe(14);
    expect(defaultSurface.totalTools).toBe(defaultListed.tools.length);
    expect(defaultSurface.totalTools).toBe(106);
    expect(defaultSurface.curatedReadTools).toBe(40);
    expect(defaultSurface.diagnosticTools).toBe(6);
    expect(defaultSurface.forensicsTools).toBe(11);
    expect(defaultSurface.serverOpsTools).toBe(17);
    expect(defaultSurface.hostReadTools).toBe(11);
    expect(defaultSurface.hostMutationTools).toBe(0);
    expect(defaultSurface.hostTools).toBe(11);
    expect(defaultSurface.toolkitReadTools).toBe(11);
    expect(defaultSurface.toolkitMutationTools).toBe(0);
    expect(defaultSurface.upgradeTools).toBe(3);
    expect(defaultSurface.readOnlySurfaceOnly).toBe(true);
    expect(defaultCapsData.protocolFeatures).toEqual({
      dynamicToolsets: false,
      mcpApps: 3,
      outputSchemas: 36,
      logging: true,
      tasks: true,
      streamableHttp: false,
    });
    expect(defaultCapsData.targets[0]?.platform.probed).toBe(false);
    expect(defaultCapsData.targets[0]?.platform.compatibility).toBe('unprobed');
    expect(defaultSetup.mock.requests).toHaveLength(0);

    const opsRegistry = new TargetRegistry(createApiTarget().policy, [createApiTarget()], {
      enabledToolsets: parseToolsets('ops'),
    });
    const opsMock = createMockTransport();
    const opsServer = createHestiaMcpServer({
      registry: opsRegistry,
      transportFactory: opsMock.factory,
      serverVersion: '1.2.1',
    });
    const opsClient = new Client({ name: 'toolset-ops-test', version: '1.2.1' });
    const [opsC, opsS] = InMemoryTransport.createLinkedPair();
    await opsServer.connect(opsS);
    await opsClient.connect(opsC);
    cleanups.push(async () => {
      await opsClient.close();
      await opsServer.close();
    });
    const opsListed = await opsClient.listTools();
    const opsCaps = await opsClient.callTool({ name: 'hestia_get_capabilities', arguments: {} });
    const opsSurface = (
      opsCaps.structuredContent as {
        surface: {
          totalTools: number;
          diagnosticTools: number;
          forensicsTools: number;
          serverOpsTools: number;
          hostReadTools: number;
          hostMutationTools: number;
          hostTools: number;
          upgradeTools: number;
          readOnlySurfaceOnly: boolean;
        };
      }
    ).surface;
    expect(opsListed.tools).toHaveLength(94);
    expect(opsSurface.totalTools).toBe(94);
    expect(opsSurface.diagnosticTools).toBe(6);
    expect(opsSurface.forensicsTools).toBe(11);
    expect(opsSurface.serverOpsTools).toBe(17);
    expect(opsSurface.hostReadTools).toBe(11);
    expect(opsSurface.hostMutationTools).toBe(0);
    expect(opsSurface.hostTools).toBe(11);
    expect(opsSurface.upgradeTools).toBe(3);
    expect(opsSurface.readOnlySurfaceOnly).toBe(true);

    const base = createApiTarget();
    const writeTarget = createApiTarget({
      policy: {
        ...base.policy,
        allowWrite: true,
      },
    });
    const writeSetup = await setupConnectedClient({ target: writeTarget });
    const writeListed = await writeSetup.client.listTools();
    const writeCaps = await writeSetup.client.callTool({
      name: 'hestia_get_capabilities',
      arguments: {},
    });
    const writeSurface = (
      writeCaps.structuredContent as {
        surface: {
          accessMode: string;
          totalTools: number;
          hostReadTools: number;
          hostMutationTools: number;
          hostTools: number;
          upgradeTools: number;
          readOnlySurfaceOnly: boolean;
        };
      }
    ).surface;
    expect(writeSurface.accessMode).toBe('medium');
    expect(writeSurface.totalTools).toBe(writeListed.tools.length);
    expect(writeSurface.totalTools).toBe(160);
    expect(writeSurface.hostReadTools).toBe(11);
    expect(writeSurface.hostMutationTools).toBe(1);
    expect(writeSurface.hostTools).toBe(12);
    expect(writeSurface.upgradeTools).toBe(3);
    expect(writeSurface.readOnlySurfaceOnly).toBe(false);

    const proTarget = createApiTarget({
      policy: {
        ...base.policy,
        allowWrite: true,
        allowSystem: true,
      },
    });
    const proSetup = await setupConnectedClient({ target: proTarget });
    const proListed = await proSetup.client.listTools();
    const proCaps = await proSetup.client.callTool({
      name: 'hestia_get_capabilities',
      arguments: {},
    });
    const proSurface = (
      proCaps.structuredContent as {
        surface: {
          accessMode: string;
          totalTools: number;
          hostReadTools: number;
          hostMutationTools: number;
          hostTools: number;
          upgradeTools: number;
          readOnlySurfaceOnly: boolean;
        };
      }
    ).surface;
    expect(proSurface.accessMode).toBe('pro');
    expect(proSurface.totalTools).toBe(proListed.tools.length);
    expect(proSurface.totalTools).toBe(203);
    expect(proSurface.hostReadTools).toBe(11);
    expect(proSurface.hostMutationTools).toBe(9);
    expect(proSurface.hostTools).toBe(20);
    expect(proSurface.upgradeTools).toBe(3);
    expect(proSurface.readOnlySurfaceOnly).toBe(false);

    const fullTarget = createApiTarget({
      policy: {
        ...base.policy,
        allowWrite: true,
        allowDestructive: true,
        allowSystem: true,
      },
    });
    const fullSetup = await setupConnectedClient({ target: fullTarget });
    const fullListed = await fullSetup.client.listTools();
    const fullCaps = await fullSetup.client.callTool({
      name: 'hestia_get_capabilities',
      arguments: {},
    });
    const fullSurface = (
      fullCaps.structuredContent as {
        surface: {
          accessMode: string;
          totalTools: number;
          hostReadTools: number;
          hostMutationTools: number;
          hostTools: number;
          upgradeTools: number;
          readOnlySurfaceOnly: boolean;
        };
      }
    ).surface;
    expect(fullSurface.accessMode).toBe('ultra');
    expect(fullSurface.totalTools).toBe(fullListed.tools.length);
    expect(fullSurface.totalTools).toBe(229);
    expect(fullSurface.hostReadTools).toBe(11);
    expect(fullSurface.hostMutationTools).toBe(11);
    expect(fullSurface.hostTools).toBe(22);
    expect(fullSurface.upgradeTools).toBe(3);
    expect(fullSurface.readOnlySurfaceOnly).toBe(false);

    // Dynamic starter mode (core + knowledge + hestia_manage_toolsets = 47) and live toggle
    // Also verify TargetRegistry.fromEnv({}) defaults read-only basic to dynamic (47 starter tools)
    const defaultBasicEnvRegistry = TargetRegistry.fromEnv({});
    expect(defaultBasicEnvRegistry.isDynamicToolsetsEnabled()).toBe(true);
    expect([...defaultBasicEnvRegistry.getEnabledToolsets()]).toEqual(['core', 'knowledge']);

    const explicitAllBasicEnvRegistry = TargetRegistry.fromEnv({ HESTIACP_TOOLSETS: 'all' });
    expect(explicitAllBasicEnvRegistry.isDynamicToolsetsEnabled()).toBe(false);
    expect(explicitAllBasicEnvRegistry.getEnabledToolsets().size).toBe(11);

    const dynamicRegistry = new TargetRegistry(base.policy, [base], {
      env: { HESTIACP_TOOLSETS: 'dynamic' },
    });
    const dynamicServer = createHestiaMcpServer({
      registry: dynamicRegistry,
      transportFactory: createMockTransport().factory,
      serverVersion: '1.0.0',
    });
    const dynamicClient = new Client({ name: 'toolset-dynamic-test', version: '1.0.0' });
    const [dynC, dynS] = InMemoryTransport.createLinkedPair();
    await dynamicServer.connect(dynS);
    await dynamicClient.connect(dynC);
    cleanups.push(async () => {
      await dynamicClient.close();
      await dynamicServer.close();
    });

    const dynListedInitial = await dynamicClient.listTools();
    expect(dynListedInitial.tools).toHaveLength(47);
    const manageToolsetsDef = dynListedInitial.tools.find((t) => t.name === 'hestia_manage_toolsets');
    expect(manageToolsetsDef).toBeDefined();
    expect(manageToolsetsDef?.outputSchema?.type).toBe('object');
    expect(dynListedInitial.tools.some((t) => t.name === 'hestia_backup_archive_inspect')).toBe(false);

    const dynCapsInitial = await dynamicClient.callTool({
      name: 'hestia_get_capabilities',
      arguments: {},
    });
    const dynCapsInitialData = dynCapsInitial.structuredContent as {
      surface: { totalTools: number; diagnosticTools: number; readOnlySurfaceOnly: boolean };
      protocolFeatures: { dynamicToolsets: boolean };
    };
    expect(dynCapsInitialData.surface.totalTools).toBe(47);
    expect(dynCapsInitialData.surface.diagnosticTools).toBe(0);
    expect(dynCapsInitialData.surface.readOnlySurfaceOnly).toBe(true);
    expect(dynCapsInitialData.protocolFeatures.dynamicToolsets).toBe(true);

    // Enable diagnostics live -> 47 + 6 = 53 tools
    const enableDiag = await dynamicClient.callTool({
      name: 'hestia_manage_toolsets',
      arguments: { action: 'enable', toolsets: ['diagnostics'] },
    });
    expect(enableDiag.isError).not.toBe(true);
    const dynListedAfter = await dynamicClient.listTools();
    expect(dynListedAfter.tools).toHaveLength(53);
    expect(dynListedAfter.tools.some((t) => t.name === 'hestia_backup_archive_inspect')).toBe(true);

    const dynCapsAfter = await dynamicClient.callTool({
      name: 'hestia_get_capabilities',
      arguments: {},
    });
    const dynCapsAfterData = dynCapsAfter.structuredContent as {
      surface: { totalTools: number; diagnosticTools: number; enabledToolsets: string[] };
    };
    expect(dynCapsAfterData.surface.totalTools).toBe(53);
    expect(dynCapsAfterData.surface.diagnosticTools).toBe(6);
    expect(dynCapsAfterData.surface.enabledToolsets).toContain('diagnostics');

    // Attempt to enable mutations on read-only dynamic server remains fail-closed
    const enableMut = await dynamicClient.callTool({
      name: 'hestia_manage_toolsets',
      arguments: { action: 'enable', toolsets: ['mutations'] },
    });
    expect(
      (enableMut.structuredContent as { mutationsBlockedByPolicy?: boolean }).mutationsBlockedByPolicy,
    ).toBe(true);
    expect((await dynamicClient.listTools()).tools).toHaveLength(53);

    // Logging and tasks handlers wired on createHestiaMcpServer
    await expect(dynamicClient.setLoggingLevel('info')).resolves.toBeDefined();
  });

  it('exposes cached PlatformProfile compatibility summary in hestia_get_capabilities without probing unprobed targets', async () => {
    const sshTarget: TargetConfig = {
      id: 'ssh-compat',
      transport: 'ssh',
      host: '203.0.113.50',
      port: 22,
      user: 'hestia-mcp',
      sshExecMode: 'sudo',
      strictHostKeyChecking: 'yes',
      binDir: '/usr/local/hestia/bin',
      expectedVersion: '1.10.10',
      policy: createApiTarget().policy,
    };
    let cachedProfile: PlatformProfile | undefined;
    let probeCalls = 0;

    const registry = new TargetRegistry(sshTarget.policy, [sshTarget]);
    const server = createHestiaMcpServer({
      registry,
      transportFactory: () => ({
        kind: 'ssh',
        targetId: sshTarget.id,
        async detectVersion() {
          return '1.10.10';
        },
        async execute(req) {
          return {
            ok: true,
            transport: 'ssh',
            targetId: sshTarget.id,
            command: req.command.name,
            exitCode: 0,
            exitCodeInfo: getHestiaExitCode(0),
            stdout: '{}',
            stderr: '',
            truncated: false,
            durationMs: 1,
          };
        },
        async getPlatformProfile() {
          probeCalls += 1;
          cachedProfile = createDefaultPlatformProfile();
          return cachedProfile;
        },
        getCachedPlatformProfile() {
          return cachedProfile;
        },
      }),
      serverVersion: '0.8.0',
    });

    const client = new Client({ name: 'caps-platform-test', version: '0.8.0' });
    const [cTx, sTx] = InMemoryTransport.createLinkedPair();
    await server.connect(sTx);
    await client.connect(cTx);
    cleanups.push(async () => {
      await client.close();
      await server.close();
    });

    const beforeRes = await client.callTool({ name: 'hestia_get_capabilities', arguments: {} });
    const beforeData = beforeRes.structuredContent as {
      targets: Array<{ id: string; platform: { probed: boolean; compatibility: string } }>;
    };
    expect(probeCalls).toBe(0);
    expect(beforeData.targets[0]?.platform.probed).toBe(false);
    expect(beforeData.targets[0]?.platform.compatibility).toBe('unprobed');

    // Triggering a command initializes the transport; simulate cached platform profile populated.
    await client.callTool({ name: 'hestia_list_users', arguments: { targetId: 'ssh-compat' } });
    cachedProfile = {
      ...createDefaultPlatformProfile(),
      os: {
        id: 'ubuntu',
        versionId: '26.04',
        codename: 'resolute',
        prettyName: 'Ubuntu 26.04 LTS',
        supported: true,
      },
      sudo: {
        flavour: 'sudo-rs',
        version: '0.2.8',
        supportsRegex: false,
      },
      coreutils: 'uutils',
    };

    const afterRes = await client.callTool({ name: 'hestia_get_capabilities', arguments: {} });
    const afterData = afterRes.structuredContent as {
      targets: Array<{
        id: string;
        platform: {
          probed: boolean;
          compatibility: string;
          os: { id: string; versionId: string };
          sudo: { flavour: string; supportsRegex: boolean };
          coreutils: string;
          notes: string[];
        };
      }>;
    };
    expect(probeCalls).toBe(0);
    expect(afterData.targets[0]?.platform.probed).toBe(true);
    expect(afterData.targets[0]?.platform.compatibility).toBe('supported');
    expect(afterData.targets[0]?.platform.os).toMatchObject({ id: 'ubuntu', versionId: '26.04' });
    expect(afterData.targets[0]?.platform.sudo).toMatchObject({ flavour: 'sudo-rs', supportsRegex: false });
    expect(afterData.targets[0]?.platform.coreutils).toBe('uutils');
    expect(afterData.targets[0]?.platform.notes.some((n) => n.includes('sudo-rs'))).toBe(true);
  });

  it('emits notifications/progress when progressToken is provided and no-ops cleanly without one', async () => {
    const { client } = await setupConnectedClient();
    const progressEvents: Array<{ progress: number; total?: number; message?: string }> = [];

    const withProgress = await client.callTool(
      {
        name: 'hestia_host_scorecard',
        arguments: {},
      },
      {
        onprogress: (p) => {
          progressEvents.push(p);
        },
      },
    );
    expect(withProgress.isError).not.toBe(true);
    expect(progressEvents.length).toBeGreaterThanOrEqual(2);
    for (const evt of progressEvents) {
      expect(evt.message).toBeDefined();
      expect(evt.message).not.toContain('mock-access-key');
      expect(evt.message).not.toContain('mock-secret-key');
    }

    const withoutProgress = await client.callTool({
      name: 'hestia_host_scorecard',
      arguments: {},
    });
    expect(withoutProgress.isError).not.toBe(true);
  });

  it('accepts full OpsSnapshot payloads exceeding 256 JSON elements in hestia_ops_diff', async () => {
    const { client, mock } = await setupConnectedClient();

    const services: Record<string, 'running' | 'stopped' | 'unknown'> = {};
    for (let i = 0; i < 30; i += 1) {
      services[`svc-${i}`] = 'running';
    }
    const listeningSockets = Array.from({ length: 50 }, (_, i) => ({
      proto: 'tcp',
      localAddress: '127.0.0.1',
      port: 8000 + i,
    }));
    const domains = Array.from({ length: 40 }, (_, i) => ({
      user: 'alice',
      domain: `site-${i}.example.com`,
      ssl: true,
      sslForce: true,
      backend: 'PHP-8.3',
      suspended: false,
    }));

    const beforeSnapshot = {
      schemaVersion: 1 as const,
      capturedAt: '2026-12-03T11:00:00.000Z',
      targetId: 'default',
      scope: 'ssh-full' as const,
      hestiaVersion: '1.10.10',
      services,
      listeningSockets,
      sshd: { permitrootlogin: 'no', passwordauthentication: 'no' },
      sysctl: { 'net.ipv4.tcp_syncookies': '1' },
      fail2banJails: { sshd: 2, hestia: 0 },
      crowdsecBouncers: [{ name: 'cs-firewall', type: 'crowdsec-firewall-bouncer', valid: true }],
      domains,
      apt: { pendingUpgrades: 0, securityUpgrades: 0 },
      rebootRequired: false,
    };

    const afterSnapshot = {
      ...beforeSnapshot,
      capturedAt: '2026-12-03T11:10:00.000Z',
      services: { ...services, 'svc-0': 'stopped' as const },
    };

    const diffRes = await client.callTool({
      name: 'hestia_ops_diff',
      arguments: {
        before: beforeSnapshot,
        after: afterSnapshot,
      },
    });
    expect(diffRes.isError).not.toBe(true);
    expect(mock.requests).toHaveLength(0);
    const structured = diffRes.structuredContent as {
      ok: boolean;
      summary: { criticalCount: number; regressionsCount: number; totalChanges: number };
    };
    expect(structured.ok).toBe(true);
    expect(structured.summary.criticalCount).toBeGreaterThanOrEqual(1);
    expect(structured.summary.regressionsCount).toBeGreaterThanOrEqual(1);
    expect(structured.summary.totalChanges).toBeGreaterThanOrEqual(1);
  });

  it('forces json format on secret-bearing v-list-* commands, scrubs SSL keys on hestia_run_read, gates cron under system, and does not cache null detectedVersion', async () => {
    const base = createApiTarget();
    const readSetup = await setupConnectedClient({
      handler: (req) => {
        if (req.command.name === 'v-list-web-domain-ssl') {
          return {
            stdout: JSON.stringify({
              'site.example.test': {
                CRT: '-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----',
                KEY: 'RAW_SSL_PRIVATE_KEY_999',
              },
            }),
          };
        }
        return { stdout: '{}' };
      },
    });

    const plainBypassSys = await readSetup.client.callTool({
      name: 'hestia_run_read',
      arguments: { command: 'v-list-sys-config', args: ['plain'], autoJson: false },
    });
    expect(plainBypassSys.isError).not.toBe(true);
    expect(readSetup.mock.requests[0]?.args).toEqual(['json']);

    const sslMetaRead = await readSetup.client.callTool({
      name: 'hestia_run_read',
      arguments: {
        command: 'v-list-web-domain-ssl',
        args: ['alice', 'site.example.test', 'shell'],
        autoJson: false,
      },
    });
    expect(sslMetaRead.isError).not.toBe(true);
    expect(readSetup.mock.requests[1]?.args).toEqual(['alice', 'site.example.test', 'json']);
    expect(JSON.stringify(sslMetaRead)).not.toContain('RAW_SSL_PRIVATE_KEY_999');

    const writeOnlyRegistry = new TargetRegistry(
      { ...base.policy, allowWrite: true },
      [createApiTarget({ policy: { ...base.policy, allowWrite: true } })],
    );
    const writeExecutor = createHestiaExecutor({
      registry: writeOnlyRegistry,
      transportFactory: readSetup.mock.factory,
    });
    const cronWriteDenied = (await writeExecutor.execute({
      commandName: 'v-add-cron-job',
      rawArgs: ['alice', '0', '2', '*', '*', '*', 'echo hi'],
      expectedRisk: 'write',
    })) as CallToolResult;
    expect(cronWriteDenied.isError).toBe(true);
    expect((cronWriteDenied.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'RISK_NOT_ALLOWED',
    );

    const systemTarget = createApiTarget({
      policy: { ...base.policy, allowWrite: true, allowSystem: true },
    });
    const systemSetup = await setupConnectedClient({ target: systemTarget });
    const sysNames = (await systemSetup.client.listTools()).tools.map((t) => t.name);
    expect(sysNames).toContain('hestia_add_cron_job');

    let detectCalls = 0;
    const flakyRegistry = new TargetRegistry(
      { ...base.policy, allowWrite: true, allowUnverifiedVersion: false },
      [
        createApiTarget({
          policy: { ...base.policy, allowWrite: true, allowUnverifiedVersion: false },
        }),
      ],
    );
    const flakyExecutor = createHestiaExecutor({
      registry: flakyRegistry,
      transportFactory: () => ({
        kind: 'api',
        targetId: 'default',
        async detectVersion() {
          detectCalls += 1;
          return detectCalls === 1 ? null : '1.10.10';
        },
        async execute(req) {
          return {
            ok: true,
            targetId: req.targetId,
            transport: 'api',
            command: req.command.name,
            exitCode: 0,
            exitCodeInfo: { code: 0, name: 'OK', description: 'OK', retryable: false },
            stdout: '{}',
            stderr: '',
            truncated: false,
            durationMs: 1,
          };
        },
      }),
    });

    const nullVersionDenied = (await flakyExecutor.execute({
      commandName: 'v-add-web-domain',
      rawArgs: ['alice', 'example.com'],
    })) as CallToolResult;
    expect(nullVersionDenied.isError).toBe(true);
    expect((nullVersionDenied.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'UNVERIFIED_VERSION',
    );

    const recoveredWrite = (await flakyExecutor.execute({
      commandName: 'v-add-web-domain',
      rawArgs: ['alice', 'example.com'],
    })) as CallToolResult;
    expect(recoveredWrite.isError).not.toBe(true);
    expect(detectCalls).toBe(2);
  });
});
