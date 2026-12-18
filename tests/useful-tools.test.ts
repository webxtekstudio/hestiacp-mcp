import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import {
  McpServer,
  type ElicitRequestFormParams,
  type ElicitResult,
} from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import type { ApiTargetConfig, SshTargetConfig } from '../src/config/env.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import { createHestiaMcpServer } from '../src/server.js';
import { createHestiaExecutor } from '../src/tools/executor.js';
import {
  countToolkitMutationTools,
  registerUsefulMutationTools,
} from '../src/tools/useful-tools/index.js';
import type { SshCommandRunner } from '../src/transport/ssh-transport.js';
import { SshHestiaTransport } from '../src/transport/ssh-transport.js';
import type { ExecutionRequest, HestiaTransport } from '../src/transport/types.js';
import { getHestiaExitCode } from '../src/catalog/exit-codes.js';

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
    policy: {
      allowWrite: false,
      allowDestructive: false,
      allowSystem: false,
      allowNonInteractiveConfirm: false,
      allowUnverifiedVersion: false,
      allowInsecureHttp: false,
      timeoutMs: 30_000,
      longRunningTimeoutMs: 300_000,
      maxOutputBytes: 1_048_576,
    },
  };
}

function makeApiTarget(): ApiTargetConfig {
  return {
    id: 'default',
    transport: 'api',
    apiUrl: 'https://panel.example.test:8083',
    accessKey: 'k',
    secretKey: 's',
    expectedVersion: '1.10.10',
    policy: makeSshTarget().policy,
  };
}

describe('hestiacp-toolkit integration & upgrade assistant', () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      if (fn) await fn();
    }
  });

  async function setupSsh(options: {
    readonly binaries: readonly string[];
    readonly version?: string;
    readonly holdState?: string;
    readonly customHandler?: (cmd: string) => { exitCode: number; stdout: string; stderr: string };
  }) {
    const executed: string[] = [];
    const runner: SshCommandRunner = async (_file, argv) => {
      const cmd = argv[argv.length - 1] ?? '';
      executed.push(cmd);

      if (cmd.includes('hestia.conf')) {
        return { exitCode: 0, stdout: `VERSION='${options.version ?? '1.10.10'}'\n`, stderr: '' };
      }
      if (cmd === 'ls -1 /usr/local/hestia/bin') {
        return { exitCode: 0, stdout: `${options.binaries.join('\n')}\n`, stderr: '' };
      }
      if (cmd.includes('hestia-tools-version-hold.state')) {
        return { exitCode: 0, stdout: options.holdState ?? '', stderr: '' };
      }
      if (cmd === 'apt-mark showhold') {
        return { exitCode: 0, stdout: '', stderr: '' };
      }
      if (options.customHandler) {
        return options.customHandler(cmd);
      }
      return { exitCode: 0, stdout: 'OK', stderr: '' };
    };

    const target = makeSshTarget();
    const registry = new TargetRegistry(target.policy, [target]);
    const server = createHestiaMcpServer({
      registry,
      transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
    });
    const client = new Client({ name: 'useful-tools-test', version: '0.3.0' });
    const [cTx, sTx] = InMemoryTransport.createLinkedPair();
    await server.connect(sTx);
    await client.connect(cTx);
    cleanups.push(async () => {
      await client.close();
      await server.close();
    });

    return { client, executed };
  }

  it('detects installed toolkit scripts, executes read-only wrappers, and rejects missing scripts gracefully', async () => {
    const { client, executed } = await setupSsh({
      binaries: [
        'v-list-users',
        'v-verify-backups',
        'v-security-audit',
        'v-mail-forward-policy',
        'v-harden-server',
      ],
      customHandler: (cmd) => {
        if (cmd.includes('v-security-audit')) {
          return { exitCode: 0, stdout: '{"grade":"A","score":96}', stderr: '' };
        }
        return { exitCode: 0, stdout: 'status=OK\n', stderr: '' };
      },
    });

    const status = await client.callTool({
      name: 'hestia_useful_tools_status',
      arguments: {},
    });
    expect(status.isError).not.toBe(true);
    const statusJson = status.structuredContent as {
      detectionMode: string;
      installedScripts: string[];
    };
    expect(statusJson.detectionMode).toBe('ssh-full');
    expect(statusJson.installedScripts).toEqual([
      'v-harden-server',
      'v-mail-forward-policy',
      'v-security-audit',
      'v-verify-backups',
    ]);

    const audit = await client.callTool({
      name: 'hestia_security_audit',
      arguments: { layer: 'system' },
    });
    expect(audit.isError).not.toBe(true);
    expect((audit.structuredContent as { data: { grade: string } }).data.grade).toBe('A');
    expect(
      executed.some((c) => c === "sudo -n /usr/local/hestia/bin/v-security-audit '--system' '--json'"),
    ).toBe(true);

    const mfpCheck = await client.callTool({
      name: 'hestia_mail_forward_audit',
      arguments: { mode: 'check', user: 'opsuser', email: 'external@example.net' },
    });
    expect(mfpCheck.isError).not.toBe(true);
    expect(
      executed.some(
        (c) =>
          c ===
          "sudo -n /usr/local/hestia/bin/v-mail-forward-policy '--check' 'opsuser' 'external@example.net'",
      ),
    ).toBe(true);

    const auditFrontend = await client.callTool({
      name: 'hestia_security_audit',
      arguments: { layer: 'frontend', domain: 'example.com', quiet: true, verbose: true },
    });
    expect(auditFrontend.isError).not.toBe(true);
    expect(
      executed.some(
        (c) =>
          c ===
            "sudo -n /usr/local/hestia/bin/v-security-audit '--frontend' 'https://example.com' '--json' '--quiet' '--verbose'" &&
          !c.includes('--pentest'),
      ),
    ).toBe(true);

    const auditFrontendMissing = await client.callTool({
      name: 'hestia_security_audit',
      arguments: { layer: 'frontend' },
    });
    expect(auditFrontendMissing.isError).toBe(true);
    expect((auditFrontendMissing.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'INVALID_ARGUMENTS',
    );

    const backupVerifyStatus = await client.callTool({
      name: 'hestia_backup_verify_status',
      arguments: {},
    });
    expect(backupVerifyStatus.isError).not.toBe(true);
    expect(backupVerifyStatus.structuredContent).toMatchObject({
      ok: true,
      available: true,
      status: 'OK',
    });

    const missingRestic = await client.callTool({
      name: 'hestia_restic_status',
      arguments: {},
    });
    expect(missingRestic.isError).toBe(true);
    expect((missingRestic.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'TOOLKIT_NOT_INSTALLED',
    );
  });

  it('degrades gracefully in REST API mode', async () => {
    const apiTarget = makeApiTarget();
    const registry = new TargetRegistry(apiTarget.policy, [apiTarget]);
    const apiMockFactory = (): HestiaTransport => ({
      kind: 'api',
      targetId: 'default',
      async detectVersion() {
        return '1.10.10';
      },
      async execute(req: ExecutionRequest) {
        return {
          ok: true,
          transport: 'api',
          targetId: req.targetId,
          command: req.command.name,
          exitCode: 0,
          exitCodeInfo: getHestiaExitCode(0),
          stdout: '{}',
          stderr: '',
          truncated: false,
          durationMs: 1,
        };
      },
    });
    const server = createHestiaMcpServer({ registry, transportFactory: apiMockFactory });
    const client = new Client({ name: 'api-degrade', version: '0.3.0' });
    const [cTx, sTx] = InMemoryTransport.createLinkedPair();
    await server.connect(sTx);
    await client.connect(cTx);
    cleanups.push(async () => {
      await client.close();
      await server.close();
    });

    const status = await client.callTool({ name: 'hestia_useful_tools_status', arguments: {} });
    expect(status.isError).not.toBe(true);
    expect((status.structuredContent as { detectionMode: string }).detectionMode).toBe(
      'api-limited',
    );

    const verifyPost = await client.callTool({ name: 'hestia_upgrade_verify_post', arguments: {} });
    expect(verifyPost.isError).toBe(true);
    expect((verifyPost.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'SSH_TRANSPORT_REQUIRED',
    );
  });

  it('detects upgrade hold state, uncataloged binaries, and runs post-upgrade checks', async () => {
    const { client } = await setupSsh({
      binaries: [
        'v-list-users',
        'v-new-upstream-cmd',
        'v-custom.sh',
        'v-helper_1',
        'v-backup-user.original',
        'v-github-mirror.d',
        'v-harden-server',
        'v-verify-backups',
      ],
      version: '1.10.12',
      holdState:
        'held_version=1.10.12\nsupported_version=1.10.11\nheld_at=2026-12-18T00:00:00Z\n',
    });

    const upgradeCheck = await client.callTool({ name: 'hestia_upgrade_check', arguments: {} });
    expect(upgradeCheck.isError).not.toBe(true);
    const checkData = upgradeCheck.structuredContent as {
      versionMatch: boolean;
      toolkitHoldState: { held: boolean; heldVersion: string };
      catalogDiff: { addedRemoteCommands: string[] };
      recommendedOperatorActions: string[];
    };
    expect(checkData.versionMatch).toBe(false);
    expect(checkData.toolkitHoldState.held).toBe(true);
    expect(checkData.toolkitHoldState.heldVersion).toBe('1.10.12');
    expect(checkData.catalogDiff.addedRemoteCommands).toEqual([
      'v-new-upstream-cmd',
      'v-custom.sh',
      'v-helper_1',
    ]);
    expect(checkData.recommendedOperatorActions.length).toBeGreaterThan(0);

    const verifyPost = await client.callTool({
      name: 'hestia_upgrade_verify_post',
      arguments: { includeBackups: true },
    });
    expect(verifyPost.isError).not.toBe(true);
    const postData = verifyPost.structuredContent as {
      ok: boolean;
      checks: Array<{ checkId: string; ok: boolean }>;
      hardenStatus: { ok: boolean };
      backupVerify: { ok: boolean };
    };
    expect(postData.ok).toBe(true);
    expect(postData.checks).toHaveLength(5);
    expect(postData.hardenStatus.ok).toBe(true);
    expect(postData.backupVerify.ok).toBe(true);
  });

  it('registers toolkit mutation wrappers fail-closed and enforces write/system gates, validation, dryRun, and confirmation', async () => {
    const baseTarget = makeSshTarget();
    expect(
      countToolkitMutationTools({
        allowWrite: false,
        allowDestructive: false,
        allowSystem: false,
        allowNonInteractiveConfirm: false,
      }),
    ).toBe(0);
    expect(
      countToolkitMutationTools({
        allowWrite: true,
        allowDestructive: false,
        allowSystem: true,
        allowNonInteractiveConfirm: false,
      }),
    ).toBe(15);
    expect(
      countToolkitMutationTools({
        allowWrite: true,
        allowDestructive: true,
        allowSystem: true,
        allowNonInteractiveConfirm: false,
      }),
    ).toBe(16);

    async function setupMutationSurface(options: {
      readonly allowWrite?: boolean;
      readonly allowDestructive?: boolean;
      readonly allowSystem?: boolean;
      readonly allowNonInteractiveConfirm?: boolean;
      readonly binaries?: readonly string[];
      readonly elicitationHandler?: (params: ElicitRequestFormParams) => ElicitResult;
    }) {
      const executed: string[] = [];
      const runner: SshCommandRunner = async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        executed.push(cmd);
        if (cmd.includes('hestia.conf')) {
          return { exitCode: 0, stdout: "VERSION='1.10.10'\n", stderr: '' };
        }
        if (cmd === 'ls -1 /usr/local/hestia/bin') {
          return {
            exitCode: 0,
            stdout: `${(
              options.binaries ?? [
                'v-fix-web-permissions',
                'v-clean-garbage',
                'v-harden-server',
                'v-restic-manager',
                'v-optimize-fail2ban',
                'v-optimize-logrotate',
                'v-patch-nginx-txt-nocache',
                'v-github-mirror',
              ]
            ).join('\n')}\n`,
            stderr: '',
          };
        }
        return { exitCode: 0, stdout: 'OK', stderr: '' };
      };

      const target: SshTargetConfig = {
        ...baseTarget,
        policy: {
          ...baseTarget.policy,
          allowWrite: options.allowWrite ?? false,
          allowDestructive: options.allowDestructive ?? false,
          allowSystem: options.allowSystem ?? false,
          allowNonInteractiveConfirm: options.allowNonInteractiveConfirm ?? false,
        },
      };
      const registry = new TargetRegistry(target.policy, [target]);
      const executor = createHestiaExecutor({
        registry,
        transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
      });
      const server = new McpServer(
        { name: 'useful-mutation-test', version: '0.5.0' },
        { capabilities: { tools: { listChanged: false } } },
      );
      registerUsefulMutationTools(server, registry, executor);

      const client = new Client(
        { name: 'useful-mutation-client', version: '0.5.0' },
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

      return { client, executor, executed };
    }

    const defaultSurface = await setupMutationSurface({});
    const defaultListed = await defaultSurface.client.listTools();
    expect(defaultListed.tools).toHaveLength(0);
    const directDenied = await defaultSurface.executor.executeToolkitMutation({
      scriptName: 'v-fix-web-permissions',
      args: ['opsuser', '--dry'],
      risk: 'write',
    });
    expect(directDenied).toMatchObject({
      isError: true,
      structuredContent: { reasonCode: 'RISK_NOT_ALLOWED' },
    });

    const writeSurface = await setupMutationSurface({
      allowWrite: true,
      binaries: ['v-fix-web-permissions', 'v-restic-manager', 'v-prune-backups'],
    });
    const writeListed = await writeSurface.client.listTools();
    expect(writeListed.tools.map((t) => t.name).sort()).toEqual([
      'hestia_fix_web_permissions',
      'hestia_restic_export_tar',
    ]);

    const badSnapshot = await writeSurface.client.callTool({
      name: 'hestia_restic_export_tar',
      arguments: { user: 'opsuser', snapshot: '../evil' },
    });
    expect(badSnapshot.isError).toBe(true);
    expect((badSnapshot.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'INVALID_ARGUMENTS',
    );

    const resticExportDry = await writeSurface.client.callTool({
      name: 'hestia_restic_export_tar',
      arguments: { user: 'opsuser', snapshot: 'a1b2c3d4', noRegister: true, dryRun: true },
    });
    expect(resticExportDry.isError).not.toBe(true);
    expect(
      (resticExportDry.structuredContent as { posixCommandPreview: string }).posixCommandPreview,
    ).toBe(
      "sudo -n /usr/local/hestia/bin/v-restic-manager '--export-tar' 'opsuser' 'a1b2c3d4' '--no-register'",
    );

    const badUser = await writeSurface.client.callTool({
      name: 'hestia_fix_web_permissions',
      arguments: { user: '--all' },
    });
    expect(badUser.isError).toBe(true);
    expect((badUser.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'INVALID_ARGUMENTS',
    );

    const badDomain = await writeSurface.client.callTool({
      name: 'hestia_fix_web_permissions',
      arguments: { user: 'opsuser', domain: '../evil.com' },
    });
    expect(badDomain.isError).toBe(true);
    expect((badDomain.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'INVALID_ARGUMENTS',
    );

    const dryRunFix = await writeSurface.client.callTool({
      name: 'hestia_fix_web_permissions',
      arguments: { user: 'opsuser', domain: 'example.com', cms: 'wordpress', dryRun: true },
    });
    expect(dryRunFix.isError).not.toBe(true);
    expect((dryRunFix.structuredContent as { posixCommandPreview: string }).posixCommandPreview).toBe(
      "sudo -n /usr/local/hestia/bin/v-fix-web-permissions 'opsuser' 'example.com' '--dry' '--wordpress'",
    );
    expect(
      writeSurface.executed.some((c) => c.includes('v-fix-web-permissions')),
    ).toBe(false);

    const execFix = await writeSurface.client.callTool({
      name: 'hestia_fix_web_permissions',
      arguments: { user: 'opsuser', domain: 'example.com', mode: 'apply', cms: 'drupal' },
    });
    expect(execFix.isError).not.toBe(true);
    expect(
      writeSurface.executed.some(
        (c) =>
          c ===
          "sudo -n /usr/local/hestia/bin/v-fix-web-permissions 'opsuser' 'example.com' '--drupal'",
      ),
    ).toBe(true);

    const strictSystem = await setupMutationSurface({
      allowSystem: true,
      allowNonInteractiveConfirm: false,
    });
    expect((await strictSystem.client.listTools()).tools.map((t) => t.name).sort()).toEqual([
      'hestia_clean_garbage',
      'hestia_exim_limit_apply',
      'hestia_fail2ban_optimize',
      'hestia_fail2ban_unban',
      'hestia_github_mirror_sync',
      'hestia_harden_apply',
      'hestia_harden_heal',
      'hestia_harden_unban',
      'hestia_harden_whitelist',
      'hestia_logrotate_optimize',
      'hestia_patch_nginx_txt_nocache',
      'hestia_restic_run_daily',
    ]);
    const elicitRequired = await strictSystem.client.callTool({
      name: 'hestia_clean_garbage',
      arguments: {},
    });
    expect(elicitRequired.isError).toBe(true);
    expect((elicitRequired.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'ELICITATION_REQUIRED',
    );

    const tokenSystem = await setupMutationSurface({
      allowSystem: true,
      allowNonInteractiveConfirm: true,
    });
    const step1 = await tokenSystem.client.callTool({
      name: 'hestia_clean_garbage',
      arguments: { forceNotification: true },
    });
    expect(step1.isError).toBe(true);
    const step1Data = step1.structuredContent as {
      reasonCode: string;
      confirmationToken: string;
    };
    expect(step1Data.reasonCode).toBe('CONFIRMATION_REQUIRED');
    expect(step1Data.confirmationToken).toBeTruthy();

    const step2 = await tokenSystem.client.callTool({
      name: 'hestia_clean_garbage',
      arguments: {
        forceNotification: true,
        confirm: true,
        confirmationToken: step1Data.confirmationToken,
      },
    });
    expect(step2.isError).not.toBe(true);
    expect(
      tokenSystem.executed.some(
        (c) => c === "sudo -n /usr/local/hestia/bin/v-clean-garbage '--force-notification'",
      ),
    ).toBe(true);

    const replay = await tokenSystem.client.callTool({
      name: 'hestia_clean_garbage',
      arguments: {
        forceNotification: true,
        confirm: true,
        confirmationToken: step1Data.confirmationToken,
      },
    });
    expect(replay.isError).toBe(true);
    expect((replay.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'INVALID_CONFIRMATION_TOKEN',
    );

    let decision: ElicitResult = { action: 'accept', content: { confirm: true } };
    const elicitSystem = await setupMutationSurface({
      allowSystem: true,
      elicitationHandler: () => decision,
    });
    const healOk = await elicitSystem.client.callTool({
      name: 'hestia_harden_heal',
      arguments: {},
    });
    expect(healOk.isError).not.toBe(true);
    expect(
      elicitSystem.executed.some(
        (c) => c === "sudo -n /usr/local/hestia/bin/v-harden-server '--cron-heal'",
      ),
    ).toBe(true);

    decision = { action: 'decline' };
    const healDeclined = await elicitSystem.client.callTool({
      name: 'hestia_harden_heal',
      arguments: {},
    });
    expect(healDeclined.isError).toBe(true);
    expect((healDeclined.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'ELICITATION_DECLINED',
    );

    decision = { action: 'accept', content: { confirm: true } };
    const badUnbanCidr = await elicitSystem.client.callTool({
      name: 'hestia_harden_unban',
      arguments: { ip: '192.0.2.0/24' },
    });
    expect(badUnbanCidr.isError).toBe(true);
    expect((badUnbanCidr.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'INVALID_ARGUMENTS',
    );

    const hardenApplyDry = await elicitSystem.client.callTool({
      name: 'hestia_harden_apply',
      arguments: { profile: 'all', scriptDryRun: true, dryRun: true },
    });
    expect(hardenApplyDry.isError).not.toBe(true);
    expect(
      (hardenApplyDry.structuredContent as { posixCommandPreview: string }).posixCommandPreview,
    ).toBe("sudo -n /usr/local/hestia/bin/v-harden-server '--all' '--dry-run'");

    const whitelistOk = await elicitSystem.client.callTool({
      name: 'hestia_harden_whitelist',
      arguments: { cidr: '192.0.2.0/24' },
    });
    expect(whitelistOk.isError).not.toBe(true);
    expect(
      elicitSystem.executed.some(
        (c) => c === "sudo -n /usr/local/hestia/bin/v-harden-server '--whitelist' '192.0.2.0/24'",
      ),
    ).toBe(true);

    const logrotateOk = await elicitSystem.client.callTool({
      name: 'hestia_logrotate_optimize',
      arguments: { scriptDryRun: true, noForce: true },
    });
    expect(logrotateOk.isError).not.toBe(true);
    expect(
      elicitSystem.executed.some(
        (c) =>
          c ===
          "sudo -n /usr/local/hestia/bin/v-optimize-logrotate '--dry-run' '--no-force'",
      ),
    ).toBe(true);

    const patchTxtOk = await elicitSystem.client.callTool({
      name: 'hestia_patch_nginx_txt_nocache',
      arguments: {},
    });
    expect(patchTxtOk.isError).not.toBe(true);
    expect(
      elicitSystem.executed.some(
        (c) => c === 'sudo -n /usr/local/hestia/bin/v-patch-nginx-txt-nocache',
      ),
    ).toBe(true);

    const cmsPresetSurface = await setupMutationSurface({ allowWrite: true });
    const laravelDry = await cmsPresetSurface.client.callTool({
      name: 'hestia_fix_web_permissions',
      arguments: { user: 'opsuser', cms: 'laravel', dryRun: true },
    });
    expect(laravelDry.isError).not.toBe(true);
    expect(
      (laravelDry.structuredContent as { posixCommandPreview: string }).posixCommandPreview,
    ).toContain("'--laravel'");

    const staticApply = await cmsPresetSurface.client.callTool({
      name: 'hestia_fix_web_permissions',
      arguments: { user: 'opsuser', mode: 'apply', cms: 'static' },
    });
    expect(staticApply.isError).not.toBe(true);
    expect(
      cmsPresetSurface.executed.some(
        (c) => c === "sudo -n /usr/local/hestia/bin/v-fix-web-permissions 'opsuser' '--static'",
      ),
    ).toBe(true);
  });

  it('handles semantic exit codes on hestia_mail_forward_audit audit (exit 2) and check (exit 1)', async () => {
    const { client } = await setupSsh({
      binaries: ['v-list-users', 'v-mail-forward-policy'],
      customHandler: (cmd) => {
        if (cmd.includes('--audit')) {
          return {
            exitCode: 2,
            stdout: JSON.stringify({
              status: 'external_forwards_found',
              findings_count: 1,
              findings: [{ type: 'account_forward', user: 'alice', target: 'ext@example.net' }],
            }),
            stderr: '',
          };
        }
        if (cmd.includes('--check')) {
          return {
            exitCode: 1,
            stdout: 'BLOCKED: non-admin user cannot add external forward',
            stderr: '',
          };
        }
        return { exitCode: 0, stdout: 'status=OK', stderr: '' };
      },
    });

    const auditRes = await client.callTool({
      name: 'hestia_mail_forward_audit',
      arguments: { mode: 'audit' },
    });
    expect(auditRes.isError).not.toBe(true);
    expect(auditRes.structuredContent).toMatchObject({
      ok: true,
      exitCode: 2,
      policyOutcome: 'external_forwards_found',
      data: {
        status: 'external_forwards_found',
        findings_count: 1,
      },
    });

    const checkRes = await client.callTool({
      name: 'hestia_mail_forward_audit',
      arguments: { mode: 'check', user: 'alice', email: 'ext@example.net' },
    });
    expect(checkRes.isError).not.toBe(true);
    expect(checkRes.structuredContent).toMatchObject({
      ok: true,
      exitCode: 1,
      policyOutcome: 'blocked',
    });
  });

  it('supports backup retention preview/apply and exim limit status/apply with MCP dryRun diff preview', async () => {
    const { client, executed } = await setupSsh({
      binaries: ['v-prune-backups', 'v-add-exim-limit'],
      customHandler: (cmd) => {
        if (cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: "---OS_RELEASE---\nID=debian\nVERSION_ID=\"12\"\n", stderr: '' };
        }
        if (cmd.includes('---TEMPLATE---')) {
          return {
            exitCode: 0,
            stdout: [
              '---TEMPLATE---',
              'TEMPLATE_EXISTS=yes',
              '42:ratelimit = 200 / 1h / per_addr',
              '---MESSAGE_SIZE_LIMIT---',
              'message_size_limit = 50M',
              '---CRON---',
              '/etc/cron.d/exim-limit',
              '---TOOLKIT---',
              'TOOLKIT_EXIM_LIMIT=1',
            ].join('\n'),
            stderr: '',
          };
        }
        if (cmd.includes('v-prune-backups')) {
          return { exitCode: 0, stdout: 'DRY_RUN would remove 2 backups\n', stderr: '' };
        }
        return { exitCode: 0, stdout: 'OK\n', stderr: '' };
      },
    });

    const preview = await client.callTool({
      name: 'hestia_backup_retention_preview',
      arguments: { user: 'alice' },
    });
    expect(preview.isError).not.toBe(true);
    expect(
      executed.some(
        (c) => c === "sudo -n /usr/local/hestia/bin/v-prune-backups 'alice' '--dry-run'",
      ),
    ).toBe(true);

    const eximStatus = await client.callTool({
      name: 'hestia_exim_limit_status',
      arguments: {},
    });
    expect(eximStatus.isError).not.toBe(true);
    expect(eximStatus.structuredContent).toMatchObject({
      ok: true,
      templateExists: true,
      messageSizeLimit: '50M',
      cronConfigured: true,
      toolkitEximLimitInstalled: true,
    });

    const baseTarget = makeSshTarget();
    const mutPolicy = {
      ...baseTarget.policy,
      allowWrite: true,
      allowDestructive: true,
      allowSystem: true,
      allowNonInteractiveConfirm: true,
    };
    const mutTarget: SshTargetConfig = { ...baseTarget, policy: mutPolicy };
    const mutExecuted: string[] = [];
    const mutRunner: SshCommandRunner = async (_file, argv) => {
      const cmd = argv[argv.length - 1] ?? '';
      mutExecuted.push(cmd);
      if (cmd.includes('hestia.conf')) {
        return { exitCode: 0, stdout: "VERSION='1.10.10'\n", stderr: '' };
      }
      if (cmd === 'ls -1 /usr/local/hestia/bin') {
        return { exitCode: 0, stdout: 'v-prune-backups\nv-add-exim-limit\n', stderr: '' };
      }
      return { exitCode: 0, stdout: 'OK', stderr: '' };
    };
    const mutRegistry = new TargetRegistry(mutPolicy, [mutTarget]);
    const mutServer = createHestiaMcpServer({
      registry: mutRegistry,
      transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, mutRunner),
    });
    const mutClient = new Client({ name: 'useful-new-mut', version: '0.8.0' });
    const [cTx, sTx] = InMemoryTransport.createLinkedPair();
    await mutServer.connect(sTx);
    await mutClient.connect(cTx);
    cleanups.push(async () => {
      await mutClient.close();
      await mutServer.close();
    });

    const pruneNeedsConfirm = await mutClient.callTool({
      name: 'hestia_backup_retention_apply',
      arguments: { user: 'alice' },
    });
    expect(pruneNeedsConfirm.isError).toBe(true);
    const pruneConfirmSc = pruneNeedsConfirm.structuredContent as {
      reasonCode: string;
      confirmationToken: string;
    };
    expect(pruneConfirmSc.reasonCode).toBe('CONFIRMATION_REQUIRED');
    expect(typeof pruneConfirmSc.confirmationToken).toBe('string');

    // Missing confirmationToken must fail closed even when confirm=true
    const pruneMissingToken = await mutClient.callTool({
      name: 'hestia_backup_retention_apply',
      arguments: { user: 'alice', confirm: true },
    });
    expect(pruneMissingToken.isError).toBe(true);
    expect((pruneMissingToken.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'CONFIRMATION_REQUIRED',
    );

    const pruneApply = await mutClient.callTool({
      name: 'hestia_backup_retention_apply',
      arguments: {
        user: 'alice',
        confirm: true,
        confirmationToken: pruneConfirmSc.confirmationToken,
      },
    });
    expect(pruneApply.isError).not.toBe(true);
    expect(
      mutExecuted.some(
        (c) => c === "sudo -n /usr/local/hestia/bin/v-prune-backups 'alice' '--apply'",
      ),
    ).toBe(true);

    const eximDry = await mutClient.callTool({
      name: 'hestia_exim_limit_apply',
      arguments: { dryRun: true },
    });
    expect(eximDry.isError).not.toBe(true);
    const eximDrySc = eximDry.structuredContent as {
      dryRun: boolean;
      backupPath: string;
      expectedChanges: string[];
      confirmationToken: string;
    };
    expect(eximDrySc.dryRun).toBe(true);
    expect(eximDrySc.backupPath).toBe('/etc/exim4/exim4.conf.template.bak');
    expect(eximDrySc.expectedChanges.length).toBeGreaterThan(0);
    expect(eximDrySc.confirmationToken).toBeTruthy();

    const eximExec = await mutClient.callTool({
      name: 'hestia_exim_limit_apply',
      arguments: { confirm: true, confirmationToken: eximDrySc.confirmationToken },
    });
    expect(eximExec.isError).not.toBe(true);
    expect(
      mutExecuted.some((c) => c === 'sudo -n /usr/local/hestia/bin/v-add-exim-limit'),
    ).toBe(true);
  });
});
