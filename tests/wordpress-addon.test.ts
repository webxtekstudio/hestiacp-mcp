import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { McpServer } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { getHestiaExitCode } from '../src/catalog/exit-codes.js';
import type { ApiTargetConfig, SshExecMode, SshTargetConfig } from '../src/config/env.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import type { TargetPolicy } from '../src/security/types.js';
import { createHestiaExecutor } from '../src/tools/executor.js';
import {
  registerWordpressMutationTools,
  registerWordpressReadTools,
} from '../src/tools/wordpress.js';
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
    id: 'wp-ssh',
    transport: 'ssh',
    host: '203.0.113.10',
    port: 22,
    user: options.execMode === 'direct' ? 'root' : 'hestia-mcp',
    sshExecMode: options.execMode ?? 'direct',
    strictHostKeyChecking: 'yes',
    binDir: '/usr/local/hestia/bin',
    expectedVersion: '1.10.10',
    policy: makePolicy(options.policy),
  };
}

function makeApiTarget(): ApiTargetConfig {
  return {
    id: 'wp-api',
    transport: 'api',
    apiUrl: 'https://panel.example.com:8083',
    accessKey: 'acc-wp-key',
    secretKey: 'sec-wp-secret',
    expectedVersion: '1.10.10',
    policy: makePolicy(),
  };
}

describe('wordpress optional addon toolset', () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()?.();
    }
  });

  async function setupSshWordpress(options: {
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
    const server = new McpServer({ name: 'hestia-wp-test', version: '1.1.2' });
    registerWordpressReadTools(server, executor);
    registerWordpressMutationTools(server, registry, executor);
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'wp-client', version: '1.0.0' }, {});
    await Promise.all([client.connect(clientTransport), server.connect(serverTransport)]);
    cleanups.push(async () => {
      await client.close();
      await server.close();
      await executor.close();
    });
    return { client, target };
  }

  it('hestia_wp_cli_inspect parses nonced probe, warns on missing xmlrpc/exposed files, and degrades cleanly in sudo mode', async () => {
    const seenCommands: string[] = [];
    const directSetup = await setupSshWordpress({
      execMode: 'direct',
      runner: async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        seenCommands.push(cmd);
        if (cmd.includes('---OS_RELEASE---')) {
          return {
            exitCode: 0,
            stdout:
              '---OS_RELEASE---\nID=debian\nVERSION_ID="12"\n---HESTIA_CONF---\nINSTALLED=yes\nVERSION=\'1.10.10\'\n',
            stderr: '',
          };
        }
        const match = cmd.match(/---WP_INSPECT:([a-f0-9]+)---/);
        const nonce = match?.[1] ?? '';
        return {
          exitCode: 0,
          stdout: [
            `---WP_INSPECT:${nonce}---`,
            'DOCROOT_OK=yes',
            'WP_DETECTED=yes',
            'WP_CFG_STAT=640|wpuser:wpuser',
            'WP_VER_FILE=6.7.1',
            'XMLRPC_SSL_CONF=no',
            'XMLRPC_PLAIN_CONF=no',
            'WP_CLI_BIN=/usr/local/bin/wp',
            'WP_CLI_MODE=direct-wp-cli',
            'CORE_VER=6.7.2',
            'SITEURL=https://blog.example',
            'HOMEURL=https://blog.example',
            'WHL_PAGE=secret-portal',
            `---WP_PLUGINS:${nonce}---`,
            '[{"name":"wps-hide-login","status":"active","update":"none","version":"1.9.17"}]',
            `---WP_EXPOSED:${nonce}---`,
            '/home/wpuser/web/blog.example/public_html/wp-config.php.bak',
            `---WP_PLUGIN_DIRS:${nonce}---`,
            'wps-hide-login',
            `WP_INSPECT_NONCE=${nonce}`,
          ].join('\n'),
          stderr: '',
        };
      },
    });

    const badArgRes = await directSetup.client.callTool({
      name: 'hestia_wp_cli_inspect',
      arguments: { user: 'wpuser', domain: '*.blog.example' },
    });
    expect(badArgRes.isError).toBe(true);
    expect((badArgRes.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'INVALID_ARGUMENTS',
    );

    const directRes = await directSetup.client.callTool({
      name: 'hestia_wp_cli_inspect',
      arguments: { user: 'wpuser', domain: 'blog.example' },
    });
    expect(directRes.isError).not.toBe(true);
    const sc = directRes.structuredContent as {
      wpDetected: boolean;
      wpCliAvailable: boolean;
      wpCliMode: string;
      wpVersion: string;
      wpsHideLoginSlug: string;
      xmlrpcBlocked: { sslConf: boolean; plainConf: boolean };
      exposedFiles: string[];
      plugins: Array<{ name: string; version: string }>;
      warnings: string[];
    };
    expect(sc.wpDetected).toBe(true);
    expect(sc.wpCliAvailable).toBe(true);
    expect(sc.wpCliMode).toBe('direct-wp-cli');
    expect(sc.wpVersion).toBe('6.7.2');
    expect(sc.wpsHideLoginSlug).toBe('secret-portal');
    expect(sc.xmlrpcBlocked).toEqual({ sslConf: false, plainConf: false });
    expect(sc.exposedFiles).toContain('/home/wpuser/web/blog.example/public_html/wp-config.php.bak');
    expect(sc.plugins[0]).toMatchObject({ name: 'wps-hide-login', version: '1.9.17' });
    expect(sc.warnings.some((w) => w.includes('xmlrpc.php Nginx block is incomplete'))).toBe(true);
    expect(seenCommands.some((c) => c.includes('sudo -n') && c.includes('wp'))).toBe(false);

    const sudoSetup = await setupSshWordpress({
      execMode: 'sudo',
      runner: async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('---OS_RELEASE---')) {
          return {
            exitCode: 0,
            stdout: '---OS_RELEASE---\nID=debian\nVERSION_ID="12"\n',
            stderr: '',
          };
        }
        if (cmd.includes('v-list-sys-info')) {
          return { exitCode: 0, stdout: JSON.stringify({ sysinfo: { VERSION: '1.10.10' } }), stderr: '' };
        }
        const match = cmd.match(/---WP_INSPECT:([a-f0-9]+)---/);
        const nonce = match?.[1] ?? '';
        return {
          exitCode: 0,
          stdout: [
            `---WP_INSPECT:${nonce}---`,
            'DOCROOT_OK=yes',
            'WP_DETECTED=yes',
            'WP_CFG_STAT=640|wpuser:wpuser',
            'WP_VER_FILE=6.7.1',
            'XMLRPC_SSL_CONF=yes',
            'XMLRPC_PLAIN_CONF=yes',
            'WP_CLI_BIN=/usr/local/bin/wp',
            'WP_CLI_MODE=sudo-metadata-only',
            `---WP_EXPOSED:${nonce}---`,
            `---WP_PLUGIN_DIRS:${nonce}---`,
            'akismet',
            `WP_INSPECT_NONCE=${nonce}`,
          ].join('\n'),
          stderr: '',
        };
      },
    });

    const sudoRes = await sudoSetup.client.callTool({
      name: 'hestia_wp_cli_inspect',
      arguments: { user: 'wpuser', domain: 'blog.example' },
    });
    expect(sudoRes.isError).not.toBe(true);
    const sudoSc = sudoRes.structuredContent as {
      wpCliMode: string;
      warnings: string[];
    };
    expect(sudoSc.wpCliMode).toBe('sudo-metadata-only');
    expect(sudoSc.warnings.some((w) => w.includes('sudo mode'))).toBe(true);

    // Reject API targets fail-closed
    const apiTarget = makeApiTarget();
    const apiRegistry = TargetRegistry.fromTargets(apiTarget.policy, [apiTarget]);
    const apiTransport: HestiaTransport = {
      kind: 'api',
      targetId: 'wp-api',
      execute: async (req: ExecutionRequest) => ({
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
      }),
    };
    const apiExecutor = createHestiaExecutor({
      registry: apiRegistry,
      transportFactory: () => apiTransport,
    });
    const apiServer = new McpServer({ name: 'wp-api-test', version: '1.1.2' });
    registerWordpressReadTools(apiServer, apiExecutor);
    const [apiC, apiS] = InMemoryTransport.createLinkedPair();
    const apiClient = new Client({ name: 'wp-api-client', version: '1.0.0' }, {});
    await Promise.all([apiClient.connect(apiC), apiServer.connect(apiS)]);
    cleanups.push(async () => {
      await apiClient.close();
      await apiServer.close();
      await apiExecutor.close();
    });
    const apiRes = await apiClient.callTool({
      name: 'hestia_wp_cli_inspect',
      arguments: { user: 'wpuser', domain: 'blog.example' },
    });
    expect(apiRes.isError).toBe(true);
    expect((apiRes.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'SSH_TRANSPORT_REQUIRED',
    );
  });

  it('hestia_wp_block_xmlrpc and hestia_wp_rotate_salts fail closed in sudo mode and enforce gates/rollback/zero-leakage in direct mode', async () => {
    const sudoMutationSetup = await setupSshWordpress({
      execMode: 'sudo',
      policy: {
        allowWrite: true,
        allowSystem: true,
        allowNonInteractiveConfirm: true,
        allowUnverifiedVersion: true,
      },
      runner: async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('v-list-sys-info')) {
          return { exitCode: 0, stdout: JSON.stringify({ sysinfo: { VERSION: '1.10.10' } }), stderr: '' };
        }
        return { exitCode: 0, stdout: '', stderr: '' };
      },
    });

    const sudoXmlrpc = await sudoMutationSetup.client.callTool({
      name: 'hestia_wp_block_xmlrpc',
      arguments: { user: 'wpuser', domain: 'blog.example' },
    });
    expect(sudoXmlrpc.isError).toBe(true);
    expect((sudoXmlrpc.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'SUDO_LITERAL_UNSUPPORTED',
    );

    const sudoSalts = await sudoMutationSetup.client.callTool({
      name: 'hestia_wp_rotate_salts',
      arguments: { user: 'wpuser', domain: 'blog.example' },
    });
    expect(sudoSalts.isError).toBe(true);
    expect((sudoSalts.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'SUDO_LITERAL_UNSUPPORTED',
    );

    const executedCmds: string[] = [];
    const directMutationSetup = await setupSshWordpress({
      execMode: 'direct',
      policy: {
        allowWrite: true,
        allowSystem: true,
        allowNonInteractiveConfirm: true,
        allowUnverifiedVersion: true,
      },
      runner: async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        executedCmds.push(cmd);
        if (cmd.includes('hestia.conf')) {
          return { exitCode: 0, stdout: "VERSION='1.10.10'\n", stderr: '' };
        }
        if (cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: '---OS_RELEASE---\nID=debian\nVERSION_ID="12"\n', stderr: '' };
        }
        if (cmd.includes('EOF_XMLRPC')) {
          return {
            exitCode: 0,
            stdout: 'WRITTEN=/home/wpuser/conf/web/blog.example/nginx.ssl.conf_xmlrpc\nNGINX_RELOADED=yes\n',
            stderr: '',
          };
        }
        if (cmd.includes('NO_SALT_KEYS_FOUND')) {
          return {
            exitCode: 0,
            stdout: 'ROTATED_KEYS=8\nBACKUP_PATH=/home/wpuser/private_backups/wp-config.php.bak.20261204120000\n',
            stderr: '',
          };
        }
        return { exitCode: 0, stdout: '', stderr: '' };
      },
    });

    const xmlrpcDryRun = await directMutationSetup.client.callTool({
      name: 'hestia_wp_block_xmlrpc',
      arguments: {
        user: 'wpuser',
        domain: 'blog.example',
        aliases: ['www.blog.example'],
        dryRun: true,
      },
    });
    expect(xmlrpcDryRun.isError).not.toBe(true);
    expect(
      (xmlrpcDryRun.structuredContent as { posixCommandPreview: string }).posixCommandPreview,
    ).toContain('blog.example, www.blog.example');

    const xmlrpcExec = await directMutationSetup.client.callTool({
      name: 'hestia_wp_block_xmlrpc',
      arguments: {
        user: 'wpuser',
        domain: 'blog.example',
        aliases: ['www.blog.example'],
      },
    });
    expect(xmlrpcExec.isError).not.toBe(true);
    const xmlrpcCmd = executedCmds.find((c) => c.includes('nginx.ssl.conf_xmlrpc') && c.includes('return 444;'));
    expect(xmlrpcCmd).toBeDefined();
    expect(xmlrpcCmd).toContain('assert_no_symlink_ancestors');
    expect(xmlrpcCmd).toContain('CONF_DIR_SYMLINK_REFUSED');
    expect(xmlrpcCmd).toContain('realpath -e');
    expect(xmlrpcCmd).toContain('umask 077 && mktemp -d /tmp/hestia-xmlrpc.XXXXXX');

    // System-tier salt rotation must require confirmationToken before execution
    const confirmPrompt = await directMutationSetup.client.callTool({
      name: 'hestia_wp_rotate_salts',
      arguments: { user: 'wpuser', domain: 'blog.example' },
    });
    expect(confirmPrompt.isError).toBe(true);
    const promptSc = confirmPrompt.structuredContent as {
      reasonCode: string;
      confirmationToken: string;
    };
    expect(promptSc.reasonCode).toBe('CONFIRMATION_REQUIRED');
    expect(typeof promptSc.confirmationToken).toBe('string');

    const rotatedRes = await directMutationSetup.client.callTool({
      name: 'hestia_wp_rotate_salts',
      arguments: {
        user: 'wpuser',
        domain: 'blog.example',
        confirm: true,
        confirmationToken: promptSc.confirmationToken,
      },
    });
    expect(rotatedRes.isError).not.toBe(true);
    const rotateCmd = executedCmds.find((c) => c.includes('private_backups')) ?? '';
    expect(rotateCmd).toContain('random_bytes');
    expect(rotateCmd).toContain('umask 077');
    expect(rotateCmd).toContain('${stage_dir}/wp-config.php.mcp.XXXXXX');
    expect(rotateCmd).not.toContain('/home/wpuser/private_backups/wp-config.php.mcp.XXXXXX');
    expect(rotateCmd).toContain('chmod 0600 "$tmpcfg"');
    expect(rotateCmd).not.toContain('public_html/wp-config.php.mcp.XXXXXX');
    expect(rotateCmd).toContain('"$php_bin" -l "$tmpcfg"');
    expect(rotateCmd).toContain('run_as_user_script');
    expect(JSON.stringify(rotatedRes)).not.toContain('AUTH_KEY');
  });
});
