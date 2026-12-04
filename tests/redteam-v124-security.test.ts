import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { McpServer, type CallToolResult } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { classifyRisk } from '../src/catalog/overrides.js';
import { getCommand, VERIFIED_HESTIA_VERSION } from '../src/catalog/query.js';
import type { SshExecMode, SshTargetConfig } from '../src/config/env.js';
import { resolveModePolicy, type AccessMode } from '../src/config/modes.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import { evaluatePolicy } from '../src/security/policy.js';
import { REDACTED_MARKER, redactText } from '../src/security/redact.js';
import type { TargetPolicy } from '../src/security/types.js';
import { createHestiaExecutor } from '../src/tools/executor.js';
import { registerHostProUltraMutationTools } from '../src/tools/host/pro-ultra-ops.js';
import { registerExtProbes, EXT_PROBE_IDS } from '../src/transport/ssh/ext-probes.js';
import { buildHostMutationCommand } from '../src/transport/ssh/host-commands.js';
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
    id: 'rt-ssh',
    transport: 'ssh',
    host: '203.0.113.99',
    port: 22,
    user: options.execMode === 'sudo' ? 'hestia-mcp' : 'root',
    sshExecMode: options.execMode ?? 'direct',
    strictHostKeyChecking: 'yes',
    binDir: '/usr/local/hestia/bin',
    expectedVersion: VERIFIED_HESTIA_VERSION,
    policy: makePolicy(options.policy),
  };
}

function makeOsVersionStdout(): string {
  return `---OS_RELEASE---\nID=debian\nVERSION_ID="12"\n---HESTIA_CONF---\nINSTALLED=yes\nVERSION='${VERIFIED_HESTIA_VERSION}'\n`;
}

describe('v1.2.4 redteam security regressions', () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()?.();
    }
  });

  it('hardens quarantine_docroot_artifacts against predictable dirs, symlink ancestors, and root chown/chmod TOCTOU', () => {
    const cmdSpec = buildHostMutationCommand(
      {
        kind: 'quarantine_docroot_artifacts',
        targetId: 'rt-ssh',
        user: 'alice',
        domain: 'example.com',
        filenames: ['backup.sql'],
        timeoutMs: 15_000,
        maxOutputBytes: 65_536,
      },
      'direct',
    );

    const cmd = cmdSpec.command;
    // Ancestor symlink & realpath verification
    expect(cmd).toContain('assert_no_symlink_ancestors');
    expect(cmd).toContain('realpath -e');
    expect(cmd).toContain('ensure_user_private_dir');
    // Privilege drop via runuser / su for tenant-home quarantine work
    expect(cmd).toContain('run_as_user_script');
    expect(cmd).toContain('runuser -u');
    expect(cmd).toContain('su -s /bin/sh');
    // Unpredictable mktemp quarantine subdir (never bare timestamp dir)
    expect(cmd).toContain('quarantine-$(date -u +%Y%m%d%H%M%SZ).XXXXXX');
    // Root never runs chown on moved docroot artifacts; chmod runs inside user-dropped inner script
    expect(cmd).not.toContain('chown \'alice\':\'alice\' "$dst"');
    expect(cmd).not.toContain('chown \'alice\':\'alice\' "$privdir" "$qdir"');
    expect(cmd).toContain('if [ -L "$dst" ] || [ ! -f "$dst" ]; then');
  });

  it('hardens wp_rotate_salts to stage temp files in root-owned 0700 /run mktemp dir and drop privileges for tenant ops', () => {
    const cmdSpec = buildHostMutationCommand(
      {
        kind: 'wp_rotate_salts',
        targetId: 'rt-ssh',
        user: 'wpuser',
        domain: 'blog.example',
        timeoutMs: 15_000,
        maxOutputBytes: 65_536,
      },
      'direct',
    );

    const cmd = cmdSpec.command;
    expect(cmd).toContain('assert_no_symlink_ancestors');
    expect(cmd).toContain('stage_base=/run');
    expect(cmd).toContain('hestia-mcp-salts.XXXXXX');
    expect(cmd).toContain('${stage_dir}/wp-config.php.mcp.XXXXXX');
    expect(cmd).not.toContain('/home/wpuser/private_backups/wp-config.php.mcp.XXXXXX');
    expect(cmd).not.toContain('chown "$orig_owner" "$tmpcfg"');
    expect(cmd).not.toContain('chown \'wpuser\':\'wpuser\' "$bak_file"');
    expect(cmd).toContain('run_as_user_script');
    expect(cmd).toContain('"$php_bin" -l "$tmpcfg"');
  });

  it('hardens hygiene_cleanup & ultra_bulk_cleanup with ancestor/realpath checks, privilege drop, and -execdir without set -f', () => {
    const hygCmd = buildHostMutationCommand(
      {
        kind: 'hygiene_cleanup',
        targetId: 'rt-ssh',
        actions: [
          'stale_backup_tmp',
          'stale_ssl_tmp',
          'stale_php_sessions',
          'empty_wp_debug_logs',
          'clamp_public_logs',
        ],
        timeoutMs: 30_000,
        maxOutputBytes: 65_536,
      },
      'direct',
    ).command;

    expect(hygCmd).not.toContain('set -f');
    expect(hygCmd).toContain('assert_no_symlink_ancestors');
    expect(hygCmd).toContain('resolve_safe_home_user_path');
    expect(hygCmd).toContain('run_as_user_path_op');
    expect(hygCmd).toContain('-execdir chmod 0640 -- {} +');
    expect(hygCmd).toContain('-execdir rm -rf -- {} +');
    expect(hygCmd).not.toContain('-exec chmod 0640');

    const bulkCmd = buildHostMutationCommand(
      {
        kind: 'ultra_bulk_cleanup',
        targetId: 'rt-ssh',
        actions: ['stale_backup_tmp', 'stale_ssl_tmp', 'stale_php_sessions', 'empty_wp_debug_logs'],
        timeoutMs: 60_000,
        maxOutputBytes: 65_536,
      },
      'direct',
    ).command;

    expect(bulkCmd).not.toContain('set -f');
    expect(bulkCmd).toContain('resolve_safe_home_user_path');
    expect(bulkCmd).toContain('run_as_user_path_op');
    expect(bulkCmd).toContain('-execdir rm -rf -- {} +');
  });

  it('never runs wp --allow-root in buildWpCliInspectCommand and falls back to sudo-metadata-only when user drop is unavailable', async () => {
    registerExtProbes();
    const seenCmds: string[] = [];
    const target = makeSshTarget({ execMode: 'direct' });
    const runner: SshCommandRunner = async (_file, argv) => {
      const cmd = argv[argv.length - 1] ?? '';
      seenCmds.push(cmd);
      if (cmd.includes('---OS_RELEASE---')) {
        return { exitCode: 0, stdout: makeOsVersionStdout(), stderr: '' };
      }
      const match = cmd.match(/---WP_INSPECT:([a-f0-9]+)---/);
      const nonce = match?.[1] ?? '00000000';
      return {
        exitCode: 0,
        stdout: [
          `---WP_INSPECT:${nonce}---`,
          'DOCROOT_OK=yes',
          'WP_DETECTED=yes',
          'WP_CLI_BIN=/usr/local/bin/wp',
          'WP_CLI_MODE=sudo-metadata-only',
          `---WP_EXPOSED:${nonce}---`,
          `---WP_PLUGIN_DIRS:${nonce}---`,
          `WP_INSPECT_NONCE=${nonce}`,
        ].join('\n'),
        stderr: '',
      };
    };

    const transport = new SshHestiaTransport(target, runner);
    await transport.executeRegisteredProbe({
      targetId: target.id,
      probeId: EXT_PROBE_IDS.wpCliInspect,
      params: { user: 'wpuser', domain: 'blog.example', includePlugins: true, nonce: 'a1b2c3d4' },
      timeoutMs: 15_000,
      maxOutputBytes: 65_536,
    });

    const wpCmd = seenCmds.find((c) => c.includes('---WP_INSPECT:a1b2c3d4---')) ?? '';
    expect(wpCmd).not.toBe('');
    expect(wpCmd).not.toContain('--allow-root');
    expect(wpCmd).toContain('runuser');
    expect(wpCmd).toContain('"$wp_su" -s /bin/sh');
    expect(wpCmd).toContain('WP_CLI_MODE=sudo-metadata-only');
    expect(wpCmd).toContain('wp_can_drop');
    expect(wpCmd).toContain("[ -L '/home/wpuser/web' ]");
  });

  it('elevates v-change-user-config-value to system risk across overrides, catalog, and runtime policy', () => {
    expect(classifyRisk('v-change-user-config-value')).toBe('system');
    expect(getCommand('v-change-user-config-value')?.risk).toBe('system');

    const mediumTarget = makeSshTarget({
      policy: { ...resolveModePolicy('medium'), allowUnverifiedVersion: true },
    });
    const mediumDecision = evaluatePolicy({
      target: mediumTarget,
      commandName: 'v-change-user-config-value',
      detectedVersion: VERIFIED_HESTIA_VERSION,
    });
    expect(mediumDecision.allowed).toBe(false);
    if (!mediumDecision.allowed) {
      expect(mediumDecision.reasonCode).toBe('RISK_NOT_ALLOWED');
    }

    const proTarget = makeSshTarget({
      policy: { ...resolveModePolicy('pro'), allowUnverifiedVersion: true },
    });
    const proDecision = evaluatePolicy({
      target: proTarget,
      commandName: 'v-change-user-config-value',
      detectedVersion: VERIFIED_HESTIA_VERSION,
    });
    expect(proDecision.allowed).toBe(true);
  });

  it('redacts compound HestiaCP secret keys & DBPASS and forces JSON for sensitive list commands', async () => {
    const sample = [
      JSON.stringify({
        FTP_PASSWORD: 'ftp_secret_value_1',
        SMTP_RELAY_PASS: 'smtp_secret_value_2',
        BACKUP_PASSWORD: 'backup_secret_value_3',
        ADMIN_PASS: 'admin_secret_value_4',
        DBPASS: 'db_secret_value_5',
        RESTIC_PASSWORD: 'restic_secret_value_6',
        CUSTOM_API_KEY: 'custom_key_value_7',
        SESSION_TOKEN: 'session_tok_value_8',
        AUTH_SALT: 'salt_val_9',
        PW_HASH: 'hash_val_10',
        APP_SECRET: 'app_sec_val_11',
        SAFE_FIELD: 'monkey_bypass_compass',
      }),
      'FTP_PASSWORD=kv_ftp_secret SMTP_RELAY_PASS="kv_smtp_secret" DBPASS=\'kv_db_secret\' RESTIC_PASSWORD: kv_restic_secret',
    ].join('\n');

    const out = redactText(sample);
    for (const leaked of [
      'ftp_secret_value_1',
      'smtp_secret_value_2',
      'backup_secret_value_3',
      'admin_secret_value_4',
      'db_secret_value_5',
      'restic_secret_value_6',
      'custom_key_value_7',
      'session_tok_value_8',
      'salt_val_9',
      'hash_val_10',
      'app_sec_val_11',
      'kv_ftp_secret',
      'kv_smtp_secret',
      'kv_db_secret',
      'kv_restic_secret',
    ]) {
      expect(out).not.toContain(leaked);
    }
    expect(out).toContain('monkey_bypass_compass');
    expect(out).toContain(REDACTED_MARKER);

    const executedCmds: string[] = [];
    const target = makeSshTarget({
      execMode: 'direct',
      policy: { allowUnverifiedVersion: true },
    });
    const registry = TargetRegistry.fromTargets(target.policy, [target]);
    const executor = createHestiaExecutor({
      registry,
      transportFactory: (cfg) =>
        new SshHestiaTransport(cfg as SshTargetConfig, async (_file, argv) => {
          const cmd = argv[argv.length - 1] ?? '';
          executedCmds.push(cmd);
          if (cmd.includes('hestia.conf')) {
            return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
          }
          return { exitCode: 0, stdout: '{}', stderr: '' };
        }),
    });
    cleanups.push(() => executor.close());

    await executor.execute({ commandName: 'v-list-users', rawArgs: ['plain'], autoJson: false });
    await executor.execute({
      commandName: 'v-list-database-host',
      rawArgs: ['mysql', 'localhost', 'plain'],
      autoJson: false,
    });
    await executor.execute({ commandName: 'v-list-database-hosts', rawArgs: ['plain'], autoJson: false });
    await executor.execute({ commandName: 'v-list-backup-host', rawArgs: ['sftp', 'plain'], autoJson: false });
    await executor.execute({
      commandName: 'v-list-backup-host-restic',
      rawArgs: ['rclone', 'plain'],
      autoJson: false,
    });

    for (const cmdName of [
      'v-list-users',
      'v-list-database-host',
      'v-list-database-hosts',
      'v-list-backup-host',
      'v-list-backup-host-restic',
    ]) {
      const invoked = executedCmds.find((c) => c.includes(`/${cmdName} `));
      expect(invoked).toBeDefined();
      expect(invoked).toContain("'json'");
      expect(invoked).not.toContain("'plain'");
    }
  });

  it('binds syncFirewall and addRules[*].comment in hestia_apply_profile_firewall confirmation tokens', async () => {
    const modeFlags = resolveModePolicy('pro' satisfies AccessMode);
    const target = makeSshTarget({
      execMode: 'direct',
      policy: { ...modeFlags, allowNonInteractiveConfirm: true },
    });
    const registry = TargetRegistry.fromTargets(target.policy, [target]);
    const fwRules = {
      '1': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '22', IP: '0.0.0.0/0', SUSPENDED: 'no' },
      '2': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '8083', IP: '0.0.0.0/0', SUSPENDED: 'no' },
    };

    const runner: SshCommandRunner = async (_file, argv) => {
      const cmd = argv[argv.length - 1] ?? '';
      if (cmd.includes('hestia.conf') && !cmd.includes('---OS_RELEASE---')) {
        return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
      }
      if (cmd.includes('---OS_RELEASE---')) {
        return {
          exitCode: 0,
          stdout: [
            '---OS_RELEASE---',
            'ID=debian',
            'VERSION_ID="12"',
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
            `VERSION='${VERIFIED_HESTIA_VERSION}'`,
            '---PHP_VERSIONS---',
            '8.3',
            '---BINARIES---',
            'ss=/usr/bin/ss',
            'ip=/usr/sbin/ip',
            'nft=/usr/sbin/nft',
            '---TOOLKIT---',
            'TOOLKIT_INSTALLED=no',
            'TOOLKIT_VERSION=none',
          ].join('\n'),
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
            'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*',
            'tcp LISTEN 0 128 0.0.0.0:8083 0.0.0.0:*',
            `---PORT_EXPOSURE_IPV6_ADDR:${n}---`,
            `---PORT_EXPOSURE_IPV6_GUARD:${n}---`,
            `PORT_EXPOSURE_NONCE=${n}`,
          ].join('\n'),
          stderr: '',
        };
      }
      if (cmd.includes('v-list-firewall')) {
        return { exitCode: 0, stdout: JSON.stringify(fwRules), stderr: '' };
      }
      if (cmd.includes('v-list-sys-config')) {
        return { exitCode: 0, stdout: JSON.stringify({ config: { BACKEND_PORT: '8083' } }), stderr: '' };
      }
      return { exitCode: 0, stdout: 'OK', stderr: '' };
    };

    const executor = createHestiaExecutor({
      registry,
      transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
    });
    const server = new McpServer({ name: 'rt-fw-test', version: '1.2.4' }, { capabilities: { tools: {} } });
    registerHostProUltraMutationTools(server, registry, executor);
    const [cTx, sTx] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'rt-fw-client', version: '1.2.4' });
    await Promise.all([client.connect(cTx), server.connect(sTx)]);
    cleanups.push(async () => {
      await client.close();
      await server.close();
      await executor.close();
    });

    const addRule = {
      action: 'DROP' as const,
      ip: '198.51.100.44',
      port: '3306',
      protocol: 'TCP' as const,
      comment: 'ALLOW-AUDIT-COMMENT',
    };

    const dryRes = (await client.callTool({
      name: 'hestia_apply_profile_firewall',
      arguments: {
        profile: 'public_hosting',
        syncFirewall: true,
        addRules: [addRule],
      },
    })) as CallToolResult;
    expect(dryRes.isError).not.toBe(true);
    const token = (dryRes.structuredContent as { confirmationToken: string }).confirmationToken;
    expect(token).toBeTruthy();

    // Tampering with syncFirewall must fail token binding
    const replaySyncFalse = (await client.callTool({
      name: 'hestia_apply_profile_firewall',
      arguments: {
        profile: 'public_hosting',
        syncFirewall: false,
        addRules: [addRule],
        dry_run: false,
        confirm: true,
        confirmationToken: token,
      },
    })) as CallToolResult;
    expect(replaySyncFalse.isError).toBe(true);

    // Tampering with addRules[*].comment must fail token binding
    const replayTamperedComment = (await client.callTool({
      name: 'hestia_apply_profile_firewall',
      arguments: {
        profile: 'public_hosting',
        syncFirewall: true,
        addRules: [{ ...addRule, comment: 'TAMPERED-COMMENT' }],
        dry_run: false,
        confirm: true,
        confirmationToken: token,
      },
    })) as CallToolResult;
    expect(replayTamperedComment.isError).toBe(true);

    // Exact match succeeds
    const applyOk = (await client.callTool({
      name: 'hestia_apply_profile_firewall',
      arguments: {
        profile: 'public_hosting',
        syncFirewall: true,
        addRules: [addRule],
        dry_run: false,
        confirm: true,
        confirmationToken: token,
      },
    })) as CallToolResult;
    expect(applyOk.isError).not.toBe(true);
  });
});
