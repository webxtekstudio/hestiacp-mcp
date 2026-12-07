import { readFileSync } from 'node:fs';
import path from 'node:path';
import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { McpServer, type CallToolResult } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { VERIFIED_HESTIA_VERSION } from '../src/catalog/query.js';
import type { SshExecMode, SshTargetConfig } from '../src/config/env.js';
import { resolveModePolicy, type AccessMode } from '../src/config/modes.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import { LONG_RUNNING_TASK_TOOLS } from '../src/protocol/tasks.js';
import type { TargetPolicy } from '../src/security/types.js';
import { createHestiaExecutor } from '../src/tools/executor.js';
import {
  countHostProUltraMutationTools,
  registerHostProUltraMutationTools,
} from '../src/tools/host/pro-ultra-ops.js';
import {
  countToolkitMutationTools,
  registerUsefulMutationTools,
  SYSTEM_TOOLKIT_TOOL_COUNT,
} from '../src/tools/useful-tools/tools.js';
import {
  buildHostMutationCommand,
  HESTIACP_TOOLKIT_INSTALL_DIR,
  HESTIACP_TOOLKIT_REPO_URL,
  HESTIA_MCP_SYSCTL_BACKUP_PATH,
  HESTIA_MCP_SYSCTL_CONF_PATH,
  validateAndResolveSysctlSettings,
} from '../src/transport/ssh/host-commands.js';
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
  readonly id?: string;
  readonly execMode?: SshExecMode;
  readonly policy?: Partial<TargetPolicy>;
} = {}): SshTargetConfig {
  return {
    id: options.id ?? 'default',
    transport: 'ssh',
    host: '203.0.113.50',
    port: 22,
    user: options.execMode === 'direct' ? 'root' : 'hestia-mcp',
    sshExecMode: options.execMode ?? 'direct',
    strictHostKeyChecking: 'yes',
    binDir: '/usr/local/hestia/bin',
    expectedVersion: VERIFIED_HESTIA_VERSION,
    policy: makePolicy(options.policy),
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

describe('pro & ultra ops (v1.2.2)', () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()?.();
    }
  });

  async function setupProUltraClient(options: {
    readonly mode?: AccessMode;
    readonly execMode?: SshExecMode;
    readonly policyOverrides?: Partial<TargetPolicy>;
    readonly extraTargets?: readonly SshTargetConfig[];
    readonly runner?: SshCommandRunner;
  } = {}) {
    const modeFlags = resolveModePolicy(options.mode ?? 'pro');
    const primary = makeSshTarget({
      execMode: options.execMode ?? 'direct',
      policy: {
        ...modeFlags,
        allowNonInteractiveConfirm: true,
        ...options.policyOverrides,
      },
    });
    const targets = [primary, ...(options.extraTargets ?? [])];
    const registry = TargetRegistry.fromTargets(primary.policy, targets);
    const executed: string[] = [];

    const runner: SshCommandRunner = async (file, argv, opts) => {
      const cmd = argv[argv.length - 1] ?? '';
      executed.push(cmd);
      if (cmd.includes('hestia.conf') && !cmd.includes('---OS_RELEASE---')) {
        return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
      }
      if (cmd.includes('---OS_RELEASE---')) {
        return { exitCode: 0, stdout: makePlatformProbeStdout(true), stderr: '' };
      }
      if (options.runner) {
        return options.runner(file, argv, opts);
      }
      if (cmd.includes('ls-remote')) {
        return { exitCode: 0, stdout: `TOOLKIT_RESOLVED_SHA=${'a'.repeat(40)}\n`, stderr: '' };
      }
      return { exitCode: 0, stdout: 'OK', stderr: '' };
    };

    const executor = createHestiaExecutor({
      registry,
      transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
    });
    const server = new McpServer(
      { name: 'pro-ultra-test', version: '1.2.2' },
      { capabilities: { tools: {} } },
    );
    registerUsefulMutationTools(server, registry, executor);
    registerHostProUltraMutationTools(server, registry, executor);

    const [cTx, sTx] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'pro-ultra-client', version: '1.2.2' });
    await Promise.all([client.connect(cTx), server.connect(sTx)]);

    cleanups.push(async () => {
      await client.close();
      await server.close();
      await executor.close();
    });

    return { client, executed, registry };
  }

  it('enforces tool counts, LONG_RUNNING_TASK_TOOLS (27), and mode gating across basic, medium, pro, and ultra', async () => {
    expect(SYSTEM_TOOLKIT_TOOL_COUNT).toBe(13);
    expect(countHostProUltraMutationTools({ allowWrite: false, allowDestructive: false, allowSystem: false })).toBe(0);
    expect(countHostProUltraMutationTools({ allowWrite: true, allowDestructive: false, allowSystem: false })).toBe(0);
    expect(countHostProUltraMutationTools({ allowWrite: false, allowDestructive: false, allowSystem: true })).toBe(0);
    expect(countHostProUltraMutationTools({ allowWrite: true, allowDestructive: false, allowSystem: true })).toBe(3);
    expect(countHostProUltraMutationTools({ allowWrite: true, allowDestructive: true, allowSystem: true })).toBe(5);

    expect(countToolkitMutationTools({ allowWrite: false, allowDestructive: false, allowSystem: false, allowNonInteractiveConfirm: false })).toBe(0);
    expect(countToolkitMutationTools({ allowWrite: true, allowDestructive: false, allowSystem: false, allowNonInteractiveConfirm: false })).toBe(2);
    expect(countToolkitMutationTools({ allowWrite: false, allowDestructive: true, allowSystem: false, allowNonInteractiveConfirm: false })).toBe(1);
    expect(countToolkitMutationTools({ allowWrite: false, allowDestructive: false, allowSystem: true, allowNonInteractiveConfirm: false })).toBe(12);
    expect(countToolkitMutationTools({ allowWrite: true, allowDestructive: false, allowSystem: true, allowNonInteractiveConfirm: false })).toBe(15);
    expect(countToolkitMutationTools({ allowWrite: true, allowDestructive: true, allowSystem: true, allowNonInteractiveConfirm: false })).toBe(16);

    expect(LONG_RUNNING_TASK_TOOLS.size).toBe(27);
    expect(LONG_RUNNING_TASK_TOOLS.has('hestia_guided_hardening_apply')).toBe(true);
    expect(LONG_RUNNING_TASK_TOOLS.has('hestia_toolkit_manage')).toBe(true);
    expect(LONG_RUNNING_TASK_TOOLS.has('hestia_ultra_apt_security_upgrade')).toBe(true);
    expect(LONG_RUNNING_TASK_TOOLS.has('hestia_ultra_bulk_cleanup')).toBe(true);

    const basic = await setupProUltraClient({ mode: 'basic' });
    const basicNames = (await basic.client.listTools()).tools.map((t) => t.name);
    expect(basicNames).toHaveLength(0);

    const medium = await setupProUltraClient({ mode: 'medium' });
    const mediumNames = (await medium.client.listTools()).tools.map((t) => t.name);
    expect(mediumNames).not.toContain('hestia_toolkit_manage');
    expect(mediumNames).not.toContain('hestia_guided_hardening_apply');
    expect(mediumNames).not.toContain('hestia_apply_profile_firewall');
    expect(mediumNames).not.toContain('hestia_host_sysctl_apply');
    expect(mediumNames).not.toContain('hestia_ultra_apt_security_upgrade');
    expect(mediumNames).not.toContain('hestia_ultra_bulk_cleanup');

    const pro = await setupProUltraClient({ mode: 'pro' });
    const proNames = (await pro.client.listTools()).tools.map((t) => t.name);
    expect(proNames).toContain('hestia_toolkit_manage');
    expect(proNames).toContain('hestia_guided_hardening_apply');
    expect(proNames).toContain('hestia_apply_profile_firewall');
    expect(proNames).toContain('hestia_host_sysctl_apply');
    expect(proNames).not.toContain('hestia_ultra_apt_security_upgrade');
    expect(proNames).not.toContain('hestia_ultra_bulk_cleanup');

    const ultra = await setupProUltraClient({ mode: 'ultra' });
    const ultraNames = (await ultra.client.listTools()).tools.map((t) => t.name);
    expect(ultraNames).toContain('hestia_toolkit_manage');
    expect(ultraNames).toContain('hestia_guided_hardening_apply');
    expect(ultraNames).toContain('hestia_apply_profile_firewall');
    expect(ultraNames).toContain('hestia_host_sysctl_apply');
    expect(ultraNames).toContain('hestia_ultra_apt_security_upgrade');
    expect(ultraNames).toContain('hestia_ultra_bulk_cleanup');

    // Multi-target check: Ultra tools must deny execution against a Pro-only target
    const multiTarget = await setupProUltraClient({
      mode: 'ultra',
      extraTargets: [
        makeSshTarget({
          id: 'pro-node',
          execMode: 'direct',
          policy: { ...resolveModePolicy('pro'), allowNonInteractiveConfirm: true },
        }),
      ],
    });
    const deniedOnPro = (await multiTarget.client.callTool({
      name: 'hestia_ultra_apt_security_upgrade',
      arguments: { targetId: 'pro-node', dry_run: true },
    })) as CallToolResult;
    expect(deniedOnPro.isError).toBe(true);
    expect((deniedOnPro.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'RISK_NOT_ALLOWED',
    );
  });

  it('pins hestia_toolkit_manage strictly to webxtekstudio/hestiacp-toolkit.git and enforces dry_run + confirm', async () => {
    const { client, executed } = await setupProUltraClient({ mode: 'pro', execMode: 'direct' });
    const mockSha = 'a'.repeat(40);

    const installCmd = buildHostMutationCommand(
      {
        kind: 'toolkit_manage',
        targetId: 'default',
        action: 'install',
        resolvedSha: mockSha,
        setupCrons: true,
        timeoutMs: 30_000,
        maxOutputBytes: 65_536,
      },
      'direct',
    );
    expect(installCmd.command).toContain(HESTIACP_TOOLKIT_REPO_URL);
    expect(installCmd.command).toContain(HESTIACP_TOOLKIT_INSTALL_DIR);
    expect(installCmd.command).toContain('TOOLKIT_ORIGIN_MISMATCH');
    expect(installCmd.command).toContain('HESTIA_TOOLS_LOCK_FD=9');
    expect(installCmd.command).toContain('--setup-crons');

    const updateCmd = buildHostMutationCommand(
      {
        kind: 'toolkit_manage',
        targetId: 'default',
        action: 'update',
        resolvedSha: mockSha,
        timeoutMs: 30_000,
        maxOutputBytes: 65_536,
      },
      'direct',
    );
    expect(updateCmd.command).toContain('mktemp -d');
    expect(updateCmd.command).toContain('checkout --detach');
    expect(updateCmd.command).toContain(HESTIACP_TOOLKIT_REPO_URL);

    // Default dry_run is true
    const dryRes = (await client.callTool({
      name: 'hestia_toolkit_manage',
      arguments: { action: 'install' },
    })) as CallToolResult;
    expect(dryRes.isError).not.toBe(true);
    const drySc = dryRes.structuredContent as {
      dryRun: boolean;
      posixCommandPreview: string;
      confirmationToken: string;
      repositoryUrl: string;
    };
    expect(drySc.dryRun).toBe(true);
    expect(drySc.repositoryUrl).toBe('https://github.com/webxtekstudio/hestiacp-toolkit.git');
    expect(drySc.posixCommandPreview).toContain('https://github.com/webxtekstudio/hestiacp-toolkit.git');
    expect(drySc.confirmationToken).toBeTruthy();
    expect(executed.some((c) => c.includes('ls-remote'))).toBe(true);
    expect(executed.some((c) => c.includes('install.sh'))).toBe(false);

    // dry_run: false without confirm: true must fail
    const missingConfirm = (await client.callTool({
      name: 'hestia_toolkit_manage',
      arguments: { action: 'install', dry_run: false },
    })) as CallToolResult;
    expect(missingConfirm.isError).toBe(true);
    expect((missingConfirm.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'CONFIRMATION_REQUIRED',
    );

    // Execute with confirm: true + confirmationToken
    const execRes = (await client.callTool({
      name: 'hestia_toolkit_manage',
      arguments: {
        action: 'install',
        dry_run: false,
        confirm: true,
        confirmationToken: drySc.confirmationToken,
      },
    })) as CallToolResult;
    expect(execRes.isError).not.toBe(true);
    expect(executed.some((c) => c.includes('git_bin=') && c.includes(HESTIACP_TOOLKIT_REPO_URL))).toBe(
      true,
    );
  });

  it('enforces sysctl allowlist, direct SSH requirement, dry_run, confirm, and rollback', async () => {
    expect(() =>
      validateAndResolveSysctlSettings(undefined, { 'kernel.core_pattern': '|/tmp/pwn' }),
    ).toThrow(/Disallowed sysctl key/);
    expect(() =>
      validateAndResolveSysctlSettings(undefined, { 'vm.swappiness': '999' }),
    ).toThrow(/Out-of-range sysctl value/);
    expect(() =>
      validateAndResolveSysctlSettings(undefined, { 'net.ipv4.tcp_syncookies': '1; id' }),
    ).toThrow(/Invalid sysctl value/);

    const sudoSetup = await setupProUltraClient({ mode: 'pro', execMode: 'sudo' });
    const sudoReject = (await sudoSetup.client.callTool({
      name: 'hestia_host_sysctl_apply',
      arguments: { profile: 'baseline_hardening' },
    })) as CallToolResult;
    expect(sudoReject.isError).toBe(true);
    expect((sudoReject.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'SUDO_LITERAL_UNSUPPORTED',
    );

    const directSetup = await setupProUltraClient({ mode: 'pro', execMode: 'direct' });
    const badKeyRes = (await directSetup.client.callTool({
      name: 'hestia_host_sysctl_apply',
      arguments: { settings: { 'kernel.modprobe': '/tmp/evil' } },
    })) as CallToolResult;
    expect(badKeyRes.isError).toBe(true);
    expect((badKeyRes.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'INVALID_ARGUMENTS',
    );

    const dryRes = (await directSetup.client.callTool({
      name: 'hestia_host_sysctl_apply',
      arguments: { profile: 'network_bbr' },
    })) as CallToolResult;
    expect(dryRes.isError).not.toBe(true);
    const drySc = dryRes.structuredContent as {
      dryRun: boolean;
      posixCommandPreview: string;
      confirmationToken: string;
    };
    expect(drySc.dryRun).toBe(true);
    expect(drySc.posixCommandPreview).toContain(HESTIA_MCP_SYSCTL_CONF_PATH);
    expect(drySc.confirmationToken).toBeTruthy();

    const applyRes = (await directSetup.client.callTool({
      name: 'hestia_host_sysctl_apply',
      arguments: {
        profile: 'network_bbr',
        dry_run: false,
        confirm: true,
        confirmationToken: drySc.confirmationToken,
      },
    })) as CallToolResult;
    expect(applyRes.isError).not.toBe(true);
    const appliedCmd = directSetup.executed.find((c) => c.includes('EOF_HESTIA_MCP_SYSCTL'));
    expect(appliedCmd).toBeDefined();
    expect(appliedCmd).toContain('net.ipv4.tcp_congestion_control = bbr');
    expect(appliedCmd).toContain('/usr/sbin/sysctl --system');

    const rollbackCmd = buildHostMutationCommand(
      {
        kind: 'sysctl_apply',
        targetId: 'default',
        action: 'rollback',
        timeoutMs: 15_000,
        maxOutputBytes: 65_536,
      },
      'direct',
    );
    expect(rollbackCmd.command).toContain(HESTIA_MCP_SYSCTL_BACKUP_PATH);
    expect(rollbackCmd.command).toContain(HESTIA_MCP_SYSCTL_CONF_PATH);
    expect(rollbackCmd.command).toContain('/usr/sbin/sysctl --system');
  });

  it('enforces anti-lockout guards and ordered execution in hestia_apply_profile_firewall', async () => {
    const fwRules = {
      '1': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '22', IP: '0.0.0.0/0', SUSPENDED: 'no' },
      '2': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '8083', IP: '0.0.0.0/0', SUSPENDED: 'no' },
      '3': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '21', IP: '0.0.0.0/0', SUSPENDED: 'no' },
      '4': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '2222', IP: '0.0.0.0/0', SUSPENDED: 'no' },
    };

    const { client, executed } = await setupProUltraClient({
      mode: 'pro',
      execMode: 'direct',
      runner: async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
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
              'tcp LISTEN 0 128 0.0.0.0:2222 0.0.0.0:*',
              'tcp LISTEN 0 128 0.0.0.0:3306 0.0.0.0:*',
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
      },
    });

    // Attempting to delete SSH port 22 rule (#1), custom SSH port 2222 (#4), or panel 8083 (#2) without override fails closed
    for (const [ruleId, extra] of [
      ['1', {}],
      ['2', {}],
      ['4', { customSshPort: 2222 }],
    ] as const) {
      const blocked = (await client.callTool({
        name: 'hestia_apply_profile_firewall',
        arguments: {
          profile: 'wordpress_agency',
          deleteRuleIds: [ruleId],
          ...extra,
        },
      })) as CallToolResult;
      expect(blocked.isError).toBe(true);
      expect((blocked.structuredContent as { reasonCode: string }).reasonCode).toBe(
        'ANTI_LOCKOUT_GUARD',
      );
    }

    // Dry-run with adminCidrs and allowRiskyManagementRuleDelete=true previews additions + deferredDeletions + warning
    const dryRes = (await client.callTool({
      name: 'hestia_apply_profile_firewall',
      arguments: {
        profile: 'wordpress_agency',
        adminCidrs: ['198.51.100.10/32'],
        allowRiskyManagementRuleDelete: true,
      },
    })) as CallToolResult;
    expect(dryRes.isError).not.toBe(true);
    const drySc = dryRes.structuredContent as {
      dryRun: boolean;
      additions: Array<{ action: string; ip: string; port: string }>;
      deletions: Array<{ ruleId: string; port: string }>;
      deferredDeletions?: Array<{ ruleId: string; port: string }>;
      warnings: string[];
      confirmationToken: string;
    };
    expect(drySc.dryRun).toBe(true);
    expect(drySc.additions.some((a) => a.action === 'DROP' && a.port === '3306')).toBe(true);
    expect(drySc.additions.some((a) => a.action === 'ACCEPT' && a.ip === '198.51.100.10/32' && a.port === '8083')).toBe(true);
    expect(drySc.deletions).toEqual([]);
    expect(drySc.deferredDeletions?.some((d) => d.ruleId === '2')).toBe(true);
    expect(drySc.deferredDeletions?.some((d) => d.ruleId === '3')).toBe(true);
    expect(drySc.warnings.some((w) => w.includes('ANTI-LOCKOUT WARNING'))).toBe(true);

    // Execute confirmed firewall application and verify ADD runs before v-update-firewall with zero v-delete-firewall-rule calls
    const beforeLen = executed.length;
    const applyRes = (await client.callTool({
      name: 'hestia_apply_profile_firewall',
      arguments: {
        profile: 'wordpress_agency',
        adminCidrs: ['198.51.100.10/32'],
        allowRiskyManagementRuleDelete: true,
        dry_run: false,
        confirm: true,
        confirmationToken: drySc.confirmationToken,
      },
    })) as CallToolResult;
    expect(applyRes.isError).not.toBe(true);
    expect((applyRes.structuredContent as { deletedCount: number }).deletedCount).toBe(0);
    const mutCmds = executed.slice(beforeLen).filter((c) =>
      c.includes('v-add-firewall-rule') ||
      c.includes('v-delete-firewall-rule') ||
      c.includes('v-update-firewall'),
    );
    const lastAddIdx = mutCmds.map((c) => c.includes('v-add-firewall-rule')).lastIndexOf(true);
    const updateIdx = mutCmds.findIndex((c) => c.includes('v-update-firewall'));
    expect(lastAddIdx).toBeGreaterThanOrEqual(0);
    expect(mutCmds.some((c) => c.includes('v-delete-firewall-rule'))).toBe(false);
    expect(updateIdx).toBeGreaterThan(lastAddIdx);

    // Requesting deleteRuleIds during apply fails closed with FIREWALL_DELETE_UNSUPPORTED_IN_COMPOSITE
    const dryExplicitDelete = (await client.callTool({
      name: 'hestia_apply_profile_firewall',
      arguments: {
        profile: 'wordpress_agency',
        deleteRuleIds: ['3'],
      },
    })) as CallToolResult;
    const explicitDeleteToken = (dryExplicitDelete.structuredContent as { confirmationToken: string }).confirmationToken;
    const blockedDeleteApply = (await client.callTool({
      name: 'hestia_apply_profile_firewall',
      arguments: {
        profile: 'wordpress_agency',
        deleteRuleIds: ['3'],
        dry_run: false,
        confirm: true,
        confirmationToken: explicitDeleteToken,
      },
    })) as CallToolResult;
    expect(blockedDeleteApply.isError).toBe(true);
    expect((blockedDeleteApply.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'FIREWALL_DELETE_UNSUPPORTED_IN_COMPOSITE',
    );
  });

  it('bridges hestia_guided_hardening_apply to installed toolkit scripts with dry_run & confirm', async () => {
    const { client, executed } = await setupProUltraClient({
      mode: 'pro',
      execMode: 'direct',
      runner: async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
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
              'net.ipv4.tcp_syncookies = 0',
              `__ADV_${n}_NET_IFACES__`,
              'eth0',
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
              `---PORT_EXPOSURE_IPV6_ADDR:${n}---`,
              `---PORT_EXPOSURE_IPV6_GUARD:${n}---`,
              `PORT_EXPOSURE_NONCE=${n}`,
            ].join('\n'),
            stderr: '',
          };
        }
        return { exitCode: 0, stdout: 'OK', stderr: '' };
      },
    });

    const dryRes = (await client.callTool({
      name: 'hestia_guided_hardening_apply',
      arguments: { profile: 'public_hosting', hardenProfile: 'all' },
    })) as CallToolResult;
    expect(dryRes.isError).not.toBe(true);
    const drySc = dryRes.structuredContent as {
      dryRun: boolean;
      plannedActions: Array<{ scriptName: string; commandPreview: string; installed: boolean }>;
      confirmationToken: string;
    };
    expect(drySc.dryRun).toBe(true);
    expect(drySc.plannedActions.some((a) => a.scriptName === 'v-harden-server')).toBe(true);
    expect(drySc.plannedActions.some((a) => a.scriptName === 'v-optimize-logrotate')).toBe(true);
    expect(executed.some((c) => c === "/usr/local/hestia/bin/v-harden-server '--all'")).toBe(false);
    expect(executed.some((c) => c === '/usr/local/hestia/bin/v-optimize-logrotate')).toBe(false);

    const noConfirm = (await client.callTool({
      name: 'hestia_guided_hardening_apply',
      arguments: { profile: 'public_hosting', hardenProfile: 'all', dry_run: false },
    })) as CallToolResult;
    expect(noConfirm.isError).toBe(true);
    expect((noConfirm.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'CONFIRMATION_REQUIRED',
    );

    const execRes = (await client.callTool({
      name: 'hestia_guided_hardening_apply',
      arguments: {
        profile: 'public_hosting',
        hardenProfile: 'all',
        dry_run: false,
        confirm: true,
        confirmationToken: drySc.confirmationToken,
      },
    })) as CallToolResult;
    expect(execRes.isError).not.toBe(true);
    expect(executed.some((c) => c.includes("/usr/local/hestia/bin/v-harden-server '--all'"))).toBe(true);
    expect(executed.some((c) => c.includes('/usr/local/hestia/bin/v-optimize-logrotate'))).toBe(true);
  });

  it('builds safe APT security upgrade and bounded bulk cleanup commands and enforces Ultra confirmation', async () => {
    const aptSecCmd = buildHostMutationCommand(
      {
        kind: 'apt_security_upgrade',
        targetId: 'default',
        mode: 'security_only',
        timeoutMs: 60_000,
        maxOutputBytes: 65_536,
      },
      'direct',
    );
    expect(aptSecCmd.preview).toContain('dpkg --audit');
    expect(aptSecCmd.preview).toContain('unattended-upgrade');
    expect(aptSecCmd.command).toContain('--audit');
    expect(aptSecCmd.command).toContain('apt-get update');
    expect(aptSecCmd.command).toContain('DEBIAN_FRONTEND=noninteractive');
    expect(aptSecCmd.command).toContain('unattended-upgrade');
    expect(aptSecCmd.command).toContain('UNATTENDED_UPGRADE_REQUIRED');
    expect(aptSecCmd.command).toContain('REBOOT_REQUIRED_PKGS');
    expect(aptSecCmd.command).toContain('is-active');

    const aptSafeCmd = buildHostMutationCommand(
      {
        kind: 'apt_security_upgrade',
        targetId: 'default',
        mode: 'safe_upgrade',
        timeoutMs: 60_000,
        maxOutputBytes: 65_536,
      },
      'direct',
    );
    expect(aptSafeCmd.command).toContain('apt-get update');
    expect(aptSafeCmd.command).toContain('DEBIAN_FRONTEND=noninteractive');
    expect(aptSafeCmd.command).toContain('--force-confdef');
    expect(aptSafeCmd.command).toContain('--force-confold');
    expect(aptSafeCmd.command).toContain('is-active');

    const cleanupCmd = buildHostMutationCommand(
      {
        kind: 'ultra_bulk_cleanup',
        targetId: 'default',
        actions: [
          'apt_clean',
          'apt_autoremove',
          'journal_vacuum',
          'stale_backup_tmp',
          'stale_ssl_tmp',
          'stale_php_sessions',
          'empty_wp_debug_logs',
          'hst_backups_retention',
        ],
        vacuumTime: '7d',
        hstBackupsKeep: 3,
        timeoutMs: 60_000,
        maxOutputBytes: 65_536,
      },
      'direct',
    );
    expect(cleanupCmd.command).toContain('/usr/bin/apt-get clean');
    expect(cleanupCmd.command).toContain('/usr/bin/apt-get -y autoremove');
    expect(cleanupCmd.command).toContain('/usr/bin/journalctl --vacuum-time=7d');
    expect(cleanupCmd.command).toContain('find /backup -maxdepth 1 -mindepth 1');
    expect(cleanupCmd.command).toContain('/web/*/private');
    expect(cleanupCmd.command).toContain("sess_*");
    expect(cleanupCmd.command).toContain('wp-content/debug.log');
    expect(cleanupCmd.command).toContain('/root/hst_backups');
    expect(cleanupCmd.command).not.toMatch(/rm\s+-rf\s+\/(\s|$)/);

    expect(() =>
      buildHostMutationCommand(
        {
          kind: 'ultra_bulk_cleanup',
          targetId: 'default',
          actions: ['apt_clean'],
          user: '../root',
          timeoutMs: 60_000,
          maxOutputBytes: 65_536,
        },
        'direct',
      ),
    ).toThrow(/Invalid HestiaCP username/);

    const ultra = await setupProUltraClient({ mode: 'ultra', execMode: 'direct' });
    const aptDry = (await ultra.client.callTool({
      name: 'hestia_ultra_apt_security_upgrade',
      arguments: { mode: 'safe_upgrade' },
    })) as CallToolResult;
    expect(aptDry.isError).not.toBe(true);
    const aptDrySc = aptDry.structuredContent as {
      dryRun: boolean;
      posixCommandPreview: string;
      confirmationToken: string;
    };
    expect(aptDrySc.dryRun).toBe(true);
    expect(aptDrySc.posixCommandPreview).toContain('--force-confdef');
    expect(aptDrySc.posixCommandPreview).toContain('--force-confold');

    const aptExec = (await ultra.client.callTool({
      name: 'hestia_ultra_apt_security_upgrade',
      arguments: {
        mode: 'safe_upgrade',
        dry_run: false,
        confirm: true,
        confirmationToken: aptDrySc.confirmationToken,
      },
    })) as CallToolResult;
    expect(aptExec.isError).not.toBe(true);
    expect(ultra.executed.some((c) => c.includes('---PRE_DPKG_AUDIT---'))).toBe(true);

    const bulkDry = (await ultra.client.callTool({
      name: 'hestia_ultra_bulk_cleanup',
      arguments: { vacuumTime: '7d', hstBackupsKeep: 5 },
    })) as CallToolResult;
    expect(bulkDry.isError).not.toBe(true);
    const bulkDrySc = bulkDry.structuredContent as {
      dryRun: boolean;
      posixCommandPreview: string;
      confirmationToken: string;
    };
    expect(bulkDrySc.dryRun).toBe(true);
    expect(bulkDrySc.posixCommandPreview).not.toContain('apt_autoremove');
    expect(bulkDrySc.posixCommandPreview).toContain('hstBackupsKeep=5');

    const bulkExec = (await ultra.client.callTool({
      name: 'hestia_ultra_bulk_cleanup',
      arguments: {
        vacuumTime: '7d',
        hstBackupsKeep: 5,
        dry_run: false,
        confirm: true,
        confirmationToken: bulkDrySc.confirmationToken,
      },
    })) as CallToolResult;
    expect(bulkExec.isError).not.toBe(true);
    expect(ultra.executed.some((c) => c.includes('---BULK_HST_BACKUPS_RETENTION---'))).toBe(true);
  });

  it('maintains strict repository hygiene (zero em-dashes and zero private strings)', () => {
    const ownedFiles = [
      'src/transport/types.ts',
      'src/transport/ssh/host-commands.ts',
      'src/tools/host/pro-ultra-ops.ts',
      'src/tools/useful-tools/tools.ts',
      'src/protocol/tasks.ts',
      'tests/pro-ultra-ops.test.ts',
    ];
    const forbidden = [
      '\u2014',
      ['webxtek', 'scripts'].join('-'),
      ['ar', 'gos'].join(''),
      ['188', '245'].join('.'),
      ['x0', '78'].join(''),
    ];

    for (const relPath of ownedFiles) {
      const content = readFileSync(path.resolve(process.cwd(), relPath), 'utf8');
      for (const token of forbidden) {
        expect(content.toLowerCase()).not.toContain(token.toLowerCase());
      }
    }
  });
});
