import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { McpServer } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { getHestiaExitCode } from '../src/catalog/exit-codes.js';
import type { ApiTargetConfig, SshTargetConfig } from '../src/config/env.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import { createDefaultPlatformProfile } from '../src/platform/profile.js';
import type { TargetPolicy } from '../src/security/types.js';
import { createHestiaExecutor } from '../src/tools/executor.js';
import {
  HOST_ACCESS_TOOL_COUNT,
  parseAccessInventoryOutput,
  registerHostAccessInventoryTool,
} from '../src/tools/host/access-inventory.js';
import {
  BACKUP_FRESHNESS_TOOL_COUNT,
  parseBackupMountDf,
  registerBackupFreshnessTool,
} from '../src/tools/host/backup-freshness.js';
import {
  classifyHttpHeadExposure,
  DOCROOT_EXPOSURE_TOOL_COUNT,
  registerDocrootExposureTool,
} from '../src/tools/host/docroot-exposure.js';
import {
  HOST_TUNING_TOOL_COUNT,
  parseTuningAdvisorOutput,
  registerHostTuningAdvisorTool,
} from '../src/tools/host/tuning-advisor.js';
import { SshHestiaTransport, type SshCommandRunner } from '../src/transport/ssh-transport.js';
import { OPS_PROBE_IDS } from '../src/transport/ssh/ops-probes.js';
import { getSshProbe } from '../src/transport/ssh/probe-registry.js';
import type { ExecutionRequest, ExecutionResult, HestiaTransport } from '../src/transport/types.js';
import {
  buildPlatformProbeOutput,
  DISTRO_FIXTURES,
  loadAllDistroFixtures,
} from './platform/fixtures-index.js';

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

describe('Operational intelligence tools', () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      if (fn) await fn();
    }
  });

  async function setupOpsTools(
    handler: (cmd: string) => { exitCode: number; stdout: string; stderr: string },
    sshExecMode: 'sudo' | 'direct' = 'sudo',
  ) {
    const executed: string[] = [];
    const profileOut = buildPlatformProbeOutput(DISTRO_FIXTURES['debian-12']);
    const runner: SshCommandRunner = async (_file, argv) => {
      const cmd = argv[argv.length - 1] ?? '';
      executed.push(cmd);
      if (cmd.includes('---OS_RELEASE---')) {
        return { exitCode: 0, stdout: profileOut, stderr: '' };
      }
      if (cmd.includes('hestia.conf') && cmd.includes("grep -E '^VERSION='")) {
        return { exitCode: 0, stdout: "VERSION='1.10.10'\n", stderr: '' };
      }
      return handler(cmd);
    };

    const target = makeSshTarget(sshExecMode);
    const registry = new TargetRegistry(target.policy, [target]);
    const executor = createHestiaExecutor({
      registry,
      transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
    });

    const server = new McpServer(
      { name: 'ops-tools-test', version: '0.8.0' },
      { capabilities: { tools: { listChanged: false } } },
    );
    registerDocrootExposureTool(server, executor);
    registerHostAccessInventoryTool(server, executor);
    registerHostTuningAdvisorTool(server, executor);
    registerBackupFreshnessTool(server, executor);

    const client = new Client({ name: 'ops-tools-client', version: '0.8.0' });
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

  it('exports exact tool counts and registers all 4 tools as read-only', async () => {
    expect(DOCROOT_EXPOSURE_TOOL_COUNT).toBe(1);
    expect(HOST_ACCESS_TOOL_COUNT).toBe(1);
    expect(HOST_TUNING_TOOL_COUNT).toBe(1);
    expect(BACKUP_FRESHNESS_TOOL_COUNT).toBe(1);

    const { client } = await setupOpsTools(() => ({ exitCode: 0, stdout: '', stderr: '' }));
    const listed = await client.listTools();
    expect(listed.tools.map((t) => t.name).sort()).toEqual([
      'hestia_backup_freshness',
      'hestia_docroot_exposure_scan',
      'hestia_host_access_inventory',
      'hestia_host_tuning_advisor',
    ]);
    for (const tool of listed.tools) {
      expect(tool.annotations?.readOnlyHint).toBe(true);
      expect(tool.annotations?.destructiveHint).toBe(false);
    }
  });

  it('hestia_docroot_exposure_scan uses metadata only, pins HTTP HEAD via v-list-sys-ips (zero SSRF), and classifies exposure', async () => {
    expect(classifyHttpHeadExposure(200)).toBe('exposed');
    expect(classifyHttpHeadExposure(403)).toBe('present-but-blocked');
    expect(classifyHttpHeadExposure(404)).toBe('present-but-blocked');
    expect(classifyHttpHeadExposure(0)).toBe('not-probed');
    expect(classifyHttpHeadExposure(null)).toBe('not-probed');

    const { client, executed } = await setupOpsTools((cmd) => {
      if (cmd.includes('v-list-sys-ips')) {
        return { exitCode: 0, stdout: JSON.stringify({ '198.51.100.10': {} }), stderr: '' };
      }
      if (cmd.includes('v-list-users')) {
        return { exitCode: 0, stdout: JSON.stringify({ alice: {}, bob: {} }), stderr: '' };
      }
      if (cmd.includes("v-list-web-domains 'alice'")) {
        return {
          exitCode: 0,
          stdout: JSON.stringify({ 'app.example.test': { IP: '198.51.100.10' } }),
          stderr: '',
        };
      }
      if (cmd.includes("v-list-web-domains 'bob'")) {
        return {
          exitCode: 0,
          // Unlisted external IP must fall back to 127.0.0.1 (SSRF guard)
          stdout: JSON.stringify({ 'spoofed.example.test': { IP: '169.254.169.254' } }),
          stderr: '',
        };
      }
      if (cmd.includes('---DOCROOT:')) {
        return {
          exitCode: 0,
          stdout: [
            '---DOCROOT:alice:app.example.test---',
            'EXISTS=1',
            'FILE|.env|640|alice:alice|512',
            'FILE|backup.sql|644|alice:alice|40960',
            'ROOT|cache/rootfile.php|644|root:root|120',
            'HTACCESS|.htaccess|666|alice:alice|250',
            '---DOCROOT:bob:spoofed.example.test---',
            'EXISTS=1',
            'FILE|.git/HEAD|644|bob:bob|23',
          ].join('\n'),
          stderr: '',
        };
      }
      if (cmd.includes('---HEAD:0---')) {
        return {
          exitCode: 0,
          stdout: [
            '---HEAD:0---',
            'HTTP/2 200',
            '__HTTP_CODE__200',
            '---HEAD:1---',
            'HTTP/2 403',
            '__HTTP_CODE__403',
            '---HEAD:2---',
            'HTTP/2 404',
            '__HTTP_CODE__404',
          ].join('\n'),
          stderr: '',
        };
      }
      return { exitCode: 0, stdout: '', stderr: '' };
    });

    const res = await client.callTool({
      name: 'hestia_docroot_exposure_scan',
      arguments: {},
    });
    expect(res.isError).not.toBe(true);
    const sc = res.structuredContent as {
      ok: boolean;
      summary: { total: number; critical: number; high: number; medium: number; exposed: number; blocked: number };
      scannedDomains: Array<{ domain: string; resolvedIp: string; fallbackUsed: boolean }>;
      findings: Array<{ domain: string; path: string; httpStatus: string; httpCode: number | null }>;
    };
    expect(sc.ok).toBe(true);
    expect(sc.summary).toEqual({
      total: 5,
      critical: 2,
      high: 2,
      medium: 1,
      exposed: 1,
      blocked: 2,
    });
    expect(sc.scannedDomains.find((d) => d.domain === 'app.example.test')).toMatchObject({
      resolvedIp: '198.51.100.10',
      fallbackUsed: false,
    });
    expect(sc.scannedDomains.find((d) => d.domain === 'spoofed.example.test')).toMatchObject({
      resolvedIp: '127.0.0.1',
      fallbackUsed: true,
    });
    expect(sc.findings.find((f) => f.path === '.env')?.httpStatus).toBe('exposed');
    expect(sc.findings.find((f) => f.path === 'backup.sql')?.httpStatus).toBe('present-but-blocked');
    expect(sc.findings.find((f) => f.path === '.git/HEAD')?.httpStatus).toBe('present-but-blocked');

    const headCmd = executed.find((c) => c.includes('---HEAD:0---')) ?? '';
    expect(headCmd).toContain('curl -sS -I');
    expect(headCmd).toContain('--max-time 3');
    expect(headCmd).toContain('--max-redirs 0');
    expect(headCmd).toContain("app.example.test:443:198.51.100.10");
    expect(headCmd).toContain("spoofed.example.test:443:127.0.0.1");
    expect(headCmd).not.toContain('169.254.169.254');

    // Never read file contents in scan commands
    const scanCmd = executed.find((c) => c.includes('---DOCROOT:')) ?? '';
    expect(scanCmd).not.toContain('cat ');
    expect(scanCmd).not.toContain('head -c');
    expect(JSON.stringify(res)).not.toContain('DB_PASSWORD=');

    const noHttpRes = await client.callTool({
      name: 'hestia_docroot_exposure_scan',
      arguments: { confirmHttp: false },
    });
    const noHttpSc = noHttpRes.structuredContent as {
      findings: Array<{ httpStatus: string }>;
    };
    expect(noHttpSc.findings.every((f) => f.httpStatus === 'not-probed')).toBe(true);
  });

  it('hestia_host_access_inventory detects key reuse, missing from=, UID 0, inactive accounts, and ban cross-refs across all 5 distro fixtures', async () => {
    for (const fixture of loadAllDistroFixtures()) {
      const parsed = parseAccessInventoryOutput({
        rawStdout: [
          '---PASSWD---',
          fixture.passwdLines,
          'backdoor:x:0:0:extra:/root:/bin/bash',
          'staleuser:x:1010:1010::/home/staleuser:/bin/bash',
          '---GROUPS---',
          'sudo:x:27:hestia-mcp,ubuntu',
          'adm:x:4:syslog,hestia-mcp',
          '---LASTLOG---',
          'Username         Port     From             Latest',
          'root             pts/0    198.51.100.2     Thu Dec  3 10:00:00 +0000 2026',
          'staleuser        pts/1    198.51.100.3     Mon Jan  1 09:00:00 +0000 2024',
          '---SSH_KEYS---',
          'root|0|256 SHA256:SharedKeyFingerprint1234567890abcdef12345678 ops@admin (ED25519)',
          'staleuser|1|256 SHA256:SharedKeyFingerprint1234567890abcdef12345678 ops@admin (ED25519)',
          '---FAILED_AUTH_IPS---',
          '42 203.0.113.77',
          '15 198.51.100.99',
          '---FAIL2BAN_BANS---',
          'sshd=203.0.113.77',
          '---CROWDSEC_DECISIONS---',
          '[{"id":1,"value":"198.51.100.99","type":"ban"}]',
        ].join('\n'),
        secrets: [],
        hestiaUsers: new Set(['admin']),
        inactiveDaysThreshold: 90,
        nowMs: Date.parse('2026-12-03T12:00:00Z'),
      });

      expect(parsed.users.length, fixture.id).toBeGreaterThan(0);
      expect(parsed.uidZeroAccounts).toEqual(['root', 'backdoor']);
      expect(parsed.reusedFingerprints).toEqual([
        {
          sha256Fingerprint: 'SHA256:SharedKeyFingerprint1234567890abcdef12345678',
          users: ['root', 'staleuser'],
        },
      ]);
      expect(parsed.keysWithoutFromRestrictionCount).toBe(1);
      expect(parsed.inactiveAccounts).toContain('staleuser');
      expect(parsed.failedAuthIps).toEqual([
        { ip: '203.0.113.77', failedAttempts: 42, alreadyBanned: true, bannedBy: ['fail2ban:sshd'] },
        { ip: '198.51.100.99', failedAttempts: 15, alreadyBanned: true, bannedBy: ['crowdsec'] },
      ]);
    }

    const { client } = await setupOpsTools((cmd) => {
      if (cmd.includes('v-list-users')) {
        return { exitCode: 0, stdout: JSON.stringify({ admin: {} }), stderr: '' };
      }
      if (cmd.includes('---PASSWD---')) {
        return {
          exitCode: 0,
          stdout: [
            '---PASSWD---',
            DISTRO_FIXTURES['ubuntu-26.04'].passwdLines,
            '---GROUPS---',
            'sudo:x:27:hestia-mcp,ubuntu',
            '---LASTLOG---',
            'LASTLOG_UNAVAILABLE',
            '---SSH_KEYS---',
            'root|0|256 SHA256:OnlyFingerprintHere1234567890abcdef12345678 admin@host (ED25519)',
            '---FAILED_AUTH_IPS---',
            '19 203.0.113.200',
            '---FAIL2BAN_BANS---',
            'FAIL2BAN_UNAVAILABLE',
            '---CROWDSEC_DECISIONS---',
            'CROWDSEC_NOT_INSTALLED',
          ].join('\n'),
          stderr: '',
        };
      }
      return { exitCode: 0, stdout: '', stderr: '' };
    });

    const res = await client.callTool({
      name: 'hestia_host_access_inventory',
      arguments: {},
    });
    expect(res.isError).not.toBe(true);
    expect(res.structuredContent).toMatchObject({
      ok: true,
      unbannedTopAttackersCount: 1,
      keysWithoutFromRestrictionCount: 1,
    });
    const serialized = JSON.stringify(res);
    expect(serialized).not.toContain('AAAAC3NzaC1');
    expect(serialized).not.toContain('BEGIN OPENSSH PRIVATE KEY');
  });

  it('hestia_host_tuning_advisor calculates PHP-FPM max_children, MariaDB buffer pool, swap/OOM, and NTP recommendations', async () => {
    const parsed = parseTuningAdvisorOutput([
      '---MEM---',
      '               total        used        free      shared  buff/cache   available',
      'Mem:            4096        2400         300          40        1396        1400',
      'Swap:              0           0           0',
      '---MEMINFO---',
      '---PHP_RSS---',
      'php-fpm8.3|10|512000',
      '---PHP_POOLS---',
      'VERSION_POOLS|8.3|4',
      '/etc/php/8.3/fpm/pool.d/site.conf:pm.max_children = 80',
      '---PHP_LOG_HITS---',
      '/var/log/php8.3-fpm.log=7',
      '---MARIADB_CONFIG---',
      'innodb_buffer_pool_size = 128M',
      '---MARIADB_DATA_MB---',
      '640\t/var/lib/mysql',
      '---MARIADB_STATUS---',
      'Innodb_buffer_pool_read_requests\t1000',
      'Innodb_buffer_pool_reads\t100',
      'Threads_connected\t12',
      'Max_used_connections\t30',
      '---SWAPPINESS---',
      '60',
      '---OOM---',
      '2026-12-03T03:00:00Z host kernel: Out of memory: Killed process 1234 (php-fpm8.3)',
      '---TIME---',
      'NTPSynchronized=no',
      'Timezone=UTC',
    ].join('\n'));

    expect(parsed.memory).toMatchObject({
      totalMb: 4096,
      availableMb: 1400,
      swapTotalMb: 0,
      swappiness: 60,
    });
    expect(parsed.phpFpm[0]).toMatchObject({
      version: '8.3',
      workerCount: 10,
      avgRssMb: 50,
      poolCount: 4,
      configuredMaxChildren: 80,
      maxChildrenHits: 7,
      confidence: 'high',
    });
    expect(parsed.phpFpm[0]?.recommendedMaxChildren).toBeGreaterThan(2);
    expect(parsed.mariadb).toMatchObject({
      configuredBufferPoolMb: 128,
      observedDataMb: 640,
      bufferPoolHitRatioPct: 90,
      recommendedBufferPoolMb: 832,
    });
    expect(parsed.oom.recentEventsCount).toBe(1);
    expect(parsed.timeSync.ntpSynchronized).toBe(false);
    expect(parsed.recommendations.map((r) => r.area)).toEqual([
      'php_fpm',
      'mariadb',
      'swap',
      'oom',
      'ntp',
    ]);

    const { client } = await setupOpsTools((cmd) => {
      if (cmd.includes('---MEM---')) {
        return {
          exitCode: 0,
          stdout: [
            '---MEM---',
            'Mem: 2048 800 500 10 748 1100',
            'Swap: 1024 0 1024',
            '---MEMINFO---',
            '---PHP_RSS---',
            '---PHP_POOLS---',
            '---PHP_LOG_HITS---',
            '---MARIADB_CONFIG---',
            '---MARIADB_DATA_MB---',
            '---MARIADB_STATUS---',
            '---SWAPPINESS---',
            '10',
            '---OOM---',
            '---TIME---',
            'NTPSynchronized=yes',
            'Timezone=UTC',
          ].join('\n'),
          stderr: '',
        };
      }
      return { exitCode: 0, stdout: '', stderr: '' };
    });

    const res = await client.callTool({ name: 'hestia_host_tuning_advisor', arguments: {} });
    expect(res.isError).not.toBe(true);
    expect(res.structuredContent).toMatchObject({
      ok: true,
      timeSync: { ntpSynchronized: true, timezone: 'UTC' },
      dovecot: { imapMaxUseripConnections: null, useripExceededHits: 0 },
      recommendations: [],
    });

    const doveExceeded = parseTuningAdvisorOutput([
      '---MEM---',
      'Mem: 4096 1200 1000 10 1896 2400',
      'Swap: 2048 0 2048',
      '---SWAPPINESS---',
      '10',
      '---TIME---',
      'NTPSynchronized=yes',
      'Timezone=UTC',
      '---DOVECOT---',
      'mail_max_userip_connections = 10',
      'USERIP_EXCEEDED_HITS=42',
    ].join('\n'));
    expect(doveExceeded.dovecot).toEqual({
      imapMaxUseripConnections: 10,
      useripExceededHits: 42,
    });
    expect(doveExceeded.recommendations).toHaveLength(1);
    expect(doveExceeded.recommendations[0]).toMatchObject({
      area: 'dovecot',
      severity: 'high',
      confidence: 'high',
    });

    const doveHealthy = parseTuningAdvisorOutput([
      '---MEM---',
      'Mem: 4096 1200 1000 10 1896 2400',
      'Swap: 2048 0 2048',
      '---SWAPPINESS---',
      '10',
      '---TIME---',
      'NTPSynchronized=yes',
      'Timezone=UTC',
      '---DOVECOT---',
      'mail_max_userip_connections = 30',
      'USERIP_EXCEEDED_HITS=0',
    ].join('\n'));
    expect(doveHealthy.dovecot).toEqual({
      imapMaxUseripConnections: 30,
      useripExceededHits: 0,
    });
    expect(doveHealthy.recommendations).toEqual([]);
  });

  it('hestia_backup_freshness parses GNU/uutils df -Pm, classifies local vs off-host, flags zero backups, and forecasts days until full', async () => {
    const gnuDf = parseBackupMountDf([
      'Filesystem     1048576-blocks  Used Available Capacity Mounted on',
      '/dev/vdb1               10000  4000      6000      40% /backup',
    ]);
    expect(gnuDf).toEqual({
      mount: '/backup',
      totalMb: 10000,
      usedMb: 4000,
      availableMb: 6000,
      usePercent: 40,
    });

    const uutilsDf = parseBackupMountDf([
      'Filesystem     1M-blocks     Used  Available Capacity Mounted on',
      '/dev/vdb1         10000     7000       3000      70% /backup',
    ]);
    expect(uutilsDf).toEqual({
      mount: '/backup',
      totalMb: 10000,
      usedMb: 7000,
      availableMb: 3000,
      usePercent: 70,
    });

    const { client } = await setupOpsTools((cmd) => {
      if (cmd.includes('---BACKUP_CONF---')) {
        return {
          exitCode: 0,
          stdout: [
            '---BACKUP_CONF---',
            "BACKUP_SYSTEM='local'",
            '---BACKUP_DF---',
            'Filesystem     1048576-blocks  Used Available Capacity Mounted on',
            '/dev/vdb1               10000  4000      6000      40% /backup',
            '---BACKUP_VERIFY_STATUS---',
            'status=OK',
            'backend=restic',
            '---TOOLKIT_FLAGS---',
            'RESTIC_MANAGER=1',
            'VERIFY_BACKUPS=1',
            'RESTIC_CONF=1',
          ].join('\n'),
          stderr: '',
        };
      }
      if (cmd.includes('v-restic-manager')) {
        return { exitCode: 0, stdout: 'latest_snapshot=abc12345\nstatus=healthy\n', stderr: '' };
      }
      if (cmd.includes('v-list-users')) {
        return { exitCode: 0, stdout: JSON.stringify({ alice: {}, bob: {}, charlie: {} }), stderr: '' };
      }
      if (cmd.includes("v-list-user-backups 'alice'")) {
        return {
          exitCode: 0,
          stdout: JSON.stringify({
            'alice.2026-12-03_04-00-00.tar': {
              DATE: '2026-12-03',
              TIME: '04:00:00',
              SIZE: '1000',
              TYPE: 'local',
            },
          }),
          stderr: '',
        };
      }
      if (cmd.includes("v-list-user-backups 'bob'")) {
        return { exitCode: 0, stdout: JSON.stringify({}), stderr: '' };
      }
      if (cmd.includes("v-list-user-backups-restic 'bob'")) {
        return {
          exitCode: 0,
          stdout: JSON.stringify({
            snap1: { DATE: '2026-12-02', TIME: '05:00:00' },
          }),
          stderr: '',
        };
      }
      if (cmd.includes("v-list-user-backups 'charlie'") || cmd.includes("v-list-user-backups-restic 'charlie'")) {
        return { exitCode: 0, stdout: JSON.stringify({}), stderr: '' };
      }
      if (cmd.includes("v-list-user-backups-restic 'alice'")) {
        return { exitCode: 0, stdout: JSON.stringify({}), stderr: '' };
      }
      return { exitCode: 0, stdout: '{}', stderr: '' };
    });

    const res = await client.callTool({
      name: 'hestia_backup_freshness',
      arguments: { rpoWarningHours: 48 },
    });
    expect(res.isError).not.toBe(true);
    const sc = res.structuredContent as {
      ok: boolean;
      offHostConfigured: boolean;
      storage: { availableMb: number; observedDailyGrowthMb: number; daysUntilBackupFull: number };
      summary: { usersWithZeroBackups: string[]; offHostUsers: string[]; localOnlyUsers: string[] };
    };
    expect(sc.ok).toBe(true);
    expect(sc.offHostConfigured).toBe(true);
    expect(sc.summary.usersWithZeroBackups).toEqual(['charlie']);
    expect(sc.summary.localOnlyUsers).toEqual(['alice']);
    expect(sc.summary.offHostUsers).toEqual(['bob']);
    expect(sc.storage.availableMb).toBe(6000);
    expect(sc.storage.observedDailyGrowthMb).toBe(1000);
    expect(sc.storage.daysUntilBackupFull).toBe(6);
  });

  it('rejects REST API targets cleanly across all 4 SSH-only ops tools', async () => {
    const apiTarget = makeApiTarget();
    const registry = new TargetRegistry(apiTarget.policy, [apiTarget]);
    const executor = createHestiaExecutor({
      registry,
      transportFactory: () =>
        ({
          kind: 'api',
          targetId: 'default',
          async detectVersion() {
            return '1.10.10';
          },
          async execute(req: ExecutionRequest): Promise<ExecutionResult> {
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
        }) satisfies HestiaTransport,
    });
    const server = new McpServer(
      { name: 'ops-api-test', version: '0.8.0' },
      { capabilities: { tools: { listChanged: false } } },
    );
    registerDocrootExposureTool(server, executor);
    registerHostAccessInventoryTool(server, executor);
    registerHostTuningAdvisorTool(server, executor);
    registerBackupFreshnessTool(server, executor);
    const client = new Client({ name: 'ops-api-client', version: '0.8.0' });
    const [cTx, sTx] = InMemoryTransport.createLinkedPair();
    await server.connect(sTx);
    await client.connect(cTx);
    cleanups.push(async () => {
      await client.close();
      await server.close();
      await executor.close();
    });

    for (const toolName of [
      'hestia_docroot_exposure_scan',
      'hestia_host_access_inventory',
      'hestia_host_tuning_advisor',
      'hestia_backup_freshness',
    ]) {
      const res = await client.callTool({ name: toolName, arguments: {} });
      expect(res.isError, toolName).toBe(true);
      expect((res.structuredContent as { reasonCode: string }).reasonCode).toBe(
        'SSH_TRANSPORT_REQUIRED',
      );
    }
  });

  it('builds valid POSIX shell syntax for exim limit status and wp salt hashes probes', () => {
    const profile = createDefaultPlatformProfile();
    const eximProbe = getSshProbe(OPS_PROBE_IDS.eximLimitStatus);
    const wpSaltProbe = getSshProbe(OPS_PROBE_IDS.wpSaltHashes);
    expect(eximProbe).toBeDefined();
    expect(wpSaltProbe).toBeDefined();

    for (const execMode of ['sudo', 'direct'] as const) {
      const eximCmd = eximProbe!.buildCommand({}, profile, {
        execMode,
        binDir: '/usr/local/hestia/bin',
      });
      expect(eximCmd).not.toContain(';;');
      expect(eximCmd).toContain(
        'if [ -f /etc/exim4/exim4.conf.template ]; then echo "TEMPLATE_EXISTS=yes"; ',
      );
      expect(eximCmd).toContain('else echo "TEMPLATE_EXISTS=no"; fi; echo \'---MESSAGE_SIZE_LIMIT---\'');

      const wpSaltCmd = wpSaltProbe!.buildCommand({}, profile, {
        execMode,
        binDir: '/usr/local/hestia/bin',
      });
      expect(wpSaltCmd).not.toContain(';;');
      expect(wpSaltCmd).toContain("echo '---WP_SALTS---'; c=0; for f in ");
      expect(wpSaltCmd).not.toContain("echo '---WP_SALTS---' c=0");
    }
  });
});
