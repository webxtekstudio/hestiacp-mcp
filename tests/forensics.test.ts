import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { McpServer } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { getHestiaExitCode } from '../src/catalog/exit-codes.js';
import type { ApiTargetConfig, SshTargetConfig } from '../src/config/env.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import { REDACTED_MARKER } from '../src/security/redact.js';
import type { TargetPolicy } from '../src/security/types.js';
import { createHestiaExecutor } from '../src/tools/executor.js';
import { FORENSICS_TOOL_COUNT, registerForensicsTools } from '../src/tools/forensics.js';
import { SshHestiaTransport, type SshCommandRunner } from '../src/transport/ssh-transport.js';
import type { ExecutionRequest, ExecutionResult, HestiaTransport } from '../src/transport/types.js';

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
    policy: makePolicy(),
  };
}

function makeApiTarget(): ApiTargetConfig {
  return {
    id: 'default',
    transport: 'api',
    apiUrl: 'https://panel.example.test:8083',
    accessKey: 'api-access-key-secret',
    secretKey: 'api-secret-key-secret',
    expectedVersion: '1.10.10',
    policy: makePolicy(),
  };
}

describe('forensics read-only tools', () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      if (fn) await fn();
    }
  });

  async function setupSshForensics(
    handler: (cmd: string) => { exitCode: number; stdout: string; stderr: string },
  ) {
    const executed: string[] = [];
    const runner: SshCommandRunner = async (_file, argv) => {
      const cmd = argv[argv.length - 1] ?? '';
      executed.push(cmd);
      if (cmd.includes('hestia.conf')) {
        return { exitCode: 0, stdout: "VERSION='1.10.10'\n", stderr: '' };
      }
      return handler(cmd);
    };

    const target = makeSshTarget();
    const registry = new TargetRegistry(target.policy, [target]);
    const executor = createHestiaExecutor({
      registry,
      transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
    });
    const server = new McpServer(
      { name: 'forensics-test', version: '0.6.0' },
      { capabilities: { tools: { listChanged: false } } },
    );
    registerForensicsTools(server, executor);

    const client = new Client({ name: 'forensics-client', version: '0.6.0' });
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

  async function setupApiForensics() {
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
      { name: 'forensics-api-test', version: '0.6.0' },
      { capabilities: { tools: { listChanged: false } } },
    );
    registerForensicsTools(server, executor);

    const client = new Client({ name: 'forensics-api-client', version: '0.6.0' });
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

  it('registers all 11 forensics tools with readOnlyHint annotations', async () => {
    const { client } = await setupSshForensics(() => ({ exitCode: 0, stdout: '', stderr: '' }));
    const listed = await client.listTools();
    expect(listed.tools).toHaveLength(FORENSICS_TOOL_COUNT);
    expect(listed.tools.map((t) => t.name).sort()).toEqual([
      'hestia_cross_log_correlate',
      'hestia_crowdsec_status',
      'hestia_docroot_exposure_scan',
      'hestia_fail2ban_jails',
      'hestia_php_error_digest',
      'hestia_php_fpm_status',
      'hestia_search_logs',
      'hestia_security_posture',
      'hestia_web_attack_digest',
      'hestia_web_template_audit',
      'hestia_wordpress_audit',
    ]);
    for (const tool of listed.tools) {
      expect(tool.annotations?.readOnlyHint).toBe(true);
      expect(tool.annotations?.destructiveHint).toBe(false);
    }
  });

  it('hestia_search_logs uses fixed-string grep, validates inputs, redacts secrets, and frames output', async () => {
    const { client, executed } = await setupSshForensics((cmd) => {
      if (cmd.includes('/var/log/fail2ban.log')) {
        return {
          exitCode: 0,
          stdout: '2026-12-03 Ban 192.0.2.55 token=super_secret_val\n',
          stderr: '',
        };
      }
      if (cmd.includes('/usr/local/hestia/log/system.log')) {
        return { exitCode: 1, stdout: '', stderr: '' };
      }
      return { exitCode: 0, stdout: '', stderr: '' };
    });

    const res = await client.callTool({
      name: 'hestia_search_logs',
      arguments: {
        query: '192.0.2.55',
        logIds: ['fail2ban', 'hestia-system'],
        maxMatchesPerLog: 10,
      },
    });
    expect(res.isError).not.toBe(true);
    const sc = res.structuredContent as {
      ok: boolean;
      totalMatches: number;
      searchedLogs: Array<{ logId: string; ok: boolean; matchCount: number }>;
    };
    expect(sc.ok).toBe(true);
    expect(sc.totalMatches).toBe(1);
    expect(sc.searchedLogs.find((l) => l.logId === 'hestia-system')).toMatchObject({
      ok: true,
      matchCount: 0,
    });
    const text = res.content[0]?.type === 'text' ? res.content[0].text : '';
    expect(text).toContain('[UNTRUSTED DATA]');
    expect(text).not.toContain('super_secret_val');
    expect(text).toContain(REDACTED_MARKER);
    expect(
      executed
        .filter((c) => !c.includes('hestia.conf'))
        .every((c) => !c.includes('grep -E') && !c.includes('grep -P')),
    ).toBe(true);

    const missingDomain = await client.callTool({
      name: 'hestia_search_logs',
      arguments: { query: 'timeout', logIds: ['domain-access'] },
    });
    expect(missingDomain.isError).toBe(true);
    expect((missingDomain.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'INVALID_ARGUMENTS',
    );

    const badQuery = await client.callTool({
      name: 'hestia_search_logs',
      arguments: { query: 'bad\nquery' },
    });
    expect(badQuery.isError).toBe(true);

    const { client: apiClient } = await setupApiForensics();
    const apiDenied = await apiClient.callTool({
      name: 'hestia_search_logs',
      arguments: { query: 'timeout' },
    });
    expect(apiDenied.isError).toBe(true);
    expect((apiDenied.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'SSH_TRANSPORT_REQUIRED',
    );
  });

  it('hestia_search_logs in sudo mode avoids sudo grep and uses literal sudo tail -n 500 fallback for dovecot', async () => {
    const { client, executed } = await setupSshForensics((cmd) => {
      if (cmd.includes('/var/log/dovecot.log')) {
        return {
          exitCode: 0,
          stdout:
            'Dec 10 22:48:00 imap-login: Info: Disconnected: Maximum number of connections from user+IP exceeded (mail_max_userip_connections=10): user=<user@example.com>, rip=192.0.2.10\n',
          stderr: '',
        };
      }
      return { exitCode: 0, stdout: '', stderr: '' };
    });

    const res = await client.callTool({
      name: 'hestia_search_logs',
      arguments: {
        query: 'mail_max_userip_connections',
        logIds: ['dovecot'],
        maxMatchesPerLog: 25,
      },
    });
    expect(res.isError).not.toBe(true);
    const searchCmd = executed.find((c) => c.includes('/var/log/dovecot.log')) ?? '';
    expect(searchCmd).not.toContain('sudo -n /usr/bin/grep');
    expect(searchCmd).toContain("sudo -n /usr/bin/tail -n 500 -- '/var/log/dovecot.log'");
    expect(searchCmd).toContain("/usr/bin/grep -F -i -- 'mail_max_userip_connections'");
  });

  it('hestia_cross_log_correlate requires criteria and correlates logs, firewall bans, CrowdSec, and Fail2Ban', async () => {
    const { client } = await setupSshForensics((cmd) => {
      if (cmd.includes('/var/log/fail2ban.log')) {
        return { exitCode: 0, stdout: '2026-12-03 Ban 203.0.113.44\n', stderr: '' };
      }
      if (cmd.includes('/var/log/nginx/domains/example.com.log')) {
        return {
          exitCode: 0,
          stdout: '203.0.113.44 - - [03/Dec/2026] "POST /wp-login.php HTTP/1.1" 403 123\n',
          stderr: '',
        };
      }
      if (cmd.includes('v-list-firewall-ban')) {
        return {
          exitCode: 0,
          stdout: '{"1":{"IP":"203.0.113.44","CHAIN":"SSH"}}',
          stderr: '',
        };
      }
      if (cmd.includes('cscli')) {
        return {
          exitCode: 0,
          stdout: [
            '---DECISIONS---',
            '[{"id":1,"value":"203.0.113.44","type":"ban"}]',
            '---BOUNCERS---',
            '[]',
            '---ALERTS---',
            '[]',
          ].join('\n'),
          stderr: '',
        };
      }
      if (cmd.includes('fail2ban-client status')) {
        return {
          exitCode: 0,
          stdout: 'Status\n|- Number of jail:\t2\n`- Jail list:\tsshd, wordpress-xmlrpc\n',
          stderr: '',
        };
      }
      return { exitCode: 0, stdout: '', stderr: '' };
    });

    const missingCriteria = await client.callTool({
      name: 'hestia_cross_log_correlate',
      arguments: {},
    });
    expect(missingCriteria.isError).toBe(true);
    expect((missingCriteria.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'INVALID_ARGUMENTS',
    );

    const res = await client.callTool({
      name: 'hestia_cross_log_correlate',
      arguments: { ip: '203.0.113.44', domain: 'example.com' },
    });
    expect(res.isError).not.toBe(true);
    const sc = res.structuredContent as {
      ok: boolean;
      totalLogMatches: number;
      firewallBan: { checked: boolean; totalBans: number; matched: boolean };
      crowdsec: { installed: boolean; matchedDecisions: unknown[] };
      fail2ban: { available: boolean; jails: string[] };
    };
    expect(sc.ok).toBe(true);
    expect(sc.totalLogMatches).toBe(2);
    expect(sc.firewallBan).toEqual({ checked: true, totalBans: 1, matched: true });
    expect(sc.crowdsec.installed).toBe(true);
    expect(sc.crowdsec.matchedDecisions).toHaveLength(1);
    expect(sc.fail2ban).toEqual({ available: true, jails: ['sshd', 'wordpress-xmlrpc'] });
  });

  it('hestia_security_posture parses sshd, sysctl, ipv6GuardPresent, and APT upgrade counts', async () => {
    const { client } = await setupSshForensics(() => ({
      exitCode: 0,
      stdout: [
        '---SSHD---',
        'maxauthtries 3',
        'passwordauthentication no',
        'permitrootlogin prohibit-password',
        '---SYSCTL---',
        'net.ipv4.tcp_syncookies = 1',
        'fs.suid_dumpable = 0',
        '---IPV6_GUARD---',
        'table ip6 hestia_ipv6_guard {',
        '}',
        '---APT_UPGRADES---',
        'pending=4',
        'security=2',
      ].join('\n'),
      stderr: '',
    }));

    const res = await client.callTool({ name: 'hestia_security_posture', arguments: {} });
    expect(res.isError).not.toBe(true);
    expect(res.structuredContent).toMatchObject({
      ok: true,
      sshd: {
        maxauthtries: '3',
        passwordauthentication: 'no',
        permitrootlogin: 'prohibit-password',
      },
      sysctl: {
        'net.ipv4.tcp_syncookies': '1',
        'fs.suid_dumpable': '0',
      },
      ipv6GuardPresent: true,
      aptPendingUpgrades: 4,
      aptSecurityUpgrades: 2,
    });
  });

  it('hestia_crowdsec_status parses JSON sections and handles CROWDSEC_NOT_INSTALLED', async () => {
    const { client: notInstalledClient } = await setupSshForensics(() => ({
      exitCode: 0,
      stdout: 'CROWDSEC_NOT_INSTALLED\n',
      stderr: '',
    }));

    const missing = await notInstalledClient.callTool({
      name: 'hestia_crowdsec_status',
      arguments: {},
    });
    expect(missing.isError).not.toBe(true);
    expect(missing.structuredContent).toMatchObject({
      ok: true,
      installed: false,
      decisions: [],
      bouncers: [],
      alerts: [],
    });

    const { client } = await setupSshForensics(() => ({
      exitCode: 0,
      stdout: [
        '---DECISIONS---',
        '[{"id":10,"value":"192.0.2.88"}]',
        '---BOUNCERS---',
        '[{"name":"cs-firewall-bouncer","valid":true}]',
        '---ALERTS---',
        '[{"id":10,"scenario":"crowdsecurity/ssh-bf"}]',
      ].join('\n'),
      stderr: '',
    }));

    const active = await client.callTool({ name: 'hestia_crowdsec_status', arguments: {} });
    expect(active.isError).not.toBe(true);
    expect(active.structuredContent).toMatchObject({
      ok: true,
      installed: true,
      decisionsCount: 1,
      bouncersCount: 1,
      alertsCount: 1,
    });
  });

  it('hestia_fail2ban_jails lists jails, inspects a specific jail, and rejects invalid jail names', async () => {
    const { client } = await setupSshForensics((cmd) => {
      if (cmd.includes("status 'sshd'")) {
        return {
          exitCode: 0,
          stdout: [
            'Status for the jail: sshd',
            '|- Filter',
            '|  |- Currently failed:\t1',
            '|  `- Total failed:\t14',
            '`- Actions',
            '   |- Currently banned:\t2',
            '   |- Total banned:\t9',
            '   `- Banned IP list:\t192.0.2.10 203.0.113.20',
          ].join('\n'),
          stderr: '',
        };
      }
      return {
        exitCode: 0,
        stdout: 'Status\n|- Number of jail:\t2\n`- Jail list:\tsshd, exim-iptables\n',
        stderr: '',
      };
    });

    const listRes = await client.callTool({ name: 'hestia_fail2ban_jails', arguments: {} });
    expect(listRes.isError).not.toBe(true);
    expect(listRes.structuredContent).toMatchObject({
      ok: true,
      available: true,
      jailCount: 2,
      jails: ['sshd', 'exim-iptables'],
    });

    const jailRes = await client.callTool({
      name: 'hestia_fail2ban_jails',
      arguments: { jail: 'sshd' },
    });
    expect(jailRes.isError).not.toBe(true);
    expect(jailRes.structuredContent).toMatchObject({
      ok: true,
      jail: 'sshd',
      currentlyFailed: 1,
      totalFailed: 14,
      currentlyBanned: 2,
      totalBanned: 9,
      bannedIps: ['192.0.2.10', '203.0.113.20'],
    });

    const badJail = await client.callTool({
      name: 'hestia_fail2ban_jails',
      arguments: { jail: 'sshd;id' },
    });
    expect(badJail.isError).toBe(true);
    expect((badJail.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'INVALID_ARGUMENTS',
    );
  });

  it('hestia_php_fpm_status and hestia_web_attack_digest parse structured metrics', async () => {
    const { client } = await setupSshForensics((cmd) => {
      if (cmd.includes('---SERVICES---')) {
        return {
          exitCode: 0,
          stdout: [
            '---SERVICES---',
            'php8.3-fpm active',
            'php8.4-fpm active',
            '---PROCESSES---',
            '  5 php-fpm8.3',
            '  3 php-fpm8.4',
            '---INI---',
            '/etc/php/8.3/fpm/php.ini:memory_limit = 256M',
            '/etc/php/8.3/fpm/php.ini:max_execution_time = 60',
          ].join('\n'),
          stderr: '',
        };
      }
      if (cmd.includes('/var/log/nginx/domains/example.com.log')) {
        return {
          exitCode: 0,
          stdout: [
            '192.0.2.5 - - [03/Dec/2026] "POST /wp-login.php HTTP/1.1" 200 100',
            '192.0.2.5 - - [03/Dec/2026] "POST /xmlrpc.php HTTP/1.1" 403 100',
            '203.0.113.9 - - [03/Dec/2026] "GET / HTTP/1.1" 502 100',
          ].join('\n'),
          stderr: '',
        };
      }
      if (cmd.includes('---TOP_IPS---')) {
        return {
          exitCode: 0,
          stdout: [
            'total_lines=200',
            'status_5xx=4',
            'wp_login_hits=35',
            'xmlrpc_hits=12',
            '---TOP_IPS---',
            '35 192.0.2.5',
            '12 203.0.113.9',
          ].join('\n'),
          stderr: '',
        };
      }
      return { exitCode: 0, stdout: '', stderr: '' };
    });

    const phpRes = await client.callTool({ name: 'hestia_php_fpm_status', arguments: {} });
    expect(phpRes.isError).not.toBe(true);
    expect(phpRes.structuredContent).toMatchObject({
      ok: true,
      totalWorkers: 8,
      services: [
        { service: 'php8.3-fpm', state: 'active' },
        { service: 'php8.4-fpm', state: 'active' },
      ],
    });

    const globalDigest = await client.callTool({ name: 'hestia_web_attack_digest', arguments: {} });
    expect(globalDigest.isError).not.toBe(true);
    expect(globalDigest.structuredContent).toMatchObject({
      ok: true,
      scope: 'global',
      totalLines: 200,
      status5xx: 4,
      wpLoginHits: 35,
      xmlrpcHits: 12,
      topIps: [
        { count: 35, ip: '192.0.2.5' },
        { count: 12, ip: '203.0.113.9' },
      ],
    });

    const domainDigest = await client.callTool({
      name: 'hestia_web_attack_digest',
      arguments: { domain: 'example.com' },
    });
    expect(domainDigest.isError).not.toBe(true);
    expect(domainDigest.structuredContent).toMatchObject({
      ok: true,
      scope: 'domain',
      domain: 'example.com',
      totalLines: 3,
      status5xx: 1,
      wpLoginHits: 1,
      xmlrpcHits: 1,
    });
  });

  it('hestia_wordpress_audit evaluates WP metadata security checklist without reading file contents', async () => {
    const { client, executed } = await setupSshForensics((cmd) => {
      if (cmd.split(/[\s/'"]+/).some((token) => token === 'hardened.example.com')) {
        return {
          exitCode: 0,
          stdout: [
            '---XMLRPC---',
            'ssl_xmlrpc=1',
            'plain_xmlrpc=1',
            '---STAT---',
            'wp_config=640 opsuser:www-data',
            'htaccess=644 opsuser:opsuser',
            '---EXPOSED_FILES---',
            '---EXPOSED_COUNT---',
            '0',
            '---ROOT_OWNED_COUNT---',
            '0',
          ].join('\n'),
          stderr: '',
        };
      }
      return {
        exitCode: 0,
        stdout: [
          '---XMLRPC---',
          'ssl_xmlrpc=0',
          'plain_xmlrpc=0',
          '---STAT---',
          'wp_config=644 opsuser:opsuser',
          'htaccess=666 root:root',
          '---EXPOSED_FILES---',
          'wp-config.php.bak',
          'dump.sql',
          '---EXPOSED_COUNT---',
          '2',
          '---ROOT_OWNED_COUNT---',
          '3',
        ].join('\n'),
        stderr: '',
      };
    });

    const cleanRes = await client.callTool({
      name: 'hestia_wordpress_audit',
      arguments: { user: 'opsuser', domain: 'hardened.example.com' },
    });
    expect(cleanRes.isError).not.toBe(true);
    expect(cleanRes.structuredContent).toMatchObject({
      ok: true,
      publicHtmlExists: true,
      xmlrpcBlocked: true,
      wpConfigPermsOk: true,
      htaccessPermsOk: true,
      exposedFilesCount: 0,
      rootOwnedFilesCount: 0,
      issues: [],
    });

    const vulnRes = await client.callTool({
      name: 'hestia_wordpress_audit',
      arguments: { user: 'opsuser', domain: 'vuln.example.com' },
    });
    expect(vulnRes.isError).not.toBe(true);
    const vulnSc = vulnRes.structuredContent as {
      xmlrpcBlocked: boolean;
      wpConfigPermsOk: boolean;
      htaccessPermsOk: boolean;
      exposedFiles: string[];
      rootOwnedFilesCount: number;
      issues: string[];
    };
    expect(vulnSc.xmlrpcBlocked).toBe(false);
    expect(vulnSc.wpConfigPermsOk).toBe(false);
    expect(vulnSc.htaccessPermsOk).toBe(false);
    expect(vulnSc.exposedFiles).toEqual(['wp-config.php.bak', 'dump.sql']);
    expect(vulnSc.rootOwnedFilesCount).toBe(3);
    expect(vulnSc.issues.length).toBe(5);
    expect(
      executed
        .filter((c) => !c.includes('hestia.conf') && !c.includes('---OS_RELEASE---'))
        .every((c) => !c.includes('cat ') && !c.includes('head -c') && !c.includes('tail ')),
    ).toBe(true);
  });

  it('hestia_wordpress_audit detects duplicate WordPress salt hashes without leaking salt values', async () => {
    const sharedHash = 'a'.repeat(64);
    const uniqueHash = 'b'.repeat(64);
    const { client } = await setupSshForensics((cmd) => {
      if (cmd.includes('---OS_RELEASE---')) {
        return { exitCode: 0, stdout: "---OS_RELEASE---\nID=debian\nVERSION_ID=\"12\"\n", stderr: '' };
      }
      if (cmd.includes('---WP_SALTS---')) {
        return {
          exitCode: 0,
          stdout: [
            '---WP_SALTS---',
            `opsuser|cloned.example.com|${sharedHash}`,
            `otheruser|source.example.com|${sharedHash}`,
            `opsuser|unique.example.com|${uniqueHash}`,
          ].join('\n'),
          stderr: '',
        };
      }
      return {
        exitCode: 0,
        stdout: [
          '---XMLRPC---',
          'ssl_xmlrpc=1',
          'plain_xmlrpc=1',
          '---STAT---',
          'wp_config=640 opsuser:www-data',
          'htaccess=644 opsuser:opsuser',
          '---EXPOSED_FILES---',
          '---EXPOSED_COUNT---',
          '0',
          '---ROOT_OWNED_COUNT---',
          '0',
        ].join('\n'),
        stderr: '',
      };
    });

    const dupRes = await client.callTool({
      name: 'hestia_wordpress_audit',
      arguments: { user: 'opsuser', domain: 'cloned.example.com' },
    });
    expect(dupRes.isError).not.toBe(true);
    expect(dupRes.structuredContent).toMatchObject({
      ok: true,
      duplicateSalts: {
        checked: true,
        saltHash: sharedHash,
        hasDuplicates: true,
        duplicateDomains: ['otheruser/source.example.com'],
      },
    });
    expect(JSON.stringify(dupRes)).not.toContain('AUTH_KEY');
    expect((dupRes.structuredContent as { issues: string[] }).issues.some((i) => i.includes('salt hashes'))).toBe(true);

    const uniqueRes = await client.callTool({
      name: 'hestia_wordpress_audit',
      arguments: { user: 'opsuser', domain: 'unique.example.com' },
    });
    expect(uniqueRes.structuredContent).toMatchObject({
      duplicateSalts: {
        checked: true,
        saltHash: uniqueHash,
        hasDuplicates: false,
        duplicateDomains: [],
      },
      issues: [],
    });
  });

  it('emits static redacted progress notifications in hestia_cross_log_correlate and hestia_wordpress_audit when requested', async () => {
    const { client } = await setupSshForensics((cmd) => {
      if (cmd.includes('stat -c')) {
        return {
          exitCode: 0,
          stdout: [
            '---XMLRPC---',
            'ssl_xmlrpc=1',
            'plain_xmlrpc=1',
            '---STAT---',
            'wp_config=0640 opsuser:www-data',
            'htaccess=0644 opsuser:opsuser',
            '---EXPOSED_FILES---',
            '---EXPOSED_COUNT---',
            '0',
            '---ROOT_OWNED_COUNT---',
            '0',
          ].join('\n'),
          stderr: '',
        };
      }
      if (cmd.includes('v-list-firewall-ban')) {
        return { exitCode: 0, stdout: '{}', stderr: '' };
      }
      if (cmd.includes('cscli')) {
        return { exitCode: 0, stdout: 'CROWDSEC_NOT_INSTALLED', stderr: '' };
      }
      if (cmd.includes('fail2ban-client status')) {
        return { exitCode: 0, stdout: 'FAIL2BAN_UNAVAILABLE', stderr: '' };
      }
      return { exitCode: 1, stdout: '', stderr: '' };
    });

    const wpProgress: Array<{ progress: number; total?: number; message?: string }> = [];
    const wpRes = await client.callTool(
      {
        name: 'hestia_wordpress_audit',
        arguments: { user: 'opsuser', domain: 'example.com' },
      },
      {
        onprogress: (p) => {
          wpProgress.push({ progress: p.progress, total: p.total, message: p.message });
        },
      },
    );
    expect(wpRes.isError).not.toBe(true);
    expect(wpProgress.length).toBeGreaterThanOrEqual(2);
    expect(wpProgress[wpProgress.length - 1]?.progress).toBe(2);

    const corrProgress: Array<{ progress: number; total?: number; message?: string }> = [];
    const corrRes = await client.callTool(
      {
        name: 'hestia_cross_log_correlate',
        arguments: { ip: '203.0.113.55' },
      },
      {
        onprogress: (p) => {
          corrProgress.push({ progress: p.progress, total: p.total, message: p.message });
        },
      },
    );
    expect(corrRes.isError).not.toBe(true);
    expect(corrProgress.length).toBeGreaterThanOrEqual(4);
    expect(corrProgress[corrProgress.length - 1]?.progress).toBe(
      corrProgress[corrProgress.length - 1]?.total,
    );
  });

  it('hestia_web_attack_digest sets isError=true when domain access log read fails (V-23)', async () => {
    const { client } = await setupSshForensics((cmd) => {
      if (cmd.includes('/var/log/nginx/domains/missing.example.com.log')) {
        return { exitCode: 1, stdout: '', stderr: 'No such file or directory' };
      }
      return { exitCode: 0, stdout: '', stderr: '' };
    });

    const res = await client.callTool({
      name: 'hestia_web_attack_digest',
      arguments: { domain: 'missing.example.com' },
    });
    expect(res.isError).toBe(true);
    expect(res.structuredContent).toMatchObject({
      ok: false,
      scope: 'domain',
      domain: 'missing.example.com',
    });
  });
});
