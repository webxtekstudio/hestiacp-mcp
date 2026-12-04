import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { McpServer } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { getHestiaExitCode } from '../src/catalog/exit-codes.js';
import type { ApiTargetConfig, SshTargetConfig } from '../src/config/env.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import type { TargetPolicy } from '../src/security/types.js';
import { createHestiaExecutor } from '../src/tools/executor.js';
import { registerPhpErrorDigestTool } from '../src/tools/host/php-error-digest.js';
import { registerDiskUsageBreakdownTool } from '../src/tools/serverops/disk-usage-breakdown.js';
import {
  canonicalizeIp,
  classifyDomainAlignment,
  createDefaultDnsLookupProvider,
  type DnsLookupProvider,
  isCloudflareIpv4,
  isCloudflareIpv6,
  registerDnsAlignmentAuditTool,
} from '../src/tools/serverops/dns-alignment-audit.js';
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
    timeoutMs: 15_000,
    longRunningTimeoutMs: 60_000,
    maxOutputBytes: 1_048_576,
  };
}

function makeSshTarget(): SshTargetConfig {
  return {
    id: 'prod-ssh',
    transport: 'ssh',
    host: '203.0.113.10',
    port: 22,
    user: 'hestia-mcp',
    sshExecMode: 'direct',
    strictHostKeyChecking: 'yes',
    binDir: '/usr/local/hestia/bin',
    expectedVersion: '1.10.10',
    policy: makePolicy(),
  };
}

function makeApiTarget(): ApiTargetConfig {
  return {
    id: 'prod-api',
    transport: 'api',
    apiUrl: 'https://panel.example.com:8083',
    accessKey: 'acc-sre-key',
    secretKey: 'sec-sre-secret',
    expectedVersion: '1.10.10',
    policy: makePolicy(),
  };
}

describe('sre-extended: disk usage breakdown, DNS alignment audit, and PHP error digest', () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      if (fn) await fn();
    }
  });

  async function connectSshTools(runner: SshCommandRunner, dnsProvider?: DnsLookupProvider) {
    const target = makeSshTarget();
    const registry = new TargetRegistry(target.policy, [target]);
    const executor = createHestiaExecutor({
      registry,
      transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
    });
    const server = new McpServer({ name: 'sre-ext-ssh', version: '1.0.2' });
    registerDiskUsageBreakdownTool(server, executor);
    registerDnsAlignmentAuditTool(server, executor, { dnsProvider });
    registerPhpErrorDigestTool(server, executor);

    const client = new Client({ name: 'sre-ext-client', version: '1.0.2' });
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

  async function connectApiTools(
    executeFn: (req: ExecutionRequest) => Promise<ExecutionResult>,
    dnsProvider?: DnsLookupProvider,
  ) {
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
          execute: executeFn,
        }) satisfies HestiaTransport,
    });
    const server = new McpServer({ name: 'sre-ext-api', version: '1.0.2' });
    registerDiskUsageBreakdownTool(server, executor);
    registerDnsAlignmentAuditTool(server, executor, { dnsProvider });
    registerPhpErrorDigestTool(server, executor);

    const client = new Client({ name: 'sre-ext-api-client', version: '1.0.2' });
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

  it('hestia_disk_usage_breakdown supports ssh-full breakdown and api-partial fallback', async () => {
    const { client } = await connectSshTools(async (_file, argv) => {
      const cmd = argv[argv.length - 1] ?? '';
      if (cmd.includes('---OS_RELEASE---')) {
        return {
          exitCode: 0,
          stdout: '---OS_RELEASE---\nID=debian\nVERSION_ID="12"\n---HESTIA_CONF---\nINSTALLED=yes\nVERSION=\'1.10.10\'\n---PHP_VERSIONS---\n8.3\n',
          stderr: '',
        };
      }
      if (cmd.includes('v-list-users')) {
        return {
          exitCode: 0,
          stdout: JSON.stringify({
            alice: {
              U_DISK: '4800',
              U_DISK_WEB: '3000',
              U_DISK_DB: '500',
              U_DISK_MAIL: '1200',
              U_DISK_DIRS: '100',
              DISK_QUOTA: '5000',
            },
            bob: {
              U_DISK: '200',
              U_DISK_WEB: '180',
              U_DISK_DB: '20',
              U_DISK_MAIL: '0',
              U_DISK_DIRS: '0',
              DISK_QUOTA: 'unlimited',
            },
          }),
          stderr: '',
        };
      }
      if (cmd.includes('v-list-mail-domains')) {
        return {
          exitCode: 0,
          stdout: JSON.stringify({ 'alice.example': {} }),
          stderr: '',
        };
      }
      if (cmd.includes('v-list-mail-accounts')) {
        return {
          exitCode: 0,
          stdout: JSON.stringify({
            ceo: { U_DISK: '950' },
            support: { U_DISK: '250' },
          }),
          stderr: '',
        };
      }
      if (cmd.includes('---ROOT_FS---')) {
        return {
          exitCode: 0,
          stdout: [
            '---ROOT_FS---',
            'Filesystem 1M-blocks Used Available Capacity Mounted on',
            '/dev/sda1 75000 66000 9000 88% /',
            '---SYSTEM_DIRS---',
            '12000\t/backup',
            '2400\t/var/log',
            '4500\t/var/lib/mysql',
            '---USER_BACKUP_STAGING---',
            '780\t/home/alice/backup',
            '---TOP_BACKUP_ARCHIVES---',
            '5368709120|/backup/alice.2026-12-03_01-00-00.tar.zst',
          ].join('\n'),
          stderr: '',
        };
      }
      return { exitCode: 0, stdout: '', stderr: '' };
    });

    const sshRes = await client.callTool({ name: 'hestia_disk_usage_breakdown', arguments: {} });
    expect(sshRes.isError).not.toBe(true);
    const sc = sshRes.structuredContent as {
      scope: string;
      rootFilesystem: { usePercent: number; availableMb: number };
      systemDirs: { backupMb: number; varLogMb: number; mysqlMb: number; postgresMb: number | null };
      users: Array<{ user: string; totalMb: number; quotaPct: number | null; stagingBackupMb: number | null }>;
      topMailboxes: Array<{ email: string; diskMb: number }>;
      topBackupArchives: Array<{ name: string; sizeMb: number }>;
      warnings: string[];
    };
    expect(sc.scope).toBe('ssh-full');
    expect(sc.rootFilesystem.usePercent).toBe(88);
    expect(sc.systemDirs).toEqual({ backupMb: 12000, varLogMb: 2400, mysqlMb: 4500, postgresMb: null });
    expect(sc.users[0]).toMatchObject({ user: 'alice', totalMb: 4800, quotaPct: 96, stagingBackupMb: 780 });
    expect(sc.topMailboxes[0]).toEqual({
      user: 'alice',
      domain: 'alice.example',
      account: 'ceo',
      email: 'ceo@alice.example',
      diskMb: 950,
    });
    expect(sc.topBackupArchives[0]).toMatchObject({ name: 'alice.2026-12-03_01-00-00.tar.zst', sizeMb: 5120 });
    expect(sc.warnings.some((w) => w.includes('88%'))).toBe(true);
    expect(sc.warnings.some((w) => w.includes('96%'))).toBe(true);
    expect(sc.warnings.some((w) => w.includes('/home/alice/backup'))).toBe(true);

    // API partial mode
    const apiSetup = await connectApiTools(async (req) => ({
      ok: true,
      transport: 'api',
      targetId: 'prod-api',
      command: req.command.name,
      exitCode: 0,
      exitCodeInfo: getHestiaExitCode(0),
      stdout:
        req.command.name === 'v-list-users'
          ? JSON.stringify({ bob: { U_DISK: '150', U_DISK_WEB: '100', U_DISK_DB: '50', U_DISK_MAIL: '0', U_DISK_DIRS: '0', DISK_QUOTA: 'unlimited' } })
          : '{}',
      stderr: '',
      truncated: false,
      durationMs: 1,
    }));
    const apiRes = await apiSetup.client.callTool({ name: 'hestia_disk_usage_breakdown', arguments: {} });
    expect(apiRes.isError).not.toBe(true);
    expect((apiRes.structuredContent as { scope: string }).scope).toBe('api-partial');
  });

  it('hestia_dns_alignment_audit classifies direct, Cloudflare proxy, orphan, unresolvable, mail proxy & CAA blockers', async () => {
    expect(isCloudflareIpv4('104.21.10.20')).toBe(true);
    expect(isCloudflareIpv4('203.0.113.10')).toBe(false);
    expect(isCloudflareIpv6('2606:4700:3031::6815:1001')).toBe(true);
    expect(isCloudflareIpv6('2400:cb00:2048:1::1')).toBe(true);
    expect(isCloudflareIpv6('2001:db8::1')).toBe(false);
    expect(canonicalizeIp('2001:0db8:0000:0000:0000:0000:0000:0010')).toBe('2001:db8::10');

    // V-17: Preserve ';' in display (never empty '()') and separate issue vs issuewild
    const caaForbidAll = classifyDomainAlignment({
      user: 'alice',
      domain: 'locked.example',
      hostIps: new Set(['203.0.113.10']),
      resolvedIpv4: ['203.0.113.10'],
      resolvedIpv6: [],
      hasMailDomain: false,
      mxRecords: [],
      mailSubdomainIpv4: [],
      letsEncryptEnabled: true,
      caaRecords: [{ issue: ';' }],
    });
    expect(caaForbidAll.caaIssuers).toEqual([';']);
    expect(caaForbidAll.issues.some((i) => i.includes('Restrictive CAA issue records (;)'))).toBe(true);
    expect(caaForbidAll.issues.some((i) => i.includes('()'))).toBe(false);

    // V-17: issuewild=';' alone must not block standard non-wildcard certs
    const caaWildOnlyStandard = classifyDomainAlignment({
      user: 'alice',
      domain: 'standard.example',
      hostIps: new Set(['203.0.113.10']),
      resolvedIpv4: ['203.0.113.10'],
      resolvedIpv6: [],
      hasMailDomain: false,
      mxRecords: [],
      mailSubdomainIpv4: [],
      letsEncryptEnabled: true,
      hasWildcardAlias: false,
      caaRecords: [{ issuewild: ';' }],
    });
    expect(caaWildOnlyStandard.issues).toEqual([]);

    // V-17: issue='digicert.com' + issuewild='letsencrypt.org' must still fail non-wildcard certs
    const caaIssueBlocked = classifyDomainAlignment({
      user: 'alice',
      domain: 'mixed-caa.example',
      hostIps: new Set(['203.0.113.10']),
      resolvedIpv4: ['203.0.113.10'],
      resolvedIpv6: [],
      hasMailDomain: false,
      mxRecords: [],
      mailSubdomainIpv4: [],
      letsEncryptEnabled: true,
      hasWildcardAlias: false,
      caaRecords: [{ issue: 'digicert.com' }, { issuewild: 'letsencrypt.org' }],
    });
    expect(caaIssueBlocked.issues.some((i) => i.includes('Restrictive CAA issue records (digicert.com)'))).toBe(true);

    // V-17: Quoted/parameterized/trailing-dot CAA value and wildcard issuewild check
    const caaQuotedAndWild = classifyDomainAlignment({
      user: 'alice',
      domain: 'wild.example',
      hostIps: new Set(['203.0.113.10']),
      resolvedIpv4: ['203.0.113.10'],
      resolvedIpv6: [],
      hasMailDomain: false,
      mxRecords: [],
      mailSubdomainIpv4: [],
      letsEncryptEnabled: true,
      hasWildcardAlias: true,
      caaRecords: [{ issue: '"LetsEncrypt.ORG.; accounturi=https://acme.example/1"' }, { issuewild: ';' }],
    });
    expect(caaQuotedAndWild.caaIssuers).toEqual(['letsencrypt.org']);
    expect(caaQuotedAndWild.caaIssueWildIssuers).toEqual([';']);
    expect(caaQuotedAndWild.issues.some((i) => i.includes('Restrictive CAA issuewild records (;)'))).toBe(true);

    const mockDns: DnsLookupProvider = {
      async resolve4(hostname) {
        if (hostname === 'direct.example') return ['203.0.113.10'];
        if (hostname === 'cf.example') return ['104.21.10.20'];
        if (hostname === 'mail.cf.example') return ['172.67.10.5'];
        if (hostname === 'orphan.example') return ['198.51.100.99'];
        return [];
      },
      async resolve6() {
        return [];
      },
      async resolveMx(hostname) {
        if (hostname === 'cf.example') return [{ exchange: 'mail.cf.example', priority: 10 }];
        return [];
      },
      async resolveCaa(hostname) {
        if (hostname === 'direct.example') return [{ issue: 'digicert.com' }];
        return [];
      },
    };

    const { client } = await connectApiTools(async (req) => {
      let stdout = '{}';
      if (req.command.name === 'v-list-sys-ips') {
        stdout = JSON.stringify({ '203.0.113.10': { NAT: '' } });
      } else if (req.command.name === 'v-list-users') {
        stdout = JSON.stringify({ alice: {} });
      } else if (req.command.name === 'v-list-mail-domains') {
        stdout = JSON.stringify({ 'cf.example': {} });
      } else if (req.command.name === 'v-list-web-domains') {
        stdout = JSON.stringify({
          'direct.example': { LETSENCRYPT: 'yes' },
          'cf.example': { LETSENCRYPT: 'yes' },
          'orphan.example': { LETSENCRYPT: 'no' },
          'nx.example': { LETSENCRYPT: 'no' },
        });
      }
      return {
        ok: true,
        transport: 'api',
        targetId: 'prod-api',
        command: req.command.name,
        exitCode: 0,
        exitCodeInfo: getHestiaExitCode(0),
        stdout,
        stderr: '',
        truncated: false,
        durationMs: 1,
      };
    }, mockDns);

    const res = await client.callTool({
      name: 'hestia_dns_alignment_audit',
      arguments: { maxDomains: 4 },
    });
    expect(res.isError).not.toBe(true);
    const sc = res.structuredContent as {
      totalDomains: number;
      truncatedByLimit: boolean;
      summary: {
        directMatchCount: number;
        cloudflareProxiedCount: number;
        externalOrOrphanCount: number;
        unresolvableCount: number;
        lookupErrorCount: number;
      };
      domains: Array<{ domain: string; alignment: string; issues: string[] }>;
    };
    expect(sc.totalDomains).toBe(4);
    expect(sc.truncatedByLimit).toBe(false);
    expect(sc.summary.directMatchCount).toBe(1);
    expect(sc.summary.cloudflareProxiedCount).toBe(1);
    expect(sc.summary.externalOrOrphanCount).toBe(1);
    expect(sc.summary.unresolvableCount).toBe(1);
    expect(sc.summary.lookupErrorCount).toBe(0);
    const cf = sc.domains.find((d) => d.domain === 'cf.example');
    expect(cf?.issues.some((i) => i.includes('mail.cf.example resolves to a Cloudflare proxy IP'))).toBe(true);
    const direct = sc.domains.find((d) => d.domain === 'direct.example');
    expect(direct?.issues.some((i) => i.includes('Restrictive CAA'))).toBe(true);
    const orphan = sc.domains.find((d) => d.domain === 'orphan.example');
    expect(orphan?.alignment).toBe('external_or_orphan');

    const truncatedRes = await client.callTool({
      name: 'hestia_dns_alignment_audit',
      arguments: { maxDomains: 2 },
    });
    expect(truncatedRes.isError).not.toBe(true);
    const tsc = truncatedRes.structuredContent as { totalDomains: number; truncatedByLimit: boolean };
    expect(tsc.totalDomains).toBe(2);
    expect(tsc.truncatedByLimit).toBe(true);
  });

  it('hestia_dns_alignment_audit handles IPv6 Cloudflare, dual-stack mismatches, MX targets, parent CAA, DNS errors & bounded enumeration', async () => {
    const mailCalls: string[] = [];
    const webCalls: string[] = [];

    const mockDns: DnsLookupProvider = {
      async resolve4(hostname) {
        if (hostname === 'dual-stale.example') return ['203.0.113.10'];
        if (hostname === 'timeout.example') {
          throw Object.assign(new Error('queryA ETIMEOUT'), { code: 'ETIMEOUT' });
        }
        if (hostname === 'smtp.cf-mx.example') return ['104.21.10.20'];
        return [];
      },
      async resolve6(hostname) {
        if (hostname === 'cf-v6.example') return ['2606:4700:3031::6815:1001'];
        if (hostname === 'direct-v6.example') return ['2001:db8::10'];
        if (hostname === 'dual-stale.example') return ['2001:db8::999'];
        if (hostname === 'sub.parent-caa.example') return ['203.0.113.10'];
        if (hostname === 'mail.mailv6.example') return ['2400:cb00:2048:1::1'];
        if (hostname === 'mailv6.example') return ['2001:db8::10'];
        if (hostname === 'mx-cf.example') return ['2001:db8::10'];
        if (hostname === 'timeout.example') {
          throw new Error('DNS lookup timed out.');
        }
        return [];
      },
      async resolveMx(hostname) {
        if (hostname === 'mailv6.example') return [{ exchange: 'mail.mailv6.example', priority: 10 }];
        if (hostname === 'mx-cf.example') return [{ exchange: 'smtp.cf-mx.example.', priority: 10 }];
        return [];
      },
      async resolveCaa(hostname) {
        if (hostname === 'parent-caa.example') return [{ issue: 'digicert.com' }];
        return [];
      },
    };

    const { client } = await connectApiTools(async (req) => {
      let stdout = '{}';
      if (req.command.name === 'v-list-sys-ips') {
        stdout = JSON.stringify({
          '203.0.113.10': { NAT: '' },
          '2001:0db8:0000:0000:0000:0000:0000:0010': { NAT: '' },
        });
      } else if (req.command.name === 'v-list-users') {
        stdout = JSON.stringify({ u1: {}, u2: {}, u3: {}, u4: {}, u5: {}, u6: {} });
      } else if (req.command.name === 'v-list-mail-domains') {
        mailCalls.push(req.args[0] ?? '');
        if (req.args[0] === 'u1') {
          stdout = JSON.stringify({ 'mailv6.example': {}, 'mx-cf.example': {} });
        }
      } else if (req.command.name === 'v-list-web-domains') {
        webCalls.push(req.args[0] ?? '');
        if (req.args[0] === 'u1') {
          stdout = JSON.stringify({
            'cf-v6.example': { LETSENCRYPT: 'no' },
            'direct-v6.example': { LETSENCRYPT: 'no' },
            'dual-stale.example': { LETSENCRYPT: 'no' },
            'sub.parent-caa.example': { LETSENCRYPT: 'yes' },
            'mailv6.example': { LETSENCRYPT: 'no' },
            'mx-cf.example': { LETSENCRYPT: 'no' },
            'timeout.example': { LETSENCRYPT: 'no' },
          });
        } else {
          stdout = JSON.stringify({
            [`${req.args[0]}.example`]: { LETSENCRYPT: 'no' },
          });
        }
      }
      return {
        ok: true,
        transport: 'api',
        targetId: 'prod-api',
        command: req.command.name,
        exitCode: 0,
        exitCodeInfo: getHestiaExitCode(0),
        stdout,
        stderr: '',
        truncated: false,
        durationMs: 1,
      };
    }, mockDns);

    const res = await client.callTool({
      name: 'hestia_dns_alignment_audit',
      arguments: { user: 'u1', maxDomains: 10 },
    });
    expect(res.isError).not.toBe(true);
    const sc = res.structuredContent as {
      hostIps: string[];
      summary: {
        directMatchCount: number;
        cloudflareProxiedCount: number;
        externalOrOrphanCount: number;
        unresolvableCount: number;
        lookupErrorCount: number;
      };
      domains: Array<{
        domain: string;
        alignment: string;
        mxCloudflareHosts: string[];
        dnsLookupErrors: string[];
        issues: string[];
      }>;
    };

    expect(sc.hostIps).toContain('2001:db8::10');
    expect(sc.summary.cloudflareProxiedCount).toBe(1);
    expect(sc.summary.directMatchCount).toBe(5);
    expect(sc.summary.unresolvableCount).toBe(0);
    expect(sc.summary.lookupErrorCount).toBe(1);

    const cfV6 = sc.domains.find((d) => d.domain === 'cf-v6.example');
    expect(cfV6?.alignment).toBe('cloudflare_proxied');

    const directV6 = sc.domains.find((d) => d.domain === 'direct-v6.example');
    expect(directV6?.alignment).toBe('direct_match');
    expect(directV6?.issues).toEqual([]);

    const dualStale = sc.domains.find((d) => d.domain === 'dual-stale.example');
    expect(dualStale?.alignment).toBe('direct_match');
    expect(dualStale?.issues.some((i) => i.includes('Partial dual-stack/multi-record mismatch'))).toBe(true);

    const subCaa = sc.domains.find((d) => d.domain === 'sub.parent-caa.example');
    expect(subCaa?.issues.some((i) => i.includes('Restrictive CAA issue records (digicert.com)'))).toBe(true);

    const mailV6 = sc.domains.find((d) => d.domain === 'mailv6.example');
    expect(mailV6?.issues.some((i) => i.includes('mail.mailv6.example resolves to a Cloudflare proxy IP'))).toBe(true);

    const mxCf = sc.domains.find((d) => d.domain === 'mx-cf.example');
    expect(mxCf?.mxCloudflareHosts).toContain('smtp.cf-mx.example');
    expect(mxCf?.issues.some((i) => i.includes('MX target smtp.cf-mx.example resolves to a Cloudflare proxy IP'))).toBe(true);

    const timeoutDom = sc.domains.find((d) => d.domain === 'timeout.example');
    expect(timeoutDom?.alignment).toBe('lookup_error');
    expect(timeoutDom?.dnsLookupErrors.length).toBeGreaterThan(0);

    // V-18: Domain filter skips v-list-mail-domains for all non-matching users
    mailCalls.length = 0;
    webCalls.length = 0;
    const scopedRes = await client.callTool({
      name: 'hestia_dns_alignment_audit',
      arguments: { domain: 'mailv6.example' },
    });
    expect(scopedRes.isError).not.toBe(true);
    expect(mailCalls).toEqual(['u1']);

    // V-18: checkMail=false skips v-list-mail-domains completely, and maxDomains=1 stops early
    mailCalls.length = 0;
    webCalls.length = 0;
    const noMailRes = await client.callTool({
      name: 'hestia_dns_alignment_audit',
      arguments: { maxDomains: 1, checkMail: false },
    });
    expect(noMailRes.isError).not.toBe(true);
    expect(mailCalls).toEqual([]);
    expect((noMailRes.structuredContent as { totalDomains: number }).totalDomains).toBe(1);

    // V-18: Per-audit resolver aborts immediately when signal is aborted (pre-aborted and mid-flight)
    const abortCtrl = new AbortController();
    abortCtrl.abort();
    const provider = createDefaultDnsLookupProvider({ timeoutMs: 2000, signal: abortCtrl.signal });
    await expect(provider.resolve4('example.com')).rejects.toMatchObject({ code: 'ECANCELLED' });
    provider.cancel?.();

    const midFlightCtrl = new AbortController();
    const midFlightProvider = createDefaultDnsLookupProvider({ timeoutMs: 5000, signal: midFlightCtrl.signal });
    const pendingQuery = midFlightProvider.resolve4('example.com');
    midFlightCtrl.abort();
    await expect(pendingQuery).rejects.toMatchObject({ code: 'ECANCELLED' });
    midFlightProvider.cancel?.();
  });

  it('hestia_php_error_digest aggregates PHP-FPM and domain errors, redacts secrets, and requires SSH', async () => {
    const apiSetup = await connectApiTools(async () => ({
      ok: true,
      transport: 'api',
      targetId: 'prod-api',
      command: 'v-list-sys-info',
      exitCode: 0,
      exitCodeInfo: getHestiaExitCode(0),
      stdout: '{}',
      stderr: '',
      truncated: false,
      durationMs: 1,
    }));
    const apiRes = await apiSetup.client.callTool({ name: 'hestia_php_error_digest', arguments: {} });
    expect(apiRes.isError).toBe(true);
    expect((apiRes.structuredContent as { reasonCode: string }).reasonCode).toBe(
      'SSH_TRANSPORT_REQUIRED',
    );

    const { client } = await connectSshTools(async (_file, argv) => {
      const cmd = argv[argv.length - 1] ?? '';
      if (cmd.includes('---OS_RELEASE---')) {
        return {
          exitCode: 0,
          stdout: '---OS_RELEASE---\nID=debian\nVERSION_ID="12"\n---HESTIA_CONF---\nINSTALLED=yes\nVERSION=\'1.10.10\'\n---PHP_VERSIONS---\n8.3\n',
          stderr: '',
        };
      }
      const phpNonceMatch = cmd.match(/---PHP_FPM_LOGS:([a-f0-9]+)---/);
      if (phpNonceMatch?.[1] || cmd.includes('---PHP_FPM_LOGS---')) {
        const nonce = phpNonceMatch?.[1];
        const marker = (base: string) => (nonce ? `${base}:${nonce}` : base);
        return {
          exitCode: 0,
          stdout: [
            `---${marker('PHP_FPM_LOGS')}---`,
            `${marker('__PHP_VER__')}=8.3`,
            '[04-Dec-2026 00:10:00] WARNING: [pool example.com] server reached pm.max_children setting (10), consider raising it',
            '[04-Dec-2026 00:11:00] WARNING: [pool example.com] server reached pm.max_children setting (10), consider raising it',
            `---${marker('DOMAIN_ERROR_LOGS')}---`,
            `${marker('__DOMAIN_LOG__')}=example.com`,
            '2026/12/04 00:11:10 [error] PHP Fatal error: Allowed memory size of 134217728 bytes exhausted token=secret_leaked_abc',
            '2026/12/04 00:11:12 [error] PHP Parse error: syntax error, unexpected token ";"',
            '2026/12/04 00:11:15 [error] upstream timed out (110: Connection timed out) while reading response header from upstream (FastCGI)',
            '2026/12/04 00:11:20 [error] PHP Fatal error: Maximum execution time of 30 seconds exceeded',
            '2026/12/04 00:11:25 [error] PHP Warning: Undefined array key "foo"',
            `${marker('UNREADABLE_DOMAIN_LOGS')}=2`,
          ].join('\n'),
          stderr: '',
        };
      }
      return { exitCode: 0, stdout: '', stderr: '' };
    });

    const sshRes = await client.callTool({
      name: 'hestia_php_error_digest',
      arguments: { lines: 120 },
    });
    expect(sshRes.isError).not.toBe(true);
    const sc = sshRes.structuredContent as {
      linesBucket: number;
      fatalErrorsCount: number;
      parseErrorsCount: number;
      memoryExhaustedCount: number;
      maxExecutionTimeCount: number;
      maxChildrenHitsCount: number;
      upstreamTimeoutsCount: number;
      phpWarningsCount: number;
      unreadableDomainLogsCount: number;
      byPhpVersion: Array<{ phpVersion: string; maxChildrenHits: number }>;
      byDomain: Array<{ domain: string; fatalErrors: number; sampleSignatures: string[] }>;
      warnings: string[];
    };
    expect(sc.linesBucket).toBe(200);
    expect(sc.maxChildrenHitsCount).toBe(2);
    expect(sc.fatalErrorsCount).toBe(2);
    expect(sc.parseErrorsCount).toBe(1);
    expect(sc.memoryExhaustedCount).toBe(1);
    expect(sc.maxExecutionTimeCount).toBe(1);
    expect(sc.upstreamTimeoutsCount).toBe(1);
    expect(sc.phpWarningsCount).toBe(1);
    expect(sc.unreadableDomainLogsCount).toBe(2);
    expect(sc.byPhpVersion[0]).toMatchObject({ phpVersion: '8.3', maxChildrenHits: 2 });
    expect(sc.byDomain[0]?.domain).toBe('example.com');
    expect(JSON.stringify(sshRes)).not.toContain('secret_leaked_abc');
    expect(sc.warnings.some((w) => w.includes('pm.max_children'))).toBe(true);
    expect(sc.warnings.some((w) => w.includes('unreadable'))).toBe(true);
  });
});
