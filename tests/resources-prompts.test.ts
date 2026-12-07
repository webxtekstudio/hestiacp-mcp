import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { afterEach, describe, expect, it } from 'vitest';
import type { SshTargetConfig } from '../src/config/env.js';
import { loadOverlayDir } from '../src/config/overlay.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import { STATIC_RESOURCE_COUNT } from '../src/resources/register-resources.js';
import { createHestiaMcpServer } from '../src/server.js';
import type { SshCommandRunner } from '../src/transport/ssh-transport.js';
import { SshHestiaTransport } from '../src/transport/ssh-transport.js';
import { MCP_APP_RESOURCE_COUNT, MCP_APP_URIS } from '../src/ui/mcp-apps.js';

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

describe('MCP Resources, Prompts, and 3-layer hestia_get_guide', () => {
  const dirs: string[] = [];
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      if (fn) await fn();
    }
    while (dirs.length > 0) {
      const dir = dirs.pop();
      if (dir) rmSync(dir, { recursive: true, force: true });
    }
  });

  it('exposes 22 non-overlay resources (19 static/knowledge + 3 ui:// apps), 1 overlay guide, 1 template, hestia_get_guide, and 14 operational prompts', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'hestia-res-overlay-'));
    dirs.push(dir);
    mkdirSync(path.join(dir, 'knowledge'));
    writeFileSync(
      path.join(dir, 'knowledge', 'vps-notes.md'),
      '# Custom VPS Notes\n\nLocal runbook notes.\n',
      'utf8',
    );
    if (process.platform !== 'win32') {
      chmodSync(dir, 0o700);
      chmodSync(path.join(dir, 'knowledge'), 0o700);
      chmodSync(path.join(dir, 'knowledge', 'vps-notes.md'), 0o600);
    }
    const overlay = loadOverlayDir(dir);

    const runner: SshCommandRunner = async (_file, argv) => {
      const cmd = argv[argv.length - 1] ?? '';
      if (cmd.includes('hestia.conf')) {
        return { exitCode: 0, stdout: "VERSION='1.10.11'\n", stderr: '' };
      }
      if (cmd === 'ls -1 /usr/local/hestia/bin') {
        return { exitCode: 0, stdout: 'v-list-users\n', stderr: '' };
      }
      if (cmd.includes('v-list-users')) {
        return { exitCode: 0, stdout: JSON.stringify({ alice: { SUSPENDED: 'no' } }), stderr: '' };
      }
      return { exitCode: 0, stdout: '', stderr: '' };
    };

    const target = makeSshTarget();
    const registry = new TargetRegistry(target.policy, [target], { overlay });
    const server = createHestiaMcpServer({
      registry,
      transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
    });

    const client = new Client({ name: 'res-prompts-test', version: '0.7.0' });
    const [cTx, sTx] = InMemoryTransport.createLinkedPair();
    await server.connect(sTx);
    await client.connect(cTx);
    cleanups.push(async () => {
      await client.close();
      await server.close();
    });

    expect(STATIC_RESOURCE_COUNT).toBe(19);
    expect(MCP_APP_RESOURCE_COUNT).toBe(3);
    const resources = await client.listResources();
    // 3 static resources + 16 bundled knowledge guides + 3 ui:// MCP App resources + 1 overlay guide = 23 listed entries (22 non-overlay)
    expect(resources.resources).toHaveLength(STATIC_RESOURCE_COUNT + MCP_APP_RESOURCE_COUNT + 1);
    expect(resources.resources.some((r) => r.uri === 'hestia://capabilities')).toBe(true);
    expect(resources.resources.some((r) => r.uri === 'hestia://audit/recent')).toBe(true);
    expect(resources.resources.some((r) => r.uri === 'hestia://targets')).toBe(true);
    expect(resources.resources.some((r) => r.uri === 'hestia://knowledge/01-hestia-system-paths')).toBe(
      true,
    );
    expect(resources.resources.some((r) => r.uri === 'hestia://knowledge/overlay-vps-notes')).toBe(
      true,
    );
    expect(resources.resources.some((r) => r.uri === MCP_APP_URIS.scorecard)).toBe(true);
    expect(resources.resources.some((r) => r.uri === MCP_APP_URIS.hardeningAdvisor)).toBe(true);
    expect(resources.resources.some((r) => r.uri === MCP_APP_URIS.fleetMatrix)).toBe(true);

    const templates = await client.listResourceTemplates();
    expect(templates.resourceTemplates).toHaveLength(1);
    expect(templates.resourceTemplates[0]?.uriTemplate).toBe('hestia://knowledge/{topic}');

    const capRead = await client.readResource({ uri: 'hestia://capabilities' });
    const capParsed = JSON.parse((capRead.contents[0] as { text: string }).text) as {
      overlay: { enabled: boolean; guides: string[] };
    };
    expect(capParsed.overlay.enabled).toBe(true);
    expect(capParsed.overlay.guides).toContain('overlay-vps-notes');

    const targetsRead = await client.readResource({ uri: 'hestia://targets' });
    const targetsParsed = JSON.parse((targetsRead.contents[0] as { text: string }).text) as {
      ok: boolean;
      defaultTargetId: string;
      enabledToolsets: string[];
      auditLogEnabled: boolean;
      targets: Array<{ id: string; transport: string; endpoint: string }>;
    };
    expect(targetsParsed.ok).toBe(true);
    expect(targetsParsed.defaultTargetId).toBe('default');
    expect(targetsParsed.enabledToolsets).toContain('serverops');
    expect(targetsParsed.auditLogEnabled).toBe(false);
    expect(targetsParsed.targets).toHaveLength(1);

    await client.callTool({ name: 'hestia_list_users', arguments: {} });
    const auditRead = await client.readResource({ uri: 'hestia://audit/recent' });
    const auditParsed = JSON.parse((auditRead.contents[0] as { text: string }).text) as {
      ok: boolean;
      count: number;
      events: Array<{ command: string; decision: string }>;
    };
    expect(auditParsed.ok).toBe(true);
    expect(auditParsed.count).toBeGreaterThanOrEqual(1);
    expect(auditParsed.events.some((e) => e.command === 'v-list-users' && e.decision === 'allow')).toBe(
      true,
    );

    const guideRead = await client.readResource({
      uri: 'hestia://knowledge/12-hestia-cli-reference',
    });
    expect((guideRead.contents[0] as { text: string }).text).toContain('v-list-users');

    // hestia_get_guide marks toolkit guide unavailable when toolkit scripts are absent on target + emits version drift warning
    const guideList = await client.callTool({
      name: 'hestia_get_guide',
      arguments: { targetId: 'default' },
    });
    const listData = guideList.structuredContent as {
      versionDriftWarning?: string;
      guides: Array<{ topic: string; scope: string; availableOnTarget?: boolean }>;
    };
    expect(listData.versionDriftWarning).toContain('1.10.11');
    const toolkitGuide = listData.guides.find(
      (g) => g.topic === '16-hestia-custom-tools-extended',
    );
    expect(toolkitGuide?.scope).toBe('toolkit');
    expect(toolkitGuide?.availableOnTarget).toBe(false);

    const overlayGuide = await client.callTool({
      name: 'hestia_get_guide',
      arguments: { topic: 'overlay-vps-notes' },
    });
    expect(overlayGuide.isError).not.toBe(true);
    expect((overlayGuide.structuredContent as { content: string }).content).toContain(
      'Custom VPS Notes',
    );

    const prompts = await client.listPrompts();
    expect(prompts.prompts).toHaveLength(14);
    expect(prompts.prompts.map((p) => p.name)).toEqual(
      expect.arrayContaining([
        'hestia_diagnose_exim',
        'hestia_diagnose_backups',
        'hestia_diagnose_web_php',
        'hestia_diagnose_ssl_dns',
        'hestia_post_upgrade_checklist',
        'hestia_routine_maintenance',
        'hestia_wordpress_security_checklist',
        'hestia_incident_triage',
        'hestia_full_sre_audit',
        'hestia_compromise_triage',
        'hestia_host_triage',
        'hestia_hardening_review',
        'hestia_guided_hardening_wizard',
        'hestia_diagnose_site_down',
      ]),
    );

    const eximPrompt = await client.getPrompt({
      name: 'hestia_diagnose_exim',
      arguments: { domain: 'mail.example.test' },
    });
    expect(eximPrompt.messages[0]?.content.type).toBe('text');

    const maintPrompt = await client.getPrompt({
      name: 'hestia_routine_maintenance',
      arguments: { targetId: 'default' },
    });
    expect(maintPrompt.messages[0]?.content.type).toBe('text');

    const wpPrompt = await client.getPrompt({
      name: 'hestia_wordpress_security_checklist',
      arguments: { user: 'alice', domain: 'example.com', targetId: 'default' },
    });
    expect(wpPrompt.messages[0]?.content.type).toBe('text');

    const triagePrompt = await client.getPrompt({
      name: 'hestia_incident_triage',
      arguments: { ip: '192.0.2.10', domain: 'example.com', targetId: 'default' },
    });
    expect(triagePrompt.messages[0]?.content.type).toBe('text');

    const srePrompt = await client.getPrompt({
      name: 'hestia_full_sre_audit',
      arguments: { targetId: 'default' },
    });
    expect(srePrompt.messages[0]?.content.type).toBe('text');

    const compPrompt = await client.getPrompt({
      name: 'hestia_compromise_triage',
      arguments: { ip: '192.0.2.20', domain: 'example.com', targetId: 'default' },
    });
    expect(compPrompt.messages[0]?.content.type).toBe('text');

    const hostTriagePrompt = await client.getPrompt({
      name: 'hestia_host_triage',
      arguments: { unit: 'nginx', ip: '192.0.2.30', targetId: 'default' },
    });
    expect(hostTriagePrompt.messages[0]?.content.type).toBe('text');
    if (hostTriagePrompt.messages[0]?.content.type === 'text') {
      expect(hostTriagePrompt.messages[0].content.text).toContain('hestia_host_hardening_advisor');
      expect(hostTriagePrompt.messages[0].content.text).toContain('hestia_host_access_inventory');
      expect(hostTriagePrompt.messages[0].content.text).toContain('hestia_host_systemd_inspect');
      expect(hostTriagePrompt.messages[0].content.text).toContain('dryRun=true');
    }

    const hardeningReviewPrompt = await client.getPrompt({
      name: 'hestia_hardening_review',
      arguments: { focus: 'SSH,FW', targetId: 'default' },
    });
    expect(hardeningReviewPrompt.messages[0]?.content.type).toBe('text');
    if (hardeningReviewPrompt.messages[0]?.content.type === 'text') {
      expect(hardeningReviewPrompt.messages[0].content.text).toContain('hestia_host_hardening_advisor');
      expect(hardeningReviewPrompt.messages[0].content.text).toContain('hestia_ops_snapshot');
      expect(hardeningReviewPrompt.messages[0].content.text).toContain('v-harden-server');
      expect(hardeningReviewPrompt.messages[0].content.text).toContain('hestia_ops_diff');
    }

    // TargetId remains optional with description preserved
    const eximMeta = prompts.prompts.find((p) => p.name === 'hestia_diagnose_exim');
    const targetArg = eximMeta?.arguments?.find((a) => a.name === 'targetId');
    expect(targetArg?.required).not.toBe(true);
    expect(targetArg?.description).toContain('Optional target server ID');

    // Native completion/complete on knowledge resource template and prompt targetId
    const topicCompletion = await client.complete({
      ref: { type: 'ref/resource', uri: 'hestia://knowledge/{topic}' },
      argument: { name: 'topic', value: 'OVER' },
    });
    expect(topicCompletion.completion.values).toEqual(['overlay-vps-notes']);

    const coreTopicCompletion = await client.complete({
      ref: { type: 'ref/resource', uri: 'hestia://knowledge/{topic}' },
      argument: { name: 'topic', value: '12-' },
    });
    expect(coreTopicCompletion.completion.values).toContain('12-hestia-cli-reference');

    const ctrlTopicCompletion = await client.complete({
      ref: { type: 'ref/resource', uri: 'hestia://knowledge/{topic}' },
      argument: { name: 'topic', value: '01\n' },
    });
    expect(ctrlTopicCompletion.completion.values).toEqual([]);

    const targetCompletion = await client.complete({
      ref: { type: 'ref/prompt', name: 'hestia_diagnose_exim' },
      argument: { name: 'targetId', value: 'def' },
    });
    expect(targetCompletion.completion.values).toEqual(['default']);

    const hostTargetCompletion = await client.complete({
      ref: { type: 'ref/prompt', name: 'hestia_host_triage' },
      argument: { name: 'targetId', value: 'def' },
    });
    expect(hostTargetCompletion.completion.values).toEqual(['default']);

    const hardeningTargetCompletion = await client.complete({
      ref: { type: 'ref/prompt', name: 'hestia_hardening_review' },
      argument: { name: 'targetId', value: 'def' },
    });
    expect(hardeningTargetCompletion.completion.values).toEqual(['default']);

    const siteDownPrompt = await client.getPrompt({
      name: 'hestia_diagnose_site_down',
      arguments: { domain: 'example.com', user: 'alice', targetId: 'default' },
    });
    expect(siteDownPrompt.messages[0]?.content.type).toBe('text');
    if (siteDownPrompt.messages[0]?.content.type === 'text') {
      expect(siteDownPrompt.messages[0].content.text).toContain('hestia_vhost_http_probe');
      expect(siteDownPrompt.messages[0].content.text).toContain('hestia_tail_log');
      expect(siteDownPrompt.messages[0].content.text).toContain('hestia_php_error_digest');
      expect(siteDownPrompt.messages[0].content.text).toContain('hestia_php_fpm_status');
      expect(siteDownPrompt.messages[0].content.text).toContain('hestia_host_systemd_inspect');
      expect(siteDownPrompt.messages[0].content.text).toContain('hestia_disk_usage_breakdown');
    }

    const siteDownTargetCompletion = await client.complete({
      ref: { type: 'ref/prompt', name: 'hestia_diagnose_site_down' },
      argument: { name: 'targetId', value: 'def' },
    });
    expect(siteDownTargetCompletion.completion.values).toEqual(['default']);
  });
});
