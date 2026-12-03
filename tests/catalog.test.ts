import { describe, expect, it } from 'vitest';
import { getHestiaExitCode, HESTIA_EXIT_CODES } from '../src/catalog/exit-codes.js';
import { GENERATED_CATALOG } from '../src/catalog/generated-catalog.js';
import { BLOCKED_COMMANDS } from '../src/catalog/overrides.js';
import {
  describeCommand,
  formatCommandUsage,
  getCatalogMetadata,
  getCatalogStats,
  getCommand,
  searchCommands,
} from '../src/catalog/query.js';
import { COMMAND_DOMAINS, RISK_CLASSES } from '../src/catalog/types.js';

describe('HestiaCP 1.10.10 command catalog', () => {
  it('contains 526 unique commands verified against 1.10.10', () => {
    const metadata = getCatalogMetadata();
    expect(metadata.verifiedHestiaVersion).toBe('1.10.10');
    expect(metadata.commandCount).toBe(526);
    expect(GENERATED_CATALOG.commands).toHaveLength(526);

    const uniqueNames = new Set(GENERATED_CATALOG.commands.map((cmd) => cmd.name));
    expect(uniqueNames.size).toBe(526);
  });

  it('covers all 13 domains and 5 risk classes with consistent stats', () => {
    const stats = getCatalogStats();
    expect(COMMAND_DOMAINS).toHaveLength(13);
    expect(RISK_CLASSES).toHaveLength(5);

    const domainTotal = Object.values(stats.byDomain).reduce((sum, count) => sum + count, 0);
    const riskTotal = Object.values(stats.byRisk).reduce((sum, count) => sum + count, 0);

    expect(domainTotal).toBe(526);
    expect(riskTotal).toBe(526);
    for (const domain of COMMAND_DOMAINS) {
      expect(stats.byDomain[domain]).toBeGreaterThan(0);
    }
    for (const risk of RISK_CLASSES) {
      expect(stats.byRisk[risk]).toBeGreaterThan(0);
    }
    expect(stats.supportsJsonCount).toBeGreaterThan(90);
    expect(stats.longRunningCount).toBeGreaterThan(80);
  });

  it('defines all 21 HestiaCP error exit codes plus 0 OK', () => {
    for (let code = 0; code <= 21; code += 1) {
      const info = HESTIA_EXIT_CODES[code];
      expect(info).toBeDefined();
      expect(info?.code).toBe(code);
      expect(info?.name.length).toBeGreaterThan(0);
      expect(info?.description.length).toBeGreaterThan(0);
    }

    expect(getHestiaExitCode(0).name).toBe('OK');
    expect(getHestiaExitCode(3).name).toBe('E_NOTEXIST');
    expect(getHestiaExitCode(21).name).toBe('E_BACKUP');
    expect(getHestiaExitCode(999)).toEqual({
      code: 999,
      name: 'E_UNKNOWN_999',
      description: 'Unmapped HestiaCP exit code (999).',
      retryable: false,
    });
  });

  it('marks every catalog-present blocked command as non-executable', () => {
    const blockedNames = Object.keys(BLOCKED_COMMANDS);
    expect(blockedNames).toContain('v-make-tmp-file');
    expect(blockedNames).toContain('v-run-cli-cmd');
    expect(blockedNames).toContain('v-check-api-key');

    for (const name of blockedNames) {
      const cmd = getCommand(name);
      if (name === 'v-make-tmp-file') {
        expect(cmd).toBeUndefined();
        continue;
      }
      expect(cmd).toBeDefined();
      expect(cmd?.risk).toBe('blocked');
      expect(cmd?.blockedReason).toBeTruthy();

      const desc = describeCommand(name);
      expect(desc?.isExecutable).toBe(false);
    }
  });

  it('supports search filtering, usage formatting, and sequential arg positions', () => {
    const webRead = searchCommands({
      query: 'web',
      domain: 'web',
      risk: 'read',
      includeBlocked: false,
      limit: 20,
    });
    expect(webRead.length).toBeGreaterThan(0);
    expect(webRead.every((cmd) => cmd.domain === 'web' && cmd.risk === 'read')).toBe(true);

    const listWebDomains = getCommand('v-list-web-domains');
    expect(listWebDomains).toBeDefined();
    expect(listWebDomains?.supportsJson).toBe(true);
    expect(formatCommandUsage(listWebDomains!)).toBe('v-list-web-domains USER [FORMAT]');

    for (const cmd of GENERATED_CATALOG.commands) {
      cmd.args.forEach((arg, index) => {
        expect(arg.position).toBe(index + 1);
      });
    }
  });
});
