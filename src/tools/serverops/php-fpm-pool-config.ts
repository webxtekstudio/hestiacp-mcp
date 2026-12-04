import { randomBytes } from 'node:crypto';
import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { TOOL_OUTPUT_SCHEMAS } from '../../protocol/output-schemas.js';
import { redactText } from '../../security/redact.js';
import { EXT_PROBE_IDS, registerExtProbes } from '../../transport/ssh/ext-probes.js';
import type { HestiaExecutor } from '../executor.js';
import {
  sshRequiredResult,
  targetIdField,
  transportErrorResult,
  wrapUntrustedOutput,
} from '../shared.js';

registerExtProbes();

export const PHP_FPM_POOL_CONFIG_TOOL_COUNT = 1;

const PHP_FPM_CFG_READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

export interface PhpFpmPoolEntry {
  readonly file: string;
  readonly phpVersion: string;
  readonly poolName: string;
  readonly pm: string | null;
  readonly pmMaxChildren: number | null;
  readonly pmStartServers: number | null;
  readonly pmMinSpareServers: number | null;
  readonly pmMaxSpareServers: number | null;
  readonly pmMaxRequests: number | null;
  readonly memoryLimit: string | null;
  readonly maxExecutionTime: number | null;
  readonly uploadMaxFilesize: string | null;
  readonly postMaxSize: string | null;
  readonly maxInputVars: number | null;
}

export interface PhpFpmIniEntry {
  readonly file: string;
  readonly phpVersion: string;
  readonly memoryLimit: string | null;
  readonly maxExecutionTime: number | null;
  readonly uploadMaxFilesize: string | null;
  readonly postMaxSize: string | null;
  readonly maxInputVars: number | null;
  readonly opcacheEnable: string | null;
  readonly opcacheMemoryMb: number | null;
}

export interface PhpFpmConfigFinding {
  readonly severity: 'medium' | 'low' | 'info';
  readonly scope: string;
  readonly message: string;
}

export interface ParsedPhpFpmPoolConfig {
  readonly nonceMatched: boolean;
  readonly phpVersions: readonly string[];
  readonly pools: readonly PhpFpmPoolEntry[];
  readonly iniDefaults: readonly PhpFpmIniEntry[];
  readonly warnings: readonly string[];
}

function extractPhpVersion(filePath: string): string {
  const m = filePath.match(/^\/etc\/php\/([^/]+)\//);
  return m?.[1] ?? 'unknown';
}

function parseIntSetting(val: string | undefined): number | null {
  if (!val) return null;
  const m = val.trim().match(/^(\d+)/);
  if (!m?.[1]) return null;
  const n = Number.parseInt(m[1], 10);
  return Number.isFinite(n) ? n : null;
}

/**
 * Parses `ext.php_fpm_pool_config` nonced SSH probe output into structured PHP-FPM settings.
 */
export function parsePhpFpmPoolConfigOutput(
  rawStdout: string,
  markerNonce?: string,
  secrets: readonly string[] = [],
): ParsedPhpFpmPoolConfig {
  const redacted = redactText(rawStdout, secrets);
  const sfx = markerNonce ? `:${markerNonce}` : '';
  const versionsMarker = `---PHP_FPM_VERSIONS${sfx}---`;
  const poolsMarker = `---PHP_FPM_POOLS${sfx}---`;
  const iniMarker = `---PHP_FPM_INI${sfx}---`;

  let section: 'versions' | 'pools' | 'ini' | 'tail' = 'versions';
  const phpVersions: string[] = [];
  const pools: PhpFpmPoolEntry[] = [];
  const iniDefaults: PhpFpmIniEntry[] = [];
  const warnings: string[] = [];
  let nonceVal: string | undefined;

  let currentPool: {
    file: string;
    poolName: string;
    settings: Map<string, string>;
  } | null = null;
  let currentIni: {
    file: string;
    settings: Map<string, string>;
  } | null = null;

  const flushPool = () => {
    if (!currentPool) return;
    const s = currentPool.settings;
    pools.push({
      file: currentPool.file,
      phpVersion: extractPhpVersion(currentPool.file),
      poolName: currentPool.poolName,
      pm: s.get('pm') ?? null,
      pmMaxChildren: parseIntSetting(s.get('pm.max_children')),
      pmStartServers: parseIntSetting(s.get('pm.start_servers')),
      pmMinSpareServers: parseIntSetting(s.get('pm.min_spare_servers')),
      pmMaxSpareServers: parseIntSetting(s.get('pm.max_spare_servers')),
      pmMaxRequests: parseIntSetting(s.get('pm.max_requests')),
      memoryLimit: s.get('memory_limit') ?? null,
      maxExecutionTime: parseIntSetting(s.get('max_execution_time')),
      uploadMaxFilesize: s.get('upload_max_filesize') ?? null,
      postMaxSize: s.get('post_max_size') ?? null,
      maxInputVars: parseIntSetting(s.get('max_input_vars')),
    });
    currentPool = null;
  };

  const flushIni = () => {
    if (!currentIni) return;
    const s = currentIni.settings;
    iniDefaults.push({
      file: currentIni.file,
      phpVersion: extractPhpVersion(currentIni.file),
      memoryLimit: s.get('memory_limit') ?? null,
      maxExecutionTime: parseIntSetting(s.get('max_execution_time')),
      uploadMaxFilesize: s.get('upload_max_filesize') ?? null,
      postMaxSize: s.get('post_max_size') ?? null,
      maxInputVars: parseIntSetting(s.get('max_input_vars')),
      opcacheEnable: s.get('opcache.enable') ?? null,
      opcacheMemoryMb: parseIntSetting(s.get('opcache.memory_consumption')),
    });
    currentIni = null;
  };

  for (const rawLine of redacted.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line === versionsMarker) {
      section = 'versions';
      continue;
    }
    if (line === poolsMarker) {
      flushPool();
      flushIni();
      section = 'pools';
      continue;
    }
    if (line === iniMarker) {
      flushPool();
      flushIni();
      section = 'ini';
      continue;
    }
    if (line.startsWith('PHP_FPM_CFG_NONCE=')) {
      nonceVal = line.slice('PHP_FPM_CFG_NONCE='.length).trim();
      section = 'tail';
      continue;
    }

    if (section === 'versions') {
      if (/^[0-9.]+$/.test(line)) {
        phpVersions.push(line);
      }
      continue;
    }

    if (section === 'pools') {
      if (line.startsWith('FILE=')) {
        flushPool();
        currentPool = { file: line.slice(5).trim(), poolName: 'default', settings: new Map() };
        continue;
      }
      if (!currentPool) continue;
      if (line.startsWith('[') && line.endsWith(']')) {
        currentPool.poolName = line.slice(1, -1).trim();
        continue;
      }
      const eq = line.indexOf('=');
      if (eq > 0) {
        const rawKey = line.slice(0, eq).trim();
        const val = line.slice(eq + 1).trim();
        const bracketMatch = rawKey.match(/^php_(?:admin_)?value\[([^\]]+)\]$/);
        const normKey = bracketMatch?.[1] ?? rawKey;
        currentPool.settings.set(normKey, val);
      }
    } else if (section === 'ini') {
      if (line.startsWith('FILE=')) {
        flushIni();
        currentIni = { file: line.slice(5).trim(), settings: new Map() };
        continue;
      }
      if (!currentIni) continue;
      const eq = line.indexOf('=');
      if (eq > 0) {
        currentIni.settings.set(line.slice(0, eq).trim(), line.slice(eq + 1).trim());
      }
    }
  }

  flushPool();
  flushIni();

  const nonceMatched = markerNonce ? nonceVal === undefined || nonceVal === markerNonce : true;
  if (!nonceMatched) {
    warnings.push('PHP-FPM config probe nonce mismatch; output may be truncated.');
  }

  return { nonceMatched, phpVersions, pools, iniDefaults, warnings };
}

/**
 * Registers `hestia_php_fpm_pool_config` on the MCP server.
 */
export function registerPhpFpmPoolConfigTool(server: McpServer, executor: HestiaExecutor): void {
  server.registerTool(
    'hestia_php_fpm_pool_config',
    {
      title: 'Inspect Effective PHP-FPM Pool Configurations',
      description:
        'Inspect installed PHP-FPM versions, pool process manager directives (pm, pm.max_children, start/spare servers), and safe allowlisted php.ini runtime limits (memory_limit, max_execution_time, upload limits, opcache) over SSH without reading environment secrets.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_php_fpm_pool_config,
      annotations: PHP_FPM_CFG_READ_ANNOTATIONS,
    },
    async ({ targetId }) => {
      const resolved = await executor.resolveTargetTransport(targetId, 'hestia_php_fpm_pool_config');
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.executeRegisteredProbe) {
        return sshRequiredResult(
          target.id,
          'hestia_php_fpm_pool_config requires an SSH target to inspect PHP-FPM pool configs.',
        );
      }

      try {
        const nonce = randomBytes(8).toString('hex');
        const probeRes = await transport.executeRegisteredProbe({
          targetId: target.id,
          probeId: EXT_PROBE_IDS.phpFpmPoolConfig,
          params: { nonce },
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: target.policy.maxOutputBytes,
        });

        const parsed = parsePhpFpmPoolConfigOutput(probeRes.stdout, nonce, secrets);
        const findings: PhpFpmConfigFinding[] = [];

        for (const pool of parsed.pools) {
          if (pool.pmMaxChildren !== null && pool.pmMaxChildren <= 5) {
            findings.push({
              severity: 'low',
              scope: `${pool.phpVersion}/${pool.poolName}`,
              message: `pm.max_children=${pool.pmMaxChildren} is very low; bursts may queue waiting for PHP-FPM workers.`,
            });
          }
          if (pool.maxExecutionTime !== null && pool.maxExecutionTime >= 600) {
            findings.push({
              severity: 'medium',
              scope: `${pool.phpVersion}/${pool.poolName}`,
              message: `max_execution_time=${pool.maxExecutionTime}s is high; slow requests can tie up FPM workers.`,
            });
          }
        }
        for (const ini of parsed.iniDefaults) {
          if (ini.opcacheEnable === '0') {
            findings.push({
              severity: 'medium',
              scope: `php${ini.phpVersion}-fpm/php.ini`,
              message: 'OPcache appears disabled (opcache.enable=0), increasing PHP CPU load.',
            });
          }
        }

        const payload = {
          ok: true,
          targetId: target.id,
          transport: 'ssh' as const,
          detectedVersion,
          ...(versionDriftWarning ? { versionDriftWarning } : {}),
          phpVersions: parsed.phpVersions,
          poolCount: parsed.pools.length,
          pools: parsed.pools,
          iniDefaults: parsed.iniDefaults,
          findings,
          warnings: parsed.warnings,
        };

        const lines = [
          ...(versionDriftWarning ? [`[VERSION DRIFT WARNING] ${versionDriftWarning}`] : []),
          `PHP-FPM Pool Config (${target.id}) | versions=${parsed.phpVersions.join(',') || 'none'} | pools=${parsed.pools.length} | findings=${findings.length}`,
          wrapUntrustedOutput('php_fpm_pool_config', redactText(probeRes.stdout, secrets).trim() || '(no output)'),
        ];

        return {
          content: [{ type: 'text', text: lines.join('\n\n') }],
          structuredContent: payload,
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );
}
