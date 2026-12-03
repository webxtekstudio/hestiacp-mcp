import { accessSync, constants, lstatSync, statSync } from 'node:fs';
import path from 'node:path';
import { getCatalogStats } from '../catalog/query.js';
import { EMPTY_OVERLAY_CONFIG } from '../config/overlay.js';
import { TargetRegistry } from '../config/target-registry.js';
import { parseToolsets, TOOLSET_NAMES, type ToolsetName } from '../config/toolsets.js';
import { KnowledgeRepository } from '../knowledge/loader.js';
import { validateAuditLogPath } from '../security/audit-log.js';
import { collectTargetSecrets, redactError, redactText } from '../security/redact.js';
import type { TargetPolicy } from '../security/types.js';
import { createTransport } from '../transport/factory.js';
import type { TransportKind } from '../transport/types.js';
import type { TransportFactory } from '../tools/executor.js';

export interface DoctorCheckResult {
  readonly name: string;
  readonly ok: boolean;
  readonly detail: string;
}

export interface DoctorTargetProbeResult {
  readonly reachable: boolean;
  readonly detectedVersion: string | null;
  readonly versionMatch: boolean;
  readonly error?: string;
}

export interface DoctorTargetReport {
  readonly id: string;
  readonly transport: TransportKind;
  readonly endpoint: string;
  readonly expectedVersion: string;
  readonly riskPosture: string;
  readonly probe?: DoctorTargetProbeResult;
}

export interface DoctorReport {
  readonly ok: boolean;
  readonly serverVersion: string;
  readonly nodeVersion: string;
  readonly probeRequested: boolean;
  readonly enabledToolsets: readonly ToolsetName[];
  readonly auditLogConfigured: boolean;
  readonly checks: readonly DoctorCheckResult[];
  readonly targets: readonly DoctorTargetReport[];
}

export interface RunDoctorCliOptions {
  readonly argv: readonly string[];
  readonly env: NodeJS.ProcessEnv;
  readonly serverVersion: string;
  readonly stdout?: (s: string) => void;
  readonly stderr?: (s: string) => void;
  readonly registry?: TargetRegistry;
  readonly transportFactory?: TransportFactory;
  readonly knowledgeDir?: string;
}

const EXPECTED_CATALOG_COMMAND_COUNT = 526;
const EXPECTED_BUNDLED_KNOWLEDGE_COUNT = 16;
const POSIX_GROUP_WORLD_WRITE_MASK = 0o022;

function formatRiskPosture(policy: TargetPolicy): string {
  const enabled: string[] = [];
  if (policy.allowWrite) enabled.push('write');
  if (policy.allowDestructive) enabled.push('destructive');
  if (policy.allowSystem) enabled.push('system');
  return enabled.length === 0 ? 'read-only' : `read+${enabled.join('+')}`;
}

function collectEnvSecrets(env: NodeJS.ProcessEnv): string[] {
  const secrets: string[] = [];
  if (env.HESTIACP_ACCESS_KEY && env.HESTIACP_ACCESS_KEY.trim().length > 0) {
    secrets.push(env.HESTIACP_ACCESS_KEY.trim());
  }
  if (env.HESTIACP_SECRET_KEY && env.HESTIACP_SECRET_KEY.trim().length > 0) {
    secrets.push(env.HESTIACP_SECRET_KEY.trim());
  }
  return secrets;
}

function checkAuditLogSafety(
  rawAuditPath: string | undefined,
  secrets: readonly string[],
): DoctorCheckResult {
  if (!rawAuditPath || rawAuditPath.trim().length === 0) {
    return {
      name: 'auditLog',
      ok: true,
      detail: 'In-memory ring buffer only (HESTIACP_AUDIT_LOG unset).',
    };
  }

  try {
    const resolved = validateAuditLogPath(rawAuditPath);
    try {
      const stat = lstatSync(resolved);
      if (stat.isSymbolicLink() || !stat.isFile()) {
        return {
          name: 'auditLog',
          ok: false,
          detail: 'Configured audit log path exists and is a symlink or non-regular file.',
        };
      }
      if (process.platform !== 'win32' && (stat.mode & POSIX_GROUP_WORLD_WRITE_MASK) !== 0) {
        return {
          name: 'auditLog',
          ok: false,
          detail: `Configured audit log permissions are too open (${(stat.mode & 0o777).toString(8)}).`,
        };
      }
      accessSync(resolved, constants.W_OK);
      return {
        name: 'auditLog',
        ok: true,
        detail: `Existing audit log file is regular, permission-safe, and writable (${resolved}).`,
      };
    } catch (error) {
      const code = (error as NodeJS.ErrnoException | undefined)?.code;
      if (code !== 'ENOENT') {
        return {
          name: 'auditLog',
          ok: false,
          detail: redactError(error, secrets),
        };
      }

      const parentDir = path.dirname(resolved);
      const parentStat = statSync(parentDir);
      if (!parentStat.isDirectory()) {
        return {
          name: 'auditLog',
          ok: false,
          detail: `Audit log parent path is not a directory (${parentDir}).`,
        };
      }
      accessSync(parentDir, constants.W_OK);
      return {
        name: 'auditLog',
        ok: true,
        detail: `Audit log parent directory exists and is writable (${parentDir}).`,
      };
    }
  } catch (error) {
    return {
      name: 'auditLog',
      ok: false,
      detail: redactError(error, secrets),
    };
  }
}

function formatHumanReport(report: DoctorReport): string {
  const lines: string[] = [
    `hestiacp-mcp doctor v${report.serverVersion} (${report.ok ? 'PASS' : 'FAIL'})`,
    `Node: ${report.nodeVersion}`,
    `Toolsets: ${report.enabledToolsets.join(', ') || 'none'}`,
    `Audit log disk persistence: ${report.auditLogConfigured ? 'enabled' : 'memory-only'}`,
    '',
    'Checks:',
  ];

  for (const check of report.checks) {
    lines.push(`  [${check.ok ? 'OK' : 'FAIL'}] ${check.name}: ${check.detail}`);
  }

  lines.push('');
  lines.push(`Targets (${report.targets.length}):`);
  if (report.targets.length === 0) {
    lines.push('  (none configured)');
  } else {
    for (const target of report.targets) {
      const base = `  - ${target.id} [${target.transport}] ${target.endpoint} (expected ${target.expectedVersion}, posture: ${target.riskPosture})`;
      if (!target.probe) {
        lines.push(base);
        continue;
      }
      const probeDetail = target.probe.reachable
        ? `reachable, detected=${target.probe.detectedVersion ?? 'unknown'}, versionMatch=${target.probe.versionMatch}`
        : `unreachable (${target.probe.error ?? 'version probe failed'})`;
      lines.push(`${base} -> ${probeDetail}`);
    }
  }

  return `${lines.join('\n')}\n`;
}

/**
 * Runs pre-flight diagnostics for hestiacp-mcp configuration, catalog, knowledge,
 * audit log path safety, and optional read-only target version probing.
 */
export async function runDoctorCli(options: RunDoctorCliOptions): Promise<number> {
  const writeStdout = options.stdout ?? ((s: string) => process.stdout.write(s));
  const jsonOutput = options.argv.includes('--json');
  const probeRequested = options.argv.includes('--probe');
  const transportFactory = options.transportFactory ?? createTransport;
  const envSecrets = collectEnvSecrets(options.env);

  const checks: DoctorCheckResult[] = [];

  // 1. Node runtime check (>= 22)
  const nodeVersion = process.versions.node;
  const nodeMajor = Number.parseInt(nodeVersion.split('.')[0] ?? '0', 10);
  const nodeOk = Number.isFinite(nodeMajor) && nodeMajor >= 22;
  checks.push({
    name: 'node',
    ok: nodeOk,
    detail: nodeOk
      ? `Node.js v${nodeVersion} satisfies >=22.0.0.`
      : `Node.js v${nodeVersion} is below required >=22.0.0.`,
  });

  // 2. Bundled catalog check (526 commands)
  let catalogOk = false;
  try {
    const catalogStats = getCatalogStats();
    catalogOk = catalogStats.total === EXPECTED_CATALOG_COMMAND_COUNT;
    checks.push({
      name: 'catalog',
      ok: catalogOk,
      detail: catalogOk
        ? `Bundled catalog loaded (${catalogStats.total} commands, verified ${catalogStats.verifiedHestiaVersion}).`
        : `Expected ${EXPECTED_CATALOG_COMMAND_COUNT} catalog commands, found ${catalogStats.total}.`,
    });
  } catch (error) {
    checks.push({
      name: 'catalog',
      ok: false,
      detail: redactError(error, envSecrets),
    });
  }

  // 3. Target registry & config files check
  let registry: TargetRegistry | undefined = options.registry;
  let registryError: string | undefined;
  if (!registry) {
    try {
      registry = TargetRegistry.fromEnv(options.env);
    } catch (error) {
      registryError = redactError(error, envSecrets);
    }
  }

  if (registry) {
    const targetIds = registry.listTargetIds();
    const overlay = registry.getOverlay();
    checks.push({
      name: 'registry',
      ok: true,
      detail: `Loaded ${targetIds.length} target(s), overlay commands=${overlay.commands.length}, overlay statusFiles=${overlay.statusFiles.length}, overlay guides=${overlay.guides.length}.`,
    });
  } else {
    checks.push({
      name: 'registry',
      ok: false,
      detail: registryError ?? 'Failed to load target registry.',
    });
  }

  // 4. Bundled knowledge check (16 guides)
  try {
    const overlay = registry?.getOverlay() ?? EMPTY_OVERLAY_CONFIG;
    const knowledge = new KnowledgeRepository(overlay, options.knowledgeDir);
    const bundledGuides = knowledge
      .listSummaries()
      .filter((guide) => guide.scope !== 'overlay');
    const knowledgeOk = bundledGuides.length === EXPECTED_BUNDLED_KNOWLEDGE_COUNT;
    checks.push({
      name: 'knowledge',
      ok: knowledgeOk,
      detail: knowledgeOk
        ? `Bundled knowledge loaded (${bundledGuides.length} guides, verified ${knowledge.getVerifiedHestiaVersion()}).`
        : `Expected ${EXPECTED_BUNDLED_KNOWLEDGE_COUNT} bundled knowledge guides, found ${bundledGuides.length}.`,
    });
  } catch (error) {
    checks.push({
      name: 'knowledge',
      ok: false,
      detail: redactError(error, envSecrets),
    });
  }

  // 5. Toolsets check
  let enabledToolsets: readonly ToolsetName[] = [];
  if (registry) {
    const enabledSet = registry.getEnabledToolsets();
    enabledToolsets = TOOLSET_NAMES.filter((name) => enabledSet.has(name));
    checks.push({
      name: 'toolsets',
      ok: true,
      detail: `Enabled toolsets (${enabledToolsets.length}): ${enabledToolsets.join(', ')}.`,
    });
  } else {
    try {
      const parsedSet = parseToolsets(options.env.HESTIACP_TOOLSETS);
      enabledToolsets = TOOLSET_NAMES.filter((name) => parsedSet.has(name));
      checks.push({
        name: 'toolsets',
        ok: true,
        detail: `Enabled toolsets (${enabledToolsets.length}): ${enabledToolsets.join(', ')}.`,
      });
    } catch (error) {
      checks.push({
        name: 'toolsets',
        ok: false,
        detail: redactError(error, envSecrets),
      });
    }
  }

  // 6. Audit log path check
  const auditLogPath = registry?.getAuditLogPath() ?? options.env.HESTIACP_AUDIT_LOG;
  const auditLogConfigured = Boolean(auditLogPath && auditLogPath.trim().length > 0);
  checks.push(checkAuditLogSafety(auditLogPath, envSecrets));

  // 7. Target profiles and optional read-only probes
  const targetReports: DoctorTargetReport[] = [];
  if (registry) {
    const summaries = registry.listRedactedSummaries();
    const allSecrets = [
      ...envSecrets,
      ...summaries.flatMap((summary) => collectTargetSecrets(registry.get(summary.id))),
    ];

    for (const summary of summaries) {
      const target = registry.get(summary.id);
      const targetSecrets = collectTargetSecrets(target);
      const combinedSecrets = [...allSecrets, ...targetSecrets];

      let probe: DoctorTargetProbeResult | undefined;
      if (probeRequested) {
        const transport = transportFactory(target);
        let detectedVersion: string | null = null;
        let probeError: string | undefined;
        try {
          const rawVersion = transport.detectVersion
            ? await transport.detectVersion(target.policy.timeoutMs)
            : null;
          detectedVersion =
            typeof rawVersion === 'string' && rawVersion.trim().length > 0
              ? rawVersion.trim()
              : null;
        } catch (error) {
          probeError = redactError(error, combinedSecrets);
        } finally {
          if (transport.close) {
            await transport.close().catch(() => undefined);
          }
        }

        const reachable = !probeError && detectedVersion !== null;
        probe = {
          reachable,
          detectedVersion,
          versionMatch: reachable && detectedVersion === target.expectedVersion,
          ...(probeError ? { error: probeError } : {}),
        };
      }

      targetReports.push({
        id: summary.id,
        transport: summary.transport,
        endpoint: redactText(summary.endpoint, combinedSecrets),
        expectedVersion: summary.expectedVersion,
        riskPosture: formatRiskPosture(summary.policy),
        ...(probe ? { probe } : {}),
      });
    }
  }

  const allChecksOk = checks.every((check) => check.ok);
  const allProbesOk =
    !probeRequested ||
    targetReports.every((target) => target.probe?.reachable === true);

  const report: DoctorReport = {
    ok: allChecksOk && allProbesOk,
    serverVersion: options.serverVersion,
    nodeVersion,
    probeRequested,
    enabledToolsets,
    auditLogConfigured,
    checks,
    targets: targetReports,
  };

  if (jsonOutput) {
    writeStdout(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    writeStdout(formatHumanReport(report));
  }

  return report.ok ? 0 : 1;
}
