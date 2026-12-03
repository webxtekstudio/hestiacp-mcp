import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { TOOL_OUTPUT_SCHEMAS } from '../../protocol/output-schemas.js';
import { redactText } from '../../security/redact.js';
import { EXT_PROBE_IDS, registerExtProbes } from '../../transport/ssh/ext-probes.js';
import type { HestiaExecutor } from '../executor.js';
import {
  parseMarkerSections,
  sshRequiredResult,
  targetIdField,
  transportErrorResult,
  wrapUntrustedOutput,
} from '../shared.js';

registerExtProbes();

export const POSTGRES_HEALTH_TOOL_COUNT = 1;

const POSTGRES_READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

export interface PostgresDatabaseSizeEntry {
  readonly name: string;
  readonly sizeBytes: number;
  readonly sizeMb: number;
}

export type PostgresHealthStatus = 'healthy' | 'warning' | 'down' | 'not_installed';

export interface ParsedPostgresHealth {
  readonly installed: boolean;
  readonly alive: boolean;
  readonly status: PostgresHealthStatus;
  readonly version: string | null;
  readonly activeConnections: number | null;
  readonly totalConnections: number | null;
  readonly maxConnections: number | null;
  readonly connectionUtilizationPct: number | null;
  readonly blksHit: number | null;
  readonly blksRead: number | null;
  readonly cacheHitRatioPct: number | null;
  readonly databases: readonly PostgresDatabaseSizeEntry[];
  readonly warnings: readonly string[];
}

function parseIntOrNull(raw: string | undefined): number | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!/^-?\d+$/.test(trimmed)) return null;
  const num = Number.parseInt(trimmed, 10);
  return Number.isFinite(num) ? num : null;
}

function parseFloatOrNull(raw: string | undefined): number | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!/^-?\d+(?:\.\d+)?$/.test(trimmed)) return null;
  const num = Number.parseFloat(trimmed);
  return Number.isFinite(num) ? num : null;
}

/**
 * Parses `ext.postgres_health` SSH probe output into structured PostgreSQL metrics.
 */
export function parsePostgresHealthOutput(
  rawStdout: string,
  secrets: readonly string[] = [],
): ParsedPostgresHealth {
  const redacted = redactText(rawStdout, secrets);
  if (/^\s*POSTGRES_STATUS=not_installed\b/m.test(redacted)) {
    return {
      installed: false,
      alive: false,
      status: 'not_installed',
      version: null,
      activeConnections: null,
      totalConnections: null,
      maxConnections: null,
      connectionUtilizationPct: null,
      blksHit: null,
      blksRead: null,
      cacheHitRatioPct: null,
      databases: [],
      warnings: [],
    };
  }

  const sections = parseMarkerSections(redacted, /^---([A-Z0-9_]+)---$/);
  const readyLines = (sections['PG_ISREADY'] ?? []).map((l) => l.trim()).filter(Boolean);
  const alive = readyLines.some((l) => /accepting connections/i.test(l));

  const versionLines = (sections['PG_VERSION'] ?? []).map((l) => l.trim()).filter(Boolean);
  const version = versionLines[0] ?? null;

  let maxConnections: number | null = null;
  let activeConnections: number | null = null;
  let totalConnections: number | null = null;
  let blksHit: number | null = null;
  let blksRead: number | null = null;
  let cacheHitRatioPct: number | null = null;

  const metricsLine = (sections['PG_METRICS'] ?? [])
    .map((l) => l.trim())
    .find((l) => l.includes('|'));
  if (metricsLine) {
    const parts = metricsLine.split('|');
    maxConnections = parseIntOrNull(parts[0]);
    activeConnections = parseIntOrNull(parts[1]);
    totalConnections = parseIntOrNull(parts[2]);
    blksHit = parseIntOrNull(parts[3]);
    blksRead = parseIntOrNull(parts[4]);
    cacheHitRatioPct = parseFloatOrNull(parts[5]);
  }

  const connectionUtilizationPct =
    totalConnections !== null && maxConnections !== null && maxConnections > 0
      ? Number(((totalConnections / maxConnections) * 100).toFixed(2))
      : null;

  const databases: PostgresDatabaseSizeEntry[] = [];
  for (const rawLine of sections['PG_DATABASES'] ?? []) {
    const line = rawLine.trim();
    if (!line || !line.includes('|')) continue;
    const sep = line.lastIndexOf('|');
    const name = line.slice(0, sep).trim();
    const sizeBytes = parseIntOrNull(line.slice(sep + 1));
    if (!name || sizeBytes === null) continue;
    databases.push({
      name,
      sizeBytes,
      sizeMb: Number((sizeBytes / (1024 * 1024)).toFixed(2)),
    });
  }

  const warnings: string[] = [];
  let status: PostgresHealthStatus = 'healthy';

  if (!alive) {
    status = 'down';
    warnings.push('PostgreSQL is installed but pg_isready did not report accepting connections.');
  }
  if (connectionUtilizationPct !== null && connectionUtilizationPct >= 80) {
    if (status === 'healthy') status = 'warning';
    warnings.push(
      `PostgreSQL connection utilization is high (${connectionUtilizationPct}% of max_connections=${String(maxConnections)}).`,
    );
  }
  if (
    cacheHitRatioPct !== null &&
    cacheHitRatioPct < 90 &&
    blksHit !== null &&
    blksRead !== null &&
    blksHit + blksRead >= 1000
  ) {
    if (status === 'healthy') status = 'warning';
    warnings.push(
      `PostgreSQL buffer cache hit ratio is low (${cacheHitRatioPct}%, blks_hit=${blksHit}, blks_read=${blksRead}).`,
    );
  }

  return {
    installed: true,
    alive,
    status,
    version,
    activeConnections,
    totalConnections,
    maxConnections,
    connectionUtilizationPct,
    blksHit,
    blksRead,
    cacheHitRatioPct,
    databases,
    warnings,
  };
}

/**
 * Registers the read-only `hestia_postgres_health` ServerOps tool.
 */
export function registerPostgresHealthTool(
  server: McpServer,
  executor: HestiaExecutor,
): void {
  server.registerTool(
    'hestia_postgres_health',
    {
      title: 'PostgreSQL Health Check',
      description:
        'Check PostgreSQL readiness (pg_isready), server version, active/max connections, database sizes, and buffer cache hit ratio over SSH, or return POSTGRES_NOT_INSTALLED cleanly on MariaDB-only hosts.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_postgres_health,
      annotations: POSTGRES_READ_ANNOTATIONS,
    },
    async ({ targetId }) => {
      const resolved = await executor.resolveTargetTransport(
        targetId,
        'hestia_postgres_health',
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.executeRegisteredProbe) {
        return sshRequiredResult(
          target.id,
          'PostgreSQL health check requires an SSH target transport.',
        );
      }

      try {
        const probeRes = await transport.executeRegisteredProbe({
          targetId: target.id,
          probeId: EXT_PROBE_IDS.postgresHealth,
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: 32_768,
        });

        const parsed = parsePostgresHealthOutput(probeRes.stdout, secrets);

        if (!parsed.installed) {
          const textLines: string[] = [];
          if (versionDriftWarning) {
            textLines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
          }
          textLines.push(
            `PostgreSQL Health (${target.id}): not installed (POSTGRES_NOT_INSTALLED).`,
          );

          return {
            content: [{ type: 'text', text: textLines.join('\n\n') }],
            structuredContent: {
              ok: true,
              targetId: target.id,
              transport: 'ssh',
              status: 'not_installed',
              reasonCode: 'POSTGRES_NOT_INSTALLED',
              installed: false,
              alive: false,
              databases: [],
              warnings: [],
              detectedVersion,
              ...(versionDriftWarning ? { versionDriftWarning } : {}),
            },
          };
        }

        const redactedStdout = redactText(probeRes.stdout, secrets).trim();
        const redactedStderr = redactText(probeRes.stderr, secrets).trim();
        const lines: string[] = [];
        if (versionDriftWarning) {
          lines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        lines.push(
          `PostgreSQL Health (${target.id}): status=${parsed.status}, alive=${String(parsed.alive)}, connections=${String(parsed.totalConnections)}/${String(parsed.maxConnections)} (active=${String(parsed.activeConnections)}, util=${parsed.connectionUtilizationPct !== null ? `${parsed.connectionUtilizationPct}%` : 'n/a'}), cacheHitRatio=${parsed.cacheHitRatioPct !== null ? `${parsed.cacheHitRatioPct}%` : 'n/a'}, databases=${parsed.databases.length}.`,
        );
        if (parsed.warnings.length > 0) {
          lines.push(`Warnings: ${parsed.warnings.join('; ')}`);
        }
        if (redactedStdout.length > 0) {
          lines.push(wrapUntrustedOutput('postgres_health', redactedStdout));
        }
        if (redactedStderr.length > 0) {
          lines.push(wrapUntrustedOutput('postgres_health:stderr', redactedStderr));
        }

        return {
          content: [{ type: 'text', text: lines.join('\n\n') }],
          structuredContent: {
            ok: probeRes.ok,
            targetId: target.id,
            transport: 'ssh',
            ...parsed,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          ...(probeRes.ok ? {} : { isError: true }),
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );
}
