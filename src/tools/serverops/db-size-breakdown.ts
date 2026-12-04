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

export const DB_SIZE_BREAKDOWN_TOOL_COUNT = 1;

const DB_SIZE_READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

export interface DatabaseSizeEntry {
  readonly schema: string;
  readonly tableCount: number;
  readonly totalMb: number;
  readonly overheadMb: number;
}

export interface TableSizeEntry {
  readonly schema: string;
  readonly table: string;
  readonly engine: string;
  readonly rows: number;
  readonly totalMb: number;
  readonly overheadMb: number;
}

export interface MyisamTableEntry {
  readonly schema: string;
  readonly table: string;
  readonly totalMb: number;
}

export interface ParsedMariadbSizeBreakdown {
  readonly nonceMatched: boolean;
  readonly dbBinAvailable: boolean;
  readonly authAvailable: boolean;
  readonly databases: readonly DatabaseSizeEntry[];
  readonly topTables: readonly TableSizeEntry[];
  readonly myisamTables: readonly MyisamTableEntry[];
  readonly warnings: readonly string[];
}

function parseFloatOrZero(raw: string | undefined): number {
  if (!raw) return 0;
  const n = Number.parseFloat(raw.trim());
  return Number.isFinite(n) && n >= 0 ? Math.round(n * 100) / 100 : 0;
}

function parseIntOrZero(raw: string | undefined): number {
  if (!raw) return 0;
  const n = Number.parseInt(raw.trim(), 10);
  return Number.isFinite(n) && n >= 0 ? n : 0;
}

/**
 * Parses `ext.mariadb_size_breakdown` probe output into DB and table size rankings.
 */
export function parseMariadbSizeBreakdownOutput(
  rawStdout: string,
  markerNonce?: string,
  secrets: readonly string[] = [],
): ParsedMariadbSizeBreakdown {
  const redacted = redactText(rawStdout, secrets);
  const sfx = markerNonce ? `:${markerNonce}` : '';
  const markers = new Map<string, string>([
    [`---DB_SIZE_META${sfx}---`, 'meta'],
    [`---DB_SIZE_DBS${sfx}---`, 'dbs'],
    [`---DB_SIZE_TABLES${sfx}---`, 'tables'],
    [`---DB_SIZE_MYISAM${sfx}---`, 'myisam'],
  ]);

  let section = 'meta';
  const kv = new Map<string, string>();
  const databases: DatabaseSizeEntry[] = [];
  const topTables: TableSizeEntry[] = [];
  const myisamTables: MyisamTableEntry[] = [];
  const warnings: string[] = [];
  let authFailed = false;

  for (const rawLine of redacted.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const next = markers.get(line);
    if (next) {
      section = next;
      continue;
    }
    const eq = line.indexOf('=');
    if (eq > 0 && /^[A-Z0-9_]+$/.test(line.slice(0, eq))) {
      kv.set(line.slice(0, eq), line.slice(eq + 1));
      continue;
    }

    if (/^ERROR\s+\d+|Access denied|Can't connect to local/i.test(line)) {
      authFailed = true;
      continue;
    }

    const cols = line.split('\t');
    if (section === 'dbs' && cols.length >= 4) {
      databases.push({
        schema: cols[0]!,
        tableCount: parseIntOrZero(cols[1]),
        totalMb: parseFloatOrZero(cols[2]),
        overheadMb: parseFloatOrZero(cols[3]),
      });
    } else if (section === 'tables' && cols.length >= 6) {
      topTables.push({
        schema: cols[0]!,
        table: cols[1]!,
        engine: cols[2] || 'unknown',
        rows: parseIntOrZero(cols[3]),
        totalMb: parseFloatOrZero(cols[4]),
        overheadMb: parseFloatOrZero(cols[5]),
      });
    } else if (section === 'myisam' && cols.length >= 3) {
      myisamTables.push({
        schema: cols[0]!,
        table: cols[1]!,
        totalMb: parseFloatOrZero(cols[2]),
      });
    }
  }

  const dbBin = kv.get('DB_BIN') ?? 'none';
  const dbBinAvailable = dbBin !== 'none' && dbBin.length > 0;
  const authAvailable = dbBinAvailable && !authFailed;
  if (!dbBinAvailable) {
    warnings.push('Neither mariadb nor mysql client binary was found on the host.');
  } else if (authFailed) {
    warnings.push('Direct MariaDB/MySQL socket authentication was unavailable for the SSH user.');
  }

  const nonceVal = kv.get('DB_SIZE_NONCE');
  const nonceMatched = markerNonce ? nonceVal === undefined || nonceVal === markerNonce : true;
  if (!nonceMatched) {
    warnings.push('DB size probe nonce mismatch; output may be truncated.');
  }

  return {
    nonceMatched,
    dbBinAvailable,
    authAvailable,
    databases,
    topTables,
    myisamTables,
    warnings,
  };
}

/**
 * Registers `hestia_db_size_breakdown` on the MCP server.
 */
export function registerDbSizeBreakdownTool(server: McpServer, executor: HestiaExecutor): void {
  server.registerTool(
    'hestia_db_size_breakdown',
    {
      title: 'Inspect MariaDB Database and Table Size Breakdown',
      description:
        'Query MariaDB/MySQL information_schema.TABLES via SSH (read-only) to inspect per-database sizes, top 20 largest tables, InnoDB overhead fragmentation (>=50 MB), and legacy MyISAM tables.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_db_size_breakdown,
      annotations: DB_SIZE_READ_ANNOTATIONS,
    },
    async ({ targetId }) => {
      const resolved = await executor.resolveTargetTransport(targetId, 'hestia_db_size_breakdown');
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.executeRegisteredProbe) {
        return sshRequiredResult(
          target.id,
          'hestia_db_size_breakdown requires an SSH target to query database table sizes.',
        );
      }

      try {
        const nonce = randomBytes(8).toString('hex');
        const probeRes = await transport.executeRegisteredProbe({
          targetId: target.id,
          probeId: EXT_PROBE_IDS.mariadbSizeBreakdown,
          params: { nonce },
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: target.policy.maxOutputBytes,
        });

        const parsed = parseMariadbSizeBreakdownOutput(probeRes.stdout, nonce, secrets);
        const fragmentedTables = parsed.topTables.filter((t) => t.overheadMb >= 50);
        const totalMb = Math.round(parsed.databases.reduce((acc, d) => acc + d.totalMb, 0) * 100) / 100;
        const totalOverheadMb =
          Math.round(parsed.databases.reduce((acc, d) => acc + d.overheadMb, 0) * 100) / 100;

        const recommendations: string[] = [];
        if (fragmentedTables.length > 0) {
          recommendations.push(
            `${fragmentedTables.length} large table(s) show >=50 MB data_free overhead; consider scheduled OPTIMIZE TABLE during maintenance windows.`,
          );
        }
        if (parsed.myisamTables.length > 0) {
          recommendations.push(
            `Found ${parsed.myisamTables.length} legacy MyISAM table(s); consider migrating to InnoDB for crash safety and row-level locking.`,
          );
        }

        const payload = {
          ok: true,
          targetId: target.id,
          transport: 'ssh' as const,
          detectedVersion,
          ...(versionDriftWarning ? { versionDriftWarning } : {}),
          authAvailable: parsed.authAvailable,
          databaseCount: parsed.databases.length,
          totalMb,
          totalOverheadMb,
          databases: parsed.databases,
          topTables: parsed.topTables,
          fragmentedTables,
          myisamTables: parsed.myisamTables,
          warnings: parsed.warnings,
          recommendations,
        };

        const lines = [
          ...(versionDriftWarning ? [`[VERSION DRIFT WARNING] ${versionDriftWarning}`] : []),
          `MariaDB Size Breakdown (${target.id}) | auth=${parsed.authAvailable} | databases=${parsed.databases.length} | totalMB=${totalMb} | overheadMB=${totalOverheadMb} | myisam=${parsed.myisamTables.length}`,
          wrapUntrustedOutput('db_size_breakdown', redactText(probeRes.stdout, secrets).trim() || '(no output)'),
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
