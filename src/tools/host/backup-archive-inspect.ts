import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { TOOL_OUTPUT_SCHEMAS } from '../../protocol/output-schemas.js';
import { redactText } from '../../security/redact.js';
import { validateArgValue } from '../../security/validators.js';
import {
  EXT_PROBE_IDS,
  registerExtProbes,
  validateBackupArchiveName,
} from '../../transport/ssh/ext-probes.js';
import type { HestiaExecutor } from '../executor.js';
import {
  invalidArgsResult,
  parseMarkerSections,
  sshRequiredResult,
  targetIdField,
  transportErrorResult,
  wrapUntrustedOutput,
} from '../shared.js';

registerExtProbes();

export const BACKUP_ARCHIVE_INSPECT_TOOL_COUNT = 1;

const BACKUP_INSPECT_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

export interface TarArchiveInspectionSummary {
  readonly exists: boolean;
  readonly archiveSizeBytes: number | null;
  readonly modifiedAt: string | null;
  readonly fileMode: string | null;
  readonly ownerGroup: string | null;
  readonly entryCount: number;
  readonly truncatedByHead: boolean;
  readonly hasWebFiles: boolean;
  readonly hasDatabaseDumps: boolean;
  readonly hasMailData: boolean;
  readonly hasCronData: boolean;
  readonly hasDnsData: boolean;
  readonly hasUserConfig: boolean;
  readonly restoreReady: boolean;
  readonly sampleEntries: readonly string[];
}

/**
 * Parses `ext.backup_archive_inspect` tar-mode probe output into restore-readiness metadata.
 */
export function parseTarArchiveInspection(
  rawStdout: string,
  secrets: readonly string[],
): TarArchiveInspectionSummary {
  const sections = parseMarkerSections(
    redactText(rawStdout, secrets),
    /^---([A-Z0-9_]+)---$/,
  );
  const metaLines = (sections['ARCHIVE_META'] ?? [])
    .map((line) => line.trim())
    .filter((line) => line.length > 0);

  const exists = metaLines.some((line) => line === 'EXISTS=1');
  if (!exists) {
    return {
      exists: false,
      archiveSizeBytes: null,
      modifiedAt: null,
      fileMode: null,
      ownerGroup: null,
      entryCount: 0,
      truncatedByHead: false,
      hasWebFiles: false,
      hasDatabaseDumps: false,
      hasMailData: false,
      hasCronData: false,
      hasDnsData: false,
      hasUserConfig: false,
      restoreReady: false,
      sampleEntries: [],
    };
  }

  let archiveSizeBytes: number | null = null;
  let modifiedAt: string | null = null;
  let fileMode: string | null = null;
  let ownerGroup: string | null = null;

  const statLine = metaLines.find((line) => !line.startsWith('EXISTS=') && line.includes('|'));
  if (statLine) {
    const parts = statLine.split('|');
    const sizeNum = Number.parseInt(parts[0] ?? '', 10);
    if (Number.isFinite(sizeNum) && sizeNum >= 0) {
      archiveSizeBytes = sizeNum;
    }
    const mtimeNum = Number.parseInt(parts[1] ?? '', 10);
    if (Number.isFinite(mtimeNum) && mtimeNum > 0) {
      modifiedAt = new Date(mtimeNum * 1000).toISOString();
    }
    fileMode = parts[2]?.trim() || null;
    ownerGroup = parts[3]?.trim() || null;
  }

  const entries = (sections['TAR_ENTRIES'] ?? [])
    .map((line) => line.trim())
    .filter((line) => line.length > 0);

  const hasWebFiles = entries.some(
    (entry) => /(?:^|\/)web\/[^/]+\//i.test(entry) || /(?:^|\/)public_html\//i.test(entry),
  );
  const hasDatabaseDumps = entries.some(
    (entry) =>
      /(?:^|\/)db\//i.test(entry) || /\.sql(?:\.(?:gz|zst|bz2|xz))?$/i.test(entry),
  );
  const hasMailData = entries.some((entry) => /(?:^|\/)mail\/[^/]+\//i.test(entry));
  const hasCronData = entries.some((entry) => /(?:^|\/)cron\//i.test(entry));
  const hasDnsData = entries.some((entry) => /(?:^|\/)dns\//i.test(entry));
  const hasUserConfig = entries.some((entry) => /(?:^|\/)(?:user|hestia)\.conf$/i.test(entry));

  const entryCount = entries.length;
  const restoreReady =
    entryCount > 0 && (hasWebFiles || hasDatabaseDumps || hasMailData || hasUserConfig);

  return {
    exists: true,
    archiveSizeBytes,
    modifiedAt,
    fileMode,
    ownerGroup,
    entryCount,
    truncatedByHead: entryCount >= 200,
    hasWebFiles,
    hasDatabaseDumps,
    hasMailData,
    hasCronData,
    hasDnsData,
    hasUserConfig,
    restoreReady,
    sampleEntries: entries.slice(0, 25),
  };
}

/**
 * Registers the read-only `hestia_backup_archive_inspect` diagnostics tool.
 */
export function registerBackupArchiveInspectTool(
  server: McpServer,
  executor: HestiaExecutor,
): void {
  server.registerTool(
    'hestia_backup_archive_inspect',
    {
      title: 'Inspect Backup Archive Restore-Readiness',
      description:
        'Inspect a HestiaCP tar archive under /backup (tar -tf bounded to 200 entries, never extracts files) or read-only v-restic-manager --status over SSH to verify restore-readiness.',
      inputSchema: z.object({
        mode: z
          .enum(['tar', 'restic'])
          .describe('Inspection mode: "tar" for /backup/*.tar* archives or "restic" for v-restic-manager status.'),
        archiveName: z
          .string()
          .min(1)
          .max(150)
          .optional()
          .describe('Tar archive filename under /backup (required when mode is "tar"), e.g. admin.2026-12-03_04-00-00.tar.'),
        user: z
          .string()
          .min(1)
          .max(64)
          .optional()
          .describe('Optional HestiaCP username (used when mode is "restic").'),
        targetId: targetIdField,
      }),
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_backup_archive_inspect,
      annotations: BACKUP_INSPECT_ANNOTATIONS,
    },
    async ({ mode, archiveName, user, targetId }) => {
      let validatedArchiveName: string | undefined;
      if (mode === 'tar') {
        const archiveCheck = validateBackupArchiveName(archiveName);
        if (!archiveCheck.ok) {
          return invalidArgsResult(`Invalid archiveName: ${archiveCheck.error}`);
        }
        validatedArchiveName = archiveCheck.value;
      }

      let validatedUser: string | undefined;
      if (user !== undefined) {
        const userCheck = validateArgValue('user', user);
        if (!userCheck.ok) {
          return invalidArgsResult(`Invalid user: ${userCheck.error}`);
        }
        validatedUser = userCheck.value;
      }

      const resolved = await executor.resolveTargetTransport(
        targetId,
        'hestia_backup_archive_inspect',
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.executeRegisteredProbe) {
        return sshRequiredResult(
          target.id,
          'Backup archive inspection requires an SSH target transport.',
        );
      }

      try {
        const probeRes = await transport.executeRegisteredProbe({
          targetId: target.id,
          probeId: EXT_PROBE_IDS.backupArchiveInspect,
          params: {
            mode,
            ...(validatedArchiveName ? { archiveName: validatedArchiveName } : {}),
            ...(validatedUser ? { user: validatedUser } : {}),
          },
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: Math.min(target.policy.maxOutputBytes, 131_072),
        });

        const stderrText = redactText(probeRes.stderr, secrets).trim();

        if (mode === 'tar') {
          const parsed = parseTarArchiveInspection(probeRes.stdout, secrets);
          if (!parsed.exists) {
            const missingMsg = `Backup archive "/backup/${validatedArchiveName}" was not found on ${target.id}.`;
            return {
              content: [{ type: 'text', text: missingMsg }],
              structuredContent: {
                ok: false,
                targetId: target.id,
                transport: 'ssh',
                mode,
                archiveName: validatedArchiveName,
                reasonCode: 'ARCHIVE_NOT_FOUND',
                reason: missingMsg,
                ...parsed,
                detectedVersion,
                ...(versionDriftWarning ? { versionDriftWarning } : {}),
              },
              isError: true,
            };
          }

          const ok = probeRes.ok && parsed.entryCount > 0;
          const lines: string[] = [];
          if (versionDriftWarning) {
            lines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
          }
          lines.push(
            `Backup Archive Inspect (${target.id}, archive=${validatedArchiveName}): sizeBytes=${String(parsed.archiveSizeBytes)}, entries=${parsed.entryCount}${parsed.truncatedByHead ? '+' : ''}, web=${String(parsed.hasWebFiles)}, db=${String(parsed.hasDatabaseDumps)}, mail=${String(parsed.hasMailData)}, restoreReady=${String(parsed.restoreReady)}.`,
          );
          if (parsed.sampleEntries.length > 0) {
            lines.push(wrapUntrustedOutput('tar_entries', parsed.sampleEntries.join('\n')));
          }
          if (stderrText.length > 0) {
            lines.push(wrapUntrustedOutput('tar:stderr', stderrText));
          }

          return {
            content: [{ type: 'text', text: lines.join('\n\n') }],
            structuredContent: {
              ok,
              targetId: target.id,
              transport: 'ssh',
              mode,
              archiveName: validatedArchiveName,
              ...parsed,
              ...(stderrText.length > 0 ? { stderr: stderrText } : {}),
              detectedVersion,
              ...(versionDriftWarning ? { versionDriftWarning } : {}),
            },
            ...(ok ? {} : { isError: true }),
          };
        }

        const sections = parseMarkerSections(
          redactText(probeRes.stdout, secrets),
          /^---([A-Z0-9_]+)---$/,
        );
        const resticLines = (sections['RESTIC_STATUS'] ?? [])
          .map((line) => line.trimEnd())
          .filter((line) => line.trim().length > 0);
        const installed = resticLines.some((line) => line.trim() === 'RESTIC_INSTALLED=1');

        if (!installed) {
          return {
            content: [
              {
                type: 'text',
                text: `Backup Archive Inspect (${target.id}, mode=restic): v-restic-manager is not installed (RESTIC_NOT_INSTALLED).`,
              },
            ],
            structuredContent: {
              ok: true,
              targetId: target.id,
              transport: 'ssh',
              mode,
              ...(validatedUser ? { user: validatedUser } : {}),
              installed: false,
              status: 'not_installed',
              reasonCode: 'RESTIC_NOT_INSTALLED',
              restoreReady: false,
              detectedVersion,
              ...(versionDriftWarning ? { versionDriftWarning } : {}),
            },
          };
        }

        const statusBody = resticLines
          .filter((line) => !line.trim().startsWith('RESTIC_INSTALLED='))
          .join('\n')
          .trim();
        const snapshotMatch = statusBody.match(/snapshots?\s*[:=]\s*(\d+)/i);
        const snapshotCount = snapshotMatch?.[1]
          ? Number.parseInt(snapshotMatch[1], 10)
          : null;
        const restoreReady =
          (snapshotCount !== null && snapshotCount > 0) ||
          /\b(?:healthy|ok|latest_snapshot)\b/i.test(statusBody);

        const lines: string[] = [];
        if (versionDriftWarning) {
          lines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        lines.push(
          `Backup Archive Inspect (${target.id}, mode=restic${validatedUser ? `, user=${validatedUser}` : ''}): installed=true, restoreReady=${String(restoreReady)}${snapshotCount !== null ? `, snapshots=${snapshotCount}` : ''}.`,
        );
        if (statusBody.length > 0) {
          lines.push(wrapUntrustedOutput('restic_status', statusBody));
        }

        return {
          content: [{ type: 'text', text: lines.join('\n\n') }],
          structuredContent: {
            ok: probeRes.ok,
            targetId: target.id,
            transport: 'ssh',
            mode,
            ...(validatedUser ? { user: validatedUser } : {}),
            installed: true,
            status: restoreReady ? 'ready' : 'unknown',
            snapshotCount,
            restoreReady,
            rawStatus: statusBody,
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
