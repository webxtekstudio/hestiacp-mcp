import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { TOOL_OUTPUT_SCHEMAS } from '../../protocol/output-schemas.js';
import { redactError, redactText } from '../../security/redact.js';
import { validateArgValue } from '../../security/validators.js';
import { OPS_PROBE_IDS, registerOpsProbes } from '../../transport/ssh/ops-probes.js';
import type { HestiaExecutor } from '../executor.js';
import { reportToolProgress } from '../mcp-context.js';
import {
  executeCatalogRead,
  extractParsedRecord,
  parseMarkerSections,
  runWithConcurrency,
  sshRequiredResult,
  targetIdField,
  transportErrorResult,
  wrapUntrustedOutput,
} from '../shared.js';

registerOpsProbes();

export const BACKUP_FRESHNESS_TOOL_COUNT = 1;

const MS_PER_HOUR = 3_600_000;
const USER_BACKUP_CONCURRENCY = 4;
const REMOTE_BACKUP_SYSTEM_REGEX = /\b(?:ftp|sftp|b2|rclone|restic|s3)\b/i;

const BACKUP_READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

export interface UserBackupFreshness {
  readonly user: string;
  readonly tarBackupCount: number;
  readonly resticSnapshotCount: number;
  readonly latestBackupAt: string | null;
  readonly rpoAgeHours: number | null;
  readonly rpoBreached: boolean;
  readonly storageClassification: 'off-host' | 'local-only' | 'none';
  readonly latestSnapshotMb: number | null;
}

export interface BackupStorageSummary {
  readonly mount: string | null;
  readonly totalMb: number | null;
  readonly usedMb: number | null;
  readonly availableMb: number | null;
  readonly usePercent: number | null;
  readonly observedDailyGrowthMb: number | null;
  readonly daysUntilBackupFull: number | null;
}

function parseHestiaBackupTimestamp(
  backupName: string,
  entry: Record<string, unknown>,
): number | null {
  const dateRaw = typeof entry['DATE'] === 'string' ? entry['DATE'].trim() : '';
  const timeRaw = typeof entry['TIME'] === 'string' ? entry['TIME'].trim() : '';
  if (/^\d{4}-\d{2}-\d{2}$/.test(dateRaw)) {
    const iso = /^\d{2}:\d{2}:\d{2}$/.test(timeRaw)
      ? `${dateRaw}T${timeRaw}Z`
      : `${dateRaw}T00:00:00Z`;
    const ms = Date.parse(iso);
    if (Number.isFinite(ms)) return ms;
  }
  const keyMatch = backupName.match(/(\d{4}-\d{2}-\d{2})[_T](\d{2})-(\d{2})-(\d{2})/);
  if (keyMatch) {
    const ms = Date.parse(`${keyMatch[1]}T${keyMatch[2]}:${keyMatch[3]}:${keyMatch[4]}Z`);
    if (Number.isFinite(ms)) return ms;
  }
  return null;
}

function parseBackupSizeMb(entry: Record<string, unknown>): number | null {
  const raw = entry['SIZE'];
  if (typeof raw === 'number' && Number.isFinite(raw)) {
    return raw;
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (/^\d+$/.test(trimmed)) {
      return Number.parseInt(trimmed, 10);
    }
    const unitMatch = trimmed.match(/^(\d+(?:\.\d+)?)\s*([KMG])B?$/i);
    if (unitMatch?.[1]) {
      const val = Number.parseFloat(unitMatch[1]);
      const unit = (unitMatch[2] ?? '').toUpperCase();
      if (Number.isFinite(val)) {
        if (unit === 'G') return Math.round(val * 1024);
        if (unit === 'K') return Math.max(1, Math.round(val / 1024));
        return Math.round(val);
      }
    }
  }
  return null;
}

/**
 * Parses `df -Pm /backup` output (tolerating GNU and uutils coreutils spacing).
 */
export function parseBackupMountDf(lines: readonly string[]): {
  readonly mount: string | null;
  readonly totalMb: number | null;
  readonly usedMb: number | null;
  readonly availableMb: number | null;
  readonly usePercent: number | null;
} {
  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!trimmed || trimmed === 'BACKUP_DIR_MISSING' || /^Filesystem\b/i.test(trimmed)) {
      continue;
    }
    const cols = trimmed.split(/\s+/);
    if (cols.length < 6) continue;
    const totalMb = Number.parseInt(cols[1] ?? '', 10);
    const usedMb = Number.parseInt(cols[2] ?? '', 10);
    const availableMb = Number.parseInt(cols[3] ?? '', 10);
    const pctMatch = (cols[4] ?? '').match(/^(\d+)%$/);
    const usePercent = pctMatch?.[1] ? Number.parseInt(pctMatch[1], 10) : null;
    const mount = cols.slice(5).join(' ') || null;
    if (Number.isFinite(totalMb) && Number.isFinite(usedMb) && Number.isFinite(availableMb)) {
      return { mount, totalMb, usedMb, availableMb, usePercent };
    }
  }
  return {
    mount: null,
    totalMb: null,
    usedMb: null,
    availableMb: null,
    usePercent: null,
  };
}

/**
 * Registers the read-only `hestia_backup_freshness` diagnostics tool.
 */
export function registerBackupFreshnessTool(
  server: McpServer,
  executor: HestiaExecutor,
): void {
  server.registerTool(
    'hestia_backup_freshness',
    {
      title: 'Audit Backup RPO, Off-Host Coverage & Capacity Forecast',
      description:
        'Audit per-user backup RPO age from v-list-user-backups, highlight users with zero backups, classify local-only vs remote/B2/Restic off-host storage, surface latest Restic/verify status, and forecast days until /backup fills.',
      inputSchema: z.object({
        rpoWarningHours: z
          .number()
          .int()
          .min(1)
          .max(720)
          .optional()
          .describe('Maximum acceptable RPO age in hours before flagging stale backups (default 26).'),
        targetId: targetIdField,
      }),
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_backup_freshness,
      annotations: BACKUP_READ_ANNOTATIONS,
    },
    async ({ rpoWarningHours, targetId }, ctx) => {
      const warningHours = rpoWarningHours ?? 26;
      const resolved = await executor.resolveTargetTransport(
        targetId,
        'hestia_backup_freshness',
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.executeRegisteredProbe) {
        return sshRequiredResult(
          target.id,
          'Backup freshness auditing requires an SSH target transport.',
        );
      }

      try {
        await reportToolProgress(ctx, 0, 3, 'Collecting host backup configuration and capacity', secrets);
        const probeRes = await transport.executeRegisteredProbe({
          targetId: target.id,
          probeId: OPS_PROBE_IDS.backupFreshness,
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: 65_536,
        });

        const sections = parseMarkerSections(
          redactText(probeRes.stdout, secrets),
          /^---([A-Z0-9_]+)---$/,
        );

        const backupConf: Record<string, string> = {};
        for (const raw of sections['BACKUP_CONF'] ?? []) {
          const eq = raw.indexOf('=');
          if (eq <= 0) continue;
          const k = raw.slice(0, eq).trim();
          const v = raw.slice(eq + 1).trim().replace(/^['"]|['"]$/g, '');
          if (k) backupConf[k] = v;
        }

        const backupSystem = backupConf['BACKUP_SYSTEM'] ?? 'local';
        const remoteConfiguredByConf = REMOTE_BACKUP_SYSTEM_REGEX.test(backupSystem);

        const toolkitFlags: Record<string, boolean> = {};
        for (const raw of sections['TOOLKIT_FLAGS'] ?? []) {
          const eq = raw.indexOf('=');
          if (eq > 0) {
            toolkitFlags[raw.slice(0, eq).trim()] = raw.slice(eq + 1).trim() === '1';
          }
        }
        const resticManagerInstalled = toolkitFlags['RESTIC_MANAGER'] === true;
        const verifyBackupsInstalled = toolkitFlags['VERIFY_BACKUPS'] === true;
        const resticConfPresent = toolkitFlags['RESTIC_CONF'] === true;

        const verifyFields: Record<string, string> = {};
        for (const raw of sections['BACKUP_VERIFY_STATUS'] ?? []) {
          const line = raw.trim();
          const eq = line.indexOf('=');
          if (eq > 0 && !line.includes(' ')) {
            verifyFields[line.slice(0, eq).trim()] = line.slice(eq + 1).trim();
          }
        }

        let resticStatusSummary: string | null = null;
        if (resticManagerInstalled && transport.executeToolkitCommand) {
          try {
            const resticRes = await transport.executeToolkitCommand({
              targetId: target.id,
              scriptName: 'v-restic-manager',
              args: ['--status'],
              timeoutMs: target.policy.timeoutMs,
              maxOutputBytes: 32_768,
            });
            const cleaned = redactText(resticRes.stdout, secrets).trim();
            if (cleaned.length > 0) {
              resticStatusSummary = cleaned.split(/\r?\n/).slice(0, 12).join('\n');
            }
          } catch {
            // Degrade cleanly if v-restic-manager --status errors.
          }
        }

        await reportToolProgress(ctx, 1, 3, 'Enumerating HestiaCP users and backups', secrets);
        const enumerationErrors: string[] = [];
        let users: string[] = [];
        try {
          const usersRes = await executeCatalogRead({
            transport,
            target,
            commandName: 'v-list-users',
            args: ['json'],
          });
          const usersMap = usersRes.ok ? extractParsedRecord(usersRes, secrets) : undefined;
          if (usersRes.ok && usersMap) {
            users = Object.keys(usersMap)
              .filter((u) => validateArgValue('user', u).ok)
              .slice(0, 50);
          } else {
            enumerationErrors.push(
              `v-list-users: ${redactText(usersRes.stderr.trim() || `exit ${usersRes.exitCode}`, secrets)}`,
            );
          }
        } catch (error) {
          enumerationErrors.push(`v-list-users: ${redactError(error, secrets)}`);
        }

        const nowMs = Date.now();
        let totalObservedDailyGrowthMb = 0;

        const userFreshness = await runWithConcurrency(
          users,
          USER_BACKUP_CONCURRENCY,
          async (account): Promise<UserBackupFreshness> => {
            let tarMap: Record<string, unknown> | undefined;
            try {
              const tarRes = await executeCatalogRead({
                transport,
                target,
                commandName: 'v-list-user-backups',
                args: [account, 'json'],
              });
              tarMap = tarRes.ok ? extractParsedRecord(tarRes, secrets) : undefined;
            } catch (error) {
              enumerationErrors.push(`v-list-user-backups(${account}): ${redactError(error, secrets)}`);
            }

            let resticMap: Record<string, unknown> | undefined;
            if (resticConfPresent || resticManagerInstalled || remoteConfiguredByConf) {
              try {
                const resticRes = await executeCatalogRead({
                  transport,
                  target,
                  commandName: 'v-list-user-backups-restic',
                  args: [account, 'json'],
                });
                resticMap = resticRes.ok ? extractParsedRecord(resticRes, secrets) : undefined;
              } catch {
                // Restic catalog listing may be unsupported if unconfigured.
              }
            }

            const tarEntries = Object.entries(tarMap ?? {});
            const resticEntries = Object.entries(resticMap ?? {});

            let latestMs: number | null = null;
            let latestSizeMb: number | null = null;
            let hasRemoteMarker = remoteConfiguredByConf || resticEntries.length > 0;
            const snapshotSnapshots: Array<{ readonly ms: number; readonly sizeMb: number }> = [];

            for (const [backupName, rawVal] of tarEntries) {
              if (!rawVal || typeof rawVal !== 'object' || Array.isArray(rawVal)) continue;
              const rec = rawVal as Record<string, unknown>;
              const ts = parseHestiaBackupTimestamp(backupName, rec);
              const sizeMb = parseBackupSizeMb(rec);
              const typeVal = String(rec['TYPE'] ?? '');
              if (REMOTE_BACKUP_SYSTEM_REGEX.test(typeVal)) {
                hasRemoteMarker = true;
              }
              if (ts !== null) {
                if (latestMs === null || ts > latestMs) {
                  latestMs = ts;
                  latestSizeMb = sizeMb;
                }
                if (sizeMb !== null) {
                  snapshotSnapshots.push({ ms: ts, sizeMb });
                }
              }
            }

            for (const [snapName, rawVal] of resticEntries) {
              if (!rawVal || typeof rawVal !== 'object' || Array.isArray(rawVal)) continue;
              const rec = rawVal as Record<string, unknown>;
              const ts = parseHestiaBackupTimestamp(snapName, rec);
              if (ts !== null && (latestMs === null || ts > latestMs)) {
                latestMs = ts;
              }
            }

            if (snapshotSnapshots.length >= 2) {
              snapshotSnapshots.sort((a, b) => b.ms - a.ms);
              const newest = snapshotSnapshots[0]!;
              const prev = snapshotSnapshots[1]!;
              const daysSpan = Math.max(1, (newest.ms - prev.ms) / (24 * MS_PER_HOUR));
              const delta = newest.sizeMb - prev.sizeMb;
              // Use positive size delta or average backup footprint when local tar accumulates.
              const dailyDelta = delta > 0 ? delta / daysSpan : newest.sizeMb / Math.max(1, daysSpan);
              totalObservedDailyGrowthMb += dailyDelta;
            } else if (snapshotSnapshots.length === 1) {
              totalObservedDailyGrowthMb += snapshotSnapshots[0]!.sizeMb;
            }

            const totalBackups = tarEntries.length + resticEntries.length;
            const rpoAgeHours =
              latestMs !== null
                ? Math.max(0, Number(((nowMs - latestMs) / MS_PER_HOUR).toFixed(1)))
                : null;
            const rpoBreached =
              totalBackups === 0 || (rpoAgeHours !== null && rpoAgeHours > warningHours);

            const storageClassification: UserBackupFreshness['storageClassification'] =
              totalBackups === 0 ? 'none' : hasRemoteMarker ? 'off-host' : 'local-only';

            return {
              user: account,
              tarBackupCount: tarEntries.length,
              resticSnapshotCount: resticEntries.length,
              latestBackupAt: latestMs !== null ? new Date(latestMs).toISOString() : null,
              rpoAgeHours,
              rpoBreached,
              storageClassification,
              latestSnapshotMb: latestSizeMb,
            };
          },
        );

        await reportToolProgress(ctx, 3, 3, 'Completed backup freshness audit', secrets);

        const dfInfo = parseBackupMountDf(sections['BACKUP_DF'] ?? []);
        const observedDailyGrowthMb =
          totalObservedDailyGrowthMb > 0
            ? Number(totalObservedDailyGrowthMb.toFixed(1))
            : null;
        const daysUntilBackupFull =
          dfInfo.availableMb !== null &&
          observedDailyGrowthMb !== null &&
          observedDailyGrowthMb > 0
            ? Math.max(0, Math.floor(dfInfo.availableMb / observedDailyGrowthMb))
            : null;

        const storage: BackupStorageSummary = {
          ...dfInfo,
          observedDailyGrowthMb,
          daysUntilBackupFull,
        };

        const usersWithZeroBackups = userFreshness
          .filter((u) => u.tarBackupCount === 0 && u.resticSnapshotCount === 0)
          .map((u) => u.user);
        const localOnlyUsers = userFreshness
          .filter((u) => u.storageClassification === 'local-only')
          .map((u) => u.user);
        const offHostUsers = userFreshness
          .filter((u) => u.storageClassification === 'off-host')
          .map((u) => u.user);
        const staleUsers = userFreshness
          .filter((u) => u.rpoBreached && !usersWithZeroBackups.includes(u.user))
          .map((u) => u.user);

        const textLines: string[] = [];
        if (versionDriftWarning) {
          textLines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        textLines.push(
          `Backup Freshness (${target.id}): users=${userFreshness.length}, zeroBackups=${usersWithZeroBackups.length}, stale(>${warningHours}h)=${staleUsers.length}, offHost=${offHostUsers.length}, localOnly=${localOnlyUsers.length}, mountAvail=${storage.availableMb ?? 'unknown'}MB, daysUntilFull=${storage.daysUntilBackupFull ?? 'unknown'}.`,
        );
        if (resticStatusSummary) {
          textLines.push(wrapUntrustedOutput('restic-status', resticStatusSummary));
        }

        return {
          content: [{ type: 'text', text: textLines.join('\n\n') }],
          structuredContent: {
            ok: probeRes.ok,
            targetId: target.id,
            rpoWarningHours: warningHours,
            backupSystem,
            offHostConfigured: remoteConfiguredByConf || resticConfPresent,
            toolkit: {
              resticManagerInstalled,
              verifyBackupsInstalled,
              resticConfPresent,
              verifyStatus: Object.keys(verifyFields).length > 0 ? verifyFields : null,
              resticStatusSummary,
            },
            storage,
            summary: {
              totalUsers: userFreshness.length,
              usersWithZeroBackups,
              staleUsers,
              offHostUsers,
              localOnlyUsers,
            },
            users: userFreshness,
            ...(enumerationErrors.length > 0 ? { enumerationErrors } : {}),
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
