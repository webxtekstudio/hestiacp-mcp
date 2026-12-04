import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { TOOL_OUTPUT_SCHEMAS } from '../../protocol/output-schemas.js';
import { redactError, redactText } from '../../security/redact.js';
import { validateArgValue } from '../../security/validators.js';
import { EXT_PROBE_IDS, registerExtProbes } from '../../transport/ssh/ext-probes.js';
import type { HestiaExecutor } from '../executor.js';
import { parseBackupMountDf } from '../host/backup-freshness.js';
import { reportToolProgress } from '../mcp-context.js';
import {
  executeCatalogRead,
  extractParsedRecord,
  FORBIDDEN_JSON_KEYS,
  invalidArgsResult,
  parseMarkerSections,
  runWithConcurrency,
  targetIdField,
  wrapUntrustedOutput,
} from '../shared.js';

registerExtProbes();

export const DISK_USAGE_BREAKDOWN_TOOL_COUNT = 1;

const MAILBOX_ENUM_CONCURRENCY = 3;
const TOP_MAIL_USERS_LIMIT = 5;
const STAGING_WARN_MB = 512;

const DISK_READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

export interface UserDiskEntry {
  readonly user: string;
  readonly totalMb: number;
  readonly webMb: number;
  readonly dbMb: number;
  readonly mailMb: number;
  readonly homeDirsMb: number;
  readonly quotaMb: number | null;
  readonly quotaPct: number | null;
  readonly stagingBackupMb: number | null;
}

export interface MailboxDiskEntry {
  readonly user: string;
  readonly domain: string;
  readonly account: string;
  readonly email: string;
  readonly diskMb: number;
}

export interface BackupArchiveDiskEntry {
  readonly name: string;
  readonly sizeBytes: number;
  readonly sizeMb: number;
}

export interface ParsedDiskProbe {
  readonly rootFilesystem: {
    readonly mount: string | null;
    readonly totalMb: number | null;
    readonly usedMb: number | null;
    readonly availableMb: number | null;
    readonly usePercent: number | null;
  };
  readonly systemDirs: {
    readonly backupMb: number | null;
    readonly varLogMb: number | null;
    readonly mysqlMb: number | null;
    readonly postgresMb: number | null;
  };
  readonly stagingByUser: ReadonlyMap<string, number>;
  readonly topBackupArchives: readonly BackupArchiveDiskEntry[];
}

function parseMbValue(raw: unknown): number {
  if (typeof raw === 'number' && Number.isFinite(raw) && raw >= 0) {
    return raw;
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
      const parsed = Number.parseFloat(trimmed);
      return Number.isFinite(parsed) && parsed >= 0 ? parsed : 0;
    }
  }
  return 0;
}

function parseQuotaMb(raw: unknown): number | null {
  if (typeof raw === 'number' && Number.isFinite(raw) && raw > 0) {
    return raw;
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim().toLowerCase();
    if (trimmed === '' || trimmed === 'unlimited' || trimmed === '0') {
      return null;
    }
    if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
      const parsed = Number.parseFloat(trimmed);
      return Number.isFinite(parsed) && parsed > 0 ? parsed : null;
    }
  }
  return null;
}

function parseDuLine(rawLine: string, secrets: readonly string[]): { readonly mb: number; readonly path: string } | null {
  const line = redactText(rawLine.trim(), secrets);
  if (!line) return null;
  const match = line.match(/^(\d+)\s+(.+)$/);
  if (!match?.[1] || !match[2]) return null;
  const mb = Number.parseInt(match[1], 10);
  if (!Number.isFinite(mb) || mb < 0) return null;
  return { mb, path: match[2].trim() };
}

/**
 * Parses `ext.disk_usage_breakdown` SSH probe output into filesystem, directory,
 * user staging backup, and archive size metrics.
 */
export function parseDiskUsageBreakdownProbe(
  rawStdout: string,
  secrets: readonly string[] = [],
): ParsedDiskProbe {
  const sections = parseMarkerSections(redactText(rawStdout, secrets), /^---([A-Z0-9_]+)---$/);
  const rootFilesystem = parseBackupMountDf(sections['ROOT_FS'] ?? []);

  let backupMb: number | null = null;
  let varLogMb: number | null = null;
  let mysqlMb: number | null = null;
  let postgresMb: number | null = null;

  for (const rawLine of sections['SYSTEM_DIRS'] ?? []) {
    const parsed = parseDuLine(rawLine, secrets);
    if (!parsed) continue;
    if (parsed.path === '/backup') backupMb = parsed.mb;
    else if (parsed.path === '/var/log') varLogMb = parsed.mb;
    else if (parsed.path === '/var/lib/mysql') mysqlMb = parsed.mb;
    else if (parsed.path === '/var/lib/postgresql') postgresMb = parsed.mb;
  }

  const stagingByUser = new Map<string, number>();
  for (const rawLine of sections['USER_BACKUP_STAGING'] ?? []) {
    const parsed = parseDuLine(rawLine, secrets);
    if (!parsed) continue;
    const match = parsed.path.match(/^\/home\/([^/]+)\/backup\/?$/);
    if (match?.[1]) {
      stagingByUser.set(match[1], parsed.mb);
    }
  }

  const topBackupArchives: BackupArchiveDiskEntry[] = [];
  for (const rawLine of sections['TOP_BACKUP_ARCHIVES'] ?? []) {
    const line = redactText(rawLine.trim(), secrets);
    if (!line || !line.includes('|')) continue;
    const sep = line.indexOf('|');
    const sizeStr = line.slice(0, sep).trim();
    const fullPath = line.slice(sep + 1).trim();
    if (!/^\d+$/.test(sizeStr) || !fullPath) continue;
    const sizeBytes = Number.parseInt(sizeStr, 10);
    if (!Number.isFinite(sizeBytes) || sizeBytes < 0) continue;
    const baseName = fullPath.split('/').pop() || fullPath;
    topBackupArchives.push({
      name: baseName.slice(0, 128),
      sizeBytes,
      sizeMb: Number((sizeBytes / (1024 * 1024)).toFixed(2)),
    });
  }

  return {
    rootFilesystem,
    systemDirs: {
      backupMb,
      varLogMb,
      mysqlMb,
      postgresMb,
    },
    stagingByUser,
    topBackupArchives,
  };
}

/**
 * Registers the read-only `hestia_disk_usage_breakdown` ServerOps tool.
 */
export function registerDiskUsageBreakdownTool(
  server: McpServer,
  executor: HestiaExecutor,
): void {
  server.registerTool(
    'hestia_disk_usage_breakdown',
    {
      title: 'Disk & Quota Usage Breakdown',
      description:
        'Attribute server disk usage across HestiaCP users (web, DB, mail, home directories, quotas), top mailboxes, and (over SSH) root filesystem, system directories (/backup, /var/log, MariaDB/PostgreSQL), /home/*/backup staging leftovers, and largest backup archives.',
      inputSchema: z.object({
        user: z
          .string()
          .max(64)
          .optional()
          .describe('Optional HestiaCP username to scope the breakdown.'),
        topLimit: z
          .number()
          .int()
          .min(1)
          .max(50)
          .optional()
          .describe('Maximum number of ranked users and mailboxes to return (1-50, default 15).'),
        includeMailboxes: z
          .boolean()
          .optional()
          .describe('Enumerate mailboxes to rank largest mailboxes by disk usage (default true).'),
        targetId: targetIdField,
      }),
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_disk_usage_breakdown,
      annotations: DISK_READ_ANNOTATIONS,
    },
    async ({ user, topLimit, includeMailboxes, targetId }, ctx) => {
      let scopedUser: string | undefined;
      if (user !== undefined) {
        const userCheck = validateArgValue('user', user);
        if (!userCheck.ok) {
          return invalidArgsResult(`Invalid user: ${userCheck.error}`);
        }
        scopedUser = userCheck.value;
      }

      const effectiveTopLimit = topLimit ?? 15;
      const effectiveIncludeMailboxes = includeMailboxes ?? true;

      const resolved = await executor.resolveTargetTransport(
        targetId,
        'hestia_disk_usage_breakdown',
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      const enumerationErrors: string[] = [];

      await reportToolProgress(
        ctx,
        0,
        3,
        scopedUser ? `Inspecting disk quotas for ${scopedUser}` : 'Collecting HestiaCP user disk quotas',
        secrets,
      );

      let usersRecord: Record<string, unknown> | undefined;
      try {
        const res = await executeCatalogRead({
          transport,
          target,
          commandName: scopedUser ? 'v-list-user' : 'v-list-users',
          args: scopedUser ? [scopedUser, 'json'] : ['json'],
        });
        usersRecord = res.ok ? extractParsedRecord(res, secrets) : undefined;
        if (!res.ok || !usersRecord) {
          const reason = redactText(
            res.stderr.trim() || `${scopedUser ? 'v-list-user' : 'v-list-users'} exited ${res.exitCode}`,
            secrets,
          );
          return {
            content: [{ type: 'text', text: reason }],
            structuredContent: {
              ok: false,
              targetId: target.id,
              reasonCode: 'TRANSPORT_ERROR',
              reason,
            },
            isError: true,
          };
        }
      } catch (error) {
        const reason = redactError(error, secrets);
        return {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            reasonCode: 'TRANSPORT_ERROR',
            reason,
          },
          isError: true,
        };
      }

      let sshProbe: ParsedDiskProbe | undefined;
      let rawProbeStdout = '';
      if (transport.kind === 'ssh' && transport.executeRegisteredProbe) {
        await reportToolProgress(ctx, 1, 3, 'Inspecting host filesystem and backup staging sizes', secrets);
        try {
          const probeRes = await transport.executeRegisteredProbe({
            targetId: target.id,
            probeId: EXT_PROBE_IDS.diskUsageBreakdown,
            params: scopedUser ? { user: scopedUser } : {},
            timeoutMs: target.policy.timeoutMs,
            maxOutputBytes: 65_536,
          });
          rawProbeStdout = redactText(probeRes.stdout, secrets).trim();
          sshProbe = parseDiskUsageBreakdownProbe(probeRes.stdout, secrets);
        } catch (error) {
          enumerationErrors.push(`ssh-probe: ${redactError(error, secrets)}`);
        }
      }

      const rawUsers: UserDiskEntry[] = [];
      for (const [accountName, rawEntry] of Object.entries(usersRecord)) {
        if (FORBIDDEN_JSON_KEYS.has(accountName) || !validateArgValue('user', accountName).ok) {
          continue;
        }
        const entry =
          rawEntry !== null && typeof rawEntry === 'object' && !Array.isArray(rawEntry)
            ? (rawEntry as Record<string, unknown>)
            : {};
        const totalMb = parseMbValue(entry['U_DISK']);
        const webMb = parseMbValue(entry['U_DISK_WEB']);
        const dbMb = parseMbValue(entry['U_DISK_DB']);
        const mailMb = parseMbValue(entry['U_DISK_MAIL']);
        const homeDirsMb = parseMbValue(entry['U_DISK_DIRS']);
        const quotaMb = parseQuotaMb(entry['DISK_QUOTA']);
        const quotaPct =
          quotaMb !== null && quotaMb > 0 ? Number(((totalMb / quotaMb) * 100).toFixed(1)) : null;
        const stagingBackupMb = sshProbe?.stagingByUser.get(accountName) ?? null;

        rawUsers.push({
          user: accountName,
          totalMb,
          webMb,
          dbMb,
          mailMb,
          homeDirsMb,
          quotaMb,
          quotaPct,
          stagingBackupMb,
        });
      }

      rawUsers.sort((a, b) => b.totalMb - a.totalMb || a.user.localeCompare(b.user));
      const rankedUsers = rawUsers.slice(0, effectiveTopLimit);

      const topMailboxes: MailboxDiskEntry[] = [];
      if (effectiveIncludeMailboxes && rawUsers.length > 0) {
        await reportToolProgress(ctx, 2, 3, 'Enumerating top mailboxes by disk usage', secrets);
        const mailUsers = scopedUser
          ? rawUsers.map((u) => u.user)
          : [...rawUsers]
              .filter((u) => u.mailMb > 0)
              .sort((a, b) => b.mailMb - a.mailMb)
              .slice(0, TOP_MAIL_USERS_LIMIT)
              .map((u) => u.user);

        await runWithConcurrency(mailUsers, MAILBOX_ENUM_CONCURRENCY, async (account) => {
          try {
            const mailDomainsRes = await executeCatalogRead({
              transport,
              target,
              commandName: 'v-list-mail-domains',
              args: [account, 'json'],
            });
            const mailDomainsMap = mailDomainsRes.ok
              ? extractParsedRecord(mailDomainsRes, secrets)
              : undefined;
            if (!mailDomainsMap) {
              return;
            }
            for (const domainName of Object.keys(mailDomainsMap)) {
              if (FORBIDDEN_JSON_KEYS.has(domainName) || !validateArgValue('domain', domainName).ok) {
                continue;
              }
              const accountsRes = await executeCatalogRead({
                transport,
                target,
                commandName: 'v-list-mail-accounts',
                args: [account, domainName, 'json'],
              });
              const accountsMap = accountsRes.ok
                ? extractParsedRecord(accountsRes, secrets)
                : undefined;
              if (!accountsMap) continue;
              for (const [acctName, rawAcct] of Object.entries(accountsMap)) {
                if (FORBIDDEN_JSON_KEYS.has(acctName) || acctName.length === 0) continue;
                const acctObj =
                  rawAcct !== null && typeof rawAcct === 'object' && !Array.isArray(rawAcct)
                    ? (rawAcct as Record<string, unknown>)
                    : {};
                topMailboxes.push({
                  user: account,
                  domain: domainName,
                  account: acctName,
                  email: `${acctName}@${domainName}`,
                  diskMb: parseMbValue(acctObj['U_DISK']),
                });
              }
            }
          } catch (error) {
            enumerationErrors.push(`mailboxes(${account}): ${redactError(error, secrets)}`);
          }
        });
      }

      topMailboxes.sort((a, b) => b.diskMb - a.diskMb || a.email.localeCompare(b.email));
      const boundedMailboxes = topMailboxes.slice(0, effectiveTopLimit);

      const warnings: string[] = [];
      if (sshProbe?.rootFilesystem.usePercent !== null && sshProbe?.rootFilesystem.usePercent !== undefined) {
        if (sshProbe.rootFilesystem.usePercent >= 85) {
          warnings.push(
            `Root filesystem / usage is high (${sshProbe.rootFilesystem.usePercent}%, ${String(sshProbe.rootFilesystem.availableMb)} MB available).`,
          );
        }
      }
      for (const u of rawUsers) {
        if (u.quotaPct !== null && u.quotaPct >= 90) {
          warnings.push(
            `User "${u.user}" is at ${u.quotaPct}% of disk quota (${u.totalMb}/${String(u.quotaMb)} MB).`,
          );
        }
        if (u.stagingBackupMb !== null && u.stagingBackupMb >= STAGING_WARN_MB) {
          warnings.push(
            `Leftover staging files in /home/${u.user}/backup consume ${u.stagingBackupMb} MB.`,
          );
        }
      }

      await reportToolProgress(ctx, 3, 3, 'Completed disk usage breakdown', secrets);

      const scope = sshProbe ? 'ssh-full' : 'api-partial';
      const lines: string[] = [];
      if (versionDriftWarning) {
        lines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
      }
      lines.push(
        `Disk Usage Breakdown (${target.id}, scope=${scope}): users=${rawUsers.length} (showing ${rankedUsers.length}), topMailboxes=${boundedMailboxes.length}${sshProbe?.rootFilesystem.usePercent !== null && sshProbe?.rootFilesystem.usePercent !== undefined ? `, rootUse=${sshProbe.rootFilesystem.usePercent}%` : ''}.`,
      );
      for (const u of rankedUsers) {
        lines.push(
          `- user=${u.user}: total=${u.totalMb}MB (web=${u.webMb}, db=${u.dbMb}, mail=${u.mailMb}, home=${u.homeDirsMb})${u.quotaMb !== null ? `, quota=${u.quotaMb}MB (${String(u.quotaPct)}%)` : ''}${u.stagingBackupMb !== null ? `, stagingBackup=${u.stagingBackupMb}MB` : ''}`,
        );
      }
      if (warnings.length > 0) {
        lines.push(`Warnings: ${warnings.join('; ')}`);
      }
      if (rawProbeStdout.length > 0) {
        lines.push(wrapUntrustedOutput('disk_usage_probe', rawProbeStdout));
      }

      return {
        content: [{ type: 'text', text: lines.join('\n') }],
        structuredContent: {
          ok: true,
          scope,
          targetId: target.id,
          transport: transport.kind,
          detectedVersion,
          ...(versionDriftWarning ? { versionDriftWarning } : {}),
          rootFilesystem: sshProbe ? sshProbe.rootFilesystem : null,
          systemDirs: sshProbe
            ? sshProbe.systemDirs
            : { backupMb: null, varLogMb: null, mysqlMb: null, postgresMb: null },
          users: rankedUsers,
          topMailboxes: boundedMailboxes,
          topBackupArchives: sshProbe ? sshProbe.topBackupArchives : [],
          warnings,
          ...(enumerationErrors.length > 0 ? { enumerationErrors } : {}),
        },
      };
    },
  );
}
