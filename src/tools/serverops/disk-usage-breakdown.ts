import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { TOOL_OUTPUT_SCHEMAS } from '../../protocol/output-schemas.js';
import {
  evaluateSubjectScope,
  isDomainAllowedByScope,
  isUserAllowedByScope,
} from '../../security/policy.js';
import { redactError, redactText } from '../../security/redact.js';
import { validateArgValue } from '../../security/validators.js';
import { EXT_PROBE_IDS, registerExtProbes } from '../../transport/ssh/ext-probes.js';
import { getCurrentAbortSignal, runWithAbortSignal } from '../../transport/ssh/semaphore.js';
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

export interface DiskMountEntry {
  readonly filesystem: string;
  readonly fsType: string;
  readonly totalMb: number;
  readonly usedMb: number;
  readonly availableMb: number;
  readonly usePercent: number | null;
  readonly mount: string;
  readonly inodesTotal: number | null;
  readonly inodesUsed: number | null;
  readonly inodesFree: number | null;
  readonly inodesUsePercent: number | null;
}

export interface LvmVolumeEntry {
  readonly vg: string;
  readonly lv: string;
  readonly sizeMb: number | null;
  readonly rawSize: string;
}

export interface SmartDeviceHealth {
  readonly device: string;
  readonly status: 'passed' | 'failed' | 'unavailable' | 'unknown';
  readonly detail: string;
}

export interface DeletedOpenFileEntry {
  readonly command: string | null;
  readonly pid: number | null;
  readonly user: string | null;
  readonly device: string | null;
  readonly inode: string | null;
  readonly sizeBytes: number | null;
  readonly path: string;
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
  readonly mounts: readonly DiskMountEntry[];
  readonly lvm: {
    readonly available: boolean;
    readonly volumes: readonly LvmVolumeEntry[];
  };
  readonly smartHealth: {
    readonly available: boolean;
    readonly devices: readonly SmartDeviceHealth[];
  };
  readonly deletedOpenFiles: {
    readonly count: number;
    readonly uniqueCount: number;
    readonly entries: readonly DeletedOpenFileEntry[];
  };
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

function parseOptionalInt(raw: string | undefined): number | null {
  if (!raw || !/^\d+$/.test(raw)) return null;
  const val = Number.parseInt(raw, 10);
  return Number.isFinite(val) ? val : null;
}

function parsePercentCol(raw: string | undefined): number | null {
  if (!raw) return null;
  const match = raw.match(/^(\d+)%$/);
  return match?.[1] ? Number.parseInt(match[1], 10) : null;
}

function parseMountsAndInodes(
  mountLines: readonly string[] | undefined,
  inodeLines: readonly string[] | undefined,
  secrets: readonly string[],
): readonly DiskMountEntry[] {
  const inodeByMount = new Map<
    string,
    {
      readonly inodesTotal: number | null;
      readonly inodesUsed: number | null;
      readonly inodesFree: number | null;
      readonly inodesUsePercent: number | null;
    }
  >();

  for (const rawLine of inodeLines ?? []) {
    const line = redactText(rawLine.trim(), secrets);
    if (!line || /^Filesystem\b/i.test(line)) continue;
    const cols = line.split(/\s+/);
    if (cols.length < 7) continue;
    const mount = cols.slice(6).join(' ');
    if (!mount) continue;
    inodeByMount.set(mount, {
      inodesTotal: parseOptionalInt(cols[2]),
      inodesUsed: parseOptionalInt(cols[3]),
      inodesFree: parseOptionalInt(cols[4]),
      inodesUsePercent: parsePercentCol(cols[5]),
    });
  }

  const mounts: DiskMountEntry[] = [];
  for (const rawLine of mountLines ?? []) {
    if (mounts.length >= 100) break;
    const line = redactText(rawLine.trim(), secrets);
    if (!line || /^Filesystem\b/i.test(line)) continue;
    const cols = line.split(/\s+/);
    if (cols.length < 7) continue;
    const totalMb = parseOptionalInt(cols[2]);
    const usedMb = parseOptionalInt(cols[3]);
    const availableMb = parseOptionalInt(cols[4]);
    const mount = cols.slice(6).join(' ');
    if (totalMb === null || usedMb === null || availableMb === null || !mount) {
      continue;
    }
    const inode = inodeByMount.get(mount);
    mounts.push({
      filesystem: cols[0]!,
      fsType: cols[1]!,
      totalMb,
      usedMb,
      availableMb,
      usePercent: parsePercentCol(cols[5]),
      mount,
      inodesTotal: inode?.inodesTotal ?? null,
      inodesUsed: inode?.inodesUsed ?? null,
      inodesFree: inode?.inodesFree ?? null,
      inodesUsePercent: inode?.inodesUsePercent ?? null,
    });
  }

  return mounts;
}

function parseLvmVolumes(
  lines: readonly string[] | undefined,
  secrets: readonly string[],
): ParsedDiskProbe['lvm'] {
  if (!lines || lines.length === 0) {
    return { available: false, volumes: [] };
  }
  const volumes: LvmVolumeEntry[] = [];
  for (const rawLine of lines) {
    const line = redactText(rawLine.trim(), secrets);
    if (!line) continue;
    if (line === 'LVM_UNAVAILABLE') {
      return { available: false, volumes: [] };
    }
    if (volumes.length >= 20) break;
    const cols = line.split(/\s+/);
    if (cols.length < 3) continue;
    const rawSize = cols[2]!;
    const sizeMatch = rawSize.match(/^(\d+(?:\.\d+)?)/);
    const sizeParsed = sizeMatch?.[1] ? Number.parseFloat(sizeMatch[1]) : Number.NaN;
    volumes.push({
      vg: cols[0]!,
      lv: cols[1]!,
      sizeMb: Number.isFinite(sizeParsed) ? Math.round(sizeParsed) : null,
      rawSize,
    });
  }
  return { available: volumes.length > 0, volumes };
}

function parseSmartHealth(
  lines: readonly string[] | undefined,
  secrets: readonly string[],
): ParsedDiskProbe['smartHealth'] {
  if (!lines || lines.length === 0) {
    return { available: false, devices: [] };
  }
  const devices: SmartDeviceHealth[] = [];
  for (const rawLine of lines) {
    const line = redactText(rawLine.trim(), secrets);
    if (!line) continue;
    if (line === 'SMARTCTL_UNAVAILABLE') {
      return { available: false, devices: [] };
    }
    if (devices.length >= 20) break;
    const sep = line.indexOf('|');
    if (sep <= 0) continue;
    const device = line.slice(0, sep).trim();
    const detail = line.slice(sep + 1).trim();
    if (!device || !detail) continue;
    const isUnavailable =
      /unavailable|unsupported|Read Device Identity failed|A mandatory SMART command failed|Smartctl open device:.*failed|Unable to detect device type|INQUIRY failed|Permission denied/i.test(
        detail,
      );
    const isActualSmartResult =
      /(?:overall-health\s+self-assessment\s+test\s+result|SMART\s+Health\s+Status)\s*:/i.test(
        detail,
      );
    const status: SmartDeviceHealth['status'] = isUnavailable
      ? 'unavailable'
      : isActualSmartResult
        ? /PASSED|\bOK\b/i.test(detail)
          ? 'passed'
          : /FAILED|FAILURE/i.test(detail)
            ? 'failed'
            : 'unknown'
        : /\b(?:PASSED|OK)\b/i.test(detail)
          ? 'passed'
          : /\bFAILED\b/i.test(detail) &&
              !/\bcommand failed\b|\bidentity failed\b|\bopen device\b/i.test(detail)
            ? 'failed'
            : 'unknown';
    devices.push({ device, status, detail: detail.slice(0, 160) });
  }
  return {
    available: devices.some((d) => d.status === 'passed' || d.status === 'failed'),
    devices,
  };
}

function redactDeletedOpenPath(rawPath: string, secrets: readonly string[]): string {
  const trimmed = redactText(rawPath.trim(), secrets);
  const hasDeletedSuffix = trimmed.endsWith(' (deleted)');
  const core = hasDeletedSuffix ? trimmed.slice(0, -' (deleted)'.length) : trimmed;
  const scrubbed = core.replace(/\/home\/([^/\s]+)\/.*/g, '/home/$1/[REDACTED]');
  const result = hasDeletedSuffix ? `${scrubbed} (deleted)` : scrubbed;
  return result.slice(0, 200);
}

function scrubDiskProbeStdout(rawStdout: string, secrets: readonly string[]): string {
  const redacted = redactText(rawStdout, secrets);
  const lines = redacted.split(/\r?\n/);
  let inDeletedSection = false;
  const out: string[] = [];
  for (const line of lines) {
    const trimmed = line.trim();
    if (/^---[A-Z0-9_]+---$/.test(trimmed)) {
      inDeletedSection = trimmed === '---DELETED_OPEN_FILES---';
      out.push(line);
      continue;
    }
    if (inDeletedSection && trimmed.length > 0 && !/^COMMAND\s+PID\s+/i.test(trimmed)) {
      out.push(redactDeletedOpenPath(line, secrets));
    } else {
      out.push(line);
    }
  }
  return out.join('\n').trim();
}

function countUniqueDeletedOpenFiles(entries: readonly DeletedOpenFileEntry[]): number {
  const seen = new Set<string>();
  for (const entry of entries) {
    if (entry.device && entry.inode) {
      seen.add(`dev:${entry.device}|ino:${entry.inode}`);
    } else if (entry.inode) {
      seen.add(`ino:${entry.inode}|path:${entry.path}`);
    } else {
      seen.add(`path:${entry.path}|pid:${String(entry.pid ?? '')}`);
    }
  }
  return seen.size;
}

function parseDeletedOpenFiles(
  lines: readonly string[] | undefined,
  secrets: readonly string[],
): ParsedDiskProbe['deletedOpenFiles'] {
  if (!lines || lines.length === 0) {
    return { count: 0, uniqueCount: 0, entries: [] };
  }
  const entries: DeletedOpenFileEntry[] = [];
  for (const rawLine of lines) {
    if (entries.length >= 20) break;
    const line = redactText(rawLine.trim(), secrets);
    if (!line || /^COMMAND\s+PID\s+/i.test(line)) continue;
    const lsofMatch = line.match(
      /^(\S+)\s+(\d+)\s+(\S+)\s+\S+\s+\S+\s+(\S+)\s+(\S+)\s+\d+\s+(\S+)\s+(.+)$/,
    );
    if (
      lsofMatch?.[1] &&
      lsofMatch[2] &&
      lsofMatch[3] &&
      lsofMatch[4] &&
      lsofMatch[5] &&
      lsofMatch[6] &&
      lsofMatch[7]
    ) {
      const pid = Number.parseInt(lsofMatch[2], 10);
      entries.push({
        command: lsofMatch[1],
        pid: Number.isFinite(pid) ? pid : null,
        user: lsofMatch[3],
        device: lsofMatch[4],
        inode: lsofMatch[6],
        sizeBytes: parseOptionalInt(lsofMatch[5]),
        path: redactDeletedOpenPath(lsofMatch[7], secrets),
      });
      continue;
    }
    const procMatch = line.match(/^\/proc\/(\d+)\/fd\/\d+$/);
    if (procMatch?.[1]) {
      const pid = Number.parseInt(procMatch[1], 10);
      entries.push({
        command: null,
        pid: Number.isFinite(pid) ? pid : null,
        user: null,
        device: null,
        inode: null,
        sizeBytes: null,
        path: line.slice(0, 200),
      });
    }
  }
  return { count: entries.length, uniqueCount: countUniqueDeletedOpenFiles(entries), entries };
}

/**
 * Parses `ext.disk_usage_breakdown` SSH probe output into filesystem, directory,
 * user staging backup, archive size, mount/inode, LVM, SMART, and deleted-open-file metrics.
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

  const mounts = parseMountsAndInodes(sections['MOUNTS'], sections['INODES'], secrets);
  const lvm = parseLvmVolumes(sections['LVM'], secrets);
  const smartHealth = parseSmartHealth(sections['SMART'], secrets);
  const deletedOpenFiles = parseDeletedOpenFiles(sections['DELETED_OPEN_FILES'], secrets);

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
    mounts,
    lvm,
    smartHealth,
    deletedOpenFiles,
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
      const effectiveSignal =
        ctx?.mcpReq?.signal ??
        (ctx as { signal?: AbortSignal } | undefined)?.signal ??
        getCurrentAbortSignal();

      const resolved = await executor.resolveTargetTransport(
        targetId,
        'hestia_disk_usage_breakdown',
        effectiveSignal,
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (scopedUser) {
        const scopeDenied = evaluateSubjectScope({
          target,
          commandName: 'hestia_disk_usage_breakdown',
          risk: 'read',
          users: [scopedUser],
        });
        if (scopeDenied) {
          return {
            content: [{ type: 'text', text: scopeDenied.reason }],
            structuredContent: {
              ok: false,
              targetId: target.id,
              reasonCode: 'SCOPE_DENIED',
              reason: scopeDenied.reason,
            },
            isError: true,
          };
        }
      }

      const hasUserScope =
        target.policy.allowedUsers !== undefined || target.policy.deniedUsers !== undefined;
      const hasDomainScope = target.policy.allowedDomains !== undefined;
      const isRbacScoped = scopedUser !== undefined || hasUserScope || hasDomainScope;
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
        const res = await runWithAbortSignal(effectiveSignal, () =>
          executeCatalogRead({
            transport,
            target,
            commandName: scopedUser ? 'v-list-user' : 'v-list-users',
            args: scopedUser ? [scopedUser, 'json'] : ['json'],
          }),
        );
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
          const probeRes = await runWithAbortSignal(effectiveSignal, () =>
            transport.executeRegisteredProbe!({
              targetId: target.id,
              probeId: EXT_PROBE_IDS.diskUsageBreakdown,
              params: scopedUser ? { user: scopedUser } : {},
              timeoutMs: target.policy.timeoutMs,
              maxOutputBytes: 65_536,
            }),
          );
          rawProbeStdout = isRbacScoped ? '' : scrubDiskProbeStdout(probeRes.stdout, secrets);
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
        if (scopedUser && accountName.toLowerCase() !== scopedUser.toLowerCase()) {
          continue;
        }
        if (!isUserAllowedByScope(target.policy, accountName, false).ok) {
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
            const mailDomainsRes = await runWithAbortSignal(effectiveSignal, () =>
              executeCatalogRead({
                transport,
                target,
                commandName: 'v-list-mail-domains',
                args: [account, 'json'],
              }),
            );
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
              if (hasDomainScope && !isDomainAllowedByScope(domainName, target.policy.allowedDomains!)) {
                continue;
              }
              const accountsRes = await runWithAbortSignal(effectiveSignal, () =>
                executeCatalogRead({
                  transport,
                  target,
                  commandName: 'v-list-mail-accounts',
                  args: [account, domainName, 'json'],
                }),
              );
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

      for (const m of sshProbe?.mounts ?? []) {
        if (m.mount !== '/' && m.usePercent !== null && m.usePercent >= 85) {
          warnings.push(
            `Mount "${m.mount}" (${m.fsType}) usage is high (${m.usePercent}%, ${m.availableMb} MB available).`,
          );
        }
        if (m.inodesUsePercent !== null && m.inodesUsePercent >= 85) {
          warnings.push(`Mount "${m.mount}" inode usage is high (${m.inodesUsePercent}%).`);
        }
      }
      for (const dev of sshProbe?.smartHealth.devices ?? []) {
        if (dev.status === 'failed') {
          warnings.push(`SMART health check FAILED on ${dev.device}: ${dev.detail}`);
        }
      }
      const scopedTopBackupArchives: readonly BackupArchiveDiskEntry[] = !sshProbe
        ? []
        : hasDomainScope
          ? []
          : scopedUser || hasUserScope
            ? sshProbe.topBackupArchives.filter((archive) => {
                const dotIdx = archive.name.indexOf('.');
                const archiveOwner = dotIdx > 0 ? archive.name.slice(0, dotIdx) : '';
                if (!archiveOwner) return false;
                if (scopedUser && archiveOwner.toLowerCase() !== scopedUser.toLowerCase()) {
                  return false;
                }
                return isUserAllowedByScope(target.policy, archiveOwner, false).ok;
              })
            : sshProbe.topBackupArchives;

      const scopedDeletedOpenFiles: ParsedDiskProbe['deletedOpenFiles'] = !sshProbe
        ? { count: 0, uniqueCount: 0, entries: [] }
        : hasDomainScope
          ? { count: 0, uniqueCount: 0, entries: [] }
          : scopedUser || hasUserScope
            ? (() => {
                const filtered = sshProbe.deletedOpenFiles.entries.filter((entry) => {
                  const homeOwner = entry.path.match(/\/home\/([^/\s]+)/)?.[1];
                  if (homeOwner) {
                    if (scopedUser && homeOwner.toLowerCase() !== scopedUser.toLowerCase()) {
                      return false;
                    }
                    return isUserAllowedByScope(target.policy, homeOwner, false).ok;
                  }
                  if (scopedUser) {
                    return entry.user !== null && entry.user.toLowerCase() === scopedUser.toLowerCase();
                  }
                  return entry.user !== null && isUserAllowedByScope(target.policy, entry.user, false).ok;
                });
                return {
                  count: filtered.length,
                  uniqueCount: countUniqueDeletedOpenFiles(filtered),
                  entries: filtered,
                };
              })()
            : sshProbe.deletedOpenFiles;

      if (scopedDeletedOpenFiles.uniqueCount > 0) {
        warnings.push(
          `${scopedDeletedOpenFiles.uniqueCount} unique deleted-but-open file(s) (${scopedDeletedOpenFiles.count} open descriptor(s)) remain held by running processes; inspect lsof/stat blocks and reload or restart owning processes to release unlinked disk space.`,
        );
      }

      await reportToolProgress(ctx, 3, 3, 'Completed disk usage breakdown', secrets);

      const scope = sshProbe ? 'ssh-full' : 'api-partial';
      const lines: string[] = [];
      if (versionDriftWarning) {
        lines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
      }
      lines.push(
        `Disk Usage Breakdown (${target.id}, scope=${scope}): users=${rawUsers.length} (showing ${rankedUsers.length}), topMailboxes=${boundedMailboxes.length}${sshProbe?.rootFilesystem.usePercent !== null && sshProbe?.rootFilesystem.usePercent !== undefined ? `, rootUse=${sshProbe.rootFilesystem.usePercent}%` : ''}${sshProbe && sshProbe.mounts.length > 0 ? `, mounts=${sshProbe.mounts.length}` : ''}${sshProbe?.lvm.available ? `, lvmVolumes=${sshProbe.lvm.volumes.length}` : ''}${sshProbe?.smartHealth.available ? `, smartDevices=${sshProbe.smartHealth.devices.length}` : ''}${scopedDeletedOpenFiles.count > 0 ? `, deletedOpenFiles=${scopedDeletedOpenFiles.count}` : ''}.`,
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
          topBackupArchives: scopedTopBackupArchives,
          mounts: sshProbe ? sshProbe.mounts : [],
          lvm: sshProbe ? sshProbe.lvm : { available: false, volumes: [] },
          smartHealth: sshProbe ? sshProbe.smartHealth : { available: false, devices: [] },
          deletedOpenFiles: scopedDeletedOpenFiles,
          warnings,
          ...(enumerationErrors.length > 0 ? { enumerationErrors } : {}),
        },
      };
    },
  );
}
