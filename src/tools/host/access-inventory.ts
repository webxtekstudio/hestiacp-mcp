import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { TOOL_OUTPUT_SCHEMAS } from '../../protocol/output-schemas.js';
import { redactText } from '../../security/redact.js';
import { validateArgValue } from '../../security/validators.js';
import { OPS_PROBE_IDS, registerOpsProbes } from '../../transport/ssh/ops-probes.js';
import type { HestiaExecutor } from '../executor.js';
import { reportToolProgress } from '../mcp-context.js';
import {
  executeCatalogRead,
  extractParsedRecord,
  parseMarkerSections,
  safeJsonParse,
  sshRequiredResult,
  targetIdField,
  transportErrorResult,
  wrapUntrustedOutput,
} from '../shared.js';

registerOpsProbes();

export const HOST_ACCESS_TOOL_COUNT = 1;

const MS_PER_DAY = 86_400_000;
const NON_INTERACTIVE_SHELL_REGEX =
  /(?:\/nologin|\/false|\/sync)$/i;

const ACCESS_READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

export interface AccessUserRecord {
  readonly username: string;
  readonly uid: number;
  readonly gid: number;
  readonly home: string;
  readonly shell: string;
  readonly interactiveShell: boolean;
  readonly isUidZero: boolean;
  readonly isHestiaUser: boolean;
  readonly privilegedGroups: readonly string[];
  readonly lastLogin: string | null;
  readonly inactiveDays: number | null;
  readonly inactiveOverThreshold: boolean;
  readonly authorizedKeyCount: number;
}

export interface AccessSshKeyFingerprint {
  readonly user: string;
  readonly sha256Fingerprint: string;
  readonly bits: number | null;
  readonly keyType: string | null;
  readonly label: string;
  readonly hasFromRestriction: boolean;
}

export interface FailedAuthIpSummary {
  readonly ip: string;
  readonly failedAttempts: number;
  readonly alreadyBanned: boolean;
  readonly bannedBy: readonly string[];
}

export interface ParsedAccessInventory {
  readonly users: readonly AccessUserRecord[];
  readonly uidZeroAccounts: readonly string[];
  readonly privilegedGroupMembers: Readonly<Record<string, readonly string[]>>;
  readonly nonHestiaShellAccounts: readonly string[];
  readonly inactiveAccounts: readonly string[];
  readonly sshKeys: readonly AccessSshKeyFingerprint[];
  readonly reusedFingerprints: ReadonlyArray<{
    readonly sha256Fingerprint: string;
    readonly users: readonly string[];
  }>;
  readonly keysWithoutFromRestrictionCount: number;
  readonly failedAuthIps: readonly FailedAuthIpSummary[];
}

function parseGroupMembers(lines: readonly string[]): Record<string, string[]> {
  const groups: Record<string, string[]> = {};
  for (const raw of lines) {
    const line = raw.trim();
    if (!line) continue;
    const parts = line.split(':');
    if (parts.length < 4) continue;
    const groupName = parts[0]!.trim();
    const members = parts[3]!
      .split(',')
      .map((m) => m.trim())
      .filter((m) => m.length > 0);
    if (groupName.length > 0) {
      groups[groupName] = members;
    }
  }
  return groups;
}

function parseLastlogMap(
  lines: readonly string[],
  nowMs: number,
  thresholdDays: number,
): Map<string, { readonly lastLogin: string | null; readonly inactiveDays: number | null; readonly inactiveOverThreshold: boolean }> {
  const map = new Map<
    string,
    { readonly lastLogin: string | null; readonly inactiveDays: number | null; readonly inactiveOverThreshold: boolean }
  >();

  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!trimmed || trimmed === 'LASTLOG_UNAVAILABLE' || /^Username\b/i.test(trimmed)) {
      continue;
    }
    const firstSpace = trimmed.search(/\s+/);
    if (firstSpace <= 0) continue;
    const username = trimmed.slice(0, firstSpace).trim();
    const rest = trimmed.slice(firstSpace).trim();

    if (/Never logged in/i.test(rest)) {
      map.set(username, {
        lastLogin: 'never',
        inactiveDays: null,
        inactiveOverThreshold: false,
      });
      continue;
    }

    // Standard lastlog format: <username> <port> <from?> <date...>
    const dateMatch = rest.match(
      /((?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+\d{4}|\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}\S*)?)/,
    );
    const dateStr = dateMatch?.[1] ?? rest;
    const parsedMs = Date.parse(dateStr);
    if (Number.isFinite(parsedMs)) {
      const inactiveDays = Math.max(0, Math.floor((nowMs - parsedMs) / MS_PER_DAY));
      map.set(username, {
        lastLogin: dateStr,
        inactiveDays,
        inactiveOverThreshold: inactiveDays > thresholdDays,
      });
    } else {
      map.set(username, {
        lastLogin: dateStr,
        inactiveDays: null,
        inactiveOverThreshold: false,
      });
    }
  }

  return map;
}

function parseSshKeyFingerprints(lines: readonly string[]): AccessSshKeyFingerprint[] {
  const keys: AccessSshKeyFingerprint[] = [];
  for (const raw of lines) {
    const line = raw.trim();
    if (!line) continue;
    const parts = line.split('|');
    if (parts.length < 3) continue;
    const user = parts[0]!.trim();
    const hasFromRestriction = parts[1]!.trim() === '1';
    const fpRaw = parts.slice(2).join('|').trim();
    const fpMatch = fpRaw.match(/^(\d+)\s+(SHA256:[A-Za-z0-9+/=]+)\s+(.*?)\s+\(([^)]+)\)$/);
    if (fpMatch) {
      const bits = Number.parseInt(fpMatch[1]!, 10);
      keys.push({
        user,
        sha256Fingerprint: fpMatch[2]!,
        bits: Number.isFinite(bits) ? bits : null,
        keyType: fpMatch[4]!.trim(),
        label: fpMatch[3]!.trim() || 'no-comment',
        hasFromRestriction,
      });
      continue;
    }
    const shaMatch = fpRaw.match(/(SHA256:[A-Za-z0-9+/=]+)/);
    if (shaMatch?.[1]) {
      keys.push({
        user,
        sha256Fingerprint: shaMatch[1],
        bits: null,
        keyType: null,
        label: 'key',
        hasFromRestriction,
      });
    }
  }
  return keys;
}

/**
 * Pure parser for the batched `ops.access_inventory` SSH probe output.
 */
export function parseAccessInventoryOutput(options: {
  readonly rawStdout: string;
  readonly secrets: readonly string[];
  readonly hestiaUsers: ReadonlySet<string>;
  readonly inactiveDaysThreshold: number;
  readonly nowMs?: number;
}): ParsedAccessInventory {
  const nowMs = options.nowMs ?? Date.now();
  const sections = parseMarkerSections(
    redactText(options.rawStdout, options.secrets),
    /^---([A-Z0-9_]+)---$/,
  );

  const groups = parseGroupMembers(sections['GROUPS'] ?? []);
  const lastlogMap = parseLastlogMap(
    sections['LASTLOG'] ?? [],
    nowMs,
    options.inactiveDaysThreshold,
  );
  const sshKeys = parseSshKeyFingerprints(sections['SSH_KEYS'] ?? []);

  const keyCountByUser = new Map<string, number>();
  const usersByFingerprint = new Map<string, Set<string>>();
  for (const key of sshKeys) {
    keyCountByUser.set(key.user, (keyCountByUser.get(key.user) ?? 0) + 1);
    const set = usersByFingerprint.get(key.sha256Fingerprint) ?? new Set<string>();
    set.add(key.user);
    usersByFingerprint.set(key.sha256Fingerprint, set);
  }

  const reusedFingerprints = [...usersByFingerprint.entries()]
    .filter(([, users]) => users.size > 1)
    .map(([sha256Fingerprint, users]) => ({
      sha256Fingerprint,
      users: [...users].sort(),
    }));

  const users: AccessUserRecord[] = [];
  const uidZeroAccounts: string[] = [];
  const nonHestiaShellAccounts: string[] = [];
  const inactiveAccounts: string[] = [];

  for (const raw of sections['PASSWD'] ?? []) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const fields = line.split(':');
    if (fields.length < 7) continue;
    const username = fields[0]!;
    const uid = Number.parseInt(fields[2]!, 10);
    const gid = Number.parseInt(fields[3]!, 10);
    if (!Number.isFinite(uid) || !Number.isFinite(gid)) continue;
    const home = fields[5] ?? '';
    const shell = fields[6] ?? '';
    const interactiveShell = shell.length > 0 && !NON_INTERACTIVE_SHELL_REGEX.test(shell);
    const isUidZero = uid === 0;
    const isHestiaUser = options.hestiaUsers.has(username);

    const privilegedGroups = Object.entries(groups)
      .filter(([, members]) => members.includes(username))
      .map(([groupName]) => groupName);

    if (isUidZero) {
      uidZeroAccounts.push(username);
    }

    if (!interactiveShell && !isUidZero && privilegedGroups.length === 0) {
      continue;
    }

    const lastInfo = lastlogMap.get(username);
    const inactiveOverThreshold = lastInfo?.inactiveOverThreshold ?? false;
    if (interactiveShell && !isHestiaUser && username !== 'root') {
      nonHestiaShellAccounts.push(username);
    }
    if (interactiveShell && inactiveOverThreshold) {
      inactiveAccounts.push(username);
    }

    users.push({
      username,
      uid,
      gid,
      home,
      shell,
      interactiveShell,
      isUidZero,
      isHestiaUser,
      privilegedGroups,
      lastLogin: lastInfo?.lastLogin ?? null,
      inactiveDays: lastInfo?.inactiveDays ?? null,
      inactiveOverThreshold,
      authorizedKeyCount: keyCountByUser.get(username) ?? 0,
    });
  }

  const bannedByIp = new Map<string, Set<string>>();
  for (const raw of sections['FAIL2BAN_BANS'] ?? []) {
    const line = raw.trim();
    if (!line || line === 'FAIL2BAN_UNAVAILABLE') continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const jail = line.slice(0, eq).trim();
    const ips = line
      .slice(eq + 1)
      .trim()
      .split(/\s+/)
      .filter((ip) => ip.length > 0);
    for (const ip of ips) {
      const providers = bannedByIp.get(ip) ?? new Set<string>();
      providers.add(`fail2ban:${jail}`);
      bannedByIp.set(ip, providers);
    }
  }

  const csRaw = (sections['CROWDSEC_DECISIONS'] ?? []).join('\n').trim();
  if (csRaw && csRaw !== 'CROWDSEC_NOT_INSTALLED') {
    const parsedCs = safeJsonParse(csRaw);
    if (Array.isArray(parsedCs)) {
      for (const decision of parsedCs) {
        if (decision && typeof decision === 'object' && !Array.isArray(decision)) {
          const val = (decision as Record<string, unknown>)['value'];
          if (typeof val === 'string' && val.trim().length > 0) {
            const ip = val.trim();
            const providers = bannedByIp.get(ip) ?? new Set<string>();
            providers.add('crowdsec');
            bannedByIp.set(ip, providers);
          }
        }
      }
    }
  }

  const failedAuthIps: FailedAuthIpSummary[] = [];
  for (const raw of sections['FAILED_AUTH_IPS'] ?? []) {
    const line = raw.trim();
    if (!line) continue;
    const match = line.match(/^(\d+)\s+([0-9a-fA-F.:]+)$/);
    if (!match?.[1] || !match[2]) continue;
    const failedAttempts = Number.parseInt(match[1], 10);
    if (!Number.isFinite(failedAttempts)) continue;
    const ip = match[2];
    const providers = [...(bannedByIp.get(ip) ?? [])];
    failedAuthIps.push({
      ip,
      failedAttempts,
      alreadyBanned: providers.length > 0,
      bannedBy: providers,
    });
  }

  return {
    users,
    uidZeroAccounts,
    privilegedGroupMembers: groups,
    nonHestiaShellAccounts,
    inactiveAccounts,
    sshKeys,
    reusedFingerprints,
    keysWithoutFromRestrictionCount: sshKeys.filter((k) => !k.hasFromRestriction).length,
    failedAuthIps,
  };
}

/**
 * Registers the read-only `hestia_host_access_inventory` host tool.
 */
export function registerHostAccessInventoryTool(
  server: McpServer,
  executor: HestiaExecutor,
): void {
  server.registerTool(
    'hestia_host_access_inventory',
    {
      title: 'Inspect Host Access & SSH Key Inventory',
      description:
        'Audit interactive login accounts, UID 0 users, sudo/adm group members, SSH authorized_keys SHA-256 fingerprints (never raw keys), cross-user key reuse, missing from= restrictions, inactive >90d accounts, and failed-auth source IPs cross-referenced against Fail2Ban and CrowdSec bans.',
      inputSchema: z.object({
        inactiveDaysThreshold: z
          .number()
          .int()
          .min(1)
          .max(3650)
          .optional()
          .describe('Inactivity threshold in days for lastlog flagging (default 90).'),
        targetId: targetIdField,
      }),
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_host_access_inventory,
      annotations: ACCESS_READ_ANNOTATIONS,
    },
    async ({ inactiveDaysThreshold, targetId }, ctx) => {
      const thresholdDays = inactiveDaysThreshold ?? 90;
      const resolved = await executor.resolveTargetTransport(
        targetId,
        'hestia_host_access_inventory',
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.executeRegisteredProbe) {
        return sshRequiredResult(
          target.id,
          'Host access inventory inspection requires an SSH target transport.',
        );
      }

      try {
        await reportToolProgress(ctx, 0, 2, 'Collecting host accounts and SSH key fingerprints', secrets);
        const probeRes = await transport.executeRegisteredProbe({
          targetId: target.id,
          probeId: OPS_PROBE_IDS.accessInventory,
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: Math.min(target.policy.maxOutputBytes, 262_144),
        });

        const hestiaUsers = new Set<string>();
        try {
          const usersRes = await executeCatalogRead({
            transport,
            target,
            commandName: 'v-list-users',
            args: ['json'],
          });
          const usersMap = usersRes.ok ? extractParsedRecord(usersRes, secrets) : undefined;
          if (usersMap) {
            for (const username of Object.keys(usersMap)) {
              if (validateArgValue('user', username).ok) {
                hestiaUsers.add(username);
              }
            }
          }
        } catch {
          // Non-Hestia containers gracefully report hestiaUsers as empty.
        }

        const parsed = parseAccessInventoryOutput({
          rawStdout: probeRes.stdout,
          secrets,
          hestiaUsers,
          inactiveDaysThreshold: thresholdDays,
        });

        await reportToolProgress(ctx, 2, 2, 'Completed host access inventory', secrets);

        const unbannedTopAttackers = parsed.failedAuthIps.filter((entry) => !entry.alreadyBanned);
        const warnings: string[] = [];
        const extraUid0 = parsed.uidZeroAccounts.filter((u) => u !== 'root');
        if (extraUid0.length > 0) {
          warnings.push(`Extra UID 0 accounts detected: ${extraUid0.join(', ')}`);
        }
        if (parsed.reusedFingerprints.length > 0) {
          warnings.push(
            `SSH key fingerprint(s) reused across multiple users: ${parsed.reusedFingerprints
              .map((r) => `${r.sha256Fingerprint} (${r.users.join(', ')})`)
              .join('; ')}`,
          );
        }
        if (parsed.keysWithoutFromRestrictionCount > 0) {
          warnings.push(
            `${parsed.keysWithoutFromRestrictionCount} authorized SSH key(s) lack a from="..." IP restriction.`,
          );
        }
        if (parsed.inactiveAccounts.length > 0) {
          warnings.push(
            `Accounts inactive >${thresholdDays}d: ${parsed.inactiveAccounts.join(', ')}`,
          );
        }
        if (unbannedTopAttackers.length > 0) {
          warnings.push(
            `${unbannedTopAttackers.length} top failed-auth IP(s) are not currently banned in Fail2Ban/CrowdSec.`,
          );
        }

        const textLines: string[] = [];
        if (versionDriftWarning) {
          textLines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        textLines.push(
          `Host Access Inventory (${target.id}): users=${parsed.users.length}, uid0=${parsed.uidZeroAccounts.join(',') || 'none'}, sshKeys=${parsed.sshKeys.length}, reusedKeys=${parsed.reusedFingerprints.length}, unrestrictedKeys=${parsed.keysWithoutFromRestrictionCount}, failedAuthIps=${parsed.failedAuthIps.length} (unbanned=${unbannedTopAttackers.length}).`,
        );
        if (warnings.length > 0) {
          textLines.push(wrapUntrustedOutput('access-warnings', warnings.join('\n')));
        }

        return {
          content: [{ type: 'text', text: textLines.join('\n\n') }],
          structuredContent: {
            ok: probeRes.ok,
            targetId: target.id,
            inactiveDaysThreshold: thresholdDays,
            ...parsed,
            unbannedTopAttackersCount: unbannedTopAttackers.length,
            warnings,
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
