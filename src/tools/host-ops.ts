import { isIPv6 } from 'node:net';
import {
  acceptedContent,
  inputRequired,
  inputResponse,
  type CallToolResult,
  type InputRequiredResult,
  type McpServer,
  type ServerContext,
  type ToolAnnotations,
} from '@modelcontextprotocol/server';
import { z } from 'zod';
import type { TargetConfig } from '../config/env.js';
import type {
  EffectiveSurfaceCapabilities,
  TargetRegistry,
} from '../config/target-registry.js';
import { computeArgsHash, type AuditDecision } from '../security/audit-log.js';
import { ConfirmationManager, type OperationBinding } from '../security/confirmation.js';
import { evaluateSubjectScope } from '../security/policy.js';
import { redactError, redactText } from '../security/redact.js';
import {
  ARG_VALIDATORS,
  isValidCanonicalIpv4,
  validateArgValue,
} from '../security/validators.js';
import {
  CONTROL_CHAR_REGEX,
  FAIL2BAN_JAIL_REGEX,
} from '../transport/ssh/command-builders.js';
import { getCurrentAbortSignal, runWithAbortSignal } from '../transport/ssh/semaphore.js';
import {
  buildHostMutationCommand,
  CROWDSEC_DURATION_REGEX,
  CROWDSEC_REASON_REGEX,
  EXIM_MESSAGE_ID_REGEX,
  getServicePreflightCommand,
  HOST_RELOADABLE_UNITS,
  HOST_STOP_FORBIDDEN_UNITS,
  isCanonicalSingleHostIp,
} from '../transport/ssh/host-commands.js';
import {
  HOST_DU_ROOTS,
  HOST_MUTABLE_SERVICES,
  HOST_SYSTEMD_UNITS,
  HOST_TLS_PORTS,
  type HestiaTransport,
  type HostMutableService,
  type HostMutationRequest,
  type HostReadRequest,
} from '../transport/types.js';
import type { HestiaExecutor } from './executor.js';
import { enforceDomainLogScope } from './diagnostics.js';
import { buildExecutorMcpContext, reportToolProgress } from './mcp-context.js';
import {
  executeCatalogRead,
  extractParsedRecord,
  invalidArgsResult,
  parseMarkerSections,
  roundToLineBucket,
  sshRequiredResult,
  targetIdField,
  transportErrorResult,
  wrapUntrustedOutput,
} from './shared.js';

export { HOST_SYSTEMD_UNITS, HOST_MUTABLE_SERVICES };

export const HOST_READ_TOOL_COUNT = 6;
export const HOST_MUTATION_TOOL_COUNT = 4;

const MS_PER_DAY = 86_400_000;
const TLS_WARN_DAYS = 14;

const HOST_READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

const HOST_SYSTEM_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: true,
  idempotentHint: false,
  openWorldHint: false,
};

const ElicitationConfirmSchema = z.object({
  confirm: z
    .boolean()
    .describe('Set to true to approve executing this high-risk Linux host control operation.'),
});

const dryRunField = z
  .boolean()
  .optional()
  .describe(
    'When true, validates policy and arguments and returns a redacted command preview without executing.',
  );

const confirmField = z
  .boolean()
  .optional()
  .describe(
    'Explicit confirmation flag for non-interactive 2-step approval when elicitation is unavailable.',
  );

const confirmationTokenField = z
  .string()
  .min(1)
  .max(256)
  .optional()
  .describe('Single-use HMAC confirmation token issued by the preview/confirmation step.');

/**
 * Returns the number of host mutation tools enabled for the given effective surface capabilities.
 */
export function countHostMutationTools(caps: EffectiveSurfaceCapabilities): number {
  return caps.allowSystem ? HOST_MUTATION_TOOL_COUNT : 0;
}

function redactLines(lines: readonly string[], secrets: readonly string[]): string[] {
  return lines.map((line) => redactText(line, secrets));
}

function parseSystemdShowBlock(lines: readonly string[]): Record<string, string> {
  const props: Record<string, string> = {};
  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf('=');
    if (eq <= 0) continue;
    const key = trimmed.slice(0, eq).trim();
    const value = trimmed.slice(eq + 1).trim();
    if (key.length > 0) {
      props[key] = value;
    }
  }
  return props;
}

function parseSystemdSummaryUnits(lines: readonly string[]): Record<string, string | boolean>[] {
  const units: Record<string, string | boolean>[] = [];
  let current: Record<string, string | boolean> = {};

  for (const raw of lines) {
    const trimmed = raw.trim();
    if (trimmed.length === 0) {
      if (Object.keys(current).length > 0) {
        units.push(current);
        current = {};
      }
      continue;
    }
    const eq = trimmed.indexOf('=');
    if (eq > 0) {
      const key = trimmed.slice(0, eq).trim();
      const val = trimmed.slice(eq + 1).trim();
      if (key.length > 0) {
        current[key] = val;
        if (key === 'NeedDaemonReload') {
          current['needDaemonReload'] = val.toLowerCase() === 'yes';
        }
      }
    }
  }
  if (Object.keys(current).length > 0) {
    units.push(current);
  }
  return units;
}

function parseFailedUnits(lines: readonly string[]): Array<{
  readonly unit: string;
  readonly load: string;
  readonly active: string;
  readonly sub: string;
  readonly description: string;
}> {
  const failed: Array<{
    readonly unit: string;
    readonly load: string;
    readonly active: string;
    readonly sub: string;
    readonly description: string;
  }> = [];

  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!trimmed || /^0 loaded units listed/i.test(trimmed)) continue;
    const cleaned = trimmed.replace(/^[^a-zA-Z0-9@_.-]+\s*/, '');
    const parts = cleaned.split(/\s+/);
    if (parts.length >= 4) {
      failed.push({
        unit: parts[0] ?? '',
        load: parts[1] ?? '',
        active: parts[2] ?? '',
        sub: parts[3] ?? '',
        description: parts.slice(4).join(' '),
      });
    }
  }
  return failed;
}

function parseSystemdSecurityOutput(
  unit: string,
  rawStdout: string,
  secrets: readonly string[],
): {
  readonly unit: string;
  readonly available: boolean;
  readonly reason: string | null;
  readonly exposureScore: number | null;
  readonly predicate: string | null;
  readonly topMissingDirectives: ReadonlyArray<{
    readonly directive: string;
    readonly description: string;
    readonly exposure: number;
  }>;
} {
  const cleaned = redactText(rawStdout, secrets).trim();
  if (!cleaned || cleaned === 'SYSTEMD_UNAVAILABLE') {
    return {
      unit,
      available: false,
      reason: 'systemd PID 1 is not active on this host (e.g. container environment).',
      exposureScore: null,
      predicate: null,
      topMissingDirectives: [],
    };
  }
  if (cleaned === 'SYSTEMD_ANALYZE_UNAVAILABLE') {
    return {
      unit,
      available: false,
      reason: 'systemd-analyze binary is not available on this host.',
      exposureScore: null,
      predicate: null,
      topMissingDirectives: [],
    };
  }
  if (cleaned.includes('SYSTEMD_ANALYZE_FAILED') && !cleaned.includes('Overall exposure level')) {
    return {
      unit,
      available: false,
      reason: 'systemd-analyze security returned an error for this unit.',
      exposureScore: null,
      predicate: null,
      topMissingDirectives: [],
    };
  }

  let exposureScore: number | null = null;
  let predicate: string | null = null;
  const missing: Array<{
    readonly directive: string;
    readonly description: string;
    readonly exposure: number;
  }> = [];

  for (const rawLine of cleaned.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const overallMatch = line.match(
      /Overall exposure level for\s+\S+:\s+([0-9]+(?:\.[0-9]+)?)\s+([A-Z]+)/i,
    );
    if (overallMatch?.[1] && overallMatch[2]) {
      const score = Number.parseFloat(overallMatch[1]);
      if (Number.isFinite(score)) exposureScore = score;
      predicate = overallMatch[2].toUpperCase();
      continue;
    }

    const directiveMatch = line.match(
      /^(?:[✗×xX]|\[[Xx]\])\s+([A-Za-z0-9_=/+-]+)\s+(.+?)\s+([0-9]+(?:\.[0-9]+)?)$/,
    );
    if (directiveMatch?.[1] && directiveMatch[2] && directiveMatch[3]) {
      const exposure = Number.parseFloat(directiveMatch[3]);
      if (Number.isFinite(exposure) && exposure > 0) {
        missing.push({
          directive: directiveMatch[1].trim(),
          description: directiveMatch[2].trim(),
          exposure,
        });
      }
    }
  }

  missing.sort((a, b) => b.exposure - a.exposure);
  return {
    unit,
    available: true,
    reason: null,
    exposureScore,
    predicate,
    topMissingDirectives: missing.slice(0, 5),
  };
}

function parseProcessTable(lines: readonly string[]): Array<{
  readonly pid: number | null;
  readonly ppid: number | null;
  readonly user: string;
  readonly cpuPercent: number | null;
  readonly memPercent: number | null;
  readonly rssKb: number | null;
  readonly elapsed: string;
  readonly comm: string;
}> {
  const entries: Array<{
    readonly pid: number | null;
    readonly ppid: number | null;
    readonly user: string;
    readonly cpuPercent: number | null;
    readonly memPercent: number | null;
    readonly rssKb: number | null;
    readonly elapsed: string;
    readonly comm: string;
  }> = [];

  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!trimmed || /^PID\b/i.test(trimmed)) continue;
    const parts = trimmed.split(/\s+/);
    if (parts.length < 8) continue;
    const pid = Number.parseInt(parts[0]!, 10);
    const ppid = Number.parseInt(parts[1]!, 10);
    const cpu = Number.parseFloat(parts[3]!);
    const mem = Number.parseFloat(parts[4]!);
    const rss = Number.parseInt(parts[5]!, 10);
    entries.push({
      pid: Number.isFinite(pid) ? pid : null,
      ppid: Number.isFinite(ppid) ? ppid : null,
      user: parts[2] ?? '',
      cpuPercent: Number.isFinite(cpu) ? cpu : null,
      memPercent: Number.isFinite(mem) ? mem : null,
      rssKb: Number.isFinite(rss) ? rss : null,
      elapsed: parts[6] ?? '',
      comm: parts.slice(7).join(' '),
    });
  }
  return entries;
}

function parseMounts(lines: readonly string[]): Array<{
  readonly filesystem: string;
  readonly size: string;
  readonly used: string;
  readonly available: string;
  readonly usePercent: string;
  readonly mount: string;
}> {
  const mounts: Array<{
    readonly filesystem: string;
    readonly size: string;
    readonly used: string;
    readonly available: string;
    readonly usePercent: string;
    readonly mount: string;
  }> = [];

  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!trimmed || /^Filesystem\b/i.test(trimmed)) continue;
    const parts = trimmed.split(/\s+/);
    if (parts.length < 6) continue;
    mounts.push({
      filesystem: parts[0] ?? '',
      size: parts[1] ?? '',
      used: parts[2] ?? '',
      available: parts[3] ?? '',
      usePercent: parts[4] ?? '',
      mount: parts.slice(5).join(' '),
    });
  }
  return mounts;
}

function parseDiskHotspots(lines: readonly string[]): Array<{
  readonly sizeMb: number;
  readonly path: string;
}> {
  const out: Array<{ readonly sizeMb: number; readonly path: string }> = [];
  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const match = trimmed.match(/^(\d+)\s+(.+)$/);
    if (match?.[1] && match[2]) {
      out.push({
        sizeMb: Number.parseInt(match[1], 10),
        path: match[2],
      });
    }
  }
  return out;
}

function parseListeningSockets(lines: readonly string[]): Array<{
  readonly proto: string;
  readonly state: string;
  readonly localAddress: string;
  readonly peerAddress: string;
}> {
  const out: Array<{
    readonly proto: string;
    readonly state: string;
    readonly localAddress: string;
    readonly peerAddress: string;
  }> = [];
  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!trimmed || /^Netid\b/i.test(trimmed)) continue;
    const parts = trimmed.split(/\s+/);
    if (parts.length < 5) continue;
    out.push({
      proto: parts[0] ?? '',
      state: parts[1] ?? '',
      localAddress: parts[4] ?? '',
      peerAddress: parts[5] ?? '',
    });
  }
  return out;
}

function parseCronMetadata(lines: readonly string[]): Array<{
  readonly path: string;
  readonly ownerGroup: string;
  readonly mode: string;
  readonly sizeBytes: number | null;
  readonly mtimeEpoch: number | null;
}> {
  const out: Array<{
    readonly path: string;
    readonly ownerGroup: string;
    readonly mode: string;
    readonly sizeBytes: number | null;
    readonly mtimeEpoch: number | null;
  }> = [];
  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const parts = trimmed.split('|');
    if (parts.length !== 5) continue;
    const sizeBytes = Number.parseInt(parts[3]!, 10);
    const mtimeEpoch = Number.parseInt(parts[4]!, 10);
    out.push({
      path: parts[0] ?? '',
      ownerGroup: parts[1] ?? '',
      mode: parts[2] ?? '',
      sizeBytes: Number.isFinite(sizeBytes) ? sizeBytes : null,
      mtimeEpoch: Number.isFinite(mtimeEpoch) ? mtimeEpoch : null,
    });
  }
  return out;
}

function parseTlsCertBlock(
  target: string,
  port: string,
  lines: readonly string[],
  nowMs: number,
): {
  readonly target: string;
  readonly port: string;
  readonly available: boolean;
  readonly subject: string | null;
  readonly issuer: string | null;
  readonly notBefore: string | null;
  readonly notAfter: string | null;
  readonly sha256Fingerprint: string | null;
  readonly daysRemaining: number | null;
  readonly status: 'valid' | 'expiring_soon' | 'expired' | 'unavailable' | 'unknown';
} {
  const nonEmpty = lines.map((l) => l.trim()).filter((l) => l.length > 0);
  if (nonEmpty.length === 0 || nonEmpty.some((l) => l === 'UNAVAILABLE')) {
    return {
      target,
      port,
      available: false,
      subject: null,
      issuer: null,
      notBefore: null,
      notAfter: null,
      sha256Fingerprint: null,
      daysRemaining: null,
      status: 'unavailable',
    };
  }

  let subject: string | null = null;
  let issuer: string | null = null;
  let notBefore: string | null = null;
  let notAfter: string | null = null;
  let sha256Fingerprint: string | null = null;

  for (const line of nonEmpty) {
    if (line.startsWith('subject=')) {
      subject = line.slice('subject='.length).trim();
    } else if (line.startsWith('issuer=')) {
      issuer = line.slice('issuer='.length).trim();
    } else if (line.startsWith('notBefore=')) {
      notBefore = line.slice('notBefore='.length).trim();
    } else if (line.startsWith('notAfter=')) {
      notAfter = line.slice('notAfter='.length).trim();
    } else if (/^sha256 Fingerprint=/i.test(line)) {
      sha256Fingerprint = line.slice(line.indexOf('=') + 1).trim();
    }
  }

  let daysRemaining: number | null = null;
  let status: 'valid' | 'expiring_soon' | 'expired' | 'unknown' = 'unknown';
  if (notAfter) {
    const parsedMs = Date.parse(notAfter.replace(/\s+/g, ' '));
    if (Number.isFinite(parsedMs)) {
      const diffMs = parsedMs - nowMs;
      daysRemaining = Math.floor(diffMs / MS_PER_DAY);
      if (diffMs <= 0) {
        status = 'expired';
      } else if (daysRemaining <= TLS_WARN_DAYS) {
        status = 'expiring_soon';
      } else {
        status = 'valid';
      }
    }
  }

  return {
    target,
    port,
    available: true,
    subject,
    issuer,
    notBefore,
    notAfter,
    sha256Fingerprint,
    daysRemaining,
    status,
  };
}

function isCanonicalHostIp(ip: string): boolean {
  return isValidCanonicalIpv4(ip) || (isIPv6(ip) && !ip.includes('%'));
}

async function resolveDomainHostIp(
  transport: HestiaTransport,
  target: TargetConfig,
  domain: string,
  secrets: readonly string[],
): Promise<{ readonly resolvedIp: string; readonly fallbackUsed: boolean }> {
  const allowedHostIps = new Set<string>();
  try {
    const sysIpsRes = await executeCatalogRead({
      transport,
      target,
      commandName: 'v-list-sys-ips',
      args: ['json'],
    });
    const sysIpsMap = sysIpsRes.ok ? extractParsedRecord(sysIpsRes, secrets) : undefined;
    if (sysIpsMap) {
      for (const rawIp of Object.keys(sysIpsMap)) {
        const candidate = rawIp.trim();
        if (isCanonicalHostIp(candidate)) {
          allowedHostIps.add(candidate);
        }
      }
    }
  } catch {
    return { resolvedIp: '127.0.0.1', fallbackUsed: true };
  }

  if (allowedHostIps.size === 0) {
    return { resolvedIp: '127.0.0.1', fallbackUsed: true };
  }

  try {
    const usersRes = await executeCatalogRead({
      transport,
      target,
      commandName: 'v-list-users',
      args: ['json'],
    });
    const usersMap = usersRes.ok ? extractParsedRecord(usersRes, secrets) : undefined;
    if (!usersRes.ok || !usersMap) {
      return { resolvedIp: '127.0.0.1', fallbackUsed: true };
    }

    const users = Object.keys(usersMap).filter((u) => validateArgValue('user', u).ok);
    for (const account of users) {
      try {
        const webRes = await executeCatalogRead({
          transport,
          target,
          commandName: 'v-list-web-domains',
          args: [account, 'json'],
        });
        const webMap = webRes.ok ? extractParsedRecord(webRes, secrets) : undefined;
        if (!webMap) continue;

        const matched = Object.entries(webMap).find(([name]) => name === domain);
        if (matched) {
          const entry = matched[1];
          if (entry !== null && typeof entry === 'object' && !Array.isArray(entry)) {
            const rawIp = (entry as Record<string, unknown>)['IP'];
            if (typeof rawIp === 'string') {
              const candidate = rawIp.trim();
              if (isCanonicalHostIp(candidate) && allowedHostIps.has(candidate)) {
                return { resolvedIp: candidate, fallbackUsed: false };
              }
            }
          }
          return { resolvedIp: '127.0.0.1', fallbackUsed: true };
        }
      } catch {
        // Continue checking remaining accounts.
      }
    }
  } catch {
    return { resolvedIp: '127.0.0.1', fallbackUsed: true };
  }

  return { resolvedIp: '127.0.0.1', fallbackUsed: true };
}

async function runHostReadTool<T>(options: {
  readonly executor: HestiaExecutor;
  readonly ctx: ServerContext | undefined;
  readonly toolName: string;
  readonly targetId?: string;
  readonly buildRequest: (target: TargetConfig, secrets: readonly string[]) => Promise<HostReadRequest> | HostReadRequest;
  readonly formatSuccess: (params: {
    readonly target: TargetConfig;
    readonly stdout: string;
    readonly stderr: string;
    readonly truncated: boolean;
    readonly detectedVersion: string | null;
    readonly versionDriftWarning: string | undefined;
    readonly secrets: readonly string[];
  }) => T & { readonly text: string; readonly structuredContent: Record<string, unknown> };
}): Promise<CallToolResult> {
  const effectiveSignal =
    options.ctx?.mcpReq?.signal ??
    (options.ctx as { signal?: AbortSignal } | undefined)?.signal ??
    getCurrentAbortSignal();
  const resolved = await options.executor.resolveTargetTransport(
    options.targetId,
    options.toolName,
    effectiveSignal,
  );
  if (!resolved.ok) {
    return resolved.errorResult;
  }

  const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
  if (transport.kind !== 'ssh' || !transport.executeHostRead) {
    return sshRequiredResult(
      target.id,
      `Host control-plane tool "${options.toolName}" requires an SSH target transport.`,
    );
  }

  try {
    await reportToolProgress(
      options.ctx,
      0,
      1,
      `Running ${options.toolName} on target ${target.id}`,
      secrets,
    );
    const request = await options.buildRequest(target, secrets);
    const res = await runWithAbortSignal(effectiveSignal, () =>
      transport.executeHostRead!(request),
    );
    await reportToolProgress(
      options.ctx,
      1,
      1,
      `Completed ${options.toolName} on target ${target.id} (exit=${res.exitCode})`,
      secrets,
    );

    const redactedStdout = redactText(res.stdout, secrets);
    const redactedStderr = redactText(res.stderr, secrets);

    if (!res.ok) {
      const reason =
        redactedStderr.trim() ||
        redactedStdout.trim() ||
        `${options.toolName} exited with code ${res.exitCode}.`;
      return {
        content: [
          {
            type: 'text',
            text: [
              ...(versionDriftWarning ? [`[VERSION DRIFT WARNING] ${versionDriftWarning}`] : []),
              wrapUntrustedOutput(options.toolName, reason),
            ].join('\n\n'),
          },
        ],
        structuredContent: {
          ok: false,
          targetId: target.id,
          transport: 'ssh',
          exitCode: res.exitCode,
          reasonCode: 'COMMAND_FAILED',
          reason,
          truncated: res.truncated,
          detectedVersion,
          ...(versionDriftWarning ? { versionDriftWarning } : {}),
        },
        isError: true,
      };
    }

    const formatted = options.formatSuccess({
      target,
      stdout: redactedStdout,
      stderr: redactedStderr,
      truncated: res.truncated,
      detectedVersion,
      versionDriftWarning,
      secrets,
    });

    return {
      content: [{ type: 'text', text: formatted.text }],
      structuredContent: formatted.structuredContent,
    };
  } catch (error) {
    return transportErrorResult(target.id, error, secrets);
  }
}

/**
 * Registers the 6 read-only Linux host control-plane inspection tools (toolset 'host').
 */
export function registerHostReadTools(server: McpServer, executor: HestiaExecutor): void {
  const systemdInputSchema = z
    .object({
      view: z
        .enum(['summary', 'unit_status', 'timers', 'failed', 'security'])
        .default('summary')
        .describe('Systemd inspection view (default "summary").'),
      unit: z
        .enum(HOST_SYSTEMD_UNITS)
        .optional()
        .describe('Allowlisted systemd unit name (required when view="unit_status" or view="security").'),
      targetId: targetIdField,
    })
    .superRefine((data, ctx) => {
      if ((data.view === 'unit_status' || data.view === 'security') && !data.unit) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['unit'],
          message: `unit is required when view is "${data.view}".`,
        });
      }
    });

  server.registerTool(
    'hestia_host_systemd_inspect',
    {
      title: 'Inspect Host Systemd Units & Timers',
      description:
        'Read-only inspection of core HestiaCP systemd unit states, single-unit properties (without environment variables), systemd timers, failed units, or systemd-analyze security sandboxing scores over SSH.',
      inputSchema: systemdInputSchema,
      annotations: HOST_READ_ANNOTATIONS,
    },
    async (rawInput, ctx) => {
      const parsedInput = systemdInputSchema.safeParse(rawInput);
      if (!parsedInput.success) {
        return invalidArgsResult(parsedInput.error.issues[0]?.message ?? 'Invalid arguments.');
      }
      const { view, unit, targetId } = parsedInput.data;

      return runHostReadTool({
        executor,
        ctx,
        toolName: 'hestia_host_systemd_inspect',
        targetId,
        buildRequest: (target) => ({
          kind: 'systemd_inspect',
          targetId: target.id,
          view,
          ...(unit !== undefined ? { unit } : {}),
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: target.policy.maxOutputBytes,
        }),
        formatSuccess: ({ target, stdout, truncated, detectedVersion, versionDriftWarning, secrets }) => {
          let structuredData: Record<string, unknown> = {};
          if (view === 'summary') {
            const sections = parseMarkerSections(stdout, /^---([A-Z_]+)---$/);
            const units = parseSystemdSummaryUnits(redactLines(sections['UNITS'] ?? [], secrets));
            const failedUnits = parseFailedUnits(redactLines(sections['FAILED'] ?? [], secrets));
            const needDaemonReloadUnits = units
              .filter((u) => u['NeedDaemonReload'] === 'yes' || u['needDaemonReload'] === true)
              .map((u) => (typeof u['Id'] === 'string' ? u['Id'] : ''))
              .filter((id) => id.length > 0);
            const hasTimersSummary = Object.prototype.hasOwnProperty.call(
              sections,
              'TIMERS_SUMMARY',
            );
            const timers = hasTimersSummary
              ? redactLines(sections['TIMERS_SUMMARY'] ?? [], secrets).filter(
                  (l) => l.trim().length > 0,
                )
              : undefined;
            structuredData = {
              units,
              failedUnits,
              failedCount: failedUnits.length,
              ...(needDaemonReloadUnits.length > 0 ? { needDaemonReloadUnits } : {}),
              ...(timers !== undefined ? { timers } : {}),
            };
          } else if (view === 'unit_status') {
            const sections = parseMarkerSections(stdout, /^---([A-Z_]+)---$/);
            const properties = parseSystemdShowBlock(redactLines(sections['SHOW'] ?? [], secrets));
            const statusLines = redactLines(sections['STATUS'] ?? [], secrets).filter(
              (l) => l.trim().length > 0,
            );
            structuredData = { unit, properties, statusLines };
          } else if (view === 'failed') {
            const failedUnits = parseFailedUnits(
              redactLines(stdout.split(/\r?\n/), secrets),
            );
            structuredData = { failedUnits, failedCount: failedUnits.length };
          } else if (view === 'security') {
            structuredData = {
              ...parseSystemdSecurityOutput(unit!, stdout, secrets),
            };
          } else {
            const timerLines = redactLines(stdout.split(/\r?\n/), secrets).filter(
              (l) => l.trim().length > 0,
            );
            structuredData = { timers: timerLines };
          }

          const lines: string[] = [];
          if (versionDriftWarning) {
            lines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
          }
          lines.push(
            `Systemd inspect (${target.id}, view=${view}${unit ? `, unit=${unit}` : ''})`,
            wrapUntrustedOutput('systemctl', stdout || '(no output)'),
          );
          return {
            text: lines.join('\n\n'),
            structuredContent: {
              ok: true,
              targetId: target.id,
              transport: 'ssh',
              view,
              truncated,
              detectedVersion,
              ...(versionDriftWarning ? { versionDriftWarning } : {}),
              ...structuredData,
            },
          };
        },
      });
    },
  );

  const journalInputSchema = z
    .object({
      scope: z
        .enum([...HOST_SYSTEMD_UNITS, 'kernel', 'system_errors'])
        .describe('Journal scope: an allowlisted systemd unit, "kernel", or "system_errors".'),
      since: z
        .enum(['15m', '1h', '6h', '24h', '7d'])
        .default('1h')
        .describe('Relative journal time window (default "1h").'),
      priority: z
        .enum(['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info'])
        .optional()
        .describe('Optional minimum syslog priority (ignored when scope="system_errors", which forces "err").'),
      lines: z
        .number()
        .int()
        .min(1)
        .max(200)
        .default(50)
        .describe('Maximum journal lines to request before filtering (1-200, default 50).'),
      grep: z
        .string()
        .min(2)
        .max(120)
        .optional()
        .describe('Optional case-insensitive fixed-string filter (grep -F -i).'),
      targetId: targetIdField,
    })
    .superRefine((data, ctx) => {
      if (data.grep !== undefined && CONTROL_CHAR_REGEX.test(data.grep)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['grep'],
          message: 'grep must not contain control, newline, or NUL characters.',
        });
      }
    });

  server.registerTool(
    'hestia_host_journal_read',
    {
      title: 'Read Bounded Systemd Journal',
      description:
        'Read bounded, time-windowed journalctl entries for an allowlisted unit, kernel, or system errors over SSH with optional fixed-string grep filtering.',
      inputSchema: journalInputSchema,
      annotations: HOST_READ_ANNOTATIONS,
    },
    async (rawInput, ctx) => {
      const parsedInput = journalInputSchema.safeParse(rawInput);
      if (!parsedInput.success) {
        return invalidArgsResult(parsedInput.error.issues[0]?.message ?? 'Invalid arguments.');
      }
      const { scope, since, priority, lines, grep, targetId } = parsedInput.data;
      const linesBucket = roundToLineBucket(lines);

      return runHostReadTool({
        executor,
        ctx,
        toolName: 'hestia_host_journal_read',
        targetId,
        buildRequest: (target) => ({
          kind: 'journal_read',
          targetId: target.id,
          scope,
          since,
          ...(priority !== undefined ? { priority } : {}),
          lines: linesBucket,
          ...(grep !== undefined ? { grep } : {}),
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: target.policy.maxOutputBytes,
        }),
        formatSuccess: ({ target, stdout, truncated, detectedVersion, versionDriftWarning, secrets }) => {
          const allEntries = redactLines(stdout.split(/\r?\n/), secrets).filter(
            (l) => l.trim().length > 0,
          );
          const entries = allEntries.slice(-lines);
          const effectivePriority = scope === 'system_errors' ? 'err' : (priority ?? null);
          const textLines: string[] = [];
          if (versionDriftWarning) {
            textLines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
          }
          textLines.push(
            `Journal read (${target.id}, scope=${scope}, since=${since}, lines=${entries.length})`,
            wrapUntrustedOutput('journalctl', entries.length > 0 ? entries.join('\n') : '(no matching entries)'),
          );
          return {
            text: textLines.join('\n\n'),
            structuredContent: {
              ok: true,
              targetId: target.id,
              transport: 'ssh',
              scope,
              since,
              priority: effectivePriority,
              linesRequested: lines,
              linesBucket,
              ...(grep !== undefined ? { grep } : {}),
              lineCount: entries.length,
              entries,
              truncated,
              detectedVersion,
              ...(versionDriftWarning ? { versionDriftWarning } : {}),
            },
          };
        },
      });
    },
  );

  const resourcesInputSchema = z
    .object({
      view: z
        .enum(['all', 'processes_cpu', 'processes_mem', 'mounts', 'disk_hotspots'])
        .default('all')
        .describe('Resource view to collect (default "all").'),
      duRoot: z
        .enum(HOST_DU_ROOTS)
        .optional()
        .describe('Allowlisted root directory for disk hotspot analysis (required for view="disk_hotspots", defaults to "/var/log" for view="all").'),
      duDepth: z
        .number()
        .int()
        .min(1)
        .max(3)
        .default(2)
        .describe('Directory depth for du hotspot scan (1-3, default 2).'),
      limit: z
        .number()
        .int()
        .min(5)
        .max(50)
        .default(20)
        .describe('Maximum top processes per sort view (5-50, default 20).'),
      targetId: targetIdField,
    })
    .superRefine((data, ctx) => {
      if (data.view === 'disk_hotspots' && !data.duRoot) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['duRoot'],
          message: 'duRoot is required when view is "disk_hotspots".',
        });
      }
    });

  server.registerTool(
    'hestia_host_resources_inspect',
    {
      title: 'Inspect Host Processes, Mounts & Disk Hotspots',
      description:
        'Inspect top CPU/memory processes (command name only, never cmdline args or env), df mounts, and bounded du disk hotspots over SSH.',
      inputSchema: resourcesInputSchema,
      annotations: HOST_READ_ANNOTATIONS,
    },
    async (rawInput, ctx) => {
      const parsedInput = resourcesInputSchema.safeParse(rawInput);
      if (!parsedInput.success) {
        return invalidArgsResult(parsedInput.error.issues[0]?.message ?? 'Invalid arguments.');
      }
      const { view, duRoot, duDepth, limit, targetId } = parsedInput.data;

      return runHostReadTool({
        executor,
        ctx,
        toolName: 'hestia_host_resources_inspect',
        targetId,
        buildRequest: (target) => ({
          kind: 'resources_inspect',
          targetId: target.id,
          view,
          ...(duRoot !== undefined ? { duRoot } : {}),
          duDepth,
          limit,
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: target.policy.maxOutputBytes,
        }),
        formatSuccess: ({ target, stdout, truncated, detectedVersion, versionDriftWarning, secrets }) => {
          const sections = parseMarkerSections(stdout, /^---([A-Z_]+)---$/);
          const processesCpu = sections['PROCESSES_CPU']
            ? parseProcessTable(redactLines(sections['PROCESSES_CPU'], secrets))
            : undefined;
          const processesMem = sections['PROCESSES_MEM']
            ? parseProcessTable(redactLines(sections['PROCESSES_MEM'], secrets))
            : undefined;
          const mounts = sections['MOUNTS']
            ? parseMounts(redactLines(sections['MOUNTS'], secrets))
            : undefined;
          const diskHotspots = sections['DISK_HOTSPOTS']
            ? parseDiskHotspots(redactLines(sections['DISK_HOTSPOTS'], secrets))
            : undefined;

          const lines: string[] = [];
          if (versionDriftWarning) {
            lines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
          }
          lines.push(
            `Host resources inspect (${target.id}, view=${view})`,
            wrapUntrustedOutput('resources', stdout || '(no output)'),
          );
          return {
            text: lines.join('\n\n'),
            structuredContent: {
              ok: true,
              targetId: target.id,
              transport: 'ssh',
              view,
              ...(processesCpu !== undefined ? { processesCpu } : {}),
              ...(processesMem !== undefined ? { processesMem } : {}),
              ...(mounts !== undefined ? { mounts } : {}),
              ...(diskHotspots !== undefined
                ? { duRoot: duRoot ?? '/var/log', duDepth, diskHotspots }
                : {}),
              truncated,
              detectedVersion,
              ...(versionDriftWarning ? { versionDriftWarning } : {}),
            },
          };
        },
      });
    },
  );

  const networkInputSchema = z.object({
    view: z
      .enum(['all', 'interfaces', 'routes', 'sockets', 'resolv'])
      .default('all')
      .describe('Network inspection view (default "all").'),
    targetId: targetIdField,
  });

  server.registerTool(
    'hestia_host_network_inspect',
    {
      title: 'Inspect Host Network Interfaces, Routes & Listening Sockets',
      description:
        'Inspect network interfaces (ip -br addr), routing table (ip route), listening sockets (ss -tuln without process info), and DNS resolver config over SSH.',
      inputSchema: networkInputSchema,
      annotations: HOST_READ_ANNOTATIONS,
    },
    async (rawInput, ctx) => {
      const parsedInput = networkInputSchema.safeParse(rawInput);
      if (!parsedInput.success) {
        return invalidArgsResult(parsedInput.error.issues[0]?.message ?? 'Invalid arguments.');
      }
      const { view, targetId } = parsedInput.data;

      return runHostReadTool({
        executor,
        ctx,
        toolName: 'hestia_host_network_inspect',
        targetId,
        buildRequest: (target) => ({
          kind: 'network_inspect',
          targetId: target.id,
          view,
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: target.policy.maxOutputBytes,
        }),
        formatSuccess: ({ target, stdout, truncated, detectedVersion, versionDriftWarning, secrets }) => {
          const sections = parseMarkerSections(stdout, /^---([A-Z_]+)---$/);
          const interfaces = sections['INTERFACES']
            ? redactLines(sections['INTERFACES'], secrets).filter((l) => l.trim().length > 0)
            : undefined;
          const routes = sections['ROUTES']
            ? redactLines(sections['ROUTES'], secrets).filter((l) => l.trim().length > 0)
            : undefined;
          const sockets = sections['SOCKETS']
            ? parseListeningSockets(redactLines(sections['SOCKETS'], secrets))
            : undefined;
          const resolv = sections['RESOLV']
            ? redactLines(sections['RESOLV'], secrets).filter((l) => l.trim().length > 0)
            : undefined;

          const lines: string[] = [];
          if (versionDriftWarning) {
            lines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
          }
          lines.push(
            `Host network inspect (${target.id}, view=${view})`,
            wrapUntrustedOutput('network', stdout || '(no output)'),
          );
          return {
            text: lines.join('\n\n'),
            structuredContent: {
              ok: true,
              targetId: target.id,
              transport: 'ssh',
              view,
              ...(interfaces !== undefined ? { interfaces } : {}),
              ...(routes !== undefined ? { routes } : {}),
              ...(sockets !== undefined ? { sockets } : {}),
              ...(resolv !== undefined ? { resolv } : {}),
              truncated,
              detectedVersion,
              ...(versionDriftWarning ? { versionDriftWarning } : {}),
            },
          };
        },
      });
    },
  );

  const scheduleAptInputSchema = z.object({
    view: z
      .enum(['all', 'cron_metadata', 'apt_status', 'reboot_state'])
      .default('all')
      .describe('Schedule/APT inspection view (default "all").'),
    targetId: targetIdField,
  });

  server.registerTool(
    'hestia_host_schedule_and_apt_inspect',
    {
      title: 'Inspect Cron Metadata, APT Status & Reboot State',
      description:
        'Inspect cron directory file stat metadata (never script contents), simulated APT pending/security upgrades and holds, and kernel reboot-required state over SSH.',
      inputSchema: scheduleAptInputSchema,
      annotations: HOST_READ_ANNOTATIONS,
    },
    async (rawInput, ctx) => {
      const parsedInput = scheduleAptInputSchema.safeParse(rawInput);
      if (!parsedInput.success) {
        return invalidArgsResult(parsedInput.error.issues[0]?.message ?? 'Invalid arguments.');
      }
      const { view, targetId } = parsedInput.data;

      return runHostReadTool({
        executor,
        ctx,
        toolName: 'hestia_host_schedule_and_apt_inspect',
        targetId,
        buildRequest: (target) => ({
          kind: 'schedule_and_apt_inspect',
          targetId: target.id,
          view,
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: target.policy.maxOutputBytes,
        }),
        formatSuccess: ({ target, stdout, truncated, detectedVersion, versionDriftWarning, secrets }) => {
          const sections = parseMarkerSections(stdout, /^---([A-Z_]+)---$/);
          const cronMetadata = sections['CRON_METADATA']
            ? parseCronMetadata(redactLines(sections['CRON_METADATA'], secrets))
            : undefined;

          let aptStatus: Record<string, unknown> | undefined;
          if (
            sections['APT_UPGRADES'] ||
            sections['APT_HOLDS'] ||
            sections['APT_LAST_HISTORY']
          ) {
            const upgrades = redactLines(sections['APT_UPGRADES'] ?? [], secrets).filter(
              (l) => l.trim().length > 0,
            );
            const securityUpgrades = upgrades.filter((l) => /security/i.test(l));
            const heldPackages = redactLines(sections['APT_HOLDS'] ?? [], secrets)
              .map((l) => l.trim())
              .filter((l) => l.length > 0);
            const lastHistoryDates = redactLines(sections['APT_LAST_HISTORY'] ?? [], secrets)
              .map((l) => l.trim())
              .filter((l) => l.length > 0);
            aptStatus = {
              pendingCount: upgrades.length,
              securityCount: securityUpgrades.length,
              pendingUpgrades: upgrades,
              heldPackages,
              lastHistoryDates,
            };
          }

          let rebootState: Record<string, unknown> | undefined;
          if (sections['REBOOT_STATE']) {
            const rebootLines = redactLines(sections['REBOOT_STATE'], secrets)
              .map((l) => l.trim())
              .filter((l) => l.length > 0);
            const rebootRequired = rebootLines.some((l) => l === 'REBOOT_REQUIRED=yes');
            const packages = rebootLines.filter((l) => !l.startsWith('REBOOT_REQUIRED='));
            rebootState = { rebootRequired, packages };
          }

          const lines: string[] = [];
          if (versionDriftWarning) {
            lines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
          }
          lines.push(
            `Schedule and APT inspect (${target.id}, view=${view})`,
            wrapUntrustedOutput('schedule-apt', stdout || '(no output)'),
          );
          return {
            text: lines.join('\n\n'),
            structuredContent: {
              ok: true,
              targetId: target.id,
              transport: 'ssh',
              view,
              ...(cronMetadata !== undefined ? { cronMetadata } : {}),
              ...(aptStatus !== undefined ? { aptStatus } : {}),
              ...(rebootState !== undefined ? { rebootState } : {}),
              truncated,
              detectedVersion,
              ...(versionDriftWarning ? { versionDriftWarning } : {}),
            },
          };
        },
      });
    },
  );

  const tlsAuditInputSchema = z
    .object({
      domain: ARG_VALIDATORS.domain
        .optional()
        .describe('Optional non-wildcard web domain to audit on :443 via verified host IP.'),
      ports: z
        .array(z.enum(HOST_TLS_PORTS))
        .max(4)
        .optional()
        .describe('Optional local service ports to audit (defaults to 8083, 465, 587, 993).'),
      targetId: targetIdField,
    })
    .superRefine((data, ctx) => {
      if (data.domain !== undefined && data.domain.startsWith('*.')) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['domain'],
          message: 'Wildcard domains are not allowed for TLS audit.',
        });
      }
      if (data.ports && data.ports.length === 0 && !data.domain) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['ports'],
          message: 'At least one port or domain must be specified.',
        });
      }
    });

  server.registerTool(
    'hestia_host_tls_audit',
    {
      title: 'Audit Local Service & Vhost TLS Certificates',
      description:
        'Audit X.509 certificates on local HestiaCP service ports (8083, 465, 587 STARTTLS, 993) and an optional vhost domain (:443 resolved strictly via v-list-sys-ips + v-list-web-domains with 127.0.0.1 fallback) over SSH without accessing private keys.',
      inputSchema: tlsAuditInputSchema,
      annotations: HOST_READ_ANNOTATIONS,
    },
    async (rawInput, ctx) => {
      const parsedInput = tlsAuditInputSchema.safeParse(rawInput);
      if (!parsedInput.success) {
        return invalidArgsResult(parsedInput.error.issues[0]?.message ?? 'Invalid arguments.');
      }
      const { domain, ports, targetId } = parsedInput.data;
      const effectivePorts = ports ?? [...HOST_TLS_PORTS];
      const effectiveSignal =
        ctx?.mcpReq?.signal ??
        (ctx as { signal?: AbortSignal } | undefined)?.signal ??
        getCurrentAbortSignal();

      const resolved = await executor.resolveTargetTransport(
        targetId,
        'hestia_host_tls_audit',
        effectiveSignal,
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.executeHostRead) {
        return sshRequiredResult(
          target.id,
          'Host TLS certificate audit requires an SSH target transport.',
        );
      }

      let domainResolution:
        | { readonly resolvedIp: string; readonly fallbackUsed: boolean }
        | undefined;

      try {
        if (domain !== undefined) {
          const scopeDenied = await runWithAbortSignal(effectiveSignal, () =>
            enforceDomainLogScope({
              target,
              transport,
              domain,
              logContextLabel: 'hestia_host_tls_audit',
            }),
          );
          if (scopeDenied) {
            return scopeDenied;
          }
        }
        await reportToolProgress(
          ctx,
          0,
          1,
          `Auditing TLS certificates on target ${target.id}`,
          secrets,
        );
        if (domain !== undefined) {
          domainResolution = await runWithAbortSignal(effectiveSignal, () =>
            resolveDomainHostIp(transport, target, domain, secrets),
          );
        }

        const res = await runWithAbortSignal(effectiveSignal, () =>
          transport.executeHostRead!({
            kind: 'tls_audit',
            targetId: target.id,
            ports: effectivePorts,
            ...(domain !== undefined ? { domain } : {}),
            ...(domainResolution !== undefined ? { domainResolveIp: domainResolution.resolvedIp } : {}),
            timeoutMs: target.policy.timeoutMs,
            maxOutputBytes: target.policy.maxOutputBytes,
          }),
        );
        await reportToolProgress(
          ctx,
          1,
          1,
          `Completed TLS audit on target ${target.id} (exit=${res.exitCode})`,
          secrets,
        );

        const redactedStdout = redactText(res.stdout, secrets);
        const sections = parseMarkerSections(redactedStdout, /^---([A-Z0-9_:]+)---$/);
        const nowMs = Date.now();
        const certificates = effectivePorts.map((port) =>
          parseTlsCertBlock(
            `127.0.0.1:${port}`,
            port,
            redactLines(sections[`PORT:${port}`] ?? [], secrets),
            nowMs,
          ),
        );
        if (domain !== undefined && domainResolution !== undefined) {
          certificates.push(
            parseTlsCertBlock(
              `${domain} (${domainResolution.resolvedIp}:443)`,
              '443',
              redactLines(sections['DOMAIN_443'] ?? [], secrets),
              nowMs,
            ),
          );
        }

        const lines: string[] = [];
        if (versionDriftWarning) {
          lines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        lines.push(`Host TLS audit (${target.id}): checked ${certificates.length} endpoint(s)`);
        for (const cert of certificates) {
          lines.push(
            `- ${cert.target}: ${cert.available ? `${cert.status} (daysRemaining=${String(cert.daysRemaining)}, notAfter=${cert.notAfter ?? 'unknown'})` : 'unavailable'}`,
          );
        }
        lines.push(wrapUntrustedOutput('openssl-x509', redactedStdout || '(no output)'));

        return {
          content: [{ type: 'text', text: lines.join('\n\n') }],
          structuredContent: {
            ok: true,
            targetId: target.id,
            transport: 'ssh',
            ...(domain !== undefined && domainResolution !== undefined
              ? {
                  domain,
                  resolvedIp: domainResolution.resolvedIp,
                  fallbackUsed: domainResolution.fallbackUsed,
                }
              : {}),
            certificates,
            truncated: res.truncated,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );
}

export interface HostMutationGateOptions {
  readonly server: McpServer;
  readonly registry: TargetRegistry;
  readonly executor: HestiaExecutor;
  readonly confirmationManager: ConfirmationManager;
  readonly ctx: ServerContext | undefined;
  readonly toolName: string;
  readonly commandLabel: string;
  readonly risk?: 'write' | 'system';
  readonly targetId?: string;
  readonly dryRun?: boolean;
  readonly confirm?: boolean;
  readonly confirmationToken?: string;
  readonly canonicalArgs: readonly string[];
  readonly scope?: {
    readonly user?: string;
    readonly domain?: string;
    readonly aliases?: readonly string[];
    readonly globalAllUsers?: boolean;
    readonly wholeAccount?: boolean;
  };
  readonly buildRequest: (target: TargetConfig) => HostMutationRequest;
  readonly checkTargetUnsupported?: (
    target: TargetConfig,
  ) => { readonly reasonCode: string; readonly reason: string } | undefined;
  readonly preflightUnit?: HostMutableService;
  readonly classifyFailure?: (params: {
    readonly stdout: string;
    readonly stderr: string;
    readonly exitCode: number;
  }) => { readonly reasonCode: string; readonly reason: string } | undefined;
  readonly extractStructuredFields?: (params: {
    readonly stdout: string;
    readonly stderr: string;
    readonly exitCode: number;
    readonly ok: boolean;
  }) => Record<string, unknown> | undefined;
  readonly onAfterExecute?: (target: TargetConfig) => void;
}

export async function executeHostMutationWithGates(
  opts: HostMutationGateOptions,
): Promise<CallToolResult | InputRequiredResult> {
  const effectiveRisk: 'write' | 'system' = opts.risk ?? 'system';
  const startedAt = Date.now();
  const argsHash = computeArgsHash(opts.canonicalArgs);
  const mcpContext = buildExecutorMcpContext(opts.server, opts.ctx);
  const effectiveSignal = mcpContext.signal ?? getCurrentAbortSignal();
  const resolved = await opts.executor.resolveTargetTransport(
    opts.targetId,
    opts.toolName,
    effectiveSignal,
  );

  if (!resolved.ok) {
    const requestedTarget = opts.targetId?.trim() || opts.registry.getDefaultTargetId();
    const errorReasonCode =
      (resolved.errorResult.structuredContent as { reasonCode?: string } | undefined)
        ?.reasonCode ?? 'TARGET_NOT_CONFIGURED';
    if (errorReasonCode === 'TASK_CANCELLED') {
      const reason = `Host mutation "${opts.toolName}" was aborted before remote execution.`;
      opts.executor.recordAuditEvent({
        targetId: requestedTarget,
        tool: opts.toolName,
        command: opts.commandLabel,
        risk: effectiveRisk,
        decision: 'error',
        reasonCode: 'ABORTED',
        argsHash,
        redactedArgs: opts.canonicalArgs.map((a) => redactText(a)),
        ok: false,
        durationMs: Date.now() - startedAt,
      });
      return {
        content: [{ type: 'text', text: reason }],
        structuredContent: {
          ok: false,
          targetId: requestedTarget,
          command: opts.commandLabel,
          reasonCode: 'ABORTED',
          reason,
        },
        isError: true,
      };
    }
    opts.executor.recordAuditEvent({
      targetId: requestedTarget,
      tool: opts.toolName,
      command: opts.commandLabel,
      risk: effectiveRisk,
      decision: 'deny',
      reasonCode: errorReasonCode,
      argsHash,
      redactedArgs: opts.canonicalArgs.map((a) => redactText(a)),
      ok: false,
      durationMs: Date.now() - startedAt,
    });
    return resolved.errorResult;
  }

  const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
  const redactedArgs = opts.canonicalArgs.map((a) => redactText(a, secrets));

  const policyAllowed = effectiveRisk === 'write' ? target.policy.allowWrite : target.policy.allowSystem;
  if (!policyAllowed) {
    const requiredEnv = effectiveRisk === 'write' ? 'HESTIACP_ALLOW_WRITE=true' : 'HESTIACP_ALLOW_SYSTEM=true';
    const reason = `Host ${effectiveRisk} control tool "${opts.toolName}" has risk "${effectiveRisk}", which is denied by target "${target.id}" policy. Set ${requiredEnv} to opt in.`;
    opts.executor.recordAuditEvent({
      targetId: target.id,
      tool: opts.toolName,
      command: opts.commandLabel,
      risk: effectiveRisk,
      decision: 'deny',
      reasonCode: 'RISK_NOT_ALLOWED',
      argsHash,
      redactedArgs,
      ok: false,
      durationMs: Date.now() - startedAt,
    });
    return {
      content: [{ type: 'text', text: reason }],
      structuredContent: {
        ok: false,
        targetId: target.id,
        command: opts.commandLabel,
        reasonCode: 'RISK_NOT_ALLOWED',
        reason,
        detectedVersion,
        ...(versionDriftWarning ? { versionDriftWarning } : {}),
      },
      isError: true,
    };
  }

  if (opts.scope) {
    const scopeDomains = [
      ...(opts.scope.domain !== undefined ? [opts.scope.domain] : []),
      ...(opts.scope.aliases ?? []),
    ];
    const scopeDenied = evaluateSubjectScope({
      target,
      commandName: opts.toolName,
      risk: effectiveRisk,
      ...(opts.scope.user !== undefined ? { users: [opts.scope.user] } : {}),
      ...(scopeDomains.length > 0 ? { domains: scopeDomains } : {}),
      ...(opts.scope.globalAllUsers !== undefined
        ? { globalAllUsers: opts.scope.globalAllUsers }
        : {}),
      ...(opts.scope.wholeAccount !== undefined
        ? { wholeAccount: opts.scope.wholeAccount }
        : {}),
    });
    if (scopeDenied) {
      opts.executor.recordAuditEvent({
        targetId: target.id,
        tool: opts.toolName,
        command: opts.commandLabel,
        risk: effectiveRisk,
        decision: 'deny',
        reasonCode: 'SCOPE_DENIED',
        argsHash,
        redactedArgs,
        ok: false,
        durationMs: Date.now() - startedAt,
      });
      return {
        content: [{ type: 'text', text: scopeDenied.reason }],
        structuredContent: {
          ok: false,
          targetId: target.id,
          command: opts.commandLabel,
          reasonCode: 'SCOPE_DENIED',
          reason: scopeDenied.reason,
          detectedVersion,
          ...(versionDriftWarning ? { versionDriftWarning } : {}),
        },
        isError: true,
      };
    }
  }

  if (
    !target.policy.allowUnverifiedVersion &&
    (!detectedVersion || detectedVersion !== target.expectedVersion)
  ) {
    const reason = detectedVersion
      ? `Host ${effectiveRisk} tool "${opts.toolName}" blocked because detected HestiaCP version (${detectedVersion}) differs from expected version (${target.expectedVersion}).`
      : `Host ${effectiveRisk} tool "${opts.toolName}" blocked because HestiaCP version could not be verified (expected ${target.expectedVersion}).`;
    opts.executor.recordAuditEvent({
      targetId: target.id,
      tool: opts.toolName,
      command: opts.commandLabel,
      risk: effectiveRisk,
      decision: 'deny',
      reasonCode: 'UNVERIFIED_VERSION',
      argsHash,
      redactedArgs,
      ok: false,
      durationMs: Date.now() - startedAt,
    });
    return {
      content: [{ type: 'text', text: reason }],
      structuredContent: {
        ok: false,
        targetId: target.id,
        command: opts.commandLabel,
        reasonCode: 'UNVERIFIED_VERSION',
        reason,
        detectedVersion,
        ...(versionDriftWarning ? { versionDriftWarning } : {}),
      },
      isError: true,
    };
  }

  const needsPreflight = opts.preflightUnit !== undefined;
  if (
    target.transport !== 'ssh' ||
    transport.kind !== 'ssh' ||
    !transport.executeHostMutation ||
    (needsPreflight && !transport.executeHostRead)
  ) {
    const reason = `Host control-plane tool "${opts.toolName}" requires an SSH target transport.`;
    opts.executor.recordAuditEvent({
      targetId: target.id,
      tool: opts.toolName,
      command: opts.commandLabel,
      risk: effectiveRisk,
      decision: 'deny',
      reasonCode: 'SSH_TRANSPORT_REQUIRED',
      argsHash,
      redactedArgs,
      ok: false,
      durationMs: Date.now() - startedAt,
    });
    return {
      content: [{ type: 'text', text: reason }],
      structuredContent: {
        ok: false,
        targetId: target.id,
        command: opts.commandLabel,
        reasonCode: 'SSH_TRANSPORT_REQUIRED',
        reason,
        detectedVersion,
        ...(versionDriftWarning ? { versionDriftWarning } : {}),
      },
      isError: true,
    };
  }

  const targetUnsupported = opts.checkTargetUnsupported?.(target);
  if (targetUnsupported) {
    opts.executor.recordAuditEvent({
      targetId: target.id,
      tool: opts.toolName,
      command: opts.commandLabel,
      risk: effectiveRisk,
      decision: 'deny',
      reasonCode: targetUnsupported.reasonCode,
      argsHash,
      redactedArgs,
      ok: false,
      durationMs: Date.now() - startedAt,
    });
    return {
      content: [{ type: 'text', text: targetUnsupported.reason }],
      structuredContent: {
        ok: false,
        targetId: target.id,
        command: opts.commandLabel,
        reasonCode: targetUnsupported.reasonCode,
        reason: targetUnsupported.reason,
        detectedVersion,
        ...(versionDriftWarning ? { versionDriftWarning } : {}),
      },
      isError: true,
    };
  }

  let mutationRequest: HostMutationRequest;
  let preview: string;
  try {
    mutationRequest = opts.buildRequest(target);
    preview = buildHostMutationCommand(mutationRequest, target.sshExecMode).preview;
  } catch (err) {
    const reason = redactError(err, secrets);
    opts.executor.recordAuditEvent({
      targetId: target.id,
      tool: opts.toolName,
      command: opts.commandLabel,
      risk: effectiveRisk,
      decision: 'deny',
      reasonCode: 'INVALID_ARGUMENTS',
      argsHash,
      redactedArgs,
      ok: false,
      durationMs: Date.now() - startedAt,
    });
    return invalidArgsResult(reason);
  }

  const redactedPreview = redactText(preview, secrets);
  const canElicit = !mcpContext.isTask && mcpContext.clientSupportsElicitation;
  const binding: OperationBinding | undefined =
    effectiveRisk === 'system'
      ? {
          targetId: target.id,
          commandName: opts.toolName,
          risk: 'system',
          args: opts.canonicalArgs,
        }
      : undefined;

  if (opts.dryRun) {
    const issued =
      binding &&
      !canElicit &&
      target.policy.allowNonInteractiveConfirm
        ? opts.confirmationManager.issueToken(binding)
        : undefined;
    const textLines = [
      ...(versionDriftWarning ? [`[VERSION DRIFT WARNING] ${versionDriftWarning}`] : []),
      `Dry-run preview: ${redactedPreview}`,
      ...(issued
        ? [
            `Confirmation token issued (single-use, expires ${new Date(issued.expiresAt).toISOString()}).`,
          ]
        : []),
    ];
    opts.executor.recordAuditEvent({
      targetId: target.id,
      tool: opts.toolName,
      command: opts.commandLabel,
      risk: effectiveRisk,
      decision: 'dry_run',
      argsHash,
      redactedArgs,
      ok: true,
      durationMs: Date.now() - startedAt,
    });
    return {
      content: [{ type: 'text', text: textLines.join('\n\n') }],
      structuredContent: {
        ok: true,
        dryRun: true,
        targetId: target.id,
        command: opts.commandLabel,
        risk: effectiveRisk,
        redactedArgs,
        posixCommandPreview: redactedPreview,
        timeoutMs: target.policy.timeoutMs,
        detectedVersion,
        ...(versionDriftWarning ? { versionDriftWarning } : {}),
        ...(issued
          ? { confirmationToken: issued.token, confirmationExpiresAt: issued.expiresAt }
          : {}),
      },
    };
  }

  const recordGateAudit = (decision: AuditDecision, reasonCode: string): void => {
    opts.executor.recordAuditEvent({
      targetId: target.id,
      tool: opts.toolName,
      command: opts.commandLabel,
      risk: effectiveRisk,
      decision,
      reasonCode,
      argsHash,
      redactedArgs,
      ok: false,
      durationMs: Date.now() - startedAt,
    });
  };

  if (binding) {
    if (canElicit) {
      const respView = inputResponse(mcpContext.inputResponses, 'confirm');
      if (respView.kind === 'missing') {
        const requestState = opts.confirmationManager.sealElicitationState(binding);
        recordGateAudit('elicitation_required', 'ELICITATION_REQUIRED');
        return inputRequired({
          inputRequests: {
            confirm: inputRequired.elicit({
              message: `Approve SYSTEM host operation "${opts.toolName}" on target "${target.id}"?\nCommand: ${redactedPreview}`,
              requestedSchema: ElicitationConfirmSchema,
            }),
          },
          requestState,
        });
      }

      const stateCheck = opts.confirmationManager.verifyAndConsumeElicitationState(
        mcpContext.requestState,
        binding,
      );
      if (!stateCheck.ok) {
        recordGateAudit('deny', 'INVALID_CONFIRMATION_TOKEN');
        return {
          content: [{ type: 'text', text: stateCheck.reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            command: opts.commandLabel,
            reasonCode: 'INVALID_CONFIRMATION_TOKEN',
            reason: stateCheck.reason,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          isError: true,
        };
      }

      const parsedConfirm = acceptedContent(
        mcpContext.inputResponses,
        'confirm',
        ElicitationConfirmSchema,
      );
      if (
        respView.kind !== 'elicit' ||
        respView.action !== 'accept' ||
        parsedConfirm?.confirm !== true
      ) {
        const reason = `Execution of "${opts.toolName}" was declined during human confirmation.`;
        recordGateAudit('declined', 'ELICITATION_DECLINED');
        return {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            command: opts.commandLabel,
            reasonCode: 'ELICITATION_DECLINED',
            reason,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          isError: true,
        };
      }
    } else {
      if (!target.policy.allowNonInteractiveConfirm) {
        const reason = `Host operation "${opts.toolName}" (system) requires an MCP client supporting human-in-the-loop elicitation. Set HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM=true only for explicitly supervised automation.`;
        recordGateAudit('elicitation_required', 'ELICITATION_REQUIRED');
        return {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            command: opts.commandLabel,
            reasonCode: 'ELICITATION_REQUIRED',
            reason,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          isError: true,
        };
      }

      const tokenProvided =
        typeof opts.confirmationToken === 'string' && opts.confirmationToken.trim().length > 0;
      if (opts.confirm !== true || !tokenProvided) {
        const issued = opts.confirmationManager.issueToken(binding);
        const reason = `Confirmation required before executing system host tool "${opts.toolName}". Re-submit with confirm=true and the issued single-use confirmationToken.`;
        recordGateAudit('confirm_required', 'CONFIRMATION_REQUIRED');
        return {
          content: [
            {
              type: 'text',
              text: `${reason}\n\nPreview: ${redactedPreview}\nconfirmationToken: ${issued.token}`,
            },
          ],
          structuredContent: {
            ok: false,
            targetId: target.id,
            command: opts.commandLabel,
            risk: 'system',
            reasonCode: 'CONFIRMATION_REQUIRED',
            reason,
            preview: redactedPreview,
            redactedArgs,
            confirmationToken: issued.token,
            expiresAt: issued.expiresAt,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          isError: true,
        };
      }

      const tokenCheck = opts.confirmationManager.consumeToken(opts.confirmationToken!, binding);
      if (!tokenCheck.ok) {
        recordGateAudit('deny', 'INVALID_CONFIRMATION_TOKEN');
        return {
          content: [{ type: 'text', text: tokenCheck.reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            command: opts.commandLabel,
            reasonCode: 'INVALID_CONFIRMATION_TOKEN',
            reason: tokenCheck.reason,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          isError: true,
        };
      }
    }
  }

  let mutationDispatched = false;

  const buildAbortedResult = (): CallToolResult => {
    const reason = `Host mutation "${opts.toolName}" was aborted before remote execution.`;
    opts.executor.recordAuditEvent({
      targetId: target.id,
      tool: opts.toolName,
      command: opts.commandLabel,
      risk: effectiveRisk,
      decision: 'error',
      reasonCode: 'ABORTED',
      argsHash,
      redactedArgs,
      ok: false,
      durationMs: Date.now() - startedAt,
    });
    return {
      content: [{ type: 'text', text: reason }],
      structuredContent: {
        ok: false,
        targetId: target.id,
        command: opts.commandLabel,
        reasonCode: 'ABORTED',
        reason,
        detectedVersion,
        ...(versionDriftWarning ? { versionDriftWarning } : {}),
      },
      isError: true,
    };
  };

  try {
    if (effectiveSignal?.aborted) {
      return buildAbortedResult();
    }

    await reportToolProgress(
      opts.ctx,
      0,
      1,
      `Running ${opts.toolName} on target ${target.id}`,
      secrets,
    );

    if (opts.preflightUnit !== undefined) {
      const preflightRes = await runWithAbortSignal(effectiveSignal, () =>
        transport.executeHostRead!({
          kind: 'service_config_test',
          targetId: target.id,
          unit: opts.preflightUnit!,
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: target.policy.maxOutputBytes,
        }),
      );

      if (!preflightRes.ok) {
        await reportToolProgress(
          opts.ctx,
          1,
          1,
          `Pre-flight syntax check failed for ${opts.preflightUnit} on target ${target.id}`,
          secrets,
        );
        const preflightOut = [
          redactText(preflightRes.stdout, secrets).trim(),
          redactText(preflightRes.stderr, secrets).trim(),
        ]
          .filter((part) => part.length > 0)
          .join('\n');
        const reason = `Pre-flight configuration syntax check failed for "${opts.preflightUnit}" (exit ${preflightRes.exitCode}); aborted systemctl action without modifying service state.`;
        opts.executor.recordAuditEvent({
          targetId: target.id,
          tool: opts.toolName,
          command: opts.commandLabel,
          risk: 'system',
          decision: 'error',
          reasonCode: 'PREFLIGHT_SYNTAX_FAILED',
          argsHash,
          redactedArgs,
          exitCode: preflightRes.exitCode,
          ok: false,
          durationMs: Date.now() - startedAt,
          truncated: preflightRes.truncated,
        });
        return {
          content: [
            {
              type: 'text',
              text: [
                ...(versionDriftWarning ? [`[VERSION DRIFT WARNING] ${versionDriftWarning}`] : []),
                reason,
                wrapUntrustedOutput('preflight', preflightOut || '(no output)'),
              ].join('\n\n'),
            },
          ],
          structuredContent: {
            ok: false,
            targetId: target.id,
            command: opts.commandLabel,
            reasonCode: 'PREFLIGHT_SYNTAX_FAILED',
            reason,
            preflightFailed: true,
            exitCode: preflightRes.exitCode,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          isError: true,
        };
      }
    }

    if (effectiveSignal?.aborted) {
      return buildAbortedResult();
    }

    mutationDispatched = true;
    const result = await transport.executeHostMutation({
      ...mutationRequest,
      ...(effectiveSignal ? { signal: effectiveSignal } : {}),
    });
    opts.onAfterExecute?.(target);
    await reportToolProgress(
      opts.ctx,
      1,
      1,
      `Completed ${opts.toolName} on target ${target.id} (exit=${result.exitCode})`,
      secrets,
    );

    const formatted = opts.executor.formatExternalResult({
      result,
      secrets,
      maxOutputBytes: target.policy.maxOutputBytes,
      detectedVersion,
      versionDriftWarning,
      supportsJson: false,
    });

    const redactedStdout = redactText(result.stdout, secrets);
    const redactedStderr = redactText(result.stderr, secrets);
    const classified = !result.ok
      ? opts.classifyFailure?.({
          stdout: redactedStdout,
          stderr: redactedStderr,
          exitCode: result.exitCode,
        })
      : undefined;
    const extraStructured = opts.extractStructuredFields?.({
      stdout: redactedStdout,
      stderr: redactedStderr,
      exitCode: result.exitCode,
      ok: result.ok,
    });

    opts.executor.recordAuditEvent({
      targetId: target.id,
      tool: opts.toolName,
      command: opts.commandLabel,
      risk: effectiveRisk,
      decision: 'allow',
      ...(classified ? { reasonCode: classified.reasonCode } : {}),
      argsHash,
      redactedArgs,
      exitCode: result.exitCode,
      ok: result.ok,
      durationMs: result.durationMs,
      truncated: result.truncated,
    });

    if (classified || extraStructured) {
      return {
        ...formatted,
        structuredContent: {
          ...(formatted.structuredContent ?? {}),
          ...(extraStructured ?? {}),
          ...(classified
            ? {
                reasonCode: classified.reasonCode,
                reason: classified.reason,
              }
            : {}),
        },
      };
    }

    return formatted;
  } catch (error) {
    const rawMessage = redactError(error, secrets);
    const isAbortError =
      error instanceof Error &&
      (error.name === 'AbortError' || (error as NodeJS.ErrnoException).code === 'ABORT_ERR');
    const isAbortOrTimeout =
      Boolean(effectiveSignal?.aborted) ||
      isAbortError ||
      (error instanceof Error && /\b(aborted|timed out|exceeded deadline)\b/i.test(error.message));
    if (!mutationDispatched && isAbortOrTimeout && (Boolean(effectiveSignal?.aborted) || isAbortError)) {
      return buildAbortedResult();
    }
    const redactedMessage =
      mutationDispatched && isAbortOrTimeout && !rawMessage.startsWith('Outcome uncertain:')
        ? `Outcome uncertain: host mutation may have executed before cancellation (${rawMessage})`
        : rawMessage;
    opts.executor.recordAuditEvent({
      targetId: target.id,
      tool: opts.toolName,
      command: opts.commandLabel,
      risk: effectiveRisk,
      decision: 'error',
      reasonCode: 'TRANSPORT_ERROR',
      argsHash,
      redactedArgs,
      ok: false,
      durationMs: Date.now() - startedAt,
    });
    return {
      content: [{ type: 'text', text: redactedMessage }],
      structuredContent: {
        ok: false,
        targetId: target.id,
        command: opts.commandLabel,
        reasonCode: 'TRANSPORT_ERROR',
        reason: redactedMessage,
        detectedVersion,
        ...(versionDriftWarning ? { versionDriftWarning } : {}),
      },
      isError: true,
    };
  }
}

/**
 * Registers the 4 system-tier Linux host control-plane mutation tools when allowSystem is enabled.
 */
export function registerHostMutationTools(
  server: McpServer,
  registry: TargetRegistry,
  executor: HestiaExecutor,
  confirmationManager: ConfirmationManager = (
    executor as { readonly confirmations?: ConfirmationManager }
  ).confirmations ?? new ConfirmationManager(),
): void {
  const caps = registry.getEffectiveSurfaceCapabilities();
  if (!caps.allowSystem) {
    return;
  }

  const serviceControlSchema = z
    .object({
      unit: z
        .enum(HOST_MUTABLE_SERVICES)
        .describe(
          'Allowlisted mutable systemd service unit (ssh, sshd, systemd-journald, and rsyslog are excluded).',
        ),
      action: z
        .enum(['start', 'stop', 'restart', 'reload'])
        .describe('Service control action.'),
      targetId: targetIdField,
      dryRun: dryRunField,
      confirm: confirmField,
      confirmationToken: confirmationTokenField,
    })
    .superRefine((data, ctx) => {
      if (data.action === 'stop' && HOST_STOP_FORBIDDEN_UNITS.has(data.unit)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['action'],
          message: `Action "stop" is forbidden for protected service "${data.unit}".`,
        });
      }
      if (data.action === 'reload' && !HOST_RELOADABLE_UNITS.has(data.unit)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['action'],
          message: `Action "reload" is not supported for service "${data.unit}".`,
        });
      }
    });

  server.registerTool(
    'hestia_host_service_control',
    {
      title: 'Control Host Systemd Service',
      description:
        'Start, stop, restart, or reload an allowlisted HestiaCP systemd service over SSH with mandatory pre-flight syntax checks before reload/restart and SSH/security-daemon lockout guards. Requires HESTIACP_ALLOW_SYSTEM=true.',
      inputSchema: serviceControlSchema,
      annotations: HOST_SYSTEM_ANNOTATIONS,
    },
    async (rawInput, ctx) => {
      const parsed = serviceControlSchema.safeParse(rawInput);
      if (!parsed.success) {
        return invalidArgsResult(parsed.error.issues[0]?.message ?? 'Invalid arguments.');
      }
      const { unit, action, targetId, dryRun, confirm, confirmationToken } = parsed.data;
      const needsPreflight =
        (action === 'reload' || action === 'restart') &&
        getServicePreflightCommand(unit, 'direct') !== undefined;

      return executeHostMutationWithGates({
        server,
        registry,
        executor,
        confirmationManager,
        ctx,
        toolName: 'hestia_host_service_control',
        commandLabel: `systemctl:${action}:${unit}`,
        targetId,
        dryRun,
        confirm,
        confirmationToken,
        canonicalArgs: [action, unit],
        preflightUnit: needsPreflight ? unit : undefined,
        buildRequest: (target) => ({
          kind: 'service_control',
          targetId: target.id,
          unit,
          action,
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: target.policy.maxOutputBytes,
        }),
        classifyFailure: ({ stdout, stderr }) => {
          const combined = `${stdout}\n${stderr}`;
          if (combined.includes('SERVICE_RECOVERY_FAILED')) {
            return {
              reasonCode: 'SERVICE_RECOVERY_FAILED',
              reason: `Service "${unit}" failed post-${action} active-state verification (SERVICE_RECOVERY_FAILED).`,
            };
          }
          return undefined;
        },
        extractStructuredFields: ({ stdout, stderr }) => {
          const combined = `${stdout}\n${stderr}`;
          const stateMatch =
            combined.match(/^POST_ACTION_STATE=([^\r\n]+)$/m) ??
            combined.match(/^ActiveState=([^\r\n]+)$/m);
          const subStateMatch =
            combined.match(/^POST_ACTION_SUBSTATE=([^\r\n]+)$/m) ??
            combined.match(/^SubState=([^\r\n]+)$/m);
          const fields: Record<string, unknown> = {};
          if (stateMatch?.[1]) {
            const state = stateMatch[1].trim();
            if (state.length > 0) {
              fields['postActionState'] = state;
            }
          }
          if (subStateMatch?.[1]) {
            const subState = subStateMatch[1].trim();
            if (subState.length > 0) {
              fields['postActionSubState'] = subState;
            }
          }
          return Object.keys(fields).length > 0 ? fields : undefined;
        },
      });
    },
  );

  const idsBanSchema = z
    .object({
      provider: z
        .enum(['fail2ban', 'crowdsec'])
        .describe('IDS provider ("fail2ban" or "crowdsec").'),
      action: z
        .enum(['ban', 'unban'])
        .describe('Ban action (fail2ban supports "unban" only; crowdsec supports "ban" and "unban").'),
      ip: z
        .string()
        .min(1)
        .max(128)
        .describe('Single canonical IPv4 or IPv6 address (no CIDR, no IPv6 zone ID).'),
      jail: z
        .string()
        .regex(FAIL2BAN_JAIL_REGEX, 'Invalid Fail2Ban jail name.')
        .optional()
        .describe('Fail2Ban jail name (required for provider="fail2ban").'),
      duration: z
        .string()
        .regex(CROWDSEC_DURATION_REGEX, 'Duration must be between 1h and 168h.')
        .optional()
        .describe('CrowdSec ban duration (1h-168h, default 4h; only for crowdsec ban).'),
      reason: z
        .string()
        .regex(CROWDSEC_REASON_REGEX, 'Reason must be 3-120 safe ASCII characters.')
        .refine((v) => !v.startsWith('-'), { message: 'Reason must not start with "-".' })
        .optional()
        .describe('CrowdSec ban reason (only for crowdsec ban).'),
      targetId: targetIdField,
      dryRun: dryRunField,
      confirm: confirmField,
      confirmationToken: confirmationTokenField,
    })
    .superRefine((data, ctx) => {
      if (!isCanonicalSingleHostIp(data.ip)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['ip'],
          message: 'ip must be a canonical single IPv4 or IPv6 address without CIDR or zone ID.',
        });
      }
      if (data.provider === 'fail2ban') {
        if (data.action !== 'unban') {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ['action'],
            message: 'fail2ban only supports action="unban"; use hestia_add_firewall_ban to ban an IP.',
          });
        }
        if (!data.jail) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ['jail'],
            message: 'jail is required when provider is "fail2ban".',
          });
        }
        if (data.duration !== undefined || data.reason !== undefined) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ['duration'],
            message: 'duration and reason are not allowed when provider is "fail2ban".',
          });
        }
      } else {
        if (data.jail !== undefined) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ['jail'],
            message: 'jail is only valid when provider is "fail2ban".',
          });
        }
        if (data.action === 'unban' && (data.duration !== undefined || data.reason !== undefined)) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ['duration'],
            message: 'duration and reason are only valid when action is "ban".',
          });
        }
      }
    });

  server.registerTool(
    'hestia_host_ids_ban_control',
    {
      title: 'Control Fail2Ban / CrowdSec IP Decisions',
      description:
        'Unban an IP from a Fail2Ban jail or add/remove a bounded CrowdSec IP ban decision over SSH. Requires HESTIACP_ALLOW_SYSTEM=true.',
      inputSchema: idsBanSchema,
      annotations: HOST_SYSTEM_ANNOTATIONS,
    },
    async (rawInput, ctx) => {
      const parsed = idsBanSchema.safeParse(rawInput);
      if (!parsed.success) {
        return invalidArgsResult(parsed.error.issues[0]?.message ?? 'Invalid arguments.');
      }
      const { provider, action, ip, jail, duration, reason, targetId, dryRun, confirm, confirmationToken } =
        parsed.data;

      const canonicalArgs =
        provider === 'fail2ban'
          ? [provider, action, jail!, ip]
          : action === 'ban'
            ? [provider, action, ip, duration ?? '4h', reason ?? 'hestiacp-mcp manual ban']
            : [provider, action, ip];

      return executeHostMutationWithGates({
        server,
        registry,
        executor,
        confirmationManager,
        ctx,
        toolName: 'hestia_host_ids_ban_control',
        commandLabel: `${provider}:${action}`,
        targetId,
        dryRun,
        confirm,
        confirmationToken,
        canonicalArgs,
        checkTargetUnsupported: (target) => {
          if (target.transport === 'ssh' && target.sshExecMode === 'sudo') {
            const toolkitHint =
              provider === 'crowdsec' && action === 'unban'
                ? ' If companion hestiacp-toolkit is installed, use hestia_harden_unban (v-harden-server --unban); otherwise use'
                : ' Use';
            return {
              reasonCode: 'SUDO_LITERAL_UNSUPPORTED',
              reason:
                `hestia_host_ids_ban_control is unsupported in SSH sudo mode because literal sudoers rules cannot safely authorize arbitrary IP arguments without wildcards or PCRE regexes.${toolkitHint} HESTIACP_SSH_EXEC_MODE=direct for fail2ban/crowdsec CLI control, or use hestia_delete_firewall_ban (v-delete-firewall-ban) / hestia_add_firewall_ban (v-add-firewall-ban).`,
            };
          }
          return undefined;
        },
        buildRequest: (target) => ({
          kind: 'ids_ban_control',
          targetId: target.id,
          provider,
          action,
          ip,
          ...(jail !== undefined ? { jail } : {}),
          ...(duration !== undefined ? { duration } : {}),
          ...(reason !== undefined ? { reason } : {}),
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: target.policy.maxOutputBytes,
        }),
        classifyFailure: ({ stdout, stderr }) => {
          const combined = `${stdout}\n${stderr}`;
          if (combined.includes('CROWDSEC_NOT_INSTALLED')) {
            return {
              reasonCode: 'CROWDSEC_NOT_INSTALLED',
              reason: 'CrowdSec (cscli) is not installed on the target host.',
            };
          }
          if (
            combined.includes('FAIL2BAN_UNAVAILABLE') ||
            /Unable to contact server|Socket.*not found/i.test(combined)
          ) {
            return {
              reasonCode: 'FAIL2BAN_UNAVAILABLE',
              reason: 'Fail2Ban is unavailable or not running on the target host.',
            };
          }
          return undefined;
        },
      });
    },
  );

  const eximQueueSchema = z
    .object({
      action: z
        .enum(['flush_queue', 'thaw_message', 'deliver_message', 'remove_message'])
        .describe('Exim mail queue operation.'),
      messageIds: z
        .array(z.string().regex(EXIM_MESSAGE_ID_REGEX, 'Invalid Exim message ID format.'))
        .min(1)
        .max(20)
        .optional()
        .describe('1 to 20 Exim message IDs (required for thaw/deliver/remove, forbidden for flush_queue).'),
      targetId: targetIdField,
      dryRun: dryRunField,
      confirm: confirmField,
      confirmationToken: confirmationTokenField,
    })
    .superRefine((data, ctx) => {
      if (data.action === 'flush_queue' && data.messageIds !== undefined) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['messageIds'],
          message: 'messageIds must not be provided when action is "flush_queue".',
        });
      }
      if (data.action !== 'flush_queue' && (!data.messageIds || data.messageIds.length === 0)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['messageIds'],
          message: `messageIds (1-20 valid Exim IDs) is required when action is "${data.action}".`,
        });
      }
    });

  server.registerTool(
    'hestia_host_exim_queue_control',
    {
      title: 'Control Exim Mail Queue',
      description:
        'Flush the Exim queue (-qff) or thaw (-Mt), force-deliver (-M), or remove (-Mrm) 1-20 specific Exim message IDs over SSH. Requires HESTIACP_ALLOW_SYSTEM=true.',
      inputSchema: eximQueueSchema,
      annotations: HOST_SYSTEM_ANNOTATIONS,
    },
    async (rawInput, ctx) => {
      const parsed = eximQueueSchema.safeParse(rawInput);
      if (!parsed.success) {
        return invalidArgsResult(parsed.error.issues[0]?.message ?? 'Invalid arguments.');
      }
      const { action, messageIds, targetId, dryRun, confirm, confirmationToken } = parsed.data;
      const canonicalArgs = [action, ...(messageIds ?? [])];

      return executeHostMutationWithGates({
        server,
        registry,
        executor,
        confirmationManager,
        ctx,
        toolName: 'hestia_host_exim_queue_control',
        commandLabel: `exim:${action}`,
        targetId,
        dryRun,
        confirm,
        confirmationToken,
        canonicalArgs,
        buildRequest: (target) => ({
          kind: 'exim_queue_control',
          targetId: target.id,
          action,
          ...(messageIds !== undefined ? { messageIds } : {}),
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: target.policy.maxOutputBytes,
        }),
      });
    },
  );

  const maintenanceCleanupSchema = z
    .object({
      action: z
        .enum(['journal_vacuum_time', 'journal_vacuum_size', 'apt_clean', 'refresh_package_lists'])
        .describe('Bounded host cleanup or APT index refresh action.'),
      vacuumTime: z
        .enum(['1d', '3d', '7d', '14d', '30d'])
        .optional()
        .describe('Retention window for journal_vacuum_time.'),
      vacuumSize: z
        .enum(['100M', '250M', '500M', '1G', '2G'])
        .optional()
        .describe('Max journal size for journal_vacuum_size.'),
      targetId: targetIdField,
      dryRun: dryRunField,
      confirm: confirmField,
      confirmationToken: confirmationTokenField,
    })
    .superRefine((data, ctx) => {
      if (data.action === 'journal_vacuum_time') {
        if (!data.vacuumTime) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ['vacuumTime'],
            message: 'vacuumTime is required when action is "journal_vacuum_time".',
          });
        }
        if (data.vacuumSize !== undefined) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ['vacuumSize'],
            message: 'vacuumSize must not be set when action is "journal_vacuum_time".',
          });
        }
      } else if (data.action === 'journal_vacuum_size') {
        if (!data.vacuumSize) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ['vacuumSize'],
            message: 'vacuumSize is required when action is "journal_vacuum_size".',
          });
        }
        if (data.vacuumTime !== undefined) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ['vacuumTime'],
            message: 'vacuumTime must not be set when action is "journal_vacuum_size".',
          });
        }
      } else if (data.vacuumTime !== undefined || data.vacuumSize !== undefined) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['action'],
          message: `vacuumTime and vacuumSize must not be set when action is "${data.action}".`,
        });
      }
    });

  server.registerTool(
    'hestia_host_maintenance_cleanup',
    {
      title: 'Run Bounded Host Journal Cleanup or APT Maintenance',
      description:
        'Reclaim disk space safely via bounded journalctl --vacuum-time, journalctl --vacuum-size, apt-get clean, or refresh APT package lists via apt-get update (refresh_package_lists) over SSH (never rm -rf or apt upgrade). Requires HESTIACP_ALLOW_SYSTEM=true.',
      inputSchema: maintenanceCleanupSchema,
      annotations: HOST_SYSTEM_ANNOTATIONS,
    },
    async (rawInput, ctx) => {
      const parsed = maintenanceCleanupSchema.safeParse(rawInput);
      if (!parsed.success) {
        return invalidArgsResult(parsed.error.issues[0]?.message ?? 'Invalid arguments.');
      }
      const { action, vacuumTime, vacuumSize, targetId, dryRun, confirm, confirmationToken } =
        parsed.data;

      const canonicalArgs =
        action === 'journal_vacuum_time'
          ? [action, vacuumTime!]
          : action === 'journal_vacuum_size'
            ? [action, vacuumSize!]
            : [action];

      return executeHostMutationWithGates({
        server,
        registry,
        executor,
        confirmationManager,
        ctx,
        toolName: 'hestia_host_maintenance_cleanup',
        commandLabel: `maintenance:${action}`,
        targetId,
        dryRun,
        confirm,
        confirmationToken,
        canonicalArgs,
        buildRequest: (target) => ({
          kind: 'maintenance_cleanup',
          targetId: target.id,
          action,
          ...(vacuumTime !== undefined ? { vacuumTime } : {}),
          ...(vacuumSize !== undefined ? { vacuumSize } : {}),
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: target.policy.maxOutputBytes,
        }),
      });
    },
  );
}
