import { isIPv4 } from 'node:net';
import type { CallToolResult, McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { getCommand } from '../catalog/query.js';
import type { TargetConfig } from '../config/env.js';
import type { TargetRegistry } from '../config/target-registry.js';
import { redactError, redactText } from '../security/redact.js';
import { validateArgValue } from '../security/validators.js';
import type { ExecutionResult, HestiaTransport } from '../transport/types.js';
import type { HestiaExecutor } from './executor.js';
import { reportToolProgress } from './mcp-context.js';

export const SERVEROPS_TOOL_COUNT = 10;

const SERVEROPS_READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

const FORBIDDEN_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const INTERNAL_SENSITIVE_PORTS = new Set([3306, 5432, 6379, 11211, 9200, 8099]);
const HARDCODED_DNSBL_ZONES = [
  'zen.spamhaus.org',
  'bl.spamcop.net',
  'b.barracudacentral.org',
] as const;
const VHOST_PROBE_CONCURRENCY = 3;
const VHOST_BATCH_SIZE = 8;
const FLEET_MATRIX_CONCURRENCY = 4;
const SECONDS_PER_DAY = 86_400;
const OPS_SNAPSHOT_MAX_BYTES = 131_072;
const OPS_DIFF_MAX_BYTES = 262_144;

const targetIdField = z
  .string()
  .min(1)
  .max(64)
  .optional()
  .describe('Configured target identifier (defaults to "default").');

async function runWithConcurrency<T, R>(
  items: readonly T[],
  limit: number,
  worker: (item: T) => Promise<R>,
): Promise<R[]> {
  if (items.length === 0) {
    return [];
  }
  const results = new Array<R>(items.length);
  let nextIndex = 0;

  async function runNext(): Promise<void> {
    while (nextIndex < items.length) {
      const current = nextIndex;
      nextIndex += 1;
      results[current] = await worker(items[current]!);
    }
  }

  const workers = Array.from({ length: Math.min(limit, items.length) }, () => runNext());
  await Promise.all(workers);
  return results;
}

function safeJsonParse(rawText: string): unknown {
  const trimmed = rawText.trim();
  if (trimmed.length === 0) {
    return undefined;
  }
  try {
    return JSON.parse(trimmed, (key, value: unknown) => {
      if (FORBIDDEN_JSON_KEYS.has(key)) {
        throw new Error(`Forbidden JSON key "${key}"`);
      }
      return value;
    });
  } catch {
    return undefined;
  }
}

function redactJsonValue(value: unknown, secrets: readonly string[]): unknown {
  if (typeof value === 'string') {
    return redactText(value, secrets);
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactJsonValue(item, secrets));
  }
  if (value !== null && typeof value === 'object') {
    const clean: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value)) {
      if (FORBIDDEN_JSON_KEYS.has(key)) {
        continue;
      }
      clean[key] = redactJsonValue(entry, secrets);
    }
    return clean;
  }
  return value;
}

function extractParsedRecord(
  result: ExecutionResult,
  secrets: readonly string[],
): Record<string, unknown> | undefined {
  const raw =
    result.parsedJson !== undefined ? result.parsedJson : safeJsonParse(result.stdout);
  const clean = redactJsonValue(raw, secrets);
  if (clean !== null && typeof clean === 'object' && !Array.isArray(clean)) {
    return clean as Record<string, unknown>;
  }
  return undefined;
}

function parseMarkerSections(rawStdout: string): Record<string, string[]> {
  const sections: Record<string, string[]> = {};
  let currentHeader: string | undefined;

  for (const rawLine of rawStdout.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    const headerMatch = trimmed.match(/^---([A-Za-z0-9_.:-]+)---$/);
    if (headerMatch?.[1]) {
      currentHeader = headerMatch[1];
      sections[currentHeader] = [];
      continue;
    }
    if (currentHeader) {
      sections[currentHeader]!.push(rawLine);
    }
  }
  return sections;
}

function wrapUntrustedOutput(label: string, text: string): string {
  const safe = text
    .trim()
    .replaceAll('--- END REMOTE OUTPUT ---', '--- END REMOTE OUTPUT (ESCAPED) ---');
  return `--- BEGIN REMOTE OUTPUT (${label}) [UNTRUSTED DATA] ---\n${safe}\n--- END REMOTE OUTPUT ---`;
}

function invalidArgsResult(reason: string): CallToolResult {
  return {
    content: [{ type: 'text', text: reason }],
    structuredContent: { ok: false, reasonCode: 'INVALID_ARGUMENTS', reason },
    isError: true,
  };
}

function sshRequiredResult(targetId: string, reason: string): CallToolResult {
  return {
    content: [{ type: 'text', text: reason }],
    structuredContent: {
      ok: false,
      targetId,
      reasonCode: 'SSH_TRANSPORT_REQUIRED',
      reason,
    },
    isError: true,
  };
}

function transportErrorResult(
  targetId: string,
  error: unknown,
  secrets: readonly string[],
): CallToolResult {
  const reason = redactError(error, secrets);
  return {
    content: [{ type: 'text', text: reason }],
    structuredContent: {
      ok: false,
      targetId,
      reasonCode: 'TRANSPORT_ERROR',
      reason,
    },
    isError: true,
  };
}

async function executeCatalogRead(options: {
  readonly transport: HestiaTransport;
  readonly target: TargetConfig;
  readonly commandName: string;
  readonly args: readonly string[];
}): Promise<ExecutionResult> {
  const cmd = getCommand(options.commandName);
  if (!cmd) {
    throw new Error(`Catalog command "${options.commandName}" is missing.`);
  }
  return options.transport.execute({
    targetId: options.target.id,
    command: cmd,
    args: options.args,
    redactedArgs: options.args,
    timeoutMs: options.target.policy.timeoutMs,
    maxOutputBytes: options.target.policy.maxOutputBytes,
  });
}

interface InodeEntry {
  readonly filesystem: string;
  readonly inodes: number | null;
  readonly iused: number | null;
  readonly ifree: number | null;
  readonly iusePct: number | null;
  readonly mount: string;
}

interface MountEntry {
  readonly mount: string;
  readonly options: string;
  readonly readOnly: boolean;
}

interface PsiMetric {
  readonly someAvg10: number | null;
  readonly someAvg60: number | null;
  readonly someAvg300: number | null;
  readonly fullAvg10: number | null;
  readonly fullAvg60: number | null;
  readonly fullAvg300: number | null;
}

function parseOptionalInt(raw: string | undefined): number | null {
  if (!raw || !/^-?\d+$/.test(raw.trim())) {
    return null;
  }
  const num = Number.parseInt(raw.trim(), 10);
  return Number.isFinite(num) ? num : null;
}

function parsePsiLine(line: string): {
  avg10: number | null;
  avg60: number | null;
  avg300: number | null;
} {
  const m10 = line.match(/\bavg10=([0-9.]+)/);
  const m60 = line.match(/\bavg60=([0-9.]+)/);
  const m300 = line.match(/\bavg300=([0-9.]+)/);
  const n10 = m10?.[1] ? Number.parseFloat(m10[1]) : Number.NaN;
  const n60 = m60?.[1] ? Number.parseFloat(m60[1]) : Number.NaN;
  const n300 = m300?.[1] ? Number.parseFloat(m300[1]) : Number.NaN;
  return {
    avg10: Number.isFinite(n10) ? n10 : null,
    avg60: Number.isFinite(n60) ? n60 : null,
    avg300: Number.isFinite(n300) ? n300 : null,
  };
}

function parsePsiSection(lines: readonly string[]): {
  readonly cpu: PsiMetric | null;
  readonly memory: PsiMetric | null;
  readonly io: PsiMetric | null;
} {
  const buckets: Record<'cpu' | 'memory' | 'io', string[]> = {
    cpu: [],
    memory: [],
    io: [],
  };
  let current: 'cpu' | 'memory' | 'io' | undefined;

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    const headerMatch = trimmed.match(/^==>\s*\/proc\/pressure\/(cpu|memory|io)\s*<==$/);
    if (headerMatch?.[1]) {
      current = headerMatch[1] as 'cpu' | 'memory' | 'io';
      continue;
    }
    if (current) {
      buckets[current].push(trimmed);
    }
  }

  const buildMetric = (bucketLines: readonly string[]): PsiMetric | null => {
    if (bucketLines.length === 0) return null;
    const someLine = bucketLines.find((l) => l.startsWith('some '));
    const fullLine = bucketLines.find((l) => l.startsWith('full '));
    const some = someLine ? parsePsiLine(someLine) : { avg10: null, avg60: null, avg300: null };
    const full = fullLine ? parsePsiLine(fullLine) : { avg10: null, avg60: null, avg300: null };
    return {
      someAvg10: some.avg10,
      someAvg60: some.avg60,
      someAvg300: some.avg300,
      fullAvg10: full.avg10,
      fullAvg60: full.avg60,
      fullAvg300: full.avg300,
    };
  };

  return {
    cpu: buildMetric(buckets.cpu),
    memory: buildMetric(buckets.memory),
    io: buildMetric(buckets.io),
  };
}

function parseDeepHostDiagnostics(rawStdout: string, secrets: readonly string[]) {
  const sections = parseMarkerSections(rawStdout);
  const warnings: string[] = [];

  const inodes: InodeEntry[] = [];
  const seenMounts = new Set<string>();
  for (const rawLine of sections['INODES'] ?? []) {
    const line = redactText(rawLine.trim(), secrets);
    if (!line || /^Filesystem\b/i.test(line)) continue;
    const cols = line.split(/\s+/);
    if (cols.length >= 6) {
      const mount = cols[5]!;
      const fsKey = `${cols[0]}:${mount}`;
      if (seenMounts.has(fsKey)) continue;
      seenMounts.add(fsKey);
      const iuseMatch = cols[4]!.match(/^(\d+)%$/);
      const iusePct = iuseMatch?.[1] ? Number.parseInt(iuseMatch[1], 10) : null;
      const entry: InodeEntry = {
        filesystem: cols[0]!,
        inodes: parseOptionalInt(cols[1]),
        iused: parseOptionalInt(cols[2]),
        ifree: parseOptionalInt(cols[3]),
        iusePct,
        mount,
      };
      inodes.push(entry);
      if (iusePct !== null && iusePct >= 85) {
        warnings.push(`Inode usage on ${mount} is high (${iusePct}%).`);
      }
    }
  }

  const mounts: MountEntry[] = [];
  let readOnlyMountsCount = 0;
  for (const rawLine of sections['MOUNTS'] ?? []) {
    const line = redactText(rawLine.trim(), secrets);
    if (!line) continue;
    const spaceIdx = line.search(/\s+/);
    if (spaceIdx <= 0) continue;
    const mount = line.slice(0, spaceIdx).trim();
    const options = line.slice(spaceIdx).trim();
    const readOnly = options.split(',').includes('ro');
    if (readOnly) {
      readOnlyMountsCount += 1;
      warnings.push(`Mount ${mount} is mounted read-only (${options}).`);
    }
    mounts.push({ mount, options, readOnly });
  }

  const psi = parsePsiSection(sections['PSI'] ?? []);
  if (psi.cpu?.someAvg10 !== null && psi.cpu?.someAvg10 !== undefined && psi.cpu.someAvg10 >= 25) {
    warnings.push(`Elevated CPU PSI pressure (some avg10=${psi.cpu.someAvg10}).`);
  }
  if (
    psi.memory?.someAvg10 !== null &&
    psi.memory?.someAvg10 !== undefined &&
    psi.memory.someAvg10 >= 25
  ) {
    warnings.push(`Elevated memory PSI pressure (some avg10=${psi.memory.someAvg10}).`);
  }
  if (psi.io?.someAvg10 !== null && psi.io?.someAvg10 !== undefined && psi.io.someAvg10 >= 25) {
    warnings.push(`Elevated I/O PSI pressure (some avg10=${psi.io.someAvg10}).`);
  }

  let ntpSynchronized: boolean | null = null;
  let timezone: string | null = null;
  for (const rawLine of sections['TIME'] ?? []) {
    const line = redactText(rawLine.trim(), secrets);
    if (line.startsWith('NTPSynchronized=')) {
      const val = line.slice('NTPSynchronized='.length).trim().toLowerCase();
      if (val === 'yes') ntpSynchronized = true;
      else if (val === 'no') ntpSynchronized = false;
    } else if (line.startsWith('Timezone=')) {
      const val = line.slice('Timezone='.length).trim();
      if (val.length > 0) timezone = val;
    }
  }
  if (ntpSynchronized === false) {
    warnings.push('System clock is not NTP-synchronized.');
  }

  let rebootRequired = false;
  const rebootPackages: string[] = [];
  for (const rawLine of sections['REBOOT'] ?? []) {
    const line = redactText(rawLine.trim(), secrets);
    if (!line) continue;
    if (line.startsWith('REBOOT_REQUIRED=')) {
      rebootRequired = line.slice('REBOOT_REQUIRED='.length).trim().toLowerCase() === 'yes';
      continue;
    }
    rebootPackages.push(line);
  }
  if (rebootRequired) {
    warnings.push('System reports reboot required (/var/run/reboot-required).');
  }

  const oomKills = (sections['OOM'] ?? [])
    .map((line) => redactText(line.trim(), secrets))
    .filter((line) => line.length > 0);
  const oomKills24hCount = oomKills.length;
  if (oomKills24hCount > 0) {
    warnings.push(`Detected ${oomKills24hCount} OOM killer log line(s) in the last 24 hours.`);
  }

  let varLogSizeMb: number | null = null;
  for (const rawLine of sections['VARLOG'] ?? []) {
    const line = redactText(rawLine.trim(), secrets);
    const match = line.match(/^(\d+)\s+/);
    if (match?.[1]) {
      varLogSizeMb = Number.parseInt(match[1], 10);
      break;
    }
  }
  if (varLogSizeMb !== null && varLogSizeMb >= 2048) {
    warnings.push(`/var/log disk usage is ${varLogSizeMb} MB.`);
  }

  return {
    inodes,
    mounts,
    readOnlyMountsCount,
    psi,
    ntpSynchronized,
    timezone,
    rebootRequired,
    rebootPackages,
    oomKills24hCount,
    oomKills,
    varLogSizeMb,
    warnings,
  };
}

interface PublicPortBinding {
  readonly netid: string;
  readonly localAddress: string;
  readonly port: number;
  readonly process: string;
}

function parseThreatHuntSnapshot(rawStdout: string, secrets: readonly string[]) {
  const sections = parseMarkerSections(rawStdout);

  let listeningSocketsCount = 0;
  const publicInternalPortBindings: PublicPortBinding[] = [];
  for (const rawLine of sections['SOCKETS'] ?? []) {
    const line = redactText(rawLine.trim(), secrets);
    if (!line || /^Netid\b/i.test(line)) continue;
    const cols = line.split(/\s+/);
    if (cols.length < 5) continue;
    listeningSocketsCount += 1;
    const netid = cols[0] ?? '';
    const localAddrPort = cols[4] ?? '';
    const lastColon = localAddrPort.lastIndexOf(':');
    if (lastColon <= 0) continue;
    const hostPart = localAddrPort.slice(0, lastColon);
    const portPart = localAddrPort.slice(lastColon + 1);
    const port = /^\d+$/.test(portPart) ? Number.parseInt(portPart, 10) : -1;
    const isWildcardBind =
      hostPart === '0.0.0.0' ||
      hostPart === '[::]' ||
      hostPart === '::' ||
      hostPart === '*';
    if (isWildcardBind && INTERNAL_SENSITIVE_PORTS.has(port)) {
      publicInternalPortBindings.push({
        netid,
        localAddress: localAddrPort,
        port,
        process: cols.slice(6).join(' '),
      });
    }
  }

  const cleanLines = (key: string): string[] =>
    (sections[key] ?? [])
      .map((line) => redactText(line.trim(), secrets))
      .filter((line) => line.length > 0);

  const filelessExecutables = cleanLines('FILELESS');
  const kernelThreadMasquerades = cleanLines('KTHREAD_MASQ');
  const ldPreloadLines = cleanLines('LD_PRELOAD');
  const ldPreloadRaw = ldPreloadLines[0] ?? 'NONE';
  const ldSoPreloadPresent = ldPreloadRaw !== 'NONE' && ldPreloadLines.length > 0;
  const tmpExecutables = cleanLines('TMP_EXEC');
  const uploadsPhpFiles = cleanLines('UPLOADS_PHP');
  const recentPersistenceChanges = cleanLines('PERSISTENCE_48H');

  const findingsCount =
    publicInternalPortBindings.length +
    filelessExecutables.length +
    kernelThreadMasquerades.length +
    (ldSoPreloadPresent ? 1 : 0) +
    tmpExecutables.length +
    uploadsPhpFiles.length +
    recentPersistenceChanges.length;

  return {
    listeningSocketsCount,
    publicInternalPortBindings,
    filelessExecutables,
    kernelThreadMasquerades,
    ldSoPreloadPresent,
    ...(ldSoPreloadPresent ? { ldSoPreloadStat: ldPreloadRaw } : {}),
    tmpExecutables,
    uploadsPhpFiles,
    recentPersistenceChanges,
    findingsCount,
  };
}

type RblStatus = 'clean' | 'listed' | 'rate_limited_skipped' | 'unknown';

interface RblCheckEntry {
  readonly zone: string;
  readonly status: RblStatus;
  readonly answers: readonly string[];
}

function classifyRblAnswers(answers: readonly string[]): RblStatus {
  if (answers.some((ans) => /^127\.255\.255\.\d+$/.test(ans))) {
    return 'rate_limited_skipped';
  }
  if (answers.some((ans) => /^127\.\d+\.\d+\.\d+$/.test(ans))) {
    return 'listed';
  }
  if (answers.length > 0) {
    return 'unknown';
  }
  return 'clean';
}

function isPublicCandidateIpv4(ip: string): boolean {
  if (!isIPv4(ip)) return false;
  if (ip.startsWith('127.') || ip.startsWith('10.') || ip.startsWith('169.254.')) {
    return false;
  }
  if (ip.startsWith('192.168.')) return false;
  const parts = ip.split('.').map(Number);
  if (parts[0] === 172 && parts[1] !== undefined && parts[1] >= 16 && parts[1] <= 31) {
    return false;
  }
  return true;
}

function parseMailDnsResult(
  dnsResult: ExecutionResult,
  secrets: readonly string[],
): {
  readonly spf: readonly string[];
  readonly dmarc: readonly string[];
  readonly dkim: readonly string[];
  readonly mx: readonly string[];
  readonly rbl: readonly RblCheckEntry[];
} {
  if (dnsResult.parsedJson !== null && typeof dnsResult.parsedJson === 'object') {
    const parsed = redactJsonValue(dnsResult.parsedJson, secrets) as Record<string, unknown>;
    const dnsObj =
      parsed['dns'] !== null && typeof parsed['dns'] === 'object'
        ? (parsed['dns'] as Record<string, unknown>)
        : {};
    const toStrArr = (v: unknown): string[] =>
      Array.isArray(v) ? v.map((item) => String(item)).filter((s) => s.length > 0) : [];
    const rblRaw = Array.isArray(parsed['rbl']) ? parsed['rbl'] : [];
    const rbl: RblCheckEntry[] = rblRaw
      .filter((item): item is Record<string, unknown> => item !== null && typeof item === 'object')
      .map((item) => {
        const answers = toStrArr(item['answers']);
        const rawStatus = typeof item['status'] === 'string' ? item['status'] : '';
        const status: RblStatus =
          rawStatus === 'clean' ||
          rawStatus === 'listed' ||
          rawStatus === 'rate_limited_skipped' ||
          rawStatus === 'unknown'
            ? rawStatus
            : classifyRblAnswers(answers);
        return {
          zone: String(item['zone'] ?? ''),
          status,
          answers,
        };
      });
    return {
      spf: toStrArr(dnsObj['spf']),
      dmarc: toStrArr(dnsObj['dmarc']),
      dkim: toStrArr(dnsObj['dkim']),
      mx: toStrArr(dnsObj['mx']),
      rbl,
    };
  }

  const sections = parseMarkerSections(redactText(dnsResult.stdout, secrets));
  const cleanSection = (key: string): string[] =>
    (sections[key] ?? []).map((l) => l.trim()).filter((l) => l.length > 0);
  const rbl: RblCheckEntry[] = HARDCODED_DNSBL_ZONES.filter(
    (zone) => sections[`RBL:${zone}`] !== undefined,
  ).map((zone) => {
    const answers = cleanSection(`RBL:${zone}`);
    return {
      zone,
      status: classifyRblAnswers(answers),
      answers,
    };
  });

  return {
    spf: cleanSection('SPF'),
    dmarc: cleanSection('DMARC'),
    dkim: cleanSection('DKIM'),
    mx: cleanSection('MX'),
    rbl,
  };
}

function parseMariaDbHealth(rawStdout: string, secrets: readonly string[]) {
  const sections = parseMarkerSections(rawStdout);
  const pingLines = (sections['PING'] ?? [])
    .map((l) => redactText(l.trim(), secrets))
    .filter((l) => l.length > 0);
  const alive = pingLines.some((l) => /alive/i.test(l));

  const metrics: Record<string, number> = {};
  for (const rawLine of sections['STATUS'] ?? []) {
    const line = redactText(rawLine.trim(), secrets);
    if (!line) continue;
    const cols = line.split(/\s+/);
    if (cols.length >= 2 && cols[0] && cols[1]) {
      const val = Number.parseInt(cols[1], 10);
      if (Number.isFinite(val)) {
        metrics[cols[0]] = val;
      }
    }
  }

  const threadsConnected = metrics['Threads_connected'] ?? null;
  const maxUsedConnections = metrics['Max_used_connections'] ?? null;
  const maxConnections = metrics['max_connections'] ?? null;
  const slowQueries = metrics['Slow_queries'] ?? null;
  const uptimeSeconds = metrics['Uptime'] ?? null;
  const questions = metrics['Questions'] ?? null;
  const abortedConnects = metrics['Aborted_connects'] ?? null;

  const connectionUtilizationPct =
    threadsConnected !== null && maxConnections !== null && maxConnections > 0
      ? Number(((threadsConnected / maxConnections) * 100).toFixed(2))
      : null;

  const crashMarkers24h = (sections['CRASHES_24H'] ?? [])
    .map((l) => redactText(l.trim(), secrets))
    .filter((l) => l.length > 0);

  const warnings: string[] = [];
  if (!alive) {
    warnings.push('MariaDB/MySQL daemon did not respond to ping.');
  }
  if (connectionUtilizationPct !== null && connectionUtilizationPct >= 80) {
    warnings.push(`Connection utilization is high (${connectionUtilizationPct}% of max_connections).`);
  }
  if (crashMarkers24h.length > 0) {
    warnings.push(
      `Detected ${crashMarkers24h.length} MariaDB/MySQL error or crash log marker(s) in the last 24 hours.`,
    );
  }

  return {
    alive,
    threadsConnected,
    maxUsedConnections,
    maxConnections,
    connectionUtilizationPct,
    slowQueries,
    uptimeSeconds,
    questions,
    abortedConnects,
    crashMarkers24h,
    warnings,
  };
}

function hasForbiddenJsonKey(value: unknown, seen = new Set<object>()): boolean {
  if (value === null || typeof value !== 'object') {
    return false;
  }
  if (seen.has(value)) {
    return false;
  }
  seen.add(value);
  if (Array.isArray(value)) {
    return value.some((item) => hasForbiddenJsonKey(item, seen));
  }
  for (const key of Object.getOwnPropertyNames(value)) {
    if (FORBIDDEN_JSON_KEYS.has(key)) {
      return true;
    }
    const prop = (value as Record<string, unknown>)[key];
    if (hasForbiddenJsonKey(prop, seen)) {
      return true;
    }
  }
  return false;
}

function safeJsonParseStrict(
  rawText: string,
): { readonly ok: true; readonly value: unknown } | { readonly ok: false } {
  const trimmed = rawText.trim();
  if (trimmed.length === 0) {
    return { ok: false };
  }
  try {
    const parsed: unknown = JSON.parse(trimmed, (key, value: unknown) => {
      if (FORBIDDEN_JSON_KEYS.has(key)) {
        throw new Error(`Forbidden JSON key "${key}"`);
      }
      return value;
    });
    return { ok: true, value: parsed };
  } catch {
    return { ok: false };
  }
}

function rejectForbiddenObjectKeys<T extends z.ZodTypeAny>(schema: T) {
  return z.preprocess((val) => {
    if (val !== null && typeof val === 'object' && hasForbiddenJsonKey(val)) {
      return Symbol.for('hestia.forbidden_json_key');
    }
    return val;
  }, schema);
}

const safeSnapshotKeySchema = z
  .string()
  .min(1)
  .max(128)
  .refine((key) => !FORBIDDEN_JSON_KEYS.has(key), {
    message: 'Forbidden object property key.',
  });

export const OpsSnapshotSchema = rejectForbiddenObjectKeys(
  z
    .object({
      schemaVersion: z.literal(1),
      capturedAt: z.string().min(1).max(64),
      targetId: z.string().min(1).max(64),
      scope: z.enum(['ssh-full', 'api-partial']),
      hestiaVersion: z.string().max(32).nullable(),
      services: z.record(safeSnapshotKeySchema, z.enum(['running', 'stopped', 'unknown'])),
      listeningSockets: z.array(
        z
          .object({
            proto: z.string().max(16),
            localAddress: z.string().max(128),
            port: z.number().int().min(0).max(65535),
          })
          .strict(),
      ),
      sshd: z.record(safeSnapshotKeySchema, z.string().max(128)),
      sysctl: z.record(safeSnapshotKeySchema, z.string().max(128)),
      fail2banJails: z.record(safeSnapshotKeySchema, z.number().int().min(0)),
      crowdsecBouncers: z.array(
        z
          .object({
            name: z.string().max(128),
            type: z.string().max(64),
            valid: z.boolean(),
          })
          .strict(),
      ),
      domains: z.array(
        z
          .object({
            user: z.string().max(64),
            domain: z.string().max(255),
            ssl: z.boolean(),
            sslForce: z.boolean(),
            backend: z.string().max(128),
            suspended: z.boolean(),
          })
          .strict(),
      ),
      apt: z
        .object({
          pendingUpgrades: z.number().int().min(0).nullable(),
          securityUpgrades: z.number().int().min(0).nullable(),
        })
        .strict(),
      rebootRequired: z.boolean().nullable(),
      truncated: z.boolean().optional(),
    })
    .strict(),
);

export type OpsSnapshot = z.infer<typeof OpsSnapshotSchema>;

type ScorecardPillarId =
  | 'services'
  | 'resources'
  | 'ssh_kernel'
  | 'firewall_ids'
  | 'mail_health'
  | 'patch_posture';

type ScorecardSeverity = 'critical' | 'warn' | 'info';

interface ScorecardFindingTemplate {
  readonly pillar: ScorecardPillarId;
  readonly severity: ScorecardSeverity;
  readonly title: string;
  readonly remediation: string;
}

const SCORECARD_FINDINGS_CATALOG = {
  SERVICES_STOPPED: {
    pillar: 'services',
    severity: 'critical',
    title: 'One or more HestiaCP managed services are not running.',
    remediation: 'Inspect service status with `v-list-sys-services json` and restart stopped daemons via HestiaCP service controls.',
  },
  SERVICES_UNAVAILABLE: {
    pillar: 'services',
    severity: 'warn',
    title: 'Unable to enumerate HestiaCP managed service states.',
    remediation: 'Verify HestiaCP CLI permissions and run `v-list-sys-services json` on the target host.',
  },
  MARIADB_UNREACHABLE: {
    pillar: 'services',
    severity: 'critical',
    title: 'MariaDB/MySQL daemon did not respond to ping.',
    remediation: 'Check `hestia_mariadb_health` and inspect `/var/log/mysql/error.log` before restarting the database service.',
  },
  DISK_CRITICAL: {
    pillar: 'resources',
    severity: 'critical',
    title: 'Root filesystem disk utilization is critically high (>= 95%).',
    remediation: 'Free disk space under `/var/log` and backup staging directories; inspect usage with `hestia_deep_host_diagnostics`.',
  },
  DISK_HIGH: {
    pillar: 'resources',
    severity: 'warn',
    title: 'Root filesystem disk utilization is elevated (>= 85%).',
    remediation: 'Review log rotation and domain backups to keep root filesystem usage below 85%.',
  },
  MEMORY_LOW: {
    pillar: 'resources',
    severity: 'warn',
    title: 'Available host memory is below 10% of total RAM.',
    remediation: 'Inspect PHP-FPM worker counts and database buffer settings to reduce memory pressure.',
  },
  SYSTEMD_FAILED_UNITS: {
    pillar: 'resources',
    severity: 'warn',
    title: 'One or more systemd service units are in failed state.',
    remediation: 'Run `hestia_health_snapshot` or `systemctl --failed` over SSH to inspect failed units.',
  },
  REBOOT_REQUIRED: {
    pillar: 'resources',
    severity: 'info',
    title: 'Host indicates a pending reboot is required for kernel or library updates.',
    remediation: 'Schedule a maintenance window and perform a controlled host reboot when ready.',
  },
  SSHD_ROOT_LOGIN: {
    pillar: 'ssh_kernel',
    severity: 'critical',
    title: 'OpenSSH permits password/unrestricted root login (`PermitRootLogin yes`).',
    remediation: 'Set `PermitRootLogin prohibit-password` or `no` in `/etc/ssh/sshd_config` and validate with `sshd -t`.',
  },
  SSHD_PASSWORD_AUTH: {
    pillar: 'ssh_kernel',
    severity: 'warn',
    title: 'OpenSSH allows password authentication (`PasswordAuthentication yes`).',
    remediation: 'Prefer SSH key-based authentication and set `PasswordAuthentication no` in `/etc/ssh/sshd_config`.',
  },
  SSHD_MAX_AUTH_TRIES: {
    pillar: 'ssh_kernel',
    severity: 'warn',
    title: 'OpenSSH `MaxAuthTries` exceeds recommended hardening limit (> 6).',
    remediation: 'Lower `MaxAuthTries` to 3-6 in `/etc/ssh/sshd_config` and reload `sshd`.',
  },
  SYSCTL_SYNCOOKIES: {
    pillar: 'ssh_kernel',
    severity: 'warn',
    title: 'Kernel TCP SYN cookies (`net.ipv4.tcp_syncookies`) are not enabled.',
    remediation: 'Enable `net.ipv4.tcp_syncookies = 1` in sysctl configuration.',
  },
  SYSCTL_RP_FILTER: {
    pillar: 'ssh_kernel',
    severity: 'warn',
    title: 'Kernel reverse-path filtering (`net.ipv4.conf.all.rp_filter`) is disabled.',
    remediation: 'Set `net.ipv4.conf.all.rp_filter = 1` in sysctl configuration.',
  },
  SYSCTL_SUID_DUMPABLE: {
    pillar: 'ssh_kernel',
    severity: 'warn',
    title: 'Kernel SUID core dumps (`fs.suid_dumpable`) are not disabled.',
    remediation: 'Set `fs.suid_dumpable = 0` in sysctl configuration.',
  },
  IPV6_GUARD_ABSENT: {
    pillar: 'ssh_kernel',
    severity: 'info',
    title: 'IPv6 nftables guard table (`hestia_ipv6_guard`) was not detected.',
    remediation: 'Review host IPv6 firewall policy or toolkit hardening rules if IPv6 is enabled.',
  },
  EXPOSED_INTERNAL_PORTS: {
    pillar: 'firewall_ids',
    severity: 'critical',
    title: 'Sensitive internal database/cache port(s) are bound to wildcard addresses.',
    remediation: 'Bind internal services (MariaDB, Redis, Memcached, Postgres) to `127.0.0.1` or block external access via firewall.',
  },
  FAIL2BAN_UNAVAILABLE: {
    pillar: 'firewall_ids',
    severity: 'warn',
    title: 'Fail2Ban daemon is unavailable or did not respond.',
    remediation: 'Verify `fail2ban` service status and jail configuration using `hestia_fail2ban_jails`.',
  },
  CROWDSEC_NO_BOUNCERS: {
    pillar: 'firewall_ids',
    severity: 'warn',
    title: 'CrowdSec is installed but no valid firewall bouncer is registered.',
    remediation: 'Check CrowdSec bouncer registration and service state via `hestia_crowdsec_status`.',
  },
  EXIM_PANICLOG_NONEMPTY: {
    pillar: 'mail_health',
    severity: 'critical',
    title: 'Exim paniclog is non-empty.',
    remediation: 'Inspect `/var/log/exim4/paniclog` via `hestia_mail_deliverability_audit` and resolve MTA configuration errors.',
  },
  EXIM_QUEUE_CRITICAL: {
    pillar: 'mail_health',
    severity: 'critical',
    title: 'Exim mail queue depth is critically high (>= 100 messages).',
    remediation: 'Inspect queued messages with `hestia_exim_queue_status` to check for spam or relay failures.',
  },
  EXIM_QUEUE_ELEVATED: {
    pillar: 'mail_health',
    severity: 'warn',
    title: 'Exim mail queue depth is elevated (>= 20 messages).',
    remediation: 'Monitor queue delivery via `hestia_exim_queue_status` and verify mail DNS/RBL posture.',
  },
  APT_SECURITY_UPDATES: {
    pillar: 'patch_posture',
    severity: 'warn',
    title: 'Pending APT security upgrades are available on the host.',
    remediation: 'Review pending security patches and apply OS updates during a maintenance window.',
  },
  APT_PENDING_UPDATES: {
    pillar: 'patch_posture',
    severity: 'info',
    title: 'Multiple non-security APT package updates are pending (>= 20).',
    remediation: 'Review pending package upgrades and schedule routine OS patching.',
  },
  HESTIA_VERSION_DRIFT: {
    pillar: 'patch_posture',
    severity: 'warn',
    title: 'Detected HestiaCP version differs from configured expectedVersion.',
    remediation: 'Verify the target HestiaCP release and align target `expectedVersion` configuration.',
  },
} as const satisfies Record<string, ScorecardFindingTemplate>;

type ScorecardFindingId = keyof typeof SCORECARD_FINDINGS_CATALOG;

interface ScorecardFinding {
  readonly id: ScorecardFindingId;
  readonly pillar: ScorecardPillarId;
  readonly severity: ScorecardSeverity;
  readonly title: string;
  readonly remediation: string;
  readonly count?: number;
}

interface ScorecardPillarResult {
  readonly status: 'evaluated' | 'skipped_ssh_required';
  readonly score: number | null;
  readonly maxScore: number;
  readonly details: Record<string, number | boolean | null>;
}

function parseSshdKv(lines: readonly string[], secrets: readonly string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const rawLine of lines) {
    const line = redactText(rawLine.trim(), secrets);
    if (!line) continue;
    const idx = line.search(/\s+/);
    if (idx > 0) {
      out[line.slice(0, idx).toLowerCase()] = line.slice(idx).trim();
    }
  }
  return out;
}

function parseSysctlKv(lines: readonly string[], secrets: readonly string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const rawLine of lines) {
    const line = redactText(rawLine.trim(), secrets);
    const eqIndex = line.indexOf('=');
    if (eqIndex > 0) {
      out[line.slice(0, eqIndex).trim()] = line.slice(eqIndex + 1).trim();
    }
  }
  return out;
}

function parseSocketsList(
  lines: readonly string[],
  secrets: readonly string[],
): Array<{ proto: string; localAddress: string; port: number }> {
  const sockets: Array<{ proto: string; localAddress: string; port: number }> = [];
  const seen = new Set<string>();
  for (const rawLine of lines) {
    const line = redactText(rawLine.trim(), secrets);
    if (!line || /^Netid\b/i.test(line)) continue;
    const cols = line.split(/\s+/);
    if (cols.length < 5) continue;
    const proto = (cols[0] ?? '').slice(0, 16);
    const localAddrPort = cols[4] ?? '';
    const lastColon = localAddrPort.lastIndexOf(':');
    if (lastColon <= 0) continue;
    const hostPart = localAddrPort.slice(0, lastColon).slice(0, 128);
    const portPart = localAddrPort.slice(lastColon + 1);
    if (!/^\d+$/.test(portPart)) continue;
    const port = Number.parseInt(portPart, 10);
    if (port < 0 || port > 65535) continue;
    const key = `${proto}|${hostPart}|${port}`;
    if (seen.has(key)) continue;
    seen.add(key);
    sockets.push({ proto, localAddress: hostPart, port });
  }
  sockets.sort(
    (a, b) =>
      a.port - b.port ||
      a.proto.localeCompare(b.proto) ||
      a.localAddress.localeCompare(b.localAddress),
  );
  return sockets;
}

function parseKeyValueLines(lines: readonly string[], secrets: readonly string[]): Record<string, string> {
  const result: Record<string, string> = {};
  for (const rawLine of lines) {
    const line = redactText(rawLine.trim(), secrets);
    if (!line) continue;
    const eqIndex = line.indexOf('=');
    if (eqIndex <= 0) continue;
    const key = line.slice(0, eqIndex).trim();
    const value = line.slice(eqIndex + 1).trim();
    if (key.length > 0) {
      result[key] = value;
    }
  }
  return result;
}

function parseServicesStatusMap(
  rawLines: readonly string[],
  secrets: readonly string[],
): Record<string, 'running' | 'stopped' | 'unknown'> | null {
  const joined = rawLines.join('\n').trim();
  if (!joined) return null;
  const parsed = safeJsonParse(joined);
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return null;
  }
  const clean = redactJsonValue(parsed, secrets) as Record<string, unknown>;
  const out: Record<string, 'running' | 'stopped' | 'unknown'> = {};
  for (const svcName of Object.keys(clean).sort()) {
    if (FORBIDDEN_JSON_KEYS.has(svcName) || svcName.length === 0) continue;
    const entry = clean[svcName];
    const state =
      entry !== null && typeof entry === 'object'
        ? String((entry as Record<string, unknown>)['STATE'] ?? '').toLowerCase()
        : '';
    out[svcName.slice(0, 64)] =
      state === 'running' ? 'running' : state === 'stopped' ? 'stopped' : 'unknown';
  }
  return out;
}

function parseCrowdsecBouncersList(
  rawLines: readonly string[],
  secrets: readonly string[],
): Array<{ name: string; type: string; valid: boolean }> {
  const joined = rawLines.join('\n').trim();
  if (!joined || joined.includes('CROWDSEC_NOT_INSTALLED')) {
    return [];
  }
  const parsed = safeJsonParse(joined);
  if (!Array.isArray(parsed)) {
    return [];
  }
  const out: Array<{ name: string; type: string; valid: boolean }> = [];
  for (const item of parsed) {
    if (item === null || typeof item !== 'object') continue;
    const rec = redactJsonValue(item, secrets) as Record<string, unknown>;
    const name = String(rec['name'] ?? 'bouncer').slice(0, 128);
    const type = String(rec['type'] ?? 'unknown').slice(0, 64);
    const valid = Boolean(rec['valid']);
    out.push({ name, type, valid });
  }
  out.sort((a, b) => a.name.localeCompare(b.name));
  return out;
}

function parseSnapshotDomainsSection(
  rawLines: readonly string[],
  secrets: readonly string[],
): Array<{
  user: string;
  domain: string;
  ssl: boolean;
  sslForce: boolean;
  backend: string;
  suspended: boolean;
}> {
  const domains: Array<{
    user: string;
    domain: string;
    ssl: boolean;
    sslForce: boolean;
    backend: string;
    suspended: boolean;
  }> = [];
  let currentUser: string | undefined;
  let buffer: string[] = [];

  const flushUser = () => {
    if (!currentUser || buffer.length === 0) {
      buffer = [];
      return;
    }
    const parsed = safeJsonParse(buffer.join('\n'));
    buffer = [];
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return;
    }
    const clean = redactJsonValue(parsed, secrets) as Record<string, unknown>;
    for (const [domainName, rawEntry] of Object.entries(clean)) {
      if (FORBIDDEN_JSON_KEYS.has(domainName) || domainName.length === 0) continue;
      const entry =
        rawEntry !== null && typeof rawEntry === 'object'
          ? (rawEntry as Record<string, unknown>)
          : {};
      domains.push({
        user: currentUser.slice(0, 64),
        domain: domainName.slice(0, 255),
        ssl: String(entry['SSL'] ?? '').toLowerCase() === 'yes',
        sslForce: String(entry['SSL_FORCE'] ?? '').toLowerCase() === 'yes',
        backend: String(entry['BACKEND'] ?? entry['TPL'] ?? '').slice(0, 128),
        suspended: String(entry['SUSPENDED'] ?? '').toLowerCase() === 'yes',
      });
    }
  };

  for (const rawLine of rawLines) {
    const trimmed = rawLine.trim();
    if (trimmed.startsWith('__USER__=')) {
      flushUser();
      currentUser = redactText(trimmed.slice('__USER__='.length).trim(), secrets);
      continue;
    }
    if (currentUser) {
      buffer.push(rawLine);
    }
  }
  flushUser();
  domains.sort((a, b) => a.user.localeCompare(b.user) || a.domain.localeCompare(b.domain));
  return domains;
}

function fitSnapshotToByteLimit(snapshot: OpsSnapshot): OpsSnapshot {
  let current: OpsSnapshot = snapshot;
  if (Buffer.byteLength(JSON.stringify(current), 'utf8') <= OPS_SNAPSHOT_MAX_BYTES) {
    return current;
  }

  let domains = [...current.domains];
  let sockets = [...current.listeningSockets];
  while (
    Buffer.byteLength(
      JSON.stringify({ ...current, domains, listeningSockets: sockets, truncated: true }),
      'utf8',
    ) > OPS_SNAPSHOT_MAX_BYTES &&
    (domains.length > 0 || sockets.length > 0)
  ) {
    if (domains.length > 0) {
      domains = domains.slice(0, Math.floor(domains.length / 2));
    } else if (sockets.length > 0) {
      sockets = sockets.slice(0, Math.floor(sockets.length / 2));
    }
  }
  current = {
    ...current,
    domains,
    listeningSockets: sockets,
    truncated: true,
  };
  return current;
}

interface OpsDiffChange {
  readonly category:
    | 'version'
    | 'service'
    | 'socket'
    | 'sshd'
    | 'sysctl'
    | 'fail2ban'
    | 'crowdsec'
    | 'domain'
    | 'apt'
    | 'reboot';
  readonly key: string;
  readonly severity: 'critical' | 'warn' | 'info';
  readonly regression: boolean;
  readonly before: unknown;
  readonly after: unknown;
  readonly message: string;
}

function computeOpsDiff(before: OpsSnapshot, after: OpsSnapshot): {
  readonly summary: {
    readonly totalChanges: number;
    readonly criticalCount: number;
    readonly warnCount: number;
    readonly infoCount: number;
    readonly regressionsCount: number;
  };
  readonly regressions: readonly OpsDiffChange[];
  readonly changes: readonly OpsDiffChange[];
} {
  const changes: OpsDiffChange[] = [];

  if (before.hestiaVersion !== after.hestiaVersion) {
    changes.push({
      category: 'version',
      key: 'hestiaVersion',
      severity: 'info',
      regression: false,
      before: before.hestiaVersion,
      after: after.hestiaVersion,
      message: `HestiaCP version changed from ${String(before.hestiaVersion)} to ${String(after.hestiaVersion)}.`,
    });
  }

  const allServices = new Set([
    ...Object.keys(before.services),
    ...Object.keys(after.services),
  ]);
  for (const svc of [...allServices].sort()) {
    const bState = before.services[svc];
    const aState = after.services[svc];
    if (bState === aState) continue;
    if (bState === 'running' && (aState === 'stopped' || aState === 'unknown')) {
      changes.push({
        category: 'service',
        key: svc,
        severity: 'critical',
        regression: true,
        before: bState,
        after: aState,
        message: `Service "${svc}" transitioned from running to ${aState}.`,
      });
    } else if (bState === 'running' && aState === undefined) {
      changes.push({
        category: 'service',
        key: svc,
        severity: 'warn',
        regression: true,
        before: bState,
        after: null,
        message: `Running service "${svc}" is no longer present.`,
      });
    } else {
      changes.push({
        category: 'service',
        key: svc,
        severity: 'info',
        regression: false,
        before: bState ?? null,
        after: aState ?? null,
        message: `Service "${svc}" state changed from ${String(bState ?? 'absent')} to ${String(aState ?? 'absent')}.`,
      });
    }
  }

  const socketKey = (s: { proto: string; localAddress: string; port: number }) =>
    `${s.proto}|${s.localAddress}|${s.port}`;
  const beforeSockets = new Map(before.listeningSockets.map((s) => [socketKey(s), s]));
  const afterSockets = new Map(after.listeningSockets.map((s) => [socketKey(s), s]));
  for (const [key, s] of [...afterSockets.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    if (beforeSockets.has(key)) continue;
    const isWildcard =
      s.localAddress === '0.0.0.0' ||
      s.localAddress === '[::]' ||
      s.localAddress === '::' ||
      s.localAddress === '*';
    const isSensitive = isWildcard && INTERNAL_SENSITIVE_PORTS.has(s.port);
    changes.push({
      category: 'socket',
      key,
      severity: isSensitive ? 'critical' : 'warn',
      regression: true,
      before: null,
      after: key,
      message: isSensitive
        ? `New wildcard listener on sensitive internal port ${s.port} (${s.proto} ${s.localAddress}).`
        : `New listening socket opened (${s.proto} ${s.localAddress}:${s.port}).`,
    });
  }
  for (const [key] of [...beforeSockets.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    if (!afterSockets.has(key)) {
      changes.push({
        category: 'socket',
        key,
        severity: 'info',
        regression: false,
        before: key,
        after: null,
        message: `Listening socket closed (${key}).`,
      });
    }
  }

  const allSshdKeys = new Set([...Object.keys(before.sshd), ...Object.keys(after.sshd)]);
  for (const key of [...allSshdKeys].sort()) {
    const bVal = before.sshd[key];
    const aVal = after.sshd[key];
    if (bVal === aVal) continue;
    const isCriticalRegression =
      (key === 'permitrootlogin' && aVal?.toLowerCase() === 'yes' && bVal?.toLowerCase() !== 'yes') ||
      (key === 'passwordauthentication' &&
        aVal?.toLowerCase() === 'yes' &&
        bVal?.toLowerCase() !== 'yes');
    changes.push({
      category: 'sshd',
      key,
      severity: isCriticalRegression ? 'critical' : 'warn',
      regression: isCriticalRegression || aVal === undefined,
      before: bVal ?? null,
      after: aVal ?? null,
      message: `SSHD "${key}" changed from ${String(bVal ?? 'unset')} to ${String(aVal ?? 'unset')}.`,
    });
  }

  const allSysctlKeys = new Set([...Object.keys(before.sysctl), ...Object.keys(after.sysctl)]);
  for (const key of [...allSysctlKeys].sort()) {
    const bVal = before.sysctl[key];
    const aVal = after.sysctl[key];
    if (bVal === aVal) continue;
    const weakened =
      (key === 'net.ipv4.tcp_syncookies' && bVal === '1' && aVal !== '1') ||
      (key === 'net.ipv4.conf.all.rp_filter' && bVal === '1' && aVal === '0') ||
      (key === 'fs.suid_dumpable' && bVal === '0' && aVal !== '0');
    changes.push({
      category: 'sysctl',
      key,
      severity: weakened ? 'critical' : 'warn',
      regression: weakened,
      before: bVal ?? null,
      after: aVal ?? null,
      message: `Sysctl "${key}" changed from ${String(bVal ?? 'unset')} to ${String(aVal ?? 'unset')}.`,
    });
  }

  const allJails = new Set([
    ...Object.keys(before.fail2banJails),
    ...Object.keys(after.fail2banJails),
  ]);
  for (const jail of [...allJails].sort()) {
    const bCnt = before.fail2banJails[jail];
    const aCnt = after.fail2banJails[jail];
    if (bCnt === aCnt) continue;
    const removed = bCnt !== undefined && aCnt === undefined;
    changes.push({
      category: 'fail2ban',
      key: jail,
      severity: removed ? 'warn' : 'info',
      regression: removed,
      before: bCnt ?? null,
      after: aCnt ?? null,
      message: removed
        ? `Fail2Ban jail "${jail}" is no longer active.`
        : `Fail2Ban jail "${jail}" ban count changed from ${String(bCnt ?? 'none')} to ${String(aCnt ?? 'none')}.`,
    });
  }

  const beforeBouncers = new Map(before.crowdsecBouncers.map((b) => [b.name, b]));
  const afterBouncers = new Map(after.crowdsecBouncers.map((b) => [b.name, b]));
  for (const name of [...new Set([...beforeBouncers.keys(), ...afterBouncers.keys()])].sort()) {
    const bObj = beforeBouncers.get(name);
    const aObj = afterBouncers.get(name);
    if (bObj?.valid === aObj?.valid && bObj?.type === aObj?.type) continue;
    const lostValidity = Boolean(bObj?.valid && (!aObj || !aObj.valid));
    changes.push({
      category: 'crowdsec',
      key: name,
      severity: lostValidity ? 'critical' : 'info',
      regression: lostValidity,
      before: bObj ?? null,
      after: aObj ?? null,
      message: lostValidity
        ? `CrowdSec bouncer "${name}" is no longer valid/present.`
        : `CrowdSec bouncer "${name}" status updated.`,
    });
  }

  const domainKey = (d: { user: string; domain: string }) => `${d.user}/${d.domain}`;
  const beforeDomains = new Map(before.domains.map((d) => [domainKey(d), d]));
  const afterDomains = new Map(after.domains.map((d) => [domainKey(d), d]));
  for (const key of [...new Set([...beforeDomains.keys(), ...afterDomains.keys()])].sort()) {
    const bDom = beforeDomains.get(key);
    const aDom = afterDomains.get(key);
    if (!bDom && aDom) {
      changes.push({
        category: 'domain',
        key,
        severity: 'info',
        regression: false,
        before: null,
        after: aDom,
        message: `Web domain "${key}" was added.`,
      });
      continue;
    }
    if (bDom && !aDom) {
      changes.push({
        category: 'domain',
        key,
        severity: 'warn',
        regression: true,
        before: bDom,
        after: null,
        message: `Web domain "${key}" was removed.`,
      });
      continue;
    }
    if (bDom && aDom) {
      if (bDom.ssl && !aDom.ssl) {
        changes.push({
          category: 'domain',
          key: `${key}:ssl`,
          severity: 'critical',
          regression: true,
          before: bDom.ssl,
          after: aDom.ssl,
          message: `SSL was disabled on web domain "${key}".`,
        });
      } else if (bDom.sslForce && !aDom.sslForce) {
        changes.push({
          category: 'domain',
          key: `${key}:sslForce`,
          severity: 'warn',
          regression: true,
          before: bDom.sslForce,
          after: aDom.sslForce,
          message: `Force-HTTPS was disabled on web domain "${key}".`,
        });
      }
      if (!bDom.suspended && aDom.suspended) {
        changes.push({
          category: 'domain',
          key: `${key}:suspended`,
          severity: 'warn',
          regression: true,
          before: bDom.suspended,
          after: aDom.suspended,
          message: `Web domain "${key}" became suspended.`,
        });
      }
      if (bDom.backend !== aDom.backend) {
        changes.push({
          category: 'domain',
          key: `${key}:backend`,
          severity: 'info',
          regression: false,
          before: bDom.backend,
          after: aDom.backend,
          message: `Web domain "${key}" backend changed from "${bDom.backend}" to "${aDom.backend}".`,
        });
      }
    }
  }

  if (
    before.apt.securityUpgrades !== after.apt.securityUpgrades &&
    after.apt.securityUpgrades !== null &&
    (before.apt.securityUpgrades === null || after.apt.securityUpgrades > before.apt.securityUpgrades)
  ) {
    changes.push({
      category: 'apt',
      key: 'securityUpgrades',
      severity: 'warn',
      regression: true,
      before: before.apt.securityUpgrades,
      after: after.apt.securityUpgrades,
      message: `Pending APT security upgrades increased from ${String(before.apt.securityUpgrades)} to ${String(after.apt.securityUpgrades)}.`,
    });
  } else if (before.apt.pendingUpgrades !== after.apt.pendingUpgrades) {
    changes.push({
      category: 'apt',
      key: 'pendingUpgrades',
      severity: 'info',
      regression: false,
      before: before.apt.pendingUpgrades,
      after: after.apt.pendingUpgrades,
      message: `Pending APT upgrades changed from ${String(before.apt.pendingUpgrades)} to ${String(after.apt.pendingUpgrades)}.`,
    });
  }

  if (before.rebootRequired !== after.rebootRequired) {
    const becameRequired = after.rebootRequired === true;
    changes.push({
      category: 'reboot',
      key: 'rebootRequired',
      severity: becameRequired ? 'warn' : 'info',
      regression: becameRequired,
      before: before.rebootRequired,
      after: after.rebootRequired,
      message: becameRequired
        ? 'Host now reports a pending reboot is required.'
        : `Host reboot-required state changed from ${String(before.rebootRequired)} to ${String(after.rebootRequired)}.`,
    });
  }

  const regressions = changes.filter((c) => c.regression);
  const criticalCount = changes.filter((c) => c.severity === 'critical').length;
  const warnCount = changes.filter((c) => c.severity === 'warn').length;
  const infoCount = changes.filter((c) => c.severity === 'info').length;

  return {
    summary: {
      totalChanges: changes.length,
      criticalCount,
      warnCount,
      infoCount,
      regressionsCount: regressions.length,
    },
    regressions,
    changes,
  };
}

/**
 * Registers deep SRE, threat-hunting, mail deliverability, vhost HTTP probing,
 * database health, fleet matrix, scorecard, ops snapshot/diff, and audit log inspection tools.
 */
export function registerServerOpsTools(
  server: McpServer,
  registry: TargetRegistry,
  executor: HestiaExecutor,
): void {
  server.registerTool(
    'hestia_deep_host_diagnostics',
    {
      title: 'Deep Host Diagnostics',
      description:
        'Run a read-only deep SRE host diagnostic over SSH covering inode usage, mount options (ro detection), Linux PSI pressure, NTP sync, reboot-required state, 24h OOM kills, and /var/log disk usage.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      annotations: SERVEROPS_READ_ANNOTATIONS,
    },
    async ({ targetId }) => {
      const resolved = await executor.resolveTargetTransport(
        targetId,
        'hestia_deep_host_diagnostics',
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.runStaticHealthCheck) {
        return sshRequiredResult(
          target.id,
          'Deep host diagnostics require an SSH target transport.',
        );
      }

      try {
        const res = await transport.runStaticHealthCheck({
          targetId: target.id,
          checkId: 'deep_host_diagnostics',
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: Math.min(target.policy.maxOutputBytes, 65_536),
        });
        const redactedStdout = redactText(res.stdout, secrets);
        const redactedStderr = redactText(res.stderr, secrets).trim();
        const parsed = parseDeepHostDiagnostics(redactedStdout, secrets);

        const lines: string[] = [];
        if (versionDriftWarning) {
          lines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        lines.push(
          `Deep Host Diagnostics (${target.id}): readOnlyMounts=${parsed.readOnlyMountsCount}, ntpSynchronized=${String(parsed.ntpSynchronized)}, rebootRequired=${String(parsed.rebootRequired)}, oomKills24h=${parsed.oomKills24hCount}, varLogSizeMb=${String(parsed.varLogSizeMb)}`,
        );
        if (parsed.warnings.length > 0) {
          lines.push(`Warnings: ${parsed.warnings.join('; ')}`);
        }
        if (redactedStdout.trim().length > 0) {
          lines.push(wrapUntrustedOutput('deep_host_diagnostics', redactedStdout));
        }
        if (redactedStderr.length > 0) {
          lines.push(wrapUntrustedOutput('deep_host_diagnostics:stderr', redactedStderr));
        }

        return {
          content: [{ type: 'text', text: lines.join('\n\n') }],
          structuredContent: {
            ok: res.ok,
            targetId: target.id,
            transport: 'ssh',
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
            ...parsed,
            truncated: res.truncated,
          },
          ...(res.ok ? {} : { isError: true }),
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );

  server.registerTool(
    'hestia_threat_hunt_snapshot',
    {
      title: 'Metadata-Only Threat Hunt Snapshot',
      description:
        'Perform a strictly metadata-only post-compromise inspection over SSH: listening sockets and exposed internal ports, fileless/deleted executables, kernel-thread masquerading, /etc/ld.so.preload stat, executables in tmp/shm, PHP files in wp-content/uploads, and 48h cron/systemd unit changes.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      annotations: SERVEROPS_READ_ANNOTATIONS,
    },
    async ({ targetId }) => {
      const resolved = await executor.resolveTargetTransport(
        targetId,
        'hestia_threat_hunt_snapshot',
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.runStaticHealthCheck) {
        return sshRequiredResult(
          target.id,
          'Threat hunt snapshot requires an SSH target transport.',
        );
      }

      try {
        const res = await transport.runStaticHealthCheck({
          targetId: target.id,
          checkId: 'threat_hunt_snapshot',
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: Math.min(target.policy.maxOutputBytes, 65_536),
        });
        const redactedStdout = redactText(res.stdout, secrets);
        const redactedStderr = redactText(res.stderr, secrets).trim();
        const parsed = parseThreatHuntSnapshot(redactedStdout, secrets);

        const lines: string[] = [];
        if (versionDriftWarning) {
          lines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        lines.push(
          `Threat Hunt Snapshot (${target.id}): listeningSockets=${parsed.listeningSocketsCount}, findings=${parsed.findingsCount}, publicInternalPorts=${parsed.publicInternalPortBindings.length}, fileless=${parsed.filelessExecutables.length}, kthreadMasquerades=${parsed.kernelThreadMasquerades.length}, ldSoPreload=${String(parsed.ldSoPreloadPresent)}, tmpExecs=${parsed.tmpExecutables.length}, uploadsPhp=${parsed.uploadsPhpFiles.length}, persistence48h=${parsed.recentPersistenceChanges.length}`,
        );
        if (redactedStdout.trim().length > 0) {
          lines.push(wrapUntrustedOutput('threat_hunt_snapshot', redactedStdout));
        }
        if (redactedStderr.length > 0) {
          lines.push(wrapUntrustedOutput('threat_hunt_snapshot:stderr', redactedStderr));
        }

        return {
          content: [{ type: 'text', text: lines.join('\n\n') }],
          structuredContent: {
            ok: res.ok,
            targetId: target.id,
            transport: 'ssh',
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
            ...parsed,
            truncated: res.truncated,
          },
          ...(res.ok ? {} : { isError: true }),
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );

  server.registerTool(
    'hestia_mail_deliverability_audit',
    {
      title: 'Mail Deliverability Audit',
      description:
        'Audit Exim paniclog, frozen/queued message counts, ClamAV signature freshness, and optional domain DNS (SPF/DMARC/DKIM/MX) plus IPv4 DNSBL status over SSH.',
      inputSchema: z.object({
        domain: z
          .string()
          .max(255)
          .optional()
          .describe('Optional domain name to verify SPF, DMARC, DKIM, and MX records.'),
        checkRbl: z
          .boolean()
          .optional()
          .describe('Query hardcoded DNSBL zones for the host or provided IPv4 (default true).'),
        ip: z
          .string()
          .max(64)
          .optional()
          .describe('Optional explicit IPv4 address for RBL checks (defaults to primary host IPv4).'),
        targetId: targetIdField,
      }),
      annotations: SERVEROPS_READ_ANNOTATIONS,
    },
    async ({ domain, checkRbl, ip, targetId }, ctx) => {
      let validatedDomain: string | undefined;
      if (domain !== undefined) {
        const domainCheck = validateArgValue('domain', domain);
        if (!domainCheck.ok || domainCheck.value.startsWith('*.')) {
          return invalidArgsResult(
            domainCheck.ok
              ? 'Wildcard domains are not allowed for mail deliverability audit.'
              : `Invalid domain: ${domainCheck.error}`,
          );
        }
        validatedDomain = domainCheck.value;
      }

      if (ip !== undefined && !isIPv4(ip)) {
        return invalidArgsResult('Invalid ip: must be a canonical IPv4 address.');
      }

      const effectiveCheckRbl = checkRbl ?? true;
      const resolved = await executor.resolveTargetTransport(
        targetId,
        'hestia_mail_deliverability_audit',
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.runStaticHealthCheck) {
        return sshRequiredResult(
          target.id,
          'Mail deliverability audit requires an SSH target transport.',
        );
      }

      try {
        await reportToolProgress(
          ctx,
          0,
          2,
          'Checking host mail queue, paniclog, and ClamAV freshness',
          secrets,
        );
        const hostCheck = await transport.runStaticHealthCheck({
          targetId: target.id,
          checkId: 'mail_deliverability_host',
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: 32_768,
        });

        const hostStdout = redactText(hostCheck.stdout, secrets);
        const sections = parseMarkerSections(hostStdout);

        const paniclogBytes = parseOptionalInt(sections['PANICLOG_BYTES']?.[0]);
        const eximFrozenCount = parseOptionalInt(sections['EXIM_FROZEN']?.[0]);
        const eximQueueCount = parseOptionalInt(sections['EXIM_QUEUE']?.[0]);
        const clamavMtimeEpoch = parseOptionalInt(sections['CLAMAV_MTIME']?.[0]);
        const clamavDbAgeDays =
          clamavMtimeEpoch !== null && clamavMtimeEpoch > 0
            ? Number(
                (Math.max(0, Date.now() / 1000 - clamavMtimeEpoch) / SECONDS_PER_DAY).toFixed(2),
              )
            : null;

        const hostIps = (sections['HOST_IPS'] ?? [])
          .join(' ')
          .split(/\s+/)
          .map((tok) => tok.trim())
          .filter((tok) => tok.length > 0 && isIPv4(tok));
        const detectedHostIpv4 =
          hostIps.find((addr) => isPublicCandidateIpv4(addr)) ??
          hostIps.find((addr) => !addr.startsWith('127.')) ??
          hostIps[0];

        const targetIpv4 = effectiveCheckRbl ? (ip ?? detectedHostIpv4) : undefined;
        await reportToolProgress(
          ctx,
          1,
          2,
          validatedDomain || targetIpv4
            ? 'Checking mail DNS records and RBL status'
            : 'Completed mail deliverability check',
          secrets,
        );

        let dnsSummary: {
          readonly domain: string;
          readonly spfPresent: boolean;
          readonly dmarcPresent: boolean;
          readonly dkimPresent: boolean;
          readonly mxPresent: boolean;
          readonly spfRecords: readonly string[];
          readonly dmarcRecords: readonly string[];
          readonly dkimRecords: readonly string[];
          readonly mxRecords: readonly string[];
        } | null = null;
        let rblResults: readonly RblCheckEntry[] = [];
        let dnsRawOutput = '';

        if ((validatedDomain || targetIpv4) && transport.checkMailDnsDeliverability) {
          const dnsRes = await transport.checkMailDnsDeliverability({
            targetId: target.id,
            ...(validatedDomain ? { domain: validatedDomain } : {}),
            ...(targetIpv4 ? { ipv4: targetIpv4 } : {}),
            timeoutMs: target.policy.timeoutMs,
            maxOutputBytes: 32_768,
          });
          dnsRawOutput = redactText(dnsRes.stdout, secrets).trim();
          const parsedDns = parseMailDnsResult(dnsRes, secrets);
          rblResults = parsedDns.rbl;

          if (validatedDomain) {
            dnsSummary = {
              domain: validatedDomain,
              spfPresent: parsedDns.spf.some((line) => /v=spf1\b/i.test(line)),
              dmarcPresent: parsedDns.dmarc.some((line) => /v=DMARC1\b/i.test(line)),
              dkimPresent: parsedDns.dkim.some((line) => /v=DKIM1|p=/i.test(line)),
              mxPresent: parsedDns.mx.length > 0,
              spfRecords: parsedDns.spf,
              dmarcRecords: parsedDns.dmarc,
              dkimRecords: parsedDns.dkim,
              mxRecords: parsedDns.mx,
            };
          }
        }

        const rblListedZones = rblResults.filter((r) => r.status === 'listed').map((r) => r.zone);
        const rblRateLimitedZones = rblResults
          .filter((r) => r.status === 'rate_limited_skipped')
          .map((r) => r.zone);
        const rblCleanZones = rblResults.filter((r) => r.status === 'clean').map((r) => r.zone);

        const warnings: string[] = [];
        let status: 'ok' | 'warning' | 'critical' = 'ok';

        if (rblListedZones.length > 0) {
          status = 'critical';
          warnings.push(`IPv4 ${targetIpv4 ?? ''} is listed on RBL(s): ${rblListedZones.join(', ')}.`);
        }
        if (paniclogBytes !== null && paniclogBytes > 0) {
          status = 'critical';
          warnings.push(`Exim paniclog is non-empty (${paniclogBytes} bytes).`);
        }
        if (eximQueueCount !== null && eximQueueCount >= 100) {
          status = 'critical';
          warnings.push(`Exim mail queue is critically high (${eximQueueCount} messages).`);
        } else if (eximQueueCount !== null && eximQueueCount >= 20) {
          if (status === 'ok') status = 'warning';
          warnings.push(`Exim mail queue is elevated (${eximQueueCount} messages).`);
        }
        if (eximFrozenCount !== null && eximFrozenCount >= 20) {
          status = 'critical';
          warnings.push(`Exim frozen message count is critically high (${eximFrozenCount}).`);
        } else if (eximFrozenCount !== null && eximFrozenCount > 0) {
          if (status === 'ok') status = 'warning';
          warnings.push(`Exim has ${eximFrozenCount} frozen message(s).`);
        }
        if (clamavDbAgeDays !== null && clamavDbAgeDays > 7) {
          if (status === 'ok') status = 'warning';
          warnings.push(`ClamAV signature DB is ${clamavDbAgeDays} days old.`);
        }
        if (dnsSummary) {
          if (!dnsSummary.spfPresent) {
            if (status === 'ok') status = 'warning';
            warnings.push(`Missing SPF TXT record for ${dnsSummary.domain}.`);
          }
          if (!dnsSummary.dmarcPresent) {
            if (status === 'ok') status = 'warning';
            warnings.push(`Missing DMARC TXT record for _dmarc.${dnsSummary.domain}.`);
          }
          if (!dnsSummary.dkimPresent) {
            if (status === 'ok') status = 'warning';
            warnings.push(`Missing mail._domainkey DKIM TXT record for ${dnsSummary.domain}.`);
          }
          if (!dnsSummary.mxPresent) {
            if (status === 'ok') status = 'warning';
            warnings.push(`Missing MX record for ${dnsSummary.domain}.`);
          }
        }
        if (rblRateLimitedZones.length > 0) {
          warnings.push(
            `RBL zone(s) skipped due to open-resolver rate limit (127.255.255.*): ${rblRateLimitedZones.join(', ')}.`,
          );
        }

        const lines: string[] = [];
        if (versionDriftWarning) {
          lines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        lines.push(
          `Mail Deliverability Audit (${target.id}): status=${status}, paniclogBytes=${String(paniclogBytes)}, queue=${String(eximQueueCount)}, frozen=${String(eximFrozenCount)}, clamavAgeDays=${String(clamavDbAgeDays)}, rblListed=${rblListedZones.length}, rblRateLimited=${rblRateLimitedZones.length}`,
        );
        if (warnings.length > 0) {
          lines.push(`Findings: ${warnings.join('; ')}`);
        }
        if (hostStdout.trim().length > 0) {
          lines.push(wrapUntrustedOutput('mail_deliverability_host', hostStdout));
        }
        if (dnsRawOutput.length > 0) {
          lines.push(wrapUntrustedOutput('mail_dns_deliverability', dnsRawOutput));
        }

        await reportToolProgress(ctx, 2, 2, 'Completed mail deliverability audit', secrets);

        return {
          content: [{ type: 'text', text: lines.join('\n\n') }],
          structuredContent: {
            ok: hostCheck.ok,
            status,
            targetId: target.id,
            transport: 'ssh',
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
            paniclogBytes,
            eximFrozenCount,
            eximQueueCount,
            clamavDbAgeDays,
            checkedIpv4: targetIpv4 ?? null,
            dns: dnsSummary,
            rbl: rblResults,
            rblListedZones,
            rblRateLimitedZones,
            rblCleanZones,
            warnings,
          },
          ...(hostCheck.ok ? {} : { isError: true }),
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );

  server.registerTool(
    'hestia_vhost_http_probe',
    {
      title: 'Loopback Vhost HTTP Probe',
      description:
        'Probe one or all HestiaCP web domains over loopback HTTPS (--resolve domain:443:127.0.0.1, no redirects) via SSH, checking HTTP status, latency, and CMS fatal/database error markers without returning raw HTML.',
      inputSchema: z.object({
        domain: z
          .string()
          .max(255)
          .optional()
          .describe('Optional single web domain to probe.'),
        user: z
          .string()
          .max(64)
          .optional()
          .describe('Optional HestiaCP username to scope web domain enumeration.'),
        maxDomains: z
          .number()
          .int()
          .min(1)
          .max(40)
          .optional()
          .describe('Maximum number of domains to probe when enumerating (1-40, default 15).'),
        targetId: targetIdField,
      }),
      annotations: SERVEROPS_READ_ANNOTATIONS,
    },
    async ({ domain, user, maxDomains, targetId }, ctx) => {
      let validatedDomain: string | undefined;
      if (domain !== undefined) {
        const domainCheck = validateArgValue('domain', domain);
        if (!domainCheck.ok || domainCheck.value.startsWith('*.')) {
          return invalidArgsResult(
            domainCheck.ok
              ? 'Wildcard domains are not allowed for vhost HTTP probe.'
              : `Invalid domain: ${domainCheck.error}`,
          );
        }
        validatedDomain = domainCheck.value;
      }

      let validatedUser: string | undefined;
      if (user !== undefined) {
        const userCheck = validateArgValue('user', user);
        if (!userCheck.ok) {
          return invalidArgsResult(`Invalid user: ${userCheck.error}`);
        }
        validatedUser = userCheck.value;
      }

      const effectiveMaxDomains = maxDomains ?? 15;
      const resolved = await executor.resolveTargetTransport(
        targetId,
        'hestia_vhost_http_probe',
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (
        transport.kind !== 'ssh' ||
        (!transport.probeVhostHttpBatch && !transport.probeVhostHttp)
      ) {
        return sshRequiredResult(
          target.id,
          'Loopback vhost HTTP probing requires an SSH target transport.',
        );
      }

      const enumerationErrors: string[] = [];
      let domainsToProbe: string[] = [];
      let truncatedByLimit = false;

      if (validatedDomain) {
        domainsToProbe = [validatedDomain];
      } else {
        let targetUsers: string[];
        if (validatedUser) {
          targetUsers = [validatedUser];
        } else {
          try {
            const usersRes = await executeCatalogRead({
              transport,
              target,
              commandName: 'v-list-users',
              args: ['json'],
            });
            const usersMap = usersRes.ok ? extractParsedRecord(usersRes, secrets) : undefined;
            if (!usersRes.ok || !usersMap) {
              const reason = redactText(
                usersRes.stderr.trim() || `v-list-users exited ${usersRes.exitCode}`,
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
            targetUsers = Object.keys(usersMap).filter((u) => validateArgValue('user', u).ok);
          } catch (error) {
            return transportErrorResult(target.id, error, secrets);
          }
        }

        const collected: string[] = [];
        const seen = new Set<string>();
        for (const account of targetUsers) {
          try {
            const webRes = await executeCatalogRead({
              transport,
              target,
              commandName: 'v-list-web-domains',
              args: [account, 'json'],
            });
            const webMap = webRes.ok ? extractParsedRecord(webRes, secrets) : undefined;
            if (webMap) {
              for (const domainName of Object.keys(webMap)) {
                const check = validateArgValue('domain', domainName);
                if (check.ok && !check.value.startsWith('*.') && !seen.has(check.value)) {
                  seen.add(check.value);
                  collected.push(check.value);
                }
              }
            } else if (!webRes.ok) {
              enumerationErrors.push(
                `web-domains(${account}): ${redactText(webRes.stderr.trim() || `exit ${webRes.exitCode}`, secrets)}`,
              );
            }
          } catch (error) {
            enumerationErrors.push(`web-domains(${account}): ${redactError(error, secrets)}`);
          }
        }

        truncatedByLimit = collected.length > effectiveMaxDomains;
        domainsToProbe = collected.slice(0, effectiveMaxDomains);
      }

      interface VhostProbeEntry {
        readonly domain: string;
        readonly healthy: boolean;
        readonly httpCode: number;
        readonly latencyMs: number | null;
        readonly hasFatalError: boolean;
        readonly hasDbConnectionError: boolean;
        readonly cmsErrorMarkers: readonly string[];
        readonly error?: string;
      }

      const toProbeEntry = (
        targetDomain: string,
        rawOk: boolean,
        parsed: Record<string, unknown> | undefined,
        stderrNote: string,
      ): VhostProbeEntry => {
        const httpCode = typeof parsed?.['httpCode'] === 'number' ? parsed['httpCode'] : 0;
        const latencyMs =
          typeof parsed?.['latencyMs'] === 'number' ? parsed['latencyMs'] : null;
        const hasFatalError = parsed?.['hasFatalError'] === true;
        const hasDbConnectionError = parsed?.['hasDbConnectionError'] === true;
        const missingMarker = parsed?.['missingMarker'] === true;
        const cmsErrorMarkers = Array.isArray(parsed?.['cmsErrorMarkers'])
          ? parsed['cmsErrorMarkers'].map((m) => String(m))
          : [];

        const healthy =
          rawOk &&
          !missingMarker &&
          httpCode >= 200 &&
          httpCode < 400 &&
          !hasFatalError &&
          !hasDbConnectionError;

        return {
          domain: targetDomain,
          healthy,
          httpCode,
          latencyMs,
          hasFatalError,
          hasDbConnectionError,
          cmsErrorMarkers,
          ...((!rawOk || missingMarker) && stderrNote.length > 0 ? { error: stderrNote } : {}),
        };
      };

      let results: VhostProbeEntry[];
      if (transport.probeVhostHttpBatch) {
        const chunks: string[][] = [];
        for (let i = 0; i < domainsToProbe.length; i += VHOST_BATCH_SIZE) {
          chunks.push(domainsToProbe.slice(i, i + VHOST_BATCH_SIZE));
        }
        results = [];
        if (chunks.length > 0) {
          await reportToolProgress(
            ctx,
            0,
            chunks.length,
            `Probing ${domainsToProbe.length} vhost(s) across ${chunks.length} batch(es)`,
            secrets,
          );
        }
        for (let chunkIdx = 0; chunkIdx < chunks.length; chunkIdx += 1) {
          const chunk = chunks[chunkIdx]!;
          try {
            const batchRes = await transport.probeVhostHttpBatch({
              targetId: target.id,
              domains: chunk,
              timeoutMs: target.policy.timeoutMs,
              maxOutputBytes: Math.max(target.policy.maxOutputBytes, chunk.length * 70_000),
            });
            const batchParsed =
              batchRes.parsedJson !== null && typeof batchRes.parsedJson === 'object'
                ? (batchRes.parsedJson as Record<string, unknown>)
                : (safeJsonParse(batchRes.stdout) as Record<string, unknown> | undefined);
            const rawList = Array.isArray(batchParsed?.['results'])
              ? (batchParsed['results'] as Array<Record<string, unknown>>)
              : [];
            const stderrNote = redactText(batchRes.stderr, secrets).trim();
            for (const targetDomain of chunk) {
              const matched = rawList.find((item) => item?.['domain'] === targetDomain);
              results.push(toProbeEntry(targetDomain, batchRes.ok, matched, stderrNote));
            }
          } catch (error) {
            const errMsg = redactError(error, secrets);
            for (const targetDomain of chunk) {
              results.push({
                domain: targetDomain,
                healthy: false,
                httpCode: 0,
                latencyMs: null,
                hasFatalError: false,
                hasDbConnectionError: false,
                cmsErrorMarkers: [],
                error: errMsg,
              });
            }
          }
          await reportToolProgress(
            ctx,
            chunkIdx + 1,
            chunks.length,
            `Completed vhost probe batch ${chunkIdx + 1}/${chunks.length}`,
            secrets,
          );
        }
      } else {
        let probedDone = 0;
        if (domainsToProbe.length > 0) {
          await reportToolProgress(
            ctx,
            0,
            domainsToProbe.length,
            `Probing ${domainsToProbe.length} vhost(s)`,
            secrets,
          );
        }
        results = await runWithConcurrency(
          domainsToProbe,
          VHOST_PROBE_CONCURRENCY,
          async (targetDomain): Promise<VhostProbeEntry> => {
            try {
              const probeRes = await transport.probeVhostHttp!({
                targetId: target.id,
                domain: targetDomain,
                timeoutMs: target.policy.timeoutMs,
                maxOutputBytes: 8192,
              });
              const parsed =
                probeRes.parsedJson !== null && typeof probeRes.parsedJson === 'object'
                  ? (probeRes.parsedJson as Record<string, unknown>)
                  : (safeJsonParse(probeRes.stdout) as Record<string, unknown> | undefined);
              const stderrNote = redactText(probeRes.stderr, secrets).trim();
              return toProbeEntry(targetDomain, probeRes.ok, parsed, stderrNote);
            } catch (error) {
              return {
                domain: targetDomain,
                healthy: false,
                httpCode: 0,
                latencyMs: null,
                hasFatalError: false,
                hasDbConnectionError: false,
                cmsErrorMarkers: [],
                error: redactError(error, secrets),
              };
            } finally {
              probedDone += 1;
              await reportToolProgress(
                ctx,
                probedDone,
                domainsToProbe.length,
                `Probed ${probedDone}/${domainsToProbe.length} vhost(s)`,
                secrets,
              );
            }
          },
        );
      }

      const probedCount = results.length;
      const healthyCount = results.filter((r) => r.healthy).length;
      const failingCount = probedCount - healthyCount;

      const lines: string[] = [];
      if (versionDriftWarning) {
        lines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
      }
      lines.push(
        `Vhost HTTP Probe (${target.id}): probed=${probedCount}, healthy=${healthyCount}, failing=${failingCount}${truncatedByLimit ? ` (truncated at maxDomains=${effectiveMaxDomains})` : ''}`,
      );
      for (const item of results) {
        const markerNote =
          item.cmsErrorMarkers.length > 0
            ? `, markers=[${item.cmsErrorMarkers.join(', ')}]`
            : '';
        lines.push(
          `- ${item.domain}: ${item.healthy ? 'HEALTHY' : 'FAILING'} (http=${item.httpCode}, latencyMs=${String(item.latencyMs)}${markerNote}${item.error ? `, error=${item.error}` : ''})`,
        );
      }
      if (enumerationErrors.length > 0) {
        lines.push(`Enumeration notes: ${enumerationErrors.join('; ')}`);
      }

      return {
        content: [{ type: 'text', text: lines.join('\n') }],
        structuredContent: {
          ok: true,
          targetId: target.id,
          transport: 'ssh',
          detectedVersion,
          ...(versionDriftWarning ? { versionDriftWarning } : {}),
          probedCount,
          healthyCount,
          failingCount,
          truncatedByLimit,
          results,
          ...(enumerationErrors.length > 0 ? { enumerationErrors } : {}),
        },
      };
    },
  );

  server.registerTool(
    'hestia_mariadb_health',
    {
      title: 'MariaDB Health Check',
      description:
        'Check MariaDB/MySQL daemon liveness, active/max connections, connection utilization percentage, slow queries, uptime, and 24-hour crash or corruption log markers over SSH.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      annotations: SERVEROPS_READ_ANNOTATIONS,
    },
    async ({ targetId }) => {
      const resolved = await executor.resolveTargetTransport(targetId, 'hestia_mariadb_health');
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.runStaticHealthCheck) {
        return sshRequiredResult(
          target.id,
          'MariaDB health check requires an SSH target transport.',
        );
      }

      try {
        const res = await transport.runStaticHealthCheck({
          targetId: target.id,
          checkId: 'mariadb_health',
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: 32_768,
        });
        const redactedStdout = redactText(res.stdout, secrets);
        const redactedStderr = redactText(res.stderr, secrets).trim();
        const parsed = parseMariaDbHealth(redactedStdout, secrets);

        const lines: string[] = [];
        if (versionDriftWarning) {
          lines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        lines.push(
          `MariaDB Health (${target.id}): alive=${String(parsed.alive)}, threads=${String(parsed.threadsConnected)}/${String(parsed.maxConnections)} (${parsed.connectionUtilizationPct !== null ? `${parsed.connectionUtilizationPct}%` : 'n/a'}), slowQueries=${String(parsed.slowQueries)}, uptimeSeconds=${String(parsed.uptimeSeconds)}, crashMarkers24h=${parsed.crashMarkers24h.length}`,
        );
        if (parsed.warnings.length > 0) {
          lines.push(`Warnings: ${parsed.warnings.join('; ')}`);
        }
        if (redactedStdout.trim().length > 0) {
          lines.push(wrapUntrustedOutput('mariadb_health', redactedStdout));
        }
        if (redactedStderr.length > 0) {
          lines.push(wrapUntrustedOutput('mariadb_health:stderr', redactedStderr));
        }

        return {
          content: [{ type: 'text', text: lines.join('\n\n') }],
          structuredContent: {
            ok: res.ok,
            targetId: target.id,
            transport: 'ssh',
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
            ...parsed,
          },
          ...(res.ok ? {} : { isError: true }),
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );

  server.registerTool(
    'hestia_fleet_health_matrix',
    {
      title: 'Fleet Health Matrix',
      description:
        'Probe up to 20 configured HestiaCP targets (API or SSH) concurrently to compare reachability, detected version drift, service states, and active firewall bans.',
      inputSchema: z.object({
        targetIds: z
          .array(z.string().min(1).max(64))
          .max(20)
          .optional()
          .describe('Optional target IDs to probe (max 20, defaults to all configured targets).'),
      }),
      annotations: SERVEROPS_READ_ANNOTATIONS,
    },
    async ({ targetIds }, ctx) => {
      const requestedRaw = targetIds ?? registry.listTargetIds();
      const dedupedIds: string[] = [];
      const seen = new Set<string>();
      for (const rawId of requestedRaw) {
        const trimmed = rawId.trim();
        if (trimmed.length > 0 && !seen.has(trimmed)) {
          seen.add(trimmed);
          dedupedIds.push(trimmed);
        }
        if (dedupedIds.length >= 20) break;
      }

      const totalTargetsCount = dedupedIds.length;
      let completedTargetsCount = 0;
      if (totalTargetsCount > 0) {
        await reportToolProgress(
          ctx,
          0,
          totalTargetsCount,
          `Probing ${totalTargetsCount} fleet target(s)`,
        );
      }

      const targets = await runWithConcurrency(
        dedupedIds,
        FLEET_MATRIX_CONCURRENCY,
        async (tid) => {
          let resolvedSecrets: readonly string[] = [];
          try {
            const resolved = await executor.resolveTargetTransport(
              tid,
              'hestia_fleet_health_matrix',
            );
            if (!resolved.ok) {
              const errData = resolved.errorResult.structuredContent as
                | { reason?: string }
                | undefined;
              return {
                targetId: tid,
                reachable: false,
                transport: null,
                detectedVersion: null,
                expectedVersion: null,
                versionDrift: false,
                servicesTotal: null,
                servicesRunning: null,
                stoppedServices: [] as string[],
                activeBansCount: null,
                error: errData?.reason ?? `Target "${tid}" could not be resolved.`,
              };
            }

            const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
            resolvedSecrets = secrets;
            const errors: string[] = [];

            let effectiveVersion = detectedVersion;
            let servicesTotal: number | null = null;
            let servicesRunning: number | null = null;
            const stoppedServices: string[] = [];
            let servicesOk = false;
            let activeBansCount: number | null = null;
            let bansOk = false;

            const processServicesMap = (svcMap: Record<string, unknown>) => {
              servicesOk = true;
              const entries = Object.entries(svcMap);
              servicesTotal = entries.length;
              let running = 0;
              for (const [svcName, svcData] of entries) {
                const state =
                  svcData !== null && typeof svcData === 'object'
                    ? String((svcData as Record<string, unknown>)['STATE'] ?? '').toLowerCase()
                    : '';
                if (state === 'running') {
                  running += 1;
                } else {
                  stoppedServices.push(svcName);
                }
              }
              servicesRunning = running;
            };

            if (transport.kind === 'ssh' && transport.probeFleetHostSummary) {
              try {
                const batchRes = await transport.probeFleetHostSummary({
                  targetId: target.id,
                  timeoutMs: target.policy.timeoutMs,
                  maxOutputBytes: target.policy.maxOutputBytes,
                });
                const summary =
                  batchRes.parsedJson !== null && typeof batchRes.parsedJson === 'object'
                    ? (batchRes.parsedJson as Record<string, unknown>)
                    : (safeJsonParse(batchRes.stdout) as Record<string, unknown> | undefined);
                if (typeof summary?.['detectedVersion'] === 'string' && !effectiveVersion) {
                  effectiveVersion = summary['detectedVersion'];
                }
                const svcObj = summary?.['services'];
                if (
                  summary?.['servicesOk'] === true &&
                  svcObj !== null &&
                  typeof svcObj === 'object' &&
                  !Array.isArray(svcObj)
                ) {
                  const cleanSvc = redactJsonValue(svcObj, secrets) as Record<string, unknown>;
                  processServicesMap(cleanSvc);
                } else if (!batchRes.ok) {
                  errors.push(
                    redactText(
                      batchRes.stderr.trim() || `fleet summary exited ${batchRes.exitCode}`,
                      secrets,
                    ),
                  );
                }
                if (summary?.['bansOk'] === true && typeof summary?.['activeBansCount'] === 'number') {
                  activeBansCount = summary['activeBansCount'];
                  bansOk = true;
                }
              } catch (error) {
                errors.push(redactError(error, secrets));
              }
            } else {
              try {
                const svcRes = await executeCatalogRead({
                  transport,
                  target,
                  commandName: 'v-list-sys-services',
                  args: ['json'],
                });
                const svcMap = svcRes.ok ? extractParsedRecord(svcRes, secrets) : undefined;
                if (svcRes.ok && svcMap) {
                  processServicesMap(svcMap);
                } else {
                  errors.push(
                    redactText(
                      svcRes.stderr.trim() || `v-list-sys-services exited ${svcRes.exitCode}`,
                      secrets,
                    ),
                  );
                }
              } catch (error) {
                errors.push(redactError(error, secrets));
              }

              try {
                const bansRes = await executeCatalogRead({
                  transport,
                  target,
                  commandName: 'v-list-firewall-ban',
                  args: ['json'],
                });
                if (bansRes.ok) {
                  const rawParsed =
                    bansRes.parsedJson !== undefined
                      ? bansRes.parsedJson
                      : safeJsonParse(bansRes.stdout);
                  if (Array.isArray(rawParsed)) {
                    activeBansCount = rawParsed.length;
                    bansOk = true;
                  } else if (rawParsed !== null && typeof rawParsed === 'object') {
                    activeBansCount = Object.keys(rawParsed as Record<string, unknown>).filter(
                      (k) => k.trim().length > 0 && !FORBIDDEN_JSON_KEYS.has(k),
                    ).length;
                    bansOk = true;
                  } else if (bansRes.stdout.trim().length === 0) {
                    activeBansCount = 0;
                    bansOk = true;
                  }
                } else {
                  errors.push(
                    redactText(
                      bansRes.stderr.trim() || `v-list-firewall-ban exited ${bansRes.exitCode}`,
                      secrets,
                    ),
                  );
                }
              } catch (error) {
                errors.push(redactError(error, secrets));
              }
            }

            const reachable = servicesOk || bansOk || effectiveVersion !== null;
            const versionDrift = Boolean(
              versionDriftWarning ||
                (effectiveVersion !== null && effectiveVersion !== target.expectedVersion),
            );

            return {
              targetId: target.id,
              reachable,
              transport: transport.kind,
              detectedVersion: effectiveVersion,
              expectedVersion: target.expectedVersion,
              versionDrift,
              ...(versionDriftWarning ? { versionDriftWarning } : {}),
              servicesTotal,
              servicesRunning,
              stoppedServices,
              activeBansCount,
              ...(errors.length > 0 ? { error: errors.join('; ') } : {}),
            };
          } catch (error) {
            return {
              targetId: tid,
              reachable: false,
              transport: null,
              detectedVersion: null,
              expectedVersion: null,
              versionDrift: false,
              servicesTotal: null,
              servicesRunning: null,
              stoppedServices: [] as string[],
              activeBansCount: null,
              error: redactError(error, resolvedSecrets),
            };
          } finally {
            completedTargetsCount += 1;
            await reportToolProgress(
              ctx,
              completedTargetsCount,
              totalTargetsCount,
              `Probed ${completedTargetsCount}/${totalTargetsCount} fleet target(s)`,
              resolvedSecrets,
            );
          }
        },
      );

      if (totalTargetsCount === 0) {
        await reportToolProgress(ctx, 1, 1, 'Completed fleet health matrix (0 targets)');
      }

      const totalTargets = targets.length;
      const reachableCount = targets.filter((t) => t.reachable).length;
      const unreachableCount = totalTargets - reachableCount;
      const versionDriftCount = targets.filter((t) => t.versionDrift).length;

      const lines = [
        `Fleet Health Matrix: total=${totalTargets}, reachable=${reachableCount}, unreachable=${unreachableCount}, versionDrift=${versionDriftCount}`,
      ];
      for (const t of targets) {
        lines.push(
          `- ${t.targetId} (${t.transport ?? 'unknown'}): reachable=${String(t.reachable)}, version=${t.detectedVersion ?? 'unknown'}, services=${t.servicesRunning !== null ? `${t.servicesRunning}/${String(t.servicesTotal)}` : 'n/a'}, bans=${String(t.activeBansCount)}${t.error ? `, error=${t.error}` : ''}`,
        );
      }

      return {
        content: [{ type: 'text', text: lines.join('\n') }],
        structuredContent: {
          ok: true,
          totalTargets,
          reachableCount,
          unreachableCount,
          versionDriftCount,
          targets,
        },
      };
    },
  );

  server.registerTool(
    'hestia_recent_audit_events',
    {
      title: 'Recent Redacted Audit Events',
      description:
        'Retrieve recent redacted policy and command execution audit events from the in-memory security ledger, optionally filtered by targetId or decision.',
      inputSchema: z.object({
        limit: z
          .number()
          .int()
          .min(1)
          .max(200)
          .optional()
          .describe('Maximum number of audit events to return (1-200, default 25).'),
        targetId: targetIdField,
        decision: z
          .enum([
            'allow',
            'deny',
            'dry_run',
            'confirm_required',
            'elicitation_required',
            'declined',
            'error',
          ])
          .optional()
          .describe('Optional filter by audit decision.'),
      }),
      annotations: SERVEROPS_READ_ANNOTATIONS,
    },
    async ({ limit, targetId, decision }) => {
      const effectiveLimit = limit ?? 25;
      const allRecent = executor.getRecentAuditEvents(200);
      const filtered = allRecent
        .filter((ev) => {
          if (targetId && ev.targetId !== targetId.trim()) return false;
          if (decision && ev.decision !== decision) return false;
          return true;
        })
        .slice(-effectiveLimit);

      const lines = [
        `Recent Audit Events: returned=${filtered.length} (limit=${effectiveLimit}${targetId ? `, targetId=${targetId}` : ''}${decision ? `, decision=${decision}` : ''})`,
      ];
      for (const ev of filtered) {
        lines.push(
          `- [${ev.timestamp}] ${ev.targetId} ${ev.tool}/${ev.command} decision=${ev.decision} ok=${String(ev.ok)} durationMs=${ev.durationMs}`,
        );
      }

      return {
        content: [{ type: 'text', text: lines.join('\n') }],
        structuredContent: {
          ok: true,
          count: filtered.length,
          limit: effectiveLimit,
          ...(targetId ? { targetId: targetId.trim() } : {}),
          ...(decision ? { decision } : {}),
          events: filtered,
        },
      };
    },
  );

  async function captureOpsSnapshot(
    targetId: string | undefined,
    toolName: string,
  ): Promise<
    | {
        readonly ok: true;
        readonly snapshot: OpsSnapshot;
        readonly detectedVersion: string | null;
        readonly versionDriftWarning: string | undefined;
      }
    | { readonly ok: false; readonly errorResult: CallToolResult }
  > {
    const resolved = await executor.resolveTargetTransport(targetId, toolName);
    if (!resolved.ok) {
      return { ok: false, errorResult: resolved.errorResult };
    }

    const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
    const capturedAt = new Date().toISOString();

    if (transport.kind === 'ssh' && transport.runStaticHealthCheck) {
      try {
        const res = await transport.runStaticHealthCheck({
          targetId: target.id,
          checkId: 'ops_snapshot_probe',
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: Math.min(target.policy.maxOutputBytes, OPS_SNAPSHOT_MAX_BYTES),
        });
        const redactedStdout = redactText(res.stdout, secrets);
        const sections = parseMarkerSections(redactedStdout);

        const verLine = (sections['VERSION'] ?? []).join('\n');
        const verMatch = verLine.match(
          /VERSION=['"]?([0-9]+\.[0-9]+\.[0-9]+[a-zA-Z0-9._-]*)['"]?/,
        );
        const hestiaVersion = verMatch?.[1] ?? detectedVersion;

        const services = parseServicesStatusMap(sections['SERVICES'] ?? [], secrets) ?? {};
        const listeningSockets = parseSocketsList(sections['SOCKETS'] ?? [], secrets);
        const sshd = parseSshdKv(sections['SSHD'] ?? [], secrets);
        const sysctl = parseSysctlKv(sections['SYSCTL'] ?? [], secrets);

        const fail2banJails: Record<string, number> = {};
        const f2bKv = parseKeyValueLines(sections['FAIL2BAN_COUNTS'] ?? [], secrets);
        for (const [jail, val] of Object.entries(f2bKv)) {
          if (FORBIDDEN_JSON_KEYS.has(jail)) continue;
          const cnt = parseOptionalInt(val);
          if (cnt !== null && cnt >= 0) {
            fail2banJails[jail.slice(0, 64)] = cnt;
          }
        }

        const crowdsecBouncers = parseCrowdsecBouncersList(
          sections['CROWDSEC_BOUNCERS'] ?? [],
          secrets,
        );
        const domains = parseSnapshotDomainsSection(sections['DOMAINS'] ?? [], secrets);

        const aptKv = parseKeyValueLines(sections['APT'] ?? [], secrets);
        const pendingUpgrades = parseOptionalInt(aptKv['pending']);
        const securityUpgrades = parseOptionalInt(aptKv['security']);

        const rebootLine = (sections['REBOOT'] ?? []).join('\n');
        const rebootRequired = rebootLine.includes('REBOOT_REQUIRED=yes')
          ? true
          : rebootLine.includes('REBOOT_REQUIRED=no')
            ? false
            : null;

        const snapshot = fitSnapshotToByteLimit({
          schemaVersion: 1,
          capturedAt,
          targetId: target.id,
          scope: 'ssh-full',
          hestiaVersion,
          services,
          listeningSockets,
          sshd,
          sysctl,
          fail2banJails,
          crowdsecBouncers,
          domains,
          apt: {
            pendingUpgrades: pendingUpgrades !== null && pendingUpgrades >= 0 ? pendingUpgrades : null,
            securityUpgrades:
              securityUpgrades !== null && securityUpgrades >= 0 ? securityUpgrades : null,
          },
          rebootRequired,
          ...(res.truncated ? { truncated: true } : {}),
        });

        return { ok: true, snapshot, detectedVersion, versionDriftWarning };
      } catch (error) {
        return { ok: false, errorResult: transportErrorResult(target.id, error, secrets) };
      }
    }

    // API partial fallback
    try {
      const services: Record<string, 'running' | 'stopped' | 'unknown'> = {};
      try {
        const svcRes = await executeCatalogRead({
          transport,
          target,
          commandName: 'v-list-sys-services',
          args: ['json'],
        });
        const svcMap = svcRes.ok ? extractParsedRecord(svcRes, secrets) : undefined;
        if (svcMap) {
          for (const svcName of Object.keys(svcMap).sort()) {
            if (FORBIDDEN_JSON_KEYS.has(svcName) || svcName.length === 0) continue;
            const entry = svcMap[svcName];
            const state =
              entry !== null && typeof entry === 'object'
                ? String((entry as Record<string, unknown>)['STATE'] ?? '').toLowerCase()
                : '';
            services[svcName.slice(0, 64)] =
              state === 'running' ? 'running' : state === 'stopped' ? 'stopped' : 'unknown';
          }
        }
      } catch {
        // Best effort in api-partial mode.
      }

      const domains: Array<{
        user: string;
        domain: string;
        ssl: boolean;
        sslForce: boolean;
        backend: string;
        suspended: boolean;
      }> = [];
      try {
        const usersRes = await executeCatalogRead({
          transport,
          target,
          commandName: 'v-list-users',
          args: ['json'],
        });
        const usersMap = usersRes.ok ? extractParsedRecord(usersRes, secrets) : undefined;
        const users = usersMap
          ? Object.keys(usersMap)
              .filter((u) => validateArgValue('user', u).ok)
              .slice(0, 20)
          : [];
        for (const account of users) {
          const webRes = await executeCatalogRead({
            transport,
            target,
            commandName: 'v-list-web-domains',
            args: [account, 'json'],
          });
          const webMap = webRes.ok ? extractParsedRecord(webRes, secrets) : undefined;
          if (!webMap) continue;
          for (const [domainName, rawEntry] of Object.entries(webMap)) {
            if (FORBIDDEN_JSON_KEYS.has(domainName) || domainName.length === 0) continue;
            const entry =
              rawEntry !== null && typeof rawEntry === 'object'
                ? (rawEntry as Record<string, unknown>)
                : {};
            domains.push({
              user: account.slice(0, 64),
              domain: domainName.slice(0, 255),
              ssl: String(entry['SSL'] ?? '').toLowerCase() === 'yes',
              sslForce: String(entry['SSL_FORCE'] ?? '').toLowerCase() === 'yes',
              backend: String(entry['BACKEND'] ?? entry['TPL'] ?? '').slice(0, 128),
              suspended: String(entry['SUSPENDED'] ?? '').toLowerCase() === 'yes',
            });
          }
        }
        domains.sort((a, b) => a.user.localeCompare(b.user) || a.domain.localeCompare(b.domain));
      } catch {
        // Best effort in api-partial mode.
      }

      const snapshot = fitSnapshotToByteLimit({
        schemaVersion: 1,
        capturedAt,
        targetId: target.id,
        scope: 'api-partial',
        hestiaVersion: detectedVersion,
        services,
        listeningSockets: [],
        sshd: {},
        sysctl: {},
        fail2banJails: {},
        crowdsecBouncers: [],
        domains,
        apt: { pendingUpgrades: null, securityUpgrades: null },
        rebootRequired: null,
      });

      return { ok: true, snapshot, detectedVersion, versionDriftWarning };
    } catch (error) {
      return { ok: false, errorResult: transportErrorResult(target.id, error, secrets) };
    }
  }

  server.registerTool(
    'hestia_host_scorecard',
    {
      title: 'Host Security & Reliability Scorecard',
      description:
        'Compute a deterministic 0-100 posture score and grade across 6 pillars (services, resources, ssh_kernel, firewall_ids, mail_health, patch_posture) using batched SSH probes or graceful api-partial fallback with strictly static remediations.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      annotations: SERVEROPS_READ_ANNOTATIONS,
    },
    async ({ targetId }, ctx) => {
      const resolved = await executor.resolveTargetTransport(targetId, 'hestia_host_scorecard');
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      const findings: ScorecardFinding[] = [];
      const addFinding = (id: ScorecardFindingId, count?: number) => {
        const tpl = SCORECARD_FINDINGS_CATALOG[id];
        findings.push({
          id,
          pillar: tpl.pillar,
          severity: tpl.severity,
          title: tpl.title,
          remediation: tpl.remediation,
          ...(count !== undefined ? { count } : {}),
        });
      };

      const pillars: Record<ScorecardPillarId, ScorecardPillarResult> = {
        services: { status: 'skipped_ssh_required', score: null, maxScore: 20, details: {} },
        resources: { status: 'skipped_ssh_required', score: null, maxScore: 20, details: {} },
        ssh_kernel: { status: 'skipped_ssh_required', score: null, maxScore: 20, details: {} },
        firewall_ids: { status: 'skipped_ssh_required', score: null, maxScore: 15, details: {} },
        mail_health: { status: 'skipped_ssh_required', score: null, maxScore: 10, details: {} },
        patch_posture: { status: 'skipped_ssh_required', score: null, maxScore: 15, details: {} },
      };

      let scope: 'ssh-full' | 'api-partial';
      let effectiveVersion = detectedVersion;

      try {
        await reportToolProgress(ctx, 0, 2, 'Collecting host scorecard signals', secrets);

        if (transport.kind === 'ssh' && transport.runStaticHealthCheck) {
          scope = 'ssh-full';
          const res = await transport.runStaticHealthCheck({
            targetId: target.id,
            checkId: 'host_scorecard_probe',
            timeoutMs: target.policy.timeoutMs,
            maxOutputBytes: Math.min(target.policy.maxOutputBytes, 131_072),
          });
          const redactedStdout = redactText(res.stdout, secrets);
          const sections = parseMarkerSections(redactedStdout);

          await reportToolProgress(ctx, 1, 2, 'Scoring host posture pillars', secrets);

          const verLine = (sections['VERSION'] ?? []).join('\n');
          const verMatch = verLine.match(
            /VERSION=['"]?([0-9]+\.[0-9]+\.[0-9]+[a-zA-Z0-9._-]*)['"]?/,
          );
          if (verMatch?.[1] && !effectiveVersion) {
            effectiveVersion = verMatch[1];
          }

          // 1. Services (max 20)
          const svcMap = parseServicesStatusMap(sections['SERVICES'] ?? [], secrets);
          const mariadbAlive = (sections['MARIADB'] ?? []).some((l) => /alive/i.test(l));
          let svcScore = 20;
          let stoppedCount = 0;
          let svcTotal = 0;
          if (svcMap) {
            const entries = Object.values(svcMap);
            svcTotal = entries.length;
            stoppedCount = entries.filter((s) => s !== 'running').length;
            if (stoppedCount > 0) {
              svcScore -= Math.min(15, stoppedCount * 5);
              addFinding('SERVICES_STOPPED', stoppedCount);
            }
          } else {
            svcScore -= 10;
            addFinding('SERVICES_UNAVAILABLE');
          }
          if (!mariadbAlive) {
            svcScore -= 10;
            addFinding('MARIADB_UNREACHABLE');
          }
          pillars.services = {
            status: 'evaluated',
            score: Math.max(0, svcScore),
            maxScore: 20,
            details: {
              servicesTotal: svcTotal,
              stoppedCount,
              mariadbAlive,
            },
          };

          // 2. Resources (max 20)
          let resScore = 20;
          let diskPct: number | null = null;
          const dfLine = (sections['RESOURCES'] ?? []).find(
            (l) => l.trim().length > 0 && !/^Filesystem\b/i.test(l.trim()),
          );
          if (dfLine) {
            const pctMatch = dfLine.match(/(\d+)%/);
            if (pctMatch?.[1]) {
              diskPct = Number.parseInt(pctMatch[1], 10);
              if (diskPct >= 95) {
                resScore -= 15;
                addFinding('DISK_CRITICAL', diskPct);
              } else if (diskPct >= 85) {
                resScore -= 8;
                addFinding('DISK_HIGH', diskPct);
              }
            }
          }
          let memAvailPct: number | null = null;
          const memRow = (sections['MEMORY'] ?? []).find((l) => /^Mem:/i.test(l.trim()));
          if (memRow) {
            const cols = memRow.trim().split(/\s+/);
            const totalMb = Number(cols[1]);
            const availMb = Number(cols[6] ?? cols[3]);
            if (Number.isFinite(totalMb) && totalMb > 0 && Number.isFinite(availMb)) {
              memAvailPct = Math.round((availMb / totalMb) * 100);
              if (memAvailPct < 10) {
                resScore -= 8;
                addFinding('MEMORY_LOW', memAvailPct);
              }
            }
          }
          const failedUnitsCount = (sections['FAILED_UNITS'] ?? []).filter(
            (l) => l.trim().length > 0,
          ).length;
          if (failedUnitsCount > 0) {
            resScore -= Math.min(10, failedUnitsCount * 5);
            addFinding('SYSTEMD_FAILED_UNITS', failedUnitsCount);
          }
          const rebootRequired = (sections['REBOOT'] ?? []).some((l) =>
            l.includes('REBOOT_REQUIRED=yes'),
          );
          if (rebootRequired) {
            resScore -= 3;
            addFinding('REBOOT_REQUIRED');
          }
          pillars.resources = {
            status: 'evaluated',
            score: Math.max(0, resScore),
            maxScore: 20,
            details: {
              diskUsePct: diskPct,
              memoryAvailablePct: memAvailPct,
              failedUnitsCount,
              rebootRequired,
            },
          };

          // 3. SSH & Kernel Hardening (max 20)
          let sshScore = 20;
          const sshd = parseSshdKv(sections['SSHD'] ?? [], secrets);
          const sysctl = parseSysctlKv(sections['SYSCTL'] ?? [], secrets);
          const ipv6GuardPresent = (sections['IPV6_GUARD'] ?? []).some((l) =>
            l.includes('hestia_ipv6_guard'),
          );
          if (sshd['permitrootlogin']?.toLowerCase() === 'yes') {
            sshScore -= 8;
            addFinding('SSHD_ROOT_LOGIN');
          }
          if (sshd['passwordauthentication']?.toLowerCase() === 'yes') {
            sshScore -= 6;
            addFinding('SSHD_PASSWORD_AUTH');
          }
          const maxAuthTries = parseOptionalInt(sshd['maxauthtries']);
          if (maxAuthTries !== null && maxAuthTries > 6) {
            sshScore -= 3;
            addFinding('SSHD_MAX_AUTH_TRIES', maxAuthTries);
          }
          if (sysctl['net.ipv4.tcp_syncookies'] !== undefined && sysctl['net.ipv4.tcp_syncookies'] !== '1') {
            sshScore -= 4;
            addFinding('SYSCTL_SYNCOOKIES');
          }
          if (sysctl['net.ipv4.conf.all.rp_filter'] === '0') {
            sshScore -= 3;
            addFinding('SYSCTL_RP_FILTER');
          }
          if (sysctl['fs.suid_dumpable'] !== undefined && sysctl['fs.suid_dumpable'] !== '0') {
            sshScore -= 3;
            addFinding('SYSCTL_SUID_DUMPABLE');
          }
          if (!ipv6GuardPresent) {
            sshScore -= 3;
            addFinding('IPV6_GUARD_ABSENT');
          }
          pillars.ssh_kernel = {
            status: 'evaluated',
            score: Math.max(0, sshScore),
            maxScore: 20,
            details: {
              sshdCollectedCount: Object.keys(sshd).length,
              sysctlCollectedCount: Object.keys(sysctl).length,
              ipv6GuardPresent,
            },
          };

          // 4. Firewall & IDS (max 15)
          let fwScore = 15;
          const sockets = parseSocketsList(sections['SOCKETS'] ?? [], secrets);
          const exposedPorts = sockets.filter((s) => {
            const wildcard =
              s.localAddress === '0.0.0.0' ||
              s.localAddress === '[::]' ||
              s.localAddress === '::' ||
              s.localAddress === '*';
            return wildcard && INTERNAL_SENSITIVE_PORTS.has(s.port);
          });
          if (exposedPorts.length > 0) {
            fwScore -= 10;
            addFinding('EXPOSED_INTERNAL_PORTS', exposedPorts.length);
          }
          const fail2banAvailable = !(sections['FAIL2BAN'] ?? []).some((l) =>
            l.includes('FAIL2BAN_UNAVAILABLE'),
          );
          if (!fail2banAvailable) {
            fwScore -= 5;
            addFinding('FAIL2BAN_UNAVAILABLE');
          }
          const csRaw = (sections['CROWDSEC'] ?? []).join('\n').trim();
          const crowdsecInstalled = csRaw.length > 0 && !csRaw.includes('CROWDSEC_NOT_INSTALLED');
          const csBouncers = parseCrowdsecBouncersList(sections['CROWDSEC'] ?? [], secrets);
          const validBouncersCount = csBouncers.filter((b) => b.valid).length;
          if (crowdsecInstalled && validBouncersCount === 0) {
            fwScore -= 3;
            addFinding('CROWDSEC_NO_BOUNCERS');
          }
          const bansRaw = safeJsonParse((sections['BANS'] ?? []).join('\n'));
          const activeBansCount = Array.isArray(bansRaw)
            ? bansRaw.length
            : bansRaw !== null && typeof bansRaw === 'object'
              ? Object.keys(bansRaw as Record<string, unknown>).filter(
                  (k) => !FORBIDDEN_JSON_KEYS.has(k),
                ).length
              : 0;
          pillars.firewall_ids = {
            status: 'evaluated',
            score: Math.max(0, fwScore),
            maxScore: 15,
            details: {
              listeningSocketsCount: sockets.length,
              exposedInternalPortsCount: exposedPorts.length,
              fail2banAvailable,
              crowdsecInstalled,
              validCrowdsecBouncers: validBouncersCount,
              activeBansCount,
            },
          };

          // 5. Mail Health (max 10)
          let mailScore = 10;
          const eximKv = parseKeyValueLines(sections['EXIM'] ?? [], secrets);
          const paniclogBytes = parseOptionalInt(eximKv['paniclog_bytes']) ?? 0;
          const queueCount = parseOptionalInt(eximKv['queue_count']) ?? 0;
          if (paniclogBytes > 0) {
            mailScore -= 6;
            addFinding('EXIM_PANICLOG_NONEMPTY', paniclogBytes);
          }
          if (queueCount >= 100) {
            mailScore -= 6;
            addFinding('EXIM_QUEUE_CRITICAL', queueCount);
          } else if (queueCount >= 20) {
            mailScore -= 3;
            addFinding('EXIM_QUEUE_ELEVATED', queueCount);
          }
          pillars.mail_health = {
            status: 'evaluated',
            score: Math.max(0, mailScore),
            maxScore: 10,
            details: {
              paniclogBytes,
              queueCount,
            },
          };

          // 6. Patch & Version Posture (max 15)
          let patchScore = 15;
          const aptKv = parseKeyValueLines(sections['APT'] ?? [], secrets);
          const aptPending = parseOptionalInt(aptKv['pending']) ?? 0;
          const aptSecurity = parseOptionalInt(aptKv['security']) ?? 0;
          const hasVersionDrift = Boolean(
            versionDriftWarning ||
              (effectiveVersion !== null && effectiveVersion !== target.expectedVersion),
          );
          if (aptSecurity > 0) {
            patchScore -= Math.min(8, aptSecurity >= 5 ? 8 : 5);
            addFinding('APT_SECURITY_UPDATES', aptSecurity);
          }
          if (aptPending >= 20) {
            patchScore -= 3;
            addFinding('APT_PENDING_UPDATES', aptPending);
          }
          if (hasVersionDrift) {
            patchScore -= 4;
            addFinding('HESTIA_VERSION_DRIFT');
          }
          pillars.patch_posture = {
            status: 'evaluated',
            score: Math.max(0, patchScore),
            maxScore: 15,
            details: {
              aptPendingUpgrades: aptPending,
              aptSecurityUpgrades: aptSecurity,
              versionDrift: hasVersionDrift,
            },
          };
        } else {
          // Graceful api-partial fallback
          scope = 'api-partial';
          await reportToolProgress(ctx, 1, 2, 'Scoring API-accessible service posture', secrets);

          let svcScore = 20;
          let svcTotal = 0;
          let stoppedCount = 0;
          try {
            const svcRes = await executeCatalogRead({
              transport,
              target,
              commandName: 'v-list-sys-services',
              args: ['json'],
            });
            const svcMap = svcRes.ok ? extractParsedRecord(svcRes, secrets) : undefined;
            if (svcRes.ok && svcMap) {
              const entries = Object.values(svcMap);
              svcTotal = entries.length;
              for (const svcData of entries) {
                const state =
                  svcData !== null && typeof svcData === 'object'
                    ? String((svcData as Record<string, unknown>)['STATE'] ?? '').toLowerCase()
                    : '';
                if (state !== 'running') {
                  stoppedCount += 1;
                }
              }
              if (stoppedCount > 0) {
                svcScore -= Math.min(20, stoppedCount * 5);
                addFinding('SERVICES_STOPPED', stoppedCount);
              }
            } else {
              svcScore -= 10;
              addFinding('SERVICES_UNAVAILABLE');
            }
          } catch {
            svcScore -= 10;
            addFinding('SERVICES_UNAVAILABLE');
          }

          pillars.services = {
            status: 'evaluated',
            score: Math.max(0, svcScore),
            maxScore: 20,
            details: {
              servicesTotal: svcTotal,
              stoppedCount,
              mariadbAlive: null,
            },
          };
        }

        let totalEarned = 0;
        let totalPossible = 0;
        for (const pillar of Object.values(pillars)) {
          if (pillar.status === 'evaluated' && pillar.score !== null) {
            totalEarned += pillar.score;
            totalPossible += pillar.maxScore;
          }
        }
        const score = totalPossible > 0 ? Math.round((totalEarned / totalPossible) * 100) : 0;
        const grade: 'healthy' | 'degraded' | 'critical' =
          score >= 80 ? 'healthy' : score >= 50 ? 'degraded' : 'critical';

        await reportToolProgress(ctx, 2, 2, 'Completed host scorecard', secrets);

        const textLines: string[] = [];
        if (versionDriftWarning) {
          textLines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        textLines.push(
          `Host Scorecard (${target.id}, scope=${scope}): score=${score}/100, grade=${grade}, findings=${findings.length}`,
        );
        for (const f of findings) {
          textLines.push(`- [${f.severity.toUpperCase()}] ${f.id}: ${f.title} Remediation: ${f.remediation}`);
        }

        return {
          content: [{ type: 'text', text: textLines.join('\n') }],
          structuredContent: {
            ok: true,
            targetId: target.id,
            scope,
            transport: transport.kind,
            detectedVersion: effectiveVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
            score,
            grade,
            pillars,
            findings,
          },
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );

  server.registerTool(
    'hestia_ops_snapshot',
    {
      title: 'Capture Baseline Operations Snapshot',
      description:
        'Capture a compact, redacted baseline operational digest (<= 128 KiB) covering services, listening sockets (without process cmdlines), sshd/sysctl subset, Fail2Ban ban counts (without IP dumps), CrowdSec bouncers, web domain PHP/SSL summary, APT pending counts, and reboot state.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      annotations: SERVEROPS_READ_ANNOTATIONS,
    },
    async ({ targetId }) => {
      const captured = await captureOpsSnapshot(targetId, 'hestia_ops_snapshot');
      if (!captured.ok) {
        return captured.errorResult;
      }

      const { snapshot, detectedVersion, versionDriftWarning } = captured;
      const lines: string[] = [];
      if (versionDriftWarning) {
        lines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
      }
      lines.push(
        `Ops Snapshot (${snapshot.targetId}, scope=${snapshot.scope}): services=${Object.keys(snapshot.services).length}, sockets=${snapshot.listeningSockets.length}, domains=${snapshot.domains.length}, rebootRequired=${String(snapshot.rebootRequired)}`,
      );
      lines.push(JSON.stringify(snapshot, null, 2));

      return {
        content: [{ type: 'text', text: lines.join('\n\n') }],
        structuredContent: {
          ok: true,
          targetId: snapshot.targetId,
          scope: snapshot.scope,
          detectedVersion,
          ...(versionDriftWarning ? { versionDriftWarning } : {}),
          snapshot,
        },
      };
    },
  );

  server.registerTool(
    'hestia_ops_diff',
    {
      title: 'Diff Baseline Operations Snapshots',
      description:
        'Compare a baseline hestia_ops_snapshot against a second snapshot (100% locally with zero network calls) or against a live target capture, classifying changes and regressions as critical, warn, or info.',
      inputSchema: z.object({
        before: z
          .union([OpsSnapshotSchema, z.string()])
          .describe('Baseline snapshot captured by hestia_ops_snapshot.'),
        after: z
          .union([OpsSnapshotSchema, z.string()])
          .optional()
          .describe('Optional post-change snapshot; omit to capture live state via targetId.'),
        targetId: targetIdField,
      }),
      annotations: SERVEROPS_READ_ANNOTATIONS,
    },
    async ({ before, after, targetId }) => {
      if (hasForbiddenJsonKey(before) || hasForbiddenJsonKey(after)) {
        return invalidArgsResult(
          'Snapshot input contains forbidden object property keys (__proto__, constructor, prototype).',
        );
      }

      const serializedSize = Buffer.byteLength(
        JSON.stringify({ before, ...(after !== undefined ? { after } : {}) }),
        'utf8',
      );
      if (serializedSize > OPS_DIFF_MAX_BYTES) {
        return invalidArgsResult(
          `Snapshot diff payload (${serializedSize} bytes) exceeds maximum allowed ${OPS_DIFF_MAX_BYTES} bytes (256 KiB).`,
        );
      }

      const parseSnapshotInput = (
        raw: unknown,
        label: string,
      ): { readonly ok: true; readonly snapshot: OpsSnapshot } | { readonly ok: false; readonly reason: string } => {
        let candidate: unknown = raw;
        if (typeof raw === 'string') {
          const parsedJson = safeJsonParseStrict(raw);
          if (!parsedJson.ok) {
            return {
              ok: false,
              reason: `Invalid ${label} JSON snapshot or forbidden property key detected.`,
            };
          }
          candidate = parsedJson.value;
        }
        if (hasForbiddenJsonKey(candidate)) {
          return {
            ok: false,
            reason: `Snapshot "${label}" contains forbidden property keys.`,
          };
        }
        const validated = OpsSnapshotSchema.safeParse(candidate);
        if (!validated.success) {
          return {
            ok: false,
            reason: `Invalid ${label} snapshot schema: ${validated.error.issues[0]?.message ?? 'validation failed'}`,
          };
        }
        return { ok: true, snapshot: validated.data };
      };

      const parsedBefore = parseSnapshotInput(before, 'before');
      if (!parsedBefore.ok) {
        return invalidArgsResult(parsedBefore.reason);
      }

      let afterSnapshot: OpsSnapshot;
      let mode: 'local' | 'live';
      if (after !== undefined) {
        const parsedAfter = parseSnapshotInput(after, 'after');
        if (!parsedAfter.ok) {
          return invalidArgsResult(parsedAfter.reason);
        }
        afterSnapshot = parsedAfter.snapshot;
        mode = 'local';
      } else {
        const captured = await captureOpsSnapshot(targetId, 'hestia_ops_diff');
        if (!captured.ok) {
          return captured.errorResult;
        }
        afterSnapshot = captured.snapshot;
        mode = 'live';
      }

      const diff = computeOpsDiff(parsedBefore.snapshot, afterSnapshot);
      const lines = [
        `Ops Diff (${mode}, ${parsedBefore.snapshot.targetId} -> ${afterSnapshot.targetId}): changes=${diff.summary.totalChanges}, regressions=${diff.summary.regressionsCount}, critical=${diff.summary.criticalCount}, warn=${diff.summary.warnCount}, info=${diff.summary.infoCount}`,
      ];
      for (const ch of diff.changes) {
        lines.push(`- [${ch.severity.toUpperCase()}${ch.regression ? '/REGRESSION' : ''}] ${ch.message}`);
      }

      return {
        content: [{ type: 'text', text: lines.join('\n') }],
        structuredContent: {
          ok: true,
          mode,
          beforeTargetId: parsedBefore.snapshot.targetId,
          afterTargetId: afterSnapshot.targetId,
          ...diff,
        },
      };
    },
  );
}
