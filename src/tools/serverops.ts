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

export const SERVEROPS_TOOL_COUNT = 7;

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
const FLEET_MATRIX_CONCURRENCY = 4;
const SECONDS_PER_DAY = 86_400;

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

/**
 * Registers deep SRE, threat-hunting, mail deliverability, vhost HTTP probing,
 * database health, fleet matrix, and audit log inspection tools.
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
    async ({ domain, checkRbl, ip, targetId }) => {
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
    async ({ domain, user, maxDomains, targetId }) => {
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
      if (transport.kind !== 'ssh' || !transport.probeVhostHttp) {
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

      const results = await runWithConcurrency(
        domainsToProbe,
        VHOST_PROBE_CONCURRENCY,
        async (targetDomain) => {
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

            const httpCode =
              typeof parsed?.['httpCode'] === 'number' ? parsed['httpCode'] : 0;
            const latencyMs =
              typeof parsed?.['latencyMs'] === 'number' ? parsed['latencyMs'] : null;
            const hasFatalError = parsed?.['hasFatalError'] === true;
            const hasDbConnectionError = parsed?.['hasDbConnectionError'] === true;
            const cmsErrorMarkers = Array.isArray(parsed?.['cmsErrorMarkers'])
              ? parsed['cmsErrorMarkers'].map((m) => String(m))
              : [];

            const healthy =
              probeRes.ok &&
              httpCode >= 200 &&
              httpCode < 400 &&
              !hasFatalError &&
              !hasDbConnectionError;

            const stderrNote = redactText(probeRes.stderr, secrets).trim();
            return {
              domain: targetDomain,
              healthy,
              httpCode,
              latencyMs,
              hasFatalError,
              hasDbConnectionError,
              cmsErrorMarkers,
              ...(!probeRes.ok && stderrNote.length > 0 ? { error: stderrNote } : {}),
            };
          } catch (error) {
            return {
              domain: targetDomain,
              healthy: false,
              httpCode: 0,
              latencyMs: null,
              hasFatalError: false,
              hasDbConnectionError: false,
              cmsErrorMarkers: [] as string[],
              error: redactError(error, secrets),
            };
          }
        },
      );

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
    async ({ targetIds }) => {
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

            let servicesTotal: number | null = null;
            let servicesRunning: number | null = null;
            const stoppedServices: string[] = [];
            let servicesOk = false;

            try {
              const svcRes = await executeCatalogRead({
                transport,
                target,
                commandName: 'v-list-sys-services',
                args: ['json'],
              });
              const svcMap = svcRes.ok ? extractParsedRecord(svcRes, secrets) : undefined;
              if (svcRes.ok && svcMap) {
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

            let activeBansCount: number | null = null;
            let bansOk = false;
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

            const reachable = servicesOk || bansOk || detectedVersion !== null;
            const versionDrift = Boolean(
              versionDriftWarning ||
                (detectedVersion !== null && detectedVersion !== target.expectedVersion),
            );

            return {
              targetId: target.id,
              reachable,
              transport: transport.kind,
              detectedVersion,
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
          }
        },
      );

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
}
