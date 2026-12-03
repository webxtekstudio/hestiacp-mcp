import { isIPv4 } from 'node:net';
import { redactText } from '../../security/redact.js';
import type { ExecutionResult } from '../../transport/types.js';
import {
  FORBIDDEN_JSON_KEYS,
  hasIpv6FirewallGuard,
  parseMarkerSections,
  redactJsonValue,
  safeJsonParse,
} from '../shared.js';

export { hasIpv6FirewallGuard };

export const INTERNAL_SENSITIVE_PORTS = new Set([3306, 5432, 6379, 11211, 9200, 8099]);
export const HARDCODED_DNSBL_ZONES = [
  'zen.spamhaus.org',
  'bl.spamcop.net',
  'b.barracudacentral.org',
] as const;

export interface InodeEntry {
  readonly filesystem: string;
  readonly inodes: number | null;
  readonly iused: number | null;
  readonly ifree: number | null;
  readonly iusePct: number | null;
  readonly mount: string;
}

export interface MountEntry {
  readonly mount: string;
  readonly options: string;
  readonly readOnly: boolean;
}

export interface PsiMetric {
  readonly someAvg10: number | null;
  readonly someAvg60: number | null;
  readonly someAvg300: number | null;
  readonly fullAvg10: number | null;
  readonly fullAvg60: number | null;
  readonly fullAvg300: number | null;
}

export interface PublicPortBinding {
  readonly netid: string;
  readonly localAddress: string;
  readonly port: number;
  readonly process: string;
}

export type RblStatus = 'clean' | 'listed' | 'rate_limited_skipped' | 'unknown';

export interface RblCheckEntry {
  readonly zone: string;
  readonly status: RblStatus;
  readonly answers: readonly string[];
}

export function parseOptionalInt(raw: string | undefined): number | null {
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

export function parseDeepHostDiagnostics(rawStdout: string, secrets: readonly string[]) {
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

export function parseThreatHuntSnapshot(rawStdout: string, secrets: readonly string[]) {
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

export function isPublicCandidateIpv4(ip: string): boolean {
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

export function parseMailDnsResult(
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

export function parseMariaDbHealth(rawStdout: string, secrets: readonly string[]) {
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

export function parseSshdKv(lines: readonly string[], secrets: readonly string[]): Record<string, string> {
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

export function parseSysctlKv(lines: readonly string[], secrets: readonly string[]): Record<string, string> {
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

export function parseSocketsList(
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

export function parseKeyValueLines(lines: readonly string[], secrets: readonly string[]): Record<string, string> {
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

export function parseServicesStatusMap(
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

export function parseCrowdsecBouncersList(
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

export function parseSnapshotDomainsSection(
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
