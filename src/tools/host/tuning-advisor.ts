import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { TOOL_OUTPUT_SCHEMAS } from '../../protocol/output-schemas.js';
import { redactText } from '../../security/redact.js';
import { OPS_PROBE_IDS, registerOpsProbes } from '../../transport/ssh/ops-probes.js';
import type { HestiaExecutor } from '../executor.js';
import { reportToolProgress } from '../mcp-context.js';
import {
  parseMarkerSections,
  sshRequiredResult,
  targetIdField,
  transportErrorResult,
  wrapUntrustedOutput,
} from '../shared.js';

registerOpsProbes();

export const HOST_TUNING_TOOL_COUNT = 1;

const TUNING_READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

export type TuningConfidence = 'high' | 'medium' | 'low';

export interface PhpVersionTuningSummary {
  readonly version: string;
  readonly workerCount: number;
  readonly totalRssMb: number;
  readonly avgRssMb: number | null;
  readonly poolCount: number;
  readonly configuredMaxChildren: number | null;
  readonly maxPoolMaxChildren?: number | null;
  readonly maxChildrenHits: number;
  readonly allocatedBudgetMb: number;
  readonly recommendedMaxChildren: number;
  readonly recommendedTotalMaxChildren?: number;
  readonly confidence: TuningConfidence;
}

export interface TuningRecommendation {
  readonly area: 'php_fpm' | 'mariadb' | 'swap' | 'oom' | 'ntp' | 'dovecot';
  readonly severity: 'info' | 'low' | 'medium' | 'high';
  readonly current: string;
  readonly recommended: string;
  readonly confidence: TuningConfidence;
  readonly rationale: string;
  readonly guidance: string;
}

export interface ParsedTuningAdvisor {
  readonly memory: {
    readonly totalMb: number | null;
    readonly availableMb: number | null;
    readonly swapTotalMb: number | null;
    readonly swapUsedMb: number | null;
    readonly swappiness: number | null;
  };
  readonly phpFpm: readonly PhpVersionTuningSummary[];
  readonly sharedPhpBudgetMb: number;
  readonly totalConfiguredPhpRamMb: number;
  readonly phpMemoryOvercommitted: boolean;
  readonly mariadb: {
    readonly configuredBufferPoolMb: number | null;
    readonly recommendedBufferPoolMb: number | null;
    readonly observedDataMb: number | null;
    readonly bufferPoolHitRatioPct: number | null;
    readonly threadsConnected: number | null;
    readonly maxUsedConnections: number | null;
  };
  readonly oom: {
    readonly recentEventsCount: number;
    readonly recentEvents: readonly string[];
  };
  readonly timeSync: {
    readonly ntpEnabled: boolean | null;
    readonly ntpSynchronized: boolean | null;
    readonly timezone: string | null;
    readonly ntpProvider: string | null;
    readonly ntpSource: string | null;
    readonly clockOffsetMs: number | null;
  };
  readonly dovecot: {
    readonly imapMaxUseripConnections: number | null;
    readonly useripExceededHits: number;
  };
  readonly recommendations: readonly TuningRecommendation[];
}

function parseByteSizeToMb(raw: string): number | null {
  const cleaned = raw.trim().replace(/['"]/g, '');
  const match = cleaned.match(/^(\d+(?:\.\d+)?)\s*([KMGT]?)(?:i?B)?$/i);
  if (!match?.[1]) return null;
  const value = Number.parseFloat(match[1]);
  if (!Number.isFinite(value)) return null;
  const unit = (match[2] ?? '').toUpperCase();
  if (unit === 'G') return Math.round(value * 1024);
  if (unit === 'T') return Math.round(value * 1024 * 1024);
  if (unit === 'M') return Math.round(value);
  if (unit === 'K') return Math.round(value / 1024);
  return Math.round(value / (1024 * 1024));
}

function parseMemorySection(
  memLines: readonly string[],
  meminfoLines: readonly string[],
  swappinessLines: readonly string[],
): ParsedTuningAdvisor['memory'] {
  let totalMb: number | null = null;
  let availableMb: number | null = null;
  let swapTotalMb: number | null = null;
  let swapUsedMb: number | null = null;

  for (const raw of memLines) {
    const line = raw.trim();
    if (/^Mem:/i.test(line)) {
      const cols = line.split(/\s+/);
      const t = Number.parseInt(cols[1] ?? '', 10);
      const a = Number.parseInt(cols[6] ?? '', 10);
      if (Number.isFinite(t)) totalMb = t;
      if (Number.isFinite(a)) availableMb = a;
    } else if (/^Swap:/i.test(line)) {
      const cols = line.split(/\s+/);
      const st = Number.parseInt(cols[1] ?? '', 10);
      const su = Number.parseInt(cols[2] ?? '', 10);
      if (Number.isFinite(st)) swapTotalMb = st;
      if (Number.isFinite(su)) swapUsedMb = su;
    }
  }

  if (totalMb === null) {
    for (const raw of meminfoLines) {
      const mTotal = raw.match(/^MemTotal:\s+(\d+)\s+kB/i);
      if (mTotal?.[1]) {
        const kb = Number.parseInt(mTotal[1], 10);
        if (Number.isFinite(kb)) totalMb = Math.round(kb / 1024);
      }
      const mAvail = raw.match(/^MemAvailable:\s+(\d+)\s+kB/i);
      if (mAvail?.[1]) {
        const kb = Number.parseInt(mAvail[1], 10);
        if (Number.isFinite(kb)) availableMb = Math.round(kb / 1024);
      }
    }
  }

  let swappiness: number | null = null;
  for (const raw of swappinessLines) {
    const trimmed = raw.trim();
    if (/^\d+$/.test(trimmed)) {
      swappiness = Number.parseInt(trimmed, 10);
      break;
    }
  }

  return { totalMb, availableMb, swapTotalMb, swapUsedMb, swappiness };
}

function parseSystemdTimespanMs(raw: string): number | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const sign = trimmed.startsWith('-') ? -1 : 1;
  const body = trimmed.replace(/^[+-]/, '').trim();
  if (!body) return null;
  const tokenRegex = /(\d+(?:\.\d+)?)\s*(us|ms|s|min|m|h|d)\b/gi;
  let totalMs = 0;
  let matched = 0;
  const leftover = body.replace(tokenRegex, (_full, numStr: string, unitRaw: string) => {
    const val = Number.parseFloat(numStr);
    if (!Number.isFinite(val)) return _full;
    matched += 1;
    const unit = unitRaw.toLowerCase();
    if (unit === 'us') totalMs += val / 1000;
    else if (unit === 'ms') totalMs += val;
    else if (unit === 's') totalMs += val * 1000;
    else if (unit === 'min' || unit === 'm') totalMs += val * 60_000;
    else if (unit === 'h') totalMs += val * 3_600_000;
    else if (unit === 'd') totalMs += val * 86_400_000;
    return '';
  });
  if (matched === 0 || leftover.trim().length > 0) {
    return null;
  }
  return Number((sign * totalMs).toFixed(3));
}

/**
 * Parses `---TIME---` output including timedatectl, active NTP unit, chronyc tracking, and timesync-status.
 */
function parseTimeSyncSection(lines: readonly string[]): ParsedTuningAdvisor['timeSync'] {
  let ntpEnabled: boolean | null = null;
  let ntpSynchronized: boolean | null = null;
  let timezone: string | null = null;
  let ntpProvider: string | null = null;
  let ntpSource: string | null = null;
  let clockOffsetMs: number | null = null;

  for (const raw of lines) {
    const line = raw.trim();
    if (
      !line ||
      line === 'TIMEDATECTL_UNAVAILABLE' ||
      line === '__CHRONY_TRACKING__' ||
      line === '__TIMESYNC_STATUS__'
    ) {
      continue;
    }

    if (line.startsWith('NTP=')) {
      const val = line.slice('NTP='.length).trim().toLowerCase();
      if (val === 'yes' || val === 'true') ntpEnabled = true;
      else if (val === 'no' || val === 'false') ntpEnabled = false;
    } else if (line.startsWith('NTPSynchronized=')) {
      ntpSynchronized = line.slice('NTPSynchronized='.length).trim().toLowerCase() === 'yes';
    } else if (line.startsWith('Timezone=')) {
      timezone = line.slice('Timezone='.length).trim() || null;
    } else if (line.startsWith('NTP_UNIT=')) {
      ntpProvider = line.slice('NTP_UNIT='.length).trim() || null;
    } else if (/^NTP service:\s*(\S+)/i.test(line)) {
      const m = line.match(/^NTP service:\s*(\S+)/i);
      const svc = m?.[1]?.toLowerCase();
      if (svc === 'active') ntpEnabled = true;
      else if (svc === 'inactive' || svc === 'n/a') ntpEnabled = false;
    } else if (/System clock synchronized:\s*(yes|no)/i.test(line)) {
      ntpSynchronized = /yes/i.test(line);
    } else if (/Time zone:\s*(\S+)/i.test(line)) {
      const tzMatch = line.match(/Time zone:\s*(\S+)/i);
      if (tzMatch?.[1]) timezone = tzMatch[1];
    } else if (/^Reference ID\s*:\s*(.+)$/i.test(line)) {
      if (ntpProvider === null) ntpProvider = 'chrony';
      const m = line.match(/^Reference ID\s*:\s*(.+)$/i);
      const val = m?.[1]?.trim() ?? '';
      const paren = val.match(/\(([^)]+)\)/);
      const candidate = paren?.[1]?.trim() ?? val;
      if (candidate && candidate !== '00000000' && candidate !== '()') {
        ntpSource = candidate;
      }
    } else if (/^System time\s*:\s*([+-]?\d+(?:\.\d+)?)\s+seconds\s+(fast|slow)/i.test(line)) {
      if (ntpProvider === null) ntpProvider = 'chrony';
      const m = line.match(/^System time\s*:\s*([+-]?\d+(?:\.\d+)?)\s+seconds\s+(fast|slow)/i);
      if (m?.[1] && m[2]) {
        const sec = Number.parseFloat(m[1]);
        if (Number.isFinite(sec)) {
          const signedMs = sec * 1000 * (m[2].toLowerCase() === 'slow' ? -1 : 1);
          clockOffsetMs = Number(signedMs.toFixed(3));
        }
      }
    } else if (/^Last offset\s*:\s*([+-]?\d+(?:\.\d+)?)\s+seconds/i.test(line)) {
      if (ntpProvider === null) ntpProvider = 'chrony';
      if (clockOffsetMs === null) {
        const m = line.match(/^Last offset\s*:\s*([+-]?\d+(?:\.\d+)?)\s+seconds/i);
        if (m?.[1]) {
          const sec = Number.parseFloat(m[1]);
          if (Number.isFinite(sec)) {
            clockOffsetMs = Number((sec * 1000).toFixed(3));
          }
        }
      }
    } else if (/^Server:\s*(.+)$/i.test(line)) {
      if (ntpProvider === null) ntpProvider = 'systemd-timesyncd';
      const m = line.match(/^Server:\s*(.+)$/i);
      const val = m?.[1]?.trim() ?? '';
      if (val && val.toLowerCase() !== 'n/a' && val !== '(null)') {
        const paren = val.match(/\(([^)]+)\)/);
        ntpSource = paren?.[1]?.trim() || val;
      }
    } else if (/^Offset:\s*.+/i.test(line)) {
      if (ntpProvider === null) ntpProvider = 'systemd-timesyncd';
      const rawOffset = line.slice(line.indexOf(':') + 1).trim();
      const parsedMs = parseSystemdTimespanMs(rawOffset);
      if (parsedMs !== null) {
        clockOffsetMs = parsedMs;
      }
    }
  }

  return {
    ntpEnabled,
    ntpSynchronized,
    timezone,
    ntpProvider,
    ntpSource,
    clockOffsetMs,
  };
}

/**
 * Pure parser and numeric recommender for `ops.tuning_advisor` probe output.
 */
export function parseTuningAdvisorOutput(
  rawStdout: string,
  secrets: readonly string[] = [],
): ParsedTuningAdvisor {
  const sections = parseMarkerSections(
    redactText(rawStdout, secrets),
    /^---([A-Z0-9_]+)---$/,
  );

  const memory = parseMemorySection(
    sections['MEM'] ?? [],
    sections['MEMINFO'] ?? [],
    sections['SWAPPINESS'] ?? [],
  );

  // MariaDB metrics
  let configuredBufferPoolMb: number | null = null;
  for (const raw of sections['MARIADB_CONFIG'] ?? []) {
    const m = raw.match(/innodb_buffer_pool_size\s*=\s*(.+)$/i);
    if (m?.[1]) {
      const parsed = parseByteSizeToMb(m[1]);
      if (parsed !== null) configuredBufferPoolMb = parsed;
    }
  }

  let observedDataMb: number | null = null;
  for (const raw of sections['MARIADB_DATA_MB'] ?? []) {
    const m = raw.trim().match(/^(\d+)\s+\S+/);
    if (m?.[1]) {
      const mb = Number.parseInt(m[1], 10);
      if (Number.isFinite(mb)) observedDataMb = mb;
    }
  }

  let readRequests: number | null = null;
  let reads: number | null = null;
  let threadsConnected: number | null = null;
  let maxUsedConnections: number | null = null;

  for (const raw of sections['MARIADB_STATUS'] ?? []) {
    const line = raw.trim();
    if (!line) continue;
    let key = '';
    let val = '';
    if (line.includes('|')) {
      const parts = line.split('|').map((p) => p.trim()).filter((p) => p.length > 0);
      if (parts.length >= 2) {
        key = parts[0]!;
        val = parts[1]!;
      }
    } else {
      const parts = line.split(/\s+/);
      if (parts.length >= 2) {
        key = parts[0]!;
        val = parts[1]!;
      }
    }
    if (!key || !val) continue;
    const lower = key.toLowerCase();
    if (lower === 'innodb_buffer_pool_size' && configuredBufferPoolMb === null) {
      configuredBufferPoolMb = parseByteSizeToMb(val);
    } else if (lower === 'innodb_buffer_pool_read_requests' && /^\d+$/.test(val)) {
      readRequests = Number.parseInt(val, 10);
    } else if (lower === 'innodb_buffer_pool_reads' && /^\d+$/.test(val)) {
      reads = Number.parseInt(val, 10);
    } else if (lower === 'threads_connected' && /^\d+$/.test(val)) {
      threadsConnected = Number.parseInt(val, 10);
    } else if (lower === 'max_used_connections' && /^\d+$/.test(val)) {
      maxUsedConnections = Number.parseInt(val, 10);
    }
  }

  const bufferPoolHitRatioPct =
    readRequests !== null && readRequests > 0 && reads !== null
      ? Math.max(0, Math.min(100, Number(((1 - reads / readRequests) * 100).toFixed(2))))
      : null;

  const totalMb = memory.totalMb ?? 2048;
  let recommendedBufferPoolMb: number | null = null;
  if (observedDataMb !== null || configuredBufferPoolMb !== null) {
    const targetDataMb = Math.max(128, Math.ceil((observedDataMb ?? 256) * 1.25));
    const maxCapMb = Math.max(128, Math.floor(totalMb * 0.4));
    const rawRec = Math.min(maxCapMb, targetDataMb);
    recommendedBufferPoolMb = Math.max(128, Math.round(rawRec / 64) * 64);
  }

  // PHP-FPM metrics per version
  const phpByVer = new Map<
    string,
    {
      workerCount: number;
      totalRssKb: number;
      poolCount: number;
      configuredMaxChildren: number | null;
      maxPoolMaxChildren: number | null;
      maxChildrenHits: number;
    }
  >();
  const ensureVer = (ver: string) => {
    let entry = phpByVer.get(ver);
    if (!entry) {
      entry = {
        workerCount: 0,
        totalRssKb: 0,
        poolCount: 0,
        configuredMaxChildren: null,
        maxPoolMaxChildren: null,
        maxChildrenHits: 0,
      };
      phpByVer.set(ver, entry);
    }
    return entry;
  };

  for (const raw of sections['PHP_RSS'] ?? []) {
    const parts = raw.trim().split('|');
    if (parts.length !== 3) continue;
    const verMatch = parts[0]!.match(/php-fpm(\d+\.\d+)/);
    const ver = verMatch?.[1] ?? 'unknown';
    const cnt = Number.parseInt(parts[1]!, 10);
    const sumKb = Number.parseInt(parts[2]!, 10);
    if (!Number.isFinite(cnt) || !Number.isFinite(sumKb)) continue;
    const entry = ensureVer(ver);
    entry.workerCount += cnt;
    entry.totalRssKb += sumKb;
  }

  for (const raw of sections['PHP_POOLS'] ?? []) {
    const line = raw.trim();
    if (!line) continue;
    if (line.startsWith('VERSION_POOLS|')) {
      const parts = line.split('|');
      const ver = parts[1] ?? '';
      const cnt = Number.parseInt(parts[2] ?? '', 10);
      if (ver && Number.isFinite(cnt)) {
        ensureVer(ver).poolCount = cnt;
      }
      continue;
    }
    const maxMatch = line.match(/\/etc\/php\/(\d+\.\d+)\/fpm\/pool\.d\/[^:]+:\s*pm\.max_children\s*=\s*(\d+)/);
    if (maxMatch?.[1] && maxMatch[2]) {
      const val = Number.parseInt(maxMatch[2], 10);
      if (Number.isFinite(val)) {
        const entry = ensureVer(maxMatch[1]);
        entry.configuredMaxChildren = (entry.configuredMaxChildren ?? 0) + val;
        entry.maxPoolMaxChildren = Math.max(entry.maxPoolMaxChildren ?? 0, val);
      }
    }
  }

  for (const raw of sections['PHP_LOG_HITS'] ?? []) {
    const eq = raw.indexOf('=');
    if (eq <= 0) continue;
    const verMatch = raw.slice(0, eq).match(/php(\d+\.\d+)-fpm/);
    const hits = Number.parseInt(raw.slice(eq + 1).trim(), 10);
    if (verMatch?.[1] && Number.isFinite(hits)) {
      ensureVer(verMatch[1]).maxChildrenHits += hits;
    }
  }

  const dbReserveMb = configuredBufferPoolMb ?? recommendedBufferPoolMb ?? Math.round(totalMb * 0.25);
  const osReserveMb = Math.max(384, Math.round(totalMb * 0.15));
  const sharedPhpBudgetMb = Math.max(128, Math.round((totalMb - dbReserveMb - osReserveMb) * 0.8));

  const sortedPhpEntries = [...phpByVer.entries()].sort(([a], [b]) => a.localeCompare(b));
  const totalPhpWeight = sortedPhpEntries.reduce(
    (acc, [, data]) => acc + Math.max(1, data.poolCount || data.workerCount || 1),
    0,
  );

  let rawConfiguredPhpRamMb = 0;
  const phpFloorDetails = new Map<string, { readonly floorRamMb: number; readonly floorExceeded: boolean }>();
  const phpFpm: PhpVersionTuningSummary[] = sortedPhpEntries.map(([version, data]) => {
    const totalRssMb = Number((data.totalRssKb / 1024).toFixed(1));
    const avgRssMb =
      data.workerCount > 0 ? Number((totalRssMb / data.workerCount).toFixed(1)) : null;
    const effectiveAvgMb = avgRssMb && avgRssMb >= 5 ? avgRssMb : 50;
    const effectivePools = Math.max(1, data.poolCount);
    const weight = Math.max(1, data.poolCount || data.workerCount || 1);
    const allocatedBudgetMb =
      totalPhpWeight > 0
        ? Math.max(1, Math.round((sharedPhpBudgetMb * weight) / totalPhpWeight))
        : sharedPhpBudgetMb;
    const perPoolCapacity = Math.floor(allocatedBudgetMb / (effectiveAvgMb * effectivePools));
    const recommendedMaxChildren = Math.max(1, perPoolCapacity);
    const recommendedTotalMaxChildren = recommendedMaxChildren * effectivePools;
    const floorRamMb = Math.round(recommendedTotalMaxChildren * effectiveAvgMb);
    phpFloorDetails.set(version, {
      floorRamMb,
      floorExceeded: floorRamMb > allocatedBudgetMb,
    });
    rawConfiguredPhpRamMb += (data.configuredMaxChildren ?? data.workerCount) * effectiveAvgMb;
    const confidence: TuningConfidence =
      data.workerCount >= 2 && memory.totalMb !== null
        ? 'high'
        : data.poolCount > 0 && memory.totalMb !== null
          ? 'medium'
          : 'low';

    return {
      version,
      workerCount: data.workerCount,
      totalRssMb,
      avgRssMb,
      poolCount: data.poolCount,
      configuredMaxChildren: data.configuredMaxChildren,
      maxPoolMaxChildren: data.maxPoolMaxChildren,
      maxChildrenHits: data.maxChildrenHits,
      allocatedBudgetMb,
      recommendedMaxChildren,
      recommendedTotalMaxChildren,
      confidence,
    };
  });

  const totalConfiguredPhpRamMb = Math.round(rawConfiguredPhpRamMb);
  const phpMemoryOvercommitted = totalConfiguredPhpRamMb > sharedPhpBudgetMb;

  // OOM events
  const oomEvents = (sections['OOM'] ?? [])
    .map((l) => l.trim())
    .filter((l) => l.length > 0);

  // NTP sync
  const timeSync = parseTimeSyncSection(sections['TIME'] ?? []);

  // Dovecot IMAP per-user-IP concurrency
  let imapMaxUseripConnections: number | null = null;
  let useripExceededHits = 0;
  for (const raw of sections['DOVECOT'] ?? []) {
    const line = raw.trim();
    const limitMatch = line.match(/^mail_max_userip_connections\s*=\s*(\d+)/i);
    if (limitMatch?.[1]) {
      const val = Number.parseInt(limitMatch[1], 10);
      if (Number.isFinite(val)) imapMaxUseripConnections = val;
      continue;
    }
    const hitsMatch = line.match(/^USERIP_EXCEEDED_HITS=(\d+)$/);
    if (hitsMatch?.[1]) {
      const val = Number.parseInt(hitsMatch[1], 10);
      if (Number.isFinite(val)) useripExceededHits = val;
    }
  }

  // Concrete recommendations
  const recommendations: TuningRecommendation[] = [];

  for (const php of phpFpm) {
    const effectivePools = Math.max(1, php.poolCount);
    const versionRecTotal = php.recommendedTotalMaxChildren ?? php.recommendedMaxChildren * effectivePools;
    const maxPoolConfigured = php.maxPoolMaxChildren ?? php.configuredMaxChildren;
    const floorInfo = phpFloorDetails.get(php.version);
    const floorNote = floorInfo?.floorExceeded
      ? ` Note: minimum floor of 1 worker/pool (${floorInfo.floorRamMb}MB across ${effectivePools} pool(s)) exceeds proportional allocatedBudget=${php.allocatedBudgetMb}MB.`
      : '';

    if (php.maxChildrenHits > 0) {
      recommendations.push({
        area: 'php_fpm',
        severity: 'high',
        current: `pm.max_children=${php.configuredMaxChildren ?? 'unknown'} total across ${effectivePools} pool(s)${maxPoolConfigured !== null ? ` (maxPool=${maxPoolConfigured})` : ''} (${php.maxChildrenHits} exhaustion hit(s) in php${php.version}-fpm.log)`,
        recommended: `pm.max_children = ${php.recommendedMaxChildren} per pool (~${versionRecTotal} total across ${effectivePools} pool(s), allocatedBudget=${php.allocatedBudgetMb}MB of shared=${sharedPhpBudgetMb}MB, avgRss=${php.avgRssMb ?? 50}MB)`,
        confidence: php.confidence,
        rationale: `PHP ${php.version} workers exhausted pm.max_children ${php.maxChildrenHits} time(s); tuning per-pool template limits against observed worker RSS and total pool count prevents 502/504 stalls without triggering OOM.${floorNote}`,
        guidance: `Update the HestiaCP PHP-FPM backend template under /usr/local/hestia/data/templates/web/php-fpm/ and rebuild domain configs with v-rebuild-web-domains <user>.`,
      });
    } else if (
      (php.configuredMaxChildren !== null && php.configuredMaxChildren > versionRecTotal * 1.5) ||
      (maxPoolConfigured !== null && maxPoolConfigured > php.recommendedMaxChildren * 1.5)
    ) {
      recommendations.push({
        area: 'php_fpm',
        severity: 'medium',
        current: `pm.max_children=${maxPoolConfigured ?? php.configuredMaxChildren} max/pool (${php.configuredMaxChildren} total across ${effectivePools} pool(s) for PHP ${php.version})`,
        recommended: `pm.max_children <= ${php.recommendedMaxChildren} per pool (${versionRecTotal} total across ${effectivePools} pool(s) with RAM headroom)`,
        confidence: php.confidence,
        rationale: `Configured pm.max_children (${php.configuredMaxChildren} total across ${effectivePools} pool(s)) can exceed safe RAM capacity (${php.allocatedBudgetMb}MB allocated of ${sharedPhpBudgetMb}MB shared PHP budget) during traffic spikes.${floorNote}`,
        guidance: `Adjust pm.max_children in your HestiaCP PHP-FPM template and verify with php-fpm${php.version} -t.`,
      });
    } else if (floorInfo?.floorExceeded) {
      recommendations.push({
        area: 'php_fpm',
        severity: 'medium',
        current: `poolCount=${effectivePools} for PHP ${php.version} with allocatedBudget=${php.allocatedBudgetMb}MB`,
        recommended: `pm.max_children = ${php.recommendedMaxChildren} per pool (minimum floor requires ${floorInfo.floorRamMb}MB across ${effectivePools} pool(s))`,
        confidence: php.confidence,
        rationale: `Minimum floor of 1 worker per pool (${floorInfo.floorRamMb}MB) exceeds PHP ${php.version}'s proportional budget (${php.allocatedBudgetMb}MB of ${sharedPhpBudgetMb}MB shared PHP budget); consolidate pools or upgrade host RAM.`,
        guidance: `Consolidate unused PHP ${php.version} domains/pools or increase host RAM.`,
      });
    }
  }

  if (phpMemoryOvercommitted) {
    const existingPhpRecIdx = recommendations.findIndex((r) => r.area === 'php_fpm');
    if (existingPhpRecIdx === -1) {
      recommendations.push({
        area: 'php_fpm',
        severity: 'high',
        current: `totalConfiguredPhpRam=${totalConfiguredPhpRamMb}MB across ${phpFpm.length} PHP version(s) exceeds sharedPhpBudget=${sharedPhpBudgetMb}MB`,
        recommended: `Total configured PHP-FPM max RAM <= ${sharedPhpBudgetMb}MB (reduce pm.max_children proportionally across versions)`,
        confidence: memory.totalMb !== null ? 'high' : 'low',
        rationale: `Combined PHP-FPM configured worker RAM (${totalConfiguredPhpRamMb}MB) exceeds the shared host PHP budget (${sharedPhpBudgetMb}MB after MariaDB ${dbReserveMb}MB and OS ${osReserveMb}MB reserves), risking OOM under concurrent load.`,
        guidance: 'Reduce pm.max_children in /usr/local/hestia/data/templates/web/php-fpm/ per version to fit allocatedBudgetMb and run v-rebuild-web-domains <user>.',
      });
    } else {
      const existing = recommendations[existingPhpRecIdx]!;
      recommendations[existingPhpRecIdx] = {
        ...existing,
        rationale: `${existing.rationale} Aggregate configured PHP RAM (${totalConfiguredPhpRamMb}MB) also exceeds shared PHP budget (${sharedPhpBudgetMb}MB).`,
      };
    }
  }

  if (
    recommendedBufferPoolMb !== null &&
    configuredBufferPoolMb !== null &&
    configuredBufferPoolMb < recommendedBufferPoolMb * 0.75
  ) {
    recommendations.push({
      area: 'mariadb',
      severity: bufferPoolHitRatioPct !== null && bufferPoolHitRatioPct < 99 ? 'high' : 'medium',
      current: `innodb_buffer_pool_size=${configuredBufferPoolMb}MB (data=${observedDataMb ?? 'unknown'}MB, hitRatio=${bufferPoolHitRatioPct ?? 'unknown'}%)`,
      recommended: `innodb_buffer_pool_size=${recommendedBufferPoolMb}M`,
      confidence: observedDataMb !== null ? 'high' : 'medium',
      rationale: 'InnoDB buffer pool is smaller than active dataset footprint, causing extra disk I/O.',
      guidance: 'Set innodb_buffer_pool_size in /etc/mysql/mariadb.conf.d/60-tuning.cnf and restart mariadb during a maintenance window.',
    });
  }

  if (memory.swapTotalMb === 0) {
    recommendations.push({
      area: 'swap',
      severity: oomEvents.length > 0 ? 'high' : 'medium',
      current: 'swapTotal=0MB',
      recommended: totalMb <= 4096 ? '2048MB swapfile + vm.swappiness=10' : '4096MB swapfile + vm.swappiness=10',
      confidence: memory.totalMb !== null ? 'high' : 'low',
      rationale: 'Zero swap removes emergency memory cushion during transient PHP/MariaDB spikes and increases sudden OOM kills.',
      guidance: 'Provision a dedicated swapfile (fallocate/mkswap/swapon) and persist vm.swappiness=10 in /etc/sysctl.d/99-tuning.conf.',
    });
  } else if (memory.swappiness !== null && memory.swappiness > 20) {
    recommendations.push({
      area: 'swap',
      severity: 'low',
      current: `vm.swappiness=${memory.swappiness}`,
      recommended: 'vm.swappiness=10',
      confidence: 'high',
      rationale: 'Lowering swappiness from default 60 keeps MariaDB and PHP-FPM working sets resident in RAM.',
      guidance: 'Set vm.swappiness = 10 in /etc/sysctl.d/99-tuning.conf and apply via sysctl --system.',
    });
  }

  if (oomEvents.length > 0) {
    recommendations.push({
      area: 'oom',
      severity: 'high',
      current: `${oomEvents.length} kernel OOM event(s) in the last 24h`,
      recommended: 'Cap PHP-FPM max_children + verify MariaDB buffer pool + ensure swap headroom',
      confidence: 'high',
      rationale: 'Recent kernel OOM kills correlate directly with memory oversubscription across PHP-FPM and MariaDB.',
      guidance: 'Review hestia_host_journal_read (scope="kernel") and apply the PHP-FPM and swap recommendations above.',
    });
  }

  if (timeSync.ntpSynchronized === false) {
    recommendations.push({
      area: 'ntp',
      severity: 'medium',
      current: `NTPSynchronized=no${timeSync.ntpProvider ? ` (provider=${timeSync.ntpProvider})` : ''}`,
      recommended: 'Enable systemd-timesyncd or chrony NTP synchronization',
      confidence: 'high',
      rationale: 'Unsynchronized host clocks break TLS validation, TOTP/HMAC tokens, backup timestamps, and log correlation.',
      guidance: 'Run timedatectl set-ntp true or install chrony on the host.',
    });
  } else if (timeSync.clockOffsetMs !== null && Math.abs(timeSync.clockOffsetMs) > 500) {
    recommendations.push({
      area: 'ntp',
      severity: 'medium',
      current: `clockOffsetMs=${timeSync.clockOffsetMs}ms${timeSync.ntpProvider ? ` (${timeSync.ntpProvider})` : ''}`,
      recommended: 'Clock offset < 100ms via healthy NTP upstream',
      confidence: 'high',
      rationale: 'Large host clock drift (>500ms) degrades TOTP/HMAC tokens, TLS, and cross-node log correlation.',
      guidance: 'Check chronyc sources -v or timedatectl timesync-status and verify outbound UDP/123 reachability.',
    });
  }

  if (useripExceededHits > 0) {
    const currentLimit = imapMaxUseripConnections ?? 10;
    const recommendedLimit = Math.min(100, Math.max(30, currentLimit + 20));
    recommendations.push({
      area: 'dovecot',
      severity: currentLimit <= 10 ? 'high' : 'medium',
      current: `mail_max_userip_connections=${imapMaxUseripConnections ?? 'unknown'} (${useripExceededHits} rejection(s) in recent dovecot.log)`,
      recommended: `mail_max_userip_connections = ${recommendedLimit} in /etc/dovecot/conf.d/99-hestiacp-imap-limits.conf`,
      confidence: 'high',
      rationale: `Dovecot rejected ${useripExceededHits} IMAP login(s) because multi-device clients behind the same NAT IP exceeded mail_max_userip_connections=${currentLimit}.`,
      guidance: `Create an upgrade-safe drop-in /etc/dovecot/conf.d/99-hestiacp-imap-limits.conf with protocol imap { mail_max_userip_connections = ${recommendedLimit} }, validate with doveconf -n, and run systemctl reload dovecot.`,
    });
  }

  return {
    memory,
    phpFpm,
    sharedPhpBudgetMb,
    totalConfiguredPhpRamMb,
    phpMemoryOvercommitted,
    mariadb: {
      configuredBufferPoolMb,
      recommendedBufferPoolMb,
      observedDataMb,
      bufferPoolHitRatioPct,
      threadsConnected,
      maxUsedConnections,
    },
    oom: {
      recentEventsCount: oomEvents.length,
      recentEvents: oomEvents.slice(0, 10),
    },
    timeSync,
    dovecot: {
      imapMaxUseripConnections,
      useripExceededHits,
    },
    recommendations,
  };
}

/**
 * Registers the read-only `hestia_host_tuning_advisor` host tool.
 */
export function registerHostTuningAdvisorTool(
  server: McpServer,
  executor: HestiaExecutor,
): void {
  server.registerTool(
    'hestia_host_tuning_advisor',
    {
      title: 'Advise Host PHP-FPM, MariaDB & Swap Tuning',
      description:
        'Analyze live PHP-FPM worker RSS and pm.max_children exhaustion, MariaDB InnoDB buffer pool vs dataset size, swap and vm.swappiness, kernel OOM kills, NTP clock sync, and Dovecot IMAP mail_max_userip_connections over SSH to return concrete numeric tuning recommendations.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_host_tuning_advisor,
      annotations: TUNING_READ_ANNOTATIONS,
    },
    async ({ targetId }, ctx) => {
      const resolved = await executor.resolveTargetTransport(
        targetId,
        'hestia_host_tuning_advisor',
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.executeRegisteredProbe) {
        return sshRequiredResult(
          target.id,
          'Host tuning analysis requires an SSH target transport.',
        );
      }

      try {
        await reportToolProgress(ctx, 0, 1, 'Collecting PHP-FPM, MariaDB, memory, and NTP telemetry', secrets);
        const res = await transport.executeRegisteredProbe({
          targetId: target.id,
          probeId: OPS_PROBE_IDS.tuningAdvisor,
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: Math.min(target.policy.maxOutputBytes, 262_144),
        });
        await reportToolProgress(ctx, 1, 1, 'Completed host tuning analysis', secrets);

        const parsed = parseTuningAdvisorOutput(res.stdout, secrets);

        const textLines: string[] = [];
        if (versionDriftWarning) {
          textLines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        const timeExtra = [
          parsed.timeSync.ntpProvider ? `provider=${parsed.timeSync.ntpProvider}` : '',
          parsed.timeSync.clockOffsetMs !== null ? `offsetMs=${parsed.timeSync.clockOffsetMs}` : '',
        ]
          .filter(Boolean)
          .join(', ');
        const dovecotNote =
          parsed.dovecot.imapMaxUseripConnections !== null || parsed.dovecot.useripExceededHits > 0
            ? `, dovecotImapLimit=${parsed.dovecot.imapMaxUseripConnections ?? 'unknown'} (useripHits=${parsed.dovecot.useripExceededHits})`
            : '';
        textLines.push(
          `Host Tuning Advisor (${target.id}): ram=${parsed.memory.totalMb ?? 'unknown'}MB (avail=${parsed.memory.availableMb ?? 'unknown'}MB, swap=${parsed.memory.swapTotalMb ?? 'unknown'}MB, swappiness=${parsed.memory.swappiness ?? 'unknown'}), phpVersions=${parsed.phpFpm.length}, sharedPhpBudget=${parsed.sharedPhpBudgetMb}MB, configuredPhpRam=${parsed.totalConfiguredPhpRamMb}MB, phpOvercommitted=${String(parsed.phpMemoryOvercommitted)}, oom24h=${parsed.oom.recentEventsCount}, ntpSync=${String(parsed.timeSync.ntpSynchronized)}${timeExtra ? ` (${timeExtra})` : ''}${dovecotNote}, recommendations=${parsed.recommendations.length}.`,
        );
        if (parsed.recommendations.length > 0) {
          const recText = parsed.recommendations
            .map(
              (r) =>
                `[${r.severity.toUpperCase()}][${r.area}][confidence=${r.confidence}] current=(${r.current}) -> recommended=(${r.recommended}) | ${r.guidance}`,
            )
            .join('\n');
          textLines.push(wrapUntrustedOutput('tuning-recommendations', recText));
        }

        return {
          content: [{ type: 'text', text: textLines.join('\n\n') }],
          structuredContent: {
            ok: res.ok,
            targetId: target.id,
            ...parsed,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          ...(res.ok ? {} : { isError: true }),
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );
}
