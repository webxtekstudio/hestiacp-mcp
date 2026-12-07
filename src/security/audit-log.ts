import { createHash } from 'node:crypto';
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
  renameSync,
  type Stats,
  writeSync,
} from 'node:fs';
import path from 'node:path';
import type { RiskClass } from '../catalog/types.js';
import { redactError, redactText } from './redact.js';

export type AuditDecision =
  | 'allow'
  | 'deny'
  | 'dry_run'
  | 'confirm_required'
  | 'elicitation_required'
  | 'declined'
  | 'error';

export type AuditRisk = RiskClass | 'unknown';

export interface AuditEvent {
  readonly timestamp: string;
  readonly targetId: string;
  readonly tool: string;
  readonly command: string;
  readonly risk: AuditRisk;
  readonly decision: AuditDecision;
  readonly reasonCode?: string;
  readonly argsHash: string;
  readonly redactedArgs: readonly string[];
  readonly exitCode?: number;
  readonly ok: boolean;
  readonly durationMs: number;
  readonly truncated?: boolean;
  readonly prevHash?: string;
  readonly entryHash?: string;
}

export interface AuditLoggerOptions {
  readonly maxMemoryEntries?: number;
  readonly maxFileBytes?: number;
  readonly filePath?: string;
  readonly skipPosixPermissionCheck?: boolean;
  readonly stderr?: (message: string) => void;
}

export type AuditChainStatus = 'empty' | 'valid_complete' | 'valid_partial' | 'legacy' | 'broken';

export interface AuditChainVerificationResult {
  readonly valid: boolean;
  readonly checked: number;
  readonly checkedCount: number;
  readonly startsAtGenesis: boolean;
  readonly partialChain: boolean;
  readonly status: AuditChainStatus;
  readonly brokenAtIndex?: number;
  readonly brokenIndex?: number;
  readonly reason?: string;
}

export interface AuditSegmentVerificationResult extends AuditChainVerificationResult {
  readonly filePath: string;
  readonly backupPath: string;
  readonly hasBackupSegment: boolean;
  readonly hasActiveSegment: boolean;
  readonly segmentsRead: readonly ('backup' | 'active')[];
  readonly backupEventCount: number;
  readonly activeEventCount: number;
  readonly totalEvents: number;
  readonly events: readonly AuditEvent[];
}

export const DEFAULT_MAX_AUDIT_FILE_BYTES = 10 * 1024 * 1024;
export const GENESIS_AUDIT_HASH = '0'.repeat(64);

const DEFAULT_MAX_MEMORY_ENTRIES = 200;
const MAX_DISK_TAIL_READ_BYTES = 1024 * 1024;
const MAX_AUDIT_SEGMENT_READ_BYTES = 20 * 1024 * 1024;
const POSIX_GROUP_WORLD_WRITE_MASK = 0o022;
const POSIX_WORLD_WRITE_BIT = 0o002;
const POSIX_STICKY_BIT = 0o1000;
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;
const FORBIDDEN_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const SHA256_HEX_REGEX = /^[a-f0-9]{64}$/;

class AuditTailCorruptedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AuditTailCorruptedError';
  }
}

/**
 * Computes a deterministic SHA-256 hex digest over raw command arguments
 * so audit logs can correlate invocations without storing raw secrets.
 */
export function computeArgsHash(args: readonly string[]): string {
  return createHash('sha256').update(JSON.stringify(args)).digest('hex');
}

/**
 * Computes the canonical SHA-256 chain hash for an AuditEvent linked to `prevHash`.
 */
export function computeAuditEntryHash(
  event: Omit<AuditEvent, 'entryHash' | 'prevHash'>,
  prevHash: string,
): string {
  const canonicalPayload = {
    timestamp: event.timestamp,
    targetId: event.targetId,
    tool: event.tool,
    command: event.command,
    risk: event.risk,
    decision: event.decision,
    ...(event.reasonCode !== undefined ? { reasonCode: event.reasonCode } : {}),
    argsHash: event.argsHash,
    redactedArgs: [...event.redactedArgs],
    ...(event.exitCode !== undefined ? { exitCode: event.exitCode } : {}),
    ok: event.ok,
    durationMs: event.durationMs,
    ...(event.truncated !== undefined ? { truncated: event.truncated } : {}),
    prevHash,
  };
  return createHash('sha256').update(JSON.stringify(canonicalPayload), 'utf8').digest('hex');
}

/**
 * Verifies the SHA-256 hash chain across an ordered sequence of AuditEvents.
 */
export function verifyAuditLogChain(events: readonly AuditEvent[]): AuditChainVerificationResult {
  if (events.length === 0) {
    return {
      valid: true,
      checked: 0,
      checkedCount: 0,
      startsAtGenesis: true,
      partialChain: false,
      status: 'empty',
    };
  }

  const allLegacy = events.every(
    (entry) => entry.prevHash === undefined && entry.entryHash === undefined,
  );
  if (allLegacy) {
    return {
      valid: false,
      checked: events.length,
      checkedCount: 0,
      startsAtGenesis: false,
      partialChain: false,
      status: 'legacy',
      reason: 'Audit log entries predate SHA-256 hash chaining (missing prevHash and entryHash).',
    };
  }

  let startsAtGenesis = false;
  let partialChain = false;
  let expectedPrev = GENESIS_AUDIT_HASH;

  for (let i = 0; i < events.length; i += 1) {
    const entry = events[i]!;
    if (typeof entry.prevHash !== 'string' || !SHA256_HEX_REGEX.test(entry.prevHash)) {
      return {
        valid: false,
        checked: i + 1,
        checkedCount: i,
        startsAtGenesis,
        partialChain,
        status: 'broken',
        brokenAtIndex: i,
        brokenIndex: i,
        reason: `Entry ${i} is missing a valid prevHash.`,
      };
    }
    if (i === 0) {
      startsAtGenesis = entry.prevHash === GENESIS_AUDIT_HASH;
      partialChain = !startsAtGenesis;
    }
    if (typeof entry.entryHash !== 'string' || !SHA256_HEX_REGEX.test(entry.entryHash)) {
      return {
        valid: false,
        checked: i + 1,
        checkedCount: i,
        startsAtGenesis,
        partialChain,
        status: 'broken',
        brokenAtIndex: i,
        brokenIndex: i,
        reason: `Entry ${i} is missing a valid entryHash.`,
      };
    }
    if (i > 0 && entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        checked: i + 1,
        checkedCount: i,
        startsAtGenesis,
        partialChain,
        status: 'broken',
        brokenAtIndex: i,
        brokenIndex: i,
        reason: `Entry ${i} prevHash does not match previous entryHash.`,
      };
    }
    const recomputed = computeAuditEntryHash(entry, entry.prevHash);
    if (recomputed !== entry.entryHash) {
      return {
        valid: false,
        checked: i + 1,
        checkedCount: i,
        startsAtGenesis,
        partialChain,
        status: 'broken',
        brokenAtIndex: i,
        brokenIndex: i,
        reason: `Entry ${i} entryHash mismatch (tampered or corrupted record).`,
      };
    }
    expectedPrev = entry.entryHash;
  }

  return {
    valid: true,
    checked: events.length,
    checkedCount: events.length,
    startsAtGenesis,
    partialChain,
    status: startsAtGenesis ? 'valid_complete' : 'valid_partial',
  };
}

/**
 * Validates that a configured audit log path is non-empty and free of NUL or control characters.
 */
export function validateAuditLogPath(rawPath: string): string {
  const trimmed = rawPath.trim();
  if (trimmed.length === 0) {
    throw new Error('HESTIACP_AUDIT_LOG path must not be empty.');
  }
  if (CONTROL_CHAR_REGEX.test(trimmed)) {
    throw new Error('HESTIACP_AUDIT_LOG path must not contain NUL or control characters.');
  }
  return path.resolve(trimmed);
}

function assertNotSymlinkIfExists(resolvedPath: string): Stats | undefined {
  try {
    const stat = lstatSync(resolvedPath);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw new Error('Audit log target exists and is not a regular non-symlink file.');
    }
    return stat;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException | undefined)?.code;
    if (code === 'ENOENT') {
      return undefined;
    }
    throw error;
  }
}

function assertSafeParentDirectory(
  resolvedPath: string,
  skipPosixPermissionCheck: boolean,
): void {
  const parentDir = path.dirname(resolvedPath);
  const parentStat = lstatSync(parentDir);
  if (parentStat.isSymbolicLink() || !parentStat.isDirectory()) {
    throw new Error('Audit log parent directory must be a regular non-symlink directory.');
  }
  if (!skipPosixPermissionCheck && process.platform !== 'win32') {
    const mode = parentStat.mode;
    if ((mode & POSIX_WORLD_WRITE_BIT) !== 0 && (mode & POSIX_STICKY_BIT) === 0) {
      throw new Error(
        `Audit log parent directory permissions are too open (${(mode & 0o777).toString(8)}); world-writable without sticky bit is disallowed.`,
      );
    }
  }
}

function rotateAuditLogIfNeeded(
  resolvedPath: string,
  incomingBytes: number,
  maxFileBytes: number,
  skipPosixPermissionCheck: boolean,
): void {
  const currentStat = assertNotSymlinkIfExists(resolvedPath);
  if (!currentStat) {
    return;
  }
  if (!skipPosixPermissionCheck && process.platform !== 'win32') {
    if ((currentStat.mode & POSIX_GROUP_WORLD_WRITE_MASK) !== 0) {
      throw new Error(
        `Audit log file permissions are too open (${(currentStat.mode & 0o777).toString(8)}); group/world write is disallowed.`,
      );
    }
  }
  if (currentStat.size > 0 && currentStat.size + incomingBytes > maxFileBytes) {
    const backupPath = `${resolvedPath}.1`;
    assertSafeParentDirectory(backupPath, skipPosixPermissionCheck);
    assertNotSymlinkIfExists(backupPath);
    renameSync(resolvedPath, backupPath);
  }
}

function appendJsonlLineSafely(
  resolvedPath: string,
  line: string,
  maxFileBytes: number,
  skipPosixPermissionCheck: boolean,
): void {
  assertSafeParentDirectory(resolvedPath, skipPosixPermissionCheck);
  rotateAuditLogIfNeeded(
    resolvedPath,
    Buffer.byteLength(line, 'utf8') + 1,
    maxFileBytes,
    skipPosixPermissionCheck,
  );
  assertNotSymlinkIfExists(resolvedPath);

  const baseFlags =
    constants.O_CREAT |
    constants.O_APPEND |
    (constants.O_NOFOLLOW ?? 0);

  let fd: number;
  let canReadFd = true;
  try {
    fd = openSync(resolvedPath, constants.O_RDWR | baseFlags, 0o600);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException | undefined)?.code;
    if (code === 'EACCES' || code === 'EPERM') {
      fd = openSync(resolvedPath, constants.O_WRONLY | baseFlags, 0o600);
      canReadFd = false;
    } else {
      throw error;
    }
  }

  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) {
      throw new Error('Audit log file descriptor is not a regular file.');
    }
    if (!skipPosixPermissionCheck && process.platform !== 'win32') {
      if ((stat.mode & POSIX_GROUP_WORLD_WRITE_MASK) !== 0) {
        throw new Error(
          `Audit log file permissions are too open (${(stat.mode & 0o777).toString(8)}); group/world write is disallowed.`,
        );
      }
    }
    let lineToWrite = line;
    if (canReadFd && stat.size > 0) {
      let lastByteRead = 0;
      const lastByte = Buffer.alloc(1);
      try {
        lastByteRead = readSync(fd, lastByte, 0, 1, stat.size - 1);
      } catch {
        // Degrade to direct append if tail newline inspection fails.
        lastByteRead = 0;
      }
      if (lastByteRead === 1 && lastByte[0] !== 0x0a) {
        const tailStart = Math.max(0, stat.size - MAX_DISK_TAIL_READ_BYTES);
        const tailLen = stat.size - tailStart;
        const tailBuf = Buffer.alloc(tailLen);
        let tailRead = 0;
        while (tailRead < tailLen) {
          const r = readSync(fd, tailBuf, tailRead, tailLen - tailRead, tailStart + tailRead);
          if (r <= 0) break;
          tailRead += r;
        }
        let tailText = tailBuf.subarray(0, tailRead).toString('utf8');
        if (tailStart > 0) {
          const firstNl = tailText.indexOf('\n');
          if (firstNl < 0) {
            throw new AuditTailCorruptedError(
              'Active audit log tail line exceeds inspection window without a terminating newline.',
            );
          }
          tailText = tailText.slice(firstNl + 1);
        }
        const lastNl = tailText.lastIndexOf('\n');
        const trailingSegment = lastNl >= 0 ? tailText.slice(lastNl + 1) : tailText;
        const trailingParsed = parseSafeAuditLine(trailingSegment);
        if (
          trailingSegment.trim().length > 0 &&
          (!trailingParsed ||
            typeof trailingParsed.entryHash !== 'string' ||
            !SHA256_HEX_REGEX.test(trailingParsed.entryHash))
        ) {
          throw new AuditTailCorruptedError(
            'Active audit log ends with a torn or malformed JSONL line; suspending disk appends.',
          );
        }
        lineToWrite = `\n${line}`;
      }
    }
    const buf = Buffer.from(lineToWrite, 'utf8');
    let offset = 0;
    while (offset < buf.length) {
      const written = writeSync(fd, buf, offset, buf.length - offset);
      if (written <= 0) {
        throw new Error('Failed to write full audit log line to disk.');
      }
      offset += written;
    }
  } finally {
    closeSync(fd);
  }
}

function parseSafeAuditLine(line: string): AuditEvent | undefined {
  const trimmed = line.trim();
  if (trimmed.length === 0) {
    return undefined;
  }
  try {
    const parsed: unknown = JSON.parse(trimmed, (key, value: unknown) => {
      if (FORBIDDEN_JSON_KEYS.has(key)) {
        throw new Error(`Forbidden JSON key "${key}"`);
      }
      return value;
    });
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return undefined;
    }
    const rec = parsed as Record<string, unknown>;
    if (
      typeof rec['timestamp'] !== 'string' ||
      typeof rec['targetId'] !== 'string' ||
      typeof rec['tool'] !== 'string' ||
      typeof rec['command'] !== 'string' ||
      typeof rec['argsHash'] !== 'string' ||
      !Array.isArray(rec['redactedArgs']) ||
      typeof rec['ok'] !== 'boolean' ||
      typeof rec['durationMs'] !== 'number'
    ) {
      return undefined;
    }
    return parsed as AuditEvent;
  } catch {
    return undefined;
  }
}

function readTailTextSafely(
  resolvedPath: string,
  skipPosixPermissionCheck: boolean,
): { readonly exists: boolean; readonly text: string } {
  assertSafeParentDirectory(resolvedPath, skipPosixPermissionCheck);
  const preStat = assertNotSymlinkIfExists(resolvedPath);
  if (!preStat) {
    return { exists: false, text: '' };
  }
  if (!skipPosixPermissionCheck && process.platform !== 'win32') {
    if ((preStat.mode & POSIX_GROUP_WORLD_WRITE_MASK) !== 0) {
      throw new Error(
        `Audit log file permissions are too open (${(preStat.mode & 0o777).toString(8)}); group/world write is disallowed.`,
      );
    }
  }
  if (preStat.size === 0) {
    return { exists: true, text: '' };
  }

  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0);
  const fd = openSync(resolvedPath, flags);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) {
      throw new Error('Audit log file descriptor is not a regular file.');
    }
    if (!skipPosixPermissionCheck && process.platform !== 'win32') {
      if ((stat.mode & POSIX_GROUP_WORLD_WRITE_MASK) !== 0) {
        throw new Error(
          `Audit log file permissions are too open (${(stat.mode & 0o777).toString(8)}); group/world write is disallowed.`,
        );
      }
    }
    if (stat.size === 0) {
      return { exists: true, text: '' };
    }

    const startOffset = Math.max(0, stat.size - MAX_DISK_TAIL_READ_BYTES);
    const bytesToRead = stat.size - startOffset;
    const buffer = Buffer.alloc(bytesToRead);
    let totalRead = 0;
    while (totalRead < bytesToRead) {
      const read = readSync(fd, buffer, totalRead, bytesToRead - totalRead, startOffset + totalRead);
      if (read <= 0) {
        break;
      }
      totalRead += read;
    }

    let text = buffer.subarray(0, totalRead).toString('utf8');
    if (startOffset > 0) {
      const firstNewline = text.indexOf('\n');
      text = firstNewline >= 0 ? text.slice(firstNewline + 1) : '';
    }
    return { exists: true, text };
  } finally {
    closeSync(fd);
  }
}

function readTailAuditEventsSafely(
  resolvedPath: string,
  skipPosixPermissionCheck: boolean,
): AuditEvent[] {
  const { exists, text } = readTailTextSafely(resolvedPath, skipPosixPermissionCheck);
  if (!exists || text.length === 0) {
    return [];
  }
  const events: AuditEvent[] = [];
  for (const line of text.split(/\r?\n/)) {
    const parsed = parseSafeAuditLine(line);
    if (parsed) {
      events.push(parsed);
    }
  }
  return events;
}

type TailHashInspection =
  | { readonly kind: 'missing' }
  | { readonly kind: 'empty' }
  | { readonly kind: 'valid'; readonly entryHash: string }
  | { readonly kind: 'corrupted'; readonly reason: string };

function inspectTailHashForInit(
  resolvedPath: string,
  skipPosixPermissionCheck: boolean,
): TailHashInspection {
  const { exists, text } = readTailTextSafely(resolvedPath, skipPosixPermissionCheck);
  if (!exists) {
    return { kind: 'missing' };
  }
  const nonEmptyLines = text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  if (nonEmptyLines.length === 0) {
    return { kind: 'empty' };
  }
  const lastLine = nonEmptyLines[nonEmptyLines.length - 1]!;
  const parsed = parseSafeAuditLine(lastLine);
  if (!parsed) {
    return {
      kind: 'corrupted',
      reason: 'Last non-empty audit log line is malformed or truncated JSON.',
    };
  }
  if (typeof parsed.entryHash !== 'string' || !SHA256_HEX_REGEX.test(parsed.entryHash)) {
    return {
      kind: 'corrupted',
      reason: 'Last audit log entry is missing a valid SHA-256 entryHash.',
    };
  }
  return { kind: 'valid', entryHash: parsed.entryHash };
}

interface SegmentSnapshot {
  readonly exists: boolean;
  readonly content: string;
  readonly stat?: Stats;
}

function readFullSegmentSafely(
  resolvedPath: string,
  skipPosixPermissionCheck: boolean,
): SegmentSnapshot {
  const preStat = assertNotSymlinkIfExists(resolvedPath);
  if (!preStat) {
    return { exists: false, content: '' };
  }
  if (!skipPosixPermissionCheck && process.platform !== 'win32') {
    if ((preStat.mode & POSIX_GROUP_WORLD_WRITE_MASK) !== 0) {
      throw new Error(
        `Audit log file permissions are too open (${(preStat.mode & 0o777).toString(8)}); group/world write is disallowed.`,
      );
    }
  }

  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0);
  const fd = openSync(resolvedPath, flags);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) {
      throw new Error('Audit log file descriptor is not a regular file.');
    }
    if (!skipPosixPermissionCheck && process.platform !== 'win32') {
      if ((stat.mode & POSIX_GROUP_WORLD_WRITE_MASK) !== 0) {
        throw new Error(
          `Audit log file permissions are too open (${(stat.mode & 0o777).toString(8)}); group/world write is disallowed.`,
        );
      }
    }
    if (stat.size > MAX_AUDIT_SEGMENT_READ_BYTES) {
      throw new Error(
        `Audit log file exceeds maximum safe read size (${stat.size} > ${MAX_AUDIT_SEGMENT_READ_BYTES} bytes).`,
      );
    }
    if (stat.size === 0) {
      return { exists: true, content: '', stat };
    }

    const buffer = Buffer.alloc(stat.size);
    let totalRead = 0;
    while (totalRead < stat.size) {
      const read = readSync(fd, buffer, totalRead, stat.size - totalRead, totalRead);
      if (read <= 0) {
        break;
      }
      totalRead += read;
    }
    return {
      exists: true,
      content: buffer.subarray(0, totalRead).toString('utf8'),
      stat,
    };
  } finally {
    closeSync(fd);
  }
}

function statsMatch(a: Stats | undefined, b: Stats | undefined): boolean {
  if (!a && !b) {
    return true;
  }
  if (!a || !b) {
    return false;
  }
  return a.ino === b.ino && a.size === b.size && a.mtimeMs === b.mtimeMs;
}

/**
 * Reads and verifies both the rotated backup segment (`${filePath}.1`, if present)
 * and the active audit log segment (`filePath`) using pre/post stat consistency checks
 * (retrying once if rotated mid-read) and strict JSONL line parsing.
 */
export function verifyAuditLogSegments(
  filePath: string,
  options: { readonly skipPosixPermissionCheck?: boolean } = {},
): AuditSegmentVerificationResult {
  const resolvedPath = validateAuditLogPath(filePath);
  const backupPath = `${resolvedPath}.1`;
  const skipPerm = options.skipPosixPermissionCheck ?? false;
  assertSafeParentDirectory(resolvedPath, skipPerm);

  let backupSnap: SegmentSnapshot = { exists: false, content: '' };
  let activeSnap: SegmentSnapshot = { exists: false, content: '' };
  let consistent = false;

  for (let attempt = 0; attempt < 2; attempt += 1) {
    const preBackupStat = assertNotSymlinkIfExists(backupPath);
    const preActiveStat = assertNotSymlinkIfExists(resolvedPath);
    backupSnap = readFullSegmentSafely(backupPath, skipPerm);
    activeSnap = readFullSegmentSafely(resolvedPath, skipPerm);
    const postBackupStat = assertNotSymlinkIfExists(backupPath);
    const postActiveStat = assertNotSymlinkIfExists(resolvedPath);

    if (
      statsMatch(preBackupStat, postBackupStat) &&
      statsMatch(preActiveStat, postActiveStat) &&
      statsMatch(preBackupStat, backupSnap.stat) &&
      statsMatch(preActiveStat, activeSnap.stat)
    ) {
      consistent = true;
      break;
    }
  }

  const segmentsRead: Array<'backup' | 'active'> = [];
  if (backupSnap.exists) {
    segmentsRead.push('backup');
  }
  if (activeSnap.exists) {
    segmentsRead.push('active');
  }

  if (!consistent) {
    return {
      valid: false,
      checked: 0,
      checkedCount: 0,
      startsAtGenesis: false,
      partialChain: false,
      status: 'broken',
      reason: 'Audit log rotated or changed concurrently during verification.',
      filePath: resolvedPath,
      backupPath,
      hasBackupSegment: backupSnap.exists,
      hasActiveSegment: activeSnap.exists,
      segmentsRead,
      backupEventCount: 0,
      activeEventCount: 0,
      totalEvents: 0,
      events: [],
    };
  }

  const events: AuditEvent[] = [];
  let backupEventCount = 0;
  let activeEventCount = 0;

  const segmentEntries: Array<{
    readonly label: 'backup' | 'active';
    readonly snap: SegmentSnapshot;
  }> = [
    { label: 'backup', snap: backupSnap },
    { label: 'active', snap: activeSnap },
  ];

  for (const { label, snap } of segmentEntries) {
    if (!snap.exists || snap.content.length === 0) {
      continue;
    }
    const rawLines = snap.content.split(/\r?\n/);
    for (let i = 0; i < rawLines.length; i += 1) {
      const trimmed = rawLines[i]!.trim();
      if (trimmed.length === 0) {
        continue;
      }
      const parsed = parseSafeAuditLine(trimmed);
      if (!parsed) {
        const failedIndex = events.length;
        const firstPrevHash = events[0]?.prevHash;
        const startsAtGenesis =
          typeof firstPrevHash === 'string' && firstPrevHash === GENESIS_AUDIT_HASH;
        const partialChain =
          typeof firstPrevHash === 'string' &&
          SHA256_HEX_REGEX.test(firstPrevHash) &&
          !startsAtGenesis;
        return {
          valid: false,
          checked: failedIndex + 1,
          checkedCount: failedIndex,
          startsAtGenesis,
          partialChain,
          status: 'broken',
          brokenAtIndex: failedIndex,
          brokenIndex: failedIndex,
          reason: `Malformed or truncated JSONL entry in ${label} segment at line ${i + 1}.`,
          filePath: resolvedPath,
          backupPath,
          hasBackupSegment: backupSnap.exists,
          hasActiveSegment: activeSnap.exists,
          segmentsRead,
          backupEventCount,
          activeEventCount,
          totalEvents: events.length,
          events,
        };
      }
      events.push(parsed);
      if (label === 'backup') {
        backupEventCount += 1;
      } else {
        activeEventCount += 1;
      }
    }
  }

  const chainResult = verifyAuditLogChain(events);
  return {
    ...chainResult,
    filePath: resolvedPath,
    backupPath,
    hasBackupSegment: backupSnap.exists,
    hasActiveSegment: activeSnap.exists,
    segmentsRead,
    backupEventCount,
    activeEventCount,
    totalEvents: events.length,
    events,
  };
}

function sanitizeEvent(event: AuditEvent, prevHash: string): AuditEvent {
  const baseEvent = {
    timestamp: event.timestamp,
    targetId: event.targetId,
    tool: event.tool,
    command: event.command,
    risk: event.risk,
    decision: event.decision,
    ...(event.reasonCode !== undefined ? { reasonCode: event.reasonCode } : {}),
    argsHash: event.argsHash,
    redactedArgs: event.redactedArgs.map((arg) => redactText(arg)),
    ...(event.exitCode !== undefined ? { exitCode: event.exitCode } : {}),
    ok: event.ok,
    durationMs: event.durationMs,
    ...(event.truncated !== undefined ? { truncated: event.truncated } : {}),
  };
  const entryHash = computeAuditEntryHash(baseEvent, prevHash);
  return {
    ...baseEvent,
    prevHash,
    entryHash,
  };
}

/**
 * Bounded in-memory audit ring buffer with hash-chained, rotating, symlink-safe JSONL disk persistence.
 */
export class AuditLogger {
  private readonly maxMemoryEntries: number;
  private readonly maxFileBytes: number;
  private readonly filePath?: string;
  private readonly skipPosixPermissionCheck: boolean;
  private readonly stderr: (message: string) => void;
  private readonly entries: AuditEvent[] = [];
  private memoryLastHash: string = GENESIS_AUDIT_HASH;
  private diskLastHash: string = GENESIS_AUDIT_HASH;
  private diskHashInitialized = false;
  private degraded = false;
  private diskWritesSuspended = false;
  private droppedDiskEvents = 0;

  constructor(options: AuditLoggerOptions = {}) {
    const rawMax = options.maxMemoryEntries ?? DEFAULT_MAX_MEMORY_ENTRIES;
    this.maxMemoryEntries =
      Number.isFinite(rawMax) && rawMax >= 1 ? Math.floor(rawMax) : DEFAULT_MAX_MEMORY_ENTRIES;
    const rawMaxFileBytes = options.maxFileBytes ?? DEFAULT_MAX_AUDIT_FILE_BYTES;
    this.maxFileBytes =
      Number.isFinite(rawMaxFileBytes) && rawMaxFileBytes >= 128
        ? Math.floor(rawMaxFileBytes)
        : DEFAULT_MAX_AUDIT_FILE_BYTES;
    this.filePath =
      options.filePath !== undefined ? validateAuditLogPath(options.filePath) : undefined;
    this.skipPosixPermissionCheck = options.skipPosixPermissionCheck ?? false;
    this.stderr = options.stderr ?? ((message: string) => process.stderr.write(message));

    if (this.filePath) {
      try {
        this.initializeDiskHash(true);
      } catch (error) {
        this.degraded = true;
        this.diskHashInitialized = false;
        this.stderr(
          `[hestiacp-mcp] Audit log initialization degraded (${redactError(error)}); tail hash inspection will be retried before disk write.\n`,
        );
      }
    } else {
      this.diskHashInitialized = true;
    }
  }

  private initializeDiskHash(syncMemoryHash: boolean): void {
    if (!this.filePath) {
      this.diskHashInitialized = true;
      return;
    }
    const activeInspection = inspectTailHashForInit(
      this.filePath,
      this.skipPosixPermissionCheck,
    );
    if (activeInspection.kind === 'valid') {
      this.diskLastHash = activeInspection.entryHash;
      if (syncMemoryHash) {
        this.memoryLastHash = activeInspection.entryHash;
      }
      this.diskHashInitialized = true;
      this.degraded = false;
      this.diskWritesSuspended = false;
      return;
    }
    if (activeInspection.kind === 'corrupted') {
      this.degraded = true;
      this.diskWritesSuspended = true;
      this.diskHashInitialized = false;
      this.stderr(
        `[hestiacp-mcp] Audit log initialization degraded (${activeInspection.reason}); suspending disk appends until corrupted tail is recovered.\n`,
      );
      return;
    }

    const backupInspection = inspectTailHashForInit(
      `${this.filePath}.1`,
      this.skipPosixPermissionCheck,
    );
    if (backupInspection.kind === 'valid') {
      this.diskLastHash = backupInspection.entryHash;
      if (syncMemoryHash) {
        this.memoryLastHash = backupInspection.entryHash;
      }
      this.diskHashInitialized = true;
      this.degraded = false;
      this.diskWritesSuspended = false;
      return;
    }
    if (backupInspection.kind === 'corrupted') {
      this.degraded = true;
      this.diskWritesSuspended = true;
      this.diskHashInitialized = false;
      this.stderr(
        `[hestiacp-mcp] Audit log backup segment initialization degraded (${backupInspection.reason}); suspending disk appends until recovered.\n`,
      );
      return;
    }

    this.diskLastHash = GENESIS_AUDIT_HASH;
    this.diskHashInitialized = true;
    this.degraded = false;
    this.diskWritesSuspended = false;
  }

  private pushMemoryEntry(entry: AuditEvent): void {
    this.entries.push(entry);
    if (this.entries.length > this.maxMemoryEntries) {
      this.entries.splice(0, this.entries.length - this.maxMemoryEntries);
    }
  }

  getFilePath(): string | undefined {
    return this.filePath;
  }

  isDegraded(): boolean {
    return this.degraded;
  }

  isDiskWritesSuspended(): boolean {
    return this.diskWritesSuspended;
  }

  getDroppedDiskEventCount(): number {
    return this.droppedDiskEvents;
  }

  private recordInMemoryGapDropped(
    event: AuditEvent,
    stderrReason: string,
    prefix = 'Audit log append failed',
  ): void {
    const memClean = sanitizeEvent(event, this.memoryLastHash);
    this.memoryLastHash = memClean.entryHash!;
    this.pushMemoryEntry(memClean);
    this.droppedDiskEvents += 1;
    this.stderr(
      `[hestiacp-mcp] ${prefix} (droppedDiskEvents=${this.droppedDiskEvents}): ${stderrReason}\n`,
    );
  }

  private persistGapEntry(droppedCount: number, extraArgs: readonly string[] = []): void {
    if (!this.filePath) {
      return;
    }
    const gapArgs = [`droppedEvents=${droppedCount}`, ...extraArgs];
    const gapEvent = sanitizeEvent(
      {
        timestamp: new Date().toISOString(),
        targetId: 'system',
        tool: 'audit_logger',
        command: 'audit_gap',
        risk: 'system',
        decision: 'error',
        reasonCode: 'AUDIT_LOG_GAP',
        argsHash: computeArgsHash(gapArgs),
        redactedArgs: gapArgs,
        ok: false,
        durationMs: 0,
      },
      this.diskLastHash,
    );
    appendJsonlLineSafely(
      this.filePath,
      `${JSON.stringify(gapEvent)}\n`,
      this.maxFileBytes,
      this.skipPosixPermissionCheck,
    );
    this.diskLastHash = gapEvent.entryHash!;
    this.droppedDiskEvents = 0;

    // Replace unpersisted trailing in-memory events with the persisted AUDIT_LOG_GAP entry
    // so memory and disk remain aligned on event sequence and chain hashes.
    const removeCount = Math.min(droppedCount, this.entries.length);
    if (removeCount > 0) {
      this.entries.splice(this.entries.length - removeCount, removeCount);
    }
    this.pushMemoryEntry(gapEvent);
    this.memoryLastHash = gapEvent.entryHash!;

    this.stderr(
      `[hestiacp-mcp] Audit log disk persistence recovered after ${droppedCount} dropped disk event(s).\n`,
    );
  }

  /**
   * Preserves any damaged active audit segment (quarantining to `.corrupted.<ts>`),
   * restores `diskLastHash` from the last verified prefix entry (or backup `.1` / genesis),
   * and writes a chained `AUDIT_LOG_GAP` marker before resuming disk appends.
   */
  recoverCorruptedTail(): {
    readonly recovered: boolean;
    readonly quarantinePath?: string;
    readonly lastVerifiedHash?: string;
    readonly reason?: string;
  } {
    if (!this.filePath) {
      this.degraded = false;
      this.diskWritesSuspended = false;
      this.diskHashInitialized = true;
      return { recovered: true, lastVerifiedHash: this.diskLastHash };
    }

    try {
      assertSafeParentDirectory(this.filePath, this.skipPosixPermissionCheck);
      const activeInspection = inspectTailHashForInit(
        this.filePath,
        this.skipPosixPermissionCheck,
      );
      if (activeInspection.kind === 'valid') {
        this.diskLastHash = activeInspection.entryHash;
        this.diskWritesSuspended = false;
        this.degraded = false;
        this.diskHashInitialized = true;
        if (this.droppedDiskEvents > 0) {
          this.persistGapEntry(this.droppedDiskEvents);
        } else {
          this.memoryLastHash = activeInspection.entryHash;
        }
        return { recovered: true, lastVerifiedHash: this.diskLastHash };
      }

      let lastVerifiedHash = GENESIS_AUDIT_HASH;
      const backupInspection = inspectTailHashForInit(
        `${this.filePath}.1`,
        this.skipPosixPermissionCheck,
      );
      if (backupInspection.kind === 'valid') {
        lastVerifiedHash = backupInspection.entryHash;
      }

      let quarantinePath: string | undefined;
      if (activeInspection.kind === 'corrupted') {
        const snap = readFullSegmentSafely(this.filePath, this.skipPosixPermissionCheck);
        if (snap.exists) {
          const rawLines = snap.content.split(/\r?\n/);
          const validPrefix: AuditEvent[] = [];
          for (const rawLine of rawLines) {
            const trimmed = rawLine.trim();
            if (trimmed.length === 0) continue;
            const parsed = parseSafeAuditLine(trimmed);
            if (
              !parsed ||
              typeof parsed.entryHash !== 'string' ||
              !SHA256_HEX_REGEX.test(parsed.entryHash)
            ) {
              break;
            }
            validPrefix.push(parsed);
          }
          if (validPrefix.length > 0) {
            const chainCheck = verifyAuditLogChain(validPrefix);
            const verifiedCount = chainCheck.valid
              ? validPrefix.length
              : (chainCheck.checkedCount ?? 0);
            if (verifiedCount > 0) {
              lastVerifiedHash = validPrefix[verifiedCount - 1]!.entryHash!;
            }
          }

          let candidate = `${this.filePath}.corrupted.${Date.now()}`;
          let suffix = 1;
          while (assertNotSymlinkIfExists(candidate) !== undefined) {
            candidate = `${this.filePath}.corrupted.${Date.now()}-${suffix}`;
            suffix += 1;
          }
          assertSafeParentDirectory(candidate, this.skipPosixPermissionCheck);
          renameSync(this.filePath, candidate);
          quarantinePath = candidate;
        }
      } else if (backupInspection.kind === 'corrupted') {
        let candidate = `${this.filePath}.1.corrupted.${Date.now()}`;
        let suffix = 1;
        while (assertNotSymlinkIfExists(candidate) !== undefined) {
          candidate = `${this.filePath}.1.corrupted.${Date.now()}-${suffix}`;
          suffix += 1;
        }
        assertSafeParentDirectory(candidate, this.skipPosixPermissionCheck);
        renameSync(`${this.filePath}.1`, candidate);
        quarantinePath = candidate;
      }

      this.diskLastHash = lastVerifiedHash;
      this.diskWritesSuspended = false;
      this.degraded = false;
      this.diskHashInitialized = true;

      if (quarantinePath || this.droppedDiskEvents > 0) {
        this.persistGapEntry(
          this.droppedDiskEvents,
          quarantinePath ? [`quarantined=${path.basename(quarantinePath)}`] : [],
        );
      } else {
        this.memoryLastHash = lastVerifiedHash;
      }

      return {
        recovered: true,
        ...(quarantinePath !== undefined ? { quarantinePath } : {}),
        lastVerifiedHash: this.diskLastHash,
      };
    } catch (error) {
      return {
        recovered: false,
        reason: redactError(error),
      };
    }
  }

  record(event: AuditEvent): void {
    if (!this.filePath) {
      const memClean = sanitizeEvent(event, this.memoryLastHash);
      this.memoryLastHash = memClean.entryHash!;
      this.pushMemoryEntry(memClean);
      return;
    }

    try {
      if (!this.diskHashInitialized && !this.diskWritesSuspended) {
        this.initializeDiskHash(false);
      }

      if (this.diskWritesSuspended) {
        this.recordInMemoryGapDropped(
          event,
          'disk writes suspended while audit segment tail is corrupted',
          'Audit log append suspended',
        );
        return;
      }

      if (this.droppedDiskEvents > 0) {
        this.persistGapEntry(this.droppedDiskEvents);
      }

      const diskClean = sanitizeEvent(event, this.diskLastHash);
      appendJsonlLineSafely(
        this.filePath,
        `${JSON.stringify(diskClean)}\n`,
        this.maxFileBytes,
        this.skipPosixPermissionCheck,
      );
      this.diskLastHash = diskClean.entryHash!;
      this.pushMemoryEntry(diskClean);
      this.memoryLastHash = diskClean.entryHash!;
    } catch (error) {
      if (error instanceof AuditTailCorruptedError) {
        this.degraded = true;
        this.diskWritesSuspended = true;
        this.diskHashInitialized = false;
      }
      this.recordInMemoryGapDropped(event, redactError(error));
    }
  }

  getRecent(limit?: number): readonly AuditEvent[] {
    if (limit === undefined || !Number.isFinite(limit)) {
      return [...this.entries];
    }
    const clamped = Math.max(0, Math.floor(limit));
    if (clamped === 0) {
      return [];
    }
    if (this.entries.length >= clamped || !this.filePath) {
      return this.entries.slice(-clamped);
    }

    try {
      const diskEvents = readTailAuditEventsSafely(
        this.filePath,
        this.skipPosixPermissionCheck,
      );
      if (diskEvents.length >= this.entries.length) {
        return diskEvents.slice(-clamped);
      }
    } catch {
      // Fall back to in-memory ring buffer if disk read fails.
    }

    return this.entries.slice(-clamped);
  }
}
