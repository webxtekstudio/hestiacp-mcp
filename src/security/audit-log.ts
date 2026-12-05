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

export const DEFAULT_MAX_AUDIT_FILE_BYTES = 10 * 1024 * 1024;
export const GENESIS_AUDIT_HASH = '0'.repeat(64);

const DEFAULT_MAX_MEMORY_ENTRIES = 200;
const MAX_DISK_TAIL_READ_BYTES = 1024 * 1024;
const POSIX_GROUP_WORLD_WRITE_MASK = 0o022;
const POSIX_WORLD_WRITE_BIT = 0o002;
const POSIX_STICKY_BIT = 0o1000;
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;
const FORBIDDEN_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const SHA256_HEX_REGEX = /^[a-f0-9]{64}$/;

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
export function verifyAuditLogChain(events: readonly AuditEvent[]): {
  readonly valid: boolean;
  readonly checked: number;
  readonly checkedCount: number;
  readonly brokenAtIndex?: number;
  readonly brokenIndex?: number;
  readonly reason?: string;
} {
  let expectedPrev = GENESIS_AUDIT_HASH;
  for (let i = 0; i < events.length; i += 1) {
    const entry = events[i]!;
    if (typeof entry.prevHash !== 'string' || !SHA256_HEX_REGEX.test(entry.prevHash)) {
      return {
        valid: false,
        checked: i + 1,
        checkedCount: i,
        brokenAtIndex: i,
        brokenIndex: i,
        reason: `Entry ${i} is missing a valid prevHash.`,
      };
    }
    if (typeof entry.entryHash !== 'string' || !SHA256_HEX_REGEX.test(entry.entryHash)) {
      return {
        valid: false,
        checked: i + 1,
        checkedCount: i,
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
    Buffer.byteLength(line, 'utf8'),
    maxFileBytes,
    skipPosixPermissionCheck,
  );
  assertNotSymlinkIfExists(resolvedPath);

  const flags =
    constants.O_WRONLY |
    constants.O_CREAT |
    constants.O_APPEND |
    (constants.O_NOFOLLOW ?? 0);

  const fd = openSync(resolvedPath, flags, 0o600);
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
    writeSync(fd, line, null, 'utf8');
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

function readTailAuditEventsSafely(
  resolvedPath: string,
  skipPosixPermissionCheck: boolean,
): AuditEvent[] {
  assertSafeParentDirectory(resolvedPath, skipPosixPermissionCheck);
  const preStat = assertNotSymlinkIfExists(resolvedPath);
  if (!preStat) {
    return [];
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
      return [];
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

    const events: AuditEvent[] = [];
    for (const line of text.split(/\r?\n/)) {
      const parsed = parseSafeAuditLine(line);
      if (parsed) {
        events.push(parsed);
      }
    }
    return events;
  } finally {
    closeSync(fd);
  }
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
  private lastHash: string = GENESIS_AUDIT_HASH;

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
        const existing = readTailAuditEventsSafely(
          this.filePath,
          this.skipPosixPermissionCheck,
        );
        const tailEvent = existing[existing.length - 1];
        if (tailEvent?.entryHash && SHA256_HEX_REGEX.test(tailEvent.entryHash)) {
          this.lastHash = tailEvent.entryHash;
        }
      } catch {
        // Defer disk validation errors to record() / getRecent() without crashing constructor.
      }
    }
  }

  getFilePath(): string | undefined {
    return this.filePath;
  }

  record(event: AuditEvent): void {
    const clean = sanitizeEvent(event, this.lastHash);
    this.lastHash = clean.entryHash!;
    this.entries.push(clean);
    if (this.entries.length > this.maxMemoryEntries) {
      this.entries.splice(0, this.entries.length - this.maxMemoryEntries);
    }

    if (this.filePath) {
      try {
        appendJsonlLineSafely(
          this.filePath,
          `${JSON.stringify(clean)}\n`,
          this.maxFileBytes,
          this.skipPosixPermissionCheck,
        );
      } catch (error) {
        const redacted = redactError(error);
        this.stderr(`[hestiacp-mcp] Audit log append failed: ${redacted}\n`);
      }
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
