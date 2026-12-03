import { createHash } from 'node:crypto';
import { closeSync, constants, fstatSync, lstatSync, openSync, writeSync } from 'node:fs';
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
}

export interface AuditLoggerOptions {
  readonly maxMemoryEntries?: number;
  readonly filePath?: string;
  readonly skipPosixPermissionCheck?: boolean;
  readonly stderr?: (message: string) => void;
}

const DEFAULT_MAX_MEMORY_ENTRIES = 200;
const POSIX_GROUP_WORLD_WRITE_MASK = 0o022;
const POSIX_WORLD_WRITE_BIT = 0o002;
const POSIX_STICKY_BIT = 0o1000;
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;

/**
 * Computes a deterministic SHA-256 hex digest over raw command arguments
 * so audit logs can correlate invocations without storing raw secrets.
 */
export function computeArgsHash(args: readonly string[]): string {
  return createHash('sha256').update(JSON.stringify(args)).digest('hex');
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

function assertNotSymlinkIfExists(resolvedPath: string): void {
  try {
    const stat = lstatSync(resolvedPath);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw new Error('Audit log target exists and is not a regular non-symlink file.');
    }
  } catch (error) {
    const code = (error as NodeJS.ErrnoException | undefined)?.code;
    if (code === 'ENOENT') {
      return;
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

function appendJsonlLineSafely(
  resolvedPath: string,
  line: string,
  skipPosixPermissionCheck: boolean,
): void {
  assertSafeParentDirectory(resolvedPath, skipPosixPermissionCheck);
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

function sanitizeEvent(event: AuditEvent): AuditEvent {
  return {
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
}

/**
 * Bounded in-memory audit ring buffer with optional symlink-safe JSONL disk persistence.
 */
export class AuditLogger {
  private readonly maxMemoryEntries: number;
  private readonly filePath?: string;
  private readonly skipPosixPermissionCheck: boolean;
  private readonly stderr: (message: string) => void;
  private readonly entries: AuditEvent[] = [];

  constructor(options: AuditLoggerOptions = {}) {
    const rawMax = options.maxMemoryEntries ?? DEFAULT_MAX_MEMORY_ENTRIES;
    this.maxMemoryEntries =
      Number.isFinite(rawMax) && rawMax >= 1 ? Math.floor(rawMax) : DEFAULT_MAX_MEMORY_ENTRIES;
    this.filePath =
      options.filePath !== undefined ? validateAuditLogPath(options.filePath) : undefined;
    this.skipPosixPermissionCheck = options.skipPosixPermissionCheck ?? false;
    this.stderr = options.stderr ?? ((message: string) => process.stderr.write(message));
  }

  getFilePath(): string | undefined {
    return this.filePath;
  }

  record(event: AuditEvent): void {
    const clean = sanitizeEvent(event);
    this.entries.push(clean);
    if (this.entries.length > this.maxMemoryEntries) {
      this.entries.splice(0, this.entries.length - this.maxMemoryEntries);
    }

    if (this.filePath) {
      try {
        appendJsonlLineSafely(
          this.filePath,
          `${JSON.stringify(clean)}\n`,
          this.skipPosixPermissionCheck,
        );
      } catch (error) {
        const redacted = redactError(error);
        this.stderr(`[hestiacp-mcp] Audit log append failed: ${redacted}\n`);
      }
    }
  }

  getRecent(limit?: number): readonly AuditEvent[] {
    if (limit === undefined) {
      return [...this.entries];
    }
    if (!Number.isFinite(limit)) {
      return [...this.entries];
    }
    const clamped = Math.max(0, Math.floor(limit));
    if (clamped === 0) {
      return [];
    }
    return this.entries.slice(-clamped);
  }
}
