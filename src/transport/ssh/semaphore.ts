import { execFile } from 'node:child_process';

export const DEFAULT_SSH_MAX_CONCURRENT = 4;
export const MAX_SSH_CONCURRENT = 16;
export const DEFAULT_SSH_READ_RETRIES = 1;
export const MAX_SSH_READ_RETRIES = 2;
export const MAX_SSH_QUEUE_LENGTH = 64;
export const MAX_SEMAPHORE_ACQUIRE_TIMEOUT_MS = 30_000;

export interface SshProcessResult {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly truncated?: boolean;
}

export interface SshRunnerOptions {
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export type SshCommandRunner = (
  file: string,
  args: readonly string[],
  options: SshRunnerOptions,
) => Promise<SshProcessResult>;

interface SemaphoreWaiter {
  readonly resolve: () => void;
  readonly reject: (err: Error) => void;
  readonly timer: ReturnType<typeof setTimeout>;
}

/**
 * Clamps an optional numeric setting to an integer within [min, max].
 */
export function clampInt(
  value: number | undefined,
  fallback: number,
  min: number,
  max: number,
): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    return fallback;
  }
  return Math.max(min, Math.min(max, Math.trunc(value)));
}

/**
 * Resolves after the specified delay in milliseconds.
 */
export function delayMs(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

/**
 * Bounded per-target concurrency semaphore with acquire timeout and close() cleanup.
 */
export class SshConcurrencySemaphore {
  private readonly targetId: string;
  private readonly maxConcurrent: number;
  private activeCount = 0;
  private closed = false;
  private readonly waiters: SemaphoreWaiter[] = [];

  constructor(targetId: string, maxConcurrent: number) {
    this.targetId = targetId;
    this.maxConcurrent = clampInt(
      maxConcurrent,
      DEFAULT_SSH_MAX_CONCURRENT,
      1,
      MAX_SSH_CONCURRENT,
    );
  }

  public isClosed(): boolean {
    return this.closed;
  }

  public acquire(timeoutMs: number): Promise<void> {
    if (this.closed) {
      return Promise.reject(new Error(`SSH transport for target "${this.targetId}" is closed.`));
    }
    if (this.activeCount < this.maxConcurrent) {
      this.activeCount += 1;
      return Promise.resolve();
    }
    if (this.waiters.length >= MAX_SSH_QUEUE_LENGTH) {
      return Promise.reject(
        new Error(
          `SSH concurrency queue limit (${MAX_SSH_QUEUE_LENGTH}) exceeded for target "${this.targetId}".`,
        ),
      );
    }

    const acquireTimeoutMs = Math.max(
      1,
      Math.min(
        Number.isFinite(timeoutMs) ? Math.trunc(timeoutMs) : MAX_SEMAPHORE_ACQUIRE_TIMEOUT_MS,
        MAX_SEMAPHORE_ACQUIRE_TIMEOUT_MS,
      ),
    );

    return new Promise<void>((resolve, reject) => {
      const waiter: SemaphoreWaiter = {
        resolve,
        reject,
        timer: setTimeout(() => {
          const idx = this.waiters.indexOf(waiter);
          if (idx >= 0) {
            this.waiters.splice(idx, 1);
          }
          reject(
            new Error(
              `Timed out waiting for SSH concurrency slot on target "${this.targetId}" after ${acquireTimeoutMs}ms.`,
            ),
          );
        }, acquireTimeoutMs),
      };
      this.waiters.push(waiter);
    });
  }

  public release(): void {
    if (this.closed) {
      this.activeCount = Math.max(0, this.activeCount - 1);
      return;
    }
    const next = this.waiters.shift();
    if (next) {
      clearTimeout(next.timer);
      next.resolve();
      return;
    }
    this.activeCount = Math.max(0, this.activeCount - 1);
  }

  public close(): void {
    this.closed = true;
    while (this.waiters.length > 0) {
      const waiter = this.waiters.shift()!;
      clearTimeout(waiter.timer);
      waiter.reject(
        new Error(
          `SSH transport for target "${this.targetId}" was closed while waiting for an execution slot.`,
        ),
      );
    }
  }
}

export interface RetryPolicyRunOptions {
  readonly semaphore: SshConcurrencySemaphore;
  readonly targetId: string;
  readonly readRetries: number;
  readonly timeoutMs: number;
  readonly allowRetry: boolean;
  readonly run: () => Promise<SshProcessResult>;
}

/**
 * Runs an SSH command under the shared semaphore, retrying strictly read-only
 * exit-255 connection drops with bounded jittered backoff.
 */
export async function runWithSshRetryPolicy(
  options: RetryPolicyRunOptions,
): Promise<SshProcessResult> {
  const maxRetries = options.allowRetry ? options.readRetries : 0;
  let attempt = 0;

  while (true) {
    await options.semaphore.acquire(options.timeoutMs);
    let result: SshProcessResult;
    try {
      result = await options.run();
    } finally {
      options.semaphore.release();
    }

    const canRetry =
      options.allowRetry &&
      attempt < maxRetries &&
      result.exitCode === 255 &&
      !result.truncated &&
      !options.semaphore.isClosed();
    if (!canRetry) {
      return result;
    }

    const backoffMs =
      attempt === 0
        ? 150 + Math.floor(Math.random() * 151)
        : 350 + Math.floor(Math.random() * 251);
    attempt += 1;
    await delayMs(backoffMs);
    if (options.semaphore.isClosed()) {
      throw new Error(`SSH transport for target "${options.targetId}" is closed.`);
    }
  }
}

function normalizeMaxBytes(maxBytes: number): number {
  return Number.isFinite(maxBytes) && maxBytes >= 1 ? Math.trunc(maxBytes) : 1_048_576;
}

function capBuffers(
  stdoutBuf: Buffer,
  stderrBuf: Buffer,
  maxBytes: number,
  forceTruncated = false,
): { readonly stdout: string; readonly stderr: string; readonly truncated: boolean } {
  const safeMaxBytes = normalizeMaxBytes(maxBytes);
  const totalBytes = stdoutBuf.byteLength + stderrBuf.byteLength;
  if (!forceTruncated && totalBytes <= safeMaxBytes) {
    return {
      stdout: stdoutBuf.toString('utf8'),
      stderr: stderrBuf.toString('utf8'),
      truncated: false,
    };
  }

  const stdoutSlice = stdoutBuf.subarray(0, safeMaxBytes);
  const remaining = Math.max(0, safeMaxBytes - stdoutSlice.byteLength);
  const stderrSlice = stderrBuf.subarray(0, remaining);

  return {
    stdout: stdoutSlice.toString('utf8'),
    stderr: stderrSlice.toString('utf8'),
    truncated: true,
  };
}

/**
 * Default OpenSSH command runner using child_process.execFile with shell: false.
 */
export const defaultSshCommandRunner: SshCommandRunner = (
  file,
  args,
  options,
) => {
  const safeMaxBytes = normalizeMaxBytes(options.maxOutputBytes);
  return new Promise((resolve, reject) => {
    execFile(
      file,
      [...args],
      {
        shell: false,
        timeout: options.timeoutMs,
        killSignal: 'SIGTERM',
        maxBuffer: Math.max(safeMaxBytes + 1024, 1024),
        encoding: 'buffer',
      },
      (error, stdoutBuf, stderrBuf) => {
        const out = Buffer.isBuffer(stdoutBuf) ? stdoutBuf : Buffer.from(stdoutBuf ?? '');
        const err = Buffer.isBuffer(stderrBuf) ? stderrBuf : Buffer.from(stderrBuf ?? '');

        if (!error) {
          const capped = capBuffers(out, err, safeMaxBytes, false);
          resolve({
            exitCode: 0,
            stdout: capped.stdout,
            stderr: capped.stderr,
            truncated: capped.truncated,
          });
          return;
        }

        const execErr = error as NodeJS.ErrnoException & {
          killed?: boolean;
          signal?: string | null;
          code?: string | number;
        };

        if (execErr.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') {
          const capped = capBuffers(out, err, safeMaxBytes, true);
          const stderrOverflowed =
            err.byteLength >= safeMaxBytes || (err.byteLength > 0 && out.byteLength === 0);
          resolve({
            exitCode: stderrOverflowed ? 1 : 0,
            stdout: capped.stdout,
            stderr: capped.stderr,
            truncated: true,
          });
          return;
        }

        if (execErr.killed && execErr.signal === 'SIGTERM') {
          reject(new Error(`SSH command timed out after ${options.timeoutMs}ms.`));
          return;
        }

        if (typeof execErr.code === 'number') {
          const capped = capBuffers(out, err, safeMaxBytes, false);
          resolve({
            exitCode: execErr.code,
            stdout: capped.stdout,
            stderr: capped.stderr,
            truncated: capped.truncated,
          });
          return;
        }

        reject(error);
      },
    );
  });
};
