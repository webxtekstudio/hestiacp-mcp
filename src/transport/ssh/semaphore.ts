import { AsyncLocalStorage } from 'node:async_hooks';
import { execFile } from 'node:child_process';

const abortSignalStorage = new AsyncLocalStorage<AbortSignal | undefined>();

/**
 * Runs `fn` with an active AbortSignal bound in AsyncLocalStorage so downstream
 * transport calls can observe cancellation without modifying every intermediate signature.
 */
export function runWithAbortSignal<T>(
  signal: AbortSignal | undefined,
  fn: () => T,
): T {
  if (!signal) {
    return fn();
  }
  return abortSignalStorage.run(signal, fn);
}

/**
 * Returns the AbortSignal bound to the current async execution context, if any.
 */
export function getCurrentAbortSignal(): AbortSignal | undefined {
  return abortSignalStorage.getStore();
}

function createAbortError(message: string): Error {
  const err = new Error(message);
  err.name = 'AbortError';
  (err as NodeJS.ErrnoException).code = 'ABORT_ERR';
  return err;
}

export const DEFAULT_SSH_MAX_CONCURRENT = 4;
export const MAX_SSH_CONCURRENT = 16;
export const DEFAULT_SSH_READ_RETRIES = 1;
export const MAX_SSH_READ_RETRIES = 2;
export const MAX_SSH_QUEUE_LENGTH = 64;
export const MAX_SEMAPHORE_ACQUIRE_TIMEOUT_MS = 120_000;

export interface SshProcessResult {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly truncated?: boolean;
}

export interface SshRunnerOptions {
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
  readonly signal?: AbortSignal;
}

export type SshCommandRunner = (
  file: string,
  args: readonly string[],
  options: SshRunnerOptions,
) => Promise<SshProcessResult>;

interface SemaphoreWaiter {
  readonly resolve: () => void;
  readonly reject: (err: Error) => void;
  readonly cleanup: () => void;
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
 * Resolves after the specified delay in milliseconds, or rejects early if aborted.
 */
export function delayMs(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) {
    return Promise.reject(createAbortError('SSH command aborted during retry backoff.'));
  }
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(createAbortError('SSH command aborted during retry backoff.'));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }
  });
}

/**
 * Bounded per-target concurrency semaphore with acquire timeout, abort support, and close() cleanup.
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

  public acquire(timeoutMs: number, signal?: AbortSignal): Promise<void> {
    if (this.closed) {
      return Promise.reject(new Error(`SSH transport for target "${this.targetId}" is closed.`));
    }
    if (signal?.aborted) {
      return Promise.reject(createAbortError('SSH command aborted before acquiring concurrency slot.'));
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
      let settled = false;
      let timer: ReturnType<typeof setTimeout> | undefined;

      const onAbort = () => {
        if (settled) {
          return;
        }
        settled = true;
        const idx = this.waiters.indexOf(waiter);
        if (idx >= 0) {
          this.waiters.splice(idx, 1);
        }
        cleanup();
        reject(createAbortError('SSH command aborted while waiting for concurrency slot.'));
      };

      const cleanup = () => {
        if (timer !== undefined) {
          clearTimeout(timer);
          timer = undefined;
        }
        signal?.removeEventListener('abort', onAbort);
      };

      const waiter: SemaphoreWaiter = {
        resolve: () => {
          if (settled) {
            return;
          }
          settled = true;
          cleanup();
          resolve();
        },
        reject: (err: Error) => {
          if (settled) {
            return;
          }
          settled = true;
          cleanup();
          reject(err);
        },
        cleanup,
      };

      timer = setTimeout(() => {
        if (settled) {
          return;
        }
        settled = true;
        const idx = this.waiters.indexOf(waiter);
        if (idx >= 0) {
          this.waiters.splice(idx, 1);
        }
        cleanup();
        reject(
          new Error(
            `Timed out waiting for SSH concurrency slot on target "${this.targetId}" after ${acquireTimeoutMs}ms.`,
          ),
        );
      }, acquireTimeoutMs);

      if (signal) {
        signal.addEventListener('abort', onAbort, { once: true });
      }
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
      next.resolve();
      return;
    }
    this.activeCount = Math.max(0, this.activeCount - 1);
  }

  public close(): void {
    this.closed = true;
    while (this.waiters.length > 0) {
      const waiter = this.waiters.shift()!;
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
  readonly signal?: AbortSignal;
  readonly run: (remainingTimeoutMs: number) => Promise<SshProcessResult>;
}

/**
 * Runs an SSH command under the shared semaphore, retrying strictly read-only
 * exit-255 connection drops within the caller's overall deadline budget.
 */
export async function runWithSshRetryPolicy(
  options: RetryPolicyRunOptions,
): Promise<SshProcessResult> {
  const budgetMs =
    Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
      ? Math.trunc(options.timeoutMs)
      : MAX_SEMAPHORE_ACQUIRE_TIMEOUT_MS;
  const deadlineMs = Date.now() + budgetMs;
  const maxRetries = options.allowRetry ? options.readRetries : 0;
  const effectiveSignal = options.signal ?? getCurrentAbortSignal();
  let attempt = 0;

  while (true) {
    const remainingBeforeAcquire = deadlineMs - Date.now();
    if (remainingBeforeAcquire <= 0) {
      throw new Error(`SSH command exceeded deadline budget of ${budgetMs}ms.`);
    }

    await options.semaphore.acquire(remainingBeforeAcquire, effectiveSignal);
    let result: SshProcessResult;
    try {
      const remainingBeforeRun = Math.max(1, deadlineMs - Date.now());
      result = await options.run(remainingBeforeRun);
    } finally {
      options.semaphore.release();
    }

    const canRetry =
      options.allowRetry &&
      attempt < maxRetries &&
      result.exitCode === 255 &&
      !result.truncated &&
      !options.semaphore.isClosed() &&
      !effectiveSignal?.aborted;
    if (!canRetry) {
      return result;
    }

    const backoffMs =
      attempt === 0
        ? 150 + Math.floor(Math.random() * 151)
        : 350 + Math.floor(Math.random() * 251);
    const remainingBeforeBackoff = deadlineMs - Date.now();
    if (remainingBeforeBackoff <= backoffMs) {
      return result;
    }

    attempt += 1;
    await delayMs(backoffMs, effectiveSignal);
    if (effectiveSignal?.aborted) {
      throw createAbortError('SSH command aborted during retry backoff.');
    }
    if (options.semaphore.isClosed()) {
      throw new Error(`SSH transport for target "${options.targetId}" is closed.`);
    }
    if (Date.now() >= deadlineMs) {
      return result;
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

function sanitizeExecFileError(
  error: unknown,
  file: string,
  timeoutMs: number,
  aborted: boolean,
): Error {
  if (aborted) {
    return createAbortError('SSH command aborted.');
  }
  const execErr = error as NodeJS.ErrnoException & {
    killed?: boolean;
    signal?: string | null;
    code?: string | number;
  };
  if (execErr?.name === 'AbortError' || execErr?.code === 'ABORT_ERR') {
    return createAbortError('SSH command aborted.');
  }
  if (execErr?.killed && (execErr?.signal === 'SIGTERM' || execErr?.signal === 'SIGKILL')) {
    return new Error(`SSH command timed out after ${timeoutMs}ms.`);
  }
  const codePart = execErr?.code !== undefined ? ` (${String(execErr.code)})` : '';
  const signalPart = execErr?.signal ? ` [signal=${execErr.signal}]` : '';
  const syscallPart = execErr?.syscall ? ` during ${execErr.syscall}` : '';
  const safeErr = new Error(
    `SSH process execution failed for "${file}"${syscallPart}${codePart}${signalPart}.`,
  );
  if (execErr?.code !== undefined) {
    (safeErr as NodeJS.ErrnoException).code = String(execErr.code);
  }
  return safeErr;
}

const SIGKILL_ESCALATION_GRACE_MS = 1_500;

/**
 * Default OpenSSH command runner using child_process.execFile with shell: false
 * and SIGTERM -> SIGKILL escalation on timeout or abort.
 */
export const defaultSshCommandRunner: SshCommandRunner = (
  file,
  args,
  options,
) => {
  const safeMaxBytes = normalizeMaxBytes(options.maxOutputBytes);
  const effectiveSignal = options.signal ?? getCurrentAbortSignal();
  if (effectiveSignal?.aborted) {
    return Promise.reject(createAbortError('SSH command aborted.'));
  }

  return new Promise((resolve, reject) => {
    let childExited = false;
    let timeoutKillTimer: ReturnType<typeof setTimeout> | undefined;
    let abortKillTimer: ReturnType<typeof setTimeout> | undefined;
    let childRef: ReturnType<typeof execFile> | undefined;

    const hasChildExited = () =>
      childExited || !childRef || childRef.exitCode !== null || childRef.signalCode !== null;

    const clearAbortKillTimer = () => {
      if (abortKillTimer !== undefined) {
        clearTimeout(abortKillTimer);
        abortKillTimer = undefined;
      }
    };

    const forceKillChild = () => {
      if (hasChildExited() || !childRef) {
        return;
      }
      try {
        childRef.kill('SIGKILL');
      } catch {
        // Ignore ESRCH if the process exited concurrently.
      }
    };

    const scheduleAbortForceKill = () => {
      if (hasChildExited() || abortKillTimer !== undefined) {
        return;
      }
      abortKillTimer = setTimeout(forceKillChild, SIGKILL_ESCALATION_GRACE_MS);
      abortKillTimer.unref?.();
    };

    const onAbort = effectiveSignal
      ? () => {
          if (hasChildExited() || !childRef) return;
          try {
            childRef.kill('SIGTERM');
          } catch {
            // Ignore kill race.
          }
          scheduleAbortForceKill();
        }
      : undefined;

    const cleanupTimers = () => {
      if (timeoutKillTimer !== undefined) {
        clearTimeout(timeoutKillTimer);
        timeoutKillTimer = undefined;
      }
      if (hasChildExited()) {
        clearAbortKillTimer();
      }
      if (effectiveSignal && onAbort) {
        effectiveSignal.removeEventListener('abort', onAbort);
      }
    };

    try {
      childRef = execFile(
        file,
        [...args],
        {
          shell: false,
          timeout: options.timeoutMs,
          killSignal: 'SIGTERM',
          maxBuffer: Math.max(safeMaxBytes + 1024, 1024),
          encoding: 'buffer',
          ...(effectiveSignal ? { signal: effectiveSignal } : {}),
        },
        (error, stdoutBuf, stderrBuf) => {
          cleanupTimers();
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

          if (
            effectiveSignal?.aborted ||
            execErr.name === 'AbortError' ||
            execErr.code === 'ABORT_ERR'
          ) {
            scheduleAbortForceKill();
            reject(createAbortError('SSH command aborted.'));
            return;
          }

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

          if (execErr.killed && (execErr.signal === 'SIGTERM' || execErr.signal === 'SIGKILL')) {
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

          reject(
            sanitizeExecFileError(error, file, options.timeoutMs, Boolean(effectiveSignal?.aborted)),
          );
        },
      );

      childRef.once('exit', () => {
        childExited = true;
        clearAbortKillTimer();
      });

      if (effectiveSignal && onAbort) {
        effectiveSignal.addEventListener('abort', onAbort, { once: true });
      }

      if (Number.isFinite(options.timeoutMs) && options.timeoutMs > 0) {
        timeoutKillTimer = setTimeout(
          forceKillChild,
          Math.trunc(options.timeoutMs) + SIGKILL_ESCALATION_GRACE_MS,
        );
        timeoutKillTimer.unref?.();
      }
    } catch (syncError) {
      childExited = true;
      cleanupTimers();
      reject(
        sanitizeExecFileError(syncError, file, options.timeoutMs, Boolean(effectiveSignal?.aborted)),
      );
    }
  });
};
