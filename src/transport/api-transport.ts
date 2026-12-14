import { getHestiaExitCode } from '../catalog/exit-codes.js';
import { getCommand } from '../catalog/query.js';
import type { ApiTargetConfig } from '../config/env.js';
import { isDomainAllowedByScope, isUserAllowedByScope } from '../security/policy.js';
import { collectTargetSecrets, redactError, redactText } from '../security/redact.js';
import type { DiagnosticLogId } from '../security/types.js';
import { validateArgValue } from '../security/validators.js';
import { clampInt, delayMs, getCurrentAbortSignal } from './ssh/semaphore.js';
import type {
  DiagnosticLogRequest,
  ExecutionRequest,
  ExecutionResult,
  HestiaTransport,
} from './types.js';

const MAX_HESTIA_API_ARGS = 13;
const UNSAFE_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
export const DEFAULT_API_MAX_CONCURRENT = 4;
export const MAX_API_CONCURRENT = 16;
export const MAX_API_QUEUE_LENGTH = 64;
export const DEFAULT_API_READ_RETRIES = 1;
export const MAX_API_READ_RETRIES = 2;
const MAX_API_SEMAPHORE_ACQUIRE_TIMEOUT_MS = 120_000;
const RETRYABLE_HTTP_STATUSES = new Set([502, 503, 504]);

export interface ApiTransportOptions {
  readonly maxConcurrent?: number;
  readonly readRetries?: number;
}

export interface ApiTailLogRequest {
  readonly targetId?: string;
  readonly logId: DiagnosticLogId;
  readonly lines?: number;
  readonly domain?: string;
  readonly user?: string;
  readonly timeoutMs?: number;
  readonly maxOutputBytes?: number;
}

interface ApiSemaphoreWaiter {
  readonly resolve: () => void;
  readonly reject: (err: Error) => void;
  readonly cleanup: () => void;
}

function createApiAbortError(message: string): Error {
  const err = new Error(message);
  err.name = 'AbortError';
  (err as NodeJS.ErrnoException).code = 'ABORT_ERR';
  return err;
}

class ApiConcurrencySemaphore {
  private readonly targetId: string;
  private readonly maxConcurrent: number;
  private activeCount = 0;
  private closed = false;
  private readonly waiters: ApiSemaphoreWaiter[] = [];

  constructor(targetId: string, maxConcurrent: number) {
    this.targetId = targetId;
    this.maxConcurrent = clampInt(
      maxConcurrent,
      DEFAULT_API_MAX_CONCURRENT,
      1,
      MAX_API_CONCURRENT,
    );
  }

  public acquire(timeoutMs: number, signal?: AbortSignal): Promise<void> {
    if (this.closed) {
      return Promise.reject(
        new Error(`HestiaCP API transport for target "${this.targetId}" is closed.`),
      );
    }
    if (signal?.aborted) {
      return Promise.reject(
        createApiAbortError('HestiaCP API request aborted before acquiring concurrency slot.'),
      );
    }
    if (this.activeCount < this.maxConcurrent) {
      this.activeCount += 1;
      return Promise.resolve();
    }
    if (this.waiters.length >= MAX_API_QUEUE_LENGTH) {
      return Promise.reject(
        new Error(
          `HestiaCP API concurrency queue limit (${MAX_API_QUEUE_LENGTH}) exceeded for target "${this.targetId}".`,
        ),
      );
    }

    const acquireTimeoutMs = Math.max(
      1,
      Math.min(
        Number.isFinite(timeoutMs) ? Math.trunc(timeoutMs) : MAX_API_SEMAPHORE_ACQUIRE_TIMEOUT_MS,
        MAX_API_SEMAPHORE_ACQUIRE_TIMEOUT_MS,
      ),
    );

    return new Promise((resolve, reject) => {
      let settled = false;
      const cleanup = () => {
        clearTimeout(timer);
        signal?.removeEventListener('abort', onAbort);
      };
      const removeWaiter = () => {
        const idx = this.waiters.indexOf(waiter);
        if (idx >= 0) {
          this.waiters.splice(idx, 1);
        }
      };
      const onAbort = () => {
        if (settled) return;
        settled = true;
        cleanup();
        removeWaiter();
        reject(createApiAbortError('HestiaCP API request aborted while waiting in queue.'));
      };
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        cleanup();
        removeWaiter();
        reject(
          new Error(
            `Timed out after ${acquireTimeoutMs}ms waiting for HestiaCP API concurrency slot on target "${this.targetId}".`,
          ),
        );
      }, acquireTimeoutMs);

      const waiter: ApiSemaphoreWaiter = {
        resolve: () => {
          if (settled) return;
          settled = true;
          cleanup();
          resolve();
        },
        reject: (err: Error) => {
          if (settled) return;
          settled = true;
          cleanup();
          reject(err);
        },
        cleanup,
      };

      signal?.addEventListener('abort', onAbort, { once: true });
      this.waiters.push(waiter);
    });
  }

  public release(): void {
    while (this.waiters.length > 0) {
      const next = this.waiters.shift();
      if (!next) continue;
      if (this.closed) {
        next.reject(
          new Error(`HestiaCP API transport for target "${this.targetId}" is closed.`),
        );
        continue;
      }
      next.resolve();
      return;
    }
    this.activeCount = Math.max(0, this.activeCount - 1);
  }

  public close(): void {
    if (this.closed) return;
    this.closed = true;
    const pending = this.waiters.splice(0, this.waiters.length);
    for (const waiter of pending) {
      waiter.reject(
        new Error(`HestiaCP API transport for target "${this.targetId}" is closed.`),
      );
    }
  }
}

export class UnsafeJsonKeyError extends Error {
  constructor(key: string) {
    super(`Rejected unsafe JSON property key "${key}".`);
    this.name = 'UnsafeJsonKeyError';
  }
}

/**
 * Error thrown when an HTTP 2xx HestiaCP API response lacks a valid numeric Hestia-Exit-Code header.
 */
export class MissingHestiaExitCodeError extends Error {
  constructor(status: number, rawHeader: string | null) {
    const detail = rawHeader === null ? 'missing' : 'malformed';
    super(
      `Missing or malformed Hestia-Exit-Code header on HTTP 2xx response (status ${status}, header ${detail}).`,
    );
    this.name = 'MissingHestiaExitCodeError';
  }
}

function isLoopbackHostname(hostname: string): boolean {
  const normalized = hostname.toLowerCase();
  return (
    normalized === '127.0.0.1' ||
    normalized === 'localhost' ||
    normalized === '::1' ||
    normalized === '[::1]'
  );
}

function getBlockedApiHostReason(rawApiUrl: string, hostname: string): string | undefined {
  if (/^[a-z][a-z0-9+.-]*:\/\/(?:[^/?#@]*@)?\[[^\]]*%[^\]]*\]/i.test(rawApiUrl) || hostname.includes('%')) {
    return 'IPv6 zone IDs are not permitted in HestiaCP API URL.';
  }
  const clean = hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (
    /^169\.254\.\d{1,3}\.\d{1,3}$/.test(clean) ||
    clean === '100.100.100.200' ||
    /^::ffff:(?:169\.254\.\d{1,3}\.\d{1,3}|a9fe:[0-9a-f]{1,4})$/i.test(clean) ||
    clean === 'fd00:ec2::254' ||
    /^fe[89ab][0-9a-f]:/i.test(clean)
  ) {
    return `HestiaCP API URL host "${clean}" is a blocked cloud metadata or link-local address.`;
  }
  return undefined;
}

/**
 * Validates a HestiaCP API URL (HTTPS or loopback-only HTTP when opted in,
 * no embedded credentials, no query string or fragment, no cloud metadata or zoned IPv6 hosts).
 */
export function validateHestiaApiUrl(apiUrl: string, allowInsecureHttp: boolean): string {
  const rawTrimmed = String(apiUrl ?? '').trim();
  const preBlocked = getBlockedApiHostReason(rawTrimmed, '');
  if (preBlocked) {
    throw new Error(preBlocked);
  }

  let parsed: URL;
  try {
    parsed = new URL(rawTrimmed);
  } catch {
    throw new Error('Invalid HestiaCP API URL.');
  }

  if (parsed.username || parsed.password) {
    throw new Error('HestiaCP API URL must not embed credentials.');
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`Unsupported HestiaCP API URL protocol: ${parsed.protocol}`);
  }

  const hostBlocked = getBlockedApiHostReason(rawTrimmed, parsed.hostname);
  if (hostBlocked) {
    throw new Error(hostBlocked);
  }

  if (parsed.protocol === 'http:') {
    if (!allowInsecureHttp || !isLoopbackHostname(parsed.hostname)) {
      throw new Error(
        'Insecure HTTP HestiaCP API URL is only permitted for loopback hosts (127.0.0.1, localhost, ::1) when allowInsecureHttp is enabled.',
      );
    }
  }

  parsed.search = '';
  parsed.hash = '';
  return parsed.toString().replace(/\/+$/, '');
}

/**
 * Strips credentials, query parameters, and fragments from an API URL for redacted display.
 */
export function sanitizeApiUrlForDisplay(apiUrl: string): string {
  try {
    const parsed = new URL(apiUrl);
    parsed.username = '';
    parsed.password = '';
    parsed.search = '';
    parsed.hash = '';
    return parsed.toString().replace(/\/+$/, '');
  } catch {
    return '[REDACTED_URL]';
  }
}

/**
 * Validates and normalizes the HestiaCP API endpoint URL (<apiUrl>/api/).
 */
export function resolveHestiaApiEndpoint(
  apiUrl: string,
  allowInsecureHttp: boolean,
): string {
  const cleanBase = validateHestiaApiUrl(apiUrl, allowInsecureHttp);
  const parsed = new URL(cleanBase);
  const trimmedPath = parsed.pathname.replace(/\/+$/, '');
  parsed.pathname = trimmedPath.endsWith('/api')
    ? `${trimmedPath}/`
    : `${trimmedPath}/api/`;

  return parsed.toString();
}

/**
 * Parses JSON while rejecting prototype-pollution property names at any depth.
 */
export function safeJsonParse(raw: string): unknown {
  return JSON.parse(raw, (key, value: unknown) => {
    if (UNSAFE_JSON_KEYS.has(key)) {
      throw new UnsafeJsonKeyError(key);
    }
    return value;
  });
}

function collectRequestSecrets(
  target: ApiTargetConfig,
  request: ExecutionRequest,
): string[] {
  const secrets = collectTargetSecrets(target);
  for (let i = 0; i < request.args.length; i += 1) {
    const raw = request.args[i];
    const redacted = request.redactedArgs[i];
    if (raw !== undefined && redacted !== undefined && raw !== redacted) {
      secrets.push(raw);
    }
  }
  return secrets;
}

async function readStreamWithCap(
  body: ReadableStream<Uint8Array> | null,
  maxBytes: number,
  signal?: AbortSignal,
): Promise<{ readonly text: string; readonly truncated: boolean }> {
  if (!body) {
    return { text: '', truncated: false };
  }

  const safeMaxBytes =
    Number.isFinite(maxBytes) && maxBytes >= 1 ? Math.trunc(maxBytes) : 1_048_576;

  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  let truncated = false;
  const onAbort = () => {
    void reader.cancel().catch(() => {});
  };
  if (signal) {
    if (signal.aborted) {
      await reader.cancel().catch(() => {});
      reader.releaseLock();
      throw signal.reason instanceof Error
        ? signal.reason
        : new Error('HestiaCP API request aborted.');
    }
    signal.addEventListener('abort', onAbort, { once: true });
  }

  try {
    while (true) {
      if (signal?.aborted) {
        throw signal.reason instanceof Error
          ? signal.reason
          : new Error('HestiaCP API request aborted.');
      }
      const { done, value } = await reader.read();
      if (signal?.aborted) {
        throw signal.reason instanceof Error
          ? signal.reason
          : new Error('HestiaCP API request aborted.');
      }
      if (done) {
        break;
      }
      if (!value || value.byteLength === 0) {
        continue;
      }

      if (totalBytes + value.byteLength > safeMaxBytes) {
        const remaining = Math.max(0, safeMaxBytes - totalBytes);
        if (remaining > 0) {
          chunks.push(value.subarray(0, remaining));
          totalBytes += remaining;
        }
        truncated = true;
        try {
          await reader.cancel();
        } catch {
          // Ignore cancel errors after cap is reached.
        }
        break;
      }

      chunks.push(value);
      totalBytes += value.byteLength;
    }
  } finally {
    signal?.removeEventListener('abort', onAbort);
    reader.releaseLock();
  }

  const merged = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  const text = new TextDecoder('utf-8', { fatal: false }).decode(merged);
  return { text, truncated };
}

function parseHestiaExitCode(response: Response): number {
  const headerValue = response.headers.get('hestia-exit-code');
  if (headerValue !== null) {
    const trimmed = headerValue.trim();
    if (/^[0-9]+$/.test(trimmed)) {
      const parsed = Number(trimmed);
      if (Number.isSafeInteger(parsed)) {
        return parsed;
      }
    }
  }
  if (response.ok) {
    throw new MissingHestiaExitCodeError(response.status, headerValue);
  }
  return response.status || 1;
}

function looksLikeJsonPayload(text: string, contentType: string | null): boolean {
  const trimmed = text.trim();
  if (trimmed.length === 0) {
    return false;
  }
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    return true;
  }
  return Boolean(contentType?.toLowerCase().includes('application/json'));
}

function isNonRetryableApiError(err: unknown, timedOut: boolean, externalSignal?: AbortSignal): boolean {
  if (
    timedOut ||
    externalSignal?.aborted ||
    err instanceof UnsafeJsonKeyError ||
    err instanceof MissingHestiaExitCodeError
  ) {
    return true;
  }
  const msg = err instanceof Error ? err.message : String(err);
  if (/redirect/i.test(msg)) {
    return true;
  }
  if (err instanceof Error && err.name === 'AbortError') {
    return true;
  }
  return false;
}

export class ApiHestiaTransport implements HestiaTransport {
  public readonly kind = 'api' as const;
  public readonly targetId: string;
  public readonly maxConcurrent: number;
  public readonly readRetries: number;
  private readonly target: ApiTargetConfig;
  private readonly endpointUrl: string;
  private readonly semaphore: ApiConcurrencySemaphore;

  constructor(target: ApiTargetConfig, options?: ApiTransportOptions) {
    this.target = target;
    this.targetId = target.id;
    this.endpointUrl = resolveHestiaApiEndpoint(
      target.apiUrl,
      target.policy.allowInsecureHttp,
    );
    const configuredConcurrent =
      options?.maxConcurrent ??
      (target.policy as { readonly apiMaxConcurrent?: number }).apiMaxConcurrent ??
      target.policy.sshMaxConcurrent ??
      DEFAULT_API_MAX_CONCURRENT;
    this.maxConcurrent = clampInt(
      configuredConcurrent,
      DEFAULT_API_MAX_CONCURRENT,
      1,
      MAX_API_CONCURRENT,
    );
    const configuredRetries = options?.readRetries ?? DEFAULT_API_READ_RETRIES;
    this.readRetries = clampInt(configuredRetries, DEFAULT_API_READ_RETRIES, 0, MAX_API_READ_RETRIES);
    this.semaphore = new ApiConcurrencySemaphore(target.id, this.maxConcurrent);
  }

  public async execute(request: ExecutionRequest): Promise<ExecutionResult> {
    const startedAt = Date.now();
    const extraSecrets = collectRequestSecrets(this.target, request);

    if (request.args.length > MAX_HESTIA_API_ARGS) {
      throw new Error(
        `HestiaCP HTTP API supports at most ${MAX_HESTIA_API_ARGS} arguments, got ${request.args.length}.`,
      );
    }

    const bodyParams = new URLSearchParams();
    bodyParams.set('access_key', this.target.accessKey);
    bodyParams.set('secret_key', this.target.secretKey);
    bodyParams.set('cmd', request.command.name);
    bodyParams.set('returncode', 'no');
    for (let i = 0; i < request.args.length; i += 1) {
      const argValue = request.args[i];
      if (argValue !== undefined) {
        bodyParams.set(`arg${i + 1}`, argValue);
      }
    }
    const encodedBody = bodyParams.toString();

    const externalSignal =
      (request as { readonly signal?: AbortSignal }).signal ?? getCurrentAbortSignal();
    if (externalSignal?.aborted) {
      throw new Error('HestiaCP API request aborted.');
    }

    const totalBudgetMs = Math.max(1, request.timeoutMs);
    const deadlineAt = startedAt + totalBudgetMs;
    const isRead = request.command.risk === 'read';
    const maxAttempts = isRead ? 1 + this.readRetries : 1;

    await this.semaphore.acquire(totalBudgetMs, externalSignal);
    try {
      for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
        if (externalSignal?.aborted) {
          throw new Error('HestiaCP API request aborted.');
        }

        const remainingMs = deadlineAt - Date.now();
        if (attempt > 0 && remainingMs <= 0) {
          throw new Error(`HestiaCP API request timed out after ${request.timeoutMs}ms.`);
        }

        const attemptTimeoutMs = Math.max(1, remainingMs);
        const controller = new AbortController();
        let timedOut = false;
        const onExternalAbort = () => {
          controller.abort(
            externalSignal?.reason instanceof Error
              ? externalSignal.reason
              : new Error('HestiaCP API request aborted.'),
          );
        };
        externalSignal?.addEventListener('abort', onExternalAbort, { once: true });

        const timer = setTimeout(() => {
          timedOut = true;
          controller.abort(
            new Error(`HestiaCP API request timed out after ${request.timeoutMs}ms.`),
          );
        }, attemptTimeoutMs);

        try {
          const response = await fetch(this.endpointUrl, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/x-www-form-urlencoded; charset=utf-8',
              Accept: 'application/json, text/plain',
            },
            body: encodedBody,
            redirect: 'error',
            signal: controller.signal,
          });

          if (
            RETRYABLE_HTTP_STATUSES.has(response.status) &&
            isRead &&
            attempt + 1 < maxAttempts
          ) {
            await response.body?.cancel().catch(() => {});
            const budgetLeft = deadlineAt - Date.now();
            if (budgetLeft > 30) {
              await delayMs(Math.min(100, Math.max(15, Math.floor(budgetLeft / 4))), externalSignal);
              continue;
            }
          }

          const { text: rawBody, truncated } = await readStreamWithCap(
            response.body,
            request.maxOutputBytes,
            controller.signal,
          );

          const exitCode = parseHestiaExitCode(response);
          const exitCodeInfo = getHestiaExitCode(exitCode);
          const ok = exitCode === 0 && response.ok;
          const redactedBody = redactText(rawBody, extraSecrets);

          let parsedJson: unknown;
          if (!truncated && looksLikeJsonPayload(redactedBody, response.headers.get('content-type'))) {
            try {
              parsedJson = safeJsonParse(redactedBody);
            } catch (err) {
              if (err instanceof UnsafeJsonKeyError) {
                throw err;
              }
              parsedJson = undefined;
            }
          }

          const stdout = ok ? redactedBody : '';
          const stderr = ok ? '' : redactedBody;

          return {
            ok,
            transport: 'api',
            targetId: this.targetId,
            command: request.command.name,
            exitCode,
            exitCodeInfo,
            stdout,
            stderr,
            ...(parsedJson !== undefined ? { parsedJson } : {}),
            truncated,
            durationMs: Date.now() - startedAt,
          };
        } catch (err) {
          const canRetry =
            isRead &&
            attempt + 1 < maxAttempts &&
            !isNonRetryableApiError(err, timedOut, externalSignal);
          const budgetLeft = deadlineAt - Date.now();
          if (canRetry && budgetLeft > 30) {
            await delayMs(Math.min(100, Math.max(15, Math.floor(budgetLeft / 4))), externalSignal);
            continue;
          }
          const redactedMessage = redactError(err, extraSecrets);
          if (
            !isRead &&
            (timedOut ||
              externalSignal?.aborted ||
              controller.signal.aborted ||
              (err instanceof Error && err.name === 'AbortError'))
          ) {
            throw new Error(
              `Outcome uncertain: remote mutation may have executed before timeout/cancellation (${redactedMessage})`,
            );
          }
          throw new Error(redactedMessage);
        } finally {
          clearTimeout(timer);
          externalSignal?.removeEventListener('abort', onExternalAbort);
        }
      }

      throw new Error('HestiaCP API request failed after retry attempts.');
    } finally {
      this.semaphore.release();
    }
  }

  /**
   * Reads a web domain access or error log via HestiaCP REST API when supported,
   * rejecting host-level logs with SSH_REQUIRED.
   */
  public async tailLog(request: ApiTailLogRequest): Promise<ExecutionResult> {
    if (request.logId !== 'domain-access' && request.logId !== 'domain-error') {
      const err = new Error(
        `SSH_REQUIRED: Reading host log "${request.logId}" requires an SSH target transport (REST API supports domain-access and domain-error logs only).`,
      ) as Error & { code?: string; reasonCode?: string };
      err.code = 'SSH_REQUIRED';
      err.reasonCode = 'SSH_TRANSPORT_REQUIRED';
      throw err;
    }

    const domainCheck = validateArgValue('domain', request.domain ?? '');
    if (
      !domainCheck.ok ||
      domainCheck.value.startsWith('*.') ||
      domainCheck.value.includes('..') ||
      domainCheck.value.includes('/')
    ) {
      const reason = domainCheck.ok
        ? 'Wildcard or traversal domains are not allowed for domain log inspection.'
        : `Invalid domain: ${domainCheck.error}`;
      throw new Error(`INVALID_ARGUMENTS: ${reason}`);
    }
    const validatedDomain = domainCheck.value;

    if (
      this.target.policy.allowedDomains !== undefined &&
      !isDomainAllowedByScope(validatedDomain, this.target.policy.allowedDomains)
    ) {
      const err = new Error(
        `SCOPE_DENIED: Domain "${validatedDomain}" is outside allowedDomains scope on target "${this.targetId}".`,
      ) as Error & { reasonCode?: string };
      err.reasonCode = 'SCOPE_DENIED';
      throw err;
    }

    const logCommandName =
      request.logId === 'domain-access'
        ? 'v-list-web-domain-accesslog'
        : 'v-list-web-domain-errorlog';
    const logCommand = getCommand(logCommandName);
    if (!logCommand) {
      throw new Error(`Catalog command "${logCommandName}" is missing.`);
    }

    const timeoutMs = request.timeoutMs ?? this.target.policy.timeoutMs;
    const cappedBytes = Math.min(
      request.maxOutputBytes ?? this.target.policy.maxOutputBytes,
      131_072,
    );
    const boundedLines = Math.max(1, Math.min(500, Math.trunc(request.lines ?? 50)));

    let owner: string | undefined;
    if (request.user !== undefined) {
      const userCheck = validateArgValue('user', request.user);
      if (!userCheck.ok || userCheck.value.includes('..') || userCheck.value.includes('/')) {
        throw new Error(
          `INVALID_ARGUMENTS: ${userCheck.ok ? 'Invalid username.' : userCheck.error}`,
        );
      }
      owner = userCheck.value;
    } else {
      const ownerCmd = getCommand('v-search-domain-owner');
      if (!ownerCmd) {
        throw new Error('Catalog command "v-search-domain-owner" is missing.');
      }
      const startedAt = Date.now();
      const ownerRes = await this.execute({
        targetId: this.targetId,
        command: ownerCmd,
        args: [validatedDomain, 'web'],
        redactedArgs: [validatedDomain, 'web'],
        timeoutMs,
        maxOutputBytes: 4096,
      });
      const candidateOwner = ownerRes.stdout.trim().split(/\s+/)[0] ?? '';
      const ownerCheck = validateArgValue('user', candidateOwner);
      if (!ownerRes.ok || !ownerCheck.ok) {
        const exitCode = ownerRes.ok ? 3 : ownerRes.exitCode;
        return {
          ok: false,
          transport: 'api',
          targetId: this.targetId,
          command: logCommandName,
          exitCode,
          exitCodeInfo: getHestiaExitCode(exitCode),
          stdout: '',
          stderr:
            ownerRes.stderr.trim() ||
            `Unable to resolve web domain owner for "${validatedDomain}" via v-search-domain-owner.`,
          truncated: false,
          durationMs: Date.now() - startedAt,
        };
      }
      owner = ownerCheck.value;
    }

    const userAllowed = isUserAllowedByScope(this.target.policy, owner, false);
    if (!userAllowed.ok) {
      const err = new Error(`SCOPE_DENIED: ${userAllowed.reason}`) as Error & {
        reasonCode?: string;
      };
      err.reasonCode = 'SCOPE_DENIED';
      throw err;
    }

    const args = [owner, validatedDomain, String(boundedLines)];
    return this.execute({
      targetId: this.targetId,
      command: logCommand,
      args,
      redactedArgs: args,
      timeoutMs,
      maxOutputBytes: cappedBytes,
    });
  }

  public async readDiagnosticLog(request: DiagnosticLogRequest): Promise<ExecutionResult> {
    return this.tailLog(request);
  }

  public async close(): Promise<void> {
    this.semaphore.close();
  }

  public async detectVersion(timeoutMs = 10_000, signal?: AbortSignal): Promise<string | null> {
    const sysConfigCmd = getCommand('v-list-sys-config');
    if (!sysConfigCmd) {
      return null;
    }

    const effectiveSignal = signal ?? getCurrentAbortSignal();
    try {
      const result = await this.execute({
        targetId: this.targetId,
        command: sysConfigCmd,
        args: ['json'],
        redactedArgs: ['json'],
        timeoutMs,
        maxOutputBytes: this.target.policy.maxOutputBytes,
        ...(effectiveSignal ? { signal: effectiveSignal } : {}),
      } as ExecutionRequest);

      if (!result.ok || typeof result.parsedJson !== 'object' || result.parsedJson === null) {
        return null;
      }

      const root = result.parsedJson as Record<string, unknown>;
      const config = root['config'];
      if (typeof config === 'object' && config !== null) {
        const version = (config as Record<string, unknown>)['VERSION'];
        if (typeof version === 'string' && version.trim().length > 0) {
          return version.trim();
        }
      }

      return null;
    } catch {
      return null;
    }
  }
}
