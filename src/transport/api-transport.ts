import { getHestiaExitCode } from '../catalog/exit-codes.js';
import { getCommand } from '../catalog/query.js';
import type { ApiTargetConfig } from '../config/env.js';
import { collectTargetSecrets, redactError, redactText } from '../security/redact.js';
import { getCurrentAbortSignal } from './ssh/semaphore.js';
import type {
  ExecutionRequest,
  ExecutionResult,
  HestiaTransport,
} from './types.js';

const MAX_HESTIA_API_ARGS = 13;
const UNSAFE_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export class UnsafeJsonKeyError extends Error {
  constructor(key: string) {
    super(`Rejected unsafe JSON property key "${key}".`);
    this.name = 'UnsafeJsonKeyError';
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

/**
 * Validates a HestiaCP API URL (HTTPS or loopback-only HTTP when opted in,
 * no embedded credentials, no query string or fragment).
 */
export function validateHestiaApiUrl(apiUrl: string, allowInsecureHttp: boolean): string {
  let parsed: URL;
  try {
    parsed = new URL(apiUrl);
  } catch {
    throw new Error('Invalid HestiaCP API URL.');
  }

  if (parsed.username || parsed.password) {
    throw new Error('HestiaCP API URL must not embed credentials.');
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`Unsupported HestiaCP API URL protocol: ${parsed.protocol}`);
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
      return Number(trimmed);
    }
  }
  return response.ok ? 0 : response.status || 1;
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

export class ApiHestiaTransport implements HestiaTransport {
  public readonly kind = 'api' as const;
  public readonly targetId: string;
  private readonly target: ApiTargetConfig;
  private readonly endpointUrl: string;

  constructor(target: ApiTargetConfig) {
    this.target = target;
    this.targetId = target.id;
    this.endpointUrl = resolveHestiaApiEndpoint(
      target.apiUrl,
      target.policy.allowInsecureHttp,
    );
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

    const externalSignal =
      (request as { readonly signal?: AbortSignal }).signal ?? getCurrentAbortSignal();
    if (externalSignal?.aborted) {
      throw new Error('HestiaCP API request aborted.');
    }

    const controller = new AbortController();
    const onExternalAbort = () => {
      controller.abort(
        externalSignal?.reason instanceof Error
          ? externalSignal.reason
          : new Error('HestiaCP API request aborted.'),
      );
    };
    externalSignal?.addEventListener('abort', onExternalAbort, { once: true });

    const timer = setTimeout(() => {
      controller.abort(
        new Error(`HestiaCP API request timed out after ${request.timeoutMs}ms.`),
      );
    }, request.timeoutMs);

    try {
      const response = await fetch(this.endpointUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded; charset=utf-8',
          Accept: 'application/json, text/plain',
        },
        body: bodyParams.toString(),
        redirect: 'error',
        signal: controller.signal,
      });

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
      throw new Error(redactError(err, extraSecrets));
    } finally {
      clearTimeout(timer);
      externalSignal?.removeEventListener('abort', onExternalAbort);
    }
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
