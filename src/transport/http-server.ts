import { createHash, timingSafeEqual } from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { BlockList, isIP } from 'node:net';
import {
  createMcpHandler,
  validateHostHeader,
  validateOriginHeader,
  type McpServer,
} from '@modelcontextprotocol/server';
import { createStderrSdkLogger } from '../protocol/logging.js';
import { redactError, redactText } from '../security/redact.js';

export const DEFAULT_HTTP_HOST = '127.0.0.1';
export const DEFAULT_HTTP_PORT = 3100;
export const MIN_HTTP_AUTH_TOKEN_LENGTH = 32;
export const MAX_HTTP_REQUEST_BODY_BYTES = 1_048_576;
export const DEFAULT_HTTP_REQUEST_TIMEOUT_MS = 360_000;
export const DEFAULT_HTTP_HEADERS_TIMEOUT_MS = 15_000;
export const DEFAULT_HTTP_MAX_CONCURRENT_REQUESTS = 64;
export const DEFAULT_HTTP_AUTH_FAILURE_LIMIT = 20;
export const DEFAULT_HTTP_AUTH_FAILURE_WINDOW_MS = 60_000;
export const DEFAULT_HTTP_AUTH_BLOCK_SECONDS = 60;
const MAX_TRACKED_AUTH_FAILURE_IPS = 4096;
const MAX_HTTP_413_DRAIN_BYTES = 4 * MAX_HTTP_REQUEST_BODY_BYTES;
const HTTP_413_DRAIN_TIMEOUT_MS = 500;

export interface HttpMcpServerOptions {
  readonly host?: string;
  readonly port?: number;
  readonly authToken: string;
  readonly allowedOrigins?: readonly string[];
  readonly trustedProxies?: readonly string[];
  readonly requestTimeoutMs?: number;
  readonly maxConcurrentRequests?: number;
  readonly authFailureMaxAttempts?: number;
  readonly authFailureWindowMs?: number;
  readonly authFailureBlockSeconds?: number;
  readonly createServer: () => McpServer;
  readonly logger?: (line: string) => void;
}

export interface RunningHttpMcpServer {
  readonly url: string;
  readonly host: string;
  readonly port: number;
  close(): Promise<void>;
}

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);
const LOOPBACK_ALLOWLIST = ['localhost', '127.0.0.1', '[::1]'] as const;
const ALLOWED_EXTENSION_ORIGIN_PATTERN = /^([a-z][a-z0-9+.-]*):\/\/\*$/i;

function normalizeHostnameForHeaderCheck(host: string): string {
  const trimmed = host.trim();
  if (trimmed.includes(':') && !trimmed.startsWith('[')) {
    return `[${trimmed}]`;
  }
  return trimmed;
}

function formatHostForUrl(host: string): string {
  if (host.includes(':') && !host.startsWith('[')) {
    return `[${host}]`;
  }
  return host;
}

function buildAllowedHostnames(host: string): string[] {
  if (LOOPBACK_HOSTS.has(host.toLowerCase())) {
    return [...LOOPBACK_ALLOWLIST];
  }
  return [normalizeHostnameForHeaderCheck(host)];
}

interface BuiltOriginAllowlist {
  readonly sdkAllowedOrigins: string[];
  readonly exactHttpOrigins: ReadonlySet<string>;
}

function buildAllowedOrigins(
  host: string,
  configuredOrigins?: readonly string[],
): BuiltOriginAllowlist {
  const sdkEntries = new Set<string>(buildAllowedHostnames(host));
  const exactHttpOrigins = new Set<string>();

  if (configuredOrigins) {
    for (const rawEntry of configuredOrigins) {
      const trimmed = rawEntry.trim();
      if (trimmed.length === 0) {
        continue;
      }

      const extMatch = trimmed.match(ALLOWED_EXTENSION_ORIGIN_PATTERN);
      if (extMatch?.[1]) {
        const scheme = extMatch[1].toLowerCase();
        if (scheme !== 'http' && scheme !== 'https') {
          sdkEntries.add(`${scheme}://*`);
        }
        continue;
      }

      if (trimmed.includes('://')) {
        try {
          const parsed = new URL(trimmed);
          if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
            exactHttpOrigins.add(parsed.origin);
          } else if (parsed.hostname) {
            sdkEntries.add(parsed.hostname);
          }
        } catch {
          // Ignore invalid URL entries.
        }
        continue;
      }

      sdkEntries.add(normalizeHostnameForHeaderCheck(trimmed));
    }
  }

  return {
    sdkAllowedOrigins: [...sdkEntries],
    exactHttpOrigins,
  };
}

function validateRequestOrigin(
  originHeader: string | undefined,
  allowlist: BuiltOriginAllowlist,
): { readonly ok: true } | { readonly ok: false; readonly errorCode: string } {
  if (originHeader && allowlist.exactHttpOrigins.size > 0) {
    try {
      const parsed = new URL(originHeader);
      if (
        (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
        allowlist.exactHttpOrigins.has(parsed.origin)
      ) {
        return { ok: true };
      }
    } catch {
      return { ok: false, errorCode: 'invalid_origin_header' };
    }
  }
  const sdkResult = validateOriginHeader(originHeader, allowlist.sdkAllowedOrigins);
  return sdkResult.ok
    ? { ok: true }
    : { ok: false, errorCode: sdkResult.errorCode ?? 'forbidden_origin' };
}

function sendJsonResponse(
  res: ServerResponse,
  statusCode: number,
  body: unknown,
  extraHeaders?: Readonly<Record<string, string>>,
): void {
  if (res.writableEnded || res.destroyed) {
    return;
  }
  const payload = JSON.stringify(body);
  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (extraHeaders) {
    for (const [key, value] of Object.entries(extraHeaders)) {
      res.setHeader(key, value);
    }
  }
  res.end(payload);
}

function sendJsonRpcError(
  res: ServerResponse,
  statusCode: number,
  code: number,
  message: string,
  extraHeaders?: Readonly<Record<string, string>>,
  id: string | number | null = null,
): void {
  sendJsonResponse(
    res,
    statusCode,
    {
      jsonrpc: '2.0',
      error: { code, message },
      id,
    },
    extraHeaders,
  );
}

function verifyBearerAuthorization(
  headerValue: string | undefined,
  expectedDigest: Buffer,
): boolean {
  if (!headerValue) {
    return false;
  }
  const match = headerValue.match(/^Bearer[ \t]+(\S+)$/i);
  const providedToken = match?.[1];
  if (!providedToken) {
    return false;
  }
  const providedDigest = createHash('sha256').update(providedToken, 'utf8').digest();
  return timingSafeEqual(providedDigest, expectedDigest);
}

type BodyReadResult =
  | { readonly ok: true; readonly body: Uint8Array }
  | {
      readonly ok: false;
      readonly statusCode: number;
      readonly message: string;
      readonly bytesRead?: number;
      readonly declaredLength?: number;
    };

async function readBoundedBody(
  req: IncomingMessage,
  maxBytes: number,
): Promise<BodyReadResult> {
  const rawContentLength = req.headers['content-length'];
  if (rawContentLength !== undefined) {
    const lengthText = Array.isArray(rawContentLength) ? rawContentLength[0] : rawContentLength;
    const declaredLength = Number(lengthText);
    if (!Number.isInteger(declaredLength) || declaredLength < 0) {
      return { ok: false, statusCode: 400, message: 'Invalid Content-Length header' };
    }
    if (declaredLength > maxBytes) {
      return {
        ok: false,
        statusCode: 413,
        message: `Payload Too Large: request body exceeds ${maxBytes} bytes`,
        bytesRead: 0,
        declaredLength,
      };
    }
  }

  return new Promise<BodyReadResult>((resolve) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;

    const cleanup = () => {
      req.off('data', onData);
      req.off('end', onEnd);
      req.off('error', onError);
      req.off('aborted', onAborted);
    };

    const finish = (result: BodyReadResult) => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      resolve(result);
    };

    const onData = (chunk: Buffer | string) => {
      const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
      totalBytes += buf.byteLength;
      if (totalBytes > maxBytes) {
        req.pause();
        chunks.length = 0;
        finish({
          ok: false,
          statusCode: 413,
          message: `Payload Too Large: request body exceeds ${maxBytes} bytes`,
          bytesRead: totalBytes,
        });
        return;
      }
      chunks.push(buf);
    };

    const onEnd = () => {
      finish({ ok: true, body: Buffer.concat(chunks, totalBytes) });
    };

    const onError = (err: Error) => {
      finish({ ok: false, statusCode: 400, message: redactError(err) });
    };

    const onAborted = () => {
      finish({ ok: false, statusCode: 400, message: 'Request aborted' });
    };

    req.on('data', onData);
    req.on('end', onEnd);
    req.on('error', onError);
    req.on('aborted', onAborted);
  });
}

/**
 * Discards modest oversized request bodies before sending 413 + Connection: close
 * so clients still flushing the body do not hit a TCP RST race, while cutting off
 * huge or stalled floods promptly without buffering.
 */
async function drainOversizedRequest(
  req: IncomingMessage,
  bytesAlreadyRead: number,
  declaredLength: number | undefined,
): Promise<void> {
  if (declaredLength !== undefined && declaredLength > MAX_HTTP_413_DRAIN_BYTES) {
    return;
  }
  const remainingDrainBytes = MAX_HTTP_413_DRAIN_BYTES - bytesAlreadyRead;
  if (remainingDrainBytes <= 0 || req.readableEnded || req.destroyed) {
    return;
  }

  await new Promise<void>((resolve) => {
    let drainedBytes = 0;
    let settled = false;

    const cleanup = () => {
      clearTimeout(timer);
      req.off('data', onData);
      req.off('end', onDone);
      req.off('error', onDone);
      req.off('aborted', onDone);
      req.off('close', onDone);
    };

    const finish = () => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      resolve();
    };

    const onData = (chunk: Buffer | string) => {
      const byteLength =
        typeof chunk === 'string' ? Buffer.byteLength(chunk, 'utf8') : chunk.byteLength;
      drainedBytes += byteLength;
      if (drainedBytes > remainingDrainBytes) {
        req.pause();
        finish();
      }
    };

    const onDone = () => {
      finish();
    };

    const timer = setTimeout(() => {
      req.pause();
      finish();
    }, HTTP_413_DRAIN_TIMEOUT_MS);
    timer.unref?.();

    req.on('data', onData);
    req.on('end', onDone);
    req.on('error', onDone);
    req.on('aborted', onDone);
    req.on('close', onDone);
    req.resume();
  });
}

function buildWebRequest(
  req: IncomingMessage,
  requestPathAndQuery: string,
  fallbackHost: string,
  body: Uint8Array,
  signal?: AbortSignal,
): Request {
  const headers = new Headers();
  for (const [key, value] of Object.entries(req.headers)) {
    if (value === undefined) {
      continue;
    }
    if (Array.isArray(value)) {
      for (const item of value) {
        headers.append(key, item);
      }
    } else {
      headers.set(key, value);
    }
  }

  const method = (req.method ?? 'GET').toUpperCase();
  const hostHeader = req.headers.host ?? fallbackHost;
  const fullUrl = `http://${hostHeader}${requestPathAndQuery}`;
  const hasBody = method !== 'GET' && method !== 'HEAD' && body.byteLength > 0;

  return new Request(fullUrl, {
    method,
    headers,
    body: hasBody ? new Uint8Array(body) : undefined,
    ...(signal ? { signal } : {}),
  });
}

async function writeWebResponseToNode(
  webResponse: Response,
  res: ServerResponse,
  extraHeaders?: Readonly<Record<string, string>>,
): Promise<void> {
  if (res.destroyed || res.writableEnded) {
    await webResponse.body?.cancel().catch(() => {});
    return;
  }

  res.statusCode = webResponse.status;
  webResponse.headers.forEach((value, key) => {
    res.setHeader(key, value);
  });
  if (extraHeaders) {
    for (const [key, value] of Object.entries(extraHeaders)) {
      res.setHeader(key, value);
    }
  }
  res.setHeader('X-Content-Type-Options', 'nosniff');

  if (webResponse.body) {
    const reader = webResponse.body.getReader();
    const cancelReader = () => {
      void reader.cancel().catch(() => {});
    };
    res.once('close', cancelReader);

    try {
      while (!res.destroyed && !res.writableEnded) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        if (value && value.byteLength > 0) {
          const canContinue = res.write(value);
          if (!canContinue && !res.destroyed && !res.writableEnded) {
            await new Promise<void>((resolve) => {
              const onDone = () => {
                res.off('drain', onDone);
                res.off('close', onDone);
                resolve();
              };
              res.once('drain', onDone);
              res.once('close', onDone);
            });
          }
        }
      }
    } finally {
      res.off('close', cancelReader);
      await reader.cancel().catch(() => {});
    }
  }

  if (!res.destroyed && !res.writableEnded) {
    res.end();
  }
}

const STATELESS_HTTP_TASK_METHODS = [
  'tasks/list',
  'tasks/get',
  'tasks/result',
  'tasks/create',
  'tasks/cancel',
] as const;

/**
 * Strips task capabilities, task request handlers, and per-tool taskSupport metadata
 * in stateless per-request HTTP mode where McpServer instances close after every exchange.
 */
function disableTasksForStatelessHttp(mcpServer: McpServer): void {
  const capabilities = mcpServer.server.getCapabilities() as Record<string, unknown> | undefined;
  if (capabilities && 'tasks' in capabilities) {
    delete capabilities['tasks'];
  }
  for (const method of STATELESS_HTTP_TASK_METHODS) {
    mcpServer.server.removeRequestHandler(method);
  }
  const registeredTools = (
    mcpServer as unknown as {
      _registeredTools?: Record<string, { execution?: Record<string, unknown> }>;
    }
  )._registeredTools;
  if (registeredTools && typeof registeredTools === 'object') {
    for (const tool of Object.values(registeredTools)) {
      if (tool?.execution && 'taskSupport' in tool.execution) {
        delete tool.execution['taskSupport'];
        if (Object.keys(tool.execution).length === 0) {
          tool.execution = undefined;
        }
      }
    }
  }
}

function buildCorsHeaders(originHeader: string | undefined): Record<string, string> | undefined {
  if (typeof originHeader !== 'string' || originHeader.trim().length === 0) {
    return undefined;
  }
  return {
    'Access-Control-Allow-Origin': originHeader,
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers':
      'Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Method, Mcp-Name',
    'Access-Control-Expose-Headers': 'Mcp-Session-Id',
    Vary: 'Origin',
  };
}

/**
 * Canonicalizes IPv4 and IPv6 addresses (stripping IPv4-mapped ::ffff: prefixes,
 * safely ignoring IPv6 zone suffixes, and normalizing IPv6 compression/casing)
 * so equivalent client IP representations share a single rate-limit key.
 */
export function canonicalizeIpAddress(rawIp: string | undefined): string {
  if (typeof rawIp !== 'string') {
    return 'unknown';
  }
  const trimmed = rawIp.trim();
  if (trimmed.length === 0) {
    return 'unknown';
  }

  const candidate =
    trimmed.startsWith('[') && trimmed.endsWith(']') && isIP(trimmed.slice(1, -1)) === 6
      ? trimmed.slice(1, -1)
      : trimmed;

  const version = isIP(candidate);
  if (version === 4) {
    return candidate;
  }
  if (version === 6) {
    const zoneIndex = candidate.indexOf('%');
    const ipWithoutZone = zoneIndex >= 0 ? candidate.slice(0, zoneIndex) : candidate;
    if (zoneIndex >= 0 && isIP(ipWithoutZone) !== 6) {
      return candidate.toLowerCase();
    }

    if (ipWithoutZone.toLowerCase().startsWith('::ffff:')) {
      const mappedV4 = ipWithoutZone.slice(7);
      if (isIP(mappedV4) === 4) {
        return mappedV4;
      }
    }

    try {
      const hostname = new URL(`http://[${ipWithoutZone}]/`).hostname;
      const canonical =
        hostname.startsWith('[') && hostname.endsWith(']') ? hostname.slice(1, -1) : hostname;
      const mappedHexMatch = canonical.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
      if (mappedHexMatch) {
        const hi = Number.parseInt(mappedHexMatch[1]!, 16);
        const lo = Number.parseInt(mappedHexMatch[2]!, 16);
        const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
        if (isIP(ipv4) === 4) {
          return ipv4;
        }
      }
      return canonical;
    } catch {
      return ipWithoutZone.toLowerCase();
    }
  }

  return candidate;
}

function normalizeIpAddress(rawIp: string | undefined): string {
  return canonicalizeIpAddress(rawIp);
}

function extractValidJsonRpcId(item: Record<string, unknown>): string | number | null {
  if (!Object.hasOwn(item, 'id')) {
    return null;
  }
  const rawId = item['id'];
  if (typeof rawId === 'string') {
    return rawId;
  }
  if (typeof rawId === 'number' && Number.isFinite(rawId)) {
    return rawId;
  }
  return null;
}

function isJsonRpcMethodCall(item: unknown, targetMethod: string): boolean {
  return (
    item !== null &&
    typeof item === 'object' &&
    !Array.isArray(item) &&
    Object.hasOwn(item, 'method') &&
    (item as Record<string, unknown>)['method'] === targetMethod
  );
}

function matchJsonRpcMethod(
  bodyBytes: Uint8Array,
  targetMethod: string,
): { readonly matched: boolean; readonly id: string | number | null } {
  const bodyText = Buffer.from(bodyBytes).toString('utf8').trim();
  if (bodyText.length === 0) {
    return { matched: false, id: null };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(bodyText);
  } catch {
    return { matched: false, id: null };
  }
  if (Array.isArray(parsed)) {
    const matchedItem = parsed.find((item) => isJsonRpcMethodCall(item, targetMethod));
    if (!matchedItem) {
      return { matched: false, id: null };
    }
    const id =
      parsed.length === 1
        ? extractValidJsonRpcId(matchedItem as Record<string, unknown>)
        : null;
    return { matched: true, id };
  }
  if (isJsonRpcMethodCall(parsed, targetMethod)) {
    return {
      matched: true,
      id: extractValidJsonRpcId(parsed as Record<string, unknown>),
    };
  }
  return { matched: false, id: null };
}

export function buildTrustedProxyBlockList(
  trustedProxies?: readonly string[],
): BlockList | undefined {
  if (!trustedProxies || trustedProxies.length === 0) {
    return undefined;
  }
  const blockList = new BlockList();
  for (const rawEntry of trustedProxies) {
    const entry = rawEntry.trim();
    if (entry.length === 0) {
      throw new Error('Invalid empty entry in trustedProxies.');
    }
    if (entry.includes('/')) {
      const parts = entry.split('/');
      if (parts.length !== 2) {
        throw new Error(`Invalid CIDR entry "${entry}" in trustedProxies.`);
      }
      const ipPart = parts[0]!;
      const prefixPart = parts[1]!;
      const ipVersion = isIP(ipPart);
      if (ipVersion === 0 || !/^[0-9]+$/.test(prefixPart)) {
        throw new Error(`Invalid CIDR entry "${entry}" in trustedProxies.`);
      }
      const prefix = Number(prefixPart);
      const maxPrefix = ipVersion === 4 ? 32 : 128;
      if (!Number.isInteger(prefix) || prefix < 0 || prefix > maxPrefix) {
        throw new Error(`Invalid CIDR prefix "${entry}" in trustedProxies.`);
      }
      blockList.addSubnet(ipPart, prefix, ipVersion === 4 ? 'ipv4' : 'ipv6');
      continue;
    }

    const ipVersion = isIP(entry);
    if (ipVersion === 0) {
      throw new Error(`Invalid IP address "${entry}" in trustedProxies.`);
    }
    const normalized = normalizeIpAddress(entry);
    const normalizedVersion = isIP(normalized);
    blockList.addAddress(normalized, normalizedVersion === 4 ? 'ipv4' : 'ipv6');
  }
  return blockList;
}

export function resolveClientIpForRateLimit(
  req: IncomingMessage,
  trustedProxyBlockList: BlockList | undefined,
):
  | { readonly ok: true; readonly clientIp: string }
  | { readonly ok: false; readonly statusCode: 400; readonly message: string } {
  const peerIp = normalizeIpAddress(req.socket?.remoteAddress);
  if (!trustedProxyBlockList) {
    return { ok: true, clientIp: peerIp };
  }

  const peerVersion = isIP(peerIp);
  const isTrustedPeer =
    peerVersion === 4
      ? trustedProxyBlockList.check(peerIp, 'ipv4')
      : peerVersion === 6
        ? trustedProxyBlockList.check(peerIp, 'ipv6')
        : false;
  if (!isTrustedPeer) {
    return { ok: true, clientIp: peerIp };
  }

  const rawXff = req.headers['x-forwarded-for'];
  if (rawXff === undefined) {
    return {
      ok: false,
      statusCode: 400,
      message: 'Bad Request: missing X-Forwarded-For header from trusted proxy',
    };
  }
  if (Array.isArray(rawXff)) {
    if (rawXff.length !== 1) {
      return {
        ok: false,
        statusCode: 400,
        message: 'Bad Request: multiple X-Forwarded-For headers are not permitted',
      };
    }
  }
  const singleXff = (Array.isArray(rawXff) ? rawXff[0]! : rawXff).trim();
  if (singleXff.length === 0) {
    return {
      ok: false,
      statusCode: 400,
      message: 'Bad Request: empty X-Forwarded-For header from trusted proxy',
    };
  }
  if (singleXff.includes(',')) {
    return {
      ok: false,
      statusCode: 400,
      message: 'Bad Request: X-Forwarded-For must contain a single client IP',
    };
  }
  if (isIP(singleXff) === 0) {
    return {
      ok: false,
      statusCode: 400,
      message: 'Bad Request: invalid IP address in X-Forwarded-For header',
    };
  }
  return { ok: true, clientIp: normalizeIpAddress(singleXff) };
}

interface AuthFailureEntry {
  count: number;
  windowStart: number;
  blockedUntil: number;
}

/**
 * Starts a fail-closed, stateless Streamable HTTP MCP server using Node's built-in HTTP server
 * and `@modelcontextprotocol/server`'s `createMcpHandler` (supporting both 2025-11-25 and 2026-07-28).
 */
export async function startHttpMcpServer(
  options: HttpMcpServerOptions,
): Promise<RunningHttpMcpServer> {
  if (
    typeof options.authToken !== 'string' ||
    options.authToken.length < MIN_HTTP_AUTH_TOKEN_LENGTH ||
    options.authToken.trim().length < MIN_HTTP_AUTH_TOKEN_LENGTH
  ) {
    throw new Error(
      `HTTP MCP server refused to start: authToken must be at least ${MIN_HTTP_AUTH_TOKEN_LENGTH} non-whitespace characters.`,
    );
  }

  const host = options.host?.trim() || DEFAULT_HTTP_HOST;
  const requestedPort = options.port ?? DEFAULT_HTTP_PORT;
  if (!Number.isInteger(requestedPort) || requestedPort < 0 || requestedPort > 65_535) {
    throw new Error(`Invalid HTTP port: ${String(requestedPort)}`);
  }

  const requestTimeoutMs = options.requestTimeoutMs ?? DEFAULT_HTTP_REQUEST_TIMEOUT_MS;
  if (!Number.isFinite(requestTimeoutMs) || requestTimeoutMs <= 0) {
    throw new Error(`Invalid requestTimeoutMs: ${String(options.requestTimeoutMs)}`);
  }
  const normalizedRequestTimeoutMs = Math.floor(requestTimeoutMs);

  const maxConcurrentRequests =
    options.maxConcurrentRequests ?? DEFAULT_HTTP_MAX_CONCURRENT_REQUESTS;
  if (!Number.isInteger(maxConcurrentRequests) || maxConcurrentRequests < 1) {
    throw new Error(`Invalid maxConcurrentRequests: ${String(options.maxConcurrentRequests)}`);
  }

  const trustedProxyBlockList = buildTrustedProxyBlockList(options.trustedProxies);

  const authFailureMaxAttempts =
    options.authFailureMaxAttempts ?? DEFAULT_HTTP_AUTH_FAILURE_LIMIT;
  const authFailureWindowMs =
    options.authFailureWindowMs ?? DEFAULT_HTTP_AUTH_FAILURE_WINDOW_MS;
  const authFailureBlockSeconds =
    options.authFailureBlockSeconds ?? DEFAULT_HTTP_AUTH_BLOCK_SECONDS;

  const authToken = options.authToken.trim();
  const expectedTokenDigest = createHash('sha256').update(authToken, 'utf8').digest();
  const allowedHostnames = buildAllowedHostnames(host);
  const originAllowlist = buildAllowedOrigins(host, options.allowedOrigins);
  const activeControllers = new Set<AbortController>();
  const authFailuresByIp = new Map<string, AuthFailureEntry>();
  let inFlightRequests = 0;
  let closing = false;

  const logSafe = (line: string) => {
    options.logger?.(redactText(line, [authToken]));
  };

  const sdkLogger = createStderrSdkLogger({
    extraSecrets: [authToken],
    write: (line) => {
      logSafe(line);
    },
  });

  const mcpHandler = createMcpHandler(
    () => {
      const mcpServer = options.createServer();
      disableTasksForStatelessHttp(mcpServer);
      return mcpServer;
    },
    {
      legacy: 'stateless',
      maxRequestBodySize: MAX_HTTP_REQUEST_BODY_BYTES,
      onerror: (err) => {
        logSafe(`HTTP MCP handler error: ${redactError(err, [authToken])}`);
      },
      logger: sdkLogger,
    },
  );

  const pruneExpiredAuthFailures = (now: number) => {
    if (authFailuresByIp.size < MAX_TRACKED_AUTH_FAILURE_IPS) {
      return;
    }
    for (const [ip, entry] of authFailuresByIp.entries()) {
      if (entry.blockedUntil <= now && now - entry.windowStart >= authFailureWindowMs) {
        authFailuresByIp.delete(ip);
      }
    }
    if (authFailuresByIp.size >= MAX_TRACKED_AUTH_FAILURE_IPS) {
      const oldestKey = authFailuresByIp.keys().next().value;
      if (oldestKey !== undefined) {
        authFailuresByIp.delete(oldestKey);
      }
    }
  };

  let boundPort = requestedPort;

  const handleRequest = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    if (closing) {
      sendJsonRpcError(res, 503, -32000, 'Server is shutting down', { Connection: 'close' });
      return;
    }

    const rawHostHeader = req.headers.host;
    const hostResult = validateHostHeader(rawHostHeader, allowedHostnames);
    if (!hostResult.ok) {
      logSafe(`Rejected request with invalid Host header (${hostResult.errorCode}).`);
      sendJsonRpcError(res, 403, -32000, 'Forbidden: invalid Host header');
      return;
    }
    // eslint-disable-next-line no-control-regex
    if (typeof rawHostHeader === 'string' && /[\x00-\x1f\x7f@/?#\s]/.test(rawHostHeader)) {
      logSafe('Rejected request with malformed or credentialed Host header.');
      sendJsonRpcError(res, 403, -32000, 'Forbidden: invalid Host header');
      return;
    }

    const originResult = validateRequestOrigin(req.headers.origin, originAllowlist);
    if (!originResult.ok) {
      logSafe(`Rejected request with invalid Origin header (${originResult.errorCode}).`);
      sendJsonRpcError(res, 403, -32000, 'Forbidden: invalid Origin header');
      return;
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(req.url ?? '/', 'http://localhost');
    } catch {
      sendJsonRpcError(res, 400, -32600, 'Bad Request: invalid URL');
      return;
    }

    const method = (req.method ?? 'GET').toUpperCase();

    if (parsedUrl.pathname === '/healthz') {
      if (method !== 'GET') {
        sendJsonRpcError(res, 405, -32000, 'Method not allowed', { Allow: 'GET' });
        return;
      }
      sendJsonResponse(res, 200, { ok: true });
      return;
    }

    if (parsedUrl.pathname !== '/mcp') {
      sendJsonRpcError(res, 404, -32000, 'Not found');
      return;
    }

    const corsHeaders = buildCorsHeaders(req.headers.origin);

    if (method === 'OPTIONS') {
      if (res.writableEnded || res.destroyed) {
        return;
      }
      res.statusCode = 204;
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      if (corsHeaders) {
        for (const [key, value] of Object.entries(corsHeaders)) {
          res.setHeader(key, value);
        }
      } else {
        res.setHeader('Allow', 'POST, OPTIONS');
        res.setHeader('Vary', 'Origin');
      }
      res.end();
      return;
    }

    const clientIpResult = resolveClientIpForRateLimit(req, trustedProxyBlockList);
    if (!clientIpResult.ok) {
      logSafe(`Rejected /mcp request due to invalid proxy forwarding header (${clientIpResult.message}).`);
      sendJsonRpcError(res, clientIpResult.statusCode, -32600, clientIpResult.message, corsHeaders);
      return;
    }

    const clientIp = clientIpResult.clientIp;
    const now = Date.now();
    const existingFailure = authFailuresByIp.get(clientIp);
    if (existingFailure && existingFailure.blockedUntil > now) {
      logSafe('Rejected /mcp request due to per-IP authentication rate limit.');
      sendJsonRpcError(res, 429, -32000, 'Too Many Requests: authentication rate limit exceeded', {
        ...(corsHeaders ?? {}),
        'Retry-After': String(authFailureBlockSeconds),
      });
      return;
    }

    if (!verifyBearerAuthorization(req.headers.authorization, expectedTokenDigest)) {
      pruneExpiredAuthFailures(now);
      let entry = authFailuresByIp.get(clientIp);
      if (!entry || now - entry.windowStart >= authFailureWindowMs) {
        entry = { count: 0, windowStart: now, blockedUntil: 0 };
      }
      entry.count += 1;
      if (entry.count > authFailureMaxAttempts) {
        entry.blockedUntil = now + authFailureBlockSeconds * 1000;
        authFailuresByIp.set(clientIp, entry);
        logSafe('Throttled /mcp client after repeated authentication failures.');
        sendJsonRpcError(
          res,
          429,
          -32000,
          'Too Many Requests: authentication rate limit exceeded',
          {
            ...(corsHeaders ?? {}),
            'Retry-After': String(authFailureBlockSeconds),
          },
        );
        return;
      }
      authFailuresByIp.set(clientIp, entry);
      logSafe('Rejected /mcp request due to missing or invalid Bearer token.');
      sendJsonRpcError(res, 401, -32000, 'Unauthorized', {
        ...(corsHeaders ?? {}),
        'WWW-Authenticate': 'Bearer',
      });
      return;
    }

    if (existingFailure) {
      authFailuresByIp.delete(clientIp);
    }

    if (method !== 'POST') {
      sendJsonRpcError(res, 405, -32000, 'Method not allowed', {
        ...(corsHeaders ?? {}),
        Allow: 'POST, OPTIONS',
      });
      return;
    }

    if (inFlightRequests >= maxConcurrentRequests) {
      logSafe(`Rejected /mcp request: concurrent request limit (${maxConcurrentRequests}) exceeded.`);
      sendJsonRpcError(res, 503, -32000, 'Service Unavailable: too many concurrent requests', {
        ...(corsHeaders ?? {}),
        'Retry-After': '1',
      });
      return;
    }

    inFlightRequests += 1;
    try {
      const bodyResult = await readBoundedBody(req, MAX_HTTP_REQUEST_BODY_BYTES);
      if (!bodyResult.ok) {
        if (bodyResult.statusCode === 413) {
          await drainOversizedRequest(
            req,
            bodyResult.bytesRead ?? 0,
            bodyResult.declaredLength,
          );
          sendJsonRpcError(res, 413, -32000, bodyResult.message, {
            ...(corsHeaders ?? {}),
            Connection: 'close',
          });
          return;
        }
        sendJsonRpcError(res, bodyResult.statusCode, -32700, bodyResult.message, corsHeaders);
        return;
      }

      const subscriptionListenMatch = matchJsonRpcMethod(bodyResult.body, 'subscriptions/listen');
      if (subscriptionListenMatch.matched) {
        sendJsonRpcError(
          res,
          404,
          -32601,
          'Method "subscriptions/listen" is not supported on stateless HTTP.',
          corsHeaders,
          subscriptionListenMatch.id,
        );
        return;
      }

      const fallbackHost = `${formatHostForUrl(host)}:${boundPort}`;
      const ac = new AbortController();
      let timedOut = false;
      const onResClose = () => {
        if (!res.writableFinished && !res.writableEnded && !ac.signal.aborted) {
          ac.abort(new Error('Client disconnected'));
        }
      };
      res.on('close', onResClose);
      const timeoutTimer = setTimeout(() => {
        timedOut = true;
        if (!ac.signal.aborted) {
          ac.abort(new Error('Request execution timeout'));
        }
      }, normalizedRequestTimeoutMs);
      timeoutTimer.unref?.();

      activeControllers.add(ac);

      try {
        const webRequest = buildWebRequest(
          req,
          `${parsedUrl.pathname}${parsedUrl.search}`,
          fallbackHost,
          bodyResult.body,
          ac.signal,
        );
        const webResponse = await mcpHandler.fetch(webRequest);
        if (timedOut && !res.headersSent) {
          await webResponse.body?.cancel().catch(() => {});
          sendJsonRpcError(
            res,
            504,
            -32000,
            'Gateway Timeout: request execution exceeded timeout',
            corsHeaders,
          );
          return;
        }
        await writeWebResponseToNode(webResponse, res, corsHeaders);
      } catch (error) {
        if (timedOut && !res.headersSent) {
          sendJsonRpcError(
            res,
            504,
            -32000,
            'Gateway Timeout: request execution exceeded timeout',
            corsHeaders,
          );
        } else if (ac.signal.aborted && (res.destroyed || res.writableEnded)) {
          // Client closed connection prematurely; nothing left to write.
        } else {
          logSafe(`HTTP MCP request failed: ${redactError(error, [authToken])}`);
          if (!res.headersSent) {
            sendJsonRpcError(res, 500, -32603, 'Internal server error', corsHeaders);
          } else if (!res.destroyed && !res.writableEnded) {
            res.end();
          }
        }
      } finally {
        activeControllers.delete(ac);
        clearTimeout(timeoutTimer);
        res.off('close', onResClose);
      }
    } finally {
      inFlightRequests -= 1;
    }
  };

  const httpServer = createServer((req, res) => {
    void handleRequest(req, res).catch((error) => {
      logSafe(`Unhandled HTTP handler error: ${redactError(error, [authToken])}`);
      if (!res.headersSent) {
        sendJsonRpcError(res, 500, -32603, 'Internal server error');
      } else if (!res.destroyed && !res.writableEnded) {
        res.end();
      }
    });
  });

  httpServer.requestTimeout = normalizedRequestTimeoutMs;
  httpServer.headersTimeout = Math.min(DEFAULT_HTTP_HEADERS_TIMEOUT_MS, normalizedRequestTimeoutMs);

  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error) => {
      httpServer.off('listening', onListening);
      reject(err);
    };
    const onListening = () => {
      httpServer.off('error', onError);
      resolve();
    };
    httpServer.once('error', onError);
    httpServer.once('listening', onListening);
    httpServer.listen(requestedPort, host);
  });

  const address = httpServer.address();
  if (!address || typeof address === 'string') {
    await new Promise<void>((resolve) => httpServer.close(() => resolve()));
    throw new Error('Failed to resolve listening TCP port for HTTP MCP server.');
  }

  boundPort = address.port;
  const resolvedHost = address.address || host;
  const url = `http://${formatHostForUrl(resolvedHost)}:${boundPort}`;
  logSafe(`HTTP MCP server listening on ${url}/mcp`);

  return {
    url,
    host: resolvedHost,
    port: boundPort,
    close: async () => {
      if (closing) {
        return;
      }
      closing = true;
      for (const ac of activeControllers) {
        if (!ac.signal.aborted) {
          ac.abort(new Error('HTTP MCP server is shutting down'));
        }
      }
      await mcpHandler.close().catch(() => {});
      httpServer.closeIdleConnections?.();
      httpServer.closeAllConnections?.();
      await new Promise<void>((resolve, reject) => {
        httpServer.close((err) => {
          if (err && (err as NodeJS.ErrnoException).code !== 'ERR_SERVER_NOT_RUNNING') {
            reject(err);
            return;
          }
          resolve();
        });
      });
    },
  };
}
