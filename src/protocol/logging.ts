import { inspect } from 'node:util';
import {
  type LoggingLevel,
  type McpServer,
  ProtocolError,
  ProtocolErrorCode,
  type SdkLogger,
} from '@modelcontextprotocol/server';
import type { TargetRegistry } from '../config/target-registry.js';
import {
  collectTargetSecrets,
  redactError,
  redactText,
} from '../security/redact.js';

export const RFC5424_LOG_LEVELS: readonly LoggingLevel[] = [
  'debug',
  'info',
  'notice',
  'warning',
  'error',
  'critical',
  'alert',
  'emergency',
] as const;

const LOG_LEVEL_SEVERITY = new Map<LoggingLevel, number>(
  RFC5424_LOG_LEVELS.map((level, index) => [level, index]),
);

const FORBIDDEN_LOG_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Collects all configured target secrets from a TargetRegistry plus any caller-provided secrets.
 */
export function collectAllSecrets(
  registry?: TargetRegistry,
  extraSecrets: readonly string[] = [],
): string[] {
  const collected = new Set<string>();
  if (registry) {
    for (const id of registry.listTargetIds()) {
      for (const secret of collectTargetSecrets(registry.get(id))) {
        if (secret.length > 0) {
          collected.add(secret);
        }
      }
    }
    const httpAuthToken = registry.getHttpConfig()?.authToken;
    if (httpAuthToken && httpAuthToken.length > 0) {
      collected.add(httpAuthToken);
    }
  }
  for (const secret of extraSecrets) {
    if (secret.length > 0) {
      collected.add(secret);
    }
  }
  return [...collected];
}

/**
 * Formats arbitrary SDK diagnostic arguments into a single secret-redacted line.
 */
export function formatSdkLogArgs(
  args: readonly unknown[],
  secrets: readonly string[] = [],
): string {
  const parts: string[] = [];
  for (const arg of args) {
    let text: string;
    if (typeof arg === 'string') {
      text = redactText(arg, secrets);
    } else if (arg instanceof Error) {
      text = redactError(arg, secrets);
    } else {
      text = redactText(inspect(arg, { depth: 3, breakLength: Infinity }), secrets);
    }
    const normalized = text.replace(/[\r\n]+/g, ' ').trim();
    if (normalized.length > 0) {
      parts.push(normalized);
    }
  }
  return parts.join(' ');
}

export interface CreateStderrSdkLoggerOptions {
  readonly registry?: TargetRegistry;
  readonly extraSecrets?: readonly string[];
  readonly write?: (line: string) => void;
  readonly includeDebug?: boolean;
}

/**
 * Builds an `@modelcontextprotocol/server` `SdkLogger` that routes redacted warnings
 * to stderr (or a caller-supplied sink) and discards debug output by default so SDK
 * diagnostics never write non-JSON-RPC bytes to stdout in stdio transport mode.
 */
export function createStderrSdkLogger(
  options: CreateStderrSdkLoggerOptions = {},
): SdkLogger {
  const write =
    options.write ??
    ((line: string) => {
      process.stderr.write(`[hestiacp-mcp] ${line}\n`);
    });

  const emit = (prefix: string, args: unknown[]) => {
    const secrets = collectAllSecrets(options.registry, options.extraSecrets);
    const formatted = formatSdkLogArgs(args, secrets);
    if (formatted.length > 0) {
      write(`${prefix} ${formatted}`);
    }
  };

  if (options.includeDebug === true) {
    return {
      warn: (...args: unknown[]) => {
        emit('[mcp-sdk]', args);
      },
      debug: (...args: unknown[]) => {
        emit('[mcp-sdk:debug]', args);
      },
    };
  }

  return {
    warn: (...args: unknown[]) => {
      emit('[mcp-sdk]', args);
    },
  };
}

function redactLogValue(
  value: unknown,
  secrets: readonly string[],
  seen = new WeakSet<object>(),
): unknown {
  if (typeof value === 'string') {
    return redactText(value, secrets);
  }
  if (value instanceof Error) {
    return redactError(value, secrets);
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) {
      return '[Circular]';
    }
    seen.add(value);
    return value.map((item) => redactLogValue(item, secrets, seen));
  }
  if (value !== null && typeof value === 'object') {
    if (seen.has(value)) {
      return '[Circular]';
    }
    seen.add(value);
    const clean: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value)) {
      if (FORBIDDEN_LOG_KEYS.has(key)) {
        continue;
      }
      clean[key] = redactLogValue(entry, secrets, seen);
    }
    return clean;
  }
  return value;
}

export interface McpLogBridgeOptions {
  readonly registry?: TargetRegistry;
  readonly defaultLevel?: LoggingLevel;
  readonly defaultLogger?: string;
  readonly extraSecrets?: readonly string[];
}

/**
 * Bridges structured, secret-redacted server diagnostics to MCP `notifications/message`
 * while honoring client `logging/setLevel` severity thresholds (defaulting to `'warning'`).
 */
export class McpLogBridge {
  private readonly server: McpServer;
  private readonly registry?: TargetRegistry;
  private readonly defaultLogger: string;
  private readonly extraSecrets: readonly string[];
  private minLevel: LoggingLevel;

  constructor(server: McpServer, options: McpLogBridgeOptions = {}) {
    this.server = server;
    this.registry = options.registry;
    this.defaultLogger = options.defaultLogger ?? 'hestiacp-mcp';
    this.extraSecrets = options.extraSecrets ?? [];
    this.minLevel = options.defaultLevel ?? 'warning';

    if (!this.server.server.getCapabilities().logging && !this.server.isConnected()) {
      this.server.server.registerCapabilities({ logging: {} });
    }

    if (this.server.server.getCapabilities().logging) {
      this.server.server.setRequestHandler('logging/setLevel', async (request) => {
        const nextLevel = request.params.level;
        if (!LOG_LEVEL_SEVERITY.has(nextLevel)) {
          throw new ProtocolError(
            ProtocolErrorCode.InvalidParams,
            `Unsupported logging level "${String(nextLevel)}".`,
          );
        }
        this.minLevel = nextLevel;
        return {};
      });
    }
  }

  getLevel(): LoggingLevel {
    return this.minLevel;
  }

  setLevel(level: LoggingLevel): void {
    if (!LOG_LEVEL_SEVERITY.has(level)) {
      throw new Error(`Unsupported logging level "${String(level)}".`);
    }
    this.minLevel = level;
  }

  shouldLog(level: LoggingLevel): boolean {
    const msgSeverity = LOG_LEVEL_SEVERITY.get(level);
    const minSeverity = LOG_LEVEL_SEVERITY.get(this.minLevel);
    if (msgSeverity === undefined || minSeverity === undefined) {
      return false;
    }
    return msgSeverity >= minSeverity;
  }

  /**
   * Sends a redacted MCP logging notification if severity >= current threshold and connected.
   * Never throws on disconnected, uninitialized, or unsupported-era transports.
   */
  async log(
    level: LoggingLevel,
    data: unknown,
    logger: string = this.defaultLogger,
    extraSecrets: readonly string[] = [],
  ): Promise<boolean> {
    if (!this.shouldLog(level)) {
      return false;
    }
    if (!this.server.isConnected()) {
      return false;
    }

    const secrets = collectAllSecrets(this.registry, [
      ...this.extraSecrets,
      ...extraSecrets,
    ]);
    const redactedData = redactLogValue(data, secrets);
    const redactedLogger = redactText(logger, secrets);

    try {
      await this.server.sendLoggingMessage({
        level,
        logger: redactedLogger,
        data: redactedData,
      });
      return true;
    } catch {
      return false;
    }
  }

  debug(data: unknown, logger?: string, extraSecrets?: readonly string[]): Promise<boolean> {
    return this.log('debug', data, logger, extraSecrets);
  }

  info(data: unknown, logger?: string, extraSecrets?: readonly string[]): Promise<boolean> {
    return this.log('info', data, logger, extraSecrets);
  }

  notice(data: unknown, logger?: string, extraSecrets?: readonly string[]): Promise<boolean> {
    return this.log('notice', data, logger, extraSecrets);
  }

  warning(data: unknown, logger?: string, extraSecrets?: readonly string[]): Promise<boolean> {
    return this.log('warning', data, logger, extraSecrets);
  }

  error(data: unknown, logger?: string, extraSecrets?: readonly string[]): Promise<boolean> {
    return this.log('error', data, logger, extraSecrets);
  }

  critical(data: unknown, logger?: string, extraSecrets?: readonly string[]): Promise<boolean> {
    return this.log('critical', data, logger, extraSecrets);
  }

  alert(data: unknown, logger?: string, extraSecrets?: readonly string[]): Promise<boolean> {
    return this.log('alert', data, logger, extraSecrets);
  }

  emergency(data: unknown, logger?: string, extraSecrets?: readonly string[]): Promise<boolean> {
    return this.log('emergency', data, logger, extraSecrets);
  }
}
