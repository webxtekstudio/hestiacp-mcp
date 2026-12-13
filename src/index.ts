#!/usr/bin/env node

import {
  readFileSync,
  realpathSync,
} from 'node:fs';
import { fileURLToPath } from 'node:url';
import { StdioServerTransport } from '@modelcontextprotocol/server/stdio';
import { runDoctorCli } from './cli/doctor.js';
import { runInitCliAsync } from './cli/init.js';
import { formatStartupConfigError } from './config/env.js';
import { TargetRegistry } from './config/target-registry.js';
import { createStderrSdkLogger } from './protocol/logging.js';
import {
  validateAuditLogPath,
  verifyAuditLogSegments,
  type AuditChainStatus,
} from './security/audit-log.js';
import { redactError, redactText } from './security/redact.js';
import { createHestiaMcpServer } from './server.js';
import { createHestiaExecutor } from './tools/executor.js';
import {
  DEFAULT_HTTP_HOST,
  DEFAULT_HTTP_PORT,
  MIN_HTTP_AUTH_TOKEN_LENGTH,
  startHttpMcpServer,
} from './transport/http-server.js';

const DEFAULT_AUDIT_TAIL = 50;
const MAX_AUDIT_TAIL = 10_000;

function readPackageVersion(): string {
  try {
    const pkgPath = new URL('../package.json', import.meta.url);
    const parsed = JSON.parse(readFileSync(pkgPath, 'utf8')) as { version?: unknown };
    return typeof parsed.version === 'string' && parsed.version.length > 0 ? parsed.version : '1.3.4';
  } catch {
    return '1.3.4';
  }
}

function logStderr(message: string): void {
  process.stderr.write(`[hestiacp-mcp] ${message}\n`);
}

export interface AuditChainVerification {
  readonly valid: boolean;
  readonly checkedCount: number;
  readonly startsAtGenesis?: boolean;
  readonly partialChain?: boolean;
  readonly status?: AuditChainStatus;
  readonly brokenIndex?: number;
  readonly reason?: string;
}

export interface RunAuditCliOptions {
  readonly argv: readonly string[];
  readonly env: NodeJS.ProcessEnv;
  readonly stdout?: (s: string) => void;
  readonly stderr?: (s: string) => void;
}

function formatAuditHelp(): string {
  return [
    'Usage:',
    '  hestiacp-mcp audit [--tail <N>] [--json]',
    '',
    'Options:',
    `  --tail <N>   Number of recent audit entries to display (1..${MAX_AUDIT_TAIL}, default: ${DEFAULT_AUDIT_TAIL})`,
    '  --json       Emit machine-readable JSON output including hash chain verification',
    '  --help | -h  Print this help text and exit',
    '',
    'Environment:',
    '  HESTIACP_AUDIT_LOG  Path to the JSONL audit log file to inspect and verify',
    '',
  ].join('\n');
}

export function runAuditCli(options: RunAuditCliOptions): number {
  const writeStdout = options.stdout ?? ((s: string) => process.stdout.write(s));
  const writeStderr = options.stderr ?? ((s: string) => process.stderr.write(s));
  let tailCount = DEFAULT_AUDIT_TAIL;
  let jsonOutput = false;
  let help = false;

  const fail = (message: string): number => {
    if (jsonOutput) {
      writeStdout(`${JSON.stringify({ ok: false, error: message }, null, 2)}\n`);
    } else {
      writeStderr(`[hestiacp-mcp] ${message}\n`);
    }
    return 1;
  };

  for (let i = 0; i < options.argv.length; i += 1) {
    const arg = options.argv[i]!;
    if (arg === '--help' || arg === '-h') {
      help = true;
      continue;
    }
    if (arg === '--json') {
      jsonOutput = true;
      continue;
    }
    if (arg === '--tail' || arg.startsWith('--tail=')) {
      let rawTail: string;
      if (arg.startsWith('--tail=')) {
        rawTail = arg.slice('--tail='.length);
      } else {
        const next = options.argv[i + 1];
        if (!next || next.startsWith('--')) {
          return fail('Flag --tail requires a positive integer value.');
        }
        rawTail = next;
        i += 1;
      }
      if (!/^\d+$/.test(rawTail.trim())) {
        return fail(`Invalid --tail value "${rawTail}" (expected integer 1..${MAX_AUDIT_TAIL}).`);
      }
      const parsedTail = Number.parseInt(rawTail.trim(), 10);
      if (!Number.isInteger(parsedTail) || parsedTail < 1 || parsedTail > MAX_AUDIT_TAIL) {
        return fail(`Invalid --tail value "${rawTail}" (expected integer 1..${MAX_AUDIT_TAIL}).`);
      }
      tailCount = parsedTail;
      continue;
    }
    return fail(`Unknown option "${arg}" for hestiacp-mcp audit.`);
  }

  if (help) {
    writeStdout(formatAuditHelp());
    return 0;
  }

  const rawAuditPath = options.env.HESTIACP_AUDIT_LOG;
  if (!rawAuditPath || rawAuditPath.trim().length === 0) {
    return fail(
      'HESTIACP_AUDIT_LOG is not configured. Set HESTIACP_AUDIT_LOG=<path> to inspect persisted audit events.',
    );
  }

  let resolvedPath: string;
  try {
    resolvedPath = validateAuditLogPath(rawAuditPath);
  } catch (error) {
    return fail(redactError(error));
  }

  let segments;
  try {
    segments = verifyAuditLogSegments(resolvedPath);
  } catch (error) {
    return fail(redactError(error));
  }

  if (!segments.hasBackupSegment && !segments.hasActiveSegment) {
    return fail(`Audit log file does not exist: ${resolvedPath}`);
  }

  const tailedEvents = segments.events.slice(-tailCount);
  const chainIntegrity = {
    valid: segments.valid,
    checked: segments.checked,
    checkedCount: segments.checkedCount,
    startsAtGenesis: segments.startsAtGenesis,
    partialChain: segments.partialChain,
    status: segments.status,
    ...(segments.brokenAtIndex !== undefined ? { brokenAtIndex: segments.brokenAtIndex } : {}),
    ...(segments.brokenIndex !== undefined ? { brokenIndex: segments.brokenIndex } : {}),
    ...(segments.reason !== undefined ? { reason: segments.reason } : {}),
  };
  const ok = segments.status !== 'broken';

  const formatChainStatusLabel = (): string => {
    switch (segments.status) {
      case 'valid_complete':
        return `VALID (complete from genesis, ${segments.checkedCount} checked)`;
      case 'valid_partial':
        return `VALID (partial chain: rotated or missing prefix, ${segments.checkedCount} checked)`;
      case 'empty':
        return 'EMPTY (0 entries)';
      case 'legacy':
        return `LEGACY (${segments.totalEvents} pre-hash entries)`;
      case 'broken':
        return `BROKEN (${segments.reason ?? 'integrity check failed'})`;
    }
  };

  if (jsonOutput) {
    writeStdout(
      `${JSON.stringify(
        {
          ok,
          filePath: segments.filePath,
          backupPath: segments.backupPath,
          hasBackupSegment: segments.hasBackupSegment,
          hasActiveSegment: segments.hasActiveSegment,
          segmentsRead: segments.segmentsRead,
          backupEventCount: segments.backupEventCount,
          activeEventCount: segments.activeEventCount,
          totalEvents: segments.totalEvents,
          returnedEvents: tailedEvents.length,
          status: segments.status,
          startsAtGenesis: segments.startsAtGenesis,
          partialChain: segments.partialChain,
          chainIntegrity,
          events: tailedEvents,
        },
        null,
        2,
      )}\n`,
    );
  } else {
    const outLines: string[] = [
      `hestiacp-mcp audit: ${segments.filePath}`,
      `Segments: ${segments.segmentsRead.length > 0 ? segments.segmentsRead.join(' -> ') : 'none'} (backup=${segments.backupEventCount}, active=${segments.activeEventCount})`,
      `Events: ${tailedEvents.length} shown of ${segments.totalEvents} total | Hash chain: ${formatChainStatusLabel()}`,
      '',
    ];
    for (const ev of tailedEvents) {
      outLines.push(
        `${ev.timestamp} [${ev.decision}] target=${ev.targetId} tool=${ev.tool} cmd=${ev.command} risk=${ev.risk} ok=${String(ev.ok)} (${ev.durationMs}ms)${ev.reasonCode ? ` reason=${ev.reasonCode}` : ''}`,
      );
    }
    writeStdout(`${outLines.join('\n')}\n`);
  }

  return ok ? 0 : 1;
}

function formatHelpText(serverVersion: string): string {
  return [
    `@webxtekstudio/hestiacp-mcp v${serverVersion}`,
    '',
    'Usage:',
    '  hestiacp-mcp                     Start the MCP server over stdio (default)',
    '  hestiacp-mcp --http              Start the stateless Streamable HTTP MCP server',
    '  hestiacp-mcp init [options]      Print stdout-only MCP client and servers.json snippets',
    '  hestiacp-mcp doctor [options]    Run pre-flight config, catalog, knowledge, and target checks',
    '  hestiacp-mcp audit [options]     Inspect HESTIACP_AUDIT_LOG and verify hash chain integrity',
    '  hestiacp-mcp --version | -v      Print package version and exit',
    '  hestiacp-mcp --help | -h         Print this help text and exit',
    '',
    'Init options:',
    '  --mode <mode>                    basic | medium | pro | ultra (pro recommended; interactive TTY prompts if omitted)',
    '  --non-interactive                Disable interactive TTY mode picker and fail closed if --mode is omitted',
    '  --client <name>                  claude | cursor | vscode | codex | antigravity | windsurf | generic (default: generic)',
    '  --transport <kind>               ssh | api (default: ssh)',
    '  --http                           Emit Streamable HTTP client config (url + Bearer header)',
    '  --toolsets <value>               minimal | ops | all | dynamic | comma-separated list (default: dynamic in basic, all in medium+)',
    '  --target <id>                    Target identifier (default: default)',
    '  --json                           Emit machine-readable JSON output (requires --mode)',
    '',
    'Audit options:',
    '  --tail <N>                       Show last N entries (1..10000, default: 50)',
    '  --json                           Emit machine-readable JSON with hash chain status',
    '',
    'Doctor options:',
    '  --json                           Emit machine-readable JSON diagnostics',
    '  --probe                          Run strictly read-only target version and platform probes',
    '  --security                       Run offline security posture audit (permissions, keys, flags)',
    '  --print-sudoers                  Print 100% literal sudoers rules for SSH sudo mode',
    '  --mode <mode>                    Access mode preset for --print-sudoers (basic | medium | pro | ultra)',
    '  --target <id>                    Target identifier for --print-sudoers (with --probe)',
    '  --user <name>                    Service username for --print-sudoers (default: hestia-mcp)',
    '  --include-mutations              Uncomment opt-in system mutation rules in --print-sudoers',
    '  --include-write                  Uncomment safe curated write-tier rules in --print-sudoers',
    '  --include-toolkit-ops            Uncomment companion toolkit parameterized ops in --print-sudoers',
    '  --include-overlay                Uncomment HESTIACP_OVERLAY_DIR literal rules in --print-sudoers',
    '',
    'Key environment variables:',
    '  HESTIACP_MODE                    "basic" | "medium" | "pro" | "ultra" (default: basic, read-only)',
    '  HESTIACP_REQUIRE_MODE            "true" to require explicit HESTIACP_MODE at startup',
    '  HESTIACP_TRANSPORT               "api" or "ssh"',
    '  HESTIACP_SERVERS_FILE            Multi-target JSON config path (0600/0400 on POSIX)',
    '  HESTIACP_TOOLSETS                "dynamic" (default in basic), "all" (default in medium+), "minimal", "ops", or comma-separated toolsets',
    '  HESTIACP_DYNAMIC_TOOLSETS        "true" to enable runtime toolset toggling via hestia_manage_toolsets',
    '  HESTIACP_HTTP_ENABLED            "true" to start Streamable HTTP transport instead of stdio',
    '  HESTIACP_HTTP_HOST               HTTP bind host (default: 127.0.0.1)',
    '  HESTIACP_HTTP_PORT               HTTP listen port (default: 3100)',
    '  HESTIACP_HTTP_AUTH_TOKEN         Required Bearer token (>= 32 chars) when HTTP transport is active',
    '  HESTIACP_HTTP_ALLOWED_ORIGINS    Optional comma-separated http/https Origin allowlist',
    '  HESTIACP_HTTP_TRUSTED_PROXIES    Optional comma-separated trusted proxy IPs or CIDRs for X-Forwarded-For',
    '  HESTIACP_AUDIT_LOG               Optional JSONL audit ledger file path',
    '  HESTIACP_OVERLAY_DIR             Optional local overlay directory',
    '  HESTIACP_SSH_MAX_CONCURRENT      Per-target SSH concurrency limit (1..16, default: 4)',
    '  HESTIACP_SSH_READ_RETRIES        Read-only SSH exit-255 retry count (0..2, default: 1)',
    '',
  ].join('\n');
}

async function main(): Promise<void> {
  const serverVersion = readPackageVersion();
  const subcommand = process.argv[2];

  if (subcommand === '--version' || subcommand === '-v') {
    process.stdout.write(`${serverVersion}\n`);
    return;
  }

  if (subcommand === '--help' || subcommand === '-h') {
    process.stdout.write(formatHelpText(serverVersion));
    return;
  }

  if (subcommand === 'init') {
    const exitCode = await runInitCliAsync({
      argv: process.argv.slice(3),
      serverVersion,
    });
    process.exitCode = exitCode;
    return;
  }

  if (subcommand === 'doctor') {
    const exitCode = await runDoctorCli({
      argv: process.argv.slice(3),
      env: process.env,
      serverVersion,
    });
    process.exitCode = exitCode;
    return;
  }

  if (subcommand === 'audit') {
    const exitCode = runAuditCli({
      argv: process.argv.slice(3),
      env: process.env,
    });
    process.exitCode = exitCode;
    return;
  }

  const registry = TargetRegistry.fromEnv(process.env);
  const quietStartup =
    process.argv.slice(2).includes('--quiet') ||
    process.env.HESTIACP_QUIET?.trim().toLowerCase() === 'true';
  if (!registry.accessModeExplicit && !quietStartup) {
    logStderr(
      `Warning: HESTIACP_MODE is unset; defaulting to "${registry.accessMode}" posture. Set HESTIACP_MODE=basic|medium|pro|ultra (or run hestiacp-mcp init --mode <mode>).`,
    );
  }
  const httpFlag = process.argv.slice(2).includes('--http');
  const httpConfig = registry.getHttpConfig();
  const httpEnabled = httpFlag || Boolean(httpConfig?.enabled);

  if (httpEnabled) {
    const authToken = httpConfig?.authToken ?? process.env.HESTIACP_HTTP_AUTH_TOKEN?.trim();
    if (
      typeof authToken !== 'string' ||
      authToken.length < MIN_HTTP_AUTH_TOKEN_LENGTH ||
      authToken.trim().length < MIN_HTTP_AUTH_TOKEN_LENGTH
    ) {
      logStderr(
        `HTTP MCP server refused to start: HESTIACP_HTTP_AUTH_TOKEN must be set and at least ${MIN_HTTP_AUTH_TOKEN_LENGTH} non-whitespace characters.`,
      );
      process.exit(1);
    }

    const sharedExecutor = createHestiaExecutor({ registry });
    const sharedToolsetState = new Set(registry.getEnabledToolsets());
    const sharedSdkLogger = createStderrSdkLogger({
      registry,
      extraSecrets: [authToken],
      write: logStderr,
    });

    const httpServer = await startHttpMcpServer({
      host: httpConfig?.host ?? DEFAULT_HTTP_HOST,
      port: httpConfig?.port ?? DEFAULT_HTTP_PORT,
      authToken,
      allowedOrigins: httpConfig?.allowedOrigins,
      trustedProxies: httpConfig?.trustedProxies,
      createServer: () =>
        createHestiaMcpServer({
          registry,
          serverVersion,
          sharedExecutor,
          sharedToolsetState,
          closeExecutorOnServerClose: false,
          sdkLogger: sharedSdkLogger,
        }),
      logger: logStderr,
    });

    let shuttingDown = false;
    const shutdownHttp = async (signal: string): Promise<void> => {
      if (shuttingDown) {
        return;
      }
      shuttingDown = true;
      logStderr(`Received ${signal}; shutting down HTTP server.`);
      try {
        try {
          await httpServer.close();
        } finally {
          await sharedExecutor.close();
        }
      } catch (error) {
        logStderr(`HTTP shutdown error: ${redactError(error, [authToken])}`);
        process.exitCode = 1;
      }
    };

    process.once('SIGINT', () => {
      void shutdownHttp('SIGINT');
    });
    process.once('SIGTERM', () => {
      void shutdownHttp('SIGTERM');
    });

    logStderr(`Server v${serverVersion} listening on ${httpServer.url}/mcp (Streamable HTTP).`);
    return;
  }

  const server = createHestiaMcpServer({ registry, serverVersion });
  const transport = new StdioServerTransport();

  let shuttingDown = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    logStderr(`Received ${signal}; shutting down.`);
    try {
      await server.close();
    } catch (error) {
      logStderr(`Shutdown error: ${redactError(error)}`);
      process.exitCode = 1;
    }
  };

  process.once('SIGINT', () => {
    void shutdown('SIGINT');
  });
  process.once('SIGTERM', () => {
    void shutdown('SIGTERM');
  });

  await server.connect(transport);
  logStderr(`Server v${serverVersion} listening on stdio.`);
}

function isCliEntrypoint(): boolean {
  if (process.env['VITEST']) {
    return false;
  }
  const entryArg = process.argv[1];
  if (!entryArg) {
    return false;
  }
  try {
    return realpathSync(entryArg) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isCliEntrypoint()) {
  main().catch((error) => {
    const extraSecrets = process.env.HESTIACP_HTTP_AUTH_TOKEN?.trim()
      ? [process.env.HESTIACP_HTTP_AUTH_TOKEN.trim()]
      : [];
    logStderr(`Fatal startup error: ${redactText(formatStartupConfigError(error), extraSecrets)}`);
    process.exit(1);
  });
}
