#!/usr/bin/env node

import { readFileSync } from 'node:fs';
import { StdioServerTransport } from '@modelcontextprotocol/server/stdio';
import { runDoctorCli } from './cli/doctor.js';
import { runInitCliAsync } from './cli/init.js';
import { TargetRegistry } from './config/target-registry.js';
import { redactError } from './security/redact.js';
import { createHestiaMcpServer } from './server.js';
import {
  DEFAULT_HTTP_HOST,
  DEFAULT_HTTP_PORT,
  MIN_HTTP_AUTH_TOKEN_LENGTH,
  startHttpMcpServer,
} from './transport/http-server.js';

function readPackageVersion(): string {
  try {
    const pkgPath = new URL('../package.json', import.meta.url);
    const parsed = JSON.parse(readFileSync(pkgPath, 'utf8')) as { version?: unknown };
    return typeof parsed.version === 'string' && parsed.version.length > 0 ? parsed.version : '1.2.4';
  } catch {
    return '1.2.4';
  }
}

function logStderr(message: string): void {
  process.stderr.write(`[hestiacp-mcp] ${message}\n`);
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
    '  hestiacp-mcp --version | -v      Print package version and exit',
    '  hestiacp-mcp --help | -h         Print this help text and exit',
    '',
    'Init options:',
    '  --mode <mode>                    basic | medium | pro | ultra (pro recommended; interactive TTY prompts if omitted)',
    '  --non-interactive                Disable interactive TTY mode picker and fail closed if --mode is omitted',
    '  --client <name>                  claude | cursor | vscode | codex | generic (default: generic)',
    '  --transport <kind>               ssh | api (default: ssh)',
    '  --toolsets <value>               minimal | ops | all | dynamic | comma-separated list (default: ops/all)',
    '  --target <id>                    Target identifier (default: default)',
    '  --json                           Emit machine-readable JSON output (requires --mode)',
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

    const httpServer = await startHttpMcpServer({
      host: httpConfig?.host ?? DEFAULT_HTTP_HOST,
      port: httpConfig?.port ?? DEFAULT_HTTP_PORT,
      authToken,
      allowedOrigins: httpConfig?.allowedOrigins,
      createServer: () => createHestiaMcpServer({ registry, serverVersion }),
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
        await httpServer.close();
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

main().catch((error) => {
  logStderr(`Fatal startup error: ${redactError(error)}`);
  process.exit(1);
});
