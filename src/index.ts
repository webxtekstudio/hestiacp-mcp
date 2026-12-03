#!/usr/bin/env node

import { readFileSync } from 'node:fs';
import { StdioServerTransport } from '@modelcontextprotocol/server/stdio';
import { runDoctorCli } from './cli/doctor.js';
import { TargetRegistry } from './config/target-registry.js';
import { redactError } from './security/redact.js';
import { createHestiaMcpServer } from './server.js';

function readPackageVersion(): string {
  try {
    const pkgPath = new URL('../package.json', import.meta.url);
    const parsed = JSON.parse(readFileSync(pkgPath, 'utf8')) as { version?: unknown };
    return typeof parsed.version === 'string' && parsed.version.length > 0 ? parsed.version : '0.7.0';
  } catch {
    return '0.7.0';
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
    '  hestiacp-mcp doctor [options]    Run pre-flight config, catalog, knowledge, and target checks',
    '  hestiacp-mcp --version | -v      Print package version and exit',
    '  hestiacp-mcp --help | -h         Print this help text and exit',
    '',
    'Doctor options:',
    '  --json                           Emit machine-readable JSON diagnostics',
    '  --probe                          Run strictly read-only target version probes',
    '',
    'Key environment variables:',
    '  HESTIACP_TRANSPORT               "api" or "ssh"',
    '  HESTIACP_SERVERS_FILE            Multi-target JSON config path (0600/0400 on POSIX)',
    '  HESTIACP_TOOLSETS                "all" (default), "minimal", "ops", or comma-separated toolsets',
    '  HESTIACP_AUDIT_LOG               Optional JSONL audit ledger file path',
    '  HESTIACP_OVERLAY_DIR             Optional local overlay directory',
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
