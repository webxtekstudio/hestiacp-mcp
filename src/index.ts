#!/usr/bin/env node

import { readFileSync } from 'node:fs';
import { StdioServerTransport } from '@modelcontextprotocol/server/stdio';
import { TargetRegistry } from './config/target-registry.js';
import { redactError } from './security/redact.js';
import { createHestiaMcpServer } from './server.js';

function readPackageVersion(): string {
  try {
    const pkgPath = new URL('../package.json', import.meta.url);
    const parsed = JSON.parse(readFileSync(pkgPath, 'utf8')) as { version?: unknown };
    return typeof parsed.version === 'string' && parsed.version.length > 0 ? parsed.version : '0.3.0';
  } catch {
    return '0.3.0';
  }
}

function logStderr(message: string): void {
  process.stderr.write(`[hestiacp-mcp] ${message}\n`);
}

async function main(): Promise<void> {
  const registry = TargetRegistry.fromEnv(process.env);
  const serverVersion = readPackageVersion();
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
