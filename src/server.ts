import { McpServer } from '@modelcontextprotocol/server';
import type { TargetRegistry } from './config/target-registry.js';
import { registerCuratedMutationTools, registerCuratedTools } from './tools/curated/index.js';
import { createHestiaExecutor, type TransportFactory } from './tools/executor.js';
import { registerMetaTools } from './tools/meta-tools.js';

export interface CreateHestiaMcpServerOptions {
  readonly registry: TargetRegistry;
  readonly transportFactory?: TransportFactory;
  readonly serverVersion?: string;
  readonly maxToolInputElements?: number;
}

/**
 * Creates a configured HestiaCP MCP server decoupled from any transport binding.
 */
export function createHestiaMcpServer(options: CreateHestiaMcpServerOptions): McpServer {
  const executor = createHestiaExecutor({
    registry: options.registry,
    transportFactory: options.transportFactory,
  });

  const server = new McpServer(
    {
      name: 'hestiacp-mcp',
      version: options.serverVersion ?? '0.2.0',
    },
    {
      maxToolInputElements: options.maxToolInputElements ?? 256,
      capabilities: {
        tools: {
          listChanged: false,
        },
      },
    },
  );

  registerCuratedTools(server, executor);
  registerCuratedMutationTools(server, options.registry, executor);
  registerMetaTools(server, options.registry, executor);

  const previousOnClose = server.server.onclose;
  server.server.onclose = () => {
    void executor.close();
    previousOnClose?.();
  };

  return server;
}
