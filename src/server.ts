import { McpServer } from '@modelcontextprotocol/server';
import type { TargetRegistry } from './config/target-registry.js';
import { KnowledgeRepository } from './knowledge/loader.js';
import { registerPrompts } from './prompts/register-prompts.js';
import { registerResources } from './resources/register-resources.js';
import { registerCuratedMutationTools, registerCuratedTools } from './tools/curated/index.js';
import { registerDiagnosticTools } from './tools/diagnostics.js';
import { createHestiaExecutor, type TransportFactory } from './tools/executor.js';
import { registerForensicsTools } from './tools/forensics.js';
import { registerGuideTool } from './tools/guide-tool.js';
import { registerMetaTools } from './tools/meta-tools.js';
import { registerOverlayTools } from './tools/overlay-tools.js';
import {
  registerUpgradeAssistantTools,
  registerUsefulMutationTools,
  registerUsefulTools,
} from './tools/useful-tools/index.js';

export interface CreateHestiaMcpServerOptions {
  readonly registry: TargetRegistry;
  readonly transportFactory?: TransportFactory;
  readonly serverVersion?: string;
  readonly maxToolInputElements?: number;
  readonly knowledgeDir?: string;
}

/**
 * Creates a configured HestiaCP MCP server decoupled from any transport binding.
 */
export function createHestiaMcpServer(options: CreateHestiaMcpServerOptions): McpServer {
  const executor = createHestiaExecutor({
    registry: options.registry,
    transportFactory: options.transportFactory,
  });
  const knowledge = new KnowledgeRepository(options.registry.getOverlay(), options.knowledgeDir);

  const server = new McpServer(
    {
      name: 'hestiacp-mcp',
      version: options.serverVersion ?? '0.6.0',
    },
    {
      maxToolInputElements: options.maxToolInputElements ?? 256,
      capabilities: {
        tools: {
          listChanged: false,
        },
        resources: {
          listChanged: false,
        },
        prompts: {
          listChanged: false,
        },
      },
    },
  );

  registerCuratedTools(server, executor);
  registerCuratedMutationTools(server, options.registry, executor);
  registerDiagnosticTools(server, executor);
  registerForensicsTools(server, executor);
  registerMetaTools(server, options.registry, executor);
  registerUsefulTools(server, executor);
  registerUsefulMutationTools(server, options.registry, executor);
  registerUpgradeAssistantTools(server, executor);
  registerGuideTool(server, knowledge, executor);
  registerOverlayTools(server, options.registry, executor);
  registerResources(server, options.registry, knowledge);
  registerPrompts(server);

  const previousOnClose = server.server.onclose;
  server.server.onclose = () => {
    void executor.close();
    previousOnClose?.();
  };

  return server;
}
