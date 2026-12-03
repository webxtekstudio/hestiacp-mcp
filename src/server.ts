import { McpServer } from '@modelcontextprotocol/server';
import { registerHostHardeningAdvisorTool } from './advisor/engine.js';
import type { TargetRegistry } from './config/target-registry.js';
import { KnowledgeRepository } from './knowledge/loader.js';
import { registerPrompts } from './prompts/register-prompts.js';
import { registerResources } from './resources/register-resources.js';
import { registerCuratedMutationTools, registerCuratedTools } from './tools/curated/index.js';
import { registerDiagnosticTools } from './tools/diagnostics.js';
import { createHestiaExecutor, type TransportFactory } from './tools/executor.js';
import { registerForensicsTools } from './tools/forensics.js';
import { registerGuideTool } from './tools/guide-tool.js';
import { registerHostAccessInventoryTool } from './tools/host/access-inventory.js';
import { registerHostTuningAdvisorTool } from './tools/host/tuning-advisor.js';
import { registerHostMutationTools, registerHostReadTools } from './tools/host-ops.js';
import { registerMetaTools } from './tools/meta-tools.js';
import { registerOverlayTools } from './tools/overlay-tools.js';
import { registerServerOpsTools } from './tools/serverops.js';
import {
  registerUpgradeAssistantTools,
  registerUsefulMutationTools,
  registerUsefulTools,
} from './tools/useful-tools/index.js';
import { registerAdvisorProbes } from './transport/ssh/advisor-probes.js';
import { registerOpsProbes } from './transport/ssh/ops-probes.js';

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
  registerAdvisorProbes();
  registerOpsProbes();

  const executor = createHestiaExecutor({
    registry: options.registry,
    transportFactory: options.transportFactory,
  });
  const knowledge = new KnowledgeRepository(options.registry.getOverlay(), options.knowledgeDir);

  const server = new McpServer(
    {
      name: 'hestiacp-mcp',
      version: options.serverVersion ?? '1.0.0',
    },
    {
      maxToolInputElements: options.maxToolInputElements ?? 32_768,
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

  const mutationsToolsetEnabled = options.registry.isToolsetEnabled('mutations');
  const metaRegistry = mutationsToolsetEnabled
    ? options.registry
    : new Proxy(options.registry, {
        get(target, prop) {
          if (prop === 'getEffectiveSurfaceCapabilities') {
            return () => ({
              ...target.getEffectiveSurfaceCapabilities(),
              allowWrite: false,
              allowDestructive: false,
              allowSystem: false,
            });
          }
          const value = Reflect.get(target, prop, target);
          return typeof value === 'function' ? value.bind(target) : value;
        },
      });

  if (options.registry.isToolsetEnabled('core')) {
    registerCuratedTools(server, executor);
  }
  if (mutationsToolsetEnabled) {
    registerCuratedMutationTools(server, options.registry, executor);
  }
  if (options.registry.isToolsetEnabled('diagnostics')) {
    registerDiagnosticTools(server, executor);
  }
  if (options.registry.isToolsetEnabled('forensics')) {
    registerForensicsTools(server, executor);
  }
  if (options.registry.isToolsetEnabled('serverops')) {
    registerServerOpsTools(server, options.registry, executor);
  }
  if (options.registry.isToolsetEnabled('host')) {
    registerHostReadTools(server, executor);
    registerHostHardeningAdvisorTool(server, executor);
    registerHostAccessInventoryTool(server, executor);
    registerHostTuningAdvisorTool(server, executor);
  }
  if (
    options.registry.isToolsetEnabled('host') &&
    mutationsToolsetEnabled &&
    options.registry.getEffectiveSurfaceCapabilities().allowSystem
  ) {
    registerHostMutationTools(server, options.registry, executor);
  }
  registerMetaTools(server, metaRegistry, executor);
  if (options.registry.isToolsetEnabled('toolkit')) {
    registerUsefulTools(server, executor);
  }
  if (mutationsToolsetEnabled) {
    registerUsefulMutationTools(server, options.registry, executor);
  }
  if (options.registry.isToolsetEnabled('upgrade')) {
    registerUpgradeAssistantTools(server, executor);
  }
  if (options.registry.isToolsetEnabled('knowledge')) {
    registerGuideTool(server, knowledge, executor);
  }
  if (options.registry.isToolsetEnabled('overlay')) {
    registerOverlayTools(server, options.registry, executor);
  }
  registerResources(server, options.registry, knowledge, executor);
  registerPrompts(server, options.registry);

  const previousOnClose = server.server.onclose;
  server.server.onclose = () => {
    void executor.close();
    previousOnClose?.();
  };

  return server;
}
