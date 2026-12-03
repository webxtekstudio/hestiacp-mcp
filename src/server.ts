import { McpServer } from '@modelcontextprotocol/server';
import { registerHostHardeningAdvisorTool } from './advisor/engine.js';
import type { TargetRegistry } from './config/target-registry.js';
import { KnowledgeRepository } from './knowledge/loader.js';
import { registerPrompts } from './prompts/register-prompts.js';
import { McpLogBridge } from './protocol/logging.js';
import { McpTaskManager } from './protocol/tasks.js';
import { DynamicToolsetManager } from './protocol/toolset-manager.js';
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
import { registerExtProbes } from './transport/ssh/ext-probes.js';
import { registerOpsProbes } from './transport/ssh/ops-probes.js';
import { registerMcpAppResources } from './ui/mcp-apps.js';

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
  registerExtProbes();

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
          listChanged: true,
        },
        resources: {
          listChanged: false,
        },
        prompts: {
          listChanged: false,
        },
        logging: {},
        tasks: {
          list: {},
          cancel: {},
        },
      },
    },
  );

  new McpLogBridge(server, { registry: options.registry });
  const taskManager = new McpTaskManager(server, { registry: options.registry });
  const dynamicMode = options.registry.isDynamicToolsetsEnabled();
  const toolsetManager = new DynamicToolsetManager({
    dynamicMode,
    starterToolsets: options.registry.getEnabledToolsets(),
  });

  if (dynamicMode) {
    registerCuratedTools(toolsetManager.forToolset(server, 'core'), executor);
    registerDiagnosticTools(toolsetManager.forToolset(server, 'diagnostics'), executor);
    registerForensicsTools(toolsetManager.forToolset(server, 'forensics'), executor);
    registerServerOpsTools(toolsetManager.forToolset(server, 'serverops'), options.registry, executor);

    const hostServer = toolsetManager.forToolset(server, 'host');
    registerHostReadTools(hostServer, executor);
    registerHostHardeningAdvisorTool(hostServer, executor);
    registerHostAccessInventoryTool(hostServer, executor);
    registerHostTuningAdvisorTool(hostServer, executor);

    registerUsefulTools(toolsetManager.forToolset(server, 'toolkit'), executor);
    registerUpgradeAssistantTools(toolsetManager.forToolset(server, 'upgrade'), executor);
    registerGuideTool(toolsetManager.forToolset(server, 'knowledge'), knowledge, executor);
    registerOverlayTools(toolsetManager.forToolset(server, 'overlay'), options.registry, executor);

    const mutationsServer = toolsetManager.forToolset(server, 'mutations');
    registerCuratedMutationTools(mutationsServer, options.registry, executor);
    registerUsefulMutationTools(mutationsServer, options.registry, executor);
    if (options.registry.getEffectiveSurfaceCapabilities().allowSystem) {
      registerHostMutationTools(mutationsServer, options.registry, executor);
    }

    registerMetaTools(server, options.registry, executor, {
      toolsetManager,
      mutationsServer,
    });
    toolsetManager.registerManageToolsetsTool(server, options.registry, true);
  } else {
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
  }

  registerResources(server, options.registry, knowledge, executor);
  registerMcpAppResources(server);
  registerPrompts(server, options.registry);

  const previousOnClose = server.server.onclose;
  server.server.onclose = () => {
    taskManager.close();
    void executor.close();
    previousOnClose?.();
  };

  return server;
}
