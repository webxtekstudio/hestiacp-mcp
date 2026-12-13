import { McpServer, type SdkLogger } from '@modelcontextprotocol/server';
import { registerHostHardeningAdvisorTool } from './advisor/engine.js';
import type { TargetRegistry } from './config/target-registry.js';
import type { ToolsetName } from './config/toolsets.js';
import { KnowledgeRepository } from './knowledge/loader.js';
import { registerPrompts } from './prompts/register-prompts.js';
import { createStderrSdkLogger, McpLogBridge } from './protocol/logging.js';
import { McpTaskManager } from './protocol/tasks.js';
import { DynamicToolsetManager } from './protocol/toolset-manager.js';
import { registerResources } from './resources/register-resources.js';
import { registerCuratedMutationTools, registerCuratedTools } from './tools/curated/index.js';
import { registerDiagnosticTools } from './tools/diagnostics.js';
import {
  createHestiaExecutor,
  type ExecutorLogBridge,
  type HestiaExecutor,
  type TransportFactory,
} from './tools/executor.js';
import { registerForensicsTools } from './tools/forensics.js';
import { registerGuideTool } from './tools/guide-tool.js';
import { registerHostAccessInventoryTool } from './tools/host/access-inventory.js';
import { registerGuidedHardeningTool } from './tools/host/guided-hardening.js';
import {
  registerHostHygieneMutationTools,
  registerHostHygieneReadTools,
} from './tools/host/hygiene.js';
import { registerHostProUltraMutationTools } from './tools/host/pro-ultra-ops.js';
import { registerHostTuningAdvisorTool } from './tools/host/tuning-advisor.js';
import { registerHostMutationTools, registerHostReadTools } from './tools/host-ops.js';
import { registerMetaTools } from './tools/meta-tools.js';
import { registerOverlayTools } from './tools/overlay-tools.js';
import { registerServerOpsTools } from './tools/serverops.js';
import {
  registerWordpressMutationTools,
  registerWordpressReadTools,
} from './tools/wordpress.js';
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
  readonly enableTasks?: boolean;
  readonly sharedExecutor?: HestiaExecutor;
  readonly sharedToolsetState?: Set<ToolsetName>;
  readonly closeExecutorOnServerClose?: boolean;
  readonly sdkLogger?: SdkLogger;
}

/**
 * Creates a configured HestiaCP MCP server decoupled from any transport binding.
 */
export function createHestiaMcpServer(options: CreateHestiaMcpServerOptions): McpServer {
  registerAdvisorProbes();
  registerOpsProbes();
  registerExtProbes();

  const knowledge = new KnowledgeRepository(options.registry.getOverlay(), options.knowledgeDir);
  const enableTasks = options.enableTasks !== false;
  const maxToolInputElements = options.maxToolInputElements ?? 32_768;
  const sdkLogger =
    options.sdkLogger ?? createStderrSdkLogger({ registry: options.registry });

  const server = new McpServer(
    {
      name: 'hestiacp-mcp',
      version: options.serverVersion ?? '1.0.0',
    },
    {
      maxToolInputElements,
      logger: sdkLogger,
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
        ...(enableTasks
          ? {
              tasks: {
                list: {},
                cancel: {},
              },
            }
          : {}),
      },
    },
  );

  let executor: HestiaExecutor;
  if (options.sharedExecutor) {
    executor = options.sharedExecutor;
  } else {
    const logBridge = new McpLogBridge(server, { registry: options.registry });
    const executorLogBridge: ExecutorLogBridge = {
      log: (level, logger, data) => {
        void logBridge.log(level, data, logger);
      },
    };
    executor = createHestiaExecutor({
      registry: options.registry,
      transportFactory: options.transportFactory,
      logBridge: executorLogBridge,
    });
  }

  const closeExecutorOnServerClose =
    options.closeExecutorOnServerClose ?? options.sharedExecutor === undefined;

  const taskManager = enableTasks
    ? new McpTaskManager(server, {
        registry: options.registry,
        maxToolInputElements,
      })
    : undefined;
  const taskAwareServer = taskManager ? taskManager.wrapServer(server) : server;
  const dynamicMode = options.registry.isDynamicToolsetsEnabled();
  const toolsetManager = new DynamicToolsetManager({
    dynamicMode,
    starterToolsets: options.registry.getEnabledToolsets(),
    sharedToolsetState: options.sharedToolsetState,
  });

  if (dynamicMode) {
    registerCuratedTools(toolsetManager.forToolset(taskAwareServer, 'core'), executor);
    registerDiagnosticTools(toolsetManager.forToolset(taskAwareServer, 'diagnostics'), executor);
    registerForensicsTools(toolsetManager.forToolset(taskAwareServer, 'forensics'), executor);
    registerServerOpsTools(toolsetManager.forToolset(taskAwareServer, 'serverops'), options.registry, executor);

    const hostServer = toolsetManager.forToolset(taskAwareServer, 'host');
    registerHostReadTools(hostServer, executor);
    registerHostHardeningAdvisorTool(hostServer, executor);
    registerHostAccessInventoryTool(hostServer, executor);
    registerHostTuningAdvisorTool(hostServer, executor);
    registerHostHygieneReadTools(hostServer, executor);
    registerGuidedHardeningTool(hostServer, executor);

    registerUsefulTools(toolsetManager.forToolset(taskAwareServer, 'toolkit'), executor);
    registerUpgradeAssistantTools(toolsetManager.forToolset(taskAwareServer, 'upgrade'), executor);
    registerGuideTool(toolsetManager.forToolset(taskAwareServer, 'knowledge'), knowledge, executor);
    registerWordpressReadTools(toolsetManager.forToolset(taskAwareServer, 'wordpress'), executor);
    registerOverlayTools(toolsetManager.forToolset(taskAwareServer, 'overlay'), options.registry, executor);

    const mutationsServer = toolsetManager.forToolset(taskAwareServer, 'mutations');
    const surfaceCaps = options.registry.getEffectiveSurfaceCapabilities();
    if (surfaceCaps.allowWrite || surfaceCaps.allowDestructive || surfaceCaps.allowSystem) {
      registerCuratedMutationTools(mutationsServer, options.registry, executor);
      registerUsefulMutationTools(mutationsServer, options.registry, executor);
      registerWordpressMutationTools(mutationsServer, options.registry, executor);
      registerHostHygieneMutationTools(mutationsServer, options.registry, executor);
      if (surfaceCaps.allowSystem) {
        registerHostMutationTools(mutationsServer, options.registry, executor);
      }
      registerHostProUltraMutationTools(mutationsServer, options.registry, executor);
    }

    registerMetaTools(taskAwareServer, options.registry, executor, {
      toolsetManager,
      mutationsServer,
    });
    toolsetManager.registerManageToolsetsTool(taskAwareServer, options.registry, true);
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
      registerCuratedTools(taskAwareServer, executor);
    }
    if (mutationsToolsetEnabled) {
      registerCuratedMutationTools(taskAwareServer, options.registry, executor);
    }
    if (options.registry.isToolsetEnabled('diagnostics')) {
      registerDiagnosticTools(taskAwareServer, executor);
    }
    if (options.registry.isToolsetEnabled('forensics')) {
      registerForensicsTools(taskAwareServer, executor);
    }
    if (options.registry.isToolsetEnabled('serverops')) {
      registerServerOpsTools(taskAwareServer, options.registry, executor);
    }
    if (options.registry.isToolsetEnabled('host')) {
      registerHostReadTools(taskAwareServer, executor);
      registerHostHardeningAdvisorTool(taskAwareServer, executor);
      registerHostAccessInventoryTool(taskAwareServer, executor);
      registerHostTuningAdvisorTool(taskAwareServer, executor);
      registerHostHygieneReadTools(taskAwareServer, executor);
      registerGuidedHardeningTool(taskAwareServer, executor);
    }
    if (options.registry.isToolsetEnabled('host') && mutationsToolsetEnabled) {
      registerHostHygieneMutationTools(taskAwareServer, options.registry, executor);
      if (options.registry.getEffectiveSurfaceCapabilities().allowSystem) {
        registerHostMutationTools(taskAwareServer, options.registry, executor);
      }
      registerHostProUltraMutationTools(taskAwareServer, options.registry, executor);
    }
    registerMetaTools(taskAwareServer, metaRegistry, executor);
    if (options.registry.isToolsetEnabled('toolkit')) {
      registerUsefulTools(taskAwareServer, executor);
    }
    if (mutationsToolsetEnabled) {
      registerUsefulMutationTools(taskAwareServer, options.registry, executor);
    }
    if (options.registry.isToolsetEnabled('upgrade')) {
      registerUpgradeAssistantTools(taskAwareServer, executor);
    }
    if (options.registry.isToolsetEnabled('knowledge')) {
      registerGuideTool(taskAwareServer, knowledge, executor);
    }
    if (options.registry.isToolsetEnabled('wordpress')) {
      registerWordpressReadTools(taskAwareServer, executor);
    }
    if (options.registry.isToolsetEnabled('wordpress') && mutationsToolsetEnabled) {
      registerWordpressMutationTools(taskAwareServer, options.registry, executor);
    }
    if (options.registry.isToolsetEnabled('overlay')) {
      registerOverlayTools(taskAwareServer, options.registry, executor);
    }
  }

  registerResources(server, options.registry, knowledge, executor);
  registerMcpAppResources(server);
  registerPrompts(server, options.registry);

  const previousOnClose = server.server.onclose;
  server.server.onclose = () => {
    taskManager?.close();
    if (closeExecutorOnServerClose) {
      void executor.close();
    }
    previousOnClose?.();
  };

  return server;
}
