import type {
  McpServer,
  RegisteredTool,
  ToolAnnotations,
} from '@modelcontextprotocol/server';
import { z } from 'zod';
import type { TargetRegistry } from '../config/target-registry.js';
import {
  TOOLSET_NAMES,
  TOOLSET_PRESETS,
  type ToolsetName,
} from '../config/toolsets.js';
import { TOOL_OUTPUT_SCHEMAS } from './output-schemas.js';

interface TrackedToolEntry {
  readonly name: string;
  readonly toolset: ToolsetName;
  readonly handle: RegisteredTool;
}

export interface ToolsetStatusEntry {
  readonly toolset: ToolsetName;
  readonly registeredCount: number;
  readonly enabledCount: number;
  readonly disabledCount: number;
  readonly active: boolean;
  readonly tools: readonly string[];
  readonly note?: string;
}

export interface DynamicToolsetManagerOptions {
  readonly dynamicMode?: boolean;
  readonly starterToolsets?: Iterable<ToolsetName>;
  readonly sharedToolsetState?: Set<ToolsetName>;
}

const MANAGE_TOOLSETS_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

const ManageToolsetsInputSchema = z.object({
  action: z
    .enum(['list', 'enable', 'disable'])
    .describe('Action to inspect or toggle toolsets at runtime.'),
  toolsets: z
    .array(z.enum(TOOLSET_NAMES))
    .min(1)
    .max(TOOLSET_NAMES.length)
    .optional()
    .describe('Target toolsets for enable/disable (required for enable/disable).'),
});

/**
 * Tracks RegisteredTool handles per toolset and supports fail-closed dynamic enable/disable.
 */
export class DynamicToolsetManager {
  private readonly dynamicMode: boolean;
  private readonly starterToolsets: ReadonlySet<ToolsetName>;
  private readonly sharedToolsetState?: Set<ToolsetName>;
  private readonly toolsByToolset = new Map<ToolsetName, TrackedToolEntry[]>();

  constructor(options: DynamicToolsetManagerOptions = {}) {
    this.dynamicMode = options.dynamicMode ?? false;
    this.sharedToolsetState = options.sharedToolsetState;
    if (options.sharedToolsetState !== undefined) {
      this.starterToolsets = options.sharedToolsetState;
    } else if (options.starterToolsets !== undefined) {
      this.starterToolsets = new Set<ToolsetName>(options.starterToolsets);
    } else if (this.dynamicMode) {
      this.starterToolsets = new Set<ToolsetName>(TOOLSET_PRESETS.dynamic);
    } else {
      this.starterToolsets = new Set<ToolsetName>(TOOLSET_NAMES);
    }
  }

  isDynamicMode(): boolean {
    return this.dynamicMode;
  }

  getStarterToolsets(): ReadonlySet<ToolsetName> {
    return new Set<ToolsetName>(this.starterToolsets);
  }

  /**
   * Returns an McpServer-compatible shim that tracks all tools registered for a toolset
   * and disables non-starter toolsets immediately when dynamicMode is active.
   */
  forToolset(server: McpServer, toolset: ToolsetName): McpServer {
    return new Proxy(server, {
      get: (target, prop, receiver) => {
        if (prop === 'registerTool') {
          return (
            name: string,
            config: Parameters<McpServer['registerTool']>[1],
            cb: Parameters<McpServer['registerTool']>[2],
          ): RegisteredTool => {
            const handle = target.registerTool(name, config, cb);
            this.trackTool(toolset, name, handle);
            if (this.dynamicMode && !this.starterToolsets.has(toolset)) {
              handle.disable();
            }
            return handle;
          };
        }
        const value = Reflect.get(target, prop, receiver);
        return typeof value === 'function' ? value.bind(target) : value;
      },
    });
  }

  private trackTool(toolset: ToolsetName, name: string, handle: RegisteredTool): void {
    const entries = this.toolsByToolset.get(toolset) ?? [];
    entries.push({ name, toolset, handle });
    this.toolsByToolset.set(toolset, entries);
  }

  listToolNames(toolset?: ToolsetName): readonly string[] {
    if (toolset !== undefined) {
      return (this.toolsByToolset.get(toolset) ?? []).map((entry) => entry.name);
    }
    const allNames: string[] = [];
    for (const name of TOOLSET_NAMES) {
      for (const entry of this.toolsByToolset.get(name) ?? []) {
        allNames.push(entry.name);
      }
    }
    return allNames;
  }

  listEnabledToolNames(): readonly string[] {
    const enabled: string[] = [];
    for (const name of TOOLSET_NAMES) {
      for (const entry of this.toolsByToolset.get(name) ?? []) {
        if (entry.handle.enabled) {
          enabled.push(entry.name);
        }
      }
    }
    return enabled;
  }

  getToolsetSummaries(registry: TargetRegistry): readonly ToolsetStatusEntry[] {
    const surfaceCaps = registry.getEffectiveSurfaceCapabilities();
    const mutationsDisabledByPolicy =
      !surfaceCaps.allowWrite && !surfaceCaps.allowDestructive && !surfaceCaps.allowSystem;

    return TOOLSET_NAMES.map((toolset) => {
      const entries = this.toolsByToolset.get(toolset) ?? [];
      const enabledCount = entries.filter((entry) => entry.handle.enabled).length;
      const registeredCount = entries.length;
      const disabledCount = registeredCount - enabledCount;
      const note =
        toolset === 'mutations' && registeredCount === 0 && mutationsDisabledByPolicy
          ? '0 tools registered: HESTIACP_ALLOW_WRITE, HESTIACP_ALLOW_DESTRUCTIVE, and HESTIACP_ALLOW_SYSTEM are all disabled (fail-closed).'
          : undefined;

      return {
        toolset,
        registeredCount,
        enabledCount,
        disabledCount,
        active: enabledCount > 0,
        tools: entries.map((entry) => entry.name),
        ...(note ? { note } : {}),
      };
    });
  }

  /**
   * Registers the runtime `hestia_manage_toolsets` control tool.
   * Enabling a toolset only enables handles lawfully registered at startup.
   */
  registerManageToolsetsTool(
    server: McpServer,
    registry: TargetRegistry,
    dynamicMode: boolean = this.dynamicMode,
  ): RegisteredTool {
    if (dynamicMode && !server.isConnected()) {
      server.server.registerCapabilities({
        tools: {
          listChanged: true,
        },
      });
    }

    return server.registerTool(
      'hestia_manage_toolsets',
      {
        title: 'Manage Runtime Toolsets',
        description:
          'List, enable, or disable pre-registered HestiaCP MCP toolsets at runtime without registering unapproved mutation tools.',
        inputSchema: ManageToolsetsInputSchema,
        outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_manage_toolsets,
        annotations: MANAGE_TOOLSETS_ANNOTATIONS,
      },
      async ({ action, toolsets }) => {
        const surfaceCaps = registry.getEffectiveSurfaceCapabilities();
        const mutationsDisabledByPolicy =
          !surfaceCaps.allowWrite && !surfaceCaps.allowDestructive && !surfaceCaps.allowSystem;

        if (action === 'list') {
          const summaries = this.getToolsetSummaries(registry);
          const totalRegisteredTools = summaries.reduce((sum, s) => sum + s.registeredCount, 0);
          const totalEnabledTools = summaries.reduce((sum, s) => sum + s.enabledCount, 0);

          const lines = [
            `Toolsets (dynamicMode=${String(dynamicMode)}, registered=${totalRegisteredTools}, enabled=${totalEnabledTools}):`,
            ...summaries.map(
              (s) =>
                `- ${s.toolset}: ${s.enabledCount}/${s.registeredCount} enabled${s.note ? ` (${s.note})` : ''}`,
            ),
          ];

          return {
            content: [{ type: 'text', text: lines.join('\n') }],
            structuredContent: {
              ok: true,
              action,
              dynamicMode,
              surfaceCapabilities: {
                allowWrite: surfaceCaps.allowWrite,
                allowDestructive: surfaceCaps.allowDestructive,
                allowSystem: surfaceCaps.allowSystem,
              },
              totalRegisteredTools,
              totalEnabledTools,
              toolsets: summaries,
            },
          };
        }

        if (!toolsets || toolsets.length === 0) {
          const reason = `Action "${action}" requires a non-empty "toolsets" array.`;
          return {
            content: [{ type: 'text', text: reason }],
            structuredContent: {
              ok: false,
              reasonCode: 'INVALID_ARGUMENTS',
              reason,
              dynamicMode,
            },
            isError: true,
          };
        }

        if (!dynamicMode) {
          const reason =
            'Dynamic toolset toggling is inactive; start the server with HESTIACP_DYNAMIC_TOOLSETS=true or HESTIACP_TOOLSETS=dynamic.';
          return {
            content: [{ type: 'text', text: reason }],
            structuredContent: {
              ok: false,
              reasonCode: 'DYNAMIC_TOOLSETS_DISABLED',
              reason,
              dynamicMode: false,
              toolsets: this.getToolsetSummaries(registry),
            },
            isError: true,
          };
        }

        const uniqueRequested = [...new Set(toolsets)];
        const changedTools: string[] = [];
        const rejectedToolsets: ToolsetName[] = [];
        const notes: string[] = [];

        for (const toolsetName of uniqueRequested) {
          const entries = this.toolsByToolset.get(toolsetName) ?? [];

          if (action === 'enable') {
            if (toolsetName === 'mutations' && (mutationsDisabledByPolicy || entries.length === 0)) {
              rejectedToolsets.push('mutations');
              notes.push(
                'mutations has 0 tools enabled because HESTIACP_ALLOW_WRITE, HESTIACP_ALLOW_DESTRUCTIVE, and HESTIACP_ALLOW_SYSTEM are disabled (fail-closed).',
              );
              continue;
            }
            for (const entry of entries) {
              if (!entry.handle.enabled) {
                entry.handle.enable();
                changedTools.push(entry.name);
              }
            }
            this.sharedToolsetState?.add(toolsetName);
          } else {
            for (const entry of entries) {
              if (entry.handle.enabled) {
                entry.handle.disable();
                changedTools.push(entry.name);
              }
            }
            this.sharedToolsetState?.delete(toolsetName);
          }
        }

        if (changedTools.length > 0) {
          server.sendToolListChanged();
        }

        const summaries = this.getToolsetSummaries(registry);
        const totalRegisteredTools = summaries.reduce((sum, s) => sum + s.registeredCount, 0);
        const totalEnabledTools = summaries.reduce((sum, s) => sum + s.enabledCount, 0);

        const lines = [
          `Toolset action "${action}" on [${uniqueRequested.join(', ')}]: changed=${changedTools.length}, enabled=${totalEnabledTools}/${totalRegisteredTools}.`,
          ...notes,
        ];

        const ok = rejectedToolsets.length === 0;
        const mutationsRejected = rejectedToolsets.includes('mutations');

        return {
          content: [{ type: 'text', text: lines.join('\n') }],
          structuredContent: {
            ok,
            action,
            dynamicMode,
            ...(rejectedToolsets.length > 0
              ? {
                  reasonCode: 'MUTATIONS_BLOCKED_BY_POLICY',
                  reason: notes[0],
                  rejectedToolsets,
                }
              : {}),
            requestedToolsets: uniqueRequested,
            changedTools,
            changedCount: changedTools.length,
            ...(notes.length > 0 ? { notes } : {}),
            ...(mutationsRejected ||
            (uniqueRequested.includes('mutations') &&
              (mutationsDisabledByPolicy || (this.toolsByToolset.get('mutations')?.length ?? 0) === 0))
              ? {
                  mutationsBlockedByPolicy: true,
                  mutationsEnabledCount: 0,
                }
              : {}),
            totalRegisteredTools,
            totalEnabledTools,
            toolsets: summaries,
          },
          ...(ok ? {} : { isError: true }),
        };
      },
    );
  }
}
