import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { ADVISOR_TOOL_COUNT } from '../advisor/engine.js';
import {
  describeCommand,
  formatCommandUsage,
  getCatalogStats,
  getCommand,
  searchCommands,
  VERIFIED_HESTIA_VERSION,
} from '../catalog/query.js';
import type { RiskClass } from '../catalog/types.js';
import { COMMAND_DOMAINS, RISK_CLASSES } from '../catalog/types.js';
import type { TargetRegistry } from '../config/target-registry.js';
import { TOOLSET_NAMES, type ToolsetName } from '../config/toolsets.js';
import {
  getPlatformCompatibility,
  OFFICIAL_SUPPORTED_DISTROS,
} from '../platform/profile.js';
import { TOOL_OUTPUT_SCHEMAS } from '../protocol/output-schemas.js';
import type { DynamicToolsetManager } from '../protocol/toolset-manager.js';
import { PROMPT_COUNT } from '../prompts/register-prompts.js';
import { MCP_APP_RESOURCE_COUNT } from '../ui/mcp-apps.js';
import { countCuratedMutationTools, CURATED_TOOL_COUNT } from './curated/index.js';
import { DIAGNOSTIC_TOOL_COUNT } from './diagnostics.js';
import type { HestiaExecutor } from './executor.js';
import { FORENSICS_TOOL_COUNT } from './forensics.js';
import { GUIDE_TOOL_COUNT } from './guide-tool.js';
import { HOST_ACCESS_TOOL_COUNT } from './host/access-inventory.js';
import { GUIDED_HARDENING_TOOL_COUNT } from './host/guided-hardening.js';
import {
  countHostHygieneMutationTools,
  HOST_HYGIENE_READ_TOOL_COUNT,
} from './host/hygiene.js';
import { countHostProUltraMutationTools } from './host/pro-ultra-ops.js';
import { HOST_TUNING_TOOL_COUNT } from './host/tuning-advisor.js';
import { countHostMutationTools, HOST_READ_TOOL_COUNT } from './host-ops.js';
import { buildExecutorMcpContext, clientSupportsFormElicitation, reportToolProgress } from './mcp-context.js';
import { SERVEROPS_TOOL_COUNT } from './serverops.js';
import {
  countToolkitMutationTools,
  UPGRADE_ASSISTANT_TOOL_COUNT,
  USEFUL_TOOLS_COUNT,
} from './useful-tools/index.js';
import {
  countWordpressMutationTools,
  WORDPRESS_READ_TOOL_COUNT,
} from './wordpress.js';

const META_READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

const META_WRITE_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: false,
  idempotentHint: false,
  openWorldHint: false,
};

const META_HIGH_RISK_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: true,
  idempotentHint: false,
  openWorldHint: false,
};

const SearchCommandsInputSchema = z.object({
  query: z.string().max(120).optional().describe('Keyword matched against command name, summary, domain, or argument names.'),
  domain: z.enum(COMMAND_DOMAINS).optional().describe('Filter by HestiaCP command domain.'),
  risk: z.enum(RISK_CLASSES).optional().describe('Filter by risk class (read, write, destructive, system, blocked).'),
  includeBlocked: z.boolean().optional().describe('Include blocked internal commands in search results (default true).'),
  limit: z.number().int().min(1).max(100).optional().describe('Maximum number of matching commands to return (default 25, max 100).'),
});

const DescribeCommandInputSchema = z.object({
  command: z.string().min(1).max(100).describe('Exact HestiaCP CLI command name, such as v-list-web-domains.'),
});

const MAX_BATCH_READ_CALLS = 10;

const RunReadInputSchema = z.object({
  command: z.string().min(1).max(100).describe('Exact HestiaCP read-classified CLI command name (v-list-* or other read command).'),
  args: z.array(z.string().max(4096)).max(32).optional().describe('Positional CLI arguments in catalog order.'),
  targetId: z.string().min(1).max(64).optional().describe('Configured target identifier (defaults to "default").'),
  autoJson: z.boolean().optional().describe('Automatically append "json" format argument when supported and omitted (default true).'),
});

const BatchReadCallSchema = z.object({
  id: z.string().min(1).max(64).optional().describe('Optional caller-assigned correlation ID for this batch item.'),
  command: z.string().min(1).max(100).describe('Exact HestiaCP read-classified CLI command name (v-list-* or other read command).'),
  args: z.array(z.string().max(4096)).max(32).optional().describe('Positional CLI arguments in catalog order.'),
  targetId: z.string().min(1).max(64).optional().describe('Configured target identifier (defaults to "default").'),
  autoJson: z.boolean().optional().describe('Automatically append "json" format argument when supported and omitted (default true).'),
});

const RunBatchReadInputSchema = z.object({
  calls: z
    .array(BatchReadCallSchema)
    .min(1)
    .max(MAX_BATCH_READ_CALLS)
    .describe('Ordered list of 1 to 10 read-classified HestiaCP CLI commands to execute.'),
  stopOnError: z
    .boolean()
    .optional()
    .describe('Stop executing remaining calls after the first failed command (default false).'),
});

const RunWriteInputSchema = z.object({
  command: z.string().min(1).max(100).describe('Exact HestiaCP write-classified CLI command name.'),
  args: z.array(z.string().max(4096)).max(32).optional().describe('Positional CLI arguments in catalog order.'),
  targetId: z.string().min(1).max(64).optional().describe('Configured target identifier (defaults to "default").'),
  dryRun: z.boolean().optional().describe('Validate and return a redacted command preview without executing.'),
});

const RunHighRiskInputSchema = z.object({
  command: z.string().min(1).max(100).describe('Exact HestiaCP CLI command name matching this risk tier.'),
  args: z.array(z.string().max(4096)).max(32).optional().describe('Positional CLI arguments in catalog order.'),
  targetId: z.string().min(1).max(64).optional().describe('Configured target identifier (defaults to "default").'),
  dryRun: z.boolean().optional().describe('Validate and return a redacted command preview without executing.'),
  confirm: z.boolean().optional().describe('Explicit confirmation flag for non-interactive 2-step approval when elicitation is unavailable.'),
  confirmationToken: z.string().min(1).max(256).optional().describe('Single-use HMAC confirmation token issued by the preview/confirmation step.'),
});

const GetCapabilitiesInputSchema = z.object({});

function precheckCatalogRisk(
  commandName: string,
  expectedRisk: Exclude<RiskClass, 'blocked'>,
) {
  const spec = getCommand(commandName);
  if (!spec) {
    const payload = {
      ok: false,
      reasonCode: 'UNKNOWN_COMMAND',
      reason: `Unknown HestiaCP command "${commandName.trim()}".`,
    };
    return {
      ok: false as const,
      result: {
        content: [{ type: 'text' as const, text: payload.reason }],
        structuredContent: payload,
        isError: true,
      },
    };
  }

  if (spec.risk === 'blocked') {
    const payload = {
      ok: false,
      reasonCode: 'BLOCKED_COMMAND',
      command: spec.name,
      risk: spec.risk,
      reason: spec.blockedReason ?? `Command "${spec.name}" is unconditionally blocked.`,
    };
    return {
      ok: false as const,
      result: {
        content: [{ type: 'text' as const, text: payload.reason }],
        structuredContent: payload,
        isError: true,
      },
    };
  }

  if (spec.risk !== expectedRisk) {
    const payload = {
      ok: false,
      reasonCode: 'RISK_NOT_ALLOWED',
      command: spec.name,
      risk: spec.risk,
      reason: `Tool only permits "${expectedRisk}" commands; "${spec.name}" is classified as "${spec.risk}" and is denied.`,
    };
    return {
      ok: false as const,
      result: {
        content: [{ type: 'text' as const, text: payload.reason }],
        structuredContent: payload,
        isError: true,
      },
    };
  }

  return { ok: true as const, spec };
}

export interface RegisterMetaToolsOptions {
  readonly toolsetManager?: DynamicToolsetManager;
  readonly mutationsServer?: McpServer;
}

/**
 * Registers Layer 2 catalog inspection, policy capability, and generic read-only execution tools.
 */
export function registerMetaTools(
  server: McpServer,
  registry: TargetRegistry,
  executor: HestiaExecutor,
  options?: RegisterMetaToolsOptions,
): void {
  server.registerTool(
    'hestia_search_commands',
    {
      title: 'Search HestiaCP Commands',
      description:
        `Search the 526-command HestiaCP ${VERIFIED_HESTIA_VERSION} catalog by keyword, domain, or risk class to discover available operations and argument shapes.`,
      inputSchema: SearchCommandsInputSchema,
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_search_commands,
      annotations: META_READ_ANNOTATIONS,
    },
    async ({ query, domain, risk, includeBlocked, limit }) => {
      const effectiveLimit = limit ?? 25;
      const matches = searchCommands({
        query,
        domain,
        risk,
        includeBlocked: includeBlocked ?? true,
        limit: effectiveLimit,
      });

      const items = matches.map((cmd) => ({
        name: cmd.name,
        domain: cmd.domain,
        risk: cmd.risk,
        summary: cmd.summary,
        usage: formatCommandUsage(cmd),
        supportsJson: cmd.supportsJson,
        longRunning: cmd.longRunning,
        ...(cmd.blockedReason ? { blockedReason: cmd.blockedReason } : {}),
      }));

      const payload = {
        ok: true,
        returned: items.length,
        limit: effectiveLimit,
        commands: items,
      };

      const lines =
        items.length === 0
          ? ['No matching HestiaCP commands found.']
          : items.map(
              (item) =>
                `- ${item.name} [${item.domain}/${item.risk}${item.supportsJson ? ', json' : ''}${item.longRunning ? ', long-running' : ''}]: ${item.summary} (usage: ${item.usage})`,
            );

      return {
        content: [{ type: 'text', text: lines.join('\n') }],
        structuredContent: payload,
      };
    },
  );

  server.registerTool(
    'hestia_describe_command',
    {
      title: 'Describe HestiaCP Command',
      description:
        'Return the full catalog specification for a single HestiaCP CLI command including positional arguments, types, JSON support, and risk classification.',
      inputSchema: DescribeCommandInputSchema,
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_describe_command,
      annotations: META_READ_ANNOTATIONS,
    },
    async ({ command }) => {
      const description = describeCommand(command);
      if (!description) {
        const errorPayload = {
          ok: false,
          reasonCode: 'UNKNOWN_COMMAND',
          reason: `Unknown HestiaCP command "${command.trim()}". Use hestia_search_commands to discover valid commands.`,
        };
        return {
          content: [{ type: 'text', text: errorPayload.reason }],
          structuredContent: errorPayload,
          isError: true,
        };
      }

      const payload = {
        ok: true,
        usage: description.usage,
        isExecutable: description.isExecutable,
        command: description.command,
      };

      return {
        content: [
          {
            type: 'text',
            text: `${description.usage}\nDomain: ${description.command.domain} | Risk: ${description.command.risk} | JSON: ${description.command.supportsJson} | Long-running: ${description.command.longRunning}\nSummary: ${description.command.summary}`,
          },
        ],
        structuredContent: payload,
      };
    },
  );

  server.registerTool(
    'hestia_run_read',
    {
      title: 'Run Read-Only HestiaCP Command',
      description:
        'Execute any read-classified command from the HestiaCP catalog with strict argument validation, fail-closed policy enforcement, and automatic secret redaction.',
      inputSchema: RunReadInputSchema,
      annotations: META_READ_ANNOTATIONS,
    },
    async ({ command, args, targetId, autoJson }, ctx) => {
      const check = precheckCatalogRisk(command, 'read');
      if (!check.ok) {
        return check.result;
      }

      return executor.execute({
        targetId,
        commandName: check.spec.name,
        rawArgs: args ?? [],
        expectedRisk: 'read',
        autoJson: autoJson ?? true,
        mcpContext: buildExecutorMcpContext(server, ctx),
      });
    },
  );

  server.registerTool(
    'hestia_run_batch_read',
    {
      title: 'Run Batch Read-Only HestiaCP Commands',
      description:
        'Execute up to 10 read-classified HestiaCP catalog commands sequentially in a single MCP turn with fail-closed per-item risk prechecks and automatic secret redaction.',
      inputSchema: RunBatchReadInputSchema,
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_run_batch_read,
      annotations: META_READ_ANNOTATIONS,
    },
    async ({ calls, stopOnError }, ctx) => {
      if (calls.length === 0 || calls.length > MAX_BATCH_READ_CALLS) {
        const reason = `Batch read accepts between 1 and ${MAX_BATCH_READ_CALLS} calls; received ${calls.length}.`;
        return {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            reasonCode: 'INVALID_ARGUMENTS',
            reason,
            totalCalls: calls.length,
            executedCount: 0,
            succeededCount: 0,
            failedCount: 0,
            stoppedEarly: false,
            results: [],
          },
          isError: true,
        };
      }

      const precheckedSpecs: NonNullable<ReturnType<typeof getCommand>>[] = [];
      const failureByIndex = new Map<
        number,
        {
          readonly index: number;
          readonly id?: string;
          readonly command: string;
          readonly reasonCode: string;
          readonly reason: string;
          readonly risk?: string;
        }
      >();

      for (let i = 0; i < calls.length; i += 1) {
        const call = calls[i]!;
        const check = precheckCatalogRisk(call.command, 'read');
        if (!check.ok) {
          const sc = check.result.structuredContent as {
            reasonCode?: string;
            reason?: string;
            command?: string;
            risk?: string;
          };
          failureByIndex.set(i, {
            index: i,
            ...(call.id !== undefined ? { id: call.id } : {}),
            command: sc.command ?? call.command.trim(),
            reasonCode: sc.reasonCode ?? 'RISK_NOT_ALLOWED',
            reason: sc.reason ?? `Command "${call.command.trim()}" is not permitted in batch read.`,
            ...(sc.risk !== undefined ? { risk: sc.risk } : {}),
          });
        } else {
          precheckedSpecs.push(check.spec);
        }
      }

      if (failureByIndex.size > 0) {
        const firstFailure = [...failureByIndex.values()][0]!;
        const results = calls.map((call, i) => {
          const failed = failureByIndex.get(i);
          if (failed) {
            return {
              index: i,
              ...(call.id !== undefined ? { id: call.id } : {}),
              command: failed.command,
              ...(call.targetId !== undefined ? { targetId: call.targetId } : {}),
              ok: false,
              reasonCode: failed.reasonCode,
              reason: failed.reason,
            };
          }
          return {
            index: i,
            ...(call.id !== undefined ? { id: call.id } : {}),
            command: getCommand(call.command)?.name ?? call.command.trim(),
            ...(call.targetId !== undefined ? { targetId: call.targetId } : {}),
            ok: false,
            reasonCode: 'BATCH_PRECHECK_ABORTED',
            reason: 'Not executed because another call in the batch failed read-only risk precheck.',
          };
        });

        const reason = `Batch rejected fail-closed at call[${firstFailure.index}] ("${firstFailure.command}"): ${firstFailure.reason} Zero commands were executed.`;
        return {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            reasonCode: firstFailure.reasonCode,
            reason,
            failedIndex: firstFailure.index,
            ...(firstFailure.id !== undefined ? { failedId: firstFailure.id } : {}),
            failedCommand: firstFailure.command,
            ...(firstFailure.risk !== undefined ? { failedRisk: firstFailure.risk } : {}),
            totalCalls: calls.length,
            executedCount: 0,
            succeededCount: 0,
            failedCount: failureByIndex.size,
            stoppedEarly: true,
            results,
          },
          isError: true,
        };
      }

      const results: Array<Record<string, unknown>> = [];
      const textLines: string[] = [];
      let succeededCount = 0;
      let failedCount = 0;
      let stoppedEarly = false;
      const baseMcpContext = buildExecutorMcpContext(server, ctx, async () => {});

      for (let i = 0; i < calls.length; i += 1) {
        const call = calls[i]!;
        const spec = precheckedSpecs[i]!;

        if (baseMcpContext.signal?.aborted) {
          stoppedEarly = true;
          failedCount += 1;
          const abortReason = `Batch read aborted before executing call[${i}] ("${spec.name}").`;
          results.push({
            index: i,
            ...(call.id !== undefined ? { id: call.id } : {}),
            command: spec.name,
            ...(call.targetId !== undefined ? { targetId: call.targetId } : {}),
            ok: false,
            reasonCode: 'TASK_CANCELLED',
            reason: abortReason,
          });
          textLines.push(`[${i}]${call.id ? ` (${call.id})` : ''} ${spec.name}: ERROR [TASK_CANCELLED] ${abortReason}`);
          break;
        }

        const execResult = await executor.execute({
          targetId: call.targetId,
          toolName: 'hestia_run_batch_read',
          commandName: spec.name,
          rawArgs: call.args ?? [],
          expectedRisk: 'read',
          autoJson: call.autoJson ?? true,
          mcpContext: baseMcpContext,
        });

        const sc = (
          'structuredContent' in execResult &&
          execResult.structuredContent &&
          typeof execResult.structuredContent === 'object'
            ? execResult.structuredContent
            : {}
        ) as Record<string, unknown>;
        const itemOk =
          !('isError' in execResult && execResult.isError === true) && sc['ok'] !== false;

        if (itemOk) {
          succeededCount += 1;
        } else {
          failedCount += 1;
        }

        const firstText =
          'content' in execResult &&
          Array.isArray(execResult.content) &&
          execResult.content[0]?.type === 'text'
            ? execResult.content[0].text
            : undefined;

        results.push({
          index: i,
          ...(call.id !== undefined ? { id: call.id } : {}),
          command: spec.name,
          ...(typeof sc['targetId'] === 'string'
            ? { targetId: sc['targetId'] }
            : call.targetId !== undefined
              ? { targetId: call.targetId }
              : {}),
          ok: itemOk,
          ...(typeof sc['reasonCode'] === 'string' ? { reasonCode: sc['reasonCode'] } : {}),
          ...(typeof sc['reason'] === 'string' ? { reason: sc['reason'] } : {}),
          ...(typeof sc['exitCode'] === 'number' ? { exitCode: sc['exitCode'] } : {}),
          ...(sc['detectedVersion'] !== undefined ? { detectedVersion: sc['detectedVersion'] } : {}),
          ...(typeof sc['versionDriftWarning'] === 'string'
            ? { versionDriftWarning: sc['versionDriftWarning'] }
            : {}),
          ...(typeof sc['truncated'] === 'boolean' ? { truncated: sc['truncated'] } : {}),
          ...(typeof sc['durationMs'] === 'number' ? { durationMs: sc['durationMs'] } : {}),
          ...(sc['data'] !== undefined ? { data: sc['data'] } : {}),
          ...(typeof sc['rawOutput'] === 'string' ? { rawOutput: sc['rawOutput'] } : {}),
          ...(typeof sc['stderr'] === 'string' ? { stderr: sc['stderr'] } : {}),
          ...(sc['data'] === undefined &&
          typeof sc['rawOutput'] !== 'string' &&
          typeof sc['reason'] !== 'string' &&
          typeof firstText === 'string'
            ? { text: firstText }
            : {}),
        });

        const idLabel = call.id ? ` (${call.id})` : '';
        if (itemOk) {
          const preview =
            sc['data'] !== undefined
              ? JSON.stringify(sc['data'])
              : typeof sc['rawOutput'] === 'string'
                ? sc['rawOutput'].trim()
                : 'ok';
          textLines.push(`[${i}]${idLabel} ${spec.name}: OK -> ${preview}`);
        } else {
          const errDetail =
            typeof sc['reason'] === 'string'
              ? sc['reason']
              : typeof firstText === 'string'
                ? firstText
                : `exitCode=${String(sc['exitCode'] ?? 'unknown')}`;
          const errCode = typeof sc['reasonCode'] === 'string' ? ` [${sc['reasonCode']}]` : '';
          textLines.push(`[${i}]${idLabel} ${spec.name}: ERROR${errCode} ${errDetail}`);
        }

        await reportToolProgress(
          ctx,
          i + 1,
          calls.length,
          `Batch read ${i + 1}/${calls.length}: ${spec.name} (${itemOk ? 'ok' : 'failed'})`,
        );

        if (!itemOk && stopOnError) {
          stoppedEarly = true;
          break;
        }
      }

      const ok = failedCount === 0;
      const firstFailedResult = results.find((item) => item['ok'] === false);
      const batchReasonCode = !ok
        ? succeededCount > 0
          ? 'BATCH_PARTIAL_FAILURE'
          : typeof firstFailedResult?.['reasonCode'] === 'string'
            ? (firstFailedResult['reasonCode'] as string)
            : 'BATCH_EXECUTION_FAILED'
        : undefined;
      const summaryLine = `Batch read completed: ${succeededCount}/${calls.length} succeeded, ${failedCount} failed${stoppedEarly ? ' (stoppedEarly=true)' : ''}.`;
      const safeBody = textLines
        .join('\n')
        .replaceAll('--- END REMOTE BATCH OUTPUT ---', '--- END REMOTE BATCH OUTPUT (ESCAPED) ---');
      const fullText =
        textLines.length > 0
          ? `${summaryLine}\n\n--- BEGIN REMOTE BATCH OUTPUT [UNTRUSTED DATA] ---\n${safeBody}\n--- END REMOTE BATCH OUTPUT ---`
          : summaryLine;

      return {
        content: [{ type: 'text', text: fullText }],
        structuredContent: {
          ok,
          ...(batchReasonCode ? { reasonCode: batchReasonCode } : {}),
          ...(!ok ? { reason: summaryLine } : {}),
          totalCalls: calls.length,
          executedCount: results.length,
          succeededCount,
          failedCount,
          stoppedEarly,
          results,
        },
        ...(ok ? {} : { isError: true }),
      };
    },
  );

  const surfaceCaps = registry.getEffectiveSurfaceCapabilities();
  const mutationTargetServer = options?.mutationsServer ?? server;

  if (surfaceCaps.allowWrite) {
    mutationTargetServer.registerTool(
      'hestia_run_write',
      {
        title: 'Run Write HestiaCP Command',
        description:
          'Execute a write-classified HestiaCP command with strict argument validation, version-drift guard, and optional dryRun preview. Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: RunWriteInputSchema,
        annotations: META_WRITE_ANNOTATIONS,
      },
      async ({ command, args, targetId, dryRun }, ctx) => {
        const check = precheckCatalogRisk(command, 'write');
        if (!check.ok) {
          return check.result;
        }

        return executor.execute({
          targetId,
          commandName: check.spec.name,
          rawArgs: args ?? [],
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        });
      },
    );
  }

  if (surfaceCaps.allowDestructive) {
    mutationTargetServer.registerTool(
      'hestia_run_destructive',
      {
        title: 'Run Destructive HestiaCP Command',
        description:
          'Execute a destructive-classified HestiaCP command with strict argument validation and mandatory human elicitation (or gated 2-step HMAC confirmation). Requires HESTIACP_ALLOW_DESTRUCTIVE=true.',
        inputSchema: RunHighRiskInputSchema,
        annotations: META_HIGH_RISK_ANNOTATIONS,
      },
      async ({ command, args, targetId, dryRun, confirm, confirmationToken }, ctx) => {
        const check = precheckCatalogRisk(command, 'destructive');
        if (!check.ok) {
          return check.result;
        }

        return executor.execute({
          targetId,
          commandName: check.spec.name,
          rawArgs: args ?? [],
          expectedRisk: 'destructive',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        });
      },
    );
  }

  if (surfaceCaps.allowSystem) {
    mutationTargetServer.registerTool(
      'hestia_run_system',
      {
        title: 'Run System HestiaCP Command',
        description:
          'Execute a system-level HestiaCP command with strict argument validation and mandatory human elicitation (or gated 2-step HMAC confirmation). Requires HESTIACP_ALLOW_SYSTEM=true.',
        inputSchema: RunHighRiskInputSchema,
        annotations: META_HIGH_RISK_ANNOTATIONS,
      },
      async ({ command, args, targetId, dryRun, confirm, confirmationToken }, ctx) => {
        const check = precheckCatalogRisk(command, 'system');
        if (!check.ok) {
          return check.result;
        }

        return executor.execute({
          targetId,
          commandName: check.spec.name,
          rawArgs: args ?? [],
          expectedRisk: 'system',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        });
      },
    );
  }

  server.registerTool(
    'hestia_get_capabilities',
    {
      title: 'Get Server Capabilities & Policy',
      description:
        'Inspect catalog statistics, fail-closed policy defaults, and redacted target configurations for this MCP server instance.',
      inputSchema: GetCapabilitiesInputSchema,
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_get_capabilities,
      annotations: META_READ_ANNOTATIONS,
    },
    async (_args, ctx) => {
      const catalog = getCatalogStats();
      const defaultPolicy = registry.getDefaultPolicy();
      const targets = registry.listRedactedSummaries();
      const effectiveCaps = registry.getEffectiveSurfaceCapabilities();
      const overlay = registry.getOverlay();
      const dynamicToolsets = registry.isDynamicToolsetsEnabled();
      const accessMode = registry.getAccessMode();
      const accessModeExplicit = registry.isAccessModeExplicit();
      const toolsetManager = options?.toolsetManager;

      let coreEnabled: boolean;
      let diagnosticsEnabled: boolean;
      let forensicsEnabled: boolean;
      let serverOpsEnabled: boolean;
      let hostEnabled: boolean;
      let toolkitEnabled: boolean;
      let upgradeEnabled: boolean;
      let knowledgeEnabled: boolean;
      let wordpressEnabled: boolean;
      let wordpressMutationsActive: boolean;
      let overlayEnabled: boolean;
      let mutationsEnabled: boolean;
      let hostMutationsActive: boolean;
      let enabledToolsets: readonly ToolsetName[];

      if (toolsetManager) {
        const summaries = toolsetManager.getToolsetSummaries(registry);
        const byName = new Map(summaries.map((s) => [s.toolset, s]));
        const isActive = (name: ToolsetName) => (byName.get(name)?.enabledCount ?? 0) > 0;
        coreEnabled = isActive('core');
        diagnosticsEnabled = isActive('diagnostics');
        forensicsEnabled = isActive('forensics');
        serverOpsEnabled = isActive('serverops');
        hostEnabled = isActive('host');
        toolkitEnabled = isActive('toolkit');
        upgradeEnabled = isActive('upgrade');
        knowledgeEnabled = isActive('knowledge');
        wordpressEnabled = isActive('wordpress');
        wordpressMutationsActive = mutationsEnabled = isActive('mutations');
        overlayEnabled = isActive('overlay');
        hostMutationsActive = mutationsEnabled;
        enabledToolsets = TOOLSET_NAMES.filter((name) => {
          const summary = byName.get(name);
          if (!summary) return false;
          if (summary.registeredCount > 0) return summary.enabledCount > 0;
          return registry.isToolsetEnabled(name);
        });
      } else {
        coreEnabled = registry.isToolsetEnabled('core');
        diagnosticsEnabled = registry.isToolsetEnabled('diagnostics');
        forensicsEnabled = registry.isToolsetEnabled('forensics');
        serverOpsEnabled = registry.isToolsetEnabled('serverops');
        hostEnabled = registry.isToolsetEnabled('host');
        toolkitEnabled = registry.isToolsetEnabled('toolkit');
        upgradeEnabled = registry.isToolsetEnabled('upgrade');
        knowledgeEnabled = registry.isToolsetEnabled('knowledge');
        wordpressEnabled = registry.isToolsetEnabled('wordpress');
        overlayEnabled = registry.isToolsetEnabled('overlay');
        mutationsEnabled = registry.isToolsetEnabled('mutations');
        wordpressMutationsActive = wordpressEnabled && mutationsEnabled;
        hostMutationsActive = hostEnabled && mutationsEnabled;
        enabledToolsets = effectiveCaps.enabledToolsets ?? [...registry.getEnabledToolsets()];
      }

      const curatedReadTools = coreEnabled ? CURATED_TOOL_COUNT : 0;
      const curatedMutationTools = mutationsEnabled ? countCuratedMutationTools(effectiveCaps) : 0;
      const diagnosticTools = diagnosticsEnabled ? DIAGNOSTIC_TOOL_COUNT : 0;
      const forensicsTools = forensicsEnabled ? FORENSICS_TOOL_COUNT : 0;
      const serverOpsTools = serverOpsEnabled ? SERVEROPS_TOOL_COUNT : 0;
      const hostReadTools = hostEnabled
        ? HOST_READ_TOOL_COUNT +
          ADVISOR_TOOL_COUNT +
          HOST_ACCESS_TOOL_COUNT +
          HOST_TUNING_TOOL_COUNT +
          HOST_HYGIENE_READ_TOOL_COUNT +
          GUIDED_HARDENING_TOOL_COUNT
        : 0;
      const hostMutationTools = hostMutationsActive
        ? countHostMutationTools(effectiveCaps) +
          countHostHygieneMutationTools(effectiveCaps) +
          countHostProUltraMutationTools(effectiveCaps)
        : 0;
      const hostTools = hostReadTools + hostMutationTools;
      const toolkitReadTools = toolkitEnabled ? USEFUL_TOOLS_COUNT : 0;
      const toolkitMutationTools = mutationsEnabled ? countToolkitMutationTools(effectiveCaps) : 0;
      const upgradeTools = upgradeEnabled ? UPGRADE_ASSISTANT_TOOL_COUNT : 0;
      const guideTools = knowledgeEnabled ? GUIDE_TOOL_COUNT : 0;
      const wordpressReadTools = wordpressEnabled ? WORDPRESS_READ_TOOL_COUNT : 0;
      const wordpressMutationTools = wordpressMutationsActive
        ? countWordpressMutationTools(effectiveCaps)
        : 0;
      const wordpressTools = wordpressReadTools + wordpressMutationTools;
      const overlayTools = overlayEnabled
        ? (overlay.commands.length > 0 ? 2 : 0) + (overlay.statusFiles.length > 0 ? 1 : 0)
        : 0;
      const metaTools =
        5 +
        (mutationsEnabled && effectiveCaps.allowWrite ? 1 : 0) +
        (mutationsEnabled && effectiveCaps.allowDestructive ? 1 : 0) +
        (mutationsEnabled && effectiveCaps.allowSystem ? 1 : 0) +
        (dynamicToolsets ? 1 : 0);
      const readOnlySurfaceOnly =
        !(mutationsEnabled && (effectiveCaps.allowWrite || effectiveCaps.allowDestructive || effectiveCaps.allowSystem)) &&
        !(overlayEnabled && overlay.commands.some((cmd) => cmd.risk !== 'read'));
      const totalTools =
        curatedReadTools +
        curatedMutationTools +
        diagnosticTools +
        forensicsTools +
        serverOpsTools +
        hostTools +
        metaTools +
        toolkitReadTools +
        toolkitMutationTools +
        upgradeTools +
        guideTools +
        wordpressTools +
        overlayTools;
      const elicitationSupportedByClient = clientSupportsFormElicitation(server, ctx);

      const targetsWithPlatform = targets.map((target) => {
        const cachedProfile = executor.getCachedPlatformProfile?.(target.id);
        if (cachedProfile) {
          const compat = getPlatformCompatibility(cachedProfile);
          return {
            ...target,
            platform: {
              probed: true as const,
              compatibility: compat.compatibility,
              os: cachedProfile.os,
              sudo: cachedProfile.sudo,
              coreutils: cachedProfile.coreutils,
              usrMerged: cachedProfile.usrMerged,
              firewall: cachedProfile.firewall,
              ipv6: cachedProfile.ipv6,
              hestiaStack: cachedProfile.hestiaStack,
              phpVersions: cachedProfile.phpVersions,
              toolkit: cachedProfile.toolkit,
              probedAt: cachedProfile.probedAt,
              warnings: compat.warnings,
              notes: compat.notes,
            },
          };
        }
        return {
          ...target,
          platform: {
            probed: false as const,
            compatibility: 'unprobed' as const,
            supportedMatrix: OFFICIAL_SUPPORTED_DISTROS,
            note:
              target.transport === 'ssh'
                ? 'Not yet probed in this session; runs lazily on first SSH host/advisor probe or via doctor --probe.'
                : 'Platform probing is available on SSH targets only.',
          },
        };
      });

      const payload = {
        ok: true,
        catalog,
        defaultTargetId: registry.getDefaultTargetId(),
        defaultPolicy,
        targets: targetsWithPlatform,
        overlay: {
          enabled: overlay.rootDir.length > 0,
          commandCount: overlay.commands.length,
          statusFileCount: overlay.statusFiles.length,
          guideCount: overlay.guides.length,
        },
        surface: {
          accessMode,
          accessModeExplicit,
          enabledToolsets,
          curatedTools: curatedReadTools + curatedMutationTools,
          curatedReadTools,
          curatedMutationTools,
          diagnosticTools,
          forensicsTools,
          serverOpsTools,
          hostReadTools,
          hostMutationTools,
          hostTools,
          metaTools,
          toolkitReadTools,
          toolkitMutationTools,
          upgradeTools,
          toolkitAndUpgradeTools: toolkitReadTools + toolkitMutationTools + upgradeTools,
          guideTools,
          wordpressReadTools,
          wordpressMutationTools,
          wordpressTools,
          overlayTools,
          prompts: PROMPT_COUNT,
          totalTools,
          readOnlySurfaceOnly,
          elicitationSupportedByClient,
        },
        protocolFeatures: {
          dynamicToolsets,
          mcpApps: MCP_APP_RESOURCE_COUNT,
          outputSchemas: Object.keys(TOOL_OUTPUT_SCHEMAS).length,
          logging: true,
          tasks: true,
          streamableHttp: Boolean(registry.getHttpConfig()?.enabled),
        },
      };

      const targetSummary =
        targetsWithPlatform.length === 0
          ? 'No targets configured.'
          : targetsWithPlatform
              .map((target) => {
                const platLabel = target.platform.probed
                  ? `${target.platform.os.id} ${target.platform.os.versionId} [${target.platform.compatibility}]`
                  : target.platform.compatibility;
                return `${target.id} (${target.transport}: ${target.endpoint}, expected=${target.expectedVersion}, platform=${platLabel})`;
              })
              .join('; ');

      const text = [
        `HestiaCP Catalog: ${catalog.total} commands (verified ${catalog.verifiedHestiaVersion})`,
        `Access Mode: ${accessMode} (explicit=${accessModeExplicit}) | Prompts: ${PROMPT_COUNT}`,
        `Surface: ${totalTools} total tools (${curatedReadTools} curated read, ${curatedMutationTools} curated mutation, ${diagnosticTools} diagnostics, ${forensicsTools} forensics, ${serverOpsTools} serverops, ${hostReadTools} host read, ${hostMutationTools} host mutation, ${metaTools} meta, ${toolkitReadTools + toolkitMutationTools} toolkit, ${upgradeTools} upgrade, ${guideTools} guide, ${wordpressTools} wordpress, ${overlayTools} overlay)`,
        `Enabled Toolsets: ${enabledToolsets.length > 0 ? enabledToolsets.join(', ') : 'none (compact)'}`,
        `Default Target: ${registry.getDefaultTargetId()} | Default Policy: write=${defaultPolicy.allowWrite}, destructive=${defaultPolicy.allowDestructive}, system=${defaultPolicy.allowSystem}, nonInteractiveConfirm=${defaultPolicy.allowNonInteractiveConfirm}, unverifiedVersion=${defaultPolicy.allowUnverifiedVersion}`,
        `Client Elicitation: ${elicitationSupportedByClient}`,
        `Targets: ${targetSummary}`,
      ].join('\n');

      return {
        content: [{ type: 'text', text }],
        structuredContent: payload,
      };
    },
  );
}
