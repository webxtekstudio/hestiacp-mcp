import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import {
  describeCommand,
  formatCommandUsage,
  getCatalogStats,
  getCommand,
  searchCommands,
} from '../catalog/query.js';
import { COMMAND_DOMAINS, RISK_CLASSES } from '../catalog/types.js';
import type { TargetRegistry } from '../config/target-registry.js';
import { CURATED_TOOL_COUNT } from './curated/index.js';
import type { HestiaExecutor } from './executor.js';

const META_READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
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

const RunReadInputSchema = z.object({
  command: z.string().min(1).max(100).describe('Exact HestiaCP read-classified CLI command name (v-list-* or other read command).'),
  args: z.array(z.string().max(4096)).max(32).optional().describe('Positional CLI arguments in catalog order.'),
  targetId: z.string().min(1).max(64).optional().describe('Configured target identifier (defaults to "default").'),
  autoJson: z.boolean().optional().describe('Automatically append "json" format argument when supported and omitted (default true).'),
});

const GetCapabilitiesInputSchema = z.object({});

/**
 * Registers Layer 2 catalog inspection, policy capability, and generic read-only execution tools.
 */
export function registerMetaTools(
  server: McpServer,
  registry: TargetRegistry,
  executor: HestiaExecutor,
): void {
  server.registerTool(
    'hestia_search_commands',
    {
      title: 'Search HestiaCP Commands',
      description:
        'Search the 526-command HestiaCP 1.10.10 catalog by keyword, domain, or risk class to discover available operations and argument shapes.',
      inputSchema: SearchCommandsInputSchema,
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
    async ({ command, args, targetId, autoJson }) => {
      const spec = getCommand(command);
      if (!spec) {
        const payload = {
          ok: false,
          reasonCode: 'UNKNOWN_COMMAND',
          reason: `Unknown HestiaCP command "${command.trim()}".`,
        };
        return {
          content: [{ type: 'text', text: payload.reason }],
          structuredContent: payload,
          isError: true,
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
          content: [{ type: 'text', text: payload.reason }],
          structuredContent: payload,
          isError: true,
        };
      }

      if (spec.risk !== 'read') {
        const payload = {
          ok: false,
          reasonCode: 'RISK_NOT_ALLOWED',
          command: spec.name,
          risk: spec.risk,
          reason: `hestia_run_read only permits "read" commands; "${spec.name}" is classified as "${spec.risk}" and is denied.`,
        };
        return {
          content: [{ type: 'text', text: payload.reason }],
          structuredContent: payload,
          isError: true,
        };
      }

      return executor.execute({
        targetId,
        commandName: spec.name,
        rawArgs: args ?? [],
        autoJson: autoJson ?? true,
      });
    },
  );

  server.registerTool(
    'hestia_get_capabilities',
    {
      title: 'Get Server Capabilities & Policy',
      description:
        'Inspect catalog statistics, fail-closed policy defaults, and redacted target configurations for this MCP server instance.',
      inputSchema: GetCapabilitiesInputSchema,
      annotations: META_READ_ANNOTATIONS,
    },
    async () => {
      const catalog = getCatalogStats();
      const defaultPolicy = registry.getDefaultPolicy();
      const targets = registry.listRedactedSummaries();

      const payload = {
        ok: true,
        catalog,
        defaultPolicy,
        targets,
        surface: {
          curatedTools: CURATED_TOOL_COUNT,
          metaTools: 4,
          totalTools: CURATED_TOOL_COUNT + 4,
          readOnlySurfaceOnly: true,
        },
      };

      const targetSummary =
        targets.length === 0
          ? 'No targets configured.'
          : targets
              .map((target) => `${target.id} (${target.transport}: ${target.endpoint}, expected=${target.expectedVersion})`)
              .join('; ');

      const text = [
        `HestiaCP Catalog: ${catalog.total} commands (verified ${catalog.verifiedHestiaVersion})`,
        `Surface: ${CURATED_TOOL_COUNT} curated read tools + 4 meta-tools`,
        `Default Policy: write=${defaultPolicy.allowWrite}, destructive=${defaultPolicy.allowDestructive}, system=${defaultPolicy.allowSystem}, unverifiedVersion=${defaultPolicy.allowUnverifiedVersion}`,
        `Targets: ${targetSummary}`,
      ].join('\n');

      return {
        content: [{ type: 'text', text }],
        structuredContent: payload,
      };
    },
  );
}
