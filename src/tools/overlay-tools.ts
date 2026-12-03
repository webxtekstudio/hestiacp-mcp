import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import type { TargetRegistry } from '../config/target-registry.js';
import type { HestiaExecutor } from './executor.js';
import { buildExecutorMcpContext } from './mcp-context.js';

const READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

const OVERLAY_EXEC_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: true,
  idempotentHint: false,
  openWorldHint: false,
};

/**
 * Registers custom admin overlay tools ONLY when HESTIACP_OVERLAY_DIR
 * defines at least one custom command or status file.
 */
export function registerOverlayTools(
  server: McpServer,
  registry: TargetRegistry,
  executor: HestiaExecutor,
): number {
  const overlay = registry.getOverlay();
  let count = 0;

  if (overlay.commands.length > 0) {
    server.registerTool(
      'hestia_list_overlay_commands',
      {
        title: 'List Custom Overlay Commands',
        description:
          'List administrator-defined custom scripts configured via HESTIACP_OVERLAY_DIR (commands.json).',
        inputSchema: z.object({}),
        annotations: READ_ANNOTATIONS,
      },
      async () => {
        const items = overlay.commands.map((cmd) => ({
          name: cmd.name,
          binaryPath: cmd.binaryPath,
          fixedArgs: cmd.fixedArgs ?? [],
          risk: cmd.risk,
          description: cmd.description,
          longRunning: Boolean(cmd.longRunning),
        }));
        const lines = items.map(
          (item) => `- ${item.name} [${item.risk}]: ${item.description} (${item.binaryPath})`,
        );
        return {
          content: [{ type: 'text', text: lines.join('\n') }],
          structuredContent: { ok: true, count: items.length, commands: items },
        };
      },
    );
    count += 1;

    server.registerTool(
      'hestia_run_overlay_command',
      {
        title: 'Run Custom Overlay Command',
        description:
          'Execute an allowlisted custom command from HESTIACP_OVERLAY_DIR (SSH transport only), enforcing target risk policy and human elicitation for destructive/system commands.',
        inputSchema: z.object({
          name: z.string().min(1).max(64).describe('Exact overlay command name from commands.json.'),
          targetId: z.string().min(1).max(64).optional().describe('Configured target identifier.'),
          dryRun: z.boolean().optional().describe('Return redacted preview without executing.'),
          confirm: z.boolean().optional().describe('Non-interactive 2-step confirmation flag.'),
          confirmationToken: z.string().min(1).max(256).optional().describe('Single-use HMAC confirmation token.'),
        }),
        annotations: OVERLAY_EXEC_ANNOTATIONS,
      },
      async ({ name, targetId, dryRun, confirm, confirmationToken }, ctx) => {
        const definition = overlay.commands.find((cmd) => cmd.name === name.trim());
        if (!definition) {
          const reason = `Unknown overlay command "${name.trim()}". Use hestia_list_overlay_commands to inspect available custom commands.`;
          return {
            content: [{ type: 'text', text: reason }],
            structuredContent: {
              ok: false,
              reasonCode: 'UNKNOWN_COMMAND',
              reason,
            },
            isError: true,
          };
        }

        return executor.executeOverlayCommand({
          targetId,
          definition,
          dryRun,
          confirm,
          confirmationToken,
          mcpContext: buildExecutorMcpContext(server, ctx),
        });
      },
    );
    count += 1;
  }

  if (overlay.statusFiles.length > 0) {
    server.registerTool(
      'hestia_read_overlay_status',
      {
        title: 'Read Custom Overlay Status File',
        description:
          'Read an allowlisted read-only status or log summary file declared in HESTIACP_OVERLAY_DIR (status-files.json), bounded by maxBytes with secret redaction.',
        inputSchema: z.object({
          name: z.string().min(1).max(64).optional().describe('Status file name; omit to list available status files.'),
          targetId: z.string().min(1).max(64).optional().describe('Configured target identifier.'),
        }),
        annotations: READ_ANNOTATIONS,
      },
      async ({ name, targetId }) => {
        if (!name || name.trim().length === 0) {
          const files = overlay.statusFiles.map((entry) => ({
            name: entry.name,
            path: entry.path,
            description: entry.description,
            maxBytes: entry.maxBytes ?? 16_384,
          }));
          return {
            content: [
              {
                type: 'text',
                text: files.map((f) => `- ${f.name}: ${f.description} (${f.path})`).join('\n'),
              },
            ],
            structuredContent: { ok: true, count: files.length, statusFiles: files },
          };
        }

        const definition = overlay.statusFiles.find((entry) => entry.name === name.trim());
        if (!definition) {
          const reason = `Unknown overlay status file "${name.trim()}".`;
          return {
            content: [{ type: 'text', text: reason }],
            structuredContent: { ok: false, reasonCode: 'UNKNOWN_COMMAND', reason },
            isError: true,
          };
        }

        return executor.readOverlayStatusFile({
          targetId,
          definition,
        });
      },
    );
    count += 1;
  }

  return count;
}
