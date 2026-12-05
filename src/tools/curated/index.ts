import type { CallToolResult, McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { scrubSslResultPrivateKeys } from '../../security/redact.js';
import { ARG_VALIDATORS } from '../../security/validators.js';
import type { HestiaExecutor } from '../executor.js';
import { buildExecutorMcpContext } from '../mcp-context.js';
import { registerBackupCuratedTools } from './backups.js';
import { registerDatabaseCronCuratedTools } from './databases-cron.js';
import { registerDnsCuratedTools } from './dns.js';
import { registerMailCuratedTools } from './mail.js';
import { packPositionalArgs } from './mutations.js';
import { registerSystemCuratedTools } from './system.js';
import { registerUserCuratedTools } from './users.js';
import { registerWebSslCuratedTools } from './web-ssl.js';

export const CURATED_READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

const targetIdField = z
  .string()
  .min(1)
  .max(64)
  .optional()
  .describe('Configured target identifier (defaults to "default").');

const TargetOnlySchema = z.object({
  targetId: targetIdField,
});

const UserTargetSchema = z.object({
  user: z.string().min(1).max(64).describe('HestiaCP account username.'),
  targetId: targetIdField,
});

const UserDomainTargetSchema = z.object({
  user: z.string().min(1).max(64).describe('HestiaCP account username.'),
  domain: z.string().min(1).max(255).describe('Domain name owned by the user.'),
  targetId: targetIdField,
});

export type CuratedToolDefinition =
  | {
      readonly kind: 'none';
      readonly name: string;
      readonly title: string;
      readonly description: string;
      readonly commandName: string;
      readonly redactPrivateKeys?: boolean;
    }
  | {
      readonly kind: 'user';
      readonly name: string;
      readonly title: string;
      readonly description: string;
      readonly commandName: string;
      readonly redactPrivateKeys?: boolean;
    }
  | {
      readonly kind: 'userDomain';
      readonly name: string;
      readonly title: string;
      readonly description: string;
      readonly commandName: string;
      readonly redactPrivateKeys?: boolean;
    };

function isCallToolResult(value: unknown): value is CallToolResult {
  return (
    value !== null &&
    typeof value === 'object' &&
    'content' in value &&
    Array.isArray((value as { content?: unknown }).content)
  );
}

/**
 * Registers a list of declarative read-only curated HestiaCP tools onto an MCP server.
 */
export function registerCuratedToolGroup(
  server: McpServer,
  executor: HestiaExecutor,
  definitions: readonly CuratedToolDefinition[],
): void {
  const runCuratedRead = async (
    def: CuratedToolDefinition,
    rawArgs: readonly string[],
    targetId?: string,
    mcpContext?: ReturnType<typeof buildExecutorMcpContext>,
  ) => {
    const result = await executor.execute({
      targetId,
      commandName: def.commandName,
      rawArgs,
      autoJson: true,
      ...(mcpContext ? { mcpContext } : {}),
    });
    if (def.redactPrivateKeys && isCallToolResult(result)) {
      return scrubSslResultPrivateKeys(result);
    }
    return result;
  };

  for (const def of definitions) {
    if (def.kind === 'none') {
      server.registerTool(
        def.name,
        {
          title: def.title,
          description: def.description,
          inputSchema: TargetOnlySchema,
          annotations: CURATED_READ_ANNOTATIONS,
        },
        async ({ targetId }, ctx) =>
          runCuratedRead(def, [], targetId, buildExecutorMcpContext(server, ctx)),
      );
      continue;
    }

    if (def.kind === 'user') {
      server.registerTool(
        def.name,
        {
          title: def.title,
          description: def.description,
          inputSchema: UserTargetSchema,
          annotations: CURATED_READ_ANNOTATIONS,
        },
        async ({ user, targetId }, ctx) =>
          runCuratedRead(def, [user], targetId, buildExecutorMcpContext(server, ctx)),
      );
      continue;
    }

    server.registerTool(
      def.name,
      {
        title: def.title,
        description: def.description,
        inputSchema: UserDomainTargetSchema,
        annotations: CURATED_READ_ANNOTATIONS,
      },
      async ({ user, domain, targetId }, ctx) =>
        runCuratedRead(def, [user, domain], targetId, buildExecutorMcpContext(server, ctx)),
    );
  }
}

export {
  countCuratedMutationTools,
  DESTRUCTIVE_CURATED_TOOL_COUNT,
  packPositionalArgs,
  registerCuratedMutationTools,
  SYSTEM_CURATED_TOOL_COUNT,
  WRITE_CURATED_TOOL_COUNT,
} from './mutations.js';

export const CURATED_TOOL_COUNT = 40;

/**
 * Registers all Layer 1 curated read-only HestiaCP tools.
 */
export function registerCuratedTools(server: McpServer, executor: HestiaExecutor): void {
  registerSystemCuratedTools(server, executor);
  registerUserCuratedTools(server, executor);
  registerWebSslCuratedTools(server, executor);
  registerDnsCuratedTools(server, executor);
  registerMailCuratedTools(server, executor);
  registerDatabaseCronCuratedTools(server, executor);
  registerBackupCuratedTools(server, executor);

  server.registerTool(
    'hestia_list_access_keys',
    {
      title: 'List API Access Keys (Metadata Only)',
      description:
        'List API access key metadata (key IDs, user, permissions, comment, timestamps) via v-list-access-keys. Never exposes secret access keys (v-list-access-key remains blocked). Returns { ok, targetId, command, data }.',
      inputSchema: z.object({
        user: ARG_VALIDATORS.user
          .optional()
          .describe('Optional HestiaCP account username to filter access keys.'),
        targetId: targetIdField,
      }),
      annotations: CURATED_READ_ANNOTATIONS,
    },
    async ({ user, targetId }, ctx) =>
      executor.execute({
        targetId,
        commandName: 'v-list-access-keys',
        rawArgs: packPositionalArgs([user, 'json']),
        autoJson: true,
        mcpContext: buildExecutorMcpContext(server, ctx),
      }),
  );
}
