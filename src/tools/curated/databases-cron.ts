import type { McpServer } from '@modelcontextprotocol/server';
import { z } from 'zod';
import type { HestiaExecutor } from '../executor.js';
import {
  CURATED_READ_ANNOTATIONS,
  registerCuratedToolGroup,
  type CuratedToolDefinition,
} from './index.js';

const targetIdField = z
  .string()
  .min(1)
  .max(64)
  .optional()
  .describe('Configured target identifier (defaults to "default").');

const DATABASE_CRON_TOOLS: readonly CuratedToolDefinition[] = [
  {
    kind: 'user',
    name: 'hestia_list_databases',
    title: 'List Databases',
    description: 'List databases owned by a HestiaCP user via v-list-databases.',
    commandName: 'v-list-databases',
  },
  {
    kind: 'user',
    name: 'hestia_list_cron_jobs',
    title: 'List Cron Jobs',
    description: 'List scheduled cron jobs for a HestiaCP user via v-list-cron-jobs.',
    commandName: 'v-list-cron-jobs',
  },
  {
    kind: 'none',
    name: 'hestia_list_database_hosts',
    title: 'List Database Hosts',
    description: 'List configured MariaDB/MySQL/PostgreSQL database hosts tracked by HestiaCP via v-list-database-hosts.',
    commandName: 'v-list-database-hosts',
  },
];

/**
 * Registers curated database and cron job inspection tools.
 */
export function registerDatabaseCronCuratedTools(server: McpServer, executor: HestiaExecutor): void {
  registerCuratedToolGroup(server, executor, DATABASE_CRON_TOOLS);

  server.registerTool(
    'hestia_get_db_status',
    {
      title: 'Get Database Server Status',
      description: 'Read database engine status and active process information via v-list-sys-db-status.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      annotations: CURATED_READ_ANNOTATIONS,
    },
    async ({ targetId }) =>
      executor.execute({
        targetId,
        commandName: 'v-list-sys-db-status',
        rawArgs: [],
        autoJson: false,
      }),
  );
}
