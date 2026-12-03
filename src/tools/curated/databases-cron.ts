import type { McpServer } from '@modelcontextprotocol/server';
import type { HestiaExecutor } from '../executor.js';
import { registerCuratedToolGroup, type CuratedToolDefinition } from './index.js';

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
];

/**
 * Registers curated database and cron job inspection tools.
 */
export function registerDatabaseCronCuratedTools(server: McpServer, executor: HestiaExecutor): void {
  registerCuratedToolGroup(server, executor, DATABASE_CRON_TOOLS);
}
