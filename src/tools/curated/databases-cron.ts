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
    description:
      'List databases owned by a HestiaCP user with engine type, host, charset, and disk usage via v-list-databases. Use when enumerating a user databases; prefer hestia_list_database_hosts for configured DB servers, hestia_get_db_status for live DB process status, or hestia_db_size_breakdown (serverops) for per-table size/fragmentation analysis over SSH. Returns { ok, targetId, command, data (map keyed by database name) }.',
    commandName: 'v-list-databases',
  },
  {
    kind: 'user',
    name: 'hestia_list_cron_jobs',
    title: 'List Cron Jobs',
    description:
      'List scheduled cron jobs for a HestiaCP user via v-list-cron-jobs. Use when reviewing user-level HestiaCP cron tasks; prefer hestia_host_cron_inspect (host) for system-wide /etc/cron.* metadata over SSH. Returns { ok, targetId, command, data (map keyed by job ID) }.',
    commandName: 'v-list-cron-jobs',
  },
  {
    kind: 'none',
    name: 'hestia_list_database_hosts',
    title: 'List Database Hosts',
    description:
      'List configured MariaDB/MySQL/PostgreSQL database hosts tracked by HestiaCP via v-list-database-hosts. Use when checking which DB servers HestiaCP provisions onto; prefer hestia_list_databases for a user databases or hestia_get_db_status for live engine process state. Returns { ok, targetId, command, data (map keyed by DB host) }.',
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
      description:
        'Read live database engine status and active process output via v-list-sys-db-status. Use when checking active database queries or panel-reported DB status; prefer hestia_mariadb_health or hestia_postgres_health (serverops) for structured SRE connection/crash telemetry over SSH, or hestia_list_database_hosts for configured DB hosts. Returns { ok, targetId, command, rawOutput }.',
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
