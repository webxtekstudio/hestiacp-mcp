import type { McpServer } from '@modelcontextprotocol/server';
import type { HestiaExecutor } from '../executor.js';
import { registerCuratedToolGroup, type CuratedToolDefinition } from './index.js';

const BACKUP_TOOLS: readonly CuratedToolDefinition[] = [
  {
    kind: 'user',
    name: 'hestia_list_backups',
    title: 'List User Backups',
    description: 'List local or remote backup archives recorded for a HestiaCP user via v-list-user-backups.',
    commandName: 'v-list-user-backups',
  },
];

/**
 * Registers curated backup inspection tools.
 */
export function registerBackupCuratedTools(server: McpServer, executor: HestiaExecutor): void {
  registerCuratedToolGroup(server, executor, BACKUP_TOOLS);
}
