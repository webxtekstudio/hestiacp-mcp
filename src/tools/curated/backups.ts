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
  {
    kind: 'user',
    name: 'hestia_list_restic_backups',
    title: 'List User Restic Backups',
    description: 'List Restic incremental backup snapshots recorded for a HestiaCP user via v-list-user-backups-restic.',
    commandName: 'v-list-user-backups-restic',
  },
  {
    kind: 'user',
    name: 'hestia_list_backup_exclusions',
    title: 'List User Backup Exclusions',
    description: 'List backup exclusion rules configured for a HestiaCP user via v-list-user-backup-exclusions.',
    commandName: 'v-list-user-backup-exclusions',
  },
];

/**
 * Registers curated backup inspection tools.
 */
export function registerBackupCuratedTools(server: McpServer, executor: HestiaExecutor): void {
  registerCuratedToolGroup(server, executor, BACKUP_TOOLS);
}
