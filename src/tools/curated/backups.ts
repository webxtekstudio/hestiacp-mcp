import type { McpServer } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { ARG_VALIDATORS } from '../../security/validators.js';
import type { HestiaExecutor } from '../executor.js';
import {
  CURATED_READ_ANNOTATIONS,
  packPositionalArgs,
  registerCuratedToolGroup,
  type CuratedToolDefinition,
} from './index.js';

const targetIdField = z
  .string()
  .min(1)
  .max(64)
  .optional()
  .describe('Configured target identifier (defaults to "default").');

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

  server.registerTool(
    'hestia_list_restic_files',
    {
      title: 'List Restic Snapshot Files',
      description:
        'List files inside a user Restic incremental backup snapshot via v-list-user-files-restic.',
      inputSchema: z.object({
        user: ARG_VALIDATORS.user.describe('HestiaCP account username.'),
        snapshot: ARG_VALIDATORS.snapshotId
          .optional()
          .describe('Optional Restic snapshot ID (or "latest").'),
        folder: ARG_VALIDATORS.path
          .optional()
          .describe('Optional subfolder path filter inside the snapshot.'),
        targetId: targetIdField,
      }),
      annotations: CURATED_READ_ANNOTATIONS,
    },
    async ({ user, snapshot, folder, targetId }) =>
      executor.execute({
        targetId,
        commandName: 'v-list-user-files-restic',
        rawArgs: packPositionalArgs([user, snapshot, folder]),
        autoJson: true,
      }),
  );
}
