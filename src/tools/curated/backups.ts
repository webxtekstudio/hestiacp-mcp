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
    description:
      'List classic tar backup archives (local or remote) recorded for a HestiaCP user via v-list-user-backups. Use when inspecting classic HestiaCP tar backups; prefer hestia_list_restic_backups for incremental Restic snapshots, hestia_backup_archive_inspect (diagnostics) to list files inside a .tar archive, or hestia_backup_freshness for cross-backend age auditing. Returns { ok, targetId, command, data (map keyed by backup filename) }.',
    commandName: 'v-list-user-backups',
  },
  {
    kind: 'user',
    name: 'hestia_list_restic_backups',
    title: 'List User Restic Backups',
    description:
      'List incremental Restic backup snapshots recorded for a HestiaCP user via v-list-user-backups-restic. Use when inspecting user-level Restic snapshots in HestiaCP; prefer hestia_list_backups for classic tar archives, hestia_list_restic_files to browse files inside a snapshot, or hestia_restic_status (toolkit) for repository health. Returns { ok, targetId, command, data (map keyed by snapshot ID) }.',
    commandName: 'v-list-user-backups-restic',
  },
  {
    kind: 'user',
    name: 'hestia_list_backup_exclusions',
    title: 'List User Backup Exclusions',
    description:
      'List backup exclusion rules configured for a HestiaCP user via v-list-user-backup-exclusions. Use when auditing what web, mail, DB, or user paths are skipped during backups; prefer hestia_list_backups or hestia_list_restic_backups to inspect created backups. Returns { ok, targetId, command, data (exclusion rules by subsystem) }.',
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
        'List files and directories inside a user Restic incremental backup snapshot via v-list-user-files-restic. Use when locating paths inside a known Restic snapshot; prefer hestia_list_restic_backups to discover snapshot IDs first or hestia_backup_archive_inspect (diagnostics) for classic .tar archives. Returns { ok, targetId, command, data (file listing) }.',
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
