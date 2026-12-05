import type { McpServer } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { ARG_VALIDATORS } from '../../security/validators.js';
import type { HestiaExecutor } from '../executor.js';
import { buildExecutorMcpContext } from '../mcp-context.js';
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
    async ({ user, snapshot, folder, targetId }, ctx) =>
      executor.execute({
        targetId,
        commandName: 'v-list-user-files-restic',
        rawArgs: packPositionalArgs([user, snapshot, folder]),
        autoJson: true,
        mcpContext: buildExecutorMcpContext(server, ctx),
      }),
  );

  server.registerTool(
    'hestia_list_backup_hosts',
    {
      title: 'List Remote Backup Hosts',
      description:
        'List configured remote backup storage hosts (FTP, SFTP, Backblaze B2, Rclone) for classic tar backups via v-list-backup-host. Secrets and keys are redacted automatically. Returns { ok, targetId, command, data }.',
      inputSchema: z.object({
        type: ARG_VALIDATORS.identifier.describe(
          'Backup host type/protocol (e.g., ftp, sftp, b2, rclone).',
        ),
        targetId: targetIdField,
      }),
      annotations: CURATED_READ_ANNOTATIONS,
    },
    async ({ type, targetId }, ctx) =>
      executor.execute({
        targetId,
        commandName: 'v-list-backup-host',
        rawArgs: [type],
        autoJson: true,
        mcpContext: buildExecutorMcpContext(server, ctx),
      }),
  );

  server.registerTool(
    'hestia_list_backup_hosts_restic',
    {
      title: 'List Restic Backup Hosts',
      description:
        'List configured Restic backup host/repository targets via v-list-backup-host-restic. Secrets and repository keys are redacted automatically. Returns { ok, targetId, command, data }.',
      inputSchema: z.object({
        type: ARG_VALIDATORS.identifier.describe(
          'Restic repository type (e.g., sftp, b2, rclone, s3, rest, local).',
        ),
        targetId: targetIdField,
      }),
      annotations: CURATED_READ_ANNOTATIONS,
    },
    async ({ type, targetId }, ctx) =>
      executor.execute({
        targetId,
        commandName: 'v-list-backup-host-restic',
        rawArgs: [type],
        autoJson: true,
        mcpContext: buildExecutorMcpContext(server, ctx),
      }),
  );
}
