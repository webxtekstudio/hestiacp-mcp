import type { McpServer } from '@modelcontextprotocol/server';
import type { HestiaExecutor } from '../executor.js';
import { registerCuratedToolGroup, type CuratedToolDefinition } from './index.js';

const USER_TOOLS: readonly CuratedToolDefinition[] = [
  {
    kind: 'none',
    name: 'hestia_list_users',
    title: 'List Users',
    description: 'List all HestiaCP user accounts and summary quotas via v-list-users.',
    commandName: 'v-list-users',
  },
  {
    kind: 'user',
    name: 'hestia_get_user',
    title: 'Get User Details',
    description: 'Read detailed configuration, quotas, and suspension status for a single HestiaCP user via v-list-user.',
    commandName: 'v-list-user',
  },
  {
    kind: 'none',
    name: 'hestia_list_user_packages',
    title: 'List User Packages',
    description: 'List configured HestiaCP hosting packages and resource limits via v-list-user-packages.',
    commandName: 'v-list-user-packages',
  },
  {
    kind: 'user',
    name: 'hestia_get_user_stats',
    title: 'Get User Resource Statistics',
    description: 'Read historical disk, bandwidth, and resource usage statistics for a HestiaCP user via v-list-user-stats.',
    commandName: 'v-list-user-stats',
  },
  {
    kind: 'user',
    name: 'hestia_list_user_ssh_keys',
    title: 'List User SSH Keys',
    description: 'List authorized SSH public keys configured for a HestiaCP user via v-list-user-ssh-key.',
    commandName: 'v-list-user-ssh-key',
  },
  {
    kind: 'user',
    name: 'hestia_list_user_log',
    title: 'Get User Activity Log',
    description: 'Read the HestiaCP action/audit log entries for a user account via v-list-user-log.',
    commandName: 'v-list-user-log',
  },
];

/**
 * Registers curated user account inspection tools.
 */
export function registerUserCuratedTools(server: McpServer, executor: HestiaExecutor): void {
  registerCuratedToolGroup(server, executor, USER_TOOLS);
}
