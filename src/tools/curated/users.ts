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
];

/**
 * Registers curated user account inspection tools.
 */
export function registerUserCuratedTools(server: McpServer, executor: HestiaExecutor): void {
  registerCuratedToolGroup(server, executor, USER_TOOLS);
}
