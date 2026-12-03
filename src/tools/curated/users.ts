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
];

/**
 * Registers curated user account inspection tools.
 */
export function registerUserCuratedTools(server: McpServer, executor: HestiaExecutor): void {
  registerCuratedToolGroup(server, executor, USER_TOOLS);
}
