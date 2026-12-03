import type { McpServer } from '@modelcontextprotocol/server';
import type { HestiaExecutor } from '../executor.js';
import { registerCuratedToolGroup, type CuratedToolDefinition } from './index.js';

const MAIL_TOOLS: readonly CuratedToolDefinition[] = [
  {
    kind: 'user',
    name: 'hestia_list_mail_domains',
    title: 'List Mail Domains',
    description: 'List mail domains owned by a HestiaCP user via v-list-mail-domains.',
    commandName: 'v-list-mail-domains',
  },
  {
    kind: 'userDomain',
    name: 'hestia_list_mail_accounts',
    title: 'List Mail Accounts',
    description: 'List mail accounts for a specific mail domain owned by a HestiaCP user via v-list-mail-accounts.',
    commandName: 'v-list-mail-accounts',
  },
];

/**
 * Registers curated mail domain and account inspection tools.
 */
export function registerMailCuratedTools(server: McpServer, executor: HestiaExecutor): void {
  registerCuratedToolGroup(server, executor, MAIL_TOOLS);
}
