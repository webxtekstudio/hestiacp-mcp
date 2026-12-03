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
  {
    kind: 'userDomain',
    name: 'hestia_get_mail_domain_ssl',
    title: 'Get Mail Domain SSL Details',
    description:
      'Read SSL certificate metadata for a specific mail domain via v-list-mail-domain-ssl. Private keys (KEY) are automatically redacted.',
    commandName: 'v-list-mail-domain-ssl',
    redactPrivateKeys: true,
  },
];

/**
 * Registers curated mail domain and account inspection tools.
 */
export function registerMailCuratedTools(server: McpServer, executor: HestiaExecutor): void {
  registerCuratedToolGroup(server, executor, MAIL_TOOLS);
}
