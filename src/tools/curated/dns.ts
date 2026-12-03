import type { McpServer } from '@modelcontextprotocol/server';
import type { HestiaExecutor } from '../executor.js';
import { registerCuratedToolGroup, type CuratedToolDefinition } from './index.js';

const DNS_TOOLS: readonly CuratedToolDefinition[] = [
  {
    kind: 'user',
    name: 'hestia_list_dns_domains',
    title: 'List DNS Zones',
    description: 'List DNS zones managed by a HestiaCP user via v-list-dns-domains.',
    commandName: 'v-list-dns-domains',
  },
  {
    kind: 'userDomain',
    name: 'hestia_list_dns_records',
    title: 'List DNS Records',
    description: 'List DNS records inside a specific DNS zone owned by a HestiaCP user via v-list-dns-records.',
    commandName: 'v-list-dns-records',
  },
];

/**
 * Registers curated DNS zone and record inspection tools.
 */
export function registerDnsCuratedTools(server: McpServer, executor: HestiaExecutor): void {
  registerCuratedToolGroup(server, executor, DNS_TOOLS);
}
