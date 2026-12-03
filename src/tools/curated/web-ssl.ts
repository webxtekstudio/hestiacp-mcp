import type { McpServer } from '@modelcontextprotocol/server';
import type { HestiaExecutor } from '../executor.js';
import { registerCuratedToolGroup, type CuratedToolDefinition } from './index.js';

const WEB_SSL_TOOLS: readonly CuratedToolDefinition[] = [
  {
    kind: 'user',
    name: 'hestia_list_web_domains',
    title: 'List Web Domains',
    description: 'List all web domains owned by a HestiaCP user including SSL and PHP backend details via v-list-web-domains.',
    commandName: 'v-list-web-domains',
  },
  {
    kind: 'userDomain',
    name: 'hestia_get_web_domain',
    title: 'Get Web Domain Details',
    description: 'Read detailed web, TLS, proxy, and template configuration for a specific web domain via v-list-web-domain.',
    commandName: 'v-list-web-domain',
  },
];

/**
 * Registers curated web domain and SSL inspection tools.
 */
export function registerWebSslCuratedTools(server: McpServer, executor: HestiaExecutor): void {
  registerCuratedToolGroup(server, executor, WEB_SSL_TOOLS);
}
