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
  {
    kind: 'userDomain',
    name: 'hestia_get_web_domain_ssl',
    title: 'Get Web Domain SSL Details',
    description:
      'Read SSL certificate metadata for a specific web domain via v-list-web-domain-ssl. Private keys (KEY) are automatically redacted.',
    commandName: 'v-list-web-domain-ssl',
    redactPrivateKeys: true,
  },
  {
    kind: 'none',
    name: 'hestia_list_web_templates',
    title: 'List Web Server Templates',
    description: 'List available Nginx/Apache web domain templates installed on the HestiaCP server via v-list-web-templates.',
    commandName: 'v-list-web-templates',
  },
  {
    kind: 'none',
    name: 'hestia_list_web_backend_templates',
    title: 'List Web Backend Templates',
    description: 'List available PHP-FPM / backend templates installed on the HestiaCP server via v-list-web-templates-backend.',
    commandName: 'v-list-web-templates-backend',
  },
  {
    kind: 'none',
    name: 'hestia_list_web_proxy_templates',
    title: 'List Web Proxy Templates',
    description: 'List available Nginx reverse-proxy templates installed on the HestiaCP server via v-list-web-templates-proxy.',
    commandName: 'v-list-web-templates-proxy',
  },
];

/**
 * Registers curated web domain and SSL inspection tools.
 */
export function registerWebSslCuratedTools(server: McpServer, executor: HestiaExecutor): void {
  registerCuratedToolGroup(server, executor, WEB_SSL_TOOLS);
}
