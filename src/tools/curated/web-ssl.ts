import type { McpServer } from '@modelcontextprotocol/server';
import type { HestiaExecutor } from '../executor.js';
import { registerCuratedToolGroup, type CuratedToolDefinition } from './index.js';

const WEB_SSL_TOOLS: readonly CuratedToolDefinition[] = [
  {
    kind: 'user',
    name: 'hestia_list_web_domains',
    title: 'List Web Domains',
    description:
      'List all web domains owned by a HestiaCP user with summary IP, SSL status, PHP backend, and template info via v-list-web-domains. Use when discovering domains for a user or auditing domain summaries; prefer hestia_get_web_domain for full configuration of one domain or hestia_get_web_domain_ssl for certificate metadata. Returns { ok, targetId, command, data (map keyed by domain) }.',
    commandName: 'v-list-web-domains',
  },
  {
    kind: 'userDomain',
    name: 'hestia_get_web_domain',
    title: 'Get Web Domain Details',
    description:
      'Read full web, TLS, proxy, statistics, and template configuration for one specific web domain owned by a user via v-list-web-domain. Use when inspecting one known domain in detail; prefer hestia_list_web_domains to list all domains for a user or hestia_get_web_domain_ssl for certificate dates/issuer metadata. Returns { ok, targetId, command, data (single domain record) }.',
    commandName: 'v-list-web-domain',
  },
  {
    kind: 'userDomain',
    name: 'hestia_get_web_domain_ssl',
    title: 'Get Web Domain SSL Details',
    description:
      'Read SSL/TLS certificate metadata (subject, issuer, validity dates, SANs) for one specific web domain via v-list-web-domain-ssl with private keys (KEY) automatically redacted. Use when inspecting one domain HestiaCP-stored certificate details; prefer hestia_get_web_domain for general vhost settings or hestia_ssl_expiry_audit (diagnostics) for fleet-wide live TLS expiry checks over SSH. Returns { ok, targetId, command, data (redacted SSL certificate record) }.',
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
