import type { McpServer } from '@modelcontextprotocol/server';
import type { HestiaExecutor } from '../executor.js';
import { registerCuratedToolGroup, type CuratedToolDefinition } from './index.js';

const DNS_TOOLS: readonly CuratedToolDefinition[] = [
  {
    kind: 'user',
    name: 'hestia_list_dns_domains',
    title: 'List DNS Zones',
    description:
      'List DNS zones managed by a HestiaCP user with SOA, NS, template, and serial metadata via v-list-dns-domains. Use when discovering DNS zones for a user; prefer hestia_list_dns_records to inspect records inside a specific zone or hestia_dns_alignment_audit (serverops) to compare live public DNS against local zones. Returns { ok, targetId, command, data (map keyed by DNS domain) }.',
    commandName: 'v-list-dns-domains',
  },
  {
    kind: 'userDomain',
    name: 'hestia_list_dns_records',
    title: 'List DNS Records',
    description:
      'List DNS resource records (A, AAAA, MX, TXT, CNAME, SRV) inside a specific DNS zone owned by a HestiaCP user via v-list-dns-records. Use when inspecting records for a known zone; prefer hestia_list_dns_domains to list all zones owned by the user. Returns { ok, targetId, command, data (map keyed by record ID) }.',
    commandName: 'v-list-dns-records',
  },
  {
    kind: 'userDomain',
    name: 'hestia_list_dnssec_public_key',
    title: 'List DNSSEC Public Key',
    description:
      'Read the public DNSSEC DS/DNSKEY key material for a DNS zone owned by a HestiaCP user via v-list-dnssec-public-key. Use when retrieving DS records for registrar configuration. Returns { ok, targetId, command, data }.',
    commandName: 'v-list-dnssec-public-key',
  },
];

/**
 * Registers curated DNS zone and record inspection tools.
 */
export function registerDnsCuratedTools(server: McpServer, executor: HestiaExecutor): void {
  registerCuratedToolGroup(server, executor, DNS_TOOLS);
}
