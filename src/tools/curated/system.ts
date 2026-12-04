import type { McpServer } from '@modelcontextprotocol/server';
import type { HestiaExecutor } from '../executor.js';
import { registerCuratedToolGroup, type CuratedToolDefinition } from './index.js';

const SYSTEM_TOOLS: readonly CuratedToolDefinition[] = [
  {
    kind: 'none',
    name: 'hestia_get_system_overview',
    title: 'Get System Overview',
    description: 'Read HestiaCP host overview (OS, hostname, kernel, uptime, load average, and panel version) via v-list-sys-info.',
    commandName: 'v-list-sys-info',
  },
  {
    kind: 'none',
    name: 'hestia_list_services',
    title: 'List System Services',
    description: 'List managed HestiaCP system services and their running state, CPU, and memory usage via v-list-sys-services.',
    commandName: 'v-list-sys-services',
  },
  {
    kind: 'none',
    name: 'hestia_get_sys_config',
    title: 'Get System Configuration',
    description: 'Read global HestiaCP system configuration parameters via v-list-sys-config.',
    commandName: 'v-list-sys-config',
  },
  {
    kind: 'none',
    name: 'hestia_list_sys_ips',
    title: 'List Server IP Addresses',
    description: 'List IP addresses configured on the HestiaCP server via v-list-sys-ips.',
    commandName: 'v-list-sys-ips',
  },
  {
    kind: 'none',
    name: 'hestia_list_firewall_rules',
    title: 'List Firewall Rules',
    description: 'List active HestiaCP firewall rules via v-list-firewall.',
    commandName: 'v-list-firewall',
  },
  {
    kind: 'none',
    name: 'hestia_list_firewall_bans',
    title: 'List Firewall Bans',
    description: 'List active Fail2Ban / firewall IP bans tracked by HestiaCP via v-list-firewall-ban.',
    commandName: 'v-list-firewall-ban',
  },
  {
    kind: 'none',
    name: 'hestia_list_firewall_ipsets',
    title: 'List Firewall IP Sets',
    description: 'List configured HestiaCP firewall IP sets and sources via v-list-firewall-ipset.',
    commandName: 'v-list-firewall-ipset',
  },
  {
    kind: 'none',
    name: 'hestia_list_sys_hestia_updates',
    title: 'List Available HestiaCP Updates',
    description: 'List HestiaCP core package versions and available updates via v-list-sys-hestia-updates.',
    commandName: 'v-list-sys-hestia-updates',
  },
  {
    kind: 'none',
    name: 'hestia_list_php_versions',
    title: 'List Installed PHP Versions',
    description: 'List PHP versions installed and managed on the HestiaCP server via v-list-sys-php.',
    commandName: 'v-list-sys-php',
  },
];

/**
 * Registers curated system, service, IP, and firewall inspection tools.
 */
export function registerSystemCuratedTools(server: McpServer, executor: HestiaExecutor): void {
  registerCuratedToolGroup(server, executor, SYSTEM_TOOLS);
}
