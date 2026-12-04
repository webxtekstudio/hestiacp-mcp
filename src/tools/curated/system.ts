import type { McpServer } from '@modelcontextprotocol/server';
import type { HestiaExecutor } from '../executor.js';
import { registerCuratedToolGroup, type CuratedToolDefinition } from './index.js';

const SYSTEM_TOOLS: readonly CuratedToolDefinition[] = [
  {
    kind: 'none',
    name: 'hestia_get_system_overview',
    title: 'Get System Overview',
    description:
      'Read HestiaCP host overview (OS, hostname, kernel, uptime, load average, and panel version) via v-list-sys-info. Use when checking basic panel and host identity/load; prefer hestia_get_sys_config for global panel settings, hestia_list_services for per-daemon status, or hestia_deep_host_diagnostics (serverops) for PSI, inodes, mounts, and OOM telemetry. Returns { ok, targetId, command, data (system summary record) }.',
    commandName: 'v-list-sys-info',
  },
  {
    kind: 'none',
    name: 'hestia_list_services',
    title: 'List System Services',
    description:
      'List managed HestiaCP system services and their running state, CPU, and memory usage via v-list-sys-services. Use when checking service liveness via the HestiaCP panel; prefer hestia_host_systemd_inspect (host) for raw systemd unit states over SSH. Returns { ok, targetId, command, data (map keyed by service name) }.',
    commandName: 'v-list-sys-services',
  },
  {
    kind: 'none',
    name: 'hestia_get_sys_config',
    title: 'Get System Configuration',
    description:
      'Read global HestiaCP system configuration parameters (ports, backup settings, firewall, mail/DNS/web defaults) via v-list-sys-config. Use when inspecting panel-wide configuration flags; prefer hestia_get_system_overview for runtime host/uptime overview. Returns { ok, targetId, command, data (global config parameters) }.',
    commandName: 'v-list-sys-config',
  },
  {
    kind: 'none',
    name: 'hestia_list_sys_ips',
    title: 'List Server IP Addresses',
    description:
      'List IP addresses configured on the HestiaCP server via v-list-sys-ips. Use when checking panel IP allocations and NAT mappings; prefer hestia_port_exposure_audit (serverops) for live socket and IPv6 listening checks. Returns { ok, targetId, command, data (map keyed by IP address) }.',
    commandName: 'v-list-sys-ips',
  },
  {
    kind: 'none',
    name: 'hestia_list_firewall_rules',
    title: 'List Firewall Rules',
    description:
      'List active HestiaCP firewall rules (action, protocol, port, IP/ipset, comment) via v-list-firewall. Use when reviewing configured HestiaCP firewall rules; prefer hestia_list_firewall_bans for active Fail2Ban bans, hestia_list_firewall_ipsets for named IP sets, or hestia_port_exposure_audit (serverops) to cross-check rules against live listening sockets. Returns { ok, targetId, command, data (map keyed by rule ID) }.',
    commandName: 'v-list-firewall',
  },
  {
    kind: 'none',
    name: 'hestia_list_firewall_bans',
    title: 'List Firewall Bans',
    description:
      'List active Fail2Ban / firewall IP bans tracked by HestiaCP via v-list-firewall-ban. Use when checking blocked IPs in HestiaCP; prefer hestia_list_firewall_rules for static port rules or hestia_fail2ban_jails (forensics) for per-jail Fail2Ban statistics over SSH. Returns { ok, targetId, command, data (map of active bans) }.',
    commandName: 'v-list-firewall-ban',
  },
  {
    kind: 'none',
    name: 'hestia_list_firewall_ipsets',
    title: 'List Firewall IP Sets',
    description:
      'List configured HestiaCP firewall IP sets and blocklist sources via v-list-firewall-ipset. Use when inspecting named IP sets referenced by firewall rules; prefer hestia_list_firewall_rules for the firewall rule table itself. Returns { ok, targetId, command, data (map keyed by ipset name) }.',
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
