import type { McpServer } from '@modelcontextprotocol/server';
import type { HestiaExecutor } from '../executor.js';
import { registerCuratedToolGroup, type CuratedToolDefinition } from './index.js';

const USER_TOOLS: readonly CuratedToolDefinition[] = [
  {
    kind: 'none',
    name: 'hestia_list_users',
    title: 'List Users',
    description:
      'List all HestiaCP user accounts with summary quotas, packages, disk/bandwidth totals, and suspension status via v-list-users. Use when browsing all accounts or discovering usernames; prefer hestia_get_user for full configuration of one known account or hestia_get_user_stats for historical usage series. Returns { ok, targetId, command, data (map keyed by username) }.',
    commandName: 'v-list-users',
  },
  {
    kind: 'user',
    name: 'hestia_get_user',
    title: 'Get User Details',
    description:
      'Read detailed configuration, resource limits, contact email, shell, and suspension status for a single HestiaCP user via v-list-user. Use when inspecting one known account; prefer hestia_list_users to enumerate all accounts or hestia_get_user_stats for historical disk/bandwidth metrics. Returns { ok, targetId, command, data (single user record) }.',
    commandName: 'v-list-user',
  },
  {
    kind: 'none',
    name: 'hestia_list_user_packages',
    title: 'List User Packages',
    description:
      'List configured HestiaCP hosting packages and resource limits via v-list-user-packages. Use when comparing package quotas or choosing a package name; prefer hestia_get_user to inspect the package assigned to a specific user. Returns { ok, targetId, command, data (map keyed by package name) }.',
    commandName: 'v-list-user-packages',
  },
  {
    kind: 'user',
    name: 'hestia_get_user_stats',
    title: 'Get User Resource Statistics',
    description:
      'Read historical disk, bandwidth, web, mail, database, and backup usage snapshots for a single HestiaCP user via v-list-user-stats. Use when analyzing resource growth over time; prefer hestia_get_user for current account limits and configuration. Returns { ok, targetId, command, data (date-keyed usage records) }.',
    commandName: 'v-list-user-stats',
  },
  {
    kind: 'user',
    name: 'hestia_list_user_ssh_keys',
    title: 'List User SSH Keys',
    description:
      'List authorized SSH public keys configured for a HestiaCP user via v-list-user-ssh-key. Use when auditing panel-managed SSH keys for one user; prefer hestia_host_access_inventory (host toolset) for host-wide SSH key SHA-256 fingerprints across system accounts. Returns { ok, targetId, command, data (map keyed by key ID) }.',
    commandName: 'v-list-user-ssh-key',
  },
  {
    kind: 'user',
    name: 'hestia_list_user_log',
    title: 'Get User Activity Log',
    description:
      'Read the HestiaCP panel action/audit log entries for a user account via v-list-user-log. Use when auditing HestiaCP control-plane actions for one user; prefer hestia_tail_log or hestia_search_logs (diagnostics/forensics) for system daemon logs over SSH. Returns { ok, targetId, command, data (chronological log entries) }.',
    commandName: 'v-list-user-log',
  },
];

/**
 * Registers curated user account inspection tools.
 */
export function registerUserCuratedTools(server: McpServer, executor: HestiaExecutor): void {
  registerCuratedToolGroup(server, executor, USER_TOOLS);
}
