import type { McpServer } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { ARG_VALIDATORS } from '../../security/validators.js';
import type { HestiaExecutor } from '../executor.js';
import {
  CURATED_READ_ANNOTATIONS,
  registerCuratedToolGroup,
  type CuratedToolDefinition,
} from './index.js';

const targetIdField = z
  .string()
  .min(1)
  .max(64)
  .optional()
  .describe('Configured target identifier (defaults to "default").');

const MAIL_TOOLS: readonly CuratedToolDefinition[] = [
  {
    kind: 'user',
    name: 'hestia_list_mail_domains',
    title: 'List Mail Domains',
    description:
      'List all mail domains owned by a HestiaCP user with antispam, antivirus, DKIM, and catchall flags via v-list-mail-domains. Use when discovering mail domains for a user; prefer hestia_list_mail_accounts to list mailboxes under one domain or hestia_get_mail_domain_dkim_dns for DKIM DNS records. Returns { ok, targetId, command, data (map keyed by mail domain) }.',
    commandName: 'v-list-mail-domains',
  },
  {
    kind: 'userDomain',
    name: 'hestia_list_mail_accounts',
    title: 'List Mail Accounts',
    description:
      'List all mailboxes in a HestiaCP mail domain with quotas, forward/autoreply flags, and status via v-list-mail-accounts (MD5 password hashes are automatically redacted). Use when browsing all accounts on a mail domain; prefer hestia_get_mail_account for full alias/quota/forward details of one mailbox or hestia_mail_forward_audit (toolkit) for forward policy compliance. Returns { ok, targetId, command, data (map keyed by mailbox name) }.',
    commandName: 'v-list-mail-accounts',
  },
  {
    kind: 'userDomain',
    name: 'hestia_get_mail_domain_ssl',
    title: 'Get Mail Domain SSL Details',
    description:
      'Read SSL/TLS certificate metadata for a specific mail domain via v-list-mail-domain-ssl with private keys (KEY) automatically redacted. Use when inspecting mail-domain TLS metadata stored in HestiaCP; prefer hestia_get_web_domain_ssl for web vhost certificates or hestia_ssl_expiry_audit (diagnostics) for live endpoint expiry checks. Returns { ok, targetId, command, data (redacted SSL certificate record) }.',
    commandName: 'v-list-mail-domain-ssl',
    redactPrivateKeys: true,
  },
  {
    kind: 'userDomain',
    name: 'hestia_get_mail_domain_dkim_dns',
    title: 'Get Mail Domain DKIM DNS Records',
    description:
      'Read DKIM public DNS TXT records configured in HestiaCP for a specific mail domain via v-list-mail-domain-dkim-dns. Use when verifying or copying expected DKIM DNS keys; prefer hestia_mail_deliverability_audit (serverops) for live DNS SPF/DKIM/DMARC/DNSBL checks. Returns { ok, targetId, command, data (DKIM selector and TXT record) }.',
    commandName: 'v-list-mail-domain-dkim-dns',
  },
];

/**
 * Registers curated mail domain and account inspection tools.
 */
export function registerMailCuratedTools(server: McpServer, executor: HestiaExecutor): void {
  registerCuratedToolGroup(server, executor, MAIL_TOOLS);

  server.registerTool(
    'hestia_get_mail_account',
    {
      title: 'Get Mail Account Details',
      description:
        'Read detailed configuration, aliases, forwarders, autoreply state, and quota usage for one specific mailbox via v-list-mail-account (MD5 password hashes are automatically redacted). Use when inspecting a single known mailbox; prefer hestia_list_mail_accounts to enumerate all mailboxes on the domain or hestia_mail_forward_audit (toolkit) for forward policy compliance. Returns { ok, targetId, command, data (single mailbox record) }.',
      inputSchema: z.object({
        user: ARG_VALIDATORS.user.describe('HestiaCP account username.'),
        domain: ARG_VALIDATORS.domain.describe('Mail domain name owned by the user.'),
        account: ARG_VALIDATORS.identifier.describe('Mailbox local-part username.'),
        targetId: targetIdField,
      }),
      annotations: CURATED_READ_ANNOTATIONS,
    },
    async ({ user, domain, account, targetId }) =>
      executor.execute({
        targetId,
        commandName: 'v-list-mail-account',
        rawArgs: [user, domain, account],
        autoJson: true,
      }),
  );
}
