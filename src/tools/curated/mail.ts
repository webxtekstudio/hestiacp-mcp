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
    description: 'List mail domains owned by a HestiaCP user via v-list-mail-domains.',
    commandName: 'v-list-mail-domains',
  },
  {
    kind: 'userDomain',
    name: 'hestia_list_mail_accounts',
    title: 'List Mail Accounts',
    description:
      'List mail accounts for a specific mail domain owned by a HestiaCP user via v-list-mail-accounts. Mailbox password hashes (MD5) are automatically redacted.',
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
  {
    kind: 'userDomain',
    name: 'hestia_get_mail_domain_dkim_dns',
    title: 'Get Mail Domain DKIM DNS Records',
    description:
      'Read DKIM public DNS TXT records for a specific mail domain via v-list-mail-domain-dkim-dns.',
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
        'Read detailed configuration, aliases, and quota metadata for a specific mailbox via v-list-mail-account. Mailbox password hashes (MD5) are automatically redacted.',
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
