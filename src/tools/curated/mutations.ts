import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import type {
  EffectiveSurfaceCapabilities,
  TargetRegistry,
} from '../../config/target-registry.js';
import {
  backupArchiveSchema,
  dumpCompressionSchema,
  dumpFileSchema,
  mailAccountSchema,
  mailAliasSchema,
  proxyExtensionsSchema,
  redirectTargetSchema,
  restoreUdirSchema,
  templateOrPackageSchema,
} from '../../security/validators.js';
import type { HestiaExecutor } from '../executor.js';
import { buildExecutorMcpContext } from '../mcp-context.js';
import { invalidArgsResult } from '../shared.js';

const WRITE_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: false,
  idempotentHint: false,
  openWorldHint: false,
};

const DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: true,
  idempotentHint: false,
  openWorldHint: false,
};

const targetIdField = z
  .string()
  .min(1)
  .max(64)
  .optional()
  .describe('Configured target identifier (defaults to "default").');

const dryRunField = z
  .boolean()
  .optional()
  .describe('When true, validates policy and arguments and returns a redacted command preview without executing.');

const confirmField = z
  .boolean()
  .optional()
  .describe('Explicit confirmation flag for non-interactive 2-step approval when elicitation is unavailable.');

const confirmationTokenField = z
  .string()
  .min(1)
  .max(256)
  .optional()
  .describe('Single-use HMAC confirmation token issued by the preview/confirmation step.');

const userField = z.string().min(1).max(64).describe('HestiaCP account username.');
const domainField = z.string().min(1).max(255).describe('Domain name.');
const restartField = z.enum(['yes', 'no']).optional().describe('Restart affected services ("yes" or "no").');
const packageOrTemplateField = templateOrPackageSchema.refine((val) => val.length <= 64, {
  message: 'Template or package name exceeds maximum length of 64.',
});

export function packPositionalArgs(values: readonly (string | undefined)[]): string[] {
  const packed = [...values];
  while (packed.length > 0 && packed[packed.length - 1] === undefined) {
    packed.pop();
  }
  return packed.map((item) => (item === undefined ? '' : item));
}

export const WRITE_CURATED_TOOL_COUNT = 30;
export const DESTRUCTIVE_CURATED_TOOL_COUNT = 7;
export const SYSTEM_CURATED_TOOL_COUNT = 7;

export function countCuratedMutationTools(caps: EffectiveSurfaceCapabilities): number {
  return (
    (caps.allowWrite ? WRITE_CURATED_TOOL_COUNT : 0) +
    (caps.allowDestructive ? DESTRUCTIVE_CURATED_TOOL_COUNT : 0) +
    (caps.allowSystem ? SYSTEM_CURATED_TOOL_COUNT : 0)
  );
}

/**
 * Registers curated write, destructive, and system tools only when explicitly enabled
 * by target policy (fail-closed by default).
 */
export function registerCuratedMutationTools(
  server: McpServer,
  registry: TargetRegistry,
  executor: HestiaExecutor,
): void {
  const caps = registry.getEffectiveSurfaceCapabilities();

  if (caps.allowWrite) {
    server.registerTool(
      'hestia_add_web_domain',
      {
        title: 'Add Web Domain',
        description: 'Create a new HestiaCP web domain for a user (v-add-web-domain). Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          ip: z.string().max(64).optional().describe('Optional IPv4/IPv6 address.'),
          restart: restartField,
          aliases: z.string().max(512).optional().describe('Optional comma-separated domain aliases or "none".'),
          proxyExtensions: proxyExtensionsSchema.optional().describe('Optional comma-separated Nginx proxy extensions.'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, ip, restart, aliases, proxyExtensions, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-add-web-domain',
          rawArgs: packPositionalArgs([user, domain, ip, restart, aliases, proxyExtensions]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_add_letsencrypt_domain',
      {
        title: 'Enable Let\'s Encrypt SSL',
        description: 'Issue and enable a Let\'s Encrypt SSL certificate for a web or mail domain (v-add-letsencrypt-domain).',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          aliases: z.string().max(512).optional().describe('Optional comma-separated SSL aliases.'),
          mail: z.enum(['yes', 'no']).optional().describe('Set "yes" to issue SSL for the mail domain instead of web.'),
          keyAlgo: z.string().max(32).optional().describe('Optional key algorithm (e.g., ec-256 or rsa-4096).'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, aliases, mail, keyAlgo, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-add-letsencrypt-domain',
          rawArgs: packPositionalArgs([user, domain, aliases, mail, keyAlgo]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_rebuild_web_domain',
      {
        title: 'Rebuild Web Domain Config',
        description: 'Regenerate Nginx, Apache, and PHP-FPM configs for a web domain (v-rebuild-web-domain).',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          restart: restartField,
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, restart, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-rebuild-web-domain',
          rawArgs: packPositionalArgs([user, domain, restart]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_suspend_web_domain',
      {
        title: 'Suspend Web Domain',
        description: 'Suspend a web domain (v-suspend-web-domain).',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          restart: restartField,
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, restart, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-suspend-web-domain',
          rawArgs: packPositionalArgs([user, domain, restart]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_unsuspend_web_domain',
      {
        title: 'Unsuspend Web Domain',
        description: 'Unsuspend a previously suspended web domain (v-unsuspend-web-domain).',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          restart: restartField,
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, restart, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-unsuspend-web-domain',
          rawArgs: packPositionalArgs([user, domain, restart]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_add_dns_record',
      {
        title: 'Add DNS Record',
        description: 'Add a DNS record to a hosted DNS zone (v-add-dns-record).',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          record: z.string().min(1).max(255).describe('DNS record hostname (e.g., "@", "www", "mail").'),
          type: z.string().min(1).max(16).describe('DNS record type (e.g., A, AAAA, CNAME, MX, TXT, SRV).'),
          value: z.string().min(1).max(1024).describe('DNS record target value.'),
          priority: z.string().max(16).optional().describe('Optional MX/SRV priority.'),
          id: z.string().max(32).optional().describe('Optional explicit record ID.'),
          restart: restartField,
          ttl: z.string().max(16).optional().describe('Optional record TTL in seconds.'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, record, type, value, priority, id, restart, ttl, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-add-dns-record',
          rawArgs: packPositionalArgs([user, domain, record, type, value, priority, id, restart, ttl]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_add_mail_account',
      {
        title: 'Add Mail Account',
        description: 'Create a mailbox under a HestiaCP mail domain (v-add-mail-account). Passwords are automatically redacted.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          account: mailAccountSchema.describe('Mailbox local-part username.'),
          password: z.string().min(1).max(256).describe('Mailbox password (never echoed in output or previews).'),
          quota: z.string().max(32).optional().describe('Optional mailbox quota in MB or "unlimited".'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, account, password, quota, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-add-mail-account',
          rawArgs: packPositionalArgs([user, domain, account, password, quota]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_add_database',
      {
        title: 'Add Database',
        description: 'Create a MariaDB/MySQL or PostgreSQL database and user (v-add-database). Passwords are automatically redacted.',
        inputSchema: z.object({
          user: userField,
          database: z.string().min(1).max(64).describe('Database name.'),
          dbUser: z.string().min(1).max(64).describe('Database username.'),
          dbPass: z.string().min(1).max(256).describe('Database password (never echoed in output or previews).'),
          type: z.string().max(32).optional().describe('Optional database engine ("mysql" or "pgsql").'),
          host: z.string().max(255).optional().describe('Optional database host (default localhost).'),
          charset: z.string().max(32).optional().describe('Optional charset (e.g., utf8mb4).'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, database, dbUser, dbPass, type, host, charset, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-add-database',
          rawArgs: packPositionalArgs([user, database, dbUser, dbPass, type, host, charset]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_backup_user',
      {
        title: 'Backup User Account',
        description: 'Run a full backup archive for a single HestiaCP user (v-backup-user). Uses long-running timeout.',
        inputSchema: z.object({
          user: userField,
          notify: z.enum(['yes', 'no']).optional().describe('Send email notification on completion ("yes" or "no", default "no").'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, notify, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-backup-user',
          rawArgs: [user, notify ?? 'no'],
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_change_web_domain_php',
      {
        title: 'Change Web Domain PHP Version',
        description: 'Switch the PHP-FPM backend template for a web domain (v-change-web-domain-backend-tpl). Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          template: packageOrTemplateField.describe('PHP backend template name (e.g., PHP-8_3, PHP-8_4, default).'),
          restart: restartField,
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, template, restart, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-change-web-domain-backend-tpl',
          rawArgs: packPositionalArgs([user, domain, template, restart]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_change_web_domain_tpl',
      {
        title: 'Change Web Domain Template',
        description: 'Switch the web server template for a web domain (v-change-web-domain-tpl). Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          template: packageOrTemplateField.describe('Web template name (e.g., default, wordpress, caching).'),
          restart: restartField,
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, template, restart, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-change-web-domain-tpl',
          rawArgs: packPositionalArgs([user, domain, template, restart]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_change_mail_account_quota',
      {
        title: 'Change Mail Account Quota',
        description: 'Update the storage quota for an existing mailbox (v-change-mail-account-quota). Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          account: mailAccountSchema.describe('Mailbox local-part username.'),
          quota: z.string().min(1).max(32).describe('Mailbox quota in MB or "unlimited".'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, account, quota, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-change-mail-account-quota',
          rawArgs: [user, domain, account, quota],
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_backup_user_restic',
      {
        title: 'Backup User Account with Restic',
        description:
          'Run an incremental Restic backup for a single HestiaCP user (v-backup-user-restic). Uses long-running timeout.',
        inputSchema: z.object({
          user: userField,
          notify: z
            .enum(['yes', 'no'])
            .optional()
            .describe('Send email notification on completion ("yes" or "no", default "no").'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, notify, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-backup-user-restic',
          rawArgs: [user, notify ?? 'no'],
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_rebuild_user',
      {
        title: 'Rebuild User Configs',
        description:
          'Regenerate web, DNS, mail, database, and cron configs for a HestiaCP user (v-rebuild-user). Uses long-running timeout.',
        inputSchema: z.object({
          user: userField,
          restart: restartField,
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, restart, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-rebuild-user',
          rawArgs: packPositionalArgs([user, restart]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_change_dns_record',
      {
        title: 'Update DNS Record',
        description: 'Update an existing DNS record by ID in a hosted DNS zone (v-change-dns-record).',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          id: z.string().min(1).max(32).describe('Existing DNS record ID.'),
          record: z.string().min(1).max(255).describe('DNS record hostname (e.g., "@", "www", "mail").'),
          type: z.string().min(1).max(16).describe('DNS record type (e.g., A, AAAA, CNAME, MX, TXT, SRV).'),
          value: z.string().min(1).max(1024).describe('Updated DNS record target value.'),
          priority: z.string().max(16).optional().describe('Optional MX/SRV priority.'),
          restart: restartField,
          ttl: z.string().max(16).optional().describe('Optional record TTL in seconds.'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, id, record, type, value, priority, restart, ttl, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-change-dns-record',
          rawArgs: packPositionalArgs([user, domain, id, record, type, value, priority, restart, ttl]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_add_mail_domain',
      {
        title: 'Add Mail Domain',
        description: 'Create a mail domain for a HestiaCP user with optional antispam, antivirus, and DKIM settings (v-add-mail-domain).',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          antispam: z.enum(['yes', 'no']).optional().describe('Enable SpamAssassin filtering ("yes" or "no").'),
          antivirus: z.enum(['yes', 'no']).optional().describe('Enable ClamAV scanning ("yes" or "no").'),
          dkim: z.enum(['yes', 'no']).optional().describe('Enable DKIM signing ("yes" or "no").'),
          dkimSize: z.string().max(16).optional().describe('Optional DKIM key size (e.g., "1024" or "2048").'),
          restart: restartField,
          rejectSpam: z.enum(['yes', 'no']).optional().describe('Reject high-score spam at SMTP time ("yes" or "no").'),
          dkimSelector: z.string().max(64).optional().describe('Optional DKIM DNS selector name.'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, antispam, antivirus, dkim, dkimSize, restart, rejectSpam, dkimSelector, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-add-mail-domain',
          rawArgs: packPositionalArgs([
            user,
            domain,
            antispam,
            antivirus,
            dkim,
            dkimSize,
            restart,
            rejectSpam,
            dkimSelector,
          ]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_add_web_domain_alias',
      {
        title: 'Add Web Domain Alias',
        description: 'Attach one or more domain aliases to an existing HestiaCP web domain (v-add-web-domain-alias).',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          aliases: z.string().min(1).max(512).describe('Comma-separated domain aliases to add (e.g., "www.example.com,cdn.example.com").'),
          restart: restartField,
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, aliases, restart, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-add-web-domain-alias',
          rawArgs: packPositionalArgs([user, domain, aliases, restart]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_add_user',
      {
        title: 'Add HestiaCP User',
        description:
          'Create a new HestiaCP user account (v-add-user). Passwords are automatically redacted. Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          password: z.string().min(1).max(256).describe('Account password (never echoed in output or previews).'),
          email: z.string().min(3).max(254).describe('Contact email address.'),
          pkg: packageOrTemplateField.optional().describe('Optional hosting package name (e.g., default).'),
          firstName: z.string().max(64).optional().describe('Optional first name.'),
          lastName: z.string().max(64).optional().describe('Optional last name.'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, password, email, pkg, firstName, lastName, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-add-user',
          rawArgs: packPositionalArgs([user, password, email, pkg, firstName, lastName]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_set_user_suspension',
      {
        title: 'Suspend or Unsuspend User',
        description:
          'Suspend or unsuspend a HestiaCP user account (v-suspend-user / v-unsuspend-user). Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          action: z.enum(['suspend', 'unsuspend']).describe('Suspension state transition.'),
          restart: restartField,
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, action, restart, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: action === 'suspend' ? 'v-suspend-user' : 'v-unsuspend-user',
          rawArgs: packPositionalArgs([user, restart]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_change_user_package',
      {
        title: 'Change User Hosting Package',
        description:
          'Assign a different HestiaCP hosting package to an existing user (v-change-user-package). Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          pkg: packageOrTemplateField.describe('Target hosting package name.'),
          force: z.enum(['yes', 'no']).optional().describe('Force package assignment even if usage exceeds limits.'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, pkg, force, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-change-user-package',
          rawArgs: packPositionalArgs([user, pkg, force]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_change_web_domain_proxy_tpl',
      {
        title: 'Change Web Domain Proxy Template',
        description:
          'Switch the Nginx proxy template and optional cached extensions for a web domain (v-change-web-domain-proxy-tpl). Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          template: packageOrTemplateField.describe('Proxy template name (e.g., default, hosting, caching).'),
          extensions: proxyExtensionsSchema.optional().describe('Optional comma-separated proxy static extensions.'),
          restart: restartField,
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, template, extensions, restart, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-change-web-domain-proxy-tpl',
          rawArgs: packPositionalArgs([user, domain, template, extensions, restart]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_enable_web_domain_ssl_policy',
      {
        title: 'Enable Web Domain SSL Policy',
        description:
          'Enable HTTPS redirect forcing (v-add-web-domain-ssl-force) or HSTS (v-add-web-domain-ssl-hsts) on a web domain. Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          policy: z.enum(['force_https', 'hsts']).describe('SSL enforcement policy to enable.'),
          restart: restartField,
          quiet: z.enum(['yes', 'no']).optional().describe('Suppress verbose output ("yes" or "no").'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, policy, restart, quiet, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: policy === 'force_https' ? 'v-add-web-domain-ssl-force' : 'v-add-web-domain-ssl-hsts',
          rawArgs: packPositionalArgs([user, domain, restart, quiet]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_purge_nginx_cache',
      {
        title: 'Purge Nginx / FastCGI Cache',
        description:
          'Purge Nginx proxy or FastCGI cache for a web domain (v-purge-nginx-cache). Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-purge-nginx-cache',
          rawArgs: [user, domain],
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_add_web_domain_redirect',
      {
        title: 'Add Web Domain Redirect',
        description:
          'Configure a canonical HTTP redirect for a web domain (v-add-web-domain-redirect). Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          redirect: redirectTargetSchema.describe('Target redirect host or URL (e.g., www.example.com).'),
          httpCode: z.enum(['301', '302', '303', '307', '308']).describe('HTTP redirect status code.'),
          restart: restartField,
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, redirect, httpCode, restart, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-add-web-domain-redirect',
          rawArgs: packPositionalArgs([user, domain, redirect, httpCode, restart]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_add_mail_account_alias',
      {
        title: 'Add Mail Account Alias',
        description:
          'Add an email alias to an existing mailbox (v-add-mail-account-alias). Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          account: mailAccountSchema.describe('Mailbox local-part username.'),
          alias: mailAliasSchema.describe('Alias local-part or email address.'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, account, alias, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-add-mail-account-alias',
          rawArgs: [user, domain, account, alias],
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_change_mail_account_password',
      {
        title: 'Change Mail Account Password',
        description:
          'Update the password for an existing mailbox (v-change-mail-account-password). Passwords are automatically redacted. Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          account: mailAccountSchema.describe('Mailbox local-part username.'),
          password: z.string().min(1).max(256).describe('New mailbox password (never echoed in output or previews).'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, account, password, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-change-mail-account-password',
          rawArgs: [user, domain, account, password],
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_set_mail_account_suspension',
      {
        title: 'Suspend or Unsuspend Mail Account',
        description:
          'Suspend or unsuspend an individual mailbox (v-suspend-mail-account / v-unsuspend-mail-account). Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          account: mailAccountSchema.describe('Mailbox local-part username.'),
          action: z.enum(['suspend', 'unsuspend']).describe('Suspension state transition.'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, account, action, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: action === 'suspend' ? 'v-suspend-mail-account' : 'v-unsuspend-mail-account',
          rawArgs: [user, domain, account],
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_add_dns_domain',
      {
        title: 'Add DNS Zone',
        description:
          'Create a new hosted DNS zone with primary IP and optional nameservers (v-add-dns-domain). Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          ip: z.string().min(1).max(64).describe('Primary IPv4/IPv6 address for the DNS zone.'),
          nameservers: z
            .array(z.string().min(1).max(255))
            .max(8)
            .optional()
            .describe('Optional list of up to 8 authoritative nameserver hostnames (NS1..NS8).'),
          restart: restartField,
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, ip, nameservers, restart, dryRun, targetId }) => {
        const nsPadded = Array.from({ length: 8 }, (_, idx) => nameservers?.[idx]);
        return executor.execute({
          targetId,
          commandName: 'v-add-dns-domain',
          rawArgs: packPositionalArgs([user, domain, ip, ...nsPadded, restart]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        });
      },
    );

    server.registerTool(
      'hestia_change_database_password',
      {
        title: 'Change Database Password',
        description:
          'Rotate the password for an existing MariaDB/MySQL or PostgreSQL database user (v-change-database-password). Passwords are automatically redacted. Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          database: z.string().min(1).max(64).describe('Database name.'),
          dbPass: z.string().min(1).max(256).describe('New database password (never echoed in output or previews).'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, database, dbPass, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-change-database-password',
          rawArgs: [user, database, dbPass],
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_dump_database',
      {
        title: 'Dump Database',
        description:
          'Dump a HestiaCP database to a file via v-dump-database. Uses long-running timeout. Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          database: z.string().min(1).max(64).describe('Database name to dump.'),
          file: dumpFileSchema.optional().describe('Optional target dump filename (safe basename without path separators).'),
          compression: dumpCompressionSchema.optional().describe('Optional compression format or level (gzip, zstd, bzip2, xz, or 1-9).'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, database, file, compression, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-dump-database',
          rawArgs: packPositionalArgs([user, database, file, compression]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );
  }

  if (caps.allowDestructive) {
    server.registerTool(
      'hestia_delete_web_domain',
      {
        title: 'Delete Web Domain',
        description:
          'Permanently delete a web domain and its web/SSL configuration (v-delete-web-domain). Requires HESTIACP_ALLOW_DESTRUCTIVE=true and human confirmation.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          restart: restartField,
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ user, domain, restart, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-delete-web-domain',
          rawArgs: packPositionalArgs([user, domain, restart]),
          expectedRisk: 'destructive',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_delete_dns_record',
      {
        title: 'Delete DNS Record',
        description:
          'Delete a DNS record by ID from a DNS domain (v-delete-dns-record). Requires HESTIACP_ALLOW_DESTRUCTIVE=true and human confirmation.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          id: z.string().min(1).max(32).describe('Numeric DNS record ID.'),
          restart: restartField,
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ user, domain, id, restart, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-delete-dns-record',
          rawArgs: packPositionalArgs([user, domain, id, restart]),
          expectedRisk: 'destructive',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_delete_database',
      {
        title: 'Delete Database',
        description:
          'Permanently drop a database and its associated user (v-delete-database). Requires HESTIACP_ALLOW_DESTRUCTIVE=true and human confirmation.',
        inputSchema: z.object({
          user: userField,
          database: z.string().min(1).max(64).describe('Database name to delete.'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ user, database, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-delete-database',
          rawArgs: [user, database],
          expectedRisk: 'destructive',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_disable_web_domain_ssl_policy',
      {
        title: 'Disable Web Domain SSL Policy',
        description:
          'Disable HTTPS redirect forcing (v-delete-web-domain-ssl-force) or HSTS (v-delete-web-domain-ssl-hsts) on a web domain. Requires HESTIACP_ALLOW_DESTRUCTIVE=true and human confirmation.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          policy: z.enum(['force_https', 'hsts']).describe('SSL enforcement policy to disable.'),
          restart: restartField,
          quiet: z.enum(['yes', 'no']).optional().describe('Suppress verbose output ("yes" or "no").'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ user, domain, policy, restart, quiet, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: policy === 'force_https' ? 'v-delete-web-domain-ssl-force' : 'v-delete-web-domain-ssl-hsts',
          rawArgs: packPositionalArgs([user, domain, restart, quiet]),
          expectedRisk: 'destructive',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_delete_web_domain_redirect',
      {
        title: 'Delete Web Domain Redirect',
        description:
          'Remove the configured HTTP redirect from a web domain (v-delete-web-domain-redirect). Requires HESTIACP_ALLOW_DESTRUCTIVE=true and human confirmation.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          restart: restartField,
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ user, domain, restart, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-delete-web-domain-redirect',
          rawArgs: packPositionalArgs([user, domain, restart]),
          expectedRisk: 'destructive',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_delete_mail_account_alias',
      {
        title: 'Delete Mail Account Alias',
        description:
          'Remove an email alias from a mailbox (v-delete-mail-account-alias). Requires HESTIACP_ALLOW_DESTRUCTIVE=true and human confirmation.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          account: mailAccountSchema.describe('Mailbox local-part username.'),
          alias: mailAliasSchema.describe('Alias local-part or email address to remove.'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ user, domain, account, alias, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-delete-mail-account-alias',
          rawArgs: [user, domain, account, alias],
          expectedRisk: 'destructive',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_delete_mail_account',
      {
        title: 'Delete Mail Account',
        description:
          'Permanently delete a mailbox and its stored messages (v-delete-mail-account). Requires HESTIACP_ALLOW_DESTRUCTIVE=true and human confirmation.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          account: mailAccountSchema.describe('Mailbox local-part username to delete.'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ user, domain, account, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-delete-mail-account',
          rawArgs: [user, domain, account],
          expectedRisk: 'destructive',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );
  }

  if (caps.allowSystem) {
    server.registerTool(
      'hestia_restart_service',
      {
        title: 'Restart System Service',
        description:
          'Restart a HestiaCP-managed system daemon (v-restart-service). Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          service: z.string().min(1).max(64).describe('Service name (e.g., nginx, apache2, php8.4-fpm, exim4, dovecot, mariadb).'),
          restart: restartField,
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ service, restart, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-restart-service',
          rawArgs: packPositionalArgs([service, restart]),
          expectedRisk: 'system',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_delete_firewall_ban',
      {
        title: 'Remove Firewall Ban',
        description:
          'Unban an IP or CIDR from a HestiaCP Fail2Ban/firewall chain (v-delete-firewall-ban). Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          ip: z.string().min(1).max(64).describe('Banned IPv4/IPv6 address or CIDR.'),
          chain: z.string().min(1).max(64).describe('Firewall ban chain name (e.g., SSH, MAIL, WEB, HESTIA).'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ ip, chain, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-delete-firewall-ban',
          rawArgs: [ip, chain],
          expectedRisk: 'system',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_add_firewall_ban',
      {
        title: 'Add Firewall Ban',
        description:
          'Ban an IPv4/IPv6 address or CIDR in a HestiaCP Fail2Ban/firewall chain (v-add-firewall-ban). Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          ip: z.string().min(1).max(64).describe('IPv4/IPv6 address or CIDR to ban.'),
          chain: z.string().min(1).max(64).describe('Firewall ban chain name (e.g., SSH, MAIL, WEB, HESTIA).'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ ip, chain, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-add-firewall-ban',
          rawArgs: [ip, chain],
          expectedRisk: 'system',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_update_letsencrypt_ssl',
      {
        title: 'Renew Let\'s Encrypt SSL Certificates',
        description:
          'Run Let\'s Encrypt certificate renewal across managed domains (v-update-letsencrypt-ssl). Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-update-letsencrypt-ssl',
          rawArgs: [],
          expectedRisk: 'system',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_add_cron_job',
      {
        title: 'Add Cron Job',
        description:
          'Schedule a user cron job in HestiaCP (v-add-cron-job). Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          user: userField,
          min: z.string().min(1).max(32).describe('Cron minute field (e.g., "*/5", "0", "*").'),
          hour: z.string().min(1).max(32).describe('Cron hour field (e.g., "2", "*").'),
          day: z.string().min(1).max(32).describe('Cron day-of-month field (e.g., "*").'),
          month: z.string().min(1).max(32).describe('Cron month field (e.g., "*").'),
          wday: z.string().min(1).max(32).describe('Cron day-of-week field (e.g., "*").'),
          command: z.string().min(1).max(1024).describe('Command string executed by cron.'),
          job: z.string().min(1).max(64).optional().describe('Optional explicit cron job ID.'),
          restart: restartField,
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({
        user,
        min,
        hour,
        day,
        month,
        wday,
        command,
        job,
        restart,
        dryRun,
        confirm,
        confirmationToken,
        targetId,
      }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-add-cron-job',
          rawArgs: packPositionalArgs([user, min, hour, day, month, wday, command, job, restart]),
          expectedRisk: 'system',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_update_firewall',
      {
        title: 'Reload System Firewall Rules',
        description:
          'Reapply and synchronize HestiaCP system firewall rules and ipsets (v-update-firewall). Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-update-firewall',
          rawArgs: [],
          expectedRisk: 'system',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_restore_user',
      {
        title: 'Restore User Backup',
        description:
          'Schedule (v-schedule-user-restore) or immediately execute (v-restore-user) a HestiaCP user backup restoration. Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          user: userField,
          backup: backupArchiveSchema.describe('Backup archive filename inside /backup.'),
          mode: z
            .enum(['scheduled', 'immediate'])
            .optional()
            .describe('Restore execution mode ("scheduled" via v-schedule-user-restore [default] or "immediate" via v-restore-user).'),
          web: z.enum(['yes', 'no']).optional().describe('Restore web domains ("yes" or "no").'),
          dns: z.enum(['yes', 'no']).optional().describe('Restore DNS zones ("yes" or "no").'),
          mail: z.enum(['yes', 'no']).optional().describe('Restore mail domains/accounts ("yes" or "no").'),
          db: z.string().max(64).optional().describe('Restore databases ("yes", "no", or specific database name).'),
          cron: z.enum(['yes', 'no']).optional().describe('Restore cron jobs ("yes" or "no").'),
          udir: restoreUdirSchema.optional().describe('Restore user directories ("yes", "no", or safe relative directory names).'),
          notify: z
            .enum(['yes', 'no'])
            .optional()
            .describe('Send notification email on completion (only supported when mode="immediate").'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async (
        { user, backup, mode, web, dns, mail, db, cron, udir, notify, dryRun, confirm, confirmationToken, targetId },
        ctx,
      ) => {
        const effectiveMode = mode ?? 'scheduled';
        if (notify !== undefined && effectiveMode !== 'immediate') {
          return invalidArgsResult(
            'notify is only supported when mode is "immediate" (v-restore-user).',
          );
        }
        const commandName =
          effectiveMode === 'immediate' ? 'v-restore-user' : 'v-schedule-user-restore';
        const rawArgs =
          effectiveMode === 'immediate'
            ? packPositionalArgs([user, backup, web, dns, mail, db, cron, udir, notify])
            : packPositionalArgs([user, backup, web, dns, mail, db, cron, udir]);
        return executor.execute({
          targetId,
          commandName,
          rawArgs,
          expectedRisk: 'system',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        });
      },
    );
  }
}
