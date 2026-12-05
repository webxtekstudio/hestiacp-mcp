import type {
  CallToolResult,
  InputRequiredResult,
  McpServer,
  ToolAnnotations,
} from '@modelcontextprotocol/server';
import { z } from 'zod';
import type {
  EffectiveSurfaceCapabilities,
  TargetRegistry,
} from '../../config/target-registry.js';
import {
  ARG_VALIDATORS,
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
import type { ExecutorMcpContext, HestiaExecutor } from '../executor.js';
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

const phpLifecycleVersionField = z
  .enum(['7.4', '8.0', '8.1', '8.2', '8.3', '8.4', '8.5', '8.6'])
  .describe('PHP-FPM version ("7.4" or "8.0"-"8.6").');

export function packPositionalArgs(values: readonly (string | undefined)[]): string[] {
  const packed = [...values];
  while (packed.length > 0 && packed[packed.length - 1] === undefined) {
    packed.pop();
  }
  return packed.map((item) => (item === undefined ? '' : item));
}

export const WRITE_CURATED_TOOL_COUNT = 49;
export const DESTRUCTIVE_CURATED_TOOL_COUNT = 22;
export const SYSTEM_CURATED_TOOL_COUNT = 20;

const BLAST_RADIUS_SAMPLE_LIMIT = 20;

function extractRecordDataFromResult(
  result: CallToolResult | InputRequiredResult,
): Record<string, unknown> | undefined {
  if (!('structuredContent' in result) || result.isError) {
    return undefined;
  }
  const sc = result.structuredContent;
  if (!sc || typeof sc !== 'object' || Array.isArray(sc)) {
    return undefined;
  }
  const data = (sc as Record<string, unknown>)['data'];
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    return undefined;
  }
  return data as Record<string, unknown>;
}

function summarizeRecordKeys(record: Record<string, unknown>): {
  readonly count: number;
  readonly sample: readonly string[];
} {
  const keys = Object.keys(record);
  return {
    count: keys.length,
    sample: keys.slice(0, BLAST_RADIUS_SAMPLE_LIMIT),
  };
}

async function safePreflightReadRecord(
  executor: HestiaExecutor,
  commandName: string,
  rawArgs: readonly string[],
  targetId: string | undefined,
  mcpContext: ExecutorMcpContext,
): Promise<Record<string, unknown> | undefined> {
  try {
    const res = await executor.execute({
      targetId,
      commandName,
      rawArgs,
      autoJson: true,
      mcpContext,
    });
    return extractRecordDataFromResult(res);
  } catch {
    return undefined;
  }
}

async function buildDeleteUserBlastRadius(
  executor: HestiaExecutor,
  user: string,
  backupsFlag: 'yes' | 'no' | undefined,
  targetId: string | undefined,
  mcpContext: ExecutorMcpContext,
): Promise<{
  readonly textSummary: string;
  readonly structured: Record<string, unknown>;
}> {
  const [webRes, dbRes, mailRes, dnsRes, backupRes] = await Promise.all([
    safePreflightReadRecord(executor, 'v-list-web-domains', [user], targetId, mcpContext),
    safePreflightReadRecord(executor, 'v-list-databases', [user], targetId, mcpContext),
    safePreflightReadRecord(executor, 'v-list-mail-domains', [user], targetId, mcpContext),
    safePreflightReadRecord(executor, 'v-list-dns-domains', [user], targetId, mcpContext),
    safePreflightReadRecord(executor, 'v-list-user-backups', [user], targetId, mcpContext),
  ]);

  const webSummary = webRes ? summarizeRecordKeys(webRes) : undefined;
  const dbSummary = dbRes ? summarizeRecordKeys(dbRes) : undefined;
  const mailSummary = mailRes ? summarizeRecordKeys(mailRes) : undefined;
  const dnsSummary = dnsRes ? summarizeRecordKeys(dnsRes) : undefined;
  const backupSummary = backupRes ? summarizeRecordKeys(backupRes) : undefined;

  const anyAvailable = Boolean(webSummary || dbSummary || mailSummary || dnsSummary || backupSummary);
  const backupReminder =
    backupsFlag === 'yes'
      ? `backups="yes" will also delete ${backupSummary ? `${backupSummary.count} existing backup archive(s)` : 'all user backup archives'}. Ensure an off-host copy exists before confirming.`
      : `Ensure a recent verified backup exists before confirming (${backupSummary ? `${backupSummary.count} backup archive(s) currently listed` : 'backup count unavailable'}).`;

  const lines = [
    `Pre-flight blast-radius summary for user "${user}":`,
    ...(anyAvailable
      ? [
          `- Web domains: ${webSummary ? `${webSummary.count} (${webSummary.sample.join(', ') || 'none'})` : 'unavailable'}`,
          `- Databases: ${dbSummary ? `${dbSummary.count} (${dbSummary.sample.join(', ') || 'none'})` : 'unavailable'}`,
          `- Mail domains: ${mailSummary ? `${mailSummary.count} (${mailSummary.sample.join(', ') || 'none'})` : 'unavailable'}`,
          `- DNS zones: ${dnsSummary ? `${dnsSummary.count} (${dnsSummary.sample.join(', ') || 'none'})` : 'unavailable'}`,
          `- User backups: ${backupSummary ? `${backupSummary.count}` : 'unavailable'}`,
        ]
      : ['- Resource enumeration unavailable (best-effort pre-flight reads did not return data).']),
    `Backup reminder: ${backupReminder}`,
  ];

  return {
    textSummary: lines.join('\n'),
    structured: {
      available: anyAvailable,
      ...(webSummary ? { webDomains: webSummary } : {}),
      ...(dbSummary ? { databases: dbSummary } : {}),
      ...(mailSummary ? { mailDomains: mailSummary } : {}),
      ...(dnsSummary ? { dnsDomains: dnsSummary } : {}),
      ...(backupSummary ? { backups: backupSummary } : {}),
      backupReminder,
    },
  };
}

async function buildDeleteWebDomainBlastRadius(
  executor: HestiaExecutor,
  user: string,
  domain: string,
  targetId: string | undefined,
  mcpContext: ExecutorMcpContext,
): Promise<{
  readonly textSummary: string;
  readonly structured: Record<string, unknown>;
}> {
  const [domainRes, backupRes] = await Promise.all([
    safePreflightReadRecord(executor, 'v-list-web-domain', [user, domain], targetId, mcpContext),
    safePreflightReadRecord(executor, 'v-list-user-backups', [user], targetId, mcpContext),
  ]);

  const rawRecord = domainRes && domain in domainRes ? domainRes[domain] : domainRes;
  const domainMeta =
    rawRecord && typeof rawRecord === 'object' && !Array.isArray(rawRecord)
      ? (rawRecord as Record<string, unknown>)
      : undefined;
  const aliasRaw = typeof domainMeta?.['ALIAS'] === 'string' ? domainMeta['ALIAS'].trim() : '';
  const aliases = aliasRaw.length > 0 ? aliasRaw.split(',').map((a) => a.trim()).filter(Boolean) : [];
  const sslEnabled =
    typeof domainMeta?.['SSL'] === 'string' ? domainMeta['SSL'].trim() === 'yes' : undefined;
  const diskMb =
    typeof domainMeta?.['U_DISK'] === 'string' ? domainMeta['U_DISK'].trim() : undefined;
  const backupSummary = backupRes ? summarizeRecordKeys(backupRes) : undefined;
  const anyAvailable = Boolean(domainMeta || backupSummary);
  const backupReminder = `Deleting web domain "${domain}" permanently removes its web root, Nginx/Apache config, and SSL certs. ${backupSummary ? `${backupSummary.count} user backup archive(s) found.` : 'Verify a current backup exists before confirming.'}`;

  const lines = [
    `Pre-flight blast-radius summary for web domain "${domain}" (user "${user}"):`,
    ...(domainMeta
      ? [
          `- Aliases: ${aliases.length > 0 ? aliases.join(', ') : 'none'}`,
          ...(sslEnabled !== undefined ? [`- SSL enabled: ${String(sslEnabled)}`] : []),
          ...(diskMb ? [`- Disk usage (MB): ${diskMb}`] : []),
        ]
      : ['- Web domain details unavailable (best-effort pre-flight read did not return data).']),
    `- User backups: ${backupSummary ? `${backupSummary.count}` : 'unavailable'}`,
    `Backup reminder: ${backupReminder}`,
  ];

  return {
    textSummary: lines.join('\n'),
    structured: {
      available: anyAvailable,
      ...(domainMeta
        ? {
            aliases,
            ...(sslEnabled !== undefined ? { sslEnabled } : {}),
            ...(diskMb ? { diskMb } : {}),
          }
        : {}),
      ...(backupSummary ? { backups: backupSummary } : {}),
      backupReminder,
    },
  };
}

function appendBlastRadiusToDryRun(
  dryResult: CallToolResult | InputRequiredResult,
  blastRadius: {
    readonly textSummary: string;
    readonly structured: Record<string, unknown>;
  },
): CallToolResult | InputRequiredResult {
  if (!('content' in dryResult) || !Array.isArray(dryResult.content) || dryResult.isError) {
    return dryResult;
  }
  return {
    ...dryResult,
    content: [...dryResult.content, { type: 'text', text: blastRadius.textSummary }],
    structuredContent: {
      ...((dryResult.structuredContent as Record<string, unknown> | undefined) ?? {}),
      blastRadius: blastRadius.structured,
    },
  };
}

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
      async ({ user, notify, dryRun, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-backup-user',
          rawArgs: [user, notify ?? 'no'],
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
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
      async ({ user, notify, dryRun, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-backup-user-restic',
          rawArgs: [user, notify ?? 'no'],
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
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
      async ({ user, restart, dryRun, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-rebuild-user',
          rawArgs: packPositionalArgs([user, restart]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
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
      async ({ user, database, file, compression, dryRun, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-dump-database',
          rawArgs: packPositionalArgs([user, database, file, compression]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_add_mail_account_forward',
      {
        title: 'Add Mail Account Forward',
        description:
          'Add a forwarding address to an existing HestiaCP mailbox (v-add-mail-account-forward). Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          account: mailAccountSchema.describe('Mailbox local-part username.'),
          forward: z.string().min(1).max(254).describe('Destination forwarding email address(es).'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, account, forward, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-add-mail-account-forward',
          rawArgs: [user, domain, account, forward],
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_add_mail_account_autoreply',
      {
        title: 'Enable Mail Account Autoreply',
        description:
          'Configure an automatic reply message for a HestiaCP mailbox (v-add-mail-account-autoreply). Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          account: mailAccountSchema.describe('Mailbox local-part username.'),
          message: z.string().min(1).max(2048).describe('Autoreply response message text.'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, account, message, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-add-mail-account-autoreply',
          rawArgs: [user, domain, account, message],
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_change_mail_domain_catchall',
      {
        title: 'Change Mail Domain Catchall',
        description:
          'Configure or update the catchall email destination for a mail domain (v-change-mail-domain-catchall). Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          email: z.string().max(254).describe('Destination email address for catchall delivery.'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, email, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-change-mail-domain-catchall',
          rawArgs: [user, domain, email],
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_enable_mail_domain_dkim',
      {
        title: 'Enable Mail Domain DKIM',
        description:
          'Generate and enable DKIM signing keys for a HestiaCP mail domain (v-add-mail-domain-dkim). Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          dkimSize: z.enum(['1024', '2048', '4096']).optional().describe('Optional DKIM key size in bits (default 2048).'),
          dkimSelector: z
            .string()
            .regex(/^[a-zA-Z0-9._-]{1,63}$/, 'Invalid DKIM selector.')
            .optional()
            .describe('Optional DKIM DNS selector name.'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, dkimSize, dkimSelector, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-add-mail-domain-dkim',
          rawArgs: packPositionalArgs([user, domain, dkimSize, dkimSelector]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_set_mail_domain_suspension',
      {
        title: 'Suspend or Unsuspend Mail Domain',
        description:
          'Suspend (v-suspend-mail-domain) or unsuspend (v-unsuspend-mail-domain) an entire mail domain. Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          action: z.enum(['suspend', 'unsuspend']).describe('Suspension action to apply.'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, action, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: action === 'suspend' ? 'v-suspend-mail-domain' : 'v-unsuspend-mail-domain',
          rawArgs: [user, domain],
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_enable_fastcgi_cache',
      {
        title: 'Enable Nginx FastCGI Cache',
        description:
          'Enable Nginx FastCGI page caching for a HestiaCP web domain (v-add-fastcgi-cache). Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          duration: z
            .string()
            .regex(/^[0-9]+[smhd]$/, 'Duration must match <number><s|m|h|d> (e.g., 30m, 1h).')
            .optional()
            .describe('Optional cache TTL duration (e.g., "30m", "1h").'),
          restart: restartField,
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, duration, restart, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-add-fastcgi-cache',
          rawArgs: packPositionalArgs([user, domain, duration, restart]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_add_web_domain_ftp',
      {
        title: 'Add Web Domain FTP Account',
        description:
          'Create an additional FTP account scoped to a web domain (v-add-web-domain-ftp). Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          ftpUser: z.string().min(1).max(64).describe('FTP username suffix/identifier.'),
          ftpPassword: z.string().min(1).max(256).describe('FTP password (never echoed in output or previews).'),
          ftpPath: z.string().min(1).max(255).optional().describe('Optional relative directory path under the web domain.'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, ftpUser, ftpPassword, ftpPath, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-add-web-domain-ftp',
          rawArgs: packPositionalArgs([user, domain, ftpUser, ftpPassword, ftpPath]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_change_web_domain_ftp_password',
      {
        title: 'Change Web Domain FTP Password',
        description:
          'Update the password of a web domain FTP account (v-change-web-domain-ftp-password). Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          ftpUser: z.string().min(1).max(64).describe('Existing FTP username.'),
          ftpPassword: z.string().min(1).max(256).describe('New FTP password (never echoed in output or previews).'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, ftpUser, ftpPassword, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-change-web-domain-ftp-password',
          rawArgs: [user, domain, ftpUser, ftpPassword],
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_add_user_ssh_key',
      {
        title: 'Add User SSH Public Key',
        description:
          'Add an authorized SSH public key to a HestiaCP user account (v-add-user-ssh-key). Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          key: z
            .string()
            .min(1)
            .max(2048)
            // eslint-disable-next-line no-control-regex
            .refine((val) => !/[\x00-\x1f\x7f]/.test(val), {
              message: 'SSH public key must be a single line without control characters.',
            })
            .describe('Single-line SSH public key string.'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, key, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-add-user-ssh-key',
          rawArgs: [user, key],
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_enable_user_sftp_jail',
      {
        title: 'Enable User SFTP Chroot Jail',
        description:
          'Enable SSH/SFTP chroot jail confinement for a HestiaCP user account (v-add-user-sftp-jail). Requires HESTIACP_ALLOW_WRITE=true.',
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
          commandName: 'v-add-user-sftp-jail',
          rawArgs: packPositionalArgs([user, restart]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_change_user_password',
      {
        title: 'Change User Password',
        description:
          'Rotate the panel/system password of a HestiaCP user account (v-change-user-password). Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          password: z.string().min(8).max(256).describe('New user password (minimum 8 chars; never echoed in output or previews).'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, password, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-change-user-password',
          rawArgs: [user, password],
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_set_dns_domain_suspension',
      {
        title: 'Suspend or Unsuspend DNS Domain',
        description:
          'Suspend (v-suspend-dns-domain) or unsuspend (v-unsuspend-dns-domain) a DNS zone. Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          action: z.enum(['suspend', 'unsuspend']).describe('Suspension action to apply.'),
          restart: restartField,
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, action, restart, dryRun, targetId }) => {
        if (action === 'unsuspend' && restart !== undefined) {
          return invalidArgsResult(
            'restart is only supported when action is "suspend" (v-suspend-dns-domain).',
          );
        }
        return executor.execute({
          targetId,
          commandName: action === 'suspend' ? 'v-suspend-dns-domain' : 'v-unsuspend-dns-domain',
          rawArgs: action === 'suspend' ? packPositionalArgs([user, domain, restart]) : [user, domain],
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        });
      },
    );

    server.registerTool(
      'hestia_set_database_suspension',
      {
        title: 'Suspend or Unsuspend Database',
        description:
          'Suspend (v-suspend-database) or unsuspend (v-unsuspend-database) a HestiaCP database. Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          database: z.string().min(1).max(64).describe('Database name.'),
          action: z.enum(['suspend', 'unsuspend']).describe('Suspension action to apply.'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, database, action, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: action === 'suspend' ? 'v-suspend-database' : 'v-unsuspend-database',
          rawArgs: [user, database],
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_set_cron_job_suspension',
      {
        title: 'Suspend or Unsuspend Cron Job',
        description:
          'Suspend (v-suspend-cron-job) or unsuspend (v-unsuspend-cron-job) a user cron job by numeric ID. Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          job: z.string().regex(/^[0-9]{1,8}$/, 'Cron job ID must be numeric.').describe('Numeric cron job ID.'),
          action: z.enum(['suspend', 'unsuspend']).describe('Suspension action to apply.'),
          restart: restartField,
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, job, action, restart, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: action === 'suspend' ? 'v-suspend-cron-job' : 'v-unsuspend-cron-job',
          rawArgs: packPositionalArgs([user, job, restart]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_schedule_user_backup',
      {
        title: 'Schedule User Backup',
        description:
          'Queue an asynchronous tar (v-schedule-user-backup) or restic (v-schedule-user-backup-restic) user backup job. Uses long-running timeout. Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          mode: z.enum(['tar', 'restic']).optional().describe('Backup engine mode ("tar" [default] or "restic").'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, mode, dryRun, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: mode === 'restic' ? 'v-schedule-user-backup-restic' : 'v-schedule-user-backup',
          rawArgs: [user],
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_update_backup_exclusions',
      {
        title: 'Update User Backup Exclusions',
        description:
          'Update backup exclusion rules for a HestiaCP user from an exclusion config file (v-update-user-backup-exclusions). Uses long-running timeout. Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          file: ARG_VALIDATORS.path.describe('Server path to the backup exclusions file.'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, file, dryRun, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-update-user-backup-exclusions',
          rawArgs: [user, file],
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_change_dns_domain_dnssec',
      {
        title: 'Enable or Disable DNSSEC on DNS Domain',
        description:
          'Enable ("yes") or disable ("no") DNSSEC signing on a hosted DNS zone (v-change-dns-domain-dnssec). Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          status: z.enum(['yes', 'no']).describe('DNSSEC state ("yes" or "no").'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, status, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-change-dns-domain-dnssec',
          rawArgs: [user, domain, status],
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_add_mail_domain_webmail',
      {
        title: 'Enable Webmail on Mail Domain',
        description:
          'Enable webmail support (e.g., roundcube, snappymail) for a HestiaCP mail domain (v-add-mail-domain-webmail). Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          webmail: templateOrPackageSchema
            .optional()
            .describe('Optional webmail client name (e.g., roundcube, snappymail).'),
          restart: restartField,
          quiet: z.enum(['yes', 'no']).optional().describe('Suppress verbose output ("yes" or "no").'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, domain, webmail, restart, quiet, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-add-mail-domain-webmail',
          rawArgs: packPositionalArgs([user, domain, webmail, restart, quiet]),
          expectedRisk: 'write',
          dryRun,
          autoJson: false,
        }),
    );

    server.registerTool(
      'hestia_add_user_2fa',
      {
        title: 'Enable User Two-Factor Authentication',
        description:
          'Enable two-factor authentication (2FA) for a HestiaCP user account (v-add-user-2fa). Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: userField,
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: WRITE_ANNOTATIONS,
      },
      async ({ user, dryRun, targetId }) =>
        executor.execute({
          targetId,
          commandName: 'v-add-user-2fa',
          rawArgs: [user],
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
      async ({ user, domain, restart, dryRun, confirm, confirmationToken, targetId }, ctx) => {
        const mcpContext = buildExecutorMcpContext(server, ctx);
        const result = await executor.execute({
          targetId,
          commandName: 'v-delete-web-domain',
          rawArgs: packPositionalArgs([user, domain, restart]),
          expectedRisk: 'destructive',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext,
        });
        if (!dryRun || ('isError' in result && result.isError)) {
          return result;
        }
        const blastRadius = await buildDeleteWebDomainBlastRadius(
          executor,
          user,
          domain,
          targetId,
          mcpContext,
        );
        return appendBlastRadiusToDryRun(result, blastRadius);
      },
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

    server.registerTool(
      'hestia_delete_user',
      {
        title: 'Delete User Account',
        description:
          'Permanently delete a HestiaCP user account and all owned web, mail, DNS, and database resources (v-delete-user). Requires HESTIACP_ALLOW_DESTRUCTIVE=true and human confirmation.',
        inputSchema: z.object({
          user: userField,
          restart: restartField,
          backups: z.enum(['yes', 'no']).optional().describe('Also remove user backup archives ("yes" or "no").'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ user, restart, backups, dryRun, confirm, confirmationToken, targetId }, ctx) => {
        const mcpContext = buildExecutorMcpContext(server, ctx);
        const result = await executor.execute({
          targetId,
          commandName: 'v-delete-user',
          rawArgs: packPositionalArgs([user, restart, backups]),
          expectedRisk: 'destructive',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext,
        });
        if (!dryRun || ('isError' in result && result.isError)) {
          return result;
        }
        const blastRadius = await buildDeleteUserBlastRadius(
          executor,
          user,
          backups,
          targetId,
          mcpContext,
        );
        return appendBlastRadiusToDryRun(result, blastRadius);
      },
    );

    server.registerTool(
      'hestia_delete_dns_domain',
      {
        title: 'Delete DNS Domain',
        description:
          'Permanently delete a DNS zone and all its records from HestiaCP (v-delete-dns-domain). Requires HESTIACP_ALLOW_DESTRUCTIVE=true and human confirmation.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ user, domain, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-delete-dns-domain',
          rawArgs: [user, domain],
          expectedRisk: 'destructive',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_delete_mail_domain',
      {
        title: 'Delete Mail Domain',
        description:
          'Permanently delete a mail domain and all its mailboxes (v-delete-mail-domain). Requires HESTIACP_ALLOW_DESTRUCTIVE=true and human confirmation.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ user, domain, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-delete-mail-domain',
          rawArgs: [user, domain],
          expectedRisk: 'destructive',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_delete_mail_account_forward',
      {
        title: 'Delete Mail Account Forward',
        description:
          'Remove a forwarding email destination from a mailbox (v-delete-mail-account-forward). Requires HESTIACP_ALLOW_DESTRUCTIVE=true and human confirmation.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          account: mailAccountSchema.describe('Mailbox local-part username.'),
          email: z.string().min(1).max(254).describe('Forwarding destination email address to remove.'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ user, domain, account, email, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-delete-mail-account-forward',
          rawArgs: [user, domain, account, email],
          expectedRisk: 'destructive',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_delete_mail_account_autoreply',
      {
        title: 'Disable Mail Account Autoreply',
        description:
          'Remove the automatic reply configuration from a mailbox (v-delete-mail-account-autoreply). Requires HESTIACP_ALLOW_DESTRUCTIVE=true and human confirmation.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          account: mailAccountSchema.describe('Mailbox local-part username.'),
          alias: z.string().min(1).max(254).describe('Mail alias/domain identifier required by v-delete-mail-account-autoreply.'),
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
          commandName: 'v-delete-mail-account-autoreply',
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
      'hestia_delete_web_domain_alias',
      {
        title: 'Delete Web Domain Alias',
        description:
          'Remove an alias domain from a HestiaCP web domain (v-delete-web-domain-alias). Requires HESTIACP_ALLOW_DESTRUCTIVE=true and human confirmation.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          alias: domainField.describe('Alias domain name to remove.'),
          restart: restartField,
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ user, domain, alias, restart, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-delete-web-domain-alias',
          rawArgs: packPositionalArgs([user, domain, alias, restart]),
          expectedRisk: 'destructive',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_delete_web_domain_ssl',
      {
        title: 'Delete Web Domain SSL',
        description:
          'Remove the TLS/SSL configuration and certificates from a web domain (v-delete-web-domain-ssl). Requires HESTIACP_ALLOW_DESTRUCTIVE=true and human confirmation.',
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
          commandName: 'v-delete-web-domain-ssl',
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
      'hestia_disable_fastcgi_cache',
      {
        title: 'Disable Nginx FastCGI Cache',
        description:
          'Disable Nginx FastCGI page caching on a HestiaCP web domain (v-delete-fastcgi-cache). Requires HESTIACP_ALLOW_DESTRUCTIVE=true and human confirmation.',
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
          commandName: 'v-delete-fastcgi-cache',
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
      'hestia_delete_web_domain_ftp',
      {
        title: 'Delete Web Domain FTP Account',
        description:
          'Delete an additional FTP account from a web domain (v-delete-web-domain-ftp). Requires HESTIACP_ALLOW_DESTRUCTIVE=true and human confirmation.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          ftpUser: z.string().min(1).max(64).describe('FTP username to remove.'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ user, domain, ftpUser, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-delete-web-domain-ftp',
          rawArgs: [user, domain, ftpUser],
          expectedRisk: 'destructive',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_delete_user_ssh_key',
      {
        title: 'Delete User SSH Public Key',
        description:
          'Remove an authorized SSH public key from a HestiaCP user account (v-delete-user-ssh-key). Requires HESTIACP_ALLOW_DESTRUCTIVE=true and human confirmation.',
        inputSchema: z.object({
          user: userField,
          key: z.string().min(1).max(2048).describe('SSH public key ID or key string to remove.'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ user, key, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-delete-user-ssh-key',
          rawArgs: [user, key],
          expectedRisk: 'destructive',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_disable_user_sftp_jail',
      {
        title: 'Disable User SFTP Chroot Jail',
        description:
          'Remove SSH/SFTP chroot jail confinement for a HestiaCP user account (v-delete-user-sftp-jail). Requires HESTIACP_ALLOW_DESTRUCTIVE=true and human confirmation.',
        inputSchema: z.object({
          user: userField,
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ user, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-delete-user-sftp-jail',
          rawArgs: [user],
          expectedRisk: 'destructive',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_delete_cron_job',
      {
        title: 'Delete Cron Job',
        description:
          'Delete a user cron job by numeric ID (v-delete-cron-job). Requires HESTIACP_ALLOW_DESTRUCTIVE=true and human confirmation.',
        inputSchema: z.object({
          user: userField,
          job: z.string().regex(/^[0-9]{1,8}$/, 'Cron job ID must be numeric.').describe('Numeric cron job ID.'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ user, job, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-delete-cron-job',
          rawArgs: [user, job],
          expectedRisk: 'destructive',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_delete_user_backup',
      {
        title: 'Delete User Backup or Restic Snapshot',
        description:
          'Delete a user tar backup archive (v-delete-user-backup) or Restic snapshot (v-delete-user-backup-restic). Uses long-running timeout. Requires HESTIACP_ALLOW_DESTRUCTIVE=true and human confirmation.',
        inputSchema: z.object({
          user: userField,
          mode: z.enum(['tar', 'restic']).describe('Backup engine mode ("tar" or "restic").'),
          backup: backupArchiveSchema.optional().describe('Tar archive filename (required when mode="tar").'),
          snapshot: z
            .string()
            .regex(/^(?:latest|[a-fA-F0-9]{6,64})$/, 'Invalid Restic snapshot ID.')
            .optional()
            .describe('Restic snapshot ID or "latest" (required when mode="restic").'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ user, mode, backup, snapshot, dryRun, confirm, confirmationToken, targetId }, ctx) => {
        if (mode === 'tar') {
          if (!backup || snapshot !== undefined) {
            return invalidArgsResult(
              'backup is required and snapshot must be omitted when mode is "tar".',
            );
          }
          return executor.execute({
            targetId,
            commandName: 'v-delete-user-backup',
            rawArgs: [user, backup],
            expectedRisk: 'destructive',
            dryRun,
            confirm,
            confirmationToken,
            autoJson: false,
            mcpContext: buildExecutorMcpContext(server, ctx),
          });
        }
        if (!snapshot || backup !== undefined) {
          return invalidArgsResult(
            'snapshot is required and backup must be omitted when mode is "restic".',
          );
        }
        return executor.execute({
          targetId,
          commandName: 'v-delete-user-backup-restic',
          rawArgs: [user, snapshot],
          expectedRisk: 'destructive',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        });
      },
    );

    server.registerTool(
      'hestia_delete_mail_domain_webmail',
      {
        title: 'Disable Webmail on Mail Domain',
        description:
          'Remove webmail support from a HestiaCP mail domain (v-delete-mail-domain-webmail). Requires HESTIACP_ALLOW_DESTRUCTIVE=true and human confirmation.',
        inputSchema: z.object({
          user: userField,
          domain: domainField,
          restart: restartField,
          quiet: z.enum(['yes', 'no']).optional().describe('Suppress verbose output ("yes" or "no").'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ user, domain, restart, quiet, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-delete-mail-domain-webmail',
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
      'hestia_delete_user_2fa',
      {
        title: 'Disable User Two-Factor Authentication',
        description:
          'Disable and remove two-factor authentication (2FA) from a HestiaCP user account (v-delete-user-2fa). Requires HESTIACP_ALLOW_DESTRUCTIVE=true and human confirmation.',
        inputSchema: z.object({
          user: userField,
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ user, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-delete-user-2fa',
          rawArgs: [user],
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

    server.registerTool(
      'hestia_add_firewall_rule',
      {
        title: 'Add Firewall Rule',
        description:
          'Add an iptables firewall rule in HestiaCP (v-add-firewall-rule). Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          action: z.enum(['ACCEPT', 'DROP']).describe('Firewall rule action ("ACCEPT" or "DROP").'),
          ipv4Cidr: z.string().min(1).max(64).describe('Source IPv4/IPv6 address, CIDR, or ipset.'),
          port: z.string().min(1).max(64).describe('Target port, port range, or comma-separated ports.'),
          protocol: z.enum(['TCP', 'UDP', 'ICMP']).optional().describe('Optional network protocol ("TCP", "UDP", or "ICMP").'),
          comment: z.string().min(1).max(64).optional().describe('Optional safe firewall rule comment.'),
          rule: z.string().regex(/^[0-9]{1,6}$/, 'Rule ID must be numeric.').optional().describe('Optional explicit rule number.'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async (
        { action, ipv4Cidr, port, protocol, comment, rule, dryRun, confirm, confirmationToken, targetId },
        ctx,
      ) =>
        executor.execute({
          targetId,
          commandName: 'v-add-firewall-rule',
          rawArgs: packPositionalArgs([action, ipv4Cidr, port, protocol, comment, rule]),
          expectedRisk: 'system',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_delete_firewall_rule',
      {
        title: 'Delete Firewall Rule',
        description:
          'Delete an iptables firewall rule by rule number (v-delete-firewall-rule). Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          rule: z.string().regex(/^[0-9]{1,6}$/, 'Rule ID must be numeric.').describe('Numeric firewall rule ID to delete.'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ rule, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-delete-firewall-rule',
          rawArgs: [rule],
          expectedRisk: 'system',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_change_user_shell',
      {
        title: 'Change User Login Shell',
        description:
          'Change the login shell assigned to a HestiaCP user account (v-change-user-shell). Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          user: userField,
          shell: z
            .enum([
              'bash',
              'sh',
              'rbash',
              'nologin',
              '/bin/bash',
              '/bin/sh',
              '/bin/rbash',
              '/usr/sbin/nologin',
              '/sbin/nologin',
              '/bin/false',
            ])
            .describe('Target shell name or path.'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ user, shell, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-change-user-shell',
          rawArgs: [user, shell],
          expectedRisk: 'system',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_restore_user_restic',
      {
        title: 'Restore User Restic Snapshot',
        description:
          'Restore a HestiaCP user from a Restic snapshot (v-restore-user-restic). Uses long-running timeout. Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          user: userField,
          snapshot: z
            .string()
            .regex(/^(?:latest|[a-fA-F0-9]{6,64})$/, 'Invalid Restic snapshot ID.')
            .describe('Restic snapshot ID or "latest".'),
          web: z.enum(['yes', 'no']).optional().describe('Restore web domains ("yes" [default] or "no").'),
          dns: z.enum(['yes', 'no']).optional().describe('Restore DNS zones ("yes" [default] or "no").'),
          mail: z.enum(['yes', 'no']).optional().describe('Restore mail domains/accounts ("yes" [default] or "no").'),
          db: z.string().max(64).optional().describe('Restore databases ("yes" [default], "no", or database name).'),
          cron: z.enum(['yes', 'no']).optional().describe('Restore cron jobs ("yes" [default] or "no").'),
          udir: restoreUdirSchema.optional().describe('Restore user directories ("yes" [default], "no", or directory names).'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async (
        { user, snapshot, web, dns, mail, db, cron, udir, dryRun, confirm, confirmationToken, targetId },
        ctx,
      ) =>
        executor.execute({
          targetId,
          commandName: 'v-restore-user-restic',
          rawArgs: [
            user,
            snapshot,
            web ?? 'yes',
            dns ?? 'yes',
            mail ?? 'yes',
            db ?? 'yes',
            cron ?? 'yes',
            udir ?? 'yes',
          ],
          expectedRisk: 'system',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_manage_web_php',
      {
        title: 'Install or Remove PHP-FPM Version',
        description:
          'Install (v-add-web-php) or remove (v-delete-web-php) a PHP-FPM version on the server. Uses long-running timeout. Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          action: z.enum(['add', 'delete']).describe('PHP-FPM lifecycle action ("add" or "delete").'),
          version: phpLifecycleVersionField,
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ action, version, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: action === 'add' ? 'v-add-web-php' : 'v-delete-web-php',
          rawArgs: [version],
          expectedRisk: 'system',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_change_sys_php',
      {
        title: 'Change Default System PHP Version',
        description:
          'Change the server-wide default system/CLI PHP version (v-change-sys-php). Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          version: phpLifecycleVersionField.describe('Target default system PHP version ("7.4" or "8.0"-"8.6").'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ version, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-change-sys-php',
          rawArgs: [version],
          expectedRisk: 'system',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_manage_webmail_client',
      {
        title: 'Install, Update, or Remove Webmail Client',
        description:
          'Install/update Roundcube (v-add-sys-roundcube) or install/update/remove SnappyMail (v-add-sys-snappymail / v-delete-sys-snappymail). Uses long-running timeout. Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          client: z.enum(['roundcube', 'snappymail']).describe('Webmail client ("roundcube" or "snappymail").'),
          action: z
            .enum(['install_or_update', 'delete'])
            .describe('Lifecycle action ("install_or_update" or "delete"; Roundcube supports "install_or_update" only).'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ client, action, dryRun, confirm, confirmationToken, targetId }, ctx) => {
        if (client === 'roundcube' && action === 'delete') {
          return invalidArgsResult(
            'Roundcube deletion is not supported by HestiaCP CLI; only SnappyMail supports action="delete" (v-delete-sys-snappymail).',
          );
        }
        const commandName =
          client === 'roundcube'
            ? 'v-add-sys-roundcube'
            : action === 'install_or_update'
              ? 'v-add-sys-snappymail'
              : 'v-delete-sys-snappymail';
        return executor.execute({
          targetId,
          commandName,
          rawArgs: [],
          expectedRisk: 'system',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        });
      },
    );

    server.registerTool(
      'hestia_set_pma_sso',
      {
        title: 'Enable or Disable phpMyAdmin SSO',
        description:
          'Enable (v-add-sys-pma-sso) or disable (v-delete-sys-pma-sso) phpMyAdmin Single Sign-On integration. Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          action: z.enum(['enable', 'disable']).describe('phpMyAdmin SSO action ("enable" or "disable").'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ action, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: action === 'enable' ? 'v-add-sys-pma-sso' : 'v-delete-sys-pma-sso',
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
      'hestia_update_sys_hestia_all',
      {
        title: 'Update All HestiaCP Packages',
        description:
          'Upgrade all managed HestiaCP packages server-wide (v-update-sys-hestia-all). Uses long-running timeout. Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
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
          commandName: 'v-update-sys-hestia-all',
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
      'hestia_restore_web_domain',
      {
        title: 'Restore Single Web Domain from Tar Backup',
        description:
          'Restore a single web domain from a classic tar backup archive (v-restore-web-domain). Uses long-running timeout. Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          user: userField,
          backup: backupArchiveSchema.describe('Backup archive filename inside /backup.'),
          domain: domainField,
          notify: z
            .enum(['yes', 'no'])
            .optional()
            .describe('Send notification email on completion ("yes" or "no").'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ user, backup, domain, notify, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-restore-web-domain',
          rawArgs: packPositionalArgs([user, backup, domain, notify]),
          expectedRisk: 'system',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_restore_web_domain_restic',
      {
        title: 'Restore Single Web Domain from Restic Snapshot',
        description:
          'Restore a single web domain from a Restic incremental backup snapshot (v-restore-web-domain-restic). Uses long-running timeout. Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          user: userField,
          snapshot: ARG_VALIDATORS.snapshotId.describe('Restic snapshot ID or "latest".'),
          domain: domainField,
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ user, snapshot, domain, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-restore-web-domain-restic',
          rawArgs: [user, snapshot, domain],
          expectedRisk: 'system',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_restore_database_restic',
      {
        title: 'Restore Database from Restic Snapshot',
        description:
          'Restore a single database from a Restic incremental backup snapshot (v-restore-database-restic). Uses long-running timeout. Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          user: userField,
          snapshot: ARG_VALIDATORS.snapshotId.describe('Restic snapshot ID or "latest".'),
          database: ARG_VALIDATORS.dbName.describe('Database name to restore.'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ user, snapshot, database, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-restore-database-restic',
          rawArgs: [user, snapshot, database],
          expectedRisk: 'system',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_sync_dns_cluster',
      {
        title: 'Synchronize DNS Cluster',
        description:
          'Synchronize hosted DNS zones with a remote HestiaCP DNS cluster host (v-sync-dns-cluster). Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          host: z
            .string()
            .min(1)
            .max(255)
            .describe('Remote DNS cluster host name (or "all").'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: DESTRUCTIVE_OR_SYSTEM_ANNOTATIONS,
      },
      async ({ host, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.execute({
          targetId,
          commandName: 'v-sync-dns-cluster',
          rawArgs: [host],
          expectedRisk: 'system',
          dryRun,
          confirm,
          confirmationToken,
          autoJson: false,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );
  }
}
