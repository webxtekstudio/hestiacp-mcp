import { randomBytes } from 'node:crypto';
import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import type { EffectiveSurfaceCapabilities, TargetRegistry } from '../config/target-registry.js';
import { TOOL_OUTPUT_SCHEMAS } from '../protocol/output-schemas.js';
import { ConfirmationManager } from '../security/confirmation.js';
import { redactText } from '../security/redact.js';
import { ARG_VALIDATORS, validateArgValue } from '../security/validators.js';
import { EXT_PROBE_IDS, registerExtProbes } from '../transport/ssh/ext-probes.js';
import type { HestiaExecutor } from './executor.js';
import { executeHostMutationWithGates } from './host-ops.js';
import {
  invalidArgsResult,
  sshRequiredResult,
  targetIdField,
  transportErrorResult,
  wrapUntrustedOutput,
} from './shared.js';

registerExtProbes();

export const WORDPRESS_READ_TOOL_COUNT = 1;
export const WORDPRESS_WRITE_TOOL_COUNT = 1;
export const WORDPRESS_SYSTEM_TOOL_COUNT = 1;

export function countWordpressMutationTools(caps: EffectiveSurfaceCapabilities): number {
  return (
    (caps.allowWrite ? WORDPRESS_WRITE_TOOL_COUNT : 0) +
    (caps.allowSystem ? WORDPRESS_SYSTEM_TOOL_COUNT : 0)
  );
}

const WP_READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

const WP_WRITE_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

const WP_SYSTEM_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: true,
  idempotentHint: false,
  openWorldHint: false,
};

export interface WpPluginEntry {
  readonly name: string;
  readonly status: string;
  readonly update: string;
  readonly version: string;
}

export interface ParsedWpInspectOutput {
  readonly docrootExists: boolean;
  readonly wpDetected: boolean;
  readonly wpCliAvailable: boolean;
  readonly wpCliMode: 'direct-wp-cli' | 'sudo-metadata-only' | 'wp-cli-absent';
  readonly wpVersion: string | null;
  readonly siteUrl: string | null;
  readonly homeUrl: string | null;
  readonly wpsHideLoginSlug: string | null;
  readonly xmlrpcBlocked: {
    readonly sslConf: boolean;
    readonly plainConf: boolean;
  };
  readonly wpConfigMode: string | null;
  readonly wpConfigOwner: string | null;
  readonly exposedFiles: readonly string[];
  readonly plugins: readonly WpPluginEntry[];
  readonly warnings: readonly string[];
}

function validateSafeUserAndDomain(
  user: string,
  domain: string,
): { readonly ok: true; readonly user: string; readonly domain: string } | { readonly ok: false; readonly error: string } {
  const userCheck = ARG_VALIDATORS.user.safeParse(user);
  if (!userCheck.success || userCheck.data.includes('..') || userCheck.data.includes('/')) {
    return {
      ok: false,
      error: userCheck.success
        ? 'Username must not contain traversal or path separators.'
        : (userCheck.error.issues[0]?.message ?? 'Invalid HestiaCP username.'),
    };
  }
  const domainCheck = validateArgValue('domain', domain);
  if (
    !domainCheck.ok ||
    domainCheck.value.includes('*') ||
    domainCheck.value.includes('..') ||
    domainCheck.value.includes('/')
  ) {
    return {
      ok: false,
      error: domainCheck.ok
        ? 'Wildcard or path-like domains are not allowed.'
        : domainCheck.error,
    };
  }
  return { ok: true, user: userCheck.data, domain: domainCheck.value };
}

function normalizeOptionalLineValue(val: string | undefined): string | null {
  if (!val) return null;
  const trimmed = val.trim();
  if (!trimmed || trimmed === 'null' || trimmed === 'none') return null;
  return trimmed;
}

/**
 * Parses `ext.wp_cli_inspect` probe output, validating nonce markers when present.
 */
export function parseWpCliInspectOutput(
  rawStdout: string,
  markerNonce?: string,
  secrets: readonly string[] = [],
): ParsedWpInspectOutput {
  const redacted = redactText(rawStdout, secrets);
  const nonceSuffix = markerNonce ? `:${markerNonce}` : '';
  const startMarker = `---WP_INSPECT${nonceSuffix}---`;
  const exposedMarker = `---WP_EXPOSED${nonceSuffix}---`;
  const pluginDirsMarker = `---WP_PLUGIN_DIRS${nonceSuffix}---`;
  const pluginsJsonMarker = `---WP_PLUGINS${nonceSuffix}---`;

  let section: 'header' | 'exposed' | 'plugin_dirs' | 'plugins_json' | 'tail' = 'header';
  const kv = new Map<string, string>();
  const exposedFiles: string[] = [];
  const pluginDirNames: string[] = [];
  const pluginsJsonLines: string[] = [];

  for (const rawLine of redacted.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line === startMarker) {
      section = 'header';
      continue;
    }
    if (line === exposedMarker) {
      section = 'exposed';
      continue;
    }
    if (line === pluginDirsMarker) {
      section = 'plugin_dirs';
      continue;
    }
    if (line === pluginsJsonMarker) {
      section = 'plugins_json';
      continue;
    }
    if (markerNonce && line === `---WP_INSPECT_END:${markerNonce}---`) {
      section = 'tail';
      continue;
    }

    const eqIdx = line.indexOf('=');
    if (
      eqIdx > 0 &&
      /^[A-Z0-9_]+$/.test(line.slice(0, eqIdx)) &&
      (section === 'header' || section === 'plugins_json' || section === 'tail')
    ) {
      kv.set(line.slice(0, eqIdx), line.slice(eqIdx + 1));
      continue;
    }

    if (section === 'exposed') {
      exposedFiles.push(line);
    } else if (section === 'plugin_dirs') {
      if (/^[a-zA-Z0-9._-]+$/.test(line)) {
        pluginDirNames.push(line);
      }
    } else if (section === 'plugins_json') {
      pluginsJsonLines.push(line);
    }
  }

  const docrootExists = kv.get('DOCROOT_OK') !== 'no';
  const wpDetected = kv.get('WP_DETECTED') === 'yes';
  const wpCliBin = kv.get('WP_CLI_BIN') ?? 'none';
  const wpCliAvailable = wpCliBin !== 'none' && wpCliBin.length > 0;
  const rawMode = kv.get('WP_CLI_MODE');
  const wpCliMode: 'direct-wp-cli' | 'sudo-metadata-only' | 'wp-cli-absent' =
    rawMode === 'direct-wp-cli'
      ? 'direct-wp-cli'
      : rawMode === 'sudo-metadata-only'
        ? 'sudo-metadata-only'
        : 'wp-cli-absent';

  const wpVersion =
    normalizeOptionalLineValue(kv.get('CORE_VER')) ??
    normalizeOptionalLineValue(kv.get('WP_VER_FILE'));
  const siteUrl = normalizeOptionalLineValue(kv.get('SITEURL'));
  const homeUrl = normalizeOptionalLineValue(kv.get('HOMEURL'));
  const wpsHideLoginSlug = normalizeOptionalLineValue(kv.get('WHL_PAGE'));
  const sslConf = kv.get('XMLRPC_SSL_CONF') === 'yes';
  const plainConf = kv.get('XMLRPC_PLAIN_CONF') === 'yes';

  let wpConfigMode: string | null = null;
  let wpConfigOwner: string | null = null;
  const statVal = kv.get('WP_CFG_STAT');
  if (statVal && statVal.includes('|')) {
    const [m, o] = statVal.split('|');
    wpConfigMode = m && m !== 'unknown' ? m : null;
    wpConfigOwner = o && o !== 'unknown' ? o : null;
  }

  const plugins: WpPluginEntry[] = [];
  const rawJson = pluginsJsonLines.join('').trim();
  if (rawJson.startsWith('[')) {
    try {
      const parsed = JSON.parse(rawJson) as unknown;
      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          if (item && typeof item === 'object' && !Array.isArray(item)) {
            const rec = item as Record<string, unknown>;
            const name = typeof rec['name'] === 'string' ? rec['name'] : '';
            if (!name) continue;
            plugins.push({
              name,
              status: typeof rec['status'] === 'string' ? rec['status'] : 'unknown',
              update: typeof rec['update'] === 'string' ? rec['update'] : 'none',
              version: typeof rec['version'] === 'string' ? rec['version'] : 'unknown',
            });
          }
        }
      }
    } catch {
      // Fallback to directory slugs below.
    }
  }
  if (plugins.length === 0 && pluginDirNames.length > 0) {
    for (const slug of pluginDirNames) {
      plugins.push({ name: slug, status: 'dir-detected', update: 'unknown', version: 'unknown' });
    }
  }

  const warnings: string[] = [];
  if (!docrootExists) {
    warnings.push('Target public_html directory was not found or is a symlink.');
  } else {
    if (!sslConf || !plainConf) {
      warnings.push(
        `xmlrpc.php Nginx block is incomplete (nginx.ssl.conf_xmlrpc=${sslConf}, nginx.conf_xmlrpc=${plainConf}).`,
      );
    }
    if (exposedFiles.length > 0) {
      warnings.push(
        `${exposedFiles.length} potential backup/archive/SQL artifact(s) found inside public_html.`,
      );
    }
    if (wpConfigOwner?.startsWith('root:')) {
      warnings.push(`wp-config.php is owned by ${wpConfigOwner} instead of domain user.`);
    }
    if (wpConfigMode && !/^(?:600|640|400|440)$/.test(wpConfigMode)) {
      warnings.push(`wp-config.php mode (${wpConfigMode}) is looser than recommended 0600/0640.`);
    }
    if (wpCliMode === 'sudo-metadata-only') {
      warnings.push(
        'SSH target runs in sudo mode: WP-CLI option/plugin queries are skipped (metadata-only) to avoid wp wildcard sudoers.',
      );
    }
  }

  return {
    docrootExists,
    wpDetected,
    wpCliAvailable,
    wpCliMode,
    wpVersion,
    siteUrl,
    homeUrl,
    wpsHideLoginSlug,
    xmlrpcBlocked: { sslConf, plainConf },
    wpConfigMode,
    wpConfigOwner,
    exposedFiles,
    plugins,
    warnings,
  };
}

/**
 * Registers the optional `wordpress` read-only inspection tool (`hestia_wp_cli_inspect`).
 */
export function registerWordpressReadTools(
  server: McpServer,
  executor: HestiaExecutor,
): void {
  server.registerTool(
    'hestia_wp_cli_inspect',
    {
      title: 'Inspect WordPress Site & Hardening State',
      description:
        'Read-only inspection of a HestiaCP WordPress site over SSH: detects wp-config.php permissions/owner, WordPress version, nginx.ssl.conf_xmlrpc + nginx.conf_xmlrpc block presence, exposed docroot archives/backups, plugin list, and optional direct-mode WP-CLI metadata (siteurl, home, wps-hide-login whl_page).',
      inputSchema: z.object({
        user: z.string().min(1).max(64).describe('HestiaCP account username owning the domain.'),
        domain: z.string().min(1).max(255).describe('Hosted WordPress domain name.'),
        includePlugins: z
          .boolean()
          .optional()
          .describe('Include plugin slugs / WP-CLI plugin update inventory (default true).'),
        targetId: targetIdField,
      }),
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_wp_cli_inspect,
      annotations: WP_READ_ANNOTATIONS,
    },
    async ({ user, domain, includePlugins, targetId }) => {
      const argCheck = validateSafeUserAndDomain(user, domain);
      if (!argCheck.ok) {
        return invalidArgsResult(argCheck.error);
      }

      const resolved = await executor.resolveTargetTransport(targetId, 'hestia_wp_cli_inspect');
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.executeRegisteredProbe) {
        return sshRequiredResult(
          target.id,
          'hestia_wp_cli_inspect requires an SSH target transport.',
        );
      }

      try {
        const nonce = randomBytes(6).toString('hex');
        const probeRes = await transport.executeRegisteredProbe({
          targetId: target.id,
          probeId: EXT_PROBE_IDS.wpCliInspect,
          params: {
            user: argCheck.user,
            domain: argCheck.domain,
            includePlugins: includePlugins !== false,
            nonce,
          },
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: target.policy.maxOutputBytes,
        });

        if (!probeRes.ok) {
          return transportErrorResult(
            target.id,
            probeRes.stderr || probeRes.stdout || 'WordPress inspection failed.',
            secrets,
          );
        }

        const parsed = parseWpCliInspectOutput(probeRes.stdout, nonce, secrets);
        const lines = [
          ...(versionDriftWarning ? [`[VERSION DRIFT WARNING] ${versionDriftWarning}`] : []),
          `WordPress Inspect (${target.id} / ${argCheck.user}@${argCheck.domain}): detected=${parsed.wpDetected}, version=${parsed.wpVersion ?? 'unknown'}, cliMode=${parsed.wpCliMode}`,
          `xmlrpc.php Nginx Block: ssl=${parsed.xmlrpcBlocked.sslConf}, http=${parsed.xmlrpcBlocked.plainConf}`,
          `wp-config.php: mode=${parsed.wpConfigMode ?? 'unknown'}, owner=${parsed.wpConfigOwner ?? 'unknown'}`,
          ...(parsed.wpsHideLoginSlug ? [`wps-hide-login slug: ${parsed.wpsHideLoginSlug}`] : []),
          ...(parsed.warnings.length > 0
            ? [`Warnings:\n- ${parsed.warnings.join('\n- ')}`]
            : ['Warnings: none']),
          wrapUntrustedOutput(
            'wp_plugins',
            parsed.plugins.map((p) => `${p.name} (${p.status}, v=${p.version}, update=${p.update})`).join('\n') ||
              '(none)',
          ),
        ];

        return {
          content: [{ type: 'text', text: lines.join('\n\n') }],
          structuredContent: {
            ok: true,
            targetId: target.id,
            transport: 'ssh',
            user: argCheck.user,
            domain: argCheck.domain,
            wpDetected: parsed.wpDetected,
            wpCliAvailable: parsed.wpCliAvailable,
            wpCliMode: parsed.wpCliMode,
            wpVersion: parsed.wpVersion,
            siteUrl: parsed.siteUrl,
            homeUrl: parsed.homeUrl,
            wpsHideLoginSlug: parsed.wpsHideLoginSlug,
            xmlrpcBlocked: parsed.xmlrpcBlocked,
            wpConfigMode: parsed.wpConfigMode,
            wpConfigOwner: parsed.wpConfigOwner,
            exposedFiles: parsed.exposedFiles,
            plugins: parsed.plugins,
            warnings: parsed.warnings,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );
}

/**
 * Registers optional `wordpress` mutation tools gated by allowWrite / allowSystem.
 */
export function registerWordpressMutationTools(
  server: McpServer,
  registry: TargetRegistry,
  executor: HestiaExecutor,
  confirmationManager: ConfirmationManager = (
    executor as { readonly confirmations?: ConfirmationManager }
  ).confirmations ?? new ConfirmationManager(),
): void {
  const caps = registry.getEffectiveSurfaceCapabilities();

  if (caps.allowWrite) {
    server.registerTool(
      'hestia_wp_block_xmlrpc',
      {
        title: 'Block WordPress xmlrpc.php (Nginx Return 444)',
        description:
          'Write HestiaCP per-domain nginx.ssl.conf_xmlrpc and nginx.conf_xmlrpc fragments (return 444) for a domain and optional aliases, verify nginx -t, and reload Nginx. Requires HESTIACP_ALLOW_WRITE=true and direct SSH mode (fails closed in sudo mode to avoid tee/bash sudoers rules).',
        inputSchema: z.object({
          user: z.string().min(1).max(64).describe('HestiaCP username.'),
          domain: z.string().min(1).max(255).describe('Primary WordPress domain.'),
          aliases: z
            .array(z.string().min(1).max(255))
            .max(20)
            .optional()
            .describe('Optional domain aliases to receive matching xmlrpc blocks.'),
          reloadNginx: z
            .boolean()
            .optional()
            .describe('Test configuration with nginx -t and reload nginx (default true).'),
          dryRun: z.boolean().optional().describe('Preview without modifying host files.'),
          targetId: targetIdField,
        }),
        annotations: WP_WRITE_ANNOTATIONS,
      },
      async ({ user, domain, aliases, reloadNginx, dryRun, targetId }, ctx) => {
        const argCheck = validateSafeUserAndDomain(user, domain);
        if (!argCheck.ok) {
          return invalidArgsResult(argCheck.error);
        }
        return executeHostMutationWithGates({
          server,
          registry,
          executor,
          confirmationManager,
          ctx,
          toolName: 'hestia_wp_block_xmlrpc',
          commandLabel: `wp:block_xmlrpc:${argCheck.domain}`,
          risk: 'write',
          targetId,
          dryRun,
          canonicalArgs: [argCheck.user, argCheck.domain, ...(aliases ?? [])],
          scope: {
            user: argCheck.user,
            domain: argCheck.domain,
            ...(aliases !== undefined ? { aliases } : {}),
          },
          checkTargetUnsupported: (target) =>
            target.transport === 'ssh' && target.sshExecMode === 'sudo'
              ? {
                  reasonCode: 'SUDO_LITERAL_UNSUPPORTED',
                  reason:
                    'hestia_wp_block_xmlrpc writes per-domain Nginx drop-in files and reloads Nginx, which requires sshExecMode="direct" (sudo mode intentionally forbids tee/bash wildcards).',
                }
              : undefined,
          buildRequest: (target) => ({
            kind: 'wp_block_xmlrpc',
            targetId: target.id,
            user: argCheck.user,
            domain: argCheck.domain,
            ...(aliases !== undefined ? { aliases } : {}),
            ...(reloadNginx !== undefined ? { reloadNginx } : {}),
            timeoutMs: target.policy.timeoutMs,
            maxOutputBytes: target.policy.maxOutputBytes,
          }),
        });
      },
    );
  }

  if (caps.allowSystem) {
    server.registerTool(
      'hestia_wp_rotate_salts',
      {
        title: 'Rotate WordPress Cryptographic Salts',
        description:
          'Back up wp-config.php safely into /home/<user>/private_backups/ (0700/0600), rotate all 8 WordPress AUTH/SECURE/LOGGED_IN/NONCE salts/keys server-side without revealing secrets, and validate with php -l. Requires HESTIACP_ALLOW_SYSTEM=true, human confirmation, and direct SSH mode.',
        inputSchema: z.object({
          user: z.string().min(1).max(64).describe('HestiaCP username.'),
          domain: z.string().min(1).max(255).describe('Hosted WordPress domain.'),
          dryRun: z.boolean().optional().describe('Preview without modifying wp-config.php.'),
          confirm: z.boolean().optional().describe('Non-interactive 2-step confirmation flag.'),
          confirmationToken: z.string().min(1).max(256).optional().describe('Single-use HMAC token.'),
          targetId: targetIdField,
        }),
        annotations: WP_SYSTEM_ANNOTATIONS,
      },
      async ({ user, domain, dryRun, confirm, confirmationToken, targetId }, ctx) => {
        const argCheck = validateSafeUserAndDomain(user, domain);
        if (!argCheck.ok) {
          return invalidArgsResult(argCheck.error);
        }
        return executeHostMutationWithGates({
          server,
          registry,
          executor,
          confirmationManager,
          ctx,
          toolName: 'hestia_wp_rotate_salts',
          commandLabel: `wp:rotate_salts:${argCheck.domain}`,
          risk: 'system',
          targetId,
          dryRun,
          confirm,
          confirmationToken,
          canonicalArgs: [argCheck.user, argCheck.domain],
          scope: {
            user: argCheck.user,
            domain: argCheck.domain,
          },
          checkTargetUnsupported: (target) =>
            target.transport === 'ssh' && target.sshExecMode === 'sudo'
              ? {
                  reasonCode: 'SUDO_LITERAL_UNSUPPORTED',
                  reason:
                    'hestia_wp_rotate_salts edits wp-config.php and writes to /home/<user>/private_backups/, which requires sshExecMode="direct" (sudo mode intentionally forbids arbitrary file-edit sudoers).',
                }
              : undefined,
          buildRequest: (target) => ({
            kind: 'wp_rotate_salts',
            targetId: target.id,
            user: argCheck.user,
            domain: argCheck.domain,
            timeoutMs: target.policy.timeoutMs,
            maxOutputBytes: target.policy.maxOutputBytes,
          }),
        });
      },
    );
  }
}
