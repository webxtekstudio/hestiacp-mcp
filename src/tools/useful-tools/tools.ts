import type { CallToolResult, McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import type {
  EffectiveSurfaceCapabilities,
  TargetRegistry,
} from '../../config/target-registry.js';
import { redactError } from '../../security/redact.js';
import { validateArgValue } from '../../security/validators.js';
import type { HestiaExecutor } from '../executor.js';
import { buildExecutorMcpContext } from '../mcp-context.js';
import type { ToolkitScriptName } from './catalog.js';
import { detectToolkitCapabilities } from './detect.js';

const TOOLKIT_READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

const TOOLKIT_WRITE_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: false,
  idempotentHint: false,
  openWorldHint: false,
};

const TOOLKIT_SYSTEM_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: true,
  idempotentHint: false,
  openWorldHint: false,
};

const ALLOWED_CMS_PRESETS = [
  'wordpress',
  'laravel',
  'drupal',
  'joomla',
  'magento',
  'prestashop',
  'opencart',
  'symfony',
  'generic',
] as const;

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

async function executeCheckedToolkitScript(options: {
  readonly executor: HestiaExecutor;
  readonly targetId?: string;
  readonly scriptName: ToolkitScriptName;
  readonly args: readonly string[];
  readonly longRunning: boolean;
  readonly supportsJson?: boolean;
}): Promise<CallToolResult> {
  const { executor, targetId, scriptName, args, longRunning, supportsJson = false } = options;
  const resolved = await executor.resolveTargetTransport(targetId, scriptName);
  if (!resolved.ok) {
    return resolved.errorResult;
  }

  const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
  if (transport.kind !== 'ssh' || !transport.executeToolkitCommand) {
    const reason = `Companion script "${scriptName}" requires an SSH target transport (REST API transport executes core HestiaCP commands only).`;
    return {
      content: [{ type: 'text', text: reason }],
      structuredContent: {
        ok: false,
        targetId: target.id,
        script: scriptName,
        reasonCode: 'SSH_TRANSPORT_REQUIRED',
        reason,
      },
      isError: true,
    };
  }

  try {
    const detection = await detectToolkitCapabilities({
      targetId: target.id,
      transport,
      detectedVersion,
      timeoutMs: target.policy.timeoutMs,
      secrets,
    });

    if (!detection.installedScripts.includes(scriptName)) {
      const binDir = target.transport === 'ssh' ? target.binDir : '/usr/local/hestia/bin';
      const reason = `Companion script "${scriptName}" is not installed in ${binDir} on target "${target.id}". Install webxtekstudio/hestiacp-useful-tools on the host to enable this tool.`;
      return {
        content: [{ type: 'text', text: reason }],
        structuredContent: {
          ok: false,
          targetId: target.id,
          script: scriptName,
          reasonCode: 'TOOLKIT_NOT_INSTALLED',
          reason,
          installedScripts: detection.installedScripts,
        },
        isError: true,
      };
    }

    const timeoutMs = longRunning ? target.policy.longRunningTimeoutMs : target.policy.timeoutMs;
    const result = await transport.executeToolkitCommand({
      targetId: target.id,
      scriptName,
      args,
      timeoutMs,
      maxOutputBytes: target.policy.maxOutputBytes,
    });
    return executor.formatExternalResult({
      result,
      secrets,
      maxOutputBytes: target.policy.maxOutputBytes,
      detectedVersion,
      versionDriftWarning,
      supportsJson,
    });
  } catch (error) {
    const message = redactError(error, secrets);
    return {
      content: [{ type: 'text', text: message }],
      structuredContent: {
        ok: false,
        targetId: target.id,
        script: scriptName,
        reasonCode: 'TRANSPORT_ERROR',
        reason: message,
      },
      isError: true,
    };
  }
}

export const USEFUL_TOOLS_COUNT = 8;

/**
 * Registers status detection and read-only wrappers for webxtekstudio/hestiacp-useful-tools.
 */
export function registerUsefulTools(
  server: McpServer,
  executor: HestiaExecutor,
): void {
  server.registerTool(
    'hestia_useful_tools_status',
    {
      title: 'Detect Companion Toolkit Status',
      description:
        'Detect installed webxtekstudio/hestiacp-useful-tools scripts, HestiaCP version, APT holds, and version-gate hold state on the target.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      annotations: TOOLKIT_READ_ANNOTATIONS,
    },
    async ({ targetId }) => {
      const resolved = await executor.resolveTargetTransport(
        targetId,
        'hestia_useful_tools_status',
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      try {
        const detection = await detectToolkitCapabilities({
          targetId: resolved.target.id,
          transport: resolved.transport,
          detectedVersion: resolved.detectedVersion,
          timeoutMs: resolved.target.policy.timeoutMs,
          secrets: resolved.secrets,
        });

        const lines = [
          `Target: ${detection.targetId} (${detection.detectionMode})`,
          `HestiaCP Version: ${detection.hestiaVersion ?? 'unknown'}`,
          `Installed Toolkit Scripts (${detection.installedScripts.length}): ${detection.installedScripts.join(', ') || 'none'}`,
          `Toolkit Version Hold: ${detection.toolkitHoldState.held ? `HELD (${detection.toolkitHoldState.heldVersion} vs ${detection.toolkitHoldState.supportedVersion ?? 'unknown'})` : 'none'}`,
          ...(detection.note ? [`Note: ${detection.note}`] : []),
        ];

        return {
          content: [{ type: 'text', text: lines.join('\n') }],
          structuredContent: {
            ok: true,
            ...detection,
          },
        };
      } catch (error) {
        const message = redactError(error, resolved.secrets);
        return {
          content: [{ type: 'text', text: message }],
          structuredContent: {
            ok: false,
            targetId: resolved.target.id,
            reasonCode: 'TRANSPORT_ERROR',
            reason: message,
          },
          isError: true,
        };
      }
    },
  );

  server.registerTool(
    'hestia_verify_backups',
    {
      title: 'Verify Backups (Toolkit)',
      description:
        'Run v-verify-backups (if installed) to reconcile backup metadata and verify TAR and Restic snapshot freshness.',
      inputSchema: z.object({
        quiet: z.boolean().optional().describe('Pass --quiet to suppress verbose progress output.'),
        targetId: targetIdField,
      }),
      annotations: TOOLKIT_READ_ANNOTATIONS,
    },
    async ({ quiet, targetId }) =>
      executeCheckedToolkitScript({
        executor,
        targetId,
        scriptName: 'v-verify-backups',
        args: quiet ? ['--quiet'] : [],
        longRunning: true,
      }),
  );

  server.registerTool(
    'hestia_security_audit',
    {
      title: 'Run Security Audit (Toolkit)',
      description:
        'Run read-only v-security-audit system or backend checks (never runs offensive --pentest mode).',
      inputSchema: z.object({
        layer: z.enum(['system', 'backend']).optional().describe('Audit layer ("system" or "backend", default "system").'),
        user: z.string().max(64).optional().describe('Optional HestiaCP user when layer is "backend".'),
        domain: z.string().max(255).optional().describe('Optional domain when layer is "backend" and user is set.'),
        json: z.boolean().optional().describe('Request JSON output (--json, default true).'),
        skipSsl: z.boolean().optional().describe('Pass --skip-ssl.'),
        skipMalware: z.boolean().optional().describe('Pass --skip-malware.'),
        targetId: targetIdField,
      }),
      annotations: TOOLKIT_READ_ANNOTATIONS,
    },
    async ({ layer, user, domain, json, skipSsl, skipMalware, targetId }) => {
      const selectedLayer = layer ?? 'system';
      const args: string[] = [selectedLayer === 'backend' ? '--backend' : '--system'];

      if (selectedLayer === 'backend' && user !== undefined) {
        const userCheck = validateArgValue('user', user);
        if (!userCheck.ok) {
          return {
            content: [{ type: 'text', text: userCheck.error }],
            structuredContent: { ok: false, reasonCode: 'INVALID_ARGUMENTS', reason: userCheck.error },
            isError: true,
          };
        }
        args.push(userCheck.value);
        if (domain !== undefined) {
          const domainCheck = validateArgValue('domain', domain);
          if (!domainCheck.ok) {
            return {
              content: [{ type: 'text', text: domainCheck.error }],
              structuredContent: { ok: false, reasonCode: 'INVALID_ARGUMENTS', reason: domainCheck.error },
              isError: true,
            };
          }
          args.push(domainCheck.value);
        }
      } else if (domain !== undefined) {
        const msg = 'domain requires layer="backend" and user.';
        return {
          content: [{ type: 'text', text: msg }],
          structuredContent: { ok: false, reasonCode: 'INVALID_ARGUMENTS', reason: msg },
          isError: true,
        };
      }

      if (json ?? true) args.push('--json');
      if (skipSsl) args.push('--skip-ssl');
      if (skipMalware) args.push('--skip-malware');

      return executeCheckedToolkitScript({
        executor,
        targetId,
        scriptName: 'v-security-audit',
        args,
        longRunning: true,
        supportsJson: json ?? true,
      });
    },
  );

  server.registerTool(
    'hestia_system_report',
    {
      title: 'Run System Report (Toolkit)',
      description: 'Run v-system-report (zero-flag diagnostic summary) if installed on the target.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      annotations: TOOLKIT_READ_ANNOTATIONS,
    },
    async ({ targetId }) =>
      executeCheckedToolkitScript({
        executor,
        targetId,
        scriptName: 'v-system-report',
        args: [],
        longRunning: true,
      }),
  );

  server.registerTool(
    'hestia_mail_forward_audit',
    {
      title: 'Mail Forward Policy Check/Audit (Toolkit)',
      description:
        'Run read-only v-mail-forward-policy (--status, --audit --json, or --check <user> <email>) if installed.',
      inputSchema: z.object({
        mode: z.enum(['status', 'audit', 'check']).optional().describe('Inspection mode (default "audit").'),
        user: z.string().max(64).optional().describe('Required when mode="check": HestiaCP username.'),
        email: z.string().max(254).optional().describe('Required when mode="check": forward target email.'),
        targetId: targetIdField,
      }),
      annotations: TOOLKIT_READ_ANNOTATIONS,
    },
    async ({ mode, user, email, targetId }) => {
      const selectedMode = mode ?? 'audit';
      let args: string[];

      if (selectedMode === 'status') {
        args = ['--status'];
      } else if (selectedMode === 'audit') {
        args = ['--audit', '--json'];
      } else {
        const userCheck = validateArgValue('user', user ?? '');
        const emailCheck = validateArgValue('email', email ?? '');
        if (!userCheck.ok || !emailCheck.ok) {
          const msg = !userCheck.ok ? userCheck.error : (!emailCheck.ok ? emailCheck.error : 'Invalid arguments.');
          return {
            content: [{ type: 'text', text: msg }],
            structuredContent: { ok: false, reasonCode: 'INVALID_ARGUMENTS', reason: msg },
            isError: true,
          };
        }
        args = ['--check', userCheck.value, emailCheck.value];
      }

      return executeCheckedToolkitScript({
        executor,
        targetId,
        scriptName: 'v-mail-forward-policy',
        args,
        longRunning: false,
        supportsJson: selectedMode === 'audit',
      });
    },
  );

  server.registerTool(
    'hestia_fail2ban_status',
    {
      title: 'Fail2Ban Email Hardening Status (Toolkit)',
      description: 'Run v-optimize-fail2ban --status (read-only) if installed.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      annotations: TOOLKIT_READ_ANNOTATIONS,
    },
    async ({ targetId }) =>
      executeCheckedToolkitScript({
        executor,
        targetId,
        scriptName: 'v-optimize-fail2ban',
        args: ['--status'],
        longRunning: false,
      }),
  );

  server.registerTool(
    'hestia_restic_status',
    {
      title: 'Restic Manager Status (Toolkit)',
      description: 'Run v-restic-manager --status (read-only) if installed.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      annotations: TOOLKIT_READ_ANNOTATIONS,
    },
    async ({ targetId }) =>
      executeCheckedToolkitScript({
        executor,
        targetId,
        scriptName: 'v-restic-manager',
        args: ['--status'],
        longRunning: true,
      }),
  );

  server.registerTool(
    'hestia_harden_status',
    {
      title: 'Server Hardening Pillars Status (Toolkit)',
      description: 'Run v-harden-server --status (read-only 6-pillar check) if installed.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      annotations: TOOLKIT_READ_ANNOTATIONS,
    },
    async ({ targetId }) =>
      executeCheckedToolkitScript({
        executor,
        targetId,
        scriptName: 'v-harden-server',
        args: ['--status'],
        longRunning: false,
      }),
  );
}

export const WRITE_TOOLKIT_TOOL_COUNT = 1;
export const SYSTEM_TOOLKIT_TOOL_COUNT = 2;

export function countToolkitMutationTools(caps: EffectiveSurfaceCapabilities): number {
  return (
    (caps.allowWrite ? WRITE_TOOLKIT_TOOL_COUNT : 0) +
    (caps.allowSystem ? SYSTEM_TOOLKIT_TOOL_COUNT : 0)
  );
}

/**
 * Registers write and system-tier companion toolkit mutation wrappers only when
 * explicitly opted in by target policy (fail-closed by default, SSH-only).
 */
export function registerUsefulMutationTools(
  server: McpServer,
  registry: TargetRegistry,
  executor: HestiaExecutor,
): void {
  const caps = registry.getEffectiveSurfaceCapabilities();

  if (caps.allowWrite) {
    server.registerTool(
      'hestia_fix_web_permissions',
      {
        title: 'Fix Web Domain Permissions (Toolkit)',
        description:
          'Run v-fix-web-permissions for a single HestiaCP user (and optional domain) in audit, dry, or apply mode. Requires HESTIACP_ALLOW_WRITE=true and SSH transport.',
        inputSchema: z.object({
          user: z
            .string()
            .min(1)
            .max(64)
            .describe('Required HestiaCP account username (global --all mode is disallowed).'),
          domain: z
            .string()
            .max(255)
            .optional()
            .describe('Optional domain owned by the user.'),
          mode: z
            .enum(['audit', 'dry', 'apply'])
            .optional()
            .describe('Execution mode: "audit" (--audit), "dry" (--dry, default), or "apply" (applies fixes).'),
          cms: z
            .enum(ALLOWED_CMS_PRESETS)
            .optional()
            .describe('Optional CMS preset override (--wordpress, --laravel, --drupal, --joomla, --magento, --prestashop, --opencart, --symfony, --generic).'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: TOOLKIT_WRITE_ANNOTATIONS,
      },
      async ({ user, domain, mode, cms, dryRun, targetId }) => {
        const userCheck = validateArgValue('user', user);
        if (!userCheck.ok) {
          return {
            content: [{ type: 'text', text: userCheck.error }],
            structuredContent: {
              ok: false,
              reasonCode: 'INVALID_ARGUMENTS',
              reason: userCheck.error,
            },
            isError: true,
          };
        }

        const args: string[] = [userCheck.value];

        if (domain !== undefined) {
          const domainCheck = validateArgValue('domain', domain);
          if (!domainCheck.ok || domainCheck.value.startsWith('*.')) {
            const msg = domainCheck.ok
              ? 'Wildcard domains are not allowed for v-fix-web-permissions.'
              : domainCheck.error;
            return {
              content: [{ type: 'text', text: msg }],
              structuredContent: {
                ok: false,
                reasonCode: 'INVALID_ARGUMENTS',
                reason: msg,
              },
              isError: true,
            };
          }
          args.push(domainCheck.value);
        }

        const effectiveMode = mode ?? 'dry';
        if (effectiveMode === 'audit') {
          args.push('--audit');
        } else if (effectiveMode === 'dry') {
          args.push('--dry');
        }

        if (cms !== undefined) {
          if (!ALLOWED_CMS_PRESETS.includes(cms)) {
            const msg = `Disallowed CMS preset: ${String(cms)}`;
            return {
              content: [{ type: 'text', text: msg }],
              structuredContent: {
                ok: false,
                reasonCode: 'INVALID_ARGUMENTS',
                reason: msg,
              },
              isError: true,
            };
          }
          args.push(`--${cms}`);
        }

        return executor.executeToolkitMutation({
          targetId,
          scriptName: 'v-fix-web-permissions',
          args,
          risk: 'write',
          longRunning: true,
          dryRun,
        });
      },
    );
  }

  if (caps.allowSystem) {
    server.registerTool(
      'hestia_clean_garbage',
      {
        title: 'Clean System Garbage & Old Logs (Toolkit)',
        description:
          'Run v-clean-garbage over SSH to clean expired temporary files and rotated logs. Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          forceNotification: z
            .boolean()
            .optional()
            .describe('Pass --force-notification to send a summary notification.'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: TOOLKIT_SYSTEM_ANNOTATIONS,
      },
      async ({ forceNotification, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.executeToolkitMutation({
          targetId,
          scriptName: 'v-clean-garbage',
          args: forceNotification ? ['--force-notification'] : [],
          risk: 'system',
          longRunning: true,
          dryRun,
          confirm,
          confirmationToken,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_harden_heal',
      {
        title: 'Heal Server Hardening Pillars (Toolkit)',
        description:
          'Run v-harden-server --cron-heal over SSH to synchronize IPv6, Fail2Ban, Nginx hardening, and CrowdSec SSH rules. Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: TOOLKIT_SYSTEM_ANNOTATIONS,
      },
      async ({ dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.executeToolkitMutation({
          targetId,
          scriptName: 'v-harden-server',
          args: ['--cron-heal'],
          risk: 'system',
          longRunning: false,
          dryRun,
          confirm,
          confirmationToken,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );
  }
}
