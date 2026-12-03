import type { CallToolResult, McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { redactError } from '../../security/redact.js';
import { validateArgValue } from '../../security/validators.js';
import type { HestiaExecutor } from '../executor.js';
import type { ToolkitScriptName } from './catalog.js';
import { detectToolkitCapabilities } from './detect.js';

const TOOLKIT_READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

const targetIdField = z
  .string()
  .min(1)
  .max(64)
  .optional()
  .describe('Configured target identifier (defaults to "default").');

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
