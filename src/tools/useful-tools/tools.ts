import type {
  CallToolResult,
  McpServer,
  ServerContext,
  ToolAnnotations,
} from '@modelcontextprotocol/server';
import { z } from 'zod';
import type {
  EffectiveSurfaceCapabilities,
  TargetRegistry,
} from '../../config/target-registry.js';
import { ConfirmationManager } from '../../security/confirmation.js';
import { redactError, redactText } from '../../security/redact.js';
import { validateArgValue } from '../../security/validators.js';
import {
  HESTIACP_TOOLKIT_INSTALL_DIR,
  HESTIACP_TOOLKIT_REPO_URL,
  validateToolkitGitRef,
} from '../../transport/ssh/host-commands.js';
import { OPS_PROBE_IDS, registerOpsProbes } from '../../transport/ssh/ops-probes.js';
import { getCurrentAbortSignal, runWithAbortSignal } from '../../transport/ssh/semaphore.js';
import { HOST_TOOLKIT_MANAGE_ACTIONS } from '../../transport/types.js';
import type { HestiaExecutor } from '../executor.js';
import { executeHostMutationWithGates } from '../host-ops.js';
import { buildExecutorMcpContext, reportToolProgress } from '../mcp-context.js';
import {
  invalidArgsResult,
  parseMarkerSections,
  sshRequiredResult,
  wrapUntrustedOutput,
} from '../shared.js';
import type { ToolkitScriptName } from './catalog.js';
import { detectToolkitCapabilities, type ToolkitDetectionResult } from './detect.js';

registerOpsProbes();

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

const RESTIC_SNAPSHOT_REGEX = /^(?:latest|[a-f0-9]{8,64})$/i;

function invalidToolkitArgs(reason: string): CallToolResult {
  return {
    content: [{ type: 'text', text: reason }],
    structuredContent: { ok: false, reasonCode: 'INVALID_ARGUMENTS', reason },
    isError: true,
  };
}

function validateToolkitIp(ip: string, allowCidr: boolean): { readonly ok: true; readonly value: string } | { readonly ok: false; readonly error: CallToolResult } {
  const ipCheck = validateArgValue('ip', ip);
  if (!ipCheck.ok) {
    return { ok: false, error: invalidToolkitArgs(ipCheck.error) };
  }
  if (!allowCidr && ipCheck.value.includes('/')) {
    return { ok: false, error: invalidToolkitArgs('CIDR notation is not allowed; provide a single IP address.') };
  }
  return { ok: true, value: ipCheck.value };
}

const ALLOWED_CMS_PRESETS = [
  'wordpress',
  'drupal',
  'joomla',
  'laravel',
  'symfony',
  'magento',
  'opencart',
  'prestashop',
  'static',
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
  readonly ctx?: ServerContext;
  readonly targetId?: string;
  readonly scriptName: ToolkitScriptName;
  readonly args: readonly string[];
  readonly longRunning: boolean;
  readonly supportsJson?: boolean;
  readonly allowedExitCodes?: readonly number[];
  readonly classifyExitCode?: (exitCode: number) => string | undefined;
  readonly requireCapability?: (
    detection: ToolkitDetectionResult,
    targetId: string,
  ) => CallToolResult | undefined;
}): Promise<CallToolResult> {
  const {
    executor,
    ctx,
    targetId,
    scriptName,
    args,
    longRunning,
    supportsJson = false,
    allowedExitCodes,
    classifyExitCode,
    requireCapability,
  } = options;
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
      const reason = `Companion script "${scriptName}" is not installed in ${binDir} on target "${target.id}". Install webxtekstudio/hestiacp-toolkit on the host to enable this tool.`;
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

    if (requireCapability) {
      const capError = requireCapability(detection, target.id);
      if (capError) {
        return capError;
      }
    }

    await reportToolProgress(ctx, 0, 1, `Running ${scriptName} on target ${target.id}`, secrets);
    const timeoutMs = longRunning ? target.policy.longRunningTimeoutMs : target.policy.timeoutMs;
    const result = await transport.executeToolkitCommand({
      targetId: target.id,
      scriptName,
      args,
      timeoutMs,
      maxOutputBytes: target.policy.maxOutputBytes,
    });
    await reportToolProgress(
      ctx,
      1,
      1,
      `Completed ${scriptName} on target ${target.id} (exit=${result.exitCode})`,
      secrets,
    );
    const isAllowedSemanticExit =
      result.exitCode === 0 || (allowedExitCodes?.includes(result.exitCode) ?? false);
    const effectiveResult =
      isAllowedSemanticExit && !result.ok ? { ...result, ok: true } : result;
    const formatted = executor.formatExternalResult({
      result: effectiveResult,
      secrets,
      maxOutputBytes: target.policy.maxOutputBytes,
      detectedVersion,
      versionDriftWarning,
      supportsJson,
    });
    const policyOutcome = isAllowedSemanticExit ? classifyExitCode?.(result.exitCode) : undefined;
    if (policyOutcome) {
      return {
        ...formatted,
        content: [
          { type: 'text', text: `Policy outcome: ${policyOutcome} (exit code ${result.exitCode})` },
          ...(formatted.content ?? []),
        ],
        structuredContent: {
          ...(formatted.structuredContent ?? {}),
          policyOutcome,
        },
      };
    }
    return formatted;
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

export const USEFUL_TOOLS_COUNT = 11;

/**
 * Registers status detection and read-only wrappers for webxtekstudio/hestiacp-toolkit.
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
        'Detect installed webxtekstudio/hestiacp-toolkit scripts, HestiaCP version, APT holds, and version-gate hold state on the target.',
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
          ...(detection.toolkitRepoPath !== undefined
            ? [
                `Toolkit Repo Checkout: ${detection.toolkitRepoPath} (HEAD=${detection.toolkitGitHead ?? 'unknown'}, manifest=${detection.hasToolkitManifest ? 'yes' : 'no'})`,
              ]
            : detection.hasToolkitManifest !== undefined
              ? [
                  `Toolkit Repo Checkout: none (manifest=${detection.hasToolkitManifest ? 'yes' : 'no'})`,
                ]
              : []),
          ...(detection.cronFilePresent !== undefined
            ? [
                `Toolkit Cron File (/etc/cron.d/hestiacp-custom): ${detection.cronFilePresent ? 'present' : 'absent'}`,
              ]
            : []),
          ...(detection.installedHooks !== undefined
            ? [
                `Installed Backup Hooks (${detection.installedHooks.length}): ${detection.installedHooks.join(', ') || 'none'}`,
              ]
            : []),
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
    async ({ quiet, targetId }, ctx) =>
      executeCheckedToolkitScript({
        executor,
        ctx,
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
        'Run read-only v-security-audit system, backend, or frontend checks (never runs offensive --pentest mode).',
      inputSchema: z.object({
        layer: z
          .enum(['system', 'backend', 'frontend'])
          .optional()
          .describe('Audit layer ("system", "backend", or "frontend", default "system").'),
        user: z
          .string()
          .max(64)
          .optional()
          .describe('HestiaCP user (optional for "backend", or target for "frontend" when domain is omitted).'),
        domain: z
          .string()
          .max(255)
          .optional()
          .describe('Domain name (for "backend" when user is set, or "frontend" as https://<domain>).'),
        json: z.boolean().optional().describe('Request JSON output (--json, default true).'),
        quiet: z.boolean().optional().describe('Pass --quiet to show only FAIL and CRITICAL findings.'),
        verbose: z.boolean().optional().describe('Pass --verbose to include all PASS checks.'),
        skipSsl: z.boolean().optional().describe('Pass --skip-ssl.'),
        skipMalware: z.boolean().optional().describe('Pass --skip-malware.'),
        targetId: targetIdField,
      }),
      annotations: TOOLKIT_READ_ANNOTATIONS,
    },
    async ({ layer, user, domain, json, quiet, verbose, skipSsl, skipMalware, targetId }, ctx) => {
      const selectedLayer = layer ?? 'system';
      const args: string[] = [];

      if (selectedLayer === 'frontend') {
        args.push('--frontend');
        if (domain !== undefined) {
          const domainCheck = validateArgValue('domain', domain);
          if (!domainCheck.ok || domainCheck.value.startsWith('*.')) {
            return invalidToolkitArgs(
              domainCheck.ok
                ? 'Wildcard domains are not allowed for frontend security audit.'
                : domainCheck.error,
            );
          }
          args.push(`https://${domainCheck.value}`);
        } else if (user !== undefined) {
          const userCheck = validateArgValue('user', user);
          if (!userCheck.ok) {
            return invalidToolkitArgs(userCheck.error);
          }
          args.push(userCheck.value);
        } else {
          return invalidToolkitArgs('layer="frontend" requires either domain or user.');
        }
      } else if (selectedLayer === 'backend') {
        args.push('--backend');
        if (user !== undefined) {
          const userCheck = validateArgValue('user', user);
          if (!userCheck.ok) {
            return invalidToolkitArgs(userCheck.error);
          }
          args.push(userCheck.value);
          if (domain !== undefined) {
            const domainCheck = validateArgValue('domain', domain);
            if (!domainCheck.ok) {
              return invalidToolkitArgs(domainCheck.error);
            }
            args.push(domainCheck.value);
          }
        } else if (domain !== undefined) {
          return invalidToolkitArgs('domain requires layer="backend" and user.');
        }
      } else {
        args.push('--system');
        if (domain !== undefined) {
          return invalidToolkitArgs('domain requires layer="backend" (with user) or layer="frontend".');
        }
      }

      if (json ?? true) args.push('--json');
      if (quiet) args.push('--quiet');
      if (verbose) args.push('--verbose');
      if (skipSsl) args.push('--skip-ssl');
      if (skipMalware) args.push('--skip-malware');

      return executeCheckedToolkitScript({
        executor,
        ctx,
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
      description:
        'Run the companion toolkit v-system-report --no-email script over SSH for a broad single-shot host and panel summary with email sending suppressed (if webxtekstudio/hestiacp-toolkit is installed). Use when you want the toolkit native full-host text report; prefer hestia_get_system_overview for basic panel metadata without the toolkit, or hestia_deep_host_diagnostics for structured kernel, PSI, inode, and OOM telemetry. Returns { ok, targetId, transport, command, exitCode, rawOutput, truncated, durationMs }.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      annotations: TOOLKIT_READ_ANNOTATIONS,
    },
    async ({ targetId }, ctx) =>
      executeCheckedToolkitScript({
        executor,
        ctx,
        targetId,
        scriptName: 'v-system-report',
        args: ['--no-email'],
        longRunning: true,
        requireCapability: (detection, resolvedTargetId) => {
          if (detection.systemReportNoEmailSupported === true) {
            return undefined;
          }
          const detail =
            detection.systemReportNoEmailSupported === false
              ? 'Installed v-system-report does not support --no-email and would send email by default.'
              : 'Unable to verify that installed v-system-report supports --no-email.';
          const reason = `${detail} Upgrade webxtekstudio/hestiacp-toolkit (>= v1.1.2) on target "${resolvedTargetId}" before running hestia_system_report.`;
          return {
            content: [{ type: 'text', text: reason }],
            structuredContent: {
              ok: false,
              targetId: resolvedTargetId,
              script: 'v-system-report',
              reasonCode: 'TOOLKIT_UPGRADE_REQUIRED',
              reason,
              ...(detection.systemReportNoEmailSupported !== undefined
                ? { systemReportNoEmailSupported: detection.systemReportNoEmailSupported }
                : {}),
            },
            isError: true,
          };
        },
      }),
  );

  server.registerTool(
    'hestia_mail_forward_audit',
    {
      title: 'Mail Forward Policy Check/Audit (Toolkit)',
      description:
        'Run the companion toolkit v-mail-forward-policy script over SSH in read-only mode ("status", "audit", or "check" for a user/email forward pair) to enforce external mail forwarding policy. Use when auditing or checking toolkit-managed outbound mail forward rules; prefer hestia_list_mail_accounts or hestia_get_mail_account to inspect HestiaCP mailbox aliases, or hestia_mail_deliverability_audit for SPF/DKIM/DMARC/DNSBL checks. Returns { ok, targetId, exitCode, policyOutcome ("no_external_forwards" | "external_forwards_found" | "allowed" | "blocked" | "healthy"), data (when mode="audit") or rawOutput }.',
      inputSchema: z.object({
        mode: z.enum(['status', 'audit', 'check']).optional().describe('Inspection mode (default "audit").'),
        user: z.string().max(64).optional().describe('Required when mode="check": HestiaCP username.'),
        email: z.string().max(254).optional().describe('Required when mode="check": forward target email.'),
        targetId: targetIdField,
      }),
      annotations: TOOLKIT_READ_ANNOTATIONS,
    },
    async ({ mode, user, email, targetId }, ctx) => {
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

      const allowedExitCodes =
        selectedMode === 'audit' ? [0, 2] : selectedMode === 'check' ? [0, 1] : [0];
      const classifyExitCode = (exitCode: number): string | undefined => {
        if (selectedMode === 'audit') {
          if (exitCode === 0) return 'no_external_forwards';
          if (exitCode === 2) return 'external_forwards_found';
          return undefined;
        }
        if (selectedMode === 'check') {
          if (exitCode === 0) return 'allowed';
          if (exitCode === 1) return 'blocked';
          return undefined;
        }
        return exitCode === 0 ? 'healthy' : undefined;
      };

      return executeCheckedToolkitScript({
        executor,
        ctx,
        targetId,
        scriptName: 'v-mail-forward-policy',
        args,
        longRunning: false,
        supportsJson: selectedMode === 'audit',
        allowedExitCodes,
        classifyExitCode,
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
    async ({ targetId }, ctx) =>
      executeCheckedToolkitScript({
        executor,
        ctx,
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
      description:
        'Run the companion toolkit v-restic-manager --status script over SSH to inspect Restic repository configuration, lock state, and recent snapshot summary (if webxtekstudio/hestiacp-toolkit is installed). Use when checking toolkit-managed Restic repository health; prefer hestia_list_restic_backups for HestiaCP per-user Restic snapshots, hestia_list_backups for classic tar archives, or hestia_backup_freshness for cross-backend backup age auditing without the toolkit. Returns { ok, targetId, transport, command, exitCode, rawOutput, truncated, durationMs }.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      annotations: TOOLKIT_READ_ANNOTATIONS,
    },
    async ({ targetId }, ctx) =>
      executeCheckedToolkitScript({
        executor,
        ctx,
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
    async ({ targetId }, ctx) =>
      executeCheckedToolkitScript({
        executor,
        ctx,
        targetId,
        scriptName: 'v-harden-server',
        args: ['--status'],
        longRunning: false,
      }),
  );

  server.registerTool(
    'hestia_backup_verify_status',
    {
      title: 'Read Backup Verification Status File (Toolkit)',
      description:
        'Read and parse /var/log/hestia/backup-verify.status generated by v-verify-backups over SSH (read-only).',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      annotations: TOOLKIT_READ_ANNOTATIONS,
    },
    async ({ targetId }) => {
      const resolved = await executor.resolveTargetTransport(
        targetId,
        'hestia_backup_verify_status',
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.runStaticHealthCheck) {
        const reason =
          'Reading /var/log/hestia/backup-verify.status requires an SSH target transport.';
        return {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            reasonCode: 'SSH_TRANSPORT_REQUIRED',
            reason,
          },
          isError: true,
        };
      }

      try {
        const res = await transport.runStaticHealthCheck({
          targetId: target.id,
          checkId: 'toolkit_backup_verify_status',
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: 16_384,
        });

        const cleaned = redactText(res.stdout, secrets).trim();
        if (cleaned.length === 0) {
          return {
            content: [
              {
                type: 'text',
                text: `Backup Verify Status (${target.id}): /var/log/hestia/backup-verify.status is absent or empty.`,
              },
            ],
            structuredContent: {
              ok: true,
              targetId: target.id,
              available: false,
              status: null,
              fields: {},
              details: [],
              detectedVersion,
              ...(versionDriftWarning ? { versionDriftWarning } : {}),
            },
          };
        }

        const fields: Record<string, string> = {};
        const details: string[] = [];
        for (const rawLine of cleaned.split(/\r?\n/)) {
          const line = rawLine.trim();
          if (!line) continue;
          const eqIdx = line.indexOf('=');
          if (eqIdx > 0 && !line.includes(' ')) {
            const key = line.slice(0, eqIdx).trim();
            const val = line.slice(eqIdx + 1).trim();
            fields[key] = val;
          } else {
            details.push(line);
          }
        }

        const parseOptionalInt = (key: string): number | null => {
          const val = fields[key];
          return val && /^\d+$/.test(val) ? Number.parseInt(val, 10) : null;
        };

        const status = fields['status'] ?? null;
        const checkedAt = fields['checked_at'] ?? null;
        const backend = fields['backend'] ?? null;

        return {
          content: [
            {
              type: 'text',
              text: [
                `Backup Verify Status (${target.id}): status=${status ?? 'unknown'}, backend=${backend ?? 'unknown'}, checkedAt=${checkedAt ?? 'unknown'}`,
                `Users: active=${fields['active_users'] ?? 'unknown'}, verified=${fields['verified_users'] ?? 'unknown'}, pending=${fields['pending_users'] ?? 'unknown'}, failed=${fields['failed_users'] ?? 'unknown'}`,
              ].join('\n'),
            },
          ],
          structuredContent: {
            ok: res.ok,
            targetId: target.id,
            available: true,
            status,
            checkedAt,
            backend,
            resticEnabled: fields['restic_enabled'] === 'yes',
            activeUsers: parseOptionalInt('active_users'),
            verifiedUsers: parseOptionalInt('verified_users'),
            pendingUsers: parseOptionalInt('pending_users'),
            failedUsers: parseOptionalInt('failed_users'),
            totalBytes: parseOptionalInt('total_bytes'),
            fields,
            details,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          ...(res.ok ? {} : { isError: true }),
        };
      } catch (error) {
        const reason = redactError(error, secrets);
        return {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            reasonCode: 'TRANSPORT_ERROR',
            reason,
          },
          isError: true,
        };
      }
    },
  );

  server.registerTool(
    'hestia_backup_retention_preview',
    {
      title: 'Preview Backup Retention Pruning (Toolkit)',
      description:
        'Run read-only v-prune-backups --dry-run over SSH (optionally scoped to one HestiaCP user) to preview backups eligible for retention pruning.',
      inputSchema: z.object({
        user: z
          .string()
          .min(1)
          .max(64)
          .optional()
          .describe('Optional HestiaCP username to scope the retention preview.'),
        targetId: targetIdField,
      }),
      annotations: TOOLKIT_READ_ANNOTATIONS,
    },
    async ({ user, targetId }, ctx) => {
      let validatedUser: string | undefined;
      if (user !== undefined) {
        const userCheck = validateArgValue('user', user);
        if (!userCheck.ok) {
          return invalidToolkitArgs(userCheck.error);
        }
        validatedUser = userCheck.value;
      }

      return executeCheckedToolkitScript({
        executor,
        ctx,
        targetId,
        scriptName: 'v-prune-backups',
        args: [...(validatedUser ? [validatedUser] : []), '--dry-run'],
        longRunning: true,
      });
    },
  );

  server.registerTool(
    'hestia_exim_limit_status',
    {
      title: 'Inspect Exim4 Rate-Limit & Size Policy Status',
      description:
        'Inspect /etc/exim4/exim4.conf.template rate-limit markers, live exim -bP message_size_limit, Exim limit monitor cron presence, and v-add-exim-limit toolkit availability over SSH.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      annotations: TOOLKIT_READ_ANNOTATIONS,
    },
    async ({ targetId }) => {
      const resolved = await executor.resolveTargetTransport(
        targetId,
        'hestia_exim_limit_status',
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.executeRegisteredProbe) {
        return sshRequiredResult(
          target.id,
          'Inspecting Exim4 rate-limit status requires an SSH target transport.',
        );
      }

      try {
        const res = await transport.executeRegisteredProbe({
          targetId: target.id,
          probeId: OPS_PROBE_IDS.eximLimitStatus,
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: 65_536,
        });

        const sections = parseMarkerSections(
          redactText(res.stdout, secrets),
          /^---([A-Z0-9_]+)---$/,
        );
        const templateLines = (sections['TEMPLATE'] ?? [])
          .map((l) => l.trim())
          .filter((l) => l.length > 0);
        const templateExists = templateLines.some((l) => l === 'TEMPLATE_EXISTS=yes');
        const templateMarkers = templateLines.filter((l) => !l.startsWith('TEMPLATE_EXISTS='));

        const sizeLine = (sections['MESSAGE_SIZE_LIMIT'] ?? [])
          .map((l) => l.trim())
          .find((l) => l.length > 0);
        const messageSizeLimit =
          sizeLine && sizeLine !== 'EXIM_BP_UNAVAILABLE'
            ? sizeLine.replace(/^message_size_limit\s*=\s*/i, '').trim()
            : null;

        const cronFiles = (sections['CRON'] ?? [])
          .map((l) => l.trim())
          .filter((l) => l.length > 0);
        const toolkitLine = (sections['TOOLKIT'] ?? [])
          .map((l) => l.trim())
          .find((l) => l.startsWith('TOOLKIT_EXIM_LIMIT='));
        const toolkitEximLimitInstalled = toolkitLine === 'TOOLKIT_EXIM_LIMIT=1';

        const textLines: string[] = [];
        if (versionDriftWarning) {
          textLines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        textLines.push(
          `Exim Limit Status (${target.id}): templateExists=${templateExists}, markers=${templateMarkers.length}, messageSizeLimit=${messageSizeLimit ?? 'unavailable'}, cronFiles=${cronFiles.length}, toolkitInstalled=${toolkitEximLimitInstalled}.`,
        );
        if (templateMarkers.length > 0) {
          textLines.push(wrapUntrustedOutput('exim4-template-markers', templateMarkers.join('\n')));
        }

        return {
          content: [{ type: 'text', text: textLines.join('\n\n') }],
          structuredContent: {
            ok: res.ok,
            targetId: target.id,
            templateExists,
            templateMarkers,
            messageSizeLimit,
            cronFiles,
            cronConfigured: cronFiles.length > 0,
            toolkitEximLimitInstalled,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          ...(res.ok ? {} : { isError: true }),
        };
      } catch (error) {
        const reason = redactError(error, secrets);
        return {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            reasonCode: 'TRANSPORT_ERROR',
            reason,
          },
          isError: true,
        };
      }
    },
  );
}

export const WRITE_TOOLKIT_TOOL_COUNT = 2;
export const DESTRUCTIVE_TOOLKIT_TOOL_COUNT = 1;
export const SYSTEM_TOOLKIT_TOOL_COUNT = 13;

export function countToolkitMutationTools(caps: EffectiveSurfaceCapabilities): number {
  return (
    (caps.allowWrite ? WRITE_TOOLKIT_TOOL_COUNT : 0) +
    (caps.allowDestructive ? DESTRUCTIVE_TOOLKIT_TOOL_COUNT : 0) +
    (caps.allowSystem
      ? caps.allowWrite
        ? SYSTEM_TOOLKIT_TOOL_COUNT
        : SYSTEM_TOOLKIT_TOOL_COUNT - 1
      : 0)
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
  confirmationManager: ConfirmationManager = (
    executor as { readonly confirmations?: ConfirmationManager }
  ).confirmations ?? new ConfirmationManager(),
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
      async ({ user, domain, mode, cms, dryRun, targetId }, ctx) => {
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
        let validatedDomain: string | undefined;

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
          validatedDomain = domainCheck.value;
          args.push(validatedDomain);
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
          scope: {
            user: userCheck.value,
            ...(validatedDomain !== undefined ? { domain: validatedDomain } : {}),
            globalAllUsers: !userCheck.value,
          },
          longRunning: true,
          dryRun,
          mcpContext: buildExecutorMcpContext(server, ctx),
        });
      },
    );

    server.registerTool(
      'hestia_restic_export_tar',
      {
        title: 'Export Restic Snapshot as HestiaCP Tar (Toolkit)',
        description:
          'Run v-restic-manager --export-tar <user> [snapshot] [--no-register] over SSH to reconstruct a HestiaCP backup tar archive. Requires HESTIACP_ALLOW_WRITE=true.',
        inputSchema: z.object({
          user: z.string().min(1).max(64).describe('HestiaCP account username.'),
          snapshot: z
            .string()
            .min(6)
            .max(64)
            .optional()
            .describe('Restic snapshot ID ("latest" or 8-64 hex characters, default "latest").'),
          noRegister: z
            .boolean()
            .optional()
            .describe('Pass --no-register to skip adding the exported archive to backup.conf.'),
          dryRun: dryRunField,
          targetId: targetIdField,
        }),
        annotations: TOOLKIT_WRITE_ANNOTATIONS,
      },
      async ({ user, snapshot, noRegister, dryRun, targetId }, ctx) => {
        const userCheck = validateArgValue('user', user);
        if (!userCheck.ok) {
          return invalidToolkitArgs(userCheck.error);
        }

        const effectiveSnapshot = snapshot ?? 'latest';
        if (!RESTIC_SNAPSHOT_REGEX.test(effectiveSnapshot)) {
          return invalidToolkitArgs(
            'Invalid snapshot identifier: expected "latest" or 8-64 hexadecimal characters.',
          );
        }

        const args = [
          '--export-tar',
          userCheck.value,
          effectiveSnapshot,
          ...(noRegister ? ['--no-register'] : []),
        ];

        return executor.executeToolkitMutation({
          targetId,
          scriptName: 'v-restic-manager',
          args,
          risk: 'write',
          scope: {
            user: userCheck.value,
          },
          longRunning: true,
          dryRun,
          mcpContext: buildExecutorMcpContext(server, ctx),
        });
      },
    );
  }

  if (caps.allowDestructive) {
    server.registerTool(
      'hestia_backup_retention_apply',
      {
        title: 'Apply Backup Retention Pruning (Toolkit)',
        description:
          'Run v-prune-backups --apply over SSH (optionally scoped to one HestiaCP user). Requires HESTIACP_ALLOW_DESTRUCTIVE=true and human confirmation (or dryRun=true).',
        inputSchema: z.object({
          user: z
            .string()
            .min(1)
            .max(64)
            .optional()
            .describe('Optional HestiaCP username to scope backup pruning.'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: TOOLKIT_SYSTEM_ANNOTATIONS,
      },
      async ({ user, dryRun, confirm, confirmationToken, targetId }, ctx) => {
        let validatedUser: string | undefined;
        if (user !== undefined) {
          const userCheck = validateArgValue('user', user);
          if (!userCheck.ok) {
            return invalidToolkitArgs(userCheck.error);
          }
          validatedUser = userCheck.value;
        }

        const args = [...(validatedUser ? [validatedUser] : []), '--apply'];

        return executor.executeToolkitMutation({
          targetId,
          scriptName: 'v-prune-backups',
          args,
          risk: 'destructive',
          scope: {
            ...(validatedUser !== undefined ? { user: validatedUser } : {}),
            globalAllUsers: !validatedUser,
          },
          longRunning: true,
          dryRun,
          confirm,
          confirmationToken,
          mcpContext: buildExecutorMcpContext(server, ctx),
        });
      },
    );
  }

  if (caps.allowSystem) {
    const registerZeroArgSystemTool = (options: {
      readonly name: string;
      readonly title: string;
      readonly description: string;
      readonly scriptName: ToolkitScriptName;
      readonly args: readonly string[];
      readonly longRunning: boolean;
    }) => {
      server.registerTool(
        options.name,
        {
          title: options.title,
          description: options.description,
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
            scriptName: options.scriptName,
            args: options.args,
            risk: 'system',
            longRunning: options.longRunning,
            dryRun,
            confirm,
            confirmationToken,
            mcpContext: buildExecutorMcpContext(server, ctx),
          }),
      );
    };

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

    registerZeroArgSystemTool({
      name: 'hestia_harden_heal',
      title: 'Heal Server Hardening Pillars (Toolkit)',
      description:
        'Run v-harden-server --cron-heal over SSH to synchronize IPv6, Fail2Ban, Nginx hardening, and CrowdSec SSH rules. Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
      scriptName: 'v-harden-server',
      args: ['--cron-heal'],
      longRunning: false,
    });

    server.registerTool(
      'hestia_harden_apply',
      {
        title: 'Apply Server Hardening Profile (Toolkit)',
        description:
          'Run v-harden-server (--apply, --crowdsec, or --all) over SSH with optional --dry-run flag. Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          profile: z
            .enum(['base', 'crowdsec', 'all'])
            .optional()
            .describe('Hardening profile: "base" (--apply, default), "crowdsec" (--crowdsec), or "all" (--all).'),
          scriptDryRun: z
            .boolean()
            .optional()
            .describe('Pass --dry-run to v-harden-server to preview changes on the host without modifying files.'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: TOOLKIT_SYSTEM_ANNOTATIONS,
      },
      async ({ profile, scriptDryRun, dryRun, confirm, confirmationToken, targetId }, ctx) => {
        const selected = profile ?? 'base';
        const flag =
          selected === 'all' ? '--all' : selected === 'crowdsec' ? '--crowdsec' : '--apply';
        const args = [flag, ...(scriptDryRun ? ['--dry-run'] : [])];

        return executor.executeToolkitMutation({
          targetId,
          scriptName: 'v-harden-server',
          args,
          risk: 'system',
          longRunning: true,
          dryRun,
          confirm,
          confirmationToken,
          mcpContext: buildExecutorMcpContext(server, ctx),
        });
      },
    );

    server.registerTool(
      'hestia_harden_unban',
      {
        title: 'Unban IP Across Hardening Layers (Toolkit)',
        description:
          'Run v-harden-server --unban <ip> over SSH to unban an IP from CrowdSec, HestiaCP firewall, and Fail2Ban. Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          ip: z.string().min(1).max(64).describe('Single canonical IPv4 or IPv6 address to unban.'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: TOOLKIT_SYSTEM_ANNOTATIONS,
      },
      async ({ ip, dryRun, confirm, confirmationToken, targetId }, ctx) => {
        const ipCheck = validateToolkitIp(ip, false);
        if (!ipCheck.ok) {
          return ipCheck.error;
        }
        return executor.executeToolkitMutation({
          targetId,
          scriptName: 'v-harden-server',
          args: ['--unban', ipCheck.value],
          risk: 'system',
          longRunning: false,
          dryRun,
          confirm,
          confirmationToken,
          mcpContext: buildExecutorMcpContext(server, ctx),
        });
      },
    );

    server.registerTool(
      'hestia_harden_whitelist',
      {
        title: 'Whitelist IP or CIDR Across Hardening Layers (Toolkit)',
        description:
          'Run v-harden-server --whitelist <cidr> over SSH to whitelist an IP or CIDR across CrowdSec and Fail2Ban. Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          cidr: z.string().min(1).max(64).describe('Canonical IPv4, IPv6, or CIDR address to whitelist.'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: TOOLKIT_SYSTEM_ANNOTATIONS,
      },
      async ({ cidr, dryRun, confirm, confirmationToken, targetId }, ctx) => {
        const cidrCheck = validateToolkitIp(cidr, true);
        if (!cidrCheck.ok) {
          return cidrCheck.error;
        }
        return executor.executeToolkitMutation({
          targetId,
          scriptName: 'v-harden-server',
          args: ['--whitelist', cidrCheck.value],
          risk: 'system',
          longRunning: false,
          dryRun,
          confirm,
          confirmationToken,
          mcpContext: buildExecutorMcpContext(server, ctx),
        });
      },
    );

    server.registerTool(
      'hestia_fail2ban_optimize',
      {
        title: 'Optimize Fail2Ban Email Thresholds (Toolkit)',
        description:
          'Run v-optimize-fail2ban over SSH with optional --dry-run flag. Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          scriptDryRun: z
            .boolean()
            .optional()
            .describe('Pass --dry-run to preview Fail2Ban changes without applying.'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: TOOLKIT_SYSTEM_ANNOTATIONS,
      },
      async ({ scriptDryRun, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.executeToolkitMutation({
          targetId,
          scriptName: 'v-optimize-fail2ban',
          args: scriptDryRun ? ['--dry-run'] : [],
          risk: 'system',
          longRunning: false,
          dryRun,
          confirm,
          confirmationToken,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    server.registerTool(
      'hestia_fail2ban_unban',
      {
        title: 'Unban IP From Fail2Ban Email Jails (Toolkit)',
        description:
          'Run v-optimize-fail2ban --unban <ip> over SSH to unban an IP across Dovecot, Exim, and Recidive jails. Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          ip: z.string().min(1).max(64).describe('Single canonical IPv4 or IPv6 address to unban.'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: TOOLKIT_SYSTEM_ANNOTATIONS,
      },
      async ({ ip, dryRun, confirm, confirmationToken, targetId }, ctx) => {
        const ipCheck = validateToolkitIp(ip, false);
        if (!ipCheck.ok) {
          return ipCheck.error;
        }
        return executor.executeToolkitMutation({
          targetId,
          scriptName: 'v-optimize-fail2ban',
          args: ['--unban', ipCheck.value],
          risk: 'system',
          longRunning: false,
          dryRun,
          confirm,
          confirmationToken,
          mcpContext: buildExecutorMcpContext(server, ctx),
        });
      },
    );

    server.registerTool(
      'hestia_logrotate_optimize',
      {
        title: 'Optimize Apache & Nginx Log Rotation (Toolkit)',
        description:
          'Run v-optimize-logrotate over SSH with optional --dry-run and --no-force flags. Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          scriptDryRun: z
            .boolean()
            .optional()
            .describe('Pass --dry-run to preview logrotate changes without applying.'),
          noForce: z
            .boolean()
            .optional()
            .describe('Pass --no-force to skip immediate forced log rotation.'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: TOOLKIT_SYSTEM_ANNOTATIONS,
      },
      async ({ scriptDryRun, noForce, dryRun, confirm, confirmationToken, targetId }, ctx) =>
        executor.executeToolkitMutation({
          targetId,
          scriptName: 'v-optimize-logrotate',
          args: [
            ...(scriptDryRun ? ['--dry-run'] : []),
            ...(noForce ? ['--no-force'] : []),
          ],
          risk: 'system',
          longRunning: false,
          dryRun,
          confirm,
          confirmationToken,
          mcpContext: buildExecutorMcpContext(server, ctx),
        }),
    );

    registerZeroArgSystemTool({
      name: 'hestia_restic_run_daily',
      title: 'Run Daily Restic Backups (Toolkit)',
      description:
        'Run v-restic-manager --run-daily over SSH to create incremental Restic snapshots for active users. Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
      scriptName: 'v-restic-manager',
      args: ['--run-daily'],
      longRunning: true,
    });

    registerZeroArgSystemTool({
      name: 'hestia_patch_nginx_txt_nocache',
      title: 'Patch Nginx .txt No-Cache Rules (Toolkit)',
      description:
        'Run v-patch-nginx-txt-nocache over SSH to prevent static caching of robots.txt and llms.txt. Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
      scriptName: 'v-patch-nginx-txt-nocache',
      args: [],
      longRunning: false,
    });

    registerZeroArgSystemTool({
      name: 'hestia_github_mirror_sync',
      title: 'Run GitHub Mirror Sync (Toolkit)',
      description:
        'Run v-github-mirror over SSH to synchronize configured GitHub mirror repositories. Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
      scriptName: 'v-github-mirror',
      args: [],
      longRunning: true,
    });

    server.registerTool(
      'hestia_exim_limit_apply',
      {
        title: 'Apply Exim4 Outbound Rate & Size Limits (Toolkit)',
        description:
          'Run v-add-exim-limit over SSH to configure Exim4 outbound rate limiting, message_size_limit, and queue monitor cron. Because v-add-exim-limit has no native --dry-run, dryRun=true returns an MCP-side expected diff and backup path preview. Requires HESTIACP_ALLOW_SYSTEM=true and human confirmation.',
        inputSchema: z.object({
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: TOOLKIT_SYSTEM_ANNOTATIONS,
      },
      async ({ dryRun, confirm, confirmationToken, targetId }, ctx) => {
        const result = await executor.executeToolkitMutation({
          targetId,
          scriptName: 'v-add-exim-limit',
          args: [],
          risk: 'system',
          longRunning: false,
          dryRun,
          confirm,
          confirmationToken,
          mcpContext: buildExecutorMcpContext(server, ctx),
        });

        if (
          dryRun &&
          'content' in result &&
          Array.isArray(result.content) &&
          result.structuredContent &&
          (result.structuredContent as Record<string, unknown>)['dryRun'] === true
        ) {
          const backupPath = '/etc/exim4/exim4.conf.template.bak';
          const expectedChanges = [
            'Backup /etc/exim4/exim4.conf.template -> /etc/exim4/exim4.conf.template.bak',
            '+ Configure outbound per-address ratelimit ACL and message_size_limit in /etc/exim4/exim4.conf.template',
            '+ Install Exim queue monitor cron job',
            '+ Reload exim4 service after config update',
          ];
          const existingText: string[] = [];
          for (const item of result.content) {
            if (
              item !== null &&
              typeof item === 'object' &&
              'type' in item &&
              item.type === 'text' &&
              'text' in item &&
              typeof item.text === 'string'
            ) {
              existingText.push(item.text);
            }
          }
          return {
            ...result,
            content: [
              {
                type: 'text',
                text: [
                  ...existingText,
                  `Expected backup path: ${backupPath}`,
                  `Expected changes:\n${expectedChanges.join('\n')}`,
                ].join('\n\n'),
              },
            ],
            structuredContent: {
              ...(result.structuredContent as Record<string, unknown>),
              backupPath,
              expectedChanges,
            },
          };
        }

        return result;
      },
    );
  }

  if (caps.allowWrite && caps.allowSystem) {
    server.registerTool(
      'hestia_toolkit_manage',
      {
        title: 'Manage Companion Toolkit Lifecycle (Install, Update, Verify)',
        description: `Install, update, or verify integrity of webxtekstudio/hestiacp-toolkit strictly from ${HESTIACP_TOOLKIT_REPO_URL} into ${HESTIACP_TOOLKIT_INSTALL_DIR}. Requires HESTIACP_ALLOW_WRITE=true and HESTIACP_ALLOW_SYSTEM=true (Pro/Ultra). Defaults dry_run=true; requires confirm=true when dry_run=false.`,
        inputSchema: z.object({
          action: z
            .enum(HOST_TOOLKIT_MANAGE_ACTIONS)
            .describe('Lifecycle action: "install", "update", or "verify_integrity".'),
          setupCrons: z
            .boolean()
            .optional()
            .describe('Pass --setup-crons to install.sh during install or update (default false).'),
          ref: z
            .string()
            .min(1)
            .max(128)
            .optional()
            .describe('Optional git ref (40-char commit SHA, tag, or branch) to pin install or update.'),
          dry_run: z
            .boolean()
            .optional()
            .describe('Preview without modifying files (default true).'),
          dryRun: dryRunField,
          confirm: confirmField,
          confirmationToken: confirmationTokenField,
          targetId: targetIdField,
        }),
        annotations: TOOLKIT_SYSTEM_ANNOTATIONS,
      },
      async ({ action, setupCrons, ref, dry_run, dryRun, confirm, confirmationToken, targetId }, ctx) => {
        if (dry_run !== undefined && dryRun !== undefined && dry_run !== dryRun) {
          return invalidArgsResult('Conflicting dry_run and dryRun values were supplied.');
        }
        const effectiveDryRun = dry_run ?? dryRun ?? true;

        let validatedRef: string | undefined;
        if (ref !== undefined) {
          try {
            validatedRef = validateToolkitGitRef(ref);
          } catch (err) {
            return invalidArgsResult(
              err instanceof Error ? err.message : 'Invalid toolkit git ref.',
            );
          }
        }

        const rawEnvRef = process.env.HESTIACP_TOOLKIT_GIT_REF?.trim();
        let validatedEnvRef: string | undefined;
        if (rawEnvRef && rawEnvRef.length > 0) {
          try {
            validatedEnvRef = validateToolkitGitRef(rawEnvRef);
          } catch (err) {
            return invalidArgsResult(
              err instanceof Error ? err.message : 'Invalid HESTIACP_TOOLKIT_GIT_REF.',
            );
          }
          if (validatedRef !== undefined && validatedRef !== validatedEnvRef) {
            const reason = `Requested toolkit ref "${validatedRef}" conflicts with operator-pinned HESTIACP_TOOLKIT_GIT_REF ("${validatedEnvRef}").`;
            return {
              content: [{ type: 'text', text: reason }],
              structuredContent: {
                ok: false,
                reasonCode: 'TOOLKIT_REF_PIN_CONFLICT',
                reason,
                repositoryUrl: HESTIACP_TOOLKIT_REPO_URL,
                installDir: HESTIACP_TOOLKIT_INSTALL_DIR,
              },
              isError: true,
            };
          }
        }

        let resolvedSha: string | undefined;
        if (action === 'install' || action === 'update') {
          const effectiveRef = validatedEnvRef ?? validatedRef;
          if (effectiveRef !== undefined && /^[0-9a-f]{40}$/i.test(effectiveRef)) {
            resolvedSha = effectiveRef.toLowerCase();
          } else {
            const effectiveSignal =
              ctx?.mcpReq?.signal ??
              (ctx as { signal?: AbortSignal } | undefined)?.signal ??
              getCurrentAbortSignal();
            const preResolved = await executor.resolveTargetTransport(
              targetId,
              'hestia_toolkit_manage',
              effectiveSignal,
            );
            if (
              preResolved.ok &&
              preResolved.target.policy.allowWrite &&
              preResolved.target.policy.allowSystem &&
              preResolved.target.transport === 'ssh' &&
              preResolved.target.sshExecMode !== 'sudo'
            ) {
              const { target, transport, secrets } = preResolved;
              if (!transport.executeHostRead) {
                const reason =
                  'Unable to resolve toolkit git ref to an immutable 40-character commit SHA (executeHostRead unavailable). Supply an explicit 40-character commit SHA in ref.';
                return {
                  content: [{ type: 'text', text: reason }],
                  structuredContent: {
                    ok: false,
                    targetId: target.id,
                    reasonCode: 'TOOLKIT_REF_RESOLUTION_FAILED',
                    reason,
                    repositoryUrl: HESTIACP_TOOLKIT_REPO_URL,
                    installDir: HESTIACP_TOOLKIT_INSTALL_DIR,
                  },
                  isError: true,
                };
              }
              try {
                const res = await runWithAbortSignal(effectiveSignal, () =>
                  transport.executeHostRead!({
                    kind: 'toolkit_resolve_ref',
                    targetId: target.id,
                    ...(effectiveRef !== undefined ? { ref: effectiveRef } : {}),
                    timeoutMs: target.policy.timeoutMs,
                    maxOutputBytes: 4_096,
                  }),
                );
                const shaMatch = res.ok
                  ? res.stdout.match(/TOOLKIT_RESOLVED_SHA=([0-9a-f]{40})/i)
                  : null;
                if (!shaMatch?.[1]) {
                  const detail = redactText(
                    res.stderr.trim() || `exit=${res.exitCode}`,
                    secrets,
                  );
                  const reason = `Failed to resolve toolkit ref "${effectiveRef ?? 'HEAD'}" to a concrete 40-character commit SHA (${detail}). Supply an explicit 40-character commit SHA in ref.`;
                  return {
                    content: [{ type: 'text', text: reason }],
                    structuredContent: {
                      ok: false,
                      targetId: target.id,
                      reasonCode: 'TOOLKIT_REF_RESOLUTION_FAILED',
                      reason,
                      repositoryUrl: HESTIACP_TOOLKIT_REPO_URL,
                      installDir: HESTIACP_TOOLKIT_INSTALL_DIR,
                    },
                    isError: true,
                  };
                }
                resolvedSha = shaMatch[1].toLowerCase();
              } catch (err) {
                const detail = redactError(err, secrets);
                const reason = `Failed to resolve toolkit ref "${effectiveRef ?? 'HEAD'}" to a concrete 40-character commit SHA (${detail}).`;
                return {
                  content: [{ type: 'text', text: reason }],
                  structuredContent: {
                    ok: false,
                    targetId: target.id,
                    reasonCode: 'TOOLKIT_REF_RESOLUTION_FAILED',
                    reason,
                    repositoryUrl: HESTIACP_TOOLKIT_REPO_URL,
                    installDir: HESTIACP_TOOLKIT_INSTALL_DIR,
                  },
                  isError: true,
                };
              }
            }
          }
        }

        const result = await executeHostMutationWithGates({
          server,
          registry,
          executor,
          confirmationManager,
          ctx,
          toolName: 'hestia_toolkit_manage',
          commandLabel: `toolkit:manage:${action}`,
          risk: 'system',
          targetId,
          dryRun: effectiveDryRun,
          confirm,
          confirmationToken,
          canonicalArgs: [
            action,
            setupCrons ? 'setup-crons' : 'no-crons',
            ...(validatedRef !== undefined ? [`ref=${validatedRef}`] : []),
            ...(resolvedSha !== undefined ? [`sha=${resolvedSha}`] : []),
          ],
          checkTargetUnsupported: (target) => {
            if (!target.policy.allowWrite) {
              return {
                reasonCode: 'RISK_NOT_ALLOWED',
                reason: `hestia_toolkit_manage requires allowWrite=true on target "${target.id}".`,
              };
            }
            if (
              target.transport === 'ssh' &&
              target.sshExecMode === 'sudo' &&
              (action === 'install' || action === 'update')
            ) {
              return {
                reasonCode: 'SUDO_LITERAL_UNSUPPORTED',
                reason: `hestia_toolkit_manage action="${action}" is unsupported in SSH sudo mode because literal sudoers rules cannot authorize arbitrary git clone/fetch/checkout or install.sh runs. Use HESTIACP_SSH_EXEC_MODE=direct or manage installation manually on the host.`,
              };
            }
            return undefined;
          },
          buildRequest: (target) => ({
            kind: 'toolkit_manage',
            targetId: target.id,
            action,
            ...(setupCrons !== undefined ? { setupCrons } : {}),
            ...(validatedRef !== undefined ? { ref: validatedRef } : {}),
            ...(resolvedSha !== undefined ? { resolvedSha } : {}),
            ...(target.transport === 'ssh' ? { binDir: target.binDir } : {}),
            timeoutMs: target.policy.longRunningTimeoutMs,
            maxOutputBytes: target.policy.maxOutputBytes,
          }),
          classifyFailure: ({ stdout, stderr }) => {
            const combined = `${stdout}\n${stderr}`;
            if (combined.includes('GIT_REQUIRED')) {
              return { reasonCode: 'GIT_REQUIRED', reason: 'git binary is not installed on target host.' };
            }
            if (combined.includes('SHA256SUM_REQUIRED')) {
              return {
                reasonCode: 'SHA256SUM_REQUIRED',
                reason: 'sha256sum binary is not installed on target host.',
              };
            }
            if (combined.includes('TOOLKIT_SYMLINK_REFUSED')) {
              return {
                reasonCode: 'TOOLKIT_SYMLINK_REFUSED',
                reason: 'Refused to operate on a symlinked toolkit directory, manifest, lock file, or installed artifact.',
              };
            }
            if (combined.includes('TOOLKIT_OWNERSHIP_UNSAFE')) {
              return {
                reasonCode: 'TOOLKIT_OWNERSHIP_UNSAFE',
                reason: `${HESTIACP_TOOLKIT_INSTALL_DIR} has unsafe directory ownership.`,
              };
            }
            if (combined.includes('TOOLKIT_PERMISSIONS_UNSAFE')) {
              return {
                reasonCode: 'TOOLKIT_PERMISSIONS_UNSAFE',
                reason: `${HESTIACP_TOOLKIT_INSTALL_DIR} has unsafe group or world writable permissions.`,
              };
            }
            if (combined.includes('TOOLKIT_INVALID_HESTIA_ROOT')) {
              return {
                reasonCode: 'TOOLKIT_INVALID_HESTIA_ROOT',
                reason: 'Resolved HestiaCP root directory is invalid or unsafe.',
              };
            }
            if (combined.includes('TOOLKIT_MANIFEST_DUPLICATE_DEST')) {
              return {
                reasonCode: 'TOOLKIT_MANIFEST_DUPLICATE_DEST',
                reason: 'toolkit-manifest.json contains duplicate destRelativeToHestia entries.',
              };
            }
            if (combined.includes('TOOLKIT_MANIFEST_INVALID_ENTRY')) {
              return {
                reasonCode: 'TOOLKIT_MANIFEST_INVALID_ENTRY',
                reason: 'toolkit-manifest.json failed schemaVersion, executable/optional, or entry validation.',
              };
            }
            if (combined.includes('TOOLKIT_HEAD_PIN_MISMATCH')) {
              return {
                reasonCode: 'TOOLKIT_HEAD_PIN_MISMATCH',
                reason: `${HESTIACP_TOOLKIT_INSTALL_DIR} HEAD commit does not match the effective pinned ref.`,
              };
            }
            if (combined.includes('TOOLKIT_SHA_REQUIRED')) {
              return {
                reasonCode: 'TOOLKIT_SHA_REQUIRED',
                reason: 'A concrete 40-character commit SHA is required for toolkit install/update.',
              };
            }
            if (combined.includes('TOOLKIT_REF_RESOLUTION_FAILED')) {
              return {
                reasonCode: 'TOOLKIT_REF_RESOLUTION_FAILED',
                reason: 'Failed to resolve toolkit ref to a 40-character commit SHA.',
              };
            }
            if (combined.includes('TOOLKIT_FIND_FAILED')) {
              return {
                reasonCode: 'TOOLKIT_FIND_FAILED',
                reason: 'Failed while scanning toolkit repository or installed HestiaCP directories.',
              };
            }
            if (combined.includes('TOOLKIT_ALREADY_INSTALLED')) {
              return {
                reasonCode: 'TOOLKIT_ALREADY_INSTALLED',
                reason: `${HESTIACP_TOOLKIT_INSTALL_DIR} already exists; use action="update" or "verify_integrity".`,
              };
            }
            if (combined.includes('TOOLKIT_NOT_INSTALLED')) {
              return {
                reasonCode: 'TOOLKIT_NOT_INSTALLED',
                reason: `${HESTIACP_TOOLKIT_INSTALL_DIR} is not installed; run action="install" first.`,
              };
            }
            if (combined.includes('TOOLKIT_ORIGIN_MISMATCH')) {
              return {
                reasonCode: 'TOOLKIT_ORIGIN_MISMATCH',
                reason: `Existing git remote origin does not match allowlisted ${HESTIACP_TOOLKIT_REPO_URL}.`,
              };
            }
            if (combined.includes('TOOLKIT_REF_PIN_CONFLICT')) {
              return {
                reasonCode: 'TOOLKIT_REF_PIN_CONFLICT',
                reason: 'Requested toolkit git ref conflicts with operator-pinned HESTIACP_TOOLKIT_GIT_REF.',
              };
            }
            if (combined.includes('TOOLKIT_REF_MISMATCH')) {
              return {
                reasonCode: 'TOOLKIT_REF_MISMATCH',
                reason: 'Fetched FETCH_HEAD SHA did not match the pinned 40-character commit SHA.',
              };
            }
            if (combined.includes('TOOLKIT_INSTALLER_MISSING')) {
              return {
                reasonCode: 'TOOLKIT_INSTALLER_MISSING',
                reason: `${HESTIACP_TOOLKIT_INSTALL_DIR}/install.sh is missing or is a symlink.`,
              };
            }
            if (combined.includes('TOOLKIT_DIRTY_WORKTREE')) {
              return {
                reasonCode: 'TOOLKIT_DIRTY_WORKTREE',
                reason: `${HESTIACP_TOOLKIT_INSTALL_DIR} has uncommitted or untracked changes in git status.`,
              };
            }
            if (combined.includes('TOOLKIT_MISSING_INSTALLED_SCRIPT')) {
              return {
                reasonCode: 'TOOLKIT_MISSING_INSTALLED_SCRIPT',
                reason: 'One or more mandatory companion toolkit artifacts from the repository or manifest are missing under $HESTIA.',
              };
            }
            if (combined.includes('TOOLKIT_CHECKSUM_MISMATCH')) {
              return {
                reasonCode: 'TOOLKIT_CHECKSUM_MISMATCH',
                reason: 'SHA-256 checksum or executable bit mismatch between manifest, repository source, or installed artifact under $HESTIA.',
              };
            }
            if (combined.includes('TOOLKIT_ZERO_FILES_VERIFIED')) {
              return {
                reasonCode: 'TOOLKIT_ZERO_FILES_VERIFIED',
                reason: 'Zero companion toolkit scripts were verified during verify_integrity.',
              };
            }
            if (combined.includes('TOOLKIT_LOCK_BUSY')) {
              return {
                reasonCode: 'TOOLKIT_LOCK_BUSY',
                reason: 'Another toolkit install or update process currently holds the installer lock; retry later.',
              };
            }
            return undefined;
          },
        });

        if ('structuredContent' in result && result.structuredContent) {
          return {
            ...result,
            structuredContent: {
              ...result.structuredContent,
              ...(resolvedSha !== undefined ? { resolvedSha } : {}),
              repositoryUrl: HESTIACP_TOOLKIT_REPO_URL,
              installDir: HESTIACP_TOOLKIT_INSTALL_DIR,
            },
          };
        }
        return result;
      },
    );
  }
}
