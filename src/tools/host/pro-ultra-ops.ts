import { createHash, randomBytes } from 'node:crypto';
import {
  acceptedContent,
  inputRequired,
  inputResponse,
  type CallToolResult,
  type InputRequiredResult,
  type McpServer,
  type ServerContext,
  type ToolAnnotations,
} from '@modelcontextprotocol/server';
import { z } from 'zod';
import { runHardeningAdvisor } from '../../advisor/engine.js';
import { getCommand } from '../../catalog/query.js';
import type { SshTargetConfig } from '../../config/env.js';
import type { EffectiveSurfaceCapabilities, TargetRegistry } from '../../config/target-registry.js';
import { computeArgsHash, type AuditDecision } from '../../security/audit-log.js';
import { ConfirmationManager, type OperationBinding } from '../../security/confirmation.js';
import { evaluateAndValidateInvocation } from '../../security/policy.js';
import { buildRemoteHestiaCommand } from '../../security/posix-quote.js';
import { redactError, redactText } from '../../security/redact.js';
import { ARG_VALIDATORS, validateArgValue } from '../../security/validators.js';
import { EXT_PROBE_IDS, registerExtProbes } from '../../transport/ssh/ext-probes.js';
import { getCurrentAbortSignal, runWithAbortSignal } from '../../transport/ssh/semaphore.js';
import {
  HESTIA_MCP_SYSCTL_CONF_PATH,
  HOST_SYSCTL_ALLOWLIST,
  HOST_VACUUM_TIMES,
  validateAndResolveSysctlSettings,
} from '../../transport/ssh/host-commands.js';
import {
  HOST_APT_UPGRADE_MODES,
  HOST_SYSCTL_PROFILES,
  HOST_ULTRA_BULK_CLEANUP_ACTIONS,
  type HestiaTransport,
  type HostUltraBulkCleanupAction,
} from '../../transport/types.js';
import { packPositionalArgs } from '../curated/mutations.js';
import type { HestiaExecutor } from '../executor.js';
import { executeHostMutationWithGates } from '../host-ops.js';
import { buildExecutorMcpContext, reportToolProgress } from '../mcp-context.js';
import {
  evaluatePortExposure,
  parsePortExposureOutput,
  SERVER_SECURITY_PROFILES,
  type ServerSecurityProfile,
} from '../serverops/port-exposure-audit.js';
import {
  executeCatalogRead,
  extractParsedRecord,
  failClosedProbeResult,
  FORBIDDEN_JSON_KEYS,
  invalidArgsResult,
  sshRequiredResult,
  targetIdField,
  transportErrorResult,
} from '../shared.js';
import type { ToolkitScriptName } from '../useful-tools/catalog.js';
import { detectToolkitCapabilities } from '../useful-tools/detect.js';
import {
  buildGuidedHardeningPlan,
  type GuidedHardeningPhaseKey,
  type ToolkitAutomatedToolName,
} from './guided-hardening.js';

registerExtProbes();

export const HOST_PRO_MUTATION_TOOL_COUNT = 3;
export const HOST_ULTRA_MUTATION_TOOL_COUNT = 2;

const DEFAULT_BULK_CLEANUP_ACTIONS: readonly HostUltraBulkCleanupAction[] = [
  'apt_clean',
  'journal_vacuum',
  'stale_backup_tmp',
  'stale_ssl_tmp',
  'stale_php_sessions',
  'empty_wp_debug_logs',
  'hst_backups_retention',
];

const PRO_ULTRA_SYSTEM_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: true,
  idempotentHint: false,
  openWorldHint: false,
};

const ElicitationConfirmSchema = z.object({
  confirm: z
    .boolean()
    .describe('Set to true to approve executing this system-level operation.'),
});

const dryRunAliasField = z
  .boolean()
  .optional()
  .describe('Preview planned changes without modifying the host (default true).');

const dryRunField = z
  .boolean()
  .optional()
  .describe('Alias for dry_run: preview planned changes without modifying the host (default true).');

const confirmField = z
  .boolean()
  .optional()
  .describe('Must be true to execute when dry_run is false.');

const confirmationTokenField = z
  .string()
  .min(1)
  .max(256)
  .optional()
  .describe('Single-use HMAC confirmation token issued by the preview/confirmation step.');

/**
 * Returns the number of Pro/Ultra host mutation tools enabled for the given capabilities.
 */
export function countHostProUltraMutationTools(
  access: Pick<
    EffectiveSurfaceCapabilities,
    'allowWrite' | 'allowDestructive' | 'allowSystem' | 'hasProTarget' | 'hasUltraTarget'
  >,
): number {
  const hasPro = access.hasProTarget ?? (access.allowWrite && access.allowSystem);
  const hasUltra =
    access.hasUltraTarget ??
    (access.allowWrite && access.allowSystem && access.allowDestructive);
  return (
    (hasPro ? HOST_PRO_MUTATION_TOOL_COUNT : 0) +
    (hasUltra ? HOST_ULTRA_MUTATION_TOOL_COUNT : 0)
  );
}

const targetCompositeLocks = new Map<string, Promise<void>>();

function createCompositeLockAbortError(
  message = 'Operation cancelled before acquiring target lock',
): Error {
  const err = new Error(message);
  err.name = 'AbortError';
  (err as NodeJS.ErrnoException).code = 'ABORT_ERR';
  return err;
}

function isAbortSignalError(error: unknown): boolean {
  return (
    error instanceof Error &&
    (error.name === 'AbortError' || (error as NodeJS.ErrnoException).code === 'ABORT_ERR')
  );
}

function abortedCompositeResult(
  targetId: string,
  reason: string,
  extraStructured: Record<string, unknown> = {},
): CallToolResult {
  return {
    content: [{ type: 'text', text: reason }],
    structuredContent: {
      ok: false,
      targetId,
      reasonCode: 'ABORTED',
      reason,
      ...extraStructured,
    },
    isError: true,
  };
}

async function withTargetCompositeLock<T>(
  targetId: string,
  signal: AbortSignal | undefined,
  fn: () => Promise<T>,
): Promise<T> {
  if (signal?.aborted) {
    throw createCompositeLockAbortError();
  }

  const previous = targetCompositeLocks.get(targetId) ?? Promise.resolve();
  let release!: () => void;
  const current = new Promise<void>((resolve) => {
    release = resolve;
  });
  const tail = previous.then(
    () => current,
    () => current,
  );
  targetCompositeLocks.set(targetId, tail);

  let abortedWhileWaiting = false;
  try {
    await new Promise<void>((resolve, reject) => {
      if (signal?.aborted) {
        abortedWhileWaiting = true;
        reject(createCompositeLockAbortError());
        return;
      }
      let settled = false;
      const onAbort = () => {
        if (settled) return;
        settled = true;
        abortedWhileWaiting = true;
        reject(createCompositeLockAbortError());
      };
      signal?.addEventListener('abort', onAbort, { once: true });
      previous.then(
        () => {
          if (settled) return;
          settled = true;
          signal?.removeEventListener('abort', onAbort);
          if (signal?.aborted) {
            abortedWhileWaiting = true;
            reject(createCompositeLockAbortError());
            return;
          }
          resolve();
        },
        () => {
          if (settled) return;
          settled = true;
          signal?.removeEventListener('abort', onAbort);
          if (signal?.aborted) {
            abortedWhileWaiting = true;
            reject(createCompositeLockAbortError());
            return;
          }
          resolve();
        },
      );
    });

    return await fn();
  } finally {
    release();
    if (abortedWhileWaiting) {
      void tail.then(() => {
        if (targetCompositeLocks.get(targetId) === tail) {
          targetCompositeLocks.delete(targetId);
        }
      });
    } else if (targetCompositeLocks.get(targetId) === tail) {
      targetCompositeLocks.delete(targetId);
    }
  }
}

function computePlanFingerprint(planPayload: unknown): string {
  return createHash('sha256').update(JSON.stringify(planPayload), 'utf8').digest('hex');
}

function resolveDryRunFlag(
  dry_run: boolean | undefined,
  dryRun: boolean | undefined,
): { readonly ok: true; readonly dryRun: boolean } | { readonly ok: false; readonly error: CallToolResult } {
  if (dry_run !== undefined && dryRun !== undefined && dry_run !== dryRun) {
    return {
      ok: false,
      error: invalidArgsResult('Conflicting dry_run and dryRun values were supplied.'),
    };
  }
  return { ok: true, dryRun: dry_run ?? dryRun ?? true };
}

interface CompositeGateResolution {
  readonly ok: true;
  readonly target: SshTargetConfig;
  readonly transport: HestiaTransport;
  readonly detectedVersion: string | null;
  readonly versionDriftWarning: string | undefined;
  readonly secrets: readonly string[];
  readonly confirmationToken?: string;
}

interface CompositeGateBlocked {
  readonly ok: false;
  readonly result: CallToolResult | InputRequiredResult;
}

async function resolveCompositeTargetAndPolicy(options: {
  readonly executor: HestiaExecutor;
  readonly toolName: string;
  readonly commandLabel: string;
  readonly targetId?: string;
  readonly requireDestructive?: boolean;
  readonly canonicalArgs: readonly string[];
  readonly signal?: AbortSignal;
}): Promise<CompositeGateResolution | CompositeGateBlocked> {
  const startedAt = Date.now();
  const argsHash = computeArgsHash(options.canonicalArgs);
  const resolved = await options.executor.resolveTargetTransport(
    options.targetId,
    options.toolName,
    options.signal,
  );
  if (!resolved.ok) {
    const errorReasonCode = (
      resolved.errorResult.structuredContent as { reasonCode?: string } | undefined
    )?.reasonCode;
    if (errorReasonCode === 'TASK_CANCELLED') {
      const targetId =
        (resolved.errorResult.structuredContent as { targetId?: string } | undefined)?.targetId ??
        options.targetId ??
        'default';
      const reason = `Composite host operation "${options.toolName}" was aborted before remote execution.`;
      options.executor.recordAuditEvent({
        targetId,
        tool: options.toolName,
        command: options.commandLabel,
        risk: options.requireDestructive ? 'destructive' : 'system',
        decision: 'error',
        reasonCode: 'ABORTED',
        argsHash,
        redactedArgs: options.canonicalArgs.map((a) => redactText(a)),
        ok: false,
        durationMs: Date.now() - startedAt,
      });
      return {
        ok: false,
        result: abortedCompositeResult(targetId, reason),
      };
    }
    return { ok: false, result: resolved.errorResult };
  }

  const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
  const redactedArgs = options.canonicalArgs.map((a) => redactText(a, secrets));

  if (
    !target.policy.allowWrite ||
    !target.policy.allowSystem ||
    (options.requireDestructive && !target.policy.allowDestructive)
  ) {
    const reason = options.requireDestructive
      ? `Tool "${options.toolName}" requires allowWrite=true, allowSystem=true, and allowDestructive=true on target "${target.id}".`
      : `Tool "${options.toolName}" requires allowWrite=true and allowSystem=true on target "${target.id}".`;
    options.executor.recordAuditEvent({
      targetId: target.id,
      tool: options.toolName,
      command: options.commandLabel,
      risk: options.requireDestructive ? 'destructive' : 'system',
      decision: 'deny',
      reasonCode: 'RISK_NOT_ALLOWED',
      argsHash,
      redactedArgs,
      ok: false,
      durationMs: Date.now() - startedAt,
    });
    return {
      ok: false,
      result: {
        content: [{ type: 'text', text: reason }],
        structuredContent: {
          ok: false,
          targetId: target.id,
          command: options.commandLabel,
          reasonCode: 'RISK_NOT_ALLOWED',
          reason,
          detectedVersion,
          ...(versionDriftWarning ? { versionDriftWarning } : {}),
        },
        isError: true,
      },
    };
  }

  if (
    !target.policy.allowUnverifiedVersion &&
    (!detectedVersion || detectedVersion !== target.expectedVersion)
  ) {
    const reason = detectedVersion
      ? `Tool "${options.toolName}" blocked because detected HestiaCP version (${detectedVersion}) differs from expected version (${target.expectedVersion}).`
      : `Tool "${options.toolName}" blocked because HestiaCP version could not be verified (expected ${target.expectedVersion}).`;
    options.executor.recordAuditEvent({
      targetId: target.id,
      tool: options.toolName,
      command: options.commandLabel,
      risk: 'system',
      decision: 'deny',
      reasonCode: 'UNVERIFIED_VERSION',
      argsHash,
      redactedArgs,
      ok: false,
      durationMs: Date.now() - startedAt,
    });
    return {
      ok: false,
      result: {
        content: [{ type: 'text', text: reason }],
        structuredContent: {
          ok: false,
          targetId: target.id,
          command: options.commandLabel,
          reasonCode: 'UNVERIFIED_VERSION',
          reason,
          detectedVersion,
          ...(versionDriftWarning ? { versionDriftWarning } : {}),
        },
        isError: true,
      },
    };
  }

  if (target.transport !== 'ssh' || transport.kind !== 'ssh' || !transport.executeRegisteredProbe) {
    return {
      ok: false,
      result: sshRequiredResult(
        target.id,
        `Tool "${options.toolName}" requires an SSH target transport.`,
      ),
    };
  }

  return {
    ok: true,
    target,
    transport,
    detectedVersion,
    versionDriftWarning,
    secrets,
  };
}

function enforceCompositeConfirmationGate(options: {
  readonly server: McpServer;
  readonly executor: HestiaExecutor;
  readonly confirmationManager: ConfirmationManager;
  readonly ctx: ServerContext | undefined;
  readonly target: SshTargetConfig;
  readonly detectedVersion: string | null;
  readonly versionDriftWarning: string | undefined;
  readonly secrets: readonly string[];
  readonly toolName: string;
  readonly commandLabel: string;
  readonly canonicalArgs: readonly string[];
  readonly previewSummary: string;
  readonly dryRun: boolean;
  readonly confirm?: boolean;
  readonly confirmationToken?: string;
}):
  | { readonly ok: true; readonly issuedToken?: { readonly token: string; readonly expiresAt: number } }
  | { readonly ok: false; readonly result: CallToolResult | InputRequiredResult } {
  const startedAt = Date.now();
  const mcpContext = buildExecutorMcpContext(options.server, options.ctx);
  const canElicit = !mcpContext.isTask && mcpContext.clientSupportsElicitation;
  const redactedArgs = options.canonicalArgs.map((a) => redactText(a, options.secrets));
  const argsHash = computeArgsHash(options.canonicalArgs);
  const redactedPreview = redactText(options.previewSummary, options.secrets);
  const binding: OperationBinding = {
    targetId: options.target.id,
    commandName: options.toolName,
    risk: 'system',
    args: options.canonicalArgs,
  };

  if (options.dryRun) {
    const issuedToken =
      !canElicit && options.target.policy.allowNonInteractiveConfirm
        ? options.confirmationManager.issueToken(binding)
        : undefined;
    options.executor.recordAuditEvent({
      targetId: options.target.id,
      tool: options.toolName,
      command: options.commandLabel,
      risk: 'system',
      decision: 'dry_run',
      argsHash,
      redactedArgs,
      ok: true,
      durationMs: Date.now() - startedAt,
    });
    return { ok: true, issuedToken };
  }

  const recordFail = (decision: AuditDecision, reasonCode: string): void => {
    options.executor.recordAuditEvent({
      targetId: options.target.id,
      tool: options.toolName,
      command: options.commandLabel,
      risk: 'system',
      decision,
      reasonCode,
      argsHash,
      redactedArgs,
      ok: false,
      durationMs: Date.now() - startedAt,
    });
  };

  if (canElicit) {
    const respView = inputResponse(mcpContext.inputResponses, 'confirm');
    if (respView.kind === 'missing') {
      const requestState = options.confirmationManager.sealElicitationState(binding);
      recordFail('elicitation_required', 'ELICITATION_REQUIRED');
      return {
        ok: false,
        result: inputRequired({
          inputRequests: {
            confirm: inputRequired.elicit({
              message: `Approve SYSTEM operation "${options.toolName}" on target "${options.target.id}"?\nPlan: ${redactedPreview}`,
              requestedSchema: ElicitationConfirmSchema,
            }),
          },
          requestState,
        }),
      };
    }

    const stateCheck = options.confirmationManager.verifyAndConsumeElicitationState(
      mcpContext.requestState,
      binding,
    );
    if (!stateCheck.ok) {
      recordFail('deny', 'INVALID_CONFIRMATION_TOKEN');
      return {
        ok: false,
        result: {
          content: [{ type: 'text', text: stateCheck.reason }],
          structuredContent: {
            ok: false,
            targetId: options.target.id,
            command: options.commandLabel,
            reasonCode: 'INVALID_CONFIRMATION_TOKEN',
            reason: stateCheck.reason,
          },
          isError: true,
        },
      };
    }

    const parsedConfirm = acceptedContent(
      mcpContext.inputResponses,
      'confirm',
      ElicitationConfirmSchema,
    );
    if (
      respView.kind !== 'elicit' ||
      respView.action !== 'accept' ||
      parsedConfirm?.confirm !== true
    ) {
      const reason = `Execution of "${options.toolName}" was declined during human confirmation.`;
      recordFail('declined', 'ELICITATION_DECLINED');
      return {
        ok: false,
        result: {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            targetId: options.target.id,
            command: options.commandLabel,
            reasonCode: 'ELICITATION_DECLINED',
            reason,
          },
          isError: true,
        },
      };
    }
    return { ok: true };
  }

  if (!options.target.policy.allowNonInteractiveConfirm) {
    const reason = `Operation "${options.toolName}" requires an MCP client supporting human-in-the-loop elicitation. Set HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM=true only for explicitly supervised automation.`;
    recordFail('elicitation_required', 'ELICITATION_REQUIRED');
    return {
      ok: false,
      result: {
        content: [{ type: 'text', text: reason }],
        structuredContent: {
          ok: false,
          targetId: options.target.id,
          command: options.commandLabel,
          reasonCode: 'ELICITATION_REQUIRED',
          reason,
          detectedVersion: options.detectedVersion,
          ...(options.versionDriftWarning ? { versionDriftWarning: options.versionDriftWarning } : {}),
        },
        isError: true,
      },
    };
  }

  const tokenProvided =
    typeof options.confirmationToken === 'string' && options.confirmationToken.trim().length > 0;
  if (options.confirm !== true || !tokenProvided) {
    const issued = options.confirmationManager.issueToken(binding);
    const reason = `Tool "${options.toolName}" requires explicit confirm=true when dry_run=false. Re-submit with confirm=true and the issued confirmationToken.`;
    recordFail('confirm_required', 'CONFIRMATION_REQUIRED');
    return {
      ok: false,
      result: {
        content: [
          {
            type: 'text',
            text: `${reason}\n\nPreview: ${redactedPreview}\nconfirmationToken: ${issued.token}`,
          },
        ],
        structuredContent: {
          ok: false,
          targetId: options.target.id,
          command: options.commandLabel,
          risk: 'system',
          reasonCode: 'CONFIRMATION_REQUIRED',
          reason,
          preview: redactedPreview,
          confirmationToken: issued.token,
          expiresAt: issued.expiresAt,
          detectedVersion: options.detectedVersion,
          ...(options.versionDriftWarning ? { versionDriftWarning: options.versionDriftWarning } : {}),
        },
        isError: true,
      },
    };
  }

  const tokenCheck = options.confirmationManager.consumeToken(options.confirmationToken!, binding);
  if (!tokenCheck.ok) {
    recordFail('deny', 'INVALID_CONFIRMATION_TOKEN');
    return {
      ok: false,
      result: {
        content: [{ type: 'text', text: tokenCheck.reason }],
        structuredContent: {
          ok: false,
          targetId: options.target.id,
          command: options.commandLabel,
          reasonCode: 'INVALID_CONFIRMATION_TOKEN',
          reason: tokenCheck.reason,
        },
        isError: true,
      },
    };
  }

  return { ok: true };
}

interface PlannedToolkitScript {
  readonly automatedTool: ToolkitAutomatedToolName;
  readonly scriptName: ToolkitScriptName;
  readonly args: readonly string[];
  readonly stepIds: readonly string[];
  readonly lockoutRisk: boolean;
}

function mapAutomatedToolToScript(
  tool: ToolkitAutomatedToolName,
  hardenProfile: 'base' | 'crowdsec' | 'all',
): { readonly scriptName: ToolkitScriptName; readonly args: readonly string[] } {
  switch (tool) {
    case 'hestia_harden_apply':
      return {
        scriptName: 'v-harden-server',
        args: [
          hardenProfile === 'all'
            ? '--all'
            : hardenProfile === 'crowdsec'
              ? '--crowdsec'
              : '--apply',
        ],
      };
    case 'hestia_fail2ban_optimize':
      return { scriptName: 'v-optimize-fail2ban', args: [] };
    case 'hestia_logrotate_optimize':
      return { scriptName: 'v-optimize-logrotate', args: [] };
    case 'hestia_exim_limit_apply':
      return { scriptName: 'v-add-exim-limit', args: [] };
    case 'hestia_clean_garbage':
      return { scriptName: 'v-clean-garbage', args: [] };
  }
}

interface ActiveFirewallRuleEntry {
  readonly id: string;
  readonly action: string;
  readonly protocol: string;
  readonly port: string;
  readonly ip: string;
  readonly suspended: boolean;
  readonly comment: string;
}

export interface PlannedFirewallAddition {
  readonly action: 'ACCEPT' | 'DROP';
  readonly ip: string;
  readonly port: string;
  readonly protocol: 'TCP' | 'UDP' | 'ICMP';
  readonly comment: string;
  readonly reason: string;
}

export interface PlannedFirewallDeletion {
  readonly ruleId: string;
  readonly action: string;
  readonly ip: string;
  readonly port: string;
  readonly protocol: string;
  readonly comment: string;
  readonly reason: string;
  readonly touchesManagementPort: boolean;
}

function portMatchesAnyProtected(portExpr: string, protectedPorts: ReadonlySet<number>): boolean {
  const expr = portExpr.trim();
  if (!expr) return false;
  if (expr === '0' || expr === '*' || expr.toLowerCase() === 'all') {
    return true;
  }
  for (const tokenRaw of expr.split(',')) {
    const token = tokenRaw.trim();
    if (!token) continue;
    if (/^\d+$/.test(token)) {
      if (protectedPorts.has(Number.parseInt(token, 10))) {
        return true;
      }
      continue;
    }
    const rangeMatch = token.match(/^(\d+)[-:](\d+)$/);
    if (rangeMatch?.[1] && rangeMatch[2]) {
      const start = Number.parseInt(rangeMatch[1], 10);
      const end = Number.parseInt(rangeMatch[2], 10);
      for (const p of protectedPorts) {
        if (p >= start && p <= end) {
          return true;
        }
      }
    }
  }
  return false;
}

function isWorldSource(ipRaw: string): boolean {
  const ip = ipRaw.trim().toLowerCase();
  return ip === '0.0.0.0/0' || ip === '::/0' || ip === '*' || ip === 'any' || ip === 'all';
}

function extractActiveFirewallRules(
  firewallRules: Readonly<Record<string, unknown>> | null,
): ActiveFirewallRuleEntry[] {
  if (!firewallRules) return [];
  const list: ActiveFirewallRuleEntry[] = [];
  for (const [ruleId, raw] of Object.entries(firewallRules)) {
    if (FORBIDDEN_JSON_KEYS.has(ruleId) || !raw || typeof raw !== 'object' || Array.isArray(raw)) {
      continue;
    }
    const entry = raw as Record<string, unknown>;
    list.push({
      id: ruleId,
      action: String(entry['ACTION'] ?? '').trim().toUpperCase(),
      protocol: String(entry['PROTOCOL'] ?? 'TCP').trim().toUpperCase(),
      port: String(entry['PORT'] ?? '').trim(),
      ip: String(entry['IP'] ?? '').trim(),
      suspended: String(entry['SUSPENDED'] ?? 'no').trim().toLowerCase() === 'yes',
      comment: String(entry['COMMENT'] ?? '').trim(),
    });
  }
  return list;
}

/**
 * Computes anti-lockout-guarded firewall additions and deletions from a port exposure evaluation.
 */
export function buildProfileFirewallPlan(options: {
  readonly profile: ServerSecurityProfile;
  readonly evaluation: ReturnType<typeof evaluatePortExposure>;
  readonly activeRules: readonly ActiveFirewallRuleEntry[];
  readonly protectedSshPorts: ReadonlySet<number>;
  readonly protectedPanelPorts: ReadonlySet<number>;
  readonly adminCidrs: readonly string[];
  readonly allowRiskyManagementRuleDelete: boolean;
  readonly explicitDeleteRuleIds: readonly string[];
  readonly explicitAddRules: readonly PlannedFirewallAddition[];
}):
  | {
      readonly ok: true;
      readonly additions: readonly PlannedFirewallAddition[];
      readonly deletions: readonly PlannedFirewallDeletion[];
      readonly warnings: readonly string[];
    }
  | {
      readonly ok: false;
      readonly reasonCode: 'ANTI_LOCKOUT_GUARD' | 'INVALID_ARGUMENTS';
      readonly reason: string;
    } {
  const additions: PlannedFirewallAddition[] = [];
  const deletions: PlannedFirewallDeletion[] = [];
  const warnings: string[] = [];
  const seenAdditions = new Set<string>();
  const seenDeletions = new Set<string>();
  const allProtectedPorts = new Set<number>([
    ...options.protectedSshPorts,
    ...options.protectedPanelPorts,
  ]);

  const addAddition = (item: PlannedFirewallAddition): void => {
    const key = `${item.action}|${item.ip}|${item.port}|${item.protocol}`;
    if (seenAdditions.has(key)) return;
    const alreadyExists = options.activeRules.some(
      (r) =>
        !r.suspended &&
        r.action === item.action &&
        r.ip === item.ip &&
        r.port === item.port &&
        r.protocol === item.protocol,
    );
    if (!alreadyExists) {
      seenAdditions.add(key);
      additions.push(item);
    }
  };

  const addDeletion = (item: PlannedFirewallDeletion): void => {
    if (seenDeletions.has(item.ruleId)) return;
    seenDeletions.add(item.ruleId);
    deletions.push(item);
  };

  const ruleById = new Map(options.activeRules.map((r) => [r.id, r]));

  // 1. Validate explicit deletions first against anti-lockout guard
  for (const ruleId of options.explicitDeleteRuleIds) {
    const existing = ruleById.get(ruleId);
    if (!existing) {
      return {
        ok: false,
        reasonCode: 'INVALID_ARGUMENTS',
        reason: `Firewall rule #${ruleId} was not found in active v-list-firewall rules.`,
      };
    }
    const touchesProtected =
      existing.action === 'ACCEPT' && portMatchesAnyProtected(existing.port, allProtectedPorts);
    if (touchesProtected && !options.allowRiskyManagementRuleDelete) {
      return {
        ok: false,
        reasonCode: 'ANTI_LOCKOUT_GUARD',
        reason: `Refusing to delete firewall rule #${ruleId} (ACCEPT ${existing.ip} port ${existing.port}): deleting active SSH (${[...options.protectedSshPorts].join(',')}) or Hestia panel (${[...options.protectedPanelPorts].join(',')}) access risks immediate lockout. Set allowRiskyManagementRuleDelete=true after ensuring an alternative admin allow rule is active.`,
      };
    }
    if (touchesProtected) {
      warnings.push(
        `ANTI-LOCKOUT WARNING: Deleting protected management rule #${ruleId} (ACCEPT ${existing.ip} port ${existing.port}) because allowRiskyManagementRuleDelete=true was explicitly supplied.`,
      );
    }
    addDeletion({
      ruleId,
      action: existing.action,
      ip: existing.ip,
      port: existing.port,
      protocol: existing.protocol,
      comment: existing.comment,
      reason: 'Explicit deleteRuleIds request',
      touchesManagementPort: touchesProtected,
    });
  }

  // 2. Explicit rule additions
  for (const rule of options.explicitAddRules) {
    addAddition(rule);
  }

  // 3. Bridge port exposure audit findings into safe firewall actions
  const primarySshPort = [...options.protectedSshPorts].find((p) => p !== 22) ?? 22;
  const primaryPanelPort = options.evaluation.firewallSummary.panelPort;

  for (const finding of options.evaluation.findings) {
    if (finding.id === 'PORT-DB-CACHE-EXPOSED') {
      for (const dbPort of finding.ports ?? []) {
        addAddition({
          action: 'DROP',
          ip: '0.0.0.0/0',
          port: String(dbPort),
          protocol: 'TCP',
          comment: 'MCP-BLOCK-DB',
          reason: finding.title,
        });
      }
    } else if (finding.id === 'PORT-PANEL-8083-OPEN') {
      if (options.adminCidrs.length > 0) {
        for (const cidr of options.adminCidrs) {
          addAddition({
            action: 'ACCEPT',
            ip: cidr,
            port: String(primaryPanelPort),
            protocol: 'TCP',
            comment: 'MCP-ADMIN-PANEL',
            reason: `Restrict HestiaCP panel port ${primaryPanelPort} to trusted admin CIDR ${cidr}`,
          });
        }
        const worldPanelRules = options.activeRules.filter(
          (r) =>
            !r.suspended &&
            r.action === 'ACCEPT' &&
            portMatchesAnyProtected(r.port, options.protectedPanelPorts) &&
            isWorldSource(r.ip),
        );
        for (const wr of worldPanelRules) {
          if (options.allowRiskyManagementRuleDelete) {
            warnings.push(
              `ANTI-LOCKOUT WARNING: Removing world-open panel rule #${wr.id} (${wr.ip} port ${wr.port}) after adding adminCidrs allow rules.`,
            );
            addDeletion({
              ruleId: wr.id,
              action: wr.action,
              ip: wr.ip,
              port: wr.port,
              protocol: wr.protocol,
              comment: wr.comment,
              reason: `Replace world-open panel access with adminCidrs`,
              touchesManagementPort: true,
            });
          } else {
            warnings.push(
              `ANTI-LOCKOUT GUARD: Preserved existing world-open panel rule #${wr.id} (port ${wr.port}); re-run with allowRiskyManagementRuleDelete=true after verifying adminCidrs access.`,
            );
          }
        }
      } else {
        warnings.push(
          `ANTI-LOCKOUT GUARD: Panel port ${primaryPanelPort} is world-open, but adminCidrs was not provided; skipping panel rule restriction to prevent lockout.`,
        );
      }
    } else if (finding.id === 'PORT-SSH-OPEN') {
      if (options.adminCidrs.length > 0) {
        for (const cidr of options.adminCidrs) {
          addAddition({
            action: 'ACCEPT',
            ip: cidr,
            port: String(primarySshPort),
            protocol: 'TCP',
            comment: 'MCP-ADMIN-SSH',
            reason: `Restrict SSH port ${primarySshPort} to trusted admin CIDR ${cidr}`,
          });
        }
        const worldSshRules = options.activeRules.filter(
          (r) =>
            !r.suspended &&
            r.action === 'ACCEPT' &&
            portMatchesAnyProtected(r.port, options.protectedSshPorts) &&
            isWorldSource(r.ip),
        );
        for (const wr of worldSshRules) {
          if (options.allowRiskyManagementRuleDelete) {
            warnings.push(
              `ANTI-LOCKOUT WARNING: Removing world-open SSH rule #${wr.id} (${wr.ip} port ${wr.port}) after adding adminCidrs allow rules.`,
            );
            addDeletion({
              ruleId: wr.id,
              action: wr.action,
              ip: wr.ip,
              port: wr.port,
              protocol: wr.protocol,
              comment: wr.comment,
              reason: `Replace world-open SSH access with adminCidrs`,
              touchesManagementPort: true,
            });
          } else {
            warnings.push(
              `ANTI-LOCKOUT GUARD: Preserved world-open SSH rule #${wr.id} (port ${wr.port}); set allowRiskyManagementRuleDelete=true only after testing adminCidrs SSH access.`,
            );
          }
        }
      } else {
        warnings.push(
          `ANTI-LOCKOUT GUARD: SSH port ${primarySshPort} is world-open, but adminCidrs was not provided; preserving SSH access.`,
        );
      }
    } else if (finding.id === 'PORT-FTP-EXPOSED') {
      const ftpWorldRules = options.activeRules.filter(
        (r) =>
          !r.suspended &&
          r.action === 'ACCEPT' &&
          r.port.trim() === '21' &&
          isWorldSource(r.ip),
      );
      for (const fr of ftpWorldRules) {
        addDeletion({
          ruleId: fr.id,
          action: fr.action,
          ip: fr.ip,
          port: fr.port,
          protocol: fr.protocol,
          comment: fr.comment,
          reason: finding.title,
          touchesManagementPort: false,
        });
      }
      if (ftpWorldRules.length === 0) {
        addAddition({
          action: 'DROP',
          ip: '0.0.0.0/0',
          port: '21',
          protocol: 'TCP',
          comment: 'MCP-BLOCK-FTP',
          reason: finding.title,
        });
      }
    } else if (finding.id === 'PORT-UNUSED-SERVICE-EXPOSED') {
      const unusedPorts = new Set([21, 25, 53, 110, 143, 465, 587, 993, 995, 4190]);
      for (const rule of options.activeRules) {
        if (rule.suspended || rule.action !== 'ACCEPT' || !isWorldSource(rule.ip)) {
          continue;
        }
        if (portMatchesAnyProtected(rule.port, allProtectedPorts)) {
          continue;
        }
        const tokens = rule.port.split(',').map((t) => t.trim()).filter(Boolean);
        const allUnused =
          tokens.length > 0 &&
          tokens.every((t) => /^\d+$/.test(t) && unusedPorts.has(Number.parseInt(t, 10)));
        if (allUnused) {
          addDeletion({
            ruleId: rule.id,
            action: rule.action,
            ip: rule.ip,
            port: rule.port,
            protocol: rule.protocol,
            comment: rule.comment,
            reason: finding.title,
            touchesManagementPort: false,
          });
        }
      }
    } else if (finding.id === 'PORT-CLOUDFLARE-ORIGIN-BYPASS') {
      warnings.push(
        'Cloudflare origin bypass detected on 80/443: configure a Cloudflare ipset in HestiaCP before dropping 0.0.0.0/0 web rules.',
      );
    }
  }

  return { ok: true, additions, deletions, warnings };
}

/**
 * Registers Pro (`allowWrite && allowSystem`) and Ultra (`allowDestructive && allowSystem`)
 * guided hardening, profile firewall, sysctl, APT security upgrade, and bulk cleanup tools.
 */
export function registerHostProUltraMutationTools(
  server: McpServer,
  registry: TargetRegistry,
  executor: HestiaExecutor,
  confirmationManager: ConfirmationManager = (
    executor as { readonly confirmations?: ConfirmationManager }
  ).confirmations ?? new ConfirmationManager(),
): void {
  const caps = registry.getEffectiveSurfaceCapabilities();
  const hasPro = caps.hasProTarget ?? (caps.allowWrite && caps.allowSystem);
  const hasUltra =
    caps.hasUltraTarget ??
    (caps.allowWrite && caps.allowSystem && caps.allowDestructive);

  if (!hasPro && !hasUltra) {
    return;
  }

  if (hasPro) {

  // 1. Pro tool: hestia_guided_hardening_apply
  server.registerTool(
    'hestia_guided_hardening_apply',
    {
      title: 'Apply Guided Hardening Plan (Toolkit Bridge)',
      description:
        'Bridge hestia_guided_hardening_plan recommendations to installed webxtekstudio/hestiacp-toolkit wrappers (v-harden-server, v-optimize-fail2ban, v-optimize-logrotate, v-add-exim-limit, v-clean-garbage). Requires HESTIACP_ALLOW_WRITE=true and HESTIACP_ALLOW_SYSTEM=true (Pro/Ultra). Defaults dry_run=true; requires confirm=true to execute.',
      inputSchema: z.object({
        profile: z
          .enum(SERVER_SECURITY_PROFILES)
          .optional()
          .describe('Server security posture profile (default "public_hosting").'),
        phases: z
          .array(z.enum(['phase1_safe', 'phase2_network', 'phase3_lockout_guarded']))
          .min(1)
          .max(3)
          .optional()
          .describe('Hardening phases to map (default ["phase1_safe", "phase2_network"]).'),
        includeLockoutGuarded: z
          .boolean()
          .optional()
          .describe('Include phase3_lockout_guarded steps when synthesizing automated actions (default false).'),
        tools: z
          .array(
            z.enum([
              'hestia_harden_apply',
              'hestia_fail2ban_optimize',
              'hestia_logrotate_optimize',
              'hestia_exim_limit_apply',
              'hestia_clean_garbage',
            ]),
          )
          .min(1)
          .max(5)
          .optional()
          .describe('Optional subset of toolkit wrappers to apply.'),
        hardenProfile: z
          .enum(['base', 'crowdsec', 'all'])
          .optional()
          .describe('Profile flag passed to v-harden-server when selected (default "base").'),
        dry_run: dryRunAliasField,
        dryRun: dryRunField,
        confirm: confirmField,
        confirmationToken: confirmationTokenField,
        targetId: targetIdField,
      }),
      annotations: PRO_ULTRA_SYSTEM_ANNOTATIONS,
    },
    async (
      {
        profile,
        phases,
        includeLockoutGuarded,
        tools,
        hardenProfile,
        dry_run,
        dryRun,
        confirm,
        confirmationToken,
        targetId,
      },
      ctx,
    ) => {
      const dryFlag = resolveDryRunFlag(dry_run, dryRun);
      if (!dryFlag.ok) return dryFlag.error;

      const selectedProfile: ServerSecurityProfile = profile ?? 'public_hosting';
      const effectiveHardenProfile = hardenProfile ?? 'base';
      const selectedPhases = new Set<GuidedHardeningPhaseKey>(
        phases ?? [
          'phase1_safe',
          'phase2_network',
          ...(includeLockoutGuarded ? (['phase3_lockout_guarded'] as const) : []),
        ],
      );
      if (includeLockoutGuarded) {
        selectedPhases.add('phase3_lockout_guarded');
      }

      const canonicalArgs = [
        selectedProfile,
        [...selectedPhases].sort().join(','),
        effectiveHardenProfile,
        ...(tools ? [...new Set(tools)].sort() : []),
      ];

      const mcpContext = buildExecutorMcpContext(server, ctx);
      const effectiveSignal = mcpContext.signal ?? getCurrentAbortSignal();
      const precheck = await resolveCompositeTargetAndPolicy({
        executor,
        toolName: 'hestia_guided_hardening_apply',
        commandLabel: `hardening:apply:${selectedProfile}`,
        targetId,
        canonicalArgs,
        signal: effectiveSignal,
      });
      if (!precheck.ok) return precheck.result;

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = precheck;
      if (!transport.executeToolkitCommand) {
        return sshRequiredResult(
          target.id,
          'hestia_guided_hardening_apply requires SSH toolkit execution support.',
        );
      }
      const runToolkitCommand = transport.executeToolkitCommand.bind(transport);
      const startedAt = Date.now();
      let effectiveCanonicalArgs: readonly string[] = canonicalArgs;
      let skippedMissingScripts: string[] = [];
      let manualOnlySteps: string[] = [];
      let mutationDispatched = false;
      let inFlightStep: string | undefined;
      const results: Array<{
        readonly automatedTool: ToolkitAutomatedToolName;
        readonly scriptName: ToolkitScriptName;
        readonly ok: boolean;
        readonly exitCode: number;
        readonly stdout: string;
        readonly stderr: string;
      }> = [];

      try {
        return await withTargetCompositeLock<CallToolResult | InputRequiredResult>(
          target.id,
          effectiveSignal,
          () =>
            runWithAbortSignal(effectiveSignal, async (): Promise<CallToolResult | InputRequiredResult> => {
              if (effectiveSignal?.aborted) {
                executor.recordAuditEvent({
                  targetId: target.id,
                  tool: 'hestia_guided_hardening_apply',
                  command: `hardening:apply:${selectedProfile}`,
                  risk: 'system',
                  decision: 'error',
                  reasonCode: 'ABORTED',
                  argsHash: computeArgsHash(effectiveCanonicalArgs),
                  redactedArgs: effectiveCanonicalArgs.map((a) => redactText(a, secrets)),
                  ok: false,
                  durationMs: Date.now() - startedAt,
                });
                return abortedCompositeResult(
                  target.id,
                  'Operation cancelled before starting guided hardening apply.',
                );
              }

              await reportToolProgress(ctx, 0, 3, 'Synthesizing guided hardening plan', secrets);
        const advisorResult = await runHardeningAdvisor({
          target,
          transport,
          includePassed: false,
          detectedVersion,
          secrets,
        });

        const nonce = randomBytes(6).toString('hex');
        const portProbeRes = await transport.executeRegisteredProbe!({
          targetId: target.id,
          probeId: EXT_PROBE_IDS.portExposureAudit,
          params: { nonce },
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: Math.min(target.policy.maxOutputBytes, 131_072),
        });
        const earlyProbeFail = failClosedProbeResult({
          targetId: target.id,
          probeName: 'Port exposure probe',
          probeResult: portProbeRes,
          secrets,
        });
        if (earlyProbeFail) {
          return earlyProbeFail;
        }

        let firewallRules: Record<string, unknown> | null = null;
        let firewallQueryError: string | undefined;
        try {
          const fwRes = await executeCatalogRead({
            transport,
            target,
            commandName: 'v-list-firewall',
            args: ['json'],
          });
          if (fwRes.ok) {
            firewallRules = extractParsedRecord(fwRes, secrets) ?? null;
            if (!firewallRules) {
              firewallQueryError = 'v-list-firewall returned non-JSON or empty output.';
            }
          } else {
            firewallQueryError = redactText(
              fwRes.stderr.trim() || `v-list-firewall exited ${fwRes.exitCode}`,
              secrets,
            );
          }
        } catch (error) {
          firewallQueryError = redactText(
            error instanceof Error ? error.message : String(error),
            secrets,
          );
        }

        let sysConfig: Record<string, unknown> | null = null;
        try {
          const cfgRes = await executeCatalogRead({
            transport,
            target,
            commandName: 'v-list-sys-config',
            args: ['json'],
          });
          if (cfgRes.ok) {
            sysConfig = extractParsedRecord(cfgRes, secrets) ?? null;
          }
        } catch {
          // Non-fatal fallback.
        }

        const parsedPortProbe = parsePortExposureOutput(
          redactText(portProbeRes.stdout, secrets),
          nonce,
          secrets,
        );
        const nonceFail = failClosedProbeResult({
          targetId: target.id,
          probeName: 'Port exposure probe',
          probeResult: portProbeRes,
          nonceMatched: parsedPortProbe.nonceMatched,
          secrets,
        });
        if (nonceFail) {
          return nonceFail;
        }
        const portExposure = evaluatePortExposure({
          profile: selectedProfile,
          parsedProbe: parsedPortProbe,
          firewallRules,
          sysConfig,
          ...(firewallQueryError ? { firewallQueryError } : {}),
        });

        const plan = buildGuidedHardeningPlan({
          profile: selectedProfile,
          includeToolkitGuidance: true,
          advisorResult,
          portExposure,
        });

        const detection = await detectToolkitCapabilities({
          targetId: target.id,
          transport,
          detectedVersion,
          timeoutMs: target.policy.timeoutMs,
          secrets,
        });

        const phaseEntries: Array<[GuidedHardeningPhaseKey, readonly typeof plan.phases.phase1_safe[number][]]> = [
          ['phase1_safe', plan.phases.phase1_safe],
          ['phase2_network', plan.phases.phase2_network],
          ['phase3_lockout_guarded', plan.phases.phase3_lockout_guarded],
        ];

        const plannedByTool = new Map<
          ToolkitAutomatedToolName,
          { stepIds: string[]; lockoutRisk: boolean }
        >();
        const manualSteps: string[] = [];

        for (const [phaseKey, steps] of phaseEntries) {
          if (!selectedPhases.has(phaseKey)) continue;
          for (const step of steps) {
            const candidateTool =
              step.automatedTool ?? step.toolkitOption?.automatedTools[0];
            if (!candidateTool) {
              manualSteps.push(`${step.id}: ${step.title}`);
              continue;
            }
            if (tools && !tools.includes(candidateTool)) {
              continue;
            }
            const existing = plannedByTool.get(candidateTool) ?? {
              stepIds: [],
              lockoutRisk: false,
            };
            existing.stepIds.push(step.id);
            existing.lockoutRisk = existing.lockoutRisk || step.lockoutRisk;
            plannedByTool.set(candidateTool, existing);
          }
        }

        if (tools) {
          for (const requestedTool of tools) {
            if (!plannedByTool.has(requestedTool)) {
              plannedByTool.set(requestedTool, {
                stepIds: ['EXPLICIT_REQUEST'],
                lockoutRisk: requestedTool === 'hestia_harden_apply',
              });
            }
          }
        }

        const plannedScripts: PlannedToolkitScript[] = [];
        for (const [automatedTool, info] of plannedByTool.entries()) {
          const mapped = mapAutomatedToolToScript(automatedTool, effectiveHardenProfile);
          plannedScripts.push({
            automatedTool,
            scriptName: mapped.scriptName,
            args: mapped.args,
            stepIds: info.stepIds,
            lockoutRisk: info.lockoutRisk,
          });
        }

        const installedSet = new Set<string>(detection.installedScripts);
        const runnable = plannedScripts.filter((p) => installedSet.has(p.scriptName));
        const missing = plannedScripts.filter((p) => !installedSet.has(p.scriptName));

        const previews = plannedScripts.map((p) => ({
          automatedTool: p.automatedTool,
          scriptName: p.scriptName,
          args: p.args,
          installed: installedSet.has(p.scriptName),
          stepIds: p.stepIds,
          lockoutRisk: p.lockoutRisk,
          commandPreview: buildRemoteHestiaCommand({
            commandName: p.scriptName,
            args: p.args,
            binDir: target.binDir,
            execMode: target.sshExecMode,
          }),
        }));

        const previewSummary =
          previews.length > 0
            ? previews.map((p) => p.commandPreview).join(' && ')
            : `no automated toolkit steps matched (${selectedProfile})`;

        const planFingerprint = computePlanFingerprint({
          tool: 'hestia_guided_hardening_apply',
          targetId: target.id,
          steps: runnable.map((s) => ({
            id: s.automatedTool,
            script: s.scriptName,
            args: s.args,
          })),
          skipped: missing.map((s) => s.automatedTool),
        });
        effectiveCanonicalArgs = [...canonicalArgs, `plan=${planFingerprint}`];
        skippedMissingScripts = missing.map((m) => m.scriptName);
        manualOnlySteps = manualSteps;

        const gate = enforceCompositeConfirmationGate({
          server,
          executor,
          confirmationManager,
          ctx,
          target,
          detectedVersion,
          versionDriftWarning,
          secrets,
          toolName: 'hestia_guided_hardening_apply',
          commandLabel: `hardening:apply:${selectedProfile}`,
          canonicalArgs: effectiveCanonicalArgs,
          previewSummary,
          dryRun: dryFlag.dryRun,
          confirm,
          confirmationToken,
        });
        if (!gate.ok) return gate.result;

        if (dryFlag.dryRun) {
          return {
            content: [
              {
                type: 'text',
                text: [
                  ...(versionDriftWarning ? [`[VERSION DRIFT WARNING] ${versionDriftWarning}`] : []),
                  `Dry-run preview (profile=${selectedProfile}, planScore=${plan.score}/100, toolkitInstalled=${String(plan.toolkitInstalled)}): ${previews.length} toolkit wrapper(s) planned, ${missing.length} missing on host.`,
                  ...previews.map(
                    (p) =>
                      `- ${p.automatedTool} -> ${p.commandPreview} [installed=${String(p.installed)}, steps=${p.stepIds.join(',')}]`,
                  ),
                  ...(gate.issuedToken
                    ? [
                        `Confirmation token issued (single-use, expires ${new Date(gate.issuedToken.expiresAt).toISOString()}).`,
                      ]
                    : []),
                ].join('\n'),
              },
            ],
            structuredContent: {
              ok: true,
              dryRun: true,
              targetId: target.id,
              profile: selectedProfile,
              phases: [...selectedPhases],
              planScore: plan.score,
              toolkitInstalled: plan.toolkitInstalled,
              plannedActions: previews,
              missingScripts: missing.map((m) => m.scriptName),
              manualOnlySteps: manualSteps,
              ...(gate.issuedToken
                ? {
                    confirmationToken: gate.issuedToken.token,
                    confirmationExpiresAt: gate.issuedToken.expiresAt,
                  }
                : {}),
            },
          };
        }

        if (runnable.length === 0) {
          const reason =
            plannedScripts.length === 0
              ? 'No automated toolkit actions matched the selected phases/tools.'
              : `Required companion toolkit script(s) (${missing.map((m) => m.scriptName).join(', ')}) are not installed in ${target.binDir}. Run hestia_toolkit_manage (action="install") first.`;
          return {
            content: [{ type: 'text', text: reason }],
            structuredContent: {
              ok: false,
              targetId: target.id,
              reasonCode: plannedScripts.length === 0 ? 'NO_ACTIONS_PLANNED' : 'TOOLKIT_NOT_INSTALLED',
              reason,
              missingScripts: missing.map((m) => m.scriptName),
            },
            isError: true,
          };
        }

        await reportToolProgress(ctx, 1, 3, `Executing ${runnable.length} toolkit hardening script(s)`, secrets);

        for (const item of runnable) {
          if (effectiveSignal?.aborted) {
            const reason = mutationDispatched
              ? `Outcome uncertain: aborted guided hardening apply before running ${item.scriptName} (${results.length} prior step(s) executed).`
              : `Aborted guided hardening apply before running ${item.scriptName}.`;
            executor.recordAuditEvent({
              targetId: target.id,
              tool: 'hestia_guided_hardening_apply',
              command: `hardening:apply:${selectedProfile}`,
              risk: 'system',
              decision: 'error',
              reasonCode: 'ABORTED',
              argsHash: computeArgsHash(effectiveCanonicalArgs),
              redactedArgs: effectiveCanonicalArgs.map((a) => redactText(a, secrets)),
              ok: false,
              durationMs: Date.now() - startedAt,
            });
            return abortedCompositeResult(target.id, reason, {
              profile: selectedProfile,
              executed: results,
              ...(mutationDispatched ? { outcomeUncertain: true } : {}),
              skippedMissingScripts,
              manualOnlySteps,
            });
          }
          mutationDispatched = true;
          inFlightStep = item.scriptName;
          let res;
          try {
            res = await runToolkitCommand({
              targetId: target.id,
              scriptName: item.scriptName,
              args: item.args,
              timeoutMs: target.policy.longRunningTimeoutMs,
              maxOutputBytes: target.policy.maxOutputBytes,
            });
          } finally {
            inFlightStep = undefined;
          }
          results.push({
            automatedTool: item.automatedTool,
            scriptName: item.scriptName,
            ok: res.ok,
            exitCode: res.exitCode,
            stdout: redactText(res.stdout, secrets),
            stderr: redactText(res.stderr, secrets),
          });
        }

        const allOk = results.every((r) => r.ok);
        executor.recordAuditEvent({
          targetId: target.id,
          tool: 'hestia_guided_hardening_apply',
          command: `hardening:apply:${selectedProfile}`,
          risk: 'system',
          decision: 'allow',
          argsHash: computeArgsHash(effectiveCanonicalArgs),
          redactedArgs: effectiveCanonicalArgs.map((a) => redactText(a, secrets)),
          ok: allOk,
          durationMs: Date.now() - startedAt,
        });

        await reportToolProgress(ctx, 3, 3, 'Completed guided hardening apply', secrets);

          return {
            content: [
              {
                type: 'text',
                text: [
                  ...(versionDriftWarning ? [`[VERSION DRIFT WARNING] ${versionDriftWarning}`] : []),
                  `Guided hardening apply (${target.id}, profile=${selectedProfile}): executed=${results.length}, skippedMissing=${missing.length}, ok=${String(allOk)}.`,
                  ...results.map(
                    (r) => `- ${r.scriptName}: exit=${r.exitCode} ok=${String(r.ok)}`,
                  ),
                ].join('\n'),
              },
            ],
            structuredContent: {
              ok: allOk,
              targetId: target.id,
              profile: selectedProfile,
              executed: results,
              skippedMissingScripts,
              manualOnlySteps,
            },
            ...(allOk ? {} : { isError: true }),
          };
          }),
        );
      } catch (error) {
        const rawMessage = redactError(error, secrets);
        const isAbort = isAbortSignalError(error) || Boolean(effectiveSignal?.aborted);
        const isTimeout = /\b(aborted|timed out|exceeded deadline)\b/i.test(rawMessage);
        const message =
          mutationDispatched && !rawMessage.startsWith('Outcome uncertain:')
            ? `Outcome uncertain: ${inFlightStep ?? 'guided hardening'} may have executed before ${isAbort ? 'cancellation' : isTimeout ? 'timeout' : 'transport error'} (${rawMessage})`
            : rawMessage;
        executor.recordAuditEvent({
          targetId: target.id,
          tool: 'hestia_guided_hardening_apply',
          command: `hardening:apply:${selectedProfile}`,
          risk: 'system',
          decision: 'error',
          reasonCode: isAbort ? 'ABORTED' : 'TRANSPORT_ERROR',
          argsHash: computeArgsHash(effectiveCanonicalArgs),
          redactedArgs: effectiveCanonicalArgs.map((a) => redactText(a, secrets)),
          ok: false,
          durationMs: Date.now() - startedAt,
        });
        if (isAbort) {
          return abortedCompositeResult(target.id, message, {
            ...(mutationDispatched || results.length > 0
              ? {
                  profile: selectedProfile,
                  executed: results,
                  outcomeUncertain: mutationDispatched,
                  skippedMissingScripts,
                  manualOnlySteps,
                }
              : {}),
          });
        }
        if (mutationDispatched || results.length > 0) {
          return {
            content: [{ type: 'text', text: message }],
            structuredContent: {
              ok: false,
              targetId: target.id,
              reasonCode: 'TRANSPORT_ERROR',
              reason: message,
              profile: selectedProfile,
              executed: results,
              outcomeUncertain: mutationDispatched,
              skippedMissingScripts,
              manualOnlySteps,
            },
            isError: true,
          };
        }
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );

  // 2. Pro tool: hestia_apply_profile_firewall
  server.registerTool(
    'hestia_apply_profile_firewall',
    {
      title: 'Apply Profile-Based Firewall Rules (Anti-Lockout Guarded)',
      description:
        'Bridge hestia_port_exposure_audit findings to v-add-firewall-rule and v-update-firewall with strict anti-lockout guards protecting active SSH and HestiaCP panel (:8083) ports. Composite rule deletion via v-delete-firewall-rule is disabled until HestiaCP supports a cross-writer host rule lock; any recommended deletions are returned as deferredDeletions for explicit review. Requires HESTIACP_ALLOW_WRITE=true and HESTIACP_ALLOW_SYSTEM=true (Pro/Ultra). Defaults dry_run=true; requires confirm=true to execute.',
      inputSchema: z.object({
        profile: z
          .enum(SERVER_SECURITY_PROFILES)
          .optional()
          .describe('Server security posture profile (default "public_hosting").'),
        adminCidrs: z
          .array(z.string().min(1).max(64))
          .max(16)
          .optional()
          .describe('Trusted admin/VPN IPv4/IPv6 addresses or CIDRs allowed to access panel/SSH.'),
        customSshPort: z
          .number()
          .int()
          .min(1)
          .max(65535)
          .optional()
          .describe('Custom SSH port to protect against lockout in addition to port 22 and detected SSH listeners.'),
        allowRiskyManagementRuleDelete: z
          .boolean()
          .optional()
          .describe('Explicit override allowing deletion of rules touching active SSH or HestiaCP panel (:8083) ports (default false).'),
        deleteRuleIds: z
          .array(z.string().regex(/^[0-9]{1,6}$/, 'Rule ID must be numeric.'))
          .max(20)
          .optional()
          .describe('Optional explicit numeric firewall rule IDs to remove (subject to anti-lockout guard).'),
        addRules: z
          .array(
            z.object({
              action: z.enum(['ACCEPT', 'DROP']),
              ip: z.string().min(1).max(64),
              port: z.string().min(1).max(64),
              protocol: z.enum(['TCP', 'UDP', 'ICMP']).optional(),
              comment: z.string().min(1).max(64).optional(),
            }),
          )
          .max(16)
          .optional()
          .describe('Optional additional firewall rules to apply.'),
        syncFirewall: z
          .boolean()
          .optional()
          .describe('Run v-update-firewall after modifying rules (default true).'),
        dry_run: dryRunAliasField,
        dryRun: dryRunField,
        confirm: confirmField,
        confirmationToken: confirmationTokenField,
        targetId: targetIdField,
      }),
      annotations: PRO_ULTRA_SYSTEM_ANNOTATIONS,
    },
    async (
      {
        profile,
        adminCidrs,
        customSshPort,
        allowRiskyManagementRuleDelete,
        deleteRuleIds,
        addRules,
        syncFirewall,
        dry_run,
        dryRun,
        confirm,
        confirmationToken,
        targetId,
      },
      ctx,
    ) => {
      const dryFlag = resolveDryRunFlag(dry_run, dryRun);
      if (!dryFlag.ok) return dryFlag.error;

      const selectedProfile: ServerSecurityProfile = profile ?? 'public_hosting';
      const validatedAdminCidrs: string[] = [];
      for (const cidr of adminCidrs ?? []) {
        const ipCheck = validateArgValue('ip', cidr);
        if (!ipCheck.ok) {
          return invalidArgsResult(`Invalid adminCidr "${cidr}": ${ipCheck.error}`);
        }
        validatedAdminCidrs.push(ipCheck.value);
      }

      const validatedAddRules: PlannedFirewallAddition[] = [];
      for (const rule of addRules ?? []) {
        const ipCheck = validateArgValue('ip', rule.ip);
        if (!ipCheck.ok) {
          return invalidArgsResult(`Invalid addRules ip "${rule.ip}": ${ipCheck.error}`);
        }
        const portCheck = validateArgValue('port', rule.port);
        if (!portCheck.ok) {
          return invalidArgsResult(`Invalid addRules port "${rule.port}": ${portCheck.error}`);
        }
        const commentText = rule.comment ?? 'MCP-PROFILE-FW';
        const commentCheck = validateArgValue('identifier', commentText);
        if (!commentCheck.ok) {
          return invalidArgsResult(`Invalid addRules comment "${commentText}": ${commentCheck.error}`);
        }
        validatedAddRules.push({
          action: rule.action,
          ip: ipCheck.value,
          port: portCheck.value,
          protocol: rule.protocol ?? 'TCP',
          comment: commentCheck.value,
          reason: 'Explicit addRules request',
        });
      }

      const canonicalArgs = [
        selectedProfile,
        `sync:${syncFirewall !== false}`,
        ...validatedAdminCidrs,
        ...(customSshPort !== undefined ? [`ssh:${customSshPort}`] : []),
        ...(allowRiskyManagementRuleDelete ? ['risky-delete-ok'] : []),
        ...(deleteRuleIds ?? []).map((id) => `del:${id}`),
        ...validatedAddRules.map((r) => `${r.action}:${r.ip}:${r.port}:${r.protocol}:${r.comment}`),
      ];

      const mcpContext = buildExecutorMcpContext(server, ctx);
      const effectiveSignal = mcpContext.signal ?? getCurrentAbortSignal();
      const precheck = await resolveCompositeTargetAndPolicy({
        executor,
        toolName: 'hestia_apply_profile_firewall',
        commandLabel: `firewall:apply_profile:${selectedProfile}`,
        targetId,
        canonicalArgs,
        signal: effectiveSignal,
      });
      if (!precheck.ok) return precheck.result;

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = precheck;
      const startedAt = Date.now();
      let effectiveCanonicalArgs: readonly string[] = canonicalArgs;
      let planWarnings: readonly string[] = [];
      let mutationDispatched = false;
      let inFlightStep: string | undefined;
      const executedSteps: Array<{
        readonly command: string;
        readonly args: readonly string[];
        readonly ok: boolean;
        readonly exitCode: number;
        readonly stderr: string;
      }> = [];

      try {
        return await withTargetCompositeLock<CallToolResult | InputRequiredResult>(
          target.id,
          effectiveSignal,
          () =>
            runWithAbortSignal(effectiveSignal, async (): Promise<CallToolResult | InputRequiredResult> => {
              if (effectiveSignal?.aborted) {
                executor.recordAuditEvent({
                  targetId: target.id,
                  tool: 'hestia_apply_profile_firewall',
                  command: `firewall:apply_profile:${selectedProfile}`,
                  risk: 'system',
                  decision: 'error',
                  reasonCode: 'ABORTED',
                  argsHash: computeArgsHash(effectiveCanonicalArgs),
                  redactedArgs: effectiveCanonicalArgs.map((a) => redactText(a, secrets)),
                  ok: false,
                  durationMs: Date.now() - startedAt,
                });
                return abortedCompositeResult(
                  target.id,
                  'Operation cancelled before starting profile firewall application.',
                );
              }

              await reportToolProgress(ctx, 0, 3, 'Running live port exposure and firewall audit', secrets);
        const nonce = randomBytes(6).toString('hex');
        const probeRes = await transport.executeRegisteredProbe!({
          targetId: target.id,
          probeId: EXT_PROBE_IDS.portExposureAudit,
          params: { nonce },
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: Math.min(target.policy.maxOutputBytes, 131_072),
        });
        const earlyProbeFail = failClosedProbeResult({
          targetId: target.id,
          probeName: 'Port exposure probe',
          probeResult: probeRes,
          secrets,
        });
        if (earlyProbeFail) {
          return earlyProbeFail;
        }

        const fwRes = await executeCatalogRead({
          transport,
          target,
          commandName: 'v-list-firewall',
          args: ['json'],
        });
        const firewallRules = fwRes.ok ? (extractParsedRecord(fwRes, secrets) ?? null) : null;
        const firewallQueryError = !fwRes.ok
          ? redactText(fwRes.stderr || `exit ${fwRes.exitCode}`, secrets)
          : !firewallRules
            ? 'v-list-firewall returned non-JSON or empty output.'
            : undefined;

        let sysConfig: Record<string, unknown> | null = null;
        try {
          const cfgRes = await executeCatalogRead({
            transport,
            target,
            commandName: 'v-list-sys-config',
            args: ['json'],
          });
          if (cfgRes.ok) {
            sysConfig = extractParsedRecord(cfgRes, secrets) ?? null;
          }
        } catch {
          // Non-fatal fallback.
        }

        const parsedProbe = parsePortExposureOutput(
          redactText(probeRes.stdout, secrets),
          nonce,
          secrets,
        );
        const nonceFail = failClosedProbeResult({
          targetId: target.id,
          probeName: 'Port exposure probe',
          probeResult: probeRes,
          nonceMatched: parsedProbe.nonceMatched,
          secrets,
        });
        if (nonceFail) {
          return nonceFail;
        }
        const evaluation = evaluatePortExposure({
          profile: selectedProfile,
          parsedProbe,
          firewallRules,
          sysConfig,
          ...(firewallQueryError ? { firewallQueryError } : {}),
        });

        const protectedSshPorts = new Set<number>([22]);
        if (customSshPort !== undefined) {
          protectedSshPorts.add(customSshPort);
        }
        for (const listener of parsedProbe.listeningPorts) {
          if (listener.serviceHint === 'ssh') {
            protectedSshPorts.add(listener.port);
          }
        }
        const protectedPanelPorts = new Set<number>([
          8083,
          evaluation.firewallSummary.panelPort,
        ]);

        const activeRules = extractActiveFirewallRules(firewallRules);
        const plan = buildProfileFirewallPlan({
          profile: selectedProfile,
          evaluation,
          activeRules,
          protectedSshPorts,
          protectedPanelPorts,
          adminCidrs: validatedAdminCidrs,
          allowRiskyManagementRuleDelete: allowRiskyManagementRuleDelete === true,
          explicitDeleteRuleIds: deleteRuleIds ?? [],
          explicitAddRules: validatedAddRules,
        });

        if (!plan.ok) {
          return {
            content: [{ type: 'text', text: plan.reason }],
            structuredContent: {
              ok: false,
              targetId: target.id,
              reasonCode: plan.reasonCode,
              reason: plan.reason,
              protectedSshPorts: [...protectedSshPorts],
              protectedPanelPorts: [...protectedPanelPorts],
            },
            isError: true,
          };
        }

        const commandPreviews: string[] = [
          ...plan.additions.map((a) =>
            buildRemoteHestiaCommand({
              commandName: 'v-add-firewall-rule',
              args: packPositionalArgs([a.action, a.ip, a.port, a.protocol, a.comment]),
              binDir: target.binDir,
              execMode: target.sshExecMode,
            }),
          ),
          ...(plan.additions.length > 0 && syncFirewall !== false
            ? [
                buildRemoteHestiaCommand({
                  commandName: 'v-update-firewall',
                  args: [],
                  binDir: target.binDir,
                  execMode: target.sshExecMode,
                }),
              ]
            : []),
        ];

        const compositeWarnings: string[] = [
          ...plan.warnings,
          ...(plan.deletions.length > 0
            ? [
                `Composite rule deletion is disabled because HestiaCP lacks a cross-writer host lock for numeric rule IDs (${plan.deletions.length} deletion candidate(s) deferred to deferredDeletions; remove individually via hestia_delete_firewall_rule after verifying live IDs).`,
              ]
            : []),
        ];

        const previewSummary =
          commandPreviews.length > 0
            ? commandPreviews.join(' && ')
            : `no firewall rule additions required (${selectedProfile})`;

        const planFingerprint = computePlanFingerprint({
          tool: 'hestia_apply_profile_firewall',
          targetId: target.id,
          profile: selectedProfile,
          syncFirewall: syncFirewall !== false,
          additions: plan.additions,
          deferredDeletionCount: plan.deletions.length,
          explicitDeleteRuleIds: deleteRuleIds ?? [],
        });
        effectiveCanonicalArgs = [...canonicalArgs, `plan=${planFingerprint}`];
        planWarnings = compositeWarnings;

        const gate = enforceCompositeConfirmationGate({
          server,
          executor,
          confirmationManager,
          ctx,
          target,
          detectedVersion,
          versionDriftWarning,
          secrets,
          toolName: 'hestia_apply_profile_firewall',
          commandLabel: `firewall:apply_profile:${selectedProfile}`,
          canonicalArgs: effectiveCanonicalArgs,
          previewSummary,
          dryRun: dryFlag.dryRun,
          confirm,
          confirmationToken,
        });
        if (!gate.ok) return gate.result;

        if (dryFlag.dryRun) {
          return {
            content: [
              {
                type: 'text',
                text: [
                  ...(versionDriftWarning ? [`[VERSION DRIFT WARNING] ${versionDriftWarning}`] : []),
                  `Dry-run firewall plan (profile=${selectedProfile}, exposureScore=${evaluation.exposureScore}/100): add=${plan.additions.length}, deferredDelete=${plan.deletions.length}.`,
                  ...compositeWarnings.map((w) => `[WARNING] ${w}`),
                  ...commandPreviews.map((c) => `- ${c}`),
                  ...(gate.issuedToken
                    ? [
                        `Confirmation token issued (single-use, expires ${new Date(gate.issuedToken.expiresAt).toISOString()}).`,
                      ]
                    : []),
                ].join('\n'),
              },
            ],
            structuredContent: {
              ok: true,
              dryRun: true,
              targetId: target.id,
              profile: selectedProfile,
              exposureScore: evaluation.exposureScore,
              protectedSshPorts: [...protectedSshPorts],
              protectedPanelPorts: [...protectedPanelPorts],
              additions: plan.additions,
              deletions: [],
              deferredDeletions: plan.deletions,
              commandPreviews,
              warnings: compositeWarnings,
              ...(gate.issuedToken
                ? {
                    confirmationToken: gate.issuedToken.token,
                    confirmationExpiresAt: gate.issuedToken.expiresAt,
                  }
                : {}),
            },
          };
        }

        const addCmdSpec = getCommand('v-add-firewall-rule');
        const updCmdSpec = getCommand('v-update-firewall');
        if (!addCmdSpec || !updCmdSpec) {
          throw new Error('Required firewall catalog commands are missing.');
        }

        const runValidatedFirewallCmd = async (
          commandName: string,
          rawArgs: readonly string[],
        ) => {
          const check = evaluateAndValidateInvocation({
            target,
            commandName,
            rawArgs,
            detectedVersion,
            dryRun: false,
          });
          if (!check.allowed) {
            throw new Error(check.decision.reason);
          }
          mutationDispatched = true;
          inFlightStep = commandName;
          let res;
          try {
            res = await transport.execute({
              targetId: target.id,
              command: check.invocation.command,
              args: check.invocation.args,
              redactedArgs: check.invocation.redactedArgs,
              timeoutMs: target.policy.timeoutMs,
              maxOutputBytes: target.policy.maxOutputBytes,
            });
          } finally {
            inFlightStep = undefined;
          }
          executedSteps.push({
            command: commandName,
            args: check.invocation.redactedArgs,
            ok: res.ok,
            exitCode: res.exitCode,
            stderr: redactText(res.stderr, secrets),
          });
          return res;
        };

        const redactedEffectiveArgs = effectiveCanonicalArgs.map((a) => redactText(a, secrets));
        const effectiveArgsHash = computeArgsHash(effectiveCanonicalArgs);
        const recordFirewallErrorAudit = (
          reasonCode: string,
          exitCode?: number,
          decision: AuditDecision = 'error',
        ): void => {
          executor.recordAuditEvent({
            targetId: target.id,
            tool: 'hestia_apply_profile_firewall',
            command: `firewall:apply_profile:${selectedProfile}`,
            risk: 'system',
            decision,
            reasonCode,
            argsHash: effectiveArgsHash,
            redactedArgs: redactedEffectiveArgs,
            ...(exitCode !== undefined ? { exitCode } : {}),
            ok: false,
            durationMs: Date.now() - startedAt,
          });
        };
        const abortFirewallRun = (stage: string): CallToolResult => {
          const reason = mutationDispatched
            ? `Outcome uncertain: aborted profile firewall application before ${stage} (${executedSteps.length} prior step(s) executed).`
            : `Aborted profile firewall application before ${stage}.`;
          recordFirewallErrorAudit('ABORTED');
          return abortedCompositeResult(target.id, reason, {
            executedSteps,
            ...(mutationDispatched ? { outcomeUncertain: true } : {}),
            warnings: compositeWarnings,
          });
        };

        if ((deleteRuleIds?.length ?? 0) > 0) {
          const reason =
            'Composite firewall deletions are disabled in hestia_apply_profile_firewall because HestiaCP lacks a cross-writer host lock for numeric rule IDs. Verify live rules and invoke hestia_delete_firewall_rule individually.';
          recordFirewallErrorAudit('FIREWALL_DELETE_UNSUPPORTED_IN_COMPOSITE', undefined, 'deny');
          return {
            content: [{ type: 'text', text: reason }],
            structuredContent: {
              ok: false,
              targetId: target.id,
              reasonCode: 'FIREWALL_DELETE_UNSUPPORTED_IN_COMPOSITE',
              reason,
              deferredDeletions: plan.deletions,
              executedSteps,
              warnings: compositeWarnings,
            },
            isError: true,
          };
        }

        await reportToolProgress(ctx, 1, 2, 'Applying firewall rule additions', secrets);
        for (const addition of plan.additions) {
          if (effectiveSignal?.aborted) {
            return abortFirewallRun('v-add-firewall-rule');
          }
          const res = await runValidatedFirewallCmd(
            'v-add-firewall-rule',
            packPositionalArgs([
              addition.action,
              addition.ip,
              addition.port,
              addition.protocol,
              addition.comment,
            ]),
          );
          if (!res.ok) {
            recordFirewallErrorAudit('FIREWALL_ADD_FAILED', res.exitCode);
            return {
              content: [
                {
                  type: 'text',
                  text: `Aborted firewall application during v-add-firewall-rule (exit=${res.exitCode}): ${redactText(res.stderr, secrets)}`,
                },
              ],
              structuredContent: {
                ok: false,
                targetId: target.id,
                reasonCode: 'FIREWALL_ADD_FAILED',
                executedSteps,
                deferredDeletions: plan.deletions,
                warnings: compositeWarnings,
              },
              isError: true,
            };
          }
        }

        if (plan.additions.length > 0 && syncFirewall !== false) {
          if (effectiveSignal?.aborted) {
            return abortFirewallRun('v-update-firewall');
          }
          await runValidatedFirewallCmd('v-update-firewall', []);
        }

        const allOk = executedSteps.every((s) => s.ok);
        executor.recordAuditEvent({
          targetId: target.id,
          tool: 'hestia_apply_profile_firewall',
          command: `firewall:apply_profile:${selectedProfile}`,
          risk: 'system',
          decision: allOk ? 'allow' : 'error',
          argsHash: effectiveArgsHash,
          redactedArgs: redactedEffectiveArgs,
          ok: allOk,
          durationMs: Date.now() - startedAt,
        });
        await reportToolProgress(ctx, 2, 2, 'Completed profile firewall application', secrets);

        return {
          content: [
            {
              type: 'text',
              text: [
                ...(versionDriftWarning ? [`[VERSION DRIFT WARNING] ${versionDriftWarning}`] : []),
                `Applied profile firewall (${target.id}, profile=${selectedProfile}): additions=${plan.additions.length}, deleted=0 (deferredDeletions=${plan.deletions.length}), steps=${executedSteps.length}, ok=${String(allOk)}.`,
                ...compositeWarnings.map((w) => `[WARNING] ${w}`),
              ].join('\n'),
            },
          ],
          structuredContent: {
            ok: allOk,
            dryRun: false,
            targetId: target.id,
            profile: selectedProfile,
            protectedSshPorts: [...protectedSshPorts],
            protectedPanelPorts: [...protectedPanelPorts],
            addedCount: plan.additions.length,
            deletedCount: 0,
            deferredDeletions: plan.deletions,
            executedSteps,
            warnings: compositeWarnings,
          },
          ...(allOk ? {} : { isError: true }),
        };
          }),
        );
      } catch (error) {
        const rawMessage = redactError(error, secrets);
        const isAbort = isAbortSignalError(error) || Boolean(effectiveSignal?.aborted);
        const isTimeout = /\b(aborted|timed out|exceeded deadline)\b/i.test(rawMessage);
        const message =
          mutationDispatched && !rawMessage.startsWith('Outcome uncertain:')
            ? `Outcome uncertain: ${inFlightStep ?? 'firewall step'} may have executed before ${isAbort ? 'cancellation' : isTimeout ? 'timeout' : 'transport error'} (${rawMessage})`
            : rawMessage;
        executor.recordAuditEvent({
          targetId: target.id,
          tool: 'hestia_apply_profile_firewall',
          command: `firewall:apply_profile:${selectedProfile}`,
          risk: 'system',
          decision: 'error',
          reasonCode: isAbort ? 'ABORTED' : 'TRANSPORT_ERROR',
          argsHash: computeArgsHash(effectiveCanonicalArgs),
          redactedArgs: effectiveCanonicalArgs.map((a) => redactText(a, secrets)),
          ok: false,
          durationMs: Date.now() - startedAt,
        });
        if (isAbort) {
          return abortedCompositeResult(target.id, message, {
            ...(mutationDispatched || executedSteps.length > 0
              ? {
                  profile: selectedProfile,
                  executedSteps,
                  outcomeUncertain: mutationDispatched,
                  warnings: planWarnings,
                }
              : {}),
          });
        }
        if (mutationDispatched || executedSteps.length > 0) {
          return {
            content: [{ type: 'text', text: message }],
            structuredContent: {
              ok: false,
              targetId: target.id,
              reasonCode: 'TRANSPORT_ERROR',
              reason: message,
              profile: selectedProfile,
              executedSteps,
              outcomeUncertain: mutationDispatched,
              warnings: planWarnings,
            },
            isError: true,
          };
        }
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );

  // 3. Pro tool: hestia_host_sysctl_apply
  server.registerTool(
    'hestia_host_sysctl_apply',
    {
      title: 'Apply or Rollback Host Sysctl Hardening',
      description: `Write allowlisted kernel/network sysctl settings to ${HESTIA_MCP_SYSCTL_CONF_PATH} and apply via sysctl --system, or restore the prior backup (rollback) over direct SSH. Requires HESTIACP_ALLOW_WRITE=true, HESTIACP_ALLOW_SYSTEM=true, and direct SSH mode. Defaults dry_run=true; requires confirm=true to execute.`,
      inputSchema: z.object({
        action: z
          .enum(['apply', 'rollback'])
          .optional()
          .describe('Action: "apply" (default) or "rollback".'),
        profile: z
          .enum(HOST_SYSCTL_PROFILES)
          .optional()
          .describe('Sysctl hardening preset ("baseline_hardening", "network_bbr", or "strict_kernel").'),
        settings: z
          .record(z.string().min(1).max(128), z.union([z.string().max(32), z.number()]))
          .optional()
          .describe(
            `Optional allowlisted sysctl key/value overrides (${Object.keys(HOST_SYSCTL_ALLOWLIST).slice(0, 6).join(', ')}, ...).`,
          ),
        dry_run: dryRunAliasField,
        dryRun: dryRunField,
        confirm: confirmField,
        confirmationToken: confirmationTokenField,
        targetId: targetIdField,
      }),
      annotations: PRO_ULTRA_SYSTEM_ANNOTATIONS,
    },
    async (
      { action, profile, settings, dry_run, dryRun, confirm, confirmationToken, targetId },
      ctx,
    ) => {
      const dryFlag = resolveDryRunFlag(dry_run, dryRun);
      if (!dryFlag.ok) return dryFlag.error;

      const selectedAction = action ?? 'apply';
      let validatedSettings: Readonly<Record<string, string>> | undefined;
      if (selectedAction === 'apply') {
        try {
          validatedSettings = validateAndResolveSysctlSettings(
            profile ?? (!settings ? 'baseline_hardening' : undefined),
            settings,
          );
        } catch (err) {
          return invalidArgsResult(err instanceof Error ? err.message : String(err));
        }
      } else if (profile !== undefined || settings !== undefined) {
        return invalidArgsResult('profile and settings must not be provided when action="rollback".');
      }

      const canonicalArgs =
        selectedAction === 'rollback'
          ? ['rollback']
          : [
              'apply',
              ...(profile ? [profile] : []),
              ...Object.entries(validatedSettings ?? {})
                .sort(([a], [b]) => a.localeCompare(b))
                .map(([k, v]) => `${k}=${v}`),
            ];

      return executeHostMutationWithGates({
        server,
        registry,
        executor,
        confirmationManager,
        ctx,
        toolName: 'hestia_host_sysctl_apply',
        commandLabel: `host:sysctl:${selectedAction}`,
        risk: 'system',
        targetId,
        dryRun: dryFlag.dryRun,
        confirm,
        confirmationToken,
        canonicalArgs,
        checkTargetUnsupported: (target) => {
          if (!target.policy.allowWrite) {
            return {
              reasonCode: 'RISK_NOT_ALLOWED',
              reason: `hestia_host_sysctl_apply requires allowWrite=true on target "${target.id}".`,
            };
          }
          if (target.transport === 'ssh' && target.sshExecMode === 'sudo') {
            return {
              reasonCode: 'SUDO_LITERAL_UNSUPPORTED',
              reason:
                'hestia_host_sysctl_apply writes /etc/sysctl.d/99-hestiacp-mcp-hardening.conf and requires direct SSH mode (sshExecMode="direct").',
            };
          }
          return undefined;
        },
        buildRequest: (target) => ({
          kind: 'sysctl_apply',
          targetId: target.id,
          action: selectedAction,
          ...(selectedAction === 'apply' && validatedSettings
            ? { settings: validatedSettings }
            : {}),
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: target.policy.maxOutputBytes,
        }),
        classifyFailure: ({ stderr }) => {
          if (stderr.includes('SYSCTL_APPLY_ROLLED_BACK')) {
            return {
              reasonCode: 'SYSCTL_APPLY_ROLLED_BACK',
              reason: 'sysctl --system failed; configuration was automatically rolled back.',
            };
          }
          if (stderr.includes('SYSCTL_SYMLINK_REFUSED')) {
            return {
              reasonCode: 'SYSCTL_SYMLINK_REFUSED',
              reason: 'Refused to write or restore sysctl file because a symlink was detected.',
            };
          }
          return undefined;
        },
      });
    },
  );
  }

  // Ultra-only tools (MUST NOT register in basic, medium, or pro)
  if (!hasUltra) {
    return;
  }

  // 4. Ultra tool: hestia_ultra_apt_security_upgrade
  server.registerTool(
    'hestia_ultra_apt_security_upgrade',
    {
      title: 'Run Safe Non-Interactive APT Security Upgrade (Ultra)',
      description:
        'Execute dpkg --audit pre-check, apt-get update, safe non-interactive APT security/safe upgrade (--force-confdef --force-confold), post dpkg --audit, and core service health checks. Requires Ultra mode (allowDestructive && allowSystem). Defaults dry_run=true; requires confirm=true to execute.',
      inputSchema: z.object({
        mode: z
          .enum(HOST_APT_UPGRADE_MODES)
          .optional()
          .describe('Upgrade mode: "security_only" (default) or "safe_upgrade".'),
        dry_run: dryRunAliasField,
        dryRun: dryRunField,
        confirm: confirmField,
        confirmationToken: confirmationTokenField,
        targetId: targetIdField,
      }),
      annotations: PRO_ULTRA_SYSTEM_ANNOTATIONS,
    },
    async ({ mode, dry_run, dryRun, confirm, confirmationToken, targetId }, ctx) => {
      const dryFlag = resolveDryRunFlag(dry_run, dryRun);
      if (!dryFlag.ok) return dryFlag.error;

      const selectedMode = mode ?? 'security_only';

      return executeHostMutationWithGates({
        server,
        registry,
        executor,
        confirmationManager,
        ctx,
        toolName: 'hestia_ultra_apt_security_upgrade',
        commandLabel: `host:apt:${selectedMode}`,
        risk: 'system',
        targetId,
        dryRun: dryFlag.dryRun,
        confirm,
        confirmationToken,
        canonicalArgs: [selectedMode],
        checkTargetUnsupported: (target) => {
          if (!target.policy.allowDestructive || !target.policy.allowWrite) {
            return {
              reasonCode: 'RISK_NOT_ALLOWED',
              reason: `hestia_ultra_apt_security_upgrade is restricted to Ultra mode (allowDestructive=true and allowSystem=true) on target "${target.id}".`,
            };
          }
          if (target.transport === 'ssh' && target.sshExecMode === 'sudo') {
            return {
              reasonCode: 'SUDO_LITERAL_UNSUPPORTED',
              reason:
                'hestia_ultra_apt_security_upgrade requires direct SSH mode (sshExecMode="direct") because sudoers and env_reset cannot safely execute non-interactive APT or unattended-upgrade runs.',
            };
          }
          return undefined;
        },
        buildRequest: (target) => ({
          kind: 'apt_security_upgrade',
          targetId: target.id,
          mode: selectedMode,
          timeoutMs: target.policy.longRunningTimeoutMs,
          maxOutputBytes: target.policy.maxOutputBytes,
        }),
        classifyFailure: ({ stderr }) => {
          const hasMarker = (marker: string): boolean =>
            new RegExp(`(?:^|\\r?\\n)${marker}(?:\\r?\\n|$)`).test(stderr);
          if (hasMarker('UNATTENDED_UPGRADE_REQUIRED')) {
            return {
              reasonCode: 'UNATTENDED_UPGRADE_REQUIRED',
              reason:
                'unattended-upgrade is not installed on the target host (required for mode="security_only").',
            };
          }
          if (hasMarker('APT_SECURITY_POLICY_UNSUPPORTED')) {
            return {
              reasonCode: 'APT_SECURITY_POLICY_UNSUPPORTED',
              reason:
                'Configured Unattended-Upgrade origins include non-security sources or no security origin; refusing mode="security_only" before apt-get update.',
            };
          }
          if (hasMarker('POST_DPKG_AUDIT_FAILED')) {
            return {
              reasonCode: 'POST_DPKG_AUDIT_FAILED',
              reason: 'Post-upgrade dpkg --audit reported incomplete package state.',
            };
          }
          if (hasMarker('DPKG_AUDIT_FAILED')) {
            return {
              reasonCode: 'DPKG_AUDIT_FAILED',
              reason: 'Pre-upgrade dpkg --audit reported broken or unconfigured packages; upgrade aborted.',
            };
          }
          if (hasMarker('POST_UPGRADE_SERVICE_DEGRADED')) {
            return {
              reasonCode: 'POST_UPGRADE_SERVICE_DEGRADED',
              reason:
                'One or more core services that were active before the upgrade are no longer active afterwards.',
            };
          }
          return undefined;
        },
        onAfterExecute: (target) => {
          (
            executor as { invalidateTargetVersion?: (id: string) => void }
          ).invalidateTargetVersion?.(target.id);
        },
      });
    },
  );

  // 5. Ultra tool: hestia_ultra_bulk_cleanup
  const ULTRA_BULK_CLEANUP_ACTION_EFFECTS: Readonly<
    Record<HostUltraBulkCleanupAction, 'global' | 'whole_account'>
  > = {
    apt_clean: 'global',
    apt_autoremove: 'global',
    journal_vacuum: 'global',
    hst_backups_retention: 'global',
    stale_backup_tmp: 'whole_account',
    stale_ssl_tmp: 'whole_account',
    stale_php_sessions: 'whole_account',
    empty_wp_debug_logs: 'whole_account',
  };

  server.registerTool(
    'hestia_ultra_bulk_cleanup',
    {
      title: 'Run Bounded Bulk System & Hygiene Cleanup (Ultra)',
      description:
        'Execute bounded bulk disk cleanup (apt-get clean, optional apt-get autoremove, journalctl --vacuum-time=7d, stale /backup/tmp.*, /home/*/web/*/private/tmp.*, stale PHP sessions, 0-byte wp-content/debug.log, and /root/hst_backups retention). Requires Ultra mode (allowDestructive && allowSystem). Defaults dry_run=true; requires confirm=true to execute.',
      inputSchema: z.object({
        actions: z
          .array(z.enum(HOST_ULTRA_BULK_CLEANUP_ACTIONS))
          .min(1)
          .max(8)
          .optional()
          .describe('Bounded cleanup actions (defaults to safe hygiene + journal + apt_clean + hst_backups_retention, excluding apt_autoremove).'),
        includeAutoremove: z
          .boolean()
          .optional()
          .describe('Include apt-get autoremove -y in default cleanup actions (default false).'),
        user: z
          .string()
          .min(1)
          .max(64)
          .optional()
          .describe('Optional HestiaCP username to scope /home/<user> cleanup.'),
        vacuumTime: z
          .enum(HOST_VACUUM_TIMES)
          .optional()
          .describe('Journalctl vacuum retention window (default "7d").'),
        hstBackupsKeep: z
          .number()
          .int()
          .min(1)
          .max(20)
          .optional()
          .describe('Number of newest /root/hst_backups entries to retain (1-20, default 3).'),
        dry_run: dryRunAliasField,
        dryRun: dryRunField,
        confirm: confirmField,
        confirmationToken: confirmationTokenField,
        targetId: targetIdField,
      }),
      annotations: PRO_ULTRA_SYSTEM_ANNOTATIONS,
    },
    async (
      {
        actions,
        includeAutoremove,
        user,
        vacuumTime,
        hstBackupsKeep,
        dry_run,
        dryRun,
        confirm,
        confirmationToken,
        targetId,
      },
      ctx,
    ) => {
      const dryFlag = resolveDryRunFlag(dry_run, dryRun);
      if (!dryFlag.ok) return dryFlag.error;

      let validatedUser: string | undefined;
      if (user !== undefined) {
        const uCheck = ARG_VALIDATORS.user.safeParse(user);
        if (!uCheck.success || uCheck.data.includes('..') || uCheck.data.includes('/')) {
          return invalidArgsResult('Invalid HestiaCP username.');
        }
        validatedUser = uCheck.data;
      }

      const resolvedActions = [
        ...new Set<HostUltraBulkCleanupAction>([
          ...(actions ?? DEFAULT_BULK_CLEANUP_ACTIONS),
          ...(includeAutoremove ? (['apt_autoremove'] as const) : []),
        ]),
      ];
      const effectiveVacuumTime = vacuumTime ?? '7d';
      const effectiveKeep = hstBackupsKeep ?? 3;

      const canonicalArgs = [
        ...resolvedActions,
        ...(validatedUser ? [`user:${validatedUser}`] : []),
        `vacuum:${effectiveVacuumTime}`,
        `keep:${effectiveKeep}`,
      ];
      const hasGlobalAction = resolvedActions.some(
        (action) => ULTRA_BULK_CLEANUP_ACTION_EFFECTS[action] === 'global',
      );

      return executeHostMutationWithGates({
        server,
        registry,
        executor,
        confirmationManager,
        ctx,
        toolName: 'hestia_ultra_bulk_cleanup',
        commandLabel: `host:ultra_bulk_cleanup:${resolvedActions.join(',')}`,
        risk: 'system',
        targetId,
        dryRun: dryFlag.dryRun,
        confirm,
        confirmationToken,
        canonicalArgs,
        scope: {
          ...(validatedUser !== undefined ? { user: validatedUser } : {}),
          globalAllUsers: hasGlobalAction || validatedUser === undefined,
          wholeAccount: true,
        },
        checkTargetUnsupported: (target) => {
          if (!target.policy.allowDestructive || !target.policy.allowWrite) {
            return {
              reasonCode: 'RISK_NOT_ALLOWED',
              reason: `hestia_ultra_bulk_cleanup is restricted to Ultra mode (allowDestructive=true and allowSystem=true) on target "${target.id}".`,
            };
          }
          if (target.transport === 'ssh' && target.sshExecMode === 'sudo') {
            return {
              reasonCode: 'SUDO_LITERAL_UNSUPPORTED',
              reason:
                'hestia_ultra_bulk_cleanup requires direct SSH mode (sshExecMode="direct") because sudoers, env_reset, and unprivileged tenant cleanup cannot safely execute in sudo mode.',
            };
          }
          return undefined;
        },
        buildRequest: (target) => ({
          kind: 'ultra_bulk_cleanup',
          targetId: target.id,
          actions: resolvedActions,
          ...(validatedUser ? { user: validatedUser } : {}),
          vacuumTime: effectiveVacuumTime,
          hstBackupsKeep: effectiveKeep,
          timeoutMs: target.policy.longRunningTimeoutMs,
          maxOutputBytes: target.policy.maxOutputBytes,
        }),
      });
    },
  );
}
