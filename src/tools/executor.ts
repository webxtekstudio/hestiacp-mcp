import {
  acceptedContent,
  inputRequired,
  inputResponse,
  type CallToolResult,
  type InputRequiredResult,
  type InputResponses,
} from '@modelcontextprotocol/server';
import { z } from 'zod';
import { getCommand, VERIFIED_HESTIA_VERSION } from '../catalog/query.js';
import type { CommandSpec, RiskClass } from '../catalog/types.js';
import type { TargetConfig } from '../config/env.js';
import {
  assertSafeOverlayCommandDefinition,
  type OverlayCommandDefinition,
  type OverlayStatusFileDefinition,
} from '../config/overlay.js';
import type { TargetRegistry } from '../config/target-registry.js';
import {
  AuditLogger,
  computeArgsHash,
  type AuditDecision,
  type AuditEvent,
  type AuditRisk,
} from '../security/audit-log.js';
import { ConfirmationManager, type OperationBinding } from '../security/confirmation.js';
import {
  evaluateAndValidateInvocation,
  evaluateSubjectScope,
  filterScopedCollectionPayload,
  hasActiveDomainScope,
  hasActiveUserScope,
} from '../security/policy.js';
import {
  buildDryRunPreview,
  buildRemoteHestiaCommand,
  posixQuote,
} from '../security/posix-quote.js';
import {
  collectTargetSecrets,
  REDACTED_MARKER,
  redactError,
  redactText,
  scrubSslResultPrivateKeys,
} from '../security/redact.js';
import { createTransport } from '../transport/factory.js';
import { getCurrentAbortSignal, runWithAbortSignal } from '../transport/ssh/semaphore.js';
import type { PlatformProfile } from '../platform/profile.js';
import type {
  ExecutionRequest,
  ExecutionResult,
  HestiaTransport,
  OverlayExecutionRequest,
  ToolkitExecutionRequest,
} from '../transport/types.js';
import { isInTaskContext } from './mcp-context.js';
import { redactJsonValue, safeJsonParseStrict } from './shared.js';
import type { ToolkitScriptName } from './useful-tools/catalog.js';
import { detectToolkitCapabilities } from './useful-tools/detect.js';

export const VERIFIED_CATALOG_VERSION = VERIFIED_HESTIA_VERSION;
export const DEFAULT_VERSION_CACHE_TTL_MS = 300_000;

const ElicitationConfirmSchema = z.object({
  confirm: z
    .boolean()
    .describe('Set to true to approve executing this high-risk HestiaCP command.'),
});

export type TransportFactory = (target: TargetConfig) => HestiaTransport;

export interface ExecutorMcpContext {
  readonly clientSupportsElicitation: boolean;
  readonly isTask?: boolean;
  readonly signal?: AbortSignal;
  readonly inputResponses?: InputResponses | Record<string, unknown>;
  readonly requestState?: string;
  readonly reportProgress?: (
    progress: number,
    total?: number,
    message?: string,
  ) => Promise<void>;
}

export interface ExecuteHestiaCommandInput {
  readonly targetId?: string;
  readonly toolName?: string;
  readonly commandName: string;
  readonly rawArgs?: readonly string[];
  readonly expectedRisk?: Exclude<RiskClass, 'blocked'>;
  readonly dryRun?: boolean;
  readonly confirm?: boolean;
  readonly confirmationToken?: string;
  readonly autoJson?: boolean;
  readonly signal?: AbortSignal;
  readonly mcpContext?: ExecutorMcpContext;
}

export interface ExecutorLogBridge {
  log(level: 'info' | 'warning' | 'error', logger: string, data: unknown): void;
}

export interface CreateHestiaExecutorOptions {
  readonly registry: TargetRegistry;
  readonly transportFactory?: TransportFactory;
  readonly confirmationManager?: ConfirmationManager;
  readonly auditLogger?: AuditLogger;
  readonly logBridge?: ExecutorLogBridge;
}

export interface RecordAuditEventInput {
  readonly timestamp?: string;
  readonly targetId: string;
  readonly tool: string;
  readonly command: string;
  readonly risk: AuditRisk;
  readonly decision: AuditDecision;
  readonly reasonCode?: string;
  readonly argsHash?: string;
  readonly redactedArgs?: readonly string[];
  readonly exitCode?: number;
  readonly ok: boolean;
  readonly durationMs: number;
  readonly truncated?: boolean;
}

export interface ResolvedTargetContext {
  readonly ok: true;
  readonly target: TargetConfig;
  readonly transport: HestiaTransport;
  readonly detectedVersion: string | null;
  readonly versionDriftWarning: string | undefined;
  readonly secrets: readonly string[];
}

export interface ResolvedTargetError {
  readonly ok: false;
  readonly errorResult: CallToolResult;
}

export interface ExecuteOverlayInput {
  readonly targetId?: string;
  readonly toolName?: string;
  readonly definition: OverlayCommandDefinition;
  readonly dryRun?: boolean;
  readonly confirm?: boolean;
  readonly confirmationToken?: string;
  readonly signal?: AbortSignal;
  readonly mcpContext?: ExecutorMcpContext;
}

export interface ReadOverlayStatusInput {
  readonly targetId?: string;
  readonly toolName?: string;
  readonly definition: OverlayStatusFileDefinition;
}

export interface ExecuteToolkitMutationInput {
  readonly targetId?: string;
  readonly toolName?: string;
  readonly scriptName: ToolkitScriptName;
  readonly args: readonly string[];
  readonly risk: 'write' | 'destructive' | 'system';
  readonly scope?: {
    readonly user?: string;
    readonly domain?: string;
    readonly aliases?: readonly string[];
    readonly globalAllUsers?: boolean;
  };
  readonly longRunning?: boolean;
  readonly supportsJson?: boolean;
  readonly dryRun?: boolean;
  readonly confirm?: boolean;
  readonly confirmationToken?: string;
  readonly signal?: AbortSignal;
  readonly mcpContext?: ExecutorMcpContext;
}

export interface HestiaExecutor {
  readonly confirmations: ConfirmationManager;
  setLogBridge?(bridge?: ExecutorLogBridge): void;
  invalidateTargetVersion?(targetId: string): void;
  execute(input: ExecuteHestiaCommandInput): Promise<CallToolResult | InputRequiredResult>;
  resolveTargetTransport(
    targetId?: string,
    commandLabel?: string,
    signal?: AbortSignal,
  ): Promise<ResolvedTargetContext | ResolvedTargetError>;
  executeOverlayCommand(input: ExecuteOverlayInput): Promise<CallToolResult | InputRequiredResult>;
  executeToolkitMutation(
    input: ExecuteToolkitMutationInput,
  ): Promise<CallToolResult | InputRequiredResult>;
  readOverlayStatusFile(input: ReadOverlayStatusInput): Promise<CallToolResult>;
  formatExternalResult(options: {
    readonly result: ExecutionResult;
    readonly secrets: readonly string[];
    readonly maxOutputBytes: number;
    readonly detectedVersion: string | null;
    readonly versionDriftWarning: string | undefined;
    readonly supportsJson?: boolean;
  }): CallToolResult;
  recordAuditEvent(event: RecordAuditEventInput): void;
  getRecentAuditEvents(limit?: number): readonly AuditEvent[];
  getCachedPlatformProfile?(targetId?: string): PlatformProfile | undefined;
  close(): Promise<void>;
}

const FORCE_JSON_SENSITIVE_COMMANDS = new Set<string>([
  'v-list-sys-config',
  'v-list-user',
  'v-list-users',
  'v-list-mail-account',
  'v-list-mail-accounts',
  'v-list-web-domain-ssl',
  'v-list-mail-domain-ssl',
  'v-list-database-host',
  'v-list-database-hosts',
  'v-list-backup-host',
  'v-list-backup-host-restic',
]);

const SSL_PRIVATE_KEY_COMMANDS = new Set<string>([
  'v-list-web-domain-ssl',
  'v-list-mail-domain-ssl',
  'v-list-sys-hestia-ssl',
]);

const DOMAIN_COLLECTION_LIST_COMMANDS = new Set<string>([
  'v-list-web-domains',
  'v-list-mail-domains',
  'v-list-dns-domains',
]);

const VERSION_INVALIDATING_COMMANDS = new Set<string>([
  'v-update-sys-hestia',
  'v-update-sys-hestia-all',
  'v-update-sys-hestia-git',
]);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function resolveEffectiveArgs(
  commandName: string,
  rawArgs: readonly string[],
  autoJson: boolean,
): readonly string[] {
  const normalizedName = commandName.trim();
  const forceJson = FORCE_JSON_SENSITIVE_COMMANDS.has(normalizedName);
  if (!autoJson && !forceJson) {
    return rawArgs;
  }

  const command = getCommand(normalizedName);
  if (!command || !command.supportsJson) {
    return rawArgs;
  }

  const lastArg = command.args[command.args.length - 1];
  if (!lastArg || lastArg.type !== 'format') {
    return rawArgs;
  }

  if (rawArgs.length === command.args.length - 1) {
    return [...rawArgs, 'json'];
  }

  if (forceJson && rawArgs.length >= command.args.length) {
    const updated = [...rawArgs];
    updated[command.args.length - 1] = 'json';
    return updated;
  }

  return rawArgs;
}

function buildVersionDriftWarning(
  detectedVersion: string | null,
  expectedVersion: string,
): string | undefined {
  if (!detectedVersion || detectedVersion.trim().length === 0) {
    return undefined;
  }
  const normalized = detectedVersion.trim();
  if (normalized === VERIFIED_CATALOG_VERSION && normalized === expectedVersion) {
    return undefined;
  }
  return `Detected HestiaCP version ${normalized} differs from verified catalog version ${VERIFIED_CATALOG_VERSION} (target expected ${expectedVersion}).`;
}

function formatExecutionResult(
  result: ExecutionResult,
  secrets: readonly string[],
  maxOutputBytes: number,
  detectedVersion: string | null,
  versionDriftWarning: string | undefined,
  supportsJson: boolean,
): CallToolResult {
  const redactedStdout = redactText(result.stdout, secrets);
  const redactedStderr = redactText(result.stderr, secrets);

  let data: unknown;
  if (result.parsedJson !== undefined) {
    data = redactJsonValue(result.parsedJson, secrets);
  } else if (
    redactedStdout.trim().length > 0 &&
    (supportsJson ||
      redactedStdout.trim().startsWith('{') ||
      redactedStdout.trim().startsWith('['))
  ) {
    const parsed = safeJsonParseStrict(redactedStdout);
    if (parsed.ok) {
      data = redactJsonValue(parsed.value, secrets);
    }
  }

  const structuredContent: Record<string, unknown> = {
    ok: result.ok,
    targetId: result.targetId,
    transport: result.transport,
    command: result.command,
    exitCode: result.exitCode,
    exitCodeName: result.exitCodeInfo.name,
    exitCodeDescription: result.exitCodeInfo.description,
    retryable: result.exitCodeInfo.retryable,
    detectedVersion,
    ...(versionDriftWarning ? { versionDriftWarning } : {}),
    truncated: result.truncated,
    durationMs: result.durationMs,
    ...(data !== undefined ? { data } : {}),
    ...(data === undefined && redactedStdout.length > 0 ? { rawOutput: redactedStdout } : {}),
    ...(redactedStderr.length > 0 ? { stderr: redactedStderr } : {}),
  };

  const lines: string[] = [];
  if (versionDriftWarning) {
    lines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
  }
  if (!result.ok) {
    lines.push(
      `Command ${result.command} failed with exit code ${result.exitCode} (${result.exitCodeInfo.name}: ${result.exitCodeInfo.description}).`,
    );
  }
  if (result.truncated) {
    lines.push(`[TRUNCATED] Output exceeded ${maxOutputBytes} bytes.`);
  }
  const remoteOutput =
    data !== undefined ? JSON.stringify(data, null, 2) : redactedStdout.trim();
  if (remoteOutput.length > 0) {
    const safeOutput = remoteOutput.replaceAll(
      '--- END REMOTE OUTPUT ---',
      '--- END REMOTE OUTPUT (ESCAPED) ---',
    );
    lines.push(
      `--- BEGIN REMOTE OUTPUT (${result.command}) [UNTRUSTED DATA] ---\n${safeOutput}\n--- END REMOTE OUTPUT ---`,
    );
  } else if (result.ok) {
    lines.push(`${result.command} completed with no output.`);
  }
  if (redactedStderr.trim().length > 0) {
    const safeStderr = redactedStderr
      .trim()
      .replaceAll('--- END REMOTE STDERR ---', '--- END REMOTE STDERR (ESCAPED) ---');
    lines.push(
      `--- BEGIN REMOTE STDERR (${result.command}) [UNTRUSTED DATA] ---\n${safeStderr}\n--- END REMOTE STDERR ---`,
    );
  }

  return {
    content: [{ type: 'text', text: lines.join('\n\n') }],
    structuredContent,
    ...(result.ok ? {} : { isError: true }),
  };
}

function buildSafeDeniedRedactedArgs(
  rawArgs: readonly string[],
  commandSpec?: CommandSpec,
  secrets: readonly string[] = [],
): readonly string[] {
  if (rawArgs.length === 0) {
    return [];
  }
  if (!commandSpec) {
    return rawArgs.map((arg) => (arg === '' ? '' : REDACTED_MARKER));
  }
  const lastSpec = commandSpec.args[commandSpec.args.length - 1];
  return rawArgs.map((arg, index) => {
    const spec = commandSpec.args[index] ?? (lastSpec?.variadic ? lastSpec : undefined);
    if (!spec || spec.type === 'secret') {
      return REDACTED_MARKER;
    }
    return redactText(arg, secrets);
  });
}

/**
 * Creates a shared command execution pipeline wiring target registry, policy evaluation,
 * transport execution, output parsing, version drift warnings, and secret redaction.
 */
export function createHestiaExecutor(options: CreateHestiaExecutorOptions): HestiaExecutor {
  const {
    registry,
    transportFactory = createTransport,
    confirmationManager = new ConfirmationManager(),
    auditLogger = new AuditLogger({ filePath: registry.getAuditLogPath() }),
  } = options;
  let activeLogBridge = options.logBridge;
  const transports = new Map<string, HestiaTransport>();
  const detectedVersions = new Map<
    string,
    { readonly promise: Promise<string | null>; readonly expiresAt: number }
  >();

  function emitLogEventSafe(
    level: 'info' | 'warning' | 'error',
    logger: string,
    data: unknown,
    secrets: readonly string[] = [],
  ): void {
    if (!activeLogBridge) {
      return;
    }
    try {
      const sanitizedLogger = redactText(logger, secrets);
      const sanitizedData = redactJsonValue(data, secrets);
      activeLogBridge.log(level, sanitizedLogger, sanitizedData);
    } catch {
      // Never crash tool execution due to log bridge failures.
    }
  }

  function recordAuditEventSafe(
    input: RecordAuditEventInput,
    extra?: { readonly secrets?: readonly string[]; readonly reason?: string },
  ): void {
    const redactedArgs = (input.redactedArgs ?? []).map((arg) =>
      redactText(arg, extra?.secrets ?? []),
    );
    const durationMs = Math.max(0, Math.round(input.durationMs));
    try {
      auditLogger.record({
        timestamp: input.timestamp ?? new Date().toISOString(),
        targetId: input.targetId,
        tool: input.tool,
        command: input.command,
        risk: input.risk,
        decision: input.decision,
        ...(input.reasonCode !== undefined ? { reasonCode: input.reasonCode } : {}),
        argsHash: input.argsHash ?? computeArgsHash(redactedArgs),
        redactedArgs,
        ...(input.exitCode !== undefined ? { exitCode: input.exitCode } : {}),
        ok: input.ok,
        durationMs,
        ...(input.truncated !== undefined ? { truncated: input.truncated } : {}),
      });
    } catch {
      // Never crash tool execution due to audit logging failures.
    }

    if (
      activeLogBridge &&
      (input.decision === 'error' ||
        input.decision === 'deny' ||
        input.decision === 'declined' ||
        (input.decision === 'allow' && !input.ok))
    ) {
      const target = registry.find(input.targetId);
      const secrets = extra?.secrets ?? (target ? collectTargetSecrets(target) : []);
      const level: 'warning' | 'error' = input.decision === 'error' ? 'error' : 'warning';
      const logger =
        input.decision === 'deny' || input.decision === 'declined'
          ? 'hestiacp-mcp.policy'
          : 'hestiacp-mcp.executor';
      emitLogEventSafe(
        level,
        logger,
        {
          targetId: input.targetId,
          tool: input.tool,
          command: input.command,
          risk: input.risk,
          decision: input.decision,
          ...(input.reasonCode !== undefined ? { reasonCode: input.reasonCode } : {}),
          ...(input.exitCode !== undefined ? { exitCode: input.exitCode } : {}),
          ...(extra?.reason !== undefined ? { reason: extra.reason } : {}),
          ok: input.ok,
          durationMs,
        },
        secrets,
      );
    }
  }

  function getOrCreateTransport(target: TargetConfig): HestiaTransport {
    const existing = transports.get(target.id);
    if (existing) {
      return existing;
    }
    const created = transportFactory(target);
    transports.set(target.id, created);
    return created;
  }

  async function detectTargetVersion(
    target: TargetConfig,
    transport: HestiaTransport,
    signal?: AbortSignal,
  ): Promise<string | null> {
    const now = Date.now();
    const cached = detectedVersions.get(target.id);
    if (cached && now < cached.expiresAt) {
      return cached.promise;
    }
    if (cached) {
      detectedVersions.delete(target.id);
    }

    const probe = (async () => {
      if (!transport.detectVersion || signal?.aborted) {
        return null;
      }
      try {
        const version = await runWithAbortSignal(signal, () =>
          (
            transport.detectVersion as (
              timeoutMs?: number,
              signal?: AbortSignal,
            ) => Promise<string | null>
          )(target.policy.timeoutMs, signal),
        );
        return typeof version === 'string' && version.trim().length > 0
          ? version.trim()
          : null;
      } catch {
        return null;
      }
    })();

    const cacheEntry = {
      promise: probe,
      expiresAt: now + DEFAULT_VERSION_CACHE_TTL_MS,
    };
    detectedVersions.set(target.id, cacheEntry);
    const resolved = await probe;
    if (resolved === null && detectedVersions.get(target.id) === cacheEntry) {
      detectedVersions.delete(target.id);
    }
    return resolved;
  }

  async function resolveTargetTransportInternal(
    rawTargetId?: string,
    commandLabel = 'unknown',
    signal?: AbortSignal,
  ): Promise<ResolvedTargetContext | ResolvedTargetError> {
    const effectiveSignal = signal ?? getCurrentAbortSignal();
    const requested = rawTargetId?.trim() || registry.getDefaultTargetId();
    const target = registry.find(requested);

    if (!target) {
      const reason = `Target "${requested}" is not configured. Configure HestiaCP API, SSH, or HESTIACP_SERVERS_FILE.`;
      return {
        ok: false,
        errorResult: {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            targetId: requested,
            command: commandLabel,
            reasonCode: 'TARGET_NOT_CONFIGURED',
            reason,
          },
          isError: true,
        },
      };
    }

    if (effectiveSignal?.aborted) {
      const reason = `Command "${commandLabel}" was aborted before resolving target "${target.id}".`;
      return {
        ok: false,
        errorResult: {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            command: commandLabel,
            reasonCode: 'TASK_CANCELLED',
            reason,
          },
          isError: true,
        },
      };
    }

    const secrets = collectTargetSecrets(target);
    const transport = getOrCreateTransport(target);
    const detectedVersion = await detectTargetVersion(target, transport, effectiveSignal);
    const versionDriftWarning = buildVersionDriftWarning(
      detectedVersion,
      target.expectedVersion,
    );

    return {
      ok: true,
      target,
      transport,
      detectedVersion,
      versionDriftWarning,
      secrets,
    };
  }

  function checkPreTaskElicitationDenied(options: {
    readonly targetId?: string;
    readonly commandName: string;
    readonly risk?: RiskClass;
    readonly dryRun?: boolean;
    readonly mcpContext?: ExecutorMcpContext;
  }): CallToolResult | undefined {
    const isTask = options.mcpContext?.isTask === true || isInTaskContext();
    if (!isTask || options.dryRun) {
      return undefined;
    }
    if (options.risk !== 'destructive' && options.risk !== 'system') {
      return undefined;
    }
    const requested = options.targetId?.trim() || registry.getDefaultTargetId();
    const target = registry.find(requested);
    if (!target) {
      return undefined;
    }
    const riskAllowed =
      (options.risk === 'destructive' && target.policy.allowDestructive) ||
      (options.risk === 'system' && target.policy.allowSystem);
    if (!riskAllowed || target.policy.allowNonInteractiveConfirm) {
      return undefined;
    }
    const reason = `Interactive elicitation is not supported inside asynchronous tasks for ${options.risk} command "${options.commandName}"; run the tool synchronously via tools/call or enable HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM=true with confirm=true and a 2-step confirmationToken.`;
    return {
      content: [{ type: 'text', text: reason }],
      structuredContent: {
        ok: false,
        targetId: target.id,
        command: options.commandName,
        reasonCode: 'ELICITATION_UNSUPPORTED_IN_TASK',
        reason,
      },
      isError: true,
    };
  }

  interface HighRiskGateFailure {
    readonly failureResult: CallToolResult | InputRequiredResult;
    readonly decision: AuditDecision;
    readonly reasonCode: string;
  }

  function handleHighRiskGate(options: {
    readonly target: TargetConfig;
    readonly binding: OperationBinding;
    readonly redactedPreview: string;
    readonly redactedArgs: readonly string[];
    readonly detectedVersion: string | null;
    readonly versionDriftWarning: string | undefined;
    readonly confirm?: boolean;
    readonly confirmationToken?: string;
    readonly mcpContext?: ExecutorMcpContext;
  }): HighRiskGateFailure | undefined {
    const {
      target,
      binding,
      redactedPreview,
      redactedArgs,
      detectedVersion,
      versionDriftWarning,
      confirm,
      confirmationToken,
      mcpContext,
    } = options;
    const isTask = mcpContext?.isTask === true || isInTaskContext();
    const clientSupportsElicitation =
      mcpContext?.clientSupportsElicitation === true && !isTask;

    if (clientSupportsElicitation) {
      const respView = inputResponse(mcpContext?.inputResponses, 'confirm');
      if (respView.kind === 'missing') {
        const requestState = confirmationManager.sealElicitationState(binding);
        return {
          decision: 'elicitation_required',
          reasonCode: 'ELICITATION_REQUIRED',
          failureResult: inputRequired({
            inputRequests: {
              confirm: inputRequired.elicit({
                message: `Approve HestiaCP ${binding.risk.toUpperCase()} command on target "${target.id}"?\nCommand: ${redactedPreview}`,
                requestedSchema: ElicitationConfirmSchema,
              }),
            },
            requestState,
          }),
        };
      }

      const stateCheck = confirmationManager.verifyAndConsumeElicitationState(
        mcpContext?.requestState,
        binding,
      );
      if (!stateCheck.ok) {
        return {
          decision: 'deny',
          reasonCode: 'INVALID_CONFIRMATION_TOKEN',
          failureResult: {
            content: [{ type: 'text', text: stateCheck.reason }],
            structuredContent: {
              ok: false,
              targetId: target.id,
              command: binding.commandName,
              reasonCode: 'INVALID_CONFIRMATION_TOKEN',
              reason: stateCheck.reason,
              detectedVersion,
              ...(versionDriftWarning ? { versionDriftWarning } : {}),
            },
            isError: true,
          },
        };
      }

      const parsedConfirm = acceptedContent(
        mcpContext?.inputResponses,
        'confirm',
        ElicitationConfirmSchema,
      );
      if (respView.kind !== 'elicit' || respView.action !== 'accept' || parsedConfirm?.confirm !== true) {
        const reason = `Execution of "${binding.commandName}" was declined during human confirmation.`;
        return {
          decision: 'declined',
          reasonCode: 'ELICITATION_DECLINED',
          failureResult: {
            content: [{ type: 'text', text: reason }],
            structuredContent: {
              ok: false,
              targetId: target.id,
              command: binding.commandName,
              reasonCode: 'ELICITATION_DECLINED',
              reason,
              detectedVersion,
              ...(versionDriftWarning ? { versionDriftWarning } : {}),
            },
            isError: true,
          },
        };
      }

      return undefined;
    }

    if (!target.policy.allowNonInteractiveConfirm) {
      const reasonCode = isTask ? 'ELICITATION_UNSUPPORTED_IN_TASK' : 'ELICITATION_REQUIRED';
      const reason = isTask
        ? `Interactive elicitation is not supported inside asynchronous tasks for ${binding.risk} command "${binding.commandName}"; run the tool synchronously via tools/call or enable HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM=true with confirm=true and a 2-step confirmationToken.`
        : `Command "${binding.commandName}" (${binding.risk}) requires an MCP client supporting human-in-the-loop elicitation. Set HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM=true only for explicitly supervised automation.`;
      return {
        decision: isTask ? 'deny' : 'elicitation_required',
        reasonCode,
        failureResult: {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            command: binding.commandName,
            reasonCode,
            reason,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          isError: true,
        },
      };
    }

    const tokenProvided =
      typeof confirmationToken === 'string' && confirmationToken.trim().length > 0;
    if (confirm !== true || !tokenProvided) {
      const issued = confirmationManager.issueToken(binding);
      const reason = `Confirmation required before executing ${binding.risk} command "${binding.commandName}". Re-submit with confirm=true and the issued single-use confirmationToken.`;
      return {
        decision: 'confirm_required',
        reasonCode: 'CONFIRMATION_REQUIRED',
        failureResult: {
          content: [
            {
              type: 'text',
              text: `${reason}\n\nPreview: ${redactedPreview}\nconfirmationToken: ${issued.token}`,
            },
          ],
          structuredContent: {
            ok: false,
            targetId: target.id,
            command: binding.commandName,
            risk: binding.risk,
            reasonCode: 'CONFIRMATION_REQUIRED',
            reason,
            preview: redactedPreview,
            redactedArgs,
            confirmationToken: issued.token,
            expiresAt: issued.expiresAt,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          isError: true,
        },
      };
    }

    const tokenCheck = confirmationManager.consumeToken(confirmationToken, binding);
    if (!tokenCheck.ok) {
      return {
        decision: 'deny',
        reasonCode: 'INVALID_CONFIRMATION_TOKEN',
        failureResult: {
          content: [{ type: 'text', text: tokenCheck.reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            command: binding.commandName,
            reasonCode: 'INVALID_CONFIRMATION_TOKEN',
            reason: tokenCheck.reason,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          isError: true,
        },
      };
    }

    return undefined;
  }

  return {
    confirmations: confirmationManager,

    setLogBridge(bridge?: ExecutorLogBridge): void {
      activeLogBridge = bridge;
    },

    invalidateTargetVersion(targetId: string): void {
      const normalized = targetId.trim();
      if (normalized.length > 0) {
        detectedVersions.delete(normalized);
      }
    },

    resolveTargetTransport: resolveTargetTransportInternal,

    recordAuditEvent: (event: RecordAuditEventInput) => recordAuditEventSafe(event),

    getRecentAuditEvents(limit?: number): readonly AuditEvent[] {
      return auditLogger.getRecent(limit);
    },

    getCachedPlatformProfile(targetId?: string): PlatformProfile | undefined {
      const requested = targetId?.trim() || registry.getDefaultTargetId();
      const target = registry.find(requested);
      if (!target) {
        return undefined;
      }
      return transports.get(target.id)?.getCachedPlatformProfile?.();
    },

    formatExternalResult(opts): CallToolResult {
      return formatExecutionResult(
        opts.result,
        opts.secrets,
        opts.maxOutputBytes,
        opts.detectedVersion,
        opts.versionDriftWarning,
        opts.supportsJson ?? false,
      );
    },

    async execute(
      input: ExecuteHestiaCommandInput,
    ): Promise<CallToolResult | InputRequiredResult> {
      const startedAt = Date.now();
      const rawArgs = input.rawArgs ?? [];
      const argsHash = computeArgsHash(rawArgs);
      const commandTrimmed = input.commandName.trim();
      const toolLabel = input.toolName ?? commandTrimmed;
      const catalogCommand = getCommand(commandTrimmed);
      const effectiveSignal =
        input.signal ?? input.mcpContext?.signal ?? getCurrentAbortSignal();

      const preTaskDenied = checkPreTaskElicitationDenied({
        targetId: input.targetId,
        commandName: commandTrimmed,
        risk: catalogCommand?.risk ?? input.expectedRisk,
        dryRun: input.dryRun,
        mcpContext: input.mcpContext,
      });
      if (preTaskDenied) {
        return preTaskDenied;
      }

      const resolved = await resolveTargetTransportInternal(
        input.targetId,
        input.commandName,
        effectiveSignal,
      );
      if (!resolved.ok) {
        const requestedTarget = input.targetId?.trim() || registry.getDefaultTargetId();
        recordAuditEventSafe({
          targetId: requestedTarget,
          tool: toolLabel,
          command: commandTrimmed,
          risk: catalogCommand?.risk ?? input.expectedRisk ?? 'unknown',
          decision: 'deny',
          reasonCode: 'TARGET_NOT_CONFIGURED',
          argsHash,
          redactedArgs: buildSafeDeniedRedactedArgs(rawArgs, catalogCommand),
          ok: false,
          durationMs: Date.now() - startedAt,
        });
        return resolved.errorResult;
      }

      const {
        target,
        transport,
        detectedVersion,
        versionDriftWarning,
        secrets: targetSecrets,
      } = resolved;

      const effectiveArgs = resolveEffectiveArgs(
        input.commandName,
        rawArgs,
        input.autoJson ?? true,
      );
      const effectiveArgsHash = computeArgsHash(effectiveArgs);

      const evaluation = evaluateAndValidateInvocation({
        target,
        commandName: input.commandName,
        rawArgs: effectiveArgs,
        detectedVersion,
        dryRun: input.dryRun,
      });

      if (!evaluation.allowed) {
        const redactedReason = redactText(evaluation.decision.reason, targetSecrets);
        const textLines = [
          ...(versionDriftWarning ? [`[VERSION DRIFT WARNING] ${versionDriftWarning}`] : []),
          redactedReason,
        ];
        recordAuditEventSafe(
          {
            targetId: target.id,
            tool: toolLabel,
            command: evaluation.decision.command?.name ?? commandTrimmed,
            risk: evaluation.decision.command?.risk ?? catalogCommand?.risk ?? input.expectedRisk ?? 'unknown',
            decision: 'deny',
            reasonCode: evaluation.decision.reasonCode,
            argsHash: effectiveArgsHash,
            redactedArgs: buildSafeDeniedRedactedArgs(
              effectiveArgs,
              evaluation.decision.command ?? catalogCommand,
              targetSecrets,
            ),
            ok: false,
            durationMs: Date.now() - startedAt,
          },
          { secrets: targetSecrets, reason: redactedReason },
        );
        return {
          content: [{ type: 'text', text: textLines.join('\n\n') }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            command: commandTrimmed,
            reasonCode: evaluation.decision.reasonCode,
            reason: redactedReason,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          isError: true,
        };
      }

      const invocation = evaluation.invocation;
      if (input.expectedRisk && invocation.command.risk !== input.expectedRisk) {
        const reason = `Command "${invocation.command.name}" has risk "${invocation.command.risk}", which is not permitted through a "${input.expectedRisk}" surface.`;
        const textLines = [
          ...(versionDriftWarning ? [`[VERSION DRIFT WARNING] ${versionDriftWarning}`] : []),
          reason,
        ];
        recordAuditEventSafe({
          targetId: target.id,
          tool: toolLabel,
          command: invocation.command.name,
          risk: invocation.command.risk,
          decision: 'deny',
          reasonCode: 'RISK_NOT_ALLOWED',
          argsHash: effectiveArgsHash,
          redactedArgs: invocation.redactedArgs.map((arg) => redactText(arg, targetSecrets)),
          ok: false,
          durationMs: Date.now() - startedAt,
        });
        return {
          content: [{ type: 'text', text: textLines.join('\n\n') }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            command: invocation.command.name,
            reasonCode: 'RISK_NOT_ALLOWED',
            reason,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          isError: true,
        };
      }

      const argSecrets = invocation.validatedArgs
        .filter((arg) => arg.isSecret)
        .map((arg) => arg.rawValue);
      const allSecrets = [...targetSecrets, ...argSecrets];
      const safeRedactedArgs = invocation.redactedArgs.map((arg) => redactText(arg, allSecrets));

      const rawPreview =
        evaluation.dryRunPreview ??
        buildDryRunPreview(
          invocation,
          target.transport === 'ssh'
            ? {
                binDir: target.binDir,
                execMode: target.sshExecMode,
              }
            : {},
        );
      const redactedPreview = redactText(rawPreview.posixCommandPreview, allSecrets);
      const isHighRisk =
        invocation.command.risk === 'destructive' || invocation.command.risk === 'system';
      const isTask = input.mcpContext?.isTask === true || isInTaskContext();
      const clientSupportsElicitation =
        input.mcpContext?.clientSupportsElicitation === true && !isTask;

      const highRiskBinding: OperationBinding | undefined = isHighRisk
        ? {
            targetId: target.id,
            commandName: invocation.command.name,
            risk: invocation.command.risk as 'destructive' | 'system',
            args: invocation.args,
          }
        : undefined;

      if (input.dryRun) {
        const issued =
          highRiskBinding &&
          !clientSupportsElicitation &&
          target.policy.allowNonInteractiveConfirm
            ? confirmationManager.issueToken(highRiskBinding)
            : undefined;

        const payload: Record<string, unknown> = {
          ok: true,
          dryRun: true,
          targetId: rawPreview.targetId,
          command: rawPreview.command,
          risk: rawPreview.risk,
          domain: rawPreview.domain,
          redactedArgs: safeRedactedArgs,
          posixCommandPreview: redactedPreview,
          timeoutMs: rawPreview.timeoutMs,
          detectedVersion,
          ...(versionDriftWarning ? { versionDriftWarning } : {}),
          ...(issued
            ? {
                confirmationToken: issued.token,
                confirmationExpiresAt: issued.expiresAt,
              }
            : {}),
        };
        const textLines = [
          ...(versionDriftWarning ? [`[VERSION DRIFT WARNING] ${versionDriftWarning}`] : []),
          `Dry-run preview: ${redactedPreview}`,
          ...(issued ? [`Confirmation token issued (single-use, expires ${new Date(issued.expiresAt).toISOString()}).`] : []),
        ];
        recordAuditEventSafe({
          targetId: target.id,
          tool: toolLabel,
          command: invocation.command.name,
          risk: invocation.command.risk,
          decision: 'dry_run',
          argsHash: effectiveArgsHash,
          redactedArgs: safeRedactedArgs,
          ok: true,
          durationMs: Date.now() - startedAt,
        });
        return {
          content: [{ type: 'text', text: textLines.join('\n\n') }],
          structuredContent: payload,
        };
      }

      if (highRiskBinding) {
        const gateFailure = handleHighRiskGate({
          target,
          binding: highRiskBinding,
          redactedPreview,
          redactedArgs: safeRedactedArgs,
          detectedVersion,
          versionDriftWarning,
          confirm: input.confirm,
          confirmationToken: input.confirmationToken,
          mcpContext: input.mcpContext,
        });
        if (gateFailure) {
          recordAuditEventSafe({
            targetId: target.id,
            tool: toolLabel,
            command: invocation.command.name,
            risk: invocation.command.risk,
            decision: gateFailure.decision,
            reasonCode: gateFailure.reasonCode,
            argsHash: effectiveArgsHash,
            redactedArgs: safeRedactedArgs,
            ok: false,
            durationMs: Date.now() - startedAt,
          });
          return gateFailure.failureResult;
        }
      }

      const reportProgress = input.mcpContext?.reportProgress;
      const emitProgress = Boolean(reportProgress);

      try {
        if (emitProgress) {
          try {
            await reportProgress!(
              0,
              1,
              redactText(`Running ${invocation.command.name} on target ${target.id}`, allSecrets),
            );
          } catch {
            // Ignore progress notification failures.
          }
        }
        if (effectiveSignal?.aborted) {
          throw new Error(`Command ${invocation.command.name} aborted before transport execution.`);
        }
        const result = await runWithAbortSignal(effectiveSignal, () =>
          transport.execute({
            targetId: invocation.targetId,
            command: invocation.command,
            args: invocation.args,
            redactedArgs: safeRedactedArgs,
            timeoutMs: invocation.timeoutMs,
            maxOutputBytes: invocation.maxOutputBytes,
            ...(effectiveSignal ? { signal: effectiveSignal } : {}),
          } as ExecutionRequest),
        );
        if (VERSION_INVALIDATING_COMMANDS.has(invocation.command.name)) {
          detectedVersions.delete(target.id);
        }
        if (emitProgress) {
          try {
            await reportProgress!(
              1,
              1,
              redactText(
                `Completed ${invocation.command.name} on target ${target.id} (exit=${result.exitCode})`,
                allSecrets,
              ),
            );
          } catch {
            // Ignore progress notification failures.
          }
        }

        let effectiveResult = result;
        const needsUserCollectionFilter =
          invocation.command.name === 'v-list-users' &&
          (target.policy.allowedUsers !== undefined || target.policy.deniedUsers !== undefined);
        const needsDomainCollectionFilter =
          DOMAIN_COLLECTION_LIST_COMMANDS.has(invocation.command.name) &&
          target.policy.allowedDomains !== undefined;

        if (result.ok && (needsUserCollectionFilter || needsDomainCollectionFilter)) {
          const trimmedStdout = result.stdout.trim();
          let candidatePayload: unknown;
          let parseFailed = false;

          if (trimmedStdout.length > 0) {
            const parsed = safeJsonParseStrict(trimmedStdout);
            if (!parsed.ok) {
              parseFailed = true;
            } else {
              candidatePayload = parsed.value;
            }
          } else if (result.parsedJson !== undefined) {
            candidatePayload = result.parsedJson;
          }

          if (trimmedStdout.length > 0 || result.parsedJson !== undefined) {
            const isEmptyArray =
              Array.isArray(candidatePayload) && candidatePayload.length === 0;
            if (parseFailed || (!isEmptyArray && !isPlainRecord(candidatePayload))) {
              const reason = `Collection output from "${invocation.command.name}" on target "${target.id}" failed fail-closed RBAC JSON validation and was withheld.`;
              recordAuditEventSafe(
                {
                  targetId: target.id,
                  tool: toolLabel,
                  command: invocation.command.name,
                  risk: invocation.command.risk,
                  decision: 'deny',
                  reasonCode: 'SCOPE_DENIED',
                  argsHash: effectiveArgsHash,
                  redactedArgs: safeRedactedArgs,
                  exitCode: result.exitCode,
                  ok: false,
                  durationMs: result.durationMs,
                  truncated: result.truncated,
                },
                { secrets: allSecrets, reason },
              );
              return {
                content: [{ type: 'text', text: reason }],
                structuredContent: {
                  ok: false,
                  targetId: target.id,
                  command: invocation.command.name,
                  reasonCode: 'SCOPE_DENIED',
                  reason,
                  detectedVersion,
                  ...(versionDriftWarning ? { versionDriftWarning } : {}),
                },
                isError: true,
              };
            }

            if (isEmptyArray) {
              effectiveResult = {
                ...result,
                stdout: '[]',
                parsedJson: [],
              };
            } else {
              const { filtered } = filterScopedCollectionPayload(
                invocation.command.name,
                candidatePayload,
                target.policy,
              );
              effectiveResult = {
                ...result,
                stdout: JSON.stringify(filtered),
                parsedJson: filtered,
              };
            }
          }
        }

        recordAuditEventSafe({
          targetId: target.id,
          tool: toolLabel,
          command: invocation.command.name,
          risk: invocation.command.risk,
          decision: 'allow',
          argsHash: effectiveArgsHash,
          redactedArgs: safeRedactedArgs,
          exitCode: effectiveResult.exitCode,
          ok: effectiveResult.ok,
          durationMs: effectiveResult.durationMs,
          truncated: effectiveResult.truncated,
        });

        const formatted = formatExecutionResult(
          effectiveResult,
          allSecrets,
          invocation.maxOutputBytes,
          detectedVersion,
          versionDriftWarning,
          invocation.command.supportsJson,
        );
        return SSL_PRIVATE_KEY_COMMANDS.has(invocation.command.name)
          ? scrubSslResultPrivateKeys(formatted)
          : formatted;
      } catch (error) {
        const redactedMessage = redactError(error, allSecrets);
        const textLines = [
          ...(versionDriftWarning ? [`[VERSION DRIFT WARNING] ${versionDriftWarning}`] : []),
          `Transport execution failed for ${invocation.command.name}: ${redactedMessage}`,
        ];
        recordAuditEventSafe(
          {
            targetId: target.id,
            tool: toolLabel,
            command: invocation.command.name,
            risk: invocation.command.risk,
            decision: 'error',
            reasonCode: 'TRANSPORT_ERROR',
            argsHash: effectiveArgsHash,
            redactedArgs: safeRedactedArgs,
            ok: false,
            durationMs: Date.now() - startedAt,
          },
          { secrets: allSecrets, reason: redactedMessage },
        );
        return {
          content: [{ type: 'text', text: textLines.join('\n\n') }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            transport: transport.kind,
            command: invocation.command.name,
            reasonCode: 'TRANSPORT_ERROR',
            reason: redactedMessage,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          isError: true,
        };
      }
    },

    async executeOverlayCommand(
      input: ExecuteOverlayInput,
    ): Promise<CallToolResult | InputRequiredResult> {
      const startedAt = Date.now();
      const args = input.definition.fixedArgs ?? [];
      const argsHash = computeArgsHash(args);
      const commandLabel = input.definition.name;
      const toolLabel = input.toolName ?? `overlay:${commandLabel}`;
      const risk = input.definition.risk;
      const effectiveSignal =
        input.signal ?? input.mcpContext?.signal ?? getCurrentAbortSignal();

      const preTaskDenied = checkPreTaskElicitationDenied({
        targetId: input.targetId,
        commandName: commandLabel,
        risk,
        dryRun: input.dryRun,
        mcpContext: input.mcpContext,
      });
      if (preTaskDenied) {
        return preTaskDenied;
      }

      const resolved = await resolveTargetTransportInternal(
        input.targetId,
        commandLabel,
        effectiveSignal,
      );
      if (!resolved.ok) {
        const requestedTarget = input.targetId?.trim() || registry.getDefaultTargetId();
        recordAuditEventSafe({
          targetId: requestedTarget,
          tool: toolLabel,
          command: commandLabel,
          risk,
          decision: 'deny',
          reasonCode: 'TARGET_NOT_CONFIGURED',
          argsHash,
          redactedArgs: buildSafeDeniedRedactedArgs(args),
          ok: false,
          durationMs: Date.now() - startedAt,
        });
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      const redactedArgs = args.map((arg) => redactText(arg, secrets));
      const allowedByRisk =
        risk === 'read' ||
        (risk === 'write' && target.policy.allowWrite) ||
        (risk === 'destructive' && target.policy.allowDestructive) ||
        (risk === 'system' && target.policy.allowSystem);

      if (!allowedByRisk) {
        const reason = `Overlay command "${input.definition.name}" has risk "${risk}", which is denied by target "${target.id}" policy.`;
        recordAuditEventSafe({
          targetId: target.id,
          tool: toolLabel,
          command: commandLabel,
          risk,
          decision: 'deny',
          reasonCode: 'RISK_NOT_ALLOWED',
          argsHash,
          redactedArgs,
          ok: false,
          durationMs: Date.now() - startedAt,
        });
        return {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            command: input.definition.name,
            reasonCode: 'RISK_NOT_ALLOWED',
            reason,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          isError: true,
        };
      }

      if (hasActiveUserScope(target.policy) || hasActiveDomainScope(target.policy)) {
        const reason = `Overlay command "${input.definition.name}" denied on target "${target.id}": overlay commands lack declared user or domain subjects and are blocked when target scope restrictions are active.`;
        recordAuditEventSafe(
          {
            targetId: target.id,
            tool: toolLabel,
            command: commandLabel,
            risk,
            decision: 'deny',
            reasonCode: 'SCOPE_DENIED',
            argsHash,
            redactedArgs,
            ok: false,
            durationMs: Date.now() - startedAt,
          },
          { secrets, reason },
        );
        return {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            command: input.definition.name,
            reasonCode: 'SCOPE_DENIED',
            reason,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          isError: true,
        };
      }

      if (
        risk !== 'read' &&
        !target.policy.allowUnverifiedVersion &&
        (!detectedVersion || detectedVersion !== target.expectedVersion)
      ) {
        const reason = detectedVersion
          ? `Non-read overlay command "${input.definition.name}" blocked because detected version (${detectedVersion}) differs from expected (${target.expectedVersion}).`
          : `Non-read overlay command "${input.definition.name}" blocked because HestiaCP version could not be verified (expected ${target.expectedVersion}).`;
        recordAuditEventSafe({
          targetId: target.id,
          tool: toolLabel,
          command: commandLabel,
          risk,
          decision: 'deny',
          reasonCode: 'UNVERIFIED_VERSION',
          argsHash,
          redactedArgs,
          ok: false,
          durationMs: Date.now() - startedAt,
        });
        return {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            command: input.definition.name,
            reasonCode: 'UNVERIFIED_VERSION',
            reason,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          isError: true,
        };
      }

      if (!transport.executeOverlayCommand) {
        const reason = `Overlay command "${input.definition.name}" requires an SSH target transport.`;
        recordAuditEventSafe({
          targetId: target.id,
          tool: toolLabel,
          command: commandLabel,
          risk,
          decision: 'deny',
          reasonCode: 'SSH_TRANSPORT_REQUIRED',
          argsHash,
          redactedArgs,
          ok: false,
          durationMs: Date.now() - startedAt,
        });
        return {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            command: input.definition.name,
            reasonCode: 'SSH_TRANSPORT_REQUIRED',
            reason,
          },
          isError: true,
        };
      }

      try {
        assertSafeOverlayCommandDefinition(
          input.definition,
          target.transport === 'ssh' ? [target.binDir] : [],
        );
      } catch (err) {
        const reason = redactError(err, secrets);
        recordAuditEventSafe({
          targetId: target.id,
          tool: toolLabel,
          command: commandLabel,
          risk,
          decision: 'deny',
          reasonCode: 'BLOCKED_COMMAND',
          argsHash,
          redactedArgs,
          ok: false,
          durationMs: Date.now() - startedAt,
        });
        return {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            command: input.definition.name,
            reasonCode: 'BLOCKED_COMMAND',
            reason,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          isError: true,
        };
      }

      const prefix = target.transport === 'ssh' && target.sshExecMode === 'sudo' ? 'sudo -n ' : '';
      const preview =
        args.length > 0
          ? `${prefix}${input.definition.binaryPath} ${args.map((a) => posixQuote(a)).join(' ')}`
          : `${prefix}${input.definition.binaryPath}`;
      const redactedPreview = redactText(preview, secrets);
      const timeoutMs =
        input.definition.timeoutMs ??
        (input.definition.longRunning
          ? target.policy.longRunningTimeoutMs
          : target.policy.timeoutMs);

      const highRiskBinding: OperationBinding | undefined =
        risk === 'destructive' || risk === 'system'
          ? {
              targetId: target.id,
              commandName: `overlay:${input.definition.name}`,
              risk,
              args,
            }
          : undefined;

      const isTask = input.mcpContext?.isTask === true || isInTaskContext();
      if (input.dryRun) {
        const issued =
          highRiskBinding &&
          (!input.mcpContext?.clientSupportsElicitation || isTask) &&
          target.policy.allowNonInteractiveConfirm
            ? confirmationManager.issueToken(highRiskBinding)
            : undefined;
        recordAuditEventSafe({
          targetId: target.id,
          tool: toolLabel,
          command: commandLabel,
          risk,
          decision: 'dry_run',
          argsHash,
          redactedArgs,
          ok: true,
          durationMs: Date.now() - startedAt,
        });
        return {
          content: [{ type: 'text', text: `Dry-run preview: ${redactedPreview}` }],
          structuredContent: {
            ok: true,
            dryRun: true,
            targetId: target.id,
            command: input.definition.name,
            risk,
            posixCommandPreview: redactedPreview,
            timeoutMs,
            ...(issued
              ? { confirmationToken: issued.token, confirmationExpiresAt: issued.expiresAt }
              : {}),
          },
        };
      }

      if (highRiskBinding) {
        const gateFailure = handleHighRiskGate({
          target,
          binding: highRiskBinding,
          redactedPreview,
          redactedArgs,
          detectedVersion,
          versionDriftWarning,
          confirm: input.confirm,
          confirmationToken: input.confirmationToken,
          mcpContext: input.mcpContext,
        });
        if (gateFailure) {
          recordAuditEventSafe({
            targetId: target.id,
            tool: toolLabel,
            command: commandLabel,
            risk,
            decision: gateFailure.decision,
            reasonCode: gateFailure.reasonCode,
            argsHash,
            redactedArgs,
            ok: false,
            durationMs: Date.now() - startedAt,
          });
          return gateFailure.failureResult;
        }
      }

      const reportProgress = input.mcpContext?.reportProgress;
      const emitProgress = Boolean(reportProgress);

      try {
        if (emitProgress) {
          try {
            await reportProgress!(
              0,
              1,
              redactText(`Running ${input.definition.name} on target ${target.id}`, secrets),
            );
          } catch {
            // Ignore progress notification failures.
          }
        }
        if (effectiveSignal?.aborted) {
          throw new Error(`Overlay command ${input.definition.name} aborted before transport execution.`);
        }
        const result = await runWithAbortSignal(effectiveSignal, () =>
          transport.executeOverlayCommand!({
            targetId: target.id,
            name: input.definition.name,
            binaryPath: input.definition.binaryPath,
            args,
            timeoutMs,
            maxOutputBytes: target.policy.maxOutputBytes,
            ...(effectiveSignal ? { signal: effectiveSignal } : {}),
          } as OverlayExecutionRequest),
        );
        if (emitProgress) {
          try {
            await reportProgress!(
              1,
              1,
              redactText(
                `Completed ${input.definition.name} on target ${target.id} (exit=${result.exitCode})`,
                secrets,
              ),
            );
          } catch {
            // Ignore progress notification failures.
          }
        }
        recordAuditEventSafe({
          targetId: target.id,
          tool: toolLabel,
          command: commandLabel,
          risk,
          decision: 'allow',
          argsHash,
          redactedArgs,
          exitCode: result.exitCode,
          ok: result.ok,
          durationMs: result.durationMs,
          truncated: result.truncated,
        });
        return formatExecutionResult(
          result,
          secrets,
          target.policy.maxOutputBytes,
          detectedVersion,
          versionDriftWarning,
          false,
        );
      } catch (error) {
        const redactedMessage = redactError(error, secrets);
        recordAuditEventSafe({
          targetId: target.id,
          tool: toolLabel,
          command: commandLabel,
          risk,
          decision: 'error',
          reasonCode: 'TRANSPORT_ERROR',
          argsHash,
          redactedArgs,
          ok: false,
          durationMs: Date.now() - startedAt,
        });
        return {
          content: [{ type: 'text', text: redactedMessage }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            command: input.definition.name,
            reasonCode: 'TRANSPORT_ERROR',
            reason: redactedMessage,
          },
          isError: true,
        };
      }
    },

    async readOverlayStatusFile(input: ReadOverlayStatusInput): Promise<CallToolResult> {
      const startedAt = Date.now();
      const commandLabel = `read:${input.definition.name}`;
      const toolLabel = input.toolName ?? `overlay:${commandLabel}`;
      const statusArgs = [input.definition.path];
      const argsHash = computeArgsHash(statusArgs);

      const resolved = await resolveTargetTransportInternal(
        input.targetId,
        commandLabel,
      );
      if (!resolved.ok) {
        const requestedTarget = input.targetId?.trim() || registry.getDefaultTargetId();
        recordAuditEventSafe({
          targetId: requestedTarget,
          tool: toolLabel,
          command: commandLabel,
          risk: 'read',
          decision: 'deny',
          reasonCode: 'TARGET_NOT_CONFIGURED',
          argsHash,
          redactedArgs: statusArgs.map((arg) => redactText(arg)),
          ok: false,
          durationMs: Date.now() - startedAt,
        });
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      const redactedStatusArgs = statusArgs.map((arg) => redactText(arg, secrets));
      if (hasActiveUserScope(target.policy) || hasActiveDomainScope(target.policy)) {
        const reason = `Overlay status file "${input.definition.name}" denied on target "${target.id}": overlay status files lack declared user or domain subjects and are blocked when target scope restrictions are active.`;
        recordAuditEventSafe(
          {
            targetId: target.id,
            tool: toolLabel,
            command: commandLabel,
            risk: 'read',
            decision: 'deny',
            reasonCode: 'SCOPE_DENIED',
            argsHash,
            redactedArgs: redactedStatusArgs,
            ok: false,
            durationMs: Date.now() - startedAt,
          },
          { secrets, reason },
        );
        return {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            reasonCode: 'SCOPE_DENIED',
            reason,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          isError: true,
        };
      }

      if (!transport.readOverlayStatusFile) {
        const reason = `Reading overlay status file "${input.definition.name}" requires an SSH target transport.`;
        recordAuditEventSafe({
          targetId: target.id,
          tool: toolLabel,
          command: commandLabel,
          risk: 'read',
          decision: 'deny',
          reasonCode: 'SSH_TRANSPORT_REQUIRED',
          argsHash,
          redactedArgs: redactedStatusArgs,
          ok: false,
          durationMs: Date.now() - startedAt,
        });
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
        const maxBytes = input.definition.maxBytes ?? 16_384;
        const result = await transport.readOverlayStatusFile({
          targetId: target.id,
          name: input.definition.name,
          path: input.definition.path,
          maxBytes,
          timeoutMs: target.policy.timeoutMs,
        });
        recordAuditEventSafe({
          targetId: target.id,
          tool: toolLabel,
          command: commandLabel,
          risk: 'read',
          decision: 'allow',
          argsHash,
          redactedArgs: redactedStatusArgs,
          exitCode: result.exitCode,
          ok: result.ok,
          durationMs: result.durationMs,
          truncated: result.truncated,
        });
        return formatExecutionResult(
          result,
          secrets,
          maxBytes,
          detectedVersion,
          versionDriftWarning,
          false,
        );
      } catch (error) {
        const redactedMessage = redactError(error, secrets);
        recordAuditEventSafe({
          targetId: target.id,
          tool: toolLabel,
          command: commandLabel,
          risk: 'read',
          decision: 'error',
          reasonCode: 'TRANSPORT_ERROR',
          argsHash,
          redactedArgs: redactedStatusArgs,
          ok: false,
          durationMs: Date.now() - startedAt,
        });
        return {
          content: [{ type: 'text', text: redactedMessage }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            reasonCode: 'TRANSPORT_ERROR',
            reason: redactedMessage,
          },
          isError: true,
        };
      }
    },

    async executeToolkitMutation(
      input: ExecuteToolkitMutationInput,
    ): Promise<CallToolResult | InputRequiredResult> {
      const startedAt = Date.now();
      const argsHash = computeArgsHash(input.args);
      const toolLabel = input.toolName ?? `toolkit:${input.scriptName}`;
      const effectiveSignal =
        input.signal ?? input.mcpContext?.signal ?? getCurrentAbortSignal();

      const preTaskDenied = checkPreTaskElicitationDenied({
        targetId: input.targetId,
        commandName: input.scriptName,
        risk: input.risk,
        dryRun: input.dryRun,
        mcpContext: input.mcpContext,
      });
      if (preTaskDenied) {
        return preTaskDenied;
      }

      const resolved = await resolveTargetTransportInternal(
        input.targetId,
        input.scriptName,
        effectiveSignal,
      );
      if (!resolved.ok) {
        const requestedTarget = input.targetId?.trim() || registry.getDefaultTargetId();
        recordAuditEventSafe({
          targetId: requestedTarget,
          tool: toolLabel,
          command: input.scriptName,
          risk: input.risk,
          decision: 'deny',
          reasonCode: 'TARGET_NOT_CONFIGURED',
          argsHash,
          redactedArgs: buildSafeDeniedRedactedArgs(input.args),
          ok: false,
          durationMs: Date.now() - startedAt,
        });
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      const redactedArgs = input.args.map((arg) => redactText(arg, secrets));
      const allowedByRisk =
        (input.risk === 'write' && target.policy.allowWrite) ||
        (input.risk === 'destructive' && target.policy.allowDestructive) ||
        (input.risk === 'system' && target.policy.allowSystem);

      if (!allowedByRisk) {
        const flagHint =
          input.risk === 'write'
            ? 'HESTIACP_ALLOW_WRITE=true'
            : input.risk === 'destructive'
              ? 'HESTIACP_ALLOW_DESTRUCTIVE=true'
              : 'HESTIACP_ALLOW_SYSTEM=true';
        const reason = `Toolkit script "${input.scriptName}" has risk "${input.risk}", which is denied by target "${target.id}" policy. Set ${flagHint} to opt in.`;
        recordAuditEventSafe({
          targetId: target.id,
          tool: toolLabel,
          command: input.scriptName,
          risk: input.risk,
          decision: 'deny',
          reasonCode: 'RISK_NOT_ALLOWED',
          argsHash,
          redactedArgs,
          ok: false,
          durationMs: Date.now() - startedAt,
        });
        return {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            command: input.scriptName,
            reasonCode: 'RISK_NOT_ALLOWED',
            reason,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          isError: true,
        };
      }

      const toolkitDomains: string[] = [];
      if (input.scope?.domain !== undefined) {
        toolkitDomains.push(input.scope.domain);
      }
      if (input.scope?.aliases) {
        toolkitDomains.push(...input.scope.aliases);
      }
      const scopeDenied = evaluateSubjectScope({
        target,
        commandName: input.scriptName,
        risk: input.risk,
        ...(input.scope?.user !== undefined ? { users: [input.scope.user] } : {}),
        ...(toolkitDomains.length > 0 ? { domains: toolkitDomains } : {}),
        ...(input.scope?.globalAllUsers !== undefined
          ? { globalAllUsers: input.scope.globalAllUsers }
          : {}),
      });
      if (scopeDenied) {
        const redactedReason = redactText(scopeDenied.reason, secrets);
        recordAuditEventSafe(
          {
            targetId: target.id,
            tool: toolLabel,
            command: input.scriptName,
            risk: input.risk,
            decision: 'deny',
            reasonCode: 'SCOPE_DENIED',
            argsHash,
            redactedArgs,
            ok: false,
            durationMs: Date.now() - startedAt,
          },
          { secrets, reason: redactedReason },
        );
        return {
          content: [{ type: 'text', text: redactedReason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            command: input.scriptName,
            reasonCode: 'SCOPE_DENIED',
            reason: redactedReason,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          isError: true,
        };
      }

      if (
        !target.policy.allowUnverifiedVersion &&
        (!detectedVersion || detectedVersion !== target.expectedVersion)
      ) {
        const reason = detectedVersion
          ? `Non-read toolkit script "${input.scriptName}" blocked because detected HestiaCP version (${detectedVersion}) differs from expected version (${target.expectedVersion}).`
          : `Non-read toolkit script "${input.scriptName}" blocked because HestiaCP version could not be verified (expected ${target.expectedVersion}).`;
        recordAuditEventSafe({
          targetId: target.id,
          tool: toolLabel,
          command: input.scriptName,
          risk: input.risk,
          decision: 'deny',
          reasonCode: 'UNVERIFIED_VERSION',
          argsHash,
          redactedArgs,
          ok: false,
          durationMs: Date.now() - startedAt,
        });
        return {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            command: input.scriptName,
            reasonCode: 'UNVERIFIED_VERSION',
            reason,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          isError: true,
        };
      }

      if (
        target.transport !== 'ssh' ||
        transport.kind !== 'ssh' ||
        !transport.executeToolkitCommand
      ) {
        const reason = `Companion script "${input.scriptName}" requires an SSH target transport (REST API transport executes core HestiaCP commands only).`;
        recordAuditEventSafe({
          targetId: target.id,
          tool: toolLabel,
          command: input.scriptName,
          risk: input.risk,
          decision: 'deny',
          reasonCode: 'SSH_TRANSPORT_REQUIRED',
          argsHash,
          redactedArgs,
          ok: false,
          durationMs: Date.now() - startedAt,
        });
        return {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            command: input.scriptName,
            reasonCode: 'SSH_TRANSPORT_REQUIRED',
            reason,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          isError: true,
        };
      }

      let rawPreview: string;
      try {
        rawPreview = buildRemoteHestiaCommand({
          commandName: input.scriptName,
          args: input.args,
          binDir: target.binDir,
          execMode: target.sshExecMode,
        });
      } catch (err) {
        const reason = redactError(err, secrets);
        recordAuditEventSafe({
          targetId: target.id,
          tool: toolLabel,
          command: input.scriptName,
          risk: input.risk,
          decision: 'deny',
          reasonCode: 'INVALID_ARGUMENTS',
          argsHash,
          redactedArgs: buildSafeDeniedRedactedArgs(input.args, undefined, secrets),
          ok: false,
          durationMs: Date.now() - startedAt,
        });
        return {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            command: input.scriptName,
            reasonCode: 'INVALID_ARGUMENTS',
            reason,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          isError: true,
        };
      }

      const redactedPreview = redactText(rawPreview, secrets);
      const timeoutMs = input.longRunning
        ? target.policy.longRunningTimeoutMs
        : target.policy.timeoutMs;
      const highRiskBinding: OperationBinding | undefined =
        input.risk === 'destructive' || input.risk === 'system'
          ? {
              targetId: target.id,
              commandName: `toolkit:${input.scriptName}`,
              risk: input.risk,
              args: input.args,
            }
          : undefined;

      const isTask = input.mcpContext?.isTask === true || isInTaskContext();
      if (input.dryRun) {
        const issued =
          highRiskBinding &&
          (!input.mcpContext?.clientSupportsElicitation || isTask) &&
          target.policy.allowNonInteractiveConfirm
            ? confirmationManager.issueToken(highRiskBinding)
            : undefined;
        const textLines = [
          ...(versionDriftWarning ? [`[VERSION DRIFT WARNING] ${versionDriftWarning}`] : []),
          `Dry-run preview: ${redactedPreview}`,
          ...(issued
            ? [
                `Confirmation token issued (single-use, expires ${new Date(issued.expiresAt).toISOString()}).`,
              ]
            : []),
        ];
        recordAuditEventSafe({
          targetId: target.id,
          tool: toolLabel,
          command: input.scriptName,
          risk: input.risk,
          decision: 'dry_run',
          argsHash,
          redactedArgs,
          ok: true,
          durationMs: Date.now() - startedAt,
        });
        return {
          content: [{ type: 'text', text: textLines.join('\n\n') }],
          structuredContent: {
            ok: true,
            dryRun: true,
            targetId: target.id,
            command: input.scriptName,
            risk: input.risk,
            redactedArgs,
            posixCommandPreview: redactedPreview,
            timeoutMs,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
            ...(issued
              ? { confirmationToken: issued.token, confirmationExpiresAt: issued.expiresAt }
              : {}),
          },
        };
      }

      if (highRiskBinding) {
        const gateFailure = handleHighRiskGate({
          target,
          binding: highRiskBinding,
          redactedPreview,
          redactedArgs,
          detectedVersion,
          versionDriftWarning,
          confirm: input.confirm,
          confirmationToken: input.confirmationToken,
          mcpContext: input.mcpContext,
        });
        if (gateFailure) {
          recordAuditEventSafe({
            targetId: target.id,
            tool: toolLabel,
            command: input.scriptName,
            risk: input.risk,
            decision: gateFailure.decision,
            reasonCode: gateFailure.reasonCode,
            argsHash,
            redactedArgs,
            ok: false,
            durationMs: Date.now() - startedAt,
          });
          return gateFailure.failureResult;
        }
      }

      try {
        if (effectiveSignal?.aborted) {
          throw new Error(`Toolkit script ${input.scriptName} aborted before execution.`);
        }
        const detection = await runWithAbortSignal(effectiveSignal, () =>
          detectToolkitCapabilities({
            targetId: target.id,
            transport,
            detectedVersion,
            timeoutMs: target.policy.timeoutMs,
            secrets,
          }),
        );

        if (!detection.installedScripts.includes(input.scriptName)) {
          const reason = `Companion script "${input.scriptName}" is not installed in ${target.binDir} on target "${target.id}". Install webxtekstudio/hestiacp-toolkit on the host to enable this tool.`;
          recordAuditEventSafe({
            targetId: target.id,
            tool: toolLabel,
            command: input.scriptName,
            risk: input.risk,
            decision: 'deny',
            reasonCode: 'TOOLKIT_NOT_INSTALLED',
            argsHash,
            redactedArgs,
            ok: false,
            durationMs: Date.now() - startedAt,
          });
          return {
            content: [{ type: 'text', text: reason }],
            structuredContent: {
              ok: false,
              targetId: target.id,
              command: input.scriptName,
              reasonCode: 'TOOLKIT_NOT_INSTALLED',
              reason,
              installedScripts: detection.installedScripts,
            },
            isError: true,
          };
        }

        if (input.mcpContext?.reportProgress) {
          try {
            await input.mcpContext.reportProgress(
              0,
              1,
              redactText(`Running ${input.scriptName} on target ${target.id}`, secrets),
            );
          } catch {
            // Ignore progress notification failures.
          }
        }

        if (effectiveSignal?.aborted) {
          throw new Error(`Toolkit script ${input.scriptName} aborted before transport execution.`);
        }
        const result = await runWithAbortSignal(effectiveSignal, () =>
          transport.executeToolkitCommand!({
            targetId: target.id,
            scriptName: input.scriptName,
            args: input.args,
            timeoutMs,
            maxOutputBytes: target.policy.maxOutputBytes,
            ...(effectiveSignal ? { signal: effectiveSignal } : {}),
          } as ToolkitExecutionRequest),
        );

        if (input.mcpContext?.reportProgress) {
          try {
            await input.mcpContext.reportProgress(
              1,
              1,
              redactText(
                `Completed ${input.scriptName} on target ${target.id} (exit=${result.exitCode})`,
                secrets,
              ),
            );
          } catch {
            // Ignore progress notification failures.
          }
        }

        recordAuditEventSafe({
          targetId: target.id,
          tool: toolLabel,
          command: input.scriptName,
          risk: input.risk,
          decision: 'allow',
          argsHash,
          redactedArgs,
          exitCode: result.exitCode,
          ok: result.ok,
          durationMs: result.durationMs,
          truncated: result.truncated,
        });

        return formatExecutionResult(
          result,
          secrets,
          target.policy.maxOutputBytes,
          detectedVersion,
          versionDriftWarning,
          input.supportsJson ?? false,
        );
      } catch (error) {
        const redactedMessage = redactError(error, secrets);
        recordAuditEventSafe({
          targetId: target.id,
          tool: toolLabel,
          command: input.scriptName,
          risk: input.risk,
          decision: 'error',
          reasonCode: 'TRANSPORT_ERROR',
          argsHash,
          redactedArgs,
          ok: false,
          durationMs: Date.now() - startedAt,
        });
        return {
          content: [{ type: 'text', text: redactedMessage }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            command: input.scriptName,
            reasonCode: 'TRANSPORT_ERROR',
            reason: redactedMessage,
          },
          isError: true,
        };
      }
    },

    async close(): Promise<void> {
      const closing = [...transports.values()].map(async (transport) => {
        if (transport.close) {
          await transport.close();
        }
      });
      transports.clear();
      detectedVersions.clear();
      await Promise.allSettled(closing);
    },
  };
}
