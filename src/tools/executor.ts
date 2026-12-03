import {
  acceptedContent,
  inputRequired,
  inputResponse,
  type CallToolResult,
  type InputRequiredResult,
  type InputResponses,
} from '@modelcontextprotocol/server';
import { z } from 'zod';
import { getCommand } from '../catalog/query.js';
import type { RiskClass } from '../catalog/types.js';
import type { TargetConfig } from '../config/env.js';
import {
  assertSafeOverlayCommandDefinition,
  type OverlayCommandDefinition,
  type OverlayStatusFileDefinition,
} from '../config/overlay.js';
import type { TargetRegistry } from '../config/target-registry.js';
import { ConfirmationManager, type OperationBinding } from '../security/confirmation.js';
import { evaluateAndValidateInvocation } from '../security/policy.js';
import {
  buildDryRunPreview,
  buildRemoteHestiaCommand,
  posixQuote,
} from '../security/posix-quote.js';
import { collectTargetSecrets, redactError, redactText } from '../security/redact.js';
import { createTransport } from '../transport/factory.js';
import type { ExecutionResult, HestiaTransport } from '../transport/types.js';
import type { ToolkitScriptName } from './useful-tools/catalog.js';
import { detectToolkitCapabilities } from './useful-tools/detect.js';

export const VERIFIED_CATALOG_VERSION = '1.10.10';

const FORBIDDEN_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const ElicitationConfirmSchema = z.object({
  confirm: z
    .boolean()
    .describe('Set to true to approve executing this high-risk HestiaCP command.'),
});

export type TransportFactory = (target: TargetConfig) => HestiaTransport;

export interface ExecutorMcpContext {
  readonly clientSupportsElicitation: boolean;
  readonly inputResponses?: InputResponses | Record<string, unknown>;
  readonly requestState?: string;
}

export interface ExecuteHestiaCommandInput {
  readonly targetId?: string;
  readonly commandName: string;
  readonly rawArgs?: readonly string[];
  readonly expectedRisk?: Exclude<RiskClass, 'blocked'>;
  readonly dryRun?: boolean;
  readonly confirm?: boolean;
  readonly confirmationToken?: string;
  readonly autoJson?: boolean;
  readonly mcpContext?: ExecutorMcpContext;
}

export interface CreateHestiaExecutorOptions {
  readonly registry: TargetRegistry;
  readonly transportFactory?: TransportFactory;
  readonly confirmationManager?: ConfirmationManager;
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
  readonly definition: OverlayCommandDefinition;
  readonly dryRun?: boolean;
  readonly confirm?: boolean;
  readonly confirmationToken?: string;
  readonly mcpContext?: ExecutorMcpContext;
}

export interface ReadOverlayStatusInput {
  readonly targetId?: string;
  readonly definition: OverlayStatusFileDefinition;
}

export interface ExecuteToolkitMutationInput {
  readonly targetId?: string;
  readonly scriptName: ToolkitScriptName;
  readonly args: readonly string[];
  readonly risk: 'write' | 'system';
  readonly longRunning?: boolean;
  readonly supportsJson?: boolean;
  readonly dryRun?: boolean;
  readonly confirm?: boolean;
  readonly confirmationToken?: string;
  readonly mcpContext?: ExecutorMcpContext;
}

export interface HestiaExecutor {
  execute(input: ExecuteHestiaCommandInput): Promise<CallToolResult | InputRequiredResult>;
  resolveTargetTransport(
    targetId?: string,
    commandLabel?: string,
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
  close(): Promise<void>;
}

function safeJsonParse(rawText: string): { readonly ok: true; readonly value: unknown } | { readonly ok: false } {
  const trimmed = rawText.trim();
  if (trimmed.length === 0) {
    return { ok: false };
  }

  try {
    const parsed: unknown = JSON.parse(trimmed, (key, value: unknown) => {
      if (FORBIDDEN_JSON_KEYS.has(key)) {
        throw new Error(`Forbidden JSON key "${key}"`);
      }
      return value;
    });
    return { ok: true, value: parsed };
  } catch {
    return { ok: false };
  }
}

function redactJsonValue(value: unknown, secrets: readonly string[]): unknown {
  if (typeof value === 'string') {
    return redactText(value, secrets);
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactJsonValue(item, secrets));
  }
  if (value !== null && typeof value === 'object') {
    const clean: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value)) {
      if (FORBIDDEN_JSON_KEYS.has(key)) {
        continue;
      }
      clean[key] = redactJsonValue(entry, secrets);
    }
    return clean;
  }
  return value;
}

function resolveEffectiveArgs(
  commandName: string,
  rawArgs: readonly string[],
  autoJson: boolean,
): readonly string[] {
  if (!autoJson) {
    return rawArgs;
  }

  const command = getCommand(commandName.trim());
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
    const parsed = safeJsonParse(redactedStdout);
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

/**
 * Creates a shared command execution pipeline wiring target registry, policy evaluation,
 * transport execution, output parsing, version drift warnings, and secret redaction.
 */
export function createHestiaExecutor(options: CreateHestiaExecutorOptions): HestiaExecutor {
  const {
    registry,
    transportFactory = createTransport,
    confirmationManager = new ConfirmationManager(),
  } = options;
  const transports = new Map<string, HestiaTransport>();
  const detectedVersions = new Map<string, Promise<string | null>>();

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
  ): Promise<string | null> {
    const cached = detectedVersions.get(target.id);
    if (cached) {
      return cached;
    }

    const probe = (async () => {
      if (!transport.detectVersion) {
        return null;
      }
      try {
        const version = await transport.detectVersion(target.policy.timeoutMs);
        return typeof version === 'string' && version.trim().length > 0
          ? version.trim()
          : null;
      } catch {
        return null;
      }
    })();

    detectedVersions.set(target.id, probe);
    return probe;
  }

  async function resolveTargetTransportInternal(
    rawTargetId?: string,
    commandLabel = 'unknown',
  ): Promise<ResolvedTargetContext | ResolvedTargetError> {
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

    const secrets = collectTargetSecrets(target);
    const transport = getOrCreateTransport(target);
    const detectedVersion = await detectTargetVersion(target, transport);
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
  }): CallToolResult | InputRequiredResult | undefined {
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
    const clientSupportsElicitation = mcpContext?.clientSupportsElicitation === true;

    if (clientSupportsElicitation) {
      const respView = inputResponse(mcpContext?.inputResponses, 'confirm');
      if (respView.kind === 'missing') {
        const requestState = confirmationManager.sealElicitationState(binding);
        return inputRequired({
          inputRequests: {
            confirm: inputRequired.elicit({
              message: `Approve HestiaCP ${binding.risk.toUpperCase()} command on target "${target.id}"?\nCommand: ${redactedPreview}`,
              requestedSchema: ElicitationConfirmSchema,
            }),
          },
          requestState,
        });
      }

      const stateCheck = confirmationManager.verifyAndConsumeElicitationState(
        mcpContext?.requestState,
        binding,
      );
      if (!stateCheck.ok) {
        return {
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
        };
      }

      return undefined;
    }

    if (!target.policy.allowNonInteractiveConfirm) {
      const reason = `Command "${binding.commandName}" (${binding.risk}) requires an MCP client supporting human-in-the-loop elicitation. Set HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM=true only for explicitly supervised automation.`;
      return {
        content: [{ type: 'text', text: reason }],
        structuredContent: {
          ok: false,
          targetId: target.id,
          command: binding.commandName,
          reasonCode: 'ELICITATION_REQUIRED',
          reason,
          detectedVersion,
          ...(versionDriftWarning ? { versionDriftWarning } : {}),
        },
        isError: true,
      };
    }

    const tokenProvided =
      typeof confirmationToken === 'string' && confirmationToken.trim().length > 0;
    if (confirm !== true || !tokenProvided) {
      const issued = confirmationManager.issueToken(binding);
      const reason = `Confirmation required before executing ${binding.risk} command "${binding.commandName}". Re-submit with confirm=true and the issued single-use confirmationToken.`;
      return {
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
      };
    }

    const tokenCheck = confirmationManager.consumeToken(confirmationToken, binding);
    if (!tokenCheck.ok) {
      return {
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
      };
    }

    return undefined;
  }

  return {
    resolveTargetTransport: resolveTargetTransportInternal,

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
      const resolved = await resolveTargetTransportInternal(input.targetId, input.commandName);
      if (!resolved.ok) {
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
        input.rawArgs ?? [],
        input.autoJson ?? true,
      );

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
        return {
          content: [{ type: 'text', text: textLines.join('\n\n') }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            command: input.commandName.trim(),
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
      const clientSupportsElicitation = input.mcpContext?.clientSupportsElicitation === true;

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
          redactedArgs: rawPreview.redactedArgs,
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
          redactedArgs: rawPreview.redactedArgs,
          detectedVersion,
          versionDriftWarning,
          confirm: input.confirm,
          confirmationToken: input.confirmationToken,
          mcpContext: input.mcpContext,
        });
        if (gateFailure) {
          return gateFailure;
        }
      }

      try {
        const result = await transport.execute({
          targetId: invocation.targetId,
          command: invocation.command,
          args: invocation.args,
          redactedArgs: invocation.redactedArgs,
          timeoutMs: invocation.timeoutMs,
          maxOutputBytes: invocation.maxOutputBytes,
        });

        return formatExecutionResult(
          result,
          allSecrets,
          invocation.maxOutputBytes,
          detectedVersion,
          versionDriftWarning,
          invocation.command.supportsJson,
        );
      } catch (error) {
        const redactedMessage = redactError(error, allSecrets);
        const textLines = [
          ...(versionDriftWarning ? [`[VERSION DRIFT WARNING] ${versionDriftWarning}`] : []),
          `Transport execution failed for ${invocation.command.name}: ${redactedMessage}`,
        ];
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
      const resolved = await resolveTargetTransportInternal(
        input.targetId,
        input.definition.name,
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      const risk = input.definition.risk;
      const allowedByRisk =
        risk === 'read' ||
        (risk === 'write' && target.policy.allowWrite) ||
        (risk === 'destructive' && target.policy.allowDestructive) ||
        (risk === 'system' && target.policy.allowSystem);

      if (!allowedByRisk) {
        const reason = `Overlay command "${input.definition.name}" has risk "${risk}", which is denied by target "${target.id}" policy.`;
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

      if (
        risk !== 'read' &&
        detectedVersion &&
        detectedVersion !== target.expectedVersion &&
        !target.policy.allowUnverifiedVersion
      ) {
        const reason = `Non-read overlay command "${input.definition.name}" blocked because detected version (${detectedVersion}) differs from expected (${target.expectedVersion}).`;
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

      const args = input.definition.fixedArgs ?? [];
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

      if (input.dryRun) {
        const issued =
          highRiskBinding &&
          !input.mcpContext?.clientSupportsElicitation &&
          target.policy.allowNonInteractiveConfirm
            ? confirmationManager.issueToken(highRiskBinding)
            : undefined;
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
          redactedArgs: args,
          detectedVersion,
          versionDriftWarning,
          confirm: input.confirm,
          confirmationToken: input.confirmationToken,
          mcpContext: input.mcpContext,
        });
        if (gateFailure) {
          return gateFailure;
        }
      }

      try {
        const result = await transport.executeOverlayCommand({
          targetId: target.id,
          name: input.definition.name,
          binaryPath: input.definition.binaryPath,
          args,
          timeoutMs,
          maxOutputBytes: target.policy.maxOutputBytes,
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
      const resolved = await resolveTargetTransportInternal(
        input.targetId,
        `read:${input.definition.name}`,
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (!transport.readOverlayStatusFile) {
        const reason = `Reading overlay status file "${input.definition.name}" requires an SSH target transport.`;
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
      const resolved = await resolveTargetTransportInternal(input.targetId, input.scriptName);
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      const allowedByRisk =
        (input.risk === 'write' && target.policy.allowWrite) ||
        (input.risk === 'system' && target.policy.allowSystem);

      if (!allowedByRisk) {
        const flagHint =
          input.risk === 'write' ? 'HESTIACP_ALLOW_WRITE=true' : 'HESTIACP_ALLOW_SYSTEM=true';
        const reason = `Toolkit script "${input.scriptName}" has risk "${input.risk}", which is denied by target "${target.id}" policy. Set ${flagHint} to opt in.`;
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

      if (
        detectedVersion &&
        detectedVersion !== target.expectedVersion &&
        !target.policy.allowUnverifiedVersion
      ) {
        const reason = `Non-read toolkit script "${input.scriptName}" blocked because detected HestiaCP version (${detectedVersion}) differs from expected version (${target.expectedVersion}).`;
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
        input.risk === 'system'
          ? {
              targetId: target.id,
              commandName: `toolkit:${input.scriptName}`,
              risk: 'system',
              args: input.args,
            }
          : undefined;

      if (input.dryRun) {
        const issued =
          highRiskBinding &&
          !input.mcpContext?.clientSupportsElicitation &&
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
        return {
          content: [{ type: 'text', text: textLines.join('\n\n') }],
          structuredContent: {
            ok: true,
            dryRun: true,
            targetId: target.id,
            command: input.scriptName,
            risk: input.risk,
            redactedArgs: input.args,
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
          redactedArgs: input.args,
          detectedVersion,
          versionDriftWarning,
          confirm: input.confirm,
          confirmationToken: input.confirmationToken,
          mcpContext: input.mcpContext,
        });
        if (gateFailure) {
          return gateFailure;
        }
      }

      try {
        const detection = await detectToolkitCapabilities({
          targetId: target.id,
          transport,
          detectedVersion,
          timeoutMs: target.policy.timeoutMs,
          secrets,
        });

        if (!detection.installedScripts.includes(input.scriptName)) {
          const reason = `Companion script "${input.scriptName}" is not installed in ${target.binDir} on target "${target.id}". Install webxtekstudio/hestiacp-useful-tools on the host to enable this tool.`;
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

        const result = await transport.executeToolkitCommand({
          targetId: target.id,
          scriptName: input.scriptName,
          args: input.args,
          timeoutMs,
          maxOutputBytes: target.policy.maxOutputBytes,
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
