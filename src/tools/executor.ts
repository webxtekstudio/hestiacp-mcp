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
import type { TargetRegistry } from '../config/target-registry.js';
import { ConfirmationManager, type OperationBinding } from '../security/confirmation.js';
import { evaluateAndValidateInvocation } from '../security/policy.js';
import { buildDryRunPreview } from '../security/posix-quote.js';
import { collectTargetSecrets, redactError, redactText } from '../security/redact.js';
import { createTransport } from '../transport/factory.js';
import type { ExecutionResult, HestiaTransport } from '../transport/types.js';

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

export interface HestiaExecutor {
  execute(input: ExecuteHestiaCommandInput): Promise<CallToolResult | InputRequiredResult>;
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
  if (data !== undefined) {
    lines.push(JSON.stringify(data, null, 2));
  } else if (redactedStdout.trim().length > 0) {
    lines.push(redactedStdout.trim());
  } else if (result.ok) {
    lines.push(`${result.command} completed with no output.`);
  }
  if (redactedStderr.trim().length > 0) {
    lines.push(`stderr: ${redactedStderr.trim()}`);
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

  return {
    async execute(
      input: ExecuteHestiaCommandInput,
    ): Promise<CallToolResult | InputRequiredResult> {
      const targetId = input.targetId?.trim() || 'default';
      const target = registry.find(targetId);

      if (!target) {
        const reason = `Target "${targetId}" is not configured. Configure HestiaCP API or SSH environment variables.`;
        return {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            targetId,
            command: input.commandName,
            reasonCode: 'TARGET_NOT_CONFIGURED',
            reason,
          },
          isError: true,
        };
      }

      const targetSecrets = collectTargetSecrets(target);
      const transport = getOrCreateTransport(target);
      const detectedVersion = await detectTargetVersion(target, transport);
      const versionDriftWarning = buildVersionDriftWarning(
        detectedVersion,
        target.expectedVersion,
      );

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
        if (clientSupportsElicitation) {
          const respView = inputResponse(input.mcpContext?.inputResponses, 'confirm');
          if (respView.kind === 'missing') {
            const requestState = confirmationManager.sealElicitationState(highRiskBinding);
            return inputRequired({
              inputRequests: {
                confirm: inputRequired.elicit({
                  message: `Approve HestiaCP ${highRiskBinding.risk.toUpperCase()} command on target "${target.id}"?\nCommand: ${redactedPreview}`,
                  requestedSchema: ElicitationConfirmSchema,
                }),
              },
              requestState,
            });
          }

          const stateCheck = confirmationManager.verifyAndConsumeElicitationState(
            input.mcpContext?.requestState,
            highRiskBinding,
          );
          if (!stateCheck.ok) {
            return {
              content: [{ type: 'text', text: stateCheck.reason }],
              structuredContent: {
                ok: false,
                targetId: target.id,
                command: invocation.command.name,
                reasonCode: 'INVALID_CONFIRMATION_TOKEN',
                reason: stateCheck.reason,
                detectedVersion,
                ...(versionDriftWarning ? { versionDriftWarning } : {}),
              },
              isError: true,
            };
          }

          const parsedConfirm = acceptedContent(
            input.mcpContext?.inputResponses,
            'confirm',
            ElicitationConfirmSchema,
          );
          if (respView.kind !== 'elicit' || respView.action !== 'accept' || parsedConfirm?.confirm !== true) {
            const reason = `Execution of "${invocation.command.name}" was declined during human confirmation.`;
            return {
              content: [{ type: 'text', text: reason }],
              structuredContent: {
                ok: false,
                targetId: target.id,
                command: invocation.command.name,
                reasonCode: 'ELICITATION_DECLINED',
                reason,
                detectedVersion,
                ...(versionDriftWarning ? { versionDriftWarning } : {}),
              },
              isError: true,
            };
          }
        } else if (!target.policy.allowNonInteractiveConfirm) {
          const reason = `Command "${invocation.command.name}" (${invocation.command.risk}) requires an MCP client supporting human-in-the-loop elicitation. Set HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM=true only for explicitly supervised automation.`;
          return {
            content: [{ type: 'text', text: reason }],
            structuredContent: {
              ok: false,
              targetId: target.id,
              command: invocation.command.name,
              reasonCode: 'ELICITATION_REQUIRED',
              reason,
              detectedVersion,
              ...(versionDriftWarning ? { versionDriftWarning } : {}),
            },
            isError: true,
          };
        } else {
          const tokenProvided =
            typeof input.confirmationToken === 'string' &&
            input.confirmationToken.trim().length > 0;
          if (input.confirm !== true || !tokenProvided) {
            const issued = confirmationManager.issueToken(highRiskBinding);
            const reason = `Confirmation required before executing ${invocation.command.risk} command "${invocation.command.name}". Re-submit with confirm=true and the issued single-use confirmationToken.`;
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
                command: invocation.command.name,
                risk: invocation.command.risk,
                reasonCode: 'CONFIRMATION_REQUIRED',
                reason,
                preview: redactedPreview,
                redactedArgs: rawPreview.redactedArgs,
                confirmationToken: issued.token,
                expiresAt: issued.expiresAt,
                detectedVersion,
                ...(versionDriftWarning ? { versionDriftWarning } : {}),
              },
              isError: true,
            };
          }

          const tokenCheck = confirmationManager.consumeToken(
            input.confirmationToken as string,
            highRiskBinding,
          );
          if (!tokenCheck.ok) {
            return {
              content: [{ type: 'text', text: tokenCheck.reason }],
              structuredContent: {
                ok: false,
                targetId: target.id,
                command: invocation.command.name,
                reasonCode: 'INVALID_CONFIRMATION_TOKEN',
                reason: tokenCheck.reason,
                detectedVersion,
                ...(versionDriftWarning ? { versionDriftWarning } : {}),
              },
              isError: true,
            };
          }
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
