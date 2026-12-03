import {
  CLIENT_CAPABILITIES_META_KEY,
  type ClientCapabilities,
  type McpServer,
  type ServerContext,
} from '@modelcontextprotocol/server';
import { redactText } from '../security/redact.js';
import type { ExecutorMcpContext } from './executor.js';

export type ProgressReporter = (
  progress: number,
  total?: number,
  message?: string,
) => Promise<void>;

/**
 * Emits a best-effort MCP `notifications/progress` update when the request carries
 * a `progressToken` and `ctx.mcpReq.notify` is available. Static/count messages
 * are passed through `redactText` and all transport errors are swallowed.
 */
export async function reportToolProgress(
  ctx: ServerContext | undefined,
  progress: number,
  total?: number,
  message?: string,
  secrets: readonly string[] = [],
): Promise<void> {
  const progressToken = ctx?.mcpReq?._meta?.progressToken;
  const notify = ctx?.mcpReq?.notify;
  if (
    (typeof progressToken !== 'string' && typeof progressToken !== 'number') ||
    typeof notify !== 'function'
  ) {
    return;
  }

  const safeMessage =
    typeof message === 'string' && message.length > 0
      ? redactText(message, secrets)
      : undefined;

  try {
    await notify({
      method: 'notifications/progress',
      params: {
        progressToken,
        progress,
        ...(total !== undefined ? { total } : {}),
        ...(safeMessage !== undefined ? { message: safeMessage } : {}),
      },
    });
  } catch {
    // Best-effort notification: never break tool execution if client/transport rejects.
  }
}

/**
 * Checks whether client capabilities support MCP form-mode elicitation
 * across both 2025-era initialize capabilities and 2026-era request envelopes.
 */
export function clientSupportsFormElicitation(
  server: McpServer,
  ctx?: ServerContext,
): boolean {
  const envelopeRecord = ctx?.mcpReq?.envelope as Record<string, unknown> | undefined;
  const envelopeCaps = envelopeRecord?.[CLIENT_CAPABILITIES_META_KEY] as
    | ClientCapabilities
    | undefined;
  const sessionCaps = server.server.getClientCapabilities();
  const elicitCap =
    envelopeCaps !== undefined ? envelopeCaps.elicitation : sessionCaps?.elicitation;

  if (!elicitCap || typeof elicitCap !== 'object' || Array.isArray(elicitCap)) {
    return false;
  }
  if ('form' in elicitCap) {
    return (
      typeof elicitCap.form === 'object' &&
      elicitCap.form !== null &&
      !Array.isArray(elicitCap.form)
    );
  }
  // A bare `elicitation: {}` declaration indicates form-mode support.
  return !('url' in elicitCap) && Object.keys(elicitCap).length === 0;
}

/**
 * Extracts per-call MCP elicitation and multi-round-trip input state from ServerContext.
 */
export function buildExecutorMcpContext(
  server: McpServer,
  ctx?: ServerContext,
  onProgress?: ProgressReporter,
): ExecutorMcpContext {
  const inputResponses = ctx?.mcpReq?.inputResponses;
  const rawState =
    typeof ctx?.mcpReq?.requestState === 'function'
      ? ctx.mcpReq.requestState<string>()
      : undefined;
  const hasProgressToken =
    ctx?.mcpReq?._meta?.progressToken !== undefined &&
    typeof ctx?.mcpReq?.notify === 'function';
  const reportProgress: ProgressReporter | undefined =
    onProgress ??
    (hasProgressToken
      ? (progress, total, message) => reportToolProgress(ctx, progress, total, message)
      : undefined);

  return {
    clientSupportsElicitation: clientSupportsFormElicitation(server, ctx),
    ...(inputResponses ? { inputResponses } : {}),
    ...(typeof rawState === 'string' ? { requestState: rawState } : {}),
    ...(reportProgress ? { reportProgress } : {}),
  };
}
