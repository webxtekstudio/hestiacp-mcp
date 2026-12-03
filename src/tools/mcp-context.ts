import {
  CLIENT_CAPABILITIES_META_KEY,
  type ClientCapabilities,
  type McpServer,
  type ServerContext,
} from '@modelcontextprotocol/server';
import type { ExecutorMcpContext } from './executor.js';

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
): ExecutorMcpContext {
  const inputResponses = ctx?.mcpReq?.inputResponses;
  const rawState =
    typeof ctx?.mcpReq?.requestState === 'function'
      ? ctx.mcpReq.requestState<string>()
      : undefined;

  return {
    clientSupportsElicitation: clientSupportsFormElicitation(server, ctx),
    ...(inputResponses ? { inputResponses } : {}),
    ...(typeof rawState === 'string' ? { requestState: rawState } : {}),
  };
}
