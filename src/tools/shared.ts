import type { CallToolResult } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { getCommand } from '../catalog/query.js';
import type { TargetConfig } from '../config/env.js';
import { redactError, redactText } from '../security/redact.js';
import {
  LINE_BUCKETS,
  roundToLineBucket,
  type ExecutionResult,
  type HestiaTransport,
  type LineBucket,
} from '../transport/types.js';

export { LINE_BUCKETS, roundToLineBucket, type LineBucket };

export const FORBIDDEN_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export const targetIdField = z
  .string()
  .min(1)
  .max(64)
  .optional()
  .describe('Configured target identifier (defaults to "default").');

/**
 * Runs async work over items with bounded concurrency, preserving input order.
 */
export async function runWithConcurrency<T, R>(
  items: readonly T[],
  limit: number,
  worker: (item: T) => Promise<R>,
): Promise<R[]> {
  if (items.length === 0) {
    return [];
  }
  const results = new Array<R>(items.length);
  let nextIndex = 0;

  async function runNext(): Promise<void> {
    while (nextIndex < items.length) {
      const current = nextIndex;
      nextIndex += 1;
      results[current] = await worker(items[current]!);
    }
  }

  const workers = Array.from({ length: Math.min(limit, items.length) }, () => runNext());
  await Promise.all(workers);
  return results;
}

/**
 * Parses JSON strictly while rejecting prototype-pollution keys.
 */
export function safeJsonParseStrict(
  rawText: string,
): { readonly ok: true; readonly value: unknown } | { readonly ok: false } {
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

/**
 * Parses JSON safely while rejecting prototype-pollution keys, returning undefined on failure.
 */
export function safeJsonParse(rawText: string): unknown {
  const parsed = safeJsonParseStrict(rawText);
  return parsed.ok ? parsed.value : undefined;
}

/**
 * Recursively redacts target secrets from parsed JSON values and strips forbidden keys.
 */
export function redactJsonValue(value: unknown, secrets: readonly string[]): unknown {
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

/**
 * Extracts and redacts a JSON object record from a command execution result.
 */
export function extractParsedRecord(
  result: ExecutionResult,
  secrets: readonly string[],
): Record<string, unknown> | undefined {
  const raw =
    result.parsedJson !== undefined ? result.parsedJson : safeJsonParse(result.stdout);
  const clean = redactJsonValue(raw, secrets);
  if (clean !== null && typeof clean === 'object' && !Array.isArray(clean)) {
    return clean as Record<string, unknown>;
  }
  return undefined;
}

/**
 * Splits marker-delimited stdout (`---SECTION---`) into keyed line arrays.
 */
export function parseMarkerSections(
  rawStdout: string,
  headerPattern: RegExp = /^---([A-Za-z0-9_.:-]+)---$/,
): Record<string, string[]> {
  const sections: Record<string, string[]> = {};
  let currentHeader: string | undefined;

  for (const rawLine of rawStdout.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    const headerMatch = trimmed.match(headerPattern);
    if (headerMatch?.[1]) {
      currentHeader = headerMatch[1];
      sections[currentHeader] = [];
      continue;
    }
    if (currentHeader) {
      sections[currentHeader]!.push(rawLine);
    }
  }
  return sections;
}

/**
 * Escapes delimiter markers inside untrusted remote output.
 */
export function escapeUntrustedDelimiter(text: string, marker: string): string {
  return text.replaceAll(marker, `${marker} (ESCAPED)`);
}

/**
 * Wraps untrusted remote output with clear boundary markers.
 */
export function wrapUntrustedOutput(label: string, text: string): string {
  const safe = escapeUntrustedDelimiter(text.trim(), '--- END REMOTE OUTPUT ---');
  return `--- BEGIN REMOTE OUTPUT (${label}) [UNTRUSTED DATA] ---\n${safe}\n--- END REMOTE OUTPUT ---`;
}

/**
 * Builds a standardized invalid-arguments MCP tool error result.
 */
export function invalidArgsResult(reason: string): CallToolResult {
  return {
    content: [{ type: 'text', text: reason }],
    structuredContent: { ok: false, reasonCode: 'INVALID_ARGUMENTS', reason },
    isError: true,
  };
}

/**
 * Builds a standardized SSH-required MCP tool error result.
 */
export function sshRequiredResult(targetId: string, reason: string): CallToolResult {
  return {
    content: [{ type: 'text', text: reason }],
    structuredContent: {
      ok: false,
      targetId,
      reasonCode: 'SSH_TRANSPORT_REQUIRED',
      reason,
    },
    isError: true,
  };
}

/**
 * Builds a standardized redacted transport-error MCP tool result.
 */
export function transportErrorResult(
  targetId: string,
  error: unknown,
  secrets: readonly string[],
): CallToolResult {
  const reason = redactError(error, secrets);
  return {
    content: [{ type: 'text', text: reason }],
    structuredContent: {
      ok: false,
      targetId,
      reasonCode: 'TRANSPORT_ERROR',
      reason,
    },
    isError: true,
  };
}

/**
 * Returns a fail-closed CallToolResult when a probe failed, truncated, or missed its marker nonce.
 */
export function failClosedProbeResult(options: {
  readonly targetId: string;
  readonly probeName: string;
  readonly probeResult: ExecutionResult;
  readonly nonceMatched?: boolean;
  readonly secrets: readonly string[];
}): CallToolResult | undefined {
  const { targetId, probeName, probeResult, nonceMatched = true, secrets } = options;
  if (!probeResult.ok || probeResult.truncated) {
    const reasonCode = probeResult.truncated ? 'PROBE_TRUNCATED' : 'PROBE_FAILED';
    const reason = probeResult.truncated
      ? `${probeName} output was truncated (maxOutputBytes exceeded).`
      : redactText(
          probeResult.stderr.trim() || `${probeName} failed with exit code ${probeResult.exitCode}.`,
          secrets,
        );
    return {
      content: [{ type: 'text', text: reason }],
      structuredContent: {
        ok: false,
        targetId,
        reasonCode,
        reason,
        exitCode: probeResult.exitCode,
        truncated: probeResult.truncated,
      },
      isError: true,
    };
  }
  if (!nonceMatched) {
    const reason = `${probeName} completion nonce marker did not match (output may be incomplete or tampered).`;
    return {
      content: [{ type: 'text', text: reason }],
      structuredContent: {
        ok: false,
        targetId,
        reasonCode: 'PROBE_NONCE_MISMATCH',
        reason,
      },
      isError: true,
    };
  }
  return undefined;
}

/**
 * Executes a read-only HestiaCP catalog command directly against a resolved transport.
 */
export async function executeCatalogRead(options: {
  readonly transport: HestiaTransport;
  readonly target: TargetConfig;
  readonly commandName: string;
  readonly args: readonly string[];
}): Promise<ExecutionResult> {
  const cmd = getCommand(options.commandName);
  if (!cmd) {
    throw new Error(`Catalog command "${options.commandName}" is missing.`);
  }
  return options.transport.execute({
    targetId: options.target.id,
    command: cmd,
    args: options.args,
    redactedArgs: options.args,
    timeoutMs: options.target.policy.timeoutMs,
    maxOutputBytes: options.target.policy.maxOutputBytes,
  });
}

/**
 * Checks whether an IPv6 firewall guard section shows active nftables or ip6tables protection.
 */
export function hasIpv6FirewallGuard(
  lines: readonly string[],
  secrets: readonly string[] = [],
): boolean {
  for (const rawLine of lines) {
    const line = redactText(rawLine.trim(), secrets);
    if (!line) continue;
    if (line.includes('hestia_ipv6_guard')) {
      return true;
    }
    if (/^table\s+(?:ip6|inet)\s+\S+/i.test(line)) {
      return true;
    }
    if (/^-A\s+\S+/i.test(line)) {
      return true;
    }
    if (/^-P\s+(?:INPUT|FORWARD)\s+(?:DROP|REJECT)\b/i.test(line)) {
      return true;
    }
  }
  return false;
}
