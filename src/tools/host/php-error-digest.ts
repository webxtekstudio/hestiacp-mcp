import { randomBytes } from 'node:crypto';
import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { TOOL_OUTPUT_SCHEMAS } from '../../protocol/output-schemas.js';
import { redactText } from '../../security/redact.js';
import { validateArgValue } from '../../security/validators.js';
import { EXT_PROBE_IDS, registerExtProbes } from '../../transport/ssh/ext-probes.js';
import type { HestiaExecutor } from '../executor.js';
import {
  invalidArgsResult,
  parseMarkerSections,
  roundToLineBucket,
  sshRequiredResult,
  targetIdField,
  transportErrorResult,
  wrapUntrustedOutput,
} from '../shared.js';

registerExtProbes();

export const PHP_ERROR_DIGEST_TOOL_COUNT = 1;

const NONCE_REGEX = /^[0-9a-f]{8,32}$/;
const PHP_VERSION_REGEX = /^(?:7\.4|8\.[0-6])$/;
const MAX_DOMAINS_SUMMARY = 20;
const MAX_SIGNATURES_PER_BUCKET = 3;
const UPSTREAM_TIMEOUT_REGEX =
  /upstream timed out|upstream prematurely closed(?: connection)?|mod_fcgid:\s*read data timeout|(?:70007\)The )?timeout specified has expired|FastCGI:\s*(?:comm with|incomplete headers|server .*?(?:aborted|timed out|failed))|FastCGI\b(?!\s+sent in stderr:)[^\r\n]*?(?:timed out|timeout|closed|aborted|unable to|failed|refused)/i;

const PHP_DIGEST_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

export interface PhpVersionDigestEntry {
  readonly phpVersion: string;
  readonly maxChildrenHits: number;
  readonly fatalErrors: number;
  readonly warnings: number;
  readonly sampleSignatures: readonly string[];
}

export interface DomainPhpDigestEntry {
  readonly domain: string;
  readonly fatalErrors: number;
  readonly parseErrors: number;
  readonly memoryExhausted: number;
  readonly maxExecutionTime: number;
  readonly upstreamTimeouts: number;
  readonly phpWarnings: number;
  readonly sampleSignatures: readonly string[];
}

export interface ParsedPhpErrorDigest {
  readonly fatalErrorsCount: number;
  readonly parseErrorsCount: number;
  readonly memoryExhaustedCount: number;
  readonly maxExecutionTimeCount: number;
  readonly maxChildrenHitsCount: number;
  readonly upstreamTimeoutsCount: number;
  readonly phpWarningsCount: number;
  readonly byPhpVersion: readonly PhpVersionDigestEntry[];
  readonly byDomain: readonly DomainPhpDigestEntry[];
  readonly unreadableDomainLogsCount: number;
  readonly warnings: readonly string[];
  readonly recommendations: readonly string[];
}

function normalizeSignature(line: string, secrets: readonly string[]): string {
  const redacted = redactText(line.trim(), secrets)
    .replace(/^\[[^\]]+\]\s*/, '')
    .replace(/\[client\s+(?:\[[^\]]+\](?::\d+)?|[^\]]+)\]/gi, '[client <redacted>]')
    .replace(/client:\s*\[?[0-9a-fA-F.:]+\]?/gi, 'client:<redacted>');
  return redacted.slice(0, 160);
}

/**
 * Parses `ext.php_error_digest` SSH probe output into aggregated PHP-FPM and domain
 * error metrics without exposing unredacted secrets.
 * When `markerNonce` is provided, only nonce-matched section and record markers are accepted.
 */
export function parsePhpErrorDigest(
  rawStdout: string,
  secrets: readonly string[] = [],
  markerNonce?: string,
): ParsedPhpErrorDigest {
  const useNonce = typeof markerNonce === 'string' && NONCE_REGEX.test(markerNonce);
  if (markerNonce !== undefined && !useNonce) {
    throw new Error('Invalid markerNonce format.');
  }

  const headerPattern = useNonce
    ? new RegExp(`^---(PHP_FPM_LOGS|DOMAIN_ERROR_LOGS):${markerNonce}---$`)
    : /^---([A-Z0-9_]+)---$/;
  const phpVerPrefix = useNonce ? `__PHP_VER__:${markerNonce}=` : '__PHP_VER__=';
  const domainLogPrefix = useNonce ? `__DOMAIN_LOG__:${markerNonce}=` : '__DOMAIN_LOG__=';
  const unreadablePrefix = useNonce
    ? `UNREADABLE_DOMAIN_LOGS:${markerNonce}=`
    : 'UNREADABLE_DOMAIN_LOGS=';

  const sections = parseMarkerSections(redactText(rawStdout, secrets), headerPattern);

  let fatalErrorsCount = 0;
  let parseErrorsCount = 0;
  let memoryExhaustedCount = 0;
  let maxExecutionTimeCount = 0;
  let maxChildrenHitsCount = 0;
  let upstreamTimeoutsCount = 0;
  let phpWarningsCount = 0;
  let unreadableDomainLogsCount = 0;

  const phpMap = new Map<
    string,
    {
      maxChildrenHits: number;
      fatalErrors: number;
      warnings: number;
      sigs: Set<string>;
    }
  >();
  let currentPhpVer: string | undefined;
  for (const rawLine of sections['PHP_FPM_LOGS'] ?? []) {
    const line = redactText(rawLine.trim(), secrets);
    if (!line) continue;
    if (line.startsWith(phpVerPrefix)) {
      const candidateVer = line.slice(phpVerPrefix.length).trim();
      if (!PHP_VERSION_REGEX.test(candidateVer)) {
        currentPhpVer = undefined;
        continue;
      }
      currentPhpVer = candidateVer;
      if (!phpMap.has(currentPhpVer)) {
        phpMap.set(currentPhpVer, {
          maxChildrenHits: 0,
          fatalErrors: 0,
          warnings: 0,
          sigs: new Set<string>(),
        });
      }
      continue;
    }
    if (!currentPhpVer) continue;
    const bucket = phpMap.get(currentPhpVer)!;
    if (/max_children/i.test(line)) {
      bucket.maxChildrenHits += 1;
      maxChildrenHitsCount += 1;
      if (bucket.sigs.size < MAX_SIGNATURES_PER_BUCKET) {
        bucket.sigs.add(normalizeSignature(line, secrets));
      }
    } else if (/PHP Fatal error/i.test(line)) {
      bucket.fatalErrors += 1;
      fatalErrorsCount += 1;
      if (bucket.sigs.size < MAX_SIGNATURES_PER_BUCKET) {
        bucket.sigs.add(normalizeSignature(line, secrets));
      }
    } else if (/WARNING:|PHP (?:Warning|Notice|Deprecated)/i.test(line)) {
      bucket.warnings += 1;
      phpWarningsCount += 1;
    }
  }

  const domainMap = new Map<
    string,
    {
      fatalErrors: number;
      parseErrors: number;
      memoryExhausted: number;
      maxExecutionTime: number;
      upstreamTimeouts: number;
      phpWarnings: number;
      sigs: Set<string>;
    }
  >();
  let currentDomain: string | undefined;
  for (const rawLine of sections['DOMAIN_ERROR_LOGS'] ?? []) {
    const line = redactText(rawLine.trim(), secrets);
    if (!line) continue;
    if (line.startsWith(unreadablePrefix)) {
      const rawCnt = line.slice(unreadablePrefix.length).trim();
      if (/^\d+$/.test(rawCnt)) {
        const cnt = Number.parseInt(rawCnt, 10);
        if (Number.isFinite(cnt) && cnt >= 0) {
          unreadableDomainLogsCount = cnt;
        }
      }
      continue;
    }
    if (line.startsWith(domainLogPrefix)) {
      const candidateDomain = line.slice(domainLogPrefix.length).trim();
      const domCheck = validateArgValue('domain', candidateDomain);
      if (!domCheck.ok || domCheck.value.startsWith('*.')) {
        currentDomain = undefined;
        continue;
      }
      currentDomain = domCheck.value;
      if (!domainMap.has(currentDomain)) {
        domainMap.set(currentDomain, {
          fatalErrors: 0,
          parseErrors: 0,
          memoryExhausted: 0,
          maxExecutionTime: 0,
          upstreamTimeouts: 0,
          phpWarnings: 0,
          sigs: new Set<string>(),
        });
      }
      continue;
    }
    if (!currentDomain) continue;
    const bucket = domainMap.get(currentDomain)!;
    let matchedSignificant = false;
    if (/PHP Fatal error/i.test(line)) {
      bucket.fatalErrors += 1;
      fatalErrorsCount += 1;
      matchedSignificant = true;
    }
    if (/PHP Parse error/i.test(line)) {
      bucket.parseErrors += 1;
      parseErrorsCount += 1;
      matchedSignificant = true;
    }
    if (/Allowed memory size/i.test(line)) {
      bucket.memoryExhausted += 1;
      memoryExhaustedCount += 1;
      matchedSignificant = true;
    }
    if (/Maximum execution time/i.test(line)) {
      bucket.maxExecutionTime += 1;
      maxExecutionTimeCount += 1;
      matchedSignificant = true;
    }
    if (UPSTREAM_TIMEOUT_REGEX.test(line)) {
      bucket.upstreamTimeouts += 1;
      upstreamTimeoutsCount += 1;
      matchedSignificant = true;
    }
    if (/PHP (?:Warning|Notice|Deprecated)/i.test(line)) {
      bucket.phpWarnings += 1;
      phpWarningsCount += 1;
    }
    if (matchedSignificant && bucket.sigs.size < MAX_SIGNATURES_PER_BUCKET) {
      bucket.sigs.add(normalizeSignature(line, secrets));
    }
  }

  const byPhpVersion: PhpVersionDigestEntry[] = [...phpMap.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([phpVersion, data]) => ({
      phpVersion,
      maxChildrenHits: data.maxChildrenHits,
      fatalErrors: data.fatalErrors,
      warnings: data.warnings,
      sampleSignatures: [...data.sigs],
    }));

  const byDomain: DomainPhpDigestEntry[] = [...domainMap.entries()]
    .map(([domain, data]) => ({
      domain,
      fatalErrors: data.fatalErrors,
      parseErrors: data.parseErrors,
      memoryExhausted: data.memoryExhausted,
      maxExecutionTime: data.maxExecutionTime,
      upstreamTimeouts: data.upstreamTimeouts,
      phpWarnings: data.phpWarnings,
      sampleSignatures: [...data.sigs],
    }))
    .sort(
      (a, b) =>
        b.fatalErrors +
        b.parseErrors +
        b.memoryExhausted +
        b.upstreamTimeouts -
        (a.fatalErrors + a.parseErrors + a.memoryExhausted + a.upstreamTimeouts) ||
        a.domain.localeCompare(b.domain),
    )
    .slice(0, MAX_DOMAINS_SUMMARY);

  const warnings: string[] = [];
  const recommendations: string[] = [];

  if (maxChildrenHitsCount > 0) {
    warnings.push(`PHP-FPM reached pm.max_children ${maxChildrenHitsCount} time(s).`);
    recommendations.push(
      'Run hestia_host_tuning_advisor to calculate safe pm.max_children headroom based on measured worker RSS.',
    );
  }
  if (memoryExhaustedCount > 0) {
    warnings.push(`Detected ${memoryExhaustedCount} PHP memory_limit exhaustion error(s).`);
    recommendations.push('Inspect affected domain PHP-FPM pool/INI memory_limit and plugin/theme memory usage.');
  }
  if (fatalErrorsCount > 0 || parseErrorsCount > 0) {
    warnings.push(
      `Detected ${fatalErrorsCount} PHP fatal error(s) and ${parseErrorsCount} parse error(s).`,
    );
  }
  if (upstreamTimeoutsCount > 0 || maxExecutionTimeCount > 0) {
    warnings.push(
      `Detected ${upstreamTimeoutsCount} upstream/FastCGI timeout(s) and ${maxExecutionTimeCount} max_execution_time hit(s).`,
    );
  }
  if (unreadableDomainLogsCount > 0) {
    warnings.push(
      `${unreadableDomainLogsCount} domain error log file(s) were unreadable under current SSH user permissions.`,
    );
  }

  return {
    fatalErrorsCount,
    parseErrorsCount,
    memoryExhaustedCount,
    maxExecutionTimeCount,
    maxChildrenHitsCount,
    upstreamTimeoutsCount,
    phpWarningsCount,
    byPhpVersion,
    byDomain,
    unreadableDomainLogsCount,
    warnings,
    recommendations,
  };
}

/**
 * Convenience wrapper accepting `(rawStdout, markerNonce?, secrets?)` for direct parser tests.
 */
export function parsePhpErrorDigestOutput(
  rawStdout: string,
  markerNonce?: string,
  secrets: readonly string[] = [],
): ParsedPhpErrorDigest {
  return parsePhpErrorDigest(rawStdout, secrets, markerNonce);
}

/**
 * Registers the read-only `hestia_php_error_digest` forensics tool.
 */
export function registerPhpErrorDigestTool(
  server: McpServer,
  executor: HestiaExecutor,
): void {
  server.registerTool(
    'hestia_php_error_digest',
    {
      title: 'PHP-FPM & Domain Error Digest',
      description:
        'Aggregate PHP-FPM pm.max_children saturation hits, PHP fatal/parse errors, memory exhaustion, and FastCGI/execution timeouts across PHP-FPM and recent domain error logs over SSH.',
      inputSchema: z.object({
        phpVersion: z
          .string()
          .max(16)
          .optional()
          .describe('Optional PHP-FPM version filter (7.4 or 8.0-8.6).'),
        domain: z
          .string()
          .max(255)
          .optional()
          .describe('Optional specific web domain to inspect.'),
        lines: z
          .number()
          .int()
          .min(1)
          .max(500)
          .optional()
          .describe('Trailing lines per log to scan (1-500, default 200; bucketed to 50/100/200/500).'),
        targetId: targetIdField,
      }),
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_php_error_digest,
      annotations: PHP_DIGEST_ANNOTATIONS,
    },
    async ({ phpVersion, domain, lines, targetId }) => {
      if (phpVersion !== undefined && !PHP_VERSION_REGEX.test(phpVersion)) {
        return invalidArgsResult('Invalid phpVersion: expected 7.4 or 8.0-8.6.');
      }

      let validatedDomain: string | undefined;
      if (domain !== undefined) {
        const domCheck = validateArgValue('domain', domain);
        if (!domCheck.ok || domCheck.value.startsWith('*.')) {
          return invalidArgsResult(
            domCheck.ok
              ? 'Wildcard domains are not allowed for PHP error digest.'
              : `Invalid domain: ${domCheck.error}`,
          );
        }
        validatedDomain = domCheck.value;
      }

      const linesBucket = roundToLineBucket(lines ?? 200);

      const resolved = await executor.resolveTargetTransport(targetId, 'hestia_php_error_digest');
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.executeRegisteredProbe) {
        return sshRequiredResult(
          target.id,
          'PHP error digest requires an SSH target transport.',
        );
      }

      try {
        const nonce = randomBytes(6).toString('hex');
        const probeRes = await transport.executeRegisteredProbe({
          targetId: target.id,
          probeId: EXT_PROBE_IDS.phpErrorDigest,
          params: {
            ...(phpVersion ? { phpVersion } : {}),
            ...(validatedDomain ? { domain: validatedDomain } : {}),
            lines: linesBucket,
            nonce,
          },
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: 131_072,
        });

        const parsed = parsePhpErrorDigest(probeRes.stdout, secrets, nonce);
        const redactedStdout = redactText(probeRes.stdout, secrets).trim();
        const outLines: string[] = [];
        if (versionDriftWarning) {
          outLines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        outLines.push(
          `PHP Error Digest (${target.id}, linesBucket=${linesBucket}): fatals=${parsed.fatalErrorsCount}, parse=${parsed.parseErrorsCount}, memoryExhausted=${parsed.memoryExhaustedCount}, maxExecTime=${parsed.maxExecutionTimeCount}, maxChildren=${parsed.maxChildrenHitsCount}, upstreamTimeouts=${parsed.upstreamTimeoutsCount}, phpWarnings=${parsed.phpWarningsCount}.`,
        );
        if (parsed.warnings.length > 0) {
          outLines.push(`Warnings: ${parsed.warnings.join('; ')}`);
        }
        if (redactedStdout.length > 0) {
          outLines.push(wrapUntrustedOutput('php_error_digest', redactedStdout));
        }

        return {
          content: [{ type: 'text', text: outLines.join('\n\n') }],
          structuredContent: {
            ok: probeRes.ok,
            targetId: target.id,
            transport: 'ssh',
            linesBucket,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
            ...parsed,
          },
          ...(probeRes.ok ? {} : { isError: true }),
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );
}
