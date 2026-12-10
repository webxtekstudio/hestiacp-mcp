import dns from 'node:dns/promises';
import { isIPv6 } from 'node:net';
import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { TOOL_OUTPUT_SCHEMAS } from '../../protocol/output-schemas.js';
import { redactError, redactText } from '../../security/redact.js';
import { isValidCanonicalIpv4, validateArgValue } from '../../security/validators.js';
import type { HestiaExecutor } from '../executor.js';
import { reportToolProgress } from '../mcp-context.js';
import {
  executeCatalogRead,
  extractParsedRecord,
  FORBIDDEN_JSON_KEYS,
  invalidArgsResult,
  runWithConcurrency,
  targetIdField,
} from '../shared.js';

export const DNS_ALIGNMENT_AUDIT_TOOL_COUNT = 1;

const USER_ENUMERATION_CONCURRENCY = 4;
const DNS_LOOKUP_CONCURRENCY = 4;
const DNS_QUERY_TIMEOUT_MS = 4_000;
const MAX_CAA_PARENT_HOPS = 6;
const MAX_MX_HOSTS_TO_RESOLVE = 10;

const DNS_AUDIT_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: true,
};

/**
 * Published Cloudflare IPv4 edge CIDR blocks (`https://www.cloudflare.com/ips-v4`).
 */
const CLOUDFLARE_IPV4_CIDRS = [
  '173.245.48.0/20',
  '103.21.244.0/22',
  '103.22.200.0/22',
  '103.31.4.0/22',
  '141.101.64.0/18',
  '108.162.192.0/18',
  '190.93.240.0/20',
  '188.114.96.0/20',
  '197.234.240.0/22',
  '198.41.128.0/17',
  '162.158.0.0/15',
  '104.16.0.0/13',
  '104.24.0.0/14',
  '172.64.0.0/13',
  '131.0.72.0/22',
] as const;

/**
 * Published Cloudflare IPv6 edge CIDR blocks (`https://www.cloudflare.com/ips-v6`).
 */
const CLOUDFLARE_IPV6_CIDRS = [
  '2400:cb00::/32',
  '2606:4700::/32',
  '2803:f800::/32',
  '2405:b500::/32',
  '2405:8100::/32',
  '2a06:98c0::/29',
  '2c0f:f248::/32',
] as const;

const HEX_HEXTET_REGEX = /^[0-9a-fA-F]{1,4}$/;
const FULL_IPV6_MASK = (1n << 128n) - 1n;

function ipv4ToUint32(ip: string): number | null {
  if (!isValidCanonicalIpv4(ip)) return null;
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length !== 4) return null;
  return (((parts[0]! << 24) >>> 0) + (parts[1]! << 16) + (parts[2]! << 8) + parts[3]!) >>> 0;
}

function parseIpv6Hextets(rawIp: string): number[] | null {
  const ip = rawIp.trim();
  if (ip.length === 0 || ip.includes('%') || !isIPv6(ip)) {
    return null;
  }
  const doubleColonParts = ip.split('::');
  if (doubleColonParts.length > 2) {
    return null;
  }

  const parseSegment = (segment: string, allowEmbeddedIpv4: boolean): number[] | null => {
    if (segment.length === 0) return [];
    const parts = segment.split(':');
    const out: number[] = [];
    for (let i = 0; i < parts.length; i += 1) {
      const part = parts[i]!;
      if (allowEmbeddedIpv4 && i === parts.length - 1 && part.includes('.')) {
        const v4 = ipv4ToUint32(part);
        if (v4 === null) return null;
        out.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      } else {
        if (!HEX_HEXTET_REGEX.test(part)) return null;
        out.push(Number.parseInt(part, 16));
      }
    }
    return out;
  };

  if (doubleColonParts.length === 1) {
    const hextets = parseSegment(doubleColonParts[0]!, true);
    return hextets && hextets.length === 8 ? hextets : null;
  }

  const left = parseSegment(doubleColonParts[0]!, false);
  const right = parseSegment(doubleColonParts[1]!, true);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...Array<number>(missing).fill(0), ...right];
}

function ipv6ToBigInt(rawIp: string): bigint | null {
  const hextets = parseIpv6Hextets(rawIp);
  if (!hextets) return null;
  let value = 0n;
  for (const h of hextets) {
    value = (value << 16n) | BigInt(h);
  }
  return value;
}

function formatCanonicalIpv6(hextets: readonly number[]): string {
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;

  for (let i = 0; i < hextets.length; i += 1) {
    if (hextets[i] === 0) {
      if (curStart === -1) {
        curStart = i;
        curLen = 1;
      } else {
        curLen += 1;
      }
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }

  if (bestLen < 2) {
    return hextets.map((h) => h.toString(16)).join(':');
  }

  const left = hextets
    .slice(0, bestStart)
    .map((h) => h.toString(16))
    .join(':');
  const right = hextets
    .slice(bestStart + bestLen)
    .map((h) => h.toString(16))
    .join(':');
  return `${left}::${right}`;
}

/**
 * Canonicalizes an IPv4 or IPv6 address (RFC 5952 lowercase compressed for IPv6).
 * Returns null if the input is not a valid canonical IPv4 or un-zoned IPv6 address.
 */
export function canonicalizeIp(rawIp: string): string | null {
  const trimmed = rawIp.trim();
  if (isValidCanonicalIpv4(trimmed)) {
    return trimmed;
  }
  const hextets = parseIpv6Hextets(trimmed);
  if (hextets) {
    return formatCanonicalIpv6(hextets);
  }
  return null;
}

const PARSED_CF_V4_RANGES = CLOUDFLARE_IPV4_CIDRS.map((cidr) => {
  const [netIp, prefixStr] = cidr.split('/');
  const netInt = ipv4ToUint32(netIp!) ?? 0;
  const prefix = Number.parseInt(prefixStr!, 10);
  const mask = prefix === 0 ? 0 : (~((1 << (32 - prefix)) - 1)) >>> 0;
  return { net: (netInt & mask) >>> 0, mask };
});

const PARSED_CF_V6_RANGES = CLOUDFLARE_IPV6_CIDRS.map((cidr) => {
  const [netIp, prefixStr] = cidr.split('/');
  const netInt = ipv6ToBigInt(netIp!) ?? 0n;
  const prefix = Number.parseInt(prefixStr!, 10);
  const mask =
    prefix === 0 ? 0n : FULL_IPV6_MASK ^ ((1n << BigInt(128 - prefix)) - 1n);
  return { net: netInt & mask, mask };
});

/**
 * Checks whether a canonical IPv4 address falls inside Cloudflare's published edge ranges.
 */
export function isCloudflareIpv4(ip: string): boolean {
  const addr = ipv4ToUint32(ip.trim());
  if (addr === null) return false;
  return PARSED_CF_V4_RANGES.some((range) => ((addr & range.mask) >>> 0) === range.net);
}

/**
 * Checks whether an IPv6 address falls inside Cloudflare's published edge ranges.
 */
export function isCloudflareIpv6(ip: string): boolean {
  const addr = ipv6ToBigInt(ip);
  if (addr === null) return false;
  return PARSED_CF_V6_RANGES.some((range) => (addr & range.mask) === range.net);
}

/**
 * Checks whether an IPv4 or IPv6 address falls inside Cloudflare's published edge ranges.
 */
export function isCloudflareIp(ip: string): boolean {
  return isCloudflareIpv4(ip) || isCloudflareIpv6(ip);
}

export interface DnsCaaRecord {
  readonly issue?: string;
  readonly issuewild?: string;
  readonly critical?: number;
}

export interface DnsMxRecord {
  readonly exchange: string;
  readonly priority: number;
}

export interface MxTargetResolution {
  readonly host: string;
  readonly ipv4: readonly string[];
  readonly ipv6: readonly string[];
}

export interface DnsLookupProvider {
  readonly resolve4: (hostname: string) => Promise<readonly string[]>;
  readonly resolve6: (hostname: string) => Promise<readonly string[]>;
  readonly resolveMx: (hostname: string) => Promise<readonly DnsMxRecord[]>;
  readonly resolveCaa: (hostname: string) => Promise<readonly DnsCaaRecord[]>;
  readonly cancel?: () => void;
}

function makeCodedError(message: string, code: string): Error & { code: string } {
  return Object.assign(new Error(message), { code });
}

function isDnsNoRecordError(error: unknown): boolean {
  if (error === null || typeof error !== 'object') return false;
  const code = (error as { code?: unknown }).code;
  return code === 'ENOTFOUND' || code === 'ENODATA';
}

function formatDnsLookupError(error: unknown, secrets: readonly string[] = []): string {
  if (error !== null && typeof error === 'object') {
    const code = (error as { code?: unknown }).code;
    const message = error instanceof Error ? error.message : String(error);
    const safeMsg = redactText(message, secrets);
    if (typeof code === 'string' && code.length > 0 && !safeMsg.includes(code)) {
      return `${code}: ${safeMsg}`;
    }
    return safeMsg;
  }
  return redactError(error, secrets);
}

async function withCancellableTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<T> {
  // Suppress unhandled rejection if the timeout/abort branch wins the race and
  // the underlying c-ares query later rejects with ECANCELLED or ETIMEOUT.
  promise.catch(() => {});

  if (signal?.aborted) {
    throw makeCodedError('DNS lookup aborted.', 'ECANCELLED');
  }
  let timer: ReturnType<typeof setTimeout> | undefined;
  let onAbort: (() => void) | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          reject(makeCodedError('DNS lookup timed out.', 'ETIMEOUT'));
        }, timeoutMs);
        timer.unref?.();
        if (signal) {
          onAbort = () => {
            reject(makeCodedError('DNS lookup aborted.', 'ECANCELLED'));
          };
          signal.addEventListener('abort', onAbort, { once: true });
        }
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
    if (signal && onAbort) {
      signal.removeEventListener('abort', onAbort);
    }
  }
}

export interface DefaultDnsLookupProviderOptions {
  readonly timeoutMs?: number;
  readonly signal?: AbortSignal;
}

/**
 * Creates a per-audit DNS lookup provider backed by its own `dns.Resolver` instance.
 * Distinguishes ENOTFOUND/ENODATA (empty RRsets) from resolver errors (ETIMEOUT, ESERVFAIL, etc.)
 * and cancels in-flight c-ares lookups when aborted.
 */
export function createDefaultDnsLookupProvider(
  timeoutOrOptions: number | DefaultDnsLookupProviderOptions = DNS_QUERY_TIMEOUT_MS,
): DnsLookupProvider {
  const timeoutMs =
    typeof timeoutOrOptions === 'number'
      ? timeoutOrOptions
      : (timeoutOrOptions.timeoutMs ?? DNS_QUERY_TIMEOUT_MS);
  const signal = typeof timeoutOrOptions === 'number' ? undefined : timeoutOrOptions.signal;
  const effectiveTimeoutMs = Math.max(1, timeoutMs);

  const resolver = new dns.Resolver({
    timeout: effectiveTimeoutMs,
    tries: 1,
  });

  const cancel = (): void => {
    try {
      resolver.cancel();
    } catch {
      // Ignore already-settled resolver cancellation errors.
    }
  };

  let abortListener: (() => void) | undefined;
  if (signal) {
    if (signal.aborted) {
      cancel();
    } else {
      abortListener = () => cancel();
      signal.addEventListener('abort', abortListener, { once: true });
    }
  }

  const runQuery = async <T>(fn: () => Promise<T>): Promise<T> => {
    if (signal?.aborted) {
      throw makeCodedError('DNS lookup aborted.', 'ECANCELLED');
    }
    try {
      return await withCancellableTimeout(fn(), effectiveTimeoutMs, signal);
    } catch (error) {
      if (isDnsNoRecordError(error)) {
        return [] as unknown as T;
      }
      throw error;
    }
  };

  return {
    resolve4: (hostname) => runQuery(() => resolver.resolve4(hostname)),
    resolve6: (hostname) => runQuery(() => resolver.resolve6(hostname)),
    resolveMx: (hostname) => runQuery(() => resolver.resolveMx(hostname)),
    resolveCaa: (hostname) => runQuery(() => resolver.resolveCaa(hostname)),
    cancel: () => {
      if (signal && abortListener) {
        signal.removeEventListener('abort', abortListener);
        abortListener = undefined;
      }
      cancel();
    },
  };
}

/**
 * Normalizes an RFC 8659 CAA `issue` or `issuewild` tag value:
 * strips optional surrounding quotes, parameters after `;`, trailing dots, and lowercases.
 * Preserves `';'` for explicit disallow entries.
 */
export function normalizeCaaIssuerValue(raw: string | undefined): string | null {
  if (typeof raw !== 'string') return null;
  let val = raw.trim();
  if (val.length === 0) return null;

  if (
    (val.startsWith('"') && val.endsWith('"') && val.length >= 2) ||
    (val.startsWith("'") && val.endsWith("'") && val.length >= 2)
  ) {
    val = val.slice(1, -1).trim();
  }

  if (val.length === 0) {
    return ';';
  }

  const semiIdx = val.indexOf(';');
  const beforeSemi = (semiIdx === -1 ? val : val.slice(0, semiIdx)).trim();
  if (beforeSemi.length === 0) {
    return ';';
  }

  const withoutDot = beforeSemi.replace(/\.+$/, '');
  if (withoutDot.length === 0) {
    return ';';
  }
  return withoutDot.toLowerCase();
}

export type DnsAlignmentStatus =
  | 'direct_match'
  | 'cloudflare_proxied'
  | 'external_or_orphan'
  | 'nxdomain_or_unresolvable'
  | 'lookup_error';

export interface DomainAlignmentResult {
  readonly user: string;
  readonly domain: string;
  readonly alignment: DnsAlignmentStatus;
  readonly resolvedIpv4: readonly string[];
  readonly resolvedIpv6: readonly string[];
  readonly hasMailDomain: boolean;
  readonly mxHosts: readonly string[];
  readonly mailSubdomainIpv4: readonly string[];
  readonly mailSubdomainIpv6: readonly string[];
  readonly mxCloudflareHosts: readonly string[];
  readonly letsEncryptEnabled: boolean;
  readonly hasWildcardAlias: boolean;
  readonly caaIssuers: readonly string[];
  readonly caaIssueWildIssuers: readonly string[];
  readonly dnsLookupErrors: readonly string[];
  readonly issues: readonly string[];
}

function normalizeHostName(raw: string): string {
  return raw.trim().replace(/\.+$/, '').toLowerCase();
}

export function classifyDomainAlignment(options: {
  readonly user: string;
  readonly domain: string;
  readonly hostIps: ReadonlySet<string>;
  readonly resolvedIpv4: readonly string[];
  readonly resolvedIpv6: readonly string[];
  readonly hasMailDomain: boolean;
  readonly mxRecords: readonly DnsMxRecord[];
  readonly mailSubdomainIpv4: readonly string[];
  readonly mailSubdomainIpv6?: readonly string[];
  readonly mxTargets?: readonly MxTargetResolution[];
  readonly letsEncryptEnabled: boolean;
  readonly hasWildcardAlias?: boolean;
  readonly caaRecords: readonly DnsCaaRecord[];
  readonly dnsLookupErrors?: readonly string[];
  readonly addressLookupFailed?: boolean;
}): DomainAlignmentResult {
  const {
    user,
    domain,
    hostIps,
    resolvedIpv4,
    resolvedIpv6,
    hasMailDomain,
    mxRecords,
    mailSubdomainIpv4,
    mailSubdomainIpv6 = [],
    mxTargets = [],
    letsEncryptEnabled,
    hasWildcardAlias = false,
    caaRecords,
    dnsLookupErrors = [],
    addressLookupFailed,
  } = options;

  const canonicalHostIps = new Set<string>();
  for (const rawIp of hostIps) {
    const canon = canonicalizeIp(rawIp);
    if (canon) {
      canonicalHostIps.add(canon);
    } else if (rawIp.trim().length > 0) {
      canonicalHostIps.add(rawIp.trim().toLowerCase());
    }
  }

  const normIpv4 = resolvedIpv4.map((ip) => canonicalizeIp(ip) ?? ip.trim());
  const normIpv6 = resolvedIpv6.map((ip) => canonicalizeIp(ip) ?? ip.trim().toLowerCase());
  const allResolved = [...normIpv4, ...normIpv6];

  const hostMatchedIps: string[] = [];
  const cloudflareIps: string[] = [];
  const externalIps: string[] = [];
  for (const ip of allResolved) {
    if (canonicalHostIps.has(ip)) {
      hostMatchedIps.push(ip);
    } else if (isCloudflareIp(ip)) {
      cloudflareIps.push(ip);
    } else {
      externalIps.push(ip);
    }
  }

  const addrErrorFlag =
    addressLookupFailed ??
    (allResolved.length === 0 &&
      dnsLookupErrors.some((e) => e.startsWith('A:') || e.startsWith('AAAA:')));

  const issues: string[] = [];
  let alignment: DnsAlignmentStatus;

  if (allResolved.length === 0) {
    if (addrErrorFlag) {
      alignment = 'lookup_error';
      issues.push(
        `DNS lookup failed (${dnsLookupErrors.join('; ')}); alignment could not be verified.`,
      );
    } else {
      alignment = 'nxdomain_or_unresolvable';
      issues.push('No public A or AAAA records resolved for this hosted domain.');
    }
  } else if (hostMatchedIps.length > 0) {
    alignment = 'direct_match';
    if (externalIps.length > 0) {
      issues.push(
        `Partial dual-stack/multi-record mismatch: resolved IP(s) (${externalIps.join(', ')}) do not match this HestiaCP server or Cloudflare edge ranges.`,
      );
    }
    if (cloudflareIps.length > 0) {
      issues.push(
        `Mixed direct server IP(s) and Cloudflare proxy IP(s) (${cloudflareIps.join(', ')}) resolved for this domain.`,
      );
    }
  } else if (cloudflareIps.length > 0) {
    alignment = 'cloudflare_proxied';
    if (externalIps.length > 0) {
      issues.push(
        `Partial Cloudflare proxy mismatch: resolved IP(s) (${externalIps.join(', ')}) fall outside Cloudflare edge ranges and this HestiaCP server.`,
      );
    }
  } else {
    alignment = 'external_or_orphan';
    issues.push(
      'Public A/AAAA records point away from this HestiaCP server and outside Cloudflare edge ranges.',
    );
  }

  if (allResolved.length > 0 && dnsLookupErrors.length > 0) {
    issues.push(`Partial DNS lookup error(s): ${dnsLookupErrors.join('; ')}.`);
  }

  const normMailSubIpv4 = mailSubdomainIpv4.map((ip) => canonicalizeIp(ip) ?? ip.trim());
  const normMailSubIpv6 = mailSubdomainIpv6.map(
    (ip) => canonicalizeIp(ip) ?? ip.trim().toLowerCase(),
  );

  const mxHosts = mxRecords
    .map((m) => normalizeHostName(m.exchange))
    .filter((host) => host.length > 0);
  const mxCloudflareHosts: string[] = [];

  if (hasMailDomain) {
    const mxErrored = dnsLookupErrors.some((e) => e.startsWith('MX:'));
    if (mxHosts.length === 0 && !mxErrored) {
      issues.push('Mail domain is active in HestiaCP, but no public MX record resolved.');
    }

    const mailSubHost = `mail.${normalizeHostName(domain)}`;
    const mailSubHasCf =
      normMailSubIpv4.some((ip) => isCloudflareIpv4(ip)) ||
      normMailSubIpv6.some((ip) => isCloudflareIpv6(ip));
    if (mailSubHasCf) {
      issues.push(
        `mail.${domain} resolves to a Cloudflare proxy IP, which breaks SMTP/IMAP connectivity and mail Let's Encrypt validation.`,
      );
    }

    const mxIpIndex = new Map<string, readonly string[]>();
    mxIpIndex.set(normalizeHostName(domain), allResolved);
    mxIpIndex.set(mailSubHost, [...normMailSubIpv4, ...normMailSubIpv6]);
    for (const target of mxTargets) {
      const targetHost = normalizeHostName(target.host);
      const ips = [
        ...target.ipv4.map((ip) => canonicalizeIp(ip) ?? ip.trim()),
        ...target.ipv6.map((ip) => canonicalizeIp(ip) ?? ip.trim().toLowerCase()),
      ];
      mxIpIndex.set(targetHost, ips);
    }

    const seenMxHosts = new Set<string>();
    for (const mxHost of mxHosts) {
      if (seenMxHosts.has(mxHost)) continue;
      seenMxHosts.add(mxHost);
      const resolvedMxIps = mxIpIndex.get(mxHost) ?? [];
      if (resolvedMxIps.some((ip) => isCloudflareIp(ip))) {
        mxCloudflareHosts.push(mxHost);
        if (mxHost !== mailSubHost || !mailSubHasCf) {
          issues.push(
            `MX target ${mxHost} resolves to a Cloudflare proxy IP, which breaks inbound SMTP delivery.`,
          );
        }
      }
    }
  }

  const caaIssuers: string[] = [];
  const caaIssueWildIssuers: string[] = [];
  for (const record of caaRecords) {
    const issueVal = normalizeCaaIssuerValue(record.issue);
    if (issueVal !== null && !caaIssuers.includes(issueVal)) {
      caaIssuers.push(issueVal);
    }
    const wildVal = normalizeCaaIssuerValue(record.issuewild);
    if (wildVal !== null && !caaIssueWildIssuers.includes(wildVal)) {
      caaIssueWildIssuers.push(wildVal);
    }
  }

  if (letsEncryptEnabled) {
    if (caaIssuers.length > 0 && !caaIssuers.some((issuer) => issuer === 'letsencrypt.org')) {
      issues.push(
        `Restrictive CAA issue records (${caaIssuers.join(', ')}) omit letsencrypt.org while Let's Encrypt is enabled.`,
      );
    }
    if (
      hasWildcardAlias &&
      caaIssueWildIssuers.length > 0 &&
      !caaIssueWildIssuers.some((issuer) => issuer === 'letsencrypt.org')
    ) {
      issues.push(
        `Restrictive CAA issuewild records (${caaIssueWildIssuers.join(', ')}) omit letsencrypt.org for wildcard alias(es) while Let's Encrypt is enabled.`,
      );
    }
  }

  return {
    user,
    domain,
    alignment,
    resolvedIpv4: normIpv4,
    resolvedIpv6: normIpv6,
    hasMailDomain,
    mxHosts,
    mailSubdomainIpv4: normMailSubIpv4,
    mailSubdomainIpv6: normMailSubIpv6,
    mxCloudflareHosts,
    letsEncryptEnabled,
    hasWildcardAlias,
    caaIssuers,
    caaIssueWildIssuers,
    dnsLookupErrors,
    issues,
  };
}

interface SafeLookupResult<T> {
  readonly ok: boolean;
  readonly value: T;
}

async function safeDnsQuery<T>(
  queryFn: () => Promise<T>,
  fallback: T,
  label: string,
  errorsOut: string[],
  secrets: readonly string[],
): Promise<SafeLookupResult<T>> {
  try {
    const value = await queryFn();
    return { ok: true, value };
  } catch (error) {
    if (isDnsNoRecordError(error)) {
      return { ok: true, value: fallback };
    }
    errorsOut.push(`${label}: ${formatDnsLookupError(error, secrets)}`);
    return { ok: false, value: fallback };
  }
}

async function resolveCaaWithParentFallback(
  domain: string,
  dnsProvider: DnsLookupProvider,
  errorsOut: string[],
  secrets: readonly string[],
  signal?: AbortSignal,
): Promise<readonly DnsCaaRecord[]> {
  const labels = normalizeHostName(domain).split('.').filter(Boolean);
  const maxSteps = Math.min(MAX_CAA_PARENT_HOPS, Math.max(1, labels.length - 1));

  for (let offset = 0; offset < maxSteps; offset += 1) {
    if (signal?.aborted) break;
    const slice = labels.slice(offset);
    if (slice.length < 2 && offset > 0) break;
    const candidate = slice.join('.');
    const label = offset === 0 ? 'CAA' : `CAA(${candidate})`;
    const res = await safeDnsQuery(
      () => dnsProvider.resolveCaa(candidate),
      [] as readonly DnsCaaRecord[],
      label,
      errorsOut,
      secrets,
    );
    if (!res.ok) {
      return [];
    }
    if (res.value.length > 0) {
      return res.value;
    }
  }

  return [];
}

async function raceWithAbortSignal<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) {
    promise.catch(() => {});
    throw makeCodedError('DNS alignment audit aborted.', 'ECANCELLED');
  }
  return await new Promise<T>((resolve, reject) => {
    const onAbort = (): void => {
      promise.catch(() => {});
      reject(makeCodedError('DNS alignment audit aborted.', 'ECANCELLED'));
    };
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      (val) => {
        signal.removeEventListener('abort', onAbort);
        resolve(val);
      },
      (err: unknown) => {
        signal.removeEventListener('abort', onAbort);
        reject(err);
      },
    );
  });
}

/**
 * Registers the read-only `hestia_dns_alignment_audit` ServerOps tool.
 */
export function registerDnsAlignmentAuditTool(
  server: McpServer,
  executor: HestiaExecutor,
  options: { readonly dnsProvider?: DnsLookupProvider } = {},
): void {
  server.registerTool(
    'hestia_dns_alignment_audit',
    {
      title: 'DNS & Edge Alignment Audit',
      description:
        'Cross-check hosted HestiaCP web/mail domains against public DNS records (A, AAAA, MX, mail subdomain, and CAA) and server IPs to flag orphan/external domains, Cloudflare-proxied mail records, and Let\'s Encrypt CAA blockers.',
      inputSchema: z.object({
        user: z
          .string()
          .max(64)
          .optional()
          .describe('Optional HestiaCP username to scope domain enumeration.'),
        domain: z
          .string()
          .max(255)
          .optional()
          .describe('Optional specific hosted domain to audit.'),
        maxDomains: z
          .number()
          .int()
          .min(1)
          .max(50)
          .optional()
          .describe('Maximum number of domains to audit (1-50, default 25).'),
        checkMail: z
          .boolean()
          .optional()
          .describe(
            'Also check MX and mail.<domain> records for mail-enabled domains (default true).',
          ),
        targetId: targetIdField,
      }),
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_dns_alignment_audit,
      annotations: DNS_AUDIT_ANNOTATIONS,
    },
    async ({ user, domain, maxDomains, checkMail, targetId }, ctx) => {
      let scopedUser: string | undefined;
      if (user !== undefined) {
        const userCheck = validateArgValue('user', user);
        if (!userCheck.ok) {
          return invalidArgsResult(`Invalid user: ${userCheck.error}`);
        }
        scopedUser = userCheck.value;
      }

      let scopedDomain: string | undefined;
      if (domain !== undefined) {
        const domainCheck = validateArgValue('domain', domain);
        if (!domainCheck.ok || domainCheck.value.startsWith('*.')) {
          return invalidArgsResult(
            domainCheck.ok
              ? 'Wildcard domains are not allowed for DNS alignment audit.'
              : `Invalid domain: ${domainCheck.error}`,
          );
        }
        scopedDomain = domainCheck.value;
      }

      const effectiveMaxDomains = maxDomains ?? 25;
      const effectiveCheckMail = checkMail ?? true;

      const callerSignal: AbortSignal | undefined =
        ctx?.mcpReq?.signal ?? (ctx as { signal?: AbortSignal } | undefined)?.signal;
      if (callerSignal?.aborted) {
        return {
          content: [{ type: 'text', text: 'DNS alignment audit aborted by caller.' }],
          structuredContent: {
            ok: false,
            reasonCode: 'AUDIT_ABORTED',
            reason: 'DNS alignment audit aborted by caller.',
          },
          isError: true,
        };
      }

      const resolved = await executor.resolveTargetTransport(
        targetId,
        'hestia_dns_alignment_audit',
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      const enumerationErrors: string[] = [];

      const auditTimeoutMs = Math.max(1, target.policy.longRunningTimeoutMs);
      const auditController = new AbortController();
      let timedOut = false;
      const auditDeadlineMs = Date.now() + auditTimeoutMs;
      const auditTimer = setTimeout(() => {
        timedOut = true;
        auditController.abort(new Error('DNS alignment audit exceeded longRunningTimeoutMs.'));
      }, auditTimeoutMs);
      auditTimer.unref?.();

      const onCallerAbort = (): void => {
        auditController.abort(callerSignal?.reason ?? new Error('DNS alignment audit aborted.'));
      };
      if (callerSignal) {
        if (callerSignal.aborted) {
          onCallerAbort();
        } else {
          callerSignal.addEventListener('abort', onCallerAbort, { once: true });
        }
      }

      const perQueryTimeoutMs = Math.min(DNS_QUERY_TIMEOUT_MS, auditTimeoutMs);
      const ownsDnsProvider = options.dnsProvider === undefined;
      const dnsProvider =
        options.dnsProvider ??
        createDefaultDnsLookupProvider({
          timeoutMs: perQueryTimeoutMs,
          signal: auditController.signal,
        });

      const abortedErrorResult = () => {
        const reason = timedOut
          ? `DNS alignment audit timed out after ${auditTimeoutMs} ms.`
          : 'DNS alignment audit aborted by caller.';
        return {
          content: [{ type: 'text' as const, text: reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            reasonCode: timedOut ? 'TIMEOUT' : 'AUDIT_ABORTED',
            reason,
          },
          isError: true,
        };
      };

      try {
        if (auditController.signal.aborted) {
          return abortedErrorResult();
        }

        const hostIps = new Set<string>();
        try {
          const ipsRes = await executeCatalogRead({
            transport,
            target,
            commandName: 'v-list-sys-ips',
            args: ['json'],
          });
          const ipsMap = ipsRes.ok ? extractParsedRecord(ipsRes, secrets) : undefined;
          if (ipsMap) {
            for (const [rawIp, rawMeta] of Object.entries(ipsMap)) {
              if (FORBIDDEN_JSON_KEYS.has(rawIp)) continue;
              const canonIp = canonicalizeIp(rawIp);
              if (canonIp) hostIps.add(canonIp);
              else if (rawIp.trim().length > 0) hostIps.add(rawIp.trim());
              if (rawMeta !== null && typeof rawMeta === 'object' && !Array.isArray(rawMeta)) {
                const nat = (rawMeta as Record<string, unknown>)['NAT'];
                if (typeof nat === 'string' && nat.trim().length > 0) {
                  const canonNat = canonicalizeIp(nat);
                  if (canonNat) hostIps.add(canonNat);
                  else hostIps.add(nat.trim());
                }
              }
            }
          }
        } catch (error) {
          enumerationErrors.push(`sys-ips: ${redactError(error, secrets)}`);
        }

        if (auditController.signal.aborted) {
          return abortedErrorResult();
        }

        let targetUsers: string[];
        if (scopedUser) {
          targetUsers = [scopedUser];
        } else {
          try {
            const usersRes = await executeCatalogRead({
              transport,
              target,
              commandName: 'v-list-users',
              args: ['json'],
            });
            const usersMap = usersRes.ok ? extractParsedRecord(usersRes, secrets) : undefined;
            if (!usersRes.ok || !usersMap) {
              const reason = redactText(
                usersRes.stderr.trim() || `v-list-users exited ${usersRes.exitCode}`,
                secrets,
              );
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
            targetUsers = Object.keys(usersMap).filter((u) => validateArgValue('user', u).ok);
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
        }

        if (auditController.signal.aborted) {
          return abortedErrorResult();
        }

        interface HostedDomainCandidate {
          readonly user: string;
          readonly domain: string;
          readonly letsEncryptEnabled: boolean;
          readonly hasWildcardAlias: boolean;
          hasMailDomain: boolean;
        }

        const candidatesMap = new Map<string, HostedDomainCandidate>();
        let foundScopedDomain = false;

        await runWithConcurrency(
          targetUsers,
          USER_ENUMERATION_CONCURRENCY,
          async (account): Promise<void> => {
            if (auditController.signal.aborted) return;
            if (scopedDomain && foundScopedDomain) return;
            if (!scopedDomain && candidatesMap.size > effectiveMaxDomains) return;

            try {
              const webRes = await executeCatalogRead({
                transport,
                target,
                commandName: 'v-list-web-domains',
                args: [account, 'json'],
              });
              const webMap = webRes.ok ? extractParsedRecord(webRes, secrets) : undefined;
              if (webMap) {
                for (const [dom, rawEntry] of Object.entries(webMap)) {
                  if (FORBIDDEN_JSON_KEYS.has(dom) || !validateArgValue('domain', dom).ok) {
                    continue;
                  }
                  if (scopedDomain && dom !== scopedDomain) continue;
                  const entry =
                    rawEntry !== null && typeof rawEntry === 'object' && !Array.isArray(rawEntry)
                      ? (rawEntry as Record<string, unknown>)
                      : {};
                  const le = String(entry['LETSENCRYPT'] ?? '').toLowerCase() === 'yes';
                  const rawAliases = String(entry['ALIAS'] ?? entry['ALIASES'] ?? '');
                  const hasWildcardAlias = rawAliases
                    .split(',')
                    .map((alias) => alias.trim())
                    .some((alias) => alias.startsWith('*.'));
                  candidatesMap.set(dom, {
                    user: account,
                    domain: dom,
                    letsEncryptEnabled: le,
                    hasWildcardAlias,
                    hasMailDomain: false,
                  });
                  if (scopedDomain && dom === scopedDomain) {
                    foundScopedDomain = true;
                  }
                }
              } else if (!webRes.ok) {
                enumerationErrors.push(
                  `web-domains(${account}): ${redactText(webRes.stderr.trim() || `exit ${webRes.exitCode}`, secrets)}`,
                );
              }
            } catch (error) {
              enumerationErrors.push(`web-domains(${account}): ${redactError(error, secrets)}`);
            }
          },
        );

        if (auditController.signal.aborted) {
          return abortedErrorResult();
        }

        const allCandidates = [...candidatesMap.values()].sort((a, b) =>
          a.domain.localeCompare(b.domain),
        );
        const truncatedByLimit = allCandidates.length > effectiveMaxDomains;
        const toInspect = allCandidates.slice(0, effectiveMaxDomains);

        if (effectiveCheckMail && toInspect.length > 0) {
          const mailUsers = [...new Set(toInspect.map((item) => item.user))];
          const mailDomainsByUser = new Map<string, Set<string>>();

          await runWithConcurrency(
            mailUsers,
            USER_ENUMERATION_CONCURRENCY,
            async (account): Promise<void> => {
              if (auditController.signal.aborted) return;
              const mailSet = new Set<string>();
              try {
                const mailRes = await executeCatalogRead({
                  transport,
                  target,
                  commandName: 'v-list-mail-domains',
                  args: [account, 'json'],
                });
                const mailMap = mailRes.ok ? extractParsedRecord(mailRes, secrets) : undefined;
                if (mailMap) {
                  for (const dom of Object.keys(mailMap)) {
                    if (!FORBIDDEN_JSON_KEYS.has(dom) && validateArgValue('domain', dom).ok) {
                      mailSet.add(dom);
                    }
                  }
                } else if (!mailRes.ok) {
                  enumerationErrors.push(
                    `mail-domains(${account}): ${redactText(mailRes.stderr.trim() || `exit ${mailRes.exitCode}`, secrets)}`,
                  );
                }
              } catch (error) {
                enumerationErrors.push(`mail-domains(${account}): ${redactError(error, secrets)}`);
              }
              mailDomainsByUser.set(account, mailSet);
            },
          );

          for (const item of toInspect) {
            item.hasMailDomain = mailDomainsByUser.get(item.user)?.has(item.domain) ?? false;
          }
        }

        if (auditController.signal.aborted) {
          return abortedErrorResult();
        }

        if (toInspect.length > 0) {
          await reportToolProgress(
            ctx,
            0,
            toInspect.length,
            `Resolving public DNS for ${toInspect.length} domain(s)`,
            secrets,
          );
        }

        let done = 0;
        let results: DomainAlignmentResult[];
        try {
          results = await raceWithAbortSignal(
            runWithConcurrency(
              toInspect,
              DNS_LOOKUP_CONCURRENCY,
              async (item): Promise<DomainAlignmentResult> => {
                const domainErrors: string[] = [];
                try {
                  if (auditController.signal.aborted || Date.now() >= auditDeadlineMs) {
                    domainErrors.push('AUDIT_ABORTED: DNS alignment audit aborted or timed out.');
                    return classifyDomainAlignment({
                      user: item.user,
                      domain: item.domain,
                      hostIps,
                      resolvedIpv4: [],
                      resolvedIpv6: [],
                      hasMailDomain: item.hasMailDomain,
                      mxRecords: [],
                      mailSubdomainIpv4: [],
                      mailSubdomainIpv6: [],
                      letsEncryptEnabled: item.letsEncryptEnabled,
                      hasWildcardAlias: item.hasWildcardAlias,
                      caaRecords: [],
                      dnsLookupErrors: domainErrors,
                      addressLookupFailed: true,
                    });
                  }

                  const [aRes, aaaaRes, caaRecords, mxRes, mailSubARes, mailSubAaaaRes] =
                    await Promise.all([
                      safeDnsQuery(
                        () => dnsProvider.resolve4(item.domain),
                        [] as readonly string[],
                        'A',
                        domainErrors,
                        secrets,
                      ),
                      safeDnsQuery(
                        () => dnsProvider.resolve6(item.domain),
                        [] as readonly string[],
                        'AAAA',
                        domainErrors,
                        secrets,
                      ),
                      resolveCaaWithParentFallback(
                        item.domain,
                        dnsProvider,
                        domainErrors,
                        secrets,
                        auditController.signal,
                      ),
                      item.hasMailDomain
                        ? safeDnsQuery(
                            () => dnsProvider.resolveMx(item.domain),
                            [] as readonly DnsMxRecord[],
                            'MX',
                            domainErrors,
                            secrets,
                          )
                        : Promise.resolve({ ok: true, value: [] as readonly DnsMxRecord[] }),
                      item.hasMailDomain
                        ? safeDnsQuery(
                            () => dnsProvider.resolve4(`mail.${item.domain}`),
                            [] as readonly string[],
                            'MAIL_A',
                            domainErrors,
                            secrets,
                          )
                        : Promise.resolve({ ok: true, value: [] as readonly string[] }),
                      item.hasMailDomain
                        ? safeDnsQuery(
                            () => dnsProvider.resolve6(`mail.${item.domain}`),
                            [] as readonly string[],
                            'MAIL_AAAA',
                            domainErrors,
                            secrets,
                          )
                        : Promise.resolve({ ok: true, value: [] as readonly string[] }),
                    ]);

                  const mxTargets: MxTargetResolution[] = [];
                  if (
                    item.hasMailDomain &&
                    mxRes.value.length > 0 &&
                    !auditController.signal.aborted
                  ) {
                    const normDomain = normalizeHostName(item.domain);
                    const mailSubHost = `mail.${normDomain}`;
                    const externalMxHosts = [
                      ...new Set(
                        mxRes.value
                          .map((m) => normalizeHostName(m.exchange))
                          .filter(
                            (host) =>
                              host.length > 0 &&
                              host !== normDomain &&
                              host !== mailSubHost &&
                              validateArgValue('domain', host).ok,
                          ),
                      ),
                    ].slice(0, MAX_MX_HOSTS_TO_RESOLVE);

                    if (externalMxHosts.length > 0) {
                      const resolvedTargets = await Promise.all(
                        externalMxHosts.map(async (mxHost): Promise<MxTargetResolution> => {
                          const [mxV4, mxV6] = await Promise.all([
                            safeDnsQuery(
                              () => dnsProvider.resolve4(mxHost),
                              [] as readonly string[],
                              `MX_A(${mxHost})`,
                              domainErrors,
                              secrets,
                            ),
                            safeDnsQuery(
                              () => dnsProvider.resolve6(mxHost),
                              [] as readonly string[],
                              `MX_AAAA(${mxHost})`,
                              domainErrors,
                              secrets,
                            ),
                          ]);
                          return { host: mxHost, ipv4: mxV4.value, ipv6: mxV6.value };
                        }),
                      );
                      mxTargets.push(...resolvedTargets);
                    }
                  }

                  return classifyDomainAlignment({
                    user: item.user,
                    domain: item.domain,
                    hostIps,
                    resolvedIpv4: aRes.value,
                    resolvedIpv6: aaaaRes.value,
                    hasMailDomain: item.hasMailDomain,
                    mxRecords: mxRes.value,
                    mailSubdomainIpv4: mailSubARes.value,
                    mailSubdomainIpv6: mailSubAaaaRes.value,
                    mxTargets,
                    letsEncryptEnabled: item.letsEncryptEnabled,
                    hasWildcardAlias: item.hasWildcardAlias,
                    caaRecords,
                    dnsLookupErrors: domainErrors,
                    addressLookupFailed:
                      (!aRes.ok && aaaaRes.value.length === 0) ||
                      (!aaaaRes.ok && aRes.value.length === 0),
                  });
                } finally {
                  done += 1;
                  await reportToolProgress(
                    ctx,
                    done,
                    toInspect.length,
                    `Audited DNS alignment for ${done}/${toInspect.length} domain(s)`,
                    secrets,
                  );
                }
              },
            ),
            auditController.signal,
          );
        } catch (error) {
          if (auditController.signal.aborted) {
            return abortedErrorResult();
          }
          throw error;
        }

        if (auditController.signal.aborted) {
          return abortedErrorResult();
        }

        let directMatchCount = 0;
        let cloudflareProxiedCount = 0;
        let externalOrOrphanCount = 0;
        let unresolvableCount = 0;
        let lookupErrorCount = 0;
        let issueCount = 0;
        const warnings: string[] = [];

        for (const r of results) {
          if (r.alignment === 'direct_match') directMatchCount += 1;
          else if (r.alignment === 'cloudflare_proxied') cloudflareProxiedCount += 1;
          else if (r.alignment === 'external_or_orphan') externalOrOrphanCount += 1;
          else if (r.alignment === 'lookup_error') lookupErrorCount += 1;
          else unresolvableCount += 1;
          issueCount += r.issues.length;
          for (const issue of r.issues) {
            warnings.push(`${r.domain}: ${issue}`);
          }
        }

        const lines: string[] = [];
        if (versionDriftWarning) {
          lines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        lines.push(
          `DNS Alignment Audit (${target.id}): audited=${results.length}, direct=${directMatchCount}, cloudflareProxied=${cloudflareProxiedCount}, externalOrOrphan=${externalOrOrphanCount}, unresolvable=${unresolvableCount}, lookupErrors=${lookupErrorCount}, issues=${issueCount}${truncatedByLimit ? ` (truncated at maxDomains=${effectiveMaxDomains})` : ''}.`,
        );
        for (const r of results) {
          const allIps = [...r.resolvedIpv4, ...r.resolvedIpv6].join(',') || 'none';
          lines.push(
            `- ${r.domain} [${r.alignment}] ips=[${allIps}]${r.issues.length > 0 ? ` issues=(${r.issues.join(' | ')})` : ''}`,
          );
        }
        if (enumerationErrors.length > 0) {
          lines.push(`Enumeration notes: ${enumerationErrors.join('; ')}`);
        }

        return {
          content: [{ type: 'text', text: lines.join('\n') }],
          structuredContent: {
            ok: true,
            targetId: target.id,
            transport: transport.kind,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
            hostIps: [...hostIps],
            totalDomains: results.length,
            truncatedByLimit,
            summary: {
              directMatchCount,
              cloudflareProxiedCount,
              externalOrOrphanCount,
              unresolvableCount,
              lookupErrorCount,
              issueCount,
            },
            domains: results,
            warnings,
            ...(enumerationErrors.length > 0 ? { enumerationErrors } : {}),
          },
        };
      } finally {
        clearTimeout(auditTimer);
        if (callerSignal) {
          callerSignal.removeEventListener('abort', onCallerAbort);
        }
        if (ownsDnsProvider) {
          dnsProvider.cancel?.();
        }
      }
    },
  );
}
