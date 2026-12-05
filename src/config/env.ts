import { isIP } from 'node:net';
import { z } from 'zod';
import { VERIFIED_HESTIA_VERSION } from '../catalog/query.js';
import { isSafeAbsoluteBinaryPath } from '../platform/profile.js';
import { validateAuditLogPath } from '../security/audit-log.js';
import { DEFAULT_HESTIA_BIN_DIR } from '../security/posix-quote.js';
import { redactError, redactText } from '../security/redact.js';
import type { TargetPolicy } from '../security/types.js';
import { ARG_VALIDATORS } from '../security/validators.js';
import { validateHestiaApiUrl } from '../transport/api-transport.js';
import { validateSshTargetConfig } from '../transport/ssh/command-builders.js';
import type { TransportKind } from '../transport/types.js';
import {
  deriveAccessModeFromPolicy,
  parseAccessMode,
  resolveModePolicy,
  type AccessMode,
  type DerivedAccessMode,
} from './modes.js';
import { parseToolsetConfig, type ToolsetName } from './toolsets.js';

export type SshExecMode = 'direct' | 'sudo';
export type StrictHostKeyCheckingMode = 'yes' | 'accept-new';

export const ADVISOR_CHECK_ID_REGEX = /^HX-[A-Z]{2,6}-[0-9]{3}$/;
export const MAX_ADVISOR_ACCEPTED_CHECKS = 100;

export interface AdvisorTargetConfig {
  readonly acceptedChecks?: readonly string[];
}

export interface ApiTargetConfig {
  readonly id: string;
  readonly transport: 'api';
  readonly apiUrl: string;
  readonly accessKey: string;
  readonly secretKey: string;
  readonly expectedVersion: string;
  readonly policy: TargetPolicy;
  readonly advisor?: AdvisorTargetConfig;
}

export interface SshTargetConfig {
  readonly id: string;
  readonly transport: 'ssh';
  readonly host: string;
  readonly port: number;
  readonly user: string;
  readonly privateKeyPath?: string;
  readonly knownHostsPath?: string;
  readonly sshExecMode: SshExecMode;
  readonly strictHostKeyChecking: StrictHostKeyCheckingMode;
  readonly binDir: string;
  readonly expectedVersion: string;
  readonly policy: TargetPolicy;
  readonly sshMaxConcurrent?: number;
  readonly sshReadRetries?: number;
  readonly sshControlMaster?: boolean;
  readonly advisor?: AdvisorTargetConfig;
}

export type TargetConfig = ApiTargetConfig | SshTargetConfig;

export interface HttpServerEnvConfig {
  readonly enabled: boolean;
  readonly host: string;
  readonly port: number;
  readonly authToken?: string;
  readonly allowedOrigins: readonly string[];
  readonly trustedProxies?: readonly string[];
}

export interface LoadedEnvConfig {
  readonly defaultPolicy: TargetPolicy;
  readonly accessMode: DerivedAccessMode;
  readonly accessModeExplicit: boolean;
  readonly expectedVersion: string;
  readonly enabledToolsets: ReadonlySet<ToolsetName>;
  readonly dynamicToolsets: boolean;
  readonly auditLogPath?: string;
  readonly defaultTarget?: TargetConfig;
  readonly serversFilePath?: string;
  readonly overlayDirPath?: string;
  readonly advisor?: AdvisorTargetConfig;
  readonly http?: HttpServerEnvConfig;
}

function envBoolean(defaultValue: boolean) {
  return z.preprocess((val) => {
    if (val === undefined || val === '') return defaultValue;
    if (typeof val === 'boolean') return val;
    if (typeof val === 'string') {
      const lower = val.trim().toLowerCase();
      if (lower === 'true' || lower === '1' || lower === 'yes') return true;
      if (lower === 'false' || lower === '0' || lower === 'no') return false;
    }
    return val;
  }, z.boolean());
}

function envPositiveInt(defaultValue: number, max?: number) {
  return z.preprocess(
    (val) => {
      if (val === undefined || val === '') return defaultValue;
      if (typeof val === 'number') return val;
      if (typeof val === 'string' && /^[0-9]+$/.test(val.trim())) {
        return Number(val.trim());
      }
      return val;
    },
    max !== undefined ? z.number().int().min(1).max(max) : z.number().int().min(1),
  );
}

function envClampedInt(defaultValue: number, min: number, max: number) {
  return z.preprocess(
    (val) => {
      if (val === undefined || val === '') return defaultValue;
      if (typeof val === 'number' && Number.isInteger(val)) {
        return Math.max(min, Math.min(max, val));
      }
      if (typeof val === 'string' && /^-?[0-9]+$/.test(val.trim())) {
        return Math.max(min, Math.min(max, Number(val.trim())));
      }
      return val;
    },
    z.number().int().min(min).max(max),
  );
}

function optionalNonEmptyString() {
  return z.preprocess((val) => {
    if (typeof val !== 'string') return val;
    const trimmed = val.trim();
    return trimmed.length === 0 ? undefined : trimmed;
  }, z.string().min(1).optional());
}

export const TargetPolicySchema = z.object({
  allowWrite: envBoolean(false),
  allowDestructive: envBoolean(false),
  allowSystem: envBoolean(false),
  allowNonInteractiveConfirm: envBoolean(false),
  allowUnverifiedVersion: envBoolean(false),
  allowInsecureHttp: envBoolean(false),
  timeoutMs: envPositiveInt(30_000, 3_600_000),
  longRunningTimeoutMs: envPositiveInt(300_000, 3_600_000),
  maxOutputBytes: envPositiveInt(1_048_576, 16_777_216),
  sshMaxConcurrent: z.number().int().min(1).max(16).optional(),
  sshReadRetries: z.number().int().min(0).max(2).optional(),
  allowedUsers: z.array(z.string().min(1)).optional(),
  deniedUsers: z.array(z.string().min(1)).optional(),
  allowedDomains: z.array(z.string().min(1)).optional(),
  protectAdminUser: z.boolean().optional(),
});

const RawEnvSchema = z.object({
  HESTIACP_TARGET_ID: optionalNonEmptyString(),
  HESTIACP_TRANSPORT: z.preprocess((val) => {
    if (typeof val !== 'string' || val.trim() === '') return undefined;
    return val.trim().toLowerCase();
  }, z.enum(['api', 'ssh']).optional()),
  HESTIACP_EXPECTED_VERSION: optionalNonEmptyString(),

  HESTIACP_MODE: optionalNonEmptyString(),
  HESTIACP_REQUIRE_MODE: envBoolean(false),
  HESTIACP_ALLOW_WRITE: z.unknown().optional(),
  HESTIACP_ALLOW_DESTRUCTIVE: z.unknown().optional(),
  HESTIACP_ALLOW_SYSTEM: z.unknown().optional(),
  HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM: z.unknown().optional(),
  HESTIACP_ALLOW_UNVERIFIED_VERSION: z.unknown().optional(),
  HESTIACP_ALLOW_INSECURE_HTTP: z.unknown().optional(),
  HESTIACP_TIMEOUT_MS: z.unknown().optional(),
  HESTIACP_LONG_RUNNING_TIMEOUT_MS: z.unknown().optional(),
  HESTIACP_MAX_OUTPUT_BYTES: z.unknown().optional(),
  HESTIACP_ALLOWED_USERS: optionalNonEmptyString(),
  HESTIACP_DENIED_USERS: optionalNonEmptyString(),
  HESTIACP_ALLOWED_DOMAINS: optionalNonEmptyString(),
  HESTIACP_PROTECT_ADMIN: z.unknown().optional(),

  HESTIACP_API_URL: optionalNonEmptyString(),
  HESTIACP_ACCESS_KEY: optionalNonEmptyString(),
  HESTIACP_SECRET_KEY: optionalNonEmptyString(),

  HESTIACP_SSH_HOST: optionalNonEmptyString(),
  HESTIACP_SSH_PORT: envPositiveInt(22, 65535),
  HESTIACP_SSH_USER: optionalNonEmptyString(),
  HESTIACP_SSH_PRIVATE_KEY_PATH: optionalNonEmptyString(),
  HESTIACP_SSH_KNOWN_HOSTS_PATH: optionalNonEmptyString(),
  HESTIACP_SSH_EXEC_MODE: z.preprocess((val) => {
    if (typeof val !== 'string' || val.trim() === '') return 'direct';
    return val.trim().toLowerCase();
  }, z.enum(['direct', 'sudo'])),
  HESTIACP_SSH_STRICT_HOST_KEY_CHECKING: z.preprocess((val) => {
    if (typeof val !== 'string' || val.trim() === '') return 'yes';
    return val.trim().toLowerCase();
  }, z.enum(['yes', 'accept-new'])),
  HESTIACP_SSH_MAX_CONCURRENT: envClampedInt(4, 1, 16),
  HESTIACP_SSH_READ_RETRIES: envClampedInt(1, 0, 2),
  HESTIACP_SSH_CONTROL_MASTER: envBoolean(false),
  HESTIACP_BIN_DIR: optionalNonEmptyString(),
  HESTIACP_SERVERS_FILE: optionalNonEmptyString(),
  HESTIACP_OVERLAY_DIR: optionalNonEmptyString(),
  HESTIACP_TOOLSETS: optionalNonEmptyString(),
  HESTIACP_DYNAMIC_TOOLSETS: envBoolean(false),
  HESTIACP_AUDIT_LOG: optionalNonEmptyString(),
  HESTIACP_ADVISOR_ACCEPTED_CHECKS: optionalNonEmptyString(),
  HESTIACP_HTTP_ENABLED: z.unknown().optional(),
  HESTIACP_HTTP_HOST: optionalNonEmptyString(),
  HESTIACP_HTTP_PORT: z.unknown().optional(),
  HESTIACP_HTTP_AUTH_TOKEN: optionalNonEmptyString(),
  HESTIACP_HTTP_ALLOWED_ORIGINS: optionalNonEmptyString(),
  HESTIACP_HTTP_TRUSTED_PROXIES: optionalNonEmptyString(),
});

const ApiCredentialsSchema = z.object({
  apiUrl: z.string().url(),
  accessKey: z.string().min(1),
  secretKey: z.string().min(1),
});

const SshTargetFieldsSchema = z.object({
  host: z.string().min(1),
  port: z.number().int().min(1).max(65535),
  user: z.string().min(1),
  privateKeyPath: z.string().min(1).optional(),
  knownHostsPath: z.string().min(1).optional(),
  sshExecMode: z.enum(['direct', 'sudo']),
  strictHostKeyChecking: z.enum(['yes', 'accept-new']),
  binDir: z.string().min(1),
});

function inferTransportKind(
  explicit: TransportKind | undefined,
  hasAnyApiVar: boolean,
  hasAnySshVar: boolean,
): TransportKind | undefined {
  if (explicit) {
    return explicit;
  }
  if (hasAnyApiVar && hasAnySshVar) {
    throw new Error(
      'Both API and SSH environment variables are set. Specify HESTIACP_TRANSPORT=api or HESTIACP_TRANSPORT=ssh.',
    );
  }
  if (hasAnyApiVar) return 'api';
  if (hasAnySshVar) return 'ssh';
  return undefined;
}

function parseAdvisorAcceptedChecksEnv(rawValue: string | undefined): AdvisorTargetConfig | undefined {
  if (!rawValue) {
    return undefined;
  }
  const items = rawValue
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
  if (items.length === 0) {
    return undefined;
  }
  const deduped = [...new Set(items)];
  if (deduped.length > MAX_ADVISOR_ACCEPTED_CHECKS) {
    throw new Error(
      `HESTIACP_ADVISOR_ACCEPTED_CHECKS exceeds maximum of ${MAX_ADVISOR_ACCEPTED_CHECKS} check IDs.`,
    );
  }
  for (const id of deduped) {
    if (!ADVISOR_CHECK_ID_REGEX.test(id)) {
      throw new Error(
        `Invalid advisor check ID "${id}" in HESTIACP_ADVISOR_ACCEPTED_CHECKS (expected HX-<AREA>-<NNN>).`,
      );
    }
  }
  return { acceptedChecks: deduped };
}

const EXTENSION_ORIGIN_WILDCARD_REGEX = /^(chrome-extension|moz-extension):\/\/\*$/i;

function parseAllowedOriginsEnv(rawValue: string | undefined): readonly string[] {
  if (!rawValue) {
    return [];
  }
  const items = rawValue
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
  const normalized: string[] = [];
  const seen = new Set<string>();
  for (const item of items) {
    const wildcardMatch = item.match(EXTENSION_ORIGIN_WILDCARD_REGEX);
    if (wildcardMatch?.[1]) {
      const extWildcard = `${wildcardMatch[1].toLowerCase()}://*`;
      if (!seen.has(extWildcard)) {
        seen.add(extWildcard);
        normalized.push(extWildcard);
      }
      continue;
    }

    let parsed: URL;
    try {
      parsed = new URL(item);
    } catch {
      throw new Error(
        `Invalid origin URL "${item}" in HESTIACP_HTTP_ALLOWED_ORIGINS (expected http:, https:, chrome-extension:, or moz-extension: origin).`,
      );
    }

    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      if (!seen.has(parsed.origin)) {
        seen.add(parsed.origin);
        normalized.push(parsed.origin);
      }
    } else if (
      parsed.protocol === 'chrome-extension:' ||
      parsed.protocol === 'moz-extension:'
    ) {
      if (!parsed.host || /[\s/\\]/.test(parsed.host)) {
        throw new Error(
          `Invalid extension origin "${item}" in HESTIACP_HTTP_ALLOWED_ORIGINS.`,
        );
      }
      const extOrigin = `${parsed.protocol}//${parsed.host}`;
      if (!seen.has(extOrigin)) {
        seen.add(extOrigin);
        normalized.push(extOrigin);
      }
    } else {
      throw new Error(
        `Unsupported protocol "${parsed.protocol}" in HESTIACP_HTTP_ALLOWED_ORIGINS (expected http:, https:, chrome-extension:, or moz-extension:).`,
      );
    }
  }
  return normalized;
}

function parseTrustedProxiesEnv(rawValue: string | undefined): readonly string[] | undefined {
  if (rawValue === undefined) {
    return undefined;
  }
  const rawParts = rawValue.split(',').map((item) => item.trim());
  if (rawParts.length === 0 || rawParts.some((item) => item.length === 0)) {
    throw new Error(
      'Invalid empty entry in HESTIACP_HTTP_TRUSTED_PROXIES (expected comma-separated IPv4/IPv6 addresses or CIDRs).',
    );
  }
  const normalized: string[] = [];
  const seen = new Set<string>();
  for (const item of rawParts) {
    if (item.includes('/')) {
      const slashParts = item.split('/');
      if (slashParts.length !== 2) {
        throw new Error(
          `Invalid CIDR "${item}" in HESTIACP_HTTP_TRUSTED_PROXIES (expected <ip>/<prefix>).`,
        );
      }
      const ipPart = slashParts[0]!;
      const prefixPart = slashParts[1]!;
      const ipVersion = isIP(ipPart);
      if (ipVersion === 0) {
        throw new Error(
          `Invalid CIDR IP "${item}" in HESTIACP_HTTP_TRUSTED_PROXIES (expected valid IPv4/IPv6 address).`,
        );
      }
      if (!/^[0-9]+$/.test(prefixPart)) {
        throw new Error(
          `Invalid CIDR prefix "${item}" in HESTIACP_HTTP_TRUSTED_PROXIES (expected numeric prefix).`,
        );
      }
      const prefix = Number(prefixPart);
      const maxPrefix = ipVersion === 4 ? 32 : 128;
      if (!Number.isInteger(prefix) || prefix < 0 || prefix > maxPrefix) {
        throw new Error(
          `Invalid CIDR prefix "${item}" in HESTIACP_HTTP_TRUSTED_PROXIES (expected 0..${maxPrefix} for IPv${ipVersion}).`,
        );
      }
      const canonical = `${ipPart}/${prefix}`;
      if (!seen.has(canonical)) {
        seen.add(canonical);
        normalized.push(canonical);
      }
      continue;
    }

    if (isIP(item) === 0) {
      throw new Error(
        `Invalid IP or CIDR "${item}" in HESTIACP_HTTP_TRUSTED_PROXIES (expected valid IPv4/IPv6 address or CIDR).`,
      );
    }
    if (!seen.has(item)) {
      seen.add(item);
      normalized.push(item);
    }
  }
  return normalized;
}

const HttpServerConfigSchema = z.object({
  enabled: envBoolean(false),
  host: z
    .string()
    .trim()
    .min(1)
    .refine((value) => !/[\s\r\n\0]/.test(value), 'HESTIACP_HTTP_HOST must not contain whitespace or control characters.'),
  port: envPositiveInt(3100, 65535),
  authToken: z.string().trim().min(1).optional(),
  allowedOrigins: z.array(z.string().min(1)),
  trustedProxies: z.array(z.string().min(1)).optional(),
});

function parseHttpServerEnv(raw: z.infer<typeof RawEnvSchema>): HttpServerEnvConfig | undefined {
  const hasAnyHttpVar =
    (raw.HESTIACP_HTTP_ENABLED !== undefined && raw.HESTIACP_HTTP_ENABLED !== '') ||
    raw.HESTIACP_HTTP_HOST !== undefined ||
    (raw.HESTIACP_HTTP_PORT !== undefined && raw.HESTIACP_HTTP_PORT !== '') ||
    raw.HESTIACP_HTTP_AUTH_TOKEN !== undefined ||
    raw.HESTIACP_HTTP_ALLOWED_ORIGINS !== undefined ||
    raw.HESTIACP_HTTP_TRUSTED_PROXIES !== undefined;

  if (!hasAnyHttpVar) {
    return undefined;
  }

  const parsed = HttpServerConfigSchema.parse({
    enabled: raw.HESTIACP_HTTP_ENABLED,
    host: raw.HESTIACP_HTTP_HOST ?? '127.0.0.1',
    port: raw.HESTIACP_HTTP_PORT,
    authToken: raw.HESTIACP_HTTP_AUTH_TOKEN,
    allowedOrigins: parseAllowedOriginsEnv(raw.HESTIACP_HTTP_ALLOWED_ORIGINS),
    trustedProxies: parseTrustedProxiesEnv(raw.HESTIACP_HTTP_TRUSTED_PROXIES),
  });

  return {
    enabled: parsed.enabled,
    host: parsed.host,
    port: parsed.port,
    ...(parsed.authToken ? { authToken: parsed.authToken } : {}),
    allowedOrigins: parsed.allowedOrigins,
    ...(parsed.trustedProxies !== undefined ? { trustedProxies: parsed.trustedProxies } : {}),
  };
}

function parseOptionalExplicitBoolean(rawVal: unknown): boolean | undefined {
  if (rawVal === undefined) {
    return undefined;
  }
  if (typeof rawVal === 'string' && rawVal.trim() === '') {
    return undefined;
  }
  return envBoolean(false).parse(rawVal);
}

/**
 * Validates and deduplicates a list of HestiaCP usernames for RBAC scoping.
 */
export function normalizeUserScopeList(
  entries: readonly string[],
  sourceLabel: string,
): readonly string[] {
  const deduped: string[] = [];
  const seen = new Set<string>();
  for (const raw of entries) {
    const trimmed = raw.trim();
    const check = ARG_VALIDATORS.user.safeParse(trimmed);
    if (!check.success) {
      throw new Error(`Invalid username "${trimmed}" in ${sourceLabel}.`);
    }
    const key = trimmed.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      deduped.push(trimmed);
    }
  }
  return deduped;
}

/**
 * Validates and deduplicates a list of domain names (including wildcard *.domain) for RBAC scoping.
 */
export function normalizeDomainScopeList(
  entries: readonly string[],
  sourceLabel: string,
): readonly string[] {
  const deduped: string[] = [];
  const seen = new Set<string>();
  for (const raw of entries) {
    const trimmed = raw.trim().toLowerCase();
    const check = ARG_VALIDATORS.domain.safeParse(trimmed);
    if (!check.success) {
      throw new Error(`Invalid domain "${trimmed}" in ${sourceLabel}.`);
    }
    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      deduped.push(trimmed);
    }
  }
  return deduped;
}

function parseScopeEnvList(
  rawValue: string | undefined,
  envName: string,
  kind: 'user' | 'domain',
): readonly string[] | undefined {
  if (rawValue === undefined) {
    return undefined;
  }
  const items = rawValue
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
  if (items.length === 0) {
    throw new Error(`${envName} must contain at least one valid ${kind} when set.`);
  }
  return kind === 'user'
    ? normalizeUserScopeList(items, envName)
    : normalizeDomainScopeList(items, envName);
}

const STARTUP_FIELD_HINTS: Readonly<Record<string, string>> = {
  apiUrl: 'HESTIACP_API_URL (apiUrl)',
  accessKey: 'HESTIACP_ACCESS_KEY (accessKey)',
  secretKey: 'HESTIACP_SECRET_KEY (secretKey)',
  host: 'HESTIACP_SSH_HOST (host)',
  user: 'HESTIACP_SSH_USER (user)',
  port: 'HESTIACP_SSH_PORT / HESTIACP_HTTP_PORT (port)',
  sshExecMode: 'HESTIACP_SSH_EXEC_MODE (sshExecMode)',
  strictHostKeyChecking: 'HESTIACP_SSH_STRICT_HOST_KEY_CHECKING (strictHostKeyChecking)',
  binDir: 'HESTIACP_BIN_DIR (binDir)',
  timeoutMs: 'HESTIACP_TIMEOUT_MS (timeoutMs)',
  longRunningTimeoutMs: 'HESTIACP_LONG_RUNNING_TIMEOUT_MS (longRunningTimeoutMs)',
  maxOutputBytes: 'HESTIACP_MAX_OUTPUT_BYTES (maxOutputBytes)',
  allowWrite: 'HESTIACP_ALLOW_WRITE (allowWrite)',
  allowDestructive: 'HESTIACP_ALLOW_DESTRUCTIVE (allowDestructive)',
  allowSystem: 'HESTIACP_ALLOW_SYSTEM (allowSystem)',
  authToken: 'HESTIACP_HTTP_AUTH_TOKEN (authToken)',
  allowedOrigins: 'HESTIACP_HTTP_ALLOWED_ORIGINS (allowedOrigins)',
  trustedProxies: 'HESTIACP_HTTP_TRUSTED_PROXIES (trustedProxies)',
};

/**
 * Formats startup configuration errors (including Zod validation issues) into
 * actionable operator guidance referencing `hestiacp-mcp init` and `hestiacp-mcp doctor`.
 */
export function formatStartupConfigError(error: unknown): string {
  const guidance =
    'Run "hestiacp-mcp init" to generate a valid configuration, or "hestiacp-mcp doctor" to diagnose environment and connectivity issues.';
  if (error instanceof z.ZodError) {
    const issues = error.issues.slice(0, 10).map((issue) => {
      const rawPath = issue.path.map((segment) => String(segment)).join('.');
      const leaf = issue.path.length > 0 ? String(issue.path[issue.path.length - 1]) : '';
      const label =
        (rawPath && STARTUP_FIELD_HINTS[rawPath]) ||
        (leaf && STARTUP_FIELD_HINTS[leaf]) ||
        (rawPath || 'configuration');
      const msg = redactText(issue.message);
      return `- ${label}: ${msg}`;
    });
    const extraCount = error.issues.length - issues.length;
    const suffix = extraCount > 0 ? `\n- ...and ${extraCount} more configuration issue(s).` : '';
    return `Invalid HestiaCP MCP configuration:\n${issues.join('\n')}${suffix}\n\nNext steps: ${guidance}`;
  }

  return `Startup configuration error: ${redactError(error)}\n\nNext steps: ${guidance}`;
}

function resolveEnvPolicy(raw: z.infer<typeof RawEnvSchema>): {
  readonly policy: TargetPolicy;
  readonly accessMode: DerivedAccessMode;
  readonly accessModeExplicit: boolean;
} {
  let configuredMode: AccessMode | undefined;
  if (raw.HESTIACP_MODE !== undefined) {
    configuredMode = parseAccessMode(raw.HESTIACP_MODE, 'HESTIACP_MODE');
  } else if (raw.HESTIACP_REQUIRE_MODE) {
    throw new Error(
      'HESTIACP_REQUIRE_MODE=true requires HESTIACP_MODE to be explicitly set (basic, medium, pro, or ultra).',
    );
  }

  let allowWriteInput = raw.HESTIACP_ALLOW_WRITE;
  let allowDestructiveInput = raw.HESTIACP_ALLOW_DESTRUCTIVE;
  let allowSystemInput = raw.HESTIACP_ALLOW_SYSTEM;

  if (configuredMode !== undefined) {
    const modeFlags = resolveModePolicy(configuredMode);
    const explicitChecks: ReadonlyArray<{
      readonly envName: string;
      readonly flagName: keyof typeof modeFlags;
      readonly rawVal: unknown;
      readonly expected: boolean;
    }> = [
      {
        envName: 'HESTIACP_ALLOW_WRITE',
        flagName: 'allowWrite',
        rawVal: raw.HESTIACP_ALLOW_WRITE,
        expected: modeFlags.allowWrite,
      },
      {
        envName: 'HESTIACP_ALLOW_DESTRUCTIVE',
        flagName: 'allowDestructive',
        rawVal: raw.HESTIACP_ALLOW_DESTRUCTIVE,
        expected: modeFlags.allowDestructive,
      },
      {
        envName: 'HESTIACP_ALLOW_SYSTEM',
        flagName: 'allowSystem',
        rawVal: raw.HESTIACP_ALLOW_SYSTEM,
        expected: modeFlags.allowSystem,
      },
    ];

    for (const check of explicitChecks) {
      const explicitVal = parseOptionalExplicitBoolean(check.rawVal);
      if (explicitVal !== undefined && explicitVal !== check.expected) {
        throw new Error(
          `Configuration conflict: HESTIACP_MODE=${configuredMode} requires ${check.flagName}=${String(check.expected)}, which conflicts with explicit ${check.envName}=${String(explicitVal)}.`,
        );
      }
    }

    allowWriteInput = modeFlags.allowWrite;
    allowDestructiveInput = modeFlags.allowDestructive;
    allowSystemInput = modeFlags.allowSystem;
  }

  const allowedUsers = parseScopeEnvList(
    raw.HESTIACP_ALLOWED_USERS,
    'HESTIACP_ALLOWED_USERS',
    'user',
  );
  const deniedUsers = parseScopeEnvList(
    raw.HESTIACP_DENIED_USERS,
    'HESTIACP_DENIED_USERS',
    'user',
  );
  const allowedDomains = parseScopeEnvList(
    raw.HESTIACP_ALLOWED_DOMAINS,
    'HESTIACP_ALLOWED_DOMAINS',
    'domain',
  );
  const protectAdminUser = parseOptionalExplicitBoolean(raw.HESTIACP_PROTECT_ADMIN);

  const parsedPolicy = TargetPolicySchema.parse({
    allowWrite: allowWriteInput,
    allowDestructive: allowDestructiveInput,
    allowSystem: allowSystemInput,
    allowNonInteractiveConfirm: raw.HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM,
    allowUnverifiedVersion: raw.HESTIACP_ALLOW_UNVERIFIED_VERSION,
    allowInsecureHttp: raw.HESTIACP_ALLOW_INSECURE_HTTP,
    timeoutMs: raw.HESTIACP_TIMEOUT_MS,
    longRunningTimeoutMs: raw.HESTIACP_LONG_RUNNING_TIMEOUT_MS,
    maxOutputBytes: raw.HESTIACP_MAX_OUTPUT_BYTES,
    sshMaxConcurrent: raw.HESTIACP_SSH_MAX_CONCURRENT,
    sshReadRetries: raw.HESTIACP_SSH_READ_RETRIES,
    ...(allowedUsers !== undefined ? { allowedUsers } : {}),
    ...(deniedUsers !== undefined ? { deniedUsers } : {}),
    ...(allowedDomains !== undefined ? { allowedDomains } : {}),
    ...(protectAdminUser !== undefined ? { protectAdminUser } : {}),
  });

  const policy: TargetPolicy =
    configuredMode !== undefined ? { mode: configuredMode, ...parsedPolicy } : parsedPolicy;

  return {
    policy,
    accessMode: configuredMode ?? deriveAccessModeFromPolicy(policy),
    accessModeExplicit: configuredMode !== undefined,
  };
}

export function loadEnvConfig(env: NodeJS.ProcessEnv = process.env): LoadedEnvConfig {
  const raw = RawEnvSchema.parse(env);

  const { policy, accessMode, accessModeExplicit } = resolveEnvPolicy(raw);

  const expectedVersion = raw.HESTIACP_EXPECTED_VERSION ?? VERIFIED_HESTIA_VERSION;
  const targetId = raw.HESTIACP_TARGET_ID ?? 'default';
  const isReadOnlyBasic =
    !policy.allowWrite && !policy.allowSystem && !policy.allowDestructive;
  const toolsetConfig = parseToolsetConfig(raw.HESTIACP_TOOLSETS, raw.HESTIACP_DYNAMIC_TOOLSETS, {
    defaultToDynamicWhenUnset: isReadOnlyBasic,
  });
  const enabledToolsets = toolsetConfig.enabledToolsets;
  const dynamicToolsets = toolsetConfig.dynamicMode;
  const auditLogPath = raw.HESTIACP_AUDIT_LOG
    ? validateAuditLogPath(raw.HESTIACP_AUDIT_LOG)
    : undefined;
  const advisor = parseAdvisorAcceptedChecksEnv(raw.HESTIACP_ADVISOR_ACCEPTED_CHECKS);
  const http = parseHttpServerEnv(raw);

  const hasAnyApiVar = Boolean(
    raw.HESTIACP_API_URL || raw.HESTIACP_ACCESS_KEY || raw.HESTIACP_SECRET_KEY,
  );
  const hasAnySshVar = Boolean(
    raw.HESTIACP_SSH_HOST ||
      raw.HESTIACP_SSH_USER ||
      raw.HESTIACP_SSH_PRIVATE_KEY_PATH ||
      raw.HESTIACP_SSH_KNOWN_HOSTS_PATH,
  );

  const transportKind = inferTransportKind(raw.HESTIACP_TRANSPORT, hasAnyApiVar, hasAnySshVar);

  const baseConfig: LoadedEnvConfig = {
    defaultPolicy: policy,
    accessMode,
    accessModeExplicit,
    expectedVersion,
    enabledToolsets,
    dynamicToolsets,
    ...(auditLogPath ? { auditLogPath } : {}),
    ...(raw.HESTIACP_SERVERS_FILE ? { serversFilePath: raw.HESTIACP_SERVERS_FILE } : {}),
    ...(raw.HESTIACP_OVERLAY_DIR ? { overlayDirPath: raw.HESTIACP_OVERLAY_DIR } : {}),
    ...(advisor ? { advisor } : {}),
    ...(http ? { http } : {}),
  };

  if (!transportKind) {
    return baseConfig;
  }

  if (transportKind === 'api') {
    const parsedApi = ApiCredentialsSchema.parse({
      apiUrl: raw.HESTIACP_API_URL,
      accessKey: raw.HESTIACP_ACCESS_KEY,
      secretKey: raw.HESTIACP_SECRET_KEY,
    });
    const sanitizedApiUrl = validateHestiaApiUrl(parsedApi.apiUrl, policy.allowInsecureHttp);

    return {
      ...baseConfig,
      defaultTarget: {
        id: targetId,
        transport: 'api',
        apiUrl: sanitizedApiUrl,
        accessKey: parsedApi.accessKey,
        secretKey: parsedApi.secretKey,
        expectedVersion,
        policy,
        ...(advisor ? { advisor } : {}),
      },
    };
  }

  const parsedSsh = SshTargetFieldsSchema.parse({
    host: raw.HESTIACP_SSH_HOST,
    port: raw.HESTIACP_SSH_PORT,
    user: raw.HESTIACP_SSH_USER,
    privateKeyPath: raw.HESTIACP_SSH_PRIVATE_KEY_PATH,
    knownHostsPath: raw.HESTIACP_SSH_KNOWN_HOSTS_PATH,
    sshExecMode: raw.HESTIACP_SSH_EXEC_MODE,
    strictHostKeyChecking: raw.HESTIACP_SSH_STRICT_HOST_KEY_CHECKING,
    binDir: raw.HESTIACP_BIN_DIR ?? DEFAULT_HESTIA_BIN_DIR,
  });

  const normalizedBinDir =
    parsedSsh.binDir.replace(/\/+$/, '') || DEFAULT_HESTIA_BIN_DIR;
  if (!isSafeAbsoluteBinaryPath(normalizedBinDir)) {
    throw new Error(`Invalid HESTIACP_BIN_DIR: "${parsedSsh.binDir}".`);
  }

  const sshTarget: SshTargetConfig = {
    id: targetId,
    transport: 'ssh',
    host: parsedSsh.host,
    port: parsedSsh.port,
    user: parsedSsh.user,
    ...(parsedSsh.privateKeyPath ? { privateKeyPath: parsedSsh.privateKeyPath } : {}),
    ...(parsedSsh.knownHostsPath ? { knownHostsPath: parsedSsh.knownHostsPath } : {}),
    sshExecMode: parsedSsh.sshExecMode,
    strictHostKeyChecking: parsedSsh.strictHostKeyChecking,
    binDir: normalizedBinDir,
    expectedVersion,
    policy,
    sshMaxConcurrent: raw.HESTIACP_SSH_MAX_CONCURRENT,
    sshReadRetries: raw.HESTIACP_SSH_READ_RETRIES,
    sshControlMaster: raw.HESTIACP_SSH_CONTROL_MASTER,
    ...(advisor ? { advisor } : {}),
  };
  validateSshTargetConfig(sshTarget);

  return {
    ...baseConfig,
    defaultTarget: sshTarget,
  };
}
