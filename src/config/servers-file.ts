import { lstatSync, readFileSync } from 'node:fs';
import { z } from 'zod';
import { safeJsonParse } from '../transport/api-transport.js';
import type { TargetPolicy } from '../security/types.js';
import type { TargetConfig } from './env.js';

const MAX_SERVERS_FILE_BYTES = 262_144;
const MAX_TARGETS = 64;
const TARGET_ID_REGEX = /^[a-z0-9][a-z0-9_-]{0,63}$/;

const ProfilePolicyOverridesSchema = z
  .object({
    allowWrite: z.boolean().optional(),
    allowDestructive: z.boolean().optional(),
    allowSystem: z.boolean().optional(),
    allowNonInteractiveConfirm: z.boolean().optional(),
    allowUnverifiedVersion: z.boolean().optional(),
    allowInsecureHttp: z.boolean().optional(),
    timeoutMs: z.number().int().min(1).max(3_600_000).optional(),
    longRunningTimeoutMs: z.number().int().min(1).max(3_600_000).optional(),
    maxOutputBytes: z.number().int().min(1024).max(16_777_216).optional(),
  })
  .strict();

const ApiProfileSchema = z
  .object({
    transport: z.literal('api'),
    apiUrl: z.string().url(),
    accessKey: z.string().min(1).optional(),
    secretKey: z.string().min(1).optional(),
    accessKeyEnv: z.string().regex(/^[A-Z_][A-Z0-9_]*$/).optional(),
    secretKeyEnv: z.string().regex(/^[A-Z_][A-Z0-9_]*$/).optional(),
    expectedVersion: z.string().min(1).max(32).optional(),
    policy: ProfilePolicyOverridesSchema.optional(),
  })
  .strict();

const SshProfileSchema = z
  .object({
    transport: z.literal('ssh'),
    host: z.string().min(1).max(255),
    port: z.number().int().min(1).max(65535).optional(),
    user: z.string().min(1).max(64),
    privateKeyPath: z.string().min(1).max(512).optional(),
    knownHostsPath: z.string().min(1).max(512).optional(),
    sshExecMode: z.enum(['direct', 'sudo']).optional(),
    strictHostKeyChecking: z.enum(['yes', 'accept-new']).optional(),
    binDir: z.string().min(1).max(256).optional(),
    expectedVersion: z.string().min(1).max(32).optional(),
    policy: ProfilePolicyOverridesSchema.optional(),
  })
  .strict();

const ServersFileSchema = z
  .object({
    defaultTarget: z.string().regex(TARGET_ID_REGEX).optional(),
    targets: z.record(z.string().regex(TARGET_ID_REGEX), z.union([ApiProfileSchema, SshProfileSchema])),
  })
  .strict();

export interface LoadedServersFile {
  readonly defaultTargetId: string;
  readonly targets: readonly TargetConfig[];
}

function buildProfilePolicy(
  basePolicy: TargetPolicy,
  overrides?: z.infer<typeof ProfilePolicyOverridesSchema>,
): TargetPolicy {
  // Always fail-closed for risk opt-ins unless explicitly enabled per profile.
  return {
    allowWrite: overrides?.allowWrite ?? false,
    allowDestructive: overrides?.allowDestructive ?? false,
    allowSystem: overrides?.allowSystem ?? false,
    allowNonInteractiveConfirm: overrides?.allowNonInteractiveConfirm ?? false,
    allowUnverifiedVersion: overrides?.allowUnverifiedVersion ?? false,
    allowInsecureHttp: overrides?.allowInsecureHttp ?? false,
    timeoutMs: overrides?.timeoutMs ?? basePolicy.timeoutMs,
    longRunningTimeoutMs: overrides?.longRunningTimeoutMs ?? basePolicy.longRunningTimeoutMs,
    maxOutputBytes: overrides?.maxOutputBytes ?? basePolicy.maxOutputBytes,
  };
}

function resolveEnvSecret(
  direct: string | undefined,
  envVarName: string | undefined,
  fieldLabel: string,
  targetId: string,
  env: NodeJS.ProcessEnv,
): string {
  if (envVarName) {
    const val = env[envVarName];
    if (!val || val.trim().length === 0) {
      throw new Error(
        `Target "${targetId}" references ${fieldLabel} env var "${envVarName}", which is unset or empty.`,
      );
    }
    return val.trim();
  }
  if (direct && direct.trim().length > 0) {
    return direct.trim();
  }
  throw new Error(
    `Target "${targetId}" is missing ${fieldLabel}. Provide ${fieldLabel}Env (recommended) or ${fieldLabel}.`,
  );
}

/**
 * Loads multi-server target profiles from HESTIACP_SERVERS_FILE with strict file-type,
 * POSIX permission, prototype-pollution, and Zod schema validation.
 */
export function loadServersFile(
  filePath: string,
  options: {
    readonly basePolicy: TargetPolicy;
    readonly defaultExpectedVersion?: string;
    readonly env?: NodeJS.ProcessEnv;
    readonly skipPosixPermissionCheck?: boolean;
  },
): LoadedServersFile {
  const stat = lstatSync(filePath);
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Error(`HESTIACP_SERVERS_FILE must be a regular non-symlink file: ${filePath}`);
  }
  if (stat.size > MAX_SERVERS_FILE_BYTES) {
    throw new Error(`HESTIACP_SERVERS_FILE exceeds maximum size (${MAX_SERVERS_FILE_BYTES} bytes).`);
  }
  if (!options.skipPosixPermissionCheck && process.platform !== 'win32') {
    if ((stat.mode & 0o077) !== 0) {
      throw new Error(
        `HESTIACP_SERVERS_FILE permissions are too open (${(stat.mode & 0o777).toString(8)}). Restrict to 0600 or 0400.`,
      );
    }
  }

  const rawText = readFileSync(filePath, 'utf8');
  const parsedJson = safeJsonParse(rawText);
  const parsed = ServersFileSchema.parse(parsedJson);

  const entries = Object.entries(parsed.targets);
  if (entries.length === 0) {
    throw new Error('HESTIACP_SERVERS_FILE must define at least one target.');
  }
  if (entries.length > MAX_TARGETS) {
    throw new Error(`HESTIACP_SERVERS_FILE exceeds maximum of ${MAX_TARGETS} targets.`);
  }

  const env = options.env ?? process.env;
  const fallbackVersion = options.defaultExpectedVersion ?? '1.10.10';
  const targets: TargetConfig[] = [];

  for (const [id, profile] of entries) {
    const policy = buildProfilePolicy(options.basePolicy, profile.policy);
    const expectedVersion = profile.expectedVersion ?? fallbackVersion;

    if (profile.transport === 'api') {
      const url = new URL(profile.apiUrl);
      if (url.protocol !== 'https:' && url.protocol !== 'http:') {
        throw new Error(`Target "${id}" has unsupported API protocol: ${url.protocol}`);
      }
      if (url.protocol === 'http:' && !policy.allowInsecureHttp) {
        throw new Error(
          `Target "${id}" uses insecure http:// without policy.allowInsecureHttp=true.`,
        );
      }
      const accessKey = resolveEnvSecret(
        profile.accessKey,
        profile.accessKeyEnv,
        'accessKey',
        id,
        env,
      );
      const secretKey = resolveEnvSecret(
        profile.secretKey,
        profile.secretKeyEnv,
        'secretKey',
        id,
        env,
      );
      targets.push({
        id,
        transport: 'api',
        apiUrl: profile.apiUrl,
        accessKey,
        secretKey,
        expectedVersion,
        policy,
      });
    } else {
      targets.push({
        id,
        transport: 'ssh',
        host: profile.host,
        port: profile.port ?? 22,
        user: profile.user,
        ...(profile.privateKeyPath ? { privateKeyPath: profile.privateKeyPath } : {}),
        ...(profile.knownHostsPath ? { knownHostsPath: profile.knownHostsPath } : {}),
        sshExecMode: profile.sshExecMode ?? 'direct',
        strictHostKeyChecking: profile.strictHostKeyChecking ?? 'yes',
        binDir: profile.binDir ?? '/usr/local/hestia/bin',
        expectedVersion,
        policy,
      });
    }
  }

  const defaultTargetId =
    parsed.defaultTarget ??
    (parsed.targets['default'] ? 'default' : targets[0]!.id);

  if (!targets.some((target) => target.id === defaultTargetId)) {
    throw new Error(
      `HESTIACP_SERVERS_FILE defaultTarget "${defaultTargetId}" does not match any configured target.`,
    );
  }

  return {
    defaultTargetId,
    targets,
  };
}
