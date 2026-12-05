import { z } from 'zod';
import { VERIFIED_HESTIA_VERSION } from '../catalog/query.js';
import { isSafeAbsoluteBinaryPath } from '../platform/profile.js';
import { DEFAULT_HESTIA_BIN_DIR } from '../security/posix-quote.js';
import { safeJsonParse, validateHestiaApiUrl } from '../transport/api-transport.js';
import { validateSshTargetConfig } from '../transport/ssh/command-builders.js';
import type { TargetPolicy } from '../security/types.js';
import {
  ADVISOR_CHECK_ID_REGEX,
  MAX_ADVISOR_ACCEPTED_CHECKS,
  normalizeDomainScopeList,
  normalizeUserScopeList,
  type AdvisorTargetConfig,
  type SshTargetConfig,
  type TargetConfig,
} from './env.js';
import { ACCESS_MODES, resolveModePolicy } from './modes.js';
import { readSafeLocalFile } from './safe-fs.js';

const MAX_SERVERS_FILE_BYTES = 262_144;
const MAX_TARGETS = 64;
const TARGET_ID_REGEX = /^[a-z0-9][a-z0-9_-]{0,63}$/;

const ProfilePolicyOverridesSchema = z
  .object({
    mode: z.enum(ACCESS_MODES).optional(),
    allowWrite: z.boolean().optional(),
    allowDestructive: z.boolean().optional(),
    allowSystem: z.boolean().optional(),
    allowNonInteractiveConfirm: z.boolean().optional(),
    allowUnverifiedVersion: z.boolean().optional(),
    allowInsecureHttp: z.boolean().optional(),
    timeoutMs: z.number().int().min(1).max(3_600_000).optional(),
    longRunningTimeoutMs: z.number().int().min(1).max(3_600_000).optional(),
    maxOutputBytes: z.number().int().min(1024).max(16_777_216).optional(),
    allowedUsers: z.array(z.string().trim().min(1)).max(256).optional(),
    deniedUsers: z.array(z.string().trim().min(1)).max(256).optional(),
    allowedDomains: z.array(z.string().trim().min(1)).max(512).optional(),
    protectAdminUser: z.boolean().optional(),
  })
  .strict();

const AdvisorProfileSchema = z
  .object({
    acceptedChecks: z
      .array(z.string().regex(ADVISOR_CHECK_ID_REGEX))
      .max(MAX_ADVISOR_ACCEPTED_CHECKS)
      .optional(),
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
    advisor: AdvisorProfileSchema.optional(),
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
    sshControlMaster: z.boolean().optional(),
    expectedVersion: z.string().min(1).max(32).optional(),
    policy: ProfilePolicyOverridesSchema.optional(),
    advisor: AdvisorProfileSchema.optional(),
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
  overrides: z.infer<typeof ProfilePolicyOverridesSchema> | undefined,
  targetId: string,
): TargetPolicy {
  // Always fail-closed for risk opt-ins unless explicitly enabled per profile.
  let allowWrite = overrides?.allowWrite ?? false;
  let allowDestructive = overrides?.allowDestructive ?? false;
  let allowSystem = overrides?.allowSystem ?? false;

  if (overrides?.mode !== undefined) {
    const modeFlags = resolveModePolicy(overrides.mode);
    const conflictChecks: ReadonlyArray<{
      readonly name: 'allowWrite' | 'allowDestructive' | 'allowSystem';
      readonly explicit: boolean | undefined;
      readonly expected: boolean;
    }> = [
      { name: 'allowWrite', explicit: overrides.allowWrite, expected: modeFlags.allowWrite },
      {
        name: 'allowDestructive',
        explicit: overrides.allowDestructive,
        expected: modeFlags.allowDestructive,
      },
      { name: 'allowSystem', explicit: overrides.allowSystem, expected: modeFlags.allowSystem },
    ];
    for (const check of conflictChecks) {
      if (check.explicit !== undefined && check.explicit !== check.expected) {
        throw new Error(
          `Target "${targetId}" policy.mode "${overrides.mode}" requires ${check.name}=${String(check.expected)}, which conflicts with explicit policy.${check.name}=${String(check.explicit)}.`,
        );
      }
    }
    allowWrite = modeFlags.allowWrite;
    allowDestructive = modeFlags.allowDestructive;
    allowSystem = modeFlags.allowSystem;
  }

  const allowedUsers =
    overrides?.allowedUsers !== undefined
      ? normalizeUserScopeList(overrides.allowedUsers, `target "${targetId}" policy.allowedUsers`)
      : basePolicy.allowedUsers;
  const deniedUsers =
    overrides?.deniedUsers !== undefined
      ? normalizeUserScopeList(overrides.deniedUsers, `target "${targetId}" policy.deniedUsers`)
      : basePolicy.deniedUsers;
  const allowedDomains =
    overrides?.allowedDomains !== undefined
      ? normalizeDomainScopeList(
          overrides.allowedDomains,
          `target "${targetId}" policy.allowedDomains`,
        )
      : basePolicy.allowedDomains;
  const protectAdminUser = overrides?.protectAdminUser ?? basePolicy.protectAdminUser;

  return {
    ...(overrides?.mode !== undefined ? { mode: overrides.mode } : {}),
    allowWrite,
    allowDestructive,
    allowSystem,
    allowNonInteractiveConfirm: overrides?.allowNonInteractiveConfirm ?? false,
    allowUnverifiedVersion: overrides?.allowUnverifiedVersion ?? false,
    allowInsecureHttp: overrides?.allowInsecureHttp ?? false,
    timeoutMs: overrides?.timeoutMs ?? basePolicy.timeoutMs,
    longRunningTimeoutMs: overrides?.longRunningTimeoutMs ?? basePolicy.longRunningTimeoutMs,
    maxOutputBytes: overrides?.maxOutputBytes ?? basePolicy.maxOutputBytes,
    ...(allowedUsers !== undefined ? { allowedUsers } : {}),
    ...(deniedUsers !== undefined ? { deniedUsers } : {}),
    ...(allowedDomains !== undefined ? { allowedDomains } : {}),
    ...(protectAdminUser !== undefined ? { protectAdminUser } : {}),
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
  const rawText = readSafeLocalFile(filePath, {
    maxBytes: MAX_SERVERS_FILE_BYTES,
    maxOpenMask: 0o077,
    skipPosixPermissionCheck: options.skipPosixPermissionCheck,
    label: 'HESTIACP_SERVERS_FILE',
  });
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
  const fallbackVersion = options.defaultExpectedVersion ?? VERIFIED_HESTIA_VERSION;
  const targets: TargetConfig[] = [];

  for (const [id, profile] of entries) {
    const policy = buildProfilePolicy(options.basePolicy, profile.policy, id);
    const expectedVersion = profile.expectedVersion ?? fallbackVersion;
    const advisor: AdvisorTargetConfig | undefined = profile.advisor
      ? {
          ...(profile.advisor.acceptedChecks !== undefined
            ? { acceptedChecks: [...new Set(profile.advisor.acceptedChecks)] }
            : {}),
        }
      : undefined;

    if (profile.transport === 'api') {
      const sanitizedApiUrl = validateHestiaApiUrl(profile.apiUrl, policy.allowInsecureHttp);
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
        apiUrl: sanitizedApiUrl,
        accessKey,
        secretKey,
        expectedVersion,
        policy,
        ...(advisor ? { advisor } : {}),
      });
    } else {
      const normalizedBinDir =
        (profile.binDir ?? DEFAULT_HESTIA_BIN_DIR).replace(/\/+$/, '') ||
        DEFAULT_HESTIA_BIN_DIR;
      if (!isSafeAbsoluteBinaryPath(normalizedBinDir)) {
        throw new Error(`Target "${id}" has invalid binDir: "${profile.binDir}".`);
      }
      const sshTarget: SshTargetConfig = {
        id,
        transport: 'ssh',
        host: profile.host,
        port: profile.port ?? 22,
        user: profile.user,
        ...(profile.privateKeyPath ? { privateKeyPath: profile.privateKeyPath } : {}),
        ...(profile.knownHostsPath ? { knownHostsPath: profile.knownHostsPath } : {}),
        sshExecMode: profile.sshExecMode ?? 'direct',
        strictHostKeyChecking: profile.strictHostKeyChecking ?? 'yes',
        binDir: normalizedBinDir,
        ...(profile.sshControlMaster !== undefined
          ? { sshControlMaster: profile.sshControlMaster }
          : {}),
        expectedVersion,
        policy,
        ...(advisor ? { advisor } : {}),
      };
      validateSshTargetConfig(sshTarget);
      targets.push(sshTarget);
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
