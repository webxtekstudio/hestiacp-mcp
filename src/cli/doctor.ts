import { accessSync, constants, lstatSync, statSync } from 'node:fs';
import path from 'node:path';
import { getCatalogStats, getCommand } from '../catalog/query.js';
import { EMPTY_OVERLAY_CONFIG } from '../config/overlay.js';
import {
  deriveAccessModeFromPolicy,
  parseAccessMode,
  type AccessMode,
  type DerivedAccessMode,
} from '../config/modes.js';
import { readSafeLocalFile } from '../config/safe-fs.js';
import { TargetRegistry } from '../config/target-registry.js';
import { parseToolsets, TOOLSET_NAMES, type ToolsetName } from '../config/toolsets.js';
import { KnowledgeRepository } from '../knowledge/loader.js';
import {
  createDefaultPlatformProfile,
  getPlatformCompatibility,
  type PlatformCompatibility,
  type PlatformProfile,
} from '../platform/profile.js';
import { validateAuditLogPath } from '../security/audit-log.js';
import { collectTargetSecrets, redactError, redactText } from '../security/redact.js';
import type { TargetPolicy } from '../security/types.js';
import { safeJsonParse } from '../transport/api-transport.js';
import { createTransport } from '../transport/factory.js';
import {
  DEFAULT_HTTP_HOST,
  DEFAULT_HTTP_PORT,
  MIN_HTTP_AUTH_TOKEN_LENGTH,
} from '../transport/http-server.js';
import type { TransportKind } from '../transport/types.js';
import type { TransportFactory } from '../tools/executor.js';
import { generateLiteralSudoers } from './sudoers.js';

export interface DoctorCheckResult {
  readonly name: string;
  readonly ok: boolean;
  readonly detail: string;
}

export type DoctorSecurityStatus = 'ok' | 'warn' | 'fail';

export interface DoctorSecurityCheckResult {
  readonly name: string;
  readonly status: DoctorSecurityStatus;
  readonly ok: boolean;
  readonly detail: string;
}

export interface DoctorTargetProbeResult {
  readonly reachable: boolean;
  readonly detectedVersion: string | null;
  readonly versionMatch: boolean;
  readonly sudoReady?: boolean;
  readonly sudoDetail?: string;
  readonly platform?: PlatformProfile;
  readonly compatibility?: PlatformCompatibility;
  readonly notes?: readonly string[];
  readonly error?: string;
}

export interface DoctorSudoersReport {
  readonly ok: boolean;
  readonly user: string;
  readonly mode?: AccessMode;
  readonly targetId?: string;
  readonly probed: boolean;
  readonly platform: PlatformProfile;
  readonly compatibility: PlatformCompatibility;
  readonly notes: readonly string[];
  readonly sudoersText: string;
}

export interface DoctorTargetReport {
  readonly id: string;
  readonly transport: TransportKind;
  readonly endpoint: string;
  readonly expectedVersion: string;
  readonly riskPosture: string;
  readonly probe?: DoctorTargetProbeResult;
}

export interface DoctorReport {
  readonly ok: boolean;
  readonly serverVersion: string;
  readonly nodeVersion: string;
  readonly probeRequested: boolean;
  readonly securityRequested?: boolean;
  readonly accessMode: DerivedAccessMode;
  readonly accessModeExplicit: boolean;
  readonly enabledToolsets: readonly ToolsetName[];
  readonly auditLogConfigured: boolean;
  readonly checks: readonly DoctorCheckResult[];
  readonly securityChecks?: readonly DoctorSecurityCheckResult[];
  readonly targets: readonly DoctorTargetReport[];
}

export interface RunDoctorCliOptions {
  readonly argv: readonly string[];
  readonly env: NodeJS.ProcessEnv;
  readonly serverVersion: string;
  readonly stdout?: (s: string) => void;
  readonly stderr?: (s: string) => void;
  readonly registry?: TargetRegistry;
  readonly transportFactory?: TransportFactory;
  readonly knowledgeDir?: string;
  readonly platform?: NodeJS.Platform;
}

const EXPECTED_CATALOG_COMMAND_COUNT = 526;
const EXPECTED_BUNDLED_KNOWLEDGE_COUNT = 16;
const POSIX_GROUP_WORLD_WRITE_MASK = 0o022;
const POSIX_GROUP_WORLD_ANY_MASK = 0o077;

function formatRiskPosture(policy: TargetPolicy): string {
  const enabled: string[] = [];
  if (policy.allowWrite) enabled.push('write');
  if (policy.allowDestructive) enabled.push('destructive');
  if (policy.allowSystem) enabled.push('system');
  return enabled.length === 0 ? 'read-only' : `read+${enabled.join('+')}`;
}

const LOOPBACK_HTTP_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

function envBoolTrue(val: string | undefined): boolean {
  const lower = val?.trim().toLowerCase();
  return lower === 'true' || lower === '1' || lower === 'yes';
}

function collectEnvSecrets(env: NodeJS.ProcessEnv): string[] {
  const secrets: string[] = [];
  if (env.HESTIACP_ACCESS_KEY && env.HESTIACP_ACCESS_KEY.trim().length > 0) {
    secrets.push(env.HESTIACP_ACCESS_KEY.trim());
  }
  if (env.HESTIACP_SECRET_KEY && env.HESTIACP_SECRET_KEY.trim().length > 0) {
    secrets.push(env.HESTIACP_SECRET_KEY.trim());
  }
  if (env.HESTIACP_HTTP_AUTH_TOKEN && env.HESTIACP_HTTP_AUTH_TOKEN.trim().length > 0) {
    secrets.push(env.HESTIACP_HTTP_AUTH_TOKEN.trim());
  }
  return secrets;
}

function findSshBinaryOnPath(
  env: NodeJS.ProcessEnv,
  platform: NodeJS.Platform,
): string | undefined {
  const hasExplicitPath = env.PATH !== undefined || env.Path !== undefined;
  const rawPath = hasExplicitPath
    ? env.PATH ?? env.Path ?? ''
    : process.env.PATH ?? process.env.Path ?? '';
  if (!rawPath || rawPath.trim().length === 0) {
    return undefined;
  }

  const dirs = rawPath
    .split(path.delimiter)
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
  const candidates = platform === 'win32' ? ['ssh.exe', 'ssh'] : ['ssh'];

  for (const dir of dirs) {
    for (const file of candidates) {
      const fullPath = path.join(dir, file);
      try {
        const stat = statSync(fullPath);
        if (!stat.isFile()) {
          continue;
        }
        if (platform !== 'win32') {
          accessSync(fullPath, constants.X_OK);
        }
        return fullPath;
      } catch {
        // Continue checking remaining PATH entries.
      }
    }
  }
  return undefined;
}

function checkHttpConfig(
  env: NodeJS.ProcessEnv,
  registry: TargetRegistry | undefined,
  secrets: readonly string[],
): DoctorCheckResult {
  const httpConfig = registry?.getHttpConfig();
  const enabled = httpConfig?.enabled ?? envBoolTrue(env.HESTIACP_HTTP_ENABLED);
  if (!enabled) {
    return {
      name: 'http',
      ok: true,
      detail: 'Streamable HTTP transport disabled (stdio mode).',
    };
  }

  const host = httpConfig?.host ?? env.HESTIACP_HTTP_HOST?.trim() ?? DEFAULT_HTTP_HOST;
  if (host.length === 0 || /[\s\r\n\0]/.test(host)) {
    return {
      name: 'http',
      ok: false,
      detail: 'Invalid HESTIACP_HTTP_HOST (must be non-empty without whitespace or control chars).',
    };
  }

  const rawPort = env.HESTIACP_HTTP_PORT?.trim();
  const port =
    httpConfig?.port ??
    (rawPort && rawPort.length > 0 ? Number.parseInt(rawPort, 10) : DEFAULT_HTTP_PORT);
  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    return {
      name: 'http',
      ok: false,
      detail: `Invalid HESTIACP_HTTP_PORT "${String(rawPort ?? port)}" (expected integer 1..65535).`,
    };
  }

  const authToken = httpConfig?.authToken ?? env.HESTIACP_HTTP_AUTH_TOKEN?.trim() ?? '';
  if (authToken.length < MIN_HTTP_AUTH_TOKEN_LENGTH) {
    return {
      name: 'http',
      ok: false,
      detail: `HESTIACP_HTTP_ENABLED is active, but HESTIACP_HTTP_AUTH_TOKEN is missing or shorter than ${MIN_HTTP_AUTH_TOKEN_LENGTH} characters.`,
    };
  }

  const originCount = httpConfig?.allowedOrigins.length ?? 0;
  return {
    name: 'http',
    ok: true,
    detail: redactText(
      `Streamable HTTP transport configured (host=${host}, port=${port}, tokenLength=${authToken.length}, allowedOrigins=${originCount}).`,
      secrets,
    ),
  };
}

function checkAuditLogSafety(
  rawAuditPath: string | undefined,
  secrets: readonly string[],
  platform: NodeJS.Platform,
): DoctorCheckResult {
  if (!rawAuditPath || rawAuditPath.trim().length === 0) {
    return {
      name: 'auditLog',
      ok: true,
      detail: 'In-memory ring buffer only (HESTIACP_AUDIT_LOG unset).',
    };
  }

  try {
    const resolved = validateAuditLogPath(rawAuditPath);
    try {
      const stat = lstatSync(resolved);
      if (stat.isSymbolicLink() || !stat.isFile()) {
        return {
          name: 'auditLog',
          ok: false,
          detail: 'Configured audit log path exists and is a symlink or non-regular file.',
        };
      }
      if (platform !== 'win32' && (stat.mode & POSIX_GROUP_WORLD_WRITE_MASK) !== 0) {
        return {
          name: 'auditLog',
          ok: false,
          detail: `Configured audit log permissions are too open (${(stat.mode & 0o777).toString(8)}).`,
        };
      }
      accessSync(resolved, constants.W_OK);
      return {
        name: 'auditLog',
        ok: true,
        detail: `Existing audit log file is regular, permission-safe, and writable (${resolved}).`,
      };
    } catch (error) {
      const code = (error as NodeJS.ErrnoException | undefined)?.code;
      if (code !== 'ENOENT') {
        return {
          name: 'auditLog',
          ok: false,
          detail: redactError(error, secrets),
        };
      }

      const parentDir = path.dirname(resolved);
      const parentStat = statSync(parentDir);
      if (!parentStat.isDirectory()) {
        return {
          name: 'auditLog',
          ok: false,
          detail: `Audit log parent path is not a directory (${parentDir}).`,
        };
      }
      accessSync(parentDir, constants.W_OK);
      return {
        name: 'auditLog',
        ok: true,
        detail: `Audit log parent directory exists and is writable (${parentDir}).`,
      };
    }
  } catch (error) {
    return {
      name: 'auditLog',
      ok: false,
      detail: redactError(error, secrets),
    };
  }
}

interface RawServersProfile {
  readonly transport?: unknown;
  readonly accessKey?: unknown;
  readonly secretKey?: unknown;
  readonly privateKeyPath?: unknown;
  readonly knownHostsPath?: unknown;
  readonly sshExecMode?: unknown;
  readonly strictHostKeyChecking?: unknown;
  readonly policy?: Record<string, unknown>;
}

interface RawServersSnapshot {
  readonly targets: Readonly<Record<string, RawServersProfile>>;
}

function inspectRegularFileSecurity(
  name: string,
  rawPath: string,
  options: {
    readonly platform: NodeJS.Platform;
    readonly forbiddenModeMask?: number;
    readonly missingIsFail: boolean;
    readonly secrets: readonly string[];
  },
): DoctorSecurityCheckResult {
  const resolved = path.resolve(rawPath.trim());
  try {
    const stat = lstatSync(resolved);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      return {
        name,
        status: 'fail',
        ok: false,
        detail: `Path exists and is a symlink or non-regular file (${resolved}).`,
      };
    }
    if (options.forbiddenModeMask !== undefined) {
      if (options.platform === 'win32') {
        return {
          name,
          status: 'ok',
          ok: true,
          detail: `Regular file verified (${resolved}); POSIX mode check skipped on win32 (verify NTFS ACLs).`,
        };
      }
      if ((stat.mode & options.forbiddenModeMask) !== 0) {
        return {
          name,
          status: 'fail',
          ok: false,
          detail: `Permissions too open (${(stat.mode & 0o777).toString(8)}) on ${resolved}; expected mask ${(0o777 & ~options.forbiddenModeMask).toString(8)} or stricter.`,
        };
      }
    }
    return {
      name,
      status: 'ok',
      ok: true,
      detail: `Regular file and permissions verified (${resolved}).`,
    };
  } catch (error) {
    const code = (error as NodeJS.ErrnoException | undefined)?.code;
    if (code === 'ENOENT' && !options.missingIsFail) {
      return {
        name,
        status: 'ok',
        ok: true,
        detail: `File does not yet exist (${resolved}).`,
      };
    }
    return {
      name,
      status: 'fail',
      ok: false,
      detail:
        code === 'ENOENT'
          ? `Configured file does not exist (${resolved}).`
          : redactError(error, options.secrets),
    };
  }
}

function inspectDirectorySecurity(
  name: string,
  rawPath: string,
  options: {
    readonly platform: NodeJS.Platform;
    readonly forbiddenModeMask: number;
    readonly secrets: readonly string[];
  },
): DoctorSecurityCheckResult {
  const resolved = path.resolve(rawPath.trim());
  try {
    const stat = lstatSync(resolved);
    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      return {
        name,
        status: 'fail',
        ok: false,
        detail: `Path must be a regular non-symlink directory (${resolved}).`,
      };
    }
    if (options.platform === 'win32') {
      return {
        name,
        status: 'ok',
        ok: true,
        detail: `Directory verified (${resolved}); POSIX mode check skipped on win32 (verify NTFS ACLs).`,
      };
    }
    if ((stat.mode & options.forbiddenModeMask) !== 0) {
      return {
        name,
        status: 'fail',
        ok: false,
        detail: `Directory permissions too open (${(stat.mode & 0o777).toString(8)}) on ${resolved}.`,
      };
    }
    return {
      name,
      status: 'ok',
      ok: true,
      detail: `Regular directory and permissions verified (${resolved}).`,
    };
  } catch (error) {
    return {
      name,
      status: 'fail',
      ok: false,
      detail: redactError(error, options.secrets),
    };
  }
}

function tryReadRawServersFile(rawPath: string | undefined): RawServersSnapshot | undefined {
  if (!rawPath || rawPath.trim().length === 0) {
    return undefined;
  }
  try {
    const text = readSafeLocalFile(rawPath.trim(), {
      maxBytes: 262_144,
      skipPosixPermissionCheck: true,
      label: 'HESTIACP_SERVERS_FILE',
    });
    const parsed = safeJsonParse(text) as { targets?: unknown } | null;
    if (!parsed || typeof parsed !== 'object' || !parsed.targets || typeof parsed.targets !== 'object') {
      return undefined;
    }
    return { targets: parsed.targets as Readonly<Record<string, RawServersProfile>> };
  } catch {
    return undefined;
  }
}

function collectRiskyPolicyFlags(policy: TargetPolicy): string[] {
  const flags: string[] = [];
  if (policy.allowWrite) flags.push('allowWrite');
  if (policy.allowDestructive) flags.push('allowDestructive');
  if (policy.allowSystem) flags.push('allowSystem');
  if (policy.allowNonInteractiveConfirm) flags.push('allowNonInteractiveConfirm');
  if (policy.allowUnverifiedVersion) flags.push('allowUnverifiedVersion');
  if (policy.allowInsecureHttp) flags.push('allowInsecureHttp');
  return flags;
}

function runSecurityPostureAudit(options: {
  readonly env: NodeJS.ProcessEnv;
  readonly registry?: TargetRegistry;
  readonly accessMode: DerivedAccessMode;
  readonly accessModeExplicit: boolean;
  readonly auditLogPath?: string;
  readonly auditLogConfigured: boolean;
  readonly platform: NodeJS.Platform;
  readonly secrets: readonly string[];
}): DoctorSecurityCheckResult[] {
  const results: DoctorSecurityCheckResult[] = [];
  const serversFilePath = options.env.HESTIACP_SERVERS_FILE?.trim();
  const overlayDirPath = options.env.HESTIACP_OVERLAY_DIR?.trim();

  if (serversFilePath) {
    results.push(
      inspectRegularFileSecurity('security:serversFile', serversFilePath, {
        platform: options.platform,
        forbiddenModeMask: POSIX_GROUP_WORLD_ANY_MASK,
        missingIsFail: true,
        secrets: options.secrets,
      }),
    );
  }

  if (options.auditLogPath && options.auditLogPath.trim().length > 0) {
    const resolvedAudit = path.resolve(options.auditLogPath.trim());
    try {
      lstatSync(resolvedAudit);
      results.push(
        inspectRegularFileSecurity('security:auditLog', resolvedAudit, {
          platform: options.platform,
          forbiddenModeMask: POSIX_GROUP_WORLD_WRITE_MASK,
          missingIsFail: false,
          secrets: options.secrets,
        }),
      );
    } catch (error) {
      const code = (error as NodeJS.ErrnoException | undefined)?.code;
      if (code === 'ENOENT') {
        const parentDir = path.dirname(resolvedAudit);
        results.push(
          inspectDirectorySecurity('security:auditLogParent', parentDir, {
            platform: options.platform,
            forbiddenModeMask: POSIX_GROUP_WORLD_WRITE_MASK,
            secrets: options.secrets,
          }),
        );
      } else {
        results.push({
          name: 'security:auditLog',
          status: 'fail',
          ok: false,
          detail: redactError(error, options.secrets),
        });
      }
    }
  }

  if (overlayDirPath) {
    results.push(
      inspectDirectorySecurity('security:overlayDir', overlayDirPath, {
        platform: options.platform,
        forbiddenModeMask: POSIX_GROUP_WORLD_WRITE_MASK,
        secrets: options.secrets,
      }),
    );
  }

  const rawServers = tryReadRawServersFile(serversFilePath);
  if (rawServers) {
    for (const [targetId, profile] of Object.entries(rawServers.targets)) {
      if (
        profile.transport === 'api' &&
        ((typeof profile.accessKey === 'string' && profile.accessKey.trim().length > 0) ||
          (typeof profile.secretKey === 'string' && profile.secretKey.trim().length > 0))
      ) {
        results.push({
          name: `security:inlineSecrets:${targetId}`,
          status: 'warn',
          ok: true,
          detail: `Target "${targetId}" uses inline plaintext accessKey/secretKey in servers.json; prefer accessKeyEnv/secretKeyEnv.`,
        });
      }
    }
  }

  const targetConfigs = options.registry
    ? options.registry.listTargetIds().map((id) => options.registry!.get(id))
    : [];

  if (targetConfigs.length > 0) {
    for (const target of targetConfigs) {
      if (target.transport === 'ssh') {
        if (target.privateKeyPath) {
          results.push(
            inspectRegularFileSecurity(`security:privateKey:${target.id}`, target.privateKeyPath, {
              platform: options.platform,
              forbiddenModeMask: POSIX_GROUP_WORLD_ANY_MASK,
              missingIsFail: true,
              secrets: options.secrets,
            }),
          );
        }
        if (target.knownHostsPath) {
          results.push(
            inspectRegularFileSecurity(`security:knownHosts:${target.id}`, target.knownHostsPath, {
              platform: options.platform,
              missingIsFail: true,
              secrets: options.secrets,
            }),
          );
        } else {
          results.push({
            name: `security:knownHosts:${target.id}`,
            status: 'warn',
            ok: true,
            detail: `Target "${target.id}" has unset knownHostsPath; configure a dedicated pinned known_hosts file.`,
          });
        }
        if (target.sshExecMode === 'direct') {
          results.push({
            name: `security:sshExecMode:${target.id}`,
            status: 'warn',
            ok: true,
            detail: `Target "${target.id}" uses sshExecMode=direct; prefer least-privilege sudo mode where possible.`,
          });
        }
        if (target.strictHostKeyChecking === 'accept-new') {
          results.push({
            name: `security:strictHostKeyChecking:${target.id}`,
            status: 'warn',
            ok: true,
            detail: `Target "${target.id}" uses strictHostKeyChecking=accept-new; prefer "yes" with pinned knownHostsPath.`,
          });
        }
      }
    }
  } else if (rawServers) {
    for (const [targetId, profile] of Object.entries(rawServers.targets)) {
      if (profile.transport !== 'ssh') continue;
      if (typeof profile.privateKeyPath === 'string' && profile.privateKeyPath.trim().length > 0) {
        results.push(
          inspectRegularFileSecurity(`security:privateKey:${targetId}`, profile.privateKeyPath, {
            platform: options.platform,
            forbiddenModeMask: POSIX_GROUP_WORLD_ANY_MASK,
            missingIsFail: true,
            secrets: options.secrets,
          }),
        );
      }
      if (typeof profile.knownHostsPath === 'string' && profile.knownHostsPath.trim().length > 0) {
        results.push(
          inspectRegularFileSecurity(`security:knownHosts:${targetId}`, profile.knownHostsPath, {
            platform: options.platform,
            missingIsFail: true,
            secrets: options.secrets,
          }),
        );
      } else {
        results.push({
          name: `security:knownHosts:${targetId}`,
          status: 'warn',
          ok: true,
          detail: `Target "${targetId}" has unset knownHostsPath; configure a dedicated pinned known_hosts file.`,
        });
      }
      if ((profile.sshExecMode ?? 'direct') === 'direct') {
        results.push({
          name: `security:sshExecMode:${targetId}`,
          status: 'warn',
          ok: true,
          detail: `Target "${targetId}" uses sshExecMode=direct; prefer least-privilege sudo mode where possible.`,
        });
      }
      if (profile.strictHostKeyChecking === 'accept-new') {
        results.push({
          name: `security:strictHostKeyChecking:${targetId}`,
          status: 'warn',
          ok: true,
          detail: `Target "${targetId}" uses strictHostKeyChecking=accept-new; prefer "yes" with pinned knownHostsPath.`,
        });
      }
    }
  } else {
    const envPrivateKey = options.env.HESTIACP_SSH_PRIVATE_KEY_PATH?.trim();
    const envKnownHosts = options.env.HESTIACP_SSH_KNOWN_HOSTS_PATH?.trim();
    const envTransport = options.env.HESTIACP_TRANSPORT?.trim().toLowerCase();
    const isSshEnv =
      envTransport === 'ssh' ||
      Boolean(
        options.env.HESTIACP_SSH_HOST?.trim() ||
          options.env.HESTIACP_SSH_USER?.trim() ||
          envPrivateKey ||
          envKnownHosts,
      );
    if (isSshEnv) {
      if (envPrivateKey) {
        results.push(
          inspectRegularFileSecurity('security:privateKey:default', envPrivateKey, {
            platform: options.platform,
            forbiddenModeMask: POSIX_GROUP_WORLD_ANY_MASK,
            missingIsFail: true,
            secrets: options.secrets,
          }),
        );
      }
      if (envKnownHosts) {
        results.push(
          inspectRegularFileSecurity('security:knownHosts:default', envKnownHosts, {
            platform: options.platform,
            missingIsFail: true,
            secrets: options.secrets,
          }),
        );
      } else {
        results.push({
          name: 'security:knownHosts:default',
          status: 'warn',
          ok: true,
          detail: 'knownHostsPath is unset; configure HESTIACP_SSH_KNOWN_HOSTS_PATH.',
        });
      }
      const envExecMode = (options.env.HESTIACP_SSH_EXEC_MODE ?? 'direct').trim().toLowerCase();
      if (envExecMode === 'direct') {
        results.push({
          name: 'security:sshExecMode:default',
          status: 'warn',
          ok: true,
          detail: 'sshExecMode=direct; prefer least-privilege sudo mode where possible.',
        });
      }
      const envStrict = (options.env.HESTIACP_SSH_STRICT_HOST_KEY_CHECKING ?? 'yes')
        .trim()
        .toLowerCase();
      if (envStrict === 'accept-new') {
        results.push({
          name: 'security:strictHostKeyChecking:default',
          status: 'warn',
          ok: true,
          detail: 'strictHostKeyChecking=accept-new; prefer "yes" with pinned known_hosts.',
        });
      }
    }
  }

  const riskyFlags = new Set<string>();
  let mutationsEnabled = false;
  if (options.registry) {
    const defaultRisky = collectRiskyPolicyFlags(options.registry.getDefaultPolicy());
    for (const flag of defaultRisky) riskyFlags.add(flag);
    for (const target of targetConfigs) {
      for (const flag of collectRiskyPolicyFlags(target.policy)) {
        riskyFlags.add(flag);
      }
    }
    const caps = options.registry.getEffectiveSurfaceCapabilities();
    mutationsEnabled =
      options.registry.isToolsetEnabled('mutations') &&
      (caps.allowWrite || caps.allowDestructive || caps.allowSystem);
  } else {
    const boolTrue = (val: string | undefined) => {
      const lower = val?.trim().toLowerCase();
      return lower === 'true' || lower === '1' || lower === 'yes';
    };
    if (boolTrue(options.env.HESTIACP_ALLOW_WRITE)) {
      riskyFlags.add('allowWrite');
      mutationsEnabled = true;
    }
    if (boolTrue(options.env.HESTIACP_ALLOW_DESTRUCTIVE)) {
      riskyFlags.add('allowDestructive');
      mutationsEnabled = true;
    }
    if (boolTrue(options.env.HESTIACP_ALLOW_SYSTEM)) {
      riskyFlags.add('allowSystem');
      mutationsEnabled = true;
    }
    if (boolTrue(options.env.HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM)) {
      riskyFlags.add('allowNonInteractiveConfirm');
    }
    if (boolTrue(options.env.HESTIACP_ALLOW_UNVERIFIED_VERSION)) {
      riskyFlags.add('allowUnverifiedVersion');
    }
    if (boolTrue(options.env.HESTIACP_ALLOW_INSECURE_HTTP)) {
      riskyFlags.add('allowInsecureHttp');
    }
  }

  if (riskyFlags.size > 0) {
    results.push({
      name: 'security:riskyFlags',
      status: 'warn',
      ok: true,
      detail: `Permissive policy flags enabled: ${[...riskyFlags].join(', ')}.`,
    });
  } else {
    results.push({
      name: 'security:riskyFlags',
      status: 'ok',
      ok: true,
      detail: 'All write, destructive, system, non-interactive, unverified-version, and insecure-HTTP flags are disabled.',
    });
  }

  if (mutationsEnabled && !options.auditLogConfigured) {
    results.push({
      name: 'security:mutationAuditLog',
      status: 'warn',
      ok: true,
      detail: 'Mutations are enabled while HESTIACP_AUDIT_LOG is unset; audit trail is memory-only.',
    });
  }

  if (!options.accessModeExplicit) {
    results.push({
      name: 'security:accessMode',
      status: 'warn',
      ok: true,
      detail: `HESTIACP_MODE is unset (effective posture: ${options.accessMode}). Set HESTIACP_MODE=basic|medium|pro|ultra explicitly (or HESTIACP_REQUIRE_MODE=true in strict environments).`,
    });
  } else if (options.accessMode === 'ultra') {
    results.push({
      name: 'security:accessMode',
      status: 'warn',
      ok: true,
      detail:
        'HESTIACP_MODE=ultra is active (permits destructive deletions, system mutations, and write operations). Verify human confirmation and HESTIACP_AUDIT_LOG are enabled.',
    });
  } else if (options.accessMode === 'custom') {
    results.push({
      name: 'security:accessMode',
      status: 'warn',
      ok: true,
      detail:
        'Effective access posture is "custom" (mixed flags across targets). Prefer an explicit HESTIACP_MODE.',
    });
  } else {
    results.push({
      name: 'security:accessMode',
      status: 'ok',
      ok: true,
      detail: `Explicit access mode "${options.accessMode}" is configured.`,
    });
  }

  const httpConfig = options.registry?.getHttpConfig();
  const httpEnabled = httpConfig?.enabled ?? envBoolTrue(options.env.HESTIACP_HTTP_ENABLED);
  if (httpEnabled) {
    const httpHost = httpConfig?.host ?? options.env.HESTIACP_HTTP_HOST?.trim() ?? DEFAULT_HTTP_HOST;
    const httpToken = httpConfig?.authToken ?? options.env.HESTIACP_HTTP_AUTH_TOKEN?.trim() ?? '';
    if (httpToken.length < MIN_HTTP_AUTH_TOKEN_LENGTH) {
      results.push({
        name: 'security:httpAuthToken',
        status: 'fail',
        ok: false,
        detail: `HESTIACP_HTTP_ENABLED is active with a missing or weak HESTIACP_HTTP_AUTH_TOKEN (< ${MIN_HTTP_AUTH_TOKEN_LENGTH} chars).`,
      });
    } else if (!LOOPBACK_HTTP_HOSTS.has(httpHost.toLowerCase())) {
      results.push({
        name: 'security:httpBindHost',
        status: 'warn',
        ok: true,
        detail: `Streamable HTTP is bound to non-loopback host "${httpHost}"; place behind a TLS-terminating reverse proxy.`,
      });
    } else {
      results.push({
        name: 'security:httpTransport',
        status: 'ok',
        ok: true,
        detail: `Streamable HTTP bound to loopback "${httpHost}" with >=${MIN_HTTP_AUTH_TOKEN_LENGTH}-char Bearer token.`,
      });
    }
  }

  return results;
}

function formatHumanReport(report: DoctorReport): string {
  const lines: string[] = [
    `hestiacp-mcp doctor v${report.serverVersion} (${report.ok ? 'PASS' : 'FAIL'})`,
    `Node: ${report.nodeVersion}`,
    `Access mode: ${report.accessMode} (${report.accessModeExplicit ? 'explicit HESTIACP_MODE' : 'HESTIACP_MODE unset'})`,
    `Toolsets: ${report.enabledToolsets.join(', ') || 'none'}`,
    `Audit log disk persistence: ${report.auditLogConfigured ? 'enabled' : 'memory-only'}`,
    '',
    'Checks:',
  ];

  for (const check of report.checks) {
    lines.push(`  [${check.ok ? 'OK' : 'FAIL'}] ${check.name}: ${check.detail}`);
  }

  if (report.securityRequested && report.securityChecks) {
    lines.push('');
    lines.push('Security Posture:');
    for (const sec of report.securityChecks) {
      const badge = sec.status === 'ok' ? 'OK' : sec.status === 'warn' ? 'WARN' : 'FAIL';
      lines.push(`  [${badge}] ${sec.name}: ${sec.detail}`);
    }
  }

  lines.push('');
  lines.push(`Targets (${report.targets.length}):`);
  if (report.targets.length === 0) {
    lines.push('  (none configured)');
  } else {
    for (const target of report.targets) {
      const base = `  - ${target.id} [${target.transport}] ${target.endpoint} (expected ${target.expectedVersion}, posture: ${target.riskPosture})`;
      if (!target.probe) {
        lines.push(base);
        continue;
      }
      const probeDetail = target.probe.reachable
        ? `reachable, detected=${target.probe.detectedVersion ?? 'unknown'}, versionMatch=${target.probe.versionMatch}`
        : `unreachable (${target.probe.error ?? 'version probe failed'})`;
      lines.push(`${base} -> ${probeDetail}`);
      if (target.probe.platform) {
        const p = target.probe.platform;
        lines.push(
          `      platform: ${p.os.prettyName || `${p.os.id} ${p.os.versionId}`} | compatibility=${target.probe.compatibility ?? (p.os.supported ? 'supported' : 'untested')} | sudo=${p.sudo.flavour}${p.sudo.version ? ` ${p.sudo.version}` : ''} | coreutils=${p.coreutils}`,
        );
      }
      if (target.probe.sudoReady !== undefined) {
        lines.push(
          `      sudo -n: ${target.probe.sudoReady ? 'ready' : `not ready (${target.probe.sudoDetail ?? 'failed'})`}`,
        );
      }
      if (target.probe.notes && target.probe.notes.length > 0) {
        for (const note of target.probe.notes) {
          lines.push(`      note: ${note}`);
        }
      }
    }
  }

  return `${lines.join('\n')}\n`;
}

function parseCliFlagValue(
  argv: readonly string[],
  flag: string,
): { readonly present: boolean; readonly value?: string; readonly error?: string } {
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === flag) {
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        return { present: true, error: `Missing value for ${flag}.` };
      }
      return { present: true, value: next };
    }
    if (arg.startsWith(`${flag}=`)) {
      const val = arg.slice(flag.length + 1);
      if (val.length === 0) {
        return { present: true, error: `Missing value for ${flag}.` };
      }
      return { present: true, value: val };
    }
  }
  return { present: false };
}

async function runPrintSudoers(options: {
  readonly argv: readonly string[];
  readonly env: NodeJS.ProcessEnv;
  readonly registry?: TargetRegistry;
  readonly transportFactory: TransportFactory;
  readonly writeStdout: (s: string) => void;
  readonly writeStderr: (s: string) => void;
  readonly envSecrets: readonly string[];
}): Promise<number> {
  const jsonOutput = options.argv.includes('--json');
  const probeRequested = options.argv.includes('--probe');
  const includeMutationsFlag = options.argv.includes('--include-mutations');
  const includeCuratedWriteFlag = options.argv.includes('--include-write');
  const includeToolkitParameterizedOpsFlag = options.argv.includes('--include-toolkit-ops');
  const includeOverlay = options.argv.includes('--include-overlay');
  const modeFlag = parseCliFlagValue(options.argv, '--mode');
  const targetFlag = parseCliFlagValue(options.argv, '--target');
  const userFlag = parseCliFlagValue(options.argv, '--user');

  const emitFailure = (message: string): number => {
    if (jsonOutput) {
      options.writeStdout(`${JSON.stringify({ ok: false, error: message }, null, 2)}\n`);
    } else {
      options.writeStderr(`${message}\n`);
    }
    return 1;
  };

  if (modeFlag.error) return emitFailure(modeFlag.error);
  if (targetFlag.error) return emitFailure(targetFlag.error);
  if (userFlag.error) return emitFailure(userFlag.error);

  let parsedMode: AccessMode | undefined;
  if (modeFlag.present && modeFlag.value !== undefined) {
    try {
      parsedMode = parseAccessMode(modeFlag.value, '--mode');
    } catch (error) {
      return emitFailure(redactError(error, options.envSecrets));
    }
  }

  const includeCuratedWrite =
    includeCuratedWriteFlag ||
    parsedMode === 'medium' ||
    parsedMode === 'pro' ||
    parsedMode === 'ultra';
  const includeMutations =
    includeMutationsFlag || parsedMode === 'pro' || parsedMode === 'ultra';
  const includeToolkitParameterizedOps =
    includeToolkitParameterizedOpsFlag || parsedMode === 'pro' || parsedMode === 'ultra';

  let registry: TargetRegistry | undefined = options.registry;
  if (!registry) {
    try {
      registry = TargetRegistry.fromEnv(options.env);
    } catch (error) {
      return emitFailure(redactError(error, options.envSecrets));
    }
  }

  let selectedTarget;
  try {
    if (targetFlag.value) {
      selectedTarget = registry.get(targetFlag.value);
    } else {
      selectedTarget = registry.find();
    }
  } catch (error) {
    return emitFailure(redactError(error, options.envSecrets));
  }

  let profile: PlatformProfile = createDefaultPlatformProfile();
  if (probeRequested) {
    if (!selectedTarget) {
      return emitFailure('Cannot run --print-sudoers --probe without a configured target.');
    }
    if (selectedTarget.transport !== 'ssh') {
      return emitFailure(
        `Target "${selectedTarget.id}" uses API transport; --print-sudoers --probe requires an SSH target.`,
      );
    }

    const secrets = [...options.envSecrets, ...collectTargetSecrets(selectedTarget)];
    const transport = options.transportFactory(selectedTarget);
    try {
      if (!transport.getPlatformProfile) {
        return emitFailure(`SSH transport for "${selectedTarget.id}" does not support platform probing.`);
      }
      profile = await transport.getPlatformProfile(selectedTarget.policy.timeoutMs);
    } catch (error) {
      return emitFailure(redactError(error, secrets));
    } finally {
      if (transport.close) {
        await transport.close().catch(() => undefined);
      }
    }
  }

  const effectiveUser =
    userFlag.value ??
    (selectedTarget?.transport === 'ssh' && selectedTarget.user !== 'root'
      ? selectedTarget.user
      : 'hestia-mcp');
  const binDir = selectedTarget?.transport === 'ssh' ? selectedTarget.binDir : undefined;

  const overlay = registry.getOverlay();
  let sudoersText: string;
  try {
    sudoersText = generateLiteralSudoers({
      user: effectiveUser,
      profile,
      includeSystemMutations: includeMutations,
      includeCuratedWrite,
      includeToolkitParameterizedOps,
      includeOverlay,
      ...(overlay.commands.length > 0 || overlay.statusFiles.length > 0 ? { overlay } : {}),
      ...(binDir ? { binDir } : {}),
    });
  } catch (error) {
    return emitFailure(redactError(error, options.envSecrets));
  }

  const compat = getPlatformCompatibility(profile);
  const notes = [...compat.warnings, ...compat.notes];

  if (jsonOutput) {
    const report: DoctorSudoersReport = {
      ok: true,
      user: effectiveUser,
      ...(parsedMode ? { mode: parsedMode } : {}),
      ...(selectedTarget ? { targetId: selectedTarget.id } : {}),
      probed: probeRequested,
      platform: profile,
      compatibility: compat.compatibility,
      notes,
      sudoersText,
    };
    options.writeStdout(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    options.writeStdout(sudoersText);
  }

  return 0;
}

/**
 * Runs pre-flight diagnostics for hestiacp-mcp configuration, catalog, knowledge,
 * audit log path safety, and optional read-only target version/platform probing.
 */
export async function runDoctorCli(options: RunDoctorCliOptions): Promise<number> {
  const writeStdout = options.stdout ?? ((s: string) => process.stdout.write(s));
  const writeStderr = options.stderr ?? ((s: string) => process.stderr.write(s));
  const jsonOutput = options.argv.includes('--json');
  const probeRequested = options.argv.includes('--probe');
  const securityRequested = options.argv.includes('--security');
  const printSudoersRequested = options.argv.includes('--print-sudoers');
  const platform = options.platform ?? process.platform;
  const transportFactory = options.transportFactory ?? createTransport;
  const envSecrets = collectEnvSecrets(options.env);

  if (printSudoersRequested) {
    return runPrintSudoers({
      argv: options.argv,
      env: options.env,
      registry: options.registry,
      transportFactory,
      writeStdout,
      writeStderr,
      envSecrets,
    });
  }

  const checks: DoctorCheckResult[] = [];

  // 1. Node runtime check (>= 22)
  const nodeVersion = process.versions.node;
  const nodeMajor = Number.parseInt(nodeVersion.split('.')[0] ?? '0', 10);
  const nodeOk = Number.isFinite(nodeMajor) && nodeMajor >= 22;
  checks.push({
    name: 'node',
    ok: nodeOk,
    detail: nodeOk
      ? `Node.js v${nodeVersion} satisfies >=22.0.0.`
      : `Node.js v${nodeVersion} is below required >=22.0.0.`,
  });

  // 2. Bundled catalog check (526 commands)
  let catalogOk = false;
  try {
    const catalogStats = getCatalogStats();
    catalogOk = catalogStats.total === EXPECTED_CATALOG_COMMAND_COUNT;
    checks.push({
      name: 'catalog',
      ok: catalogOk,
      detail: catalogOk
        ? `Bundled catalog loaded (${catalogStats.total} commands, verified ${catalogStats.verifiedHestiaVersion}).`
        : `Expected ${EXPECTED_CATALOG_COMMAND_COUNT} catalog commands, found ${catalogStats.total}.`,
    });
  } catch (error) {
    checks.push({
      name: 'catalog',
      ok: false,
      detail: redactError(error, envSecrets),
    });
  }

  // 3. Target registry & config files check
  let registry: TargetRegistry | undefined = options.registry;
  let registryError: string | undefined;
  if (!registry) {
    try {
      registry = TargetRegistry.fromEnv(options.env);
    } catch (error) {
      registryError = redactError(error, envSecrets);
    }
  }

  if (registry) {
    const targetIds = registry.listTargetIds();
    const overlay = registry.getOverlay();
    checks.push({
      name: 'registry',
      ok: true,
      detail: `Loaded ${targetIds.length} target(s), overlay commands=${overlay.commands.length}, overlay statusFiles=${overlay.statusFiles.length}, overlay guides=${overlay.guides.length}.`,
    });
  } else {
    checks.push({
      name: 'registry',
      ok: false,
      detail: registryError ?? 'Failed to load target registry.',
    });
  }

  // 4. Bundled knowledge check (16 guides)
  try {
    const overlay = registry?.getOverlay() ?? EMPTY_OVERLAY_CONFIG;
    const knowledge = new KnowledgeRepository(overlay, options.knowledgeDir);
    const bundledGuides = knowledge
      .listSummaries()
      .filter((guide) => guide.scope !== 'overlay');
    const knowledgeOk = bundledGuides.length === EXPECTED_BUNDLED_KNOWLEDGE_COUNT;
    checks.push({
      name: 'knowledge',
      ok: knowledgeOk,
      detail: knowledgeOk
        ? `Bundled knowledge loaded (${bundledGuides.length} guides, verified ${knowledge.getVerifiedHestiaVersion()}).`
        : `Expected ${EXPECTED_BUNDLED_KNOWLEDGE_COUNT} bundled knowledge guides, found ${bundledGuides.length}.`,
    });
  } catch (error) {
    checks.push({
      name: 'knowledge',
      ok: false,
      detail: redactError(error, envSecrets),
    });
  }

  // 5. Toolsets check
  let enabledToolsets: readonly ToolsetName[] = [];
  if (registry) {
    const enabledSet = registry.getEnabledToolsets();
    enabledToolsets = TOOLSET_NAMES.filter((name) => enabledSet.has(name));
    checks.push({
      name: 'toolsets',
      ok: true,
      detail: `Enabled toolsets (${enabledToolsets.length}): ${enabledToolsets.join(', ')}.`,
    });
  } else {
    try {
      const parsedSet = parseToolsets(options.env.HESTIACP_TOOLSETS);
      enabledToolsets = TOOLSET_NAMES.filter((name) => parsedSet.has(name));
      checks.push({
        name: 'toolsets',
        ok: true,
        detail: `Enabled toolsets (${enabledToolsets.length}): ${enabledToolsets.join(', ')}.`,
      });
    } catch (error) {
      checks.push({
        name: 'toolsets',
        ok: false,
        detail: redactError(error, envSecrets),
      });
    }
  }

  // 6. Audit log path check
  const auditLogPath = registry?.getAuditLogPath() ?? options.env.HESTIACP_AUDIT_LOG;
  const auditLogConfigured = Boolean(auditLogPath && auditLogPath.trim().length > 0);
  checks.push(checkAuditLogSafety(auditLogPath, envSecrets, platform));

  // 7. Streamable HTTP config & auth token check
  checks.push(checkHttpConfig(options.env, registry, envSecrets));

  // 8. Local OpenSSH binary check when SSH targets are configured
  const hasSshTargets = registry
    ? registry.listTargetIds().some((id) => registry.get(id).transport === 'ssh')
    : options.env.HESTIACP_TRANSPORT?.trim().toLowerCase() === 'ssh' ||
      Boolean(options.env.HESTIACP_SSH_HOST?.trim());
  if (hasSshTargets) {
    const sshBinaryPath = findSshBinaryOnPath(options.env, platform);
    checks.push({
      name: 'sshBinary',
      ok: Boolean(sshBinaryPath),
      detail: sshBinaryPath
        ? `OpenSSH client binary found on PATH (${sshBinaryPath}).`
        : 'SSH target(s) configured, but local "ssh" binary was not found on PATH.',
    });
  }

  // 9. Target profiles and optional read-only probes
  const targetReports: DoctorTargetReport[] = [];
  if (registry) {
    const summaries = registry.listRedactedSummaries();
    const httpSecret = registry.getHttpConfig()?.authToken;
    const allSecrets = [
      ...envSecrets,
      ...(httpSecret ? [httpSecret] : []),
      ...summaries.flatMap((summary) => collectTargetSecrets(registry.get(summary.id))),
    ];

    for (const summary of summaries) {
      const target = registry.get(summary.id);
      const targetSecrets = collectTargetSecrets(target);
      const combinedSecrets = [...allSecrets, ...targetSecrets];

      let probe: DoctorTargetProbeResult | undefined;
      if (probeRequested) {
        const transport = transportFactory(target);
        let detectedVersion: string | null = null;
        let platformProfile: PlatformProfile | undefined;
        let probeError: string | undefined;
        let sudoReady: boolean | undefined;
        let sudoDetail: string | undefined;
        try {
          if (transport.getPlatformProfile) {
            platformProfile = await transport.getPlatformProfile(target.policy.timeoutMs);
          }
          const rawVersion = transport.detectVersion
            ? await transport.detectVersion(target.policy.timeoutMs)
            : null;
          detectedVersion =
            typeof rawVersion === 'string' && rawVersion.trim().length > 0
              ? rawVersion.trim()
              : null;

          if (target.transport === 'ssh' && target.sshExecMode === 'sudo') {
            const vListSysInfoSpec = getCommand('v-list-sys-info');
            if (vListSysInfoSpec) {
              try {
                const sudoRes = await transport.execute({
                  targetId: target.id,
                  command: vListSysInfoSpec,
                  args: ['json'],
                  redactedArgs: ['json'],
                  timeoutMs: target.policy.timeoutMs,
                  maxOutputBytes: 65_536,
                });
                if (sudoRes.ok) {
                  sudoReady = true;
                  sudoDetail = 'Passwordless sudo (-n) verified via v-list-sys-info.';
                } else {
                  sudoReady = false;
                  const errText = redactText(
                    sudoRes.stderr.trim() || sudoRes.stdout.trim() || `exit ${sudoRes.exitCode}`,
                    combinedSecrets,
                  );
                  sudoDetail = errText;
                }
              } catch (sudoErr) {
                sudoReady = false;
                sudoDetail = redactError(sudoErr, combinedSecrets);
              }
            }
          }
        } catch (error) {
          probeError = redactError(error, combinedSecrets);
        } finally {
          if (transport.close) {
            await transport.close().catch(() => undefined);
          }
        }

        const reachable =
          !probeError && (platformProfile !== undefined || detectedVersion !== null);
        const compat = platformProfile ? getPlatformCompatibility(platformProfile) : undefined;
        const notes = compat ? [...compat.warnings, ...compat.notes] : [];
        if (sudoReady === false && sudoDetail) {
          notes.push(
            `sudo -n readiness check failed (${sudoDetail}). Run \`hestiacp-mcp doctor --print-sudoers --probe\` to configure literal sudoers rules.`,
          );
        }
        probe = {
          reachable,
          detectedVersion,
          versionMatch: detectedVersion !== null && detectedVersion === target.expectedVersion,
          ...(sudoReady !== undefined ? { sudoReady } : {}),
          ...(sudoDetail !== undefined ? { sudoDetail } : {}),
          ...(platformProfile ? { platform: platformProfile } : {}),
          ...(compat ? { compatibility: compat.compatibility } : {}),
          ...(notes.length > 0 ? { notes } : {}),
          ...(probeError ? { error: probeError } : {}),
        };
      }

      targetReports.push({
        id: summary.id,
        transport: summary.transport,
        endpoint: redactText(summary.endpoint, combinedSecrets),
        expectedVersion: summary.expectedVersion,
        riskPosture: formatRiskPosture(summary.policy),
        ...(probe ? { probe } : {}),
      });
    }
  }

  const resolveFallbackAccessMode = (): {
    readonly accessMode: DerivedAccessMode;
    readonly accessModeExplicit: boolean;
  } => {
    const rawMode = options.env.HESTIACP_MODE?.trim();
    if (rawMode) {
      try {
        return {
          accessMode: parseAccessMode(rawMode, 'HESTIACP_MODE'),
          accessModeExplicit: true,
        };
      } catch {
        // Fall back to deriving from boolean flags when HESTIACP_MODE is invalid.
      }
    }
    const boolTrue = (val: string | undefined): boolean => {
      const lower = val?.trim().toLowerCase();
      return lower === 'true' || lower === '1' || lower === 'yes';
    };
    return {
      accessMode: deriveAccessModeFromPolicy({
        allowWrite: boolTrue(options.env.HESTIACP_ALLOW_WRITE),
        allowDestructive: boolTrue(options.env.HESTIACP_ALLOW_DESTRUCTIVE),
        allowSystem: boolTrue(options.env.HESTIACP_ALLOW_SYSTEM),
      }),
      accessModeExplicit: false,
    };
  };

  const { accessMode, accessModeExplicit } = registry
    ? {
        accessMode: registry.accessMode,
        accessModeExplicit:
          registry.accessModeExplicit || Boolean(options.env.HESTIACP_MODE?.trim()),
      }
    : resolveFallbackAccessMode();

  const securityChecks = securityRequested
    ? runSecurityPostureAudit({
        env: options.env,
        registry,
        accessMode,
        accessModeExplicit,
        auditLogPath,
        auditLogConfigured,
        platform,
        secrets: envSecrets,
      })
    : undefined;

  const allChecksOk = checks.every((check) => check.ok);
  const allProbesOk =
    !probeRequested ||
    targetReports.every((target) => target.probe?.reachable === true);
  const allSecurityOk =
    !securityChecks || securityChecks.every((check) => check.status !== 'fail');

  const report: DoctorReport = {
    ok: allChecksOk && allProbesOk && allSecurityOk,
    serverVersion: options.serverVersion,
    nodeVersion,
    probeRequested,
    ...(securityRequested ? { securityRequested: true } : {}),
    accessMode,
    accessModeExplicit,
    enabledToolsets,
    auditLogConfigured,
    checks,
    ...(securityChecks ? { securityChecks } : {}),
    targets: targetReports,
  };

  if (jsonOutput) {
    writeStdout(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    writeStdout(formatHumanReport(report));
  }

  return report.ok ? 0 : 1;
}
