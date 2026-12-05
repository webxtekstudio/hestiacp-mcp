import { validateAuditLogPath } from '../security/audit-log.js';
import type { TargetPolicy } from '../security/types.js';
import { sanitizeApiUrlForDisplay } from '../transport/api-transport.js';
import type { TransportKind } from '../transport/types.js';
import {
  loadEnvConfig,
  type HttpServerEnvConfig,
  type TargetConfig,
} from './env.js';
import { deriveAccessModeFromPolicy, type DerivedAccessMode } from './modes.js';
import { EMPTY_OVERLAY_CONFIG, loadOverlayDir, type OverlayConfig } from './overlay.js';
import { loadServersFile } from './servers-file.js';
import {
  parseToolsetConfig,
  TOOLSET_NAMES,
  type ToolsetName,
} from './toolsets.js';

export interface RedactedTargetSummary {
  readonly id: string;
  readonly transport: TransportKind;
  readonly endpoint: string;
  readonly expectedVersion: string;
  readonly policy: TargetPolicy;
}

export interface EffectiveSurfaceCapabilities {
  readonly allowWrite: boolean;
  readonly allowDestructive: boolean;
  readonly allowSystem: boolean;
  readonly allowNonInteractiveConfirm: boolean;
  readonly hasProTarget?: boolean;
  readonly hasUltraTarget?: boolean;
  readonly enabledToolsets?: readonly ToolsetName[];
}

export interface TargetRegistryOptions {
  readonly defaultTargetId?: string;
  readonly overlay?: OverlayConfig;
  readonly enabledToolsets?: ReadonlySet<ToolsetName>;
  readonly dynamicToolsets?: boolean;
  readonly http?: HttpServerEnvConfig;
  readonly auditLogPath?: string;
  readonly accessModeExplicit?: boolean;
  readonly env?: NodeJS.ProcessEnv;
}

function parseEnvBooleanFlag(raw: string | undefined, envName: string): boolean {
  if (raw === undefined) {
    return false;
  }
  const lower = raw.trim().toLowerCase();
  if (lower === '') {
    return false;
  }
  if (lower === 'true' || lower === '1' || lower === 'yes') {
    return true;
  }
  if (lower === 'false' || lower === '0' || lower === 'no') {
    return false;
  }
  throw new Error(
    `Invalid boolean value "${raw}" for ${envName} (expected true/false/1/0/yes/no).`,
  );
}

export class TargetRegistry {
  private readonly targets = new Map<string, TargetConfig>();
  private readonly defaultPolicy: TargetPolicy;
  private readonly defaultTargetId: string;
  private readonly overlay: OverlayConfig;
  private readonly enabledToolsets: ReadonlySet<ToolsetName>;
  private readonly dynamicToolsets: boolean;
  private readonly http?: HttpServerEnvConfig;
  private readonly auditLogPath?: string;
  private readonly accessModeExplicitValue: boolean;

  constructor(
    defaultPolicy: TargetPolicy,
    initialTargets: readonly TargetConfig[] = [],
    options: TargetRegistryOptions = {},
  ) {
    this.defaultPolicy = defaultPolicy;
    this.accessModeExplicitValue =
      options.accessModeExplicit ??
      (defaultPolicy.mode !== undefined ||
        (options.env?.HESTIACP_MODE !== undefined && options.env.HESTIACP_MODE.trim() !== ''));
    this.overlay = options.overlay ?? EMPTY_OVERLAY_CONFIG;
    const rawToolsets = options.env?.HESTIACP_TOOLSETS;
    const envDynamic = parseEnvBooleanFlag(
      options.env?.HESTIACP_DYNAMIC_TOOLSETS,
      'HESTIACP_DYNAMIC_TOOLSETS',
    );
    const isReadOnlyBasicWithEnv =
      options.env !== undefined &&
      !defaultPolicy.allowWrite &&
      !defaultPolicy.allowSystem &&
      !defaultPolicy.allowDestructive;
    const parsedToolsetConfig = parseToolsetConfig(
      rawToolsets,
      options.dynamicToolsets ?? envDynamic,
      { defaultToDynamicWhenUnset: isReadOnlyBasicWithEnv },
    );
    this.enabledToolsets = options.enabledToolsets
      ? new Set<ToolsetName>(options.enabledToolsets)
      : parsedToolsetConfig.enabledToolsets;
    this.dynamicToolsets = options.dynamicToolsets ?? parsedToolsetConfig.dynamicMode;
    this.http = options.http;
    const rawAuditLog = options.auditLogPath ?? options.env?.HESTIACP_AUDIT_LOG;
    this.auditLogPath =
      rawAuditLog !== undefined && rawAuditLog.trim().length > 0
        ? validateAuditLogPath(rawAuditLog)
        : undefined;
    for (const target of initialTargets) {
      this.targets.set(target.id, target);
    }
    this.defaultTargetId =
      options.defaultTargetId ??
      (this.targets.has('default') ? 'default' : initialTargets[0]?.id ?? 'default');
  }

  static fromTargets(
    defaultPolicy: TargetPolicy,
    initialTargets: readonly TargetConfig[] = [],
    options: TargetRegistryOptions = {},
  ): TargetRegistry {
    return new TargetRegistry(defaultPolicy, initialTargets, options);
  }

  static fromEnv(env: NodeJS.ProcessEnv = process.env): TargetRegistry {
    const loaded = loadEnvConfig(env);
    const overlay = loaded.overlayDirPath
      ? loadOverlayDir(loaded.overlayDirPath)
      : EMPTY_OVERLAY_CONFIG;

    if (loaded.serversFilePath) {
      if (loaded.defaultTarget) {
        throw new Error(
          'Configuration conflict: HESTIACP_SERVERS_FILE cannot be combined with single-target HESTIACP_API_* or HESTIACP_SSH_* environment variables.',
        );
      }
      const serversFile = loadServersFile(loaded.serversFilePath, {
        basePolicy: loaded.defaultPolicy,
        defaultExpectedVersion: loaded.expectedVersion,
        env,
      });
      const rawToolsets = env.HESTIACP_TOOLSETS?.trim();
      const rawDynamic = env.HESTIACP_DYNAMIC_TOOLSETS?.trim();
      const policies = [loaded.defaultPolicy, ...serversFile.targets.map((t) => t.policy)];
      const isReadOnlyBasicSurface = !policies.some(
        (policy) => policy.allowWrite || policy.allowSystem || policy.allowDestructive,
      );
      const serversToolsetConfig = parseToolsetConfig(
        rawToolsets,
        rawDynamic ? loaded.dynamicToolsets : undefined,
        { defaultToDynamicWhenUnset: isReadOnlyBasicSurface },
      );
      return new TargetRegistry(loaded.defaultPolicy, serversFile.targets, {
        defaultTargetId: serversFile.defaultTargetId,
        overlay,
        enabledToolsets: serversToolsetConfig.enabledToolsets,
        dynamicToolsets: serversToolsetConfig.dynamicMode,
        http: loaded.http,
        auditLogPath: loaded.auditLogPath,
        accessModeExplicit: loaded.accessModeExplicit,
      });
    }

    const initialTargets = loaded.defaultTarget ? [loaded.defaultTarget] : [];
    return new TargetRegistry(loaded.defaultPolicy, initialTargets, {
      defaultTargetId: loaded.defaultTarget?.id ?? 'default',
      overlay,
      enabledToolsets: loaded.enabledToolsets,
      dynamicToolsets: loaded.dynamicToolsets,
      http: loaded.http,
      auditLogPath: loaded.auditLogPath,
      accessModeExplicit: loaded.accessModeExplicit,
    });
  }

  register(config: TargetConfig): void {
    this.targets.set(config.id, config);
  }

  private resolveTargetId(targetId?: string): string {
    const trimmed = targetId?.trim();
    if (!trimmed) {
      return this.defaultTargetId;
    }
    if (trimmed === 'default' && !this.targets.has('default')) {
      return this.defaultTargetId;
    }
    return trimmed;
  }

  has(targetId?: string): boolean {
    return this.targets.has(this.resolveTargetId(targetId));
  }

  find(targetId?: string): TargetConfig | undefined {
    return this.targets.get(this.resolveTargetId(targetId));
  }

  get(targetId?: string): TargetConfig {
    const resolved = this.resolveTargetId(targetId);
    const target = this.targets.get(resolved);
    if (!target) {
      throw new Error(
        `Target "${resolved}" is not configured. Configure HestiaCP API, SSH, or HESTIACP_SERVERS_FILE.`,
      );
    }
    return target;
  }

  getDefaultTargetId(): string {
    return this.defaultTargetId;
  }

  getOverlay(): OverlayConfig {
    return this.overlay;
  }

  listTargetIds(): string[] {
    return [...this.targets.keys()].sort((a, b) => a.localeCompare(b));
  }

  getDefaultPolicy(): TargetPolicy {
    return this.defaultPolicy;
  }

  get accessMode(): DerivedAccessMode {
    return deriveAccessModeFromPolicy(this.getEffectiveSurfaceCapabilities());
  }

  get accessModeExplicit(): boolean {
    return this.accessModeExplicitValue;
  }

  getAccessMode(): DerivedAccessMode {
    return this.accessMode;
  }

  isAccessModeExplicit(): boolean {
    return this.accessModeExplicitValue;
  }

  getEnabledToolsets(): ReadonlySet<ToolsetName> {
    return new Set<ToolsetName>(this.enabledToolsets);
  }

  isToolsetEnabled(name: ToolsetName): boolean {
    return this.enabledToolsets.has(name);
  }

  isDynamicToolsetsEnabled(): boolean {
    return this.dynamicToolsets;
  }

  getHttpConfig(): HttpServerEnvConfig | undefined {
    return this.http;
  }

  getAuditLogPath(): string | undefined {
    return this.auditLogPath;
  }

  getEffectiveSurfaceCapabilities(): EffectiveSurfaceCapabilities {
    const policies = [this.defaultPolicy, ...[...this.targets.values()].map((t) => t.policy)];
    return {
      allowWrite: policies.some((policy) => policy.allowWrite),
      allowDestructive: policies.some((policy) => policy.allowDestructive),
      allowSystem: policies.some((policy) => policy.allowSystem),
      allowNonInteractiveConfirm: policies.some((policy) => policy.allowNonInteractiveConfirm),
      hasProTarget: policies.some((policy) => policy.allowWrite && policy.allowSystem),
      hasUltraTarget: policies.some(
        (policy) => policy.allowWrite && policy.allowSystem && policy.allowDestructive,
      ),
      enabledToolsets: TOOLSET_NAMES.filter((name) => this.enabledToolsets.has(name)),
    };
  }

  listRedactedSummaries(): RedactedTargetSummary[] {
    return this.listTargetIds().map((id) => {
      const target = this.get(id);
      const endpoint =
        target.transport === 'api'
          ? sanitizeApiUrlForDisplay(target.apiUrl)
          : `ssh://${target.user}@${target.host}:${target.port}`;
      return {
        id: target.id,
        transport: target.transport,
        endpoint,
        expectedVersion: target.expectedVersion,
        policy: target.policy,
      };
    });
  }
}
