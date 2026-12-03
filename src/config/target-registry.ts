import type { TargetPolicy } from '../security/types.js';
import type { TransportKind } from '../transport/types.js';
import { loadEnvConfig, type TargetConfig } from './env.js';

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
}

export class TargetRegistry {
  private readonly targets = new Map<string, TargetConfig>();
  private readonly defaultPolicy: TargetPolicy;

  constructor(defaultPolicy: TargetPolicy, initialTargets: readonly TargetConfig[] = []) {
    this.defaultPolicy = defaultPolicy;
    for (const target of initialTargets) {
      this.targets.set(target.id, target);
    }
  }

  static fromEnv(env: NodeJS.ProcessEnv = process.env): TargetRegistry {
    const loaded = loadEnvConfig(env);
    const initialTargets = loaded.defaultTarget ? [loaded.defaultTarget] : [];
    return new TargetRegistry(loaded.defaultPolicy, initialTargets);
  }

  register(config: TargetConfig): void {
    this.targets.set(config.id, config);
  }

  has(targetId = 'default'): boolean {
    return this.targets.has(targetId);
  }

  find(targetId = 'default'): TargetConfig | undefined {
    return this.targets.get(targetId);
  }

  get(targetId = 'default'): TargetConfig {
    const target = this.targets.get(targetId);
    if (!target) {
      throw new Error(
        `Target "${targetId}" is not configured. Configure HestiaCP API or SSH environment variables.`,
      );
    }
    return target;
  }

  listTargetIds(): string[] {
    return [...this.targets.keys()].sort((a, b) => a.localeCompare(b));
  }

  getDefaultPolicy(): TargetPolicy {
    return this.defaultPolicy;
  }

  getEffectiveSurfaceCapabilities(): EffectiveSurfaceCapabilities {
    const policies = [this.defaultPolicy, ...[...this.targets.values()].map((t) => t.policy)];
    return {
      allowWrite: policies.some((policy) => policy.allowWrite),
      allowDestructive: policies.some((policy) => policy.allowDestructive),
      allowSystem: policies.some((policy) => policy.allowSystem),
      allowNonInteractiveConfirm: policies.some((policy) => policy.allowNonInteractiveConfirm),
    };
  }

  listRedactedSummaries(): RedactedTargetSummary[] {
    return this.listTargetIds().map((id) => {
      const target = this.get(id);
      const endpoint =
        target.transport === 'api'
          ? target.apiUrl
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
