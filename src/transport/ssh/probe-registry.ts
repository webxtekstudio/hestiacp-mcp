import type { SshExecMode } from '../../config/env.js';
import {
  resolvePlatformBinary,
  type PlatformBinaryName,
  type PlatformProfile,
} from '../../platform/profile.js';
import { posixQuote } from '../../security/posix-quote.js';
import type { RegisteredProbeParams } from '../types.js';

export const SSH_PROBE_ID_REGEX = /^[a-z][a-z0-9_.:-]{1,63}$/;

export interface SshProbeBuildContext {
  readonly execMode: SshExecMode;
  readonly binDir: string;
}

export interface SshProbeSpec<TParams extends object = RegisteredProbeParams> {
  readonly id: string;
  readonly description?: string;
  readonly readOnly?: true;
  readonly allowRetry?: boolean;
  readonly parseParams?: (raw: RegisteredProbeParams) => TParams;
  readonly buildCommand: (
    params: TParams,
    profile: PlatformProfile,
    context: SshProbeBuildContext,
  ) => string;
}

export interface RegisteredSshProbe<TParams extends object = RegisteredProbeParams> {
  readonly id: string;
  readonly description: string;
  readonly readOnly: true;
  readonly allowRetry: true;
  readonly parseParams?: (raw: RegisteredProbeParams) => TParams;
  readonly buildCommand: (
    params: TParams,
    profile: PlatformProfile,
    context: SshProbeBuildContext,
  ) => string;
}

const probeRegistry = new Map<string, RegisteredSshProbe>();

/**
 * Resolves an absolute binary path using the probed PlatformProfile with safe Debian/Ubuntu defaults.
 */
export function resolveProbeBinary(
  profile: PlatformProfile,
  binary: PlatformBinaryName,
): string {
  return resolvePlatformBinary(binary, profile);
}

/**
 * Returns `sudo -n <expr>` in sudo mode or `<expr>` in direct mode.
 */
export function formatProbePrivilegeCommand(
  execMode: SshExecMode,
  commandExpr: string,
): string {
  return execMode === 'sudo' ? `sudo -n ${commandExpr}` : commandExpr;
}

export { posixQuote };

/**
 * Registers a read-only SSH probe definition in the extensible registry.
 * Read-only probes always force `readOnly: true` and `allowRetry: true`.
 */
export function registerSshProbe<TParams extends object = RegisteredProbeParams>(
  spec: SshProbeSpec<TParams>,
): RegisteredSshProbe<TParams> {
  if (typeof spec.id !== 'string' || !SSH_PROBE_ID_REGEX.test(spec.id)) {
    throw new Error(`Invalid SSH probe ID: ${String(spec.id)}`);
  }
  if ((spec as { readOnly?: unknown }).readOnly === false) {
    throw new Error(`SSH probe "${spec.id}" must be read-only.`);
  }
  if (typeof spec.buildCommand !== 'function') {
    throw new Error(`SSH probe "${spec.id}" must define buildCommand(params, profile, context).`);
  }

  const registered: RegisteredSshProbe<TParams> = {
    id: spec.id,
    description: spec.description ?? spec.id,
    readOnly: true,
    allowRetry: true,
    ...(spec.parseParams ? { parseParams: spec.parseParams } : {}),
    buildCommand: spec.buildCommand,
  };

  probeRegistry.set(spec.id, registered as unknown as RegisteredSshProbe);
  return registered;
}

/**
 * Looks up a registered SSH probe by ID.
 */
export function getSshProbe(id: string): RegisteredSshProbe | undefined {
  if (typeof id !== 'string' || !SSH_PROBE_ID_REGEX.test(id)) {
    return undefined;
  }
  return probeRegistry.get(id);
}

/**
 * Lists all registered SSH probes sorted by ID.
 */
export function listSshProbes(): readonly RegisteredSshProbe[] {
  return [...probeRegistry.values()].sort((a, b) => a.id.localeCompare(b.id));
}

/**
 * Removes a registered SSH probe by ID (intended for unit tests).
 */
export function unregisterSshProbe(id: string): boolean {
  return probeRegistry.delete(id);
}
