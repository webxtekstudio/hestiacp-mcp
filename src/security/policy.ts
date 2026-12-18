import { BLOCKED_COMMANDS } from '../catalog/overrides.js';
import { getCommand } from '../catalog/query.js';
import type { CommandSpec, RiskClass } from '../catalog/types.js';
import type { TargetConfig } from '../config/env.js';
import { buildDryRunPreview, HESTIA_COMMAND_NAME_REGEX } from './posix-quote.js';
import type {
  DryRunPreview,
  PolicyDecision,
  ValidatedArg,
  ValidatedInvocation,
} from './types.js';
import { validateCommandArgs } from './validators.js';

export interface EvaluatePolicyInput {
  readonly target: Pick<TargetConfig, 'id' | 'expectedVersion' | 'policy'>;
  readonly commandName: string;
  readonly detectedVersion?: string | null;
}

export interface EvaluateInvocationInput {
  readonly target: TargetConfig;
  readonly commandName: string;
  readonly rawArgs: readonly string[];
  readonly detectedVersion?: string | null;
  readonly dryRun?: boolean;
}

export type EvaluateInvocationResult =
  | {
      readonly allowed: true;
      readonly decision: Extract<PolicyDecision, { readonly allowed: true }>;
      readonly invocation: ValidatedInvocation;
      readonly dryRunPreview?: DryRunPreview;
    }
  | {
      readonly allowed: false;
      readonly decision: Extract<PolicyDecision, { readonly allowed: false }>;
    };

function isRiskAllowed(risk: RiskClass, target: TargetConfig['policy']): boolean {
  switch (risk) {
    case 'read':
      return true;
    case 'write':
      return target.allowWrite;
    case 'destructive':
      return target.allowDestructive;
    case 'system':
      return target.allowSystem;
    case 'blocked':
      return false;
  }
}

function getRiskFlagHint(risk: Exclude<RiskClass, 'read' | 'blocked'>): string {
  switch (risk) {
    case 'write':
      return 'HESTIACP_ALLOW_WRITE=true';
    case 'destructive':
      return 'HESTIACP_ALLOW_DESTRUCTIVE=true';
    case 'system':
      return 'HESTIACP_ALLOW_SYSTEM=true';
  }
}

const SENSITIVE_VALUE_COMMAND_KEY_INDEX: Readonly<Record<string, number>> = {
  'v-get-user-value': 1,
  'v-get-mail-account-value': 3,
  'v-get-mail-domain-value': 2,
  'v-get-dns-domain-value': 2,
};

const SENSITIVE_VALUE_KEY_REGEX =
  /^(?:RKEY|TWOFA|QRCODE|MD5|HASH|SALT|PASSWORD|PASSWD|SECRET.*|TOKEN.*|.*_(?:KEY|HASH|SALT|PASS|PASSWD|PASSWORD|SECRET|TOKEN))$/;

const USER_SCOPE_ARG_NAMES = new Set(['USER', 'ACCOUNT', 'DNS_USER']);
const DOMAIN_SCOPE_ARG_NAMES = new Set([
  'DOMAIN',
  'WEB_DOMAIN',
  'DNS_DOMAIN',
  'MAIL_DOMAIN',
  'TARGET_DOMAIN',
  'NEW_DOMAIN',
  'ALIAS',
]);

const WHOLE_ACCOUNT_MUTATION_COMMANDS = new Set<string>([
  'v-suspend-user',
  'v-unsuspend-user',
  'v-delete-user',
  'v-rebuild-user',
  'v-backup-user',
  'v-restore-user',
  'v-backup-user-restic',
  'v-restore-user-restic',
  'v-restore-user-full-restic',
  'v-suspend-web-domains',
  'v-unsuspend-web-domains',
  'v-delete-web-domains',
  'v-suspend-mail-domains',
  'v-unsuspend-mail-domains',
  'v-delete-mail-domains',
  'v-suspend-dns-domains',
  'v-unsuspend-dns-domains',
  'v-delete-dns-domains',
  'v-suspend-databases',
  'v-unsuspend-databases',
  'v-delete-databases',
]);

const GLOBAL_ALL_USERS_MUTATION_COMMANDS = new Set<string>([
  'v-backup-users',
  'v-backup-users-restic',
  'v-rebuild-users',
  'v-delete-remote-dns-domains',
]);

const CROSS_USER_OWNERSHIP_MUTATION_COMMANDS = new Set<string>([
  'v-change-domain-owner',
  'v-change-database-owner',
  'v-change-sys-ip-owner',
]);

const OPTIONAL_USER_GLOBAL_MUTATION_COMMANDS = new Set<string>([
  'v-update-user-counters',
  'v-update-user-stats',
]);

const GLOBAL_SCOPED_READ_DENY_COMMANDS = new Set<string>([
  'v-search-object',
  'v-list-users-stats',
  'v-list-sys-inventory',
  'v-list-sys-mail-queue',
  'v-list-sys-users',
  'v-list-web-domain-backendtpl-all',
]);

const DOMAIN_SCOPED_READ_DENY_COMMANDS = new Set<string>([
  'v-search-user-object',
]);

const DOMAIN_COLLECTION_LIST_COMMANDS = new Set<string>([
  'v-list-web-domains',
  'v-list-mail-domains',
  'v-list-dns-domains',
]);

const FORBIDDEN_RECORD_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Returns true if any user-level RBAC scope restriction is active on the target policy.
 */
export function hasActiveUserScope(policy: TargetConfig['policy']): boolean {
  return (
    Boolean(policy.protectAdminUser) ||
    policy.deniedUsers !== undefined ||
    policy.allowedUsers !== undefined
  );
}

/**
 * Returns true if domain-level RBAC scope restriction is active on the target policy.
 */
export function hasActiveDomainScope(policy: TargetConfig['policy']): boolean {
  return policy.allowedDomains !== undefined;
}

/**
 * Checks whether a domain matches the configured allowedDomains scope patterns (supports *.suffix).
 */
export function isDomainAllowedByScope(domain: string, allowedDomains: readonly string[]): boolean {
  const normalized = domain.trim().toLowerCase();
  for (const rawPattern of allowedDomains) {
    const pattern = rawPattern.trim().toLowerCase();
    if (!pattern) continue;
    if (pattern.startsWith('*.')) {
      const suffix = pattern.slice(1);
      if (normalized === pattern || normalized.endsWith(suffix)) {
        return true;
      }
    } else if (normalized === pattern) {
      return true;
    }
  }
  return false;
}

/**
 * Checks whether a HestiaCP user is permitted by target RBAC scope rules.
 */
export function isUserAllowedByScope(
  policy: TargetConfig['policy'],
  user: string,
  isMutation: boolean,
): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
  const lowerUser = user.trim().toLowerCase();
  if (policy.protectAdminUser && isMutation && lowerUser === 'admin') {
    return {
      ok: false,
      reason: 'protected account "admin" cannot be modified when protectAdminUser is enabled.',
    };
  }
  if (policy.deniedUsers !== undefined) {
    const deniedUserSet = new Set(policy.deniedUsers.map((u) => u.trim().toLowerCase()));
    if (deniedUserSet.has(lowerUser)) {
      return {
        ok: false,
        reason: `user "${user}" is in deniedUsers.`,
      };
    }
  }
  if (policy.allowedUsers !== undefined) {
    const allowedUserSet = new Set(policy.allowedUsers.map((u) => u.trim().toLowerCase()));
    if (!allowedUserSet.has(lowerUser)) {
      return {
        ok: false,
        reason: `user "${user}" is outside allowedUsers scope.`,
      };
    }
  }
  return { ok: true };
}

/**
 * Evaluates explicit subject scope (users, domains, and global all-users mode) for non-catalog operations.
 */
export function evaluateSubjectScope(input: {
  readonly target: Pick<TargetConfig, 'id' | 'policy'>;
  readonly commandName: string;
  readonly risk: RiskClass;
  readonly users?: readonly string[];
  readonly domains?: readonly string[];
  readonly globalAllUsers?: boolean;
  readonly wholeAccount?: boolean;
}): Extract<PolicyDecision, { readonly allowed: false }> | undefined {
  const { target, commandName, risk, users, domains, globalAllUsers, wholeAccount } = input;
  const { policy } = target;
  const hasUserScope = hasActiveUserScope(policy);
  const hasDomainScope = hasActiveDomainScope(policy);

  if (globalAllUsers && (hasUserScope || hasDomainScope)) {
    return {
      allowed: false,
      reasonCode: 'SCOPE_DENIED',
      reason: `Command "${commandName}" denied on target "${target.id}": global all-users mode is not permitted when user or domain scope restrictions are active.`,
    };
  }

  const isMutation = risk !== 'read';
  if (wholeAccount && hasDomainScope && isMutation) {
    return {
      allowed: false,
      reasonCode: 'SCOPE_DENIED',
      reason: `Whole-account mutation "${commandName}" denied on target "${target.id}" when allowedDomains scope is active.`,
    };
  }
  if (users && hasUserScope) {
    for (const user of users) {
      const check = isUserAllowedByScope(policy, user, isMutation);
      if (!check.ok) {
        return {
          allowed: false,
          reasonCode: 'SCOPE_DENIED',
          reason: `Command "${commandName}" denied on target "${target.id}": ${check.reason}`,
        };
      }
    }
  }

  if (domains && policy.allowedDomains !== undefined) {
    for (const domain of domains) {
      if (!isDomainAllowedByScope(domain, policy.allowedDomains)) {
        return {
          allowed: false,
          reasonCode: 'SCOPE_DENIED',
          reason: `Command "${commandName}" denied on target "${target.id}": domain "${domain}" is outside allowedDomains scope.`,
        };
      }
    }
  }

  return undefined;
}

/**
 * Filters collection JSON object keys for v-list-users and v-list-*-domains against target RBAC scope.
 */
export function filterScopedCollectionPayload(
  commandName: string,
  payload: unknown,
  policy: TargetConfig['policy'],
): { readonly filtered: unknown; readonly wasFiltered: boolean } {
  if (!isPlainRecord(payload)) {
    return { filtered: payload, wasFiltered: false };
  }

  const normalizedCommand = commandName.trim();
  if (normalizedCommand === 'v-list-users') {
    if (policy.allowedUsers === undefined && policy.deniedUsers === undefined) {
      return { filtered: payload, wasFiltered: false };
    }
    const filtered: Record<string, unknown> = {};
    let wasFiltered = false;
    for (const [key, value] of Object.entries(payload)) {
      if (FORBIDDEN_RECORD_KEYS.has(key)) {
        wasFiltered = true;
        continue;
      }
      if (isUserAllowedByScope(policy, key, false).ok) {
        filtered[key] = value;
      } else {
        wasFiltered = true;
      }
    }
    return { filtered, wasFiltered };
  }

  if (DOMAIN_COLLECTION_LIST_COMMANDS.has(normalizedCommand)) {
    if (policy.allowedDomains === undefined) {
      return { filtered: payload, wasFiltered: false };
    }
    const filtered: Record<string, unknown> = {};
    let wasFiltered = false;
    for (const [key, value] of Object.entries(payload)) {
      if (FORBIDDEN_RECORD_KEYS.has(key)) {
        wasFiltered = true;
        continue;
      }
      if (isDomainAllowedByScope(key, policy.allowedDomains)) {
        filtered[key] = value;
      } else {
        wasFiltered = true;
      }
    }
    return { filtered, wasFiltered };
  }

  return { filtered: payload, wasFiltered: false };
}

function evaluateTargetScope(
  target: Pick<TargetConfig, 'id' | 'policy'>,
  command: CommandSpec,
  validatedArgs: readonly ValidatedArg[],
): Extract<PolicyDecision, { readonly allowed: false }> | undefined {
  const { policy } = target;
  const hasUserScope = hasActiveUserScope(policy);
  const hasDomainScope = hasActiveDomainScope(policy);

  if (!hasUserScope && !hasDomainScope) {
    return undefined;
  }

  if (hasUserScope && CROSS_USER_OWNERSHIP_MUTATION_COMMANDS.has(command.name)) {
    return {
      allowed: false,
      reasonCode: 'SCOPE_DENIED',
      reason: `Command "${command.name}" denied on target "${target.id}": changing ownership resolves the source owner internally and is not permitted when user scope restrictions are active.`,
      command,
    };
  }

  if (
    hasDomainScope &&
    command.risk !== 'read' &&
    WHOLE_ACCOUNT_MUTATION_COMMANDS.has(command.name)
  ) {
    return {
      allowed: false,
      reasonCode: 'SCOPE_DENIED',
      reason: `Whole-account mutation "${command.name}" denied on target "${target.id}" when allowedDomains scope is active.`,
      command,
    };
  }

  if (hasDomainScope && command.risk !== 'read') {
    const hasScopedDomainArg = validatedArgs.some(
      (arg) =>
        arg.rawValue.trim().length > 0 &&
        arg.spec.type === 'domain' &&
        DOMAIN_SCOPE_ARG_NAMES.has(arg.spec.name.toUpperCase()),
    );
    if (!hasScopedDomainArg) {
      return {
        allowed: false,
        reasonCode: 'SCOPE_DENIED',
        reason: `Mutation "${command.name}" without a scoped domain argument is denied on target "${target.id}" when allowedDomains scope is active.`,
        command,
      };
    }
  }

  if (
    (hasUserScope || hasDomainScope) &&
    command.risk !== 'read' &&
    GLOBAL_ALL_USERS_MUTATION_COMMANDS.has(command.name)
  ) {
    return {
      allowed: false,
      reasonCode: 'SCOPE_DENIED',
      reason: `Global all-users mutation "${command.name}" denied on target "${target.id}" when user or domain scope restrictions are active.`,
      command,
    };
  }

  if (
    (hasUserScope || hasDomainScope) &&
    command.risk !== 'read' &&
    OPTIONAL_USER_GLOBAL_MUTATION_COMMANDS.has(command.name)
  ) {
    const hasUserArg = validatedArgs.some(
      (arg) =>
        arg.rawValue.trim().length > 0 &&
        (arg.spec.type === 'user' || USER_SCOPE_ARG_NAMES.has(arg.spec.name.toUpperCase())),
    );
    if (!hasUserArg) {
      return {
        allowed: false,
        reasonCode: 'SCOPE_DENIED',
        reason: `Global "${command.name}" invocation without a USER argument is denied on target "${target.id}" when user or domain scope restrictions are active.`,
        command,
      };
    }
  }

  if (
    (hasUserScope || hasDomainScope) &&
    command.risk === 'read' &&
    GLOBAL_SCOPED_READ_DENY_COMMANDS.has(command.name)
  ) {
    return {
      allowed: false,
      reasonCode: 'SCOPE_DENIED',
      reason: `Global read command "${command.name}" denied on target "${target.id}" when user or domain scope restrictions are active.`,
      command,
    };
  }

  if (
    hasDomainScope &&
    command.risk === 'read' &&
    DOMAIN_SCOPED_READ_DENY_COMMANDS.has(command.name)
  ) {
    return {
      allowed: false,
      reasonCode: 'SCOPE_DENIED',
      reason: `User-wide search command "${command.name}" denied on target "${target.id}" when allowedDomains scope is active.`,
      command,
    };
  }

  const isMutation = command.risk !== 'read';
  for (const arg of validatedArgs) {
    if (arg.rawValue === '') {
      continue;
    }
    const upperName = arg.spec.name.toUpperCase();
    const isUserArg =
      arg.spec.type === 'user' ||
      (USER_SCOPE_ARG_NAMES.has(upperName) && arg.spec.type !== 'identifier');

    if (isUserArg && hasUserScope) {
      const userCheck = isUserAllowedByScope(policy, arg.rawValue, isMutation);
      if (!userCheck.ok) {
        return {
          allowed: false,
          reasonCode: 'SCOPE_DENIED',
          reason: `Command "${command.name}" denied on target "${target.id}": ${userCheck.reason}`,
          command,
        };
      }
    }

    const isDomainArg =
      arg.spec.type === 'domain' && DOMAIN_SCOPE_ARG_NAMES.has(upperName);
    if (isDomainArg && policy.allowedDomains !== undefined) {
      if (!isDomainAllowedByScope(arg.rawValue, policy.allowedDomains)) {
        return {
          allowed: false,
          reasonCode: 'SCOPE_DENIED',
          reason: `Command "${command.name}" denied on target "${target.id}": domain "${arg.rawValue}" is outside allowedDomains scope.`,
          command,
        };
      }
    }

    if (
      upperName === 'ALIASES' &&
      arg.spec.type === 'textSafe' &&
      policy.allowedDomains !== undefined
    ) {
      const aliases = arg.rawValue
        .split(',')
        .map((segment) => segment.trim())
        .filter((segment) => segment.length > 0);
      for (const alias of aliases) {
        if (!isDomainAllowedByScope(alias, policy.allowedDomains)) {
          return {
            allowed: false,
            reasonCode: 'SCOPE_DENIED',
            reason: `Command "${command.name}" denied on target "${target.id}": alias "${alias}" is outside allowedDomains scope.`,
            command,
          };
        }
      }
    }
  }

  return undefined;
}

/**
 * Evaluates command authorization against the catalog and target policy (fail-closed).
 * Enforces version parity (UNVERIFIED_VERSION) whenever a non-empty detectedVersion
 * differs from expectedVersion.
 */
export function evaluatePolicy(input: EvaluatePolicyInput): PolicyDecision {
  const normalizedName = input.commandName.trim();
  if (!HESTIA_COMMAND_NAME_REGEX.test(normalizedName)) {
    return {
      allowed: false,
      reasonCode: 'UNKNOWN_COMMAND',
      reason: `Unknown or malformed command name: ${normalizedName}`,
    };
  }

  const command = getCommand(normalizedName);

  if (Object.hasOwn(BLOCKED_COMMANDS, normalizedName)) {
    const blockedDetail =
      command?.blockedReason ??
      BLOCKED_COMMANDS[normalizedName] ??
      'Blocked by security policy.';
    return {
      allowed: false,
      reasonCode: 'BLOCKED_COMMAND',
      reason: `Command "${normalizedName}" is blocked: ${blockedDetail}`,
      ...(command ? { command } : {}),
    };
  }

  if (!command) {
    return {
      allowed: false,
      reasonCode: 'UNKNOWN_COMMAND',
      reason: `Command "${normalizedName}" does not exist in the verified HestiaCP catalog.`,
    };
  }

  if (command.risk === 'blocked') {
    const blockedDetail = command.blockedReason ?? 'Blocked by security policy.';
    return {
      allowed: false,
      reasonCode: 'BLOCKED_COMMAND',
      reason: `Command "${command.name}" is blocked: ${blockedDetail}`,
      command,
    };
  }

  if (!isRiskAllowed(command.risk, input.target.policy)) {
    const flagHint = getRiskFlagHint(
      command.risk as Exclude<RiskClass, 'read' | 'blocked'>,
    );
    return {
      allowed: false,
      reasonCode: 'RISK_NOT_ALLOWED',
      reason: `Command "${command.name}" has risk "${command.risk}", which is denied by target "${input.target.id}" policy. Set ${flagHint} to opt in.`,
      command,
    };
  }

  if (
    command.risk !== 'read' &&
    !input.target.policy.allowUnverifiedVersion &&
    (input.detectedVersion === null ||
      (typeof input.detectedVersion === 'string' &&
        (input.detectedVersion.trim().length === 0 ||
          input.detectedVersion !== input.target.expectedVersion)))
  ) {
    const reason =
      typeof input.detectedVersion === 'string' && input.detectedVersion.trim().length > 0
        ? `Non-read command "${command.name}" blocked because detected HestiaCP version (${input.detectedVersion}) differs from expected version (${input.target.expectedVersion}).`
        : `Non-read command "${command.name}" blocked because HestiaCP version could not be verified (expected ${input.target.expectedVersion}).`;
    return {
      allowed: false,
      reasonCode: 'UNVERIFIED_VERSION',
      reason,
      command,
    };
  }

  const effectiveTimeoutMs = command.longRunning
    ? input.target.policy.longRunningTimeoutMs
    : input.target.policy.timeoutMs;

  return {
    allowed: true,
    command,
    effectiveTimeoutMs,
    maxOutputBytes: input.target.policy.maxOutputBytes,
  };
}

/**
 * Evaluates target policy and validates all command arguments before execution.
 */
export function evaluateAndValidateInvocation(
  input: EvaluateInvocationInput,
): EvaluateInvocationResult {
  const decision = evaluatePolicy({
    target: input.target,
    commandName: input.commandName,
    detectedVersion: input.detectedVersion,
  });

  if (!decision.allowed) {
    return {
      allowed: false,
      decision,
    };
  }

  const argResult = validateCommandArgs(decision.command, input.rawArgs);
  if (!argResult.ok) {
    return {
      allowed: false,
      decision: {
        allowed: false,
        reasonCode: 'INVALID_ARGUMENTS',
        reason: argResult.errors.join(' '),
        command: decision.command,
      },
    };
  }

  const sensitiveKeyIndex = Object.hasOwn(SENSITIVE_VALUE_COMMAND_KEY_INDEX, decision.command.name)
    ? SENSITIVE_VALUE_COMMAND_KEY_INDEX[decision.command.name]
    : undefined;
  if (sensitiveKeyIndex !== undefined) {
    const rawKey = argResult.args[sensitiveKeyIndex] ?? '';
    const normalizedKey = rawKey.trim().replace(/^\$/, '').toUpperCase();
    if (SENSITIVE_VALUE_KEY_REGEX.test(normalizedKey)) {
      return {
        allowed: false,
        decision: {
          allowed: false,
          reasonCode: 'BLOCKED_COMMAND',
          reason: `Reading sensitive key "${normalizedKey}" via "${decision.command.name}" is blocked by security policy.`,
          command: decision.command,
        },
      };
    }
  }

  const scopeDenied = evaluateTargetScope(input.target, decision.command, argResult.validatedArgs);
  if (scopeDenied) {
    return {
      allowed: false,
      decision: scopeDenied,
    };
  }

  const invocation: ValidatedInvocation = {
    targetId: input.target.id,
    command: decision.command,
    args: argResult.args,
    validatedArgs: argResult.validatedArgs,
    redactedArgs: argResult.redactedArgs,
    timeoutMs: decision.effectiveTimeoutMs,
    maxOutputBytes: decision.maxOutputBytes,
    ...(input.dryRun ? { dryRun: true } : {}),
  };

  const dryRunPreview = input.dryRun
    ? buildDryRunPreview(
        invocation,
        input.target.transport === 'ssh'
          ? {
              binDir: input.target.binDir,
              execMode: input.target.sshExecMode,
            }
          : {},
      )
    : undefined;

  return {
    allowed: true,
    decision,
    invocation,
    ...(dryRunPreview ? { dryRunPreview } : {}),
  };
}
