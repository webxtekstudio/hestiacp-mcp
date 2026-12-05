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

function isDomainAllowedByScope(domain: string, allowedDomains: readonly string[]): boolean {
  const normalized = domain.toLowerCase();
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

function evaluateTargetScope(
  target: Pick<TargetConfig, 'id' | 'policy'>,
  command: CommandSpec,
  validatedArgs: readonly ValidatedArg[],
): Extract<PolicyDecision, { readonly allowed: false }> | undefined {
  const { policy } = target;
  const hasUserScope =
    Boolean(policy.protectAdminUser) ||
    policy.deniedUsers !== undefined ||
    policy.allowedUsers !== undefined;
  const hasDomainScope = policy.allowedDomains !== undefined;

  if (!hasUserScope && !hasDomainScope) {
    return undefined;
  }

  const deniedUserSet =
    policy.deniedUsers !== undefined
      ? new Set(policy.deniedUsers.map((u) => u.trim().toLowerCase()))
      : undefined;
  const allowedUserSet =
    policy.allowedUsers !== undefined
      ? new Set(policy.allowedUsers.map((u) => u.trim().toLowerCase()))
      : undefined;

  for (const arg of validatedArgs) {
    if (arg.rawValue === '') {
      continue;
    }
    const upperName = arg.spec.name.toUpperCase();
    const isUserArg =
      arg.spec.type === 'user' ||
      (USER_SCOPE_ARG_NAMES.has(upperName) && arg.spec.type !== 'identifier');

    if (isUserArg && hasUserScope) {
      const lowerUser = arg.rawValue.toLowerCase();
      if (policy.protectAdminUser && command.risk !== 'read' && lowerUser === 'admin') {
        return {
          allowed: false,
          reasonCode: 'SCOPE_DENIED',
          reason: `Mutation command "${command.name}" denied on target "${target.id}": protected account "admin" cannot be modified when protectAdminUser is enabled.`,
          command,
        };
      }
      if (deniedUserSet && deniedUserSet.has(lowerUser)) {
        return {
          allowed: false,
          reasonCode: 'SCOPE_DENIED',
          reason: `Command "${command.name}" denied on target "${target.id}": user "${arg.rawValue}" is in deniedUsers.`,
          command,
        };
      }
      if (allowedUserSet && !allowedUserSet.has(lowerUser)) {
        return {
          allowed: false,
          reasonCode: 'SCOPE_DENIED',
          reason: `Command "${command.name}" denied on target "${target.id}": user "${arg.rawValue}" is outside allowedUsers scope.`,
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
