import { isIPv6 } from 'node:net';
import { z } from 'zod';
import type { ArgSpec, ArgType, CommandSpec } from '../catalog/types.js';
import { REDACTED_MARKER } from './redact.js';
import type { ValidatedArg } from './types.js';

// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;
const MAX_ARG_LENGTH = 4096;

const USER_REGEX = /^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,31}$/;
const DOMAIN_LABEL_REGEX = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/;
const EMAIL_LOCAL_REGEX = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}$/;
const DB_NAME_REGEX = /^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,63}$/;
const CANONICAL_IPV4_REGEX = /^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$/;
const CANONICAL_PREFIX_REGEX = /^(?:0|[1-9][0-9]{0,2})$/;
const PROTOCOL_REGEX = /^(?:tcp|udp|icmp|http|https|ftp|sftp|ftps|rclone|all|imap|pop3|smtp)$/i;
const SNAPSHOT_ID_REGEX = /^(?:latest|[a-fA-F0-9]{6,64})$/;
const IDENTIFIER_REGEX = /^[a-zA-Z0-9_.*@/][a-zA-Z0-9_.*@/:,+-]{0,127}$/;
const PORT_SINGLE_REGEX = /^[1-9][0-9]{0,4}$/;
const PORT_RANGE_REGEX = /^([1-9][0-9]{0,4})-([1-9][0-9]{0,4})$/;

function isSafeBaseString(value: string): boolean {
  if (value.length === 0 || value.length > MAX_ARG_LENGTH) {
    return false;
  }
  if (CONTROL_CHAR_REGEX.test(value)) {
    return false;
  }
  if (value.startsWith('-')) {
    return false;
  }
  return true;
}

const baseSafeStringSchema = z
  .string()
  .min(1, 'Argument cannot be empty.')
  .max(MAX_ARG_LENGTH, `Argument exceeds maximum length of ${MAX_ARG_LENGTH}.`)
  .refine((val) => !CONTROL_CHAR_REGEX.test(val), {
    message: 'Argument contains forbidden control, newline, or NUL characters.',
  })
  .refine((val) => !val.startsWith('-'), {
    message: 'Argument must not start with "-" (flag injection rejected).',
  });

export function isValidCanonicalIpv4(value: string): boolean {
  if (!CANONICAL_IPV4_REGEX.test(value)) {
    return false;
  }
  const octets = value.split('.');
  return octets.length === 4 && octets.every((octet) => Number(octet) <= 255);
}

function isValidIpOrCidr(value: string): boolean {
  if (!isSafeBaseString(value) || value.includes('%')) {
    return false;
  }
  const slashIndex = value.indexOf('/');
  if (slashIndex === -1) {
    return isValidCanonicalIpv4(value) || isIPv6(value);
  }

  // Reject multiple slashes or trailing slash.
  const addr = value.slice(0, slashIndex);
  const prefix = value.slice(slashIndex + 1);
  if (!CANONICAL_PREFIX_REGEX.test(prefix)) {
    return false;
  }
  const prefixNum = Number(prefix);

  if (isValidCanonicalIpv4(addr)) {
    return prefixNum >= 0 && prefixNum <= 32;
  }
  if (isIPv6(addr)) {
    return prefixNum >= 0 && prefixNum <= 128;
  }
  return false;
}

function isValidDomain(value: string, allowWildcard = true): boolean {
  if (!isSafeBaseString(value) || value.length > 253) {
    return false;
  }
  let target = value;
  if (target.startsWith('*.')) {
    if (!allowWildcard) {
      return false;
    }
    target = target.slice(2);
  }
  if (target.length === 0 || target.endsWith('.')) {
    return false;
  }
  const labels = target.split('.');
  if (labels.length < 2) {
    return false;
  }
  const tld = labels[labels.length - 1];
  if (!tld || tld.length < 2 || /^[0-9]+$/.test(tld)) {
    return false;
  }
  return labels.every((label) => DOMAIN_LABEL_REGEX.test(label));
}

function isValidEmail(value: string): boolean {
  if (!isSafeBaseString(value) || value.length > 254) {
    return false;
  }
  const atIndex = value.indexOf('@');
  if (atIndex <= 0 || atIndex !== value.lastIndexOf('@')) {
    return false;
  }
  const local = value.slice(0, atIndex);
  const domain = value.slice(atIndex + 1);
  if (
    !EMAIL_LOCAL_REGEX.test(local) ||
    local.startsWith('.') ||
    local.endsWith('.') ||
    local.includes('..')
  ) {
    return false;
  }
  return isValidDomain(domain, false);
}

function isValidPath(value: string): boolean {
  if (!isSafeBaseString(value)) {
    return false;
  }
  if (value.includes('\\') || value.includes('..')) {
    return false;
  }
  return true;
}

function isValidPortSpec(value: string): boolean {
  if (!isSafeBaseString(value)) {
    return false;
  }
  const parts = value.split(',');
  if (parts.length > 15) {
    return false;
  }
  return parts.every((part) => {
    if (PORT_SINGLE_REGEX.test(part)) {
      const port = Number(part);
      return port >= 1 && port <= 65535;
    }
    const rangeMatch = part.match(PORT_RANGE_REGEX);
    if (rangeMatch?.[1] && rangeMatch[2]) {
      const start = Number(rangeMatch[1]);
      const end = Number(rangeMatch[2]);
      return start >= 1 && end <= 65535 && start <= end;
    }
    return false;
  });
}

export const ARG_VALIDATORS: Readonly<Record<ArgType, z.ZodType<string>>> = {
  user: baseSafeStringSchema.refine(
    (val) => USER_REGEX.test(val) && !val.includes('..'),
    { message: 'Invalid HestiaCP username format.' },
  ),
  domain: baseSafeStringSchema.refine((val) => isValidDomain(val, true), {
    message: 'Invalid domain name format.',
  }),
  ip: baseSafeStringSchema.refine((val) => isValidIpOrCidr(val), {
    message: 'Invalid canonical IPv4, IPv6, or CIDR address.',
  }),
  email: baseSafeStringSchema.refine((val) => isValidEmail(val), {
    message: 'Invalid email address format.',
  }),
  dbName: baseSafeStringSchema.refine((val) => DB_NAME_REGEX.test(val), {
    message: 'Invalid database name format.',
  }),
  path: baseSafeStringSchema.refine((val) => isValidPath(val), {
    message: 'Invalid or unsafe filesystem path (path traversal rejected).',
  }),
  format: baseSafeStringSchema.pipe(z.enum(['shell', 'json', 'plain', 'csv'])),
  yesno: baseSafeStringSchema.pipe(z.enum(['yes', 'no'])),
  port: baseSafeStringSchema.refine((val) => isValidPortSpec(val), {
    message: 'Invalid TCP/UDP port or port range.',
  }),
  protocol: baseSafeStringSchema.refine((val) => PROTOCOL_REGEX.test(val), {
    message: 'Invalid protocol value.',
  }),
  snapshotId: baseSafeStringSchema.refine((val) => SNAPSHOT_ID_REGEX.test(val), {
    message: 'Invalid Restic snapshot identifier.',
  }),
  identifier: baseSafeStringSchema.refine(
    (val) => IDENTIFIER_REGEX.test(val) && !val.includes('..'),
    { message: 'Invalid identifier format.' },
  ),
  secret: baseSafeStringSchema,
  textSafe: baseSafeStringSchema,
};

export type ValidateArgResult =
  | { readonly ok: true; readonly value: string }
  | { readonly ok: false; readonly error: string };

/**
 * Validates a single argument value against its ArgType schema.
 */
export function validateArgValue(type: ArgType, value: unknown): ValidateArgResult {
  const schema = ARG_VALIDATORS[type];
  const parsed = schema.safeParse(value);
  if (parsed.success) {
    return { ok: true, value: parsed.data };
  }
  const issueMessage = parsed.error.issues[0]?.message ?? `Invalid ${type} argument.`;
  return { ok: false, error: issueMessage };
}

export type ValidateCommandArgsResult =
  | {
      readonly ok: true;
      readonly args: readonly string[];
      readonly validatedArgs: readonly ValidatedArg[];
      readonly redactedArgs: readonly string[];
    }
  | {
      readonly ok: false;
      readonly errors: readonly string[];
    };

/**
 * Validates positional command arguments against a CommandSpec.
 */
export function validateCommandArgs(
  spec: CommandSpec,
  rawArgs: readonly string[],
): ValidateCommandArgsResult {
  if (!Array.isArray(rawArgs)) {
    return { ok: false, errors: ['Command arguments must be an array.'] };
  }

  if (rawArgs.length < spec.minArgs) {
    return {
      ok: false,
      errors: [
        `Command "${spec.name}" requires at least ${spec.minArgs} argument(s), got ${rawArgs.length}.`,
      ],
    };
  }

  if (spec.maxArgs !== null && rawArgs.length > spec.maxArgs) {
    return {
      ok: false,
      errors: [
        `Command "${spec.name}" accepts at most ${spec.maxArgs} argument(s), got ${rawArgs.length}.`,
      ],
    };
  }

  const errors: string[] = [];
  const validatedArgs: ValidatedArg[] = [];
  const args: string[] = [];
  const redactedArgs: string[] = [];
  const lastSpec = spec.args[spec.args.length - 1];

  for (let i = 0; i < rawArgs.length; i += 1) {
    const rawValue = rawArgs[i];
    const positionalSpec: ArgSpec | undefined =
      spec.args[i] ?? (lastSpec?.variadic ? lastSpec : undefined);

    if (!positionalSpec) {
      errors.push(`Unexpected argument at position ${i + 1}.`);
      continue;
    }

    // HestiaCP CLI scripts use empty string '' as an explicit placeholder for omitted optional positional arguments.
    if (rawValue === '' && !positionalSpec.required) {
      args.push('');
      redactedArgs.push('');
      validatedArgs.push({
        spec: positionalSpec,
        rawValue: '',
        redactedValue: '',
        isSecret: false,
      });
      continue;
    }

    const result = validateArgValue(positionalSpec.type, rawValue);
    if (!result.ok) {
      errors.push(
        `Argument #${i + 1} (${positionalSpec.name}, type=${positionalSpec.type}): ${result.error}`,
      );
      continue;
    }

    const isSecret = positionalSpec.type === 'secret';
    const redactedValue = isSecret ? REDACTED_MARKER : result.value;

    args.push(result.value);
    redactedArgs.push(redactedValue);
    validatedArgs.push({
      spec: positionalSpec,
      rawValue: result.value,
      redactedValue,
      isSecret,
    });
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    args,
    validatedArgs,
    redactedArgs,
  };
}
