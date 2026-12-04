import { isIPv6 } from 'node:net';
import { z } from 'zod';
import {
  type CatalogArgValidatorName,
  getCommandArgValidatorOverride,
} from '../catalog/overrides.js';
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

export const DUMP_FILE_BASENAME_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/;
export const DUMP_COMPRESSION_VALUES = [
  'gzip',
  'zstd',
  'bzip2',
  'xz',
  '1',
  '2',
  '3',
  '4',
  '5',
  '6',
  '7',
  '8',
  '9',
] as const;
export const PROXY_EXTENSIONS_REGEX = /^[a-zA-Z0-9]+(?:,[a-zA-Z0-9]+)*$/;
export const MAIL_LOCAL_PART_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,127}$/;
export const TEMPLATE_OR_PACKAGE_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/;
export const BACKUP_ARCHIVE_NAME_REGEX =
  /^[a-zA-Z0-9][a-zA-Z0-9._-]{2,127}\.tar(?:\.(?:gz|zst|bz2|xz))?$/;
export const RESTORE_UDIR_REGEX =
  /^[a-zA-Z0-9][a-zA-Z0-9._-]*(?:,[a-zA-Z0-9][a-zA-Z0-9._-]*)*$/;
const REDIRECT_FORBIDDEN_CHARS_REGEX = /[\s;{}'"`\\#$()|<>]/;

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

export function isValidDumpFileBasename(value: string): boolean {
  return (
    isSafeBaseString(value) &&
    DUMP_FILE_BASENAME_REGEX.test(value) &&
    !value.includes('..')
  );
}

export function isValidRedirectTarget(value: string): boolean {
  if (!isSafeBaseString(value) || value.length > 255) {
    return false;
  }
  if (REDIRECT_FORBIDDEN_CHARS_REGEX.test(value) || value.includes('..')) {
    return false;
  }
  if (isValidDomain(value, false)) {
    return true;
  }
  if (/^https?:\/\//i.test(value)) {
    try {
      const parsed = new URL(value);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return false;
      }
      if (parsed.username !== '' || parsed.password !== '') {
        return false;
      }
      const host = parsed.hostname;
      if (host.startsWith('[') && host.endsWith(']')) {
        return isIPv6(host.slice(1, -1));
      }
      return isValidCanonicalIpv4(host) || isValidDomain(host, false);
    } catch {
      return false;
    }
  }
  return false;
}

export function isValidProxyExtensions(value: string): boolean {
  return (
    isSafeBaseString(value) &&
    value.length <= 512 &&
    PROXY_EXTENSIONS_REGEX.test(value)
  );
}

export function isValidMailAccount(value: string): boolean {
  return (
    isSafeBaseString(value) &&
    value.length <= 128 &&
    MAIL_LOCAL_PART_REGEX.test(value) &&
    !value.endsWith('.') &&
    !value.includes('..')
  );
}

export function isValidMailAlias(value: string): boolean {
  if (!isSafeBaseString(value) || value.length > 128) {
    return false;
  }
  const atIndex = value.indexOf('@');
  if (atIndex === -1) {
    return isValidMailAccount(value);
  }
  if (atIndex === 0 || atIndex !== value.lastIndexOf('@')) {
    return false;
  }
  const local = value.slice(0, atIndex);
  const domain = value.slice(atIndex + 1);
  return isValidMailAccount(local) && isValidDomain(domain, false);
}

export function isValidTemplateOrPackageName(value: string): boolean {
  return (
    isSafeBaseString(value) &&
    value.length <= 128 &&
    TEMPLATE_OR_PACKAGE_REGEX.test(value) &&
    !value.includes('..')
  );
}

export function isValidBackupArchiveName(value: string): boolean {
  return (
    isSafeBaseString(value) &&
    value.length <= 128 &&
    BACKUP_ARCHIVE_NAME_REGEX.test(value) &&
    !value.includes('..')
  );
}

export function isValidRestoreUdir(value: string): boolean {
  return (
    isSafeBaseString(value) &&
    value.length <= 255 &&
    RESTORE_UDIR_REGEX.test(value) &&
    !value.includes('..')
  );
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

export const dumpFileSchema = baseSafeStringSchema.refine(
  (val) => isValidDumpFileBasename(val),
  { message: 'Database dump file must be a safe basename without "/", "..", or leading "."/"-".' },
);

export const dumpCompressionSchema = baseSafeStringSchema.pipe(z.enum(DUMP_COMPRESSION_VALUES));

export const redirectTargetSchema = baseSafeStringSchema
  .max(255, 'Redirect target exceeds maximum length of 255.')
  .refine((val) => isValidRedirectTarget(val), {
    message:
      'Redirect target must be a valid domain or http(s):// URL without whitespace, quotes, or config metacharacters.',
  });

export const proxyExtensionsSchema = baseSafeStringSchema
  .max(512, 'Proxy extensions exceed maximum length of 512.')
  .refine((val) => isValidProxyExtensions(val), {
    message: 'Proxy extensions must be a comma-separated list of alphanumeric extension tokens.',
  });

export const mailAccountSchema = baseSafeStringSchema
  .max(128, 'Mail account exceeds maximum length of 128.')
  .refine((val) => isValidMailAccount(val), {
    message:
      'Invalid mailbox local-part (disallows "/", ":", ",", "*", "..", and leading "." or "-").',
  });

export const mailAliasSchema = baseSafeStringSchema
  .max(128, 'Mail alias exceeds maximum length of 128.')
  .refine((val) => isValidMailAlias(val), {
    message:
      'Invalid mail alias (must be a safe local-part or email without "/", ":", ",", "*", "..", or leading "."/"-").',
  });

export const templateOrPackageSchema = baseSafeStringSchema
  .max(128, 'Template or package name exceeds maximum length of 128.')
  .refine((val) => isValidTemplateOrPackageName(val), {
    message:
      'Invalid template or package name (must start with [a-zA-Z0-9] and omit "/", ":", ",", "*", "..").',
  });

export const backupArchiveSchema = baseSafeStringSchema
  .max(128, 'Backup archive filename exceeds maximum length of 128.')
  .refine((val) => isValidBackupArchiveName(val), {
    message:
      'backup must be a valid HestiaCP archive filename (e.g., admin.2026-12-03_01-00-00.tar) without slashes, leading "."/"-", or "..".',
  });

export const restoreUdirSchema = baseSafeStringSchema
  .max(255, 'udir exceeds maximum length of 255.')
  .refine((val) => isValidRestoreUdir(val), {
    message:
      'udir must be "yes", "no", or safe relative directory names without leading "/", "..", whitespace, or control characters.',
  });

export const CATALOG_ARG_VALIDATORS: Readonly<Record<CatalogArgValidatorName, z.ZodType<string>>> = {
  dumpFile: dumpFileSchema,
  dumpCompression: dumpCompressionSchema,
  redirectTarget: redirectTargetSchema,
  proxyExtensions: proxyExtensionsSchema,
  mailAccount: mailAccountSchema,
  mailAlias: mailAliasSchema,
  templateOrPackage: templateOrPackageSchema,
  backupArchive: backupArchiveSchema,
  restoreUdir: restoreUdirSchema,
};

const GLOBAL_ARG_NAME_VALIDATORS: Readonly<Record<string, CatalogArgValidatorName>> = {
  ACCOUNT: 'mailAccount',
  TEMPLATE: 'templateOrPackage',
  PACKAGE: 'templateOrPackage',
  NEW_PACKAGE: 'templateOrPackage',
  OLD_NAME: 'templateOrPackage',
  NEW_NAME: 'templateOrPackage',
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

    const strictRule =
      getCommandArgValidatorOverride(spec.name, positionalSpec.name) ??
      GLOBAL_ARG_NAME_VALIDATORS[positionalSpec.name.toUpperCase()];
    if (strictRule) {
      const strictParsed = CATALOG_ARG_VALIDATORS[strictRule].safeParse(result.value);
      if (!strictParsed.success) {
        const msg =
          strictParsed.error.issues[0]?.message ?? `Invalid ${strictRule} argument.`;
        errors.push(
          `Argument #${i + 1} (${positionalSpec.name}, rule=${strictRule}): ${msg}`,
        );
        continue;
      }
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
