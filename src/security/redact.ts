import type { CallToolResult } from '@modelcontextprotocol/server';
import type { TargetConfig } from '../config/env.js';

export const REDACTED_MARKER = '[REDACTED]';

const PEM_BLOCK_PATTERN =
  /-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----/g;

const AUTH_HEADER_PATTERN =
  /(\bAuthorization"?[ \t]*:[ \t]*"?)(?:Bearer|Basic|Token)[ \t]+[^"\r\n]+("?)/gi;

const BEARER_TOKEN_PATTERN = /\b(Bearer\s+)[A-Za-z0-9._~+/=-]{6,}/gi;

const OTPAUTH_PATTERN = /\botpauth:\/\/[^\s"']+/gi;

const SECRET_KEY_NAMES =
  'access_key|secret_key|secretKey|accessKey|secret_access_key|secretAccessKey|server_smtp_passwd|phpmyadmin_key|password|passwd|api_key|apiKey|auth_key|cookie_secret|private_?key|secret|token|hash|md5|salt|rkey|twofa|qrcode';

const KV_SECRET_PATTERN = new RegExp(
  `(\\b(?:${SECRET_KEY_NAMES})[ \\t]*[:=][ \\t]*)(?:"(?:\\\\.|[^"\\\\])*"|'(?:\\\\.|[^'\\\\])*'|[^&\\s"']+)`,
  'gi',
);

const JSON_SECRET_PATTERN = new RegExp(
  `("(?:${SECRET_KEY_NAMES}|authorization)"\\s*:\\s*")((?:\\\\.|[^"\\\\])*)(")`,
  'gi',
);

function collectSecretVariants(extraSecrets: readonly string[] | undefined): string[] {
  if (!extraSecrets || extraSecrets.length === 0) {
    return [];
  }

  const variants = new Set<string>();
  const addVariant = (candidate: string) => {
    if (candidate.length >= 3) {
      variants.add(candidate);
    }
  };

  for (const raw of extraSecrets) {
    if (typeof raw !== 'string') continue;
    if (raw.length < 3) continue;
    addVariant(raw);
    try {
      const encoded = encodeURIComponent(raw);
      if (encoded !== raw) {
        addVariant(encoded);
      }
      const formEncoded = new URLSearchParams({ v: raw }).toString().slice(2);
      if (formEncoded !== raw) {
        addVariant(formEncoded);
      }
      const jsonEscaped = JSON.stringify(raw).slice(1, -1);
      if (jsonEscaped !== raw) {
        addVariant(jsonEscaped);
      }
    } catch {
      // Ignore malformed surrogate sequences.
    }
  }

  return [...variants].sort((a, b) => b.length - a.length);
}

/**
 * Redacts explicit secret values and common credential patterns from text.
 */
export function redactText(
  text: string,
  extraSecrets: readonly string[] = [],
): string {
  if (text.length === 0) {
    return text;
  }

  let output = text;

  for (const secret of collectSecretVariants(extraSecrets)) {
    output = output.replaceAll(secret, REDACTED_MARKER);
  }

  output = output.replace(PEM_BLOCK_PATTERN, REDACTED_MARKER);
  output = output.replace(OTPAUTH_PATTERN, REDACTED_MARKER);
  output = output.replace(AUTH_HEADER_PATTERN, `$1${REDACTED_MARKER}$2`);
  output = output.replace(BEARER_TOKEN_PATTERN, `$1${REDACTED_MARKER}`);
  output = output.replace(KV_SECRET_PATTERN, `$1${REDACTED_MARKER}`);
  output = output.replace(JSON_SECRET_PATTERN, `$1${REDACTED_MARKER}$3`);

  return output;
}

/**
 * Converts an unknown error into a secret-redacted message string.
 */
export function redactError(
  err: unknown,
  extraSecrets: readonly string[] = [],
): string {
  if (err instanceof Error) {
    const parts = [redactText(err.message || err.name, extraSecrets)];
    let current: unknown = err.cause;
    let depth = 0;
    while (current !== undefined && depth < 5) {
      const causeText = current instanceof Error ? current.message || current.name : String(current);
      const redactedCause = redactText(causeText, extraSecrets);
      if (redactedCause.length > 0 && !parts.includes(redactedCause)) {
        parts.push(redactedCause);
      }
      current = current instanceof Error ? current.cause : undefined;
      depth += 1;
    }
    if (parts.length === 1) {
      return parts[0]!;
    }
    return `${parts[0]!} (${parts.slice(1).join('; ')})`;
  }

  return redactText(String(err), extraSecrets);
}

const PRIVATE_KEY_FIELD_REGEX = /^(?:key|private_?key)$/i;
const JSON_KEY_FIELD_REGEX = /("(?:KEY|PRIVATE_?KEY)"\s*:\s*")((?:\\.|[^"\\])*)(")/gi;
const LINE_KEY_FIELD_REGEX = /^([ \t]*(?:KEY|PRIVATE_?KEY)[ \t]*[:=][ \t]*)(.+)$/gim;

function redactPrivateKeyFieldsInValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => redactPrivateKeyFieldsInValue(item));
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      if (PRIVATE_KEY_FIELD_REGEX.test(k)) {
        out[k] = typeof v === 'string' && v.length === 0 ? '' : REDACTED_MARKER;
      } else {
        out[k] = redactPrivateKeyFieldsInValue(v);
      }
    }
    return out;
  }
  return value;
}

function redactPrivateKeyText(text: string): string {
  return text
    .replace(JSON_KEY_FIELD_REGEX, (_match, prefix: string, val: string, suffix: string) =>
      val.length === 0 ? `${prefix}${suffix}` : `${prefix}${REDACTED_MARKER}${suffix}`,
    )
    .replace(LINE_KEY_FIELD_REGEX, `$1${REDACTED_MARKER}`);
}

/**
 * Scrubs KEY and PRIVATE_KEY fields from SSL domain inspection CallToolResults
 * across both curated SSL tools and meta read surfaces.
 */
export function scrubSslResultPrivateKeys(result: CallToolResult): CallToolResult {
  const structured =
    result.structuredContent && typeof result.structuredContent === 'object'
      ? (result.structuredContent as Record<string, unknown>)
      : undefined;
  const nextStructured = structured
    ? {
        ...structured,
        ...(structured['data'] !== undefined
          ? { data: redactPrivateKeyFieldsInValue(structured['data']) }
          : {}),
        ...(typeof structured['rawOutput'] === 'string'
          ? { rawOutput: redactPrivateKeyText(structured['rawOutput']) }
          : {}),
      }
    : undefined;

  const nextContent = result.content.map((item) => {
    if (item.type === 'text') {
      return {
        ...item,
        text: redactPrivateKeyText(item.text),
      };
    }
    return item;
  });

  return {
    ...result,
    content: nextContent,
    ...(nextStructured !== undefined ? { structuredContent: nextStructured } : {}),
  };
}

/**
 * Collects credential strings configured on a target for output redaction.
 */
export function collectTargetSecrets(target: TargetConfig): string[] {
  if (target.transport === 'api') {
    return [target.accessKey, target.secretKey];
  }
  return [];
}
