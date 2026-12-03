import type { TargetConfig } from '../config/env.js';

export const REDACTED_MARKER = '[REDACTED]';

const PEM_BLOCK_PATTERN =
  /-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----/g;

const AUTH_HEADER_PATTERN =
  /(\bAuthorization\s*:\s*)(?:Bearer|Basic|Token)\s+[^\r\n]+/gi;

const BEARER_TOKEN_PATTERN = /\b(Bearer\s+)[A-Za-z0-9._~+/=-]{6,}/gi;

const KV_SECRET_PATTERN =
  /(\b(?:access_key|secret_key|secretKey|accessKey|password|passwd|api_key|apiKey|token|hash)\s*=\s*)([^&\s"']+)/gi;

const JSON_SECRET_PATTERN =
  /("(?:access_key|secret_key|secretKey|accessKey|password|passwd|api_key|apiKey|token|hash)"\s*:\s*")((?:\\.|[^"\\])*)(")/gi;

function collectSecretVariants(extraSecrets: readonly string[] | undefined): string[] {
  if (!extraSecrets || extraSecrets.length === 0) {
    return [];
  }

  const variants = new Set<string>();
  for (const raw of extraSecrets) {
    if (typeof raw !== 'string') continue;
    if (raw.length < 3) continue;
    variants.add(raw);
    try {
      const encoded = encodeURIComponent(raw);
      if (encoded.length >= 3 && encoded !== raw) {
        variants.add(encoded);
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
  output = output.replace(AUTH_HEADER_PATTERN, `$1${REDACTED_MARKER}`);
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
    const base = redactText(err.message || err.name, extraSecrets);
    if (err.cause !== undefined) {
      const causeText =
        err.cause instanceof Error ? err.cause.message : String(err.cause);
      const redactedCause = redactText(causeText, extraSecrets);
      if (redactedCause.length > 0 && redactedCause !== base) {
        return `${base} (${redactedCause})`;
      }
    }
    return base;
  }

  return redactText(String(err), extraSecrets);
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
