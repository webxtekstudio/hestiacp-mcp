import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export const DEFAULT_CONFIRMATION_TTL_MS = 300_000;
export const DEFAULT_MAX_PENDING_CONFIRMATIONS = 512;

export interface OperationBinding {
  readonly targetId: string;
  readonly commandName: string;
  readonly risk: 'destructive' | 'system';
  readonly args: readonly string[];
}

export interface IssuedConfirmationToken {
  readonly token: string;
  readonly expiresAt: number;
}

export type ConfirmationVerifyResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly reason: string };

interface StoredEntry {
  readonly kind: 'token' | 'elicit';
  readonly digest: string;
  readonly expiresAt: number;
}

export interface ConfirmationManagerOptions {
  readonly ttlMs?: number;
  readonly maxEntries?: number;
  readonly now?: () => number;
}

function computeOperationDigest(binding: OperationBinding): string {
  const canonical = JSON.stringify([
    binding.targetId,
    binding.commandName,
    binding.risk,
    binding.args,
  ]);
  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}

/**
 * Mints and verifies single-use, time-bounded, operation-bound confirmation tokens
 * and HMAC-sealed MCP elicitation requestState values.
 */
export class ConfirmationManager {
  private readonly secretKey: Buffer;
  private readonly ttlMs: number;
  private readonly maxEntries: number;
  private readonly now: () => number;
  private readonly pending = new Map<string, StoredEntry>();

  constructor(options: ConfirmationManagerOptions = {}) {
    this.secretKey = randomBytes(32);
    this.ttlMs = options.ttlMs ?? DEFAULT_CONFIRMATION_TTL_MS;
    this.maxEntries = options.maxEntries ?? DEFAULT_MAX_PENDING_CONFIRMATIONS;
    this.now = options.now ?? (() => Date.now());
  }

  get pendingCount(): number {
    return this.pending.size;
  }

  issueToken(binding: OperationBinding): IssuedConfirmationToken {
    return this.issueInternal('token', binding);
  }

  consumeToken(token: string, expectedBinding: OperationBinding): ConfirmationVerifyResult {
    return this.consumeInternal('token', token, expectedBinding);
  }

  sealElicitationState(binding: OperationBinding): string {
    return this.issueInternal('elicit', binding).token;
  }

  verifyAndConsumeElicitationState(
    state: string | undefined,
    expectedBinding: OperationBinding,
  ): ConfirmationVerifyResult {
    if (typeof state !== 'string' || state.length === 0) {
      return { ok: false, reason: 'Missing elicitation requestState.' };
    }
    return this.consumeInternal('elicit', state, expectedBinding);
  }

  private sign(kind: 'token' | 'elicit', nonce: string, expiresAt: number, digest: string): Buffer {
    return createHmac('sha256', this.secretKey)
      .update(`${kind}:${nonce}:${expiresAt}:${digest}`, 'utf8')
      .digest();
  }

  private evictIfNeeded(currentTime: number): void {
    for (const [key, entry] of this.pending.entries()) {
      if (currentTime > entry.expiresAt) {
        this.pending.delete(key);
      }
    }
    while (this.pending.size >= this.maxEntries) {
      let evictionKey: string | undefined;
      for (const [key, entry] of this.pending.entries()) {
        if (entry.kind === 'token') {
          evictionKey = key;
          break;
        }
      }
      if (evictionKey === undefined) {
        evictionKey = this.pending.keys().next().value;
      }
      if (evictionKey === undefined) {
        break;
      }
      this.pending.delete(evictionKey);
    }
  }

  private issueInternal(
    kind: 'token' | 'elicit',
    binding: OperationBinding,
  ): IssuedConfirmationToken {
    const currentTime = this.now();
    this.evictIfNeeded(currentTime);

    const nonce = randomBytes(16).toString('hex');
    const expiresAt = currentTime + this.ttlMs;
    const digest = computeOperationDigest(binding);
    const sig = this.sign(kind, nonce, expiresAt, digest).toString('hex');

    this.pending.set(`${kind}:${nonce}`, {
      kind,
      digest,
      expiresAt,
    });

    return {
      token: `${nonce}.${expiresAt}.${sig}`,
      expiresAt,
    };
  }

  private consumeInternal(
    kind: 'token' | 'elicit',
    rawToken: string,
    expectedBinding: OperationBinding,
  ): ConfirmationVerifyResult {
    const parts = rawToken.trim().split('.');
    if (parts.length !== 3) {
      return { ok: false, reason: 'Malformed confirmation token.' };
    }

    const [nonce, expiresRaw, sigHex] = parts;
    if (
      !nonce ||
      !/^[a-f0-9]{32}$/.test(nonce) ||
      !expiresRaw ||
      !/^[0-9]+$/.test(expiresRaw) ||
      !sigHex ||
      !/^[a-f0-9]{64}$/.test(sigHex)
    ) {
      return { ok: false, reason: 'Malformed confirmation token.' };
    }

    const expiresAt = Number(expiresRaw);
    const currentTime = this.now();
    if (!Number.isSafeInteger(expiresAt) || currentTime > expiresAt) {
      this.pending.delete(`${kind}:${nonce}`);
      return { ok: false, reason: 'Confirmation token has expired. Request a new preview.' };
    }

    const expectedDigest = computeOperationDigest(expectedBinding);
    const expectedSig = this.sign(kind, nonce, expiresAt, expectedDigest);
    const providedSig = Buffer.from(sigHex, 'hex');

    if (providedSig.length !== expectedSig.length || !timingSafeEqual(providedSig, expectedSig)) {
      return {
        ok: false,
        reason: 'Confirmation token signature or operation binding mismatch.',
      };
    }

    const storageKey = `${kind}:${nonce}`;
    const stored = this.pending.get(storageKey);
    if (!stored || stored.kind !== kind || stored.digest !== expectedDigest) {
      return {
        ok: false,
        reason: 'Confirmation token is unknown or has already been consumed.',
      };
    }

    // Consume atomically after all checks succeed so single-use replay fails.
    this.pending.delete(storageKey);
    return { ok: true };
  }
}
