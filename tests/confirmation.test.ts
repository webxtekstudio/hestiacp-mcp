import { describe, expect, it } from 'vitest';
import { ConfirmationManager, type OperationBinding } from '../src/security/confirmation.js';

const DELETE_WEB_BINDING: OperationBinding = {
  targetId: 'default',
  commandName: 'v-delete-web-domain',
  risk: 'destructive',
  args: ['opsuser', 'site.example.test'],
};

describe('ConfirmationManager', () => {
  it('issues and consumes single-use HMAC tokens bound to exact operation details', () => {
    let clock = 1_000_000;
    const manager = new ConfirmationManager({ ttlMs: 300_000, now: () => clock });

    const issued = manager.issueToken(DELETE_WEB_BINDING);
    expect(issued.token).toMatch(/^[a-f0-9]{32}\.[0-9]+\.[a-f0-9]{64}$/);
    expect(issued.expiresAt).toBe(1_300_000);
    expect(manager.pendingCount).toBe(1);

    const ok = manager.consumeToken(issued.token, DELETE_WEB_BINDING);
    expect(ok).toEqual({ ok: true });
    expect(manager.pendingCount).toBe(0);

    // Replay of consumed token must fail.
    const replay = manager.consumeToken(issued.token, DELETE_WEB_BINDING);
    expect(replay.ok).toBe(false);
  });

  it('rejects mismatched args, commands, targets, and forged signatures without consuming valid token', () => {
    const manager = new ConfirmationManager();
    const issued = manager.issueToken(DELETE_WEB_BINDING);

    expect(
      manager.consumeToken(issued.token, {
        ...DELETE_WEB_BINDING,
        args: ['opsuser', 'other.example.test'],
      }).ok,
    ).toBe(false);

    expect(
      manager.consumeToken(issued.token, {
        ...DELETE_WEB_BINDING,
        targetId: 'staging',
      }).ok,
    ).toBe(false);

    expect(
      manager.consumeToken(issued.token, {
        ...DELETE_WEB_BINDING,
        commandName: 'v-delete-dns-domain',
      }).ok,
    ).toBe(false);

    const [nonce, exp, sig] = issued.token.split('.');
    const flipped = `${nonce}.${exp}.${sig?.slice(0, -1)}${sig?.endsWith('0') ? '1' : '0'}`;
    expect(manager.consumeToken(flipped, DELETE_WEB_BINDING).ok).toBe(false);
    expect(manager.consumeToken('malformed-token', DELETE_WEB_BINDING).ok).toBe(false);

    // Original valid token still succeeds once.
    expect(manager.consumeToken(issued.token, DELETE_WEB_BINDING).ok).toBe(true);
  });

  it('expires tokens after TTL and bounds pending map capacity', () => {
    let clock = 5_000;
    const manager = new ConfirmationManager({ ttlMs: 1_000, maxEntries: 3, now: () => clock });

    const expired = manager.issueToken(DELETE_WEB_BINDING);
    clock = 6_001;
    expect(manager.consumeToken(expired.token, DELETE_WEB_BINDING)).toEqual({
      ok: false,
      reason: 'Confirmation token has expired. Request a new preview.',
    });

    const t1 = manager.issueToken(DELETE_WEB_BINDING);
    const t2 = manager.issueToken({ ...DELETE_WEB_BINDING, args: ['u1', 'a.test'] });
    const t3 = manager.issueToken({ ...DELETE_WEB_BINDING, args: ['u2', 'b.test'] });
    const t4 = manager.issueToken({ ...DELETE_WEB_BINDING, args: ['u3', 'c.test'] });

    expect(manager.pendingCount).toBe(3);
    // Oldest entry t1 was evicted when t4 exceeded maxEntries=3.
    expect(manager.consumeToken(t1.token, DELETE_WEB_BINDING).ok).toBe(false);
    expect(manager.consumeToken(t2.token, { ...DELETE_WEB_BINDING, args: ['u1', 'a.test'] }).ok).toBe(true);
    expect(manager.consumeToken(t3.token, { ...DELETE_WEB_BINDING, args: ['u2', 'b.test'] }).ok).toBe(true);
    expect(manager.consumeToken(t4.token, { ...DELETE_WEB_BINDING, args: ['u3', 'c.test'] }).ok).toBe(true);
  });

  it('seals and consumes elicitation requestState bound to the exact operation', () => {
    let clock = 10_000;
    const manager = new ConfirmationManager({ ttlMs: 60_000, now: () => clock });

    const state = manager.sealElicitationState(DELETE_WEB_BINDING);
    expect(manager.verifyAndConsumeElicitationState(undefined, DELETE_WEB_BINDING).ok).toBe(false);
    expect(
      manager.verifyAndConsumeElicitationState(state, {
        ...DELETE_WEB_BINDING,
        args: ['opsuser', 'tampered.test'],
      }).ok,
    ).toBe(false);

    expect(manager.verifyAndConsumeElicitationState(state, DELETE_WEB_BINDING)).toEqual({ ok: true });
    // Single-use replay fails.
    expect(manager.verifyAndConsumeElicitationState(state, DELETE_WEB_BINDING).ok).toBe(false);

    const expState = manager.sealElicitationState(DELETE_WEB_BINDING);
    clock = 75_000;
    expect(manager.verifyAndConsumeElicitationState(expState, DELETE_WEB_BINDING).ok).toBe(false);
  });
});
