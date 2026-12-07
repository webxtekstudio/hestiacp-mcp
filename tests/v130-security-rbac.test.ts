import {
  chmodSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { McpServer, type CallToolResult } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { VERIFIED_HESTIA_VERSION } from '../src/catalog/query.js';
import { getHestiaExitCode } from '../src/catalog/exit-codes.js';
import { formatStartupConfigError, loadEnvConfig, type SshTargetConfig } from '../src/config/env.js';
import { resolveModePolicy } from '../src/config/modes.js';
import { loadServersFile } from '../src/config/servers-file.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import {
  AuditLogger,
  computeArgsHash,
  GENESIS_AUDIT_HASH,
  verifyAuditLogChain,
  verifyAuditLogSegments,
} from '../src/security/audit-log.js';
import {
  ConfirmationManager,
  DEFAULT_MAX_PENDING_CONFIRMATIONS,
  type OperationBinding,
} from '../src/security/confirmation.js';
import { evaluateAndValidateInvocation } from '../src/security/policy.js';
import { posixQuote } from '../src/security/posix-quote.js';
import { REDACTED_MARKER, redactText } from '../src/security/redact.js';
import type { TargetPolicy } from '../src/security/types.js';
import { validateArgValue } from '../src/security/validators.js';
import { createHestiaExecutor } from '../src/tools/executor.js';
import { registerForensicsTools } from '../src/tools/forensics.js';
import { registerHostProUltraMutationTools } from '../src/tools/host/pro-ultra-ops.js';
import { safeJsonParse, safeJsonParseStrict } from '../src/tools/shared.js';
import { SshHestiaTransport, type SshCommandRunner } from '../src/transport/ssh-transport.js';
import { buildSshArgv } from '../src/transport/ssh/command-builders.js';
import {
  buildHostMutationCommand,
  validateToolkitGitRef,
} from '../src/transport/ssh/host-commands.js';
import {
  MAX_SEMAPHORE_ACQUIRE_TIMEOUT_MS,
  runWithSshRetryPolicy,
  SshConcurrencySemaphore,
} from '../src/transport/ssh/semaphore.js';
import type { ExecutionResult, HestiaTransport } from '../src/transport/types.js';

function makePolicy(overrides: Partial<TargetPolicy> = {}): TargetPolicy {
  return {
    allowWrite: false,
    allowDestructive: false,
    allowSystem: false,
    allowNonInteractiveConfirm: false,
    allowUnverifiedVersion: false,
    allowInsecureHttp: false,
    timeoutMs: 30_000,
    longRunningTimeoutMs: 300_000,
    maxOutputBytes: 1_048_576,
    ...overrides,
  };
}

function makeSshTarget(overrides: Partial<SshTargetConfig> = {}): SshTargetConfig {
  return {
    id: 'default',
    transport: 'ssh',
    host: 'panel.example.test',
    port: 22,
    user: 'opsuser',
    sshExecMode: 'sudo',
    strictHostKeyChecking: 'yes',
    binDir: '/usr/local/hestia/bin',
    expectedVersion: '1.10.10',
    policy: makePolicy(),
    ...overrides,
  };
}

/** Deterministic xorshift32 PRNG for reproducible property/fuzz tests. */
function makePrng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return (state >>> 0) / 0x1_0000_0000;
  };
}

function unquotePosixWord(quoted: string): string {
  let i = 0;
  let out = '';
  let inSingle = false;
  while (i < quoted.length) {
    const ch = quoted[i]!;
    if (inSingle) {
      if (ch === "'") {
        inSingle = false;
      } else {
        out += ch;
      }
      i += 1;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      i += 1;
      continue;
    }
    if (ch === '\\' && i + 1 < quoted.length) {
      out += quoted[i + 1]!;
      i += 2;
      continue;
    }
    throw new Error(`Unexpected unquoted character "${ch}" in ${quoted}`);
  }
  if (inSingle) {
    throw new Error(`Unterminated single quote in ${quoted}`);
  }
  return out;
}

describe('v1.3.0 security, RBAC scoping, resilience, and fuzz checks', () => {
  const tempDirs: string[] = [];
  const prevToolkitRef = process.env.HESTIACP_TOOLKIT_GIT_REF;

  afterEach(() => {
    if (prevToolkitRef === undefined) {
      delete process.env.HESTIACP_TOOLKIT_GIT_REF;
    } else {
      process.env.HESTIACP_TOOLKIT_GIT_REF = prevToolkitRef;
    }
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop();
      if (dir) {
        rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  function makeTempDir(prefix = 'hestia-v130-'): string {
    const dir = mkdtempSync(path.join(tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  describe('1. HestiaExecutor confirmations, logBridge, and SSL private key scrubbing', () => {
    it('exposes shared confirmations, emits sanitized logBridge events, and scrubs v-list-sys-hestia-ssl', async () => {
      const sharedConfirmations = new ConfirmationManager();
      const target = {
        id: 'api-1',
        transport: 'api' as const,
        apiUrl: 'https://panel.example.test:8083',
        accessKey: 'AK_EXEC_SECRET_999',
        secretKey: 'SK_EXEC_SECRET_888',
        expectedVersion: '1.10.10',
        policy: makePolicy({ allowWrite: true }),
      };
      const registry = TargetRegistry.fromTargets(target.policy, [target]);

      let mode: 'ssl' | 'nonzero' | 'throw' = 'ssl';
      const transport: HestiaTransport = {
        kind: 'api',
        targetId: target.id,
        async detectVersion() {
          return '1.10.10';
        },
        async execute(req): Promise<ExecutionResult> {
          if (mode === 'throw') {
            throw new Error(`Boom with ${target.secretKey}`);
          }
          if (mode === 'nonzero') {
            return {
              ok: false,
              transport: 'api',
              targetId: req.targetId,
              command: req.command.name,
              exitCode: 4,
              exitCodeInfo: getHestiaExitCode(4),
              stdout: '',
              stderr: `denied with ${target.accessKey}`,
              truncated: false,
              durationMs: 5,
            };
          }
          return {
            ok: true,
            transport: 'api',
            targetId: req.targetId,
            command: req.command.name,
            exitCode: 0,
            exitCodeInfo: getHestiaExitCode(0),
            stdout: JSON.stringify({
              CRT: '-----BEGIN CERTIFICATE-----\nCERT_DATA\n-----END CERTIFICATE-----',
              SUBJECT: 'panel.example.test',
              KEY: 'RAW_PANEL_PRIVATE_KEY_SECRET',
              PRIVATE_KEY: '-----BEGIN PRIVATE KEY-----\nPEM_PANEL_KEY\n-----END PRIVATE KEY-----',
            }),
            stderr: '',
            truncated: false,
            durationMs: 3,
          };
        },
      };

      const logEvents: Array<{ level: string; logger: string; data: unknown }> = [];
      const executor = createHestiaExecutor({
        registry,
        transportFactory: () => transport,
        confirmationManager: sharedConfirmations,
        logBridge: {
          log(level, logger, data) {
            logEvents.push({ level, logger, data });
          },
        },
      });

      expect(executor.confirmations).toBe(sharedConfirmations);

      // v-list-sys-hestia-ssl must scrub KEY and PRIVATE_KEY
      const sslRes = await executor.execute({
        commandName: 'v-list-sys-hestia-ssl',
        rawArgs: ['json'],
      });
      const sslText = JSON.stringify(sslRes);
      expect(sslText).not.toContain('RAW_PANEL_PRIVATE_KEY_SECRET');
      expect(sslText).not.toContain('PEM_PANEL_KEY');
      expect(sslText).toContain('panel.example.test');
      expect(sslText).toContain(REDACTED_MARKER);
      expect(logEvents).toHaveLength(0);

      // Policy denial emits warning log event
      await executor.execute({
        commandName: 'v-delete-user',
        rawArgs: ['alice'],
      });
      expect(logEvents).toHaveLength(1);
      expect(logEvents[0]?.level).toBe('warning');
      expect(logEvents[0]?.logger).toBe('hestiacp-mcp.policy');

      // Non-zero command exit emits warning log event
      mode = 'nonzero';
      await executor.execute({
        commandName: 'v-list-users',
        rawArgs: ['json'],
      });
      expect(logEvents).toHaveLength(2);
      expect(logEvents[1]?.level).toBe('warning');

      // Transport exception emits error log event with secrets redacted
      mode = 'throw';
      await executor.execute({
        commandName: 'v-list-users',
        rawArgs: ['json'],
      });
      expect(logEvents).toHaveLength(3);
      expect(logEvents[2]?.level).toBe('error');
      const serializedErrorLog = JSON.stringify(logEvents[2]?.data);
      expect(serializedErrorLog).not.toContain(target.secretKey);
      expect(serializedErrorLog).not.toContain(target.accessKey);
      expect(serializedErrorLog).toContain(REDACTED_MARKER);

      // setLogBridge replaces active bridge cleanly and swallows throwing bridges
      const nextLogs: unknown[] = [];
      executor.setLogBridge?.({
        log(_level, _logger, data) {
          nextLogs.push(data);
          throw new Error('bridge failure should not propagate');
        },
      });
      const resAfterThrowBridge = await executor.execute({
        commandName: 'v-list-users',
        rawArgs: ['json'],
      });
      expect('isError' in resAfterThrowBridge && resAfterThrowBridge.isError).toBe(true);
      expect(nextLogs).toHaveLength(1);

      await executor.close();
    });
  });

  describe('2. Per-user / per-domain RBAC scoping', () => {
    it('parses RBAC scope vars from env and servers.json and enforces SCOPE_DENIED', async () => {
      const envCfg = loadEnvConfig({
        HESTIACP_MODE: 'pro',
        HESTIACP_ALLOWED_USERS: 'alice, bob',
        HESTIACP_DENIED_USERS: 'bob, root',
        HESTIACP_ALLOWED_DOMAINS: 'example.com, *.staging.test',
        HESTIACP_PROTECT_ADMIN: 'true',
      });
      expect(envCfg.defaultPolicy.allowedUsers).toEqual(['alice', 'bob']);
      expect(envCfg.defaultPolicy.deniedUsers).toEqual(['bob', 'root']);
      expect(envCfg.defaultPolicy.allowedDomains).toEqual(['example.com', '*.staging.test']);
      expect(envCfg.defaultPolicy.protectAdminUser).toBe(true);

      expect(() => loadEnvConfig({ HESTIACP_ALLOWED_USERS: ',,,' })).toThrow();
      expect(() => loadEnvConfig({ HESTIACP_ALLOWED_USERS: '../bad' })).toThrow();
      expect(() => loadEnvConfig({ HESTIACP_ALLOWED_DOMAINS: 'not_a_domain' })).toThrow();

      const dir = makeTempDir();
      const serversPath = path.join(dir, 'servers.json');
      writeFileSync(
        serversPath,
        JSON.stringify({
          targets: {
            tenant: {
              transport: 'ssh',
              host: 'panel.example.test',
              user: 'opsuser',
              policy: {
                mode: 'pro',
                allowedUsers: ['alice', 'admin'],
                deniedUsers: ['charlie'],
                allowedDomains: ['example.com', '*.tenant.test'],
                protectAdminUser: true,
              },
            },
          },
        }),
        'utf8',
      );
      if (process.platform !== 'win32') {
        chmodSync(serversPath, 0o600);
      }

      const loaded = loadServersFile(serversPath, {
        basePolicy: makePolicy(),
        skipPosixPermissionCheck: true,
      });
      const target = loaded.targets[0]!;
      expect(target.policy.allowedUsers).toEqual(['alice', 'admin']);
      expect(target.policy.deniedUsers).toEqual(['charlie']);
      expect(target.policy.allowedDomains).toEqual(['example.com', '*.tenant.test']);
      expect(target.policy.protectAdminUser).toBe(true);

      // Allowed user + allowed domain
      expect(
        evaluateAndValidateInvocation({
          target,
          commandName: 'v-list-web-domain',
          rawArgs: ['alice', 'example.com', 'json'],
          detectedVersion: '1.10.10',
        }).allowed,
      ).toBe(true);

      // Wildcard domain match
      expect(
        evaluateAndValidateInvocation({
          target,
          commandName: 'v-list-web-domain',
          rawArgs: ['alice', 'app.tenant.test', 'json'],
          detectedVersion: '1.10.10',
        }).allowed,
      ).toBe(true);

      // Mail ACCOUNT (type=identifier) must NOT be blocked by allowedUsers
      expect(
        evaluateAndValidateInvocation({
          target,
          commandName: 'v-add-mail-account',
          rawArgs: ['alice', 'example.com', 'support', 'MailPass!123'],
          detectedVersion: '1.10.10',
        }).allowed,
      ).toBe(true);

      // v-change-web-domain-ip arg #3 is type=ip named DOMAIN -> must NOT be checked against allowedDomains
      expect(
        evaluateAndValidateInvocation({
          target,
          commandName: 'v-change-web-domain-ip',
          rawArgs: ['alice', 'example.com', '203.0.113.10'],
          detectedVersion: '1.10.10',
        }).allowed,
      ).toBe(true);

      // Disallowed user -> SCOPE_DENIED
      const badUser = evaluateAndValidateInvocation({
        target,
        commandName: 'v-list-web-domains',
        rawArgs: ['dave', 'json'],
        detectedVersion: '1.10.10',
      });
      expect(badUser).toMatchObject({
        allowed: false,
        decision: { reasonCode: 'SCOPE_DENIED' },
      });

      // Denied user -> SCOPE_DENIED
      const deniedUser = evaluateAndValidateInvocation({
        target,
        commandName: 'v-list-web-domains',
        rawArgs: ['charlie', 'json'],
        detectedVersion: '1.10.10',
      });
      expect(deniedUser).toMatchObject({
        allowed: false,
        decision: { reasonCode: 'SCOPE_DENIED' },
      });

      // Disallowed domain -> SCOPE_DENIED
      const badDomain = evaluateAndValidateInvocation({
        target,
        commandName: 'v-list-web-domain',
        rawArgs: ['alice', 'other.example.org', 'json'],
        detectedVersion: '1.10.10',
      });
      expect(badDomain).toMatchObject({
        allowed: false,
        decision: { reasonCode: 'SCOPE_DENIED' },
      });

      // protectAdminUser allows reads on admin, denies mutations on admin
      expect(
        evaluateAndValidateInvocation({
          target,
          commandName: 'v-list-user',
          rawArgs: ['admin', 'json'],
          detectedVersion: '1.10.10',
        }).allowed,
      ).toBe(true);

      const adminMutation = evaluateAndValidateInvocation({
        target,
        commandName: 'v-change-user-password',
        rawArgs: ['admin', 'NewAdminPass!99'],
        detectedVersion: '1.10.10',
      });
      expect(adminMutation).toMatchObject({
        allowed: false,
        decision: { reasonCode: 'SCOPE_DENIED' },
      });

      // Executor surfaces SCOPE_DENIED properly
      const registry = TargetRegistry.fromTargets(target.policy, [target]);
      const executor = createHestiaExecutor({
        registry,
        transportFactory: () => ({
          kind: 'ssh',
          targetId: target.id,
          async detectVersion() {
            return '1.10.10';
          },
          async execute(): Promise<ExecutionResult> {
            throw new Error('should not execute');
          },
        }),
      });
      const execDenied = await executor.execute({
        commandName: 'v-change-user-password',
        rawArgs: ['admin', 'SecretPass!99'],
      });
      expect('structuredContent' in execDenied).toBe(true);
      if ('structuredContent' in execDenied) {
        expect(execDenied.structuredContent).toMatchObject({
          ok: false,
          reasonCode: 'SCOPE_DENIED',
        });
      }
      await executor.close();
    });
  });

  describe('3. Actionable startup config error formatting', () => {
    it('formats ZodError and generic errors with hestiacp-mcp init and doctor guidance', () => {
      let caught: unknown;
      try {
        loadEnvConfig({
          HESTIACP_TRANSPORT: 'api',
          HESTIACP_API_URL: 'not-a-url',
        });
      } catch (err) {
        caught = err;
      }

      const formatted = formatStartupConfigError(caught);
      expect(formatted).toContain('Invalid HestiaCP MCP configuration');
      expect(formatted).toContain('HESTIACP_API_URL');
      expect(formatted).toContain('hestiacp-mcp init');
      expect(formatted).toContain('hestiacp-mcp doctor');
      expect(formatted).not.toContain('\u2014');

      const generic = formatStartupConfigError(new Error('password="leaked" missing'));
      expect(generic).toContain('Startup configuration error');
      expect(generic).toContain('hestiacp-mcp init');
      expect(generic).toContain('hestiacp-mcp doctor');
      expect(generic).not.toContain('leaked');
      expect(generic).not.toContain('\u2014');
    });
  });

  describe('4. ConfirmationManager hardening', () => {
    it('raises default max entries to 512 and evicts expired then token entries before elicitations', () => {
      expect(DEFAULT_MAX_PENDING_CONFIRMATIONS).toBe(512);

      let clock = 10_000;
      const manager = new ConfirmationManager({ ttlMs: 1_000, maxEntries: 3, now: () => clock });
      const baseBinding: OperationBinding = {
        targetId: 'default',
        commandName: 'v-delete-user',
        risk: 'destructive',
        args: ['alice'],
      };

      const elicitState = manager.sealElicitationState(baseBinding);
      const tok1 = manager.issueToken({ ...baseBinding, args: ['bob'] });
      const tok2 = manager.issueToken({ ...baseBinding, args: ['carol'] });
      expect(manager.pendingCount).toBe(3);

      // Dry-run flood issues tok3 and tok4; oldest token entries must be evicted before elicitState
      const tok3 = manager.issueToken({ ...baseBinding, args: ['dave'] });
      expect(manager.pendingCount).toBe(3);
      expect(manager.consumeToken(tok1.token, { ...baseBinding, args: ['bob'] }).ok).toBe(false);

      const tok4 = manager.issueToken({ ...baseBinding, args: ['erin'] });
      expect(manager.pendingCount).toBe(3);
      expect(manager.consumeToken(tok2.token, { ...baseBinding, args: ['carol'] }).ok).toBe(false);

      // Active elicitation state survived the token flood!
      expect(manager.verifyAndConsumeElicitationState(elicitState, baseBinding)).toEqual({
        ok: true,
      });
      expect(manager.consumeToken(tok3.token, { ...baseBinding, args: ['dave'] }).ok).toBe(true);
      expect(manager.consumeToken(tok4.token, { ...baseBinding, args: ['erin'] }).ok).toBe(true);

      // Expired entries are purged before evicting live entries
      const liveToken = manager.issueToken({ ...baseBinding, args: ['exp-first'] });
      clock = 12_000;
      const freshElicit = manager.sealElicitationState({ ...baseBinding, args: ['fresh'] });
      expect(manager.pendingCount).toBe(1);
      expect(manager.consumeToken(liveToken.token, { ...baseBinding, args: ['exp-first'] }).ok).toBe(
        false,
      );
      expect(
        manager.verifyAndConsumeElicitationState(freshElicit, { ...baseBinding, args: ['fresh'] }),
      ).toEqual({ ok: true });
    });
  });

  describe('5. AuditLogger hash chain, rotation, and disk tail', () => {
    it('chains SHA-256 hashes, rotates safely to .1, and falls back to disk tail on getRecent', () => {
      const dir = makeTempDir();
      const logFile = path.join(dir, 'audit.jsonl');
      const stderrMsgs: string[] = [];

      const logger = new AuditLogger({
        filePath: logFile,
        maxMemoryEntries: 2,
        maxFileBytes: 1400,
        skipPosixPermissionCheck: true,
        stderr: (m) => stderrMsgs.push(m),
      });

      for (let i = 1; i <= 5; i += 1) {
        logger.record({
          timestamp: `2026-12-05T00:00:0${i}.000Z`,
          targetId: 'default',
          tool: `tool-${i}`,
          command: 'v-list-users',
          risk: 'read',
          decision: 'allow',
          argsHash: computeArgsHash([String(i)]),
          redactedArgs: [String(i)],
          exitCode: 0,
          ok: true,
          durationMs: i,
        });
      }

      expect(stderrMsgs).toEqual([]);
      expect(existsSync(`${logFile}.1`)).toBe(true);
      expect(existsSync(logFile)).toBe(true);

      const rotatedLines = readFileSync(`${logFile}.1`, 'utf8')
        .trim()
        .split('\n')
        .map((line) => JSON.parse(line));
      const activeLines = readFileSync(logFile, 'utf8')
        .trim()
        .split('\n')
        .map((line) => JSON.parse(line));
      const combined = [...rotatedLines, ...activeLines];
      expect(combined).toHaveLength(5);
      expect(combined[0].prevHash).toBe(GENESIS_AUDIT_HASH);
      expect(verifyAuditLogChain(combined)).toEqual({
        valid: true,
        checked: 5,
        checkedCount: 5,
        startsAtGenesis: true,
        partialChain: false,
        status: 'valid_complete',
      });

      // Tampering detection
      const tampered = combined.map((e, idx) => (idx === 2 ? { ...e, tool: 'tampered' } : e));
      expect(verifyAuditLogChain(tampered)).toMatchObject({ valid: false, brokenIndex: 2 });

      // Disk tail fallback when memory ring buffer < limit (with a fresh AuditLogger reading existing file)
      const tailLogger = new AuditLogger({
        filePath: logFile,
        maxMemoryEntries: 2,
        skipPosixPermissionCheck: true,
      });
      const tailRecent = tailLogger.getRecent(10);
      expect(tailRecent).toHaveLength(activeLines.length);
      expect(tailRecent[tailRecent.length - 1]?.tool).toBe('tool-5');

      // Resuming append continues the hash chain from the existing tail
      tailLogger.record({
        timestamp: '2026-12-05T00:00:06.000Z',
        targetId: 'default',
        tool: 'tool-6',
        command: 'v-list-users',
        risk: 'read',
        decision: 'allow',
        argsHash: computeArgsHash(['6']),
        redactedArgs: ['6'],
        exitCode: 0,
        ok: true,
        durationMs: 6,
      });
      const afterResumeActive = readFileSync(logFile, 'utf8')
        .trim()
        .split('\n')
        .map((line) => JSON.parse(line));
      expect(verifyAuditLogChain([...rotatedLines, ...afterResumeActive])).toEqual({
        valid: true,
        checked: 6,
        checkedCount: 6,
        startsAtGenesis: true,
        partialChain: false,
        status: 'valid_complete',
      });

      // Refuse rotation if backup .1 is a symlink
      const symlinkDir = makeTempDir();
      const targetLog = path.join(symlinkDir, 'audit.jsonl');
      const victim = path.join(symlinkDir, 'victim.txt');
      writeFileSync(victim, 'do-not-overwrite', 'utf8');
      let linkOk = false;
      try {
        symlinkSync(victim, `${targetLog}.1`);
        linkOk = true;
      } catch {
        linkOk = false;
      }
      if (linkOk) {
        const symlinkStderr: string[] = [];
        const symLogger = new AuditLogger({
          filePath: targetLog,
          maxFileBytes: 200,
          skipPosixPermissionCheck: true,
          stderr: (m) => symlinkStderr.push(m),
        });
        symLogger.record({
          timestamp: '2026-12-05T00:00:01.000Z',
          targetId: 'default',
          tool: 't1',
          command: 'v-list-users',
          risk: 'read',
          decision: 'allow',
          argsHash: computeArgsHash(['1']),
          redactedArgs: ['1'],
          ok: true,
          durationMs: 1,
        });
        symLogger.record({
          timestamp: '2026-12-05T00:00:02.000Z',
          targetId: 'default',
          tool: 't2',
          command: 'v-list-users',
          risk: 'read',
          decision: 'allow',
          argsHash: computeArgsHash(['2']),
          redactedArgs: ['2'],
          ok: true,
          durationMs: 1,
        });
        expect(symlinkStderr.length).toBeGreaterThan(0);
        expect(readFileSync(victim, 'utf8')).toBe('do-not-overwrite');
      }
    });
  });

  describe('6. Secret redaction edge cases', () => {
    it('redacts hyphenated headers/keys, broadened short-secret delimiters, and base64/lowercase percent variants', () => {
      const secret = 'S3cr3t/Val+99=';
      const b64 = Buffer.from(secret, 'utf8').toString('base64');
      const lowerPct = encodeURIComponent(secret).replace(/%[0-9A-F]{2}/g, (m) =>
        m.toLowerCase(),
      );

      const text = [
        'x-api-key: raw-x-api-key-val',
        'api-key=raw-api-key-val',
        'auth-token: tok_auth_val',
        'access-token=tok_access_val',
        'client-secret: cs_secret_val',
        '{"x-api-key":"json_x_api","client-secret":"json_cs"}',
        `b64=${b64}`,
        `pct=${lowerPct}`,
        "bad ('pw') 'pw'. 'pw': \"pw\" arg1=pw. arg2=pw) arg3=pw: arg4=pw\"",
        '{"status":"ok","exitCode":0}',
      ].join('\n');

      const out = redactText(text, [secret, 'pw', 'ok', '0']);
      expect(out).not.toContain('raw-x-api-key-val');
      expect(out).not.toContain('raw-api-key-val');
      expect(out).not.toContain('tok_auth_val');
      expect(out).not.toContain('tok_access_val');
      expect(out).not.toContain('cs_secret_val');
      expect(out).not.toContain('json_x_api');
      expect(out).not.toContain('json_cs');
      expect(out).not.toContain(b64);
      expect(out).not.toContain(lowerPct);
      expect(out).not.toContain("'pw'");
      expect(out).not.toContain('"pw"');
      expect(out).not.toContain('arg1=pw');
      expect(out).not.toContain('arg2=pw');
      expect(out).not.toContain('arg3=pw');
      expect(out).not.toContain('arg4=pw');
      // Benign JSON fields stay intact
      expect(out).toContain('{"status":"ok","exitCode":0}');
    });
  });

  describe('7. SSH keepalive and retry deadline budget', () => {
    it('adds ServerAliveInterval=30 and ServerAliveCountMax=3, raises semaphore cap to 120s, and bounds retries to deadline', async () => {
      expect(MAX_SEMAPHORE_ACQUIRE_TIMEOUT_MS).toBe(120_000);

      const argv = buildSshArgv(makeSshTarget(), 'uptime', 10_000);
      const joined = argv.join(' ');
      expect(joined).toContain('-o ServerAliveInterval=30');
      expect(joined).toContain('-o ServerAliveCountMax=3');

      const sem = new SshConcurrencySemaphore('test', 2);
      let calls = 0;
      const seenTimeouts: number[] = [];
      const res = await runWithSshRetryPolicy({
        semaphore: sem,
        targetId: 'test',
        readRetries: 2,
        timeoutMs: 120,
        allowRetry: true,
        run: async (remainingMs) => {
          calls += 1;
          seenTimeouts.push(remainingMs);
          await new Promise((r) => setTimeout(r, 30));
          return { exitCode: 255, stdout: '', stderr: 'drop' };
        },
      });
      // Budget is 120ms, backoff is >=150ms, so retry must NOT execute beyond deadline envelope
      expect(calls).toBe(1);
      expect(res.exitCode).toBe(255);
      expect(seenTimeouts[0]).toBeLessThanOrEqual(120);
    });
  });

  describe('8. toolkit_manage ref pinning and sha256sum verify_integrity', () => {
    it('pins install/update via ref or HESTIACP_TOOLKIT_GIT_REF, rejects bad refs, and runs real verify_integrity', () => {
      const sha = 'a'.repeat(40);
      expect(validateToolkitGitRef(sha)).toBe(sha);
      expect(validateToolkitGitRef('v1.3.0')).toBe('v1.3.0');
      expect(validateToolkitGitRef('release/2026.12')).toBe('release/2026.12');

      for (const bad of ['', '-uorigin/main', 'main..evil', 'main;id', '/leading', 'a/'.repeat(50)]) {
        expect(() => validateToolkitGitRef(bad)).toThrow(/Invalid toolkit git ref/);
      }

      const pinnedInstall = buildHostMutationCommand(
        {
          kind: 'toolkit_manage',
          targetId: 'default',
          action: 'install',
          ref: 'v1.3.0',
          resolvedSha: sha,
          timeoutMs: 30_000,
          maxOutputBytes: 65_536,
        },
        'direct',
      );
      expect(pinnedInstall.preview).toContain(`checkout --detach ${sha}`);
      expect(pinnedInstall.command).toContain('checkout --detach');
      expect(pinnedInstall.command).toContain('HESTIA_TOOLS_LOCK_FD=9');
      expect(pinnedInstall.command).toContain('TOOLKIT_PINNED=true');
      expect(pinnedInstall.command).toContain('TOOLKIT_PINNED_REF=v1.3.0');

      process.env.HESTIACP_TOOLKIT_GIT_REF = sha;
      expect(() =>
        buildHostMutationCommand(
          {
            kind: 'toolkit_manage',
            targetId: 'default',
            action: 'update',
            timeoutMs: 30_000,
            maxOutputBytes: 65_536,
          },
          'sudo',
        ),
      ).toThrow(/SUDO_LITERAL_UNSUPPORTED/);

      const envUpdate = buildHostMutationCommand(
        {
          kind: 'toolkit_manage',
          targetId: 'default',
          action: 'update',
          timeoutMs: 30_000,
          maxOutputBytes: 65_536,
        },
        'direct',
      );
      expect(envUpdate.preview).toContain(`checkout --detach ${sha}`);
      expect(envUpdate.command).toContain('checkout --detach');
      expect(envUpdate.command).toContain('HESTIA_TOOLS_LOCK_FD=9');
      expect(envUpdate.command).toContain(`TOOLKIT_PINNED_REF=${sha}`);

      const verifyCmd = buildHostMutationCommand(
        {
          kind: 'toolkit_manage',
          targetId: 'default',
          action: 'verify_integrity',
          timeoutMs: 30_000,
          maxOutputBytes: 65_536,
        },
        'direct',
      );
      expect(verifyCmd.command).toContain('rev-parse HEAD');
      expect(verifyCmd.command).toContain('status --porcelain');
      expect(verifyCmd.command).toContain('sha256sum');
      expect(verifyCmd.command).toContain('TOOLKIT_CHECKSUM_MISMATCH');
      expect(verifyCmd.command).not.toContain('ls -1');
    });
  });

  describe('9. Randomized fuzz / property tests', () => {
    it('fuzzes posixQuote round-trip and control-char rejection', () => {
      const rand = makePrng(0x130a0001);
      const alphabet =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 '\"\\$`!@#%^&*()-_=+[]{}|;:,.<>?/~";

      for (let i = 0; i < 250; i += 1) {
        const len = Math.floor(rand() * 48);
        let raw = '';
        for (let j = 0; j < len; j += 1) {
          raw += alphabet[Math.floor(rand() * alphabet.length)]!;
        }
        const quoted = posixQuote(raw);
        expect(unquotePosixWord(quoted)).toBe(raw);
      }

      for (let ctrl = 0; ctrl < 32; ctrl += 1) {
        expect(() => posixQuote(`abc${String.fromCharCode(ctrl)}def`)).toThrow();
      }
      expect(() => posixQuote('abc\x7fdef')).toThrow();
    });

    it('fuzzes validateArgValue invariants across all ArgTypes', () => {
      const rand = makePrng(0x130b0002);
      const argTypes = [
        'user',
        'domain',
        'ip',
        'email',
        'dbName',
        'path',
        'format',
        'yesno',
        'port',
        'protocol',
        'snapshotId',
        'identifier',
        'secret',
        'textSafe',
      ] as const;
      const fuzzChars =
        'abcdefghijklmnopqrstuvwxyz0123456789.-_/\\:%@$;|&`\'"\n\r\x00 ';

      for (let i = 0; i < 300; i += 1) {
        const type = argTypes[i % argTypes.length]!;
        const len = Math.floor(rand() * 32);
        let candidate = '';
        for (let j = 0; j < len; j += 1) {
          candidate += fuzzChars[Math.floor(rand() * fuzzChars.length)]!;
        }
        if (i % 5 === 0) {
          candidate = `-${candidate}`;
        }
        const res = validateArgValue(type, candidate);
        if (
          candidate.length === 0 ||
          candidate.startsWith('-') ||
          // eslint-disable-next-line no-control-regex
          /[\x00-\x1f\x7f]/.test(candidate)
        ) {
          expect(res.ok).toBe(false);
        }
        if (res.ok && type === 'path') {
          expect(res.value).not.toContain('..');
          expect(res.value).not.toContain('\\');
        }
        if (res.ok && type === 'ip') {
          expect(res.value).not.toContain('%');
        }
      }
    });

    it('fuzzes redactText over raw, URL-encoded, lowercase-encoded, base64, and POSIX-quoted secrets', () => {
      const rand = makePrng(0x130c0003);
      const chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/+=?&_!@#';

      for (let i = 0; i < 120; i += 1) {
        const len = 8 + Math.floor(rand() * 16);
        let secret = '';
        for (let j = 0; j < len; j += 1) {
          secret += chars[Math.floor(rand() * chars.length)]!;
        }
        const b64 = Buffer.from(secret, 'utf8').toString('base64');
        const pct = encodeURIComponent(secret);
        const lowerPct = pct.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase());
        const quoted = posixQuote(secret);

        const logBlob = `raw=${secret} b64=${b64} pct=${pct} lpct=${lowerPct} sh=${quoted}`;
        const redacted = redactText(logBlob, [secret]);
        expect(redacted).not.toContain(secret);
        expect(redacted).not.toContain(b64);
        if (pct.length >= 6) {
          expect(redacted).not.toContain(pct);
          expect(redacted).not.toContain(lowerPct);
        }
        expect(redacted).toContain(REDACTED_MARKER);
      }
    });

    it('fuzzes safeJsonParse and safeJsonParseStrict against prototype-pollution payloads', () => {
      const rand = makePrng(0x130d0004);
      const badKeys = ['__proto__', 'constructor', 'prototype'] as const;

      for (let i = 0; i < 120; i += 1) {
        const badKey = badKeys[i % badKeys.length]!;
        const depth = 1 + Math.floor(rand() * 4);
        let payload = `{"${badKey}":{"polluted":"yes"}}`;
        for (let d = 0; d < depth; d += 1) {
          payload = `{"nested_${d}":${payload}}`;
        }
        expect(safeJsonParse(payload)).toBeUndefined();
        expect(safeJsonParseStrict(payload)).toEqual({ ok: false });
        expect(({} as Record<string, unknown>)['polluted']).toBeUndefined();
      }
    });
  });

  describe('10. Codex v1.3.2 RBAC & AuditLogger torn-line regressions', () => {
    const localCleanups: Array<() => Promise<void> | void> = [];

    afterEach(async () => {
      while (localCleanups.length > 0) {
        await localCleanups.pop()?.();
      }
    });

    it('enforces allowedDomains and domain-owner user RBAC in hestia_search_logs and hestia_cross_log_correlate with zero searchDiagnosticLog calls', async () => {
      const setupScopedForensics = async (policyOverrides: Partial<TargetPolicy>) => {
        const target = makeSshTarget({
          sshExecMode: 'direct',
          user: 'root',
          expectedVersion: VERIFIED_HESTIA_VERSION,
          policy: makePolicy({
            ...resolveModePolicy('basic'),
            ...policyOverrides,
          }),
        });
        const registry = TargetRegistry.fromTargets(target.policy, [target]);
        const runner: SshCommandRunner = async (_file, argv) => {
          const cmd = argv[argv.length - 1] ?? '';
          if (cmd.includes('hestia.conf')) {
            return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
          }
          if (cmd.includes('v-search-domain-owner')) {
            return { exitCode: 0, stdout: 'bob\n', stderr: '' };
          }
          return { exitCode: 0, stdout: '', stderr: '' };
        };
        const transport = new SshHestiaTransport(target, runner);
        const searchSpy = vi.spyOn(transport, 'searchDiagnosticLog');
        const executor = createHestiaExecutor({
          registry,
          transportFactory: () => transport,
        });
        const server = new McpServer({ name: 'forensics-rbac-srv', version: '1.0.0' }, { capabilities: { tools: {} } });
        registerForensicsTools(server, executor);
        const client = new Client({ name: 'forensics-rbac-cli', version: '1.0.0' });
        const [cTx, sTx] = InMemoryTransport.createLinkedPair();
        await Promise.all([client.connect(cTx), server.connect(sTx)]);
        localCleanups.push(async () => {
          await client.close();
          await server.close();
          await executor.close();
        });
        return { client, searchSpy };
      };

      // A. allowedDomains denial blocks both search & cross-log correlation before touching log reader
      const domainScoped = await setupScopedForensics({ allowedDomains: ['allowed.example.com'] });
      const deniedSearchDomain = (await domainScoped.client.callTool({
        name: 'hestia_search_logs',
        arguments: { query: 'error', logIds: ['domain-error'], domain: 'forbidden.example.com' },
      })) as CallToolResult;
      expect(deniedSearchDomain.isError).toBe(true);
      expect((deniedSearchDomain.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');

      const deniedCorrelateDomain = (await domainScoped.client.callTool({
        name: 'hestia_cross_log_correlate',
        arguments: { domain: 'forbidden.example.com' },
      })) as CallToolResult;
      expect(deniedCorrelateDomain.isError).toBe(true);
      expect((deniedCorrelateDomain.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');
      expect(domainScoped.searchSpy).not.toHaveBeenCalled();

      // B. allowedUsers denial blocks domains owned by another user ("bob")
      const userScoped = await setupScopedForensics({ allowedUsers: ['alice'] });
      const deniedSearchOwner = (await userScoped.client.callTool({
        name: 'hestia_search_logs',
        arguments: { query: 'error', logIds: ['domain-error'], domain: 'bobsite.example.com' },
      })) as CallToolResult;
      expect(deniedSearchOwner.isError).toBe(true);
      expect((deniedSearchOwner.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');

      const deniedCorrelateOwner = (await userScoped.client.callTool({
        name: 'hestia_cross_log_correlate',
        arguments: { domain: 'bobsite.example.com' },
      })) as CallToolResult;
      expect(deniedCorrelateOwner.isError).toBe(true);
      expect((deniedCorrelateOwner.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');
      expect(userScoped.searchSpy).not.toHaveBeenCalled();
    });

    it('denies global and whole-account actions in hestia_ultra_bulk_cleanup when scope forbids them with zero transport calls', async () => {
      const setupBulkScope = async (policyOverrides: Partial<TargetPolicy>) => {
        const target = makeSshTarget({
          sshExecMode: 'direct',
          user: 'root',
          expectedVersion: VERIFIED_HESTIA_VERSION,
          policy: makePolicy({
            ...resolveModePolicy('ultra'),
            allowNonInteractiveConfirm: true,
            ...policyOverrides,
          }),
        });
        const registry = TargetRegistry.fromTargets(target.policy, [target]);
        const runner: SshCommandRunner = async (_file, argv) => {
          const cmd = argv[argv.length - 1] ?? '';
          if (cmd.includes('hestia.conf')) {
            return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
          }
          return { exitCode: 0, stdout: 'OK', stderr: '' };
        };
        const transport = new SshHestiaTransport(target, runner);
        const mutSpy = vi.spyOn(transport, 'executeHostMutation');
        const executor = createHestiaExecutor({
          registry,
          transportFactory: () => transport,
        });
        const server = new McpServer({ name: 'bulk-rbac-srv', version: '1.0.0' }, { capabilities: { tools: {} } });
        registerHostProUltraMutationTools(server, registry, executor);
        const client = new Client({ name: 'bulk-rbac-cli', version: '1.0.0' });
        const [cTx, sTx] = InMemoryTransport.createLinkedPair();
        await Promise.all([client.connect(cTx), server.connect(sTx)]);
        localCleanups.push(async () => {
          await client.close();
          await server.close();
          await executor.close();
        });
        return { client, mutSpy };
      };

      const userScoped = await setupBulkScope({ allowedUsers: ['alice'] });
      const blockedGlobal = (await userScoped.client.callTool({
        name: 'hestia_ultra_bulk_cleanup',
        arguments: { actions: ['journal_vacuum'], dry_run: true },
      })) as CallToolResult;
      expect(blockedGlobal.isError).toBe(true);
      expect((blockedGlobal.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');
      expect(userScoped.mutSpy).not.toHaveBeenCalled();

      const domainScoped = await setupBulkScope({ allowedDomains: ['site.example.com'] });
      const blockedWholeAccount = (await domainScoped.client.callTool({
        name: 'hestia_ultra_bulk_cleanup',
        arguments: { actions: ['stale_php_sessions'], user: 'alice', dry_run: true },
      })) as CallToolResult;
      expect(blockedWholeAccount.isError).toBe(true);
      expect((blockedWholeAccount.structuredContent as { reasonCode: string }).reasonCode).toBe('SCOPE_DENIED');
      expect(domainScoped.mutSpy).not.toHaveBeenCalled();
    });

    it('suspends disk writes on torn AuditLogger tail, repairs complete no-newline lines, and quarantines via recoverCorruptedTail()', () => {
      const dir = mkdtempSync(path.join(tmpdir(), 'hestiacp-v132-torn-audit-'));
      localCleanups.push(() => {
        rmSync(dir, { recursive: true, force: true });
      });

      const makeEvent = (n: number) => ({
        timestamp: new Date(1_700_000_000_000 + n * 1000).toISOString(),
        targetId: 'default',
        tool: `tool-${n}`,
        command: `cmd-${n}`,
        risk: 'read' as const,
        decision: 'allow' as const,
        argsHash: computeArgsHash([String(n)]),
        redactedArgs: [String(n)],
        exitCode: 0,
        ok: true,
        durationMs: n,
      });

      // 1. Torn incomplete tail suspends disk writes instead of silently appending a newline
      const tornFile = path.join(dir, 'torn.jsonl');
      const seeder = new AuditLogger({ filePath: tornFile, skipPosixPermissionCheck: true });
      seeder.record(makeEvent(1));
      const tornFragment = '{"truncated":';
      writeFileSync(tornFile, tornFragment, { encoding: 'utf8', flag: 'a' });

      const tornLogger = new AuditLogger({
        filePath: tornFile,
        skipPosixPermissionCheck: true,
        stderr: () => {},
      });
      expect(tornLogger.isDiskWritesSuspended()).toBe(true);
      expect(tornLogger.isDegraded()).toBe(true);

      tornLogger.record(makeEvent(2));
      expect(tornLogger.getDroppedDiskEventCount()).toBe(1);
      expect(readFileSync(tornFile, 'utf8').endsWith(tornFragment)).toBe(true);

      // 2. recoverCorruptedTail quarantines torn tail, restores chain, and persists AUDIT_LOG_GAP
      const recovery = tornLogger.recoverCorruptedTail();
      expect(recovery.recovered).toBe(true);
      expect(recovery.quarantinePath).toBeTruthy();
      expect(existsSync(recovery.quarantinePath!)).toBe(true);
      expect(readFileSync(recovery.quarantinePath!, 'utf8')).toContain(tornFragment);
      expect(tornLogger.isDiskWritesSuspended()).toBe(false);

      tornLogger.record(makeEvent(3));
      expect(tornLogger.getRecent().some((e) => e.reasonCode === 'AUDIT_LOG_GAP')).toBe(true);
      expect(verifyAuditLogSegments(tornFile).valid).toBe(true);

      // 3. Complete valid AuditEvent JSON line without trailing newline repairs cleanly
      const noNlFile = path.join(dir, 'complete-no-nl.jsonl');
      const probeLogger = new AuditLogger({ skipPosixPermissionCheck: true });
      probeLogger.record(makeEvent(10));
      const validNoNlLine = JSON.stringify(probeLogger.getRecent()[0]);
      writeFileSync(noNlFile, validNoNlLine, 'utf8');

      const noNlLogger = new AuditLogger({ filePath: noNlFile, skipPosixPermissionCheck: true });
      expect(noNlLogger.isDiskWritesSuspended()).toBe(false);
      noNlLogger.record(makeEvent(11));
      expect(verifyAuditLogSegments(noNlFile).valid).toBe(true);
    });
  });
});
