import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { getHestiaExitCode } from '../src/catalog/exit-codes.js';
import { runDoctorCli, type DoctorReport } from '../src/cli/doctor.js';
import { runInitCli, type InitReport } from '../src/cli/init.js';
import { loadEnvConfig, type ApiTargetConfig, type SshTargetConfig } from '../src/config/env.js';
import type { OverlayCommandDefinition, OverlayStatusFileDefinition } from '../src/config/overlay.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import { parseToolsets, TOOLSET_NAMES } from '../src/config/toolsets.js';
import { AuditLogger, computeArgsHash, validateAuditLogPath } from '../src/security/audit-log.js';
import { REDACTED_MARKER } from '../src/security/redact.js';
import type { TargetPolicy } from '../src/security/types.js';
import { createHestiaExecutor } from '../src/tools/executor.js';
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

function makeApiTarget(overrides: Partial<ApiTargetConfig> = {}): ApiTargetConfig {
  return {
    id: 'default',
    transport: 'api',
    apiUrl: 'https://panel.example.com:8083',
    accessKey: 'super-secret-access-key-123',
    secretKey: 'super-secret-secret-key-456',
    expectedVersion: '1.10.10',
    policy: makePolicy(),
    ...overrides,
  };
}

function makeSshTarget(overrides: Partial<SshTargetConfig> = {}): SshTargetConfig {
  return {
    id: 'ssh-node',
    transport: 'ssh',
    host: 'host.example.com',
    port: 22,
    user: 'admin',
    sshExecMode: 'sudo',
    strictHostKeyChecking: 'yes',
    binDir: '/usr/local/hestia/bin',
    expectedVersion: '1.10.10',
    policy: makePolicy(),
    ...overrides,
  };
}

describe('audit-log, toolsets, executor wiring, and CLI doctor', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop();
      if (dir) {
        rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  function makeTempDir(prefix = 'hestia-v07-'): string {
    const dir = mkdtempSync(path.join(tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  describe('AuditLogger and computeArgsHash', () => {
    it('computes deterministic SHA-256 args hashes and rejects control chars in paths', () => {
      const hashA = computeArgsHash(['alice', 'secret-pass']);
      const hashB = computeArgsHash(['alice', 'secret-pass']);
      const hashC = computeArgsHash(['alice', 'other-pass']);

      expect(hashA).toMatch(/^[a-f0-9]{64}$/);
      expect(hashA).toBe(hashB);
      expect(hashA).not.toBe(hashC);

      expect(() => validateAuditLogPath('')).toThrow();
      expect(() => validateAuditLogPath('audit\x00.jsonl')).toThrow();
      expect(() => validateAuditLogPath('audit\n.jsonl')).toThrow();
    });

    it('maintains bounded ring buffer and handles getRecent limits cleanly', () => {
      const logger = new AuditLogger({ maxMemoryEntries: 3 });

      for (let i = 1; i <= 5; i += 1) {
        logger.record({
          timestamp: `2026-12-03T00:00:0${i}.000Z`,
          targetId: 'default',
          tool: `tool-${i}`,
          command: 'v-list-users',
          risk: 'read',
          decision: 'allow',
          argsHash: computeArgsHash(['json']),
          redactedArgs: ['json'],
          exitCode: 0,
          ok: true,
          durationMs: i,
        });
      }

      expect(logger.getRecent().map((e) => e.tool)).toEqual(['tool-3', 'tool-4', 'tool-5']);
      expect(logger.getRecent(2).map((e) => e.tool)).toEqual(['tool-4', 'tool-5']);
      expect(logger.getRecent(0)).toEqual([]);
    });

    it('appends JSONL to regular file without crashing when disk target is invalid', () => {
      const dir = makeTempDir();
      const logFile = path.join(dir, 'audit.jsonl');
      const stderrLines: string[] = [];

      const logger = new AuditLogger({
        filePath: logFile,
        stderr: (msg) => stderrLines.push(msg),
      });

      logger.record({
        timestamp: '2026-12-03T00:00:00.000Z',
        targetId: 'default',
        tool: 'v-add-user',
        command: 'v-add-user',
        risk: 'write',
        decision: 'allow',
        argsHash: computeArgsHash(['alice', 'top-secret']),
        redactedArgs: ['alice', REDACTED_MARKER, 'password=raw-value'],
        exitCode: 0,
        ok: true,
        durationMs: 12,
      });

      const content = readFileSync(logFile, 'utf8');
      const lines = content.trim().split('\n');
      expect(lines).toHaveLength(1);
      const parsed = JSON.parse(lines[0]!) as { redactedArgs: string[]; ok: boolean };
      expect(parsed.ok).toBe(true);
      expect(parsed.redactedArgs).toEqual(['alice', REDACTED_MARKER, `password=${REDACTED_MARKER}`]);
      expect(content).not.toContain('top-secret');
      expect(content).not.toContain('raw-value');
      expect(stderrLines).toEqual([]);

      // Directory as audit log target must fail safely without throwing.
      const dirLogger = new AuditLogger({
        filePath: dir,
        stderr: (msg) => stderrLines.push(msg),
      });
      expect(() =>
        dirLogger.record({
          timestamp: '2026-12-03T00:00:01.000Z',
          targetId: 'default',
          tool: 'v-list-users',
          command: 'v-list-users',
          risk: 'read',
          decision: 'allow',
          argsHash: computeArgsHash(['json']),
          redactedArgs: ['json'],
          ok: true,
          durationMs: 1,
        }),
      ).not.toThrow();
      expect(stderrLines.length).toBeGreaterThan(0);

      // Symlink rejection (best-effort on platforms allowing unprivileged symlinks).
      const linkPath = path.join(dir, 'audit-link.jsonl');
      let symlinkCreated = false;
      try {
        symlinkSync(logFile, linkPath);
        symlinkCreated = true;
      } catch {
        symlinkCreated = false;
      }
      if (symlinkCreated) {
        const beforeCount = stderrLines.length;
        const linkLogger = new AuditLogger({
          filePath: linkPath,
          stderr: (msg) => stderrLines.push(msg),
        });
        expect(() =>
          linkLogger.record({
            timestamp: '2026-12-03T00:00:02.000Z',
            targetId: 'default',
            tool: 'v-list-users',
            command: 'v-list-users',
            risk: 'read',
            decision: 'allow',
            argsHash: computeArgsHash(['json']),
            redactedArgs: ['json'],
            ok: true,
            durationMs: 1,
          }),
        ).not.toThrow();
        expect(stderrLines.length).toBeGreaterThan(beforeCount);
      }

      // Group/world-writable rejection on POSIX.
      if (process.platform !== 'win32') {
        const openFile = path.join(dir, 'world-writable.jsonl');
        writeFileSync(openFile, '', 'utf8');
        chmodSync(openFile, 0o666);
        const beforeCount = stderrLines.length;
        const openLogger = new AuditLogger({
          filePath: openFile,
          stderr: (msg) => stderrLines.push(msg),
        });
        openLogger.record({
          timestamp: '2026-12-03T00:00:03.000Z',
          targetId: 'default',
          tool: 'v-list-users',
          command: 'v-list-users',
          risk: 'read',
          decision: 'allow',
          argsHash: computeArgsHash(['json']),
          redactedArgs: ['json'],
          ok: true,
          durationMs: 1,
        });
        expect(stderrLines.length).toBeGreaterThan(beforeCount);
      }
    });
  });

  describe('parseToolsets, env parsing, and TargetRegistry capabilities', () => {
    it('parses presets and comma-separated toolsets and rejects unknown names', () => {
      expect([...parseToolsets(undefined)]).toEqual([...TOOLSET_NAMES]);
      expect([...parseToolsets('')]).toEqual([...TOOLSET_NAMES]);
      expect([...parseToolsets('all')]).toEqual([...TOOLSET_NAMES]);
      expect([...parseToolsets('minimal')]).toEqual(['core', 'knowledge']);
      expect([...parseToolsets('compact')]).toEqual([]);
      expect([...parseToolsets('ops')]).toEqual([
        'core',
        'diagnostics',
        'forensics',
        'serverops',
        'host',
        'upgrade',
        'knowledge',
      ]);
      expect([...parseToolsets(' Core , serverops , DIAGNOSTICS , core ')]).toEqual([
        'core',
        'serverops',
        'diagnostics',
      ]);

      expect(() => parseToolsets('bogus')).toThrow(/Unknown toolset "bogus".*core/);
      expect(() => parseToolsets('core,,knowledge')).toThrow(/Invalid empty entry/);
      expect(() => parseToolsets(',')).toThrow(/Invalid empty entry/);
    });

    it('wires HESTIACP_TOOLSETS and HESTIACP_AUDIT_LOG through env and TargetRegistry', () => {
      const dir = makeTempDir();
      const auditPath = path.join(dir, 'events.jsonl');
      const env: NodeJS.ProcessEnv = {
        HESTIACP_API_URL: 'https://panel.example.com:8083',
        HESTIACP_ACCESS_KEY: 'dummy-access',
        HESTIACP_SECRET_KEY: 'dummy-secret',
        HESTIACP_TOOLSETS: 'core,serverops',
        HESTIACP_AUDIT_LOG: auditPath,
      };

      const loaded = loadEnvConfig(env);
      expect([...loaded.enabledToolsets]).toEqual(['core', 'serverops']);
      expect(loaded.auditLogPath).toBe(path.resolve(auditPath));

      const registry = TargetRegistry.fromEnv(env);
      expect(registry.isToolsetEnabled('core')).toBe(true);
      expect(registry.isToolsetEnabled('serverops')).toBe(true);
      expect(registry.isToolsetEnabled('mutations')).toBe(false);
      expect(registry.getAuditLogPath()).toBe(path.resolve(auditPath));
      expect(registry.getEffectiveSurfaceCapabilities().enabledToolsets).toEqual([
        'core',
        'serverops',
      ]);

      const fromTargets = TargetRegistry.fromTargets(makePolicy(), [makeApiTarget()], {
        env: { HESTIACP_TOOLSETS: 'minimal' },
      });
      expect([...fromTargets.getEnabledToolsets()]).toEqual(['core', 'knowledge']);
      expect(fromTargets.isDynamicToolsetsEnabled()).toBe(false);
      expect(fromTargets.getHttpConfig()).toBeUndefined();

      const dynamicReg = TargetRegistry.fromEnv({
        HESTIACP_TOOLSETS: 'dynamic',
        HESTIACP_HTTP_ENABLED: 'true',
        HESTIACP_HTTP_HOST: '127.0.0.1',
        HESTIACP_HTTP_PORT: '3100',
        HESTIACP_HTTP_AUTH_TOKEN: 'a'.repeat(32),
      });
      expect([...dynamicReg.getEnabledToolsets()]).toEqual(['core', 'knowledge']);
      expect(dynamicReg.isDynamicToolsetsEnabled()).toBe(true);
      expect(dynamicReg.getHttpConfig()).toMatchObject({
        enabled: true,
        host: '127.0.0.1',
        port: 3100,
      });

      const envDynamicFlag = TargetRegistry.fromTargets(makePolicy(), [makeApiTarget()], {
        env: { HESTIACP_TOOLSETS: 'ops', HESTIACP_DYNAMIC_TOOLSETS: 'true' },
      });
      expect(envDynamicFlag.isDynamicToolsetsEnabled()).toBe(true);
      expect(envDynamicFlag.isToolsetEnabled('serverops')).toBe(true);

      const defaultBasicFromTargetsEnv = TargetRegistry.fromTargets(makePolicy(), [makeApiTarget()], {
        env: {},
      });
      expect(defaultBasicFromTargetsEnv.isDynamicToolsetsEnabled()).toBe(true);
      expect([...defaultBasicFromTargetsEnv.getEnabledToolsets()]).toEqual(['core', 'knowledge']);

      const explicitAllFromTargetsEnv = TargetRegistry.fromTargets(makePolicy(), [makeApiTarget()], {
        env: { HESTIACP_TOOLSETS: 'all' },
      });
      expect(explicitAllFromTargetsEnv.isDynamicToolsetsEnabled()).toBe(false);
      expect(explicitAllFromTargetsEnv.getEnabledToolsets().size).toBe(TOOLSET_NAMES.length);
    });
  });

  describe('HestiaExecutor audit logging', () => {
    it('records redacted AuditEvents across allow, deny, dry_run, confirm_required, and error paths', async () => {
      const dir = makeTempDir();
      const auditPath = path.join(dir, 'exec-audit.jsonl');
      const target = makeApiTarget({
        policy: makePolicy({
          allowWrite: false,
          allowDestructive: true,
          allowNonInteractiveConfirm: true,
        }),
      });
      const registry = TargetRegistry.fromTargets(target.policy, [target], {
        auditLogPath: auditPath,
      });

      let shouldThrow = false;
      const transport: HestiaTransport = {
        kind: 'api',
        targetId: target.id,
        async detectVersion(): Promise<string | null> {
          return '1.10.10';
        },
        async execute(req): Promise<ExecutionResult> {
          if (shouldThrow) {
            throw new Error(`network down with ${target.secretKey}`);
          }
          return {
            ok: true,
            transport: 'api',
            targetId: req.targetId,
            command: req.command.name,
            exitCode: 0,
            exitCodeInfo: getHestiaExitCode(0),
            stdout: '{"admin":{"STATUS":"active"}}',
            stderr: '',
            truncated: false,
            durationMs: 7,
          };
        },
      };

      const executor = createHestiaExecutor({
        registry,
        transportFactory: () => transport,
      });

      // 1. Successful read
      await executor.execute({
        commandName: 'v-list-users',
        rawArgs: ['json'],
      });

      // 2. Policy denial on v-add-user with secret password arg (must redact password!)
      await executor.execute({
        commandName: 'v-add-user',
        rawArgs: ['alice', 'PlaintextSecretPass123!', 'alice@example.com'],
      });

      // 3. Dry run
      await executor.execute({
        commandName: 'v-delete-user',
        rawArgs: ['alice'],
        dryRun: true,
      });

      // 4. Confirm required -> allow with token
      const gateResult = await executor.execute({
        commandName: 'v-delete-user',
        rawArgs: ['alice'],
      });
      expect('structuredContent' in gateResult).toBe(true);
      const token = (gateResult as { structuredContent: { confirmationToken: string } })
        .structuredContent.confirmationToken;
      await executor.execute({
        commandName: 'v-delete-user',
        rawArgs: ['alice'],
        confirm: true,
        confirmationToken: token,
      });

      // 5. Transport error
      shouldThrow = true;
      await executor.execute({
        commandName: 'v-list-sys-info',
        rawArgs: ['json'],
      });

      const events = executor.getRecentAuditEvents();
      expect(events.map((e) => e.decision)).toEqual([
        'allow',
        'deny',
        'dry_run',
        'confirm_required',
        'allow',
        'error',
      ]);

      const deniedAddUser = events[1]!;
      expect(deniedAddUser.reasonCode).toBe('RISK_NOT_ALLOWED');
      expect(deniedAddUser.redactedArgs[0]).toBe('alice');
      expect(deniedAddUser.redactedArgs[1]).toBe(REDACTED_MARKER);
      expect(deniedAddUser.argsHash).toBe(
        computeArgsHash(['alice', 'PlaintextSecretPass123!', 'alice@example.com']),
      );

      const diskText = readFileSync(auditPath, 'utf8');
      expect(diskText).not.toContain('PlaintextSecretPass123!');
      expect(diskText).not.toContain(target.secretKey);
      expect(diskText).not.toContain(target.accessKey);
      expect(diskText.trim().split('\n')).toHaveLength(6);

      await executor.close();
    });

    it('records AuditEvents for overlay commands, overlay status reads, and toolkit mutations', async () => {
      const sshTarget = makeSshTarget({
        policy: makePolicy({ allowWrite: true }),
      });
      const registry = TargetRegistry.fromTargets(sshTarget.policy, [sshTarget]);

      const transport: HestiaTransport = {
        kind: 'ssh',
        targetId: sshTarget.id,
        async detectVersion(): Promise<string | null> {
          return '1.10.10';
        },
        async execute(): Promise<ExecutionResult> {
          return {
            ok: true,
            transport: 'ssh',
            targetId: sshTarget.id,
            command: 'v-list-sys-info',
            exitCode: 0,
            exitCodeInfo: getHestiaExitCode(0),
            stdout: '{}',
            stderr: '',
            truncated: false,
            durationMs: 2,
          };
        },
        async executeToolkitCommand(req): Promise<ExecutionResult> {
          if (req.scriptName === 'v-security-audit') {
            return {
              ok: true,
              transport: 'ssh',
              targetId: req.targetId,
              command: req.scriptName,
              exitCode: 0,
              exitCodeInfo: getHestiaExitCode(0),
              stdout: 'v-restic-manager\n',
              stderr: '',
              truncated: false,
              durationMs: 3,
            };
          }
          return {
            ok: true,
            transport: 'ssh',
            targetId: req.targetId,
            command: req.scriptName,
            exitCode: 0,
            exitCodeInfo: getHestiaExitCode(0),
            stdout: 'restic ok',
            stderr: '',
            truncated: false,
            durationMs: 5,
          };
        },
        async executeOverlayCommand(req): Promise<ExecutionResult> {
          return {
            ok: true,
            transport: 'ssh',
            targetId: req.targetId,
            command: req.name,
            exitCode: 0,
            exitCodeInfo: getHestiaExitCode(0),
            stdout: 'overlay ok',
            stderr: '',
            truncated: false,
            durationMs: 4,
          };
        },
        async readOverlayStatusFile(req): Promise<ExecutionResult> {
          return {
            ok: true,
            transport: 'ssh',
            targetId: req.targetId,
            command: req.name,
            exitCode: 0,
            exitCodeInfo: getHestiaExitCode(0),
            stdout: 'status ok',
            stderr: '',
            truncated: false,
            durationMs: 2,
          };
        },
      };

      const executor = createHestiaExecutor({
        registry,
        transportFactory: () => transport,
      });

      const overlayCmd: OverlayCommandDefinition = {
        name: 'custom_check',
        description: 'Custom read check',
        binaryPath: '/usr/local/bin/custom-check',
        risk: 'read',
        fixedArgs: ['--status'],
      };
      await executor.executeOverlayCommand({ definition: overlayCmd });

      const statusDef: OverlayStatusFileDefinition = {
        name: 'custom_status',
        description: 'Status file',
        path: '/var/log/hestia/custom-status.json',
      };
      await executor.readOverlayStatusFile({ definition: statusDef });

      await executor.executeToolkitMutation({
        scriptName: 'v-restic-manager',
        args: ['--status'],
        risk: 'write',
        dryRun: true,
      });

      executor.recordAuditEvent({
        targetId: sshTarget.id,
        tool: 'hestia_deep_host_diagnostics',
        command: 'deep_host_diagnostics',
        risk: 'read',
        decision: 'allow',
        ok: true,
        durationMs: 9,
      });

      const events = executor.getRecentAuditEvents();
      expect(events.map((e) => [e.tool, e.decision])).toEqual([
        ['overlay:custom_check', 'allow'],
        ['overlay:read:custom_status', 'allow'],
        ['toolkit:v-restic-manager', 'dry_run'],
        ['hestia_deep_host_diagnostics', 'allow'],
      ]);

      await executor.close();
    });
  });

  describe('runDoctorCli', () => {
    it('outputs redacted JSON and human reports and passes without creating audit files', async () => {
      const dir = makeTempDir();
      const nonExistentAuditFile = path.join(dir, 'future-audit.jsonl');
      const env: NodeJS.ProcessEnv = {
        HESTIACP_API_URL: 'https://panel.example.com:8083',
        HESTIACP_ACCESS_KEY: 'doctor-access-secret-999',
        HESTIACP_SECRET_KEY: 'doctor-secret-value-888',
        HESTIACP_TOOLSETS: 'ops',
        HESTIACP_AUDIT_LOG: nonExistentAuditFile,
      };

      let jsonOut = '';
      const jsonCode = await runDoctorCli({
        argv: ['--json'],
        env,
        serverVersion: '0.7.0',
        stdout: (s) => {
          jsonOut += s;
        },
      });

      expect(jsonCode).toBe(0);
      expect(existsSync(nonExistentAuditFile)).toBe(false);
      expect(jsonOut).not.toContain('doctor-access-secret-999');
      expect(jsonOut).not.toContain('doctor-secret-value-888');
      expect(jsonOut).not.toContain('\u2014');

      const parsed = JSON.parse(jsonOut) as DoctorReport;
      expect(parsed.ok).toBe(true);
      expect(parsed.serverVersion).toBe('0.7.0');
      expect(parsed.auditLogConfigured).toBe(true);
      expect(parsed.enabledToolsets).toEqual([
        'core',
        'diagnostics',
        'forensics',
        'serverops',
        'host',
        'upgrade',
        'knowledge',
      ]);
      expect(parsed.targets).toHaveLength(1);
      expect(parsed.targets[0]?.riskPosture).toBe('read-only');
      expect(parsed.checks.find((c) => c.name === 'catalog')?.ok).toBe(true);
      expect(parsed.checks.find((c) => c.name === 'knowledge')?.ok).toBe(true);

      let humanOut = '';
      const humanCode = await runDoctorCli({
        argv: [],
        env,
        serverVersion: '0.7.0',
        stdout: (s) => {
          humanOut += s;
        },
      });
      expect(humanCode).toBe(0);
      expect(humanOut).toContain('hestiacp-mcp doctor v0.7.0 (PASS)');
      expect(humanOut).not.toContain('\u2014');
      expect(humanOut).not.toContain('doctor-access-secret-999');
    });

    it('returns exit 1 on invalid toolsets or unsafe audit log target', async () => {
      const dir = makeTempDir();
      let outInvalidToolset = '';
      const code1 = await runDoctorCli({
        argv: ['--json'],
        env: { HESTIACP_TOOLSETS: 'not-a-toolset' },
        serverVersion: '0.7.0',
        stdout: (s) => {
          outInvalidToolset += s;
        },
      });
      expect(code1).toBe(1);
      const report1 = JSON.parse(outInvalidToolset) as DoctorReport;
      expect(report1.ok).toBe(false);
      expect(report1.checks.find((c) => c.name === 'registry')?.ok).toBe(false);

      let outDirAudit = '';
      const code2 = await runDoctorCli({
        argv: ['--json'],
        env: { HESTIACP_AUDIT_LOG: dir },
        serverVersion: '0.7.0',
        stdout: (s) => {
          outDirAudit += s;
        },
      });
      expect(code2).toBe(1);
      const report2 = JSON.parse(outDirAudit) as DoctorReport;
      expect(report2.checks.find((c) => c.name === 'auditLog')?.ok).toBe(false);
    });

    it('probes targets read-only when --probe is specified and redacts probe errors', async () => {
      const target = makeApiTarget();
      const registry = TargetRegistry.fromTargets(target.policy, [target]);

      let closed = false;
      let outPass = '';
      const codePass = await runDoctorCli({
        argv: ['--json', '--probe'],
        env: {},
        serverVersion: '0.7.0',
        registry,
        stdout: (s) => {
          outPass += s;
        },
        transportFactory: () => ({
          kind: 'api',
          targetId: target.id,
          async execute(): Promise<ExecutionResult> {
            throw new Error('unexpected execute');
          },
          async detectVersion(): Promise<string | null> {
            return '1.10.10';
          },
          async close(): Promise<void> {
            closed = true;
          },
        }),
      });

      expect(codePass).toBe(0);
      expect(closed).toBe(true);
      const passReport = JSON.parse(outPass) as DoctorReport;
      expect(passReport.targets[0]?.probe).toEqual({
        reachable: true,
        detectedVersion: '1.10.10',
        versionMatch: true,
      });

      let outFail = '';
      const codeFail = await runDoctorCli({
        argv: ['--json', '--probe'],
        env: {},
        serverVersion: '0.7.0',
        registry,
        stdout: (s) => {
          outFail += s;
        },
        transportFactory: () => ({
          kind: 'api',
          targetId: target.id,
          async execute(): Promise<ExecutionResult> {
            throw new Error('unexpected execute');
          },
          async detectVersion(): Promise<string | null> {
            throw new Error(`connect failed using ${target.secretKey}`);
          },
        }),
      });

      expect(codeFail).toBe(1);
      expect(outFail).not.toContain(target.secretKey);
      const failReport = JSON.parse(outFail) as DoctorReport;
      expect(failReport.targets[0]?.probe?.reachable).toBe(false);
      expect(failReport.targets[0]?.probe?.error).toContain(REDACTED_MARKER);
      expect(failReport.securityRequested).toBeUndefined();
      expect(failReport.securityChecks).toBeUndefined();
    });

    it('runs offline security posture checks with --security across POSIX and win32', async () => {
      const dir = makeTempDir('hestia-sec-doc-');
      const keyFile = path.join(dir, 'id_ed25519');
      const knownHostsFile = path.join(dir, 'known_hosts');
      const serversFile = path.join(dir, 'servers.json');
      const overlayDir = path.join(dir, 'overlay');
      const auditFile = path.join(dir, 'audit.jsonl');

      writeFileSync(keyFile, 'PRIVATE KEY PLACEHOLDER\n', 'utf8');
      writeFileSync(knownHostsFile, '203.0.113.10 ssh-ed25519 AAAA\n', 'utf8');
      writeFileSync(auditFile, '', 'utf8');
      mkdirSync(overlayDir);

      writeFileSync(
        serversFile,
        JSON.stringify({
          defaultTarget: 'prod-ssh',
          targets: {
            'prod-ssh': {
              transport: 'ssh',
              host: '203.0.113.10',
              user: 'hestia-mcp',
              privateKeyPath: keyFile,
              knownHostsPath: knownHostsFile,
              sshExecMode: 'sudo',
              strictHostKeyChecking: 'yes',
            },
          },
        }),
        'utf8',
      );

      if (process.platform !== 'win32') {
        chmodSync(keyFile, 0o600);
        chmodSync(serversFile, 0o600);
        chmodSync(auditFile, 0o600);
        chmodSync(overlayDir, 0o750);
      }

      // On win32, POSIX mode checks are cleanly skipped with OK (verify NTFS ACLs).
      let winOut = '';
      const winCode = await runDoctorCli({
        argv: ['--security', '--json'],
        env: {
          HESTIACP_SERVERS_FILE: serversFile,
          HESTIACP_OVERLAY_DIR: overlayDir,
          HESTIACP_AUDIT_LOG: auditFile,
        },
        serverVersion: '0.8.0',
        platform: 'win32',
        stdout: (s) => {
          winOut += s;
        },
      });
      expect(winCode).toBe(0);
      const winReport = JSON.parse(winOut) as DoctorReport;
      expect(winReport.ok).toBe(true);
      expect(winReport.securityRequested).toBe(true);
      expect(
        winReport.securityChecks?.some((c) => c.name === 'security:serversFile' && c.status === 'ok' && c.detail.includes('NTFS ACLs')),
      ).toBe(true);

      // Missing knownHostsPath / privateKeyPath fails with exit 1.
      const missingKeyEnv: NodeJS.ProcessEnv = {
        HESTIACP_TRANSPORT: 'ssh',
        HESTIACP_SSH_HOST: '203.0.113.10',
        HESTIACP_SSH_USER: 'hestia-mcp',
        HESTIACP_SSH_PRIVATE_KEY_PATH: path.join(dir, 'does-not-exist-key'),
        HESTIACP_SSH_KNOWN_HOSTS_PATH: path.join(dir, 'does-not-exist-kh'),
      };
      let missingOut = '';
      const missingCode = await runDoctorCli({
        argv: ['--security', '--json'],
        env: missingKeyEnv,
        serverVersion: '0.8.0',
        platform: 'win32',
        stdout: (s) => {
          missingOut += s;
        },
      });
      expect(missingCode).toBe(1);
      const missingReport = JSON.parse(missingOut) as DoctorReport;
      expect(missingReport.ok).toBe(false);
      expect(
        missingReport.securityChecks?.some((c) => c.name === 'security:privateKey:default' && c.status === 'fail'),
      ).toBe(true);
      expect(
        missingReport.securityChecks?.some((c) => c.name === 'security:knownHosts:default' && c.status === 'fail'),
      ).toBe(true);

      // POSIX open permissions fail when platform is POSIX (real chmod on POSIX, or synthetic mode bits on simulated POSIX).
      if (process.platform !== 'win32') {
        chmodSync(serversFile, 0o644);
        chmodSync(keyFile, 0o644);
        chmodSync(auditFile, 0o666);
        chmodSync(overlayDir, 0o777);
      }
      let posixFailOut = '';
      const posixFailCode = await runDoctorCli({
        argv: ['--security', '--json'],
        env: {
          HESTIACP_SERVERS_FILE: serversFile,
          HESTIACP_OVERLAY_DIR: overlayDir,
          HESTIACP_AUDIT_LOG: auditFile,
        },
        serverVersion: '0.8.0',
        platform: 'linux',
        stdout: (s) => {
          posixFailOut += s;
        },
      });
      expect(posixFailCode).toBe(1);
      const posixFailReport = JSON.parse(posixFailOut) as DoctorReport;
      expect(posixFailReport.ok).toBe(false);
      expect(
        posixFailReport.securityChecks?.some((c) => c.name === 'security:serversFile' && c.status === 'fail'),
      ).toBe(true);
      expect(
        posixFailReport.securityChecks?.some((c) => c.name === 'security:auditLog' && c.status === 'fail'),
      ).toBe(true);
      expect(
        posixFailReport.securityChecks?.some((c) => c.name === 'security:overlayDir' && c.status === 'fail'),
      ).toBe(true);

      if (process.platform !== 'win32') {
        chmodSync(serversFile, 0o600);
        chmodSync(keyFile, 0o600);
        chmodSync(auditFile, 0o600);
        chmodSync(overlayDir, 0o750);
      }

      // Symlink rejection in --security mode (best-effort when OS permits unprivileged symlinks).
      const symlinkKey = path.join(dir, 'id_ed25519_link');
      let symlinkCreated = false;
      try {
        symlinkSync(keyFile, symlinkKey);
        symlinkCreated = true;
      } catch {
        symlinkCreated = false;
      }
      if (symlinkCreated) {
        let symOut = '';
        const symCode = await runDoctorCli({
          argv: ['--security', '--json'],
          env: {
            HESTIACP_TRANSPORT: 'ssh',
            HESTIACP_SSH_HOST: '203.0.113.10',
            HESTIACP_SSH_USER: 'hestia-mcp',
            HESTIACP_SSH_PRIVATE_KEY_PATH: symlinkKey,
            HESTIACP_SSH_KNOWN_HOSTS_PATH: knownHostsFile,
          },
          serverVersion: '0.8.0',
          platform: 'win32',
          stdout: (s) => {
            symOut += s;
          },
        });
        expect(symCode).toBe(1);
        const symReport = JSON.parse(symOut) as DoctorReport;
        expect(
          symReport.securityChecks?.some((c) => c.name === 'security:privateKey:default' && c.status === 'fail'),
        ).toBe(true);
      }

      // WARN conditions still exit 0: direct mode, accept-new, unset knownHosts, inline secrets, risky flags, missing auditLog with mutations.
      const warnServersFile = path.join(dir, 'warn-servers.json');
      writeFileSync(
        warnServersFile,
        JSON.stringify({
          defaultTarget: 'api-inline',
          targets: {
            'api-inline': {
              transport: 'api',
              apiUrl: 'https://panel.example.com:8083',
              accessKey: 'inline-access-placeholder',
              secretKey: 'inline-secret-placeholder',
              policy: { allowWrite: true, allowUnverifiedVersion: true },
            },
            'ssh-direct': {
              transport: 'ssh',
              host: '203.0.113.11',
              user: 'hestia-mcp',
              sshExecMode: 'direct',
              strictHostKeyChecking: 'accept-new',
            },
          },
        }),
        'utf8',
      );
      if (process.platform !== 'win32') {
        chmodSync(warnServersFile, 0o600);
      }

      let warnOut = '';
      const warnCode = await runDoctorCli({
        argv: ['--security'],
        env: {
          HESTIACP_SERVERS_FILE: warnServersFile,
        },
        serverVersion: '0.8.0',
        platform: 'win32',
        stdout: (s) => {
          warnOut += s;
        },
      });
      expect(warnCode).toBe(0);
      expect(warnOut).toContain('Security Posture:');
      expect(warnOut).toContain('[WARN] security:inlineSecrets:api-inline');
      expect(warnOut).toContain('[WARN] security:knownHosts:ssh-direct');
      expect(warnOut).toContain('[WARN] security:sshExecMode:ssh-direct');
      expect(warnOut).toContain('[WARN] security:strictHostKeyChecking:ssh-direct');
      expect(warnOut).toContain('[WARN] security:riskyFlags');
      expect(warnOut).toContain('[WARN] security:mutationAuditLog');
      expect(warnOut).not.toContain('inline-secret-placeholder');
      expect(warnOut).not.toContain('\u2014');
    });
  });

  describe('runInitCli', () => {
    it('exits 1 when --mode is omitted while emitting stdout-only config snippets with --mode across clients', () => {
      let missingModeOut = '';
      let missingModeErr = '';
      const codeMissingMode = runInitCli({
        argv: [],
        serverVersion: '1.2.1',
        stdout: (s) => {
          missingModeOut += s;
        },
        stderr: (s) => {
          missingModeErr += s;
        },
      });
      expect(codeMissingMode).toBe(1);
      expect(missingModeOut).toBe('');
      expect(missingModeErr).toContain('--mode');
      expect(missingModeErr).toContain('basic');
      expect(missingModeErr).toContain('medium');
      expect(missingModeErr).toContain('pro');
      expect(missingModeErr).toContain('ultra');

      let genericOut = '';
      const codeGeneric = runInitCli({
        argv: ['--mode', 'basic'],
        serverVersion: '1.2.1',
        stdout: (s) => {
          genericOut += s;
        },
      });
      expect(codeGeneric).toBe(0);
      expect(genericOut).toContain('hestiacp-mcp init v1.2.1 (mode=basic');
      expect(genericOut).toContain('StrictHostKeyChecking=yes');
      expect(genericOut).toContain('HESTIACP_MODE');
      expect(genericOut).toContain('HESTIACP_TOOLSETS');
      expect(genericOut).toContain('doctor --print-sudoers --mode basic');
      expect(genericOut).toContain('advisor');
      expect(genericOut).toContain('acceptedChecks');
      expect(genericOut).not.toContain('\u2014');

      let helpOut = '';
      const codeHelp = runInitCli({
        argv: ['--help'],
        serverVersion: '1.2.1',
        stdout: (s) => {
          helpOut += s;
        },
      });
      expect(codeHelp).toBe(0);
      expect(helpOut).toContain('94 read-only');
      expect(helpOut).toContain('46 core + knowledge');
      expect(helpOut).toContain('47 starter tools');
      expect(helpOut).toContain('All 11 toolsets including mutations');
      expect(helpOut).toContain('--mode <mode>');
      expect(helpOut).toContain('--http');
      expect(helpOut).toContain('doctor --print-sudoers --mode <mode>');
      expect(helpOut).toContain('advisor.acceptedChecks');
      expect(helpOut).not.toContain('\u2014');

      let claudeJson = '';
      const codeClaude = runInitCli({
        argv: ['--mode', 'pro', '--client', 'claude', '--transport', 'api', '--toolsets', 'minimal', '--target', 'prod-eu', '--json'],
        serverVersion: '1.2.1',
        stdout: (s) => {
          claudeJson += s;
        },
      });
      expect(codeClaude).toBe(0);
      const parsed = JSON.parse(claudeJson) as InitReport;
      expect(parsed.ok).toBe(true);
      expect(parsed.serverVersion).toBe('1.2.1');
      expect(parsed.mode).toBe('pro');
      expect(parsed.client).toBe('claude');
      expect(parsed.transport).toBe('api');
      expect(parsed.targetId).toBe('prod-eu');
      expect(parsed.toolsets).toEqual(['core', 'knowledge']);
      expect(parsed.envPlaceholders.HESTIACP_MODE).toBe('pro');
      expect(parsed.envPlaceholders.HESTIACP_ACCESS_KEY).toBe('${HESTIACP_ACCESS_KEY}');
      expect(parsed.envPlaceholders.HESTIACP_SECRET_KEY).toBe('${HESTIACP_SECRET_KEY}');
      expect(JSON.stringify(parsed.serversFileSnippet)).toContain('accessKeyEnv');
      expect(JSON.stringify(parsed.serversFileSnippet)).toContain('secretKeyEnv');

      let vscodeJson = '';
      expect(
        runInitCli({
          argv: ['--mode', 'medium', '--client', 'vscode', '--json'],
          serverVersion: '1.2.1',
          stdout: (s) => {
            vscodeJson += s;
          },
        }),
      ).toBe(0);
      const vscodeParsed = JSON.parse(vscodeJson) as InitReport;
      expect(vscodeParsed.mode).toBe('medium');
      expect(vscodeParsed.mcpConfig).toHaveProperty('servers.hestiacp.type', 'stdio');

      let codexOut = '';
      expect(
        runInitCli({
          argv: ['--mode', 'basic', '--client', 'codex'],
          serverVersion: '1.2.1',
          stdout: (s) => {
            codexOut += s;
          },
        }),
      ).toBe(0);
      expect(codexOut).toContain('[mcp_servers.hestiacp]');
      expect(codexOut).toContain('HESTIACP_MODE = "basic"');
      expect(codexOut).toContain('HESTIACP_SSH_STRICT_HOST_KEY_CHECKING = "yes"');
    });

    it('rejects invalid flags, clients, transports, targets, and toolsets with exit 1', () => {
      const badArgsList: string[][] = [
        ['--unknown'],
        ['--client', 'invalid-client'],
        ['--transport', 'ftp'],
        ['--toolsets', 'nonexistent'],
        ['--target', '../bad'],
        ['--client'],
      ];

      for (const argv of badArgsList) {
        let out = '';
        let err = '';
        const code = runInitCli({
          argv,
          serverVersion: '0.8.0',
          stdout: (s) => {
            out += s;
          },
          stderr: (s) => {
            err += s;
          },
        });
        expect(code).toBe(1);
        expect(out).toBe('');
        expect(err.length).toBeGreaterThan(0);
      }
    });
  });
});
