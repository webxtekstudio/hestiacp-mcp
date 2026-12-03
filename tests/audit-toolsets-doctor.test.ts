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
      expect([...parseToolsets('ops')]).toEqual([
        'core',
        'diagnostics',
        'forensics',
        'serverops',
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
    });
  });
});
