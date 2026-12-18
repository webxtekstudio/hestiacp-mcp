import { createHash } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { request as httpRequest } from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { McpServer, type CallToolResult } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { getHestiaExitCode } from '../src/catalog/exit-codes.js';
import { getCommand, VERIFIED_HESTIA_VERSION } from '../src/catalog/query.js';
import { generateLiteralSudoers } from '../src/cli/sudoers.js';
import {
  type ApiTargetConfig,
  type SshTargetConfig,
} from '../src/config/env.js';
import { resolveModePolicy } from '../src/config/modes.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import { createDefaultPlatformProfile } from '../src/platform/profile.js';
import { PROMPT_COUNT, registerPrompts } from '../src/prompts/register-prompts.js';
import {
  AuditLogger,
  computeArgsHash,
  verifyAuditLogChain,
  verifyAuditLogSegments,
} from '../src/security/audit-log.js';
import { ConfirmationManager } from '../src/security/confirmation.js';
import { evaluateAndValidateInvocation } from '../src/security/policy.js';
import type { TargetPolicy } from '../src/security/types.js';
import { createHestiaMcpServer } from '../src/server.js';
import { createHestiaExecutor } from '../src/tools/executor.js';
import { registerForensicsTools } from '../src/tools/forensics.js';
import {
  executeHostMutationWithGates,
  registerHostMutationTools,
  registerHostReadTools,
} from '../src/tools/host-ops.js';
import { registerHostProUltraMutationTools } from '../src/tools/host/pro-ultra-ops.js';
import { parseTuningAdvisorOutput } from '../src/tools/host/tuning-advisor.js';
import {
  parseDiskUsageBreakdownProbe,
  registerDiskUsageBreakdownTool,
} from '../src/tools/serverops/disk-usage-breakdown.js';
import { registerSnapshotDiffTools } from '../src/tools/serverops/snapshot-diff.js';
import {
  registerUsefulMutationTools,
  registerUsefulTools,
} from '../src/tools/useful-tools/tools.js';
import {
  canonicalizeIpAddress,
  startHttpMcpServer,
} from '../src/transport/http-server.js';
import { buildStaticHealthCheckCommand } from '../src/transport/ssh/command-builders.js';
import { EXT_PROBE_IDS, registerExtProbes } from '../src/transport/ssh/ext-probes.js';
import {
  buildHostMutationCommand,
  HESTIACP_TOOLKIT_INSTALL_DIR,
  HESTIACP_TOOLKIT_REPO_URL,
} from '../src/transport/ssh/host-commands.js';
import { OPS_PROBE_IDS, registerOpsProbes } from '../src/transport/ssh/ops-probes.js';
import { getSshProbe } from '../src/transport/ssh/probe-registry.js';
import { runWithAbortSignal, type SshCommandRunner } from '../src/transport/ssh/semaphore.js';
import { SshHestiaTransport } from '../src/transport/ssh-transport.js';
import type {
  ExecutionRequest,
  ExecutionResult,
  HestiaTransport,
  HostMutationRequest,
} from '../src/transport/types.js';

const TEST_HTTP_TOKEN = 'v132-test-http-bearer-token-32-chars-minimum-ok';

function makePolicy(overrides: Partial<TargetPolicy> = {}): TargetPolicy {
  return {
    allowWrite: false,
    allowDestructive: false,
    allowSystem: false,
    allowNonInteractiveConfirm: false,
    allowUnverifiedVersion: false,
    allowInsecureHttp: false,
    timeoutMs: 15_000,
    longRunningTimeoutMs: 60_000,
    maxOutputBytes: 1_048_576,
    ...overrides,
  };
}

function makeSshTarget(
  overrides: Partial<SshTargetConfig> = {},
  policyOverrides: Partial<TargetPolicy> = {},
): SshTargetConfig {
  return {
    id: 'default',
    transport: 'ssh',
    host: '203.0.113.50',
    port: 22,
    user: 'hestia-mcp',
    privateKeyPath: '/home/op/.ssh/id_ed25519',
    strictHostKeyChecking: 'yes',
    sshExecMode: 'direct',
    binDir: '/usr/local/hestia/bin',
    expectedVersion: VERIFIED_HESTIA_VERSION,
    policy: makePolicy(policyOverrides),
    ...overrides,
  };
}

function makeApiTarget(
  overrides: Partial<ApiTargetConfig> = {},
  policyOverrides: Partial<TargetPolicy> = {},
): ApiTargetConfig {
  return {
    id: 'default',
    transport: 'api',
    apiUrl: 'https://panel.example.com:8083/api/',
    accessKey: 'test-access-key-secret-value',
    secretKey: 'test-secret-key-secret-value',
    expectedVersion: VERIFIED_HESTIA_VERSION,
    policy: makePolicy(policyOverrides),
    ...overrides,
  };
}

function makePlatformProbeStdout(toolkitInstalled = true): string {
  return [
    '---OS_RELEASE---',
    'ID=debian',
    'VERSION_ID="12"',
    'VERSION_CODENAME=bookworm',
    'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"',
    '---KERNEL---',
    'Linux host 6.1.0-18-amd64 #1 SMP x86_64 GNU/Linux',
    '---INIT---',
    'systemd=yes',
    '---EXEC---',
    'uid=0',
    'sudo=sudo',
    '---COREUTILS---',
    'stat_flavor=gnu',
    '---BINARIES---',
    'systemctl=/usr/bin/systemctl',
    'apt-get=/usr/bin/apt-get',
    '---TOOLKIT---',
    `TOOLKIT_INSTALLED=${toolkitInstalled ? 'yes' : 'no'}`,
    `TOOLKIT_VERSION=${toolkitInstalled ? '1.1.1' : 'none'}`,
  ].join('\n');
}

function findRealBashExecutable(): string | undefined {
  if (process.platform === 'win32') {
    const candidates = [
      'C:\\Program Files\\Git\\bin\\bash.exe',
      'C:\\Program Files\\Git\\usr\\bin\\bash.exe',
      'C:\\Program Files (x86)\\Git\\bin\\bash.exe',
    ];
    for (const candidate of candidates) {
      if (existsSync(candidate)) {
        return candidate;
      }
    }
    return undefined;
  }
  const probe = spawnSync('bash', ['-c', 'command -v git sha256sum'], { encoding: 'utf8' });
  return probe.status === 0 ? 'bash' : undefined;
}

function toBashPath(fsPath: string): string {
  if (process.platform === 'win32') {
    return fsPath
      .replace(/^([A-Za-z]):/, (_, drive: string) => `/${drive.toLowerCase()}`)
      .replace(/\\/g, '/');
  }
  return fsPath;
}

function extractBashInnerScript(command: string): string {
  const prefix = "bash -euo pipefail -c '";
  if (!command.startsWith(prefix) || !command.endsWith("'")) {
    throw new Error(`Unexpected bash command wrapper: ${command.slice(0, 80)}`);
  }
  const body = command.slice(prefix.length, -1);
  return body.replaceAll("'\\''", "'");
}

function sha256Utf8(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

async function rawHttpPost(options: {
  readonly host: string;
  readonly port: number;
  readonly path: string;
  readonly method?: string;
  readonly headers?: Record<string, string | string[]>;
  readonly body?: string;
}): Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: string }> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        host: options.host.includes(':') ? `[${options.host}]` : options.host,
        port: options.port,
        path: options.path,
        method: options.method ?? 'POST',
        headers: options.headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );
    req.on('error', reject);
    if (options.body !== undefined) {
      req.write(options.body);
    }
    req.end();
  });
}

describe('v1.3.2 integration suite: Toolkit <-> MCP, edge-case hardening, and Debian host control', () => {
  const tempDirs: string[] = [];
  const cleanups: Array<() => Promise<void> | void> = [];

  function makeTempDir(prefix: string): string {
    const dir = realpathSync.native(mkdtempSync(path.join(tmpdir(), prefix)));
    tempDirs.push(dir);
    return dir;
  }

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      if (fn) {
        await fn();
      }
    }
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop();
      if (dir) {
        rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  describe('Bloco A - Toolkit <-> MCP Integration', () => {
    it('executes real Git Bash verify_integrity against nested toolkit layout with toolkit-manifest.json and custom $HESTIA, plus recursive fallback', () => {
      const bashExe = findRealBashExecutable();
      if (!bashExe) {
        return;
      }

      const built = buildHostMutationCommand(
        {
          kind: 'toolkit_manage',
          targetId: 'default',
          action: 'verify_integrity',
          timeoutMs: 30_000,
          maxOutputBytes: 65_536,
        },
        'direct',
      );

      const root = makeTempDir('hestiacp-v132-tk-');
      const toolkitDir = path.join(root, 'toolkit');
      const customHestiaDir = path.join(root, 'custom-hestia');

      const files: Array<{
        readonly srcRel: string;
        readonly destRel: string;
        readonly moduleName: string;
        readonly optional: boolean;
        readonly content: string;
      }> = [
        {
          srcRel: 'scripts/exim-limit/v-add-exim-limit',
          destRel: 'bin/v-add-exim-limit',
          moduleName: 'exim-limit',
          optional: false,
          content: '#!/usr/bin/env bash\necho exim-limit\n',
        },
        {
          srcRel: 'scripts/backup-core-patches/bin/v-patch-core',
          destRel: 'bin/v-patch-core',
          moduleName: 'backup-core-patches',
          optional: false,
          content: '#!/usr/bin/env bash\necho patch-core\n',
        },
        {
          srcRel: 'scripts/security-audit/v-security-audit.d/01-sys.sh',
          destRel: 'bin/v-security-audit.d/01-sys.sh',
          moduleName: 'security-audit',
          optional: false,
          content: '#!/usr/bin/env bash\necho sec-audit-sub\n',
        },
        {
          srcRel: 'scripts/mail-forward-policy/inc/mail_forward_policy.php',
          destRel: 'web/inc/mail_forward_policy.php',
          moduleName: 'mail-forward-policy',
          optional: true,
          content: '<?php // mail forward policy\n',
        },
      ];

      for (const f of files) {
        const repoPath = path.join(toolkitDir, f.srcRel);
        const instPath = path.join(customHestiaDir, f.destRel);
        mkdirSync(path.dirname(repoPath), { recursive: true });
        mkdirSync(path.dirname(instPath), { recursive: true });
        writeFileSync(repoPath, f.content, 'utf8');
        writeFileSync(instPath, f.content, 'utf8');
        chmodSync(instPath, f.optional ? 0o644 : 0o755);
      }

      const manifestPath = path.join(toolkitDir, 'toolkit-manifest.json');
      const manifest = {
        schemaVersion: 1,
        files: files.map((f) => ({
          source: f.srcRel,
          destRelativeToHestia: f.destRel,
          module: f.moduleName,
          sha256: sha256Utf8(f.content),
          executable: !f.optional,
          optional: f.optional,
        })),
      };
      writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

      const gitRun = (args: string[]) => {
        const r = spawnSync('git', ['-C', toolkitDir, ...args], { encoding: 'utf8' });
        if (r.status !== 0) {
          throw new Error(`git ${args.join(' ')} failed: ${r.stderr}`);
        }
      };
      gitRun(['init', '-q']);
      gitRun(['config', 'user.email', 'test@example.com']);
      gitRun(['config', 'user.name', 'Test User']);
      gitRun(['remote', 'add', 'origin', HESTIACP_TOOLKIT_REPO_URL]);
      gitRun(['add', '.']);
      gitRun(['commit', '-q', '-m', 'init nested layout']);

      const innerScript = extractBashInnerScript(built.command).replaceAll(
        HESTIACP_TOOLKIT_INSTALL_DIR,
        toBashPath(toolkitDir),
      );

      const runWithCustomHestia = () =>
        spawnSync(bashExe, ['-euo', 'pipefail', '-c', innerScript], {
          encoding: 'utf8',
          env: {
            ...process.env,
            HESTIA: toBashPath(customHestiaDir),
          },
        });

      // (a) Clean manifest pass exits 0 against custom $HESTIA
      const cleanPass = runWithCustomHestia();
      expect(cleanPass.status).toBe(0);
      expect(cleanPass.stdout).toContain('TOOLKIT_VERIFIED_COUNT=4');
      expect(cleanPass.stdout).toContain(toBashPath(customHestiaDir));

      // (b) Tampered installed file (including nested .d/ helper) fails TOOLKIT_CHECKSUM_MISMATCH
      const nestedInst = path.join(customHestiaDir, 'bin/v-security-audit.d/01-sys.sh');
      writeFileSync(nestedInst, '#!/usr/bin/env bash\necho tampered\n', 'utf8');
      const tamperFail = runWithCustomHestia();
      expect(tamperFail.status).not.toBe(0);
      expect(tamperFail.stderr).toContain('TOOLKIT_CHECKSUM_MISMATCH');
      writeFileSync(nestedInst, files[2]!.content, 'utf8');

      // (c) Missing manifest-declared installed file fails TOOLKIT_MISSING_INSTALLED_SCRIPT
      const patchInst = path.join(customHestiaDir, 'bin/v-patch-core');
      rmSync(patchInst);
      const missingFail = runWithCustomHestia();
      expect(missingFail.status).not.toBe(0);
      expect(missingFail.stderr).toContain('TOOLKIT_MISSING_INSTALLED_SCRIPT');
      writeFileSync(patchInst, files[1]!.content, 'utf8');
      chmodSync(patchInst, 0o755);

      // (d) Without toolkit-manifest.json, fallback discovers scripts/<module>/v-* & scripts/backup-core-patches/bin/v-* cleanly
      rmSync(manifestPath);
      gitRun(['add', '-A']);
      gitRun(['commit', '-q', '-m', 'remove manifest to test recursive fallback']);
      const fallbackPass = runWithCustomHestia();
      expect(fallbackPass.status).toBe(0);
      expect(fallbackPass.stdout).toContain('TOOLKIT_VERIFIED_COUNT=2');
      expect(fallbackPass.stdout).toContain('v-add-exim-limit');
      expect(fallbackPass.stdout).toContain('v-patch-core');
    }, 15_000);

    it('handles install/update lock-busy (exit 75 + TOOLKIT_LOCK_BUSY without TOOLKIT_ACTION) and maps classifyFailure', async () => {
      const bashExe = findRealBashExecutable();
      if (bashExe) {
        const root = makeTempDir('hestiacp-v132-lock-');
        const toolkitDir = path.join(root, 'toolkit');
        const fakeBin = path.join(root, 'fake-bin');
        mkdirSync(toolkitDir, { recursive: true });
        mkdirSync(fakeBin, { recursive: true });

        writeFileSync(
          path.join(toolkitDir, 'install.sh'),
          "#!/usr/bin/env bash\necho 'TOOLKIT_LOCK_BUSY: locked' >&2\nexit 75\n",
          'utf8',
        );
        const gitRun = (args: string[]) => {
          const r = spawnSync('git', ['-C', toolkitDir, ...args], { encoding: 'utf8' });
          if (r.status !== 0) {
            throw new Error(`git ${args.join(' ')} failed: ${r.stderr}`);
          }
        };
        gitRun(['init', '-q']);
        gitRun(['config', 'user.email', 'test@example.com']);
        gitRun(['config', 'user.name', 'Test User']);
        gitRun(['remote', 'add', 'origin', HESTIACP_TOOLKIT_REPO_URL]);
        gitRun(['add', '.']);
        gitRun(['commit', '-q', '-m', 'init']);
        const headShaRes = spawnSync('git', ['-C', toolkitDir, 'rev-parse', 'HEAD'], { encoding: 'utf8' });
        if (headShaRes.status !== 0) {
          throw new Error(`git rev-parse HEAD failed: ${headShaRes.stderr}`);
        }
        const headSha = headShaRes.stdout.trim();

        const stageParent = path.join(root, 'stage-parent');
        const lockDir = path.join(root, 'lock-dir');
        mkdirSync(stageParent, { recursive: true });
        mkdirSync(lockDir, { recursive: true });

        // Shim git so clone/fetch operate against local toolkitDir while preserving origin URL check
        const realGitProbe = spawnSync(bashExe, ['-c', 'command -v git'], { encoding: 'utf8' });
        const realGit = realGitProbe.stdout.trim() || 'git';
        writeFileSync(
          path.join(fakeBin, 'git'),
          [
            '#!/usr/bin/env bash',
            'case " $* " in',
            '  *" clone "*)',
            '    dest=""',
            '    for a in "$@"; do dest="$a"; done',
            `    "${realGit}" clone --no-checkout ${JSON.stringify(toBashPath(toolkitDir))} "$dest" >/dev/null 2>&1`,
            `    "${realGit}" -C "$dest" remote set-url origin ${JSON.stringify(HESTIACP_TOOLKIT_REPO_URL)}`,
            `    "${realGit}" -C "$dest" fetch ${JSON.stringify(toBashPath(toolkitDir))} HEAD >/dev/null 2>&1`,
            '    exit 0 ;;',
            '  *" fetch "*)',
            '    exit 0 ;;',
            'esac',
            `exec "${realGit}" "$@"`,
          ].join('\n'),
          { encoding: 'utf8', mode: 0o755 },
        );

        const updateBuilt = buildHostMutationCommand(
          {
            kind: 'toolkit_manage',
            targetId: 'default',
            action: 'update',
            resolvedSha: headSha,
            timeoutMs: 30_000,
            maxOutputBytes: 65_536,
          },
          'direct',
        );
        const patchedUpdateScript = [
          `export LOCK_DIR_OVERRIDE=${JSON.stringify(toBashPath(lockDir))}`,
          `export PATH=${JSON.stringify(toBashPath(fakeBin))}:"$PATH"`,
          updateBuilt.command
            .replaceAll(HESTIACP_TOOLKIT_INSTALL_DIR, toBashPath(toolkitDir))
            .replaceAll('/var/tmp', toBashPath(stageParent)),
        ].join('\n');
        const lockRes = spawnSync(bashExe, ['-c', patchedUpdateScript], {
          encoding: 'utf8',
        });
        expect(lockRes.status).toBe(75);
        expect(lockRes.stderr).toContain('TOOLKIT_LOCK_BUSY');
        expect(lockRes.stdout).not.toContain('TOOLKIT_ACTION=');
      }

      // End-to-end MCP classifyFailure mapping for TOOLKIT_LOCK_BUSY
      const target = makeSshTarget({
        sshExecMode: 'direct',
        user: 'root',
        policy: makePolicy({ ...resolveModePolicy('pro'), allowNonInteractiveConfirm: true }),
      });
      const registry = TargetRegistry.fromTargets(target.policy, [target]);
      const runner: SshCommandRunner = async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('hestia.conf')) {
          return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
        }
        if (cmd.includes('ls-remote')) {
          return { exitCode: 0, stdout: `TOOLKIT_RESOLVED_SHA=${'b'.repeat(40)}\n`, stderr: '' };
        }
        return {
          exitCode: 75,
          stdout: '',
          stderr: 'TOOLKIT_LOCK_BUSY\n',
        };
      };
      const executor = createHestiaExecutor({
        registry,
        transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
      });
      const server = new McpServer({ name: 'tk-lock-test', version: '1.0.0' }, { capabilities: { tools: {} } });
      registerUsefulMutationTools(server, registry, executor);
      const client = new Client({ name: 'tk-lock-client', version: '1.0.0' });
      const [cTx, sTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([client.connect(cTx), server.connect(sTx)]);
      cleanups.push(async () => {
        await client.close();
        await server.close();
        await executor.close();
      });

      const dry = (await client.callTool({
        name: 'hestia_toolkit_manage',
        arguments: { action: 'install', dry_run: true },
      })) as CallToolResult;
      const token = (dry.structuredContent as { confirmationToken: string }).confirmationToken;
      const exec = (await client.callTool({
        name: 'hestia_toolkit_manage',
        arguments: {
          action: 'install',
          dry_run: false,
          confirm: true,
          confirmationToken: token,
        },
      })) as CallToolResult;
      expect(exec.isError).toBe(true);
      expect(exec.structuredContent).toMatchObject({
        ok: false,
        reasonCode: 'TOOLKIT_LOCK_BUSY',
      });
    }, 15_000);

    it('rejects sshExecMode=sudo for install/update with SUDO_LITERAL_UNSUPPORTED while allowing verify_integrity', async () => {
      const target = makeSshTarget({
        sshExecMode: 'sudo',
        policy: makePolicy({ ...resolveModePolicy('pro'), allowNonInteractiveConfirm: true }),
      });
      const registry = TargetRegistry.fromTargets(target.policy, [target]);
      const runner: SshCommandRunner = async () => ({
        exitCode: 0,
        stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`,
        stderr: '',
      });
      const executor = createHestiaExecutor({
        registry,
        transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
      });
      const server = new McpServer({ name: 'tk-sudo-test', version: '1.0.0' }, { capabilities: { tools: {} } });
      registerUsefulMutationTools(server, registry, executor);
      const client = new Client({ name: 'tk-sudo-client', version: '1.0.0' });
      const [cTx, sTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([client.connect(cTx), server.connect(sTx)]);
      cleanups.push(async () => {
        await client.close();
        await server.close();
        await executor.close();
      });

      for (const action of ['install', 'update'] as const) {
        const res = (await client.callTool({
          name: 'hestia_toolkit_manage',
          arguments: { action, dry_run: true },
        })) as CallToolResult;
        expect(res.isError).toBe(true);
        expect(res.structuredContent).toMatchObject({
          ok: false,
          reasonCode: 'SUDO_LITERAL_UNSUPPORTED',
        });
      }

      const verifyRes = (await client.callTool({
        name: 'hestia_toolkit_manage',
        arguments: { action: 'verify_integrity', dry_run: true },
      })) as CallToolResult;
      expect(verifyRes.isError).not.toBe(true);
      expect(verifyRes.structuredContent).toMatchObject({
        ok: true,
        dryRun: true,
      });
    });

    it('passes ["--no-email"] in hestia_system_report and surfaces toolkit_checkout_state in hestia_useful_tools_status', async () => {
      let checkoutPresent = true;
      const toolkitCalls: Array<{ script: string; args: readonly string[] }> = [];
      const target = makeSshTarget({
        policy: makePolicy(resolveModePolicy('basic')),
      });
      const registry = TargetRegistry.fromTargets(target.policy, [target]);
      const runner: SshCommandRunner = async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('hestia.conf')) {
          return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
        }
        if (cmd === 'ls -1 /usr/local/hestia/bin') {
          return { exitCode: 0, stdout: 'v-system-report\n', stderr: '' };
        }
        if (cmd.includes('TOOLKIT_REPO_PATH=')) {
          if (!checkoutPresent) {
            return {
              exitCode: 0,
              stdout: [
                'TOOLKIT_REPO_PATH=none',
                'TOOLKIT_GIT_HEAD=none',
                'HAS_TOOLKIT_MANIFEST=no',
                'CRON_FILE_PRESENT=no',
                'INSTALLED_HOOKS=none',
              ].join('\n'),
              stderr: '',
            };
          }
          return {
            exitCode: 0,
            stdout: [
              'TOOLKIT_REPO_PATH=/usr/local/hestiacp-toolkit',
              'TOOLKIT_GIT_HEAD=deadbeefdeadbeefdeadbeefdeadbeefdeadbeef',
              'HAS_TOOLKIT_MANIFEST=yes',
              'SYSTEM_REPORT_NO_EMAIL_SUPPORT=yes',
              'CRON_FILE_PRESENT=yes',
              'INSTALLED_HOOKS=v-backup-user-hook,v-backup-users-retention-hook',
            ].join('\n'),
            stderr: '',
          };
        }
        if (cmd.includes('v-system-report')) {
          toolkitCalls.push({ script: 'v-system-report', args: cmd.includes('--no-email') ? ['--no-email'] : [] });
          return { exitCode: 0, stdout: 'SYSTEM_REPORT_OK', stderr: '' };
        }
        return { exitCode: 0, stdout: '', stderr: '' };
      };

      const executor = createHestiaExecutor({
        registry,
        transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
      });
      const server = new McpServer({ name: 'tk-status-test', version: '1.0.0' }, { capabilities: { tools: {} } });
      registerUsefulTools(server, executor);
      const client = new Client({ name: 'tk-status-client', version: '1.0.0' });
      const [cTx, sTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([client.connect(cTx), server.connect(sTx)]);
      cleanups.push(async () => {
        await client.close();
        await server.close();
        await executor.close();
      });

      const statusPresent = (await client.callTool({
        name: 'hestia_useful_tools_status',
        arguments: {},
      })) as CallToolResult;
      expect(statusPresent.isError).not.toBe(true);
      expect(statusPresent.structuredContent).toMatchObject({
        ok: true,
        toolkitRepoPath: '/usr/local/hestiacp-toolkit',
        toolkitGitHead: 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeef',
        hasToolkitManifest: true,
        cronFilePresent: true,
        installedHooks: ['v-backup-user-hook', 'v-backup-users-retention-hook'],
      });

      const sysReport = (await client.callTool({
        name: 'hestia_system_report',
        arguments: {},
      })) as CallToolResult;
      expect(sysReport.isError).not.toBe(true);
      expect(toolkitCalls).toEqual([{ script: 'v-system-report', args: ['--no-email'] }]);

      // Separate transport instance (avoids 30s WeakMap cache) verifying graceful degradation when absent
      checkoutPresent = false;
      const executor2 = createHestiaExecutor({
        registry,
        transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
      });
      const server2 = new McpServer({ name: 'tk-absent-test', version: '1.0.0' }, { capabilities: { tools: {} } });
      registerUsefulTools(server2, executor2);
      const client2 = new Client({ name: 'tk-absent-client', version: '1.0.0' });
      const [cTx2, sTx2] = InMemoryTransport.createLinkedPair();
      await Promise.all([client2.connect(cTx2), server2.connect(sTx2)]);
      cleanups.push(async () => {
        await client2.close();
        await server2.close();
        await executor2.close();
      });

      const statusAbsent = (await client2.callTool({
        name: 'hestia_useful_tools_status',
        arguments: {},
      })) as CallToolResult;
      expect(statusAbsent.isError).not.toBe(true);
      const scAbsent = statusAbsent.structuredContent as Record<string, unknown>;
      expect(scAbsent['ok']).toBe(true);
      expect(scAbsent['toolkitRepoPath']).toBeUndefined();
      expect(scAbsent['toolkitGitHead']).toBeUndefined();
      expect(scAbsent['hasToolkitManifest']).toBe(false);
      expect(scAbsent['cronFilePresent']).toBe(false);
      expect(scAbsent['installedHooks']).toEqual([]);
    });

    it('C1: passes verify_integrity with OPTIONAL_MISSING for absent optional web/* while failing tampered optional web/* and missing mandatory bin/*', () => {
      const bashExe = findRealBashExecutable();
      if (!bashExe) {
        return;
      }

      const built = buildHostMutationCommand(
        {
          kind: 'toolkit_manage',
          targetId: 'default',
          action: 'verify_integrity',
          timeoutMs: 30_000,
          maxOutputBytes: 65_536,
        },
        'direct',
      );

      const root = makeTempDir('hestiacp-v132-c1-');
      const toolkitDir = path.join(root, 'toolkit');
      const customHestiaDir = path.join(root, 'hestia');

      const binContent = '#!/usr/bin/env bash\necho bin-ok\n';
      const webContent = '<?php // optional web patch\n';
      const binRepoPath = path.join(toolkitDir, 'scripts/exim-limit/v-add-exim-limit');
      const binInstPath = path.join(customHestiaDir, 'bin/v-add-exim-limit');
      const webRepoPath = path.join(toolkitDir, 'scripts/mail-forward-policy/inc/mail_forward_policy.php');
      const webInstPath = path.join(customHestiaDir, 'web/inc/mail_forward_policy.php');

      mkdirSync(path.dirname(binRepoPath), { recursive: true });
      mkdirSync(path.dirname(binInstPath), { recursive: true });
      mkdirSync(path.dirname(webRepoPath), { recursive: true });
      writeFileSync(binRepoPath, binContent, 'utf8');
      writeFileSync(binInstPath, binContent, 'utf8');
      chmodSync(binInstPath, 0o755);
      writeFileSync(webRepoPath, webContent, 'utf8');

      const manifest = {
        schemaVersion: 1,
        files: [
          {
            source: 'scripts/exim-limit/v-add-exim-limit',
            destRelativeToHestia: 'bin/v-add-exim-limit',
            module: 'exim-limit',
            sha256: sha256Utf8(binContent),
            executable: true,
            optional: false,
          },
          {
            source: 'scripts/mail-forward-policy/inc/mail_forward_policy.php',
            destRelativeToHestia: 'web/inc/mail_forward_policy.php',
            module: 'mail-forward-policy',
            sha256: sha256Utf8(webContent),
            executable: false,
            optional: true,
          },
        ],
      };
      writeFileSync(path.join(toolkitDir, 'toolkit-manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

      const gitRun = (args: string[]) => {
        const r = spawnSync('git', ['-C', toolkitDir, ...args], { encoding: 'utf8' });
        if (r.status !== 0) {
          throw new Error(`git ${args.join(' ')} failed: ${r.stderr}`);
        }
      };
      gitRun(['init', '-q']);
      gitRun(['config', 'user.email', 'test@example.com']);
      gitRun(['config', 'user.name', 'Test User']);
      gitRun(['remote', 'add', 'origin', HESTIACP_TOOLKIT_REPO_URL]);
      gitRun(['add', '.']);
      gitRun(['commit', '-q', '-m', 'c1 manifest']);

      const innerScript = extractBashInnerScript(built.command).replaceAll(
        HESTIACP_TOOLKIT_INSTALL_DIR,
        toBashPath(toolkitDir),
      );
      const runVerify = () =>
        spawnSync(bashExe, ['-euo', 'pipefail', '-c', innerScript], {
          encoding: 'utf8',
          env: {
            ...process.env,
            HESTIA: toBashPath(customHestiaDir),
          },
        });

      // Optional web/* missing on disk -> passes with OPTIONAL_MISSING
      const optionalMissingRes = runVerify();
      expect(optionalMissingRes.status).toBe(0);
      expect(optionalMissingRes.stdout).toContain('OPTIONAL_MISSING');
      expect(optionalMissingRes.stdout).toContain('TOOLKIT_VERIFIED_COUNT=1');

      // Optional web/* present on disk but tampered -> fails TOOLKIT_CHECKSUM_MISMATCH
      mkdirSync(path.dirname(webInstPath), { recursive: true });
      writeFileSync(webInstPath, '<?php // tampered\n', 'utf8');
      const optionalTamperedRes = runVerify();
      expect(optionalTamperedRes.status).not.toBe(0);
      expect(optionalTamperedRes.stderr).toContain('TOOLKIT_CHECKSUM_MISMATCH');
      rmSync(webInstPath);

      // Mandatory bin/* missing on disk -> fails TOOLKIT_MISSING_INSTALLED_SCRIPT
      rmSync(binInstPath);
      const mandatoryMissingRes = runVerify();
      expect(mandatoryMissingRes.status).not.toBe(0);
      expect(mandatoryMissingRes.stderr).toContain('TOOLKIT_MISSING_INSTALLED_SCRIPT');
    }, 15_000);

    it('C2: includes v-system-report --no-email in sudoers generator and examples/sudoers.hestiacp-mcp.example', () => {
      const sudoersText = generateLiteralSudoers();
      expect(sudoersText).not.toContain('/usr/local/hestia/bin/v-system-report ""');
      expect(sudoersText).toContain('/usr/local/hestia/bin/v-system-report --no-email');

      const examplePath = path.resolve(import.meta.dirname, '..', 'examples', 'sudoers.hestiacp-mcp.example');
      const exampleText = readFileSync(examplePath, 'utf8');
      expect(exampleText).not.toContain('# hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-system-report ""');
      expect(exampleText).toContain(
        '# hestia-mcp ALL=(root) NOPASSWD: /usr/local/hestia/bin/v-system-report --no-email',
      );
    });

    it('H1 + H2: enforces git safe.directory and rejects manifest pipe/newline smuggling, schemaVersion !== 1, and unsafe $HESTIA traversal/symlinks', () => {
      const verifyCmd = buildHostMutationCommand(
        {
          kind: 'toolkit_manage',
          targetId: 'default',
          action: 'verify_integrity',
          timeoutMs: 30_000,
          maxOutputBytes: 65_536,
        },
        'sudo',
      );
      expect(verifyCmd.command).toContain('-c "safe.directory=$tk_dir"');
      expect(verifyCmd.command).toContain('no_sym "$hestia_root"');

      const checkoutCmd = buildStaticHealthCheckCommand('toolkit_checkout_state', 'sudo', createDefaultPlatformProfile());
      expect(checkoutCmd.command).toContain('git -c "safe.directory=$d" -C "$d" rev-parse HEAD');

      const bashExe = findRealBashExecutable();
      if (!bashExe) {
        return;
      }

      const root = makeTempDir('hestiacp-v132-h1h2-');
      const toolkitDir = path.join(root, 'toolkit');
      const customHestiaDir = path.join(root, 'hestia');
      const binContent = '#!/usr/bin/env bash\necho ok\n';
      const binRepoPath = path.join(toolkitDir, 'scripts/exim-limit/v-add-exim-limit');
      const binInstPath = path.join(customHestiaDir, 'bin/v-add-exim-limit');
      mkdirSync(path.dirname(binRepoPath), { recursive: true });
      mkdirSync(path.dirname(binInstPath), { recursive: true });
      writeFileSync(binRepoPath, binContent, 'utf8');
      writeFileSync(binInstPath, binContent, 'utf8');

      const validManifest = {
        schemaVersion: 1,
        files: [
          {
            source: 'scripts/exim-limit/v-add-exim-limit',
            destRelativeToHestia: 'bin/v-add-exim-limit',
            module: 'exim-limit',
            sha256: sha256Utf8(binContent),
            executable: true,
            optional: false,
          },
        ],
      };
      const manifestPath = path.join(toolkitDir, 'toolkit-manifest.json');
      writeFileSync(manifestPath, `${JSON.stringify(validManifest, null, 2)}\n`, 'utf8');

      const gitRun = (args: string[]) => {
        const r = spawnSync('git', ['-C', toolkitDir, ...args], { encoding: 'utf8' });
        if (r.status !== 0) {
          throw new Error(`git ${args.join(' ')} failed: ${r.stderr}`);
        }
      };
      gitRun(['init', '-q']);
      gitRun(['config', 'user.email', 'test@example.com']);
      gitRun(['config', 'user.name', 'Test User']);
      gitRun(['remote', 'add', 'origin', HESTIACP_TOOLKIT_REPO_URL]);
      gitRun(['add', '.']);
      gitRun(['commit', '-q', '-m', 'h1h2 init']);

      const directVerify = buildHostMutationCommand(
        {
          kind: 'toolkit_manage',
          targetId: 'default',
          action: 'verify_integrity',
          timeoutMs: 30_000,
          maxOutputBytes: 65_536,
        },
        'direct',
      );
      const innerScript = extractBashInnerScript(directVerify.command).replaceAll(
        HESTIACP_TOOLKIT_INSTALL_DIR,
        toBashPath(toolkitDir),
      );

      const runWithHestia = (hestiaVal: string) =>
        spawnSync(bashExe, ['-euo', 'pipefail', '-c', innerScript], {
          encoding: 'utf8',
          env: {
            ...process.env,
            HESTIA: hestiaVal,
          },
        });

      // Traversal and root $HESTIA rejected
      const traversalRes = runWithHestia(`${toBashPath(root)}/../escape`);
      expect(traversalRes.status).not.toBe(0);
      expect(traversalRes.stderr).toContain('TOOLKIT_INVALID_HESTIA_ROOT');

      const rootRes = runWithHestia('/');
      expect(rootRes.status).not.toBe(0);
      expect(rootRes.stderr).toContain('TOOLKIT_INVALID_HESTIA_ROOT');

      // Symlinked $HESTIA refused when symlink creation is permitted on host OS
      const symlinkHestia = path.join(root, 'hestia-link');
      let symlinkCreated = false;
      try {
        symlinkSync(customHestiaDir, symlinkHestia, 'dir');
        symlinkCreated = true;
      } catch {
        symlinkCreated = false;
      }
      if (symlinkCreated) {
        const symRes = runWithHestia(toBashPath(symlinkHestia));
        expect(symRes.status).not.toBe(0);
        expect(symRes.stderr).toContain('TOOLKIT_SYMLINK_REFUSED');
      }

      // schemaVersion !== 1 rejected
      writeFileSync(
        manifestPath,
        `${JSON.stringify({ ...validManifest, schemaVersion: 2 }, null, 2)}\n`,
        'utf8',
      );
      gitRun(['add', 'toolkit-manifest.json']);
      gitRun(['commit', '-q', '-m', 'schema v2']);
      const badSchemaRes = runWithHestia(toBashPath(customHestiaDir));
      expect(badSchemaRes.status).not.toBe(0);
      expect(badSchemaRes.stderr).toContain('TOOLKIT_MANIFEST_INVALID_ENTRY');

      // Pipe and newline smuggling in manifest rejected
      const smuggledRaw = JSON.stringify({
        schemaVersion: 1,
        files: [
          {
            source: `scripts/exim-limit/v-add-exim-limit|bin/v-add-exim-limit|${sha256Utf8(binContent)}\n`,
            destRelativeToHestia: 'bin/evil',
            module: 'exim-limit',
            sha256: '0'.repeat(64),
            executable: true,
            optional: false,
          },
        ],
      });
      writeFileSync(manifestPath, `${smuggledRaw}\n`, 'utf8');
      gitRun(['add', 'toolkit-manifest.json']);
      gitRun(['commit', '-q', '-m', 'smuggle pipe newline']);
      const smuggleRes = runWithHestia(toBashPath(customHestiaDir));
      expect(smuggleRes.status).not.toBe(0);
      expect(smuggleRes.stderr).toContain('TOOLKIT_MANIFEST_INVALID_ENTRY');
    }, 15_000);

    it('C3: rejects sudo mode on apt_security_upgrade and ultra_bulk_cleanup, maps UNATTENDED_UPGRADE_REQUIRED, and skips apt-get update when unattended-upgrade is missing', async () => {
      expect(() =>
        buildHostMutationCommand(
          {
            kind: 'apt_security_upgrade',
            targetId: 'default',
            mode: 'security_only',
            timeoutMs: 60_000,
            maxOutputBytes: 65_536,
          },
          'sudo',
        ),
      ).toThrow(/SUDO_LITERAL_UNSUPPORTED/);

      expect(() =>
        buildHostMutationCommand(
          {
            kind: 'ultra_bulk_cleanup',
            targetId: 'default',
            actions: ['apt_clean'],
            timeoutMs: 60_000,
            maxOutputBytes: 65_536,
          },
          'sudo',
        ),
      ).toThrow(/SUDO_LITERAL_UNSUPPORTED/);

      // MCP tool-level sudo rejections and UNATTENDED_UPGRADE_REQUIRED classification
      const sudoTarget = makeSshTarget({
        id: 'sudo-ultra',
        sshExecMode: 'sudo',
        policy: makePolicy({ ...resolveModePolicy('ultra'), allowNonInteractiveConfirm: true }),
      });
      const directTarget = makeSshTarget({
        id: 'direct-ultra',
        sshExecMode: 'direct',
        policy: makePolicy({ ...resolveModePolicy('ultra'), allowNonInteractiveConfirm: true }),
      });
      const registry = TargetRegistry.fromTargets(sudoTarget.policy, [sudoTarget, directTarget]);
      const runner: SshCommandRunner = async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('hestia.conf') && !cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
        }
        if (cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: makePlatformProbeStdout(true), stderr: '' };
        }
        if (cmd.includes('UNATTENDED_UPGRADE_REQUIRED')) {
          return { exitCode: 2, stdout: '---PRE_DPKG_AUDIT---\nDPKG_AUDIT=clean\n', stderr: 'UNATTENDED_UPGRADE_REQUIRED\n' };
        }
        return { exitCode: 0, stdout: 'OK', stderr: '' };
      };
      const executor = createHestiaExecutor({
        registry,
        transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
      });
      const server = new McpServer({ name: 'c3-ultra-test', version: '1.0.0' }, { capabilities: { tools: {} } });
      registerHostProUltraMutationTools(server, registry, executor);
      const client = new Client({ name: 'c3-ultra-client', version: '1.0.0' });
      const [cTx, sTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([client.connect(cTx), server.connect(sTx)]);
      cleanups.push(async () => {
        await client.close();
        await server.close();
        await executor.close();
      });

      const aptSudoRes = (await client.callTool({
        name: 'hestia_ultra_apt_security_upgrade',
        arguments: { targetId: 'sudo-ultra', mode: 'security_only' },
      })) as CallToolResult;
      expect(aptSudoRes.isError).toBe(true);
      expect(aptSudoRes.structuredContent).toMatchObject({ ok: false, reasonCode: 'SUDO_LITERAL_UNSUPPORTED' });

      const bulkSudoRes = (await client.callTool({
        name: 'hestia_ultra_bulk_cleanup',
        arguments: { targetId: 'sudo-ultra', actions: ['apt_clean'] },
      })) as CallToolResult;
      expect(bulkSudoRes.isError).toBe(true);
      expect(bulkSudoRes.structuredContent).toMatchObject({ ok: false, reasonCode: 'SUDO_LITERAL_UNSUPPORTED' });

      const aptDry = (await client.callTool({
        name: 'hestia_ultra_apt_security_upgrade',
        arguments: { targetId: 'direct-ultra', mode: 'security_only' },
      })) as CallToolResult;
      const tok = (aptDry.structuredContent as { confirmationToken: string }).confirmationToken;
      const aptMissingUnattended = (await client.callTool({
        name: 'hestia_ultra_apt_security_upgrade',
        arguments: {
          targetId: 'direct-ultra',
          mode: 'security_only',
          dryRun: false,
          confirm: true,
          confirmationToken: tok,
        },
      })) as CallToolResult;
      expect(aptMissingUnattended.isError).toBe(true);
      expect(aptMissingUnattended.structuredContent).toMatchObject({
        ok: false,
        reasonCode: 'UNATTENDED_UPGRADE_REQUIRED',
      });

      // Real bash: verify apt-get update is NOT executed when unattended-upgrade is missing
      const bashExe = findRealBashExecutable();
      if (bashExe) {
        const built = buildHostMutationCommand(
          {
            kind: 'apt_security_upgrade',
            targetId: 'direct-ultra',
            mode: 'security_only',
            timeoutMs: 60_000,
            maxOutputBytes: 65_536,
          },
          'direct',
        );
        const root = makeTempDir('hestiacp-v132-c3-bash-');
        const fakeBin = path.join(root, 'bin');
        const aptMarker = path.join(root, 'apt-update-called');
        mkdirSync(fakeBin, { recursive: true });
        writeFileSync(path.join(fakeBin, 'dpkg'), '#!/usr/bin/env bash\nexit 0\n', { encoding: 'utf8', mode: 0o755 });
        writeFileSync(
          path.join(fakeBin, 'apt-get'),
          `#!/usr/bin/env bash\ntouch ${toBashPath(aptMarker)}\nexit 0\n`,
          { encoding: 'utf8', mode: 0o755 },
        );
        const fakeBinPosix = toBashPath(fakeBin);
        const patched = built.command
          .replaceAll('/usr/bin/dpkg', `${fakeBinPosix}/dpkg`)
          .replaceAll('/usr/bin/apt-get', `${fakeBinPosix}/apt-get`)
          .replaceAll('/usr/bin/unattended-upgrade', `${fakeBinPosix}/missing-unattended-upgrade`);
        const res = spawnSync(bashExe, ['-c', patched], {
          encoding: 'utf8',
          env: { ...process.env, PATH: `${fakeBinPosix}:/usr/bin:/bin` },
        });
        expect(res.status).toBe(2);
        expect(res.stderr).toContain('UNATTENDED_UPGRADE_REQUIRED');
        expect(existsSync(aptMarker)).toBe(false);
      }
    });
  });

  describe('Bloco A - v1.3.1 Edge-Case Hardening Fixes', () => {
    it('denies bulk domain/database commands with SCOPE_DENIED when allowedDomains scope is configured', () => {
      const target = makeApiTarget(
        {},
        {
          ...resolveModePolicy('ultra'),
          allowedDomains: ['allowed.example.com'],
        },
      );
      const bulkCommands = [
        'v-suspend-web-domains',
        'v-unsuspend-web-domains',
        'v-delete-web-domains',
        'v-suspend-mail-domains',
        'v-unsuspend-mail-domains',
        'v-delete-mail-domains',
        'v-suspend-dns-domains',
        'v-unsuspend-dns-domains',
        'v-delete-dns-domains',
        'v-suspend-databases',
        'v-unsuspend-databases',
        'v-delete-databases',
      ];

      for (const cmdName of bulkCommands) {
        const spec = getCommand(cmdName);
        expect(spec, `Command ${cmdName} must exist in catalog`).toBeDefined();
        const result = evaluateAndValidateInvocation({
          target,
          commandName: cmdName,
          rawArgs: ['alice'],
          detectedVersion: VERIFIED_HESTIA_VERSION,
        });
        expect(result.allowed).toBe(false);
        if (!result.allowed) {
          expect(result.decision.reasonCode).toBe('SCOPE_DENIED');
        }
      }
    });

    it('filters out-of-scope users and domains in hestia_ops_snapshot REST api-partial mode', async () => {
      const queriedUsers: string[] = [];
      const target = makeApiTarget(
        {},
        {
          allowedUsers: ['alice', 'charlie'],
          deniedUsers: ['charlie'],
          allowedDomains: ['allowed.example.com'],
        },
      );
      const registry = TargetRegistry.fromTargets(target.policy, [target]);

      const mockApiTransport = (cfg: ApiTargetConfig | SshTargetConfig): HestiaTransport => ({
        kind: 'api',
        targetId: cfg.id,
        async detectVersion() {
          return VERIFIED_HESTIA_VERSION;
        },
        async execute(req: ExecutionRequest): Promise<ExecutionResult> {
          let parsedJson: unknown = {};
          if (req.command.name === 'v-list-sys-services') {
            parsedJson = { nginx: { STATE: 'running' } };
          } else if (req.command.name === 'v-list-users') {
            parsedJson = {
              alice: { SUSPENDED: 'no' },
              bob: { SUSPENDED: 'no' },
              charlie: { SUSPENDED: 'no' },
            };
          } else if (req.command.name === 'v-list-web-domains') {
            const owner = req.args[0] ?? '';
            queriedUsers.push(owner);
            parsedJson = {
              'allowed.example.com': { BACKEND: 'PHP-8_2', SSL: 'yes', SSL_FORCE: 'no', SUSPENDED: 'no' },
              'secret.example.com': { BACKEND: 'PHP-8_2', SSL: 'no', SSL_FORCE: 'no', SUSPENDED: 'no' },
            };
          }
          return {
            ok: true,
            transport: 'api',
            targetId: cfg.id,
            command: req.command.name,
            exitCode: 0,
            exitCodeInfo: getHestiaExitCode(0),
            stdout: JSON.stringify(parsedJson),
            parsedJson,
            stderr: '',
            truncated: false,
            durationMs: 1,
          };
        },
      });

      const executor = createHestiaExecutor({
        registry,
        transportFactory: mockApiTransport,
      });
      const server = new McpServer({ name: 'snap-rbac', version: '1.0.0' }, { capabilities: { tools: {} } });
      registerSnapshotDiffTools(server, executor, {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      });
      const client = new Client({ name: 'snap-rbac-client', version: '1.0.0' });
      const [cTx, sTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([client.connect(cTx), server.connect(sTx)]);
      cleanups.push(async () => {
        await client.close();
        await server.close();
        await executor.close();
      });

      const res = (await client.callTool({
        name: 'hestia_ops_snapshot',
        arguments: {},
      })) as CallToolResult;
      expect(res.isError).not.toBe(true);
      const sc = res.structuredContent as {
        snapshot: { scope: string; domains: Array<{ user: string; domain: string }> };
      };
      expect(sc.snapshot.scope).toBe('api-partial');
      expect(queriedUsers).toEqual(['alice']);
      expect(sc.snapshot.domains).toEqual([
        {
          user: 'alice',
          domain: 'allowed.example.com',
          backend: 'PHP-8_2',
          ssl: true,
          sslForce: false,
          suspended: false,
        },
      ]);
    });

    it('handles AbortSignal in withTargetCompositeLock and executeHostMutationWithGates, and audits FIREWALL_DELETE_UNSUPPORTED_IN_COMPOSITE', async () => {
      let releaseFirstAdd!: () => void;
      const firstAddStarted = new Promise<void>((resolve) => {
        releaseFirstAdd = resolve;
      });
      let allowFirstAddFinish!: () => void;
      const firstAddGate = new Promise<void>((resolve) => {
        allowFirstAddFinish = resolve;
      });
      let holdFirstAdd = true;
      let addFirewallCalls = 0;

      const fwRules = {
        '1': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '22', IP: '0.0.0.0/0', SUSPENDED: 'no' },
        '2': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '8083', IP: '0.0.0.0/0', SUSPENDED: 'no' },
        '3': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '21', IP: '0.0.0.0/0', SUSPENDED: 'no' },
      };

      const target = makeSshTarget({
        policy: makePolicy({
          ...resolveModePolicy('pro'),
          allowNonInteractiveConfirm: true,
        }),
      });
      const registry = TargetRegistry.fromTargets(target.policy, [target]);

      const runner: SshCommandRunner = async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('hestia.conf') && !cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
        }
        if (cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: makePlatformProbeStdout(true), stderr: '' };
        }
        const portMatch = cmd.match(/---PORT_EXPOSURE_META:([a-f0-9]+)---/);
        if (portMatch?.[1]) {
          const n = portMatch[1];
          return {
            exitCode: 0,
            stdout: [
              `---PORT_EXPOSURE_META:${n}---`,
              'EXEC_MODE=direct',
              `---PORT_EXPOSURE_SOCKETS:${n}---`,
              'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*',
              'tcp LISTEN 0 128 0.0.0.0:8083 0.0.0.0:*',
              'tcp LISTEN 0 128 0.0.0.0:3306 0.0.0.0:*',
              `---PORT_EXPOSURE_IPV6_ADDR:${n}---`,
              `---PORT_EXPOSURE_IPV6_GUARD:${n}---`,
              `PORT_EXPOSURE_NONCE=${n}`,
            ].join('\n'),
            stderr: '',
          };
        }
        if (cmd.includes('v-list-firewall')) {
          return { exitCode: 0, stdout: JSON.stringify(fwRules), stderr: '' };
        }
        if (cmd.includes('v-list-sys-config')) {
          return { exitCode: 0, stdout: JSON.stringify({ config: { BACKEND_PORT: '8083' } }), stderr: '' };
        }
        if (cmd.includes('v-add-firewall-rule')) {
          addFirewallCalls += 1;
          if (holdFirstAdd) {
            holdFirstAdd = false;
            releaseFirstAdd();
            await firstAddGate;
          }
          return { exitCode: 0, stdout: 'OK', stderr: '' };
        }
        return { exitCode: 0, stdout: 'OK', stderr: '' };
      };

      const executor = createHestiaExecutor({
        registry,
        transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
      });
      const server = new McpServer({ name: 'lock-abort-test', version: '1.0.0' }, { capabilities: { tools: {} } });
      registerHostProUltraMutationTools(server, registry, executor);
      const client = new Client({ name: 'lock-abort-client', version: '1.0.0' });
      const [cTx, sTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([client.connect(cTx), server.connect(sTx)]);
      cleanups.push(async () => {
        allowFirstAddFinish();
        await client.close();
        await server.close();
        await executor.close();
      });

      // Prepare two dry_run tokens before firing concurrent apply calls (3306 DROP addition is planned)
      const dry1 = (await client.callTool({
        name: 'hestia_apply_profile_firewall',
        arguments: { profile: 'wordpress_agency' },
      })) as CallToolResult;
      const token1 = (dry1.structuredContent as { confirmationToken: string }).confirmationToken;

      const dry2 = (await client.callTool({
        name: 'hestia_apply_profile_firewall',
        arguments: { profile: 'wordpress_agency' },
      })) as CallToolResult;
      const token2 = (dry2.structuredContent as { confirmationToken: string }).confirmationToken;

      const ac2 = new AbortController();
      const firstPromise = client.callTool({
        name: 'hestia_apply_profile_firewall',
        arguments: {
          profile: 'wordpress_agency',
          dry_run: false,
          confirm: true,
          confirmationToken: token1,
        },
      });
      await firstAddStarted;

      const secondPromise = client.callTool(
        {
          name: 'hestia_apply_profile_firewall',
          arguments: {
            profile: 'wordpress_agency',
            dry_run: false,
            confirm: true,
            confirmationToken: token2,
          },
        },
        { signal: ac2.signal },
      );

      // Abort the queued 2nd caller while call 1 still holds withTargetCompositeLock
      await new Promise((r) => setTimeout(r, 25));
      ac2.abort(new Error('Caller cancelled while waiting for target lock'));

      await expect(secondPromise).rejects.toThrow();
      allowFirstAddFinish();
      const firstRes = (await firstPromise) as CallToolResult;
      expect(firstRes.isError).not.toBe(true);
      // Only the 1st call added the planned rule; aborted 2nd caller never ran its mutation
      expect(addFirewallCalls).toBe(1);

      // Test explicit FIREWALL_DELETE_UNSUPPORTED_IN_COMPOSITE audit record (decision: 'error')
      const dryDelete = (await client.callTool({
        name: 'hestia_apply_profile_firewall',
        arguments: { profile: 'wordpress_agency', deleteRuleIds: ['3'] },
      })) as CallToolResult;
      const deleteToken = (dryDelete.structuredContent as { confirmationToken: string }).confirmationToken;
      const blockedDeleteRes = (await client.callTool({
        name: 'hestia_apply_profile_firewall',
        arguments: {
          profile: 'wordpress_agency',
          deleteRuleIds: ['3'],
          dry_run: false,
          confirm: true,
          confirmationToken: deleteToken,
        },
      })) as CallToolResult;
      expect(blockedDeleteRes.isError).toBe(true);
      expect((blockedDeleteRes.structuredContent as { reasonCode: string }).reasonCode).toBe(
        'FIREWALL_DELETE_UNSUPPORTED_IN_COMPOSITE',
      );
      expect(
        executor
          .getRecentAuditEvents(20)
          .some(
            (e) =>
              e.tool === 'hestia_apply_profile_firewall' &&
              e.decision === 'deny' &&
              e.reasonCode === 'FIREWALL_DELETE_UNSUPPORTED_IN_COMPOSITE',
          ),
      ).toBe(true);

      // Direct executeHostMutationWithGates checks pre-aborted signal and forwards signal to transport.executeHostMutation
      const forwardedSignals: Array<AbortSignal | undefined> = [];
      const gateTarget = makeSshTarget({
        policy: makePolicy({ ...resolveModePolicy('pro'), allowNonInteractiveConfirm: true }),
      });
      const gateRegistry = TargetRegistry.fromTargets(gateTarget.policy, [gateTarget]);
      const gateExecutor = createHestiaExecutor({
        registry: gateRegistry,
        transportFactory: (cfg) => ({
          kind: 'ssh',
          targetId: cfg.id,
          async detectVersion() {
            return VERIFIED_HESTIA_VERSION;
          },
          async execute() {
            return {
              ok: true,
              transport: 'ssh',
              targetId: cfg.id,
              command: 'noop',
              exitCode: 0,
              exitCodeInfo: getHestiaExitCode(0),
              stdout: '',
              stderr: '',
              truncated: false,
              durationMs: 1,
            };
          },
          async executeHostMutation(req: HostMutationRequest) {
            forwardedSignals.push(req.signal);
            return {
              ok: true,
              transport: 'ssh',
              targetId: cfg.id,
              command: req.kind,
              exitCode: 0,
              exitCodeInfo: getHestiaExitCode(0),
              stdout: 'POST_ACTION_STATE=active',
              stderr: '',
              truncated: false,
              durationMs: 1,
            };
          },
        }),
      });
      cleanups.push(() => gateExecutor.close());

      const cm = new ConfirmationManager();
      const gateServer = new McpServer({ name: 'gate-sig', version: '1.0.0' }, { capabilities: { tools: {} } });
      const dryGate = (await executeHostMutationWithGates({
        server: gateServer,
        registry: gateRegistry,
        executor: gateExecutor,
        confirmationManager: cm,
        ctx: undefined,
        toolName: 'hestia_host_service_control',
        commandLabel: 'host:service:start:nginx',
        dryRun: true,
        canonicalArgs: ['nginx', 'start'],
        buildRequest: (t) => ({
          kind: 'service_control',
          targetId: t.id,
          unit: 'nginx',
          action: 'start',
          timeoutMs: 5_000,
          maxOutputBytes: 4096,
        }),
      })) as CallToolResult;
      const gateTok = (dryGate.structuredContent as { confirmationToken: string }).confirmationToken;

      const preAborted = new AbortController();
      preAborted.abort();
      const abortedGate = (await executeHostMutationWithGates({
        server: gateServer,
        registry: gateRegistry,
        executor: gateExecutor,
        confirmationManager: cm,
        ctx: { mcpReq: { signal: preAborted.signal } } as never,
        toolName: 'hestia_host_service_control',
        commandLabel: 'host:service:start:nginx',
        dryRun: false,
        confirm: true,
        confirmationToken: gateTok,
        canonicalArgs: ['nginx', 'start'],
        buildRequest: (t) => ({
          kind: 'service_control',
          targetId: t.id,
          unit: 'nginx',
          action: 'start',
          timeoutMs: 5_000,
          maxOutputBytes: 4096,
        }),
      })) as CallToolResult;
      expect(abortedGate.isError).toBe(true);
      expect((abortedGate.structuredContent as { reasonCode: string }).reasonCode).toBe('ABORTED');
      expect(forwardedSignals).toHaveLength(0);

      // Fresh non-aborted signal is forwarded into transport.executeHostMutation
      const dryGate2 = (await executeHostMutationWithGates({
        server: gateServer,
        registry: gateRegistry,
        executor: gateExecutor,
        confirmationManager: cm,
        ctx: undefined,
        toolName: 'hestia_host_service_control',
        commandLabel: 'host:service:start:nginx',
        dryRun: true,
        canonicalArgs: ['nginx', 'start'],
        buildRequest: (t) => ({
          kind: 'service_control',
          targetId: t.id,
          unit: 'nginx',
          action: 'start',
          timeoutMs: 5_000,
          maxOutputBytes: 4096,
        }),
      })) as CallToolResult;
      const gateTok2 = (dryGate2.structuredContent as { confirmationToken: string }).confirmationToken;
      const liveAc = new AbortController();
      const okGate = (await runWithAbortSignal(liveAc.signal, () =>
        executeHostMutationWithGates({
          server: gateServer,
          registry: gateRegistry,
          executor: gateExecutor,
          confirmationManager: cm,
          ctx: undefined,
          toolName: 'hestia_host_service_control',
          commandLabel: 'host:service:start:nginx',
          dryRun: false,
          confirm: true,
          confirmationToken: gateTok2,
          canonicalArgs: ['nginx', 'start'],
          buildRequest: (t) => ({
            kind: 'service_control',
            targetId: t.id,
            unit: 'nginx',
            action: 'start',
            timeoutMs: 5_000,
            maxOutputBytes: 4096,
          }),
        }),
      )) as CallToolResult;
      expect(okGate.isError).not.toBe(true);
      expect(forwardedSignals).toHaveLength(1);
      expect(forwardedSignals[0]).toBe(liveAc.signal);
    });

    it('rejects single & batch subscriptions/listen with HTTP 405 (-32601) without leaking slots and canonicalizes IPv6 rate-limit keys', async () => {
      expect(canonicalizeIpAddress('2001:0db8:0000::1')).toBe('2001:db8::1');
      expect(canonicalizeIpAddress('2001:DB8:0:0:0:0:0:1')).toBe('2001:db8::1');
      expect(canonicalizeIpAddress('::ffff:198.51.100.42')).toBe('198.51.100.42');

      const registry = TargetRegistry.fromEnv({});
      const srv = await startHttpMcpServer({
        host: '127.0.0.1',
        port: 0,
        authToken: TEST_HTTP_TOKEN,
        trustedProxies: ['127.0.0.1'],
        maxConcurrentRequests: 2,
        authFailureMaxAttempts: 2,
        createServer: () => createHestiaMcpServer({ registry }),
      });
      cleanups.push(() => srv.close());

      // Send 6 single + batch subscriptions/listen calls (exceeds maxConcurrentRequests=2 if leaked)
      for (let i = 0; i < 3; i += 1) {
        const singleRes = await rawHttpPost({
          host: srv.host,
          port: srv.port,
          path: '/mcp',
          headers: {
            Authorization: `Bearer ${TEST_HTTP_TOKEN}`,
            'Content-Type': 'application/json',
            'X-Forwarded-For': '198.51.100.9',
          },
          body: JSON.stringify({ jsonrpc: '2.0', id: i + 1, method: 'subscriptions/listen', params: {} }),
        });
        expect(singleRes.status).toBe(404);
        expect(singleRes.headers['allow']).toBeUndefined();
        expect((JSON.parse(singleRes.body) as { error: { code: number } }).error.code).toBe(-32601);

        const batchRes = await rawHttpPost({
          host: srv.host,
          port: srv.port,
          path: '/mcp',
          headers: {
            Authorization: `Bearer ${TEST_HTTP_TOKEN}`,
            'Content-Type': 'application/json',
            'X-Forwarded-For': '198.51.100.9',
          },
          body: JSON.stringify([
            { jsonrpc: '2.0', id: i + 10, method: 'ping', params: {} },
            { jsonrpc: '2.0', id: i + 20, method: 'subscriptions/listen', params: {} },
          ]),
        });
        expect(batchRes.status).toBe(404);
        expect((JSON.parse(batchRes.body) as { error: { code: number } }).error.code).toBe(-32601);
      }

      // Pool must remain completely free for subsequent MCP requests
      const initRes = await rawHttpPost({
        host: srv.host,
        port: srv.port,
        path: '/mcp',
        headers: {
          Authorization: `Bearer ${TEST_HTTP_TOKEN}`,
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          'X-Forwarded-For': '198.51.100.9',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 99,
          method: 'initialize',
          params: {
            protocolVersion: '2025-11-25',
            capabilities: {},
            clientInfo: { name: 'http-slot-check', version: '1.0.0' },
          },
        }),
      });
      expect(initRes.status).toBe(200);

      // Equivalent IPv6 forms share the exact same rate-limit bucket
      const fail1 = await rawHttpPost({
        host: srv.host,
        port: srv.port,
        path: '/mcp',
        headers: {
          Authorization: 'Bearer wrong-token-000000000000000000000000',
          'X-Forwarded-For': '2001:0db8:0000::1',
        },
        body: '{}',
      });
      expect(fail1.status).toBe(401);

      const fail2 = await rawHttpPost({
        host: srv.host,
        port: srv.port,
        path: '/mcp',
        headers: {
          Authorization: 'Bearer wrong-token-000000000000000000000000',
          'X-Forwarded-For': '2001:db8:0:0:0:0:0:1',
        },
        body: '{}',
      });
      expect(fail2.status).toBe(401);

      const blockedCanonical = await rawHttpPost({
        host: srv.host,
        port: srv.port,
        path: '/mcp',
        headers: {
          Authorization: 'Bearer wrong-token-000000000000000000000000',
          'X-Forwarded-For': '2001:db8::1',
        },
        body: '{}',
      });
      expect(blockedCanonical.status).toBe(429);
    });

    it('persists chained AUDIT_LOG_GAP on recovery and prepends newline when active audit file lacks trailing newline', () => {
      const dir = makeTempDir('hestiacp-v132-audit-');
      const logFile = path.join(dir, 'audit.jsonl');
      const stderrMsgs: string[] = [];

      const logger = new AuditLogger({
        filePath: logFile,
        skipPosixPermissionCheck: true,
        stderr: (msg) => stderrMsgs.push(msg),
      });

      const makeEvent = (n: number) => ({
        timestamp: new Date(1_700_000_000_000 + n * 1000).toISOString(),
        targetId: 'default',
        tool: `tool-${n}`,
        command: 'v-list-users',
        risk: 'read' as const,
        decision: 'allow' as const,
        argsHash: computeArgsHash([String(n)]),
        redactedArgs: [String(n)],
        exitCode: 0,
        ok: true,
        durationMs: n,
      });

      logger.record(makeEvent(1));
      const firstLineNoNewline = readFileSync(logFile, 'utf8').trimEnd();
      expect(firstLineNoNewline.endsWith('\n')).toBe(false);

      // Simulate append failure
      rmSync(logFile);
      mkdirSync(logFile);
      logger.record(makeEvent(2));
      expect(logger.getDroppedDiskEventCount()).toBe(1);

      // Restore file WITHOUT trailing newline, then recover
      rmSync(logFile, { recursive: true, force: true });
      writeFileSync(logFile, firstLineNoNewline, 'utf8');
      logger.record(makeEvent(3));

      expect(logger.getDroppedDiskEventCount()).toBe(0);
      expect(stderrMsgs.some((m) => m.includes('recovered after 1 dropped disk event(s)'))).toBe(true);

      const rawLines = readFileSync(logFile, 'utf8').trim().split('\n');
      expect(rawLines).toHaveLength(3);
      const parsed = rawLines.map((l) => JSON.parse(l) as Record<string, unknown>);
      expect(parsed[0]?.['tool']).toBe('tool-1');
      expect(parsed[1]).toMatchObject({
        tool: 'audit_logger',
        reasonCode: 'AUDIT_LOG_GAP',
        decision: 'error',
        ok: false,
        prevHash: parsed[0]?.['entryHash'],
      });
      expect(parsed[2]?.['tool']).toBe('tool-3');
      expect(parsed[2]?.['prevHash']).toBe(parsed[1]?.['entryHash']);
      expect(verifyAuditLogChain(parsed as never)).toMatchObject({
        valid: true,
        status: 'valid_complete',
      });
    });

    it('H7: enforces fail-closed hasDomainScope mutations, cross-user database/ip owner blocks, global search denial, and SSH snapshot/wordpress duplicateDomains RBAC filtering', async () => {
      // 1. Fail-closed hasDomainScope mutations (v-suspend-web-domains, v-delete-web-domains) + cross-user + global search denials
      const scopedTarget = makeApiTarget(
        { id: 'scoped-target' },
        makePolicy({
          allowWrite: true,
          allowDestructive: true,
          allowSystem: true,
          allowedUsers: ['alice'],
          allowedDomains: ['allowed.example.com'],
        }),
      );

      for (const [cmdName, rawArgs] of [
        ['v-suspend-web-domains', ['alice']],
        ['v-delete-web-domains', ['alice']],
        ['v-change-database-owner', ['admin_db', 'alice']],
        ['v-change-sys-ip-owner', ['203.0.113.10', 'alice']],
        ['v-search-object', ['foo']],
        ['v-search-user-object', ['alice', 'foo']],
        ['v-list-users-stats', ['json']],
        ['v-list-sys-inventory', ['json']],
        ['v-list-sys-mail-queue', ['json']],
        ['v-list-sys-users', ['json']],
        ['v-list-web-domain-backendtpl-all', ['json']],
        ['v-update-user-counters', []],
      ] as const) {
        const spec = getCommand(cmdName);
        expect(spec, `Missing catalog spec for ${cmdName}`).toBeDefined();
        const decision = evaluateAndValidateInvocation({
          target: scopedTarget,
          commandName: cmdName,
          rawArgs: [...rawArgs],
          detectedVersion: VERIFIED_HESTIA_VERSION,
        });
        expect(decision.allowed, `${cmdName} should be denied under scope`).toBe(false);
        if (!decision.allowed) {
          expect(decision.decision.reasonCode).toBe('SCOPE_DENIED');
        }
      }

      // Single-arg arity on v-delete-sys-mail-queue vs variadic v-add-fs-archive
      const unscopedSystemTarget = makeSshTarget(
        { id: 'unscoped-system' },
        makePolicy({ allowWrite: true, allowSystem: true }),
      );
      const mailQueueZero = evaluateAndValidateInvocation({
        target: unscopedSystemTarget,
        commandName: 'v-delete-sys-mail-queue',
        rawArgs: [],
        detectedVersion: VERIFIED_HESTIA_VERSION,
      });
      expect(mailQueueZero.allowed).toBe(true);
      const mailQueueOne = evaluateAndValidateInvocation({
        target: unscopedSystemTarget,
        commandName: 'v-delete-sys-mail-queue',
        rawArgs: ['bounces'],
        detectedVersion: VERIFIED_HESTIA_VERSION,
      });
      expect(mailQueueOne.allowed).toBe(true);
      const mailQueueTwo = evaluateAndValidateInvocation({
        target: unscopedSystemTarget,
        commandName: 'v-delete-sys-mail-queue',
        rawArgs: ['bounces', 'extra'],
        detectedVersion: VERIFIED_HESTIA_VERSION,
      });
      expect(mailQueueTwo.allowed).toBe(false);
      if (!mailQueueTwo.allowed) {
        expect(mailQueueTwo.decision.reasonCode).toBe('INVALID_ARGUMENTS');
      }
      expect(getCommand('v-add-fs-archive')?.maxArgs).toBeNull();

      // 2. SSH hestia_ops_snapshot filters out-of-scope users & domains
      const sshSnapTarget = makeSshTarget(
        { id: 'ssh-scoped-snap' },
        makePolicy({
          allowedUsers: ['alice'],
          allowedDomains: ['allowed.example.com'],
        }),
      );
      const snapRegistry = TargetRegistry.fromTargets(sshSnapTarget.policy, [sshSnapTarget]);
      const snapRunner: SshCommandRunner = async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('hestia.conf') && !cmd.includes('---OS_RELEASE---') && !cmd.includes('---DOMAINS---')) {
          return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
        }
        if (cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: makePlatformProbeStdout(true), stderr: '' };
        }
        if (cmd.includes('---DOMAINS---') || cmd.includes('v-list-web-domains')) {
          return {
            exitCode: 0,
            stdout: [
              '---VERSION---',
              `VERSION='${VERIFIED_HESTIA_VERSION}'`,
              '---SERVICES---',
              'nginx=active',
              '---SOCKETS---',
              '---SSHD---',
              '---SYSCTL---',
              '---FAIL2BAN_COUNTS---',
              '---CROWDSEC_BOUNCERS---',
              '---DOMAINS---',
              '__USER__=alice',
              JSON.stringify({
                'allowed.example.com': { SSL: 'yes', SSL_FORCE: 'yes', BACKEND: 'PHP-8_2', SUSPENDED: 'no' },
                'forbidden.example.com': { SSL: 'no', SSL_FORCE: 'no', BACKEND: 'PHP-8_2', SUSPENDED: 'no' },
              }),
              '__USER__=bob',
              JSON.stringify({
                'bob.example.com': { SSL: 'yes', SSL_FORCE: 'no', BACKEND: 'PHP-8_3', SUSPENDED: 'no' },
              }),
              '---APT---',
              'pending=0',
              'security=0',
              '---REBOOT---',
              'REBOOT_REQUIRED=no',
            ].join('\n'),
            stderr: '',
          };
        }
        return { exitCode: 0, stdout: '', stderr: '' };
      };
      const snapExecutor = createHestiaExecutor({
        registry: snapRegistry,
        transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, snapRunner),
      });
      const snapServer = new McpServer({ name: 'h7-snap-ssh', version: '1.0.0' }, { capabilities: { tools: {} } });
      registerSnapshotDiffTools(snapServer, snapExecutor, {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      });
      const snapClient = new Client({ name: 'h7-snap-ssh-client', version: '1.0.0' });
      const [scTx, ssTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([snapClient.connect(scTx), snapServer.connect(ssTx)]);
      cleanups.push(async () => {
        await snapClient.close();
        await snapServer.close();
        await snapExecutor.close();
      });

      const snapRes = (await snapClient.callTool({
        name: 'hestia_ops_snapshot',
        arguments: { targetId: 'ssh-scoped-snap' },
      })) as CallToolResult;
      expect(snapRes.isError).not.toBe(true);
      const snapPayload = snapRes.structuredContent as {
        scope: string;
        snapshot: { domains: Array<{ user: string; domain: string }> };
      };
      expect(snapPayload.scope).toBe('ssh-full');
      expect(snapPayload.snapshot.domains).toEqual([
        {
          user: 'alice',
          domain: 'allowed.example.com',
          ssl: true,
          sslForce: true,
          backend: 'PHP-8_2',
          suspended: false,
        },
      ]);

      // 3. hestia_wordpress_audit enforces RBAC and filters duplicateDomains to in-scope domains only
      const sharedSaltHash = 'a'.repeat(64);
      const wpTarget = makeSshTarget(
        { id: 'ssh-scoped-wp' },
        makePolicy({
          allowedUsers: ['alice'],
          allowedDomains: ['allowed.example.com', 'in-scope-dup.example.com'],
        }),
      );
      const wpRegistry = TargetRegistry.fromTargets(wpTarget.policy, [wpTarget]);
      const wpRunner: SshCommandRunner = async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('hestia.conf') && !cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
        }
        if (cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: makePlatformProbeStdout(true), stderr: '' };
        }
        if (cmd.includes('---WP_SALTS---')) {
          return {
            exitCode: 0,
            stdout: [
              '---WP_SALTS---',
              `alice|allowed.example.com|${sharedSaltHash}`,
              `alice|in-scope-dup.example.com|${sharedSaltHash}`,
              `alice|out-of-scope.example.com|${sharedSaltHash}`,
              `bob|bob-secret.example.com|${sharedSaltHash}`,
            ].join('\n'),
            stderr: '',
          };
        }
        return {
          exitCode: 0,
          stdout: [
            '---XMLRPC---',
            'ssl_xmlrpc=1',
            'plain_xmlrpc=1',
            '---STAT---',
            'wp_config=640 alice:www-data',
            'htaccess=644 alice:alice',
            '---EXPOSED_FILES---',
            '---EXPOSED_COUNT---',
            '0',
            '---ROOT_OWNED_COUNT---',
            '0',
          ].join('\n'),
          stderr: '',
        };
      };
      const wpExecutor = createHestiaExecutor({
        registry: wpRegistry,
        transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, wpRunner),
      });
      const wpServer = new McpServer({ name: 'h7-wp', version: '1.0.0' }, { capabilities: { tools: {} } });
      registerForensicsTools(wpServer, wpExecutor);
      const wpClient = new Client({ name: 'h7-wp-client', version: '1.0.0' });
      const [wcTx, wsTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([wpClient.connect(wcTx), wpServer.connect(wsTx)]);
      cleanups.push(async () => {
        await wpClient.close();
        await wpServer.close();
        await wpExecutor.close();
      });

      const deniedWp = (await wpClient.callTool({
        name: 'hestia_wordpress_audit',
        arguments: { targetId: 'ssh-scoped-wp', user: 'alice', domain: 'out-of-scope.example.com' },
      })) as CallToolResult;
      expect(deniedWp.isError).toBe(true);
      expect(deniedWp.structuredContent).toMatchObject({ ok: false, reasonCode: 'SCOPE_DENIED' });

      const allowedWp = (await wpClient.callTool({
        name: 'hestia_wordpress_audit',
        arguments: { targetId: 'ssh-scoped-wp', user: 'alice', domain: 'allowed.example.com' },
      })) as CallToolResult;
      expect(allowedWp.isError).not.toBe(true);
      const wpSc = allowedWp.structuredContent as {
        duplicateSalts: { hasDuplicates: boolean; duplicateDomains: string[] };
      };
      expect(wpSc.duplicateSalts.hasDuplicates).toBe(true);
      expect(wpSc.duplicateSalts.duplicateDomains).toEqual(['alice/in-scope-dup.example.com']);
      expect(JSON.stringify(allowedWp)).not.toContain('out-of-scope.example.com');
      expect(JSON.stringify(allowedWp)).not.toContain('bob-secret.example.com');
    });

    it('H8 + L9 + L10: rejects credentialed Host headers with 403 without timer leaks, canonicalizes [::1], and echoes subscriptions/listen request id', async () => {
      expect(canonicalizeIpAddress('[::1]')).toBe('::1');
      expect(canonicalizeIpAddress('[2001:0db8::1]')).toBe('2001:db8::1');

      const registry = TargetRegistry.fromEnv({});
      const srv = await startHttpMcpServer({
        host: '127.0.0.1',
        port: 0,
        authToken: TEST_HTTP_TOKEN,
        createServer: () => createHestiaMcpServer({ registry }),
      });
      cleanups.push(() => srv.close());

      // Credentialed Host header returns 403 BEFORE allocating any request timeout timer
      const setTimeoutSpy = vi.spyOn(globalThis, 'setTimeout');
      cleanups.push(() => {
        setTimeoutSpy.mockRestore();
      });
      const beforeTimers = setTimeoutSpy.mock.calls.length;
      const credHostRes = await rawHttpPost({
        host: srv.host,
        port: srv.port,
        path: '/mcp',
        headers: {
          Host: `user:pass@127.0.0.1:${srv.port}`,
          Authorization: `Bearer ${TEST_HTTP_TOKEN}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping', params: {} }),
      });
      expect(credHostRes.status).toBe(403);
      expect(setTimeoutSpy.mock.calls.length).toBe(beforeTimers);
      setTimeoutSpy.mockRestore();

      // Single-object subscriptions/listen echoes request id
      const singleEcho = await rawHttpPost({
        host: srv.host,
        port: srv.port,
        path: '/mcp',
        headers: {
          Authorization: `Bearer ${TEST_HTTP_TOKEN}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 'sub-42', method: 'subscriptions/listen', params: {} }),
      });
      expect(singleEcho.status).toBe(404);
      expect(singleEcho.headers['allow']).toBeUndefined();
      expect(JSON.parse(singleEcho.body) as Record<string, unknown>).toMatchObject({
        id: 'sub-42',
        error: { code: -32601 },
      });

      // 1-item batch subscriptions/listen echoes item id
      const singleBatchEcho = await rawHttpPost({
        host: srv.host,
        port: srv.port,
        path: '/mcp',
        headers: {
          Authorization: `Bearer ${TEST_HTTP_TOKEN}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify([{ jsonrpc: '2.0', id: 77, method: 'subscriptions/listen', params: {} }]),
      });
      expect(singleBatchEcho.status).toBe(404);
      expect(JSON.parse(singleBatchEcho.body) as Record<string, unknown>).toMatchObject({
        id: 77,
        error: { code: -32601 },
      });
    });

    it('H9 + M8 + L10: preserves hash chain across degraded AuditLogger init, surfaces AUDIT_LOG_GAP in getRecent(), enforces +1 byte rotation cap, and supports 0200 write-only files', () => {
      const dir = makeTempDir('hestiacp-v132-h9m8-');
      const makeEvent = (n: number, pad = '') => ({
        timestamp: new Date(1_700_000_000_000 + n * 1000).toISOString(),
        targetId: 'default',
        tool: `tool-${n}`,
        command: `cmd-${n}${pad}`,
        risk: 'read' as const,
        decision: 'allow' as const,
        argsHash: computeArgsHash([String(n)]),
        redactedArgs: [String(n)],
        exitCode: 0,
        ok: true,
        durationMs: n,
      });

      // 1. Seed a valid 1-event log file, then initialize AuditLogger while path is temporarily unreadable (directory)
      const seedFile = path.join(dir, 'seed.jsonl');
      const seedLogger = new AuditLogger({ filePath: seedFile, skipPosixPermissionCheck: true });
      seedLogger.record(makeEvent(1));
      const seedRaw = readFileSync(seedFile, 'utf8');
      const seedParsed = JSON.parse(seedRaw.trim()) as Record<string, unknown>;

      const degradedPath = path.join(dir, 'recover.jsonl');
      mkdirSync(degradedPath);
      const stderrMsgs: string[] = [];
      const recoveringLogger = new AuditLogger({
        filePath: degradedPath,
        skipPosixPermissionCheck: true,
        stderr: (m) => stderrMsgs.push(m),
      });
      expect(recoveringLogger.isDegraded()).toBe(true);

      // Restore the existing non-empty file before first record(): must chain onto seed entryHash, NOT genesis
      rmSync(degradedPath, { recursive: true, force: true });
      writeFileSync(degradedPath, seedRaw, 'utf8');
      recoveringLogger.record(makeEvent(2));
      expect(recoveringLogger.isDegraded()).toBe(false);

      const recoveredLines = readFileSync(degradedPath, 'utf8').trim().split('\n');
      expect(recoveredLines).toHaveLength(2);
      const recoveredParsed = recoveredLines.map((l) => JSON.parse(l) as Record<string, unknown>);
      expect(recoveredParsed[1]?.['prevHash']).toBe(seedParsed['entryHash']);
      expect(verifyAuditLogChain(recoveredParsed as never)).toMatchObject({ valid: true, status: 'valid_complete' });

      // 2. M8: After >= 2 dropped events recover, getRecent() and getRecent(limit) surface AUDIT_LOG_GAP
      const gapFile = path.join(dir, 'gap-recent.jsonl');
      const gapLogger = new AuditLogger({ filePath: gapFile, skipPosixPermissionCheck: true, stderr: () => {} });
      gapLogger.record(makeEvent(1));
      const baseContent = readFileSync(gapFile, 'utf8');
      rmSync(gapFile);
      mkdirSync(gapFile);
      gapLogger.record(makeEvent(2));
      gapLogger.record(makeEvent(3));
      expect(gapLogger.getDroppedDiskEventCount()).toBe(2);
      rmSync(gapFile, { recursive: true, force: true });
      writeFileSync(gapFile, baseContent, 'utf8');
      gapLogger.record(makeEvent(4));

      const recentAll = gapLogger.getRecent();
      expect(recentAll.some((e) => e.reasonCode === 'AUDIT_LOG_GAP')).toBe(true);
      const recentLimited = gapLogger.getRecent(10);
      expect(recentLimited.some((e) => e.reasonCode === 'AUDIT_LOG_GAP')).toBe(true);

      // 3. L10: +1 byte rotation cap prevents overshooting maxFileBytes when prepending newline
      const rotFile = path.join(dir, 'rot.jsonl');
      const probeLogger = new AuditLogger({ skipPosixPermissionCheck: true });
      probeLogger.record(makeEvent(10));
      const firstLineNoNl = JSON.stringify(probeLogger.getRecent()[0]); // valid AuditEvent line without trailing newline
      writeFileSync(rotFile, firstLineNoNl, 'utf8');
      const sampleLineBytes = Buffer.byteLength(`${firstLineNoNl}\n`, 'utf8');
      // Set cap to exact existing line bytes + new line bytes without +1 newline safety byte -> must rotate before write
      const maxBytesTight = Buffer.byteLength(firstLineNoNl, 'utf8') + sampleLineBytes;
      const rotLogger = new AuditLogger({
        filePath: rotFile,
        maxFileBytes: maxBytesTight,
        skipPosixPermissionCheck: true,
      });
      rotLogger.record(makeEvent(11));
      expect(existsSync(`${rotFile}.1`)).toBe(true);
      expect(statSync(rotFile).size).toBeLessThanOrEqual(maxBytesTight);

      // 4. 0200 write-only support on POSIX platforms
      if (process.platform !== 'win32') {
        const woFile = path.join(dir, 'writeonly.jsonl');
        writeFileSync(woFile, '', { encoding: 'utf8', mode: 0o200 });
        chmodSync(woFile, 0o200);
        const woLogger = new AuditLogger({ filePath: woFile, stderr: () => {} });
        woLogger.record(makeEvent(20));
        expect(woLogger.getDroppedDiskEventCount()).toBe(0);
        chmodSync(woFile, 0o600);
        const woLines = readFileSync(woFile, 'utf8').trim().split('\n');
        expect(woLines).toHaveLength(1);
      }
    });

    it('H11 + M9 + M11 + L13: preserves AbortError, returns ABORTED on preflight abort, records mid-flight composite abort audit + outcomeUncertain, checks v-delete-firewall-rule failures, and redacts hardening audit', async () => {
      // 1. SshHestiaTransport preserves AbortError identity on aborted SSH call
      const abortTarget = makeSshTarget({
        id: 'ssh-abort-id',
        policy: makePolicy({ ...resolveModePolicy('pro'), allowNonInteractiveConfirm: true }),
      });
      const abortTransport = new SshHestiaTransport(abortTarget, async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('hestia.conf')) {
          return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
        }
        const err = new Error('The operation was aborted');
        err.name = 'AbortError';
        (err as NodeJS.ErrnoException).code = 'ABORT_ERR';
        throw err;
      });
      await expect(
        abortTransport.execute({
          targetId: abortTarget.id,
          command: getCommand('v-list-users')!,
          args: ['json'],
          redactedArgs: ['json'],
          timeoutMs: 5_000,
          maxOutputBytes: 4096,
        }),
      ).rejects.toMatchObject({ name: 'AbortError', code: 'ABORT_ERR' });

      // 2. M9: Preflight abort in executeHostMutationWithGates returns ABORTED (not TRANSPORT_ERROR)
      const preflightAc = new AbortController();
      const preflightTarget = makeSshTarget({
        id: 'preflight-abort',
        policy: makePolicy({ ...resolveModePolicy('pro'), allowNonInteractiveConfirm: true }),
      });
      const preflightRegistry = TargetRegistry.fromTargets(preflightTarget.policy, [preflightTarget]);
      const preflightRunner: SshCommandRunner = async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('hestia.conf') && !cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
        }
        if (cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: makePlatformProbeStdout(true), stderr: '' };
        }
        if (cmd.includes('nginx') && cmd.includes('-t')) {
          preflightAc.abort(new Error('Cancelled during preflight'));
          const err = new Error('Aborted during preflight');
          err.name = 'AbortError';
          throw err;
        }
        return { exitCode: 0, stdout: 'OK', stderr: '' };
      };
      const preflightExecutor = createHestiaExecutor({
        registry: preflightRegistry,
        transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, preflightRunner),
      });
      const preflightCm = new ConfirmationManager();
      const preflightServer = new McpServer({ name: 'm9-preflight', version: '1.0.0' }, { capabilities: { tools: {} } });
      cleanups.push(async () => {
        await preflightServer.close();
        await preflightExecutor.close();
      });

      const drySvc = (await executeHostMutationWithGates({
        server: preflightServer,
        registry: preflightRegistry,
        executor: preflightExecutor,
        confirmationManager: preflightCm,
        ctx: undefined,
        toolName: 'hestia_host_service_control',
        commandLabel: 'systemctl:reload:nginx',
        dryRun: true,
        canonicalArgs: ['reload', 'nginx'],
        preflightUnit: 'nginx',
        buildRequest: (t) => ({
          kind: 'service_control',
          targetId: t.id,
          unit: 'nginx',
          action: 'reload',
          timeoutMs: 5_000,
          maxOutputBytes: 4096,
        }),
      })) as CallToolResult;
      const svcTok = (drySvc.structuredContent as { confirmationToken: string }).confirmationToken;
      const preflightAbortedRes = (await executeHostMutationWithGates({
        server: preflightServer,
        registry: preflightRegistry,
        executor: preflightExecutor,
        confirmationManager: preflightCm,
        ctx: { mcpReq: { signal: preflightAc.signal } } as never,
        toolName: 'hestia_host_service_control',
        commandLabel: 'systemctl:reload:nginx',
        dryRun: false,
        confirm: true,
        confirmationToken: svcTok,
        canonicalArgs: ['reload', 'nginx'],
        preflightUnit: 'nginx',
        buildRequest: (t) => ({
          kind: 'service_control',
          targetId: t.id,
          unit: 'nginx',
          action: 'reload',
          timeoutMs: 5_000,
          maxOutputBytes: 4096,
        }),
      })) as CallToolResult;
      expect(preflightAbortedRes.isError).toBe(true);
      expect(preflightAbortedRes.structuredContent).toMatchObject({
        ok: false,
        reasonCode: 'ABORTED',
      });

      // 3. H11 + M11: Firewall mid-flight abort audit + partial executedSteps + outcomeUncertain, plus v-add-firewall-rule failure check
      const fwRules = {
        '1': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '22', IP: '0.0.0.0/0', SUSPENDED: 'no' },
        '2': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '8083', IP: '0.0.0.0/0', SUSPENDED: 'no' },
        '3': { ACTION: 'ACCEPT', PROTOCOL: 'TCP', PORT: '21', IP: '0.0.0.0/0', SUSPENDED: 'no' },
      };
      const midAbortAc = new AbortController();
      let mode: 'abort_mid_update' | 'fail_add' = 'abort_mid_update';
      let updateFwCalled = false;

      const fwTarget = makeSshTarget({
        id: 'fw-h11-m11',
        policy: makePolicy({ ...resolveModePolicy('pro'), allowNonInteractiveConfirm: true }),
      });
      const fwRegistry = TargetRegistry.fromTargets(fwTarget.policy, [fwTarget]);
      const fwRunner: SshCommandRunner = async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('hestia.conf') && !cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
        }
        if (cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: makePlatformProbeStdout(true), stderr: '' };
        }
        const portMatch = cmd.match(/---PORT_EXPOSURE_META:([a-f0-9]+)---/);
        if (portMatch?.[1]) {
          const n = portMatch[1];
          return {
            exitCode: 0,
            stdout: [
              `---PORT_EXPOSURE_META:${n}---`,
              'EXEC_MODE=direct',
              `---PORT_EXPOSURE_SOCKETS:${n}---`,
              'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*',
              'tcp LISTEN 0 128 0.0.0.0:8083 0.0.0.0:*',
              'tcp LISTEN 0 128 0.0.0.0:3306 0.0.0.0:*',
              `---PORT_EXPOSURE_IPV6_ADDR:${n}---`,
              `---PORT_EXPOSURE_IPV6_GUARD:${n}---`,
              `PORT_EXPOSURE_NONCE=${n}`,
            ].join('\n'),
            stderr: '',
          };
        }
        if (cmd.includes('v-list-firewall')) {
          return { exitCode: 0, stdout: JSON.stringify(fwRules), stderr: '' };
        }
        if (cmd.includes('v-list-sys-config')) {
          return { exitCode: 0, stdout: JSON.stringify({ config: { BACKEND_PORT: '8083' } }), stderr: '' };
        }
        if (cmd.includes('v-add-firewall-rule')) {
          if (mode === 'abort_mid_update') {
            return { exitCode: 0, stdout: 'OK', stderr: '' };
          }
          return { exitCode: 1, stdout: '', stderr: 'Rule add failed on host' };
        }
        if (cmd.includes('v-update-firewall')) {
          updateFwCalled = true;
          if (mode === 'abort_mid_update') {
            midAbortAc.abort(new Error('Mid-flight abort during v-update-firewall'));
            const err = new Error('Mid-flight abort');
            err.name = 'AbortError';
            throw err;
          }
        }
        return { exitCode: 0, stdout: 'OK', stderr: '' };
      };
      const fwExecutor = createHestiaExecutor({
        registry: fwRegistry,
        transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, fwRunner),
      });
      const fwHandlers: Record<string, (args: Record<string, unknown>, ctx: unknown) => Promise<CallToolResult>> = {};
      const fwServer = new McpServer({ name: 'fw-h11-m11-srv', version: '1.0.0' }, { capabilities: { tools: {} } });
      const origFwRegister = fwServer.registerTool.bind(fwServer);
      vi.spyOn(fwServer, 'registerTool').mockImplementation(((
        name: string,
        config: unknown,
        handler: (args: Record<string, unknown>, ctx: unknown) => Promise<CallToolResult>,
      ) => {
        fwHandlers[name] = handler;
        return origFwRegister(name, config as never, handler as never);
      }) as never);
      registerHostProUltraMutationTools(fwServer, fwRegistry, fwExecutor);
      const fwClient = new Client({ name: 'fw-h11-m11-cli', version: '1.0.0' });
      const [fcTx, fsTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([fwClient.connect(fcTx), fwServer.connect(fsTx)]);
      cleanups.push(async () => {
        await fwClient.close();
        await fwServer.close();
        await fwExecutor.close();
      });

      const dryMid = (await fwClient.callTool({
        name: 'hestia_apply_profile_firewall',
        arguments: { targetId: 'fw-h11-m11', profile: 'wordpress_agency' },
      })) as CallToolResult;
      const midTok = (dryMid.structuredContent as { confirmationToken: string }).confirmationToken;

      const midAbortRes = await fwHandlers['hestia_apply_profile_firewall']!(
        {
          targetId: 'fw-h11-m11',
          profile: 'wordpress_agency',
          dry_run: false,
          confirm: true,
          confirmationToken: midTok,
        },
        { mcpReq: { signal: midAbortAc.signal } },
      );
      expect(midAbortRes.isError).toBe(true);
      const midSc = midAbortRes.structuredContent as {
        reasonCode: string;
        outcomeUncertain: boolean;
        executedSteps: Array<{ command: string }>;
        reason: string;
      };
      expect(midSc.reasonCode).toBe('ABORTED');
      expect(midSc.outcomeUncertain).toBe(true);
      expect(midSc.executedSteps.length).toBeGreaterThan(0);
      expect(midSc.reason).toContain('Outcome uncertain:');
      expect(
        fwExecutor
          .getRecentAuditEvents(20)
          .some((e) => e.tool === 'hestia_apply_profile_firewall' && e.reasonCode === 'ABORTED' && e.decision === 'error'),
      ).toBe(true);

      // M11: v-add-firewall-rule failure returns FIREWALL_ADD_FAILED and skips v-update-firewall
      mode = 'fail_add';
      updateFwCalled = false;
      const dryFailAdd = (await fwClient.callTool({
        name: 'hestia_apply_profile_firewall',
        arguments: { targetId: 'fw-h11-m11', profile: 'wordpress_agency' },
      })) as CallToolResult;
      const failAddTok = (dryFailAdd.structuredContent as { confirmationToken: string }).confirmationToken;
      const failAddRes = (await fwClient.callTool({
        name: 'hestia_apply_profile_firewall',
        arguments: {
          targetId: 'fw-h11-m11',
          profile: 'wordpress_agency',
          dry_run: false,
          confirm: true,
          confirmationToken: failAddTok,
        },
      })) as CallToolResult;
      expect(failAddRes.isError).toBe(true);
      expect(failAddRes.structuredContent).toMatchObject({
        ok: false,
        reasonCode: 'FIREWALL_ADD_FAILED',
      });
      expect(updateFwCalled).toBe(false);

      // 4. L13: redactText applied to completion audit redactedArgs in hestia_guided_hardening_apply
      const hardenTarget = makeSshTarget({
        id: 'l13-harden',
        policy: makePolicy({ ...resolveModePolicy('pro'), allowNonInteractiveConfirm: true }),
      });
      const hardenRegistry = TargetRegistry.fromTargets(hardenTarget.policy, [hardenTarget]);
      const hardenRunner: SshCommandRunner = async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('hestia.conf') && !cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
        }
        if (cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: makePlatformProbeStdout(true), stderr: '' };
        }
        if (cmd === 'ls -1 /usr/local/hestia/bin') {
          return {
            exitCode: 0,
            stdout: 'v-harden-server\nv-optimize-fail2ban\nv-optimize-logrotate\n',
            stderr: '',
          };
        }
        const advMatch = cmd.match(/__ADV_([a-f0-9]+)_SYSCTL__/);
        if (advMatch?.[1]) {
          const n = advMatch[1];
          return {
            exitCode: 0,
            stdout: [
              `__ADV_${n}_SYSCTL__`,
              'net.ipv4.tcp_syncookies = 0',
              `__ADV_${n}_NET_IFACES__`,
              'eth0',
            ].join('\n'),
            stderr: '',
          };
        }
        if (cmd.includes('---PORT_EXPOSURE_META:')) {
          const m = cmd.match(/---PORT_EXPOSURE_META:([a-f0-9]+)---/);
          const n = m?.[1] ?? '00000000';
          return {
            exitCode: 0,
            stdout: [
              `---PORT_EXPOSURE_META:${n}---`,
              'EXEC_MODE=direct',
              `---PORT_EXPOSURE_SOCKETS:${n}---`,
              'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*',
              `---PORT_EXPOSURE_IPV6_ADDR:${n}---`,
              `---PORT_EXPOSURE_IPV6_GUARD:${n}---`,
              `PORT_EXPOSURE_NONCE=${n}`,
            ].join('\n'),
            stderr: '',
          };
        }
        return { exitCode: 0, stdout: 'OK', stderr: '' };
      };
      const baseHardenExecutor = createHestiaExecutor({
        registry: hardenRegistry,
        transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, hardenRunner),
      });
      const origResolve = baseHardenExecutor.resolveTargetTransport.bind(baseHardenExecutor);
      vi.spyOn(baseHardenExecutor, 'resolveTargetTransport').mockImplementation(
        async (tid, tool, signal) => {
          const r = await origResolve(tid, tool, signal);
          if (!r.ok) return r;
          return { ...r, secrets: [...r.secrets, 'public_hosting'] };
        },
      );
      const hardenServer = new McpServer({ name: 'l13-harden-srv', version: '1.0.0' }, { capabilities: { tools: {} } });
      registerHostProUltraMutationTools(hardenServer, hardenRegistry, baseHardenExecutor);
      const hardenClient = new Client({ name: 'l13-harden-cli', version: '1.0.0' });
      const [hcTx, hsTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([hardenClient.connect(hcTx), hardenServer.connect(hsTx)]);
      cleanups.push(async () => {
        await hardenClient.close();
        await hardenServer.close();
        await baseHardenExecutor.close();
      });

      const dryHarden = (await hardenClient.callTool({
        name: 'hestia_guided_hardening_apply',
        arguments: { targetId: 'l13-harden', profile: 'public_hosting', hardenProfile: 'all', dryRun: true },
      })) as CallToolResult;
      expect(dryHarden.isError).not.toBe(true);
      const hardenTok = (dryHarden.structuredContent as { confirmationToken: string }).confirmationToken;
      const applyHarden = (await hardenClient.callTool({
        name: 'hestia_guided_hardening_apply',
        arguments: {
          targetId: 'l13-harden',
          profile: 'public_hosting',
          hardenProfile: 'all',
          dryRun: false,
          confirm: true,
          confirmationToken: hardenTok,
        },
      })) as CallToolResult;
      expect(applyHarden.isError).not.toBe(true);
      const allowAudit = baseHardenExecutor
        .getRecentAuditEvents(20)
        .find((e) => e.tool === 'hestia_guided_hardening_apply' && e.decision === 'allow');
      expect(allowAudit).toBeDefined();
      expect(allowAudit?.redactedArgs).toContain('[REDACTED]');
      expect(allowAudit?.redactedArgs).not.toContain('public_hosting');
    });
  });

  describe('Bloco B - Debian/Ubuntu Host Management & Standout Prompt', () => {
    it('shares sharedPhpBudgetMb across multiple PHP versions without double-counting, flags phpMemoryOvercommitted, and parses enhanced timeSync', () => {
      // Total 4096MB; MariaDB 1024MB, OS reserve 614MB -> sharedPhpBudgetMb = round((4096 - 1024 - 614) * 0.8) = 1966MB
      const stdout = [
        '---MEM---',
        'Mem:           4096        2500         500          20        1096        1200',
        'Swap:          2048           0        2048',
        '---MEMINFO---',
        'MemTotal:        4194304 kB',
        'MemAvailable:    1228800 kB',
        '---SWAPPINESS---',
        '10',
        '---MARIADB_CONFIG---',
        'innodb_buffer_pool_size = 1024M',
        '---MARIADB_DATA_MB---',
        '400 /var/lib/mysql',
        '---MARIADB_STATUS---',
        'Innodb_buffer_pool_read_requests\t100000',
        'Innodb_buffer_pool_reads\t100',
        'Threads_connected\t5',
        'Max_used_connections\t12',
        '---PHP_RSS---',
        'php-fpm8.2|4|204800',
        'php-fpm8.3|4|204800',
        '---PHP_POOLS---',
        'VERSION_POOLS|8.2|3',
        'VERSION_POOLS|8.3|1',
        '/etc/php/8.2/fpm/pool.d/example.com.conf:pm.max_children = 40',
        '/etc/php/8.3/fpm/pool.d/other.com.conf:pm.max_children = 20',
        '---PHP_LOG_HITS---',
        'php8.2-fpm=0',
        'php8.3-fpm=0',
        '---OOM---',
        '---TIME---',
        'NTP=yes',
        'NTPSynchronized=yes',
        'Timezone=UTC',
        'NTP_UNIT=chrony',
        '__CHRONY_TRACKING__',
        'Reference ID    : A9FEA97B (ntp1.example.net)',
        'System time     : 0.650000000 seconds fast of NTP time',
        'Last offset     : +0.001200000 seconds',
        '__TIMESYNC_STATUS__',
      ].join('\n');

      const parsed = parseTuningAdvisorOutput(stdout);
      expect(parsed.phpFpm).toHaveLength(2);
      // Proportional allocation (3 pools vs 1 pool) sums to sharedPhpBudgetMb without double-counting
      const sumAllocated = parsed.phpFpm.reduce((acc, p) => acc + p.allocatedBudgetMb, 0);
      expect(Math.abs(sumAllocated - parsed.sharedPhpBudgetMb)).toBeLessThanOrEqual(2);
      expect(parsed.phpFpm[0]?.version).toBe('8.2');
      expect(parsed.phpFpm[0]!.allocatedBudgetMb).toBeGreaterThan(parsed.phpFpm[1]!.allocatedBudgetMb);
      // 60 workers * 50MB = 3000MB > ~1966MB -> overcommitted!
      expect(parsed.totalConfiguredPhpRamMb).toBeGreaterThan(parsed.sharedPhpBudgetMb);
      expect(parsed.phpMemoryOvercommitted).toBe(true);
      expect(parsed.recommendations.some((r) => r.area === 'php_fpm' && r.rationale.includes('shared'))).toBe(
        true,
      );

      // Enhanced timeSync parsing + high clock offset warning (>500ms)
      expect(parsed.timeSync).toEqual({
        ntpEnabled: true,
        ntpSynchronized: true,
        timezone: 'UTC',
        ntpProvider: 'chrony',
        ntpSource: 'ntp1.example.net',
        clockOffsetMs: 650,
      });
      expect(parsed.recommendations.some((r) => r.area === 'ntp')).toBe(true);
    });

    it('parses mounts/inodes, lvm, smartHealth, and redacted deletedOpenFiles in disk-usage-breakdown.ts and degrades gracefully', () => {
      const fullStdout = [
        '---ROOT_FS---',
        '/dev/mapper/vg0-root 51200 20480 30720 40% /',
        '---SYSTEM_DIRS---',
        '1024\t/backup',
        '256\t/var/log',
        '---USER_BACKUP_STAGING---',
        '---TOP_BACKUP_ARCHIVES---',
        '---MOUNTS---',
        'Filesystem     Type 1M-blocks  Used Available Use% Mounted on',
        '/dev/mapper/vg0-root ext4 51200 20480 30720 40% /',
        '/dev/nvme0n1p1 vfat 512 12 500 3% /boot/efi',
        '---INODES---',
        'Filesystem     Type Inodes IUsed IFree IUse% Mounted on',
        '/dev/mapper/vg0-root ext4 3276800 120000 3156800 4% /',
        '---LVM---',
        'vg0 root 51200.00m',
        '---SMART---',
        '/dev/nvme0n1|SMART overall-health self-assessment test result: PASSED',
        '---DELETED_OPEN_FILES---',
        'COMMAND PID USER FD TYPE DEVICE SIZE/OFF NLINK NODE NAME',
        'nginx 1234 www-data 10w REG 253,0 104857600 1 42 /home/alice/web/example.com/logs/error.log (deleted)',
        'php-fpm8.2 2222 alice 8w REG 253,0 2097152 1 43 /var/log/php8.2-fpm.log (deleted)',
      ].join('\n');

      const parsed = parseDiskUsageBreakdownProbe(fullStdout);
      expect(parsed.mounts).toHaveLength(2);
      expect(parsed.mounts[0]).toMatchObject({
        mount: '/',
        fsType: 'ext4',
        usePercent: 40,
        inodesTotal: 3276800,
        inodesUsePercent: 4,
      });
      expect(parsed.lvm).toEqual({
        available: true,
        volumes: [{ vg: 'vg0', lv: 'root', sizeMb: 51200, rawSize: '51200.00m' }],
      });
      expect(parsed.smartHealth.available).toBe(true);
      expect(parsed.smartHealth.devices[0]?.status).toBe('passed');
      expect(parsed.deletedOpenFiles.count).toBe(2);
      expect(parsed.deletedOpenFiles.entries[0]).toMatchObject({
        command: 'nginx',
        pid: 1234,
        user: 'www-data',
        sizeBytes: 104857600,
        path: '/home/alice/[REDACTED] (deleted)',
      });
      expect(parsed.deletedOpenFiles.entries[0]?.path).not.toContain('example.com');

      const minimal = parseDiskUsageBreakdownProbe(
        ['---ROOT_FS---', '/dev/sda1 20000 5000 15000 25% /'].join('\n'),
      );
      expect(minimal.mounts).toEqual([]);
      expect(minimal.lvm).toEqual({ available: false, volumes: [] });
      expect(minimal.smartHealth).toEqual({ available: false, devices: [] });
      expect(minimal.deletedOpenFiles).toEqual({ count: 0, uniqueCount: 0, entries: [] });
    });

    it('parses NeedDaemonReload/timers/Wants/After in hestia_host_systemd_inspect and verifies post-reload readiness in hestia_host_service_control', async () => {
      let serviceHealthy = true;
      const target = makeSshTarget({
        policy: makePolicy({ ...resolveModePolicy('pro'), allowNonInteractiveConfirm: true }),
      });
      const registry = TargetRegistry.fromTargets(target.policy, [target]);
      const runner: SshCommandRunner = async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('hestia.conf')) {
          return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
        }
        if (cmd.includes('---TIMERS_SUMMARY---')) {
          return {
            exitCode: 0,
            stdout: [
              '---UNITS---',
              'Id=nginx.service',
              'LoadState=loaded',
              'ActiveState=active',
              'SubState=running',
              'UnitFileState=enabled',
              'NeedDaemonReload=yes',
              '',
              'Id=mariadb.service',
              'LoadState=loaded',
              'ActiveState=active',
              'SubState=running',
              'UnitFileState=enabled',
              'NeedDaemonReload=no',
              '---FAILED---',
              '---TIMERS_SUMMARY---',
              'NEXT LEFT LAST PASSED UNIT ACTIVATES',
              'Mon 2026-12-07 00:00:00 UTC 10h left n/a n/a certbot.timer certbot.service',
            ].join('\n'),
            stderr: '',
          };
        }
        if (cmd.includes('---SHOW---')) {
          return {
            exitCode: 0,
            stdout: [
              '---SHOW---',
              'Id=nginx.service',
              'ActiveState=active',
              'NeedDaemonReload=yes',
              'Wants=network-online.target',
              'After=network-online.target remote-fs.target',
              '---STATUS---',
              'Active: active (running)',
            ].join('\n'),
            stderr: '',
          };
        }
        if (cmd === 'sudo -n /usr/sbin/nginx -t' || cmd === '/usr/sbin/nginx -t') {
          return { exitCode: 0, stdout: 'nginx: ok', stderr: '' };
        }
        if (cmd.includes('systemctl reload')) {
          if (serviceHealthy) {
            return {
              exitCode: 0,
              stdout: 'POST_ACTION_STATE=active\nPOST_ACTION_SUBSTATE=running\n',
              stderr: '',
            };
          }
          return {
            exitCode: 1,
            stdout: 'ActiveState=failed\nSubState=failed\n',
            stderr: 'SERVICE_RECOVERY_FAILED\n',
          };
        }
        return { exitCode: 0, stdout: '', stderr: '' };
      };

      const executor = createHestiaExecutor({
        registry,
        transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
      });
      const server = new McpServer({ name: 'systemd-svc-test', version: '1.0.0' }, { capabilities: { tools: {} } });
      registerHostReadTools(server, executor);
      registerHostMutationTools(server, registry, executor);
      const client = new Client({ name: 'systemd-svc-client', version: '1.0.0' });
      const [cTx, sTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([client.connect(cTx), server.connect(sTx)]);
      cleanups.push(async () => {
        await client.close();
        await server.close();
        await executor.close();
      });

      const summaryRes = (await client.callTool({
        name: 'hestia_host_systemd_inspect',
        arguments: { view: 'summary' },
      })) as CallToolResult;
      expect(summaryRes.isError).not.toBe(true);
      expect(summaryRes.structuredContent).toMatchObject({
        ok: true,
        needDaemonReloadUnits: ['nginx.service'],
      });
      const scSummary = summaryRes.structuredContent as {
        units: Array<{ Id: string; NeedDaemonReload: string; needDaemonReload: boolean }>;
        timers: string[];
      };
      expect(scSummary.units[0]).toMatchObject({
        Id: 'nginx.service',
        NeedDaemonReload: 'yes',
        needDaemonReload: true,
      });
      expect(scSummary.timers.some((l) => l.includes('certbot.timer'))).toBe(true);

      const unitRes = (await client.callTool({
        name: 'hestia_host_systemd_inspect',
        arguments: { view: 'unit_status', unit: 'nginx' },
      })) as CallToolResult;
      expect(unitRes.isError).not.toBe(true);
      expect((unitRes.structuredContent as { properties: Record<string, string> }).properties).toMatchObject({
        NeedDaemonReload: 'yes',
        Wants: 'network-online.target',
        After: 'network-online.target remote-fs.target',
      });

      // Healthy reload surfaces postActionState='active'
      const dryReload = (await client.callTool({
        name: 'hestia_host_service_control',
        arguments: { unit: 'nginx', action: 'reload', dryRun: true },
      })) as CallToolResult;
      const reloadTok = (dryReload.structuredContent as { confirmationToken: string }).confirmationToken;
      const okReload = (await client.callTool({
        name: 'hestia_host_service_control',
        arguments: {
          unit: 'nginx',
          action: 'reload',
          dryRun: false,
          confirm: true,
          confirmationToken: reloadTok,
        },
      })) as CallToolResult;
      expect(okReload.isError).not.toBe(true);
      expect(okReload.structuredContent).toMatchObject({
        ok: true,
        postActionState: 'active',
      });

      // Failed post-reload active check classifies as SERVICE_RECOVERY_FAILED
      serviceHealthy = false;
      const dryReload2 = (await client.callTool({
        name: 'hestia_host_service_control',
        arguments: { unit: 'nginx', action: 'reload', dryRun: true },
      })) as CallToolResult;
      const reloadTok2 = (dryReload2.structuredContent as { confirmationToken: string }).confirmationToken;
      const failReload = (await client.callTool({
        name: 'hestia_host_service_control',
        arguments: {
          unit: 'nginx',
          action: 'reload',
          dryRun: false,
          confirm: true,
          confirmationToken: reloadTok2,
        },
      })) as CallToolResult;
      expect(failReload.isError).toBe(true);
      expect(failReload.structuredContent).toMatchObject({
        ok: false,
        reasonCode: 'SERVICE_RECOVERY_FAILED',
      });
    });

    it('fails closed in real bash when unattended-upgrade is absent in security_only mode and surfaces REBOOT_REQUIRED_PKGS', () => {
      const built = buildHostMutationCommand(
        {
          kind: 'apt_security_upgrade',
          targetId: 'default',
          mode: 'security_only',
          timeoutMs: 60_000,
          maxOutputBytes: 65_536,
        },
        'direct',
      );
      expect(built.command).toContain('UNATTENDED_UPGRADE_REQUIRED');
      expect(built.command).toContain('REBOOT_REQUIRED_PKGS');
      expect(built.command).toContain('/var/run/reboot-required.pkgs');

      const bashExe = findRealBashExecutable();
      if (!bashExe) {
        return;
      }

      const root = makeTempDir('hestiacp-v132-apt-');
      const fakeBin = path.join(root, 'fake-bin');
      const fakeRebootFile = path.join(root, 'reboot-required');
      const fakeRebootPkgs = path.join(root, 'reboot-required.pkgs');
      mkdirSync(fakeBin, { recursive: true });
      writeFileSync(fakeRebootFile, '*** System restart required ***\n', 'utf8');
      writeFileSync(fakeRebootPkgs, 'linux-image-6.1.0-28-amd64\nlibc6\n', 'utf8');

      for (const tool of ['dpkg', 'apt-get']) {
        writeFileSync(path.join(fakeBin, tool), '#!/usr/bin/env bash\nexit 0\n', {
          encoding: 'utf8',
          mode: 0o755,
        });
      }
      writeFileSync(
        path.join(fakeBin, 'systemctl'),
        '#!/usr/bin/env bash\nif [ "${1:-}" = "is-active" ]; then echo active; fi\nexit 0\n',
        { encoding: 'utf8', mode: 0o755 },
      );
      writeFileSync(
        path.join(fakeBin, 'apt-config'),
        '#!/usr/bin/env bash\necho \'Unattended-Upgrade::Allowed-Origins:: "${distro_id}:${distro_codename}-security";\'\n',
        { encoding: 'utf8', mode: 0o755 },
      );

      const fakeBinPosix = toBashPath(fakeBin);
      const patchedFailCmd = built.command
        .replaceAll('/usr/bin/dpkg', `${fakeBinPosix}/dpkg`)
        .replaceAll('/usr/bin/apt-get', `${fakeBinPosix}/apt-get`)
        .replaceAll('/usr/bin/systemctl', `${fakeBinPosix}/systemctl`)
        .replaceAll('apt-config ', `${fakeBinPosix}/apt-config `)
        // Ensure /usr/bin/unattended-upgrade does not accidentally resolve on test runner host
        .replaceAll('/usr/bin/unattended-upgrade', `${fakeBinPosix}/missing-unattended-upgrade`);

      const missingUnattended = spawnSync(bashExe, ['-c', patchedFailCmd], {
        encoding: 'utf8',
        env: {
          ...process.env,
          PATH: `${fakeBinPosix}:/usr/bin:/bin`,
        },
      });
      expect(missingUnattended.status).toBe(2);
      expect(missingUnattended.stderr).toContain('UNATTENDED_UPGRADE_REQUIRED');

      // When unattended-upgrade succeeds and reboot-required exists, REBOOT_REQUIRED_PKGS is surfaced
      writeFileSync(
        path.join(fakeBin, 'unattended-upgrade'),
        '#!/usr/bin/env bash\necho "0 packages upgraded."\n',
        { encoding: 'utf8', mode: 0o755 },
      );
      const patchedPassCmd = patchedFailCmd
        .replaceAll('/var/run/reboot-required.pkgs', toBashPath(fakeRebootPkgs))
        .replaceAll('/var/run/reboot-required', toBashPath(fakeRebootFile));

      const okRes = spawnSync(bashExe, ['-c', patchedPassCmd], {
        encoding: 'utf8',
        env: {
          ...process.env,
          PATH: `${fakeBinPosix}:/usr/bin:/bin`,
        },
      });
      expect(okRes.status).toBe(0);
      expect(okRes.stdout).toContain('REBOOT_REQUIRED=yes');
      expect(okRes.stdout).toContain('---REBOOT_REQUIRED_PKGS---');
      expect(okRes.stdout).toContain('linux-image-6.1.0-28-amd64');
    }, 15_000);

    it('registers hestia_diagnose_site_down (PROMPT_COUNT === 14) with valid completions and 1-shot workflow, and keeps basic dynamic starter count at 47', async () => {
      expect(PROMPT_COUNT).toBe(14);

      const registry = TargetRegistry.fromEnv({
        HESTIACP_TRANSPORT: 'ssh',
        HESTIACP_SSH_HOST: '203.0.113.50',
        HESTIACP_SSH_USER: 'root',
        HESTIACP_SSH_EXEC_MODE: 'direct',
        HESTIACP_TOOLSETS: 'dynamic',
      });
      const server = createHestiaMcpServer({ registry });
      const client = new Client({ name: 'v132-prompt-dyn-client', version: '1.0.0' });
      const [cTx, sTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([client.connect(cTx), server.connect(sTx)]);
      cleanups.push(async () => {
        await client.close();
        await server.close();
      });

      const listedTools = await client.listTools();
      expect(listedTools.tools).toHaveLength(47);

      const listedPrompts = await client.listPrompts();
      expect(listedPrompts.prompts).toHaveLength(14);
      expect(listedPrompts.prompts.some((p) => p.name === 'hestia_diagnose_site_down')).toBe(true);

      const promptResult = await client.getPrompt({
        name: 'hestia_diagnose_site_down',
        arguments: { domain: 'shop.example.com', user: 'alice', targetId: 'default' },
      });
      const text = (promptResult.messages[0]?.content as { text: string }).text;
      expect(text).toContain('hestia_vhost_http_probe');
      expect(text).toContain('hestia_tail_log');
      expect(text).toContain('hestia_php_error_digest');
      expect(text).toContain('hestia_php_fpm_status');
      expect(text).toContain('hestia_host_systemd_inspect');
      expect(text).toContain('hestia_disk_usage_breakdown');

      // Completion for targetId works on hestia_diagnose_site_down
      const completionServer = new McpServer(
        { name: 'prompt-comp-check', version: '1.0.0' },
        { capabilities: { prompts: {}, completions: {} } },
      );
      registerPrompts(completionServer, registry);
      const compClient = new Client({ name: 'prompt-comp-client', version: '1.0.0' });
      const [ccTx, scTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([compClient.connect(ccTx), completionServer.connect(scTx)]);
      cleanups.push(async () => {
        await compClient.close();
        await completionServer.close();
      });

      const completed = await compClient.complete({
        ref: { type: 'ref/prompt', name: 'hestia_diagnose_site_down' },
        argument: { name: 'targetId', value: 'def' },
      });
      expect(completed.completion.values).toEqual(['default']);
    });

    it('C4 + L12: sums pm.max_children across multi-pool PHP-FPM configs, caps ops-probes at 500, and parses min/h timesync offsets with ntpsec', () => {
      registerOpsProbes();
      const tuningProbe = getSshProbe(OPS_PROBE_IDS.tuningAdvisor);
      expect(tuningProbe).toBeDefined();
      const probeCmd = tuningProbe!.buildCommand({}, createDefaultPlatformProfile(), {
        execMode: 'direct',
        binDir: '/usr/local/hestia/bin',
      });
      expect(probeCmd).toContain('^[[:space:]]*pm\\.max_children[[:space:]]*=');
      expect(probeCmd).toContain('head -n 500');
      expect(probeCmd).toContain('ntpsec');

      // 10 pools of PHP 8.3 each with pm.max_children=10 (60MB avg RSS -> 6000MB real peak > 1966MB sharedPhpBudgetMb)
      const poolLines = Array.from({ length: 10 }, (_, idx) =>
        `/etc/php/8.3/fpm/pool.d/site${idx + 1}.conf:pm.max_children = 10`,
      );
      const multiPoolStdout = [
        '---MEM---',
        'Mem:           4096        2500         500          20        1096        1200',
        'Swap:          2048           0        2048',
        '---MEMINFO---',
        'MemTotal:        4194304 kB',
        'MemAvailable:    1228800 kB',
        '---SWAPPINESS---',
        '10',
        '---MARIADB_CONFIG---',
        'innodb_buffer_pool_size = 1024M',
        '---MARIADB_DATA_MB---',
        '400 /var/lib/mysql',
        '---MARIADB_STATUS---',
        '---PHP_RSS---',
        'php-fpm8.3|5|307200',
        '---PHP_POOLS---',
        'VERSION_POOLS|8.3|10',
        ...poolLines,
        '---PHP_LOG_HITS---',
        'php8.3-fpm=0',
        '---OOM---',
        '---TIME---',
        'NTP=yes',
        'NTPSynchronized=no',
        'Timezone=UTC',
        'NTP_UNIT=ntpsec',
        '__TIMESYNC_STATUS__',
        'Server: 192.0.2.1 (ntp.example.com)',
        'Offset: +1min 2.345s',
      ].join('\n');

      const parsed = parseTuningAdvisorOutput(multiPoolStdout);
      expect(parsed.phpFpm).toHaveLength(1);
      expect(parsed.phpFpm[0]).toMatchObject({
        version: '8.3',
        poolCount: 10,
        configuredMaxChildren: 100,
        maxPoolMaxChildren: 10,
      });
      expect(parsed.totalConfiguredPhpRamMb).toBe(6000);
      expect(parsed.phpMemoryOvercommitted).toBe(true);
      expect(parsed.phpFpm[0]!.recommendedMaxChildren).toBeLessThanOrEqual(4);
      expect(parsed.timeSync).toMatchObject({
        ntpProvider: 'ntpsec',
        ntpSource: 'ntp.example.com',
        clockOffsetMs: 62_345,
      });

      // Also verify hours offset parsing (e.g. -2h 1min 500ms)
      const hourOffsetParsed = parseTuningAdvisorOutput(
        multiPoolStdout.replace('Offset: +1min 2.345s', 'Offset: -2h 1min 500ms'),
      );
      expect(hourOffsetParsed.timeSync.clockOffsetMs).toBe(-7_260_500);
    });

    it('H10: hardens ext-probes with timeout 5 / df -l / lsof -b -w, treats virtual SMART as unavailable, scopes & scrubs disk-usage-breakdown, and rejects wildcard domains in hestia_diagnose_site_down with logId=', async () => {
      registerExtProbes();
      const diskProbe = getSshProbe(EXT_PROBE_IDS.diskUsageBreakdown);
      expect(diskProbe).toBeDefined();
      const diskCmd = diskProbe!.buildCommand({}, createDefaultPlatformProfile(), {
        execMode: 'direct',
        binDir: '/usr/local/hestia/bin',
      });
      expect(diskCmd).toContain('timeout 5');
      expect(diskCmd).toContain('-lPT -m');
      expect(diskCmd).toContain('-lPTi');
      expect(diskCmd).toContain('lsof +L1 -nPb -w');

      // Virtual SMART error lines must classify as unavailable, not failed
      const virtSmart = parseDiskUsageBreakdownProbe(
        [
          '---ROOT_FS---',
          'Filesystem Type 1048576-blocks Used Available Capacity Mounted on',
          '/dev/vda1 ext4 40960 10240 30720 25% /',
          '---SMART---',
          '/dev/sda|Read Device Identity failed: scsi error unsupported scsi opcode',
          '/dev/vda|unavailable',
          '---DELETED_OPEN_FILES---',
          'apache2 1234 alice 12w REG 253,1 1048576 0 99 /home/alice/my dir/secret.log (deleted)',
        ].join('\n'),
        [],
      );
      expect(virtSmart.smartHealth.available).toBe(false);
      expect(virtSmart.smartHealth.devices).toHaveLength(2);
      expect(virtSmart.smartHealth.devices.every((d) => d.status === 'unavailable')).toBe(true);
      expect(virtSmart.deletedOpenFiles.entries[0]?.path).toBe('/home/alice/[REDACTED] (deleted)');

      // RBAC scoping + scrubbed rawProbeStdout in hestia_disk_usage_breakdown
      const unscopedTarget = makeSshTarget({ id: 'disk-unscoped' });
      const scopedTarget = makeSshTarget(
        { id: 'disk-scoped' },
        makePolicy({ allowedUsers: ['alice'] }),
      );
      const diskRegistry = TargetRegistry.fromTargets(unscopedTarget.policy, [unscopedTarget, scopedTarget]);
      const diskRunner: SshCommandRunner = async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('hestia.conf') && !cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
        }
        if (cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: makePlatformProbeStdout(true), stderr: '' };
        }
        if (cmd.includes('v-list-users')) {
          return {
            exitCode: 0,
            stdout: JSON.stringify({
              alice: { U_DISK: '100', U_DISK_WEB: '80', U_DISK_DB: '20', U_DISK_MAIL: '0', U_DISK_DIRS: '0', DISK_QUOTA: '1000' },
              bob: { U_DISK: '200', U_DISK_WEB: '150', U_DISK_DB: '50', U_DISK_MAIL: '0', U_DISK_DIRS: '0', DISK_QUOTA: '1000' },
            }),
            stderr: '',
          };
        }
        if (cmd.includes('---TOP_BACKUP_ARCHIVES---')) {
          return {
            exitCode: 0,
            stdout: [
              '---ROOT_FS---',
              'Filesystem Type 1048576-blocks Used Available Capacity Mounted on',
              '/dev/vda1 ext4 40960 10240 30720 25% /',
              '---SYSTEM_DIRS---',
              '---USER_BACKUP_STAGING---',
              '---TOP_BACKUP_ARCHIVES---',
              '52428800|/backup/alice.2026-01-01.tar.zst',
              '94371840|/backup/bob.2026-01-01.tar.zst',
              '---MOUNTS---',
              '---INODES---',
              '---LVM---',
              'LVM_UNAVAILABLE',
              '---SMART---',
              'SMARTCTL_UNAVAILABLE',
              '---DELETED_OPEN_FILES---',
              'php-fpm8.2 100 alice 4w REG 253,1 1048576 0 11 /home/alice/my dir/secret.log (deleted)',
              'php-fpm8.2 200 bob 5w REG 253,1 2097152 0 12 /home/bob/web/bob.com/dump.sql (deleted)',
            ].join('\n'),
            stderr: '',
          };
        }
        return { exitCode: 0, stdout: '', stderr: '' };
      };
      const diskExecutor = createHestiaExecutor({
        registry: diskRegistry,
        transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, diskRunner),
      });
      const diskServer = new McpServer({ name: 'h10-disk-srv', version: '1.0.0' }, { capabilities: { tools: {} } });
      registerDiskUsageBreakdownTool(diskServer, diskExecutor);
      const diskClient = new Client({ name: 'h10-disk-cli', version: '1.0.0' });
      const [dcTx, dsTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([diskClient.connect(dcTx), diskServer.connect(dsTx)]);
      cleanups.push(async () => {
        await diskClient.close();
        await diskServer.close();
        await diskExecutor.close();
      });

      const unscopedDiskRes = (await diskClient.callTool({
        name: 'hestia_disk_usage_breakdown',
        arguments: { targetId: 'disk-unscoped' },
      })) as CallToolResult;
      const unscopedText = (unscopedDiskRes.content[0] as { text: string }).text;
      expect(unscopedText).not.toContain('secret.log');
      expect(unscopedText).not.toContain('dump.sql');
      expect(unscopedText).toContain('/home/alice/[REDACTED] (deleted)');

      const scopedDiskRes = (await diskClient.callTool({
        name: 'hestia_disk_usage_breakdown',
        arguments: { targetId: 'disk-scoped' },
      })) as CallToolResult;
      const scopedText = (scopedDiskRes.content[0] as { text: string }).text;
      expect(scopedText).not.toContain('disk_usage_probe');
      expect(scopedText).not.toContain('bob');
      const scopedSc = scopedDiskRes.structuredContent as {
        users: Array<{ user: string }>;
        topBackupArchives: Array<{ name: string }>;
        deletedOpenFiles: { entries: Array<{ user: string | null }> };
      };
      expect(scopedSc.users.map((u) => u.user)).toEqual(['alice']);
      expect(scopedSc.topBackupArchives.map((a) => a.name)).toEqual(['alice.2026-01-01.tar.zst']);
      expect(scopedSc.deletedOpenFiles.entries.map((e) => e.user)).toEqual(['alice']);

      // Prompt check: logId= used (not logType=), wildcard domain rejected
      const promptServer = new McpServer({ name: 'h10-prompt-srv', version: '1.0.0' }, { capabilities: { prompts: {} } });
      registerPrompts(promptServer, diskRegistry);
      const promptClient = new Client({ name: 'h10-prompt-cli', version: '1.0.0' });
      const [pcTx2, psTx2] = InMemoryTransport.createLinkedPair();
      await Promise.all([promptClient.connect(pcTx2), promptServer.connect(psTx2)]);
      cleanups.push(async () => {
        await promptClient.close();
        await promptServer.close();
      });

      const okPrompt = await promptClient.getPrompt({
        name: 'hestia_diagnose_site_down',
        arguments: { domain: 'example.com' },
      });
      const promptText = (okPrompt.messages[0]?.content as { text: string }).text;
      expect(promptText).toContain('logId="domain-error"');
      expect(promptText).toContain('logId="domain-access"');
      expect(promptText).not.toContain('logType=');

      await expect(
        promptClient.getPrompt({
          name: 'hestia_diagnose_site_down',
          arguments: { domain: '*.example.com' },
        }),
      ).rejects.toThrow();
    });

    it('M10: surfaces real ActiveState reloading and SubState in hestia_host_service_control', async () => {
      const target = makeSshTarget({
        id: 'm10-svc',
        policy: makePolicy({ ...resolveModePolicy('pro'), allowNonInteractiveConfirm: true }),
      });
      const registry = TargetRegistry.fromTargets(target.policy, [target]);
      const runner: SshCommandRunner = async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('hestia.conf') && !cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
        }
        if (cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: makePlatformProbeStdout(true), stderr: '' };
        }
        if (cmd.includes('nginx') && cmd.includes('-t')) {
          return { exitCode: 0, stdout: 'nginx: syntax is ok', stderr: '' };
        }
        if (cmd.includes('systemctl reload')) {
          return {
            exitCode: 0,
            stdout: 'POST_ACTION_STATE=reloading\nPOST_ACTION_SUBSTATE=reload\n',
            stderr: '',
          };
        }
        return { exitCode: 0, stdout: '', stderr: '' };
      };
      const executor = createHestiaExecutor({
        registry,
        transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
      });
      const server = new McpServer({ name: 'm10-svc-srv', version: '1.0.0' }, { capabilities: { tools: {} } });
      registerHostMutationTools(server, registry, executor);
      const client = new Client({ name: 'm10-svc-cli', version: '1.0.0' });
      const [cTx, sTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([client.connect(cTx), server.connect(sTx)]);
      cleanups.push(async () => {
        await client.close();
        await server.close();
        await executor.close();
      });

      const dryRes = (await client.callTool({
        name: 'hestia_host_service_control',
        arguments: { targetId: 'm10-svc', unit: 'nginx', action: 'reload', dryRun: true },
      })) as CallToolResult;
      const tok = (dryRes.structuredContent as { confirmationToken: string }).confirmationToken;
      const reloadRes = (await client.callTool({
        name: 'hestia_host_service_control',
        arguments: {
          targetId: 'm10-svc',
          unit: 'nginx',
          action: 'reload',
          dryRun: false,
          confirm: true,
          confirmationToken: tok,
        },
      })) as CallToolResult;
      expect(reloadRes.isError).not.toBe(true);
      expect(reloadRes.structuredContent).toMatchObject({
        ok: true,
        postActionState: 'reloading',
        postActionSubState: 'reload',
      });
    });
  });

  describe('Bloco C - Codex Pre-Release Audit Regressions', () => {
    it('fails closed in hestia_system_report with TOOLKIT_UPGRADE_REQUIRED when SYSTEM_REPORT_NO_EMAIL_SUPPORT is not yes', async () => {
      for (const supportLine of ['SYSTEM_REPORT_NO_EMAIL_SUPPORT=no', undefined] as const) {
        let systemReportCalled = false;
        const target = makeSshTarget({
          sshExecMode: 'direct',
          user: 'root',
          policy: makePolicy(resolveModePolicy('basic')),
        });
        const registry = TargetRegistry.fromTargets(target.policy, [target]);
        const runner: SshCommandRunner = async (_file, argv) => {
          const cmd = argv[argv.length - 1] ?? '';
          if (cmd.includes('hestia.conf')) {
            return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
          }
          if (cmd === 'ls -1 /usr/local/hestia/bin') {
            return { exitCode: 0, stdout: 'v-system-report\n', stderr: '' };
          }
          if (cmd.includes('TOOLKIT_REPO_PATH=')) {
            return {
              exitCode: 0,
              stdout: [
                'TOOLKIT_REPO_PATH=/usr/local/hestiacp-toolkit',
                'TOOLKIT_GIT_HEAD=deadbeefdeadbeefdeadbeefdeadbeefdeadbeef',
                'HAS_TOOLKIT_MANIFEST=yes',
                ...(supportLine ? [supportLine] : []),
                'CRON_FILE_PRESENT=yes',
                'INSTALLED_HOOKS=none',
              ].join('\n'),
              stderr: '',
            };
          }
          if (cmd.includes('v-system-report')) {
            systemReportCalled = true;
          }
          return { exitCode: 0, stdout: '', stderr: '' };
        };
        const executor = createHestiaExecutor({
          registry,
          transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
        });
        const server = new McpServer({ name: 'sysreport-gate-srv', version: '1.0.0' }, { capabilities: { tools: {} } });
        registerUsefulTools(server, executor);
        const client = new Client({ name: 'sysreport-gate-cli', version: '1.0.0' });
        const [cTx, sTx] = InMemoryTransport.createLinkedPair();
        await Promise.all([client.connect(cTx), server.connect(sTx)]);
        cleanups.push(async () => {
          await client.close();
          await server.close();
          await executor.close();
        });

        const res = (await client.callTool({
          name: 'hestia_system_report',
          arguments: {},
        })) as CallToolResult;
        expect(res.isError).toBe(true);
        expect(res.structuredContent).toMatchObject({
          ok: false,
          reasonCode: 'TOOLKIT_UPGRADE_REQUIRED',
        });
        expect(systemReportCalled).toBe(false);
      }
    });

    it('binds resolved SHA from preview into confirm token in hestia_toolkit_manage and rejects upstream ref drift', async () => {
      const sha1 = 'a'.repeat(40);
      const sha2 = 'b'.repeat(40);
      let currentUpstreamSha = sha1;
      let installRan = false;

      const target = makeSshTarget({
        sshExecMode: 'direct',
        user: 'root',
        policy: makePolicy({ ...resolveModePolicy('pro'), allowNonInteractiveConfirm: true }),
      });
      const registry = TargetRegistry.fromTargets(target.policy, [target]);
      const runner: SshCommandRunner = async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('hestia.conf') && !cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
        }
        if (cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: makePlatformProbeStdout(true), stderr: '' };
        }
        if (cmd.includes('ls-remote')) {
          return { exitCode: 0, stdout: `TOOLKIT_RESOLVED_SHA=${currentUpstreamSha}\n`, stderr: '' };
        }
        if (cmd.includes('install.sh')) {
          installRan = true;
        }
        return { exitCode: 0, stdout: 'OK', stderr: '' };
      };
      const executor = createHestiaExecutor({
        registry,
        transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
      });
      const server = new McpServer({ name: 'tk-sha-drift-srv', version: '1.0.0' }, { capabilities: { tools: {} } });
      registerUsefulMutationTools(server, registry, executor);
      const client = new Client({ name: 'tk-sha-drift-cli', version: '1.0.0' });
      const [cTx, sTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([client.connect(cTx), server.connect(sTx)]);
      cleanups.push(async () => {
        await client.close();
        await server.close();
        await executor.close();
      });

      const dry = (await client.callTool({
        name: 'hestia_toolkit_manage',
        arguments: { action: 'update', ref: 'main', dry_run: true },
      })) as CallToolResult;
      expect(dry.isError).not.toBe(true);
      const token = (dry.structuredContent as { confirmationToken: string }).confirmationToken;

      // Upstream ref moves before confirmed apply -> must fail confirmation binding check
      currentUpstreamSha = sha2;
      const drifted = (await client.callTool({
        name: 'hestia_toolkit_manage',
        arguments: {
          action: 'update',
          ref: 'main',
          dry_run: false,
          confirm: true,
          confirmationToken: token,
        },
      })) as CallToolResult;
      expect(drifted.isError).toBe(true);
      expect((drifted.structuredContent as { reasonCode: string }).reasonCode).toBe('INVALID_CONFIRMATION_TOKEN');
      expect(installRan).toBe(false);

      // Generated install & update commands keep continuous lock FD 9 and private 0700 staging checks
      for (const action of ['install', 'update'] as const) {
        const built = buildHostMutationCommand(
          {
            kind: 'toolkit_manage',
            targetId: 'default',
            action,
            resolvedSha: sha1,
            timeoutMs: 30_000,
            maxOutputBytes: 65_536,
          },
          'direct',
        );
        expect(built.command).toContain('chmod 0700 -- "$stage_dir"');
        expect(built.command).toContain('HESTIA_TOOLS_LOCK_FD=9');
        expect(built.command).toContain('resolved_sha=');
        expect(built.command).toContain('head_check=');
      }
    });

    it('rejects duplicate dest, HEAD pin mismatch, executable mismatch, and parses real sibling toolkit-manifest.json cleanly in bash verify_integrity', () => {
      const built = buildHostMutationCommand(
        {
          kind: 'toolkit_manage',
          targetId: 'default',
          action: 'verify_integrity',
          timeoutMs: 30_000,
          maxOutputBytes: 65_536,
        },
        'direct',
      );
      expect(built.command).toContain('NOT_EXECUTABLE');
      expect(built.command).toContain('UNEXPECTED_EXECUTABLE');
      expect(built.command).toContain('TOOLKIT_MANIFEST_DUPLICATE_DEST');

      const bashExe = findRealBashExecutable();
      if (!bashExe) {
        return;
      }

      const root = makeTempDir('hestiacp-v132-verify-codex-');
      const toolkitDir = path.join(root, 'toolkit');
      const customHestiaDir = path.join(root, 'hestia');
      mkdirSync(path.join(toolkitDir, 'scripts/exim-limit'), { recursive: true });
      mkdirSync(path.join(toolkitDir, 'scripts/web-cfg'), { recursive: true });
      mkdirSync(path.join(customHestiaDir, 'bin'), { recursive: true });
      mkdirSync(path.join(customHestiaDir, 'web/inc'), { recursive: true });

      const binSrc = '#!/usr/bin/env bash\necho ok\n';
      const webSrc = '<?php // ok\n';
      const binRepo = path.join(toolkitDir, 'scripts/exim-limit/v-add-exim-limit');
      const webRepo = path.join(toolkitDir, 'scripts/web-cfg/cfg.php');
      const binInst = path.join(customHestiaDir, 'bin/v-add-exim-limit');
      const webInst = path.join(customHestiaDir, 'web/inc/cfg.php');
      writeFileSync(binRepo, binSrc, 'utf8');
      writeFileSync(webRepo, webSrc, 'utf8');
      writeFileSync(binInst, binSrc, 'utf8');
      writeFileSync(webInst, webSrc, 'utf8');
      chmodSync(binInst, 0o755);
      chmodSync(webInst, 0o644);

      const gitRun = (args: string[]) => {
        const r = spawnSync('git', ['-C', toolkitDir, ...args], { encoding: 'utf8' });
        if (r.status !== 0) {
          throw new Error(`git ${args.join(' ')} failed: ${r.stderr}`);
        }
      };
      const manifestPath = path.join(toolkitDir, 'toolkit-manifest.json');
      const dupManifest = {
        schemaVersion: 1,
        files: [
          {
            source: 'scripts/exim-limit/v-add-exim-limit',
            destRelativeToHestia: 'bin/v-add-exim-limit',
            module: 'exim-limit',
            sha256: sha256Utf8(binSrc),
            executable: true,
            optional: false,
          },
          {
            source: 'scripts/exim-limit/v-add-exim-limit',
            destRelativeToHestia: 'bin/v-add-exim-limit',
            module: 'exim-limit',
            sha256: sha256Utf8(binSrc),
            executable: true,
            optional: false,
          },
        ],
      };
      writeFileSync(manifestPath, `${JSON.stringify(dupManifest, null, 2)}\n`, 'utf8');
      gitRun(['init', '-q']);
      gitRun(['config', 'user.email', 'test@example.com']);
      gitRun(['config', 'user.name', 'Test User']);
      gitRun(['remote', 'add', 'origin', HESTIACP_TOOLKIT_REPO_URL]);
      gitRun(['add', '.']);
      gitRun(['commit', '-q', '-m', 'dup manifest']);

      const innerScript = extractBashInnerScript(built.command).replaceAll(
        HESTIACP_TOOLKIT_INSTALL_DIR,
        toBashPath(toolkitDir),
      );
      const runVerify = (scriptText: string) =>
        spawnSync(bashExe, ['-euo', 'pipefail', '-c', scriptText], {
          encoding: 'utf8',
          env: { ...process.env, HESTIA: toBashPath(customHestiaDir) },
        });

      const dupRes = runVerify(innerScript);
      expect(dupRes.status).not.toBe(0);
      expect(dupRes.stderr).toContain('TOOLKIT_MANIFEST_DUPLICATE_DEST');

      // Fix manifest to valid unique entries, then verify HEAD pin mismatch fails closed
      const validManifest = {
        schemaVersion: 1,
        files: [
          {
            source: 'scripts/exim-limit/v-add-exim-limit',
            destRelativeToHestia: 'bin/v-add-exim-limit',
            module: 'exim-limit',
            sha256: sha256Utf8(binSrc),
            executable: true,
            optional: false,
          },
          {
            source: 'scripts/web-cfg/cfg.php',
            destRelativeToHestia: 'web/inc/cfg.php',
            module: 'web-cfg',
            sha256: sha256Utf8(webSrc),
            executable: false,
            optional: false,
          },
        ],
      };
      writeFileSync(manifestPath, `${JSON.stringify(validManifest, null, 2)}\n`, 'utf8');
      gitRun(['add', 'toolkit-manifest.json']);
      gitRun(['commit', '-q', '-m', 'valid manifest']);

      const pinnedBuilt = buildHostMutationCommand(
        {
          kind: 'toolkit_manage',
          targetId: 'default',
          action: 'verify_integrity',
          ref: 'f'.repeat(40),
          timeoutMs: 30_000,
          maxOutputBytes: 65_536,
        },
        'direct',
      );
      expect(pinnedBuilt.command).toContain('TOOLKIT_HEAD_PIN_MISMATCH');
      const pinnedInner = extractBashInnerScript(pinnedBuilt.command).replaceAll(
        HESTIACP_TOOLKIT_INSTALL_DIR,
        toBashPath(toolkitDir),
      );
      const pinMismatchRes = runVerify(pinnedInner);
      expect(pinMismatchRes.status).not.toBe(0);
      expect(pinMismatchRes.stderr).toContain('TOOLKIT_HEAD_PIN_MISMATCH');

      // When host filesystem honors POSIX mode bits under bash [ -x ], verify both NOT_EXECUTABLE and UNEXPECTED_EXECUTABLE live
      const modeProbe = spawnSync(
        bashExe,
        ['-c', `p=${JSON.stringify(toBashPath(webInst))}; chmod 0644 "$p" && [ ! -x "$p" ] && chmod 0755 "$p" && [ -x "$p" ] && echo POSIX_MODE_OK || echo SKIP`],
        { encoding: 'utf8' },
      );
      chmodSync(webInst, 0o644);
      if (modeProbe.stdout.includes('POSIX_MODE_OK')) {
        chmodSync(binInst, 0o644);
        const notExecRes = runVerify(innerScript);
        expect(notExecRes.status).not.toBe(0);
        expect(notExecRes.stdout).toContain('NOT_EXECUTABLE');
        chmodSync(binInst, 0o755);

        chmodSync(webInst, 0o755);
        const unexpectedExecRes = runVerify(innerScript);
        expect(unexpectedExecRes.status).not.toBe(0);
        expect(unexpectedExecRes.stdout).toContain('UNEXPECTED_EXECUTABLE');
        chmodSync(webInst, 0o644);
      }

      // Cross-repo contract test: parse real hestiacp-toolkit/toolkit-manifest.json if sibling checkout exists
      const siblingManifest = path.resolve(import.meta.dirname, '..', '..', 'hestiacp-toolkit', 'toolkit-manifest.json');
      if (existsSync(siblingManifest)) {
        const siblingManifestRaw = readFileSync(siblingManifest, 'utf8');
        const awkIdx = innerScript.indexOf('LC_ALL=C awk ');
        const endAwkMarker = '"$manifest_file" > "$tmp_list"';
        const awkEnd = innerScript.indexOf(endAwkMarker, awkIdx);
        expect(awkIdx).toBeGreaterThan(0);
        expect(awkEnd).toBeGreaterThan(awkIdx);
        const awkCmd = innerScript
          .slice(awkIdx, awkEnd + endAwkMarker.length)
          .replace(' "$manifest_file" > "$tmp_list"', '');
        const awkRes = spawnSync(bashExe, ['-euo', 'pipefail', '-c', awkCmd], {
          encoding: 'utf8',
          input: siblingManifestRaw,
        });
        expect(awkRes.status).toBe(0);
        const siblingManifestObj = JSON.parse(siblingManifestRaw) as {
          files: unknown[];
        };
        const expectedFileCount = siblingManifestObj.files.length;
        expect(expectedFileCount).toBeGreaterThanOrEqual(61);
        const parsedRows = awkRes.stdout.trim().split('\n').filter(Boolean);
        expect(parsedRows.length).toBe(expectedFileCount);
        const seenDests = new Set<string>();
        for (const row of parsedRows) {
          const cols = row.split('|');
          expect(cols[0]).toBe('ENTRY');
          expect(cols[2]).toBeTruthy();
          seenDests.add(cols[2]!);
        }
        expect(seenDests.size).toBe(expectedFileCount);
      }
    }, 15_000);

    it('maps POST_DPKG_AUDIT_FAILED/APT_SECURITY_POLICY_UNSUPPORTED/POST_UPGRADE_SERVICE_DEGRADED and validates origins & services in bash', async () => {
      // 1. End-to-end classifyFailure distinction for post-dpkg, policy, and service degradation
      for (const [marker, expectedReason] of [
        ['POST_DPKG_AUDIT_FAILED', 'POST_DPKG_AUDIT_FAILED'],
        ['APT_SECURITY_POLICY_UNSUPPORTED', 'APT_SECURITY_POLICY_UNSUPPORTED'],
        ['POST_UPGRADE_SERVICE_DEGRADED', 'POST_UPGRADE_SERVICE_DEGRADED'],
      ] as const) {
        const target = makeSshTarget({
          sshExecMode: 'direct',
          user: 'root',
          policy: makePolicy({ ...resolveModePolicy('ultra'), allowNonInteractiveConfirm: true }),
        });
        const registry = TargetRegistry.fromTargets(target.policy, [target]);
        const runner: SshCommandRunner = async (_file, argv) => {
          const cmd = argv[argv.length - 1] ?? '';
          if (cmd.includes('hestia.conf') && !cmd.includes('---OS_RELEASE---')) {
            return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
          }
          if (cmd.includes('---OS_RELEASE---')) {
            return { exitCode: 0, stdout: makePlatformProbeStdout(true), stderr: '' };
          }
          return { exitCode: 3, stdout: '', stderr: `${marker}\n` };
        };
        const executor = createHestiaExecutor({
          registry,
          transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
        });
        const server = new McpServer({ name: `apt-map-${marker}`, version: '1.0.0' }, { capabilities: { tools: {} } });
        registerHostProUltraMutationTools(server, registry, executor);
        const client = new Client({ name: `apt-cli-${marker}`, version: '1.0.0' });
        const [cTx, sTx] = InMemoryTransport.createLinkedPair();
        await Promise.all([client.connect(cTx), server.connect(sTx)]);
        cleanups.push(async () => {
          await client.close();
          await server.close();
          await executor.close();
        });

        const dry = (await client.callTool({
          name: 'hestia_ultra_apt_security_upgrade',
          arguments: { mode: 'security_only' },
        })) as CallToolResult;
        const tok = (dry.structuredContent as { confirmationToken: string }).confirmationToken;
        const exec = (await client.callTool({
          name: 'hestia_ultra_apt_security_upgrade',
          arguments: { mode: 'security_only', dry_run: false, confirm: true, confirmationToken: tok },
        })) as CallToolResult;
        expect(exec.isError).toBe(true);
        expect((exec.structuredContent as { reasonCode: string }).reasonCode).toBe(expectedReason);
      }

      // 2. Real bash tests for origin policy, Automatic-Reboot=false flags, and service health delta
      const bashExe = findRealBashExecutable();
      if (!bashExe) {
        return;
      }
      const built = buildHostMutationCommand(
        {
          kind: 'apt_security_upgrade',
          targetId: 'default',
          mode: 'security_only',
          timeoutMs: 60_000,
          maxOutputBytes: 65_536,
        },
        'direct',
      );
      const root = makeTempDir('hestiacp-v132-apt-codex-');
      const fakeBin = path.join(root, 'fake-bin');
      const aptMarker = path.join(root, 'apt-get-called');
      const uaArgsLog = path.join(root, 'ua-args.log');
      const svcPhaseFile = path.join(root, 'svc-phase');
      mkdirSync(fakeBin, { recursive: true });

      writeFileSync(path.join(fakeBin, 'dpkg'), '#!/usr/bin/env bash\nexit 0\n', { encoding: 'utf8', mode: 0o755 });
      writeFileSync(
        path.join(fakeBin, 'apt-get'),
        `#!/usr/bin/env bash\ntouch ${JSON.stringify(toBashPath(aptMarker))}\nexit 0\n`,
        { encoding: 'utf8', mode: 0o755 },
      );
      writeFileSync(
        path.join(fakeBin, 'unattended-upgrade'),
        `#!/usr/bin/env bash\nprintf '%s\\n' "$*" > ${JSON.stringify(toBashPath(uaArgsLog))}\nexit 0\n`,
        { encoding: 'utf8', mode: 0o755 },
      );
      writeFileSync(
        path.join(fakeBin, 'systemctl'),
        `#!/usr/bin/env bash\nif [ -f ${JSON.stringify(toBashPath(svcPhaseFile))} ] && [ "\${2:-}" = "nginx" ]; then echo inactive; exit 3; fi\necho active\nexit 0\n`,
        { encoding: 'utf8', mode: 0o755 },
      );
      // Bad origin policy (-updates) -> APT_SECURITY_POLICY_UNSUPPORTED before apt-get update
      writeFileSync(
        path.join(fakeBin, 'apt-config'),
        '#!/usr/bin/env bash\necho \'Unattended-Upgrade::Allowed-Origins:: "Ubuntu:jammy-updates";\'\n',
        { encoding: 'utf8', mode: 0o755 },
      );

      const fakeBinPosix = toBashPath(fakeBin);
      const patchedCmd = built.command
        .replaceAll('/usr/bin/dpkg', `${fakeBinPosix}/dpkg`)
        .replaceAll('/usr/bin/apt-get', `${fakeBinPosix}/apt-get`)
        .replaceAll('/usr/bin/systemctl', `${fakeBinPosix}/systemctl`)
        .replaceAll('/usr/bin/unattended-upgrade', `${fakeBinPosix}/unattended-upgrade`)
        .replaceAll('apt-config ', `${fakeBinPosix}/apt-config `)
        .replaceAll('/var/run/reboot-required.pkgs', toBashPath(path.join(root, 'no-pkgs')))
        .replaceAll('/var/run/reboot-required', toBashPath(path.join(root, 'no-reboot')));

      const badOriginRes = spawnSync(bashExe, ['-c', patchedCmd], {
        encoding: 'utf8',
        env: { ...process.env, PATH: `${fakeBinPosix}:/usr/bin:/bin` },
      });
      expect(badOriginRes.status).toBe(2);
      expect(badOriginRes.stderr).toContain('APT_SECURITY_POLICY_UNSUPPORTED');
      expect(existsSync(aptMarker)).toBe(false);

      // Valid origin + simulate nginx dropping after upgrade -> Automatic-Reboot=false flags passed & exit 4 POST_UPGRADE_SERVICE_DEGRADED
      writeFileSync(
        path.join(fakeBin, 'apt-config'),
        '#!/usr/bin/env bash\necho \'Unattended-Upgrade::Allowed-Origins:: "origin=Debian,codename=${distro_codename},label=Debian-Security";\'\n',
        { encoding: 'utf8', mode: 0o755 },
      );
      writeFileSync(
        path.join(fakeBin, 'unattended-upgrade'),
        `#!/usr/bin/env bash\nprintf '%s\\n' "$*" > ${JSON.stringify(toBashPath(uaArgsLog))}\ntouch ${JSON.stringify(toBashPath(svcPhaseFile))}\nexit 0\n`,
        { encoding: 'utf8', mode: 0o755 },
      );
      const degradedRes = spawnSync(bashExe, ['-c', patchedCmd], {
        encoding: 'utf8',
        env: { ...process.env, PATH: `${fakeBinPosix}:/usr/bin:/bin` },
      });
      expect(degradedRes.status).toBe(4);
      expect(degradedRes.stderr).toContain('POST_UPGRADE_SERVICE_DEGRADED');
      expect(degradedRes.stdout).toContain('DEGRADED_SERVICE=nginx:inactive');
      const uaArgs = readFileSync(uaArgsLog, 'utf8');
      expect(uaArgs).toContain('Unattended-Upgrade::Automatic-Reboot=false');
      expect(uaArgs).toContain('Unattended-Upgrade::Automatic-Reboot-WithUsers=false');
    }, 15_000);

    it('preserves ATA SMART overall-health in ext-probes and deduplicates deletedOpenFiles by (device, inode) without logical-FD sum warnings', async () => {
      registerExtProbes();
      const diskProbe = getSshProbe(EXT_PROBE_IDS.diskUsageBreakdown);
      expect(diskProbe).toBeDefined();
      const probeCmd = diskProbe!.buildCommand({}, createDefaultPlatformProfile(), {
        execMode: 'direct',
        binDir: '/usr/local/hestia/bin',
      });
      expect(probeCmd).toContain('overall-health self-assessment test result');

      const probeStdout = [
        '---ROOT_FS---',
        '/dev/sda1 20000 5000 15000 25% /',
        '---SMART---',
        '/dev/sda|SMART overall-health self-assessment test result: FAILED',
        '---DELETED_OPEN_FILES---',
        'COMMAND PID USER FD TYPE DEVICE SIZE/OFF NLINK NODE NAME',
        'nginx 1234 www-data 10w REG 0,25 524288000 1 998877 /var/log/nginx/deleted.log (deleted)',
        'nginx 1235 www-data 11w REG 0,25 524288000 1 998877 /var/log/nginx/deleted.log (deleted)',
      ].join('\n');

      const parsed = parseDiskUsageBreakdownProbe(probeStdout);
      expect(parsed.smartHealth.available).toBe(true);
      expect(parsed.smartHealth.devices[0]).toMatchObject({ device: '/dev/sda', status: 'failed' });
      expect(parsed.deletedOpenFiles.count).toBe(2);
      expect(parsed.deletedOpenFiles.uniqueCount).toBe(1);
      expect(parsed.deletedOpenFiles.entries[0]).toMatchObject({
        device: '0,25',
        inode: '998877',
      });

      const target = makeSshTarget({
        sshExecMode: 'direct',
        user: 'root',
        policy: makePolicy(resolveModePolicy('basic')),
      });
      const registry = TargetRegistry.fromTargets(target.policy, [target]);
      const runner: SshCommandRunner = async (_file, argv) => {
        const cmd = argv[argv.length - 1] ?? '';
        if (cmd.includes('hestia.conf') && !cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: `VERSION='${VERIFIED_HESTIA_VERSION}'\n`, stderr: '' };
        }
        if (cmd.includes('---OS_RELEASE---')) {
          return { exitCode: 0, stdout: makePlatformProbeStdout(true), stderr: '' };
        }
        if (cmd.includes('v-list-users')) {
          return { exitCode: 0, stdout: '{}', stderr: '' };
        }
        if (cmd.includes('---ROOT_FS---')) {
          return { exitCode: 0, stdout: probeStdout, stderr: '' };
        }
        return { exitCode: 0, stdout: '{}', stderr: '' };
      };
      const executor = createHestiaExecutor({
        registry,
        transportFactory: (cfg) => new SshHestiaTransport(cfg as SshTargetConfig, runner),
      });
      const server = new McpServer({ name: 'disk-dedup-srv', version: '1.0.0' }, { capabilities: { tools: {} } });
      registerDiskUsageBreakdownTool(server, executor);
      const client = new Client({ name: 'disk-dedup-cli', version: '1.0.0' });
      const [cTx, sTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([client.connect(cTx), server.connect(sTx)]);
      cleanups.push(async () => {
        await client.close();
        await server.close();
        await executor.close();
      });

      const res = (await client.callTool({
        name: 'hestia_disk_usage_breakdown',
        arguments: {},
      })) as CallToolResult;
      expect(res.isError).not.toBe(true);
      const warnings = (res.structuredContent as { warnings: string[] }).warnings;
      expect(warnings.some((w) => w.includes('SMART health check FAILED'))).toBe(true);
      expect(warnings.some((w) => w.includes('1 unique deleted-but-open file(s) (2 open descriptor(s))'))).toBe(true);
      expect(warnings.some((w) => /\b1000\.0 MB\b/.test(w))).toBe(false);
    });

    it('propagates targetId across all 5 steps and documents prerequisite toolsets in hestia_diagnose_site_down', async () => {
      const registry = TargetRegistry.fromEnv({
        HESTIACP_TRANSPORT: 'ssh',
        HESTIACP_SSH_HOST: '203.0.113.50',
        HESTIACP_SSH_USER: 'root',
        HESTIACP_SSH_EXEC_MODE: 'direct',
        HESTIACP_TOOLSETS: 'dynamic',
      });
      const promptServer = new McpServer({ name: 'prompt-targetid-srv', version: '1.0.0' }, { capabilities: { prompts: {} } });
      registerPrompts(promptServer, registry);
      const promptClient = new Client({ name: 'prompt-targetid-cli', version: '1.0.0' });
      const [pcTx, psTx] = InMemoryTransport.createLinkedPair();
      await Promise.all([promptClient.connect(pcTx), promptServer.connect(psTx)]);
      cleanups.push(async () => {
        await promptClient.close();
        await promptServer.close();
      });

      const promptResult = await promptClient.getPrompt({
        name: 'hestia_diagnose_site_down',
        arguments: { domain: 'shop.example.com', user: 'alice', targetId: 'prod-eu-1' },
      });
      const text = (promptResult.messages[0]?.content as { text: string }).text;
      for (const toolset of ['diagnostics', 'forensics', 'serverops', 'host']) {
        expect(text).toContain(toolset);
      }
      for (const stepPrefix of ['1.', '2.', '3.', '4.', '5.']) {
        const line = text.split('\n').find((l) => l.trimStart().startsWith(stepPrefix));
        expect(line).toBeDefined();
        expect(line).toContain('targetId="prod-eu-1"');
      }
    });
  });
});
