import { execFile } from 'node:child_process';
import { getHestiaExitCode } from '../catalog/exit-codes.js';
import type { SshTargetConfig } from '../config/env.js';
import { buildRemoteHestiaCommand } from '../security/posix-quote.js';
import { collectTargetSecrets, redactError, redactText } from '../security/redact.js';
import { STATIC_HEALTH_CHECK_IDS, type StaticHealthCheckId } from '../security/types.js';
import { safeJsonParse, UnsafeJsonKeyError } from './api-transport.js';
import type {
  ExecutionRequest,
  ExecutionResult,
  HealthCheckResult,
  HestiaTransport,
  StaticHealthCheckRequest,
} from './types.js';

// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;
const SSH_USER_REGEX = /^[a-zA-Z_][a-zA-Z0-9._-]{0,31}$/;
const SSH_HOST_REGEX = /^[a-zA-Z0-9:][a-zA-Z0-9._:-]{0,252}$/;

export interface SshProcessResult {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly truncated?: boolean;
}

export interface SshRunnerOptions {
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export type SshCommandRunner = (
  file: string,
  args: readonly string[],
  options: SshRunnerOptions,
) => Promise<SshProcessResult>;

interface StaticHealthCheckDefinition {
  readonly command: string;
  readonly needsSudo: boolean;
  readonly label: string;
}

const STATIC_HEALTH_CHECKS: Readonly<Record<StaticHealthCheckId, StaticHealthCheckDefinition>> = {
  nginx_test: {
    command: 'nginx -t',
    needsSudo: true,
    label: 'Nginx configuration syntax check',
  },
  apache_test: {
    command: 'apache2ctl -t',
    needsSudo: true,
    label: 'Apache configuration syntax check',
  },
  fail2ban_test: {
    command: 'fail2ban-client ping',
    needsSudo: true,
    label: 'Fail2ban daemon responsiveness check',
  },
  crowdsec_test: {
    command: 'crowdsec -t',
    needsSudo: true,
    label: 'CrowdSec configuration syntax check',
  },
  sshd_test: {
    command: 'sshd -t',
    needsSudo: true,
    label: 'OpenSSH daemon configuration check',
  },
  hestia_conf_version: {
    command: "grep -E '^VERSION=' /usr/local/hestia/conf/hestia.conf",
    needsSudo: false,
    label: 'HestiaCP configuration version check',
  },
  hestia_bin_list: {
    command: 'ls -1 /usr/local/hestia/bin',
    needsSudo: false,
    label: 'HestiaCP CLI binary listing',
  },
  toolkit_hold_state: {
    command: 'apt-mark showhold',
    needsSudo: false,
    label: 'APT package hold state check',
  },
};

function isValidSafeOptionPath(value: string): boolean {
  return (
    value.length > 0 &&
    !CONTROL_CHAR_REGEX.test(value) &&
    !value.startsWith('-')
  );
}

export function validateSshTargetConfig(target: SshTargetConfig): void {
  if (!SSH_USER_REGEX.test(target.user) || target.user.includes('..')) {
    throw new Error('Invalid SSH username.');
  }
  if (
    !SSH_HOST_REGEX.test(target.host) ||
    target.host.includes('..') ||
    CONTROL_CHAR_REGEX.test(target.host)
  ) {
    throw new Error('Invalid SSH host or alias.');
  }
  if (!Number.isInteger(target.port) || target.port < 1 || target.port > 65535) {
    throw new Error('Invalid SSH port.');
  }
  if (target.privateKeyPath !== undefined && !isValidSafeOptionPath(target.privateKeyPath)) {
    throw new Error('Invalid SSH privateKeyPath.');
  }
  if (target.knownHostsPath !== undefined && !isValidSafeOptionPath(target.knownHostsPath)) {
    throw new Error('Invalid SSH knownHostsPath.');
  }
}

function capBuffers(
  stdoutBuf: Buffer,
  stderrBuf: Buffer,
  maxBytes: number,
  forceTruncated = false,
): { readonly stdout: string; readonly stderr: string; readonly truncated: boolean } {
  const totalBytes = stdoutBuf.byteLength + stderrBuf.byteLength;
  if (!forceTruncated && totalBytes <= maxBytes) {
    return {
      stdout: stdoutBuf.toString('utf8'),
      stderr: stderrBuf.toString('utf8'),
      truncated: false,
    };
  }

  const stdoutSlice = stdoutBuf.subarray(0, maxBytes);
  const remaining = Math.max(0, maxBytes - stdoutSlice.byteLength);
  const stderrSlice = stderrBuf.subarray(0, remaining);

  return {
    stdout: stdoutSlice.toString('utf8'),
    stderr: stderrSlice.toString('utf8'),
    truncated: true,
  };
}

export const defaultSshCommandRunner: SshCommandRunner = (
  file,
  args,
  options,
) => {
  return new Promise((resolve, reject) => {
    execFile(
      file,
      [...args],
      {
        shell: false,
        timeout: options.timeoutMs,
        killSignal: 'SIGTERM',
        maxBuffer: Math.max(options.maxOutputBytes + 1024, 1024),
        encoding: 'buffer',
      },
      (error, stdoutBuf, stderrBuf) => {
        const out = Buffer.isBuffer(stdoutBuf) ? stdoutBuf : Buffer.from(stdoutBuf ?? '');
        const err = Buffer.isBuffer(stderrBuf) ? stderrBuf : Buffer.from(stderrBuf ?? '');

        if (!error) {
          const capped = capBuffers(out, err, options.maxOutputBytes, false);
          resolve({
            exitCode: 0,
            stdout: capped.stdout,
            stderr: capped.stderr,
            truncated: capped.truncated,
          });
          return;
        }

        const execErr = error as NodeJS.ErrnoException & {
          killed?: boolean;
          signal?: string | null;
          code?: string | number;
        };

        if (execErr.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') {
          const capped = capBuffers(out, err, options.maxOutputBytes, true);
          resolve({
            exitCode: 0,
            stdout: capped.stdout,
            stderr: capped.stderr,
            truncated: true,
          });
          return;
        }

        if (execErr.killed && execErr.signal === 'SIGTERM') {
          reject(new Error(`SSH command timed out after ${options.timeoutMs}ms.`));
          return;
        }

        if (typeof execErr.code === 'number') {
          const capped = capBuffers(out, err, options.maxOutputBytes, false);
          resolve({
            exitCode: execErr.code,
            stdout: capped.stdout,
            stderr: capped.stderr,
            truncated: capped.truncated,
          });
          return;
        }

        reject(error);
      },
    );
  });
};

function collectRequestSecrets(
  target: SshTargetConfig,
  request: ExecutionRequest,
): string[] {
  const secrets = collectTargetSecrets(target);
  for (let i = 0; i < request.args.length; i += 1) {
    const raw = request.args[i];
    const redacted = request.redactedArgs[i];
    if (raw !== undefined && redacted !== undefined && raw !== redacted) {
      secrets.push(raw);
    }
  }
  return secrets;
}

function buildSshArgv(
  target: SshTargetConfig,
  remoteCommand: string,
  timeoutMs: number,
): string[] {
  const connectTimeoutSec = Math.max(1, Math.min(60, Math.ceil(timeoutMs / 1000)));
  const argv: string[] = [
    '-o',
    'BatchMode=yes',
    '-o',
    `StrictHostKeyChecking=${target.strictHostKeyChecking}`,
    '-o',
    `ConnectTimeout=${connectTimeoutSec}`,
  ];

  if (target.privateKeyPath) {
    argv.push('-o', 'IdentitiesOnly=yes', '-i', target.privateKeyPath);
  }

  if (target.knownHostsPath) {
    argv.push('-o', `UserKnownHostsFile=${target.knownHostsPath}`);
  }

  argv.push('-p', String(target.port));
  argv.push('--', `${target.user}@${target.host}`, remoteCommand);

  return argv;
}

export class SshHestiaTransport implements HestiaTransport {
  public readonly kind = 'ssh' as const;
  public readonly targetId: string;
  private readonly target: SshTargetConfig;
  private readonly runner: SshCommandRunner;

  constructor(
    target: SshTargetConfig,
    runner: SshCommandRunner = defaultSshCommandRunner,
  ) {
    validateSshTargetConfig(target);
    this.target = target;
    this.targetId = target.id;
    this.runner = runner;
  }

  public async execute(request: ExecutionRequest): Promise<ExecutionResult> {
    const startedAt = Date.now();
    const extraSecrets = collectRequestSecrets(this.target, request);

    const remoteCommand = buildRemoteHestiaCommand({
      commandName: request.command.name,
      args: request.args,
      binDir: this.target.binDir,
      execMode: this.target.sshExecMode,
    });

    const sshArgv = buildSshArgv(this.target, remoteCommand, request.timeoutMs);

    try {
      const result = await this.runner('ssh', sshArgv, {
        timeoutMs: request.timeoutMs,
        maxOutputBytes: request.maxOutputBytes,
      });

      const truncated = Boolean(result.truncated);
      const stdout = redactText(result.stdout, extraSecrets);
      const stderr = redactText(result.stderr, extraSecrets);
      const exitCode = result.exitCode;
      const exitCodeInfo = getHestiaExitCode(exitCode);
      const ok = exitCode === 0;

      let parsedJson: unknown;
      const trimmed = stdout.trim();
      if (!truncated && (trimmed.startsWith('{') || trimmed.startsWith('['))) {
        try {
          parsedJson = safeJsonParse(trimmed);
        } catch (err) {
          if (err instanceof UnsafeJsonKeyError) {
            throw err;
          }
          parsedJson = undefined;
        }
      }

      return {
        ok,
        transport: 'ssh',
        targetId: this.targetId,
        command: request.command.name,
        exitCode,
        exitCodeInfo,
        stdout,
        stderr,
        ...(parsedJson !== undefined ? { parsedJson } : {}),
        truncated,
        durationMs: Date.now() - startedAt,
      };
    } catch (err) {
      throw new Error(redactError(err, extraSecrets));
    }
  }

  public async runStaticHealthCheck(
    request: StaticHealthCheckRequest,
  ): Promise<HealthCheckResult> {
    if (!STATIC_HEALTH_CHECK_IDS.includes(request.checkId)) {
      throw new Error(`Unknown static health check: ${String(request.checkId)}`);
    }

    const def = STATIC_HEALTH_CHECKS[request.checkId];
    const remoteCommand =
      this.target.sshExecMode === 'sudo' && def.needsSudo
        ? `sudo -n ${def.command}`
        : def.command;

    const sshArgv = buildSshArgv(this.target, remoteCommand, request.timeoutMs);
    const startedAt = Date.now();
    const targetSecrets = collectTargetSecrets(this.target);

    try {
      const result = await this.runner('ssh', sshArgv, {
        timeoutMs: request.timeoutMs,
        maxOutputBytes: request.maxOutputBytes,
      });

      const stdout = redactText(result.stdout, targetSecrets);
      const stderr = redactText(result.stderr, targetSecrets);
      const ok = result.exitCode === 0;
      const statusText = ok ? 'passed' : `failed (exit ${result.exitCode})`;

      return {
        ok,
        checkId: request.checkId,
        targetId: this.targetId,
        transport: 'ssh',
        exitCode: result.exitCode,
        summary: `${def.label} ${statusText}.`,
        stdout,
        stderr,
        truncated: Boolean(result.truncated),
        durationMs: Date.now() - startedAt,
      };
    } catch (err) {
      throw new Error(redactError(err, targetSecrets));
    }
  }

  public async detectVersion(timeoutMs = 10_000): Promise<string | null> {
    try {
      const result = await this.runStaticHealthCheck({
        targetId: this.targetId,
        checkId: 'hestia_conf_version',
        timeoutMs,
        maxOutputBytes: 4096,
      });

      if (!result.ok) {
        return null;
      }

      const match = result.stdout.match(
        /VERSION=['"]?([0-9]+\.[0-9]+\.[0-9]+[a-zA-Z0-9._-]*)['"]?/,
      );
      return match?.[1] ?? null;
    } catch {
      return null;
    }
  }
}
