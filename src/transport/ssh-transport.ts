import { execFile } from 'node:child_process';
import { getHestiaExitCode } from '../catalog/exit-codes.js';
import type { SshTargetConfig } from '../config/env.js';
import { assertSafeOverlayCommandDefinition } from '../config/overlay.js';
import { buildRemoteHestiaCommand, posixQuote } from '../security/posix-quote.js';
import { collectTargetSecrets, redactError, redactText } from '../security/redact.js';
import {
  DIAGNOSTIC_LOG_IDS,
  STATIC_HEALTH_CHECK_IDS,
  type DiagnosticLogId,
  type StaticHealthCheckId,
} from '../security/types.js';
import { validateArgValue } from '../security/validators.js';
import { safeJsonParse, UnsafeJsonKeyError } from './api-transport.js';
import type {
  DiagnosticLogRequest,
  ExecutionRequest,
  ExecutionResult,
  HealthCheckResult,
  HestiaTransport,
  OverlayExecutionRequest,
  OverlayStatusReadRequest,
  StaticHealthCheckRequest,
  ToolkitExecutionRequest,
} from './types.js';

const OVERLAY_ABS_PATH_REGEX = /^\/[a-zA-Z0-9._/-]+$/;
const PHP_FPM_VERSION_REGEX = /^(?:7\.4|8\.[0-6])$/;
const MAX_DIAGNOSTIC_LOG_BYTES = 131_072;
const FIXED_DIAGNOSTIC_LOG_PATHS: Readonly<Partial<Record<DiagnosticLogId, string>>> = {
  'nginx-error': '/var/log/nginx/error.log',
  'apache-error': '/var/log/apache2/error.log',
  'exim-main': '/var/log/exim4/mainlog',
  'exim-reject': '/var/log/exim4/rejectlog',
  dovecot: '/var/log/dovecot.log',
  fail2ban: '/var/log/fail2ban.log',
  mariadb: '/var/log/mysql/error.log',
  'hestia-system': '/usr/local/hestia/log/system.log',
};
const ALLOWED_TOOLKIT_SCRIPTS = new Set([
  'v-verify-backups',
  'v-security-audit',
  'v-system-report',
  'v-mail-forward-policy',
  'v-optimize-fail2ban',
  'v-restic-manager',
  'v-harden-server',
  'v-fix-web-permissions',
  'v-clean-garbage',
]);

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
  readonly command: string | ((sudoPrefix: string) => string);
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
  toolkit_version_hold: {
    command: 'head -c 4096 -- /var/log/hestia/hestia-tools-version-hold.state 2>/dev/null || true',
    needsSudo: false,
    label: 'Toolkit version-gate hold file check',
  },
  host_resources: {
    command:
      "echo '---UPTIME---'; uptime; echo '---DISK---'; df -hP /; echo '---MEMORY---'; free -m; echo '---FAILED_UNITS---'; systemctl list-units --type=service --state=failed --no-legend --no-pager 2>/dev/null || true",
    needsSudo: false,
    label: 'Host uptime, disk, memory, and failed systemd units check',
  },
  exim_queue_count: {
    command: (sudoPrefix) => `(${sudoPrefix}exim -bpc 2>/dev/null || ${sudoPrefix}exim4 -bpc)`,
    needsSudo: true,
    label: 'Exim mail queue count check',
  },
  exim_queue_summary: {
    command: (sudoPrefix) =>
      `(${sudoPrefix}exim -bp 2>/dev/null || ${sudoPrefix}exim4 -bp) | head -n 50`,
    needsSudo: true,
    label: 'Exim mail queue summary check',
  },
};

function isValidSafeOptionPath(value: string, rejectWhitespace = false): boolean {
  if (
    value.length === 0 ||
    CONTROL_CHAR_REGEX.test(value) ||
    value.startsWith('-') ||
    value.includes('%') ||
    value.includes('"') ||
    value.includes("'")
  ) {
    return false;
  }
  if (rejectWhitespace && /\s/.test(value)) {
    return false;
  }
  return true;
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
  if (target.privateKeyPath !== undefined && !isValidSafeOptionPath(target.privateKeyPath, false)) {
    throw new Error('Invalid SSH privateKeyPath.');
  }
  if (target.knownHostsPath !== undefined && !isValidSafeOptionPath(target.knownHostsPath, true)) {
    throw new Error('Invalid SSH knownHostsPath.');
  }
}

function normalizeMaxOutputBytes(maxBytes: number): number {
  return Number.isFinite(maxBytes) && maxBytes >= 1 ? Math.trunc(maxBytes) : 1_048_576;
}

function capBuffers(
  stdoutBuf: Buffer,
  stderrBuf: Buffer,
  maxBytes: number,
  forceTruncated = false,
): { readonly stdout: string; readonly stderr: string; readonly truncated: boolean } {
  const safeMaxBytes = normalizeMaxOutputBytes(maxBytes);
  const totalBytes = stdoutBuf.byteLength + stderrBuf.byteLength;
  if (!forceTruncated && totalBytes <= safeMaxBytes) {
    return {
      stdout: stdoutBuf.toString('utf8'),
      stderr: stderrBuf.toString('utf8'),
      truncated: false,
    };
  }

  const stdoutSlice = stdoutBuf.subarray(0, safeMaxBytes);
  const remaining = Math.max(0, safeMaxBytes - stdoutSlice.byteLength);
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
  const safeMaxBytes = normalizeMaxOutputBytes(options.maxOutputBytes);
  return new Promise((resolve, reject) => {
    execFile(
      file,
      [...args],
      {
        shell: false,
        timeout: options.timeoutMs,
        killSignal: 'SIGTERM',
        maxBuffer: Math.max(safeMaxBytes + 1024, 1024),
        encoding: 'buffer',
      },
      (error, stdoutBuf, stderrBuf) => {
        const out = Buffer.isBuffer(stdoutBuf) ? stdoutBuf : Buffer.from(stdoutBuf ?? '');
        const err = Buffer.isBuffer(stderrBuf) ? stderrBuf : Buffer.from(stderrBuf ?? '');

        if (!error) {
          const capped = capBuffers(out, err, safeMaxBytes, false);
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
          const capped = capBuffers(out, err, safeMaxBytes, true);
          const stderrOverflowed =
            err.byteLength >= safeMaxBytes || (err.byteLength > 0 && out.byteLength === 0);
          resolve({
            exitCode: stderrOverflowed ? 1 : 0,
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
          const capped = capBuffers(out, err, safeMaxBytes, false);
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

  private async runRemoteAndFormat(options: {
    readonly commandLabel: string;
    readonly remoteCommand: string;
    readonly timeoutMs: number;
    readonly maxOutputBytes: number;
    readonly extraSecrets: readonly string[];
  }): Promise<ExecutionResult> {
    const startedAt = Date.now();
    const sshArgv = buildSshArgv(this.target, options.remoteCommand, options.timeoutMs);

    try {
      const result = await this.runner('ssh', sshArgv, {
        timeoutMs: options.timeoutMs,
        maxOutputBytes: options.maxOutputBytes,
      });

      const truncated = Boolean(result.truncated);
      const stdout = redactText(result.stdout, options.extraSecrets);
      const stderr = redactText(result.stderr, options.extraSecrets);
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
        command: options.commandLabel,
        exitCode,
        exitCodeInfo,
        stdout,
        stderr,
        ...(parsedJson !== undefined ? { parsedJson } : {}),
        truncated,
        durationMs: Date.now() - startedAt,
      };
    } catch (err) {
      throw new Error(redactError(err, options.extraSecrets));
    }
  }

  public async execute(request: ExecutionRequest): Promise<ExecutionResult> {
    const extraSecrets = collectRequestSecrets(this.target, request);
    const remoteCommand = buildRemoteHestiaCommand({
      commandName: request.command.name,
      args: request.args,
      binDir: this.target.binDir,
      execMode: this.target.sshExecMode,
    });

    return this.runRemoteAndFormat({
      commandLabel: request.command.name,
      remoteCommand,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: request.maxOutputBytes,
      extraSecrets,
    });
  }

  public async executeToolkitCommand(
    request: ToolkitExecutionRequest,
  ): Promise<ExecutionResult> {
    if (!ALLOWED_TOOLKIT_SCRIPTS.has(request.scriptName)) {
      throw new Error(`Disallowed toolkit script: ${request.scriptName}`);
    }
    const remoteCommand = buildRemoteHestiaCommand({
      commandName: request.scriptName,
      args: request.args,
      binDir: this.target.binDir,
      execMode: this.target.sshExecMode,
    });

    return this.runRemoteAndFormat({
      commandLabel: request.scriptName,
      remoteCommand,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: request.maxOutputBytes,
      extraSecrets: collectTargetSecrets(this.target),
    });
  }

  public async executeOverlayCommand(
    request: OverlayExecutionRequest,
  ): Promise<ExecutionResult> {
    if (
      !OVERLAY_ABS_PATH_REGEX.test(request.binaryPath) ||
      request.binaryPath.includes('..') ||
      request.binaryPath.includes('//')
    ) {
      throw new Error(`Disallowed overlay binary path: ${request.binaryPath}`);
    }
    assertSafeOverlayCommandDefinition(
      { name: request.name, binaryPath: request.binaryPath },
      [this.target.binDir],
    );
    const prefix = this.target.sshExecMode === 'sudo' ? 'sudo -n ' : '';
    const quotedArgs = request.args.map((arg) => posixQuote(arg));
    const remoteCommand =
      quotedArgs.length > 0
        ? `${prefix}${request.binaryPath} ${quotedArgs.join(' ')}`
        : `${prefix}${request.binaryPath}`;

    return this.runRemoteAndFormat({
      commandLabel: request.name,
      remoteCommand,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: request.maxOutputBytes,
      extraSecrets: collectTargetSecrets(this.target),
    });
  }

  public async readOverlayStatusFile(
    request: OverlayStatusReadRequest,
  ): Promise<ExecutionResult> {
    if (
      !OVERLAY_ABS_PATH_REGEX.test(request.path) ||
      request.path.includes('..') ||
      request.path.includes('//')
    ) {
      throw new Error(`Disallowed overlay status path: ${request.path}`);
    }
    const rawMaxBytes = Number.isFinite(request.maxBytes) ? request.maxBytes : 16_384;
    const boundedBytes = Math.max(64, Math.min(65_536, Math.trunc(rawMaxBytes)));
    const prefix = this.target.sshExecMode === 'sudo' ? 'sudo -n ' : '';
    const remoteCommand = `${prefix}head -c ${boundedBytes} -- ${posixQuote(request.path)}`;

    return this.runRemoteAndFormat({
      commandLabel: `read:${request.name}`,
      remoteCommand,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: boundedBytes,
      extraSecrets: collectTargetSecrets(this.target),
    });
  }

  public async runStaticHealthCheck(
    request: StaticHealthCheckRequest,
  ): Promise<HealthCheckResult> {
    if (!STATIC_HEALTH_CHECK_IDS.includes(request.checkId)) {
      throw new Error(`Unknown static health check: ${String(request.checkId)}`);
    }

    const def = STATIC_HEALTH_CHECKS[request.checkId];
    const sudoPrefix = this.target.sshExecMode === 'sudo' && def.needsSudo ? 'sudo -n ' : '';
    const remoteCommand =
      typeof def.command === 'function' ? def.command(sudoPrefix) : `${sudoPrefix}${def.command}`;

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

  public async readDiagnosticLog(
    request: DiagnosticLogRequest,
  ): Promise<ExecutionResult> {
    if (!DIAGNOSTIC_LOG_IDS.includes(request.logId)) {
      throw new Error(`Disallowed diagnostic log ID: ${String(request.logId)}`);
    }

    const rawLines = Number.isFinite(request.lines) ? Math.trunc(request.lines) : 50;
    const boundedLines = Math.max(1, Math.min(200, rawLines));
    const boundedBytes = Math.min(
      normalizeMaxOutputBytes(request.maxOutputBytes),
      MAX_DIAGNOSTIC_LOG_BYTES,
    );
    const prefix = this.target.sshExecMode === 'sudo' ? 'sudo -n ' : '';

    let remoteCommand: string;
    if (request.logId === 'domain-error') {
      const domainCheck = validateArgValue('domain', request.domain ?? '');
      if (!domainCheck.ok || domainCheck.value.startsWith('*.')) {
        throw new Error(
          domainCheck.ok
            ? 'Wildcard domains are not allowed for domain error log lookup.'
            : `Invalid domain for diagnostic log: ${domainCheck.error}`,
        );
      }
      const nginxQuoted = posixQuote(`/var/log/nginx/domains/${domainCheck.value}.error.log`);
      const apacheQuoted = posixQuote(`/var/log/apache2/domains/${domainCheck.value}.error.log`);
      remoteCommand = `(${prefix}tail -n ${boundedLines} -- ${nginxQuoted} 2>/dev/null || ${prefix}tail -n ${boundedLines} -- ${apacheQuoted}) | head -c ${boundedBytes}`;
    } else if (request.logId === 'php-fpm') {
      if (request.phpVersion !== undefined) {
        if (!PHP_FPM_VERSION_REGEX.test(request.phpVersion)) {
          throw new Error(`Invalid PHP-FPM version: ${request.phpVersion}`);
        }
        const quotedPath = posixQuote(`/var/log/php${request.phpVersion}-fpm.log`);
        remoteCommand = `${prefix}tail -n ${boundedLines} -- ${quotedPath} | head -c ${boundedBytes}`;
      } else {
        remoteCommand = `log_file=$(ls -1t /var/log/php*-fpm.log 2>/dev/null | head -n 1); if [ -n "$log_file" ]; then ${prefix}tail -n ${boundedLines} -- "$log_file" | head -c ${boundedBytes}; else printf 'No PHP-FPM log file found under /var/log/php*-fpm.log.\\n' >&2; exit 1; fi`;
      }
    } else {
      const fixedPath = FIXED_DIAGNOSTIC_LOG_PATHS[request.logId];
      if (!fixedPath) {
        throw new Error(`No allowlisted log path configured for ${request.logId}`);
      }
      remoteCommand = `${prefix}tail -n ${boundedLines} -- ${posixQuote(fixedPath)} | head -c ${boundedBytes}`;
    }

    return this.runRemoteAndFormat({
      commandLabel: `log:${request.logId}`,
      remoteCommand,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: boundedBytes,
      extraSecrets: collectTargetSecrets(this.target),
    });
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
