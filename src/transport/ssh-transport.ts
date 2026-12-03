import { getHestiaExitCode } from '../catalog/exit-codes.js';
import type { SshTargetConfig } from '../config/env.js';
import { collectTargetSecrets, redactError, redactText } from '../security/redact.js';
import { safeJsonParse, UnsafeJsonKeyError } from './api-transport.js';
import {
  buildDiagnosticLogReadCommand,
  buildDiagnosticLogSearchCommand,
  buildFail2banJailCommand,
  buildFleetHostSummaryCommand,
  buildMailDnsDeliverabilityCommand,
  buildOverlayExecutionCommand,
  buildOverlayStatusReadCommand,
  buildRemoteHestiaCommand,
  buildSshArgv,
  buildSshControlExitArgv,
  buildStaticHealthCheckCommand,
  buildToolkitCommand,
  buildVhostHttpProbeBatchCommand,
  buildVhostHttpProbeCommand,
  buildWordPressAuditCommand,
  deriveControlMasterPaths,
  ensureControlMasterSocketPath,
  isValidCanonicalIpv4,
  normalizeMaxOutputBytes,
  parseFleetHostSummaryOutput,
  parseMailDnsDeliverabilityOutput,
  parseVhostHttpBatchOutput,
  parseVhostProbePayload,
  posixQuote,
  validateSshTargetConfig,
} from './ssh/command-builders.js';
import {
  buildHostMutationCommand,
  buildHostReadCommand,
} from './ssh/host-commands.js';
import {
  clampInt,
  DEFAULT_SSH_MAX_CONCURRENT,
  DEFAULT_SSH_READ_RETRIES,
  defaultSshCommandRunner,
  MAX_SSH_CONCURRENT,
  MAX_SSH_READ_RETRIES,
  runWithSshRetryPolicy,
  SshConcurrencySemaphore,
  type SshCommandRunner,
  type SshProcessResult,
  type SshRunnerOptions,
} from './ssh/semaphore.js';
import type {
  DiagnosticLogRequest,
  DiagnosticLogSearchRequest,
  ExecutionRequest,
  ExecutionResult,
  Fail2banJailRequest,
  FleetHostSummaryRequest,
  HealthCheckResult,
  HestiaTransport,
  HostMutationRequest,
  HostReadRequest,
  MailDnsDeliverabilityRequest,
  OverlayExecutionRequest,
  OverlayStatusReadRequest,
  StaticHealthCheckRequest,
  ToolkitExecutionRequest,
  VhostHttpProbeBatchRequest,
  VhostHttpProbeRequest,
  WordPressAuditRequest,
} from './types.js';

export {
  buildRemoteHestiaCommand,
  buildSshArgv,
  defaultSshCommandRunner,
  deriveControlMasterPaths,
  isValidCanonicalIpv4,
  posixQuote,
  validateSshTargetConfig,
  type SshCommandRunner,
  type SshProcessResult,
  type SshRunnerOptions,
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

/**
 * SSH transport adapter executing allowlisted HestiaCP CLI commands and
 * read-only diagnostics over OpenSSH without a local shell.
 */
export class SshHestiaTransport implements HestiaTransport {
  public readonly kind = 'ssh' as const;
  public readonly targetId: string;
  private readonly target: SshTargetConfig;
  private readonly runner: SshCommandRunner;
  private readonly readRetries: number;
  private readonly semaphore: SshConcurrencySemaphore;
  private readonly controlPath: string | undefined;
  private controlMasterUsed = false;
  private controlExited = false;

  constructor(
    target: SshTargetConfig,
    runner: SshCommandRunner = defaultSshCommandRunner,
  ) {
    validateSshTargetConfig(target);
    this.target = target;
    this.targetId = target.id;
    this.runner = runner;
    const maxConcurrent = clampInt(
      target.sshMaxConcurrent ?? target.policy.sshMaxConcurrent,
      DEFAULT_SSH_MAX_CONCURRENT,
      1,
      MAX_SSH_CONCURRENT,
    );
    this.readRetries = clampInt(
      target.sshReadRetries ?? target.policy.sshReadRetries,
      DEFAULT_SSH_READ_RETRIES,
      0,
      MAX_SSH_READ_RETRIES,
    );
    this.semaphore = new SshConcurrencySemaphore(this.targetId, maxConcurrent);
    this.controlPath = ensureControlMasterSocketPath(this.target);
  }

  private runWithPolicy(
    sshArgv: readonly string[],
    options: SshRunnerOptions,
    allowRetry: boolean,
  ): Promise<SshProcessResult> {
    if (this.controlPath) {
      this.controlMasterUsed = true;
    }
    return runWithSshRetryPolicy({
      semaphore: this.semaphore,
      targetId: this.targetId,
      readRetries: this.readRetries,
      timeoutMs: options.timeoutMs,
      allowRetry,
      run: () => this.runner('ssh', sshArgv, options),
    });
  }

  public async close(): Promise<void> {
    this.semaphore.close();
    if (
      this.controlPath &&
      this.controlMasterUsed &&
      !this.controlExited &&
      process.platform !== 'win32'
    ) {
      this.controlExited = true;
      const exitArgv = buildSshControlExitArgv(this.target, this.controlPath);
      try {
        await this.runner('ssh', exitArgv, { timeoutMs: 3_000, maxOutputBytes: 4096 });
      } catch {
        // Best-effort ControlMaster exit; ignore teardown errors.
      }
    }
  }

  private async runRemoteAndFormat(options: {
    readonly commandLabel: string;
    readonly remoteCommand: string;
    readonly timeoutMs: number;
    readonly maxOutputBytes: number;
    readonly extraSecrets: readonly string[];
    readonly allowRetry?: boolean;
  }): Promise<ExecutionResult> {
    const startedAt = Date.now();
    const sshArgv = buildSshArgv(
      this.target,
      options.remoteCommand,
      options.timeoutMs,
      this.controlPath,
    );

    try {
      const result = await this.runWithPolicy(
        sshArgv,
        {
          timeoutMs: options.timeoutMs,
          maxOutputBytes: options.maxOutputBytes,
        },
        options.allowRetry === true,
      );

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
      allowRetry: request.command.risk === 'read',
    });
  }

  public async executeToolkitCommand(request: ToolkitExecutionRequest): Promise<ExecutionResult> {
    const remoteCommand = buildToolkitCommand(
      request,
      this.target.binDir,
      this.target.sshExecMode,
    );
    return this.runRemoteAndFormat({
      commandLabel: request.scriptName,
      remoteCommand,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: request.maxOutputBytes,
      extraSecrets: collectTargetSecrets(this.target),
    });
  }

  public async executeOverlayCommand(request: OverlayExecutionRequest): Promise<ExecutionResult> {
    const remoteCommand = buildOverlayExecutionCommand(
      request,
      this.target.binDir,
      this.target.sshExecMode,
    );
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
    const { command, boundedBytes } = buildOverlayStatusReadCommand(
      request,
      this.target.sshExecMode,
    );
    return this.runRemoteAndFormat({
      commandLabel: `read:${request.name}`,
      remoteCommand: command,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: boundedBytes,
      extraSecrets: collectTargetSecrets(this.target),
      allowRetry: true,
    });
  }

  public async runStaticHealthCheck(
    request: StaticHealthCheckRequest,
  ): Promise<HealthCheckResult> {
    const { command, label } = buildStaticHealthCheckCommand(
      request.checkId,
      this.target.sshExecMode,
    );
    const sshArgv = buildSshArgv(this.target, command, request.timeoutMs, this.controlPath);
    const startedAt = Date.now();
    const targetSecrets = collectTargetSecrets(this.target);

    try {
      const result = await this.runWithPolicy(
        sshArgv,
        {
          timeoutMs: request.timeoutMs,
          maxOutputBytes: request.maxOutputBytes,
        },
        true,
      );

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
        summary: `${label} ${statusText}.`,
        stdout,
        stderr,
        truncated: Boolean(result.truncated),
        durationMs: Date.now() - startedAt,
      };
    } catch (err) {
      throw new Error(redactError(err, targetSecrets));
    }
  }

  public async readDiagnosticLog(request: DiagnosticLogRequest): Promise<ExecutionResult> {
    const { command, boundedBytes } = buildDiagnosticLogReadCommand(
      request,
      this.target.sshExecMode,
    );
    return this.runRemoteAndFormat({
      commandLabel: `log:${request.logId}`,
      remoteCommand: command,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: boundedBytes,
      extraSecrets: collectTargetSecrets(this.target),
      allowRetry: true,
    });
  }

  public async searchDiagnosticLog(
    request: DiagnosticLogSearchRequest,
  ): Promise<ExecutionResult> {
    const { command, boundedBytes } = buildDiagnosticLogSearchCommand(
      request,
      this.target.sshExecMode,
    );
    const result = await this.runRemoteAndFormat({
      commandLabel: `log-search:${request.logId}`,
      remoteCommand: command,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: boundedBytes,
      extraSecrets: collectTargetSecrets(this.target),
      allowRetry: true,
    });

    if (result.exitCode === 1 && result.stderr.trim().length === 0) {
      return {
        ...result,
        ok: true,
        exitCode: 0,
        exitCodeInfo: getHestiaExitCode(0),
        stdout: '',
      };
    }
    return result;
  }

  public async inspectFail2banJail(request: Fail2banJailRequest): Promise<ExecutionResult> {
    const { command, boundedBytes } = buildFail2banJailCommand(
      request,
      this.target.sshExecMode,
    );
    return this.runRemoteAndFormat({
      commandLabel: `fail2ban:${request.jail}`,
      remoteCommand: command,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: boundedBytes,
      extraSecrets: collectTargetSecrets(this.target),
      allowRetry: true,
    });
  }

  public async auditWordPressDomain(request: WordPressAuditRequest): Promise<ExecutionResult> {
    const { command, user, domain, boundedBytes } = buildWordPressAuditCommand(
      request,
      this.target.sshExecMode,
    );
    return this.runRemoteAndFormat({
      commandLabel: `wp-audit:${user}:${domain}`,
      remoteCommand: command,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: boundedBytes,
      extraSecrets: collectTargetSecrets(this.target),
      allowRetry: true,
    });
  }

  public async probeVhostHttp(request: VhostHttpProbeRequest): Promise<ExecutionResult> {
    const { domain, command, boundedBytes } = buildVhostHttpProbeCommand(request);
    const raw = await this.runRemoteAndFormat({
      commandLabel: `vhost-probe:${domain}`,
      remoteCommand: command,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: boundedBytes,
      extraSecrets: collectTargetSecrets(this.target),
      allowRetry: true,
    });

    const summary = parseVhostProbePayload(domain, raw.stdout, '__VHOST_META__');
    return {
      ...raw,
      stdout: JSON.stringify(summary),
      parsedJson: summary,
    };
  }

  public async probeVhostHttpBatch(
    request: VhostHttpProbeBatchRequest,
  ): Promise<ExecutionResult> {
    const { domains, nonce, command, boundedBytes } = buildVhostHttpProbeBatchCommand(request);
    const raw = await this.runRemoteAndFormat({
      commandLabel: `vhost-probe-batch:${domains.length}`,
      remoteCommand: command,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: boundedBytes,
      extraSecrets: collectTargetSecrets(this.target),
      allowRetry: true,
    });

    const results = parseVhostHttpBatchOutput(domains, nonce, raw.stdout);
    const parsedJson = { results };
    return {
      ...raw,
      stdout: JSON.stringify(parsedJson),
      parsedJson,
    };
  }

  public async probeFleetHostSummary(
    request: FleetHostSummaryRequest,
  ): Promise<ExecutionResult> {
    const markers = buildFleetHostSummaryCommand(
      this.target.binDir,
      this.target.sshExecMode,
    );
    const raw = await this.runRemoteAndFormat({
      commandLabel: 'fleet-host-summary',
      remoteCommand: markers.command,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: normalizeMaxOutputBytes(request.maxOutputBytes),
      extraSecrets: collectTargetSecrets(this.target),
      allowRetry: true,
    });

    const summary = parseFleetHostSummaryOutput(
      raw.stdout,
      markers,
      collectTargetSecrets(this.target),
    );
    return {
      ...raw,
      stdout: JSON.stringify(summary),
      parsedJson: summary,
    };
  }

  public async checkMailDnsDeliverability(
    request: MailDnsDeliverabilityRequest,
  ): Promise<ExecutionResult> {
    const { validatedDomain, validatedIpv4, command, boundedBytes } =
      buildMailDnsDeliverabilityCommand(request);
    const raw = await this.runRemoteAndFormat({
      commandLabel: `mail-dns:${validatedDomain ?? validatedIpv4 ?? 'host'}`,
      remoteCommand: command,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: boundedBytes,
      extraSecrets: collectTargetSecrets(this.target),
      allowRetry: true,
    });

    return {
      ...raw,
      parsedJson: parseMailDnsDeliverabilityOutput(raw.stdout, validatedDomain, validatedIpv4),
    };
  }

  public async executeHostRead(request: HostReadRequest): Promise<ExecutionResult> {
    const { commandLabel, command, boundedBytes } = buildHostReadCommand(
      request,
      this.target.sshExecMode,
    );
    const result = await this.runRemoteAndFormat({
      commandLabel,
      remoteCommand: command,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: boundedBytes,
      extraSecrets: collectTargetSecrets(this.target),
      allowRetry: true,
    });

    if (
      request.kind === 'journal_read' &&
      request.grep !== undefined &&
      result.exitCode === 1 &&
      result.stderr.trim().length === 0
    ) {
      return {
        ...result,
        ok: true,
        exitCode: 0,
        exitCodeInfo: getHestiaExitCode(0),
        stdout: '',
      };
    }

    return result;
  }

  public async executeHostMutation(request: HostMutationRequest): Promise<ExecutionResult> {
    const { commandLabel, command, boundedBytes } = buildHostMutationCommand(
      request,
      this.target.sshExecMode,
    );
    return this.runRemoteAndFormat({
      commandLabel,
      remoteCommand: command,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: boundedBytes,
      extraSecrets: collectTargetSecrets(this.target),
      allowRetry: false,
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
