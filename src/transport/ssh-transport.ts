import { getHestiaExitCode } from '../catalog/exit-codes.js';
import type { SshTargetConfig } from '../config/env.js';
import {
  buildPlatformProfileProbeCommand,
  parsePlatformProfile,
  type PlatformProfile,
} from '../platform/profile.js';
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
import { getSshProbe } from './ssh/probe-registry.js';
import {
  clampInt,
  DEFAULT_SSH_MAX_CONCURRENT,
  DEFAULT_SSH_READ_RETRIES,
  defaultSshCommandRunner,
  getCurrentAbortSignal,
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
  RegisteredProbeRequest,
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

function isAbortError(err: unknown): boolean {
  return (
    err instanceof Error &&
    (err.name === 'AbortError' || (err as NodeJS.ErrnoException).code === 'ABORT_ERR')
  );
}

function rethrowRedactedSshError(err: unknown, secrets: readonly string[]): never {
  const redacted = new Error(redactError(err, secrets));
  if (isAbortError(err)) {
    redacted.name = 'AbortError';
    (redacted as NodeJS.ErrnoException).code = 'ABORT_ERR';
  }
  throw redacted;
}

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
  private static readonly PROFILE_CACHE_TTL_MS = 10 * 60 * 1000;

  public readonly kind = 'ssh' as const;
  public readonly targetId: string;
  private readonly target: SshTargetConfig;
  private readonly runner: SshCommandRunner;
  private readonly readRetries: number;
  private readonly semaphore: SshConcurrencySemaphore;
  private readonly controlPath: string | undefined;
  private controlMasterUsed = false;
  private controlExited = false;
  private cachedProfile:
    | { readonly profile: PlatformProfile; readonly expiresAt: number }
    | undefined;
  private inFlightProfile: Promise<PlatformProfile> | undefined;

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
    sshArgvOrBuilder:
      | readonly string[]
      | ((attemptTimeoutMs: number) => readonly string[]),
    options: SshRunnerOptions,
    allowRetry: boolean,
  ): Promise<SshProcessResult> {
    if (this.controlPath) {
      this.controlMasterUsed = true;
    }
    const effectiveSignal = options.signal ?? getCurrentAbortSignal();
    return runWithSshRetryPolicy({
      semaphore: this.semaphore,
      targetId: this.targetId,
      readRetries: this.readRetries,
      timeoutMs: options.timeoutMs,
      allowRetry,
      ...(effectiveSignal ? { signal: effectiveSignal } : {}),
      run: (remainingTimeoutMs) => {
        const attemptConnectTimeoutSec = Math.max(
          1,
          Math.min(60, Math.ceil(remainingTimeoutMs / 1000)),
        );
        const baseArgv =
          typeof sshArgvOrBuilder === 'function'
            ? sshArgvOrBuilder(remainingTimeoutMs)
            : sshArgvOrBuilder;
        const attemptArgv = baseArgv.map((arg) =>
          arg.startsWith('ConnectTimeout=')
            ? `ConnectTimeout=${attemptConnectTimeoutSec}`
            : arg,
        );
        const attemptRunnerOptions: SshRunnerOptions = effectiveSignal
          ? { ...options, timeoutMs: remainingTimeoutMs, signal: effectiveSignal }
          : { ...options, timeoutMs: remainingTimeoutMs };
        return this.runner('ssh', attemptArgv, attemptRunnerOptions);
      },
    });
  }

  private getCachedProfileIfFresh(): PlatformProfile | undefined {
    if (this.cachedProfile && Date.now() < this.cachedProfile.expiresAt) {
      return this.cachedProfile.profile;
    }
    return undefined;
  }

  public getCachedPlatformProfile(): PlatformProfile | undefined {
    return this.getCachedProfileIfFresh();
  }

  private invalidateProfileCache(): void {
    this.cachedProfile = undefined;
  }

  public async close(): Promise<void> {
    this.semaphore.close();
    this.invalidateProfileCache();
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
    readonly signal?: AbortSignal;
  }): Promise<ExecutionResult> {
    const startedAt = Date.now();

    try {
      const effectiveSignal = options.signal ?? getCurrentAbortSignal();
      const result = await this.runWithPolicy(
        (attemptTimeoutMs) =>
          buildSshArgv(
            this.target,
            options.remoteCommand,
            attemptTimeoutMs,
            this.controlPath,
          ),
        {
          timeoutMs: options.timeoutMs,
          maxOutputBytes: options.maxOutputBytes,
          ...(effectiveSignal ? { signal: effectiveSignal } : {}),
        },
        options.allowRetry === true,
      );

      if (result.exitCode === 255) {
        this.invalidateProfileCache();
      }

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
      if (!isAbortError(err)) {
        this.invalidateProfileCache();
      }
      rethrowRedactedSshError(err, options.extraSecrets);
    }
  }

  public async execute(request: ExecutionRequest): Promise<ExecutionResult> {
    const extraSecrets = collectRequestSecrets(this.target, request);
    const signal = (request as { readonly signal?: AbortSignal }).signal;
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
      ...(signal ? { signal } : {}),
    });
  }

  public async executeToolkitCommand(request: ToolkitExecutionRequest): Promise<ExecutionResult> {
    const signal = (request as { readonly signal?: AbortSignal }).signal;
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
      ...(signal ? { signal } : {}),
    });
  }

  public async executeOverlayCommand(request: OverlayExecutionRequest): Promise<ExecutionResult> {
    const signal = (request as { readonly signal?: AbortSignal }).signal;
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
      ...(signal ? { signal } : {}),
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
    const signal = (request as { readonly signal?: AbortSignal }).signal ?? getCurrentAbortSignal();
    const { command, label } = buildStaticHealthCheckCommand(
      request.checkId,
      this.target.sshExecMode,
      this.getCachedProfileIfFresh(),
      this.target.binDir,
    );
    const startedAt = Date.now();
    const targetSecrets = collectTargetSecrets(this.target);

    try {
      const result = await this.runWithPolicy(
        (attemptTimeoutMs) =>
          buildSshArgv(this.target, command, attemptTimeoutMs, this.controlPath),
        {
          timeoutMs: request.timeoutMs,
          maxOutputBytes: request.maxOutputBytes,
          ...(signal ? { signal } : {}),
        },
        true,
      );

      if (result.exitCode === 255) {
        this.invalidateProfileCache();
      }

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
      if (!isAbortError(err)) {
        this.invalidateProfileCache();
      }
      rethrowRedactedSshError(err, targetSecrets);
    }
  }

  public async readDiagnosticLog(request: DiagnosticLogRequest): Promise<ExecutionResult> {
    const { command, boundedBytes } = buildDiagnosticLogReadCommand(
      request,
      this.target.sshExecMode,
      this.getCachedProfileIfFresh(),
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
      this.getCachedProfileIfFresh(),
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
      this.getCachedProfileIfFresh(),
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
      this.getCachedProfileIfFresh(),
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
      this.getCachedProfileIfFresh(),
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
    const effectiveRequest: HostMutationRequest =
      request.kind === 'toolkit_manage' && request.binDir === undefined
        ? { ...request, binDir: this.target.binDir }
        : request;
    const { commandLabel, command, boundedBytes } = buildHostMutationCommand(
      effectiveRequest,
      this.target.sshExecMode,
      this.getCachedProfileIfFresh(),
    );
    let remoteCommand = command;
    if (command.includes('set -euo pipefail') && !command.startsWith('bash ')) {
      // Allow '\n' in multi-line host scripts while rejecting NUL and other control chars.
      // eslint-disable-next-line no-control-regex
      if (/[\x00-\x09\x0b-\x1f\x7f]/.test(command)) {
        throw new Error('Host mutation command contains forbidden control characters.');
      }
      remoteCommand = `bash -euo pipefail -c '${command.replaceAll("'", "'\\''")}'`;
    }
    return this.runRemoteAndFormat({
      commandLabel,
      remoteCommand,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: boundedBytes,
      extraSecrets: collectTargetSecrets(this.target),
      allowRetry: false,
      ...(request.signal ? { signal: request.signal } : {}),
    });
  }

  public async getPlatformProfile(timeoutMs = 10_000): Promise<PlatformProfile> {
    const cached = this.getCachedProfileIfFresh();
    if (cached) {
      return cached;
    }
    if (this.inFlightProfile) {
      return this.inFlightProfile;
    }

    const probePromise = (async (): Promise<PlatformProfile> => {
      const remoteCommand = buildPlatformProfileProbeCommand(
        this.target.binDir,
        this.target.sshExecMode,
      );
      const result = await this.runRemoteAndFormat({
        commandLabel: 'platform:profile',
        remoteCommand,
        timeoutMs,
        maxOutputBytes: 65_536,
        extraSecrets: collectTargetSecrets(this.target),
        allowRetry: true,
      });

      if (!result.ok && (result.exitCode === 255 || result.stdout.trim().length === 0)) {
        this.invalidateProfileCache();
        throw new Error(
          result.stderr.trim() ||
            `SSH platform profile probe failed with exit code ${result.exitCode}.`,
        );
      }

      const profile = parsePlatformProfile(result.stdout);
      this.cachedProfile = {
        profile,
        expiresAt: Date.now() + SshHestiaTransport.PROFILE_CACHE_TTL_MS,
      };
      return profile;
    })();

    this.inFlightProfile = probePromise;
    try {
      return await probePromise;
    } finally {
      if (this.inFlightProfile === probePromise) {
        this.inFlightProfile = undefined;
      }
    }
  }

  public async executeRegisteredProbe(request: RegisteredProbeRequest): Promise<ExecutionResult> {
    const spec = getSshProbe(request.probeId);
    if (!spec) {
      throw new Error(`Unknown registered SSH probe: ${request.probeId}`);
    }

    const profile = await this.getPlatformProfile(request.timeoutMs);
    const rawParams = request.params ?? {};
    const parsedParams = spec.parseParams ? spec.parseParams(rawParams) : rawParams;
    const remoteCommand = spec.buildCommand(parsedParams, profile, {
      execMode: this.target.sshExecMode,
      binDir: this.target.binDir,
    });

    return this.runRemoteAndFormat({
      commandLabel: `probe:${spec.id}`,
      remoteCommand,
      timeoutMs: request.timeoutMs,
      maxOutputBytes: normalizeMaxOutputBytes(request.maxOutputBytes),
      extraSecrets: collectTargetSecrets(this.target),
      allowRetry: spec.allowRetry,
    });
  }

  public async detectVersion(timeoutMs = 10_000, signal?: AbortSignal): Promise<string | null> {
    try {
      const effectiveSignal = signal ?? getCurrentAbortSignal();
      const result = await this.runStaticHealthCheck({
        targetId: this.targetId,
        checkId: 'hestia_conf_version',
        timeoutMs,
        maxOutputBytes: 4096,
        ...(effectiveSignal ? { signal: effectiveSignal } : {}),
      } as StaticHealthCheckRequest);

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
