import type { SshExecMode } from '../config/env.js';
import type { DryRunPreview, ValidatedInvocation } from './types.js';

export const DEFAULT_HESTIA_BIN_DIR = '/usr/local/hestia/bin';
export const HESTIA_COMMAND_NAME_REGEX = /^v-[a-z0-9-]+$/;
export const HESTIA_BINARY_PATH_REGEX = /^\/usr\/local\/hestia\/bin\/v-[a-z0-9-]+$/;

// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;

export interface BuildRemoteHestiaCommandOptions {
  readonly commandName: string;
  readonly args: readonly string[];
  readonly binDir?: string;
  readonly execMode?: SshExecMode;
}

/**
 * Escapes a single argument using POSIX single-quote rules.
 */
export function posixQuote(value: string): string {
  if (CONTROL_CHAR_REGEX.test(value)) {
    throw new Error('POSIX argument contains forbidden control or NUL characters.');
  }
  return `'${value.replaceAll("'", "'\\''")}'`;
}

/**
 * Validates and constructs the absolute HestiaCP binary path.
 */
export function resolveHestiaBinaryPath(
  commandName: string,
  binDir: string = DEFAULT_HESTIA_BIN_DIR,
): string {
  if (!HESTIA_COMMAND_NAME_REGEX.test(commandName)) {
    throw new Error(`Invalid HestiaCP command name: ${commandName}`);
  }
  const normalizedDir = binDir.replace(/\/+$/, '');
  const binaryPath = `${normalizedDir}/${commandName}`;
  if (!HESTIA_BINARY_PATH_REGEX.test(binaryPath)) {
    throw new Error(`Disallowed HestiaCP binary path: ${binaryPath}`);
  }
  return binaryPath;
}

/**
 * Builds a POSIX-quoted remote shell command for SSH execution.
 */
export function buildRemoteHestiaCommand(
  options: BuildRemoteHestiaCommandOptions,
): string {
  const binaryPath = resolveHestiaBinaryPath(options.commandName, options.binDir);
  const quotedArgs = options.args.map((arg) => posixQuote(arg));
  const prefix = options.execMode === 'sudo' ? 'sudo -n ' : '';
  return quotedArgs.length > 0
    ? `${prefix}${binaryPath} ${quotedArgs.join(' ')}`
    : `${prefix}${binaryPath}`;
}

export interface BuildDryRunPreviewOptions {
  readonly binDir?: string;
  readonly execMode?: SshExecMode;
}

/**
 * Builds a redacted dry-run preview for a validated command invocation.
 */
export function buildDryRunPreview(
  invocation: ValidatedInvocation,
  options: BuildDryRunPreviewOptions = {},
): DryRunPreview {
  const posixCommandPreview = buildRemoteHestiaCommand({
    commandName: invocation.command.name,
    args: invocation.redactedArgs,
    binDir: options.binDir,
    execMode: options.execMode,
  });

  return {
    targetId: invocation.targetId,
    command: invocation.command.name,
    risk: invocation.command.risk,
    domain: invocation.command.domain,
    redactedArgs: invocation.redactedArgs,
    posixCommandPreview,
    timeoutMs: invocation.timeoutMs,
  };
}
