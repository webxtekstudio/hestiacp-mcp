import { createInterface } from 'node:readline';
import { VERIFIED_HESTIA_VERSION } from '../catalog/query.js';
import {
  ACCESS_MODES,
  ACCESS_MODE_SPECS,
  formatAccessModesTable,
  isAccessMode,
  parseAccessMode,
  resolveModePolicy,
  type AccessMode,
} from '../config/modes.js';
import { parseToolsets, TOOLSET_NAMES, type ToolsetName } from '../config/toolsets.js';

export type InitClient =
  | 'claude'
  | 'cursor'
  | 'vscode'
  | 'codex'
  | 'antigravity'
  | 'windsurf'
  | 'generic';
export type InitTransport = 'ssh' | 'api';

export interface RunInitCliOptions {
  readonly argv: readonly string[];
  readonly serverVersion: string;
  readonly stdout?: (s: string) => void;
  readonly stderr?: (s: string) => void;
}

export interface RunInitCliAsyncOptions extends RunInitCliOptions {
  readonly stdin?: NodeJS.ReadableStream;
  readonly isTTY?: boolean;
}

export interface InitReport {
  readonly ok: true;
  readonly serverVersion: string;
  readonly mode: AccessMode;
  readonly client: InitClient;
  readonly transport: InitTransport;
  readonly http: boolean;
  readonly targetId: string;
  readonly toolsets: readonly ToolsetName[];
  readonly toolsetsValue: string;
  readonly envPlaceholders: Readonly<Record<string, string>>;
  readonly mcpConfig: Readonly<Record<string, unknown>>;
  readonly serversFileSnippet: Readonly<Record<string, unknown>>;
  readonly codexToml?: string;
}

const VALID_CLIENTS = new Set<InitClient>([
  'claude',
  'cursor',
  'vscode',
  'codex',
  'antigravity',
  'windsurf',
  'generic',
]);
const VALID_TRANSPORTS = new Set<InitTransport>(['ssh', 'api']);
const TARGET_ID_REGEX = /^[a-z0-9][a-z0-9_-]{0,63}$/;

interface ParsedInitArgs {
  readonly mode?: AccessMode;
  readonly client: InitClient;
  readonly transport: InitTransport;
  readonly http: boolean;
  readonly toolsetsRaw?: string;
  readonly toolsetsExplicit: boolean;
  readonly targetId: string;
  readonly nonInteractive: boolean;
  readonly json: boolean;
  readonly help: boolean;
}

function resolveInitToolsets(
  mode: AccessMode,
  explicitToolsetsRaw?: string,
): { readonly toolsetsRaw: string; readonly enabledToolsets: readonly ToolsetName[] } {
  const effectiveToolsetsRaw = explicitToolsetsRaw ?? (mode === 'basic' ? 'dynamic' : 'all');
  const parsedSet = parseToolsets(effectiveToolsetsRaw);
  const enabledToolsets = TOOLSET_NAMES.filter((name) => parsedSet.has(name));
  return {
    toolsetsRaw: effectiveToolsetsRaw,
    enabledToolsets,
  };
}

function readFlagValue(
  argv: readonly string[],
  index: number,
  flagName: string,
): { value: string; nextIndex: number } {
  const token = argv[index]!;
  const eqIndex = token.indexOf('=');
  if (eqIndex !== -1) {
    const inlineValue = token.slice(eqIndex + 1);
    if (inlineValue.length === 0) {
      throw new Error(`Flag ${flagName} requires a non-empty value.`);
    }
    return { value: inlineValue, nextIndex: index };
  }

  const next = argv[index + 1];
  if (next === undefined || next.startsWith('--')) {
    throw new Error(`Flag ${flagName} requires a value.`);
  }
  return { value: next, nextIndex: index + 1 };
}

function parseInitArgs(argv: readonly string[]): ParsedInitArgs {
  let mode: AccessMode | undefined;
  let client: InitClient = 'generic';
  let transport: InitTransport = 'ssh';
  let http = false;
  let toolsetsRaw: string | undefined;
  let targetId = 'default';
  let nonInteractive = false;
  let json = false;
  let help = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === '--help' || arg === '-h') {
      help = true;
      continue;
    }
    if (arg === '--json') {
      json = true;
      continue;
    }
    if (arg === '--http') {
      http = true;
      continue;
    }
    if (arg === '--non-interactive') {
      nonInteractive = true;
      continue;
    }
    if (arg === '--mode' || arg.startsWith('--mode=')) {
      const { value, nextIndex } = readFlagValue(argv, i, '--mode');
      mode = parseAccessMode(value, '--mode');
      i = nextIndex;
      continue;
    }
    if (arg === '--client' || arg.startsWith('--client=')) {
      const { value, nextIndex } = readFlagValue(argv, i, '--client');
      const normalized = value.trim().toLowerCase() as InitClient;
      if (!VALID_CLIENTS.has(normalized)) {
        throw new Error(
          `Invalid --client "${value}". Expected one of: claude, cursor, vscode, codex, antigravity, windsurf, generic.`,
        );
      }
      client = normalized;
      i = nextIndex;
      continue;
    }
    if (arg === '--transport' || arg.startsWith('--transport=')) {
      const { value, nextIndex } = readFlagValue(argv, i, '--transport');
      const normalized = value.trim().toLowerCase() as InitTransport;
      if (!VALID_TRANSPORTS.has(normalized)) {
        throw new Error(`Invalid --transport "${value}". Expected "ssh" or "api".`);
      }
      transport = normalized;
      i = nextIndex;
      continue;
    }
    if (arg === '--toolsets' || arg.startsWith('--toolsets=')) {
      const { value, nextIndex } = readFlagValue(argv, i, '--toolsets');
      toolsetsRaw = value.trim();
      i = nextIndex;
      continue;
    }
    if (arg === '--target' || arg.startsWith('--target=')) {
      const { value, nextIndex } = readFlagValue(argv, i, '--target');
      const trimmed = value.trim();
      if (!TARGET_ID_REGEX.test(trimmed)) {
        throw new Error(
          `Invalid --target "${value}". Target IDs must match ^[a-z0-9][a-z0-9_-]{0,63}$.`,
        );
      }
      targetId = trimmed;
      i = nextIndex;
      continue;
    }
    throw new Error(`Unknown option "${arg}" for hestiacp-mcp init.`);
  }

  const toolsetsExplicit = toolsetsRaw !== undefined;
  if (toolsetsRaw !== undefined) {
    parseToolsets(toolsetsRaw);
  }

  return {
    mode,
    client,
    transport,
    http,
    toolsetsRaw,
    toolsetsExplicit,
    targetId,
    nonInteractive,
    json,
    help,
  };
}

function buildEnvPlaceholders(
  mode: AccessMode,
  transport: InitTransport,
  toolsetsRaw: string,
  targetId: string,
  http: boolean,
): Record<string, string> {
  const base: Record<string, string> = {};
  if (targetId !== 'default') {
    base.HESTIACP_TARGET_ID = targetId;
  }

  const httpEnv: Record<string, string> = http
    ? {
        HESTIACP_HTTP_ENABLED: 'true',
        HESTIACP_HTTP_HOST: '127.0.0.1',
        HESTIACP_HTTP_PORT: '3100',
        HESTIACP_HTTP_AUTH_TOKEN: '${HESTIACP_HTTP_AUTH_TOKEN}',
      }
    : {};

  if (transport === 'ssh') {
    return {
      ...base,
      HESTIACP_MODE: mode,
      HESTIACP_TRANSPORT: 'ssh',
      HESTIACP_SSH_HOST: '203.0.113.10',
      HESTIACP_SSH_PORT: '22',
      HESTIACP_SSH_USER: 'hestia-mcp',
      HESTIACP_SSH_EXEC_MODE: 'sudo',
      HESTIACP_SSH_STRICT_HOST_KEY_CHECKING: 'yes',
      HESTIACP_SSH_PRIVATE_KEY_PATH: '/etc/hestiacp-mcp/keys/id_ed25519',
      HESTIACP_SSH_KNOWN_HOSTS_PATH: '/etc/hestiacp-mcp/known_hosts',
      HESTIACP_TOOLSETS: toolsetsRaw,
      ...httpEnv,
    };
  }

  return {
    ...base,
    HESTIACP_MODE: mode,
    HESTIACP_TRANSPORT: 'api',
    HESTIACP_API_URL: 'https://panel.example.com:8083',
    HESTIACP_ACCESS_KEY: '${HESTIACP_ACCESS_KEY}',
    HESTIACP_SECRET_KEY: '${HESTIACP_SECRET_KEY}',
    HESTIACP_TOOLSETS: toolsetsRaw,
    ...httpEnv,
  };
}

function buildServersFileSnippet(
  mode: AccessMode,
  transport: InitTransport,
  targetId: string,
): Record<string, unknown> {
  const modeFlags = resolveModePolicy(mode);
  const modePolicy = {
    mode,
    allowWrite: modeFlags.allowWrite,
    allowDestructive: modeFlags.allowDestructive,
    allowSystem: modeFlags.allowSystem,
    allowNonInteractiveConfirm: false,
    allowUnverifiedVersion: false,
    allowInsecureHttp: false,
    timeoutMs: 30000,
    longRunningTimeoutMs: 300000,
    maxOutputBytes: 1048576,
  };

  const targetProfile =
    transport === 'ssh'
      ? {
          transport: 'ssh',
          host: '203.0.113.10',
          port: 22,
          user: 'hestia-mcp',
          privateKeyPath: '/etc/hestiacp-mcp/keys/id_ed25519',
          knownHostsPath: '/etc/hestiacp-mcp/known_hosts',
          sshExecMode: 'sudo',
          strictHostKeyChecking: 'yes',
          expectedVersion: VERIFIED_HESTIA_VERSION,
          policy: modePolicy,
        }
      : {
          transport: 'api',
          apiUrl: 'https://panel.example.com:8083',
          accessKeyEnv: 'HESTIACP_ACCESS_KEY',
          secretKeyEnv: 'HESTIACP_SECRET_KEY',
          expectedVersion: VERIFIED_HESTIA_VERSION,
          policy: modePolicy,
        };

  return {
    defaultTarget: targetId,
    targets: {
      [targetId]: targetProfile,
    },
  };
}

function buildMcpClientConfig(
  client: InitClient,
  targetId: string,
  envPlaceholders: Record<string, string>,
  http: boolean,
): Record<string, unknown> {
  const serverKey = targetId === 'default' ? 'hestiacp' : `hestiacp-${targetId}`;

  if (http) {
    const httpEntry = {
      type: 'http',
      url: 'http://127.0.0.1:3100/mcp',
      headers: {
        Authorization: 'Bearer ${HESTIACP_HTTP_AUTH_TOKEN}',
      },
    };
    if (client === 'vscode') {
      return {
        servers: {
          [serverKey]: httpEntry,
        },
      };
    }
    return {
      mcpServers: {
        [serverKey]: httpEntry,
      },
    };
  }

  if (client === 'vscode') {
    return {
      servers: {
        [serverKey]: {
          type: 'stdio',
          command: 'npx',
          args: ['-y', '@webxtekstudio/hestiacp-mcp'],
          env: envPlaceholders,
        },
      },
    };
  }

  return {
    mcpServers: {
      [serverKey]: {
        command: 'npx',
        args: ['-y', '@webxtekstudio/hestiacp-mcp'],
        env: envPlaceholders,
      },
    },
  };
}

function formatTomlString(value: string): string {
  return JSON.stringify(value);
}

function buildCodexToml(
  targetId: string,
  envPlaceholders: Record<string, string>,
  http: boolean,
): string {
  const serverKey = targetId === 'default' ? 'hestiacp' : `hestiacp-${targetId}`;

  if (http) {
    return [
      `[mcp_servers.${serverKey}]`,
      'url = "http://127.0.0.1:3100/mcp"',
      '',
      `[mcp_servers.${serverKey}.http_headers]`,
      'Authorization = "Bearer ${HESTIACP_HTTP_AUTH_TOKEN}"',
    ].join('\n');
  }

  const envLines = Object.entries(envPlaceholders).map(
    ([key, val]) => `${key} = ${formatTomlString(val)}`,
  );

  return [
    `[mcp_servers.${serverKey}]`,
    'command = "npx"',
    'args = ["-y", "@webxtekstudio/hestiacp-mcp"]',
    '',
    `[mcp_servers.${serverKey}.env]`,
    ...envLines,
  ].join('\n');
}

function formatMissingModeError(reasonOptions?: {
  readonly nonInteractive?: boolean;
  readonly json?: boolean;
  readonly aborted?: boolean;
}): string {
  let reason = 'Interactive mode selection requires a TTY (stdin and stdout).';
  if (reasonOptions?.json) {
    reason = 'Interactive mode selection is disabled when --json is set.';
  } else if (reasonOptions?.nonInteractive) {
    reason = 'Interactive mode selection is disabled because --non-interactive is set.';
  } else if (reasonOptions?.aborted) {
    reason = 'Interactive mode selection ended without a valid selection.';
  }

  return [
    '[hestiacp-mcp] Missing required --mode <basic|medium|pro|ultra> flag for `hestiacp-mcp init`.',
    `[hestiacp-mcp] ${reason}`,
    '',
    formatAccessModesTable(),
    '',
    'Re-run with an explicit access mode:',
    '  hestiacp-mcp init --mode basic',
    '  hestiacp-mcp init --mode medium',
    '  hestiacp-mcp init --mode pro',
    '  hestiacp-mcp init --mode ultra',
    '',
    'Or run `hestiacp-mcp init` in an interactive TTY terminal to select a mode.',
    'Run `hestiacp-mcp init --help` for full option details.',
    '',
  ].join('\n');
}

export function formatInteractiveModePicker(): string {
  const lines: string[] = [
    'Select an access mode for HestiaCP MCP (HESTIACP_MODE):',
    '',
  ];

  ACCESS_MODES.forEach((mode, index) => {
    const spec = ACCESS_MODE_SPECS[mode];
    const badge = spec.recommended ? ' [Recommended for sysadmins]' : '';
    lines.push(`  ${index + 1}) ${spec.mode}${badge} - ${spec.label}`);
    lines.push(`     Purpose: ${spec.purpose}`);
    lines.push(`     Risk:    ${spec.riskProfile}`);
    lines.push(`     For:     ${spec.recommendedFor}`);
    lines.push('');
  });

  return lines.join('\n');
}

export function parseInteractiveModeChoice(raw: string): AccessMode | null {
  const normalized = raw.trim().toLowerCase();
  if (normalized.length === 0) {
    return null;
  }
  const index = Number(normalized);
  if (Number.isInteger(index) && index >= 1 && index <= ACCESS_MODES.length) {
    return ACCESS_MODES[index - 1]!;
  }
  if (isAccessMode(normalized)) {
    return normalized;
  }
  return null;
}

async function promptForAccessMode(options: {
  readonly stdin: NodeJS.ReadableStream;
  readonly writeStdout: (s: string) => void;
  readonly writeStderr: (s: string) => void;
}): Promise<AccessMode | null> {
  options.writeStdout(`${formatInteractiveModePicker()}Enter choice [1-4 or mode name]: `);

  const rl = createInterface({
    input: options.stdin,
    crlfDelay: Infinity,
  });

  let aborted = false;
  const onSigint = () => {
    aborted = true;
    rl.close();
  };
  rl.once('SIGINT', onSigint);

  try {
    for await (const line of rl) {
      if (aborted) {
        return null;
      }
      const chosen = parseInteractiveModeChoice(line);
      if (chosen) {
        return chosen;
      }
      options.writeStderr(
        `[hestiacp-mcp] Invalid selection "${line.trim()}". Enter 1, 2, 3, or 4 (or basic, medium, pro, ultra).\n`,
      );
      options.writeStdout('Enter choice [1-4 or mode name]: ');
    }
  } finally {
    rl.removeListener('SIGINT', onSigint);
    rl.close();
  }

  return null;
}

function formatInitHelp(): string {
  return [
    'Usage:',
    '  hestiacp-mcp init [--mode <basic|medium|pro|ultra>] [--client claude|cursor|vscode|codex|antigravity|windsurf|generic] [--transport ssh|api] [--http] [--toolsets minimal|ops|all|dynamic|<list>] [--target <id>] [--non-interactive] [--json]',
    '',
    'Mode selection:',
    '  --mode <mode>      Access mode: basic | medium | pro | ultra (pro recommended for sysadmins)',
    '                     Mandatory in non-TTY, --json, or --non-interactive runs; when omitted in an',
    '                     interactive TTY, init launches a numbered mode picker (1-4).',
    '  --non-interactive  Disable the interactive TTY mode picker and fail closed if --mode is omitted',
    '  --http             Generate Streamable HTTP client config (url + Bearer token header)',
    '',
    'Defaults:',
    '  --client     generic',
    '  --transport  ssh',
    '  --toolsets   dynamic (for basic) | all (for medium, pro, ultra)',
    '  --target     default',
    '',
    formatAccessModesTable(),
    '',
    'Toolsets:',
    '  ops          94 read-only HestiaCP + Linux host intelligence tools',
    '  minimal      46 core + knowledge tools for lean LLM context budgets',
    '  compact      5 Layer-2 meta-tools only for ultra-lean LLM context budgets',
    '  dynamic      47 starter tools (core + knowledge + hestia_manage_toolsets) with live toolset toggling (default for --mode basic)',
    '  all          All 11 toolsets including mutations (default for medium/pro/ultra)',
    '',
    'Notes:',
    '  Emits configuration snippets to stdout only (zero disk writes, never reads local secrets).',
    '  Optional on POSIX SSH: set HESTIACP_SSH_CONTROL_MASTER=true to reuse SSH ControlMaster sockets.',
    '  Optional Streamable HTTP transport: run `hestiacp-mcp --http` (or set HESTIACP_HTTP_ENABLED=true and HESTIACP_HTTP_AUTH_TOKEN>=32 chars).',
    '  After init, run `hestiacp-mcp doctor --print-sudoers --mode <mode> --probe` to generate a matching literal sudoers file for your host.',
    '  Per-target accepted hardening check IDs (HX-*-*) can be set via `advisor.acceptedChecks` in servers.json.',
    '',
  ].join('\n');
}

function formatHumanOutput(report: InitReport): string {
  const modeSpec = ACCESS_MODE_SPECS[report.mode];
  const lines: string[] = [
    `hestiacp-mcp init v${report.serverVersion} (mode=${report.mode}, client=${report.client}, transport=${report.transport}, http=${String(report.http)}, target=${report.targetId}, toolsets=${report.toolsetsValue})`,
    `# Access Mode: ${modeSpec.label} - ${modeSpec.riskSummary}`,
    '',
  ];

  const modeSuffix = report.http ? ' (Streamable HTTP)' : '';
  if (report.client === 'codex' && report.codexToml) {
    lines.push(`# Codex CLI (~/.codex/config.toml)${modeSuffix}:`);
    lines.push(report.codexToml);
  } else {
    const labelMap: Record<Exclude<InitClient, 'codex'>, string> = {
      claude: 'Claude Desktop / Claude Code MCP config',
      cursor: 'Cursor MCP config (.cursor/mcp.json)',
      vscode: 'VS Code MCP config (.vscode/mcp.json)',
      antigravity: 'Antigravity MCP config (~/.gemini/antigravity/mcp_config.json)',
      windsurf: 'Windsurf MCP config (~/.codeium/windsurf/mcp_config.json)',
      generic: report.http ? 'Generic Streamable HTTP MCP client config' : 'Generic stdio MCP client config',
    };
    lines.push(`# ${labelMap[report.client as Exclude<InitClient, 'codex'>]}${modeSuffix}:`);
    lines.push(JSON.stringify(report.mcpConfig, null, 2));
  }

  if (report.http) {
    lines.push('');
    lines.push('# Server environment for `hestiacp-mcp --http` (set HESTIACP_HTTP_AUTH_TOKEN >= 32 chars):');
    lines.push(JSON.stringify(report.envPlaceholders, null, 2));
  }

  lines.push('');
  lines.push('# Multi-target servers.json snippet (chmod 0600 on POSIX, HESTIACP_SERVERS_FILE):');
  lines.push(JSON.stringify(report.serversFileSnippet, null, 2));
  lines.push('');
  lines.push('# Security & tuning reminders:');
  lines.push(`# - Mode "${report.mode}": ${modeSpec.confirmationNotes}`);
  if (
    report.mode !== 'basic' &&
    !report.toolsets.includes('mutations') &&
    report.toolsetsValue.toLowerCase() !== 'dynamic'
  ) {
    lines.push(
      `# - Note: mode "${report.mode}" enables mutations, but --toolsets "${report.toolsetsValue}" excludes "mutations". Include "mutations" or use "--toolsets all" to expose mutation tools.`,
    );
  }
  if (report.mode === 'pro' || report.mode === 'ultra') {
    lines.push(
      '# - Recommended for pro/ultra: configure HESTIACP_AUDIT_LOG=/var/log/hestiacp-mcp/audit.jsonl for persistent JSONL audit logging.',
    );
  }
  if (report.transport === 'ssh') {
    lines.push('# - Keep StrictHostKeyChecking=yes and pin host keys in known_hosts.');
    lines.push(
      `# - Restrict SSH key permissions (0600) and generate a matching literal sudoers drop-in with \`hestiacp-mcp doctor --print-sudoers --mode ${report.mode} --probe\`.`,
    );
    lines.push('# - Optional on POSIX: set HESTIACP_SSH_CONTROL_MASTER=true to reuse SSH control sockets across probes.');
  } else {
    lines.push('# - Never commit plaintext API credentials; supply HESTIACP_ACCESS_KEY and HESTIACP_SECRET_KEY via env or accessKeyEnv/secretKeyEnv.');
  }
  lines.push('# - Optionally add `"advisor": { "acceptedChecks": ["HX-FS-005"] }` per target in servers.json for intentional check waivers.');
  lines.push('# - For lean LLM context budgets, pass `--toolsets compact` (5 meta-tools), `--toolsets minimal` (46 tools), or `--toolsets dynamic` (47 starter tools) instead of `ops` (94) or `all`.');
  if (report.http) {
    lines.push('# - Streamable HTTP: start the server with `hestiacp-mcp --http` and set a >=32 char HESTIACP_HTTP_AUTH_TOKEN.');
  } else {
    lines.push('# - Optional Streamable HTTP transport: start with `--http` (or HESTIACP_HTTP_ENABLED=true) and a >=32 char HESTIACP_HTTP_AUTH_TOKEN.');
  }
  lines.push('# - Run `hestiacp-mcp doctor --security` after configuring your environment.');

  return `${lines.join('\n')}\n`;
}

function emitInitReport(
  parsed: ParsedInitArgs,
  mode: AccessMode,
  serverVersion: string,
  writeStdout: (s: string) => void,
): number {
  const { toolsetsRaw, enabledToolsets } = resolveInitToolsets(
    mode,
    parsed.toolsetsExplicit ? parsed.toolsetsRaw : undefined,
  );
  const envPlaceholders = buildEnvPlaceholders(
    mode,
    parsed.transport,
    toolsetsRaw,
    parsed.targetId,
    parsed.http,
  );
  const mcpConfig = buildMcpClientConfig(
    parsed.client,
    parsed.targetId,
    envPlaceholders,
    parsed.http,
  );
  const serversFileSnippet = buildServersFileSnippet(
    mode,
    parsed.transport,
    parsed.targetId,
  );
  const codexToml =
    parsed.client === 'codex'
      ? buildCodexToml(parsed.targetId, envPlaceholders, parsed.http)
      : undefined;

  const report: InitReport = {
    ok: true,
    serverVersion,
    mode,
    client: parsed.client,
    transport: parsed.transport,
    http: parsed.http,
    targetId: parsed.targetId,
    toolsets: enabledToolsets,
    toolsetsValue: toolsetsRaw,
    envPlaceholders,
    mcpConfig,
    serversFileSnippet,
    ...(codexToml ? { codexToml } : {}),
  };

  if (parsed.json) {
    writeStdout(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    writeStdout(formatHumanOutput(report));
  }

  return 0;
}

/**
 * Generates stdout-only MCP client and servers.json configuration snippets
 * synchronously without reading environment secrets, SSH keys, or writing files to disk.
 * Fails closed when --mode is omitted.
 */
export function runInitCli(options: RunInitCliOptions): number {
  const writeStdout = options.stdout ?? ((s: string) => process.stdout.write(s));
  const writeStderr = options.stderr ?? ((s: string) => process.stderr.write(s));

  let parsed: ParsedInitArgs;
  try {
    parsed = parseInitArgs(options.argv);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    writeStderr(`[hestiacp-mcp] ${message}\n`);
    return 1;
  }

  if (parsed.help) {
    writeStdout(formatInitHelp());
    return 0;
  }

  if (!parsed.mode) {
    writeStderr(
      formatMissingModeError({
        nonInteractive: parsed.nonInteractive,
        json: parsed.json,
      }),
    );
    return 1;
  }

  return emitInitReport(parsed, parsed.mode, options.serverVersion, writeStdout);
}

/**
 * Async init entrypoint supporting interactive TTY numbered mode selection when
 * --mode is omitted in a TTY and neither --json nor --non-interactive is set.
 * Fails closed with exit code 1 in non-TTY, --json, or --non-interactive contexts.
 */
export async function runInitCliAsync(options: RunInitCliAsyncOptions): Promise<number> {
  const writeStdout = options.stdout ?? ((s: string) => process.stdout.write(s));
  const writeStderr = options.stderr ?? ((s: string) => process.stderr.write(s));

  let parsed: ParsedInitArgs;
  try {
    parsed = parseInitArgs(options.argv);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    writeStderr(`[hestiacp-mcp] ${message}\n`);
    return 1;
  }

  if (parsed.help) {
    writeStdout(formatInitHelp());
    return 0;
  }

  let selectedMode = parsed.mode;
  if (!selectedMode) {
    const isTty = options.isTTY ?? Boolean(process.stdin.isTTY && process.stdout.isTTY);
    if (!isTty || parsed.json || parsed.nonInteractive) {
      writeStderr(
        formatMissingModeError({
          nonInteractive: parsed.nonInteractive,
          json: parsed.json,
        }),
      );
      return 1;
    }

    const prompted = await promptForAccessMode({
      stdin: options.stdin ?? process.stdin,
      writeStdout,
      writeStderr,
    });
    if (!prompted) {
      writeStderr(formatMissingModeError({ aborted: true }));
      return 1;
    }
    selectedMode = prompted;
  }

  return emitInitReport(parsed, selectedMode, options.serverVersion, writeStdout);
}
