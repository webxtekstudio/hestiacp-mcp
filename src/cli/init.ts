import { VERIFIED_HESTIA_VERSION } from '../catalog/query.js';
import { parseToolsets, TOOLSET_NAMES, type ToolsetName } from '../config/toolsets.js';

export type InitClient = 'claude' | 'cursor' | 'vscode' | 'codex' | 'generic';
export type InitTransport = 'ssh' | 'api';

export interface RunInitCliOptions {
  readonly argv: readonly string[];
  readonly serverVersion: string;
  readonly stdout?: (s: string) => void;
  readonly stderr?: (s: string) => void;
}

export interface InitReport {
  readonly ok: true;
  readonly serverVersion: string;
  readonly client: InitClient;
  readonly transport: InitTransport;
  readonly targetId: string;
  readonly toolsets: readonly ToolsetName[];
  readonly toolsetsValue: string;
  readonly envPlaceholders: Readonly<Record<string, string>>;
  readonly mcpConfig: Readonly<Record<string, unknown>>;
  readonly serversFileSnippet: Readonly<Record<string, unknown>>;
  readonly codexToml?: string;
}

const VALID_CLIENTS = new Set<InitClient>(['claude', 'cursor', 'vscode', 'codex', 'generic']);
const VALID_TRANSPORTS = new Set<InitTransport>(['ssh', 'api']);
const TARGET_ID_REGEX = /^[a-z0-9][a-z0-9_-]{0,63}$/;

interface ParsedInitArgs {
  readonly client: InitClient;
  readonly transport: InitTransport;
  readonly toolsetsRaw: string;
  readonly enabledToolsets: readonly ToolsetName[];
  readonly targetId: string;
  readonly json: boolean;
  readonly help: boolean;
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
  let client: InitClient = 'generic';
  let transport: InitTransport = 'ssh';
  let toolsetsRaw = 'ops';
  let targetId = 'default';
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
    if (arg === '--client' || arg.startsWith('--client=')) {
      const { value, nextIndex } = readFlagValue(argv, i, '--client');
      const normalized = value.trim().toLowerCase() as InitClient;
      if (!VALID_CLIENTS.has(normalized)) {
        throw new Error(
          `Invalid --client "${value}". Expected one of: claude, cursor, vscode, codex, generic.`,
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

  const parsedSet = parseToolsets(toolsetsRaw);
  const enabledToolsets = TOOLSET_NAMES.filter((name) => parsedSet.has(name));

  return {
    client,
    transport,
    toolsetsRaw,
    enabledToolsets,
    targetId,
    json,
    help,
  };
}

function buildEnvPlaceholders(
  transport: InitTransport,
  toolsetsRaw: string,
  targetId: string,
): Record<string, string> {
  const base: Record<string, string> = {};
  if (targetId !== 'default') {
    base.HESTIACP_TARGET_ID = targetId;
  }

  if (transport === 'ssh') {
    return {
      ...base,
      HESTIACP_TRANSPORT: 'ssh',
      HESTIACP_SSH_HOST: '203.0.113.10',
      HESTIACP_SSH_PORT: '22',
      HESTIACP_SSH_USER: 'hestia-mcp',
      HESTIACP_SSH_EXEC_MODE: 'sudo',
      HESTIACP_SSH_STRICT_HOST_KEY_CHECKING: 'yes',
      HESTIACP_SSH_PRIVATE_KEY_PATH: '/etc/hestiacp-mcp/keys/id_ed25519',
      HESTIACP_SSH_KNOWN_HOSTS_PATH: '/etc/hestiacp-mcp/known_hosts',
      HESTIACP_TOOLSETS: toolsetsRaw,
    };
  }

  return {
    ...base,
    HESTIACP_TRANSPORT: 'api',
    HESTIACP_API_URL: 'https://panel.example.com:8083',
    HESTIACP_ACCESS_KEY: '${HESTIACP_ACCESS_KEY}',
    HESTIACP_SECRET_KEY: '${HESTIACP_SECRET_KEY}',
    HESTIACP_TOOLSETS: toolsetsRaw,
  };
}

function buildServersFileSnippet(
  transport: InitTransport,
  targetId: string,
): Record<string, unknown> {
  const failClosedPolicy = {
    allowWrite: false,
    allowDestructive: false,
    allowSystem: false,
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
          policy: failClosedPolicy,
        }
      : {
          transport: 'api',
          apiUrl: 'https://panel.example.com:8083',
          accessKeyEnv: 'HESTIACP_ACCESS_KEY',
          secretKeyEnv: 'HESTIACP_SECRET_KEY',
          expectedVersion: VERIFIED_HESTIA_VERSION,
          policy: failClosedPolicy,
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
): Record<string, unknown> {
  const serverKey = targetId === 'default' ? 'hestiacp' : `hestiacp-${targetId}`;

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

function buildCodexToml(targetId: string, envPlaceholders: Record<string, string>): string {
  const serverKey = targetId === 'default' ? 'hestiacp' : `hestiacp-${targetId}`;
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

function formatInitHelp(): string {
  return [
    'Usage:',
    '  hestiacp-mcp init [--client claude|cursor|vscode|codex|generic] [--transport ssh|api] [--toolsets minimal|ops|all|dynamic|<list>] [--target <id>] [--json]',
    '',
    'Defaults:',
    '  --client     generic',
    '  --transport  ssh',
    '  --toolsets   ops',
    '  --target     default',
    '',
    'Toolsets:',
    '  ops          71 read-only HestiaCP + Linux host intelligence tools (default)',
    '  minimal      33 core + knowledge tools for lean LLM context budgets',
    '  dynamic      34 starter tools (core + knowledge + hestia_manage_toolsets) with live toolset toggling',
    '  all          82 read-only tools (104 with allowWrite, 130 full opt-in when policy flags are set)',
    '',
    'Notes:',
    '  Emits configuration snippets to stdout only (zero disk writes, never reads local secrets).',
    '  Optional on POSIX SSH: set HESTIACP_SSH_CONTROL_MASTER=true to reuse SSH ControlMaster sockets.',
    '  Optional Streamable HTTP transport: run `hestiacp-mcp --http` (or set HESTIACP_HTTP_ENABLED=true and HESTIACP_HTTP_AUTH_TOKEN>=32 chars).',
    '  After init, run `hestiacp-mcp doctor --print-sudoers --probe` to generate a literal sudoers file for your host.',
    '  Per-target accepted hardening check IDs (HX-*-*) can be set via `advisor.acceptedChecks` in servers.json.',
    '',
  ].join('\n');
}

function formatHumanOutput(report: InitReport): string {
  const lines: string[] = [
    `hestiacp-mcp init v${report.serverVersion} (client=${report.client}, transport=${report.transport}, target=${report.targetId}, toolsets=${report.toolsetsValue})`,
    '',
  ];

  if (report.client === 'codex' && report.codexToml) {
    lines.push('# Codex CLI (~/.codex/config.toml):');
    lines.push(report.codexToml);
  } else {
    const labelMap: Record<Exclude<InitClient, 'codex'>, string> = {
      claude: 'Claude Desktop / Claude Code MCP config',
      cursor: 'Cursor MCP config (.cursor/mcp.json)',
      vscode: 'VS Code MCP config (.vscode/mcp.json)',
      generic: 'Generic stdio MCP client config',
    };
    lines.push(`# ${labelMap[report.client as Exclude<InitClient, 'codex'>]}:`);
    lines.push(JSON.stringify(report.mcpConfig, null, 2));
  }

  lines.push('');
  lines.push('# Multi-target servers.json snippet (chmod 0600 on POSIX, HESTIACP_SERVERS_FILE):');
  lines.push(JSON.stringify(report.serversFileSnippet, null, 2));
  lines.push('');
  lines.push('# Security & tuning reminders:');
  if (report.transport === 'ssh') {
    lines.push('# - Keep StrictHostKeyChecking=yes and pin host keys in known_hosts.');
    lines.push('# - Restrict SSH key permissions (0600) and generate a literal sudoers drop-in with `hestiacp-mcp doctor --print-sudoers --probe`.');
    lines.push('# - Optional on POSIX: set HESTIACP_SSH_CONTROL_MASTER=true to reuse SSH control sockets across probes.');
  } else {
    lines.push('# - Never commit plaintext API credentials; supply HESTIACP_ACCESS_KEY and HESTIACP_SECRET_KEY via env or accessKeyEnv/secretKeyEnv.');
  }
  lines.push('# - Optionally add `"advisor": { "acceptedChecks": ["HX-FS-005"] }` per target in servers.json for intentional check waivers.');
  lines.push('# - For lean LLM context budgets, pass `--toolsets minimal` (33 tools) or `--toolsets dynamic` (34 starter tools) instead of 71 in `ops`.');
  lines.push('# - Optional Streamable HTTP transport: start with `--http` (or HESTIACP_HTTP_ENABLED=true) and a >=32 char HESTIACP_HTTP_AUTH_TOKEN.');
  lines.push('# - Run `hestiacp-mcp doctor --security` after configuring your environment.');

  return `${lines.join('\n')}\n`;
}

/**
 * Generates stdout-only MCP client and servers.json configuration snippets
 * without reading environment secrets, SSH keys, or writing files to disk.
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

  const envPlaceholders = buildEnvPlaceholders(
    parsed.transport,
    parsed.toolsetsRaw,
    parsed.targetId,
  );
  const mcpConfig = buildMcpClientConfig(parsed.client, parsed.targetId, envPlaceholders);
  const serversFileSnippet = buildServersFileSnippet(parsed.transport, parsed.targetId);
  const codexToml =
    parsed.client === 'codex'
      ? buildCodexToml(parsed.targetId, envPlaceholders)
      : undefined;

  const report: InitReport = {
    ok: true,
    serverVersion: options.serverVersion,
    client: parsed.client,
    transport: parsed.transport,
    targetId: parsed.targetId,
    toolsets: parsed.enabledToolsets,
    toolsetsValue: parsed.toolsetsRaw,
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
