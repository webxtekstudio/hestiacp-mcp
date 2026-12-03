import { GENERATED_CATALOG } from './generated-catalog.js';
import {
  COMMAND_DOMAINS,
  RISK_CLASSES,
  type CatalogMetadata,
  type CommandDomain,
  type CommandSpec,
  type RiskClass,
} from './types.js';

const COMMAND_MAP = new Map<string, CommandSpec>(
  GENERATED_CATALOG.commands.map((cmd) => [cmd.name, cmd]),
);

export const VERIFIED_HESTIA_VERSION = GENERATED_CATALOG.metadata.verifiedHestiaVersion;

export interface SearchCommandsOptions {
  readonly query?: string;
  readonly domain?: CommandDomain;
  readonly risk?: RiskClass;
  readonly includeBlocked?: boolean;
  readonly limit?: number;
}

export interface CommandDescription {
  readonly command: CommandSpec;
  readonly usage: string;
  readonly isExecutable: boolean;
}

export interface CatalogStats {
  readonly total: number;
  readonly verifiedHestiaVersion: string;
  readonly generatedAt: string;
  readonly byRisk: Record<RiskClass, number>;
  readonly byDomain: Record<CommandDomain, number>;
  readonly longRunningCount: number;
  readonly supportsJsonCount: number;
}

export function getCatalogMetadata(): CatalogMetadata {
  return GENERATED_CATALOG.metadata;
}

export function getAllCommands(): readonly CommandSpec[] {
  return GENERATED_CATALOG.commands;
}

export function getCommand(name: string): CommandSpec | undefined {
  return COMMAND_MAP.get(name.trim());
}

export function formatCommandUsage(command: CommandSpec): string {
  if (command.args.length === 0) {
    return command.name;
  }
  const formattedArgs = command.args.map((arg) => {
    const label = arg.variadic ? `${arg.name}...` : arg.name;
    return arg.required ? label : `[${label}]`;
  });
  return `${command.name} ${formattedArgs.join(' ')}`;
}

export function describeCommand(name: string): CommandDescription | undefined {
  const command = getCommand(name);
  if (!command) {
    return undefined;
  }
  return {
    command,
    usage: formatCommandUsage(command),
    isExecutable: command.risk !== 'blocked',
  };
}

export function searchCommands(options: SearchCommandsOptions = {}): CommandSpec[] {
  const {
    query,
    domain,
    risk,
    includeBlocked = true,
    limit = 50,
  } = options;

  const normalizedQuery = query?.trim().toLowerCase();
  const cappedLimit = Math.max(1, Math.min(limit, GENERATED_CATALOG.commands.length));
  const results: CommandSpec[] = [];

  for (const command of GENERATED_CATALOG.commands) {
    if (!includeBlocked && command.risk === 'blocked') {
      continue;
    }
    if (domain && command.domain !== domain) {
      continue;
    }
    if (risk && command.risk !== risk) {
      continue;
    }
    if (normalizedQuery && normalizedQuery.length > 0) {
      const matchesName = command.name.toLowerCase().includes(normalizedQuery);
      const matchesSummary = command.summary.toLowerCase().includes(normalizedQuery);
      const matchesDomain = command.domain.toLowerCase().includes(normalizedQuery);
      const matchesArg = command.args.some((arg) =>
        arg.name.toLowerCase().includes(normalizedQuery),
      );
      if (!matchesName && !matchesSummary && !matchesDomain && !matchesArg) {
        continue;
      }
    }

    results.push(command);
    if (results.length >= cappedLimit) {
      break;
    }
  }

  return results;
}

export function getCatalogStats(): CatalogStats {
  const byRisk = Object.fromEntries(RISK_CLASSES.map((risk) => [risk, 0])) as Record<
    RiskClass,
    number
  >;
  const byDomain = Object.fromEntries(COMMAND_DOMAINS.map((domain) => [domain, 0])) as Record<
    CommandDomain,
    number
  >;

  let longRunningCount = 0;
  let supportsJsonCount = 0;

  for (const command of GENERATED_CATALOG.commands) {
    byRisk[command.risk] += 1;
    byDomain[command.domain] += 1;
    if (command.longRunning) longRunningCount += 1;
    if (command.supportsJson) supportsJsonCount += 1;
  }

  return {
    total: GENERATED_CATALOG.commands.length,
    verifiedHestiaVersion: GENERATED_CATALOG.metadata.verifiedHestiaVersion,
    generatedAt: GENERATED_CATALOG.metadata.generatedAt,
    byRisk,
    byDomain,
    longRunningCount,
    supportsJsonCount,
  };
}
