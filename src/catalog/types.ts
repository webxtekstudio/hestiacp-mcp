export const RISK_CLASSES = [
  'read',
  'write',
  'destructive',
  'system',
  'blocked',
] as const;

export type RiskClass = (typeof RISK_CLASSES)[number];

export const COMMAND_DOMAINS = [
  'users',
  'web',
  'dns',
  'mail',
  'databases',
  'cron',
  'backups',
  'restic',
  'ssl',
  'services',
  'firewall',
  'system',
  'file-ops',
] as const;

export type CommandDomain = (typeof COMMAND_DOMAINS)[number];

export const ARG_TYPES = [
  'user',
  'domain',
  'ip',
  'email',
  'dbName',
  'path',
  'format',
  'yesno',
  'port',
  'protocol',
  'snapshotId',
  'identifier',
  'secret',
  'textSafe',
] as const;

export type ArgType = (typeof ARG_TYPES)[number];

export interface ArgSpec {
  readonly name: string;
  readonly position: number;
  readonly required: boolean;
  readonly variadic?: boolean;
  readonly type: ArgType;
  readonly description?: string;
}

export interface CommandSpec {
  readonly name: string;
  readonly domain: CommandDomain;
  readonly risk: RiskClass;
  readonly summary: string;
  readonly rawOptions: string;
  readonly args: readonly ArgSpec[];
  readonly minArgs: number;
  readonly maxArgs: number | null;
  readonly supportsJson: boolean;
  readonly longRunning: boolean;
  readonly blockedReason?: string;
  readonly notes?: string;
}

export interface CatalogMetadata {
  readonly verifiedHestiaVersion: string;
  readonly generatedAt: string;
  readonly commandCount: number;
}

export interface CommandCatalog {
  readonly metadata: CatalogMetadata;
  readonly commands: readonly CommandSpec[];
}
