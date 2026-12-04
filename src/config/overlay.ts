import { existsSync, lstatSync, readdirSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import { BLOCKED_COMMANDS } from '../catalog/overrides.js';
import { getCommand } from '../catalog/query.js';
import { RISK_CLASSES } from '../catalog/types.js';
import { KNOWN_TOOLKIT_SCRIPTS } from '../tools/useful-tools/catalog.js';
import { safeJsonParse } from '../transport/api-transport.js';
import {
  assertPosixPermissions,
  isPathContainedInRoot,
  readSafeLocalFile,
} from './safe-fs.js';

const MAX_OVERLAY_COMMANDS = 64;
const MAX_OVERLAY_STATUS_FILES = 32;
const MAX_OVERLAY_GUIDES = 32;
const MAX_OVERLAY_JSON_BYTES = 131_072;
const MAX_OVERLAY_GUIDE_BYTES = 131_072;

const OVERLAY_NAME_REGEX = /^[a-z0-9][a-z0-9_-]{1,63}$/;
const OVERLAY_ABS_PATH_REGEX = /^\/[a-zA-Z0-9._/-]+$/;
const OVERLAY_ARG_ALLOWLIST_REGEX = /^[A-Za-z0-9._:/=+-]+$/;
const FORBIDDEN_OVERLAY_INTERPRETER_FAMILY_REGEX =
  /^(?:python\d*(?:\.\d+)*|php\d*(?:\.\d+)*|perl\d*(?:\.\d+)*|ruby\d*(?:\.\d+)*|node\d*(?:\.\d+)*)$/i;

const TOOLKIT_SCRIPT_SET = new Set<string>(KNOWN_TOOLKIT_SCRIPTS);
const FORBIDDEN_OVERLAY_BINARIES = new Set([
  'sh',
  'bash',
  'dash',
  'ash',
  'zsh',
  'csh',
  'tcsh',
  'ksh',
  'fish',
  'env',
  'sudo',
  'su',
  'doas',
  'timeout',
  'nice',
  'nohup',
  'systemctl',
  'ssh',
  'python',
  'python2',
  'python3',
  'perl',
  'ruby',
  'php',
  'node',
  'nodejs',
  'awk',
  'gawk',
  'mawk',
  'sed',
  'xargs',
  'find',
  'busybox',
  'nc',
  'ncat',
  'socat',
  'curl',
  'wget',
  'cat',
  'head',
  'tail',
  'less',
  'more',
  'tee',
  'dd',
  'cp',
  'mv',
  'rm',
  'chmod',
  'chown',
]);

const OverlayRiskSchema = z.enum(
  RISK_CLASSES.filter((risk) => risk !== 'blocked') as ['read', 'write', 'destructive', 'system'],
);

const SafeAbsolutePathSchema = z
  .string()
  .min(2)
  .max(512)
  .regex(OVERLAY_ABS_PATH_REGEX, 'Must be a clean absolute POSIX path without spaces.')
  .refine((val) => !val.includes('..') && !val.includes('//'), {
    message: 'Path traversal segments are forbidden.',
  });

const OverlayArgSchema = z
  .string()
  .min(1)
  .max(1024)
  .regex(
    OVERLAY_ARG_ALLOWLIST_REGEX,
    'Overlay fixedArgs entries must match /^[A-Za-z0-9._:/=+-]+$/ (no whitespace, commas, wildcards, quotes, or sudoers/shell metacharacters).',
  );

export const OverlayCommandSchema = z
  .object({
    name: z.string().regex(OVERLAY_NAME_REGEX),
    binaryPath: SafeAbsolutePathSchema,
    fixedArgs: z.array(OverlayArgSchema).max(32).optional(),
    risk: OverlayRiskSchema,
    description: z.string().min(1).max(300),
    timeoutMs: z.number().int().min(1000).max(600_000).optional(),
    longRunning: z.boolean().optional(),
  })
  .strict();

export const OverlayStatusFileSchema = z
  .object({
    name: z.string().regex(OVERLAY_NAME_REGEX),
    path: SafeAbsolutePathSchema,
    description: z.string().min(1).max(300),
    maxBytes: z.number().int().min(64).max(65_536).optional(),
  })
  .strict();

export type OverlayCommandDefinition = z.infer<typeof OverlayCommandSchema>;
export type OverlayStatusFileDefinition = z.infer<typeof OverlayStatusFileSchema>;

export interface OverlayGuideEntry {
  readonly topic: string;
  readonly title: string;
  readonly filename: string;
  readonly content: string;
}

export interface OverlayConfig {
  readonly rootDir: string;
  readonly commands: readonly OverlayCommandDefinition[];
  readonly statusFiles: readonly OverlayStatusFileDefinition[];
  readonly guides: readonly OverlayGuideEntry[];
}

export const EMPTY_OVERLAY_CONFIG: OverlayConfig = {
  rootDir: '',
  commands: [],
  statusFiles: [],
  guides: [],
};

export interface LoadOverlayDirOptions {
  readonly skipPosixPermissionCheck?: boolean;
}

/**
 * Validates that an overlay command definition does not shadow core HestiaCP v-* binaries,
 * blocked commands, companion toolkit scripts, or interactive shells/interpreters.
 */
export function assertSafeOverlayCommandDefinition(
  definition: Pick<OverlayCommandDefinition, 'name' | 'binaryPath'>,
  extraDisallowedBinDirs: readonly string[] = [],
): void {
  const lowerName = definition.name.trim().toLowerCase();
  if (
    lowerName.startsWith('v-') ||
    Object.hasOwn(BLOCKED_COMMANDS, lowerName) ||
    Boolean(getCommand(lowerName)) ||
    TOOLKIT_SCRIPT_SET.has(lowerName)
  ) {
    throw new Error(
      `Overlay command name "${definition.name}" conflicts with reserved HestiaCP or toolkit command names.`,
    );
  }

  const normalizedBin = path.posix.normalize(definition.binaryPath);
  const disallowedDirs = ['/usr/local/hestia/bin', ...extraDisallowedBinDirs];
  for (const rawDir of disallowedDirs) {
    const cleanDir = path.posix.normalize(rawDir).replace(/\/+$/, '');
    if (
      cleanDir.length > 0 &&
      (normalizedBin === cleanDir || normalizedBin.startsWith(`${cleanDir}/`))
    ) {
      throw new Error(
        `Overlay binaryPath "${definition.binaryPath}" is inside reserved HestiaCP bin directory "${cleanDir}".`,
      );
    }
  }

  const baseLower = path.posix.basename(normalizedBin).toLowerCase();
  if (
    baseLower.startsWith('v-') ||
    Object.hasOwn(BLOCKED_COMMANDS, baseLower) ||
    Boolean(getCommand(baseLower)) ||
    TOOLKIT_SCRIPT_SET.has(baseLower) ||
    FORBIDDEN_OVERLAY_BINARIES.has(baseLower) ||
    FORBIDDEN_OVERLAY_INTERPRETER_FAMILY_REGEX.test(baseLower)
  ) {
    throw new Error(
      `Overlay binaryPath "${definition.binaryPath}" targets a disallowed or reserved binary ("${baseLower}").`,
    );
  }
}

function readContainedFile(
  rootReal: string,
  candidatePath: string,
  maxBytes: number,
  skipPosixPermissionCheck = false,
): string | undefined {
  if (!existsSync(candidatePath)) {
    return undefined;
  }

  return readSafeLocalFile(candidatePath, {
    maxBytes,
    maxOpenMask: 0o022,
    skipPosixPermissionCheck,
    rootReal,
    label: `Overlay file ${path.basename(candidatePath)}`,
  });
}

function extractTitle(markdown: string, fallbackSlug: string): string {
  const match = markdown.match(/^#\s+(.+)$/m);
  return match?.[1]?.trim() || fallbackSlug;
}

function slugFromFilename(filename: string): string {
  return filename
    .replace(/\.md$/i, '')
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

/**
 * Loads optional custom commands, read-only status files, and operational knowledge guides
 * from HESTIACP_OVERLAY_DIR with strict symlink, permission, and realpath containment checks.
 */
export function loadOverlayDir(
  overlayDir: string,
  options: LoadOverlayDirOptions = {},
): OverlayConfig {
  const skipPermCheck = options.skipPosixPermissionCheck ?? false;
  const dirStat = lstatSync(overlayDir);
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
    throw new Error(`HESTIACP_OVERLAY_DIR must be a regular non-symlink directory.`);
  }
  assertPosixPermissions(
    dirStat.mode,
    0o022,
    `HESTIACP_OVERLAY_DIR permissions are too open (${(dirStat.mode & 0o777).toString(8)}). Remove group/world write bits.`,
    skipPermCheck,
  );
  const rootReal = realpathSync(overlayDir);

  let commands: OverlayCommandDefinition[] = [];
  const commandsRaw = readContainedFile(
    rootReal,
    path.join(rootReal, 'commands.json'),
    MAX_OVERLAY_JSON_BYTES,
    skipPermCheck,
  );
  if (commandsRaw !== undefined) {
    const parsed = z.array(OverlayCommandSchema).max(MAX_OVERLAY_COMMANDS).parse(safeJsonParse(commandsRaw));
    const seen = new Set<string>();
    for (const cmd of parsed) {
      assertSafeOverlayCommandDefinition(cmd);
      if (seen.has(cmd.name)) {
        throw new Error(`Duplicate overlay command name: ${cmd.name}`);
      }
      seen.add(cmd.name);
    }
    commands = parsed;
  }

  let statusFiles: OverlayStatusFileDefinition[] = [];
  const statusRaw = readContainedFile(
    rootReal,
    path.join(rootReal, 'status-files.json'),
    MAX_OVERLAY_JSON_BYTES,
    skipPermCheck,
  );
  if (statusRaw !== undefined) {
    const parsed = z
      .array(OverlayStatusFileSchema)
      .max(MAX_OVERLAY_STATUS_FILES)
      .parse(safeJsonParse(statusRaw));
    const seen = new Set<string>();
    for (const entry of parsed) {
      if (seen.has(entry.name)) {
        throw new Error(`Duplicate overlay status file name: ${entry.name}`);
      }
      seen.add(entry.name);
    }
    statusFiles = parsed;
  }

  const guides: OverlayGuideEntry[] = [];
  const knowledgeDir = path.join(rootReal, 'knowledge');
  let knowledgeStat;
  try {
    knowledgeStat = lstatSync(knowledgeDir);
  } catch {
    knowledgeStat = undefined;
  }

  if (knowledgeStat) {
    if (knowledgeStat.isSymbolicLink() || !knowledgeStat.isDirectory()) {
      throw new Error('Overlay knowledge/ must be a regular non-symlink directory.');
    }
    assertPosixPermissions(
      knowledgeStat.mode,
      0o022,
      `Overlay knowledge/ directory permissions are too open (${(knowledgeStat.mode & 0o777).toString(8)}). Remove group/world write bits.`,
      skipPermCheck,
    );
    const knowledgeReal = realpathSync(knowledgeDir);
    if (!isPathContainedInRoot(rootReal, knowledgeReal)) {
      throw new Error('Overlay knowledge/ directory escapes overlay root.');
    }

    const mdFiles = readdirSync(knowledgeReal)
      .filter((name) => name.toLowerCase().endsWith('.md'))
      .sort((a, b) => a.localeCompare(b));

    if (mdFiles.length > MAX_OVERLAY_GUIDES) {
      throw new Error(`Overlay knowledge/ exceeds max ${MAX_OVERLAY_GUIDES} guides.`);
    }

    const seenTopics = new Set<string>();
    for (const filename of mdFiles) {
      const content = readContainedFile(
        knowledgeReal,
        path.join(knowledgeReal, filename),
        MAX_OVERLAY_GUIDE_BYTES,
        skipPermCheck,
      );
      if (content === undefined) {
        continue;
      }
      const topic = `overlay-${slugFromFilename(filename)}`;
      if (seenTopics.has(topic)) {
        throw new Error(`Duplicate overlay guide topic: ${topic}`);
      }
      seenTopics.add(topic);
      guides.push({
        topic,
        title: extractTitle(content, topic),
        filename,
        content,
      });
    }
  }

  return {
    rootDir: rootReal,
    commands,
    statusFiles,
    guides,
  };
}
