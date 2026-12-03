import { lstatSync, readdirSync, readFileSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import { RISK_CLASSES } from '../catalog/types.js';
import { safeJsonParse } from '../transport/api-transport.js';

const MAX_OVERLAY_COMMANDS = 64;
const MAX_OVERLAY_STATUS_FILES = 32;
const MAX_OVERLAY_GUIDES = 32;
const MAX_OVERLAY_JSON_BYTES = 131_072;
const MAX_OVERLAY_GUIDE_BYTES = 131_072;

const OVERLAY_NAME_REGEX = /^[a-z0-9][a-z0-9_-]{1,63}$/;
const OVERLAY_ABS_PATH_REGEX = /^\/[a-zA-Z0-9._/-]+$/;
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;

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
  .max(1024)
  .refine((val) => !CONTROL_CHAR_REGEX.test(val), {
    message: 'Control characters are forbidden in fixedArgs.',
  });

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

function isContainedInRoot(rootReal: string, targetReal: string): boolean {
  const normalizedRoot = rootReal.endsWith(path.sep) ? rootReal : `${rootReal}${path.sep}`;
  return targetReal === rootReal || targetReal.startsWith(normalizedRoot);
}

function readContainedFile(
  rootReal: string,
  candidatePath: string,
  maxBytes: number,
): string | undefined {
  let lstat;
  try {
    lstat = lstatSync(candidatePath);
  } catch {
    return undefined;
  }

  if (lstat.isSymbolicLink() || !lstat.isFile()) {
    throw new Error(`Overlay path must be a regular non-symlink file: ${path.basename(candidatePath)}`);
  }
  if (lstat.size > maxBytes) {
    throw new Error(`Overlay file exceeds max size (${maxBytes} bytes): ${path.basename(candidatePath)}`);
  }

  const resolvedReal = realpathSync(candidatePath);
  if (!isContainedInRoot(rootReal, resolvedReal)) {
    throw new Error(`Overlay file escapes overlay root: ${path.basename(candidatePath)}`);
  }

  return readFileSync(resolvedReal, 'utf8');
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
 * from HESTIACP_OVERLAY_DIR with strict symlink and realpath containment checks.
 */
export function loadOverlayDir(overlayDir: string): OverlayConfig {
  const dirStat = lstatSync(overlayDir);
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
    throw new Error(`HESTIACP_OVERLAY_DIR must be a regular non-symlink directory.`);
  }
  const rootReal = realpathSync(overlayDir);

  let commands: OverlayCommandDefinition[] = [];
  const commandsRaw = readContainedFile(
    rootReal,
    path.join(rootReal, 'commands.json'),
    MAX_OVERLAY_JSON_BYTES,
  );
  if (commandsRaw !== undefined) {
    const parsed = z.array(OverlayCommandSchema).max(MAX_OVERLAY_COMMANDS).parse(safeJsonParse(commandsRaw));
    const seen = new Set<string>();
    for (const cmd of parsed) {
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
    const knowledgeReal = realpathSync(knowledgeDir);
    if (!isContainedInRoot(rootReal, knowledgeReal)) {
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
