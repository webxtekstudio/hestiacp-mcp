import { createHash } from 'node:crypto';
import { mkdirSync, readdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { getAllCommands } from '../src/catalog/query.js';
import { readSafeLocalFile } from '../src/config/safe-fs.js';
import { KNOWN_TOOLKIT_SCRIPTS } from '../src/tools/useful-tools/catalog.js';
import { safeJsonParse } from '../src/transport/api-transport.js';

export interface KnowledgeManifestEntry {
  readonly topic: string;
  readonly title: string;
  readonly filename: string;
  readonly scope: 'core' | 'toolkit';
  readonly verifiedHestia: string;
  readonly requiredScripts: readonly string[];
  readonly sha256: string;
}

export interface KnowledgeManifest {
  readonly schemaVersion: 1;
  readonly verifiedHestiaVersion: string;
  readonly entries: readonly KnowledgeManifestEntry[];
}

const METADATA_LINE_REGEX =
  /^<!--\s*hestiacp-knowledge:\s*scope=(core|toolkit)\s+verified_hestia=([0-9]+\.[0-9]+\.[0-9]+)\s*-->$/;
const V_CMD_REGEX = /\bv-[a-z][a-z0-9-]+\b/g;
const FORBIDDEN_EM_DASH = '\u2014';

function parseCliFlag(argv: readonly string[], flag: string): string | undefined {
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === flag && argv[i + 1]) {
      return argv[i + 1];
    }
    if (argv[i]?.startsWith(`${flag}=`)) {
      return argv[i]!.slice(flag.length + 1);
    }
  }
  return undefined;
}

function sha256(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

function normalizeText(raw: string): string {
  // Normalize CRLF -> LF and replace any stray U+2014 em-dash with ASCII punctuation.
  return raw
    .replace(/\r\n/g, '\n')
    .replaceAll(` ${FORBIDDEN_EM_DASH} `, ' - ')
    .replaceAll(FORBIDDEN_EM_DASH, '-');
}

function extractTitle(markdown: string, fallback: string): string {
  const match = markdown.match(/^#\s+(.+)$/m);
  return match?.[1]?.trim() || fallback;
}

function buildValidCommandSet(): Set<string> {
  const valid = new Set<string>(getAllCommands().map((cmd) => cmd.name));
  for (const script of KNOWN_TOOLKIT_SCRIPTS) {
    valid.add(script);
  }
  return valid;
}

function validateMarkdown(
  filename: string,
  content: string,
  validCommands: Set<string>,
): void {
  if (content.includes(FORBIDDEN_EM_DASH)) {
    throw new Error(`${filename}: contains forbidden U+2014 em-dash.`);
  }

  const unknownCommands = new Set<string>();
  const matches = content.match(V_CMD_REGEX) ?? [];
  for (const cmd of matches) {
    // Allow documented wildcard patterns such as v-list-* or v-backup-*? Those don't match [a-z0-9-]+ anyway,
    // except prefix before '*' if hyphenated; ignore known template prefixes ending in '-'
    if (!validCommands.has(cmd)) {
      unknownCommands.add(cmd);
    }
  }

  if (unknownCommands.size > 0) {
    throw new Error(
      `${filename}: references unknown HestiaCP/toolkit command(s): ${[...unknownCommands].join(', ')}`,
    );
  }
}

function runSync(sourceDir: string, targetDir: string): void {
  const validCommands = buildValidCommandSet();
  const files = readdirSync(sourceDir)
    .filter((name) => name.toLowerCase().endsWith('.md'))
    .sort((a, b) => a.localeCompare(b));

  if (files.length === 0) {
    throw new Error(`No markdown files found in ${sourceDir}`);
  }

  mkdirSync(targetDir, { recursive: true });
  const entries: KnowledgeManifestEntry[] = [];

  for (const filename of files) {
    const raw = readFileSync(path.join(sourceDir, filename), 'utf8');
    const normalized = normalizeText(raw);
    validateMarkdown(filename, normalized, validCommands);

    const lines = normalized.split('\n');
    const metaMatch = lines[0]?.trim().match(METADATA_LINE_REGEX);
    const scope: 'core' | 'toolkit' =
      metaMatch?.[1] === 'toolkit' ? 'toolkit' : 'core';
    const verifiedHestia = metaMatch?.[2] ?? '1.10.10';

    const topic = filename.replace(/\.md$/i, '').toLowerCase();
    const title = extractTitle(normalized, topic);
    const requiredScripts =
      scope === 'toolkit'
        ? KNOWN_TOOLKIT_SCRIPTS.filter((s) => normalized.includes(s))
        : [];

    writeFileSync(path.join(targetDir, filename), normalized, 'utf8');
    entries.push({
      topic,
      title,
      filename,
      scope,
      verifiedHestia,
      requiredScripts,
      sha256: sha256(normalized),
    });
  }

  const manifest: KnowledgeManifest = {
    schemaVersion: 1,
    verifiedHestiaVersion: '1.10.10',
    entries,
  };

  writeFileSync(
    path.join(targetDir, 'manifest.json'),
    `${JSON.stringify(manifest, null, 2)}\n`,
    'utf8',
  );

  process.stdout.write(
    `Synced ${entries.length} knowledge guides to ${targetDir} (core=${entries.filter((e) => e.scope === 'core').length}, toolkit=${entries.filter((e) => e.scope === 'toolkit').length}).\n`,
  );
}

function runCheck(targetDir: string): void {
  const validCommands = buildValidCommandSet();
  const rootReal = realpathSync(targetDir);
  const manifestRaw = readSafeLocalFile(path.join(rootReal, 'manifest.json'), {
    maxBytes: 524_288,
    rootReal,
    label: 'knowledge/manifest.json',
  });
  const manifest = safeJsonParse(manifestRaw) as KnowledgeManifest;

  if (manifest.schemaVersion !== 1 || !Array.isArray(manifest.entries) || manifest.entries.length === 0) {
    throw new Error('Invalid or empty knowledge/manifest.json.');
  }

  for (const entry of manifest.entries) {
    const filePath = path.join(rootReal, entry.filename);
    const content = readSafeLocalFile(filePath, {
      maxBytes: 262_144,
      rootReal,
      label: `knowledge/${entry.filename}`,
    });
    const normalized = content.replace(/\r\n/g, '\n');
    if (sha256(normalized) !== entry.sha256) {
      throw new Error(`Checksum mismatch in knowledge/${entry.filename}. Re-run sync:knowledge.`);
    }
    validateMarkdown(entry.filename, normalized, validCommands);
  }

  process.stdout.write(
    `Knowledge OK: ${manifest.entries.length} bundled guides verified against HestiaCP ${manifest.verifiedHestiaVersion}.\n`,
  );
}

const argv = process.argv.slice(2);
const targetDir = path.resolve(process.cwd(), 'knowledge');

if (argv.includes('--check')) {
  runCheck(targetDir);
} else {
  const fromDir =
    parseCliFlag(argv, '--from') ?? process.env['HESTIACP_USEFUL_TOOLS_KNOWLEDGE_DIR'];
  if (!fromDir) {
    throw new Error(
      'Provide --from <knowledge-dir> (or HESTIACP_USEFUL_TOOLS_KNOWLEDGE_DIR) to sync, or pass --check to verify bundled guides.',
    );
  }
  runSync(path.resolve(fromDir), targetDir);
}
