import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  BLOCKED_COMMANDS,
  COMMAND_OVERRIDES,
  classifyDomain,
  classifyRisk,
  inferArgType,
  isLongRunningCommand,
} from '../src/catalog/overrides.js';
import type { ArgSpec, CommandCatalog, CommandSpec } from '../src/catalog/types.js';

export interface GeneratorCliOptions {
  hestiaRoot: string;
  outPath: string;
}

export function resolveHestiaRoot(argv: readonly string[]): string {
  const flagIndex = argv.indexOf('--hestia-root');
  if (flagIndex !== -1) {
    const value = argv[flagIndex + 1];
    if (!value || value.startsWith('--')) {
      throw new Error('Missing value for --hestia-root');
    }
    return path.resolve(value);
  }
  const envRoot = process.env['HESTIACP_UPSTREAM_ROOT'];
  if (envRoot && envRoot.trim().length > 0) {
    return path.resolve(envRoot.trim());
  }
  throw new Error(
    'Missing HestiaCP source root. Pass --hestia-root <path> or set HESTIACP_UPSTREAM_ROOT.',
  );
}

export function extractHestiaVersion(hestiaRoot: string): string {
  const changelogPath = path.join(hestiaRoot, 'CHANGELOG.md');
  if (existsSync(changelogPath)) {
    const content = readFileSync(changelogPath, 'utf8');
    const match = content.match(/^## \[([0-9]+\.[0-9]+\.[0-9]+)\]/m);
    if (match?.[1]) {
      return match[1];
    }
  }
  const controlPath = path.join(hestiaRoot, 'install/deb/packages/hestia/DEBIAN/control');
  if (existsSync(controlPath)) {
    const content = readFileSync(controlPath, 'utf8');
    const match = content.match(/^Version:\s*([0-9]+\.[0-9]+\.[0-9]+)/m);
    if (match?.[1]) {
      return match[1];
    }
  }
  throw new Error(`Unable to determine HestiaCP version from ${hestiaRoot}`);
}

export function parseOptionsString(
  commandName: string,
  rawOptions: string,
): { args: ArgSpec[]; minArgs: number; maxArgs: number | null } {
  const trimmed = rawOptions.replace(/[ \t]+#$/, '').trim();
  if (!trimmed || /^\[?none\]?$/i.test(trimmed)) {
    return { args: [], minArgs: 0, maxArgs: 0 };
  }

  const normalized = trimmed.replace(/\[([a-zA-Z0-9_]+)\s+\.\.\.\]/g, '[$1...]');
  const tokens = normalized.split(/\s+/).filter(Boolean);
  const override = Object.hasOwn(COMMAND_OVERRIDES, commandName)
    ? COMMAND_OVERRIDES[commandName]
    : undefined;

  const args: ArgSpec[] = tokens.map((token, idx) => {
    const position = idx + 1;
    const isBracketed = token.startsWith('[') && token.endsWith(']');
    const required = !isBracketed;
    const unwrapped = token.replace(/^\[/, '').replace(/\]$/, '');
    const variadic = unwrapped.endsWith('...');
    const cleanName = unwrapped.replace(/\.\.\.$/, '').trim();

    const typeOverride =
      override?.argPositionTypeOverrides?.[position] ??
      override?.argTypeOverrides?.[cleanName] ??
      override?.argTypeOverrides?.[cleanName.toUpperCase()];

    const type = typeOverride ?? inferArgType(cleanName);

    return {
      name: cleanName,
      position,
      required,
      ...(variadic ? { variadic: true } : {}),
      type,
    };
  });

  const minArgs = args.filter((arg) => arg.required).length;
  const maxArgs = args.some((arg) => arg.variadic) ? null : args.length;

  return { args, minArgs, maxArgs };
}

export function buildCatalogFromRoot(hestiaRoot: string, generatedAt: string): CommandCatalog {
  const binDir = path.join(hestiaRoot, 'bin');
  if (!existsSync(binDir)) {
    throw new Error(`HestiaCP bin directory not found: ${binDir}`);
  }

  const verifiedHestiaVersion = extractHestiaVersion(hestiaRoot);
  const scriptNames = readdirSync(binDir)
    .filter((entry) => entry.startsWith('v-'))
    .sort((a, b) => a.localeCompare(b));

  const commands: CommandSpec[] = scriptNames.map((name) => {
    const filePath = path.join(binDir, name);
    const content = readFileSync(filePath, 'utf8');
    const headLines = content.split(/\r?\n/).slice(0, 35);

    let parsedInfo = '';
    let parsedOptions = '';

    for (const line of headLines) {
      const infoMatch = line.match(/^(?:#|\/\/#)[ \t]*info:[ \t]*(.*)$/);
      if (infoMatch && !parsedInfo) {
        parsedInfo = (infoMatch[1] ?? '').trim();
      }
      const optMatch = line.match(/^(?:#|\/\/#)[ \t]*options:[ \t]*(.*)$/);
      if (optMatch && !parsedOptions) {
        parsedOptions = (optMatch[1] ?? '').trim();
      }
    }

    const override = Object.hasOwn(COMMAND_OVERRIDES, name) ? COMMAND_OVERRIDES[name] : undefined;
    const summary = override?.summary ?? parsedInfo;
    const rawOptions = override?.rawOptions ?? (parsedOptions || 'NONE');

    if (!summary) {
      throw new Error(`Missing # info: header and override summary for ${name}`);
    }

    const { args, minArgs, maxArgs } = parseOptionsString(name, rawOptions);
    const domain = classifyDomain(name);
    const risk = classifyRisk(name);
    const supportsJson =
      override?.supportsJson ?? args.some((arg) => arg.type === 'format');
    const longRunning = isLongRunningCommand(name);
    const blockedReason =
      risk === 'blocked'
        ? (override?.blockedReason ?? BLOCKED_COMMANDS[name] ?? 'Blocked by security policy.')
        : undefined;

    return {
      name,
      domain,
      risk,
      summary,
      rawOptions,
      args,
      minArgs,
      maxArgs,
      supportsJson,
      longRunning,
      ...(blockedReason ? { blockedReason } : {}),
      ...(override?.notes ? { notes: override.notes } : {}),
    };
  });

  return {
    metadata: {
      verifiedHestiaVersion,
      generatedAt,
      commandCount: commands.length,
    },
    commands,
  };
}

export function renderCatalogModule(catalog: CommandCatalog): string {
  const jsonPayload = JSON.stringify(catalog, null, 2);
  return [
    '// This file is auto-generated by scripts/generate-catalog.ts.',
    '// Do not edit manually; run `npm run generate:catalog -- --hestia-root <path>`.',
    '',
    "import type { CommandCatalog } from './types.js';",
    '',
    `export const GENERATED_CATALOG: CommandCatalog = ${jsonPayload} as const;`,
    '',
  ].join('\n');
}

function main(): void {
  const hestiaRoot = resolveHestiaRoot(process.argv.slice(2));
  const scriptDir = path.dirname(fileURLToPath(import.meta.url));
  const outPath = path.resolve(scriptDir, '../src/catalog/generated-catalog.ts');
  const catalog = buildCatalogFromRoot(hestiaRoot, new Date().toISOString());
  const output = renderCatalogModule(catalog);
  writeFileSync(outPath, output, 'utf8');
  console.log(
    `Generated ${catalog.metadata.commandCount} commands for HestiaCP ${catalog.metadata.verifiedHestiaVersion} -> ${outPath}`,
  );
}

const isEntrypoint =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isEntrypoint) {
  main();
}
