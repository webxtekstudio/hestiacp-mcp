export const TOOLSET_NAMES = [
  'core',
  'diagnostics',
  'forensics',
  'serverops',
  'host',
  'toolkit',
  'upgrade',
  'knowledge',
  'wordpress',
  'overlay',
  'mutations',
] as const;

export type ToolsetName = (typeof TOOLSET_NAMES)[number];

export const TOOLSET_PRESETS: Readonly<
  Record<'all' | 'minimal' | 'ops' | 'dynamic' | 'compact', readonly ToolsetName[]>
> = {
  all: TOOLSET_NAMES,
  minimal: ['core', 'knowledge'],
  ops: ['core', 'diagnostics', 'forensics', 'serverops', 'host', 'upgrade', 'knowledge'],
  dynamic: ['core', 'knowledge'],
  compact: [],
};

export interface ParsedToolsetConfig {
  readonly enabledToolsets: ReadonlySet<ToolsetName>;
  readonly dynamicMode: boolean;
}

const VALID_TOOLSET_SET = new Set<string>(TOOLSET_NAMES);

/**
 * Returns true when dynamic toolset loading is enabled via preset or environment toggle.
 */
export function isDynamicToolsetMode(raw?: string, envDynamic?: boolean): boolean {
  if (envDynamic === true) {
    return true;
  }
  return raw !== undefined && raw.trim().toLowerCase() === 'dynamic';
}

/**
 * Parses HESTIACP_TOOLSETS into a deduplicated set of enabled toolset names.
 * Supports presets ('all', 'minimal', 'ops', 'dynamic', 'compact') or a comma-separated list of toolset names.
 */
export function parseToolsets(raw?: string): ReadonlySet<ToolsetName> {
  if (raw === undefined || raw.trim().length === 0) {
    return new Set<ToolsetName>(TOOLSET_PRESETS.all);
  }

  const normalized = raw.trim().toLowerCase();
  if (normalized === 'all') {
    return new Set<ToolsetName>(TOOLSET_PRESETS.all);
  }
  if (normalized === 'minimal') {
    return new Set<ToolsetName>(TOOLSET_PRESETS.minimal);
  }
  if (normalized === 'ops') {
    return new Set<ToolsetName>(TOOLSET_PRESETS.ops);
  }
  if (normalized === 'dynamic') {
    return new Set<ToolsetName>(TOOLSET_PRESETS.dynamic);
  }
  if (normalized === 'compact') {
    return new Set<ToolsetName>(TOOLSET_PRESETS.compact);
  }

  const parts = normalized.split(',').map((part) => part.trim());
  const selected = new Set<ToolsetName>();

  for (const part of parts) {
    if (part.length === 0) {
      throw new Error(
        `Invalid empty entry in HESTIACP_TOOLSETS ("${raw}"). Valid toolsets: ${TOOLSET_NAMES.join(', ')} (or presets: all, minimal, ops, dynamic, compact).`,
      );
    }
    if (!VALID_TOOLSET_SET.has(part)) {
      throw new Error(
        `Unknown toolset "${part}" in HESTIACP_TOOLSETS. Valid toolsets: ${TOOLSET_NAMES.join(', ')} (or presets: all, minimal, ops, dynamic, compact).`,
      );
    }
    selected.add(part as ToolsetName);
  }

  return selected;
}

export interface ParseToolsetConfigOptions {
  readonly defaultToDynamicWhenUnset?: boolean;
}

/**
 * Parses both enabled toolsets and whether dynamic runtime toolset toggling is active.
 */
export function parseToolsetConfig(
  raw?: string,
  dynamicEnv?: boolean,
  options: ParseToolsetConfigOptions = {},
): ParsedToolsetConfig {
  const isUnset = raw === undefined || raw.trim().length === 0;
  const effectiveRaw = isUnset && options.defaultToDynamicWhenUnset ? 'dynamic' : raw;
  return {
    enabledToolsets: parseToolsets(effectiveRaw),
    dynamicMode: isDynamicToolsetMode(effectiveRaw, dynamicEnv),
  };
}
