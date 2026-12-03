export const TOOLSET_NAMES = [
  'core',
  'diagnostics',
  'forensics',
  'serverops',
  'host',
  'toolkit',
  'upgrade',
  'knowledge',
  'overlay',
  'mutations',
] as const;

export type ToolsetName = (typeof TOOLSET_NAMES)[number];

export const TOOLSET_PRESETS: Readonly<
  Record<'all' | 'minimal' | 'ops', readonly ToolsetName[]>
> = {
  all: TOOLSET_NAMES,
  minimal: ['core', 'knowledge'],
  ops: ['core', 'diagnostics', 'forensics', 'serverops', 'host', 'upgrade', 'knowledge'],
};

const VALID_TOOLSET_SET = new Set<string>(TOOLSET_NAMES);

/**
 * Parses HESTIACP_TOOLSETS into a deduplicated set of enabled toolset names.
 * Supports presets ('all', 'minimal', 'ops') or a comma-separated list of toolset names.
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

  const parts = normalized.split(',').map((part) => part.trim());
  const selected = new Set<ToolsetName>();

  for (const part of parts) {
    if (part.length === 0) {
      throw new Error(
        `Invalid empty entry in HESTIACP_TOOLSETS ("${raw}"). Valid toolsets: ${TOOLSET_NAMES.join(', ')} (or presets: all, minimal, ops).`,
      );
    }
    if (!VALID_TOOLSET_SET.has(part)) {
      throw new Error(
        `Unknown toolset "${part}" in HESTIACP_TOOLSETS. Valid toolsets: ${TOOLSET_NAMES.join(', ')} (or presets: all, minimal, ops).`,
      );
    }
    selected.add(part as ToolsetName);
  }

  return selected;
}
