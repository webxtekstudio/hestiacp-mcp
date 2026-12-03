import type { HestiaTransport } from '../../transport/types.js';
import { KNOWN_TOOLKIT_SCRIPTS, type ToolkitScriptName } from './catalog.js';

export interface ToolkitHoldState {
  readonly held: boolean;
  readonly heldVersion?: string;
  readonly supportedVersion?: string;
  readonly heldAt?: string;
  readonly raw?: string;
}

export interface ToolkitDetectionResult {
  readonly targetId: string;
  readonly detectionMode: 'ssh-full' | 'api-limited';
  readonly hestiaVersion: string | null;
  readonly installedScripts: readonly ToolkitScriptName[];
  readonly missingScripts: readonly ToolkitScriptName[];
  readonly allRemoteBinaries: readonly string[];
  readonly aptHeldPackages: readonly string[];
  readonly toolkitHoldState: ToolkitHoldState;
  readonly note?: string;
}

function parseKeyValueLines(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of raw.split(/\r?\n/)) {
    const idx = line.indexOf('=');
    if (idx <= 0) continue;
    const key = line.slice(0, idx).trim();
    const val = line.slice(idx + 1).trim();
    if (key.length > 0 && val.length > 0) {
      out[key] = val;
    }
  }
  return out;
}

/**
 * Detects installed companion scripts, HestiaCP version, and version-hold state
 * on a target, degrading cleanly in REST API mode.
 */
export async function detectToolkitCapabilities(options: {
  readonly targetId: string;
  readonly transport: HestiaTransport;
  readonly detectedVersion: string | null;
  readonly timeoutMs: number;
}): Promise<ToolkitDetectionResult> {
  const { targetId, transport, detectedVersion, timeoutMs } = options;

  if (transport.kind !== 'ssh' || !transport.runStaticHealthCheck) {
    return {
      targetId,
      detectionMode: 'api-limited',
      hestiaVersion: detectedVersion,
      installedScripts: [],
      missingScripts: [...KNOWN_TOOLKIT_SCRIPTS],
      allRemoteBinaries: [],
      aptHeldPackages: [],
      toolkitHoldState: { held: false },
      note: 'REST API transport cannot enumerate /usr/local/hestia/bin or execute non-core companion scripts. Configure SSH transport for full companion script detection and upgrade verification.',
    };
  }

  const [binResult, aptHoldResult, versionHoldResult] = await Promise.all([
    transport.runStaticHealthCheck({
      targetId,
      checkId: 'hestia_bin_list',
      timeoutMs,
      maxOutputBytes: 131_072,
    }),
    transport.runStaticHealthCheck({
      targetId,
      checkId: 'toolkit_hold_state',
      timeoutMs,
      maxOutputBytes: 16_384,
    }),
    transport.runStaticHealthCheck({
      targetId,
      checkId: 'toolkit_version_hold',
      timeoutMs,
      maxOutputBytes: 4_096,
    }),
  ]);

  const allRemoteBinaries = binResult.ok
    ? binResult.stdout
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => line.startsWith('v-'))
    : [];
  const binSet = new Set(allRemoteBinaries);

  const installedScripts = KNOWN_TOOLKIT_SCRIPTS.filter((name) => binSet.has(name));
  const missingScripts = KNOWN_TOOLKIT_SCRIPTS.filter((name) => !binSet.has(name));

  const aptHeldPackages = aptHoldResult.ok
    ? aptHoldResult.stdout
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => line.length > 0)
    : [];

  const holdKv = versionHoldResult.ok ? parseKeyValueLines(versionHoldResult.stdout) : {};
  const held = Boolean(holdKv['held_version']);
  const toolkitHoldState: ToolkitHoldState = held
    ? {
        held: true,
        heldVersion: holdKv['held_version'],
        ...(holdKv['supported_version'] ? { supportedVersion: holdKv['supported_version'] } : {}),
        ...(holdKv['held_at'] ? { heldAt: holdKv['held_at'] } : {}),
        raw: versionHoldResult.stdout.trim(),
      }
    : { held: false };

  return {
    targetId,
    detectionMode: 'ssh-full',
    hestiaVersion: detectedVersion,
    installedScripts,
    missingScripts,
    allRemoteBinaries,
    aptHeldPackages,
    toolkitHoldState,
  };
}
