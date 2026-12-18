import { redactText } from '../../security/redact.js';
import type { HestiaTransport } from '../../transport/types.js';
import { KNOWN_TOOLKIT_SCRIPTS, type ToolkitScriptName } from './catalog.js';

const DETECTION_CACHE_TTL_MS = 30_000;

interface CachedDetectionEntry {
  readonly expiresAt: number;
  readonly promise: Promise<ToolkitDetectionResult>;
}

const detectionCache = new WeakMap<HestiaTransport, Map<string, CachedDetectionEntry>>();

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
  readonly toolkitRepoPath?: string;
  readonly toolkitGitHead?: string;
  readonly hasToolkitManifest?: boolean;
  readonly cronFilePresent?: boolean;
  readonly installedHooks?: readonly string[];
  readonly systemReportNoEmailSupported?: boolean;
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
  readonly secrets?: readonly string[];
}): Promise<ToolkitDetectionResult> {
  const { targetId, transport, detectedVersion, timeoutMs, secrets = [] } = options;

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

  let targetCache = detectionCache.get(transport);
  if (!targetCache) {
    targetCache = new Map();
    detectionCache.set(transport, targetCache);
  }
  const cacheKey = `${targetId}:${detectedVersion ?? ''}`;
  const now = Date.now();
  const cached = targetCache.get(cacheKey);
  if (cached && cached.expiresAt > now) {
    return cached.promise;
  }

  const runDetection = async (): Promise<ToolkitDetectionResult> => {
    // Run the first probe before the remaining two to avoid bursting SSH MaxStartups.
    const binResult = await transport.runStaticHealthCheck!({
      targetId,
      checkId: 'hestia_bin_list',
      timeoutMs,
      maxOutputBytes: 131_072,
    });
    const [aptHoldResult, versionHoldResult, checkoutStateResult] = await Promise.all([
      transport.runStaticHealthCheck!({
        targetId,
        checkId: 'toolkit_hold_state',
        timeoutMs,
        maxOutputBytes: 16_384,
      }),
      transport.runStaticHealthCheck!({
        targetId,
        checkId: 'toolkit_version_hold',
        timeoutMs,
        maxOutputBytes: 4_096,
      }),
      transport
        .runStaticHealthCheck!({
          targetId,
          checkId: 'toolkit_checkout_state',
          timeoutMs,
          maxOutputBytes: 4_096,
        })
        .catch(() => undefined),
    ]);

    const allRemoteBinaries = binResult.ok
      ? binResult.stdout
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter((line) => line.startsWith('v-') && !line.endsWith('.original') && !line.endsWith('.d'))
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
          raw: redactText(versionHoldResult.stdout.trim(), secrets),
        }
      : { held: false };

    const checkoutKv =
      checkoutStateResult && checkoutStateResult.ok
        ? parseKeyValueLines(redactText(checkoutStateResult.stdout, secrets))
        : {};
    const hasCheckoutTelemetry =
      'TOOLKIT_REPO_PATH' in checkoutKv ||
      'HAS_TOOLKIT_MANIFEST' in checkoutKv ||
      'CRON_FILE_PRESENT' in checkoutKv ||
      'INSTALLED_HOOKS' in checkoutKv;
    const rawRepoPath = checkoutKv['TOOLKIT_REPO_PATH'];
    const toolkitRepoPath =
      rawRepoPath && rawRepoPath !== 'none' ? rawRepoPath : undefined;
    const rawGitHead = checkoutKv['TOOLKIT_GIT_HEAD'];
    const toolkitGitHead =
      rawGitHead && rawGitHead !== 'none' ? rawGitHead : undefined;
    const hasToolkitManifest = hasCheckoutTelemetry
      ? checkoutKv['HAS_TOOLKIT_MANIFEST'] === 'yes'
      : undefined;
    const cronFilePresent = hasCheckoutTelemetry
      ? checkoutKv['CRON_FILE_PRESENT'] === 'yes'
      : undefined;
    const rawHooks = checkoutKv['INSTALLED_HOOKS'];
    const installedHooks = hasCheckoutTelemetry
      ? rawHooks && rawHooks !== 'none'
        ? rawHooks
            .split(',')
            .map((h) => h.trim())
            .filter((h) => h.length > 0)
        : []
      : undefined;
    const rawSysrepSupport = checkoutKv['SYSTEM_REPORT_NO_EMAIL_SUPPORT'];
    const systemReportNoEmailSupported =
      rawSysrepSupport === 'yes' ? true : rawSysrepSupport === 'no' ? false : undefined;

    return {
      targetId,
      detectionMode: 'ssh-full',
      hestiaVersion: detectedVersion,
      installedScripts,
      missingScripts,
      allRemoteBinaries,
      aptHeldPackages,
      toolkitHoldState,
      ...(toolkitRepoPath !== undefined ? { toolkitRepoPath } : {}),
      ...(toolkitGitHead !== undefined ? { toolkitGitHead } : {}),
      ...(hasToolkitManifest !== undefined ? { hasToolkitManifest } : {}),
      ...(cronFilePresent !== undefined ? { cronFilePresent } : {}),
      ...(installedHooks !== undefined ? { installedHooks } : {}),
      ...(systemReportNoEmailSupported !== undefined
        ? { systemReportNoEmailSupported }
        : {}),
    };
  };

  const promise = runDetection().catch((error) => {
    targetCache?.delete(cacheKey);
    throw error;
  });
  targetCache.set(cacheKey, {
    expiresAt: now + DETECTION_CACHE_TTL_MS,
    promise,
  });
  return promise;
}
