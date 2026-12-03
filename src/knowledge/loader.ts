import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import type { OverlayConfig } from '../config/overlay.js';
import { readSafeLocalFile } from '../config/safe-fs.js';
import { safeJsonParse } from '../transport/api-transport.js';

const MAX_MANIFEST_BYTES = 524_288;
const MAX_GUIDE_BYTES = 262_144;

export type KnowledgeScope = 'core' | 'toolkit' | 'overlay';

export interface KnowledgeGuideSummary {
  readonly topic: string;
  readonly title: string;
  readonly scope: KnowledgeScope;
  readonly verifiedHestia?: string;
  readonly requiredScripts: readonly string[];
  readonly availableOnTarget?: boolean;
}

export interface KnowledgeGuide extends KnowledgeGuideSummary {
  readonly content: string;
}

interface ManifestEntry {
  readonly topic: string;
  readonly title: string;
  readonly filename: string;
  readonly scope: 'core' | 'toolkit';
  readonly verifiedHestia: string;
  readonly requiredScripts: readonly string[];
  readonly sha256: string;
}

interface BundledManifest {
  readonly schemaVersion: number;
  readonly verifiedHestiaVersion: string;
  readonly entries: readonly ManifestEntry[];
}

function resolveKnowledgeDir(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  // Works from both src/knowledge/ (vitest/tsx) and dist/knowledge/ (compiled).
  return path.resolve(here, '..', '..', 'knowledge');
}

export class KnowledgeRepository {
  private readonly knowledgeDir: string;
  private readonly manifest: BundledManifest;
  private readonly overlay: OverlayConfig;

  constructor(overlay: OverlayConfig, knowledgeDir: string = resolveKnowledgeDir()) {
    this.knowledgeDir = realpathSync(knowledgeDir);
    this.overlay = overlay;
    const rawManifest = readSafeLocalFile(path.join(this.knowledgeDir, 'manifest.json'), {
      maxBytes: MAX_MANIFEST_BYTES,
      rootReal: this.knowledgeDir,
      label: 'knowledge/manifest.json',
    });
    this.manifest = safeJsonParse(rawManifest) as BundledManifest;
  }

  getVerifiedHestiaVersion(): string {
    return this.manifest.verifiedHestiaVersion;
  }

  listSummaries(options: {
    readonly scope?: KnowledgeScope;
    readonly installedScripts?: readonly string[];
  } = {}): KnowledgeGuideSummary[] {
    const installedSet = options.installedScripts ? new Set(options.installedScripts) : undefined;
    const summaries: KnowledgeGuideSummary[] = [];

    for (const entry of this.manifest.entries) {
      if (options.scope && entry.scope !== options.scope) {
        continue;
      }
      const availableOnTarget =
        entry.scope === 'core' ||
        !installedSet ||
        entry.requiredScripts.length === 0 ||
        entry.requiredScripts.some((script) => installedSet.has(script));

      summaries.push({
        topic: entry.topic,
        title: entry.title,
        scope: entry.scope,
        verifiedHestia: entry.verifiedHestia,
        requiredScripts: entry.requiredScripts,
        ...(installedSet ? { availableOnTarget } : {}),
      });
    }

    if (!options.scope || options.scope === 'overlay') {
      for (const guide of this.overlay.guides) {
        summaries.push({
          topic: guide.topic,
          title: guide.title,
          scope: 'overlay',
          requiredScripts: [],
          ...(installedSet ? { availableOnTarget: true } : {}),
        });
      }
    }

    return summaries;
  }

  getGuide(topic: string): KnowledgeGuide | undefined {
    const normalized = topic.trim().toLowerCase();
    const bundled = this.manifest.entries.find(
      (entry) => entry.topic.toLowerCase() === normalized,
    );
    if (bundled) {
      const content = readSafeLocalFile(path.join(this.knowledgeDir, bundled.filename), {
        maxBytes: MAX_GUIDE_BYTES,
        rootReal: this.knowledgeDir,
        label: `knowledge/${bundled.filename}`,
      });
      return {
        topic: bundled.topic,
        title: bundled.title,
        scope: bundled.scope,
        verifiedHestia: bundled.verifiedHestia,
        requiredScripts: bundled.requiredScripts,
        content,
      };
    }

    const overlayGuide = this.overlay.guides.find(
      (guide) => guide.topic.toLowerCase() === normalized,
    );
    if (overlayGuide) {
      return {
        topic: overlayGuide.topic,
        title: overlayGuide.title,
        scope: 'overlay',
        requiredScripts: [],
        content: overlayGuide.content,
      };
    }

    return undefined;
  }
}
