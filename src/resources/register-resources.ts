import { ResourceNotFoundError, ResourceTemplate, type McpServer } from '@modelcontextprotocol/server';
import { getCatalogStats } from '../catalog/query.js';
import type { TargetRegistry } from '../config/target-registry.js';
import type { KnowledgeRepository } from '../knowledge/loader.js';

/**
 * Registers MCP Resources for server capabilities and 3-layer HestiaCP knowledge guides.
 */
export function registerResources(
  server: McpServer,
  registry: TargetRegistry,
  knowledge: KnowledgeRepository,
): void {
  server.registerResource(
    'hestia-capabilities',
    'hestia://capabilities',
    {
      title: 'HestiaCP MCP Server Capabilities',
      description:
        'Catalog statistics, fail-closed policy posture, redacted target summaries, and loaded overlay counts.',
      mimeType: 'application/json',
    },
    async (uri) => {
      const overlay = registry.getOverlay();
      const payload = {
        catalog: getCatalogStats(),
        defaultTargetId: registry.getDefaultTargetId(),
        defaultPolicy: registry.getDefaultPolicy(),
        effectiveCapabilities: registry.getEffectiveSurfaceCapabilities(),
        targets: registry.listRedactedSummaries(),
        overlay: {
          enabled: overlay.rootDir.length > 0,
          commands: overlay.commands.map((c) => ({ name: c.name, risk: c.risk })),
          statusFiles: overlay.statusFiles.map((s) => s.name),
          guides: overlay.guides.map((g) => g.topic),
        },
        knowledgeGuides: knowledge.listSummaries(),
      };

      return {
        contents: [
          {
            uri: uri.href,
            mimeType: 'application/json',
            text: JSON.stringify(payload, null, 2),
          },
        ],
      };
    },
  );

  const template = new ResourceTemplate('hestia://knowledge/{topic}', {
    list: async () => ({
      resources: knowledge.listSummaries().map((guide) => ({
        uri: `hestia://knowledge/${encodeURIComponent(guide.topic)}`,
        name: guide.topic,
        title: guide.title,
        description: `HestiaCP operational guide (${guide.scope} layer${guide.verifiedHestia ? `, verified ${guide.verifiedHestia}` : ''})`,
        mimeType: 'text/markdown',
      })),
    }),
  });

  server.registerResource(
    'hestia-knowledge-guide',
    template,
    {
      title: 'HestiaCP Knowledge Guide',
      description: 'Operational HestiaCP markdown guides across core, toolkit, and overlay layers.',
      mimeType: 'text/markdown',
    },
    async (uri, variables) => {
      const rawTopic = variables['topic'];
      const topic = Array.isArray(rawTopic) ? rawTopic[0] : rawTopic;
      let decoded = '';
      if (topic) {
        try {
          decoded = decodeURIComponent(topic);
        } catch {
          throw new ResourceNotFoundError(uri.href);
        }
      }
      const guide = decoded ? knowledge.getGuide(decoded) : undefined;

      if (!guide) {
        throw new ResourceNotFoundError(uri.href);
      }

      return {
        contents: [
          {
            uri: uri.href,
            mimeType: 'text/markdown',
            text: guide.content,
          },
        ],
      };
    },
  );
}
