import { ResourceNotFoundError, ResourceTemplate, type McpServer } from '@modelcontextprotocol/server';
import { getCatalogStats } from '../catalog/query.js';
import type { TargetRegistry } from '../config/target-registry.js';
import { TOOLSET_NAMES } from '../config/toolsets.js';
import type { KnowledgeRepository } from '../knowledge/loader.js';
import type { HestiaExecutor } from '../tools/executor.js';

export const STATIC_RESOURCE_COUNT = 19;

const MAX_COMPLETION_ITEMS = 100;
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;

/**
 * Registers MCP Resources for server capabilities, audit events, targets, and 3-layer HestiaCP knowledge guides.
 */
export function registerResources(
  server: McpServer,
  registry: TargetRegistry,
  knowledge: KnowledgeRepository,
  executor?: HestiaExecutor,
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

  server.registerResource(
    'hestia-audit-recent',
    'hestia://audit/recent',
    {
      title: 'Recent HestiaCP Audit Events',
      description:
        'Recent redacted HestiaCP MCP execution and policy decision audit events from the in-memory ring buffer.',
      mimeType: 'application/json',
    },
    async (uri) => {
      const events = executor?.getRecentAuditEvents(50) ?? [];
      const payload = {
        ok: true,
        count: events.length,
        events,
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

  server.registerResource(
    'hestia-targets',
    'hestia://targets',
    {
      title: 'Configured HestiaCP Targets & Toolsets',
      description:
        'Redacted HestiaCP target server summaries, enabled toolsets, and audit log persistence status.',
      mimeType: 'application/json',
    },
    async (uri) => {
      const enabledSet = registry.getEnabledToolsets();
      const enabledToolsets = TOOLSET_NAMES.filter((name) => enabledSet.has(name));
      const payload = {
        ok: true,
        defaultTargetId: registry.getDefaultTargetId(),
        enabledToolsets,
        auditLogEnabled: Boolean(registry.getAuditLogPath()),
        targets: registry.listRedactedSummaries(),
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
    complete: {
      topic: (value: string) => {
        if (CONTROL_CHAR_REGEX.test(value)) {
          return [];
        }
        const prefix = value.trim().toLowerCase();
        return knowledge
          .listSummaries()
          .map((guide) => guide.topic)
          .filter((topic) => topic.toLowerCase().startsWith(prefix))
          .slice(0, MAX_COMPLETION_ITEMS);
      },
    },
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
