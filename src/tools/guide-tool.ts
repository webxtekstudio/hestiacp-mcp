import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import type { KnowledgeRepository } from '../knowledge/loader.js';
import { TOOL_OUTPUT_SCHEMAS } from '../protocol/output-schemas.js';
import type { HestiaExecutor } from './executor.js';
import { detectToolkitCapabilities } from './useful-tools/detect.js';

const GUIDE_READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

export const GUIDE_TOOL_COUNT = 1;

/**
 * Registers the hestia_get_guide tool for adaptive 3-layer operational guidance
 * (core HestiaCP, companion toolkit when detected, and optional admin overlay).
 */
export function registerGuideTool(
  server: McpServer,
  knowledge: KnowledgeRepository,
  executor: HestiaExecutor,
): void {
  server.registerTool(
    'hestia_get_guide',
    {
      title: 'Get HestiaCP Operational Guide',
      description:
        'List or retrieve operational HestiaCP troubleshooting and reference guides across core HestiaCP, companion toolkit, and custom overlay layers, annotated with target availability and version drift warnings.',
      inputSchema: z.object({
        topic: z
          .string()
          .min(1)
          .max(120)
          .optional()
          .describe('Guide topic slug (omit to list all available guides).'),
        scope: z
          .enum(['core', 'toolkit', 'overlay'])
          .optional()
          .describe('Optional layer filter when listing guides.'),
        targetId: z
          .string()
          .min(1)
          .max(64)
          .optional()
          .describe('Optional target ID to check installed toolkit scripts and HestiaCP version drift.'),
      }),
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_get_guide,
      annotations: GUIDE_READ_ANNOTATIONS,
    },
    async ({ topic, scope, targetId }) => {
      let installedScripts: readonly string[] | undefined;
      let detectedVersion: string | null = null;
      let versionDriftWarning: string | undefined;

      if (targetId !== undefined) {
        const resolved = await executor.resolveTargetTransport(targetId, 'hestia_get_guide');
        if (resolved.ok) {
          detectedVersion = resolved.detectedVersion;
          versionDriftWarning = resolved.versionDriftWarning;
          try {
            const detection = await detectToolkitCapabilities({
              targetId: resolved.target.id,
              transport: resolved.transport,
              detectedVersion: resolved.detectedVersion,
              timeoutMs: resolved.target.policy.timeoutMs,
              secrets: resolved.secrets,
            });
            if (detection.detectionMode === 'ssh-full') {
              installedScripts = detection.installedScripts;
            }
          } catch {
            // Degrade gracefully when optional target capability probing fails.
          }
        }
      }

      if (!topic || topic.trim().length === 0) {
        const guides = knowledge.listSummaries({ scope, installedScripts });
        const lines = [
          `Available HestiaCP Guides (${guides.length}, verified for ${knowledge.getVerifiedHestiaVersion()}):`,
          ...(versionDriftWarning ? [`[VERSION DRIFT WARNING] ${versionDriftWarning}`] : []),
          ...guides.map(
            (g) =>
              `- ${g.topic} [${g.scope}${g.availableOnTarget === false ? ', not-installed-on-target' : ''}]: ${g.title}`,
          ),
        ];
        return {
          content: [{ type: 'text', text: lines.join('\n') }],
          structuredContent: {
            ok: true,
            verifiedHestiaVersion: knowledge.getVerifiedHestiaVersion(),
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
            guides,
          },
        };
      }

      const guide = knowledge.getGuide(topic);
      if (!guide) {
        const available = knowledge.listSummaries({ scope }).map((g) => g.topic);
        const reason = `Unknown guide topic "${topic.trim()}". Available topics: ${available.join(', ')}`;
        return {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            reasonCode: 'UNKNOWN_GUIDE_TOPIC',
            reason,
            availableTopics: available,
          },
          isError: true,
        };
      }

      const driftHeader =
        detectedVersion && guide.verifiedHestia && detectedVersion !== guide.verifiedHestia
          ? `[VERSION DRIFT WARNING] Guide "${guide.topic}" is verified for HestiaCP ${guide.verifiedHestia}, while target reports ${detectedVersion}.\n\n`
          : '';

      return {
        content: [{ type: 'text', text: `${driftHeader}${guide.content}` }],
        structuredContent: {
          ok: true,
          topic: guide.topic,
          title: guide.title,
          scope: guide.scope,
          ...(guide.verifiedHestia ? { verifiedHestia: guide.verifiedHestia } : {}),
          detectedVersion,
          ...(driftHeader ? { versionDriftWarning: driftHeader.trim() } : {}),
          content: guide.content,
        },
      };
    },
  );
}
