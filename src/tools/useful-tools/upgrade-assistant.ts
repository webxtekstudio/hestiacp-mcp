import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { getAllCommands, getCatalogMetadata } from '../../catalog/query.js';
import { redactError, redactText } from '../../security/redact.js';
import type { StaticHealthCheckId } from '../../security/types.js';
import type { HealthCheckResult } from '../../transport/types.js';
import type { HestiaExecutor } from '../executor.js';
import { detectToolkitCapabilities } from './detect.js';
import { registerUpgradeImpactTool, UPGRADE_IMPACT_TOOL_COUNT } from './upgrade-impact.js';

const STATIC_CHECK_CONCURRENCY = 2;

async function runWithConcurrency<T, R>(
  items: readonly T[],
  limit: number,
  worker: (item: T) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let nextIndex = 0;

  async function runNext(): Promise<void> {
    while (nextIndex < items.length) {
      const current = nextIndex;
      nextIndex += 1;
      results[current] = await worker(items[current]!);
    }
  }

  const workers = Array.from({ length: Math.min(limit, items.length) }, () => runNext());
  await Promise.all(workers);
  return results;
}

const UPGRADE_READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

const targetIdField = z
  .string()
  .min(1)
  .max(64)
  .optional()
  .describe('Configured target identifier (defaults to "default").');

const POST_UPGRADE_STATIC_CHECKS: readonly StaticHealthCheckId[] = [
  'nginx_test',
  'apache_test',
  'fail2ban_test',
  'crowdsec_test',
  'sshd_test',
];

export const UPGRADE_ASSISTANT_TOOL_COUNT = 2 + UPGRADE_IMPACT_TOOL_COUNT;

/**
 * Registers strictly read-only HestiaCP upgrade diagnostics and post-upgrade verification tools.
 */
export function registerUpgradeAssistantTools(
  server: McpServer,
  executor: HestiaExecutor,
): void {
  server.registerTool(
    'hestia_upgrade_check',
    {
      title: 'HestiaCP Upgrade Readiness & Drift Check',
      description:
        'Read-only diagnostic comparing installed HestiaCP version, remote v-* binaries, and companion toolkit version-hold state against the verified catalog, outputting exact manual terminal commands if action is needed.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      annotations: UPGRADE_READ_ANNOTATIONS,
    },
    async ({ targetId }) => {
      const resolved = await executor.resolveTargetTransport(targetId, 'hestia_upgrade_check');
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, secrets } = resolved;
      const catalogMeta = getCatalogMetadata();
      const catalogCommands = new Set(getAllCommands().map((cmd) => cmd.name));
      let detection;
      try {
        detection = await detectToolkitCapabilities({
          targetId: target.id,
          transport,
          detectedVersion,
          timeoutMs: target.policy.timeoutMs,
          secrets,
        });
      } catch (error) {
        const message = redactError(error, secrets);
        return {
          content: [{ type: 'text', text: message }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            reasonCode: 'TRANSPORT_ERROR',
            reason: message,
          },
          isError: true,
        };
      }

      const knownToolkitSet = new Set<string>(detection.installedScripts);
      const addedUpstreamCommands = detection.allRemoteBinaries.filter(
        (bin) => !catalogCommands.has(bin) && !knownToolkitSet.has(bin),
      );
      const removedFromTarget =
        detection.detectionMode === 'ssh-full'
          ? [...catalogCommands].filter(
              (cmd) => cmd !== 'v-make-tmp-file' && !detection.allRemoteBinaries.includes(cmd),
            )
          : [];

      const versionMatch =
        detectedVersion !== null && detectedVersion === catalogMeta.verifiedHestiaVersion;

      const recommendedOperatorActions: string[] = [];
      if (detection.toolkitHoldState.held) {
        recommendedOperatorActions.push(
          'Review upstream HestiaCP release diff, update hestiacp-toolkit, then re-run: bash install.sh --setup-crons',
        );
      }
      if (detection.installedScripts.includes('v-harden-server')) {
        recommendedOperatorActions.push(
          'After HestiaCP updates, verify/heal hardening pillars from terminal: /usr/local/hestia/bin/v-harden-server --cron-heal && /usr/local/hestia/bin/v-harden-server --status',
        );
      }
      if (!versionMatch && detectedVersion) {
        recommendedOperatorActions.push(
          `Refresh hestiacp-mcp command catalog against HestiaCP ${detectedVersion} with npm run check:catalog / npm run generate:catalog.`,
        );
      }
      if (detection.detectionMode === 'ssh-full') {
        recommendedOperatorActions.push(
          'Run hestia_upgrade_verify_post to verify Nginx, Apache, Fail2Ban, CrowdSec, SSHD, and backups.',
        );
      }

      const payload = {
        ok: true,
        targetId: target.id,
        detectionMode: detection.detectionMode,
        detectedHestiaVersion: detectedVersion,
        verifiedCatalogVersion: catalogMeta.verifiedHestiaVersion,
        versionMatch,
        toolkitHoldState: detection.toolkitHoldState,
        aptHeldPackages: detection.aptHeldPackages,
        installedToolkitScripts: detection.installedScripts,
        catalogDiff: {
          addedRemoteCommands: addedUpstreamCommands,
          missingCatalogCommandsCount: removedFromTarget.length,
        },
        recommendedOperatorActions,
        ...(detection.note ? { note: detection.note } : {}),
      };

      const lines = [
        `Target: ${target.id} (${detection.detectionMode})`,
        `HestiaCP Version: detected=${detectedVersion ?? 'unknown'}, catalogVerified=${catalogMeta.verifiedHestiaVersion}, match=${versionMatch}`,
        `Toolkit Hold State: ${detection.toolkitHoldState.held ? `HELD (${detection.toolkitHoldState.heldVersion})` : 'clear'}`,
        `Remote Binary Drift: +${addedUpstreamCommands.length} uncataloged, -${removedFromTarget.length} absent`,
        ...(recommendedOperatorActions.length > 0
          ? ['Recommended Operator Actions:', ...recommendedOperatorActions.map((a) => `- ${a}`)]
          : ['No upgrade action required.']),
        ...(detection.note ? [`Note: ${detection.note}`] : []),
      ];

      return {
        content: [{ type: 'text', text: lines.join('\n') }],
        structuredContent: payload,
      };
    },
  );

  server.registerTool(
    'hestia_upgrade_verify_post',
    {
      title: 'Post-Upgrade Service & Hardening Verification',
      description:
        'Run read-only post-upgrade verification checks (nginx -t, apache2ctl -t, fail2ban-client ping, crowdsec -t, sshd -t) plus v-harden-server --status and v-verify-backups when installed (SSH mode).',
      inputSchema: z.object({
        includeBackups: z.boolean().optional().describe('Also run v-verify-backups if installed (default true).'),
        targetId: targetIdField,
      }),
      annotations: UPGRADE_READ_ANNOTATIONS,
    },
    async ({ includeBackups, targetId }) => {
      const resolved = await executor.resolveTargetTransport(
        targetId,
        'hestia_upgrade_verify_post',
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.runStaticHealthCheck) {
        const reason =
          'Post-upgrade syntax checks (nginx -t, apache2ctl -t, fail2ban-client ping, crowdsec -t, sshd -t) require SSH transport. In REST API mode, use hestia_list_services to inspect daemon states.';
        return {
          content: [{ type: 'text', text: reason }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            reasonCode: 'SSH_TRANSPORT_REQUIRED',
            reason,
          },
          isError: true,
        };
      }

      try {
        const detection = await detectToolkitCapabilities({
          targetId: target.id,
          transport,
          detectedVersion,
          timeoutMs: target.policy.timeoutMs,
          secrets,
        });

        const checkResults = await runWithConcurrency<StaticHealthCheckId, HealthCheckResult>(
          POST_UPGRADE_STATIC_CHECKS,
          STATIC_CHECK_CONCURRENCY,
          (checkId) =>
            transport.runStaticHealthCheck!({
              targetId: target.id,
              checkId,
              timeoutMs: target.policy.timeoutMs,
              maxOutputBytes: 32_768,
            }),
        );

        let hardenStatus: { ok: boolean; exitCode: number; summary: string } | undefined;
        if (
          detection.installedScripts.includes('v-harden-server') &&
          transport.executeToolkitCommand
        ) {
          const res = await transport.executeToolkitCommand({
            targetId: target.id,
            scriptName: 'v-harden-server',
            args: ['--status'],
            timeoutMs: target.policy.timeoutMs,
            maxOutputBytes: target.policy.maxOutputBytes,
          });
          hardenStatus = {
            ok: res.ok,
            exitCode: res.exitCode,
            summary: res.ok
              ? 'v-harden-server --status passed'
              : `v-harden-server --status exited ${res.exitCode}`,
          };
        }

        let backupVerify: { ok: boolean; exitCode: number; summary: string } | undefined;
        if (
          (includeBackups ?? true) &&
          detection.installedScripts.includes('v-verify-backups') &&
          transport.executeToolkitCommand
        ) {
          const res = await transport.executeToolkitCommand({
            targetId: target.id,
            scriptName: 'v-verify-backups',
            args: ['--quiet'],
            timeoutMs: target.policy.longRunningTimeoutMs,
            maxOutputBytes: target.policy.maxOutputBytes,
          });
          backupVerify = {
            ok: res.ok,
            exitCode: res.exitCode,
            summary: res.ok ? 'v-verify-backups passed' : `v-verify-backups exited ${res.exitCode}`,
          };
        }

        // Optional services (like crowdsec if not installed) can return non-zero; report per-check clearly.
        const requiredChecksOk = checkResults
          .filter((r) => r.checkId === 'nginx_test' || r.checkId === 'sshd_test')
          .every((r) => r.ok);

        const payload = {
          ok: requiredChecksOk,
          targetId: target.id,
          hestiaVersion: detectedVersion,
          checks: checkResults.map((r) => {
            const cleanStderr = redactText(r.stderr.trim(), secrets);
            return {
              checkId: r.checkId,
              ok: r.ok,
              exitCode: r.exitCode,
              summary: redactText(r.summary, secrets),
              ...(cleanStderr.length > 0 ? { stderr: cleanStderr } : {}),
            };
          }),
          ...(hardenStatus ? { hardenStatus } : {}),
          ...(backupVerify ? { backupVerify } : {}),
        };

        const lines = [
          `Post-Upgrade Verification (${target.id}, HestiaCP ${detectedVersion ?? 'unknown'}):`,
          ...checkResults.map((r) => `- ${r.checkId}: ${r.ok ? 'PASS' : `FAIL (exit ${r.exitCode})`}`),
          ...(hardenStatus ? [`- hardenStatus: ${hardenStatus.summary}`] : []),
          ...(backupVerify ? [`- backupVerify: ${backupVerify.summary}`] : []),
        ];

        return {
          content: [{ type: 'text', text: lines.join('\n') }],
          structuredContent: payload,
        };
      } catch (error) {
        const message = redactError(error, secrets);
        return {
          content: [{ type: 'text', text: message }],
          structuredContent: {
            ok: false,
            targetId: target.id,
            reasonCode: 'TRANSPORT_ERROR',
            reason: message,
          },
          isError: true,
        };
      }
    },
  );

  registerUpgradeImpactTool(server, executor);
}
