import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { TOOL_OUTPUT_SCHEMAS } from '../../protocol/output-schemas.js';
import { redactError, redactText } from '../../security/redact.js';
import { validateArgValue } from '../../security/validators.js';
import { EXT_PROBE_IDS, registerExtProbes } from '../../transport/ssh/ext-probes.js';
import type { HestiaExecutor } from '../executor.js';
import {
  executeCatalogRead,
  extractParsedRecord,
  invalidArgsResult,
  parseMarkerSections,
  sshRequiredResult,
  targetIdField,
  transportErrorResult,
  wrapUntrustedOutput,
} from '../shared.js';

registerExtProbes();

export const WEB_TEMPLATE_AUDIT_TOOL_COUNT = 1;

const TEMPLATE_AUDIT_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

const STANDARD_WEB_CONF_FILES = new Set([
  'nginx.conf',
  'nginx.ssl.conf',
  'nginx.forcessl.conf',
  'nginx.hsts.conf',
  'apache2.conf',
  'apache2.ssl.conf',
  'apache2.forcessl.conf',
  'apache2.hsts.conf',
  'snginx.conf',
  'snginx.ssl.conf',
  'snginx.forcessl.conf',
  'snginx.hsts.conf',
]);

const DROP_IN_FRAGMENT_REGEX = /^(?:nginx|apache2|snginx)\.(?:ssl\.|forcessl\.|hsts\.)?conf_.+$/;

export type TemplateRebuildRisk = 'high' | 'medium' | 'low';

export interface CustomWebDropIn {
  readonly filename: string;
  readonly stack: 'nginx' | 'apache2' | 'snginx';
  readonly kind: 'drop_in' | 'non_standard_file';
}

export interface DomainWebTemplateAudit {
  readonly user: string;
  readonly domain: string;
  readonly tpl: string | null;
  readonly backend: string | null;
  readonly proxy: string | null;
  readonly ssl: boolean;
  readonly customDropIns: readonly CustomWebDropIn[];
  readonly missingTemplates: readonly string[];
  readonly rebuildRisk: TemplateRebuildRisk;
  readonly rebuildImpact: string;
}

export interface AvailableWebTemplates {
  readonly web: readonly string[];
  readonly proxy: readonly string[];
  readonly backend: readonly string[];
}

interface DomainCatalogAssignment {
  readonly user: string;
  readonly domain: string;
  readonly tpl: string | null;
  readonly backend: string | null;
  readonly proxy: string | null;
  readonly ssl: boolean;
}

/**
 * Parses `/usr/local/hestia/data/templates/web` file paths into available template sets.
 */
export function parseAvailableWebTemplates(
  lines: readonly string[],
  secrets: readonly string[] = [],
): AvailableWebTemplates {
  const webSet = new Set<string>();
  const proxySet = new Set<string>();
  const backendSet = new Set<string>();

  for (const rawLine of lines) {
    const line = redactText(rawLine.trim(), secrets);
    if (!line) continue;
    const match = line.match(
      /^\/usr\/local\/hestia\/data\/templates\/web\/(.+)\.(?:tpl|stpl)$/i,
    );
    const rel = match?.[1];
    if (!rel) continue;
    const parts = rel.split('/').filter(Boolean);
    if (parts.length < 2) continue;
    const family = parts[0]!.toLowerCase();
    const tplName = parts[parts.length - 1]!;

    if (family === 'php-fpm') {
      backendSet.add(tplName);
    } else if (family === 'nginx') {
      webSet.add(tplName);
      proxySet.add(tplName);
    } else if (family === 'apache2' || family === 'snginx') {
      webSet.add(tplName);
      if (family === 'snginx') {
        proxySet.add(tplName);
      }
    }
  }

  return {
    web: [...webSet].sort(),
    proxy: [...proxySet].sort(),
    backend: [...backendSet].sort(),
  };
}

/**
 * Correlates domain template assignments with metadata-only config drop-in filenames and available templates.
 */
export function evaluateWebTemplateAudit(options: {
  readonly confFileLines: readonly string[];
  readonly templateLines: readonly string[];
  readonly domainAssignments: readonly DomainCatalogAssignment[];
  readonly filterUser?: string;
  readonly filterDomain?: string;
  readonly secrets?: readonly string[];
}): {
  readonly availableTemplates: AvailableWebTemplates;
  readonly domains: readonly DomainWebTemplateAudit[];
} {
  const secrets = options.secrets ?? [];
  const availableTemplates = parseAvailableWebTemplates(options.templateLines, secrets);
  const webTplSet = new Set(availableTemplates.web);
  const proxyTplSet = new Set(availableTemplates.proxy);
  const backendTplSet = new Set(availableTemplates.backend);
  const hasTemplateCatalog =
    webTplSet.size > 0 || proxyTplSet.size > 0 || backendTplSet.size > 0;

  const dropInsByDomain = new Map<string, CustomWebDropIn[]>();
  const discoveredFromFs = new Map<string, { readonly user: string; readonly domain: string }>();

  for (const rawLine of options.confFileLines) {
    const line = redactText(rawLine.trim(), secrets);
    if (!line) continue;
    const match = line.match(/^\/home\/([^/]+)\/conf\/web\/([^/]+)\/([^/]+)$/);
    if (!match?.[1] || !match[2] || !match[3]) continue;
    const user = match[1];
    const domain = match[2];
    const filename = match[3];
    if (options.filterUser && user !== options.filterUser) continue;
    if (options.filterDomain && domain !== options.filterDomain) continue;

    const key = `${user}/${domain}`;
    discoveredFromFs.set(key, { user, domain });

    if (STANDARD_WEB_CONF_FILES.has(filename)) {
      continue;
    }

    const stack: CustomWebDropIn['stack'] = filename.startsWith('apache2.')
      ? 'apache2'
      : filename.startsWith('snginx.')
        ? 'snginx'
        : 'nginx';
    const kind: CustomWebDropIn['kind'] = DROP_IN_FRAGMENT_REGEX.test(filename)
      ? 'drop_in'
      : 'non_standard_file';

    const list = dropInsByDomain.get(key) ?? [];
    if (!list.some((item) => item.filename === filename)) {
      list.push({ filename, stack, kind });
      dropInsByDomain.set(key, list);
    }
  }

  const assignmentByKey = new Map<string, DomainCatalogAssignment>();
  for (const entry of options.domainAssignments) {
    if (options.filterUser && entry.user !== options.filterUser) continue;
    if (options.filterDomain && entry.domain !== options.filterDomain) continue;
    assignmentByKey.set(`${entry.user}/${entry.domain}`, entry);
  }

  for (const [key, fsEntry] of discoveredFromFs.entries()) {
    if (!assignmentByKey.has(key)) {
      assignmentByKey.set(key, {
        user: fsEntry.user,
        domain: fsEntry.domain,
        tpl: null,
        backend: null,
        proxy: null,
        ssl: false,
      });
    }
  }

  const domains: DomainWebTemplateAudit[] = [];
  for (const [key, item] of [...assignmentByKey.entries()].sort((a, b) =>
    a[0].localeCompare(b[0]),
  )) {
    const customDropIns = [...(dropInsByDomain.get(key) ?? [])].sort((a, b) =>
      a.filename.localeCompare(b.filename),
    );
    const missingTemplates: string[] = [];

    if (hasTemplateCatalog) {
      if (item.tpl && item.tpl.toLowerCase() !== 'none' && !webTplSet.has(item.tpl)) {
        missingTemplates.push(`web:${item.tpl}`);
      }
      if (item.proxy && item.proxy.toLowerCase() !== 'none' && !proxyTplSet.has(item.proxy)) {
        missingTemplates.push(`proxy:${item.proxy}`);
      }
      if (
        item.backend &&
        item.backend.toLowerCase() !== 'none' &&
        !backendTplSet.has(item.backend)
      ) {
        missingTemplates.push(`backend:${item.backend}`);
      }
    }

    let rebuildRisk: TemplateRebuildRisk = 'low';
    let rebuildImpact = 'Standard recognized templates with no custom drop-ins; safe to rebuild.';

    if (missingTemplates.length > 0) {
      rebuildRisk = 'high';
      rebuildImpact =
        `Assigned template(s) missing under /usr/local/hestia/data/templates/web (${missingTemplates.join(', ')}); v-rebuild-web-domain may fail or fall back.`;
    } else if (customDropIns.length > 0) {
      rebuildRisk = 'medium';
      const hasNonStandard = customDropIns.some((d) => d.kind === 'non_standard_file');
      rebuildImpact = hasNonStandard
        ? 'Contains custom drop-ins and/or non-standard config files; review before v-rebuild-web-domain to avoid stale or conflicting directives.'
        : 'Contains HestiaCP drop-in fragment(s) (*_*); preserved across v-rebuild-web-domain, verify directive compatibility on stack upgrades.';
    }

    domains.push({
      user: item.user,
      domain: item.domain,
      tpl: item.tpl,
      backend: item.backend,
      proxy: item.proxy,
      ssl: item.ssl,
      customDropIns,
      missingTemplates,
      rebuildRisk,
      rebuildImpact,
    });
  }

  return { availableTemplates, domains };
}

/**
 * Registers the read-only `hestia_web_template_audit` forensics tool.
 */
export function registerWebTemplateAuditTool(
  server: McpServer,
  executor: HestiaExecutor,
): void {
  server.registerTool(
    'hestia_web_template_audit',
    {
      title: 'Audit Web Templates & Custom Drop-Ins',
      description:
        'Audit HestiaCP domain web/backend/proxy template assignments, metadata-only custom Nginx/Apache drop-in filenames (never reads file bodies), missing templates, and rebuild-risk per domain.',
      inputSchema: z.object({
        user: z
          .string()
          .min(1)
          .max(64)
          .optional()
          .describe('Optional HestiaCP username to scope the audit.'),
        domain: z
          .string()
          .max(255)
          .optional()
          .describe('Optional non-wildcard domain name to filter.'),
        targetId: targetIdField,
      }),
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_web_template_audit,
      annotations: TEMPLATE_AUDIT_ANNOTATIONS,
    },
    async ({ user, domain, targetId }) => {
      let validatedUser: string | undefined;
      if (user !== undefined) {
        const userCheck = validateArgValue('user', user);
        if (!userCheck.ok) {
          return invalidArgsResult(`Invalid user: ${userCheck.error}`);
        }
        validatedUser = userCheck.value;
      }

      let validatedDomain: string | undefined;
      if (domain !== undefined) {
        const domainCheck = validateArgValue('domain', domain);
        if (!domainCheck.ok || domainCheck.value.startsWith('*.')) {
          return invalidArgsResult(
            domainCheck.ok
              ? 'Wildcard domains are not allowed for web template audit.'
              : `Invalid domain: ${domainCheck.error}`,
          );
        }
        validatedDomain = domainCheck.value;
      }

      const resolved = await executor.resolveTargetTransport(
        targetId,
        'hestia_web_template_audit',
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.executeRegisteredProbe) {
        return sshRequiredResult(
          target.id,
          'Web template drift auditing requires an SSH target transport.',
        );
      }

      try {
        const probeRes = await transport.executeRegisteredProbe({
          targetId: target.id,
          probeId: EXT_PROBE_IDS.webTemplateAudit,
          params: validatedUser ? { user: validatedUser } : {},
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: Math.min(target.policy.maxOutputBytes, 131_072),
        });

        const sections = parseMarkerSections(
          redactText(probeRes.stdout, secrets),
          /^---([A-Z0-9_]+)---$/,
        );
        const confFileLines = sections['CONF_FILES'] ?? [];
        const templateLines = sections['WEB_TEMPLATES'] ?? [];

        const enumerationErrors: string[] = [];
        let users: string[] = [];
        if (validatedUser) {
          users = [validatedUser];
        } else {
          try {
            const usersRes = await executeCatalogRead({
              transport,
              target,
              commandName: 'v-list-users',
              args: ['json'],
            });
            const usersMap = usersRes.ok ? extractParsedRecord(usersRes, secrets) : undefined;
            if (usersRes.ok && usersMap) {
              users = Object.keys(usersMap)
                .filter((u) => validateArgValue('user', u).ok)
                .slice(0, 50);
            } else if (!usersRes.ok) {
              enumerationErrors.push(
                `v-list-users: ${redactText(usersRes.stderr.trim() || `exit ${usersRes.exitCode}`, secrets)}`,
              );
            }
          } catch (error) {
            enumerationErrors.push(`v-list-users: ${redactError(error, secrets)}`);
          }
        }

        const domainAssignments: DomainCatalogAssignment[] = [];
        for (const account of users) {
          try {
            const webRes = await executeCatalogRead({
              transport,
              target,
              commandName: 'v-list-web-domains',
              args: [account, 'json'],
            });
            const webMap = webRes.ok ? extractParsedRecord(webRes, secrets) : undefined;
            if (!webMap) {
              if (!webRes.ok) {
                enumerationErrors.push(
                  `v-list-web-domains(${account}): ${redactText(webRes.stderr.trim() || `exit ${webRes.exitCode}`, secrets)}`,
                );
              }
              continue;
            }
            for (const [domainName, rawEntry] of Object.entries(webMap)) {
              if (!validateArgValue('domain', domainName).ok || domainName.startsWith('*.')) {
                continue;
              }
              if (validatedDomain && domainName !== validatedDomain) {
                continue;
              }
              const entry =
                rawEntry !== null && typeof rawEntry === 'object' && !Array.isArray(rawEntry)
                  ? (rawEntry as Record<string, unknown>)
                  : {};
              const tpl = typeof entry['TPL'] === 'string' && entry['TPL'].trim() ? entry['TPL'].trim() : null;
              const backend =
                typeof entry['BACKEND'] === 'string' && entry['BACKEND'].trim()
                  ? entry['BACKEND'].trim()
                  : null;
              const proxy =
                typeof entry['PROXY'] === 'string' && entry['PROXY'].trim()
                  ? entry['PROXY'].trim()
                  : null;
              const ssl = String(entry['SSL'] ?? '').toLowerCase() === 'yes';

              domainAssignments.push({
                user: account,
                domain: domainName,
                tpl,
                backend,
                proxy,
                ssl,
              });
            }
          } catch (error) {
            enumerationErrors.push(`v-list-web-domains(${account}): ${redactError(error, secrets)}`);
          }
        }

        const evaluated = evaluateWebTemplateAudit({
          confFileLines,
          templateLines,
          domainAssignments,
          filterUser: validatedUser,
          filterDomain: validatedDomain,
          secrets,
        });

        const domainsWithCustomDropIns = evaluated.domains.filter(
          (d) => d.customDropIns.length > 0,
        ).length;
        const totalCustomDropIns = evaluated.domains.reduce(
          (sum, d) => sum + d.customDropIns.length,
          0,
        );
        const domainsWithMissingTemplates = evaluated.domains.filter(
          (d) => d.missingTemplates.length > 0,
        ).length;
        const rebuildRiskCounts = {
          high: evaluated.domains.filter((d) => d.rebuildRisk === 'high').length,
          medium: evaluated.domains.filter((d) => d.rebuildRisk === 'medium').length,
          low: evaluated.domains.filter((d) => d.rebuildRisk === 'low').length,
        };

        const summary = {
          totalDomains: evaluated.domains.length,
          domainsWithCustomDropIns,
          totalCustomDropIns,
          domainsWithMissingTemplates,
          rebuildRiskCounts,
          availableTemplatesCount:
            evaluated.availableTemplates.web.length + evaluated.availableTemplates.backend.length,
        };

        const textLines: string[] = [];
        if (versionDriftWarning) {
          textLines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        textLines.push(
          `Web Template Audit (${target.id}): domains=${summary.totalDomains}, customDropInDomains=${summary.domainsWithCustomDropIns} (${summary.totalCustomDropIns} file(s)), missingTemplateDomains=${summary.domainsWithMissingTemplates}, risk(high/medium/low)=${rebuildRiskCounts.high}/${rebuildRiskCounts.medium}/${rebuildRiskCounts.low}.`,
        );
        const flagged = evaluated.domains.filter((d) => d.rebuildRisk !== 'low');
        if (flagged.length > 0) {
          const preview = flagged
            .slice(0, 30)
            .map(
              (d) =>
                `[${d.rebuildRisk.toUpperCase()}] ${d.user}/${d.domain} (tpl=${d.tpl ?? 'n/a'}, backend=${d.backend ?? 'n/a'}, proxy=${d.proxy ?? 'n/a'}): dropIns=${d.customDropIns.map((c) => c.filename).join(', ') || 'none'}; missing=${d.missingTemplates.join(', ') || 'none'}`,
            )
            .join('\n');
          textLines.push(wrapUntrustedOutput('web_template_audit', preview));
        }

        return {
          content: [{ type: 'text', text: textLines.join('\n\n') }],
          structuredContent: {
            ok: probeRes.ok,
            targetId: target.id,
            transport: 'ssh',
            summary,
            availableTemplates: evaluated.availableTemplates,
            domains: evaluated.domains,
            ...(enumerationErrors.length > 0 ? { enumerationErrors } : {}),
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
          },
          ...(probeRes.ok ? {} : { isError: true }),
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );
}
