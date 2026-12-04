import { randomBytes } from 'node:crypto';
import { isIPv6 } from 'node:net';
import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { TOOL_OUTPUT_SCHEMAS } from '../../protocol/output-schemas.js';
import { redactText } from '../../security/redact.js';
import { isValidCanonicalIpv4, validateArgValue } from '../../security/validators.js';
import { EXT_PROBE_IDS, registerExtProbes } from '../../transport/ssh/ext-probes.js';
import type { HestiaExecutor } from '../executor.js';
import {
  executeCatalogRead,
  extractParsedRecord,
  invalidArgsResult,
  sshRequiredResult,
  targetIdField,
  transportErrorResult,
  wrapUntrustedOutput,
} from '../shared.js';

registerExtProbes();

export const HTTP_SECURITY_AUDIT_TOOL_COUNT = 1;

const HTTP_AUDIT_READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

export interface HttpSecurityFinding {
  readonly id: string;
  readonly severity: 'high' | 'medium' | 'low' | 'info';
  readonly message: string;
}

export interface ParsedHttpSecurityAudit {
  readonly nonceMatched: boolean;
  readonly httpsStatus: number;
  readonly httpStatus: number;
  readonly httpRedirectsToHttps: boolean;
  readonly xmlrpcHttpCode: number;
  readonly xmlrpcStatus: 'blocked' | 'exposed' | 'not_applicable' | 'unknown';
  readonly headers: {
    readonly hsts: string | null;
    readonly csp: string | null;
    readonly xFrameOptions: string | null;
    readonly xContentTypeOptions: string | null;
    readonly referrerPolicy: string | null;
    readonly permissionsPolicy: string | null;
    readonly server: string | null;
    readonly xPoweredBy: string | null;
    readonly redirectLocation: string | null;
  };
}

function isCanonicalHostIp(ip: string): boolean {
  return isValidCanonicalIpv4(ip) || (isIPv6(ip) && !ip.includes('%'));
}

function parseHeadersBlock(lines: readonly string[]): {
  readonly statusCode: number;
  readonly headers: Map<string, string>;
} {
  let statusCode = 0;
  const headers = new Map<string, string>();
  for (const raw of lines) {
    const line = raw.trim();
    if (!line) continue;
    const metaMatch = line.match(/^__(?:CURL_META|HTTP_CODE)__(\d{3})/);
    if (metaMatch?.[1]) {
      statusCode = Number.parseInt(metaMatch[1], 10);
      continue;
    }
    const statusLine = line.match(/^HTTP\/\S+\s+(\d{3})\b/i);
    if (statusLine?.[1]) {
      statusCode = Number.parseInt(statusLine[1], 10);
      continue;
    }
    const colon = line.indexOf(':');
    if (colon > 0) {
      const key = line.slice(0, colon).trim().toLowerCase();
      const val = line.slice(colon + 1).trim();
      if (key && !headers.has(key)) {
        headers.set(key, val);
      }
    }
  }
  return { statusCode, headers };
}

/**
 * Parses `ext.http_security_audit` SSH probe output into headers, redirect, and xmlrpc state.
 */
export function parseHttpSecurityAuditOutput(
  rawStdout: string,
  markerNonce?: string,
  secrets: readonly string[] = [],
): ParsedHttpSecurityAudit {
  const redacted = redactText(rawStdout, secrets);
  const sfx = markerNonce ? `:${markerNonce}` : '';
  const httpsMarker = `---HTTP_SEC_HTTPS${sfx}---`;
  const xmlrpcMarker = `---HTTP_SEC_XMLRPC${sfx}---`;
  const httpMarker = `---HTTP_SEC_HTTP_REDIR${sfx}---`;

  let section: 'https' | 'xmlrpc' | 'http' | 'tail' = 'https';
  const httpsLines: string[] = [];
  const xmlrpcLines: string[] = [];
  const httpLines: string[] = [];
  let parsedNonce: string | undefined;

  for (const rawLine of redacted.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line === httpsMarker) {
      section = 'https';
      continue;
    }
    if (line === xmlrpcMarker) {
      section = 'xmlrpc';
      continue;
    }
    if (line === httpMarker) {
      section = 'http';
      continue;
    }
    if (line.startsWith('HTTP_SEC_NONCE=')) {
      parsedNonce = line.slice('HTTP_SEC_NONCE='.length).trim();
      section = 'tail';
      continue;
    }
    if (line.startsWith('TARGET_DOMAIN=')) {
      continue;
    }
    if (section === 'https') httpsLines.push(line);
    else if (section === 'xmlrpc') xmlrpcLines.push(line);
    else if (section === 'http') httpLines.push(line);
  }

  const httpsParsed = parseHeadersBlock(httpsLines);
  const httpParsed = parseHeadersBlock(httpLines);

  let xmlrpcHttpCode = 0;
  let xmlrpcResetOrEmpty = false;
  for (const line of xmlrpcLines) {
    const m = line.match(/__XMLRPC_CODE__(\d{3})/);
    if (m?.[1]) {
      xmlrpcHttpCode = Number.parseInt(m[1], 10);
    }
    if (/Empty reply from server|curl: \(52\)|curl: \(56\)/i.test(line)) {
      xmlrpcResetOrEmpty = true;
    }
  }

  let xmlrpcStatus: ParsedHttpSecurityAudit['xmlrpcStatus'] = 'unknown';
  if (xmlrpcHttpCode === 200 || xmlrpcHttpCode === 405) {
    xmlrpcStatus = xmlrpcHttpCode === 200 ? 'exposed' : 'blocked';
  } else if (xmlrpcHttpCode === 403 || xmlrpcHttpCode === 404 || xmlrpcHttpCode === 410 || xmlrpcHttpCode === 444) {
    xmlrpcStatus = xmlrpcHttpCode === 404 ? 'not_applicable' : 'blocked';
  } else if (xmlrpcHttpCode === 0 && xmlrpcResetOrEmpty) {
    xmlrpcStatus = 'blocked';
  }

  const redirectLocation = httpParsed.headers.get('location') ?? null;
  const httpRedirectsToHttps =
    httpParsed.statusCode >= 300 &&
    httpParsed.statusCode < 400 &&
    redirectLocation !== null &&
    /^https:\/\//i.test(redirectLocation);

  const nonceMatched = markerNonce ? parsedNonce === undefined || parsedNonce === markerNonce : true;

  return {
    nonceMatched,
    httpsStatus: httpsParsed.statusCode,
    httpStatus: httpParsed.statusCode,
    httpRedirectsToHttps,
    xmlrpcHttpCode,
    xmlrpcStatus,
    headers: {
      hsts: httpsParsed.headers.get('strict-transport-security') ?? null,
      csp: httpsParsed.headers.get('content-security-policy') ?? null,
      xFrameOptions: httpsParsed.headers.get('x-frame-options') ?? null,
      xContentTypeOptions: httpsParsed.headers.get('x-content-type-options') ?? null,
      referrerPolicy: httpsParsed.headers.get('referrer-policy') ?? null,
      permissionsPolicy: httpsParsed.headers.get('permissions-policy') ?? null,
      server: httpsParsed.headers.get('server') ?? null,
      xPoweredBy: httpsParsed.headers.get('x-powered-by') ?? null,
      redirectLocation,
    },
  };
}

/**
 * Registers `hestia_http_security_audit` on the MCP server.
 */
export function registerHttpSecurityAuditTool(server: McpServer, executor: HestiaExecutor): void {
  server.registerTool(
    'hestia_http_security_audit',
    {
      title: 'Audit Domain HTTP Security Headers and Redirects',
      description:
        'Audit live HTTP/HTTPS security posture for a HestiaCP web domain over local loopback (--resolve validated against v-list-sys-ips, fallback 127.0.0.1) via SSH: inspects HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Server/X-Powered-By leakage, HTTP-to-HTTPS redirect, and /xmlrpc.php blocking status.',
      inputSchema: z.object({
        domain: z.string().min(1).max(255).describe('Web domain to audit.'),
        user: z.string().min(1).max(64).optional().describe('Optional HestiaCP username owning the domain.'),
        targetId: targetIdField,
      }),
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_http_security_audit,
      annotations: HTTP_AUDIT_READ_ANNOTATIONS,
    },
    async ({ domain, user, targetId }) => {
      const domCheck = validateArgValue('domain', domain);
      if (!domCheck.ok || domCheck.value.startsWith('*.') || domCheck.value.includes('/') || domCheck.value.includes('..')) {
        return invalidArgsResult(domCheck.ok ? 'Wildcard or path-like domains are not allowed.' : domCheck.error);
      }

      const resolved = await executor.resolveTargetTransport(targetId, 'hestia_http_security_audit');
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.executeRegisteredProbe) {
        return sshRequiredResult(
          target.id,
          'hestia_http_security_audit requires an SSH target to probe loopback HTTPS headers.',
        );
      }

      try {
        const allowedHostIps = new Set<string>();
        try {
          const ipsRes = await executeCatalogRead({
            transport,
            target,
            commandName: 'v-list-sys-ips',
            args: ['json'],
          });
          const ipsMap = ipsRes.ok ? extractParsedRecord(ipsRes, secrets) : undefined;
          if (ipsMap) {
            for (const ip of Object.keys(ipsMap)) {
              const trimmed = ip.trim();
              if (isCanonicalHostIp(trimmed)) allowedHostIps.add(trimmed);
            }
          }
        } catch {
          // Fall back to 127.0.0.1 safely.
        }

        let resolveIp = '127.0.0.1';
        let fallbackUsed = true;

        try {
          const usersToSearch: string[] = user ? [user] : [];
          if (!user) {
            const usersRes = await executeCatalogRead({
              transport,
              target,
              commandName: 'v-list-users',
              args: ['json'],
            });
            const usersMap = usersRes.ok ? extractParsedRecord(usersRes, secrets) : undefined;
            if (usersMap) {
              usersToSearch.push(...Object.keys(usersMap).filter((u) => validateArgValue('user', u).ok).slice(0, 25));
            }
          }
          for (const acct of usersToSearch) {
            const webRes = await executeCatalogRead({
              transport,
              target,
              commandName: 'v-list-web-domains',
              args: [acct, 'json'],
            });
            const webMap = webRes.ok ? extractParsedRecord(webRes, secrets) : undefined;
            const entry = webMap?.[domCheck.value];
            if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
              const rawIp = (entry as Record<string, unknown>)['IP'];
              if (typeof rawIp === 'string' && isCanonicalHostIp(rawIp.trim()) && allowedHostIps.has(rawIp.trim())) {
                resolveIp = rawIp.trim();
                fallbackUsed = false;
              }
              break;
            }
          }
        } catch {
          // Fallback IP remains 127.0.0.1.
        }

        const nonce = randomBytes(8).toString('hex');
        const probeRes = await transport.executeRegisteredProbe({
          targetId: target.id,
          probeId: EXT_PROBE_IDS.httpSecurityAudit,
          params: { domain: domCheck.value, resolveIp, nonce },
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: target.policy.maxOutputBytes,
        });

        const parsed = parseHttpSecurityAuditOutput(probeRes.stdout, nonce, secrets);
        const findings: HttpSecurityFinding[] = [];
        let score = 100;

        if (!parsed.nonceMatched) {
          findings.push({ id: 'probe_nonce_mismatch', severity: 'medium', message: 'Probe nonce mismatch; response may be truncated.' });
          score -= 10;
        }
        if (parsed.httpsStatus === 0) {
          findings.push({ id: 'https_unreachable', severity: 'high', message: 'HTTPS endpoint did not respond on local loopback.' });
          score -= 40;
        }
        if (!parsed.httpRedirectsToHttps) {
          findings.push({ id: 'http_no_https_redirect', severity: 'medium', message: 'HTTP port 80 does not force a 301/302 redirect to HTTPS.' });
          score -= 15;
        }
        if (!parsed.headers.hsts) {
          findings.push({ id: 'missing_hsts', severity: 'medium', message: 'Strict-Transport-Security (HSTS) header is missing.' });
          score -= 12;
        }
        if (!parsed.headers.xContentTypeOptions) {
          findings.push({ id: 'missing_xcto', severity: 'medium', message: 'X-Content-Type-Options: nosniff header is missing.' });
          score -= 10;
        }
        if (!parsed.headers.xFrameOptions) {
          findings.push({ id: 'missing_xfo', severity: 'low', message: 'X-Frame-Options header is missing (verify CSP frame-ancestors).' });
          score -= 8;
        }
        if (!parsed.headers.referrerPolicy) {
          findings.push({ id: 'missing_referrer_policy', severity: 'low', message: 'Referrer-Policy header is missing.' });
          score -= 5;
        }
        if (!parsed.headers.csp) {
          findings.push({ id: 'missing_csp', severity: 'info', message: 'Content-Security-Policy header is not configured.' });
          score -= 5;
        }
        if (parsed.headers.xPoweredBy) {
          findings.push({ id: 'exposed_x_powered_by', severity: 'low', message: `X-Powered-By header exposes runtime details (${parsed.headers.xPoweredBy}).` });
          score -= 5;
        }
        if (parsed.xmlrpcStatus === 'exposed') {
          findings.push({ id: 'xmlrpc_exposed', severity: 'high', message: '/xmlrpc.php returned HTTP 200 and appears publicly accessible.' });
          score -= 20;
        }

        const boundedScore = Math.max(0, Math.min(100, score));
        const grade: 'A' | 'B' | 'C' | 'D' | 'F' =
          boundedScore >= 90 ? 'A' : boundedScore >= 75 ? 'B' : boundedScore >= 60 ? 'C' : boundedScore >= 40 ? 'D' : 'F';

        const payload = {
          ok: true,
          targetId: target.id,
          transport: 'ssh' as const,
          detectedVersion,
          ...(versionDriftWarning ? { versionDriftWarning } : {}),
          domain: domCheck.value,
          resolvedIp: resolveIp,
          fallbackUsed,
          grade,
          score: boundedScore,
          httpsStatus: parsed.httpsStatus,
          httpStatus: parsed.httpStatus,
          httpRedirectsToHttps: parsed.httpRedirectsToHttps,
          xmlrpcStatus: parsed.xmlrpcStatus,
          xmlrpcHttpCode: parsed.xmlrpcHttpCode,
          headers: parsed.headers,
          findings,
        };

        const textLines = [
          ...(versionDriftWarning ? [`[VERSION DRIFT WARNING] ${versionDriftWarning}`] : []),
          `HTTP Security Audit (${domCheck.value} on ${target.id}) | grade=${grade} (${boundedScore}/100) | HTTPS=${parsed.httpsStatus} | RedirectHTTPS=${parsed.httpRedirectsToHttps} | xmlrpc=${parsed.xmlrpcStatus}`,
          wrapUntrustedOutput('http_security_audit', redactText(probeRes.stdout, secrets).trim() || '(no output)'),
        ];

        return {
          content: [{ type: 'text', text: textLines.join('\n\n') }],
          structuredContent: payload,
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );
}
