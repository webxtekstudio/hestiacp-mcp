import { randomBytes } from 'node:crypto';
import type { McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { getToolOutputSchema } from '../../protocol/output-schemas.js';
import { redactError, redactText } from '../../security/redact.js';
import { EXT_PROBE_IDS, registerExtProbes } from '../../transport/ssh/ext-probes.js';
import type { HestiaExecutor } from '../executor.js';
import { reportToolProgress } from '../mcp-context.js';
import {
  executeCatalogRead,
  extractParsedRecord,
  failClosedProbeResult,
  FORBIDDEN_JSON_KEYS,
  hasIpv6FirewallGuard,
  targetIdField,
  transportErrorResult,
  sshRequiredResult,
  wrapUntrustedOutput,
} from '../shared.js';
import { isCloudflareIp } from './dns-alignment-audit.js';
import { INTERNAL_SENSITIVE_PORTS, parseSocketsList } from './parsers.js';

registerExtProbes();

export const PORT_EXPOSURE_AUDIT_TOOL_COUNT = 1;

export const SERVER_SECURITY_PROFILES = [
  'public_hosting',
  'cloudflare_origin',
  'wordpress_agency',
  'web_only_no_mail',
  'private_panel',
] as const;

export type ServerSecurityProfile = (typeof SERVER_SECURITY_PROFILES)[number];
export type PortExposureGrade = 'secure' | 'needs_review' | 'exposed';
export type PortExposureSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type SocketBindScope = 'loopback' | 'wildcard_v4' | 'wildcard_v6' | 'specific_ip';

const NONCE_REGEX = /^[0-9a-f]{8,32}$/;

const MAIL_PORTS = new Set([25, 110, 143, 465, 587, 993, 995, 4190]);
const FTP_PORTS = new Set([21]);
const DNS_PORTS = new Set([53]);
const WEB_PORTS = new Set([80, 443]);

const PORT_AUDIT_READ_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

const PORT_SERVICE_HINTS: Readonly<Record<number, string>> = {
  21: 'ftp',
  22: 'ssh',
  25: 'smtp',
  53: 'dns',
  80: 'http',
  110: 'pop3',
  143: 'imap',
  443: 'https',
  465: 'smtps',
  587: 'submission',
  993: 'imaps',
  995: 'pop3s',
  3306: 'mariadb/mysql',
  4190: 'managesieve',
  5432: 'postgresql',
  6379: 'redis',
  8083: 'hestia-panel',
  8099: 'internal-admin',
  9200: 'elasticsearch',
  11211: 'memcached',
};

export interface ListeningPortEntry {
  readonly proto: string;
  readonly localAddress: string;
  readonly port: number;
  readonly scope: SocketBindScope;
  readonly serviceHint: string;
}

export interface PortExposureFinding {
  readonly id: string;
  readonly severity: PortExposureSeverity;
  readonly title: string;
  readonly port?: number;
  readonly ports?: readonly number[];
  readonly detail: string;
  readonly recommendation: string;
  readonly lockoutRisk: boolean;
}

export interface ParsedPortExposure {
  readonly execMode: string;
  readonly nonceMatched: boolean;
  readonly listeningPorts: readonly ListeningPortEntry[];
  readonly globalIpv6Addresses: readonly string[];
  readonly hasGlobalIpv6: boolean;
  readonly hasIpv6Guard: boolean;
}

export interface NormalizedFirewallRule {
  readonly id: string;
  readonly action: string;
  readonly protocol: string;
  readonly port: string;
  readonly ip: string;
  readonly suspended: boolean;
  readonly comment: string;
}

export interface EvaluatePortExposureInput {
  readonly profile: ServerSecurityProfile;
  readonly parsedProbe: ParsedPortExposure;
  readonly firewallRules?: Readonly<Record<string, unknown>> | null;
  readonly sysConfig?: Readonly<Record<string, unknown>> | null;
  readonly firewallQueryError?: string;
}

export interface PortExposureEvaluation {
  readonly profile: ServerSecurityProfile;
  readonly exposureScore: number;
  readonly grade: PortExposureGrade;
  readonly listeningPorts: readonly ListeningPortEntry[];
  readonly hasGlobalIpv6: boolean;
  readonly hasIpv6Guard: boolean;
  readonly globalIpv6Addresses: readonly string[];
  readonly findings: readonly PortExposureFinding[];
  readonly recommendations: readonly string[];
  readonly firewallSummary: {
    readonly rulesInspected: number;
    readonly firewallAvailable: boolean;
    readonly panelPort: number;
    readonly webSystem: string | null;
    readonly mailSystem: string | null;
    readonly ftpSystem: string | null;
    readonly dnsSystem: string | null;
  };
}

function classifyBindScope(localAddress: string): SocketBindScope {
  const addr = localAddress.trim().toLowerCase();
  if (addr === '0.0.0.0' || addr === '*') {
    return 'wildcard_v4';
  }
  if (addr === '[::]' || addr === '::') {
    return 'wildcard_v6';
  }
  if (
    addr === '127.0.0.1' ||
    addr.startsWith('127.') ||
    addr === '[::1]' ||
    addr === '::1' ||
    addr === 'localhost'
  ) {
    return 'loopback';
  }
  return 'specific_ip';
}

function portExpressionMatches(rawPortExpr: string, targetPort: number): boolean {
  const expr = rawPortExpr.trim();
  if (!expr) return false;
  if (expr === '0' || expr === '*' || expr.toLowerCase() === 'all') {
    return true;
  }
  for (const part of expr.split(',')) {
    const token = part.trim();
    if (!token) continue;
    if (/^\d+$/.test(token) && Number.parseInt(token, 10) === targetPort) {
      return true;
    }
    const rangeMatch = token.match(/^(\d+)[-:](\d+)$/);
    if (rangeMatch?.[1] && rangeMatch[2]) {
      const start = Number.parseInt(rangeMatch[1], 10);
      const end = Number.parseInt(rangeMatch[2], 10);
      if (targetPort >= start && targetPort <= end) {
        return true;
      }
    }
  }
  return false;
}

function isWorldSourceIp(ipRaw: string): boolean {
  const ip = ipRaw.trim().toLowerCase();
  return ip === '0.0.0.0/0' || ip === '::/0' || ip === '*' || ip === 'any' || ip === 'all';
}

function isCloudflareSourceAllowed(ipRaw: string): boolean {
  const trimmed = ipRaw.trim();
  if (!trimmed) return false;
  const lower = trimmed.toLowerCase();
  if (lower.startsWith('ipset:') && lower.includes('cloudflare')) {
    return true;
  }
  const slashIdx = trimmed.indexOf('/');
  const baseIp = slashIdx > 0 ? trimmed.slice(0, slashIdx).trim() : trimmed;
  if (isWorldSourceIp(trimmed)) {
    return false;
  }
  if (slashIdx > 0) {
    const prefix = Number.parseInt(trimmed.slice(slashIdx + 1), 10);
    if (baseIp.includes('.') && (!Number.isFinite(prefix) || prefix < 13)) {
      return false;
    }
    if (baseIp.includes(':') && (!Number.isFinite(prefix) || prefix < 29)) {
      return false;
    }
  }
  return isCloudflareIp(baseIp);
}

function normalizeFirewallRules(
  rawRecord: Readonly<Record<string, unknown>> | null | undefined,
): NormalizedFirewallRule[] {
  if (!rawRecord) return [];
  const rules: NormalizedFirewallRule[] = [];
  for (const [ruleId, rawEntry] of Object.entries(rawRecord)) {
    if (FORBIDDEN_JSON_KEYS.has(ruleId) || !rawEntry || typeof rawEntry !== 'object' || Array.isArray(rawEntry)) {
      continue;
    }
    const entry = rawEntry as Record<string, unknown>;
    rules.push({
      id: ruleId,
      action: String(entry['ACTION'] ?? '').trim().toUpperCase(),
      protocol: String(entry['PROTOCOL'] ?? '').trim().toUpperCase(),
      port: String(entry['PORT'] ?? '').trim(),
      ip: String(entry['IP'] ?? '').trim(),
      suspended: String(entry['SUSPENDED'] ?? 'no').trim().toLowerCase() === 'yes',
      comment: String(entry['COMMENT'] ?? '').trim(),
    });
  }
  return rules;
}

function resolveSysConfigField(
  sysConfig: Readonly<Record<string, unknown>> | null | undefined,
  key: string,
): string | null {
  if (!sysConfig) return null;
  const direct = sysConfig[key];
  if (typeof direct === 'string' && direct.trim().length > 0) {
    return direct.trim();
  }
  const nested = sysConfig['config'];
  if (nested && typeof nested === 'object' && !Array.isArray(nested)) {
    const nestedVal = (nested as Record<string, unknown>)[key];
    if (typeof nestedVal === 'string' && nestedVal.trim().length > 0) {
      return nestedVal.trim();
    }
  }
  return null;
}

/**
 * Parses nonced `ext.port_exposure_audit` SSH probe output into listening sockets,
 * global IPv6 addresses, and IPv6 firewall guard state.
 */
export function parsePortExposureOutput(
  rawStdout: string,
  markerNonce?: string,
  secrets: readonly string[] = [],
): ParsedPortExposure {
  if (markerNonce !== undefined && !NONCE_REGEX.test(markerNonce)) {
    throw new Error('Invalid markerNonce format.');
  }

  const redacted = redactText(rawStdout, secrets);
  const sfx = markerNonce ? `:${markerNonce}` : '';
  const metaMarker = `---PORT_EXPOSURE_META${sfx}---`;
  const socketsMarker = `---PORT_EXPOSURE_SOCKETS${sfx}---`;
  const ipv6AddrMarker = `---PORT_EXPOSURE_IPV6_ADDR${sfx}---`;
  const ipv6GuardMarker = `---PORT_EXPOSURE_IPV6_GUARD${sfx}---`;

  let section: 'none' | 'meta' | 'sockets' | 'ipv6_addr' | 'ipv6_guard' | 'tail' = markerNonce
    ? 'none'
    : 'sockets';
  let execMode = 'unknown';
  let parsedNonce: string | undefined;
  const socketLines: string[] = [];
  const ipv6AddrLines: string[] = [];
  const ipv6GuardLines: string[] = [];

  for (const rawLine of redacted.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;

    if (trimmed === metaMarker) {
      section = 'meta';
      continue;
    }
    if (trimmed === socketsMarker) {
      section = 'sockets';
      continue;
    }
    if (trimmed === ipv6AddrMarker) {
      section = 'ipv6_addr';
      continue;
    }
    if (trimmed === ipv6GuardMarker) {
      section = 'ipv6_guard';
      continue;
    }
    if (trimmed.startsWith('PORT_EXPOSURE_NONCE=')) {
      parsedNonce = trimmed.slice('PORT_EXPOSURE_NONCE='.length).trim();
      section = 'tail';
      continue;
    }

    if (section === 'meta') {
      if (trimmed.startsWith('EXEC_MODE=')) {
        execMode = trimmed.slice('EXEC_MODE='.length).trim() || 'unknown';
      }
    } else if (section === 'sockets') {
      socketLines.push(rawLine);
    } else if (section === 'ipv6_addr') {
      ipv6AddrLines.push(trimmed);
    } else if (section === 'ipv6_guard') {
      ipv6GuardLines.push(trimmed);
    }
  }

  const parsedSockets = parseSocketsList(socketLines, secrets);
  const listeningPorts: ListeningPortEntry[] = parsedSockets.map((sock) => ({
    proto: sock.proto,
    localAddress: sock.localAddress,
    port: sock.port,
    scope: classifyBindScope(sock.localAddress),
    serviceHint: PORT_SERVICE_HINTS[sock.port] ?? 'custom',
  }));

  const ipv6Set = new Set<string>();
  for (const line of ipv6AddrLines) {
    const m = line.match(/\binet6\s+([0-9a-fA-F:]+)(?:\/\d+)?/);
    if (m?.[1]) {
      const addr = m[1].toLowerCase();
      if (addr !== '::1' && !addr.startsWith('fe80:')) {
        ipv6Set.add(addr);
      }
    }
  }

  const globalIpv6Addresses = [...ipv6Set].sort();
  const hasIpv6Guard = hasIpv6FirewallGuard(ipv6GuardLines, secrets);
  const nonceMatched = markerNonce ? parsedNonce === markerNonce : true;

  return {
    execMode,
    nonceMatched,
    listeningPorts,
    globalIpv6Addresses,
    hasGlobalIpv6: globalIpv6Addresses.length > 0,
    hasIpv6Guard,
  };
}

/**
 * Evaluates host listening sockets against HestiaCP firewall rules, system config,
 * and the selected server security profile.
 */
export function evaluatePortExposure(input: EvaluatePortExposureInput): PortExposureEvaluation {
  const { profile, parsedProbe, firewallRules, sysConfig, firewallQueryError } = input;
  const activeRules = normalizeFirewallRules(firewallRules).filter((r) => !r.suspended);
  const firewallAvailable = Boolean(firewallRules) && !firewallQueryError;

  const backendPortRaw = resolveSysConfigField(sysConfig, 'BACKEND_PORT');
  const parsedBackendPort =
    backendPortRaw && /^\d+$/.test(backendPortRaw) ? Number.parseInt(backendPortRaw, 10) : 8083;
  const panelPort =
    parsedBackendPort >= 1 && parsedBackendPort <= 65535 ? parsedBackendPort : 8083;

  const webSystem = resolveSysConfigField(sysConfig, 'WEB_SYSTEM');
  const mailSystem = resolveSysConfigField(sysConfig, 'MAIL_SYSTEM');
  const ftpSystem = resolveSysConfigField(sysConfig, 'FTP_SYSTEM');
  const dnsSystem = resolveSysConfigField(sysConfig, 'DNS_SYSTEM');

  const findings: PortExposureFinding[] = [];
  const recommendations = new Set<string>();

  const nonLoopbackSockets = parsedProbe.listeningPorts.filter((s) => s.scope !== 'loopback');

  // 1. Exposed DB / cache ports on non-loopback interfaces
  const exposedDbCache = nonLoopbackSockets.filter((s) => INTERNAL_SENSITIVE_PORTS.has(s.port));
  if (exposedDbCache.length > 0) {
    const exposedPorts = [...new Set(exposedDbCache.map((s) => s.port))].sort((a, b) => a - b);
    const hasWildcard = exposedDbCache.some(
      (s) => s.scope === 'wildcard_v4' || s.scope === 'wildcard_v6',
    );
    const hasWorldAccept = exposedPorts.some((port) =>
      activeRules.some(
        (r) => r.action === 'ACCEPT' && portExpressionMatches(r.port, port) && isWorldSourceIp(r.ip),
      ),
    );
    const severity: PortExposureSeverity = hasWildcard || hasWorldAccept || !firewallAvailable
      ? 'critical'
      : 'high';
    const socketDesc = exposedDbCache
      .map((s) => `${s.proto} ${s.localAddress}:${s.port} (${s.serviceHint})`)
      .join(', ');
    const rec =
      'Rebind database and cache daemons (MariaDB 3306, PostgreSQL 5432, Redis 6379, Memcached 11211) to 127.0.0.1/::1 and drop external firewall access.';
    findings.push({
      id: 'PORT-DB-CACHE-EXPOSED',
      severity,
      title: 'Internal database or cache port bound on non-loopback address',
      ports: exposedPorts,
      detail: `Detected non-loopback listener(s): ${socketDesc}.`,
      recommendation: rec,
      lockoutRisk: false,
    });
    recommendations.add(rec);
  }

  // 2. Panel port (:8083 or custom BACKEND_PORT) exposure
  const panelListeners = nonLoopbackSockets.filter((s) => s.port === panelPort || s.port === 8083);
  const panelPortsChecked = panelPort === 8083 ? [8083] : [8083, panelPort];
  const worldOpenPanelRules = activeRules.filter(
    (r) =>
      r.action === 'ACCEPT' &&
      panelPortsChecked.some((p) => portExpressionMatches(r.port, p)) &&
      isWorldSourceIp(r.ip),
  );
  const hasRestrictedPanelRule = activeRules.some(
    (r) =>
      r.action === 'ACCEPT' &&
      panelPortsChecked.some((p) => portExpressionMatches(r.port, p)) &&
      !isWorldSourceIp(r.ip),
  );

  if (
    worldOpenPanelRules.length > 0 ||
    (panelListeners.length > 0 && !firewallAvailable) ||
    (panelListeners.length > 0 && firewallAvailable && !hasRestrictedPanelRule && activeRules.length === 0)
  ) {
    const isPrivatePanel = profile === 'private_panel';
    const severity: PortExposureSeverity = isPrivatePanel
      ? 'critical'
      : profile === 'public_hosting'
        ? 'medium'
        : 'high';
    const rec =
      'Restrict HestiaCP panel port 8083 to trusted admin or VPN CIDRs using v-add-firewall-rule before removing any 0.0.0.0/0 ACCEPT rule.';
    findings.push({
      id: 'PORT-PANEL-8083-OPEN',
      severity,
      title: `HestiaCP panel port ${panelPort} is open to 0.0.0.0/0 or unrestricted`,
      port: panelPort,
      detail:
        worldOpenPanelRules.length > 0
          ? `Firewall rule(s) ${worldOpenPanelRules.map((r) => `#${r.id} (${r.ip})`).join(', ')} permit public access to panel port ${panelPort}.`
          : `Panel port ${panelPort} is listening on ${panelListeners.map((l) => l.localAddress).join(', ')} without an admin CIDR restriction.`,
      recommendation: rec,
      lockoutRisk: true,
    });
    recommendations.add(rec);
  }

  // 3. Cloudflare origin bypass check on :80 / :443
  if (profile === 'cloudflare_origin') {
    const webListeners = nonLoopbackSockets.filter((s) => WEB_PORTS.has(s.port));
    const webAcceptRules = activeRules.filter(
      (r) => r.action === 'ACCEPT' && (portExpressionMatches(r.port, 80) || portExpressionMatches(r.port, 443)),
    );
    const nonCfWebRules = webAcceptRules.filter((r) => !isCloudflareSourceAllowed(r.ip));

    if (
      nonCfWebRules.length > 0 ||
      (webListeners.length > 0 && (!firewallAvailable || webAcceptRules.length === 0))
    ) {
      const rec =
        'Restrict ports 80 and 443 in the host firewall to published Cloudflare IPv4/IPv6 ranges (e.g., via Cloudflare ipset) to prevent direct-to-origin WAF bypass.';
      findings.push({
        id: 'PORT-CLOUDFLARE-ORIGIN-BYPASS',
        severity: 'high',
        title: 'Direct origin HTTP/HTTPS access is not restricted to Cloudflare edge IPs',
        ports: [80, 443],
        detail:
          nonCfWebRules.length > 0
            ? `Active ACCEPT rule(s) allow non-Cloudflare sources on 80/443: ${nonCfWebRules.map((r) => `#${r.id} (${r.ip})`).join(', ')}.`
            : 'Ports 80/443 are listening on non-loopback without Cloudflare-only firewall rules.',
        recommendation: rec,
        lockoutRisk: false,
      });
      recommendations.add(rec);
    }
  }

  // 4. Unused open mail / FTP / DNS ports in web_only_no_mail (and FTP/private_panel checks)
  if (profile === 'web_only_no_mail') {
    const unusedListeners = nonLoopbackSockets.filter(
      (s) => MAIL_PORTS.has(s.port) || FTP_PORTS.has(s.port) || DNS_PORTS.has(s.port),
    );
    const unusedOpenRules = activeRules.filter(
      (r) =>
        r.action === 'ACCEPT' &&
        ([...MAIL_PORTS, ...FTP_PORTS, ...DNS_PORTS].some((p) => portExpressionMatches(r.port, p))) &&
        isWorldSourceIp(r.ip),
    );
    if (unusedListeners.length > 0 || unusedOpenRules.length > 0) {
      const unusedPorts = [
        ...new Set(unusedListeners.map((s) => s.port)),
      ].sort((a, b) => a - b);
      const rec =
        'Disable unused mail (25/465/587/110/143/993/995), FTP (21), and DNS (53) listeners and remove their public ACCEPT rules for web_only_no_mail posture.';
      findings.push({
        id: 'PORT-UNUSED-SERVICE-EXPOSED',
        severity: unusedListeners.length > 0 ? 'high' : 'medium',
        title: 'Mail, FTP, or DNS surface is exposed under web_only_no_mail profile',
        ...(unusedPorts.length > 0 ? { ports: unusedPorts } : {}),
        detail:
          unusedListeners.length > 0
            ? `Active non-loopback listener(s): ${unusedListeners.map((s) => `${s.proto}:${s.port}(${s.serviceHint})`).join(', ')}.`
            : `Firewall ACCEPT rule(s) open unused mail/FTP/DNS ports: ${unusedOpenRules.map((r) => `#${r.id}:${r.port}`).join(', ')}.`,
        recommendation: rec,
        lockoutRisk: false,
      });
      recommendations.add(rec);
    }
  }

  if (profile === 'wordpress_agency') {
    const ftpListeners = nonLoopbackSockets.filter((s) => FTP_PORTS.has(s.port));
    const ftpWorldRules = activeRules.filter(
      (r) => r.action === 'ACCEPT' && portExpressionMatches(r.port, 21) && isWorldSourceIp(r.ip),
    );
    if (ftpListeners.length > 0 || ftpWorldRules.length > 0) {
      const rec =
        'Disable legacy FTP port 21 (or block it in firewall) and require SFTP with SSH keys for WordPress agency workflows.';
      findings.push({
        id: 'PORT-FTP-EXPOSED',
        severity: 'medium',
        title: 'FTP port 21 exposed on wordpress_agency profile',
        port: 21,
        detail:
          ftpListeners.length > 0
            ? `FTP listener active on ${ftpListeners.map((l) => `${l.localAddress}:${l.port}`).join(', ')}.`
            : 'Firewall permits public access to FTP port 21.',
        recommendation: rec,
        lockoutRisk: false,
      });
      recommendations.add(rec);
    }
  }

  if (profile === 'private_panel') {
    const publicWebRules = activeRules.filter(
      (r) =>
        r.action === 'ACCEPT' &&
        (portExpressionMatches(r.port, 80) ||
          portExpressionMatches(r.port, 443) ||
          [...MAIL_PORTS, ...FTP_PORTS, ...DNS_PORTS].some((p) => portExpressionMatches(r.port, p))) &&
        isWorldSourceIp(r.ip),
    );
    if (publicWebRules.length > 0) {
      const rec =
        'In private_panel mode, restrict public ACCEPT rules on web/mail/FTP/DNS ports to internal or VPN CIDRs where possible.';
      findings.push({
        id: 'PORT-PRIVATE-PANEL-PUBLIC-SURFACE',
        severity: 'medium',
        title: 'Public 0.0.0.0/0 firewall rules detected on private_panel profile',
        detail: `Found ${publicWebRules.length} world-open ACCEPT rule(s): ${publicWebRules.map((r) => `#${r.id}:${r.port}`).join(', ')}.`,
        recommendation: rec,
        lockoutRisk: false,
      });
      recommendations.add(rec);
    }

    const sshOpen = activeRules.filter(
      (r) => r.action === 'ACCEPT' && portExpressionMatches(r.port, 22) && isWorldSourceIp(r.ip),
    );
    if (sshOpen.length > 0) {
      const rec =
        'Restrict SSH port 22 ACCEPT rules to management VPN or bastion CIDRs after verifying secondary console access.';
      findings.push({
        id: 'PORT-SSH-OPEN',
        severity: 'low',
        title: 'SSH port 22 open to 0.0.0.0/0 on private_panel profile',
        port: 22,
        detail: `Firewall rule(s) ${sshOpen.map((r) => `#${r.id}`).join(', ')} allow SSH from 0.0.0.0/0.`,
        recommendation: rec,
        lockoutRisk: true,
      });
      recommendations.add(rec);
    }
  }

  // 5. IPv6 wildcard listeners without IPv6 firewall guard
  const ipv6WildcardListeners = parsedProbe.listeningPorts.filter((s) => s.scope === 'wildcard_v6');
  if (ipv6WildcardListeners.length > 0 && !parsedProbe.hasIpv6Guard) {
    const ports = [...new Set(ipv6WildcardListeners.map((s) => s.port))].sort((a, b) => a - b);
    const severity: PortExposureSeverity = parsedProbe.hasGlobalIpv6 ? 'critical' : 'low';
    const rec =
      'Configure an active ip6tables or nftables ip6/inet default-DROP INPUT policy mirroring IPv4 firewall rules before exposing :: listeners.';
    findings.push({
      id: 'PORT-IPV6-WILDCARD-UNGUARDED',
      severity,
      title: parsedProbe.hasGlobalIpv6
        ? 'Global IPv6 address and wildcard :: listeners active with no IPv6 firewall guard'
        : 'Wildcard :: listeners present with no IPv6 firewall guard detected',
      ports,
      detail: `Wildcard :: port(s) [${ports.join(', ')}] (globalIpv6=${String(parsedProbe.hasGlobalIpv6)}, ipv6Guard=${String(parsedProbe.hasIpv6Guard)}).`,
      recommendation: rec,
      lockoutRisk: parsedProbe.hasGlobalIpv6,
    });
    recommendations.add(rec);
  }

  if (firewallQueryError) {
    findings.push({
      id: 'PORT-FIREWALL-UNAVAILABLE',
      severity: 'info',
      title: 'HestiaCP firewall rules could not be retrieved',
      detail: firewallQueryError,
      recommendation: 'Verify HestiaCP firewall service and v-list-firewall access.',
      lockoutRisk: false,
    });
  }

  const penaltyBySeverity: Readonly<Record<PortExposureSeverity, number>> = {
    critical: 30,
    high: 20,
    medium: 10,
    low: 4,
    info: 0,
  };
  let exposureScore = 100;
  for (const f of findings) {
    exposureScore -= penaltyBySeverity[f.severity];
  }
  exposureScore = Math.max(0, Math.min(100, exposureScore));

  const hasCritical = findings.some((f) => f.severity === 'critical');
  const hasHighOrMedium = findings.some((f) => f.severity === 'high' || f.severity === 'medium');
  const grade: PortExposureGrade =
    hasCritical || exposureScore < 60
      ? 'exposed'
      : hasHighOrMedium || exposureScore < 85
        ? 'needs_review'
        : 'secure';

  const severityRank: Readonly<Record<PortExposureSeverity, number>> = {
    critical: 4,
    high: 3,
    medium: 2,
    low: 1,
    info: 0,
  };
  findings.sort((a, b) => severityRank[b.severity] - severityRank[a.severity] || a.id.localeCompare(b.id));

  return {
    profile,
    exposureScore,
    grade,
    listeningPorts: parsedProbe.listeningPorts,
    hasGlobalIpv6: parsedProbe.hasGlobalIpv6,
    hasIpv6Guard: parsedProbe.hasIpv6Guard,
    globalIpv6Addresses: parsedProbe.globalIpv6Addresses,
    findings,
    recommendations: [...recommendations],
    firewallSummary: {
      rulesInspected: activeRules.length,
      firewallAvailable,
      panelPort,
      webSystem,
      mailSystem,
      ftpSystem,
      dnsSystem,
    },
  };
}

/**
 * Registers the read-only `hestia_port_exposure_audit` ServerOps tool.
 */
export function registerPortExposureAuditTool(
  server: McpServer,
  executor: HestiaExecutor,
): void {
  const outputSchema = getToolOutputSchema('hestia_port_exposure_audit');

  server.registerTool(
    'hestia_port_exposure_audit',
    {
      title: 'Audit Listening Port & Firewall Exposure',
      description:
        'Cross-check live listening sockets (ss -tuln), global IPv6 addresses, and readable nft/ip6tables rules against v-list-firewall and v-list-sys-config for a chosen server security profile (public_hosting, cloudflare_origin, wordpress_agency, web_only_no_mail, private_panel).',
      inputSchema: z.object({
        profile: z
          .enum(SERVER_SECURITY_PROFILES)
          .optional()
          .describe(
            'Server security posture profile (public_hosting, cloudflare_origin, wordpress_agency, web_only_no_mail, private_panel). Defaults to public_hosting.',
          ),
        targetId: targetIdField,
      }),
      ...(outputSchema ? { outputSchema } : {}),
      annotations: PORT_AUDIT_READ_ANNOTATIONS,
    },
    async ({ profile, targetId }, ctx) => {
      const selectedProfile: ServerSecurityProfile = profile ?? 'public_hosting';
      const resolved = await executor.resolveTargetTransport(
        targetId,
        'hestia_port_exposure_audit',
      );
      if (!resolved.ok) {
        return resolved.errorResult;
      }

      const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
      if (transport.kind !== 'ssh' || !transport.executeRegisteredProbe) {
        return sshRequiredResult(
          target.id,
          'Port exposure audit requires an SSH target transport to inspect sockets and IPv6 state.',
        );
      }

      try {
        await reportToolProgress(ctx, 0, 3, 'Running socket and IPv6 exposure probe', secrets);
        const nonce = randomBytes(6).toString('hex');
        const probeRes = await transport.executeRegisteredProbe({
          targetId: target.id,
          probeId: EXT_PROBE_IDS.portExposureAudit,
          params: { nonce },
          timeoutMs: target.policy.timeoutMs,
          maxOutputBytes: Math.min(target.policy.maxOutputBytes, 131_072),
        });
        const earlyProbeFail = failClosedProbeResult({
          targetId: target.id,
          probeName: 'Port exposure probe',
          probeResult: probeRes,
          secrets,
        });
        if (earlyProbeFail) {
          return earlyProbeFail;
        }

        await reportToolProgress(ctx, 1, 3, 'Reading HestiaCP firewall and system config', secrets);
        let firewallRules: Record<string, unknown> | null = null;
        let firewallQueryError: string | undefined;
        try {
          const fwRes = await executeCatalogRead({
            transport,
            target,
            commandName: 'v-list-firewall',
            args: ['json'],
          });
          if (fwRes.ok) {
            firewallRules = extractParsedRecord(fwRes, secrets) ?? null;
            if (!firewallRules) {
              firewallQueryError = 'v-list-firewall returned non-JSON or empty output.';
            }
          } else {
            firewallQueryError = redactText(
              fwRes.stderr.trim() || `v-list-firewall exited ${fwRes.exitCode}`,
              secrets,
            );
          }
        } catch (error) {
          firewallQueryError = redactError(error, secrets);
        }

        let sysConfig: Record<string, unknown> | null = null;
        try {
          const cfgRes = await executeCatalogRead({
            transport,
            target,
            commandName: 'v-list-sys-config',
            args: ['json'],
          });
          if (cfgRes.ok) {
            sysConfig = extractParsedRecord(cfgRes, secrets) ?? null;
          }
        } catch {
          // Non-fatal: defaults to standard port 8083 and profile expectations.
        }

        await reportToolProgress(ctx, 2, 3, 'Evaluating exposure findings against security profile', secrets);
        const redactedStdout = redactText(probeRes.stdout, secrets);
        const parsedProbe = parsePortExposureOutput(redactedStdout, nonce, secrets);
        const nonceFail = failClosedProbeResult({
          targetId: target.id,
          probeName: 'Port exposure probe',
          probeResult: probeRes,
          nonceMatched: parsedProbe.nonceMatched,
          secrets,
        });
        if (nonceFail) {
          return nonceFail;
        }
        const evaluation = evaluatePortExposure({
          profile: selectedProfile,
          parsedProbe,
          firewallRules,
          sysConfig,
          ...(firewallQueryError ? { firewallQueryError } : {}),
        });

        await reportToolProgress(ctx, 3, 3, 'Completed port exposure audit', secrets);

        const lines: string[] = [];
        if (versionDriftWarning) {
          lines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
        }
        lines.push(
          `Port Exposure Audit (${target.id}, profile=${evaluation.profile}, grade=${evaluation.grade}, score=${evaluation.exposureScore}/100): listeningPorts=${evaluation.listeningPorts.length}, findings=${evaluation.findings.length}, globalIpv6=${String(evaluation.hasGlobalIpv6)}, ipv6Guard=${String(evaluation.hasIpv6Guard)}.`,
        );
        for (const f of evaluation.findings) {
          lines.push(`- [${f.severity.toUpperCase()}] ${f.id}: ${f.title} | ${f.detail}`);
        }
        if (redactedStdout.trim().length > 0) {
          lines.push(wrapUntrustedOutput('port_exposure_probe', redactedStdout));
        }

        return {
          content: [{ type: 'text', text: lines.join('\n\n') }],
          structuredContent: {
            ok: true,
            targetId: target.id,
            transport: transport.kind,
            detectedVersion,
            ...(versionDriftWarning ? { versionDriftWarning } : {}),
            nonceMatched: parsedProbe.nonceMatched,
            ...evaluation,
          },
        };
      } catch (error) {
        return transportErrorResult(target.id, error, secrets);
      }
    },
  );
}
