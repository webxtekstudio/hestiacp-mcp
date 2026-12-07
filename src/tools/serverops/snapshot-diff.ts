import type { CallToolResult, McpServer, ToolAnnotations } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { runHardeningAdvisor } from '../../advisor/engine.js';
import { ADVISOR_CATEGORIES, ADVISOR_SEVERITIES } from '../../advisor/types.js';
import { TOOL_OUTPUT_SCHEMAS } from '../../protocol/output-schemas.js';
import { isDomainAllowedByScope, isUserAllowedByScope } from '../../security/policy.js';
import { redactText } from '../../security/redact.js';
import { validateArgValue } from '../../security/validators.js';
import type { HestiaExecutor } from '../executor.js';
import {
  executeCatalogRead,
  extractParsedRecord,
  FORBIDDEN_JSON_KEYS,
  invalidArgsResult,
  parseMarkerSections,
  safeJsonParseStrict,
  targetIdField,
  transportErrorResult,
} from '../shared.js';
import {
  INTERNAL_SENSITIVE_PORTS,
  parseCrowdsecBouncersList,
  parseKeyValueLines,
  parseOptionalInt,
  parseServicesStatusMap,
  parseSnapshotDomainsSection,
  parseSocketsList,
  parseSshdKv,
  parseSysctlKv,
} from './parsers.js';

const OPS_SNAPSHOT_MAX_BYTES = 131_072;
const OPS_DIFF_MAX_BYTES = 262_144;

function hasForbiddenJsonKey(value: unknown, seen = new Set<object>()): boolean {
  if (value === null || typeof value !== 'object') {
    return false;
  }
  if (seen.has(value)) {
    return false;
  }
  seen.add(value);
  if (Array.isArray(value)) {
    return value.some((item) => hasForbiddenJsonKey(item, seen));
  }
  for (const key of Object.getOwnPropertyNames(value)) {
    if (FORBIDDEN_JSON_KEYS.has(key)) {
      return true;
    }
    const prop = (value as Record<string, unknown>)[key];
    if (hasForbiddenJsonKey(prop, seen)) {
      return true;
    }
  }
  return false;
}

function rejectForbiddenObjectKeys<T extends z.ZodTypeAny>(schema: T) {
  return z.preprocess((val) => {
    if (val !== null && typeof val === 'object' && hasForbiddenJsonKey(val)) {
      return Symbol.for('hestia.forbidden_json_key');
    }
    return val;
  }, schema);
}

const safeSnapshotKeySchema = z
  .string()
  .min(1)
  .max(128)
  .refine((key) => !FORBIDDEN_JSON_KEYS.has(key), {
    message: 'Forbidden object property key.',
  });

const HardeningSnapshotEntrySchema = z
  .object({
    id: z.string().min(1).max(32),
    status: z.enum(['pass', 'fail', 'accepted', 'skip']),
    severity: z.enum(ADVISOR_SEVERITIES),
  })
  .strict();

export type HardeningSnapshotEntry = z.infer<typeof HardeningSnapshotEntrySchema>;

export const OpsSnapshotSchema = rejectForbiddenObjectKeys(
  z
    .object({
      schemaVersion: z.union([z.literal(1), z.literal(2)]),
      capturedAt: z.string().min(1).max(64),
      targetId: z.string().min(1).max(64),
      scope: z.enum(['ssh-full', 'api-partial']),
      hestiaVersion: z.string().max(32).nullable(),
      services: z.record(safeSnapshotKeySchema, z.enum(['running', 'stopped', 'unknown'])),
      listeningSockets: z.array(
        z
          .object({
            proto: z.string().max(16),
            localAddress: z.string().max(128),
            port: z.number().int().min(0).max(65535),
          })
          .strict(),
      ),
      sshd: z.record(safeSnapshotKeySchema, z.string().max(128)),
      sysctl: z.record(safeSnapshotKeySchema, z.string().max(128)),
      fail2banJails: z.record(safeSnapshotKeySchema, z.number().int().min(0)),
      crowdsecBouncers: z.array(
        z
          .object({
            name: z.string().max(128),
            type: z.string().max(64),
            valid: z.boolean(),
          })
          .strict(),
      ),
      domains: z.array(
        z
          .object({
            user: z.string().max(64),
            domain: z.string().max(255),
            ssl: z.boolean(),
            sslForce: z.boolean(),
            backend: z.string().max(128),
            suspended: z.boolean(),
          })
          .strict(),
      ),
      apt: z
        .object({
          pendingUpgrades: z.number().int().min(0).nullable(),
          securityUpgrades: z.number().int().min(0).nullable(),
        })
        .strict(),
      rebootRequired: z.boolean().nullable(),
      hardening: z.array(HardeningSnapshotEntrySchema).optional(),
      truncated: z.boolean().optional(),
    })
    .strict(),
);

export type OpsSnapshot = z.infer<typeof OpsSnapshotSchema>;

function fitSnapshotToByteLimit(snapshot: OpsSnapshot): OpsSnapshot {
  let current: OpsSnapshot = snapshot;
  if (Buffer.byteLength(JSON.stringify(current), 'utf8') <= OPS_SNAPSHOT_MAX_BYTES) {
    return current;
  }

  let domains = [...current.domains];
  let sockets = [...current.listeningSockets];
  while (
    Buffer.byteLength(
      JSON.stringify({ ...current, domains, listeningSockets: sockets, truncated: true }),
      'utf8',
    ) > OPS_SNAPSHOT_MAX_BYTES &&
    (domains.length > 0 || sockets.length > 0)
  ) {
    if (domains.length > 0) {
      domains = domains.slice(0, Math.floor(domains.length / 2));
    } else if (sockets.length > 0) {
      sockets = sockets.slice(0, Math.floor(sockets.length / 2));
    }
  }
  current = {
    ...current,
    domains,
    listeningSockets: sockets,
    truncated: true,
  };
  return current;
}

interface OpsDiffChange {
  readonly category:
    | 'version'
    | 'service'
    | 'socket'
    | 'sshd'
    | 'sysctl'
    | 'fail2ban'
    | 'crowdsec'
    | 'domain'
    | 'apt'
    | 'reboot'
    | 'hardening';
  readonly key: string;
  readonly severity: 'critical' | 'warn' | 'info';
  readonly regression: boolean;
  readonly before: unknown;
  readonly after: unknown;
  readonly message: string;
}

export interface HardeningDiffEntry {
  readonly id: string;
  readonly beforeStatus: 'pass' | 'fail' | 'accepted' | 'skip' | null;
  readonly afterStatus: 'pass' | 'fail' | 'accepted' | 'skip' | null;
  readonly severity: string;
  readonly message: string;
}

function mapAdvisorSeverityToDiff(severity: string): 'critical' | 'warn' | 'info' {
  if (severity === 'critical' || severity === 'high') return 'critical';
  if (severity === 'medium' || severity === 'low') return 'warn';
  return 'info';
}

function computeOpsDiff(before: OpsSnapshot, after: OpsSnapshot): {
  readonly summary: {
    readonly totalChanges: number;
    readonly criticalCount: number;
    readonly warnCount: number;
    readonly infoCount: number;
    readonly regressionsCount: number;
    readonly hardeningRegressionsCount: number;
    readonly hardeningFixesCount: number;
  };
  readonly regressions: readonly OpsDiffChange[];
  readonly changes: readonly OpsDiffChange[];
  readonly hardeningRegressions: readonly HardeningDiffEntry[];
  readonly hardeningFixes: readonly HardeningDiffEntry[];
} {
  const changes: OpsDiffChange[] = [];
  const hardeningRegressions: HardeningDiffEntry[] = [];
  const hardeningFixes: HardeningDiffEntry[] = [];

  if (before.hestiaVersion !== after.hestiaVersion) {
    changes.push({
      category: 'version',
      key: 'hestiaVersion',
      severity: 'info',
      regression: false,
      before: before.hestiaVersion,
      after: after.hestiaVersion,
      message: `HestiaCP version changed from ${String(before.hestiaVersion)} to ${String(after.hestiaVersion)}.`,
    });
  }

  const allServices = new Set([
    ...Object.keys(before.services),
    ...Object.keys(after.services),
  ]);
  for (const svc of [...allServices].sort()) {
    const bState = before.services[svc];
    const aState = after.services[svc];
    if (bState === aState) continue;
    if (bState === 'running' && (aState === 'stopped' || aState === 'unknown')) {
      changes.push({
        category: 'service',
        key: svc,
        severity: 'critical',
        regression: true,
        before: bState,
        after: aState,
        message: `Service "${svc}" transitioned from running to ${aState}.`,
      });
    } else if (bState === 'running' && aState === undefined) {
      changes.push({
        category: 'service',
        key: svc,
        severity: 'warn',
        regression: true,
        before: bState,
        after: null,
        message: `Running service "${svc}" is no longer present.`,
      });
    } else {
      changes.push({
        category: 'service',
        key: svc,
        severity: 'info',
        regression: false,
        before: bState ?? null,
        after: aState ?? null,
        message: `Service "${svc}" state changed from ${String(bState ?? 'absent')} to ${String(aState ?? 'absent')}.`,
      });
    }
  }

  const socketKey = (s: { proto: string; localAddress: string; port: number }) =>
    `${s.proto}|${s.localAddress}|${s.port}`;
  const beforeSockets = new Map(before.listeningSockets.map((s) => [socketKey(s), s]));
  const afterSockets = new Map(after.listeningSockets.map((s) => [socketKey(s), s]));
  for (const [key, s] of [...afterSockets.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    if (beforeSockets.has(key)) continue;
    const isWildcard =
      s.localAddress === '0.0.0.0' ||
      s.localAddress === '[::]' ||
      s.localAddress === '::' ||
      s.localAddress === '*';
    const isSensitive = isWildcard && INTERNAL_SENSITIVE_PORTS.has(s.port);
    changes.push({
      category: 'socket',
      key,
      severity: isSensitive ? 'critical' : 'warn',
      regression: true,
      before: null,
      after: key,
      message: isSensitive
        ? `New wildcard listener on sensitive internal port ${s.port} (${s.proto} ${s.localAddress}).`
        : `New listening socket opened (${s.proto} ${s.localAddress}:${s.port}).`,
    });
  }
  for (const [key] of [...beforeSockets.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    if (!afterSockets.has(key)) {
      changes.push({
        category: 'socket',
        key,
        severity: 'info',
        regression: false,
        before: key,
        after: null,
        message: `Listening socket closed (${key}).`,
      });
    }
  }

  const allSshdKeys = new Set([...Object.keys(before.sshd), ...Object.keys(after.sshd)]);
  for (const key of [...allSshdKeys].sort()) {
    const bVal = before.sshd[key];
    const aVal = after.sshd[key];
    if (bVal === aVal) continue;
    const isCriticalRegression =
      (key === 'permitrootlogin' && aVal?.toLowerCase() === 'yes' && bVal?.toLowerCase() !== 'yes') ||
      (key === 'passwordauthentication' &&
        aVal?.toLowerCase() === 'yes' &&
        bVal?.toLowerCase() !== 'yes');
    changes.push({
      category: 'sshd',
      key,
      severity: isCriticalRegression ? 'critical' : 'warn',
      regression: isCriticalRegression || aVal === undefined,
      before: bVal ?? null,
      after: aVal ?? null,
      message: `SSHD "${key}" changed from ${String(bVal ?? 'unset')} to ${String(aVal ?? 'unset')}.`,
    });
  }

  const allSysctlKeys = new Set([...Object.keys(before.sysctl), ...Object.keys(after.sysctl)]);
  for (const key of [...allSysctlKeys].sort()) {
    const bVal = before.sysctl[key];
    const aVal = after.sysctl[key];
    if (bVal === aVal) continue;
    const weakened =
      (key === 'net.ipv4.tcp_syncookies' && bVal === '1' && aVal !== '1') ||
      (key === 'net.ipv4.conf.all.rp_filter' && bVal === '1' && aVal === '0') ||
      (key === 'fs.suid_dumpable' && bVal === '0' && aVal !== '0');
    changes.push({
      category: 'sysctl',
      key,
      severity: weakened ? 'critical' : 'warn',
      regression: weakened,
      before: bVal ?? null,
      after: aVal ?? null,
      message: `Sysctl "${key}" changed from ${String(bVal ?? 'unset')} to ${String(aVal ?? 'unset')}.`,
    });
  }

  const allJails = new Set([
    ...Object.keys(before.fail2banJails),
    ...Object.keys(after.fail2banJails),
  ]);
  for (const jail of [...allJails].sort()) {
    const bCnt = before.fail2banJails[jail];
    const aCnt = after.fail2banJails[jail];
    if (bCnt === aCnt) continue;
    const removed = bCnt !== undefined && aCnt === undefined;
    changes.push({
      category: 'fail2ban',
      key: jail,
      severity: removed ? 'warn' : 'info',
      regression: removed,
      before: bCnt ?? null,
      after: aCnt ?? null,
      message: removed
        ? `Fail2Ban jail "${jail}" is no longer active.`
        : `Fail2Ban jail "${jail}" ban count changed from ${String(bCnt ?? 'none')} to ${String(aCnt ?? 'none')}.`,
    });
  }

  const beforeBouncers = new Map(before.crowdsecBouncers.map((b) => [b.name, b]));
  const afterBouncers = new Map(after.crowdsecBouncers.map((b) => [b.name, b]));
  for (const name of [...new Set([...beforeBouncers.keys(), ...afterBouncers.keys()])].sort()) {
    const bObj = beforeBouncers.get(name);
    const aObj = afterBouncers.get(name);
    if (bObj?.valid === aObj?.valid && bObj?.type === aObj?.type) continue;
    const lostValidity = Boolean(bObj?.valid && (!aObj || !aObj.valid));
    changes.push({
      category: 'crowdsec',
      key: name,
      severity: lostValidity ? 'critical' : 'info',
      regression: lostValidity,
      before: bObj ?? null,
      after: aObj ?? null,
      message: lostValidity
        ? `CrowdSec bouncer "${name}" is no longer valid/present.`
        : `CrowdSec bouncer "${name}" status updated.`,
    });
  }

  const domainKey = (d: { user: string; domain: string }) => `${d.user}/${d.domain}`;
  const beforeDomains = new Map(before.domains.map((d) => [domainKey(d), d]));
  const afterDomains = new Map(after.domains.map((d) => [domainKey(d), d]));
  for (const key of [...new Set([...beforeDomains.keys(), ...afterDomains.keys()])].sort()) {
    const bDom = beforeDomains.get(key);
    const aDom = afterDomains.get(key);
    if (!bDom && aDom) {
      changes.push({
        category: 'domain',
        key,
        severity: 'info',
        regression: false,
        before: null,
        after: aDom,
        message: `Web domain "${key}" was added.`,
      });
      continue;
    }
    if (bDom && !aDom) {
      changes.push({
        category: 'domain',
        key,
        severity: 'warn',
        regression: true,
        before: bDom,
        after: null,
        message: `Web domain "${key}" was removed.`,
      });
      continue;
    }
    if (bDom && aDom) {
      if (bDom.ssl && !aDom.ssl) {
        changes.push({
          category: 'domain',
          key: `${key}:ssl`,
          severity: 'critical',
          regression: true,
          before: bDom.ssl,
          after: aDom.ssl,
          message: `SSL was disabled on web domain "${key}".`,
        });
      } else if (bDom.sslForce && !aDom.sslForce) {
        changes.push({
          category: 'domain',
          key: `${key}:sslForce`,
          severity: 'warn',
          regression: true,
          before: bDom.sslForce,
          after: aDom.sslForce,
          message: `Force-HTTPS was disabled on web domain "${key}".`,
        });
      }
      if (!bDom.suspended && aDom.suspended) {
        changes.push({
          category: 'domain',
          key: `${key}:suspended`,
          severity: 'warn',
          regression: true,
          before: bDom.suspended,
          after: aDom.suspended,
          message: `Web domain "${key}" became suspended.`,
        });
      }
      if (bDom.backend !== aDom.backend) {
        changes.push({
          category: 'domain',
          key: `${key}:backend`,
          severity: 'info',
          regression: false,
          before: bDom.backend,
          after: aDom.backend,
          message: `Web domain "${key}" backend changed from "${bDom.backend}" to "${aDom.backend}".`,
        });
      }
    }
  }

  if (
    before.apt.securityUpgrades !== after.apt.securityUpgrades &&
    after.apt.securityUpgrades !== null &&
    (before.apt.securityUpgrades === null || after.apt.securityUpgrades > before.apt.securityUpgrades)
  ) {
    changes.push({
      category: 'apt',
      key: 'securityUpgrades',
      severity: 'warn',
      regression: true,
      before: before.apt.securityUpgrades,
      after: after.apt.securityUpgrades,
      message: `Pending APT security upgrades increased from ${String(before.apt.securityUpgrades)} to ${String(after.apt.securityUpgrades)}.`,
    });
  } else if (before.apt.pendingUpgrades !== after.apt.pendingUpgrades) {
    changes.push({
      category: 'apt',
      key: 'pendingUpgrades',
      severity: 'info',
      regression: false,
      before: before.apt.pendingUpgrades,
      after: after.apt.pendingUpgrades,
      message: `Pending APT upgrades changed from ${String(before.apt.pendingUpgrades)} to ${String(after.apt.pendingUpgrades)}.`,
    });
  }

  if (before.rebootRequired !== after.rebootRequired) {
    const becameRequired = after.rebootRequired === true;
    changes.push({
      category: 'reboot',
      key: 'rebootRequired',
      severity: becameRequired ? 'warn' : 'info',
      regression: becameRequired,
      before: before.rebootRequired,
      after: after.rebootRequired,
      message: becameRequired
        ? 'Host now reports a pending reboot is required.'
        : `Host reboot-required state changed from ${String(before.rebootRequired)} to ${String(after.rebootRequired)}.`,
    });
  }

  // Hardening v2 diff (only when both snapshots carry hardening state; backward-compatible with v1)
  if (before.hardening && after.hardening) {
    const beforeHardening = new Map(before.hardening.map((h) => [h.id, h]));
    const afterHardening = new Map(after.hardening.map((h) => [h.id, h]));
    const allIds = [...new Set([...beforeHardening.keys(), ...afterHardening.keys()])].sort();

    for (const id of allIds) {
      const bEntry = beforeHardening.get(id);
      const aEntry = afterHardening.get(id);
      const bStatus = bEntry?.status ?? null;
      const aStatus = aEntry?.status ?? null;
      if (bStatus === aStatus) continue;

      // Accepted checks are never treated as regressions.
      if (aStatus === 'accepted') {
        continue;
      }

      if (aStatus === 'fail' && (bStatus === 'pass' || bStatus === 'skip' || bStatus === null)) {
        const severity = aEntry!.severity;
        const msg = `Hardening check ${id} regressed from ${String(bStatus ?? 'absent')} to fail (severity=${severity}).`;
        hardeningRegressions.push({
          id,
          beforeStatus: bStatus,
          afterStatus: aStatus,
          severity,
          message: msg,
        });
        changes.push({
          category: 'hardening',
          key: id,
          severity: mapAdvisorSeverityToDiff(severity),
          regression: true,
          before: bStatus,
          after: aStatus,
          message: msg,
        });
      } else if (bStatus === 'fail' && aStatus === 'pass') {
        const severity = aEntry!.severity;
        const msg = `Hardening check ${id} was remediated (fail -> pass).`;
        hardeningFixes.push({
          id,
          beforeStatus: bStatus,
          afterStatus: aStatus,
          severity,
          message: msg,
        });
        changes.push({
          category: 'hardening',
          key: id,
          severity: 'info',
          regression: false,
          before: bStatus,
          after: aStatus,
          message: msg,
        });
      }
    }
  }

  const regressions = changes.filter((c) => c.regression);
  const criticalCount = changes.filter((c) => c.severity === 'critical').length;
  const warnCount = changes.filter((c) => c.severity === 'warn').length;
  const infoCount = changes.filter((c) => c.severity === 'info').length;

  return {
    summary: {
      totalChanges: changes.length,
      criticalCount,
      warnCount,
      infoCount,
      regressionsCount: regressions.length,
      hardeningRegressionsCount: hardeningRegressions.length,
      hardeningFixesCount: hardeningFixes.length,
    },
    regressions,
    changes,
    hardeningRegressions,
    hardeningFixes,
  };
}

async function captureOpsSnapshot(
  executor: HestiaExecutor,
  targetId: string | undefined,
  toolName: string,
): Promise<
  | {
      readonly ok: true;
      readonly snapshot: OpsSnapshot;
      readonly detectedVersion: string | null;
      readonly versionDriftWarning: string | undefined;
    }
  | { readonly ok: false; readonly errorResult: CallToolResult }
> {
  const resolved = await executor.resolveTargetTransport(targetId, toolName);
  if (!resolved.ok) {
    return { ok: false, errorResult: resolved.errorResult };
  }

  const { target, transport, detectedVersion, versionDriftWarning, secrets } = resolved;
  const capturedAt = new Date().toISOString();

  if (transport.kind === 'ssh' && transport.runStaticHealthCheck) {
    try {
      const res = await transport.runStaticHealthCheck({
        targetId: target.id,
        checkId: 'ops_snapshot_probe',
        timeoutMs: target.policy.timeoutMs,
        maxOutputBytes: Math.min(target.policy.maxOutputBytes, OPS_SNAPSHOT_MAX_BYTES),
      });
      const redactedStdout = redactText(res.stdout, secrets);
      const sections = parseMarkerSections(redactedStdout);

      const verLine = (sections['VERSION'] ?? []).join('\n');
      const verMatch = verLine.match(
        /VERSION=['"]?([0-9]+\.[0-9]+\.[0-9]+[a-zA-Z0-9._-]*)['"]?/,
      );
      const hestiaVersion = verMatch?.[1] ?? detectedVersion;

      const services = parseServicesStatusMap(sections['SERVICES'] ?? [], secrets) ?? {};
      const listeningSockets = parseSocketsList(sections['SOCKETS'] ?? [], secrets);
      const sshd = parseSshdKv(sections['SSHD'] ?? [], secrets);
      const sysctl = parseSysctlKv(sections['SYSCTL'] ?? [], secrets);

      const fail2banJails: Record<string, number> = {};
      const f2bKv = parseKeyValueLines(sections['FAIL2BAN_COUNTS'] ?? [], secrets);
      for (const [jail, val] of Object.entries(f2bKv)) {
        if (FORBIDDEN_JSON_KEYS.has(jail)) continue;
        const cnt = parseOptionalInt(val);
        if (cnt !== null && cnt >= 0) {
          fail2banJails[jail.slice(0, 64)] = cnt;
        }
      }

      const crowdsecBouncers = parseCrowdsecBouncersList(
        sections['CROWDSEC_BOUNCERS'] ?? [],
        secrets,
      );
      const domains = parseSnapshotDomainsSection(sections['DOMAINS'] ?? [], secrets).filter(
        (entry) =>
          isUserAllowedByScope(target.policy, entry.user, false).ok &&
          (target.policy.allowedDomains === undefined ||
            isDomainAllowedByScope(entry.domain, target.policy.allowedDomains)),
      );

      const aptKv = parseKeyValueLines(sections['APT'] ?? [], secrets);
      const pendingUpgrades = parseOptionalInt(aptKv['pending']);
      const securityUpgrades = parseOptionalInt(aptKv['security']);

      const rebootLine = (sections['REBOOT'] ?? []).join('\n');
      const rebootRequired = rebootLine.includes('REBOOT_REQUIRED=yes')
        ? true
        : rebootLine.includes('REBOOT_REQUIRED=no')
          ? false
          : null;

      let hardening: HardeningSnapshotEntry[] = [];
      try {
        const advisorResult = await runHardeningAdvisor({
          target,
          transport,
          categories: ADVISOR_CATEGORIES,
          includePassed: true,
          detectedVersion: hestiaVersion,
          secrets,
          fallbackSections: {
            ...sections,
            CROWDSEC: sections['CROWDSEC_BOUNCERS'] ?? [],
          },
        });
        hardening = advisorResult.allEvaluations
          .map((item) => ({
            id: item.id,
            status: item.status,
            severity: item.severity,
          }))
          .sort((a, b) => a.id.localeCompare(b.id));
      } catch {
        hardening = [];
      }

      const snapshot = fitSnapshotToByteLimit({
        schemaVersion: 2,
        capturedAt,
        targetId: target.id,
        scope: 'ssh-full',
        hestiaVersion,
        services,
        listeningSockets,
        sshd,
        sysctl,
        fail2banJails,
        crowdsecBouncers,
        domains,
        apt: {
          pendingUpgrades: pendingUpgrades !== null && pendingUpgrades >= 0 ? pendingUpgrades : null,
          securityUpgrades:
            securityUpgrades !== null && securityUpgrades >= 0 ? securityUpgrades : null,
        },
        rebootRequired,
        hardening,
        ...(res.truncated ? { truncated: true } : {}),
      });

      return { ok: true, snapshot, detectedVersion, versionDriftWarning };
    } catch (error) {
      return { ok: false, errorResult: transportErrorResult(target.id, error, secrets) };
    }
  }

  // API partial fallback
  try {
    const services: Record<string, 'running' | 'stopped' | 'unknown'> = {};
    try {
      const svcRes = await executeCatalogRead({
        transport,
        target,
        commandName: 'v-list-sys-services',
        args: ['json'],
      });
      const svcMap = svcRes.ok ? extractParsedRecord(svcRes, secrets) : undefined;
      if (svcMap) {
        for (const svcName of Object.keys(svcMap).sort()) {
          if (FORBIDDEN_JSON_KEYS.has(svcName) || svcName.length === 0) continue;
          const entry = svcMap[svcName];
          const state =
            entry !== null && typeof entry === 'object'
              ? String((entry as Record<string, unknown>)['STATE'] ?? '').toLowerCase()
              : '';
          services[svcName.slice(0, 64)] =
            state === 'running' ? 'running' : state === 'stopped' ? 'stopped' : 'unknown';
        }
      }
    } catch {
      // Best effort in api-partial mode.
    }

    const domains: Array<{
      user: string;
      domain: string;
      ssl: boolean;
      sslForce: boolean;
      backend: string;
      suspended: boolean;
    }> = [];
    try {
      const usersRes = await executeCatalogRead({
        transport,
        target,
        commandName: 'v-list-users',
        args: ['json'],
      });
      const usersMap = usersRes.ok ? extractParsedRecord(usersRes, secrets) : undefined;
      const users = usersMap
        ? Object.keys(usersMap)
            .filter(
              (u) =>
                validateArgValue('user', u).ok &&
                isUserAllowedByScope(target.policy, u, false).ok,
            )
            .slice(0, 20)
        : [];
      for (const account of users) {
        const webRes = await executeCatalogRead({
          transport,
          target,
          commandName: 'v-list-web-domains',
          args: [account, 'json'],
        });
        const webMap = webRes.ok ? extractParsedRecord(webRes, secrets) : undefined;
        if (!webMap) continue;
        for (const [domainName, rawEntry] of Object.entries(webMap)) {
          if (FORBIDDEN_JSON_KEYS.has(domainName) || domainName.length === 0) continue;
          if (
            target.policy.allowedDomains !== undefined &&
            !isDomainAllowedByScope(domainName, target.policy.allowedDomains)
          ) {
            continue;
          }
          const entry =
            rawEntry !== null && typeof rawEntry === 'object'
              ? (rawEntry as Record<string, unknown>)
              : {};
          domains.push({
            user: account.slice(0, 64),
            domain: domainName.slice(0, 255),
            ssl: String(entry['SSL'] ?? '').toLowerCase() === 'yes',
            sslForce: String(entry['SSL_FORCE'] ?? '').toLowerCase() === 'yes',
            backend: String(entry['BACKEND'] ?? entry['TPL'] ?? '').slice(0, 128),
            suspended: String(entry['SUSPENDED'] ?? '').toLowerCase() === 'yes',
          });
        }
      }
      domains.sort((a, b) => a.user.localeCompare(b.user) || a.domain.localeCompare(b.domain));
    } catch {
      // Best effort in api-partial mode.
    }

    const snapshot = fitSnapshotToByteLimit({
      schemaVersion: 2,
      capturedAt,
      targetId: target.id,
      scope: 'api-partial',
      hestiaVersion: detectedVersion,
      services,
      listeningSockets: [],
      sshd: {},
      sysctl: {},
      fail2banJails: {},
      crowdsecBouncers: [],
      domains,
      apt: { pendingUpgrades: null, securityUpgrades: null },
      rebootRequired: null,
      hardening: [],
    });

    return { ok: true, snapshot, detectedVersion, versionDriftWarning };
  } catch (error) {
    return { ok: false, errorResult: transportErrorResult(target.id, error, secrets) };
  }
}

/**
 * Registers baseline operations snapshot capture and local/live diffing tools.
 */
export function registerSnapshotDiffTools(
  server: McpServer,
  executor: HestiaExecutor,
  readAnnotations: ToolAnnotations,
): void {
  server.registerTool(
    'hestia_ops_snapshot',
    {
      title: 'Capture Baseline Operations Snapshot',
      description:
        'Capture a compact, redacted baseline operational digest (v2, <= 128 KiB) covering services, listening sockets, sshd/sysctl subset, Fail2Ban ban counts, CrowdSec bouncers, web domain summary, APT pending counts, reboot state, and Hardening Advisor check states.',
      inputSchema: z.object({
        targetId: targetIdField,
      }),
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_ops_snapshot,
      annotations: readAnnotations,
    },
    async ({ targetId }) => {
      const captured = await captureOpsSnapshot(executor, targetId, 'hestia_ops_snapshot');
      if (!captured.ok) {
        return captured.errorResult;
      }

      const { snapshot, detectedVersion, versionDriftWarning } = captured;
      const lines: string[] = [];
      if (versionDriftWarning) {
        lines.push(`[VERSION DRIFT WARNING] ${versionDriftWarning}`);
      }
      lines.push(
        `Ops Snapshot (${snapshot.targetId}, schemaVersion=${snapshot.schemaVersion}, scope=${snapshot.scope}): services=${Object.keys(snapshot.services).length}, sockets=${snapshot.listeningSockets.length}, domains=${snapshot.domains.length}, hardening=${snapshot.hardening?.length ?? 0}, rebootRequired=${String(snapshot.rebootRequired)}`,
      );
      lines.push(JSON.stringify(snapshot, null, 2));

      return {
        content: [{ type: 'text', text: lines.join('\n\n') }],
        structuredContent: {
          ok: true,
          targetId: snapshot.targetId,
          scope: snapshot.scope,
          detectedVersion,
          ...(versionDriftWarning ? { versionDriftWarning } : {}),
          snapshot,
        },
      };
    },
  );

  server.registerTool(
    'hestia_ops_diff',
    {
      title: 'Diff Baseline Operations Snapshots',
      description:
        'Compare a baseline hestia_ops_snapshot (v1 or v2) against a second snapshot (100% locally with zero network calls) or against a live target capture, classifying changes, regressions, hardeningRegressions, and hardeningFixes.',
      inputSchema: z.object({
        before: z
          .union([OpsSnapshotSchema, z.string()])
          .describe('Baseline snapshot captured by hestia_ops_snapshot.'),
        after: z
          .union([OpsSnapshotSchema, z.string()])
          .optional()
          .describe('Optional post-change snapshot; omit to capture live state via targetId.'),
        targetId: targetIdField,
      }),
      outputSchema: TOOL_OUTPUT_SCHEMAS.hestia_ops_diff,
      annotations: readAnnotations,
    },
    async ({ before, after, targetId }) => {
      if (hasForbiddenJsonKey(before) || hasForbiddenJsonKey(after)) {
        return invalidArgsResult(
          'Snapshot input contains forbidden object property keys (__proto__, constructor, prototype).',
        );
      }

      const serializedSize = Buffer.byteLength(
        JSON.stringify({ before, ...(after !== undefined ? { after } : {}) }),
        'utf8',
      );
      if (serializedSize > OPS_DIFF_MAX_BYTES) {
        return invalidArgsResult(
          `Snapshot diff payload (${serializedSize} bytes) exceeds maximum allowed ${OPS_DIFF_MAX_BYTES} bytes (256 KiB).`,
        );
      }

      const parseSnapshotInput = (
        raw: unknown,
        label: string,
      ): { readonly ok: true; readonly snapshot: OpsSnapshot } | { readonly ok: false; readonly reason: string } => {
        let candidate: unknown = raw;
        if (typeof raw === 'string') {
          const parsedJson = safeJsonParseStrict(raw);
          if (!parsedJson.ok) {
            return {
              ok: false,
              reason: `Invalid ${label} JSON snapshot or forbidden property key detected.`,
            };
          }
          candidate = parsedJson.value;
        }
        if (hasForbiddenJsonKey(candidate)) {
          return {
            ok: false,
            reason: `Snapshot "${label}" contains forbidden property keys.`,
          };
        }
        const validated = OpsSnapshotSchema.safeParse(candidate);
        if (!validated.success) {
          return {
            ok: false,
            reason: `Invalid ${label} snapshot schema: ${validated.error.issues[0]?.message ?? 'validation failed'}`,
          };
        }
        return { ok: true, snapshot: validated.data };
      };

      const parsedBefore = parseSnapshotInput(before, 'before');
      if (!parsedBefore.ok) {
        return invalidArgsResult(parsedBefore.reason);
      }

      let afterSnapshot: OpsSnapshot;
      let mode: 'local' | 'live';
      if (after !== undefined) {
        const parsedAfter = parseSnapshotInput(after, 'after');
        if (!parsedAfter.ok) {
          return invalidArgsResult(parsedAfter.reason);
        }
        afterSnapshot = parsedAfter.snapshot;
        mode = 'local';
      } else {
        const captured = await captureOpsSnapshot(executor, targetId, 'hestia_ops_diff');
        if (!captured.ok) {
          return captured.errorResult;
        }
        afterSnapshot = captured.snapshot;
        mode = 'live';
      }

      const diff = computeOpsDiff(parsedBefore.snapshot, afterSnapshot);
      const lines = [
        `Ops Diff (${mode}, ${parsedBefore.snapshot.targetId} -> ${afterSnapshot.targetId}): changes=${diff.summary.totalChanges}, regressions=${diff.summary.regressionsCount}, hardeningRegressions=${diff.summary.hardeningRegressionsCount}, hardeningFixes=${diff.summary.hardeningFixesCount}, critical=${diff.summary.criticalCount}, warn=${diff.summary.warnCount}, info=${diff.summary.infoCount}`,
      ];
      for (const ch of diff.changes) {
        lines.push(`- [${ch.severity.toUpperCase()}${ch.regression ? '/REGRESSION' : ''}] ${ch.message}`);
      }

      return {
        content: [{ type: 'text', text: lines.join('\n') }],
        structuredContent: {
          ok: true,
          mode,
          beforeTargetId: parsedBefore.snapshot.targetId,
          afterTargetId: afterSnapshot.targetId,
          ...diff,
        },
      };
    },
  );
}
