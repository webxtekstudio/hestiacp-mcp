import { z } from 'zod';

const commonOutcomeFields = {
  ok: z.boolean(),
  targetId: z.string().optional(),
  reasonCode: z.string().optional(),
  reason: z.string().optional(),
  detectedVersion: z.string().nullable().optional(),
  versionDriftWarning: z.string().optional(),
};

function makeStructuredOutputSchema<T extends z.ZodRawShape>(extraFields: T) {
  return z
    .object({
      ...commonOutcomeFields,
      ...extraFields,
    })
    .passthrough();
}

export const TOOL_OUTPUT_SCHEMAS = {
  hestia_get_capabilities: makeStructuredOutputSchema({
    catalog: z.record(z.string(), z.unknown()).optional(),
    defaultTargetId: z.string().optional(),
    defaultPolicy: z.record(z.string(), z.unknown()).optional(),
    targets: z.array(z.record(z.string(), z.unknown())).optional(),
    overlay: z.record(z.string(), z.unknown()).optional(),
    surface: z.record(z.string(), z.unknown()).optional(),
  }),

  hestia_host_scorecard: makeStructuredOutputSchema({
    scope: z.enum(['ssh-full', 'api-partial']).optional(),
    transport: z.enum(['api', 'ssh']).optional(),
    score: z.number().min(0).max(100).optional(),
    grade: z.enum(['healthy', 'degraded', 'critical']).optional(),
    pillars: z.record(z.string(), z.unknown()).optional(),
    findings: z.array(z.record(z.string(), z.unknown())).optional(),
  }),

  hestia_host_hardening_advisor: makeStructuredOutputSchema({
    scope: z.string().optional(),
    transport: z.enum(['api', 'ssh']).optional(),
    platform: z.record(z.string(), z.unknown()).optional(),
    acceptedChecks: z.array(z.string()).optional(),
    summary: z.record(z.string(), z.unknown()).optional(),
    byCategory: z.array(z.record(z.string(), z.unknown())).optional(),
    findings: z.array(z.record(z.string(), z.unknown())).optional(),
    warnings: z.array(z.string()).optional(),
  }),

  hestia_ops_snapshot: makeStructuredOutputSchema({
    scope: z.string().optional(),
    snapshot: z.record(z.string(), z.unknown()).optional(),
  }),

  hestia_ops_diff: makeStructuredOutputSchema({
    mode: z.enum(['local', 'live']).optional(),
    beforeTargetId: z.string().optional(),
    afterTargetId: z.string().optional(),
    summary: z.record(z.string(), z.unknown()).optional(),
    regressions: z.array(z.record(z.string(), z.unknown())).optional(),
    changes: z.array(z.record(z.string(), z.unknown())).optional(),
    hardeningRegressions: z.array(z.record(z.string(), z.unknown())).optional(),
    hardeningFixes: z.array(z.record(z.string(), z.unknown())).optional(),
  }),

  hestia_fleet_health_matrix: makeStructuredOutputSchema({
    totalTargets: z.number().int().nonnegative().optional(),
    reachableCount: z.number().int().nonnegative().optional(),
    unreachableCount: z.number().int().nonnegative().optional(),
    versionDriftCount: z.number().int().nonnegative().optional(),
    targets: z.array(z.record(z.string(), z.unknown())).optional(),
  }),

  hestia_docroot_exposure_scan: makeStructuredOutputSchema({
    totalDomains: z.number().int().nonnegative().optional(),
    truncatedByLimit: z.boolean().optional(),
    confirmHttp: z.boolean().optional(),
    scannedDomains: z.array(z.unknown()).optional(),
    summary: z.record(z.string(), z.unknown()).optional(),
    findings: z.array(z.record(z.string(), z.unknown())).optional(),
    enumerationErrors: z.array(z.string()).optional(),
  }),

  hestia_host_access_inventory: makeStructuredOutputSchema({
    inactiveDaysThreshold: z.number().int().positive().optional(),
    users: z.array(z.record(z.string(), z.unknown())).optional(),
    uidZeroAccounts: z.array(z.string()).optional(),
    sshKeys: z.array(z.record(z.string(), z.unknown())).optional(),
    reusedFingerprints: z.array(z.record(z.string(), z.unknown())).optional(),
    keysWithoutFromRestrictionCount: z.number().int().nonnegative().optional(),
    inactiveAccounts: z.array(z.string()).optional(),
    failedAuthIps: z.array(z.record(z.string(), z.unknown())).optional(),
    unbannedTopAttackersCount: z.number().int().nonnegative().optional(),
    warnings: z.array(z.string()).optional(),
  }),

  hestia_host_tuning_advisor: makeStructuredOutputSchema({
    memory: z.record(z.string(), z.unknown()).optional(),
    phpFpm: z.array(z.record(z.string(), z.unknown())).optional(),
    mariadb: z.record(z.string(), z.unknown()).optional(),
    oom: z.record(z.string(), z.unknown()).optional(),
    timeSync: z.record(z.string(), z.unknown()).optional(),
    recommendations: z.array(z.record(z.string(), z.unknown())).optional(),
  }),

  hestia_backup_freshness: makeStructuredOutputSchema({
    rpoWarningHours: z.number().int().positive().optional(),
    backupSystem: z.string().optional(),
    offHostConfigured: z.boolean().optional(),
    toolkit: z.record(z.string(), z.unknown()).optional(),
    storage: z.record(z.string(), z.unknown()).optional(),
    summary: z.record(z.string(), z.unknown()).optional(),
    users: z.array(z.record(z.string(), z.unknown())).optional(),
    enumerationErrors: z.array(z.string()).optional(),
  }),

  hestia_backup_archive_inspect: makeStructuredOutputSchema({
    transport: z.enum(['api', 'ssh']).optional(),
    mode: z.enum(['tar', 'restic']).optional(),
    archiveName: z.string().optional(),
    user: z.string().optional(),
    exists: z.boolean().optional(),
    installed: z.boolean().optional(),
    status: z.string().optional(),
    snapshotCount: z.number().int().nonnegative().nullable().optional(),
    restoreReady: z.boolean().optional(),
    archiveSizeBytes: z.number().nonnegative().nullable().optional(),
    entryCount: z.number().int().nonnegative().optional(),
    truncatedByHead: z.boolean().optional(),
    hasWebFiles: z.boolean().optional(),
    hasDatabaseDumps: z.boolean().optional(),
    hasMailData: z.boolean().optional(),
    sampleEntries: z.array(z.string()).optional(),
    rawStatus: z.string().optional(),
    stderr: z.string().optional(),
  }),

  hestia_web_template_audit: makeStructuredOutputSchema({
    transport: z.enum(['api', 'ssh']).optional(),
    domains: z.array(z.record(z.string(), z.unknown())).optional(),
    availableTemplates: z
      .union([
        z.record(z.string(), z.array(z.string())),
        z.array(z.string()),
      ])
      .optional(),
    enumerationErrors: z.array(z.string()).optional(),
    summary: z.record(z.string(), z.unknown()).optional(),
  }),

  hestia_postgres_health: makeStructuredOutputSchema({
    transport: z.enum(['api', 'ssh']).optional(),
    status: z.string().optional(),
    installed: z.boolean().optional(),
    alive: z.boolean().optional(),
    version: z.string().nullable().optional(),
    activeConnections: z.number().int().nonnegative().nullable().optional(),
    totalConnections: z.number().int().nonnegative().nullable().optional(),
    maxConnections: z.number().int().nonnegative().nullable().optional(),
    connectionUtilizationPct: z.number().nullable().optional(),
    blksHit: z.number().nonnegative().nullable().optional(),
    blksRead: z.number().nonnegative().nullable().optional(),
    cacheHitRatioPct: z.number().nullable().optional(),
    databases: z.array(z.record(z.string(), z.unknown())).optional(),
    warnings: z.array(z.string()).optional(),
  }),
} as const;

export type StructuredOutputToolName = keyof typeof TOOL_OUTPUT_SCHEMAS;

export function getToolOutputSchema(toolName: string) {
  return (TOOL_OUTPUT_SCHEMAS as Record<string, (typeof TOOL_OUTPUT_SCHEMAS)[StructuredOutputToolName]>)[
    toolName
  ];
}
