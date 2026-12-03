import type { CoreutilsFlavour, PlatformOsId } from '../platform/profile.js';

export const ADVISOR_CATEGORIES = ['SSH', 'KRN', 'FW', 'FS', 'PATCH', 'WEB'] as const;
export type AdvisorCategory = (typeof ADVISOR_CATEGORIES)[number];

export const ADVISOR_SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const;
export type AdvisorSeverity = (typeof ADVISOR_SEVERITIES)[number];

export type AdvisorCheckStatus = 'pass' | 'fail' | 'accepted' | 'skip';

export const ADVISOR_SEVERITY_WEIGHTS: Readonly<Record<AdvisorSeverity, number>> = {
  info: 1,
  low: 2,
  medium: 4,
  high: 7,
  critical: 10,
};

export interface AdvisorManualRemediation {
  readonly debian: string;
  readonly ubuntu: string;
  readonly fallback: string;
}

export interface AdvisorRemediation {
  readonly toolkit?: string;
  readonly manual: AdvisorManualRemediation;
}

export interface AdvisorCatalogEntry {
  readonly id: string;
  readonly category: AdvisorCategory;
  readonly title: string;
  readonly severity: AdvisorSeverity;
  readonly rationale: string;
  readonly toolkitRef?: string;
  readonly lockoutRisk: boolean;
  readonly exposureWeight: number;
  readonly exploitabilityWeight: number;
  readonly remediation: AdvisorRemediation;
}

export interface AdvisorEvidence {
  readonly command: string;
  readonly actual: string;
  readonly expected: string;
}

export interface AdvisorSelectedRemediation {
  readonly mode: 'toolkit' | 'manual';
  readonly command: string;
  readonly toolkitRef?: string;
  readonly lockoutWarning?: string;
}

export interface AdvisorCheckEvaluation {
  readonly id: string;
  readonly status: 'pass' | 'fail' | 'skip';
  readonly severityOverride?: AdvisorSeverity;
  readonly exposureOverride?: number;
  readonly evidence: AdvisorEvidence;
  readonly lockoutWarning?: string;
  readonly notes?: string;
}

export interface AdvisorFinding {
  readonly id: string;
  readonly category: AdvisorCategory;
  readonly title: string;
  readonly status: AdvisorCheckStatus;
  readonly severity: AdvisorSeverity;
  readonly riskScore: number;
  readonly rationale: string;
  readonly lockoutRisk: boolean;
  readonly toolkitRef?: string;
  readonly evidence: AdvisorEvidence;
  readonly remediation: AdvisorSelectedRemediation;
  readonly notes?: string;
}

export interface AdvisorCategorySummary {
  readonly category: AdvisorCategory;
  readonly total: number;
  readonly passed: number;
  readonly failed: number;
  readonly accepted: number;
  readonly skipped: number;
  readonly maxRiskScore: number;
}

export interface AdvisorSummary {
  readonly totalChecks: number;
  readonly passed: number;
  readonly failed: number;
  readonly accepted: number;
  readonly skipped: number;
  readonly criticalFailed: number;
  readonly highFailed: number;
  readonly mediumFailed: number;
  readonly lowFailed: number;
  readonly infoFailed: number;
  readonly postureScore: number;
}

export interface AdvisorResult {
  readonly ok: boolean;
  readonly targetId: string;
  readonly scope: 'ssh-full' | 'legacy-probe';
  readonly platform: {
    readonly osId: PlatformOsId;
    readonly versionId: string;
    readonly supported: boolean;
    readonly coreutils: CoreutilsFlavour;
    readonly toolkitInstalled: boolean;
    readonly hestiaInstalled: boolean;
  };
  readonly acceptedChecks: readonly string[];
  readonly summary: AdvisorSummary;
  readonly byCategory: readonly AdvisorCategorySummary[];
  readonly findings: readonly AdvisorFinding[];
  readonly allEvaluations: readonly AdvisorFinding[];
  readonly warnings: readonly string[];
  readonly untrustedOutput: string;
}
