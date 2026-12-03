import type { HestiaExitCodeInfo } from '../catalog/exit-codes.js';
import type { CommandSpec } from '../catalog/types.js';
import type { DiagnosticLogId, StaticHealthCheckId } from '../security/types.js';

export type TransportKind = 'api' | 'ssh';

export interface ExecutionRequest {
  readonly targetId: string;
  readonly command: CommandSpec;
  readonly args: readonly string[];
  readonly redactedArgs: readonly string[];
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export interface ToolkitExecutionRequest {
  readonly targetId: string;
  readonly scriptName: string;
  readonly args: readonly string[];
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export interface OverlayExecutionRequest {
  readonly targetId: string;
  readonly name: string;
  readonly binaryPath: string;
  readonly args: readonly string[];
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export interface OverlayStatusReadRequest {
  readonly targetId: string;
  readonly name: string;
  readonly path: string;
  readonly maxBytes: number;
  readonly timeoutMs: number;
}

export interface StaticHealthCheckRequest {
  readonly targetId: string;
  readonly checkId: StaticHealthCheckId;
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export interface DiagnosticLogRequest {
  readonly targetId: string;
  readonly logId: DiagnosticLogId;
  readonly lines: number;
  readonly domain?: string;
  readonly phpVersion?: string;
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export interface DiagnosticLogSearchRequest {
  readonly targetId: string;
  readonly logId: DiagnosticLogId;
  readonly query: string;
  readonly maxMatches: number;
  readonly domain?: string;
  readonly phpVersion?: string;
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export interface Fail2banJailRequest {
  readonly targetId: string;
  readonly jail: string;
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export interface WordPressAuditRequest {
  readonly targetId: string;
  readonly user: string;
  readonly domain: string;
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export interface VhostHttpProbeRequest {
  readonly targetId: string;
  readonly domain: string;
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export interface VhostHttpProbeBatchRequest {
  readonly targetId: string;
  readonly domains: readonly string[];
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export interface FleetHostSummaryRequest {
  readonly targetId: string;
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export interface MailDnsDeliverabilityRequest {
  readonly targetId: string;
  readonly domain?: string;
  readonly ipv4?: string;
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export interface ExecutionResult {
  readonly ok: boolean;
  readonly transport: TransportKind;
  readonly targetId: string;
  readonly command: string;
  readonly exitCode: number;
  readonly exitCodeInfo: HestiaExitCodeInfo;
  readonly stdout: string;
  readonly stderr: string;
  readonly parsedJson?: unknown;
  readonly truncated: boolean;
  readonly durationMs: number;
}

export interface HealthCheckResult {
  readonly ok: boolean;
  readonly checkId: StaticHealthCheckId;
  readonly targetId: string;
  readonly transport: TransportKind;
  readonly exitCode: number;
  readonly summary: string;
  readonly stdout: string;
  readonly stderr: string;
  readonly truncated: boolean;
  readonly durationMs: number;
}

export interface HestiaTransport {
  readonly kind: TransportKind;
  readonly targetId: string;
  execute(request: ExecutionRequest): Promise<ExecutionResult>;
  executeToolkitCommand?(request: ToolkitExecutionRequest): Promise<ExecutionResult>;
  executeOverlayCommand?(request: OverlayExecutionRequest): Promise<ExecutionResult>;
  readOverlayStatusFile?(request: OverlayStatusReadRequest): Promise<ExecutionResult>;
  detectVersion?(timeoutMs?: number): Promise<string | null>;
  runStaticHealthCheck?(request: StaticHealthCheckRequest): Promise<HealthCheckResult>;
  readDiagnosticLog?(request: DiagnosticLogRequest): Promise<ExecutionResult>;
  searchDiagnosticLog?(request: DiagnosticLogSearchRequest): Promise<ExecutionResult>;
  inspectFail2banJail?(request: Fail2banJailRequest): Promise<ExecutionResult>;
  auditWordPressDomain?(request: WordPressAuditRequest): Promise<ExecutionResult>;
  probeVhostHttp?(request: VhostHttpProbeRequest): Promise<ExecutionResult>;
  probeVhostHttpBatch?(request: VhostHttpProbeBatchRequest): Promise<ExecutionResult>;
  checkMailDnsDeliverability?(request: MailDnsDeliverabilityRequest): Promise<ExecutionResult>;
  probeFleetHostSummary?(request: FleetHostSummaryRequest): Promise<ExecutionResult>;
  close?(): Promise<void>;
}
