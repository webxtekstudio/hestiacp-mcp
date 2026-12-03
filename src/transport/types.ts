import type { HestiaExitCodeInfo } from '../catalog/exit-codes.js';
import type { CommandSpec } from '../catalog/types.js';
import type { StaticHealthCheckId } from '../security/types.js';

export type TransportKind = 'api' | 'ssh';

export interface ExecutionRequest {
  readonly targetId: string;
  readonly command: CommandSpec;
  readonly args: readonly string[];
  readonly redactedArgs: readonly string[];
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

export interface StaticHealthCheckRequest {
  readonly targetId: string;
  readonly checkId: StaticHealthCheckId;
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
  detectVersion?(timeoutMs?: number): Promise<string | null>;
  runStaticHealthCheck?(request: StaticHealthCheckRequest): Promise<HealthCheckResult>;
  close?(): Promise<void>;
}
