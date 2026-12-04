import { randomUUID } from 'node:crypto';
import {
  type CallToolResult,
  type CancelTaskResult,
  type CreateTaskResult,
  type GetTaskPayloadResult,
  type GetTaskResult,
  isInputRequiredResult,
  type ListTasksResult,
  type McpServer,
  ProtocolError,
  ProtocolErrorCode,
  type RegisteredTool,
  type ServerContext,
  type StandardSchemaV1,
  type Task,
  type TaskStatus,
} from '@modelcontextprotocol/server';
import { z } from 'zod';
import type { TargetRegistry } from '../config/target-registry.js';
import { redactError, redactText } from '../security/redact.js';
import { runWithTaskContext } from '../tools/mcp-context.js';
import { runWithAbortSignal } from '../transport/ssh/semaphore.js';
import { collectAllSecrets } from './logging.js';

export const MAX_TASKS = 32;
export const TASK_TTL_MS = 15 * 60 * 1000;
export const MIN_TASK_TTL_MS = 1_000;
export const MAX_TASK_TTL_MS = 3_600_000;
export const DEFAULT_MAX_TOOL_INPUT_ELEMENTS = 32_768;
const DEFAULT_POLL_INTERVAL_MS = 1_000;
const LIST_PAGE_SIZE = 32;
const FORBIDDEN_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const HIGH_RISK_TASK_TOOLS: ReadonlySet<string> = new Set([
  'hestia_restore_user',
  'hestia_restore_user_restic',
  'hestia_delete_user_backup',
  'hestia_backup_retention_apply',
  'hestia_update_letsencrypt_ssl',
  'hestia_restic_run_daily',
  'hestia_manage_web_php',
  'hestia_manage_webmail_client',
  'hestia_update_sys_hestia_all',
  'hestia_guided_hardening_apply',
  'hestia_toolkit_manage',
  'hestia_ultra_apt_security_upgrade',
  'hestia_ultra_bulk_cleanup',
]);

const HIGH_RISK_TASK_DESTRUCTIVE_TOOLS: ReadonlySet<string> = new Set([
  'hestia_delete_user_backup',
  'hestia_backup_retention_apply',
  'hestia_ultra_apt_security_upgrade',
  'hestia_ultra_bulk_cleanup',
]);

const HIGH_RISK_TASK_SYSTEM_TOOLS: ReadonlySet<string> = new Set([
  'hestia_restore_user',
  'hestia_restore_user_restic',
  'hestia_update_letsencrypt_ssl',
  'hestia_restic_run_daily',
  'hestia_manage_web_php',
  'hestia_manage_webmail_client',
  'hestia_update_sys_hestia_all',
  'hestia_guided_hardening_apply',
  'hestia_toolkit_manage',
  'hestia_ultra_apt_security_upgrade',
  'hestia_ultra_bulk_cleanup',
]);

const DEFAULT_DRY_RUN_TASK_TOOLS: ReadonlySet<string> = new Set([
  'hestia_guided_hardening_apply',
  'hestia_toolkit_manage',
  'hestia_ultra_apt_security_upgrade',
  'hestia_ultra_bulk_cleanup',
]);

export const LONG_RUNNING_TASK_TOOLS: ReadonlySet<string> = new Set([
  'hestia_backup_user',
  'hestia_backup_user_restic',
  'hestia_schedule_user_backup',
  'hestia_delete_user_backup',
  'hestia_restore_user',
  'hestia_restore_user_restic',
  'hestia_update_letsencrypt_ssl',
  'hestia_rebuild_user',
  'hestia_dump_database',
  'hestia_list_restic_files',
  'hestia_verify_backups',
  'hestia_security_audit',
  'hestia_system_report',
  'hestia_restic_export_tar',
  'hestia_restic_run_daily',
  'hestia_vhost_http_probe',
  'hestia_fleet_health_matrix',
  'hestia_disk_usage_breakdown',
  'hestia_dns_alignment_audit',
  'hestia_php_error_digest',
  'hestia_manage_web_php',
  'hestia_manage_webmail_client',
  'hestia_update_sys_hestia_all',
  'hestia_guided_hardening_apply',
  'hestia_toolkit_manage',
  'hestia_ultra_apt_security_upgrade',
  'hestia_ultra_bulk_cleanup',
]);

const TaskStatusZod = z.enum([
  'working',
  'input_required',
  'completed',
  'failed',
  'cancelled',
]);

const TaskWireSchema = z.object({
  taskId: z.string(),
  status: TaskStatusZod,
  ttl: z.number().nullable(),
  createdAt: z.string(),
  lastUpdatedAt: z.string(),
  pollInterval: z.number().optional(),
  statusMessage: z.string().optional(),
});

const ListTasksParamsZod = z.object({
  cursor: z.string().optional(),
});

const ListTasksResultZod = z.object({
  tasks: z.array(TaskWireSchema),
  nextCursor: z.string().optional(),
});

const TaskIdParamsZod = z.object({
  taskId: z.string().min(1),
});

const CreateTaskToolParamsZod = z.object({
  name: z.string().min(1).max(128),
  arguments: z.record(z.string(), z.unknown()).optional(),
  ttl: z.number().int().positive().max(MAX_TASK_TTL_MS).optional(),
});

const CreateTaskResultZod = z.object({
  task: TaskWireSchema,
});

const GetTaskPayloadResultZod = z.object({}).passthrough();

interface RegisteredTaskToolEntry {
  readonly name: string;
  readonly handle: RegisteredTool;
}

function countToolInputElements(value: unknown, max: number): number {
  let count = 0;
  const stack: unknown[] = [value];
  while (stack.length > 0) {
    const node = stack.pop();
    if (node === null || typeof node !== 'object') {
      continue;
    }
    if (Array.isArray(node)) {
      for (const child of node) {
        count += 1;
        if (count > max) {
          return count;
        }
        if (child !== null && typeof child === 'object') {
          stack.push(child);
        }
      }
    } else {
      for (const key in node) {
        if (!Object.prototype.hasOwnProperty.call(node, key)) {
          continue;
        }
        count += 1;
        if (count > max) {
          return count;
        }
        const child = (node as Record<string, unknown>)[key];
        if (child !== null && typeof child === 'object') {
          stack.push(child);
        }
      }
    }
  }
  return count;
}

function resolveMaxToolInputElements(value: number | undefined): number | undefined {
  if (value === Infinity) {
    return undefined;
  }
  if (value === undefined) {
    return DEFAULT_MAX_TOOL_INPUT_ELEMENTS;
  }
  if (typeof value !== 'number' || Number.isNaN(value) || value < 1) {
    throw new RangeError(
      `maxToolInputElements must be a number of at least 1, or Infinity, got ${String(value)}`,
    );
  }
  return value;
}

async function validateAgainstSchema(
  schema: unknown,
  value: unknown,
): Promise<{ readonly ok: true; readonly data: unknown } | { readonly ok: false; readonly error: string }> {
  if (schema === undefined || schema === null) {
    return { ok: true, data: value };
  }
  const std = (schema as StandardSchemaV1<unknown, unknown>)['~standard'];
  if (std && typeof std.validate === 'function') {
    const outcome = await std.validate(value);
    if (!outcome.issues) {
      return { ok: true, data: outcome.value };
    }
    const messages = outcome.issues.map((issue) => {
      const path =
        issue.path && issue.path.length > 0
          ? `${issue.path.map((p) => (typeof p === 'object' && p !== null && 'key' in p ? String(p.key) : String(p))).join('.')}: `
          : '';
      return `${path}${issue.message}`;
    });
    return { ok: false, error: messages.join('; ') };
  }
  if (typeof (schema as { safeParseAsync?: unknown }).safeParseAsync === 'function') {
    const res = await (
      schema as { safeParseAsync: (v: unknown) => Promise<{ success: boolean; data?: unknown; error?: { message: string } }> }
    ).safeParseAsync(value);
    if (res.success) {
      return { ok: true, data: res.data };
    }
    return { ok: false, error: res.error?.message ?? 'Validation failed.' };
  }
  return { ok: true, data: value };
}

export interface TaskRunnerContext {
  readonly taskId: string;
  readonly signal: AbortSignal;
  readonly updateStatus: (statusMessage: string) => void;
}

export type TaskRunner = (context: TaskRunnerContext) => Promise<CallToolResult>;

export interface CreateTaskOptions {
  readonly label?: string;
  readonly ttlMs?: number;
  readonly pollIntervalMs?: number;
  readonly extraSecrets?: readonly string[];
}

export interface McpTaskManagerOptions {
  readonly registry?: TargetRegistry;
  readonly maxTasks?: number;
  readonly defaultTtlMs?: number;
  readonly extraSecrets?: readonly string[];
  readonly maxToolInputElements?: number;
}

interface ManagedTaskRecord {
  task: Task;
  readonly abortController: AbortController;
  readonly secrets: readonly string[];
  readonly completionPromise: Promise<CallToolResult>;
  resolveCompletion: (result: CallToolResult) => void;
  settled: boolean;
  payload?: CallToolResult;
  ttlTimer?: ReturnType<typeof setTimeout>;
  createdAtMs: number;
  lastUpdatedAtMs: number;
}

function isTerminalStatus(status: TaskStatus): boolean {
  return status === 'completed' || status === 'failed' || status === 'cancelled';
}

function redactJsonPayload(
  value: unknown,
  secrets: readonly string[],
  seen = new WeakSet<object>(),
): unknown {
  if (typeof value === 'string') {
    return redactText(value, secrets);
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) {
      return '[Circular]';
    }
    seen.add(value);
    return value.map((item) => redactJsonPayload(item, secrets, seen));
  }
  if (value !== null && typeof value === 'object') {
    if (seen.has(value)) {
      return '[Circular]';
    }
    seen.add(value);
    const clean: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value)) {
      if (FORBIDDEN_JSON_KEYS.has(key)) {
        continue;
      }
      clean[key] = redactJsonPayload(entry, secrets, seen);
    }
    return clean;
  }
  return value;
}

function redactCallToolResult(
  result: CallToolResult,
  secrets: readonly string[],
): CallToolResult {
  const redactedContent = result.content.map((block) => {
    if (block.type === 'text') {
      return {
        ...block,
        text: redactText(block.text, secrets),
      };
    }
    return block;
  });

  const redactedStructured =
    result.structuredContent !== undefined
      ? (redactJsonPayload(result.structuredContent, secrets) as Record<string, unknown>)
      : undefined;

  return {
    ...result,
    content: redactedContent,
    ...(redactedStructured !== undefined ? { structuredContent: redactedStructured } : {}),
  };
}

/**
 * Manages bounded, TTL-expiring, cancellable MCP tasks with secret-redacted payloads
 * and registers `tasks/list`, `tasks/get`, `tasks/result`, and `tasks/cancel` handlers.
 */
export class McpTaskManager {
  private readonly server: McpServer;
  private readonly registry?: TargetRegistry;
  private readonly maxTasks: number;
  private readonly defaultTtlMs: number;
  private readonly extraSecrets: readonly string[];
  private readonly maxToolInputElements: number | undefined;
  private readonly tasks = new Map<string, ManagedTaskRecord>();
  private readonly unsettledTaskIds = new Set<string>();
  private readonly registeredTaskTools = new Map<string, RegisteredTaskToolEntry>();
  private closed = false;

  constructor(server: McpServer, options: McpTaskManagerOptions = {}) {
    this.server = server;
    this.registry = options.registry;
    this.maxTasks = options.maxTasks ?? MAX_TASKS;
    this.defaultTtlMs = Math.max(MIN_TASK_TTL_MS, options.defaultTtlMs ?? TASK_TTL_MS);
    this.extraSecrets = options.extraSecrets ?? [];
    this.maxToolInputElements = resolveMaxToolInputElements(options.maxToolInputElements);

    if (!this.server.isConnected() && !this.server.server.getCapabilities().tasks) {
      this.server.server.registerCapabilities({
        tasks: {
          list: {},
          cancel: {},
        },
      });
    }

    this.registerHandlers();
  }

  private registerHandlers(): void {
    this.server.server.setRequestHandler(
      'tasks/list',
      { params: ListTasksParamsZod, result: ListTasksResultZod },
      async (params): Promise<ListTasksResult> => {
        return this.listTasks(params.cursor);
      },
    );

    this.server.server.setRequestHandler(
      'tasks/get',
      { params: TaskIdParamsZod, result: TaskWireSchema },
      async (params): Promise<GetTaskResult> => {
        return this.getTask(params.taskId);
      },
    );

    this.server.server.setRequestHandler(
      'tasks/result',
      { params: TaskIdParamsZod, result: GetTaskPayloadResultZod },
      async (params, ctx): Promise<GetTaskPayloadResult> => {
        const result = await this.getTaskResult(params.taskId, ctx.mcpReq.signal);
        return result as unknown as GetTaskPayloadResult;
      },
    );

    this.server.server.setRequestHandler(
      'tasks/create',
      { params: CreateTaskToolParamsZod, result: CreateTaskResultZod },
      async (params, ctx): Promise<CreateTaskResult> => {
        return this.createToolTask(params.name, params.arguments ?? {}, ctx, params.ttl);
      },
    );

    this.server.server.setRequestHandler(
      'tasks/cancel',
      { params: TaskIdParamsZod, result: TaskWireSchema },
      async (params): Promise<CancelTaskResult> => {
        return this.cancelTask(params.taskId);
      },
    );
  }

  /**
   * Returns an McpServer-compatible Proxy that advertises `execution: { taskSupport: 'optional' }`
   * on eligible long-running tools and captures their handlers for `tasks/create`.
   */
  wrapServer(
    server: McpServer,
    eligibleTools: ReadonlySet<string> = LONG_RUNNING_TASK_TOOLS,
  ): McpServer {
    return new Proxy(server, {
      get: (target, prop, receiver) => {
        if (prop === 'registerTool') {
          return (
            name: string,
            config: Parameters<McpServer['registerTool']>[1],
            cb: Parameters<McpServer['registerTool']>[2],
          ): RegisteredTool => {
            const isEligible = eligibleTools.has(name);
            const handle = target.registerTool(name, config, cb);
            if (isEligible) {
              handle.execution = {
                taskSupport: 'optional',
                ...handle.execution,
              };
              this.registeredTaskTools.set(name, {
                name,
                handle,
              });
            }
            return handle;
          };
        }
        const value = Reflect.get(target, prop, receiver);
        return typeof value === 'function' ? value.bind(target) : value;
      },
    });
  }

  /**
   * Validates inputs and launches an eligible registered tool as an asynchronous MCP task.
   */
  async createToolTask(
    name: string,
    rawArgs: Record<string, unknown> = {},
    ctx?: ServerContext,
    ttlMs?: number,
  ): Promise<CreateTaskResult> {
    const entry = this.registeredTaskTools.get(name);
    const liveTools = (
      this.server as unknown as { _registeredTools?: Record<string, RegisteredTool> }
    )._registeredTools;
    if (!entry || (liveTools && liveTools[name] !== entry.handle)) {
      throw new ProtocolError(
        ProtocolErrorCode.InvalidParams,
        `Tool "${name}" is not registered or does not support asynchronous tasks.`,
      );
    }
    if (!entry.handle.enabled) {
      throw new ProtocolError(
        ProtocolErrorCode.InvalidParams,
        `Tool "${name}" is currently disabled.`,
      );
    }

    if (
      this.maxToolInputElements !== undefined &&
      countToolInputElements(rawArgs, this.maxToolInputElements) > this.maxToolInputElements
    ) {
      throw new ProtocolError(
        ProtocolErrorCode.InvalidParams,
        `Invalid arguments for tool ${name}: arguments contain more than the maximum of ${this.maxToolInputElements} elements`,
      );
    }

    const liveInputSchema = entry.handle.inputSchema;
    const validatedInput = await validateAgainstSchema(liveInputSchema, rawArgs);
    if (!validatedInput.ok) {
      throw new ProtocolError(
        ProtocolErrorCode.InvalidParams,
        `Invalid arguments for tool ${name}: ${validatedInput.error}`,
      );
    }

    const validatedRecord =
      validatedInput.data && typeof validatedInput.data === 'object'
        ? (validatedInput.data as Record<string, unknown>)
        : undefined;
    const isDryRunTask =
      validatedRecord?.['dryRun'] === true ||
      validatedRecord?.['dry_run'] === true ||
      (DEFAULT_DRY_RUN_TASK_TOOLS.has(name) &&
        validatedRecord?.['dryRun'] !== false &&
        validatedRecord?.['dry_run'] !== false);
    if (HIGH_RISK_TASK_TOOLS.has(name) && !isDryRunTask) {
      const requestedTarget =
        typeof validatedRecord?.['targetId'] === 'string' &&
        validatedRecord['targetId'].trim().length > 0
          ? validatedRecord['targetId'].trim()
          : this.registry?.getDefaultTargetId();
      const target = requestedTarget ? this.registry?.find(requestedTarget) : undefined;
      const requiresDestructive = HIGH_RISK_TASK_DESTRUCTIVE_TOOLS.has(name);
      const requiresSystem = HIGH_RISK_TASK_SYSTEM_TOOLS.has(name);
      const policyAllowsRisk =
        target !== undefined &&
        (!requiresDestructive || target.policy.allowDestructive) &&
        (!requiresSystem || target.policy.allowSystem);
      if (policyAllowsRisk && !target.policy.allowNonInteractiveConfirm) {
        throw new ProtocolError(
          ProtocolErrorCode.InvalidParams,
          `Interactive elicitation is not supported inside asynchronous tasks for "${name}"; run the tool synchronously via tools/call or enable HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM=true with confirm=true and a 2-step confirmationToken.`,
        );
      }
    }

    return this.runAsTask(
      async ({ signal, updateStatus }) => {
        updateStatus(`Running ${name}`);
        const baseMcpReq = ctx?.mcpReq;
        const callbackCtx = {
          ...(ctx ?? {}),
          isTask: true,
          signal,
          mcpReq: {
            ...(baseMcpReq ?? {}),
            signal,
            inputResponses: undefined,
            droppedInputResponseKeys: undefined,
            requestState: () => undefined,
          },
        } as unknown as ServerContext;

        const liveExecutor = entry.handle.executor;
        const liveOutputSchema = entry.handle.outputSchema;
        const rawResult = await runWithTaskContext(() =>
          liveExecutor(validatedInput.data, callbackCtx),
        );
        if (isInputRequiredResult(rawResult)) {
          const reason =
            'Interactive elicitation is not supported inside asynchronous tasks; run the tool synchronously via tools/call or enable HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM=true with confirm=true and a 2-step confirmationToken.';
          return {
            content: [{ type: 'text', text: reason }],
            structuredContent: {
              ok: false,
              reasonCode: 'ELICITATION_UNSUPPORTED_IN_TASK',
              reason,
            },
            isError: true,
          };
        }
        if (liveOutputSchema && !rawResult.isError) {
          if (rawResult.structuredContent === undefined) {
            const reason = `Output validation error: Tool ${name} has an output schema but no structured content was provided.`;
            return {
              content: [{ type: 'text', text: reason }],
              structuredContent: {
                ok: false,
                reasonCode: 'OUTPUT_VALIDATION_ERROR',
                reason,
              },
              isError: true,
            };
          }
          const validatedOutput = await validateAgainstSchema(
            liveOutputSchema,
            rawResult.structuredContent,
          );
          if (!validatedOutput.ok) {
            const reason = `Output validation error: Invalid structured content for tool ${name}: ${validatedOutput.error}`;
            return {
              content: [{ type: 'text', text: reason }],
              structuredContent: {
                ok: false,
                reasonCode: 'OUTPUT_VALIDATION_ERROR',
                reason,
              },
              isError: true,
            };
          }
        }
        return rawResult;
      },
      {
        label: `Tool ${name}`,
        ...(ttlMs !== undefined ? { ttlMs } : {}),
      },
    );
  }

  private pruneExpired(nowMs: number = Date.now()): void {
    for (const [taskId, record] of this.tasks.entries()) {
      if (!isTerminalStatus(record.task.status) || !record.settled) {
        continue;
      }
      const ttl = record.task.ttl;
      if (ttl !== null && nowMs - record.lastUpdatedAtMs >= ttl) {
        this.deleteTaskRecord(taskId, record, 'Task expired after TTL.');
      }
    }
  }

  private getCapacityUsed(): number {
    let used = this.tasks.size;
    for (const taskId of this.unsettledTaskIds) {
      if (!this.tasks.has(taskId)) {
        used += 1;
      }
    }
    return used;
  }

  private deleteTaskRecord(taskId: string, record: ManagedTaskRecord, reason: string): void {
    if (record.ttlTimer) {
      clearTimeout(record.ttlTimer);
      record.ttlTimer = undefined;
    }
    if (!isTerminalStatus(record.task.status)) {
      record.abortController.abort(new Error(reason));
      const redactedReason = redactText(reason, record.secrets);
      const cancelledPayload: CallToolResult = {
        content: [{ type: 'text', text: redactedReason }],
        structuredContent: {
          ok: false,
          reasonCode: 'TASK_CANCELLED',
          reason: redactedReason,
        },
        isError: true,
      };
      record.payload = cancelledPayload;
      record.resolveCompletion(cancelledPayload);
    }
    this.tasks.delete(taskId);
  }

  private evictIfAtCapacity(): void {
    while (this.getCapacityUsed() >= this.maxTasks) {
      let oldestTerminalId: string | undefined;
      let oldestTerminalUpdatedAt = Number.POSITIVE_INFINITY;

      for (const [taskId, record] of this.tasks.entries()) {
        if (
          isTerminalStatus(record.task.status) &&
          record.settled &&
          record.lastUpdatedAtMs < oldestTerminalUpdatedAt
        ) {
          oldestTerminalUpdatedAt = record.lastUpdatedAtMs;
          oldestTerminalId = taskId;
        }
      }

      if (!oldestTerminalId) {
        throw new ProtocolError(
          ProtocolErrorCode.InternalError,
          `Maximum active task limit (${this.maxTasks}) reached.`,
        );
      }

      const target = this.tasks.get(oldestTerminalId);
      if (target) {
        this.deleteTaskRecord(oldestTerminalId, target, 'Evicted due to task capacity.');
      }
    }
  }

  private scheduleTtlExpiry(taskId: string, record: ManagedTaskRecord): void {
    if (record.ttlTimer) {
      clearTimeout(record.ttlTimer);
      record.ttlTimer = undefined;
    }
    const ttl = record.task.ttl;
    if (ttl === null || ttl <= 0 || this.closed) {
      return;
    }
    record.ttlTimer = setTimeout(() => {
      const current = this.tasks.get(taskId);
      if (current && isTerminalStatus(current.task.status) && current.settled) {
        this.deleteTaskRecord(taskId, current, 'Task expired after TTL.');
      }
    }, ttl);
    record.ttlTimer.unref();
  }

  createTask(runner: TaskRunner, options?: CreateTaskOptions): Task;
  createTask(options: CreateTaskOptions, runner: TaskRunner): Task;
  createTask(
    first: TaskRunner | CreateTaskOptions,
    second?: CreateTaskOptions | TaskRunner,
  ): Task {
    if (this.closed) {
      throw new Error('Cannot create task after McpTaskManager has been closed.');
    }

    const runner = typeof first === 'function' ? first : (second as TaskRunner);
    const options: CreateTaskOptions =
      typeof first === 'function' ? ((second as CreateTaskOptions | undefined) ?? {}) : first;

    if (typeof runner !== 'function') {
      throw new TypeError('createTask requires a task runner function.');
    }

    const nowMs = Date.now();
    this.pruneExpired(nowMs);
    this.evictIfAtCapacity();

    const taskId = randomUUID();
    const secrets = collectAllSecrets(this.registry, [
      ...this.extraSecrets,
      ...(options.extraSecrets ?? []),
    ]);
    const requestedTtl =
      options.ttlMs !== undefined && Number.isFinite(options.ttlMs)
        ? Math.trunc(options.ttlMs)
        : undefined;
    const ttl =
      requestedTtl !== undefined
        ? Math.max(MIN_TASK_TTL_MS, Math.min(MAX_TASK_TTL_MS, requestedTtl))
        : this.defaultTtlMs;
    const pollInterval = options.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
    const nowIso = new Date(nowMs).toISOString();
    const initialStatusMessage = options.label
      ? redactText(options.label, secrets)
      : undefined;

    const task: Task = {
      taskId,
      status: 'working',
      ttl,
      createdAt: nowIso,
      lastUpdatedAt: nowIso,
      pollInterval,
      ...(initialStatusMessage ? { statusMessage: initialStatusMessage } : {}),
    };

    let resolveCompletion!: (result: CallToolResult) => void;
    const completionPromise = new Promise<CallToolResult>((resolve) => {
      resolveCompletion = resolve;
    });

    const abortController = new AbortController();
    const record: ManagedTaskRecord = {
      task,
      abortController,
      secrets,
      completionPromise,
      resolveCompletion,
      settled: false,
      createdAtMs: nowMs,
      lastUpdatedAtMs: nowMs,
    };

    this.tasks.set(taskId, record);
    this.unsettledTaskIds.add(taskId);

    const updateStatus = (statusMessage: string): void => {
      if (this.closed || isTerminalStatus(record.task.status)) {
        return;
      }
      const updateMs = Date.now();
      record.lastUpdatedAtMs = updateMs;
      record.task = {
        ...record.task,
        lastUpdatedAt: new Date(updateMs).toISOString(),
        statusMessage: redactText(statusMessage, record.secrets),
      };
    };

    const onRejected = (error: unknown): void => {
      if (this.closed || isTerminalStatus(record.task.status) || abortController.signal.aborted) {
        return;
      }
      const doneMs = Date.now();
      const redactedReason = redactError(error, record.secrets);
      const failureResult: CallToolResult = {
        content: [{ type: 'text', text: redactedReason }],
        structuredContent: {
          ok: false,
          reasonCode: 'TASK_FAILED',
          reason: redactedReason,
        },
        isError: true,
      };
      record.settled = true;
      this.unsettledTaskIds.delete(taskId);
      record.lastUpdatedAtMs = doneMs;
      record.task = {
        ...record.task,
        status: 'failed',
        lastUpdatedAt: new Date(doneMs).toISOString(),
        statusMessage: redactedReason,
      };
      record.payload = failureResult;
      record.resolveCompletion(failureResult);
      this.scheduleTtlExpiry(taskId, record);
    };

    void Promise.resolve()
      .then(() => {
        if (this.closed || isTerminalStatus(record.task.status) || abortController.signal.aborted) {
          return undefined;
        }
        return runWithAbortSignal(abortController.signal, () =>
          runner({
            taskId,
            signal: abortController.signal,
            updateStatus,
          }),
        );
      })
      .then((rawResult) => {
        if (
          !rawResult ||
          this.closed ||
          isTerminalStatus(record.task.status) ||
          abortController.signal.aborted
        ) {
          return;
        }
        const doneMs = Date.now();
        const redacted = redactCallToolResult(rawResult, record.secrets);
        const nextStatus: TaskStatus = redacted.isError ? 'failed' : 'completed';
        const statusMsg =
          nextStatus === 'failed'
            ? redacted.content
                .filter((b): b is { type: 'text'; text: string } => b.type === 'text')
                .map((b) => b.text)
                .join(' ')
                .slice(0, 500) || 'Task failed.'
            : record.task.statusMessage;

        record.settled = true;
        this.unsettledTaskIds.delete(taskId);
        record.lastUpdatedAtMs = doneMs;
        record.task = {
          ...record.task,
          status: nextStatus,
          lastUpdatedAt: new Date(doneMs).toISOString(),
          ...(statusMsg ? { statusMessage: statusMsg } : {}),
        };
        record.payload = redacted;
        record.resolveCompletion(redacted);
        this.scheduleTtlExpiry(taskId, record);
      })
      .catch(onRejected)
      .finally(() => {
        record.settled = true;
        this.unsettledTaskIds.delete(taskId);
      });

    return { ...record.task };
  }

  async runAsTask(runner: TaskRunner, options?: CreateTaskOptions): Promise<CreateTaskResult>;
  async runAsTask(options: CreateTaskOptions, runner: TaskRunner): Promise<CreateTaskResult>;
  async runAsTask(
    first: TaskRunner | CreateTaskOptions,
    second?: CreateTaskOptions | TaskRunner,
  ): Promise<CreateTaskResult> {
    const task =
      typeof first === 'function'
        ? this.createTask(first, second as CreateTaskOptions | undefined)
        : this.createTask(first, second as TaskRunner);
    return { task };
  }

  listTasks(cursor?: string): ListTasksResult {
    this.pruneExpired();

    let offset = 0;
    if (cursor !== undefined) {
      if (!/^[0-9]+$/.test(cursor)) {
        throw new ProtocolError(ProtocolErrorCode.InvalidParams, 'Invalid task list cursor.');
      }
      offset = Number(cursor);
    }

    const ordered = [...this.tasks.values()]
      .sort((a, b) => b.createdAtMs - a.createdAtMs)
      .map((record) => ({ ...record.task }));

    const page = ordered.slice(offset, offset + LIST_PAGE_SIZE);
    const nextOffset = offset + page.length;

    return {
      tasks: page,
      ...(nextOffset < ordered.length ? { nextCursor: String(nextOffset) } : {}),
    };
  }

  getTask(taskId: string): GetTaskResult {
    this.pruneExpired();
    const record = this.tasks.get(taskId);
    if (!record) {
      throw new ProtocolError(ProtocolErrorCode.InvalidParams, `Task "${taskId}" not found.`);
    }
    return { ...record.task };
  }

  async getTaskResult(taskId: string, signal?: AbortSignal): Promise<CallToolResult> {
    this.pruneExpired();
    const record = this.tasks.get(taskId);
    if (!record) {
      throw new ProtocolError(ProtocolErrorCode.InvalidParams, `Task "${taskId}" not found.`);
    }

    if (record.payload !== undefined) {
      return record.payload;
    }

    if (!signal) {
      return record.completionPromise;
    }

    if (signal.aborted) {
      throw new ProtocolError(ProtocolErrorCode.InvalidRequest, 'Task result request was aborted.');
    }

    return new Promise<CallToolResult>((resolve, reject) => {
      const onAbort = () => {
        reject(new ProtocolError(ProtocolErrorCode.InvalidRequest, 'Task result request was aborted.'));
      };
      signal.addEventListener('abort', onAbort, { once: true });
      void record.completionPromise.then(
        (res) => {
          signal.removeEventListener('abort', onAbort);
          resolve(res);
        },
        (err) => {
          signal.removeEventListener('abort', onAbort);
          reject(err);
        },
      );
    });
  }

  cancelTask(taskId: string, reason = 'Task cancelled by client.'): CancelTaskResult {
    this.pruneExpired();
    const record = this.tasks.get(taskId);
    if (!record) {
      throw new ProtocolError(ProtocolErrorCode.InvalidParams, `Task "${taskId}" not found.`);
    }

    if (isTerminalStatus(record.task.status)) {
      throw new ProtocolError(
        ProtocolErrorCode.InvalidParams,
        `Cannot cancel task "${taskId}" in terminal status "${record.task.status}".`,
      );
    }

    const doneMs = Date.now();
    const redactedReason = redactText(reason, record.secrets);
    record.abortController.abort(new Error(redactedReason));

    const cancelledPayload: CallToolResult = {
      content: [{ type: 'text', text: redactedReason }],
      structuredContent: {
        ok: false,
        reasonCode: 'TASK_CANCELLED',
        reason: redactedReason,
      },
      isError: true,
    };

    record.lastUpdatedAtMs = doneMs;
    record.task = {
      ...record.task,
      status: 'cancelled',
      lastUpdatedAt: new Date(doneMs).toISOString(),
      statusMessage: redactedReason,
    };
    record.payload = cancelledPayload;
    record.resolveCompletion(cancelledPayload);
    this.scheduleTtlExpiry(taskId, record);

    return { ...record.task };
  }

  activeTaskCount(): number {
    this.pruneExpired();
    let active = 0;
    for (const record of this.tasks.values()) {
      if (!isTerminalStatus(record.task.status)) {
        active += 1;
      }
    }
    return active;
  }

  close(): void {
    if (this.closed) {
      return;
    }
    this.closed = true;
    for (const [taskId, record] of this.tasks.entries()) {
      this.deleteTaskRecord(taskId, record, 'Task cancelled due to server shutdown.');
    }
    this.tasks.clear();
  }
}
