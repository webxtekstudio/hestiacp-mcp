import { randomUUID } from 'node:crypto';
import {
  type CallToolResult,
  type CancelTaskResult,
  type CreateTaskResult,
  type GetTaskPayloadResult,
  type GetTaskResult,
  type ListTasksResult,
  type McpServer,
  ProtocolError,
  ProtocolErrorCode,
  type Task,
  type TaskStatus,
} from '@modelcontextprotocol/server';
import { z } from 'zod';
import type { TargetRegistry } from '../config/target-registry.js';
import { redactError, redactText } from '../security/redact.js';
import { collectAllSecrets } from './logging.js';

export const MAX_TASKS = 32;
export const TASK_TTL_MS = 15 * 60 * 1000;
const DEFAULT_POLL_INTERVAL_MS = 1_000;
const LIST_PAGE_SIZE = 32;
const FORBIDDEN_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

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

const GetTaskPayloadResultZod = z.object({}).passthrough();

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
}

interface ManagedTaskRecord {
  task: Task;
  readonly abortController: AbortController;
  readonly secrets: readonly string[];
  readonly completionPromise: Promise<CallToolResult>;
  resolveCompletion: (result: CallToolResult) => void;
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
  private readonly tasks = new Map<string, ManagedTaskRecord>();
  private closed = false;

  constructor(server: McpServer, options: McpTaskManagerOptions = {}) {
    this.server = server;
    this.registry = options.registry;
    this.maxTasks = options.maxTasks ?? MAX_TASKS;
    this.defaultTtlMs = options.defaultTtlMs ?? TASK_TTL_MS;
    this.extraSecrets = options.extraSecrets ?? [];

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
      'tasks/cancel',
      { params: TaskIdParamsZod, result: TaskWireSchema },
      async (params): Promise<CancelTaskResult> => {
        return this.cancelTask(params.taskId);
      },
    );
  }

  private pruneExpired(nowMs: number = Date.now()): void {
    for (const [taskId, record] of this.tasks.entries()) {
      const ttl = record.task.ttl;
      if (ttl !== null && nowMs - record.lastUpdatedAtMs >= ttl) {
        this.deleteTaskRecord(taskId, record, 'Task expired after TTL.');
      }
    }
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
    if (this.tasks.size < this.maxTasks) {
      return;
    }
    let oldestTerminalId: string | undefined;
    let oldestTerminalUpdatedAt = Number.POSITIVE_INFINITY;

    for (const [taskId, record] of this.tasks.entries()) {
      if (isTerminalStatus(record.task.status) && record.lastUpdatedAtMs < oldestTerminalUpdatedAt) {
        oldestTerminalUpdatedAt = record.lastUpdatedAtMs;
        oldestTerminalId = taskId;
      }
    }

    if (oldestTerminalId) {
      const target = this.tasks.get(oldestTerminalId);
      if (target) {
        this.deleteTaskRecord(oldestTerminalId, target, 'Evicted due to task capacity.');
      }
      return;
    }

    throw new ProtocolError(
      ProtocolErrorCode.InternalError,
      `Maximum active task limit (${this.maxTasks}) reached.`,
    );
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
      if (current) {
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
    const ttl = options.ttlMs !== undefined ? Math.max(1, options.ttlMs) : this.defaultTtlMs;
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
      createdAtMs: nowMs,
      lastUpdatedAtMs: nowMs,
    };

    this.tasks.set(taskId, record);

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

    void Promise.resolve()
      .then(() =>
        runner({
          taskId,
          signal: abortController.signal,
          updateStatus,
        }),
      )
      .then(
        (rawResult) => {
          if (this.closed || isTerminalStatus(record.task.status) || abortController.signal.aborted) {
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
        },
        (error: unknown) => {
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
        },
      );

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
