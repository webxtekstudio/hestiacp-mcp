import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { getCommand } from '../src/catalog/query.js';
import type { ApiTargetConfig } from '../src/config/env.js';
import { REDACTED_MARKER } from '../src/security/redact.js';
import type { TargetPolicy } from '../src/security/types.js';
import {
  ApiHestiaTransport,
  resolveHestiaApiEndpoint,
  safeJsonParse,
  UnsafeJsonKeyError,
} from '../src/transport/api-transport.js';
import { createTransport } from '../src/transport/factory.js';

function makePolicy(overrides: Partial<TargetPolicy> = {}): TargetPolicy {
  return {
    allowWrite: false,
    allowDestructive: false,
    allowSystem: false,
    allowNonInteractiveConfirm: false,
    allowUnverifiedVersion: false,
    allowInsecureHttp: true,
    timeoutMs: 5_000,
    longRunningTimeoutMs: 10_000,
    maxOutputBytes: 4096,
    ...overrides,
  };
}

function makeTarget(
  apiUrl: string,
  policyOverrides: Partial<TargetPolicy> = {},
): ApiTargetConfig {
  return {
    id: 'local-api',
    transport: 'api',
    apiUrl,
    accessKey: 'MOCK_ACCESS_KEY_999',
    secretKey: 'MOCK_SECRET_KEY_999',
    expectedVersion: '1.10.10',
    policy: makePolicy(policyOverrides),
  };
}

async function readRequestBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString('utf8');
}

describe('transport/api-transport', () => {
  const servers: ReturnType<typeof createServer>[] = [];

  afterEach(async () => {
    await Promise.all(
      servers.splice(0).map(
        (srv) =>
          new Promise<void>((resolve) => {
            srv.close(() => resolve());
          }),
      ),
    );
  });

  async function startMockServer(
    handler: (req: IncomingMessage, res: ServerResponse) => void | Promise<void>,
  ): Promise<string> {
    const server = createServer((req, res) => {
      void handler(req, res);
    });
    servers.push(server);
    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = server.address() as AddressInfo;
    return `http://127.0.0.1:${addr.port}`;
  }

  it('enforces HTTPS unless allowInsecureHttp is enabled on loopback hosts', () => {
    expect(resolveHestiaApiEndpoint('https://panel.example.test:8083', false)).toBe(
      'https://panel.example.test:8083/api/',
    );
    expect(resolveHestiaApiEndpoint('https://panel.example.test:8083/api', false)).toBe(
      'https://panel.example.test:8083/api/',
    );
    expect(resolveHestiaApiEndpoint('http://127.0.0.1:8083', true)).toBe(
      'http://127.0.0.1:8083/api/',
    );
    expect(resolveHestiaApiEndpoint('http://localhost:8083', true)).toBe(
      'http://localhost:8083/api/',
    );
    expect(resolveHestiaApiEndpoint('http://[::1]:8083', true)).toBe(
      'http://[::1]:8083/api/',
    );

    expect(() => resolveHestiaApiEndpoint('http://127.0.0.1:8083', false)).toThrow();
    expect(() => resolveHestiaApiEndpoint('http://panel.example.test:8083', true)).toThrow();
    expect(() => resolveHestiaApiEndpoint('https://user:pass@panel.example.test:8083', false)).toThrow();
    expect(() => resolveHestiaApiEndpoint('file:///etc/passwd', true)).toThrow();
  });

  it('sends HestiaCP POST form payload, parses Hestia-Exit-Code and JSON, and works via factory', async () => {
    let capturedUrl = '';
    let capturedMethod = '';
    const captured: { params?: URLSearchParams } = {};

    const baseUrl = await startMockServer(async (req, res) => {
      capturedUrl = req.url ?? '';
      capturedMethod = req.method ?? '';
      const rawBody = await readRequestBody(req);
      captured.params = new URLSearchParams(rawBody);

      res.statusCode = 200;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Hestia-Exit-Code', '0');
      res.end(JSON.stringify({ admin: { ROLE: 'admin', SUSPENDED: 'no' } }));
    });

    const target = makeTarget(baseUrl);
    const transport = createTransport(target);
    expect(transport).toBeInstanceOf(ApiHestiaTransport);

    const cmd = getCommand('v-list-users')!;
    const result = await transport.execute({
      targetId: target.id,
      command: cmd,
      args: ['json'],
      redactedArgs: ['json'],
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });

    expect(capturedMethod).toBe('POST');
    expect(capturedUrl).toBe('/api/');
    expect(captured.params?.get('access_key')).toBe(target.accessKey);
    expect(captured.params?.get('secret_key')).toBe(target.secretKey);
    expect(captured.params?.get('cmd')).toBe('v-list-users');
    expect(captured.params?.get('returncode')).toBe('no');
    expect(captured.params?.get('arg1')).toBe('json');

    expect(result.ok).toBe(true);
    expect(result.exitCode).toBe(0);
    expect(result.exitCodeInfo.name).toBe('OK');
    expect(result.parsedJson).toEqual({ admin: { ROLE: 'admin', SUSPENDED: 'no' } });
    expect(result.truncated).toBe(false);
  });

  it('maps non-zero Hestia-Exit-Code headers and redacts leaked secrets', async () => {
    const baseUrl = await startMockServer(async (req, res) => {
      await readRequestBody(req);
      res.statusCode = 404;
      res.setHeader('Hestia-Exit-Code', '3');
      res.end('Error: user missing for MOCK_ACCESS_KEY_999 and MOCK_SECRET_KEY_999');
    });

    const target = makeTarget(baseUrl);
    const transport = new ApiHestiaTransport(target);
    const cmd = getCommand('v-list-user')!;
    const result = await transport.execute({
      targetId: target.id,
      command: cmd,
      args: ['opsuser', 'json'],
      redactedArgs: ['opsuser', 'json'],
      timeoutMs: 5_000,
      maxOutputBytes: 4096,
    });

    expect(result.ok).toBe(false);
    expect(result.exitCode).toBe(3);
    expect(result.exitCodeInfo.name).toBe('E_NOTEXIST');
    expect(result.stdout).toBe('');
    expect(result.stderr).not.toContain(target.accessKey);
    expect(result.stderr).not.toContain(target.secretKey);
    expect(result.stderr).toContain(REDACTED_MARKER);
  });

  it('rejects HTTP redirects (redirect: error)', async () => {
    const baseUrl = await startMockServer((req, res) => {
      res.statusCode = 302;
      res.setHeader('Location', 'http://127.0.0.1:1/other');
      res.end();
    });

    const target = makeTarget(baseUrl);
    const transport = new ApiHestiaTransport(target);
    const cmd = getCommand('v-list-users')!;

    await expect(
      transport.execute({
        targetId: target.id,
        command: cmd,
        args: ['json'],
        redactedArgs: ['json'],
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
    ).rejects.toThrow();
  });

  it('enforces AbortController timeout on unresponsive server', async () => {
    const baseUrl = await startMockServer((_req, res) => {
      setTimeout(() => {
        if (!res.writableEnded) {
          res.end('late');
        }
      }, 1_000);
    });

    const target = makeTarget(baseUrl, { timeoutMs: 100 });
    const transport = new ApiHestiaTransport(target);
    const cmd = getCommand('v-list-users')!;

    await expect(
      transport.execute({
        targetId: target.id,
        command: cmd,
        args: ['json'],
        redactedArgs: ['json'],
        timeoutMs: 80,
        maxOutputBytes: 4096,
      }),
    ).rejects.toThrow();
  });

  it('enforces streaming maxOutputBytes cap and marks truncated: true', async () => {
    const baseUrl = await startMockServer((_req, res) => {
      res.statusCode = 200;
      res.setHeader('Content-Type', 'application/json');
      res.setHeader('Hestia-Exit-Code', '0');
      res.write('{"big":"');
      res.write('A'.repeat(2048));
      res.end('"}');
    });

    const target = makeTarget(baseUrl, { maxOutputBytes: 128 });
    const transport = new ApiHestiaTransport(target);
    const cmd = getCommand('v-list-users')!;

    const result = await transport.execute({
      targetId: target.id,
      command: cmd,
      args: ['json'],
      redactedArgs: ['json'],
      timeoutMs: 5_000,
      maxOutputBytes: 128,
    });

    expect(result.truncated).toBe(true);
    expect(Buffer.byteLength(result.stdout, 'utf8')).toBeLessThanOrEqual(128);
    expect(result.parsedJson).toBeUndefined();
  });

  it('rejects prototype-pollution keys (__proto__, constructor, prototype) in JSON responses', async () => {
    expect(() => safeJsonParse('{"__proto__":{"polluted":true}}')).toThrow(UnsafeJsonKeyError);
    expect(() => safeJsonParse('{"nested":{"constructor":{"x":1}}}')).toThrow(UnsafeJsonKeyError);
    expect(() => safeJsonParse('{"prototype":{}}')).toThrow(UnsafeJsonKeyError);
    expect(({} as Record<string, unknown>)['polluted']).toBeUndefined();

    const baseUrl = await startMockServer((_req, res) => {
      res.statusCode = 200;
      res.setHeader('Content-Type', 'application/json');
      res.setHeader('Hestia-Exit-Code', '0');
      res.end('{"__proto__":{"polluted":true}}');
    });

    const target = makeTarget(baseUrl);
    const transport = new ApiHestiaTransport(target);
    const cmd = getCommand('v-list-users')!;

    await expect(
      transport.execute({
        targetId: target.id,
        command: cmd,
        args: ['json'],
        redactedArgs: ['json'],
        timeoutMs: 5_000,
        maxOutputBytes: 4096,
      }),
    ).rejects.toThrow(/Unsafe JSON|__proto__/i);
    expect(({} as Record<string, unknown>)['polluted']).toBeUndefined();
  });

  it('detects HestiaCP version via v-list-sys-config json', async () => {
    const baseUrl = await startMockServer((_req, res) => {
      res.statusCode = 200;
      res.setHeader('Content-Type', 'application/json');
      res.setHeader('Hestia-Exit-Code', '0');
      res.end(JSON.stringify({ config: { VERSION: '1.10.10' } }));
    });

    const target = makeTarget(baseUrl);
    const transport = new ApiHestiaTransport(target);
    expect(await transport.detectVersion()).toBe('1.10.10');
  });
});
