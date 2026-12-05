import { request as httpRequest } from 'node:http';
import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { McpServer } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { z } from 'zod';
import { TargetRegistry } from '../src/config/target-registry.js';
import { createHestiaMcpServer } from '../src/server.js';
import {
  MAX_HTTP_REQUEST_BODY_BYTES,
  startHttpMcpServer,
  type RunningHttpMcpServer,
} from '../src/transport/http-server.js';
import {
  getToolUiMeta,
  MCP_APP_MIME_TYPE,
  MCP_APP_RESOURCE_COUNT,
  MCP_APP_URIS,
  registerMcpAppResources,
} from '../src/ui/mcp-apps.js';

const TEST_AUTH_TOKEN = 'test-token-hestiacp-mcp-streamable-http-32chars-minimum-ok';

function createTestMcpServer(): McpServer {
  const server = new McpServer(
    {
      name: 'hestiacp-mcp-test',
      version: '1.0.0',
    },
    {
      capabilities: {
        tools: { listChanged: false },
        resources: { listChanged: false },
      },
    },
  );

  server.registerTool(
    'test_scorecard_preview',
    {
      title: 'Test Scorecard Preview',
      description: 'Test tool linked to scorecard UI resource.',
      inputSchema: z.object({}),
      _meta: getToolUiMeta(MCP_APP_URIS.scorecard),
    },
    async () => ({
      content: [{ type: 'text', text: 'ok' }],
      structuredContent: { ok: true, score: 92, grade: 'healthy' },
    }),
  );

  registerMcpAppResources(server);
  return server;
}

function parseSseJsonMessages(sseText: string): Array<Record<string, unknown>> {
  const messages: Array<Record<string, unknown>> = [];
  for (const block of sseText.split(/\r?\n\r?\n/)) {
    const dataLines = block
      .split(/\r?\n/)
      .filter((line) => line.startsWith('data:'))
      .map((line) => line.slice('data:'.length).trimStart())
      .filter((line) => line.length > 0);
    if (dataLines.length > 0) {
      messages.push(JSON.parse(dataLines.join('\n')) as Record<string, unknown>);
    }
  }
  return messages;
}

describe('Stateless Streamable HTTP MCP Transport', () => {
  const servers: RunningHttpMcpServer[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      const srv = servers.pop();
      if (srv) {
        await srv.close();
      }
    }
  });

  it('refuses to start when authToken is missing or shorter than 32 characters', async () => {
    await expect(
      startHttpMcpServer({
        host: '127.0.0.1',
        port: 0,
        authToken: '',
        createServer: createTestMcpServer,
      }),
    ).rejects.toThrow(/32/);

    await expect(
      startHttpMcpServer({
        host: '127.0.0.1',
        port: 0,
        authToken: 'short-token-31-characters-12345',
        createServer: createTestMcpServer,
      }),
    ).rejects.toThrow(/32/);

    await expect(
      startHttpMcpServer({
        host: '127.0.0.1',
        port: 0,
        authToken: ' '.repeat(40),
        createServer: createTestMcpServer,
      }),
    ).rejects.toThrow(/32/);
  });

  it('serves 200 {"ok":true} on GET /healthz with zero secret or version leaks', async () => {
    const srv = await startHttpMcpServer({
      host: '127.0.0.1',
      port: 0,
      authToken: TEST_AUTH_TOKEN,
      createServer: createTestMcpServer,
    });
    servers.push(srv);

    const res = await fetch(`${srv.url}/healthz`);
    expect(res.status).toBe(200);
    const bodyText = await res.text();
    expect(JSON.parse(bodyText)).toEqual({ ok: true });
    expect(bodyText).not.toContain(TEST_AUTH_TOKEN);
    expect(bodyText).not.toContain('version');
    expect(bodyText).not.toContain('127.0.0.1');
  });

  it('enforces 401 on missing or wrong Bearer token on /mcp', async () => {
    const srv = await startHttpMcpServer({
      host: '127.0.0.1',
      port: 0,
      authToken: TEST_AUTH_TOKEN,
      createServer: createTestMcpServer,
    });
    servers.push(srv);

    const initBody = JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2025-11-25',
        capabilities: {},
        clientInfo: { name: 'http-test', version: '1.0.0' },
      },
    });

    const missingRes = await fetch(`${srv.url}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: initBody,
    });
    expect(missingRes.status).toBe(401);
    expect(missingRes.headers.get('www-authenticate')).toBe('Bearer');

    const wrongRes = await fetch(`${srv.url}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        Authorization: `Bearer ${'x'.repeat(TEST_AUTH_TOKEN.length)}`,
      },
      body: initBody,
    });
    expect(wrongRes.status).toBe(401);
  });

  it('enforces 403 on spoofed Origin or Host headers', async () => {
    const logs: string[] = [];
    const srv = await startHttpMcpServer({
      host: '127.0.0.1',
      port: 0,
      authToken: `  ${TEST_AUTH_TOKEN}  `,
      allowedOrigins: ['https://trusted.example.test:8443'],
      createServer: createTestMcpServer,
      logger: (line) => logs.push(line),
    });
    servers.push(srv);

    const spoofedOriginRes = await fetch(`${srv.url}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        Authorization: `Bearer ${TEST_AUTH_TOKEN}`,
        Origin: 'https://evil-rebinding.example',
      },
      body: '{}',
    });
    expect(spoofedOriginRes.status).toBe(403);

    const schemeDowngradeRes = await fetch(`${srv.url}/healthz`, {
      headers: {
        Origin: 'http://trusted.example.test:8443',
      },
    });
    expect(schemeDowngradeRes.status).toBe(403);

    const wrongPortRes = await fetch(`${srv.url}/healthz`, {
      headers: {
        Origin: 'https://trusted.example.test',
      },
    });
    expect(wrongPortRes.status).toBe(403);

    const allowedOriginHealth = await fetch(`${srv.url}/healthz`, {
      headers: {
        Origin: 'https://trusted.example.test:8443',
      },
    });
    expect(allowedOriginHealth.status).toBe(200);

    const spoofedHostStatus = await new Promise<number>((resolve, reject) => {
      const req = httpRequest(
        {
          host: srv.host,
          port: srv.port,
          path: '/healthz',
          method: 'GET',
          headers: {
            Host: 'evil-rebinding.example:3100',
          },
        },
        (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        },
      );
      req.on('error', reject);
      req.end();
    });
    expect(spoofedHostStatus).toBe(403);

    for (const entry of logs) {
      expect(entry).not.toContain(TEST_AUTH_TOKEN);
    }
  });

  it('enforces 413 Payload Too Large when request body exceeds 1 MiB', async () => {
    const srv = await startHttpMcpServer({
      host: '127.0.0.1',
      port: 0,
      authToken: TEST_AUTH_TOKEN,
      createServer: createTestMcpServer,
    });
    servers.push(srv);

    const oversizedPayload = 'x'.repeat(MAX_HTTP_REQUEST_BODY_BYTES + 1024);
    const res = await fetch(`${srv.url}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        Authorization: `Bearer ${TEST_AUTH_TOKEN}`,
      },
      body: oversizedPayload,
    });
    expect(res.status).toBe(413);
    const resJson = (await res.json()) as {
      error?: { code?: number; message?: string };
    };
    expect(resJson.error?.code).toBe(-32000);
    expect(resJson.error?.message).toContain('Payload Too Large');

    // Also verify chunked streaming without Content-Length triggers 413 cleanly.
    const chunkedStream = new ReadableStream<Uint8Array>({
      start(controller) {
        const chunk = new Uint8Array(262_144).fill(120);
        for (let i = 0; i < 5; i += 1) {
          controller.enqueue(chunk);
        }
        controller.close();
      },
    });
    const chunkedRes = await fetch(`${srv.url}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        Authorization: `Bearer ${TEST_AUTH_TOKEN}`,
      },
      body: chunkedStream,
      duplex: 'half',
    } as RequestInit);
    expect(chunkedRes.status).toBe(413);
    const chunkedJson = (await chunkedRes.json()) as {
      error?: { code?: number; message?: string };
    };
    expect(chunkedJson.error?.code).toBe(-32000);
    expect(chunkedJson.error?.message).toContain('Payload Too Large');

    // Also verify huge declared Content-Length is rejected immediately without draining.
    const hugeHeaderResult = await new Promise<{ status: number; body: string }>(
      (resolve, reject) => {
        const req = httpRequest(
          {
            host: srv.host,
            port: srv.port,
            path: '/mcp',
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Accept: 'application/json, text/event-stream',
              Authorization: `Bearer ${TEST_AUTH_TOKEN}`,
              'Content-Length': String(MAX_HTTP_REQUEST_BODY_BYTES * 10),
            },
          },
          (incoming) => {
            const chunks: Buffer[] = [];
            incoming.on('data', (chunk: Buffer) => chunks.push(chunk));
            incoming.on('end', () => {
              req.destroy();
              resolve({
                status: incoming.statusCode ?? 0,
                body: Buffer.concat(chunks).toString('utf8'),
              });
            });
          },
        );
        req.on('error', (err) => {
          reject(err);
        });
        req.flushHeaders();
      },
    );
    expect(hugeHeaderResult.status).toBe(413);
    const hugeHeaderJson = JSON.parse(hugeHeaderResult.body) as {
      error?: { code?: number; message?: string };
    };
    expect(hugeHeaderJson.error?.code).toBe(-32000);
    expect(hugeHeaderJson.error?.message).toContain('Payload Too Large');
  });

  it('handles valid Bearer POST /mcp initialize and stateless resources/list requests', async () => {
    const srv = await startHttpMcpServer({
      host: '127.0.0.1',
      port: 0,
      authToken: TEST_AUTH_TOKEN,
      createServer: createTestMcpServer,
    });
    servers.push(srv);

    const initRes = await fetch(`${srv.url}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        Authorization: `Bearer ${TEST_AUTH_TOKEN}`,
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-11-25',
          capabilities: {},
          clientInfo: { name: 'http-test', version: '1.0.0' },
        },
      }),
    });

    expect(initRes.status).toBe(200);
    expect(initRes.headers.get('mcp-session-id')).toBeNull();
    const contentType = initRes.headers.get('content-type') ?? '';
    const rawBody = await initRes.text();
    const rpcMessages = contentType.includes('text/event-stream')
      ? parseSseJsonMessages(rawBody)
      : [JSON.parse(rawBody) as Record<string, unknown>];

    const initRpc = rpcMessages.find((msg) => msg['id'] === 1) as
      | {
          result?: {
            serverInfo?: { name?: string };
            capabilities?: { resources?: unknown; tools?: unknown };
          };
        }
      | undefined;
    expect(initRpc?.result?.serverInfo?.name).toBe('hestiacp-mcp-test');
    expect(initRpc?.result?.capabilities?.resources).toBeDefined();
    expect(initRpc?.result?.capabilities?.tools).toBeDefined();

    // Stateless second request without a session ID also succeeds.
    const listRes = await fetch(`${srv.url}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        Authorization: `Bearer ${TEST_AUTH_TOKEN}`,
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'resources/list',
        params: {},
      }),
    });
    expect(listRes.status).toBe(200);
    const listCt = listRes.headers.get('content-type') ?? '';
    const listRaw = await listRes.text();
    const listMsgs = listCt.includes('text/event-stream')
      ? parseSseJsonMessages(listRaw)
      : [JSON.parse(listRaw) as Record<string, unknown>];
    const listRpc = listMsgs.find((msg) => msg['id'] === 2) as
      | { result?: { resources?: Array<{ uri: string }> } }
      | undefined;
    expect(listRpc?.result?.resources?.map((r) => r.uri)).toEqual(
      expect.arrayContaining([
        MCP_APP_URIS.scorecard,
        MCP_APP_URIS.hardeningAdvisor,
        MCP_APP_URIS.fleetMatrix,
      ]),
    );
  });

  it('disables tasks capability, taskSupport metadata, and tasks/* methods in stateless HTTP mode (V-11)', async () => {
    const registry = TargetRegistry.fromEnv({});
    const srv = await startHttpMcpServer({
      host: '127.0.0.1',
      port: 0,
      authToken: TEST_AUTH_TOKEN,
      createServer: () => createHestiaMcpServer({ registry }),
    });
    servers.push(srv);

    const postRpc = async (id: number, method: string, params: Record<string, unknown>) => {
      const res = await fetch(`${srv.url}/mcp`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          Authorization: `Bearer ${TEST_AUTH_TOKEN}`,
        },
        body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
      });
      const ct = res.headers.get('content-type') ?? '';
      const raw = await res.text();
      const msgs = ct.includes('text/event-stream')
        ? parseSseJsonMessages(raw)
        : [JSON.parse(raw) as Record<string, unknown>];
      return { status: res.status, message: msgs.find((m) => m['id'] === id) };
    };

    const init = await postRpc(1, 'initialize', {
      protocolVersion: '2025-11-25',
      capabilities: {},
      clientInfo: { name: 'http-test', version: '1.0.0' },
    });
    expect(init.status).toBe(200);
    const initCaps = (init.message?.['result'] as { capabilities?: Record<string, unknown> })
      ?.capabilities;
    expect(initCaps?.['tasks']).toBeUndefined();

    const toolsList = await postRpc(2, 'tools/list', {});
    expect(toolsList.status).toBe(200);
    const listedTools =
      (toolsList.message?.['result'] as {
        tools?: Array<{ name: string; execution?: Record<string, unknown> }>;
      })?.tools ?? [];
    expect(listedTools.length).toBeGreaterThan(0);
    for (const tool of listedTools) {
      expect(tool.execution?.['taskSupport']).toBeUndefined();
    }

    const tasksList = await postRpc(3, 'tasks/list', {});
    expect((tasksList.message?.['error'] as { code?: number })?.code).toBe(-32601);

    const tasksCreate = await postRpc(4, 'tasks/create', {
      name: 'hestia_fleet_health_matrix',
      arguments: {},
    });
    expect((tasksCreate.message?.['error'] as { code?: number })?.code).toBe(-32601);

    const noTasksServer = createHestiaMcpServer({ registry, enableTasks: false });
    expect(noTasksServer.server.getCapabilities().tasks).toBeUndefined();
    await noTasksServer.close();
  });

  it('handles OPTIONS /mcp CORS preflight and attaches CORS headers only for allowed origins', async () => {
    const srv = await startHttpMcpServer({
      host: '127.0.0.1',
      port: 0,
      authToken: TEST_AUTH_TOKEN,
      allowedOrigins: ['https://trusted.example.test:8443'],
      createServer: createTestMcpServer,
    });
    servers.push(srv);

    // 1. Disallowed origin gets 403 and no Access-Control-Allow-Origin
    const badPreflight = await fetch(`${srv.url}/mcp`, {
      method: 'OPTIONS',
      headers: {
        Origin: 'https://untrusted.example',
      },
    });
    expect(badPreflight.status).toBe(403);
    expect(badPreflight.headers.get('access-control-allow-origin')).toBeNull();

    // 2. Allowed origin preflight succeeds with 204 and full CORS headers (without needing Bearer auth)
    const okPreflight = await fetch(`${srv.url}/mcp`, {
      method: 'OPTIONS',
      headers: {
        Origin: 'https://trusted.example.test:8443',
        'Access-Control-Request-Method': 'POST',
      },
    });
    expect(okPreflight.status).toBe(204);
    expect(okPreflight.headers.get('access-control-allow-origin')).toBe(
      'https://trusted.example.test:8443',
    );
    expect(okPreflight.headers.get('access-control-allow-methods')).toBe(
      'GET, POST, DELETE, OPTIONS',
    );
    expect(okPreflight.headers.get('access-control-allow-headers')).toBe(
      'Authorization, Content-Type, Accept, Mcp-Session-Id, Last-Event-ID',
    );
    expect(okPreflight.headers.get('access-control-expose-headers')).toBe('Mcp-Session-Id');
    expect(okPreflight.headers.get('vary')).toBe('Origin');

    // 3. /mcp POST with allowed origin attaches CORS headers on both 401 and 200 responses
    const unauthCors = await fetch(`${srv.url}/mcp`, {
      method: 'POST',
      headers: {
        Origin: 'https://trusted.example.test:8443',
        'Content-Type': 'application/json',
      },
      body: '{}',
    });
    expect(unauthCors.status).toBe(401);
    expect(unauthCors.headers.get('access-control-allow-origin')).toBe(
      'https://trusted.example.test:8443',
    );
    expect(unauthCors.headers.get('vary')).toBe('Origin');

    const okPost = await fetch(`${srv.url}/mcp`, {
      method: 'POST',
      headers: {
        Origin: 'https://trusted.example.test:8443',
        Authorization: `Bearer ${TEST_AUTH_TOKEN}`,
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-11-25',
          capabilities: {},
          clientInfo: { name: 'cors-test', version: '1.0.0' },
        },
      }),
    });
    expect(okPost.status).toBe(200);
    expect(okPost.headers.get('access-control-allow-origin')).toBe(
      'https://trusted.example.test:8443',
    );
    expect(okPost.headers.get('access-control-expose-headers')).toBe('Mcp-Session-Id');
    expect(okPost.headers.get('vary')).toBe('Origin');
  });

  it('enforces maxConcurrentRequests (503), custom requestTimeoutMs, and per-IP auth failure throttling (429)', async () => {
    let releaseFirst!: () => void;
    let firstStarted!: () => void;
    const firstStartedPromise = new Promise<void>((resolve) => {
      firstStarted = resolve;
    });

    const slowServerFactory = () => {
      const server = new McpServer({ name: 'slow-test', version: '1.0.0' });
      server.registerTool(
        'slow_op',
        { description: 'Blocks until released', inputSchema: z.object({}) },
        async () => {
          firstStarted();
          await new Promise<void>((resolve) => {
            releaseFirst = resolve;
          });
          return { content: [{ type: 'text', text: 'done' }] };
        },
      );
      return server;
    };

    const srv = await startHttpMcpServer({
      host: '127.0.0.1',
      port: 0,
      authToken: TEST_AUTH_TOKEN,
      requestTimeoutMs: 360_000,
      maxConcurrentRequests: 1,
      createServer: slowServerFactory,
    });
    servers.push(srv);

    const callBody = JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'slow_op', arguments: {} },
    });
    const reqHeaders = {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      Authorization: `Bearer ${TEST_AUTH_TOKEN}`,
    };

    const firstReq = fetch(`${srv.url}/mcp`, {
      method: 'POST',
      headers: reqHeaders,
      body: callBody,
    });
    await firstStartedPromise;

    const secondRes = await fetch(`${srv.url}/mcp`, {
      method: 'POST',
      headers: reqHeaders,
      body: callBody,
    });
    expect(secondRes.status).toBe(503);

    releaseFirst();
    const firstRes = await firstReq;
    expect(firstRes.status).toBe(200);

    // Per-IP auth-failure throttling: 20 failed 401s, then 21st returns 429 Retry-After: 60
    const badHeaders = {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      Authorization: `Bearer ${'z'.repeat(TEST_AUTH_TOKEN.length)}`,
    };
    for (let i = 0; i < 20; i += 1) {
      const failRes = await fetch(`${srv.url}/mcp`, {
        method: 'POST',
        headers: badHeaders,
        body: '{}',
      });
      expect(failRes.status).toBe(401);
    }

    const throttledRes = await fetch(`${srv.url}/mcp`, {
      method: 'POST',
      headers: badHeaders,
      body: '{}',
    });
    expect(throttledRes.status).toBe(429);
    expect(throttledRes.headers.get('retry-after')).toBe('60');
  });
});

describe('SEP-1865 MCP Apps UI Resources', () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      if (fn) {
        await fn();
      }
    }
  });

  it('registers 3 ui:// resources with SEP-1865 MIME, empty CSP, and strict XSS-free HTML', async () => {
    const server = createTestMcpServer();
    const client = new Client({ name: 'mcp-apps-test', version: '1.0.0' });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();

    await server.connect(serverTransport);
    await client.connect(clientTransport);
    cleanups.push(async () => {
      await client.close();
      await server.close();
    });

    expect(MCP_APP_RESOURCE_COUNT).toBe(3);
    expect(getToolUiMeta(MCP_APP_URIS.scorecard)).toEqual({
      ui: { resourceUri: 'ui://hestiacp/scorecard.html' },
    });

    const toolsList = await client.listTools();
    const previewTool = toolsList.tools.find((t) => t.name === 'test_scorecard_preview');
    expect(previewTool?._meta).toEqual({
      ui: { resourceUri: 'ui://hestiacp/scorecard.html' },
    });

    const listed = await client.listResources();
    const expectedUris = [
      MCP_APP_URIS.scorecard,
      MCP_APP_URIS.hardeningAdvisor,
      MCP_APP_URIS.fleetMatrix,
    ];
    expect(listed.resources).toHaveLength(MCP_APP_RESOURCE_COUNT);

    for (const uri of expectedUris) {
      const entry = listed.resources.find((r) => r.uri === uri);
      expect(entry).toBeDefined();
      expect(entry?.mimeType).toBe(MCP_APP_MIME_TYPE);
      expect(entry?._meta).toEqual({
        ui: {
          prefersBorder: false,
          csp: {
            connectDomains: [],
            resourceDomains: [],
            frameDomains: [],
            baseUriDomains: [],
          },
        },
      });

      const readResult = await client.readResource({ uri });
      expect(readResult.contents).toHaveLength(1);
      const content = readResult.contents[0] as {
        uri: string;
        mimeType?: string;
        _meta?: unknown;
        text?: string;
      };
      expect(content.uri).toBe(uri);
      expect(content.mimeType).toBe(MCP_APP_MIME_TYPE);
      expect(content._meta).toEqual({
        ui: {
          prefersBorder: false,
          csp: {
            connectDomains: [],
            resourceDomains: [],
            frameDomains: [],
            baseUriDomains: [],
          },
        },
      });

      const html = content.text ?? '';
      expect(html).toContain('<!DOCTYPE html>');
      expect(html).toContain('http-equiv="Content-Security-Policy"');
      expect(html).toContain('ui/initialize');
      expect(html).toContain('ui/notifications/initialized');
      expect(html).toContain('ui/notifications/tool-input');
      expect(html).toContain('ui/notifications/tool-result');
      expect(html).toContain('ui/notifications/host-context-changed');
      expect(html).toContain('createElement');
      expect(html).toContain('textContent');

      // Static XSS & CSP isolation assertions
      expect(html).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|document\.write/i);
      expect(html).not.toMatch(/\beval\s*\(|new\s+Function\b/);
      expect(html).not.toMatch(/<(script|link|img|iframe|object|embed|form)\b[^>]+(src|href|action)\s*=/i);
      expect(html).not.toContain('https://');
      expect(html.replaceAll('http://www.w3.org/2000/svg', '')).not.toContain('http://');
      expect(html).not.toContain('\u2014');
    }
  });
});
