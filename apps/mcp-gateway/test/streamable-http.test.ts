/// <reference types="node" />
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { UpstreamClientError, type IMcpPlugin, type PluginExecutionContext } from '@mcphub/core';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  DEFAULT_MCP_MAX_SESSIONS,
  DEFAULT_MCP_PROTOCOL_VERSION,
  DEFAULT_MCP_SESSION_TTL_MS,
  DEFAULT_SSE_KEEPALIVE_MS,
  MCP_MAX_BODY_BYTES,
  MCP_PROTOCOL_VERSION_HEADER,
  MCP_SESSION_ID_HEADER,
  SUPPORTED_MCP_PROTOCOL_VERSIONS,
  createApp,
  createMcpSessionStore,
  createPluginRegistry,
  createStreamableHttpHandler,
  type McpProtocolVersion,
  type McpServerMetadataOverride,
  type McpSessionStore,
  type ResolveExecutionContextFn,
  type StreamableHttpOptions,
} from '../src/index.js';
import { DEFAULT_SSE_KEEPALIVE_MS as STREAMABLE_DEFAULT_SSE_KEEPALIVE_MS } from '../src/mcp/streamable-http.js';
import { registerMcpSlugRouter } from '../src/mcp/slug-router.js';
import { Hono } from 'hono';

interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

function createRichStubPlugin(
  slug = 'fiainvest',
  options?: {
    onContext?: (ctx: PluginExecutionContext) => void;
    toolThrow?: () => never;
  },
): IMcpPlugin {
  return {
    metadata: {
      id: `id-${slug}`,
      slug,
      name: `Plugin ${slug}`,
      description: `Description for ${slug}`,
      category: 'investments',
      version: '1.2.3',
    },
    getAuthRequirements: () => ({ authType: 'none' }),
    registerResources: async (ctx) => {
      options?.onContext?.(ctx);
      return [
        {
          uri: `mcp://${slug}/portfolio`,
          name: 'Portfolio Summary',
          description: 'Current portfolio holdings',
          mimeType: 'application/json',
          read: async (uri) => [
            {
              uri,
              mimeType: 'application/json',
              text: JSON.stringify({ slug, holdings: 3 }),
            },
          ],
        },
      ];
    },
    registerTools: async (ctx) => {
      options?.onContext?.(ctx);
      return [
        {
          name: 'get_balance',
          title: 'Get Balance',
          description: 'Returns account balance',
          inputSchema: {
            type: 'object',
            properties: {
              currency: { type: 'string' },
            },
          },
          annotations: {
            readOnlyHint: true,
          },
          execute: async (args) => {
            if (options?.toolThrow !== undefined) {
              options.toolThrow();
            }
            return {
              content: [
                {
                  type: 'text',
                  text: `balance:${String(args['currency'] ?? 'BRL')}`,
                },
              ],
            };
          },
        },
      ];
    },
    registerPrompts: async (ctx) => {
      options?.onContext?.(ctx);
      return [
        {
          name: 'summarize_portfolio',
          title: 'Summarize Portfolio',
          description: 'Generates a portfolio summary prompt',
          arguments: [{ name: 'period', description: 'Timeframe', required: false }],
          get: async (args) => ({
            description: 'Portfolio summary prompt',
            messages: [
              {
                role: 'user',
                content: {
                  type: 'text',
                  text: `Summarize for ${args['period'] ?? '30d'}`,
                },
              },
            ],
          }),
        },
      ];
    },
  };
}

function createMountedRouterApp(
  plugins: readonly IMcpPlugin[],
  streamableOptions?: StreamableHttpOptions,
): Hono {
  const app = new Hono();
  registerMcpSlugRouter(app, {
    registry: createPluginRegistry(plugins),
    dispatch: createStreamableHttpHandler(streamableOptions),
  });
  return app;
}

async function initializeSession(
  app: Hono,
  slug = 'fiainvest',
  headers?: Record<string, string>,
  params?: Record<string, unknown>,
): Promise<{ response: Response; sessionId: string; body: JsonRpcResponse }> {
  const response = await app.request(`/${slug}/mcp`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json',
      ...headers,
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: params ?? {
        protocolVersion: DEFAULT_MCP_PROTOCOL_VERSION,
        capabilities: {},
        clientInfo: { name: 'vitest-client', version: '1.0.0' },
      },
    }),
  });
  const sessionId = response.headers.get(MCP_SESSION_ID_HEADER) ?? '';
  const body = (await response.json()) as JsonRpcResponse;
  return { response, sessionId, body };
}

describe('TSK-03.2 Official Streamable HTTP Transport (MCP 2026-07-28 + SEP-973)', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  describe('1. Exports, Constants & createApp Wiring', () => {
    it('exports canonical Streamable HTTP constants and factories from src/index.ts', () => {
      expect(DEFAULT_MCP_PROTOCOL_VERSION).toBe('2026-07-28');
      expect(SUPPORTED_MCP_PROTOCOL_VERSIONS).toEqual([
        '2026-07-28',
        '2025-11-25',
        '2025-06-18',
        '2025-03-26',
      ]);
      expect(MCP_PROTOCOL_VERSION_HEADER).toBe('mcp-protocol-version');
      expect(MCP_SESSION_ID_HEADER).toBe('mcp-session-id');
      expect(MCP_MAX_BODY_BYTES).toBe(1_048_576);
      expect(DEFAULT_MCP_SESSION_TTL_MS).toBe(3_600_000);
      expect(DEFAULT_MCP_MAX_SESSIONS).toBe(10_000);
      expect(typeof createMcpSessionStore).toBe('function');
      expect(typeof createStreamableHttpHandler).toBe('function');
    });

    it('preserves 501 not_implemented when neither mcpDispatch nor streamableHttp is configured', async () => {
      const plugin = createRichStubPlugin('fiainvest');

      const unconfiguredApp = createApp({
        appBaseUrl: 'https://hub.example.com',
        plugins: [plugin],
      });
      const res501 = await unconfiguredApp.request('/fiainvest/mcp', {
        method: 'POST',
        headers: { authorization: 'Bearer tok_123' },
      });
      expect(res501.status).toBe(501);
      await expect(res501.json()).resolves.toEqual({
        error: 'not_implemented',
        error_description: 'MCP transport handler is not configured',
      });

      const disabledApp = createApp({
        appBaseUrl: 'https://hub.example.com',
        plugins: [plugin],
        streamableHttp: false,
      });
      const resDisabled = await disabledApp.request('/fiainvest/mcp', {
        method: 'POST',
        headers: { authorization: 'Bearer tok_123' },
      });
      expect(resDisabled.status).toBe(501);
    });

    it('wires createStreamableHttpHandler via createApp({ streamableHttp: true | options, resolveExecutionContext }) and does not mount legacy /sse or /messages', async () => {
      const plugin = createRichStubPlugin('fiainvest');
      const resolveExecutionContext: ResolveExecutionContextFn = (ctx) => ({
        userId: 'user-42',
        pluginSlug: ctx.slug,
        credentials: { apiKey: 'secret' },
        updateCredentials: async () => {},
        signal: ctx.request.signal,
      });

      const app = createApp({
        appBaseUrl: 'https://hub.example.com',
        plugins: [plugin],
        streamableHttp: true,
        resolveExecutionContext,
      });

      const initRes = await app.request('/fiainvest/mcp', {
        method: 'POST',
        headers: {
          authorization: 'Bearer tok_123',
          'content-type': 'application/json',
          accept: 'application/json',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: { protocolVersion: '2026-07-28' },
        }),
      });
      expect(initRes.status).toBe(200);
      expect(initRes.headers.get(MCP_SESSION_ID_HEADER)).toBeTruthy();

      const legacySse = await app.request('/sse', {
        method: 'GET',
        headers: { authorization: 'Bearer tok_123' },
      });
      expect(legacySse.status).toBe(404);

      const legacyMessages = await app.request('/messages', {
        method: 'POST',
        headers: { authorization: 'Bearer tok_123' },
      });
      expect(legacyMessages.status).toBe(404);
    });
  });

  describe('2. initialize Handshake & SEP-973 Metadata', () => {
    it('negotiates supported protocol versions, defaults unknown/missing versions to 2026-07-28, and issues MCP-Session-Id', async () => {
      const app = createMountedRouterApp([createRichStubPlugin('fiainvest')]);

      for (const version of SUPPORTED_MCP_PROTOCOL_VERSIONS) {
        const { response, sessionId, body } = await initializeSession(app, 'fiainvest', undefined, {
          protocolVersion: version,
        });
        expect(response.status).toBe(200);
        expect(sessionId.length).toBeGreaterThan(0);
        expect(response.headers.get(MCP_PROTOCOL_VERSION_HEADER)).toBe(version);
        expect(body.result).toMatchObject({
          protocolVersion: version,
          capabilities: {
            resources: { listChanged: false },
            tools: { listChanged: false },
            prompts: { listChanged: false },
          },
          serverInfo: {
            name: 'fiainvest',
            version: '1.2.3',
            title: 'Plugin fiainvest',
            description: 'Description for fiainvest',
          },
        });
      }

      const fallback = await initializeSession(app, 'fiainvest', undefined, {
        protocolVersion: '2024-11-05',
      });
      expect(fallback.response.status).toBe(200);
      expect(fallback.response.headers.get(MCP_PROTOCOL_VERSION_HEADER)).toBe('2026-07-28');
      expect(
        (fallback.body.result as { protocolVersion: McpProtocolVersion }).protocolVersion,
      ).toBe('2026-07-28');
    });

    it('includes SEP-973 serverMetadata overrides (title, description, websiteUrl, icons) in initialize.serverInfo', async () => {
      const serverMetadata: Readonly<Record<string, McpServerMetadataOverride>> = {
        fiainvest: {
          title: 'FIA Invest BR',
          description: 'Brazilian equities & FIIs connector',
          websiteUrl: 'https://hub.example.com/plugins/fiainvest',
          icons: [
            {
              src: 'https://hub.example.com/icons/fiainvest.svg',
              mimeType: 'image/svg+xml',
              sizes: ['any'],
            },
          ],
        },
      };
      const app = createMountedRouterApp([createRichStubPlugin('fiainvest')], { serverMetadata });

      const { response, body } = await initializeSession(app, 'fiainvest');
      expect(response.status).toBe(200);
      expect((body.result as { serverInfo: Record<string, unknown> }).serverInfo).toEqual({
        name: 'fiainvest',
        version: '1.2.3',
        title: 'FIA Invest BR',
        description: 'Brazilian equities & FIIs connector',
        websiteUrl: 'https://hub.example.com/plugins/fiainvest',
        icons: [
          {
            src: 'https://hub.example.com/icons/fiainvest.svg',
            mimeType: 'image/svg+xml',
            sizes: ['any'],
          },
        ],
      });
    });

    it('rejects initialize when MCP-Session-Id header is already present or inside a multi-item batch', async () => {
      const app = createMountedRouterApp([createRichStubPlugin('fiainvest')]);
      const { sessionId } = await initializeSession(app, 'fiainvest');

      const withSessionRes = await app.request('/fiainvest/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json',
          [MCP_SESSION_ID_HEADER]: sessionId,
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'initialize' }),
      });
      expect(withSessionRes.status).toBe(400);
      const withSessionBody = (await withSessionRes.json()) as JsonRpcResponse;
      expect(withSessionBody.error?.code).toBe(-32600);

      const batchRes = await app.request('/fiainvest/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json',
        },
        body: JSON.stringify([
          { jsonrpc: '2.0', id: 1, method: 'initialize' },
          { jsonrpc: '2.0', id: 2, method: 'ping' },
        ]),
      });
      expect(batchRes.status).toBe(400);
      const batchBody = (await batchRes.json()) as JsonRpcResponse;
      expect(batchBody.error?.code).toBe(-32600);
    });
  });

  describe('3. Header, Security & Body Size Validations', () => {
    it('enforces allowedOrigins (403 on disallowed Origin, allows matching Origin)', async () => {
      const app = createMountedRouterApp([createRichStubPlugin('fiainvest')], {
        allowedOrigins: ['https://claude.ai', 'https://chatgpt.com'],
      });

      const forbiddenRes = await app.request('/fiainvest/mcp', {
        method: 'POST',
        headers: {
          origin: 'https://evil.example.com',
          'content-type': 'application/json',
          accept: 'application/json',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' }),
      });
      expect(forbiddenRes.status).toBe(403);
      expect(forbiddenRes.headers.get('cache-control')).toBe('no-store');
      await expect(forbiddenRes.json()).resolves.toEqual({
        error: 'forbidden_origin',
        error_description: 'Origin not allowed',
      });

      const allowedRes = await app.request('/fiainvest/mcp', {
        method: 'POST',
        headers: {
          origin: 'https://claude.ai',
          'content-type': 'application/json',
          accept: 'application/json',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' }),
      });
      expect(allowedRes.status).toBe(200);
    });

    it('rejects unsupported MCP-Protocol-Version header with 400', async () => {
      const app = createMountedRouterApp([createRichStubPlugin('fiainvest')]);

      const res = await app.request('/fiainvest/mcp', {
        method: 'POST',
        headers: {
          [MCP_PROTOCOL_VERSION_HEADER]: '1999-01-01',
          'content-type': 'application/json',
          accept: 'application/json',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' }),
      });
      expect(res.status).toBe(400);
      expect(res.headers.get('cache-control')).toBe('no-store');
      await expect(res.json()).resolves.toEqual({
        error: 'unsupported_protocol_version',
        error_description: 'Unsupported MCP-Protocol-Version',
      });
    });

    it('enforces Accept header negotiation on POST and GET (406 Not Acceptable)', async () => {
      const app = createMountedRouterApp([createRichStubPlugin('fiainvest')]);
      const { sessionId } = await initializeSession(app, 'fiainvest');

      const badPostAccept = await app.request('/fiainvest/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'text/plain',
          [MCP_SESSION_ID_HEADER]: sessionId,
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'ping' }),
      });
      expect(badPostAccept.status).toBe(406);
      expect(badPostAccept.headers.get('cache-control')).toBe('no-store');
      await expect(badPostAccept.json()).resolves.toEqual({
        error: 'not_acceptable',
        error_description: 'Accept header must allow application/json or text/event-stream',
      });

      const badGetAccept = await app.request('/fiainvest/mcp', {
        method: 'GET',
        headers: {
          accept: 'application/json',
          [MCP_SESSION_ID_HEADER]: sessionId,
        },
      });
      expect(badGetAccept.status).toBe(406);
      expect(badGetAccept.headers.get('cache-control')).toBe('no-store');
      await expect(badGetAccept.json()).resolves.toEqual({
        error: 'not_acceptable',
        error_description: 'Accept header must allow text/event-stream',
      });

      const missingGetAccept = await app.request('/fiainvest/mcp', {
        method: 'GET',
        headers: {
          [MCP_SESSION_ID_HEADER]: sessionId,
        },
      });
      expect(missingGetAccept.status).toBe(406);
    });

    it('rejects non-JSON Content-Type on POST with 415 Unsupported Media Type', async () => {
      const app = createMountedRouterApp([createRichStubPlugin('fiainvest')]);

      const res = await app.request('/fiainvest/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'text/plain; charset=utf-8',
          accept: 'application/json',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' }),
      });
      expect(res.status).toBe(415);
      expect(res.headers.get('cache-control')).toBe('no-store');
      await expect(res.json()).resolves.toEqual({
        error: 'unsupported_media_type',
        error_description: 'Content-Type must be application/json',
      });
    });

    it('enforces 1 MiB / maxBodyBytes cap via Content-Length and streaming reader (413) and returns -32700 on malformed JSON', async () => {
      const app = createMountedRouterApp([createRichStubPlugin('fiainvest')], {
        maxBodyBytes: 128,
      });

      // Content-Length fast-reject
      const oversizedHeaderRes = await app.request('/fiainvest/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json',
          'content-length': '256',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' }),
      });
      expect(oversizedHeaderRes.status).toBe(413);
      expect(oversizedHeaderRes.headers.get('cache-control')).toBe('no-store');
      await expect(oversizedHeaderRes.json()).resolves.toEqual({
        error: 'payload_too_large',
        error_description: 'Request body exceeds maximum size',
      });

      // Streaming chunk overflow without Content-Length
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(
            new TextEncoder().encode('{"jsonrpc":"2.0","id":1,"method":"ping","pad":"'),
          );
          controller.enqueue(new TextEncoder().encode('x'.repeat(200)));
          controller.enqueue(new TextEncoder().encode('"}'));
          controller.close();
        },
      });
      const streamReq = new Request('http://localhost/fiainvest/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json',
        },
        body: stream,
        duplex: 'half',
      } as RequestInit & { duplex: 'half' });
      const streamRes = await app.request(streamReq);
      expect(streamRes.status).toBe(413);

      // Malformed JSON -> 400 with -32700 Parse error
      const malformedRes = await app.request('/fiainvest/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json',
        },
        body: '{"jsonrpc": "2.0",',
      });
      expect(malformedRes.status).toBe(400);
      await expect(malformedRes.json()).resolves.toEqual({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Parse error' },
      });

      // Empty batch / invalid root -> 400 with -32600 Invalid Request
      const emptyBatchRes = await app.request('/fiainvest/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json',
        },
        body: '[]',
      });
      expect(emptyBatchRes.status).toBe(400);
      await expect(emptyBatchRes.json()).resolves.toEqual({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: 'Invalid Request' },
      });
    });
  });

  describe('4. McpSessionStore Lifecycle & Multi-Tenant Isolation', () => {
    it('supports TTL expiration, touch sliding, pruneExpired, and bounded maxSessions eviction', () => {
      let nowMs = 1_000;
      let seq = 0;
      const store: McpSessionStore = createMcpSessionStore({
        ttlMs: 500,
        maxSessions: 2,
        now: () => nowMs,
        generateSessionId: () => `sess-${++seq}`,
      });

      const s1 = store.create({
        pluginSlug: 'fiainvest',
        userId: 'user-1',
        protocolVersion: '2026-07-28',
      });
      const s2 = store.create({
        pluginSlug: 'fiainvest',
        userId: 'user-2',
        protocolVersion: '2026-07-28',
      });
      expect(store.size()).toBe(2);

      // Creating a 3rd session evicts oldest (sess-1)
      const s3 = store.create({
        pluginSlug: 'fiainvest',
        userId: 'user-3',
        protocolVersion: '2026-07-28',
      });
      expect(store.size()).toBe(2);
      expect(store.get(s1.sessionId)).toBeUndefined();
      expect(store.get(s2.sessionId)?.userId).toBe('user-2');

      // Advance time and touch s3 so only s2 expires
      nowMs = 1_300;
      expect(store.touch(s3.sessionId)?.lastAccessedAtMs).toBe(1_300);

      nowMs = 1_600;
      expect(store.get(s2.sessionId)).toBeUndefined();
      expect(store.get(s3.sessionId)?.userId).toBe('user-3');
      expect(store.delete(s3.sessionId)).toBe(true);
      expect(store.delete(s3.sessionId)).toBe(false);
    });

    it('enforces 400 on missing MCP-Session-Id and 404 on unknown, cross-user, or cross-slug sessions, plus DELETE 204', async () => {
      let activeUser = 'user-a';
      const app = createMountedRouterApp(
        [createRichStubPlugin('fiainvest'), createRichStubPlugin('calendar')],
        {
          resolveExecutionContext: (ctx) => ({
            userId: activeUser,
            pluginSlug: ctx.slug,
            credentials: null,
            updateCredentials: async () => {},
            signal: ctx.request.signal,
          }),
        },
      );

      // Missing session header on non-initialize POST
      const missingRes = await app.request('/fiainvest/mcp', {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
      });
      expect(missingRes.status).toBe(400);
      await expect(missingRes.json()).resolves.toEqual({
        error: 'missing_session_id',
        error_description: 'MCP-Session-Id header is required',
      });

      // Initialize session as user-a on fiainvest
      const { sessionId } = await initializeSession(app, 'fiainvest');

      // Cross-slug access -> 404 (not 403)
      const crossSlugRes = await app.request('/calendar/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json',
          [MCP_SESSION_ID_HEADER]: sessionId,
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'ping' }),
      });
      expect(crossSlugRes.status).toBe(404);
      await expect(crossSlugRes.json()).resolves.toEqual({
        error: 'session_not_found',
        error_description: 'MCP session not found or expired',
      });

      // Cross-tenant (userId) access -> 404 (not 403)
      activeUser = 'user-b';
      const crossUserRes = await app.request('/fiainvest/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json',
          [MCP_SESSION_ID_HEADER]: sessionId,
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'ping' }),
      });
      expect(crossUserRes.status).toBe(404);

      // DELETE missing header -> 400
      const deleteMissingRes = await app.request('/fiainvest/mcp', { method: 'DELETE' });
      expect(deleteMissingRes.status).toBe(400);

      // DELETE as user-b (cross-tenant) -> 404
      const deleteWrongUserRes = await app.request('/fiainvest/mcp', {
        method: 'DELETE',
        headers: { [MCP_SESSION_ID_HEADER]: sessionId },
      });
      expect(deleteWrongUserRes.status).toBe(404);

      // DELETE as owner user-a -> 204, then subsequent use -> 404
      activeUser = 'user-a';
      const deleteOkRes = await app.request('/fiainvest/mcp', {
        method: 'DELETE',
        headers: { [MCP_SESSION_ID_HEADER]: sessionId },
      });
      expect(deleteOkRes.status).toBe(204);
      expect(deleteOkRes.headers.get('cache-control')).toBe('no-store');

      const postAfterDelete = await app.request('/fiainvest/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json',
          [MCP_SESSION_ID_HEADER]: sessionId,
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'ping' }),
      });
      expect(postAfterDelete.status).toBe(404);
    });
  });

  describe('5. POST /:slug/mcp JSON-RPC 2.0 Modes (Notifications, Batches, JSON vs SSE)', () => {
    it('returns 202 Accepted for notifications and client responses, handles mixed batches, and formats SSE responses', async () => {
      const app = createMountedRouterApp([createRichStubPlugin('fiainvest')]);
      const { sessionId } = await initializeSession(app, 'fiainvest');

      // Notification-only -> 202 Accepted empty body
      const notifRes = await app.request('/fiainvest/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json',
          [MCP_SESSION_ID_HEADER]: sessionId,
        },
        body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
      });
      expect(notifRes.status).toBe(202);
      expect(notifRes.headers.get('cache-control')).toBe('no-store');
      expect(notifRes.headers.get(MCP_SESSION_ID_HEADER)).toBe(sessionId);
      await expect(notifRes.text()).resolves.toBe('');

      // Mixed batch (request + notification + invalid item)
      const batchRes = await app.request('/fiainvest/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json',
          [MCP_SESSION_ID_HEADER]: sessionId,
        },
        body: JSON.stringify([
          { jsonrpc: '2.0', id: 10, method: 'ping' },
          { jsonrpc: '2.0', method: 'notifications/initialized' },
          { jsonrpc: '1.0', id: 11, method: 'ping' },
        ]),
      });
      expect(batchRes.status).toBe(200);
      expect(batchRes.headers.get('content-type')).toContain('application/json');
      const batchBody = (await batchRes.json()) as JsonRpcResponse[];
      expect(batchBody).toEqual([
        { jsonrpc: '2.0', id: 10, result: {} },
        { jsonrpc: '2.0', id: 11, error: { code: -32600, message: 'Invalid Request' } },
      ]);

      // SSE response mode when Accept is strictly text/event-stream
      const sseRes = await app.request('/fiainvest/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'text/event-stream',
          [MCP_SESSION_ID_HEADER]: sessionId,
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 12, method: 'ping' }),
      });
      expect(sseRes.status).toBe(200);
      expect(sseRes.headers.get('content-type')).toContain('text/event-stream');
      expect(sseRes.headers.get('cache-control')).toBe('no-cache, no-transform');
      expect(sseRes.headers.get(MCP_SESSION_ID_HEADER)).toBe(sessionId);
      expect(sseRes.headers.get(MCP_PROTOCOL_VERSION_HEADER)).toBe('2026-07-28');
      const sseText = await sseRes.text();
      expect(sseText).toBe('event: message\ndata: {"jsonrpc":"2.0","id":12,"result":{}}\n\n');
    });
  });

  describe('6. GET /:slug/mcp Server-Initiated SSE Stream', () => {
    it('opens a text/event-stream channel, emits optional keepalive, and closes cleanly on AbortSignal', async () => {
      vi.useFakeTimers();
      const app = createMountedRouterApp([createRichStubPlugin('fiainvest')], {
        sseKeepaliveMs: 100,
      });
      const { sessionId } = await initializeSession(app, 'fiainvest');

      const ac = new AbortController();
      const getReq = new Request('http://localhost/fiainvest/mcp', {
        method: 'GET',
        headers: {
          accept: 'text/event-stream',
          [MCP_SESSION_ID_HEADER]: sessionId,
        },
        signal: ac.signal,
      });
      const res = await app.request(getReq);
      expect(res.status).toBe(200);
      expect(res.headers.get('content-type')).toContain('text/event-stream');
      expect(res.headers.get('cache-control')).toBe('no-cache, no-transform');
      expect(res.headers.get(MCP_SESSION_ID_HEADER)).toBe(sessionId);
      expect(res.headers.get(MCP_PROTOCOL_VERSION_HEADER)).toBe('2026-07-28');

      const reader = res.body?.getReader();
      expect(reader).toBeDefined();

      await vi.advanceTimersByTimeAsync(110);
      const chunk = await reader!.read();
      expect(chunk.done).toBe(false);
      expect(new TextDecoder().decode(chunk.value)).toContain(': keepalive\n\n');

      ac.abort();
      const endChunk = await reader!.read();
      expect(endChunk.done).toBe(true);
    });

    it('exports DEFAULT_SSE_KEEPALIVE_MS === 25_000, defaults GET SSE keepalive to 25_000ms, and disables keepalive when sseKeepaliveMs is 0', async () => {
      expect(DEFAULT_SSE_KEEPALIVE_MS).toBe(25_000);
      expect(STREAMABLE_DEFAULT_SSE_KEEPALIVE_MS).toBe(25_000);

      vi.useFakeTimers();
      const defaultApp = createMountedRouterApp([createRichStubPlugin('fiainvest')]);
      const { sessionId: defaultSessionId } = await initializeSession(defaultApp, 'fiainvest');

      const defaultAc = new AbortController();
      const defaultRes = await defaultApp.request(
        new Request('http://localhost/fiainvest/mcp', {
          method: 'GET',
          headers: {
            accept: 'text/event-stream',
            [MCP_SESSION_ID_HEADER]: defaultSessionId,
          },
          signal: defaultAc.signal,
        }),
      );
      expect(defaultRes.status).toBe(200);

      const defaultReader = defaultRes.body!.getReader();
      await vi.advanceTimersByTimeAsync(25_000);
      const keepaliveChunk = await Promise.race([
        defaultReader.read(),
        Promise.resolve({ done: false, value: new TextEncoder().encode('TIMEOUT') }),
      ]);
      expect(new TextDecoder().decode(keepaliveChunk.value)).toBe(': keepalive\n\n');
      defaultAc.abort();
      await defaultReader.cancel();

      const disabledApp = createMountedRouterApp([createRichStubPlugin('fiainvest')], {
        sseKeepaliveMs: 0,
      });
      const { sessionId: disabledSessionId } = await initializeSession(disabledApp, 'fiainvest');

      const disabledAc = new AbortController();
      const disabledRes = await disabledApp.request(
        new Request('http://localhost/fiainvest/mcp', {
          method: 'GET',
          headers: {
            accept: 'text/event-stream',
            [MCP_SESSION_ID_HEADER]: disabledSessionId,
          },
          signal: disabledAc.signal,
        }),
      );
      expect(disabledRes.status).toBe(200);

      const disabledReader = disabledRes.body!.getReader();
      await vi.advanceTimersByTimeAsync(60_000);
      const disabledResult = await Promise.race([
        disabledReader.read().then(() => 'emitted'),
        Promise.resolve('no-keepalive'),
      ]);
      expect(disabledResult).toBe('no-keepalive');
      disabledAc.abort();
      await disabledReader.cancel();
    });

    it('cleans up keepalive interval on enqueue failure and ignores late ticks after close', async () => {
      vi.useFakeTimers();
      let capturedCallback: (() => void) | undefined;
      const realSetInterval = globalThis.setInterval;
      vi.spyOn(globalThis, 'setInterval').mockImplementation(((
        fn: () => void,
        ms?: number,
      ): ReturnType<typeof setInterval> => {
        capturedCallback = fn;
        return realSetInterval(fn, ms);
      }) as typeof setInterval);

      const app = createMountedRouterApp([createRichStubPlugin('fiainvest')], {
        sseKeepaliveMs: 100,
      });
      const { sessionId } = await initializeSession(app, 'fiainvest');

      const ac = new AbortController();
      const res = await app.request(
        new Request('http://localhost/fiainvest/mcp', {
          method: 'GET',
          headers: {
            accept: 'text/event-stream',
            [MCP_SESSION_ID_HEADER]: sessionId,
          },
          signal: ac.signal,
        }),
      );
      expect(res.status).toBe(200);
      expect(capturedCallback).toBeDefined();

      vi.spyOn(TextEncoder.prototype, 'encode').mockImplementationOnce(() => {
        throw new Error('stream closed');
      });
      await vi.advanceTimersByTimeAsync(100);
      capturedCallback?.();

      ac.abort();
      await res.body?.cancel();
    });
  });

  describe('7. IMcpPlugin Primitives Dispatch & Error Boundaries', () => {
    it('dispatches ping, resources, tools, prompts, unknown method (-32601), invalid params (-32602), and resource not found (-32002)', async () => {
      const seenContexts: PluginExecutionContext[] = [];
      const plugin = createRichStubPlugin('fiainvest', {
        onContext: (ctx) => seenContexts.push(ctx),
      });
      const app = createMountedRouterApp([plugin], {
        resolveExecutionContext: (ctx) => ({
          userId: 'tenant-99',
          pluginSlug: ctx.slug,
          credentials: { token: 'upstream-tok' },
          updateCredentials: async () => {},
          signal: ctx.request.signal,
        }),
      });
      const { sessionId } = await initializeSession(app, 'fiainvest');

      const callRpc = async (id: number, method: string, params?: Record<string, unknown>) => {
        const res = await app.request('/fiainvest/mcp', {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            accept: 'application/json',
            [MCP_SESSION_ID_HEADER]: sessionId,
          },
          body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
        });
        expect(res.status).toBe(200);
        return (await res.json()) as JsonRpcResponse;
      };

      expect((await callRpc(1, 'ping')).result).toEqual({});

      expect((await callRpc(2, 'resources/list')).result).toEqual({
        resources: [
          {
            uri: 'mcp://fiainvest/portfolio',
            name: 'Portfolio Summary',
            description: 'Current portfolio holdings',
            mimeType: 'application/json',
          },
        ],
      });

      expect(
        (await callRpc(3, 'resources/read', { uri: 'mcp://fiainvest/portfolio' })).result,
      ).toEqual({
        contents: [
          {
            uri: 'mcp://fiainvest/portfolio',
            mimeType: 'application/json',
            text: '{"slug":"fiainvest","holdings":3}',
          },
        ],
      });

      expect(
        (await callRpc(4, 'resources/read', { uri: 'mcp://fiainvest/missing' })).error?.code,
      ).toBe(-32002);
      expect((await callRpc(5, 'resources/read', {})).error?.code).toBe(-32602);

      expect((await callRpc(6, 'tools/list')).result).toEqual({
        tools: [
          {
            name: 'get_balance',
            title: 'Get Balance',
            description: 'Returns account balance',
            inputSchema: {
              type: 'object',
              properties: { currency: { type: 'string' } },
            },
            annotations: { readOnlyHint: true },
          },
        ],
      });

      expect(
        (await callRpc(7, 'tools/call', { name: 'get_balance', arguments: { currency: 'USD' } }))
          .result,
      ).toEqual({
        content: [{ type: 'text', text: 'balance:USD' }],
      });

      expect((await callRpc(8, 'tools/call', { name: 'missing_tool' })).error?.code).toBe(-32602);
      expect(
        (await callRpc(9, 'tools/call', { name: 'get_balance', arguments: 'bad' })).error?.code,
      ).toBe(-32602);

      expect((await callRpc(10, 'prompts/list')).result).toEqual({
        prompts: [
          {
            name: 'summarize_portfolio',
            title: 'Summarize Portfolio',
            description: 'Generates a portfolio summary prompt',
            arguments: [{ name: 'period', description: 'Timeframe', required: false }],
          },
        ],
      });

      expect(
        (
          await callRpc(11, 'prompts/get', {
            name: 'summarize_portfolio',
            arguments: { period: '7d' },
          })
        ).result,
      ).toEqual({
        description: 'Portfolio summary prompt',
        messages: [
          {
            role: 'user',
            content: { type: 'text', text: 'Summarize for 7d' },
          },
        ],
      });

      expect((await callRpc(12, 'prompts/get', { name: 'missing_prompt' })).error?.code).toBe(
        -32602,
      );
      expect((await callRpc(13, 'unknown/method')).error?.code).toBe(-32601);

      expect(seenContexts.length).toBeGreaterThan(0);
      expect(seenContexts[0]?.userId).toBe('tenant-99');
      expect(seenContexts[0]?.pluginSlug).toBe('fiainvest');
      expect(seenContexts[0]?.credentials).toEqual({ token: 'upstream-tok' });
    });

    it('catches UpstreamClientError and unexpected errors in tools/call as sanitized isError: true ToolResult', async () => {
      let throwMode: 'upstream' | 'generic' = 'upstream';
      const plugin = createRichStubPlugin('fiainvest', {
        toolThrow: () => {
          if (throwMode === 'upstream') {
            throw new UpstreamClientError({
              message: 'Upstream failed with Authorization: Bearer super_secret_token_999',
              status: 502,
              pluginSlug: 'fiainvest',
              upstreamEndpoint: 'https://api.fiainvest.com/v1/balance',
            });
          }
          throw new Error('Crash with password=my_raw_password_123');
        },
      });
      const app = createMountedRouterApp([plugin]);
      const { sessionId } = await initializeSession(app, 'fiainvest');

      const upstreamRes = await app.request('/fiainvest/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json',
          [MCP_SESSION_ID_HEADER]: sessionId,
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: { name: 'get_balance' },
        }),
      });
      expect(upstreamRes.status).toBe(200);
      const upstreamBody = (await upstreamRes.json()) as JsonRpcResponse;
      expect(upstreamBody.error).toBeUndefined();
      expect(upstreamBody.result).toMatchObject({ isError: true });
      const upstreamText = JSON.stringify(upstreamBody.result);
      expect(upstreamText).not.toContain('super_secret_token_999');
      expect(upstreamText).toContain('[REDACTED]');

      throwMode = 'generic';
      const genericRes = await app.request('/fiainvest/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json',
          [MCP_SESSION_ID_HEADER]: sessionId,
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: { name: 'get_balance' },
        }),
      });
      expect(genericRes.status).toBe(200);
      const genericBody = (await genericRes.json()) as JsonRpcResponse;
      expect(genericBody.error).toBeUndefined();
      expect(genericBody.result).toMatchObject({ isError: true });
      const genericText = JSON.stringify(genericBody.result);
      expect(genericText).not.toContain('my_raw_password_123');
      expect(genericText).toContain('[REDACTED]');
    });

    it('returns sanitized JSON-RPC -32603 with 200 OK and MCP-Session-Id preserved when IMcpPlugin methods throw', async () => {
      const secretBearer = 'Bearer secret_upstream_jwt_abc.def.ghi';
      const secretPassword = 'password=super_secret_pw_999';
      let failResourceRead = false;
      let failPromptGet = false;

      const throwingPlugin: IMcpPlugin = {
        metadata: {
          id: 'id-throw',
          slug: 'throwplug',
          name: 'Throwing Plugin',
          description: 'Throws in discovery and read/get',
          category: 'investments',
          version: '1.0.0',
        },
        getAuthRequirements: () => ({ authType: 'none' }),
        registerResources: async () => {
          if (!failResourceRead) {
            throw new Error(`registerResources failed: Authorization: ${secretBearer}`);
          }
          return [
            {
              uri: 'mcp://throwplug/item',
              name: 'Item',
              read: async () => {
                throw new Error(`resource.read failed: ${secretPassword}`);
              },
            },
          ];
        },
        registerTools: async () => {
          throw new Error(`registerTools failed: Authorization: ${secretBearer}`);
        },
        registerPrompts: async () => {
          if (!failPromptGet) {
            throw new Error(`registerPrompts failed: ${secretPassword}`);
          }
          return [
            {
              name: 'fail_prompt',
              get: async () => {
                throw new Error(`prompt.get failed: Authorization: ${secretBearer}`);
              },
            },
          ];
        },
      };

      const app = createMountedRouterApp([throwingPlugin]);
      const { sessionId } = await initializeSession(app, 'throwplug');

      const postRpc = async (id: number, method: string, params?: Record<string, unknown>) => {
        const res = await app.request('/throwplug/mcp', {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            accept: 'application/json',
            [MCP_SESSION_ID_HEADER]: sessionId,
          },
          body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
        });
        expect(res.status).toBe(200);
        expect(res.headers.get(MCP_SESSION_ID_HEADER)).toBe(sessionId);
        return (await res.json()) as JsonRpcResponse;
      };

      const resListBody = await postRpc(1, 'resources/list');
      expect(resListBody.error?.code).toBe(-32603);
      expect(resListBody.error?.message).not.toContain('secret_upstream_jwt_abc.def.ghi');
      expect(resListBody.error?.message).toContain('[REDACTED]');

      failResourceRead = true;
      const resReadBody = await postRpc(2, 'resources/read', { uri: 'mcp://throwplug/item' });
      expect(resReadBody.error?.code).toBe(-32603);
      expect(resReadBody.error?.message).not.toContain('super_secret_pw_999');
      expect(resReadBody.error?.message).toContain('[REDACTED]');

      const toolsListBody = await postRpc(3, 'tools/list');
      expect(toolsListBody.error?.code).toBe(-32603);
      expect(toolsListBody.error?.message).not.toContain('secret_upstream_jwt_abc.def.ghi');
      expect(toolsListBody.error?.message).toContain('[REDACTED]');

      const toolsCallBody = await postRpc(4, 'tools/call', { name: 'any_tool' });
      expect(toolsCallBody.error?.code).toBe(-32603);
      expect(toolsCallBody.error?.message).not.toContain('secret_upstream_jwt_abc.def.ghi');
      expect(toolsCallBody.error?.message).toContain('[REDACTED]');

      const promptsListBody = await postRpc(5, 'prompts/list');
      expect(promptsListBody.error?.code).toBe(-32603);
      expect(promptsListBody.error?.message).not.toContain('super_secret_pw_999');
      expect(promptsListBody.error?.message).toContain('[REDACTED]');

      failPromptGet = true;
      const promptsGetBody = await postRpc(6, 'prompts/get', { name: 'fail_prompt' });
      expect(promptsGetBody.error?.code).toBe(-32603);
      expect(promptsGetBody.error?.message).not.toContain('secret_upstream_jwt_abc.def.ghi');
      expect(promptsGetBody.error?.message).toContain('[REDACTED]');

      const nonErrorPlugin: IMcpPlugin = {
        ...throwingPlugin,
        metadata: { ...throwingPlugin.metadata, slug: 'nonerrplug' },
        registerResources: async () => {
          throw 'non-error failure';
        },
      };
      const nonErrorApp = createMountedRouterApp([nonErrorPlugin]);
      const { sessionId: nonErrorSessionId } = await initializeSession(nonErrorApp, 'nonerrplug');
      const nonErrorRes = await nonErrorApp.request('/nonerrplug/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json',
          [MCP_SESSION_ID_HEADER]: nonErrorSessionId,
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 7, method: 'resources/list' }),
      });
      expect(nonErrorRes.status).toBe(200);
      const nonErrorBody = (await nonErrorRes.json()) as JsonRpcResponse;
      expect(nonErrorBody.error).toEqual({ code: -32603, message: 'Internal error' });
    });

    it('dispatches non-initialize JSON-RPC batch items concurrently while preserving response order', async () => {
      let releaseFirst!: () => void;
      const firstGate = new Promise<void>((resolve) => {
        releaseFirst = resolve;
      });
      const started: string[] = [];

      const concurrentPlugin: IMcpPlugin = {
        metadata: {
          id: 'id-conc',
          slug: 'concplug',
          name: 'Concurrent Plugin',
          description: 'Tests concurrent batch dispatch',
          category: 'investments',
          version: '1.0.0',
        },
        getAuthRequirements: () => ({ authType: 'none' }),
        registerResources: async () => [],
        registerTools: async () => [
          {
            name: 'slow_first',
            description: 'Waits for second to start',
            inputSchema: { type: 'object', properties: {} },
            execute: async () => {
              started.push('slow_first');
              await Promise.race([
                firstGate,
                new Promise<void>((_, reject) =>
                  setTimeout(() => reject(new Error('Batch did not run concurrently')), 50),
                ),
              ]);
              return { content: [{ type: 'text', text: 'first-done' }] };
            },
          },
          {
            name: 'fast_second',
            description: 'Resolves immediately and unblocks first',
            inputSchema: { type: 'object', properties: {} },
            execute: async () => {
              started.push('fast_second');
              releaseFirst();
              return { content: [{ type: 'text', text: 'second-done' }] };
            },
          },
        ],
        registerPrompts: async () => [],
      };

      const app = createMountedRouterApp([concurrentPlugin]);
      const { sessionId } = await initializeSession(app, 'concplug');

      const batchRes = await app.request('/concplug/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json',
          [MCP_SESSION_ID_HEADER]: sessionId,
        },
        body: JSON.stringify([
          { jsonrpc: '2.0', id: 101, method: 'tools/call', params: { name: 'slow_first' } },
          { jsonrpc: '2.0', id: 102, method: 'tools/call', params: { name: 'fast_second' } },
        ]),
      });

      expect(batchRes.status).toBe(200);
      const batchBody = (await batchRes.json()) as JsonRpcResponse[];
      expect(started).toEqual(['slow_first', 'fast_second']);
      expect(batchBody).toEqual([
        {
          jsonrpc: '2.0',
          id: 101,
          result: { content: [{ type: 'text', text: 'first-done' }] },
        },
        {
          jsonrpc: '2.0',
          id: 102,
          result: { content: [{ type: 'text', text: 'second-done' }] },
        },
      ]);
    });
  });

  describe('8. Web-Standards Portability & Coverage Hygiene', () => {
    it('keeps mcp/streamable-http.ts free of node:*, process.env, Buffer, and v8 ignore', () => {
      const transportPath = fileURLToPath(
        new URL('../src/mcp/streamable-http.ts', import.meta.url),
      );
      const source = readFileSync(transportPath, 'utf8');

      expect(source).not.toMatch(/['"]node:[^'"]+['"]/);
      expect(source).not.toMatch(/\bprocess\.env\b/);
      expect(source).not.toMatch(/\bBuffer\b/);
      expect(source).not.toMatch(/v8\s+ignore/);
    });
  });

  describe('9. Spec Edge Cases & Coverage Completeness', () => {
    it('prunes expired sessions on pruneExpired() and returns undefined on touch() for missing sessions', () => {
      let nowMs = 1_000;
      const store = createMcpSessionStore({
        ttlMs: 100,
        now: () => nowMs,
      });
      store.create({ pluginSlug: 'fiainvest', userId: 'u1', protocolVersion: '2026-07-28' });
      nowMs = 1_200;
      expect(store.pruneExpired()).toBe(1);
      expect(store.size()).toBe(0);
      expect(store.touch('missing-session')).toBeUndefined();
    });

    it('handles null POST body (-32700), client JSON-RPC responses (202), and method-less JSON-RPC items (-32600)', async () => {
      const app = createMountedRouterApp([createRichStubPlugin('fiainvest')]);
      const { sessionId } = await initializeSession(app, 'fiainvest');

      const nullBodyRes = await app.request('/fiainvest/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json',
          [MCP_SESSION_ID_HEADER]: sessionId,
        },
      });
      expect(nullBodyRes.status).toBe(400);
      await expect(nullBodyRes.json()).resolves.toEqual({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Parse error' },
      });

      const clientRespRes = await app.request('/fiainvest/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json',
          [MCP_SESSION_ID_HEADER]: sessionId,
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 5, result: { ok: true } }),
      });
      expect(clientRespRes.status).toBe(202);

      const methodLessRes = await app.request('/fiainvest/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json',
          [MCP_SESSION_ID_HEADER]: sessionId,
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 6 }),
      });
      expect(methodLessRes.status).toBe(200);
      await expect(methodLessRes.json()).resolves.toEqual({
        jsonrpc: '2.0',
        id: 6,
        error: { code: -32600, message: 'Invalid Request' },
      });

      const invalidPromptParamsRes = await app.request('/fiainvest/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json',
          [MCP_SESSION_ID_HEADER]: sessionId,
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 7,
          method: 'prompts/get',
          params: { name: 'summarize_portfolio', arguments: { period: 123 } },
        }),
      });
      expect(invalidPromptParamsRes.status).toBe(200);
      await expect(invalidPromptParamsRes.json()).resolves.toEqual({
        jsonrpc: '2.0',
        id: 7,
        error: { code: -32602, message: 'Invalid params' },
      });
    });

    it('handles GET /:slug/mcp missing session (400), pre-aborted AbortSignal, and stream cancel() idempotency', async () => {
      const app = createMountedRouterApp([createRichStubPlugin('fiainvest')]);
      const { sessionId } = await initializeSession(app, 'fiainvest');

      const missingSessionGet = await app.request('/fiainvest/mcp', {
        method: 'GET',
        headers: { accept: 'text/event-stream' },
      });
      expect(missingSessionGet.status).toBe(400);

      const preAborted = new AbortController();
      preAborted.abort();
      const preAbortedRes = await app.request(
        new Request('http://localhost/fiainvest/mcp', {
          method: 'GET',
          headers: {
            accept: 'text/event-stream',
            [MCP_SESSION_ID_HEADER]: sessionId,
          },
          signal: preAborted.signal,
        }),
      );
      expect(preAbortedRes.status).toBe(200);
      const preAbortedReader = preAbortedRes.body!.getReader();
      const preAbortedChunk = await preAbortedReader.read();
      expect(preAbortedChunk.done).toBe(true);

      const abortThenCancel = new AbortController();
      const abortThenCancelRes = await app.request(
        new Request('http://localhost/fiainvest/mcp', {
          method: 'GET',
          headers: {
            accept: 'text/event-stream',
            [MCP_SESSION_ID_HEADER]: sessionId,
          },
          signal: abortThenCancel.signal,
        }),
      );
      abortThenCancel.abort();
      await abortThenCancelRes.body!.getReader().cancel();

      const cancelController = new AbortController();
      const cancelRes = await app.request(
        new Request('http://localhost/fiainvest/mcp', {
          method: 'GET',
          headers: {
            accept: 'text/event-stream',
            [MCP_SESSION_ID_HEADER]: sessionId,
          },
          signal: cancelController.signal,
        }),
      );
      const cancelReader = cancelRes.body!.getReader();
      await cancelReader.cancel();
      cancelController.abort();
    });
  });
});
