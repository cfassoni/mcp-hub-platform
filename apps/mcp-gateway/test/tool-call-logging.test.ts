import { UpstreamClientError, type IMcpPlugin, type ToolResult } from '@mcphub/core';
import type { UpstreamTelemetryEvent } from '@mcphub/plugin-fiainvest';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  MCP_SESSION_ID_HEADER,
  createMcpSessionStore,
  createStreamableHttpHandler,
  type McpToolCallLogEvent,
} from '../src/index.js';
import {
  createNodeGatewayServer,
  createUpstreamTelemetryLogger,
  type NodeGatewayServerHandle,
  type UpstreamTelemetryLogEvent,
} from '../src/node-server.js';

const SYNTHETIC_KEY_HEX = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

function createTestPlugin(options?: {
  readonly onExecute?: (args: Readonly<Record<string, unknown>>) => Promise<ToolResult>;
  readonly onRegisterTools?: () => Promise<never>;
}): IMcpPlugin {
  return {
    metadata: {
      id: 'fiainvest',
      slug: 'fiainvest',
      name: 'FIA Invest',
      description: 'Test plugin',
      category: 'investments',
      version: '0.1.0',
      locale: 'pt-BR',
    },
    getAuthRequirements: () => ({ authType: 'none' }),
    registerResources: async () => [],
    registerPrompts: async () => [],
    registerTools: async () => {
      if (options?.onRegisterTools !== undefined) {
        return options.onRegisterTools();
      }
      return [
        {
          name: 'consultar_posicoes_carteira',
          title: 'Consultar Posições',
          description: 'Test tool',
          inputSchema: { type: 'object', properties: {}, additionalProperties: true },
          execute: async (args) => {
            if (options?.onExecute !== undefined) {
              return options.onExecute(args);
            }
            return {
              content: [{ type: 'text', text: '{"ok":true}' }],
            };
          },
        },
      ];
    },
  };
}

async function callToolsCall(
  handler: ReturnType<typeof createStreamableHttpHandler>,
  plugin: IMcpPlugin,
  toolName: string,
  args: Record<string, unknown>,
  sessionId = 'sess-secret-id-123',
): Promise<Response> {
  const request = new Request('https://mcphub.example.com/fiainvest/mcp', {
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
      params: {
        name: toolName,
        arguments: args,
      },
    }),
  });

  return handler({
    request,
    plugin,
    slug: 'fiainvest',
  });
}

function createPreparedSessionStore(sessionId = 'sess-secret-id-123') {
  const store = createMcpSessionStore({ generateSessionId: () => sessionId });
  store.create({
    pluginSlug: 'fiainvest',
    userId: 'user-secret-id-999',
    protocolVersion: '2026-07-28',
  });
  return store;
}

const activeHandles: NodeGatewayServerHandle[] = [];

afterEach(async () => {
  vi.restoreAllMocks();
  while (activeHandles.length > 0) {
    const handle = activeHandles.pop();
    if (handle) {
      await handle.stop();
    }
  }
});

describe('TSK-06.5 Structured tool_call Logging & Upstream Telemetry Wiring (#114)', () => {
  it('emits structured tool_call log event on success with deterministic duration', async () => {
    const events: McpToolCallLogEvent[] = [];
    let tick = 1_700_000_000_000;
    const now = () => {
      tick += 42;
      return tick;
    };
    const sessionStore = createPreparedSessionStore();
    const handler = createStreamableHttpHandler({
      sessionStore,
      resolveExecutionContext: () => ({
        userId: 'user-secret-id-999',
        pluginSlug: 'fiainvest',
        credentials: null,
        updateCredentials: async () => {},
      }),
      now,
      onToolCall: (entry) => events.push(entry),
    });

    const res = await callToolsCall(handler, createTestPlugin(), 'consultar_posicoes_carteira', {});
    expect(res.status).toBe(200);
    expect(events).toEqual([
      {
        ts: new Date(1_700_000_000_084).toISOString(),
        level: 'info',
        event: 'tool_call',
        slug: 'fiainvest',
        tool: 'consultar_posicoes_carteira',
        duration_ms: 42,
        isError: false,
      },
    ]);
    expect(events[0]).not.toHaveProperty('upstream_status');
    expect(events[0]).not.toHaveProperty('upstream_path');
  });

  it('emits warn tool_call event when tool returns isError: true', async () => {
    const events: McpToolCallLogEvent[] = [];
    let tick = 1_700_000_000_000;
    const sessionStore = createPreparedSessionStore();
    const handler = createStreamableHttpHandler({
      sessionStore,
      resolveExecutionContext: () => ({
        userId: 'user-secret-id-999',
        pluginSlug: 'fiainvest',
        credentials: null,
        updateCredentials: async () => {},
      }),
      now: () => {
        tick += 15;
        return tick;
      },
      onToolCall: (entry) => events.push(entry),
    });

    const plugin = createTestPlugin({
      onExecute: async () => ({
        content: [{ type: 'text', text: 'Argumentos inválidos' }],
        isError: true,
      }),
    });

    const res = await callToolsCall(handler, plugin, 'consultar_posicoes_carteira', {});
    expect(res.status).toBe(200);
    expect(events).toEqual([
      {
        ts: new Date(1_700_000_000_030).toISOString(),
        level: 'warn',
        event: 'tool_call',
        slug: 'fiainvest',
        tool: 'consultar_posicoes_carteira',
        duration_ms: 15,
        isError: true,
      },
    ]);
  });

  it('emits sanitized upstream_status and upstream_path (without origin/query/fragment) on UpstreamClientError', async () => {
    const events: McpToolCallLogEvent[] = [];
    let tick = 1_700_000_000_000;
    const sessionStore = createPreparedSessionStore();
    const handler = createStreamableHttpHandler({
      sessionStore,
      resolveExecutionContext: () => ({
        userId: 'user-secret-id-999',
        pluginSlug: 'fiainvest',
        credentials: null,
        updateCredentials: async () => {},
      }),
      now: () => {
        tick += 10;
        return tick;
      },
      onToolCall: (entry) => events.push(entry),
    });

    const fullUrlPlugin = createTestPlugin({
      onExecute: async () => {
        throw new UpstreamClientError({
          message: 'Upstream 429',
          status: 429,
          pluginSlug: 'fiainvest',
          upstreamEndpoint:
            'https://fiainvest.com/api/wallet/wallets/?token=secret-tok&account=9999999',
          sanitizedBody: '{"detail":"rate-limited"}',
        });
      },
    });

    const relativeUrlPlugin = createTestPlugin({
      onExecute: async () => {
        throw new UpstreamClientError({
          message: 'Upstream 502',
          status: 502,
          pluginSlug: 'fiainvest',
          upstreamEndpoint: '/api/pnl/pnl_chart_data/?secret=abc#frag',
        });
      },
    });

    await callToolsCall(handler, fullUrlPlugin, 'consultar_posicoes_carteira', {});
    await callToolsCall(handler, relativeUrlPlugin, 'consultar_posicoes_carteira', {});

    expect(events).toHaveLength(2);
    expect(events[0]).toMatchObject({
      level: 'warn',
      event: 'tool_call',
      slug: 'fiainvest',
      tool: 'consultar_posicoes_carteira',
      isError: true,
      upstream_status: 429,
      upstream_path: '/api/wallet/wallets/',
    });
    expect(events[1]).toMatchObject({
      level: 'warn',
      event: 'tool_call',
      slug: 'fiainvest',
      tool: 'consultar_posicoes_carteira',
      isError: true,
      upstream_status: 502,
      upstream_path: '/api/pnl/pnl_chart_data/',
    });
  });

  it('emits warn tool_call event without upstream fields when tool throws non-UpstreamClientError', async () => {
    const events: McpToolCallLogEvent[] = [];
    const sessionStore = createPreparedSessionStore();
    const handler = createStreamableHttpHandler({
      sessionStore,
      resolveExecutionContext: () => ({
        userId: 'user-secret-id-999',
        pluginSlug: 'fiainvest',
        credentials: null,
        updateCredentials: async () => {},
      }),
      onToolCall: (entry) => events.push(entry),
    });

    const plugin = createTestPlugin({
      onExecute: async () => {
        throw new Error('unexpected crash');
      },
    });

    const res = await callToolsCall(handler, plugin, 'consultar_posicoes_carteira', {});
    expect(res.status).toBe(200);
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      level: 'warn',
      event: 'tool_call',
      slug: 'fiainvest',
      tool: 'consultar_posicoes_carteira',
      isError: true,
    });
    expect(events[0]).not.toHaveProperty('upstream_status');
    expect(events[0]).not.toHaveProperty('upstream_path');
  });

  it('emits tool_call event when plugin.registerTools throws UpstreamClientError or generic Error', async () => {
    const events: McpToolCallLogEvent[] = [];
    const sessionStore = createPreparedSessionStore();
    const handler = createStreamableHttpHandler({
      sessionStore,
      resolveExecutionContext: () => ({
        userId: 'user-secret-id-999',
        pluginSlug: 'fiainvest',
        credentials: null,
        updateCredentials: async () => {},
      }),
      onToolCall: (entry) => events.push(entry),
    });

    const authFailPlugin = createTestPlugin({
      onRegisterTools: async () => {
        throw new UpstreamClientError({
          message: 'Credenciais ausentes',
          status: 401,
          pluginSlug: 'fiainvest',
          upstreamEndpoint: '/api/auth/login/',
        });
      },
    });
    const genericFailPlugin = createTestPlugin({
      onRegisterTools: async () => {
        throw new Error('boom');
      },
    });

    const res1 = await callToolsCall(handler, authFailPlugin, 'consultar_posicoes_carteira', {});
    const json1 = (await res1.json()) as { error: { code: number } };
    expect(json1.error.code).toBe(-32603);

    const res2 = await callToolsCall(handler, genericFailPlugin, 'consultar_posicoes_carteira', {});
    const json2 = (await res2.json()) as { error: { code: number } };
    expect(json2.error.code).toBe(-32603);

    expect(events).toHaveLength(2);
    expect(events[0]).toMatchObject({
      level: 'warn',
      event: 'tool_call',
      slug: 'fiainvest',
      tool: 'consultar_posicoes_carteira',
      isError: true,
      upstream_status: 401,
      upstream_path: '/api/auth/login/',
    });
    expect(events[1]).toMatchObject({
      level: 'warn',
      event: 'tool_call',
      slug: 'fiainvest',
      tool: 'consultar_posicoes_carteira',
      isError: true,
    });
    expect(events[1]).not.toHaveProperty('upstream_status');
  });

  it('never logs tool arguments, result payloads, error bodies, tokens, session ids, or PII', async () => {
    const events: McpToolCallLogEvent[] = [];
    const sessionStore = createPreparedSessionStore('sess-secret-id-123');
    const handler = createStreamableHttpHandler({
      sessionStore,
      resolveExecutionContext: () => ({
        userId: 'user-secret-id-999',
        pluginSlug: 'fiainvest',
        credentials: null,
        updateCredentials: async () => {},
      }),
      onToolCall: (entry) => events.push(entry),
    });

    const sensitiveArgs = {
      email: 'user@example.com',
      password: 'super-secret-password',
      token: 'eyJhbGciOiJIUzI1NiJ9.payload.sig',
      account_id: '7654321',
    };

    const payloadPlugin = createTestPlugin({
      onExecute: async () => ({
        content: [
          { type: 'text', text: JSON.stringify({ balance: 987654, email: 'user@example.com' }) },
        ],
      }),
    });

    const errorPlugin = createTestPlugin({
      onExecute: async () => {
        throw new UpstreamClientError({
          message: 'Failed with body-marker',
          status: 400,
          pluginSlug: 'fiainvest',
          upstreamEndpoint: 'https://fiainvest.com/api/wallet/wallets/?secret=topsecret',
          sanitizedBody: '{"detail":"sensitive-upstream-body"}',
        });
      },
    });

    await callToolsCall(handler, payloadPlugin, 'consultar_posicoes_carteira', sensitiveArgs);
    await callToolsCall(handler, errorPlugin, 'consultar_posicoes_carteira', sensitiveArgs);

    const serialized = JSON.stringify(events);
    for (const forbidden of [
      'user@example.com',
      'super-secret-password',
      'eyJhbGciOiJIUzI1NiJ9',
      '7654321',
      '987654',
      'sensitive-upstream-body',
      'body-marker',
      'topsecret',
      'sess-secret-id-123',
      'user-secret-id-999',
    ]) {
      expect(serialized).not.toContain(forbidden);
    }
  });

  it('uses console.info and console.warn by default when onToolCall is not provided', async () => {
    const infoSpy = vi.spyOn(console, 'info').mockImplementation(() => {});
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const sessionStore = createPreparedSessionStore();
    const handler = createStreamableHttpHandler({
      sessionStore,
      resolveExecutionContext: () => ({
        userId: 'user-secret-id-999',
        pluginSlug: 'fiainvest',
        credentials: null,
        updateCredentials: async () => {},
      }),
    });

    await callToolsCall(handler, createTestPlugin(), 'consultar_posicoes_carteira', {});
    await callToolsCall(
      handler,
      createTestPlugin({
        onExecute: async () => ({ content: [{ type: 'text', text: 'err' }], isError: true }),
      }),
      'consultar_posicoes_carteira',
      {},
    );

    expect(infoSpy).toHaveBeenCalledTimes(1);
    expect(warnSpy).toHaveBeenCalledTimes(1);
    const infoPayload = JSON.parse(String(infoSpy.mock.calls[0]?.[0])) as McpToolCallLogEvent;
    const warnPayload = JSON.parse(String(warnSpy.mock.calls[0]?.[0])) as McpToolCallLogEvent;
    expect(infoPayload).toMatchObject({ level: 'info', event: 'tool_call', isError: false });
    expect(warnPayload).toMatchObject({ level: 'warn', event: 'tool_call', isError: true });
  });

  it('formats structured upstream_telemetry events and writes to console.warn by default', () => {
    const logged: UpstreamTelemetryLogEvent[] = [];
    const logger = createUpstreamTelemetryLogger('fiainvest', (entry) => logged.push(entry));

    const events: UpstreamTelemetryEvent[] = [
      {
        type: 'circuit_open',
        timestampMs: 1_700_000_000_000,
        endpointPath: '/api/auth/login/?token=abc',
        status: 429,
        cooldownSeconds: 60,
      },
      {
        type: 'circuit_short_circuit',
        timestampMs: 1_700_000_001_000,
        endpointPath: '/api/wallet/wallets/',
        status: 503,
        cooldownSeconds: 30,
      },
      {
        type: 'queue_aborted',
        timestampMs: 1_700_000_002_000,
        endpointPath: '/api/pnl/account_daily/',
        activeCount: 1,
        queueDepth: 2,
        durationMs: 120,
      },
      {
        type: 'auth_circuit_open',
        timestampMs: 1_700_000_003_000,
        endpointPath: '/api/auth/token/refresh/',
        status: 403,
        cooldownSeconds: 120,
      },
      {
        type: 'auth_circuit_short_circuit',
        timestampMs: 1_700_000_004_000,
        endpointPath: '/api/wallet/wallets/',
        cooldownSeconds: 115,
      },
    ];

    for (const ev of events) {
      logger(ev);
    }

    expect(logged).toEqual([
      {
        ts: new Date(1_700_000_000_000).toISOString(),
        level: 'warn',
        event: 'upstream_telemetry',
        slug: 'fiainvest',
        telemetry_type: 'circuit_open',
        endpoint_path: '/api/auth/login/',
        status: 429,
        cooldown_seconds: 60,
      },
      {
        ts: new Date(1_700_000_001_000).toISOString(),
        level: 'warn',
        event: 'upstream_telemetry',
        slug: 'fiainvest',
        telemetry_type: 'circuit_short_circuit',
        endpoint_path: '/api/wallet/wallets/',
        status: 503,
        cooldown_seconds: 30,
      },
      {
        ts: new Date(1_700_000_002_000).toISOString(),
        level: 'warn',
        event: 'upstream_telemetry',
        slug: 'fiainvest',
        telemetry_type: 'queue_aborted',
        endpoint_path: '/api/pnl/account_daily/',
        active_count: 1,
        queue_depth: 2,
        duration_ms: 120,
      },
      {
        ts: new Date(1_700_000_003_000).toISOString(),
        level: 'warn',
        event: 'upstream_telemetry',
        slug: 'fiainvest',
        telemetry_type: 'auth_circuit_open',
        endpoint_path: '/api/auth/token/refresh/',
        status: 403,
        cooldown_seconds: 120,
      },
      {
        ts: new Date(1_700_000_004_000).toISOString(),
        level: 'warn',
        event: 'upstream_telemetry',
        slug: 'fiainvest',
        telemetry_type: 'auth_circuit_short_circuit',
        endpoint_path: '/api/wallet/wallets/',
        cooldown_seconds: 115,
      },
    ]);

    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const defaultLogger = createUpstreamTelemetryLogger('fiainvest');
    defaultLogger({
      type: 'circuit_open',
      timestampMs: 1_700_000_000_000,
      endpointPath: '/api/auth/login/',
      status: 429,
      cooldownSeconds: 60,
    });
    expect(warnSpy).toHaveBeenCalledTimes(1);
    expect(JSON.parse(String(warnSpy.mock.calls[0]?.[0]))).toMatchObject({
      level: 'warn',
      event: 'upstream_telemetry',
      slug: 'fiainvest',
      telemetry_type: 'circuit_open',
    });
  });

  it('wires FIA Invest onTelemetry to the gateway structured logger in createNodeGatewayServer', async () => {
    let capturedPlugins: readonly IMcpPlugin[] = [];
    vi.spyOn(console, 'info').mockImplementation(() => {});
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify({ detail: 'Too many requests' }), {
        status: 429,
        headers: {
          'content-type': 'application/json',
          'retry-after': '60',
        },
      }),
    );

    const handle = await createNodeGatewayServer({
      env: {
        HOST: '127.0.0.1',
        PORT: '0',
        APP_BASE_URL: 'https://mcphub.example.com',
        SQLITE_PATH: ':memory:',
        ENCRYPTION_MASTER_KEY: SYNTHETIC_KEY_HEX,
      },
      createGatewayApp: (opts) => {
        capturedPlugins = (opts.plugins as readonly IMcpPlugin[] | undefined) ?? [];
        return { fetch: async () => new Response('ok') } as never;
      },
    });
    activeHandles.push(handle);

    expect(capturedPlugins).toHaveLength(1);
    const defaultPlugin = capturedPlugins[0]!;
    const authReq = defaultPlugin.getAuthRequirements();
    const validation = await authReq.validateUpstream!({
      email: 'test@example.com',
      password: 'secret-password-123',
    });
    expect(validation.valid).toBe(false);

    const telemetryLogs = warnSpy.mock.calls
      .map((call) => String(call[0]))
      .filter((line) => line.includes('"upstream_telemetry"'));
    expect(telemetryLogs.length).toBeGreaterThanOrEqual(1);
    const parsed = JSON.parse(telemetryLogs[0]!) as UpstreamTelemetryLogEvent;
    expect(parsed).toMatchObject({
      level: 'warn',
      event: 'upstream_telemetry',
      slug: 'fiainvest',
      telemetry_type: 'circuit_open',
      endpoint_path: '/api/auth/login/',
      status: 429,
      cooldown_seconds: 60,
    });
    expect(telemetryLogs[0]).not.toContain('test@example.com');
    expect(telemetryLogs[0]).not.toContain('secret-password-123');
  });
});
