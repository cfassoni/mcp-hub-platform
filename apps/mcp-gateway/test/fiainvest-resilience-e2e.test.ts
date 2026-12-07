/// <reference types="node" />
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createAesGcmCipher } from '@mcphub/core';
import {
  FIAINVEST_TOOL_NAMES,
  createFiaInvestPlugin,
  createUpstreamOriginGuard,
  type FiaInvestFetchFn,
  type UpstreamTelemetryEvent,
} from '@mcphub/plugin-fiainvest';
import { createSqliteStorageDriver, type SqliteStorageDriver } from '@mcphub/storage-sqlite';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  MCP_PROTOCOL_VERSION_HEADER,
  MCP_SESSION_ID_HEADER,
  createApp,
  hashOpaqueToken,
} from '../src/index.js';

const APP_BASE_URL = 'https://hub.example.com';
const MASTER_KEY = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const CLIENT_ID = 'https://claude.ai/oauth/client-metadata.json';

interface JsonRpcResponse {
  readonly jsonrpc: '2.0';
  readonly id: string | number | null;
  readonly result?: {
    readonly isError?: boolean;
    readonly content?: ReadonlyArray<{ readonly type: string; readonly text?: string }>;
    readonly structuredContent?: unknown;
  };
  readonly error?: {
    readonly code: number;
    readonly message: string;
  };
}

const activeStorages: SqliteStorageDriver[] = [];

afterEach(async () => {
  while (activeStorages.length > 0) {
    const storage = activeStorages.pop();
    if (storage) {
      await storage.close();
    }
  }
});

function loadFixture<T>(name: string): T {
  const path = fileURLToPath(
    new URL(`../../../plugins/fiainvest/test/fixtures/${name}`, import.meta.url),
  );
  return JSON.parse(readFileSync(path, 'utf8')) as T;
}

function jsonResponse(body: unknown, status = 200, headers?: Record<string, string>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

function createJwtWithExp(expSeconds: number, sub = 'user-1'): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify({ sub, exp: expSeconds })).toString('base64url');
  return `${header}.${payload}.sig`;
}

function buildFixtureRouter(): Readonly<Record<string, unknown>> {
  return {
    '/api/wallet/wallets/simplified_list/': loadFixture('simplified-list.json'),
    '/api/wallet/wallets/201a2745-be0d-4c73-9a86-6c1468aa2a80/actions/':
      loadFixture('wallet-actions.json'),
    '/api/user/communications/': loadFixture('communications-unread.json'),
    '/api/wallet/wallets/201a2745-be0d-4c73-9a86-6c1468aa2a80/put_honoring_capital_distribution/':
      loadFixture('put-honoring.json'),
    '/api/plurii_ia/ranking_ia_sharpe/': loadFixture('ranking-ia-sharpe.json'),
    '/api/plurii_ia/ai_ranking_purchase_list/': loadFixture('purchase-list.json'),
    '/api/options_income/option_expiration_dates/': loadFixture('option-expiration-dates.json'),
    '/api/options_income/options_monitor_builder/': loadFixture('options-monitor.json'),
    '/api/wallet/account_options_exercise/': loadFixture('options-exercise.json'),
    '/api/pnl/pnl_chart_data/': loadFixture('pnl-chart-data.json'),
    '/api/pnl/account_daily/': loadFixture('account-daily.json'),
    '/api/pnl/monthly_income_chart_data/': loadFixture('monthly-income-chart-data.json'),
    '/api/wallet/wallets/201a2745-be0d-4c73-9a86-6c1468aa2a80/financial_delta/':
      loadFixture('financial-delta.json'),
    '/api/wallet/wallets/201a2745-be0d-4c73-9a86-6c1468aa2a80/get_wallet_non_option_tickers/':
      loadFixture('non-option-tickers.json'),
    '/api/wallet/position_events/': loadFixture('position-events.json'),
    '/api/wallet/stock_operations/': loadFixture('stock-operations.json'),
    '/api/wallet/wallet_allocations/': loadFixture('wallet-allocations.json'),
    '/api/allocation/external-wallets/': loadFixture('external-wallets.json'),
    '/api/user/accounts/': { results: [{ id: '1001' }] },
    '/api/user/accounts/1001/wallet_targets/': loadFixture('wallet-targets.json'),
    '/api/options_income/option_strategy_builder/': loadFixture('option-strategy-builder.json'),
    '/api/wallet/current_positions/': loadFixture('current-positions.json'),
    '/api/wallet/account_open_options_positions/': loadFixture('account-open-options.json'),
  };
}

async function setupGatewayWithTenant(options: {
  readonly fetchFn: FiaInvestFetchFn;
  readonly nowMs?: () => number;
  readonly sleepCalls?: number[];
  readonly telemetry?: UpstreamTelemetryEvent[];
  readonly tenants?: ReadonlyArray<{
    readonly userId: string;
    readonly bearerToken: string;
    readonly accessJwt: string;
    readonly refreshJwt: string;
  }>;
}) {
  const storage = createSqliteStorageDriver({ filename: ':memory:' });
  await storage.migrate();
  activeStorages.push(storage);

  const nowIso = new Date().toISOString();
  await storage.upsertOAuthClient({
    clientId: CLIENT_ID,
    kind: 'cimd',
    redirectUris: ['https://claude.ai/api/mcp/auth_callback'],
    nowIso,
  });

  const cipher = await createAesGcmCipher({ masterKey: MASTER_KEY });
  const tenants = options.tenants ?? [
    {
      userId: 'user-a',
      bearerToken: 'hub-token-a',
      accessJwt: createJwtWithExp(2_000_000_000, 'user-a'),
      refreshJwt: 'refresh-a',
    },
  ];

  for (const tenant of tenants) {
    await storage.upsertUser({
      id: tenant.userId,
      email: `${tenant.userId}@example.com`,
      nowIso,
    });
    const encrypted = await cipher.encryptJson(
      { access: tenant.accessJwt, refresh: tenant.refreshJwt },
      { aad: `${tenant.userId}:fiainvest` },
    );
    await storage.upsertUserCredential({
      userId: tenant.userId,
      pluginSlug: 'fiainvest',
      encryptedPayload: encrypted,
      nowIso,
    });
    await storage.issueAccessToken({
      tokenHash: await hashOpaqueToken(tenant.bearerToken),
      userId: tenant.userId,
      clientId: CLIENT_ID,
      pluginSlug: 'fiainvest',
      scope: 'mcp',
      expiresAt: '2027-01-01T00:00:00.000Z',
      createdAt: nowIso,
    });
  }

  const originGuard = createUpstreamOriginGuard({
    maxConcurrency: 1,
    minDelayMs: 150,
    maxDelayMs: 400,
    random: () => 0.5,
    ...(options.nowMs !== undefined ? { now: options.nowMs } : {}),
    sleep: (ms) => {
      options.sleepCalls?.push(ms);
      return Promise.resolve();
    },
    ...(options.telemetry !== undefined
      ? { onTelemetry: (ev) => options.telemetry?.push(ev) }
      : {}),
  });

  const plugin = createFiaInvestPlugin({
    fetchFn: options.fetchFn,
    originGuard,
    ...(options.nowMs !== undefined ? { now: options.nowMs } : {}),
    ...(options.telemetry !== undefined
      ? { onTelemetry: (ev) => options.telemetry?.push(ev) }
      : {}),
  });

  const app = createApp({
    appBaseUrl: APP_BASE_URL,
    encryptionMasterKey: MASTER_KEY,
    storage,
    plugins: [plugin],
    streamableHttp: true,
  });

  return { app, storage, cipher };
}

async function initializeMcpSession(
  app: ReturnType<typeof createApp>,
  bearerToken: string,
): Promise<string> {
  const initRes = await app.request('/fiainvest/mcp', {
    method: 'POST',
    headers: {
      origin: APP_BASE_URL,
      authorization: `Bearer ${bearerToken}`,
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 'init-1',
      method: 'initialize',
      params: {
        protocolVersion: '2025-11-25',
        capabilities: {},
        clientInfo: { name: 'qa-e2e', version: '1.0.0' },
      },
    }),
  });
  expect(initRes.status).toBe(200);
  const sessionId = initRes.headers.get(MCP_SESSION_ID_HEADER);
  expect(sessionId).toBeTruthy();

  const notifRes = await app.request('/fiainvest/mcp', {
    method: 'POST',
    headers: {
      origin: APP_BASE_URL,
      authorization: `Bearer ${bearerToken}`,
      [MCP_SESSION_ID_HEADER]: sessionId!,
      [MCP_PROTOCOL_VERSION_HEADER]: '2025-11-25',
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      method: 'notifications/initialized',
    }),
  });
  expect(notifRes.status).toBe(202);
  return sessionId!;
}

async function callTool(
  app: ReturnType<typeof createApp>,
  bearerToken: string,
  sessionId: string,
  id: string | number,
  name: string,
  args: Record<string, unknown> = {},
): Promise<{
  readonly status: number;
  readonly sessionHeader: string | null;
  readonly body: JsonRpcResponse;
}> {
  const res = await app.request('/fiainvest/mcp', {
    method: 'POST',
    headers: {
      origin: APP_BASE_URL,
      authorization: `Bearer ${bearerToken}`,
      [MCP_SESSION_ID_HEADER]: sessionId,
      [MCP_PROTOCOL_VERSION_HEADER]: '2025-11-25',
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id,
      method: 'tools/call',
      params: { name, arguments: args },
    }),
  });
  const body = (await res.json()) as JsonRpcResponse;
  return {
    status: res.status,
    sessionHeader: res.headers.get(MCP_SESSION_ID_HEADER),
    body,
  };
}

describe('TSK-08.5 FIA Invest End-to-End Concurrency, Pass-Through Fidelity & QA Acceptance', () => {
  it('(a)(b)(c) handles 5 parallel tools on one session with <=1 upstream concurrency, jitter pacing, and coalescing/TTL cache', async () => {
    const fixtures = buildFixtureRouter();
    const nowMs = 1_700_000_000_000;
    let activeUpstream = 0;
    let maxObservedConcurrency = 0;
    const sleepCalls: number[] = [];
    const fetchedPaths: string[] = [];

    const fetchFn = vi.fn<FiaInvestFetchFn>(async (input) => {
      activeUpstream += 1;
      maxObservedConcurrency = Math.max(maxObservedConcurrency, activeUpstream);
      try {
        const url = new URL(
          typeof input === 'string' ? input : input instanceof URL ? input.href : input.url,
        );
        fetchedPaths.push(url.pathname);
        await Promise.resolve();
        const data = fixtures[url.pathname];
        return data !== undefined ? jsonResponse(data) : jsonResponse({ detail: 'Not found' }, 404);
      } finally {
        activeUpstream -= 1;
      }
    });

    const { app } = await setupGatewayWithTenant({
      fetchFn,
      nowMs: () => nowMs,
      sleepCalls,
    });
    const sessionId = await initializeMcpSession(app, 'hub-token-a');

    // 5 parallel distinct tools on the same mcp-session-id
    const parallel5 = await Promise.all([
      callTool(app, 'hub-token-a', sessionId, 1, 'consultar_notificacoes'),
      callTool(app, 'hub-token-a', sessionId, 2, 'consultar_exercicio_opcoes'),
      callTool(app, 'hub-token-a', sessionId, 3, 'consultar_eventos_posicao'),
      callTool(app, 'hub-token-a', sessionId, 4, 'consultar_historico_operacoes'),
      callTool(app, 'hub-token-a', sessionId, 5, 'consultar_ranking_ia'),
    ]);

    for (const item of parallel5) {
      expect(item.status).toBe(200);
      expect(item.sessionHeader).toBe(sessionId);
      expect(item.body.result?.isError).toBeUndefined();
    }
    expect(maxObservedConcurrency).toBe(1);
    expect(sleepCalls.length).toBe(5);
    expect(sleepCalls.every((ms) => ms >= 150 && ms <= 400)).toBe(true);

    // 2 identical parallel calls + 1 subsequent within-TTL call -> 1 upstream fetch
    fetchedPaths.length = 0;
    const [dup1, dup2] = await Promise.all([
      callTool(app, 'hub-token-a', sessionId, 6, 'consultar_monitor_opcoes', {
        base_ticker: 'PETR4',
        expiration_date: '2026-12-18',
      }),
      callTool(app, 'hub-token-a', sessionId, 7, 'consultar_monitor_opcoes', {
        base_ticker: 'PETR4',
        expiration_date: '2026-12-18',
      }),
    ]);
    const dup3 = await callTool(app, 'hub-token-a', sessionId, 8, 'consultar_monitor_opcoes', {
      base_ticker: 'PETR4',
      expiration_date: '2026-12-18',
    });

    expect(dup1.status).toBe(200);
    expect(dup2.status).toBe(200);
    expect(dup3.status).toBe(200);
    expect(
      fetchedPaths.filter((p) => p === '/api/options_income/options_monitor_builder/').length,
    ).toBe(1);
  });

  it('(d) executes single-flight JWT refresh once under 5 parallel calls with expired JWT and persists rotated tokens', async () => {
    const fixtures = buildFixtureRouter();
    const nowMs = 1_700_000_000_000;
    const expiredJwt = createJwtWithExp(Math.floor(nowMs / 1000) - 60, 'user-a');
    const rotatedAccessJwt = createJwtWithExp(Math.floor(nowMs / 1000) + 3600, 'user-a');
    let refreshCount = 0;

    const fetchFn = vi.fn<FiaInvestFetchFn>(async (input, init) => {
      const url = new URL(
        typeof input === 'string' ? input : input instanceof URL ? input.href : input.url,
      );
      if (url.pathname === '/api/auth/token/refresh/') {
        refreshCount += 1;
        return jsonResponse({
          access: rotatedAccessJwt,
          refresh: 'rotated-refresh-a',
        });
      }
      const authHeader = new Headers(init?.headers).get('authorization');
      expect(authHeader).toBe(`Bearer ${rotatedAccessJwt}`);
      const data = fixtures[url.pathname];
      return data !== undefined ? jsonResponse(data) : jsonResponse({ detail: 'Not found' }, 404);
    });

    const { app, storage, cipher } = await setupGatewayWithTenant({
      fetchFn,
      nowMs: () => nowMs,
      tenants: [
        {
          userId: 'user-a',
          bearerToken: 'hub-token-a',
          accessJwt: expiredJwt,
          refreshJwt: 'initial-refresh-a',
        },
      ],
    });
    const sessionId = await initializeMcpSession(app, 'hub-token-a');

    const results = await Promise.all([
      callTool(app, 'hub-token-a', sessionId, 1, 'consultar_notificacoes'),
      callTool(app, 'hub-token-a', sessionId, 2, 'consultar_exercicio_opcoes'),
      callTool(app, 'hub-token-a', sessionId, 3, 'consultar_eventos_posicao'),
      callTool(app, 'hub-token-a', sessionId, 4, 'consultar_historico_operacoes'),
      callTool(app, 'hub-token-a', sessionId, 5, 'consultar_ranking_ia'),
    ]);

    expect(results.every((r) => r.status === 200 && r.body.result?.isError === undefined)).toBe(
      true,
    );
    expect(refreshCount).toBe(1);

    const cred = await storage.getUserCredential('user-a', 'fiainvest');
    expect(cred).not.toBeNull();
    const decrypted = await cipher.decryptJson(cred!.encryptedPayload, { aad: 'user-a:fiainvest' });
    expect(decrypted).toEqual({
      access: rotatedAccessJwt,
      refresh: 'rotated-refresh-a',
    });
  });

  it('(e) trips origin circuit breaker fail-fast on HTTP 429 Retry-After', async () => {
    const telemetry: UpstreamTelemetryEvent[] = [];
    let fetchCount = 0;

    const fetchFn = vi.fn<FiaInvestFetchFn>(async () => {
      fetchCount += 1;
      return jsonResponse({ detail: 'Rate limit exceeded' }, 429, { 'retry-after': '45' });
    });

    const { app } = await setupGatewayWithTenant({
      fetchFn,
      telemetry,
    });
    const sessionId = await initializeMcpSession(app, 'hub-token-a');

    const first = await callTool(app, 'hub-token-a', sessionId, 1, 'consultar_notificacoes');
    expect(first.status).toBe(200);
    expect(first.body.result?.isError).toBe(true);
    expect(fetchCount).toBe(1);

    // Second call fails fast without hitting fetchFn
    const second = await callTool(app, 'hub-token-a', sessionId, 2, 'consultar_exercicio_opcoes');
    expect(second.status).toBe(200);
    expect(second.body.result?.isError).toBe(true);
    expect(fetchCount).toBe(1);
    expect(telemetry.some((e) => e.type === 'circuit_open' && e.status === 429)).toBe(true);
    expect(telemetry.some((e) => e.type === 'circuit_short_circuit')).toBe(true);
  });

  it('(f) preserves raw upstream pass-through fidelity across all 14 tools and strips account_user_email PII', async () => {
    const fixtures = buildFixtureRouter();
    const fetchFn = vi.fn<FiaInvestFetchFn>(async (input) => {
      const url = new URL(
        typeof input === 'string' ? input : input instanceof URL ? input.href : input.url,
      );
      const data = fixtures[url.pathname];
      return data !== undefined ? jsonResponse(data) : jsonResponse({ detail: 'Not found' }, 404);
    });

    const { app } = await setupGatewayWithTenant({ fetchFn });
    const sessionId = await initializeMcpSession(app, 'hub-token-a');

    const toolArgsByName: Readonly<Record<string, Record<string, unknown>>> = {
      obter_acoes_a_realizar: {},
      consultar_notificacoes: {},
      consultar_honrar_puts: {},
      consultar_ranking_ia: {},
      consultar_sugestoes_aporte: {},
      consultar_monitor_opcoes: { base_ticker: 'PETR4', expiration_date: '2026-12-18' },
      consultar_exercicio_opcoes: {},
      consultar_pnl_e_renda: { tipo: 'pnl', granularidade: 'diario' },
      calcular_hedge_beta: {},
      consultar_eventos_posicao: {},
      consultar_historico_operacoes: {},
      consultar_alocacao_carteiras: {},
      simular_estrutura_opcoes: {
        base_ticker: 'PETR4',
        expiration_date: '2026-12-18',
        options_list: [{ ticker: 'PETRL501', ratio: -1 }],
      },
      consultar_posicoes_carteira: {},
    };

    expect(Object.keys(toolArgsByName)).toEqual([...FIAINVEST_TOOL_NAMES]);

    for (const [idx, toolName] of FIAINVEST_TOOL_NAMES.entries()) {
      const res = await callTool(
        app,
        'hub-token-a',
        sessionId,
        idx + 1,
        toolName,
        toolArgsByName[toolName],
      );
      expect(res.status).toBe(200);
      if (res.body.result?.isError) {
        throw new Error(`${toolName} failed: ${res.body.result.content?.[0]?.text ?? 'unknown'}`);
      }
      const structured = res.body.result?.structuredContent;
      expect(structured).toBeDefined();
      const parsedText = JSON.parse(res.body.result!.content![0]!.text!) as unknown;
      expect(structured).toEqual(Array.isArray(parsedText) ? { data: parsedText } : parsedText);

      if (toolName === 'consultar_pnl_e_renda') {
        expect(JSON.stringify(structured)).not.toContain('account_user_email');
        expect(JSON.stringify(structured)).not.toContain('investidor@example.com');
      }
    }
  });

  it('(g) isolates per-tenant cache and TenantAuthCircuitBreaker so Tenant A 403 never leaks to or blocks Tenant B', async () => {
    const fixtures = buildFixtureRouter();
    const accessA = createJwtWithExp(2_000_000_000, 'user-a');
    const accessB = createJwtWithExp(2_000_000_000, 'user-b');
    let tenantBFetches = 0;

    const fetchFn = vi.fn<FiaInvestFetchFn>(async (input, init) => {
      const url = new URL(
        typeof input === 'string' ? input : input instanceof URL ? input.href : input.url,
      );
      const authHeader = new Headers(init?.headers).get('authorization');
      if (authHeader === `Bearer ${accessA}`) {
        return jsonResponse({ detail: 'Forbidden for Tenant A' }, 403);
      }
      tenantBFetches += 1;
      const data = fixtures[url.pathname];
      return data !== undefined ? jsonResponse(data) : jsonResponse({ detail: 'Not found' }, 404);
    });

    const { app } = await setupGatewayWithTenant({
      fetchFn,
      tenants: [
        { userId: 'user-a', bearerToken: 'hub-token-a', accessJwt: accessA, refreshJwt: 'ref-a' },
        { userId: 'user-b', bearerToken: 'hub-token-b', accessJwt: accessB, refreshJwt: 'ref-b' },
      ],
    });

    const sessionA = await initializeMcpSession(app, 'hub-token-a');
    const sessionB = await initializeMcpSession(app, 'hub-token-b');

    // Tenant A hits 403 and trips its own TenantAuthCircuitBreaker
    const resA = await callTool(app, 'hub-token-a', sessionA, 1, 'consultar_notificacoes');
    expect(resA.status).toBe(200);
    expect(resA.body.result?.isError).toBe(true);

    // Tenant B is completely unaffected and hits upstream with its own JWT
    const resB = await callTool(app, 'hub-token-b', sessionB, 1, 'consultar_notificacoes');
    expect(resB.status).toBe(200);
    expect(resB.body.result?.isError).toBeUndefined();
    expect(resB.body.result?.structuredContent).toEqual(fixtures['/api/user/communications/']);
    expect(tenantBFetches).toBe(1);
  });
});
