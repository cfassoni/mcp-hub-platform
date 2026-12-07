/// <reference types="node" />
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { PluginExecutionContext } from '@mcphub/core';
import { describe, expect, it, vi } from 'vitest';
import {
  createFiaInvestClient,
  createFiaInvestPlugin,
  createTenantAuthCircuitBreaker,
  createUpstreamOriginGuard,
  type FiaInvestFetchFn,
  type FiaInvestTokens,
  type UpstreamTelemetryEvent,
} from '../src/index.js';

function loadFixture(name: string): unknown {
  const path = fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));
  return JSON.parse(readFileSync(path, 'utf8')) as unknown;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function toBase64Url(value: string): string {
  return btoa(value).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function createFakeJwt(payload: Readonly<Record<string, unknown>>): string {
  const header = toBase64Url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = toBase64Url(JSON.stringify(payload));
  return `${header}.${body}.synthetic-signature`;
}

interface Deferred<T> {
  readonly promise: Promise<T>;
  readonly resolve: (value: T) => void;
  readonly reject: (reason?: unknown) => void;
}

function createDeferred<T>(): Deferred<T> {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function flushMicrotasks(ticks = 10): Promise<void> {
  for (let i = 0; i < ticks; i += 1) {
    await Promise.resolve();
  }
}

function createFastOriginGuard(now: () => number = () => 1_700_000_000_000) {
  return createUpstreamOriginGuard({
    maxConcurrency: 5,
    minDelayMs: 0,
    maxDelayMs: 0,
    now,
    sleep: () => Promise.resolve(),
  });
}

describe('TSK-08.3 Hardened Single-Flight JWT Refresh & Per-Tenant Shared Runtime Pool', () => {
  describe('Proactive JWT exp check (30s skew, #68 empty-refresh safe)', () => {
    it('proactively refreshes before GET when JWT exp is within <= 30_000 ms and refresh is non-empty', async () => {
      const nowMs = 1_700_000_000_000;
      const nearExpiryAccess = createFakeJwt({ exp: Math.floor(nowMs / 1000) + 29 });
      const freshAccess = createFakeJwt({ exp: Math.floor(nowMs / 1000) + 3600 });

      const callOrder: string[] = [];
      const seenAuthHeaders: string[] = [];
      const onTokensRefreshed = vi.fn<(tokens: FiaInvestTokens) => Promise<void>>(() =>
        Promise.resolve(),
      );

      const fetchFn = vi.fn<FiaInvestFetchFn>((input, init) => {
        const url = new URL(
          typeof input === 'string' ? input : input instanceof URL ? input.href : input.url,
        );
        callOrder.push(`${init?.method ?? 'GET'} ${url.pathname}`);
        if (url.pathname === '/api/auth/token/refresh/') {
          return Promise.resolve(jsonResponse({ access: freshAccess, refresh: 'refresh-v2' }));
        }
        const auth = new Headers(init?.headers).get('authorization') ?? '';
        seenAuthHeaders.push(auth);
        return Promise.resolve(jsonResponse({ ok: true }));
      });

      const client = createFiaInvestClient({
        fetchFn,
        originGuard: createFastOriginGuard(() => nowMs),
        now: () => nowMs,
        tokens: { access: nearExpiryAccess, refresh: 'refresh-v1' },
        onTokensRefreshed,
      });

      const result = await client.get<{ ok: boolean }>('/api/resources/calendar/');
      expect(result).toEqual({ ok: true });
      expect(callOrder).toEqual(['POST /api/auth/token/refresh/', 'GET /api/resources/calendar/']);
      expect(seenAuthHeaders).toEqual([`Bearer ${freshAccess}`]);
      expect(onTokensRefreshed).toHaveBeenCalledTimes(1);
      expect(onTokensRefreshed).toHaveBeenCalledWith({
        access: freshAccess,
        refresh: 'refresh-v2',
      });
    });

    it('does not proactively refresh when JWT exp is > 30_000 ms away', async () => {
      const nowMs = 1_700_000_000_000;
      const validAccess = createFakeJwt({ exp: Math.floor(nowMs / 1000) + 31 });
      const onTokensRefreshed = vi.fn<(tokens: FiaInvestTokens) => void>();

      const fetchFn = vi.fn<FiaInvestFetchFn>((input, init) => {
        const url = new URL(
          typeof input === 'string' ? input : input instanceof URL ? input.href : input.url,
        );
        expect(url.pathname).toBe('/api/resources/calendar/');
        expect(new Headers(init?.headers).get('authorization')).toBe(`Bearer ${validAccess}`);
        return Promise.resolve(jsonResponse({ ok: true }));
      });

      const client = createFiaInvestClient({
        fetchFn,
        originGuard: createFastOriginGuard(() => nowMs),
        now: () => nowMs,
        tokens: { access: validAccess, refresh: 'refresh-v1' },
        onTokensRefreshed,
      });

      await expect(client.get('/api/resources/calendar/')).resolves.toEqual({ ok: true });
      expect(fetchFn).toHaveBeenCalledTimes(1);
      expect(onTokensRefreshed).not.toHaveBeenCalled();
    });

    it('skips proactive refresh when refresh is empty (#68) and trips TenantAuthCircuitBreaker on 401', async () => {
      const nowMs = 1_700_000_000_000;
      const expiredAccess = createFakeJwt({ exp: Math.floor(nowMs / 1000) - 10 });
      const authCircuitBreaker = createTenantAuthCircuitBreaker({
        cooldownMs: 120_000,
        now: () => nowMs,
      });

      const fetchFn = vi.fn<FiaInvestFetchFn>((input) => {
        const url = new URL(
          typeof input === 'string' ? input : input instanceof URL ? input.href : input.url,
        );
        expect(url.pathname).toBe('/api/resources/calendar/');
        return Promise.resolve(jsonResponse({ detail: 'Token expired' }, 401));
      });

      const client = createFiaInvestClient({
        fetchFn,
        originGuard: createFastOriginGuard(() => nowMs),
        authCircuitBreaker,
        now: () => nowMs,
        tokens: { access: expiredAccess, refresh: '' },
      });

      await expect(client.get('/api/resources/calendar/')).rejects.toMatchObject({
        name: 'UpstreamClientError',
        status: 401,
        retryable: false,
      });
      // No refresh attempted; only the single GET was sent
      expect(fetchFn).toHaveBeenCalledTimes(1);

      // Subsequent request short-circuits via TenantAuthCircuitBreaker without calling fetchFn
      await expect(client.get('/api/resources/calendar/')).rejects.toMatchObject({
        name: 'UpstreamClientError',
        status: 401,
        retryable: false,
      });
      expect(fetchFn).toHaveBeenCalledTimes(1);
    });

    it('does not throw during exp inspection for non-JWT or malformed payload tokens', async () => {
      const nowMs = 1_700_000_000_000;
      const malformedTokens = [
        'opaque-non-jwt-token',
        'header.!!!not-valid-base64!!!.sig',
        createFakeJwt({ sub: 'user-1' }), // missing numeric exp
      ];

      for (const access of malformedTokens) {
        const fetchFn = vi.fn<FiaInvestFetchFn>(() =>
          Promise.resolve(jsonResponse({ tokenUsed: access })),
        );
        const client = createFiaInvestClient({
          fetchFn,
          originGuard: createFastOriginGuard(() => nowMs),
          now: () => nowMs,
          tokens: { access, refresh: 'refresh-v1' },
        });

        await expect(client.get('/api/resources/calendar/')).resolves.toEqual({
          tokenUsed: access,
        });
        expect(fetchFn).toHaveBeenCalledTimes(1);
      }
    });
  });

  describe('Caller-Signal Isolation in refreshAccessToken', () => {
    it('aborts only the aborted caller with UpstreamClientError(499) without aborting the shared upstream refresh or sibling caller', async () => {
      const refreshDeferred = createDeferred<Response>();
      let capturedRefreshSignal: AbortSignal | undefined;

      const fetchFn = vi.fn<FiaInvestFetchFn>((input, init) => {
        const url = new URL(
          typeof input === 'string' ? input : input instanceof URL ? input.href : input.url,
        );
        expect(url.pathname).toBe('/api/auth/token/refresh/');
        capturedRefreshSignal = init?.signal ?? undefined;
        return refreshDeferred.promise;
      });

      const client = createFiaInvestClient({
        fetchFn,
        originGuard: createFastOriginGuard(),
        tokens: { access: 'old-access', refresh: 'valid-refresh' },
      });

      const controllerA = new AbortController();
      const controllerB = new AbortController();

      const promiseA = client.refreshAccessToken(undefined, controllerA.signal);
      const promiseB = client.refreshAccessToken(undefined, controllerB.signal);

      // Flush microtasks so the single upstream refresh fetch is in flight
      await flushMicrotasks();

      expect(fetchFn).toHaveBeenCalledTimes(1);
      expect(capturedRefreshSignal).toBeDefined();
      expect(capturedRefreshSignal?.aborted).toBe(false);

      // Abort caller A while upstream refresh is in flight
      controllerA.abort();

      await expect(promiseA).rejects.toMatchObject({
        name: 'UpstreamClientError',
        status: 499,
        retryable: false,
      });

      // Upstream refresh signal must NOT have been aborted
      expect(capturedRefreshSignal?.aborted).toBe(false);

      // Resolve upstream refresh; caller B succeeds
      refreshDeferred.resolve(jsonResponse({ access: 'new-access', refresh: 'new-refresh' }, 200));

      await expect(promiseB).resolves.toEqual({
        access: 'new-access',
        refresh: 'new-refresh',
      });
      expect(fetchFn).toHaveBeenCalledTimes(1);
    });

    it('rejects immediately with UpstreamClientError(499) when callerSignal is already aborted without starting upstream refresh', async () => {
      const fetchFn = vi.fn<FiaInvestFetchFn>(() =>
        Promise.resolve(jsonResponse({ access: 'should-not-run' })),
      );

      const client = createFiaInvestClient({
        fetchFn,
        originGuard: createFastOriginGuard(),
        tokens: { access: 'old-access', refresh: 'valid-refresh' },
      });

      const preAborted = new AbortController();
      preAborted.abort();

      await expect(client.refreshAccessToken(undefined, preAborted.signal)).rejects.toMatchObject({
        name: 'UpstreamClientError',
        status: 499,
        retryable: false,
      });
      expect(fetchFn).not.toHaveBeenCalled();
    });

    it('propagates upstream refresh failure and cleans up callerSignal listener when callerSignal is not aborted', async () => {
      const fetchFn = vi.fn<FiaInvestFetchFn>(() =>
        Promise.resolve(jsonResponse({ detail: 'Refresh token invalid' }, 401)),
      );

      const client = createFiaInvestClient({
        fetchFn,
        originGuard: createFastOriginGuard(),
        tokens: { access: 'old-access', refresh: 'invalid-refresh' },
      });

      const controller = new AbortController();
      await expect(client.refreshAccessToken(undefined, controller.signal)).rejects.toMatchObject({
        name: 'UpstreamClientError',
        status: 401,
        retryable: false,
      });
      expect(fetchFn).toHaveBeenCalledTimes(1);
    });
  });

  describe('Token-Generation Guard & Max-1 401 Retry', () => {
    it('retries R2 once with already-rotated token without triggering a second refresh when R1 and R2 both receive 401', async () => {
      const r1First401 = createDeferred<Response>();
      const r2First401 = createDeferred<Response>();
      const refreshDeferred = createDeferred<Response>();

      let refreshCalls = 0;
      let getCallCount = 0;

      const fetchFn = vi.fn<FiaInvestFetchFn>((input, init) => {
        const url = new URL(
          typeof input === 'string' ? input : input instanceof URL ? input.href : input.url,
        );
        const auth = new Headers(init?.headers).get('authorization');

        if (url.pathname === '/api/auth/token/refresh/') {
          refreshCalls += 1;
          return refreshDeferred.promise;
        }

        if (auth === 'Bearer old-access') {
          getCallCount += 1;
          return getCallCount === 1 ? r1First401.promise : r2First401.promise;
        }

        if (auth === 'Bearer new-access') {
          return Promise.resolve(jsonResponse({ path: url.pathname, ok: true }));
        }

        return Promise.resolve(jsonResponse({ detail: 'Unexpected token' }, 500));
      });

      const client = createFiaInvestClient({
        fetchFn,
        originGuard: createFastOriginGuard(),
        tokens: { access: 'old-access', refresh: 'valid-refresh' },
      });

      const p1 = client.get<{ path: string; ok: boolean }>('/api/endpoint-1/');
      const p2 = client.get<{ path: string; ok: boolean }>('/api/endpoint-2/');

      // Wait for both initial GETs to be dispatched with old-access
      await flushMicrotasks();
      expect(getCallCount).toBe(2);

      // R1 receives 401 first and starts refreshAccessToken
      r1First401.resolve(jsonResponse({ detail: 'expired' }, 401));
      await flushMicrotasks();
      expect(refreshCalls).toBe(1);

      // Complete R1's refresh -> currentTokens.access becomes 'new-access'
      refreshDeferred.resolve(jsonResponse({ access: 'new-access', refresh: 'refresh-v2' }));
      await expect(p1).resolves.toEqual({ path: '/api/endpoint-1/', ok: true });

      // Now R2 receives 401 for its original 'old-access' request:
      // Token-generation guard sees currentTokens.access ('new-access') !== usedAccess ('old-access')
      // and retries once with 'new-access' WITHOUT calling refreshAccessToken again.
      r2First401.resolve(jsonResponse({ detail: 'expired' }, 401));
      await expect(p2).resolves.toEqual({ path: '/api/endpoint-2/', ok: true });
      expect(refreshCalls).toBe(1);
    });

    it('trips TenantAuthCircuitBreaker and throws 401 without a second refresh if the retry attempt also returns 401', async () => {
      const nowMs = 1_700_000_000_000;
      const authCircuitBreaker = createTenantAuthCircuitBreaker({
        cooldownMs: 120_000,
        now: () => nowMs,
      });

      let refreshCalls = 0;
      let getCalls = 0;

      const fetchFn = vi.fn<FiaInvestFetchFn>((input) => {
        const url = new URL(
          typeof input === 'string' ? input : input instanceof URL ? input.href : input.url,
        );
        if (url.pathname === '/api/auth/token/refresh/') {
          refreshCalls += 1;
          return Promise.resolve(jsonResponse({ access: 'new-access', refresh: 'refresh-v2' }));
        }
        getCalls += 1;
        return Promise.resolve(jsonResponse({ detail: 'Still unauthorized' }, 401));
      });

      const client = createFiaInvestClient({
        fetchFn,
        originGuard: createFastOriginGuard(() => nowMs),
        authCircuitBreaker,
        now: () => nowMs,
        tokens: { access: 'old-access', refresh: 'valid-refresh' },
      });

      await expect(client.get('/api/resources/calendar/')).rejects.toMatchObject({
        name: 'UpstreamClientError',
        status: 401,
        retryable: false,
      });
      expect(refreshCalls).toBe(1);
      expect(getCalls).toBe(2);

      // Circuit breaker is now open: next call fails fast without hitting fetchFn
      await expect(client.get('/api/resources/calendar/')).rejects.toMatchObject({
        name: 'UpstreamClientError',
        status: 401,
        retryable: false,
      });
      expect(fetchFn).toHaveBeenCalledTimes(3); // 2 GET + 1 POST refresh
    });
  });

  describe('syncVaultTokens on FiaInvestClient', () => {
    it('updates currentTokens and resets a tripped TenantAuthCircuitBreaker', async () => {
      const nowMs = 1_700_000_000_000;
      const authCircuitBreaker = createTenantAuthCircuitBreaker({
        cooldownMs: 120_000,
        now: () => nowMs,
      });

      const fetchFn = vi.fn<FiaInvestFetchFn>((_input, init) => {
        const auth = new Headers(init?.headers).get('authorization');
        if (auth === 'Bearer bad-access') {
          return Promise.resolve(jsonResponse({ detail: 'Forbidden' }, 403));
        }
        if (auth === 'Bearer fresh-vault-access') {
          return Promise.resolve(jsonResponse({ synced: true }));
        }
        return Promise.resolve(jsonResponse({ detail: 'Unexpected' }, 500));
      });

      const client = createFiaInvestClient({
        fetchFn,
        originGuard: createFastOriginGuard(() => nowMs),
        authCircuitBreaker,
        now: () => nowMs,
        tokens: { access: 'bad-access', refresh: 'refresh-1' },
      });

      // Trip 403 circuit breaker
      await expect(client.get('/api/resources/calendar/')).rejects.toMatchObject({
        name: 'UpstreamClientError',
        status: 403,
      });
      await expect(client.get('/api/resources/calendar/')).rejects.toMatchObject({
        name: 'UpstreamClientError',
        status: 403,
      });
      expect(fetchFn).toHaveBeenCalledTimes(1);

      // syncVaultTokens replaces tokens and resets the tripped circuit breaker
      client.syncVaultTokens({ access: 'fresh-vault-access', refresh: 'fresh-vault-refresh' });
      expect(client.getTokens()).toEqual({
        access: 'fresh-vault-access',
        refresh: 'fresh-vault-refresh',
      });

      await expect(client.get('/api/resources/calendar/')).resolves.toEqual({ synced: true });
      expect(fetchFn).toHaveBeenCalledTimes(2);
    });
  });

  describe('Per-Tenant Shared Runtime Pool (maxTenants = 200 LRU) in createFiaInvestPlugin', () => {
    it('shares FiaInvestClient and FiaInvestDiscovery across registerTools/registerResources for the same userId and persists via latest updateCredentials', async () => {
      const simplifiedListFixture = loadFixture('simplified-list.json');
      const walletActionsFixture = loadFixture('wallet-actions.json');

      let simplifiedListFetches = 0;

      const fetchFn = vi.fn<FiaInvestFetchFn>((input, init) => {
        const url = new URL(
          typeof input === 'string' ? input : input instanceof URL ? input.href : input.url,
        );
        const auth = new Headers(init?.headers).get('authorization');

        if (url.pathname === '/api/auth/token/refresh/') {
          return Promise.resolve(jsonResponse({ access: 'access-v2', refresh: 'refresh-v2' }));
        }
        if (url.pathname === '/api/wallet/wallets/simplified_list/') {
          simplifiedListFetches += 1;
          return Promise.resolve(jsonResponse(simplifiedListFixture));
        }
        if (url.pathname.endsWith('/actions/')) {
          if (auth === 'Bearer access-v1') {
            return Promise.resolve(jsonResponse({ detail: 'expired' }, 401));
          }
          return Promise.resolve(jsonResponse(walletActionsFixture));
        }
        return Promise.resolve(jsonResponse({ detail: 'Not found' }, 404));
      });

      const plugin = createFiaInvestPlugin({
        fetchFn,
        originGuard: createFastOriginGuard(),
        now: () => 1_700_000_000_000,
        discoveryCacheTtlMs: 300_000,
      });

      const updateCredentials1 = vi.fn<PluginExecutionContext['updateCredentials']>(() =>
        Promise.resolve(),
      );
      const updateCredentials2 = vi.fn<PluginExecutionContext['updateCredentials']>(() =>
        Promise.resolve(),
      );

      const ctx1: PluginExecutionContext = {
        userId: 'tenant-shared',
        pluginSlug: 'fiainvest',
        credentials: { access: 'access-v1', refresh: 'refresh-v1' },
        updateCredentials: updateCredentials1,
      };
      const ctx2: PluginExecutionContext = {
        userId: 'tenant-shared',
        pluginSlug: 'fiainvest',
        credentials: { access: 'access-v1', refresh: 'refresh-v1' },
        updateCredentials: updateCredentials2,
      };

      const tools1 = await plugin.registerTools(ctx1);
      const tools2 = await plugin.registerTools(ctx2);

      // Both tool sets share the same discovery cache (simplified_list fetched only once)
      const actionsTool1 = tools1.find((t) => t.name === 'obter_acoes_a_realizar')!;
      const actionsTool2 = tools2.find((t) => t.name === 'obter_acoes_a_realizar')!;

      const res1 = await actionsTool1.execute({ nome_carteira: 'BTG Ações' });
      expect(res1.isError).toBeUndefined();
      expect(simplifiedListFetches).toBe(1);

      // Second call reuses discovery cache AND uses latest ctx2.updateCredentials
      // (refresh happened during res1; let's verify simplified_list wasn't re-fetched)
      const res2 = await actionsTool2.execute({ nome_carteira: 'BTG Ações' });
      expect(res2.isError).toBeUndefined();
      expect(simplifiedListFetches).toBe(1);
      // Since ctx2 was registered before res1 executed, ctx2's updateCredentials was the latest registered callback
      expect(updateCredentials2).toHaveBeenCalledWith({
        access: 'access-v2',
        refresh: 'refresh-v2',
      });
      expect(updateCredentials1).not.toHaveBeenCalled();
    });

    it('isolates Tenant A and Tenant B state (403 circuit breaker, tokens, discovery) while sharing UpstreamOriginGuard', async () => {
      const simplifiedListFixture = loadFixture('simplified-list.json');
      const calendarFixture = loadFixture('calendar.json');
      const telemetryEvents: UpstreamTelemetryEvent[] = [];

      const nowMs = 1_700_000_000_000;
      const sharedOriginGuard = createUpstreamOriginGuard({
        maxConcurrency: 1,
        minDelayMs: 0,
        maxDelayMs: 0,
        now: () => nowMs,
        sleep: () => Promise.resolve(),
        onTelemetry: (ev) => telemetryEvents.push(ev),
      });
      const executeSpy = vi.spyOn(sharedOriginGuard, 'execute');

      const fetchFn = vi.fn<FiaInvestFetchFn>((input, init) => {
        const url = new URL(
          typeof input === 'string' ? input : input instanceof URL ? input.href : input.url,
        );
        const auth = new Headers(init?.headers).get('authorization');

        if (auth === 'Bearer token-tenant-a') {
          return Promise.resolve(jsonResponse({ detail: 'Forbidden for A' }, 403));
        }
        if (url.pathname === '/api/resources/calendar/') {
          return Promise.resolve(jsonResponse(calendarFixture));
        }
        if (url.pathname === '/api/wallet/wallets/simplified_list/') {
          return Promise.resolve(jsonResponse(simplifiedListFixture));
        }
        return Promise.resolve(jsonResponse({ detail: 'Not found' }, 404));
      });

      const plugin = createFiaInvestPlugin({
        fetchFn,
        originGuard: sharedOriginGuard,
        now: () => nowMs,
        authCircuitCooldownMs: 120_000,
        onTelemetry: (ev) => telemetryEvents.push(ev),
      });

      const ctxA: PluginExecutionContext = {
        userId: 'tenant-a',
        pluginSlug: 'fiainvest',
        credentials: { access: 'token-tenant-a', refresh: 'ref-a' },
        updateCredentials: () => Promise.resolve(),
      };
      const ctxB: PluginExecutionContext = {
        userId: 'tenant-b',
        pluginSlug: 'fiainvest',
        credentials: { access: 'token-tenant-b', refresh: 'ref-b' },
        updateCredentials: () => Promise.resolve(),
      };

      const resA = await plugin.registerResources(ctxA);
      const resB = await plugin.registerResources(ctxB);

      const calA = resA.find((r) => r.uri === 'fiainvest://mercado/calendario')!;
      const calB = resB.find((r) => r.uri === 'fiainvest://mercado/calendario')!;

      // Tenant A hits 403 -> trips Tenant A's TenantAuthCircuitBreaker
      await expect(calA.read(calA.uri)).rejects.toMatchObject({
        name: 'UpstreamClientError',
        status: 403,
      });

      // Tenant A is now blocked fail-fast
      await expect(calA.read(calA.uri)).rejects.toMatchObject({
        name: 'UpstreamClientError',
        status: 403,
      });
      expect(telemetryEvents.some((e) => e.type === 'auth_circuit_short_circuit')).toBe(true);

      // Tenant B is completely unaffected and succeeds through the same shared originGuard
      const bResult = await calB.read(calB.uri);
      expect(JSON.parse((bResult[0] as { text: string }).text)).toEqual(calendarFixture);
      expect(executeSpy).toHaveBeenCalledTimes(2); // 1 for A's 403, 1 for B's 200
    });

    it('retains newer in-memory refreshed tokens when vault credentials are unchanged, and resets auth circuit breaker when vault credentials change', async () => {
      const calendarFixture = loadFixture('calendar.json');
      const nowMs = 1_700_000_000_000;
      const seenAuthTokens: string[] = [];

      const fetchFn = vi.fn<FiaInvestFetchFn>((input, init) => {
        const url = new URL(
          typeof input === 'string' ? input : input instanceof URL ? input.href : input.url,
        );
        const auth = new Headers(init?.headers).get('authorization') ?? '';
        if (url.pathname === '/api/auth/token/refresh/') {
          return Promise.resolve(jsonResponse({ access: 'acc-v2', refresh: 'ref-v2' }));
        }
        seenAuthTokens.push(auth);
        if (auth === 'Bearer acc-v1') {
          return Promise.resolve(jsonResponse({ detail: 'expired' }, 401));
        }
        if (auth === 'Bearer acc-v2') {
          return Promise.resolve(jsonResponse({ detail: 'revoked' }, 403));
        }
        if (auth === 'Bearer acc-relogin') {
          return Promise.resolve(jsonResponse(calendarFixture));
        }
        return Promise.resolve(jsonResponse({ detail: 'Not found' }, 404));
      });

      const plugin = createFiaInvestPlugin({
        fetchFn,
        originGuard: createFastOriginGuard(() => nowMs),
        now: () => nowMs,
      });

      // 1. Initial request with acc-v1 -> 401 -> refreshes to acc-v2 -> 403 trips TenantAuthCircuitBreaker
      const res1 = await plugin.registerResources({
        userId: 'tenant-sync',
        pluginSlug: 'fiainvest',
        credentials: { access: 'acc-v1', refresh: 'ref-v1' },
        updateCredentials: () => Promise.resolve(),
      });
      const cal1 = res1.find((r) => r.uri === 'fiainvest://mercado/calendario')!;
      await expect(cal1.read(cal1.uri)).rejects.toMatchObject({ status: 403 });
      expect(seenAuthTokens).toEqual(['Bearer acc-v1', 'Bearer acc-v2']);

      // 2. Next request arrives with stale vault credentials (same acc-v1/ref-v1):
      //    must retain newer in-memory tokens (acc-v2) and NOT reset circuit breaker
      const res2 = await plugin.registerResources({
        userId: 'tenant-sync',
        pluginSlug: 'fiainvest',
        credentials: { access: 'acc-v1', refresh: 'ref-v1' },
        updateCredentials: () => Promise.resolve(),
      });
      const cal2 = res2.find((r) => r.uri === 'fiainvest://mercado/calendario')!;
      await expect(cal2.read(cal2.uri)).rejects.toMatchObject({ status: 403 });
      // No new fetch happened because circuit breaker stayed open
      expect(seenAuthTokens).toEqual(['Bearer acc-v1', 'Bearer acc-v2']);

      // 3. User re-logs in via OAuth portal -> vault credentials changed to acc-relogin:
      //    must update tokens AND reset TenantAuthCircuitBreaker
      const res3 = await plugin.registerResources({
        userId: 'tenant-sync',
        pluginSlug: 'fiainvest',
        credentials: { access: 'acc-relogin', refresh: 'ref-relogin' },
        updateCredentials: () => Promise.resolve(),
      });
      const cal3 = res3.find((r) => r.uri === 'fiainvest://mercado/calendario')!;
      const calData = await cal3.read(cal3.uri);
      expect(JSON.parse((calData[0] as { text: string }).text)).toEqual(calendarFixture);
      expect(seenAuthTokens).toEqual(['Bearer acc-v1', 'Bearer acc-v2', 'Bearer acc-relogin']);
    });

    it('evicts the least recently used tenant runtime when exceeding maxTenants', async () => {
      const simplifiedListFixture = loadFixture('simplified-list.json');
      const walletActionsFixture = loadFixture('wallet-actions.json');

      const simplifiedFetchesByToken = new Map<string, number>();

      const fetchFn = vi.fn<FiaInvestFetchFn>((input, init) => {
        const url = new URL(
          typeof input === 'string' ? input : input instanceof URL ? input.href : input.url,
        );
        const auth = new Headers(init?.headers).get('authorization') ?? '';

        if (url.pathname === '/api/wallet/wallets/simplified_list/') {
          simplifiedFetchesByToken.set(auth, (simplifiedFetchesByToken.get(auth) ?? 0) + 1);
          return Promise.resolve(jsonResponse(simplifiedListFixture));
        }
        if (url.pathname.endsWith('/actions/')) {
          return Promise.resolve(jsonResponse(walletActionsFixture));
        }
        return Promise.resolve(jsonResponse({ detail: 'Not found' }, 404));
      });

      const plugin = createFiaInvestPlugin({
        fetchFn,
        originGuard: createFastOriginGuard(),
        now: () => 1_700_000_000_000,
        discoveryCacheTtlMs: 300_000,
        maxTenants: 2,
      });

      const makeCtx = (userId: string): PluginExecutionContext => ({
        userId,
        pluginSlug: 'fiainvest',
        credentials: { access: `tok-${userId}`, refresh: '' },
        updateCredentials: () => Promise.resolve(),
      });

      const runWalletDiscovery = async (userId: string) => {
        const tools = await plugin.registerTools(makeCtx(userId));
        const tool = tools.find((t) => t.name === 'obter_acoes_a_realizar')!;
        await tool.execute({ nome_carteira: 'BTG Ações' });
      };

      // Access user-1, then user-2 (pool: [user-1, user-2])
      await runWalletDiscovery('user-1');
      await runWalletDiscovery('user-2');
      expect(simplifiedFetchesByToken.get('Bearer tok-user-1')).toBe(1);
      expect(simplifiedFetchesByToken.get('Bearer tok-user-2')).toBe(1);

      // Touch user-1 again -> user-1 becomes MRU, user-2 becomes LRU (pool: [user-2, user-1])
      await runWalletDiscovery('user-1');
      expect(simplifiedFetchesByToken.get('Bearer tok-user-1')).toBe(1);

      // Access user-3 -> evicts LRU (user-2), keeps user-1 (pool: [user-1, user-3])
      await runWalletDiscovery('user-3');
      expect(simplifiedFetchesByToken.get('Bearer tok-user-3')).toBe(1);

      // user-1 is still cached -> simplified_list NOT re-fetched
      await runWalletDiscovery('user-1');
      expect(simplifiedFetchesByToken.get('Bearer tok-user-1')).toBe(1);

      // user-2 was evicted -> new TenantRuntime + FiaInvestDiscovery -> simplified_list IS re-fetched
      await runWalletDiscovery('user-2');
      expect(simplifiedFetchesByToken.get('Bearer tok-user-2')).toBe(2);
    });
  });
});
