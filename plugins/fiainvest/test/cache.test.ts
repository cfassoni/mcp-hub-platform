/// <reference types="node" />
import { describe, expect, it, vi } from 'vitest';
import {
  DEFAULT_CACHE_MAX_ENTRIES,
  DEFAULT_MARKET_TTL_MS,
  buildRequestCacheKey,
  createFiaInvestClient,
  createFiaInvestDiscovery,
  createInFlightCoalescer,
  createLruTtlCache,
  resolveEndpointTtlMs,
  type FiaInvestFetchFn,
} from '../src/index.js';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(status === 204 ? null : JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

describe('TSK-08.4 Per-Tenant In-Flight Coalescing & Endpoint-Tiered LRU TTL Cache', () => {
  it('builds canonical cache keys for GET and option_strategy_builder POST, and returns null for auth/other POSTs', () => {
    expect(
      buildRequestCacheKey('GET', '//api/wallet/wallets/simplified_list/', {
        z: 'last',
        a: 1,
        skip: undefined,
      }),
    ).toBe('GET:/api/wallet/wallets/simplified_list/?a=1&z=last');

    expect(
      buildRequestCacheKey('GET', '/api/wallet/wallets/simplified_list/?b=2&a=1', {
        a: '0',
      }),
    ).toBe('GET:/api/wallet/wallets/simplified_list/?a=0&a=1&b=2');

    const key1 = buildRequestCacheKey(
      'POST',
      '/api/options_income/option_strategy_builder/',
      undefined,
      {
        b: 2,
        a: { y: true, x: [1, { d: 4, c: 3 }], ignored: undefined },
      },
    );
    const key2 = buildRequestCacheKey(
      'POST',
      '/api/options_income/option_strategy_builder/',
      undefined,
      {
        a: { x: [1, { c: 3, d: 4 }], y: true },
        b: 2,
      },
    );
    expect(key1).toBe(key2);
    expect(key1).toBe(
      'POST:/api/options_income/option_strategy_builder/:{"a":{"x":[1,{"c":3,"d":4}],"y":true},"b":2}',
    );
    expect(buildRequestCacheKey('POST', '/api/options_income/option_strategy_builder/')).toBe(
      'POST:/api/options_income/option_strategy_builder/:null',
    );

    expect(buildRequestCacheKey('POST', '/api/auth/login/', undefined, { email: 'a' })).toBeNull();
    expect(buildRequestCacheKey('GET', '/api/auth/token/refresh/')).toBeNull();
    expect(
      buildRequestCacheKey('POST', '/api/wallet/wallets/123/actions/', undefined, { a: 1 }),
    ).toBeNull();
  });

  it('resolves endpoint-tiered TTLs (300s, 45s, marketTtlMs, and 0 bypass)', () => {
    expect(DEFAULT_MARKET_TTL_MS).toBe(15_000);
    expect(DEFAULT_CACHE_MAX_ENTRIES).toBe(200);

    // Low volatility / historical (300_000 ms)
    expect(resolveEndpointTtlMs('GET', '/api/plurii_ia/ranking_ia_sharpe/')).toBe(300_000);
    expect(resolveEndpointTtlMs('GET', '/api/wallet/wallets/simplified_list/')).toBe(300_000);
    expect(resolveEndpointTtlMs('GET', '/api/options_income/option_expiration_dates/')).toBe(
      300_000,
    );
    expect(resolveEndpointTtlMs('GET', '/api/pnl/account_monthly/')).toBe(300_000);

    // Account / wallet state (45_000 ms)
    expect(resolveEndpointTtlMs('GET', '/api/wallet/current_positions/')).toBe(45_000);
    expect(resolveEndpointTtlMs('GET', '/api/wallet/wallets/day_partial_result/')).toBe(45_000);
    expect(resolveEndpointTtlMs('GET', '/api/wallet/wallets/abc-123/')).toBe(45_000);
    expect(resolveEndpointTtlMs('GET', '/api/wallet/wallets/abc-123/financial_delta/')).toBe(
      45_000,
    );
    expect(resolveEndpointTtlMs('GET', '/api/wallet/hierarchical_positions/abc-123/')).toBe(45_000);
    expect(resolveEndpointTtlMs('GET', '/api/user/accounts/acc-1/wallet_targets/')).toBe(45_000);

    // Market-price sensitive
    expect(resolveEndpointTtlMs('GET', '/api/options_income/options_monitor_builder/')).toBe(
      15_000,
    );
    expect(resolveEndpointTtlMs('POST', '/api/options_income/option_strategy_builder/')).toBe(
      15_000,
    );
    expect(resolveEndpointTtlMs('GET', '/api/options_income/options_monitor_builder/', 0)).toBe(0);
    expect(
      resolveEndpointTtlMs('POST', '/api/options_income/option_strategy_builder/', 60_000),
    ).toBe(60_000);

    // Bypass
    expect(resolveEndpointTtlMs('POST', '/api/auth/login/')).toBe(0);
    expect(resolveEndpointTtlMs('POST', '/api/auth/token/refresh/')).toBe(0);
    expect(resolveEndpointTtlMs('GET', '/api/unknown/endpoint/')).toBe(0);
    expect(resolveEndpointTtlMs('POST', '/api/wallet/wallets/abc-123/actions/')).toBe(0);
  });

  it('enforces LRU eviction, TTL expiration, and structuredClone isolation in LruTtlCache', () => {
    let nowMs = 1_000;
    const cache = createLruTtlCache({ maxEntries: 2, now: () => nowMs });

    const original = { nested: { value: 42 } };
    cache.set('k1', original, 10_000);
    original.nested.value = 999;

    const hit1 = cache.get<{ nested: { value: number } }>('k1');
    expect(hit1).toEqual({ nested: { value: 42 } });
    hit1!.nested.value = 123;
    expect(cache.get<{ nested: { value: number } }>('k1')).toEqual({ nested: { value: 42 } });

    cache.set('k2', { id: 2 }, 10_000);
    // Access k1 so k2 becomes LRU
    expect(cache.get('k1')).toEqual({ nested: { value: 42 } });
    // Inserting k3 evicts k2
    cache.set('k3', { id: 3 }, 10_000);
    expect(cache.size()).toBe(2);
    expect(cache.get('k2')).toBeUndefined();
    expect(cache.get('k1')).toEqual({ nested: { value: 42 } });

    // TTL expiry at boundary
    nowMs += 10_000;
    expect(cache.get('k1')).toBeUndefined();

    // Non-positive TTL is not stored
    cache.set('k4', { id: 4 }, 0);
    expect(cache.get('k4')).toBeUndefined();

    cache.clear();
    expect(cache.size()).toBe(0);
  });

  it('coalesces concurrent in-flight requests with caller-signal isolation and never caches errors', async () => {
    const coalescer = createInFlightCoalescer();
    let executions = 0;
    let resolveFlight!: (value: { ok: boolean; items: number[] }) => void;

    const execute = (): Promise<{ ok: boolean; items: number[] }> => {
      executions += 1;
      return new Promise((resolve) => {
        resolveFlight = resolve;
      });
    };

    const acA = new AbortController();
    const acB = new AbortController();
    const preAborted = new AbortController();
    preAborted.abort();

    await expect(
      coalescer.run(
        'GET:/api/test/',
        'https://fiainvest.com/api/test/',
        preAborted.signal,
        execute,
      ),
    ).rejects.toMatchObject({ name: 'UpstreamClientError', status: 499, retryable: false });
    expect(executions).toBe(0);

    const p1 = coalescer.run(
      'GET:/api/test/',
      'https://fiainvest.com/api/test/',
      acA.signal,
      execute,
    );
    const p2 = coalescer.run(
      'GET:/api/test/',
      'https://fiainvest.com/api/test/',
      acB.signal,
      execute,
    );
    expect(executions).toBe(1);

    // Aborting caller A rejects only caller A
    acA.abort();
    await expect(p1).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 499,
      retryable: false,
    });

    resolveFlight({ ok: true, items: [1, 2] });
    const resB = await p2;
    expect(resB).toEqual({ ok: true, items: [1, 2] });

    // Errors are not retained in flight
    await expect(
      coalescer.run('GET:/api/err/', 'https://fiainvest.com/api/err/', undefined, () =>
        Promise.reject(new Error('boom')),
      ),
    ).rejects.toThrow('boom');
    await expect(
      coalescer.run('GET:/api/err/', 'https://fiainvest.com/api/err/', undefined, () =>
        Promise.resolve({ recovered: true }),
      ),
    ).resolves.toEqual({ recovered: true });
  });

  it('integrates coalescing, tiered TTL cache (200 OK only), marketTtlMs=0, and caller isolation in FiaInvestClient', async () => {
    let nowMs = 10_000;
    let fetchCount = 0;
    let releaseFirst!: () => void;
    const firstGate = new Promise<void>((resolve) => {
      releaseFirst = resolve;
    });

    const fetchFn = vi.fn<FiaInvestFetchFn>(async (input) => {
      fetchCount += 1;
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      if (url.includes('current_positions') && fetchCount === 1) {
        await firstGate;
      }
      if (url.includes('status_201')) {
        return jsonResponse({ created: true }, 201);
      }
      return jsonResponse({ fetchCount, url });
    });

    const client = createFiaInvestClient({
      fetchFn,
      tokens: { access: 'tok', refresh: 'ref' },
      now: () => nowMs,
      originGuard: {
        execute: (_req, dispatch) => dispatch(new AbortController().signal),
      },
    });

    // 1. Concurrent identical GETs coalesce into 1 upstream fetch; aborting one does not abort the other
    const ac1 = new AbortController();
    const c1 = client.get('/api/wallet/current_positions/', undefined, ac1.signal);
    const c2 = client.get<{ fetchCount: number }>('/api/wallet/current_positions/');
    ac1.abort();
    releaseFirst();

    await expect(c1).rejects.toMatchObject({ name: 'UpstreamClientError', status: 499 });
    expect(await c2).toMatchObject({ fetchCount: 1 });
    expect(fetchCount).toBe(1);

    // 2. Subsequent hit within 45_000ms TTL uses cache
    nowMs += 40_000;
    expect(
      await client.get<{ fetchCount: number }>('/api/wallet/current_positions/'),
    ).toMatchObject({
      fetchCount: 1,
    });
    expect(fetchCount).toBe(1);

    // 3. Past 45_000ms TTL triggers new upstream fetch
    nowMs += 5_000;
    expect(
      await client.get<{ fetchCount: number }>('/api/wallet/current_positions/'),
    ).toMatchObject({
      fetchCount: 2,
    });
    expect(fetchCount).toBe(2);

    // 4. POST option_strategy_builder caches within 15_000ms
    await client.post('/api/options_income/option_strategy_builder/', { b: 2, a: 1 });
    await client.post('/api/options_income/option_strategy_builder/', { a: 1, b: 2 });
    expect(fetchCount).toBe(3);

    // 5. Unrecognized / non-200 responses are not cached
    await client.get('/api/status_201/');
    await client.get('/api/status_201/');
    expect(fetchCount).toBe(5);
  });

  it('bypasses client 300s cache when FiaInvestDiscovery receives forceRefresh: true', async () => {
    let fetchCount = 0;
    const fetchFn = vi.fn<FiaInvestFetchFn>((input) => {
      fetchCount += 1;
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      if (url.includes('simplified_list')) {
        return Promise.resolve(
          jsonResponse([
            {
              id: 'w1',
              name: `Wallet ${String(fetchCount)}`,
              code: 'w1',
              percentage_targeted: '100',
              is_active: true,
              wallet_automation_algorithm: 'none',
              wallet_details: {},
              wallet_parameters: null,
              wallet_actions: null,
              account: 'a1',
            },
          ]),
        );
      }
      return Promise.resolve(jsonResponse(['2026-12-18', `2027-01-1${String(fetchCount)}`]));
    });

    const client = createFiaInvestClient({
      fetchFn,
      tokens: { access: 'tok', refresh: 'ref' },
      originGuard: {
        execute: (_req, dispatch) => dispatch(new AbortController().signal),
      },
    });
    const discovery = createFiaInvestDiscovery(client);

    const w1 = await discovery.listWallets();
    expect(w1[0]?.name).toBe('Wallet 1');
    const w2 = await discovery.listWallets({ forceRefresh: true });
    expect(w2[0]?.name).toBe('Wallet 2');
    expect(fetchCount).toBe(2);

    const d1 = await discovery.listOptionExpirationDates();
    expect(d1).toEqual(['2026-12-18', '2027-01-13']);
    const d2 = await discovery.listOptionExpirationDates({ forceRefresh: true });
    expect(d2).toEqual(['2026-12-18', '2027-01-14']);
    expect(fetchCount).toBe(4);
  });
});
