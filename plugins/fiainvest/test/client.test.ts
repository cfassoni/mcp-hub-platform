/// <reference types="node" />
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { UpstreamClientError } from '@mcphub/core';
import { describe, expect, it, vi } from 'vitest';
import {
  DEFAULT_FIAINVEST_BASE_URL,
  DEFAULT_FIAINVEST_TIMEOUT_MS,
  FIAINVEST_PLUGIN_SLUG,
  createFiaInvestClient,
  createTenantAuthCircuitBreaker,
  createUpstreamOriginGuard,
  type FiaInvestFetchFn,
  type FiaInvestLoginResponse,
  type FiaInvestTokens,
} from '../src/index.js';

function loadFixture<T>(name: string): T {
  const path = fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));
  return JSON.parse(readFileSync(path, 'utf8')) as T;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

describe('TSK-04.1 FiaInvestClient & offline JSON fixtures', () => {
  it('validates HTTPS-only baseUrl and minimum 30_000ms timeoutMs', () => {
    expect(FIAINVEST_PLUGIN_SLUG).toBe('fiainvest');
    expect(DEFAULT_FIAINVEST_BASE_URL).toBe('https://fiainvest.com');
    expect(DEFAULT_FIAINVEST_TIMEOUT_MS).toBe(30_000);

    expect(() => createFiaInvestClient({ baseUrl: 'http://fiainvest.com' })).toThrow();
    expect(() => createFiaInvestClient({ baseUrl: 'not-a-url' })).toThrow();
    expect(() => createFiaInvestClient({ timeoutMs: 29_999 })).toThrow();
    expect(() => createFiaInvestClient({ timeoutMs: Number.NaN })).toThrow();
  });

  it('logs in via POST /api/auth/login/ and sends Bearer GET/POST requests with query params and pass-through fidelity', async () => {
    const loginFixture = loadFixture<FiaInvestLoginResponse>('auth-login.json');
    const partialFixture = loadFixture<Record<string, unknown>>('day-partial-result.json');
    const cashflowFixture = loadFixture<Record<string, unknown>>('account-cashflow.json');

    const calls: { url: string; method: string; auth: string | null; body: string | null }[] = [];
    const fetchFn = vi.fn<FiaInvestFetchFn>(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      const headers = new Headers(init?.headers);
      const bodyText = typeof init?.body === 'string' ? init.body : null;
      calls.push({
        url,
        method: init?.method ?? 'GET',
        auth: headers.get('authorization'),
        body: bodyText,
      });

      expect(init?.signal).toBeInstanceOf(AbortSignal);

      if (url.endsWith('/api/auth/login/')) {
        return jsonResponse(loginFixture);
      }
      if (url.includes('/api/wallet/wallets/day_partial_result/')) {
        return jsonResponse(partialFixture);
      }
      return jsonResponse(cashflowFixture);
    });

    const client = createFiaInvestClient({ fetchFn });
    const loginResult = await client.login('investor@example.com', 'super-secret-password');
    expect(loginResult).toEqual(loginFixture);
    expect(client.getTokens()).toEqual({
      access: loginFixture.access,
      refresh: loginFixture.refresh,
    });

    const partial = await client.get<Record<string, unknown>>(
      '/api/wallet/wallets/day_partial_result/',
      { page: 1, unused: undefined, filter: 'active' },
    );
    expect(partial).toEqual(partialFixture);

    const posted = await client.post<Record<string, unknown>>('/api/pnl/account_cashflow/', {
      account_id: 1001,
    });
    expect(posted).toEqual(cashflowFixture);

    expect(calls).toHaveLength(3);
    expect(calls[0]).toMatchObject({
      url: 'https://fiainvest.com/api/auth/login/',
      method: 'POST',
      auth: null,
    });
    expect(calls[1]).toMatchObject({
      url: 'https://fiainvest.com/api/wallet/wallets/day_partial_result/?page=1&filter=active',
      method: 'GET',
      auth: `Bearer ${loginFixture.access}`,
    });
    expect(calls[2]).toMatchObject({
      url: 'https://fiainvest.com/api/pnl/account_cashflow/',
      method: 'POST',
      auth: `Bearer ${loginFixture.access}`,
    });
  });

  it('transparently refreshes access token on 401 once, coalesces concurrent refreshes, and invokes onTokensRefreshed', async () => {
    const refreshFixture = loadFixture<{ access: string; refresh: string }>('auth-refresh.json');
    const userFixture = loadFixture<Record<string, unknown>>('auth-user.json');
    const accountsFixture = loadFixture<Record<string, unknown>>('user-accounts.json');

    let refreshCount = 0;
    const onTokensRefreshed = vi.fn<(tokens: FiaInvestTokens) => Promise<void>>(() =>
      Promise.resolve(),
    );

    const fetchFn = vi.fn<FiaInvestFetchFn>(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      const headers = new Headers(init?.headers);
      const auth = headers.get('authorization');

      if (url.endsWith('/api/auth/token/refresh/')) {
        refreshCount += 1;
        return jsonResponse(refreshFixture);
      }

      if (auth === 'Bearer expired-access-v1') {
        return jsonResponse({ detail: 'Given token not valid for any token type' }, 401);
      }

      if (url.endsWith('/api/auth/user/')) {
        return jsonResponse(userFixture);
      }
      return jsonResponse(accountsFixture);
    });

    const client = createFiaInvestClient({
      fetchFn,
      tokens: { access: 'expired-access-v1', refresh: 'valid-refresh-v1' },
      onTokensRefreshed,
    });

    const [userRes, accountsRes] = await Promise.all([
      client.get<Record<string, unknown>>('/api/auth/user/'),
      client.get<Record<string, unknown>>('/api/user/accounts/'),
    ]);

    expect(userRes).toEqual(userFixture);
    expect(accountsRes).toEqual(accountsFixture);
    expect(refreshCount).toBe(1);
    expect(onTokensRefreshed).toHaveBeenCalledTimes(1);
    expect(onTokensRefreshed).toHaveBeenCalledWith({
      access: refreshFixture.access,
      refresh: refreshFixture.refresh,
    });
    expect(client.getTokens()).toEqual({
      access: refreshFixture.access,
      refresh: refreshFixture.refresh,
    });
  });

  it('keeps existing refresh token when refresh response omits rotated refresh, and throws sanitized UpstreamClientError on failures', async () => {
    const fetchFn = vi.fn<FiaInvestFetchFn>(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;

      if (url.endsWith('/api/auth/token/refresh/')) {
        return jsonResponse({ access: 'new-access-only' });
      }
      if (url.endsWith('/api/auth/user/')) {
        return jsonResponse({ detail: 'unauthorized' }, 401);
      }
      if (url.endsWith('/api/fail-500/')) {
        return new Response(
          JSON.stringify({
            error: 'upstream boom',
            access: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig',
            refresh: 'secret-refresh-token',
          }),
          { status: 500, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/bad-json/')) {
        return new Response('<html>bad gateway</html>', {
          status: 200,
          headers: { 'content-type': 'text/html' },
        });
      }
      return Promise.reject(
        new DOMException('The operation was aborted due to timeout', 'TimeoutError'),
      );
    });

    const client = createFiaInvestClient({
      fetchFn,
      tokens: { access: 'stale-access', refresh: 'keep-refresh-token' },
    });

    // 1. Subsequent 401 after refresh still fails with sanitized UpstreamClientError (does not loop infinitely)
    await expect(client.get('/api/auth/user/')).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 401,
      pluginSlug: 'fiainvest',
      retryable: false,
    });
    expect(client.getTokens()).toEqual({
      access: 'new-access-only',
      refresh: 'keep-refresh-token',
    });

    // 2. 500 error scrubs JWTs and token fields in UpstreamClientError
    let err500: unknown;
    try {
      await client.get('/api/fail-500/');
    } catch (err) {
      err500 = err;
    }
    expect(err500).toBeInstanceOf(UpstreamClientError);
    const upstreamErr500 = err500 as UpstreamClientError;
    expect(upstreamErr500.status).toBe(500);
    expect(upstreamErr500.retryable).toBe(true);
    expect(upstreamErr500.sanitizedBody).not.toContain('eyJhbGciOiJIUzI1NiJ9');
    expect(upstreamErr500.sanitizedBody).not.toContain('secret-refresh-token');

    // 3. Invalid JSON response -> UpstreamClientError
    await expect(client.get('/api/bad-json/')).rejects.toBeInstanceOf(UpstreamClientError);

    // 4. Network / timeout failure -> retryable UpstreamClientError(504)
    await expect(client.get('/api/timeout/')).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 504,
      retryable: true,
    });
  });

  it('fails closed when tokens are missing, refresh fails, or caller aborts', async () => {
    const unauthenticated = createFiaInvestClient({
      fetchFn: vi.fn<FiaInvestFetchFn>(),
    });

    await expect(unauthenticated.get('/api/auth/user/')).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 401,
    });
    await expect(unauthenticated.refreshAccessToken()).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 401,
    });

    // Login failure with leaked password in upstream message is sanitized
    const failingLoginClient = createFiaInvestClient({
      fetchFn: vi.fn<FiaInvestFetchFn>(() =>
        Promise.resolve(
          new Response(
            JSON.stringify({ password: 'raw-password-123', detail: 'Invalid credentials' }),
            {
              status: 401,
            },
          ),
        ),
      ),
    });

    let loginErr: unknown;
    try {
      await failingLoginClient.login('a@example.com', 'raw-password-123');
    } catch (err) {
      loginErr = err;
    }
    expect(loginErr).toBeInstanceOf(UpstreamClientError);
    expect((loginErr as UpstreamClientError).sanitizedBody).not.toContain('raw-password-123');

    // Caller AbortSignal is composed and forwarded
    const controller = new AbortController();
    controller.abort();
    const abortClient = createFiaInvestClient({
      tokens: { access: 'tok', refresh: 'ref' },
      fetchFn: vi.fn<FiaInvestFetchFn>((_input, init) => {
        expect(init?.signal?.aborted).toBe(true);
        return Promise.reject(new DOMException('Aborted', 'AbortError'));
      }),
    });
    await expect(
      abortClient.post('/api/test/', undefined, controller.signal),
    ).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 499,
      retryable: false,
    });

    // Refresh endpoint failure (401) throws UpstreamClientError
    const failingRefreshClient = createFiaInvestClient({
      tokens: { access: 'exp', refresh: 'bad-ref' },
      fetchFn: vi.fn<FiaInvestFetchFn>(() =>
        Promise.resolve(jsonResponse({ detail: 'Token is invalid or expired' }, 401)),
      ),
    });
    await expect(failingRefreshClient.get('/api/auth/user/')).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 401,
    });

    // Malformed 200 login / refresh payloads without JWT fields -> 502 UpstreamClientError
    const emptyPayloadClient = createFiaInvestClient({
      tokens: { access: 'exp', refresh: 'ref' },
      fetchFn: vi.fn<FiaInvestFetchFn>(() => Promise.resolve(jsonResponse({ ok: true }, 200))),
    });
    await expect(emptyPayloadClient.login('a@example.com', 'pw')).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 502,
    });
    await expect(emptyPayloadClient.refreshAccessToken()).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 502,
    });

    // Error response whose body stream fails to read still produces sanitized UpstreamClientError
    const unreadableErrBody = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.error(new Error('stream broken'));
      },
    });
    const unreadableErrorClient = createFiaInvestClient({
      tokens: { access: 'tok', refresh: 'ref' },
      fetchFn: vi.fn<FiaInvestFetchFn>(() =>
        Promise.resolve(new Response(unreadableErrBody, { status: 503 })),
      ),
    });
    await expect(unreadableErrorClient.get('/api/auth/user/')).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 503,
      retryable: true,
    });
  });

  it('keeps plugins/fiainvest/src/ free of node:*, process.env, Buffer, and /* v8 ignore */', () => {
    const clientPath = fileURLToPath(new URL('../src/client.ts', import.meta.url));
    const indexPath = fileURLToPath(new URL('../src/index.ts', import.meta.url));
    for (const filePath of [clientPath, indexPath]) {
      const source = readFileSync(filePath, 'utf8');
      expect(source).not.toMatch(/['"]node:[^'"]+['"]/);
      expect(source).not.toMatch(/\bprocess\.env\b/);
      expect(source).not.toMatch(/\bBuffer\b/);
      expect(source).not.toMatch(/v8 ignore/);
    }
  });
});

describe('TSK-08.2 FiaInvestClient header hygiene, originGuard & authCircuitBreaker', () => {
  it('sends canonical web header hygiene on GET and POST requests (with overridable userAgent)', async () => {
    const capturedHeaders: { method: string; headers: Headers }[] = [];
    const fetchFn = vi.fn<FiaInvestFetchFn>(async (_input, init) => {
      capturedHeaders.push({
        method: init?.method ?? 'GET',
        headers: new Headers(init?.headers),
      });
      return jsonResponse({ ok: true });
    });

    const client = createFiaInvestClient({
      fetchFn,
      tokens: { access: 'tok-123', refresh: 'ref-123' },
    });

    await client.get('/api/user/accounts/');
    await client.post('/api/pnl/account_cashflow/', { account_id: 1 });

    expect(capturedHeaders).toHaveLength(2);
    const [getCall, postCall] = capturedHeaders;
    expect(getCall!.headers.get('accept')).toBe('application/json');
    expect(getCall!.headers.get('accept-language')).toBe('pt-BR,pt;q=0.9,en-US;q=0.8,en;q=0.7');
    expect(getCall!.headers.get('user-agent')).toBeTruthy();
    expect(getCall!.headers.get('referer')).toBe('https://fiainvest.com/');
    expect(getCall!.headers.get('origin')).toBeNull();

    expect(postCall!.headers.get('accept')).toBe('application/json');
    expect(postCall!.headers.get('accept-language')).toBe('pt-BR,pt;q=0.9,en-US;q=0.8,en;q=0.7');
    expect(postCall!.headers.get('user-agent')).toBeTruthy();
    expect(postCall!.headers.get('referer')).toBe('https://fiainvest.com/');
    expect(postCall!.headers.get('origin')).toBe('https://fiainvest.com');

    const customUaClient = createFiaInvestClient({
      fetchFn,
      tokens: { access: 'tok-123', refresh: 'ref-123' },
      userAgent: 'CustomHubAgent/1.0',
    });
    await customUaClient.get('/api/user/accounts/');
    expect(capturedHeaders[2]!.headers.get('user-agent')).toBe('CustomHubAgent/1.0');
  });

  it('routes requests through shared originGuard (serializing concurrency and enforcing 429 circuit)', async () => {
    let nowMs = 1_000_000;
    const originGuard = createUpstreamOriginGuard({
      maxConcurrency: 1,
      minDelayMs: 0,
      maxDelayMs: 0,
      now: () => nowMs,
      sleep: async () => {},
    });

    const fetchFn = vi.fn<FiaInvestFetchFn>(
      async () =>
        new Response(JSON.stringify({ detail: 'rate limited' }), {
          status: 429,
          headers: { 'retry-after': '30' },
        }),
    );

    const clientA = createFiaInvestClient({
      fetchFn,
      tokens: { access: 'tok-a', refresh: 'ref-a' },
      originGuard,
    });
    const clientB = createFiaInvestClient({
      fetchFn,
      tokens: { access: 'tok-b', refresh: 'ref-b' },
      originGuard,
    });

    // clientA hits 429 and trips the shared originGuard
    await expect(clientA.get('/api/user/accounts/')).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 429,
      retryable: true,
    });
    expect(fetchFn).toHaveBeenCalledTimes(1);

    // clientB is immediately short-circuited by shared originGuard without calling fetchFn
    await expect(clientB.get('/api/user/accounts/')).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 429,
      retryable: true,
    });
    expect(fetchFn).toHaveBeenCalledTimes(1);

    nowMs += 30_001;
  });

  it('integrates authCircuitBreaker: 403/persistent 401 trip 120s circuit, login resets it, 400/404/422 do not retry or trip', async () => {
    const nowMs = 3_000_000;
    const authCircuitBreaker = createTenantAuthCircuitBreaker({
      now: () => nowMs,
    });

    let mode: '403' | '401' | '400' | '404' | '422' | '200' = '400';
    const fetchFn = vi.fn<FiaInvestFetchFn>(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      if (url.endsWith('/api/auth/login/')) {
        return jsonResponse({ access: 'fresh-access', refresh: 'fresh-refresh', user: { id: 1 } });
      }
      if (url.endsWith('/api/auth/token/refresh/')) {
        return jsonResponse({ access: 'refreshed-access', refresh: 'refreshed-refresh' });
      }
      if (mode === '200') {
        return jsonResponse({ ok: true });
      }
      return jsonResponse({ detail: `status ${mode}` }, Number(mode));
    });

    const client = createFiaInvestClient({
      fetchFn,
      tokens: { access: 'tok', refresh: 'ref' },
      authCircuitBreaker,
    });

    // 400, 404, 422 -> no retry, no auth circuit trip
    for (const statusMode of ['400', '404', '422'] as const) {
      mode = statusMode;
      await expect(client.get('/api/wallet/wallets/')).rejects.toMatchObject({
        name: 'UpstreamClientError',
        status: Number(statusMode),
        retryable: false,
      });
    }
    expect(fetchFn).toHaveBeenCalledTimes(3);

    // 403 -> no retry, trips 120s auth circuit
    mode = '403';
    await expect(client.get('/api/wallet/wallets/')).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 403,
      retryable: false,
    });
    expect(fetchFn).toHaveBeenCalledTimes(4);

    // Subsequent call short-circuits without calling fetchFn
    await expect(client.get('/api/wallet/wallets/')).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 403,
      retryable: false,
    });
    expect(fetchFn).toHaveBeenCalledTimes(4);

    // Successful login resets auth circuit
    mode = '200';
    await client.login('user@example.com', 'pw');
    await expect(client.get('/api/wallet/wallets/')).resolves.toEqual({ ok: true });

    // Persistent 401 (401 -> refresh -> 401) trips auth circuit
    mode = '401';
    const callsBeforePersistent401 = fetchFn.mock.calls.length;
    await expect(client.get('/api/wallet/wallets/')).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 401,
      retryable: false,
    });
    const callsAfterPersistent401 = fetchFn.mock.calls.length;
    expect(callsAfterPersistent401 - callsBeforePersistent401).toBe(3); // initial 401 + refresh + retry 401

    // Subsequent call short-circuits without calling fetchFn
    await expect(client.get('/api/wallet/wallets/')).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 401,
      retryable: false,
    });
    expect(fetchFn).toHaveBeenCalledTimes(callsAfterPersistent401);
  });
});
