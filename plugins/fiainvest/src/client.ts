import { UpstreamClientError } from '@mcphub/core';
import {
  createUpstreamOriginGuard,
  type TenantAuthCircuitBreaker,
  type UpstreamOriginGuard,
  type UpstreamTelemetryEvent,
} from './upstream-guard.js';

/** Canonical plugin slug for the FIA Invest connector. */
export const FIAINVEST_PLUGIN_SLUG = 'fiainvest';

/** Default authoritative HTTPS base URL for the FIA Invest REST API. */
export const DEFAULT_FIAINVEST_BASE_URL = 'https://fiainvest.com';

/** Default and minimum upstream HTTP request timeout in milliseconds. */
export const DEFAULT_FIAINVEST_TIMEOUT_MS = 30_000;

/** Default realistic browser User-Agent header sent on FIA Invest requests. */
export const DEFAULT_FIAINVEST_USER_AGENT =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

/** Web-Standard `fetch` function signature used for dependency injection. */
export type FiaInvestFetchFn = (
  input: string | URL | Request,
  init?: RequestInit,
) => Promise<Response>;

/** Upstream JWT access/refresh token pair stored for an authenticated tenant. */
export interface FiaInvestTokens {
  readonly access: string;
  readonly refresh: string;
}

/** Authentic response payload returned by `POST /api/auth/login/`. */
export interface FiaInvestLoginResponse {
  readonly access: string;
  readonly refresh: string;
  readonly user: Readonly<Record<string, unknown>>;
}

/** Authentic response payload returned by `POST /api/auth/token/refresh/`. */
export interface FiaInvestRefreshResponse {
  readonly access: string;
  readonly refresh?: string;
}

/** Query parameter map accepted by `FiaInvestClient.get`. */
export type FiaInvestQueryParams = Readonly<Record<string, string | number | boolean | undefined>>;

/** Configuration options for {@link createFiaInvestClient}. */
export interface FiaInvestClientOptions {
  readonly baseUrl?: string;
  readonly fetchFn?: FiaInvestFetchFn;
  readonly timeoutMs?: number;
  readonly tokens?: FiaInvestTokens;
  readonly onTokensRefreshed?: (tokens: FiaInvestTokens) => Promise<void> | void;
  readonly originGuard?: UpstreamOriginGuard;
  readonly authCircuitBreaker?: TenantAuthCircuitBreaker;
  readonly userAgent?: string;
  readonly onTelemetry?: (event: UpstreamTelemetryEvent) => void;
}

/** Typed resilient HTTP client for the FIA Invest upstream API. */
export interface FiaInvestClient {
  getTokens(): FiaInvestTokens | null;
  login(email: string, password: string, signal?: AbortSignal): Promise<FiaInvestLoginResponse>;
  refreshAccessToken(refreshToken?: string, signal?: AbortSignal): Promise<FiaInvestTokens>;
  get<T>(path: string, query?: FiaInvestQueryParams, signal?: AbortSignal): Promise<T>;
  post<T>(path: string, body?: unknown, signal?: AbortSignal): Promise<T>;
}

function normalizeBaseUrl(rawBaseUrl: string): string {
  const parsed = new URL(rawBaseUrl);
  if (parsed.protocol !== 'https:') {
    throw new Error('FIA Invest baseUrl must use HTTPS');
  }
  return parsed.origin;
}

function normalizeTimeoutMs(timeoutMs: number): number {
  if (!Number.isFinite(timeoutMs) || timeoutMs < DEFAULT_FIAINVEST_TIMEOUT_MS) {
    throw new Error(`FIA Invest timeoutMs must be >= ${String(DEFAULT_FIAINVEST_TIMEOUT_MS)}`);
  }
  return Math.trunc(timeoutMs);
}

function buildRequestUrl(baseOrigin: string, path: string, query?: FiaInvestQueryParams): string {
  const url = new URL(path, baseOrigin);
  if (query !== undefined) {
    for (const [key, value] of Object.entries(query)) {
      if (value !== undefined) {
        url.searchParams.set(key, String(value));
      }
    }
  }
  return url.toString();
}

function isNonEmptyStringRecord(value: unknown): value is Readonly<Record<string, unknown>> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Creates a pure Web-Standards resilient HTTP client for `fiainvest.com` with
 * explicit `>= 30s` timeouts, singleflight `401` JWT refresh, and sanitized
 * `UpstreamClientError` boundaries.
 */
export function createFiaInvestClient(options: FiaInvestClientOptions = {}): FiaInvestClient {
  const baseOrigin = normalizeBaseUrl(options.baseUrl ?? DEFAULT_FIAINVEST_BASE_URL);
  const fetchFn: FiaInvestFetchFn = options.fetchFn ?? globalThis.fetch;
  const timeoutMs = normalizeTimeoutMs(options.timeoutMs ?? DEFAULT_FIAINVEST_TIMEOUT_MS);
  const userAgent = options.userAgent ?? DEFAULT_FIAINVEST_USER_AGENT;
  const originGuard =
    options.originGuard ??
    createUpstreamOriginGuard({
      timeoutMs,
      ...(options.onTelemetry !== undefined ? { onTelemetry: options.onTelemetry } : {}),
    });
  const authCircuitBreaker = options.authCircuitBreaker;

  let currentTokens: FiaInvestTokens | null = options.tokens ? { ...options.tokens } : null;
  let activeRefreshPromise: Promise<FiaInvestTokens> | null = null;

  async function executeJsonRequest<T>(
    method: 'GET' | 'POST',
    endpointUrl: string,
    accessToken: string | null,
    body: unknown,
    callerSignal?: AbortSignal,
  ): Promise<
    { readonly ok: true; readonly data: T } | { readonly ok: false; readonly response: Response }
  > {
    const headers = new Headers({
      accept: 'application/json',
      'accept-language': 'pt-BR,pt;q=0.9,en-US;q=0.8,en;q=0.7',
      'user-agent': userAgent,
      referer: `${baseOrigin}/`,
    });
    if (method === 'POST') {
      headers.set('origin', baseOrigin);
    }
    if (accessToken !== null) {
      headers.set('authorization', `Bearer ${accessToken}`);
    }

    const init: RequestInit = {
      method,
      headers,
    };

    if (body !== undefined) {
      headers.set('content-type', 'application/json');
      init.body = JSON.stringify(body);
    }

    const response = await originGuard.execute(
      {
        method,
        endpointUrl,
        ...(callerSignal !== undefined ? { callerSignal } : {}),
        timeoutMs,
      },
      (attemptSignal) =>
        fetchFn(endpointUrl, {
          ...init,
          signal: attemptSignal,
        }),
    );

    if (!response.ok) {
      return { ok: false, response };
    }

    let parsed: unknown;
    try {
      parsed = await response.json();
    } catch {
      throw new UpstreamClientError({
        message: 'Upstream returned invalid JSON payload',
        status: 502,
        pluginSlug: FIAINVEST_PLUGIN_SLUG,
        upstreamEndpoint: endpointUrl,
        retryable: true,
      });
    }

    return { ok: true, data: parsed as T };
  }

  async function toUpstreamHttpError(
    response: Response,
    endpointUrl: string,
  ): Promise<UpstreamClientError> {
    let rawBody: string | undefined;
    try {
      rawBody = await response.text();
    } catch {
      rawBody = undefined;
    }

    return new UpstreamClientError({
      message: `FIA Invest upstream request failed with HTTP ${String(response.status)}`,
      status: response.status,
      pluginSlug: FIAINVEST_PLUGIN_SLUG,
      upstreamEndpoint: endpointUrl,
      ...(rawBody !== undefined && rawBody.length > 0 ? { sanitizedBody: rawBody } : {}),
    });
  }

  async function performRefresh(
    refreshToken: string,
    callerSignal?: AbortSignal,
  ): Promise<FiaInvestTokens> {
    const endpointUrl = buildRequestUrl(baseOrigin, '/api/auth/token/refresh/');
    const result = await executeJsonRequest<FiaInvestRefreshResponse>(
      'POST',
      endpointUrl,
      null,
      { refresh: refreshToken },
      callerSignal,
    );

    if (!result.ok) {
      throw await toUpstreamHttpError(result.response, endpointUrl);
    }

    const payload = result.data;
    if (
      !isNonEmptyStringRecord(payload) ||
      typeof payload.access !== 'string' ||
      payload.access.length === 0
    ) {
      throw new UpstreamClientError({
        message: 'FIA Invest refresh response missing access token',
        status: 502,
        pluginSlug: FIAINVEST_PLUGIN_SLUG,
        upstreamEndpoint: endpointUrl,
        retryable: false,
      });
    }

    const nextTokens: FiaInvestTokens = {
      access: payload.access,
      refresh:
        typeof payload.refresh === 'string' && payload.refresh.length > 0
          ? payload.refresh
          : refreshToken,
    };

    currentTokens = nextTokens;
    if (options.onTokensRefreshed !== undefined) {
      await options.onTokensRefreshed(nextTokens);
    }
    return nextTokens;
  }

  async function refreshAccessToken(
    refreshToken?: string,
    callerSignal?: AbortSignal,
  ): Promise<FiaInvestTokens> {
    const tokenToUse = refreshToken ?? currentTokens?.refresh;
    if (tokenToUse === undefined || tokenToUse.length === 0) {
      throw new UpstreamClientError({
        message: 'FIA Invest refresh token is not available',
        status: 401,
        pluginSlug: FIAINVEST_PLUGIN_SLUG,
        upstreamEndpoint: buildRequestUrl(baseOrigin, '/api/auth/token/refresh/'),
        retryable: false,
      });
    }

    if (activeRefreshPromise !== null) {
      return activeRefreshPromise;
    }

    activeRefreshPromise = performRefresh(tokenToUse, callerSignal).finally(() => {
      activeRefreshPromise = null;
    });
    return activeRefreshPromise;
  }

  async function login(
    email: string,
    password: string,
    callerSignal?: AbortSignal,
  ): Promise<FiaInvestLoginResponse> {
    const endpointUrl = buildRequestUrl(baseOrigin, '/api/auth/login/');
    const result = await executeJsonRequest<FiaInvestLoginResponse>(
      'POST',
      endpointUrl,
      null,
      { email, password },
      callerSignal,
    );

    if (!result.ok) {
      throw await toUpstreamHttpError(result.response, endpointUrl);
    }

    const payload = result.data;
    if (
      !isNonEmptyStringRecord(payload) ||
      typeof payload.access !== 'string' ||
      typeof payload.refresh !== 'string'
    ) {
      throw new UpstreamClientError({
        message: 'FIA Invest login response missing JWT tokens',
        status: 502,
        pluginSlug: FIAINVEST_PLUGIN_SLUG,
        upstreamEndpoint: endpointUrl,
        retryable: false,
      });
    }

    currentTokens = {
      access: payload.access,
      refresh: payload.refresh,
    };
    authCircuitBreaker?.reset();
    return payload;
  }

  async function authenticatedRequest<T>(
    method: 'GET' | 'POST',
    path: string,
    query: FiaInvestQueryParams | undefined,
    body: unknown,
    callerSignal?: AbortSignal,
  ): Promise<T> {
    const endpointUrl = buildRequestUrl(baseOrigin, path, query);
    authCircuitBreaker?.check(endpointUrl);

    if (currentTokens === null || currentTokens.access.length === 0) {
      throw new UpstreamClientError({
        message: 'FIA Invest access token is not available',
        status: 401,
        pluginSlug: FIAINVEST_PLUGIN_SLUG,
        upstreamEndpoint: endpointUrl,
        retryable: false,
      });
    }

    const firstAttempt = await executeJsonRequest<T>(
      method,
      endpointUrl,
      currentTokens.access,
      body,
      callerSignal,
    );
    if (firstAttempt.ok) {
      return firstAttempt.data;
    }

    if (firstAttempt.response.status === 403) {
      authCircuitBreaker?.trip(403, endpointUrl);
      throw await toUpstreamHttpError(firstAttempt.response, endpointUrl);
    }

    if (firstAttempt.response.status !== 401) {
      throw await toUpstreamHttpError(firstAttempt.response, endpointUrl);
    }

    let refreshed: FiaInvestTokens;
    try {
      refreshed = await refreshAccessToken(currentTokens.refresh, callerSignal);
    } catch (error) {
      if (error instanceof UpstreamClientError && (error.status === 401 || error.status === 403)) {
        authCircuitBreaker?.trip(error.status, endpointUrl);
      }
      throw error;
    }

    const retryAttempt = await executeJsonRequest<T>(
      method,
      endpointUrl,
      refreshed.access,
      body,
      callerSignal,
    );
    if (retryAttempt.ok) {
      return retryAttempt.data;
    }

    if (retryAttempt.response.status === 401 || retryAttempt.response.status === 403) {
      authCircuitBreaker?.trip(retryAttempt.response.status, endpointUrl);
    }
    throw await toUpstreamHttpError(retryAttempt.response, endpointUrl);
  }

  return {
    getTokens: () => (currentTokens ? { ...currentTokens } : null),
    login,
    refreshAccessToken,
    get: <T>(path: string, query?: FiaInvestQueryParams, signal?: AbortSignal) =>
      authenticatedRequest<T>('GET', path, query, undefined, signal),
    post: <T>(path: string, body?: unknown, signal?: AbortSignal) =>
      authenticatedRequest<T>('POST', path, undefined, body, signal),
  };
}
