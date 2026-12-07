import { UpstreamClientError } from '@mcphub/core';

const FIAINVEST_PLUGIN_SLUG = 'fiainvest';

/** Default maximum number of cached upstream responses retained per tenant. */
export const DEFAULT_CACHE_MAX_ENTRIES = 200;

/** Default cache TTL in milliseconds for market-price sensitive endpoints (15 seconds). */
export const DEFAULT_MARKET_TTL_MS = 15_000;

/** Cache TTL in milliseconds for low-volatility / historical endpoints (5 minutes). */
export const LOW_VOLATILITY_TTL_MS = 300_000;

/** Cache TTL in milliseconds for account / wallet state endpoints (45 seconds). */
export const ACCOUNT_STATE_TTL_MS = 45_000;

const STRATEGY_BUILDER_PATH = '/api/options_income/option_strategy_builder/';
const MONITOR_BUILDER_PATH = '/api/options_income/options_monitor_builder/';

const LOW_VOLATILITY_PATHS = new Set<string>([
  '/api/plurii_ia/ranking_ia_sharpe/',
  '/api/plurii_ia/clusters/',
  '/api/plurii_ia/ai_ranking_purchase_list/',
  '/api/pnl/account_monthly/',
  '/api/pnl/account_yearly/',
  '/api/pnl/account_monthly_income/',
  '/api/wallet/position_events/',
  '/api/wallet/stock_operations/',
  '/api/wallet/wallets/simplified_list/',
  '/api/options_income/option_expiration_dates/',
  '/api/resources/calendar/',
  '/api/user/personalization_parameters/',
]);

const ACCOUNT_STATE_PATHS = new Set<string>([
  '/api/wallet/wallet_allocations/',
  '/api/allocation/external-wallets/',
  '/api/user/accounts/',
  '/api/wallet/current_positions/',
  '/api/wallet/account_open_options_positions/',
  '/api/wallet/account_options_exercise/',
  '/api/user/communications/',
  '/api/pnl/pnl_chart_data/',
  '/api/pnl/monthly_income_chart_data/',
  '/api/pnl/account_daily/',
  '/api/pnl/account_proportional_income/',
  '/api/wallet/wallets/day_partial_result/',
  '/api/pnl/account_cashflow/',
  '/api/pnl/account_delta_history/',
]);

const ACCOUNT_STATE_PATTERNS: readonly RegExp[] = [
  /^\/api\/user\/accounts\/[^/]+\/wallet_targets\/$/,
  /^\/api\/wallet\/wallets\/[^/]+\/$/,
  /^\/api\/wallet\/hierarchical_positions\/[^/]+\/$/,
  /^\/api\/wallet\/wallets\/[^/]+\/(?:actions|financial_delta|get_wallet_non_option_tickers|put_honoring_capital_distribution)\/$/,
];

/** Query parameter map accepted by cache key builders. */
export type CacheQueryParams = Readonly<Record<string, string | number | boolean | undefined>>;

/** Options for {@link createLruTtlCache}. */
export interface LruTtlCacheOptions {
  readonly maxEntries?: number;
  readonly now?: () => number;
}

/** Bounded LRU + TTL cache storing deep-cloned HTTP 200 OK payloads. */
export interface LruTtlCache {
  get<T>(key: string): T | undefined;
  set<T>(key: string, value: T, ttlMs: number): void;
  clear(): void;
  size(): number;
}

/** Per-tenant in-flight request coalescer with caller-signal abort isolation. */
export interface InFlightCoalescer {
  run<T>(
    key: string | null,
    endpointUrl: string,
    callerSignal: AbortSignal | undefined,
    execute: () => Promise<T>,
  ): Promise<T>;
}

interface CacheEntry {
  readonly value: unknown;
  readonly expiresAtMs: number;
}

function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function normalizeCachePath(path: string): {
  readonly pathname: string;
  readonly searchParams: URLSearchParams;
} {
  const cleaned = path.trim().replace(/^\/+/, '/');
  const url = new URL(cleaned, 'https://cache.invalid');
  return {
    pathname: url.pathname.replace(/\/{2,}/g, '/'),
    searchParams: url.searchParams,
  };
}

function isAuthPath(pathname: string): boolean {
  return pathname === '/api/auth' || pathname.startsWith('/api/auth/');
}

function canonicalizeJson(value: unknown): string {
  if (value === undefined) {
    return 'null';
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(',')}]`;
  }
  if (typeof value === 'object' && value !== null) {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, val]) => val !== undefined)
      .sort(([keyA], [keyB]) => compareStrings(keyA, keyB));
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalizeJson(v)}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

/**
 * Awaits a shared promise while isolating a single caller's `AbortSignal` so
 * aborting one caller rejects only that caller with `UpstreamClientError(499)`.
 */
export function awaitWithCallerSignal<T>(
  promise: Promise<T>,
  endpointUrl: string,
  callerSignal?: AbortSignal,
  abortMessage = 'FIA Invest request aborted by caller',
): Promise<T> {
  if (callerSignal === undefined) {
    return promise;
  }

  return new Promise<T>((resolve, reject) => {
    function onAbort(): void {
      reject(
        new UpstreamClientError({
          message: abortMessage,
          status: 499,
          pluginSlug: FIAINVEST_PLUGIN_SLUG,
          upstreamEndpoint: endpointUrl,
          retryable: false,
        }),
      );
    }

    callerSignal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      (value) => {
        callerSignal.removeEventListener('abort', onAbort);
        resolve(value);
      },
      (error: unknown) => {
        callerSignal.removeEventListener('abort', onAbort);
        reject(error);
      },
    );
  });
}

/**
 * Builds a canonical cache/coalescing key for `GET` requests and the read-only
 * `POST /api/options_income/option_strategy_builder/` simulation endpoint.
 * Returns `null` for `/api/auth/*` and all other `POST` paths.
 */
export function buildRequestCacheKey(
  method: 'GET' | 'POST',
  path: string,
  query?: CacheQueryParams,
  body?: unknown,
): string | null {
  const { pathname, searchParams } = normalizeCachePath(path);
  if (isAuthPath(pathname)) {
    return null;
  }

  if (method === 'POST') {
    if (pathname !== STRATEGY_BUILDER_PATH) {
      return null;
    }
    return `POST:${STRATEGY_BUILDER_PATH}:${canonicalizeJson(body)}`;
  }

  const pairs: Array<readonly [string, string]> = [];
  for (const [k, v] of searchParams.entries()) {
    pairs.push([k, v]);
  }
  if (query !== undefined) {
    for (const [k, v] of Object.entries(query)) {
      if (v !== undefined) {
        pairs.push([k, String(v)]);
      }
    }
  }

  pairs.sort((a, b) => {
    const keyCmp = compareStrings(a[0], b[0]);
    return keyCmp !== 0 ? keyCmp : compareStrings(a[1], b[1]);
  });

  const sortedParams = new URLSearchParams();
  for (const [k, v] of pairs) {
    sortedParams.append(k, v);
  }
  return `GET:${pathname}?${sortedParams.toString()}`;
}

/**
 * Resolves the endpoint-tiered cache TTL in milliseconds (`300s`, `45s`,
 * `marketTtlMs`, or `0` for bypass).
 */
export function resolveEndpointTtlMs(
  method: 'GET' | 'POST',
  path: string,
  marketTtlMs = DEFAULT_MARKET_TTL_MS,
): number {
  const { pathname } = normalizeCachePath(path);
  if (isAuthPath(pathname)) {
    return 0;
  }

  const normalizedMarketTtlMs = Math.max(0, Math.trunc(marketTtlMs));
  if (method === 'POST') {
    return pathname === STRATEGY_BUILDER_PATH ? normalizedMarketTtlMs : 0;
  }

  if (pathname === MONITOR_BUILDER_PATH) {
    return normalizedMarketTtlMs;
  }
  if (LOW_VOLATILITY_PATHS.has(pathname)) {
    return LOW_VOLATILITY_TTL_MS;
  }
  if (
    ACCOUNT_STATE_PATHS.has(pathname) ||
    ACCOUNT_STATE_PATTERNS.some((pattern) => pattern.test(pathname))
  ) {
    return ACCOUNT_STATE_TTL_MS;
  }
  return 0;
}

/**
 * Creates a bounded pure Web-Standards LRU + TTL cache returning `structuredClone`
 * copies on every read and write.
 */
export function createLruTtlCache(options: LruTtlCacheOptions = {}): LruTtlCache {
  const maxEntries = Math.max(1, Math.trunc(options.maxEntries ?? DEFAULT_CACHE_MAX_ENTRIES));
  const now = options.now ?? Date.now;
  const entries = new Map<string, CacheEntry>();

  return {
    get<T>(key: string): T | undefined {
      const entry = entries.get(key);
      if (entry === undefined) {
        return undefined;
      }
      if (now() >= entry.expiresAtMs) {
        entries.delete(key);
        return undefined;
      }
      entries.delete(key);
      entries.set(key, entry);
      return structuredClone(entry.value) as T;
    },

    set<T>(key: string, value: T, ttlMs: number): void {
      if (ttlMs <= 0) {
        return;
      }
      if (entries.has(key)) {
        entries.delete(key);
      }
      while (entries.size >= maxEntries) {
        const oldestKey = entries.keys().next().value;
        if (oldestKey !== undefined) {
          entries.delete(oldestKey);
        }
      }
      entries.set(key, {
        value: structuredClone(value),
        expiresAtMs: now() + ttlMs,
      });
    },

    clear(): void {
      entries.clear();
    },

    size(): number {
      return entries.size;
    },
  };
}

/**
 * Creates a per-tenant in-flight request coalescer sharing one upstream promise
 * across identical concurrent callers with caller-signal abort isolation.
 */
export function createInFlightCoalescer(): InFlightCoalescer {
  const inFlight = new Map<string, Promise<unknown>>();

  return {
    async run<T>(
      key: string | null,
      endpointUrl: string,
      callerSignal: AbortSignal | undefined,
      execute: () => Promise<T>,
    ): Promise<T> {
      if (callerSignal?.aborted) {
        throw new UpstreamClientError({
          message: 'FIA Invest request aborted by caller',
          status: 499,
          pluginSlug: FIAINVEST_PLUGIN_SLUG,
          upstreamEndpoint: endpointUrl,
          retryable: false,
        });
      }

      if (key === null) {
        return execute();
      }

      let flight = inFlight.get(key) as Promise<T> | undefined;
      if (flight === undefined) {
        flight = execute().finally(() => {
          inFlight.delete(key);
        });
        inFlight.set(key, flight);
      }

      const result = await awaitWithCallerSignal(flight, endpointUrl, callerSignal);
      return structuredClone(result);
    },
  };
}
