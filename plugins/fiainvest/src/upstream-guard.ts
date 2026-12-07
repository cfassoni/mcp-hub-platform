import { UpstreamClientError } from '@mcphub/core';

const FIAINVEST_PLUGIN_SLUG = 'fiainvest';
const DEFAULT_FIAINVEST_TIMEOUT_MS = 30_000;
const DEFAULT_RETRY_AFTER_SECONDS = 60;
const MIN_RETRY_AFTER_SECONDS = 1;
const MAX_RETRY_AFTER_SECONDS = 600;
const OUTAGE_FAILURE_THRESHOLD = 3;
const OUTAGE_COOLDOWN_MS = 30_000;
const DEFAULT_AUTH_COOLDOWN_MS = 120_000;

/** Parsed upstream resilience configuration for FIA Invest. */
export interface FiaInvestResilienceConfig {
  readonly maxConcurrency: number;
  readonly minDelayMs: number;
  readonly maxDelayMs: number;
  readonly marketTtlMs: number;
}

/** Zero-secret structured telemetry event emitted by origin guard and auth circuit breaker. */
export type UpstreamTelemetryEventType =
  | 'circuit_short_circuit'
  | 'circuit_open'
  | 'queue_aborted'
  | 'auth_circuit_open'
  | 'auth_circuit_short_circuit';

export interface UpstreamTelemetryEvent {
  readonly type: UpstreamTelemetryEventType;
  readonly timestampMs: number;
  readonly endpointPath: string;
  readonly status?: number;
  readonly cooldownSeconds?: number;
  readonly activeCount?: number;
  readonly queueDepth?: number;
  readonly durationMs?: number;
}

/** Configuration options for {@link createUpstreamOriginGuard}. */
export interface UpstreamOriginGuardOptions {
  readonly maxConcurrency?: number;
  readonly minDelayMs?: number;
  readonly maxDelayMs?: number;
  readonly timeoutMs?: number;
  readonly now?: () => number;
  readonly sleep?: (ms: number) => Promise<void>;
  readonly random?: () => number;
  readonly onTelemetry?: (event: UpstreamTelemetryEvent) => void;
}

/** Request descriptor passed to {@link UpstreamOriginGuard.execute}. */
export interface UpstreamOriginGuardExecuteRequest {
  readonly method?: 'GET' | 'POST';
  readonly endpointUrl: string;
  readonly callerSignal?: AbortSignal;
  readonly timeoutMs?: number;
}

/** Origin-wide concurrency semaphore, jitter pacer, and 429/5xx circuit breaker. */
export interface UpstreamOriginGuard {
  execute(
    request: UpstreamOriginGuardExecuteRequest,
    dispatch: (attemptSignal: AbortSignal) => Promise<Response>,
  ): Promise<Response>;
}

/** Configuration options for {@link createTenantAuthCircuitBreaker}. */
export interface TenantAuthCircuitBreakerOptions {
  readonly cooldownMs?: number;
  readonly now?: () => number;
  readonly onTelemetry?: (event: UpstreamTelemetryEvent) => void;
}

/** Per-tenant 401/403 authentication circuit breaker. */
export interface TenantAuthCircuitBreaker {
  check(endpointUrl: string): void;
  trip(status: 401 | 403, endpointUrl?: string): void;
  reset(): void;
}

function parseBoundedIntegerEnv(
  name: string,
  raw: string | undefined,
  defaultValue: number,
  min: number,
  max: number,
): number {
  if (raw === undefined) {
    return defaultValue;
  }
  if (!/^\d+$/.test(raw)) {
    throw new RangeError(`${name} must be an integer between ${String(min)} and ${String(max)}`);
  }
  const parsed = Number(raw);
  if (parsed < min || parsed > max) {
    throw new RangeError(`${name} must be between ${String(min)} and ${String(max)}`);
  }
  return parsed;
}

function validateBoundedInteger(name: string, value: number, min: number, max: number): number {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new RangeError(`${name} must be an integer between ${String(min)} and ${String(max)}`);
  }
  return value;
}

function validateTimeoutMs(timeoutMs: number): number {
  if (!Number.isFinite(timeoutMs) || timeoutMs < DEFAULT_FIAINVEST_TIMEOUT_MS) {
    throw new RangeError(`timeoutMs must be >= ${String(DEFAULT_FIAINVEST_TIMEOUT_MS)}`);
  }
  return Math.trunc(timeoutMs);
}

/**
 * Parses FIA Invest upstream resilience environment variables using pure Web Standards
 * (without reading `process.env`).
 */
export function parseFiaInvestResilienceEnv(
  env: Readonly<Record<string, string | undefined>> = {},
): FiaInvestResilienceConfig {
  const maxConcurrency = parseBoundedIntegerEnv(
    'FIA_UPSTREAM_MAX_CONCURRENCY',
    env.FIA_UPSTREAM_MAX_CONCURRENCY,
    1,
    1,
    10,
  );
  const minDelayMs = parseBoundedIntegerEnv(
    'FIA_UPSTREAM_MIN_DELAY_MS',
    env.FIA_UPSTREAM_MIN_DELAY_MS,
    150,
    0,
    10_000,
  );
  const maxDelayMs = parseBoundedIntegerEnv(
    'FIA_UPSTREAM_MAX_DELAY_MS',
    env.FIA_UPSTREAM_MAX_DELAY_MS,
    Math.max(400, minDelayMs),
    minDelayMs,
    30_000,
  );
  const marketTtlMs = parseBoundedIntegerEnv(
    'FIA_UPSTREAM_MARKET_TTL_MS',
    env.FIA_UPSTREAM_MARKET_TTL_MS,
    15_000,
    0,
    300_000,
  );

  return {
    maxConcurrency,
    minDelayMs,
    maxDelayMs,
    marketTtlMs,
  };
}

/**
 * Parses an HTTP `Retry-After` header (delta seconds or HTTP-date) and clamps it
 * to `[1, 600]` seconds, falling back to `60` seconds when missing or malformed.
 */
export function parseRetryAfterSeconds(
  headerValue: string | null | undefined,
  nowMs = Date.now(),
): number {
  if (headerValue === null || headerValue === undefined) {
    return DEFAULT_RETRY_AFTER_SECONDS;
  }
  const trimmed = headerValue.trim();
  if (trimmed.length === 0) {
    return DEFAULT_RETRY_AFTER_SECONDS;
  }
  if (/^\d+$/.test(trimmed)) {
    const seconds = Number(trimmed);
    return Math.min(MAX_RETRY_AFTER_SECONDS, Math.max(MIN_RETRY_AFTER_SECONDS, seconds));
  }
  const parsedDateMs = Date.parse(trimmed);
  if (Number.isNaN(parsedDateMs)) {
    return DEFAULT_RETRY_AFTER_SECONDS;
  }
  const deltaSeconds = Math.ceil((parsedDateMs - nowMs) / 1000);
  return Math.min(MAX_RETRY_AFTER_SECONDS, Math.max(MIN_RETRY_AFTER_SECONDS, deltaSeconds));
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

function composeAttemptSignal(timeoutMs: number, callerSignal?: AbortSignal): AbortSignal {
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  if (callerSignal === undefined) {
    return timeoutSignal;
  }
  return AbortSignal.any([callerSignal, timeoutSignal]);
}

/**
 * Creates an origin-wide concurrency semaphore, randomized post-request jitter pacer,
 * and `429`/`5xx` circuit breaker for `https://fiainvest.com`.
 */
export function createUpstreamOriginGuard(
  options: UpstreamOriginGuardOptions = {},
): UpstreamOriginGuard {
  const maxConcurrency = validateBoundedInteger(
    'maxConcurrency',
    options.maxConcurrency ?? 1,
    1,
    10,
  );
  const minDelayMs = validateBoundedInteger('minDelayMs', options.minDelayMs ?? 150, 0, 10_000);
  const maxDelayMs = validateBoundedInteger(
    'maxDelayMs',
    options.maxDelayMs ?? Math.max(400, minDelayMs),
    minDelayMs,
    30_000,
  );
  const defaultTimeoutMs = validateTimeoutMs(options.timeoutMs ?? DEFAULT_FIAINVEST_TIMEOUT_MS);
  const now = options.now ?? Date.now;
  const sleep = options.sleep ?? defaultSleep;
  const random = options.random ?? Math.random;
  const onTelemetry = options.onTelemetry;

  let activeCount = 0;
  let consecutiveServerFailures = 0;
  let rateLimitOpenUntilMs = 0;
  let outageOpenUntilMs = 0;

  interface QueueWaiter {
    readonly resolve: () => void;
    readonly reject: (reason: unknown) => void;
  }
  const queue: QueueWaiter[] = [];

  function emit(event: UpstreamTelemetryEvent): void {
    onTelemetry?.(event);
  }

  function assertCircuitsClosed(
    endpointUrl: string,
    endpointPath: string,
    currentMs: number,
  ): void {
    if (rateLimitOpenUntilMs > currentMs) {
      const cooldownSeconds = Math.max(1, Math.ceil((rateLimitOpenUntilMs - currentMs) / 1000));
      emit({
        type: 'circuit_short_circuit',
        timestampMs: currentMs,
        endpointPath,
        status: 429,
        cooldownSeconds,
        activeCount,
        queueDepth: queue.length,
      });
      throw new UpstreamClientError({
        message: `FIA Invest origin rate-limited; retry after ${String(cooldownSeconds)}s`,
        status: 429,
        pluginSlug: FIAINVEST_PLUGIN_SLUG,
        upstreamEndpoint: endpointUrl,
        retryable: true,
      });
    }

    if (outageOpenUntilMs > currentMs) {
      const cooldownSeconds = Math.max(1, Math.ceil((outageOpenUntilMs - currentMs) / 1000));
      emit({
        type: 'circuit_short_circuit',
        timestampMs: currentMs,
        endpointPath,
        status: 503,
        cooldownSeconds,
        activeCount,
        queueDepth: queue.length,
      });
      throw new UpstreamClientError({
        message: `FIA Invest origin outage circuit open; retry after ${String(cooldownSeconds)}s`,
        status: 503,
        pluginSlug: FIAINVEST_PLUGIN_SLUG,
        upstreamEndpoint: endpointUrl,
        retryable: true,
      });
    }
  }

  function recordServerFailure(endpointPath: string, durationMs: number): void {
    consecutiveServerFailures += 1;
    if (consecutiveServerFailures >= OUTAGE_FAILURE_THRESHOLD) {
      const ts = now();
      outageOpenUntilMs = Math.max(outageOpenUntilMs, ts + OUTAGE_COOLDOWN_MS);
      consecutiveServerFailures = 0;
      emit({
        type: 'circuit_open',
        timestampMs: ts,
        endpointPath,
        status: 503,
        cooldownSeconds: OUTAGE_COOLDOWN_MS / 1000,
        activeCount,
        queueDepth: queue.length,
        durationMs,
      });
    }
  }

  function acquireSlot(
    endpointUrl: string,
    endpointPath: string,
    callerSignal?: AbortSignal,
  ): Promise<void> {
    if (activeCount < maxConcurrency) {
      activeCount += 1;
      return Promise.resolve();
    }

    return new Promise<void>((resolve, reject) => {
      const waiter: QueueWaiter = {
        resolve: () => {
          callerSignal?.removeEventListener('abort', onAbort);
          resolve();
        },
        reject,
      };

      function onAbort(): void {
        const index = queue.indexOf(waiter);
        if (index !== -1) {
          queue.splice(index, 1);
        }
        emit({
          type: 'queue_aborted',
          timestampMs: now(),
          endpointPath,
          activeCount,
          queueDepth: queue.length,
        });
        reject(
          new UpstreamClientError({
            message: 'Upstream request aborted while queued',
            status: 499,
            pluginSlug: FIAINVEST_PLUGIN_SLUG,
            upstreamEndpoint: endpointUrl,
            retryable: false,
          }),
        );
      }

      callerSignal?.addEventListener('abort', onAbort, { once: true });
      queue.push(waiter);
    });
  }

  function releaseSlot(): void {
    const nextWaiter = queue.shift();
    if (nextWaiter !== undefined) {
      nextWaiter.resolve();
      return;
    }
    activeCount -= 1;
  }

  async function execute(
    request: UpstreamOriginGuardExecuteRequest,
    dispatch: (attemptSignal: AbortSignal) => Promise<Response>,
  ): Promise<Response> {
    const { endpointUrl, callerSignal } = request;
    const endpointPath = new URL(endpointUrl).pathname;

    assertCircuitsClosed(endpointUrl, endpointPath, now());

    if (callerSignal?.aborted) {
      throw new UpstreamClientError({
        message: 'Upstream request aborted by caller',
        status: 499,
        pluginSlug: FIAINVEST_PLUGIN_SLUG,
        upstreamEndpoint: endpointUrl,
        retryable: false,
      });
    }

    await acquireSlot(endpointUrl, endpointPath, callerSignal);

    let dispatched = false;
    try {
      assertCircuitsClosed(endpointUrl, endpointPath, now());

      const effectiveTimeoutMs =
        request.timeoutMs !== undefined ? validateTimeoutMs(request.timeoutMs) : defaultTimeoutMs;
      const attemptSignal = composeAttemptSignal(effectiveTimeoutMs, callerSignal);

      dispatched = true;
      const startedMs = now();
      let response: Response;
      try {
        response = await dispatch(attemptSignal);
      } catch {
        const durationMs = now() - startedMs;
        if (callerSignal?.aborted) {
          throw new UpstreamClientError({
            message: 'Upstream request aborted by caller',
            status: 499,
            pluginSlug: FIAINVEST_PLUGIN_SLUG,
            upstreamEndpoint: endpointUrl,
            retryable: false,
          });
        }
        recordServerFailure(endpointPath, durationMs);
        throw new UpstreamClientError({
          message: 'Upstream request timed out or failed',
          status: 504,
          pluginSlug: FIAINVEST_PLUGIN_SLUG,
          upstreamEndpoint: endpointUrl,
          retryable: true,
        });
      }

      const durationMs = now() - startedMs;
      if (response.status === 429) {
        consecutiveServerFailures = 0;
        const ts = now();
        const cooldownSeconds = parseRetryAfterSeconds(response.headers.get('retry-after'), ts);
        rateLimitOpenUntilMs = Math.max(rateLimitOpenUntilMs, ts + cooldownSeconds * 1000);
        emit({
          type: 'circuit_open',
          timestampMs: ts,
          endpointPath,
          status: 429,
          cooldownSeconds,
          activeCount,
          queueDepth: queue.length,
          durationMs,
        });
        return response;
      }

      if (response.status >= 500) {
        recordServerFailure(endpointPath, durationMs);
        return response;
      }

      consecutiveServerFailures = 0;
      return response;
    } finally {
      if (dispatched) {
        const span = maxDelayMs - minDelayMs + 1;
        const delayMs = minDelayMs + Math.floor(random() * span);
        if (delayMs > 0) {
          await sleep(delayMs);
        }
      }
      releaseSlot();
    }
  }

  return { execute };
}

/**
 * Creates a per-tenant `401`/`403` authentication circuit breaker (`120s` default cooldown).
 */
export function createTenantAuthCircuitBreaker(
  options: TenantAuthCircuitBreakerOptions = {},
): TenantAuthCircuitBreaker {
  const cooldownMs = options.cooldownMs ?? DEFAULT_AUTH_COOLDOWN_MS;
  const now = options.now ?? Date.now;
  const onTelemetry = options.onTelemetry;

  let openUntilMs = 0;
  let lastStatus: 401 | 403 = 401;

  function check(endpointUrl: string): void {
    const currentMs = now();
    if (openUntilMs > currentMs) {
      const cooldownSeconds = Math.max(1, Math.ceil((openUntilMs - currentMs) / 1000));
      onTelemetry?.({
        type: 'auth_circuit_short_circuit',
        timestampMs: currentMs,
        endpointPath: new URL(endpointUrl).pathname,
        status: lastStatus,
        cooldownSeconds,
      });
      throw new UpstreamClientError({
        message: `FIA Invest tenant auth circuit open (${String(lastStatus)}); retry after ${String(cooldownSeconds)}s`,
        status: lastStatus,
        pluginSlug: FIAINVEST_PLUGIN_SLUG,
        upstreamEndpoint: endpointUrl,
        retryable: false,
      });
    }
  }

  function trip(status: 401 | 403, endpointUrl = 'https://fiainvest.com/'): void {
    const currentMs = now();
    lastStatus = status;
    openUntilMs = currentMs + cooldownMs;
    onTelemetry?.({
      type: 'auth_circuit_open',
      timestampMs: currentMs,
      endpointPath: new URL(endpointUrl).pathname,
      status,
      cooldownSeconds: Math.max(1, Math.ceil(cooldownMs / 1000)),
    });
  }

  function reset(): void {
    openUntilMs = 0;
  }

  return { check, trip, reset };
}
