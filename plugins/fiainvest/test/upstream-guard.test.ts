/// <reference types="node" />
import { UpstreamClientError } from '@mcphub/core';
import { describe, expect, it, vi } from 'vitest';
import {
  createTenantAuthCircuitBreaker,
  createUpstreamOriginGuard,
  parseFiaInvestResilienceEnv,
  parseRetryAfterSeconds,
  type UpstreamTelemetryEvent,
} from '../src/upstream-guard.js';

function createDeferred<T = void>(): {
  promise: Promise<T>;
  resolve: (value: T) => void;
  reject: (reason?: unknown) => void;
} {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe('TSK-08.2 parseFiaInvestResilienceEnv', () => {
  it('returns canonical defaults when env is empty or undefined', () => {
    expect(parseFiaInvestResilienceEnv()).toEqual({
      maxConcurrency: 1,
      minDelayMs: 150,
      maxDelayMs: 400,
      marketTtlMs: 15_000,
    });

    expect(parseFiaInvestResilienceEnv({})).toEqual({
      maxConcurrency: 1,
      minDelayMs: 150,
      maxDelayMs: 400,
      marketTtlMs: 15_000,
    });
  });

  it('defaults maxDelayMs to Math.max(400, minDelayMs) when minDelayMs > 400', () => {
    expect(
      parseFiaInvestResilienceEnv({
        FIA_UPSTREAM_MIN_DELAY_MS: '650',
      }),
    ).toEqual({
      maxConcurrency: 1,
      minDelayMs: 650,
      maxDelayMs: 650,
      marketTtlMs: 15_000,
    });
  });

  it('accepts valid integer overrides within bounds', () => {
    expect(
      parseFiaInvestResilienceEnv({
        FIA_UPSTREAM_MAX_CONCURRENCY: '10',
        FIA_UPSTREAM_MIN_DELAY_MS: '0',
        FIA_UPSTREAM_MAX_DELAY_MS: '30000',
        FIA_UPSTREAM_MARKET_TTL_MS: '0',
      }),
    ).toEqual({
      maxConcurrency: 10,
      minDelayMs: 0,
      maxDelayMs: 30_000,
      marketTtlMs: 0,
    });

    expect(
      parseFiaInvestResilienceEnv({
        FIA_UPSTREAM_MAX_CONCURRENCY: '2',
        FIA_UPSTREAM_MIN_DELAY_MS: '10000',
        FIA_UPSTREAM_MAX_DELAY_MS: '10000',
        FIA_UPSTREAM_MARKET_TTL_MS: '300000',
      }),
    ).toEqual({
      maxConcurrency: 2,
      minDelayMs: 10_000,
      maxDelayMs: 10_000,
      marketTtlMs: 300_000,
    });
  });

  it('throws RangeError on non-integer, negative, or out-of-bounds values', () => {
    expect(() => parseFiaInvestResilienceEnv({ FIA_UPSTREAM_MAX_CONCURRENCY: '0' })).toThrowError(
      RangeError,
    );
    expect(() => parseFiaInvestResilienceEnv({ FIA_UPSTREAM_MAX_CONCURRENCY: '11' })).toThrowError(
      RangeError,
    );
    expect(() => parseFiaInvestResilienceEnv({ FIA_UPSTREAM_MAX_CONCURRENCY: '1.5' })).toThrowError(
      RangeError,
    );
    expect(() => parseFiaInvestResilienceEnv({ FIA_UPSTREAM_MAX_CONCURRENCY: 'abc' })).toThrowError(
      RangeError,
    );

    expect(() => parseFiaInvestResilienceEnv({ FIA_UPSTREAM_MIN_DELAY_MS: '-1' })).toThrowError(
      RangeError,
    );
    expect(() => parseFiaInvestResilienceEnv({ FIA_UPSTREAM_MIN_DELAY_MS: '10001' })).toThrowError(
      RangeError,
    );
    expect(() => parseFiaInvestResilienceEnv({ FIA_UPSTREAM_MIN_DELAY_MS: '12.5' })).toThrowError(
      RangeError,
    );

    expect(() => parseFiaInvestResilienceEnv({ FIA_UPSTREAM_MAX_DELAY_MS: '30001' })).toThrowError(
      RangeError,
    );
    expect(() =>
      parseFiaInvestResilienceEnv({
        FIA_UPSTREAM_MIN_DELAY_MS: '200',
        FIA_UPSTREAM_MAX_DELAY_MS: '199',
      }),
    ).toThrowError(RangeError);

    expect(() => parseFiaInvestResilienceEnv({ FIA_UPSTREAM_MARKET_TTL_MS: '-1' })).toThrowError(
      RangeError,
    );
    expect(() =>
      parseFiaInvestResilienceEnv({ FIA_UPSTREAM_MARKET_TTL_MS: '300001' }),
    ).toThrowError(RangeError);
    expect(() =>
      parseFiaInvestResilienceEnv({ FIA_UPSTREAM_MARKET_TTL_MS: 'not-a-number' }),
    ).toThrowError(RangeError);
  });
});

describe('TSK-08.2 parseRetryAfterSeconds', () => {
  const nowMs = Date.parse('2026-12-07T12:00:00.000Z');

  it('returns 60 when header is missing or malformed', () => {
    expect(parseRetryAfterSeconds(null, nowMs)).toBe(60);
    expect(parseRetryAfterSeconds(undefined, nowMs)).toBe(60);
    expect(parseRetryAfterSeconds('', nowMs)).toBe(60);
    expect(parseRetryAfterSeconds('not-a-valid-header', nowMs)).toBe(60);
    expect(parseRetryAfterSeconds('-15', nowMs)).toBe(60);
  });

  it('parses delta seconds and clamps to 1..600', () => {
    expect(parseRetryAfterSeconds('0', nowMs)).toBe(1);
    expect(parseRetryAfterSeconds('45', nowMs)).toBe(45);
    expect(parseRetryAfterSeconds('1200', nowMs)).toBe(600);
  });

  it('parses HTTP-date delta and clamps to 1..600', () => {
    expect(parseRetryAfterSeconds('Mon, 07 Dec 2026 12:02:00 GMT', nowMs)).toBe(120);
    expect(parseRetryAfterSeconds('Mon, 07 Dec 2026 11:59:00 GMT', nowMs)).toBe(1);
    expect(parseRetryAfterSeconds('Mon, 07 Dec 2026 12:30:00 GMT', nowMs)).toBe(600);
  });
});

describe('TSK-08.2 createUpstreamOriginGuard', () => {
  it('rejects out-of-bounds options with RangeError', () => {
    expect(() => createUpstreamOriginGuard({ maxConcurrency: 0 })).toThrowError(RangeError);
    expect(() => createUpstreamOriginGuard({ maxConcurrency: 11 })).toThrowError(RangeError);
    expect(() => createUpstreamOriginGuard({ minDelayMs: -1 })).toThrowError(RangeError);
    expect(() => createUpstreamOriginGuard({ minDelayMs: 200, maxDelayMs: 199 })).toThrowError(
      RangeError,
    );
    expect(() => createUpstreamOriginGuard({ timeoutMs: 29_999 })).toThrowError(RangeError);
    expect(() => createUpstreamOriginGuard({ timeoutMs: Number.NaN })).toThrowError(RangeError);
  });

  it('serializes 3 concurrent dispatches when maxConcurrency=1 and allows 2 when maxConcurrency=2', async () => {
    let activeCount = 0;
    let maxObserved = 0;
    const gates = [
      createDeferred<Response>(),
      createDeferred<Response>(),
      createDeferred<Response>(),
    ];
    let callIndex = 0;

    const guard1 = createUpstreamOriginGuard({
      maxConcurrency: 1,
      minDelayMs: 0,
      maxDelayMs: 0,
      sleep: async () => {},
    });

    const p1 = guard1.execute(
      { method: 'GET', endpointUrl: 'https://fiainvest.com/api/a/' },
      async () => {
        const gate = gates[callIndex++]!;
        activeCount += 1;
        maxObserved = Math.max(maxObserved, activeCount);
        const res = await gate.promise;
        activeCount -= 1;
        return res;
      },
    );
    const p2 = guard1.execute(
      { method: 'GET', endpointUrl: 'https://fiainvest.com/api/b/' },
      async () => {
        const gate = gates[callIndex++]!;
        activeCount += 1;
        maxObserved = Math.max(maxObserved, activeCount);
        const res = await gate.promise;
        activeCount -= 1;
        return res;
      },
    );
    const p3 = guard1.execute(
      { method: 'GET', endpointUrl: 'https://fiainvest.com/api/c/' },
      async () => {
        const gate = gates[callIndex++]!;
        activeCount += 1;
        maxObserved = Math.max(maxObserved, activeCount);
        const res = await gate.promise;
        activeCount -= 1;
        return res;
      },
    );

    await Promise.resolve();
    expect(activeCount).toBe(1);
    expect(callIndex).toBe(1);

    gates[0]!.resolve(new Response('{}', { status: 200 }));
    await p1;
    await Promise.resolve();
    expect(activeCount).toBe(1);
    expect(callIndex).toBe(2);

    gates[1]!.resolve(new Response('{}', { status: 200 }));
    await p2;
    await Promise.resolve();
    expect(activeCount).toBe(1);
    expect(callIndex).toBe(3);

    gates[2]!.resolve(new Response('{}', { status: 200 }));
    await p3;
    expect(maxObserved).toBe(1);

    // maxConcurrency=2 allows 2 concurrent dispatches while queuing the 3rd
    activeCount = 0;
    maxObserved = 0;
    callIndex = 0;
    const gates2 = [
      createDeferred<Response>(),
      createDeferred<Response>(),
      createDeferred<Response>(),
    ];
    const guard2 = createUpstreamOriginGuard({
      maxConcurrency: 2,
      minDelayMs: 0,
      maxDelayMs: 0,
      sleep: async () => {},
    });

    const q1 = guard2.execute(
      { method: 'GET', endpointUrl: 'https://fiainvest.com/api/1/' },
      async () => {
        const gate = gates2[callIndex++]!;
        activeCount += 1;
        maxObserved = Math.max(maxObserved, activeCount);
        const res = await gate.promise;
        activeCount -= 1;
        return res;
      },
    );
    const q2 = guard2.execute(
      { method: 'GET', endpointUrl: 'https://fiainvest.com/api/2/' },
      async () => {
        const gate = gates2[callIndex++]!;
        activeCount += 1;
        maxObserved = Math.max(maxObserved, activeCount);
        const res = await gate.promise;
        activeCount -= 1;
        return res;
      },
    );
    const q3 = guard2.execute(
      { method: 'GET', endpointUrl: 'https://fiainvest.com/api/3/' },
      async () => {
        const gate = gates2[callIndex++]!;
        activeCount += 1;
        maxObserved = Math.max(maxObserved, activeCount);
        const res = await gate.promise;
        activeCount -= 1;
        return res;
      },
    );

    await Promise.resolve();
    expect(activeCount).toBe(2);
    expect(callIndex).toBe(2);

    gates2[0]!.resolve(new Response('{}', { status: 200 }));
    gates2[1]!.resolve(new Response('{}', { status: 200 }));
    await Promise.all([q1, q2]);
    await Promise.resolve();
    expect(callIndex).toBe(3);

    gates2[2]!.resolve(new Response('{}', { status: 200 }));
    await q3;
    expect(maxObserved).toBe(2);
  });

  it('applies randomized post-request jitter before releasing semaphore slot', async () => {
    const events: string[] = [];
    const sleepGate = createDeferred<void>();
    const sleep = vi.fn(async (ms: number) => {
      events.push(`sleep:${String(ms)}`);
      await sleepGate.promise;
    });

    const guard = createUpstreamOriginGuard({
      maxConcurrency: 1,
      minDelayMs: 150,
      maxDelayMs: 400,
      random: () => 0.5,
      sleep,
    });

    const first = guard.execute(
      { method: 'GET', endpointUrl: 'https://fiainvest.com/api/first/' },
      async () => {
        events.push('dispatch:first');
        return new Response('{}', { status: 200 });
      },
    );
    const second = guard.execute(
      { method: 'GET', endpointUrl: 'https://fiainvest.com/api/second/' },
      async () => {
        events.push('dispatch:second');
        return new Response('{}', { status: 200 });
      },
    );

    await Promise.resolve();
    await Promise.resolve();
    // First dispatch completed, sleep started, second dispatch MUST NOT start yet
    expect(events).toEqual(['dispatch:first', 'sleep:275']);

    sleepGate.resolve();
    await Promise.all([first, second]);
    expect(events).toEqual(['dispatch:first', 'sleep:275', 'dispatch:second', 'sleep:275']);
  });

  it('aborts pre-aborted and queued callers with UpstreamClientError(499) without consuming a slot or calling dispatch', async () => {
    const firstGate = createDeferred<Response>();
    const dispatchFirst = vi.fn(async () => firstGate.promise);
    const dispatchPreAborted = vi.fn(async () => new Response('{}', { status: 200 }));
    const dispatchQueued = vi.fn(async () => new Response('{}', { status: 200 }));
    const dispatchThird = vi.fn(async () => new Response('{}', { status: 200 }));

    const guard = createUpstreamOriginGuard({
      maxConcurrency: 1,
      minDelayMs: 0,
      maxDelayMs: 0,
      sleep: async () => {},
    });

    const preAborted = new AbortController();
    preAborted.abort();
    await expect(
      guard.execute(
        {
          method: 'GET',
          endpointUrl: 'https://fiainvest.com/api/pre/',
          callerSignal: preAborted.signal,
        },
        dispatchPreAborted,
      ),
    ).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 499,
      retryable: false,
    });
    expect(dispatchPreAborted).not.toHaveBeenCalled();

    // Occupy the single slot
    const p1 = guard.execute(
      { method: 'GET', endpointUrl: 'https://fiainvest.com/api/1/' },
      dispatchFirst,
    );

    const queuedController = new AbortController();
    const pQueued = guard.execute(
      {
        method: 'GET',
        endpointUrl: 'https://fiainvest.com/api/queued/',
        callerSignal: queuedController.signal,
      },
      dispatchQueued,
    );

    const pThird = guard.execute(
      { method: 'GET', endpointUrl: 'https://fiainvest.com/api/3/' },
      dispatchThird,
    );

    queuedController.abort();
    await expect(pQueued).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 499,
      retryable: false,
    });
    expect(dispatchQueued).not.toHaveBeenCalled();

    firstGate.resolve(new Response('{}', { status: 200 }));
    await Promise.all([p1, pThird]);
    expect(dispatchFirst).toHaveBeenCalledTimes(1);
    expect(dispatchThird).toHaveBeenCalledTimes(1);
  });

  it('trips 429 origin circuit for Retry-After (or 60s fallback) and short-circuits subsequent calls without acquiring a slot', async () => {
    let nowMs = 1_000_000;
    const telemetry: UpstreamTelemetryEvent[] = [];
    const sleep = vi.fn(async () => {});

    const guard = createUpstreamOriginGuard({
      maxConcurrency: 1,
      minDelayMs: 0,
      maxDelayMs: 0,
      now: () => nowMs,
      sleep,
      onTelemetry: (event) => telemetry.push(event),
    });

    const dispatch429 = vi.fn(
      async () =>
        new Response(JSON.stringify({ detail: 'throttled' }), {
          status: 429,
          headers: { 'retry-after': '12' },
        }),
    );

    // First call triggers the 429 circuit
    await guard
      .execute(
        {
          method: 'GET',
          endpointUrl: 'https://fiainvest.com/api/wallet/wallets/?token=secret-jwt',
        },
        dispatch429,
      )
      .catch(() => undefined);
    expect(dispatch429).toHaveBeenCalledTimes(1);

    // Subsequent call within 12s short-circuits without calling dispatch
    const skippedDispatch = vi.fn(async () => new Response('{}', { status: 200 }));
    await expect(
      guard.execute(
        { method: 'GET', endpointUrl: 'https://fiainvest.com/api/user/accounts/' },
        skippedDispatch,
      ),
    ).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 429,
      retryable: true,
    });
    expect(skippedDispatch).not.toHaveBeenCalled();

    // Advance past 12s cooldown -> circuit closes and allows dispatch
    nowMs += 12_001;
    const res = await guard.execute(
      { method: 'GET', endpointUrl: 'https://fiainvest.com/api/user/accounts/' },
      skippedDispatch,
    );
    expect(res.status).toBe(200);
    expect(skippedDispatch).toHaveBeenCalledTimes(1);

    // Verify 60s fallback when Retry-After header is absent
    const dispatchNoHeader429 = vi.fn(
      async () => new Response(JSON.stringify({ detail: 'throttled' }), { status: 429 }),
    );
    await guard
      .execute(
        { method: 'GET', endpointUrl: 'https://fiainvest.com/api/user/accounts/' },
        dispatchNoHeader429,
      )
      .catch(() => undefined);

    nowMs += 59_000;
    await expect(
      guard.execute(
        { method: 'GET', endpointUrl: 'https://fiainvest.com/api/user/accounts/' },
        skippedDispatch,
      ),
    ).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 429,
      retryable: true,
    });

    nowMs += 1_001;
    const recovered = await guard.execute(
      { method: 'GET', endpointUrl: 'https://fiainvest.com/api/user/accounts/' },
      skippedDispatch,
    );
    expect(recovered.status).toBe(200);

    // Telemetry must normalize endpointPath without query strings/tokens
    const circuitEvents = telemetry.filter((e) => e.endpointPath !== undefined);
    expect(circuitEvents.length).toBeGreaterThan(0);
    for (const event of circuitEvents) {
      expect(event.endpointPath).not.toContain('?');
      expect(event.endpointPath).not.toContain('secret-jwt');
    }
  });

  it('trips 30s outage circuit after 3 consecutive 5xx/timeouts, resets on non-5xx, and ignores callerSignal 499 aborts', async () => {
    let nowMs = 2_000_000;
    const guard = createUpstreamOriginGuard({
      maxConcurrency: 1,
      minDelayMs: 0,
      maxDelayMs: 0,
      now: () => nowMs,
      sleep: async () => {},
    });

    // 2 consecutive 5xx followed by a 200 resets the counter
    await guard.execute(
      { method: 'GET', endpointUrl: 'https://fiainvest.com/api/a/' },
      async () => new Response('err', { status: 502 }),
    );
    await guard.execute(
      { method: 'GET', endpointUrl: 'https://fiainvest.com/api/a/' },
      async () => new Response('err', { status: 500 }),
    );
    await guard.execute(
      { method: 'GET', endpointUrl: 'https://fiainvest.com/api/a/' },
      async () => new Response('{}', { status: 200 }),
    );

    // callerSignal abort during fetch maps to 499 and does NOT increment 5xx counter
    const abortCtrl = new AbortController();
    await expect(
      guard.execute(
        {
          method: 'GET',
          endpointUrl: 'https://fiainvest.com/api/abort/',
          callerSignal: abortCtrl.signal,
        },
        async () => {
          abortCtrl.abort();
          throw new DOMException('Aborted', 'AbortError');
        },
      ),
    ).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 499,
      retryable: false,
    });

    // Now 3 consecutive 5xx/timeout errors trip the 30s outage circuit
    await guard.execute(
      { method: 'GET', endpointUrl: 'https://fiainvest.com/api/b/' },
      async () => new Response('err', { status: 503 }),
    );
    await expect(
      guard.execute({ method: 'GET', endpointUrl: 'https://fiainvest.com/api/b/' }, async () => {
        throw new DOMException('Timeout', 'TimeoutError');
      }),
    ).rejects.toBeInstanceOf(UpstreamClientError);
    await guard.execute(
      { method: 'GET', endpointUrl: 'https://fiainvest.com/api/b/' },
      async () => new Response('err', { status: 504 }),
    );

    // Circuit is now open for 30s -> fail-fast 503 without calling dispatch
    const blockedDispatch = vi.fn(async () => new Response('{}', { status: 200 }));
    await expect(
      guard.execute(
        { method: 'GET', endpointUrl: 'https://fiainvest.com/api/c/' },
        blockedDispatch,
      ),
    ).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 503,
      retryable: true,
    });
    expect(blockedDispatch).not.toHaveBeenCalled();

    // Advance past 30s -> circuit closes
    nowMs += 30_001;
    const okRes = await guard.execute(
      { method: 'GET', endpointUrl: 'https://fiainvest.com/api/c/' },
      blockedDispatch,
    );
    expect(okRes.status).toBe(200);
    expect(blockedDispatch).toHaveBeenCalledTimes(1);
  });
});

describe('TSK-08.2 createTenantAuthCircuitBreaker', () => {
  it('trips 120s cooldown on 403 or 401, fails fast on check(), emits telemetry, and resets on reset()', () => {
    let nowMs = 5_000_000;
    const telemetry: UpstreamTelemetryEvent[] = [];
    const breaker = createTenantAuthCircuitBreaker({
      now: () => nowMs,
      onTelemetry: (event) => telemetry.push(event),
    });

    // Initially closed
    expect(() => breaker.check('https://fiainvest.com/api/auth/user/')).not.toThrow();

    // Trip with 403
    breaker.trip(403, 'https://fiainvest.com/api/auth/user/?secret=123');
    expect(() => breaker.check('https://fiainvest.com/api/auth/user/')).toThrowError(
      UpstreamClientError,
    );
    try {
      breaker.check('https://fiainvest.com/api/auth/user/');
    } catch (err) {
      expect(err).toMatchObject({
        name: 'UpstreamClientError',
        status: 403,
        retryable: false,
      });
    }

    // Still open at 119s
    nowMs += 119_000;
    expect(() => breaker.check('https://fiainvest.com/api/auth/user/')).toThrowError(
      UpstreamClientError,
    );

    // Closed after 120s
    nowMs += 1_001;
    expect(() => breaker.check('https://fiainvest.com/api/auth/user/')).not.toThrow();

    // Trip with 401 and reset explicitly
    breaker.trip(401, 'https://fiainvest.com/api/auth/user/');
    expect(() => breaker.check('https://fiainvest.com/api/auth/user/')).toThrowError(
      UpstreamClientError,
    );
    breaker.reset();
    expect(() => breaker.check('https://fiainvest.com/api/auth/user/')).not.toThrow();

    expect(telemetry.length).toBeGreaterThanOrEqual(2);
    for (const event of telemetry) {
      expect(event.endpointPath).not.toContain('secret=123');
    }
  });
});
