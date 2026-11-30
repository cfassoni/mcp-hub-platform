/// <reference types="node" />
import type { LookupAddress, LookupOptions } from 'node:dns';
import { EventEmitter } from 'node:events';
import type { ClientRequest, IncomingHttpHeaders, IncomingMessage } from 'node:http';
import type { RequestOptions } from 'node:https';
import { PassThrough } from 'node:stream';
import { Hono } from 'hono';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { GatewayAppOptions } from '../src/index.js';
import { createNodeGatewayServer, type NodeGatewayServerHandle } from '../src/node-server.js';
import {
  createNodeSsrfFetch,
  type DnsLookupAddress,
  type DnsLookupFn,
  type HttpsRequestFn,
} from '../src/node-ssrf-fetch.js';
import { CimdValidationError, type CimdErrorCode, type CimdFetchFn } from '../src/oauth/cimd.js';

const SYNTHETIC_KEY_HEX = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const activeHandles: NodeGatewayServerHandle[] = [];

afterEach(async () => {
  while (activeHandles.length > 0) {
    const handle = activeHandles.pop();
    if (handle) {
      await handle.stop();
    }
  }
});

interface MockHttpStream {
  readonly req: EventEmitter & { end: ReturnType<typeof vi.fn>; destroy: ReturnType<typeof vi.fn> };
  readonly res: PassThrough & { statusCode: number; headers: IncomingHttpHeaders };
}

function createMockHttpStream(
  statusCode: number,
  headers: IncomingHttpHeaders,
  bodyText?: string,
): MockHttpStream {
  const req = Object.assign(new EventEmitter(), {
    end: vi.fn(),
    destroy: vi.fn(),
  });
  const res = Object.assign(new PassThrough(), {
    statusCode,
    headers,
  });
  if (bodyText !== undefined) {
    res.end(bodyText);
  } else {
    res.end();
  }
  return { req, res };
}

async function expectCimdReject(
  promise: Promise<unknown>,
  expectedCode: CimdErrorCode,
): Promise<CimdValidationError> {
  let caught: unknown;
  try {
    await promise;
  } catch (error) {
    caught = error;
  }
  expect(caught).toBeInstanceOf(CimdValidationError);
  const err = caught as CimdValidationError;
  expect(err.code).toBe(expectedCode);
  expect('cause' in err).toBe(false);
  expect(err.cause).toBeUndefined();
  return err;
}

describe('Node.js 26 DNS-pinning Anti-SSRF fetch adapter (apps/mcp-gateway/src/node-ssrf-fetch.ts)', () => {
  it('throws DNS_RESOLUTION_FAILED when dns lookup returns empty array or rejects without leaking resolver details', async () => {
    const httpsRequestSpy = vi.fn<HttpsRequestFn>();

    const emptyLookup = vi.fn<DnsLookupFn>().mockResolvedValueOnce([]);
    const fetchEmpty = createNodeSsrfFetch({
      lookup: emptyLookup,
      httpsRequest: httpsRequestSpy,
    });
    await expectCimdReject(
      fetchEmpty('https://claude.ai/oauth/client.json'),
      'DNS_RESOLUTION_FAILED',
    );
    expect(httpsRequestSpy).not.toHaveBeenCalled();

    const failingLookup = vi
      .fn<DnsLookupFn>()
      .mockRejectedValueOnce(new Error('queryA ENOTFOUND claude.ai 10.0.0.53'));
    const fetchError = createNodeSsrfFetch({
      lookup: failingLookup,
      httpsRequest: httpsRequestSpy,
    });
    const err = await expectCimdReject(
      fetchError('https://claude.ai/oauth/client.json'),
      'DNS_RESOLUTION_FAILED',
    );
    expect(err.message).not.toContain('10.0.0.53');
    expect(err.message).not.toContain('ENOTFOUND');
    expect(httpsRequestSpy).not.toHaveBeenCalled();
  });

  it('rejects dual-stack mixed public and private DNS answers with SSRF_BLOCKED before opening socket', async () => {
    const httpsRequestSpy = vi.fn<HttpsRequestFn>();
    const mixedDns: readonly DnsLookupAddress[] = [
      { address: '93.184.216.34', family: 4 },
      { address: '127.0.0.1', family: 4 },
    ];
    const lookupMock = vi.fn<DnsLookupFn>().mockResolvedValueOnce(mixedDns);

    const ssrfFetch = createNodeSsrfFetch({
      lookup: lookupMock,
      httpsRequest: httpsRequestSpy,
    });

    const err = await expectCimdReject(
      ssrfFetch('https://rebind.example.com/client.json'),
      'SSRF_BLOCKED',
    );
    expect(err.message).not.toContain('127.0.0.1');
    expect(httpsRequestSpy).not.toHaveBeenCalled();

    const mixedV6Dns: readonly DnsLookupAddress[] = [
      { address: '2606:4700:4700::1111', family: 6 },
      { address: 'fe80::1', family: 6 },
    ];
    const lookupV6Mock = vi.fn<DnsLookupFn>().mockResolvedValueOnce(mixedV6Dns);
    const ssrfV6Fetch = createNodeSsrfFetch({
      lookup: lookupV6Mock,
      httpsRequest: httpsRequestSpy,
    });
    await expectCimdReject(
      ssrfV6Fetch('https://rebind-v6.example.com/client.json'),
      'SSRF_BLOCKED',
    );
    expect(httpsRequestSpy).not.toHaveBeenCalled();
  });

  it('pins validated DNS IPs in both all:true and single-address lookup modes while preserving TLS SNI and rejectUnauthorized', async () => {
    const resolvedAddrs: readonly DnsLookupAddress[] = [
      { address: '93.184.216.34', family: 4 },
      { address: '2606:4700:4700::1111', family: 6 },
    ];
    const lookupMock = vi.fn<DnsLookupFn>().mockResolvedValueOnce(resolvedAddrs);

    let capturedOptions: RequestOptions | undefined;
    const mockStream = createMockHttpStream(
      200,
      { 'content-type': 'application/json', 'x-custom': ['a', 'b'] },
      '{"ok":true}',
    );
    const httpsRequestMock = vi.fn<HttpsRequestFn>((options, callback) => {
      capturedOptions = options;
      queueMicrotask(() => {
        callback(mockStream.res as unknown as IncomingMessage);
      });
      return mockStream.req as unknown as ClientRequest;
    });

    const ssrfFetch = createNodeSsrfFetch({
      lookup: lookupMock,
      httpsRequest: httpsRequestMock,
    });

    const response = await ssrfFetch('https://claude.ai/oauth/client.json?v=1', {
      method: 'GET',
      headers: {
        accept: 'application/json',
        'user-agent': 'mcp-hub-platform/0.1.0',
      },
    });

    expect(lookupMock).toHaveBeenCalledWith('claude.ai', { all: true, verbatim: true });
    expect(httpsRequestMock).toHaveBeenCalledTimes(1);
    expect(capturedOptions).toBeDefined();
    expect(capturedOptions?.hostname).toBe('claude.ai');
    expect(capturedOptions?.servername).toBe('claude.ai');
    expect(capturedOptions?.port).toBe(443);
    expect(capturedOptions?.rejectUnauthorized).toBe(true);
    expect(typeof capturedOptions?.lookup).toBe('function');

    const pinnedLookup = capturedOptions!.lookup!;
    const allResult = await new Promise<{ err: NodeJS.ErrnoException | null; addr: unknown }>(
      (resolve) => {
        pinnedLookup('claude.ai', { all: true } as LookupOptions, (err, addr) => {
          resolve({ err, addr });
        });
      },
    );
    expect(allResult.err).toBeNull();
    expect(allResult.addr).toEqual<LookupAddress[]>([
      { address: '93.184.216.34', family: 4 },
      { address: '2606:4700:4700::1111', family: 6 },
    ]);

    const singleResult = await new Promise<{
      err: NodeJS.ErrnoException | null;
      addr: unknown;
      family: number | undefined;
    }>((resolve) => {
      pinnedLookup('claude.ai', {} as LookupOptions, (err, addr, family) => {
        resolve({ err, addr, family });
      });
    });
    expect(singleResult.err).toBeNull();
    expect(singleResult.addr).toBe('93.184.216.34');
    expect(singleResult.family).toBe(4);

    expect(response.status).toBe(200);
    expect(response.headers.get('x-custom')).toBe('a, b');
    expect(await response.text()).toBe('{"ok":true}');
    expect(mockStream.req.end).toHaveBeenCalledTimes(1);
  });

  it('pins literal IPv4 and bracketed IPv6 hosts without invoking DNS lookup and blocks private IP literals', async () => {
    const lookupSpy = vi.fn<DnsLookupFn>();

    let capturedV4Options: RequestOptions | undefined;
    const v4Stream = createMockHttpStream(200, { 'content-type': 'application/json' }, '{}');
    const httpsV4Mock = vi.fn<HttpsRequestFn>((options, callback) => {
      capturedV4Options = options;
      queueMicrotask(() => callback(v4Stream.res as unknown as IncomingMessage));
      return v4Stream.req as unknown as ClientRequest;
    });

    const v4Fetch = createNodeSsrfFetch({ lookup: lookupSpy, httpsRequest: httpsV4Mock });
    const v4Res = await v4Fetch('https://1.1.1.1/client.json');
    expect(v4Res.status).toBe(200);
    expect(lookupSpy).not.toHaveBeenCalled();
    expect(capturedV4Options?.hostname).toBe('1.1.1.1');
    expect(capturedV4Options?.servername).toBeUndefined();
    expect('servername' in capturedV4Options!).toBe(false);
    expect(capturedV4Options?.rejectUnauthorized).toBe(true);

    const v4Pinned = await new Promise<{ addr: unknown; family: number | undefined }>((resolve) => {
      capturedV4Options!.lookup!('1.1.1.1', {} as LookupOptions, (_err, addr, family) => {
        resolve({ addr, family });
      });
    });
    expect(v4Pinned).toEqual({ addr: '1.1.1.1', family: 4 });

    let capturedV6Options: RequestOptions | undefined;
    const v6Stream = createMockHttpStream(200, { 'content-type': 'application/json' }, '{}');
    const httpsV6Mock = vi.fn<HttpsRequestFn>((options, callback) => {
      capturedV6Options = options;
      queueMicrotask(() => callback(v6Stream.res as unknown as IncomingMessage));
      return v6Stream.req as unknown as ClientRequest;
    });

    const v6Fetch = createNodeSsrfFetch({ lookup: lookupSpy, httpsRequest: httpsV6Mock });
    const v6Res = await v6Fetch('https://[2606:4700:4700::1111]/client.json');
    expect(v6Res.status).toBe(200);
    expect(lookupSpy).not.toHaveBeenCalled();
    expect(capturedV6Options?.hostname).toBe('2606:4700:4700::1111');
    expect(capturedV6Options?.servername).toBeUndefined();
    expect('servername' in capturedV6Options!).toBe(false);
    expect(capturedV6Options?.rejectUnauthorized).toBe(true);

    const v6PinnedAll = await new Promise<unknown>((resolve) => {
      capturedV6Options!.lookup!(
        '2606:4700:4700::1111',
        { all: true } as LookupOptions,
        (_err, addr) => {
          resolve(addr);
        },
      );
    });
    expect(v6PinnedAll).toEqual([{ address: '2606:4700:4700::1111', family: 6 }]);

    await expectCimdReject(v4Fetch('https://127.0.0.1/client.json'), 'SSRF_BLOCKED');
    await expectCimdReject(v4Fetch('https://[::1]/client.json'), 'SSRF_BLOCKED');
    expect(lookupSpy).not.toHaveBeenCalled();
  });

  it('returns null-body Web-Standard Response safely for 204/304 statuses and wraps socket errors as FETCH_FAILED', async () => {
    const lookupMock = vi
      .fn<DnsLookupFn>()
      .mockResolvedValue([{ address: '93.184.216.34', family: 4 }]);

    for (const nullBodyStatus of [204, 304] as const) {
      const mockStream = createMockHttpStream(nullBodyStatus, {
        location: 'https://claude.ai/next',
      });
      const httpsMock = vi.fn<HttpsRequestFn>((_options, callback) => {
        queueMicrotask(() => callback(mockStream.res as unknown as IncomingMessage));
        return mockStream.req as unknown as ClientRequest;
      });

      const ssrfFetch = createNodeSsrfFetch({ lookup: lookupMock, httpsRequest: httpsMock });
      const res = await ssrfFetch('https://claude.ai/client.json');
      expect(res.status).toBe(nullBodyStatus);
      expect(res.body).toBeNull();
    }

    const errStream = createMockHttpStream(200, {});
    const httpsErrMock = vi.fn<HttpsRequestFn>(() => {
      queueMicrotask(() => {
        errStream.req.emit('error', new Error('TLS failure internal 10.0.0.1'));
      });
      return errStream.req as unknown as ClientRequest;
    });
    const ssrfErrFetch = createNodeSsrfFetch({ lookup: lookupMock, httpsRequest: httpsErrMock });
    const err = await expectCimdReject(
      ssrfErrFetch('https://claude.ai/client.json'),
      'FETCH_FAILED',
    );
    expect(err.message).not.toContain('10.0.0.1');
  });

  it('propagates AbortSignal to destroy ClientRequest and rejects with FETCH_ABORTED', async () => {
    const lookupMock = vi
      .fn<DnsLookupFn>()
      .mockResolvedValue([{ address: '93.184.216.34', family: 4 }]);
    const httpsSpy = vi.fn<HttpsRequestFn>();

    const preAborted = new AbortController();
    preAborted.abort();
    const ssrfPreAbortFetch = createNodeSsrfFetch({ lookup: lookupMock, httpsRequest: httpsSpy });
    await expectCimdReject(
      ssrfPreAbortFetch('https://claude.ai/client.json', { signal: preAborted.signal }),
      'FETCH_ABORTED',
    );
    expect(httpsSpy).not.toHaveBeenCalled();

    const inflightStream = createMockHttpStream(200, {});
    const httpsHangMock = vi.fn<HttpsRequestFn>(() => {
      return inflightStream.req as unknown as ClientRequest;
    });
    const controller = new AbortController();
    const ssrfHangFetch = createNodeSsrfFetch({
      lookup: lookupMock,
      httpsRequest: httpsHangMock,
    });

    const promise = ssrfHangFetch('https://claude.ai/client.json', {
      signal: controller.signal,
    });
    await new Promise((resolve) => setTimeout(resolve, 10));
    controller.abort();

    await expectCimdReject(promise, 'FETCH_ABORTED');
    expect(inflightStream.req.destroy).toHaveBeenCalledTimes(1);
  });

  it('rejects with FETCH_ABORTED when aborted during pending DNS lookup and ignores late callbacks after settle', async () => {
    const dnsAbortController = new AbortController();
    const slowLookup = vi.fn<DnsLookupFn>().mockImplementation(async () => {
      dnsAbortController.abort();
      return [{ address: '93.184.216.34', family: 4 }];
    });
    const httpsSpy = vi.fn<HttpsRequestFn>();
    const abortDuringDnsFetch = createNodeSsrfFetch({
      lookup: slowLookup,
      httpsRequest: httpsSpy,
    });
    await expectCimdReject(
      abortDuringDnsFetch('https://claude.ai/client.json', { signal: dnsAbortController.signal }),
      'FETCH_ABORTED',
    );
    expect(httpsSpy).not.toHaveBeenCalled();

    const lookupMock = vi
      .fn<DnsLookupFn>()
      .mockResolvedValue([{ address: '93.184.216.34', family: 4 }]);
    const lateStream = createMockHttpStream(200, {});
    let capturedCb: ((res: IncomingMessage) => void) | undefined;
    const lateHttpsMock = vi.fn<HttpsRequestFn>((_opts, cb) => {
      capturedCb = cb;
      return lateStream.req as unknown as ClientRequest;
    });
    const lateController = new AbortController();
    const lateFetch = createNodeSsrfFetch({
      lookup: lookupMock,
      httpsRequest: lateHttpsMock,
    });
    const latePromise = lateFetch('https://claude.ai/client.json', {
      signal: lateController.signal,
    });
    await new Promise((resolve) => setTimeout(resolve, 10));
    lateController.abort();
    await expectCimdReject(latePromise, 'FETCH_ABORTED');
    capturedCb?.(lateStream.res as unknown as IncomingMessage);
  });

  it('wires default createNodeSsrfFetch and custom cimdFetch into createNodeGatewayServer', async () => {
    let observedDefaultOptions: GatewayAppOptions | undefined;
    const defaultHandle = await createNodeGatewayServer({
      env: {
        HOST: '127.0.0.1',
        PORT: '0',
        APP_BASE_URL: 'https://prod.example.com',
        SQLITE_PATH: ':memory:',
        ENCRYPTION_MASTER_KEY: SYNTHETIC_KEY_HEX,
      },
      createGatewayApp: (opts) => {
        observedDefaultOptions = opts;
        return new Hono();
      },
    });
    activeHandles.push(defaultHandle);
    expect(typeof observedDefaultOptions?.cimdFetch).toBe('function');

    const customFetch: CimdFetchFn = vi.fn();
    let observedCustomOptions: GatewayAppOptions | undefined;
    const customHandle = await createNodeGatewayServer({
      env: {
        HOST: '127.0.0.1',
        PORT: '0',
        APP_BASE_URL: 'https://prod.example.com',
        SQLITE_PATH: ':memory:',
        ENCRYPTION_MASTER_KEY: SYNTHETIC_KEY_HEX,
      },
      cimdFetch: customFetch,
      createGatewayApp: (opts) => {
        observedCustomOptions = opts;
        return new Hono();
      },
    });
    activeHandles.push(customHandle);
    expect(observedCustomOptions?.cimdFetch).toBe(customFetch);
  });
});
