/// <reference types="node" />
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { IStorageDriver } from '@mcphub/core';
import { createSqliteStorageDriver, type SqliteStorageDriver } from '@mcphub/storage-sqlite';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  CIMD_CACHE_TTL_MS as INDEX_CIMD_CACHE_TTL_MS,
  CIMD_FETCH_TIMEOUT_MS as INDEX_CIMD_FETCH_TIMEOUT_MS,
  CIMD_MAX_CLIENT_NAME_LENGTH as INDEX_CIMD_MAX_CLIENT_NAME_LENGTH,
  CIMD_MAX_PAYLOAD_BYTES as INDEX_CIMD_MAX_PAYLOAD_BYTES,
  CIMD_MAX_REDIRECTS as INDEX_CIMD_MAX_REDIRECTS,
  CIMD_MAX_REDIRECT_URIS as INDEX_CIMD_MAX_REDIRECT_URIS,
  CIMD_MAX_URL_LENGTH as INDEX_CIMD_MAX_URL_LENGTH,
  CIMD_USER_AGENT as INDEX_CIMD_USER_AGENT,
  CimdValidationError as IndexCimdValidationError,
  DEFAULT_CIMD_MAX_CACHE_ENTRIES as INDEX_DEFAULT_CIMD_MAX_CACHE_ENTRIES,
  assertPublicHttpsUrl as indexAssertPublicHttpsUrl,
  createApp,
  createCimdValidator as indexCreateCimdValidator,
  isBlockedHostname as indexIsBlockedHostname,
  isCimdClientId as indexIsCimdClientId,
  isPublicUnicastIp as indexIsPublicUnicastIp,
  parseCimdClientIdUrl as indexParseCimdClientIdUrl,
  validateCimdMetadata as indexValidateCimdMetadata,
  type CimdFetchFn,
  type ICimdValidator,
} from '../src/index.js';
import {
  CIMD_CACHE_TTL_MS,
  CIMD_FETCH_TIMEOUT_MS,
  CIMD_MAX_CLIENT_NAME_LENGTH,
  CIMD_MAX_PAYLOAD_BYTES,
  CIMD_MAX_REDIRECTS,
  CIMD_MAX_REDIRECT_URIS,
  CIMD_MAX_URL_LENGTH,
  CIMD_USER_AGENT,
  CimdValidationError,
  DEFAULT_CIMD_MAX_CACHE_ENTRIES,
  createCimdValidator,
  isCimdClientId,
  parseCimdClientIdUrl,
  validateCimdMetadata,
  type CimdErrorCode,
} from '../src/oauth/cimd.js';

const VALID_CLIENT_ID = 'https://claude.ai/oauth/client.json';

function jsonResponse(
  body: unknown,
  init?: { status?: number; headers?: Record<string, string> },
): Response {
  const headers = new Headers({
    'content-type': 'application/json; charset=utf-8',
    ...init?.headers,
  });
  return new Response(JSON.stringify(body), {
    status: init?.status ?? 200,
    headers,
  });
}

function validMetadata(clientId = VALID_CLIENT_ID): Record<string, unknown> {
  return {
    client_id: clientId,
    client_name: '  Claude Web  ',
    redirect_uris: ['https://claude.ai/api/mcp/auth_callback'],
    token_endpoint_auth_method: 'none',
    grant_types: ['authorization_code'],
    response_types: ['code'],
    scope: 'mcp:read mcp:write',
  };
}

function expectCimdError(fn: () => unknown, expectedCode: CimdErrorCode): CimdValidationError {
  let caught: unknown;
  try {
    fn();
  } catch (error) {
    caught = error;
  }
  expect(caught).toBeInstanceOf(CimdValidationError);
  const err = caught as CimdValidationError;
  expect(err.name).toBe('CimdValidationError');
  expect(err.code).toBe(expectedCode);
  expect('cause' in err).toBe(false);
  expect(err.cause).toBeUndefined();
  return err;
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
  expect(err.name).toBe('CimdValidationError');
  expect(err.code).toBe(expectedCode);
  expect('cause' in err).toBe(false);
  expect(err.cause).toBeUndefined();
  return err;
}

function collectTypeScriptFiles(dir: string): string[] {
  const entries = readdirSync(dir, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    const fullPath = join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...collectTypeScriptFiles(fullPath));
    } else if (entry.isFile() && entry.name.endsWith('.ts')) {
      files.push(fullPath);
    }
  }
  return files;
}

const openDrivers: SqliteStorageDriver[] = [];

afterEach(async () => {
  while (openDrivers.length > 0) {
    const driver = openDrivers.pop();
    if (driver) {
      await driver.close();
    }
  }
});

describe('CIMD constants, barrel re-exports & GatewayAppOptions integration', () => {
  it('exports ratified constants and re-exports CIMD/SSRF APIs from @mcphub/gateway index', () => {
    expect(CIMD_MAX_URL_LENGTH).toBe(2048);
    expect(CIMD_MAX_REDIRECTS).toBe(3);
    expect(CIMD_FETCH_TIMEOUT_MS).toBe(5_000);
    expect(CIMD_MAX_PAYLOAD_BYTES).toBe(64 * 1024);
    expect(CIMD_CACHE_TTL_MS).toBe(3_600_000);
    expect(DEFAULT_CIMD_MAX_CACHE_ENTRIES).toBe(500);
    expect(CIMD_MAX_REDIRECT_URIS).toBe(32);
    expect(CIMD_MAX_CLIENT_NAME_LENGTH).toBe(256);
    expect(CIMD_USER_AGENT).toBe('mcp-hub-platform/0.1.0');

    expect(INDEX_CIMD_MAX_URL_LENGTH).toBe(CIMD_MAX_URL_LENGTH);
    expect(INDEX_CIMD_MAX_REDIRECTS).toBe(CIMD_MAX_REDIRECTS);
    expect(INDEX_CIMD_FETCH_TIMEOUT_MS).toBe(CIMD_FETCH_TIMEOUT_MS);
    expect(INDEX_CIMD_MAX_PAYLOAD_BYTES).toBe(CIMD_MAX_PAYLOAD_BYTES);
    expect(INDEX_CIMD_CACHE_TTL_MS).toBe(CIMD_CACHE_TTL_MS);
    expect(INDEX_DEFAULT_CIMD_MAX_CACHE_ENTRIES).toBe(DEFAULT_CIMD_MAX_CACHE_ENTRIES);
    expect(INDEX_CIMD_MAX_REDIRECT_URIS).toBe(CIMD_MAX_REDIRECT_URIS);
    expect(INDEX_CIMD_MAX_CLIENT_NAME_LENGTH).toBe(CIMD_MAX_CLIENT_NAME_LENGTH);
    expect(INDEX_CIMD_USER_AGENT).toBe(CIMD_USER_AGENT);

    expect(IndexCimdValidationError).toBe(CimdValidationError);
    expect(indexCreateCimdValidator).toBe(createCimdValidator);
    expect(indexIsCimdClientId).toBe(isCimdClientId);
    expect(indexParseCimdClientIdUrl).toBe(parseCimdClientIdUrl);
    expect(indexValidateCimdMetadata).toBe(validateCimdMetadata);
    expect(typeof indexIsPublicUnicastIp).toBe('function');
    expect(typeof indexIsBlockedHostname).toBe('function');
    expect(typeof indexAssertPublicHttpsUrl).toBe('function');
  });

  it('accepts cimdValidator and cimdFetch in GatewayAppOptions', async () => {
    const mockValidator: ICimdValidator = {
      resolveClient: vi.fn(),
      clearCache: vi.fn(),
    };
    const mockFetch: CimdFetchFn = vi.fn();

    const appWithCustomValidator = createApp({
      appBaseUrl: 'https://hub.example.com',
      cimdValidator: mockValidator,
    });
    expect((await appWithCustomValidator.request('/health')).status).toBe(200);

    const appWithCustomFetch = createApp({
      appBaseUrl: 'https://hub.example.com',
      cimdFetch: mockFetch,
    });
    expect((await appWithCustomFetch.request('/health')).status).toBe(200);
  });
});

describe('CIMD client_id URL contract (isCimdClientId & parseCimdClientIdUrl)', () => {
  it('accepts canonical HTTPS URLs with non-root path, query string, and exact 2048-char length', () => {
    const exactMaxUrl = `https://example.com/${'a'.repeat(2048 - 'https://example.com/'.length)}`;
    expect(exactMaxUrl.length).toBe(2048);

    for (const candidate of [
      VALID_CLIENT_ID,
      'https://app.example.com/clients/mcp?v=1',
      exactMaxUrl,
    ]) {
      expect(isCimdClientId(candidate)).toBe(true);
      const parsed = parseCimdClientIdUrl(candidate);
      expect(parsed.href).toBe(candidate);
    }
  });

  it.each([
    ['empty string', ''],
    ['whitespace only', '   '],
    ['leading whitespace', ' https://example.com/client.json'],
    ['trailing whitespace', 'https://example.com/client.json '],
    ['NUL control char', 'https://example.com/client\u0000.json'],
    ['LF control char', 'https://example.com/client\n.json'],
    ['DEL control char', 'https://example.com/client\u007f.json'],
    ['backslash', 'https://example.com/a\\client.json'],
    [
      '2049 chars (> 2048)',
      `https://example.com/${'a'.repeat(2049 - 'https://example.com/'.length)}`,
    ],
    ['http scheme', 'http://example.com/client.json'],
    ['bare origin without slash', 'https://claude.ai'],
    ['bare origin with root slash', 'https://claude.ai/'],
    ['explicit :443 port', 'https://example.com:443/client.json'],
    ['explicit :8443 port', 'https://example.com:8443/client.json'],
    ['username and password', 'https://user:pass@example.com/client.json'],
    ['username only', 'https://user@example.com/client.json'],
    ['bare @ marker', 'https://@example.com/client.json'],
    ['non-empty fragment', 'https://example.com/client.json#frag'],
    ['bare trailing #', 'https://example.com/client.json#'],
    ['uppercase host', 'https://EXAMPLE.COM/client.json'],
    ['uppercase scheme', 'HTTPS://example.com/client.json'],
    ['raw /./ dot-segment', 'https://example.com/./client.json'],
    ['raw /../ dot-segment', 'https://example.com/../client.json'],
    ['raw mid /a/../b dot-segment', 'https://example.com/a/../b'],
    ['raw trailing /.', 'https://example.com/a/.'],
    ['raw trailing /..', 'https://example.com/a/..'],
    ['encoded %2e segment', 'https://example.com/%2e/client.json'],
    ['encoded %2E segment', 'https://example.com/%2E/client.json'],
    ['encoded %2e%2e segment', 'https://example.com/%2e%2e/client.json'],
    ['encoded %2E%2E segment', 'https://example.com/%2E%2E/client.json'],
    ['mixed .%2e segment', 'https://example.com/.%2e/client.json'],
    ['mixed %2e. segment', 'https://example.com/%2e./client.json'],
    ['trailing encoded /%2e', 'https://example.com/a/%2e'],
    ['trailing encoded /%2E%2E', 'https://example.com/a/%2E%2E'],
  ])('rejects non-canonical or invalid client_id (%s)', (_label, invalidId) => {
    expect(isCimdClientId(invalidId)).toBe(false);
    expectCimdError(() => parseCimdClientIdUrl(invalidId), 'INVALID_CLIENT_ID');
  });

  it('recognizes SSRF-targeted HTTPS URLs as syntactic CIMD URLs then rejects them fail-closed with SSRF_BLOCKED', async () => {
    const fetchSpy = vi.fn<CimdFetchFn>();
    const validator = createCimdValidator({ fetchFn: fetchSpy });

    for (const ssrfUrl of [
      'https://localhost/app.json',
      'https://127.0.0.1/app.json',
      'https://169.254.169.254/latest/meta-data',
      'https://[::1]/app.json',
    ]) {
      expect(isCimdClientId(ssrfUrl)).toBe(true);
      await expectCimdReject(validator.resolveClient(ssrfUrl), 'SSRF_BLOCKED');
    }

    expect(fetchSpy).not.toHaveBeenCalled();
  });
});

describe('CIMD safe fetch, redirect loop, 64 KB streaming cap & 5s timeout', () => {
  it('sends strict GET, manual redirects, Accept & User-Agent without forwarding ambient headers', async () => {
    const fetchMock = vi.fn<CimdFetchFn>().mockResolvedValueOnce(jsonResponse(validMetadata()));
    const validator = createCimdValidator({ fetchFn: fetchMock });

    const client = await validator.resolveClient(VALID_CLIENT_ID);
    expect(client.clientId).toBe(VALID_CLIENT_ID);
    expect(client.kind).toBe('cimd');
    expect(client.clientName).toBe('Claude Web');
    expect(client.tokenEndpointAuthMethod).toBe('none');

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const call = fetchMock.mock.calls[0];
    expect(call).toBeDefined();
    const [calledUrl, init] = call!;
    expect(calledUrl).toBe(VALID_CLIENT_ID);
    expect(init?.method).toBe('GET');
    expect(init?.redirect).toBe('manual');
    expect(init?.signal).toBeInstanceOf(AbortSignal);

    const headers = new Headers(init?.headers);
    expect(headers.get('accept')).toBe('application/json');
    expect(headers.get('user-agent')).toBe('mcp-hub-platform/0.1.0');
    expect(headers.get('cookie')).toBeNull();
    expect(headers.get('authorization')).toBeNull();
    expect(headers.get('referer')).toBeNull();
  });

  it('follows up to 3 valid HTTPS redirects, cancels intermediate bodies, and pins original client_id', async () => {
    const canceledHops: number[] = [];
    const makeRedirect = (status: number, location: string, hopIndex: number): Response => {
      const body = new ReadableStream<Uint8Array>({
        cancel() {
          canceledHops.push(hopIndex);
        },
      });
      return new Response(body, { status, headers: { location } });
    };

    const fetchMock = vi
      .fn<CimdFetchFn>()
      .mockResolvedValueOnce(makeRedirect(301, 'https://cdn.claude.ai/step1.json', 1))
      .mockResolvedValueOnce(makeRedirect(302, '/step2.json', 2))
      .mockResolvedValueOnce(makeRedirect(308, 'https://static.claude.ai/final.json', 3))
      .mockResolvedValueOnce(jsonResponse(validMetadata(VALID_CLIENT_ID)));

    const validator = createCimdValidator({ fetchFn: fetchMock });
    const resolved = await validator.resolveClient(VALID_CLIENT_ID);

    expect(resolved.clientId).toBe(VALID_CLIENT_ID);
    expect(fetchMock).toHaveBeenCalledTimes(4);
    expect(fetchMock.mock.calls[1]?.[0]).toBe('https://cdn.claude.ai/step1.json');
    expect(fetchMock.mock.calls[2]?.[0]).toBe('https://cdn.claude.ai/step2.json');
    expect(fetchMock.mock.calls[3]?.[0]).toBe('https://static.claude.ai/final.json');
    expect(canceledHops).toEqual([1, 2, 3]);
  });

  it('rejects redirected document whose metadata client_id matches redirect URL instead of originalClientId', async () => {
    const redirectedUrl = 'https://cdn.claude.ai/final.json';
    const fetchMock = vi
      .fn<CimdFetchFn>()
      .mockResolvedValueOnce(
        new Response(null, { status: 302, headers: { location: redirectedUrl } }),
      )
      .mockResolvedValueOnce(jsonResponse(validMetadata(redirectedUrl)));

    const validator = createCimdValidator({ fetchFn: fetchMock });
    await expectCimdReject(validator.resolveClient(VALID_CLIENT_ID), 'INVALID_METADATA');
  });

  it('throws TOO_MANY_REDIRECTS on > 3 redirects', async () => {
    const fetchMock = vi.fn<CimdFetchFn>().mockImplementation(async () => {
      return new Response(null, {
        status: 307,
        headers: { location: 'https://cdn.claude.ai/next.json' },
      });
    });

    const validator = createCimdValidator({ fetchFn: fetchMock });
    await expectCimdReject(validator.resolveClient(VALID_CLIENT_ID), 'TOO_MANY_REDIRECTS');
    expect(fetchMock).toHaveBeenCalledTimes(4);
  });

  it.each([
    ['304 Not Modified', 304, 'https://cdn.claude.ai/x.json'],
    ['300 Multiple Choices', 300, 'https://cdn.claude.ai/x.json'],
    ['missing Location', 302, undefined],
    ['empty Location', 302, '   '],
    ['HTTP downgrade', 302, 'http://cdn.claude.ai/x.json'],
    ['explicit :8443 port', 302, 'https://cdn.claude.ai:8443/x.json'],
    ['explicit :443 port', 302, 'https://cdn.claude.ai:443/x.json'],
    ['userinfo in Location', 302, 'https://user:pass@cdn.claude.ai/x.json'],
    ['fragment in Location', 302, 'https://cdn.claude.ai/x.json#frag'],
    ['backslash with :443 in Location', 302, 'https://cdn.claude.ai:443\\client.json'],
    ['backslash with @ in Location', 302, 'https:\\\\@cdn.claude.ai\\client.json'],
    [
      'Location > 2048 chars',
      302,
      `https://cdn.claude.ai/${'a'.repeat(2049 - 'https://cdn.claude.ai/'.length)}`,
    ],
  ])('throws INVALID_REDIRECT on unsafe redirect (%s)', async (_label, status, location) => {
    const headers = new Headers();
    if (location !== undefined) {
      headers.set('location', location);
    }
    const fetchMock = vi
      .fn<CimdFetchFn>()
      .mockResolvedValueOnce(new Response(null, { status, headers }));

    const validator = createCimdValidator({ fetchFn: fetchMock });
    await expectCimdReject(validator.resolveClient(VALID_CLIENT_ID), 'INVALID_REDIRECT');
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it.each([
    'https://127.0.0.1/evil.json',
    'https://169.254.169.254/latest/meta-data',
    'https://metadata.google.internal/c.json',
    'https://[::1]/evil.json',
  ])('throws SSRF_BLOCKED when redirect targets internal host (%s)', async (evilLocation) => {
    const fetchMock = vi
      .fn<CimdFetchFn>()
      .mockResolvedValueOnce(
        new Response(null, { status: 302, headers: { location: evilLocation } }),
      );

    const validator = createCimdValidator({ fetchFn: fetchMock });
    const err = await expectCimdReject(validator.resolveClient(VALID_CLIENT_ID), 'SSRF_BLOCKED');
    expect(err.message).not.toContain('127.0.0.1');
    expect(err.message).not.toContain('169.254.169.254');
    expect(err.message).not.toContain('metadata.google.internal');
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('throws FETCH_FAILED on non-200 status and network errors without leaking details', async () => {
    const fetch404 = vi
      .fn<CimdFetchFn>()
      .mockResolvedValueOnce(
        new Response('secret upstream body leaked-token-xyz', { status: 404 }),
      );
    const err404 = await expectCimdReject(
      createCimdValidator({ fetchFn: fetch404 }).resolveClient(VALID_CLIENT_ID),
      'FETCH_FAILED',
    );
    expect(err404.message).not.toContain('leaked-token-xyz');

    const fetchThrow = vi
      .fn<CimdFetchFn>()
      .mockRejectedValueOnce(new TypeError('connect ECONNREFUSED 10.42.0.9:443'));
    const errNet = await expectCimdReject(
      createCimdValidator({ fetchFn: fetchThrow }).resolveClient(VALID_CLIENT_ID),
      'FETCH_FAILED',
    );
    expect(errNet.message).not.toContain('10.42.0.9');
  });

  it.each([
    ['text/html', 'text/html; charset=utf-8'],
    ['text/plain', 'text/plain'],
    ['missing header', undefined],
  ])('throws INVALID_CONTENT_TYPE on %s', async (_label, contentType) => {
    const headers = new Headers();
    if (contentType !== undefined) {
      headers.set('content-type', contentType);
    }
    const fetchMock = vi.fn<CimdFetchFn>().mockResolvedValueOnce(
      new Response('{"client_id":"https://claude.ai/oauth/client.json"}', {
        status: 200,
        headers,
      }),
    );

    const err = await expectCimdReject(
      createCimdValidator({ fetchFn: fetchMock }).resolveClient(VALID_CLIENT_ID),
      'INVALID_CONTENT_TYPE',
    );
    expect(err.message).not.toContain('text/html');
  });

  it('rejects Content-Length > 65_536 before reading body and cancels stream', async () => {
    let canceled = false;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        controller.enqueue(new Uint8Array(1024));
      },
      cancel() {
        canceled = true;
      },
    });
    const fetchMock = vi.fn<CimdFetchFn>().mockResolvedValueOnce(
      new Response(stream, {
        status: 200,
        headers: {
          'content-type': 'application/json',
          'content-length': String(CIMD_MAX_PAYLOAD_BYTES + 1),
        },
      }),
    );

    await expectCimdReject(
      createCimdValidator({ fetchFn: fetchMock }).resolveClient(VALID_CLIENT_ID),
      'PAYLOAD_TOO_LARGE',
    );
    expect(canceled).toBe(true);
  });

  it('enforces streaming 64 KB byte cap, cancels reader on overflow, and accepts exact 65_536 bytes', async () => {
    let canceled = false;
    const overflowStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(40_000).fill(0x20));
        controller.enqueue(new Uint8Array(25_537).fill(0x20));
        controller.enqueue(new Uint8Array(1024).fill(0x20));
        controller.close();
      },
      cancel() {
        canceled = true;
      },
    });
    const fetchOverflow = vi.fn<CimdFetchFn>().mockResolvedValueOnce(
      new Response(overflowStream, {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
    );

    await expectCimdReject(
      createCimdValidator({ fetchFn: fetchOverflow }).resolveClient(VALID_CLIENT_ID),
      'PAYLOAD_TOO_LARGE',
    );
    expect(canceled).toBe(true);

    const baseJson = JSON.stringify(validMetadata());
    const padSize = CIMD_MAX_PAYLOAD_BYTES - new TextEncoder().encode(baseJson).byteLength;
    const exactPayload = `${' '.repeat(padSize)}${baseJson}`;
    expect(new TextEncoder().encode(exactPayload).byteLength).toBe(CIMD_MAX_PAYLOAD_BYTES);

    const fetchExact = vi.fn<CimdFetchFn>().mockResolvedValueOnce(
      new Response(exactPayload, {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
    );
    const resolved = await createCimdValidator({ fetchFn: fetchExact }).resolveClient(
      VALID_CLIENT_ID,
    );
    expect(resolved.clientId).toBe(VALID_CLIENT_ID);
  });

  it('rejects null body, invalid UTF-8, and invalid JSON with sanitized INVALID_METADATA', async () => {
    const fetchNull = vi
      .fn<CimdFetchFn>()
      .mockResolvedValueOnce(
        new Response(null, { status: 200, headers: { 'content-type': 'application/json' } }),
      );
    await expectCimdReject(
      createCimdValidator({ fetchFn: fetchNull }).resolveClient(VALID_CLIENT_ID),
      'INVALID_METADATA',
    );

    const fetchBadUtf8 = vi.fn<CimdFetchFn>().mockResolvedValueOnce(
      new Response(new Uint8Array([0xff, 0xfe, 0xfd]), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
    );
    await expectCimdReject(
      createCimdValidator({ fetchFn: fetchBadUtf8 }).resolveClient(VALID_CLIENT_ID),
      'INVALID_METADATA',
    );

    const fetchBadJson = vi.fn<CimdFetchFn>().mockResolvedValueOnce(
      new Response('{"secret_leak_marker": broken', {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
    );
    const errJson = await expectCimdReject(
      createCimdValidator({ fetchFn: fetchBadJson }).resolveClient(VALID_CLIENT_ID),
      'INVALID_METADATA',
    );
    expect(errJson.message).not.toContain('secret_leak_marker');
  });

  it('enforces end-to-end deadline (FETCH_TIMEOUT) and caller AbortSignal (FETCH_ABORTED)', async () => {
    const slowFetch: CimdFetchFn = (_url, init) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          reject(new DOMException('Aborted', 'AbortError'));
        });
      });

    const timeoutValidator = createCimdValidator({ fetchFn: slowFetch, timeoutMs: 25 });
    await expectCimdReject(timeoutValidator.resolveClient(VALID_CLIENT_ID), 'FETCH_TIMEOUT');

    const preAborted = new AbortController();
    preAborted.abort();
    const neverCalledFetch = vi.fn<CimdFetchFn>();
    await expectCimdReject(
      createCimdValidator({ fetchFn: neverCalledFetch }).resolveClient(VALID_CLIENT_ID, {
        signal: preAborted.signal,
      }),
      'FETCH_ABORTED',
    );
    expect(neverCalledFetch).not.toHaveBeenCalled();

    const callerController = new AbortController();
    const inflightValidator = createCimdValidator({ fetchFn: slowFetch, timeoutMs: 5_000 });
    const promise = inflightValidator.resolveClient(VALID_CLIENT_ID, {
      signal: callerController.signal,
    });
    callerController.abort();
    await expectCimdReject(promise, 'FETCH_ABORTED');
  });

  it('maps mid-stream pull errors to FETCH_FAILED without leaking raw details and enforces pre-stream / post-storage abort checks', async () => {
    const failingStream = new ReadableStream<Uint8Array>({
      pull() {
        return Promise.reject(new Error('socket hangup 10.0.0.5'));
      },
    });
    const streamErrorFetch = vi.fn<CimdFetchFn>().mockResolvedValueOnce(
      new Response(failingStream, {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
    );
    const streamErr = await expectCimdReject(
      createCimdValidator({ fetchFn: streamErrorFetch }).resolveClient(VALID_CLIENT_ID),
      'FETCH_FAILED',
    );
    expect(streamErr.message).not.toContain('10.0.0.5');
    expect(streamErr.message).not.toContain('socket hangup');
    expect('cause' in streamErr).toBe(false);

    let canceledBeforeRead = false;
    const preReadAbortController = new AbortController();
    const unreadStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        controller.enqueue(new Uint8Array(16));
      },
      cancel() {
        canceledBeforeRead = true;
      },
    });
    const abortBeforeReadFetch = vi.fn<CimdFetchFn>().mockImplementationOnce(async () => {
      const response = new Response(unreadStream, {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
      preReadAbortController.abort();
      return response;
    });
    await expectCimdReject(
      createCimdValidator({ fetchFn: abortBeforeReadFetch }).resolveClient(VALID_CLIENT_ID, {
        signal: preReadAbortController.signal,
      }),
      'FETCH_ABORTED',
    );
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(canceledBeforeRead).toBe(true);

    let resolveStorageLookup: ((value: null) => void) | undefined;
    const pendingStorage = {
      getOAuthClient: vi.fn<IStorageDriver['getOAuthClient']>().mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveStorageLookup = resolve;
          }),
      ),
      upsertOAuthClient: vi.fn<IStorageDriver['upsertOAuthClient']>(),
    } as unknown as IStorageDriver;
    const storageAbortController = new AbortController();
    const neverCalledFetch = vi.fn<CimdFetchFn>();
    const storageAbortValidator = createCimdValidator({
      fetchFn: neverCalledFetch,
      storage: pendingStorage,
    });
    const storagePendingPromise = storageAbortValidator.resolveClient(VALID_CLIENT_ID, {
      signal: storageAbortController.signal,
    });
    storageAbortController.abort();
    resolveStorageLookup?.(null);
    await expectCimdReject(storagePendingPromise, 'FETCH_ABORTED');
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(neverCalledFetch).not.toHaveBeenCalled();
  });
});

describe('CIMD metadata schema validation (validateCimdMetadata)', () => {
  it('validates complete metadata, normalizes defaults, ignores unknown informational fields, and copies redirectUris', () => {
    const input = {
      client_id: VALID_CLIENT_ID,
      client_name: '  MCP Client  ',
      redirect_uris: [
        'https://claude.ai/api/mcp/auth_callback',
        'http://localhost/callback',
        'http://localhost:3000/callback',
        'http://127.0.0.1/callback',
        'http://127.0.0.1:8080/callback',
        'http://[::1]/callback',
        'http://[::1]:8080/callback',
      ],
      grant_types: ['authorization_code'],
      response_types: ['code'],
      scope: 'mcp:read mcp:write',
      logo_uri: 'https://claude.ai/logo.png',
      client_uri: 'https://claude.ai',
      contacts: ['security@claude.ai'],
      software_id: 'claude-web',
      client_secret: undefined,
    };

    const resolved = validateCimdMetadata(VALID_CLIENT_ID, input, '2026-12-01T00:00:00.000Z');
    expect(resolved).toEqual({
      clientId: VALID_CLIENT_ID,
      kind: 'cimd',
      clientName: 'MCP Client',
      redirectUris: [
        'https://claude.ai/api/mcp/auth_callback',
        'http://localhost/callback',
        'http://localhost:3000/callback',
        'http://127.0.0.1/callback',
        'http://127.0.0.1:8080/callback',
        'http://[::1]/callback',
        'http://[::1]:8080/callback',
      ],
      scope: 'mcp:read mcp:write',
      tokenEndpointAuthMethod: 'none',
      expiresAt: '2026-12-01T00:00:00.000Z',
    });

    const sourceRedirects = input.redirect_uris;
    sourceRedirects.push('https://claude.ai/mutated');
    expect(resolved.redirectUris).toHaveLength(7);

    const minimal = validateCimdMetadata(VALID_CLIENT_ID, {
      client_id: VALID_CLIENT_ID,
      redirect_uris: ['https://claude.ai/cb'],
    });
    expect('clientName' in minimal).toBe(false);
    expect('scope' in minimal).toBe(false);
    expect('expiresAt' in minimal).toBe(false);
    expect(minimal.tokenEndpointAuthMethod).toBe('none');
  });

  it('accepts CIMD metadata with private_key_jwt when token_endpoint_auth_methods_supported includes none', () => {
    const chatgptClient = validateCimdMetadata(
      'https://chatgpt.com/oauth/EQRNoWZHapf4/client.json',
      {
        client_id: 'https://chatgpt.com/oauth/EQRNoWZHapf4/client.json',
        redirect_uris: ['https://chatgpt.com/connector/oauth/EQRNoWZHapf4'],
        token_endpoint_auth_method: 'private_key_jwt',
        token_endpoint_auth_methods_supported: ['none', 'private_key_jwt'],
        client_name: 'ChatGPT',
      },
    );
    expect(chatgptClient.tokenEndpointAuthMethod).toBe('none');
    expect(chatgptClient.clientName).toBe('ChatGPT');

    expectCimdError(
      () =>
        validateCimdMetadata(VALID_CLIENT_ID, {
          client_id: VALID_CLIENT_ID,
          redirect_uris: ['https://claude.ai/cb'],
          token_endpoint_auth_method: 'private_key_jwt',
          token_endpoint_auth_methods_supported: ['private_key_jwt'],
        }),
      'INVALID_METADATA',
    );
  });

  it('accepts exactly 32 redirect_uris and rejects 33', () => {
    const maxRedirects = Array.from(
      { length: CIMD_MAX_REDIRECT_URIS },
      (_, idx) => `https://claude.ai/cb/${idx}`,
    );
    expect(
      validateCimdMetadata(VALID_CLIENT_ID, {
        client_id: VALID_CLIENT_ID,
        redirect_uris: maxRedirects,
      }).redirectUris,
    ).toHaveLength(32);

    expectCimdError(
      () =>
        validateCimdMetadata(VALID_CLIENT_ID, {
          client_id: VALID_CLIENT_ID,
          redirect_uris: [...maxRedirects, 'https://claude.ai/cb/32'],
        }),
      'INVALID_METADATA',
    );
  });

  it.each([
    ['null root', null],
    ['array root', []],
    ['primitive root', 'not-an-object'],
    [
      'client_id mismatch',
      { client_id: 'https://other.ai/c.json', redirect_uris: ['https://claude.ai/cb'] },
    ],
    ['missing client_id', { redirect_uris: ['https://claude.ai/cb'] }],
    ['empty redirect_uris', { client_id: VALID_CLIENT_ID, redirect_uris: [] }],
    [
      'non-array redirect_uris',
      { client_id: VALID_CLIENT_ID, redirect_uris: 'https://claude.ai/cb' },
    ],
    [
      'non-loopback http redirect_uri',
      { client_id: VALID_CLIENT_ID, redirect_uris: ['http://app.example.com/cb'] },
    ],
    [
      'javascript redirect_uri',
      { client_id: VALID_CLIENT_ID, redirect_uris: ['javascript:alert(1)'] },
    ],
    [
      'custom scheme redirect_uri',
      { client_id: VALID_CLIENT_ID, redirect_uris: ['myapp://callback'] },
    ],
    [
      'redirect_uri with userinfo',
      { client_id: VALID_CLIENT_ID, redirect_uris: ['https://u:p@claude.ai/cb'] },
    ],
    [
      'redirect_uri with fragment',
      { client_id: VALID_CLIENT_ID, redirect_uris: ['https://claude.ai/cb#x'] },
    ],
    [
      'redirect_uri with trailing #',
      { client_id: VALID_CLIENT_ID, redirect_uris: ['https://claude.ai/cb#'] },
    ],
    [
      'redirect_uri with whitespace',
      { client_id: VALID_CLIENT_ID, redirect_uris: ['https://claude.ai/cb bad'] },
    ],
    [
      'token_endpoint_auth_method client_secret_post',
      {
        client_id: VALID_CLIENT_ID,
        redirect_uris: ['https://claude.ai/cb'],
        token_endpoint_auth_method: 'client_secret_post',
      },
    ],
    [
      'token_endpoint_auth_method client_secret_basic',
      {
        client_id: VALID_CLIENT_ID,
        redirect_uris: ['https://claude.ai/cb'],
        token_endpoint_auth_method: 'client_secret_basic',
      },
    ],
    [
      'forbidden client_secret string',
      {
        client_id: VALID_CLIENT_ID,
        redirect_uris: ['https://claude.ai/cb'],
        client_secret: 'super-secret',
      },
    ],
    [
      'forbidden client_secret null',
      { client_id: VALID_CLIENT_ID, redirect_uris: ['https://claude.ai/cb'], client_secret: null },
    ],
    [
      'whitespace-only client_name',
      { client_id: VALID_CLIENT_ID, redirect_uris: ['https://claude.ai/cb'], client_name: '   ' },
    ],
    [
      'client_name > 256 chars',
      {
        client_id: VALID_CLIENT_ID,
        redirect_uris: ['https://claude.ai/cb'],
        client_name: 'a'.repeat(257),
      },
    ],
    [
      'client_name with control char',
      {
        client_id: VALID_CLIENT_ID,
        redirect_uris: ['https://claude.ai/cb'],
        client_name: 'Bad\nName',
      },
    ],
    [
      'grant_types without authorization_code',
      {
        client_id: VALID_CLIENT_ID,
        redirect_uris: ['https://claude.ai/cb'],
        grant_types: ['client_credentials'],
      },
    ],
    [
      'response_types without code',
      {
        client_id: VALID_CLIENT_ID,
        redirect_uris: ['https://claude.ai/cb'],
        response_types: ['token'],
      },
    ],
    [
      'empty scope',
      { client_id: VALID_CLIENT_ID, redirect_uris: ['https://claude.ai/cb'], scope: '' },
    ],
    [
      'scope with double space',
      {
        client_id: VALID_CLIENT_ID,
        redirect_uris: ['https://claude.ai/cb'],
        scope: 'mcp:read  mcp:write',
      },
    ],
    [
      'scope with leading space',
      { client_id: VALID_CLIENT_ID, redirect_uris: ['https://claude.ai/cb'], scope: ' mcp:read' },
    ],
    [
      'scope with invalid quote char',
      { client_id: VALID_CLIENT_ID, redirect_uris: ['https://claude.ai/cb'], scope: 'mcp:"read"' },
    ],
  ])('rejects invalid CIMD metadata (%s)', (_label, raw) => {
    expectCimdError(() => validateCimdMetadata(VALID_CLIENT_ID, raw), 'INVALID_METADATA');
  });
});

describe('CIMD 1-hour TTL cache, LRU eviction, singleflight & IStorageDriver sync', () => {
  it('validates cacheTtlMs option bounds', () => {
    expect(() => createCimdValidator({ cacheTtlMs: -1 })).toThrow(RangeError);
    expect(() => createCimdValidator({ cacheTtlMs: 1.5 })).toThrow(RangeError);
    expect(() => createCimdValidator({ cacheTtlMs: Number.NaN })).toThrow(RangeError);
  });

  it('caches for 1 hour by default, expires at boundary, supports forceRefresh and clearCache', async () => {
    let currentTime = Date.parse('2026-11-30T12:00:00.000Z');
    const fetchMock = vi
      .fn<CimdFetchFn>()
      .mockImplementation(async () => jsonResponse(validMetadata()));

    const validator = createCimdValidator({
      fetchFn: fetchMock,
      now: () => currentTime,
    });

    const first = await validator.resolveClient(VALID_CLIENT_ID);
    expect(first.expiresAt).toBe('2026-11-30T13:00:00.000Z');
    expect(fetchMock).toHaveBeenCalledTimes(1);

    currentTime += CIMD_CACHE_TTL_MS - 1;
    await validator.resolveClient(VALID_CLIENT_ID);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    currentTime += 1;
    await validator.resolveClient(VALID_CLIENT_ID);
    expect(fetchMock).toHaveBeenCalledTimes(2);

    await validator.resolveClient(VALID_CLIENT_ID, { forceRefresh: true });
    expect(fetchMock).toHaveBeenCalledTimes(3);

    validator.clearCache();
    await validator.resolveClient(VALID_CLIENT_ID);
    expect(fetchMock).toHaveBeenCalledTimes(4);
  });

  it('respects Cache-Control max-age clamping, no-store, and max-age=0', async () => {
    const currentTime = Date.parse('2026-11-30T12:00:00.000Z');
    const upsertSpy = vi.fn<IStorageDriver['upsertOAuthClient']>();
    const storageStub = {
      getOAuthClient: vi.fn<IStorageDriver['getOAuthClient']>().mockResolvedValue(null),
      upsertOAuthClient: upsertSpy,
    } as unknown as IStorageDriver;

    const fetchMock = vi
      .fn<CimdFetchFn>()
      .mockResolvedValueOnce(
        jsonResponse(validMetadata(), { headers: { 'cache-control': 'public, max-age=60' } }),
      )
      .mockResolvedValueOnce(
        jsonResponse(validMetadata(), { headers: { 'cache-control': 'MAX-AGE=7200' } }),
      )
      .mockResolvedValueOnce(
        jsonResponse(validMetadata(), { headers: { 'cache-control': 'no-cache, no-store' } }),
      )
      .mockResolvedValueOnce(
        jsonResponse(validMetadata(), { headers: { 'cache-control': 'max-age=0' } }),
      );

    const validator = createCimdValidator({
      fetchFn: fetchMock,
      storage: storageStub,
      now: () => currentTime,
    });

    const clamped60 = await validator.resolveClient(VALID_CLIENT_ID);
    expect(clamped60.expiresAt).toBe('2026-11-30T12:01:00.000Z');
    expect(upsertSpy).toHaveBeenCalledTimes(1);

    const clamped1h = await validator.resolveClient(VALID_CLIENT_ID, { forceRefresh: true });
    expect(clamped1h.expiresAt).toBe('2026-11-30T13:00:00.000Z');
    expect(upsertSpy).toHaveBeenCalledTimes(2);

    validator.clearCache();
    const noStore = await validator.resolveClient(VALID_CLIENT_ID, { forceRefresh: true });
    expect('expiresAt' in noStore).toBe(false);
    expect(upsertSpy).toHaveBeenCalledTimes(2);

    await validator.resolveClient(VALID_CLIENT_ID);
    expect(fetchMock).toHaveBeenCalledTimes(4);
    expect(upsertSpy).toHaveBeenCalledTimes(2);
  });

  it('evicts least-recently-used entries at maxCacheEntries', async () => {
    const idA = 'https://a.example.com/client.json';
    const idB = 'https://b.example.com/client.json';
    const idC = 'https://c.example.com/client.json';

    const fetchMock = vi.fn<CimdFetchFn>().mockImplementation(async (url) => {
      return jsonResponse(validMetadata(url));
    });

    const validator = createCimdValidator({
      fetchFn: fetchMock,
      maxCacheEntries: 2,
    });

    await validator.resolveClient(idA);
    await validator.resolveClient(idB);
    await validator.resolveClient(idA);
    await validator.resolveClient(idC);
    expect(fetchMock).toHaveBeenCalledTimes(3);

    await validator.resolveClient(idA);
    expect(fetchMock).toHaveBeenCalledTimes(3);

    await validator.resolveClient(idB);
    expect(fetchMock).toHaveBeenCalledTimes(4);
  });

  it('coalesces concurrent singleflight resolutions and isolates caller AbortSignals', async () => {
    let releaseFetch: (() => void) | undefined;
    const fetchMock = vi.fn<CimdFetchFn>().mockImplementation(
      () =>
        new Promise<Response>((resolve) => {
          releaseFetch = () => resolve(jsonResponse(validMetadata()));
        }),
    );

    const validator = createCimdValidator({ fetchFn: fetchMock });
    const controllerB = new AbortController();

    const promiseA = validator.resolveClient(VALID_CLIENT_ID);
    const promiseB = validator.resolveClient(VALID_CLIENT_ID, { signal: controllerB.signal });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    controllerB.abort();

    await expectCimdReject(promiseB, 'FETCH_ABORTED');

    releaseFetch?.();
    const resolvedA = await promiseA;
    expect(resolvedA.clientId).toBe(VALID_CLIENT_ID);
  });

  it('persists to real SqliteStorageDriver, hydrates on read-through, recovers from corrupted CIMD row, and blocks DCR/static overwrite', async () => {
    let currentTime = Date.parse('2026-11-30T12:00:00.000Z');
    const storage = createSqliteStorageDriver({ filename: ':memory:' });
    openDrivers.push(storage);
    await storage.migrate();

    const fetchMock1 = vi.fn<CimdFetchFn>().mockResolvedValueOnce(jsonResponse(validMetadata()));
    const validator1 = createCimdValidator({
      fetchFn: fetchMock1,
      storage,
      now: () => currentTime,
    });

    const initial = await validator1.resolveClient(VALID_CLIENT_ID);
    expect(initial.kind).toBe('cimd');
    expect(fetchMock1).toHaveBeenCalledTimes(1);

    const persisted = await storage.getOAuthClient(VALID_CLIENT_ID);
    expect(persisted?.kind).toBe('cimd');
    expect(persisted?.expiresAt).toBe('2026-11-30T13:00:00.000Z');

    const fetchMock2 = vi.fn<CimdFetchFn>();
    const validator2 = createCimdValidator({
      fetchFn: fetchMock2,
      storage,
      now: () => currentTime,
    });

    const hydrated = await validator2.resolveClient(VALID_CLIENT_ID);
    expect(hydrated).toEqual(initial);
    expect(fetchMock2).not.toHaveBeenCalled();

    currentTime += CIMD_CACHE_TTL_MS + 1000;
    const fetchMock3 = vi.fn<CimdFetchFn>().mockResolvedValueOnce(jsonResponse(validMetadata()));
    const validator3 = createCimdValidator({
      fetchFn: fetchMock3,
      storage,
      now: () => currentTime,
    });
    const refreshed = await validator3.resolveClient(VALID_CLIENT_ID);
    expect(refreshed.expiresAt).toBe('2026-11-30T14:00:01.000Z');
    expect(fetchMock3).toHaveBeenCalledTimes(1);

    await storage.upsertOAuthClient({
      clientId: VALID_CLIENT_ID,
      kind: 'cimd',
      redirectUris: [],
      tokenEndpointAuthMethod: 'client_secret_post',
      expiresAt: '2026-11-30T15:00:00.000Z',
      nowIso: new Date(currentTime).toISOString(),
    });
    const fetchMock4 = vi.fn<CimdFetchFn>().mockResolvedValueOnce(jsonResponse(validMetadata()));
    const validator4 = createCimdValidator({
      fetchFn: fetchMock4,
      storage,
      now: () => currentTime,
    });
    const recovered = await validator4.resolveClient(VALID_CLIENT_ID);
    expect(recovered.tokenEndpointAuthMethod).toBe('none');
    expect(fetchMock4).toHaveBeenCalledTimes(1);

    for (const conflictKind of ['dcr', 'static'] as const) {
      const conflictId = `https://${conflictKind}.example.com/client.json`;
      await storage.upsertOAuthClient({
        clientId: conflictId,
        kind: conflictKind,
        clientName: 'Existing Client',
        redirectUris: ['https://chatgpt.com/aip/callback'],
        tokenEndpointAuthMethod: 'client_secret_post',
        nowIso: new Date(currentTime).toISOString(),
      });

      const conflictFetch = vi
        .fn<CimdFetchFn>()
        .mockResolvedValue(jsonResponse(validMetadata(conflictId)));
      const conflictValidator = createCimdValidator({
        fetchFn: conflictFetch,
        storage,
        now: () => currentTime,
      });

      await expectCimdReject(conflictValidator.resolveClient(conflictId), 'CIMD_CLIENT_CONFLICT');
      expect(conflictFetch).not.toHaveBeenCalled();

      await expectCimdReject(
        conflictValidator.resolveClient(conflictId, { forceRefresh: true }),
        'CIMD_CLIENT_CONFLICT',
      );

      const intact = await storage.getOAuthClient(conflictId);
      expect(intact?.kind).toBe(conflictKind);
      expect(intact?.clientName).toBe('Existing Client');
    }
  });
});

describe('Web-Standards portability invariants across @mcphub/gateway core', () => {
  it('contains zero node:*, zero process.env, and zero Buffer across oauth/*, config.ts, and index.ts', () => {
    const gatewaySrcDir = fileURLToPath(new URL('../src', import.meta.url));
    const oauthDir = join(gatewaySrcDir, 'oauth');
    const filesToCheck = [
      ...collectTypeScriptFiles(oauthDir),
      join(gatewaySrcDir, 'config.ts'),
      join(gatewaySrcDir, 'index.ts'),
    ];

    expect(filesToCheck.length).toBeGreaterThanOrEqual(4);
    const violations: string[] = [];

    for (const filePath of filesToCheck) {
      const content = readFileSync(filePath, 'utf8');
      const relPath = relative(gatewaySrcDir, filePath);

      if (/['"]node:[^'"]+['"]/.test(content)) {
        violations.push(`${relPath}: contains forbidden node:* module specifier`);
      }
      if (/\bprocess\.env\b/.test(content)) {
        violations.push(`${relPath}: contains forbidden process.env reference`);
      }
      if (/\bBuffer\b/.test(content)) {
        violations.push(`${relPath}: contains forbidden Buffer reference`);
      }
    }

    expect(violations).toEqual([]);
  });
});

describe('CIMD defensive edge branches for 100% V8 statement coverage', () => {
  it('covers malformed URL syntax, array element checks, maxCacheEntries=0, and streaming timeout/error edges', async () => {
    expect(isCimdClientId('not-a-url')).toBe(false);
    expectCimdError(() => parseCimdClientIdUrl('not-a-url'), 'INVALID_CLIENT_ID');

    expectCimdError(
      () =>
        validateCimdMetadata(VALID_CLIENT_ID, {
          client_id: VALID_CLIENT_ID,
          redirect_uris: ['https://[invalid'],
        }),
      'INVALID_METADATA',
    );
    expectCimdError(
      () =>
        validateCimdMetadata(VALID_CLIENT_ID, {
          client_id: VALID_CLIENT_ID,
          redirect_uris: ['https://claude.ai/cb'],
          grant_types: [],
        }),
      'INVALID_METADATA',
    );
    expectCimdError(
      () =>
        validateCimdMetadata(VALID_CLIENT_ID, {
          client_id: VALID_CLIENT_ID,
          redirect_uris: ['https://claude.ai/cb'],
          grant_types: [123],
        }),
      'INVALID_METADATA',
    );

    const badLocFetch = vi
      .fn<CimdFetchFn>()
      .mockResolvedValueOnce(
        new Response(null, { status: 302, headers: { location: 'https://[invalid' } }),
      )
      .mockResolvedValueOnce(
        new Response(null, { status: 302, headers: { location: `/${'a'.repeat(2040)}` } }),
      );
    const badLocValidator = createCimdValidator({ fetchFn: badLocFetch });
    await expectCimdReject(badLocValidator.resolveClient(VALID_CLIENT_ID), 'INVALID_REDIRECT');
    await expectCimdReject(badLocValidator.resolveClient(VALID_CLIENT_ID), 'INVALID_REDIRECT');

    const dnsErrFetch = vi
      .fn<CimdFetchFn>()
      .mockRejectedValueOnce(new CimdValidationError('DNS_RESOLUTION_FAILED', 'DNS failed'));
    const zeroCacheValidator = createCimdValidator({ fetchFn: dnsErrFetch, maxCacheEntries: 0 });
    await expectCimdReject(
      zeroCacheValidator.resolveClient(VALID_CLIENT_ID),
      'DNS_RESOLUTION_FAILED',
    );

    const activeController = new AbortController();
    const okFetch = vi.fn<CimdFetchFn>().mockResolvedValueOnce(jsonResponse(validMetadata()));
    const okValidator = createCimdValidator({ fetchFn: okFetch, maxCacheEntries: 0 });
    const okClient = await okValidator.resolveClient(VALID_CLIENT_ID, {
      signal: activeController.signal,
    });
    expect(okClient.clientId).toBe(VALID_CLIENT_ID);

    const failController = new AbortController();
    const failFetch = vi
      .fn<CimdFetchFn>()
      .mockResolvedValueOnce(new Response('bad', { status: 500 }));
    await expectCimdReject(
      createCimdValidator({ fetchFn: failFetch }).resolveClient(VALID_CLIENT_ID, {
        signal: failController.signal,
      }),
      'FETCH_FAILED',
    );

    const stallingStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(10).fill(0x20));
      },
    });
    const streamTimeoutFetch = vi.fn<CimdFetchFn>().mockResolvedValueOnce(
      new Response(stallingStream, {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
    );
    await expectCimdReject(
      createCimdValidator({ fetchFn: streamTimeoutFetch, timeoutMs: 20 }).resolveClient(
        VALID_CLIENT_ID,
      ),
      'FETCH_TIMEOUT',
    );

    let storageCalls = 0;
    const racingStorage = {
      getOAuthClient: vi.fn<IStorageDriver['getOAuthClient']>().mockImplementation(async () => {
        storageCalls += 1;
        if (storageCalls === 1) {
          return null;
        }
        return {
          clientId: VALID_CLIENT_ID,
          kind: 'dcr' as const,
          redirectUris: ['https://claude.ai/cb'],
          createdAt: '2026-11-30T12:00:00.000Z',
          updatedAt: '2026-11-30T12:00:00.000Z',
        };
      }),
      upsertOAuthClient: vi.fn<IStorageDriver['upsertOAuthClient']>(),
    } as unknown as IStorageDriver;
    const raceValidator = createCimdValidator({
      fetchFn: vi.fn<CimdFetchFn>().mockResolvedValueOnce(jsonResponse(validMetadata())),
      storage: racingStorage,
    });
    await expectCimdReject(raceValidator.resolveClient(VALID_CLIENT_ID), 'CIMD_CLIENT_CONFLICT');
  });
});
