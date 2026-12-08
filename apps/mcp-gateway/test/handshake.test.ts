/// <reference types="node" />
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { IStorageDriver } from '@mcphub/core';
import { createSqliteStorageDriver, type SqliteStorageDriver } from '@mcphub/storage-sqlite';
import { Hono } from 'hono';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  ACCESS_TOKEN_TTL_SECONDS as INDEX_ACCESS_TOKEN_TTL_SECONDS,
  AUTH_CODE_TTL_SECONDS as INDEX_AUTH_CODE_TTL_SECONDS,
  AUTHORIZE_MAX_SCOPE_LENGTH as INDEX_AUTHORIZE_MAX_SCOPE_LENGTH,
  AUTHORIZE_MAX_STATE_LENGTH as INDEX_AUTHORIZE_MAX_STATE_LENGTH,
  DEFAULT_REFRESH_TOKEN_TTL_SECONDS as INDEX_DEFAULT_REFRESH_TOKEN_TTL_SECONDS,
  MAX_REFRESH_TOKEN_LENGTH as INDEX_MAX_REFRESH_TOKEN_LENGTH,
  MAX_REFRESH_TOKEN_TTL_SECONDS as INDEX_MAX_REFRESH_TOKEN_TTL_SECONDS,
  MIN_REFRESH_TOKEN_TTL_SECONDS as INDEX_MIN_REFRESH_TOKEN_TTL_SECONDS,
  OAuthResourceError as IndexOAuthResourceError,
  TOKEN_MAX_PAYLOAD_BYTES as INDEX_TOKEN_MAX_PAYLOAD_BYTES,
  buildAuthorizeErrorRedirect as indexBuildAuthorizeErrorRedirect,
  computeCodeChallengeS256,
  createApp,
  createCimdValidator,
  hashOpaqueToken,
  issueAuthorizationCode as indexIssueAuthorizationCode,
  registerOAuthHandshakeRoutes as indexRegisterOAuthHandshakeRoutes,
  resolveResourcePluginSlug as indexResolveResourcePluginSlug,
  type CimdFetchFn,
  type GatewayAppOptions,
  type OAuthAuthorizeHandler,
  type OAuthHandshakeRoutesOptions,
  type ValidatedAuthorizeRequest,
} from '../src/index.js';
import { createNodeGatewayServer, type NodeGatewayServerHandle } from '../src/node-server.js';
import {
  ACCESS_TOKEN_TTL_SECONDS,
  AUTH_CODE_TTL_SECONDS,
  AUTHORIZE_MAX_SCOPE_LENGTH,
  AUTHORIZE_MAX_STATE_LENGTH,
  DEFAULT_REFRESH_TOKEN_TTL_SECONDS,
  MAX_REFRESH_TOKEN_LENGTH,
  MAX_REFRESH_TOKEN_TTL_SECONDS,
  MIN_REFRESH_TOKEN_TTL_SECONDS,
  OAuthResourceError,
  TOKEN_MAX_PAYLOAD_BYTES,
  buildAuthorizeErrorRedirect,
  issueAuthorizationCode,
  registerOAuthHandshakeRoutes,
  resolveResourcePluginSlug,
  type OAuthAuthorizeErrorCode,
  type OAuthTokenErrorCode,
  type ResolvedResourceTarget,
} from '../src/oauth/handshake.js';

const APP_BASE_URL = 'https://hub.example.com';
const PLUGIN_RESOURCE = 'https://hub.example.com/fiainvest/mcp';
const CHATGPT_REDIRECT = 'https://chatgpt.com/aip/g-123456/oauth/callback';
const CLAUDE_CLIENT_ID = 'https://claude.ai/oauth/client.json';
const CLAUDE_REDIRECT = 'https://claude.ai/api/mcp/auth_callback';
const SYNTHETIC_KEY_HEX = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

// RFC 7636 Appendix B test vector
const TEST_VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
const TEST_CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

interface RawSqliteStatement {
  all(
    ...params: readonly (string | number | null)[]
  ): readonly Record<string, string | number | null>[];
}

interface RawSqliteDb {
  prepare(sql: string): RawSqliteStatement;
}

function querySqliteRows(
  storage: SqliteStorageDriver,
  sql: string,
  ...params: readonly (string | number | null)[]
): readonly Record<string, string | number | null>[] {
  const internal = storage as unknown as { readonly db: RawSqliteDb };
  return internal.db.prepare(sql).all(...params);
}

const activeHandles: NodeGatewayServerHandle[] = [];
const activeStorages: SqliteStorageDriver[] = [];

afterEach(async () => {
  while (activeHandles.length > 0) {
    const handle = activeHandles.pop();
    if (handle) {
      await handle.stop();
    }
  }
  while (activeStorages.length > 0) {
    const storage = activeStorages.pop();
    if (storage) {
      await storage.close();
    }
  }
});

async function createTestStorageWithUser(
  userId = 'user_1',
  nowIso = '2026-12-01T10:00:00.000Z',
): Promise<SqliteStorageDriver> {
  const storage = createSqliteStorageDriver({ filename: ':memory:' });
  await storage.migrate();
  await storage.upsertUser({
    id: userId,
    email: `${userId}@example.com`,
    nowIso,
  });
  activeStorages.push(storage);
  return storage;
}

function encodeBasicAuth(clientId: string, clientSecret: string): string {
  const raw = `${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`;
  const bytes = new TextEncoder().encode(raw);
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return `Basic ${btoa(binary)}`;
}

function expectTokenNoCacheHeaders(res: Response): void {
  expect(res.headers.get('cache-control')).toBe('no-store');
  expect(res.headers.get('pragma')).toBe('no-cache');
}

async function expectTokenError(
  res: Response,
  status: number,
  errorCode: OAuthTokenErrorCode,
  forbiddenLeakSubstrings: readonly string[] = [],
): Promise<void> {
  expect(res.status).toBe(status);
  expectTokenNoCacheHeaders(res);
  const rawText = await res.text();
  const parsed = JSON.parse(rawText) as { error: string; error_description: string };
  expect(parsed.error).toBe(errorCode);
  expect(parsed.error_description.length).toBeGreaterThan(0);
  for (const secret of forbiddenLeakSubstrings) {
    expect(rawText).not.toContain(secret);
  }
}

function makeAuthorizeUrl(params: Record<string, string>): string {
  const url = new URL('/oauth/authorize', APP_BASE_URL);
  for (const [key, value] of Object.entries(params)) {
    url.searchParams.set(key, value);
  }
  return `${url.pathname}${url.search}`;
}

function makeAutoApproveHandler(userId = 'user_1'): OAuthAuthorizeHandler {
  return async ({ storage, authorizeRequest, now }) =>
    issueAuthorizationCode({
      storage,
      userId,
      authorizeRequest,
      now,
    });
}

describe('OAuth 2.1 Handshake (PKCE S256, RFC 8707 resource, /oauth/authorize & /oauth/token)', () => {
  it('exports ratified constants, types, and barrel re-exports from @mcphub/gateway', () => {
    expect(AUTH_CODE_TTL_SECONDS).toBe(120);
    expect(AUTHORIZE_MAX_STATE_LENGTH).toBe(4096);
    expect(AUTHORIZE_MAX_SCOPE_LENGTH).toBe(1024);
    expect(TOKEN_MAX_PAYLOAD_BYTES).toBe(8 * 1024);
    expect(ACCESS_TOKEN_TTL_SECONDS).toBe(3600);
    expect(DEFAULT_REFRESH_TOKEN_TTL_SECONDS).toBe(30 * 86_400);
    expect(MIN_REFRESH_TOKEN_TTL_SECONDS).toBe(3600);
    expect(MAX_REFRESH_TOKEN_TTL_SECONDS).toBe(60 * 86_400);
    expect(MAX_REFRESH_TOKEN_LENGTH).toBe(512);

    expect(INDEX_AUTH_CODE_TTL_SECONDS).toBe(AUTH_CODE_TTL_SECONDS);
    expect(INDEX_AUTHORIZE_MAX_STATE_LENGTH).toBe(AUTHORIZE_MAX_STATE_LENGTH);
    expect(INDEX_AUTHORIZE_MAX_SCOPE_LENGTH).toBe(AUTHORIZE_MAX_SCOPE_LENGTH);
    expect(INDEX_TOKEN_MAX_PAYLOAD_BYTES).toBe(TOKEN_MAX_PAYLOAD_BYTES);
    expect(INDEX_ACCESS_TOKEN_TTL_SECONDS).toBe(ACCESS_TOKEN_TTL_SECONDS);
    expect(INDEX_DEFAULT_REFRESH_TOKEN_TTL_SECONDS).toBe(DEFAULT_REFRESH_TOKEN_TTL_SECONDS);
    expect(INDEX_MIN_REFRESH_TOKEN_TTL_SECONDS).toBe(MIN_REFRESH_TOKEN_TTL_SECONDS);
    expect(INDEX_MAX_REFRESH_TOKEN_TTL_SECONDS).toBe(MAX_REFRESH_TOKEN_TTL_SECONDS);
    expect(INDEX_MAX_REFRESH_TOKEN_LENGTH).toBe(MAX_REFRESH_TOKEN_LENGTH);

    expect(IndexOAuthResourceError).toBe(OAuthResourceError);
    expect(indexResolveResourcePluginSlug).toBe(resolveResourcePluginSlug);
    expect(indexIssueAuthorizationCode).toBe(issueAuthorizationCode);
    expect(indexBuildAuthorizeErrorRedirect).toBe(buildAuthorizeErrorRedirect);
    expect(indexRegisterOAuthHandshakeRoutes).toBe(registerOAuthHandshakeRoutes);

    const _optionsCheck: GatewayAppOptions = {
      defaultPluginSlug: 'fiainvest',
      authorizeHandler: makeAutoApproveHandler(),
      handshakeOptions: { now: () => 1_700_000_000_000 },
    };
    expect(_optionsCheck.defaultPluginSlug).toBe('fiainvest');
  });

  it('fails closed with 503 server_misconfigured when appBaseUrl or storage is omitted', async () => {
    const appNoConfig = createApp();
    const authMissingBase = await appNoConfig.request('/oauth/authorize');
    expect(authMissingBase.status).toBe(503);
    expect(authMissingBase.headers.get('cache-control')).toBe('no-store');
    await expect(authMissingBase.json()).resolves.toEqual({
      error: 'server_misconfigured',
      error_description: 'APP_BASE_URL is not configured',
    });

    const tokenMissingBase = await appNoConfig.request('/oauth/token', { method: 'POST' });
    expect(tokenMissingBase.status).toBe(503);
    expectTokenNoCacheHeaders(tokenMissingBase);
    await expect(tokenMissingBase.json()).resolves.toEqual({
      error: 'server_misconfigured',
      error_description: 'APP_BASE_URL is not configured',
    });

    const storage = await createTestStorageWithUser();
    const appOnlyStorage = createApp({ storage });
    expect((await appOnlyStorage.request('/oauth/authorize')).status).toBe(503);
    const tokenOnlyStorage = await appOnlyStorage.request('/oauth/token', { method: 'POST' });
    expect(tokenOnlyStorage.status).toBe(503);
    expectTokenNoCacheHeaders(tokenOnlyStorage);

    const appNoStorage = createApp({ appBaseUrl: APP_BASE_URL });
    const authMissingStorage = await appNoStorage.request('/oauth/authorize');
    expect(authMissingStorage.status).toBe(503);
    expect(authMissingStorage.headers.get('cache-control')).toBe('no-store');
    await expect(authMissingStorage.json()).resolves.toEqual({
      error: 'server_misconfigured',
      error_description: 'Storage driver is not configured',
    });

    const tokenMissingStorage = await appNoStorage.request('/oauth/token', { method: 'POST' });
    expect(tokenMissingStorage.status).toBe(503);
    expectTokenNoCacheHeaders(tokenMissingStorage);
    await expect(tokenMissingStorage.json()).resolves.toEqual({
      error: 'server_misconfigured',
      error_description: 'Storage driver is not configured',
    });

    expect(() =>
      createApp({
        appBaseUrl: APP_BASE_URL,
        storage,
        defaultPluginSlug: 'invalid--slug',
      }),
    ).toThrow();
  });

  it('resolves RFC 8707 resource indicators strictly anchored to APP_BASE_URL', () => {
    const resolved = resolveResourcePluginSlug(PLUGIN_RESOURCE, `${APP_BASE_URL}/`);
    expect(resolved).toEqual<ResolvedResourceTarget>({
      pluginSlug: 'fiainvest',
      resourceUri: PLUGIN_RESOURCE,
    });

    const hyphenated = resolveResourcePluginSlug(
      'https://hub.example.com/my-plugin-1/mcp',
      APP_BASE_URL,
    );
    expect(hyphenated).toEqual<ResolvedResourceTarget>({
      pluginSlug: 'my-plugin-1',
      resourceUri: 'https://hub.example.com/my-plugin-1/mcp',
    });

    const fallback = resolveResourcePluginSlug(undefined, APP_BASE_URL, 'fiainvest');
    expect(fallback).toEqual<ResolvedResourceTarget>({
      pluginSlug: 'fiainvest',
      resourceUri: PLUGIN_RESOURCE,
    });

    // Omitted without defaultPluginSlug -> invalid_request
    try {
      resolveResourcePluginSlug(undefined, APP_BASE_URL);
      expect.unreachable('Expected OAuthResourceError');
    } catch (error) {
      expect(error).toBeInstanceOf(OAuthResourceError);
      const resErr = error as OAuthResourceError;
      expect(resErr.name).toBe('OAuthResourceError');
      expect(resErr.code).toBe('invalid_request');
    }

    // Invalid resources -> invalid_target
    const invalidTargets = [
      '',
      `https://hub.example.com/${'a'.repeat(2040)}/mcp`,
      'https://hub.example.com/fiainvest/mcp ',
      'https://hub.example.com/fiainvest/mcp\n',
      'https://hub.example.com/fiainvest/mcp\u0000',
      'https://hub.example.com\\fiainvest/mcp',
      'https://hub.example.com/fiainvest/mcp?x=1',
      'https://hub.example.com/fiainvest/mcp#frag',
      'not-a-url',
      'https://user:pass@hub.example.com/fiainvest/mcp',
      'https://evil.example.com/fiainvest/mcp',
      'http://hub.example.com/fiainvest/mcp',
      'https://hub.example.com:443/fiainvest/mcp',
      'https://hub.example.com:8443/fiainvest/mcp',
      'https://HUB.EXAMPLE.COM/fiainvest/mcp',
      'https://hub.example.com/other/../fiainvest/mcp',
      'https://hub.example.com/',
      'https://hub.example.com/fiainvest',
      'https://hub.example.com/fiainvest/mcp/',
      'https://hub.example.com/fiainvest/mcp/extra',
      'https://hub.example.com/bad--slug/mcp',
      'https://hub.example.com/-bad/mcp',
      'https://hub.example.com/bad-/mcp',
      'https://hub.example.com/BAD/mcp',
    ];

    for (const badResource of invalidTargets) {
      try {
        resolveResourcePluginSlug(badResource, APP_BASE_URL);
        expect.unreachable(`Expected invalid_target for ${badResource}`);
      } catch (error) {
        expect(error).toBeInstanceOf(OAuthResourceError);
        expect((error as OAuthResourceError).code).toBe('invalid_target');
      }
    }
  });

  it('enforces GET /oauth/authorize Phase 1 (400/500 JSON, never 302) for unverified clients or redirect URIs', async () => {
    const storage = await createTestStorageWithUser();
    await storage.upsertOAuthClient({
      clientId: 'dcr_valid',
      kind: 'dcr',
      redirectUris: ['https://vscode.dev/redirect'],
      tokenEndpointAuthMethod: 'none',
      nowIso: '2026-12-01T10:00:00.000Z',
    });
    await storage.upsertOAuthClient({
      clientId: 'cached_cimd_non_dcr',
      kind: 'cimd',
      redirectUris: ['https://claude.ai/cb'],
      tokenEndpointAuthMethod: 'none',
      nowIso: '2026-12-01T10:00:00.000Z',
    });

    const app = createApp({
      appBaseUrl: APP_BASE_URL,
      storage,
      cimdFetch: vi.fn<CimdFetchFn>(),
      authorizeHandler: makeAutoApproveHandler(),
    });

    const invalidRequestPaths = [
      '/oauth/authorize',
      `/oauth/authorize?client_id=chatgpt`,
      `/oauth/authorize?redirect_uri=${encodeURIComponent(CHATGPT_REDIRECT)}`,
      `/oauth/authorize?client_id=&redirect_uri=${encodeURIComponent(CHATGPT_REDIRECT)}`,
      `/oauth/authorize?client_id=chatgpt&redirect_uri=`,
      `/oauth/authorize?client_id=chatgpt&client_id=chatgpt&redirect_uri=${encodeURIComponent(CHATGPT_REDIRECT)}`,
      `/oauth/authorize?client_id=chatgpt&redirect_uri=${encodeURIComponent(CHATGPT_REDIRECT)}&redirect_uri=${encodeURIComponent(CHATGPT_REDIRECT)}`,
    ];

    for (const path of invalidRequestPaths) {
      const res = await app.request(path);
      expect(res.status).toBe(400);
      expect(res.headers.get('cache-control')).toBe('no-store');
      expect(res.headers.get('location')).toBeNull();
      await expect(res.json()).resolves.toMatchObject({ error: 'invalid_request' });
    }

    const invalidClientIds = [
      'dcr_unknown',
      'https://127.0.0.1/client.json',
      'cached_cimd_non_dcr',
    ];
    for (const clientId of invalidClientIds) {
      const res = await app.request(
        makeAuthorizeUrl({
          client_id: clientId,
          redirect_uri: 'https://vscode.dev/redirect',
          response_type: 'code',
          code_challenge: TEST_CHALLENGE,
          code_challenge_method: 'S256',
          resource: PLUGIN_RESOURCE,
        }),
      );
      expect(res.status).toBe(400);
      expect(res.headers.get('cache-control')).toBe('no-store');
      expect(res.headers.get('location')).toBeNull();
      await expect(res.json()).resolves.toMatchObject({ error: 'invalid_client' });
    }

    const badRedirectRes = await app.request(
      makeAuthorizeUrl({
        client_id: 'chatgpt',
        redirect_uri: 'https://evil.example.com/aip/g-1/oauth/callback',
        response_type: 'code',
        code_challenge: TEST_CHALLENGE,
        code_challenge_method: 'S256',
        resource: PLUGIN_RESOURCE,
      }),
    );
    expect(badRedirectRes.status).toBe(400);
    expect(badRedirectRes.headers.get('cache-control')).toBe('no-store');
    expect(badRedirectRes.headers.get('location')).toBeNull();
    await expect(badRedirectRes.json()).resolves.toMatchObject({ error: 'invalid_redirect_uri' });

    const brokenStorage = {
      getOAuthClient: vi
        .fn<IStorageDriver['getOAuthClient']>()
        .mockRejectedValueOnce(new Error('SQLITE_CANTOPEN /secret/db.sqlite')),
    } as unknown as IStorageDriver;
    const brokenApp = createApp({
      appBaseUrl: APP_BASE_URL,
      storage: brokenStorage,
    });
    const serverErrRes = await brokenApp.request(
      makeAuthorizeUrl({
        client_id: 'dcr_valid',
        redirect_uri: 'https://vscode.dev/redirect',
      }),
    );
    expect(serverErrRes.status).toBe(500);
    expect(serverErrRes.headers.get('cache-control')).toBe('no-store');
    await expect(serverErrRes.json()).resolves.toEqual({
      error: 'server_error',
      error_description: 'Failed to resolve OAuth client',
    });
  });

  it('enforces GET /oauth/authorize Phase 2 (302 error redirects, state hygiene, PKCE S256, resource, scope, and fail-closed default)', async () => {
    const storage = await createTestStorageWithUser();
    const baseApp = createApp({
      appBaseUrl: APP_BASE_URL,
      storage,
      scopesSupported: ['portfolio:read', 'orders:simulate'],
      authorizeHandler: makeAutoApproveHandler(),
    });

    const expectAuthorizeRedirectError = async (
      app: ReturnType<typeof createApp>,
      query: string,
      expectedError: OAuthAuthorizeErrorCode,
      expectedState?: string,
    ): Promise<URL> => {
      const res = await app.request(`/oauth/authorize?${query}`);
      expect(res.status).toBe(302);
      expect(res.headers.get('cache-control')).toBe('no-store');
      const location = res.headers.get('location');
      expect(location).toBeTruthy();
      const parsed = new URL(location!);
      expect(parsed.origin + parsed.pathname).toBe(CHATGPT_REDIRECT);
      expect(parsed.searchParams.get('error')).toBe(expectedError);
      expect(parsed.searchParams.get('error_description')).toBeTruthy();
      if (expectedState !== undefined) {
        expect(parsed.searchParams.get('state')).toBe(expectedState);
      } else {
        expect(parsed.searchParams.has('state')).toBe(false);
      }
      return parsed;
    };

    const baseParams = new URLSearchParams({
      client_id: 'chatgpt',
      redirect_uri: CHATGPT_REDIRECT,
      response_type: 'code',
      code_challenge: TEST_CHALLENGE,
      code_challenge_method: 'S256',
      resource: PLUGIN_RESOURCE,
    });

    // Bad/duplicate state must omit untrusted state from redirect
    for (const badStateQuery of [
      `${baseParams.toString()}&state=s1&state=s2`,
      `${baseParams.toString()}&state=`,
      `${baseParams.toString()}&state=${'s'.repeat(AUTHORIZE_MAX_STATE_LENGTH + 1)}`,
      `${baseParams.toString()}&state=${encodeURIComponent('bad\u0000state')}`,
      `${baseParams.toString()}&state=${encodeURIComponent('bad\nstate')}`,
    ]) {
      await expectAuthorizeRedirectError(baseApp, badStateQuery, 'invalid_request', undefined);
    }

    // Valid state (exact 4096 chars) is preserved across Phase 2 errors
    const validState = 's'.repeat(AUTHORIZE_MAX_STATE_LENGTH);

    // Duplicate query param
    await expectAuthorizeRedirectError(
      baseApp,
      `${baseParams.toString()}&state=${validState}&scope=portfolio:read&scope=orders:simulate`,
      'invalid_request',
      validState,
    );

    // Missing response_type vs unsupported response_type
    const missingResponseType = new URLSearchParams(baseParams);
    missingResponseType.delete('response_type');
    missingResponseType.set('state', validState);
    await expectAuthorizeRedirectError(
      baseApp,
      missingResponseType.toString(),
      'invalid_request',
      validState,
    );

    const unsupportedResponseType = new URLSearchParams(baseParams);
    unsupportedResponseType.set('response_type', 'token');
    unsupportedResponseType.set('state', validState);
    await expectAuthorizeRedirectError(
      baseApp,
      unsupportedResponseType.toString(),
      'unsupported_response_type',
      validState,
    );

    // Omitted or plain code_challenge_method rejected
    const missingMethod = new URLSearchParams(baseParams);
    missingMethod.delete('code_challenge_method');
    missingMethod.set('state', validState);
    await expectAuthorizeRedirectError(
      baseApp,
      missingMethod.toString(),
      'invalid_request',
      validState,
    );

    const plainMethod = new URLSearchParams(baseParams);
    plainMethod.set('code_challenge_method', 'plain');
    plainMethod.set('state', validState);
    await expectAuthorizeRedirectError(
      baseApp,
      plainMethod.toString(),
      'invalid_request',
      validState,
    );

    // Missing or invalid code_challenge
    const missingChallenge = new URLSearchParams(baseParams);
    missingChallenge.delete('code_challenge');
    missingChallenge.set('state', validState);
    await expectAuthorizeRedirectError(
      baseApp,
      missingChallenge.toString(),
      'invalid_request',
      validState,
    );

    const badChallenge = new URLSearchParams(baseParams);
    badChallenge.set('code_challenge', `${'a'.repeat(42)}=`);
    badChallenge.set('state', validState);
    await expectAuthorizeRedirectError(
      baseApp,
      badChallenge.toString(),
      'invalid_request',
      validState,
    );

    // Resource omitted (without default) vs invalid resource
    const missingResource = new URLSearchParams(baseParams);
    missingResource.delete('resource');
    missingResource.set('state', validState);
    await expectAuthorizeRedirectError(
      baseApp,
      missingResource.toString(),
      'invalid_request',
      validState,
    );

    const invalidResource = new URLSearchParams(baseParams);
    invalidResource.set('resource', 'https://evil.example.com/fiainvest/mcp');
    invalidResource.set('state', validState);
    await expectAuthorizeRedirectError(
      baseApp,
      invalidResource.toString(),
      'invalid_target',
      validState,
    );

    // Scope syntax and scopesSupported enforcement
    for (const badScope of [
      '',
      'a'.repeat(AUTHORIZE_MAX_SCOPE_LENGTH + 1),
      ' portfolio:read',
      'portfolio:read ',
      'portfolio:read  orders:simulate',
      'bad"scope',
      'portfolio:read unknown:scope',
    ]) {
      const badScopeParams = new URLSearchParams(baseParams);
      badScopeParams.set('scope', badScope);
      badScopeParams.set('state', validState);
      await expectAuthorizeRedirectError(
        baseApp,
        badScopeParams.toString(),
        'invalid_scope',
        validState,
      );
    }

    // Fail-closed default when authorizeHandler is unconfigured
    const failClosedApp = createApp({
      appBaseUrl: APP_BASE_URL,
      storage,
    });
    const validQuery = new URLSearchParams(baseParams);
    validQuery.set('state', 'st_ok');
    await expectAuthorizeRedirectError(
      failClosedApp,
      validQuery.toString(),
      'access_denied',
      'st_ok',
    );

    // Unexpected authorizeHandler throw -> sanitized 302 server_error
    const throwingHandlerApp = createApp({
      appBaseUrl: APP_BASE_URL,
      storage,
      authorizeHandler: async () => {
        throw new Error('DATABASE_SECRET_LEAK');
      },
    });
    const handlerErrUrl = await expectAuthorizeRedirectError(
      throwingHandlerApp,
      validQuery.toString(),
      'server_error',
      'st_ok',
    );
    expect(handlerErrUrl.searchParams.get('error_description')).not.toContain(
      'DATABASE_SECRET_LEAK',
    );

    // Unexpected saveAuthCode throw inside authorizeHandler -> sanitized 302 server_error
    const throwingSaveStorage = {
      getOAuthClient: storage.getOAuthClient.bind(storage),
      saveAuthCode: vi
        .fn<IStorageDriver['saveAuthCode']>()
        .mockRejectedValueOnce(new Error('DISK_FULL_INTERNAL')),
    } as unknown as IStorageDriver;
    const throwingSaveApp = createApp({
      appBaseUrl: APP_BASE_URL,
      storage: throwingSaveStorage,
      authorizeHandler: makeAutoApproveHandler(),
    });
    const saveErrUrl = await expectAuthorizeRedirectError(
      throwingSaveApp,
      validQuery.toString(),
      'server_error',
      'st_ok',
    );
    expect(saveErrUrl.searchParams.get('error_description')).not.toContain('DISK_FULL_INTERNAL');
  });

  it('tests issueAuthorizationCode and buildAuthorizeErrorRedirect helpers directly', async () => {
    const storage = await createTestStorageWithUser();
    const baseAuthorizeRequest: ValidatedAuthorizeRequest = {
      client: {
        clientId: 'chatgpt',
        kind: 'static',
        clientName: 'ChatGPT',
        redirectUri: `${CHATGPT_REDIRECT}?prompt=consent`,
        tokenEndpointAuthMethod: 'none',
      },
      redirectUri: `${CHATGPT_REDIRECT}?prompt=consent`,
      pluginSlug: 'fiainvest',
      resourceUri: PLUGIN_RESOURCE,
      codeChallenge: TEST_CHALLENGE,
      codeChallengeMethod: 'S256',
      scope: 'portfolio:read',
      state: 'st_helper',
    };

    const errRes = buildAuthorizeErrorRedirect(
      `${CHATGPT_REDIRECT}?prompt=consent`,
      'access_denied',
      'User denied consent',
      'st_helper',
    );
    expect(errRes.status).toBe(302);
    expect(errRes.headers.get('cache-control')).toBe('no-store');
    const errLoc = new URL(errRes.headers.get('location')!);
    expect(errLoc.searchParams.get('prompt')).toBe('consent');
    expect(errLoc.searchParams.get('error')).toBe('access_denied');
    expect(errLoc.searchParams.get('error_description')).toBe('User denied consent');
    expect(errLoc.searchParams.get('state')).toBe('st_helper');

    // Input validation on issueAuthorizationCode
    await expect(
      issueAuthorizationCode({
        storage,
        userId: '',
        authorizeRequest: baseAuthorizeRequest,
      }),
    ).rejects.toThrow(RangeError);
    for (const badTtl of [0, -1, 601, 10.5]) {
      await expect(
        issueAuthorizationCode({
          storage,
          userId: 'user_1',
          authorizeRequest: baseAuthorizeRequest,
          ttlSeconds: badTtl,
        }),
      ).rejects.toThrow(RangeError);
    }

    const nowMs = Date.UTC(2026, 11, 1, 10, 0, 0);
    const fixedCode = 'raw_deterministic_auth_code_for_test_0123456789';
    const okRes = await issueAuthorizationCode({
      storage,
      userId: 'user_1',
      authorizeRequest: baseAuthorizeRequest,
      now: () => nowMs,
      generateCode: () => fixedCode,
    });
    expect(okRes.status).toBe(302);
    expect(okRes.headers.get('cache-control')).toBe('no-store');

    const okLoc = new URL(okRes.headers.get('location')!);
    expect(okLoc.searchParams.get('prompt')).toBe('consent');
    expect(okLoc.searchParams.get('code')).toBe(fixedCode);
    expect(okLoc.searchParams.get('state')).toBe('st_helper');

    // Raw code must NOT be stored; only SHA-256 hash with 120s TTL
    const rawLookup = await storage.consumeAuthCode(fixedCode, new Date(nowMs).toISOString());
    expect(rawLookup).toBeNull();

    const expectedHash = await hashOpaqueToken(fixedCode);
    const consumed = await storage.consumeAuthCode(expectedHash, new Date(nowMs).toISOString());
    expect(consumed).not.toBeNull();
    expect(consumed?.expiresAt).toBe(new Date(nowMs + AUTH_CODE_TTL_SECONDS * 1000).toISOString());

    // Without state or custom now
    const noStateRes = await issueAuthorizationCode({
      storage,
      userId: 'user_1',
      authorizeRequest: {
        client: baseAuthorizeRequest.client,
        redirectUri: baseAuthorizeRequest.redirectUri,
        pluginSlug: baseAuthorizeRequest.pluginSlug,
        resourceUri: baseAuthorizeRequest.resourceUri,
        codeChallenge: baseAuthorizeRequest.codeChallenge,
        codeChallengeMethod: baseAuthorizeRequest.codeChallengeMethod,
        scope: baseAuthorizeRequest.scope,
      },
    });
    expect(noStateRes.status).toBe(302);
    const noStateLoc = new URL(noStateRes.headers.get('location')!);
    expect(noStateLoc.searchParams.has('code')).toBe(true);
    expect(noStateLoc.searchParams.has('state')).toBe(false);
  });

  it('completes full OAuth 2.1 PKCE S256 Triad handshakes (Static, CIMD, DCR) and enforces zero plaintext in SQLite', async () => {
    const nowMs = Date.UTC(2026, 11, 1, 12, 0, 0);
    const storage = await createTestStorageWithUser('user_triad', new Date(nowMs).toISOString());

    const cimdFetch = vi.fn<CimdFetchFn>().mockResolvedValue(
      new Response(
        JSON.stringify({
          client_id: CLAUDE_CLIENT_ID,
          client_name: 'Claude Web',
          redirect_uris: [CLAUDE_REDIRECT],
          token_endpoint_auth_method: 'none',
          grant_types: ['authorization_code'],
          response_types: ['code'],
          scope: 'portfolio:read',
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
    );

    const app = createApp({
      appBaseUrl: APP_BASE_URL,
      storage,
      cimdFetch,
      scopesSupported: ['portfolio:read', 'orders:simulate'],
      defaultPluginSlug: 'fiainvest',
      authorizeHandler: makeAutoApproveHandler('user_triad'),
      handshakeOptions: { now: () => nowMs } as Omit<
        OAuthHandshakeRoutesOptions,
        | 'appBaseUrl'
        | 'storage'
        | 'cimdValidator'
        | 'scopesSupported'
        | 'defaultPluginSlug'
        | 'authorizeHandler'
      >,
    });

    // 1. Static (ChatGPT)
    const staticAuthRes = await app.request(
      makeAuthorizeUrl({
        client_id: 'chatgpt',
        redirect_uri: CHATGPT_REDIRECT,
        response_type: 'code',
        code_challenge: TEST_CHALLENGE,
        code_challenge_method: 'S256',
        resource: PLUGIN_RESOURCE,
        scope: 'portfolio:read',
        state: 'state_chatgpt',
      }),
    );
    expect(staticAuthRes.status).toBe(302);
    const staticLoc = new URL(staticAuthRes.headers.get('location')!);
    expect(staticLoc.searchParams.get('state')).toBe('state_chatgpt');
    const staticCode = staticLoc.searchParams.get('code')!;
    expect(staticCode.length).toBeGreaterThan(20);

    const staticTokenRes = await app.request('/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded; charset=utf-8' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: 'chatgpt',
        redirect_uri: CHATGPT_REDIRECT,
        code: staticCode,
        code_verifier: TEST_VERIFIER,
      }).toString(),
    });
    expect(staticTokenRes.status).toBe(200);
    expectTokenNoCacheHeaders(staticTokenRes);
    const staticTokenJson = (await staticTokenRes.json()) as {
      access_token: string;
      refresh_token: string;
      token_type: string;
      expires_in: number;
      scope?: string;
    };
    expect(staticTokenJson.token_type).toBe('Bearer');
    expect(staticTokenJson.expires_in).toBe(3600);
    expect(staticTokenJson.scope).toBe('portfolio:read');
    expect(staticTokenJson.access_token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(staticTokenJson.refresh_token).toMatch(/^[A-Za-z0-9_-]{43}$/);

    // Verify SQLite stores ONLY hashes (never plaintext codes, access tokens, or refresh tokens)
    const authCodeRows = querySqliteRows(storage, 'SELECT * FROM oauth_auth_codes');
    const tokenRows = querySqliteRows(storage, 'SELECT * FROM oauth_tokens');
    const refreshTokenRows = querySqliteRows(storage, 'SELECT * FROM oauth_refresh_tokens');
    expect(JSON.stringify(authCodeRows)).not.toContain(staticCode);
    expect(JSON.stringify(tokenRows)).not.toContain(staticTokenJson.access_token);
    expect(JSON.stringify(refreshTokenRows)).not.toContain(staticTokenJson.refresh_token);
    expect(authCodeRows[0]?.code_hash).toBe(await hashOpaqueToken(staticCode));
    expect(tokenRows[0]?.token_hash).toBe(await hashOpaqueToken(staticTokenJson.access_token));
    expect(refreshTokenRows[0]?.token_hash).toBe(
      await hashOpaqueToken(staticTokenJson.refresh_token),
    );

    // 2. CIMD (Claude Web)
    const cimdAuthRes = await app.request(
      makeAuthorizeUrl({
        client_id: CLAUDE_CLIENT_ID,
        redirect_uri: CLAUDE_REDIRECT,
        response_type: 'code',
        code_challenge: TEST_CHALLENGE,
        code_challenge_method: 'S256',
        resource: PLUGIN_RESOURCE,
        state: 'state_claude',
      }),
    );
    expect(cimdAuthRes.status).toBe(302);
    const cimdCode = new URL(cimdAuthRes.headers.get('location')!).searchParams.get('code')!;
    const cimdTokenRes = await app.request('/oauth/token', {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        authorization: encodeBasicAuth(CLAUDE_CLIENT_ID, ''),
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        redirect_uri: CLAUDE_REDIRECT,
        code: cimdCode,
        code_verifier: TEST_VERIFIER,
        resource: PLUGIN_RESOURCE,
      }).toString(),
    });
    expect(cimdTokenRes.status).toBe(200);
    expectTokenNoCacheHeaders(cimdTokenRes);
    const cimdTokenJson = (await cimdTokenRes.json()) as {
      access_token: string;
      refresh_token: string;
      token_type: string;
      expires_in: number;
    };
    expect(cimdTokenJson.refresh_token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const cimdRefreshRows = querySqliteRows(
      storage,
      'SELECT token_hash FROM oauth_refresh_tokens WHERE client_id = ?',
      CLAUDE_CLIENT_ID,
    );
    expect(cimdRefreshRows).toHaveLength(1);
    expect(cimdRefreshRows[0]?.token_hash).toBe(await hashOpaqueToken(cimdTokenJson.refresh_token));

    // 3. DCR (POST /oauth/register -> GET /oauth/authorize -> POST /oauth/token with defaultPluginSlug and omitted scope)
    const dcrRegRes = await app.request('/oauth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        redirect_uris: ['https://vscode.dev/redirect'],
        client_name: 'VS Code',
      }),
    });
    expect(dcrRegRes.status).toBe(201);
    const dcrRegBody = (await dcrRegRes.json()) as { client_id: string };

    const dcrAuthRes = await app.request(
      makeAuthorizeUrl({
        client_id: dcrRegBody.client_id,
        redirect_uri: 'https://vscode.dev/redirect',
        response_type: 'code',
        code_challenge: TEST_CHALLENGE,
        code_challenge_method: 'S256',
        state: 'state_dcr',
      }),
    );
    expect(dcrAuthRes.status).toBe(302);
    const dcrCode = new URL(dcrAuthRes.headers.get('location')!).searchParams.get('code')!;

    const dcrTokenRes = await app.request('/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: dcrRegBody.client_id,
        redirect_uri: 'https://vscode.dev/redirect',
        code: dcrCode,
        code_verifier: TEST_VERIFIER,
      }).toString(),
    });
    expect(dcrTokenRes.status).toBe(200);
    expectTokenNoCacheHeaders(dcrTokenRes);
    const dcrTokenJson = (await dcrTokenRes.json()) as Record<string, unknown>;
    expect(dcrTokenJson.token_type).toBe('Bearer');
    expect(dcrTokenJson.expires_in).toBe(3600);
    expect(dcrTokenJson.refresh_token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect('scope' in dcrTokenJson).toBe(false);
    const dcrRefreshRows = querySqliteRows(
      storage,
      'SELECT token_hash FROM oauth_refresh_tokens WHERE client_id = ?',
      dcrRegBody.client_id,
    );
    expect(dcrRefreshRows).toHaveLength(1);
    expect(dcrRefreshRows[0]?.token_hash).toBe(
      await hashOpaqueToken(dcrTokenJson.refresh_token as string),
    );

    // 4. GET /oauth/authorize without state parameter
    const noStateAuthRes = await app.request(
      makeAuthorizeUrl({
        client_id: 'chatgpt',
        redirect_uri: CHATGPT_REDIRECT,
        response_type: 'code',
        code_challenge: TEST_CHALLENGE,
        code_challenge_method: 'S256',
      }),
    );
    expect(noStateAuthRes.status).toBe(302);
    const noStateAuthLoc = new URL(noStateAuthRes.headers.get('location')!);
    expect(noStateAuthLoc.searchParams.has('code')).toBe(true);
    expect(noStateAuthLoc.searchParams.has('state')).toBe(false);
  });

  it('enforces POST /oauth/token body limits, form parsing, HTTP Basic vs public auth, and grant_type guards', async () => {
    const storage = await createTestStorageWithUser();
    const app = createApp({
      appBaseUrl: APP_BASE_URL,
      storage,
      authorizeHandler: makeAutoApproveHandler(),
    });

    // Non-form Content-Type (including truly absent Content-Type)
    await expectTokenError(
      await app.request('/oauth/token', {
        method: 'POST',
      }),
      400,
      'invalid_request',
    );
    for (const badContentType of [undefined, 'application/json', 'text/plain']) {
      const headers = new Headers();
      if (badContentType !== undefined) {
        headers.set('content-type', badContentType);
      }
      const res = await app.request('/oauth/token', {
        method: 'POST',
        headers,
        body: 'grant_type=authorization_code',
      });
      await expectTokenError(res, 400, 'invalid_request');
    }

    // Content-Length > 8192 (with body & null body)
    await expectTokenError(
      await app.request('/oauth/token', {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          'content-length': String(TOKEN_MAX_PAYLOAD_BYTES + 1),
        },
        body: 'grant_type=authorization_code',
      }),
      413,
      'invalid_request',
    );
    await expectTokenError(
      await app.request('/oauth/token', {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          'content-length': String(TOKEN_MAX_PAYLOAD_BYTES + 1),
        },
      }),
      413,
      'invalid_request',
    );

    // Streaming body > 8192 without Content-Length
    const hugeStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(TOKEN_MAX_PAYLOAD_BYTES + 10).fill(0x61));
        controller.close();
      },
    });
    const hugeStreamInit: RequestInit & { duplex: 'half' } = {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: hugeStream,
      duplex: 'half',
    };
    await expectTokenError(
      await app.request('/oauth/token', hugeStreamInit),
      413,
      'invalid_request',
    );

    // body === null
    await expectTokenError(
      await app.request('/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
      }),
      400,
      'invalid_request',
    );

    // Invalid UTF-8
    await expectTokenError(
      await app.request('/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new Uint8Array([0xff, 0xfe]),
      }),
      400,
      'invalid_request',
    );

    // Errored ReadableStream
    const erroredStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        controller.error(new Error('stream broken'));
      },
    });
    const erroredStreamInit: RequestInit & { duplex: 'half' } = {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: erroredStream,
      duplex: 'half',
    };
    await expectTokenError(
      await app.request('/oauth/token', erroredStreamInit),
      400,
      'invalid_request',
    );

    // Duplicate form parameter
    await expectTokenError(
      await app.request('/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: 'grant_type=authorization_code&grant_type=authorization_code&client_id=chatgpt',
      }),
      400,
      'invalid_request',
    );

    // Dual auth (Basic header + form client_id or client_secret)
    await expectTokenError(
      await app.request('/oauth/token', {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          authorization: encodeBasicAuth('chatgpt', ''),
        },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: 'chatgpt',
          redirect_uri: CHATGPT_REDIRECT,
          code: 'abc',
          code_verifier: TEST_VERIFIER,
        }).toString(),
      }),
      400,
      'invalid_request',
    );
    await expectTokenError(
      await app.request('/oauth/token', {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          authorization: encodeBasicAuth('chatgpt', ''),
        },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_secret: 'super_secret',
          redirect_uri: CHATGPT_REDIRECT,
          code: 'abc',
          code_verifier: TEST_VERIFIER,
        }).toString(),
      }),
      400,
      'invalid_request',
      ['super_secret'],
    );

    // Malformed Authorization headers -> 400 invalid_request
    for (const badAuthHeader of [
      'Bearer some_token',
      'Basic !!!not-base64!!!',
      `Basic ${btoa('missing_colon')}`,
      `Basic ${btoa('%ZZ:')}`,
      `Basic ${btoa('\xff:')}`,
    ]) {
      await expectTokenError(
        await app.request('/oauth/token', {
          method: 'POST',
          headers: {
            'content-type': 'application/x-www-form-urlencoded',
            authorization: badAuthHeader,
          },
          body: new URLSearchParams({
            grant_type: 'authorization_code',
            redirect_uri: CHATGPT_REDIRECT,
            code: 'abc',
            code_verifier: TEST_VERIFIER,
          }).toString(),
        }),
        400,
        'invalid_request',
      );
    }

    // Non-empty Basic secret or empty Basic client_id -> 400 invalid_client
    await expectTokenError(
      await app.request('/oauth/token', {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          authorization: encodeBasicAuth('chatgpt', 'secret_val_123'),
        },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          redirect_uri: CHATGPT_REDIRECT,
          code: 'abc',
          code_verifier: TEST_VERIFIER,
        }).toString(),
      }),
      400,
      'invalid_client',
      ['secret_val_123'],
    );
    await expectTokenError(
      await app.request('/oauth/token', {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          authorization: encodeBasicAuth('', ''),
        },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          redirect_uri: CHATGPT_REDIRECT,
          code: 'abc',
          code_verifier: TEST_VERIFIER,
        }).toString(),
      }),
      400,
      'invalid_client',
    );

    // Form client_secret -> 400 invalid_client
    await expectTokenError(
      await app.request('/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: 'chatgpt',
          client_secret: 'secret_post_123',
          redirect_uri: CHATGPT_REDIRECT,
          code: 'abc',
          code_verifier: TEST_VERIFIER,
        }).toString(),
      }),
      400,
      'invalid_client',
      ['secret_post_123'],
    );

    // Missing / invalid form client_id
    for (const badClientId of ['', 'bad id', 'a'.repeat(2049), 'id\n']) {
      await expectTokenError(
        await app.request('/oauth/token', {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            grant_type: 'authorization_code',
            client_id: badClientId,
            redirect_uri: CHATGPT_REDIRECT,
            code: 'abc',
            code_verifier: TEST_VERIFIER,
          }).toString(),
        }),
        400,
        'invalid_request',
      );
    }

    // Missing grant_type vs unsupported grant_type
    await expectTokenError(
      await app.request('/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          client_id: 'chatgpt',
          redirect_uri: CHATGPT_REDIRECT,
          code: 'abc',
          code_verifier: TEST_VERIFIER,
        }).toString(),
      }),
      400,
      'invalid_request',
    );
    await expectTokenError(
      await app.request('/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'client_credentials',
          client_id: 'chatgpt',
          redirect_uri: CHATGPT_REDIRECT,
          code: 'abc',
          code_verifier: TEST_VERIFIER,
        }).toString(),
      }),
      400,
      'unsupported_grant_type',
    );

    // Invalid syntactic code, redirect_uri, code_verifier
    await expectTokenError(
      await app.request('/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: 'chatgpt',
          redirect_uri: CHATGPT_REDIRECT,
          code: 'bad code with space',
          code_verifier: TEST_VERIFIER,
        }).toString(),
      }),
      400,
      'invalid_request',
      ['bad code with space', TEST_VERIFIER],
    );
    await expectTokenError(
      await app.request('/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: 'chatgpt',
          redirect_uri: `${CHATGPT_REDIRECT}#frag`,
          code: 'valid_code_123',
          code_verifier: TEST_VERIFIER,
        }).toString(),
      }),
      400,
      'invalid_request',
      ['valid_code_123', TEST_VERIFIER],
    );
    await expectTokenError(
      await app.request('/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: 'chatgpt',
          redirect_uri: CHATGPT_REDIRECT,
          code: 'valid_code_123',
          code_verifier: 'too_short_verifier',
        }).toString(),
      }),
      400,
      'invalid_request',
      ['valid_code_123', 'too_short_verifier'],
    );
  });

  it('burns authorization codes atomically on replay, expiry, binding mismatches, and enforces prior-token revocation + touchUserActivity', async () => {
    let nowMs = Date.UTC(2026, 11, 1, 14, 0, 0);
    const storage = await createTestStorageWithUser('user_atomic', new Date(nowMs).toISOString());

    const app = createApp({
      appBaseUrl: APP_BASE_URL,
      storage,
      authorizeHandler: makeAutoApproveHandler('user_atomic'),
      handshakeOptions: { now: () => nowMs },
    });

    const issueFreshCode = async (verifier = TEST_VERIFIER): Promise<string> => {
      const challenge = await computeCodeChallengeS256(verifier);
      const res = await app.request(
        makeAuthorizeUrl({
          client_id: 'chatgpt',
          redirect_uri: CHATGPT_REDIRECT,
          response_type: 'code',
          code_challenge: challenge,
          code_challenge_method: 'S256',
          resource: PLUGIN_RESOURCE,
          scope: 'portfolio:read',
          state: 'st_atomic',
        }),
      );
      expect(res.status).toBe(302);
      return new URL(res.headers.get('location')!).searchParams.get('code')!;
    };

    const exchangeCode = async (params: Record<string, string>): Promise<Response> =>
      app.request('/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: 'chatgpt',
          redirect_uri: CHATGPT_REDIRECT,
          code_verifier: TEST_VERIFIER,
          ...params,
        }).toString(),
      });

    // 1. Unknown code
    const unknownRes = await exchangeCode({ code: 'unknown_code_xyz' });
    expect(unknownRes.status).toBe(400);
    expectTokenNoCacheHeaders(unknownRes);
    await expect(unknownRes.json()).resolves.toMatchObject({ error: 'invalid_grant' });

    // 2. Expired code (advance past 120s TTL)
    const expiredCode = await issueFreshCode();
    nowMs += AUTH_CODE_TTL_SECONDS * 1000;
    const expiredRes = await exchangeCode({ code: expiredCode });
    expect(expiredRes.status).toBe(400);
    expectTokenNoCacheHeaders(expiredRes);
    await expect(expiredRes.json()).resolves.toMatchObject({ error: 'invalid_grant' });

    // 3. Wrong client_id burns code atomically
    const codeWrongClient = await issueFreshCode();
    const mismatchClientRes = await exchangeCode({
      code: codeWrongClient,
      client_id: 'other_client',
    });
    expect(mismatchClientRes.status).toBe(400);
    await expect(mismatchClientRes.json()).resolves.toMatchObject({ error: 'invalid_grant' });
    // Subsequent valid exchange MUST fail because code was already burned
    const burnedAfterClientRes = await exchangeCode({ code: codeWrongClient });
    expect(burnedAfterClientRes.status).toBe(400);
    await expect(burnedAfterClientRes.json()).resolves.toMatchObject({ error: 'invalid_grant' });

    // 4. Wrong redirect_uri burns code atomically
    const codeWrongRedirect = await issueFreshCode();
    const mismatchRedirectRes = await exchangeCode({
      code: codeWrongRedirect,
      redirect_uri: 'https://chatgpt.com/aip/g-other/oauth/callback',
    });
    expect(mismatchRedirectRes.status).toBe(400);
    await expect(mismatchRedirectRes.json()).resolves.toMatchObject({ error: 'invalid_grant' });
    expect((await exchangeCode({ code: codeWrongRedirect })).status).toBe(400);

    // 5. Wrong code_verifier burns code atomically
    const codeWrongVerifier = await issueFreshCode();
    const wrongVerifier = 'z'.repeat(43);
    const mismatchVerifierRes = await exchangeCode({
      code: codeWrongVerifier,
      code_verifier: wrongVerifier,
    });
    expect(mismatchVerifierRes.status).toBe(400);
    await expect(mismatchVerifierRes.json()).resolves.toMatchObject({ error: 'invalid_grant' });
    expect((await exchangeCode({ code: codeWrongVerifier })).status).toBe(400);

    // 6. Invalid / mismatched resource burns code atomically with 400 invalid_target
    const codeEmptyResource = await issueFreshCode();
    const emptyResTarget = await exchangeCode({ code: codeEmptyResource, resource: '' });
    expect(emptyResTarget.status).toBe(400);
    expectTokenNoCacheHeaders(emptyResTarget);
    await expect(emptyResTarget.json()).resolves.toMatchObject({ error: 'invalid_target' });
    expect((await exchangeCode({ code: codeEmptyResource })).status).toBe(400);

    const codeWrongResource = await issueFreshCode();
    const mismatchTarget = await exchangeCode({
      code: codeWrongResource,
      resource: 'https://hub.example.com/other-plugin/mcp',
    });
    expect(mismatchTarget.status).toBe(400);
    await expect(mismatchTarget.json()).resolves.toMatchObject({ error: 'invalid_target' });
    expect((await exchangeCode({ code: codeWrongResource })).status).toBe(400);

    // 7. Token replay + prior-token revocation + touchUserActivity
    const code1 = await issueFreshCode();
    const res1 = await exchangeCode({ code: code1 });
    expect(res1.status).toBe(200);
    const tok1 = (await res1.json()) as { access_token: string };
    const hash1 = await hashOpaqueToken(tok1.access_token);

    // Replay of code1 fails
    const replayRes = await exchangeCode({ code: code1 });
    expect(replayRes.status).toBe(400);
    await expect(replayRes.json()).resolves.toMatchObject({ error: 'invalid_grant' });

    // Token1 is active now
    expect(await storage.getActiveTokenByHash(hash1, new Date(nowMs).toISOString())).not.toBeNull();

    // Advance clock and issue second token for same (userId, clientId)
    nowMs += 60_000;
    const code2 = await issueFreshCode();
    const res2 = await exchangeCode({ code: code2 });
    expect(res2.status).toBe(200);
    const tok2 = (await res2.json()) as { access_token: string };
    const hash2 = await hashOpaqueToken(tok2.access_token);

    expect(await storage.getActiveTokenByHash(hash1, new Date(nowMs).toISOString())).toBeNull();
    expect(await storage.getActiveTokenByHash(hash2, new Date(nowMs).toISOString())).not.toBeNull();

    const user = await storage.getUserById('user_atomic');
    expect(user?.lastActivityAt).toBe(new Date(nowMs).toISOString());

    // 8. Unexpected storage failure on POST /oauth/token -> 500 server_error without leakage
    const failingTokenStorage = {
      consumeAuthCode: vi
        .fn<IStorageDriver['consumeAuthCode']>()
        .mockRejectedValueOnce(new Error('SQLITE_CORRUPT: /var/lib/mcphub/secret.db')),
    } as unknown as IStorageDriver;
    const failingTokenApp = new Hono();
    registerOAuthHandshakeRoutes(failingTokenApp, {
      appBaseUrl: APP_BASE_URL,
      storage: failingTokenStorage,
      cimdValidator: createCimdValidator({ fetchFn: vi.fn<CimdFetchFn>() }),
    });
    const serverErrRes = await failingTokenApp.request('/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: 'chatgpt',
        redirect_uri: CHATGPT_REDIRECT,
        code: 'some_code',
        code_verifier: TEST_VERIFIER,
      }).toString(),
    });
    expect(serverErrRes.status).toBe(500);
    expectTokenNoCacheHeaders(serverErrRes);
    const serverErrBody = await serverErrRes.text();
    expect(JSON.parse(serverErrBody)).toMatchObject({ error: 'server_error' });
    expect(serverErrBody).not.toContain('SQLITE_CORRUPT');
    expect(serverErrBody).not.toContain('/var/lib/mcphub/secret.db');
  });

  it('executes full OAuth 2.1 DCR -> authorize -> token roundtrip over live Node.js 26 HTTP adapter', async () => {
    const handle = await createNodeGatewayServer({
      env: {
        HOST: '127.0.0.1',
        PORT: '0',
        APP_BASE_URL: 'https://staging.example.com',
        SQLITE_PATH: ':memory:',
        ENCRYPTION_MASTER_KEY: SYNTHETIC_KEY_HEX,
      },
      createGatewayApp: (options) =>
        createApp({
          ...options,
          authorizeHandler: makeAutoApproveHandler('user_live_http'),
        }),
    });
    activeHandles.push(handle);

    await handle.storage.upsertUser({
      id: 'user_live_http',
      email: 'live@example.com',
      nowIso: '2026-12-01T10:00:00.000Z',
    });

    const baseUrl = `http://127.0.0.1:${handle.port}`;
    const dcrRes = await fetch(`${baseUrl}/oauth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        redirect_uris: ['https://vscode.dev/redirect'],
      }),
    });
    expect(dcrRes.status).toBe(201);
    const { client_id: clientId } = (await dcrRes.json()) as { client_id: string };

    const authUrl = new URL(`${baseUrl}/oauth/authorize`);
    authUrl.searchParams.set('client_id', clientId);
    authUrl.searchParams.set('redirect_uri', 'https://vscode.dev/redirect');
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('code_challenge', TEST_CHALLENGE);
    authUrl.searchParams.set('code_challenge_method', 'S256');
    authUrl.searchParams.set('resource', 'https://staging.example.com/fiainvest/mcp');
    authUrl.searchParams.set('scope', 'portfolio:read');
    authUrl.searchParams.set('state', 'live_state_1');

    const authRes = await fetch(authUrl, { redirect: 'manual' });
    expect(authRes.status).toBe(302);
    expect(authRes.headers.get('cache-control')).toBe('no-store');
    const redirectLocation = new URL(authRes.headers.get('location')!);
    expect(redirectLocation.searchParams.get('state')).toBe('live_state_1');
    const authCode = redirectLocation.searchParams.get('code')!;

    const tokenRes = await fetch(`${baseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: clientId,
        redirect_uri: 'https://vscode.dev/redirect',
        code: authCode,
        code_verifier: TEST_VERIFIER,
        resource: 'https://staging.example.com/fiainvest/mcp',
      }).toString(),
    });
    expect(tokenRes.status).toBe(200);
    expectTokenNoCacheHeaders(tokenRes);
    const tokenJson = (await tokenRes.json()) as {
      access_token: string;
      token_type: string;
      expires_in: number;
      scope: string;
    };
    expect(tokenJson.token_type).toBe('Bearer');
    expect(tokenJson.expires_in).toBe(3600);
    expect(tokenJson.scope).toBe('portfolio:read');

    const activeToken = await handle.storage.getActiveTokenByHash(
      await hashOpaqueToken(tokenJson.access_token),
      new Date().toISOString(),
    );
    expect(activeToken).not.toBeNull();
    expect(activeToken?.userId).toBe('user_live_http');
    expect(activeToken?.clientId).toBe(clientId);
    expect(activeToken?.pluginSlug).toBe('fiainvest');
  });

  it('validates refreshTokenTtlSeconds RangeError bounds at route registration', async () => {
    const storage = await createTestStorageWithUser();
    const cimdValidator = createCimdValidator({ fetchFn: vi.fn<CimdFetchFn>() });

    for (const invalidTtl of [
      MIN_REFRESH_TOKEN_TTL_SECONDS - 1,
      MAX_REFRESH_TOKEN_TTL_SECONDS + 1,
      3600.5,
      Number.NaN,
      Number.POSITIVE_INFINITY,
    ]) {
      const app = new Hono();
      expect(() =>
        registerOAuthHandshakeRoutes(app, {
          appBaseUrl: APP_BASE_URL,
          storage,
          cimdValidator,
          refreshTokenTtlSeconds: invalidTtl,
        }),
      ).toThrow(RangeError);
    }
  });

  it('supports grant_type=refresh_token rotation chain, scope narrowing, resource validation, touchUserActivity, and reuse detection', async () => {
    const storage = await createTestStorageWithUser();
    let nowMs = Date.parse('2026-12-01T12:00:00.000Z');
    const cimdFetch: CimdFetchFn = async () =>
      new Response(
        JSON.stringify({
          client_id: CLAUDE_CLIENT_ID,
          client_name: 'Claude Web',
          redirect_uris: [CLAUDE_REDIRECT],
          grant_types: ['authorization_code', 'refresh_token'],
          response_types: ['code'],
          token_endpoint_auth_method: 'none',
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );

    const app = createApp({
      appBaseUrl: APP_BASE_URL,
      storage,
      cimdValidator: createCimdValidator({ fetchFn: cimdFetch }),
      scopesSupported: ['portfolio:read', 'orders:simulate'],
      defaultPluginSlug: 'fiainvest',
      authorizeHandler: makeAutoApproveHandler('user_1'),
      handshakeOptions: {
        now: () => nowMs,
        refreshTokenTtlSeconds: 7200,
      },
    });

    // Authorize and obtain initial access + refresh token pair for chatgpt
    const authRes = await app.request(
      makeAuthorizeUrl({
        client_id: 'chatgpt',
        redirect_uri: CHATGPT_REDIRECT,
        response_type: 'code',
        code_challenge: TEST_CHALLENGE,
        code_challenge_method: 'S256',
        resource: PLUGIN_RESOURCE,
        scope: 'portfolio:read orders:simulate',
        state: 'rt_state_1',
      }),
    );
    const code = new URL(authRes.headers.get('location')!).searchParams.get('code')!;
    const initTokenRes = await app.request('/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: 'chatgpt',
        redirect_uri: CHATGPT_REDIRECT,
        code,
        code_verifier: TEST_VERIFIER,
      }).toString(),
    });
    expect(initTokenRes.status).toBe(200);
    const initJson = (await initTokenRes.json()) as {
      access_token: string;
      refresh_token: string;
      scope: string;
    };

    // Syntactic / client_secret / invalid_request checks
    await expectTokenError(
      await app.request('/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          client_id: 'chatgpt',
          client_secret: 'not-allowed',
          refresh_token: initJson.refresh_token,
        }).toString(),
      }),
      400,
      'invalid_client',
      [initJson.refresh_token, 'not-allowed'],
    );

    for (const badRefreshToken of [
      undefined,
      '',
      'a'.repeat(MAX_REFRESH_TOKEN_LENGTH + 1),
      'bad token with space',
      'bad\ntoken',
    ]) {
      const form = new URLSearchParams({
        grant_type: 'refresh_token',
        client_id: 'chatgpt',
      });
      if (badRefreshToken !== undefined) {
        form.set('refresh_token', badRefreshToken);
      }
      await expectTokenError(
        await app.request('/oauth/token', {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: form.toString(),
        }),
        400,
        'invalid_request',
      );
    }

    // Pre-DB scope syntax / unsupported scope does not consume initJson.refresh_token
    await expectTokenError(
      await app.request('/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          client_id: 'chatgpt',
          refresh_token: initJson.refresh_token,
          scope: 'unknown:scope',
        }).toString(),
      }),
      400,
      'invalid_scope',
      [initJson.refresh_token],
    );

    // Pre-DB invalid resource and DB mismatched resource do not consume initJson.refresh_token
    await expectTokenError(
      await app.request('/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          client_id: 'chatgpt',
          refresh_token: initJson.refresh_token,
          resource: 'https://evil.example.com/fiainvest/mcp',
        }).toString(),
      }),
      400,
      'invalid_target',
      [initJson.refresh_token],
    );
    await expectTokenError(
      await app.request('/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          client_id: 'chatgpt',
          refresh_token: initJson.refresh_token,
          resource: 'https://hub.example.com/otherplugin/mcp',
        }).toString(),
      }),
      400,
      'invalid_target',
      [initJson.refresh_token],
    );

    // Advance clock and rotate with HTTP Basic (empty secret) and scope downscoping
    nowMs += 60_000;
    const rot1Res = await app.request('/oauth/token', {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        authorization: encodeBasicAuth('chatgpt', ''),
      },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: initJson.refresh_token,
        resource: PLUGIN_RESOURCE,
        scope: 'portfolio:read',
      }).toString(),
    });
    expect(rot1Res.status).toBe(200);
    expectTokenNoCacheHeaders(rot1Res);
    const rot1Json = (await rot1Res.json()) as {
      access_token: string;
      refresh_token: string;
      token_type: string;
      expires_in: number;
      scope: string;
    };
    expect(rot1Json.token_type).toBe('Bearer');
    expect(rot1Json.expires_in).toBe(3600);
    expect(rot1Json.scope).toBe('portfolio:read');
    expect(rot1Json.access_token).not.toBe(initJson.access_token);
    expect(rot1Json.refresh_token).not.toBe(initJson.refresh_token);

    // Old access token revoked; touchUserActivity updated last_active_at
    const nowIso1 = new Date(nowMs).toISOString();
    expect(
      await storage.getActiveTokenByHash(await hashOpaqueToken(initJson.access_token), nowIso1),
    ).toBeNull();
    expect(
      await storage.getActiveTokenByHash(await hashOpaqueToken(rot1Json.access_token), nowIso1),
    ).not.toBeNull();
    const userAfterRot1 = await storage.getUserById('user_1');
    expect(userAfterRot1?.lastActivityAt).toBe(nowIso1);

    // Re-escalation attempt with rot1Json.refresh_token fails with 400 invalid_scope without consuming
    await expectTokenError(
      await app.request('/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          client_id: 'chatgpt',
          refresh_token: rot1Json.refresh_token,
          scope: 'portfolio:read orders:simulate',
        }).toString(),
      }),
      400,
      'invalid_scope',
      [rot1Json.refresh_token],
    );

    // 2nd rotation succeeds
    nowMs += 60_000;
    const rot2Res = await app.request('/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        client_id: 'chatgpt',
        refresh_token: rot1Json.refresh_token,
      }).toString(),
    });
    expect(rot2Res.status).toBe(200);
    expectTokenNoCacheHeaders(rot2Res);
    const rot2Json = (await rot2Res.json()) as {
      access_token: string;
      refresh_token: string;
      scope: string;
    };
    expect(rot2Json.scope).toBe('portfolio:read');

    // Reuse detection on initJson.refresh_token emits sanitized console.warn & generic 400 invalid_grant
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      nowMs += 30_000;
      const reuseRes = await app.request('/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          client_id: 'chatgpt',
          refresh_token: initJson.refresh_token,
        }).toString(),
      });
      const reuseClone = reuseRes.clone();
      await expectTokenError(reuseRes, 400, 'invalid_grant', [
        initJson.refresh_token,
        await hashOpaqueToken(initJson.refresh_token),
        'user_1',
        'user1@example.com',
      ]);
      const reuseErrBody = await reuseClone.json();
      expect(reuseErrBody).toEqual({
        error: 'invalid_grant',
        error_description: 'Refresh token is invalid, expired, or revoked',
      });

      expect(warnSpy).toHaveBeenCalledTimes(1);
      const warnPayload = JSON.parse(warnSpy.mock.calls[0]?.[0] as string) as Record<
        string,
        unknown
      >;
      expect(warnPayload).toEqual({
        ts: new Date(nowMs).toISOString(),
        level: 'warn',
        event: 'oauth_refresh_token_reuse_detected',
        client_id: 'chatgpt',
        plugin_slug: 'fiainvest',
      });
    } finally {
      warnSpy.mockRestore();
    }

    // Active access token and latest refresh token rot2Json.refresh_token are now revoked
    const nowIsoAfterReuse = new Date(nowMs).toISOString();
    expect(
      await storage.getActiveTokenByHash(
        await hashOpaqueToken(rot2Json.access_token),
        nowIsoAfterReuse,
      ),
    ).toBeNull();
    const afterReuseAttempt = await app.request('/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        client_id: 'chatgpt',
        refresh_token: rot2Json.refresh_token,
      }).toString(),
    });
    expect(afterReuseAttempt.status).toBe(400);
    await expect(afterReuseAttempt.json()).resolves.toEqual({
      error: 'invalid_grant',
      error_description: 'Refresh token is invalid, expired, or revoked',
    });

    // Unexpected storage exception during refresh_token rotation returns 500 server_error without leaking internals
    const rotateSpy = vi
      .spyOn(storage, 'rotateRefreshToken')
      .mockRejectedValueOnce(new Error('SQLITE_BUSY: secret_internal_detail'));
    try {
      const serverErrRes = await app.request('/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          client_id: 'chatgpt',
          refresh_token: rot2Json.refresh_token,
        }).toString(),
      });
      await expectTokenError(serverErrRes, 500, 'server_error', [
        'SQLITE_BUSY',
        'secret_internal_detail',
      ]);
    } finally {
      rotateSpy.mockRestore();
    }
  });

  it('keeps oauth/handshake.ts, config.ts, and index.ts free of node:*, process.env, Buffer, and v8 ignore comments', () => {
    for (const relPath of ['../src/oauth/handshake.ts', '../src/config.ts', '../src/index.ts']) {
      const filePath = fileURLToPath(new URL(relPath, import.meta.url));
      const source = readFileSync(filePath, 'utf8');

      expect(source).not.toMatch(/['"]node:[^'"]+['"]/);
      expect(source).not.toMatch(/\bprocess\.env\b/);
      expect(source).not.toMatch(/\bBuffer\b/);
      expect(source).not.toMatch(/v8\s+ignore/);
    }
  });
});
