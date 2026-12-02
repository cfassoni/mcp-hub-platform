/// <reference types="node" />
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  createAesGcmCipher,
  type IMcpPlugin,
  type IStorageDriver,
  type PluginAuthType,
  type PluginExecutionContext,
} from '@mcphub/core';
import { createSqliteStorageDriver, type SqliteStorageDriver } from '@mcphub/storage-sqlite';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  MCP_PROTOCOL_VERSION_HEADER,
  MCP_SESSION_ID_HEADER,
  McpAuthError,
  createApp,
  createMcpExecutionContextResolver,
  createStreamableHttpHandler,
  hashOpaqueToken,
  type McpAuthContextOptions,
  type McpAuthErrorCode,
} from '../src/index.js';

const APP_BASE_URL = 'https://hub.example.com';
const MASTER_KEY = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const ALT_MASTER_KEY = 'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210';

const activeStorages: SqliteStorageDriver[] = [];

afterEach(async () => {
  while (activeStorages.length > 0) {
    const storage = activeStorages.pop();
    if (storage) {
      await storage.close();
    }
  }
});

async function createTestStorage(): Promise<SqliteStorageDriver> {
  const storage = createSqliteStorageDriver({ filename: ':memory:' });
  await storage.migrate();
  activeStorages.push(storage);
  return storage;
}

function createStubPlugin(
  slug: string,
  authType: PluginAuthType = 'credentials',
  hooks?: {
    onToolsCall?: (
      ctx: PluginExecutionContext,
      args: Readonly<Record<string, unknown>>,
    ) => Promise<void> | void;
  },
): IMcpPlugin {
  return {
    metadata: {
      id: `id-${slug}`,
      slug,
      name: `Plugin ${slug}`,
      description: `Test plugin ${slug}`,
      category: 'investments',
      version: '1.0.0',
    },
    getAuthRequirements: () => ({ authType }),
    registerResources: async () => [],
    registerTools: async (ctx) => [
      {
        name: 'echo_auth_state',
        description: 'Reads injected credentials and optionally updates them',
        inputSchema: {
          type: 'object',
          properties: {
            nextToken: { type: 'string' },
          },
        },
        execute: async (args) => {
          if (hooks?.onToolsCall) {
            await hooks.onToolsCall(ctx, args);
          }
          if (typeof args['nextToken'] === 'string' && ctx.credentials !== null) {
            await ctx.updateCredentials({
              ...ctx.credentials,
              accessToken: args['nextToken'],
            });
          }
          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify({
                  userId: ctx.userId,
                  pluginSlug: ctx.pluginSlug,
                  credentials: ctx.credentials,
                  hasSignal: ctx.signal instanceof AbortSignal,
                }),
              },
            ],
          };
        },
      },
    ],
    registerPrompts: async () => [],
  };
}

async function seedAuthFixtures(
  storage: IStorageDriver,
  options?: {
    userId?: string;
    email?: string;
    pluginSlug?: string;
    rawToken?: string;
    createdAtIso?: string;
    expiresAtIso?: string;
    credentials?: Readonly<Record<string, unknown>> | null;
    aadOverride?: string;
    masterKeyOverride?: string;
  },
): Promise<{
  readonly userId: string;
  readonly pluginSlug: string;
  readonly rawToken: string;
  readonly tokenHash: string;
}> {
  const userId = options?.userId ?? 'user-1';
  const email = options?.email ?? `${userId}@example.com`;
  const pluginSlug = options?.pluginSlug ?? 'fiainvest';
  const rawToken = options?.rawToken ?? 'opaque-access-token-1';
  const createdAtIso = options?.createdAtIso ?? '2026-01-01T00:00:00.000Z';
  const expiresAtIso = options?.expiresAtIso ?? '2026-12-31T23:59:59.000Z';

  await storage.upsertUser({
    id: userId,
    email,
    nowIso: createdAtIso,
  });

  await storage.upsertOAuthClient({
    clientId: 'https://claude.ai/oauth/client.json',
    kind: 'cimd',
    clientName: 'Claude',
    redirectUris: ['https://claude.ai/api/mcp/auth_callback'],
    nowIso: createdAtIso,
  });

  const tokenHash = await hashOpaqueToken(rawToken);
  await storage.issueAccessToken({
    tokenHash,
    userId,
    clientId: 'https://claude.ai/oauth/client.json',
    pluginSlug,
    scope: 'mcp:tools',
    expiresAt: expiresAtIso,
    createdAt: createdAtIso,
  });

  if (options?.credentials !== null) {
    const cipher = await createAesGcmCipher({
      masterKey: options?.masterKeyOverride ?? MASTER_KEY,
    });
    const encryptedPayload = await cipher.encryptJson(
      options?.credentials ?? {
        upstreamAccountId: 'acct-123',
        accessToken: 'upstream-secret-1',
      },
      { aad: options?.aadOverride ?? `${userId}:${pluginSlug}` },
    );
    await storage.upsertUserCredential({
      userId,
      pluginSlug,
      encryptedPayload,
      nowIso: createdAtIso,
    });
  }

  return { userId, pluginSlug, rawToken, tokenHash };
}

async function expectMcpAuthError(
  promise: Promise<unknown>,
  expectedCode: McpAuthErrorCode,
  expectedStatus: 401 | 403 | 503,
): Promise<{ error: McpAuthError; body: Record<string, unknown> }> {
  let caught: unknown;
  try {
    await promise;
  } catch (err) {
    caught = err;
  }

  expect(caught).toBeInstanceOf(McpAuthError);
  const authError = caught as McpAuthError;
  expect(authError.name).toBe('McpAuthError');
  expect(authError.code).toBe(expectedCode);
  expect(authError.status).toBe(expectedStatus);
  expect(authError.response.status).toBe(expectedStatus);
  expect(authError.response.headers.get('cache-control')).toBe('no-store');
  expect(authError.response.headers.get('content-type')).toBe('application/json; charset=utf-8');

  const body = (await authError.response.json()) as Record<string, unknown>;
  expect(body['error']).toBe(expectedCode);
  return { error: authError, body };
}

describe('TSK-03.3 Auth Middleware & Decrypted Session Injection', () => {
  describe('1. Barrel exports & createApp auto-wiring', () => {
    it('exports McpAuthError, createMcpExecutionContextResolver, and McpAuthContextOptions from src/index.ts', () => {
      expect(typeof McpAuthError).toBe('function');
      expect(typeof createMcpExecutionContextResolver).toBe('function');

      const opts: McpAuthContextOptions = {
        appBaseUrl: APP_BASE_URL,
      };
      expect(opts.appBaseUrl).toBe(APP_BASE_URL);
    });

    it('auto-wires createMcpExecutionContextResolver in createApp when streamableHttp + storage + encryptionMasterKey + appBaseUrl are configured', async () => {
      const storage = await createTestStorage();
      const plugin = createStubPlugin('fiainvest');
      const app = createApp({
        appBaseUrl: APP_BASE_URL,
        storage,
        encryptionMasterKey: MASTER_KEY,
        streamableHttp: true,
        plugins: [plugin],
      });

      const res = await app.request('http://localhost/fiainvest/mcp', {
        method: 'POST',
        headers: {
          authorization: 'Bearer unknown-token-value',
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' }),
      });

      expect(res.status).toBe(401);
      expect(res.headers.get('cache-control')).toBe('no-store');
      expect(res.headers.get('www-authenticate')).toContain(
        `resource_metadata="${APP_BASE_URL}/.well-known/oauth-protected-resource"`,
      );
      const body = (await res.json()) as Record<string, unknown>;
      expect(body['error']).toBe('invalid_token');
    });

    it('preserves 501 not_implemented when streamableHttp is disabled', async () => {
      const storage = await createTestStorage();
      const plugin = createStubPlugin('fiainvest');
      const app = createApp({
        appBaseUrl: APP_BASE_URL,
        storage,
        encryptionMasterKey: MASTER_KEY,
        plugins: [plugin],
      });

      const res = await app.request('http://localhost/fiainvest/mcp', {
        method: 'POST',
        headers: {
          authorization: 'Bearer some-token',
          'content-type': 'application/json',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' }),
      });

      expect(res.status).toBe(501);
      const body = (await res.json()) as Record<string, unknown>;
      expect(body['error']).toBe('not_implemented');
    });

    it('preserves explicit resolveExecutionContext override in createApp', async () => {
      const storage = await createTestStorage();
      const plugin = createStubPlugin('fiainvest', 'none');
      const customResolver = vi.fn<
        (ctx: { slug: string; request: Request }) => PluginExecutionContext
      >(({ slug, request }) => ({
        userId: 'override-user',
        pluginSlug: slug,
        credentials: null,
        updateCredentials: async () => {},
        signal: request.signal,
      }));

      const app = createApp({
        appBaseUrl: APP_BASE_URL,
        storage,
        encryptionMasterKey: MASTER_KEY,
        streamableHttp: true,
        resolveExecutionContext: customResolver,
        plugins: [plugin],
      });

      const res = await app.request('http://localhost/fiainvest/mcp', {
        method: 'POST',
        headers: {
          authorization: 'Bearer bypassed-by-override',
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' }),
      });

      expect(res.status).toBe(200);
      expect(customResolver).toHaveBeenCalledTimes(1);
    });
  });

  describe('2. Fail-closed 503 server_misconfigured', () => {
    it('throws 503 when appBaseUrl is missing or invalid', async () => {
      const storage = await createTestStorage();
      const plugin = createStubPlugin('fiainvest');

      for (const badUrl of [undefined, 'not-a-url', 'http://insecure.example.com']) {
        const resolver = createMcpExecutionContextResolver({
          appBaseUrl: badUrl,
          storage,
          encryptionMasterKey: MASTER_KEY,
        });

        const { body } = await expectMcpAuthError(
          resolver({
            request: new Request('https://hub.example.com/fiainvest/mcp', { method: 'POST' }),
            plugin,
            slug: 'fiainvest',
          }),
          'server_misconfigured',
          503,
        );
        expect(body['error_description']).toBe('APP_BASE_URL is not configured');
      }
    });

    it('throws 503 when storage or encryptionMasterKey is missing or invalid without leaking secrets', async () => {
      const storage = await createTestStorage();
      const plugin = createStubPlugin('fiainvest');
      const badKey = 'invalid-secret-key-material-do-not-leak';

      const cases: McpAuthContextOptions[] = [
        { appBaseUrl: APP_BASE_URL, encryptionMasterKey: MASTER_KEY },
        { appBaseUrl: APP_BASE_URL, storage },
        { appBaseUrl: APP_BASE_URL, storage, encryptionMasterKey: badKey },
      ];

      for (const opts of cases) {
        const resolver = createMcpExecutionContextResolver(opts);
        const { error, body } = await expectMcpAuthError(
          resolver({
            request: new Request('https://hub.example.com/fiainvest/mcp', {
              method: 'POST',
              headers: { authorization: 'Bearer tok' },
            }),
            plugin,
            slug: 'fiainvest',
          }),
          'server_misconfigured',
          503,
        );
        expect(body['error_description']).toBe('Auth storage or encryption key is not configured');
        expect(error.message).not.toContain(badKey);
        expect(JSON.stringify(body)).not.toContain(badKey);
      }
    });
  });

  describe('3. 401 invalid_token challenges', () => {
    it('returns 401 with WWW-Authenticate + no-store when Bearer token is missing or malformed', async () => {
      const storage = await createTestStorage();
      const plugin = createStubPlugin('fiainvest');
      const resolver = createMcpExecutionContextResolver({
        appBaseUrl: APP_BASE_URL,
        storage,
        encryptionMasterKey: MASTER_KEY,
        scopesSupported: ['mcp:tools', 'mcp:resources'],
      });

      for (const authHeader of [undefined, '', 'Basic dXNlcjpwYXNz', 'Bearer ', 'Bearer a b']) {
        const headers = new Headers();
        if (authHeader !== undefined) {
          headers.set('authorization', authHeader);
        }
        const { error, body } = await expectMcpAuthError(
          resolver({
            request: new Request('https://hub.example.com/fiainvest/mcp', {
              method: 'POST',
              headers,
            }),
            plugin,
            slug: 'fiainvest',
          }),
          'invalid_token',
          401,
        );
        const wwwAuth = error.response.headers.get('www-authenticate') ?? '';
        expect(wwwAuth).toContain(
          `resource_metadata="${APP_BASE_URL}/.well-known/oauth-protected-resource"`,
        );
        expect(wwwAuth).toContain('error="invalid_token"');
        expect(wwwAuth).toContain('scope="mcp:tools mcp:resources"');
        expect(body['error_description']).toBe('Missing or malformed Bearer token');
      }
    });

    it('returns 401 when token is unknown, revoked, expired, or user was purged', async () => {
      const storage = await createTestStorage();
      const plugin = createStubPlugin('fiainvest');
      const fixedNow = Date.parse('2026-06-01T00:00:00.000Z');
      const resolver = createMcpExecutionContextResolver({
        appBaseUrl: APP_BASE_URL,
        storage,
        encryptionMasterKey: MASTER_KEY,
        now: () => fixedNow,
      });

      // Unknown token
      await expectMcpAuthError(
        resolver({
          request: new Request('https://hub.example.com/fiainvest/mcp', {
            method: 'POST',
            headers: { authorization: 'Bearer non-existent-token' },
          }),
          plugin,
          slug: 'fiainvest',
        }),
        'invalid_token',
        401,
      );

      // Revoked token (e.g. rotated-out token from TSK-02.8)
      const revokedFixture = await seedAuthFixtures(storage, {
        userId: 'user-revoked',
        rawToken: 'rotated-out-token',
      });
      await storage.revokeClientTokens(
        revokedFixture.userId,
        'https://claude.ai/oauth/client.json',
        '2026-05-01T00:00:00.000Z',
      );
      await expectMcpAuthError(
        resolver({
          request: new Request('https://hub.example.com/fiainvest/mcp', {
            method: 'POST',
            headers: { authorization: `Bearer ${revokedFixture.rawToken}` },
          }),
          plugin,
          slug: 'fiainvest',
        }),
        'invalid_token',
        401,
      );

      // Expired token
      const expiredFixture = await seedAuthFixtures(storage, {
        userId: 'user-expired',
        rawToken: 'expired-token',
        expiresAtIso: '2026-05-31T23:59:59.000Z',
      });
      await expectMcpAuthError(
        resolver({
          request: new Request('https://hub.example.com/fiainvest/mcp', {
            method: 'POST',
            headers: { authorization: `Bearer ${expiredFixture.rawToken}` },
          }),
          plugin,
          slug: 'fiainvest',
        }),
        'invalid_token',
        401,
      );

      // Purged user (getUserById === null)
      const purgedFixture = await seedAuthFixtures(storage, {
        userId: 'user-purged',
        rawToken: 'purged-user-token',
      });
      vi.spyOn(storage, 'getUserById').mockResolvedValueOnce(null);
      const { body: purgedBody } = await expectMcpAuthError(
        resolver({
          request: new Request('https://hub.example.com/fiainvest/mcp', {
            method: 'POST',
            headers: { authorization: `Bearer ${purgedFixture.rawToken}` },
          }),
          plugin,
          slug: 'fiainvest',
        }),
        'invalid_token',
        401,
      );
      expect(purgedBody['error_description']).toBe('User account is no longer active');
    });
  });

  describe('4. 403 forbidden on cross-plugin token misuse', () => {
    it('rejects a token minted for plugin-a when calling /plugin-b/mcp', async () => {
      const storage = await createTestStorage();
      const fixture = await seedAuthFixtures(storage, {
        userId: 'user-cross',
        pluginSlug: 'plugin-a',
        rawToken: 'plugin-a-token',
      });

      const resolver = createMcpExecutionContextResolver({
        appBaseUrl: APP_BASE_URL,
        storage,
        encryptionMasterKey: MASTER_KEY,
        now: () => Date.parse('2026-06-01T00:00:00.000Z'),
      });

      const { body } = await expectMcpAuthError(
        resolver({
          request: new Request('https://hub.example.com/plugin-b/mcp', {
            method: 'POST',
            headers: { authorization: `Bearer ${fixture.rawToken}` },
          }),
          plugin: createStubPlugin('plugin-b'),
          slug: 'plugin-b',
        }),
        'forbidden',
        403,
      );
      expect(body['error_description']).toBe('Token is not authorized for this plugin');
    });
  });

  describe('5. last_activity_at sliding update', () => {
    it('updates users.last_activity_at via touchUserActivity on valid token', async () => {
      const storage = await createTestStorage();
      const fixture = await seedAuthFixtures(storage, {
        userId: 'user-activity',
        pluginSlug: 'fiainvest',
        rawToken: 'activity-token',
        createdAtIso: '2026-01-01T00:00:00.000Z',
      });

      const targetTimeIso = '2026-06-15T10:20:30.000Z';
      const resolver = createMcpExecutionContextResolver({
        appBaseUrl: APP_BASE_URL,
        storage,
        encryptionMasterKey: MASTER_KEY,
        now: () => Date.parse(targetTimeIso),
      });

      const ctx = await resolver({
        request: new Request('https://hub.example.com/fiainvest/mcp', {
          method: 'POST',
          headers: { authorization: `Bearer ${fixture.rawToken}` },
        }),
        plugin: createStubPlugin('fiainvest'),
        slug: 'fiainvest',
      });

      expect(ctx.userId).toBe('user-activity');
      const updatedUser = await storage.getUserById('user-activity');
      expect(updatedUser?.lastActivityAt).toBe(targetTimeIso);
    });
  });

  describe('6. AES-256-GCM credential decryption & authType semantics', () => {
    it('throws 401 invalid_token when credential is missing for authType !== "none"', async () => {
      const storage = await createTestStorage();
      const fixture = await seedAuthFixtures(storage, {
        userId: 'user-no-cred',
        pluginSlug: 'fiainvest',
        rawToken: 'no-cred-token',
        credentials: null,
      });

      const resolver = createMcpExecutionContextResolver({
        appBaseUrl: APP_BASE_URL,
        storage,
        encryptionMasterKey: MASTER_KEY,
        now: () => Date.parse('2026-06-01T00:00:00.000Z'),
      });

      const { body } = await expectMcpAuthError(
        resolver({
          request: new Request('https://hub.example.com/fiainvest/mcp', {
            method: 'POST',
            headers: { authorization: `Bearer ${fixture.rawToken}` },
          }),
          plugin: createStubPlugin('fiainvest', 'credentials'),
          slug: 'fiainvest',
        }),
        'invalid_token',
        401,
      );
      expect(body['error_description']).toBe('Upstream credentials are not configured');
    });

    it('throws 401 invalid_token without leaking ciphertext/keys on wrong AAD, wrong key, tampered payload, or non-object JSON', async () => {
      const storage = await createTestStorage();
      const nowMs = Date.parse('2026-06-01T00:00:00.000Z');
      const resolver = createMcpExecutionContextResolver({
        appBaseUrl: APP_BASE_URL,
        storage,
        encryptionMasterKey: MASTER_KEY,
        now: () => nowMs,
      });

      // Wrong AAD
      const wrongAad = await seedAuthFixtures(storage, {
        userId: 'user-wrong-aad',
        pluginSlug: 'fiainvest',
        rawToken: 'wrong-aad-token',
        aadOverride: 'user-wrong-aad:other-plugin',
      });
      await expectMcpAuthError(
        resolver({
          request: new Request('https://hub.example.com/fiainvest/mcp', {
            method: 'POST',
            headers: { authorization: `Bearer ${wrongAad.rawToken}` },
          }),
          plugin: createStubPlugin('fiainvest'),
          slug: 'fiainvest',
        }),
        'invalid_token',
        401,
      );

      // Wrong master key
      const wrongKey = await seedAuthFixtures(storage, {
        userId: 'user-wrong-key',
        pluginSlug: 'fiainvest',
        rawToken: 'wrong-key-token',
        masterKeyOverride: ALT_MASTER_KEY,
      });
      const { error: keyErr, body: keyBody } = await expectMcpAuthError(
        resolver({
          request: new Request('https://hub.example.com/fiainvest/mcp', {
            method: 'POST',
            headers: { authorization: `Bearer ${wrongKey.rawToken}` },
          }),
          plugin: createStubPlugin('fiainvest'),
          slug: 'fiainvest',
        }),
        'invalid_token',
        401,
      );
      expect(keyErr.message).not.toContain(MASTER_KEY);
      expect(keyErr.message).not.toContain(ALT_MASTER_KEY);
      expect(JSON.stringify(keyBody)).not.toContain(MASTER_KEY);

      // Tampered ciphertext
      const tampered = await seedAuthFixtures(storage, {
        userId: 'user-tampered',
        pluginSlug: 'fiainvest',
        rawToken: 'tampered-token',
      });
      const storedTampered = await storage.getUserCredential('user-tampered', 'fiainvest');
      await storage.upsertUserCredential({
        userId: 'user-tampered',
        pluginSlug: 'fiainvest',
        encryptedPayload: {
          ...storedTampered!.encryptedPayload,
          ciphertext: 'AAAA' + storedTampered!.encryptedPayload.ciphertext.slice(4),
        },
        nowIso: '2026-06-01T00:00:00.000Z',
      });
      const { error: tamperErr, body: tamperBody } = await expectMcpAuthError(
        resolver({
          request: new Request('https://hub.example.com/fiainvest/mcp', {
            method: 'POST',
            headers: { authorization: `Bearer ${tampered.rawToken}` },
          }),
          plugin: createStubPlugin('fiainvest'),
          slug: 'fiainvest',
        }),
        'invalid_token',
        401,
      );
      expect(tamperErr.message).not.toContain(storedTampered!.encryptedPayload.ciphertext);
      expect(JSON.stringify(tamperBody)).not.toContain(storedTampered!.encryptedPayload.ciphertext);

      // Non-object decrypted JSON (array)
      const nonObject = await seedAuthFixtures(storage, {
        userId: 'user-array-cred',
        pluginSlug: 'fiainvest',
        rawToken: 'array-cred-token',
        credentials: null,
      });
      const cipher = await createAesGcmCipher({ masterKey: MASTER_KEY });
      const arrayEncrypted = await cipher.encryptJson(['not', 'an', 'object'], {
        aad: `${nonObject.userId}:fiainvest`,
      });
      await storage.upsertUserCredential({
        userId: nonObject.userId,
        pluginSlug: 'fiainvest',
        encryptedPayload: arrayEncrypted,
        nowIso: '2026-06-01T00:00:00.000Z',
      });
      await expectMcpAuthError(
        resolver({
          request: new Request('https://hub.example.com/fiainvest/mcp', {
            method: 'POST',
            headers: { authorization: `Bearer ${nonObject.rawToken}` },
          }),
          plugin: createStubPlugin('fiainvest'),
          slug: 'fiainvest',
        }),
        'invalid_token',
        401,
      );
    });

    it('allows credentials: null for authType === "none" and decrypts when present', async () => {
      const storage = await createTestStorage();
      const resolver = createMcpExecutionContextResolver({
        appBaseUrl: APP_BASE_URL,
        storage,
        encryptionMasterKey: MASTER_KEY,
        now: () => Date.parse('2026-06-01T00:00:00.000Z'),
      });

      const noCredFixture = await seedAuthFixtures(storage, {
        userId: 'user-none-empty',
        pluginSlug: 'utilities',
        rawToken: 'none-empty-token',
        credentials: null,
      });
      const ctxEmpty = await resolver({
        request: new Request('https://hub.example.com/utilities/mcp', {
          method: 'POST',
          headers: { authorization: `Bearer ${noCredFixture.rawToken}` },
        }),
        plugin: createStubPlugin('utilities', 'none'),
        slug: 'utilities',
      });
      expect(ctxEmpty.credentials).toBeNull();

      const withCredFixture = await seedAuthFixtures(storage, {
        userId: 'user-none-present',
        pluginSlug: 'utilities',
        rawToken: 'none-present-token',
        credentials: { optionalKey: 'abc' },
      });
      const ctxPresent = await resolver({
        request: new Request('https://hub.example.com/utilities/mcp', {
          method: 'POST',
          headers: { authorization: `Bearer ${withCredFixture.rawToken}` },
        }),
        plugin: createStubPlugin('utilities', 'none'),
        slug: 'utilities',
      });
      expect(ctxPresent.credentials).toEqual({ optionalKey: 'abc' });
    });
  });

  describe('7. updateCredentials re-sealing & request.signal propagation', () => {
    it('propagates request.signal, validates plain object input, and re-seals with aad "${userId}:${slug}"', async () => {
      const storage = await createTestStorage();
      const fixture = await seedAuthFixtures(storage, {
        userId: 'user-refresh',
        pluginSlug: 'fiainvest',
        rawToken: 'refresh-token',
        credentials: {
          upstreamAccountId: 'acct-999',
          accessToken: 'old-access',
        },
      });

      const resolver = createMcpExecutionContextResolver({
        appBaseUrl: APP_BASE_URL,
        storage,
        encryptionMasterKey: MASTER_KEY,
        now: () => Date.parse('2026-06-01T12:00:00.000Z'),
      });

      const abortController = new AbortController();
      const request = new Request('https://hub.example.com/fiainvest/mcp', {
        method: 'POST',
        headers: { authorization: `Bearer ${fixture.rawToken}` },
        signal: abortController.signal,
      });
      const ctx = await resolver({
        request,
        plugin: createStubPlugin('fiainvest'),
        slug: 'fiainvest',
      });

      expect(ctx.signal).toBe(request.signal);
      abortController.abort();
      expect(ctx.signal?.aborted).toBe(true);
      expect(ctx.credentials).toEqual({
        upstreamAccountId: 'acct-999',
        accessToken: 'old-access',
      });

      await expect(
        ctx.updateCredentials(null as unknown as Readonly<Record<string, unknown>>),
      ).rejects.toThrow(RangeError);
      await expect(
        ctx.updateCredentials(['bad'] as unknown as Readonly<Record<string, unknown>>),
      ).rejects.toThrow(RangeError);

      await ctx.updateCredentials({
        upstreamAccountId: 'acct-999',
        accessToken: 'new-access',
      });

      const stored = await storage.getUserCredential('user-refresh', 'fiainvest');
      expect(stored).not.toBeNull();
      const cipher = await createAesGcmCipher({ masterKey: MASTER_KEY });
      const decrypted = await cipher.decryptJson(stored!.encryptedPayload, {
        aad: 'user-refresh:fiainvest',
      });
      expect(decrypted).toEqual({
        upstreamAccountId: 'acct-999',
        accessToken: 'new-access',
      });
    });
  });

  describe('8. End-to-end Streamable HTTP + createApp + McpAuthError boundary', () => {
    it('handles initialize -> tools/call -> updateCredentials persistence and catches McpAuthError cleanly without 500', async () => {
      const storage = await createTestStorage();
      const fixture = await seedAuthFixtures(storage, {
        userId: 'user-e2e',
        pluginSlug: 'fiainvest',
        rawToken: 'e2e-access-token',
        credentials: {
          upstreamAccountId: 'acct-e2e',
          accessToken: 'upstream-v1',
        },
      });
      await seedAuthFixtures(storage, {
        userId: 'user-other-plugin',
        pluginSlug: 'other-plugin',
        rawToken: 'other-plugin-token',
        credentials: {
          upstreamAccountId: 'acct-other',
          accessToken: 'other-v1',
        },
      });

      const app = createApp({
        appBaseUrl: APP_BASE_URL,
        storage,
        encryptionMasterKey: MASTER_KEY,
        streamableHttp: true,
        plugins: [createStubPlugin('fiainvest'), createStubPlugin('other-plugin')],
      });

      // Cross-plugin token -> 403 forbidden directly (not 500)
      const forbiddenRes = await app.request('http://localhost/fiainvest/mcp', {
        method: 'POST',
        headers: {
          authorization: 'Bearer other-plugin-token',
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' }),
      });
      expect(forbiddenRes.status).toBe(403);
      expect(forbiddenRes.headers.get('cache-control')).toBe('no-store');

      // Initialize with valid token -> 200 + session id
      const initRes = await app.request('http://localhost/fiainvest/mcp', {
        method: 'POST',
        headers: {
          authorization: `Bearer ${fixture.rawToken}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' }),
      });
      expect(initRes.status).toBe(200);
      const sessionId = initRes.headers.get(MCP_SESSION_ID_HEADER);
      const protocolVersion = initRes.headers.get(MCP_PROTOCOL_VERSION_HEADER);
      expect(sessionId).toBeTruthy();
      expect(protocolVersion).toBeTruthy();

      // First tools/call: reads upstream-v1 and updates to upstream-v2
      const call1Res = await app.request('http://localhost/fiainvest/mcp', {
        method: 'POST',
        headers: {
          authorization: `Bearer ${fixture.rawToken}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          [MCP_SESSION_ID_HEADER]: sessionId!,
          [MCP_PROTOCOL_VERSION_HEADER]: protocolVersion!,
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: {
            name: 'echo_auth_state',
            arguments: { nextToken: 'upstream-v2' },
          },
        }),
      });
      expect(call1Res.status).toBe(200);
      const call1Json = (await call1Res.json()) as {
        result: { content: Array<{ text: string }> };
      };
      const call1State = JSON.parse(call1Json.result.content[0]!.text) as {
        credentials: { upstreamAccountId: string; accessToken: string };
        hasSignal: boolean;
      };
      expect(call1State.credentials).toEqual({
        upstreamAccountId: 'acct-e2e',
        accessToken: 'upstream-v1',
      });
      expect(call1State.hasSignal).toBe(true);

      // Second tools/call: observes persisted upstream-v2 + preserved upstreamAccountId
      const call2Res = await app.request('http://localhost/fiainvest/mcp', {
        method: 'POST',
        headers: {
          authorization: `Bearer ${fixture.rawToken}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          [MCP_SESSION_ID_HEADER]: sessionId!,
          [MCP_PROTOCOL_VERSION_HEADER]: protocolVersion!,
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 3,
          method: 'tools/call',
          params: {
            name: 'echo_auth_state',
            arguments: {},
          },
        }),
      });
      expect(call2Res.status).toBe(200);
      const call2Json = (await call2Res.json()) as {
        result: { content: Array<{ text: string }> };
      };
      const call2State = JSON.parse(call2Json.result.content[0]!.text) as {
        credentials: { upstreamAccountId: string; accessToken: string };
      };
      expect(call2State.credentials).toEqual({
        upstreamAccountId: 'acct-e2e',
        accessToken: 'upstream-v2',
      });
    });

    it('catches McpAuthError(503) in createStreamableHttpHandler and rethrows unexpected errors', async () => {
      const misconfiguredHandler = createStreamableHttpHandler({
        resolveExecutionContext: createMcpExecutionContextResolver({
          appBaseUrl: APP_BASE_URL,
        }),
      });

      const res503 = await misconfiguredHandler({
        request: new Request('https://hub.example.com/fiainvest/mcp', {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            accept: 'application/json',
          },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' }),
        }),
        plugin: createStubPlugin('fiainvest'),
        slug: 'fiainvest',
      });
      expect(res503.status).toBe(503);
      expect(res503.headers.get('cache-control')).toBe('no-store');

      const unexpectedHandler = createStreamableHttpHandler({
        resolveExecutionContext: () => {
          throw new Error('unexpected boom');
        },
      });

      await expect(
        unexpectedHandler({
          request: new Request('https://hub.example.com/fiainvest/mcp', {
            method: 'POST',
            headers: {
              'content-type': 'application/json',
              accept: 'application/json',
            },
            body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' }),
          }),
          plugin: createStubPlugin('fiainvest'),
          slug: 'fiainvest',
        }),
      ).rejects.toThrow('unexpected boom');
    });
  });

  describe('9. Web-Standards portability & coverage hygiene', () => {
    it('ensures auth-context.ts has zero node:*, process.env, Buffer, or v8 ignore directives', () => {
      const sourcePath = fileURLToPath(new URL('../src/mcp/auth-context.ts', import.meta.url));
      const source = readFileSync(sourcePath, 'utf8');

      expect(source).not.toMatch(/node:/);
      expect(source).not.toMatch(/\bprocess\.env\b/);
      expect(source).not.toMatch(/\bBuffer\b/);
      expect(source).not.toMatch(/v8\s+ignore/);
    });
  });
});
