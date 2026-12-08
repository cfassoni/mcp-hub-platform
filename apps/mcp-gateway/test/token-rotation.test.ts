/// <reference types="node" />
import { createSqliteStorageDriver, type SqliteStorageDriver } from '@mcphub/storage-sqlite';
import { Hono } from 'hono';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  createApp,
  createCimdValidator,
  hashOpaqueToken,
  issueAuthorizationCode,
  registerOAuthHandshakeRoutes,
  type CimdFetchFn,
  type OAuthAuthorizeHandler,
  type OAuthHandshakeRoutesOptions,
} from '../src/index.js';

const APP_BASE_URL = 'https://hub.example.com';
const FIAINVEST_RESOURCE = 'https://hub.example.com/fiainvest/mcp';
const OTHER_PLUGIN_RESOURCE = 'https://hub.example.com/other-plugin/mcp';
const CHATGPT_REDIRECT = 'https://chatgpt.com/aip/g-123456/oauth/callback';
const CLAUDE_CLIENT_ID = 'https://claude.ai/oauth/client.json';
const CLAUDE_REDIRECT = 'https://claude.ai/api/mcp/auth_callback';

// RFC 7636 Appendix B test vector
const TEST_VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
const TEST_CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

interface TokenRow {
  readonly token_hash: string;
  readonly user_id: string;
  readonly client_id: string;
  readonly plugin_slug: string;
  readonly revoked_at: string | null;
  readonly created_at: string;
}

function queryTokenRows(storage: SqliteStorageDriver): readonly TokenRow[] {
  const internal = storage as unknown as {
    readonly db: { prepare(sql: string): { all(): readonly TokenRow[] } };
  };
  return internal.db
    .prepare(
      'SELECT token_hash, user_id, client_id, plugin_slug, revoked_at, created_at FROM oauth_tokens ORDER BY rowid ASC',
    )
    .all();
}

const activeStorages: SqliteStorageDriver[] = [];

afterEach(async () => {
  while (activeStorages.length > 0) {
    const storage = activeStorages.pop();
    if (storage) {
      await storage.close();
    }
  }
});

async function createSeededStorage(): Promise<SqliteStorageDriver> {
  const storage = createSqliteStorageDriver({ filename: ':memory:' });
  await storage.migrate();
  const seededAt = '2026-12-01T09:00:00.000Z';
  await storage.upsertUser({ id: 'user_a', email: 'a@example.com', nowIso: seededAt });
  await storage.upsertUser({ id: 'user_b', email: 'b@example.com', nowIso: seededAt });
  activeStorages.push(storage);
  return storage;
}

function createClaudeCimdFetch(): CimdFetchFn {
  return vi.fn<CimdFetchFn>(() =>
    Promise.resolve(
      new Response(
        JSON.stringify({
          client_id: CLAUDE_CLIENT_ID,
          client_name: 'Claude Web',
          redirect_uris: [CLAUDE_REDIRECT],
          grant_types: ['authorization_code'],
          response_types: ['code'],
          token_endpoint_auth_method: 'none',
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
    ),
  );
}

async function authorizeAndExchange(
  app: Hono,
  params: {
    readonly clientId: string;
    readonly redirectUri: string;
    readonly resource: string;
    readonly state: string;
  },
): Promise<{ readonly accessToken: string; readonly tokenHash: string }> {
  const authorizeUrl = new URL('/oauth/authorize', APP_BASE_URL);
  authorizeUrl.searchParams.set('client_id', params.clientId);
  authorizeUrl.searchParams.set('redirect_uri', params.redirectUri);
  authorizeUrl.searchParams.set('response_type', 'code');
  authorizeUrl.searchParams.set('code_challenge', TEST_CHALLENGE);
  authorizeUrl.searchParams.set('code_challenge_method', 'S256');
  authorizeUrl.searchParams.set('resource', params.resource);
  authorizeUrl.searchParams.set('state', params.state);

  const authRes = await app.request(authorizeUrl.pathname + authorizeUrl.search);
  expect(authRes.status).toBe(302);
  const code = new URL(authRes.headers.get('location')!).searchParams.get('code')!;

  const tokenRes = await app.request('/oauth/token', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      client_id: params.clientId,
      redirect_uri: params.redirectUri,
      code,
      code_verifier: TEST_VERIFIER,
      resource: params.resource,
    }).toString(),
  });

  expect(tokenRes.status).toBe(200);
  expect(tokenRes.headers.get('cache-control')).toBe('no-store');
  expect(tokenRes.headers.get('pragma')).toBe('no-cache');

  const json = (await tokenRes.json()) as { access_token: string; token_type: string };
  expect(json.token_type).toBe('Bearer');

  return {
    accessToken: json.access_token,
    tokenHash: await hashOpaqueToken(json.access_token),
  };
}

describe('TSK-02.8 OAuth 2.1 token auto-rotation and hygiene', () => {
  it('rotates prior active tokens for (user_id, client_id) across same and different plugins while isolating other clients and users', async () => {
    const storage = await createSeededStorage();
    let nowMs = Date.parse('2026-12-01T10:00:00.000Z');
    let activeUserId = 'user_a';

    const authorizeHandler: OAuthAuthorizeHandler = (ctx) =>
      issueAuthorizationCode({
        storage: ctx.storage,
        userId: activeUserId,
        authorizeRequest: ctx.authorizeRequest,
        now: ctx.now,
      });

    const app = createApp({
      appBaseUrl: APP_BASE_URL,
      storage,
      cimdFetch: createClaudeCimdFetch(),
      authorizeHandler,
      handshakeOptions: {
        now: () => nowMs,
      } as Omit<
        OAuthHandshakeRoutesOptions,
        | 'appBaseUrl'
        | 'storage'
        | 'cimdValidator'
        | 'scopesSupported'
        | 'defaultPluginSlug'
        | 'authorizeHandler'
      >,
    });

    // Register a DCR client for user_a
    const dcrRes = await app.request('/oauth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        redirect_uris: ['https://vscode.dev/redirect'],
        client_name: 'VS Code',
      }),
    });
    expect(dcrRes.status).toBe(201);
    const dcrClientId = ((await dcrRes.json()) as { client_id: string }).client_id;

    // 1. Issue initial tokens across Triad clients for user_a and static client for user_b
    const userAChatgpt1 = await authorizeAndExchange(app, {
      clientId: 'chatgpt',
      redirectUri: CHATGPT_REDIRECT,
      resource: FIAINVEST_RESOURCE,
      state: 's1',
    });
    const userAClaude = await authorizeAndExchange(app, {
      clientId: CLAUDE_CLIENT_ID,
      redirectUri: CLAUDE_REDIRECT,
      resource: FIAINVEST_RESOURCE,
      state: 's2',
    });
    const userADcr = await authorizeAndExchange(app, {
      clientId: dcrClientId,
      redirectUri: 'https://vscode.dev/redirect',
      resource: FIAINVEST_RESOURCE,
      state: 's3',
    });

    activeUserId = 'user_b';
    const userBChatgpt = await authorizeAndExchange(app, {
      clientId: 'chatgpt',
      redirectUri: CHATGPT_REDIRECT,
      resource: FIAINVEST_RESOURCE,
      state: 's4',
    });

    // 2. Re-authorize (user_a, chatgpt) at t2 for a DIFFERENT plugin_slug -> revokes userAChatgpt1
    nowMs += 60_000;
    const t2Iso = new Date(nowMs).toISOString();
    activeUserId = 'user_a';
    const userAChatgpt2 = await authorizeAndExchange(app, {
      clientId: 'chatgpt',
      redirectUri: CHATGPT_REDIRECT,
      resource: OTHER_PLUGIN_RESOURCE,
      state: 's5',
    });

    expect(await storage.getActiveTokenByHash(userAChatgpt1.tokenHash, t2Iso)).toBeNull();
    expect(await storage.getActiveTokenByHash(userAChatgpt2.tokenHash, t2Iso)).not.toBeNull();
    expect(await storage.getActiveTokenByHash(userAClaude.tokenHash, t2Iso)).not.toBeNull();
    expect(await storage.getActiveTokenByHash(userADcr.tokenHash, t2Iso)).not.toBeNull();
    expect(await storage.getActiveTokenByHash(userBChatgpt.tokenHash, t2Iso)).not.toBeNull();

    // 3. Re-authorize (user_a, chatgpt) at the EXACT SAME timestamp t2 -> revokes userAChatgpt2,
    //    keeps userAChatgpt3 active, and preserves userAChatgpt1's historical revoked_at
    const userAChatgpt3 = await authorizeAndExchange(app, {
      clientId: 'chatgpt',
      redirectUri: CHATGPT_REDIRECT,
      resource: FIAINVEST_RESOURCE,
      state: 's6',
    });

    expect(await storage.getActiveTokenByHash(userAChatgpt2.tokenHash, t2Iso)).toBeNull();
    expect(await storage.getActiveTokenByHash(userAChatgpt3.tokenHash, t2Iso)).not.toBeNull();

    // Advance clock to t3 and issue 4th token; verify t2 revoked_at on tokens 1 & 2 is preserved
    nowMs += 30_000;
    const t3Iso = new Date(nowMs).toISOString();
    const userAChatgpt4 = await authorizeAndExchange(app, {
      clientId: 'chatgpt',
      redirectUri: CHATGPT_REDIRECT,
      resource: FIAINVEST_RESOURCE,
      state: 's7',
    });

    const rows = queryTokenRows(storage);
    const byHash = new Map(rows.map((r) => [r.token_hash, r]));
    expect(byHash.get(userAChatgpt1.tokenHash)?.revoked_at).toBe(t2Iso);
    expect(byHash.get(userAChatgpt2.tokenHash)?.revoked_at).toBe(t2Iso);
    expect(byHash.get(userAChatgpt3.tokenHash)?.revoked_at).toBe(t3Iso);
    expect(byHash.get(userAChatgpt4.tokenHash)?.revoked_at).toBeNull();

    // 4. Explicit revokeClientTokens hygiene only revokes (user_a, chatgpt)
    nowMs += 10_000;
    const t4Iso = new Date(nowMs).toISOString();
    expect(await storage.revokeClientTokens('user_a', 'chatgpt', t4Iso)).toBe(1);
    expect(await storage.revokeClientTokens('user_a', 'chatgpt', t4Iso)).toBe(0);
    expect(await storage.getActiveTokenByHash(userAChatgpt4.tokenHash, t4Iso)).toBeNull();
    expect(await storage.getActiveTokenByHash(userAClaude.tokenHash, t4Iso)).not.toBeNull();
    expect(await storage.getActiveTokenByHash(userADcr.tokenHash, t4Iso)).not.toBeNull();
    expect(await storage.getActiveTokenByHash(userBChatgpt.tokenHash, t4Iso)).not.toBeNull();
  });

  it('preserves prior active access and refresh tokens via atomic rollback when issueTokenGrant fails during POST /oauth/token', async () => {
    const storage = await createSeededStorage();
    const nowMs = Date.parse('2026-12-01T12:00:00.000Z');
    const nowIso = new Date(nowMs).toISOString();

    // Seed an active token grant (access + refresh) for (user_a, chatgpt)
    const activeGrant = await storage.issueTokenGrant({
      accessTokenHash: await hashOpaqueToken('seed-active-token'),
      accessTokenExpiresAt: new Date(nowMs + 3_600_000).toISOString(),
      refreshTokenHash: await hashOpaqueToken('seed-active-refresh-token'),
      refreshTokenExpiresAt: new Date(nowMs + 86_400_000).toISOString(),
      familyId: 'fam-seed-rollback',
      userId: 'user_a',
      clientId: 'chatgpt',
      pluginSlug: 'fiainvest',
      scope: 'portfolio:read',
      createdAt: nowIso,
    });

    // Simulate a duplicate tokenHash / storage failure during issueTokenGrant
    vi.spyOn(storage, 'issueTokenGrant').mockRejectedValueOnce(
      new Error('SQLITE_CONSTRAINT_PRIMARYKEY: oauth_tokens.token_hash'),
    );

    const app = new Hono();
    registerOAuthHandshakeRoutes(app, {
      appBaseUrl: APP_BASE_URL,
      storage,
      cimdValidator: createCimdValidator({ fetchFn: vi.fn<CimdFetchFn>() }),
      now: () => nowMs,
      authorizeHandler: (ctx) =>
        issueAuthorizationCode({
          storage: ctx.storage,
          userId: 'user_a',
          authorizeRequest: ctx.authorizeRequest,
          now: ctx.now,
        }),
    });

    const authorizeUrl = new URL('/oauth/authorize', APP_BASE_URL);
    authorizeUrl.searchParams.set('client_id', 'chatgpt');
    authorizeUrl.searchParams.set('redirect_uri', CHATGPT_REDIRECT);
    authorizeUrl.searchParams.set('response_type', 'code');
    authorizeUrl.searchParams.set('code_challenge', TEST_CHALLENGE);
    authorizeUrl.searchParams.set('code_challenge_method', 'S256');
    authorizeUrl.searchParams.set('resource', FIAINVEST_RESOURCE);
    authorizeUrl.searchParams.set('state', 'rollback_state');

    const authRes = await app.request(authorizeUrl.pathname + authorizeUrl.search);
    expect(authRes.status).toBe(302);
    const code = new URL(authRes.headers.get('location')!).searchParams.get('code')!;

    const tokenRes = await app.request('/oauth/token', {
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

    expect(tokenRes.status).toBe(500);
    expect(tokenRes.headers.get('cache-control')).toBe('no-store');
    const errBody = (await tokenRes.json()) as { error: string; error_description: string };
    expect(errBody).toEqual({
      error: 'server_error',
      error_description: 'Token exchange failed',
    });
    expect(JSON.stringify(errBody)).not.toContain('SQLITE_CONSTRAINT');

    // Prior active access and refresh tokens remain active
    expect(await storage.getActiveTokenByHash(activeGrant.accessToken.tokenHash, nowIso)).toEqual(
      activeGrant.accessToken,
    );
    const preservedRotation = await storage.rotateRefreshToken({
      tokenHash: activeGrant.refreshToken.tokenHash,
      clientId: 'chatgpt',
      nowIso: new Date(nowMs + 1_000).toISOString(),
      nextAccessTokenHash: await hashOpaqueToken('post-rollback-access'),
      nextAccessTokenExpiresAt: new Date(nowMs + 3_601_000).toISOString(),
      nextRefreshTokenHash: await hashOpaqueToken('post-rollback-refresh'),
      nextRefreshTokenExpiresAt: new Date(nowMs + 86_401_000).toISOString(),
    });
    expect(preservedRotation.status).toBe('rotated');
  });

  it('revokes prior active refresh tokens on re-authorization (issueTokenGrant) and revokeClientTokens', async () => {
    const storage = await createSeededStorage();
    const nowMs = Date.parse('2026-12-01T12:00:00.000Z');
    const t0 = new Date(nowMs).toISOString();
    const t1 = new Date(nowMs + 5_000).toISOString();
    const t2 = new Date(nowMs + 10_000).toISOString();

    const grant1 = await storage.issueTokenGrant({
      accessTokenHash: await hashOpaqueToken('reauth-at-1'),
      accessTokenExpiresAt: new Date(nowMs + 3_600_000).toISOString(),
      refreshTokenHash: await hashOpaqueToken('reauth-rt-1'),
      refreshTokenExpiresAt: new Date(nowMs + 86_400_000).toISOString(),
      familyId: 'fam-reauth-1',
      userId: 'user_a',
      clientId: 'chatgpt',
      pluginSlug: 'fiainvest',
      scope: 'portfolio:read',
      createdAt: t0,
    });

    const grant2 = await storage.issueTokenGrant({
      accessTokenHash: await hashOpaqueToken('reauth-at-2'),
      accessTokenExpiresAt: new Date(nowMs + 3_605_000).toISOString(),
      refreshTokenHash: await hashOpaqueToken('reauth-rt-2'),
      refreshTokenExpiresAt: new Date(nowMs + 86_405_000).toISOString(),
      familyId: 'fam-reauth-2',
      userId: 'user_a',
      clientId: 'chatgpt',
      pluginSlug: 'fiainvest',
      scope: 'portfolio:read',
      createdAt: t1,
    });

    // Prior refresh token from grant1 is revoked and cannot be rotated
    expect(
      await storage.rotateRefreshToken({
        tokenHash: grant1.refreshToken.tokenHash,
        clientId: 'chatgpt',
        nowIso: t1,
        nextAccessTokenHash: await hashOpaqueToken('should-not-mint-at'),
        nextAccessTokenExpiresAt: new Date(nowMs + 3_605_000).toISOString(),
        nextRefreshTokenHash: await hashOpaqueToken('should-not-mint-rt'),
        nextRefreshTokenExpiresAt: new Date(nowMs + 86_405_000).toISOString(),
      }),
    ).toEqual({ status: 'invalid' });

    // revokeClientTokens revokes grant2's active access token and unused refresh token
    expect(await storage.revokeClientTokens('user_a', 'chatgpt', t2)).toBe(1);
    expect(
      await storage.rotateRefreshToken({
        tokenHash: grant2.refreshToken.tokenHash,
        clientId: 'chatgpt',
        nowIso: t2,
        nextAccessTokenHash: await hashOpaqueToken('should-not-mint-at-2'),
        nextAccessTokenExpiresAt: new Date(nowMs + 3_610_000).toISOString(),
        nextRefreshTokenHash: await hashOpaqueToken('should-not-mint-rt-2'),
        nextRefreshTokenExpiresAt: new Date(nowMs + 86_410_000).toISOString(),
      }),
    ).toEqual({ status: 'invalid' });
  });
});
