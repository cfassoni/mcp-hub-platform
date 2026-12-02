/// <reference types="node" />
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createSqliteStorageDriver, type SqliteStorageDriver } from '@mcphub/storage-sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import {
  CSRF_COOKIE_TTL_SECONDS as INDEX_CSRF_COOKIE_TTL_SECONDS,
  DEFAULT_SESSION_TTL_DAYS as INDEX_DEFAULT_SESSION_TTL_DAYS,
  MAX_COOKIE_HEADER_LENGTH as INDEX_MAX_COOKIE_HEADER_LENGTH,
  MAX_SESSION_TTL_DAYS as INDEX_MAX_SESSION_TTL_DAYS,
  MCPHUB_CSRF_COOKIE_NAME as INDEX_MCPHUB_CSRF_COOKIE_NAME,
  MCPHUB_SESSION_COOKIE_NAME,
  MIN_SESSION_TTL_DAYS as INDEX_MIN_SESSION_TTL_DAYS,
  createSsoSession as indexCreateSsoSession,
  extractCookieValue as indexExtractCookieValue,
  extractSessionCookie as indexExtractSessionCookie,
  formatClearCsrfCookie as indexFormatClearCsrfCookie,
  formatClearSessionCookie as indexFormatClearSessionCookie,
  formatCsrfCookie as indexFormatCsrfCookie,
  hashOpaqueToken,
  resolveSessionTtlSeconds as indexResolveSessionTtlSeconds,
  resolveSsoSession as indexResolveSsoSession,
  revokeSsoSession as indexRevokeSsoSession,
  verifyCsrfTokens as indexVerifyCsrfTokens,
  type CreateSsoSessionInput,
  type CreatedSsoSession,
  type ResolvedSsoSession,
} from '../src/index.js';
import {
  CSRF_COOKIE_TTL_SECONDS,
  DEFAULT_SESSION_TTL_DAYS,
  MAX_COOKIE_HEADER_LENGTH,
  MAX_SESSION_TTL_DAYS,
  MCPHUB_CSRF_COOKIE_NAME,
  MIN_SESSION_TTL_DAYS,
  createSsoSession,
  extractCookieValue,
  extractSessionCookie,
  formatClearCsrfCookie,
  formatClearSessionCookie,
  formatCsrfCookie,
  resolveSessionTtlSeconds,
  resolveSsoSession,
  revokeSsoSession,
  verifyCsrfTokens,
} from '../src/oauth/sso-session.js';

interface RawSqliteStatement {
  all(): readonly Record<string, string | number | null>[];
}

interface RawSqliteDb {
  prepare(sql: string): RawSqliteStatement;
}

function querySqliteRows(
  storage: SqliteStorageDriver,
  sql: string,
): readonly Record<string, string | number | null>[] {
  const internal = storage as unknown as { readonly db: RawSqliteDb };
  return internal.db.prepare(sql).all();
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

async function createTestStorageWithUser(
  userId = 'user_sso_1',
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

function extractCookieTokenFromSetCookie(setCookie: string, name: string): string {
  const prefix = `${name}=`;
  expect(setCookie.startsWith(prefix)).toBe(true);
  const firstSegment = setCookie.split(';')[0] ?? '';
  return firstSegment.slice(prefix.length);
}

describe('sso-session', () => {
  it('re-exports constants and primitives from src/index.ts', () => {
    expect(INDEX_MCPHUB_CSRF_COOKIE_NAME).toBe(MCPHUB_CSRF_COOKIE_NAME);
    expect(MCPHUB_CSRF_COOKIE_NAME).toBe('mcphub_csrf');
    expect(MCPHUB_SESSION_COOKIE_NAME).toBe('mcphub_session');
    expect(INDEX_MIN_SESSION_TTL_DAYS).toBe(MIN_SESSION_TTL_DAYS);
    expect(MIN_SESSION_TTL_DAYS).toBe(30);
    expect(INDEX_MAX_SESSION_TTL_DAYS).toBe(MAX_SESSION_TTL_DAYS);
    expect(MAX_SESSION_TTL_DAYS).toBe(60);
    expect(INDEX_DEFAULT_SESSION_TTL_DAYS).toBe(DEFAULT_SESSION_TTL_DAYS);
    expect(DEFAULT_SESSION_TTL_DAYS).toBe(30);
    expect(INDEX_CSRF_COOKIE_TTL_SECONDS).toBe(CSRF_COOKIE_TTL_SECONDS);
    expect(CSRF_COOKIE_TTL_SECONDS).toBe(900);
    expect(INDEX_MAX_COOKIE_HEADER_LENGTH).toBe(MAX_COOKIE_HEADER_LENGTH);
    expect(MAX_COOKIE_HEADER_LENGTH).toBe(4096);

    expect(indexResolveSessionTtlSeconds).toBe(resolveSessionTtlSeconds);
    expect(indexFormatClearSessionCookie).toBe(formatClearSessionCookie);
    expect(indexExtractCookieValue).toBe(extractCookieValue);
    expect(indexExtractSessionCookie).toBe(extractSessionCookie);
    expect(indexResolveSsoSession).toBe(resolveSsoSession);
    expect(indexCreateSsoSession).toBe(createSsoSession);
    expect(indexRevokeSsoSession).toBe(revokeSsoSession);
    expect(indexFormatCsrfCookie).toBe(formatCsrfCookie);
    expect(indexFormatClearCsrfCookie).toBe(formatClearCsrfCookie);
    expect(indexVerifyCsrfTokens).toBe(verifyCsrfTokens);
  });

  describe('resolveSessionTtlSeconds', () => {
    it('returns 30 days in seconds by default and accepts 30..60 inclusive', () => {
      expect(resolveSessionTtlSeconds()).toBe(30 * 86_400);
      expect(resolveSessionTtlSeconds(30)).toBe(2_592_000);
      expect(resolveSessionTtlSeconds(45)).toBe(45 * 86_400);
      expect(resolveSessionTtlSeconds(60)).toBe(60 * 86_400);
    });

    it('throws RangeError for values outside 30..60 or non-integers', () => {
      expect(() => resolveSessionTtlSeconds(29)).toThrow(RangeError);
      expect(() => resolveSessionTtlSeconds(61)).toThrow(RangeError);
      expect(() => resolveSessionTtlSeconds(30.5)).toThrow(RangeError);
      expect(() => resolveSessionTtlSeconds(Number.NaN)).toThrow(RangeError);
      expect(() => resolveSessionTtlSeconds(-1)).toThrow(RangeError);
      expect(() => resolveSessionTtlSeconds(Number.POSITIVE_INFINITY)).toThrow(RangeError);
    });
  });

  describe('cookie formatting', () => {
    it('formats host-only clear session cookie with Max-Age=0 and no Domain attribute', () => {
      const header = formatClearSessionCookie();
      expect(header).toBe('mcphub_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax');
      expect(header).not.toMatch(/Domain=/i);
    });

    it('formats host-only CSRF cookie with default and custom TTL and rejects invalid inputs', () => {
      const validToken = 'a'.repeat(32);
      const header = formatCsrfCookie(validToken);
      expect(header).toBe(
        `mcphub_csrf=${validToken}; Path=/; Max-Age=900; HttpOnly; Secure; SameSite=Lax`,
      );
      expect(header).not.toMatch(/Domain=/i);

      const customHeader = formatCsrfCookie(validToken, 120);
      expect(customHeader).toBe(
        `mcphub_csrf=${validToken}; Path=/; Max-Age=120; HttpOnly; Secure; SameSite=Lax`,
      );

      expect(() => formatCsrfCookie('')).toThrow(RangeError);
      expect(() => formatCsrfCookie('short_token')).toThrow(RangeError);
      expect(() => formatCsrfCookie(`${'a'.repeat(32)};evil`)).toThrow(RangeError);
      expect(() => formatCsrfCookie(`${'a'.repeat(32)} space`)).toThrow(RangeError);
      expect(() => formatCsrfCookie(`${'a'.repeat(32)}\n`)).toThrow(RangeError);
      expect(() => formatCsrfCookie(validToken, -1)).toThrow(RangeError);
      expect(() => formatCsrfCookie(validToken, 1.5)).toThrow(RangeError);
    });

    it('formats host-only clear CSRF cookie with Max-Age=0 and no Domain attribute', () => {
      const header = formatClearCsrfCookie();
      expect(header).toBe('mcphub_csrf=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax');
      expect(header).not.toMatch(/Domain=/i);
    });
  });

  describe('extractCookieValue and extractSessionCookie', () => {
    it('extracts single, multiple, and whitespace-padded cookies including base64 padding', () => {
      expect(extractSessionCookie('mcphub_session=tok_abc123')).toBe('tok_abc123');
      expect(extractSessionCookie('foo=bar;  mcphub_session=tok_xyz== ; baz=qux')).toBe(
        'tok_xyz==',
      );
      expect(
        extractCookieValue('mcphub_csrf=csrf_123; mcphub_session=sess_123', 'mcphub_csrf'),
      ).toBe('csrf_123');
      expect(extractSessionCookie('malformed_segment; mcphub_session=tok_ok')).toBe('tok_ok');
    });

    it('returns null for missing, empty, oversized, duplicate, or malformed cookie values', () => {
      expect(extractSessionCookie(null)).toBeNull();
      expect(extractSessionCookie('')).toBeNull();
      expect(extractSessionCookie('other=value')).toBeNull();
      expect(extractSessionCookie('mcphub_session=')).toBeNull();
      expect(extractSessionCookie(`mcphub_session=${'a'.repeat(513)}`)).toBeNull();
      expect(extractSessionCookie(`foo=bar; mcphub_session=${'a'.repeat(4097)}`)).toBeNull();
      expect(extractSessionCookie('mcphub_session=has space')).toBeNull();
      expect(extractSessionCookie('mcphub_session=has,comma')).toBeNull();
      expect(extractSessionCookie('mcphub_session=has\u0007bell')).toBeNull();
      expect(extractSessionCookie('mcphub_session=first; mcphub_session=second')).toBeNull();
      expect(extractCookieValue('mcphub_csrf=one; mcphub_csrf=two', 'mcphub_csrf')).toBeNull();
    });
  });

  describe('createSsoSession, resolveSsoSession, and revokeSsoSession', () => {
    it('creates a hashed web_sessions row without persisting the raw cookie token', async () => {
      const storage = await createTestStorageWithUser('user_create_1');
      const nowMs = Date.parse('2026-12-01T12:00:00.000Z');
      const rawToken = 'raw_sso_token_0123456789abcdef0123456789abcdef';

      const input: CreateSsoSessionInput = {
        storage,
        userId: 'user_create_1',
        sessionTtlDays: 45,
        now: () => nowMs,
        generateToken: () => rawToken,
      };
      const created: CreatedSsoSession = await createSsoSession(input);

      expect(created.setCookieHeader).toBe(
        `mcphub_session=${rawToken}; Path=/; Max-Age=${45 * 86_400}; HttpOnly; Secure; SameSite=Lax`,
      );
      expect(created.setCookieHeader).not.toMatch(/Domain=/i);

      const expectedHash = await hashOpaqueToken(rawToken);
      expect(expectedHash).toMatch(/^[0-9a-f]{64}$/);
      expect(created.session.cookieHash).toBe(expectedHash);
      expect(created.session.userId).toBe('user_create_1');
      expect(created.session.createdAt).toBe('2026-12-01T12:00:00.000Z');
      expect(created.session.expiresAt).toBe(new Date(nowMs + 45 * 86_400 * 1000).toISOString());

      const rows = querySqliteRows(storage, 'SELECT cookie_hash, user_id FROM web_sessions');
      expect(rows).toHaveLength(1);
      expect(rows[0]?.cookie_hash).toBe(expectedHash);
      expect(rows[0]?.cookie_hash).not.toBe(rawToken);
    });

    it('rejects empty userId in createSsoSession', async () => {
      const storage = await createTestStorageWithUser('user_empty_check');
      await expect(
        createSsoSession({
          storage,
          userId: '',
        }),
      ).rejects.toThrow(RangeError);
    });

    it('resolves active session, touches user activity, and returns null for missing/unknown/expired sessions', async () => {
      const storage = await createTestStorageWithUser('user_resolve_1', '2026-12-01T10:00:00.000Z');
      const createdAtMs = Date.parse('2026-12-01T10:00:00.000Z');
      const created = await createSsoSession({
        storage,
        userId: 'user_resolve_1',
        sessionTtlDays: 30,
        now: () => createdAtMs,
      });
      const rawToken = extractCookieTokenFromSetCookie(created.setCookieHeader, 'mcphub_session');

      const noCookieReq = new Request('https://hub.example.com/oauth/authorize');
      expect(await resolveSsoSession(noCookieReq, storage)).toBeNull();

      const unknownReq = new Request('https://hub.example.com/oauth/authorize', {
        headers: { cookie: 'mcphub_session=unknown_token_value' },
      });
      expect(await resolveSsoSession(unknownReq, storage)).toBeNull();

      const activeAtMs = Date.parse('2026-12-05T15:30:00.000Z');
      const validReq = new Request('https://hub.example.com/oauth/authorize', {
        headers: { cookie: `mcphub_session=${rawToken}` },
      });
      const resolved: ResolvedSsoSession | null = await resolveSsoSession(
        validReq,
        storage,
        () => activeAtMs,
      );
      expect(resolved).not.toBeNull();
      expect(resolved?.user.id).toBe('user_resolve_1');
      expect(resolved?.cookieHash).toBe(created.session.cookieHash);
      expect(resolved?.user.lastActivityAt).toBe('2026-12-05T15:30:00.000Z');

      const storedUser = await storage.getUserById('user_resolve_1');
      expect(storedUser?.lastActivityAt).toBe('2026-12-05T15:30:00.000Z');

      const expiredAtMs = createdAtMs + 30 * 86_400 * 1000 + 1;
      expect(await resolveSsoSession(validReq, storage, () => expiredAtMs)).toBeNull();
    });

    it('deletes orphaned session and returns null when getUserById returns null', async () => {
      const storage = await createTestStorageWithUser('user_orphan_1');
      const created = await createSsoSession({
        storage,
        userId: 'user_orphan_1',
        now: () => Date.parse('2026-12-01T10:00:00.000Z'),
      });
      const rawToken = extractCookieTokenFromSetCookie(created.setCookieHeader, 'mcphub_session');

      const wrappedStorage = Object.assign(
        Object.create(Object.getPrototypeOf(storage)) as SqliteStorageDriver,
        storage,
        {
          getUserById: async () => null,
        },
      );

      const req = new Request('https://hub.example.com/oauth/authorize', {
        headers: { cookie: `mcphub_session=${rawToken}` },
      });
      const resolved = await resolveSsoSession(req, wrappedStorage, () =>
        Date.parse('2026-12-01T11:00:00.000Z'),
      );
      expect(resolved).toBeNull();

      const rows = querySqliteRows(storage, 'SELECT cookie_hash FROM web_sessions');
      expect(rows).toHaveLength(0);
    });

    it('revokes session in DB and always returns formatClearSessionCookie()', async () => {
      const storage = await createTestStorageWithUser('user_revoke_1');
      const created = await createSsoSession({
        storage,
        userId: 'user_revoke_1',
        now: () => Date.parse('2026-12-01T10:00:00.000Z'),
      });
      const rawToken = extractCookieTokenFromSetCookie(created.setCookieHeader, 'mcphub_session');

      const req = new Request('https://hub.example.com/oauth/authorize/switch', {
        method: 'POST',
        headers: { cookie: `mcphub_session=${rawToken}` },
      });
      const clearHeader = await revokeSsoSession(req, storage);
      expect(clearHeader).toBe(formatClearSessionCookie());

      const rows = querySqliteRows(storage, 'SELECT cookie_hash FROM web_sessions');
      expect(rows).toHaveLength(0);

      const noCookieClear = await revokeSsoSession(
        new Request('https://hub.example.com/oauth/authorize/switch', { method: 'POST' }),
        storage,
      );
      expect(noCookieClear).toBe(formatClearSessionCookie());
    });
  });

  describe('verifyCsrfTokens', () => {
    it('validates matching 32..256 char tokens and rejects mismatches, nulls, or out-of-range lengths', () => {
      const tokenA = 'a'.repeat(32);
      const tokenB = `${'a'.repeat(31)}b`;
      const maxToken = 'z'.repeat(256);

      expect(verifyCsrfTokens(tokenA, tokenA)).toBe(true);
      expect(verifyCsrfTokens(maxToken, maxToken)).toBe(true);
      expect(verifyCsrfTokens(tokenA, tokenB)).toBe(false);
      expect(verifyCsrfTokens(tokenA, `${tokenA}x`)).toBe(false);
      expect(verifyCsrfTokens(null, tokenA)).toBe(false);
      expect(verifyCsrfTokens(tokenA, null)).toBe(false);
      expect(verifyCsrfTokens('', '')).toBe(false);
      expect(verifyCsrfTokens('short', 'short')).toBe(false);
      expect(verifyCsrfTokens('x'.repeat(257), 'x'.repeat(257))).toBe(false);
    });
  });

  it('keeps oauth/sso-session.ts free of node:*, process.env, Buffer, and v8 ignore comments', () => {
    const filePath = fileURLToPath(new URL('../src/oauth/sso-session.ts', import.meta.url));
    const source = readFileSync(filePath, 'utf8');

    expect(source).not.toMatch(/['"]node:[^'"]+['"]/);
    expect(source).not.toMatch(/\bprocess\.env\b/);
    expect(source).not.toMatch(/\bBuffer\b/);
    expect(source).not.toMatch(/v8\s+ignore/);
  });
});
