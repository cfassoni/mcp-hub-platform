import type { IStorageDriver, UserRecord, WebSessionRecord } from '@mcphub/core';
import { MCPHUB_SESSION_COOKIE_NAME, formatSessionCookie } from '../config.js';
import { DEFAULT_OPAQUE_TOKEN_BYTES, generateOpaqueToken, hashOpaqueToken } from './pkce.js';

/** Double-submit CSRF cookie name for interactive OAuth consent and login forms. */
export const MCPHUB_CSRF_COOKIE_NAME = 'mcphub_csrf' as const;

/** Minimum allowed SSO session TTL in days (`core-invariants.md §2`). */
export const MIN_SESSION_TTL_DAYS = 30 as const;

/** Maximum allowed SSO session TTL in days (`core-invariants.md §2`). */
export const MAX_SESSION_TTL_DAYS = 60 as const;

/** Default SSO session TTL in days (`2_592_000` seconds). */
export const DEFAULT_SESSION_TTL_DAYS = 30 as const;

/** Interactive form CSRF cookie TTL in seconds (15 minutes). */
export const CSRF_COOKIE_TTL_SECONDS = 900 as const;

/** Upper bound on incoming `Cookie` header length inspected by cookie parsers. */
export const MAX_COOKIE_HEADER_LENGTH = 4096 as const;

const MAX_COOKIE_VALUE_LENGTH = 512;
const MIN_CSRF_TOKEN_LENGTH = 32;
const MAX_CSRF_TOKEN_LENGTH = 256;
const SECONDS_PER_DAY = 86_400;
// eslint-disable-next-line no-control-regex
const INVALID_COOKIE_VALUE_RE = /[\s;,\u0000-\u001f\u007f]/;

/** Active SSO session resolved from `mcphub_session` cookie and storage. */
export interface ResolvedSsoSession {
  readonly session: WebSessionRecord;
  readonly user: UserRecord;
  readonly cookieHash: string;
}

/** Input parameters for issuing and persisting a new SSO session. */
export interface CreateSsoSessionInput {
  readonly storage: IStorageDriver;
  readonly userId: string;
  readonly sessionTtlDays?: number;
  readonly now?: () => number;
  readonly generateToken?: () => string;
}

/** Newly persisted SSO session paired with its `Set-Cookie` header value. */
export interface CreatedSsoSession {
  readonly session: WebSessionRecord;
  readonly setCookieHeader: string;
}

/** Validates an SSO session TTL in days (`30..60` inclusive) and converts it to seconds. */
export function resolveSessionTtlSeconds(
  sessionTtlDays: number = DEFAULT_SESSION_TTL_DAYS,
): number {
  if (
    !Number.isSafeInteger(sessionTtlDays) ||
    sessionTtlDays < MIN_SESSION_TTL_DAYS ||
    sessionTtlDays > MAX_SESSION_TTL_DAYS
  ) {
    throw new RangeError(
      `Session TTL must be an integer between ${MIN_SESSION_TTL_DAYS} and ${MAX_SESSION_TTL_DAYS} days`,
    );
  }

  return sessionTtlDays * SECONDS_PER_DAY;
}

/** Formats a host-only `Max-Age=0` `Set-Cookie` header clearing `mcphub_session`. */
export function formatClearSessionCookie(): string {
  return `${MCPHUB_SESSION_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`;
}

/**
 * Extracts a single named cookie value from an HTTP `Cookie` header, failing closed on
 * oversized headers, control/delimiter characters, or duplicate cookie names.
 */
export function extractCookieValue(cookieHeader: string | null, cookieName: string): string | null {
  if (
    cookieHeader === null ||
    cookieHeader.length === 0 ||
    cookieHeader.length > MAX_COOKIE_HEADER_LENGTH
  ) {
    return null;
  }

  let found: string | null = null;
  for (const part of cookieHeader.split(';')) {
    const trimmed = part.trim();
    const eqIndex = trimmed.indexOf('=');
    if (eqIndex <= 0) {
      continue;
    }

    const name = trimmed.slice(0, eqIndex).trim();
    if (name !== cookieName) {
      continue;
    }

    if (found !== null) {
      return null;
    }

    const value = trimmed.slice(eqIndex + 1).trim();
    if (
      value.length === 0 ||
      value.length > MAX_COOKIE_VALUE_LENGTH ||
      INVALID_COOKIE_VALUE_RE.test(value)
    ) {
      return null;
    }

    found = value;
  }

  return found;
}

/** Extracts the `mcphub_session` cookie value from an incoming `Cookie` header. */
export function extractSessionCookie(cookieHeader: string | null): string | null {
  return extractCookieValue(cookieHeader, MCPHUB_SESSION_COOKIE_NAME);
}

/**
 * Resolves an active `mcphub_session` from `request`, deleting orphaned sessions whose user
 * was purged and updating `lastActivityAt` on valid hits.
 */
export async function resolveSsoSession(
  request: Request,
  storage: IStorageDriver,
  now: () => number = Date.now,
): Promise<ResolvedSsoSession | null> {
  const rawCookie = extractSessionCookie(request.headers.get('cookie'));
  if (rawCookie === null) {
    return null;
  }

  const cookieHash = await hashOpaqueToken(rawCookie);
  const nowIso = new Date(now()).toISOString();
  const session = await storage.getActiveWebSessionByHash(cookieHash, nowIso);
  if (session === null) {
    return null;
  }

  const user = await storage.getUserById(session.userId);
  if (user === null) {
    await storage.deleteWebSessionByHash(cookieHash);
    return null;
  }

  await storage.touchUserActivity(user.id, nowIso);
  return {
    session,
    user: {
      ...user,
      lastActivityAt: nowIso,
    },
    cookieHash,
  };
}

/**
 * Mints a 256-bit `mcphub_session` token, persists only its SHA-256 `cookieHash` in
 * `web_sessions`, and returns the host-only `Set-Cookie` header.
 */
export async function createSsoSession(input: CreateSsoSessionInput): Promise<CreatedSsoSession> {
  if (input.userId.length === 0) {
    throw new RangeError('userId must be a non-empty string');
  }

  const ttlSeconds = resolveSessionTtlSeconds(input.sessionTtlDays);
  const nowMs = (input.now ?? Date.now)();
  const createdAt = new Date(nowMs).toISOString();
  const expiresAt = new Date(nowMs + ttlSeconds * 1000).toISOString();
  const rawToken = (
    input.generateToken ?? (() => generateOpaqueToken(DEFAULT_OPAQUE_TOKEN_BYTES))
  )();
  const cookieHash = await hashOpaqueToken(rawToken);

  const session = await input.storage.createWebSession({
    cookieHash,
    userId: input.userId,
    expiresAt,
    createdAt,
  });

  return {
    session,
    setCookieHeader: formatSessionCookie(rawToken, ttlSeconds),
  };
}

/**
 * Deletes the `web_sessions` row associated with `mcphub_session` (if present) and
 * returns a host-only `Max-Age=0` `Set-Cookie` header.
 */
export async function revokeSsoSession(request: Request, storage: IStorageDriver): Promise<string> {
  const rawCookie = extractSessionCookie(request.headers.get('cookie'));
  if (rawCookie !== null) {
    const cookieHash = await hashOpaqueToken(rawCookie);
    await storage.deleteWebSessionByHash(cookieHash);
  }

  return formatClearSessionCookie();
}

/** Formats a host-only `mcphub_csrf` double-submit CSRF cookie. */
export function formatCsrfCookie(
  csrfToken: string,
  maxAgeSeconds: number = CSRF_COOKIE_TTL_SECONDS,
): string {
  if (
    csrfToken.length < MIN_CSRF_TOKEN_LENGTH ||
    csrfToken.length > MAX_CSRF_TOKEN_LENGTH ||
    INVALID_COOKIE_VALUE_RE.test(csrfToken)
  ) {
    throw new RangeError('CSRF token must be 32..256 characters without delimiters');
  }

  if (!Number.isSafeInteger(maxAgeSeconds) || maxAgeSeconds < 0) {
    throw new RangeError('CSRF cookie Max-Age must be a non-negative safe integer');
  }

  return `${MCPHUB_CSRF_COOKIE_NAME}=${csrfToken}; Path=/; Max-Age=${maxAgeSeconds}; HttpOnly; Secure; SameSite=Lax`;
}

/** Formats a host-only `Max-Age=0` `Set-Cookie` header clearing `mcphub_csrf`. */
export function formatClearCsrfCookie(): string {
  return `${MCPHUB_CSRF_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`;
}

/** Constant-time verification of the double-submit `mcphub_csrf` cookie and form field. */
export function verifyCsrfTokens(cookieToken: string | null, formToken: string | null): boolean {
  if (cookieToken === null || formToken === null) {
    return false;
  }

  if (
    cookieToken.length < MIN_CSRF_TOKEN_LENGTH ||
    cookieToken.length > MAX_CSRF_TOKEN_LENGTH ||
    cookieToken.length !== formToken.length
  ) {
    return false;
  }

  let diff = 0;
  for (let i = 0; i < cookieToken.length; i += 1) {
    diff |= cookieToken.charCodeAt(i) ^ formToken.charCodeAt(i);
  }

  return diff === 0;
}
